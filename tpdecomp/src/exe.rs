//! Native preparation of the main segment for Pascal reconstruction.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Range;
use std::sync::{LazyLock, Mutex};

use capstone::arch::x86::X86Insn;
use indexmap::IndexMap;

use crate::compiler_profile::{CompilerProfile, StackRestore};
use crate::mz::{main_segment, wrap_forged_mz, Mz, WordOutOfRange};
use crate::s6::{disassemble_rs, sweep_until, MInsn};
use crate::span::has_pfx;

const TPL_WINDOW: i64 = 128;
const TPL_KEY_MIN: i64 = 24;

/// Find the spans of compiler-framed procedures. Every round asks again for
/// the same segments, so the last results are kept.
pub fn procedure_spans(data: &[u8], max_span: usize) -> Vec<(i64, i64)> {
    type Cache = IndexMap<(Vec<u8>, usize), Vec<(i64, i64)>>;
    static CACHE: LazyLock<Mutex<Cache>> = LazyLock::new(Default::default);
    const CAPACITY: usize = 64;

    let key = (data.to_vec(), max_span);
    let lock = || CACHE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(spans) = lock().get(&key) {
        return spans.clone();
    }
    let spans = scan_procedure_spans(data, max_span);
    let mut cache = lock();
    if cache.len() == CAPACITY {
        cache.shift_remove_index(0);
    }
    cache.insert(key, spans.clone());
    spans
}

fn scan_procedure_spans(data: &[u8], max_span: usize) -> Vec<(i64, i64)> {
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Head { Interrupt, Framed, Raw, Enter }

    let mut heads = Vec::new();
    for (head, kind) in [
        (b"\x55\x89\xe5".as_slice(), Head::Framed),
        (b"\x50\x53\x51\x52\x56\x57\x1e\x06\x55\x89\xe5".as_slice(), Head::Interrupt),
        (b"\x9c\x50\x53\x51\x52\x56\x57\x1e\x06".as_slice(), Head::Raw),
    ] {
        heads.extend(memchr::memmem::find_iter(data, head).map(|i| (i, i + head.len(), kind)));
    }
    let mut enter_end = 0;
    for (i, bytes) in data.windows(4).enumerate() {
        if i >= enter_end && bytes[0] == 0xC8 && bytes[3] == 0 {
            enter_end = i + 4;
            heads.push((i, enter_end, Head::Enter));
        }
    }
    heads.sort_unstable();
    heads.into_iter().filter_map(|(head, start, kind)| {
        let end = head.saturating_add(max_span).min(data.len());
        let code = data.get(start..end)?;
        let stop = sweep_until(code, start as i64, |prev, id, raw| {
            let near_ret = id == X86Insn::X86_INS_RET as u32 && !has_pfx(raw, b"\xf2\xf3");
            let far_ret = id == X86Insn::X86_INS_RETF as u32 && !has_pfx(raw, b"\xf2");
            let frame_tail = match kind {
                Head::Framed => matches!(prev, "pop bp" | "leave"),
                Head::Enter => prev == "leave",
                _ => false,
            };
            (frame_tail && (near_ret || far_ret))
                || (id == X86Insn::X86_INS_IRET as u32 && prev == "pop ax")
                || (kind == Head::Raw && near_ret && prev == "popf")
        })?;
        Some((head as i64, stop))
    }).collect()
}

/// Partition a gap into assembler-sized chunks at clean near returns.
pub fn chunk_bounds(data: &[u8], insns: &[MInsn], lo: i64, hi: i64) -> Vec<(i64, i64)> {
    chunk_bounds_where(data, insns, lo, hi, |_| true)
}

pub(crate) fn chunk_bounds_where(
    data: &[u8], insns: &[MInsn], lo: i64, hi: i64, usable: impl Fn(i64) -> bool,
) -> Vec<(i64, i64)> {
    let inside: Vec<_> = insns.iter().map(|insn| (insn.addr, insn.end()))
        .filter(|&(start, end)| end > lo && start < hi).collect();
    let ends: HashSet<_> = inside.iter().map(|&(_, end)| end).collect();
    let mut chunks = Vec::new();
    let mut start = lo;
    while hi - start > 16000 {
        let goal = (start + 12000).min(hi - 16000);
        let last = (start + 16000).min(hi - 1);
        let end = (start + 1..=last).filter(|&cut| {
            data.get((cut - 1) as usize) == Some(&0xC3)
                && usable(cut)
                && (ends.contains(&cut) || !inside.iter().any(|&(a, b)| a < cut && cut < b))
        }).min_by_key(|&cut| ((cut - goal).abs(), cut));
        let Some(end) = end else { break };
        chunks.push((start, end));
        start = end;
    }
    chunks.push((start, hi));
    chunks
}

pub struct LinkedCode {
    pub size: i64,
    pub spans: Vec<(i64, i64)>,
    pub chunks: Vec<(i64, i64)>,
}

pub struct SpanShell {
    pub check_end: i64,
    pub local_end: i64,
    pub epilogue: i64,
    pub check_offset: Option<i64>,
    pub local_bytes: i64,
    pub return_bytes: i64,
    pub far: bool,
}

pub struct ProcedureFrame {
    pub params: Vec<(i64, i64)>,
    pub locals: Vec<(i64, i64)>,
    pub size: Option<i64>,
    pub param_bytes: i64,
}

pub struct SpanFramePlan {
    pub result: Option<&'static str>,
    pub instructions: usize,
    pub start: i64,
    pub end: i64,
    pub temps: i64,
    pub locals: i64,
}

/// Recognize the function result reload, if the body ends with one.
pub fn result_type(insns: &[MInsn], slots: &[crate::model::ParamSlotMirror]) -> Option<&'static str> {
    if let Some(result) = slots.iter().find(|slot| slot.is_result) {
        return (result.typename == "string").then_some("string");
    }
    let (load, body) = insns.split_last()?;
    if load.reloc || load.id != X86Insn::X86_INS_MOV as i64 {
        return None;
    }
    let is_mov = |insn: &MInsn| !insn.reloc && insn.id == X86Insn::X86_INS_MOV as i64;
    let displacement = match load.raw.as_slice() {
        [0x8B, 0x46, displacement] => std::slice::from_ref(displacement),
        [0x8B, 0x86, ..] if load.raw.len() == 4 => &load.raw[2..],
        _ => &[],
    };
    if !displacement.is_empty() && body.iter().filter(|insn| is_mov(insn)).any(|insn| {
        matches!(insn.raw.as_slice(), [0x89, 0x46, _] | [0x89, 0x86, _, _])
            && &insn.raw[2..] == displacement
    }) {
        return Some("Word");
    }
    if body.len() < 2 {
        return None;
    }
    let displacement = match load.raw.as_slice() {
        [0x8A, 0x46, displacement] => std::slice::from_ref(displacement),
        [0x8A, 0x86, ..] if load.raw.len() == 4 => &load.raw[2..],
        _ => return None,
    };
    let mut immediate = false;
    let mut boolean_only = true;
    let mut stored_al = false;
    for insn in body.iter().filter(|insn| is_mov(insn)) {
        match insn.raw.as_slice() {
            [0x88, 0x46, _] | [0x88, 0x86, _, _] if &insn.raw[2..] == displacement => {
                stored_al = true;
            }
            [0xC6, 0x46, _, value] | [0xC6, 0x86, _, _, value]
                if &insn.raw[2..insn.raw.len() - 1] == displacement =>
            {
                immediate = true;
                boolean_only &= matches!(value, 0 | 1);
            }
            _ => {}
        }
    }
    // An AL store can coexist with constant returns on other branches.
    // TPC folds Boolean(n) to True for nonzero n, losing the byte value.
    if stored_al {
        return Some(if !boolean_only && crate::config::active().layout_flags().runtime_evidence {
            "Byte"
        } else {
            "Boolean"
        });
    }
    if immediate && !boolean_only && load.raw == [0x8a, 0x46, 0xff] && body.len() == 9 {
        // The signed comparisons partition every value of one parameter
        // into less, equal and greater. Each path defines the returned AL.
        let [slot] = slots else { return None };
        if slot.size == 2 && !slot.is_var && !slot.is_link && (4..=127).contains(&slot.offset)
            && matches!(slot.typename.as_str(), "Word" | "Integer")
            && body.chunks_exact(3).zip([0x7d, 0x75, 0x7e]).all(|(arm, branch)| {
                arm[0].raw == [0x83, 0x7e, slot.offset as u8, 0] && arm[1].raw == [branch, 4]
                    && matches!(arm[2].raw.as_slice(), [0xc6, 0x46, 0xff, _])
                    && arm.iter().all(|i| !i.reloc)
            })
        {
            return Some("Byte");
        }
    }
    (immediate && boolean_only).then_some("Boolean")
}

const REAL_RESULT_STORE: [[u8; 3]; 3] = [[0x89, 0x46, 0xfa], [0x89, 0x5e, 0xfc], [0x89, 0x56, 0xfe]];
const REAL_RESULT_LOAD: [[u8; 3]; 3] = [[0x8b, 0x46, 0xfa], [0x8b, 0x5e, 0xfc], [0x8b, 0x56, 0xfe]];

/// A Real function stores its result in the six bytes below bp and reloads
/// them into dx:bx:ax at the end (probe FUNC).
pub fn real_result(insns: &[MInsn]) -> bool {
    let triple = |three: &[MInsn], want: &[[u8; 3]; 3]| {
        three.iter().zip(want).all(|(insn, raw)| !insn.reloc && insn.raw == raw)
    };
    let Some(split) = insns.len().checked_sub(3) else { return false };
    triple(&insns[split..], &REAL_RESULT_LOAD)
        && insns[..split].windows(3).any(|three| triple(three, &REAL_RESULT_STORE))
}

/// Whether a body that ends by loading dx:ax from the result slot also
/// stores both words. None without that load.
fn long_reload(insns: &[MInsn]) -> Option<bool> {
    let is_mov = |insn: &MInsn| !insn.reloc && insn.id == X86Insn::X86_INS_MOV as i64;
    let [body @ .., low, high] = insns else { return None };
    if !is_mov(low) || !is_mov(high) || low.raw != [0x8B, 0x46, 0xFC] || high.raw != [0x8B, 0x56, 0xFE] {
        return None;
    }
    let stored = |displacement: u8| body.iter().filter(|insn| is_mov(insn)).any(|insn| {
        matches!(insn.raw.as_slice(), [0x89, 0x46 | 0x56, at] | [0xC7, 0x46, at, _, _] if *at == displacement)
    });
    Some(stored(0xFC) && stored(0xFE))
}

/// `result_type` for the routines of a linked unit. A copied string
/// parameter lies below the result, so a LongInt result moves the copy.
pub fn unit_result_type(insns: &[MInsn], slots: &[crate::model::ParamSlotMirror]) -> Option<&'static str> {
    result_type(insns, slots).or_else(|| {
        (slots.iter().all(|slot| !slot.is_result) && long_reload(insns) == Some(true)).then_some("LongInt")
    })
}

/// `result_type` for the procedures of a program. A byte result that is
/// stored once, or with a value other than 0 and 1, is a Byte; its callers
/// decide how it is used. A LongInt result reloads both words into dx:ax.
pub fn program_result_type(insns: &[MInsn], slots: &[crate::model::ParamSlotMirror]) -> Option<&'static str> {
    if slots.iter().all(|slot| !slot.is_result) && real_result(insns) {
        return Some("Real");
    }
    if let Some(kind) = counted_result_type(insns, slots) {
        return Some(kind);
    }
    if slots.iter().any(|slot| slot.is_result) {
        return None;
    }
    let is_mov = |insn: &MInsn| !insn.reloc && insn.id == X86Insn::X86_INS_MOV as i64;
    if let Some(stored) = long_reload(insns) {
        return stored.then_some("LongInt");
    }
    let (load, body) = insns.split_last()?;
    if !is_mov(load) || load.raw != [0x8A, 0x46, 0xFF] {
        return None;
    }
    let mut values = Vec::new();
    for insn in body.iter().filter(|insn| is_mov(insn)) {
        match insn.raw.as_slice() {
            [0x88, 0x46, 0xFF] => return Some("Byte"),
            [0xC6, 0x46, 0xFF, value] => values.push(*value),
            _ => {}
        }
    }
    match values.iter().all(|value| matches!(value, 0 | 1)) {
        _ if values.is_empty() => None,
        true => Some("Boolean"),
        false => Some("Byte"),
    }
}

/// `program_result_type`, or any stored word that the epilogue loads.
pub fn word_result_type(
    insns: &[MInsn], slots: &[crate::model::ParamSlotMirror],
) -> Option<&'static str> {
    program_result_type(insns, slots).or_else(|| {
        let (load, body) = insns.split_last()?;
        let stored = body.iter().any(|insn| {
            !insn.reloc && matches!(insn.raw.as_slice(), [0x89, 0x46, 0xfe] | [0xc7, 0x46, 0xfe, ..])
        });
        (load.raw == [0x8b, 0x46, 0xfe] && stored
            && slots.iter().all(|slot| !slot.is_result)).then_some("Word")
    })
}

/// The result type of a procedure of a program. A Boolean result that is
/// stored from a counted local is a Byte: the local is incremented,
/// decremented, or holds or meets a constant above 1.
fn counted_result_type(insns: &[MInsn], slots: &[crate::model::ParamSlotMirror]) -> Option<&'static str> {
    let result = result_type(insns, slots);
    if result != Some("Boolean") || !crate::config::active().layout_flags().runtime_evidence {
        return result;
    }
    let Some((load, body)) = insns.split_last() else { return result };
    let Some(slot) = load.raw.get(2..) else { return result };
    let counted = |local: &[u8]| body.iter().filter(|insn| !insn.reloc).any(|insn| match insn.raw.as_slice() {
        [0xFE, 0x46 | 0x86 | 0x4E | 0x8E, rest @ ..] => rest == local,
        [0xC6 | 0x80, 0x46 | 0x86 | 0x7E | 0xBE, rest @ ..] => rest.split_last()
            .is_some_and(|(&value, at)| at == local && value > 1 && (insn.raw[0] == 0x80) == (insn.raw[1] & 0x38 == 0x38)),
        _ => false,
    });
    let byte = body.windows(2).any(|pair| {
        let [source, store] = pair else { return false };
        !source.reloc && !store.reloc
            && matches!(store.raw.as_slice(), [0x88, 0x46, _] | [0x88, 0x86, _, _]) && store.raw.get(2..) == Some(slot)
            && match source.raw.as_slice() {
                [0x8A, 0x46 | 0x86, local @ ..] => counted(local),
                _ => false,
            }
    });
    if byte { Some("Byte") } else { result }
}

/// Account for result and value-string temporaries before laying out locals.
pub fn prepare_span_frame(
    insns: &[MInsn], slots: &[crate::model::ParamSlotMirror], sub_sp: i64, start: i64, end: i64,
) -> Result<SpanFramePlan, &'static str> {
    prepare_span_frame_with(insns, slots, sub_sp, start, end, result_type(insns, slots))
}

/// `prepare_span_frame` for a result type that the caller recognized.
pub fn prepare_span_frame_with(
    insns: &[MInsn], slots: &[crate::model::ParamSlotMirror], sub_sp: i64, mut start: i64, mut end: i64,
    result: Option<&'static str>,
) -> Result<SpanFramePlan, &'static str> {
    let mut instructions = insns.len();
    let reload = match result {
        Some("Word" | "Boolean" | "Byte") => 1,
        Some("LongInt") => 2,
        Some("Real") => 3,
        _ => 0,
    };
    if reload != 0 {
        instructions -= reload;
        end = insns[instructions].addr;
        if instructions == 0 {
            start = end;
        }
    }
    let caps: Vec<_> = slots.iter().filter(|slot| {
        !slot.is_var && !slot.is_link && !slot.is_result && slot.typename == "string"
    }).map(|slot| slot.capacity).collect();
    // A byte result shares the rules of a Boolean one (probes B1, B2 and B3).
    let result_bytes = match result {
        Some("Word") => 2,
        Some("Real") => 6,
        Some("LongInt") => 4,
        Some("Boolean" | "Byte") if caps.is_empty() => 1,
        Some("Boolean" | "Byte") if caps.iter().all(Option::is_none) => 2,
        Some("Boolean" | "Byte") if caps == [Some(8)] => 0,
        Some("Boolean" | "Byte") => return Err("temps"),
        _ => 0,
    };
    let temps = caps.into_iter().try_fold(result_bytes, |total: i64, cap| {
        let width = match cap {
            None => 256,
            Some(cap) => cap.checked_add(2)?.div_euclid(2) * 2,
        };
        total.checked_add(width)
    }).ok_or("temps")?;
    let locals = sub_sp.checked_sub(temps).ok_or("array")?;
    if locals < 0 || locals % 2 != 0 && !(matches!(result, Some("Boolean" | "Byte")) && result_bytes == 1) {
        return Err("array");
    }
    Ok(SpanFramePlan { result, instructions, start, end, temps, locals })
}

/// Reject relocations that cannot survive the linked-unit statement emitter.
pub fn span_relocation_gate(insns: &[MInsn], segments: &HashSet<i64>, paragraph: i64) -> Option<&'static str> {
    for insn in insns {
        match insn.far_call {
            None if insn.reloc => return Some("reloc"),
            Some((target, _)) if target == paragraph || !segments.contains(&target) => return Some("far-call"),
            _ => {}
        }
    }
    None
}

pub struct SpanLinkSymbols<'a> {
    pub paragraph: i64,
    pub data_paragraph: i64,
    pub data_symbol: Option<&'a str>,
    pub code_symbol: &'a str,
    pub code_names: &'a IndexMap<i64, String>,
}

/// Spell recognized loader-fixed words as SEG and known code offsets as OFFSET.
/// A rejected relocation leaves the original body available to the caller.
pub fn rewrite_link_constants(
    insns: &[MInsn], symbols: SpanLinkSymbols<'_>,
) -> Option<Vec<MInsn>> {
    // A code pointer also takes the segment: `push cs`, `mov r/m16, cs` or a
    // relocated segment word. Other immediates can match an entry by chance.
    let takes_segment = |insn: &MInsn| match insn.raw.as_slice() {
        [0x0E] => true,
        [0x8C, modrm, ..] => modrm >> 3 & 7 == 1,
        [0xB8, lo, hi] => insn.reloc
            && i64::from(u16::from_le_bytes([*lo, *hi])) == symbols.paragraph,
        _ => false,
    };
    let near_segment = |index: usize| insns[index.saturating_sub(3)..insns.len().min(index + 4)]
        .iter().any(takes_segment);
    insns.iter().enumerate().map(|(index, original)| {
        let mut insn = original.clone();
        let must_relocate = insn.reloc && insn.far_call.is_none();
        if insn.id != X86Insn::X86_INS_MOV as i64 {
            return (!must_relocate).then_some(insn);
        }
        let source = insn.op_str.split_once(',').and_then(|(dest, source)| {
            let source = source.trim();
            let value = if let Some(hex) = source.strip_prefix("0x").or_else(|| source.strip_prefix("0X")) {
                if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return None;
                }
                i64::from_str_radix(hex, 16).ok()?
            } else {
                if source.is_empty() || !source.bytes().all(|byte| byte.is_ascii_digit()) {
                    return None;
                }
                source.parse().ok()?
            };
            Some((dest.trim(), value))
        });
        if must_relocate {
            let (dest, _) = source?;
            let [0xB8, lo, hi] = insn.raw.as_slice() else { return None };
            let value = i64::from(u16::from_le_bytes([*lo, *hi]));
            let symbol = if value == symbols.data_paragraph && symbols.data_symbol.is_some() {
                symbols.data_symbol?
            } else if value == symbols.paragraph && !symbols.code_symbol.is_empty() {
                symbols.code_symbol
            } else {
                return None;
            };
            insn.op_str = format!("{dest}, seg {symbol}");
            insn.reloc = false;
        } else if !insn.reloc {
            let opcode = insn.raw.iter().copied().find(|&byte| {
                !matches!(byte, 0x26 | 0x2E | 0x36 | 0x3E)
            });
            if !matches!(opcode, Some(0xB0..=0xB7 | 0xC6)) {
                if let Some((dest, value)) = source.filter(|&(_, value)| value != 0 && near_segment(index)) {
                    if let Some(symbol) = symbols.code_names.get(&value) {
                        insn.op_str = format!("{dest}, offset {symbol}");
                    }
                }
            }
        }
        Some(insn)
    }).collect()
}

pub struct SpanMiddle {
    pub indices: Vec<usize>,
    pub start: i64,
    pub end: i64,
    pub needs_recovery: bool,
}

/// Cut the rebuildable frame and retain an unconfirmed stack check.
pub fn span_middle(insns: &[MInsn], start: i64, shell: &SpanShell, cut_check: bool) -> Option<SpanMiddle> {
    let mut indices = Vec::new();
    let mut needs_recovery = shell.return_bytes != 0;
    for (index, insn) in insns.iter().enumerate() {
        let local_body = shell.local_end <= insn.addr && insn.addr < shell.epilogue;
        let retained_check = !cut_check && start + 3 <= insn.addr && insn.addr < shell.check_end;
        if local_body || retained_check {
            indices.push(index);
            needs_recovery |= crate::s1a::first_frame_access(insn).is_some_and(|(offset, _)| offset > 0);
        }
    }
    let (start, end) = if let (Some(&first), Some(&last)) = (indices.first(), indices.last()) {
        (insns[first].addr, insns[last].end())
    } else {
        if shell.local_end != shell.epilogue {
            return None;
        }
        (shell.local_end, shell.local_end)
    };
    Some(SpanMiddle { indices, start, end, needs_recovery })
}

fn immediate(text: &str) -> Option<i64> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        text.trim().parse().ok()
    }
}

/// Recover frame accesses and the compiler's local and parameter sizes.
pub fn frame_of(insns: &[MInsn]) -> ProcedureFrame {
    let (mut params, mut locals) = (BTreeMap::new(), BTreeMap::new());
    for insn in insns {
        let Some((offset, width)) = crate::s1a::first_frame_access(insn) else { continue };
        let bank = if offset > 0 { &mut params } else if offset < 0 { &mut locals } else { continue };
        let entry = bank.entry(offset).or_insert(0);
        *entry = (*entry).max(width);
    }
    let mut size = None;
    if let Some(head) = insns.first() {
        if let [_, low, high, 0] = head.raw.as_slice() {
            if head.id == X86Insn::X86_INS_ENTER as i64 {
                size = Some(i64::from(u16::from_le_bytes([*low, *high])));
            }
        }
        if size.is_none() && insns.len() >= 4 && head.text() == "push bp"
            && insns[1].text() == "mov bp, sp"
            && insns[3].id == X86Insn::X86_INS_LCALL as i64 && insns[3].far_call.is_some()
        {
            let setup = &insns[2];
            if setup.text() == "xor ax, ax" {
                size = Some(0);
            } else if setup.id == X86Insn::X86_INS_MOV as i64 {
                size = setup.op_str.strip_prefix("ax, ").and_then(immediate);
            }
        }
    }
    let param_bytes = insns.iter().rev().find(|insn| {
        (insn.id == X86Insn::X86_INS_RET as i64 && !has_pfx(&insn.raw, b"\xf2\xf3"))
            || (insn.id == X86Insn::X86_INS_RETF as i64 && !has_pfx(&insn.raw, b"\xf2"))
    }).and_then(|insn| immediate(&insn.op_str)).unwrap_or(0);
    ProcedureFrame {
        params: params.into_iter().rev().collect(),
        locals: locals.into_iter().rev().collect(),
        size, param_bytes,
    }
}

fn contiguous(insns: &[MInsn], start: i64, end: i64) -> bool {
    insns.first().is_some_and(|insn| insn.addr == start)
        && insns.last().is_some_and(|insn| insn.end() == end)
        && insns.windows(2).all(|pair| pair[0].end() == pair[1].addr)
}

pub fn span_uses_gplus(insns: &[MInsn]) -> bool {
    insns.first().is_some_and(|insn| insn.id == X86Insn::X86_INS_ENTER as i64)
        || insns.iter().rev().nth(1).is_some_and(|insn| insn.raw == [0xC9])
}

/// `split_span_shell_for` with the frames of TPC 7.0.
pub fn split_span_shell(insns: &[MInsn], start: i64, end: i64, system: Option<i64>) -> Option<SpanShell> {
    split_span_shell_for(insns, start, end, system, CompilerProfile::TP70)
}

/// Recognize the compiler's near or far procedure frame.
pub fn split_span_shell_for(
    insns: &[MInsn], start: i64, end: i64, system: Option<i64>, profile: CompilerProfile,
) -> Option<SpanShell> {
    if insns.len() < 3 || !contiguous(insns, start, end) {
        return None;
    }
    let word = |lo, hi| i64::from(u16::from_le_bytes([lo, hi]));
    let enter = match insns[0].raw.as_slice() {
        [_, lo, hi, 0] if insns[0].id == X86Insn::X86_INS_ENTER as i64 => Some(word(*lo, *hi)),
        _ => None,
    };
    if enter.is_none() && (insns[0].raw != [0x55] || insns[1].raw != [0x89, 0xE5]) {
        return None;
    }
    let mut pos = if enter.is_some() { 1 } else { 2 };
    let mut check_offset = None;
    let mut checked_size = None;
    if enter.is_none() {
        if let Some(call) = insns.get(pos + 1).filter(|call| call.raw.len() == 5) {
            if let Some((paragraph, offset)) = call.far_call {
                if Some(paragraph) == system {
                    checked_size = match insns[pos].raw.as_slice() {
                        [0x31, 0xC0] => Some(0),
                        [0xB8, lo, hi] => Some(word(*lo, *hi)),
                        _ => None,
                    };
                    if checked_size.is_some() {
                        check_offset = Some(offset);
                        pos += 2;
                    }
                }
            }
        }
    }
    let address = |index| insns.get(index).map_or(end, |insn: &MInsn| insn.addr);
    let check_end = address(pos);
    let mut local_bytes = enter.unwrap_or(0);
    if enter.is_none() {
        let size = insns.get(pos).and_then(|insn| match insn.raw.as_slice() {
            [0x81, 0xEC, lo, hi] => Some(word(*lo, *hi)),
            [0x83, 0xEC, width] => Some(i64::from(*width)),
            _ => None,
        });
        if let Some(size) = size {
            local_bytes = size;
            pos += 1;
        }
    }
    let local_end = address(pos);
    if checked_size.is_some_and(|size| size != local_bytes) || insns.len() - pos < 2 {
        return None;
    }
    let (return_bytes, far) = match insns.last()?.raw.as_slice() {
        [0xCB] => (0, true),
        [0xC3] => (0, false),
        [0xCA, lo, hi] => (word(*lo, *hi), true),
        [0xC2, lo, hi] => (word(*lo, *hi), false),
        _ => return None,
    };
    let n = insns.len();
    let epilogue = match insns[n - 2].raw.as_slice() {
        [0xC9] => insns[n - 2].addr,
        [0x5D] => {
            let restore = pos <= n - 3 && insns[n - 3].raw == [0x89, 0xEC];
            // Without locals, TPC restores SP only if the body moved it, as
            // the copy of an open array does. The body then keeps the MOV.
            let moved = || insns[pos..n - 3].iter().any(|insn| matches!(insn.raw.as_slice(), [0x29, 0xCC] | [0x2B, 0xE1]));
            let framed = match profile.stack_restore {
                StackRestore::Always => true,
                StackRestore::WithLocals => local_bytes != 0,
            };
            if restore != framed && !(restore && moved()) {
                return None;
            }
            insns[n - 2 - usize::from(restore && framed)].addr
        }
        _ => return None,
    };
    (local_end <= epilogue).then_some(SpanShell {
        check_end, local_end, epilogue, check_offset, local_bytes, return_bytes, far,
    })
}

/// Return the retained body range for an assembler or interrupt shell.
pub fn special_span_shell(
    insns: &[MInsn], start: i64, end: i64, data_paragraph: i64,
) -> Option<(&'static str, Range<usize>)> {
    const RAW_HEAD: &[&str] = &["pushf", "push ax", "push bx", "push cx", "push dx",
        "push si", "push di", "push ds", "push es"];
    const RAW_TAIL: &[&str] = &["pop es", "pop ds", "pop di", "pop si", "pop dx", "pop cx",
        "pop bx", "pop ax", "popf", "ret"];
    const INT_HEAD: &[&str] = &["push ax", "push bx", "push cx", "push dx", "push si",
        "push di", "push ds", "push es", "push bp", "mov bp, sp"];
    const INT_TAIL: &[&str] = &["leave", "pop es", "pop ds", "pop di", "pop si", "pop dx",
        "pop cx", "pop bx", "pop ax", "iret"];
    let fits = |head: &[&str], tail: &[&str]| insns.len() > head.len() + tail.len()
        && insns.iter().zip(head).all(|(insn, text)| insn.text() == *text)
        && insns.iter().rev().zip(tail.iter().rev()).all(|(insn, text)| insn.text() == *text);
    if !contiguous(insns, start, end) {
        return None;
    }
    if fits(RAW_HEAD, RAW_TAIL) {
        return Some(("assembler", 0..insns.len() - 1));
    }
    if !fits(INT_HEAD, INT_TAIL) {
        return None;
    }
    let mut lo = INT_HEAD.len();
    let hi = insns.len() - INT_TAIL.len();
    if hi - lo >= 3 {
        let load = &insns[lo];
        let ds = &insns[lo + 1];
        if let [0xB8, low, high] = load.raw.as_slice() {
            if load.id == X86Insn::X86_INS_MOV as i64 && load.reloc
                && i64::from(u16::from_le_bytes([*low, *high])) == data_paragraph
                && ds.raw == [0x8E, 0xD8] && !ds.reloc
            {
                lo += 2;
            }
        }
    }
    Some(("interrupt", lo..hi))
}

/// Return same-segment call targets, excluding repeat-prefixed forms.
pub fn near_call_targets(insns: &[MInsn]) -> Vec<i64> {
    insns.iter().filter(|insn| insn.id == X86Insn::X86_INS_CALL as i64 && !has_pfx(&insn.raw, b"\xf2"))
        .filter_map(|insn| insn.branch_target).collect()
}

/// Decide which private entries need forward declarations.
pub fn linked_public_entries(
    starts: &[i64], entries: &HashSet<i64>, calls: &IndexMap<i64, Vec<i64>>,
    init: Option<i64>, special: &HashSet<i64>, near: &HashSet<i64>,
) -> (HashSet<i64>, HashSet<i64>) {
    let order: HashMap<_, _> = starts.iter().enumerate().map(|(index, &start)| (start, index)).collect();
    let mut publics = entries.clone();
    let mut forwards = HashSet::new();
    for (start, targets) in calls {
        let Some(&position) = order.get(start) else { continue };
        for &target in targets {
            if Some(target) == init || entries.contains(&target)
                || order.get(&target).is_none_or(|&index| index <= position)
            {
                continue;
            }
            publics.insert(target);
            if near.contains(&target) && !special.contains(&target) {
                forwards.insert(target);
            }
        }
    }
    if let Some(init) = init {
        publics.remove(&init);
    }
    (publics, forwards)
}

fn hex_operand(operand: &str) -> Option<i64> {
    let digits = operand.strip_prefix("0x")?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    i64::from_str_radix(digits, 16).ok()
}

/// Gather absolute addresses and far string-pointer loads from framed code.
pub fn string_references(insns: &[MInsn]) -> (HashSet<i64>, HashSet<i64>) {
    let mut direct = HashSet::new();
    let mut anchored = HashSet::new();
    for insn in insns.iter().filter(|insn| insn.far_call.is_none()) {
        for operand in insn.op_str.split(", ") {
            let candidate = if let Some((_, inner)) = operand.split_once('[') {
                inner.rsplit_once(']').map(|(inner, _)| inner)
            } else {
                Some(operand)
            };
            direct.extend(candidate.and_then(hex_operand));
        }
    }
    for triple in insns.windows(3) {
        let [load, segment, offset] = triple else { unreachable!() };
        if !matches!(load.id, id if id == X86Insn::X86_INS_MOV as i64 || id == X86Insn::X86_INS_LEA as i64)
            || segment.mnemonic != "push" || segment.op_str != "cs" || offset.mnemonic != "push"
        {
            continue;
        }
        let Some((register, source)) = load.op_str.split_once(", ") else { continue };
        if !matches!(register, "di" | "si" | "bx") || offset.op_str != register {
            continue;
        }
        let address = if !source.is_empty() && source.bytes().all(|byte| byte.is_ascii_digit()) {
            source.parse().ok()
        } else if source.bytes().all(|byte| !byte.is_ascii_uppercase()) {
            hex_operand(source)
        } else {
            None
        };
        anchored.extend(address);
    }
    (direct, anchored)
}

pub fn string_kind(offset: i64, text: &[u8], references: &HashSet<i64>) -> &'static str {
    if references.contains(&offset) {
        return "code-referenced Pascal short string";
    }
    let printable = text.iter().filter(|&&byte| (0x20..=0x7E).contains(&byte)).count();
    if text.len() == 1 || text.iter().any(|&byte| byte < 0x20 || byte == 0x7F)
        || printable * 5 < text.len() * 4
    {
        "possible Pascal short string"
    } else {
        "Pascal short string"
    }
}

pub type StringRuns = Vec<(i64, Vec<(i64, Vec<u8>)>)>;

/// Select nonoverlapping short-string runs using code and reference evidence.
pub fn pascal_string_runs(
    data: &[u8], blocked: &HashSet<i64>, preferred: &HashSet<i64>, anchored: &HashSet<i64>,
) -> StringRuns {
    #[derive(Clone, Copy, Default)]
    struct Chain { end: usize, count: usize, preferred: usize, printable: bool }

    let len = data.len();
    let mut boundaries = vec![0; len + 1];
    for &offset in blocked {
        if (0..len as i64).contains(&offset) {
            boundaries[offset as usize + 1] = 1;
        }
    }
    for index in 0..len {
        boundaries[index + 1] += boundaries[index];
    }
    let mut chains = vec![Chain::default(); len + 1];
    for start in (0..len).rev() {
        let width = usize::from(data[start]);
        let end = start + width + 1;
        if width == 0 || end > len || boundaries[end] != boundaries[start] {
            continue;
        }
        let text = &data[start + 1..end];
        if text.contains(&0) {
            continue;
        }
        let next = chains[end];
        chains[start] = Chain {
            end: if next.count == 0 { end } else { next.end },
            count: next.count + 1,
            preferred: next.preferred + usize::from(preferred.contains(&(start as i64))),
            printable: text.iter().all(|byte| (0x20..=0x7E).contains(byte))
                && (next.count == 0 || next.printable),
        };
    }
    let qualifies = |start: usize, chain: Chain| {
        chain.count >= 2 && (chain.end - start >= 20 || chain.printable)
            || chain.count == 1 && (data[start] >= 12
                || start == 0 && (data[start] >= 4 || chain.end == len))
    };
    let mut candidates: Vec<_> = (0..len).filter_map(|start| {
        let chain = chains[start];
        qualifies(start, chain).then_some((start, chain))
    }).collect();
    let mut selected: Vec<(usize, usize)> = Vec::new();
    let mut select = |candidates: &mut Vec<(usize, Chain)>| {
        use std::cmp::Reverse;
        candidates.sort_by_key(|&(start, chain)| {
            (Reverse(chain.preferred), Reverse(chain.count), Reverse(chain.end - start), start)
        });
        for &(start, Chain { end, .. }) in candidates.iter() {
            if !selected.iter().any(|&(lo, hi)| start < hi && lo < end) {
                selected.push((start, end));
            }
        }
    };
    select(&mut candidates);
    candidates.clear();
    candidates.extend(anchored.iter().filter_map(|&offset| {
        let start = usize::try_from(offset).ok().filter(|&start| start < len)?;
        let chain = chains[start];
        if data[start] == 0 && boundaries[start] == boundaries[start + 1] {
            Some((start, Chain { end: start + 1, count: 1, ..Chain::default() }))
        } else if chain.count != 0 && !qualifies(start, chain) {
            Some((start, chain))
        } else {
            None
        }
    }));
    select(&mut candidates);
    selected.sort_unstable();
    selected.into_iter().map(|(start, end)| {
        let mut strings = Vec::new();
        let mut position = start;
        while position < end {
            let next = position + usize::from(data[position]) + 1;
            strings.push((position as i64, data[position + 1..next].to_vec()));
            position = next;
        }
        (start as i64, strings)
    }).collect()
}

pub fn tile_referenced_strings(
    segment: &[u8], lo: i64, hi: i64, blocked: &HashSet<i64>, references: &HashSet<i64>,
) -> Option<Vec<(i64, Vec<u8>)>> {
    let mut records = Vec::new();
    let mut offset = lo;
    while offset < hi {
        let width = i64::from(*segment.get(offset as usize)?);
        let end = offset + width + 1;
        if end > hi || !references.contains(&offset) || (offset..end).any(|i| blocked.contains(&i)) {
            return Some(Vec::new());
        }
        let bytes = &segment[(offset as usize + 1)..(end as usize).min(segment.len())];
        if bytes.contains(&0) {
            return Some(Vec::new());
        }
        records.push((offset, bytes.to_vec()));
        offset = end;
    }
    Some(records)
}

pub enum PreEntryKind {
    Literal(Vec<u8>),
    Code(Vec<MInsn>),
    Relocations,
    Unclassified,
}

pub struct PreEntryRegion {
    pub start: i64,
    pub end: i64,
    pub kind: PreEntryKind,
}

pub struct PreEntryLayout {
    pub spans: Vec<(i64, i64)>,
    pub regions: Vec<PreEntryRegion>,
}

/// RET bytes that the compiler can regenerate at the end of a pre-entry piece.
pub fn pre_entry_return_width(
    data: &[u8], end: i64, references: &HashSet<i64>, parameter_ends: &HashSet<i64>,
) -> i64 {
    let Ok(limit) = usize::try_from(end) else { return 0 };
    let Some(prefix) = data.get(..limit) else { return 0 };
    let width = if parameter_ends.contains(&end)
        && prefix.len() >= 3 && prefix[prefix.len() - 3] == 0xC2
    {
        3
    } else if prefix.last() == Some(&0xC3) {
        1
    } else {
        0
    };
    if (end - width..end).any(|offset| references.contains(&offset)) {
        return 0;
    }
    width
}

impl PreEntryLayout {
    /// Separate the literals of main from the last procedure. TPC stores
    /// them between the two, and a code region can run on into them.
    pub fn claim_trailing_literals(&mut self, data: &[u8], relocs: &HashSet<i64>, references: &HashSet<i64>) {
        let Some(low) = self.spans.iter().map(|&(_, end)| end).max() else { return };
        let high = data.len() as i64;
        let records = tile_referenced_strings(data, low, high, relocs, references).unwrap_or_default();
        if records.is_empty() {
            return;
        }
        self.regions.retain(|region| region.start < low);
        if let Some(region) = self.regions.last_mut().filter(|region| region.end > low) {
            region.end = low;
            if let PreEntryKind::Code(code) = &mut region.kind {
                *code = disassemble_rs(&data[region.start as usize..low as usize], region.start, relocs);
            }
        }
        self.regions.extend(records.into_iter().map(|(start, bytes)| PreEntryRegion {
            start, end: start + 1 + bytes.len() as i64, kind: PreEntryKind::Literal(bytes),
        }));
    }

    /// Keep each span with its preceding literal pool and cut on regenerable returns.
    pub fn piece_bounds(
        &self, data: &[u8], references: &HashSet<i64>, parameter_ends: &HashSet<i64>,
    ) -> Vec<(i64, i64)> {
        let total = data.len() as i64;
        if self.spans.is_empty() {
            let code: Vec<_> = self.regions.iter().filter_map(|region| match &region.kind {
                PreEntryKind::Code(instructions) => Some(instructions.as_slice()),
                _ => None,
            }).flatten().cloned().collect();
            return chunk_bounds(data, &code, 0, total);
        }
        let mut bounds = Vec::new();
        let mut piece_start = 0;
        let mut span_end = 0;
        for &(start, end) in &self.spans {
            if start < span_end {
                continue;
            }
            span_end = end;
            if end < total && pre_entry_return_width(data, end, references, parameter_ends) != 0 {
                bounds.push((piece_start, end));
                piece_start = end;
            }
        }
        bounds.push((piece_start, total));
        bounds
    }

    /// Gather only the instructions supported by a located procedure frame.
    pub fn verified_instructions(&self) -> impl Iterator<Item = &MInsn> {
        self.regions.iter().filter_map(|region| {
            if let PreEntryKind::Code(instructions) = &region.kind { Some(instructions) } else { None }
        }).flatten().filter(|insn| {
            self.spans.iter().any(|&(start, end)| (start..end).contains(&insn.addr))
        })
    }

    /// Raw data can be split at any site; code labels need an instruction boundary.
    pub fn label_placeable(&self, offset: i64) -> bool {
        self.regions.iter().find(|region| (region.start..region.end).contains(&offset))
            .is_some_and(|region| match &region.kind {
                PreEntryKind::Code(instructions) =>
                    instructions.binary_search_by_key(&offset, |insn| insn.addr).is_ok(),
                _ => true,
            })
    }
}

/// Identify pooled literals and verified code in the bytes before the EXE entry.
pub fn pre_entry_layout(data: &[u8], relocs: &HashSet<i64>) -> PreEntryLayout {
    let spans = procedure_spans(data, 0x10000);
    let mut claimed = relocs.clone();
    for &(start, end) in &spans {
        claimed.extend(start..end);
    }
    let whole = disassemble_rs(data, 0, relocs);
    let preferred = whole.windows(2).filter_map(|pair| {
        let [0xBF, lo, hi] = pair[0].raw.as_slice() else { return None };
        (pair[0].id == X86Insn::X86_INS_MOV as i64 && !pair[0].reloc
            && pair[1].id == X86Insn::X86_INS_PUSH as i64)
            .then_some(i64::from(u16::from_le_bytes([*lo, *hi])))
    }).collect();
    let mut anchored = HashSet::new();
    let mut previous = 0;
    for &(start, end) in &spans {
        let mut cursor = previous;
        let mut offsets = Vec::new();
        while cursor < start {
            offsets.push(cursor);
            cursor += 1 + i64::from(data[cursor as usize]);
        }
        if cursor == start {
            anchored.extend(offsets);
        }
        previous = previous.max(end);
    }
    let classify_gap = |start: i64, end: i64| {
        let fixes = relocs.iter().filter(|&&offset| start <= offset && offset < end - 1).count() as i64;
        let coverage: i64 = spans.iter()
            .map(|&(lo, hi)| (end.min(hi) - start.max(lo)).max(0)).sum();
        let kind = if fixes * 2 >= end - start {
            PreEntryKind::Relocations
        } else if coverage * 2 >= end - start {
            PreEntryKind::Code(disassemble_rs(&data[start as usize..end as usize], start, relocs))
        } else {
            PreEntryKind::Unclassified
        };
        PreEntryRegion { start, end, kind }
    };
    let mut regions = Vec::new();
    let mut position = 0;
    for (start, strings) in pascal_string_runs(data, &claimed, &preferred, &anchored) {
        if position < start {
            regions.push(classify_gap(position, start));
        }
        for (start, bytes) in strings {
            let end = start + 1 + bytes.len() as i64;
            regions.push(PreEntryRegion { start, end, kind: PreEntryKind::Literal(bytes) });
            position = end;
        }
    }
    if position < data.len() as i64 {
        regions.push(classify_gap(position, data.len() as i64));
    }
    PreEntryLayout { spans, regions }
}

pub struct LinkedString {
    pub offset: i64,
    pub bytes: Vec<u8>,
    pub kind: &'static str,
    pub run: i64,
    pub code_overlap: bool,
    pub ambiguous_overlap: bool,
}

impl LinkedString {
    pub(crate) fn annotate_overlap(&mut self, code: &HashSet<i64>, ambiguous: &HashSet<i64>) {
        let offsets = self.offset..self.offset + self.bytes.len() as i64 + 1;
        self.code_overlap = offsets.clone().any(|offset| code.contains(&offset));
        self.ambiguous_overlap = offsets.into_iter().any(|offset| ambiguous.contains(&offset));
    }
}

/// Return linked strings with the optional unit-reachability annotations.
pub fn linked_strings_with_reachability(
    exe: &Mz, paragraph: i64, reachability: Option<&crate::reachability::UnitReachability>,
) -> Result<(i64, Vec<LinkedString>), String> {
    let (size, mut records) = linked_strings(exe, paragraph).ok_or_else(|| {
        let sign = if paragraph < 0 { "-" } else { "" };
        format!("paragraph {sign}{:#x} starts no segment", paragraph.unsigned_abs())
    })?;
    if let Some(trace) = reachability {
        if trace.paragraph != paragraph || trace.size != size {
            return Err("unit reachability does not match the requested segment".into());
        }
        for record in &mut records {
            record.annotate_overlap(&trace.code_offsets, &trace.ambiguous_offsets);
        }
    }
    Ok((size, records))
}

/// Scan a linked unit's framed code gaps for short strings.
pub fn linked_strings(exe: &Mz, paragraph: i64) -> Option<(i64, Vec<LinkedString>)> {
    let end = exe.relocation_segment_ranges().into_iter()
        .find_map(|(start, end)| (start == paragraph).then_some(end))?;
    let segment = exe.image.get(paragraph as usize * 16..(end as usize * 16).min(exe.image.len()))
        .unwrap_or_default();
    let size = segment.len() as i64;
    let spans = procedure_spans(segment, 0x10000);
    let relocs: HashSet<_> = exe.relocs.iter().filter_map(|&(holder, offset)| {
        (holder == paragraph && offset + 2 <= size).then_some(offset)
    }).collect();
    let mut blocked: HashSet<_> = spans.iter().flat_map(|&(start, end)| start..end).collect();
    for &offset in &relocs {
        blocked.extend((offset - 1).max(0)..offset + 2);
    }
    let mut insns = Vec::new();
    for &(start, end) in &spans {
        insns.extend(disassemble_rs(&segment[start as usize..end as usize], start, &relocs));
    }
    let (references, anchored) = string_references(&insns);
    let make = |offset, bytes: Vec<u8>, run| LinkedString {
        offset, kind: string_kind(offset, &bytes, &references), bytes, run,
        code_overlap: false, ambiguous_overlap: false,
    };
    let mut records = Vec::new();
    for (run, strings) in pascal_string_runs(segment, &blocked, &references, &anchored) {
        records.extend(strings.into_iter().map(|(offset, bytes)| make(offset, bytes, run)));
    }
    let mut taken: Vec<_> = records.iter()
        .map(|record| (record.offset, record.offset + record.bytes.len() as i64 + 1)).collect();
    taken.sort_unstable();
    let mut tile = |lo, hi| {
        if let Some(strings) = tile_referenced_strings(segment, lo, hi, &blocked, &references) {
            records.extend(strings.into_iter().map(|(offset, bytes)| make(offset, bytes, lo)));
        }
    };
    let mut previous = 0;
    for (start, stop) in spans {
        if start < previous {
            continue;
        }
        let mut cursor = previous;
        previous = stop;
        for &(lo, hi) in &taken {
            if hi <= cursor || lo >= start {
                continue;
            }
            if lo > cursor {
                tile(cursor, lo);
            }
            cursor = cursor.max(hi);
        }
        if cursor < start {
            tile(cursor, start);
        }
    }
    records.sort_by_key(|record| record.offset);
    Some((size, records))
}

pub struct LinkedUnit {
    pub code: LinkedCode,
    pub init: Option<i64>,
}

pub struct LinkedUnitPlan {
    pub code: LinkedCode,
    /// The startup entry that may become the initialization section.
    pub init: Option<i64>,
    /// The entry called during startup, even if other code calls it too.
    pub startup: Option<i64>,
    pub starts: Vec<i64>,
    pub entries: IndexMap<i64, String>,
    pub records: Vec<LinkedString>,
    pub constants: BTreeMap<i64, crate::pool_constants::PoolConstant>,
    pub run_ranges: Vec<(i64, i64)>,
    pub system: i64,
    pub helpers: IndexMap<i64, crate::helpers::HelperShape>,
    pub relocations: HashSet<i64>,
    /// Assembler procedures without any shell but the return.
    pub bare: HashSet<i64>,
    pub profile: CompilerProfile,
    pub coprocessor: bool,
}

#[derive(Clone)]
pub struct LinkedProcedureBody {
    pub start: i64,
    pub end: i64,
    pub body_start: i64,
    pub body_end: i64,
    pub instructions: Vec<MInsn>,
    pub sub_sp: i64,
    pub return_bytes: i64,
    pub far: bool,
    pub stack_check: bool,
    pub needs_recovery: bool,
    pub special: Option<&'static str>,
}

#[derive(Clone)]
pub struct LinkedUnitBodies {
    pub gplus: bool,
    pub procedures: Vec<LinkedProcedureBody>,
}

/// Recover each planned callee's stack slots from the available caller streams.
pub fn recover_linked_body_parameters(
    plan: &LinkedUnitPlan,
    bodies: &LinkedUnitBodies,
    maps: &crate::s3::PopsMaps,
    sibling_streams: &[(String, Vec<MInsn>)],
    variables: &IndexMap<i64, (String, String)>,
) -> IndexMap<i64, Vec<crate::model::ParamSlotMirror>> {
    let globals: HashSet<_> = variables.iter()
        .filter_map(|(&address, (_, kind))| (kind == "longint").then_some(address)).collect();
    let mut caller_shapes = HashMap::new();
    if bodies.procedures.iter().any(|body| body.needs_recovery) {
        let routines = bodies.procedures.iter()
            .map(|body| (body.start, body.instructions.clone())).collect();
        let returns = bodies.procedures.iter().map(|body| (body.start, body.return_bytes)).collect();
        let far = bodies.procedures.iter().map(|body| (body.start, body.far)).collect();
        let streams: Vec<_> = bodies.procedures.iter()
            .map(|body| ("unit".into(), body.instructions.clone()))
            .chain(sibling_streams.iter().cloned()).collect();
        caller_shapes = crate::s3::typed_unit_caller_shapes(
            maps.paragraph, &routines, &returns, &far, &streams, maps, &globals,
        );
    }
    let no_globals = HashSet::new();
    let helpers = plan.helpers.iter().map(|(&offset, helper)| (offset, helper.name.clone())).collect();
    bodies.procedures.iter().filter_map(|body| {
        if !body.needs_recovery {
            return Some((body.start, Vec::new()));
        }
        let (pushes, shapes) = caller_shapes.remove(&body.start).unwrap_or_default();
        let long_globals = if body.return_bytes >= 4 { &globals } else { &no_globals };
        crate::param_recovery::recover_parameters(
            &body.instructions, body.return_bytes, body.far, &pushes, long_globals, &helpers, &shapes,
        ).ok().map(|(mut slots, _)| {
            if plan.profile.copies_strings_by_call {
                crate::param_recovery::type_copied_strings(&body.instructions, &mut slots);
            }
            slots
        })
            .or_else(|| object_helper_frame(body, &pushes, &helpers))
            .map(|slots| (body.start, slots))
    }).collect()
}

/// A destructor without parameters leaves its frame to the System helper,
/// which reads Self at [bp+6] and the flag word at [bp+0Ah].
/// Only the method table calls it.
fn object_helper_frame(
    body: &LinkedProcedureBody, pushes: &[i64], helpers: &HashMap<i64, String>,
) -> Option<Vec<crate::model::ParamSlotMirror>> {
    if !crate::config::active().layout_flags().runtime_evidence || !body.far || body.return_bytes != 6
        || pushes.iter().any(|&total| total != 6)
        || !crate::param_recovery::access_inventory(&body.instructions).keys().all(|&offset| offset < 0)
        || !body.instructions.iter().any(|insn| insn.far_call.is_some_and(|(_, offset)| {
            helpers.get(&offset).is_some_and(|name| name == "obj_dtor")
        }))
    {
        return None;
    }
    let slot = |offset, size, typename: &str| crate::model::ParamSlotMirror {
        offset, size, is_var: false, typename: typename.into(), capacity: None, is_link: false, is_result: false,
    };
    Some(vec![slot(10, 2, "Word"), slot(6, 4, "Pointer")])
}

/// A Word value parameter that is loaded into a register and compared with
/// a signed jump is an Integer: TPC compares a Word with an Integer as two
/// LongInts, so a 16-bit compare with a signed jump has two Integers.
pub(crate) fn sign_compared_parameters(
    bodies: &LinkedUnitBodies, slots: &mut IndexMap<i64, Vec<crate::model::ParamSlotMirror>>,
) {
    let signed = |insn: &MInsn| matches!(insn.mnemonic.as_str(), "jg" | "jge" | "jl" | "jle");
    for body in &bodies.procedures {
        let Some(slots) = slots.get_mut(&body.start) else { continue };
        for window in body.instructions.windows(3) {
            let [load, compare, jump] = window else { continue };
            let [0x8B, modrm, disp] = load.raw.as_slice() else { continue };
            if load.reloc || modrm & 0xC7 != 0x46 || compare.id != X86Insn::X86_INS_CMP as i64 || !signed(jump) {
                continue;
            }
            let register = load.op_str.split(',').next().unwrap_or_default();
            if !compare.op_str.starts_with(&format!("{register},")) {
                continue;
            }
            let offset = i64::from(*disp as i8);
            if let Some(slot) = slots.iter_mut().find(|slot| {
                slot.offset == offset && !slot.is_var && !slot.is_link && !slot.is_result && slot.typename == "Word"
            }) {
                slot.typename = "Integer".into();
            }
        }
    }
}

enum UnitBodyShell {
    Frame(SpanShell),
    Special(&'static str, Range<usize>),
}

/// Decode procedure bodies and require a consistent compiler frame directive.
pub fn plan_linked_bodies(
    segment: &[u8], plan: &LinkedUnitPlan, data_paragraph: i64,
) -> Result<LinkedUnitBodies, (i64, &'static str)> {
    let mut declined = DeclinedSpans::new();
    let bodies = plan_unit_spans(segment, plan, data_paragraph, &mut declined)?;
    if let Some((&start, &(gate, _))) = declined.first_key_value() {
        return Err((start, gate));
    }
    Ok(bodies)
}

/// Keep failed shells out of frame and caller inference. Their original
/// instructions are only used in the audit copy of an object-backed unit.
pub(crate) type DeclinedSpans = BTreeMap<i64, (&'static str, Vec<MInsn>)>;

pub(crate) fn plan_unit_spans(
    segment: &[u8], plan: &LinkedUnitPlan, data_paragraph: i64, declined: &mut DeclinedSpans,
) -> Result<LinkedUnitBodies, (i64, &'static str)> {
    let tail = plan.code.spans.last().map_or(0, |span| span.1);
    if segment.get(tail as usize..).is_some_and(|bytes| bytes.iter().any(|&byte| byte != 0)) {
        return Err((tail, "tail"));
    }
    let mut checks = HashSet::new();
    let mut voters = 0usize;
    let mut gplus_votes = 0usize;
    let mut decoded = Vec::with_capacity(plan.code.spans.len());
    for &(start, end) in &plan.code.spans {
        let bytes = segment.get(start as usize..end as usize).ok_or((start, "shell"))?;
        let insns = plan.profile.decode_span(bytes, start, &plan.relocations, plan.coprocessor);
        let gplus = span_uses_gplus(&insns);
        let shell = if plan.bare.contains(&start) {
            UnitBodyShell::Special("assembler", 0..insns.len() - 1)
        } else if let Some(shell) = split_span_shell_for(&insns, start, end, Some(plan.system), plan.profile) {
            checks.extend(shell.check_offset);
            UnitBodyShell::Frame(shell)
        } else if let Some((kind, body)) = special_span_shell(&insns, start, end, data_paragraph) {
            UnitBodyShell::Special(kind, body)
        } else {
            declined.insert(start, ("shell", insns));
            continue;
        };
        if !matches!(shell, UnitBodyShell::Special("assembler", _)) {
            voters += 1;
            gplus_votes += usize::from(gplus);
        }
        decoded.push((start, end, insns, gplus, shell));
    }
    let check = (checks.len() == 1).then(|| checks.into_iter().next()).flatten();
    let unit_gplus = voters != 0 && gplus_votes >= voters.div_ceil(2);
    let mut procedures = Vec::with_capacity(decoded.len());
    for (start, end, insns, gplus, shell) in decoded {
        match shell {
            UnitBodyShell::Frame(shell) => {
                if gplus != unit_gplus {
                    declined.insert(start, ("g-mixed", insns));
                    continue;
                }
                let stack_check = check.is_some() && shell.check_offset == check;
                let Some(body) = span_middle(&insns, start, &shell, stack_check) else {
                    declined.insert(start, ("empty", insns));
                    continue;
                };
                let instructions = body.indices.into_iter().map(|index| insns[index].clone()).collect();
                procedures.push(LinkedProcedureBody {
                    start, end, body_start: body.start, body_end: body.end, instructions,
                    sub_sp: shell.local_bytes, return_bytes: shell.return_bytes, far: shell.far,
                    stack_check, needs_recovery: body.needs_recovery, special: None,
                });
            }
            UnitBodyShell::Special(kind, range) => {
                let instructions = insns[range].to_vec();
                let body_start = instructions.first().ok_or((start, "shell"))?.addr;
                let body_end = instructions.last().unwrap().end();
                procedures.push(LinkedProcedureBody {
                    start, end, body_start, body_end, instructions, sub_sp: 0, return_bytes: 0,
                    far: false, stack_check: false, needs_recovery: false, special: Some(kind),
                });
            }
        }
    }
    Ok(LinkedUnitBodies { gplus: unit_gplus, procedures })
}

/// Prepare the shared code ranges and symbol evidence for linked-unit conversion.
pub fn plan_linked_unit(
    exe: &Mz,
    paragraph: i64,
    entries: IndexMap<i64, String>,
    extra_entries: std::collections::BTreeMap<i64, String>,
) -> Result<LinkedUnitPlan, &'static str> {
    let (plan, referenced_init) = plan_linked_candidate(exe, paragraph, entries, extra_entries)?;
    if referenced_init {
        return Err("init-call");
    }
    Ok(plan)
}

/// A separate reference to the startup entry precludes rewriting it as
/// an initialization section, but not recovering the other interfaces.
pub(crate) fn plan_linked_candidate(
    exe: &Mz, paragraph: i64, entries: IndexMap<i64, String>, extra_entries: BTreeMap<i64, String>,
) -> Result<(LinkedUnitPlan, bool), &'static str> {
    let code = analyse_linked_code(exe, paragraph).ok_or("bounds")?;
    let main = decode_main(exe);
    let init = unit_init_entries(&main.instructions).get(&paragraph).copied();
    let referenced_init = init.is_some_and(|init| {
        let startup_end = split_main(&main.instructions, true).and_then(|split| {
            main.instructions.get(split.body.start).map(|insn| insn.addr)
        }).unwrap_or(0);
        exe.relocs.iter().any(|&(holder, offset)| {
            let site = holder * 16 + offset;
            if site < 3 {
                return false;
            }
            let site = site as usize;
            exe.image.get(site..site + 2) == Some(&(paragraph as u16).to_le_bytes())
                && exe.image.get(site - 2..site) == Some(&(init as u16).to_le_bytes())
                && (holder != exe.cs || !(exe.ip..startup_end).contains(&(offset - 3))
                    || exe.image[site - 3] != 0x9A)
        })
    });
    let (starts, entries) = linked_entries(&code.spans, init, entries, extra_entries)
        .map_err(|gate| match gate {
            EntryGate::NoSpans => "no-spans",
            EntryGate::Unsorted => "unsorted",
            EntryGate::Entries => "entries",
        })?;
    let system = main.system_segment.ok_or("version")?;
    let system_end = exe.relocation_segment_ranges().into_iter()
        .find_map(|(start, end)| (start == system).then_some(end)).ok_or("bounds")?;
    let system_code = exe.image.get(system as usize * 16..(system_end as usize * 16).min(exe.image.len()))
        .ok_or("bounds")?;
    let helpers = crate::helpers::runtime_shape_offsets(system_code);
    let relocations: HashSet<i64> = exe.relocs.iter().filter_map(|&(segment, offset)| {
        (segment == paragraph).then_some(offset)
    }).collect();
    let (_, records) = linked_strings(exe, paragraph).ok_or("bounds")?;
    let sizes: Vec<_> = records.iter().map(|record| (record.offset, record.bytes.len() as i64)).collect();
    let mut constants = BTreeMap::new();
    let mut records = records;
    let run_ranges = tiled_literal_ranges(&code.spans, &sizes).or_else(|| {
        // Range bounds and sets lie between the strings.
        let segment = exe.image.get(paragraph as usize * 16..)
            .filter(|_| crate::config::active().layout_flags().runtime_evidence)?;
        let segment = segment.get(..code.size as usize)?;
        let tiled = crate::main_procedures::tile_gaps(segment, &code.spans, &relocations, system).ok()?;
        (records, constants) = (tiled.0, tiled.1);
        Some(tiled.2)
    }).ok_or("tiling")?;
    let startup = init;
    let init = init.filter(|_| !referenced_init);
    Ok((LinkedUnitPlan { code, init, startup, starts, entries, records, constants, run_ranges, system, helpers, relocations,
        bare: HashSet::new(), profile: exe.profile, coprocessor: exe.coprocessor() },
        referenced_init))
}

/// Analyse a linked unit using the same startup trace as the main segment.
pub fn analyse_linked_unit(exe: &Mz, paragraph: i64) -> Option<LinkedUnit> {
    let code = analyse_linked_code(exe, paragraph)?;
    let main = decode_main(exe);
    let init = unit_init_entries(&main.instructions).get(&paragraph).copied();
    Some(LinkedUnit { code, init })
}

/// Cover a relocation-delimited unit segment with framed spans and gaps.
pub fn analyse_linked_code(exe: &Mz, paragraph: i64) -> Option<LinkedCode> {
    let end = exe.relocation_segment_ranges().into_iter()
        .find_map(|(start, end)| (start == paragraph).then_some(end))?;
    let base = paragraph * 16;
    let size = (end - paragraph) * 16;
    let segment = exe.image.get(base as usize..(end as usize * 16).min(exe.image.len()))
        .unwrap_or_default();
    let relocs = exe.reloc_linear().into_iter().filter(|site| (base..base + size).contains(site))
        .map(|site| site - base).collect();
    let spans = located_spans(segment);
    let mut chunks = Vec::new();
    let mut previous = 0;
    for (start, stop) in spans.iter().copied().chain(std::iter::once((size, size))) {
        if start > previous {
            let lo = (previous as usize).min(segment.len());
            let hi = (start as usize).min(segment.len());
            let insns = disassemble_rs(&segment[lo..hi], previous, &relocs);
            chunks.extend(chunk_bounds(segment, &insns, previous, start));
        }
        previous = previous.max(stop);
    }
    Some(LinkedCode { size, spans, chunks })
}

fn located_spans(segment: &[u8]) -> Vec<(i64, i64)> {
    let mut spans = Vec::new();
    for (start, stop) in procedure_spans(segment, 0x10000) {
        if spans.last().is_none_or(|&(_, end)| start >= end) {
            spans.push((start, stop));
        }
    }
    spans
}

fn tail_return_bytes(tail: &[u8]) -> Option<i64> {
    if matches!(tail.last(), Some(0xCB | 0xC3)) {
        return Some(0);
    }
    if let [.., 0xCA | 0xC2, lo, hi] = tail {
        return Some(i64::from(u16::from_le_bytes([*lo, *hi])));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::tail_return_bytes;

    #[test]
    fn tail_ret_parses_shell_tails() {
        assert_eq!(tail_return_bytes(b"\x5d\xcb"), Some(0));
        assert_eq!(tail_return_bytes(b"\x5d\xc3"), Some(0));
        assert_eq!(tail_return_bytes(b"\x5d\xca\x0c\x00"), Some(12));
        assert_eq!(tail_return_bytes(b"\x5d\xc2\x04\x00"), Some(4));
        assert_eq!(tail_return_bytes(b"\xe9\x10\x00"), None);
        assert_eq!(tail_return_bytes(b"\x5d\xe8\x10\x00"), None);
    }
}

fn span_returns(segment: &[u8], spans: Vec<(i64, i64)>) -> impl Iterator<Item = (i64, i64)> + '_ {
    spans.into_iter().filter_map(|(start, end)| {
        let end = end as usize;
        let tail = segment.get(end.saturating_sub(3)..end)?;
        Some((start, tail_return_bytes(tail)?))
    })
}

/// Return callee-cleanup byte counts from the linked unit spans.
pub fn unit_return_map(exe: &Mz, paragraphs: &[i64]) -> IndexMap<(i64, i64), i64> {
    let bounds: HashMap<_, _> = exe.relocation_segment_ranges().into_iter().collect();
    let mut result = IndexMap::new();
    for &paragraph in paragraphs {
        let Some(&end) = bounds.get(&paragraph) else { continue };
        let Some(segment) = exe.image.get(paragraph as usize * 16..(end as usize * 16).min(exe.image.len()))
        else {
            continue;
        };
        result.extend(span_returns(segment, located_spans(segment)).map(|(offset, bytes)| {
            ((paragraph, offset), bytes)
        }));
    }
    result
}

/// Return callee-cleanup byte counts for routines preceding the main entry.
pub fn pre_entry_return_map(code: &[u8]) -> IndexMap<i64, i64> {
    span_returns(code, procedure_spans(code, 0x10000)).collect()
}

pub fn clean_runs(dirty: &HashSet<i64>, size: i64) -> Vec<(i64, i64)> {
    let mut runs = Vec::new();
    let mut start = None;
    for offset in 0..=size {
        if !dirty.contains(&offset) {
            start.get_or_insert(offset);
        } else if let Some(begin) = start.take() {
            runs.push((begin, offset));
        }
    }
    if let Some(begin) = start {
        runs.push((begin, size));
    }
    runs
}

/// Match one initialized code window against a library, masking DOS relocations.
pub fn tpl_matches(
    segment: &[u8],
    base: i64,
    relocs: &HashSet<i64>,
    tpl: &[u8],
    max_windows: i64,
) -> bool {
    let end = segment.len().saturating_sub(TPL_WINDOW as usize);
    let mut tried = 0;
    for offset in (0..end).step_by(512) {
        if tried >= max_windows {
            break;
        }
        let window = &segment[offset..offset + TPL_WINDOW as usize];
        if window.iter().filter(|byte| (0x20..0x7f).contains(*byte)).count()
            > (TPL_WINDOW / 2) as usize
        {
            continue;
        }
        tried += 1;
        let lo = base.saturating_add(offset as i64);
        let hi = lo.saturating_add(TPL_WINDOW);
        let dirty = relocs.iter().filter(|&&reloc| lo <= reloc && reloc < hi)
            .flat_map(|&reloc| [reloc - lo, reloc - lo + 1])
            .collect();
        let key_run = clean_runs(&dirty, TPL_WINDOW).into_iter()
            .filter(|(start, end)| end - start >= TPL_KEY_MIN)
            .max_by_key(|&(start, end)| (end - start, std::cmp::Reverse(start)));
        let Some((start, stop)) = key_run else { continue };
        let key = &window[start as usize..stop as usize];
        let finder = memchr::memmem::Finder::new(key);
        let mut search = 0;
        while let Some(found) = tpl.get(search..).and_then(|tail| finder.find(tail)) {
            let found = found + search;
            search = found + 1;
            let Some(start) = found.checked_sub(start as usize) else { continue };
            if let Some(candidate) = tpl.get(start..start + TPL_WINDOW as usize) {
                if candidate.iter().zip(window).enumerate()
                    .all(|(i, (actual, expected))| actual == expected || dirty.contains(&(i as i64)))
                {
                    return true;
                }
            }
        }
    }
    false
}

pub struct MainCode {
    pub instructions: Vec<MInsn>,
    pub pre_entry: Vec<u8>,
    pub pre_entry_relocs: HashSet<i64>,
    pub system_segment: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SegmentKind {
    Main,
    Filler,
    System,
    Unit,
}

pub struct BundleLayout {
    pub data_paragraph: i64,
    pub units: IndexMap<i64, (String, String)>,
    pub bounds: IndexMap<i64, (i64, i64)>,
    pub extra_publics: IndexMap<i64, IndexMap<String, i64>>,
    pub hosts: IndexMap<i64, i64>,
    pub entries: IndexMap<i64, IndexMap<i64, String>>,
}

#[derive(Debug)]
pub enum EntryGate {
    NoSpans,
    Unsorted,
    Entries,
}

/// Admit entries only at span boundaries, including unambiguous extra publics.
pub fn linked_entries(
    spans: &[(i64, i64)],
    init: Option<i64>,
    mut entries: IndexMap<i64, String>,
    extra: std::collections::BTreeMap<i64, String>,
) -> Result<(Vec<i64>, IndexMap<i64, String>), EntryGate> {
    let starts: Vec<_> = spans.iter().map(|&(start, _)| start).collect();
    if starts.is_empty() {
        return Err(EntryGate::NoSpans);
    }
    if starts.windows(2).any(|pair| pair[0] > pair[1]) {
        return Err(EntryGate::Unsorted);
    }
    let mut names: HashSet<_> = entries.values().cloned().collect();
    for (offset, name) in extra {
        if starts.binary_search(&offset).is_ok() && names.insert(name.clone()) {
            entries.insert(offset, name);
        }
    }
    if (entries.is_empty() && init.is_none())
        || entries.keys().any(|offset| starts.binary_search(offset).is_err())
    {
        return Err(EntryGate::Entries);
    }
    Ok((starts, entries))
}

/// Require the string records to tile each leading and inter-span gap.
pub fn tiled_literal_ranges(
    spans: &[(i64, i64)],
    records: &[(i64, i64)],
) -> Option<Vec<(i64, i64)>> {
    let mut ranges = Vec::with_capacity(spans.len());
    let mut lo = 0;
    for &(hi, end) in spans {
        let mut cursor = lo;
        for &(offset, size) in records {
            if (lo..hi).contains(&offset) {
                if offset != cursor {
                    return None;
                }
                cursor = cursor.checked_add(size)?.checked_add(1)?;
            }
        }
        if cursor != hi {
            return None;
        }
        ranges.push((lo, hi));
        lo = end;
    }
    Some(ranges)
}

/// Select linked code ranges, merge fillers, and name observed far entries.
pub fn bundle_layout(
    exe: &Mz,
    kind: impl Fn(i64) -> Option<SegmentKind>,
) -> BundleLayout {
    let mut referenced = HashSet::new();
    let mut incoming = HashMap::<i64, BTreeSet<i64>>::new();
    let mut data_paragraph = 0;
    for &(paragraph, offset) in &exe.relocs {
        let site = (paragraph * 16 + offset) as usize;
        let Some(word) = exe.image.get(site..site + 2) else { continue };
        let target = i64::from(u16::from_le_bytes([word[0], word[1]]));
        data_paragraph = data_paragraph.max(target);
        if site >= 3 && exe.image[site - 3] == 0x9A {
            let entry = i64::from(u16::from_le_bytes([exe.image[site - 2], exe.image[site - 1]]));
            incoming.entry(target).or_default().insert(entry);
            referenced.insert(target);
        } else if target > exe.cs {
            referenced.insert(target);
        }
    }
    let mut layout = BundleLayout {
        data_paragraph,
        units: IndexMap::new(),
        bounds: IndexMap::new(),
        extra_publics: IndexMap::new(),
        hosts: IndexMap::new(),
        entries: IndexMap::new(),
    };
    for (paragraph, stop) in exe.relocation_segment_ranges() {
        if paragraph == exe.cs || !referenced.contains(&paragraph) {
            continue;
        }
        let filler = kind(paragraph) == Some(SegmentKind::Filler);
        if paragraph >= data_paragraph && !filler {
            continue;
        }
        let start = paragraph * 16;
        let end = (stop * 16).min(exe.image.len() as i64);
        let symbol = format!("TPDR{paragraph:04X}");
        if filler {
            if let Some((&host, (host_start, host_end))) = layout.bounds.last_mut() {
                *host_end = end;
                layout.extra_publics[&host].insert(symbol, start - *host_start);
                layout.hosts.insert(paragraph, host);
                continue;
            }
        }
        layout.units.insert(paragraph, (format!("TPD{paragraph:04X}"), symbol));
        layout.bounds.insert(paragraph, (start, end));
        layout.extra_publics.insert(paragraph, IndexMap::new());
    }
    for (&paragraph, &(start, end)) in &layout.bounds {
        if kind(paragraph) != Some(SegmentKind::Unit) {
            continue;
        }
        let Some(offsets) = incoming.get(&paragraph) else { continue };
        let entries: IndexMap<_, _> = offsets.iter().copied()
            .filter(|&offset| offset < end - start)
            .map(|offset| (offset, format!("P{offset:04X}")))
            .collect();
        if !entries.is_empty() {
            layout.extra_publics[&paragraph].extend(
                entries.iter().map(|(&offset, name)| (name.clone(), offset)),
            );
            layout.entries.insert(paragraph, entries);
        }
    }
    layout
}

#[derive(Debug)]
pub struct Segment {
    pub paragraph: i64,
    pub size: i64,
    pub kind: SegmentKind,
    pub ascii_share: usize,
    pub far_calls: usize,
    pub tpl_hit: Option<String>,
}

/// Classify the relocation-delimited segments of a Turbo Pascal 7 executable.
pub fn qualify_executable_segments(
    raw: &[u8], libraries: &IndexMap<String, Vec<u8>>,
) -> Result<Vec<Segment>, String> {
    let is_tp7 = crate::artifact::detect_default(raw).is_some_and(|artifact| {
        artifact.kind == "exe" && artifact.version.as_deref() == Some("7.0")
    });
    if !is_tp7 {
        return Err("segment qualification needs a TP 7.0 EXE".into());
    }
    let (exe, main) = analyse_main(raw, None)?;
    Ok(qualify_segments(&exe, main.system_segment, libraries))
}

pub fn qualify_segments(
    exe: &Mz,
    system_segment: Option<i64>,
    libraries: &IndexMap<String, Vec<u8>>,
) -> Vec<Segment> {
    let relocs = exe.reloc_linear();
    let no_relocs = HashSet::new();
    // Padding can be half of a short unit. A far call into it shows code.
    // An empty System range stays filler, which joins the object before it.
    let called: HashSet<i64> = relocs.iter().filter_map(|&at| {
        let word = exe.image.get(usize::try_from(at).ok()?..)?.get(..2)?;
        (exe.image[usize::try_from(at - 3).ok()?] == 0x9A).then(|| i64::from(u16::from_le_bytes([word[0], word[1]])))
    }).collect();
    exe.relocation_segment_ranges().into_iter().map(|(start, end)| {
        let base = start * 16;
        let size = (end - start) * 16;
        let lo = (base as usize).min(exe.image.len());
        let hi = ((base + size) as usize).min(exe.image.len()).max(lo);
        let code = &exe.image[lo..hi];
        let ascii = code.iter().filter(|byte| (0x20..0x7f).contains(*byte)).count();
        let far_calls = disassemble_rs(code, 0, &no_relocs).into_iter()
            .filter(|insn| insn.far_call.is_some()).count();
        let mut tpl_hit = None;
        let kind = if start == exe.cs {
            SegmentKind::Main
        } else if (system_segment == Some(start) || !called.contains(&start)) && !relocs.iter().any(|&offset| (base..base + size).contains(&offset))
            && code.iter().filter(|&&byte| byte == 0).count() * 2 >= code.len()
        {
            SegmentKind::Filler
        } else {
            tpl_hit = libraries.iter()
                .find(|(_, tpl)| tpl_matches(code, base, &relocs, tpl, 24))
                .map(|(version, _)| version.clone());
            if tpl_hit.is_some() || system_segment.is_some_and(|p| (start..end).contains(&p)) {
                SegmentKind::System
            } else {
                SegmentKind::Unit
            }
        };
        Segment {
            paragraph: start,
            size,
            kind,
            ascii_share: ascii * 100 / code.len().max(1),
            far_calls,
            tpl_hit,
        }
    }).collect()
}

/// Read the executable's main segment, optionally announcing the decode.
pub fn analyse_main(
    raw: &[u8], progress: Option<&mut dyn FnMut(&str)>,
) -> Result<(Mz, MainCode), String> {
    let mut exe = crate::mz::parse_mz_bytes(raw).map_err(|error| format!("invalid MZ executable: {error:?}"))?;
    exe.profile = CompilerProfile::detect(raw);
    if let Some(progress) = progress {
        progress("analyse: disassembling main code segment");
    }
    let main = decode_main(&exe);
    Ok((exe, main))
}

pub fn decode_main(exe: &Mz) -> MainCode {
    let (lo, hi) = main_segment(exe);
    let start = (lo as usize).min(exe.image.len());
    let end = (hi as usize).min(exe.image.len()).max(start);
    let segment = &exe.image[start..end];
    let relocs: HashSet<_> = exe.reloc_linear().into_iter()
        .filter(|&offset| (lo..hi).contains(&offset))
        .map(|offset| offset - lo)
        .collect();
    let nonzero_end = segment.iter().rposition(|&byte| byte != 0).map_or(0, |i| i + 1);
    let reloc_end = relocs.iter().max().map_or(0, |&offset| offset as usize + 2);
    let entry = (exe.ip as usize).min(segment.len());
    let used = nonzero_end.max(reloc_end).min(segment.len()).max(entry);
    let instructions = exe.decode(&segment[entry..used], exe.ip, &relocs);
    let system_segment = instructions.first().and_then(|insn| insn.far_call)
        .map(|(segment, _)| segment);
    MainCode {
        instructions,
        pre_entry: segment[..entry].to_vec(),
        pre_entry_relocs: relocs.into_iter().filter(|&offset| offset < exe.ip).collect(),
        system_segment,
    }
}

pub struct MainSplit {
    pub body: Range<usize>,
    pub stack_check: bool,
    pub g_plus: bool,
}

/// The instructions of a routine up to its first return.
pub(crate) fn routine_from(insns: &[MInsn]) -> &[MInsn] {
    let end = insns.iter().position(|insn| matches!(insn.raw.first(), Some(0xC2 | 0xC3 | 0xCA | 0xCB)));
    end.map_or(&[], |end| &insns[..=end])
}

fn far_reloc_call(insn: &MInsn) -> bool {
    insn.far_call.is_some() && insn.reloc && insn.id == X86Insn::X86_INS_LCALL as i64
}

/// Find the body between the compiler's startup and shutdown sequences.
/// A missing match leaves the complete instruction stream to the caller.
pub fn split_main(insns: &[MInsn], allow_stack_check: bool) -> Option<MainSplit> {
    let prologue = insns.iter().take_while(|insn| far_reloc_call(insn)).count();
    if prologue == 0 || insns.get(prologue)?.text() != "push bp"
        || insns.get(prologue + 1)?.text() != "mov bp, sp"
    {
        return None;
    }
    let mut start = prologue + 2;
    let stack_check = allow_stack_check
        && insns.get(start).is_some_and(|insn| insn.text() == "xor ax, ax")
        && insns.get(start + 1).is_some_and(far_reloc_call);
    if stack_check {
        start += 2;
    }
    let mut end = insns.len().checked_sub(3)?;
    if end < start || !far_reloc_call(insns.last()?) || insns[end + 1].text() != "xor ax, ax" {
        return None;
    }
    let g_plus = match insns[end].text().as_str() {
        "leave" => true,
        "pop bp" => {
            if end > start && insns[end - 1].text() == "mov sp, bp" {
                end -= 1;
            }
            false
        }
        _ => return None,
    };
    Some(MainSplit { body: start..end, stack_check, g_plus })
}

impl MainSplit {
    /// Move the frame allocation of the main block out of the body. TPC
    /// writes it again for the temporaries of the recovered statements.
    pub fn strip_frame(&mut self, insns: &[MInsn]) -> Option<i64> {
        let size = |insn: &MInsn, opcode: &[u8]| match insn.raw.strip_prefix(opcode)? {
            [low] => Some(i64::from(*low)),
            [low, high] => Some(i64::from(u16::from_le_bytes([*low, *high]))),
            _ => None,
        };
        let allocated = |insn: &MInsn| size(insn, &[0x81, 0xec]).or_else(|| size(insn, &[0x83, 0xec]));
        let body = insns.get(self.body.clone())?;
        if !self.stack_check {
            if let [load, check, allocate, ..] = body {
                if let Some(bytes) = size(load, &[0xb8]) {
                    if !load.reloc && far_reloc_call(check) && allocated(allocate) == Some(bytes) {
                        self.body.start += 3;
                        self.stack_check = true;
                        return Some(bytes);
                    }
                }
            }
            let bytes = allocated(body.first()?)?;
            self.body.start += 1;
            return Some(bytes);
        }
        None
    }
}

/// Collect the first pre-frame call to each unit from a recognized main.
pub fn unit_init_entries(insns: &[MInsn]) -> IndexMap<i64, i64> {
    let Some(split) = split_main(insns, true) else {
        return IndexMap::new();
    };
    let mut entries = IndexMap::new();
    for insn in &insns[..split.body.start] {
        if insn.text() == "push bp" || insn.id == X86Insn::X86_INS_ENTER as i64 {
            break;
        }
        if let Some((paragraph, offset)) = insn.far_call {
            entries.entry(paragraph).or_insert(offset);
        }
    }
    entries
}

pub struct ForgeAddresses {
    pub unit_paragraph: i64,
    pub system_paragraph: i64,
    pub data_paragraph: i64,
    pub variable_size: i64,
    pub data_size: i64,
    pub unit_init: Option<i64>,
    pub unit_proc: Option<i64>,
    pub system_init: i64,
    pub system_check: i64,
    pub system_halt: i64,
}

pub struct ForgeImage {
    pub image: Vec<u8>,
    pub unit_paragraph: i64,
    pub system_paragraph: i64,
    pub import_paragraphs: IndexMap<String, i64>,
    pub data_paragraph: i64,
    pub data_size: i64,
}

/// Lay out the unit, System, imported units, and data at paragraph boundaries.
pub fn prepare_forged_image(
    has_init: bool,
    unit: &[u8],
    system: &[u8],
    imports: &IndexMap<String, Vec<u8>>,
    var_size: usize,
    signature: &[u8],
) -> Result<ForgeImage, ForgeError> {
    let unit_paragraph = if has_init { 3 } else { 2 };
    let mut image = vec![0; unit_paragraph * 16];
    image.extend_from_slice(unit);
    image.resize(image.len().next_multiple_of(16), 0);
    let system_paragraph = (image.len() / 16) as i64;
    let mut append_segment = |code: &[u8]| {
        let start = image.len();
        image.extend_from_slice(code);
        image.resize(image.len().next_multiple_of(16).max(start + 16), 0);
        (start / 16) as i64
    };
    append_segment(system);
    let mut ordered: Vec<_> = imports.iter().collect();
    ordered.sort_by(|left, right| left.0.cmp(right.0));
    let import_paragraphs = ordered.into_iter()
        .map(|(name, image)| (name.clone(), append_segment(image))).collect();
    let data_offset = image.len();
    let data_paragraph = u16::try_from(data_offset / 16)
        .map_err(|_| ForgeError::AddressOutOfRange)?;
    image.resize(data_offset + var_size, 0);
    image.extend_from_slice(&data_paragraph.to_le_bytes());
    image.extend_from_slice(signature);
    image.resize(image.len().next_multiple_of(16), 0);
    Ok(ForgeImage {
        data_size: (image.len() - data_offset) as i64,
        image,
        unit_paragraph: unit_paragraph as i64,
        system_paragraph,
        import_paragraphs,
        data_paragraph: i64::from(data_paragraph),
    })
}

#[derive(Debug)]
pub enum ForgeError {
    AddressOutOfRange,
    InvalidStub,
}

fn push_far_call(
    stub: &mut Vec<u8>,
    relocs: &mut Vec<(i64, i64)>,
    paragraph: i64,
    offset: i64,
) -> Result<(), ForgeError> {
    let paragraph = u16::try_from(paragraph).map_err(|_| ForgeError::AddressOutOfRange)?;
    let offset = u16::try_from(offset).map_err(|_| ForgeError::AddressOutOfRange)?;
    relocs.push((0, stub.len() as i64 + 3));
    stub.push(0x9A);
    stub.extend_from_slice(&offset.to_le_bytes());
    stub.extend_from_slice(&paragraph.to_le_bytes());
    Ok(())
}

/// Insert the main stub that drives a forged TPU image and wrap it as an EXE.
pub fn finish_forged_exe(
    mut image: Vec<u8>,
    mut relocs: Vec<(i64, i64)>,
    addresses: ForgeAddresses,
) -> Result<Vec<u8>, ForgeError> {
    let mut stub = Vec::with_capacity(35);
    push_far_call(
        &mut stub, &mut relocs, addresses.system_paragraph, addresses.system_init & 0xFFFF,
    )?;
    if let Some(init) = addresses.unit_init {
        push_far_call(&mut stub, &mut relocs, addresses.unit_paragraph, init & 0xFFFF)?;
    }
    stub.extend_from_slice(b"\x55\x8B\xEC\x33\xC0");
    push_far_call(
        &mut stub, &mut relocs, addresses.system_paragraph, addresses.system_check & 0xFFFF,
    )?;
    if let Some(entry) = addresses.unit_proc {
        push_far_call(&mut stub, &mut relocs, addresses.unit_paragraph, entry)?;
    }
    stub.extend_from_slice(b"\x8B\xE5\x5D\x33\xC0");
    push_far_call(
        &mut stub, &mut relocs, addresses.system_paragraph, addresses.system_halt & 0xFFFF,
    )?;
    if !matches!(stub.len(), 30 | 35) {
        return Err(ForgeError::InvalidStub);
    }
    image.resize(image.len().max(stub.len()), 0);
    image[..stub.len()].copy_from_slice(&stub);
    relocs.push((addresses.data_paragraph, addresses.variable_size));
    let stack = addresses.data_paragraph.checked_add(addresses.data_size.div_euclid(16))
        .and_then(|value| value.checked_add(0x100))
        .ok_or(ForgeError::AddressOutOfRange)?;
    wrap_forged_mz(&image, &relocs, 0, 0, stack, 0x4000)
        .map_err(|WordOutOfRange| ForgeError::AddressOutOfRange)
}

#[cfg(test)]
mod main_frame_tests {
    use super::MainSplit;

    fn strip(code: &[u8], stack_check: bool, relocs: &[i64]) -> (Option<i64>, MainSplit) {
        let insns = crate::s6::disassemble_rs(code, 0, &relocs.iter().copied().collect());
        let mut split = MainSplit { body: 0..insns.len(), stack_check, g_plus: false };
        (split.strip_frame(&insns), split)
    }

    #[test]
    fn strips_the_allocation_of_the_main_block() {
        let (bytes, split) = strip(b"\x81\xec\0\x01\x90", false, &[]);
        assert_eq!((bytes, split.body, split.stack_check), (Some(256), 1..2, false));
        let (bytes, split) = strip(b"\x83\xec\x02\x90", false, &[]);
        assert_eq!((bytes, split.body), (Some(2), 1..2));
        // The stack check receives the size of the frame first.
        let checked = b"\xb8\0\x01\x9a\xcd\x02\x05\0\x81\xec\0\x01\x90";
        let (bytes, split) = strip(checked, false, &[6]);
        assert_eq!((bytes, split.body, split.stack_check), (Some(256), 3..4, true));
        // `xor ax, ax` before the check means that there is no frame.
        let (bytes, split) = strip(b"\x81\xec\0\x01\x90", true, &[]);
        assert_eq!((bytes, split.body), (None, 0..2));
    }
}
