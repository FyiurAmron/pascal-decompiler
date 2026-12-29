//! Assign shared data cells to linked units without changing their offsets.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::Range;
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::bundle_plan::Dependencies;
use crate::data_layout::{render_global_record, DataItem, GlobalLayouts, GlobalRecord};
use crate::mz::Mz;
use crate::s6::MInsn;

/// Gather the unit body instructions used as DS-reference evidence.
pub fn variable_evidence(image: &Mz, paragraph: i64) -> Option<Vec<MInsn>> {
    Some(variable_bodies(image, paragraph)?.into_iter().flatten().collect())
}

fn variable_bodies(image: &Mz, paragraph: i64) -> Option<Vec<Vec<MInsn>>> {
    unit_span_bodies(image, paragraph, 3, 2)
}

/// Layout and kind measurements use complete spans. The fixed cut used for
/// ownership and statement evidence can start inside a four-byte ENTER.
fn full_unit_bodies<'a>(image: &'a Mz, units: &'a [i64]) -> impl Iterator<Item = Vec<MInsn>> + 'a {
    units.iter().filter_map(move |&paragraph| unit_span_bodies(image, paragraph, 0, 0)).flatten()
}

/// A global pushed as the argument of a unit parameter that the callee
/// compares with a signed jump is an Integer, as the parameter is.
fn signed_argument_evidence(image: &Mz, program: &[MInsn], units: &[i64]) -> IndexMap<i64, &'static str> {
    use crate::x86_ids::{X86_INS_CMP, X86_INS_LCALL};

    let signed = |insn: &MInsn| matches!(insn.mnemonic.as_str(), "jg" | "jge" | "jl" | "jle");
    let frame = |raw: &[u8]| match raw {
        [modrm, disp] if modrm & 0xC7 == 0x46 && (*disp as i8) > 0 => Some(i64::from(*disp as i8)),
        _ => None,
    };
    let mut params: HashMap<(i64, i64), HashSet<i64>> = HashMap::new();
    let mut callers = vec![program.to_vec()];
    for &paragraph in units {
        let Some(spans) = unit_span_bodies(image, paragraph, 0, 0) else { continue };
        for span in spans {
            let Some(first) = span.first() else { continue };
            let found = params.entry((paragraph, first.addr)).or_default();
            for window in span.windows(3) {
                let [load, compare, jump] = window else { continue };
                if load.reloc || compare.reloc || compare.id != X86_INS_CMP || !signed(jump) {
                    continue;
                }
                match (load.raw.as_slice(), compare.raw.as_slice()) {
                    ([0x8B, rest @ ..], [0x3B, other @ ..]) => {
                        if rest.first().map(|modrm| modrm >> 3 & 7) == other.first().map(|modrm| modrm >> 3 & 7) {
                            found.extend(frame(rest));
                            found.extend(frame(other));
                        }
                    }
                    (_, [0x83 | 0x81, rest @ ..]) if rest.first().is_some_and(|modrm| modrm >> 3 & 7 == 7) => {
                        found.extend(frame(&rest[..2.min(rest.len())]));
                    }
                    _ => {}
                }
            }
            callers.push(span);
        }
    }
    let mut evidence = IndexMap::new();
    for code in &callers {
        let targets: HashSet<_> = code.iter().filter_map(|insn| insn.branch_target).collect();
        for (index, call) in code.iter().enumerate() {
            let Some(key) = call.far_call.filter(|_| call.id == X86_INS_LCALL) else { continue };
            let Some(found) = params.get(&key).filter(|found| !found.is_empty()) else { continue };
            let deepest = found.iter().copied().max().unwrap_or(0);
            let mut depth = 6;
            for insn in code[..index].iter().rev() {
                if depth > deepest || insn.reloc {
                    break;
                }
                match insn.raw.as_slice() {
                    &[0xFF, 0x36, low, high] => {
                        if found.contains(&depth) {
                            evidence.insert(i64::from(u16::from_le_bytes([low, high])), "integer");
                        }
                        depth += 2;
                    }
                    [0x50..=0x57] | [0x06 | 0x0E | 0x16 | 0x1E] | [0x6A, _] | [0x68, _, _] => depth += 2,
                    [0xB8..=0xBF, _, _] | [0x31 | 0x33, _] | [0xB0..=0xB7, _] | [0x8D, ..] => {}
                    _ => break,
                }
                if targets.contains(&insn.addr) {
                    break;
                }
            }
        }
    }
    evidence
}

/// Collect typed variable evidence within each independently decoded unit body.
pub fn unit_var_evidence(
    image: &Mz, paragraph: i64, helpers: &HashMap<i64, String>,
) -> Option<IndexMap<i64, &'static str>> {
    Some(body_var_evidence(&variable_bodies(image, paragraph)?, helpers))
}

fn body_var_evidence(bodies: &[Vec<MInsn>], helpers: &HashMap<i64, String>) -> IndexMap<i64, &'static str> {
    use crate::s1a::{self, WriteGroup};
    use crate::x86_ids::{X86_INS_CMP, X86_INS_JG, X86_INS_JGE, X86_INS_JL, X86_INS_JLE};

    let mut evidence = IndexMap::new();
    let mut note = |address, kind| {
        if kind == "integer" {
            evidence.insert(address, kind);
        } else {
            evidence.entry(address).or_insert(kind);
        }
    };
    for body in bodies {
        for (index, insn) in body.iter().enumerate() {
            let pos = index as i64;
            if let Some((_, groups, _, _)) = s1a::write_stmt(body, pos, helpers, None, None, None, None) {
                for group in groups {
                    if let WriteGroup::Long(address, _) = group {
                        note(address, "integer");
                    }
                }
            } else if let Some((dst, limit, is_var, _, _, length)) = s1a::random_call(body, pos, helpers) {
                let last = body[index..].iter().find(|tail| tail.end() >= insn.addr + length);
                if last.is_some_and(|tail| tail.raw.starts_with(b"\xa3")) {
                    note(dst, "word");
                }
                if is_var {
                    note(limit, "word");
                }
            } else if let Some((dst, _)) = s1a::word_const_assign(insn) {
                note(dst, "word");
            } else if let Some((dst, src, _)) = s1a::word_copy(body, pos) {
                note(dst, "word");
                note(src, "word");
            } else if let Some((dst, src, _, arg, immediate, _)) = s1a::word_arith_assign(body, pos) {
                note(dst, "word");
                note(src, "word");
                if !immediate {
                    note(arg, "word");
                }
            } else if let Some((_, address)) = s1a::param_global_sub(body, pos) {
                note(address, "word");
            } else if let Some((ptr, _, false, _)) = s1a::les_ptr_load(body, pos) {
                note(ptr, "pointer");
            } else if insn.id == X86_INS_CMP && !insn.reloc && body.get(index + 1).is_some_and(|jump| {
                jump.branch_target.is_some() && !jump.reloc && jump.raw.len() == 2
                    && !crate::span::has_pfx(&jump.raw, b"\xf2")
                    && matches!(jump.id, X86_INS_JL | X86_INS_JGE | X86_INS_JLE | X86_INS_JG)
            }) {
                if let [0x83, 0x3e, lo, hi, _] | [0x81, 0x3e, lo, hi, _, _] = insn.raw.as_slice() {
                    note(i64::from(u16::from_le_bytes([*lo, *hi])), "integer");
                }
            }
        }
        let (_, bytes, _) = crate::s5::collect_ds_refs(body);
        let mut bytes: Vec<_> = bytes.into_iter().collect();
        bytes.sort_unstable();
        for address in bytes {
            note(address, "byte");
        }
        for (address, kind) in val_evidence(body, helpers) {
            note(address, kind);
        }
    }
    evidence
}

fn val_evidence(code: &[MInsn], helpers: &HashMap<i64, String>) -> IndexMap<i64, &'static str> {
    let mut evidence = IndexMap::new();
    for pos in 0..code.len() as i64 {
        let Some(((kind, value), (space, dst), _, _)) = crate::s1a::val_call(code, pos, helpers) else { continue };
        if space == "global" {
            evidence.insert(dst, "word");
        }
        if kind == "word" {
            evidence.insert(value, "word");
        }
    }
    evidence
}

/// Mixed Word/Integer comparisons widen first.
/// Only the plain `MOV AX,[a] / CMP AX,[b] / short Jcc` ties the two kinds.
fn same_kind_pairs(code: &[MInsn]) -> impl Iterator<Item = (i64, i64)> + '_ {
    use crate::x86_ids::{X86_INS_CMP, X86_INS_MOV};

    code.windows(3).filter_map(|triple| {
        let [load, cmp, jump] = triple else { unreachable!() };
        if load.id != X86_INS_MOV || cmp.id != X86_INS_CMP || load.reloc || cmp.reloc || jump.reloc
            || jump.raw.len() != 2 || crate::s1b_help::jcc_skip(jump.id, &jump.raw).is_none()
        {
            return None;
        }
        let [0xa1, a_lo, a_hi] = load.raw.as_slice() else { return None };
        let [0x3b, 0x06, b_lo, b_hi] = cmp.raw.as_slice() else { return None };
        Some((i64::from(u16::from_le_bytes([*a_lo, *a_hi])), i64::from(u16::from_le_bytes([*b_lo, *b_hi]))))
    })
}

/// Close the comparison graph before scrubbing. Explicit notes take
/// precedence over the layout, including a generic Word on a default Integer.
fn propagate_eq_integers(
    items: &[DataItem], evidence: &mut IndexMap<i64, &'static str>, pairs: Vec<(i64, i64)>,
) {
    let kind_at = |address| {
        if let Some(&kind) = evidence.get(&address) {
            return kind;
        }
        let end = items.partition_point(|(_, base, _)| *base <= address);
        items[..end].last().filter(|(_, base, size)| address < *base + *size)
            .map_or("unknown", |(kind, _, _)| kind.as_str())
    };
    let mut pending = Vec::new();
    let mut neighbors = HashMap::<_, Vec<_>>::new();
    for (a, b) in pairs {
        for (address, peer) in [(a, b), (b, a)] {
            match kind_at(address) {
                "integer" => pending.push(peer),
                "word" | "unknown" => neighbors.entry(address).or_default().push(peer),
                _ => {}
            }
        }
    }
    // Removing a promoted offset visits its edges just once, even in cycles.
    while let Some(address) = pending.pop() {
        if let Some(peers) = neighbors.remove(&address) {
            evidence.insert(address, "integer");
            pending.extend(peers);
        }
    }
}

#[derive(Default)]
pub(crate) struct KindVoteEvidence {
    weights: HashMap<i64, (i64, i64, i64)>,
    signed: HashSet<i64>,
    unsigned: HashSet<i64>,
    merged: HashMap<i64, String>,
}

impl KindVoteEvidence {
    fn add_code(&mut self, code: &[MInsn], collect_weights: bool) {
        self.unsigned.extend(crate::s5::unsigned_word_refs(code));
        self.signed.extend(crate::s5::integer_refs(code));
        if collect_weights {
            for (offset, (signed, unsigned, widened)) in crate::s5::byte_kind_weights(code) {
                let weights = self.weights.entry(offset).or_default();
                weights.0 += signed;
                weights.1 += unsigned;
                weights.2 += widened;
            }
        }
    }

    pub(crate) fn select(&self, votes: &[crate::s1b::VsinkVote], items: &[DataItem]) -> crate::data_layout::KindChanges {
        crate::data_layout::select_kind_votes(votes, items, &self.weights, &self.signed, &self.unsigned, &self.merged)
    }
}

/// Refine the owned declarations after record and file layouts have claimed their cells.
pub(crate) fn refine_bundle_cells(
    items: &mut Vec<DataItem>, image: &Mz, main: &crate::exe::MainCode, units: &[i64],
    helpers: &HashMap<i64, String>, skip: &HashSet<i64>, initialized_prefix_end: i64,
    collect_votes: bool,
) -> KindVoteEvidence {
    let mut evidence = IndexMap::new();
    let mut kinds = KindVoteEvidence::default();
    let mut merge = |notes: IndexMap<i64, &'static str>| {
        for (address, kind) in notes {
            let entry = evidence.entry(address).or_insert(kind);
            if kind == "integer" || (*entry == "byte" && kind == "word") {
                *entry = kind;
            }
        }
    };
    let mut pairs = Vec::new();
    for &paragraph in units {
        if let Some(bodies) = variable_bodies(image, paragraph) {
            merge(body_var_evidence(&bodies, helpers));
            // Python scans each unit's trimmed instructions in address order.
            let code: Vec<_> = bodies.into_iter().flatten().collect();
            pairs.extend(same_kind_pairs(&code));
        }
    }
    if let Some(split) = crate::exe::split_main(&main.instructions, true) {
        let prefix = crate::exe::pre_entry_layout(&main.pre_entry, &main.pre_entry_relocs);
        let body = &main.instructions[split.body];
        let program: Vec<_> = prefix.verified_instructions().chain(body).cloned().collect();
        kinds.add_code(&program, collect_votes);
        kinds.unsigned.extend(crate::s5::random_word_refs(&program, helpers));
        merge(val_evidence(&program, helpers));
        pairs.extend(same_kind_pairs(body));
        if crate::config::active().layout_flags().runtime_evidence {
            merge(signed_argument_evidence(image, body, units));
        }
    }
    propagate_eq_integers(items, &mut evidence, pairs);
    for code in full_unit_bodies(image, units) {
        kinds.unsigned.extend(crate::s5::random_word_refs(&code, helpers));
        kinds.add_code(&code, collect_votes);
    }
    let unsigned_only = kinds.unsigned.difference(&kinds.signed).copied().collect();
    evidence.retain(|address, kind| {
        let width = match *kind { "byte" => 1, "pointer" => 4, _ => 2 };
        // The linker must be able to restore the initialized prefix from its
        // image bytes. Replacing its filler with variables would allocate BSS.
        *address >= initialized_prefix_end && (*address..*address + width).all(|offset| !skip.contains(&offset))
    });
    let evidence = crate::data_layout::scrub_var_evidence(items, &evidence, skip);
    if let Some(refined) = crate::data_layout::refine_global_items(items, &evidence, Some(&unsigned_only)) {
        *items = refined;
    }
    if collect_votes {
        kinds.merged = evidence.into_iter().map(|(offset, kind)| (offset, kind.into())).collect();
    }
    kinds
}

pub(crate) fn unit_span_bodies(image: &Mz, paragraph: i64, head: i64, tail: i64) -> Option<Vec<Vec<MInsn>>> {
    let code = crate::exe::analyse_linked_code(image, paragraph)?;
    let base = paragraph * 16;
    let relocations = image.relocs.iter().filter_map(|&(holder, offset)| {
        (holder == paragraph).then_some(offset)
    }).collect();
    let mut instructions = Vec::new();
    for (start, end) in code.spans {
        let body_start = start + head;
        let body_end = end - tail;
        if body_start >= body_end {
            continue;
        }
        let bytes = image.image.get((base + body_start) as usize..(base + body_end) as usize)?;
        let body = image.decode(bytes, body_start, &relocations);
        if body.first()?.addr != body_start
            || body.last()?.end() != body_end
            || body.windows(2).any(|pair| pair[0].end() != pair[1].addr)
        {
            return None;
        }
        instructions.push(body);
    }
    Some(instructions)
}

/// Recover file and transfer-buffer declarations from the main body and linked units.
pub(crate) fn carve_bundle_io_cells(
    items: Vec<DataItem>,
    image: &Mz, main: &crate::exe::MainCode, units: &[i64],
    system: i64, helpers: &HashMap<i64, String>,
) -> Vec<DataItem> {
    let split = crate::exe::split_main(&main.instructions, true);
    let main_body = split.as_ref().map_or(&[][..], |split| &main.instructions[split.body.clone()]);
    let unit_bodies: Vec<_> = full_unit_bodies(image, units).collect();
    let bodies: Vec<_> = std::iter::once(main_body).chain(unit_bodies.iter().map(Vec::as_slice)).collect();
    let mut text = crate::s2::sweep_file_offsets(&bodies, helpers);
    if crate::config::active().layout_flags().runtime_evidence {
        text.extend(bodies.iter().flat_map(|body| text_open_close_arms(body, system, helpers)));
    }
    let files = sweep_untyped_files(&bodies, system, helpers);
    let (buffers, pointers) = crate::s2::sweep_buf_offsets(bodies, helpers);
    crate::data_layout::carve_io_cells(items, &text, &files, &pointers, &buffers)
}

/// A global that is only assigned, opened and closed as Text: its address
/// goes straight to the Text forms of Assign, Reset, Rewrite or Close
/// (`corpus/synthetic/units/CU.PAS`).
fn text_open_close_arms<'a>(
    body: &'a [MInsn], system: i64, helpers: &'a HashMap<i64, String>,
) -> impl Iterator<Item = i64> + 'a {
    (0..body.len() as i64).filter_map(move |position| {
        let (offset, length) = crate::m1::text_file_arm(body, position).filter(|(offset, _)| *offset >= 0)?;
        let rest = body.get((position + length) as usize..)?;
        let call = rest.iter().take(4).find(|insn| insn.id == crate::x86_ids::X86_INS_LCALL)?;
        let (segment, target) = call.far_call?;
        let name = helpers.get(&target)?;
        (segment == system && matches!(name.as_str(), "file_assign" | "file_open_reset" | "file_open_rewrite" | "file_close")
            && rest.iter().take_while(|insn| !std::ptr::eq(*insn, call)).all(|insn| {
                insn.id == crate::x86_ids::X86_INS_PUSH || matches!(insn.raw.first(), Some(0x8D | 0xBF))
            }))
            .then_some(offset)
    })
}

/// Name globals backed by untyped-file helpers and reject conflicting Text evidence.
fn sweep_untyped_files(
    bodies: &[&[MInsn]], system: i64, helpers: &HashMap<i64, String>,
) -> HashSet<i64> {
    let mut files = crate::s2::sweep_untyped_offsets(bodies, system, helpers);
    if files.is_empty() {
        return files;
    }
    // Unit-side references can name cells inside an otherwise unmodeled
    // filler run. Do not replace those cells with a file record.
    let references: HashSet<_> = bodies.iter().flat_map(|body| data_references(body)).collect();
    files.retain(|&offset| !(offset + 1..offset + 128).any(|byte| references.contains(&byte)));
    for body in bodies {
        for position in 0..body.len() as i64 {
            let Some((offset, _)) = crate::m1::text_file_arm(body, position) else { continue };
            if !files.contains(&offset) {
                continue;
            }
            // An inconclusive Text probe also blocks a declaration carve.
            if crate::s2::text_file_use(body, position, helpers, true) {
                files.remove(&offset);
            }
        }
    }
    files
}

pub struct ForeignData {
    pub paragraph: i64,
    pub range: Option<Range<i64>>,
    pub demoted: bool,
}

pub struct DataOwnership {
    pub skip: HashSet<i64>,
    pub standard_files: HashSet<i64>,
    pub items: Vec<DataItem>,
    pub unblocked: HashSet<i64>,
}

/// Measure the initialized System data range from its selector and FileMode cells.
pub fn system_data_range(image: &Mz, data_paragraph: i64) -> Option<Range<i64>> {
    const FINGERPRINT: &[u8] = b"\x00\x10\x40\x00\x00\xa0\x00\xb0\x00\xb8\x00\x00\x02\x00";
    let base = usize::try_from(data_paragraph.checked_mul(16)?).ok()?;
    let size = ((image.ss - data_paragraph) * 16).max(2) as usize;
    let end = base.checked_add(size)?.min(image.image.len());
    let relative = memchr::memmem::find(image.image.get(base + 2..end)?, FINGERPRINT)? + 2;
    let data = relative.checked_sub(0x40)?;
    (data >= 2 && data < end - base).then(|| data as i64..(relative + FINGERPRINT.len()) as i64)
}

/// The offset of the first variable of the program, 0050h or 0052h, when
/// System's initialized data starts at 0002h. Text I/O links two more bytes
/// (CR, LF) after the block; TPC then places the variables at 0052h.
pub fn measured_data_base(image: &Mz, data_paragraph: i64) -> Option<i64> {
    let range = system_data_range(image, data_paragraph)?;
    let base = usize::try_from(data_paragraph.checked_mul(16)?).ok()?;
    let after = image.image.get(base + range.end as usize..)?;
    let end = range.end + if after.starts_with(b"\r\n") { 2 } else { 0 };
    (range.start == 2 && matches!(end, 0x50 | 0x52)).then_some(end)
}

/// One gap for the variables of a program that addresses none directly.
pub fn unreferenced_variables(image: &Mz, data_paragraph: i64, files: Option<(i64, i64)>) -> Option<DataItem> {
    let base = measured_data_base(image, data_paragraph)?;
    let (input, _) = files?;
    (base < input).then(|| ("filler".into(), base, input - base))
}

/// Split layout cells around the compiler-owned System block.
pub fn trim_system_items(items: Vec<DataItem>, range: Range<i64>, base: i64) -> (Vec<DataItem>, Vec<DataItem>) {
    let filler = |kind: &str| matches!(kind, "filler" | "bytes" | "shbytes");
    let mut kept = Vec::new();
    let mut system = Vec::new();
    for (kind, offset, size) in items {
        let end = offset + size;
        if offset >= range.end || end <= range.start {
            kept.push((kind, offset, size));
            continue;
        }
        if !filler(&kind) && range.start <= offset && end <= range.end {
            system.push((kind.clone(), offset, size));
        }
        if offset < range.start {
            kept.push((kind.clone(), offset, range.start - offset));
        }
        if end > range.end {
            let tail = if filler(&kind) { "filler".into() } else { kind };
            kept.push((tail, range.end, end - range.end));
        }
    }
    kept.sort_by_key(|item| item.1);
    let next = kept.iter().find(|item| item.1 >= range.end).map_or(range.end, |item| item.1);
    if next > range.end && range.end >= base
        && !kept.iter().any(|(_, offset, size)| *offset <= range.end && offset + size >= next)
    {
        kept.push(("filler".into(), range.end, next - range.end));
        kept.sort_by_key(|item| item.1);
    }
    let first = kept.iter().find(|(kind, offset, _)| *offset >= range.end && !filler(kind))
        .map_or(range.end, |item| item.1);
    if first > range.end && first == (range.end + 3) & !3 {
        kept.retain(|(kind, offset, _)| !filler(kind) || !(range.end..first).contains(offset));
    }
    (kept, system)
}

/// Name the two words of System.RandSeed when the layout and a reference agree.
pub fn system_aliases(
    items: &[DataItem], range: Option<Range<i64>>, refs: &HashSet<i64>,
) -> (IndexMap<i64, (String, String)>, Vec<String>) {
    let Some(seed) = system_seed_offset(items, range) else { return Default::default() };
    if !refs.contains(&seed) && !refs.contains(&(seed + 2)) {
        return Default::default();
    }
    let name = format!("G{seed:04X}");
    let names = [
        (seed, (format!("{name}[0]"), "integer".into())),
        (seed + 2, (format!("{name}[1]"), "integer".into())),
    ].into();
    let line = format!("  {name}: array[0..1] of Integer absolute System.RandSeed;");
    (names, vec![line])
}

/// Use System.RandSeed itself where every access takes the whole LongInt.
pub fn name_random_seed(sources: &mut IndexMap<String, String>) {
    static VIEW: LazyLock<Regex> = LazyLock::new(|| Regex::new(
        r"(?m)^  (G[0-9A-F]{4}): array\[0\.\.1\] of Integer absolute System\.RandSeed;\n",
    ).unwrap());
    let names: HashSet<String> = sources.values()
        .flat_map(|source| VIEW.captures_iter(source).map(|found| found[1].to_owned())).collect();
    for name in names {
        let whole = format!("LongInt({name})");
        let view = format!("  {name}: array[0..1] of Integer absolute System.RandSeed;\n");
        // A word of the seed, an assembler operand or a qualified use in any
        // source keeps the view that they all share.
        if sources.values().any(|source| {
            source.matches(&name).count() != source.matches(&whole).count() + source.matches(&view).count()
        }) {
            continue;
        }
        for source in sources.values_mut() {
            if source.contains(&name) {
                if let Some(at) = source.find(&view) {
                    let line = crate::source_layout::without_declaration(source, at..at + view.len());
                    source.replace_range(line, "");
                }
                *source = source.replace(&whole, "RandSeed");
            }
        }
    }
}

pub(crate) fn system_seed_offset(items: &[DataItem], range: Option<Range<i64>>) -> Option<i64> {
    let seed = range?.start + 0x3c;
    let word = |address| items.iter().rev().find(|item| item.1 == address)
        .is_some_and(|(kind, _, _)| matches!(kind.as_str(), "word" | "integer"));
    (word(seed) && word(seed + 2)).then_some(seed)
}

fn written_cells(code: &[MInsn]) -> impl Iterator<Item = i64> + '_ {
    static MEMORY: LazyLock<Regex> = LazyLock::new(|| Regex::new(
        r"^(?:mov|add|sub|adc|sbb|and|or|xor|xchg|pop)\s+(?:word|byte|dword)?\s*ptr\s*\[(0x[0-9a-f]+)\]",
    ).unwrap());
    static SINGLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(
        r"^(?:inc|dec|neg|not|shl|shr|sar|rol|ror|rcl|rcr)\s+(?:word|byte)?\s*ptr\s*\[(0x[0-9a-f]+)\]",
    ).unwrap());
    code.iter().filter(|insn| !insn.reloc).filter_map(|insn| {
        let text = insn.text();
        if text.contains("ss:") {
            return None;
        }
        let matched = MEMORY.captures(&text).or_else(|| SINGLE.captures(&text))?;
        i64::from_str_radix(matched[1].trim_start_matches("0x"), 16).ok()
    })
}

#[cfg(all(test, not(feature = "python")))]
mod native_data {
    use std::collections::HashSet;

    #[test]
    fn integer_comparisons_propagate_in_reverse_order_with_barriers() {
        let compare = |a, b, jump| [0xa1, a, 0, 0x3b, 6, b, 0, jump, 0];
        let raw = [
            compare(0x60, 0x62, 0x75), // JNE: needs the next comparison first.
            compare(0x64, 0x62, 0x7c), // JL: 0064h is the Integer seed.
            compare(0x64, 0x66, 0x74), // Relocated CMP.
            compare(0x64, 0x68, 0x70), // JO is not a relation.
            compare(0x64, 0x6c, 0x74), // High half of a LongInt.
        ].concat();
        let code = crate::s6::disassemble_rs(&raw, 0, &[2 * 9 + 5].into());
        let items = [
            ("integer".into(), 0x60, 2), ("word".into(), 0x62, 2), ("integer".into(), 0x64, 2),
            ("word".into(), 0x66, 2), ("word".into(), 0x68, 2), ("longint".into(), 0x6a, 4),
        ];
        let mut notes = indexmap::IndexMap::from([(0x60, "word")]);
        super::propagate_eq_integers(&items, &mut notes, super::same_kind_pairs(&code).collect());
        assert_eq!(notes, indexmap::IndexMap::from([(0x60, "integer"), (0x62, "integer")]));
    }

    #[test]
    fn collect_ds_writes_sees_destinations_only() {
        let raw = b"\xa3\x28\xc8\x01\x06\x2a\xc9\xff\x06\x00\xcb\x8f\x06\x02\xcb\
            \x8b\x06\x28\xc8\x83\x3e\x28\xc8\x00\xff\x36\x28\xc8\x8d\x06\x28\xc8\x89\x46\xfe";
        let writes = |reloc| {
            let code = crate::s6::disassemble_rs(raw, 0, &reloc);
            super::written_cells(&code).collect::<HashSet<_>>()
        };
        assert_eq!(writes(HashSet::new()), [0xC828, 0xC92A, 0xCB00, 0xCB02].into());
        assert_eq!(writes([0].into()), [0xC92A, 0xCB00, 0xCB02].into());
    }
}

/// Keep standard Texts and library-owned filler outside application declarations.
pub fn classify_data_ownership(
    image: &Mz, main: &crate::exe::MainCode, items: &[DataItem],
    app_units: &[i64], foreign_units: &[ForeignData], helpers: &HashMap<i64, String>,
) -> DataOwnership {
    ownership_evidence(image, main, app_units, foreign_units, helpers).classify(items, None)
}

/// Reuse the same references before and after splitting a filler. An
/// application reference can stop blocking a gap once it has its own cell.
#[derive(Default)]
pub(crate) struct OwnershipEvidence {
    app_refs: HashSet<i64>,
    library_refs: HashSet<i64>,
    library_writes: HashSet<i64>,
    blockers: HashSet<i64>,
    unassigned: HashSet<i64>,
    pair_candidates: HashSet<i64>,
}

pub(crate) fn ownership_evidence(
    image: &Mz, main: &crate::exe::MainCode, app_units: &[i64],
    foreign_units: &[ForeignData], helpers: &HashMap<i64, String>,
) -> OwnershipEvidence {
    use crate::exe::PreEntryKind;
    use crate::s1a::{assign_call, reset_rewrite_call, reset_rewrite_unchecked};

    let prefix = crate::exe::pre_entry_layout(&main.pre_entry, &main.pre_entry_relocs);
    let split = crate::exe::split_main(&main.instructions, true);
    let body = split.as_ref().map_or(main.instructions.as_slice(), |split| &main.instructions[split.body.clone()]);
    let program: Vec<_> = prefix.verified_instructions().chain(body).cloned().collect();
    let mut memory_refs = HashSet::new();
    let mut pushed = HashSet::new();
    let mut assigned = HashSet::new();
    let mut assigned_direct = HashSet::new();
    for region in &prefix.regions {
        let PreEntryKind::Code(code) = &region.kind else { continue };
        for index in 0..code.len() as i64 {
            let offset = assign_call(code, index, helpers).map(|hit| hit.0)
                .or_else(|| reset_rewrite_call(code, index, helpers).map(|hit| hit.0));
            assigned_direct.extend(offset);
        }
    }
    assigned.extend(&assigned_direct);
    let mut app_code = vec![program];
    let main_end = app_code.len();
    for &paragraph in app_units {
        app_code.extend(variable_bodies(image, paragraph).into_iter().flatten());
    }
    for (index, code) in app_code.iter().enumerate() {
        let (words, bytes, sites) = crate::s5::collect_ds_refs(code);
        memory_refs.extend(words);
        memory_refs.extend(bytes);
        pushed.extend(sites.into_iter().map(|(offset, _)| offset));
        if index < main_end {
            continue;
        }
        for index in 0..code.len() as i64 {
            if let Some((offset, _, _)) = assign_call(code, index, helpers) {
                assigned_direct.insert(offset);
                assigned.insert(offset);
            } else {
                assigned.extend(reset_rewrite_call(code, index, helpers).map(|hit| hit.0)
                    .or_else(|| reset_rewrite_unchecked(code, index, helpers).map(|hit| hit.0)));
            }
        }
    }
    let app_refs: HashSet<_> = memory_refs.union(&pushed).copied().collect();
    let mut library_refs = HashSet::new();
    let mut library_writes = HashSet::new();
    let bounds: HashMap<_, _> = image.relocation_segment_ranges().into_iter().collect();
    // Where the program's own range is known, no library data lies in it.
    let foreign_units = if image.profile.data_base.is_some() { &[] } else { foreign_units };
    for unit in foreign_units {
        let paragraph = unit.paragraph;
        let Some(&end) = bounds.get(&paragraph) else { continue };
        let base = paragraph * 16;
        let Some(raw) = image.image.get(base as usize..((end * 16) as usize).min(image.image.len())) else {
            continue;
        };
        let relocs = image.relocs.iter().filter_map(|&(holder, offset)| (holder == paragraph).then_some(offset)).collect();
        let code = crate::s6::disassemble_rs(raw, base, &relocs);
        let (words, bytes, sites) = crate::s5::collect_ds_refs(&code);
        library_refs.extend(words.into_iter().filter(|word| word % 2 == 0)
            .chain(bytes).chain(sites.into_iter().map(|(offset, _)| offset))
            .filter(|offset| unit.range.as_ref().is_none_or(|range| range.contains(offset))));
        if unit.demoted {
            library_writes.extend(written_cells(&code));
        }
    }
    let blockers = app_refs.difference(&library_writes).copied().collect();
    let unassigned = pushed.difference(&assigned).copied().collect();
    let pair_candidates = pushed.into_iter()
        .filter(|offset| !assigned_direct.contains(offset) && !memory_refs.contains(offset)).collect();
    OwnershipEvidence { app_refs, library_refs, library_writes, blockers, unassigned, pair_candidates }
}

impl OwnershipEvidence {
    /// An isolated write need not mark the beginning of a library block.
    /// Require the earliest reference in the gap to be written, with
    /// another distinct written cell inside the same gap.
    pub(crate) fn written_gap_start(&self, gap: Range<i64>) -> Option<i64> {
        let first = *self.library_refs.iter().filter(|addr| gap.contains(addr)).min()?;
        (self.library_writes.contains(&first)
            && self.library_writes.iter().any(|&addr| addr > first && gap.contains(&addr)))
            .then_some(first)
    }

    pub(crate) fn classify(&self, items: &[DataItem], system_files: Option<(i64, i64)>) -> DataOwnership {
        if let Some((input, output)) = system_files {
            return classify_filler(items, [input, output].into(), &self.library_refs, &self.blockers, &self.app_refs);
        }
        let text: HashSet<_> = items.iter()
            .filter_map(|(kind, offset, _)| (kind == "text").then_some(*offset)).collect();
        let mut standard_files: HashSet<_> = self.unassigned.intersection(&text).copied().collect();
        for &offset in self.pair_candidates.intersection(&text) {
            if text.contains(&(offset + 256)) && self.pair_candidates.contains(&(offset + 256)) {
                standard_files.extend([offset, offset + 256]);
            }
        }
        classify_filler(items, standard_files, &self.library_refs, &self.blockers, &self.app_refs)
    }
}

fn classify_filler(
    items: &[DataItem], standard_files: HashSet<i64>, library_refs: &HashSet<i64>,
    blockers: &HashSet<i64>, app_refs: &HashSet<i64>,
) -> DataOwnership {
    let includes = |pool: &HashSet<i64>, low, high| pool.iter().any(|&address| (low..high).contains(&address));
    let mut clipped = items.to_vec();
    for (index, (kind, offset, size)) in items.iter().enumerate().rev() {
        if kind == "text" && standard_files.contains(offset) {
            continue;
        }
        let end = offset + size;
        if kind == "filler" && !includes(blockers, *offset, end) {
            if let Some(&first) = library_refs.iter().filter(|&&address| (*offset..end).contains(&address)).min() {
                if first > *offset {
                    clipped.splice(index..index + 1, [
                        (kind.clone(), *offset, first - offset),
                        (kind.clone(), first, end - first),
                    ]);
                }
            }
        }
        break;
    }
    let mut skip = standard_files.clone();
    let mut unblocked = HashSet::new();
    for (kind, offset, size) in &clipped {
        let end = offset + size;
        if kind == "filler" && includes(library_refs, *offset, end) && !includes(blockers, *offset, end) {
            skip.extend(*offset..end);
            if includes(app_refs, *offset, end) {
                unblocked.extend(*offset..end);
            }
        }
    }
    DataOwnership { skip, standard_files, items: clipped, unblocked }
}

pub fn data_references(instructions: &[MInsn]) -> HashSet<i64> {
    let (words, bytes, sites) = crate::s5::collect_ds_refs(instructions);
    words.into_iter().chain(bytes).chain(sites.into_iter().map(|(offset, _)| offset)).collect()
}

pub struct BundleVariables {
    pub items: Vec<DataItem>,
    pub partition: Option<VarPartition>,
    pub unit_streams: IndexMap<i64, Vec<MInsn>>,
    /// Input and Output of System.
    pub system_files: Option<(i64, i64)>,
}

pub struct BundleDeclarations {
    pub main: Option<GlobalRecord>,
    pub units: IndexMap<i64, GlobalRecord>,
}

impl BundleVariables {
    /// Keep the full model while probing for a decoded host. If none
    /// survives, main already has the unit-anchored cells and their types.
    pub(crate) fn use_main(&mut self) {
        let end = self.items.iter().map(|(_, at, width)| at + width).max().unwrap();
        self.partition = Some(VarPartition {
            cut: end, model_end: end, segments: Vec::new(), legacy: false, edges: Vec::new(),
        });
    }

    /// An uncarved unit's record starts at 0052h. A leading gap may
    /// straddle that base, but a named cell below it must stay in main.
    pub(crate) fn can_host_record(&self) -> bool {
        self.items.iter().any(|(_, at, _)| *at >= 0x52)
            && !self.items.iter().any(|(kind, at, _)| *at < 0x52 && kind != "filler")
    }

    /// Require positive evidence before keeping a DS user in source
    /// without a carve. Uncovered references have no symbolic binding.
    pub(crate) fn only_uncovered_refs(&self, paragraph: i64) -> bool {
        let Some(code) = self.unit_streams.get(&paragraph) else { return false };
        let refs = data_references(code);
        !refs.is_empty() && !self.items.iter().any(|(_, at, width)| {
            refs.iter().any(|address| (*at..*at + width).contains(address))
        })
    }

    pub(crate) fn use_legacy_host(
        &mut self, ordered: &[i64], dependencies: &Dependencies, consumers: &[i64],
    ) -> Result<bool, &'static str> {
        let Some(partition) = &self.partition else { return Ok(false) };
        // A retry starts from main's entire record, not the failed cut.
        // A simple collapse of carved blocks keeps the measured cut.
        let cut = if partition.segments.is_empty() { 0x52 } else { partition.cut };
        // An object does not need a uses edge for its numeric DS operands.
        // Adding a backward one could merge it with the replacement host.
        let refs = consumers.iter().filter_map(|&paragraph| {
            Some((paragraph, data_references(self.unit_streams.get(&paragraph)?)))
        }).collect();
        let Some(legacy) = legacy_partition(&self.items, &refs, ordered, dependencies,
            cut, partition.model_end)? else { return Ok(false) };
        self.partition = Some(legacy);
        Ok(true)
    }

    /// Render declaration blocks without moving the start or end of an owned cell.
    pub fn declarations(
        &self, skip: &HashSet<i64>, layouts: GlobalLayouts<'_>, comments: bool,
    ) -> Option<BundleDeclarations> {
        self.declarations_with_unit_skip(skip, skip, layouts, comments)
    }

    pub(crate) fn declarations_with_unit_skip(
        &self, skip: &HashSet<i64>, unit_skip: &HashSet<i64>, layouts: GlobalLayouts<'_>, comments: bool,
    ) -> Option<BundleDeclarations> {
        let mut units = IndexMap::new();
        let Some(&(_, start, _)) = self.items.first() else {
            return Some(BundleDeclarations { main: None, units });
        };
        let Some(partition) = &self.partition else {
            let main = render_global_record(&self.items, start, skip, layouts, comments)?;
            return Some(BundleDeclarations { main: Some(main), units });
        };
        let slice = |low: i64, high: i64| {
            let range_start = self.items.partition_point(|(_, offset, _)| *offset < low);
            let range_end = self.items.partition_point(|(_, offset, _)| *offset < high);
            let items = self.items.get(range_start..range_end)?;
            if items.iter().any(|(_, offset, size)| *offset + *size > high) {
                return None;
            }
            Some(items)
        };
        // Main tiles up to the first owner even when it has no named
        // cells. This unused prefix is independent of the live I/O pad.
        let mut main_items = slice(start, partition.cut)?.to_vec();
        let end = main_items.last().map_or(0x50, |(_, at, width)| at + width);
        if end < partition.cut {
            main_items.push(("filler".into(), end, partition.cut - end));
        }
        let main = if let Some((_, base, _)) = main_items.first() {
            Some(render_global_record(&main_items, *base, skip, layouts, comments)?)
        } else {
            None
        };
        for &(low, high, owner) in &partition.segments {
            let block = render_unit_record(slice(low, high)?, low, unit_skip, layouts, comments)?;
            if block.size != high - low || units.insert(owner, block).is_some() {
                return None;
            }
        }
        Some(BundleDeclarations { main, units })
    }
}

/// Declare the variables of one unit. TPC starts them at an even address, so
/// an odd gap byte before them is alignment. A declaration would move them.
fn render_unit_record(
    items: &[DataItem], low: i64, skip: &HashSet<i64>, layouts: GlobalLayouts<'_>, comments: bool,
) -> Option<GlobalRecord> {
    let mut items = items.to_vec();
    let mut start = low;
    if low % 2 != 0 && items.len() > usize::from(items.first().is_some_and(|(_, _, size)| *size == 1)) {
        if let Some((_, offset, size)) = items.first_mut()
            .filter(|(kind, offset, _)| kind == "filler" && *offset == low && !layouts.overlays.contains(offset))
        {
            start = low + 1;
            (*offset, *size) = (start, *size - 1);
            if *size == 0 {
                items.remove(0);
            }
        }
    }
    let mut block = render_global_record(&items, start, skip, layouts, comments)?;
    block.size += start - low;
    Some(block)
}

/// The variables of the program and of its units, where both are known to be
/// apart. A unit cannot address the program's variables, which come first.
fn separate_items(
    own: &Range<i64>, data_size: i64, program: &[MInsn], units: &[MInsn], system: i64,
    helpers: &HashMap<i64, String>, flags: &crate::s5::LayoutFlags,
) -> Option<Vec<DataItem>> {
    let cut = data_references(units).into_iter().filter(|at| own.contains(at)).min().unwrap_or(own.end);
    let mut items = Vec::new();
    for (range, code, others) in [(own.start..cut, program, units), (cut..own.end, units, program)] {
        if range.is_empty() {
            continue;
        }
        let mut part = crate::s5::var_core_at(code, others, data_size, helpers, flags, Some(range.start))
            .unwrap_or_default();
        crate::runtime_operands::clip_items(&mut part, &range);
        part = crate::file_cells::carve_main_files(part, code, system, helpers);
        items.extend(part);
    }
    Some(items)
}

/// Infer the shared DS model from full spans, retaining trimmed ownership references.
pub fn plan_bundle_variables(
    image: &Mz, main: &crate::exe::MainCode, data_paragraph: i64, units: &[i64],
    dependencies: &Dependencies, excluded: &HashSet<i64>, patched: &HashSet<i64>,
    flags: &crate::s5::LayoutFlags,
) -> Result<Option<BundleVariables>, &'static str> {
    let Some(system) = main.system_segment else { return Ok(None) };
    let body = crate::exe::split_main(&main.instructions, true)
        .map_or(main.instructions.as_slice(), |split| &main.instructions[split.body]);
    let data_size = (image.ss - data_paragraph) * 16;
    if data_size <= 0 {
        return Ok(None);
    }
    let (_, system_end) = image.relocation_segment_ranges().into_iter()
        .find(|&(start, _)| start == system).ok_or("missing System bounds")?;
    let system_code = image.image.get((system * 16) as usize..((system_end * 16) as usize).min(image.image.len()))
        .ok_or("invalid System bounds")?;
    let helpers = crate::helpers::runtime_shape_offsets(system_code).into_iter()
        .map(|(offset, shape)| (offset, shape.name)).collect();
    let pre_entry = crate::exe::pre_entry_layout(&main.pre_entry, &main.pre_entry_relocs);
    let program: Vec<_> = pre_entry.verified_instructions().chain(body).cloned().collect();
    let unit_code: Vec<_> = full_unit_bodies(image, units).flatten().collect();
    let own = crate::stock_catalog::program_data(image, data_paragraph);
    let items = if let Some(own) = &own {
        separate_items(own, data_size, &program, &unit_code, system, &helpers, flags)
    } else {
        crate::s5::var_core(&program, &unit_code, data_size, &helpers, flags)
    };
    let items = items
        .filter(|items| !items.is_empty())
        .or_else(|| {
            let (words, bytes, sites) = crate::s5::collect_ds_refs(&program);
            if unit_code.is_empty() || !(words.is_empty() && bytes.is_empty() && sites.is_empty()) {
                return None;
            }
            crate::s5::var_core(&unit_code, &[], data_size, &helpers, flags)
                .filter(|items| !items.is_empty())
        });
    let Some(mut items) = items else {
        return Ok(None);
    };
    let system_files = flags.runtime_evidence.then(|| crate::runtime_operands::system_files(system_code)).flatten()
        .filter(|&files| own.is_none() && crate::runtime_operands::place_system_files(&mut items, files));
    drop(unit_code);
    let unit_streams: IndexMap<_, _> = units.iter().filter_map(|&paragraph| {
        variable_evidence(image, paragraph).map(|instructions| (paragraph, instructions))
    }).collect();
    let unit_refs: HashMap<_, _> = unit_streams.iter().filter_map(|(&paragraph, code)| {
        if patched.contains(&paragraph) {
            return None;
        }
        let refs = data_references(code);
        (!refs.is_empty()).then_some((paragraph, refs))
    }).collect();
    let candidates: Vec<_> = units.iter().copied().filter(|paragraph| !patched.contains(paragraph)).collect();
    let partition = partition_variables(&items, &unit_refs, &candidates, dependencies, excluded)?;
    Ok(Some(BundleVariables { items, partition, unit_streams, system_files }))
}

pub struct VarPartition {
    pub cut: i64,
    pub model_end: i64,
    pub segments: Vec<(i64, i64, i64)>,
    pub legacy: bool,
    pub edges: Vec<(i64, i64)>,
}

impl VarPartition {
    /// Move the first unit boundary past a prefix supplied by other units.
    pub(crate) fn clip_prefix(&mut self, start: i64) {
        if start <= self.cut || start >= self.model_end {
            return;
        }
        let first = self.segments.partition_point(|&(_, end, _)| end <= start);
        if !self.segments.get(first).is_some_and(|&(low, _, _)| low <= start) {
            return;
        }
        self.segments.drain(..first);
        self.segments[0].0 = start;
        self.cut = start;
    }

    /// Qualify names that are outside the current unit's visible scope.
    pub fn qualifier(
        &self, offset: i64, kind: &str, paragraph: Option<i64>,
        units: &IndexMap<i64, (String, String)>, visible: &HashSet<String>,
    ) -> String {
        let Some(&(_, _, owner)) = self.segments.iter().find(|&&(low, high, _)| {
            (low..high).contains(&offset)
        }) else {
            return String::new();
        };
        let Some((name, _)) = units.get(&owner) else { return String::new() };
        let bare = match paragraph {
            None => !self.legacy && visible.contains(name),
            Some(unit) => unit == owner || visible.contains(name)
                && !matches!(kind, "file" | "bytes" | "byte" | "pointer"),
        };
        if bare {
            return String::new();
        }
        format!("{name}.")
    }
}

pub struct VariableSymbols {
    pub gaps: IndexMap<i64, i64>,
    pub names: IndexMap<i64, (String, String)>,
    pub arrays: IndexMap<i64, (String, i64)>,
    pub string_caps: IndexMap<i64, i64>,
}

/// Share variable and element names across the main program and its units.
pub fn variable_symbols(
    items: &[DataItem], qualifier: impl Fn(i64, &str) -> String,
) -> VariableSymbols {
    let mut names = IndexMap::new();
    let mut arrays = IndexMap::new();
    let mut string_caps = IndexMap::new();
    for (kind, offset, size) in items {
        let (offset, size) = (*offset, *size);
        let prefix = qualifier(offset, kind);
        match kind.as_str() {
            "filler" | "pad" => {}
            "byte" | "shortint" => {
                names.insert(offset, (format!("{prefix}B{offset:04X}"), kind.clone()));
            }
            "bytes" | "shbytes" => {
                let name = format!("{prefix}B{offset:04X}");
                let element = if kind == "shbytes" { "shortint" } else { "byte" };
                for index in 0..size {
                    names.entry(offset + index).or_insert_with(|| (format!("{name}[{index}]"), element.into()));
                }
                arrays.insert(offset, (name, size));
            }
            "string" => {
                let name = format!("{prefix}G{offset:04X}");
                names.insert(offset, (name.clone(), kind.clone()));
                if (1..=256).contains(&size) {
                    string_caps.insert(offset, size - 1);
                }
                for index in 1..size {
                    names.entry(offset + index).or_insert_with(|| {
                        (format!("ShortInt({name}[{index}])"), "shortint".into())
                    });
                }
            }
            _ => {
                names.insert(offset, (format!("{prefix}G{offset:04X}"), kind.clone()));
            }
        }
    }
    let gaps = items.iter().filter(|(kind, offset, _)| kind == "filler" && qualifier(*offset, kind).is_empty())
        .map(|(_, offset, size)| (*offset, *size)).collect();
    VariableSymbols { names, arrays, string_caps, gaps }
}

/// Name the fields of variables that have a record type of a stock unit.
pub(crate) fn name_stock_fields(
    symbols: &mut VariableSymbols, items: &[DataItem], records: &crate::stock_calls::StockRecords,
) {
    for (kind, offset, _) in items {
        let Some(record) = kind.strip_prefix("type:").and_then(|name| records.get(name)) else { continue };
        let Some((name, _)) = symbols.names.get(offset).cloned() else { continue };
        for (relative, field, kind, capacity) in crate::stock_calls::named_fields(record) {
            let at = offset + relative;
            symbols.names.insert(at, (format!("{name}.{field}"), kind));
            if let Some(capacity) = capacity {
                symbols.string_caps.insert(at, capacity);
            }
        }
    }
}

fn reaches(start: i64, target: i64, graph: &Dependencies) -> bool {
    let mut pending: Vec<_> = graph.get(&start).into_iter().flatten().copied().collect();
    let mut seen = HashSet::new();
    while let Some(node) = pending.pop() {
        if node == target {
            return true;
        }
        if seen.insert(node) {
            pending.extend(graph.get(&node).into_iter().flatten().copied());
        }
    }
    false
}

fn legacy_partition(
    items: &[DataItem], unit_refs: &HashMap<i64, HashSet<i64>>, ordered: &[i64],
    dependencies: &Dependencies, cut: i64, model_end: i64,
) -> Result<Option<VarPartition>, &'static str> {
    let &host = ordered.iter().max().ok_or("no candidate for the legacy shared data host")?;
    let mut edges = BTreeSet::new();
    for (&source, refs) in unit_refs {
        if source != host && !dependencies.get(&source).is_some_and(|targets| targets.contains(&host))
            && items.iter().any(|(_, offset, size)| *offset >= cut
                && refs.iter().any(|address| (*offset..*offset + *size).contains(address)))
        {
            edges.insert((source, host));
        }
    }
    if edges.iter().any(|&(source, host)| reaches(host, source, dependencies)) {
        return Ok(None);
    }
    Ok(Some(VarPartition {
        cut, model_end, segments: vec![(cut, model_end, host)], legacy: true, edges: edges.into_iter().collect(),
    }))
}

/// Choose contiguous ownership ranges and the additional edges to expose them.
pub fn partition_variables(
    items: &[DataItem], unit_refs: &HashMap<i64, HashSet<i64>>, ordered: &[i64],
    dependencies: &Dependencies, excluded: &HashSet<i64>,
) -> Result<Option<VarPartition>, &'static str> {
    let covers = |offset, size, refs: &HashSet<i64>| {
        refs.iter().any(|&address| offset <= address && address < offset + size)
    };
    let Some((_, cut, _)) = items.iter().find(|(_, offset, size)| {
        unit_refs.values().any(|refs| covers(*offset, *size, refs))
    }) else {
        return Ok(None);
    };
    let cut = *cut;
    if items.iter().any(|(_, offset, size)| *offset < cut &&
        (*offset + *size > cut || unit_refs.values().any(|refs| covers(*offset, *size, refs))))
    {
        return Ok(None);
    }
    let model_end = items.iter().map(|(_, offset, size)| offset + size).max().unwrap();
    let legacy_host = || legacy_partition(items, unit_refs, ordered, dependencies, cut, model_end);

    let mut owners: Vec<_> = unit_refs.keys().copied().filter(|owner| !excluded.contains(owner)).collect();
    owners.sort_unstable();
    let shared: Vec<_> = items.iter().filter(|(_, offset, _)| *offset >= cut).collect();
    if owners.is_empty() || shared.first().is_none_or(|(_, offset, _)| *offset != cut) {
        return legacy_host();
    }
    let count = shared.len();
    let mut consumers = vec![HashSet::new(); count];
    for &owner in &owners {
        for &address in &unit_refs[&owner] {
            let end = shared.partition_point(|(_, offset, _)| *offset <= address);
            if end > 0 && address < shared[end - 1].1 + shared[end - 1].2 {
                consumers[end - 1].insert(owner);
            }
        }
    }

    let uses = |source, target| dependencies.get(&source).is_some_and(|targets| targets.contains(&target));
    // Some owner ranges may be empty. Preserve the first equally good solution
    // by visiting each layer in the insertion order of the original DP.
    let mut layers = vec![IndexMap::from([(0, (0, 0, 0))])];
    for &owner in &owners {
        let costs: HashMap<_, _> = owners.iter().map(|&source| {
            let cost = if source == owner {
                Some(0)
            } else if uses(source, owner) {
                Some(1)
            } else if owner > source && !reaches(owner, source, dependencies) {
                Some(2)
            } else {
                None
            };
            (source, cost)
        }).collect();
        let mut prefix = vec![(0, 0, 0)];
        for refs in &consumers {
            let (mut weight, mut forced, mut blocked) = *prefix.last().unwrap();
            for source in refs {
                if let Some(cost) = costs[source] {
                    weight += cost;
                } else {
                    blocked += 1;
                }
            }
            forced += usize::from(!refs.is_empty() && !refs.contains(&owner));
            prefix.push((weight, forced, blocked));
        }
        let mut next = IndexMap::new();
        for (&start, &(weight, forced, _)) in layers.last().unwrap() {
            let (base_weight, base_forced, base_blocked) = prefix[start];
            for (end, &(last_weight, last_forced, blocked)) in prefix.iter().enumerate().skip(start) {
                if blocked != base_blocked {
                    break;
                }
                let score = (weight + last_weight - base_weight, forced + last_forced - base_forced);
                if next.get(&end).is_none_or(|&(weight, forced, _)| score < (weight, forced)) {
                    next.insert(end, (score.0, score.1, start));
                }
            }
        }
        layers.push(next);
    }
    if !layers.last().unwrap().contains_key(&count) {
        return legacy_host();
    }
    let mut segments = Vec::new();
    let mut edges = BTreeSet::new();
    let mut end = count;
    for (&owner, layer) in owners.iter().zip(layers.iter().skip(1)).rev() {
        let start = layer[&end].2;
        if start != end {
            let (_, offset, size) = shared[end - 1];
            segments.push((shared[start].1, offset + size, owner));
            for &source in consumers[start..end].iter().flatten() {
                if source != owner && !uses(source, owner) {
                    edges.insert((source, owner));
                }
            }
        }
        end = start;
    }
    segments.reverse();
    if segments.first().is_none_or(|segment| segment.0 != cut)
        || segments.last().is_none_or(|segment| segment.1 != model_end)
        || segments.windows(2).any(|pair| pair[0].1 != pair[1].0)
    {
        return legacy_host();
    }
    let mut graph = dependencies.clone();
    for &(source, target) in &edges {
        if reaches(target, source, &graph) {
            return legacy_host();
        }
        graph.entry(source).or_default().insert(target);
    }
    Ok(Some(VarPartition { cut, model_end, segments, legacy: false, edges: edges.into_iter().collect() }))
}
