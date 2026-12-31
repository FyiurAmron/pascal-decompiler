//! Native evidence for Turbo Pascal stack parameter recovery.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::s6::MInsn;
use crate::span::has_pfx;
use crate::x86_ids::*;
use crate::model::ParamSlotMirror;

pub type Accesses = BTreeMap<i64, (i64, Vec<usize>)>;
pub type PushShape = Vec<(String, i64)>;

pub(crate) fn parameter_operands(insn: &MInsn) -> Vec<(i64, i64)> {
    let mnemonic_id = match insn.mnemonic.as_str() {
        "lds" => X86_INS_LDS, "les" => X86_INS_LES, "lss" => X86_INS_LSS,
        "lfs" => X86_INS_LFS, "lgs" => X86_INS_LGS, _ => 0,
    };
    crate::s1a::bp_operands(mnemonic_id, &insn.op_str)
}

/// Collect all plain BP-relative operand accesses in instruction order.
pub fn access_inventory(body: &[MInsn]) -> Accesses {
    let mut touched = Accesses::new();
    for (position, insn) in body.iter().enumerate() {
        for (offset, width) in parameter_operands(insn) {
            if offset != 0 {
                let (maximum, positions) = touched.entry(offset).or_default();
                *maximum = (*maximum).max(width);
                positions.push(position);
            }
        }
    }
    touched
}

pub type HelperNames = HashMap<i64, String>;

#[cfg(test)]
#[path = "../../tests/native_helpers/param_recovery_cases.rs"]
mod native_parameters;

fn string_copy(
    body: &[MInsn], position: usize, helpers: &HelperNames,
) -> Option<(bool, Option<i64>)> {
    let incoming = match body.get(position)?.id {
        X86_INS_LDS => true,
        X86_INS_LES => false,
        _ => return None,
    };
    let mut capacity = None;
    let mut saw_length = false;
    for insn in &body[position + 1..] {
        // A later copy from a different SI cannot establish that the
        // byte previously read through this pointer was a string length.
        if incoming && matches!(insn.mnemonic.as_str(), "mov" | "lea" | "lds" | "les" | "pop")
            && insn.op_str.split(',').next() == Some("si")
        {
            return None;
        }
        saw_length |= insn.id == X86_INS_LODSB && !has_pfx(&insn.raw, b"\xf2\xf3");
        let repeated = matches!(insn.id, X86_INS_MOVSB | X86_INS_MOVSW | X86_INS_STOSB |
            X86_INS_STOSW | X86_INS_LODSB | X86_INS_LODSW | X86_INS_INSB | X86_INS_INSW |
            X86_INS_OUTSB | X86_INS_OUTSW) && has_pfx(&insn.raw, b"\xf3");
        let direct = matches!(insn.id, X86_INS_MOVSB | X86_INS_MOVSW)
            && !has_pfx(&insn.raw, b"\xf2\xf3");
        if repeated || direct {
            return (!incoming || saw_length).then_some((incoming, capacity));
        }
        if !incoming && insn.id == X86_INS_LCALL
            && insn.far_call.and_then(|(_, off)| helpers.get(&off))
                .is_some_and(|name| name.starts_with("str_"))
        {
            return Some((false, capacity));
        }
        if incoming && insn.mnemonic == "cmp" {
            if let Some(value) = insn.op_str.strip_prefix("al, ").and_then(unsigned_immediate) {
                capacity = Some(value);
            }
        }
    }
    None
}

static ES_ACCESS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bes:\[").unwrap());

fn helper_kind(body: &[MInsn], position: usize, helpers: &HelperNames) -> Option<&'static str> {
    let (mut segment, mut offset) = (false, false);
    for insn in &body[position + 1..] {
        let text = insn.text();
        if ES_ACCESS.is_match(&text) {
            return None;
        }
        if insn.id == X86_INS_PUSH {
            if matches!(text.as_str(), "push es" | "push ds" | "push ss" | "push cs") {
                segment = true;
            } else if matches!(text.as_str(), "push si" | "push di" | "push bx")
                || text.contains("di") || text.contains("si")
            {
                offset = true;
            }
        }
        if insn.id == X86_INS_LCALL {
            if let Some((_, target)) = insn.far_call {
                if !segment || !offset {
                    return None;
                }
                let name = helpers.get(&target)?;
                if name.starts_with("str_") || name.starts_with("text_") {
                    return Some("string");
                }
                if crate::helpers::UNTYPED.contains(&name.as_str()) {
                    return None;
                }
                return (name.contains("file") || name == "io_check").then_some("Text");
            }
        }
        let near_call = insn.id == X86_INS_CALL && !has_pfx(&insn.raw, b"\xf2");
        if (insn.id == X86_INS_RET && !has_pfx(&insn.raw, b"\xf2\xf3"))
            || (insn.id == X86_INS_RETF && !has_pfx(&insn.raw, b"\xf2"))
            || insn.id == X86_INS_IRET
            || insn.branch_target.is_some() && !near_call && insn.id != X86_INS_LCALL
        {
            return None;
        }
    }
    None
}

fn slot(offset: i64, size: i64, is_var: bool, kind: &str, capacity: Option<i64>) -> ParamSlotMirror {
    ParamSlotMirror {
        offset, size, is_var, typename: kind.to_owned(), capacity, is_link: false, is_result: false,
    }
}

/// Classify the layout and logged reason for a four-byte parameter.
pub fn far_slot(
    body: &[MInsn], offset: i64, helpers: &HelperNames,
) -> Option<(ParamSlotMirror, String)> {
    static INDEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[sd]i\b").unwrap());
    static HIGH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bes:\[di \+ 2\]").unwrap());
    static BYTE: LazyLock<Regex> = LazyLock::new(|| Regex::new(
        r"es:\[[^\]]+\],\s*(al|ah|bl|bh|cl|ch|dl|dh)\b",
    ).unwrap());
    let mut loads = Vec::new();
    let mut pointer = false;
    for (position, insn) in body.iter().enumerate() {
        if !matches!(insn.id, X86_INS_LDS | X86_INS_LES | X86_INS_MOV) {
            continue;
        }
        let accesses = parameter_operands(insn);
        if matches!(insn.id, X86_INS_LDS | X86_INS_LES) && accesses.contains(&(offset, 4)) {
            loads.push((position, insn.id));
        } else if insn.id == X86_INS_MOV && accesses.iter().any(|&(target, _)| target == offset)
            && insn.op_str.split(',').any(|piece| !piece.contains("[bp") && INDEX.is_match(piece))
        {
            pointer = true;
        }
    }
    let lds = || loads.iter().filter(|&&(_, id)| id == X86_INS_LDS).map(|&(position, _)| position);
    let les = || loads.iter().filter(|&&(_, id)| id == X86_INS_LES).map(|&(position, _)| position);
    for position in lds() {
        if let Some((true, capacity)) = string_copy(body, position, helpers) {
            let reason = capacity.map_or_else(|| format!("string@{offset}"), |cap| format!("string@{offset}[{cap}]"));
            return Some((slot(offset, 4, false, "string", capacity), reason));
        }
    }
    let var = |kind: &'static str, reason: &'static str| {
        (slot(offset, 4, true, kind, None), format!("{reason}@{offset}"))
    };
    for position in les() {
        match helper_kind(body, position, helpers) {
            Some("string") => return Some(var("string", "var-string")),
            Some("Text") => return Some(var("Text", "var-text")),
            _ => {}
        }
    }
    for position in les() {
        let stores: Vec<_> = body.iter().skip(position + 1).take(13)
            .take_while(|insn| insn.id != X86_INS_LES).map(MInsn::text)
            .filter(|text| ES_ACCESS.is_match(text)).collect();
        if stores.iter().any(|text| HIGH.is_match(text)) {
            return Some(var("LongInt", "var-longint"));
        }
        if !stores.is_empty() {
            return Some(if stores.iter().all(|text| text.contains("byte ptr") || BYTE.is_match(text)) {
                var("Byte", "var-byte")
            } else {
                var("Word", "var-word")
            });
        }
    }
    if les().next().is_some() {
        return Some(var("Word", "var-word"));
    }
    if lds().any(|position| helper_kind(body, position, helpers) == Some("string")) {
        return Some(var("string", "var-string"));
    }
    (pointer || !loads.is_empty()).then(|| {
        (slot(offset, 4, false, "Pointer", None), format!("pointer@{offset}"))
    })
}

/// Refine the default var Word only when the slot is used exclusively to
/// forward a string output after two SS-relative string inputs.
pub(crate) fn forwarded_string_output(
    body: &[MInsn], slots: &mut [ParamSlotMirror], targets: &HashSet<(i64, i64)>,
) {
    for (pos, window) in body.windows(10).enumerate() {
        let call = &window[9];
        if !call.far_call.is_some_and(|key| targets.contains(&key))
            || call.raw.first() != Some(&0x9a) || !call.reloc
            || crate::m1::lea_str_arm(window, 0).is_none()
            || crate::m1::lea_str_arm(window, 3).is_none()
            || window[6..9].iter().any(|ins| ins.reloc)
            || window[7].raw != [0x06] || window[8].raw != [0x57]
        {
            continue;
        }
        let [0xc4, 0x7e, disp] = window[6].raw.as_slice() else { continue };
        let offset = i64::from(*disp as i8);
        let Some(slot) = slots.iter_mut().find(|s| {
            s.offset == offset && s.size == 4 && s.is_var && s.typename == "Word"
                && !s.is_link && !s.is_result
        }) else { continue };
        if body.iter().enumerate().any(|(i, ins)| {
            i != pos + 6 && parameter_operands(ins).iter().any(|&(start, width)| {
                start < offset + 4 && offset < start + width
            })
        }) {
            continue;
        }
        slot.typename = "string".into();
    }
}

#[cfg(test)]
mod forwarded_output_tests {
    use super::*;

    #[test]
    fn only_a_forwarded_address_takes_the_callee_string_type() {
        let code = b"\x8d\xbe\xfa\xfe\x16\x57\x8d\xbe\x00\xff\x16\x57\
                     \xc4\x7e\x06\x06\x57\x9a\x34\x12\x78\x56";
        let mut body = crate::s6::disassemble_rs(code, 0, &[20].into());
        let mut slots = [slot(6, 4, true, "Word", None)];
        forwarded_string_output(&body, &mut slots, &HashSet::new());
        assert_eq!(slots[0].typename, "Word");
        let targets = [(0x5678, 0x1234)].into();
        body.extend(crate::s6::disassemble_rs(b"\x8b\x46\x08", 22, &HashSet::new()));
        forwarded_string_output(&body, &mut slots, &targets);
        assert_eq!(slots[0].typename, "Word");
        body.pop();
        forwarded_string_output(&body, &mut slots, &targets);
        assert_eq!(slots[0].typename, "string");
    }
}

fn compared_immediate(insn: &MInsn) -> Option<i64> {
    if !matches!(insn.id, X86_INS_CMP | X86_INS_TEST) {
        return None;
    }
    let (_, operand) = insn.op_str.rsplit_once(", ")?;
    unsigned_immediate(operand)
}

fn unsigned_immediate(operand: &str) -> Option<i64> {
    if let Some(digits) = operand.strip_prefix("0x") {
        if !digits.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')) {
            return None;
        }
        i64::from_str_radix(digits, 16).ok()
    } else if operand.bytes().all(|byte| byte.is_ascii_digit()) {
        operand.parse().ok()
    } else {
        None
    }
}

fn signed_jump(insn: &MInsn) -> bool {
    matches!(insn.id, X86_INS_JL | X86_INS_JLE | X86_INS_JG | X86_INS_JGE)
        && !has_pfx(&insn.raw, b"\xf2")
}

// In a byte case dispatch the failed equality test keeps AL live for
// the next arm. Direct comparisons of the same slot elsewhere can look
// Boolean even when the case selector admits more than two values.
fn byte_dispatch(body: &[MInsn], at: usize) -> bool {
    let Some([load, first, skip, ..]) = body.get(at..) else { return false };
    if !matches!(load.raw.as_slice(), [0x8a, 0x46, _] | [0x8a, 0x86, _, _])
        || !matches!(first.raw.as_slice(), [0x3c, 0 | 1])
        || !matches!(skip.raw.as_slice(), [0x75, 1..=127])
        || load.end() != first.addr || first.end() != skip.addr
    {
        return false;
    }
    let Some(target) = skip.branch_target else { return false };
    body[at + 3..].windows(2).any(|pair| {
        pair[0].addr == target && matches!(pair[0].raw.as_slice(), [0x3c, 2..=255])
            && pair[0].end() == pair[1].addr && matches!(pair[1].raw.as_slice(), [0x74 | 0x75, _])
    })
}

#[cfg(test)]
#[test]
fn selector_with_a_non_boolean_second_arm() {
    let kind = |skip, arm| {
        let code = [0x8a, 0x46, 6, 0x3c, 1, 0x75, skip, 0x90, 0x3c, arm, 0x75, 1,
                    0x90, 0x80, 0x7e, 6, 1, 0x75, 0];
        let body = crate::s6::disassemble_rs(&code, 0, &Default::default());
        scalar_kind(&body, 6, 1, &[0, 7])
    };
    assert_eq!(kind(1, 2), "Byte");
    assert_eq!(kind(1, 0), "Boolean");
    assert_eq!(kind(2, 2), "Boolean");
}

/// Infer the scalar spelling of a two-byte slot from its consumers.
pub fn scalar_kind(body: &[MInsn], offset: i64, width: i64, positions: &[usize]) -> &'static str {
    if width == 1 || offset % 2 != 0 {
        let comparisons: Vec<_> = positions.iter().filter_map(|&position| {
            Some((position, compared_immediate(body.get(position)?)?))
        }).collect();
        let boolean = !comparisons.is_empty()
            && comparisons.iter().all(|&(_, value)| matches!(value, 0 | 1))
            && !positions.iter().any(|&at| byte_dispatch(body, at));
        for (position, value) in comparisons {
            let jump = body.get(position + 1).is_some_and(|insn| {
                (signed_jump(insn) || matches!(insn.id,
                    X86_INS_JE | X86_INS_JNE | X86_INS_JA | X86_INS_JAE | X86_INS_JB | X86_INS_JBE))
                    && !has_pfx(&insn.raw, b"\xf2")
            });
            if boolean && (jump || body[position].id == X86_INS_TEST) {
                return "Boolean";
            }
            if jump && (0x20..=0x7E).contains(&value) {
                return "Char";
            }
        }
        let joined = positions.iter().filter_map(|&position| body.get(position))
            .map(MInsn::text).collect::<Vec<_>>().join(" ");
        if joined.chars().collect::<Vec<_>>().windows(3)
            .any(|part| part[0] == '\'' && part[1] != '\'' && part[2] == '\'')
        {
            return "Char";
        }
        return "Byte";
    }
    let operand = format!("[bp + {offset}]");
    for &position in positions {
        let Some(insn) = body.get(position) else { continue };
        if insn.raw == [0x99] && position.checked_sub(1).and_then(|index| body.get(index))
            .is_some_and(|previous| previous.op_str.contains(&operand))
        {
            return "Integer";
        }
        if insn.id == X86_INS_MOV && insn.op_str.contains(&operand) {
            for next in body.iter().skip(position + 1).take(3) {
                if next.raw == [0x99] {
                    return "Integer";
                }
                if matches!(next.id, X86_INS_MOV | X86_INS_PUSH | X86_INS_CMP |
                    X86_INS_LES | X86_INS_LDS | X86_INS_LCALL)
                    || matches!(next.id, X86_INS_ADD | X86_INS_SUB) && !has_pfx(&next.raw, b"\xf0")
                    || next.id == X86_INS_CALL && !has_pfx(&next.raw, b"\xf2")
                {
                    break;
                }
            }
        }
        if insn.id == X86_INS_CMP && body.get(position + 1).is_some_and(signed_jump) {
            return "Integer";
        }
    }
    "Word"
}

fn moves(body: &[MInsn]) -> impl Iterator<Item = (&str, &str)> {
    body.iter().filter(|insn| insn.id == X86_INS_MOV).filter_map(|insn| {
        let (dst, src) = insn.op_str.split_once(',')?;
        (!src.contains(',')).then_some((dst.trim(), src.trim()))
    })
}

fn moved_halves<'a>(body: &'a [MInsn], halves: &[i64]) -> (HashMap<&'a str, i64>, BTreeMap<i64, i64>) {
    static ADDRESS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\[(0x[0-9a-f]+)\]").unwrap());
    let operands: Vec<_> = halves.iter().map(|offset| format!("[bp + {offset}]")).collect();
    let mut loads = HashMap::new();
    for (dst, src) in moves(body) {
        if matches!(dst, "ax" | "bx" | "cx" | "dx" | "si" | "di") {
            for (&half, operand) in halves.iter().zip(&operands) {
                if src.contains(operand) {
                    loads.insert(dst, half);
                }
            }
        }
    }
    let stores = moves(body).filter_map(|(dst, src)| {
        let half = *loads.get(src)?;
        let address = ADDRESS.captures(dst)?.get(1)?.as_str();
        Some((i64::from_str_radix(&address[2..], 16).ok()?, half))
    }).collect();
    (loads, stores)
}

/// Value, local depth and var destination.
pub(crate) fn long_value_sub(body: &[MInsn]) -> Option<(i64, i64, i64)> {
    let seq = body.get(..11)?;
    if seq[1].raw != [0x99] || seq.iter().any(|ins| ins.reloc) {
        return None;
    }
    let frame = |index: usize, opcode: u8, modrm: u8| match seq[index].raw.as_slice() {
        &[op, m, d] if op == opcode && m == modrm => Some(i64::from(d as i8)),
        &[op, m, lo, hi] if op == opcode && m == modrm + 64 => {
            let d = i16::from_le_bytes([lo, hi]);
            i8::try_from(d).is_err().then_some(i64::from(d))
        }
        _ => None,
    };
    let local = frame(0, 0x8b, 0x46)?;
    let value = frame(4, 0x8b, 0x46)?;
    let dest = frame(8, 0xc4, 0x7e)?;
    (local < 0 && value >= 4 && dest >= 4 && (value - dest).abs() >= 4
        && frame(5, 0x8b, 0x56)? == value + 2
        && seq[2].raw == [0x8b, 0xc8] && seq[3].raw == [0x8b, 0xda]
        && seq[6].raw == [0x2b, 0xc1] && seq[7].raw == [0x1b, 0xd3]
        && seq[9].raw == [0x26, 0x89, 0x05]
        && seq[10].raw == [0x26, 0x89, 0x55, 0x02])
        .then_some((value, -local, dest))
}

/// Check adjacent words for evidence that they travel as one LongInt.
pub fn is_long_pair(body: &[MInsn], offset: i64, long_globals: &HashSet<i64>) -> bool {
    static CMP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"cmp\s+(ax|dx),\s*(?:word ptr\s*)?\[bp \+ (\d+)\]").unwrap()
    });
    let Some(high) = offset.checked_add(2) else { return false };
    let compared: HashMap<_, _> = body.iter().filter(|insn| insn.id == X86_INS_CMP)
        .filter_map(|insn| {
            let text = insn.text();
            let groups = CMP.captures(&text)?;
            Some((groups[2].parse::<i64>().ok()?, &groups[1] == "ax"))
        }).collect();
    if compared.get(&offset) == Some(&true) && compared.get(&high) == Some(&false) {
        return true;
    }
    let (low_operand, high_operand) = (format!("[bp + {offset}]"), format!("[bp + {high}]"));
    let (low_compact, high_compact) = (format!("[bp+{offset}]"), format!("[bp+{high}]"));
    for (index, insn) in body.iter().enumerate() {
        if index > 0 && insn.raw == [0x99]
            && long_value_sub(&body[index - 1..]).is_some_and(|sub| sub.0 == offset)
        {
            return true;
        }
        if matches!(insn.id, X86_INS_ADC | X86_INS_SBB) && !has_pfx(&insn.raw, b"\xf0") {
            let operands = insn.op_str.replace(' ', "");
            if operands.contains(&low_compact) || operands.contains(&high_compact) {
                return true;
            }
        }
        if insn.id == X86_INS_PUSH && insn.op_str.contains(&low_operand)
            && body.get(index + 1).is_some_and(|next| {
                next.id == X86_INS_PUSH && next.op_str.contains(&high_operand)
            })
        {
            return true;
        }
    }
    let (loads, stores) = moved_halves(body, &[offset, high]);
    if !loads.values().any(|&half| half == offset) || !loads.values().any(|&half| half == high) {
        return false;
    }
    if stores.keys().any(|address| long_globals.contains(address)) {
        return true;
    }
    let stores: Vec<_> = stores.into_iter().collect();
    stores.windows(2).any(|pair| pair[1].0 - pair[0].0 == 2 && pair[1].1 != pair[0].1)
}

/// The LongInt idioms of TPC 7.0 on a value parameter whose low word is at
/// `[bp+offset]`: a load into dx:ax, or a
/// compare in memory of the high word and then the low one. Two Word
/// parameters never take these. A push of both words does not count: it
/// also passes two Words on to another procedure (DIGIWARR at 0285h).
pub fn long_value_idiom(body: &[MInsn], offset: i64) -> bool {
    let frame = |insn: &MInsn, opcode: u8, modrm: u8| -> Option<i64> {
        match insn.raw.as_slice() {
            &[op, mode, at] if op == opcode && mode == modrm && !insn.reloc => Some(i64::from(at as i8)),
            _ => None,
        }
    };
    let compare = |insn: &MInsn| match insn.raw.as_slice() {
        &[0x83 | 0x81, 0x7e, at, ..] if !insn.reloc => Some(i64::from(at as i8)),
        _ => None,
    };
    body.windows(2).any(|pair| {
        frame(&pair[0], 0x8b, 0x46) == Some(offset) && frame(&pair[1], 0x8b, 0x56) == Some(offset + 2)
    }) || body.iter().enumerate().any(|(index, insn)| {
        compare(insn) == Some(offset + 2)
            && body.get(index + 1).is_some_and(|jump| matches!(jump.raw.as_slice(), [0x7f | 0x7c | 0x75, _]))
            && body.iter().skip(index + 2).take(2).any(|low| compare(low) == Some(offset))
    })
}

/// Code that can call a routine: its segment, whether it belongs to the
/// program (`main`) or to a unit, and the instructions.
pub(crate) type Caller<'a> = (i64, &'static str, &'a [MInsn]);

/// A word parameter that the routine never reads is a Byte if every caller
/// loads only AL with a constant for it.
pub(crate) fn unused_bytes(
    paragraph: i64, own: &[(i64, &[MInsn])], callers: &[Caller<'_>], maps: &mut crate::s3::PopsMaps,
    slots: &mut indexmap::IndexMap<i64, Vec<ParamSlotMirror>>,
) {
    for &(start, body) in own {
        let Some(found) = slots.get_mut(&start) else { continue };
        for index in 0..found.len() {
            let slot = &found[index];
            if slot.size != 2 || slot.is_var || slot.is_link || slot.is_result || slot.typename != "Word"
                || body.iter().any(|insn| parameter_operands(insn).iter().any(|&(at, size)| {
                    at < slot.offset + 2 && slot.offset < at + size
                }))
            {
                continue;
            }
            let after = found[index + 1..].iter().filter(|slot| !slot.is_result).map(|slot| slot.size).sum();
            let mut called = false;
            let byte = callers.iter().all(|&(segment, kind, code)| {
                maps.paragraph = segment;
                code.iter().enumerate().filter(|(_, insn)| {
                    insn.far_call == Some((paragraph, start))
                        || segment == paragraph && insn.raw.first() == Some(&0xe8) && insn.branch_target == Some(start)
                }).all(|(call, _)| {
                    called = true;
                    crate::s3::argument_push(code, call, after, kind, maps).is_some_and(|push| {
                        code[push].raw == [0x50] && push > 0 && matches!(code[push - 1].raw.as_slice(), [0xb0, _])
                    })
                })
            });
            if called && byte { found[index].typename = "Byte".into(); }
        }
    }
}

/// Join two Word value slots into one LongInt where the body uses them as
/// one (`long_value_idiom`). Slots are sorted from the highest offset.
pub fn join_long_values(body: &[MInsn], slots: &mut Vec<ParamSlotMirror>) {
    let mut index = 0;
    while index + 1 < slots.len() {
        let (high, low) = (&slots[index], &slots[index + 1]);
        let word = |slot: &ParamSlotMirror| {
            slot.size == 2 && !slot.is_var && !slot.is_link && !slot.is_result
                && matches!(slot.typename.as_str(), "Word" | "Integer")
        };
        if word(high) && word(low) && high.offset == low.offset + 2 && long_value_idiom(body, low.offset) {
            slots[index + 1] = slot(low.offset, 4, false, "LongInt", None);
            slots.remove(index);
        }
        index += 1;
    }
}

/// Helpers that move a Real slot, rather than operating on Real registers.
pub fn real_slot_helpers(helpers: &HelperNames) -> HashSet<i64> {
    helpers.iter().filter_map(|(&offset, name)| {
        matches!(name.as_str(), "real_load" | "real_store").then_some(offset)
    }).collect()
}

/// A zero-extended word read through a var slot vetoes changing it to Integer.
/// Whether an unsigned comparison, product or quotient uses the word at
/// `[bp+offset]`.
pub(crate) fn unsigned_word(body: &[MInsn], offset: i64) -> bool {
    let reads = |insn: &MInsn| {
        let displacement = match insn.raw.as_slice() {
            &[0x8b | 0x3b | 0x83, modrm, low, ..] if modrm & 0xc7 == 0x46 => i64::from(low as i8),
            &[0x8b | 0x3b | 0x81 | 0x83, modrm, low, high, ..] if modrm & 0xc7 == 0x86 => i64::from(i16::from_le_bytes([low, high])),
            &[0xf7, modrm @ (0x66 | 0x76), low] if modrm != 0 => i64::from(low as i8),
            _ => return false,
        };
        displacement == offset
    };
    body.iter().enumerate().filter(|(_, insn)| !insn.reloc && reads(insn)).any(|(at, insn)| {
        if insn.raw[0] == 0xf7 {
            return true;
        }
        let next = &body[at + 1..];
        // A loaded value is compared or widened before anything else.
        let used = if insn.raw[0] == 0x8b { next.iter().take(2).position(|next| {
            matches!(next.raw.first(), Some(0x3b | 0x3d)) || matches!(next.raw.as_slice(), [0x31 | 0x33, 0xd2])
        }) } else { None };
        match used {
            Some(step) if matches!(next[step].raw.as_slice(), [0x31 | 0x33, 0xd2]) => true,
            Some(step) => next.get(step + 1).is_some_and(|jump| matches!(jump.raw.first(), Some(0x72 | 0x73 | 0x76 | 0x77))),
            None => insn.raw[0] != 0x8b && next.first().is_some_and(|jump| matches!(jump.raw.first(), Some(0x72 | 0x73 | 0x76 | 0x77))),
        }
    })
}

/// For a program of Integers, keep Word only where the code treats a
/// parameter as unsigned.
pub(crate) fn prefer_integers(body: &[MInsn], slots: &mut [ParamSlotMirror]) {
    for slot in slots {
        if slot.typename == "Word" && slot.size == 2 && !slot.is_var && !slot.is_link && !slot.is_result
            && !unsigned_word(body, slot.offset)
        {
            slot.typename = "Integer".into();
        }
    }
}

pub fn var_word_slot_unsigned(body: &[MInsn], slot_offset: i64) -> bool {
    static LOAD: LazyLock<Regex> = LazyLock::new(|| Regex::new(
        r"^mov (?:ax|bx|cx|dx|si|di), (?:word ptr )?es:\[(ax|bx|cx|dx|si|di|bp)\]$",
    ).unwrap());
    static LES: LazyLock<Regex> = LazyLock::new(|| Regex::new(
        r"^les (ax|bx|cx|dx|si|di|bp), .*\[bp \+ (0x[0-9a-f]+|\d+)\]$",
    ).unwrap());
    static WRITE: LazyLock<Regex> = LazyLock::new(|| Regex::new(
        r"^(?:mov|lea|pop|xchg|add|adc|sub|sbb|and|or|xor|shl|shr|sar|rol|ror|rcl|rcr|inc|dec|neg|not) (ax|bx|cx|dx|si|di|bp|sp)\b",
    ).unwrap());
    for (index, pair) in body.windows(2).enumerate() {
        if pair[1].mnemonic != "xor" || pair[1].op_str != "dx, dx" {
            continue;
        }
        let load = pair[0].text();
        let Some(read) = LOAD.captures(&load) else { continue };
        let reg = &read[1];
        for insn in body[..index].iter().rev() {
            if match insn.id {
                X86_INS_LCALL | X86_INS_IRET => true,
                X86_INS_CALL | X86_INS_RETF => !has_pfx(&insn.raw, b"\xf2"),
                X86_INS_RET => !has_pfx(&insn.raw, b"\xf2\xf3"),
                X86_INS_DIV | X86_INS_IDIV | X86_INS_MUL | X86_INS_IMUL => matches!(reg, "ax" | "dx"),
                _ => false,
            } {
                break;
            }
            let text = insn.text();
            if insn.id == X86_INS_LES {
                if insn.op_str.split_once(',').map(|(dst, _)| dst) != Some(reg) {
                    continue;
                }
                let read_offset = LES.captures(&text).and_then(|parts| {
                    let offset = &parts[2];
                    match offset.strip_prefix("0x") {
                        Some(hex) => i64::from_str_radix(hex, 16).ok(),
                        None => offset.parse().ok(),
                    }
                });
                if read_offset == Some(slot_offset) {
                    return true;
                }
                break;
            }
            if WRITE.captures(&text).is_some_and(|parts| &parts[1] == reg) {
                break;
            }
        }
    }
    false
}

/// Check three words for Real operations or a coherent six-byte transfer.
pub fn is_real_slot(body: &[MInsn], offset: i64, real_helpers: &HashSet<i64>) -> bool {
    static FPU: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\b(fld|fstp|fadd|fsub|fmul|fdiv|fcomp)\b").unwrap());
    if body.iter().any(|insn| {
        FPU.is_match(&insn.text())
            || insn.id == X86_INS_LCALL && insn.far_call.is_some_and(|(_, off)| real_helpers.contains(&off))
    }) {
        return true;
    }
    let Some(last) = offset.checked_add(4) else { return false };
    let (loads, stores) = moved_halves(body, &[offset, offset + 2, last]);
    if loads.values().collect::<HashSet<_>>().len() != 3 {
        return false;
    }
    let stores: Vec<_> = stores.into_iter().collect();
    stores.windows(3).any(|triple| {
        let [(a, low), (b, mid), (c, high)] = triple else { unreachable!() };
        b - a == 2 && c - b == 2 && low != mid && low != high && mid != high
    })
}

/// The bp displacement of `mov reg, [bp+disp]`, with the register number.
fn frame_load(insn: &MInsn) -> Option<(u8, i64)> {
    if insn.reloc {
        return None;
    }
    match *insn.raw.as_slice() {
        [0x8b, modrm, disp] if modrm & 0xc7 == 0x46 => Some((modrm >> 3 & 7, i64::from(disp as i8))),
        [0x8b, modrm, low, high] if modrm & 0xc7 == 0x86 => {
            Some((modrm >> 3 & 7, i64::from(i16::from_le_bytes([low, high]))))
        }
        _ => None,
    }
}

/// The bp displacement of `push word ptr [bp+disp]`.
fn frame_push(insn: &MInsn) -> Option<i64> {
    if insn.reloc {
        return None;
    }
    match *insn.raw.as_slice() {
        [0xff, 0x76, disp] => Some(i64::from(disp as i8)),
        [0xff, 0xb6, low, high] => Some(i64::from(i16::from_le_bytes([low, high]))),
        _ => None,
    }
}

/// Parameters that the body moves as one Real: three words loaded into
/// dx:bx:ax or cx:si:di, or pushed high word first, right before a System
/// routine that takes a Real (probes FUNC and WRITE).
pub fn real_parameter_cells(body: &[MInsn], takes_real: impl Fn(&MInsn) -> bool) -> HashSet<i64> {
    let mut cells = HashSet::new();
    for (index, three) in body.windows(3).enumerate() {
        let loads: Option<Vec<_>> = three.iter().map(frame_load).collect();
        let cell = match loads.as_deref() {
            Some(&[(r0, d0), (r1, d1), (r2, d2)])
                if ([r0, r1, r2] == [0, 3, 2] || [r0, r1, r2] == [1, 6, 7]) && d1 == d0 + 2 && d2 == d0 + 4 =>
            {
                d0
            }
            _ => match three.iter().map(frame_push).collect::<Option<Vec<_>>>().as_deref() {
                Some(&[p0, p1, p2]) if p1 == p2 + 2 && p0 == p2 + 4 => p2,
                _ => continue,
            },
        };
        if cell <= 0 {
            continue;
        }
        // The value goes to the routine before anything else is called.
        let consumer = body[index + 3..].iter().take(8).find(|insn| {
            insn.id == X86_INS_LCALL || insn.branch_target.is_some() || insn.mnemonic.starts_with("ret")
        });
        if consumer.is_some_and(&takes_real) {
            cells.insert(cell);
        }
    }
    cells
}

/// Join the value slots that tile six bytes into one Real slot where `cells`
/// says so.
pub fn join_real_slots(mut slots: Vec<ParamSlotMirror>, cells: &HashSet<i64>) -> Vec<ParamSlotMirror> {
    let scalar = |slot: &ParamSlotMirror| {
        matches!(slot.typename.as_str(), "Word" | "Integer" | "LongInt" | "Byte")
            && !slot.is_var && !slot.is_link && !slot.is_result
    };
    for &cell in cells {
        let mut inside: Vec<_> = slots.iter().filter(|slot| slot.offset < cell + 6 && cell < slot.offset + slot.size)
            .collect();
        inside.sort_by_key(|slot| slot.offset);
        let mut cursor = cell;
        for slot in &inside {
            if slot.offset != cursor || !scalar(slot) {
                cursor = -1;
                break;
            }
            cursor += slot.size;
        }
        if cursor != cell + 6 {
            continue;
        }
        slots.retain(|slot| !(cell..cell + 6).contains(&slot.offset));
        slots.push(slot(cell, 6, false, "Real", None));
    }
    slots.sort_by_key(|slot| std::cmp::Reverse(slot.offset));
    slots
}

#[cfg(test)]
mod real_tests {
    use super::{join_real_slots, real_parameter_cells, slot};

    #[test]
    fn three_words_for_a_real_routine_are_one_real() {
        let code = |bytes: &[u8]| crate::s6::disassemble_rs(bytes, 0, &Default::default());
        // `F := X / 2` in `corpus/synthetic/small/M18.EXE`: X goes to the divide.
        let body = code(&[
            0x8b, 0x46, 0x04, 0x8b, 0x5e, 0x06, 0x8b, 0x56, 0x08,
            0xb9, 0x82, 0x00, 0x31, 0xf6, 0x31, 0xff, 0x9a, 0xf2, 0x0a, 0x08, 0x00,
        ]);
        let real = |insn: &crate::s6::MInsn| insn.far_call == Some((8, 0xaf2));
        assert_eq!(real_parameter_cells(&body, real), [4].into());
        assert!(real_parameter_cells(&body, |_| false).is_empty());
        // `WriteLn(R)` in `corpus/synthetic/small/N30.EXE` pushes the high word first.
        let pushes = code(&[0xff, 0x76, 0x08, 0xff, 0x76, 0x06, 0xff, 0x76, 0x04, 0x9a, 0x93, 0x06, 0x06, 0x00]);
        assert_eq!(real_parameter_cells(&pushes, |insn| insn.far_call.is_some()), [4].into());
        let words = vec![slot(8, 2, false, "Word", None), slot(6, 2, false, "Word", None), slot(4, 2, false, "Word", None)];
        assert_eq!(join_real_slots(words.clone(), &[4].into()), [slot(4, 6, false, "Real", None)]);
        let var = vec![slot(8, 2, false, "Word", None), slot(4, 4, true, "Word", None)];
        assert_eq!(join_real_slots(var.clone(), &[4].into()), var, "a var slot stays");
        assert_eq!(join_real_slots(words.clone(), &[6].into()), words, "the slots must tile the Real");
    }
}

/// Infer an unused slot only if all parsed callers cover it the same way.
pub fn hole_cover(
    shapes: &[PushShape], base: i64, top: i64, offset: i64, end: i64,
) -> Vec<(i64, &'static str)> {
    let mut agreed = None;
    for site in shapes {
        let mut hi = top;
        let mut spans = Vec::new();
        for (kind, count) in site {
            let Some(lo) = count.checked_mul(2).and_then(|width| hi.checked_sub(width)) else {
                return Vec::new();
            };
            if hi > offset && lo < end {
                let spelling = match (kind.as_str(), *count) {
                    ("far", 2) if offset <= lo && hi <= end => "Pointer",
                    ("global_long", 2) if offset <= lo && hi <= end => "LongInt",
                    ("word", 1) if offset <= lo && hi <= end => "Word",
                    _ => return Vec::new(),
                };
                spans.push((lo, hi, spelling));
            }
            hi = lo;
        }
        if hi != base {
            return Vec::new();
        }
        spans.sort_unstable();
        let mut cursor = offset;
        let mut sequence = Vec::new();
        for (lo, hi, kind) in spans {
            if lo != cursor {
                return Vec::new();
            }
            sequence.push((hi - lo, kind));
            cursor = hi;
        }
        if cursor != end || agreed.as_ref().is_some_and(|previous| previous != &sequence) {
            return Vec::new();
        }
        agreed = Some(sequence);
    }
    agreed.unwrap_or_default()
}

/// Source and destination displacements of a LongInt copy.
pub(crate) fn param_long_copy(body: &[MInsn], pos: usize) -> Option<(i64, i64)> {
    let window = body.get(pos..pos + 5)?;
    let [low, high, les, ax, dx] = window else { return None };
    let [0x8b, 0x46, disp @ 1..=125] = *low.raw.as_slice() else { return None };
    let [0xc4, 0x7e, depth @ 1..=127] = *les.raw.as_slice() else { return None };
    if high.raw != [0x8b, 0x56, disp + 2] || ax.raw != [0x26, 0x89, 0x05]
        || dx.raw != [0x26, 0x89, 0x55, 0x02] || window.iter().any(|ins| ins.reloc)
    {
        return None;
    }
    Some((disp.into(), depth.into()))
}

fn copied_long_pair(body: &[MInsn], off: i64, touched: &Accesses, slots: &[ParamSlotMirror]) -> bool {
    let &[pos] = touched[&off].1.as_slice() else { return false };
    if touched[&(off + 2)].1 != [pos + 1] || touched.contains_key(&(off + 1))
        || touched.contains_key(&(off + 3))
    {
        return false;
    }
    let Some((disp, depth)) = param_long_copy(body, pos) else { return false };
    disp == off && slots.iter().any(|s| s.offset == depth && s.is_var && s.typename == "LongInt")
        && !body.iter().any(|ins| ins.branch_target.is_some_and(|target| {
            body[pos + 1..pos + 5].iter().any(|i| i.addr == target)
        }))
}

/// Resolve all recovered slots, requiring an exact callee and caller layout.
/// The instructions of a value string copy by TPC 5.x.
pub(crate) const STRING_COPY: usize = 9;

/// The parameter, the depth of its copy and the capacity, for the call of
/// the string store with which TPC 5.x copies a value string on entry.
pub(crate) fn copied_string(code: &[MInsn]) -> Option<(i64, i64, i64)> {
    let [load, es, source, local, ss, target, size, push, call, ..] = code else { return None };
    let &[0xc4, 0x7e, parameter] = load.raw.as_slice() else { return None };
    let depth = match local.raw.as_slice() {
        &[0x8d, 0x7e, low] => -i64::from(low as i8),
        &[0x8d, 0xbe, low, high] => -i64::from(i16::from_le_bytes([low, high])),
        _ => return None,
    };
    let &[0xb8, low, high] = size.raw.as_slice() else { return None };
    let capacity = i64::from(u16::from_le_bytes([low, high]));
    (es.raw == [0x06] && source.raw == [0x57] && ss.raw == [0x16] && target.raw == [0x57] && push.raw == [0x50]
        && call.far_call.is_some() && depth > capacity && (1..=255).contains(&capacity) && (parameter as i8) > 0)
        .then_some((i64::from(parameter), depth, capacity))
}

/// Type the value strings that the entry of a TPC 5.x routine copies.
pub(crate) fn type_copied_strings(body: &[MInsn], slots: &mut [ParamSlotMirror]) {
    let mut rest = body;
    while let Some((parameter, _, capacity)) = copied_string(rest) {
        for slot in slots.iter_mut().filter(|slot| slot.offset == parameter && slot.is_var && slot.typename == "string") {
            slot.is_var = false;
            slot.capacity = Some(capacity).filter(|&capacity| capacity < 255);
        }
        rest = &rest[STRING_COPY..];
    }
}

pub fn recover_parameters(
    body: &[MInsn], ret_bytes: i64, far: bool, pushes: &[i64],
    long_globals: &HashSet<i64>, helpers: &HelperNames, push_shapes: &[PushShape],
) -> Result<(Vec<ParamSlotMirror>, String), String> {
    let base: i64 = if far { 6 } else { 4 };
    let top = base.checked_add(ret_bytes).ok_or_else(|| "parameter extent overflow".to_owned())?;
    let touched = access_inventory(body);
    let real_helpers = real_slot_helpers(helpers);
    let mut slots = Vec::new();
    let mut reasons = Vec::new();
    let mut cursor = base;
    while cursor < top {
        let Some((width, positions)) = touched.get(&cursor) else {
            let end = touched.range(cursor + 1..).next().map_or(top, |(&next, _)| next.min(top));
            let odd_inside = touched.range(cursor..end).any(|(&offset, _)| offset % 2 != 0);
            let covered = if end - cursor == 2 && !odd_inside {
                vec![(2, "Word")]
            } else if !odd_inside {
                hole_cover(push_shapes, base, top, cursor, end)
            } else {
                Vec::new()
            };
            if covered.is_empty() {
                return Err(format!("unaccessed slot at +{cursor}"));
            }
            for (size, kind) in covered {
                slots.push(slot(cursor, size, false, kind, None));
                reasons.push(if kind == "Pointer" { format!("unused-ptr@{cursor}") }
                             else { format!("unused@{cursor}") });
                cursor += size;
            }
            continue;
        };
        if *width >= 4 || (top - cursor >= 4 && !touched.contains_key(&(cursor + 2))
            && touched.range(cursor + 1..cursor + 4).next().is_some())
        {
            let Some((parameter, reason)) = far_slot(body, cursor, helpers) else {
                return Err(reasons.pop().unwrap_or_else(|| format!("opaque far slot at +{cursor}")));
            };
            slots.push(parameter);
            reasons.push(reason);
            cursor += 4;
            continue;
        }
        if *width == 2 && top - cursor >= 6 && touched.contains_key(&(cursor + 2))
            && touched.contains_key(&(cursor + 4)) && is_real_slot(body, cursor, &real_helpers)
        {
            slots.push(slot(cursor, 6, false, "Real", None));
            reasons.push(format!("real@{cursor}"));
            cursor += 6;
            continue;
        }
        if *width == 2 && top - cursor >= 4 && touched.get(&(cursor + 2)).is_some_and(|(width, _)| *width == 2)
            && (is_long_pair(body, cursor, long_globals)
                || copied_long_pair(body, cursor, &touched, &slots))
        {
            slots.push(slot(cursor, 4, false, "LongInt", None));
            reasons.push(format!("long@{cursor}"));
            cursor += 4;
            continue;
        }
        let kind = scalar_kind(body, cursor, *width, positions);
        slots.push(slot(cursor, 2, false, kind, None));
        reasons.push(format!("{kind}@{cursor}"));
        cursor += 2;
    }
    if cursor != top {
        return Err(format!("slots overshoot +{top}"));
    }
    for (&offset, (width, positions)) in touched.range(top..) {
        if *width >= 4 && positions.iter().any(|&position| {
            string_copy(body, position, helpers).is_some_and(|(incoming, _)| !incoming)
        }) {
            let mut parameter = slot(offset, 4, false, "string", None);
            parameter.is_result = true;
            slots.push(parameter);
            reasons.push(format!("result@{offset}"));
        }
    }
    let want = ret_bytes + if slots.iter().any(|parameter| parameter.is_result) { 4 } else { 0 };
    if let Some(total) = pushes.iter().find(|&&total| total != want && total != ret_bytes) {
        return Err(format!("caller pushes {total} != ret {ret_bytes}"));
    }
    slots.sort_by_key(|parameter| std::cmp::Reverse(parameter.offset));
    Ok((slots, reasons.join("; ")))
}

#[cfg(test)]
mod unused_byte_tests {
    use super::{slot, unused_bytes};

    fn kind(push: &[u8]) -> String {
        // PUSH the word, then the address of a string, and CALL 0.
        let code = [push, &[0x50, 0xbf, 0x50, 0, 0x1e, 0x57, 0xe8]].concat();
        let next = 0x100 + code.len() as i64 + 2;
        let code = [code, (-next as i16).to_le_bytes().to_vec()].concat();
        let caller = crate::s6::disassemble_rs(&code, 0x100, &Default::default());
        let body = crate::s6::disassemble_rs(&[0xc4, 0x7e, 4], 0, &Default::default());
        let mut slots = [(0, vec![slot(8, 2, false, "Word", None), slot(4, 4, true, "string", None)])].into();
        let mut maps = crate::s3::PopsMaps {
            paragraph: 0, system_seg: 8, unit_rets: Default::default(), pre_rets: Default::default(),
            helper_pops: Default::default(),
        };
        unused_bytes(0, &[(0, &body)], &[(0, "main", &caller)], &mut maps, &mut slots);
        slots[&0][0].typename.clone()
    }

    #[test]
    fn an_unread_word_loaded_in_al_is_a_byte() {
        assert_eq!(kind(&[0xb0, 0]), "Byte");
        assert_eq!(kind(&[0x31, 0xc0]), "Word");
    }
}
