//! Local storage for checked TP 5.5 frames, in Pascal declaration order.

use crate::s1a::bp_operands;
use crate::s6::MInsn;
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Unknown,
    Byte,
    Integer,
    Real,
    Conflict,
}

// Each slot represents one byte, starting at BP-1. A word must agree at
// both bytes; a partial access must not leave the other half as a scalar.
fn observe(slots: &mut [Access], insn: &MInsn) -> Option<usize> {
    if !insn.op_str.contains("[bp") {
        return Some(0);
    }
    // An indexed operand can alias any local. The shared decoder only
    // reports constant displacements.
    let operands = bp_operands(insn.id, &insn.op_str);
    let &[(offset, size)] = operands.as_slice() else {
        return None;
    };
    if offset >= 0 {
        return Some(0);
    }
    let depth = usize::try_from(-offset).ok()?;
    if depth > slots.len() {
        return None;
    }
    // LEA takes an address without encoding an extent. In particular a
    // length-byte store followed by a string call is not a Byte variable.
    // Reserve from this address up to BP; deeper slots remain independent.
    if insn.mnemonic == "lea" {
        return Some(depth);
    }
    let width = usize::try_from(size).ok()?;
    let access = match width {
        1 => Access::Byte,
        2 if depth % 2 == 0 => Access::Integer,
        2 | 4 => Access::Conflict,
        _ => return Some(depth),
    };
    for slot in slots.get_mut(depth.checked_sub(width)?..depth)? {
        *slot = if insn.reloc || (*slot != Access::Unknown && *slot != access) {
            Access::Conflict
        } else {
            access
        };
    }
    Some(0)
}

// A constant triple is compatible with a Real, but only AX:BX:DX
// transfers provide evidence for declaring one.
fn triple(code: &[MInsn], targets: &BTreeSet<i64>) -> Option<(usize, bool)> {
    let op = *code.first()?.raw.first()?;
    let regs = match op {
        0x89 | 0x8b => [0, 3, 2],
        0xc7 => [0; 3],
        _ => return None,
    };
    let mut base = 0;
    for (i, reg) in regs.into_iter().enumerate() {
        let insn = code.get(i)?;
        if insn.reloc || insn.raw.first() != Some(&op)
            || (i > 0 && (code[i - 1].end() != insn.addr || targets.contains(&insn.addr)))
        {
            return None;
        }
        let disp = match &insn.raw[1..] {
            [m, d, ..] if *m == 0x46 | reg << 3 => i64::from(*d as i8),
            [m, a, b, ..] if *m == 0x86 | reg << 3 => i64::from(i16::from_le_bytes([*a, *b])),
            _ => return None,
        };
        if i == 0 {
            base = disp;
        } else if disp != base + 2 * i as i64 {
            return None;
        }
    }
    Some((usize::try_from(-base).ok()?, op != 0xc7))
}

fn mark_reals(slots: &mut [Access], code: &[MInsn], reserved: usize) {
    let targets = code.iter().filter_map(|i| i.branch_target).collect();
    let mut candidates = BTreeSet::new();
    let mut owners = vec![None; slots.len()];
    let mut pos = 0;
    while pos < code.len() {
        if let Some((depth, transfer)) = triple(&code[pos..], &targets)
            .filter(|(d, _)| *d >= 6 && *d <= slots.len() && d % 2 == 0)
        {
            if transfer {
                candidates.insert(depth);
            }
            for owner in &mut owners[depth - 6..depth] {
                if *owner.get_or_insert(depth) != depth {
                    *owner = Some(0);
                }
            }
            pos += 3;
        } else {
            let insn = &code[pos];
            for (off, _) in bp_operands(insn.id, &insn.op_str) {
                if off < 0 && -off <= slots.len() as i64 {
                    owners[(-off - 1) as usize] = Some(0);
                }
            }
            pos += 1;
        }
    }
    for depth in candidates {
        let span = depth - 6..depth;
        let clean = span.start >= reserved
            && owners[span.clone()].iter().all(|o| *o == Some(depth))
            && slots[span.clone()].iter().all(|s| *s == Access::Integer);
        slots[span].fill(Access::Conflict);
        if clean {
            slots[depth - 1] = Access::Real;
        }
    }
}

// TP 5.5 aligns objects larger than one byte at an even BP displacement.
// Split off the final byte when the gap ends on an odd displacement.
fn reserve(lines: &mut Vec<String>, start: usize, end: usize) {
    let aligned = end & !1;
    if aligned > start {
        let size = aligned - start;
        lines.push(format!("Reserved{aligned:04X}: array[1..{size}] of Byte;"));
    }
    if end > start && end != aligned {
        lines.push(format!("Reserved{end:04X}: Byte;"));
    }
}

/// Return unindented declaration lines, excluding the implicit result.
/// `locals` includes the result and final stack allocation padding.
pub fn declarations(code: &[MInsn], locals: i64, result: Option<&str>) -> Vec<String> {
    let implicit = match result {
        None => 0,
        Some("Byte" | "Boolean" | "Char") => 1,
        Some("Integer" | "Word") => 2,
        Some("LongInt" | "Pointer") => 4,
        Some("Real") => 6,
        Some("String") => 256,
        _ => return Vec::new(),
    };
    if !(2..=0x8000).contains(&locals) || locals % 2 != 0 || locals as usize <= implicit {
        return Vec::new();
    }
    let size = locals as usize;
    let mut slots = vec![Access::Unknown; size];
    let mut reserved = implicit;
    for insn in code {
        reserved = reserved.max(observe(&mut slots, insn).unwrap_or(size));
        if reserved == size {
            break;
        }
    }
    mark_reals(&mut slots, code, reserved);
    let mut lines = Vec::new();
    let mut cursor = implicit;
    for depth in reserved + 1..=size {
        let (width, ty) = match slots[depth - 1] {
            Access::Byte => (1, "Byte"),
            Access::Real => (6, "Real"),
            Access::Integer if depth % 2 == 0 && depth - 2 >= reserved
                && slots[depth - 2] == Access::Integer => (2, "Integer"),
            _ => continue,
        };
        reserve(&mut lines, cursor, depth - width);
        lines.push(format!("L{depth:04X}: {ty};"));
        cursor = depth;
    }
    reserve(&mut lines, cursor, size);
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(raw: &[u8]) -> Vec<MInsn> {
        crate::s6::disassemble_rs(raw, 0, &Default::default())
    }

    #[test]
    fn real_transfer_is_not_three_scalars() {
        let code = decode(&[0x8b, 0x46, 0xfa, 0x8b, 0x5e, 0xfc, 0x8b, 0x56, 0xfe]);
        assert_eq!(declarations(&code, 6, None), ["L0006: Real;"]);
        let stores = decode(&[0x89, 0x46, 0xfa, 0x89, 0x5e, 0xfc, 0x89, 0x56, 0xfe]);
        assert_eq!(declarations(&stores, 6, None), ["L0006: Real;"]);
        for extra in [&[0x8b, 0x46, 0xfc][..], &[0x88, 0x46, 0xff], &[0x8d, 0x7e, 0xfa]] {
            let mut mixed = code.clone();
            mixed.extend(decode(extra));
            assert_eq!(declarations(&mixed, 6, None), ["Reserved0006: array[1..6] of Byte;"]);
        }
        let mut branch = code.clone();
        branch[0].branch_target = Some(branch[1].addr);
        assert!(!declarations(&branch, 6, None).iter().any(|s| s.contains("Real")));
    }

    #[test]
    fn packed_bytes_and_aligned_words_after_boolean_result() {
        let code = decode(&[
            0xc6, 0x46, 0xfe, 2, 0xc6, 0x46, 0xfd, 3,
            0xc7, 0x46, 0xfa, 4, 0, 0x8a, 0x46, 0xff,
        ]);
        assert_eq!(declarations(&code, 6, Some("Boolean")), [
            "L0002: Byte;", "L0003: Byte;", "Reserved0004: array[1..1] of Byte;",
            "L0006: Integer;",
        ]);
    }

    #[test]
    fn gaps_arguments_and_long_displacements() {
        let code = decode(&[0x8b, 0x46, 4, 0x89, 0x86, 0xfc, 0xfe, 0x8b, 0x46, 0xfe]);
        assert_eq!(declarations(&code, 260, Some("Integer")), [
            "Reserved0102: array[1..256] of Byte;", "L0104: Integer;",
        ]);
    }

    #[test]
    fn reject_aliases_and_string_length_as_scalar() {
        for raw in [
            &[0x8b, 0x46, 0xfe, 0x88, 0x46, 0xff][..],
            &[0x8a, 0x46, 0xfe, 0x8d, 0x7e, 0xfe],
            &[0x8b, 0x46, 0xfe, 0x89, 0x43, 0xfa],
            &[0x8b, 0x46, 0xfe, 0x89, 0x46, 0xfd],
        ] {
            assert_eq!(declarations(&decode(raw), 4, None), ["Reserved0004: array[1..4] of Byte;"]);
        }
        let code = decode(&[0xc6, 0x86, 0, 0xff, 0, 0x8d, 0xbe, 0, 0xff, 0xff, 0x86, 0xfe, 0xfe]);
        assert_eq!(declarations(&code, 258, None), [
            "Reserved0100: array[1..256] of Byte;", "L0102: Integer;",
        ]);
    }

    #[test]
    fn invalid_frames_and_relocations() {
        let mut code = decode(&[0x8b, 0x46, 0xfe]);
        code[0].reloc = true;
        assert_eq!(declarations(&code, 2, None), ["Reserved0002: array[1..2] of Byte;"]);
        for size in [-2, 0, 1, 3, i64::MAX] {
            assert!(declarations(&code, size, None).is_empty());
        }
        assert!(declarations(&code, 2, Some("Integer")).is_empty());
        assert!(declarations(&code, 4, Some("unknown")).is_empty());
    }
}
