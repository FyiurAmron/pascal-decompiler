//! Local storage for checked TP 5.5 frames, in Pascal declaration order.

use crate::s1a::bp_operands;
use crate::s6::MInsn;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Unknown,
    Byte,
    Integer,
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

// TP 5.5 transfers a Real through AX:BX:DX. Never split the same six
// bytes into three independent Integer declarations.
fn block_real(slots: &mut [Access], code: &[MInsn]) {
    for window in code.windows(3) {
        let mut depth = 0;
        let transfer = window.iter().zip([(0, 0), (3, 2), (2, 4)]).all(|(insn, (reg, delta))| {
            let [op @ (0x8b | 0x89), mode, ..] = insn.raw.as_slice() else {
                return false;
            };
            if *op != window[0].raw[0] || (mode >> 3) & 7 != reg {
                return false;
            }
            let Some(&(offset, 2)) = bp_operands(insn.id, &insn.op_str).first() else {
                return false;
            };
            if reg == 0 {
                depth = -offset;
            }
            offset == -depth + delta
        });
        if transfer && (6..=slots.len() as i64).contains(&depth) {
            slots[depth as usize - 6..depth as usize].fill(Access::Conflict);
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
    block_real(&mut slots, code);
    let mut lines = Vec::new();
    let mut cursor = implicit;
    for depth in reserved + 1..=size {
        let (width, ty) = match slots[depth - 1] {
            Access::Byte => (1, "Byte"),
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
        assert_eq!(declarations(&code, 6, None), ["Reserved0006: array[1..6] of Byte;"]);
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
