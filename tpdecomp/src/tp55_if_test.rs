//! Direct Integer comparisons at the head of TP 5.5 conditionals.

use crate::s6::MInsn;

fn global(lo: u8, hi: u8) -> Option<String> {
    let offset = u16::from_le_bytes([lo, hi]);
    (offset != u16::MAX).then(|| format!("G{offset:04X}"))
}

// The caller checks the register field (/7 for CMP immediate, /0 for AX).
fn memory(modrm: u8, displacement: &[u8]) -> Option<String> {
    let offset = match (modrm & 0xc7, displacement) {
        (0x06, &[lo, hi]) => return global(lo, hi),
        (0x46, &[d]) => i16::from(d as i8),
        (0x86, &[lo, hi]) => i16::from_le_bytes([lo, hi]),
        _ => return None,
    };
    match offset {
        ..=-2 => Some(format!("L{:04X}", offset.unsigned_abs())),
        4.. => Some(format!("A{offset:04X}")),
        _ => None, // Would overlap saved BP or the return address.
    }
}

pub(crate) fn operands(code: &[MInsn]) -> Option<(usize, String, String)> {
    let left = match code.first()?.raw.as_slice() {
        [op @ (0x81 | 0x83), modrm, rest @ ..] if modrm & 0x38 == 0x38 => {
            let size = if *op == 0x83 { 1 } else { 2 };
            let (disp, immediate) = rest.split_at(rest.len().checked_sub(size)?);
            let value = match immediate {
                [d] => i16::from(*d as i8),
                [lo, hi] => i16::from_le_bytes([*lo, *hi]),
                _ => return None,
            };
            return Some((1, memory(*modrm, disp)?, value.to_string()));
        }
        [0xa1, lo, hi] => global(*lo, *hi)?,
        [0x8b, modrm, disp @ ..] if modrm & 0x38 == 0 => memory(*modrm, disp)?,
        _ => return None,
    };
    let (n, left) = match code.get(1)?.raw.as_slice() {
        [0x48] => (2, format!("{left} - 1")),
        [0x40] => (2, format!("{left} + 1")),
        _ => (1, left),
    };
    let [0x3b, modrm, disp @ ..] = code.get(n)?.raw.as_slice() else { return None };
    if modrm & 0x38 != 0 {
        return None;
    }
    Some((n + 1, left, memory(*modrm, disp)?))
}

/// Return (consumed instructions, fallthrough expression, forward skip address).
/// The caller checks the destination against the enclosing block and supplies
/// Integer declarations. Equality alone does not distinguish Integer from Word.
pub fn condition(code: &[MInsn]) -> Option<(usize, String, i64)> {
    let absolute = code.get(1).is_some_and(|i| i.raw == [9, 0xc0]);
    let (n, left, right) = if absolute {
        let (_, value) = crate::tp55_context::word(code)?;
        let [_, _, sign, neg, cmp, ..] = code else { return None };
        let [0x3d, lo, hi] = *cmp.raw.as_slice() else { return None };
        if sign.raw != [0x79, 2] || neg.raw != [0xf7, 0xd8] || sign.branch_target != Some(cmp.addr) {
            return None;
        }
        (5, format!("Abs({value})"), i16::from_le_bytes([lo,hi]).to_string())
    } else { operands(code)? };
    let jump = code.get(n)?;
    let mut next = code[0].addr;
    for insn in &code[..=n] {
        if !(0..=0xffff).contains(&next) || insn.addr != next || insn.reloc
            || insn.far_call.is_some()
        {
            return None;
        }
        next = insn.end();
    }
    if code[..n].iter().enumerate().any(|(j,i)| i.branch_target.is_some() && !(absolute && j == 2)) {
        return None;
    }
    let &[opcode, disp] = jump.raw.as_slice() else { return None };
    let mut target = next + i64::from(disp as i8);
    if jump.branch_target != Some(target) || target <= next || target > 0xffff {
        return None;
    }
    let mut count = n + 1;
    // Long skip: the short condition now branches into the then arm, past E9.
    let mut skip = opcode;
    if let Some(long) = code.get(count).filter(|i| disp == 3 && i.raw.first() == Some(&0xe9)) {
        let &[_, lo, hi] = long.raw.as_slice() else { return None };
        if long.addr != next || long.reloc || long.far_call.is_some() {
            return None;
        }
        target = long.end() + i64::from(i16::from_le_bytes([lo, hi]));
        if long.branch_target != Some(target) || target <= long.end() || target > 0xffff {
            return None;
        }
        count += 1;
        skip ^= 1;
    }
    let relation = match skip {
        0x74 => "<>",
        0x75 => "=",
        0x7c => ">=",
        0x7d => "<",
        0x7e => ">",
        0x7f => "<=",
        _ => return None,
    };
    Some((count, format!("{left} {relation} {right}"), target))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn decode(raw: &[u8]) -> Vec<MInsn> {
        disassemble_rs(raw, 0x100, &Default::default())
    }

    #[test]
    fn immediate_widths_and_signed_fallthrough() {
        for (opcode, op) in [(0x74, "<>"), (0x75, "="), (0x7c, ">="),
            (0x7d, "<"), (0x7e, ">"), (0x7f, "<=")]
        {
            let code = decode(&[0x83, 0x7e, 4, 0xfe, opcode, 5]);
            assert_eq!(condition(&code), Some((2, format!("A0004 {op} -2"), 0x10b)));
        }
        let code = decode(&[0x81, 0x3e, 0x34, 0x12, 0, 0x80, 0x7d, 4]);
        assert_eq!(condition(&code), Some((2, "G1234 < -32768".into(), 0x10c)));
    }

    #[test]
    fn direct_integer_pairs() {
        let code = decode(&[0xa1, 0x34, 0x12, 0x3b, 0x46, 0xfe, 0x74, 3]);
        assert_eq!(condition(&code), Some((3, "G1234 <> L0002".into(), 0x10b)));
        let code = decode(&[0x8b, 0x86, 0x00, 0xff, 0x3b, 6, 8, 0, 0x75, 4]);
        assert_eq!(condition(&code), Some((3, "L0100 = G0008".into(), 0x10e)));
    }

    #[test]
    fn long_skip_inverts_the_short_branch() {
        let mut code = decode(&[0x83, 0x3e, 8, 0, 0, 0x7f, 3, 0xe9, 0x80, 0]);
        assert_eq!(condition(&code), Some((3, "G0008 > 0".into(), 0x18a)));
        code[2].branch_target = Some(0x18b);
        assert!(condition(&code).is_none());
    }

    #[test]
    fn declines_non_integer_indirect_and_malformed_inputs() {
        for raw in [
            &[0x80, 0x7e, 4, 1, 0x75, 4][..], // Byte
            &[0x83, 0x7f, 4, 1, 0x75, 4], // BX
            &[0x83, 0x7e, 2, 1, 0x75, 4], // return address
            &[0x83, 0x46, 4, 1, 0x75, 4], // ADD
            &[0x83, 0x7e, 4, 1, 0x72, 4], // unsigned
            &[0x83, 0x7e, 4, 1, 0x75, 0xfa], // back edge
            &[0xe8, 0, 0, 0x3b, 0x46, 4, 0x75, 4],
            &[0x8b, 0x46, 4, 0x3b, 0x4e, 6, 0x75, 4], // CMP CX
        ] {
            assert!(condition(&decode(raw)).is_none());
        }
        let mut code = decode(&[0x83, 0x7e, 4, 1, 0x75, 4]);
        code[0].reloc = true;
        assert!(condition(&code).is_none());
        code[0].reloc = false;
        code[1].addr += 1;
        assert!(condition(&code).is_none());
    }
}
