//! Direct byte conditions in TP 5.5 near procedures.

use crate::s6::MInsn;
use crate::tp55_context::Facts;

// The caller of this helper has checked the ModRM register field.
fn memory(modrm: u8, disp: &[u8]) -> Option<String> {
    let offset = match (modrm & 0xc7, disp) {
        (0x06, &[lo, hi]) => return Some(format!("B{:04X}", u16::from_le_bytes([lo, hi]))),
        (0x46, &[d]) => i16::from(d as i8),
        (0x86, &[lo, hi]) => i16::from_le_bytes([lo, hi]),
        _ => return None,
    };
    match offset {
        ..=-1 => Some(format!("L{:04X}", offset.unsigned_abs())),
        4.. => Some(format!("A{offset:04X}")),
        _ => None,
    }
}

pub(crate) fn operands(code: &[MInsn]) -> Option<(usize, String, String)> {
    let left = match code.first()?.raw.as_slice() {
        [0x80, m, disp @ .., value] if m & 0x38 == 0x38 => {
            return Some((1, memory(*m, disp)?, value.to_string()));
        }
        [0xa0, lo, hi] => format!("B{:04X}", u16::from_le_bytes([*lo, *hi])),
        [0x8a, m, disp @ ..] if m & 0x38 == 0 => memory(*m, disp)?,
        _ => return None,
    };
    match code.get(1)?.raw.as_slice() {
        [0x3a, m, disp @ ..] if m & 0x38 == 0 => Some((2, left, memory(*m, disp)?)),
        [0x08, 0xc0] => Some((2, left, "0".into())),
        [0x24, mask] if code.get(2)?.raw == [0x08, 0xc0] => {
            Some((3, format!("({left} and {mask})"), "0".into()))
        }
        _ => None,
    }
}

/// Return the fallthrough predicate and forward skip. A Boolean truth test
/// and a Byte comparison with zero share an encoding, so use Byte names and
/// preserve the literal value. The caller checks the enclosing branch bounds.
pub fn condition(code: &[MInsn], _ctx: &Facts) -> Option<(usize, String, i64)> {
    byte_condition(code)
}

fn byte_condition(code: &[MInsn]) -> Option<(usize, String, i64)> {
    let (n, left, right) = operands(code)?;
    let jump = code.get(n)?;
    let &[mut op, disp] = jump.raw.as_slice() else { return None };
    if code[n - 1].raw == [0x08, 0xc0] && !matches!(op, 0x74 | 0x75) {
        return None;
    }
    let mut next = code[0].addr;
    for (index, insn) in code[..=n].iter().enumerate() {
        if !(0..=0xffff).contains(&next) || insn.addr != next || insn.reloc
            || insn.far_call.is_some() || (index < n && insn.branch_target.is_some())
        {
            return None;
        }
        next = insn.end();
    }
    let mut target = next + i64::from(disp as i8);
    if target <= next || target > 0xffff || jump.branch_target != Some(target) {
        return None;
    }
    let mut count = n + 1;
    // A long skip branches over a near JMP into the then arm.
    if let Some(long) = code.get(count).filter(|i| disp == 3 && i.raw.first() == Some(&0xe9)) {
        let &[_, lo, hi] = long.raw.as_slice() else { return None };
        if long.addr != next || long.reloc || long.far_call.is_some() {
            return None;
        }
        target = long.end() + i64::from(i16::from_le_bytes([lo, hi]));
        if target <= long.end() || target > 0xffff || long.branch_target != Some(target) {
            return None;
        }
        op ^= 1;
        count += 1;
    }
    let relation = match op {
        0x72 => ">=",
        0x73 => "<",
        0x74 => "<>",
        0x75 => "=",
        0x76 => ">",
        0x77 => "<=",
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
    fn boolean_and_unsigned_skips() {
        let code = decode(&[0x80, 0x3e, 0x6a, 2, 0, 0x74, 5]);
        assert_eq!(byte_condition(&code), Some((2, "B026A <> 0".into(), 0x10c)));
        for (op, relation) in [(0x72, ">="), (0x73, "<"), (0x74, "<>"),
            (0x75, "="), (0x76, ">"), (0x77, "<=")]
        {
            let code = decode(&[0x80, 0x7e, 0xff, 252, op, 5]);
            assert_eq!(byte_condition(&code), Some((2, format!("L0001 {relation} 252"), 0x10b)));
        }
    }

    #[test]
    fn long_skip_and_accumulator_tests() {
        let code = decode(&[0x80, 0x7e, 4, 1, 0x74, 3, 0xe9, 0x80, 0]);
        assert_eq!(byte_condition(&code), Some((3, "A0004 = 1".into(), 0x189)));
        let code = decode(&[0xa0, 4, 0, 0x24, 32, 8, 0xc0, 0x74, 5]);
        assert_eq!(byte_condition(&code), Some((4, "(B0004 and 32) <> 0".into(), 0x10e)));
        let code = decode(&[0x8a, 0x86, 0, 0xff, 0x3a, 0x46, 6, 0x75, 4]);
        assert_eq!(byte_condition(&code), Some((3, "L0100 = A0006".into(), 0x10d)));
    }

    #[test]
    fn declines_wrong_width_address_branch_or_metadata() {
        for raw in [
            &[0x83, 0x7e, 4, 1, 0x74, 5][..],
            &[0x80, 0x7e, 2, 1, 0x74, 5],
            &[0x80, 0x7f, 4, 1, 0x74, 5],
            &[0x80, 0x7e, 4, 1, 0x7c, 5],
            &[0x80, 0x7e, 4, 1, 0x74, 0xfa],
            &[0xe8, 0, 0, 8, 0xc0, 0x74, 5],
            &[0xa0, 4, 0, 8, 0xc0, 0x72, 5],
        ] {
            assert!(byte_condition(&decode(raw)).is_none());
        }
        let mut code = decode(&[0x80, 0x7e, 4, 1, 0x74, 3, 0xe9, 0x80, 0]);
        for i in 0..3 {
            code[i].reloc = true;
            assert!(byte_condition(&code).is_none());
            code[i].reloc = false;
        }
        code[2].branch_target = Some(0x190);
        assert!(byte_condition(&code).is_none());
    }
}
