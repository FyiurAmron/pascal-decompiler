//! Signed Integer division in TP 5.5. IDIV leaves the quotient in AX;
//! the compiler exchanges AX and DX when the remainder is wanted.

use crate::s6::MInsn;
use crate::tp55_context::{word, Facts};

fn direct(raw: &[u8]) -> Option<String> {
    let disp = match *raw {
        [0xf7, 0x3e, lo, hi] | [0xa3, lo, hi] => {
            let addr = u16::from_le_bytes([lo, hi]);
            return (addr != u16::MAX).then(|| format!("G{addr:04X}"));
        }
        [0xf7, 0x7e, d] | [0x89 | 0x3b, 0x46, d] => i16::from(d as i8),
        [0xf7, 0xbe, lo, hi] | [0x89 | 0x3b, 0x86, lo, hi] => {
            let d = i16::from_le_bytes([lo, hi]);
            if i8::try_from(d).is_ok() {
                return None;
            }
            d
        }
        _ => return None,
    };
    match disp {
        ..=-2 => Some(format!("L{:04X}", disp.unsigned_abs())),
        4.. if disp % 2 == 0 => Some(format!("A{disp:04X}")),
        _ => None,
    }
}

fn plain(insn: &MInsn) -> bool {
    !insn.reloc && insn.branch_target.is_none() && insn.far_call.is_none()
}

/// Match a single AX expression, leaving any subsequent arithmetic to the caller.
pub fn expression(code: &[MInsn]) -> Option<(usize, String)> {
    let (1, mut lhs) = word(code)? else { return None };
    let [load, cwd, divisor, rest @ ..] = code else { return None };
    if cwd.raw != [0x99] {
        return None;
    }
    let (mut n, rhs) = match *divisor.raw.as_slice() {
        [0xb9, lo, hi] => {
            let value = i16::from_le_bytes([lo, hi]);
            // TP folds constant pairs. A negative divisor needs parentheses.
            if value == 0 || matches!(load.raw.first(), Some(0xb8 | 0x31))
                || rest.first()?.raw != [0xf7, 0xf9]
            {
                return None;
            }
            (4, if value < 0 { format!("({value})") } else { value.to_string() })
        }
        [0xf7, ..] => (3, direct(&divisor.raw)?),
        _ => return None,
    };
    let op = if code.get(n).is_some_and(|insn| insn.raw == [0x92]) {
        n += 1;
        "mod"
    } else {
        "div"
    };
    if !code[..n].iter().all(plain) || code[..n].windows(2).any(|p| p[0].end() != p[1].addr) {
        return None;
    }
    if lhs.starts_with('-') {
        lhs = format!("({lhs})");
    }
    Some((n, format!("{lhs} {op} {rhs}")))
}

/// Match a signed quotient or remainder compared with a direct frame word.
/// The returned predicate describes the fallthrough arm of a short skip.
pub fn condition(code: &[MInsn], _ctx: &Facts) -> Option<(usize, String, i64)> {
    let (n, expr) = expression(code)?;
    let [cmp, jump, ..] = &code[n..] else { return None };
    if !plain(cmp) || cmp.raw.first() != Some(&0x3b)
        || code[n - 1].end() != cmp.addr || cmp.end() != jump.addr
        || jump.reloc || jump.far_call.is_some() || code[0].addr < 0
    {
        return None;
    }
    let &[op, disp @ 1..=127] = jump.raw.as_slice() else { return None };
    let target = jump.end() + i64::from(disp);
    if target > 0xffff || jump.branch_target != Some(target) {
        return None;
    }
    let relation = match op {
        0x74 => "<>",
        0x75 => "=",
        0x7c => ">=",
        0x7d => "<",
        0x7e => ">",
        0x7f => "<=",
        _ => return None,
    };
    Some((n + 2, format!("{expr} {relation} {}", direct(&cmp.raw)?), target))
}

/// The caller checks incoming edges and confirms the Integer declarations.
pub fn statement(code: &[MInsn], _ctx: &Facts) -> Option<(usize, String)> {
    assignment(code)
}

fn assignment(code: &[MInsn]) -> Option<(usize, String)> {
    let (n, expr) = expression(code)?;
    let store = code.get(n)?;
    if !plain(store) || code[n - 1].end() != store.addr
        || !matches!(store.raw.first(), Some(0xa3 | 0x89))
    {
        return None;
    }
    Some((n + 1, format!("{} := {expr};", direct(&store.raw)?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn decode(bytes: &[u8]) -> Vec<MInsn> {
        disassemble_rs(bytes, 0, &Default::default())
    }

    #[test]
    fn signed_comparison_requires_a_direct_word_and_forward_skip() {
        let ctx = Facts::default();
        let mut code = decode(&[
            0x8b, 0x46, 6, 0x99, 0xb9, 10, 0, 0xf7, 0xf9, 0x3b, 0x46, 4, 0x75, 7,
        ]);
        assert_eq!(condition(&code, &ctx), Some((6, "A0006 div 10 = A0004".into(), 21)));
        code[4].reloc = true;
        assert_eq!(condition(&code, &ctx), None);
        code[4].reloc = false;
        code[4].raw[2] = 2;
        assert_eq!(condition(&code, &ctx), None);
        code[4].raw[2] = 4;
        code[5].branch_target = Some(0);
        assert_eq!(condition(&code, &ctx), None);
    }

    #[test]
    fn quotient_and_remainder_prefixes() {
        let quotient = decode(&[0xa1, 0x10, 2, 0x99, 0xb9, 50, 0, 0xf7, 0xf9, 0x05, 2, 0]);
        assert_eq!(expression(&quotient), Some((4, "G0210 div 50".into())));
        let rem = decode(&[0x8b, 0x46, 0xfe, 0x99, 0xb9, 0xf9, 0xff, 0xf7, 0xf9, 0x92]);
        assert_eq!(expression(&rem), Some((5, "L0002 mod (-7)".into())));
    }

    #[test]
    fn direct_operands_and_stores() {
        let code = decode(&[0xa1, 0x10, 2, 0x99, 0xf7, 0x7e, 4, 0x92, 0x89, 0x46, 0xfe]);
        assert_eq!(assignment(&code), Some((5, "L0002 := G0210 mod A0004;".into())));
        let code = decode(&[0xb8, 23, 0, 0x99, 0xf7, 0x3e, 0x10, 2, 0xa3, 0x12, 2]);
        assert_eq!(assignment(&code), Some((4, "G0212 := 23 div G0210;".into())));
    }

    #[test]
    fn rejects_unsigned_bad_frames_and_partial_sequences() {
        for tail in [
            &[0x99, 0xb9, 3, 0, 0xf7, 0xf1][..],
            &[0x99, 0xf7, 0x7e, 2],
            &[0x99, 0xf7, 0x7e, 0xff],
            &[0x99, 0xb9, 0, 0, 0xf7, 0xf9],
            &[0x99, 0xb9, 3, 0],
            &[0x31, 0xd2, 0xf7, 0xf9],
        ] {
            assert_eq!(expression(&decode(&[&[0xa1, 8, 0], tail].concat())), None);
        }
        let mut code = decode(&[0xa1, 8, 0, 0x99, 0xf7, 0x3e, 12, 0, 0xa2, 4, 0]);
        assert_eq!(assignment(&code), None);
        code[2].reloc = true;
        assert_eq!(expression(&code), None);
        code[2].reloc = false;
        code[1].addr += 1;
        assert_eq!(expression(&code), None);
    }
}
