//! TP 5.5 comparisons of the Integer returned by System.IOResult.

use crate::s6::MInsn;
use crate::tp55_context::Facts;
use std::collections::BTreeMap;

/// Return the prefix length, fallthrough condition and forward skip address.
/// IOResult clears InOutRes, so the expression must evaluate it exactly once.
pub fn condition(code: &[MInsn], ctx: &Facts) -> Option<(usize, String, i64)> {
    comparison(code, ctx.system?, &ctx.helpers)
}

fn comparison(
    code: &[MInsn], system: i64, helpers: &BTreeMap<i64, &'static str>,
) -> Option<(usize, String, i64)> {
    let [call, test, jump, rest @ ..] = code else { return None };
    let &[0x9a, lo, hi, sl, sh] = call.raw.as_slice() else { return None };
    let offset = i64::from(u16::from_le_bytes([lo, hi]));
    if !call.reloc || call.branch_target.is_some() || call.far_call != Some((system, offset))
        || i64::from(u16::from_le_bytes([sl, sh])) != system
        || helpers.get(&offset) != Some(&"ioresult")
    {
        return None;
    }
    let value = match *test.raw.as_slice() {
        [0x09, 0xc0] => 0, // OR AX,AX
        [0x3d, lo, hi] => i16::from_le_bytes([lo, hi]),
        _ => return None,
    };
    if test.branch_target.is_some() {
        return None;
    }
    let &[op, disp] = jump.raw.as_slice() else { return None };
    let long = rest.first().filter(|i| disp == 3 && i.raw.first() == Some(&0xe9));
    let count = if long.is_some() { 4 } else { 3 };
    for pair in code[..count].windows(2) {
        let next = &pair[1];
        if !(0..=0xffff).contains(&pair[0].addr) || pair[0].end() != next.addr
            || next.reloc || next.far_call.is_some()
        {
            return None;
        }
    }
    let mut target = forward(jump, i64::from(disp as i8))?;
    let mut skip = op;
    if let Some(long) = long {
        // The short branch enters the body over the unconditional skip.
        let &[0xe9, lo, hi] = long.raw.as_slice() else { return None };
        target = forward(long, i64::from(i16::from_le_bytes([lo, hi])))?;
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
    Some((count, format!("IOResult {relation} {value}"), target))
}

fn forward(jump: &MInsn, displacement: i64) -> Option<i64> {
    let target = jump.end() + displacement;
    (displacement > 0 && target <= 0xffff && jump.branch_target == Some(target)).then_some(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn decode(tail: &[u8]) -> Vec<MInsn> {
        let mut bytes = vec![0x9a, 0x34, 0x12, 6, 0];
        bytes.extend_from_slice(tail);
        disassemble_rs(&bytes, 0x100, &[0x103].into())
    }

    fn check(code: &[MInsn]) -> Option<(usize, String, i64)> {
        comparison(code, 6, &BTreeMap::from([(0x1234, "ioresult")]))
    }

    #[test]
    fn zero_and_signed_immediate_tests() {
        for (op, relation) in [(0x74, "<>"), (0x75, "="), (0x7e, ">"), (0x7f, "<=")] {
            let code = decode(&[0x09, 0xc0, op, 6]);
            assert_eq!(check(&code), Some((3, format!("IOResult {relation} 0"), 0x10f)));
        }
        let code = decode(&[0x3d, 0xfe, 0xff, 0x7d, 6]);
        assert_eq!(check(&code), Some((3, "IOResult < -2".into(), 0x110)));
    }

    #[test]
    fn long_skip_checks_both_edges() {
        let mut code = decode(&[0x09, 0xc0, 0x74, 3, 0xe9, 0x80, 0]);
        assert_eq!(check(&code), Some((4, "IOResult = 0".into(), 0x18c)));
        code[3].branch_target = Some(0x18d);
        assert_eq!(check(&code), None);
        code[3].branch_target = Some(0x18c);
        code[2].branch_target = None;
        assert_eq!(check(&code), None);
    }

    #[test]
    fn requires_a_relocated_known_system_call_and_contiguous_test() {
        let code = decode(&[0x09, 0xc0, 0x75, 4]);
        assert_eq!(comparison(&code, 6, &BTreeMap::from([(0x1234, "io_check")])), None);
        assert_eq!(comparison(&code, 7, &BTreeMap::from([(0x1234, "ioresult")])), None);
        for i in 0..3 {
            let mut changed = code.clone();
            changed[i].reloc = !changed[i].reloc;
            assert_eq!(check(&changed), None);
        }
        let mut changed = code.clone();
        changed[1].addr += 1;
        assert_eq!(check(&changed), None);
        changed = code;
        changed[0].raw[0] = 0xea;
        assert_eq!(check(&changed), None);
    }

    #[test]
    fn rejects_byte_unsigned_and_backward_tests() {
        for tail in [
            [0x08, 0xc0, 0x75, 4], [0x09, 0xc0, 0x72, 4], [0x09, 0xc0, 0x75, 0xf7],
        ] {
            assert_eq!(check(&decode(&tail)), None);
        }
    }
}
