//! Signed comparisons of two-dimensional Integer cells with constants.

use crate::s6::MInsn;
use crate::tp55_context::Facts;
use crate::tp55_grid::indices;

/// Return the predicate for entering the body and the forward skip address.
/// The caller checks the destination against the enclosing block.
pub fn condition(code: &[MInsn], _ctx: &Facts) -> Option<(usize, String, i64)> {
    let (n, pair, _) = indices(code)?;
    let (base, value) = match *code.get(n)?.raw.as_slice() {
        [0x83, 0xbd, lo, hi, d] => (u16::from_le_bytes([lo, hi]), i16::from(d as i8)),
        [0x81, 0xbd, lo, hi, a, b] => (u16::from_le_bytes([lo, hi]), i16::from_le_bytes([a, b])),
        _ => return None,
    };
    let jump = code.get(n + 1)?;
    let [mut op, disp] = *jump.raw.as_slice() else { return None };
    let mut next = code[0].addr;
    for (i, ins) in code[..=n + 1].iter().enumerate() {
        if !(0..=0xffff).contains(&next) || ins.addr != next || ins.reloc
            || ins.far_call.is_some() || (i <= n && ins.branch_target.is_some())
        {
            return None;
        }
        next = ins.end();
    }
    let mut count = n + 2;
    let mut target = next + i64::from(disp as i8);
    if target <= next || target > 0xffff || jump.branch_target != Some(target) {
        return None;
    }
    // For a distant skip the conditional branch jumps over the near JMP.
    if let Some(long) = code.get(count).filter(|i| disp == 3 && i.raw.first() == Some(&0xe9)) {
        let [_, lo, hi] = *long.raw.as_slice() else { return None };
        if long.addr != next || long.reloc || long.far_call.is_some() {
            return None;
        }
        target = long.end() + i64::from(i16::from_le_bytes([lo, hi]));
        if target <= long.end() || target > 0xffff || long.branch_target != Some(target) {
            return None;
        }
        count += 1;
        op ^= 1;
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
    Some((count, format!("Grid{base:04X}[{pair}] {relation} {value}"), target))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn decode(tail: &[u8]) -> Vec<MInsn> {
        let prefix = [0x8b, 0x46, 0xfe, 0xd1, 0xe0, 0x8b, 0x7e, 4, 0xb1, 3, 0xd3, 0xe7, 3, 0xf8];
        disassemble_rs(&[&prefix[..], tail].concat(), 0, &Default::default())
    }

    #[test]
    fn handles_short_and_inverted_long_skips() {
        let ctx = Facts::default();
        let short = decode(&[0x81, 0xbd, 0x20, 1, 0, 0xff, 0x75, 4]);
        assert_eq!(
            condition(&short, &ctx),
            Some((8, "Grid0120[A0004,L0002] = -256".into(), 26))
        );
        let long = decode(&[0x83, 0xbd, 0x20, 1, 0xff, 0x7f, 3, 0xe9, 0, 1]);
        assert_eq!(
            condition(&long, &ctx),
            Some((9, "Grid0120[A0004,L0002] > -1".into(), 280))
        );
    }

    #[test]
    fn rejects_other_addresses_backward_skips_and_invalid_metadata() {
        let ctx = Facts::default();
        for tail in [
            [0x83, 0xbe, 0x20, 1, 0, 0x75, 4],
            [0x83, 0xbd, 0x20, 1, 0, 0x75, 0xfc],
            [0x83, 0xbd, 0x20, 1, 0, 0x72, 4],
        ] {
            assert!(condition(&decode(&tail), &ctx).is_none());
        }
        let mut code = decode(&[0x83, 0xbd, 0x20, 1, 0, 0x7f, 3, 0xe9, 0, 1]);
        code[8].branch_target = Some(42);
        assert!(condition(&code, &ctx).is_none());
        code[8].branch_target = Some(280);
        code[6].reloc = true;
        assert!(condition(&code, &ctx).is_none());
    }
}
