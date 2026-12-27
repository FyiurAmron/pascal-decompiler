//! Signed, one-dimensional Integer array comparisons in TP 5.5.

use crate::s6::MInsn;
use crate::tp55_context::{word, Facts};

fn indexed(code: &[MInsn], immediate: bool) -> Option<(String, Option<i16>)> {
    let [load, shift, cmp, ..] = code else { return None };
    if shift.raw != [0xd1, 0xe7] {
        return None;
    }
    let index = match crate::s1a::index_di_load(load)? {
        ("global", d @ 0..=65534) => format!("G{d:04X}"),
        ("local", d @ 2..) => format!("L{d:04X}"),
        ("param", d @ 4..) => format!("A{d:04X}"),
        _ => return None,
    };
    let (operand, value) = match (immediate, cmp.raw.as_slice()) {
        (true, [0x83, mem @ .., d]) => (mem, Some(i16::from(*d as i8))),
        (true, [0x81, mem @ .., lo, hi]) => (mem, Some(i16::from_le_bytes([*lo, *hi]))),
        (false, [0x3b, mem @ ..]) => (mem, None),
        _ => return None,
    };
    let (&mode, disp) = operand.split_first()?;
    // CMP immediate uses /7; CMP AX,mem uses /0.
    if mode & 0x38 != if immediate { 0x38 } else { 0 } {
        return None;
    }
    let base = match (mode & 0xc7, disp) {
        (0x85 | 0x83, &[lo, hi]) => u16::from_le_bytes([lo, hi]),
        (0x43, &[d]) => i16::from(d as i8) as u16,
        (0x03, &[]) => 0,
        _ => return None,
    };
    Some((format!("W{base:04X}[{index}]"), value))
}

/// Return the fallthrough predicate and the address skipped to on failure.
pub fn condition(code: &[MInsn], _ctx: &Facts) -> Option<(usize, String, i64)> {
    let (n, lhs, rhs) = if let Some((n, lhs)) = crate::tp55_indexed::expression(code) {
        match *code.get(n)?.raw.as_slice() {
            [0x3b, 0x46, d @ 128..=254] => (n + 1, lhs, format!("L{:04X}", -i16::from(d as i8))),
            _ => (n + 3, lhs, indexed(&code[n..], false)?.0),
        }
    } else if let Some((n, lhs)) = crate::tp55_math::expression(code).or_else(|| word(code)) {
        let (rhs, _) = indexed(&code[n..], false)?;
        (n + 3, lhs, rhs)
    } else if code.get(2).is_some_and(|i| i.raw == [0xd3, 0xe7]) {
        let [load, bits, _, cmp, ..] = code else { return None };
        let [0xb1, power @ 2..=14] = *bits.raw.as_slice() else { return None };
        let [0x83, 0xbd, lo, hi, value] = *cmp.raw.as_slice() else { return None };
        let index = crate::tp55_real_store::index(&load.raw)?;
        let base = u16::from_le_bytes([lo, hi]);
        let stride = 1 << (power - 1);
        (4, format!("W{base:04X}[{index} * {stride}]"), (value as i8).to_string())
    } else {
        let (lhs, value) = indexed(code, true)?;
        (3, lhs, value?.to_string())
    };
    let jump = code.get(n)?;
    let mut next = code[0].addr;
    for (pos, i) in code[..=n].iter().enumerate() {
        if !(0..=0xffff).contains(&next) || i.addr != next || i.reloc || i.far_call.is_some()
            || (pos < n && i.branch_target.is_some())
        {
            return None;
        }
        next = i.end();
    }
    let &[op, disp] = jump.raw.as_slice() else { return None };
    let mut target = next + i64::from(disp as i8);
    if target <= next || target > 0xffff || jump.branch_target != Some(target) {
        return None;
    }
    let mut used = n + 1;
    let mut op = op;
    if let Some(long) = code.get(used).filter(|i| disp == 3 && i.raw.first() == Some(&0xe9)) {
        let &[_, lo, hi] = long.raw.as_slice() else { return None };
        target = long.end() + i64::from(i16::from_le_bytes([lo, hi]));
        if long.addr != next || long.reloc || long.branch_target != Some(target)
            || target <= long.end() || target > 0xffff { return None; }
        op ^= 1;
        used += 1;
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
    Some((used, format!("{lhs} {relation} {rhs}"), target))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(raw: &[u8]) -> Vec<MInsn> {
        crate::s6::disassemble_rs(raw, 0, &Default::default())
    }

    #[test]
    fn signed_constants_and_ax_sources() {
        let ctx = Facts::default();
        let imm = decode(&[0x8b, 0x7e, 4, 0xd1, 0xe7, 0x83, 0xbd, 0x34, 0x12, 0xff, 0x7e, 5]);
        assert_eq!(condition(&imm, &ctx), Some((4, "W1234[A0004] > -1".into(), 17)));
        let rhs = [0x8b, 0x7e, 0xfe, 0xd1, 0xe7, 0x3b, 0x43, 0xdc, 0x7d, 6];
        let ax = decode(&[&[0xa1, 4, 1][..], &rhs].concat());
        assert_eq!(condition(&ax, &ctx), Some((5, "G0104 < WFFDC[L0002]".into(), 19)));
        let pair = decode(&[&[0x8b, 0x7e, 4, 0xd1, 0xe7, 0x8b, 0x43, 0xdc][..], &rhs].concat());
        assert_eq!(condition(&pair, &ctx), Some((7, "WFFDC[A0004] < WFFDC[L0002]".into(), 24)));
    }

    #[test]
    fn rejects_other_operations_and_unsafe_edges() {
        let ctx = Facts::default();
        let mut code = decode(&[0x8b, 0x7e, 4, 0xd1, 0xe7, 0x81, 0x7b, 0xdc, 0, 1, 0x75, 4]);
        assert_eq!(condition(&code, &ctx), Some((4, "WFFDC[A0004] = 256".into(), 16)));
        for i in 0..code.len() {
            assert!(condition(&code[..i], &ctx).is_none());
            code[i].reloc = true;
            assert!(condition(&code, &ctx).is_none());
            code[i].reloc = false;
        }
        code[3].branch_target = Some(2);
        assert!(condition(&code, &ctx).is_none());
        code[3].branch_target = Some(16);
        code[2].raw[1] = 0x43;
        assert!(condition(&code, &ctx).is_none());
    }
}
