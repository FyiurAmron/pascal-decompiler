//! TP 5.5 membership tests against a constant 256-bit set in CS.

use std::collections::BTreeMap;

use crate::s6::MInsn;
use crate::tp55_context::Facts;

// Load the far set pointer and ordinal from the stack, test bit (AL and 7)
// of byte (AL shr 3), and return with the test flags intact, popping 6.
const MEMBER: &[u8] = &[
    0x8b, 0xdc, 0x36, 0xc4, 0x7f, 4, 0x36, 0x8a, 0x47, 8,
    0x8a, 0xd8, 0x32, 0xff, 0xb1, 3, 0xd3, 0xeb, 0x8a, 0xc8,
    0x80, 0xe1, 7, 0xb0, 1, 0xd2, 0xe0, 0x26, 0x84, 1, 0xca, 6, 0,
];

pub fn set_names(system: &[u8]) -> BTreeMap<i64, &'static str> {
    let mut hits = system.windows(MEMBER.len()).enumerate()
        .filter_map(|(i, bytes)| (bytes == MEMBER).then_some(i as i64));
    match (hits.next(), hits.next()) {
        (Some(at), None) => BTreeMap::from([(at, "set_member")]),
        _ => BTreeMap::new(),
    }
}

fn literal(bits: &[u8]) -> Option<String> {
    let contains = |i: usize| bits[i / 8] & (1 << (i % 8)) != 0;
    let mut items = Vec::new();
    let mut i = 0;
    while i < 256 {
        if contains(i) {
            let first = i;
            while i < 255 && contains(i + 1) {
                i += 1;
            }
            items.push(if first == i { format!("#{i}") } else { format!("#{first}..#{i}") });
        }
        i += 1;
    }
    // Keep room for the enclosing statement on TP's 255-character line.
    let text = items.join(", ");
    (!text.is_empty() && text.len() <= 180).then(|| format!("[{text}]"))
}

fn source(raw: &[u8]) -> Option<String> {
    let disp = match *raw {
        [0xa0, lo, hi] => return Some(format!("B{:04X}", u16::from_le_bytes([lo, hi]))),
        [0x8a, 0x46, d] => i16::from(d as i8),
        [0x8a, 0x86, lo, hi] => i16::from_le_bytes([lo, hi]),
        _ => return None,
    };
    match disp {
        ..=-1 => Some(format!("L{:04X}", disp.unsigned_abs())),
        4.. => Some(format!("A{disp:04X}")),
        _ => None,
    }
}

/// Return the fallthrough predicate and forward skip. The caller supplies
/// the same CS image as the instructions and validates block boundaries.
pub fn condition(code: &[MInsn], ctx: &Facts) -> Option<(usize, String, i64)> {
    membership(code, &ctx.data, ctx.system?, &ctx.helpers)
}

fn membership(
    code: &[MInsn], data: &[u8], system: i64, helpers: &BTreeMap<i64, &'static str>,
) -> Option<(usize, String, i64)> {
    let [load, ax, pointer, cs, di, call, jump, rest @ ..] = code else { return None };
    let name = source(&load.raw)?;
    let &[0xbf, lo, hi] = pointer.raw.as_slice() else { return None };
    let start = usize::from(u16::from_le_bytes([lo, hi]));
    let &[0x9a, a, b, c, d] = call.raw.as_slice() else { return None };
    let offset = i64::from(u16::from_le_bytes([a, b]));
    if ax.raw != [0x50] || cs.raw != [0x0e] || di.raw != [0x57]
        || start as i64 + 32 > load.addr || system != i64::from(u16::from_le_bytes([c, d]))
        || call.far_call != Some((system, offset)) || helpers.get(&offset) != Some(&"set_member")
    {
        return None;
    }
    let &[op @ (0x74 | 0x75), disp] = jump.raw.as_slice() else { return None };
    // For a three-byte skip we need lookahead to distinguish an inverted
    // short branch over a near jump from a short branch over the body.
    let long = disp == 3 && rest.first()?.raw.first() == Some(&0xe9);
    let count = if long { 8 } else { 7 };
    let mut next = load.addr;
    for (i, ins) in code[..count].iter().enumerate() {
        if !(0..=0xffff).contains(&next) || ins.addr != next || ins.reloc != (i == 5)
            || ins.far_call.is_some() != (i == 5) || ins.branch_target.is_some() != (i >= 6)
        {
            return None;
        }
        next = ins.end();
    }
    if jump.branch_target != Some(jump.end() + i64::from(disp as i8)) {
        return None;
    }
    let target = if long {
        let &[0xe9, lo, hi] = rest[0].raw.as_slice() else { return None };
        let dest = next + i64::from(i16::from_le_bytes([lo, hi]));
        if rest[0].branch_target != Some(dest) {
            return None;
        }
        dest
    } else {
        jump.branch_target?
    };
    if target <= next || target > 0xffff {
        return None;
    }
    let set = literal(data.get(start..start + 32)?)?;
    let test = format!("Char({name}) in {set}");
    let expr = if (op == 0x74) ^ long { test } else { format!("not ({test})") };
    Some((count, expr, target))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn sample(tail: &[u8]) -> Vec<MInsn> {
        let mut bytes = vec![0x8a, 0x46, 0xfe, 0x50, 0xbf, 0, 0, 0x0e, 0x57, 0x9a, 0, 0, 1, 0];
        bytes.extend_from_slice(tail);
        disassemble_rs(&bytes, 32, &[44].into())
    }

    #[test]
    fn short_and_inverted_long_skips() {
        let mut bits = [0; 32];
        bits[0] = 0x81;
        bits[1] = 3;
        bits[31] = 128;
        let helpers = set_names(MEMBER);
        let expr = "Char(L0002) in [#0, #7..#9, #255]";
        for (tail, n, expected) in [
            (&[0x74, 5][..], 7, expr.to_owned()),
            (&[0x75, 5][..], 7, format!("not ({expr})")),
            (&[0x75, 3, 0xe9, 5, 0][..], 8, expr.to_owned()),
        ] {
            assert_eq!(membership(&sample(tail), &bits, 1, &helpers),
                Some((n, expected, if n == 7 { 53 } else { 56 })));
        }
    }

    #[test]
    fn requires_unique_helper_valid_pool_and_forward_branch() {
        assert!(set_names(&[MEMBER, MEMBER].concat()).is_empty());
        let helpers = set_names(MEMBER);
        let mut code = sample(&[0x74, 5]);
        assert!(membership(&code, &[1; 31], 1, &helpers).is_none());
        assert!(membership(&code, &[0x55; 32], 1, &helpers).is_none());
        assert!(membership(&code, &[1; 32], 2, &helpers).is_none());
        assert!(membership(&sample(&[0x75, 0xfe]), &[1; 32], 1, &helpers).is_none());
        code[2].reloc = true;
        assert!(membership(&code, &[1; 32], 1, &helpers).is_none());
    }
}
