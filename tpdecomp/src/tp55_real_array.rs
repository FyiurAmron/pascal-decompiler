//! Indexed six-byte Real updates using the TP 5.5 software helpers.

use crate::s6::MInsn;
use crate::tp55_context::Facts;

pub(crate) fn element(code: &[MInsn], opcode: u8) -> Option<String> {
    let index = crate::tp55_real_store::index(&code.first()?.raw)?;
    let scale = [[0xd1, 0xe7], [0x8b, 0xf7], [0xd1, 0xe7], [0x03, 0xfe]];
    if !code.get(1..5)?.iter().map(|ins| ins.raw.as_slice()).eq(scale) {
        return None;
    }
    let words = code.get(5..8)?;
    let mut base = None;
    for (i, mode) in [0x85, 0x9d, 0x95].into_iter().enumerate() {
        let &[op, m, lo, hi] = words[i].raw.as_slice() else { return None };
        let offset = u16::from_le_bytes([lo, hi]);
        if op != opcode || m != mode || base.get_or_insert(offset).checked_add(2 * i as u16)? != offset {
            return None;
        }
    }
    Some(format!("RA{:04X}[{index}]", base?))
}

pub fn statement(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    let left = element(code, 0x8b)?;
    if code[8..].first().is_some_and(|i| i.far_call.is_some()) {
        return trunc_sum(code, ctx, &left);
    }
    let op = match crate::tp55_real_ops::helper(code.get(11)?, ctx.system?, &ctx.helpers)? {
        "real_add" => "+",
        "real_sub" => "-",
        _ => return None,
    };
    let (literal, _) = crate::s1b_help::real_const(code, 8, (1, 6, 7))?;
    let negate = code.get(12)?.raw == [0x08, 0xc0];
    let store = if negate {
        if code.get(13)?.raw != [0x74, 3] || code.get(14)?.raw != [0x80, 0xf6, 0x80]
            || code[13].branch_target != Some(code.get(15)?.addr)
        {
            return None;
        }
        15
    } else {
        12
    };
    if element(&code[store..], 0x89)? != left {
        return None;
    }
    let count = store + 8;
    for (i, ins) in code[..count].iter().enumerate() {
        if ins.reloc != (i == 11) || ins.far_call.is_some() != (i == 11)
            || ins.branch_target.is_some() != (negate && i == 13)
            || (i > 0 && code[i - 1].end() != ins.addr)
        {
            return None;
        }
    }
    let right = if literal.starts_with('-') { format!("({literal})") } else { literal };
    let expr = format!("{left} {op} {right}");
    let rhs = if negate { format!("-({expr})") } else { expr };
    Some((count, format!("{left} := {rhs};")))
}

// Trunc produces DX:AX. Save the pair, sign-extend the indexed
// Integer, add both halves and store the low word to the same cell.
fn trunc_sum(code: &[MInsn], ctx: &Facts, real: &str) -> Option<(usize, String)> {
    let span = code.get(..20)?;
    if crate::tp55_real_ops::helper(&span[8], ctx.system?, &ctx.helpers)? != "real_trunc"
        || span[9].raw != [0x8b, 0xc8] || span[10].raw != [0x8b, 0xda]
        || span[14].raw != [0x99] || span[15].raw != [3, 0xc1] || span[16].raw != [0x13, 0xd3]
        || span[17].raw != span[11].raw || span[18].raw != span[12].raw
        || span[13].raw.get(1..) != span[19].raw.get(1..) || span[19].raw.first() != Some(&0x89)
        || span.iter().enumerate().any(|(i, ins)| ins.reloc != (i == 8)
            || ins.branch_target.is_some() || ins.far_call.is_some() != (i == 8))
        || span.windows(2).any(|p| p[0].end() != p[1].addr)
    { return None; }
    let (_, cell) = crate::tp55_indexed::expression(&span[11..])?;
    Some((20, format!("{cell} := {cell} + Trunc({real});")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn sample(negate: bool) -> (Vec<MInsn>, Facts) {
        let scale = b"\x8b\x7e\xfc\xd1\xe7\x8b\xf7\xd1\xe7\x03\xfe";
        let mut bytes = scale.to_vec();
        bytes.extend(b"\x8b\x85\x10\x01\x8b\x9d\x12\x01\x8b\x95\x14\x01");
        bytes.extend(b"\xb9\x80\x00\x31\xf6\x31\xff");
        let reloc = bytes.len() as i64 + 3;
        bytes.extend(b"\x9a\x10\x00\x20\x00");
        if negate {
            bytes.extend(b"\x08\xc0\x74\x03\x80\xf6\x80");
        }
        bytes.extend(scale);
        bytes.extend(b"\x89\x85\x10\x01\x89\x9d\x12\x01\x89\x95\x14\x01\x90");
        let mut facts = Facts::default();
        facts.system = Some(32);
        facts.helpers.insert(16, if negate { "real_sub" } else { "real_add" });
        (disassemble_rs(&bytes, 0, &[reloc].into()), facts)
    }

    #[test]
    fn keeps_conditional_sign_change() {
        for (neg, count, rhs) in [(true, 23, "-(RA0110[L0004] - 0.5)"), (false, 20, "RA0110[L0004] + 0.5")] {
            let (code, facts) = sample(neg);
            assert_eq!(statement(&code, &facts), Some((count, format!("RA0110[L0004] := {rhs};"))));
        }
    }

    #[test]
    fn rejects_wrong_destination_branch_and_helper() {
        let (code, mut facts) = sample(true);
        for n in 0..23 {
            assert!(statement(&code[..n], &facts).is_none());
            let mut relocated = code.clone();
            relocated[n].reloc = !relocated[n].reloc;
            assert!(statement(&relocated, &facts).is_none());
        }
        for n in [15, 22] {
            let mut changed = code.clone();
            changed[n].raw[2] ^= 2;
            assert!(statement(&changed, &facts).is_none());
        }
        let mut changed = code.clone();
        changed[13].branch_target = Some(0);
        assert!(statement(&changed, &facts).is_none());
        facts.helpers.clear();
        assert!(statement(&code, &facts).is_none());
    }
}
