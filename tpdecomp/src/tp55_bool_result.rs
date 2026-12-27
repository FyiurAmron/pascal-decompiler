//! TP 5.5 materializes comparisons as a zero or one in AL before the store.

use crate::s6::MInsn;
use crate::tp55_context::Facts;

fn destination(raw: &[u8]) -> Option<String> {
    let disp = match *raw {
        [0xa2, lo, hi] => return Some(format!("B{:04X}", u16::from_le_bytes([lo, hi]))),
        [0x88, 0x46, d] => i16::from(d as i8),
        [0x88, 0x86, lo, hi] => i16::from_le_bytes([lo, hi]),
        _ => return None,
    };
    match disp {
        ..=-1 => Some(format!("L{:04X}", disp.unsigned_abs())),
        4.. if disp % 2 == 0 => Some(format!("A{disp:04X}")),
        _ => None,
    }
}

fn materialize(
    code: &[MInsn], (n, fallthrough, target): (usize, String, i64),
) -> Option<(usize, String)> {
    let jump = code.get(n.checked_sub(1)?)?;
    if !matches!(jump.raw.as_slice(), [0x72..=0x7f, 4]) {
        return None;
    }
    let [zero, skip, one, store, ..] = code.get(n..)? else { return None };
    if zero.raw != [0xb0, 0] || skip.raw != [0xeb, 2] || one.raw != [0xb0, 1]
        || target != one.addr || skip.branch_target != Some(store.addr)
        || [zero, one, store].iter().any(|i| i.branch_target.is_some())
    {
        return None;
    }
    let dst = destination(&store.raw)?;
    let mut next = jump.end();
    for insn in [zero, skip, one, store] {
        if !(0..=0xffff).contains(&next) || insn.addr != next || insn.reloc || insn.far_call.is_some() {
            return None;
        }
        next = insn.end();
    }
    if next > 0x10000 {
        return None;
    }
    // The branch skips the zero arm, so the value stored is the negation
    // of the condition returned by the shared fallthrough matchers.
    Some((n + 4, format!("{dst} := Ord(not ({fallthrough}));")))
}

/// The caller checks incoming edges from outside this statement and
/// supplies Byte declarations for the destination.
pub fn statement(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    let test = crate::tp55_if_test::condition(code)
        .or_else(|| crate::tp55_byte_test::condition(code, ctx))?;
    materialize(code, test)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn lift(code: &[MInsn]) -> Option<(usize, String)> {
        materialize(code, crate::tp55_if_test::condition(code)?)
    }

    fn sample() -> Vec<MInsn> {
        disassemble_rs(&[
            0x83, 0x3e, 0x40, 0, 3, 0x7f, 4, 0xb0, 0, 0xeb, 2, 0xb0, 1, 0x88, 0x46, 0xff,
        ], 0x100, &Default::default())
    }

    #[test]
    fn signed_comparison_materializes_a_byte() {
        let code = sample();
        assert_eq!(lift(&code), Some((6, "L0001 := Ord(not (G0040 <= 3));".into())));
        assert_eq!(destination(&[0xa2, 0x34, 0x12]).as_deref(), Some("B1234"));
        assert_eq!(destination(&[0x88, 0x86, 0, 0xff]).as_deref(), Some("L0100"));
    }

    #[test]
    fn requires_both_constants_exact_edges_and_a_direct_store() {
        let code = sample();
        for n in 0..code.len() {
            assert!(lift(&code[..n]).is_none());
            let mut relocated = code.clone();
            relocated[n].reloc = true;
            assert!(lift(&relocated).is_none());
        }
        for (index, raw) in [
            (1, vec![0x7f, 3]), (2, vec![0xb0, 1]), (3, vec![0xeb, 3]),
            (4, vec![0xb0, 2]), (5, vec![0x88, 0x46, 2]), (5, vec![0x89, 0x46, 0xfe]),
        ] {
            let mut changed = code.clone();
            changed[index].raw = raw;
            assert!(lift(&changed).is_none());
        }
        let mut changed = code;
        changed[3].branch_target = None;
        assert!(lift(&changed).is_none());
    }
}
