//! Referenced TP 5.5 short strings immediately preceding a routine.

use crate::s1a::pas_string_parts;
use crate::s6::MInsn;
use std::collections::BTreeMap;

/// Require a complete pool in first-use order. The caller supplies a known
/// data gap without relocation sites and its owning routine's instructions.
/// A CS pointer alone does not distinguish a string from a set, so decline
/// empty and NUL-containing records and leave argument typing to the caller.
pub fn string_literals(
    data: &[u8], start: i64, end: i64, body: &[MInsn],
) -> Option<BTreeMap<i64, String>> {
    if !(0..=0x10000).contains(&end) || !(0..=end).contains(&start) {
        return None;
    }
    let mut pool = data.get(start as usize..end as usize)?;
    let mut cursor = start;
    let mut literals = BTreeMap::new();
    for (i, load) in body.iter().enumerate() {
        if load.branch_target.is_some_and(|target| (start..end).contains(&target)) {
            return None;
        }
        let [_, segment, offset, tail @ ..] = &body[i..] else { continue };
        let &[0xbf, lo, hi] = load.raw.as_slice() else { continue };
        if segment.raw != [0x0e] || offset.raw != [0x57] {
            continue;
        }
        // MOV DI,imm16; PUSH CS; PUSH DI. A relocated immediate can be a
        // segment address, and instructions across a gap are not a triple.
        if load.reloc || segment.reloc || offset.reloc
            || load.addr.checked_add(3)? != segment.addr
            || segment.addr.checked_add(1)? != offset.addr
        {
            return None;
        }
        let at = i64::from(u16::from_le_bytes([lo, hi]));
        // A 32-byte set can masquerade as a length-31 string. A runtime
        // call whose flags feed a branch can be a membership test.
        if data.get(at as usize) == Some(&31)
            && matches!(tail, [call, branch, ..] if call.far_call.is_some()
                && matches!(branch.raw.first(), Some(0x70..=0x7f)))
        {
            return None;
        }
        if literals.contains_key(&at) {
            continue;
        }
        if at != cursor {
            return None;
        }
        let (&len, rest) = pool.split_first()?;
        let (text, tail) = rest.split_at_checked(usize::from(len))?;
        if text.is_empty() || text.contains(&0) {
            return None;
        }
        literals.insert(at, pas_string_parts(text).concat());
        cursor += 1 + i64::from(len);
        pool = tail;
    }
    pool.is_empty().then_some(literals)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn references(offsets: &[u16]) -> Vec<MInsn> {
        let mut bytes = Vec::new();
        for at in offsets {
            bytes.push(0xbf);
            bytes.extend(at.to_le_bytes());
            bytes.extend([0x0e, 0x57]);
        }
        disassemble_rs(&bytes, 0x100, &Default::default())
    }

    #[test]
    fn distinguishes_text_from_a_possible_membership_test() {
        let mut data = [b'x'; 32];
        data[0] = 31;
        let mut body = references(&[0]);
        assert!(string_literals(&data, 0, 32, &body).is_some());
        let mut call = MInsn::from_text(0x105, vec![0x9a, 1, 0, 2, 0], "lcall", "2:1", None);
        call.far_call = Some((2, 1));
        body.push(call);
        body.push(MInsn::from_text(0x10a, vec![0x75, 3], "jne", "0x10f", None));
        assert!(string_literals(&data, 0, 32, &body).is_none());
    }

    #[test]
    fn preserves_offsets_escapes_and_shared_references() {
        let data = b"\xff\x04a'b\x9c\x01 \xff";
        let found = string_literals(data, 1, 8, &references(&[1, 6, 1])).unwrap();
        assert_eq!(found, BTreeMap::from([(1, "'a''b'#156".into()), (6, "' '".into())]));
        assert_eq!(string_literals(data, 1, 1, &[]), Some(BTreeMap::new()));
    }

    #[test]
    fn requires_exact_records_and_references() {
        let data = b"\x01a\x02bc";
        for offsets in [&[0][..], &[2], &[0, 1, 2], &[0, 2, 5], &[2, 0]] {
            assert!(string_literals(data, 0, 5, &references(offsets)).is_none());
        }
        for (start, end) in [(-1, 0), (1, 0), (0, 4), (0, 6), (0, i64::MAX)] {
            assert!(string_literals(data, start, end, &references(&[0, 2])).is_none());
        }
        assert!(string_literals(&[0; 32], 0, 32, &references(&[0])).is_none());
        assert!(string_literals(&[2, 0, 1], 0, 3, &references(&[0])).is_none());
    }

    #[test]
    fn rejects_invalid_pointer_evidence_and_code_targets() {
        let mut body = references(&[0]);
        let recover = |code: &[MInsn]| string_literals(b"\x01x", 0, 2, code);
        assert!(recover(&body).is_some());
        body[0].reloc = true;
        assert!(recover(&body).is_none());
        body[0].reloc = false;
        body[2].addr += 1;
        assert!(recover(&body).is_none());
        body[2].addr -= 1;
        body.push(MInsn::from_text(0x105, vec![0xeb, 0], "jmp", "1", None));
        body[3].branch_target = Some(1);
        assert!(recover(&body).is_none());
    }
}
