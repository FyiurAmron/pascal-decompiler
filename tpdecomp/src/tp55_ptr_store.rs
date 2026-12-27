//! Store a global far pointer into a four-byte array element via DX:AX.

use crate::s6::MInsn;
use crate::tp55_context::Facts;

pub fn statement(code: &[MInsn], _ctx: &Facts) -> Option<(usize, String)> {
    let span = code.get(..7)?;
    let [load, segment, index, twice, four, offset, selector] = span else { return None };
    if span.iter().any(|i| i.reloc || i.branch_target.is_some() || i.far_call.is_some())
        || span.windows(2).any(|p| p[0].end() != p[1].addr)
        || segment.raw != [0x8c, 0xc2]
        || twice.raw != [0xd1, 0xe7] || four.raw != twice.raw
    {
        return None;
    }
    let &[0xc4, 0x06, lo, hi] = load.raw.as_slice() else { return None };
    let source = u16::from_le_bytes([lo, hi]);
    source.checked_add(3)?;
    let &[0x89, 0x85, lo, hi] = offset.raw.as_slice() else { return None };
    let base = u16::from_le_bytes([lo, hi]);
    let &[0x89, 0x95, lo, hi] = selector.raw.as_slice() else { return None };
    if base.checked_add(2)? != u16::from_le_bytes([lo, hi]) {
        return None;
    }
    let subscript = match crate::s1a::index_di_load(index)? {
        ("local", n @ 2..) => format!("L{n:04X}"),
        ("param", n @ 4..) => format!("A{n:04X}"),
        ("global", n @ 0..=65534) => format!("G{n:04X}"),
        _ => return None,
    };
    Some((span.len(), format!("Ptr{base:04X}[{subscript}] := G{source:04X};")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(index: &[u8]) -> Vec<MInsn> {
        let mut bytes = vec![0xc4, 6, 0x20, 1, 0x8c, 0xc2];
        bytes.extend(index);
        bytes.extend([0xd1, 0xe7, 0xd1, 0xe7, 0x89, 0x85, 0x50, 2, 0x89, 0x95, 0x52, 2, 0x90]);
        crate::s6::disassemble_rs(&bytes, 0, &Default::default())
    }

    #[test]
    fn leaves_next_instruction_after_both_words() {
        for (index, name) in [
            (&[0x8b, 0xbe, 0x60, 0xfe][..], "L01A0"),
            (&[0x8b, 0x7e, 8], "A0008"),
            (&[0x8b, 0x3e, 6, 1], "G0106"),
        ] {
            assert_eq!(statement(&decode(index), &Facts::default()),
                Some((7, format!("Ptr0250[{name}] := G0120;"))));
        }
    }

    #[test]
    fn rejects_partial_or_inconsistent_stores() {
        let check = |code: &[MInsn]| assert!(statement(code, &Facts::default()).is_none());
        check(&decode(&[0x8b, 0x7e, 0xff]));
        let code = decode(&[0x8b, 0x7e, 0xfc]);
        check(&code[..6]);
        for i in 0..7 {
            let mut bad = code.clone();
            bad[i].reloc = true;
            check(&bad);
        }
        let mut bad = code.clone();
        bad[3].branch_target = Some(10);
        check(&bad);
        for (i, j) in [(1, 1), (4, 1), (5, 1), (6, 2)] {
            let mut bad = code.clone();
            bad[i].raw[j] ^= 1;
            check(&bad);
        }
    }
}
