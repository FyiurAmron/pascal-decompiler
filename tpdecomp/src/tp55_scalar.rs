//! Direct scalar stores in 16-bit Turbo Pascal procedure bodies.

use crate::s6::MInsn;

fn global(lo: u8, hi: u8, word: bool) -> Option<String> {
    let offset = u16::from_le_bytes([lo, hi]);
    if word && offset == u16::MAX {
        return None;
    }
    let prefix = if word { 'G' } else { 'B' };
    Some(format!("{prefix}{offset:04X}"))
}

// Only /0 (immediate store or AL/AX) with a direct DS or BP operand.
fn place(operand: &[u8], word: bool) -> Option<String> {
    let displacement = match *operand {
        [0x06, lo, hi] => return global(lo, hi, word),
        [0x46, d] => i16::from(d as i8),
        [0x86, lo, hi] => i16::from_le_bytes([lo, hi]),
        _ => return None,
    };
    match displacement {
        -1 if word => None, // overlaps saved BP
        ..=-1 => Some(format!("L{:04X}", displacement.unsigned_abs())),
        4.. => Some(format!("A{displacement:04X}")),
        _ => None, // saved BP or return IP
    }
}

fn accumulator(insn: &MInsn, store: bool) -> Option<(bool, String)> {
    if insn.reloc || insn.mnemonic != "mov" {
        return None;
    }
    let (&op, operand) = insn.raw.split_first()?;
    let word = op & 1 != 0;
    let name = match (store, op, operand) {
        (false, 0xa0 | 0xa1, &[lo, hi]) | (true, 0xa2 | 0xa3, &[lo, hi]) => global(lo, hi, word)?,
        (false, 0x8a | 0x8b, _) | (true, 0x88 | 0x89, _) => place(operand, word)?,
        _ => return None,
    };
    Some((word, name))
}

/// Match a statement prefix. The caller supplies instruction boundaries,
/// checks incoming branches and verifies the inferred scalar declarations.
pub fn assignment(code: &[MInsn]) -> Option<(usize, String)> {
    let first = code.first()?;
    if first.reloc {
        return None;
    }
    if first.mnemonic == "mov" {
        match first.raw.as_slice() {
            [0xc6, operand @ .., value] => {
                let dst = place(operand, false)?;
                return Some((1, format!("{dst} := {value};")));
            }
            [0xc7, operand @ .., lo, hi] => {
                let dst = place(operand, true)?;
                let value = i16::from_le_bytes([*lo, *hi]);
                return Some((1, format!("{dst} := {value};")));
            }
            _ => {}
        }
    }

    let second = code.get(1)?;
    if first.end() != second.addr {
        return None;
    }
    let (word, src) = if first.mnemonic == "xor" && first.raw == [0x31, 0xc0] {
        (true, "0".to_owned())
    } else {
        accumulator(first, false)?
    };
    let (dst_word, dst) = accumulator(second, true)?;
    (word == dst_word).then(|| (2, format!("{dst} := {src};")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn decode(bytes: &[u8]) -> Vec<MInsn> {
        disassemble_rs(bytes, 0, &Default::default())
    }

    #[test]
    fn constants_and_zero_stores() {
        for (bytes, count, text) in [
            (&[0xc7, 0x46, 0xfe, 0x85, 0xff][..], 1, "L0002 := -123;"),
            (&[0xc6, 0x46, 4, 255], 1, "A0004 := 255;"),
            (&[0xc6, 6, 0x6a, 2, 0], 1, "B026A := 0;"),
            (&[0xc7, 6, 0x6a, 2, 120, 0], 1, "G026A := 120;"),
            (&[0x31, 0xc0, 0x89, 0x46, 0xfe, 0xc3], 2, "L0002 := 0;"),
            (&[0x31, 0xc0, 0xa3, 0x6a, 2], 2, "G026A := 0;"),
        ] {
            assert_eq!(assignment(&decode(bytes)), Some((count, text.into())));
        }
    }

    #[test]
    fn same_width_copies() {
        for (bytes, text) in [
            (&[0x8b, 0x46, 4, 0xa3, 0x6a, 2][..], "G026A := A0004;"),
            (&[0xa0, 0x6a, 2, 0x88, 0x46, 0xff], "L0001 := B026A;"),
            (&[0x8a, 0x46, 0xfd, 0xa2, 0x6a, 2], "B026A := L0003;"),
            (&[0xa1, 0x6a, 2, 0x89, 0x86, 0xfe, 0xfe], "L0102 := G026A;"),
        ] {
            assert_eq!(assignment(&decode(bytes)), Some((2, text.into())));
        }
    }

    #[test]
    fn declines_indirect_partial_and_relocated_stores() {
        for bytes in [
            &[0xc7, 0x85, 0x20, 1, 3, 0][..], // indexed
            &[0xc7, 0x46, 0xff, 3, 0], // crosses saved BP
            &[0xc6, 0x46, 2, 0], // return address
            &[0x26, 0xc6, 6, 4, 0, 7], // ES override
            &[0xff, 0x46, 0xfe], // increment
            &[0x8a, 0x46, 4, 0xa3, 4, 0], // AL to AX
            &[0xa1, 4, 0, 0x89, 0x4e, 4], // AX to CX
            &[0x31, 0xc0, 0x89, 5], // [DI]
        ] {
            assert_eq!(assignment(&decode(bytes)), None);
        }
        let mut immediate = decode(&[0xc7, 6, 4, 0, 3, 0]);
        immediate[0].reloc = true;
        assert_eq!(assignment(&immediate), None);
        let mut code = decode(&[0xa1, 4, 0, 0x89, 0x46, 4]);
        for index in 0..2 {
            code[index].reloc = true;
            assert_eq!(assignment(&code), None);
            code[index].reloc = false;
        }
        code[1].addr += 1;
        assert_eq!(assignment(&code), None);
    }
}
