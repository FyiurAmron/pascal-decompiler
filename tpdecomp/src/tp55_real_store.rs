//! TP 5.5 stores an immediate Real as three consecutive little-endian words.

use crate::s6::MInsn;
use crate::tp55_context::Facts;

fn index(load: &[u8]) -> Option<String> {
    let disp = match *load {
        [0x8b, 0x3e, lo, hi] => {
            let offset = u16::from_le_bytes([lo, hi]);
            return (offset != u16::MAX).then(|| format!("G{offset:04X}"));
        }
        [0x8b, 0x7e, d] => i16::from(d as i8),
        [0x8b, 0xbe, lo, hi] => i16::from_le_bytes([lo, hi]),
        _ => return None,
    };
    match disp {
        ..=-2 => Some(format!("L{:04X}", disp.unsigned_abs())),
        4.. => Some(format!("A{disp:04X}")),
        _ => None,
    }
}

fn immediate(code: &[MInsn]) -> Option<(usize, String)> {
    let first = code.first()?.raw.as_slice();
    let (start, mode, subscript) = match first {
        [0xc7, 0x06, ..] => (0, 0x06, None),
        _ => {
            let subscript = index(first)?;
            // DI := (index * 2) * 2 + (index * 2), with SI saving the double.
            let scale = [[0xd1, 0xe7], [0x8b, 0xf7], [0xd1, 0xe7], [0x03, 0xfe]];
            if !code.get(1..5)?.iter().map(|ins| ins.raw.as_slice()).eq(scale) {
                return None;
            }
            (5, 0x85, Some(subscript))
        }
    };
    let span = code.get(..start + 3)?;
    if span.iter().any(|ins| ins.reloc || ins.branch_target.is_some())
        || span.windows(2).any(|pair| pair[0].end() != pair[1].addr)
    {
        return None;
    }
    let mut raw = [0; 6];
    let &[0xc7, _, lo, hi, _, _] = span[start].raw.as_slice() else {
        return None;
    };
    let base = u16::from_le_bytes([lo, hi]);
    base.checked_add(5)?;
    for (i, ins) in span[start..].iter().enumerate() {
        let &[0xc7, operand, lo, hi, a, b] = ins.raw.as_slice() else {
            return None;
        };
        let offset = u16::from_le_bytes([lo, hi]);
        if operand != mode || offset != base + 2 * i as u16 {
            return None;
        }
        raw[2 * i..2 * i + 2].copy_from_slice(&[a, b]);
    }
    // A Pascal zero literal would lose any nonzero mantissa or sign bytes.
    if raw[0] == 0 && raw != [0; 6] {
        return None;
    }
    // A biased displacement can coincide with a different scalar's address.
    let dst = match subscript {
        Some(i) => format!("RA{base:04X}[{i}]"),
        None => format!("R{base:04X}"),
    };
    let value = crate::s1b_help::real_literal(&raw);
    Some((span.len(), format!("{dst} := {value};")))
}

/// The caller checks incoming edges and reconciles inferred storage types.
pub fn statement(code: &[MInsn], _ctx: &Facts) -> Option<(usize, String)> {
    immediate(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn stores(mode: u8, value: [u8; 6]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (off, word) in [0x20, 0x22, 0x24].into_iter().zip(value.chunks_exact(2)) {
            bytes.extend([0xc7, mode, off, 1, word[0], word[1]]);
        }
        bytes
    }

    fn decode(bytes: &[u8]) -> Vec<MInsn> {
        disassemble_rs(bytes, 0, &Default::default())
    }

    #[test]
    fn direct_real_and_zero() {
        let mut bytes = stores(6, [0x81, 0, 0, 0, 0, 0xa0]);
        bytes.extend(stores(6, [0; 6]));
        let code = decode(&bytes);
        assert_eq!(immediate(&code), Some((3, "R0120 := -1.25;".into())));
        assert_eq!(immediate(&code[3..]), Some((3, "R0120 := 0.0;".into())));
    }

    #[test]
    fn scaled_index_needs_the_entire_address_calculation() {
        let mut bytes = vec![0x8b, 0x7e, 0xfc, 0xd1, 0xe7, 0x8b, 0xf7, 0xd1, 0xe7, 3, 0xfe];
        bytes.extend(stores(0x85, [0x7f, 0xcd, 0xcc, 0xcc, 0xcc, 0x4c]));
        let code = decode(&bytes);
        assert_eq!(immediate(&code), Some((8, "RA0120[L0004] := 0.4;".into())));
        assert!(immediate(&code[5..]).is_none());
        let mut global = vec![0x8b, 0x3e, 0x30, 0x01];
        global.extend_from_slice(&bytes[3..]);
        assert_eq!(immediate(&decode(&global)), Some((8, "RA0120[G0130] := 0.4;".into())));
        bytes[10] = 0xff;
        assert!(immediate(&decode(&bytes)).is_none());
    }

    #[test]
    fn reject_invalid_zero_relocations_and_broken_triples() {
        assert!(immediate(&decode(&stores(6, [0, 1, 0, 0, 0, 0]))).is_none());
        let mut code = decode(&stores(6, [0; 6]));
        assert!(immediate(&code[..2]).is_none());
        code[1].reloc = true;
        assert!(immediate(&code).is_none());
        code[1].reloc = false;
        code[1].branch_target = Some(0);
        assert!(immediate(&code).is_none());
        code[1].branch_target = None;
        code[2].raw[2] += 2;
        assert!(immediate(&code).is_none());
    }
}
