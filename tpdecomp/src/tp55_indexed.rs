//! One-dimensional Integer accesses through DI in TP 5.5.

use crate::s6::MInsn;
use crate::tp55_context::{word, Facts};

fn straight(code: &[MInsn]) -> bool {
    code.iter().all(|i| !i.reloc && i.branch_target.is_none() && i.far_call.is_none())
        && code.windows(2).all(|p| p[0].end() == p[1].addr)
}

fn frame(offset: i16) -> Option<String> {
    match offset {
        ..=-2 => Some(format!("L{:04X}", offset.unsigned_abs())),
        4.. => Some(format!("A{offset:04X}")),
        _ => None,
    }
}

fn index(code: &[MInsn]) -> Option<String> {
    let [load, shift, ..] = code else { return None };
    if shift.raw != [0xD1, 0xE7] {
        return None;
    }
    match crate::s1a::index_di_load(load)? {
        ("global", addr @ 0..=65534) => Some(format!("G{addr:04X}")),
        ("local", offset @ 2..) => Some(format!("L{offset:04X}")),
        ("param", offset @ 4..) => Some(format!("A{offset:04X}")),
        _ => None,
    }
}

// Keep the encoded displacement, including the compiler's lower-bound bias.
// DS:[di+disp16] and SS:[bp+di+disp] have different addressing modes.
fn cell(operand: &[u8], index: &str) -> Option<String> {
    let disp = match *operand {
        [0x85 | 0x83, lo, hi] => u16::from_le_bytes([lo, hi]),
        [0x43, d] => i16::from(d as i8) as u16,
        [0x03] => 0,
        _ => return None,
    };
    Some(format!("W{disp:04X}[{index}]"))
}

fn destination(insn: &MInsn) -> Option<String> {
    match *insn.raw.as_slice() {
        [0xA3, lo, hi] => {
            let addr = u16::from_le_bytes([lo, hi]);
            (addr != u16::MAX).then(|| format!("G{addr:04X}"))
        }
        [0x89, 0x46, d] => frame(i16::from(d as i8)),
        [0x89, 0x86, lo, hi] => frame(i16::from_le_bytes([lo, hi])),
        _ => None,
    }
}

/// A direct word index, SHL DI,1 and a load into AX.
pub fn expression(code: &[MInsn]) -> Option<(usize, String)> {
    if let [_, step, mov, shift, load, ..] = code {
        if matches!(step.raw.as_slice(), [0x40 | 0x48]) && mov.raw == [0x8b, 0xf8]
            && shift.raw == [0xd1, 0xe7] && straight(&code[..5])
        {
            let (_, base) = word(code)?;
            let op = if step.raw == [0x40] { "+" } else { "-" };
            return Some((5, cell(load.raw.strip_prefix(&[0x8b])?, &format!("{base} {op} 1"))?));
        }
    }
    let prefix = code.get(..3)?;
    let operand = prefix[2].raw.strip_prefix(&[0x8B])?;
    let name = index(prefix)?;
    straight(prefix).then_some(())?;
    Some((3, cell(operand, &name)?))
}

/// A single word transfer. Array declaration and incoming-edge checks
/// belong to the caller.
pub fn statement(code: &[MInsn], _ctx: &Facts) -> Option<(usize, String)> {
    assignment(code)
}

fn assignment(code: &[MInsn]) -> Option<(usize, String)> {
    let (n, dst, src) = if let Some((n, src)) = expression(code) {
        (n + 1, destination(code.get(n)?)?, src)
    } else if let Some(name) = index(code) {
        let next = code.get(2)?;
        match next.raw.as_slice() {
            [0xC7, operand @ .., lo, hi] => {
                let value = i16::from_le_bytes([*lo, *hi]);
                if value == 0 {
                    return None;
                }
                (3, cell(operand, &name)?, value.to_string())
            }
            [0x31, 0xC0] => {
                let operand = code.get(3)?.raw.strip_prefix(&[0x89])?;
                (4, cell(operand, &name)?, "0".into())
            }
            // The RHS stays in DX while AX computes the adjacent index.
            [0x8B, mode @ (0x95 | 0x53 | 0x93), disp @ ..] => {
                let (1, other) = word(&code[3..])? else { return None };
                let [step, mov, shift, store, ..] = code.get(4..)? else { return None };
                if other != name || mov.raw != [0x8B, 0xF8] || shift.raw != [0xD1, 0xE7]
                    || store.raw.first() != Some(&0x89) || store.raw[1..] != next.raw[1..]
                {
                    return None;
                }
                let op = match step.raw.as_slice() {
                    [0x40] => '+',
                    [0x48] => '-',
                    _ => return None,
                };
                let base = match (*mode, disp) {
                    (0x53, &[d]) => i16::from(d as i8) as u16,
                    (0x93 | 0x95, &[lo, hi]) => u16::from_le_bytes([lo, hi]),
                    _ => return None,
                };
                (8, format!("W{base:04X}[{name} {op} 1]"), format!("W{base:04X}[{name}]"))
            }
            _ => return None,
        }
    } else {
        // A nonconstant RHS is in AX before DI is computed.
        let (used, src) = crate::tp55_math::expression(code)
            .or_else(|| crate::tp55_divmod::expression(code))
            .or_else(|| match code.first()?.raw.first()? {
                0xa1 | 0x8b => word(code),
                _ => None,
            })?;
        let tail = &code[used..];
        let name = index(tail)?;
        let operand = tail.get(2)?.raw.strip_prefix(&[0x89])?;
        (used + 3, cell(operand, &name)?, src)
    };
    straight(code.get(..n)?).then(|| (n, format!("{dst} := {src};")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(bytes: &[u8]) -> Vec<MInsn> {
        crate::s6::disassemble_rs(bytes, 0, &Default::default())
    }

    #[test]
    fn loads_and_stores_use_encoded_displacement() {
        let read = decode(&[0x8B, 0x7E, 4, 0xD1, 0xE7, 0x8B, 0x85, 0x34, 0x12, 0x89, 0x46, 0xFE]);
        assert_eq!(expression(&read), Some((3, "W1234[A0004]".into())));
        assert_eq!(assignment(&read), Some((4, "L0002 := W1234[A0004];".into())));
        let store = decode(&[0xA1, 0x20, 1, 0x8B, 0x7E, 0xFE, 0xD1, 0xE7, 0x89, 0x43, 0xDC]);
        assert_eq!(assignment(&store), Some((4, "WFFDC[L0002] := G0120;".into())));
    }

    #[test]
    fn constant_and_zero_stores() {
        let set = decode(&[0x8B, 0x3E, 2, 1, 0xD1, 0xE7, 0xC7, 0x85, 4, 1, 0xFD, 0xFF]);
        assert_eq!(assignment(&set), Some((3, "W0104[G0102] := -3;".into())));
        let clear = decode(&[0x8B, 0x7E, 4, 0xD1, 0xE7, 0x31, 0xC0, 0x89, 0x85, 4, 1]);
        assert_eq!(assignment(&clear), Some((4, "W0104[A0004] := 0;".into())));
    }

    #[test]
    fn adjacent_copy_requires_matching_array_and_index() {
        let mut code = decode(&[
            0x8B, 0x7E, 4, 0xD1, 0xE7, 0x8B, 0x95, 4, 1, 0x8B, 0x46, 4,
            0x48, 0x8B, 0xF8, 0xD1, 0xE7, 0x89, 0x95, 4, 1,
        ]);
        assert_eq!(assignment(&code), Some((8, "W0104[A0004 - 1] := W0104[A0004];".into())));
        for end in 0..code.len() {
            assert_eq!(assignment(&code[..end]), None);
        }
        code[4] = crate::s6::disassemble_rs(&[0x40], code[4].addr, &Default::default()).remove(0);
        assert_eq!(assignment(&code), Some((8, "W0104[A0004 + 1] := W0104[A0004];".into())));
        code[7].raw[2] = 8;
        assert_eq!(assignment(&code), None);
        code[7].raw[2] = 4;
        code[3].raw[2] = 6;
        assert_eq!(assignment(&code), None);
    }

    #[test]
    fn rejects_grid_setup_bad_frames_and_broken_sequences() {
        for raw in [
            &[0x8B, 0x7E, 4, 0xD1, 0xE7, 0x03, 0xFE, 0x8B, 0x85, 4, 1][..],
            &[0x8B, 0x7E, 2, 0xD1, 0xE7, 0x8B, 0x85, 4, 1],
            &[0x8B, 0x7E, 4, 0xD1, 0xE7, 0xEB, 0, 0x8B, 0x85, 4, 1],
            &[0x8B, 0x7E, 4, 0xD1, 0xE7, 0x8B, 0x95, 4, 1],
        ] {
            let code = decode(raw);
            assert_eq!(expression(&code), None);
            assert_eq!(assignment(&code), None);
        }
        let mut code = decode(&[0x8B, 0x7E, 4, 0xD1, 0xE7, 0x8B, 0x85, 4, 1, 0xA3, 8, 1]);
        for i in 0..code.len() {
            code[i].reloc = true;
            assert_eq!(assignment(&code), None);
            code[i].reloc = false;
        }
        code[1].addr += 1;
        assert_eq!(expression(&code), None);
    }
}
