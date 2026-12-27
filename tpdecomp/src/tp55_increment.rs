//! Direct scalar Inc and Dec in Turbo Pascal 5.5.

use crate::s6::MInsn;

/// Match one instruction at the start of a statement. The caller owns loop
/// recognition and must establish that the destination is a scalar slot.
pub fn increment(code: &[MInsn]) -> Option<(usize, String)> {
    let insn = code.first()?;
    let [opcode, modrm, rest @ ..] = insn.raw.as_slice() else { return None };
    if insn.reloc || modrm & 7 != 6 || !matches!(opcode, 0xFE | 0xFF | 0x80 | 0x81 | 0x83) {
        return None;
    }
    let byte = matches!(opcode, 0xFE | 0x80);
    let (name, operand) = match (modrm >> 6, rest) {
        (0, [lo, hi, tail @ ..]) => {
            let address = u16::from_le_bytes([*lo, *hi]);
            let prefix = if byte { 'B' } else { 'G' };
            (format!("{prefix}{address:04X}"), tail)
        }
        (1, [disp, tail @ ..]) => (frame_name(i16::from(*disp as i8), byte)?, tail),
        (2, [lo, hi, tail @ ..]) => {
            let disp = i16::from_le_bytes([*lo, *hi]);
            if i8::try_from(disp).is_ok() {
                return None;
            }
            (frame_name(disp, byte)?, tail)
        }
        _ => return None,
    };
    let op = (modrm >> 3) & 7;
    let (action, amount) = match (*opcode, op, operand) {
        (0xFE | 0xFF, 0, []) => ("Inc", None),
        (0xFE | 0xFF, 1, []) => ("Dec", None),
        (0x80 | 0x81 | 0x83, 0 | 5, _) => {
            // A following carry operation may be the high half of a LongInt.
            if code.get(1).is_some_and(|next| matches!(next.mnemonic.as_str(), "adc" | "sbb")) {
                return None;
            }
            let step = match (*opcode, operand) {
                (0x80, [n]) => i16::from(*n),
                (0x83, [n]) => i16::from(*n as i8),
                (0x81, [lo, hi]) => {
                    let value = i16::from_le_bytes([*lo, *hi]);
                    if i8::try_from(value).is_ok() {
                        return None;
                    }
                    value
                }
                _ => return None,
            };
            // Inc(x, 1) and Dec(x, 1) use the unary instruction instead.
            if step == 1 {
                return None;
            }
            (if op == 0 { "Inc" } else { "Dec" }, Some(step))
        }
        _ => return None,
    };
    let statement = match amount {
        Some(n) => format!("{action}({name}, {n});"),
        None => format!("{action}({name});"),
    };
    Some((1, statement))
}

fn frame_name(disp: i16, byte: bool) -> Option<String> {
    match disp {
        ..=-2 => Some(format!("L{:04X}", disp.unsigned_abs())),
        -1 if byte => Some("L0001".into()),
        4.. => Some(format!("A{disp:04X}")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(raw: &[u8]) -> Vec<MInsn> {
        crate::s6::disassemble_rs(raw, 0, &Default::default())
    }

    #[test]
    fn direct_byte_and_word_slots() {
        for (raw, expected) in [
            (&[0xFF, 0x06, 0x34, 0x12][..], "Inc(G1234);"),
            (&[0xFE, 0x0E, 0x34, 0x12], "Dec(B1234);"),
            (&[0xFF, 0x46, 0xFE], "Inc(L0002);"),
            (&[0xFE, 0x4E, 0xFF], "Dec(L0001);"),
            (&[0xFF, 0x8E, 0xFA, 0xFE], "Dec(L0106);"),
            (&[0xFE, 0x46, 4], "Inc(A0004);"),
            (&[0xFF, 0x86, 0x80, 0], "Inc(A0080);"),
        ] {
            assert_eq!(increment(&decode(raw)), Some((1, expected.into())));
        }
    }

    #[test]
    fn immediate_width_and_sign() {
        for (raw, expected) in [
            (&[0x80, 0x06, 0x34, 0x12, 0xFF][..], "Inc(B1234, 255);"),
            (&[0x80, 0x6E, 4, 3], "Dec(A0004, 3);"),
            (&[0x83, 0x46, 0xFE, 0x80], "Inc(L0002, -128);"),
            (&[0x83, 0x2E, 0x34, 0x12, 0], "Dec(G1234, 0);"),
            (&[0x81, 0x06, 0x34, 0x12, 0x80, 0], "Inc(G1234, 128);"),
            (&[0x81, 0xAE, 0xFA, 0xFE, 0x7F, 0xFF], "Dec(L0106, -129);"),
        ] {
            assert_eq!(increment(&decode(raw)), Some((1, expected.into())));
        }
    }

    #[test]
    fn rejects_other_addressing_modes_and_noncanonical_steps() {
        assert_eq!(increment(&[]), None);
        for raw in [
            &[0xFF, 0x46, 0][..], &[0xFF, 0x46, 2], &[0xFF, 0x46, 0xFF],
            &[0xFE, 0xC6], &[0xFF, 0x42, 4], &[0xFF, 0x16, 0x34, 0x12],
            &[0x26, 0xFE, 0x06, 0, 0], &[0x83, 0x7E, 0xFE, 3],
            &[0x83, 0x46, 0xFE, 1], &[0x81, 0x46, 0xFE, 2, 0],
            &[0x83, 0x46, 0xFC, 2, 0x83, 0x56, 0xFE, 0],
        ] {
            assert_eq!(increment(&decode(raw)), None, "{raw:02X?}");
        }
        let mut code = decode(&[0xFF, 0x06, 0x34, 0x12]);
        code[0].reloc = true;
        assert_eq!(increment(&code), None);
    }
}
