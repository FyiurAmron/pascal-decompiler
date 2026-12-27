//! Short Integer calculations in AX in TP 5.5 procedure bodies.

use crate::s6::MInsn;
use crate::tp55_context::{word, Facts};

fn memory(modrm: u8, disp: &[u8]) -> Option<String> {
    let offset = match (modrm & 0xc7, disp) {
        (0x06, &[lo, hi]) => {
            let addr = u16::from_le_bytes([lo, hi]);
            return (addr != u16::MAX).then(|| format!("G{addr:04X}"));
        }
        (0x46, &[d]) => i16::from(d as i8),
        (0x86, &[lo, hi]) => i16::from_le_bytes([lo, hi]),
        _ => return None,
    };
    match offset {
        ..=-2 => Some(format!("L{:04X}", offset.unsigned_abs())),
        4.. => Some(format!("A{offset:04X}")),
        _ => None,
    }
}

fn operation(code: &[MInsn]) -> Option<(usize, &'static str, String)> {
    let op = code.first()?.raw.as_slice();
    match *op {
        [0x40] => Some((1, "+", "1".into())),
        [0x48] => Some((1, "-", "1".into())),
        [0x05 | 0x2d, _, _] | [0x83, 0xe8, _] => {
            let n = if op[0] == 0x83 {
                i16::from(op[2] as i8)
            } else {
                i16::from_le_bytes([op[1], op[2]])
            };
            let rhs = if n < 0 { format!("({n})") } else { n.to_string() };
            Some((1, if op[0] == 5 { "+" } else { "-" }, rhs))
        }
        [0x03 | 0x2b, m, ref disp @ ..] if m & 0x38 == 0 => {
            Some((1, if op[0] == 3 { "+" } else { "-" }, memory(m, disp)?))
        }
        [0xf7, m, ref disp @ ..] if m & 0x38 == 0x28 => Some((1, "*", memory(m, disp)?)),
        [0xd1, 0xe0] => Some((1, "*", "2".into())),
        [0xd1, 0xe8] => Some((1, "shr", "1".into())),
        [0xb9, lo, hi] => {
            let n = i16::from_le_bytes([lo, hi]);
            match code.get(1)?.raw.as_slice() {
                [0xf7, 0xe9] if n > 0 => Some((2, "*", n.to_string())),
                [0xd3, 0xe0] if (1..=14).contains(&n) => Some((2, "*", (1 << n).to_string())),
                [0xd3, 0xe8] if (1..=15).contains(&n) => Some((2, "shr", n.to_string())),
                _ => None,
            }
        }
        _ => None,
    }
}

fn straight_line(code: &[MInsn]) -> bool {
    let mut at = code[0].addr;
    for i in code {
        if i.addr != at || !(0..=0xffff).contains(&at) || i.reloc
            || i.branch_target.is_some() || i.far_call.is_some()
        {
            return false;
        }
        at = i.end();
    }
    at <= 0x10000
}

/// Match a leading AX calculation, leaving the following store or push to
/// the caller. A plain load alone belongs to the scalar matcher.
pub fn expression(code: &[MInsn]) -> Option<(usize, String)> {
    let (mut n, mut text) = if code.get(1).is_some_and(|i| i.raw == [0x30, 0xe4])
        && matches!(code[0].raw.as_slice(), [0x8a, 0x86, _, _])
    {
        (2, format!("Ord({})", memory(0x86, &code[0].raw[2..])?))
    } else { word(code)? };
    let initial = n;
    if let Some((used, value)) = crate::tp55_divmod::expression(code) {
        n = used;
        text = value;
    }
    let mut sum = false;
    for _ in 0..8 {
        let rest = &code[n..];
        if rest.first().is_some_and(|i| i.raw == [0xf7, 0xd8]) {
            // NEG applies to the whole accumulated value. Pascal's leading
            // sign binds less tightly than a subsequent shift or product.
            text = if n == initial && !text.starts_with('-') {
                format!("-{text}")
            } else {
                format!("-({text})")
            };
            sum = true;
            n += 1;
            continue;
        }
        if let Some([0x8b, reg @ (0xd0 | 0xd8)]) = rest.first().map(|i| i.raw.as_slice()) {
            // TP saves a right operand in DX, or BX if DX is needed
            // by another subexpression. Only shifts preserve both.
            let (mut len, mut lhs) = word(&rest[1..])?;
            let mut add = false;
            while len < 10 {
                let part = &rest[len + 1..];
                let Some((width, op, rhs)) = operation(part) else { break };
                if part[..width].iter().any(|i| i.raw.first() == Some(&0xf7)) { return None; }
                if add && op == "*" { lhs = format!("({lhs})"); }
                if op == "shr" { return None; }
                lhs.push_str(&format!(" {op} {rhs}"));
                add = op != "*";
                len += width;
            }
            if *reg == 0xd8 && rest.get(len + 1)?.raw == [0x8b, 0xd0] {
                let (_, base) = word(&rest[len + 2..])?;
                if rest.get(len + 3)?.raw != [0x2b, 0xc2] { return None; }
                lhs = format!("{base} - ({lhs})");
                len += 3;
            }
            let rm = if *reg == 0xd0 { 0xc2 } else { 0xc3 };
            let op = match rest.get(len + 1)?.raw.as_slice() {
                [0x2b, r] if *r == rm => "-",
                [0x03, r] if *r == rm => "+",
                _ => return None,
            };
            text = format!("{lhs} {op} ({text})");
            sum = true;
            n += len + 2;
            continue;
        }
        let Some((len, op, rhs)) = operation(rest) else { break };
        let additive = matches!(op, "+" | "-");
        if sum && !additive {
            text = format!("({text})");
        }
        text.push_str(&format!(" {op} {rhs}"));
        sum = additive;
        n += len;
    }
    (n > initial && straight_line(&code[..n])).then_some((n, text))
}

/// The caller checks incoming edges and that the operands are Integer cells.
pub fn statement(code: &[MInsn], _ctx: &Facts) -> Option<(usize, String)> {
    assignment(code)
}

fn assignment(code: &[MInsn]) -> Option<(usize, String)> {
    let (n, rhs) = expression(code)?;
    let store = code.get(n)?;
    let dst = match store.raw.as_slice() {
        [0xa3, lo, hi] => memory(6, &[*lo, *hi])?,
        [0x89, m, disp @ ..] if m & 0x38 == 0 => memory(*m, disp)?,
        _ => return None,
    };
    straight_line(&code[..=n]).then(|| (n + 1, format!("{dst} := {rhs};")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn decode(bytes: &[u8]) -> Vec<MInsn> {
        disassemble_rs(bytes, 0, &Default::default())
    }

    #[test]
    fn signed_negation_and_subtraction() {
        let code = decode(&[0x8b, 0x46, 0xfc, 0xf7, 0xd8, 0x89, 0x46, 0xfc]);
        assert_eq!(assignment(&code), Some((3, "L0004 := -L0004;".into())));
        let code = decode(&[0x8b, 0x46, 4, 0x83, 0xe8, 0xfe, 0xf7, 0xd8, 0xd1, 0xe8]);
        assert_eq!(expression(&code), Some((4, "(-(A0004 - (-2))) shr 1".into())));
        let mut code = decode(&[0xa1, 4, 0, 0xf7, 0xd8]);
        code[1].reloc = true;
        assert_eq!(expression(&code), None);
        code[1].reloc = false;
        code[1].branch_target = Some(0);
        assert_eq!(expression(&code), None);
        for op in [[0xf7, 0xda], [0xf6, 0xd8], [0xf7, 0xd0]] {
            assert_eq!(expression(&decode(&[0xa1, 4, 0, op[0], op[1]])), None);
        }
    }

    #[test]
    fn products_and_sums_keep_precedence() {
        let code = decode(&[
            0xb8, 9, 0, 0x2b, 0x46, 0xfe, 0xb9, 5, 0, 0xd3, 0xe0, 5, 64, 0,
            0x89, 0x46, 0xfc, 0xc3,
        ]);
        assert_eq!(assignment(&code), Some((6, "L0004 := (9 - L0002) * 32 + 64;".into())));
        let code = decode(&[0x8b, 0x46, 4, 0xb9, 3, 0, 0xf7, 0xe9, 0x89, 0x46, 4]);
        assert_eq!(assignment(&code), Some((4, "A0004 := A0004 * 3;".into())));
        let code = decode(&[0xa1, 0x3e, 0, 0x03, 0x46, 4, 0xa3, 0x3e, 0]);
        assert_eq!(assignment(&code), Some((3, "G003E := G003E + A0004;".into())));
    }

    #[test]
    fn saved_right_operand_and_argument_prefix() {
        let code = decode(&[
            0x8b, 0x46, 0xfe, 0xb9, 4, 0, 0xd3, 0xe0, 0x8b, 0xd0, 0xb8, 100, 0, 0x2b, 0xc2, 0x50,
        ]);
        assert_eq!(expression(&code), Some((6, "100 - (L0002 * 16)".into())));
        assert_eq!(assignment(&code), None);
        let code = decode(&[0xa1, 0x3e, 0, 0xb9, 3, 0, 0xd3, 0xe8, 0xa3, 0x40, 0]);
        assert_eq!(assignment(&code), Some((4, "G0040 := G003E shr 3;".into())));
    }

    #[test]
    fn rejects_other_widths_registers_and_indirect_cells() {
        for bytes in [
            &[0xa1, 0x3e, 0, 0xa3, 0x40, 0][..],
            &[0xa1, 0x3e, 0, 0x40, 0xa2, 0x40, 0],
            &[0xa1, 0x3e, 0, 0x40, 0x89, 0x46, 2],
            &[0xa1, 0x3e, 0, 0x03, 0x05, 0xa3, 0x40, 0],
            &[0xa1, 0x3e, 0, 0xb9, 3, 0, 0xf7, 0xf9, 0xa3, 0x40, 0],
            &[0xa1, 0x3e, 0, 0xb9, 3, 0, 0xd3, 0xe1, 0xa3, 0x40, 0],
        ] {
            assert_eq!(assignment(&decode(bytes)), None);
        }
    }

    #[test]
    fn requires_contiguous_unrelocated_code() {
        let code = decode(&[0x8b, 0x46, 4, 0xf7, 0x2e, 0x40, 0, 0xa3, 0x3e, 0]);
        assert_eq!(assignment(&code), Some((3, "G003E := A0004 * G0040;".into())));
        for index in 0..code.len() {
            let mut bad = code.clone();
            bad[index].reloc = true;
            assert_eq!(assignment(&bad), None);
            bad[index].reloc = false;
            bad[index].branch_target = Some(0);
            assert_eq!(assignment(&bad), None);
            bad[index].branch_target = None;
            bad[index].addr += 1;
            assert_eq!(assignment(&bad), None);
        }
    }
}
