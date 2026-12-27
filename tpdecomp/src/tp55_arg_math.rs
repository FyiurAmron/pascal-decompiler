//! TP 5.5 word arguments, including arithmetic evaluated in AX.

use crate::s6::MInsn;

// PUSH r/m16 uses /6, unlike the /0 MOV AX load in tp55_indexed.
// Retain the same lower-bound bias in the encoded DS displacement.
fn indexed_push(arg: &[MInsn]) -> Option<String> {
    if let Some((n, pair, _)) = crate::tp55_grid::indices(arg) {
        let [0xff, 0xb5, lo, hi] = *arg.get(n)?.raw.as_slice() else { return None };
        return (n + 1 == arg.len()).then(|| format!("Grid{:04X}[{pair}]", u16::from_le_bytes([lo, hi])));
    }
    let [load, shift, push] = arg else { return None };
    let [0xff, 0xb5, lo, hi] = *push.raw.as_slice() else { return None };
    if shift.raw != [0xd1, 0xe7] {
        return None;
    }
    let index = match crate::s1a::index_di_load(load)? {
        ("global", addr @ 0..=65534) => format!("G{addr:04X}"),
        ("local", offset @ 2..) => format!("L{offset:04X}"),
        ("param", offset @ 4..) => format!("A{offset:04X}"),
        _ => return None,
    };
    Some(format!("W{:04X}[{index}]", u16::from_le_bytes([lo, hi])))
}

/// Decode the complete argument sequence in push order, excluding the call.
/// Each push ends one argument; expressions using stack temporaries are
/// outside this recognizer.
pub fn arguments(code: &[MInsn]) -> Option<Vec<String>> {
    if code.iter().any(|i| i.reloc || i.branch_target.is_some() || i.far_call.is_some())
        || code.windows(2).any(|pair| pair[0].end() != pair[1].addr)
    {
        return None;
    }

    let mut args = Vec::new();
    for arg in code.split_inclusive(|i| i.mnemonic == "push") {
        if let Some(value) = indexed_push(arg) {
            args.push(value);
            continue;
        }
        if let Some(scalar) = crate::tp55_calls::arguments(arg) {
            args.extend(scalar);
            continue;
        }
        let (push, expr) = arg.split_last()?;
        if push.raw != [0x50] || expr.is_empty() {
            return None;
        }
        let (used, value) = crate::tp55_math::expression(expr)
            .or_else(|| crate::tp55_divmod::expression(expr))
            .or_else(|| crate::tp55_indexed::expression(expr))
            .or_else(|| crate::tp55_grid::expression(expr))?;
        if used != expr.len() {
            return None;
        }
        args.push(value);
    }
    Some(args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn decode(bytes: &[u8]) -> Vec<MInsn> {
        disassemble_rs(bytes, 0, &Default::default())
    }

    #[test]
    fn mixes_memory_computed_and_constant_arguments_in_order() {
        let code = decode(b"\xff\x76\x04\x8b\x46\xfe\x05\x06\x00\x50\
                            \x8b\x46\xfe\xb9\x28\x00\xf7\xe9\x05\x8c\x00\x50\
                            \x8b\x46\xfe\xd1\xe0\x50\xb8\x17\x00\x50");
        assert_eq!(arguments(&code).unwrap(),
            ["A0004", "L0002 + 6", "L0002 * 40 + 140", "L0002 * 2", "23"]);
        assert_eq!(arguments(&[]), Some(Vec::new()));
    }

    #[test]
    fn indexed_pushes_keep_argument_order_and_require_word_scaling() {
        let mut code = decode(b"\xb8\x03\x00\x50\x8b\x7e\xfe\xd1\xe7\xff\xb5\x34\x12\
                                \x8b\x3e\x20\x01\xd1\xe7\xff\xb5\x44\x12");
        assert_eq!(arguments(&code).unwrap(), ["3", "W1234[L0002]", "W1244[G0120]"]);
        code[4].reloc = true;
        assert!(arguments(&code).is_none());
        for bytes in [
            &b"\x8b\x7e\x02\xd1\xe7\xff\xb5\x34\x12"[..],
            b"\x8b\x7e\xfe\xff\xb5\x34\x12",
            b"\x8b\x7e\xfe\xd1\xe7\xff\xb4\x34\x12",
            b"\x8b\x7e\xfe\xd1\xe7\xeb\x00\xff\xb5\x34\x12",
        ] {
            assert!(arguments(&decode(bytes)).is_none());
        }
    }

    #[test]
    fn requires_exact_expression_and_push_boundaries() {
        for bytes in [
            &b"\x8b\x46\xfe\x05\x06\x00"[..],
            b"\x8b\x46\xfe\x05\x06\x00\x53",
            b"\x8b\x46\xfe\x05\x06\x00\x90\x50",
            b"\x31\xc0\x50\x50",
            b"\xff\x76\x04\xeb\x00\x31\xc0\x50",
            b"\x31\xc0\x50\xe8\x00\x00",
        ] {
            assert_eq!(arguments(&decode(bytes)), None, "{bytes:02x?}");
        }
    }

    #[test]
    fn rejects_relocations_and_gaps_between_arguments() {
        let mut code = decode(b"\xff\x76\x04\x8b\x46\xfe\x05\x06\x00\x50");
        for index in 0..code.len() {
            code[index].reloc = true;
            assert!(arguments(&code).is_none());
            code[index].reloc = false;
        }
        for insn in &mut code[1..] {
            insn.addr += 1;
        }
        assert!(arguments(&code).is_none());
    }
}
