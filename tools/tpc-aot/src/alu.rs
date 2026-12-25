//! Integer operations in the scope of emu2's cpu.c.

use crate::{operand, Insn, Op};

fn data_width(op: &Op) -> Option<u8> {
    if let Op::Reg(name) = op {
        if matches!(name.as_str(), "cs" | "ds" | "es" | "ss") {
            return None;
        }
    }
    operand::width(op).filter(|w| matches!(w, 1 | 2))
}

fn shift_selector(name: &str) -> Option<u8> {
    // The shift helpers inspect only bits 3..5 of ModRM.
    Some(match name {
        "rol" => 0x00,
        "ror" => 0x08,
        "rcl" => 0x10,
        "rcr" => 0x18,
        "shl" | "sal" => 0x20,
        "shr" => 0x28,
        "sar" => 0x38,
        _ => return None,
    })
}

fn multiply(signed: bool, bits: u8, suffix: &str) -> String {
    // F6/F7 set ZF from the entire product, SF and PF from its low half.
    let wide = 2 * bits;
    let product = if signed {
        format!("(int{bits}_t)dest * (int{bits}_t)wregs[AX]")
    } else {
        format!("(uint{wide}_t)dest * (uint{bits}_t)wregs[AX]")
    };
    let high = if bits == 16 {
        "wregs[DX] = result >> 16;"
    } else {
        ""
    };
    let overflow = if signed {
        format!("(int{wide}_t)result != (int{bits}_t)result")
    } else {
        format!("result > UINT{bits}_MAX")
    };
    format!(
        "uint{wide}_t result = {product}; wregs[AX] = result; {high} \
         SetSF{suffix}(result); SetPF(result); ZF = !result; CF = OF = ({overflow});"
    )
}

/// Use the interpreter's typed `dest` and `src` locals so its flag macros
/// see exactly the same truncation, including sign-extended immediates.
pub fn lower(i: &Insn) -> Option<String> {
    let name = i.mnemonic.as_str();
    if matches!(name, "daa" | "das" | "aaa" | "aas") && i.ops.is_empty() {
        return Some(format!("{{ i_{name}(); }}"));
    }
    let (dst, rest) = i.ops.split_first()?;
    let width = data_width(dst)?;
    let bits = width * 8;
    let suffix = if width == 1 { "B" } else { "W" };
    let ty = format!("uint{bits}_t");
    let mut body = format!("{ty} dest = {};", operand::read(dst)?);
    match (name, rest) {
        ("add" | "adc" | "sub" | "sbb" | "cmp" | "and" | "or" | "xor" | "test", [src]) => {
            if matches!((dst, src), (Op::Mem { .. }, Op::Mem { .. }))
                || (!matches!(src, Op::Imm(_)) && data_width(src)? != width)
            {
                return None;
            }
            let value = operand::read(src)?;
            let op = name.to_ascii_uppercase();
            body.push_str(&format!(" {ty} src = ({ty})({value}); {op}_{bits}();"));
            if matches!(name, "cmp" | "test") {
                return Some(format!("{{ {body} }}"));
            }
        }
        ("inc" | "dec" | "neg", []) => {
            // INC/DEC preserve CF. AF in these handlers is a mask in emu2.
            let sign = 1u16 << (bits - 1);
            let (expr, overflow) = match name {
                "inc" => ("dest + 1", sign),
                "dec" => ("dest - 1", sign - 1),
                _ => ("-dest", sign),
            };
            body.push_str(&format!(
                " {ty} old = dest; dest = {expr}; OF = (dest == {overflow}); \
                 AF = (old ^ dest) & 0x10; SetZF{suffix}(dest); SetSF{suffix}(dest); SetPF(dest);"
            ));
            if name == "neg" {
                body.push_str(" CF = (dest != 0);");
            }
        }
        ("not", []) => body.push_str(" dest = ~dest;"),
        ("mul" | "imul", []) => {
            let product = multiply(name == "imul", bits, suffix);
            return Some(format!("{{ {body} {product} }}"));
        }
        ("imul", [src, Op::Imm(mult @ -32768..=65535)])
            if matches!(dst, Op::Reg(_)) && width == 2 =>
        {
            if data_width(src)? != 2 {
                return None;
            }
            let value = operand::read(src)?;
            body = format!(
                "uint16_t dest, src = {value}; int16_t mult = (int16_t)({mult}); IMUL_2;"
            );
        }
        (_, [count]) => {
            let selector = shift_selector(name)?;
            let count = match count {
                Op::Imm(n @ 0..=255) => n.to_string(),
                Op::Reg(reg) if reg == "cl" => operand::read(count)?,
                _ => return None,
            };
            let size = suffix.to_ascii_lowercase();
            body.push_str(&format!(" dest = shifts_{size}(dest, {selector}, {count});"));
        }
        // DIV/IDIV can trap and invalidate the rest of the translated block.
        _ => return None,
    }
    let write = operand::write(dst, "dest")?;
    Some(format!("{{ {body} {write} }}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(name: &str) -> Op {
        Op::Reg(name.into())
    }

    fn emit(name: &str, ops: Vec<Op>) -> Option<String> {
        lower(&Insn {
            at: 0,
            bytes: vec![],
            mnemonic: name.into(),
            ops,
            targets: vec![],
            fallthrough: true,
            control: false,
        })
    }

    #[test]
    fn typed_macros_and_writeback() {
        for (dst, bits) in [(reg("ah"), 8), (reg("bx"), 16)] {
            let write = operand::write(&dst, "dest").unwrap();
            for name in ["add", "adc", "sub", "sbb", "and", "or", "xor", "cmp", "test"] {
                let c = emit(name, vec![dst.clone(), Op::Imm(-1)]).unwrap();
                assert!(c.contains(&format!("uint{bits}_t src")));
                assert!(c.contains(&format!("{}_{bits}();", name.to_ascii_uppercase())));
                assert_eq!(c.contains(&write), !matches!(name, "cmp" | "test"));
            }
        }
    }

    #[test]
    fn carry_and_shift_forms() {
        for name in ["inc", "dec", "not"] {
            assert!(!emit(name, vec![reg("ax")]).unwrap().contains("CF"));
        }
        assert!(emit("neg", vec![reg("al")]).unwrap().contains("CF ="));
        assert!(emit("rcr", vec![reg("cl"), reg("cl")])
            .unwrap()
            .contains("shifts_b(dest, 24,"));
        assert!(emit("sar", vec![reg("bx"), Op::Imm(0)])
            .unwrap()
            .contains("shifts_w(dest, 56, 0)"));
    }

    #[test]
    fn implicit_and_explicit_products() {
        let byte = emit("mul", vec![reg("ah")]).unwrap();
        assert!(byte.contains("wregs[AX] = result"));
        assert!(!byte.contains("wregs[DX]"));
        let word = emit("imul", vec![reg("dx")]).unwrap();
        assert!(word.contains("wregs[DX] = result >> 16"));
        let immediate = emit("imul", vec![reg("bx"), reg("ax"), Op::Imm(-2)]).unwrap();
        assert!(immediate.contains("IMUL_2;"));
        assert!(immediate.contains(&operand::write(&reg("bx"), "dest").unwrap()));
    }

    #[test]
    fn defer_unsupported_forms() {
        assert!(emit("add", vec![reg("ax"), reg("bl")]).is_none());
        assert!(emit("inc", vec![reg("ds")]).is_none());
        assert!(emit("shl", vec![reg("al"), reg("dl")]).is_none());
        assert!(emit("imul", vec![reg("ax"), reg("bx")]).is_none());
        assert!(emit("idiv", vec![reg("bx")]).is_none());
    }
}
