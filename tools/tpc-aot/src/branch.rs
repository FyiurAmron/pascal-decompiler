//! Near control transfers. The dispatcher has already advanced the 16-bit IP.

use crate::{operand, Insn, Op};

fn condition(mnemonic: &str) -> Option<&'static str> {
    Some(match mnemonic {
        "jo" => "OF",
        "jno" => "!OF",
        "jb" => "CF",
        "jae" => "!CF",
        "je" => "ZF",
        "jne" => "!ZF",
        "jbe" => "CF || ZF",
        "ja" => "!CF && !ZF",
        "js" => "SF",
        "jns" => "!SF",
        "jp" => "PF",
        "jnp" => "!PF",
        // emu2 stores SF and OF as masks and also tests ZF for 7c/7d.
        "jl" => "(!SF != !OF) && !ZF",
        "jge" => "(!SF == !OF) || ZF",
        "jle" => "(!SF != !OF) || ZF",
        "jg" => "(!SF == !OF) && !ZF",
        "jcxz" => "!wregs[CX]",
        // Decrement even when ZF alone rules out the branch.
        "loop" => "--wregs[CX]",
        "loope" => "--wregs[CX] && ZF",
        "loopne" => "--wregs[CX] && !ZF",
        _ => return None,
    })
}

pub fn lower(i: &Insn) -> Option<String> {
    let body = match (i.mnemonic.as_str(), i.ops.as_slice()) {
        ("ret", []) => "ip = PopWord();".to_owned(),
        ("ret", [Op::Imm(n)]) => {
            let count = u16::try_from(*n).ok()?;
            format!("ip = PopWord(); wregs[SP] += {count};")
        }
        ("call" | "jmp", [Op::Imm(d)]) => {
            let disp = i16::try_from(*d).ok()?;
            let push = if i.mnemonic == "call" {
                "PushWord(ip); "
            } else {
                ""
            };
            format!("{push}ip += {disp};")
        }
        ("call" | "jmp", [op]) if operand::width(op) == Some(2) => {
            let target = operand::read(op)?;
            if i.mnemonic == "call" {
                // SP or memory at SS:SP-2 may supply the destination.
                format!("uint16_t dest = {target}; PushWord(ip); ip = dest;")
            } else {
                format!("ip = {target};")
            }
        }
        // emu2 does not implement the 0f 8x near conditional jumps.
        (name, [Op::Imm(d)]) if matches!(i.bytes.as_slice(), [0x70..=0x7f | 0xe0..=0xe3, _]) => {
            let cond = condition(name)?;
            let disp = i8::try_from(*d).ok()?;
            format!("if ({cond}) ip += {disp};")
        }
        _ => return None,
    };
    Some(format!("{{ {body} }}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn branch(name: &str, bytes: &[u8], ops: Vec<Op>) -> Option<String> {
        lower(&Insn {
            at: 0,
            bytes: bytes.to_vec(),
            mnemonic: name.into(),
            ops,
            targets: vec![],
            fallthrough: false,
            control: true,
        })
    }

    #[test]
    fn short_conditions_match_emu2() {
        for (name, opcode, cond) in [
            ("jl", 0x7c, "(!SF != !OF) && !ZF"),
            ("jge", 0x7d, "(!SF == !OF) || ZF"),
            ("loopne", 0xe0, "--wregs[CX] && !ZF"),
            ("loope", 0xe1, "--wregs[CX] && ZF"),
            ("loop", 0xe2, "--wregs[CX]"),
            ("jcxz", 0xe3, "!wregs[CX]"),
        ] {
            assert_eq!(
                branch(name, &[opcode, 0x80], vec![Op::Imm(-128)]).unwrap(),
                format!("{{ if ({cond}) ip += -128; }}")
            );
        }
        assert!(branch("je", &[0x0f, 0x84, 1, 0], vec![Op::Imm(1)]).is_none());
    }

    #[test]
    fn call_and_return_order() {
        assert_eq!(
            branch("call", &[0xe8, 0, 0x80], vec![Op::Imm(-32768)]).unwrap(),
            "{ PushWord(ip); ip += -32768; }"
        );
        let sp = Op::Reg("sp".into());
        let call = branch("call", &[0xff, 0xd4], vec![sp.clone()]).unwrap();
        let read = operand::read(&sp).unwrap();
        assert_eq!(
            call,
            format!("{{ uint16_t dest = {read}; PushWord(ip); ip = dest; }}")
        );
        assert_eq!(
            branch("ret", &[0xc2, 6, 0], vec![Op::Imm(6)]).unwrap(),
            "{ ip = PopWord(); wregs[SP] += 6; }"
        );
        assert!(branch("retf", &[0xcb], vec![]).is_none());
        assert!(branch("call", &[0x9a, 0, 0, 0, 0], vec![Op::Imm(0); 2]).is_none());
    }
}
