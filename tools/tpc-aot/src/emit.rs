//! Emit C for inclusion in emu2's cpu.c. Only block entries are dispatchable;
//! the interpreter can always handle a jump into the middle of a block.

use crate::{lower, Image, Insn};
use std::fmt::Write;

fn emit_block(out: &mut String, block: &[Insn]) -> Option<usize> {
    let at = block.first()?.at;
    let len: usize = block.iter().map(|i| i.bytes.len()).sum();
    let mut body = String::new();
    for i in block {
        let code = lower(i)?;
        let offset = i.at - at;
        let size = i.bytes.len();
        // execute() checks the timer flag at block entry. At each subsequent
        // boundary, report progress so it exits before interpreting another op.
        if offset != 0 {
            body.push_str("    if (exit_cpu) return 1;\n");
        }
        // Even a stack write can alias the next opcode. Check after preceding
        // effects, while IP still points to the instruction being checked.
        // A partial block counts as progress: re-enter the CPU loop at IP.
        let progress = u8::from(offset != 0);
        write!(body, "    if (__builtin_memcmp(memory + pc + {offset}, \"").unwrap();
        for byte in &i.bytes {
            write!(body, "\\x{byte:02x}").unwrap();
        }
        writeln!(body, "\", {size})) return {progress};").unwrap();
        writeln!(body, "    start_ip = ip; ip += {size};").unwrap();
        writeln!(body, "    {{ {code} }}").unwrap();
    }

    // The same linear PC can be reached with different CS:IP pairs. Decline
    // the whole block if advancing IP would wrap or a fetch would cross 1 MiB.
    writeln!(out, "static int tpc_block_{at:x}(unsigned pc)\n{{").unwrap();
    writeln!(
        out,
        "    if (ip + {len}u > 0xffffu || pc + {len}u > 0x100000u) return 0;"
    )
    .unwrap();
    out.push_str(&body);
    out.push_str("    return 1;\n}\n\n");
    Some(at)
}

pub fn generate(image: &Image, blocks: &[Vec<Insn>]) -> String {
    let mut out = String::new();
    // One indirect call per block. Separate functions keep GCC's optimizer
    // working on small graphs even for images with thousands of blocks.
    let mut entries = String::new();
    for block in blocks {
        if let Some(at) = emit_block(&mut out, block) {
            writeln!(entries, "        [{at}] = tpc_block_{at:x},").unwrap();
        }
    }
    out.push_str("static int tpc_dispatch(void)\n{\n");
    if entries.is_empty() {
        out.push_str("    return 0;\n}\n");
        return out;
    }
    writeln!(
        out,
        "    static int (*const blocks[{}])(unsigned) = {{",
        image.code.len()
    )
    .unwrap();
    out.push_str(&entries);
    out.push_str(
        "    };
    unsigned pc = sregs[CS] * 16u + ip;
    unsigned at = pc - tpc_load_seg * 16u;
    if (at >= sizeof blocks / sizeof blocks[0] || !blocks[at]) return 0;
    return blocks[at](pc);
}
",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Op;

    fn mov(at: usize) -> Insn {
        Insn {
            at,
            bytes: vec![0xb8, 0x00, 0xff],
            mnemonic: "mov".into(),
            ops: vec![Op::Reg("ax".into()), Op::Imm(0xff00)],
            targets: vec![],
            fallthrough: true,
            control: false,
        }
    }

    fn image() -> Image {
        Image {
            code: [mov(0).bytes, mov(3).bytes].concat(),
            cs: 0,
            ip: 0,
            relocs: Default::default(),
        }
    }

    #[test]
    fn guard_each_instruction_before_advancing_ip() {
        let c = generate(&image(), &[vec![mov(0), mov(3)]]);
        let mut rest = c.as_str();
        for fragment in [
            "ip + 6u > 0xffffu",
            "pc + 6u > 0x100000u",
            r#"memory + pc + 0, "\xb8\x00\xff", 3)) return 0;"#,
            "start_ip = ip; ip += 3;",
            r#"memory + pc + 3, "\xb8\x00\xff", 3)) return 1;"#,
            "start_ip = ip; ip += 3;",
            "[0] = tpc_block_0,",
        ] {
            rest = rest.split_once(fragment).expect(fragment).1;
        }
        assert!(!c.contains("tpc_block_3"));
    }

    #[test]
    fn timer_exit_reports_progress_with_ip_at_next_instruction() {
        let c = generate(&image(), &[vec![mov(0), mov(3)]]);
        let (before, after) = c.split_once("if (exit_cpu) return 1;").unwrap();
        let code = lower(&mov(0)).unwrap();
        assert!(before.trim_end().ends_with(&format!("{{ {code} }}")));
        assert_eq!(before.matches("start_ip = ip; ip += 3;").count(), 1);
        assert!(after
            .trim_start()
            .starts_with("if (__builtin_memcmp(memory + pc + 3,"));
        assert!(!after.contains("exit_cpu"));
    }

    #[test]
    fn unlowerable_block_leaves_only_interpreter_fallback() {
        let mut unsupported = mov(3);
        unsupported.mnemonic.clear();
        let c = generate(&image(), &[vec![], vec![mov(0), unsupported]]);
        assert_eq!(c, generate(&image(), &[]));
        assert!(c.contains("return 0;"));
    }
}
