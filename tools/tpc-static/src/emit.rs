//! Emit ordinary C translation units. Each guest block has its own function;
//! even edges crossing object files can be direct sibling jumps.

use crate::{lower, reloc, Image, Insn, Plan};
use std::collections::BTreeSet;
use std::fmt::Write;
use std::path::Path;

const HEADER: &str = "#include \"cpu.h\"
#if !__has_attribute(musttail)
#error Compiler must support enforced tail calls
#endif
void tpc_dispatch(void);
";

fn blocks(plan: &Plan, entry: usize) -> Vec<Vec<&Insn>> {
    let mut starts = plan.roots.clone();
    starts.insert(entry);
    let mut ordered = plan.code.values().peekable();
    while let Some(i) = ordered.next() {
        starts.extend(&i.targets);
        // A second decoding can start inside this instruction and rejoin its
        // successor. Both paths need a callable entry at that join.
        let next = i.at + i.bytes.len();
        if i.fallthrough && ordered.peek().is_some_and(|other| other.at < next) {
            starts.insert(next);
        }
    }

    let mut runs = Vec::new();
    let mut next = None;
    for i in plan.code.values() {
        if next != Some(i.at) || starts.contains(&i.at) {
            runs.push(Vec::new());
        }
        let run = runs.last_mut().unwrap();
        run.push(i);
        next = (i.fallthrough && !i.control && i.targets.is_empty() && run.len() < MAX_INSNS)
            .then_some(i.at + i.bytes.len());
    }
    runs
}

// Bound the amount of IR GCC has to keep alive per compilation. Count
// instructions as well as blocks: a long straight-line run costs more to
// optimize, but thousands of tiny functions also have considerable overhead.
const MAX_BLOCKS: usize = 512;
const MAX_INSNS: usize = 2048;

fn chunks<T>(mut blocks: &[Vec<T>]) -> impl Iterator<Item = &[Vec<T>]> {
    std::iter::from_fn(move || {
        if blocks.is_empty() {
            return None;
        }
        let mut count = 0;
        let mut insns = 0;
        for block in blocks.iter().take(MAX_BLOCKS) {
            if count > 0 && insns + block.len() > MAX_INSNS {
                break;
            }
            count += 1;
            insns += block.len();
        }
        let (chunk, rest) = blocks.split_at(count);
        blocks = rest;
        Some(chunk)
    })
}

fn jump(out: &mut String, starts: &BTreeSet<usize>, dest: usize) {
    if starts.contains(&dest) {
        // Declare just the symbols referenced here, including cross-file edges.
        writeln!(out, "    extern void b_{dest:x}(void);").unwrap();
        writeln!(out, "    __attribute__((musttail)) return b_{dest:x}();").unwrap();
    } else {
        writeln!(out, "    tpc_trap(\"missing block\", 0x{dest:x}u);").unwrap();
    }
}

fn emit_block(
    out: &mut String,
    image: &Image,
    plan: &Plan,
    starts: &BTreeSet<usize>,
    block: &[&Insn],
) -> Result<(), String> {
    writeln!(out, "\nvoid b_{:x}(void)\n{{", block[0].at).unwrap();
    let last = block.last().unwrap();
    // Calls have a discovery fallthrough (the return address), but their
    // immediate successor is always the callee, even for CALL +0.
    let call = matches!(last.mnemonic.as_str(), "call" | "lcall");
    let conditional = last.fallthrough && !call && !last.targets.is_empty();
    let interrupt = matches!(last.mnemonic.as_str(), "int" | "int3" | "into");
    for i in block {
        let code = match plan.seams.get(&i.at) {
            Some(body) => body.clone(),
            None => match lower::lower(&reloc::patch(image, i)?) {
                Some(body) => body,
                None => {
                    writeln!(
                        out,
                        "    tpc_trap(\"unsupported instruction\", 0x{:x}u);\n}}",
                        i.at
                    )
                    .unwrap();
                    return Ok(());
                }
            },
        };
        writeln!(out, "    ip += {};", i.bytes.len()).unwrap();
        if conditional && i.at == last.at {
            out.push_str("    uint16_t fallthrough_ip = ip;\n");
        }
        if interrupt && i.at == last.at {
            out.push_str("    uint16_t resume_cs = sregs[CS], resume_ip = ip;\n");
        }
        writeln!(out, "    {{ {code} }}").unwrap();
    }
    // Native services restore the saved frame. A guest vector leaves it on
    // the stack and sets CS:IP to its handler; IRET will dispatch back here.
    if interrupt {
        out.push_str(
            "    if (sregs[CS] != resume_cs || ip != resume_ip) {
        __attribute__((musttail)) return tpc_dispatch();
    }
",
        );
    }
    let next = last.at + last.bytes.len();
    if conditional {
        out.push_str("    if (ip == fallthrough_ip) {\n");
        jump(out, starts, next);
        out.push_str("    }\n");
    }
    match last.targets.as_slice() {
        [dest] => jump(out, starts, *dest),
        [] if last.fallthrough && !call => jump(out, starts, next),
        [] if matches!(
            last.mnemonic.as_str(),
            "call" | "lcall" | "jmp" | "ljmp" | "ret" | "retf" | "iret"
        ) => out.push_str("    __attribute__((musttail)) return tpc_dispatch();\n"),
        [] => writeln!(
            out,
            "    tpc_trap(\"unexpected continuation\", 0x{:x}u);",
            last.at
        )
        .unwrap(),
        targets => {
            // A near displacement can wrap IP for one CS alias but not for
            // another. Lowering already did the 16-bit arithmetic exactly once.
            out.push_str("    unsigned target = (sregs[CS] - TPC_LOAD) * 16u + ip;\n");
            for dest in targets {
                writeln!(out, "    if (target == 0x{dest:x}u) {{").unwrap();
                jump(out, starts, *dest);
                out.push_str("    }\n");
            }
            out.push_str("    tpc_trap(\"unknown direct destination\", target);\n");
        }
    }
    out.push_str("}\n");
    Ok(())
}

fn dispatch(starts: &BTreeSet<usize>, entry: usize) -> String {
    let mut out = HEADER.to_owned();
    for at in starts {
        writeln!(out, "extern void b_{at:x}(void);").unwrap();
    }
    out.push_str("\nstatic void (*const blocks[])(void) = {\n");
    for at in starts {
        writeln!(out, "    [0x{at:x}] = b_{at:x},").unwrap();
    }
    out.push_str(
        "};

void tpc_dispatch(void)
{
    unsigned at = (sregs[CS] - TPC_LOAD) * 16u + ip;
    if (at >= sizeof blocks / sizeof blocks[0] || !blocks[at])
        tpc_trap(\"unknown indirect destination\", at);
    __attribute__((musttail)) return blocks[at]();
}

void tpc_run(void)
{
",
    );
    jump(&mut out, starts, entry);
    out.push_str("}\n");
    out
}

pub fn emit(image: &Image, plan: &Plan, out: &Path) -> Result<(), String> {
    let entry = usize::from(image.cs) * 16 + usize::from(image.ip);
    if !plan.code.contains_key(&entry) {
        return Err(format!("missing entry block at {entry:x}"));
    }
    let runs = blocks(plan, entry);
    let starts = runs.iter().map(|b| b[0].at).collect();
    let write = |path: &Path, text: String| {
        std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
    };
    for (n, chunk) in chunks(&runs).enumerate() {
        let mut text = HEADER.to_owned();
        for block in chunk {
            emit_block(&mut text, image, plan, &starts, block)?;
        }
        write(&out.join(format!("blocks_{n:04}.c")), text)?;
    }
    write(&out.join("blocks_dispatch.c"), dispatch(&starts, entry))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(bytes: &[u8]) -> (Image, Plan) {
        let image = Image {
            code: bytes.into(),
            cs: 0,
            ip: 0,
            relocs: Default::default(),
        };
        let code = tpc_aot::decode::discover(&image);
        (image, Plan { code, ..Plan::default() })
    }

    fn render(image: &Image, plan: &Plan) -> String {
        let runs = blocks(plan, 0);
        let starts = runs.iter().map(|b| b[0].at).collect();
        let mut text = String::new();
        for block in runs {
            emit_block(&mut text, image, plan, &starts, &block).unwrap();
        }
        text
    }

    #[test]
    fn direct_call_and_both_loop_edges_bypass_dispatch() {
        // CALL 4; RET; LOOP 4; RET
        let (image, plan) = fixture(&[0xe8, 1, 0, 0xc3, 0xe2, 0xfe, 0xc3]);
        let c = render(&image, &plan);
        let (call, rest) = c.split_once("void b_3(void)\n{").unwrap();
        assert!(call.contains("PushWord(ip)"));
        assert!(call.contains("__attribute__((musttail)) return b_4();"));
        assert!(!call.contains("fallthrough_ip"));
        let (_, branch) = rest.split_once("void b_4(void)\n{").unwrap();
        assert!(branch.contains("ip += 2;\n    uint16_t fallthrough_ip = ip;"));
        assert_eq!(branch.matches("--wregs[CX]").count(), 1);
        let (_, edges) = branch.split_once("if (ip == fallthrough_ip)").unwrap();
        assert!(edges.contains("return b_6();"));
        assert!(edges.contains("return b_4();"));
        assert_eq!(c.matches("return tpc_dispatch();").count(), 2);
        assert!(!c.contains("memcmp"));
    }

    #[test]
    fn indirect_call_dispatches_and_root_splits_run() {
        // CALL AX; NOP; NOP; RET
        let (image, mut plan) = fixture(&[0xff, 0xd0, 0x90, 0x90, 0xc3]);
        plan.roots.insert(3);
        let c = render(&image, &plan);
        assert_eq!(c.matches("return tpc_dispatch();").count(), 2);
        assert!(c.contains("return b_3();"));
        assert!(!c.contains("void b_4("));
        let table = dispatch(&BTreeSet::from([0, 2, 3]), 0);
        assert!(table.contains("[0x3] = b_3,"));
        assert!(table.contains("|| !blocks[at]"));
        assert!(table.contains("return b_0();"));
    }

    #[test]
    fn seam_replaces_unsupported_instruction_after_advancing_ip() {
        let (image, mut plan) = fixture(&[0x90, 0xc3]);
        plan.code.get_mut(&0).unwrap().mnemonic.clear();
        let c = render(&image, &plan);
        assert!(c.contains("tpc_trap(\"unsupported instruction\", 0x0u)"));
        assert!(!c.contains("PopWord"));
        plan.seams.insert(0, "dos_interrupt(33);".into());
        let c = render(&image, &plan);
        assert!(c.contains("ip += 1;\n    { dos_interrupt(33); }"));
        assert!(c.contains("PopWord"));
    }

    #[test]
    fn far_call_uses_loaded_segment_and_image_relative_symbol() {
        let (mut image, plan) = fixture(&[0x9a, 6, 0, 0, 0, 0xc3, 0xcb]);
        image.relocs.insert(3);
        let c = render(&image, &plan);
        let lowered = lower::lower(&reloc::patch(&image, &plan.code[&0]).unwrap()).unwrap();
        assert!(c.contains(&lowered));
        assert!(c.contains("return b_6();"));
    }

    #[test]
    fn wrapped_aliases_use_two_direct_edges() {
        // As in discover's alias probe: 0:0010 and 1:0000 share JMP -5.
        let mut code = vec![0x9a, 0, 0, 1, 0, 0xeb, 9];
        code.resize(16, 0xc3);
        code.extend([0xeb, 0xfb]);
        code.resize(65552, 0xc3);
        let (image, _) = fixture(&code);
        let plan = crate::discover::discover(&image).unwrap();
        let c = render(&image, &plan);
        let (_, branch) = c.split_once("void b_10(void)\n{").unwrap();
        let branch = branch.split_once("\n}").unwrap().0;
        assert!(branch.contains("(sregs[CS] - TPC_LOAD) * 16u + ip"));
        for at in ["d", "1000d"] {
            assert!(branch.contains(&format!("if (target == 0x{at}u)")));
            assert!(branch.contains(&format!("return b_{at}();")));
        }
        assert!(!branch.contains("tpc_dispatch"));
        assert!(branch.contains("unknown direct destination"));
    }

    #[test]
    fn guest_interrupt_hook_dispatches_and_iret_can_resume() {
        // INT 28h; RET; IRET (the handler is an independent vector root).
        let (image, mut plan) = fixture(&[0xcd, 0x28, 0xc3, 0xcf]);
        let mut handler = image.clone();
        handler.ip = 3;
        plan.code.extend(tpc_aot::decode::discover(&handler));
        plan.roots.insert(3);
        plan.seams.insert(0, "dos_interrupt(0x28);".into());
        let c = render(&image, &plan);
        let mut rest = c.as_str();
        for part in [
            "ip += 2;",
            "resume_cs = sregs[CS], resume_ip = ip;",
            "dos_interrupt(0x28);",
            "if (sregs[CS] != resume_cs || ip != resume_ip)",
            "return tpc_dispatch();",
            "return b_2();",
            "void b_2(void)\n{",
            "void b_3(void)\n{",
            "ip = PopWord(); sregs[CS] = PopWord(); do_popf();",
            "return tpc_dispatch();",
        ] {
            rest = rest.split_once(part).expect(part).1;
        }
    }

    #[test]
    fn translation_units_preserve_whole_blocks() {
        let mut blocks = vec![vec![0]; MAX_BLOCKS + 1];
        blocks.push(vec![1; MAX_INSNS - 1]);
        blocks.push(vec![2; MAX_INSNS + 1]);
        blocks.push(vec![3]);
        let sizes: Vec<_> = chunks(&blocks).map(<[_]>::len).collect();
        assert_eq!(sizes, [MAX_BLOCKS, 2, 1, 1]);
        assert!(chunks::<u8>(&[]).next().is_none());
    }
}
