//! Recursive discovery in the unrelocated load image. Keep CS:IP until
//! after relative target arithmetic: only IP wraps at a segment boundary.
use crate::{Image, Insn, Op};
use capstone::arch::x86::{ArchMode, X86Operand, X86OperandType};
use capstone::prelude::*;
use std::collections::BTreeMap;

fn linear(cs: u16, ip: u16) -> usize {
    usize::from(cs) * 16 + usize::from(ip)
}

fn operand(cs: &Capstone, op: X86Operand, far_pointer: bool) -> Option<Op> {
    let name = |reg: RegId| {
        if reg.0 == 0 {
            Some(String::new())
        } else {
            cs.reg_name(reg)
        }
    };
    match op.op_type {
        X86OperandType::Reg(reg) if matches!(op.size, 1 | 2) => Some(Op::Reg(cs.reg_name(reg)?)),
        X86OperandType::Imm(n) if matches!(op.size, 1 | 2) => Some(Op::Imm(n)),
        X86OperandType::Mem(mem) if matches!(op.size, 1 | 2) || far_pointer => {
            let base = name(mem.base())?;
            let mut seg = name(mem.segment())?;
            if seg.is_empty() {
                seg = if base == "bp" { "ss" } else { "ds" }.into();
            }
            Some(Op::Mem {
                seg,
                base,
                index: name(mem.index())?,
                disp: mem.disp(),
                // A far pointer is two words, including for LDS/LES where
                // Capstone reports the destination register's size.
                width: if far_pointer { 4 } else { op.size },
            })
        }
        _ => None,
    }
}

fn decode(cs: &Capstone, data: &[u8], ip: u16, out: &mut Insn) -> Option<()> {
    let insns = cs.disasm_count(data, u64::from(ip), 1).ok()?;
    let insn = insns.first()?;
    let bytes = insn.bytes();
    out.bytes = bytes.to_vec();

    // Inspect raw prefixes: Capstone can silently discard redundant prefixes.
    // REP string instructions retain the prefix in their mnemonic so that
    // they can never be lowered as a single string operation.
    let mut body = bytes;
    let mut segment = false;
    let mut repeat = false;
    while let [first, rest @ ..] = body {
        match first {
            0x26 | 0x2e | 0x36 | 0x3e if !segment => segment = true,
            0xf2 | 0xf3 if !repeat => repeat = true,
            0x26 | 0x2e | 0x36 | 0x3e | 0x64..=0x67 | 0xf0 | 0xf2 | 0xf3 => return None,
            _ => break,
        }
        body = rest;
    }
    let opcode = *body.first()?;
    let mnemonic = match opcode {
        // Capstone can report the 32-bit aliases even in Mode16.
        0x98 => "cbw",
        0x99 => "cwd",
        // emu2 keeps the override active during do_popf's nested TF step.
        0x9d if segment => return None,
        // emu2 does not implement the extended opcode map.
        0x0f => return None,
        0xc4 | 0xc5 | 0x62 if !matches!(insn.mnemonic()?, "les" | "lds") => return None,
        _ => insn.mnemonic()?,
    };
    if repeat && !(matches!(opcode, 0xa4..=0xa7 | 0xaa..=0xaf) && mnemonic.starts_with("rep")) {
        return None;
    }

    let ops = match body {
        [0x9a | 0xea, a, b, c, d] => {
            let off = u16::from_le_bytes([*a, *b]);
            let seg = u16::from_le_bytes([*c, *d]);
            vec![Op::Imm(seg.into()), Op::Imm(off.into())]
        }
        // Read signed displacements from the encoding. Capstone's immediate
        // is an absolute branch destination, sometimes already wrapped.
        [0x70..=0x7f | 0xe0..=0xe3 | 0xeb, d] => vec![Op::Imm((*d as i8).into())],
        [0xe8 | 0xe9, a, b] => vec![Op::Imm(i16::from_le_bytes([*a, *b]).into())],
        _ => {
            let detail = cs.insn_detail(insn).ok()?;
            let arch = detail.arch_detail();
            let pointer = matches!(mnemonic, "les" | "lds" | "lcall" | "ljmp");
            arch.x86()?
                .operands()
                .map(|op| operand(cs, op, pointer))
                .collect::<Option<Vec<_>>>()?
        }
    };
    out.control = mnemonic.starts_with('j')
        || mnemonic.starts_with("loop")
        // TF may execute the successor inside do_popf; IF requires an IRQ
        // check back in the CPU loop before another translated instruction.
        || mnemonic == "popf"
        || matches!(
            mnemonic,
            "ljmp" | "call" | "lcall" | "ret" | "retf" | "iret" | "int" | "int3" | "into" | "hlt"
        );
    out.fallthrough = !matches!(mnemonic, "jmp" | "ljmp" | "ret" | "retf" | "iret" | "hlt");
    out.mnemonic = mnemonic.into();
    out.ops = ops;
    Some(())
}

pub fn discover(image: &Image) -> BTreeMap<usize, Insn> {
    let cs = Capstone::new()
        .x86()
        .mode(ArchMode::Mode16)
        .detail(true)
        .build()
        .expect("Capstone x86/16 decoder");
    let mut decoded = BTreeMap::new();
    let mut pending = vec![(image.cs, image.ip)];
    while let Some((seg, ip)) = pending.pop() {
        let at = linear(seg, ip);
        if at >= image.code.len() || decoded.contains_key(&at) {
            continue;
        }
        let mut i = Insn {
            at,
            bytes: vec![image.code[at]],
            mnemonic: String::new(),
            ops: Vec::new(),
            targets: Vec::new(),
            fallthrough: false,
            control: true,
        };
        let len = 15.min(image.code.len() - at).min(65536 - usize::from(ip));
        if decode(&cs, &image.code[at..at + len], ip, &mut i).is_none() {
            decoded.insert(at, i);
            continue;
        }
        let next = ip.wrapping_add(i.bytes.len() as u16);
        let target = match (i.mnemonic.as_str(), i.ops.as_slice()) {
            ("lcall" | "ljmp", [Op::Imm(s), Op::Imm(p)]) => Some((*s as u16, *p as u16)),
            (m, [Op::Imm(d)]) if m.starts_with('j') || m.starts_with("loop") || m == "call" => {
                Some((seg, next.wrapping_add(*d as u16)))
            }
            _ => None,
        };
        if let Some((s, p)) = target {
            i.targets.push(linear(s, p));
            pending.push((s, p));
        }
        if i.fallthrough {
            pending.push((seg, next));
        }
        decoded.insert(at, i);
    }
    decoded
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(code: &[u8]) -> Image {
        Image {
            code: code.into(),
            cs: 0,
            ip: 0,
            relocs: Default::default(),
        }
    }

    #[test]
    fn follows_calls_loops_and_jump_but_skips_inline_data() {
        let map = discover(&image(&[
            0xe8, 5, 0, 0x75, 0xfb, 0xeb, 5, 0xff, 0xe2, 0xfe, 0xc3, 0xff, 0xe8, 0xf1, 0xff,
        ]));
        assert_eq!(map.keys().copied().collect::<Vec<_>>(), [0, 3, 5, 8, 10, 12]);
        assert!(map[&0].control && map[&0].fallthrough);
        assert_eq!(map[&0].targets, [8]);
        assert_eq!(map[&3].ops, [Op::Imm(-5)]);
        assert_eq!(map[&3].targets, [0]);
        assert!(!map[&5].fallthrough);
        assert_eq!(map[&8].targets, [8]);
        assert_eq!(map[&12].ops, [Op::Imm(-15)]);
    }

    #[test]
    fn far_call_changes_segment_and_near_jump_wraps_ip() {
        let mut img = image(&[0x9a, 2, 0, 1, 0, 0xcb]);
        img.relocs.insert(3);
        img.code.resize(16 + 65536, 0);
        img.code[18..20].copy_from_slice(&[0xeb, 0xfb]);
        img.code[16 + 65535] = 0xcb;
        let map = discover(&img);
        assert_eq!(map[&0].ops, [Op::Imm(1), Op::Imm(2)]);
        assert_eq!(map[&0].targets, [18]);
        assert_eq!(map[&18].targets, [16 + 65535]);
        assert_eq!(map.len(), 4);
    }

    #[test]
    fn popf_ends_block_but_discovers_successor() {
        let map = discover(&image(&[0x9d, 0xc3]));
        assert!(map[&0].control && map[&0].fallthrough);
        assert_eq!(map[&1].mnemonic, "ret");
        let prefixed = discover(&image(&[0x26, 0x9d, 0xc3]));
        assert!(prefixed[&0].mnemonic.is_empty());
    }

    #[test]
    fn indirect_call_and_interrupt_resume_but_indirect_jump_stops() {
        let map = discover(&image(&[0xff, 0xd0, 0xcd, 0x21, 0xff, 0xe3, 0x90]));
        assert_eq!(map.len(), 3);
        assert!(map.values().all(|i| i.control && i.targets.is_empty()));
        assert_eq!(map[&0].ops, [Op::Reg("ax".into())]);
        assert!(!map[&4].fallthrough);
    }

    #[test]
    fn preserves_16_bit_addressing_and_explicit_segments() {
        let map = discover(&image(&[0x8b, 0x42, 0xff, 0x26, 0x8a, 0x03, 0x8b, 0x07]));
        let mem = |seg: &str, base: &str, index: &str, disp, width| Op::Mem {
            seg: seg.into(),
            base: base.into(),
            index: index.into(),
            disp,
            width,
        };
        assert_eq!(map[&0].ops[1], mem("ss", "bp", "si", -1, 2));
        assert_eq!(map[&3].ops[1], mem("es", "bp", "di", 0, 1));
        assert_eq!(map[&6].ops[1], mem("ds", "bx", "", 0, 2));
    }

    #[test]
    fn preserves_rep_strings_and_normalizes_sign_extensions() {
        let map = discover(&image(&[0xf3, 0xab, 0x98, 0x99]));
        assert_eq!(map[&0].mnemonic, "rep stosw");
        assert_eq!(map[&2].mnemonic, "cbw");
        assert_eq!(map[&3].mnemonic, "cwd");
    }

    #[test]
    fn invalid_or_unsupported_forms_stop_discovery() {
        for bytes in [
            &[0xe8][..],
            &[0x66, 0x90, 0xc3],
            &[0x67, 0x8b, 0x07, 0xc3],
            &[0xf0, 0x01, 0x07, 0xc3],
            &[0xf3, 0x90, 0xc3],
        ] {
            let map = discover(&image(bytes));
            assert_eq!(map.len(), 1);
            assert!(map[&0].mnemonic.is_empty());
            assert!(!map[&0].fallthrough && map[&0].targets.is_empty());
        }
    }
}
