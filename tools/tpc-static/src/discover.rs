//! Static recursive descent in the unrelocated load module. Decode once per
//! byte offset but propagate edges once per CS:IP: aliases can wrap differently.

use crate::{Code, Image, Insn, Op, Plan};
use capstone::arch::x86::{ArchMode, X86Operand, X86OperandType};
use capstone::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

type Address = (u16, u16);
type Targets = BTreeMap<usize, BTreeSet<usize>>;

fn linear((seg, ip): Address) -> usize {
    usize::from(seg) * 16 + usize::from(ip)
}

fn in_segment(seg: u16, at: usize) -> Option<Address> {
    let ip = at.checked_sub(linear((seg, 0)))?;
    Some((seg, ip.try_into().ok()?))
}

// Keep the operand conventions of tpc-aot, independently of whether a
// lowerer exists. In particular, x87 memory operands can exceed two bytes.
fn operand(cs: &Capstone, op: X86Operand, pointer: bool) -> Option<Op> {
    let name = |reg: RegId| {
        if reg.0 == 0 {
            Some(String::new())
        } else {
            cs.reg_name(reg)
        }
    };
    match op.op_type {
        X86OperandType::Reg(reg) => Some(Op::Reg(cs.reg_name(reg)?)),
        X86OperandType::Imm(n) => Some(Op::Imm(n)),
        X86OperandType::Mem(mem) => {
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
                width: if pointer { 4 } else { op.size },
            })
        }
        X86OperandType::Invalid => None,
    }
}

fn decode(cs: &Capstone, data: &[u8], at: usize) -> Option<Insn> {
    let raw = cs
        .disasm_count(&data[at..data.len().min(at + 15)], 0, 1)
        .ok()?;
    let insn = raw.first()?;
    let bytes = insn.bytes();
    let mut body = bytes;
    while let [0x26 | 0x2e | 0x36 | 0x3e | 0x64..=0x67 | 0xf0 | 0xf2 | 0xf3, rest @ ..] = body {
        body = rest;
    }
    let word = !bytes[..bytes.len() - body.len()].contains(&0x66);
    let mnemonic = match body.first()? {
        0x98 if word => "cbw",
        0x99 if word => "cwd",
        _ => insn.mnemonic()?,
    };
    // Capstone reports absolute near destinations and its far immediate
    // formatting varies by value. Read both directly from their encodings.
    let ops = match body {
        [0x9a | 0xea, a, b, c, d] => vec![
            Op::Imm(u16::from_le_bytes([*c, *d]).into()),
            Op::Imm(u16::from_le_bytes([*a, *b]).into()),
        ],
        [0x70..=0x7f | 0xe0..=0xe3 | 0xeb, d] => vec![Op::Imm((*d as i8).into())],
        [0xe8 | 0xe9, a, b] | [0x0f, 0x80..=0x8f, a, b] => {
            vec![Op::Imm(i16::from_le_bytes([*a, *b]).into())]
        }
        _ => {
            let detail = cs.insn_detail(insn).ok()?;
            let arch = detail.arch_detail();
            let pointer = matches!(mnemonic, "les" | "lds" | "lcall" | "ljmp");
            arch.x86()?
                .operands()
                .map(|op| operand(cs, op, pointer))
                .collect::<Option<_>>()?
        }
    };
    let terminal = matches!(mnemonic, "jmp" | "ljmp" | "ret" | "retf" | "iret" | "hlt")
        || body == [0xcd, 0x20]
        // TPC's exit is immediately followed by an inline option table.
        || (body == [0xcd, 0x21] && data[..at].ends_with(&[0xb4, 0x4c]));
    let control = terminal
        || mnemonic.starts_with('j')
        || mnemonic.starts_with("loop")
        || matches!(mnemonic, "popf" | "call" | "lcall" | "int" | "int3" | "into");
    Some(Insn {
        at,
        bytes: bytes.to_vec(),
        mnemonic: mnemonic.into(),
        ops,
        targets: Vec::new(),
        fallthrough: !terminal,
        control,
    })
}

fn direct(i: &Insn, next: Address) -> Option<Address> {
    match (i.mnemonic.as_str(), i.ops.as_slice()) {
        ("lcall" | "ljmp", [Op::Imm(s), Op::Imm(p)]) => Some((*s as u16, *p as u16)),
        (m, [Op::Imm(d)]) if m.starts_with('j') || m.starts_with("loop") || m == "call" => {
            Some((next.0, next.1.wrapping_add(*d as u16)))
        }
        _ => None,
    }
}

// A linear destination alone loses the new CS of an indirect far transfer.
// Recover it from the same relocated CS-relative pointer used by resolve.
fn indirect_addr(image: &Image, site: &Insn, seg: u16, at: usize) -> Option<Address> {
    if matches!(site.mnemonic.as_str(), "lcall" | "ljmp") {
        let [Op::Mem { disp, .. }] = site.ops.as_slice() else {
            return None;
        };
        let r = linear((seg, *disp as u16)) + 2;
        if !image.relocs.contains(&r) {
            return None;
        }
        let [a, b, c, d] = *image.code.get(r - 2..r + 2)? else {
            return None;
        };
        let addr = (u16::from_le_bytes([c, d]), u16::from_le_bytes([a, b]));
        return (linear(addr) == at).then_some(addr);
    }
    in_segment(seg, at)
}

// Even if the caller is itself behind a dispatch table, a relocated far
// transfer records the callee's exact entry and segment in the load module.
fn entries(image: &Image) -> BTreeSet<Address> {
    let mut roots = BTreeSet::from([(image.cs, image.ip)]);
    for &r in &image.relocs {
        if r < 3 || r >= image.code.len() {
            continue;
        }
        if let Some([0x9a | 0xea, a, b, c, d]) = image.code.get(r - 3..r + 2) {
            let addr = (u16::from_le_bytes([*c, *d]), u16::from_le_bytes([*a, *b]));
            if linear(addr) < image.code.len() {
                roots.insert(addr);
            }
        }
    }
    roots
}

pub fn discover(image: &Image) -> Result<Plan, String> {
    walk(image, crate::indirect::resolve)
}

fn walk(image: &Image, resolve: impl Fn(&Image, &Code) -> Targets) -> Result<Plan, String> {
    let cs = Capstone::new()
        .x86()
        .mode(ArchMode::Mode16)
        .detail(true)
        .build()
        .map_err(|e| format!("Capstone x86/16 decoder: {e}"))?;
    let mut plan = Plan::default();
    let mut pending: Vec<_> = entries(image).into_iter().collect();
    plan.roots.extend(pending.iter().copied().map(linear));
    let mut visited = BTreeSet::new();
    let mut segments = BTreeSet::new();
    loop {
        while let Some(addr @ (seg, ip)) = pending.pop() {
            if !visited.insert(addr) {
                continue;
            }
            segments.insert(seg);
            let at = linear(addr);
            if at >= image.code.len() {
                return Err(format!("target {seg:04x}:{ip:04x} outside load module"));
            }
            let i = match plan.code.entry(at) {
                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::btree_map::Entry::Vacant(e) => {
                    e.insert(decode(&cs, &image.code, at).ok_or_else(|| {
                        format!("invalid instruction at {seg:04x}:{ip:04x} ({at:x})")
                    })?)
                }
            };
            let next = (seg, ip.wrapping_add(i.bytes.len() as u16));
            if let Some(target) = direct(i, next) {
                if !i.targets.contains(&linear(target)) {
                    i.targets.push(linear(target));
                }
                pending.push(target);
            }
            if i.fallthrough {
                if matches!(i.mnemonic.as_str(), "call" | "lcall") {
                    plan.roots.insert(linear(next));
                }
                pending.push(next);
            }
            // DOS set-vector: mov dx,handler; push cs; pop ds; mov ax,25xxh; int 21h.
            if i.bytes == [0xcd, 0x21] {
                if let [.., 0xba, a, b, 0x0e, 0x1f, 0xb8, _, 0x25] = &image.code[..at] {
                    let handler = (seg, u16::from_le_bytes([*a, *b]));
                    plan.roots.insert(linear(handler));
                    pending.push(handler);
                }
            }
        }
        // New code can add tables and stores that feed previously seen
        // indirect sites. Revisit all candidates, including fresh CS aliases.
        for (site, targets) in resolve(image, &plan.code) {
            plan.indirect.entry(site).or_default().extend(targets);
        }
        for (&site, targets) in &plan.indirect {
            for &at in targets {
                plan.roots.insert(at);
                let mut local = false;
                for &seg in &segments {
                    if in_segment(seg, site).is_some_and(|p| visited.contains(&p)) {
                        if let Some(addr) = indirect_addr(image, &plan.code[&site], seg, at) {
                            local = true;
                            if !visited.contains(&addr) {
                                pending.push(addr);
                            }
                        }
                    }
                }
                if !local && !plan.code.contains_key(&at) {
                    let addr = segments
                        .iter()
                        .rev()
                        .find_map(|&seg| in_segment(seg, at))
                        .ok_or_else(|| format!("unknown segment for {site:x} -> {at:x}"))?;
                    pending.push(addr);
                }
            }
        }
        if pending.is_empty() {
            return Ok(plan);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(bytes: &[u8]) -> Image {
        Image {
            code: bytes.to_vec(),
            cs: 0,
            ip: 0,
            relocs: Default::default(),
        }
    }

    fn direct_only(img: &Image) -> Plan {
        walk(img, |_, _| Targets::new()).unwrap()
    }

    #[test]
    fn skips_inline_data_but_continues_after_unlowered_ops() {
        let img = image(&[
            0x66, 0x90, 0xd9, 0x2e, 0x10, 0, 0x0f, 0x85, 2, 0, 0xeb, 1, 0xc3, 0xc3,
        ]);
        let p = direct_only(&img);
        assert_eq!(p.code.keys().copied().collect::<Vec<_>>(), [0, 2, 6, 10, 12, 13]);
        assert_eq!(p.code[&2].mnemonic, "fldcw");
        assert_eq!(p.code[&6].targets, [12]);
        assert_eq!(p.code[&10].targets, [13]);
    }

    #[test]
    fn relocated_alternate_entry_and_call_continuations() {
        let mut img = image(&[0x9a, 0, 0, 1, 0, 0xc3, 0x9a, 5, 0, 1, 0]);
        img.relocs.extend([3, 9]);
        img.code.resize(16, 0);
        img.code.extend([0xe8, 1, 0, 0xcb, 0xc3, 0xcb]);
        let p = direct_only(&img);
        assert_eq!(p.roots, BTreeSet::from([0, 5, 16, 19, 21]));
        assert_eq!(p.code[&0].targets, [16]);
        assert_eq!(p.code[&16].targets, [20]);
        assert!(!p.code.contains_key(&6));
    }

    #[test]
    fn aliased_jump_can_wrap_only_one_ip() {
        // 0:0010 and 1:0000 share the same instruction bytes.
        let mut img = image(&[0x9a, 0, 0, 1, 0, 0xeb, 9]);
        img.code.resize(16, 0xc3);
        img.code.extend([0xeb, 0xfb]);
        img.code.resize(16 + 65536, 0xc3);
        let p = direct_only(&img);
        let targets: BTreeSet<_> = p.code[&16].targets.iter().copied().collect();
        assert_eq!(targets, BTreeSet::from([13, 65549]));
        assert!(targets.iter().all(|t| p.code.contains_key(t)));
    }

    #[test]
    fn indirect_fixed_point_revisits_old_sites() {
        let img = image(&[0xff, 0xd0, 0xc3, 0, 0xff, 0xe3, 0, 0xc3, 0xc3]);
        let p = walk(&img, |_, code| {
            let mut candidates = Targets::from([(0, BTreeSet::from([4]))]);
            if code.contains_key(&4) {
                candidates.insert(4, BTreeSet::from([7]));
            }
            if code.contains_key(&7) {
                candidates.get_mut(&0).unwrap().insert(8);
            }
            candidates
        })
        .unwrap();
        assert_eq!(p.roots, BTreeSet::from([0, 2, 4, 7, 8]));
        assert_eq!(p.indirect[&0], BTreeSet::from([4, 8]));
        assert_eq!(p.code.len(), 5);
        assert!(p.code[&0].targets.is_empty());
    }

    #[test]
    fn indirect_far_pointer_changes_segment_before_wrapping_jump() {
        let mut img = image(&[0x2e, 0xff, 0x1e, 6, 0, 0xc3, 0, 0, 1, 0]);
        img.relocs.insert(8);
        img.code.resize(16, 0xc3);
        img.code.extend([0xeb, 0xfb]);
        img.code.resize(16 + 65536, 0xcb);
        let p = walk(&img, |_, _| Targets::from([(0, BTreeSet::from([16]))])).unwrap();
        assert_eq!(p.code[&16].targets, [65549]);
        assert!(p.roots.contains(&5));
    }

    #[test]
    fn discovers_installed_interrupt_handler_and_stops_at_exit() {
        let img = image(&[
            0xba, 15, 0, 0x0e, 0x1f, 0xb8, 0x23, 0x25, 0xcd, 0x21, 0xb4, 0x4c, 0xcd, 0x21,
            0xff, 0xcf,
        ]);
        let p = direct_only(&img);
        assert!(p.roots.contains(&15));
        assert_eq!(p.code[&15].mnemonic, "iret");
        assert!(!p.code.contains_key(&14));
    }
}
