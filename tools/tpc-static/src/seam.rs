//! Locate host-service boundaries on the decoded graph. The AH slice and
//! enclosing call targets are evidence for rewiring, never permission to
//! skip guest setup, retry branches, flag tests or register restoration.
use crate::{Image, Insn, Op, Plan};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Slice {
    pub values: BTreeSet<u16>,
    pub definitions: BTreeSet<usize>,
    /// At least one path reaches an input, call, or unmodelled definition.
    pub unknown: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Service {
    Interrupt { vector: u8, ah: Slice },
    BiosTicks,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Site {
    pub at: usize,
    /// Exclusive end of the instruction replaced by the host call.
    pub resume: usize,
    /// Nearest incoming call targets or image entry, including shared tails.
    pub entries: BTreeSet<usize>,
    pub service: Service,
}

struct Graph<'a> {
    plan: &'a Plan,
    pred: BTreeMap<usize, Vec<usize>>,
    entries: BTreeSet<usize>,
}

impl<'a> Graph<'a> {
    fn new(image: &Image, plan: &'a Plan) -> Self {
        let mut entries = BTreeSet::from([image.cs as usize * 16 + image.ip as usize]);
        let mut pred = BTreeMap::<_, Vec<_>>::new();
        for i in plan.code.values() {
            if i.fallthrough {
                pred.entry(i.at + i.bytes.len()).or_default().push(i.at);
            }
            let extra = plan.indirect.get(&i.at).into_iter().flatten();
            let targets = i.targets.iter().chain(extra);
            match i.mnemonic.as_str() {
                "call" | "lcall" => entries.extend(targets),
                "ret" | "retf" | "iret" => {}
                _ => {
                    for &target in targets {
                        pred.entry(target).or_default().push(i.at);
                    }
                }
            }
        }
        Self {
            plan,
            pred,
            entries,
        }
    }

    fn wrappers(&self, site: usize) -> BTreeSet<usize> {
        let mut seen = BTreeSet::new();
        let mut pending = vec![site];
        let mut wrappers = BTreeSet::new();
        while let Some(at) = pending.pop() {
            if !seen.insert(at) {
                continue;
            }
            if self.entries.contains(&at) {
                wrappers.insert(at);
            } else if let Some(pred) = self.pred.get(&at) {
                pending.extend(pred);
            }
        }
        wrappers
    }

    fn slice(&self, image: &Image, site: usize, input: Lane<'a>) -> Slice {
        let mut slice = Slice::default();
        let mut retry = false;
        let mut seen = BTreeSet::new();
        let mut pending = vec![(site, input)];
        while let Some((at, lane)) = pending.pop() {
            if !seen.insert((at, lane)) {
                continue;
            }
            if self.entries.contains(&at) || self.plan.roots.contains(&at) {
                slice.unknown = true;
            }
            let Some(pred) = self.pred.get(&at) else {
                slice.unknown = true;
                continue;
            };
            for &p in pred {
                let i = &self.plan.code[&p];
                if lane == register("bh") && input == register("ah")
                    && self.retry_edge(image, site, at, i)
                {
                    retry = true;
                    continue;
                }
                match source(i, lane) {
                    Source::From(next) => pending.push((p, next)),
                    Source::Constant(n) if !relocated(image, i) => {
                        slice.values.insert(n);
                        slice.definitions.insert(p);
                    }
                    _ => slice.unknown = true,
                }
            }
        }
        // Induction over retry count: only the native create/open services
        // (runtime/files.c) are assumed here to return with BX unchanged.
        // The helper restores BX, so a retry adds no new AH values.
        slice.unknown |= slice.values.is_empty()
            || (retry && !slice.values.iter().all(|v| matches!(v, 0x3c | 0x3d)));
        slice
    }

    // Validate the full back edge. A call continuation is a discovery root,
    // so do not simply propagate registers across arbitrary root addresses.
    fn retry_edge(&self, image: &Image, site: usize, copy: usize, branch: &Insn) -> bool {
        let code = &self.plan.code;
        if branch.mnemonic != "jb" || branch.targets != [copy] || relocated(image, branch)
            || code[&copy].bytes != [0x8b, 0xc3] // MOV AX,BX
            || code[&site].bytes != [0xcd, 0x21]
            || self.pred[&site] != [copy]
        {
            return false;
        }
        let mut at = branch.at;
        let mut helper = false;
        let mut seen = BTreeSet::new();
        while at != site {
            if !seen.insert(at) || self.entries.contains(&at) {
                return false;
            }
            let Some([p]) = self.pred.get(&at).map(Vec::as_slice) else {
                return false;
            };
            let i = &code[p];
            if relocated(image, i) || self.plan.indirect.contains_key(p) {
                return false;
            }
            if i.mnemonic == "call" {
                let [target] = i.targets.as_slice() else { return false };
                if helper || i.bytes.first() != Some(&0xe8) || !self.saves_bx(image, *target) {
                    return false;
                }
                helper = true;
            } else if self.plan.roots.contains(&at)
                || (*p != site && !matches!(i.mnemonic.as_str(), "cld" | "jb" | "cmp" | "jne"))
            {
                return false;
            }
            at = *p;
        }
        helper
    }

    // Require a register-save prefix ending in PUSH BX and its inverse
    // on every return. Between them only accept stack-neutral operations
    // and direct, independently checked leaf calls. As in the compiler ABI,
    // the DS file-list field exchanged with BX is disjoint from saved words.
    fn saves_bx(&self, image: &Image, mut at: usize) -> bool {
        let mut pops = Vec::new();
        while let Some(i) = self.plan.code.get(&at) {
            let [op @ (0x50..=0x53 | 0x55..=0x57)] = i.bytes.as_slice() else { break };
            if relocated(image, i) {
                return false;
            }
            pops.push(op + 8);
            at += 1;
            if *op == 0x53 {
                pops.reverse();
                return self.balanced(image, at, &pops);
            }
        }
        false
    }

    fn balanced(&self, image: &Image, start: usize, pops: &[u8]) -> bool {
        let mut pending = vec![start];
        let mut seen = BTreeSet::new();
        let mut returned = false;
        while let Some(at) = pending.pop() {
            if !seen.insert(at) {
                continue;
            }
            let Some(i) = self.plan.code.get(&at) else { return false };
            if relocated(image, i) || self.plan.indirect.contains_key(&at) {
                return false;
            }
            let next = at + i.bytes.len();
            match i.mnemonic.as_str() {
                "pop" | "ret" => {
                    for (n, &op) in pops.iter().chain([0xc3].iter()).enumerate() {
                        let Some(j) = self.plan.code.get(&(at + n)) else { return false };
                        if j.bytes != [op] || relocated(image, j) {
                            return false;
                        }
                    }
                    returned = true;
                    continue;
                }
                "call" if !pops.is_empty() && i.bytes.first() == Some(&0xe8) => {
                    let [target] = i.targets.as_slice() else { return false };
                    if !self.balanced(image, *target, &[]) {
                        return false;
                    }
                }
                "je" | "jne" | "jmp" => {
                    let [target] = i.targets.as_slice() else { return false };
                    pending.push(*target);
                }
                "cmp" | "cld" | "stc" => {}
                "mov" | "lea" | "xor" | "or" if matches!(i.ops.first(),
                    Some(Op::Reg(r)) if matches!(r.as_str(), "bl" | "bh" | "bx" | "di" | "ah")) => {}
                "xchg" if !pops.is_empty() && matches!(i.ops.as_slice(),
                    [Op::Mem { seg, base, index, width: 2, .. }, Op::Reg(r)]
                        if seg == "ds" && base == "di" && index.is_empty() && r == "bx") => {}
                "int" if pops.is_empty() && i.bytes == [0xcd, 0x21]
                    && at == start + 2 && self.pred[&at] == [start]
                    && self.plan.code[&start].bytes == [0xb4, 0x3e] => {}
                _ => return false,
            }
            if i.fallthrough {
                pending.push(next);
            }
        }
        returned
    }
}

fn relocated(image: &Image, i: &Insn) -> bool {
    image
        .relocs
        .range(i.at.saturating_sub(1)..i.at + i.bytes.len())
        .next()
        .is_some()
}

// Keep byte aliases distinct: a write to AL leaves AH intact, whereas a
// write to AX defines both. DS tracking needs a full word for the BDA.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Lane<'a>(&'a str, u16);

fn register(name: &str) -> Lane<'_> {
    match name {
        "ah" => Lane("ax", 0xff00),
        "al" => Lane("ax", 0xff),
        "bh" => Lane("bx", 0xff00),
        "bl" => Lane("bx", 0xff),
        "ch" => Lane("cx", 0xff00),
        "cl" => Lane("cx", 0xff),
        "dh" => Lane("dx", 0xff00),
        "dl" => Lane("dx", 0xff),
        _ => Lane(name, 0xffff),
    }
}

enum Source<'a> {
    From(Lane<'a>),
    Constant(u16),
    Unknown,
}

fn source<'a>(i: &'a Insn, lane: Lane<'a>) -> Source<'a> {
    let m = i.mnemonic.as_str();
    match m {
        "cmp" | "test" | "cld" | "nop" | "cli" | "sti" | "ljmp" => return Source::From(lane),
        _ if m.starts_with('j') => return Source::From(lane),
        "push" | "pop" if lane.0 == "sp" => return Source::Unknown,
        "push" => return Source::From(lane),
        "lds" if lane.0 == "ds" => return Source::Unknown,
        "les" if lane.0 == "es" => return Source::Unknown,
        "mov" | "lds" | "les" | "pop" | "xor" | "sub" | "add" | "inc" | "dec" | "lea" | "and" | "or"
        | "xchg" => {}
        _ => return Source::Unknown,
    }
    let destinations = if m == "xchg" { 2 } else { 1 };
    for (idx, op) in i.ops.iter().take(destinations).enumerate() {
        let Op::Reg(name) = op else { continue };
        let Lane(dst, mask) = register(name);
        if lane.0 != dst || lane.1 & mask == 0 {
            continue;
        }
        if lane.1 & mask != lane.1 {
            return Source::Unknown;
        }
        let rhs = i.ops.get(1 - idx);
        if matches!(m, "xor" | "sub") && Some(op) == rhs {
            return Source::Constant(0);
        }
        // Express the wanted bits relative to the written operand, then
        // project them into the source register (e.g. MOV AH, BL).
        let wanted = lane.1 >> mask.trailing_zeros();
        return match (m, rhs) {
            ("mov", Some(Op::Imm(n))) => {
                Source::Constant((*n as u16 & wanted) >> wanted.trailing_zeros())
            }
            ("mov" | "xchg", Some(Op::Reg(src))) => {
                let Lane(reg, bits) = register(src);
                Source::From(Lane(reg, wanted << bits.trailing_zeros()))
            }
            _ => Source::Unknown,
        };
    }
    Source::From(lane)
}

/// Analyze only instruction starts supplied by discovery. In particular,
/// CD xx in a displacement or a compiler output template is not an INT.
pub fn sites(image: &Image, plan: &Plan) -> Result<Vec<Site>, String> {
    let graph = Graph::new(image, plan);
    let mut sites = Vec::new();
    for i in plan.code.values() {
        let service = match (i.mnemonic.as_str(), i.ops.as_slice()) {
            ("int" | "int3", ops) => {
                let vector = match ops {
                    [Op::Imm(n)] => u8::try_from(*n).ok(),
                    [] if i.mnemonic == "int3" => Some(3),
                    _ => None,
                }
                .ok_or_else(|| format!("invalid interrupt at {:x}", i.at))?;
                if relocated(image, i) {
                    return Err(format!("relocated interrupt at {:x}", i.at));
                }
                Service::Interrupt {
                    vector,
                    ah: graph.slice(image, i.at, register("ah")),
                }
            }
            ("mov", [Op::Reg(dst), Op::Mem { seg, base, index, disp: 0x6c, width: 2 }])
                if dst == "ax" && seg == "ds" && base.is_empty() && index.is_empty()
                    && !relocated(image, i) => {
                let ds = graph.slice(image, i.at, register("ds"));
                if ds.unknown || ds.values != BTreeSet::from([0x40]) {
                    continue;
                }
                Service::BiosTicks
            }
            _ => continue,
        };
        sites.push(Site {
            at: i.at,
            resume: i.at + i.bytes.len(),
            entries: graph.wrappers(i.at),
            service,
        });
    }
    Ok(sites)
}

pub fn analyze(image: &Image, plan: &mut Plan) -> Result<(), String> {
    for site in sites(image, plan)? {
        let body = match site.service {
            Service::Interrupt { vector, ah } => {
                // Route the actual register value, including retry paths
                // through a call whose preserved registers are unknown.
                let extra = if ah.unknown { " + unknown" } else { "" };
                format!("dos_interrupt(0x{vector:02x}); /* AH={:x?}{extra} */", ah.values)
            }
            // Read the runtime's BIOS data area without disturbing flags.
            Service::BiosTicks => {
                "bios_refresh_ticks(); wregs[AX] = GetMemW(DS, 0x6c);".to_string()
            }
        };
        let entries = site.entries;
        let resume = site.resume;
        plan.seams.insert(
            site.at,
            format!("{body} /* entries={entries:x?} resume={resume:x} */"),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(bytes: &[u8]) -> (Image, Plan) {
        let image = Image {
            code: bytes.to_vec(),
            cs: 0,
            ip: 0,
            relocs: BTreeSet::new(),
        };
        let plan = crate::discover::discover(&image).unwrap();
        (image, plan)
    }

    #[test]
    fn shared_create_open_tail_tracks_both_call_entries() {
        let (image, mut plan) = decode(&[
            0xe8, 4, 0, 0xe8, 5, 0, 0xc3, // call create; call open; ret
            0xb7, 0x3c, 0xeb, 3, // mov bh,3c; jmp shared
            0xbb, 0, 0x3d, // mov bx,3d00
            0x8b, 0xc3, 0xcd, 0x21, 0xfc, 0xc3,
        ]);
        let result = sites(&image, &plan).unwrap();
        let ah = Slice {
            values: BTreeSet::from([0x3c, 0x3d]),
            definitions: BTreeSet::from([7, 11]),
            unknown: false,
        };
        let expected = Site {
            at: 16,
            resume: 18,
            entries: BTreeSet::from([7, 11]),
            service: Service::Interrupt { vector: 0x21, ah },
        };
        assert_eq!(result, [expected]);
        analyze(&image, &mut plan).unwrap();
        assert_eq!(plan.seams.len(), 1);
        assert!(plan.seams[&16].starts_with("dos_interrupt(0x21);"));
    }

    #[test]
    fn ignore_embedded_opcodes_and_preserve_ah_across_al_write() {
        let (image, plan) = decode(&[
            0xba, 0xcd, 0x21, 0xb4, 0x0e, 0xb0, 0x61, 0xcd, 0x10, 0xc3, 0xcd, 0x1a,
        ]);
        let result = sites(&image, &plan).unwrap();
        assert_eq!(result.len(), 1);
        let Service::Interrupt { vector: 0x10, ah } = &result[0].service else { panic!() };
        assert_eq!(ah.values, BTreeSet::from([0x0e]));
        assert!(!ah.unknown);
    }

    #[test]
    fn retry_after_call_keeps_uncertainty() {
        let (image, plan) = decode(&[
            0xb4, 0x40, 0xcd, 0x21, 0xe8, 3, 0, 0x72, 0xf9, 0xc3, 0xc3,
        ]);
        let result = sites(&image, &plan).unwrap();
        let Service::Interrupt { ah, .. } = &result[0].service else { panic!() };
        assert_eq!(ah.values, BTreeSet::from([0x40]));
        assert!(ah.unknown);
    }

    fn retry_slice(helper: &[u8], function: u8, alternate_entry: bool) -> Slice {
        let mut bytes = vec![
            0xe8, 4, 0, 0xe8, 5, 0, 0xc3, // call create; call open; ret
            0xb7, function, 0xeb, 3, 0xbb, 0, 0x3d,
            0x8b, 0xc3, 0xcd, 0x21, // MOV AX,BX; INT 21h
            0xfc, 0x72, 1, 0xc3, // CLD; JB error; RET
            0x3c, 4, 0x75, 5, // CMP AL,4; JNE done
            0xe8, 3, 0, 0x72, 0xef, 0xc3, // CALL helper; JB retry; RET
        ];
        bytes.extend(helper);
        let (image, mut plan) = decode(&bytes);
        if alternate_entry {
            plan.indirect.entry(0).or_default().insert(29);
        }
        let site = sites(&image, &plan).unwrap().remove(0);
        let Service::Interrupt { ah, .. } = site.service else { panic!() };
        ah
    }

    #[test]
    fn retry_preserves_bh_through_saved_bx_and_balanced_close() {
        let helper = [
            0x57, 0x53, 0x74, 6, // PUSH DI; PUSH BX; JE restore
            0x33, 0xdb, 0xe8, 4, 0, 0xf9, // XOR BX,BX; CALL close; STC
            0x5b, 0x5f, 0xc3, // POP BX; POP DI; RET
            0xb4, 0x3e, 0xcd, 0x21, 0xfc, 0xc3,
        ];
        let ah = retry_slice(&helper, 0x3c, false);
        assert_eq!(ah.values, BTreeSet::from([0x3c, 0x3d]));
        assert!(!ah.unknown);
        assert!(retry_slice(&helper, 0x3c, true).unknown);
        assert!(retry_slice(&helper, 0x35, false).unknown);
    }

    #[test]
    fn retry_rejects_partial_restore_and_unbalanced_nested_call() {
        for helper in [
            &[0x53, 0x74, 2, 0x5b, 0xc3, 0x59, 0xc3][..], // one exit pops CX
            &[0x53, 0x5b, 0xb7, 0x40, 0xc3], // overwrite BH after restore
            &[0x53, 0xe8, 2, 0, 0x5b, 0xc3, 0xc2, 2, 0], // leaf RET 2
        ] {
            assert!(retry_slice(helper, 0x3c, false).unknown);
        }
    }

    #[test]
    fn refresh_ticks_immediately_before_low_word_read() {
        let (image, mut plan) = decode(&[
            0x8c, 0xda, 0xb8, 0x40, 0, 0x8e, 0xd8, // save DS in DX and select BDA
            0xa1, 0x6c, 0, 0x8e, 0xda, 0xc3, // read ticks; restore DS; RET
        ]);
        analyze(&image, &mut plan).unwrap();
        assert_eq!(plan.seams.len(), 1);
        assert_eq!(
            plan.seams[&7].split(" /*").next(),
            Some("bios_refresh_ticks(); wregs[AX] = GetMemW(DS, 0x6c);")
        );
    }

    #[test]
    fn clock_read_requires_constant_unrelocated_bda_segment() {
        let (mut image, plan) = decode(&[
            0xb8, 0x40, 0, 0x8e, 0xd8, 0xa1, 0x6c, 0, 0xc3,
        ]);
        assert_eq!(sites(&image, &plan).unwrap()[0].service, Service::BiosTicks);
        image.relocs.insert(1);
        assert!(sites(&image, &plan).unwrap().is_empty());
        let (image, plan) = decode(&[0xa1, 0x6c, 0, 0xc3]);
        assert!(sites(&image, &plan).unwrap().is_empty());
    }
}
