//! Static dispatch evidence in DOS TPC. Addresses in tables are offsets in
//! the caller's CS, even in modules above the first 64K. Keep candidate sets
//! per consumer; never scan arbitrary words for plausible entry points.
use crate::{Code, Image, Insn, Op};
use std::collections::{BTreeMap, BTreeSet};

type Set = BTreeSet<usize>;
type Edges = BTreeMap<usize, Set>;

fn word(bytes: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn before(code: &Code, at: usize, n: usize) -> impl Iterator<Item = &Insn> {
    code.range(at.saturating_sub(n)..at).rev().map(|(_, i)| i)
}

fn load(i: &Insn, reg: &str) -> Option<usize> {
    match i.ops.as_slice() {
        [Op::Reg(r), Op::Imm(v)] if r == reg && i.mnemonic == "mov" => Some(*v as u16 as usize),
        _ => None,
    }
}

fn targets(d: &[u8], cs: usize, start: usize, stride: usize, count: usize) -> Set {
    (0..count)
        .filter_map(|n| word(d, start + n * stride))
        .filter(|&v| v != 0 && cs + v < d.len())
        .map(|v| cs + v)
        .collect()
}

// COMMAND option scanner: DB key; DW handler; ...; DB 0. The assembler
// expression scanner has the same layout but adds the table base to each
// signed displacement (mov bx,cs:[bx-2]; add bx,cx).
fn keyed(d: &[u8], cs: usize, start: usize, relative: bool) -> Set {
    let mut out = Set::new();
    for p in (start..d.len()).step_by(3).take(257) {
        if d[p] == 0 {
            return out;
        }
        let Some(v) = word(d, p + 1) else { break };
        let off = if relative {
            (start - cs + v) & 0xffff
        } else {
            v
        };
        if cs + off >= d.len() {
            break;
        }
        out.insert(cs + off);
    }
    Set::new()
}

fn records(code: &Code, d: &[u8], cs: usize, site: usize, field: usize) -> Set {
    let mut out = Set::new();
    for i in before(code, site, 48) {
        let Some(off) = load(i, "bx") else { continue };
        let start = cs + off;
        let after = i.at + i.bytes.len();
        if d[after..].starts_with(&[0x2e, 0x8a, 7, 0x0a, 0xc0]) {
            out.extend(keyed(d, cs, start, false));
        }
        // DB count,stride followed by (key,handler[,second handler]).
        // Multiple searches may branch to a common call site.
        if after > site
            || !code.range(after..site).any(|(_, j)| {
                j.targets
                    .iter()
                    .any(|&t| d[t..].starts_with(&[0x2e, 0x8a, 0x0f, 0x32, 0xed, 0x43]))
            })
        {
            continue;
        }
        if let Some(&[count, width]) = d.get(start..start + 2) {
            if matches!(width, 3 | 5)
                && field + 2 <= width as usize
                && start + 2 + count as usize * width as usize <= d.len()
            {
                out.extend(targets(
                    d,
                    cs,
                    start + 2 + field,
                    width as usize,
                    count as usize,
                ));
            }
        }
    }
    out
}

// Builtins: mov ax,cs:[bx+table+2]; jmp cs:[bx+table]. The procedure
// offsets point forward into the local handler group. Stop at the first
// handler or a nonlocal word (the following payload pool), whichever
// comes first. Keep each payload paired with its own handler.
fn builtins(d: &[u8], cs: usize, i: &Insn) -> Option<Vec<(usize, usize)>> {
    let [0x2e, 0xff, 0xa7, a, b] = i.bytes.as_slice() else {
        return None;
    };
    let start = cs + u16::from_le_bytes([*a, *b]) as usize;
    let [.., 0x2e, 0x8b, 0x87, x, y] = &d[..i.at] else {
        return None;
    };
    if cs + u16::from_le_bytes([*x, *y]) as usize != start + 2 {
        return None;
    }
    let mut limit = start + 256 * 4;
    let mut rows = Vec::new();
    for p in (start..d.len()).step_by(4) {
        if p + 4 > limit {
            break;
        }
        let t = cs + word(d, p)?;
        if t < p + 4 || t >= d.len() || t - start > 0x1000 {
            break;
        }
        limit = limit.min(t);
        rows.push((t, word(d, p + 2)?));
    }
    Some(rows)
}

fn indexed(
    code: &Code,
    incoming: &Edges,
    d: &[u8],
    cs: usize,
    i: &Insn,
    reg: &str,
    disp: usize,
) -> Set {
    let at = i.at;
    let end = at + i.bytes.len();
    let prior = &d[at.saturating_sub(80)..at];
    let mut start = cs + disp;
    if reg.is_empty() {
        return targets(d, cs, start, 2, 1);
    }
    if reg == "bx" && matches!(disp, 1 | 3) {
        return records(code, d, cs, at, disp);
    }
    if disp == 0 && prior.ends_with(&[0x03, 0xd8, 0x2e, 0x8b, 0x57, 2, 0x87, 0xf7]) {
        // AX scaled by four: an operation and its instruction encoding.
        // A second MOV BX,table jumps past the fallthrough MOV to share
        // the indexer. Keep both definitions even if discovered separately.
        let mut out = Set::new();
        let mut bases = Set::new();
        if let [.., 0xa0, _, _, 0x32, 0xe4, 0xd1, 0xe0, 0xd1, 0xe0, 0x03, 0xd8, 0x2e, 0x8b, 0x57, 2, 0x87, 0xf7] =
            prior
        {
            let join = at - 17;
            let definition = |end: usize| {
                before(code, end, 3)
                    .next()
                    .filter(|j| j.at + j.bytes.len() == end)
                    .and_then(|j| load(j, "bx"))
            };
            bases.extend(definition(join));
            for &branch in incoming.get(&join).into_iter().flatten() {
                if code[&branch].mnemonic == "jmp" {
                    bases.extend(definition(branch));
                }
            }
        }
        for base in bases {
            start = cs + base;
            if let Some(first) = word(d, start) {
                let size = first.saturating_sub(base);
                if size <= 256 && size % 4 == 0 {
                    out.extend(targets(d, cs, start, 4, size / 4));
                }
            }
        }
        return out;
    }
    if let Some(rows) = builtins(d, cs, i) {
        return rows.into_iter().map(|(t, _)| t).collect();
    }
    let count = if prior.ends_with(&[0x83, 0xe3, 0x7e]) {
        // Assembler opcode numbers, followed by a different offset pool.
        (0..64)
            .take_while(|n| word(d, start + 2 * n).is_some_and(|v| v < disp && disp - v <= 0x800))
            .count()
    } else if prior.ends_with(&[0x43, 0x43]) && start > end {
        // Two handlers per operation. Unimplemented slots are zero.
        32
    } else if prior.ends_with(&[0x03, 0xdb])
        && prior
            .windows(6)
            .any(|w| w == [0x2c, 0x1a, 0x2c, 10, 0x2c, 0x21])
    {
        28 // punctuation after folding the ASCII alphanumeric ranges
    } else if prior.windows(4).any(|w| w == [0x3c, 0x22, 0x77, 0x18]) {
        0x22 / 2 + 1 // even record tags through 22h
    } else if reg == "si" && prior.ends_with(&[0xb9, 0xff, 0xff, 0x8b, 0xd9]) {
        // Symbol type numbers start at 4fh. The displacement is biased;
        // the first handler follows the dense array.
        start += 2 * 0x4f;
        15
    } else if start < at && d.get(start + 4..start + 6) == Some(&[0x33, 0xdb]) && at - start <= 64 {
        2 // two passes, BX=0 and BX=2
    } else if reg == "di" && prior.windows(5).any(|w| w == [0xb9, 16, 0, 0x33, 0xff]) {
        16
    } else if prior.ends_with(&[0x32, 0xff, 0xd1, 0xe3]) {
        16 // low nibble type dispatch
    } else if start == end && prior.ends_with(&[0xac, 0x8a, 0xd8, 0x32, 0xff]) {
        // LODSB fetches an already scaled bytecode. Handler zero starts
        // immediately after the final word, including backward entries.
        word(d, start).unwrap_or(0).saturating_sub(disp) / 2
    } else if start > at && i.mnemonic == "jmp" {
        // Compiler directives have parallel flag and code arrays.
        before(code, at, 72)
            .find_map(|j| match j.ops.as_slice() {
                [Op::Reg(r), Op::Mem {
                    seg, base, disp: v, ..
                }] if r == "ax" && seg == "cs" && base == "bx" => {
                    disp.checked_sub(*v as u16 as usize).map(|n| n / 2)
                }
                _ => None,
            })
            .unwrap_or(0)
    } else {
        0
    };
    if count > 128 {
        return Set::new();
    }
    targets(d, cs, start, 2, count)
}

// AX may carry an immediate callback through a direct call or short jump
// to the procedure that stores it. The linker also shares one slot across
// several enumerators. Use decoded stores and incoming edges only.
fn callbacks(code: &Code, incoming: &Edges, slot: usize, cs: usize) -> Set {
    let mut out = Set::new();
    for i in code.values() {
        let [Op::Mem {
            seg,
            base,
            index,
            disp,
            ..
        }, src] = i.ops.as_slice()
        else {
            continue;
        };
        if i.mnemonic != "mov"
            || seg != "ds"
            || !base.is_empty()
            || !index.is_empty()
            || *disp as u16 as usize != slot
        {
            continue;
        }
        match src {
            Op::Imm(v) if *v != 0 => {
                out.insert(cs + *v as u16 as usize);
            }
            Op::Reg(r) if r == "ax" => {
                let arg = |at| before(code, at, 3).next().and_then(|j| load(j, "ax"));
                if let Some(v) = arg(i.at) {
                    out.insert(cs + v);
                }
                for (_, refs) in incoming.range(i.at.saturating_sub(12)..=i.at) {
                    out.extend(refs.iter().filter_map(|&at| arg(at)).map(|v| cs + v));
                }
            }
            _ => {}
        }
    }
    out
}

fn register(code: &Code, d: &[u8], incoming: &Edges, cs: usize, i: &Insn, r: &str) -> Set {
    let mut out = Set::new();
    if i.mnemonic == "jmp" {
        if d[..i.at].ends_with(&[0xb0, 1, 0x9e]) && r == "bx" {
            // SAHF; JMP BX enters four-byte Jcc/JMP pairs; the last Jcc
            // falls through to MOV AL,0.
            for p in (i.at + 2..d.len()).step_by(4) {
                if !matches!(d[p], 0x70..=0x7f) {
                    break;
                }
                out.insert(p);
                if d.get(p + 2) != Some(&0xeb) {
                    break;
                }
            }
        } else if let Some(pop) =
            before(code, i.at, 48).find(|j| j.mnemonic == "pop" && j.ops == i.ops)
        {
            // Stack shims remove the return address and jump to it.
            for (_, refs) in incoming.range(pop.at.saturating_sub(28)..=pop.at).rev() {
                out.extend(
                    refs.iter()
                        .map(|a| &code[a])
                        .filter(|j| j.mnemonic == "call")
                        .map(|j| j.at + j.bytes.len()),
                );
                if !out.is_empty() {
                    break;
                }
            }
        }
    } else if r == "si" {
        // The 5.5 heap walker calls SI. Its caller exchanges the builtin
        // payload in AX with SI, then fetches CS:[SI+2]. Follow only records
        // for that handler, not other payloads such as instruction bytes.
        for (_, refs) in incoming.range(i.at.saturating_sub(96)..=i.at) {
            for &call in refs {
                if !d[..call].ends_with(&[0x2e, 0x8b, 0x74, 2]) {
                    continue;
                }
                let Some(entry) = before(code, call, 64).find(|j| j.bytes == [0x96]) else {
                    continue;
                };
                for rows in code.values().filter_map(|j| builtins(d, cs, j)) {
                    for (t, payload) in rows {
                        if t == entry.at {
                            out.extend(word(d, cs + payload + 2).map(|v| cs + v));
                        }
                    }
                }
            }
        }
    } else if r == "bp" {
        // The linker's record walkers inherit BP from their caller.
        out.extend(
            code.range(cs..i.at)
                .filter_map(|(_, j)| load(j, r))
                .map(|v| cs + v),
        );
    } else {
        // Selection ladders load alternate offsets before converging on CALL.
        for j in before(code, i.at, 48) {
            if j.mnemonic == "call" {
                break;
            }
            if let Some(v) = load(j, r) {
                out.insert(cs + v);
            }
        }
        // The 5.0 overlay walker takes its callback in DI from the caller.
        if out.is_empty() {
            for (_, refs) in incoming.range(i.at.saturating_sub(48)..=i.at) {
                out.extend(
                    refs.iter()
                        .filter(|&at| code[at].mnemonic == "call")
                        .filter_map(|&at| before(code, at, 3).next().and_then(|j| load(j, r)))
                        .map(|v| cs + v),
                );
            }
        }
    }
    out
}

pub fn resolve(image: &Image, code: &Code) -> BTreeMap<usize, BTreeSet<usize>> {
    let d = &image.code;
    let mut bases = Set::from([image.cs as usize * 16]);
    for &p in &image.relocs {
        if p >= 3 && matches!(d.get(p - 3), Some(0x9a | 0xea)) {
            if let Some(s) = word(d, p) {
                bases.insert(s * 16);
            }
        }
    }
    let mut incoming = Edges::new();
    for j in code.values() {
        for &t in &j.targets {
            incoming.entry(t).or_default().insert(j.at);
        }
    }
    let mut result = Edges::new();
    for i in code.values() {
        let at = i.at;
        let Some(&cs) = bases.range(..=at).next_back() else {
            continue;
        };
        let mut site = at;
        let mut out = match (i.mnemonic.as_str(), i.ops.as_slice()) {
            (
                "call" | "jmp",
                [Op::Mem {
                    seg, base, disp, ..
                }],
            ) if seg == "cs" => indexed(code, &incoming, d, cs, i, base, *disp as u16 as usize),
            (
                "call" | "jmp",
                [Op::Mem {
                    seg, base, disp, ..
                }],
            ) if seg == "ds" && base.is_empty() => {
                callbacks(code, &incoming, *disp as u16 as usize, cs)
            }
            ("call" | "jmp", [Op::Reg(r)]) => register(code, d, &incoming, cs, i, r),
            (
                "lcall" | "ljmp",
                [Op::Mem {
                    seg,
                    base,
                    index,
                    disp,
                    ..
                }],
            ) if seg == "cs" && base.is_empty() && index.is_empty() => {
                let p = cs + *disp as u16 as usize;
                if !image.relocs.contains(&(p + 2)) {
                    continue;
                }
                word(d, p)
                    .zip(word(d, p + 2))
                    .map(|(off, s)| Set::from([s * 16 + off]))
                    .unwrap_or_default()
            }
            ("ret", _) if at >= 17 && d[at - 17..at].starts_with(&[0x2e, 0xff, 0xb7]) => {
                let Some(v) = word(d, at - 14) else { continue };
                if cs + v != at + 1 {
                    continue;
                }
                let n = word(d, at + 1).unwrap_or(0).saturating_sub(v) / 2;
                if n > 128 {
                    continue;
                }
                targets(d, cs, at + 1, 2, n)
            }
            ("retf", _)
                if at >= 37
                    && d[at - 23..at].starts_with(&[0x0e, 0x51])
                    && d[at - 37..at].starts_with(&[0x8b, 0x0e]) =>
            {
                callbacks(code, &incoming, word(d, at - 35).unwrap(), cs)
            }
            ("call", [Op::Imm(_)])
                if i.targets
                    .iter()
                    .any(|&t| d[t..].starts_with(&[0x8b, 0xcb, 0x2e, 0x8a, 7, 0x83, 0xc3, 3])) =>
            {
                let Some(v) = before(code, at, 3).next().and_then(|j| load(j, "bx")) else {
                    continue;
                };
                // The lookup result can also be pushed as a synthetic return.
                let Some(j) = code
                    .range(at + 3..at + 40)
                    .map(|(_, j)| j)
                    .find(|j| matches!(j.bytes.as_slice(), [0xff, 0xd3] | [0x53]))
                else {
                    continue;
                };
                site = j.at;
                keyed(d, cs, cs + v, true)
            }
            _ => continue,
        };
        out.retain(|&t| t < d.len());
        if !out.is_empty() {
            result.entry(site).or_default().extend(out);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires installed TPC images"]
    fn installed_dispatch_graphs() {
        for dir in ["tp50", "tp55", "tp70", "tp701"] {
            let path = std::env::var_os(format!("{}_DIR", dir.to_uppercase()))
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| {
                    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("..")
                        .join(dir)
                });
            let exe = std::fs::read(path.join("TPC.EXE")).unwrap();
            let img = tpc_aot::mz::parse(&exe).unwrap();
            let mut plan = crate::discover::discover(&img).unwrap();
            crate::seam::analyze(&img, &mut plan).unwrap();
            crate::verify::verify(&img, &plan).unwrap();
            let consumers = |opcode: &[u8]| {
                plan.indirect
                    .iter()
                    .filter_map(|(at, candidates)| {
                        (plan.code[at].bytes == opcode).then_some(candidates.len())
                    })
                    .collect::<Vec<_>>()
            };
            // Near SI heap callbacks and BP linker callbacks have two
            // distinct providers each. Check the sets beyond nonemptiness.
            if dir == "tp50" {
                assert_eq!(consumers(&[0xff, 0xd7]), [2]);
            } else if dir == "tp55" {
                assert_eq!(consumers(&[0xff, 0xd6]), [2]);
            } else {
                assert_eq!(consumers(&[0xff, 0xd5]), [2, 2, 2]);
            }
        }
    }

    fn image(bytes: &[u8]) -> Image {
        Image {
            code: bytes.to_vec(),
            cs: 0,
            ip: 0,
            relocs: Set::new(),
        }
    }

    #[test]
    fn shared_dispatch_uses_both_incoming_table_bases() {
        let mut d = vec![0xc3; 96];
        // JZ 7; MOV BX,48; JMP 10; MOV BX,64; then a common indexer.
        d[..10].copy_from_slice(&[0x74, 5, 0xbb, 48, 0, 0xeb, 3, 0xbb, 64, 0]);
        d[10..30].copy_from_slice(&[
            0xa0, 0, 1, 0x32, 0xe4, 0xd1, 0xe0, 0xd1, 0xe0, 0x03, 0xd8, 0x2e, 0x8b, 0x57, 2, 0x87,
            0xf7, 0x2e, 0xff, 0x17,
        ]);
        d[48..56].copy_from_slice(&[56, 0, 1, 0, 57, 0, 2, 0]);
        d[64..72].copy_from_slice(&[72, 0, 1, 0, 73, 0, 2, 0]);
        let p = crate::discover::discover(&image(&d)).unwrap();
        assert_eq!(p.indirect[&27], Set::from([56, 57, 72, 73]));
    }

    #[test]
    fn follows_only_payloads_for_the_si_walker() {
        let mut d = vec![0xc3; 96];
        // MOV AX,CS:[BX+12]; JMP CS:[BX+10]. Two rows use a shared
        // handler. The other handler has an unrelated payload.
        d[..10].copy_from_slice(&[0x2e, 0x8b, 0x87, 12, 0, 0x2e, 0xff, 0xa7, 10, 0]);
        d[10..22].copy_from_slice(&[40, 0, 24, 0, 60, 0, 28, 0, 40, 0, 32, 0]);
        d[24..36].copy_from_slice(&[0x98, 0, 70, 0, 0, 0, 75, 0, 0x9c, 0, 80, 0]);
        // XCHG SI,AX; MOV SI,CS:[SI+2]; CALL 50; RET
        d[40..48].copy_from_slice(&[0x96, 0x2e, 0x8b, 0x74, 2, 0xe8, 2, 0]);
        d[50..52].copy_from_slice(&[0xff, 0xd6]);
        let p = crate::discover::discover(&image(&d)).unwrap();
        assert_eq!(p.indirect[&5], Set::from([40, 60]));
        assert_eq!(p.indirect[&50], Set::from([70, 80]));
        assert!(!p.code.contains_key(&75));
    }

    #[test]
    fn follows_the_di_callback_of_each_caller() {
        let mut d = vec![0xc3; 64];
        // MOV DI,40; CALL 20; MOV DI,48; CALL 20; RET, then CALL DI.
        d[..13].copy_from_slice(&[0xbf, 40, 0, 0xe8, 14, 0, 0xbf, 48, 0, 0xe8, 8, 0, 0xc3]);
        d[20..22].copy_from_slice(&[0xff, 0xd7]);
        let p = crate::discover::discover(&image(&d)).unwrap();
        assert_eq!(p.indirect[&20], Set::from([40, 48]));
    }

    #[test]
    fn relocation_required_for_far_cs_slot() {
        let mut d = vec![0xc3; 64];
        d[..5].copy_from_slice(&[0x2e, 0xff, 0x1e, 8, 0]);
        d[8..12].copy_from_slice(&[7, 0, 2, 0]);
        let mut img = image(&d);
        assert!(crate::discover::discover(&img).unwrap().indirect.is_empty());
        img.relocs.insert(10);
        let p = crate::discover::discover(&img).unwrap();
        assert_eq!(p.indirect[&0], Set::from([39]));
    }

    #[test]
    fn relative_offsets_wrap_in_cs_and_need_a_terminator() {
        let mut d = vec![0; 40];
        d[24..31].copy_from_slice(&[1, 0xfc, 0xff, 2, 6, 0, 0]);
        assert_eq!(keyed(&d, 16, 24, true), Set::from([20, 30]));
        assert!(keyed(&d[..30], 16, 24, true).is_empty());
    }

    #[test]
    fn dispatch_table_stops_at_first_handler() {
        let mut d = vec![0xc3; 64];
        d[16..30].copy_from_slice(&[
            0xac, 0x8a, 0xd8, 0x32, 0xff, 0x2e, 0xff, 0xa7, 10, 0, 14, 0, 27, 0,
        ]);
        let mut img = image(&d);
        img.cs = 1;
        let p = crate::discover::discover(&img).unwrap();
        assert_eq!(p.indirect[&21], Set::from([30, 43]));
    }

    #[test]
    fn collects_multiple_ds_stores_to_same_slot() {
        let mut d = vec![0xc3; 40];
        d[..16].copy_from_slice(&[0xc7, 6, 8, 1, 24, 0, 0xc7, 6, 8, 1, 32, 0, 0xff, 0x16, 8, 1]);
        let p = crate::discover::discover(&image(&d)).unwrap();
        assert_eq!(p.indirect[&12], Set::from([24, 32]));
    }
}
