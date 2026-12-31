//! Adapt the recovered segment listings to BPC's type and declaration rules.
use super::Image;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

pub(super) type Blocks = BTreeMap<(i64, usize), usize>;

// An indexed CS load can address a table embedded between two procedures.
// The near RET after the last element is emitted by the assembler procedure.
fn code_tables(
    segment: &super::image::Segment, routines: &[crate::exe::LinkedProcedureBody],
) -> BTreeMap<usize, usize> {
    let mut tables = BTreeMap::new();
    for pair in routines.windows(2) {
        let (lo, hi) = (pair[0].end, pair[1].start);
        if hi <= lo + 4 || (hi-lo-1) % 4 != 0 || segment.code[hi as usize-1] != 0xc3
            || segment.targets.range(lo..hi).next().is_some()
            || segment.relocs.iter().any(|at| (lo..hi).contains(at)) { continue; }
        let indexed = pair[1].instructions.iter().any(|ins| {
            matches!(ins.encoded(), [0x66,0x2e,0x8b,m,l,h] | [0x2e,0x66,0x8b,m,l,h]
                if m & 0xc0 == 0x80 && i64::from(u16::from_le_bytes([*l,*h])) == lo)
        });
        if indexed { tables.insert(lo as usize,hi as usize); }
    }
    tables
}

// Align instructions within one procedure. Frame changes and jumps over
// changed statements move the surrounding code, often by different amounts
// in the same block. Keep the matching opcode and operand bytes of each
// aligned pair. BPC resolves references separately.
fn matching_runs(original: &[u8], compiled: &[u8], keep: &[bool]) -> Vec<(usize, usize)> {
    let decode = |code| crate::s6::disassemble_rs(code, 0, &Default::default());
    let (a,b) = (decode(original),decode(compiled));
    let rows = |code: &[crate::s6::MInsn]| code.iter()
        .map(|x| (x.id,x.addr as usize,x.encoded().len())).collect::<Vec<_>>();
    let (a,b) = (rows(&a),rows(&b));
    // Banded weighted common subsequence. Store one direction byte per
    // candidate and keep only the current row of scores. Give a complete
    // instruction priority over the same number of scattered bytes.
    let width = b.len().min(512);
    let mut path = vec![0u8; a.len() * (2*width+1)];
    let mut score = vec![0usize; b.len()+1];
    let mut result = Vec::new();
    for (i,&(id,x,n)) in a.iter().enumerate() {
        let lo = i.saturating_sub(width).min(b.len());
        let mut prev = score[lo];
        score[lo] = 0;
        for j in lo..b.len().min(i+width+1) {
            let (other,y,m) = b[j];
            let old = score[j+1];
            let (mut best,mut step) = if old > score[j] { (old,1) } else { (score[j],2) };
            if id != 0 && id == other && n != 0 && n == m && original[x] == compiled[y] {
                let matched = (0..n).filter(|&k| !keep[y+k] || original[x+k] == compiled[y+k]).count();
                let cost = prev + matched + usize::from(matched == n);
                if cost >= best { best = cost; step = 3; }
            }
            score[j+1] = best;
            path[i*(2*width+1)+j-lo] = step;
            prev = old;
        }
    }
    let (mut i,mut j) = (a.len(),b.len().min(a.len()+width));
    while i != 0 && j != 0 {
        let lo = (i-1).saturating_sub(width);
        if j <= lo { i -= 1; continue; }
        if j > i+width { j -= 1; continue; }
        match path[(i-1)*(2*width+1)+j-1-lo] {
            1 => i -= 1,
            2 => j -= 1,
            _ => {
                i -= 1;
                j -= 1;
                let (_,x,n) = a[i];
                let (_,y,_) = b[j];
                for k in 0..n {
                    if !keep[y+k] || original[x+k] == compiled[y+k] { result.push((x+k,y+k)); }
                }
            }
        }
    }
    result.sort_unstable();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alignment_keeps_changed_branch_operands_out_of_the_plan() {
        let original = [0x74, 3, 0xb8, 4, 0, 0xc3];
        let compiled = [0x74, 4, 0x90, 0xb8, 4, 0, 0xc3];
        assert_eq!(matching_runs(&original, &compiled, &[true; 7]),
            [(0,0), (2,3), (3,4), (4,5), (5,6)]);
    }

    #[test]
    fn table_needs_an_indexed_cs_read_and_an_unentered_gap() {
        let mut segment = super::super::image::Segment {
            code: vec![0x90,0xc3, 1,2,3,4,0xc3, 0x66,0x2e,0x8b,0x87,2,0,0xc3],
            data: false, mem: 14, flags: 0, targets: [0,7].into_iter().collect(),
            relocs: Default::default(), fixups: Default::default(),
        };
        let routines = super::super::routines::discover(&segment.code,&segment.targets,&segment.relocs,0..0,3);
        assert_eq!(code_tables(&segment,&routines), BTreeMap::from([(2,7)]));
        segment.targets.insert(3);
        assert!(code_tables(&segment,&routines).is_empty());
    }
}

/// Pair a BPC code block with its recovered procedure. Return the recovered
/// entry addresses in BPC block order for the source unit linker.
pub(super) fn collect(
    image: &Image, main: &super::Main, id: i64, text: &str, tpp: &[u8], out: &mut Blocks,
    report: &mut String,
) -> Option<(usize, Vec<usize>)> {
    use crate::tpu_layout::{read_code_blocks, read_layout, TpuVersion};
    let layout = read_layout(tpp, TpuVersion::Tp70).ok()?;
    if layout.header["browser_size"] != 0 { return None; }
    let segment = image.segments.get(&id)?;
    let code = &segment.code;
    let skip = if id == image.cs { main.range.clone() } else { 0..0 };
    let routines = super::routines::discover(code, &segment.targets, &segment.relocs, skip, image.ds);
    let mut ends: BTreeMap<_,_> = routines.iter().map(|r| (r.start as usize, r.end as usize)).collect();
    ends.extend(code_tables(segment,&routines));
    let blocks = read_code_blocks(tpp, &layout).ok()?;
    // BPC emits nested procedures before their enclosing body. The unit
    // renderer leaves each body opener at column zero, even for children.
    let mut pending = Vec::new();
    let mut entries = Vec::new();
    for line in text.split_once("implementation\n")?.1.lines() {
        if matches!(line, "begin" | "asm") {
            if let Some(at) = pending.pop() { entries.push(at); }
        }
        let Some(name) = line.strip_prefix("procedure P").or_else(|| line.strip_prefix("function P")) else { continue };
        if line.contains("forward;") { continue; }
        let key = name.split(['(', ';', ':']).next()?;
        let hex = key.rsplit('_').next()?;
        if hex.len() == 4 {
            let entry = usize::from_str_radix(hex,16).ok()?;
            if line.ends_with("; assembler;") { entries.push(entry); }
            else { pending.push(entry); }
        }
    }
    if !pending.is_empty() || entries.len() != blocks.len() { return None; }
    let mut base = 0;
    let mut count = 0;
    for (b, &at) in blocks.iter().zip(&entries) {
        let start = base;
        base += b.code.len();
        let mut valid = vec![true; b.code.len()];
        for r in &b.relocs {
            let pos = r.offset as usize;
            valid.get_mut(pos..pos+if r.rtype == 0x30 {4} else {2})?.fill(false);
        }
        // Literal pools precede an entry inside its own code block.
        let prefix = layout.header["entry_pts"] as usize;
        let table = tpp.get(prefix..layout.header["code_blocks"] as usize)?;
        let offset = table.chunks_exact(8).find(|r| {
            r[2..4] == [0,0] && u16::from_le_bytes([r[4],r[5]]) as i64 == b.index*8
        }).map_or(0, |r| u16::from_le_bytes([r[6],r[7]]) as usize);
        let Some(&end) = ends.get(&at) else { continue };
        let Some(compiled) = b.code.get(offset..) else { continue };
        let raw = &code[at..end];
        let before = out.len();
        let exact = raw.len() == compiled.len() && compiled.iter().zip(raw).zip(&valid[offset..])
            .all(|((x,y),&keep)| !keep || x == y)
            && segment.fixups.range(at..end).all(|(&pos,_)| !valid[offset+pos-at]);
        if exact {
            count += 1;
            for i in 0..compiled.len() { out.insert((id,at+i), start+offset+i); }
        } else {
            for (dst, src) in matching_runs(raw, compiled, &valid[offset..]) {
                out.insert((id,at+dst),start+offset+src);
            }
        }
        if let Some(lo) = at.checked_sub(offset) {
            if code[lo..at] == b.code[..offset] && !ends.values().any(|&v| lo < v && v <= at) {
                for (i,&keep) in valid[..offset].iter().enumerate() {
                    if keep { out.insert((id,lo+i),start+i); }
                }
            }
        }
        writeln!(report,"{id:04X}\t{at:04X}\t{}\t{}\t{}\t{}\t{}",b.index,raw.len(),compiled.len(),
            if exact { "match" } else { "partial" },out.len()-before).unwrap();
    }
    Some((count,entries))
}

pub(super) fn imports(image: &Image, entries: &BTreeSet<(i64, i64)>) -> Option<String> {
    let mut text = String::new();
    for key in entries {
        let name = image.imports.get(key)?;
        let module = name.strip_prefix("Imp_")?.rsplitn(3, '_').nth(2)?;
        writeln!(text, "procedure {name}; far; external '{module}' index {};", key.1).unwrap();
    }
    Some(text)
}

pub(super) fn prepare(image: &Image, text: &str, data: &str) -> Option<String> {
    let (interface, body) = text.split_once("implementation\n")?;
    let (uses, body) = if body.starts_with("uses ") { body.split_once('\n')? } else { ("", body) };
    let mut out = format!("{interface}implementation\n");
    if !uses.is_empty() { writeln!(out, "{uses}").unwrap(); }
    let entries = image.imports.iter().filter(|(_, name)| body.contains(name.as_str()))
        .map(|(key, _)| *key).collect();
    out.push_str(&imports(image, &entries)?);
    let mut complete = BTreeSet::new();
    if let Some(id) = interface.lines().find_map(|line| {
        i64::from_str_radix(line.strip_prefix("unit TPD")?.strip_suffix(';')?,16).ok()
    }) {
        let segment = image.segments.get(&id)?;
        let routines = super::routines::discover(&segment.code,&segment.targets,&segment.relocs,0..0,image.ds);
        for r in &routines {
            // Both predicates are evaluated into registers. With complete
            // evaluation BPC can reorder a nullary function past another
            // call, so do not switch modes around these tests.
            if r.instructions.iter().any(|i| matches!(i.raw.as_slice(), [0x22 | 0x0a,0xc2]))
                && !r.instructions.windows(3).any(|w| w[0].far_call.is_some()
                    && matches!(w[1].raw.as_slice(), [0x09 | 0x0b,0xc0]) && w[2].raw == [0xb0,0])
            {
                complete.insert(r.start as usize);
            }
        }
        for (start,end) in code_tables(segment,&routines) {
            if id == image.cs { continue; }
            out = out.replace(&format!("{{ Unassigned {start:04X}..{:04X} ({} bytes) }}\n",
                end-1,end-start), &format!("{{ Indexed CS table at {start:04X} }}\n"));
            writeln!(out,"procedure P{start:04X}; assembler;\nasm").unwrap();
            for row in segment.code[start..end-1].chunks(16) {
                let values = row.chunks_exact(4).map(|d| {
                    format!("${:08X}",u32::from_le_bytes(d.try_into().unwrap()))
                }).collect::<Vec<_>>();
                writeln!(out,"    dd {}",values.join(", ")).unwrap();
            }
            writeln!(out,"end;").unwrap();
        }
    }
    let signed: BTreeSet<_> = data.lines().filter_map(|s| s.trim().strip_suffix(": ShortInt;")).collect();
    let mut locals = std::collections::BTreeMap::new();
    let mut lines = Vec::<String>::new();
    for line in body.lines() {
        let mut line = line.to_owned();
        if let Some((head, tail)) = line.split_once("SysEntry + ") {
            let (hex, rest) = tail.split_once('h')?;
            let at = u16::from_str_radix(hex, 16).ok()?;
            line = format!("{head}SysEntry{at:04X}{rest}");
        }
        if line.starts_with("procedure ") || line.starts_with("function ") {
            locals.clear();
            if line.ends_with("; interrupt;") && interface.lines().any(|l| l == line) {
                line.truncate(line.len() - " interrupt;".len());
            }
        }
        let code = line.trim();
        if let Some(name) = code.strip_suffix(": Word;") {
            locals.insert(name.to_owned(), lines.len());
        }
        if let Some((name, _)) = code.strip_prefix("for ").and_then(|s| s.split_once(" := -")) {
            if let Some(&i) = locals.get(name) {
                lines[i] = lines[i].replace(": Word;", ": Integer;");
            }
        }
        if let Some((name, value)) = code.strip_suffix(';').and_then(|s| s.split_once(" := ")) {
            if signed.contains(name.rsplit(' ').next()?) && value.parse::<u8>().is_ok_and(|v| v > 127) {
                line = line.replace(&format!(":= {value};"), &format!(":= ShortInt({value});"));
            }
        }
        lines.push(line);
    }
    let mut mode = false;
    for line in lines {
        if let Some(at) = super::native::declaration(&line) {
            let next = complete.contains(&at);
            if next != mode {
                writeln!(out,"{{$B{}}}",if next { '+' } else { '-' }).unwrap();
                mode = next;
            }
        }
        writeln!(out, "{line}").unwrap();
    }
    Some(out)
}
