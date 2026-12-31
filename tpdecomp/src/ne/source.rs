//! Adapt the recovered segment listings to BPC's type and declaration rules.
use super::Image;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

pub(super) type Blocks = BTreeMap<(i64, usize), usize>;

// A change of branch width or frame can displace an otherwise identical
// run. Resume only on an unambiguous sequence of complete instructions in
// the same procedure. Every selected byte must come from BPC unchanged.
fn matching_runs(original: &[u8], compiled: &[u8], keep: &[bool]) -> Vec<(usize, usize)> {
    let decode = |code| crate::s6::disassemble_rs(code, 0, &Default::default());
    let (a,b) = (decode(original),decode(compiled));
    let equal = |i: usize, j: usize| {
        let (Some(x),Some(y)) = (a.get(i),b.get(j)) else { return false };
        let start = y.addr as usize;
        x.id != 0 && x.id == y.id && x.encoded().len() == y.encoded().len()
            && x.encoded().iter().zip(y.encoded()).enumerate()
                .all(|(k,(v,w))| !keep[start+k] || v == w)
    };
    let (mut i,mut j) = (0,0);
    let mut result = Vec::new();
    while i < a.len() && j < b.len() {
        if equal(i,j) {
            for k in 0..a[i].encoded().len() {
                if keep[b[j].addr as usize+k] {
                    result.push((a[i].addr as usize+k,b[j].addr as usize+k));
                }
            }
            i += 1;
            j += 1;
            continue;
        }
        let mut next = None;
        for distance in 1..=16 {
            let mut candidates = (0..=distance).map(|d| (i+d,j+distance-d))
                .filter(|&(x,y)| (0..4).all(|k| equal(x+k,y+k)));
            if let Some(pair) = candidates.next() {
                if candidates.next().is_none() { next = Some(pair); }
                break;
            }
        }
        let Some(pair) = next else { break };
        (i,j) = pair;
    }
    result
}

/// Pair a BPC code block with its recovered procedure. Keep linker operands
/// in OMF: TPP code uses unit-local entry indices and unassigned offsets.
pub(super) fn collect(
    image: &Image, main: &super::Main, id: i64, text: &str, tpp: &[u8], out: &mut Blocks,
    report: &mut String,
) -> Option<usize> {
    use crate::tpu_layout::{read_code_blocks, read_layout, TpuVersion};
    let layout = read_layout(tpp, TpuVersion::Tp70).ok()?;
    if layout.header["browser_size"] != 0 { return None; }
    let segment = image.segments.get(&id)?;
    let code = &segment.code;
    let skip = if id == image.cs { main.range.clone() } else { 0..0 };
    let routines = super::routines::discover(code, &segment.targets, &segment.relocs, skip, image.ds);
    let ends: BTreeMap<_,_> = routines.iter().map(|r| (r.start as usize, r.end as usize)).collect();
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
        if hex.len() == 4 { pending.push(usize::from_str_radix(hex,16).ok()?); }
    }
    if !pending.is_empty() || entries.len() != blocks.len() { return None; }
    let mut base = 0;
    let mut count = 0;
    for (b, at) in blocks.iter().zip(entries) {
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
            for (i, &keep) in valid[offset..].iter().enumerate() {
                if keep { out.insert((id,at+i), start+offset+i); }
            }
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
    Some(count)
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
    for line in lines { writeln!(out, "{line}").unwrap(); }
    Some(out)
}
