//! BPC /CP verification and a flat, relocatable NE assembly listing for
//! layouts that the Pascal compiler does not reproduce.
use super::{image, Image};
use crate::bundle_render::BundleFiles;
use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::fmt::Write;
use std::path::Path;

fn word(b: &[u8], n: usize) -> usize {
    u16::from_le_bytes([b[n], b[n + 1]]) as usize
}

fn data(out: &mut String, bytes: &[u8]) {
    for row in bytes.chunks(16) {
        out.push_str("    db ");
        for (i, b) in row.iter().enumerate() {
            if i != 0 { out.push(','); }
            write!(out, "0x{b:02x}").unwrap();
        }
        out.push('\n');
    }
}

fn instruction(out: &mut String, i: &crate::s6::MInsn, id: usize, labels: &BTreeSet<i64>) {
    if let Some(mut text) = super::encoding::instruction(i) {
        if let Some(target) = i.branch_target.filter(|t| labels.contains(t)) {
            if let Some(at) = text.find("$+") {
                text.truncate(at);
                write!(text, "P{id:04X}_{target:04X}").unwrap();
            }
        }
        writeln!(out, "    {text}").unwrap();
    } else {
        data(out, i.encoded());
        if i.id != 0 {
            out.pop();
            writeln!(out, " ; {}", i.text()).unwrap();
        }
    }
}

fn segment(id: usize, code: &[u8], records: &[u8], image: &Image, main: Option<&super::Main>) -> Result<String, String> {
    let s = &image.segments[&(id as i64)];
    let mut out = format!("; Logical segment {id:04X}\n");
    // Reconstruct chain words from symbolic sites. The fixup table
    // references the first site; subsequent links live in the segment.
    let mut sites = std::collections::BTreeMap::new();
    for (n, r) in records.chunks_exact(8).enumerate() {
        let mut at = word(r, 2);
        while at != 0xffff {
            if at + 2 > code.len() || sites.insert(at, n).is_some() {
                return Err("invalid NE fixup chain".into());
            }
            if r[1] & 4 != 0 { break; }
            at = word(code, at);
        }
    }
    let mut offset = 0;
    let mut addresses = s.targets.clone();
    let mut insns = Vec::new();
    if !s.data {
        let mut spans = Vec::new();
        if let Some(main) = main.filter(|m| m.system != id as i64) {
            let skip = if image.cs == id as i64 { main.range.clone() } else { 0..0 };
            if !skip.is_empty() { spans.push((skip.start, skip.end)); }
            spans.extend(super::routines::discover(&s.code, &s.targets, &s.relocs, skip, image.ds)
                .into_iter().map(|r| (r.start, r.end)));
            spans.sort_unstable();
        }
        if spans.is_empty() { spans.push((0, code.len() as i64)); }
        // Restart at every routine. Literal pools and vector data must
        // never change the instruction boundaries of following code.
        for (start, end) in spans {
            addresses.insert(start);
            insns.extend(crate::s6::disassemble_rs(&code[start as usize..end as usize], start, &s.relocs));
        }
        addresses.extend(insns.iter().filter_map(|i| i.branch_target)
            .filter(|&t| (0..code.len() as i64).contains(&t)));
    }
    let mut insns = insns.into_iter().peekable();
    let mut labels = addresses.iter().map(|&at| at as usize).peekable();
    while offset < code.len() {
        while let Some(&at) = labels.peek().filter(|&&at| at <= offset) {
            if at == offset {
                writeln!(out, "\nP{id:04X}_{at:04X}:").unwrap();
            } else {
                writeln!(out, "P{id:04X}_{at:04X} equ $-{}", offset - at).unwrap();
            }
            labels.next();
        }
        while insns.peek().is_some_and(|i| i.addr < offset as i64) { insns.next(); }
        let far_call = insns.peek().is_some_and(|i| i.addr == offset as i64 && i.raw.first() == Some(&0x9a))
            && sites.get(&(offset + 1)).is_some_and(|&n| records[n * 8] == 3);
        if far_call { offset += 1; }
        if let Some(&n) = sites.get(&offset) {
            let r = &records[n * 8..];
            let next = word(code, offset);
            let link = if r[1] & 4 != 0 || next == 0xffff { format!("0x{next:04x}") } else { format!("F{id}_{next}-S{id}") };
            let (target, off) = (word(r, 4), word(r, 6));
            let name = match r[1] & 3 {
                1 => image.imports.get(&(0x8000 | target as i64, off as i64)).cloned().unwrap_or_default(),
                2 => format!("import {target}, name at {off:04X}"),
                _ => format!("segment {target}:{off:04X}"),
            };
            if far_call {
                writeln!(out, "F{id}_{offset} equ $+1\n    call 0x{:04x}:{link} ; {name}", word(code, offset+2)).unwrap();
                offset += 4;
                continue;
            }
            writeln!(out, "F{id}_{offset}: dw {link} ; {name}").unwrap();
            offset += 2;
            if r[0] == 3 {
                writeln!(out, "    dw 0x{:04x} ; far pointer selector", word(code, offset)).unwrap();
                offset += 2;
            }
        } else {
            let stop = sites.range(offset..).next().map_or(code.len(), |(&at, _)| at);
            if let Some(i) = insns.peek().filter(|i| i.addr == offset as i64 && i.end() as usize <= stop) {
                instruction(&mut out, i, id, &addresses);
                offset = i.end() as usize;
            } else {
                let end = insns.peek().map_or(stop, |i| {
                    if i.addr as usize > offset { (i.addr as usize).min(stop) } else { stop }
                });
                data(&mut out, &code[offset..end]);
                offset = end;
            }
        }
    }
    Ok(out)
}

fn padding(out: &mut String, raw: &[u8], from: usize, to: usize, align: usize) -> Result<(), String> {
    let gap = raw.get(from..to).ok_or("overlapping NE file regions")?;
    if to == from.next_multiple_of(align) && gap.iter().all(|&b| b == 0) {
        writeln!(out, "align {align}, db 0").unwrap();
    } else {
        data(out, gap);
    }
    Ok(())
}

/// Regenerate the segment directory, physical alignment, chain pointers,
/// fixup counts and records. Preserve the DOS loader as a separate object.
fn assembly(raw: &[u8], image: &Image) -> Result<IndexMap<String, Vec<u8>>, String> {
    let h = image::header(raw).ok_or("missing NE header")?;
    let base = raw.len() - h.len();
    let align = 1usize << word(h, 50);
    let mut files = IndexMap::new();
    let main = super::main_block(image).ok();
    files.insert("LOADER.BIN".into(), raw[..base].to_vec());
    let mut out = String::from("; nasm -f bin REBUILD.ASM -o RESULT.EXE\nbits 16\norg 0\nincbin \"LOADER.BIN\"\nNEHeader:\n");
    let (header, mut pos) = super::directory::header(raw, image)?;
    out.push_str(&header);
    let mut order = Vec::new();
    for ((&id, s), row) in image.segments.iter().zip(h[word(h, 34)..].chunks_exact(8)) {
        let at = word(row, 0) * align;
        let flags = word(row, 4);
        if at != 0 {
            order.push((at, id as usize, s, flags));
        }
    }
    order.sort_by_key(|r| r.0);
    for (at, id, s, flags) in order {
        padding(&mut out, raw, pos, at, align)?;
        let name = format!("SEG{id:04X}.INC");
        writeln!(out, "S{id}:\n%include \"{name}\"\nEnd{id}:").unwrap();
        pos = at + s.code.len();
        let code = &raw[at..pos];
        let mut records = &[][..];
        if flags & 0x100 != 0 {
            let count = word(raw, pos);
            records = &raw[pos + 2..pos + 2 + count * 8];
            pos += 2 + records.len();
            writeln!(out, "    dw (FixEnd{id}-Fix{id})/8\nFix{id}:").unwrap();
            for r in records.chunks_exact(8) {
                let source = word(r, 2);
                if source == 0xffff { return Err("missing NE fixup site".into()); }
                let (target, off) = (word(r, 4), word(r, 6));
                let value = if r[1] == 0 && image.segments.get(&(target as i64))
                    .is_some_and(|s| off < s.code.len() && s.targets.contains(&(off as i64)))
                {
                    format!("P{target:04X}_{off:04X}-S{target}")
                } else { format!("0x{off:04x}") };
                writeln!(out, "    dw 0x{:04x}, F{id}_{source}-S{id}, {target}, {value}", word(r, 0)).unwrap();
            }
            writeln!(out, "FixEnd{id}:").unwrap();
        }
        files.insert(name, segment(id, code, records, image, main.as_ref())?.into_bytes());
    }
    padding(&mut out, raw, pos, raw.len(), align)?;
    files.insert("REBUILD.ASM".into(), out.into_bytes());
    Ok(files)
}

pub fn rebuild(
    root: &Path, raw: &[u8], files: &mut BundleFiles, verify: bool, progress: &mut dyn FnMut(&str),
) -> Result<Option<Vec<u8>>, String> {
    let image = image::parse(raw)?;
    if verify {
        let sources: IndexMap<_, _> = files.sources.iter().filter_map(|(name, src)| {
            Some((name.strip_suffix(".PAS")?.to_owned(), src.clone()))
        }).collect();
        if let Some(main) = sources.keys().last() {
            let units = super::main_block(&image).ok().and_then(|m| super::linked::candidate(&image, &m, main));
            for candidate in units.iter().chain([&sources]) {
                for version in crate::config::active().toolchains {
                    if !matches!(version, "7.0" | "7.01") { continue; }
                    progress(&format!("NE: verifying Pascal with BPC {version} /CP"));
                    match crate::emu::compile_protected(root, version, main, candidate) {
                        Ok(bytes) if bytes == raw => {
                            if candidate != &sources {
                                for (name, src) in candidate {
                                    files.sources.insert(format!("{name}.PAS"), src.clone());
                                }
                            }
                            let batch = format!("@echo off\r\nrem BPC {version}\r\nbpc /cp /m {main}.pas\r\n");
                            files.binaries.insert("BUILD.BAT".into(), batch.into_bytes());
                            return Ok(Some(bytes));
                        }
                        Ok(_) => progress("NE: BPC output differs"),
                        Err(err) => progress(&format!("NE: {err}")),
                    }
                }
            }
        }
    }
    let inputs = assembly(raw, &image)?;
    let result = verify.then(|| crate::emu::assemble_ne(root, &inputs));
    files.binaries.extend(inputs);
    match result {
        Some(Err(crate::emu::CompileError::Io(e))) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        other => other.transpose().map_err(|e| format!("NE assembly verification: {e}")),
    }
}
