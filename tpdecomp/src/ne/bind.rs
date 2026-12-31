//! Preserve BPC's own compiled units and references. The placement plan
//! contains offsets into the compiler output, never application code bytes.
use super::{data, native::Part, source, Image, Main};
use crate::tpu_layout::{read_code_blocks, read_layout, TpuVersion};
use indexmap::IndexMap;
use std::collections::BTreeMap;
use std::fmt::Write;

pub(super) fn prepare(
    image: &Image, main: &Main, parts: &[Part], sources: &mut IndexMap<String, String>,
    units: &IndexMap<String, Vec<u8>>,
) -> Option<(String, String, usize, usize)> {
    let mut plan = String::new();
    let mut report = String::from("segment\tentry\tblock\toriginal_size\tcompiled_size\tbefore_fixups\taligned_bytes_with_pool\n");
    let mut count = 0;
    let mut size = 0;
    let mut anchors = data::recover(image, main.system)?.anchors.into_iter().peekable();
    for part in parts {
        let name = part.name();
        let text = sources.get_mut(&name)?;
        let tpp = units.get(&name)?;
        let mut selected = source::Blocks::new();
        let (matches, entries) = source::collect(image, main, part.id, text, tpp, &mut selected, &mut report)?;
        count += matches;
        let layout = read_layout(tpp, TpuVersion::Tp70).ok()?;
        let blocks = read_code_blocks(tpp, &layout).ok()?;
        let mut records = BTreeMap::new();
        let mut base = 0;
        let mut starts = Vec::new();
        for b in &blocks {
            starts.push(base);
            for r in &b.relocs {
                records.insert(base+r.offset as usize, (records.len(),r));
            }
            base += b.code.len();
        }
        let segment = image.segments.get(&part.id)?;
        let code = segment.code.get(part.start..part.end)?;
        let mut offsets = (part.start..part.end).map(|pos| selected.get(&(part.id,pos)).copied()).collect::<Vec<_>>();
        let mut pools = BTreeMap::new();
        let mut extra = String::new();
        let mut extra_size = 0;
        let mut next_record = records.len();
        let mut relocs = Vec::new();
        let mut at = 0;
        while at < code.len() {
            let site = part.start+at;
            let fix = segment.fixups.get(&site);
            let record = offsets[at].and_then(|src| records.get(&src).copied());
            if let Some(f) = fix {
                let width = if f.kind == 3 { 4 } else { 2 };
                let span = offsets.get_mut(at..at+width)?;
                if let Some((index,_)) = record.filter(|(_,r)| matches!((f.kind,r.rtype),
                    (3,0x30) | (2,0x20 | 0xa0) | (5,0x10))) {
                    relocs.push((index,at));
                } else {
                    let symbol = if let Some(import) = image.imports.get(&(f.target,f.offset)) {
                        import.clone()
                    } else if f.target == main.system {
                        format!("SysEntry{:04X}",f.offset)
                    } else { super::procedure(f.target,f.offset) };
                    let op = match f.kind { 3 => "call", 2 => "dw seg", 5 => "dw offset", _ => return None };
                    writeln!(extra,"    {op} {symbol}  {{ {site:04X} }}").unwrap();
                    if f.kind == 3 { extra_size += 1; }
                    for (i,pos) in span.iter_mut().enumerate() { *pos = Some(base+extra_size+i); }
                    extra_size += width;
                    relocs.push((next_record,at));
                    next_record += 1;
                }
                at += width;
                continue;
            }
            if let Some((index,r)) = record {
                let value = u16::from_le_bytes(code.get(at..at+2)?.try_into().ok()?);
                match r.rtype {
                    // A code constant is relative to the start of its
                    // original block, before the procedure's entry point.
                    // Require that the compiler supplied the literal there.
                    0x50 if r.rblock % 8 == 0 && starts.get((r.rblock / 8) as usize)
                        .is_some_and(|&start| selected.get(&(part.id,value as usize))
                            == Some(&(start + r.roffset as usize))) => {
                        pools.insert(at, value.checked_sub(r.roffset as u16)?);
                        relocs.push((index+16384,at));
                    }
                    0x90 if r.roffset as u16 == value && anchors.peek().is_some() => {
                        let (symbol,addr) = anchors.next()?;
                        writeln!(extra,"    dw offset {symbol} + ${:04X}  {{ DS:{value:04X} }}",value.wrapping_sub(addr)).unwrap();
                        offsets[at] = Some(base+extra_size);
                        offsets[at+1] = Some(base+extra_size+1);
                        extra_size += 2;
                        relocs.push((next_record,at));
                        next_record += 1;
                    }
                    0x90 if r.roffset as u16 == value => relocs.push((index+8192,at)),
                    0x00 | 0x10 => relocs.push((index,at)),
                    _ => {
                        writeln!(extra,"    dw ${value:04X}  {{ {site:04X} }}").unwrap();
                        offsets[at] = Some(base+extra_size);
                        offsets[at+1] = Some(base+extra_size+1);
                        extra_size += 2;
                    }
                }
                at += 2;
                continue;
            }
            if offsets[at].is_some() { at += 1; continue; }
            write!(extra,"    db ").unwrap();
            let start = at;
            while at < code.len() && offsets[at].is_none() && at-start < 16
                && !segment.fixups.contains_key(&(part.start+at))
            {
                if at != start { extra.push(','); }
                write!(extra,"${:02X}",code[at]).unwrap();
                offsets[at] = Some(base+extra_size);
                extra_size += 1;
                at += 1;
            }
            writeln!(extra,"  {{ {site:04X} }}").unwrap();
        }
        if !extra.is_empty() {
            text.truncate(text.strip_suffix("end.\n")?.len());
            writeln!(text,"\n{{ Encodings and literal data outside matching compiler ranges. }}\n\
                procedure LinkFragments; assembler;\nasm\n{extra}end;\nend.").unwrap();
        }
        writeln!(plan,"{name}\n{} {} {} {} {}",code.len(),part.init.map_or(-1,|i| (i-part.start) as i64),
            entries.len(),base,extra_size).unwrap();
        for entry in entries { writeln!(plan,"{}",entry.checked_sub(part.start)?).unwrap(); }
        let mut at = 0;
        while at < offsets.len() {
            let src = offsets[at]?;
            let start = at;
            while at < offsets.len() && offsets[at] == Some(src+at-start) { at += 1; }
            if src < base { size += at-start; }
            writeln!(plan,"{src} {start} {}",at-start).unwrap();
        }
        writeln!(plan,"0 0 0\n{}",relocs.len()).unwrap();
        for (index,site) in relocs {
            writeln!(plan,"{index} {site}").unwrap();
            if let Some(start) = pools.get(&site) { writeln!(plan,"{start}").unwrap(); }
        }
    }
    if anchors.next().is_some() { return None; }
    Some((plan,report,count,size))
}
