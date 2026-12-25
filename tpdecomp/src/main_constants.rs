//! Initialized program data before System. TPC keeps a whole typed
//! constant section when a statement names one of its members (DROP,
//! NOREF and STR in probes/py/tconst_probe.py).
use crate::mz::Mz;
use crate::s1a::{self, MoveBufTarget};
use crate::s1b::SpanCtx;
use crate::s6::MInsn;
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Copy, PartialEq)]
enum Cell {
    Word,
    String,
    Buffer(usize),
}

/// Require live operands for every member, with the size of each string
/// bounded by its successor. Refuse overlaps, relocations and unknown gaps.
pub(crate) fn bind(
    ctx: &mut SpanCtx, body: &[MInsn], image: &Mz, paragraph: i64, helpers: &HashMap<i64, String>,
    items: &mut Vec<crate::data_layout::DataItem>,
) -> Option<Vec<String>> {
    let end = usize::try_from(crate::bundle_data::system_data_range(image, paragraph)?.start).ok()?;
    if end <= 2 || !crate::system_recovery::data_pointers(image, paragraph).is_empty() {
        return None;
    }
    // The provisional variable layout starts at the ordinary System
    // base. Typed constants shift it by exactly their initialized size,
    // even when no assembly call needs a recovered System unit.
    let shift = i64::try_from(end - 2).ok()?;
    let (kind, start, size) = items.first()?;
    if kind != "filler" || !matches!(*start, 0x50 | 0x52) || *size < shift {
        return None;
    }
    let base = usize::try_from(paragraph * 16).ok()?;
    let prefix = image.image.get(base..base + end)?;
    if !prefix.starts_with(&[0, 0]) { return None; }
    let mut cells = BTreeMap::new();
    for (pos, ins) in body.iter().enumerate() {
        if ins.reloc { continue; }
        let (offset, cell) = match ins.raw.as_slice() {
            &[0xff, 6, a, b] => (u16::from_le_bytes([a, b]) as usize, Cell::Word),
            &[0xbf, a, b] => {
                let code = &body[pos..];
                if code.len() < 4 || code[1].raw != [0x1e] || code[2].raw != [0x57] { continue; }
                if ctx.system_call(&code[3], "str_append") {
                    (u16::from_le_bytes([a, b]) as usize, Cell::String)
                } else if let Some((_, _, "global", MoveBufTarget::Addr(dst), size, len)) =
                    s1a::move_call(body, pos as i64, helpers)
                {
                    let call = code.iter().take_while(|i| i.addr < ins.addr + len).last()?;
                    if !ctx.system_call(call, "move") { continue; }
                    (usize::try_from(dst).ok()?, Cell::Buffer(usize::try_from(size).ok()?))
                } else { continue; }
            }
            _ => continue,
        };
        if (2..end).contains(&offset) && (offset % 2 != 0
            || cells.insert(offset, cell).is_some_and(|prior| prior != cell)) {
            return None;
        }
    }
    if cells.first_key_value()?.0 != &2 { return None; }
    let mut declarations = vec!["const".to_string()];
    let mut members = cells.iter().peekable();
    while let Some((&at, cell)) = members.next() {
        let stop = members.peek().map_or(end, |(&next, _)| next);
        let bytes = &prefix[at..stop];
        let value = match *cell {
            Cell::Word => format!("Word = {}", u16::from_le_bytes(bytes.try_into().ok()?)),
            Cell::String => {
                let len = bytes[0] as usize;
                let capacity = bytes.len() - 1;
                if !(1..=255).contains(&capacity) || bytes.get(1 + len..)?.iter().any(|&b| b != 0) {
                    return None;
                }
                let text = crate::s1b_help::pas_string_literal(&bytes[1..1 + len]);
                format!("string[{capacity}] = {text}")
            }
            Cell::Buffer(size) if size == bytes.len() => {
                let values = bytes.iter().map(u8::to_string).collect::<Vec<_>>().join(", ");
                format!("array[0..{}] of Byte = ({values})", size - 1)
            }
            _ => return None,
        };
        let line = format!("  C{at:04X}: {value};");
        if line.len() > crate::s1b::STATEMENT_CAP || ctx.variables.contains_key(&(at as i64))
            || ctx.arrays.contains_key(&(at as i64)) {
            return None;
        }
        declarations.push(line);
    }
    if *size == shift {
        items.remove(0);
    } else {
        items[0].1 += shift;
        items[0].2 -= shift;
    }
    for (&at, cell) in &cells {
        let name = format!("C{at:04X}");
        let address = at as i64;
        match *cell {
            Cell::Buffer(size) => { ctx.arrays.insert(address, (name, size as i64)); }
            Cell::Word => { ctx.variables.insert(address, (name, "word".into())); }
            Cell::String => {
                let stop = cells.range(at + 1..).next().map_or(end, |(&next, _)| next);
                ctx.string_caps.insert(address, (stop - at - 1) as i64);
                ctx.variables.insert(address, (name, "string".into()));
            }
        }
    }
    Some(declarations)
}
