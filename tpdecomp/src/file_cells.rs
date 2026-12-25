//! The file records and transfer buffers among the main program's own
//! variables, when no bundle data model declares them.
//!
//! An untyped or typed file is a 128-byte record. A typed file differs only
//! in its declaration: `Reset(F)` and `Rewrite(F)` push the size of its
//! component, which TPC takes from `file of T`, and `Read(F, V)` and
//! `Write(F, V)` pass the address of a variable of type `T`.

use std::collections::{HashMap, HashSet};

use crate::data_layout::DataItem;
use crate::s6::MInsn;
use crate::x86_ids::X86_INS_LCALL;

/// The type and size of a component variable of a typed file.
fn component(kind: &str) -> Option<(&'static str, i64)> {
    Some(match kind {
        "integer" => ("Integer", 2),
        "word" => ("Word", 2),
        "byte" => ("Byte", 1),
        "shortint" => ("ShortInt", 1),
        _ => return None,
    })
}

/// The file and the component address of each `Read(F, V)` or `Write(F, V)`
/// of a typed file in `body`.
fn typed_transfers<'a>(
    body: &'a [MInsn], helpers: &'a HashMap<i64, String>,
) -> impl Iterator<Item = (i64, i64)> + 'a {
    (0..body.len()).filter_map(move |pos| {
        let (file, _) = crate::m1::text_file_arm(body, pos as i64).filter(|(file, _)| *file >= 0)?;
        let [load, segment, offset, call] = body.get(pos + 3..pos + 7)? else { return None };
        let &[0xBF, low, high] = load.raw.as_slice() else { return None };
        if segment.raw != [0x1E] || offset.raw != [0x57] || load.reloc || call.id != X86_INS_LCALL {
            return None;
        }
        let name = helpers.get(&call.far_call?.1)?;
        matches!(name.as_str(), "file_read_typed" | "file_write_typed")
            .then(|| (file, i64::from(u16::from_le_bytes([low, high]))))
    })
}

/// The files that `Assign` of an untyped or typed file names: the first of
/// its two far pointers, the second being the name.
fn assigned_files(body: &[MInsn], system: i64, helpers: &HashMap<i64, String>) -> HashSet<i64> {
    body.iter().enumerate().filter_map(|(at, call)| {
        let (segment, offset) = call.far_call.filter(|_| call.id == X86_INS_LCALL)?;
        if segment != system || helpers.get(&offset)? != "file_assign_untyped" {
            return None;
        }
        let pos = at.checked_sub(6)?;
        let (file, length) = crate::m1::text_file_arm(body, pos as i64).filter(|(file, _)| *file >= 0)?;
        (length == 3).then_some(file)
    }).collect()
}

/// Carve the short strings that `ReadLn(F, S)` fills: `{$G+}` pushes their
/// capacity with `push imm8`, which the layout scan does not read.
pub(crate) fn carve_read_strings(
    items: Vec<DataItem>, body: &[MInsn], helpers: &HashMap<i64, String>,
) -> Vec<DataItem> {
    let mut capacities = indexmap::IndexMap::new();
    for window in body.windows(5) {
        let [load, segment, offset, push, call] = window else { continue };
        let (&[0xBF, low, high], &[0x6A, capacity]) = (load.raw.as_slice(), push.raw.as_slice()) else { continue };
        if segment.raw != [0x1E] || offset.raw != [0x57] || load.reloc || call.id != X86_INS_LCALL
            || call.far_call.and_then(|(_, target)| helpers.get(&target)).is_none_or(|name| name != "text_read_str")
            || !(1..0x80).contains(&capacity)
        {
            continue;
        }
        let at = i64::from(u16::from_le_bytes([low, high]));
        let end = at + i64::from(capacity) + 1;
        // Only a gap of the program can hold the string.
        if items.iter().any(|item| item.1 < end && at < item.1 + item.2 && item.0 != "filler") {
            continue;
        }
        capacities.insert(at, i64::from(capacity));
    }
    if capacities.is_empty() {
        return items;
    }
    let cuts: Vec<_> = capacities.iter().map(|(&at, &capacity)| (at, capacity + 1)).collect();
    let mut carved = Vec::new();
    for (kind, offset, size) in items {
        let end = offset + size;
        let inside: Vec<_> = cuts.iter().filter(|&&(at, width)| kind == "filler" && offset <= at && at + width <= end).collect();
        if inside.is_empty() {
            carved.push((kind, offset, size));
            continue;
        }
        let mut cursor = offset;
        for &&(at, width) in &inside {
            if cursor < at {
                carved.push(("filler".into(), cursor, at - cursor));
            }
            carved.push(("string".into(), at, width));
            cursor = at + width;
        }
        if cursor < end {
            carved.push(("filler".into(), cursor, end - cursor));
        }
    }
    carved
}

/// Carve the files and buffers that the file helpers of `body` use.
pub(crate) fn carve_main_files(
    items: Vec<DataItem>, body: &[MInsn], system: i64, helpers: &HashMap<i64, String>,
) -> Vec<DataItem> {
    let untyped = assigned_files(body, system, helpers);
    if untyped.is_empty() {
        return items;
    }
    let (buffers, pointers) = crate::s2::sweep_buf_offsets([body], helpers);
    let mut items = crate::data_layout::carve_io_cells(items, &HashSet::new(), &untyped, &pointers, &buffers);
    // A typed file: all its components have one type, of the size that
    // its Reset and Rewrite push.
    let sizes = crate::s2::block_recsize_span(body, helpers);
    let mut components: HashMap<i64, HashSet<(&str, i64)>> = HashMap::new();
    for (file, address) in typed_transfers(body, helpers) {
        let kind = items.iter().find(|item| item.1 == address).and_then(|item| {
            component(&item.0).filter(|&(_, size)| size == item.2)
        });
        // An unknown component keeps the file untyped.
        components.entry(file).or_default().insert(kind.unwrap_or(("", 0)));
    }
    for (file, kinds) in components {
        let [(name, size)] = kinds.into_iter().collect::<Vec<_>>()[..] else { continue };
        if name.is_empty() || sizes.get(&crate::s2::block_file_key(file)) != Some(&size) {
            continue;
        }
        if let Some(item) = items.iter_mut().find(|item| item.1 == file && item.0 == "file") {
            item.0 = format!("typed:{name}");
        }
    }
    // BlockRead and BlockWrite return the count they moved in a Word.
    for pos in 0..body.len() as i64 {
        let Some(hit) = crate::s1a::block_transfer_call(body, pos, helpers) else { continue };
        let (Some("global"), Some(target)) = (hit.5, hit.6) else { continue };
        if let Some(item) = items.iter_mut().find(|item| item.1 == target && item.0 == "integer" && item.2 == 2) {
            item.0 = "word".into();
        }
    }
    items
}
