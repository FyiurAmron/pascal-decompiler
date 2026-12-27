//! Storage-only type choices for unreferenced reconstructed gaps.
//!
//! Twin of `data_layout.py` (that file is deleted; this is
//! the only copy).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::LazyLock;

use indexmap::IndexMap;

static UNUSED_BYTE_IS_SHORTINT: AtomicU8 = AtomicU8::new(1);

fn gap_scalar(size: i64) -> Option<&'static str> {
    match size {
        1 => Some(if UNUSED_BYTE_IS_SHORTINT.load(Ordering::Relaxed) == 1 {
            "ShortInt"
        } else {
            "Byte"
        }),
        2 => Some("Integer"),
        4 => Some("LongInt"),
        6 => Some("Real"),
        8 => Some("Double"),
        10 => Some("Extended"),
        _ => None,
    }
}

fn typed_scalar(kind: &str) -> Option<&'static str> {
    match kind {
        "word" => Some("Word"),
        "integer" => Some("Integer"),
        "longint" => Some("LongInt"),
        _ => None,
    }
}

/// Choose the mode scalar type for each size present in `items`.
pub fn gap_filler_types(
    items: Vec<(String, i64, i64)>,
) -> IndexMap<i64, String> {
    let mut counts: IndexMap<i64, HashMap<String, i64>> = IndexMap::new();
    for (kind, _, size) in items.iter() {
        if let Some(name) = typed_scalar(kind) {
            *counts.entry(*size).or_default().entry(name.to_string()).or_insert(0) += 1;
        }
    }
    let mut out = IndexMap::new();
    for (size, by_type) in counts.iter() {
        let count = by_type.values().max().copied().unwrap_or(0);
        let mut tied: Vec<&String> =
            by_type.iter().filter(|(_, a)| **a == count).map(|(n, _)| n).collect();
        tied.sort();
        let default = gap_scalar(*size);
        let pick = match default {
            Some(d) if tied.iter().any(|t| t.as_str() == d) => d.to_string(),
            _ => tied[0].clone(),
        };
        out.insert(*size, pick);
    }
    out
}

/// Choose the most common known scalar type of `size` bytes.
pub fn gap_filler_type(
    size: i64,
    items: Vec<(String, i64, i64)>,
) -> Option<String> {
    if size == 1 {
        return gap_scalar(1).map(|s| s.to_string());
    }
    let table = gap_filler_types(items);
    match table.get(&size) {
        Some(name) => Some(name.clone()),
        None => gap_scalar(size).map(|s| s.to_string()),
    }
}

/// TPC 7.x global alignment for one declared item, or None.
pub fn item_alignment(kind: &str, size: i64) -> Option<i64> {
    if kind == "byte" || kind == "shortint" {
        return Some(1);
    }
    if kind == "bytes" || kind == "shbytes" {
        return Some(if size == 1 { 1 } else { 2 });
    }
    if matches!(
        kind,
        "word" | "integer" | "longint" | "real" | "string" | "text" | "pointer" | "pad"
    ) {
        return Some(2);
    }
    None
}

/// Offsets of filler items that are exactly TPC alignment padding.
pub fn padding_filler_offsets(
    items: Vec<(String, i64, i64)>,
    skip: HashSet<i64>,
) -> HashSet<i64> {
    let mut out = HashSet::new();
    if items.len() < 3 {
        return out;
    }
    for i in 1..items.len() - 1 {
        let (kind, off, size) = &items[i];
        if kind != "filler" || skip.contains(off) {
            continue;
        }
        let (pkind, poff, psize) = &items[i - 1];
        let (nkind, noff, nsize) = &items[i + 1];
        if pkind == "filler" || nkind == "filler" {
            continue;
        }
        if skip.contains(poff) || skip.contains(noff) {
            continue;
        }
        if poff + psize != *off || off + size != *noff {
            continue;
        }
        if let Some(align) = item_alignment(nkind, *nsize) {
            if (-*off).rem_euclid(align) == *size {
                out.insert(*off);
            }
        }
    }
    out
}

/// Remove declarations for the alignment bytes TPC recreates itself.
pub fn drop_filler_lines(text: &str, offsets: &HashSet<i64>) -> String {
    static FILLER: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"^\s*F([0-9A-F]+):").unwrap()
    });
    if offsets.is_empty() {
        return text.to_owned();
    }
    text.split_inclusive('\n').filter(|line| {
        !FILLER.captures(line).and_then(|capture| i64::from_str_radix(&capture[1], 16).ok())
            .is_some_and(|offset| offsets.contains(&offset))
    }).collect()
}

/// A BASM block can pin padding bytes. Drop them only for all-Pascal source.
pub fn drop_padding_from_sources(
    sources: &mut IndexMap<String, String>, offsets: &HashSet<i64>, enabled: bool,
) {
    if enabled && !offsets.is_empty() && sources.values().all(|text| crate::reindent::code_ratio(text).1 == 0) {
        for source in sources.values_mut() {
            *source = drop_filler_lines(source, offsets);
        }
    }
}

/// Choose the one-byte filler spelling process-wide.
pub fn set_unused_byte_type(kind: &str) -> Result<(), &'static str> {
    let value = kind.trim().to_lowercase();
    if value != "shortint" && value != "byte" {
        return Err(
            "unused byte type must be 'shortint' (ShortInt) or 'byte' (Byte)",
        );
    }
    UNUSED_BYTE_IS_SHORTINT
        .store(if value == "shortint" { 1 } else { 0 }, Ordering::Relaxed);
    Ok(())
}

#[cfg(feature = "python")]
pub mod bridge {
    use pyo3::prelude::*;

    /// `data_layout.item_alignment` twin.
    ///
    /// TPC 7.x global alignment for one item.
    #[pyfunction(name = "item_alignment")]
    fn item_alignment_twin(
        py: Python<'_>,
        kind: &Bound<'_, PyAny>,
        size: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let none = py.None().into_bound(py).into_any();
        if kind.eq("byte")? || kind.eq("shortint")? {
            return Ok(1i64
                .into_pyobject(py)?
                .into_any()
                .unbind());
        }
        if kind.eq("bytes")? || kind.eq("shbytes")? {
            let one = size.eq(1)?;
            return Ok((if one { 1i64 } else { 2i64 })
                .into_pyobject(py)?
                .into_any()
                .unbind());
        }
        if kind.eq("word")?
            || kind.eq("integer")?
            || kind.eq("longint")?
            || kind.eq("string")?
            || kind.eq("text")?
            || kind.eq("pointer")?
            || kind.eq("pad")?
        {
            return Ok(2i64
                .into_pyobject(py)?
                .into_any()
                .unbind());
        }
        Ok(none.unbind())
    }


    #[pyfunction]
    #[pyo3(signature = (size, items=None))]
    fn gap_filler_type(
        size: i64,
        items: Option<Vec<(String, i64, i64)>>,
    ) -> Option<String> {
        super::gap_filler_type(size, items.unwrap_or_default())
    }

    #[pyfunction]
    fn gap_filler_types(
        items: Vec<(String, i64, i64)>,
    ) -> indexmap::IndexMap<i64, String> {
        super::gap_filler_types(items)
    }

    #[pyfunction]
    #[pyo3(signature = (items, skip=None))]
    fn padding_filler_offsets(
        items: Vec<(String, i64, i64)>,
        skip: Option<std::collections::HashSet<i64>>,
    ) -> std::collections::HashSet<i64> {
        super::padding_filler_offsets(items, skip.unwrap_or_default())
    }

    #[pyfunction]
    fn set_unused_byte_type(kind: &str) -> PyResult<()> {
        super::set_unused_byte_type(kind).map_err(pyo3::exceptions::PyValueError::new_err)
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(gap_filler_type, m)?)?;
        m.add_function(wrap_pyfunction!(gap_filler_types, m)?)?;
        m.add_function(wrap_pyfunction!(padding_filler_offsets, m)?)?;
        m.add_function(wrap_pyfunction!(set_unused_byte_type, m)?)?;
        m.add_function(wrap_pyfunction!(item_alignment_twin, m)?)?;
        Ok(())
    }
}
/// A declared or not-yet-classified span of the data segment.
pub type DataItem = (String, i64, i64);

/// Keep evidence that can be honored without splitting a declaration.
pub fn scrub_var_evidence<'a>(
    items: &[DataItem], evidence: &IndexMap<i64, &'a str>, reserved: &HashSet<i64>,
) -> IndexMap<i64, &'a str> {
    evidence.iter().filter_map(|(&address, &kind)| {
        let (owner, _, _) = items.iter().find(|(_, offset, size)| (*offset..*offset + *size).contains(&address))?;
        let fits = if kind == "byte" {
            owner == "filler" && !reserved.contains(&address)
        } else {
            address % 2 == 0 && matches!(owner.as_str(), "filler" | "integer" | "word")
        };
        fits.then_some((address, kind))
    }).collect()
}

/// Split exact cells out of filler and upgrade words with signed evidence.
pub fn refine_global_items(
    original: &[DataItem], evidence: &IndexMap<i64, &str>, word_cells: Option<&HashSet<i64>>,
) -> Option<Vec<DataItem>> {
    let mut items = original.to_vec();
    let mut hits = HashMap::<usize, Vec<(i64, &str)>>::new();
    for (&address, &kind) in evidence {
        if !matches!(kind, "byte" | "word" | "integer" | "pointer") {
            return None;
        }
        let index = items.iter().position(|(_, offset, size)| (*offset..*offset + *size).contains(&address))?;
        let (owner, offset, size) = &mut items[index];
        match (owner.as_str(), kind) {
            ("filler", _) => hits.entry(index).or_default().push((address, kind)),
            (_, "byte") | ("integer" | "bytes" | "longint" | "real", _) | ("word", "word") | ("pointer", "pointer") => {}
            ("word", "integer") if address == *offset && *size == 2 => *owner = kind.to_owned(),
            _ => return None,
        }
    }
    let mut refined = Vec::new();
    for (index, item) in items.into_iter().enumerate() {
        let Some(mut cells) = hits.remove(&index) else {
            refined.push(item);
            continue;
        };
        cells.sort_unstable();
        let (_, offset, size) = item;
        let end = offset + size;
        let mut cursor = offset;
        for (address, mut kind) in cells {
            let width = match kind { "byte" => 1, "pointer" => 4, _ => 2 };
            if address < cursor || address + width > end || (width > 1 && address % 2 != 0) {
                if kind == "byte" {
                    continue;
                }
                return None;
            }
            if kind == "word" && word_cells.is_some_and(|cells| !cells.contains(&address)) {
                kind = "integer";
            }
            if address > cursor {
                refined.push(("filler".into(), cursor, address - cursor));
            }
            refined.push((kind.into(), address, width));
            cursor = address + width;
        }
        if cursor < end {
            refined.push(("filler".into(), cursor, end - cursor));
        }
    }
    Some(refined)
}

pub(crate) type KindChanges = (IndexMap<i64, String>, IndexMap<(i64, i64, i64), String>);

/// Select type changes supported by a call site's exact `var` argument type.
pub fn select_kind_votes(
    votes: &[crate::s1b::VsinkVote], items: &[DataItem],
    weights: &HashMap<i64, (i64, i64, i64)>, signed: &HashSet<i64>, unsigned: &HashSet<i64>,
    merged: &HashMap<i64, String>,
) -> KindChanges {
    use crate::s1b::VsinkVote;

    let mut by_offset = IndexMap::<_, HashSet<_>>::new();
    let mut by_slot = IndexMap::<_, HashSet<_>>::new();
    for vote in votes {
        match vote {
            VsinkVote::Var(offset, kind) => {
                by_offset.entry(*offset).or_default().insert(kind.as_str());
            }
            VsinkVote::Slot(segment, target, slot, kind, offset) => {
                by_slot.entry((*segment, *target, *slot)).or_default().insert((kind.as_str(), *offset));
            }
        }
    }
    let layout: HashMap<_, _> = items.iter().map(|(kind, offset, size)| (*offset, (kind.as_str(), *size))).collect();
    let measured_integer = |offset| signed.contains(&offset) || merged.get(&offset).is_some_and(|kind| kind == "integer");
    let scalar = |kind| matches!(kind, "byte" | "shortint" | "word" | "integer");
    let globals = by_offset.into_iter().filter_map(|(offset, kinds)| {
        let (have, width) = *layout.get(&offset)?;
        if kinds.len() != 1 || !scalar(have) {
            return None;
        }
        let kind = kinds.into_iter().next()?;
        if have == kind {
            return None;
        }
        let (signed_byte, unsigned_byte, widened) = weights.get(&offset).copied().unwrap_or_default();
        let allowed = match kind {
            "byte" => width == 1 && signed_byte + widened <= 0,
            "shortint" => width == 1 && unsigned_byte <= 0,
            "word" => width == 2 && !measured_integer(offset),
            "integer" => width == 2 && !unsigned.contains(&offset),
            _ => false,
        };
        allowed.then(|| (offset, kind.to_owned()))
    }).collect();
    let slots = by_slot.into_iter().filter_map(|(key, wants)| {
        (key.0 >= 0 && wants.iter().all(|(kind, _)| *kind == "Integer")
            && wants.iter().any(|(_, offset)| layout.get(offset) == Some(&("integer", 2))
                && measured_integer(*offset)))
            .then(|| (key, "Integer".into()))
    }).collect();
    (globals, slots)
}

fn append_carved(
    carved: &mut Vec<DataItem>, kind: String, offset: i64, end: i64,
    spans: &[(i64, i64)], label: &str,
) {
    let mut cursor = offset;
    for &(base, stop) in spans {
        if cursor < base {
            carved.push((kind.clone(), cursor, base - cursor));
        }
        carved.push((label.to_owned(), base, stop - base));
        cursor = stop;
    }
    if cursor < end {
        carved.push((kind, cursor, end - cursor));
    }
}

pub(crate) fn carve_cells(
    items: Vec<DataItem>, cuts: impl IntoIterator<Item = (i64, i64)>, label: &str,
) -> Vec<DataItem> {
    let mut cuts: Vec<_> = cuts.into_iter().filter(|&(offset, _)| offset % 2 == 0)
        .filter_map(|(offset, width)| Some((offset, offset.checked_add(width)?))).collect();
    cuts.sort_unstable();
    let mut carved = Vec::new();
    for (kind, offset, width) in items {
        let Some(end) = offset.checked_add(width) else {
            carved.push((kind, offset, width));
            continue;
        };
        if !matches!(kind.as_str(), "filler" | "bytes") {
            carved.push((kind, offset, width));
            continue;
        }
        let starts = cuts.partition_point(|&(base, _)| base < offset);
        let spans: Vec<_> = cuts[starts..].iter().copied().take_while(|&(base, _)| base <= end)
            .filter(|&(_, stop)| stop <= end).collect();
        if spans.windows(2).any(|pair| pair[1].0 < pair[0].1) {
            carved.push((kind, offset, width));
            continue;
        }
        append_carved(&mut carved, kind, offset, end, &spans, label);
    }
    carved
}

/// Carve DOS file records and block-transfer buffers in declaration order.
pub fn carve_io_cells(
    items: Vec<DataItem>,
    text_files: &std::collections::HashSet<i64>,
    untyped_files: &std::collections::HashSet<i64>,
    pointers: &std::collections::HashSet<i64>,
    buffers: &indexmap::IndexMap<i64, i64>,
) -> Vec<DataItem> {
    let items = carve_cells(items, text_files.iter().map(|&offset| (offset, 256)), "text");
    let items = carve_cells(items, untyped_files.iter().map(|&offset| (offset, 128)), "file");
    let items = carve_cells(items, pointers.iter().map(|&offset| (offset, 4)), "pointer");
    let cuts = buffers.iter()
        .filter(|&(_, &width)| (2..=65520).contains(&width) && width % 2 == 0)
        .map(|(&offset, &width)| (offset, width));
    carve_cells(items, cuts, "bytes")
}

/// Carve four-byte cells for layout-backed pointers in filler spans.
pub fn carve_pointer_cells(items: Vec<DataItem>, offsets: &[i64]) -> Vec<DataItem> {
    let mut cuts = offsets.to_vec();
    cuts.sort_unstable();
    let mut carved = Vec::new();
    for (kind, offset, width) in items {
        let Some(end) = offset.checked_add(width) else {
            carved.push((kind, offset, width));
            continue;
        };
        let candidates = &cuts[cuts.partition_point(|&base| base < offset)..];
        let candidates = &candidates[..candidates.partition_point(|&base| base < end)];
        if kind != "filler" || candidates.is_empty()
            || candidates.iter().any(|&base| base % 2 != 0 || base.checked_add(4).is_none_or(|stop| stop > end))
            || candidates.windows(2).any(|pair| pair[1] - pair[0] < 4)
        {
            carved.push((kind, offset, width));
            continue;
        }
        let spans: Vec<_> = candidates.iter().map(|&base| (base, base + 4)).collect();
        append_carved(&mut carved, kind, offset, end, &spans, "pointer");
    }
    carved
}

/// Apply known short-string capacities without moving subsequent cells.
pub fn carve_string_cells(
    items: Vec<DataItem>, capacities: &indexmap::IndexMap<i64, i64>,
) -> Vec<DataItem> {
    let mut cuts: Vec<_> = capacities.iter().filter(|&(&offset, _)| offset % 2 == 0)
        .map(|(&offset, &capacity)| (offset, capacity)).collect();
    cuts.sort_unstable();
    let mut carved = Vec::new();
    for (kind, offset, width) in items {
        if kind == "string" && width == 256 {
            if let Some(extent) = capacities.get(&offset).and_then(|cap| cap.checked_add(1))
                .filter(|&extent| extent != 256)
            {
                if let Some(stop) = offset.checked_add(extent) {
                    carved.push((kind, offset, extent));
                    if extent < width {
                        carved.push(("filler".to_owned(), stop, width - extent));
                    }
                    continue;
                }
            }
        }
        let Some(end) = offset.checked_add(width) else {
            carved.push((kind, offset, width));
            continue;
        };
        if !matches!(kind.as_str(), "filler" | "bytes") {
            carved.push((kind, offset, width));
            continue;
        }
        let candidates = &cuts[cuts.partition_point(|&(base, _)| base < offset)..];
        let spans: Option<Vec<_>> = candidates.iter().take_while(|&&(base, _)| base < end)
            .map(|&(base, capacity)| Some((base, base.checked_add(capacity.checked_add(1)?)?)))
            .collect();
        let Some(spans) = spans.filter(|spans| !spans.is_empty()
            && spans.iter().all(|&(_, stop)| stop <= end)
            && spans.windows(2).all(|pair| pair[1].0 >= pair[0].1))
        else {
            carved.push((kind, offset, width));
            continue;
        };
        append_carved(&mut carved, kind, offset, end, &spans, "string");
    }
    carved
}

pub type TableLayout = (i64, i64, String, Option<i64>);
pub type RecordLayout = (i64, i64, Vec<(i64, String, Option<i64>)>);
pub type PointerLayout = IndexMap<i64, (String, Option<i64>)>;

fn hex_name(prefix: char, offset: i64) -> String {
    if offset < 0 {
        format!("{prefix}-{:03X}", offset.unsigned_abs())
    } else {
        format!("{prefix}{offset:04X}")
    }
}

fn field_declaration(kind: &str, capacity: Option<i64>) -> Option<(String, i64)> {
    Some(match kind {
        "byte" => ("Byte".into(), 1),
        "word" => ("Word".into(), 2),
        "integer" => ("Integer".into(), 2),
        "pointer" => ("Pointer".into(), 4),
        "string" => {
            let capacity = capacity?;
            (format!("string[{capacity}]"), capacity.checked_add(1)?)
        }
        _ => return None,
    })
}

/// Emit the pointee declaration for a recovered pointer layout.
pub fn pointer_type_decl(offset: i64, fields: &PointerLayout) -> Option<(String, Vec<String>)> {
    if fields.is_empty() {
        return None;
    }
    let name = hex_name('T', offset);
    if fields.len() == 1 {
        if let Some((kind, Some(capacity))) = fields.get(&0) {
            if kind == "string" {
                let line = format!("  {name} = string[{capacity}];");
                return Some((name, vec![line]));
            }
        }
    }
    let mut fields: Vec<_> = fields.iter().collect();
    fields.sort_by_key(|(&offset, _)| offset);
    let mut lines = vec![format!("  {name} = record")];
    let mut cursor: i64 = 0;
    for (&offset, (kind, capacity)) in fields {
        if offset < cursor || !matches!(kind.as_str(), "byte" | "string") {
            return None;
        }
        let (text, size) = field_declaration(kind, *capacity)?;
        if offset > cursor {
            let name = hex_name('F', cursor);
            let gap = offset.checked_sub(cursor)?;
            if gap == 1 {
                lines.push(format!("    {name}: Byte;"));
            } else {
                lines.push(format!("    {name}: array[0..{}] of Byte;", gap - 1));
            }
        }
        lines.push(format!("    {}: {text};", hex_name('F', offset)));
        cursor = offset.checked_add(size)?;
    }
    lines.push("  end;".into());
    Some((name, lines))
}

/// Emit a record only when its fields tile exactly.
pub fn record_type_decl(
    offset: i64, fields: &[(i64, String, Option<i64>)],
) -> Option<(String, Vec<String>)> {
    if fields.is_empty() {
        return None;
    }
    let name = hex_name('T', offset);
    let mut lines = vec![format!("  {name} = record")];
    let mut cursor: i64 = 0;
    for (offset, kind, capacity) in fields {
        if *offset != cursor {
            return None;
        }
        let (text, size) = field_declaration(kind, *capacity)?;
        lines.push(format!("    {}: {text};", hex_name('F', *offset)));
        cursor = cursor.checked_add(size)?;
    }
    lines.push("  end;".into());
    Some((name, lines))
}

/// The indexed and constant pointer accessors use the first evidenced
/// element in table order, which need not be the second slot.
fn table_pointee(base: i64, end: i64, stride: i64, layouts: &IndexMap<i64, PointerLayout>) -> Option<i64> {
    let probes = layouts.keys().copied().filter(|&offset| {
        let in_range = if stride > 0 { base <= offset && offset < end }
            else { end < offset && offset <= base };
        in_range && (offset - base) % stride == 0
    });
    if stride > 0 { probes.min() } else { probes.max() }
}

/// Select declarations owned by this unit and preserve source ordering.
pub fn linked_type_declarations(
    items: &[DataItem], layouts: &IndexMap<i64, PointerLayout>,
    tables: &IndexMap<i64, TableLayout>, records: &IndexMap<i64, RecordLayout>,
    fields_range: Option<(i64, i64)>,
) -> Option<Vec<String>> {
    let owned = |offset: i64, size: i64| fields_range.is_none_or(|(lo, hi)| {
        lo <= offset && offset.checked_add(size).is_some_and(|end| end <= hi)
    });
    let mut lines = Vec::new();
    let mut emitted = HashSet::new();
    for (kind, offset, size) in items {
        if kind == "pointer" && owned(*offset, *size) {
            if let Some(layout) = layouts.get(offset) {
                let (name, declaration) = pointer_type_decl(*offset, layout)?;
                lines.extend(declaration);
                emitted.insert(name);
            }
        }
    }
    let mut tables: Vec<_> = tables.iter().collect();
    tables.sort_by_key(|(&base, _)| base);
    for (&base, (count, stride, kind, _)) in tables {
        if kind != "pointer" || *stride == 0 {
            continue;
        }
        let width = count.checked_mul(*stride)?;
        if !owned(base, width) {
            continue;
        }
        let end = base.checked_add(width)?;
        if let Some(probe) = table_pointee(base, end, *stride, layouts) {
            let (name, declaration) = pointer_type_decl(probe, &layouts[&probe])?;
            if emitted.insert(name) {
                lines.extend(declaration);
            }
        }
    }
    for (kind, offset, size) in items {
        if kind == "record" && owned(*offset, *size) {
            lines.extend(record_type_decl(*offset, &records.get(offset)?.2)?.1);
        }
    }
    Some(lines)
}

#[derive(Clone, Copy)]
pub struct GlobalLayouts<'a> {
    pub pointers: &'a IndexMap<i64, PointerLayout>,
    pub tables: &'a IndexMap<i64, TableLayout>,
    pub records: &'a IndexMap<i64, RecordLayout>,
    /// Lower bounds of record arrays and indexed byte buffers.
    pub record_bases: &'a IndexMap<i64, i64>,
    pub overlays: &'a HashSet<i64>,
}

pub struct GlobalRecord {
    pub fields: Vec<String>,
    pub names: IndexMap<i64, (String, String)>,
    /// Only aligned gaps actually declared as Integer in this block.
    pub integer_gaps: Vec<i64>,
    /// Only aligned gaps actually declared as LongInt in this block.
    pub long_gaps: Vec<i64>,
    /// Scalar Real fillers support a low-word view, but no subscripting.
    pub real_gaps: Vec<i64>,
    /// Byte array declarations that can anchor indexed absolute views.
    pub array_gaps: Vec<(i64, i64)>,
    pub size: i64,
}

fn table_type(offset: i64, layout: &TableLayout, pointers: &IndexMap<i64, PointerLayout>) -> Option<String> {
    let (count, stride, kind, capacity) = layout;
    let element = match (kind.as_str(), *stride) {
        ("string", _) => {
            let capacity = capacity.filter(|capacity| capacity.checked_add(1) == Some(*stride))?;
            format!("string[{capacity}]")
        }
        ("byte", 1) => "Byte".to_owned(),
        ("byte", _) => format!("array[0..{}] of Byte", stride.checked_sub(1)?),
        ("word", 2) => "Word".to_owned(),
        ("integer", 2) => "Integer".to_owned(),
        ("pointer", 4) => {
            let end = offset.checked_add(count.checked_mul(*stride)?)?;
            if let Some(probe) = table_pointee(offset, end, *stride, pointers) {
                format!("^{}", pointer_type_decl(probe, &pointers[&probe])?.0)
            } else {
                "Pointer".to_owned()
            }
        }
        _ => return None,
    };
    Some(format!("array[0..{}] of {element}", count.checked_sub(1)?))
}

fn gap_note(offset: i64, padding: bool) -> String {
    let suffix = if padding { "; possibly padding" } else { "" };
    format!("{{ unreferenced gap at ds:{}h{suffix} }}", hex_name(' ', offset).trim_start())
}

/// Render a unit's variable declarations and names without moving DS offsets.
pub fn global_record(
    items: &[DataItem], base: i64, skip: &HashSet<i64>, layouts: GlobalLayouts<'_>, comments: bool,
) -> Option<GlobalRecord> {
    let record = render_global_record(items, base, skip, layouts, comments)?;
    if !items.is_empty() && record.fields.is_empty()
        && !items.iter().all(|(kind, offset, _)| kind == "text" && skip.contains(offset))
    {
        return None;
    }
    Some(record)
}

/// Keep the footprint of skipped cells for bundle-level data placement.
pub(crate) fn render_global_record(
    items: &[DataItem], base: i64, skip: &HashSet<i64>, layouts: GlobalLayouts<'_>, comments: bool,
) -> Option<GlobalRecord> {
    let mut fields = Vec::new();
    let mut names = IndexMap::new();
    let mut integer_gaps = Vec::new();
    let mut long_gaps = Vec::new();
    let mut real_gaps = Vec::new();
    let mut array_gaps = Vec::new();
    if items.is_empty() {
        return Some(GlobalRecord { fields, names, integer_gaps, long_gaps, real_gaps, array_gaps, size: base });
    }
    let common = gap_filler_types(items.to_vec());
    let padding = padding_filler_offsets(items.to_vec(), skip.clone());
    let byte = gap_scalar(1)?;
    let filler = |size| common.get(&size).cloned()
        .or_else(|| gap_scalar(size).map(str::to_owned))
        .unwrap_or_else(|| format!("array[0..{}] of Byte", size - 1));
    let emit = |fields: &mut Vec<String>, mut line: String, note: String| {
        if comments && !note.is_empty() {
            line.push(' ');
            line.push_str(&note);
        }
        fields.push(line);
    };
    let reserve = |fields: &mut Vec<String>, offset, size, note| {
        emit(fields, format!("  {}: {byte};", hex_name('F', offset)), note);
        fields.push(format!("  {}: array[0..{}] of Byte;", hex_name('F', offset + 1), size - 2));
    };
    let mut anchors = Vec::new();
    let mut cursor = base;
    for (kind, offset, size) in items {
        let (offset, size) = (*offset, *size);
        if offset < base {
            continue;
        }
        if offset < cursor || size <= 0 {
            return None;
        }
        let end = offset.checked_add(size)?;
        if offset > cursor {
            let gap = offset.checked_sub(cursor)?;
            let note = gap_note(cursor, false);
            if gap > 1 && cursor % 2 != 0 {
                reserve(&mut fields, cursor, gap, note);
                if gap >= 3 {
                    array_gaps.push((cursor + 1, gap - 1));
                }
            } else {
                if gap == 2 && filler(gap) == "Integer" {
                    integer_gaps.push(cursor);
                } else if gap == 4 && filler(gap) == "LongInt" {
                    long_gaps.push(cursor);
                } else if gap == 6 && filler(gap) == "Real" {
                    real_gaps.push(cursor);
                } else if gap > 2 && filler(gap) == format!("array[0..{}] of Byte", gap - 1) {
                    array_gaps.push((cursor, gap));
                }
                emit(&mut fields, format!("  {}: {};", hex_name('F', cursor), filler(gap)), note);
            }
        }
        let (prefix, spelling) = match kind.as_str() {
            "word" => ('G', "Word".to_owned()),
            "integer" => ('G', "Integer".to_owned()),
            "longint" => ('G', "LongInt".to_owned()),
            "real" => ('G', "Real".to_owned()),
            "string" if size != 256 => ('G', format!("string[{}]", size - 1)),
            "string" => ('G', "string".to_owned()),
            "text" => ('G', "Text".to_owned()),
            "file" => ('G', "file".to_owned()),
            typed if typed.starts_with("typed:") => ('G', format!("file of {}", &typed["typed:".len()..])),
            "table" => ('G', table_type(offset, layouts.tables.get(&offset)?, layouts.pointers)?),
            "record" => {
                let (count, _, fields) = layouts.records.get(&offset)?;
                let name = record_type_decl(offset, fields)?.0;
                let lo = layouts.record_bases.get(&offset).copied().unwrap_or(0);
                let hi = count.checked_sub(1)?.checked_add(lo)?;
                ('G', format!("array[{lo}..{hi}] of {name}"))
            }
            "pointer" => {
                let spelling = if let Some(layout) = layouts.pointers.get(&offset) {
                    format!("^{}", pointer_type_decl(offset, layout)?.0)
                } else {
                    "Pointer".to_owned()
                };
                ('G', spelling)
            }
            "pad" => ('P', "Word".to_owned()),
            stock if stock.starts_with("type:") => ('G', stock["type:".len()..].to_owned()),
            "filler" => ('F', filler(size)),
            "byte" => ('B', "Byte".to_owned()),
            "shortint" => ('B', "ShortInt".to_owned()),
            "bytes" => {
                let lo = layouts.record_bases.get(&offset).copied().unwrap_or(0);
                ('B', format!("array[{lo}..{}] of Byte", lo + size - 1))
            }
            "shbytes" => ('B', format!("array[0..{}] of ShortInt", size - 1)),
            _ => ('B', format!("array[0..{}] of Byte", size - 1)),
        };
        let name = hex_name(prefix, offset);
        if prefix == 'G' {
            names.insert(offset, (name.clone(), kind.clone()));
        }
        let dropped = kind == "text" && skip.contains(&offset)
            || kind == "filler" && (offset..end).all(|byte| skip.contains(&byte));
        if !dropped {
            if kind == "filler" && layouts.overlays.contains(&offset) {
                anchors.push(offset);
            }
            if size > 1 && offset % 2 != 0 {
                if kind == "filler" {
                    reserve(&mut fields, offset, size, gap_note(offset, padding.contains(&offset)));
                    if size >= 3 {
                        array_gaps.push((offset + 1, size - 1));
                    }
                } else {
                    reserve(&mut fields, offset, size, String::new());
                    fields.push(format!("  {name}: {spelling} absolute {};", hex_name('F', offset)));
                }
            } else {
                if kind == "filler" && size == 2 && spelling == "Integer" {
                    integer_gaps.push(offset);
                } else if kind == "filler" && size == 4 && spelling == "LongInt" {
                    long_gaps.push(offset);
                } else if kind == "filler" && size == 6 && spelling == "Real" {
                    real_gaps.push(offset);
                } else if kind == "filler" && size > 2 && spelling == format!("array[0..{}] of Byte", size - 1) {
                    array_gaps.push((offset, size));
                }
                let note = match kind.as_str() {
                    "filler" => gap_note(offset, padding.contains(&offset)),
                    "pad" => "{ pads TPC's ds:0050h base to ds:0052h when no transfer is visible }".to_owned(),
                    _ => format!("{{ ds:{}h }}", hex_name(' ', offset).trim_start()),
                };
                emit(&mut fields, format!("  {name}: {spelling};"), note);
            }
        }
        cursor = end;
    }
    // Only filler actually emitted in this block can back an absolute view.
    for offset in anchors {
        let Some((count, stride, kind, _)) = layouts.tables.get(&offset) else { continue };
        let spelling = match (*stride, kind.as_str()) {
            (2, "word") => "Word",
            (2, "integer") => "Integer",
            (1, "byte") => "Byte",
            _ => continue,
        };
        let name = hex_name('G', offset);
        fields.push(format!("  {name}: array[0..{}] of {spelling} absolute {};",
                            count.checked_sub(1)?, hex_name('F', offset)));
        names.insert(offset, (name, "table".to_owned()));
    }
    if cursor <= base {
        return None;
    }
    Some(GlobalRecord { fields, names, integer_gaps, long_gaps, real_gaps, array_gaps, size: cursor.checked_sub(base)? })
}

fn covers_record(items: &[DataItem], base: i64, end: i64, word_only: bool) -> bool {
    let Some(first) = items.iter().position(|(_, offset, size)| offset + size > base) else {
        return false;
    };
    let mut cursor = base;
    for (kind, offset, size) in &items[first..] {
        if cursor >= end {
            break;
        }
        let stop = offset + size;
        let trim = matches!(kind.as_str(), "filler" | "bytes" | "shbytes");
        let word = matches!(kind.as_str(), "word" | "integer");
        let allowed = trim || word || !word_only
            && matches!(kind.as_str(), "byte" | "shortint" | "longint" | "string" | "pointer");
        if *offset > cursor || stop <= cursor || !allowed
            || (*offset < base || stop > end) && !trim
        {
            return false;
        }
        cursor = stop.min(end);
    }
    cursor >= end
}

/// Apply array and record evidence, allowing proven overlays on scalar cells.
pub fn carve_table_cells(
    mut items: Vec<DataItem>, tables: &indexmap::IndexMap<i64, TableLayout>,
    records: &indexmap::IndexMap<i64, RecordLayout>,
) -> Vec<DataItem> {
    let table_spans: Vec<_> = tables.iter().map(|(&base, (count, stride, ..))| {
        (base, base + count * stride)
    }).collect();
    let record_spans: Vec<_> = records.iter().map(|(&base, (count, stride, _))| {
        (base, base + count * stride)
    }).collect();
    let overlap = |(lo, hi), (start, stop)| lo < stop && start < hi;
    let mut overlays = Vec::new();
    for &(base, end) in &record_spans {
        let span = (base, end);
        let word_only = !records[&base].2.iter().any(|(_, kind, _)| kind == "string");
        if !table_spans.iter().any(|&other| overlap(span, other))
            && record_spans.iter().filter(|&&other| overlap(span, other)).count() == 1
            && covers_record(&items, base, end, word_only)
        {
            overlays.push(span);
        }
    }
    for &(base, end) in &table_spans {
        let span = (base, end);
        if tables[&base].2 == "pointer" && !record_spans.iter().any(|&other| overlap(span, other))
            && covers_record(&items, base, end, false)
        {
            overlays.push(span);
        }
    }
    overlays.sort_by_key(|&(base, _)| base);
    if !overlays.is_empty() {
        let mut merged = Vec::new();
        let mut position = 0;
        for (base, end) in overlays {
            while items.get(position).is_some_and(|(_, offset, width)| offset + width <= base) {
                merged.push(items[position].clone());
                position += 1;
            }
            if let Some((kind, offset, width)) = items.get_mut(position).filter(|row| row.1 < base) {
                merged.push((kind.clone(), *offset, base - *offset));
                *width -= base - *offset;
                *offset = base;
            }
            while let Some((_, offset, width)) = items.get_mut(position).filter(|row| row.1 < end) {
                if *offset + *width > end {
                    *width -= end - *offset;
                    *offset = end;
                    break;
                }
                position += 1;
            }
            merged.push(("filler".to_owned(), base, end - base));
        }
        merged.extend(items.into_iter().skip(position));
        items = merged;
    }
    let mut cuts: Vec<_> = table_spans.into_iter().map(|(base, end)| (base, end, "table"))
        .chain(record_spans.into_iter().map(|(base, end)| (base, end, "record"))).collect();
    cuts.sort_unstable();
    let mut carved = Vec::new();
    for (kind, offset, width) in items {
        let end = offset + width;
        let candidates = &cuts[cuts.partition_point(|&(base, _, _)| base < offset)..];
        let candidates = &candidates[..candidates.partition_point(|&(base, _, _)| base < end)];
        if !matches!(kind.as_str(), "filler" | "bytes") || candidates.is_empty()
            || candidates.iter().any(|&(_, stop, _)| stop > end)
            || candidates.iter().enumerate().any(|(index, &(base, stop, _))| {
                candidates[index + 1..].iter().any(|&(lo, hi, _)| overlap((base, stop), (lo, hi)))
            })
        {
            carved.push((kind, offset, width));
            continue;
        }
        let mut cursor = offset;
        for &(base, stop, label) in candidates {
            if cursor < base {
                carved.push((kind.clone(), cursor, base - cursor));
            }
            carved.push((label.to_owned(), base, stop - base));
            cursor = stop;
        }
        if cursor < end {
            carved.push((kind, cursor, end - cursor));
        }
    }
    carved
}

/// Split a filler so an absolute declaration can use its address as an anchor.
pub(crate) fn subdivide_filler(items: &mut Vec<DataItem>, base: i64, width: i64) -> bool {
    let end = base + width;
    let Some(index) = items.iter().position(|(kind, offset, size)| {
        kind == "filler" && *offset <= base && end <= offset + size
    }) else { return false };
    let (kind, offset, size) = &items[index];
    let mut split = Vec::new();
    if *offset < base {
        split.push((kind.clone(), *offset, base - offset));
    }
    split.push((kind.clone(), base, width));
    if end < offset + size {
        split.push((kind.clone(), end, offset + size - end));
    }
    items.splice(index..=index, split);
    true
}
