//! Storage-only type choices for unreferenced reconstructed gaps.
//!
//! Twin of `data_layout.py` (that file is deleted; this is
//! the only copy).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU8, Ordering};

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
        "word" | "integer" | "longint" | "string" | "text" | "pointer" | "pad"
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
