//! Small OMF writer for binary procedures accepted by Turbo Pascal's linker.
//!
//! Twin of `omf.py` (that file is deleted; this is the
//! only copy).

use indexmap::IndexMap;
use std::collections::HashMap;

#[derive(Debug)]
pub struct OmfError(&'static str);

impl std::fmt::Display for OmfError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for OmfError {}

fn is_ascii_ident(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn fits(offset: i64, len: usize) -> bool {
    match offset.checked_add(2) {
        Some(end) => offset >= 0 && end <= len as i64,
        None => false,
    }
}

/// One 16-bit OMF record with its additive checksum.
fn record(record_type: u8, payload: &[u8]) -> Result<Vec<u8>, OmfError> {
    if payload.len() > 0xFFFD {
        return Err(OmfError("OMF record payload is too large"));
    }
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.push(record_type);
    out.extend_from_slice(&((payload.len() + 1) as u16).to_le_bytes());
    out.extend_from_slice(payload);
    let sum: u32 = out.iter().map(|b| *b as u32).sum();
    out.push(0u8.wrapping_sub((sum % 256) as u8));
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub fn make_binary_object(
    data: &[u8],
    public_name: &str,
    chunk_size: i64,
    public_offset: i64,
    segment_relocations: IndexMap<i64, Option<String>>,
    extra_publics: IndexMap<String, i64>,
    segment_name: &str,
    segment_acbp: i64,
    offset_relocations: IndexMap<i64, Option<String>>,
    relative_relocations: IndexMap<i64, Option<String>>,
    data_size: i64,
    data_offsets: Vec<i64>,
    data_segments: Vec<i64>,
    fixup_order: Option<Vec<i64>>,
) -> Result<Vec<u8>, OmfError> {
    if data.len() > 0xFFFF {
        return Err(OmfError("one OMF segment cannot exceed 65535 bytes"));
    }
    if !(1 <= chunk_size && chunk_size <= 0xFFF0) {
        return Err(OmfError("chunk_size must be between 1 and 65520"));
    }
    if !public_name.is_ascii()
        || !is_ascii_ident(public_name)
        || public_name.len() > 255
    {
        return Err(OmfError("public_name must be an ASCII Pascal identifier"));
    }
    if !(0 <= public_offset && public_offset <= data.len() as i64) {
        return Err(OmfError("public_offset is outside the object data"));
    }
    let mut relocations: Vec<i64> = segment_relocations.keys().copied().collect();
    relocations.sort();
    if relocations.iter().any(|o| !fits(*o, data.len())) {
        return Err(OmfError(
            "segment relocation offset is outside the object data",
        ));
    }
    if relocations.windows(2).any(|w| w[1] < w[0] + 2) {
        return Err(OmfError("segment relocation words must not overlap"));
    }
    for target in segment_relocations.values().flatten() {
        if !target.is_ascii() || !is_ascii_ident(target) || target.len() > 255 {
            return Err(OmfError(
                "relocation targets must be ASCII Pascal identifiers",
            ));
        }
    }
    let mut offsets: Vec<i64> = offset_relocations.keys().copied().collect();
    offsets.sort();
    if offsets.iter().any(|o| !fits(*o, data.len())) {
        return Err(OmfError(
            "offset relocation offset is outside the object data",
        ));
    }
    for target in offset_relocations.values().flatten() {
        if !target.is_ascii() || !is_ascii_ident(target) || target.len() > 255 {
            return Err(OmfError(
                "offset relocation targets must be ASCII Pascal identifiers",
            ));
        }
    }
    let mut relatives: Vec<i64> = relative_relocations.keys().copied().collect();
    relatives.sort();
    if relatives.iter().any(|o| !fits(*o, data.len())) {
        return Err(OmfError(
            "relative relocation offset is outside the object data",
        ));
    }
    for target in relative_relocations.values().flatten() {
        if !target.is_ascii() || !is_ascii_ident(target) || target.len() > 255 {
            return Err(OmfError(
                "relative relocation targets must be ASCII Pascal identifiers",
            ));
        }
    }
    if !(0 <= data_size && data_size <= 0xFFFF) {
        return Err(OmfError("data_size must be between 0 and 65535"));
    }
    let mut data_offs = data_offsets;
    data_offs.sort();
    let mut data_segs = data_segments;
    data_segs.sort();
    if data_offs.iter().chain(data_segs.iter()).any(|o| !fits(*o, data.len())) {
        return Err(OmfError("data relocation offset is outside the object data"));
    }
    let mut combined =
        [&relocations[..], &offsets[..], &relatives[..], &data_offs[..], &data_segs[..]].concat();
    combined.sort();
    if combined.windows(2).any(|w| w[1] < w[0] + 2) {
        return Err(OmfError("relocation words must not overlap"));
    }
    let has_data_refs = !data_offs.is_empty() || !data_segs.is_empty();
    let emit_data = data_size != 0 || has_data_refs;
    let mut all_sites = combined.clone();
    all_sites.sort();
    let order = match fixup_order {
        None => all_sites.clone(),
        Some(order) => {
            let mut want = order;
            if {
                let mut a = want.clone();
                a.sort();
                a
            } != all_sites
            {
                return Err(OmfError("fixup_order must list every fixup word once"));
            }
            std::mem::take(&mut want)
        }
    };
    for (symbol, offset) in extra_publics.iter() {
        if !symbol.is_ascii() || !is_ascii_ident(symbol) || symbol.len() > 255 {
            return Err(OmfError("extra publics must be ASCII Pascal identifiers"));
        }
        if symbol.to_ascii_uppercase() == public_name.to_ascii_uppercase() {
            return Err(OmfError("extra public repeats the public symbol"));
        }
        if !(*offset >= 0 && *offset <= data.len() as i64) {
            return Err(OmfError("extra public offset is outside the object data"));
        }
    }
    if (!relocations.is_empty() || !offsets.is_empty() || !relatives.is_empty())
        && chunk_size > 0x400
    {
        return Err(OmfError(
            "OMF fixup records support at most 1024 data bytes per chunk",
        ));
    }
    if !segment_name.is_ascii() || segment_name.len() > 255 {
        return Err(OmfError("segment_name must be ASCII of at most 255 bytes"));
    }
    if !(0 <= segment_acbp && segment_acbp <= 0xFF) {
        return Err(OmfError("segment_acbp must be one byte"));
    }

    let upper = public_name.to_ascii_uppercase();
    let mut external_names: Vec<String> = segment_relocations
        .values()
        .chain(offset_relocations.values())
        .chain(relative_relocations.values())
        .flatten()
        .map(|t| t.to_ascii_uppercase())
        .filter(|t| *t != upper)
        .collect();
    external_names.sort();
    external_names.dedup();
    let mut public_blob = vec![upper.len() as u8];
    public_blob.extend_from_slice(upper.as_bytes());
    public_blob.extend_from_slice(&(public_offset as u16).to_le_bytes());
    public_blob.push(0);
    let mut extra_sorted: Vec<&String> = extra_publics.keys().collect();
    extra_sorted.sort();
    for symbol in extra_sorted {
        let symbol_name = symbol.to_ascii_uppercase();
        public_blob.push(symbol_name.len() as u8);
        public_blob.extend_from_slice(symbol_name.as_bytes());
        public_blob.extend_from_slice(&(extra_publics[symbol] as u16).to_le_bytes());
        public_blob.push(0);
    }
    let seg_name = segment_name.as_bytes();
    let mut lnames = vec![0, seg_name.len() as u8];
    lnames.extend_from_slice(seg_name);
    if emit_data {
        lnames.extend_from_slice(b"\x04DATA");
    }
    lnames.push(0);
    let mut segdef = vec![segment_acbp as u8];
    segdef.extend_from_slice(&(data.len() as u16).to_le_bytes());
    segdef.extend_from_slice(b"\x02\x01\x01");
    let mut pubdef = vec![0, 1];
    pubdef.extend_from_slice(&public_blob);
    let mut records = vec![
        record(0x80, b"\x02::")?,
        record(0x96, &lnames)?,
        record(0x98, &segdef)?,
        record(0x90, &pubdef)?,
    ];
    if emit_data {
        let mut data_segdef = vec![0x48u8];
        data_segdef.extend_from_slice(&(data_size as u16).to_le_bytes());
        data_segdef.extend_from_slice(b"\x03\x01\x01");
        records.insert(3, record(0x98, &data_segdef)?);
    }
    let external_indexes: HashMap<&String, usize> =
        external_names.iter().enumerate().map(|(i, s)| (s, i + 1)).collect();
    if !external_names.is_empty() {
        let mut extdefs = Vec::new();
        for symbol in external_names.iter() {
            extdefs.push(symbol.len() as u8);
            extdefs.extend_from_slice(symbol.as_bytes());
            extdefs.push(0);
        }
        records.push(record(0x8C, &extdefs)?);
    }
    let chunk_size = chunk_size as usize;
    let mut offset = 0usize;
    while offset < data.len() {
        let mut end = (offset + chunk_size).min(data.len());
        let crossing = relocations
            .iter()
            .chain(offsets.iter())
            .chain(relatives.iter())
            .map(|p| *p as usize)
            .find(|p| offset < *p && *p < end && *p + 2 > end);
        if let Some(crossing) = crossing {
            end = crossing;
        }
        let mut contents = data[offset..end].to_vec();
        let mut local: Vec<(usize, u8)> = Vec::new();
        for position in relocations.iter().map(|p| *p as usize) {
            if offset <= position && position + 2 <= end {
                contents[position - offset..position - offset + 2].copy_from_slice(&[0, 0]);
                local.push((position - offset, 0));
            }
        }
        for position in offsets.iter().map(|p| *p as usize) {
            if offset <= position && position + 2 <= end {
                local.push((position - offset, 1));
            }
        }
        for position in relatives.iter().map(|p| *p as usize) {
            if offset <= position && position + 2 <= end {
                local.push((position - offset, 2));
            }
        }
        for position in data_offs.iter().map(|p| *p as usize) {
            if offset <= position && position + 2 <= end {
                local.push((position - offset, 3));
            }
        }
        for position in data_segs.iter().map(|p| *p as usize) {
            if offset <= position && position + 2 <= end {
                local.push((position - offset, 4));
            }
        }
        let mut ledata = vec![1u8];
        ledata.extend_from_slice(&(offset as u16).to_le_bytes());
        ledata.extend_from_slice(&contents);
        records.push(record(0xA0, &ledata)?);
        if !local.is_empty() {
            let mut kinds = HashMap::new();
            for (position, kind) in local.iter() {
                kinds.insert(offset + position, kind);
            }
            let mut fixups: Vec<u8> = Vec::new();
            for site in order.iter() {
                let site = *site as usize;
                let kind = match kinds.get(&site) {
                    None => continue,
                    Some(k) => **k,
                };
                let position = site - offset;
                let (target, locat) = match kind {
                    1 => (offset_relocations.get(&(site as i64)).unwrap().clone(), 0xC4u8),
                    2 => (relative_relocations.get(&(site as i64)).unwrap().clone(), 0x84u8),
                    3 => (None, 0xC4u8),
                    4 => (None, 0xC8u8),
                    _ => (segment_relocations.get(&(site as i64)).unwrap().clone(), 0xC8u8),
                };
                let (fixdata, datum) = if kind == 3 || kind == 4 {
                    (0x54u8, vec![2u8])
                } else if target.is_none()
                    || target.as_ref().unwrap().to_ascii_uppercase() == upper
                {
                    (0x54u8, vec![1u8])
                } else {
                    let index = external_indexes[&target.unwrap().to_ascii_uppercase()];
                    if index > 255 {
                        return Err(OmfError("bytes must be in range(0, 256)"));
                    }
                    (0x56u8, vec![index as u8])
                };
                fixups.push(locat | (((position >> 8) & 0x03) as u8));
                fixups.push((position & 0xFF) as u8);
                fixups.push(fixdata);
                fixups.extend_from_slice(&datum);
            }
            records.push(record(0x9C, &fixups)?);
        }
        offset = end;
    }
    records.push(record(0x8A, b"\x00")?);
    Ok(records.concat())
}

#[cfg(feature = "python")]
pub mod bridge {
    use pyo3::prelude::*;

    #[allow(clippy::too_many_arguments)]
    #[pyfunction]
    #[pyo3(signature = (data, public_name, chunk_size=0x400, public_offset=0, segment_relocations=None, extra_publics=None, segment_name="CODE", segment_acbp=0x28, offset_relocations=None, relative_relocations=None, data_size=0, data_offsets=None, data_segments=None, fixup_order=None))]
    fn make_binary_object(
        data: &[u8],
        public_name: &str,
        chunk_size: i64,
        public_offset: i64,
        segment_relocations: Option<indexmap::IndexMap<i64, Option<String>>>,
        extra_publics: Option<indexmap::IndexMap<String, i64>>,
        segment_name: &str,
        segment_acbp: i64,
        offset_relocations: Option<indexmap::IndexMap<i64, Option<String>>>,
        relative_relocations: Option<indexmap::IndexMap<i64, Option<String>>>,
        data_size: i64,
        data_offsets: Option<Vec<i64>>,
        data_segments: Option<Vec<i64>>,
        fixup_order: Option<Vec<i64>>,
    ) -> PyResult<Vec<u8>> {
        super::make_binary_object(
            data,
            public_name,
            chunk_size,
            public_offset,
            segment_relocations.unwrap_or_default(),
            extra_publics.unwrap_or_default(),
            segment_name,
            segment_acbp,
            offset_relocations.unwrap_or_default(),
            relative_relocations.unwrap_or_default(),
            data_size,
            data_offsets.unwrap_or_default(),
            data_segments.unwrap_or_default(),
            fixup_order,
        )
        .map_err(|err| pyo3::exceptions::PyValueError::new_err(err.to_string()))
    }

    /// `omf._record` twin: one 16-bit OMF record with checksum.
    #[pyfunction(name = "record")]
    fn record_twin(
        py: Python<'_>,
        record_type: &Bound<PyAny>,
        payload: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let builtins = py.import("builtins")?;
        let bytes_cls = builtins.getattr("bytes")?;
        let ln = payload.len()?;
        if ln > 0xFFFD {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "OMF record payload is too large",
            ));
        }
        let omf = py.import("tpdecomp.omf")?;
        let b1 = bytes_cls.call1((pyo3::types::PyTuple::new(
            py,
            [record_type],
        )?,))?;
        let h2 = omf
            .getattr("struct")?
            .call_method1("pack", ("<H", ln + 1))?;
        let header = b1.add(&h2)?;
        let body = header.add(payload)?;
        let total: i64 = builtins.getattr("sum")?.call1((&body,))?.extract()?;
        let tail = bytes_cls.call1((pyo3::types::PyTuple::new(
            py,
            [((-total) & 0xFF).into_pyobject(py)?],
        )?,))?;
        Ok(header.add(payload)?.add(&tail)?.unbind())
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(make_binary_object, m)?)?;
        m.add_function(wrap_pyfunction!(record_twin, m)?)?;
        Ok(())
    }
}
