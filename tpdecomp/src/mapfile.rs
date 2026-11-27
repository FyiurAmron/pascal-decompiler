//! Read public code symbols from a Turbo Pascal /GD linker MAP file.
//!
//! Twin of `mapfile.py` (that file is deleted; this is the
//! only copy).

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use pyo3::prelude::*;
use regex::Regex;

fn segment_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^\s*([0-9A-F]+)H\s+([0-9A-F]+)H\s+([0-9A-F]+)H\s+(\S+)\s+(CODE|DATA|STACK|HEAP)\s*$",
        )
        .expect("re")
    })
}

fn public_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^\s*([0-9A-F]{4}):([0-9A-F]{4})\s+(\S+)\s*$").expect("re")
    })
}

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug, Clone)]
pub struct LinkMap {
    #[pyo3(get)]
    pub segments: HashMap<i64, String>,
    #[pyo3(get)]
    pub publics: HashMap<(i64, i64), String>,
    #[pyo3(get)]
    pub empty: HashMap<String, i64>,
}

#[pymethods]
impl LinkMap {
    #[new]
    #[pyo3(signature = (segments, publics, empty=None))]
    pub fn new(
        segments: HashMap<i64, String>,
        publics: HashMap<(i64, i64), String>,
        empty: Option<HashMap<String, i64>>,
    ) -> Self {
        LinkMap {
            segments,
            publics,
            empty: empty.unwrap_or_default(),
        }
    }

    /// (unit/segment name, public symbol) for a mapped code address.
    pub fn resolve(&self, segment: i64, offset: i64) -> Option<(String, String)> {
        let unit = self.segments.get(&segment)?;
        let symbol = self.publics.get(&(segment, offset))?;
        if unit.is_empty() || symbol.is_empty() {
            return None;
        }
        let lowered = symbol.to_lowercase();
        let mut matches = HashSet::new();
        for ((seg, _), name) in self.publics.iter() {
            if self.segments.contains_key(seg) && name.to_lowercase() == lowered {
                matches.insert((*seg, name.to_lowercase()));
            }
        }
        if matches.len() == 1 {
            Some((unit.clone(), symbol.clone()))
        } else {
            None
        }
    }
}

/// Split like MAP files need: CRLF, LF, or CR separated.
fn split_map_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            lines.push(&text[start..i]);
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 1;
            }
            start = i + 1;
        } else if bytes[i] == b'\n' {
            lines.push(&text[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    lines.push(&text[start..]);
    lines
}

/// Parse code segment names and public symbols from a Turbo Pascal MAP.
pub fn parse_map_text(text: &str) -> PyResult<LinkMap> {
    let mut segments = HashMap::new();
    let mut publics = HashMap::new();
    let mut empty = HashMap::new();
    let mut in_publics = false;
    for line in split_map_lines(text) {
        if line.contains("Publics by Value") {
            in_publics = true;
            continue;
        }
        if in_publics
            && (line.trim_start().starts_with("Line numbers")
                || line.trim_start().starts_with("Program entry point"))
        {
            in_publics = false;
        }
        if in_publics {
            if let Some(caps) = public_re().captures(line) {
                let segment = i64::from_str_radix(&caps[1], 16).map_err(|e| {
                    pyo3::exceptions::PyValueError::new_err(e.to_string())
                })?;
                let offset = i64::from_str_radix(&caps[2], 16).map_err(|e| {
                    pyo3::exceptions::PyValueError::new_err(e.to_string())
                })?;
                publics.insert((segment, offset), caps[3].to_string());
            }
            continue;
        }
        if let Some(caps) = segment_re().captures(line) {
            if caps[5].to_uppercase() == "CODE" {
                let start = i64::from_str_radix(&caps[1], 16).map_err(|e| {
                    pyo3::exceptions::PyValueError::new_err(e.to_string())
                })?;
                if start % 16 == 0 {
                    let len = i64::from_str_radix(&caps[3], 16).map_err(|e| {
                        pyo3::exceptions::PyValueError::new_err(e.to_string())
                    })?;
                    if len == 0 {
                        empty.insert(caps[4].to_lowercase(), start / 16);
                    } else {
                        segments.insert(start / 16, caps[4].to_string());
                    }
                }
            }
        }
    }
    Ok(LinkMap {
        segments,
        publics,
        empty,
    })
}

pub mod bridge {
    use pyo3::prelude::*;
    use pyo3::types::{PyBytes, PyString};

    /// Twin probe of `mapfile.parse_map` (bytes or str in).
    #[pyfunction]
    fn parse_map(data: &Bound<PyAny>) -> PyResult<super::LinkMap> {
        if let Ok(bytes) = data.cast::<PyBytes>() {
            let text: String =
                bytes.as_bytes().iter().map(|b| *b as char).collect();
            super::parse_map_text(&text)
        } else {
            let text: &str = data.cast::<PyString>()?.to_str()?;
            super::parse_map_text(text)
        }
    }

    /// Unpack one 2-tuple with exact errors.
    fn unpack_pair<'py>(
        item: &Bound<'py, PyAny>,
    ) -> PyResult<[Bound<'py, PyAny>; 2]> {
        let parts = crate::tpu::unpack_exact(item, 2)?;
        Ok([parts[0].clone(), parts[1].clone()])
    }

    /// `mapfile.LinkMap.resolve` twin: (unit, symbol) at an address.
    #[pyfunction(name = "linkmap_resolve")]
    fn linkmap_resolve_twin(
        py: Python<'_>,
        slf: &Bound<PyAny>,
        segment: &Bound<PyAny>,
        offset: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let unit = slf
            .getattr("segments")?
            .call_method1("get", (segment,))?;
        let key = pyo3::types::PyTuple::new(py, [segment, offset])?;
        let symbol = slf
            .getattr("publics")?
            .call_method1("get", (key,))?;
        if !unit.is_truthy()? || !symbol.is_truthy()? {
            return Ok(py.None());
        }
        let matches = pyo3::types::PySet::empty(py)?;
        for item in slf.getattr("publics")?.call_method0("items")?.try_iter()? {
            let item = item?;
            let pair = unpack_pair(&item)?;
            let seg = unpack_pair(&pair[0])?;
            if slf.getattr("segments")?.contains(&seg[0])?
                && pair[1].call_method0("lower")?.eq(symbol
                    .call_method0("lower")?)?
            {
                matches.add(pyo3::types::PyTuple::new(
                    py,
                    [seg[0].clone(), pair[1].call_method0("lower")?],
                )?)?;
            }
        }
        if matches.len() == 1 {
            let out = pyo3::types::PyTuple::new(py, [unit, symbol])?;
            return Ok(out.into_any().unbind());
        }
        Ok(py.None())
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_class::<super::LinkMap>()?;
        m.add_function(wrap_pyfunction!(parse_map, m)?)?;
        m.add_function(wrap_pyfunction!(linkmap_resolve_twin, m)?)?;
        Ok(())
    }
}
