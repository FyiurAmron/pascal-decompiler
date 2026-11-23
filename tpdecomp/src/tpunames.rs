//! Neighbour-TPU name recovery twin.
//!
//! Twin of `tpunames.py`. The byte matchers and the
//! self-contained text/data leaves twin here; the TPU-mixed
//! fitters and the apply driver stay Python composers (they
//! read not-yet-ported `Tpu` objects throughout, and the
//! getattr tax exceeds their bodies until `tpu` ports).

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use indexmap::IndexMap;
use pyo3::prelude::*;
use pyo3::types::{PyByteArray, PyBytes, PyDict};
use regex::Regex;

fn ident_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]{0,126}(?:\n?\z)").expect("re"))
}

fn ds_addr_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)ds:([0-9A-F]+)h").expect("re"))
}

fn array_decl_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)array\[0\.\.(\d+)\] of Byte(?:\n?\z)").expect("re")
    })
}

fn stringn_decl_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)string\[(\d+)\](?:\n?\z)").expect("re"))
}

fn data_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[GBF][0-9A-F]+(?:\n?\z)").expect("re"))
}

fn ds_comment_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\{ ds:([0-9A-F]+)h \}").expect("re"))
}

fn decl_line_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^  ([A-Za-z_][A-Za-z0-9_]*): (.+?);").expect("re"))
}

fn bytes_of(value: &Bound<PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(b) = value.cast::<PyBytes>() {
        return Ok(b.as_bytes().to_vec());
    }
    if let Ok(b) = value.cast::<PyByteArray>() {
        return Ok(b.to_vec());
    }
    let name = value.get_type().name()?.to_string();
    Err(pyo3::exceptions::PyTypeError::new_err(format!(
        "a bytes-like object is required, not '{}'",
        name
    )))
}

/// Python `str.splitlines` boundaries, with or without ends kept.
fn splitlines_py(text: &str, keepends: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0;
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let mut end = i + 1;
        let is_break = match c {
            '\n' => true,
            '\r' => {
                if chars.get(i + 1) == Some(&'\n') {
                    end = i + 2;
                }
                true
            }
            '\x0B' | '\x0C' | '\u{1C}' | '\u{1D}' | '\u{1E}' | '\u{85}' | '\u{2028}'
            | '\u{2029}' => true,
            _ => false,
        };
        if is_break {
            if keepends {
                out.push(chars[start..end].iter().collect());
            } else {
                out.push(chars[start..i].iter().collect());
            }
            start = end;
            i = end;
        } else {
            i += 1;
        }
    }
    if start < chars.len() {
        out.push(chars[start..].iter().collect());
    }
    out
}

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug)]
pub struct TpuMatch {
    pub para: i64,
    pub tpu_file: String,
    pub unit_name: String,
    pub hits: IndexMap<i64, i64>,
    pub coverage: f64,
    pub tpu: Option<Py<PyAny>>,
}

#[pymethods]
impl TpuMatch {
    #[new]
    #[pyo3(signature = (para, tpu_file, unit_name, hits = None, coverage = 0.0, tpu = None))]
    pub fn new(
        para: i64,
        tpu_file: String,
        unit_name: String,
        hits: Option<IndexMap<i64, i64>>,
        coverage: f64,
        tpu: Option<&Bound<PyAny>>,
    ) -> Self {
        TpuMatch {
            para,
            tpu_file,
            unit_name,
            hits: hits.unwrap_or_default(),
            coverage,
            tpu: tpu.map(|t| t.clone().unbind()),
        }
    }

    #[getter]
    fn para(&self) -> i64 {
        self.para
    }
    #[setter]
    fn set_para(&mut self, v: i64) {
        self.para = v;
    }
    #[getter]
    fn tpu_file(&self) -> &str {
        &self.tpu_file
    }
    #[setter]
    fn set_tpu_file(&mut self, v: String) {
        self.tpu_file = v;
    }
    #[getter]
    fn unit_name(&self) -> &str {
        &self.unit_name
    }
    #[setter]
    fn set_unit_name(&mut self, v: String) {
        self.unit_name = v;
    }
    #[getter]
    fn hits<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        for (k, v) in &self.hits {
            dict.set_item(k, v)?;
        }
        Ok(dict)
    }
    #[setter]
    fn set_hits(&mut self, v: IndexMap<i64, i64>) {
        self.hits = v;
    }
    #[getter]
    fn coverage(&self) -> f64 {
        self.coverage
    }
    #[setter]
    fn set_coverage(&mut self, v: f64) {
        self.coverage = v;
    }
    #[getter]
    fn tpu<'py>(&self, py: Python<'py>) -> Option<Bound<'py, PyAny>> {
        self.tpu.as_ref().map(|t| t.bind_borrowed(py).to_owned())
    }
    #[setter]
    fn set_tpu(&mut self, v: Option<&Bound<PyAny>>) -> PyResult<()> {
        self.tpu = v.map(|t| t.clone().unbind());
        Ok(())
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
        py: Python<'_>,
    ) -> pyo3::PyResult<bool> {
        let plain_a = (&self.para, &self.tpu_file, &self.unit_name, &self.hits, self.coverage);
        let plain_b = (&other.para, &other.tpu_file, &other.unit_name, &other.hits, other.coverage);
        let tpu_eq = match (&self.tpu, &other.tpu) {
            (None, None) => true,
            (Some(a), Some(b)) => {
                a.bind_borrowed(py).eq(b.bind_borrowed(py)).unwrap_or(false)
            }
            _ => false,
        };
        let eq = plain_a == plain_b && tpu_eq;
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(eq),
            pyo3::pyclass::CompareOp::Ne => Ok(!eq),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'TpuMatch' and 'TpuMatch'",
            )),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let r = |s: &str| -> PyResult<String> {
            Ok(s.into_pyobject(py)?.repr()?.to_string())
        };
        let tpu = match &self.tpu {
            Some(t) => t.bind_borrowed(py).repr()?.to_string(),
            None => "None".to_string(),
        };
        Ok(format!(
            "TpuMatch(para={}, tpu_file={}, unit_name={}, hits={}, coverage={}, tpu={})",
            self.para,
            r(&self.tpu_file)?,
            r(&self.unit_name)?,
            self.hits(py)?.repr()?.to_string(),
            self.coverage.into_pyobject(py)?.repr()?.to_string(),
            tpu,
        ))
    }

    fn __hash__(&self) -> PyResult<isize> {
        Err(pyo3::exceptions::PyTypeError::new_err("unhashable type: 'TpuMatch'"))
    }

    fn __getnewargs__<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<(i64, String, String, Bound<'py, PyDict>, f64, Option<Bound<'py, PyAny>>)> {
        Ok((
            self.para,
            self.tpu_file.clone(),
            self.unit_name.clone(),
            self.hits(py)?,
            self.coverage,
            self.tpu(py),
        ))
    }

    fn __getstate__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        dict.set_item("para", self.para)?;
        dict.set_item("tpu_file", &self.tpu_file)?;
        dict.set_item("unit_name", &self.unit_name)?;
        dict.set_item("hits", self.hits(py)?)?;
        dict.set_item("coverage", self.coverage)?;
        match &self.tpu {
            Some(t) => dict.set_item("tpu", t.bind_borrowed(py))?,
            None => dict.set_item("tpu", py.None())?,
        }
        Ok(dict)
    }

    fn __setstate__(&mut self, state: &Bound<PyAny>) -> PyResult<()> {
        let dict = state.cast::<PyDict>()?;
        if let Some(v) = dict.get_item("para")? {
            self.para = v.extract::<i64>()?;
        }
        if let Some(v) = dict.get_item("tpu_file")? {
            self.tpu_file = v.extract::<String>()?;
        }
        if let Some(v) = dict.get_item("unit_name")? {
            self.unit_name = v.extract::<String>()?;
        }
        if let Some(v) = dict.get_item("hits")? {
            self.hits = v.extract()?;
        }
        if let Some(v) = dict.get_item("coverage")? {
            self.coverage = v.extract::<f64>()?;
        }
        if let Some(v) = dict.get_item("tpu")? {
            self.tpu = if v.is_none() { None } else { Some(v.unbind()) };
        }
        Ok(())
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug, Clone)]
pub struct DataDecl {
    pub name: String,
    pub addr: i64,
    pub size: Option<i64>,
    pub lineno: i64,
    pub section: String,
    pub line: String,
    pub type_text: String,
}

#[pymethods]
impl DataDecl {
    #[new]
    #[pyo3(signature = (name, addr, size, lineno, section, line, type_text = String::new()))]
    pub fn new(
        name: String,
        addr: i64,
        size: Option<i64>,
        lineno: i64,
        section: String,
        line: String,
        type_text: String,
    ) -> Self {
        DataDecl { name, addr, size, lineno, section, line, type_text }
    }

    #[getter]
    fn name(&self) -> &str {
        &self.name
    }
    #[setter]
    fn set_name(&mut self, v: String) {
        self.name = v;
    }
    #[getter]
    fn addr(&self) -> i64 {
        self.addr
    }
    #[setter]
    fn set_addr(&mut self, v: i64) {
        self.addr = v;
    }
    #[getter]
    fn size(&self) -> Option<i64> {
        self.size
    }
    #[setter]
    fn set_size(&mut self, v: Option<i64>) {
        self.size = v;
    }
    #[getter]
    fn lineno(&self) -> i64 {
        self.lineno
    }
    #[setter]
    fn set_lineno(&mut self, v: i64) {
        self.lineno = v;
    }
    #[getter]
    fn section(&self) -> &str {
        &self.section
    }
    #[setter]
    fn set_section(&mut self, v: String) {
        self.section = v;
    }
    #[getter]
    fn line(&self) -> &str {
        &self.line
    }
    #[setter]
    fn set_line(&mut self, v: String) {
        self.line = v;
    }
    #[getter]
    fn type_text(&self) -> &str {
        &self.type_text
    }
    #[setter]
    fn set_type_text(&mut self, v: String) {
        self.type_text = v;
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> pyo3::PyResult<bool> {
        let a = (&self.name, self.addr, &self.size, self.lineno, &self.section, &self.line, &self.type_text);
        let b = (&other.name, other.addr, &other.size, other.lineno, &other.section, &other.line, &other.type_text);
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(a == b),
            pyo3::pyclass::CompareOp::Ne => Ok(a != b),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'DataDecl' and 'DataDecl'",
            )),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let r = |s: &str| -> PyResult<String> {
            Ok(s.into_pyobject(py)?.repr()?.to_string())
        };
        let size = match self.size {
            Some(v) => v.to_string(),
            None => "None".to_string(),
        };
        Ok(format!(
            "DataDecl(name={}, addr={}, size={}, lineno={}, section={}, line={}, type_text={})",
            r(&self.name)?,
            self.addr,
            size,
            self.lineno,
            r(&self.section)?,
            r(&self.line)?,
            r(&self.type_text)?,
        ))
    }

    fn __hash__(&self) -> PyResult<isize> {
        Err(pyo3::exceptions::PyTypeError::new_err("unhashable type: 'DataDecl'"))
    }

    fn __getnewargs__(
        &self,
    ) -> (String, i64, Option<i64>, i64, String, String, String) {
        (
            self.name.clone(),
            self.addr,
            self.size,
            self.lineno,
            self.section.clone(),
            self.line.clone(),
            self.type_text.clone(),
        )
    }

    fn __getstate__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        dict.set_item("name", &self.name)?;
        dict.set_item("addr", self.addr)?;
        match self.size {
            Some(v) => dict.set_item("size", v)?,
            None => dict.set_item("size", py.None())?,
        }
        dict.set_item("lineno", self.lineno)?;
        dict.set_item("section", &self.section)?;
        dict.set_item("line", &self.line)?;
        dict.set_item("type_text", &self.type_text)?;
        Ok(dict)
    }

    fn __setstate__(&mut self, state: &Bound<PyAny>) -> PyResult<()> {
        let dict = state.cast::<PyDict>()?;
        if let Some(v) = dict.get_item("name")? {
            self.name = v.extract::<String>()?;
        }
        if let Some(v) = dict.get_item("addr")? {
            self.addr = v.extract::<i64>()?;
        }
        if let Some(v) = dict.get_item("size")? {
            self.size = v.extract::<Option<i64>>()?;
        }
        if let Some(v) = dict.get_item("lineno")? {
            self.lineno = v.extract::<i64>()?;
        }
        if let Some(v) = dict.get_item("section")? {
            self.section = v.extract::<String>()?;
        }
        if let Some(v) = dict.get_item("line")? {
            self.line = v.extract::<String>()?;
        }
        if let Some(v) = dict.get_item("type_text")? {
            self.type_text = v.extract::<String>()?;
        }
        Ok(())
    }
}

pub fn usable_rs(name: &str, reserved: &HashSet<String>) -> bool {
    ident_re().is_match(name) && !reserved.contains(&name.to_lowercase())
}

pub fn decl_size_rs(
    type_text: &str,
    sizes: &HashMap<String, i64>,
) -> PyResult<Option<i64>> {
    let text = type_text.trim().to_lowercase();
    if let Some(size) = sizes.get(&text) {
        return Ok(Some(*size));
    }
    let stripped = type_text.trim();
    if let Some(caps) = array_decl_re().captures(stripped) {
        let n: i64 = caps[1].parse().map_err(|_| {
            pyo3::exceptions::PyOverflowError::new_err("integer out of range")
        })?;
        let n = n.checked_add(1).ok_or_else(|| {
            pyo3::exceptions::PyOverflowError::new_err("integer out of range")
        })?;
        return Ok(Some(n));
    }
    if let Some(caps) = stringn_decl_re().captures(stripped) {
        let n: i64 = caps[1].parse().map_err(|_| {
            pyo3::exceptions::PyOverflowError::new_err("integer out of range")
        })?;
        let n = n.checked_add(1).ok_or_else(|| {
            pyo3::exceptions::PyOverflowError::new_err("integer out of range")
        })?;
        return Ok(Some(n));
    }
    Ok(None)
}

struct RelocView {
    ref_kind: String,
    offset: i64,
}

struct BlockView {
    index: i64,
    code: Vec<u8>,
    relocs: Vec<RelocView>,
}

fn block_views(tpu: &Bound<PyAny>) -> PyResult<Vec<BlockView>> {
    let mut out = Vec::new();
    for item in tpu.getattr("blocks")?.try_iter()? {
        let block = item?;
        let code = block.getattr("code")?;
        let code = match code.cast::<PyBytes>() {
            Ok(b) => b.as_bytes().to_vec(),
            Err(_) => code.extract::<Vec<u8>>()?,
        };
        let mut relocs = Vec::new();
        for r in block.getattr("relocs")?.try_iter()? {
            let reloc = r?;
            relocs.push(RelocView {
                ref_kind: reloc.getattr("ref")?.extract::<String>()?,
                offset: reloc.getattr("offset")?.extract::<i64>()?,
            });
        }
        out.push(BlockView {
            index: block.getattr("index")?.extract::<i64>()?,
            code,
            relocs,
        });
    }
    Ok(out)
}

fn fixup_spans(block: &BlockView) -> Vec<(i64, i64)> {
    let mut spans = Vec::new();
    for r in &block.relocs {
        if r.ref_kind == "pointer" {
            spans.push((r.offset, r.offset + 4));
        } else if r.ref_kind == "offset" || r.ref_kind == "segment" || r.ref_kind == "relative" {
            spans.push((r.offset, r.offset + 2));
        }
    }
    let size = block.code.len() as i64;
    spans
        .into_iter()
        .filter(|(a, _)| *a < size)
        .map(|(a, b)| (a.max(0), b.min(size)))
        .collect()
}

fn verify_at(
    code: &[u8],
    masked: &[u8],
    seg: &[u8],
    eseg: &HashSet<i64>,
    at: i64,
) -> PyResult<bool> {
    for (i, b) in code.iter().enumerate() {
        if masked[i] != 0 {
            continue;
        }
        let j = at + i as i64;
        let sb = match seg.get(j as usize) {
            Some(b) if j >= 0 => *b,
            _ => {
                return Err(pyo3::exceptions::PyIndexError::new_err("index out of range"));
            }
        };
        if *b != sb && !eseg.contains(&j) && !eseg.contains(&(j - 1)) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn block_hits(
    code: &[u8],
    spans: &[(i64, i64)],
    seg: &[u8],
    eseg: &HashSet<i64>,
    max_anchor_hits: i64,
) -> PyResult<Vec<i64>> {
    if code.is_empty() || code.len() > seg.len() {
        return Ok(Vec::new());
    }
    let mut masked = vec![0u8; code.len()];
    for (a, b) in spans {
        for i in *a..(*b).min(code.len() as i64) {
            if i >= 0 {
                masked[i as usize] = 1;
            }
        }
    }
    let mut runs: Vec<(i64, Vec<u8>)> = Vec::new();
    let mut i = 0i64;
    while i + 4 <= code.len() as i64 && runs.len() < 8 {
        if !masked[i as usize..(i + 4) as usize].iter().any(|m| *m != 0) {
            runs.push((i, code[i as usize..(i + 4) as usize].to_vec()));
            i += 4;
        } else {
            i += 1;
        }
    }
    let mut hits: HashSet<i64> = HashSet::new();
    for (off, sig) in &runs {
        let mut n = 0i64;
        let mut at = crate::stockunits::find_from(seg, sig, 0);
        while let Some(found) = at {
            if n >= max_anchor_hits {
                return Ok(Vec::new());
            }
            let s = found as i64 - off;
            if s >= 0 && verify_at(code, &masked, seg, eseg, s)? {
                hits.insert(s);
            }
            n += 1;
            at = crate::stockunits::find_from(seg, sig, found + 1);
        }
    }
    if runs.is_empty() && code.len() <= 1024 {
        for s in 0..=(seg.len() as i64 - code.len() as i64) {
            if verify_at(code, &masked, seg, eseg, s)? {
                hits.insert(s);
                if hits.len() > 1 {
                    break;
                }
            }
        }
    }
    let mut out: Vec<i64> = hits.into_iter().collect();
    out.sort();
    Ok(out)
}

pub fn match_one_rs(
    tpu: &Bound<PyAny>,
    seg: &[u8],
    eseg: &HashSet<i64>,
    max_anchor_hits: i64,
) -> PyResult<(IndexMap<i64, i64>, f64)> {
    let blocks = block_views(tpu)?;
    let mut hits = IndexMap::new();
    for b in &blocks {
        let found = block_hits(&b.code, &fixup_spans(b), seg, eseg, max_anchor_hits)?;
        if found.len() == 1 {
            hits.insert(b.index, found[0]);
        }
    }
    let mut ordered: Vec<i64> = hits.keys().copied().collect();
    ordered.sort();
    for pair in ordered.windows(2) {
        let (prev, cur) = (pair[0], pair[1]);
        let at = if prev < 0 { blocks.len() as i64 + prev } else { prev };
        let prev_len = match blocks.get(at as usize) {
            Some(b) if at >= 0 => b.code.len() as i64,
            _ => {
                return Err(pyo3::exceptions::PyIndexError::new_err(
                    "list index out of range",
                ));
            }
        };
        if hits[&cur] < hits[&prev] + prev_len {
            return Ok((IndexMap::new(), 0.0));
        }
    }
    let total: i64 = blocks.iter().map(|b| b.code.len() as i64).sum();
    if total == 0 {
        return Ok((IndexMap::new(), 0.0));
    }
    let mut matched = 0i64;
    for i in hits.keys() {
        let at = if *i < 0 { blocks.len() as i64 + i } else { *i };
        match blocks.get(at as usize) {
            Some(b) if at >= 0 => matched += b.code.len() as i64,
            _ => {
                return Err(pyo3::exceptions::PyIndexError::new_err(
                    "list index out of range",
                ));
            }
        }
    }
    Ok((hits, matched as f64 / total as f64))
}

pub fn tpu_proc_names_rs(
    blocks: &[(i64, i64)],
    entries: &[(Option<i64>, i64)],
    by_entry: &[(i64, String)],
    hits: &HashMap<i64, i64>,
) -> IndexMap<i64, String> {
    let by_entry: HashMap<i64, &String> =
        by_entry.iter().map(|(e, n)| (*e, n)).collect();
    let _starts: HashMap<i64, i64> = blocks.iter().map(|(i, _)| *i).zip(
        blocks.iter().scan(0, |pos, (_, len)| {
            let start = *pos;
            *pos += len;
            Some(start)
        }),
    ).collect();
    let mut names = IndexMap::new();
    for (k, (block, offset)) in entries.iter().enumerate() {
        let Some(block) = block else {
            continue;
        };
        let Some(base) = hits.get(block) else {
            continue;
        };
        let Some(proc) = by_entry.get(&(k as i64)) else {
            continue;
        };
        let off = base.wrapping_add(*offset);
        match names.get(&off) {
            Some(prev) if prev != *proc => {
                names.shift_remove(&off);
            }
            Some(_) => {}
            None => {
                names.insert(off, (*proc).clone());
            }
        }
    }
    let _ = blocks;
    names
}

pub fn var_fixup_addrs_rs(
    tpu: &Bound<PyAny>,
    hits: &HashMap<i64, i64>,
    seg: &[u8],
    want_unit: Option<i64>,
) -> PyResult<IndexMap<i64, i64>> {
    let want_unit = match want_unit {
        Some(w) => Some(w),
        None => tpu.getattr("self_unit_num")?.extract::<Option<i64>>()?,
    };
    let mut votes: IndexMap<i64, HashMap<i64, i64>> = IndexMap::new();
    for item in tpu.getattr("blocks")?.try_iter()? {
        let block = item?;
        let index: i64 = block.getattr("index")?.extract()?;
        let Some(base) = hits.get(&index) else {
            continue;
        };
        for r in block.getattr("relocs")?.try_iter()? {
            let reloc = r?;
            let target: String = reloc.getattr("target")?.extract()?;
            let unit_num: i64 = reloc.getattr("unit_num")?.extract()?;
            let ref_kind: String = reloc.getattr("ref")?.extract()?;
            if target != "var"
                || Some(unit_num) != want_unit
                || (ref_kind != "offset" && ref_kind != "pointer")
            {
                continue;
            }
            let offset: i64 = reloc.getattr("offset")?.extract()?;
            let start = base.saturating_add(offset);
            if start.saturating_add(2) > seg.len() as i64 {
                continue;
            }
            let raw = crate::stockunits::py_slice_bytes(seg, start, start.saturating_add(2));
            let linked = match raw.len() {
                0 => 0,
                1 => raw[0] as i64,
                _ => raw[0] as i64 | ((raw[1] as i64) << 8),
            };
            let roffset: i64 = reloc.getattr("roffset")?.extract()?;
            let rblock: i64 = reloc.getattr("rblock")?.extract()?;
            *votes.entry(rblock).or_default().entry(linked.wrapping_sub(roffset)).or_insert(0) += 1;
        }
    }
    let mut out = IndexMap::new();
    for (block, counter) in &votes {
        if counter.len() == 1 {
            out.insert(*block, *counter.keys().next().unwrap());
        }
    }
    Ok(out)
}

pub fn fit_var_base_rs(
    tpu: &Bound<PyAny>,
    addrs: &HashMap<i64, i64>,
) -> PyResult<Option<(i64, IndexMap<i64, i64>)>> {
    let mut sizes = Vec::new();
    for item in tpu.getattr("var_blocks")?.try_iter()? {
        sizes.push(item?.getattr("size")?.extract::<i64>()?);
    }
    if sizes.is_empty() {
        return Ok(None);
    }
    let mut cum = Vec::with_capacity(sizes.len());
    let mut pos = 0i64;
    for size in &sizes {
        cum.push(pos);
        pos += size;
    }
    let n = cum.len() as i64;
    let mut votes: HashSet<(i64, i64)> = HashSet::new();
    for (rblock, addr) in addrs {
        if rblock % 8 != 0 {
            continue;
        }
        let idx = rblock / 8;
        if idx < n {
            votes.insert((idx, *addr));
        }
    }
    let mut scored: Vec<(i64, i64)> = Vec::new();
    let bases: HashSet<i64> =
        votes.iter().map(|(idx, addr)| addr.wrapping_sub(cum[*idx as usize])).collect();
    for base in bases {
        let fits = votes
            .iter()
            .filter(|(idx, addr)| addr.wrapping_sub(base) == cum[*idx as usize])
            .count() as i64;
        if fits >= 2 {
            scored.push((fits, base));
        }
    }
    scored.sort_by(|a, b| b.cmp(a));
    if scored.is_empty() || (scored.len() > 1 && scored[0].0 == scored[1].0) {
        return Ok(None);
    }
    let base = scored[0].1;
    let mut out = IndexMap::new();
    for (idx, addr) in &votes {
        out.insert(*idx, *addr);
    }
    let _ = base;
    Ok(Some((scored[0].1, out)))
}

pub fn decl_block_of_rs(
    line: &str,
    by_addr: &Bound<PyAny>,
    sizes: &HashMap<String, i64>,
) -> PyResult<Option<i64>> {
    let stripped = line.trim_end();
    let caps = match decl_line_re().captures(stripped) {
        Some(c) => c,
        None => return Ok(None),
    };
    let addr_m = match ds_addr_re().captures(line) {
        Some(c) => c,
        None => return Ok(None),
    };
    let addr = match i64::from_str_radix(&addr_m[1], 16) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    let size = match decl_size_rs(&caps[2], sizes) {
        Ok(Some(v)) => v,
        _ => return Ok(None),
    };
    let group = match by_addr.get_item(addr) {
        Ok(g) => g,
        Err(e) if e.is_instance_of::<pyo3::exceptions::PyKeyError>(by_addr.py()) => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let mut cands: Vec<(i64, String, i64)> = Vec::new();
    for item in group.try_iter()? {
        let var = item?;
        cands.push((
            var.getattr("size")?.extract::<i64>()?,
            var.getattr("name")?.extract::<String>()?,
            var.getattr("block")?.extract::<i64>()?,
        ));
    }
    let mut matching: Vec<(i64, String, i64)> =
        cands.into_iter().filter(|(s, _, _)| *s == size).collect();
    if matching.len() != 1 {
        let name = &caps[1];
        matching = matching.into_iter().filter(|(_, n, _)| n == name).collect();
        if matching.len() != 1 {
            return Ok(None);
        }
    }
    Ok(Some(matching[0].2))
}

fn section_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(interface|implementation)\b").expect("re"))
}

fn var_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^var\b").expect("re"))
}

fn keyword_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(procedure|function|begin|const|type|end\.)").expect("re"))
}

pub fn data_decls_rs(
    text: &str,
    sizes: &HashMap<String, i64>,
) -> PyResult<Vec<DataDecl>> {
    let mut decls = Vec::new();
    let mut section: Option<String> = None;
    let mut invar = false;
    for (number, line) in splitlines_py(text, false).iter().enumerate() {
        if section_re().is_match(line) {
            section = Some(
                if line.starts_with("interface") {
                    "interface".to_string()
                } else {
                    "implementation".to_string()
                },
            );
            invar = false;
        } else if var_re().is_match(line) {
            invar = true;
        } else if keyword_re().is_match(line) {
            invar = false;
        } else if invar && section.is_some() {
            let caps = match decl_line_re().captures(line.trim_end()) {
                Some(c) => c,
                None => continue,
            };
            let name = caps[1].to_string();
            let type_text = caps[2].to_string();
            let mut addr = if data_name_re().is_match(&name) {
                match i64::from_str_radix(&name[1..], 16) {
                    Ok(v) => v,
                    Err(_) => {
                        return Err(pyo3::exceptions::PyOverflowError::new_err(
                            "integer out of range",
                        ));
                    }
                }
            } else {
                -1
            };
            if addr >= 0 {
                if let Some(c) = ds_comment_re().captures(line) {
                    match i64::from_str_radix(&c[1], 16) {
                        Ok(v) if v == addr => {}
                        _ => addr = -1,
                    }
                }
            }
            decls.push(DataDecl {
                name,
                addr,
                size: decl_size_rs(&type_text, sizes)?,
                lineno: number as i64 + 1,
                section: section.clone().unwrap(),
                line: line.clone(),
                type_text,
            });
        }
    }
    Ok(decls)
}

pub fn decls_by_addr_rs(
    decls: &Bound<PyAny>,
) -> PyResult<IndexMap<i64, Py<PyAny>>> {
    let mut by_addr = IndexMap::new();
    for item in decls.try_iter()? {
        let d = item?;
        let addr: i64 = d.getattr("addr")?.extract()?;
        let size: Option<i64> = d.getattr("size")?.extract()?;
        if addr >= 0 && size.is_some_and(|s| s != 0) {
            by_addr.entry(addr).or_insert_with(|| d.unbind());
        }
    }
    Ok(by_addr)
}

pub fn insert_tpu_notes_rs(
    texts: &Bound<PyAny>,
    matches: &Bound<PyAny>,
    code_units: &Bound<PyAny>,
    renamed: &Bound<PyAny>,
) -> PyResult<()> {
    for item in matches.call_method("items", (), None)?.try_iter()? {
        let (para, m): (i64, Bound<PyAny>) = item?.extract()?;
        let owner = format!("{}.PAS", code_units.get_item(para)?.get_item(0)?.extract::<String>()?);
        if texts.get_item(&owner)?.is_none() {
            continue;
        }
        let mut note = format!("{{ TPU symbols from {} }}\n", m.getattr("tpu_file")?.extract::<String>()?);
        let now = renamed.call_method("get", (&owner, &owner), None)?.extract::<String>()?;
        if now != owner {
            note += &format!("{{ original paragraph {}h }}\n", crate::segments::hex4(para));
        }
        let old: String = texts.get_item(&owner)?.extract()?;
        texts.set_item(&owner, note + &old)?;
    }
    Ok(())
}

pub fn code_mask_rs(text: &str) -> Vec<u8> {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut mask = vec![1u8; n];
    let blank = |mask: &mut [u8], i: usize, j: usize| {
        for k in i..j.min(n) {
            if chars[k] != '\n' {
                mask[k] = 0;
            }
        }
    };
    let mut i = 0;
    while i < n {
        let c = chars[i];
        if c == '\'' {
            let mut j = i + 1;
            while j < n {
                if chars[j] == '\'' {
                    if j + 1 < n && chars[j + 1] == '\'' {
                        j += 2;
                        continue;
                    }
                    j += 1;
                    break;
                }
                j += 1;
            }
            blank(&mut mask, i, j);
            i = j;
        } else if c == '{' {
            let mut j = i + 1;
            while j < n && chars[j] != '}' {
                j += 1;
            }
            if j < n {
                j += 1;
                blank(&mut mask, i, j);
                i = j;
            } else {
                blank(&mut mask, i, n);
                i = n;
            }
        } else if c == '(' && i + 1 < n && chars[i + 1] == '*' {
            let mut j = i + 2;
            while j + 1 < n && !(chars[j] == '*' && chars[j + 1] == ')') {
                j += 1;
            }
            if j + 1 < n {
                blank(&mut mask, i, j + 2);
                i = j + 2;
            } else {
                blank(&mut mask, i, n);
                i = n;
            }
        } else if c == '/' && i + 1 < n && chars[i + 1] == '/' {
            let mut j = i + 2;
            while j < n && chars[j] != '\n' {
                j += 1;
            }
            blank(&mut mask, i, j);
            i = j;
        } else if c == '^' && i + 1 < n && chars[i + 1].is_alphabetic() {
            blank(&mut mask, i, i + 2);
            i += 2;
        } else {
            i += 1;
        }
    }
    mask
}

pub fn code_only_rs(text: &str) -> String {
    let mask = code_mask_rs(text);
    text.chars()
        .zip(mask.iter())
        .map(|(ch, m)| if *m != 0 { ch } else { ' ' })
        .collect()
}

pub fn wrap_long_lines_rs(py: Python<'_>, text: &str, limit: i64) -> PyResult<String> {
    let mut out = Vec::new();
    for line in splitlines_py(text, true) {
        let mut body = line.trim_end_matches('\n').to_string();
        while body.chars().count() as i64 > limit {
            let mask = code_mask_rs(&body);
            let chars: Vec<char> = body.chars().collect();
            let indent = chars.len() - chars.iter().skip_while(|c| **c == ' ').count();
            let mut cut: Option<usize> = None;
            let top = ((chars.len() as i64 - 2).min(limit)) as usize;
            let mut i = top as i64;
            while i > indent as i64 {
                let iu = i as usize;
                if chars[iu] == ' ' && mask[iu] != 0 && mask[iu - 1] != 0 && mask[iu + 1] != 0 {
                    cut = Some(iu);
                    break;
                }
                i -= 1;
            }
            match cut {
                Some(cut) => {
                    let rest: String = chars[cut + 1..].iter().collect();
                    out.push(chars[..cut].iter().collect::<String>() + "\n");
                    body = " ".repeat(indent + 2) + &rest;
                }
                None => {
                    let head: String = chars.iter().take(60).collect();
                    let r = head.as_str().into_pyobject(py)?.repr()?.to_string();
                    return Err(pyo3::exceptions::PyValueError::new_err(format!(
                        "unwrappable line: {}",
                        r
                    )));
                }
            }
        }
        let ending = if line.ends_with('\n') { "\n" } else { "" };
        if body.is_empty() {
            out.push(ending.to_string());
        } else {
            out.push(body + ending);
        }
    }
    Ok(out.join(""))
}

pub(crate) fn re_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            out.push(c);
        } else {
            out.push('\\');
            out.push(c);
        }
    }
    out
}

fn pattern_error(py: Python<'_>, msg: String) -> PyResult<String> {
    Err(PyErr::from_value(
        py.import("re")?
            .getattr("PatternError")?
            .call1((msg,))?,
    ))
}

pub(crate) fn expand_replacement(
    py: Python<'_>,
    template: &str,
    full: &str,
) -> PyResult<String> {
    let mut out = String::new();
    let chars: Vec<char> = template.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '\\' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        let bs = i;
        i += 1;
        if i >= chars.len() {
            return pattern_error(
                py,
                format!("bad escape (end of pattern) at position {}", bs),
            );
        }
        let c = chars[i];
        if c == 'g' {
            if chars.get(i + 1) != Some(&'<') {
                return pattern_error(py, format!("missing < at position {}", i + 1));
            }
            let mut j = i + 2;
            while j < chars.len() && chars[j] != '>' {
                j += 1;
            }
            if j >= chars.len() {
                if j == i + 2 {
                    return pattern_error(
                        py,
                        format!("missing group name at position {}", i + 2),
                    );
                }
                return pattern_error(
                    py,
                    format!("missing >, unterminated name at position {}", i + 2),
                );
            }
            let name: String = chars[i + 2..j].iter().collect();
            if name.is_empty() {
                return pattern_error(
                    py,
                    format!("missing group name at position {}", i + 2),
                );
            }
            if name.chars().all(|c| c.is_ascii_digit()) {
                let norm = name.trim_start_matches('0');
                let norm = if norm.is_empty() { "0" } else { norm };
                if norm == "0" {
                    out.push_str(full);
                } else {
                    return pattern_error(
                        py,
                        format!("invalid group reference {} at position {}", norm, i + 2),
                    );
                }
                i = j + 1;
                continue;
            }
            let ident: bool = name
                .as_str()
                .into_pyobject(py)?
                .call_method("isidentifier", (), None)?
                .extract()?;
            if ident {
                return Err(pyo3::exceptions::PyIndexError::new_err(format!(
                    "unknown group name '{}'",
                    name
                )));
            }
            return pattern_error(
                py,
                format!("bad character in group name '{}' at position {}", name, i + 2),
            );
        }
        if c.is_ascii_digit() {
            let mut run = 0;
            while i + run < chars.len() && chars[i + run].is_ascii_digit() {
                run += 1;
            }
            if c == '0' {
                let mut take = 0;
                while take < run.min(3) && ('0'..='7').contains(&chars[i + take]) {
                    take += 1;
                }
                let digits: String = chars[i..i + take].iter().collect();
                let value = u32::from_str_radix(&digits, 8).unwrap();
                if value > 0o377 {
                    return pattern_error(
                        py,
                        format!("octal escape value \\{} outside of range 0-0o377 at position {}", digits, bs),
                    );
                }
                out.push(char::from_u32(value).unwrap());
                i += take;
                continue;
            }
            if run >= 3
                && ('0'..='7').contains(&chars[i])
                && ('0'..='7').contains(&chars[i + 1])
                && ('0'..='7').contains(&chars[i + 2])
            {
                let digits: String = chars[i..i + 3].iter().collect();
                let value = u32::from_str_radix(&digits, 8).unwrap();
                if value > 0o377 {
                    return pattern_error(
                        py,
                        format!("octal escape value \\{} outside of range 0-0o377 at position {}", digits, bs),
                    );
                }
                out.push(char::from_u32(value).unwrap());
                i += 3;
                continue;
            }
            let take = run.min(2);
            let num: String = chars[i..i + take].iter().collect();
            return pattern_error(
                py,
                format!("invalid group reference {} at position {}", num, i),
            );
        }
        match c {
            'a' => out.push('\x07'),
            'b' => out.push('\x08'),
            'f' => out.push('\x0C'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'v' => out.push('\x0B'),
            '\\' => out.push('\\'),
            c if c.is_ascii_alphabetic() => {
                return pattern_error(py, format!("bad escape \\{} at position {}", c, bs));
            }
            _ => {
                out.push('\\');
                out.push(c);
            }
        }
        i += 1;
    }
    Ok(out)
}

pub fn swap_code_rs(
    py: Python<'_>,
    text: &str,
    swaps: &[(String, String)],
) -> PyResult<String> {
    if swaps.is_empty() {
        return Ok(text.to_string());
    }
    let mask = code_mask_rs(text);
    let chars: Vec<char> = text.chars().collect();
    let mut patterns: Vec<(Regex, String)> = Vec::with_capacity(swaps.len());
    for (old, new) in swaps {
        patterns.push((
            Regex::new(&format!("\\b{}\\b", re_escape(old)))
                .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?,
            new.clone(),
        ));
    }
    // re.sub parses templates eagerly: errors raise even with no match.
    for (_, new) in &patterns {
        expand_replacement(py, new, "")?;
    }
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let mut j = i;
        while j < chars.len() && mask[j] == mask[i] {
            j += 1;
        }
        let run: String = chars[i..j].iter().collect();
        if mask[i] != 0 {
            let mut run = run;
            for (pattern, new) in &patterns {
                let mut replaced = String::new();
                let mut last = 0;
                for m in pattern.find_iter(&run) {
                    replaced.push_str(&run[last..m.start()]);
                    replaced.push_str(&expand_replacement(py, new, m.as_str())?);
                    last = m.end();
                }
                replaced.push_str(&run[last..]);
                run = replaced;
            }
            out.push_str(&run);
        } else {
            out.push_str(&run);
        }
        i = j;
    }
    Ok(out)
}

pub mod bridge {
    use pyo3::prelude::*;

    #[pyfunction]
    fn match_one(
        tpu: &Bound<PyAny>,
        seg: &Bound<PyAny>,
        eseg: &Bound<PyAny>,
        max_anchor_hits: i64,
    ) -> PyResult<(indexmap::IndexMap<i64, i64>, f64)> {
        let seg = super::bytes_of(seg)?;
        let mut eseg_set = std::collections::HashSet::new();
        for item in eseg.try_iter()? {
            eseg_set.insert(item?.extract::<i64>()?);
        }
        super::match_one_rs(tpu, &seg, &eseg_set, max_anchor_hits)
    }

    #[pyfunction]
    fn tpu_proc_names(
        blocks: Vec<(i64, i64)>,
        entries: Vec<(Option<i64>, i64)>,
        by_entry: Vec<(i64, String)>,
        hits: std::collections::HashMap<i64, i64>,
    ) -> PyResult<indexmap::IndexMap<i64, String>> {
        Ok(super::tpu_proc_names_rs(&blocks, &entries, &by_entry, &hits))
    }

    #[pyfunction]
    fn usable(name: &str, reserved: &Bound<PyAny>) -> PyResult<bool> {
        let mut set = std::collections::HashSet::new();
        for item in reserved.try_iter()? {
            set.insert(item?.extract::<String>()?);
        }
        Ok(super::usable_rs(name, &set))
    }

    #[pyfunction]
    fn decl_size(
        type_text: &str,
        sizes: std::collections::HashMap<String, i64>,
    ) -> PyResult<Option<i64>> {
        super::decl_size_rs(type_text, &sizes)
    }

    #[pyfunction]
    fn data_decls(
        text: &str,
        sizes: std::collections::HashMap<String, i64>,
    ) -> PyResult<Vec<super::DataDecl>> {
        super::data_decls_rs(text, &sizes)
    }

    #[pyfunction]
    fn decls_by_addr(
        decls: &Bound<PyAny>,
    ) -> PyResult<indexmap::IndexMap<i64, Py<PyAny>>> {
        super::decls_by_addr_rs(decls)
    }

    #[pyfunction]
    fn sized_decl(name: &str, addr: i64, size: i64, gap: bool) -> PyResult<String> {
        super::sized_decl_rs(name, addr, size, gap)
    }

    #[pyfunction]
    fn var_decl(
        name: &str,
        addr: i64,
        size: i64,
        kind: &str,
        note: &str,
    ) -> PyResult<String> {
        super::var_decl_rs(name, addr, size, kind, note)
    }

    #[pyfunction]
    fn decl_block_of(
        line: &str,
        by_addr: &Bound<PyAny>,
        sizes: std::collections::HashMap<String, i64>,
    ) -> PyResult<Option<i64>> {
        super::decl_block_of_rs(line, by_addr, &sizes)
    }

    #[pyfunction]
    fn var_fixup_addrs(
        tpu: &Bound<PyAny>,
        hits: std::collections::HashMap<i64, i64>,
        seg: &Bound<PyAny>,
        want_unit: Option<i64>,
    ) -> PyResult<indexmap::IndexMap<i64, i64>> {
        let seg = super::bytes_of(seg)?;
        super::var_fixup_addrs_rs(tpu, &hits, &seg, want_unit)
    }

    #[pyfunction]
    fn fit_var_base(
        tpu: &Bound<PyAny>,
        addrs: std::collections::HashMap<i64, i64>,
    ) -> PyResult<Option<(i64, indexmap::IndexMap<i64, i64>)>> {
        super::fit_var_base_rs(tpu, &addrs)
    }

    #[pyfunction]
    fn split_leading_banners(
        lines: Vec<String>,
        prefixes: Vec<String>,
    ) -> (Vec<String>, Vec<String>) {
        super::split_leading_banners_rs(&lines, &prefixes)
    }

    #[pyfunction]
    fn trail_banners(
        unit_line: &str,
        banners: Vec<String>,
        priority: Vec<String>,
    ) -> PyResult<String> {
        super::trail_banners_rs(unit_line, &banners, &priority)
    }

    #[pyfunction]
    fn insert_tpu_notes(
        texts: &Bound<PyAny>,
        matches: &Bound<PyAny>,
        code_units: &Bound<PyAny>,
        renamed: &Bound<PyAny>,
    ) -> PyResult<()> {
        super::insert_tpu_notes_rs(texts, matches, code_units, renamed)
    }

    #[pyfunction]
    fn code_mask(
        py: Python<'_>,
        text: &str,
    ) -> Py<pyo3::types::PyByteArray> {
        pyo3::types::PyByteArray::new(py, &super::code_mask_rs(text)).unbind()
    }

    #[pyfunction]
    fn code_only(text: &str) -> String {
        super::code_only_rs(text)
    }

    #[pyfunction]
    fn wrap_long_lines(
        py: Python<'_>,
        text: &str,
        limit: i64,
    ) -> PyResult<String> {
        super::wrap_long_lines_rs(py, text, limit)
    }

    #[pyfunction]
    fn swap_code(
        py: Python<'_>,
        text: &str,
        swaps: Vec<(String, String)>,
    ) -> PyResult<String> {
        super::swap_code_rs(py, text, &swaps)
    }

    #[pyfunction]
    fn pad_to_total(text: &str, total: i64) -> String {
        super::pad_to_total_rs(text, total)
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_class::<super::TpuMatch>()?;
        m.add_class::<super::DataDecl>()?;
        m.add_function(wrap_pyfunction!(match_one, m)?)?;
        m.add_function(wrap_pyfunction!(tpu_proc_names, m)?)?;
        m.add_function(wrap_pyfunction!(usable, m)?)?;
        m.add_function(wrap_pyfunction!(decl_size, m)?)?;
        m.add_function(wrap_pyfunction!(data_decls, m)?)?;
        m.add_function(wrap_pyfunction!(decls_by_addr, m)?)?;
        m.add_function(wrap_pyfunction!(sized_decl, m)?)?;
        m.add_function(wrap_pyfunction!(var_decl, m)?)?;
        m.add_function(wrap_pyfunction!(decl_block_of, m)?)?;
        m.add_function(wrap_pyfunction!(var_fixup_addrs, m)?)?;
        m.add_function(wrap_pyfunction!(fit_var_base, m)?)?;
        m.add_function(wrap_pyfunction!(split_leading_banners, m)?)?;
        m.add_function(wrap_pyfunction!(trail_banners, m)?)?;
        m.add_function(wrap_pyfunction!(insert_tpu_notes, m)?)?;
        m.add_function(wrap_pyfunction!(code_mask, m)?)?;
        m.add_function(wrap_pyfunction!(code_only, m)?)?;
        m.add_function(wrap_pyfunction!(wrap_long_lines, m)?)?;
        m.add_function(wrap_pyfunction!(swap_code, m)?)?;
        m.add_function(wrap_pyfunction!(pad_to_total, m)?)?;
        Ok(())
    }
}

pub fn sized_decl_rs(name: &str, addr: i64, size: i64, gap: bool) -> PyResult<String> {
    let type_text = if size == 1 {
        "Byte".to_string()
    } else if size == 2 {
        "Word".to_string()
    } else {
        let top = size.checked_sub(1).ok_or_else(|| {
            pyo3::exceptions::PyOverflowError::new_err("integer out of range")
        })?;
        format!("array[0..{}] of Byte", top)
    };
    if gap {
        return Ok(format!(
            "  {}: {}; {{ unreferenced gap at ds:{}h }}",
            name,
            type_text,
            crate::segments::hex4(addr)
        ));
    }
    Ok(format!("  {}: {}; {{ ds:{}h }}", name, type_text, crate::segments::hex4(addr)))
}

pub fn var_decl_rs(name: &str, addr: i64, size: i64, kind: &str, note: &str) -> PyResult<String> {
    let type_text = if kind == "string" && size >= 2 {
        if size == 256 {
            "string".to_string()
        } else {
            let maxlen = if size % 2 != 0 { size - 1 } else { size - 2 };
            if maxlen >= 1 {
                format!("string[{}]", maxlen)
            } else {
                let top = size.checked_sub(1).ok_or_else(|| {
                    pyo3::exceptions::PyOverflowError::new_err("integer out of range")
                })?;
                format!("array[0..{}] of Byte", top)
            }
        }
    } else if matches!(
        kind,
        "ShortInt"
            | "Byte"
            | "Char"
            | "Boolean"
            | "Word"
            | "Integer"
            | "LongInt"
            | "Real"
            | "Pointer"
            | "file"
            | "Text"
    ) {
        kind.to_string()
    } else if size == 1 {
        "Byte".to_string()
    } else if size == 2 {
        "Word".to_string()
    } else {
        let top = size.checked_sub(1).ok_or_else(|| {
            pyo3::exceptions::PyOverflowError::new_err("integer out of range")
        })?;
        format!("array[0..{}] of Byte", top)
    };
    Ok(format!(
        "  {}: {}; {{ ds:{}h{} }}",
        name,
        type_text,
        crate::segments::hex4(addr),
        note
    ))
}

pub fn pad_to_total_rs(text: &str, total: i64) -> String {
    let lines = splitlines_py(text, false);
    let mut lines = lines;
    if (lines.len() as i64) < total && !lines.is_empty() && lines[lines.len() - 1] == "end." {
        let need = (total - lines.len() as i64) as usize;
        let mut grown = lines[..lines.len() - 1].to_vec();
        grown.extend(std::iter::repeat(String::new()).take(need));
        grown.push(lines[lines.len() - 1].clone());
        lines = grown;
    }
    let mut out = lines.join("\n");
    if text.ends_with('\n') {
        out.push('\n');
    }
    out
}

pub fn split_leading_banners_rs(
    lines: &[String],
    prefixes: &[String],
) -> (Vec<String>, Vec<String>) {
    let mut top = 0;
    while top < lines.len() && prefixes.iter().any(|p| lines[top].starts_with(p)) {
        top += 1;
    }
    (lines[..top].to_vec(), lines[top..].to_vec())
}

pub fn trail_banners_rs(
    unit_line: &str,
    banners: &[String],
    priority: &[String],
) -> PyResult<String> {
    let mut order: Vec<(usize, &String)> = Vec::new();
    for b in banners {
        let mut found = None;
        for (i, p) in priority.iter().enumerate() {
            if b.starts_with(p) {
                found = Some(i);
                break;
            }
        }
        match found {
            Some(i) => order.push((i, b)),
            None => {
                return Err(pyo3::exceptions::PyStopIteration::new_err(()));
            }
        }
    }
    order.sort_by_key(|(i, _)| *i);
    let mut line = unit_line.to_string();
    for (_, note) in order {
        if line.chars().count() + 1 + note.chars().count() > 127 {
            continue;
        }
        line.push(' ');
        line.push_str(note);
    }
    Ok(line)
}
