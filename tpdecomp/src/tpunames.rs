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
    use pyo3::types::PyDict;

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

    /// `tpunames._masked` twin: `any(a <= i < b for a, b in spans)`.
    #[pyfunction(name = "masked")]
    fn masked_twin(
        code: &Bound<PyAny>,
        spans: &Bound<PyAny>,
        i: &Bound<PyAny>,
    ) -> PyResult<bool> {
        let _ = code;
        for span in spans.try_iter()? {
            let span = span?;
            let parts = crate::tpu::unpack_exact(&span, 2)?;
            if parts[0].le(i)? && i.lt(&parts[1])? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// `tpunames._verify_at` twin: full block match at `at` under masks.
    #[pyfunction(name = "verify_at")]
    fn verify_at_twin(
        code: &Bound<PyAny>,
        masked: &Bound<PyAny>,
        seg: &Bound<PyAny>,
        eseg: &Bound<PyAny>,
        at: &Bound<PyAny>,
    ) -> PyResult<bool> {
        let n = code.len()?;
        for idx in 0..n {
            if masked.get_item(idx)?.is_truthy()? {
                continue;
            }
            let j = at.add(idx)?;
            let sb = seg.get_item(&j)?;
            if code.get_item(idx)?.ne(&sb)?
                && !eseg.contains(&j)?
                && !eseg.contains(&j.sub(1)?)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Unpack one 2-tuple with exact errors.
    fn unpack_pair2<'py>(
        item: &Bound<'py, PyAny>,
    ) -> PyResult<[Bound<'py, PyAny>; 2]> {
        let parts = crate::tpu::unpack_exact(item, 2)?;
        Ok([parts[0].clone(), parts[1].clone()])
    }

    /// `tpunames._fixup_spans` twin: half-open masked spans of a block.
    #[pyfunction(name = "fixup_spans")]
    fn fixup_spans_twin(
        py: Python<'_>,
        tpu_block: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let builtins = py.import("builtins")?;
        let spans = pyo3::types::PyList::empty(py);
        for r in tpu_block.getattr("relocs")?.try_iter()? {
            let r = r?;
            if r.getattr("ref")?.eq("pointer")? {
                let a = r.getattr("offset")?;
                let b = r.getattr("offset")?.add(4)?;
                spans.append(pyo3::types::PyTuple::new(
                    py,
                    [a, b],
                )?)?;
            } else {
                let rf = r.getattr("ref")?;
                if rf.eq("offset")?
                    || rf.eq("segment")?
                    || rf.eq("relative")?
                {
                    let a = r.getattr("offset")?;
                    let b = r.getattr("offset")?.add(2)?;
                    spans.append(pyo3::types::PyTuple::new(
                        py,
                        [a, b],
                    )?)?;
                }
            }
        }
        let size = tpu_block.getattr("code")?.len()?;
        let out = pyo3::types::PyList::empty(py);
        for s in spans.try_iter()? {
            let s = s?;
            let ab = unpack_pair2(&s)?;
            if ab[0].lt(size)? {
                let lo =
                    builtins.call_method1("max", (0, &ab[0]))?;
                let hi = builtins.call_method1(
                    "min",
                    (size, &ab[1]),
                )?;
                out.append(pyo3::types::PyTuple::new(
                    py,
                    [lo, hi],
                )?)?;
            }
        }
        Ok(out.into_any().unbind())
    }

    /// `tpunames._anchor_string_tags` twin: string-slot tags per TPU.
    #[pyfunction]
    fn anchor_string_tags(
        py: Python<'_>,
        tpu: &Bound<PyAny>,
        fitted: &Bound<PyAny>,
        decls: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let tpunames = py.import("tpdecomp.tpunames")?;
        let by_addr = tpunames
            .getattr("_decls_by_addr")?
            .call1((decls,))?;
        let anchored = pyo3::types::PySet::empty(py)?;
        for var in tpu.getattr("vars")?.try_iter()? {
            let var = var?;
            if !fitted.contains(var.getattr("block")?)?
                || var.getattr("kind")?.is_truthy()?
            {
                continue;
            }
            let key = fitted
                .get_item(var.getattr("block")?)?
                .add(var.getattr("offset")?)?;
            let d = by_addr.call_method1("get", (key,))?;
            if d.is_none() {
                continue;
            }
            if !d.getattr("size")?.eq(var.getattr("size")?)? {
                continue;
            }
            let text = d
                .getattr("type_text")?
                .call_method0("strip")?
                .call_method0("lower")?;
            // NOTE: `_STRING_DECL` is undefined in `_py` (only
            // `_STRINGN_DECL` exists), so a non-"string" text
            // raises NameError there; LOAD_GLOBAL order (module,
            // then builtins) replays exactly, bug included.
            let hit = text.eq("string")?;
            let matched = if hit {
                true
            } else {
                let decl = match tpunames.getattr("_STRING_DECL") {
                    Ok(d) => d,
                    Err(_) => match py
                        .import("builtins")?
                        .getattr("_STRING_DECL")
                    {
                        Ok(d) => d,
                        Err(_) => {
                            return Err(
                                pyo3::exceptions::PyNameError::new_err(
                                    "name '_STRING_DECL' is not defined",
                                ),
                            );
                        }
                    },
                };
                decl.call_method1("match", (&text,))?.is_truthy()?
            };
            if matched {
                anchored.add(var.getattr("tag")?)?;
            }
        }
        Ok(anchored.into_any().unbind())
    }

    /// `tpunames._plan_var_renames` twin: (old, new) var renames.
    #[pyfunction]
    fn plan_var_renames(
        py: Python<'_>,
        tpu: &Bound<PyAny>,
        fitted: &Bound<PyAny>,
        decls: &Bound<PyAny>,
        data_declared: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let tpunames = py.import("tpdecomp.tpunames")?;
        let plans = pyo3::types::PyList::empty(py);
        let by_addr = tpunames
            .getattr("_decls_by_addr")?
            .call1((decls,))?;
        for var in tpu.getattr("vars")?.try_iter()? {
            let var = var?;
            if !fitted.contains(var.getattr("block")?)? {
                continue;
            }
            let addr = fitted
                .get_item(var.getattr("block")?)?
                .add(var.getattr("offset")?)?;
            let name = var.getattr("name")?;
            if !tpunames
                .getattr("_usable")?
                .call1((&name,))?
                .is_truthy()?
                || tpunames
                    .getattr("_DATA_NAME")?
                    .call_method1("match", (&name,))?
                    .is_truthy()?
            {
                continue;
            }
            let d = by_addr.call_method1("get", (addr,))?;
            if d.is_none()
                || !d.getattr("size")?.eq(var.getattr("size")?)?
                || !data_declared
                    .call_method1("get", (d.getattr("name")?, 0))?
                    .eq(1)?
            {
                continue;
            }
            let text = d
                .getattr("type_text")?
                .call_method0("strip")?
                .call_method0("lower")?;
            if (text.eq("text")? || text.eq("file")?)
                && {
                    let vk = var.getattr("kind")?;
                    let vk = if vk.is_truthy()? {
                        vk
                    } else {
                        "".into_pyobject(py)?.into_any()
                    };
                    let lhs = vk.call_method0("lower")?;
                    let rhs = d
                        .getattr("type_text")?
                        .call_method0("strip")?
                        .call_method0("lower")?;
                    lhs.ne(rhs)?
                }
            {
                continue;
            }
            let pair = pyo3::types::PyTuple::new(
                py,
                [d.getattr("name")?, name],
            )?;
            plans.append(pair)?;
        }
        Ok(plans.into_any().unbind())
    }

    /// Unpack one 5-tuple with exact errors.
    fn unpack5n<'py>(
        item: &Bound<'py, PyAny>,
    ) -> PyResult<[Bound<'py, PyAny>; 5]> {
        let parts = crate::tpu::unpack_exact(item, 5)?;
        Ok([
            parts[0].clone(),
            parts[1].clone(),
            parts[2].clone(),
            parts[3].clone(),
            parts[4].clone(),
        ])
    }

    /// `tpunames._plan_dropped_sections` twin: link-dropped var plans.
    #[pyfunction]
    fn plan_dropped_sections(
        py: Python<'_>,
        tpu: &Bound<PyAny>,
        base: &Bound<PyAny>,
        fitted: &Bound<PyAny>,
        anchored: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let tpunames = py.import("tpdecomp.tpunames")?;
        let op = py.import("operator")?;
        let mut spans: Vec<Bound<PyAny>> = Vec::new();
        for item in fitted.call_method0("items")?.try_iter()? {
            let item = item?;
            let pair = unpack_pair2(&item)?;
            let idx = &pair[0];
            let addr = &pair[1];
            if idx.lt(tpu.getattr("var_blocks")?.len()?)? {
                let size = tpu
                    .getattr("var_blocks")?
                    .get_item(idx)?
                    .getattr("size")?;
                spans.push(
                    pyo3::types::PyTuple::new(
                        py,
                        [addr.clone(), op.call_method1("add", (addr, size))?],
                    )?
                    .into_any(),
                );
            }
        }
        let cum = pyo3::types::PyList::empty(py);
        let mut pos = 0i32.into_pyobject(py)?.into_any();
        for v in tpu.getattr("var_blocks")?.try_iter()? {
            let v = v?;
            cum.append(pos.clone())?;
            pos = op.call_method1("iadd", (&pos, v.getattr("size")?))?;
        }
        let plans = pyo3::types::PyList::empty(py);
        let builtins = py.import("builtins")?;
        for item in builtins
            .getattr("enumerate")?
            .call1((tpu.getattr("var_blocks")?,))?
            .try_iter()?
        {
            let item = item?;
            let pair = unpack_pair2(&item)?;
            let idx = &pair[0];
            let vb = &pair[1];
            if fitted.contains(idx)?
                || !vb.getattr("in_interface")?.is_truthy()?
            {
                continue;
            }
            let slot = op.call_method1(
                "add",
                (base, cum.get_item(idx.extract::<usize>()?)?),
            )?;
            let mut inside = false;
            for s in &spans {
                let ab = unpack_pair2(s)?;
                if ab[0].le(&slot)? && slot.lt(&ab[1])? {
                    inside = true;
                    break;
                }
            }
            if !inside {
                continue;
            }
            let names = pyo3::types::PyList::empty(py);
            let lines = pyo3::types::PyList::empty(py);
            for var in tpu.getattr("vars")?.try_iter()? {
                let var = var?;
                if !var.getattr("block")?.eq(idx)?
                    || !tpunames
                        .getattr("_usable")?
                        .call1((var.getattr("name")?,))?
                        .is_truthy()?
                    || tpunames
                        .getattr("_DATA_NAME")?
                        .call_method1(
                            "match",
                            (var.getattr("name")?,),
                        )?
                        .is_truthy()?
                {
                    continue;
                }
                let vk = var.getattr("kind")?;
                let kind = if vk.is_truthy()? {
                    vk
                } else if anchored.contains(var.getattr("tag")?)? {
                    "string".into_pyobject(py)?.into_any()
                } else {
                    "".into_pyobject(py)?.into_any()
                };
                names.append(var.getattr("name")?)?;
                lines.append(
                    tpunames.getattr("_var_decl")?.call1((
                        var.getattr("name")?,
                        op.call_method1(
                            "add",
                            (&slot, var.getattr("offset")?),
                        )?,
                        var.getattr("size")?,
                        kind,
                        ", link-dropped",
                    ))?,
                )?;
            }
            if lines.is_truthy()? {
                plans.append(
                    tpunames.getattr("_DroppedSection")?.call1((
                        idx,
                        &slot,
                        names,
                        lines,
                    ))?,
                )?;
            }
        }
        Ok(plans.into_any().unbind())
    }

    /// `tpunames.match_tpu_units` twin: TPUs matched to segments.
    #[pyfunction]
    fn match_tpu_units(
        py: Python<'_>,
        image: &Bound<PyAny>,
        reloc_linear: &Bound<PyAny>,
        unit_segs: &Bound<PyAny>,
        tpu_dir: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let tpunames = py.import("tpdecomp.tpunames")?;
        let builtins = py.import("builtins")?;
        let op = py.import("operator")?;
        let files = match (|| -> PyResult<Bound<PyAny>> {
            let os = tpunames.getattr("os")?;
            let dir = tpunames
                .getattr("Path")?
                .call1((os.call_method1("fspath", (tpu_dir,))?,))?;
            let mut good: Vec<Bound<PyAny>> = Vec::new();
            for p in dir.call_method0("iterdir")?.try_iter()? {
                let p = p?;
                if p.getattr("suffix")?
                    .call_method0("lower")?
                    .eq(".tpu")?
                    && p.call_method0("is_file")?.is_truthy()?
                {
                    good.push(p);
                }
            }
            Ok(builtins
                .getattr("sorted")?
                .call1((pyo3::types::PyList::new(py, good)?,))?)
        })() {
            Ok(f) => f,
            Err(e)
                if e.is_instance_of::<pyo3::exceptions::PyOSError>(py) =>
            {
                return Ok(pyo3::types::PyDict::new(py)
                    .into_any()
                    .unbind());
            }
            Err(e) => return Err(e),
        };
        let tpus = pyo3::types::PyList::empty(py);
        for path in files.try_iter()? {
            let path = path?;
            let res: PyResult<Bound<PyAny>> = (|| {
                let nm = path.getattr("name")?;
                let data = path.call_method0("read_bytes")?;
                let unit =
                    tpunames.getattr("parse_tpu")?.call1((data,))?;
                Ok(pyo3::types::PyTuple::new(py, [nm, unit])?
                    .into_any())
            })();
            match res {
                Ok(t) => {
                    tpus.append(t)?;
                }
                Err(e) => {
                    let is_struct = e.value(py).is_instance(
                        &tpunames
                            .getattr("struct")?
                            .getattr("error")?,
                    )?;
                    if e.is_instance_of::<pyo3::exceptions::PyValueError>(
                        py,
                    ) || is_struct
                        || e.is_instance_of::<
                            pyo3::exceptions::PyIndexError,
                        >(py)
                    {
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        let candidates = pyo3::types::PyList::empty(py);
        for item in tpus.try_iter()? {
            let item = item?;
            let pair = unpack_pair2(&item)?;
            let fname = &pair[0];
            let tpu = &pair[1];
            if !tpu.getattr("code")?.is_truthy()?
                || !tpu.getattr("name")?.is_truthy()?
            {
                continue;
            }
            for se in unit_segs.call_method0("items")?.try_iter()? {
                let se = se?;
                let kv = unpack_pair2(&se)?;
                let para = &kv[0];
                let bounds = unpack_pair2(&kv[1])?;
                let start = &bounds[0];
                let end = &bounds[1];
                let seg = builtins.call_method1(
                    "bytes",
                    (image.get_item(
                        builtins.getattr("slice")?.call1((
                            start,
                            end,
                            py.None(),
                        ))?,
                    )?,),
                )?;
                let eseg = pyo3::types::PySet::empty(py)?;
                for l in reloc_linear.try_iter()? {
                    let l = l?;
                    if start.le(&l)? && l.lt(end)? {
                        eseg.add(
                            op.call_method1("sub", (&l, start))?,
                        )?;
                    }
                }
                let mh = unpack_pair2(
                    &tpunames
                        .getattr("_match_one")?
                        .call1((tpu, &seg, &eseg))?,
                )?;
                let hits = &mh[0];
                let coverage = &mh[1];
                let mut parts: Vec<Bound<PyAny>> = Vec::new();
                for i in hits.try_iter()? {
                    let i = i?;
                    parts.push(
                        tpu.getattr("blocks")?
                            .get_item(&i)?
                            .getattr("code")?
                            .len()?
                            .into_pyobject(py)?
                            .into_any(),
                    );
                }
                let matched = builtins.call_method1(
                    "sum",
                    (pyo3::types::PyList::new(py, parts)?,),
                )?;
                if coverage
                    .ge(tpunames.getattr("MATCH_MIN_COVERAGE")?)?
                    && hits.is_truthy()?
                    && op
                        .call_method1(
                            "truediv",
                            (
                                &matched,
                                builtins.call_method1(
                                    "max",
                                    (1, seg.len()?),
                                )?,
                            ),
                        )?
                        .ge(tpunames.getattr("MATCH_MIN_SEGMENT")?)?
                {
                    candidates.append(pyo3::types::PyTuple::new(
                        py,
                        [
                            coverage.clone(),
                            fname.clone(),
                            tpu.clone(),
                            para.clone(),
                            hits.clone(),
                        ],
                    )?)?;
                }
            }
        }
        let matches = pyo3::types::PyDict::new(py);
        let used = pyo3::types::PySet::empty(py)?;
        let mut keyed: Vec<Bound<PyAny>> = Vec::new();
        for (idx, c) in candidates.try_iter()?.enumerate() {
            let c = c?;
            let k = op.call_method1("neg", (c.get_item(0)?,))?;
            keyed.push(
                pyo3::types::PyTuple::new(
                    py,
                    [
                        k,
                        idx.into_pyobject(py)?.into_any(),
                        c,
                    ],
                )?
                .into_any(),
            );
        }
        let order = builtins.getattr("sorted")?.call1((
            pyo3::types::PyList::new(py, keyed)?,
        ))?;
        for item in order.try_iter()? {
            let item = item?;
            let c = item.get_item(2)?;
            let f = unpack5n(&c)?;
            let coverage = &f[0];
            let fname = &f[1];
            let tpu = &f[2];
            let para = &f[3];
            let hits = &f[4];
            if matches.contains(para)? || used.contains(fname)? {
                continue;
            }
            matches.set_item(
                para,
                tpunames.getattr("TpuMatch")?.call1((
                    para,
                    fname,
                    tpu.getattr("name")?,
                    builtins.call_method1("dict", (hits,))?,
                    coverage,
                    tpu,
                ))?,
            )?;
            used.add(fname)?;
        }
        Ok(matches.into_any().unbind())
    }

    /// `tpunames._reorder_interface_procs` twin: TPU-ordered decls.
    #[pyfunction]
    fn reorder_interface_procs(
        py: Python<'_>,
        text: &Bound<PyAny>,
        tpu: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let tpunames = py.import("tpdecomp.tpunames")?;
        let builtins = py.import("builtins")?;
        let op = py.import("operator")?;
        let lines = text.call_method0("splitlines")?;
        let nlines = lines.len()?;
        let mut iface: Option<usize> = None;
        for item in builtins
            .getattr("enumerate")?
            .call1((&lines,))?
            .try_iter()?
        {
            let item = item?;
            let pair = unpack_pair2(&item)?;
            if pair[1].eq("interface")? {
                iface = Some(pair[0].extract::<usize>()?);
                break;
            }
        }
        let iface = match iface {
            Some(v) => v,
            None => return Ok(py.None()),
        };
        let mut impl_: Option<usize> = None;
        for item in builtins
            .getattr("enumerate")?
            .call1((&lines,))?
            .try_iter()?
        {
            let item = item?;
            let pair = unpack_pair2(&item)?;
            if pair[1].eq("implementation")? {
                impl_ = Some(pair[0].extract::<usize>()?);
                break;
            }
        }
        let impl_ = match impl_ {
            Some(v) => v,
            None => return Ok(py.None()),
        };
        let mut proc_idx: Vec<usize> = Vec::new();
        for i in iface + 1..impl_ {
            if lines
                .get_item(i)?
                .call_method1("startswith", ("procedure ",))?
                .is_truthy()?
            {
                proc_idx.push(i);
            }
        }
        if proc_idx.is_empty() {
            return Ok(py.None());
        }
        for i in &proc_idx {
            if !tpunames
                .getattr("_PROC_SIMPLE")?
                .call_method1("match", (lines.get_item(*i)?,))?
                .is_truthy()?
            {
                return Ok(py.None());
            }
        }
        let mut have: Vec<Bound<PyAny>> = Vec::new();
        for i in &proc_idx {
            have.push(
                tpunames
                    .getattr("_PROC_SIMPLE")?
                    .call_method1("match", (lines.get_item(*i)?,))?
                    .call_method1("group", (1,))?,
            );
        }
        let mut keyed: Vec<Bound<PyAny>> = Vec::new();
        for (idx, p) in tpu.getattr("procs")?.try_iter()?.enumerate() {
            let p = p?;
            keyed.push(
                pyo3::types::PyTuple::new(
                    py,
                    [
                        p.getattr("entry")?,
                        idx.into_pyobject(py)?.into_any(),
                        p,
                    ],
                )?
                .into_any(),
            );
        }
        let order = builtins.getattr("sorted")?.call1((
            pyo3::types::PyList::new(py, keyed)?,
        ))?;
        let mut want: Vec<Bound<PyAny>> = Vec::new();
        for item in order.try_iter()? {
            let item = item?;
            let p = item.get_item(2)?;
            if p.getattr("in_interface")?.is_truthy()? {
                want.push(p.getattr("name")?);
            }
        }
        let have_low = pyo3::types::PySet::empty(py)?;
        for h in &have {
            have_low.add(h.call_method0("lower")?)?;
        }
        let want_low = pyo3::types::PySet::empty(py)?;
        for w in &want {
            want_low.add(w.call_method0("lower")?)?;
        }
        if have_low.as_any().eq(&want_low)? {
            let by_lower = pyo3::types::PyDict::new(py);
            for h in builtins
                .call_method1(
                    "zip",
                    (
                        pyo3::types::PyList::new(py, have.clone())?,
                        pyo3::types::PyList::new(
                            py,
                            proc_idx
                                .iter()
                                .map(|v| {
                                    v.into_pyobject(py)
                                        .unwrap()
                                        .into_any()
                                })
                                .collect::<Vec<_>>(),
                        )?,
                    ),
                )?
                .try_iter()?
            {
                let h = h?;
                let pair = unpack_pair2(&h)?;
                by_lower.set_item(
                    pair[0].call_method0("lower")?,
                    lines.get_item(pair[1].extract::<usize>()?)?,
                )?;
            }
            let mut ordered: Vec<Bound<PyAny>> = Vec::new();
            for w in &want {
                ordered.push(
                    by_lower
                        .as_any()
                        .get_item(w.call_method0("lower")?)?,
                );
            }
            let first = proc_idx[0];
            let last = proc_idx[proc_idx.len() - 1];
            let head = lines.get_item(
                builtins.getattr("slice")?.call1((
                    py.None(),
                    first,
                    py.None(),
                ))?,
            )?;
            let tail = lines.get_item(
                builtins.getattr("slice")?.call1((
                    last + 1,
                    py.None(),
                    py.None(),
                ))?,
            )?;
            let out = op.call_method1(
                "add",
                (
                    op.call_method1(
                        "add",
                        (
                            head,
                            pyo3::types::PyList::new(py, ordered)?,
                        ),
                    )?,
                    tail,
                ),
            )?;
            let joined = "\n"
                .into_pyobject(py)?
                .call_method1("join", (out,))?;
            if text
                .call_method1("endswith", ("\n",))?
                .is_truthy()?
            {
                return Ok(joined
                    .add("\n".into_pyobject(py)?.into_any())?
                    .unbind());
            }
            return Ok(joined.unbind());
        }
        if !have_low
            .as_any()
            .lt(want_low.as_any())?
        {
            return Ok(py.None());
        }
        let impl_procs = pyo3::types::PySet::empty(py)?;
        let re = tpunames.getattr("re")?;
        for i in impl_ + 1..nlines {
            let m = re.call_method1(
                "match",
                (
                    "^procedure ([A-Za-z_][A-Za-z0-9_]*);( far;)?$",
                    lines.get_item(i)?,
                ),
            )?;
            if m.is_truthy()? {
                impl_procs.add(
                    m.call_method1("group", (1,))?
                        .call_method0("lower")?,
                )?;
            }
        }
        if impl_procs.as_any().ne(want_low.as_any())? {
            return Ok(py.None());
        }
        let mut ordered: Vec<Bound<PyAny>> = Vec::new();
        for w in &want {
            let fw = builtins.call_method1("format", (w, ""))?;
            ordered.push(
                "procedure "
                    .into_pyobject(py)?
                    .into_any()
                    .add(&fw)?
                    .add(";".into_pyobject(py)?.into_any())?,
            );
        }
        let first = proc_idx[0];
        let last = proc_idx[proc_idx.len() - 1];
        let head = lines.get_item(
            builtins.getattr("slice")?.call1((
                py.None(),
                first,
                py.None(),
            ))?,
        )?;
        let tail = lines.get_item(
            builtins.getattr("slice")?.call1((
                last + 1,
                py.None(),
                py.None(),
            ))?,
        )?;
        let out = op.call_method1(
            "add",
            (
                op.call_method1(
                    "add",
                    (
                        head,
                        pyo3::types::PyList::new(py, ordered)?,
                    ),
                )?,
                tail,
            ),
        )?;
        let missing = op.call_method1("sub", (&want_low, &have_low))?;
        let nout = out.len()?;
        for i in impl_ + 1..nout {
            let m = re.call_method1(
                "match",
                (
                    "^(procedure [A-Za-z_][A-Za-z0-9_]*); far;$",
                    out.get_item(i)?,
                ),
            )?;
            if m.is_truthy()? {
                let word = m
                    .call_method1("group", (1,))?
                    .call_method0("split")?
                    .get_item(1)?
                    .call_method0("lower")?;
                if missing.contains(&word)? {
                    let new = m
                        .call_method1("group", (1,))?
                        .add(";".into_pyobject(py)?.into_any())?;
                    out.set_item(i, new)?;
                }
            }
        }
        let joined =
            "\n".into_pyobject(py)?.call_method1("join", (out,))?;
        if text.call_method1("endswith", ("\n",))?.is_truthy()? {
            return Ok(joined
                .add("\n".into_pyobject(py)?.into_any())?
                .unbind());
        }
        Ok(joined.unbind())
    }

    /// `tpunames._plan_gap_splits` twin: gap filler declarations.
    #[pyfunction]
    fn plan_gap_splits(
        py: Python<'_>,
        tpu: &Bound<PyAny>,
        fitted: &Bound<PyAny>,
        decls: &Bound<PyAny>,
        data_declared: &Bound<PyAny>,
        present: &Bound<PyAny>,
        unrefed: &Bound<PyAny>,
        anchored: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let tpunames = py.import("tpdecomp.tpunames")?;
        let builtins = py.import("builtins")?;
        let op = py.import("operator")?;
        let by_addr = tpunames
            .getattr("_decls_by_addr")?
            .call1((decls,))?;
        let spots = pyo3::types::PyDict::new(py);
        for d in decls.try_iter()? {
            let d = d?;
            if !d.getattr("addr")?.ge(0)?
                || !d.getattr("size")?.is_truthy()?
                || !"FB"
                    .into_pyobject(py)?
                    .contains(d.getattr("name")?.get_item(
                        builtins.getattr("slice")?.call1((
                            py.None(),
                            1,
                            py.None(),
                        ))?,
                    )?)?
                || !data_declared
                    .call_method1("get", (d.getattr("name")?, 0))?
                    .eq(1)?
                || !unrefed.call1((d.getattr("name")?,))?.is_truthy()?
            {
                continue;
            }
            spots.set_item(
                d.getattr("lineno")?,
                pyo3::types::PyTuple::new(
                    py,
                    [d, pyo3::types::PyList::empty(py).into_any()],
                )?,
            )?;
        }
        let plans = pyo3::types::PyList::empty(py);
        for var in tpu.getattr("vars")?.try_iter()? {
            let var = var?;
            if !fitted.contains(var.getattr("block")?)? {
                continue;
            }
            let addr = fitted
                .get_item(var.getattr("block")?)?
                .add(var.getattr("offset")?)?;
            let name = var.getattr("name")?;
            if !tpunames
                .getattr("_usable")?
                .call1((&name,))?
                .is_truthy()?
                || tpunames
                    .getattr("_DATA_NAME")?
                    .call_method1("match", (&name,))?
                    .is_truthy()?
                || present.contains(name.call_method0("lower")?)?
            {
                continue;
            }
            let d = by_addr.call_method1("get", (&addr,))?;
            if !d.is_none() && d.getattr("size")?.eq(var.getattr("size")?)? {
                continue;
            }
            for item in spots.call_method0("items")?.try_iter()? {
                let item = item?;
                let kv = unpack_pair2(&item)?;
                let slot = unpack_pair2(&kv[1])?;
                let f = &slot[0];
                let bucket = &slot[1];
                if f.getattr("addr")?.le(&addr)?
                    && op
                        .call_method1(
                            "add",
                            (&addr, var.getattr("size")?),
                        )?
                        .le(op.call_method1(
                            "add",
                            (
                                f.getattr("addr")?,
                                f.getattr("size")?,
                            ),
                        )?)?
                {
                    bucket.call_method1(
                        "append",
                        (pyo3::types::PyTuple::new(
                            py,
                            [var.clone(), addr.clone()],
                        )?,),
                    )?;
                    break;
                }
            }
        }
        let order = builtins.getattr("sorted")?.call1((
            spots.call_method0("items")?,
        ))?;
        for item in order.try_iter()? {
            let item = item?;
            let kv = unpack_pair2(&item)?;
            let slot = unpack_pair2(&kv[1])?;
            let f = &slot[0];
            let bucket = &slot[1];
            if !bucket.is_truthy()? {
                continue;
            }
            let lines = pyo3::types::PyList::empty(py);
            let mut ok = true;
            let mut cursor = f.getattr("addr")?;
            let mut keyed: Vec<Bound<PyAny>> = Vec::new();
            for (idx, kv) in bucket.try_iter()?.enumerate() {
                let kv = kv?;
                // NOTE: the key is `kv[1]` (subscript, not unpack).
                keyed.push(
                    pyo3::types::PyTuple::new(
                        py,
                        [
                            kv.get_item(1)?,
                            idx.into_pyobject(py)?.into_any(),
                            kv,
                        ],
                    )?
                    .into_any(),
                );
            }
            let border = builtins.getattr("sorted")?.call1((
                pyo3::types::PyList::new(py, keyed)?,
            ))?;
            for bitem in border.try_iter()? {
                let bitem = bitem?;
                let pair = unpack_pair2(&bitem.get_item(2)?)?;
                let var = &pair[0];
                let addr = &pair[1];
                if addr.lt(&cursor)? {
                    ok = false;
                    break;
                }
                if addr.gt(&cursor)? {
                    let tag = if cursor.eq(f.getattr("addr")?)? {
                        f.getattr("name")?
                    } else {
                        let num = builtins.call_method1(
                            "format",
                            (&cursor, "04X"),
                        )?;
                        "F".into_pyobject(py)?
                            .into_any()
                            .add(&num)?
                    };
                    lines.append(
                        tpunames.getattr("_sized_decl")?.call1((
                            tag,
                            &cursor,
                            op.call_method1("sub", (&addr, &cursor))?,
                            true,
                        ))?,
                    )?;
                }
                let vk = var.getattr("kind")?;
                let kind = if vk.is_truthy()? {
                    vk
                } else if anchored.contains(var.getattr("tag")?)? {
                    "string".into_pyobject(py)?.into_any()
                } else {
                    "".into_pyobject(py)?.into_any()
                };
                lines.append(
                    tpunames.getattr("_var_decl")?.call1((
                        var.getattr("name")?,
                        addr,
                        var.getattr("size")?,
                        kind,
                    ))?,
                )?;
                cursor =
                    op.call_method1("add", (&addr, var.getattr("size")?))?;
            }
            if !ok {
                continue;
            }
            let fend = op.call_method1(
                "add",
                (f.getattr("addr")?, f.getattr("size")?),
            )?;
            if cursor.lt(&fend)? {
                let num =
                    builtins.call_method1("format", (&cursor, "04X"))?;
                let tag = "F"
                    .into_pyobject(py)?
                    .into_any()
                    .add(&num)?;
                lines.append(
                    tpunames.getattr("_sized_decl")?.call1((
                        tag,
                        &cursor,
                        op.call_method1("sub", (
                            op.call_method1(
                                "add",
                                (
                                    f.getattr("addr")?,
                                    f.getattr("size")?,
                                ),
                            )?,
                            &cursor,
                        ))?,
                        true,
                    ))?,
                )?;
            }
            let mut tail: Vec<Bound<PyAny>> = Vec::new();
            for bitem in bucket.try_iter()? {
                let bitem = bitem?;
                let pair = unpack_pair2(&bitem)?;
                tail.push(pair[0].getattr("name")?);
            }
            plans.append(
                pyo3::types::PyTuple::new(
                    py,
                    [
                        f.getattr("lineno")?,
                        f.getattr("lineno")?,
                        lines.into_any(),
                        pyo3::types::PyList::new(py, tail)?.into_any(),
                    ],
                )?,
            )?;
        }
        Ok(plans.into_any().unbind())
    }

    /// `tpunames._interface_decl_blocks` twin: decl line ownership.
    #[pyfunction]
    fn interface_decl_blocks(
        py: Python<'_>,
        text: &Bound<PyAny>,
        tpu: &Bound<PyAny>,
        fitted: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let tpunames = py.import("tpdecomp.tpunames")?;
        let builtins = py.import("builtins")?;
        let lines = text.call_method0("splitlines")?;
        let mut iface: Option<usize> = None;
        for item in builtins
            .getattr("enumerate")?
            .call1((&lines,))?
            .try_iter()?
        {
            let item = item?;
            let pair = unpack_pair2(&item)?;
            if pair[1].eq("interface")? {
                iface = Some(pair[0].extract::<usize>()?);
                break;
            }
        }
        let iface = match iface {
            Some(v) => v,
            None => return Ok(py.None()),
        };
        let mut impl_: Option<usize> = None;
        for item in builtins
            .getattr("enumerate")?
            .call1((&lines,))?
            .try_iter()?
        {
            let item = item?;
            let pair = unpack_pair2(&item)?;
            if pair[1].eq("implementation")? {
                impl_ = Some(pair[0].extract::<usize>()?);
                break;
            }
        }
        let impl_ = match impl_ {
            Some(v) => v,
            None => return Ok(py.None()),
        };
        let mut var_at: Option<usize> = None;
        for i in iface + 1..impl_ {
            if lines.get_item(i)?.eq("var")? {
                var_at = Some(i);
                break;
            }
        }
        let var_at = match var_at {
            Some(v) => v,
            None => return Ok(py.None()),
        };
        let mut first_proc = impl_;
        for i in var_at + 1..impl_ {
            if lines
                .get_item(i)?
                .call_method1("startswith", ("procedure ",))?
                .is_truthy()?
            {
                first_proc = i;
                break;
            }
        }
        let re = tpunames.getattr("re")?;
        let mut decl_idx: Vec<usize> = Vec::new();
        for i in var_at + 1..first_proc {
            let line = lines.get_item(i)?;
            if re
                .call_method1(
                    "match",
                    (
                        "^  [A-Za-z_][A-Za-z0-9_]*: .+?;",
                        line.call_method0("rstrip")?,
                    ),
                )?
                .is_truthy()?
            {
                decl_idx.push(i);
            }
        }
        if decl_idx.is_empty() {
            return Ok(py.None());
        }
        for i in decl_idx[0]..first_proc {
            if decl_idx.contains(&i) {
                continue;
            }
            if lines
                .get_item(i)?
                .call_method0("strip")?
                .eq("")?
            {
                continue;
            }
            return Ok(py.None());
        }
        let by_addr = pyo3::types::PyDict::new(py);
        for var in tpu.getattr("vars")?.try_iter()? {
            let var = var?;
            if fitted.contains(var.getattr("block")?)? {
                by_addr
                    .call_method1(
                        "setdefault",
                        (
                            fitted
                                .get_item(var.getattr("block")?)?
                                .add(var.getattr("offset")?)?,
                            pyo3::types::PyList::empty(py),
                        ),
                    )?
                    .call_method1("append", (var,))?;
            }
        }
        let mut blocks: Vec<Bound<PyAny>> = Vec::new();
        for i in &decl_idx {
            let line = lines.get_item(*i)?;
            let m = re.call_method1(
                "match",
                (
                    "^  ([A-Za-z_][A-Za-z0-9_]*): (.+?);",
                    line.call_method0("rstrip")?,
                ),
            )?;
            let addr_m = tpunames
                .getattr("_DS_ADDR")?
                .call_method1("search", (&line,))?;
            if !m.is_truthy()? || !addr_m.is_truthy()? {
                return Ok(py.None());
            }
            let addr = builtins.call_method1(
                "int",
                (
                    addr_m.call_method1("group", (1,))?,
                    16,
                ),
            )?;
            let size = tpunames
                .getattr("_decl_size")?
                .call1((m.call_method1("group", (2,))?,))?;
            if size.is_none() {
                return Ok(py.None());
            }
            let mut cands: Vec<Bound<PyAny>> = Vec::new();
            for v in by_addr
                .call_method1(
                    "get",
                    (
                        &addr,
                        pyo3::types::PyList::empty(py),
                    ),
                )?
                .try_iter()?
            {
                let v = v?;
                if v.getattr("size")?.eq(&size)? {
                    cands.push(v);
                }
            }
            if cands.len() != 1 {
                let mut named: Vec<Bound<PyAny>> = Vec::new();
                for v in &cands {
                    if v
                        .getattr("name")?
                        .eq(m.call_method1("group", (1,))?)?
                    {
                        named.push(v.clone());
                    }
                }
                if named.len() != 1 {
                    return Ok(py.None());
                }
                cands = named;
            }
            blocks.push(cands[0].getattr("block")?);
        }
        let out = pyo3::types::PyTuple::new(
            py,
            [
                var_at.into_pyobject(py)?.into_any(),
                first_proc.into_pyobject(py)?.into_any(),
                pyo3::types::PyList::new(
                    py,
                    decl_idx
                        .iter()
                        .map(|v| {
                            v.into_pyobject(py).unwrap().into_any()
                        })
                        .collect::<Vec<_>>(),
                )?
                .into_any(),
                pyo3::types::PyList::new(py, blocks)?.into_any(),
            ],
        )?;
        Ok(out.into_any().unbind())
    }

    /// `tpunames._insert_dropped_lines` twin: spliced var lines.
    #[pyfunction]
    fn insert_dropped_lines(
        py: Python<'_>,
        text: &Bound<PyAny>,
        tpu: &Bound<PyAny>,
        fitted: &Bound<PyAny>,
        plans: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let tpunames = py.import("tpdecomp.tpunames")?;
        let builtins = py.import("builtins")?;
        if !plans.is_truthy()? {
            return Ok(text.clone().unbind());
        }
        let got = tpunames
            .getattr("_interface_decl_blocks")?
            .call1((text, tpu, fitted))?;
        if got.is_none() {
            return Ok(py.None());
        }
        let lines = text.call_method0("splitlines")?;
        let quad = crate::tpu::unpack_exact(&got, 4)?;
        let first_proc = &quad[1];
        let decl_idx = &quad[2];
        let blocks = &quad[3];
        let seen = pyo3::types::PyList::empty(py);
        for b in blocks.try_iter()? {
            let b = b?;
            if seen.len() == 0
                || seen.as_any().get_item(-1)?.ne(&b)?
            {
                seen.append(b)?;
            }
        }
        if seen.as_any().ne(builtins.call_method1(
            "sorted",
            (&seen,),
        )?)?
            || builtins
                .call_method1("len", (builtins.call_method1(
                    "set",
                    (&seen,),
                )?,))?
                .ne(builtins.call_method1("len", (&seen,))?)?
        {
            return Ok(py.None());
        }
        let splices = pyo3::types::PyList::empty(py);
        for plan in plans.try_iter()? {
            let plan = plan?;
            let mut pos = first_proc.clone();
            for item in builtins
                .getattr("zip")?
                .call1((decl_idx, blocks))?
                .try_iter()?
            {
                let item = item?;
                let pair = crate::tpu::unpack_exact(&item, 2)?;
                if pair[1].gt(plan.getattr("block")?)? {
                    pos = pair[0].clone();
                    break;
                }
            }
            splices.append(pyo3::types::PyTuple::new(
                py,
                [
                    builtins.call_method1(
                        "max",
                        (
                            pos,
                            decl_idx.get_item(0)?,
                        ),
                    )?,
                    plan.getattr("block")?,
                    plan.getattr("lines")?,
                ],
            )?)?;
        }
        let out =
            builtins.call_method1("list", (&lines,))?;
        let rev_kw = pyo3::types::PyDict::new(py);
        rev_kw.set_item("reverse", true)?;
        for item in builtins
            .call_method("sorted", (&splices,), Some(&rev_kw))?
            .try_iter()?
        {
            let item = item?;
            let trio = crate::tpu::unpack_exact(&item, 3)?;
            out.set_item(
                builtins.getattr("slice")?.call1((
                    &trio[0],
                    &trio[0],
                    py.None(),
                ))?,
                &trio[2],
            )?;
        }
        let ending = if text
            .call_method1("endswith", ("\n",))?
            .is_truthy()?
        {
            "\n".into_pyobject(py)?.into_any()
        } else {
            "".into_pyobject(py)?.into_any()
        };
        Ok("\n"
            .into_pyobject(py)?
            .call_method1("join", (&out,))?
            .add(&ending)?
            .unbind())
    }

    /// `tpunames._fix_interface_uses` twin: TPU uses clauses.
    #[pyfunction]
    fn fix_interface_uses(
        py: Python<'_>,
        text: &Bound<PyAny>,
        tpu: &Bound<PyAny>,
        tpu_bytes: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let hash_objects =
            py.import("tpdecomp.tpu")?.getattr("_hash_objects")?;
        if tpu.getattr("version")?.ne("7.0")? {
            return Ok(py.None());
        }
        let tpunames = py.import("tpdecomp.tpunames")?;
        let builtins = py.import("builtins")?;
        let iface = pyo3::types::PySet::empty(py)?;
        for item in hash_objects
            .call1((
                tpu_bytes,
                tpu.getattr("hdr")?.get_item("hashtable")?,
            ))?
            .try_iter()?
        {
            let item = item?;
            let parts: Vec<Bound<PyAny>> = match item.try_iter() {
                Ok(it) => it.collect::<PyResult<_>>()?,
                Err(_) => {
                    return Err(pyo3::exceptions::PyTypeError::new_err(
                        format!(
                            "cannot unpack non-iterable {} object",
                            item.get_type().name()?
                        ),
                    ));
                }
            };
            if parts.is_empty() {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "not enough values to unpack (expected at least 1, got 0)",
                ));
            }
            iface.add(parts[0].clone())?;
        }
        let full = tpu.getattr("hdr")?.get_item("full_hash")?;
        let base = if full.is_truthy()? {
            full
        } else {
            tpu.getattr("hdr")?.get_item("hashtable")?
        };
        let objs = hash_objects.call1((tpu_bytes, base))?;
        let mut raw: Vec<Bound<PyAny>> = Vec::new();
        for item in objs.try_iter()? {
            let item = item?;
            let q = unpack_hash4n(&item)?;
            if q[1].eq(tpunames.getattr("_UNIT_ID_70")?)?
                && {
                    let nl =
                        q[2].call_method0("lower")?;
                    let tn = tpu
                        .getattr("name")?
                        .call_method0("lower")?;
                    !nl.eq(&tn)? && !nl.eq("system")?
                }
            {
                raw.push(
                    pyo3::types::PyTuple::new(
                        py,
                        [q[0].clone(), q[2].clone()],
                    )?
                    .into_any(),
                );
            }
        }
        let mut keyed: Vec<Bound<PyAny>> = Vec::new();
        for (idx, c) in raw.into_iter().enumerate() {
            keyed.push(
                pyo3::types::PyTuple::new(
                    py,
                    [
                        c.get_item(0)?,
                        idx.into_pyobject(py)?.into_any(),
                        c,
                    ],
                )?
                .into_any(),
            );
        }
        let order = builtins.getattr("sorted")?.call1((
            pyo3::types::PyList::new(py, keyed)?,
        ))?;
        let mut unit_objs: Vec<Bound<PyAny>> = Vec::new();
        for item in order.try_iter()? {
            unit_objs.push(item?.get_item(2)?);
        }
        let mut want_iface: Vec<Bound<PyAny>> = Vec::new();
        let mut want_impl: Vec<Bound<PyAny>> = Vec::new();
        for c in &unit_objs {
            let pair = unpack_pair2(c)?;
            if iface.contains(&pair[0])? {
                want_iface.push(pair[1].clone());
            } else {
                want_impl.push(pair[1].clone());
            }
        }
        let lines = text.call_method0("splitlines")?;
        let mut iface_at: Option<usize> = None;
        for item in builtins
            .getattr("enumerate")?
            .call1((&lines,))?
            .try_iter()?
        {
            let item = item?;
            let pair = unpack_pair2(&item)?;
            if pair[1].eq("interface")? {
                iface_at = Some(pair[0].extract::<usize>()?);
                break;
            }
        }
        let iface_at = match iface_at {
            Some(v) => v,
            None => return Ok(py.None()),
        };
        let mut impl_at: Option<usize> = None;
        for item in builtins
            .getattr("enumerate")?
            .call1((&lines,))?
            .try_iter()?
        {
            let item = item?;
            let pair = unpack_pair2(&item)?;
            if pair[1].eq("implementation")? {
                impl_at = Some(pair[0].extract::<usize>()?);
                break;
            }
        }
        let mut impl_at = match impl_at {
            Some(v) => v,
            None => return Ok(py.None()),
        };
        let uses_pat = tpunames.getattr("re")?.call_method1(
            "compile",
            ("^uses ([A-Za-z_][A-Za-z0-9_]*(, [A-Za-z_][A-Za-z0-9_]*)*);$",),
        )?;
        let mut have_iface: Vec<usize> = Vec::new();
        for i in iface_at + 1..impl_at {
            if uses_pat
                .call_method1("match", (lines.get_item(i)?,))?
                .is_truthy()?
            {
                have_iface.push(i);
            }
        }
        let nlines = lines.len()?;
        let mut have_impl: Vec<usize> = Vec::new();
        for i in impl_at + 1..nlines {
            if uses_pat
                .call_method1("match", (lines.get_item(i)?,))?
                .is_truthy()?
            {
                have_impl.push(i);
            }
        }
        if have_iface.len() > 1 || have_impl.len() > 1 {
            return Ok(py.None());
        }
        let mut have: Vec<Bound<PyAny>> = Vec::new();
        for i in have_iface.iter().chain(have_impl.iter()) {
            for p in lines
                .get_item(*i)?
                .get_item(
                    builtins.getattr("slice")?.call1((
                        5,
                        -1,
                        py.None(),
                    ))?,
                )?
                .call_method1("split", (",",))?
                .try_iter()?
            {
                have.push(p?.call_method0("strip")?);
            }
        }
        let mut want_all: Vec<Bound<PyAny>> = Vec::new();
        for w in want_iface.iter().chain(want_impl.iter()) {
            want_all.push(w.call_method0("lower")?);
        }
        for h in &have {
            let hl = h.call_method0("lower")?;
            let mut found = false;
            for w in &want_all {
                if hl.eq(w)? {
                    found = true;
                    break;
                }
            }
            if !found {
                return Ok(py.None());
            }
        }
        if have.len() == want_all.len()
            && !have_iface.is_empty()
            && have_impl.is_empty()
        {
            let mut cur: Vec<Bound<PyAny>> = Vec::new();
            for p in lines
                .get_item(have_iface[0])?
                .get_item(
                    builtins.getattr("slice")?.call1((
                        5,
                        -1,
                        py.None(),
                    ))?,
                )?
                .call_method1("split", (",",))?
                .try_iter()?
            {
                cur.push(p?.call_method0("strip")?);
            }
            let cur_list = pyo3::types::PyList::new(py, cur)?;
            let wi_list =
                pyo3::types::PyList::new(py, want_iface.clone())?;
            if cur_list.as_any().eq(&wi_list)? && want_impl.is_empty() {
                return Ok(py.None());
            }
        }
        let out = lines.get_item(
            builtins
                .getattr("slice")?
                .call1((py.None(), py.None(), py.None()))?,
        )?;
        if !have_iface.is_empty() {
            if !want_iface.is_empty() {
                let joined = ", "
                    .into_pyobject(py)?
                    .call_method1(
                        "join",
                        (pyo3::types::PyList::new(
                            py,
                            want_iface.clone(),
                        )?,),
                    )?;
                let line = "uses "
                    .into_pyobject(py)?
                    .into_any()
                    .add(&joined)?
                    .add(";".into_pyobject(py)?.into_any())?;
                out.set_item(have_iface[0], line)?;
            } else {
                out.call_method1("__delitem__", (have_iface[0],))?;
                impl_at -= 1;
                have_impl = have_impl.iter().map(|v| v - 1).collect();
            }
        } else if !want_iface.is_empty() {
            let joined = ", "
                .into_pyobject(py)?
                .call_method1(
                    "join",
                    (pyo3::types::PyList::new(py, want_iface.clone())?,),
                )?;
            let line = "uses "
                .into_pyobject(py)?
                .into_any()
                .add(&joined)?
                .add(";".into_pyobject(py)?.into_any())?;
            out.call_method1("insert", (iface_at + 1, line))?;
            impl_at += 1;
            have_impl = have_impl.iter().map(|v| v + 1).collect();
        }
        if !have_impl.is_empty() {
            if !want_impl.is_empty() {
                let joined = ", "
                    .into_pyobject(py)?
                    .call_method1(
                        "join",
                        (pyo3::types::PyList::new(py, want_impl.clone())?,),
                    )?;
                let line = "uses "
                    .into_pyobject(py)?
                    .into_any()
                    .add(&joined)?
                    .add(";".into_pyobject(py)?.into_any())?;
                out.set_item(have_impl[0], line)?;
            } else {
                out.call_method1("__delitem__", (have_impl[0],))?;
            }
        } else if !want_impl.is_empty() {
            let joined = ", "
                .into_pyobject(py)?
                .call_method1(
                    "join",
                    (pyo3::types::PyList::new(py, want_impl)?,),
                )?;
            let line = "uses "
                .into_pyobject(py)?
                .into_any()
                .add(&joined)?
                .add(";".into_pyobject(py)?.into_any())?;
            out.call_method1("insert", (impl_at + 1, line))?;
        }
        if out.eq(&lines)? {
            return Ok(py.None());
        }
        let joined =
            "\n".into_pyobject(py)?.call_method1("join", (&out,))?;
        if text.call_method1("endswith", ("\n",))?.is_truthy()? {
            return Ok(joined
                .add("\n".into_pyobject(py)?.into_any())?
                .unbind());
        }
        Ok(joined.unbind())
    }

    /// Unpack one 4-tuple with exact errors.
    fn unpack_hash4n<'py>(
        item: &Bound<'py, PyAny>,
    ) -> PyResult<[Bound<'py, PyAny>; 4]> {
        let parts = crate::tpu::unpack_exact(item, 4)?;
        Ok([
            parts[0].clone(),
            parts[1].clone(),
            parts[2].clone(),
            parts[3].clone(),
        ])
    }

    #[pyfunction]
    fn regroup_interface_vars(
        py: Python<'_>,
        text: &Bound<PyAny>,
        tpu: &Bound<PyAny>,
        fitted: &Bound<PyAny>,
    ) -> PyResult<Option<String>> {
        let layout = interface_decl_blocks(py, text, tpu, fitted)?.into_bound(py);
        if layout.is_none() {
            return Ok(None);
        }
        let (var_at, first_proc, declarations, blocks):
            (usize, usize, Vec<usize>, Vec<i64>) = layout.extract()?;
        let mut order = blocks.clone();
        order.dedup();
        if order.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Ok(None);
        }
        for block in order {
            if !fitted.contains(block)? {
                return Ok(None);
            }
        }
        let lines: Vec<String> = text.call_method0("splitlines")?.extract()?;
        let mut output: Vec<&str> = lines[..var_at].iter().map(String::as_str).collect();
        let mut previous = None;
        for (&line, block) in declarations.iter().zip(blocks) {
            if previous != Some(block) {
                output.push("var");
                if previous.is_none() {
                    output.extend(lines[var_at + 1..line].iter().map(String::as_str));
                }
                previous = Some(block);
            }
            output.push(&lines[line]);
        }
        output.extend(lines[first_proc..].iter().map(String::as_str));
        let mut result = output.join("\n");
        if text.call_method1("endswith", ("\n",))?.is_truthy()? {
            result.push('\n');
        }
        Ok(Some(result))
    }

    #[pyfunction]
    fn tpu_line_tables<'py>(
        py: Python<'py>,
        tpu_dir: &Bound<'py, PyAny>,
        image: &Bound<'py, PyAny>,
        reloc_linear: &Bound<'py, PyAny>,
        unit_segs: &Bound<'py, PyAny>,
        unit_entries: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyDict>> {
        use pyo3::exceptions::{PyOSError, PyTypeError, PyValueError};

        let module = py.import("tpdecomp.tpunames")?;
        let matches = module.getattr("match_tpu_units")?
            .call1((image, reloc_linear, unit_segs, tpu_dir))?;
        let output = PyDict::new(py);
        if !matches.is_truthy()? {
            return Ok(output);
        }
        let path = match module.getattr("os")?.getattr("fspath")?.call1((tpu_dir,))
            .and_then(|name| module.getattr("Path")?.call1((name,)))
        {
            Ok(path) => path,
            Err(err) if err.is_instance_of::<PyTypeError>(py)
                || err.is_instance_of::<PyValueError>(py) => return Ok(output),
            Err(err) => return Err(err),
        };
        let join = py.import("operator")?.getattr("truediv")?;
        let decode = module.getattr("decode_tables")?;
        let by_name = module.getattr("tables_by_name")?;
        let proc_names = module.getattr("tpu_proc_names")?;
        for pair in matches.call_method0("items")?.try_iter()? {
            let [paragraph, matched] = unpack_pair2(&pair?)?;
            let tpu = matched.getattr("tpu")?;
            if tpu.is_none() {
                continue;
            }
            let raw = match join.call1((&path, matched.getattr("tpu_file")?))
                .and_then(|path| path.call_method0("read_bytes"))
            {
                Ok(raw) => raw,
                Err(err) if err.is_instance_of::<PyOSError>(py) => continue,
                Err(err) => return Err(err),
            };
            let table = match decode.call1((&tpu, &raw))
                .and_then(|decoded| unpack_pair2(&decoded))
                .and_then(|[_, records]| by_name.call1((&raw, records)))
            {
                Ok(table) => table,
                Err(err) if err.is_instance_of::<PyValueError>(py) => continue,
                Err(err) => return Err(err),
            };
            if !table.is_truthy()? {
                continue;
            }
            let emitted = unit_entries.call_method1("get", (&paragraph, PyDict::new(py)))?;
            let result = PyDict::new(py);
            let dropped = pyo3::types::PySet::empty(py)?;
            let names = proc_names.call1((&tpu, matched.getattr("hits")?))?;
            for pair in names.call_method0("items")?.try_iter()? {
                let [offset, name] = unpack_pair2(&pair?)?;
                let record = table.call_method1("get", (name,))?;
                if record.is_none() {
                    continue;
                }
                let offset_value: i64 = offset.extract()?;
                let key = emitted.call_method1("get", (offset, format!("P{offset_value:04X}")))?;
                if dropped.contains(&key)? {
                    continue;
                }
                if result.contains(&key)? {
                    result.del_item(&key)?;
                    dropped.add(key)?;
                } else {
                    result.set_item(key, record)?;
                }
            }
            if !result.is_empty() {
                output.set_item(paragraph, result)?;
            }
        }
        Ok(output)
    }

    #[pyfunction]
    fn fit_interface_budget(
        py: Python<'_>,
        text: &Bound<PyAny>,
        tpu: &Bound<PyAny>,
        fitted: &Bound<PyAny>,
        first_c: i64,
    ) -> PyResult<Option<String>> {
        use std::sync::OnceLock;
        use regex::Regex;

        static VAR: OnceLock<Regex> = OnceLock::new();
        static DECL: OnceLock<Regex> = OnceLock::new();
        let var = VAR.get_or_init(|| Regex::new(r"^var\b").unwrap());
        let decl = DECL.get_or_init(|| {
            Regex::new(r"^  ([A-Za-z_][A-Za-z0-9_]*): (.+?);").unwrap()
        });
        let module = py.import("tpdecomp.tpunames")?;
        let lines: Vec<String> = text.call_method0("splitlines")?.extract()?;
        let prefixes: Vec<String> = module.getattr("_BANNER_PREFIXES")?.extract()?;
        let (banners, lines) = super::split_leading_banners_rs(&lines, &prefixes);
        let Some(iface) = lines.iter().position(|line| line == "interface") else { return Ok(None) };
        let Some(implementation) = lines.iter().position(|line| line == "implementation")
            else { return Ok(None) };
        if implementation <= iface {
            return Ok(None);
        }
        let mut head: Vec<_> = lines[..=iface].iter().filter(|line| !line.trim().is_empty())
            .cloned().collect();
        if head.first().is_none_or(|line| !line.starts_with("unit ")) {
            return Ok(None);
        }
        let priority: Vec<String> = module.getattr("_BANNER_PRIORITY")?.extract()?;
        head[0] = super::trail_banners_rs(&head[0], &banners, &priority)?;
        let Some(preamble) = lines[implementation..].iter().position(|line| {
            (line.starts_with("procedure ") || line.starts_with("function "))
                && !line.trim_end().ends_with("forward;")
        }) else { return Ok(None) };
        let Some(budget) = first_c.checked_sub(1 + preamble as i64)
            .and_then(|value| usize::try_from(value).ok()) else { return Ok(None) };

        let mut before = Vec::new();
        let mut after = Vec::new();
        let mut declarations = Vec::new();
        let mut seen_var = false;
        let mut pos = iface + 1;
        while pos < implementation {
            let line = &lines[pos];
            let trimmed = line.trim();
            if trimmed.starts_with('{') && !trimmed.starts_with("{$") {
                while pos < implementation && !lines[pos].contains('}') {
                    pos += 1;
                }
                if pos == implementation {
                    return Ok(None);
                }
            } else if var.is_match(line) {
                seen_var = true;
            } else if let Some(parts) = decl.captures(line.trim_end()) {
                if !seen_var {
                    return Ok(None);
                }
                declarations.push((parts[1].to_owned(), parts[2].to_owned(), line));
            } else if !trimmed.is_empty() {
                let part = if seen_var { &mut after } else { &mut before };
                part.push(line.clone());
            }
            pos += 1;
        }
        let by_addr = PyDict::new(py);
        if seen_var && !fitted.is_none() {
            for item in tpu.getattr("vars")?.try_iter()? {
                let item = item?;
                let block = item.getattr("block")?;
                if fitted.contains(&block)? {
                    let address = fitted.get_item(block)?.add(item.getattr("offset")?)?;
                    by_addr.call_method1("setdefault", (address, pyo3::types::PyList::empty(py)))?
                        .call_method1("append", (item,))?;
                }
            }
        }
        let decl_block = module.getattr("_decl_block_of")?;
        let mut groups: Vec<(Option<i64>, String, Vec<(String, &String)>)> = Vec::new();
        for (name, kind, line) in declarations {
            let block = if by_addr.is_empty() {
                None
            } else {
                decl_block.call1((line, &by_addr))?.extract()?
            };
            if let Some((_, _, names)) = groups.last_mut()
                .filter(|(previous, typ, _)| *previous == block && *typ == kind)
            {
                names.push((name, line));
            } else {
                groups.push((block, kind, vec![(name, line)]));
            }
        }
        let mut rebuilt = Vec::new();
        let mut prior = None;
        for (block, kind, members) in groups {
            if block.is_none() {
                for (_, line) in members {
                    rebuilt.push(if rebuilt.is_empty() {
                        format!("var {}", line.trim_start())
                    } else {
                        line.clone()
                    });
                }
                continue;
            }
            let prefix = if rebuilt.is_empty() || prior != block { "var " } else { "  " };
            let names: Vec<_> = members.into_iter().map(|(name, _)| name).collect();
            rebuilt.push(format!("{prefix}{}: {kind};", names.join(", ")));
            prior = block;
        }
        if rebuilt.iter().any(|line| line.chars().count() > 127) {
            return Ok(None);
        }
        head.extend(before);
        head.extend(rebuilt);
        head.extend(after);
        if head.len() > budget {
            return Ok(None);
        }
        head.resize(budget, String::new());
        head.extend(lines.into_iter().skip(implementation));
        let mut out = head.join("\n");
        if text.call_method1("endswith", ("\n",))?.is_truthy()? {
            out.push('\n');
        }
        Ok(Some(out))
    }

    #[pyfunction]
    fn fit_unit_budget(
        py: Python<'_>,
        text: &Bound<PyAny>,
        tpu: &Bound<PyAny>,
        raw: &Bound<PyAny>,
        fitted: &Bound<PyAny>,
    ) -> PyResult<Option<String>> {
        let module = py.import("tpdecomp.tpunames")?;
        let decoded = match module.getattr("decode_tables")?.call1((tpu, raw)) {
            Ok(decoded) => decoded,
            Err(err) if err.is_instance_of::<pyo3::exceptions::PyValueError>(py) => return Ok(None),
            Err(err) => return Err(err),
        };
        let [_, records] = unpack_pair2(&decoded)?;
        let mut first = None;
        for record in records.try_iter()? {
            let line: i64 = record?.getattr("c")?.extract()?;
            if line > 1 {
                first = Some(first.map_or(line, |prior: i64| prior.min(line)));
            }
        }
        let Some(first) = first else { return Ok(None) };
        let Some(text) = fit_interface_budget(py, text, tpu, fitted, first)? else { return Ok(None) };
        let total = tpu.getattr("source_lines")?.extract::<Option<i64>>()?;
        Ok(Some(if let Some(total) = total {
            super::pad_to_total_rs(&text, total)
        } else {
            text
        }))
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
        m.add_function(wrap_pyfunction!(masked_twin, m)?)?;
        m.add_function(wrap_pyfunction!(verify_at_twin, m)?)?;
        m.add_function(wrap_pyfunction!(fixup_spans_twin, m)?)?;
        m.add_function(wrap_pyfunction!(anchor_string_tags, m)?)?;
        m.add_function(wrap_pyfunction!(plan_var_renames, m)?)?;
        m.add_function(wrap_pyfunction!(plan_dropped_sections, m)?)?;
        m.add_function(wrap_pyfunction!(match_tpu_units, m)?)?;
        m.add_function(wrap_pyfunction!(reorder_interface_procs, m)?)?;
        m.add_function(wrap_pyfunction!(plan_gap_splits, m)?)?;
        m.add_function(wrap_pyfunction!(interface_decl_blocks, m)?)?;
        m.add_function(wrap_pyfunction!(regroup_interface_vars, m)?)?;
        m.add_function(wrap_pyfunction!(tpu_line_tables, m)?)?;
        m.add_function(wrap_pyfunction!(fit_interface_budget, m)?)?;
        m.add_function(wrap_pyfunction!(fit_unit_budget, m)?)?;
        m.add_function(wrap_pyfunction!(fix_interface_uses, m)?)?;
        m.add_function(wrap_pyfunction!(insert_dropped_lines, m)?)?;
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
