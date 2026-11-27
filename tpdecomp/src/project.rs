//! Bundle project twin (part 1: text + file leaves).
//!
//! Twin of the pure module-level leaves of `project.py` (that file
//! keeps its Python originals as the `TPDECOMP_RUST=0` fallback;
//! routing is decided per function by the committed benchmark).
//! Covered here: VarCarve, the System carve/alias/trim helpers,
//! the minted-TPU/object file filters, the audit/interface text
//! helpers, the comment/rename/uses/header text engines, the
//! alias-ledger row readers and the uses/entry-name helpers.
//! `reconstruct_bundle`, `build_verified_bundle` and the
//! disasm/emulator-bound composers stay Python until their
//! dependencies go native.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

use indexmap::IndexMap;
use pyo3::exceptions::{PyIndexError, PyKeyError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyDict;

fn ord_err(op: pyo3::pyclass::CompareOp, cls: &str) -> pyo3::PyErr {
    let sym = match op {
        pyo3::pyclass::CompareOp::Lt => "<",
        pyo3::pyclass::CompareOp::Le => "<=",
        pyo3::pyclass::CompareOp::Gt => ">",
        pyo3::pyclass::CompareOp::Ge => ">=",
        _ => "<",
    };
    PyTypeError::new_err(format!(
        "'{sym}' not supported between instances of '{cls}' and '{cls}'"
    ))
}

fn q(py: Python<'_>, s: &str) -> PyResult<String> {
    Ok(s.into_pyobject(py)?.repr()?.to_string())
}

/// `set(obj)`: any iterable (tuple/list/dict-keys included).
fn iset(obj: &Bound<'_, PyAny>) -> PyResult<HashSet<i64>> {
    let mut out = HashSet::new();
    for x in obj.try_iter()? {
        out.insert(x?.extract()?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// VarCarve
// ---------------------------------------------------------------------------

#[pyclass(module = "tpdecomp.tpdecomp_rs", get_all)]
#[derive(Debug)]
pub struct VarCarve {
    pub cut: i64,
    pub model_end: i64,
    pub segments: Py<PyAny>,
    pub legacy: bool,
    pub edges: Py<PyAny>,
}

#[pymethods]
impl VarCarve {
    #[new]
    #[pyo3(signature = (cut, model_end, segments, legacy = false, edges = None))]
    fn new(
        cut: i64,
        model_end: i64,
        segments: Bound<'_, PyAny>,
        legacy: bool,
        edges: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let py = segments.py();
        Ok(Self {
            cut,
            model_end,
            segments: segments.unbind(),
            legacy,
            edges: edges.map(|e| e.unbind()).unwrap_or_else(|| {
                pyo3::types::PyTuple::empty(py).into_any().unbind()
            }),
        })
    }

    fn __richcmp__(
        &self,
        py: Python<'_>,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> PyResult<bool> {
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(self.eq_deep(py, other)?),
            pyo3::pyclass::CompareOp::Ne => Ok(!self.eq_deep(py, other)?),
            _ => Err(ord_err(op, "VarCarve")),
        }
    }

    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        let tup = pyo3::types::PyTuple::new(
            py,
            [
                self.cut.into_pyobject(py)?.into_any(),
                self.model_end.into_pyobject(py)?.into_any(),
                self.segments.bind(py).clone(),
                pyo3::types::PyBool::new(py, self.legacy).to_owned().into_any(),
                self.edges.bind(py).clone(),
            ],
        )?;
        tup.hash()
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        self.py_repr(py)
    }
}

impl VarCarve {
    fn eq_deep(&self, py: Python<'_>, other: &Self) -> PyResult<bool> {
        Ok(self.cut == other.cut
            && self.model_end == other.model_end
            && self.segments.bind(py).eq(other.segments.bind(py))?
            && self.legacy == other.legacy
            && self.edges.bind(py).eq(other.edges.bind(py))?)
    }

    fn py_repr(&self, py: Python<'_>) -> PyResult<String> {
        let b = |v: bool| if v { "True" } else { "False" };
        Ok(format!(
            "VarCarve(cut={}, model_end={}, segments={}, legacy={}, edges={})",
            self.cut,
            self.model_end,
            self.segments.bind(py).repr()?.to_string(),
            b(self.legacy),
            self.edges.bind(py).repr()?.to_string()
        ))
    }
}

/// `tpu.project._clip_var_carve` twin: drop the low prefix of a carve.
#[pyfunction]
fn clip_var_carve(
    py: Python<'_>,
    carve: &Bound<'_, PyAny>,
    unit_start: i64,
) -> PyResult<Option<VarCarve>> {
    let raw: Vec<(i64, i64, i64)> = carve
        .getattr("segments")?
        .try_iter()?
        .map(|x| x.and_then(|b| b.extract()))
        .collect::<PyResult<_>>()?;
    let segments: Vec<(i64, i64, i64)> = raw
        .into_iter()
        .filter(|(_, hi, _)| *hi > unit_start)
        .map(|(lo, hi, owner)| (lo.max(unit_start), hi, owner))
        .collect();
    if segments.is_empty() || segments[0].0 != unit_start {
        return Ok(None);
    }
    for pair in segments.windows(2) {
        if pair[0].1 != pair[1].0 {
            return Ok(None);
        }
    }
    let cut = segments.iter().map(|(lo, _, _)| *lo).min().unwrap();
    let model_end: i64 = carve.getattr("model_end")?.extract()?;
    let legacy: bool = carve.getattr("legacy")?.extract()?;
    let edges = carve.getattr("edges")?.unbind();
    let tup = pyo3::types::PyTuple::new(
        py,
        segments.iter().map(|(a, b, c)| (*a, *b, *c)),
    )?;
    Ok(Some(VarCarve {
        cut,
        model_end,
        segments: tup.into_any().unbind(),
        legacy,
        edges,
    }))
}

// ---------------------------------------------------------------------------
// System carve leaves
// ---------------------------------------------------------------------------

/// Initialized System data fingerprint (matches the project constant).
const SYSTEM_DATA_PATTERN: &[u8] = &[
    0x00, 0x10, 0x40, 0x00, 0x00, 0xa0, 0x00, 0xb0, 0x00, 0xb8, 0x00, 0x00,
    0x02, 0x00,
];
const SYSTEM_DATA_SELECTOR: i64 = 0x40;

/// `project._system_data_range` twin: DS offsets of the System block.
#[pyfunction]
fn system_data_range(
    data: &[u8],
    ds_base: i64,
    data_size: i64,
) -> PyResult<Option<(i64, i64)>> {
    let n = data.len() as i64;
    let limit = n.min(ds_base.checked_add(2.max(data_size)).unwrap_or(i64::MAX));
    let (lo, hi) = {
        let a = ds_base.saturating_add(2);
        let mut lo = if a < 0 { (a + n).max(0) } else { a.min(n) };
        let hi = limit.min(n).max(0);
        if lo > hi {
            lo = hi;
        }
        (lo as usize, hi as usize)
    };
    let pos = data[lo..hi]
        .windows(SYSTEM_DATA_PATTERN.len())
        .position(|w| w == SYSTEM_DATA_PATTERN)
        .map(|p| lo as i64 + p as i64);
    let pos = match pos {
        Some(p) => p,
        None => return Ok(None),
    };
    // NOTE: i128 arithmetic; out-of-i64 bases decline (huge bases
    // never match downstream, so None preserves the outcome).
    let base = pos as i128 - ds_base as i128 - SYSTEM_DATA_SELECTOR as i128;
    let end = limit as i128 - ds_base as i128;
    if !(2 <= base && base < end) {
        return Ok(None);
    }
    let stop = pos as i128 - ds_base as i128 + SYSTEM_DATA_PATTERN.len() as i128;
    match (i64::try_from(base), i64::try_from(stop)) {
        (Ok(b), Ok(e)) => Ok(Some((b, e))),
        _ => Ok(None),
    }
}

/// `project._system_aliases` twin: absolute views for referenced cells.
#[pyfunction]
fn system_aliases(
    system_items: Vec<(String, i64, i64)>,
    system_range: Option<(i64, i64)>,
    refs: &Bound<'_, PyAny>,
) -> PyResult<(IndexMap<i64, (String, String)>, Vec<String>)> {
    if system_items.is_empty() || system_range.is_none() {
        return Ok((IndexMap::new(), Vec::new()));
    }
    let (base, _) = system_range.unwrap();
    let cells: HashMap<i64, (String, i64)> = system_items
        .into_iter()
        .map(|(kind, off, size)| (off, (kind, size)))
        .collect();
    let (lo, hi) = (base + 0x3C, base + 0x3E);
    let (klo, khi) = match (cells.get(&lo), cells.get(&hi)) {
        (Some(a), Some(b)) => (a, b),
        _ => return Ok((IndexMap::new(), Vec::new())),
    };
    if !matches!(klo.0.as_str(), "word" | "integer")
        || !matches!(khi.0.as_str(), "word" | "integer")
    {
        return Ok((IndexMap::new(), Vec::new()));
    }
    let refs = iset(refs)?;
    if !refs.contains(&lo) && !refs.contains(&hi) {
        return Ok((IndexMap::new(), Vec::new()));
    }
    let name = format!("G{lo:04X}");
    let mut names = IndexMap::new();
    names.insert(lo, (format!("{name}[0]"), "integer".to_string()));
    names.insert(hi, (format!("{name}[1]"), "integer".to_string()));
    Ok((
        names,
        vec![format!(
            "  {name}: array[0..1] of Integer absolute System.RandSeed;"
        )],
    ))
}

/// `project._trim_system_items` twin: split the record at the block.
#[pyfunction]
#[pyo3(signature = (items, start, end, base = 0))]
fn trim_system_items(
    items: Vec<(String, i64, i64)>,
    start: i64,
    end: i64,
    base: i64,
) -> PyResult<(Vec<(String, i64, i64)>, Vec<(String, i64, i64)>)> {
    let filler = |k: &str| k == "filler" || k == "bytes" || k == "shbytes";
    let mut kept: Vec<(String, i64, i64)> = Vec::new();
    let mut system: Vec<(String, i64, i64)> = Vec::new();
    for (kind, off, size) in items {
        let stop = off + size;
        if off < end && stop > start {
            if !filler(&kind) && start <= off && stop <= end {
                system.push((kind.clone(), off, size));
            }
            if off < start {
                kept.push((kind.clone(), off, start - off));
            }
            if stop > end {
                if filler(&kind) {
                    kept.push(("filler".to_string(), end, stop - end));
                } else {
                    kept.push((kind, end, stop - end));
                }
            }
        } else {
            kept.push((kind, off, size));
        }
    }
    kept.sort_by_key(|&(_, off, _)| off);
    let next_off = kept
        .iter()
        .filter(|(_, off, _)| *off >= end)
        .map(|(_, off, _)| *off)
        .min()
        .unwrap_or(end);
    if next_off > end
        && end >= base
        && !kept.iter().any(|(_, off, size)| *off <= end && *off + *size >= next_off)
    {
        kept.push(("filler".to_string(), end, next_off - end));
        kept.sort_by_key(|&(_, off, _)| off);
    }
    let first = kept
        .iter()
        .filter(|(kind, off, _)| *off >= end && !filler(kind))
        .map(|(_, off, _)| *off)
        .min()
        .unwrap_or(end);
    let aligned = (end + 3) & !3;
    if first == aligned && first > end {
        kept.retain(|(kind, off, _)| {
            !(filler(kind) && *off >= end && *off < first)
        });
    }
    Ok((kept, system))
}

// ---------------------------------------------------------------------------
// file filters
// ---------------------------------------------------------------------------

/// `project.apply_minted_tpus` twin: bundle with patched TPUs applied.
#[pyfunction]
fn apply_minted_tpus(
    files: &Bound<'_, PyDict>,
    tpus: &Bound<'_, PyDict>,
) -> PyResult<Py<PyAny>> {
    use pyo3::types::PyAnyMethods;
    let out = files.call_method0("copy")?.cast_into::<PyDict>()?;
    let mut provided: Vec<String> = Vec::new();
    for (k, _) in out.iter() {
        let fn_: String = k.extract()?;
        if fn_.ends_with(".TPU") {
            provided.push(fn_);
        }
    }
    provided.sort();
    provided.dedup();
    let mut order: Vec<(String, Py<PyAny>)> = Vec::new();
    for (k, v) in tpus.iter() {
        order.push((k.extract::<String>()?, v.unbind()));
    }
    for fn_ in &provided {
        if tpus.get_item(fn_)?.is_none() {
            let val = out.get_item(fn_)?.unwrap();
            order.push((fn_.clone(), val.unbind()));
        }
    }
    for (tpu_name, tpu_bytes) in order {
        if !tpu_name.ends_with(".TPU") {
            continue;
        }
        let stem = &tpu_name[..tpu_name.len() - 4];
        let pas_name = format!("{stem}.PAS");
        let obj_name = format!("{stem}.OBJ");
        if let Some(text) = out.get_item(&pas_name)? {
            if let Ok(s) = text.cast::<pyo3::types::PyString>() {
                let retargeted = s
                    .to_str()?
                    .replacen(
                        &format!("unit {stem};"),
                        &format!("unit _{stem};"),
                        1,
                    )
                    .replace(
                        &format!("{{$L {stem}.OBJ}}"),
                        &format!("{{$L _{stem}.OBJ}}"),
                    );
                out.del_item(&pas_name)?;
                out.set_item(format!("_{pas_name}"), retargeted)?;
                if let Some(blob) = out.get_item(&obj_name)? {
                    if blob.is_instance_of::<pyo3::types::PyBytes>() {
                        out.del_item(&obj_name)?;
                        out.set_item(format!("_{obj_name}"), blob)?;
                    }
                }
            }
        }
        out.set_item(&tpu_name, tpu_bytes)?;
    }
    Ok(out.into_any().unbind())
}

/// `project.link_objects` twin: actually linked bundle objects.
#[pyfunction]
fn link_objects(files: &Bound<'_, PyDict>) -> PyResult<IndexMap<String, Py<PyAny>>> {
    let mut backed: HashSet<String> = HashSet::new();
    for (k, _) in files.iter() {
        let fn_: String = k.extract()?;
        if fn_.ends_with(".TPU") {
            backed.insert(fn_[..fn_.len() - 4].to_lowercase());
        }
    }
    let mut out: IndexMap<String, Py<PyAny>> = IndexMap::new();
    for (k, v) in files.iter() {
        let filename: String = k.extract()?;
        if filename.starts_with('_')
            || !v.is_instance_of::<pyo3::types::PyBytes>()
        {
            continue;
        }
        if filename.ends_with(".TPU") {
            out.insert(filename.to_uppercase(), v.unbind());
        } else if filename.ends_with(".OBJ")
            && !backed.contains(&filename[..filename.len() - 4].to_lowercase())
        {
            out.insert(filename, v.unbind());
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// text helpers
// ---------------------------------------------------------------------------

/// Python `str.splitlines` boundaries.
fn splitlines(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        let skip = match bytes[i] {
            b'\n' => Some(1),
            b'\r' => {
                if bytes.get(i + 1) == Some(&b'\n') {
                    Some(2)
                } else {
                    Some(1)
                }
            }
            0x0B | 0x0C | 0x1C | 0x1D | 0x1E => Some(1),
            0xC2 if bytes.get(i + 1) == Some(&0x85) => Some(2),
            0xE2
                if bytes.get(i + 1) == Some(&0x80)
                    && matches!(bytes.get(i + 2), Some(0xA8 | 0xA9)) =>
            {
                Some(3)
            }
            _ => None,
        };
        match skip {
            Some(n) => {
                out.push(&s[start..i]);
                i += n;
                start = i;
            }
            None => {
                i += s[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            }
        }
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

/// `project._audit_comment` twin: partial reconstruction as comments.
#[pyfunction]
#[pyo3(signature = (source, converted, total, gate, parked_full = false,
                    reason = "absolute data view"))]
fn audit_comment(
    source: &str,
    converted: i64,
    total: i64,
    gate: Option<String>,
    parked_full: bool,
    reason: &str,
) -> PyResult<String> {
    let lines = splitlines(source);
    let changed: usize = lines
        .iter()
        .map(|l| l.chars().filter(|&c| c == '{' || c == '}').count())
        .sum();
    let gate_s = gate.as_deref().unwrap_or("None");
    let mut banner = if parked_full {
        format!(
            "{{ Full reconstruction parked: {converted}/{total} spans convert; \
             {reason}, OBJ-backed audit copy, not compiled"
        )
    } else {
        format!(
            "{{ Partial reconstruction: {converted}/{total} spans convert \
             (first gate: {gate_s}); OBJ-backed audit copy, not compiled"
        )
    };
    if changed != 0 {
        banner.push_str(&format!("; braces substituted: {changed}"));
    }
    banner.push_str(". }");
    let body: Vec<String> = lines
        .iter()
        .map(|l| l.replace('{', "[").replace('}', "]"))
        .collect();
    if body.is_empty() {
        return Ok(banner + "\n");
    }
    Ok(banner + "\n{ " + &body.join("\n") + "\n}\n")
}

/// `project._interface_data_declarations` twin: interface type/var text.
#[pyfunction]
fn interface_data_declarations(source: &str) -> PyResult<String> {
    let lines = splitlines(source);
    let start = match lines.iter().position(|&l| l == "interface") {
        Some(p) => p + 1,
        None => return Ok(String::new()),
    };
    let mut out: Vec<&str> = Vec::new();
    let mut seen_data = false;
    for line in &lines[start..] {
        if *line == "implementation" {
            break;
        }
        if (line.starts_with("procedure ") || line.starts_with("function "))
            && seen_data
        {
            break;
        }
        if line.starts_with("type") || line.starts_with("var") {
            seen_data = true;
        }
        if seen_data {
            out.push(line);
        }
    }
    if out.is_empty() {
        return Ok(String::new());
    }
    Ok(out.join("\n") + "\n")
}

// ---------------------------------------------------------------------------
// regex text engines
// ---------------------------------------------------------------------------

fn compiled(pattern: &str) -> PyResult<regex::Regex> {
    regex::Regex::new(pattern)
        .map_err(|e| PyValueError::new_err(e.to_string()))
}

static CODE_CURLY: OnceLock<regex::Regex> = OnceLock::new();
static CODE_PAREN: OnceLock<regex::Regex> = OnceLock::new();
static CODE_SLASH: OnceLock<regex::Regex> = OnceLock::new();
static CODE_STR: OnceLock<regex::Regex> = OnceLock::new();

fn code_curly() -> PyResult<&'static regex::Regex> {
    if let Some(r) = CODE_CURLY.get() {
        return Ok(r);
    }
    let r = compiled(r"(?s)\{.*?\}")?;
    Ok(CODE_CURLY.get_or_init(|| r))
}

fn code_paren() -> PyResult<&'static regex::Regex> {
    if let Some(r) = CODE_PAREN.get() {
        return Ok(r);
    }
    let r = compiled(r"(?s)\(\*.*?\*\)")?;
    Ok(CODE_PAREN.get_or_init(|| r))
}

fn code_slash() -> PyResult<&'static regex::Regex> {
    if let Some(r) = CODE_SLASH.get() {
        return Ok(r);
    }
    let r = compiled(r"//[^\n]*")?;
    Ok(CODE_SLASH.get_or_init(|| r))
}

fn code_str() -> PyResult<&'static regex::Regex> {
    if let Some(r) = CODE_STR.get() {
        return Ok(r);
    }
    let r = compiled(r"'(?:''|[^'\n])*'")?;
    Ok(CODE_STR.get_or_init(|| r))
}

/// `project._code_only_text` twin: source with comments/strings blanked.
#[pyfunction]
fn code_only_text(source: &str) -> PyResult<String> {
    let mut out = source.to_string();
    for rx in [code_curly()?, code_paren()?, code_slash()?, code_str()?] {
        out = rx.replace_all(&out, " ").into_owned();
    }
    Ok(out)
}

/// `project._rename_identifier` twin: rename one identifier occurrence-wise.
#[pyfunction]
fn rename_identifier(
    py: Python<'_>,
    text: &str,
    old: &str,
    new: &str,
) -> PyResult<String> {
    let pattern = regex::Regex::new(&format!(
        "\\b{}\\b",
        crate::tpunames::re_escape(old)
    ))
    .map_err(|e| PyValueError::new_err(e.to_string()))?;
    crate::tpunames::expand_replacement(py, new, "")?;
    let mut replaced = String::new();
    let mut last = 0;
    for m in pattern.find_iter(text) {
        replaced.push_str(&text[last..m.start()]);
        replaced.push_str(&crate::tpunames::expand_replacement(
            py,
            new,
            m.as_str(),
        )?);
        last = m.end();
    }
    replaced.push_str(&text[last..]);
    Ok(replaced)
}

static USES_LINE: OnceLock<regex::Regex> = OnceLock::new();
static IMPL_LINE: OnceLock<regex::Regex> = OnceLock::new();
static FOLD_HEAD: OnceLock<regex::Regex> = OnceLock::new();
static UNIT_PAS_RE: OnceLock<regex::Regex> = OnceLock::new();

fn uses_line() -> PyResult<&'static regex::Regex> {
    if let Some(r) = USES_LINE.get() {
        return Ok(r);
    }
    let r = compiled(r"(?mi)^uses\s+([^;]*);")?;
    Ok(USES_LINE.get_or_init(|| r))
}

fn impl_line() -> PyResult<&'static regex::Regex> {
    if let Some(r) = IMPL_LINE.get() {
        return Ok(r);
    }
    let r = compiled(r"(?mi)^implementation[ \t]*\n")?;
    Ok(IMPL_LINE.get_or_init(|| r))
}

fn fold_head() -> PyResult<&'static regex::Regex> {
    if let Some(r) = FOLD_HEAD.get() {
        return Ok(r);
    }
    let r = compiled(
        r"^(\s*procedure \w+\()(.*)(\)\s*;\s*(?:(?:external|far)\s*;)?\s*)$",
    )?;
    Ok(FOLD_HEAD.get_or_init(|| r))
}

fn unit_pas_re() -> PyResult<&'static regex::Regex> {
    if let Some(r) = UNIT_PAS_RE.get() {
        return Ok(r);
    }
    let r = compiled(r"TPD([0-9A-F]{4})\.PAS$")?;
    Ok(UNIT_PAS_RE.get_or_init(|| r))
}

static DECL_NAME: OnceLock<regex::Regex> = OnceLock::new();
static RECORD_STRIP: OnceLock<regex::Regex> = OnceLock::new();
static USES_INSERT: OnceLock<regex::Regex> = OnceLock::new();

fn decl_name() -> PyResult<&'static regex::Regex> {
    if let Some(r) = DECL_NAME.get() {
        return Ok(r);
    }
    let r = compiled(r"(?mi)^\s*(?:procedure|function)\s+(\w+)|^\s+(\w+)\s*:")?;
    Ok(DECL_NAME.get_or_init(|| r))
}

fn record_strip() -> PyResult<&'static regex::Regex> {
    if let Some(r) = RECORD_STRIP.get() {
        return Ok(r);
    }
    let r = compiled(r"(?is)\brecord\b.*?\bend;")?;
    Ok(RECORD_STRIP.get_or_init(|| r))
}

fn uses_insert() -> PyResult<&'static regex::Regex> {
    if let Some(r) = USES_INSERT.get() {
        return Ok(r);
    }
    let r = compiled(r"(?i)uses\s+")?;
    Ok(USES_INSERT.get_or_init(|| r))
}

/// `project._unit_uses` twin: (intf uses, impl uses, interface text).
#[pyfunction]
fn unit_uses(text: &str) -> PyResult<(Vec<String>, Vec<String>, String)> {
    let found = impl_line()?.find(text);
    let (head, tail) = match found {
        Some(m) => (
            text[..m.start()].to_string(),
            text[m.start()..].to_string(),
        ),
        None => (text.to_string(), String::new()),
    };
    let rx = uses_line()?;
    let names = |part: &str| -> Vec<String> {
        match rx.captures(part).and_then(|c| c.get(1)) {
            Some(g) => {
                g.as_str().split(',').map(|n| n.trim().to_string()).collect()
            }
            None => Vec::new(),
        }
    };
    Ok((names(&head), names(&tail), head))
}

/// `project._fold_long_headers` twin: wrap overlong procedure headers.
#[pyfunction]
fn fold_long_headers(source: &str) -> PyResult<String> {
    let rx = fold_head()?;
    let mut out: Vec<String> = Vec::new();
    for line in source.split('\n') {
        if line.chars().count() <= 127 {
            out.push(line.to_string());
            continue;
        }
        let caps = match rx.captures(line) {
            Some(c) if c.get(0).is_some_and(|m| m.start() == 0) => c,
            _ => {
                out.push(line.to_string());
                continue;
            }
        };
        let head = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let inner = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let tail = caps.get(3).map(|m| m.as_str()).unwrap_or("");
        let params: Vec<String> = inner
            .split(';')
            .map(|part| part.trim().to_string())
            .filter(|part| !part.is_empty())
            .collect();
        if params.is_empty() {
            out.push(line.to_string());
            continue;
        }
        let mut chunk = head.to_string();
        for (pos, part) in params.iter().enumerate() {
            let piece = if pos + 1 < params.len() {
                format!("{part};")
            } else {
                part.clone()
            };
            if chunk != head
                && chunk.chars().count() + 1 + piece.chars().count() > 127
            {
                out.push(chunk);
                chunk = format!("  {piece}");
            } else {
                chunk.push_str(&format!(
                    "{}{piece}",
                    if chunk == head { "" } else { " " }
                ));
            }
        }
        if chunk.chars().count() + tail.chars().count() > 127
            && chunk != head
            && chunk != format!("  {}", params[params.len() - 1])
        {
            match chunk.rsplit_once(' ') {
                Some((cut0, cut1)) => {
                    out.push(cut0.to_string());
                    chunk = format!("  {cut1}");
                }
                None => {
                    return Err(PyIndexError::new_err(
                        "list index out of range",
                    ));
                }
            }
        }
        out.push(chunk + tail);
    }
    Ok(out.join("\n"))
}

// ---------------------------------------------------------------------------
// alias ledger + names
// ---------------------------------------------------------------------------

/// Alias note (matches the project constant).
const SYSTEM_ALIAS_NOTE: &str =
    "{ System unit segment: symbol-only alias, stock System provides the bytes }";

/// `project._kept_alias_units` twin: units linked as System aliases.
#[pyfunction]
fn kept_alias_units(files: &Bound<'_, PyDict>) -> PyResult<HashSet<String>> {
    use pyo3::types::PyAnyMethods;
    let mut out = HashSet::new();
    for (k, v) in files.iter() {
        let fn_: String = k.extract()?;
        if !fn_.ends_with(".PAS") {
            continue;
        }
        let content = match v.cast::<pyo3::types::PyString>() {
            // NOTE: lossy is exact here (the ASCII note can neither
            // be created nor destroyed by surrogate replacement).
            Ok(s) => s.to_string_lossy(),
            Err(_) => continue,
        };
        if content.contains(SYSTEM_ALIAS_NOTE) {
            out.insert(fn_[..fn_.len() - 4].to_string());
        }
    }
    Ok(out)
}

/// `project._red_alias_units` twin: alias units the ledger disproves.
#[pyfunction]
fn red_alias_units(
    files: &Bound<'_, PyDict>,
    rows: &Bound<'_, PyAny>,
) -> PyResult<HashSet<String>> {
    let mut by_name: HashMap<String, Py<PyAny>> = HashMap::new();
    for row in rows.try_iter()? {
        let row = row?;
        by_name.insert(row.getattr("filename")?.extract()?, row.unbind());
    }
    let mut red = HashSet::new();
    for unit in kept_alias_units(files)? {
        let row = match by_name.get(&(unit.clone() + ".PAS")) {
            Some(r) => r,
            None => {
                red.insert(unit);
                continue;
            }
        };
        let row = row.bind(files.py());
        if row.getattr("content_diffs")?.is_truthy()? {
            red.insert(unit);
            continue;
        }
        let orig: Option<i64> = row.getattr("orig_size")?.extract()?;
        let linked: Option<i64> = row.getattr("linked_size")?.extract()?;
        if orig != linked {
            red.insert(unit);
        }
    }
    Ok(red)
}

/// `project._plan_demotion` twin: (newly unsafe, escalations) for a ledger.
#[pyfunction]
#[pyo3(signature = (rows, rtl_unsafe, main_file = None))]
fn plan_demotion(
    rows: &Bound<'_, PyAny>,
    rtl_unsafe: &Bound<'_, PyAny>,
    main_file: Option<String>,
) -> PyResult<(HashSet<i64>, Vec<String>)> {
    let rx = unit_pas_re()?;
    let mut demote: HashSet<i64> = HashSet::new();
    let mut escalated: Vec<String> = Vec::new();
    for row in rows.try_iter()? {
        let row = row?;
        let diffs: i64 = row
            .getattr("content_diffs")?
            .extract::<Option<i64>>()?
            .unwrap_or(0);
        if diffs == 0 {
            continue;
        }
        if main_file.is_some()
            && row.getattr("filename")?.extract::<String>()?
                == *main_file.as_ref().unwrap()
        {
            let filename: String = row.getattr("filename")?.extract()?;
            escalated.push(format!("{filename}: {diffs} main diffs"));
            continue;
        }
        let orig: Option<i64> = row.getattr("orig_size")?.extract()?;
        let linked: Option<i64> = row.getattr("linked_size")?.extract()?;
        if orig != linked {
            let filename: String = row.getattr("filename")?.extract()?;
            let show = |v: Option<i64>| match v {
                Some(x) => x.to_string(),
                None => "None".to_string(),
            };
            escalated.push(format!(
                "{filename}: size {}/{}",
                show(orig),
                show(linked)
            ));
            continue;
        }
        let filename: String = row.getattr("filename")?.extract()?;
        let para = match rx.captures(&filename).and_then(|c| c.get(1)) {
            Some(g) => i64::from_str_radix(g.as_str(), 16).unwrap(),
            None => {
                escalated.push(format!(
                    "{filename}: {diffs} diffs (no row demote)"
                ));
                continue;
            }
        };
        if rtl_unsafe.contains(para)? {
            escalated.push(format!(
                "{filename}: {diffs} diffs while demoted"
            ));
        } else {
            demote.insert(para);
        }
    }
    Ok((demote, escalated))
}

/// `project._uses_clause` twin: one side of the uses split.
#[pyfunction]
fn uses_clause(
    code_units: &Bound<'_, PyDict>,
    deps: &Bound<'_, PyAny>,
    impl_: &Bound<'_, PyAny>,
    interface: bool,
    demoted: &Bound<'_, PyDict>,
) -> PyResult<String> {
    let mut units: HashMap<i64, (String, String)> = HashMap::new();
    for (k, v) in code_units.iter() {
        units.insert(k.extract()?, v.extract()?);
    }
    let mut dmap: HashMap<i64, String> = HashMap::new();
    for (k, v) in demoted.iter() {
        dmap.insert(k.extract()?, v.extract()?);
    }
    let mut side: Vec<i64> = if interface {
        iset(deps)?.difference(&iset(impl_)?).copied().collect()
    } else {
        iset(impl_)?.into_iter().collect()
    };
    side.sort();
    if side.is_empty() {
        return Ok(String::new());
    }
    let mut names: Vec<String> = Vec::new();
    for target in side {
        let unit = units
            .get(&target)
            .ok_or_else(|| PyKeyError::new_err(target))?
            .0
            .clone();
        let name = dmap.get(&target).cloned().unwrap_or(unit);
        if !names.contains(&name) {
            names.push(name);
        }
    }
    Ok(format!("uses {};\n", names.join(", ")))
}

/// Preferred stock build order (matches the project constant).
const STOCK_BUILD_PREFERENCE: &[&str] = &["7.01", "7.0", "5.5"];

/// `project._stock_unit_name` twin: demoted name for stock spellings.
#[pyfunction]
fn stock_unit_name(units: Vec<String>, builds: Vec<String>) -> PyResult<String> {
    let mut ranked: BTreeSet<(i64, String)> = BTreeSet::new();
    for (unit, build) in units.into_iter().zip(builds.into_iter()) {
        let rank = STOCK_BUILD_PREFERENCE
            .iter()
            .position(|b| *b == build)
            .map(|i| i as i64)
            .unwrap_or(99);
        ranked.insert((rank, unit));
    }
    match ranked.into_iter().next() {
        Some((_, unit)) => Ok(unit),
        None => Err(PyIndexError::new_err("list index out of range")),
    }
}

/// `project._entry_renames` twin: (para, base) -> link-unique name.
#[pyfunction]
#[pyo3(signature = (paragraphs, unit_entries, keep = None))]
fn entry_renames(
    paragraphs: Vec<i64>,
    unit_entries: &Bound<'_, PyDict>,
    keep: Option<&Bound<'_, PyAny>>,
) -> PyResult<IndexMap<(i64, String), String>> {
    let keep_bound: Option<&Bound<PyAny>> = match keep {
        Some(k) if k.is_truthy()? => Some(k),
        _ => None,
    };
    let in_keep = |p: i64| -> PyResult<bool> {
        match keep_bound {
            Some(k) => k.contains(p),
            None => Ok(false),
        }
    };
    let mut entries: HashMap<i64, HashSet<String>> = HashMap::new();
    for (k, v) in unit_entries.iter() {
        let para: i64 = k.extract()?;
        let mut names = HashSet::new();
        for (_, name) in v.cast::<PyDict>()?.iter() {
            names.insert(name.extract::<String>()?);
        }
        entries.insert(para, names);
    }
    let mut owners: IndexMap<String, Vec<i64>> = IndexMap::new();
    for para in &paragraphs {
        if let Some(names) = entries.get(para) {
            for name in names {
                owners.entry(name.clone()).or_default().push(*para);
            }
        }
    }
    let mut renames: IndexMap<(i64, String), String> = IndexMap::new();
    for (name, paras) in &owners {
        let mut has_kept = false;
        for p in paras {
            if in_keep(*p)? {
                has_kept = true;
                break;
            }
        }
        let losers: Vec<i64> = if has_kept {
            let mut ls = Vec::new();
            for p in paras {
                if !in_keep(*p)? {
                    ls.push(*p);
                }
            }
            ls.sort();
            ls
        } else {
            let mut sorted = paras.clone();
            sorted.sort();
            sorted.into_iter().skip(1).collect()
        };
        for para in losers {
            renames.insert((para, name.clone()), format!("{name}_U{para:04X}"));
        }
    }
    Ok(renames)
}

// ---------------------------------------------------------------------------
// graph leaves
// ---------------------------------------------------------------------------

/// `project._cycle_impl_edges` twin: impl-uses demotion for cycles.
#[pyfunction]
fn cycle_impl_edges(
    members: Vec<i64>,
    edges: &Bound<'_, PyDict>,
) -> PyResult<IndexMap<i64, HashSet<i64>>> {
    let mut emap: HashMap<i64, HashSet<i64>> = HashMap::new();
    for (k, v) in edges.iter() {
        emap.insert(k.extract()?, iset(&v)?);
    }
    let scope: HashSet<i64> = members.iter().copied().collect();
    let mut inner: Vec<(i64, i64)> = Vec::new();
    for source in &members {
        if let Some(targets) = emap.get(source) {
            for target in targets {
                if scope.contains(target) && *target != *source {
                    inner.push((*source, *target));
                }
            }
        }
    }
    inner.sort();
    inner.dedup();

    fn visit(
        node: i64,
        emap: &HashMap<i64, HashSet<i64>>,
        scope: &HashSet<i64>,
        removed: &HashSet<(i64, i64)>,
        stack: &mut HashSet<i64>,
        seen: &mut HashSet<i64>,
    ) -> bool {
        if stack.contains(&node) {
            return false;
        }
        if seen.contains(&node) {
            return true;
        }
        stack.insert(node);
        let mut targets: Vec<i64> = emap
            .get(&node)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default();
        targets.sort();
        for target in targets {
            if !scope.contains(&target) || removed.contains(&(node, target)) {
                continue;
            }
            if !visit(target, emap, scope, removed, stack, seen) {
                return false;
            }
        }
        stack.remove(&node);
        seen.insert(node);
        true
    }

    fn acyclic(
        emap: &HashMap<i64, HashSet<i64>>,
        scope: &HashSet<i64>,
        removed: &HashSet<(i64, i64)>,
    ) -> bool {
        let mut ordered: Vec<i64> = scope.iter().copied().collect();
        ordered.sort();
        let mut seen = HashSet::new();
        for node in ordered {
            if !visit(node, emap, scope, removed, &mut HashSet::new(), &mut seen) {
                return false;
            }
        }
        true
    }

    /// Lexicographic index combinations (itertools.combinations order).
    fn combos(n: usize, k: usize) -> Vec<Vec<usize>> {
        let mut out = Vec::new();
        if k > n {
            return out;
        }
        let mut idx: Vec<usize> = (0..k).collect();
        loop {
            out.push(idx.clone());
            let mut i = k;
            while i > 0 && idx[i - 1] + 1 > n - k + (i - 1) {
                i -= 1;
            }
            if i == 0 {
                return out;
            }
            idx[i - 1] += 1;
            for j in i..k {
                idx[j] = idx[j - 1] + 1;
            }
        }
    }

    for size in 0..=inner.len() {
        for combo in combos(inner.len(), size) {
            let removed: HashSet<(i64, i64)> =
                combo.iter().map(|&i| inner[i]).collect();
            if acyclic(&emap, &scope, &removed) {
                let mut out: IndexMap<i64, HashSet<i64>> = IndexMap::new();
                for &i in &combo {
                    let (source, target) = inner[i];
                    out.entry(source).or_default().insert(target);
                }
                return Ok(out);
            }
        }
    }
    Err(PyValueError::new_err(
        "no implementation-uses split acyclicizes the cycle",
    ))
}

/// `project._strongly_connected` twin: SCC paragraph groups.
#[pyfunction]
fn strongly_connected(
    dependencies: &Bound<'_, PyDict>,
) -> PyResult<Vec<Vec<i64>>> {
    let mut deps: IndexMap<i64, HashSet<i64>> = IndexMap::new();
    for (k, v) in dependencies.iter() {
        deps.insert(k.extract()?, iset(&v)?);
    }
    let mut reach: HashMap<i64, HashSet<i64>> = HashMap::new();
    for node in deps.keys() {
        let mut seen: HashSet<i64> = HashSet::new();
        let mut stack = vec![*node];
        while let Some(cur) = stack.pop() {
            if let Some(nexts) = deps.get(&cur) {
                for nxt in nexts {
                    if !seen.contains(nxt) {
                        seen.insert(*nxt);
                        stack.push(*nxt);
                    }
                }
            }
        }
        reach.insert(*node, seen);
    }
    let mut groups: Vec<Vec<i64>> = Vec::new();
    let mut used: HashSet<i64> = HashSet::new();
    let mut ordered: Vec<i64> = deps.keys().copied().collect();
    ordered.sort();
    for node in ordered {
        if used.contains(&node) {
            continue;
        }
        let group: Vec<i64> = {
            let mut g: Vec<i64> = deps
                .keys()
                .filter(|n| {
                    let nn = **n;
                    nn == node
                        || (reach.get(&node).is_some_and(|r| r.contains(&nn))
                            && reach.get(&nn).is_some_and(|r| r.contains(&node)))
                })
                .copied()
                .collect();
            g.sort();
            g
        };
        for n in &group {
            used.insert(*n);
        }
        groups.push(group);
    }
    Ok(groups)
}

/// Link-order core over a native graph (native callers + wrapper share it).
fn link_order_core(
    main_uses: &[String],
    graph: &HashMap<String, (Vec<String>, Vec<String>)>,
) -> Vec<String> {
    fn visit(
        name: &str,
        graph: &HashMap<String, (Vec<String>, Vec<String>)>,
        seen: &mut HashSet<String>,
        post: &mut Vec<String>,
    ) {
        let key = name.to_lowercase();
        if seen.contains(&key) {
            return;
        }
        seen.insert(key.clone());
        if let Some((intf, impl_)) = graph.get(&key) {
            for dep in intf.iter().chain(impl_.iter()) {
                visit(dep, graph, seen, post);
            }
        }
        post.push(name.to_string());
    }

    let mut seen = HashSet::new();
    let mut post = Vec::new();
    for name in main_uses {
        visit(name, graph, &mut seen, &mut post);
    }
    post.reverse();
    post
}

/// `project._predicted_link_order` twin: TPC unit link order.
#[pyfunction]
fn predicted_link_order(
    main_uses: Vec<String>,
    graph: &Bound<'_, PyDict>,
) -> PyResult<Vec<String>> {
    let mut g: HashMap<String, (Vec<String>, Vec<String>)> = HashMap::new();
    for (k, v) in graph.iter() {
        let (intf, impl_): (Vec<String>, Vec<String>) = v.extract()?;
        g.insert(k.extract()?, (intf, impl_));
    }
    Ok(link_order_core(&main_uses, &g))
}

/// `project._startup_uses_order` twin: main uses order from init run.
#[pyfunction]
fn startup_uses_order(
    py: Python<'_>,
    main_split: &Bound<'_, PyAny>,
    code_units: &Bound<'_, PyDict>,
    demoted: &Bound<'_, PyDict>,
    dependencies: &Bound<'_, PyDict>,
    impl_partners: &Bound<'_, PyDict>,
    system_seg: i64,
) -> PyResult<Option<Vec<i64>>> {
    let prologue = main_split.getattr("prologue")?;
    let inits: Option<Vec<i64>> = py
        .import("tpdecomp.segments")?
        .getattr("startup_init_order")?
        .call1((prologue, system_seg))?
        .extract()?;
    let inits = match inits {
        Some(v) => v,
        None => return Ok(None),
    };
    let mut units: HashMap<i64, (String, String)> = HashMap::new();
    for (k, v) in code_units.iter() {
        units.insert(k.extract()?, v.extract()?);
    }
    let mut dmap: HashMap<i64, String> = HashMap::new();
    for (k, v) in demoted.iter() {
        dmap.insert(k.extract()?, v.extract()?);
    }
    let mut deps: HashMap<i64, HashSet<i64>> = HashMap::new();
    for (k, v) in dependencies.iter() {
        deps.insert(k.extract()?, iset(&v)?);
    }
    let mut implm: HashMap<i64, HashSet<i64>> = HashMap::new();
    for (k, v) in impl_partners.iter() {
        implm.insert(k.extract()?, iset(&v)?);
    }
    let members: HashSet<i64> = units.keys().copied().collect();
    let mut placed: Vec<i64> = Vec::new();
    for seg in &inits {
        if !members.contains(seg) {
            return Ok(None);
        }
        if placed.contains(seg) {
            continue;
        }
        placed.push(*seg);
    }
    let pos_of: HashMap<i64, usize> = placed
        .iter()
        .enumerate()
        .map(|(k, para)| (*para, k))
        .collect();

    fn merge(
        intf_only: bool,
        units: &HashMap<i64, (String, String)>,
        members: &HashSet<i64>,
        deps: &HashMap<i64, HashSet<i64>>,
        implm: &HashMap<i64, HashSet<i64>>,
        placed: &[i64],
        pos_of: &HashMap<i64, usize>,
    ) -> Option<Vec<i64>> {
        let mut merged: Vec<i64> = Vec::new();
        let mut emitted: HashSet<i64> = HashSet::new();
        let mut todo: Vec<i64> = units.keys().copied().collect();
        todo.sort_by(|a, b| b.cmp(a));
        while !todo.is_empty() {
            let mut progressed = false;
            let snapshot = todo.clone();
            for para in snapshot {
                let mut cur: HashSet<i64> = deps
                    .get(&para)
                    .map(|s| {
                        s.iter()
                            .filter(|dep| {
                                members.contains(dep)
                                    && (!pos_of.contains_key(dep)
                                        || !pos_of.contains_key(&para))
                            })
                            .copied()
                            .collect()
                    })
                    .unwrap_or_default();
                if intf_only {
                    if let Some(impl_) = implm.get(&para) {
                        cur.retain(|dep| !impl_.contains(dep));
                    }
                }
                if !cur.iter().all(|dep| emitted.contains(dep)) {
                    continue;
                }
                if let Some(pos) = pos_of.get(&para) {
                    if placed[..*pos].iter().any(|other| todo.contains(other)) {
                        continue;
                    }
                }
                merged.push(para);
                emitted.insert(para);
                todo.retain(|&x| x != para);
                progressed = true;
                break;
            }
            if !progressed {
                return None;
            }
        }
        Some(merged)
    }

    let mut members_sorted: Vec<i64> = members.iter().copied().collect();
    members_sorted.sort();
    let mut names: HashMap<i64, String> = HashMap::new();
    for para in &members_sorted {
        let unit = &units[para].0;
        names.insert(*para, dmap.get(para).cloned().unwrap_or_else(|| unit.clone()));
    }
    let mut para_of: HashMap<String, i64> = HashMap::new();
    for para in &members_sorted {
        para_of
            .entry(names[para].to_lowercase())
            .or_insert(*para);
    }
    let uses_set: HashSet<String> =
        members.iter().map(|para| names[para].to_lowercase()).collect();
    let mut want: Vec<String> =
        para_of.keys().filter(|n| uses_set.contains(*n)).cloned().collect();
    want.sort_by_key(|n| para_of[n]);
    for intf_only in [false, true] {
        let merged = match merge(
            intf_only, &units, &members, &deps, &implm, &placed, &pos_of,
        ) {
            Some(m) => m,
            None => continue,
        };
        let mut seen: HashSet<String> = HashSet::new();
        let mut uses_names: Vec<String> = Vec::new();
        for para in &merged {
            let low = names[para].to_lowercase();
            if !seen.contains(&low) {
                seen.insert(low);
                uses_names.push(names[para].clone());
            }
        }
        let mut graph: HashMap<String, (Vec<String>, Vec<String>)> =
            HashMap::new();
        for para in &members_sorted {
            let mut dsp: Vec<i64> = deps
                .get(para)
                .map(|s| s.iter().copied().collect())
                .unwrap_or_default();
            dsp.sort();
            let ipset: HashSet<i64> = implm
                .get(para)
                .map(|s| s.iter().copied().collect())
                .unwrap_or_default();
            let dset: HashSet<i64> = dsp.iter().copied().collect();
            let mut impl_: Vec<i64> =
                ipset.intersection(&dset).copied().collect();
            impl_.sort();
            let iset: HashSet<i64> = impl_.iter().copied().collect();
            let intf: Vec<i64> =
                dsp.iter().filter(|d| !iset.contains(d)).copied().collect();
            let key = names[para].to_lowercase();
            graph.insert(
                key,
                (
                    intf.iter()
                        .filter_map(|dep| names.get(dep).cloned())
                        .collect(),
                    impl_
                        .iter()
                        .filter_map(|dep| names.get(dep).cloned())
                        .collect(),
                ),
            );
        }
        let got: Vec<String> = link_order_core(&uses_names, &graph)
            .into_iter()
            .map(|n| n.to_lowercase())
            .filter(|n| para_of.contains_key(n))
            .collect();
        if got != want {
            continue;
        }
        let post: Vec<String> = {
            let mut p = got.clone();
            p.reverse();
            p
        };
        let mut cursor = 0usize;
        let mut broken = false;
        for seg in &placed {
            let low = names[seg].to_lowercase();
            match post[cursor..].iter().position(|n| *n == low) {
                Some(p) => cursor += p + 1,
                None => {
                    broken = true;
                    break;
                }
            }
        }
        if !broken {
            return Ok(Some(merged));
        }
    }
    Ok(None)
}

/// `project._fix_link_order` twin: link in paragraph order.
#[pyfunction]
fn fix_link_order(
    py: Python<'_>,
    unit_sources: &Bound<'_, PyDict>,
    main_source: &Bound<'_, PyAny>,
    code_units: &Bound<'_, PyDict>,
    demoted: &Bound<'_, PyDict>,
) -> PyResult<(Py<PyAny>, Py<PyAny>, bool)> {
    let mut units: HashMap<i64, (String, String)> = HashMap::new();
    for (k, v) in code_units.iter() {
        units.insert(k.extract()?, v.extract()?);
    }
    let mut dmap: HashMap<i64, String> = HashMap::new();
    for (k, v) in demoted.iter() {
        dmap.insert(k.extract()?, v.extract()?);
    }
    let mut paras_sorted: Vec<i64> = units.keys().copied().collect();
    paras_sorted.sort();
    let mut para_of: HashMap<String, i64> = HashMap::new();
    for para in &paras_sorted {
        let unit = &units[para].0;
        para_of
            .entry(dmap.get(para).cloned().unwrap_or_else(|| unit.clone()).to_lowercase())
            .or_insert(*para);
    }
    let main_str: String = main_source.extract()?;
    let caps = uses_line()?.captures(&main_str);
    let (found_start, found_end, main_uses) = match caps {
        Some(c) => {
            let m = c.get(0).unwrap();
            let names = c
                .get(1)
                .map(|g| {
                    g.as_str()
                        .split(',')
                        .map(|n| n.trim().to_string())
                        .collect()
                })
                .unwrap_or_default();
            (m.start(), m.end(), names)
        }
        None => {
            return Ok((
                unit_sources.clone().unbind().into(),
                main_source.clone().unbind(),
                false,
            ));
        }
    };
    let main_uses: Vec<String> = main_uses;
    let mut files: IndexMap<String, String> = IndexMap::new();
    for (k, _) in unit_sources.iter() {
        let stem: String = k.extract()?;
        if stem.to_uppercase().ends_with(".PAS") {
            files.insert(stem[..stem.len() - 4].to_lowercase(), stem);
        }
    }
    let mut graph: HashMap<String, (Vec<String>, Vec<String>)> = HashMap::new();
    for (name, stem) in &files {
        let text: String = unit_sources
            .get_item(stem)?
            .ok_or_else(|| PyKeyError::new_err(stem.clone()))?
            .extract()?;
        let (intf, impl_, _) = unit_uses(&text)?;
        graph.insert(name.clone(), (intf, impl_));
    }
    let linked = |order: &[String]| -> Vec<String> {
        order
            .iter()
            .filter(|n| para_of.contains_key(&n.to_lowercase()))
            .map(|n| n.to_lowercase())
            .collect()
    };
    let uses_set: HashSet<String> = main_uses.iter().map(|u| u.to_lowercase()).collect();
    let mut want: Vec<String> =
        para_of.keys().filter(|n| uses_set.contains(*n)).cloned().collect();
    want.sort_by_key(|n| para_of[n]);
    let got = linked(&link_order_core(&main_uses, &graph));
    let mut got_sorted = got.clone();
    got_sorted.sort();
    let mut want_sorted = want.clone();
    want_sorted.sort();
    if got == want || got_sorted != want_sorted {
        return Ok((
            unit_sources.clone().unbind().into(),
            main_source.clone().unbind(),
            false,
        ));
    }
    let wrong: Vec<usize> = got
        .iter()
        .zip(want.iter())
        .enumerate()
        .filter(|(_, (g, w))| g != w)
        .map(|(k, _)| k)
        .collect();
    let (w0, w1) = match (wrong.first(), wrong.last()) {
        (Some(a), Some(b)) => (*a, *b),
        _ => return Err(PyIndexError::new_err("list index out of range")),
    };
    let chain: Vec<String> = want[w0..=w1].to_vec();
    let mut chain_names: HashMap<String, String> = HashMap::new();
    for n in &chain {
        let u = main_uses
            .iter()
            .find(|u| u.to_lowercase() == *n)
            .ok_or_else(|| pyo3::exceptions::PyStopIteration::new_err(()))?;
        chain_names.insert(n.clone(), u.clone());
    }
    let slots: Vec<usize> = main_uses
        .iter()
        .enumerate()
        .filter(|(_, u)| chain.iter().any(|n| &u.to_lowercase() == n))
        .map(|(k, _)| k)
        .collect();
    let mut new_main = main_uses.clone();
    for (k, n) in slots.into_iter().zip(chain.iter()) {
        new_main[k] = chain_names[n].clone();
    }
    let mut added: Vec<(String, String)> = Vec::new();
    let mut trial: HashMap<String, (Vec<String>, Vec<String>)> = graph
        .iter()
        .map(|(k, (a, b))| (k.clone(), (a.clone(), b.clone())))
        .collect();
    let mut sourced: Option<String> = None;
    for pair in chain.windows(2) {
        let (here, after) = (&pair[0], &pair[1]);
        if trial.contains_key(here) {
            sourced = Some(here.clone());
        } else if sourced.is_none() {
            continue;
        }
        let src =
            sourced.clone().ok_or_else(|| PyKeyError::new_err(py.None()))?;
        let (intf, impl_) = trial
            .get_mut(&src)
            .ok_or_else(|| PyKeyError::new_err(src.clone()))?;
        let have: HashSet<String> =
            intf.iter().chain(impl_.iter()).map(|d| d.to_lowercase()).collect();
        if !have.contains(after) {
            impl_.insert(0, chain_names[after].clone());
            added.push((src, after.clone()));
        }
    }
    if linked(&link_order_core(&new_main, &trial)) != want {
        return Ok((
            unit_sources.clone().unbind().into(),
            main_source.clone().unbind(),
            false,
        ));
    }
    for edge in added.clone() {
        let (here, after) = edge;
        let impl_ = &mut trial
            .get_mut(&here)
            .ok_or_else(|| PyKeyError::new_err(here.clone()))?
            .1;
        if let Some(pos) = impl_.iter().position(|x| *x == chain_names[&after]) {
            impl_.remove(pos);
        } else {
            return Err(PyValueError::new_err("list.remove(x): x not in list"));
        }
        if linked(&link_order_core(&new_main, &trial)) == want {
            added.retain(|e| *e != (here.clone(), after.clone()));
        } else {
            trial
                .get_mut(&here)
                .ok_or_else(|| PyKeyError::new_err(here.clone()))?
                .1
                .insert(0, chain_names[&after].clone());
        }
    }

    // Winners per scope (each unit and the program).
    let decl_rx = decl_name()?;
    let strip_rx = record_strip()?;
    let mut declared: HashMap<String, HashSet<String>> = HashMap::new();
    for (name, stem) in &files {
        let text: String = unit_sources
            .get_item(stem)?
            .ok_or_else(|| PyKeyError::new_err(stem.clone()))?
            .extract()?;
        let (_, _, head) = unit_uses(&text)?;
        let head = strip_rx.replace_all(&head, "").into_owned();
        let mut idents = HashSet::new();
        for caps in decl_rx.captures_iter(&head) {
            let a = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            let b = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            let ident = if !a.is_empty() { a } else { b };
            idents.insert(ident.to_lowercase());
        }
        declared.insert(name.clone(), idents);
    }
    let winners = |order: &[String],
                   graph_: &HashMap<String, (Vec<String>, Vec<String>)>|
     -> HashMap<String, HashMap<String, String>> {
        let mut scopes: IndexMap<String, Vec<String>> = IndexMap::new();
        scopes.insert(String::new(), order.to_vec());
        let mut keys: Vec<&String> = graph_.keys().collect();
        keys.sort();
        for name in keys {
            let (intf, impl_) = &graph_[name];
            scopes.insert(
                name.clone(),
                intf.iter().chain(impl_.iter()).cloned().collect(),
            );
        }
        let mut out: HashMap<String, HashMap<String, String>> = HashMap::new();
        for (scope, uses) in &scopes {
            let mut table: HashMap<String, String> = HashMap::new();
            for unit in uses {
                if let Some(idents) = declared.get(&unit.to_lowercase()) {
                    for ident in idents {
                        table.insert(ident.clone(), unit.to_lowercase());
                    }
                }
            }
            out.insert(scope.clone(), table);
        }
        out
    };
    let before = winners(&main_uses, &graph);
    let after_w = winners(&new_main, &trial);
    for (scope, table) in &before {
        for (ident, unit) in table {
            let got_unit =
                after_w.get(scope).and_then(|t| t.get(ident)).unwrap_or(unit);
            if got_unit != unit {
                return Ok((
                    unit_sources.clone().unbind().into(),
                    main_source.clone().unbind(),
                    false,
                ));
            }
        }
    }
    let mut sources: IndexMap<String, String> = IndexMap::new();
    for (k, v) in unit_sources.iter() {
        sources.insert(k.extract()?, v.extract()?);
    }
    let ins_rx = uses_insert()?;
    for (here, after) in &added {
        let stem = files[here].clone();
        let text = sources[&stem].clone();
        let impl_ = match impl_line()?.find(&text) {
            Some(m) => m,
            None => {
                return Ok((
                    unit_sources.clone().unbind().into(),
                    main_source.clone().unbind(),
                    false,
                ));
            }
        };
        let rest = text[impl_.end()..].to_string();
        let existing = ins_rx.find(&rest).filter(|m| m.start() == 0);
        let head = text[..impl_.end()].to_string();
        let text = match existing {
            Some(m) => {
                head + &rest[..m.end()] + &chain_names[after] + ", "
                    + &rest[m.end()..]
            }
            None => head + &format!("uses {};\n", chain_names[after]) + &rest,
        };
        sources.insert(stem, text);
    }
    let main_out = main_str[..found_start].to_string()
        + "uses "
        + &new_main.join(", ")
        + ";"
        + &main_str[found_end..];
    let out_dict = PyDict::new(py);
    for (k, v) in &sources {
        out_dict.set_item(k, v)?;
    }
    Ok((out_dict.into_any().unbind(), main_out.into_pyobject(py)?.into_any().unbind(), true))
}

static WORD_RE: OnceLock<regex::Regex> = OnceLock::new();
static IDENT_RE: OnceLock<regex::Regex> = OnceLock::new();

fn word_re() -> PyResult<&'static regex::Regex> {
    if let Some(r) = WORD_RE.get() {
        return Ok(r);
    }
    let r = compiled(r"\b[A-Za-z_][A-Za-z0-9_]*")?;
    Ok(WORD_RE.get_or_init(|| r))
}

fn ident_re() -> PyResult<&'static regex::Regex> {
    if let Some(r) = IDENT_RE.get() {
        return Ok(r);
    }
    let r = compiled(r"[A-Za-z_][A-Za-z0-9_]*")?;
    Ok(IDENT_RE.get_or_init(|| r))
}

/// `project._alias_unit_base_publics` twin: segment-base public aliases.
#[pyfunction]
#[pyo3(signature = (unit_sources, main_source, decoded_units, unit_entries,
                    code_units, segment_relocations, allow_rewrite = false))]
fn alias_unit_base_publics(
    py: Python<'_>,
    unit_sources: &Bound<'_, PyDict>,
    main_source: &str,
    decoded_units: &Bound<'_, PyDict>,
    unit_entries: &Bound<'_, PyDict>,
    code_units: &Bound<'_, PyDict>,
    segment_relocations: &Bound<'_, PyDict>,
    allow_rewrite: bool,
) -> PyResult<(Vec<(i64, String, String)>, String)> {
    let mut units: HashMap<i64, (String, String)> = HashMap::new();
    for (k, v) in code_units.iter() {
        units.insert(k.extract()?, v.extract()?);
    }
    let mut entries: HashMap<i64, Vec<String>> = HashMap::new();
    for (k, v) in unit_entries.iter() {
        let para: i64 = k.extract()?;
        let mut seen: HashSet<String> = HashSet::new();
        let mut names = Vec::new();
        for (_, name) in v.cast::<PyDict>()?.iter() {
            let name: String = name.extract()?;
            if seen.insert(name.clone()) {
                names.push(name);
            }
        }
        entries.insert(para, names);
    }
    let mut relocs: HashMap<i64, Vec<Option<String>>> = HashMap::new();
    for (k, v) in segment_relocations.iter() {
        let holder: i64 = k.extract()?;
        let mut targets = Vec::new();
        for (_, t) in v.cast::<PyDict>()?.iter() {
            targets.push(t.extract::<Option<String>>()?);
        }
        relocs.insert(holder, targets);
    }
    let decoded: HashSet<i64> = decoded_units
        .iter()
        .map(|(k, _)| k.extract())
        .collect::<PyResult<_>>()?;
    let obj_named: HashSet<String> = relocs
        .iter()
        .filter(|(holder, _)| !decoded.contains(holder))
        .flat_map(|(_, targets)| targets.iter().flatten())
        .map(|t| t.to_lowercase())
        .collect();
    let mut texts: HashMap<String, String> = HashMap::new();
    let mut raw: HashMap<String, String> = HashMap::new();
    for (k, v) in unit_sources.iter() {
        let name: String = k.extract()?;
        let text: String = v.extract()?;
        texts.insert(name.clone(), code_only_text(&text)?);
        raw.insert(name, text);
    }
    texts.insert("__main__".to_string(), code_only_text(main_source)?);
    raw.insert("__main__".to_string(), main_source.to_string());

    fn word_counts(
        mapping: &HashMap<String, String>,
        rx: &regex::Regex,
    ) -> HashMap<String, HashMap<String, i64>> {
        let mut out = HashMap::new();
        for (key, value) in mapping {
            let mut counts: HashMap<String, i64> = HashMap::new();
            for m in rx.find_iter(value) {
                *counts.entry(m.as_str().to_lowercase()).or_insert(0) += 1;
            }
            out.insert(key.clone(), counts);
        }
        out
    }

    let wre = word_re()?;
    let ire = ident_re()?;
    let text_counts = word_counts(&texts, wre);
    let raw_counts = word_counts(&raw, wre);
    let mut main_source = main_source.to_string();
    let mut aliases: Vec<(i64, String, String)> = Vec::new();
    let mut paras: Vec<i64> = decoded.iter().copied().collect();
    paras.sort();
    for paragraph in paras {
        let (unit_name, symbol) = units
            .get(&paragraph)
            .ok_or_else(|| PyKeyError::new_err(paragraph))
            .map(|(u, s)| (u.clone(), s.clone()))?;
        let filename = format!("{unit_name}.PAS");
        let source = match unit_sources.get_item(&filename)? {
            Some(s) => s.extract::<String>()?,
            None => continue,
        };
        let referenced = relocs.iter().any(|(holder, targets)| {
            *holder != paragraph && targets.iter().flatten().any(|t| *t == symbol)
        });
        if !referenced {
            continue;
        }
        let decl_rx = compiled(&format!(
            "(?i)\\b(?:procedure|function)\\s+{symbol}\\b"
        ))?;
        if decl_rx.is_match(&source) {
            continue;
        }
        let mut candidates: Vec<(i64, i64, String)> = Vec::new();
        let empty = Vec::new();
        for name in entries.get(&paragraph).unwrap_or(&empty) {
            // NOTE: `_py` also tests `name in (c[1] ...)` over the
            // literal column (always False for str names): dead.
            if *name == symbol {
                continue;
            }
            if obj_named.contains(&name.to_lowercase()) {
                continue;
            }
            let ident = ire
                .find(name)
                .is_some_and(|m| m.start() == 0 && m.end() == name.len());
            let raw_here = raw_counts
                .get(&filename)
                .and_then(|c| c.get(&name.to_lowercase()))
                .copied()
                .unwrap_or(0);
            if ident && raw_here == 0 {
                continue;
            }
            let name_rx = compiled(&format!(
                "(?i)\\b(?:procedure|function)\\s+{}\\b",
                crate::tpunames::re_escape(name)
            ))?;
            if !name_rx.is_match(&source) {
                continue;
            }
            let mut refs = 0i64;
            let mut literal = 0i64;
            let mut bad = false;
            for (other, text) in &texts {
                if *other == filename {
                    continue;
                }
                let total: i64;
                if ident {
                    total = text_counts
                        .get(other)
                        .and_then(|c| c.get(&name.to_lowercase()))
                        .copied()
                        .unwrap_or(0);
                    literal += raw_counts
                        .get(other)
                        .and_then(|c| c.get(&name.to_lowercase()))
                        .copied()
                        .unwrap_or(0)
                        - total;
                } else {
                    let rx = compiled(&format!(
                        "(?i)\\b{}\\b",
                        crate::tpunames::re_escape(name)
                    ))?;
                    total = rx.find_iter(text).count() as i64;
                    literal += rx.find_iter(&raw[other]).count() as i64 - total;
                }
                if total == 0 {
                    continue;
                }
                let qrx = compiled(&format!(
                    "(?i)\\b{}\\s*\\.\\s*{}\\b",
                    crate::tpunames::re_escape(&unit_name),
                    crate::tpunames::re_escape(name)
                ))?;
                let q = qrx.find_iter(text).count() as i64;
                if q != total {
                    refs = -1;
                    bad = true;
                    break;
                }
                refs += q;
            }
            if bad || refs < 0 {
                continue;
            }
            let (own_raw, own_code) = if ident {
                (
                    raw_counts
                        .get(&filename)
                        .and_then(|c| c.get(&name.to_lowercase()))
                        .copied()
                        .unwrap_or(0),
                    text_counts
                        .get(&filename)
                        .and_then(|c| c.get(&name.to_lowercase()))
                        .copied()
                        .unwrap_or(0),
                )
            } else {
                let rx = compiled(&format!(
                    "(?i)\\b{}\\b",
                    crate::tpunames::re_escape(name)
                ))?;
                (
                    rx.find_iter(&source).count() as i64,
                    rx.find_iter(&texts[&filename]).count() as i64,
                )
            };
            if own_raw != own_code {
                continue;
            }
            candidates.push((refs, literal, name.clone()));
        }
        let free: Vec<String> = candidates
            .iter()
            .filter(|(refs, _, _)| *refs == 0)
            .map(|(_, _, name)| name.clone())
            .collect();
        let (alias, rewrite_callers) = if !free.is_empty() {
            (free[free.len() - 1].clone(), false)
        } else if allow_rewrite && !candidates.is_empty() {
            let usable: Vec<(i64, String)> = candidates
                .iter()
                .filter(|(_, literal, _)| *literal == 0)
                .map(|(refs, _, name)| (*refs, name.clone()))
                .collect();
            if usable.is_empty() {
                continue;
            }
            let best = usable.iter().map(|(r, _)| *r).min().unwrap();
            let names: Vec<String> = usable
                .into_iter()
                .filter(|(r, _)| *r == best)
                .map(|(_, n)| n)
                .collect();
            (names[names.len() - 1].clone(), true)
        } else {
            continue;
        };
        let renamed = rename_identifier(py, &source, &alias, &symbol)?;
        if renamed == source {
            continue;
        }
        unit_sources.set_item(&filename, &renamed)?;
        texts.insert(filename.clone(), code_only_text(&renamed)?);
        if rewrite_callers {
            let mut keys: Vec<String> = Vec::new();
            for (k, _) in unit_sources.iter() {
                keys.push(k.extract()?);
            }
            for other in keys {
                if other == filename {
                    continue;
                }
                let text: String = unit_sources
                    .get_item(&other)?
                    .ok_or_else(|| PyKeyError::new_err(other.clone()))?
                    .extract()?;
                let updated = rename_identifier(py, &text, &alias, &symbol)?;
                if updated != text {
                    unit_sources.set_item(&other, &updated)?;
                    texts.insert(other, code_only_text(&updated)?);
                }
            }
            let updated_main = rename_identifier(py, &main_source, &alias, &symbol)?;
            if updated_main != main_source {
                main_source = updated_main.clone();
                texts.insert(
                    "__main__".to_string(),
                    code_only_text(&updated_main)?,
                );
            }
        }
        aliases.push((paragraph, alias, symbol));
    }
    Ok((aliases, main_source))
}

/// `project._var_carve_optimize` twin: DP data-record partition.
///
/// Split from `_var_carve_partition` (which keeps gathering evidence
/// from the unported sweeps and calls this routed core): all inputs
/// are plain data, so the boundary is crossed once per bundle.
#[pyfunction]
#[pyo3(signature = (global_items, main_refs, unit_refs, ordered,
                    dependencies, excluded = None))]
fn var_carve_optimize(
    py: Python<'_>,
    global_items: Vec<(String, i64, i64)>,
    main_refs: &Bound<'_, PyAny>,
    unit_refs: &Bound<'_, PyDict>,
    ordered: Vec<i64>,
    dependencies: &Bound<'_, PyDict>,
    excluded: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<VarCarve>> {
    if global_items.is_empty() {
        return Ok(None);
    }
    let main_refs = iset(main_refs)?;
    let mut urefs: HashMap<i64, HashSet<i64>> = HashMap::new();
    for (k, v) in unit_refs.iter() {
        urefs.insert(k.extract()?, iset(&v)?);
    }
    let mut deps: HashMap<i64, HashSet<i64>> = HashMap::new();
    for (k, v) in dependencies.iter() {
        deps.insert(k.extract()?, iset(&v)?);
    }
    let excluded: HashSet<i64> = match excluded {
        Some(e) => iset(e)?,
        None => HashSet::new(),
    };
    let covers = |lo: i64, hi: i64, pool: &HashSet<i64>| -> bool {
        pool.iter().any(|r| lo <= *r && *r < hi)
    };
    let mut top = None;
    for (_, off, size) in &global_items {
        if urefs.values().any(|refs| covers(*off, *off + *size, refs)) {
            top = Some(*off);
            break;
        }
    }
    let top = match top {
        Some(t) => t,
        None => return Ok(None),
    };
    for (_, off, size) in &global_items {
        if *off >= top {
            continue;
        }
        if covers(*off, *off + *size, &main_refs)
            && urefs.values().any(|refs| covers(*off, *off + *size, refs))
        {
            return Ok(None);
        }
        if urefs.values().any(|refs| covers(*off, *off + *size, refs)) {
            return Ok(None);
        }
        if *off + *size > top {
            return Ok(None);
        }
    }
    let model_end: i64 =
        global_items.iter().map(|(_, off, size)| *off + *size).max().unwrap();
    let legacy_host = |ordered: &[i64],
                       urefs: &HashMap<i64, HashSet<i64>>,
                       deps: &HashMap<i64, HashSet<i64>>|
     -> PyResult<Option<VarCarve>> {
        let owner = match ordered.iter().max() {
            Some(o) => *o,
            None => {
                return Err(PyValueError::new_err(
                    "max() iterable argument is empty",
                ));
            }
        };
        let mut sources: HashSet<i64> = HashSet::new();
        for (para, refs) in urefs {
            if global_items.iter().any(|(_, off, size)| {
                *off >= top && covers(*off, *off + *size, refs)
            }) {
                sources.insert(*para);
            }
        }
        sources.remove(&owner);
        if sources.iter().any(|s| {
            deps.get(&owner).is_some_and(|d| d.contains(s))
        }) {
            return Ok(None);
        }
        let segs = pyo3::types::PyTuple::new(
            py,
            [(top, model_end, owner)],
        )?;
        Ok(Some(VarCarve {
            cut: top,
            model_end,
            segments: segs.into_any().unbind(),
            legacy: true,
            edges: pyo3::types::PyTuple::empty(py).into_any().unbind(),
        }))
    };

    let mut carve_units: Vec<i64> = urefs
        .keys()
        .filter(|para| !excluded.contains(para))
        .copied()
        .collect();
    carve_units.sort();
    if carve_units.is_empty() {
        return legacy_host(&ordered, &urefs, &deps);
    }
    let sub: Vec<(String, i64, i64)> = global_items
        .iter()
        .filter(|(_, off, _)| *off >= top)
        .cloned()
        .collect();
    if sub.is_empty() || sub[0].1 != top {
        return legacy_host(&ordered, &urefs, &deps);
    }
    let starts: Vec<i64> = sub.iter().map(|(_, off, _)| *off).collect();
    let count = sub.len();
    let mut consumers: Vec<HashSet<i64>> = vec![HashSet::new(); count];
    for para in &carve_units {
        if let Some(refs) = urefs.get(para) {
            for r in refs {
                let pos = starts.partition_point(|&x| x <= *r) as i64 - 1;
                if pos < 0 {
                    continue;
                }
                let (_, off, size) = &sub[pos as usize];
                if *off <= *r && *r < *off + *size {
                    consumers[pos as usize].insert(*para);
                }
            }
        }
    }
    let deps_of: HashMap<i64, HashSet<i64>> = carve_units
        .iter()
        .map(|para| (*para, deps.get(para).cloned().unwrap_or_default()))
        .collect();

    fn reaches(
        start: i64,
        target: i64,
        dependencies: &HashMap<i64, HashSet<i64>>,
    ) -> bool {
        let mut stack: Vec<i64> = dependencies
            .get(&start)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default();
        let mut seen: HashSet<i64> = HashSet::new();
        while let Some(node) = stack.pop() {
            if node == target {
                return true;
            }
            if !seen.insert(node) {
                continue;
            }
            if let Some(nexts) = dependencies.get(&node) {
                stack.extend(nexts.iter().copied());
            }
        }
        false
    }

    let mut addable: HashMap<i64, HashSet<i64>> = HashMap::new();
    for para in &carve_units {
        let mut visible = deps_of[para].clone();
        visible.insert(*para);
        let mut set = HashSet::new();
        for owner in &carve_units {
            if visible.contains(owner)
                || (*owner > *para && !reaches(*owner, *para, &deps))
            {
                set.insert(*owner);
            }
        }
        addable.insert(*para, set);
    }
    let mut cost_pref: HashMap<i64, Vec<i64>> = HashMap::new();
    let mut forced_pref: HashMap<i64, Vec<i64>> = HashMap::new();
    let mut valid_pref: HashMap<i64, Vec<i64>> = HashMap::new();
    for owner in &carve_units {
        let mut costs = vec![0];
        let mut forced = vec![0];
        let mut valid = vec![0];
        for refs in &consumers {
            let ok = refs.iter().all(|r| *r == *owner || addable[r].contains(owner));
            valid.push(valid[valid.len() - 1] + if ok { 0 } else { 1 });
            let weight: i64 = refs
                .iter()
                .map(|r| {
                    if *r == *owner {
                        0
                    } else if deps_of[r].contains(owner) {
                        1
                    } else {
                        2
                    }
                })
                .sum();
            costs.push(costs[costs.len() - 1] + weight);
            forced.push(
                forced[forced.len() - 1]
                    + if !refs.is_empty() && !refs.contains(owner) {
                        1
                    } else {
                        0
                    },
            );
        }
        cost_pref.insert(*owner, costs);
        forced_pref.insert(*owner, forced);
        valid_pref.insert(*owner, valid);
    }
    let mut dp: Vec<IndexMap<usize, (i64, i64, i64)>> = Vec::new();
    for _ in 0..=carve_units.len() {
        dp.push(IndexMap::new());
    }
    dp[0].insert(0, (0, 0, -1));
    for (layer, owner) in carve_units.iter().enumerate() {
        let costs = &cost_pref[owner];
        let forced = &forced_pref[owner];
        let valid = &valid_pref[owner];
        let starts_here: Vec<(usize, (i64, i64, i64))> = dp[layer]
            .iter()
            .map(|(s, v)| (*s, *v))
            .collect();
        for (start, (cost, force, _)) in starts_here {
            let base_valid = valid[start];
            for end in start..=count {
                if valid[end] != base_valid {
                    continue;
                }
                let value = (
                    cost + costs[end] - costs[start],
                    force + forced[end] - forced[start],
                    start as i64,
                );
                let replace = match dp[layer + 1].get(&end) {
                    None => true,
                    Some(current) => (value.0, value.1) < (current.0, current.1),
                };
                if replace {
                    dp[layer + 1].insert(end, value);
                }
            }
        }
    }
    if !dp[dp.len() - 1].contains_key(&count) {
        return legacy_host(&ordered, &urefs, &deps);
    }
    let mut bounds = vec![count];
    let mut position = count;
    for layer in (1..=carve_units.len()).rev() {
        let start = dp[layer][&position].2;
        if start < 0 {
            return legacy_host(&ordered, &urefs, &deps);
        }
        bounds.push(start as usize);
        position = start as usize;
    }
    bounds.reverse();
    let mut segments: Vec<(i64, i64, i64)> = Vec::new();
    for (index, owner) in carve_units.iter().enumerate() {
        let (begin, end) = (bounds[index], bounds[index + 1]);
        if begin == end {
            continue;
        }
        let (_, last_off, last_size) = &sub[end - 1];
        segments.push((sub[begin].1, *last_off + *last_size, *owner));
    }
    if segments.is_empty() || segments[0].0 != top || segments[segments.len() - 1].1 != model_end
    {
        return legacy_host(&ordered, &urefs, &deps);
    }
    for pair in segments.windows(2) {
        if pair[0].1 != pair[1].0 {
            return legacy_host(&ordered, &urefs, &deps);
        }
    }
    let mut additions: BTreeSet<(i64, i64)> = BTreeSet::new();
    for (index, owner) in carve_units.iter().enumerate() {
        for item_index in bounds[index]..bounds[index + 1] {
            for r in &consumers[item_index] {
                if *r != *owner && !deps_of[r].contains(owner) {
                    additions.insert((*r, *owner));
                }
            }
        }
    }
    let mut graph: HashMap<i64, HashSet<i64>> = deps.clone();
    for (source, target) in additions.iter() {
        if graph.get(source).is_some_and(|s| s.contains(target)) {
            continue;
        }
        if reaches(*target, *source, &graph) {
            return legacy_host(&ordered, &urefs, &deps);
        }
        graph.entry(*source).or_default().insert(*target);
    }
    let segs = pyo3::types::PyTuple::new(py, segments)?;
    let edges = pyo3::types::PyTuple::new(
        py,
        additions.into_iter().collect::<Vec<_>>(),
    )?;
    Ok(Some(VarCarve {
        cut: top,
        model_end,
        segments: segs.into_any().unbind(),
        legacy: false,
        edges: edges.into_any().unbind(),
    }))
}

/// `project._select_kind_votes` twin: firing kind votes.
#[pyfunction]
fn select_kind_votes(
    votes: &Bound<'_, PyAny>,
    items: Vec<(String, i64, i64)>,
    byte_weights: &Bound<'_, PyDict>,
    signed_words: &Bound<'_, PyAny>,
    unsigned_words: &Bound<'_, PyAny>,
    merged: &Bound<'_, PyDict>,
) -> PyResult<(IndexMap<i64, String>, IndexMap<(i64, i64, i64), String>)> {
    let mut by_off: IndexMap<i64, HashSet<String>> = IndexMap::new();
    let mut by_slot: IndexMap<(i64, i64, i64), HashSet<(String, i64)>> =
        IndexMap::new();
    for vote in votes.try_iter()? {
        let vote = vote?;
        let tag = vote.get_item(0)?;
        if tag.eq("var")? {
            let parts = crate::tpu::unpack_exact(&vote, 3)?;
            let off: i64 = parts[1].extract()?;
            let kind: String = parts[2].extract()?;
            by_off.entry(off).or_default().insert(kind);
        } else if tag.eq("slot")? {
            let parts = crate::tpu::unpack_exact(&vote, 6)?;
            let seg: i64 = parts[1].extract()?;
            let tgt: i64 = parts[2].extract()?;
            let soff: i64 = parts[3].extract()?;
            let kind: String = parts[4].extract()?;
            let var_off: i64 = parts[5].extract()?;
            by_slot.entry((seg, tgt, soff)).or_default().insert((kind, var_off));
        }
    }
    let layout: HashMap<i64, (String, i64)> = items
        .into_iter()
        .map(|(kind, off, size)| (off, (kind, size)))
        .collect();
    let mut weights: HashMap<i64, (i64, i64, i64)> = HashMap::new();
    for (k, v) in byte_weights.iter() {
        weights.insert(k.extract()?, v.extract()?);
    }
    let signed = iset(signed_words)?;
    let unsigned = iset(unsigned_words)?;
    let mut mgd: HashMap<i64, String> = HashMap::new();
    for (k, v) in merged.iter() {
        mgd.insert(k.extract()?, v.extract()?);
    }
    let mut firing: IndexMap<i64, String> = IndexMap::new();
    for (off, kinds) in &by_off {
        if kinds.len() != 1 {
            continue;
        }
        let kind = kinds.iter().next().unwrap();
        if !matches!(kind.as_str(), "byte" | "shortint" | "word" | "integer") {
            continue;
        }
        let (have, size) = match layout.get(off) {
            Some(c) => c.clone(),
            None => continue,
        };
        if !matches!(have.as_str(), "byte" | "shortint" | "word" | "integer") {
            continue;
        }
        if size != (if kind == "byte" || kind == "shortint" { 1 } else { 2 }) {
            continue;
        }
        if have == *kind {
            continue;
        }
        if kind == "byte" || kind == "shortint" {
            let (signed_w, unsigned_w, widened) =
                weights.get(off).copied().unwrap_or((0, 0, 0));
            if kind == "byte" && signed_w + widened > 0 {
                continue;
            }
            if kind == "shortint" && unsigned_w > 0 {
                continue;
            }
        } else if kind == "word"
            && (signed.contains(off) || mgd.get(off).is_some_and(|k| k == "integer"))
        {
            continue;
        } else if kind == "integer" && unsigned.contains(off) {
            continue;
        }
        firing.insert(*off, kind.clone());
    }
    let mut slot_firing: IndexMap<(i64, i64, i64), String> = IndexMap::new();
    for (key, wants) in &by_slot {
        let kinds: HashSet<&String> =
            wants.iter().map(|(kind, _)| kind).collect();
        if kinds.len() != 1 {
            continue;
        }
        let kind = kinds.into_iter().next().unwrap();
        if kind != "Integer" || key.0 < 0 {
            continue;
        }
        let measured = wants.iter().any(|(_, var_off)| {
            layout.get(var_off).is_some_and(|(k, s)| k == "integer" && *s == 2)
                && (signed.contains(var_off)
                    || mgd.get(var_off).is_some_and(|k| k == "integer"))
        });
        if !measured {
            continue;
        }
        slot_firing.insert(*key, kind.clone());
    }
    Ok((firing, slot_firing))
}

/// Filler-subdivide plan: exact hit, splice, or miss (shared logic).
enum Subdivide {
    Exact,
    Splice(usize, Vec<(String, i64, i64)>),
    Miss,
}

fn subdivide_plan(items: &[(String, i64, i64)], off: i64, size: i64) -> Subdivide {
    for (n, (kind, o, s)) in items.iter().enumerate() {
        if *kind != "filler" || *o > off || off + size > *o + *s {
            continue;
        }
        if (*o, *s) == (off, size) {
            return Subdivide::Exact;
        }
        let mut repl = Vec::new();
        if *o < off {
            repl.push(("filler".to_string(), *o, off - *o));
        }
        repl.push(("filler".to_string(), off, size));
        if off + size < *o + *s {
            repl.push(("filler".to_string(), off + size, *o + *s - off - size));
        }
        return Subdivide::Splice(n, repl);
    }
    Subdivide::Miss
}

/// Filler-subdivide core over an owned list (native callers share it).
fn subdivide_core(items: &mut Vec<(String, i64, i64)>, off: i64, size: i64) -> bool {
    match subdivide_plan(items, off, size) {
        Subdivide::Exact => true,
        Subdivide::Splice(n, repl) => {
            items.splice(n..n + 1, repl);
            true
        }
        Subdivide::Miss => false,
    }
}

/// `project._subdivide_filler` twin: subdivide the covering filler.
#[pyfunction]
fn subdivide_filler(
    py: Python<'_>,
    items: &Bound<'_, PyAny>,
    off: i64,
    size: i64,
) -> PyResult<bool> {
    let owned: Vec<(String, i64, i64)> = items
        .try_iter()?
        .map(|x| x.and_then(|b| b.extract()))
        .collect::<PyResult<_>>()?;
    match subdivide_plan(&owned, off, size) {
        Subdivide::Exact => Ok(true),
        Subdivide::Miss => Ok(false),
        Subdivide::Splice(n, repl) => {
            let pylist = pyo3::types::PyList::new(py, &repl)?;
            items.call_method1(
                "__setitem__",
                (
                    pyo3::types::PySlice::new(py, n as isize, n as isize + 1, 1),
                    pylist,
                ),
            )?;
            Ok(true)
        }
    }
}

/// `project._apply_scalar_splits` twin: split items and kept overlays.
#[pyfunction]
fn apply_scalar_splits(
    items: &Bound<'_, PyAny>,
    splits: Vec<(i64, i64)>,
    overlays: &Bound<'_, PyDict>,
) -> PyResult<(Py<PyAny>, IndexMap<i64, Py<PyAny>>)> {
    let refined_items: Vec<(String, i64, i64)> = items
        .try_iter()?
        .map(|x| x.and_then(|b| b.extract()))
        .collect::<PyResult<_>>()?;
    let mut trial = refined_items.clone();
    let mut applied: HashSet<i64> = HashSet::new();
    let mut ordered: Vec<(i64, i64)> = splits.clone();
    ordered.sort();
    for (off, size) in &ordered {
        if subdivide_core(&mut trial, *off, *size) {
            applied.insert(*off);
        }
    }
    let mut kept: IndexMap<i64, Py<PyAny>> = IndexMap::new();
    for (base, layout) in overlays.iter() {
        let base: i64 = base.extract()?;
        if applied.contains(&base) {
            kept.insert(base, layout.unbind());
        }
    }
    if kept.is_empty() {
        return Ok((items.clone().unbind(), kept));
    }
    let mut new_items = refined_items;
    for (off, size) in &ordered {
        if kept.contains_key(off) {
            subdivide_core(&mut new_items, *off, *size);
        }
    }
    let out = pyo3::types::PyList::new(items.py(), &new_items)?;
    Ok((out.into_any().unbind(), kept))
}

/// `project._apply_overlay_truncations` twin: truncated records+items.
#[pyfunction]
fn apply_overlay_truncations(
    py: Python<'_>,
    record_layouts: &Bound<'_, PyDict>,
    refined_items: Vec<(String, i64, i64)>,
    truncations: &Bound<'_, PyDict>,
    splits: Vec<(i64, i64)>,
    overlays: &Bound<'_, PyDict>,
) -> PyResult<(Py<PyAny>, Vec<(String, i64, i64)>, Py<PyAny>)> {
    if truncations.is_empty() {
        return Ok((
            record_layouts.clone().unbind().into(),
            refined_items,
            overlays.clone().unbind().into(),
        ));
    }
    let mut layouts: HashMap<i64, (i64, i64, Py<PyAny>)> = HashMap::new();
    for (k, v) in record_layouts.iter() {
        let host: i64 = k.extract()?;
        let tup: Bound<'_, PyAny> = v.extract()?;
        layouts.insert(
            host,
            (
                tup.get_item(0)?.extract()?,
                tup.get_item(1)?.extract()?,
                tup.get_item(2)?.unbind(),
            ),
        );
    }
    let mut trunc: IndexMap<i64, i64> = IndexMap::new();
    for (k, v) in truncations.iter() {
        trunc.insert(k.extract()?, v.extract()?);
    }
    let mut host_of: HashMap<(i64, i64), i64> = HashMap::new();
    for host in trunc.keys() {
        let layout = match layouts.get(host) {
            Some(l) => l,
            None => continue,
        };
        for (off, size) in &splits {
            if *host <= *off && *off < *host + layout.0 * layout.1 {
                host_of.entry((*off, *size)).or_insert(*host);
            }
        }
    }
    let mut trial = refined_items.clone();
    let mut applied: HashMap<i64, Vec<(i64, i64)>> = HashMap::new();
    let mut ordered = splits.clone();
    ordered.sort();
    for (off, size) in &ordered {
        let host = match host_of.get(&(*off, *size)) {
            Some(h) => *h,
            None => continue,
        };
        if subdivide_core(&mut trial, *off, *size) {
            applied.entry(host).or_default().push((*off, *size));
        }
    }
    let mut ok_hosts: HashSet<i64> = HashSet::new();
    for (host, new_count) in &trunc {
        let layout = match layouts.get(host) {
            Some(l) => l,
            None => continue,
        };
        if layout.0 <= *new_count {
            continue;
        }
        let want: Vec<(i64, i64)> = splits
            .iter()
            .filter(|sp| host_of.get(*sp) == Some(host))
            .copied()
            .collect();
        if want.is_empty()
            || want.iter().any(|sp| {
                !applied.get(host).is_some_and(|v| v.contains(sp))
            })
        {
            continue;
        }
        ok_hosts.insert(*host);
    }
    if ok_hosts.is_empty() {
        let empty = PyDict::new(py);
        return Ok((
            record_layouts.clone().unbind().into(),
            refined_items,
            empty.into_any().unbind(),
        ));
    }
    let kept_overlays = PyDict::new(py);
    for (base, layout) in overlays.iter() {
        let base_i: i64 = base.extract()?;
        let keep = splits.iter().any(|sp| {
            sp.0 == base_i && host_of.get(sp).is_some_and(|h| ok_hosts.contains(h))
        });
        if keep {
            kept_overlays.set_item(base, layout)?;
        }
    }
    let new_records = record_layouts.call_method0("copy")?;
    let cls = py
        .import("tpdecomp.unit_reconstruct")?
        .getattr("RecordLayout")?;
    let lo_fn = py
        .import("tpdecomp.unit_reconstruct")?
        .getattr("_layout_lo")?;
    for host in &ok_hosts {
        let layout = &layouts[host];
        let orig = record_layouts.get_item(host)?.unwrap();
        let rebuilt = cls.call1((
            trunc[host],
            layout.1,
            layout.2.bind(py),
            lo_fn.call1((orig,))?,
        ))?;
        new_records.set_item(host, rebuilt)?;
    }
    let mut new_items = refined_items;
    for (off, size) in &ordered {
        if host_of.get(&(*off, *size)).is_some_and(|h| ok_hosts.contains(h)) {
            subdivide_core(&mut new_items, *off, *size);
        }
    }
    Ok((
        new_records.unbind(),
        new_items,
        kept_overlays.into_any().unbind(),
    ))
}

/// `project._demotable_refs` twin: repoints into a demotion candidate.
#[pyfunction]
fn demotable_refs(
    data: &[u8],
    mz: &Bound<'_, PyAny>,
    paragraph: i64,
    code_units: &Bound<'_, PyDict>,
    kinds: &Bound<'_, PyDict>,
    vanishing: &Bound<'_, PyAny>,
    unit_entries: &Bound<'_, PyDict>,
) -> PyResult<Option<IndexMap<(i64, i64), String>>> {
    let _ = data;
    let image_obj = mz.getattr("image")?;
    let image_copy;
    let image: &[u8] = match image_obj.cast::<pyo3::types::PyBytes>() {
        Ok(b) => b.as_bytes(),
        Err(_) => {
            image_copy = image_obj.extract::<Vec<u8>>()?;
            &image_copy
        }
    };
    let word = mz.getattr("word")?;
    let mut relocs: Vec<(i64, i64)> = Vec::new();
    for r in mz.getattr("relocs")?.try_iter()? {
        let r = r?;
        relocs.push((r.get_item(0)?.extract()?, r.get_item(1)?.extract()?));
    }
    let mut units: HashSet<i64> = HashSet::new();
    for (k, _) in code_units.iter() {
        units.insert(k.extract()?);
    }
    let mut kmap: HashMap<i64, String> = HashMap::new();
    for (k, v) in kinds.iter() {
        kmap.insert(k.extract()?, v.extract()?);
    }
    let vanishing = iset(vanishing)?;
    let mut entries: HashMap<i64, String> = HashMap::new();
    if let Some(d) = unit_entries.get_item(paragraph)? {
        for (k, v) in d.cast::<PyDict>()?.iter() {
            entries.insert(k.extract()?, v.extract()?);
        }
    }
    let n = image.len() as i64;
    let bget = |site: i64| -> PyResult<u8> {
        crate::tpu::bget(&image, site)
    };
    let mut repoints: IndexMap<(i64, i64), String> = IndexMap::new();
    for (holder_seg, offset) in relocs {
        let site = match holder_seg
            .checked_mul(16)
            .and_then(|x| x.checked_add(offset))
        {
            Some(s) => s,
            None => continue,
        };
        if site.checked_add(2).is_none_or(|x| x > n) {
            continue;
        }
        if word.call1((site,))?.extract::<i64>()? != paragraph {
            continue;
        }
        if holder_seg == paragraph || !units.contains(&holder_seg) {
            continue;
        }
        if vanishing.contains(&holder_seg) {
            continue;
        }
        if kmap.get(&holder_seg).is_none_or(|k| k != "unit" && k != "system") {
            continue;
        }
        if offset < 3 || (bget(site - 3)? != 0x9A && bget(site - 3)? != 0xEA) {
            return Ok(None);
        }
        let target = bget(site - 2)? as i64 | ((bget(site - 1)? as i64) << 8);
        let name = match entries.get(&target) {
            Some(nm) => nm.clone(),
            None => return Ok(None),
        };
        if name == format!("P{target:04X}") {
            return Ok(None);
        }
        repoints.insert((holder_seg, site), name);
    }
    Ok(Some(repoints))
}

/// `project._demote_unreferenced_system` twin: demote unreferenced System.
#[pyfunction]
#[pyo3(signature = (files, code_units, kinds, extra_publics,
                    pinned = None, try_alias = false, no_alias = None))]
fn demote_unreferenced_system(
    py: Python<'_>,
    files: &Bound<'_, PyDict>,
    code_units: &Bound<'_, PyDict>,
    kinds: &Bound<'_, PyDict>,
    extra_publics: &Bound<'_, PyDict>,
    pinned: Option<&Bound<'_, PyAny>>,
    try_alias: bool,
    no_alias: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let mut units: HashMap<i64, (String, String)> = HashMap::new();
    for (k, v) in code_units.iter() {
        units.insert(k.extract()?, v.extract()?);
    }
    let mut kmap: HashMap<i64, String> = HashMap::new();
    for (k, v) in kinds.iter() {
        kmap.insert(k.extract()?, v.extract()?);
    }
    let extra_keys = |para: i64| -> PyResult<HashSet<String>> {
        let mut names = HashSet::new();
        if let Some(d) = extra_publics.get_item(para)? {
            for (name, _) in d.cast::<PyDict>()?.iter() {
                names.insert(name.extract()?);
            }
        }
        Ok(names)
    };
    let pinned_contains = |name: &str| -> PyResult<bool> {
        match pinned {
            Some(p) => p.contains(name),
            None => Ok(false),
        }
    };
    let no_alias_contains = |name: &str| -> PyResult<bool> {
        match no_alias {
            Some(p) => p.contains(name),
            None => Ok(false),
        }
    };
    let mut paras: Vec<i64> = units.keys().copied().collect();
    paras.sort();
    let candidates: Vec<i64> = paras
        .into_iter()
        .filter(|para| kmap.get(para).is_some_and(|k| k == "system"))
        .collect();
    if candidates.is_empty() {
        return Ok(files.clone().unbind().into());
    }
    let mut wanted: HashMap<i64, HashSet<String>> = HashMap::new();
    for para in &candidates {
        let (unit_name, symbol) = &units[para];
        let mut set = HashSet::from([symbol.clone(), format!("{unit_name}.")]);
        set.extend(extra_keys(*para)?);
        wanted.insert(*para, set);
    }
    let mut others: IndexMap<String, String> = IndexMap::new();
    for (k, v) in files.iter() {
        if v.is_instance_of::<pyo3::types::PyString>() {
            others.insert(k.extract()?, v.extract()?);
        }
    }
    let mut demote: IndexMap<String, String> = IndexMap::new();
    for para in &candidates {
        let unit_name = &units[para].0;
        if pinned_contains(unit_name)? {
            continue;
        }
        let own = format!("{unit_name}.PAS");
        let mut found = false;
        for (fn_, text) in &others {
            if *fn_ == own {
                continue;
            }
            if wanted[para].iter().any(|name| text.contains(name)) {
                found = true;
                break;
            }
        }
        if found {
            continue;
        }
        demote.insert(unit_name.clone(), format!("_{unit_name}"));
    }
    let mut alias: IndexMap<String, String> = IndexMap::new();
    if try_alias {
        let ev_fn =
            py.import("tpdecomp.ledger")?.getattr("stock_evidence_units")?;
        for para in &candidates {
            let (unit_name, symbol) = &units[para];
            if demote.contains_key(unit_name)
                || pinned_contains(unit_name)?
                || no_alias_contains(unit_name)?
            {
                continue;
            }
            if !extra_keys(*para)?.is_empty() {
                continue;
            }
            let own = format!("{unit_name}.PAS");
            let text = match others.get(&own) {
                Some(t) => t,
                None => continue,
            };
            let units_ev: Vec<String> =
                ev_fn.call1((text,))?.extract()?;
            if units_ev.into_iter().collect::<HashSet<_>>()
                != HashSet::from(["System".to_string()])
            {
                continue;
            }
            let dotted = format!("{unit_name}.");
            if others.iter().any(|(fn_, text2)| {
                *fn_ != own && text2.contains(&dotted)
            }) {
                continue;
            }
            alias.insert(unit_name.clone(), symbol.clone());
        }
    }
    if demote.is_empty() && alias.is_empty() {
        return Ok(files.clone().unbind().into());
    }
    let uses_rx = compiled(r"^(\s*)uses\s+(.*?);\s*$")?;
    let kept = PyDict::new(py);
    for (k, v) in files.iter() {
        let mut fn_: String = k.extract()?;
        let mut content = v.unbind();
        let own = demote.keys().find(|old| {
            fn_ == format!("{old}.PAS") || fn_ == format!("{old}.OBJ")
        });
        let own = own.cloned();
        if let Some(ref old) = own {
            let rest: String =
                fn_.chars().skip(old.chars().count()).collect();
            fn_ = format!("{}{rest}", demote[old]);
        }
        let als = alias.keys().find(|old| {
            fn_ == format!("{old}.PAS") || fn_ == format!("{old}.OBJ")
        });
        let als = als.cloned();
        if let Some(ref old) = als {
            if fn_ == format!("{old}.OBJ") {
                let blob = py
                    .import("tpdecomp.omf")?
                    .getattr("make_binary_object")?
                    .call1((pyo3::types::PyBytes::new(py, b""), &alias[old]))?;
                content = blob.unbind();
            }
        }
        if content.bind(py).is_instance_of::<pyo3::types::PyString>() {
            let text: String = content.bind(py).extract()?;
            let mut lines: Vec<String> = Vec::new();
            for line in splitlines(&text) {
                if let Some(caps) = uses_rx.captures(line) {
                    let indent = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                    let body = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                    let remaining: Vec<String> = body
                        .split(',')
                        .map(|part| part.trim().to_string())
                        .filter(|entry| {
                            !entry.is_empty() && !demote.contains_key(entry)
                        })
                        .collect();
                    if remaining.is_empty() {
                        continue;
                    }
                    lines.push(format!(
                        "{indent}uses {};",
                        remaining.join(", ")
                    ));
                    continue;
                }
                let mut line = line.to_string();
                if let Some(old) = &own {
                    if line == format!("unit {old};") {
                        line = format!("unit {};", demote[old]);
                    } else if line == format!("{{$L {old}.OBJ}}") {
                        line = format!("{{$L {}.OBJ}}", demote[old]);
                    } else if line
                        == "{ System unit segment: binary object kept for linking, never decoded }"
                    {
                        line = "{ documentation only: System unit equivalent, never linked }"
                            .to_string();
                    }
                } else if let Some(old) = &als {
                    let _ = old;
                    if line
                        == "{ System unit segment: binary object kept for linking, never decoded }"
                    {
                        line = SYSTEM_ALIAS_NOTE.to_string();
                    }
                }
                lines.push(line);
            }
            content = (lines.join("\n") + "\n")
                .into_pyobject(py)?
                .into_any()
                .unbind();
        }
        kept.set_item(&fn_, content)?;
    }
    Ok(kept.into_any().unbind())
}

/// `project._init_tail` twin: closing begin/end or marker comment.
#[pyfunction]
fn init_tail(
    paragraphs: Vec<i64>,
    inits: &Bound<'_, PyDict>,
    unit_entries: &Bound<'_, PyDict>,
    kinds: &Bound<'_, PyDict>,
    demoted: &Bound<'_, PyDict>,
    extra_publics: &Bound<'_, PyDict>,
    patched: &Bound<'_, PyAny>,
) -> PyResult<String> {
    let mut imap: HashMap<i64, i64> = HashMap::new();
    for (k, v) in inits.iter() {
        imap.insert(k.extract()?, v.extract()?);
    }
    let mut emap: HashMap<i64, HashMap<i64, String>> = HashMap::new();
    for (k, v) in unit_entries.iter() {
        let mut inner = HashMap::new();
        for (kk, vv) in v.cast::<PyDict>()?.iter() {
            inner.insert(kk.extract()?, vv.extract()?);
        }
        emap.insert(k.extract()?, inner);
    }
    let mut kmap: HashMap<i64, String> = HashMap::new();
    for (k, v) in kinds.iter() {
        kmap.insert(k.extract()?, v.extract()?);
    }
    let mut dset: HashSet<i64> = HashSet::new();
    for (k, _) in demoted.iter() {
        dset.insert(k.extract()?);
    }
    let mut xmap: HashMap<i64, HashSet<String>> = HashMap::new();
    for (k, v) in extra_publics.iter() {
        let mut names = HashSet::new();
        for (name, _) in v.cast::<PyDict>()?.iter() {
            names.insert(name.extract()?);
        }
        xmap.insert(k.extract()?, names);
    }
    let entry_name = |paragraph: i64, declared: &HashSet<String>| -> Option<String> {
        let init_off = *imap.get(&paragraph)?;
        let entries = emap.get(&paragraph)?;
        let name = entries.get(&init_off)?;
        if !declared.contains(name) {
            return None;
        }
        Some(name.clone())
    };
    for paragraph in &paragraphs {
        if kmap.get(paragraph).is_none_or(|k| k != "unit")
            || dset.contains(paragraph)
            || !patched.contains(*paragraph)?
        {
            continue;
        }
        let declared: HashSet<String> =
            xmap.get(paragraph).cloned().unwrap_or_default();
        if let Some(call) = entry_name(*paragraph, &declared) {
            return Ok(format!(
                "{{ startup calls {call} as this unit's init (see unit_init_entries): \
                 the init section makes TPC regenerate that call }}\n\
                 begin\n  {call};\nend.\n"
            ));
        }
    }
    for paragraph in &paragraphs {
        if kmap.get(paragraph).is_none_or(|k| k != "unit")
            || dset.contains(paragraph)
        {
            continue;
        }
        let declared: HashSet<String> =
            xmap.get(paragraph).cloned().unwrap_or_default();
        if let Some(entry) = entry_name(*paragraph, &declared) {
            return Ok(format!("{{ tpdecomp init-entry: {entry} }}\nend.\n"));
        }
    }
    Ok("end.\n".to_string())
}

/// `project.main_program_file` twin: bundle file name of a main program.
#[pyfunction]
fn main_program_file(py: Python<'_>, name: &Bound<PyAny>) -> PyResult<Py<PyAny>> {
    let project = py.import("tpdecomp.project")?;
    let ident = project.getattr("_pascal_ident")?.call1((name,))?;
    Ok(ident.call_method0("upper")?.add(".PAS")?.unbind())
}

/// `project._unit_jobs_count` twin: worker count for unit jobs.
#[pyfunction]
fn unit_jobs_count(py: Python<'_>) -> PyResult<Py<PyAny>> {
    let project = py.import("tpdecomp.project")?;
    let os = project.getattr("os")?;
    let raw = os
        .getattr("environ")?
        .call_method1("get", ("TPDECOMP_JOBS", ""))?;
    if raw.is_truthy()? {
        let builtins = py.import("builtins")?;
        match builtins.call_method1("int", (&raw,)) {
            Ok(n) => {
                return Ok(builtins.call_method1("max", (1, n))?.unbind());
            }
            Err(e)
                if e.is_instance_of::<pyo3::exceptions::PyValueError>(py) =>
            {
                let _ = e;
            }
            Err(e) => return Err(e),
        }
    }
    let ncpu = os.getattr("cpu_count")?.call0()?;
    if ncpu.is_truthy()? {
        return Ok(ncpu.unbind());
    }
    Ok(1i32.into_pyobject(py)?.into_any().unbind())
}

/// `project._init_entry_name` twin: public name at the init offset.
#[pyfunction]
fn init_entry_name(
    py: Python<'_>,
    paragraph: &Bound<PyAny>,
    inits: &Bound<PyAny>,
    unit_entries: &Bound<PyAny>,
    declared: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let init_off = inits.call_method1("get", (paragraph,))?;
    if init_off.is_none() {
        return Ok(py.None());
    }
    let inner = unit_entries.call_method1("get", (paragraph,))?;
    let inner = if inner.is_truthy()? {
        inner
    } else {
        pyo3::types::PyDict::new(py).into_any()
    };
    let name = inner.call_method1("get", (&init_off,))?;
    if name.is_none() {
        return Ok(py.None());
    }
    if !declared.contains(&name)? {
        return Ok(py.None());
    }
    Ok(name.unbind())
}

/// Unpack one triple with exact errors.
fn unpack_trio<'py>(
    item: &Bound<'py, PyAny>,
) -> PyResult<[Bound<'py, PyAny>; 3]> {
    let parts = crate::tpu::unpack_exact(item, 3)?;
    Ok([parts[0].clone(), parts[1].clone(), parts[2].clone()])
}

/// Unpack one pair with exact errors.
fn unpack_pair_proj<'py>(
    item: &Bound<'py, PyAny>,
) -> PyResult<[Bound<'py, PyAny>; 2]> {
    let parts = crate::tpu::unpack_exact(item, 2)?;
    Ok([parts[0].clone(), parts[1].clone()])
}

/// `project._merged_byte_weights` twin: per-cell kind weights.
#[pyfunction]
fn merged_byte_weights(
    py: Python<'_>,
    main_code: &Bound<PyAny>,
    unit_code: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let project = py.import("tpdecomp.project")?;
    let builtins = py.import("builtins")?;
    let weights = builtins.call_method1(
        "dict",
        (project
            .getattr("_byte_kind_weights")?
            .call1((main_code,))?,),
    )?;
    for item in project
        .getattr("_byte_kind_weights")?
        .call1((unit_code,))?
        .call_method0("items")?
        .try_iter()?
    {
        let item = item?;
        let kv = unpack_pair_proj(&item)?;
        let trio = unpack_trio(&kv[1])?;
        let zero = pyo3::types::PyTuple::new(
            py,
            [
                0i32.into_pyobject(py)?.into_any(),
                0i32.into_pyobject(py)?.into_any(),
                0i32.into_pyobject(py)?.into_any(),
            ],
        )?;
        let cur = weights.call_method1("get", (&kv[0], zero))?;
        let cell = pyo3::types::PyTuple::new(
            py,
            [
                cur.get_item(0)?.add(&trio[0])?,
                cur.get_item(1)?.add(&trio[1])?,
                cur.get_item(2)?.add(&trio[2])?,
            ],
        )?;
        weights.set_item(&kv[0], cell)?;
    }
    Ok(weights.unbind())
}

/// Body of the `_propagate_eq_integers` triples closure (no captures).
fn eq_triples<'py>(
    py: Python<'py>,
    insns: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let project = py.import("tpdecomp.project")?;
    let builtins = py.import("builtins")?;
    let op = py.import("operator")?;
    let out = pyo3::types::PyList::empty(py);
    let stop = op.call_method1(
        "sub",
        (builtins.call_method1("len", (insns,))?, 2),
    )?;
    for n in builtins
        .call_method1("range", (stop,))?
        .try_iter()?
    {
        let n = n?;
        let mov = insns.get_item(&n)?;
        let cmp = insns.get_item(op.call_method1("add", (&n, 1))?)?;
        let jcc = insns.get_item(op.call_method1("add", (&n, 2))?)?;
        if mov.getattr("reloc")?.is_truthy()?
            || cmp.getattr("reloc")?.is_truthy()?
            || jcc.getattr("reloc")?.is_truthy()?
        {
            continue;
        }
        if !(mov.getattr("id")?.eq(project.getattr("X86_INS_MOV")?)?
            && mov
                .getattr("raw")?
                .get_item(
                    builtins.getattr("slice")?.call1((
                        py.None(),
                        1,
                        py.None(),
                    ))?,
                )?
                .eq(pyo3::types::PyBytes::new(py, b"\xa1"))?
            && mov.getattr("raw")?.len()? == 3)
        {
            continue;
        }
        if !(cmp.getattr("id")?.eq(project.getattr("X86_INS_CMP")?)?
            && cmp
                .getattr("raw")?
                .get_item(
                    builtins.getattr("slice")?.call1((
                        py.None(),
                        2,
                        py.None(),
                    ))?,
                )?
                .eq(pyo3::types::PyBytes::new(py, b"\x3b\x06"))?
            && cmp.getattr("raw")?.len()? == 4)
        {
            continue;
        }
        if jcc.getattr("raw")?.len()? != 2
            || project
                .getattr("JCC_SKIP")?
                .call_method1(
                    "get",
                    ({
                        let m = jcc.getattr("mnemonic")?;
                        if m.is_truthy()? {
                            m
                        } else {
                            "".into_pyobject(py)?.into_any()
                        }
                    },),
                )?
                .is_none()
        {
            continue;
        }
        let struct_mod = project.getattr("struct")?;
        let o1 = struct_mod
            .call_method1(
                "unpack",
                (
                    "<H",
                    mov.getattr("raw")?.get_item(
                        builtins.getattr("slice")?.call1((1, 3, py.None()))?,
                    )?,
                ),
            )?
            .get_item(0)?;
        let o2 = struct_mod
            .call_method1(
                "unpack",
                (
                    "<H",
                    cmp.getattr("raw")?.get_item(
                        builtins.getattr("slice")?.call1((2, 4, py.None()))?,
                    )?,
                ),
            )?
            .get_item(0)?;
        out.append(pyo3::types::PyTuple::new(py, [o1, o2])?)?;
    }
    Ok(out.into_any())
}

/// `project._startup_init_call` twin: startup init entry name.
#[pyfunction]
fn startup_init_call(
    py: Python<'_>,
    paragraph: &Bound<PyAny>,
    inits: &Bound<PyAny>,
    unit_entries: &Bound<PyAny>,
    kinds: &Bound<PyAny>,
    demoted: &Bound<PyAny>,
    declared: &Bound<PyAny>,
    patched: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let project = py.import("tpdecomp.project")?;
    if kinds.call_method1("get", (paragraph,))?.ne("unit")?
        || demoted.contains(paragraph)?
        || !patched.contains(paragraph)?
    {
        return Ok(py.None());
    }
    Ok(project
        .getattr("_init_entry_name")?
        .call1((paragraph, inits, unit_entries, declared))?
        .unbind())
}

/// `project._linked_unit_job` twin: worker-side unit rebuild.
#[pyfunction]
fn linked_unit_job(
    py: Python<'_>,
    job: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let project = py.import("tpdecomp.project")?;
    let builtins = py.import("builtins")?;
    let trio = unpack_trio(&job)?;
    let paragraph = &trio[0];
    let args = &trio[1];
    let kwargs = &trio[2];
    let parts =
        kwargs.call_method1("pop", ("_prefix_parts", py.None()))?;
    if !parts.is_none() {
        let pair = unpack_pair_proj(&parts)?;
        kwargs.set_item(
            "name_prefix",
            project.getattr("_make_name_prefix")?.call1((
                &pair[0],
                args.get_item(4)?,
                &pair[1],
                paragraph,
            ))?,
        )?;
    }
    let ap: pyo3::Bound<pyo3::types::PyTuple> =
        builtins.call_method1("tuple", (args,))?.extract()?;
    let kp = pyo3::types::PyDict::new(py);
    kp.call_method1("update", (kwargs,))?;
    Ok(pyo3::types::PyTuple::new(
        py,
        [
            paragraph.clone(),
            project
                .getattr("reconstruct_linked_unit")?
                .call(ap, Some(&kp))?,
        ],
    )?
    .into_any()
    .unbind())
}

/// `project._propagate_eq_integers` twin: integer-kind fixpoint.
#[pyfunction]
fn propagate_eq_integers(
    py: Python<'_>,
    data: &Bound<PyAny>,
    paragraphs: &Bound<PyAny>,
    body: &Bound<PyAny>,
    items: &Bound<PyAny>,
    kinds: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let project = py.import("tpdecomp.project")?;
    let builtins = py.import("builtins")?;
    let op = py.import("operator")?;
    let mz = project.getattr("parse_mz")?.call1((data,))?;
    let pairs = builtins
        .call_method1("list", (eq_triples(py, body)?,))?;
    for paragraph in paragraphs.try_iter()? {
        let paragraph = paragraph?;
        let analysis = project
            .getattr("analyse_unit")?
            .call1((data, &paragraph))?;
        let base = op.call_method1("mul", (&paragraph, 16))?;
        let segment = builtins.call_method1(
            "bytes",
            (mz.getattr("image")?.get_item(
                builtins.getattr("slice")?.call1((
                    &base,
                    op.call_method1(
                        "add",
                        (&base, analysis.getattr("size")?),
                    )?,
                    py.None(),
                ))?,
            )?,),
        )?;
        let relocs = pyo3::types::PySet::empty(py)?;
        for item in mz.getattr("relocs")?.try_iter()? {
            let item = item?;
            let pair = unpack_pair_proj(&item)?;
            if pair[0].eq(&paragraph)? {
                relocs.add(pair[1].clone())?;
            }
        }
        let insns = pyo3::types::PyList::empty(py);
        for span in analysis.getattr("spans")?.try_iter()? {
            let span = span?;
            let bounds = unpack_pair_proj(&span)?;
            let start = &bounds[0];
            let end = &bounds[1];
            let mut marks: Vec<Bound<PyAny>> = Vec::new();
            for o in relocs.try_iter()? {
                let o = o?;
                let lo = op.call_method1("add", (start, 3))?;
                let hi = op.call_method1("sub", (end, 2))?;
                if lo.le(&o)? && o.lt(&hi)? {
                    marks.push(o);
                }
            }
            insns.call_method1(
                "extend",
                (project.getattr("disassemble")?.call1((
                    segment.get_item(
                        builtins.getattr("slice")?.call1((
                            op.call_method1("add", (start, 3))?,
                            op.call_method1("sub", (end, 2))?,
                            py.None(),
                        ))?,
                    )?,
                    op.call_method1("add", (start, 3))?,
                    pyo3::types::PySet::new(py, marks)?,
                ),)?,),
            )?;
        }
        let mut keyed: Vec<Bound<PyAny>> = Vec::new();
        for (idx, c) in insns.try_iter()?.enumerate() {
            let c = c?;
            keyed.push(
                pyo3::types::PyTuple::new(
                    py,
                    [
                        c.getattr("addr")?,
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
        let mut srt: Vec<Bound<PyAny>> = Vec::new();
        for item in order.try_iter()? {
            srt.push(item?.get_item(2)?);
        }
        pairs.call_method1(
            "extend",
            (eq_triples(
                py,
                &pyo3::types::PyList::new(py, srt)?.into_any(),
            )?,),
        )?;
    }
    let layout = pyo3::types::PyDict::new(py);
    for item in items.try_iter()? {
        let item = item?;
        let trio = unpack_trio(&item)?;
        let kind = &trio[0];
        let off = &trio[1];
        let size = &trio[2];
        for o in builtins
            .call_method1(
                "range",
                (off, op.call_method1("add", (off, size))?),
            )?
            .try_iter()?
        {
            layout.set_item(o?, kind)?;
        }
    }
    let grown = builtins.call_method1("dict", (kinds,))?;
    loop {
        let mut advanced = false;
        for item in pairs.try_iter()? {
            let item = item?;
            let pair = unpack_pair_proj(&item)?;
            let a = &pair[0];
            let b = &pair[1];
            let ka = grown.call_method1(
                "get",
                (
                    a,
                    layout.call_method1("get", (a, "unknown"))?,
                ),
            )?;
            let kb = grown.call_method1(
                "get",
                (
                    b,
                    layout.call_method1("get", (b, "unknown"))?,
                ),
            )?;
            if ka.eq("integer")?
                && (kb.eq("word")? || kb.eq("unknown")?)
            {
                grown.set_item(b, "integer")?;
                advanced = true;
            } else if kb.eq("integer")?
                && (ka.eq("word")? || ka.eq("unknown")?)
            {
                grown.set_item(a, "integer")?;
                advanced = true;
            }
        }
        if !advanced {
            return Ok(grown.unbind());
        }
    }
}

/// `project._member_stock_note` twin: stock-match note lines.
#[pyfunction]
fn member_stock_note(
    py: Python<'_>,
    data: &Bound<PyAny>,
    para: &Bound<PyAny>,
    kinds: &Bound<PyAny>,
    code_hits: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let project = py.import("tpdecomp.project")?;
    let builtins = py.import("builtins")?;
    let kind = kinds.call_method1("get", (para,))?;
    if !kind.eq("unit")? && !kind.eq("system")? {
        return Ok("".into_pyobject(py)?.into_any().unbind());
    }
    let hits = project
        .getattr("identify_stock_unit")?
        .call1((data, para))?;
    if hits.is_truthy()? {
        // NOTE: two passes like `_py` (a one-shot hits iterable
        // yields builds from an exhausted iterator).
        let mut units: Vec<Bound<PyAny>> = Vec::new();
        for hit in hits.try_iter()? {
            units.push(hit?.getattr("unit")?);
        }
        let sunits = builtins.call_method1(
            "sorted",
            (builtins.call_method1("set", (units,))?,),
        )?;
        let ju = ", "
            .into_pyobject(py)?
            .call_method1("join", (sunits,))?;
        let mut builds: Vec<Bound<PyAny>> = Vec::new();
        for hit in hits.try_iter()? {
            builds.push(hit?.getattr("build")?);
        }
        let sbuilds = builtins.call_method1(
            "sorted",
            (builtins.call_method1("set", (builds,))?,),
        )?;
        let jb = ", "
            .into_pyobject(py)?
            .call_method1("join", (sbuilds,))?;
        let text = "{ stock init match: "
            .into_pyobject(py)?
            .into_any()
            .add(&ju)?
            .add(" (".into_pyobject(py)?.into_any())?
            .add(&jb)?
            .add(") }\n".into_pyobject(py)?.into_any())?;
        return Ok(text.unbind());
    }
    let here = code_hits.call_method1(
        "get",
        (para, pyo3::types::PyList::empty(py)),
    )?;
    if !here.is_truthy()? {
        return Ok("".into_pyobject(py)?.into_any().unbind());
    }
    let by_unit = pyo3::types::PyDict::new(py);
    for hit in here.try_iter()? {
        let hit = hit?;
        let key = hit.getattr("unit")?.call_method0("lower")?;
        let def = pyo3::types::PyTuple::new(
            py,
            [
                hit.getattr("unit")?,
                pyo3::types::PySet::empty(py)?.into_any(),
            ],
        )?;
        by_unit
            .call_method1("setdefault", (key, def))?
            .get_item(1)?
            .call_method1("add", (hit.getattr("build")?,))?;
    }
    let vals = builtins
        .getattr("sorted")?
        .call1((by_unit.call_method0("values")?,))?;
    let mut parts: Vec<Bound<PyAny>> = Vec::new();
    for item in vals.try_iter()? {
        let item = item?;
        let pair = unpack_pair_proj(&item)?;
        let jb = ", "
            .into_pyobject(py)?
            .call_method1(
                "join",
                (builtins
                    .getattr("sorted")?
                    .call1((pair[1].clone(),))?,),
            )?;
        let uf =
            builtins.call_method1("format", (&pair[0], ""))?;
        let one = uf
            .add(" (".into_pyobject(py)?.into_any())?
            .add(&jb)?
            .add(")".into_pyobject(py)?.into_any())?;
        parts.push(one);
    }
    let joined = ", "
        .into_pyobject(py)?
        .call_method1("join", (parts,))?;
    let text = "{ stock code match: "
        .into_pyobject(py)?
        .into_any()
        .add(&joined)?
        .add(" }\n".into_pyobject(py)?.into_any())?;
    Ok(text.unbind())
}

/// `project._unit_job_cache_key` twin: span-cache partition key.
#[pyfunction]
fn unit_job_cache_key(
    py: Python<'_>,
    paragraph: &Bound<PyAny>,
    args: &Bound<PyAny>,
    kwargs: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    if kwargs.contains("span_census")? {
        return Ok(py.None());
    }
    let hashlib = py.import("hashlib")?;
    let pickle = py.import("pickle")?;
    let stripped = pyo3::types::PyDict::new(py);
    for item in kwargs.call_method0("items")?.try_iter()? {
        let item = item?;
        let kv = unpack_pair_proj(&item)?;
        let key = &kv[0];
        if key.eq("slot_votes")?
            || key.eq("cross_ifaces")?
            || key.eq("span_cache")?
        {
            continue;
        }
        stripped.set_item(key, &kv[1])?;
    }
    let builtins = py.import("builtins")?;
    let sl = builtins
        .getattr("slice")?
        .call1((py.None(), -1, py.None()))?;
    let payload = pyo3::types::PyTuple::new(
        py,
        [args.get_item(sl)?, stripped.into_any()],
    )?;
    let dkwargs = pyo3::types::PyDict::new(py);
    dkwargs.set_item("protocol", 4)?;
    let blob = match pickle.call_method("dumps", (payload,), Some(&dkwargs)) {
        Ok(b) => b,
        Err(e)
            if e.is_instance_of::<pyo3::exceptions::PyException>(py) =>
        {
            return Ok(py.None());
        }
        Err(e) => return Err(e),
    };
    let digest = hashlib
        .call_method1("sha1", (blob,))?
        .call_method0("hexdigest")?;
    let out = pyo3::types::PyTuple::new(py, [paragraph, &digest])?;
    Ok(out.into_any().unbind())
}

/// `project._record_census` twin: span census summary for the table.
#[pyfunction]
fn record_census(
    py: Python<'_>,
    census: &Bound<PyAny>,
    unit_name: &Bound<PyAny>,
    data: &Bound<PyAny>,
    paragraph: &Bound<PyAny>,
    hits: &Bound<PyAny>,
) -> PyResult<()> {
    let segments = py.import("tpdecomp.segments")?;
    let analyse_unit = segments.getattr("analyse_unit")?;
    let builtins = py.import("builtins")?;
    let total = match analyse_unit.call1((data, paragraph)) {
        Ok(a) => a.getattr("spans")?.len()?,
        Err(e)
            if e.is_instance_of::<pyo3::exceptions::PyException>(py) =>
        {
            0
        }
        Err(e) => return Err(e),
    };
    let mut seg_gate: Option<Bound<PyAny>> = None;
    for item in hits.try_iter()? {
        let item = item?;
        let pair = unpack_pair_proj(&item)?;
        if pair[0].is_none() {
            seg_gate = Some(pair[1].clone());
            break;
        }
    }
    let failed = pyo3::types::PySet::empty(py)?;
    for item in hits.try_iter()? {
        let item = item?;
        let pair = unpack_pair_proj(&item)?;
        if !pair[0].is_none() {
            failed.add(pair[0].clone())?;
        }
    }
    if let Some(gate) = seg_gate {
        let key = unit_name.add(".PAS")?;
        let val = pyo3::types::PyTuple::new(
            py,
            [
                0i32.into_pyobject(py)?.into_any(),
                total.into_pyobject(py)?.into_any(),
                gate,
            ],
        )?;
        census.set_item(key, val)?;
        return Ok(());
    }
    let first = if failed.len() > 0 {
        Some(builtins.call_method1("min", (failed.clone(),))?)
    } else {
        None
    };
    let mut gate = py.None().into_bound(py).into_any();
    if let Some(f) = &first {
        // NOTE: `next()` without default raises StopIteration when
        // the (possibly one-shot) hits yield no match.
        let mut matched = false;
        for item in hits.try_iter()? {
            let item = item?;
            let pair = unpack_pair_proj(&item)?;
            if pair[0].eq(f)? {
                gate = pair[1].clone();
                matched = true;
                break;
            }
        }
        if !matched {
            return Err(pyo3::exceptions::PyStopIteration::new_err(()));
        }
    }
    let key = unit_name.add(".PAS")?;
    let op = py.import("operator")?;
    let val = pyo3::types::PyTuple::new(
        py,
        [
            op.call_method1(
                "sub",
                (
                    total.into_pyobject(py)?.into_any(),
                    failed.len().into_pyobject(py)?.into_any(),
                ),
            )?,
            total.into_pyobject(py)?.into_any(),
            gate,
        ],
    )?;
    census.set_item(key, val)?;
    Ok(())
}

/// `project.workdir_files` twin: link workdir files plus library.
#[pyfunction]
fn workdir_files(
    py: Python<'_>,
    files: &Bound<PyAny>,
    version: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let compiler_dir =
        py.import("tpdecomp.emu")?.getattr("compiler_dir")?;
    let splice_unit_tpu = py
        .import("tpdecomp.stockunits")?
        .getattr("splice_unit_tpu")?;
    let parse_tpu =
        py.import("tpdecomp.tpu")?.getattr("parse_tpu")?;
    let project = py.import("tpdecomp.project")?;
    let builtins = py.import("builtins")?;
    let op = py.import("operator")?;
    let out = project
        .getattr("link_objects")?
        .call1((files,))?;
    let toolchain = compiler_dir.call1((version,))?;
    if toolchain.is_none() {
        return Ok(out.unbind());
    }
    let tpl = match (|| -> PyResult<Bound<PyAny>> {
        Ok(op
            .call_method1("truediv", (&toolchain, "TURBO.TPL"))?
            .call_method0("read_bytes")?)
    })() {
        Ok(b) => b,
        Err(e)
            if e.is_instance_of::<pyo3::exceptions::PyOSError>(py) =>
        {
            return Ok(out.unbind());
        }
        Err(e) => return Err(e),
    };
    let mut tpl = tpl;
    for item in builtins
        .getattr("sorted")?
        .call1((files.call_method0("items")?,))?
        .try_iter()?
    {
        let item = item?;
        let kv = unpack_pair_proj(&item)?;
        let filename = &kv[0];
        let contents = &kv[1];
        if !filename
            .call_method1("endswith", (".TPU",))?
            .is_truthy()?
            || !contents.is_instance_of::<pyo3::types::PyBytes>()
        {
            continue;
        }
        let unit = match parse_tpu.call1((contents,)) {
            Ok(u) => u,
            Err(e)
                if e.is_instance_of::<pyo3::exceptions::PyValueError>(
                    py,
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        };
        let patched = splice_unit_tpu.call1((
            &tpl,
            unit.getattr("name")?,
            contents,
        ))?;
        if patched.is_none() {
            continue;
        }
        tpl = patched.clone();
        out.set_item("TURBO.TPL", patched)?;
    }
    Ok(out.unbind())
}

/// Bind the 10 `_var_carve_partition` params exactly.
fn bind_var_carve_partition<'py>(
    py: Python<'py>,
    args: &Bound<'py, PyAny>,
    kwargs: Option<&Bound<'py, PyAny>>,
) -> PyResult<[Bound<'py, PyAny>; 10]> {
    let names = [
        "data",
        "global_items",
        "main_split",
        "main_relocs",
        "ordered",
        "kinds",
        "demoted",
        "renamed",
        "dependencies",
        "excluded",
    ];
    let pargs: Vec<Bound<PyAny>> = args.try_iter()?.collect::<PyResult<_>>()?;
    if pargs.len() > 10 {
        return Err(pyo3::exceptions::PyTypeError::new_err(format!(
            "_var_carve_partition() takes from 9 to 10 positional arguments but {} were given",
            pargs.len()
        )));
    }
    let mut out: Vec<Option<Bound<PyAny>>> = vec![None; 10];
    for (pos, v) in pargs.into_iter().enumerate() {
        out[pos] = Some(v);
    }
    if let Some(kw) = kwargs {
        for item in kw.call_method0("items")?.try_iter()? {
            let item = item?;
            let kv = unpack_pair_proj(&item)?;
            let ks: String = kv[0].extract().map_err(|_| {
                pyo3::exceptions::PyTypeError::new_err(
                    "keywords must be strings",
                )
            })?;
            match names.iter().position(|n| *n == ks) {
                None => {
                    return Err(pyo3::exceptions::PyTypeError::new_err(
                        format!(
                            "_var_carve_partition() got an unexpected keyword argument '{ks}'"
                        ),
                    ));
                }
                Some(pos) => {
                    if out[pos].is_some() {
                        return Err(
                            pyo3::exceptions::PyTypeError::new_err(
                                format!(
                                    "_var_carve_partition() got multiple values for argument '{ks}'"
                                ),
                            ),
                        );
                    }
                    out[pos] = Some(kv[1].clone());
                }
            }
        }
    }
    let missing: Vec<&&str> = names[..9]
        .iter()
        .enumerate()
        .filter(|(pos, _)| out[*pos].is_none())
        .map(|(_, n)| n)
        .collect();
    if !missing.is_empty() {
        let s = if missing.len() == 1 { "" } else { "s" };
        let listed = match missing.len() {
            1 => format!("'{}'", missing[0]),
            2 => format!("'{}' and '{}'", missing[0], missing[1]),
            _ => {
                let head: Vec<String> = missing[..missing.len() - 1]
                    .iter()
                    .map(|n| format!("'{n}'"))
                    .collect();
                format!(
                    "{}, and '{}'",
                    head.join(", "),
                    missing[missing.len() - 1]
                )
            }
        };
        return Err(pyo3::exceptions::PyTypeError::new_err(format!(
            "_var_carve_partition() missing {} required positional argument{s}: {listed}",
            missing.len()
        )));
    }
    if out[9].is_none() {
        // NOTE: fresh empty frozenset per call (immutable and
        // value-equal to `_py`'s shared default).
        out[9] = Some(
            py.import("builtins")?
                .call_method1("frozenset", ())?,
        );
    }
    Ok([
        out[0].clone().unwrap(),
        out[1].clone().unwrap(),
        out[2].clone().unwrap(),
        out[3].clone().unwrap(),
        out[4].clone().unwrap(),
        out[5].clone().unwrap(),
        out[6].clone().unwrap(),
        out[7].clone().unwrap(),
        out[8].clone().unwrap(),
        out[9].clone().unwrap(),
    ])
}

/// `project._var_carve_partition` twin: per-owner data blocks.
#[pyfunction]
#[pyo3(signature = (*args, **kwargs))]
fn var_carve_partition(
    py: Python<'_>,
    args: &Bound<PyAny>,
    kwargs: Option<&Bound<PyAny>>,
) -> PyResult<Py<PyAny>> {
    let bound = bind_var_carve_partition(py, args, kwargs)?;
    let [data, global_items, main_split, main_relocs, ordered, kinds, demoted, renamed, dependencies, excluded] =
        bound;
    let (data, global_items, main_split, main_relocs, ordered, kinds, demoted, renamed, dependencies, excluded) = (
        &data,
        &global_items,
        &main_split,
        &main_relocs,
        &ordered,
        &kinds,
        &demoted,
        &renamed,
        &dependencies,
        &excluded,
    );
    let project = py.import("tpdecomp.project")?;
    let unit_data_refs = py
        .import("tpdecomp.unit_reconstruct")?
        .getattr("unit_data_refs")?;
    if !global_items.is_truthy()? {
        return Ok(py.None());
    }
    let verified = project
        .getattr("_verified_code")?
        .call1((main_split, main_relocs))?;
    let refs = project
        .getattr("_collect_ds_refs")?
        .call1((verified,))?;
    let trio = unpack_trio(&refs)?;
    let op = py.import("operator")?;
    let mut main_refs =
        op.call_method1("or_", (&trio[0], &trio[1]))?;
    let extra = pyo3::types::PySet::empty(py)?;
    for item in trio[2].try_iter()? {
        let item = item?;
        let pair = unpack_pair_proj(&item)?;
        extra.add(pair[0].clone())?;
    }
    main_refs = op.call_method1("or_", (main_refs, extra))?;
    let unit_refs = pyo3::types::PyDict::new(py);
    for paragraph in ordered.try_iter()? {
        let paragraph = paragraph?;
        if !kinds.call_method1("get", (&paragraph,))?.eq("unit")?
            || demoted.contains(&paragraph)?
            || renamed.contains(&paragraph)?
        {
            continue;
        }
        let refs = unit_data_refs.call1((data, &paragraph))?;
        if refs.is_truthy()? {
            unit_refs.set_item(paragraph, refs)?;
        }
    }
    if !unit_refs.as_any().is_truthy()? {
        return Ok(py.None());
    }
    Ok(project
        .getattr("_var_carve_optimize")?
        .call1((
            global_items,
            main_refs,
            unit_refs,
            ordered,
            dependencies,
            excluded,
        ))?
        .unbind())
}

/// Callable twin of the `project._make_name_prefix` closure.
#[pyclass]
struct NamePrefix {
    segments: Py<PyAny>,
    code_units: Py<PyAny>,
    visible: Py<PyAny>,
    paragraph: Py<PyAny>,
}

#[pymethods]
impl NamePrefix {
    fn __call__(
        &self,
        py: Python<'_>,
        off: &Bound<PyAny>,
        kind: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        for seg in self.segments.bind(py).try_iter()? {
            let seg = seg?;
            let trio = unpack_trio(&seg)?;
            let lo = &trio[0];
            let hi = &trio[1];
            let owner_para = &trio[2];
            if !(lo.le(off)? && off.lt(hi)?) {
                continue;
            }
            if owner_para.eq(self.paragraph.bind(py))? {
                return Ok("".into_pyobject(py)?.into_any().unbind());
            }
            let owner = self
                .code_units
                .bind(py)
                .get_item(owner_para)?
                .get_item(0)?;
            if kind.eq("file")?
                || kind.eq("bytes")?
                || kind.eq("byte")?
                || kind.eq("pointer")?
            {
                let builtins = py.import("builtins")?;
                let s =
                    builtins.call_method1("format", (&owner, ""))?;
                return Ok(s
                    .add(".".into_pyobject(py)?.into_any())?
                    .unbind());
            }
            if self.visible.bind(py).contains(&owner)? {
                return Ok("".into_pyobject(py)?.into_any().unbind());
            }
            let builtins = py.import("builtins")?;
            let s = builtins.call_method1("format", (&owner, ""))?;
            return Ok(s
                .add(".".into_pyobject(py)?.into_any())?
                .unbind());
        }
        Ok("".into_pyobject(py)?.into_any().unbind())
    }
}

/// `project._make_name_prefix` twin: per-owner name qualifier.
#[pyfunction]
fn make_name_prefix(
    segments: &Bound<PyAny>,
    code_units: &Bound<PyAny>,
    visible: &Bound<PyAny>,
    paragraph: &Bound<PyAny>,
) -> PyResult<NamePrefix> {
    Ok(NamePrefix {
        segments: segments.clone().unbind(),
        code_units: code_units.clone().unbind(),
        visible: visible.clone().unbind(),
        paragraph: paragraph.clone().unbind(),
    })
}

// ---------------------------------------------------------------------------
// bridge
// ---------------------------------------------------------------------------

/// Schedule linked units and merge returned span-cache partitions.
#[pyfunction]
#[pyo3(signature = (jobs, span_cache_bag=None, serial=None))]
fn run_unit_jobs<'py>(
    py: Python<'py>,
    jobs: &Bound<'py, PyAny>,
    span_cache_bag: Option<&Bound<'py, PyAny>>,
    serial: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyDict>> {
    use pyo3::exceptions::PyOSError;
    use pyo3::types::PyList;

    let project = py.import("tpdecomp.project")?;
    let dict = py.import("builtins")?.getattr("dict")?;
    let keys = PyDict::new(py);
    let armed = if let Some(bag) = span_cache_bag {
        let armed = PyList::empty(py);
        let cache_key = project.getattr("_unit_job_cache_key")?;
        for job in jobs.try_iter()? {
            let job = job?;
            let parts = crate::tpu::unpack_exact(&job, 3)?;
            let [paragraph, args, kwargs] = [&parts[0], &parts[1], &parts[2]];
            let key = cache_key.call1((paragraph, args, kwargs))?;
            keys.set_item(paragraph, &key)?;
            if key.is_none() {
                armed.append((paragraph, args, kwargs))?;
            } else {
                let kwargs = dict.call1((kwargs,))?;
                kwargs.set_item("span_cache", bag.call_method1("get", (&key, PyDict::new(py)))?)?;
                armed.append((paragraph, args, kwargs))?;
            }
        }
        Some(armed.into_any())
    } else {
        None
    };
    let jobs = armed.as_ref().unwrap_or(jobs);
    let worker = project.getattr("_linked_unit_job")?;
    let workers = if serial.map(|value| value.is_truthy()).transpose()?.unwrap_or(false) {
        1
    } else {
        project.getattr("_unit_jobs_count")?.call0()?.extract::<i64>()?
    };
    let serial_pass = || -> PyResult<_> {
        let out = PyDict::new(py);
        for job in jobs.try_iter()? {
            let pair = worker.call1((job?,))?;
            let pair = crate::tpu::unpack_exact(&pair, 2)?;
            out.set_item(&pair[0], &pair[1])?;
        }
        Ok(out)
    };
    let minimum: usize = project.getattr("_MIN_POOL_JOBS")?.extract()?;
    let out = if workers <= 1 || jobs.len()? < minimum {
        serial_pass()?
    } else {
        let run = (|| -> PyResult<Bound<'py, PyDict>> {
            let executor = py.import("concurrent.futures")?.getattr("ProcessPoolExecutor")?;
            let fork = py.import("multiprocessing")?.getattr("get_context")?.call1(("fork",))?;
            let kwargs = PyDict::new(py);
            kwargs.set_item("max_workers", (workers as usize).min(jobs.len()?))?;
            kwargs.set_item("mp_context", fork)?;
            let manager = executor.call((), Some(&kwargs))?;
            let pool = manager.call_method0("__enter__")?;
            let mapped = pool.call_method1("map", (&worker, jobs))
                .and_then(|mapped| dict.call1((mapped,)));
            match mapped {
                Ok(out) => {
                    manager.call_method1("__exit__", (py.None(), py.None(), py.None()))?;
                    Ok(out.cast_into::<PyDict>()?)
                }
                Err(err) => {
                    if manager.call_method1(
                        "__exit__", (err.get_type(py), err.value(py), err.traceback(py))
                    )?.is_truthy()? {
                        return Err(pyo3::exceptions::PyUnboundLocalError::new_err(
                            "cannot access local variable 'out' where it is not associated with a value"
                        ));
                    }
                    Err(err)
                }
            }
        })();
        match run {
            Ok(out) => out,
            Err(err) if err.is_instance_of::<PyOSError>(py) => serial_pass()?,
            Err(err) => return Err(err),
        }
    };
    if let Some(bag) = span_cache_bag {
        for (paragraph, emission) in out.iter() {
            let key = keys.call_method1("get", (paragraph,))?;
            if key.is_none() || emission.is_none() {
                continue;
            }
            let cache = emission.getattr("span_cache")?;
            if cache.is_truthy()? {
                let cache = dict.call1((cache,))?;
                bag.call_method1("setdefault", (key, PyDict::new(py)))?
                    .call_method1("update", (cache,))?;
            }
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn verification_result<'py>(
    py: Python<'py>,
    mut rows: Vec<Bound<'py, PyAny>>,
    verified: bool,
    rounds: i64,
    unsafe_units: &std::collections::BTreeSet<i64>,
    escalated: &[String],
    aliases: Vec<String>,
    no_alias: &std::collections::BTreeSet<String>,
    coverage: Option<Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, pyo3::types::PyTuple>> {
    let report = PyDict::new(py);
    report.set_item("verified", verified)?;
    report.set_item("rounds", rounds)?;
    report.set_item("rtl_unsafe", unsafe_units.iter().copied().collect::<Vec<_>>())?;
    report.set_item("escalated", escalated.to_vec())?;
    report.set_item("aliases", aliases)?;
    report.set_item("alias_reverted", no_alias.iter().cloned().collect::<Vec<_>>())?;
    if let Some(coverage) = coverage {
        report.set_item("stock_system", coverage)?;
    }
    rows.push(report.into_any());
    pyo3::types::PyTuple::new(py, rows)
}

/// Verification driver; compiler and reconstruction calls keep their Python APIs.
#[pyfunction]
#[pyo3(signature = (data, name=None, far_names=None, progress=None, patch_dirs=None,
                    tpu_dir=None, census=None, max_rounds=8))]
#[allow(clippy::too_many_arguments)]
fn build_verified_bundle<'py>(
    py: Python<'py>,
    data: &Bound<'py, PyAny>,
    name: Option<&Bound<'py, PyAny>>,
    far_names: Option<&Bound<'py, PyAny>>,
    progress: Option<&Bound<'py, PyAny>>,
    patch_dirs: Option<&Bound<'py, PyAny>>,
    tpu_dir: Option<&Bound<'py, PyAny>>,
    census: Option<&Bound<'py, PyAny>>,
    max_rounds: i64,
) -> PyResult<Bound<'py, pyo3::types::PyTuple>> {
    use pyo3::exceptions::{PyOSError, PyValueError};
    use pyo3::types::{PyFrozenSet, PyString};
    use std::collections::BTreeSet;

    let project = py.import("tpdecomp.project")?;
    let ledger = py.import("tpdecomp.ledger")?;
    let emu = py.import("tpdecomp.emu")?;
    let layout = py.import("tpdecomp.system_layout")?;
    let default = PyString::new(py, "PROG.EXE").into_any();
    let name = name.unwrap_or(&default);
    let none = py.None().into_bound(py);
    let kwargs = PyDict::new(py);
    kwargs.set_item("far_names", far_names.unwrap_or(&none))?;
    kwargs.set_item("patch_dirs", patch_dirs.unwrap_or(&none))?;
    kwargs.set_item("tpu_dir", tpu_dir.unwrap_or(&none))?;
    kwargs.set_item("census", census.unwrap_or(&none))?;
    kwargs.set_item("try_system_alias", true)?;
    let reconstruct = |unsafe_units: &BTreeSet<i64>, no_alias: &BTreeSet<String>, first| {
        let progress = if first { progress.unwrap_or(&none) } else { &none };
        kwargs.set_item("progress", progress)?;
        kwargs.set_item("rtl_unsafe", PyFrozenSet::new(py, unsafe_units.iter())?)?;
        kwargs.set_item("no_alias", PyFrozenSet::new(py, no_alias.iter())?)?;
        project.getattr("reconstruct_bundle")?.call((data, name), Some(&kwargs))
    };
    let link = ledger.getattr("link_ledger_with_image")?;
    let linked = |files: &Bound<'py, PyAny>, first| -> PyResult<_> {
        let value = if first {
            let kwargs = PyDict::new(py);
            kwargs.set_item("progress", progress.unwrap_or(&none))?;
            link.call((data, files), Some(&kwargs))?
        } else {
            link.call1((data, files))?
        };
        crate::tpu::unpack_exact(&value, 5)
    };
    let aliases = |files: &Bound<'py, PyAny>| -> PyResult<Vec<String>> {
        let units = project.getattr("_kept_alias_units")?.call1((files,))?;
        let mut names: Vec<String> = units.try_iter()?.map(|item| item?.extract())
            .collect::<PyResult<_>>()?;
        names.sort();
        Ok(names)
    };
    let recover = |files: &Bound<'py, PyAny>, alias: &str| -> PyResult<_> {
        let version = ledger.getattr("_link_version")?.call1((data,))?;
        if !version.is_truthy()? {
            return Ok(None);
        }
        let compiler = emu.getattr("compiler_dir")?.call1((&version,))?;
        if compiler.is_none() {
            return Ok(None);
        }
        let prepare = (|| -> PyResult<_> {
            let library = py.import("operator")?.getattr("truediv")?
                .call1((compiler, "TURBO.TPL"))?.call_method0("read_bytes")?;
            let main = project.getattr("main_program_file")?.call1((name,))?;
            let candidate = layout.getattr("recovered_bundle")?
                .call1((data, files, main, alias, &library))?;
            Ok((library, candidate))
        })();
        let (library, candidate) = match prepare {
            Ok(result) => result,
            Err(err) if err.is_instance_of::<PyOSError>(py)
                || err.is_instance_of::<PyValueError>(py) => return Ok(None),
            Err(err) => return Err(err),
        };
        if candidate.is_none() {
            return Ok(None);
        }
        if let Some(progress) = progress {
            progress.call1(("verify: rebuilding the implicit System layout",))?;
        }
        let trial = linked(&candidate, false)?;
        if !trial[4].eq(data)? {
            return Ok(None);
        }
        let control = py.import("builtins")?.getattr("dict")?.call1((&candidate,))?;
        control.del_item("SYSTEM.TPU")?;
        let stock = linked(&control, false)?;
        let mut coverage = none.clone();
        if !stock[4].is_none() {
            let analysis = project.getattr("analyse")?.call1((&stock[4],))?;
            let parts = crate::tpu::unpack_exact(&analysis, 5)?;
            if !parts[2].is_none() {
                let para = i64::from_str_radix(alias.get(3..).unwrap_or_default(), 16)
                    .map_err(|_| PyValueError::new_err("invalid System paragraph"))?;
                coverage = layout.getattr("stock_coverage")?
                    .call1((data, &stock[4], para, &parts[2], library))?;
            }
        }
        let filename: String = ledger.getattr("SYSTEM_LINK_FILE")?.extract()?;
        if !coverage.is_none() {
            let kept = coverage.get_item("kept")?;
            let required = coverage.get_item("required")?;
            let marker: String = ledger.getattr("SYSTEM_LINK_NOTE")?.extract()?;
            let note = format!("{marker}\n{{ Stock System coverage: {kept}/{required} blocks }}");
            let text = trial[3].get_item(&filename)?.call_method1("replace", (&marker, note, 1))?;
            trial[3].set_item(&filename, text)?;
        }
        let alias = filename.strip_suffix(".PAS").unwrap_or(&filename).to_owned();
        Ok(Some((trial, coverage, alias)))
    };

    let mut unsafe_units = BTreeSet::new();
    let mut no_alias = BTreeSet::new();
    let mut escalated = Vec::new();
    let mut result = vec![none.clone(); 5];
    for turn in 1..=max_rounds {
        let first = turn == 1;
        if let Some(progress) = progress.filter(|_| !first) {
            progress.call1((format!("verify: round {turn}/{max_rounds}"),))?;
        }
        let files = reconstruct(&unsafe_units, &no_alias, first)?;
        let kept = aliases(&files)?;
        if first && kept.len() == 1 && !emu.getattr("dosbox_cmd")?.call0()?.is_none() {
            if let Some((trial, coverage, alias)) = recover(&files, &kept[0])? {
                return verification_result(
                    py, trial, true, 1, &unsafe_units, &[], vec![alias], &no_alias, Some(coverage)
                );
            }
        }
        result = linked(&files, first)?;
        for red_round in 0..=3 {
            if result[0].is_none() || result[4].is_none() {
                let note = if result[2].is_truthy()? {
                    result[2].extract()?
                } else { "no link".to_owned() };
                return verification_result(py, result, false, turn, &unsafe_units,
                                           &[note], vec![], &no_alias, None);
            }
            if red_round == 3 {
                break;
            }
            let red = project.getattr("_red_alias_units")?
                .call1((&result[3], &result[0]))?;
            if !red.is_truthy()? {
                break;
            }
            for name in red.try_iter()? {
                no_alias.insert(name?.extract::<String>()?);
            }
            if let Some(progress) = progress {
                progress.call1((format!("verify: red-alias rebuild {} ({} units)",
                                       red_round + 1, red.len()?),))?;
            }
            result = linked(&reconstruct(&unsafe_units, &no_alias, false)?, false)?;
        }
        let main = project.getattr("main_program_file")?.call1((name,))?;
        let plan = project.getattr("_plan_demotion")?.call1((
            &result[0], PyFrozenSet::new(py, unsafe_units.iter())?, main,
        ))?;
        let plan = crate::tpu::unpack_exact(&plan, 2)?;
        let new: std::collections::HashSet<i64> = plan[0].extract()?;
        let notes: Vec<String> = plan[1].extract()?;
        for note in &notes {
            if !escalated.contains(note) {
                escalated.push(note.clone());
            }
        }
        if new.is_empty() {
            let kept = aliases(&result[3])?;
            let notes = if notes.is_empty() { &[][..] } else { &escalated };
            return verification_result(py, result, notes.is_empty(), turn, &unsafe_units,
                                       notes, kept, &no_alias, None);
        }
        unsafe_units.extend(new);
    }
    escalated.push("max rounds reached".to_owned());
    let kept = if result[3].is_truthy()? { aliases(&result[3])? } else { vec![] };
    verification_result(py, result, false, max_rounds, &unsafe_units,
                        &escalated, kept, &no_alias, None)
}

pub mod bridge {
    use super::*;

    #[pyfunction]
    fn bundle_segment_layout(
        py: Python<'_>,
        exe: &crate::mz::Mz,
        kinds: IndexMap<i64, String>,
    ) -> PyResult<Py<PyAny>> {
        use crate::exe::{bundle_layout, SegmentKind};

        let layout = bundle_layout(exe, |paragraph| {
            match kinds.get(&paragraph).map(String::as_str) {
                Some("unit") => Some(SegmentKind::Unit),
                Some("filler") => Some(SegmentKind::Filler),
                _ => None,
            }
        });
        if layout.units.is_empty() {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "no relocation-delimited linked code segments found",
            ));
        }
        Ok((
            layout.units,
            layout.bounds,
            layout.extra_publics,
            layout.hosts,
            layout.entries,
            layout.data_paragraph,
        ).into_pyobject(py)?.into_any().unbind())
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(bundle_segment_layout, m)?)?;
        m.add_class::<VarCarve>()?;
        m.add_function(wrap_pyfunction!(clip_var_carve, m)?)?;
        m.add_function(wrap_pyfunction!(system_data_range, m)?)?;
        m.add_function(wrap_pyfunction!(system_aliases, m)?)?;
        m.add_function(wrap_pyfunction!(trim_system_items, m)?)?;
        m.add_function(wrap_pyfunction!(apply_minted_tpus, m)?)?;
        m.add_function(wrap_pyfunction!(link_objects, m)?)?;
        m.add_function(wrap_pyfunction!(audit_comment, m)?)?;
        m.add_function(wrap_pyfunction!(interface_data_declarations, m)?)?;
        m.add_function(wrap_pyfunction!(code_only_text, m)?)?;
        m.add_function(wrap_pyfunction!(rename_identifier, m)?)?;
        m.add_function(wrap_pyfunction!(unit_uses, m)?)?;
        m.add_function(wrap_pyfunction!(fold_long_headers, m)?)?;
        m.add_function(wrap_pyfunction!(kept_alias_units, m)?)?;
        m.add_function(wrap_pyfunction!(red_alias_units, m)?)?;
        m.add_function(wrap_pyfunction!(plan_demotion, m)?)?;
        m.add_function(wrap_pyfunction!(uses_clause, m)?)?;
        m.add_function(wrap_pyfunction!(stock_unit_name, m)?)?;
        m.add_function(wrap_pyfunction!(entry_renames, m)?)?;
        m.add_function(wrap_pyfunction!(cycle_impl_edges, m)?)?;
        m.add_function(wrap_pyfunction!(strongly_connected, m)?)?;
        m.add_function(wrap_pyfunction!(predicted_link_order, m)?)?;
        m.add_function(wrap_pyfunction!(startup_uses_order, m)?)?;
        m.add_function(wrap_pyfunction!(fix_link_order, m)?)?;
        m.add_function(wrap_pyfunction!(alias_unit_base_publics, m)?)?;
        m.add_function(wrap_pyfunction!(var_carve_optimize, m)?)?;
        m.add_function(wrap_pyfunction!(select_kind_votes, m)?)?;
        m.add_function(wrap_pyfunction!(subdivide_filler, m)?)?;
        m.add_function(wrap_pyfunction!(apply_scalar_splits, m)?)?;
        m.add_function(wrap_pyfunction!(apply_overlay_truncations, m)?)?;
        m.add_function(wrap_pyfunction!(demotable_refs, m)?)?;
        m.add_function(wrap_pyfunction!(demote_unreferenced_system, m)?)?;
        m.add_function(wrap_pyfunction!(init_tail, m)?)?;
        m.add_function(wrap_pyfunction!(main_program_file, m)?)?;
        m.add_function(wrap_pyfunction!(unit_jobs_count, m)?)?;
        m.add_function(wrap_pyfunction!(init_entry_name, m)?)?;
        m.add_function(wrap_pyfunction!(merged_byte_weights, m)?)?;
        m.add_class::<NamePrefix>()?;
        m.add_function(wrap_pyfunction!(member_stock_note, m)?)?;
        m.add_function(wrap_pyfunction!(make_name_prefix, m)?)?;
        m.add_function(wrap_pyfunction!(unit_job_cache_key, m)?)?;
        m.add_function(wrap_pyfunction!(record_census, m)?)?;
        m.add_function(wrap_pyfunction!(workdir_files, m)?)?;
        m.add_function(wrap_pyfunction!(var_carve_partition, m)?)?;
        m.add_function(wrap_pyfunction!(propagate_eq_integers, m)?)?;
        m.add_function(wrap_pyfunction!(linked_unit_job, m)?)?;
        m.add_function(wrap_pyfunction!(startup_init_call, m)?)?;
        m.add_function(wrap_pyfunction!(run_unit_jobs, m)?)?;
        m.add_function(wrap_pyfunction!(build_verified_bundle, m)?)?;
        Ok(())
    }
}
