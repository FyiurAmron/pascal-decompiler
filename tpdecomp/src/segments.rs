//! Segment qualification twin.
//!
//! Twin of `segments.py` (that file keeps the API and routes the
//! matchers and reachability scan here). Unit analysis uses the shared
//! span and chunk locators, while the reachability scan decodes in Rust.
//! Literal-run coverage still uses the Python composer. Instruction
//! reads are duck-typed attribute loads, so the twins accept
//! today's `Insn` and any future twin with the same shape.

use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;
use pyo3::prelude::*;
use pyo3::types::{PyByteArray, PyBytes, PyDict, PyFrozenSet, PyTuple};

use crate::x86_ids;

const WINDOW: i64 = 128;
const KEY_MIN: i64 = 24;
const PFX_BYTES: [u8; 11] = [
    0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67,
];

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

fn int_set(value: &Bound<PyAny>) -> PyResult<HashSet<i64>> {
    let mut out = HashSet::new();
    for item in value.try_iter()? {
        out.insert(item?.extract::<i64>()?);
    }
    Ok(out)
}

pub(crate) fn has_pfx(raw: &[u8], want: &[u8]) -> bool {
    for byte in raw {
        if want.contains(byte) {
            return true;
        }
        if !PFX_BYTES.contains(byte) {
            return false;
        }
    }
    false
}

fn frozen_of<'py>(
    py: Python<'py>,
    items: &HashSet<i64>,
) -> PyResult<Bound<'py, PyFrozenSet>> {
    let mut sorted: Vec<i64> = items.iter().copied().collect();
    sorted.sort();
    PyFrozenSet::new(py, &sorted)
}

fn int_tuple<'py>(py: Python<'py>, items: &[i64]) -> PyResult<Bound<'py, PyTuple>> {
    let mut objs: Vec<Bound<PyAny>> = Vec::with_capacity(items.len());
    for v in items {
        objs.push(v.into_pyobject(py)?.into_any());
    }
    PyTuple::new(py, objs)
}

fn pair_tuple<'py>(
    py: Python<'py>,
    items: &[(i64, i64)],
) -> PyResult<Bound<'py, PyTuple>> {
    let mut objs: Vec<Bound<PyAny>> = Vec::with_capacity(items.len());
    for (a, b) in items {
        let t = PyTuple::new(
            py,
            [a.into_pyobject(py)?.into_any(), b.into_pyobject(py)?.into_any()],
        )?;
        objs.push(t.into_any());
    }
    PyTuple::new(py, objs)
}

fn edge_tuple<'py>(
    py: Python<'py>,
    items: &[(i64, String, Option<i64>)],
) -> PyResult<Bound<'py, PyTuple>> {
    let mut objs: Vec<Bound<PyAny>> = Vec::with_capacity(items.len());
    for (a, b, c) in items {
        let third: Bound<PyAny> = match c {
            Some(n) => n.into_pyobject(py)?.into_any(),
            None => py.None().into_bound(py),
        };
        let t = PyTuple::new(
            py,
            [a.into_pyobject(py)?.into_any(), b.as_str().into_pyobject(py)?.into_any(), third],
        )?;
        objs.push(t.into_any());
    }
    PyTuple::new(py, objs)
}

fn py_repr(py: Python<'_>, s: &str) -> PyResult<String> {
    Ok(s.into_pyobject(py)?.repr()?.to_string())
}

/// `f"{value:04X}"`, including the negative spellings.
pub(crate) fn hex4(value: i64) -> String {
    if value < 0 {
        format!("-{:03X}", value.unsigned_abs())
    } else {
        format!("{:04X}", value)
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug, Clone)]
pub struct Segment {
    pub paragraph: i64,
    pub size: i64,
    pub kind: String,
    pub ascii_share: i64,
    pub far_calls: i64,
    pub tpl_hit: Option<String>,
}

#[pymethods]
impl Segment {
    #[new]
    #[pyo3(signature = (paragraph, size, kind, ascii_share, far_calls, tpl_hit = None))]
    pub fn new(
        paragraph: i64,
        size: i64,
        kind: String,
        ascii_share: i64,
        far_calls: i64,
        tpl_hit: Option<String>,
    ) -> Self {
        Segment { paragraph, size, kind, ascii_share, far_calls, tpl_hit }
    }

    #[getter]
    fn paragraph(&self) -> i64 {
        self.paragraph
    }
    #[setter]
    fn set_paragraph(&mut self, v: i64) {
        self.paragraph = v;
    }
    #[getter]
    fn size(&self) -> i64 {
        self.size
    }
    #[setter]
    fn set_size(&mut self, v: i64) {
        self.size = v;
    }
    #[getter]
    fn kind(&self) -> &str {
        &self.kind
    }
    #[setter]
    fn set_kind(&mut self, v: String) {
        self.kind = v;
    }
    #[getter]
    fn ascii_share(&self) -> i64 {
        self.ascii_share
    }
    #[setter]
    fn set_ascii_share(&mut self, v: i64) {
        self.ascii_share = v;
    }
    #[getter]
    fn far_calls(&self) -> i64 {
        self.far_calls
    }
    #[setter]
    fn set_far_calls(&mut self, v: i64) {
        self.far_calls = v;
    }
    #[getter]
    fn tpl_hit(&self) -> Option<String> {
        self.tpl_hit.clone()
    }
    #[setter]
    fn set_tpl_hit(&mut self, v: Option<String>) {
        self.tpl_hit = v;
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> pyo3::PyResult<bool> {
        let a = (&self.paragraph, &self.size, &self.kind, &self.ascii_share, &self.far_calls, &self.tpl_hit);
        let b = (&other.paragraph, &other.size, &other.kind, &other.ascii_share, &other.far_calls, &other.tpl_hit);
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(a == b),
            pyo3::pyclass::CompareOp::Ne => Ok(a != b),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'Segment' and 'Segment'",
            )),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let hit = match &self.tpl_hit {
            Some(s) => py_repr(py, s)?,
            None => "None".to_string(),
        };
        Ok(format!(
            "Segment(paragraph={}, size={}, kind={}, ascii_share={}, far_calls={}, tpl_hit={})",
            self.paragraph,
            self.size,
            py_repr(py, &self.kind)?,
            self.ascii_share,
            self.far_calls,
            hit,
        ))
    }

    fn __hash__(&self) -> PyResult<isize> {
        Err(pyo3::exceptions::PyTypeError::new_err("unhashable type: 'Segment'"))
    }

    fn __getnewargs__(&self) -> (i64, i64, String, i64, i64, Option<String>) {
        (
            self.paragraph,
            self.size,
            self.kind.clone(),
            self.ascii_share,
            self.far_calls,
            self.tpl_hit.clone(),
        )
    }

    fn __getstate__(&self) -> (i64, i64, String, i64, i64, Option<String>) {
        (
            self.paragraph,
            self.size,
            self.kind.clone(),
            self.ascii_share,
            self.far_calls,
            self.tpl_hit.clone(),
        )
    }

    fn __setstate__(&mut self, state: (i64, i64, String, i64, i64, Option<String>)) {
        (self.paragraph, self.size, self.kind, self.ascii_share, self.far_calls, self.tpl_hit) =
            state;
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug, Clone)]
pub struct UnitAnalysis {
    pub paragraph: i64,
    pub size: i64,
    pub init: Option<i64>,
    pub spans: Vec<(i64, i64)>,
    pub chunks: Vec<(i64, i64)>,
}

#[pymethods]
impl UnitAnalysis {
    #[new]
    pub fn new(
        paragraph: i64,
        size: i64,
        init: Option<i64>,
        spans: Vec<(i64, i64)>,
        chunks: Vec<(i64, i64)>,
    ) -> Self {
        UnitAnalysis { paragraph, size, init, spans, chunks }
    }

    #[getter]
    fn paragraph(&self) -> i64 {
        self.paragraph
    }
    #[setter]
    fn set_paragraph(&mut self, v: i64) {
        self.paragraph = v;
    }
    #[getter]
    fn size(&self) -> i64 {
        self.size
    }
    #[setter]
    fn set_size(&mut self, v: i64) {
        self.size = v;
    }
    #[getter]
    fn init(&self) -> Option<i64> {
        self.init
    }
    #[setter]
    fn set_init(&mut self, v: Option<i64>) {
        self.init = v;
    }
    #[getter]
    fn spans(&self) -> Vec<(i64, i64)> {
        self.spans.clone()
    }
    #[setter]
    fn set_spans(&mut self, v: Vec<(i64, i64)>) {
        self.spans = v;
    }
    #[getter]
    fn chunks(&self) -> Vec<(i64, i64)> {
        self.chunks.clone()
    }
    #[setter]
    fn set_chunks(&mut self, v: Vec<(i64, i64)>) {
        self.chunks = v;
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> pyo3::PyResult<bool> {
        let a = (&self.paragraph, &self.size, &self.init, &self.spans, &self.chunks);
        let b = (&other.paragraph, &other.size, &other.init, &other.spans, &other.chunks);
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(a == b),
            pyo3::pyclass::CompareOp::Ne => Ok(a != b),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'UnitAnalysis' and 'UnitAnalysis'",
            )),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let init = match self.init {
            Some(v) => v.to_string(),
            None => "None".to_string(),
        };
        let spans: Vec<Bound<PyAny>> = self
            .spans
            .iter()
            .map(|(a, b)| {
                PyTuple::new(py, [a.into_pyobject(py)?.into_any(), b.into_pyobject(py)?.into_any()])
                    .map(|t| t.into_any())
            })
            .collect::<PyResult<Vec<_>>>()?;
        let chunks: Vec<Bound<PyAny>> = self
            .chunks
            .iter()
            .map(|(a, b)| {
                PyTuple::new(py, [a.into_pyobject(py)?.into_any(), b.into_pyobject(py)?.into_any()])
                    .map(|t| t.into_any())
            })
            .collect::<PyResult<Vec<_>>>()?;
        let spans_list = pyo3::types::PyList::new(py, spans)?.repr()?.to_string();
        let chunks_list = pyo3::types::PyList::new(py, chunks)?.repr()?.to_string();
        Ok(format!(
            "UnitAnalysis(paragraph={}, size={}, init={}, spans={}, chunks={})",
            self.paragraph, self.size, init, spans_list, chunks_list,
        ))
    }

    fn __hash__(&self) -> PyResult<isize> {
        Err(pyo3::exceptions::PyTypeError::new_err(
            "unhashable type: 'UnitAnalysis'",
        ))
    }

    fn __getnewargs__(
        &self,
    ) -> (i64, i64, Option<i64>, Vec<(i64, i64)>, Vec<(i64, i64)>) {
        (self.paragraph, self.size, self.init, self.spans.clone(), self.chunks.clone())
    }

    fn __getstate__(
        &self,
    ) -> (i64, i64, Option<i64>, Vec<(i64, i64)>, Vec<(i64, i64)>) {
        (self.paragraph, self.size, self.init, self.spans.clone(), self.chunks.clone())
    }

    fn __setstate__(
        &mut self,
        state: (i64, i64, Option<i64>, Vec<(i64, i64)>, Vec<(i64, i64)>),
    ) {
        (self.paragraph, self.size, self.init, self.spans, self.chunks) = state;
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug)]
pub struct UnitReachability {
    pub paragraph: i64,
    pub size: i64,
    pub roots: Vec<i64>,
    pub instructions: Vec<Py<PyAny>>,
    pub code_offsets: HashSet<i64>,
    pub ambiguous_offsets: HashSet<i64>,
    pub unknown_offsets: HashSet<i64>,
    pub unresolved: Vec<(i64, String, Option<i64>)>,
}

#[pymethods]
impl UnitReachability {
    #[new]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        paragraph: i64,
        size: i64,
        roots: Vec<i64>,
        instructions: &Bound<PyAny>,
        code_offsets: HashSet<i64>,
        ambiguous_offsets: HashSet<i64>,
        unknown_offsets: HashSet<i64>,
        unresolved: Vec<(i64, String, Option<i64>)>,
    ) -> PyResult<Self> {
        let mut insns = Vec::new();
        for item in instructions.try_iter()? {
            insns.push(item?.unbind());
        }
        Ok(UnitReachability {
            paragraph,
            size,
            roots,
            instructions: insns,
            code_offsets,
            ambiguous_offsets,
            unknown_offsets,
            unresolved,
        })
    }

    #[getter]
    fn paragraph(&self) -> i64 {
        self.paragraph
    }
    #[getter]
    fn size(&self) -> i64 {
        self.size
    }
    #[getter]
    fn roots<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        int_tuple(py, &self.roots)
    }
    #[getter]
    fn instructions<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let objs: Vec<Bound<PyAny>> =
            self.instructions.iter().map(|o| o.bind_borrowed(py).to_owned()).collect();
        PyTuple::new(py, objs)
    }
    #[getter]
    fn code_offsets<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyFrozenSet>> {
        frozen_of(py, &self.code_offsets)
    }
    #[getter]
    fn ambiguous_offsets<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<Bound<'py, PyFrozenSet>> {
        frozen_of(py, &self.ambiguous_offsets)
    }
    #[getter]
    fn unknown_offsets<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<Bound<'py, PyFrozenSet>> {
        frozen_of(py, &self.unknown_offsets)
    }
    #[getter]
    fn unresolved<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        edge_tuple(py, &self.unresolved)
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
        py: Python<'_>,
    ) -> pyo3::PyResult<bool> {
        let head_a = (&self.paragraph, &self.size, &self.roots);
        let head_b = (&other.paragraph, &other.size, &other.roots);
        let insns_eq = self.instructions.len() == other.instructions.len()
            && self
                .instructions
                .iter()
                .zip(other.instructions.iter())
                .all(|(a, b)| {
                    a.bind_borrowed(py).eq(b.bind_borrowed(py)).unwrap_or(false)
                });
        let tail_a = (&self.code_offsets, &self.ambiguous_offsets, &self.unknown_offsets, &self.unresolved);
        let tail_b = (&other.code_offsets, &other.ambiguous_offsets, &other.unknown_offsets, &other.unresolved);
        let eq = head_a == head_b && insns_eq && tail_a == tail_b;
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(eq),
            pyo3::pyclass::CompareOp::Ne => Ok(!eq),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'UnitReachability' and 'UnitReachability'",
            )),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "UnitReachability(paragraph={}, size={}, roots={}, instructions={}, code_offsets={}, ambiguous_offsets={}, unknown_offsets={}, unresolved={})",
            self.paragraph,
            self.size,
            self.roots(py)?.repr()?.to_string(),
            self.instructions(py)?.repr()?.to_string(),
            self.code_offsets(py)?.repr()?.to_string(),
            self.ambiguous_offsets(py)?.repr()?.to_string(),
            self.unknown_offsets(py)?.repr()?.to_string(),
            self.unresolved(py)?.repr()?.to_string(),
        ))
    }

    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        let tup = PyTuple::new(
            py,
            [
                self.paragraph.into_pyobject(py)?.into_any(),
                self.size.into_pyobject(py)?.into_any(),
                self.roots(py)?.into_any(),
                self.instructions(py)?.into_any(),
                self.code_offsets(py)?.into_any(),
                self.ambiguous_offsets(py)?.into_any(),
                self.unknown_offsets(py)?.into_any(),
                self.unresolved(py)?.into_any(),
            ],
        )?;
        tup.hash()
    }

    fn __getnewargs__<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<(
        i64,
        i64,
        Bound<'py, PyTuple>,
        Bound<'py, PyTuple>,
        Bound<'py, PyFrozenSet>,
        Bound<'py, PyFrozenSet>,
        Bound<'py, PyFrozenSet>,
        Bound<'py, PyTuple>,
    )> {
        Ok((
            self.paragraph,
            self.size,
            self.roots(py)?,
            self.instructions(py)?,
            self.code_offsets(py)?,
            self.ambiguous_offsets(py)?,
            self.unknown_offsets(py)?,
            self.unresolved(py)?,
        ))
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug, Clone)]
pub struct UnitRoutine {
    pub entry: i64,
    pub code_offsets: HashSet<i64>,
    pub calls: Vec<(i64, i64)>,
    pub exits: Vec<(i64, String, Option<i64>)>,
    pub unresolved: Vec<(i64, String, Option<i64>)>,
}

#[pymethods]
impl UnitRoutine {
    #[new]
    pub fn new(
        entry: i64,
        code_offsets: HashSet<i64>,
        calls: Vec<(i64, i64)>,
        exits: Vec<(i64, String, Option<i64>)>,
        unresolved: Vec<(i64, String, Option<i64>)>,
    ) -> Self {
        UnitRoutine { entry, code_offsets, calls, exits, unresolved }
    }

    #[getter]
    fn entry(&self) -> i64 {
        self.entry
    }
    #[getter]
    fn code_offsets<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyFrozenSet>> {
        frozen_of(py, &self.code_offsets)
    }
    #[getter]
    fn calls<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        pair_tuple(py, &self.calls)
    }
    #[getter]
    fn exits<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        edge_tuple(py, &self.exits)
    }
    #[getter]
    fn unresolved<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        edge_tuple(py, &self.unresolved)
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> pyo3::PyResult<bool> {
        let a = (&self.entry, &self.code_offsets, &self.calls, &self.exits, &self.unresolved);
        let b = (&other.entry, &other.code_offsets, &other.calls, &other.exits, &other.unresolved);
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(a == b),
            pyo3::pyclass::CompareOp::Ne => Ok(a != b),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'UnitRoutine' and 'UnitRoutine'",
            )),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "UnitRoutine(entry={}, code_offsets={}, calls={}, exits={}, unresolved={})",
            self.entry,
            self.code_offsets(py)?.repr()?.to_string(),
            self.calls(py)?.repr()?.to_string(),
            self.exits(py)?.repr()?.to_string(),
            self.unresolved(py)?.repr()?.to_string(),
        ))
    }

    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        let tup = PyTuple::new(
            py,
            [
                self.entry.into_pyobject(py)?.into_any(),
                self.code_offsets(py)?.into_any(),
                self.calls(py)?.into_any(),
                self.exits(py)?.into_any(),
                self.unresolved(py)?.into_any(),
            ],
        )?;
        tup.hash()
    }

    fn __getnewargs__(
        &self,
    ) -> (i64, HashSet<i64>, Vec<(i64, i64)>, Vec<(i64, String, Option<i64>)>, Vec<(i64, String, Option<i64>)>)
    {
        (
            self.entry,
            self.code_offsets.clone(),
            self.calls.clone(),
            self.exits.clone(),
            self.unresolved.clone(),
        )
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug)]
pub struct UnitRoutineAnalysis {
    pub routines: Vec<Py<PyAny>>,
    pub shared_offsets: HashSet<i64>,
    pub unowned_code_offsets: HashSet<i64>,
}

#[pymethods]
impl UnitRoutineAnalysis {
    #[new]
    pub fn new(
        routines: &Bound<PyAny>,
        shared_offsets: HashSet<i64>,
        unowned_code_offsets: HashSet<i64>,
    ) -> PyResult<Self> {
        let mut out = Vec::new();
        for item in routines.try_iter()? {
            out.push(item?.unbind());
        }
        Ok(UnitRoutineAnalysis { routines: out, shared_offsets, unowned_code_offsets })
    }

    #[getter]
    fn routines<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let objs: Vec<Bound<PyAny>> =
            self.routines.iter().map(|o| o.bind_borrowed(py).to_owned()).collect();
        PyTuple::new(py, objs)
    }
    #[getter]
    fn shared_offsets<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyFrozenSet>> {
        frozen_of(py, &self.shared_offsets)
    }
    #[getter]
    fn unowned_code_offsets<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<Bound<'py, PyFrozenSet>> {
        frozen_of(py, &self.unowned_code_offsets)
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
        py: Python<'_>,
    ) -> pyo3::PyResult<bool> {
        let routines_eq = self.routines.len() == other.routines.len()
            && self
                .routines
                .iter()
                .zip(other.routines.iter())
                .all(|(a, b)| {
                    a.bind_borrowed(py).eq(b.bind_borrowed(py)).unwrap_or(false)
                });
        let eq = routines_eq
            && self.shared_offsets == other.shared_offsets
            && self.unowned_code_offsets == other.unowned_code_offsets;
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(eq),
            pyo3::pyclass::CompareOp::Ne => Ok(!eq),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'UnitRoutineAnalysis' and 'UnitRoutineAnalysis'",
            )),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "UnitRoutineAnalysis(routines={}, shared_offsets={}, unowned_code_offsets={})",
            self.routines(py)?.repr()?.to_string(),
            self.shared_offsets(py)?.repr()?.to_string(),
            self.unowned_code_offsets(py)?.repr()?.to_string(),
        ))
    }

    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        let tup = PyTuple::new(
            py,
            [
                self.routines(py)?.into_any(),
                self.shared_offsets(py)?.into_any(),
                self.unowned_code_offsets(py)?.into_any(),
            ],
        )?;
        tup.hash()
    }

    fn __getnewargs__<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<(Bound<'py, PyTuple>, Bound<'py, PyFrozenSet>, Bound<'py, PyFrozenSet>)> {
        Ok((self.routines(py)?, self.shared_offsets(py)?, self.unowned_code_offsets(py)?))
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug, Clone)]
pub struct UnitRegion {
    pub start: i64,
    pub end: i64,
    pub kind: String,
    pub entries: Vec<i64>,
    pub shared: bool,
    pub relocs: Vec<i64>,
    pub candidates: Vec<i64>,
}

#[pymethods]
impl UnitRegion {
    #[new]
    pub fn new(
        start: i64,
        end: i64,
        kind: String,
        entries: Vec<i64>,
        shared: bool,
        relocs: Vec<i64>,
        candidates: Vec<i64>,
    ) -> Self {
        UnitRegion { start, end, kind, entries, shared, relocs, candidates }
    }

    #[getter]
    fn start(&self) -> i64 {
        self.start
    }
    #[getter]
    fn end(&self) -> i64 {
        self.end
    }
    #[getter]
    fn kind(&self) -> &str {
        &self.kind
    }
    #[getter]
    fn entries<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        int_tuple(py, &self.entries)
    }
    #[getter]
    fn shared(&self) -> bool {
        self.shared
    }
    #[getter]
    fn relocs<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        int_tuple(py, &self.relocs)
    }
    #[getter]
    fn candidates<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        int_tuple(py, &self.candidates)
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> pyo3::PyResult<bool> {
        let a = (&self.start, &self.end, &self.kind, &self.entries, &self.shared, &self.relocs, &self.candidates);
        let b = (&other.start, &other.end, &other.kind, &other.entries, &other.shared, &other.relocs, &other.candidates);
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(a == b),
            pyo3::pyclass::CompareOp::Ne => Ok(a != b),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'UnitRegion' and 'UnitRegion'",
            )),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "UnitRegion(start={}, end={}, kind={}, entries={}, shared={}, relocs={}, candidates={})",
            self.start,
            self.end,
            py_repr(py, &self.kind)?,
            self.entries(py)?.repr()?.to_string(),
            if self.shared { "True" } else { "False" },
            self.relocs(py)?.repr()?.to_string(),
            self.candidates(py)?.repr()?.to_string(),
        ))
    }

    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        let tup = PyTuple::new(
            py,
            [
                self.start.into_pyobject(py)?.into_any(),
                self.end.into_pyobject(py)?.into_any(),
                self.kind.as_str().into_pyobject(py)?.into_any(),
                self.entries(py)?.into_any(),
                pyo3::types::PyBool::new(py, self.shared).to_owned().into_any(),
                self.relocs(py)?.into_any(),
                self.candidates(py)?.into_any(),
            ],
        )?;
        tup.hash()
    }

    fn __getnewargs__(
        &self,
    ) -> (i64, i64, String, Vec<i64>, bool, Vec<i64>, Vec<i64>) {
        (
            self.start,
            self.end,
            self.kind.clone(),
            self.entries.clone(),
            self.shared,
            self.relocs.clone(),
            self.candidates.clone(),
        )
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug)]
pub struct UnitLayout {
    pub paragraph: i64,
    pub size: i64,
    pub regions: Vec<Py<PyAny>>,
}

#[pymethods]
impl UnitLayout {
    #[new]
    pub fn new(
        paragraph: i64,
        size: i64,
        regions: &Bound<PyAny>,
    ) -> PyResult<Self> {
        let mut out = Vec::new();
        for item in regions.try_iter()? {
            out.push(item?.unbind());
        }
        Ok(UnitLayout { paragraph, size, regions: out })
    }

    #[getter]
    fn paragraph(&self) -> i64 {
        self.paragraph
    }
    #[getter]
    fn size(&self) -> i64 {
        self.size
    }
    #[getter]
    fn regions<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let objs: Vec<Bound<PyAny>> =
            self.regions.iter().map(|o| o.bind_borrowed(py).to_owned()).collect();
        PyTuple::new(py, objs)
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
        py: Python<'_>,
    ) -> pyo3::PyResult<bool> {
        let regions_eq = self.regions.len() == other.regions.len()
            && self
                .regions
                .iter()
                .zip(other.regions.iter())
                .all(|(a, b)| {
                    a.bind_borrowed(py).eq(b.bind_borrowed(py)).unwrap_or(false)
                });
        let eq = self.paragraph == other.paragraph
            && self.size == other.size
            && regions_eq;
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(eq),
            pyo3::pyclass::CompareOp::Ne => Ok(!eq),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'UnitLayout' and 'UnitLayout'",
            )),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "UnitLayout(paragraph={}, size={}, regions={})",
            self.paragraph,
            self.size,
            self.regions(py)?.repr()?.to_string(),
        ))
    }

    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        let tup = PyTuple::new(
            py,
            [
                self.paragraph.into_pyobject(py)?.into_any(),
                self.size.into_pyobject(py)?.into_any(),
                self.regions(py)?.into_any(),
            ],
        )?;
        tup.hash()
    }

    fn __getnewargs__<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<(i64, i64, Bound<'py, PyTuple>)> {
        Ok((self.paragraph, self.size, self.regions(py)?))
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug, Clone)]
pub struct UnitString {
    pub offset: i64,
    pub text: Vec<u8>,
    pub kind: String,
    pub run: i64,
    pub code_overlap: bool,
    pub ambiguous_overlap: bool,
}

#[pymethods]
impl UnitString {
    #[new]
    #[pyo3(signature = (offset, text, kind, run, code_overlap = false, ambiguous_overlap = false))]
    pub fn new(
        offset: i64,
        text: Vec<u8>,
        kind: String,
        run: i64,
        code_overlap: bool,
        ambiguous_overlap: bool,
    ) -> Self {
        UnitString { offset, text, kind, run, code_overlap, ambiguous_overlap }
    }

    #[getter]
    fn offset(&self) -> i64 {
        self.offset
    }
    #[getter]
    fn text<'a>(&self, py: Python<'a>) -> Bound<'a, PyBytes> {
        PyBytes::new(py, &self.text)
    }
    #[getter]
    fn kind(&self) -> &str {
        &self.kind
    }
    #[getter]
    fn run(&self) -> i64 {
        self.run
    }
    #[getter]
    fn code_overlap(&self) -> bool {
        self.code_overlap
    }
    #[getter]
    fn ambiguous_overlap(&self) -> bool {
        self.ambiguous_overlap
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> pyo3::PyResult<bool> {
        let a = (&self.offset, &self.text, &self.kind, &self.run, &self.code_overlap, &self.ambiguous_overlap);
        let b = (&other.offset, &other.text, &other.kind, &other.run, &other.code_overlap, &other.ambiguous_overlap);
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(a == b),
            pyo3::pyclass::CompareOp::Ne => Ok(a != b),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'UnitString' and 'UnitString'",
            )),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "UnitString(offset={}, text={}, kind={}, run={}, code_overlap={}, ambiguous_overlap={})",
            self.offset,
            PyBytes::new(py, &self.text).repr()?.to_string(),
            py_repr(py, &self.kind)?,
            self.run,
            if self.code_overlap { "True" } else { "False" },
            if self.ambiguous_overlap { "True" } else { "False" },
        ))
    }

    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        let tup = PyTuple::new(
            py,
            [
                self.offset.into_pyobject(py)?.into_any(),
                PyBytes::new(py, &self.text).into_any(),
                self.kind.as_str().into_pyobject(py)?.into_any(),
                self.run.into_pyobject(py)?.into_any(),
                pyo3::types::PyBool::new(py, self.code_overlap).to_owned().into_any(),
                pyo3::types::PyBool::new(py, self.ambiguous_overlap).to_owned().into_any(),
            ],
        )?;
        tup.hash()
    }

    fn __getnewargs__(&self) -> (i64, Vec<u8>, String, i64, bool, bool) {
        (
            self.offset,
            self.text.clone(),
            self.kind.clone(),
            self.run,
            self.code_overlap,
            self.ambiguous_overlap,
        )
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug, Clone)]
pub struct UnitSpanCoverage {
    pub span: (i64, i64),
    pub records: Vec<i64>,
    pub first_uses: Vec<(i64, String)>,
    pub uncovered: Vec<i64>,
    pub foreign: Vec<i64>,
}

fn site_tuple<'py>(
    py: Python<'py>,
    items: &[(i64, String)],
) -> PyResult<Bound<'py, PyTuple>> {
    let mut objs: Vec<Bound<PyAny>> = Vec::with_capacity(items.len());
    for (off, family) in items {
        let t = PyTuple::new(
            py,
            [off.into_pyobject(py)?.into_any(), family.as_str().into_pyobject(py)?.into_any()],
        )?;
        objs.push(t.into_any());
    }
    PyTuple::new(py, objs)
}

#[pymethods]
impl UnitSpanCoverage {
    #[new]
    pub fn new(
        span: (i64, i64),
        records: Vec<i64>,
        first_uses: Vec<(i64, String)>,
        uncovered: Vec<i64>,
        foreign: Vec<i64>,
    ) -> Self {
        UnitSpanCoverage { span, records, first_uses, uncovered, foreign }
    }

    #[getter]
    fn span(&self) -> (i64, i64) {
        self.span
    }
    #[getter]
    fn records<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        int_tuple(py, &self.records)
    }
    #[getter]
    fn first_uses<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        site_tuple(py, &self.first_uses)
    }
    #[getter]
    fn uncovered<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        int_tuple(py, &self.uncovered)
    }
    #[getter]
    fn foreign<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        int_tuple(py, &self.foreign)
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> pyo3::PyResult<bool> {
        let a = (&self.span, &self.records, &self.first_uses, &self.uncovered, &self.foreign);
        let b = (&other.span, &other.records, &other.first_uses, &other.uncovered, &other.foreign);
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(a == b),
            pyo3::pyclass::CompareOp::Ne => Ok(a != b),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'UnitSpanCoverage' and 'UnitSpanCoverage'",
            )),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let span = PyTuple::new(
            py,
            [self.span.0.into_pyobject(py)?.into_any(), self.span.1.into_pyobject(py)?.into_any()],
        )?
        .repr()?
        .to_string();
        Ok(format!(
            "UnitSpanCoverage(span={}, records={}, first_uses={}, uncovered={}, foreign={})",
            span,
            self.records(py)?.repr()?.to_string(),
            self.first_uses(py)?.repr()?.to_string(),
            self.uncovered(py)?.repr()?.to_string(),
            self.foreign(py)?.repr()?.to_string(),
        ))
    }

    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        let span = PyTuple::new(
            py,
            [self.span.0.into_pyobject(py)?.into_any(), self.span.1.into_pyobject(py)?.into_any()],
        )?;
        let tup = PyTuple::new(
            py,
            [
                span.into_any(),
                self.records(py)?.into_any(),
                self.first_uses(py)?.into_any(),
                self.uncovered(py)?.into_any(),
                self.foreign(py)?.into_any(),
            ],
        )?;
        tup.hash()
    }

    fn __getnewargs__(
        &self,
    ) -> ((i64, i64), Vec<i64>, Vec<(i64, String)>, Vec<i64>, Vec<i64>) {
        (
            self.span,
            self.records.clone(),
            self.first_uses.clone(),
            self.uncovered.clone(),
            self.foreign.clone(),
        )
    }
}

struct InsnView {
    addr: i64,
    end: i64,
    raw: Vec<u8>,
    id: i64,
    branch_target: Option<i64>,
    far_call: Option<Py<PyAny>>,
    mnemonic: String,
}

fn insn_view(ins: &Bound<PyAny>) -> PyResult<InsnView> {
    let far = ins.getattr("far_call")?;
    Ok(InsnView {
        addr: ins.getattr("addr")?.extract::<i64>()?,
        end: ins.getattr("end")?.extract::<i64>()?,
        raw: bytes_of(&ins.getattr("raw")?)?,
        id: ins.getattr("id")?.extract::<i64>()?,
        branch_target: ins.getattr("branch_target")?.extract::<Option<i64>>()?,
        far_call: if far.is_none() { None } else { Some(far.unbind()) },
        mnemonic: ins.getattr("mnemonic")?.extract::<String>()?,
    })
}

fn far_pair(far: &Bound<PyAny>) -> PyResult<(i64, i64)> {
    let items = crate::tpu::unpack_exact(far, 2)?;
    Ok((items[0].extract::<i64>()?, items[1].extract::<i64>()?))
}

pub fn clean_runs(dirty: &HashSet<i64>, size: i64) -> Vec<(i64, i64)> {
    let mut runs = Vec::new();
    let mut start: Option<i64> = None;
    for k in 0..=size {
        if !dirty.contains(&k) {
            if start.is_none() {
                start = Some(k);
            }
        } else if let Some(a) = start.take() {
            runs.push((a, k));
        }
    }
    if let Some(a) = start {
        runs.push((a, size));
    }
    runs
}

pub fn tpl_matches_rs(
    seg: &[u8],
    base: i64,
    relocs: &HashSet<i64>,
    tpl: &[u8],
    max_windows: i64,
) -> bool {
    let end = ((seg.len() as i64) - WINDOW).max(0) as usize;
    let mut tried = 0i64;
    for off in (0..end).step_by(512) {
        if tried >= max_windows {
            break;
        }
        let win = &seg[off..off + WINDOW as usize];
        if win.iter().filter(|b| (0x20..0x7F).contains(*b)).count() > (WINDOW / 2) as usize {
            continue;
        }
        tried += 1;
        let lo = base.saturating_add(off as i64);
        let hi = lo.saturating_add(WINDOW);
        let mut dirty: HashSet<i64> = relocs
            .iter()
            .filter(|r| lo <= **r && **r < hi)
            .map(|r| r - lo)
            .collect();
        for d in dirty.clone() {
            dirty.insert(d + 1);
        }
        let keys: Vec<(i64, i64)> = clean_runs(&dirty, WINDOW)
            .into_iter()
            .filter(|(a, b)| b - a >= KEY_MIN)
            .collect();
        if keys.is_empty() {
            continue;
        }
        let mut best = keys[0];
        for run in &keys[1..] {
            if run.1 - run.0 > best.1 - best.0 {
                best = *run;
            }
        }
        let (a, b) = best;
        let key = &win[a as usize..b as usize];
        let mut pos = crate::stockunits::find_from(tpl, key, 0);
        while let Some(found) = pos {
            let start = found as i64 - a;
            if start >= 0 {
                if let Some(cand) = tpl.get(start as usize..(start + WINDOW) as usize) {
                    if cand.len() == WINDOW as usize
                        && cand
                            .iter()
                            .zip(win.iter())
                            .enumerate()
                            .all(|(k, (c, w))| dirty.contains(&(k as i64)) || c == w)
                    {
                        return true;
                    }
                }
            }
            pos = crate::stockunits::find_from(tpl, key, found + 1);
        }
    }
    false
}

pub fn startup_init_order_rs(
    prologue: &Bound<PyAny>,
    system_seg: i64,
) -> PyResult<Option<Vec<i64>>> {
    let n = prologue.len()? as i64;
    if n < 1 {
        return Ok(None);
    }
    let first = prologue.get_item(0)?;
    let first_far = first.getattr("far_call")?;
    if first_far.is_none()
        || first.getattr("id")?.extract::<i64>()? != x86_ids::X86_INS_LCALL
        || !first.getattr("reloc")?.is_truthy()?
    {
        return Ok(None);
    }
    let mut order: Vec<i64> = Vec::new();
    let mut pos = 1i64;
    while pos < n {
        let ins = prologue.get_item(pos as usize)?;
        let far = ins.getattr("far_call")?;
        if !far.is_none()
            && ins.getattr("id")?.extract::<i64>()? == x86_ids::X86_INS_LCALL
            && ins.getattr("reloc")?.is_truthy()?
        {
            let seg: i64 = far.get_item(0)?.extract()?;
            if seg != system_seg && !order.contains(&seg) {
                order.push(seg);
            }
            pos += 1;
            continue;
        }
        break;
    }
    if pos >= n {
        return Ok(None);
    }
    let head = prologue.get_item(pos as usize)?;
    if head.getattr("id")?.extract::<i64>()? == x86_ids::X86_INS_ENTER {
        return Ok(Some(order));
    }
    if head.getattr("text")?.extract::<String>()? != "push bp"
        || pos + 1 >= n
        || prologue.get_item((pos + 1) as usize)?.getattr("text")?.extract::<String>()?
            != "mov bp, sp"
    {
        return Ok(None);
    }
    Ok(Some(order))
}

pub fn proc_map_rs(unit: &Bound<PyAny>) -> PyResult<IndexMap<i64, String>> {
    let mut out = IndexMap::new();
    for attr in ["spans", "chunks"] {
        for item in unit.getattr(attr)?.try_iter()? {
            let (start, _): (i64, i64) = item?.extract()?;
            out.insert(start, format!("P{}", hex4(start)));
        }
    }
    Ok(out)
}

pub fn tile_tier2_rs(
    seg: &[u8],
    lo: i64,
    hi: i64,
    blocked: &HashSet<i64>,
    referenced: &HashSet<i64>,
) -> PyResult<Vec<(i64, Vec<u8>)>> {
    let mut found = Vec::new();
    let mut cursor = lo;
    while cursor < hi {
        let length = match seg.get(cursor as usize) {
            Some(b) if cursor >= 0 => *b as i64,
            _ => {
                return Err(pyo3::exceptions::PyIndexError::new_err("index out of range"));
            }
        };
        let end = cursor + length + 1;
        if end > hi || blocked.contains(&cursor) {
            return Ok(Vec::new());
        }
        let text = crate::stockunits::py_slice_bytes(seg, cursor + 1, end);
        if text.contains(&0) || !referenced.contains(&cursor) {
            return Ok(Vec::new());
        }
        if (cursor + 1..end).any(|off| blocked.contains(&off)) {
            return Ok(Vec::new());
        }
        found.push((cursor, text));
        cursor = end;
    }
    if cursor == hi && !found.is_empty() {
        Ok(found)
    } else {
        Ok(Vec::new())
    }
}

pub fn far_proc_ref_rs(
    py: Python<'_>,
    target_para: i64,
    target_off: i64,
    kinds: &Bound<PyAny>,
    maps: &Bound<PyAny>,
) -> PyResult<String> {
    let kind = kinds.call_method("get", (target_para,), None)?;
    if kind.extract::<String>().map(|s| s == "system").unwrap_or(false) {
        // system target: linkable form below
    } else {
        let empty = PyDict::new(py);
        let inner = maps.call_method("get", (target_para, empty), None)?;
        let name = inner.call_method("get", (target_off,), None)?;
        if !name.is_none() {
            let rendered: String = py
                .import("builtins")?
                .call_method("format", (&name, ""), None)?
                .extract()?;
            return Ok(format!("TPD{}.{}", hex4(target_para), rendered));
        }
    }
    if target_off != 0 {
        return Ok(format!("TPDR{} + {}h", hex4(target_para), hex4(target_off)));
    }
    Ok(format!("TPDR{}", hex4(target_para)))
}

pub fn bundled_tpls_rs(py: Python<'_>) -> PyResult<IndexMap<String, Vec<u8>>> {
    let root = crate::toolchain::repo_root(py)?;
    let mut out = IndexMap::new();
    for (version, name) in [("7.0", "tools/tp70/TURBO.TPL"), ("7.01", "tools/tp701/TURBO.TPL")] {
        let path = root.join(name);
        if path.is_file() {
            out.insert(
                version.to_string(),
                std::fs::read(&path).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::NotFound {
                        pyo3::exceptions::PyFileNotFoundError::new_err(e.to_string())
                    } else {
                        pyo3::exceptions::PyOSError::new_err(e.to_string())
                    }
                })?,
            );
        }
    }
    Ok(out)
}

struct ReachView {
    paragraph: i64,
    size: i64,
    roots: Vec<i64>,
    insns: Vec<InsnView>,
    code_offsets: HashSet<i64>,
}

fn reachability_view(reachability: &Bound<PyAny>) -> PyResult<ReachView> {
    if let Ok(native) = reachability.cast::<UnitReachability>() {
        let borrowed = native.borrow();
        let py = reachability.py();
        let mut insns = Vec::with_capacity(borrowed.instructions.len());
        for ins in &borrowed.instructions {
            insns.push(insn_view(&ins.bind_borrowed(py).to_owned())?);
        }
        return Ok(ReachView {
            paragraph: borrowed.paragraph,
            size: borrowed.size,
            roots: borrowed.roots.clone(),
            insns,
            code_offsets: borrowed.code_offsets.clone(),
        });
    }
    let mut insns = Vec::new();
    for item in reachability.getattr("instructions")?.try_iter()? {
        insns.push(insn_view(&item?)?);
    }
    let mut roots = Vec::new();
    for item in reachability.getattr("roots")?.try_iter()? {
        roots.push(item?.extract::<i64>()?);
    }
    Ok(ReachView {
        paragraph: reachability.getattr("paragraph")?.extract::<i64>()?,
        size: reachability.getattr("size")?.extract::<i64>()?,
        roots,
        insns,
        code_offsets: int_set(&reachability.getattr("code_offsets")?)?,
    })
}

fn edge_key(edge: &(i64, String, Option<i64>)) -> (i64, &str, i64) {
    (edge.0, edge.1.as_str(), edge.2.unwrap_or(-1))
}

pub fn unit_routines_rs(
    py: Python<'_>,
    reachability: &Bound<PyAny>,
) -> PyResult<UnitRoutineAnalysis> {
    let view = reachability_view(reachability)?;
    let mut instructions: HashMap<i64, usize> = HashMap::new();
    for (idx, ins) in view.insns.iter().enumerate() {
        instructions.insert(ins.addr, idx);
    }
    let mut entries: HashSet<i64> = view.roots.iter().copied().collect();
    for ins in &view.insns {
        if ins.id == x86_ids::X86_INS_CALL && !has_pfx(&ins.raw, b"\xf2") {
            if let Some(target) = ins.branch_target {
                if 0 <= target && target < view.size {
                    entries.insert(target);
                }
            }
        }
        if let Some(far) = &ins.far_call {
            let bound = far.bind_borrowed(py);
            let seg: i64 = bound.get_item(0)?.extract()?;
            if seg == view.paragraph {
                let off: i64 = bound.get_item(1)?.extract()?;
                if 0 <= off && off < view.size {
                    entries.insert(off);
                }
            }
        }
    }
    let mut routines: Vec<UnitRoutine> = Vec::new();
    let mut owners: HashMap<i64, HashSet<i64>> = HashMap::new();
    let mut sorted_entries: Vec<i64> = entries.iter().copied().collect();
    sorted_entries.sort();
    for entry in sorted_entries {
        let mut pending = vec![entry];
        let mut seen: HashSet<i64> = HashSet::new();
        let mut calls: HashSet<(i64, i64)> = HashSet::new();
        let mut exits: HashSet<(i64, String, Option<i64>)> = HashSet::new();
        let mut unresolved: HashSet<(i64, String, Option<i64>)> = HashSet::new();
        while let Some(cursor) = pending.pop() {
            let mut cursor = cursor;
            loop {
                if !(0 <= cursor && cursor < view.size) || seen.contains(&cursor) {
                    break;
                }
                let ins = match instructions.get(&cursor) {
                    Some(idx) => &view.insns[*idx],
                    None => {
                        unresolved.insert((cursor, "instruction not reached".to_string(), None));
                        break;
                    }
                };
                seen.insert(cursor);
                for offset in ins.addr..ins.end {
                    owners.entry(offset).or_default().insert(entry);
                }
                if let Some(far) = &ins.far_call {
                    let bound = far.bind_borrowed(py);
                    let (target_segment, target_offset) = far_pair(&bound)?;
                    let is_far_jump = ins.raw.first() == Some(&0xEA);
                    if is_far_jump {
                        if target_segment != view.paragraph {
                            exits.insert((ins.addr, "external far jump".to_string(), None));
                        } else if entries.contains(&target_offset) && target_offset != entry {
                            exits.insert((ins.addr, "tail jump".to_string(), Some(target_offset)));
                        } else {
                            pending.push(target_offset);
                        }
                        break;
                    }
                    cursor = ins.end;
                    continue;
                }
                if let Some(target) = ins.branch_target {
                    if ins.id == x86_ids::X86_INS_CALL && !has_pfx(&ins.raw, b"\xf2") {
                        calls.insert((ins.addr, target));
                        cursor = ins.end;
                        continue;
                    }
                    if ins.id == x86_ids::X86_INS_JMP && !has_pfx(&ins.raw, b"\xf2") {
                        if entries.contains(&target) && target != entry {
                            exits.insert((ins.addr, "tail jump".to_string(), Some(target)));
                        } else if 0 <= target && target < view.size {
                            pending.push(target);
                        } else {
                            unresolved.insert((
                                ins.addr,
                                "jump target outside unit".to_string(),
                                Some(target),
                            ));
                        }
                        break;
                    }
                    if 0 <= target && target < view.size {
                        pending.push(target);
                    } else {
                        unresolved.insert((
                            ins.addr,
                            "branch target outside unit".to_string(),
                            Some(target),
                        ));
                    }
                } else if (ins.id == x86_ids::X86_INS_JMP && !has_pfx(&ins.raw, b"\xf2"))
                    || ins.id == x86_ids::X86_INS_LJMP
                {
                    exits.insert((ins.addr, "indirect jump".to_string(), None));
                    unresolved.insert((ins.addr, "indirect jump".to_string(), None));
                    break;
                } else if (ins.id == x86_ids::X86_INS_CALL && !has_pfx(&ins.raw, b"\xf2"))
                    || ins.id == x86_ids::X86_INS_LCALL
                {
                    unresolved.insert((ins.addr, "indirect call".to_string(), None));
                }
                if (ins.id == x86_ids::X86_INS_RET && !has_pfx(&ins.raw, b"\xf2\xf3"))
                    || (ins.id == x86_ids::X86_INS_RETF && !has_pfx(&ins.raw, b"\xf2"))
                    || ins.id == x86_ids::X86_INS_IRET
                    || ins.id == x86_ids::X86_INS_HLT
                {
                    exits.insert((ins.addr, ins.mnemonic.clone(), None));
                    break;
                }
                cursor = ins.end;
            }
        }
        let mut calls: Vec<(i64, i64)> = calls.into_iter().collect();
        calls.sort();
        let mut exits: Vec<(i64, String, Option<i64>)> = exits.into_iter().collect();
        exits.sort_by(|a, b| edge_key(a).cmp(&edge_key(b)));
        let mut unresolved: Vec<(i64, String, Option<i64>)> =
            unresolved.into_iter().collect();
        unresolved.sort_by(|a, b| edge_key(a).cmp(&edge_key(b)));
        routines.push(UnitRoutine {
            entry,
            code_offsets: owners
                .iter()
                .filter(|(_, starts)| starts.contains(&entry))
                .map(|(offset, _)| *offset)
                .collect(),
            calls,
            exits,
            unresolved,
        });
    }
    let shared: HashSet<i64> = owners
        .iter()
        .filter(|(_, starts)| starts.len() > 1)
        .map(|(offset, _)| *offset)
        .collect();
    let owned: HashSet<i64> = owners.keys().copied().collect();
    let mut wrapped: Vec<Py<PyAny>> = Vec::with_capacity(routines.len());
    for routine in routines {
        wrapped.push(Py::new(py, routine)?.into_any());
    }
    Ok(UnitRoutineAnalysis {
        routines: wrapped,
        shared_offsets: shared,
        unowned_code_offsets: view.code_offsets.difference(&owned).copied().collect(),
    })
}

struct RoutineElem {
    entry: i64,
    code_offsets: HashSet<i64>,
}

fn routine_elem(routine: &Bound<PyAny>) -> PyResult<RoutineElem> {
    if let Ok(native) = routine.cast::<UnitRoutine>() {
        let borrowed = native.borrow();
        return Ok(RoutineElem {
            entry: borrowed.entry,
            code_offsets: borrowed.code_offsets.clone(),
        });
    }
    Ok(RoutineElem {
        entry: routine.getattr("entry")?.extract::<i64>()?,
        code_offsets: int_set(&routine.getattr("code_offsets")?)?,
    })
}

pub fn unit_layout_rs(
    py: Python<'_>,
    data: &[u8],
    paragraph: i64,
    reachability: &Bound<PyAny>,
    routines: &Bound<PyAny>,
    candidates: &Bound<PyAny>,
) -> PyResult<UnitLayout> {
    let (reach_para, reach_size, code_offsets, ambiguous_offsets) =
        if let Ok(native) = reachability.cast::<UnitReachability>() {
            let borrowed = native.borrow();
            (
                borrowed.paragraph,
                borrowed.size,
                borrowed.code_offsets.clone(),
                borrowed.ambiguous_offsets.clone(),
            )
        } else {
            (
                reachability.getattr("paragraph")?.extract::<i64>()?,
                reachability.getattr("size")?.extract::<i64>()?,
                int_set(&reachability.getattr("code_offsets")?)?,
                int_set(&reachability.getattr("ambiguous_offsets")?)?,
            )
        };
    if reach_para != paragraph {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "unit reachability does not match the requested segment",
        ));
    }
    let mut routine_elems: Vec<RoutineElem> = Vec::new();
    let routines_list = routines.getattr("routines")?;
    for item in routines_list.try_iter()? {
        routine_elems.push(routine_elem(&item?)?);
    }
    let shared_offsets = int_set(&routines.getattr("shared_offsets")?)?;
    let mut cands: Vec<(i64, usize)> = Vec::new();
    for item in candidates.try_iter()? {
        let record = item?;
        let (offset, text) = if let Ok(native) = record.cast::<UnitString>() {
            let borrowed = native.borrow();
            (borrowed.offset, borrowed.text.clone())
        } else {
            (
                record.getattr("offset")?.extract::<i64>()?,
                bytes_of(&record.getattr("text")?)?,
            )
        };
        cands.push((offset, text.len()));
    }
    let mz = crate::mz::parse_mz(py, data)?;
    let mut relocs: Vec<i64> = mz
        .relocs
        .iter()
        .filter(|(holder, offset)| {
            *holder == paragraph && 0 <= *offset && *offset < reach_size
        })
        .map(|(_, offset)| *offset)
        .collect();
    relocs.sort();
    let mut owners: HashMap<i64, Vec<i64>> = HashMap::new();
    for routine in &routine_elems {
        for offset in &routine.code_offsets {
            owners.entry(*offset).or_default().push(routine.entry);
        }
    }
    let mut regions: Vec<UnitRegion> = Vec::new();
    let mut cursor = 0i64;
    while cursor < reach_size {
        let kind = if ambiguous_offsets.contains(&cursor) {
            "ambiguous"
        } else if code_offsets.contains(&cursor) {
            "code"
        } else {
            "unknown"
        };
        let mut stop = cursor + 1;
        while stop < reach_size {
            let next_kind = if ambiguous_offsets.contains(&stop) {
                "ambiguous"
            } else if code_offsets.contains(&stop) {
                "code"
            } else {
                "unknown"
            };
            if next_kind != kind {
                break;
            }
            stop += 1;
        }
        let mut entries: Vec<i64> = owners
            .iter()
            .filter(|(offset, _)| cursor <= **offset && **offset < stop)
            .flat_map(|(_, list)| list.iter().copied())
            .collect::<HashSet<i64>>()
            .into_iter()
            .collect();
        entries.sort();
        let shared = (cursor..stop).any(|offset| shared_offsets.contains(&offset));
        let region_relocs: Vec<i64> = relocs
            .iter()
            .filter(|offset| cursor <= **offset && **offset < stop)
            .copied()
            .collect();
        let region_cands: Vec<i64> = cands
            .iter()
            .filter(|(offset, len)| {
                *offset < stop && offset + (*len as i64) + 1 > cursor
            })
            .map(|(offset, _)| *offset)
            .collect();
        regions.push(UnitRegion {
            start: cursor,
            end: stop,
            kind: kind.to_string(),
            entries,
            shared,
            relocs: region_relocs,
            candidates: region_cands,
        });
        cursor = stop;
    }
    let mut wrapped: Vec<Py<PyAny>> = Vec::with_capacity(regions.len());
    for region in regions {
        wrapped.push(Py::new(py, region)?.into_any());
    }
    Ok(UnitLayout { paragraph, size: reach_size, regions: wrapped })
}

pub mod bridge {
    use pyo3::prelude::*;
    use pyo3::types::PyBytes;

    #[pyfunction]
    fn clean_runs(dirty: &Bound<PyAny>, size: i64) -> PyResult<Vec<(i64, i64)>> {
        Ok(super::clean_runs(&super::int_set(dirty)?, size))
    }

    #[pyfunction]
    fn tpl_matches(
        seg: &Bound<PyAny>,
        base: i64,
        relocs: &Bound<PyAny>,
        tpl: &Bound<PyAny>,
        max_windows: i64,
    ) -> PyResult<bool> {
        let seg = super::bytes_of(seg)?;
        let relocs = super::int_set(relocs)?;
        let tpl = super::bytes_of(tpl)?;
        Ok(super::tpl_matches_rs(&seg, base, &relocs, &tpl, max_windows))
    }

    #[pyfunction]
    fn startup_init_order(
        prologue: &Bound<PyAny>,
        system_seg: i64,
    ) -> PyResult<Option<Vec<i64>>> {
        super::startup_init_order_rs(prologue, system_seg)
    }

    #[pyfunction]
    fn unit_name(paragraph: i64) -> String {
        format!("TPD{}", super::hex4(paragraph))
    }

    #[pyfunction]
    fn proc_name(entry: i64) -> String {
        format!("P{}", super::hex4(entry))
    }

    #[pyfunction]
    fn proc_map(unit: &Bound<PyAny>) -> PyResult<indexmap::IndexMap<i64, String>> {
        super::proc_map_rs(unit)
    }

    #[pyfunction]
    fn tile_tier2(
        seg: &Bound<PyAny>,
        lo: i64,
        hi: i64,
        blocked: &Bound<PyAny>,
        referenced: &Bound<PyAny>,
    ) -> PyResult<Vec<(i64, Vec<u8>)>> {
        let seg = super::bytes_of(seg)?;
        let blocked = super::int_set(blocked)?;
        let referenced = super::int_set(referenced)?;
        super::tile_tier2_rs(&seg, lo, hi, &blocked, &referenced)
    }

    #[pyfunction]
    fn far_proc_ref(
        py: Python<'_>,
        target_para: i64,
        target_off: i64,
        kinds: &Bound<PyAny>,
        maps: &Bound<PyAny>,
    ) -> PyResult<String> {
        super::far_proc_ref_rs(py, target_para, target_off, kinds, maps)
    }

    #[pyfunction]
    fn bundled_tpls(py: Python<'_>) -> PyResult<indexmap::IndexMap<String, Vec<u8>>> {
        super::bundled_tpls_rs(py)
    }

    #[pyfunction]
    fn unit_routines(
        py: Python<'_>,
        reachability: &Bound<PyAny>,
    ) -> PyResult<super::UnitRoutineAnalysis> {
        super::unit_routines_rs(py, reachability)
    }

    #[pyfunction]
    fn unit_layout(
        py: Python<'_>,
        data: &Bound<PyAny>,
        paragraph: i64,
        reachability: &Bound<PyAny>,
        routines: &Bound<PyAny>,
        candidates: &Bound<PyAny>,
    ) -> PyResult<super::UnitLayout> {
        let data = super::bytes_of(data)?;
        super::unit_layout_rs(py, &data, paragraph, reachability, routines, candidates)
    }

    /// Unpack one pair with exact errors.
    fn unpack_pair_sg<'py>(
        item: &Bound<'py, PyAny>,
    ) -> PyResult<[Bound<'py, PyAny>; 2]> {
        let parts = crate::tpu::unpack_exact(item, 2)?;
        Ok([parts[0].clone(), parts[1].clone()])
    }

    #[pyfunction]
    fn analyse_unit(
        py: Python<'_>,
        data: &Bound<PyAny>,
        paragraph: i64,
    ) -> PyResult<super::UnitAnalysis> {
        use pyo3::exceptions::PyValueError;
        use std::collections::HashSet;

        let segments = py.import("tpdecomp.segments")?;
        let reconstruct = py.import("tpdecomp.reconstruct")?;
        let art = segments.getattr("detect")?.call1((data,))?;
        if !art.getattr("kind")?.eq("exe")? || !art.getattr("version")?.eq("7.0")? {
            return Err(PyValueError::new_err("unit analysis needs a TP 7.0 EXE"));
        }
        let mz = crate::mz::parse_mz(py, &super::bytes_of(data)?)?;
        let end = mz.relocation_segment_ranges().into_iter()
            .find_map(|(start, end)| (start == paragraph).then_some(end))
            .ok_or_else(|| {
                let sign = if paragraph < 0 { "-" } else { "" };
                PyValueError::new_err(format!(
                    "paragraph {sign}{:#x} starts no segment", paragraph.unsigned_abs()
                ))
            })?;
        let base = paragraph * 16;
        let size = (end - paragraph) * 16;
        let segment = mz.image.get(base as usize..(end as usize * 16).min(mz.image.len()))
            .unwrap_or_default();
        let segment_arg = PyBytes::new(py, segment);
        let relocs: HashSet<_> = mz.reloc_linear().into_iter()
            .filter(|site| (base..base + size).contains(site))
            .map(|site| site - base).collect();
        let relocs = relocs.into_pyobject(py)?;
        let mut spans: Vec<(i64, i64)> = Vec::new();
        for item in reconstruct.getattr("_procedure_spans")?
            .call1((&segment_arg,))?.try_iter()?
        {
            let (start, stop) = item?.extract()?;
            if spans.last().is_none_or(|&(_, end)| start >= end) {
                spans.push((start, stop));
            }
        }
        let mut chunks = Vec::new();
        let mut prev = 0;
        let disassemble = segments.getattr("disassemble")?;
        let chunk_bounds = reconstruct.getattr("_chunk_bounds")?;
        for (start, stop) in spans.iter().copied().chain(std::iter::once((size, size))) {
            if start > prev {
                let lo = (prev as usize).min(segment.len());
                let hi = (start as usize).min(segment.len());
                let insns = disassemble.call1((PyBytes::new(py, &segment[lo..hi]),
                                                prev, &relocs))?;
                for result in chunk_bounds.call1((&segment_arg, insns, prev, start))?.try_iter()? {
                    chunks.push(result?.extract()?);
                }
            }
            prev = prev.max(stop);
        }
        let init = segments.getattr("unit_init_entries")?.call1((data,))?
            .call_method1("get", (paragraph,))?.extract()?;
        Ok(super::UnitAnalysis::new(paragraph, size, init, spans, chunks))
    }

    #[pyfunction]
    fn unit_reachability(
        py: Python<'_>,
        data: &Bound<PyAny>,
        paragraph: i64,
    ) -> PyResult<super::UnitReachability> {
        use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
        use super::has_pfx;
        use crate::x86_ids::*;

        let module = py.import("tpdecomp.segments")?;
        let analysis = module.getattr("analyse_unit")?.call1((data, paragraph))?;
        let analysis = analysis.extract::<PyRef<'_, super::UnitAnalysis>>()?;
        let size = analysis.size;
        let mz = crate::mz::parse_mz(py, &super::bytes_of(data)?)?;
        let base = paragraph * 16;
        let segment = mz.image.get(base as usize..(base + size) as usize)
            .unwrap_or_else(|| mz.image.get(base as usize..).unwrap_or_default());
        let relocs: HashSet<_> = mz.relocs.iter()
            .filter_map(|&(holder, offset)| (holder == paragraph).then_some(offset))
            .collect();

        let mut roots = BTreeSet::new();
        let mut unresolved = BTreeSet::new();
        for target in analysis.spans.iter().map(|&(start, _)| start).chain(analysis.init) {
            if (0..size).contains(&target) {
                roots.insert(target);
            } else {
                unresolved.insert((target, "entry outside unit", Some(target)));
            }
        }
        for &(holder, offset) in &mz.relocs {
            let site = holder * 16 + offset;
            if site < 3 || site + 2 > mz.image.len() as i64
                || mz.image[site as usize - 3] != 0x9a
                || i64::from(mz.word(py, site)?) != paragraph
            {
                continue;
            }
            let target = i64::from(mz.word(py, site - 2)?);
            if (0..size).contains(&target) {
                roots.insert(target);
            } else {
                unresolved.insert((target, "entry outside unit", Some(target)));
            }
        }

        let mut pending: VecDeque<_> = roots.iter().copied().collect();
        let mut scheduled: HashSet<_> = roots.iter().copied().collect();
        let mut decoded = BTreeMap::new();
        let mut owners = HashMap::<i64, usize>::new();
        while let Some(mut cursor) = pending.pop_front() {
            while (0..size).contains(&cursor) && !decoded.contains_key(&cursor) {
                let code = segment.get(cursor as usize..).unwrap_or_default();
                let instruction = crate::s6::disassemble_rs(
                    &code[..code.len().min(15)], cursor, &relocs
                ).into_iter().next();
                let Some(ins) = instruction.filter(|ins| ins.addr == cursor && ins.id != 0)
                    else {
                        unresolved.insert((cursor, "undecodable byte", None));
                        break;
                    };
                let end = cursor + ins.raw.len() as i64;
                for offset in cursor..end {
                    *owners.entry(offset).or_default() += 1;
                }
                let jump = ins.id == X86_INS_JMP && !has_pfx(&ins.raw, b"\xf2");
                let call = ins.id == X86_INS_CALL && !has_pfx(&ins.raw, b"\xf2");
                let mut schedule = |target, reason| {
                    if (0..size).contains(&target) {
                        if scheduled.insert(target) {
                            pending.push_back(target);
                        }
                    } else {
                        unresolved.insert((cursor, reason, Some(target)));
                    }
                };
                let mut stop = false;
                if let Some((target_segment, target)) = ins.far_call {
                    stop = ins.raw.first() == Some(&0xea);
                    if target_segment == paragraph {
                        schedule(target, "far target outside unit");
                    } else if stop {
                        unresolved.insert((cursor, "external far jump", None));
                    }
                } else if let Some(target) = ins.branch_target {
                    let reason = if jump {
                        "jump target outside unit"
                    } else if call {
                        "call target outside unit"
                    } else {
                        "branch target outside unit"
                    };
                    schedule(target, reason);
                    stop = jump;
                } else if jump || ins.id == X86_INS_LJMP {
                    unresolved.insert((cursor, "indirect jump", None));
                    stop = true;
                } else if call || ins.id == X86_INS_LCALL {
                    unresolved.insert((cursor, "indirect call", None));
                }
                stop |= (ins.id == X86_INS_RET && !has_pfx(&ins.raw, b"\xf2\xf3"))
                    || (ins.id == X86_INS_RETF && !has_pfx(&ins.raw, b"\xf2"))
                    || ins.id == X86_INS_IRET || ins.id == X86_INS_HLT;
                decoded.insert(cursor, ins);
                if stop {
                    break;
                }
                cursor = end;
            }
        }
        let mut code_offsets = HashSet::new();
        let mut ambiguous_offsets = HashSet::new();
        let unknown_offsets = (0..size).filter(|offset| !owners.contains_key(offset)).collect();
        for (offset, count) in owners {
            if count == 1 {
                code_offsets.insert(offset);
            } else {
                ambiguous_offsets.insert(offset);
            }
        }
        let cls = py.import("tpdecomp.disasm")?.getattr("Insn")?;
        let mut instructions = Vec::with_capacity(decoded.len());
        for ins in decoded.into_values() {
            instructions.push(cls.call1((ins.addr, PyBytes::new(py, &ins.raw),
                ins.mnemonic, ins.op_str, ins.reloc, ins.branch_target, ins.far_call, ins.id,
            ))?.unbind());
        }
        Ok(super::UnitReachability {
            paragraph, size, roots: roots.into_iter().collect(), instructions,
            code_offsets, ambiguous_offsets, unknown_offsets,
            unresolved: unresolved.into_iter()
                .map(|(source, reason, target)| (source, reason.to_owned(), target)).collect(),
        })
    }

    #[pyfunction]
    #[pyo3(signature = (data, paragraph, reachability=None))]
    fn unit_strings(
        py: Python<'_>,
        data: &Bound<PyAny>,
        paragraph: i64,
        reachability: Option<PyRef<'_, super::UnitReachability>>,
    ) -> PyResult<Vec<super::UnitString>> {
        use pyo3::exceptions::PyValueError;
        use pyo3::types::{PyDict, PyList};
        use std::collections::HashSet;

        let module = py.import("tpdecomp.segments")?;
        let reconstruct = py.import("tpdecomp.reconstruct")?;
        let art = module.getattr("detect")?.call1((data,))?;
        if !art.getattr("kind")?.eq("exe")? || !art.getattr("version")?.eq("7.0")? {
            return Err(PyValueError::new_err("unit strings need a TP 7.0 EXE"));
        }
        let mz = crate::mz::parse_mz(py, &super::bytes_of(data)?)?;
        let end = mz.relocation_segment_ranges().into_iter()
            .find_map(|(start, end)| (start == paragraph).then_some(end))
            .ok_or_else(|| {
                let sign = if paragraph < 0 { "-" } else { "" };
                PyValueError::new_err(format!(
                    "paragraph {sign}{:#x} starts no segment", paragraph.unsigned_abs()
                ))
            })?;
        let segment = crate::stockunits::py_slice_bytes(&mz.image, paragraph * 16, end * 16);
        let size = segment.len() as i64;
        if reachability.as_ref()
            .is_some_and(|trace| trace.paragraph != paragraph || trace.size != size)
        {
            return Err(PyValueError::new_err(
                "unit reachability does not match the requested segment"
            ));
        }
        let bytes = PyBytes::new(py, &segment);
        let spans: Vec<(i64, i64)> = reconstruct.getattr("_procedure_spans")?
            .call1((&bytes,))?.extract()?;
        let relocs: HashSet<_> = mz.relocs.iter().filter_map(|&(holder, offset)| {
            (holder == paragraph && offset + 2 <= size).then_some(offset)
        }).collect();
        let mut blocked: HashSet<_> = spans.iter().flat_map(|&(start, end)| start..end).collect();
        for &offset in &relocs {
            blocked.extend((offset - 1).max(0)..offset + 2);
        }
        let disassemble = module.getattr("disassemble")?;
        let reloc_args = relocs.into_pyobject(py)?;
        let insns = PyList::empty(py);
        let local = PyList::empty(py);
        for (start, end) in spans {
            let code = crate::stockunits::py_slice_bytes(&segment, start, end);
            for ins in disassemble.call1((PyBytes::new(py, &code), start, &reloc_args))?.try_iter()? {
                let ins = ins?;
                if ins.getattr("far_call")?.is_none() {
                    local.append(&ins)?;
                }
                insns.append(ins)?;
            }
        }
        let referenced = reconstruct.getattr("_direct_references")?.call1((local,))?;
        let kwargs = PyDict::new(py);
        kwargs.set_item("anchored_starts",
                       reconstruct.getattr("_code_string_uses")?.call1((insns,))?)?;
        let runs = reconstruct.getattr("_pascal_string_runs")?
            .call((&bytes, blocked.clone(), &referenced), Some(&kwargs))?;
        let string_kind = reconstruct.getattr("_string_kind")?;
        let make = |offset, text: Vec<u8>, run| -> PyResult<super::UnitString> {
            let end = offset + text.len() as i64 + 1;
            let code = reachability.as_ref().is_some_and(|trace| {
                (offset..end).any(|byte| trace.code_offsets.contains(&byte))
            });
            let ambiguous = reachability.as_ref().is_some_and(|trace| {
                (offset..end).any(|byte| trace.ambiguous_offsets.contains(&byte))
            });
            let kind = string_kind.call1((offset, PyBytes::new(py, &text), &referenced))?
                .extract()?;
            Ok(super::UnitString::new(offset, text, kind, run, code, ambiguous))
        };
        let mut records = Vec::new();
        for item in runs.try_iter()? {
            let (run, entries): (i64, Vec<(i64, Vec<u8>)>) = item?.extract()?;
            for (offset, text) in entries {
                records.push(make(offset, text, run)?);
            }
        }
        let mut taken: Vec<_> = records.iter().map(|record| {
            (record.offset, record.offset + record.text.len() as i64 + 1)
        }).collect();
        taken.sort_unstable();
        let referenced = super::int_set(&referenced)?;
        let mut tile = |lo, hi| -> PyResult<()> {
            for (offset, text) in super::tile_tier2_rs(&segment, lo, hi, &blocked, &referenced)? {
                records.push(make(offset, text, lo)?);
            }
            Ok(())
        };
        let analysis = module.getattr("analyse_unit")?.call1((data, paragraph))?;
        let spans: Vec<(i64, i64)> = analysis.getattr("spans")?.extract()?;
        let mut previous = 0;
        for (start, stop) in spans {
            let mut cursor = previous;
            previous = stop;
            for &(taken_lo, taken_hi) in &taken {
                if taken_hi <= cursor || taken_lo >= start {
                    continue;
                }
                if taken_lo > cursor {
                    tile(cursor, taken_lo)?;
                }
                cursor = cursor.max(taken_hi);
            }
            if cursor < start {
                tile(cursor, start)?;
            }
        }
        records.sort_by_key(|record| record.offset);
        Ok(records)
    }

    #[pyfunction]
    fn unit_run_coverage(
        py: Python<'_>,
        data: &Bound<PyAny>,
        paragraph: i64,
    ) -> PyResult<Py<PyAny>> {
        use pyo3::exceptions::PyException;
        use pyo3::types::{PyDict, PyTuple};
        use std::collections::{HashMap, HashSet};

        let module = py.import("tpdecomp.segments")?;
        let analysis = module.getattr("analyse_unit")?.call1((data, paragraph))?;
        let analysis = analysis.extract::<PyRef<'_, super::UnitAnalysis>>()?;
        let mz = crate::mz::parse_mz(py, &super::bytes_of(data)?)?;
        let base = paragraph * 16;
        let segment = crate::stockunits::py_slice_bytes(&mz.image, base, base + analysis.size);
        let relocs: Vec<_> = mz.relocs.iter()
            .filter_map(|&(holder, offset)| (holder == paragraph).then_some(offset)).collect();
        let linked = py.import("tpdecomp.reconstruct")?.getattr("analyse")?.call1((data,))?;
        let system: Option<i64> = crate::tpu::unpack_exact(&linked, 5)?[2].extract()?;
        let helpers = match system.and_then(|system| {
            mz.relocation_segment_ranges().into_iter()
                .find(|&(start, _)| start == system)
        }) {
            Some((lo, hi)) => module.getattr("shape_offsets")?.call1((
                PyBytes::new(py, &crate::stockunits::py_slice_bytes(&mz.image, lo * 16, hi * 16)),
            ))?,
            None => PyDict::new(py).into_any(),
        };
        let records: Vec<i64> = module.getattr("unit_strings")?.call1((data, paragraph))?
            .try_iter()?.map(|record| record?.getattr("offset")?.extract()).collect::<PyResult<_>>()?;
        let write = module.getattr("write_stmt")?;
        let assign = module.getattr("str_const_assign")?;
        let compare = module.getattr("str_eq_cmp")?;
        let disassemble = module.getattr("disassemble")?;
        let mut sites = Vec::new();
        let mut users = HashMap::<i64, Vec<usize>>::new();
        for (index, &(start, end)) in analysis.spans.iter().enumerate() {
            let relocs: HashSet<_> = relocs.iter().copied()
                .filter(|offset| (start..end).contains(offset)).collect();
            let code = crate::stockunits::py_slice_bytes(&segment, start, end);
            let body = disassemble.call1((PyBytes::new(py, &code), start, relocs))?;
            let mut first = Vec::new();
            let mut seen = HashSet::new();
            for pos in 0..body.len()? {
                let mut record = |offset, family: &str| {
                    if seen.insert(offset) {
                        first.push((offset, family.to_owned()));
                        users.entry(offset).or_default().push(index);
                        true
                    } else {
                        false
                    }
                };
                let found = write.call1((&body, pos, &helpers))?;
                if !found.is_none() {
                    for group in found.get_item(1)?.try_iter()? {
                        let group = group?;
                        if group.get_item(0)?.eq("str")? && group.get_item(1)?.eq("cs")? {
                            record(group.get_item(2)?.extract()?, "write");
                        }
                    }
                    continue;
                }
                for (recognizer, family) in [(&assign, "strassign"), (&compare, "str_eq")] {
                    let found = match recognizer.call1((&body, pos, &helpers)) {
                        Ok(value) => value,
                        Err(error) if error.is_instance_of::<PyException>(py) => continue,
                        Err(error) => return Err(error),
                    };
                    if !found.is_none() && record(found.get_item(1)?.extract()?, family) {
                        break;
                    }
                }
            }
            sites.push(first);
        }
        let mut out = Vec::new();
        let mut previous = 0;
        for (index, (span, first)) in analysis.spans.iter().copied().zip(sites).enumerate() {
            let run: Vec<_> = records.iter().copied()
                .filter(|offset| (previous..span.0).contains(offset)).collect();
            let uncovered = run.iter().copied()
                .filter(|offset| !first.iter().any(|(seen, _)| offset == seen)).collect();
            let foreign = run.iter().copied().filter(|offset| {
                users.get(offset).is_some_and(|users| users.iter().any(|&user| user != index))
            }).collect();
            out.push(Py::new(py, super::UnitSpanCoverage::new(
                span, run, first, uncovered, foreign
            ))?);
            previous = span.1;
        }
        Ok(PyTuple::new(py, out)?.into_any().unbind())
    }

    /// `segments.unit_init_entries` twin: paragraph -> init offset.
    #[pyfunction]
    fn unit_init_entries(
        py: Python<'_>,
        data: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let segments = py.import("tpdecomp.segments")?;
        let analyse = py.import("tpdecomp.reconstruct")?.getattr("analyse")?;
        let art = segments.getattr("detect")?.call1((data,))?;
        if !art.getattr("kind")?.eq("exe")?
            || !art.getattr("version")?.eq("7.0")?
        {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "unit init tracing needs a TP 7.0 EXE",
            ));
        }
        let res = analyse.call1((data,))?;
        let parts = crate::tpu::unpack_exact(&res, 5)?;
        let split = &parts[1];
        let inits = pyo3::types::PyDict::new(py);
        for ins in split.getattr("prologue")?.try_iter()? {
            let ins = ins?;
            if ins.getattr("text")?.eq("push bp")?
                || ins.getattr("id")?.eq(segments.getattr("X86_INS_ENTER")?)?
            {
                break;
            }
            if ins.getattr("far_call")?.is_none() {
                continue;
            }
            let pair = unpack_pair_sg(&ins.getattr("far_call")?)?;
            inits.call_method1("setdefault", (&pair[0], &pair[1]))?;
        }
        Ok(inits.into_any().unbind())
    }

    /// `segments.qualify_segments` twin: kind per relocation span.
    #[pyfunction]
    fn qualify_segments(
        py: Python<'_>,
        data: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let segments = py.import("tpdecomp.segments")?;
        let builtins = py.import("builtins")?;
        let op = py.import("operator")?;
        let analyse = py.import("tpdecomp.reconstruct")?.getattr("analyse")?;
        let art = segments.getattr("detect")?.call1((data,))?;
        if !art.getattr("kind")?.eq("exe")?
            || !art.getattr("version")?.eq("7.0")?
        {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "segment qualification needs a TP 7.0 EXE",
            ));
        }
        let mz = segments.getattr("parse_mz")?.call1((data,))?;
        let res = analyse.call1((data,))?;
        let parts = crate::tpu::unpack_exact(&res, 5)?;
        let system_seg = &parts[2];
        let relocs = pyo3::types::PySet::empty(py)?;
        for item in mz.getattr("relocs")?.try_iter()? {
            let item = item?;
            let pair = unpack_pair_sg(&item)?;
            relocs.add(op.call_method1(
                "add",
                (
                    op.call_method1("mul", (&pair[0], 16))?,
                    &pair[1],
                ),
            )?)?;
        }
        let tpls = segments.getattr("bundled_tpls")?.call0()?;
        let out = pyo3::types::PyList::empty(py);
        for item in mz
            .call_method0("relocation_segment_ranges")?
            .try_iter()?
        {
            let item = item?;
            let pair = unpack_pair_sg(&item)?;
            let start = &pair[0];
            let end = &pair[1];
            let base =
                op.call_method1("mul", (start, 16))?;
            let size = op.call_method1(
                "mul",
                (op.call_method1("sub", (end, start))?, 16),
            )?;
            let seg = mz.getattr("image")?.get_item(
                builtins.getattr("slice")?.call1((
                    &base,
                    op.call_method1("add", (&base, &size))?,
                    py.None(),
                ))?,
            )?;
            let mut inside: Vec<Bound<PyAny>> = Vec::new();
            for r in relocs.try_iter()? {
                let r = r?;
                if base.le(&r)?
                    && r.lt(op.call_method1("add", (&base, &size))?)?
                {
                    inside.push(r);
                }
            }
            let mut zeros: i64 = 0;
            for b in seg.try_iter()? {
                if b?.eq(0)? {
                    zeros += 1;
                }
            }
            let mut ascii_hits: i64 = 0;
            for b in seg.try_iter()? {
                let b = b?;
                if b.ge(0x20)? && b.lt(0x7F)? {
                    ascii_hits += 1;
                }
            }
            let mut far_calls: i64 = 0;
            for i in segments
                .getattr("disassemble")?
                .call1((
                    &seg,
                    0,
                    pyo3::types::PySet::empty(py)?,
                ))?
                .try_iter()?
            {
                let i = i?;
                if !i.getattr("far_call")?.is_none() {
                    far_calls += 1;
                }
            }
            let segsize: i64 = seg.len()? as i64;
            let share = ascii_hits * 100
                / std::cmp::max(segsize, 1);
            let mut hit = py.None().into_bound(py).into_any();
            let mut kind = "unit".into_pyobject(py)?.into_any();
            if start.eq(mz.getattr("cs")?)? {
                kind = "main".into_pyobject(py)?.into_any();
            } else if inside.is_empty() && zeros * 2 >= segsize {
                kind = "filler".into_pyobject(py)?.into_any();
            } else if !system_seg.is_none()
                && start.le(system_seg)?
                && system_seg.lt(end)?
            {
                kind = "system".into_pyobject(py)?.into_any();
                for item in tpls.call_method0("items")?.try_iter()? {
                    let item = item?;
                    let pair = unpack_pair_sg(&item)?;
                    if segments
                        .getattr("tpl_matches")?
                        .call1((&seg, &base, &relocs, &pair[1],))?
                        .is_truthy()?
                    {
                        hit = pair[0].clone();
                        break;
                    }
                }
            } else {
                for item in tpls.call_method0("items")?.try_iter()? {
                    let item = item?;
                    let pair = unpack_pair_sg(&item)?;
                    if segments
                        .getattr("tpl_matches")?
                        .call1((&seg, &base, &relocs, &pair[1],))?
                        .is_truthy()?
                    {
                        hit = pair[0].clone();
                        break;
                    }
                }
                if !hit.is_none() {
                    kind = "system".into_pyobject(py)?.into_any();
                }
            }
            out.append(segments.getattr("Segment")?.call1((
                start,
                size,
                kind,
                share,
                far_calls,
                hit,
            ))?)?;
        }
        Ok(out.into_any().unbind())
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_class::<super::Segment>()?;
        m.add_class::<super::UnitAnalysis>()?;
        m.add_class::<super::UnitReachability>()?;
        m.add_class::<super::UnitRoutine>()?;
        m.add_class::<super::UnitRoutineAnalysis>()?;
        m.add_class::<super::UnitRegion>()?;
        m.add_class::<super::UnitLayout>()?;
        m.add_class::<super::UnitString>()?;
        m.add_class::<super::UnitSpanCoverage>()?;
        m.add_function(wrap_pyfunction!(clean_runs, m)?)?;
        m.add_function(wrap_pyfunction!(tpl_matches, m)?)?;
        m.add_function(wrap_pyfunction!(startup_init_order, m)?)?;
        m.add_function(wrap_pyfunction!(unit_name, m)?)?;
        m.add_function(wrap_pyfunction!(proc_name, m)?)?;
        m.add_function(wrap_pyfunction!(proc_map, m)?)?;
        m.add_function(wrap_pyfunction!(tile_tier2, m)?)?;
        m.add_function(wrap_pyfunction!(far_proc_ref, m)?)?;
        m.add_function(wrap_pyfunction!(bundled_tpls, m)?)?;
        m.add_function(wrap_pyfunction!(unit_routines, m)?)?;
        m.add_function(wrap_pyfunction!(unit_layout, m)?)?;
        m.add_function(wrap_pyfunction!(unit_init_entries, m)?)?;
        m.add_function(wrap_pyfunction!(analyse_unit, m)?)?;
        m.add_function(wrap_pyfunction!(unit_reachability, m)?)?;
        m.add_function(wrap_pyfunction!(unit_strings, m)?)?;
        m.add_function(wrap_pyfunction!(unit_run_coverage, m)?)?;
        m.add_function(wrap_pyfunction!(qualify_segments, m)?)?;
        Ok(())
    }
}
