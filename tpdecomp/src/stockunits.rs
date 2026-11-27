//! Literal stock-unit matchers twin.
//!
//! Twin of `stockunits.py` (that file keeps the API and routes the
//! matchers here). Registry builders and patch writers stay Python
//! composers: they drive the not-yet-ported `tpu`/`segments`
//! modules. Dataclasses twin as classes with the same field
//! order, repr, hash and pickle shape; the module binds the Rust
//! class under the public name so both paths build one type.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

use indexmap::IndexMap;
use pyo3::prelude::*;
use pyo3::types::{PyByteArray, PyBytes, PyFrozenSet, PyTuple};
use regex::Regex;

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

fn str_list(value: &Bound<PyAny>) -> PyResult<Vec<String>> {
    let mut out = Vec::new();
    for item in value.try_iter()? {
        out.push(item?.extract::<String>()?);
    }
    Ok(out)
}

fn pair_list(value: &Bound<PyAny>) -> PyResult<Vec<(String, i64)>> {
    let mut out = Vec::new();
    for item in value.try_iter()? {
        out.push(item?.extract::<(String, i64)>()?);
    }
    Ok(out)
}

fn frozen_str<'py>(py: Python<'py>, items: &HashSet<i64>) -> PyResult<Bound<'py, PyFrozenSet>> {
    let mut sorted: Vec<i64> = items.iter().copied().collect();
    sorted.sort();
    PyFrozenSet::new(py, &sorted)
}

fn str_tuple<'py>(py: Python<'py>, items: &[String]) -> PyResult<Bound<'py, PyTuple>> {
    let mut objs: Vec<Bound<PyAny>> = Vec::with_capacity(items.len());
    for s in items {
        objs.push(s.as_str().into_pyobject(py)?.into_any());
    }
    PyTuple::new(py, objs)
}

fn pair_tuple<'py>(py: Python<'py>, items: &[(String, i64)]) -> PyResult<Bound<'py, PyTuple>> {
    let mut objs: Vec<Bound<PyAny>> = Vec::with_capacity(items.len());
    for (name, off) in items {
        let t = PyTuple::new(
            py,
            [
                name.as_str().into_pyobject(py)?.into_any(),
                off.into_pyobject(py)?.into_any(),
            ],
        )?;
        objs.push(t.into_any());
    }
    PyTuple::new(py, objs)
}

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug, Clone)]
pub struct StockInit {
    pub unit: String,
    pub build: String,
    pub source: String,
    pub sha256: String,
    pub code: Vec<u8>,
    pub masked: HashSet<i64>,
}

#[pymethods]
impl StockInit {
    #[new]
    pub fn new(
        unit: String,
        build: String,
        source: String,
        sha256: String,
        code: Vec<u8>,
        masked: HashSet<i64>,
    ) -> Self {
        StockInit { unit, build, source, sha256, code, masked }
    }

    #[getter]
    fn unit(&self) -> &str {
        &self.unit
    }
    #[getter]
    fn build(&self) -> &str {
        &self.build
    }
    #[getter]
    fn source(&self) -> &str {
        &self.source
    }
    #[getter]
    fn sha256(&self) -> &str {
        &self.sha256
    }
    #[getter]
    fn code<'a>(&self, py: Python<'a>) -> Bound<'a, PyBytes> {
        PyBytes::new(py, &self.code)
    }
    #[getter]
    fn masked<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyFrozenSet>> {
        frozen_str(py, &self.masked)
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> pyo3::PyResult<bool> {
        let a = (&self.unit, &self.build, &self.source, &self.sha256, &self.code, &self.masked);
        let b = (&other.unit, &other.build, &other.source, &other.sha256, &other.code, &other.masked);
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(a == b),
            pyo3::pyclass::CompareOp::Ne => Ok(a != b),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'StockInit' and 'StockInit'",
            )),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let r = |s: &str| -> PyResult<String> {
            Ok(s.into_pyobject(py)?.repr()?.to_string())
        };
        Ok(format!(
            "StockInit(unit={}, build={}, source={}, sha256={}, code={}, masked={})",
            r(&self.unit)?,
            r(&self.build)?,
            r(&self.source)?,
            r(&self.sha256)?,
            PyBytes::new(py, &self.code).repr()?.to_string(),
            frozen_str(py, &self.masked)?.repr()?.to_string(),
        ))
    }

    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        let tup = PyTuple::new(
            py,
            [
                self.unit.as_str().into_pyobject(py)?.into_any(),
                self.build.as_str().into_pyobject(py)?.into_any(),
                self.source.as_str().into_pyobject(py)?.into_any(),
                self.sha256.as_str().into_pyobject(py)?.into_any(),
                PyBytes::new(py, &self.code).into_any(),
                frozen_str(py, &self.masked)?.into_any(),
            ],
        )?;
        tup.hash()
    }

    fn __getnewargs__(&self) -> (String, String, String, String, Vec<u8>, HashSet<i64>) {
        (
            self.unit.clone(),
            self.build.clone(),
            self.source.clone(),
            self.sha256.clone(),
            self.code.clone(),
            self.masked.clone(),
        )
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug, Clone)]
pub struct StockCode {
    pub unit: String,
    pub build: String,
    pub source: String,
    pub sha256: String,
    pub block: i64,
    pub code: Vec<u8>,
    pub masked: HashSet<i64>,
    pub procs: Vec<(String, i64)>,
}

#[pymethods]
impl StockCode {
    #[new]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        unit: String,
        build: String,
        source: String,
        sha256: String,
        block: i64,
        code: Vec<u8>,
        masked: HashSet<i64>,
        procs: Vec<(String, i64)>,
    ) -> Self {
        StockCode { unit, build, source, sha256, block, code, masked, procs }
    }

    #[getter]
    fn unit(&self) -> &str {
        &self.unit
    }
    #[getter]
    fn build(&self) -> &str {
        &self.build
    }
    #[getter]
    fn source(&self) -> &str {
        &self.source
    }
    #[getter]
    fn sha256(&self) -> &str {
        &self.sha256
    }
    #[getter]
    fn block(&self) -> i64 {
        self.block
    }
    #[getter]
    fn code<'a>(&self, py: Python<'a>) -> Bound<'a, PyBytes> {
        PyBytes::new(py, &self.code)
    }
    #[getter]
    fn masked<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyFrozenSet>> {
        frozen_str(py, &self.masked)
    }
    #[getter]
    fn procs<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        pair_tuple(py, &self.procs)
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> pyo3::PyResult<bool> {
        let a = (&self.unit, &self.build, &self.source, &self.sha256, self.block, &self.code, &self.masked, &self.procs);
        let b = (&other.unit, &other.build, &other.source, &other.sha256, other.block, &other.code, &other.masked, &other.procs);
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(a == b),
            pyo3::pyclass::CompareOp::Ne => Ok(a != b),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'StockCode' and 'StockCode'",
            )),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let r = |s: &str| -> PyResult<String> {
            Ok(s.into_pyobject(py)?.repr()?.to_string())
        };
        Ok(format!(
            "StockCode(unit={}, build={}, source={}, sha256={}, block={}, code={}, masked={}, procs={})",
            r(&self.unit)?,
            r(&self.build)?,
            r(&self.source)?,
            r(&self.sha256)?,
            self.block,
            PyBytes::new(py, &self.code).repr()?.to_string(),
            frozen_str(py, &self.masked)?.repr()?.to_string(),
            pair_tuple(py, &self.procs)?.repr()?.to_string(),
        ))
    }

    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        let tup = PyTuple::new(
            py,
            [
                self.unit.as_str().into_pyobject(py)?.into_any(),
                self.build.as_str().into_pyobject(py)?.into_any(),
                self.source.as_str().into_pyobject(py)?.into_any(),
                self.sha256.as_str().into_pyobject(py)?.into_any(),
                self.block.into_pyobject(py)?.into_any(),
                PyBytes::new(py, &self.code).into_any(),
                frozen_str(py, &self.masked)?.into_any(),
                pair_tuple(py, &self.procs)?.into_any(),
            ],
        )?;
        tup.hash()
    }

    fn __getnewargs__(
        &self,
    ) -> (String, String, String, String, i64, Vec<u8>, HashSet<i64>, Vec<(String, i64)>) {
        (
            self.unit.clone(),
            self.build.clone(),
            self.source.clone(),
            self.sha256.clone(),
            self.block,
            self.code.clone(),
            self.masked.clone(),
            self.procs.clone(),
        )
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug, Clone)]
pub struct StockCodeHit {
    pub unit: String,
    pub build: String,
    pub procs: Vec<String>,
    pub offset: i64,
    pub block: i64,
    pub entries: Vec<(String, i64)>,
}

#[pymethods]
impl StockCodeHit {
    #[new]
    #[pyo3(signature = (unit, build, procs, offset, block = -1, entries = None))]
    pub fn new(
        unit: String,
        build: String,
        procs: Vec<String>,
        offset: i64,
        block: i64,
        entries: Option<Vec<(String, i64)>>,
    ) -> Self {
        StockCodeHit {
            unit,
            build,
            procs,
            offset,
            block,
            entries: entries.unwrap_or_default(),
        }
    }

    #[getter]
    fn unit(&self) -> &str {
        &self.unit
    }
    #[getter]
    fn build(&self) -> &str {
        &self.build
    }
    #[getter]
    fn procs<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        str_tuple(py, &self.procs)
    }
    #[getter]
    fn offset(&self) -> i64 {
        self.offset
    }
    #[getter]
    fn block(&self) -> i64 {
        self.block
    }
    #[getter]
    fn entries<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        pair_tuple(py, &self.entries)
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> pyo3::PyResult<bool> {
        let a = (&self.unit, &self.build, &self.procs, self.offset, self.block, &self.entries);
        let b = (&other.unit, &other.build, &other.procs, other.offset, other.block, &other.entries);
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(a == b),
            pyo3::pyclass::CompareOp::Ne => Ok(a != b),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'StockCodeHit' and 'StockCodeHit'",
            )),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let r = |s: &str| -> PyResult<String> {
            Ok(s.into_pyobject(py)?.repr()?.to_string())
        };
        Ok(format!(
            "StockCodeHit(unit={}, build={}, procs={}, offset={}, block={}, entries={})",
            r(&self.unit)?,
            r(&self.build)?,
            str_tuple(py, &self.procs)?.repr()?.to_string(),
            self.offset,
            self.block,
            pair_tuple(py, &self.entries)?.repr()?.to_string(),
        ))
    }

    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        let tup = PyTuple::new(
            py,
            [
                self.unit.as_str().into_pyobject(py)?.into_any(),
                self.build.as_str().into_pyobject(py)?.into_any(),
                str_tuple(py, &self.procs)?.into_any(),
                self.offset.into_pyobject(py)?.into_any(),
                self.block.into_pyobject(py)?.into_any(),
                pair_tuple(py, &self.entries)?.into_any(),
            ],
        )?;
        tup.hash()
    }

    fn __getnewargs__(
        &self,
    ) -> (String, String, Vec<String>, i64, i64, Vec<(String, i64)>) {
        (
            self.unit.clone(),
            self.build.clone(),
            self.procs.clone(),
            self.offset,
            self.block,
            self.entries.clone(),
        )
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug, Clone)]
pub struct WindowScan {
    pub paragraph: i64,
    pub unit: String,
    pub builds: Vec<String>,
    pub block: i64,
    pub base: i64,
    pub names: Vec<(i64, String, String)>,
    pub spans: Vec<(i64, i64, Vec<u8>, Vec<u8>)>,
    pub window: Vec<u8>,
    pub window_relocs: HashSet<i64>,
}

fn triple_tuple<'py>(py: Python<'py>, items: &[(i64, String, String)]) -> PyResult<Bound<'py, PyTuple>> {
    let mut objs: Vec<Bound<PyAny>> = Vec::with_capacity(items.len());
    for (off, name, build) in items {
        let t = PyTuple::new(
            py,
            [
                off.into_pyobject(py)?.into_any(),
                name.as_str().into_pyobject(py)?.into_any(),
                build.as_str().into_pyobject(py)?.into_any(),
            ],
        )?;
        objs.push(t.into_any());
    }
    PyTuple::new(py, objs)
}

fn span_tuple<'py>(
    py: Python<'py>,
    items: &[(i64, i64, Vec<u8>, Vec<u8>)],
) -> PyResult<Bound<'py, PyTuple>> {
    let mut objs: Vec<Bound<PyAny>> = Vec::with_capacity(items.len());
    for (off, len, orig, new) in items {
        let t = PyTuple::new(
            py,
            [
                off.into_pyobject(py)?.into_any(),
                len.into_pyobject(py)?.into_any(),
                PyBytes::new(py, orig).into_any(),
                PyBytes::new(py, new).into_any(),
            ],
        )?;
        objs.push(t.into_any());
    }
    PyTuple::new(py, objs)
}

#[pymethods]
impl WindowScan {
    #[new]
    #[pyo3(signature = (paragraph, unit, builds, block, base, names, spans, window = None, window_relocs = None))]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        paragraph: i64,
        unit: String,
        builds: Vec<String>,
        block: i64,
        base: i64,
        names: Vec<(i64, String, String)>,
        spans: Vec<(i64, i64, Vec<u8>, Vec<u8>)>,
        window: Option<Vec<u8>>,
        window_relocs: Option<HashSet<i64>>,
    ) -> Self {
        WindowScan {
            paragraph,
            unit,
            builds,
            block,
            base,
            names,
            spans,
            window: window.unwrap_or_default(),
            window_relocs: window_relocs.unwrap_or_default(),
        }
    }

    #[getter]
    fn paragraph(&self) -> i64 {
        self.paragraph
    }
    #[getter]
    fn unit(&self) -> &str {
        &self.unit
    }
    #[getter]
    fn builds<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        str_tuple(py, &self.builds)
    }
    #[getter]
    fn block(&self) -> i64 {
        self.block
    }
    #[getter]
    fn base(&self) -> i64 {
        self.base
    }
    #[getter]
    fn names<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        triple_tuple(py, &self.names)
    }
    #[getter]
    fn spans<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        span_tuple(py, &self.spans)
    }
    #[getter]
    fn window<'a>(&self, py: Python<'a>) -> Bound<'a, PyBytes> {
        PyBytes::new(py, &self.window)
    }
    #[getter]
    fn window_relocs<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyFrozenSet>> {
        frozen_str(py, &self.window_relocs)
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> pyo3::PyResult<bool> {
        let a = (&self.paragraph, &self.unit, &self.builds, self.block, self.base, &self.names, &self.spans, &self.window, &self.window_relocs);
        let b = (&other.paragraph, &other.unit, &other.builds, other.block, other.base, &other.names, &other.spans, &other.window, &other.window_relocs);
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(a == b),
            pyo3::pyclass::CompareOp::Ne => Ok(a != b),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'WindowScan' and 'WindowScan'",
            )),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "WindowScan(paragraph={}, unit={}, builds={}, block={}, base={}, names={}, spans={}, window={}, window_relocs={})",
            self.paragraph,
            self.unit.as_str().into_pyobject(py)?.repr()?.to_string(),
            str_tuple(py, &self.builds)?.repr()?.to_string(),
            self.block,
            self.base,
            triple_tuple(py, &self.names)?.repr()?.to_string(),
            span_tuple(py, &self.spans)?.repr()?.to_string(),
            PyBytes::new(py, &self.window).repr()?.to_string(),
            frozen_str(py, &self.window_relocs)?.repr()?.to_string(),
        ))
    }

    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        let tup = PyTuple::new(
            py,
            [
                self.paragraph.into_pyobject(py)?.into_any(),
                self.unit.as_str().into_pyobject(py)?.into_any(),
                str_tuple(py, &self.builds)?.into_any(),
                self.block.into_pyobject(py)?.into_any(),
                self.base.into_pyobject(py)?.into_any(),
                triple_tuple(py, &self.names)?.into_any(),
                span_tuple(py, &self.spans)?.into_any(),
                PyBytes::new(py, &self.window).into_any(),
                frozen_str(py, &self.window_relocs)?.into_any(),
            ],
        )?;
        tup.hash()
    }

    fn __getnewargs__(
        &self,
    ) -> (
        i64,
        String,
        Vec<String>,
        i64,
        i64,
        Vec<(i64, String, String)>,
        Vec<(i64, i64, Vec<u8>, Vec<u8>)>,
        Vec<u8>,
        HashSet<i64>,
    ) {
        (
            self.paragraph,
            self.unit.clone(),
            self.builds.clone(),
            self.block,
            self.base,
            self.names.clone(),
            self.spans.clone(),
            self.window.clone(),
            self.window_relocs.clone(),
        )
    }
}

fn patch_span_tuple<'py>(
    py: Python<'py>,
    items: &[(i64, Vec<u8>, Vec<u8>)],
) -> PyResult<Bound<'py, PyTuple>> {
    let mut objs: Vec<Bound<PyAny>> = Vec::with_capacity(items.len());
    for (off, orig, new) in items {
        let t = PyTuple::new(
            py,
            [
                off.into_pyobject(py)?.into_any(),
                PyBytes::new(py, orig).into_any(),
                PyBytes::new(py, new).into_any(),
            ],
        )?;
        objs.push(t.into_any());
    }
    PyTuple::new(py, objs)
}

fn reloc_tuple<'py>(
    py: Python<'py>,
    items: &[(i64, i64, i64, i64, i64, i64)],
) -> PyResult<Bound<'py, PyTuple>> {
    let mut objs: Vec<Bound<PyAny>> = Vec::with_capacity(items.len());
    for (a, b, c, d, e, f) in items {
        let t = PyTuple::new(
            py,
            [
                a.into_pyobject(py)?.into_any(),
                b.into_pyobject(py)?.into_any(),
                c.into_pyobject(py)?.into_any(),
                d.into_pyobject(py)?.into_any(),
                e.into_pyobject(py)?.into_any(),
                f.into_pyobject(py)?.into_any(),
            ],
        )?;
        objs.push(t.into_any());
    }
    PyTuple::new(py, objs)
}

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug, Clone, PartialEq)]
pub struct StockPatch {
    pub unit: String,
    pub builds: Vec<String>,
    pub source: String,
    pub source_sha256: String,
    pub tpu_offset: i64,
    pub block: i64,
    pub block_tpu_offset: i64,
    pub base: i64,
    pub spans: Vec<(i64, Vec<u8>, Vec<u8>)>,
    pub reloc_window: Option<(i64, i64)>,
    pub relocs: Vec<(i64, i64, i64, i64, i64, i64)>,
    pub reloc_code: Vec<u8>,
}

#[pymethods]
impl StockPatch {
    #[new]
    #[pyo3(signature = (unit, builds, source, source_sha256, tpu_offset, block, block_tpu_offset, base, spans, reloc_window = None, relocs = None, reloc_code = None))]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        unit: String,
        builds: Vec<String>,
        source: String,
        source_sha256: String,
        tpu_offset: i64,
        block: i64,
        block_tpu_offset: i64,
        base: i64,
        spans: Vec<(i64, Vec<u8>, Vec<u8>)>,
        reloc_window: Option<(i64, i64)>,
        relocs: Option<Vec<(i64, i64, i64, i64, i64, i64)>>,
        reloc_code: Option<Vec<u8>>,
    ) -> Self {
        StockPatch {
            unit,
            builds,
            source,
            source_sha256,
            tpu_offset,
            block,
            block_tpu_offset,
            base,
            spans,
            reloc_window,
            relocs: relocs.unwrap_or_default(),
            reloc_code: reloc_code.unwrap_or_default(),
        }
    }

    #[getter]
    fn unit(&self) -> &str {
        &self.unit
    }
    #[getter]
    fn builds<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        str_tuple(py, &self.builds)
    }
    #[getter]
    fn source(&self) -> &str {
        &self.source
    }
    #[getter]
    fn source_sha256(&self) -> &str {
        &self.source_sha256
    }
    #[getter]
    fn tpu_offset(&self) -> i64 {
        self.tpu_offset
    }
    #[getter]
    fn block(&self) -> i64 {
        self.block
    }
    #[getter]
    fn block_tpu_offset(&self) -> i64 {
        self.block_tpu_offset
    }
    #[getter]
    fn base(&self) -> i64 {
        self.base
    }
    #[getter]
    fn spans<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        patch_span_tuple(py, &self.spans)
    }
    #[getter]
    fn reloc_window(&self) -> Option<(i64, i64)> {
        self.reloc_window
    }
    #[getter]
    fn relocs<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        reloc_tuple(py, &self.relocs)
    }
    #[getter]
    fn reloc_code<'a>(&self, py: Python<'a>) -> Bound<'a, PyBytes> {
        PyBytes::new(py, &self.reloc_code)
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> pyo3::PyResult<bool> {
        let a = (&self.unit, &self.builds, &self.source, &self.source_sha256, self.tpu_offset, self.block, self.block_tpu_offset, self.base, &self.spans, &self.reloc_window, &self.relocs, &self.reloc_code);
        let b = (&other.unit, &other.builds, &other.source, &other.source_sha256, other.tpu_offset, other.block, other.block_tpu_offset, other.base, &other.spans, &other.reloc_window, &other.relocs, &other.reloc_code);
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(a == b),
            pyo3::pyclass::CompareOp::Ne => Ok(a != b),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'StockPatch' and 'StockPatch'",
            )),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let r = |s: &str| -> PyResult<String> {
            Ok(s.into_pyobject(py)?.repr()?.to_string())
        };
        let window = match self.reloc_window {
            Some((lo, hi)) => format!("({}, {})", lo, hi),
            None => "None".to_string(),
        };
        Ok(format!(
            "StockPatch(unit={}, builds={}, source={}, source_sha256={}, tpu_offset={}, block={}, block_tpu_offset={}, base={}, spans={}, reloc_window={}, relocs={}, reloc_code={})",
            r(&self.unit)?,
            str_tuple(py, &self.builds)?.repr()?.to_string(),
            r(&self.source)?,
            r(&self.source_sha256)?,
            self.tpu_offset,
            self.block,
            self.block_tpu_offset,
            self.base,
            patch_span_tuple(py, &self.spans)?.repr()?.to_string(),
            window,
            reloc_tuple(py, &self.relocs)?.repr()?.to_string(),
            PyBytes::new(py, &self.reloc_code).repr()?.to_string(),
        ))
    }

    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        let window: Bound<PyAny> = match self.reloc_window {
            Some((lo, hi)) => PyTuple::new(
                py,
                [lo.into_pyobject(py)?.into_any(), hi.into_pyobject(py)?.into_any()],
            )?
            .into_any(),
            None => py.None().into_bound(py),
        };
        let tup = PyTuple::new(
            py,
            [
                self.unit.as_str().into_pyobject(py)?.into_any(),
                str_tuple(py, &self.builds)?.into_any(),
                self.source.as_str().into_pyobject(py)?.into_any(),
                self.source_sha256.as_str().into_pyobject(py)?.into_any(),
                self.tpu_offset.into_pyobject(py)?.into_any(),
                self.block.into_pyobject(py)?.into_any(),
                self.block_tpu_offset.into_pyobject(py)?.into_any(),
                self.base.into_pyobject(py)?.into_any(),
                patch_span_tuple(py, &self.spans)?.into_any(),
                window,
                reloc_tuple(py, &self.relocs)?.into_any(),
                PyBytes::new(py, &self.reloc_code).into_any(),
            ],
        )?;
        tup.hash()
    }

    fn __getnewargs__(
        &self,
    ) -> (
        String,
        Vec<String>,
        String,
        String,
        i64,
        i64,
        i64,
        i64,
        Vec<(i64, Vec<u8>, Vec<u8>)>,
        Option<(i64, i64)>,
        Vec<(i64, i64, i64, i64, i64, i64)>,
        Vec<u8>,
    ) {
        (
            self.unit.clone(),
            self.builds.clone(),
            self.source.clone(),
            self.source_sha256.clone(),
            self.tpu_offset,
            self.block,
            self.block_tpu_offset,
            self.base,
            self.spans.clone(),
            self.reloc_window,
            self.relocs.clone(),
            self.reloc_code.clone(),
        )
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs")]
#[derive(Debug)]
pub struct PatchedUnit {
    pub unit: String,
    pub base: String,
    pub index: i64,
    pub source: String,
    pub codes: Vec<Py<PyAny>>,
}

#[pymethods]
impl PatchedUnit {
    #[new]
    pub fn new(
        unit: String,
        base: String,
        index: i64,
        source: String,
        codes: &Bound<PyAny>,
    ) -> PyResult<Self> {
        let mut out = Vec::new();
        for item in codes.try_iter()? {
            out.push(item?.unbind());
        }
        Ok(PatchedUnit { unit, base, index, source, codes: out })
    }

    #[getter]
    fn unit(&self) -> &str {
        &self.unit
    }
    #[getter]
    fn base(&self) -> &str {
        &self.base
    }
    #[getter]
    fn index(&self) -> i64 {
        self.index
    }
    #[getter]
    fn source(&self) -> &str {
        &self.source
    }
    #[getter]
    fn codes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let objs: Vec<Bound<PyAny>> =
            self.codes.iter().map(|o| o.bind_borrowed(py).to_owned()).collect();
        PyTuple::new(py, objs)
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
        py: Python<'_>,
    ) -> pyo3::PyResult<bool> {
        let head_a = (&self.unit, &self.base, self.index, &self.source);
        let head_b = (&other.unit, &other.base, other.index, &other.source);
        let codes_eq = self.codes.len() == other.codes.len()
            && self
                .codes
                .iter()
                .zip(other.codes.iter())
                .all(|(a, b)| {
                    a.bind_borrowed(py).eq(b.bind_borrowed(py)).unwrap_or(false)
                });
        let eq = head_a == head_b && codes_eq;
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(eq),
            pyo3::pyclass::CompareOp::Ne => Ok(!eq),
            _ => Err(pyo3::exceptions::PyTypeError::new_err(
                "'<' not supported between instances of 'PatchedUnit' and 'PatchedUnit'",
            )),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let r = |s: &str| -> PyResult<String> {
            Ok(s.into_pyobject(py)?.repr()?.to_string())
        };
        Ok(format!(
            "PatchedUnit(unit={}, base={}, index={}, source={}, codes={})",
            r(&self.unit)?,
            r(&self.base)?,
            self.index,
            r(&self.source)?,
            self.codes(py)?.repr()?.to_string(),
        ))
    }

    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        let tup = PyTuple::new(
            py,
            [
                self.unit.as_str().into_pyobject(py)?.into_any(),
                self.base.as_str().into_pyobject(py)?.into_any(),
                self.index.into_pyobject(py)?.into_any(),
                self.source.as_str().into_pyobject(py)?.into_any(),
                self.codes(py)?.into_any(),
            ],
        )?;
        tup.hash()
    }

    fn __getnewargs__<'py>(&self, py: Python<'py>) -> PyResult<(String, String, i64, String, Bound<'py, PyTuple>)> {
        Ok((
            self.unit.clone(),
            self.base.clone(),
            self.index,
            self.source.clone(),
            self.codes(py)?,
        ))
    }
}

pub fn mask_positions(code: &[u8], relocs: &[(i64, i64)]) -> HashSet<i64> {
    let mut out = HashSet::new();
    for (offset, rtype) in relocs {
        let kind = (rtype >> 4) & 3;
        let width = if kind == 3 { 4i64 } else { 2i64 };
        for pos in *offset..offset.saturating_add(width) {
            if 0 <= pos && pos < code.len() as i64 {
                out.insert(pos);
            }
        }
    }
    out
}

struct InitView {
    code: Vec<u8>,
    masked: HashSet<i64>,
}

fn init_view(entry: &Bound<PyAny>) -> PyResult<InitView> {
    if let Ok(native) = entry.cast::<StockInit>() {
        let borrowed = native.borrow();
        return Ok(InitView {
            code: borrowed.code.clone(),
            masked: borrowed.masked.clone(),
        });
    }
    Ok(InitView {
        code: bytes_of(&entry.getattr("code")?)?,
        masked: int_set(&entry.getattr("masked")?)?,
    })
}

struct CodeView {
    unit: String,
    build: String,
    block: i64,
    code: Vec<u8>,
    masked: HashSet<i64>,
    procs: Vec<(String, i64)>,
}

fn code_view(entry: &Bound<PyAny>) -> PyResult<CodeView> {
    if let Ok(native) = entry.cast::<StockCode>() {
        let borrowed = native.borrow();
        return Ok(CodeView {
            unit: borrowed.unit.clone(),
            build: borrowed.build.clone(),
            block: borrowed.block,
            code: borrowed.code.clone(),
            masked: borrowed.masked.clone(),
            procs: borrowed.procs.clone(),
        });
    }
    Ok(CodeView {
        unit: entry.getattr("unit")?.extract::<String>()?,
        build: entry.getattr("build")?.extract::<String>()?,
        block: entry.getattr("block")?.extract::<i64>()?,
        code: bytes_of(&entry.getattr("code")?)?,
        masked: int_set(&entry.getattr("masked")?)?,
        procs: pair_list(&entry.getattr("procs")?)?,
    })
}

pub fn match_stock_init_rs(
    code: &[u8],
    relocs: &HashSet<i64>,
    registry: &Bound<PyAny>,
) -> PyResult<Vec<Py<PyAny>>> {
    let mut hits = Vec::new();
    for item in registry.try_iter()? {
        let entry = item?;
        let view = init_view(&entry)?;
        let size = view.code.len() as i64;
        if code.len() as i64 >= size {
            let mut masked = view.masked;
            for offset in relocs {
                if 0 <= *offset && *offset <= size - 2 {
                    masked.insert(*offset);
                    masked.insert(offset.saturating_add(1));
                }
            }
            let mut same = true;
            for pos in 0..size {
                if !masked.contains(&pos) && code[pos as usize] != view.code[pos as usize] {
                    same = false;
                    break;
                }
            }
            if same {
                hits.push(entry.unbind());
            }
        }
    }
    Ok(hits)
}

fn py_index(code: &[u8], pos: i64) -> PyResult<u8> {
    let at = if pos < 0 { code.len() as i64 + pos } else { pos };
    if 0 <= at && (at as usize) < code.len() {
        Ok(code[at as usize])
    } else {
        Err(pyo3::exceptions::PyIndexError::new_err("index out of range"))
    }
}

pub(crate) fn py_slice_bytes(code: &[u8], a: i64, b: i64) -> Vec<u8> {
    let n = code.len() as i64;
    let wrap = |i: i64| -> i64 {
        if i < 0 {
            (n + i).max(0)
        } else {
            i.min(n)
        }
    };
    let (lo, hi) = (wrap(a), wrap(b));
    if hi <= lo {
        Vec::new()
    } else {
        code[lo as usize..hi as usize].to_vec()
    }
}

pub(crate) fn find_from(hay: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() {
        return Some(start.min(hay.len()));
    }
    hay.get(start..).and_then(|h| {
        memchr::memmem::find(h, needle).map(|p| p + start)
    })
}

pub fn match_stock_code_rs(
    code: &[u8],
    relocs: &HashSet<i64>,
    registry: &Bound<PyAny>,
    key_min: i64,
) -> PyResult<Vec<StockCodeHit>> {
    let mut hits = Vec::new();
    for item in registry.try_iter()? {
        let entry = item?;
        let view = code_view(&entry)?;
        let size = view.code.len() as i64;
        if size <= key_min || (code.len() as i64) < size {
            continue;
        }
        let mut runs: Vec<(i64, i64)> = Vec::new();
        let mut start: Option<i64> = None;
        for pos in 0..=size {
            if pos < size && !view.masked.contains(&pos) {
                if start.is_none() {
                    start = Some(pos);
                }
            } else if let Some(a) = start {
                runs.push((a, pos));
                start = None;
            }
        }
        runs.retain(|(a, b)| b - a >= key_min);
        if runs.is_empty() {
            continue;
        }
        let mut best = runs[0];
        for run in &runs[1..] {
            if run.1 - run.0 > best.1 - best.0 {
                best = *run;
            }
        }
        let (key_at, key_end) = best;
        let key = &view.code[key_at as usize..key_end as usize];
        let mut masked_here = view.masked.clone();
        for pos in key_at..key_end {
            masked_here.insert(pos);
        }
        let mut at = find_from(code, key, 0);
        while let Some(found) = at {
            let base = found as i64 - key_at;
            if base >= 0 && base + size <= code.len() as i64 {
                let mut masked = masked_here.clone();
                for offset in relocs {
                    if base <= *offset && *offset <= base + size - 2 {
                        masked.insert(offset - base);
                        masked.insert(offset - base + 1);
                    }
                }
                let mut same = true;
                for pos in 0..size {
                    if !masked.contains(&pos)
                        && view.code[pos as usize] != code[(base + pos) as usize]
                    {
                        same = false;
                        break;
                    }
                }
                if same {
                    hits.push(StockCodeHit {
                        unit: view.unit.clone(),
                        build: view.build.clone(),
                        procs: view.procs.iter().map(|(n, _)| n.clone()).collect(),
                        offset: base,
                        block: view.block,
                        entries: view.procs.clone(),
                    });
                    break;
                }
            }
            at = find_from(code, key, found + 1);
        }
    }
    Ok(hits)
}

pub fn match_stock_windows_rs(
    code: &[u8],
    relocs: &HashSet<i64>,
    entry: &Bound<PyAny>,
    base: i64,
) -> PyResult<(IndexMap<i64, Vec<(String, String)>>, Vec<(i64, i64, Vec<u8>, Vec<u8>)>)> {
    let view = code_view(entry)?;
    let mut bounds_set = BTreeSet::new();
    bounds_set.insert(0i64);
    bounds_set.insert(view.code.len() as i64);
    for (_, off) in &view.procs {
        bounds_set.insert(*off);
    }
    let bounds: Vec<i64> = bounds_set.into_iter().collect();
    let mut names: IndexMap<i64, Vec<(String, String)>> = IndexMap::new();
    let mut spans: Vec<(i64, i64, Vec<u8>, Vec<u8>)> = Vec::new();
    for pair in bounds.windows(2) {
        let (lo, hi) = (pair[0], pair[1]);
        if hi <= lo {
            continue;
        }
        let mut masked = view.masked.clone();
        for offset in relocs {
            for pos in [offset.saturating_sub(base), offset.saturating_sub(base).saturating_add(1)] {
                if lo <= pos && pos < hi {
                    masked.insert(pos);
                }
            }
        }
        if base.saturating_add(hi) > code.len() as i64 {
            spans.push((base.saturating_add(lo), hi - lo, Vec::new(), Vec::new()));
            continue;
        }
        let mut same = true;
        for pos in lo..hi {
            if !masked.contains(&pos)
                && py_index(&view.code, pos)? != py_index(code, base.saturating_add(pos))?
            {
                same = false;
                break;
            }
        }
        if same {
            for (name, off) in &view.procs {
                if *off == lo {
                    names
                        .entry(base.saturating_add(lo))
                        .or_default()
                        .push((name.clone(), view.build.clone()));
                }
            }
            continue;
        }
        let mut run: Option<(i64, i64)> = None;
        for pos in lo..hi {
            if !masked.contains(&pos)
                && py_index(&view.code, pos)? != py_index(code, base.saturating_add(pos))?
            {
                match run {
                    Some((a, _)) => run = Some((a, pos + 1)),
                    None => run = Some((pos, pos + 1)),
                }
            } else if let Some((a, b)) = run.take() {
                spans.push((
                    base.saturating_add(a),
                    b - a,
                    py_slice_bytes(&view.code, a, b),
                    py_slice_bytes(code, base.saturating_add(a), base.saturating_add(b)),
                ));
            }
        }
        if let Some((a, b)) = run {
            spans.push((
                base.saturating_add(a),
                b - a,
                py_slice_bytes(&view.code, a, b),
                py_slice_bytes(code, base.saturating_add(a), base.saturating_add(b)),
            ));
        }
    }
    Ok((names, spans))
}

pub fn window_entry_names_rs(
    results: &Bound<PyAny>,
    builds: &[String],
) -> PyResult<IndexMap<i64, String>> {
    let mut claimed: IndexMap<i64, HashMap<String, String>> = IndexMap::new();
    for item in results.try_iter()? {
        let (offset, name, build): (i64, String, String) = item?.extract()?;
        if !builds.contains(&build) {
            continue;
        }
        claimed.entry(offset).or_default().insert(build, name);
    }
    let mut out = IndexMap::new();
    for (offset, names) in &claimed {
        let distinct: HashSet<&String> = names.values().collect();
        if distinct.len() == 1 {
            out.insert(*offset, names.values().next().unwrap().clone());
        }
    }
    Ok(out)
}

struct HitView {
    offset: i64,
    build: String,
    entries: Vec<(String, i64)>,
}

fn hit_view(hit: &Bound<PyAny>) -> PyResult<HitView> {
    if let Ok(native) = hit.cast::<StockCodeHit>() {
        let borrowed = native.borrow();
        return Ok(HitView {
            offset: borrowed.offset,
            build: borrowed.build.clone(),
            entries: borrowed.entries.clone(),
        });
    }
    Ok(HitView {
        offset: hit.getattr("offset")?.extract::<i64>()?,
        build: hit.getattr("build")?.extract::<String>()?,
        entries: pair_list(&hit.getattr("entries")?)?,
    })
}

pub fn stock_entry_names_rs(
    hits: &Bound<PyAny>,
    builds: &[String],
) -> PyResult<IndexMap<i64, String>> {
    let mut claimed: IndexMap<i64, HashMap<String, String>> = IndexMap::new();
    for item in hits.try_iter()? {
        let hit = hit_view(&item?)?;
        if !builds.contains(&hit.build) {
            continue;
        }
        for (name, block_offset) in &hit.entries {
            claimed
                .entry(hit.offset.saturating_add(*block_offset))
                .or_default()
                .insert(hit.build.clone(), name.clone());
        }
    }
    let mut out = IndexMap::new();
    for (offset, names) in &claimed {
        let distinct: HashSet<&String> = names.values().collect();
        if distinct.len() == 1 {
            out.insert(*offset, names.values().next().unwrap().clone());
        }
    }
    Ok(out)
}

struct PatchView {
    unit: String,
    builds: Vec<String>,
    source: String,
    source_sha256: String,
    tpu_offset: i64,
    block: i64,
    block_tpu_offset: i64,
    base: i64,
    spans: Vec<(i64, Vec<u8>, Vec<u8>)>,
    reloc_window: Option<(i64, i64)>,
    relocs: Vec<(i64, i64, i64, i64, i64, i64)>,
    reloc_code: Vec<u8>,
}

fn patch_view(patch: &Bound<PyAny>) -> PyResult<PatchView> {
    if let Ok(native) = patch.cast::<StockPatch>() {
        let borrowed = native.borrow();
        return Ok(PatchView {
            unit: borrowed.unit.clone(),
            builds: borrowed.builds.clone(),
            source: borrowed.source.clone(),
            source_sha256: borrowed.source_sha256.clone(),
            tpu_offset: borrowed.tpu_offset,
            block: borrowed.block,
            block_tpu_offset: borrowed.block_tpu_offset,
            base: borrowed.base,
            spans: borrowed.spans.clone(),
            reloc_window: borrowed.reloc_window,
            relocs: borrowed.relocs.clone(),
            reloc_code: borrowed.reloc_code.clone(),
        });
    }
    let mut spans = Vec::new();
    for item in patch.getattr("spans")?.try_iter()? {
        let (offset, original, new): (i64, Bound<PyAny>, Bound<PyAny>) =
            item?.extract()?;
        spans.push((offset, bytes_of(&original)?, bytes_of(&new)?));
    }
    let mut relocs = Vec::new();
    for item in patch.getattr("relocs")?.try_iter()? {
        relocs.push(item?.extract::<(i64, i64, i64, i64, i64, i64)>()?);
    }
    Ok(PatchView {
        unit: patch.getattr("unit")?.extract::<String>()?,
        builds: str_list(&patch.getattr("builds")?)?,
        source: patch.getattr("source")?.extract::<String>()?,
        source_sha256: patch.getattr("source_sha256")?.extract::<String>()?,
        tpu_offset: patch.getattr("tpu_offset")?.extract::<i64>()?,
        block: patch.getattr("block")?.extract::<i64>()?,
        block_tpu_offset: patch.getattr("block_tpu_offset")?.extract::<i64>()?,
        base: patch.getattr("base")?.extract::<i64>()?,
        spans,
        reloc_window: patch.getattr("reloc_window")?.extract::<Option<(i64, i64)>>()?,
        relocs,
        reloc_code: bytes_of(&patch.getattr("reloc_code")?)?,
    })
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        out.push(char::from_digit((b & 15) as u32, 16).unwrap());
    }
    out
}

pub fn render_patch_file_rs(patch: &Bound<PyAny>) -> PyResult<String> {
    let view = patch_view(patch)?;
    let mut lines = vec![
        "# Stock-unit patch record. Provenance unknown: TPL/TPU".to_string(),
        "# edit versus post-link EXE patch. Review before use.".to_string(),
        "[patch]".to_string(),
        format!("unit = {}", view.unit),
        format!("builds = {}", view.builds.join(", ")),
        format!("source = {}", view.source),
        format!("source_sha256 = {}", view.source_sha256),
        format!("tpu_offset = 0x{:X}", view.tpu_offset),
        format!("block = {}", view.block),
        format!("block_tpu_offset = 0x{:X}", view.block_tpu_offset),
        format!("base = 0x{:X}", view.base),
    ];
    for (pos, (offset, original, new)) in view.spans.iter().enumerate() {
        if original.len() != new.len() || original == new {
            return Err(pyo3::exceptions::PyAssertionError::new_err(()));
        }
        lines.push(format!("[span.{}]", pos + 1));
        lines.push(format!("offset = 0x{:X}", offset));
        lines.push(format!("original = {}", hex_lower(original)));
        lines.push(format!("patched = {}", hex_lower(new)));
    }
    if let Some((lo, hi)) = view.reloc_window {
        lines.push("[relocs]".to_string());
        lines.push(format!("window = 0x{:X}..0x{:X}", lo, hi));
        let entries = view
            .relocs
            .iter()
            .map(|(off, unit, rtype, rblock, roff, word)| {
                format!(
                    "0x{:X}:{}:0x{:X}:{}:0x{:X}:0x{:04X}",
                    off, unit, rtype, rblock, roff, word
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("entries = {}", entries));
        lines.push(format!("code = {}", hex_lower(&view.reloc_code)));
    }
    Ok(lines.join("\n") + "\n")
}

fn py_repr(py: Python<'_>, s: &str) -> PyResult<String> {
    Ok(s.into_pyobject(py)?.repr()?.to_string())
}

fn parse_int(py: Python<'_>, text: &str, base: u32) -> PyResult<i64> {
    if !text.is_ascii() {
        // Exotic digits/whitespace: int() semantics need Unicode
        // tables; delegate for exactness (records are ASCII).
        let v: Bound<PyAny> = py
            .import("builtins")?
            .call_method("int", (text, base), None)?;
        return v.extract::<i64>();
    }
    let bad = || -> PyResult<i64> {
        Err(pyo3::exceptions::PyValueError::new_err(format!(
            "invalid literal for int() with base {}: {}",
            base,
            py_repr(py, text)?
        )))
    };
    let s = text.trim();
    let s = s.strip_prefix('+').or_else(|| s.strip_prefix('-')).unwrap_or(s);
    let neg = text.trim().starts_with('-');
    let mut digits = s;
    if base == 16 {
        if let Some(rest) = digits
            .strip_prefix("0x")
            .or_else(|| digits.strip_prefix("0X"))
        {
            digits = rest.strip_prefix('_').unwrap_or(rest);
        }
    }
    if digits.is_empty()
        || digits.starts_with('_')
        || digits.ends_with('_')
        || digits.contains("__")
    {
        return bad();
    }
    let mut value: i64 = 0;
    for c in digits.chars() {
        if c == '_' {
            continue;
        }
        let d = match c {
            '0'..='9' => c as i64 - '0' as i64,
            'a'..='f' if base == 16 => c as i64 - 'a' as i64 + 10,
            'A'..='F' if base == 16 => c as i64 - 'A' as i64 + 10,
            _ => return bad(),
        };
        value = match value.checked_mul(base as i64).and_then(|v| v.checked_add(d)) {
            Some(v) => v,
            None => {
                return Err(pyo3::exceptions::PyOverflowError::new_err(
                    "int too large for patch record field",
                ));
            }
        };
    }
    Ok(if neg { -value } else { value })
}

fn from_hex(text: &str) -> Result<Vec<u8>, String> {
    let mut nibbles: Vec<u8> = Vec::new();
    for (idx, c) in text.chars().enumerate() {
        if matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c') {
            continue;
        }
        let d = match c {
            '0'..='9' => c as u8 - b'0',
            'a'..='f' => c as u8 - b'a' + 10,
            'A'..='F' => c as u8 - b'A' + 10,
            _ => {
                return Err(format!(
                    "non-hexadecimal number found in fromhex() arg at position {}",
                    idx
                ));
            }
        };
        nibbles.push(d);
    }
    if nibbles.len() % 2 != 0 {
        return Err(
            "fromhex() arg must contain an even number of hexadecimal digits".to_string(),
        );
    }
    Ok(nibbles
        .chunks_exact(2)
        .map(|w| (w[0] << 4) | w[1])
        .collect())
}

struct MiniIni {
    sections: IndexMap<String, IndexMap<String, String>>,
    defaults: IndexMap<String, String>,
}

enum CurSect {
    Default,
    Named(String),
}

fn missing_section(py: Python<'_>, lineno: usize, raw: &str) -> PyResult<String> {
    Ok(format!(
        "File contains no section headers.\nfile: '<string>', line: {}\n{}",
        lineno,
        py_repr(py, raw)?
    ))
}

fn dup_section(lineno: usize, name: &str) -> String {
    format!(
        "While reading from '<string>' [line {:>2}]: section '{}' already exists",
        lineno, name
    )
}

fn dup_option(lineno: usize, opt: &str, sect: &str) -> String {
    format!(
        "While reading from '<string>' [line {:>2}]: option '{}' in section '{}' already exists",
        lineno, opt, sect
    )
}

fn parse_ini(py: Python<'_>, text: &str) -> Result<MiniIni, String> {
    let mut lines: Vec<&str> = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find('\n') {
        lines.push(&rest[..=i]);
        rest = &rest[i + 1..];
    }
    if !rest.is_empty() {
        lines.push(rest);
    }
    let mut ini = MiniIni { sections: IndexMap::new(), defaults: IndexMap::new() };
    let mut cur: Option<CurSect> = None;
    let mut optname: Option<String> = None;
    let mut indent_level: usize = 0;
    let mut errors: Vec<(usize, &str)> = Vec::new();
    let in_value = |cur: &Option<CurSect>, optname: &Option<String>| {
        cur.is_some() && optname.as_deref().is_some_and(|o| !o.is_empty())
    };
    for (idx, raw) in lines.iter().copied().enumerate() {
        let lineno = idx + 1;
        let stripped = raw.trim();
        if stripped.is_empty() {
            if in_value(&cur, &optname) {
                let key = optname.as_ref().unwrap();
                match cur.as_ref().unwrap() {
                    CurSect::Default => {
                        if let Some(v) = ini.defaults.get_mut(key) {
                            v.push('\n');
                        }
                    }
                    CurSect::Named(s) => {
                        if let Some(v) = ini
                            .sections
                            .get_mut(s)
                            .and_then(|m| m.get_mut(key))
                        {
                            v.push('\n');
                        }
                    }
                }
            }
            continue;
        }
        let first = stripped.chars().next().unwrap();
        if first == '#' || first == ';' {
            continue;
        }
        let cur_indent = raw
            .chars()
            .position(|c| !c.is_whitespace())
            .unwrap_or(0);
        if in_value(&cur, &optname) && cur_indent > indent_level {
            let key = optname.as_ref().unwrap();
            match cur.as_ref().unwrap() {
                CurSect::Default => {
                    if let Some(v) = ini.defaults.get_mut(key) {
                        v.push('\n');
                        v.push_str(stripped);
                    }
                }
                CurSect::Named(s) => {
                    if let Some(v) = ini
                        .sections
                        .get_mut(s)
                        .and_then(|m| m.get_mut(key))
                    {
                        v.push('\n');
                        v.push_str(stripped);
                    }
                }
            }
            continue;
        }
        indent_level = cur_indent;
        if stripped.starts_with('[') {
            if let Some(end) = stripped.rfind(']') {
                if end > 1 {
                    let name = stripped[1..end].to_string();
                    if name == "DEFAULT" {
                        cur = Some(CurSect::Default);
                    } else {
                        if ini.sections.contains_key(&name) {
                            return Err(dup_section(lineno, &name));
                        }
                        ini.sections.insert(name.clone(), IndexMap::new());
                        cur = Some(CurSect::Named(name));
                    }
                    optname = None;
                    continue;
                }
            }
        }
        let mut split = None;
        for (i, c) in stripped.char_indices() {
            if c == '=' || c == ':' {
                split = Some(i);
                break;
            }
        }
        match split {
            Some(i) => {
                let opt = stripped[..i].trim_end().to_lowercase();
                if opt.is_empty() {
                    errors.push((lineno, raw));
                }
                if cur.is_none() {
                    return Err(missing_section(py, lineno, raw)
                        .unwrap_or_else(|_| "File contains no section headers.".to_string()));
                }
                let val = stripped[i + 1..].trim().to_string();
                match cur.as_ref().unwrap() {
                    CurSect::Default => {
                        if ini.defaults.contains_key(&opt) {
                            return Err(dup_option(lineno, &opt, "DEFAULT"));
                        }
                        ini.defaults.insert(opt.clone(), val);
                    }
                    CurSect::Named(s) => {
                        if ini.sections.get(s).unwrap().contains_key(&opt) {
                            let name = s.clone();
                            return Err(dup_option(lineno, &opt, &name));
                        }
                        ini.sections.get_mut(s).unwrap().insert(opt.clone(), val);
                    }
                }
                optname = Some(opt);
            }
            None => {
                if cur.is_none() {
                    return Err(missing_section(py, lineno, raw)
                        .unwrap_or_else(|_| "File contains no section headers.".to_string()));
                }
                errors.push((lineno, raw));
            }
        }
    }
    for map in ini.sections.values_mut().chain(std::iter::once(&mut ini.defaults)) {
        for val in map.values_mut() {
            *val = val.trim_end().to_string();
        }
    }
    if !errors.is_empty() {
        let mut msg = "Source contains parsing errors: '<string>'".to_string();
        for (lineno, raw) in &errors {
            let r = py_repr(py, raw)
                .unwrap_or_else(|_| format!("{:?}", raw));
            msg.push_str(&format!("\n\t[line {:>2}]: {}", lineno, r));
        }
        return Err(msg);
    }
    Ok(ini)
}

fn interp_inner(
    ini: &MiniIni,
    section: &str,
    option: &str,
    top_raw: &str,
    value: &str,
    depth: i64,
) -> Result<String, String> {
    if depth > 10 {
        return Err(format!(
            "Recursion limit exceeded in value substitution: option '{}' in section '{}' contains an interpolation key which cannot be substituted in 10 steps. Raw value: '{}'",
            option, section, top_raw
        ));
    }
    let mut out = String::new();
    let mut rest = value;
    while !rest.is_empty() {
        match rest.find('%') {
            None => {
                out.push_str(rest);
                break;
            }
            Some(p) => {
                out.push_str(&rest[..p]);
                rest = &rest[p..];
                let after = &rest[1..];
                if let Some(next) = after.strip_prefix('%') {
                    out.push('%');
                    rest = next;
                } else if let Some(paren) = after.strip_prefix('(') {
                    match paren.find(')') {
                        Some(j) if j > 0 && paren[j + 1..].starts_with('s') => {
                            let name = &paren[..j];
                            let found = ini
                                .sections
                                .get(section)
                                .and_then(|m| m.get(name))
                                .or_else(|| ini.defaults.get(name));
                            match found {
                                Some(v) => {
                                    out.push_str(&interp_inner(
                                        ini, section, option, top_raw, v, depth + 1,
                                    )?);
                                    rest = &paren[j + 2..];
                                }
                                None => {
                                    return Err(format!(
                                        "Bad value substitution: option '{}' in section '{}' contains an interpolation key '{}' which is not a valid option name. Raw value: '{}'",
                                        option, section, name, top_raw
                                    ));
                                }
                            }
                        }
                        _ => {
                            return Err(format!(
                                "bad interpolation variable reference '{}'",
                                rest
                            ));
                        }
                    }
                } else {
                    let found: String = rest.chars().take(2).collect();
                    return Err(format!(
                        "'%' must be followed by '%' or '(', found: '{}'",
                        found
                    ));
                }
            }
        }
    }
    Ok(out)
}

enum GetFail {
    Key(String),
    Msg(String),
}

fn ini_get(
    ini: &MiniIni,
    section: &str,
    option: &str,
) -> Result<String, GetFail> {
    let raw = ini
        .sections
        .get(section)
        .and_then(|m| m.get(option))
        .or_else(|| ini.defaults.get(option))
        .ok_or_else(|| GetFail::Key(option.to_string()))?;
    interp_inner(ini, section, option, raw, raw, 0).map_err(GetFail::Msg)
}

pub fn parse_patch_file_rs(py: Python<'_>, text: &str) -> PyResult<StockPatch> {
    let fail = |f: GetFail| -> PyResult<StockPatch> {
        let msg = match f {
            GetFail::Key(name) => py_repr(py, &name).unwrap_or(name),
            GetFail::Msg(m) => m,
        };
        Err(pyo3::exceptions::PyValueError::new_err(format!(
            "malformed patch record: {}",
            msg
        )))
    };
    let ini = match parse_ini(py, text) {
        Ok(ini) => ini,
        Err(m) => {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "malformed patch record: {}",
                m
            )));
        }
    };
    if !ini.sections.contains_key("patch") {
        return fail(GetFail::Key("patch".to_string()));
    }
    let val = |section: &str, option: &str| -> PyResult<String> {
        ini_get(&ini, section, option).map_err(|f| match fail(f) {
            Err(e) => e,
            Ok(_) => unreachable!(),
        })
    };
    let mut spans: Vec<(i64, Vec<u8>, Vec<u8>)> = Vec::new();
    let mut pos = 1;
    loop {
        let sect = format!("span.{}", pos);
        if !ini.sections.contains_key(&sect) {
            break;
        }
        let original = match from_hex(&val(&sect, "original")?) {
            Ok(b) => b,
            Err(m) => {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "malformed patch record: {}",
                    m
                )));
            }
        };
        let new = match from_hex(&val(&sect, "patched")?) {
            Ok(b) => b,
            Err(m) => {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "malformed patch record: {}",
                    m
                )));
            }
        };
        if original.len() != new.len() || original == new {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "malformed patch record: span.{} is not a minimal patch span",
                pos
            )));
        }
        let offset = parse_int(py, &val(&sect, "offset")?, 16).map_err(|e| {
            wrap_value(py, e)
        })?;
        spans.push((offset, original, new));
        pos += 1;
    }
    if spans.is_empty() {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "malformed patch record: patch record holds no spans",
        ));
    }
    let mut reloc_window = None;
    let mut relocs: Vec<(i64, i64, i64, i64, i64, i64)> = Vec::new();
    let mut reloc_code: Vec<u8> = Vec::new();
    if ini.sections.contains_key("relocs") {
        let window = val("relocs", "window")?;
        let parts: Vec<&str> = window.split("..").collect();
        if parts.len() != 2 {
            let msg = if parts.len() < 2 {
                format!("not enough values to unpack (expected 2, got {})", parts.len())
            } else {
                format!("too many values to unpack (expected 2, got {})", parts.len())
            };
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "malformed patch record: {}",
                msg
            )));
        }
        let lo = parse_int(py, parts[0], 16).map_err(|e| wrap_value(py, e))?;
        let hi = parse_int(py, parts[1], 16).map_err(|e| wrap_value(py, e))?;
        reloc_window = Some((lo, hi));
        let entries_raw = match ini_get(&ini, "relocs", "entries") {
            Ok(v) => v,
            Err(GetFail::Key(_)) => String::new(),
            Err(GetFail::Msg(m)) => {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "malformed patch record: {}",
                    m
                )));
            }
        };
        for item in entries_raw.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let fields: Vec<&str> = item.split(':').collect();
            if fields.len() != 6 {
                let msg = if fields.len() < 6 {
                    format!(
                        "not enough values to unpack (expected 6, got {})",
                        fields.len()
                    )
                } else {
                    format!(
                        "too many values to unpack (expected 6, got {})",
                        fields.len()
                    )
                };
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "malformed patch record: {}",
                    msg
                )));
            }
            let off = parse_int(py, fields[0], 16).map_err(|e| wrap_value(py, e))?;
            let unit = parse_int(py, fields[1], 10).map_err(|e| wrap_value(py, e))?;
            let rtype = parse_int(py, fields[2], 16).map_err(|e| wrap_value(py, e))?;
            let rblock = parse_int(py, fields[3], 10).map_err(|e| wrap_value(py, e))?;
            let roff = parse_int(py, fields[4], 16).map_err(|e| wrap_value(py, e))?;
            let word = parse_int(py, fields[5], 16).map_err(|e| wrap_value(py, e))?;
            relocs.push((off, unit, rtype, rblock, roff, word));
        }
        reloc_code = match from_hex(&val("relocs", "code")?) {
            Ok(b) => b,
            Err(m) => {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "malformed patch record: {}",
                    m
                )));
            }
        };
        let (wlo, whi) = reloc_window.unwrap();
        if reloc_code.len() as i64 != whi.saturating_sub(wlo) {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "malformed patch record: relocs code does not fill its window",
            ));
        }
    }
    let unit = val("patch", "unit")?;
    let builds_raw = val("patch", "builds")?;
    let builds = builds_raw.split(',').map(|p| p.trim().to_string()).collect();
    let source = val("patch", "source")?;
    let source_sha256 = val("patch", "source_sha256")?;
    let tpu_offset =
        parse_int(py, &val("patch", "tpu_offset")?, 16).map_err(|e| wrap_value(py, e))?;
    let block =
        parse_int(py, &val("patch", "block")?, 10).map_err(|e| wrap_value(py, e))?;
    let block_tpu_offset =
        parse_int(py, &val("patch", "block_tpu_offset")?, 16).map_err(|e| wrap_value(py, e))?;
    let base =
        parse_int(py, &val("patch", "base")?, 16).map_err(|e| wrap_value(py, e))?;
    Ok(StockPatch {
        unit,
        builds,
        source,
        source_sha256,
        tpu_offset,
        block,
        block_tpu_offset,
        base,
        spans,
        reloc_window,
        relocs,
        reloc_code,
    })
}

fn wrap_value(py: Python<'_>, e: PyErr) -> PyErr {
    if e.is_instance_of::<pyo3::exceptions::PyValueError>(py) {
        let msg = e.value(py).str().map(|s| s.to_string()).unwrap_or_default();
        pyo3::exceptions::PyValueError::new_err(format!("malformed patch record: {}", msg))
    } else {
        e
    }
}

fn to_path<'a>(py: Python<'a>, s: &str) -> PyResult<Bound<'a, PyAny>> {
    py.import("pathlib")?.getattr("Path")?.call1((s,))
}

pub(crate) fn fspath(value: &Bound<PyAny>) -> PyResult<String> {
    if let Ok(s) = value.extract::<String>() {
        return Ok(s);
    }
    if let Ok(hook) = value.getattr("__fspath__") {
        if let Ok(s) = hook.call0()?.extract::<String>() {
            return Ok(s);
        }
    }
    let name = value.get_type().name()?.to_string();
    Err(pyo3::exceptions::PyTypeError::new_err(format!(
        "expected str, bytes or os.PathLike object, not {}",
        name
    )))
}

fn os_err(e: std::io::Error) -> pyo3::PyErr {
    if e.kind() == std::io::ErrorKind::NotFound {
        pyo3::exceptions::PyFileNotFoundError::new_err(e.to_string())
    } else {
        pyo3::exceptions::PyOSError::new_err(e.to_string())
    }
}

pub fn toolchain_roots_rs(
    py: Python<'_>,
) -> PyResult<Vec<(Py<PyAny>, String)>> {
    let root = crate::toolchain::repo_root(py)?;
    crate::toolchain::stock_roots_at(&root).into_iter()
        .map(|(path, build)| Ok((to_path(py, &path.to_string_lossy())?.unbind(), build.to_owned())))
        .collect()
}

pub fn stock_patches_dir_rs(
    py: Python<'_>,
    version: &str,
    root: Option<&Bound<PyAny>>,
) -> PyResult<Py<PyAny>> {
    let tag: String = version.chars().filter(|c| c.is_ascii_digit()).collect();
    let base = match root {
        Some(r) => std::path::PathBuf::from(fspath(r)?),
        None => crate::toolchain::repo_root(py)?,
    };
    let dir = base.join(format!("tools/tp{}.patches", tag)).to_string_lossy().to_string();
    Ok(to_path(py, &dir)?.unbind())
}

fn patch_record_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(.+)\.tpu\.patch\.(\d+)\z").expect("re"))
}

pub fn patch_record_index_rs(py: Python<'_>, path: &Bound<PyAny>) -> PyResult<Option<i64>> {
    let name = path.getattr("name")?.extract::<String>()?;
    let caps = match patch_record_re().captures(&name) {
        Some(c) => c,
        None => return Ok(None),
    };
    let group = caps[2].to_string();
    if !group.is_ascii() {
        let v: Bound<PyAny> = py.import("builtins")?.call_method("int", (group,), None)?;
        return Ok(Some(v.extract::<i64>()?));
    }
    let mut value: i64 = 0;
    for c in group.chars() {
        value = match value.checked_mul(10).and_then(|v| v.checked_add(c as i64 - '0' as i64)) {
            Some(v) => v,
            None => {
                return Err(pyo3::exceptions::PyOverflowError::new_err(
                    "int too large for patch record index",
                ));
            }
        };
    }
    Ok(Some(value))
}

pub fn default_patches_dirs_rs(py: Python<'_>) -> PyResult<Vec<Py<PyAny>>> {
    let tools = crate::toolchain::repo_root(py)?.join("tools");
    if !tools.is_dir() {
        return Ok(Vec::new());
    }
    let mut dirs: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(&tools).map_err(os_err)? {
        let path = entry.map_err(os_err)?.path();
        if path.is_dir() {
            if let Some(name) = path.file_name() {
                if name.to_string_lossy().ends_with(".patches") {
                    dirs.push(path.to_string_lossy().to_string());
                }
            }
        }
    }
    dirs.sort();
    dirs.iter().map(|d| to_path(py, d).map(|b| b.unbind())).collect()
}

pub fn toolchain_build_rs(builds: &Bound<PyAny>) -> PyResult<bool> {
    for item in builds.try_iter()? {
        if let Ok(build) = item?.extract::<String>() {
            if build == "7.0" || build == "7.01" || build == "5.5" {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub fn find_matching_record_rs(
    py: Python<'_>,
    directory: &Bound<PyAny>,
    stem: &str,
    text: &str,
) -> PyResult<Option<(String, String)>> {
    let directory = std::path::PathBuf::from(fspath(directory)?);
    let want = match parse_patch_file_rs(py, text) {
        Ok(p) => p,
        Err(e) if e.is_instance_of::<pyo3::exceptions::PyValueError>(py) => return Ok(None),
        Err(e) => return Err(e),
    };
    let enc: String = py
        .import("locale")?
        .call_method("getpreferredencoding", (false,), None)?
        .extract()?;
    let mut index = 1i64;
    loop {
        let patch_name = format!("{}.tpu.patch.{}", stem, index);
        let raw = match std::fs::read(directory.join(&patch_name)) {
            Ok(b) => b,
            Err(_) => return Ok(None),
        };
        let body: String = PyBytes::new(py, &raw)
            .call_method("decode", (enc.as_str(),), None)?
            .extract()?;
        match parse_patch_file_rs(py, &body) {
            Ok(got) => {
                if got == want {
                    return Ok(Some((patch_name, format!("{}.tpu.{}", stem, index))));
                }
            }
            Err(e) if e.is_instance_of::<pyo3::exceptions::PyValueError>(py) => {}
            Err(e) => return Err(e),
        }
        index += 1;
    }
}

pub mod bridge {
    use pyo3::prelude::*;
    use pyo3::types::{PyBytes, PyTuple};
    use indexmap::IndexMap;
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

    fn stock_tpus<'a>(
        py: Python<'a>,
        data: &'a [u8],
    ) -> impl Iterator<Item = PyResult<(usize, crate::tpu::Tpu)>> + 'a {
        crate::tpu_layout::unit_offsets(data).filter_map(move |offset| {
            match crate::tpu::parse_tpu(py, &data[offset..]) {
                Ok(unit) => Some(Ok((offset, unit))),
                Err(err) if err.is_instance_of::<pyo3::exceptions::PyException>(py) => None,
                Err(err) => Some(Err(err)),
            }
        })
    }

    fn visit_stock_tpus(
        py: Python<'_>,
        mut visit: impl FnMut(crate::tpu::Tpu, &str, &str, &str),
    ) -> PyResult<()> {
        use sha2::{Digest, Sha256};

        let root = crate::toolchain::repo_root(py)?;
        for (provider, build) in crate::toolchain::stock_roots_at(&root) {
            for filename in crate::toolchain::STOCK_FILENAMES {
                let path = provider.join(filename);
                let Ok(data) = std::fs::read(&path) else { continue };
                let source = path.strip_prefix(&root).unwrap_or(&path).to_string_lossy();
                let digest = format!("{:x}", Sha256::digest(&data));
                for parsed in stock_tpus(py, &data) {
                    visit(parsed?.1, build, &source, &digest);
                }
            }
        }
        Ok(())
    }

    #[pyfunction]
    fn stock_unit_inits(py: Python<'_>) -> PyResult<Bound<'_, PyTuple>> {
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        visit_stock_tpus(py, |unit, build, source, digest| {
            let Some(index) = unit.entries.first().and_then(|entry| entry.block) else { return };
            let Some(block) = unit.blocks.get(index as usize) else { return };
            if !seen.insert((unit.name.clone(), build.to_owned(), block.code.clone())) {
                return;
            }
            let relocs: Vec<_> = block.relocs.iter().map(|r| (r.offset, r.rtype)).collect();
            entries.push(super::StockInit {
                unit: unit.name,
                build: build.to_owned(),
                source: source.to_owned(),
                sha256: digest.to_owned(),
                code: block.code.clone(),
                masked: super::mask_positions(&block.code, &relocs),
            });
        })?;
        PyTuple::new(py, entries)
    }

    #[pyfunction]
    fn stock_unit_code(py: Python<'_>) -> PyResult<Bound<'_, PyTuple>> {
        let mut records = Vec::new();
        let mut seen = HashSet::new();
        visit_stock_tpus(py, |unit, build, source, digest| {
            let mut names: HashMap<i64, Vec<(String, i64)>> = HashMap::new();
            for proc in unit.procs {
                let Some(entry) = unit.entries.get(proc.entry as usize) else { continue };
                if let Some(block) = entry.block {
                    names.entry(block).or_default().push((proc.name, entry.offset));
                }
            }
            for block in unit.blocks {
                if block.code.is_empty()
                    || !seen.insert((unit.name.clone(), build.to_owned(), block.index, block.code.clone()))
                {
                    continue;
                }
                let mut procs = names.remove(&block.index).unwrap_or_default();
                procs.sort();
                let relocs: Vec<_> = block.relocs.iter().map(|r| (r.offset, r.rtype)).collect();
                records.push(super::StockCode {
                    unit: unit.name.clone(),
                    build: build.to_owned(),
                    source: source.to_owned(),
                    sha256: digest.to_owned(),
                    block: block.index,
                    masked: super::mask_positions(&block.code, &relocs),
                    code: block.code,
                    procs,
                });
            }
        })?;
        PyTuple::new(py, records)
    }

    #[pyfunction]
    fn whole_code_hits(
        exe: &crate::mz::Mz,
        paragraphs: Vec<i64>,
        registry: &Bound<PyAny>,
    ) -> PyResult<indexmap::IndexMap<i64, Vec<super::StockCodeHit>>> {
        let bounds: HashMap<_, _> = exe.relocation_segment_ranges().into_iter().collect();
        let mut hits = IndexMap::new();
        for paragraph in paragraphs {
            let stop = bounds.get(&paragraph).ok_or_else(|| {
                pyo3::exceptions::PyKeyError::new_err(paragraph)
            })?;
            let start = (paragraph as usize * 16).min(exe.image.len());
            let stop = (*stop as usize * 16).min(exe.image.len()).max(start);
            let relocs = exe.relocs.iter().filter_map(|&(holder, off)| {
                (holder == paragraph).then_some(off)
            }).collect();
            hits.insert(
                paragraph,
                super::match_stock_code_rs(&exe.image[start..stop], &relocs, registry, 24)?,
            );
        }
        Ok(hits)
    }

    #[pyfunction]
    #[pyo3(signature = (data, code_hits=None, builds=vec!["7.01".to_owned(), "7.0".to_owned()], key_min=24))]
    fn scan_stock_windows(
        py: Python<'_>,
        data: &Bound<PyBytes>,
        code_hits: Option<&Bound<PyAny>>,
        builds: Vec<String>,
        key_min: i64,
    ) -> PyResult<Vec<super::WindowScan>> {
        let stock = py.import("tpdecomp.stockunits")?;
        let segments = py.import("tpdecomp.segments")?;
        let exe = crate::mz::parse_mz(py, data.as_bytes())?;
        let mut kinds = HashMap::new();
        for segment in segments.getattr("qualify_segments")?.call1((data,))?.try_iter()? {
            let segment = segment?;
            kinds.insert(
                segment.getattr("paragraph")?.extract::<i64>()?,
                segment.getattr("kind")?.extract::<String>()?,
            );
        }
        let code_hits = match code_hits {
            Some(hits) => hits.clone(),
            None => stock.getattr("whole_code_hits")?.call1((data,))?,
        };
        let inits: HashMap<i64, i64> = match segments.getattr("unit_init_entries")?.call1((data,)) {
            Ok(entries) => entries.extract()?,
            Err(err) if err.is_instance_of::<pyo3::exceptions::PyValueError>(py) => HashMap::new(),
            Err(err) => return Err(err),
        };
        let registry = stock.getattr("stock_unit_code")?.call0()?;
        let registry: Vec<_> = registry.try_iter()?.map(|item| {
            let entry = item?;
            Ok((super::code_view(&entry)?, entry))
        }).collect::<PyResult<_>>()?;
        let mut scans = Vec::new();
        for (paragraph, stop) in exe.relocation_segment_ranges() {
            if kinds.get(&paragraph).map(String::as_str) != Some("unit") {
                continue;
            }
            let len = exe.image.len();
            let start = (paragraph as usize * 16).min(len);
            let stop = (stop as usize * 16).min(len).max(start);
            let code = &exe.image[start..stop];
            let relocs: HashSet<_> = exe.relocs.iter().filter_map(|&(holder, offset)| {
                (holder == paragraph).then_some(offset)
            }).collect();
            let empty = pyo3::types::PyList::empty(py);
            let hits = code_hits.call_method1("get", (paragraph, empty))?;
            let mut whole = HashSet::new();
            let mut anchors = BTreeSet::new();
            let mut evidenced = HashSet::new();
            for hit in hits.try_iter()? {
                let hit = hit?;
                let unit: String = hit.getattr("unit")?.extract()?;
                let build: String = hit.getattr("build")?.extract()?;
                let block: i64 = hit.getattr("block")?.extract()?;
                let offset: i64 = hit.getattr("offset")?.extract()?;
                let lower = unit.to_lowercase();
                whole.insert((lower.clone(), block));
                evidenced.insert(lower);
                if let Some((entry, _)) = registry.iter().find(|(entry, _)| {
                    entry.unit == unit && entry.build == build && entry.block == block
                }) {
                    anchors.insert(offset + entry.code.len() as i64);
                }
            }
            let observed = stock.getattr("identify_stock_unit")?.call1((data, paragraph))?;
            for init in observed.try_iter()? {
                let init = init?;
                let build: String = init.getattr("build")?.extract()?;
                if builds.contains(&build) {
                    let name: String = init.getattr("unit")?.extract()?;
                    evidenced.insert(name.to_lowercase());
                    if let Some(offset) = inits.get(&paragraph) {
                        anchors.insert(offset + init.getattr("code")?.len()? as i64);
                    }
                }
            }
            let mut grouped = BTreeMap::<_, Vec<_>>::new();
            for (entry, obj) in &registry {
                let unit = entry.unit.to_lowercase();
                if let Some(rank) = builds.iter().position(|build| build == &entry.build) {
                    if evidenced.contains(&unit) && !whole.contains(&(unit.clone(), entry.block)) {
                        grouped.entry((unit, entry.block)).or_default().push((rank, entry, obj));
                    }
                }
            }
            for ((_, block), mut group) in grouped {
                group.sort_by_key(|(rank, _, _)| *rank);
                let mut names = Vec::new();
                let mut found_builds = Vec::new();
                let mut preferred = None;
                for (_, entry, obj) in group {
                    let size = entry.code.len() as i64;
                    let mut best = None;
                    let mut best_passing = i64::MIN;
                    for &base in &anchors {
                        if base < 0 || base + size > code.len() as i64 {
                            continue;
                        }
                        let (names, spans) = super::match_stock_windows_rs(code, &relocs, obj, base)?;
                        let passing = entry.code.iter().enumerate().filter(|&(index, &byte)| {
                            let index = index as i64;
                            let pos = base + index;
                            !entry.masked.contains(&index)
                                && !relocs.contains(&pos)
                                && (index == 0 || !relocs.contains(&(pos - 1)))
                                && code[pos as usize] == byte
                        }).count() as i64;
                        if passing >= key_min && passing > best_passing {
                            best = Some((base, names, spans));
                            best_passing = passing;
                        }
                    }
                    if let Some((base, grouped_names, spans)) = best {
                        found_builds.push(entry.build.clone());
                        for (offset, matches) in grouped_names {
                            names.extend(matches.into_iter().map(|(name, build)| (offset, name, build)));
                        }
                        if preferred.is_none() {
                            preferred = Some((entry, base, spans));
                        }
                    }
                }
                if let Some((entry, base, spans)) = preferred {
                    let end = base + entry.code.len() as i64;
                    scans.push(super::WindowScan {
                        paragraph,
                        unit: entry.unit.clone(),
                        builds: found_builds,
                        block,
                        base,
                        names,
                        spans: spans.into_iter().map(|(pos, len, old, new)| {
                            (pos - base, len, old, new)
                        }).collect(),
                        window: code[base as usize..end as usize].to_vec(),
                        window_relocs: relocs.iter().filter(|&&pos| (base..end).contains(&pos))
                            .map(|&pos| pos - base).collect(),
                    });
                }
            }
        }
        Ok(scans)
    }

    #[pyfunction]
    fn match_stock_init(
        code: &Bound<PyAny>,
        relocs: &Bound<PyAny>,
        registry: &Bound<PyAny>,
    ) -> PyResult<Vec<Py<PyAny>>> {
        let code = super::bytes_of(code)?;
        let relocs = super::int_set(relocs)?;
        super::match_stock_init_rs(&code, &relocs, registry)
    }

    #[pyfunction]
    fn match_stock_code(
        code: &Bound<PyAny>,
        relocs: &Bound<PyAny>,
        registry: &Bound<PyAny>,
        key_min: i64,
    ) -> PyResult<Vec<super::StockCodeHit>> {
        let code = super::bytes_of(code)?;
        let relocs = super::int_set(relocs)?;
        super::match_stock_code_rs(&code, &relocs, registry, key_min)
    }

    #[pyfunction]
    fn match_stock_windows(
        code: &Bound<PyAny>,
        relocs: &Bound<PyAny>,
        entry: &Bound<PyAny>,
        base: i64,
    ) -> PyResult<(
        indexmap::IndexMap<i64, Vec<(String, String)>>,
        Vec<(i64, i64, Vec<u8>, Vec<u8>)>,
    )> {
        let code = super::bytes_of(code)?;
        let relocs = super::int_set(relocs)?;
        super::match_stock_windows_rs(&code, &relocs, entry, base)
    }

    #[pyfunction]
    fn window_entry_names(
        results: &Bound<PyAny>,
        builds: &Bound<PyAny>,
    ) -> PyResult<indexmap::IndexMap<i64, String>> {
        let builds = super::str_list(builds)?;
        super::window_entry_names_rs(results, &builds)
    }

    #[pyfunction]
    fn stock_entry_names(
        hits: &Bound<PyAny>,
        builds: &Bound<PyAny>,
    ) -> PyResult<indexmap::IndexMap<i64, String>> {
        let builds = super::str_list(builds)?;
        super::stock_entry_names_rs(hits, &builds)
    }

    #[pyfunction]
    fn render_patch_file(patch: &Bound<PyAny>) -> PyResult<String> {
        super::render_patch_file_rs(patch)
    }

    #[pyfunction]
    fn parse_patch_file(py: Python<'_>, text: &str) -> PyResult<super::StockPatch> {
        super::parse_patch_file_rs(py, text)
    }

    #[pyfunction]
    fn mask_positions(
        py: Python<'_>,
        code: &Bound<PyAny>,
        relocs: Vec<(i64, i64)>,
    ) -> PyResult<Py<pyo3::types::PyFrozenSet>> {
        let code = super::bytes_of(code)?;
        Ok(super::frozen_str(py, &super::mask_positions(&code, &relocs))?.unbind())
    }

    #[pyfunction]
    fn toolchain_roots(py: Python<'_>) -> PyResult<Vec<(Py<PyAny>, String)>> {
        super::toolchain_roots_rs(py)
    }

    #[pyfunction]
    fn stock_patches_dir(
        py: Python<'_>,
        version: &str,
        root: Option<&Bound<PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        super::stock_patches_dir_rs(py, version, root)
    }

    #[pyfunction]
    fn patch_record_index(py: Python<'_>, path: &Bound<PyAny>) -> PyResult<Option<i64>> {
        super::patch_record_index_rs(py, path)
    }

    #[pyfunction]
    fn default_patches_dirs(py: Python<'_>) -> PyResult<Vec<Py<PyAny>>> {
        super::default_patches_dirs_rs(py)
    }

    #[pyfunction]
    fn toolchain_build(builds: &Bound<PyAny>) -> PyResult<bool> {
        super::toolchain_build_rs(builds)
    }

    #[pyfunction]
    fn find_matching_record(
        py: Python<'_>,
        directory: &Bound<PyAny>,
        stem: &str,
        text: &str,
    ) -> PyResult<Option<(String, String)>> {
        super::find_matching_record_rs(py, directory, stem, text)
    }

    /// Lazy iterator twin of the `stockunits._iter_tpus` generator.
    ///
    /// Fully lazy like `_py`: even `_TPU_MAGIC.finditer(data)` runs
    /// on the first `next()`, and each `next()` replays one loop
    /// turn (`parse_tpu` per match, `Exception` skips, the match
    /// start read twice per hit).
    #[pyclass]
    struct IterTpus {
        data: Py<PyAny>,
        it: Option<Py<PyAny>>,
    }

    #[pymethods]
    impl IterTpus {
        fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
            slf
        }

        fn __next__(
            mut slf: PyRefMut<'_, Self>,
            py: Python<'_>,
        ) -> PyResult<Option<Py<PyAny>>> {
            let it = match &slf.it {
                Some(it) => it.clone_ref(py),
                None => {
                    let su = py.import("tpdecomp.stockunits")?;
                    let it = su
                        .getattr("_TPU_MAGIC")?
                        .call_method1("finditer", (slf.data.bind(py),))?;
                    slf.it = Some(it.clone().unbind());
                    it.unbind()
                }
            };
            let it = it.bind(py);
            loop {
                let m = match it.call_method0("__next__") {
                    Ok(m) => m,
                    Err(e)
                        if e.is_instance_of::<
                            pyo3::exceptions::PyStopIteration,
                        >(py) =>
                    {
                        return Ok(None);
                    }
                    Err(e) => return Err(e),
                };
                let su = py.import("tpdecomp.stockunits")?;
                let parse = su.getattr("tpu")?.getattr("parse_tpu")?;
                let start = m.call_method0("start")?;
                let builtins = py.import("builtins")?;
                let sl = builtins
                    .getattr("slice")?
                    .call1((start, py.None(), py.None()))?;
                let unit = match parse
                    .call1((slf.data.bind(py).get_item(sl)?,))
                {
                    Ok(u) => u,
                    Err(e)
                        if e.is_instance_of::<
                            pyo3::exceptions::PyException,
                        >(py) =>
                    {
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                let start2 = m.call_method0("start")?;
                let pair =
                    pyo3::types::PyTuple::new(py, [start2, unit])?;
                return Ok(Some(pair.into_any().unbind()));
            }
        }
    }

    /// `stockunits._iter_tpus` twin: lazy (offset, TPU) hit iterator.
    #[pyfunction(name = "iter_tpus")]
    fn iter_tpus_twin(
        py: Python<'_>,
        data: &Bound<PyAny>,
    ) -> PyResult<IterTpus> {
        let _ = py;
        Ok(IterTpus {
            data: data.clone().unbind(),
            it: None,
        })
    }

    /// Unpack one pair with exact errors.
    fn unpack_pair_su<'py>(
        item: &Bound<'py, PyAny>,
    ) -> PyResult<[Bound<'py, PyAny>; 2]> {
        let parts = crate::tpu::unpack_exact(item, 2)?;
        Ok([parts[0].clone(), parts[1].clone()])
    }

    /// `stockunits.identify_stock_unit` twin: stock init matches.
    #[pyfunction]
    #[pyo3(signature = (data, paragraph, registry = None))]
    fn identify_stock_unit(
        py: Python<'_>,
        data: &Bound<PyAny>,
        paragraph: &Bound<PyAny>,
        registry: Option<&Bound<PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let _ = registry;
        let segments = py.import("tpdecomp.segments")?;
        let unit_init_entries = segments.getattr("unit_init_entries")?;
        let analyse_unit = segments.getattr("analyse_unit")?;
        let inits = match unit_init_entries.call1((data,)) {
            Ok(v) => v,
            Err(e)
                if e.is_instance_of::<pyo3::exceptions::PyValueError>(
                    py,
                ) =>
            {
                return Ok(pyo3::types::PyList::empty(py)
                    .into_any()
                    .unbind());
            }
            Err(e) => return Err(e),
        };
        if !inits.contains(paragraph)? {
            return Ok(pyo3::types::PyList::empty(py)
                .into_any()
                .unbind());
        }
        let analysis = match analyse_unit.call1((data, paragraph)) {
            Ok(v) => v,
            Err(e)
                if e.is_instance_of::<pyo3::exceptions::PyValueError>(
                    py,
                ) =>
            {
                return Ok(pyo3::types::PyList::empty(py)
                    .into_any()
                    .unbind());
            }
            Err(e) => return Err(e),
        };
        let stockunits = py.import("tpdecomp.stockunits")?;
        let mz =
            stockunits.getattr("parse_mz")?.call1((data,))?;
        let op = py.import("operator")?;
        let base = op.call_method1("mul", (paragraph, 16))?;
        let builtins = py.import("builtins")?;
        let sl = builtins.getattr("slice")?.call1((
            &base,
            base.add(analysis.getattr("size")?)?,
            py.None(),
        ))?;
        let segment = builtins
            .call_method1("bytes", (mz.getattr("image")?.get_item(sl)?,))?;
        let init = inits.get_item(paragraph)?;
        let relocs = pyo3::types::PySet::empty(py)?;
        for item in mz.getattr("relocs")?.try_iter()? {
            let item = item?;
            let pair = unpack_pair_su(&item)?;
            if pair[0].eq(paragraph)?
                && pair[1].ge(&init)?
            {
                relocs.add(op.call_method1(
                    "sub",
                    (&pair[1], &init),
                )?)?;
            }
        }
        let tail = segment.get_item(
            builtins
                .getattr("slice")?
                .call1((init, py.None(), py.None()))?,
        )?;
        Ok(stockunits
            .getattr("match_stock_init")?
            .call1((tail, relocs))?
            .unbind())
    }

    /// `stockunits._rewrite_block_relocs` twin: patched TPU bytes.
    #[pyfunction]
    fn rewrite_block_relocs(
        py: Python<'_>,
        image: &Bound<PyAny>,
        patch: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let struct_mod = py.import("struct")?;
        let tpu_mod = py.import("tpdecomp.tpu")?;
        let builtins = py.import("builtins")?;
        let op = py.import("operator")?;
        let unit = tpu_mod.getattr("parse_tpu")?.call1((image,))?;
        let hdr = unit.getattr("hdr")?;
        let wh = unpack_pair_su(&patch.getattr("reloc_window")?)?;
        let lo = &wh[0];
        let hi = &wh[1];
        let code_start = tpu_mod
            .getattr("_up16")?
            .call1((hdr.get_item("sym_size")?,))?;
        let reloc_start = op.call_method1(
            "add",
            (
                op.call_method1(
                    "add",
                    (
                        &code_start,
                        tpu_mod
                            .getattr("_up16")?
                            .call1((hdr.get_item("code_size")?,))?,
                    ),
                )?,
                tpu_mod
                    .getattr("_up16")?
                    .call1((hdr.get_item("const_size")?,))?,
            ),
        )?;
        let old_area = tpu_mod
            .getattr("_up16")?
            .call1((hdr.get_item("reloc_size")?,))?;
        let out = builtins.call_method1("bytearray", (image,))?;
        let blocks = pyo3::types::PyList::empty(py);
        for block in unit.getattr("blocks")?.try_iter()? {
            let block = block?;
            let mut relocs: Vec<Bound<PyAny>> = Vec::new();
            for r in block.getattr("relocs")?.try_iter()? {
                let r = r?;
                relocs.push(
                    pyo3::types::PyTuple::new(
                        py,
                        [
                            r.getattr("unit_num")?,
                            r.getattr("rtype")?,
                            r.getattr("rblock")?,
                            r.getattr("roffset")?,
                            r.getattr("offset")?,
                        ],
                    )?
                    .into_any(),
                );
            }
            if block.getattr("index")?.eq(patch.getattr("block")?)? {
                let mut kept: Vec<Bound<PyAny>> = Vec::new();
                for r in relocs.into_iter() {
                    let v = r.get_item(4)?;
                    if !(lo.le(&v)? && v.lt(hi)?) {
                        kept.push(r);
                    }
                }
                let mut relocs = kept;
                let mut prefix: Bound<PyAny> =
                    0i32.into_pyobject(py)?.into_any();
                for b in unit
                    .getattr("blocks")?
                    .get_item(
                        builtins.getattr("slice")?.call1((
                            py.None(),
                            block.getattr("index")?,
                            py.None(),
                        ))?,
                    )?
                    .try_iter()?
                {
                    let b = b?;
                    prefix = op.call_method1(
                        "add",
                        (prefix, b.getattr("size")?),
                    )?;
                }
                let at = op.call_method1("add", (&code_start, &prefix))?;
                out.set_item(
                    builtins.getattr("slice")?.call1((
                        op.call_method1("add", (&at, lo))?,
                        op.call_method1("add", (&at, hi))?,
                        py.None(),
                    ))?,
                    patch.getattr("reloc_code")?,
                )?;
                for item in patch.getattr("relocs")?.try_iter()? {
                    let item = item?;
                    let q = unpack6su(&item)?;
                    if !(lo.le(&q[0])? && q[0].lt(hi)?) {
                        let f = builtins.call_method1(
                            "format",
                            (&q[0], "X"),
                        )?;
                        let msg = "relocation 0x"
                            .into_pyobject(py)?
                            .into_any()
                            .add(&f)?
                            .add(" outside its window"
                                .into_pyobject(py)?
                                .into_any())?;
                        return Err(
                            pyo3::exceptions::PyValueError::new_err(
                                msg.extract::<String>()?,
                            ),
                        );
                    }
                    relocs.push(
                        pyo3::types::PyTuple::new(
                            py,
                            [
                                q[1].clone(),
                                q[2].clone(),
                                q[3].clone(),
                                q[4].clone(),
                                q[0].clone(),
                            ],
                        )?
                        .into_any(),
                    );
                    let got = out.get_item(
                        builtins.getattr("slice")?.call1((
                            op.call_method1("add", (&at, &q[0]))?,
                            op.call_method1(
                                "add",
                                (
                                    op.call_method1(
                                        "add",
                                        (&at, &q[0]),
                                    )?,
                                    2,
                                ),
                            )?,
                            py.None(),
                        ))?,
                    )?;
                    let want = q[5].call_method1(
                        "to_bytes",
                        (2, "little"),
                    )?;
                    if got.ne(want)? {
                        let f = builtins.call_method1(
                            "format",
                            (&q[0], "X"),
                        )?;
                        let msg = "relocation 0x"
                            .into_pyobject(py)?
                            .into_any()
                            .add(&f)?
                            .add(" placeholder disagrees"
                                .into_pyobject(py)?
                                .into_any())?;
                        return Err(
                            pyo3::exceptions::PyValueError::new_err(
                                msg.extract::<String>()?,
                            ),
                        );
                    }
                }
                let mut keyed: Vec<Bound<PyAny>> = Vec::new();
                for (idx, rv) in relocs.into_iter().enumerate() {
                    keyed.push(
                        pyo3::types::PyTuple::new(
                            py,
                            [
                                rv.get_item(4)?,
                                idx.into_pyobject(py)?.into_any(),
                                rv,
                            ],
                        )?
                        .into_any(),
                    );
                }
                let order = builtins.getattr("sorted")?.call1((
                    pyo3::types::PyList::new(py, keyed)?,
                ))?;
                let mut sorted_relocs: Vec<Bound<PyAny>> = Vec::new();
                for item in order.try_iter()? {
                    sorted_relocs.push(item?.get_item(2)?);
                }
                blocks.append(
                    pyo3::types::PyList::new(py, sorted_relocs)?,
                )?;
            } else {
                blocks.append(pyo3::types::PyList::new(py, relocs)?)?;
            }
        }
        let mut parts: Vec<Bound<PyAny>> = Vec::new();
        for bl in blocks.try_iter()? {
            let bl = bl?;
            for r in bl.try_iter()? {
                let r = r?;
                parts.push(struct_mod.call_method1(
                    "pack",
                    (
                        "<BBHHH",
                        r.get_item(0)?,
                        r.get_item(1)?,
                        r.get_item(2)?,
                        r.get_item(3)?,
                        r.get_item(4)?,
                    ),
                )?);
            }
        }
        let area = pyo3::types::PyBytes::new(py, b"").call_method1(
            "join",
            (pyo3::types::PyList::new(py, parts)?,),
        )?;
        let size = area.len()?;
        let area = op.call_method1(
            "add",
            (
                area,
                builtins.call_method1(
                    "bytes",
                    (op.call_method1(
                        "sub",
                        (
                            tpu_mod.getattr("_up16")?.call1((size,))?,
                            size,
                        ),
                    )?,),
                )?,
            ),
        )?;
        let rest = builtins.call_method1(
            "bytes",
            (out.get_item(
                builtins.getattr("slice")?.call1((
                    op.call_method1("add", (&reloc_start, &old_area))?,
                    py.None(),
                    py.None(),
                ))?,
            )?,),
        )?;
        let out = op.call_method1(
            "add",
            (
                op.call_method1(
                    "add",
                    (
                        out.get_item(
                            builtins.getattr("slice")?.call1((
                                py.None(),
                                &reloc_start,
                                py.None(),
                            ))?,
                        )?,
                        builtins.call_method1("bytearray", (&area,))?,
                    ),
                )?,
                builtins.call_method1("bytearray", (&rest,))?,
            ),
        )?;
        let fields = tpu_mod.getattr("FIELDS")?.get_item("7.0")?;
        let rpos = fields.call_method1("index", ("reloc_size",))?;
        let at = op.call_method1(
            "add",
            (4, op.call_method1("mul", (2, rpos))?),
        )?;
        struct_mod.call_method1("pack_into", ("<H", &out, at, size))?;
        let table = hdr.get_item("code_blocks")?;
        for (index, bl) in blocks.try_iter()?.enumerate() {
            let bl = bl?;
            let at = op.call_method1(
                "add",
                (
                    op.call_method1(
                        "add",
                        (
                            &table,
                            op.call_method1(
                                "mul",
                                (
                                    8,
                                    index.into_pyobject(py)?,
                                ),
                            )?,
                        ),
                    )?,
                    4,
                ),
            )?;
            struct_mod.call_method1(
                "pack_into",
                ("<H", &out, at, op.call_method1("mul", (8, bl.len()?))?),
            )?;
        }
        Ok(builtins.call_method1("bytes", (out,))?.unbind())
    }

    /// Unpack one 6-tuple with exact errors.
    fn unpack_quad_su<'py>(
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

    fn unpack_trio_su<'py>(
        item: &Bound<'py, PyAny>,
    ) -> PyResult<[Bound<'py, PyAny>; 3]> {
        let parts = crate::tpu::unpack_exact(item, 3)?;
        Ok([parts[0].clone(), parts[1].clone(), parts[2].clone()])
    }

    fn unpack6su<'py>(
        item: &Bound<'py, PyAny>,
    ) -> PyResult<[Bound<'py, PyAny>; 6]> {
        let parts = crate::tpu::unpack_exact(item, 6)?;
        Ok([
            parts[0].clone(),
            parts[1].clone(),
            parts[2].clone(),
            parts[3].clone(),
            parts[4].clone(),
            parts[5].clone(),
        ])
    }

    /// `stockunits.patched_unit_code` twin: patched TPU registry.
    #[pyfunction]
    #[pyo3(signature = (directories = None))]
    fn patched_unit_code(
        py: Python<'_>,
        directories: Option<&Bound<PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let tpu_mod = py.import("tpdecomp.tpu")?;
        let stockunits = py.import("tpdecomp.stockunits")?;
        let builtins = py.import("builtins")?;
        let directories = match directories {
            Some(d) => d.clone(),
            None => stockunits
                .getattr("default_patches_dirs")?
                .call0()?,
        };
        let out = pyo3::types::PyList::empty(py);
        let mut dirs: Vec<Bound<PyAny>> = Vec::new();
        for d in directories.try_iter()? {
            let d = d?;
            dirs.push(
                stockunits.getattr("Path")?.call1((d,))?,
            );
        }
        let order = builtins.getattr("sorted")?.call1((
            pyo3::types::PyList::new(py, dirs)?,
        ))?;
        for directory in order.try_iter()? {
            let directory = directory?;
            let files = match (|| -> PyResult<Bound<PyAny>> {
                let srt = builtins.getattr("sorted")?;
                let it = directory.call_method0("iterdir")?;
                Ok(srt.call1((it,))?)
            })() {
                Ok(f) => f,
                Err(e)
                    if e.is_instance_of::<pyo3::exceptions::PyOSError>(
                        py,
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };
            for path in files.try_iter()? {
                let path = path?;
                let index = stockunits
                    .getattr("_patch_record_index")?
                    .call1((&path,))?;
                if index.is_none() {
                    continue;
                }
                let patch = match (|| -> PyResult<Bound<PyAny>> {
                    let parse =
                        stockunits.getattr("parse_patch_file")?;
                    let body = path.call_method0("read_text")?;
                    Ok(parse.call1((body,))?)
                })() {
                    Ok(p) => p,
                    Err(e)
                        if e.is_instance_of::<
                            pyo3::exceptions::PyOSError,
                        >(py)
                            || e.is_instance_of::<
                                pyo3::exceptions::PyValueError,
                            >(py) =>
                    {
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                if !stockunits
                    .getattr("_toolchain_build")?
                    .call1((patch.getattr("builds")?,))?
                    .is_truthy()?
                {
                    continue;
                }
                let suffix = ".patch."
                    .into_pyobject(py)?
                    .into_any()
                    .add(builtins.call_method1(
                        "format",
                        (&index, ""),
                    )?)?;
                let stem = path.getattr("name")?.get_item(
                    builtins.getattr("slice")?.call1((
                        py.None(),
                        op_neg_len(py, &suffix)?,
                        py.None(),
                    ))?,
                )?;
                let tpu_name = stem.add(
                    ".".into_pyobject(py)?.into_any(),
                )?;
                let tpu_name = tpu_name.add(
                    builtins.call_method1("format", (&index, ""))?,
                )?;
                let tpu_path =
                    path.call_method1("with_name", (tpu_name,))?;
                let unit = match (|| -> PyResult<Bound<PyAny>> {
                    let data = tpu_path.call_method0("read_bytes")?;
                    Ok(tpu_mod
                        .getattr("parse_tpu")?
                        .call1((data,))?)
                })() {
                    Ok(u) => u,
                    Err(e)
                        if e.is_instance_of::<
                            pyo3::exceptions::PyOSError,
                        >(py)
                            || e.is_instance_of::<
                                pyo3::exceptions::PyValueError,
                            >(py) =>
                    {
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                if unit
                    .getattr("name")?
                    .call_method0("lower")?
                    .ne(patch
                        .getattr("unit")?
                        .call_method0("lower")?)?
                {
                    continue;
                }
                let entries = pyo3::types::PyDict::new(py);
                for proc in unit.getattr("procs")?.try_iter()? {
                    let proc = proc?;
                    for entry in unit.getattr("entries")?.try_iter()? {
                        let entry = entry?;
                        if entry.getattr("index")?.eq(proc.getattr("entry")?)?
                            && !entry.getattr("block")?.is_none()
                        {
                            entries
                                .call_method1(
                                    "setdefault",
                                    (
                                        entry.getattr("block")?,
                                        pyo3::types::PyList::empty(py),
                                    ),
                                )?
                                .call_method1(
                                    "append",
                                    (pyo3::types::PyTuple::new(
                                        py,
                                        [
                                            proc.getattr("name")?,
                                            entry.getattr("offset")?,
                                        ],
                                    )?,),
                                )?;
                        }
                    }
                }
                let codes = pyo3::types::PyList::empty(py);
                for block in unit.getattr("blocks")?.try_iter()? {
                    let block = block?;
                    let code = builtins.call_method1(
                        "bytes",
                        (block.getattr("code")?,),
                    )?;
                    if !code.is_truthy()? {
                        continue;
                    }
                    let mut pairs: Vec<Bound<PyAny>> = Vec::new();
                    for r in block.getattr("relocs")?.try_iter()? {
                        let r = r?;
                        pairs.push(
                            pyo3::types::PyTuple::new(
                                py,
                                [
                                    r.getattr("offset")?,
                                    r.getattr("rtype")?,
                                ],
                            )?
                            .into_any(),
                        );
                    }
                    let masked = stockunits
                        .getattr("_mask_positions")?
                        .call1((
                            &code,
                            pyo3::types::PyList::new(py, pairs)?,
                        ))?;
                    let got = entries.call_method1(
                        "get",
                        (
                            block.getattr("index")?,
                            pyo3::types::PyTuple::empty(py),
                        ),
                    )?;
                    let srt =
                        builtins.getattr("sorted")?.call1((got,))?;
                    let procs =
                        builtins.call_method1("tuple", (srt,))?;
                    let uname = builtins.call_method1(
                        "format",
                        (patch.getattr("unit")?, ""),
                    )?;
                    let uname = uname.add(
                        builtins.call_method1("format", (&index, ""))?,
                    )?;
                    let kwargs = pyo3::types::PyDict::new(py);
                    kwargs.set_item("unit", uname)?;
                    kwargs.set_item("build", "patch")?;
                    kwargs.set_item(
                        "source",
                        builtins.call_method1("str", (&tpu_path,))?,
                    )?;
                    kwargs.set_item("sha256", "")?;
                    kwargs.set_item(
                        "block",
                        block.getattr("index")?,
                    )?;
                    kwargs.set_item("code", &code)?;
                    kwargs.set_item("masked", masked)?;
                    kwargs.set_item("procs", procs)?;
                    codes.append(
                        stockunits
                            .getattr("StockCode")?
                            .call((), Some(&kwargs))?,
                    )?;
                }
                let uname = builtins.call_method1(
                    "format",
                    (patch.getattr("unit")?, ""),
                )?;
                let uname = uname.add(
                    builtins.call_method1("format", (&index, ""))?,
                )?;
                let kwargs = pyo3::types::PyDict::new(py);
                kwargs.set_item("unit", uname)?;
                kwargs.set_item(
                    "base",
                    patch.getattr("unit")?,
                )?;
                kwargs.set_item("index", &index)?;
                kwargs.set_item(
                    "source",
                    builtins.call_method1("str", (&tpu_path,))?,
                )?;
                kwargs.set_item(
                    "codes",
                    builtins.call_method1("tuple", (&codes,))?,
                )?;
                out.append(
                    stockunits
                        .getattr("PatchedUnit")?
                        .call((), Some(&kwargs))?,
                )?;
            }
        }
        Ok(builtins.call_method1("tuple", (out,))?.unbind())
    }

    /// `-len(x)` through operator (for the patch-stem slice).
    fn op_neg_len<'py>(
        py: Python<'py>,
        x: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let op = py.import("operator")?;
        Ok(op.call_method1(
            "neg",
            (py.import("builtins")?.call_method1("len", (x,))?,),
        )?)
    }

    /// Width of one relocation slot (the `_patch_relocs` helper).
    fn slot_width(reloc: &Bound<PyAny>) -> PyResult<i64> {
        let rf = reloc.getattr("ref")?;
        if rf.eq("relative")? || rf.eq("offset")? {
            return Ok(2);
        }
        Ok(4)
    }

    /// `stockunits._patch_relocs` twin: moved-code reloc entries.
    #[pyfunction]
    fn patch_relocs(
        py: Python<'_>,
        scan: &Bound<PyAny>,
        stock_tpu: &Bound<PyAny>,
        block_tpu_offset: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let tpu_mod = py.import("tpdecomp.tpu")?;
        let disassemble =
            py.import("tpdecomp.disasm")?.getattr("disassemble")?;
        let builtins = py.import("builtins")?;
        let op = py.import("operator")?;
        let empty = || -> PyResult<Py<PyAny>> {
            Ok(pyo3::types::PyTuple::new(
                py,
                [
                    py.None().into_bound(py).into_any(),
                    pyo3::types::PyTuple::empty(py).into_any(),
                    pyo3::types::PyBytes::new(py, b"").into_any(),
                ],
            )?
            .into_any()
            .unbind())
        };
        if !scan.getattr("window")?.is_truthy()?
            || !scan.getattr("spans")?.is_truthy()?
        {
            return empty();
        }
        let unit = tpu_mod.getattr("parse_tpu")?.call1((stock_tpu,))?;
        let mut block: Option<Bound<PyAny>> = None;
        for b in unit.getattr("blocks")?.try_iter()? {
            let b = b?;
            let size = b.getattr("size")?;
            let sl = builtins.getattr("slice")?.call1((
                block_tpu_offset,
                op.call_method1("add", (block_tpu_offset, size))?,
                py.None(),
            ))?;
            if stock_tpu.get_item(sl)?.eq(b.getattr("code")?)?
                || b.getattr("index")?.eq(scan.getattr("block")?)?
            {
                block = Some(b);
                break;
            }
        }
        let block = match block {
            Some(b) => b,
            None => return empty(),
        };
        let stock_code = block.getattr("code")?;
        let changed = pyo3::types::PySet::empty(py)?;
        for item in scan.getattr("spans")?.try_iter()? {
            let item = item?;
            let q = unpack_quad_su(&item)?;
            for o in builtins
                .call_method1(
                    "range",
                    (&q[0], op.call_method1("add", (&q[0], &q[1]))?),
                )?
                .try_iter()?
            {
                changed.add(o?)?;
            }
        }
        let mut lo = builtins.call_method1("min", (&changed,))?;
        let mut hi = op.call_method1(
            "add",
            (builtins.call_method1("max", (&changed,))?, 1),
        )?;
        let mut touched = false;
        for r in block.getattr("relocs")?.try_iter()? {
            let r = r?;
            if r.getattr("offset")?.lt(&hi)?
                && op
                    .call_method1(
                        "add",
                        (r.getattr("offset")?, slot_width(&r)?),
                    )?
                    .gt(&lo)?
            {
                touched = true;
                break;
            }
        }
        if !touched {
            return empty();
        }
        let mut grown = true;
        while grown {
            grown = false;
            for r in block.getattr("relocs")?.try_iter()? {
                let r = r?;
                if r.getattr("offset")?.lt(&hi)?
                    && op
                        .call_method1(
                            "add",
                            (r.getattr("offset")?, slot_width(&r)?),
                        )?
                        .gt(&lo)?
                    && (r.getattr("offset")?.lt(&lo)?
                        || op
                            .call_method1(
                                "add",
                                (
                                    r.getattr("offset")?,
                                    slot_width(&r)?,
                                ),
                            )?
                            .gt(&hi)?)
                {
                    let new_lo = builtins.call_method1(
                        "min",
                        (&lo, r.getattr("offset")?),
                    )?;
                    let new_hi = builtins.call_method1(
                        "max",
                        (
                            &hi,
                            op.call_method1(
                                "add",
                                (
                                    r.getattr("offset")?,
                                    slot_width(&r)?,
                                ),
                            )?,
                        ),
                    )?;
                    lo = new_lo;
                    hi = new_hi;
                    grown = true;
                }
            }
        }
        for off in scan.getattr("window_relocs")?.try_iter()? {
            let off = off?;
            let o2 = op.call_method1("add", (&off, 2))?;
            if (lo.le(&off)? && off.lt(&hi)?)
                || (lo.lt(&o2)? && o2.le(&hi)?)
            {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "a loader relocation sits in the patch window",
                ));
            }
        }
        let targets = pyo3::types::PyDict::new(py);
        for r in block.getattr("relocs")?.try_iter()? {
            let r = r?;
            let ro = r.getattr("offset")?;
            if (lo.le(&ro)? && ro.lt(&hi)?)
                || !r.getattr("ref")?.eq("offset")?
            {
                continue;
            }
            let value = builtins.getattr("int")?.call_method1(
                "from_bytes",
                (
                    scan.getattr("window")?.get_item(
                        builtins.getattr("slice")?.call1((
                            r.getattr("offset")?,
                            op.call_method1(
                                "add",
                                (r.getattr("offset")?, 2),
                            )?,
                            py.None(),
                        ))?,
                    )?,
                    "little",
                ),
            )?;
            targets.call_method1("setdefault", (value, r))?;
        }
        let entries = pyo3::types::PyList::empty(py);
        for ins in disassemble
            .call1((
                scan.getattr("window")?,
                0,
                pyo3::types::PySet::empty(py)?,
            ))?
            .try_iter()?
        {
            let ins = ins?;
            if ins.getattr("end")?.le(&lo)?
                || ins.getattr("addr")?.ge(&hi)?
            {
                continue;
            }
            let raw = ins.getattr("raw")?;
            let pfx = raw.get_item(
                builtins.getattr("slice")?.call1((
                    py.None(),
                    1,
                    py.None(),
                ))?,
            )?;
            let is_seg = pfx.eq(pyo3::types::PyBytes::new(py, b"\x26"))?
                || pfx.eq(pyo3::types::PyBytes::new(py, b"\x2e"))?
                || pfx.eq(pyo3::types::PyBytes::new(py, b"\x36"))?
                || pfx.eq(pyo3::types::PyBytes::new(py, b"\x3e"))?;
            let prefix = if is_seg { 1i32 } else { 0i32 };
            let opp = raw.get_item(
                builtins.getattr("slice")?.call1((
                    prefix,
                    prefix + 1,
                    py.None(),
                ))?,
            )?;
            let field: Option<Bound<PyAny>>;
            // NOTE: `0xA0 <= op[0] <= 0xA3` reads `op[0]` once,
            // after the truthiness check.
            let moffs = if opp.is_truthy()? {
                let b0 = opp.get_item(0)?;
                b0.ge(0xA0)? && b0.le(0xA3)?
            } else {
                false
            };
            if moffs {
                field = Some(op.call_method1(
                    "add",
                    (
                        op.call_method1(
                            "add",
                            (ins.getattr("addr")?, prefix),
                        )?,
                        1,
                    ),
                )?);
            } else if raw.len()? >= (prefix + 4) as usize
                && op
                    .call_method1(
                        "and_",
                        (
                            raw.get_item(prefix + 1)?,
                            0xC7,
                        ),
                    )?
                    .eq(0x06)?
                && {
                    let b0 = opp.get_item(0)?;
                    !b0.eq(0xE8)? && !b0.eq(0xE9)? && !b0.eq(0xEB)?
                }
            {
                field = Some(op.call_method1(
                    "add",
                    (
                        op.call_method1(
                            "add",
                            (ins.getattr("addr")?, prefix),
                        )?,
                        2,
                    ),
                )?);
            } else {
                continue;
            }
            let field = field.unwrap();
            if !(lo.le(&field)? && field.lt(&hi)?) {
                continue;
            }
            let value = builtins.getattr("int")?.call_method1(
                "from_bytes",
                (
                    scan.getattr("window")?.get_item(
                        builtins.getattr("slice")?.call1((
                            &field,
                            op.call_method1("add", (&field, 2))?,
                            py.None(),
                        ))?,
                    )?,
                    "little",
                ),
            )?;
            let source = targets.call_method1("get", (&value,))?;
            if source.is_none() {
                let fv = builtins
                    .call_method1("format", (&value, "04X"))?;
                let ff =
                    builtins.call_method1("format", (&field, "X"))?;
                let msg = "unresolved memory operand 0x"
                    .into_pyobject(py)?
                    .into_any()
                    .add(&fv)?
                    .add(" at 0x".into_pyobject(py)?.into_any())?
                    .add(&ff)?;
                return Err(pyo3::exceptions::PyValueError::new_err(
                    msg.extract::<String>()?,
                ));
            }
            let word = builtins.getattr("int")?.call_method1(
                "from_bytes",
                (
                    stock_code.get_item(
                        builtins.getattr("slice")?.call1((
                            source.getattr("offset")?,
                            op.call_method1(
                                "add",
                                (source.getattr("offset")?, 2),
                            )?,
                            py.None(),
                        ))?,
                    )?,
                    "little",
                ),
            )?;
            entries.append(pyo3::types::PyTuple::new(
                py,
                [
                    field,
                    source.getattr("unit_num")?,
                    source.getattr("rtype")?,
                    source.getattr("rblock")?,
                    source.getattr("roffset")?,
                    word,
                ],
            )?)?;
        }
        let code = builtins.call_method1(
            "bytearray",
            (scan.getattr("window")?.get_item(
                builtins.getattr("slice")?.call1((&lo, &hi, py.None()))?,
            )?,),
        )?;
        for item in entries.try_iter()? {
            let item = item?;
            let q = unpack6su(&item)?;
            code.set_item(
                builtins.getattr("slice")?.call1((
                    op.call_method1("sub", (&q[0], &lo))?,
                    op.call_method1(
                        "add",
                        (
                            op.call_method1("sub", (&q[0], &lo))?,
                            2,
                        ),
                    )?,
                    py.None(),
                ))?,
                q[5].call_method1("to_bytes", (2, "little"))?,
            )?;
        }
        let out = pyo3::types::PyTuple::new(
            py,
            [
                pyo3::types::PyTuple::new(py, [lo, hi])?.into_any(),
                builtins.call_method1("tuple", (&entries,))?,
                builtins.call_method1("bytes", (&code,))?,
            ],
        )?;
        Ok(out.into_any().unbind())
    }

    /// `stockunits.splice_unit_tpu` twin: library with one swap.
    #[pyfunction]
    fn splice_unit_tpu(
        py: Python<'_>,
        tpl: &Bound<PyAny>,
        unit_name: &Bound<PyAny>,
        tpu_data: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let stockunits = py.import("tpdecomp.stockunits")?;
        let builtins = py.import("builtins")?;
        let op = py.import("operator")?;
        let unit = match stockunits
            .getattr("tpu")?
            .getattr("parse_tpu")?
            .call1((tpu_data,))
        {
            Ok(u) => u,
            Err(e)
                if e.is_instance_of::<
                    pyo3::exceptions::PyValueError,
                >(py) =>
            {
                return Ok(py.None());
            }
            Err(e) => return Err(e),
        };
        if unit
            .getattr("name")?
            .call_method0("lower")?
            .ne(unit_name.call_method0("lower")?)?
        {
            return Ok(py.None());
        }
        let images = builtins.call_method1(
            "list",
            (stockunits
                .getattr("_iter_tpus")?
                .call1((tpl,))?,),
        )?;
        for item in builtins
            .getattr("enumerate")?
            .call1((&images,))?
            .try_iter()?
        {
            let item = item?;
            let outer = unpack_pair_su(&item)?;
            let inner = unpack_pair_su(&outer[1])?;
            let index = &outer[0];
            let offset = &inner[0];
            let image = &inner[1];
            if image
                .getattr("name")?
                .call_method0("lower")?
                .ne(unit_name.call_method0("lower")?)?
            {
                continue;
            }
            let end = if op
                .call_method1("add", (index, 1))?
                .lt(images.len()?)?
            {
                images
                    .get_item(op.call_method1(
                        "add",
                        (index, 1),
                    )?)?
                    .get_item(0)?
            } else {
                builtins.call_method1("len", (tpl,))?
            };
            let patched = op.call_method1(
                "add",
                (
                    op.call_method1(
                        "add",
                        (
                            tpl.get_item(
                                builtins
                                    .getattr("slice")?
                                    .call1((
                                        py.None(),
                                        offset,
                                        py.None(),
                                    ))?,
                            )?,
                            tpu_data,
                        ),
                    )?,
                    tpl.get_item(
                        builtins.getattr("slice")?.call1((
                            &end,
                            py.None(),
                            py.None(),
                        ))?,
                    )?,
                ),
            )?;
            match stockunits
                .getattr("tpu")?
                .getattr("parse_tpu")?
                .call1((patched.get_item(
                    builtins.getattr("slice")?.call1((
                        offset,
                        op.call_method1(
                            "add",
                            (
                                offset,
                                builtins.call_method1(
                                    "len",
                                    (tpu_data,),
                                )?,
                            ),
                        )?,
                        py.None(),
                    ))?,
                )?,))
            {
                Ok(_) => {}
                Err(e)
                    if e.is_instance_of::<
                        pyo3::exceptions::PyValueError,
                    >(py) =>
                {
                    return Ok(py.None());
                }
                Err(e) => return Err(e),
            }
            return Ok(patched.unbind());
        }
        Ok(py.None())
    }

    /// `stockunits.extract_tpl_units` twin: split a TPL library.
    #[pyfunction]
    fn extract_tpl_units(
        py: Python<'_>,
        data: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let stockunits = py.import("tpdecomp.stockunits")?;
        let builtins = py.import("builtins")?;
        let op = py.import("operator")?;
        let images = builtins.call_method1(
            "list",
            (stockunits
                .getattr("_iter_tpus")?
                .call1((data,))?,),
        )?;
        if !images.is_truthy()? {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "not a TPL library: no unit image found",
            ));
        }
        let out = pyo3::types::PyList::empty(py);
        for item in builtins
            .getattr("enumerate")?
            .call1((&images,))?
            .try_iter()?
        {
            let item = item?;
            let outer = unpack_pair_su(&item)?;
            let inner = unpack_pair_su(&outer[1])?;
            let index = &outer[0];
            let offset = &inner[0];
            let image = &inner[1];
            let end = if op
                .call_method1("add", (index, 1))?
                .lt(images.len()?)?
            {
                images
                    .get_item(op.call_method1(
                        "add",
                        (index, 1),
                    )?)?
                    .get_item(0)?
            } else {
                builtins.call_method1("len", (data,))?
            };
            let blob = data.get_item(
                builtins.getattr("slice")?.call1((
                    offset,
                    &end,
                    py.None(),
                ))?,
            )?;
            let back = match stockunits
                .getattr("tpu")?
                .getattr("parse_tpu")?
                .call1((&blob,))
            {
                Ok(b) => b,
                Err(e)
                    if e.is_instance_of::<
                        pyo3::exceptions::PyValueError,
                    >(py) =>
                {
                    let nm = builtins.call_method1(
                        "format",
                        (image.getattr("name")?, ""),
                    )?;
                    let msg = "not a TPL library: "
                        .into_pyobject(py)?
                        .into_any()
                        .add(&nm)?
                        .add(
                            " slice fails to re-parse"
                                .into_pyobject(py)?
                                .into_any(),
                        )?;
                    let err =
                        pyo3::exceptions::PyValueError::new_err(
                            msg.extract::<String>()?,
                        );
                    err.set_cause(py, None);
                    err.value(py).setattr(
                        "__suppress_context__",
                        true,
                    )?;
                    return Err(err);
                }
                Err(e) => return Err(e),
            };
            if back
                .getattr("name")?
                .call_method0("lower")?
                .ne(image
                    .getattr("name")?
                    .call_method0("lower")?)?
            {
                let nm = builtins.call_method1(
                    "format",
                    (image.getattr("name")?, ""),
                )?;
                let bm = builtins.call_method1(
                    "format",
                    (back.getattr("name")?, ""),
                )?;
                let msg = "not a TPL library: "
                    .into_pyobject(py)?
                    .into_any()
                    .add(&nm)?
                    .add(
                        " slice re-parses as "
                            .into_pyobject(py)?
                            .into_any(),
                    )?
                    .add(&bm)?;
                return Err(pyo3::exceptions::PyValueError::new_err(
                    msg.extract::<String>()?,
                ));
            }
            out.append(pyo3::types::PyTuple::new(
                py,
                [image.getattr("name")?, offset.clone(), blob],
            )?)?;
        }
        Ok(out.into_any().unbind())
    }

    /// `stockunits.recreate_patched_tpu` twin: patched TPU bytes.
    #[pyfunction]
    fn recreate_patched_tpu(
        py: Python<'_>,
        stock_tpu: &Bound<PyAny>,
        patch: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let tpu_mod = py.import("tpdecomp.tpu")?;
        let stockunits = py.import("tpdecomp.stockunits")?;
        let builtins = py.import("builtins")?;
        let op = py.import("operator")?;
        let mut out =
            builtins.call_method1("bytearray", (stock_tpu,))?;
        for item in patch.getattr("spans")?.try_iter()? {
            let item = item?;
            let trio = unpack_trio_su(&item)?;
            let offset = &trio[0];
            let original = &trio[1];
            let new = &trio[2];
            let at = op.call_method1(
                "add",
                (patch.getattr("block_tpu_offset")?, offset),
            )?;
            if builtins
                .call_method1(
                    "bytes",
                    (out.get_item(
                        builtins.getattr("slice")?.call1((
                            &at,
                            op.call_method1(
                                "add",
                                (
                                    &at,
                                    builtins.call_method1(
                                        "len",
                                        (original,),
                                    )?,
                                ),
                            )?,
                            py.None(),
                        ))?,
                    )?,),
                )?
                .ne(original)?
            {
                let fo =
                    builtins.call_method1("format", (offset, "X"))?;
                let msg = "stock TPU drifted at block offset 0x"
                    .into_pyobject(py)?
                    .into_any()
                    .add(&fo)?;
                return Err(pyo3::exceptions::PyValueError::new_err(
                    msg.extract::<String>()?,
                ));
            }
            out.set_item(
                builtins.getattr("slice")?.call1((
                    &at,
                    op.call_method1(
                        "add",
                        (
                            &at,
                            builtins.call_method1("len", (original,))?,
                        ),
                    )?,
                    py.None(),
                ))?,
                new,
            )?;
        }
        if !patch.getattr("reloc_window")?.is_none() {
            out = builtins.call_method1(
                "bytearray",
                (stockunits
                    .getattr("_rewrite_block_relocs")?
                    .call1((
                        builtins.call_method1("bytes", (&out,))?,
                        patch,
                    ))?,),
            )?;
        }
        tpu_mod
            .getattr("parse_tpu")?
            .call1((builtins.call_method1("bytes", (&out,))?,))?;
        Ok(builtins.call_method1("bytes", (&out,))?.unbind())
    }

    #[pyfunction]
    fn stock_tpu_image<'py>(
        py: Python<'py>,
        unit: &str,
        build: &str,
    ) -> PyResult<(Bound<'py, PyBytes>, String, String, usize)> {
        use pyo3::exceptions::{PyException, PyValueError};
        use sha2::{Digest, Sha256};

        let root = crate::toolchain::repo_root(py)?;
        let wanted = unit.to_lowercase();
        for (provider, version) in crate::toolchain::stock_roots_at(&root) {
            if version != build {
                continue;
            }
            for filename in crate::toolchain::STOCK_FILENAMES {
                let path = provider.join(filename);
                let Ok(data) = std::fs::read(&path) else { continue };
                let candidates = stock_tpus(py, &data).map(|parsed| {
                    parsed.map(|(offset, unit)| (offset, unit.name.to_lowercase()))
                }).collect::<PyResult<Vec<_>>>()?;
                for (index, &(offset, ref name)) in candidates.iter().enumerate() {
                    if name != &wanted {
                        continue;
                    }
                    let end = candidates.get(index + 1).map_or(data.len(), |entry| entry.0);
                    let image = &data[offset..end];
                    let parsed = match crate::tpu::parse_tpu(py, image) {
                        Ok(parsed) => parsed,
                        Err(err) if err.is_instance_of::<PyException>(py) => continue,
                        Err(err) => return Err(err),
                    };
                    if parsed.name.to_lowercase() == wanted {
                        let source = path.strip_prefix(&root).unwrap_or(&path)
                            .to_string_lossy().into_owned();
                        return Ok((
                            PyBytes::new(py, image),
                            source,
                            format!("{:x}", Sha256::digest(&data)),
                            offset,
                        ));
                    }
                }
            }
        }
        Err(PyValueError::new_err(format!("no stock TPU image for {unit} ({build})")))
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_class::<super::StockInit>()?;
        m.add_class::<super::StockCode>()?;
        m.add_class::<super::StockCodeHit>()?;
        m.add_class::<super::WindowScan>()?;
        m.add_class::<super::StockPatch>()?;
        m.add_class::<super::PatchedUnit>()?;
        m.add_class::<IterTpus>()?;
        m.add_function(wrap_pyfunction!(match_stock_init, m)?)?;
        m.add_function(wrap_pyfunction!(match_stock_code, m)?)?;
        m.add_function(wrap_pyfunction!(match_stock_windows, m)?)?;
        m.add_function(wrap_pyfunction!(window_entry_names, m)?)?;
        m.add_function(wrap_pyfunction!(stock_entry_names, m)?)?;
        m.add_function(wrap_pyfunction!(render_patch_file, m)?)?;
        m.add_function(wrap_pyfunction!(parse_patch_file, m)?)?;
        m.add_function(wrap_pyfunction!(mask_positions, m)?)?;
        m.add_function(wrap_pyfunction!(toolchain_roots, m)?)?;
        m.add_function(wrap_pyfunction!(stock_tpu_image, m)?)?;
        m.add_function(wrap_pyfunction!(stock_unit_inits, m)?)?;
        m.add_function(wrap_pyfunction!(stock_unit_code, m)?)?;
        m.add_function(wrap_pyfunction!(whole_code_hits, m)?)?;
        m.add_function(wrap_pyfunction!(scan_stock_windows, m)?)?;
        m.add_function(wrap_pyfunction!(stock_patches_dir, m)?)?;
        m.add_function(wrap_pyfunction!(patch_record_index, m)?)?;
        m.add_function(wrap_pyfunction!(default_patches_dirs, m)?)?;
        m.add_function(wrap_pyfunction!(toolchain_build, m)?)?;
        m.add_function(wrap_pyfunction!(find_matching_record, m)?)?;
        m.add_function(wrap_pyfunction!(iter_tpus_twin, m)?)?;
        m.add_function(wrap_pyfunction!(identify_stock_unit, m)?)?;
        m.add_function(wrap_pyfunction!(rewrite_block_relocs, m)?)?;
        m.add_function(wrap_pyfunction!(patched_unit_code, m)?)?;
        m.add_function(wrap_pyfunction!(patch_relocs, m)?)?;
        m.add_function(wrap_pyfunction!(recreate_patched_tpu, m)?)?;
        m.add_function(wrap_pyfunction!(extract_tpl_units, m)?)?;
        m.add_function(wrap_pyfunction!(splice_unit_tpu, m)?)?;
        Ok(())
    }
}
