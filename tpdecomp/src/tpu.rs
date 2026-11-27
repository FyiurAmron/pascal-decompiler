//! TPU format core twin (part 1: symbol types + type leaves).
//!
//! Twin of the pure leaves of `tpu.py` (that file keeps its
//! Python originals as the `TPDECOMP_RUST=0` fallback; routing
//! is decided per function by the committed benchmark). Covered
//! here: the symbol dataclasses returned by routed parsers
//! (ProcParam/ProcSig/FieldSym/TypeSym/ConstVarSym), the
//! hash-table walker, the 7.0 signature/const/type parsers, the
//! typed-const readers and the file-record mtime. `parse_tpu`
//! and the checksum predictors port next; disasm/emulator-bound
//! composers stay Python until their dependencies go native.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use indexmap::IndexMap;
use pyo3::exceptions::{PyIndexError, PyKeyError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDateTime, PyDict, PySet, PySlice};

// ---------------------------------------------------------------------------
// exact bytes indexing
// ---------------------------------------------------------------------------

/// `data[i]` with exact bytes semantics (negative wraps, OOB raises).
pub(crate) fn bget(data: &[u8], i: i64) -> PyResult<u8> {
    let n = data.len() as i64;
    let j = if i < 0 { i + n } else { i };
    if j < 0 || j >= n {
        return Err(PyIndexError::new_err("index out of range"));
    }
    Ok(data[j as usize])
}

/// Clamped `[a:b]` index range (shared by slices and slice assignment).
fn clamp_range(n: i64, a: i64, b: i64) -> (usize, usize) {
    let mut lo = if a < 0 { (a + n).max(0) } else { a.min(n) };
    let hi = if b < 0 { (b + n).max(0) } else { b.min(n) };
    if lo > hi {
        lo = hi;
    }
    (lo as usize, hi as usize)
}

/// `data[a:b]` with exact slice semantics (clamped, never raises).
fn bslice(data: &[u8], a: i64, b: i64) -> &[u8] {
    let (lo, hi) = clamp_range(data.len() as i64, a, b);
    &data[lo..hi]
}

/// `struct.error` with a preformatted message (mz.rs idiom).
pub(crate) fn struct_error(py: Python<'_>, msg: String) -> PyErr {
    py.import("struct")
        .and_then(|m| m.getattr("error"))
        .map(|e| PyErr::from_value(e.call1((msg,)).unwrap()))
        .unwrap_or_else(|e| e)
}

/// Effective read offset of `struct.unpack_from(fmt, data, off)` needing
/// `need` bytes, with exact struct errors (shared by every unpack site).
pub(crate) fn unpack_at(
    py: Python<'_>,
    data: &[u8],
    off: i64,
    need: usize,
) -> PyResult<usize> {
    let n = data.len() as i64;
    if off < 0 {
        if off < -n {
            return Err(struct_error(
                py,
                format!("offset {off} out of range for {n}-byte buffer"),
            ));
        }
        let j = off + n;
        if j + need as i64 > n {
            return Err(struct_error(
                py,
                format!("not enough data to unpack {need} bytes at offset {off}"),
            ));
        }
        return Ok(j as usize);
    }
    if off.checked_add(need as i64).is_none_or(|x| x > n) {
        return Err(struct_error(
            py,
            format!(
                "unpack_from requires a buffer of at least {} bytes for unpacking {need} bytes at offset {off} (actual buffer size is {n})",
                off as u128 + need as u128
            ),
        ));
    }
    Ok(off as usize)
}

/// Fixed-arity unpack with exact CPython errors (shared by every site).
///
/// Exact list/tuple takes the sized path (both errors carry the
/// got-count); every other iterable pulls at most n+1 items, so
/// "too many" has no count and infinite iterators fail fast
/// instead of hanging the drain.
pub(crate) fn unpack_exact<'py>(
    item: &Bound<'py, PyAny>,
    n: usize,
) -> PyResult<Vec<Bound<'py, PyAny>>> {
    use pyo3::types::{PyList, PyTuple};
    if item.is_exact_instance_of::<PyList>()
        || item.is_exact_instance_of::<PyTuple>()
    {
        let parts: Vec<Bound<PyAny>> =
            item.try_iter()?.collect::<PyResult<_>>()?;
        if parts.len() < n {
            return Err(
                pyo3::exceptions::PyValueError::new_err(format!(
                    "not enough values to unpack (expected {n}, got {})",
                    parts.len()
                )),
            );
        }
        if parts.len() > n {
            return Err(
                pyo3::exceptions::PyValueError::new_err(format!(
                    "too many values to unpack (expected {n}, got {})",
                    parts.len()
                )),
            );
        }
        return Ok(parts);
    }
    let mut it = match item.try_iter() {
        Ok(it) => it,
        Err(_) => {
            return Err(pyo3::exceptions::PyTypeError::new_err(
                format!(
                    "cannot unpack non-iterable {} object",
                    item.get_type().name()?
                ),
            ));
        }
    };
    let mut parts: Vec<Bound<PyAny>> = Vec::new();
    for _ in 0..n {
        match it.next() {
            Some(v) => parts.push(v?),
            None => {
                return Err(
                    pyo3::exceptions::PyValueError::new_err(
                        format!(
                            "not enough values to unpack (expected {n}, got {})",
                            parts.len()
                        ),
                    ),
                );
            }
        }
    }
    match it.next() {
        Some(v) => {
            v?;
            Err(pyo3::exceptions::PyValueError::new_err(format!(
                "too many values to unpack (expected {n})"
            )))
        }
        None => Ok(parts),
    }
}

/// `_r16(data, off)`: `struct.unpack_from("<H", ...)` incl. errors.
fn r16(py: Python<'_>, data: &[u8], off: i64) -> PyResult<i64> {
    let o = unpack_at(py, data, off, 2)?;
    Ok(data[o] as i64 | ((data[o + 1] as i64) << 8))
}

/// latin1 decode (byte -> U+0000..U+00FF, infallible).
fn latin1(bs: &[u8]) -> String {
    bs.iter().map(|&b| b as char).collect()
}

/// Python `repr` of a string (quoting + escapes via CPython itself).
fn q(py: Python<'_>, s: &str) -> PyResult<String> {
    Ok(s.into_pyobject(py)?.repr()?.to_string())
}

/// Python `repr` of bytes.
fn qb(py: Python<'_>, bs: &[u8]) -> PyResult<String> {
    Ok(PyBytes::new(py, bs).repr()?.to_string())
}

/// `els[i]` with exact list semantics (negative wraps, OOB raises).
fn list_get<T>(els: &[T], i: i64) -> PyResult<&T> {
    let n = els.len() as i64;
    let j = if i < 0 { i + n } else { i };
    if j < 0 || j >= n {
        return Err(PyIndexError::new_err("list index out of range"));
    }
    Ok(&els[j as usize])
}

/// Owned clones of a list of bound twin instances (for `#[new]`s).
fn unvec<'a, T>(xs: Vec<Bound<'a, T>>) -> Vec<T>
where
    T: pyo3::PyClass + Clone,
{
    xs.iter().map(|x| T::clone(&x.borrow())).collect()
}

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

// ---------------------------------------------------------------------------
// frozen forensic tables (bench drift-checks them against tpu.py)
// ---------------------------------------------------------------------------

/// Predefined type tags (probe T1): (TPC name, bytes).
fn tag_kind(tag: i64) -> Option<(&'static str, i64)> {
    match tag {
        0x02 => Some(("ShortInt", 1)),
        0x16 => Some(("Byte", 1)),
        0x72 => Some(("Boolean", 1)),
        0xCE => Some(("Char", 1)),
        0x2A => Some(("Integer", 2)),
        0x3E => Some(("Word", 2)),
        0x52 => Some(("LongInt", 4)),
        0xAE => Some(("Pointer", 4)),
        0xFA => Some(("Real", 6)),
        0x8A => Some(("file", 128)),
        0x96 => Some(("Text", 256)),
        _ => None,
    }
}

/// Sig-only predefined tags (probe tputype): untyped var params spell
/// bare, open string spells `string`.
fn sig_kind(tag: i64) -> Option<&'static str> {
    match tag {
        0x82 => Some(""),
        0xBA => Some("string"),
        _ => None,
    }
}

/// Parameter passing bytes (probe SARGS: value/var/const).
fn passing(byte: u8) -> Option<&'static str> {
    match byte {
        0x02 => Some("value"),
        0x06 => Some("var"),
        0x42 => Some("const"),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// symbol dataclasses
// ---------------------------------------------------------------------------

#[pyclass(module = "tpdecomp.tpdecomp_rs", get_all)]
#[derive(Debug, Clone, PartialEq)]
pub struct ProcParam {
    pub tag: i64,
    pub kind: String,
    pub passing: String,
}

#[pymethods]
impl ProcParam {
    #[new]
    fn new(tag: i64, kind: String, passing: String) -> Self {
        Self { tag, kind, passing }
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> PyResult<bool> {
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(self == other),
            pyo3::pyclass::CompareOp::Ne => Ok(self != other),
            _ => Err(ord_err(op, "ProcParam")),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        self.py_repr(py)
    }
}

impl ProcParam {
    fn py_repr(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "ProcParam(tag={}, kind={}, passing={})",
            self.tag,
            q(py, &self.kind)?,
            q(py, &self.passing)?
        ))
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs", get_all)]
#[derive(Debug, Clone, PartialEq)]
pub struct ProcSig {
    pub result_tag: i64,
    pub result_kind: String,
    pub params: Vec<ProcParam>,
}

#[pymethods]
impl ProcSig {
    #[new]
    fn new(
        result_tag: i64,
        result_kind: String,
        params: Vec<Bound<'_, ProcParam>>,
    ) -> Self {
        let params =
            params.iter().map(|p| ProcParam::clone(&p.borrow())).collect();
        Self { result_tag, result_kind, params }
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> PyResult<bool> {
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(self == other),
            pyo3::pyclass::CompareOp::Ne => Ok(self != other),
            _ => Err(ord_err(op, "ProcSig")),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        self.py_repr(py)
    }
}

impl ProcSig {
    fn py_repr(&self, py: Python<'_>) -> PyResult<String> {
        let mut parts = Vec::with_capacity(self.params.len());
        for p in &self.params {
            parts.push(p.py_repr(py)?);
        }
        Ok(format!(
            "ProcSig(result_tag={}, result_kind={}, params=[{}])",
            self.result_tag,
            q(py, &self.result_kind)?,
            parts.join(", ")
        ))
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs", get_all)]
#[derive(Debug, Clone, PartialEq)]
pub struct FieldSym {
    pub name: String,
    pub offset: i64,
    pub spell: String,
    pub size: i64,
}

#[pymethods]
impl FieldSym {
    #[new]
    #[pyo3(signature = (name, offset, spell, size = 0))]
    fn new(name: String, offset: i64, spell: String, size: i64) -> Self {
        Self { name, offset, spell, size }
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> PyResult<bool> {
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(self == other),
            pyo3::pyclass::CompareOp::Ne => Ok(self != other),
            _ => Err(ord_err(op, "FieldSym")),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        self.py_repr(py)
    }
}

impl FieldSym {
    fn py_repr(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "FieldSym(name={}, offset={}, spell={}, size={})",
            q(py, &self.name)?,
            self.offset,
            q(py, &self.spell)?,
            self.size
        ))
    }
}

fn unfield_vec(fs: Vec<Bound<'_, FieldSym>>) -> Vec<FieldSym> {
    fs.iter().map(|f| FieldSym::clone(&f.borrow())).collect()
}

#[pyclass(module = "tpdecomp.tpdecomp_rs", get_all)]
#[derive(Debug, Clone, PartialEq)]
pub struct TypeSym {
    pub name: String,
    pub kind: String,
    pub size: i64,
    pub maxlen: i64,
    pub low: i64,
    pub high: i64,
    pub elem: String,
    pub fields: Vec<FieldSym>,
    pub fixed: Vec<FieldSym>,
    pub arms: Vec<Vec<FieldSym>>,
    pub target: String,
    pub sig: Option<ProcSig>,
    pub rec_off: i64,
    pub self_ptr: i64,
}

#[pymethods]
impl TypeSym {
    #[new]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (name, kind, size, maxlen = 0, low = 0, high = 0,
                        elem = "", fields = None, fixed = None, arms = None,
                        target = "", sig = None, rec_off = 0, self_ptr = 0))]
    fn new(
        name: String,
        kind: String,
        size: i64,
        maxlen: i64,
        low: i64,
        high: i64,
        elem: &str,
        fields: Option<Vec<Bound<'_, FieldSym>>>,
        fixed: Option<Vec<Bound<'_, FieldSym>>>,
        arms: Option<Vec<Vec<Bound<'_, FieldSym>>>>,
        target: &str,
        sig: Option<Bound<'_, ProcSig>>,
        rec_off: i64,
        self_ptr: i64,
    ) -> Self {
        Self {
            name,
            kind,
            size,
            maxlen,
            low,
            high,
            elem: elem.to_string(),
            fields: fields.map(unfield_vec).unwrap_or_default(),
            fixed: fixed.map(unfield_vec).unwrap_or_default(),
            arms: arms
                .map(|aa| aa.into_iter().map(unfield_vec).collect())
                .unwrap_or_default(),
            target: target.to_string(),
            sig: sig.map(|s| ProcSig::clone(&s.borrow())),
            rec_off,
            self_ptr,
        }
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> PyResult<bool> {
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(self == other),
            pyo3::pyclass::CompareOp::Ne => Ok(self != other),
            _ => Err(ord_err(op, "TypeSym")),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        self.py_repr(py)
    }
}

impl TypeSym {
    fn py_repr(&self, py: Python<'_>) -> PyResult<String> {
        let fields: Vec<String> =
            self.fields.iter().map(|f| f.py_repr(py)).collect::<PyResult<_>>()?;
        let fixed: Vec<String> =
            self.fixed.iter().map(|f| f.py_repr(py)).collect::<PyResult<_>>()?;
        let mut arms = Vec::with_capacity(self.arms.len());
        for arm in &self.arms {
            let fs: Vec<String> =
                arm.iter().map(|f| f.py_repr(py)).collect::<PyResult<_>>()?;
            arms.push(format!("[{}]", fs.join(", ")));
        }
        let sig = match &self.sig {
            Some(s) => s.py_repr(py)?,
            None => "None".to_string(),
        };
        Ok(format!(
            "TypeSym(name={}, kind={}, size={}, maxlen={}, low={}, high={}, \
             elem={}, fields=[{}], fixed=[{}], arms=[{}], target={}, sig={}, \
             rec_off={}, self_ptr={})",
            q(py, &self.name)?,
            q(py, &self.kind)?,
            self.size,
            self.maxlen,
            self.low,
            self.high,
            q(py, &self.elem)?,
            fields.join(", "),
            fixed.join(", "),
            arms.join(", "),
            q(py, &self.target)?,
            sig,
            self.rec_off,
            self.self_ptr
        ))
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs", get_all)]
#[derive(Debug, Clone, PartialEq)]
pub struct ConstVarSym {
    pub name: String,
    pub block: i64,
    pub offset: i64,
    pub size: i64,
    pub kind: String,
    pub value: i64,
    pub in_interface: bool,
    pub rec_off: i64,
    pub inferred: bool,
}

#[pymethods]
impl ConstVarSym {
    #[new]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (name, block, offset, size, kind, value,
                        in_interface, rec_off = 0, inferred = false))]
    fn new(
        name: String,
        block: i64,
        offset: i64,
        size: i64,
        kind: String,
        value: i64,
        in_interface: bool,
        rec_off: i64,
        inferred: bool,
    ) -> Self {
        Self { name, block, offset, size, kind, value, in_interface, rec_off, inferred }
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> PyResult<bool> {
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(self == other),
            pyo3::pyclass::CompareOp::Ne => Ok(self != other),
            _ => Err(ord_err(op, "ConstVarSym")),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        self.py_repr(py)
    }
}

impl ConstVarSym {
    fn py_repr(&self, py: Python<'_>) -> PyResult<String> {
        let b = |v: bool| if v { "True" } else { "False" };
        Ok(format!(
            "ConstVarSym(name={}, block={}, offset={}, size={}, kind={}, \
             value={}, in_interface={}, rec_off={}, inferred={})",
            q(py, &self.name)?,
            self.block,
            self.offset,
            self.size,
            q(py, &self.kind)?,
            self.value,
            b(self.in_interface),
            self.rec_off,
            b(self.inferred)
        ))
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs", get_all)]
#[derive(Debug, Clone, PartialEq)]
pub struct Reloc {
    pub unit_num: i64,
    pub rtype: i64,
    pub rblock: i64,
    pub roffset: i64,
    pub offset: i64,
}

#[pymethods]
impl Reloc {
    #[new]
    fn new(unit_num: i64, rtype: i64, rblock: i64, roffset: i64, offset: i64) -> Self {
        Self { unit_num, rtype, rblock, roffset, offset }
    }

    #[getter]
    fn r#ref(&self) -> &'static str {
        match (self.rtype >> 4) & 3 {
            0 => "relative",
            1 => "offset",
            2 => "segment",
            _ => "pointer",
        }
    }

    #[getter]
    fn target(&self) -> PyResult<&'static str> {
        let idx = self.rtype >> 6;
        let table = ["code", "cs_const", "var", "ds_const"];
        if (0..4).contains(&idx) {
            Ok(table[idx as usize])
        } else if (-4..0).contains(&idx) {
            Ok(table[(idx + 4) as usize])
        } else {
            Err(PyIndexError::new_err("tuple index out of range"))
        }
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> PyResult<bool> {
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(self == other),
            pyo3::pyclass::CompareOp::Ne => Ok(self != other),
            _ => Err(ord_err(op, "Reloc")),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        self.py_repr(py)
    }
}

impl Reloc {
    fn py_repr(&self, _py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "Reloc(unit_num={}, rtype={}, rblock={}, roffset={}, offset={})",
            self.unit_num, self.rtype, self.rblock, self.roffset, self.offset
        ))
    }
}

/// `Reloc.target` without a Python object (native parse + infer core).
fn reloc_target(rtype: i64) -> PyResult<&'static str> {
    let idx = rtype >> 6;
    let table = ["code", "cs_const", "var", "ds_const"];
    if (0..4).contains(&idx) {
        Ok(table[idx as usize])
    } else if (-4..0).contains(&idx) {
        Ok(table[(idx + 4) as usize])
    } else {
        Err(PyIndexError::new_err("tuple index out of range"))
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs", get_all)]
#[derive(Debug, Clone, PartialEq)]
pub struct Block {
    pub index: i64,
    pub size: i64,
    pub code: Vec<u8>,
    pub relocs: Vec<Reloc>,
    pub owner: i64,
}

#[pymethods]
impl Block {
    #[new]
    #[pyo3(signature = (index, size, code, relocs, owner = 0))]
    fn new(
        index: i64,
        size: i64,
        code: Vec<u8>,
        relocs: Vec<Bound<'_, Reloc>>,
        owner: i64,
    ) -> Self {
        Self { index, size, code, relocs: unvec(relocs), owner }
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> PyResult<bool> {
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(self == other),
            pyo3::pyclass::CompareOp::Ne => Ok(self != other),
            _ => Err(ord_err(op, "Block")),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        self.py_repr(py)
    }
}

impl Block {
    fn py_repr(&self, py: Python<'_>) -> PyResult<String> {
        let relocs: Vec<String> =
            self.relocs.iter().map(|x| x.py_repr(py)).collect::<PyResult<_>>()?;
        Ok(format!(
            "Block(index={}, size={}, code={}, relocs=[{}], owner={})",
            self.index,
            self.size,
            qb(py, &self.code)?,
            relocs.join(", "),
            self.owner
        ))
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs", get_all)]
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub index: i64,
    pub block: Option<i64>,
    pub offset: i64,
}

#[pymethods]
impl Entry {
    #[new]
    fn new(index: i64, block: Option<i64>, offset: i64) -> Self {
        Self { index, block, offset }
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> PyResult<bool> {
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(self == other),
            pyo3::pyclass::CompareOp::Ne => Ok(self != other),
            _ => Err(ord_err(op, "Entry")),
        }
    }

    fn __repr__(&self, _py: Python<'_>) -> PyResult<String> {
        self.py_repr()
    }
}

impl Entry {
    fn py_repr(&self) -> PyResult<String> {
        let block = match self.block {
            Some(b) => b.to_string(),
            None => "None".to_string(),
        };
        Ok(format!(
            "Entry(index={}, block={}, offset={})",
            self.index, block, self.offset
        ))
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs", get_all)]
#[derive(Debug, Clone, PartialEq)]
pub struct ProcSym {
    pub name: String,
    pub entry: i64,
    pub code_type: i64,
    pub num_args: i64,
    pub in_interface: bool,
    pub sig: Option<ProcSig>,
    pub rec_off: i64,
}

/// 7.0 assembler-proc flag bit (matches `tpu.ASSEMBLER_70`).
const ASSEMBLER_70: i64 = 0x80;

#[pymethods]
impl ProcSym {
    #[new]
    #[pyo3(signature = (name, entry, code_type, num_args, in_interface,
                        sig = None, rec_off = 0))]
    fn new(
        name: String,
        entry: i64,
        code_type: i64,
        num_args: i64,
        in_interface: bool,
        sig: Option<Bound<'_, ProcSig>>,
        rec_off: i64,
    ) -> Self {
        Self {
            name,
            entry,
            code_type,
            num_args,
            in_interface,
            sig: sig.map(|s| ProcSig::clone(&s.borrow())),
            rec_off,
        }
    }

    #[getter]
    fn assembler(&self) -> bool {
        self.code_type & ASSEMBLER_70 != 0
    }

    #[getter]
    fn external(&self) -> bool {
        self.code_type & 0x08 != 0
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> PyResult<bool> {
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(self == other),
            pyo3::pyclass::CompareOp::Ne => Ok(self != other),
            _ => Err(ord_err(op, "ProcSym")),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        self.py_repr(py)
    }
}

impl ProcSym {
    fn py_repr(&self, py: Python<'_>) -> PyResult<String> {
        let b = |v: bool| if v { "True" } else { "False" };
        let sig = match &self.sig {
            Some(s) => s.py_repr(py)?,
            None => "None".to_string(),
        };
        Ok(format!(
            "ProcSym(name={}, entry={}, code_type={}, num_args={}, \
             in_interface={}, sig={}, rec_off={})",
            q(py, &self.name)?,
            self.entry,
            self.code_type,
            self.num_args,
            b(self.in_interface),
            sig,
            self.rec_off
        ))
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs", get_all)]
#[derive(Debug, Clone, PartialEq)]
pub struct VarSym {
    pub name: String,
    pub block: i64,
    pub offset: i64,
    pub size: i64,
    pub in_interface: bool,
    pub kind: String,
    pub tag: i64,
}

#[pymethods]
impl VarSym {
    #[new]
    fn new(
        name: String,
        block: i64,
        offset: i64,
        size: i64,
        in_interface: bool,
        kind: String,
        tag: i64,
    ) -> Self {
        Self { name, block, offset, size, in_interface, kind, tag }
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> PyResult<bool> {
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(self == other),
            pyo3::pyclass::CompareOp::Ne => Ok(self != other),
            _ => Err(ord_err(op, "VarSym")),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        self.py_repr(py)
    }
}

impl VarSym {
    fn py_repr(&self, py: Python<'_>) -> PyResult<String> {
        let b = |v: bool| if v { "True" } else { "False" };
        Ok(format!(
            "VarSym(name={}, block={}, offset={}, size={}, in_interface={}, \
             kind={}, tag={})",
            q(py, &self.name)?,
            self.block,
            self.offset,
            self.size,
            b(self.in_interface),
            q(py, &self.kind)?,
            self.tag
        ))
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs", get_all)]
#[derive(Debug, Clone, PartialEq)]
pub struct ConstSym {
    pub name: String,
    pub value: i64,
    pub in_interface: bool,
    pub rec_off: i64,
}

#[pymethods]
impl ConstSym {
    #[new]
    #[pyo3(signature = (name, value, in_interface, rec_off = 0))]
    fn new(name: String, value: i64, in_interface: bool, rec_off: i64) -> Self {
        Self { name, value, in_interface, rec_off }
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> PyResult<bool> {
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(self == other),
            pyo3::pyclass::CompareOp::Ne => Ok(self != other),
            _ => Err(ord_err(op, "ConstSym")),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        self.py_repr(py)
    }
}

impl ConstSym {
    fn py_repr(&self, py: Python<'_>) -> PyResult<String> {
        let b = |v: bool| if v { "True" } else { "False" };
        Ok(format!(
            "ConstSym(name={}, value={}, in_interface={}, rec_off={})",
            q(py, &self.name)?,
            self.value,
            b(self.in_interface),
            self.rec_off
        ))
    }
}

#[pyclass(module = "tpdecomp.tpdecomp_rs", get_all, set_all)]
#[derive(Debug, Clone, PartialEq)]
pub struct DataBlock {
    pub name: String,
    pub size: i64,
    pub data: Vec<u8>,
    pub in_interface: bool,
}

#[pymethods]
impl DataBlock {
    #[new]
    fn new(name: String, size: i64, data: Vec<u8>, in_interface: bool) -> Self {
        Self { name, size, data, in_interface }
    }

    fn __richcmp__(
        &self,
        other: &Self,
        op: pyo3::pyclass::CompareOp,
    ) -> PyResult<bool> {
        match op {
            pyo3::pyclass::CompareOp::Eq => Ok(self == other),
            pyo3::pyclass::CompareOp::Ne => Ok(self != other),
            _ => Err(ord_err(op, "DataBlock")),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        self.py_repr(py)
    }
}

impl DataBlock {
    fn py_repr(&self, py: Python<'_>) -> PyResult<String> {
        let b = |v: bool| if v { "True" } else { "False" };
        Ok(format!(
            "DataBlock(name={}, size={}, data={}, in_interface={})",
            q(py, &self.name)?,
            self.size,
            qb(py, &self.data)?,
            b(self.in_interface)
        ))
    }
}

fn str_int_map(d: &Bound<'_, PyDict>) -> PyResult<IndexMap<String, i64>> {
    let mut m = IndexMap::new();
    for (k, v) in d.iter() {
        m.insert(k.extract::<String>()?, v.extract::<i64>()?);
    }
    Ok(m)
}

fn int_str_map(d: &Bound<'_, PyDict>) -> PyResult<IndexMap<i64, String>> {
    let mut m = IndexMap::new();
    for (k, v) in d.iter() {
        m.insert(k.extract::<i64>()?, v.extract::<String>()?);
    }
    Ok(m)
}

#[pyclass(module = "tpdecomp.tpdecomp_rs", get_all)]
#[derive(Debug)]
pub struct Tpu {
    pub version: String,
    pub hdr: IndexMap<String, i64>,
    pub blocks: Vec<Block>,
    pub entries: Vec<Entry>,
    pub procs: Vec<ProcSym>,
    pub units: IndexMap<i64, String>,
    pub consts: Vec<u8>,
    pub reloc_count: i64,
    pub code_offset: i64,
    pub const_blocks: Vec<DataBlock>,
    pub var_blocks: Vec<DataBlock>,
    pub vars: Vec<VarSym>,
    pub const_syms: Vec<ConstSym>,
    pub tconsts: Vec<ConstVarSym>,
    pub types: Vec<TypeSym>,
    pub public_offsets: IndexMap<i64, String>,
    pub source_lines: Option<i64>,
    pub debug_info: bool,
    pub build_time: Option<Py<PyAny>>,
    pub overlay: bool,
    pub name: String,
}

#[pymethods]
impl Tpu {
    #[new]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (version, hdr, blocks, entries, procs, units, consts,
                        reloc_count, code_offset, const_blocks = None,
                        var_blocks = None, vars = None, const_syms = None,
                        tconsts = None, types = None, public_offsets = None,
                        source_lines = None, debug_info = true,
                        build_time = None, overlay = false, name = ""))]
    fn new(
        version: String,
        hdr: &Bound<'_, PyDict>,
        blocks: Vec<Bound<'_, Block>>,
        entries: Vec<Bound<'_, Entry>>,
        procs: Vec<Bound<'_, ProcSym>>,
        units: &Bound<'_, PyDict>,
        consts: Vec<u8>,
        reloc_count: i64,
        code_offset: i64,
        const_blocks: Option<Vec<Bound<'_, DataBlock>>>,
        var_blocks: Option<Vec<Bound<'_, DataBlock>>>,
        vars: Option<Vec<Bound<'_, VarSym>>>,
        const_syms: Option<Vec<Bound<'_, ConstSym>>>,
        tconsts: Option<Vec<Bound<'_, ConstVarSym>>>,
        types: Option<Vec<Bound<'_, TypeSym>>>,
        public_offsets: Option<&Bound<'_, PyDict>>,
        source_lines: Option<i64>,
        debug_info: bool,
        build_time: Option<Bound<'_, PyAny>>,
        overlay: bool,
        name: &str,
    ) -> PyResult<Self> {
        Ok(Self {
            version,
            hdr: str_int_map(hdr)?,
            blocks: unvec(blocks),
            entries: unvec(entries),
            procs: unvec(procs),
            units: int_str_map(units)?,
            consts,
            reloc_count,
            code_offset,
            const_blocks: const_blocks.map(unvec).unwrap_or_default(),
            var_blocks: var_blocks.map(unvec).unwrap_or_default(),
            vars: vars.map(unvec).unwrap_or_default(),
            const_syms: const_syms.map(unvec).unwrap_or_default(),
            tconsts: tconsts.map(unvec).unwrap_or_default(),
            types: types.map(unvec).unwrap_or_default(),
            public_offsets: public_offsets.map(int_str_map).transpose()?.unwrap_or_default(),
            source_lines,
            debug_info,
            build_time: build_time.map(|b| b.unbind()),
            overlay,
            name: name.to_string(),
        })
    }

    #[getter]
    fn code(&self) -> Vec<u8> {
        self.blocks.iter().flat_map(|b| b.code.iter().copied()).collect()
    }

    #[getter]
    fn var_size(&self) -> i64 {
        self.hdr.get("var_size").copied().unwrap_or(0)
    }

    #[getter]
    fn self_unit_num(&self) -> Option<i64> {
        let want = self.name.to_lowercase();
        self.units
            .iter()
            .find(|(_, n)| n.to_lowercase() == want)
            .map(|(o, _)| *o)
    }

    fn proc_by_entry(&self) -> IndexMap<i64, ProcSym> {
        let mut m = IndexMap::new();
        for p in &self.procs {
            m.insert(p.entry, p.clone());
        }
        m
    }

    fn block_of(&self, p: &Bound<'_, PyAny>) -> PyResult<Option<Block>> {
        let entry: i64 = p.getattr("entry")?.extract()?;
        let e = list_get(&self.entries, entry)?;
        match e.block {
            None => Ok(None),
            Some(b) => Ok(Some(list_get(&self.blocks, b)?.clone())),
        }
    }

    fn init_block(&self) -> PyResult<Option<Block>> {
        if self.entries.is_empty() || self.entries[0].block.is_none() {
            return Ok(None);
        }
        Ok(Some(list_get(&self.blocks, self.entries[0].block.unwrap())?.clone()))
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
            _ => Err(ord_err(op, "Tpu")),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        self.py_repr(py)
    }
}

impl Tpu {
    fn eq_deep(&self, py: Python<'_>, other: &Self) -> PyResult<bool> {
        let same_time = match (&self.build_time, &other.build_time) {
            (None, None) => true,
            (Some(a), Some(b)) => a.bind(py).eq(b.bind(py))?,
            _ => false,
        };
        Ok(same_time
            && self.version == other.version
            && self.hdr == other.hdr
            && self.blocks == other.blocks
            && self.entries == other.entries
            && self.procs == other.procs
            && self.units == other.units
            && self.consts == other.consts
            && self.reloc_count == other.reloc_count
            && self.code_offset == other.code_offset
            && self.const_blocks == other.const_blocks
            && self.var_blocks == other.var_blocks
            && self.vars == other.vars
            && self.const_syms == other.const_syms
            && self.tconsts == other.tconsts
            && self.types == other.types
            && self.public_offsets == other.public_offsets
            && self.source_lines == other.source_lines
            && self.debug_info == other.debug_info
            && self.overlay == other.overlay
            && self.name == other.name)
    }

    fn py_repr(&self, py: Python<'_>) -> PyResult<String> {
        let b = |v: bool| if v { "True" } else { "False" };
        let mut hdr = Vec::with_capacity(self.hdr.len());
        for (k, v) in &self.hdr {
            hdr.push(format!("{}: {}", q(py, k)?, v));
        }
        let mut units = Vec::with_capacity(self.units.len());
        for (k, v) in &self.units {
            units.push(format!("{}: {}", k, q(py, v)?));
        }
        let mut pubs = Vec::with_capacity(self.public_offsets.len());
        for (k, v) in &self.public_offsets {
            pubs.push(format!("{}: {}", k, q(py, v)?));
        }
        let blocks: Vec<String> =
            self.blocks.iter().map(|x| x.py_repr(py)).collect::<PyResult<_>>()?;
        let entries: Vec<String> =
            self.entries.iter().map(|x| x.py_repr()).collect::<PyResult<_>>()?;
        let procs: Vec<String> =
            self.procs.iter().map(|x| x.py_repr(py)).collect::<PyResult<_>>()?;
        let cblocks: Vec<String> = self
            .const_blocks
            .iter()
            .map(|x| x.py_repr(py))
            .collect::<PyResult<_>>()?;
        let vblocks: Vec<String> = self
            .var_blocks
            .iter()
            .map(|x| x.py_repr(py))
            .collect::<PyResult<_>>()?;
        let vars: Vec<String> =
            self.vars.iter().map(|x| x.py_repr(py)).collect::<PyResult<_>>()?;
        let csyms: Vec<String> = self
            .const_syms
            .iter()
            .map(|x| x.py_repr(py))
            .collect::<PyResult<_>>()?;
        let tconsts: Vec<String> = self
            .tconsts
            .iter()
            .map(|x| x.py_repr(py))
            .collect::<PyResult<_>>()?;
        let types: Vec<String> =
            self.types.iter().map(|x| x.py_repr(py)).collect::<PyResult<_>>()?;
        let lines = match self.source_lines {
            Some(x) => x.to_string(),
            None => "None".to_string(),
        };
        let moment = match &self.build_time {
            Some(t) => t.bind(py).repr()?.to_string(),
            None => "None".to_string(),
        };
        Ok(format!(
            "Tpu(version={}, hdr={{{}}}, blocks=[{}], entries=[{}], \
             procs=[{}], units={{{}}}, consts={}, reloc_count={}, \
             code_offset={}, const_blocks=[{}], var_blocks=[{}], vars=[{}], \
             const_syms=[{}], tconsts=[{}], types=[{}], \
             public_offsets={{{}}}, source_lines={}, debug_info={}, \
             build_time={}, overlay={}, name={})",
            q(py, &self.version)?,
            hdr.join(", "),
            blocks.join(", "),
            entries.join(", "),
            procs.join(", "),
            units.join(", "),
            qb(py, &self.consts)?,
            self.reloc_count,
            self.code_offset,
            cblocks.join(", "),
            vblocks.join(", "),
            vars.join(", "),
            csyms.join(", "),
            tconsts.join(", "),
            types.join(", "),
            pubs.join(", "),
            lines,
            b(self.debug_info),
            moment,
            b(self.overlay),
            q(py, &self.name)?
        ))
    }
}

// ---------------------------------------------------------------------------
// hash-table walker
// ---------------------------------------------------------------------------

/// `tpu._hash_objects` twin: (record off, type, name, info) per object.
#[pyfunction]
fn hash_objects(py: Python<'_>, data: &[u8], table_ofs: i64) -> PyResult<Vec<(i64, i64, String, i64)>> {
    if table_ofs == 0 {
        return Ok(Vec::new());
    }
    let n = data.len() as i64;
    let count = r16(py, data, table_ofs)? / 2 + 1;
    let mut out = Vec::new();
    let mut seen: HashSet<i64> = HashSet::new();
    for i in 0..count {
        let mut t = r16(py, data, table_ofs + 2 + 2 * i)?;
        while t != 0 && !seen.contains(&t) && t + 4 <= n {
            seen.insert(t);
            let ln = bget(data, t + 3)? as i64;
            let typ = bget(data, t + 2)? as i64;
            let name = latin1(bslice(data, t + 4, t + 4 + ln));
            out.push((t, typ, name, t + 4 + ln));
            t = r16(py, data, t)?;
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 7.0 signature + const + element spelling
// ---------------------------------------------------------------------------

/// `tpu._parse_sig_70` twin: signature from a 7.0 proc record, else None.
#[pyfunction]
#[pyo3(signature = (data, info, nargs, debug, syslink = None, ownlink = None,
                    typemap = None))]
fn parse_sig_70(
    py: Python<'_>,
    data: &[u8],
    info: i64,
    nargs: i64,
    debug: bool,
    syslink: Option<i64>,
    ownlink: Option<i64>,
    typemap: Option<&Bound<'_, PyDict>>,
) -> PyResult<Option<ProcSig>> {
    let n = data.len() as i64;
    let bound = 5_i64
        .checked_mul(nargs)
        .and_then(|x| x.checked_add(info)?.checked_add(24));
    if nargs < 0 || bound.is_none_or(|x| x > n) {
        return Ok(None);
    }
    let map: Option<HashMap<i64, String>> = typemap
        .map(|d| {
            d.iter()
                .map(|(k, v)| Ok((k.extract::<i64>()?, v.extract::<String>()?)))
                .collect::<PyResult<HashMap<_, _>>>()
        })
        .transpose()?;

    if syslink.is_none() || ownlink.is_none() {
        let want = if debug { 0xFE_u8 } else { 0xFC_u8 };
        let result = r16(py, data, info + 18)?;
        let flags = bslice(data, info + 20, info + 22);
        let (result_tag, result_kind) = if result == 0 {
            if flags != b"\x00\x00" {
                return Ok(None);
            }
            (0, String::new())
        } else {
            if flags != &[want, 0x00] {
                return Ok(None);
            }
            match tag_kind(result & 0xFF) {
                Some((kind, _)) if result <= 0x1FF => {
                    (result & 0xFF, kind.to_string())
                }
                _ => return Ok(None),
            }
        };
        let mut params = Vec::with_capacity(nargs.max(0) as usize);
        for k in 0..nargs {
            let base = info + 24 + 5 * k;
            let tag = bget(data, base)? as i64;
            let high = bget(data, base + 1)?;
            let kind = match tag_kind(tag) {
                Some((kind, _)) => kind,
                None => return Ok(None),
            };
            let pass = match passing(bget(data, base + 4)?) {
                Some(p) => p,
                None => return Ok(None),
            };
            if bslice(data, base + 2, base + 4) != &[want, 0x00]
                || high != 0x00 && high != 0x01
            {
                return Ok(None);
            }
            params.push(ProcParam {
                tag,
                kind: kind.to_string(),
                passing: pass.to_string(),
            });
        }
        return Ok(Some(ProcSig { result_tag, result_kind, params }));
    }

    let sys = syslink.unwrap();
    let own = ownlink.unwrap();
    let kind_of = |tagval: i64, scope: i64| -> Option<String> {
        if scope == sys {
            if tagval & 0xFF00 != 0x0000 && tagval & 0xFF00 != 0x0100 {
                return None;
            }
            if let Some((kind, _)) = tag_kind(tagval & 0xFF) {
                return Some(kind.to_string());
            }
            return sig_kind(tagval & 0xFF).map(str::to_string);
        }
        if scope == own {
            if let Some(m) = map.as_ref() {
                return m.get(&tagval).cloned();
            }
        }
        None
    };

    let result = r16(py, data, info + 18)?;
    let rscope = r16(py, data, info + 20)?;
    let (result_tag, result_kind) = if result == 0 {
        if rscope != 0 {
            return Ok(None);
        }
        (0, String::new())
    } else {
        match kind_of(result, rscope) {
            Some(kind) => (result, kind),
            None => return Ok(None),
        }
    };
    let mut params = Vec::with_capacity(nargs.max(0) as usize);
    for k in 0..nargs {
        let base = info + 24 + 5 * k;
        let tagval = r16(py, data, base)?;
        let scope = r16(py, data, base + 2)?;
        let pass = match passing(bget(data, base + 4)?) {
            Some(p) => p,
            None => return Ok(None),
        };
        match kind_of(tagval, scope) {
            Some(kind) => params.push(ProcParam {
                tag: tagval,
                kind,
                passing: pass.to_string(),
            }),
            None => return Ok(None),
        }
    }
    Ok(Some(ProcSig { result_tag, result_kind, params }))
}

/// `tpu._parse_const` twin: untyped integer const value, else None.
#[pyfunction]
#[pyo3(signature = (data, info, syslink = None))]
fn parse_const(py: Python<'_>, data: &[u8], info: i64, syslink: Option<i64>) -> PyResult<Option<i64>> {
    let n = data.len() as i64;
    if info.checked_add(8).is_none_or(|x| x > n) {
        return Ok(None);
    }
    if bslice(data, info, info + 2) != b"\x52\x01" {
        return Ok(None);
    }
    let want = syslink.unwrap_or(0xFC);
    if r16(py, data, info + 2)? != want {
        return Ok(None);
    }
    let bs = bslice(data, info + 4, info + 8);
    Ok(Some(i32::from_le_bytes([bs[0], bs[1], bs[2], bs[3]]) as i64))
}

/// (spelling, bytes) for a type ref, else None.
fn elem_spell(
    tagval: i64,
    scope: i64,
    syslink: i64,
    ownlink: Option<i64>,
    typemap: &IndexMap<i64, String>,
    sizes: &HashMap<String, i64>,
) -> Option<(String, i64)> {
    if scope == syslink
        && (tagval & 0xFF00 == 0x0000 || tagval & 0xFF00 == 0x0100)
    {
        return tag_kind(tagval & 0xFF).map(|(k, s)| (k.to_string(), s));
    }
    if let Some(own) = ownlink {
        if scope == own {
            if let Some(nm) = typemap.get(&tagval) {
                if let Some(&s) = sizes.get(nm) {
                    return Some((nm.clone(), s));
                }
            }
        }
    }
    None
}

/// (low, high, elem-spell, bytes) of an array descriptor, else None.
fn array_desc(
    py: Python<'_>,
    data: &[u8],
    base: i64,
    syslink: i64,
    ownlink: Option<i64>,
    typemap: &IndexMap<i64, String>,
    sizes: &HashMap<String, i64>,
    bound: Option<i64>,
) -> PyResult<Option<(i64, i64, String, i64)>> {
    let lim = bound.unwrap_or(data.len() as i64);
    if base.checked_add(40).is_none_or(|x| x > lim) {
        return Ok(None);
    }
    if r16(py, data, base)? == 0 {
        return Ok(None);
    }
    let low = r16(py, data, base + 12)?;
    let high = r16(py, data, base + 16)?;
    let size = r16(py, data, base + 26)?;
    let elem = elem_spell(
        r16(py, data, base + 32)?,
        r16(py, data, base + 34)?,
        syslink,
        ownlink,
        typemap,
        sizes,
    );
    match elem {
        Some((spell, esz)) if high >= low && size == (high - low + 1) * esz => {
            Ok(Some((low, high, spell, size)))
        }
        _ => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// 7.0 interface types
// ---------------------------------------------------------------------------

/// A field run tiles [start, ..) gaplessly (record variant check).
fn tiles(group: &[FieldSym], start: i64) -> bool {
    if group.is_empty() || group[0].offset != start {
        return false;
    }
    let mut prev = start;
    for (i, f) in group.iter().enumerate() {
        let end = if i + 1 < group.len() { group[i + 1].offset } else { 1_000_000_000 };
        if f.offset < prev || end - f.offset < f.size {
            return false;
        }
        prev = end;
    }
    true
}

/// `tpu._parse_types_70` twin: interface types + slot self-pointer map.
#[pyfunction]
fn parse_types_70(
    py: Python<'_>,
    data: &[u8],
    objs: Vec<(i64, i64, String, i64)>,
    syslink: Option<i64>,
    ownlink: Option<i64>,
) -> PyResult<(Vec<TypeSym>, IndexMap<i64, String>)> {
    let n = data.len() as i64;
    let mut types: Vec<TypeSym> = Vec::new();
    let mut typemap: IndexMap<i64, String> = IndexMap::new();
    let mut sizes: HashMap<String, i64> = HashMap::new();
    let (sys, own) = match (syslink, ownlink) {
        (Some(s), Some(o)) => (s, o),
        _ => return Ok((types, typemap)),
    };
    let mut fifties: Vec<(i64, String, i64)> = objs
        .iter()
        .filter(|(_, typ, _, _)| *typ == 0x50)
        .map(|(off, _, name, info)| (*off, name.clone(), *info))
        .collect();
    fifties.sort_by_key(|&(off, _, _)| off);
    let offs: Vec<i64> =
        objs.iter().map(|(off, _, _, _)| *off).collect::<BTreeSet<_>>().into_iter().collect();

    for (off, name, info) in &fifties {
        let (off, name, info) = (*off, name.clone(), *info);
        if info.checked_add(40).is_none_or(|x| x > n) {
            continue;
        }
        let bound = offs.iter().find(|&&o| o > info).copied().unwrap_or(n);
        let self_ = r16(py, data, info)?;
        let scope = r16(py, data, info + 2)?;
        let kindw = r16(py, data, info + 4)?;
        if scope != own || typemap.contains_key(&self_) {
            continue;
        }
        if kindw == 0x020C {
            let maxlen = r16(py, data, info + 16)?;
            let size = r16(py, data, info + 26)?;
            let elem = elem_spell(
                r16(py, data, info + 32)?,
                r16(py, data, info + 34)?,
                sys,
                Some(own),
                &typemap,
                &sizes,
            );
            if size != maxlen + 1
                || self_ != info + 24
                || r16(py, data, self_)? != 0x09
                || elem.is_none()
            {
                continue;
            }
            types.push(TypeSym {
                name: name.clone(),
                kind: "string".to_string(),
                size,
                maxlen,
                low: 0,
                high: 0,
                elem: String::new(),
                fields: Vec::new(),
                fixed: Vec::new(),
                arms: Vec::new(),
                target: String::new(),
                sig: None,
                rec_off: off,
                self_ptr: self_,
            });
            typemap.insert(self_, name.clone());
            sizes.insert(name, size);
        } else if kindw == 0x000C {
            if self_ != info + 24 || r16(py, data, self_)? != 0x01 {
                continue;
            }
            let desc = array_desc(py, data, info, sys, Some(own), &typemap, &sizes, Some(bound))?;
            let (low, high, elem, size) = match desc {
                Some(d) => d,
                None => continue,
            };
            types.push(TypeSym {
                name: name.clone(),
                kind: "array".to_string(),
                size,
                maxlen: 0,
                low,
                high,
                elem,
                fields: Vec::new(),
                fixed: Vec::new(),
                arms: Vec::new(),
                target: String::new(),
                sig: None,
                rec_off: off,
                self_ptr: self_,
            });
            typemap.insert(self_, name.clone());
            sizes.insert(name, size);
        } else if kindw == 0x0D08 {
            let size = r16(py, data, info + 6)?;
            let target = elem_spell(
                r16(py, data, info + 12)?,
                r16(py, data, info + 14)?,
                sys,
                Some(own),
                &typemap,
                &sizes,
            );
            if size != 4 || target.is_none() {
                continue;
            }
            types.push(TypeSym {
                name: name.clone(),
                kind: "pointer".to_string(),
                size,
                maxlen: 0,
                low: 0,
                high: 0,
                elem: String::new(),
                fields: Vec::new(),
                fixed: Vec::new(),
                arms: Vec::new(),
                target: target.unwrap().0,
                sig: None,
                rec_off: off,
                self_ptr: self_,
            });
            typemap.insert(self_, name.clone());
            sizes.insert(name, size);
        } else if kindw == 0x0D06 {
            let size = r16(py, data, info + 6)?;
            let nargs = r16(py, data, info + 16)?;
            if size != 4
                || r16(py, data, info + 8)? != off
                || info.checked_add(18).and_then(|x| x.checked_add(5 * nargs)).is_none_or(|x| x > bound)
            {
                continue;
            }
            let rtag = r16(py, data, info + 12)?;
            let rscope = r16(py, data, info + 14)?;
            let (result_tag, result_kind) = if (rtag, rscope) == (0, 0) {
                (0, String::new())
            } else {
                match elem_spell(rtag, rscope, sys, Some(own), &typemap, &sizes) {
                    Some((spell, _)) => (rtag, spell),
                    None => continue,
                }
            };
            let mut params = Vec::new();
            let mut okp = true;
            for k in 0..nargs {
                let base = info + 18 + 5 * k;
                let ptag = r16(py, data, base)?;
                let pscope = r16(py, data, base + 2)?;
                let pass = passing(bget(data, base + 4)?);
                let presolved =
                    elem_spell(ptag, pscope, sys, Some(own), &typemap, &sizes);
                match (presolved, pass) {
                    (Some((spell, _)), Some(p)) => params.push(ProcParam {
                        tag: ptag,
                        kind: spell,
                        passing: p.to_string(),
                    }),
                    _ => {
                        okp = false;
                        break;
                    }
                }
            }
            if !okp {
                continue;
            }
            types.push(TypeSym {
                name: name.clone(),
                kind: "proc".to_string(),
                size,
                maxlen: 0,
                low: 0,
                high: 0,
                elem: String::new(),
                fields: Vec::new(),
                fixed: Vec::new(),
                arms: Vec::new(),
                target: String::new(),
                sig: Some(ProcSig { result_tag, result_kind, params }),
                rec_off: off,
                self_ptr: self_,
            });
            typemap.insert(self_, name.clone());
            sizes.insert(name, size);
        } else if kindw == 0x0002 {
            let size = r16(py, data, info + 6)?;
            if self_ != info + 4 {
                continue;
            }
            let mut fields: Vec<FieldSym> = Vec::new();
            let mut pos = info + 28;
            let mut ok = true;
            while pos < bound && bget(data, pos)? == 0x51 {
                let ln = bget(data, pos + 1)? as i64;
                if pos
                    .checked_add(2)
                    .and_then(|x| x.checked_add(ln))
                    .and_then(|x| x.checked_add(11))
                    .is_none_or(|x| x > bound)
                    || bget(data, pos + 2 + ln)? != 0x08
                {
                    break;
                }
                let fname = latin1(bslice(data, pos + 2, pos + 2 + ln));
                let foff = r16(py, data, pos + 3 + ln)?;
                let back = r16(py, data, pos + 5 + ln)?;
                let fself = r16(py, data, pos + 7 + ln)?;
                let ftag = r16(py, data, pos + 9 + ln)?;
                let fscope = r16(py, data, pos + 11 + ln)?;
                if back != self_ {
                    ok = false;
                    break;
                }
                let mut spell: Option<String> = None;
                let mut fsize = 0;
                if fscope == sys
                    && (ftag & 0xFF00 == 0x0000 || ftag & 0xFF00 == 0x0100)
                {
                    if let Some((k, s)) = tag_kind(ftag & 0xFF) {
                        spell = Some(k.to_string());
                        fsize = s;
                    }
                } else if fscope == own {
                    let named = typemap
                        .get(&ftag)
                        .and_then(|nm| sizes.get(nm).map(|&s| (nm.clone(), s)));
                    if let Some((nm, s)) = named {
                        spell = Some(nm);
                        fsize = s;
                    } else {
                        let base = pos + 9 + ln;
                        if r16(py, data, base)? != ftag
                            || r16(py, data, base + 2)? != own
                        {
                            ok = false;
                            break;
                        }
                        let sub = r16(py, data, base + 4)?;
                        if sub == 0x020C {
                            let maxlen = r16(py, data, base + 16)?;
                            if r16(py, data, base + 26)? != maxlen + 1 {
                                ok = false;
                                break;
                            }
                            spell = Some(format!("string[{maxlen}]"));
                            fsize = maxlen + 1;
                        } else if sub == 0x000C {
                            let desc = array_desc(
                                py, data, base, sys, Some(own), &typemap, &sizes, Some(bound),
                            )?;
                            match desc {
                                Some((low, high, elem, size)) => {
                                    spell = Some(format!(
                                        "array[{low}..{high}] of {elem}"
                                    ));
                                    fsize = size;
                                }
                                None => {
                                    ok = false;
                                    break;
                                }
                            }
                        } else if sub == 0x0D08 {
                            if base.checked_add(16).is_none_or(|x| x > bound)
                                || r16(py, data, base + 6)? != 4
                            {
                                ok = false;
                                break;
                            }
                            let target = elem_spell(
                                r16(py, data, base + 12)?,
                                r16(py, data, base + 14)?,
                                sys,
                                Some(own),
                                &typemap,
                                &sizes,
                            );
                            match target {
                                Some((t, _)) => {
                                    spell = Some(format!("^{t}"));
                                    fsize = 4;
                                }
                                None => {
                                    ok = false;
                                    break;
                                }
                            }
                        } else {
                            ok = false;
                            break;
                        }
                    }
                }
                if spell.is_none() {
                    ok = false;
                    break;
                }
                fields.push(FieldSym {
                    name: fname,
                    offset: foff,
                    spell: spell.unwrap(),
                    size: fsize,
                });
                if fself == 0 {
                    break;
                }
                let nxt = fself + 2;
                if nxt <= pos {
                    ok = false;
                    break;
                }
                pos = nxt;
            }
            if !ok || fields.is_empty() {
                continue;
            }
            let mut runs: Vec<Vec<FieldSym>> = vec![vec![fields[0].clone()]];
            for f in fields.iter().skip(1) {
                if f.offset > runs.last().unwrap().last().unwrap().offset {
                    runs.last_mut().unwrap().push(f.clone());
                } else {
                    runs.push(vec![f.clone()]);
                }
            }
            let mut fixed: Vec<FieldSym> = Vec::new();
            let mut arms: Vec<Vec<FieldSym>> = Vec::new();
            if runs.len() == 1 {
                let mut ends: Vec<i64> =
                    fields.iter().skip(1).map(|f| f.offset).collect();
                ends.push(size);
                let mut spans_ok = fields[0].offset == 0;
                for (f, end) in fields.iter().zip(ends.iter()) {
                    if end - f.offset < f.size {
                        spans_ok = false;
                    }
                }
                if !spans_ok {
                    continue;
                }
            } else {
                let base = runs[1][0].offset;
                if runs.iter().skip(1).any(|r| r[0].offset != base) {
                    continue;
                }
                let arm0: Vec<FieldSym> = runs[0]
                    .iter()
                    .filter(|f| f.offset >= base)
                    .cloned()
                    .collect();
                fixed = runs[0]
                    .iter()
                    .filter(|f| f.offset < base)
                    .cloned()
                    .collect();
                if !arm0.is_empty() {
                    arms.push(arm0);
                }
                arms.extend(runs.iter().skip(1).cloned());
                if !fixed.is_empty() && !tiles(&fixed, 0) {
                    continue;
                }
                if !fixed.is_empty()
                    && fixed.last().unwrap().offset + fixed.last().unwrap().size > base
                {
                    continue;
                }
                if arms.iter().any(|a| !tiles(a, base)) {
                    continue;
                }
                let maxend = fields.iter().map(|f| f.offset + f.size).max().unwrap_or(0);
                if size < maxend {
                    continue;
                }
            }
            types.push(TypeSym {
                name: name.clone(),
                kind: "record".to_string(),
                size,
                maxlen: 0,
                low: 0,
                high: 0,
                elem: String::new(),
                fields,
                fixed,
                arms,
                target: String::new(),
                sig: None,
                rec_off: off,
                self_ptr: self_,
            });
            typemap.insert(self_, name.clone());
            sizes.insert(name, size);
        }
    }
    Ok((types, typemap))
}

// ---------------------------------------------------------------------------
// typed consts
// ---------------------------------------------------------------------------

/// Typed-const core over block bytes (native parse + wrapper share it).
fn const_vars_core(
    blobs: &[&[u8]],
    csyms: &[(i64, i64, String, bool, i64, Option<(String, i64)>)],
) -> PyResult<Vec<ConstVarSym>> {
    let mut by_block: BTreeMap<i64, Vec<(i64, String, bool, i64, Option<(String, i64)>)>> =
        BTreeMap::new();
    for (idx, at, name, iface, off, pre) in csyms {
        by_block
            .entry(*idx)
            .or_default()
            .push((*at, name.clone(), *iface, *off, pre.clone()));
    }
    let nblocks = blobs.len() as i64;
    let mut out: Vec<ConstVarSym> = Vec::new();
    for (idx, members) in &by_block {
        if *idx >= nblocks {
            continue;
        }
        let blob = list_get(blobs, *idx)?;
        let mut members = members.clone();
        members.sort_by(|a, b| (&a.0, &a.1, &a.2, &a.3).cmp(&(&b.0, &b.1, &b.2, &b.3)));
        let mut cur: Vec<ConstVarSym> = Vec::new();
        let mut ok = true;
        for (at, name, iface, off, pre) in &members {
            let (kind, size) = match pre {
                Some(p) => p,
                None => {
                    ok = false;
                    break;
                }
            };
            if !matches!(
                kind.as_str(),
                "Byte" | "ShortInt" | "Word" | "Integer" | "LongInt" | "Char" | "Boolean" | "Pointer"
            ) || at.checked_add(*size).is_none_or(|x| x > blob.len() as i64)
            {
                ok = false;
                break;
            }
            let signed = matches!(kind.as_str(), "ShortInt" | "Integer" | "LongInt");
            let value = sized_int(bslice(&blob, *at, at + size), signed);
            if kind == "Boolean" && value != 0 && value != 1 {
                ok = false;
                break;
            }
            if kind == "Pointer" && value != 0 {
                ok = false;
                break;
            }
            cur.push(ConstVarSym {
                name: name.clone(),
                block: *idx,
                offset: *at,
                size: *size,
                kind: kind.clone(),
                value,
                in_interface: *iface,
                rec_off: *off,
                inferred: false,
            });
        }
        if ok && !cur.is_empty() {
            out.extend(cur);
        }
    }
    Ok(out)
}

/// `tpu._parse_const_vars` twin: typed consts with spellable scalar kinds.
#[pyfunction]
fn parse_const_vars(
    t: &Bound<'_, PyAny>,
    csyms: Vec<(i64, i64, String, bool, i64, Option<(String, i64)>)>,
) -> PyResult<Vec<ConstVarSym>> {
    let blocks = t.getattr("const_blocks")?;
    let nblocks = blocks.len()?;
    let mut need: HashSet<usize> = HashSet::new();
    for (idx, _, _, _, _, _) in &csyms {
        if *idx >= nblocks as i64 || *idx < -(nblocks as i64) {
            continue;
        }
        need.insert(if *idx < 0 { idx + nblocks as i64 } else { *idx } as usize);
    }
    let mut owned: Vec<Vec<u8>> = Vec::with_capacity(nblocks);
    for i in 0..nblocks {
        if need.contains(&i) {
            owned.push(blocks.get_item(i as isize)?.getattr("data")?.extract()?);
        } else {
            owned.push(Vec::new());
        }
    }
    let blobs: Vec<&[u8]> = owned.iter().map(|b| b.as_slice()).collect();
    const_vars_core(&blobs, &csyms)
}

/// `int.from_bytes(bs, "little", signed=signed)` (real callers pass 1/2/4
/// bytes; longer spans keep the low 64 bits).
fn sized_int(bs: &[u8], signed: bool) -> i64 {
    let mut v: u64 = 0;
    for (i, &b) in bs.iter().enumerate().take(8) {
        v |= (b as u64) << (8 * i);
    }
    if signed {
        let bits = (bs.len().min(8) * 8) as u32;
        if bits > 0 && bits < 64 {
            let shift = 64 - bits;
            v = ((v << shift) as i64 >> shift) as u64;
        }
    }
    v as i64
}

/// Inferred-const core over plain block views (native parse + wrapper
/// share it; relocs arrive as (unit_num, target, rblock, roffset, offset)).
fn infer_core(
    taken: &HashSet<String>,
    cblocks: &[(&[u8], i64, bool)],
    blocks: &[(&[u8], &[(i64, String, i64, i64, i64)])],
    self_unit: Option<i64>,
    csym_blocks: &Bound<'_, PyAny>,
) -> PyResult<Vec<ConstVarSym>> {
    let mut taken = taken.clone();
    let mut out: Vec<ConstVarSym> = Vec::new();
    for (idx, (cdata, size, in_iface)) in cblocks.iter().enumerate() {
        if csym_blocks.contains(idx as i64)? || *in_iface {
            continue;
        }
        let mut starts: HashSet<i64> = HashSet::from([0]);
        let mut ok = true;
        'outer: for (code, relocs) in blocks {
            for (unit_num, target, rblock, roffset, offset) in relocs.iter() {
                if self_unit.is_none_or(|s| *unit_num != s)
                    || *target != "ds_const"
                    || *rblock / 8 != idx as i64
                {
                    continue;
                }
                if offset.checked_add(2).is_none_or(|x| x > code.len() as i64) {
                    ok = false;
                    break 'outer;
                }
                let dsl = bslice(code, *offset, *offset + 2);
                let disk = dsl.first().copied().unwrap_or(0) as i64
                    | ((dsl.get(1).copied().unwrap_or(0) as i64) << 8);
                if disk > *roffset || *roffset >= *size {
                    ok = false;
                    break 'outer;
                }
                starts.insert(*roffset - disk);
            }
        }
        if !ok {
            continue;
        }
        let mut pts: Vec<i64> = starts.into_iter().collect();
        pts.sort();
        pts.push(*size);
        let mut cur: Vec<ConstVarSym> = Vec::new();
        for (k, w) in pts.windows(2).enumerate() {
            let (s, e) = (w[0], w[1]);
            let span = e - s;
            if span <= 0 {
                ok = false;
                break;
            }
            let base = format!("C{idx}_{k}");
            let mut name = base.clone();
            let mut j = 2;
            while taken.contains(&name.to_lowercase()) {
                name = format!("{base}_{j}");
                j += 1;
            }
            taken.insert(name.to_lowercase());
            let kind = match span {
                1 => "Byte".to_string(),
                2 => "Word".to_string(),
                4 => "LongInt".to_string(),
                _ => format!("array[1..{span}] of Byte"),
            };
            let value = if matches!(span, 1 | 2 | 4) {
                sized_int(bslice(cdata, s, e), false)
            } else {
                0
            };
            cur.push(ConstVarSym {
                name,
                block: idx as i64,
                offset: s,
                size: span,
                kind,
                value,
                in_interface: *in_iface,
                rec_off: 1_000_000_000 + out.len() as i64 + cur.len() as i64,
                inferred: true,
            });
        }
        if ok {
            out.extend(cur);
        }
    }
    Ok(out)
}

/// `tpu._infer_consts` twin: consts for recordless const blocks.
#[pyfunction]
fn infer_consts(
    t: &Bound<'_, PyAny>,
    csym_blocks: &Bound<'_, PyAny>,
) -> PyResult<Vec<ConstVarSym>> {
    if t.getattr("version")?.extract::<String>()? != "7.0" {
        return Ok(Vec::new());
    }
    let mut taken: HashSet<String> = HashSet::new();
    for list in ["procs", "vars", "const_syms", "tconsts", "types"] {
        for item in t.getattr(list)?.try_iter()? {
            let nm: String = item?.getattr("name")?.extract()?;
            taken.insert(nm.to_lowercase());
        }
    }
    let self_unit: Option<i64> = t.getattr("self_unit_num")?.extract()?;
    let const_blocks = t.getattr("const_blocks")?;
    let nblocks = const_blocks.len()?;
    let mut cowned: Vec<(Vec<u8>, i64, bool)> = Vec::with_capacity(nblocks);
    for i in 0..nblocks {
        let cb = const_blocks.get_item(i as isize)?;
        cowned.push((
            cb.getattr("data")?.extract()?,
            cb.getattr("size")?.extract()?,
            cb.getattr("in_interface")?.extract()?,
        ));
    }
    let cblocks: Vec<(&[u8], i64, bool)> =
        cowned.iter().map(|(d, s, i)| (d.as_slice(), *s, *i)).collect();
    let mut bowned: Vec<(Vec<u8>, Vec<(i64, String, i64, i64, i64)>)> =
        Vec::new();
    for b in t.getattr("blocks")?.try_iter()? {
        let b = b?;
        let code: Vec<u8> = b.getattr("code")?.extract()?;
        let mut relocs = Vec::new();
        for r in b.getattr("relocs")?.try_iter()? {
            let r = r?;
            let unit_num: i64 = r.getattr("unit_num")?.extract()?;
            if self_unit.is_none_or(|s| unit_num != s) {
                relocs.push((unit_num, String::new(), 0, 0, 0));
                continue;
            }
            let target: String = r.getattr("target")?.extract()?;
            if target != "ds_const" {
                relocs.push((unit_num, target, 0, 0, 0));
                continue;
            }
            relocs.push((
                unit_num,
                target,
                r.getattr("rblock")?.extract()?,
                r.getattr("roffset")?.extract()?,
                r.getattr("offset")?.extract()?,
            ));
        }
        bowned.push((code, relocs));
    }
    let blocks: Vec<(&[u8], &[(i64, String, i64, i64, i64)])> = bowned
        .iter()
        .map(|(c, r)| (c.as_slice(), r.as_slice()))
        .collect();
    infer_core(&taken, &cblocks, &blocks, self_unit, csym_blocks)
}

// ---------------------------------------------------------------------------
// file records
// ---------------------------------------------------------------------------

fn hdr_word(hdr: &Bound<'_, PyDict>, key: &str) -> PyResult<i64> {
    hdr.get_item(key)?
        .ok_or_else(|| PyKeyError::new_err(key.to_string()))?
        .extract::<i64>()
}

/// File-records core over section bounds (native parse + wrapper share it).
fn file_records_core(
    py: Python<'_>,
    data: &[u8],
    base: i64,
    end: i64,
) -> PyResult<Vec<(i64, String, Option<Py<PyAny>>)>> {
    let raw = bslice(data, base, end);
    let mut out: Vec<(i64, String, Option<Py<PyAny>>)> = Vec::new();
    let mut pos: usize = 0;
    while pos < raw.len() {
        if pos + 8 > raw.len() {
            return Ok(Vec::new());
        }
        let kind = raw[pos] as i64;
        let time_w = raw[pos + 3] as i64 | ((raw[pos + 4] as i64) << 8);
        let date_w = raw[pos + 5] as i64 | ((raw[pos + 6] as i64) << 8);
        let ln = raw[pos + 7] as usize;
        if pos + 8 + ln > raw.len() {
            return Ok(Vec::new());
        }
        let name_bs = &raw[pos + 8..pos + 8 + ln];
        if name_bs.iter().any(|&b| b >= 128) {
            return Ok(Vec::new());
        }
        let name = String::from_utf8_lossy(name_bs).into_owned();
        let mut moment: Option<Py<PyAny>> = None;
        if time_w != 0 || date_w != 0 {
            let sec = ((time_w & 31) * 2) as u8;
            let minute = ((time_w >> 5) & 63) as u8;
            let hour = (time_w >> 11) as u8;
            let day = (date_w & 31) as u8;
            let mon = ((date_w >> 5) & 15) as u8;
            let year = ((date_w >> 9) + 1980) as i32;
            match PyDateTime::new(py, year, mon, day, hour, minute, sec, 0, None) {
                Ok(dt) => moment = Some(dt.into_any().unbind()),
                Err(_) => return Ok(Vec::new()),
            }
        }
        out.push((kind, name, moment));
        pos += 8 + ln;
    }
    Ok(out)
}

/// `tpu._file_records` twin: (kind, name, mtime) of the src_name section.
#[pyfunction]
fn file_records(
    py: Python<'_>,
    data: &[u8],
    hdr: &Bound<'_, PyDict>,
) -> PyResult<Vec<(i64, String, Option<Py<PyAny>>)>> {
    let base = hdr_word(hdr, "src_name")?;
    let end = hdr_word(hdr, "line_count")?;
    file_records_core(py, data, base, end)
}

/// Recorded-source-mtime core (native parse + wrapper share it).
fn file_record_time_core(
    py: Python<'_>,
    data: &[u8],
    base: i64,
    end: i64,
    unit: Option<String>,
) -> PyResult<Option<Py<PyAny>>> {
    let unit = match unit {
        Some(u) if !u.is_empty() => u,
        _ => return Ok(None),
    };
    let want = format!("{}.PAS", unit.to_uppercase());
    for (kind, name, moment) in file_records_core(py, data, base, end)? {
        if kind == 0x04 && name.to_uppercase() == want {
            return Ok(moment);
        }
    }
    Ok(None)
}

/// `tpu._file_record_time` twin: recorded source mtime, else None.
#[pyfunction]
fn file_record_time(
    py: Python<'_>,
    data: &[u8],
    hdr: &Bound<'_, PyDict>,
    unit: Option<String>,
) -> PyResult<Option<Py<PyAny>>> {
    let base = hdr_word(hdr, "src_name")?;
    let end = hdr_word(hdr, "line_count")?;
    file_record_time_core(py, data, base, end, unit)
}

// ---------------------------------------------------------------------------
// records + full parse
// ---------------------------------------------------------------------------

/// Header field order per version (matches `tpu.FIELDS`; the bench pins it).
const FIELDS_70: &[&str] = &[
    "i4", "i6", "this_unit", "hashtable", "entry_pts", "code_blocks",
    "const_blocks", "var_blocks", "dll_list", "unit_list", "src_name",
    "line_count", "line_lengths", "sym_size", "browser_size", "code_size",
    "const_size", "reloc_size", "const_reloc_size", "var_size", "full_hash",
];
const FIELDS_55: &[&str] = &[
    "i4", "i6", "this_unit", "hashtable", "entry_pts", "code_blocks",
    "const_blocks", "var_blocks", "unit_list", "src_name", "line_lengths",
    "sym_size", "code_size", "const_size", "reloc_size", "vmt_size",
    "var_size", "full_hash",
];

/// Entry byte size per version (matches `tpu.ENTRY_SIZE`).
fn entry_size(v: &str) -> i64 {
    if v == "7.0" {
        8
    } else {
        4
    }
}

/// Proc-record id per version (matches `tpu.PROC_ID`).
fn proc_id(v: &str) -> i64 {
    if v == "7.0" {
        0x52
    } else {
        0x53
    }
}

/// Var-record id per version (matches `tpu.VAR_ID`).
fn var_id(v: &str) -> i64 {
    if v == "7.0" {
        0x51
    } else {
        0x52
    }
}

/// `_up16(n)`: round up to 16.
fn up16(n: i64) -> i64 {
    (n + 15) & !15
}

/// The unit's own name object sits at header.this_unit.
fn own_name(data: &[u8], this_unit: i64) -> String {
    let n = data.len() as i64;
    if this_unit + 4 < n {
        let o = this_unit as usize;
        let ln = data[o + 3] as i64;
        return latin1(bslice(data, this_unit + 4, this_unit + 4 + ln));
    }
    String::new()
}

/// Block owner name or the `Const{k}`/`Var{k}` fallback.
fn owner_name(data: &[u8], o: i64, fallback: String) -> String {
    let n = data.len() as i64;
    if o > 0 && o < n - 4 {
        let ln = data[o as usize + 3] as i64;
        if ln != 0 && o + 4 + ln <= n {
            return latin1(bslice(data, o + 4, o + 4 + ln));
        }
    }
    fallback
}

/// `tpu.parse_tpu` twin: the full TPU parse.
#[pyfunction]
pub(crate) fn parse_tpu(py: Python<'_>, data: &[u8]) -> PyResult<Tpu> {
    let n = data.len() as i64;
    let art = py
        .import("tpdecomp.tpu")?
        .getattr("detect")?
        .call1((PyBytes::new(py, data),))?;
    let kind: String = art.getattr("kind")?.extract()?;
    if kind != "tpu" {
        return Err(PyValueError::new_err("not a TPU file"));
    }
    let version: Option<String> = art.getattr("version")?.extract()?;
    let v = match version.as_deref() {
        Some("7.0") => "7.0",
        Some("5.5") => "5.5",
        _ => {
            let detail: String = art.getattr("detail")?.extract()?;
            return Err(PyValueError::new_err(format!(
                "unsupported TPU ({detail})"
            )));
        }
    };
    let fields = if v == "7.0" { FIELDS_70 } else { FIELDS_55 };
    let mut hdr: IndexMap<String, i64> = IndexMap::new();
    for (i, name) in fields.iter().enumerate() {
        hdr.insert(name.to_string(), r16(py, data, 4 + 2 * i as i64)?);
    }
    let es = entry_size(v);

    let mut blocks_raw: Vec<(i64, i64, i64)> = Vec::new();
    let mut o = hdr["code_blocks"];
    while o < hdr["const_blocks"] {
        blocks_raw.push((
            r16(py, data, o + 2)?,
            r16(py, data, o + 4)?,
            r16(py, data, o + 6)?,
        ));
        o += 8;
    }
    let code_start = up16(hdr["sym_size"]);
    let const_start = code_start + up16(hdr["code_size"]);
    let reloc_start = const_start + up16(hdr["const_size"]);
    if reloc_start > n + 16 || blocks_raw.iter().map(|b| b.0).sum::<i64>() != hdr["code_size"] {
        return Err(PyValueError::new_err(
            "TPU layout mismatch (code block sizes disagree with header)",
        ));
    }

    let mut blocks: Vec<Block> = Vec::new();
    let mut pos = code_start;
    let mut rpos = reloc_start;
    for (i, (size, relocbytes, owner)) in blocks_raw.iter().enumerate() {
        let mut relocs = Vec::new();
        for k in 0..*relocbytes / 8 {
            let at = unpack_at(py, data, rpos + 8 * k, 8)?;
            relocs.push(Reloc {
                unit_num: data[at] as i64,
                rtype: data[at + 1] as i64,
                rblock: data[at + 2] as i64 | ((data[at + 3] as i64) << 8),
                roffset: data[at + 4] as i64 | ((data[at + 5] as i64) << 8),
                offset: data[at + 6] as i64 | ((data[at + 7] as i64) << 8),
            });
        }
        rpos += *relocbytes;
        blocks.push(Block {
            index: i as i64,
            size: *size,
            code: bslice(data, pos, pos + *size).to_vec(),
            relocs,
            owner: *owner,
        });
        pos += *size;
    }

    let mut entries: Vec<Entry> = Vec::new();
    let mut k = 0;
    let mut o = hdr["entry_pts"];
    while o < hdr["code_blocks"] {
        let at = unpack_at(py, data, o + if v == "7.0" { 4 } else { 0 }, 4)?;
        let cb = data[at] as i64 | ((data[at + 1] as i64) << 8);
        let off = data[at + 2] as i64 | ((data[at + 3] as i64) << 8);
        entries.push(Entry {
            index: k,
            block: if cb == 0xFFFF { None } else { Some(cb / 8) },
            offset: off,
        });
        k += 1;
        o += es;
    }

    let mut units: IndexMap<i64, String> = IndexMap::new();
    let mut o = hdr["unit_list"];
    while o < hdr["src_name"] {
        let hlen = if v == "7.0" { 4 } else { 2 };
        let ln = bget(data, o + hlen)? as i64;
        units.insert(
            o - hdr["unit_list"],
            latin1(bslice(data, o + hlen + 1, o + hlen + 1 + ln)),
        );
        o += hlen + 1 + ln;
    }

    let ht = hdr["hashtable"];
    let fh = hdr["full_hash"];
    let iface: HashSet<i64> =
        hash_objects(py, data, ht)?.into_iter().map(|(off, _, _, _)| off).collect();
    let objs = hash_objects(py, data, if fh != 0 { fh } else { ht })?;
    let mut procs: Vec<ProcSym> = Vec::new();
    let mut const_syms: Vec<ConstSym> = Vec::new();
    let mut public_offsets: IndexMap<i64, String> = IndexMap::new();
    let unit_name = own_name(data, hdr["this_unit"]);
    let debug = if v == "7.0" {
        hdr["line_lengths"] != hdr["sym_size"]
    } else {
        true
    };
    let (mut syslink, mut ownlink) = (None, None);
    if v == "7.0" {
        for (_, typ, name, info) in &objs {
            if *typ != 0x53 {
                continue;
            }
            if name.to_lowercase() == "system" {
                syslink = Some(*info);
            } else if !unit_name.is_empty()
                && name.to_lowercase() == unit_name.to_lowercase()
            {
                ownlink = Some(*info);
            }
        }
    }
    let (types, typemap) = if v == "7.0" {
        parse_types_70(py, data, objs.clone(), syslink, ownlink)?
    } else {
        (Vec::new(), IndexMap::new())
    };
    let typemap_py = PyDict::new(py);
    for (k, val) in &typemap {
        typemap_py.set_item(k, val)?;
    }
    let is_system = v == "7.0" && unit_name.to_lowercase() == "system";
    for (off, typ, name, info) in &objs {
        if is_system && (*typ == 0x56 || *typ == 0x57) {
            let code_offset = r16(py, data, *info + 2)?;
            if iface.contains(off) && code_offset != 0 {
                public_offsets.insert(code_offset, name.clone());
            }
            continue;
        }
        if v == "7.0" && *typ == 0x4F {
            if let Some(value) = parse_const(py, data, *info, syslink)? {
                const_syms.push(ConstSym {
                    name: name.clone(),
                    value,
                    in_interface: iface.contains(off),
                    rec_off: *off,
                });
            }
            continue;
        }
        if *typ != proc_id(v) {
            continue;
        }
        let code_type = bget(data, *info)? as i64;
        let (entry_ofs, nargs) = if v == "7.0" {
            (r16(py, data, *info + 2)?, r16(py, data, *info + 22)?)
        } else {
            (r16(py, data, *info + 1)?, r16(py, data, *info + 19)?)
        };
        let sig = if v == "7.0" {
            parse_sig_70(
                py,
                data,
                *info,
                nargs,
                debug,
                syslink,
                ownlink,
                Some(&typemap_py),
            )?
        } else {
            None
        };
        procs.push(ProcSym {
            name: name.clone(),
            entry: entry_ofs / es,
            code_type,
            num_args: nargs,
            in_interface: iface.contains(off),
            sig,
            rec_off: *off,
        });
    }
    procs.sort_by_key(|p| p.entry);
    const_syms.sort_by_key(|c| c.rec_off);

    let cstart = const_start;
    let consts = bslice(data, cstart, cstart + hdr["const_size"]).to_vec();
    let reloc_count = blocks.iter().map(|b| b.relocs.len() as i64).sum();
    let mut overlay = false;
    if v == "7.0" && n >= 0x30 {
        overlay = r16(py, data, 0x2E)? & 2 != 0;
    }

    let end_var = match hdr.get("dll_list") {
        Some(&x) if x != 0 => x,
        _ => hdr["unit_list"],
    };
    let mut const_blocks: Vec<DataBlock> = Vec::new();
    let mut pos = 0;
    let mut kk = 0;
    let mut o = hdr["const_blocks"];
    while o < hdr["var_blocks"] {
        let size = r16(py, data, o + 2)?;
        let owner = r16(py, data, o + 6)?;
        const_blocks.push(DataBlock {
            name: owner_name(data, owner, format!("Const{kk}")),
            size,
            data: bslice(&consts, pos, pos + size).to_vec(),
            in_interface: iface.contains(&owner),
        });
        pos += size;
        kk += 1;
        o += 8;
    }
    let mut var_blocks: Vec<DataBlock> = Vec::new();
    let mut kk = 0;
    let mut o = hdr["var_blocks"];
    while o < end_var {
        let size = r16(py, data, o + 2)?;
        let owner = r16(py, data, o + 6)?;
        var_blocks.push(DataBlock {
            name: owner_name(data, owner, format!("Var{kk}")),
            size,
            data: Vec::new(),
            in_interface: iface.contains(&owner),
        });
        kk += 1;
        o += 8;
    }

    let mut syms: Vec<(i64, i64, String, bool, Option<i64>, Option<(String, i64)>)> = Vec::new();
    let mut csyms: Vec<(i64, i64, String, bool, i64, Option<(String, i64)>)> = Vec::new();
    let mut tsizes: HashMap<String, i64> = HashMap::new();
    for ty in &types {
        tsizes.insert(ty.name.clone(), ty.size);
    }
    for (off, typ, name, info) in &objs {
        if *typ != var_id(v) || bget(data, *info)? & !1 != 0 {
            continue;
        }
        let idx = r16(py, data, *info + 3)? / 8;
        let is_const = bget(data, *info)? & 1 != 0;
        let in_iface = iface.contains(off);
        if is_const {
            if idx < const_blocks.len() as i64 {
                let b = &mut const_blocks[idx as usize];
                b.name = name.clone();
                b.in_interface = in_iface;
            }
        } else if idx < var_blocks.len() as i64 {
            let b = &mut var_blocks[idx as usize];
            b.name = name.clone();
            b.in_interface = in_iface;
        }
        if v != "7.0" || *info + 11 > n {
            if !is_const && idx < var_blocks.len() as i64 {
                syms.push((
                    idx,
                    r16(py, data, *info + 1)?,
                    name.clone(),
                    in_iface,
                    None,
                    None,
                ));
            }
            continue;
        }
        let tag16 = r16(py, data, *info + 7)?;
        let scope16 = r16(py, data, *info + 9)?;
        let pre = match syslink {
            Some(sys) => elem_spell(tag16, scope16, sys, ownlink, &typemap, &tsizes),
            None => None,
        };
        if is_const {
            if idx < const_blocks.len() as i64 {
                csyms.push((
                    idx,
                    r16(py, data, *info + 1)?,
                    name.clone(),
                    in_iface,
                    *off,
                    pre,
                ));
            }
        } else if idx < var_blocks.len() as i64 {
            syms.push((
                idx,
                r16(py, data, *info + 1)?,
                name.clone(),
                in_iface,
                Some(tag16 & 0xFF),
                pre,
            ));
        }
    }
    let mut per: HashMap<i64, Vec<(i64, String, bool, Option<i64>, Option<(String, i64)>)>> =
        HashMap::new();
    for (idx, at, name, iface_, tag, pre) in syms {
        per.entry(idx).or_default().push((at, name, iface_, tag, pre));
    }
    let mut vars: Vec<VarSym> = Vec::new();
    for (idx, members) in per.iter_mut() {
        members.sort_by(|a, b| {
            (&a.0, &a.1, &a.2, &a.3)
                .cmp(&(&b.0, &b.1, &b.2, &b.3))
                .then_with(|| match (&a.4, &b.4) {
                    (None, None) => std::cmp::Ordering::Equal,
                    (None, Some(_)) => std::cmp::Ordering::Less,
                    (Some(_), None) => std::cmp::Ordering::Greater,
                    (Some(x), Some(y)) => x.cmp(y),
                })
        });
        let size = var_blocks[*idx as usize].size;
        if members.is_empty() || members[0].0 != 0 {
            continue;
        }
        let mut spans: Vec<(i64, i64, String, String, i64, bool)> = Vec::new();
        let mut ok = true;
        let mut ends: Vec<i64> = members.iter().skip(1).map(|m| m.0).collect();
        ends.push(size);
        for (m, nxt) in members.iter().zip(ends.iter()) {
            let fixed: Option<(String, i64)> = match &m.4 {
                Some(p) => Some(p.clone()),
                None => match m.3 {
                    Some(tag) => tag_kind(tag).map(|(k, s)| (k.to_string(), s)),
                    None => None,
                },
            };
            let vsz = match &fixed {
                Some((_, s)) => *s,
                None => *nxt - m.0,
            };
            if vsz <= 0 || m.0 + vsz > *nxt {
                ok = false;
                break;
            }
            spans.push((
                m.0,
                vsz,
                m.1.clone(),
                fixed.map(|(k, _)| k).unwrap_or_default(),
                m.3.unwrap_or(0),
                m.2,
            ));
        }
        if !ok {
            continue;
        }
        for (at, vsz, name, kind, tag, iface_) in spans {
            vars.push(VarSym { name, block: *idx, offset: at, size: vsz, in_interface: iface_, kind, tag });
        }
    }
    vars.sort_by_key(|s| (s.block, s.offset));

    let mut tconsts: Vec<ConstVarSym> = Vec::new();
    if v == "7.0" {
        let blobs: Vec<&[u8]> =
            const_blocks.iter().map(|b| b.data.as_slice()).collect();
        tconsts.extend(const_vars_core(&blobs, &csyms)?);
        let mut taken: HashSet<String> = HashSet::new();
        for p in &procs {
            taken.insert(p.name.to_lowercase());
        }
        for x in &vars {
            taken.insert(x.name.to_lowercase());
        }
        for c in &const_syms {
            taken.insert(c.name.to_lowercase());
        }
        for c in &tconsts {
            taken.insert(c.name.to_lowercase());
        }
        for ty in &types {
            taken.insert(ty.name.to_lowercase());
        }
        let cviews: Vec<(&[u8], i64, bool)> = const_blocks
            .iter()
            .map(|b| (b.data.as_slice(), b.size, b.in_interface))
            .collect();
        let mut reloc_owned: Vec<Vec<(i64, String, i64, i64, i64)>> = Vec::new();
        for b in &blocks {
            let mut rs = Vec::new();
            for r in &b.relocs {
                rs.push((r.unit_num, reloc_target(r.rtype)?.to_string(), r.rblock, r.roffset, r.offset));
            }
            reloc_owned.push(rs);
        }
        let bviews: Vec<(&[u8], &[(i64, String, i64, i64, i64)])> = blocks
            .iter()
            .zip(reloc_owned.iter())
            .map(|(b, r)| (b.code.as_slice(), r.as_slice()))
            .collect();
        let own_unit = {
            let want = unit_name.to_lowercase();
            units.iter().find(|(_, nm)| nm.to_lowercase() == want).map(|(o, _)| *o)
        };
        let idxs: Vec<i64> = csyms.iter().map(|c| c.0).collect();
        let cset = PySet::new(py, &idxs)?;
        tconsts.extend(infer_core(&taken, &cviews, &bviews, own_unit, cset.as_any())?);
        tconsts.sort_by_key(|c| (c.rec_off, c.block, c.offset));
        let mut by_blk: BTreeMap<i64, Vec<ConstVarSym>> = BTreeMap::new();
        for c in tconsts.drain(..) {
            by_blk.entry(c.block).or_default().push(c);
        }
        let mut kept: Vec<ConstVarSym> = Vec::new();
        for (idx, members) in by_blk.iter_mut() {
            members.sort_by_key(|c| c.offset);
            let mut prev = 0;
            let mut tiles = true;
            for c in members.iter() {
                if c.offset != prev {
                    tiles = false;
                    break;
                }
                prev = c.offset + c.size;
            }
            if tiles
                && !members.is_empty()
                && members.last().unwrap().offset + members.last().unwrap().size
                    <= const_blocks[*idx as usize].size
            {
                kept.extend(members.drain(..));
            }
        }
        kept.sort_by_key(|c| (c.rec_off, c.block, c.offset));
        tconsts = kept;
    }

    let mut source_lines = None;
    let mut build_time = None;
    let mut debug_info = true;
    if v == "7.0" {
        let (lc, ll) = (hdr["line_count"], hdr["line_lengths"]);
        debug_info = debug;
        if ll - lc == 6 {
            let count = r16(py, data, lc + 4)?;
            source_lines = if (1..=30000).contains(&count) { Some(count) } else { None };
        }
        build_time = file_record_time_core(
            py,
            data,
            hdr["src_name"],
            hdr["line_count"],
            Some(unit_name.clone()),
        )?;
    }

    Ok(Tpu {
        version: v.to_string(),
        hdr,
        blocks,
        entries,
        procs,
        units,
        consts,
        reloc_count,
        code_offset: code_start,
        const_blocks,
        var_blocks,
        vars,
        const_syms,
        tconsts,
        types,
        public_offsets,
        source_lines,
        debug_info,
        build_time,
        overlay,
        name: unit_name,
    })
}

/// `tpu.repoint_init` twin: TPU bytes with entry 0 renamed, or None.
#[pyfunction]
fn repoint_init(
    py: Python<'_>,
    data: &[u8],
    proc_name: &str,
) -> PyResult<Option<Vec<u8>>> {
    let tpu = match parse_tpu(py, data) {
        Ok(t) => t,
        Err(e) if e.is_instance_of::<PyValueError>(py) => return Ok(None),
        Err(e) => return Err(e),
    };
    if tpu.version != "7.0" || tpu.entries.is_empty() {
        return Ok(None);
    }
    if tpu.entries[0].block.is_some() {
        return Ok(None);
    }
    let want = proc_name.to_lowercase();
    let proc = match tpu.procs.iter().find(|p| p.name.to_lowercase() == want) {
        Some(p) => p,
        None => return Ok(None),
    };
    if list_get(&tpu.entries, proc.entry)?.block.is_none() {
        return Ok(None);
    }
    let ep = tpu.hdr["entry_pts"];
    let src = ep + entry_size(&tpu.version) * proc.entry;
    let src_bytes = bslice(data, src + 4, src + 8).to_vec();
    let mut out = data.to_vec();
    let (lo, hi) = clamp_range(out.len() as i64, ep + 4, ep + 8);
    out.splice(lo..hi, src_bytes);
    Ok(Some(out))
}

/// `tpu._system_data_names` twin: (block, offset) -> System data names.
#[pyfunction]
fn system_data_names(
    py: Python<'_>,
    data: &[u8],
) -> PyResult<IndexMap<(i64, i64), String>> {
    let struct_ty = py.import("struct")?.getattr("error")?;
    let t = match parse_tpu(py, data) {
        Ok(t) => t,
        Err(e)
            if e.is_instance_of::<PyValueError>(py)
                || e.is_instance(py, &struct_ty) =>
        {
            return Ok(IndexMap::new())
        }
        Err(e) => return Err(e),
    };
    if t.version != "7.0" {
        return Ok(IndexMap::new());
    }
    let n = data.len() as i64;
    let start = if t.hdr["full_hash"] != 0 {
        t.hdr["full_hash"]
    } else {
        t.hdr["hashtable"]
    };
    let mut out: IndexMap<(i64, i64), String> = IndexMap::new();
    for (_, typ, name, info) in hash_objects(py, data, start)? {
        if typ != 0x51 || info + 3 > n || name.is_empty() {
            continue;
        }
        out.entry((bget(data, info)? as i64, r16(py, data, info + 1)?))
            .or_insert(name);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// frame + name lookups
// ---------------------------------------------------------------------------

/// Capstone x86 ids (matches `capstone.x86_const`; the bench pins them).
const X86_INS_ENTER: i64 = 166;
const X86_INS_RET: i64 = 633;
const X86_INS_RETF: i64 = 351;
const X86_INS_LCALL: i64 = 170;
const X86_INS_MOV: i64 = 460;

/// Lazy strip_frame view: items read by index on demand, in rule order,
/// so non-frame streams bail after a couple of reads like the Python.
struct Strip<'a> {
    py: Python<'a>,
    ins: &'a Bound<'a, PyAny>,
    len: usize,
    pfx: Option<Vec<u8>>,
}

impl<'a> Strip<'a> {
    fn at(&self, i: isize) -> PyResult<Bound<'a, PyAny>> {
        self.ins.get_item(i)
    }

    fn id(&self, i: isize) -> PyResult<i64> {
        self.at(i)?.getattr("id")?.extract()
    }

    fn text(&self, i: isize) -> PyResult<String> {
        self.at(i)?.getattr("text")?.extract()
    }

    fn op_str(&self, i: isize) -> PyResult<String> {
        self.at(i)?.getattr("op_str")?.extract()
    }

    fn reloc(&self, i: isize) -> PyResult<bool> {
        self.at(i)?.getattr("reloc")?.is_truthy()
    }

    fn raw(&self, i: isize) -> PyResult<Vec<u8>> {
        self.at(i)?.getattr("raw")?.extract()
    }

    fn pfx(&mut self) -> PyResult<&[u8]> {
        if self.pfx.is_none() {
            let raw = self
                .py
                .import("tpdecomp.disasm")?
                .getattr("_PFX_BYTES")?;
            let mut set = Vec::new();
            for b in raw.try_iter()? {
                set.push(b?.extract::<u8>()?);
            }
            self.pfx = Some(set);
        }
        Ok(self.pfx.as_ref().unwrap())
    }

    /// `_has_pfx(raw, want)` over the fetched prefix bytes.
    fn has_pfx(&mut self, i: isize, want: &[u8]) -> PyResult<bool> {
        let raw = self.raw(i)?;
        let pfx = self.pfx()?;
        for byte in &raw {
            if want.contains(byte) {
                return Ok(true);
            }
            if !pfx.contains(byte) {
                return Ok(false);
            }
        }
        Ok(false)
    }

    fn is_ret(&mut self, i: isize) -> PyResult<bool> {
        Ok((self.id(i)? == X86_INS_RET && !self.has_pfx(i, b"\xf2\xf3")?)
            || (self.id(i)? == X86_INS_RETF && !self.has_pfx(i, b"\xf2")?))
    }

    fn stack_check_len(&self, k: isize) -> PyResult<usize> {
        if k as usize + 1 < self.len
            && self.id(k + 1)? == X86_INS_LCALL
            && self.reloc(k + 1)?
            && (self.text(k)? == "xor ax, ax"
                || (self.id(k)? == X86_INS_MOV
                    && self.op_str(k)?.starts_with("ax, ")))
        {
            Ok(2)
        } else {
            Ok(0)
        }
    }
}

/// `tpu.strip_frame` twin: (visible, had_frame, had_stack_check).
#[pyfunction]
#[pyo3(signature = (ins, check_ok = None))]
fn strip_frame(
    py: Python<'_>,
    ins: &Bound<'_, PyAny>,
    check_ok: Option<Py<PyAny>>,
) -> PyResult<(Py<PyAny>, bool, bool)> {
    let len = ins.len()? as usize;
    let mut st = Strip { py, ins, len, pfx: None };
    let n = len as isize;
    if len >= 3
        && st.id(0)? == X86_INS_ENTER
        && st.is_ret(-1)?
        && st.text(-2)? == "leave"
    {
        let vis =
            ins.get_item(PySlice::new(py, 1, n - 2, 1))?.unbind();
        return Ok((vis, true, false));
    }
    if len >= 4
        && st.text(0)? == "push bp"
        && st.text(1)? == "mov bp, sp"
        && st.is_ret(-1)?
        && (st.text(-2)? == "pop bp" || st.text(-2)? == "leave")
    {
        let mut chk = st.stack_check_len(2)?;
        if chk != 0
            && check_ok.is_some()
            && !check_ok
                .as_ref()
                .unwrap()
                .bind(py)
                .call1((st.at(3)?,))?
                .is_truthy()?
        {
            chk = 0;
        }
        let pro = 2 + chk as isize;
        let epi = 2
            + if st.text(-2)? == "pop bp"
                && n - 3 >= pro
                && st.text(-3)? == "mov sp, bp"
            {
                1
            } else {
                0
            };
        if (pro + epi) as usize <= len {
            let vis =
                ins.get_item(PySlice::new(py, pro, n - epi, 1))?.unbind();
            return Ok((vis, true, pro > 2));
        }
    }
    Ok((ins.clone().unbind(), false, false))
}

/// `tpu._standins` twin: P{entry} names for impl-only entries with code.
#[pyfunction]
fn standins(t: &Bound<'_, PyAny>) -> PyResult<IndexMap<i64, String>> {
    let by_entry = t.call_method0("proc_by_entry")?;
    let mut taken: HashSet<String> = HashSet::new();
    for list in ["procs", "vars", "const_syms"] {
        for item in t.getattr(list)?.try_iter()? {
            taken.insert(item?.getattr("name")?.extract::<String>()?.to_lowercase());
        }
    }
    let mut out = IndexMap::new();
    for e in t.getattr("entries")?.try_iter()? {
        let e = e?;
        let index: i64 = e.getattr("index")?.extract()?;
        let block: Option<i64> = e.getattr("block")?.extract()?;
        if index == 0 || by_entry.contains(index)? || block.is_none() {
            continue;
        }
        let base = format!("P{index}");
        let mut name = base.clone();
        let mut k = 2;
        while taken.contains(&name.to_lowercase()) {
            name = format!("{base}_{k}");
            k += 1;
        }
        taken.insert(name.to_lowercase());
        out.insert(index, name);
    }
    Ok(out)
}

/// `tpu._var_name_at` twin: (name, delta) own var covering a reloc.
#[pyfunction]
fn var_name_at(
    t: &Bound<'_, PyAny>,
    rblock: i64,
    roffset: i64,
) -> PyResult<Option<(String, i64)>> {
    let idx = rblock.div_euclid(8);
    for v in t.getattr("vars")?.try_iter()? {
        let v = v?;
        let block: i64 = v.getattr("block")?.extract()?;
        let offset: i64 = v.getattr("offset")?.extract()?;
        let size: i64 = v.getattr("size")?.extract()?;
        if block == idx && offset <= roffset && roffset - offset < size {
            return Ok(Some((v.getattr("name")?.extract()?, roffset - offset)));
        }
    }
    Ok(None)
}

/// `tpu._const_name_at` twin: (name, delta) const covering a reloc.
#[pyfunction]
fn const_name_at(
    consts: &Bound<'_, PyAny>,
    roffset: i64,
) -> PyResult<Option<(String, i64)>> {
    let mut best: Option<(String, i64)> = None;
    for c in consts.try_iter()? {
        let c = c?;
        let offset: i64 = c.getattr("offset")?.extract()?;
        let size: i64 = c.getattr("size")?.extract()?;
        if offset <= roffset
            && roffset - offset < size
            && best.as_ref().is_none_or(|(_, b)| offset > *b)
        {
            best = Some((c.getattr("name")?.extract()?, offset));
        }
    }
    match best {
        None => Ok(None),
        Some((name, off)) => Ok(Some((name, roffset - off))),
    }
}

/// `tpu._sys_data_at` twin: (name, delta) System datum covering a reloc.
#[pyfunction]
fn sys_data_at(
    sysrefs: &Bound<'_, PyAny>,
    space: i64,
    roffset: i64,
) -> PyResult<Option<(String, i64)>> {
    let mut best: Option<(String, i64)> = None;
    for item in
        sysrefs.getattr("data_names")?.call_method0("items")?.try_iter()?
    {
        let (k, v): (Bound<'_, PyAny>, Bound<'_, PyAny>) =
            item?.extract()?;
        let (sp, off): (i64, i64) = k.extract()?;
        if sp == space
            && off <= roffset
            && best.as_ref().is_none_or(|(_, b)| off > *b)
        {
            best = Some((v.extract()?, off));
        }
    }
    match best {
        None => Ok(None),
        Some((name, off)) => Ok(Some((name, roffset - off))),
    }
}

// ---------------------------------------------------------------------------
// checksums
// ---------------------------------------------------------------------------

/// Raise `tpu.ChecksumDeclined` with a message.
fn declined(py: Python<'_>, msg: String) -> PyErr {
    py.import("tpdecomp.tpu")
        .and_then(|m| m.getattr("ChecksumDeclined"))
        .map(|e| PyErr::from_value(e.call1((msg,)).unwrap()))
        .unwrap_or_else(|e| e)
}

/// Anonymous ^T descriptor head (matches `tpu._ANON_SIG`).
const ANON_SIG: &[u8] = &[8, 13, 4, 0, 0, 0, 0, 0];

/// `bytes.find(needle, from)` (first hit at/after from, else None).
fn find_from(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from > hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| from + p)
}

/// `tpu.caret_sites` twin: (record off, target) per ^T spelling.
#[pyfunction]
fn caret_sites(py: Python<'_>, data: &[u8]) -> PyResult<Vec<(i64, String)>> {
    let t = parse_tpu(py, data)?;
    if t.version != "7.0" {
        return Err(declined(py, "TP 5.5 checksum not modeled".to_string()));
    }
    let (fh, ht) = (t.hdr["full_hash"], t.hdr["hashtable"]);
    let s = ht;
    let e = if fh != 0 && fh != ht { fh } else { t.hdr["entry_pts"] };
    let objs = hash_objects(py, data, if fh != 0 { fh } else { ht })?;
    let (mut syslink, mut ownlink) = (None, None);
    for (_, typ, name, info) in &objs {
        if *typ != 0x53 {
            continue;
        }
        if name.to_lowercase() == "system" {
            syslink = Some(*info);
        } else if !t.name.is_empty()
            && name.to_lowercase() == t.name.to_lowercase()
        {
            ownlink = Some(*info);
        }
    }
    let mut selfmap: HashMap<i64, String> = HashMap::new();
    for (_, typ, name, info) in &objs {
        if *typ == 0x50 {
            selfmap.insert(r16(py, data, *info)?, name.clone());
        }
    }
    let mut recs: Vec<(i64, i64, i64)> = objs
        .iter()
        .filter(|(_, typ, _, _)| *typ == 0x50 || *typ == 0x51)
        .map(|(off, typ, _, info)| (*off, *typ, *info))
        .collect();
    recs.sort_by_key(|&(off, _, _)| off);
    let offs: Vec<i64> = objs
        .iter()
        .map(|(off, _, _, _)| *off)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let target_of = |tlink: i64, tscope: i64| -> Option<String> {
        if let Some(sys) = syslink {
            if tscope == sys
                && (tlink & 0xFF00 == 0x0000 || tlink & 0xFF00 == 0x0100)
            {
                return tag_kind(tlink & 0xFF).map(|(k, _)| k.to_string());
            }
        }
        if let Some(own) = ownlink {
            if tscope == own {
                return selfmap.get(&tlink).cloned();
            }
        }
        None
    };
    let resolve = |tlink: i64, tscope: i64| -> PyResult<String> {
        target_of(tlink, tscope).ok_or_else(|| {
            declined(
                py,
                format!("unresolvable ^T target {tlink:04x}/{tscope:04x}"),
            )
        })
    };
    let mut sites: Vec<(i64, String)> = Vec::new();
    let mut sigged: Vec<i64> = Vec::new();
    for (off, typ, info) in &recs {
        let end = offs.iter().find(|&&o| o > *off).copied().unwrap_or(e);
        let span = bslice(data, *off, end.min(e));
        let mut hits = Vec::new();
        let mut k = find_from(span, ANON_SIG, 0);
        while let Some(p) = k {
            hits.push(*off + p as i64);
            k = find_from(span, ANON_SIG, p + 1);
        }
        sigged.extend(hits.iter().copied());
        for h in &hits {
            sites.push((
                *off,
                resolve(r16(py, data, h + 8)?, r16(py, data, h + 10)?)?,
            ));
        }
        if *typ == 0x50 && r16(py, data, *info + 4)? == 0x0D08 && hits.is_empty()
        {
            if r16(py, data, *info + 6)? != 4 {
                return Err(declined(
                    py,
                    format!("non-4 pointer record at {off}"),
                ));
            }
            sites.push((
                *off,
                resolve(r16(py, data, *info + 12)?, r16(py, data, *info + 14)?)?,
            ));
        }
    }
    let mut bare = Vec::new();
    for i in s..e {
        if bslice(data, i, i + 8) == ANON_SIG && !sigged.contains(&i) {
            bare.push(i);
        }
    }
    if !bare.is_empty() {
        let list =
            bare.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ");
        return Err(declined(
            py,
            format!("unclaimed anon signature at [{list}]"),
        ));
    }
    sites.sort_by_key(|&(off, _)| off);
    Ok(sites)
}

/// `bytearray[i] = 0` with exact index semantics.
fn bset(msg: &mut [u8], i: i64) -> PyResult<()> {
    bsetv(msg, i, 0)
}

/// `bytearray[i] = v` with exact index semantics.
fn bsetv(msg: &mut [u8], i: i64, v: u8) -> PyResult<()> {
    let n = msg.len() as i64;
    let j = if i < 0 { i + n } else { i };
    if j < 0 || j >= n {
        return Err(PyIndexError::new_err("bytearray index out of range"));
    }
    msg[j as usize] = v;
    Ok(())
}

/// `_hash_stream(msg)`: rol16 checksum walk over LE words.
fn hash_stream(msg: &[u8]) -> i64 {
    let end = if msg.len() % 2 == 1 { msg.len() - 1 } else { msg.len() };
    let mut h: u16 = 0;
    for w in msg[..end].chunks_exact(2) {
        h = h.rotate_left(1).wrapping_add(w[0] as u16 | ((w[1] as u16) << 8));
    }
    h as i64
}

/// `tpu.predict_interface_ck` twin: absolute $D- interface checksum.
#[pyfunction]
fn predict_interface_ck(
    py: Python<'_>,
    data: &[u8],
    sums: &Bound<'_, PyDict>,
) -> PyResult<i64> {
    let art = match py
        .import("tpdecomp.tpu")?
        .getattr("detect")?
        .call1((PyBytes::new(py, data),))
    {
        Ok(a) => a,
        Err(e) if e.is_instance_of::<PyValueError>(py) => {
            let d = declined(py, "not a TPU file".to_string());
            d.set_cause(py, Some(e.clone_ref(py)));
            d.set_context(py, Some(e));
            return Err(d);
        }
        Err(e) => return Err(e),
    };
    let kind: String = art.getattr("kind")?.extract()?;
    let version: Option<String> = art.getattr("version")?.extract()?;
    if kind != "tpu" || version.as_deref() != Some("7.0") {
        return Err(declined(py, "not a TP 7.0 TPU".to_string()));
    }
    let mut hdr: IndexMap<String, i64> = IndexMap::new();
    for (i, name) in FIELDS_70.iter().enumerate() {
        hdr.insert(name.to_string(), r16(py, data, 4 + 2 * i as i64)?);
    }
    if hdr["full_hash"] != 0 && hdr["full_hash"] != hdr["hashtable"] {
        return Err(declined(py, "$D+ followers are debug offsets".to_string()));
    }
    let t = parse_tpu(py, data)?;
    let (s, e) = (t.hdr["hashtable"], t.hdr["entry_pts"]);
    let start = if t.hdr["full_hash"] != 0 {
        t.hdr["full_hash"]
    } else {
        t.hdr["hashtable"]
    };
    let objs = hash_objects(py, data, start)?;
    let mut ckoff = None;
    for (_, typ, nm, info) in &objs {
        if *typ == 0x53
            && !t.name.is_empty()
            && nm.to_lowercase() == t.name.to_lowercase()
        {
            ckoff = Some(*info + 2);
        }
    }
    let ckoff = match ckoff {
        Some(c) => c,
        None => return Err(declined(py, "no own unit record".to_string())),
    };
    let mut procs: Vec<(i64, String, i64)> = objs
        .iter()
        .filter(|(_, typ, _, _)| *typ == 0x52)
        .map(|(off, _, nm, info)| (*off, nm.clone(), *info))
        .collect();
    procs.sort_by_key(|&(off, _, _)| off);
    let mut low: HashMap<String, Py<PyAny>> = HashMap::new();
    for (k, v) in sums.iter() {
        low.insert(k.extract::<String>()?.to_lowercase(), v.unbind());
    }
    let mut counts = Vec::with_capacity(procs.len());
    for (_, nm, info) in &procs {
        let nargs = r16(py, data, *info + 22)?;
        if nargs != 0 && !low.contains_key(&nm.to_lowercase()) {
            return Err(declined(py, format!("no lengths for {nm}")));
        }
        counts.push(nargs);
    }
    let sites = caret_sites(py, data)?;
    let mut msg = bslice(data, s, e).to_vec();
    bset(&mut msg, ckoff - s)?;
    bset(&mut msg, ckoff + 1 - s)?;
    // NOTE: wrapping matches big-int low bytes (only `& 0xFF` escapes).
    let mut run: i64 = 0;
    for (j, (off, _, info)) in procs.iter().enumerate() {
        if j > 0 {
            let psum: i64 = match low.get(&procs[j - 1].1.to_lowercase()) {
                Some(v) => v.bind(py).extract()?,
                None => 0,
            };
            run = run.wrapping_add(psum).wrapping_add(3 * counts[j - 1]);
        }
        let mut fv = run;
        for (soff, tgt) in &sites {
            if *soff < *off {
                fv = fv.wrapping_add(tgt.chars().count() as i64 + 3);
            }
        }
        bsetv(&mut msg, *info - s, bget(data, *info)? & !0x08)?;
        bset(&mut msg, *info + 1 - s)?;
        bsetv(&mut msg, *info + 6 - s, (fv & 0xFF) as u8)?;
        bsetv(&mut msg, *info + 7 - s, ((fv >> 8) & 0xFF) as u8)?;
    }
    Ok(hash_stream(&msg))
}

/// `_is_ident(bs)`: Pascal identifier bytes.
fn is_ident(bs: &[u8]) -> bool {
    if bs.is_empty() || bs.len() > 32 {
        return false;
    }
    let b0 = bs[0];
    if !(b0 == 95 || b0.is_ascii_uppercase() || b0.is_ascii_lowercase()) {
        return false;
    }
    bs.iter().all(|&c| c == 95 || c.is_ascii_alphanumeric())
}

/// `tpu.read_debug_param_names` twin: TRUE param names or None.
#[pyfunction]
fn read_debug_param_names(
    py: Python<'_>,
    data: &[u8],
) -> PyResult<Option<IndexMap<String, Vec<String>>>> {
    let t = parse_tpu(py, data)?;
    let (fh, ht) = (t.hdr["full_hash"], t.hdr["hashtable"]);
    if fh == 0 || fh == ht {
        return Ok(None);
    }
    let e = t.hdr["entry_pts"];
    let mut found: Vec<String> = Vec::new();
    let mut i = fh;
    while i + 4 <= e {
        let ln = bget(data, i + 3)? as i64;
        if bget(data, i + 2)? == 0x51 && (1..=32).contains(&ln) && i + 4 + ln <= e
        {
            let nm = bslice(data, i + 4, i + 4 + ln);
            if is_ident(nm) {
                found.push(latin1(nm));
                i += 4 + ln;
                continue;
            }
        }
        i += 1;
    }
    let procs: Vec<&ProcSym> = t
        .procs
        .iter()
        .filter(|p| {
            p.in_interface && p.sig.as_ref().is_some_and(|s| !s.params.is_empty())
        })
        .collect();
    if procs.iter().map(|p| p.sig.as_ref().unwrap().params.len() as i64).sum::<i64>()
        > found.len() as i64
    {
        return Ok(None);
    }
    let mut out = IndexMap::new();
    let mut k = 0usize;
    for p in procs {
        let nn = p.sig.as_ref().unwrap().params.len();
        out.insert(p.name.clone(), found[k..k + nn].to_vec());
        k += nn;
    }
    Ok(Some(out))
}

// ---------------------------------------------------------------------------
// bridge
// ---------------------------------------------------------------------------

/// `tpu._r16` twin.
///
/// Little-endian u16 at an offset.
#[pyfunction(name = "r16")]
fn r16_twin(
    py: Python<'_>,
    d: &Bound<'_, PyAny>,
    o: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let tp = py.import("tpdecomp.tpu")?;
    Ok(tp
        .getattr("struct")?
        .getattr("unpack_from")?
        .call1(("<H", d, o,))?
        .get_item(0)?
        .unbind())
}

/// `tpu.Reloc.ref` twin.
///
/// `tpu.Reloc.target` twin.
///
/// `tpu.ProcSym.assembler` twin.
///
/// `tpu.ProcSym.external` twin.
///
/// `tpu.Tpu.code` twin.
///
/// `tpu.Tpu.var_size` twin.
///
/// `tpu.Tpu.proc_by_entry` twin.
///
/// `tpu.Tpu.init_block` twin.
///
/// `tpu._rol16` twin.
///
/// 16-bit left rotation by one.
#[pyfunction]
fn rol16(py: Python<'_>, h: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let op = py.import("operator")?;
    Ok(op
        .call_method1(
            "and_",
            (
                op.call_method1(
                    "or_",
                    (
                        op.call_method1("lshift", (h, 1))?,
                        op.call_method1("rshift", (h, 15))?,
                    ),
                )?,
                0xFFFF,
            ),
        )?
        .unbind())
}

/// `tpu.SystemSymbols.__bool__` twin.
///
/// Whether any offsets were recorded.
#[pyfunction]
fn system_symbols_bool(
    py: Python<'_>,
    slf: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let builtins = py.import("builtins")?;
    Ok(builtins
        .call_method1("bool", (slf.getattr("offsets")?,))?
        .unbind())
}

/// `tpu._reloc_at` twin.
///
/// Relocations of a block keyed by offset.
#[pyfunction]
fn reloc_at(py: Python<'_>, b: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let out = PyDict::new(py);
    for r in b.getattr("relocs")?.try_iter()? {
        let r = r?;
        out.set_item(r.getattr("offset")?, &r)?;
    }
    Ok(out.into_any().unbind())
}

/// `tpu.visible_texts` twin.
///
/// User-visible instruction texts of a block.
#[pyfunction]
fn visible_texts(
    py: Python<'_>,
    t: &Bound<'_, PyAny>,
    b: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let tp = py.import("tpdecomp.tpu")?;
    let builtins = py.import("builtins")?;
    let mut out: Vec<Bound<'_, PyAny>> = Vec::new();
    for it in tp
        .getattr("body_items")?
        .call1((t, b,))?
        .get_item(0)?
        .try_iter()?
    {
        let it = it?;
        if it.getattr("kind")?.eq("insn")? {
            out.push(it.getattr("insn")?.getattr("text")?);
        } else {
            out.push(
                format!(
                    "call {}",
                    builtins
                        .call_method1(
                            "format",
                            (it.getattr("target")?, ""),
                        )?
                        .extract::<String>()?,
                )
                .into_pyobject(py)?
                .into_any(),
            );
        }
    }
    Ok(pyo3::types::PyList::new(py, out)?.into_any().unbind())
}

/// `tpu._texts` twin.
///
/// Instruction texts of a block, framed or not.
#[pyfunction]
fn texts(
    py: Python<'_>,
    t: &Bound<'_, PyAny>,
    b: &Bound<'_, PyAny>,
    frame: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let tp = py.import("tpdecomp.tpu")?;
    let builtins = py.import("builtins")?;
    let mut out: Vec<Bound<'_, PyAny>> = Vec::new();
    for it in tp
        .getattr("body_items")?
        .call1((t, b, frame,))?
        .get_item(0)?
        .try_iter()?
    {
        let it = it?;
        if it.getattr("kind")?.eq("insn")? {
            out.push(it.getattr("insn")?.getattr("text")?);
        } else {
            out.push(
                format!(
                    "call {}",
                    builtins
                        .call_method1(
                            "format",
                            (it.getattr("target")?, ""),
                        )?
                        .extract::<String>()?,
                )
                .into_pyobject(py)?
                .into_any(),
            );
        }
    }
    Ok(pyo3::types::PyList::new(py, out)?.into_any().unbind())
}

/// `tpu._array_decl` twin.
///
/// Byte-array declaration for a data block.
#[pyfunction]
fn array_decl(py: Python<'_>, v: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    Ok(format!(
        "{}: array[0..{}] of byte",
        builtins
            .call_method1("format", (v.getattr("name")?, ""),)?
            .extract::<String>()?,
        builtins
            .call_method1(
                "format",
                (op.call_method1(
                    "sub",
                    (v.getattr("size")?, 1),
                )?, ""),
            )?
            .extract::<String>()?,
    )
    .into_pyobject(py)?
    .into_any()
    .unbind())
}

/// `tpu.is_system_unit` twin.
///
/// Whether a name spells the System unit.
#[pyfunction]
fn is_system_unit(
    py: Python<'_>,
    name: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let empty = "".into_pyobject(py)?.into_any();
    let probe: Bound<'_, PyAny> =
        if name.is_truthy()? { name.clone() } else { empty };
    let same: bool = probe.call_method0("lower")?.eq("system")?;
    Ok(pyo3::types::PyBool::new(py, same)
        .to_owned()
        .into_any()
        .unbind())
}

/// `tpu._is_ret` twin: RET/RETF without REP-prefix bytes.
#[pyfunction]
fn is_ret(py: Python<'_>, i: &Bound<PyAny>) -> PyResult<Py<PyAny>> {
    let tpu = py.import("tpdecomp.tpu")?;
    let a = i
        .getattr("id")?
        .rich_compare(tpu.getattr("X86_INS_RET")?, pyo3::pyclass::CompareOp::Eq)?;
    let left = if a.is_truthy()? {
        let has_pfx = tpu.getattr("_has_pfx")?;
        let raw = i.getattr("raw")?;
        let pfx = has_pfx.call1((raw, PyBytes::new(py, b"\xf2\xf3")))?;
        pyo3::types::PyBool::new(py, !pfx.is_truthy()?)
            .to_owned()
            .into_any()
    } else {
        a
    };
    if left.is_truthy()? {
        return Ok(left.unbind());
    }
    let c = i.getattr("id")?.rich_compare(
        tpu.getattr("X86_INS_RETF")?,
        pyo3::pyclass::CompareOp::Eq,
    )?;
    if c.is_truthy()? {
        let has_pfx = tpu.getattr("_has_pfx")?;
        let raw = i.getattr("raw")?;
        let pfx = has_pfx.call1((raw, PyBytes::new(py, b"\xf2")))?;
        return Ok(pyo3::types::PyBool::new(py, !pfx.is_truthy()?)
            .to_owned()
            .into_any()
            .unbind());
    }
    Ok(c.unbind())
}

/// `tpu._tag_kind` twin: TPC type name for a predefined tag.
#[pyfunction(name = "tag_kind")]
fn tag_kind_twin(
    py: Python<'_>,
    tag: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let tpu = py.import("tpdecomp.tpu")?;
    let fixed = tpu.getattr("TAG_KINDS")?.call_method1("get", (tag,))?;
    if fixed.is_none() {
        return Ok(py.None());
    }
    Ok(fixed.get_item(0)?.unbind())
}

/// `tpu._entry_ranges` twin: sorted (start, entry) ranges of a block.
#[pyfunction]
fn entry_ranges(
    py: Python<'_>,
    t: &Bound<PyAny>,
    block_idx: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let mut pairs: Vec<Bound<PyAny>> = Vec::new();
    for e in t.getattr("entries")?.try_iter()? {
        let e = e?;
        if e.getattr("block")?.eq(block_idx)? {
            pairs.push(
                pyo3::types::PyTuple::new(
                    py,
                    [e.getattr("offset")?, e.getattr("index")?],
                )?
                .into_any(),
            );
        }
    }
    let list = pyo3::types::PyList::new(py, pairs)?;
    Ok(py
        .import("builtins")?
        .getattr("sorted")?
        .call1((list,))?
        .unbind())
}

/// `tpu._looks_framed` twin: framed Pascal head/tail byte shape.
#[pyfunction]
fn looks_framed(py: Python<'_>, code: &Bound<PyAny>) -> PyResult<bool> {
    let builtins = py.import("builtins")?;
    let slice_cls = builtins.getattr("slice")?;
    let head = code.get_item(slice_cls.call1((py.None(), 3, py.None()))?)?;
    if !head.eq(pyo3::types::PyBytes::new(py, b"\x55\x89\xe5"))? {
        return Ok(false);
    }
    let tail = code.get_item(slice_cls.call1((-2, py.None(), py.None()))?)?;
    let tails = [
        b"\x5d\xc3".as_slice(),
        b"\x5d\xcb".as_slice(),
        b"\xc9\xc3".as_slice(),
        b"\xc9\xcb".as_slice(),
    ];
    for tb in tails {
        if tail.eq(pyo3::types::PyBytes::new(py, tb))? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `tpu._stack_check_len` twin: stack-check call idiom length.
#[pyfunction]
fn stack_check_len(
    py: Python<'_>,
    ins: &Bound<PyAny>,
    k: &Bound<PyAny>,
) -> PyResult<i64> {
    let tpu = py.import("tpdecomp.tpu")?;
    let next = k.add(1)?;
    let n = ins.len()?;
    if !next.lt(n)? {
        return Ok(0);
    }
    if !ins
        .get_item(&next)?
        .getattr("id")?
        .eq(tpu.getattr("X86_INS_LCALL")?)?
    {
        return Ok(0);
    }
    if !ins.get_item(&next)?.getattr("reloc")?.is_truthy()? {
        return Ok(0);
    }
    if ins.get_item(k)?.getattr("text")?.eq("xor ax, ax")? {
        return Ok(2);
    }
    if !ins
        .get_item(k)?
        .getattr("id")?
        .eq(tpu.getattr("X86_INS_MOV")?)?
    {
        return Ok(0);
    }
    if !ins
        .get_item(k)?
        .getattr("op_str")?
        .call_method1("startswith", ("ax, ",))?
        .is_truthy()?
    {
        return Ok(0);
    }
    Ok(2)
}

/// `tpu._pop_push_cs` twin: drop a trailing push-cs item in place.
#[pyfunction]
fn pop_push_cs(
    items: &Bound<PyAny>,
    addr: &Bound<PyAny>,
) -> PyResult<()> {
    if !items.is_truthy()? {
        return Ok(());
    }
    if !items.get_item(-1)?.getattr("kind")?.eq("insn")? {
        return Ok(());
    }
    if !items
        .get_item(-1)?
        .getattr("insn")?
        .getattr("text")?
        .eq("push cs")?
    {
        return Ok(());
    }
    if !items
        .get_item(-1)?
        .getattr("insn")?
        .getattr("end")?
        .eq(addr)?
    {
        return Ok(());
    }
    items.call_method0("pop")?;
    Ok(())
}

/// `tpu._block_insns` twin: block disassembly with reloc split marks.
#[pyfunction]
fn block_insns(
    py: Python<'_>,
    t: &Bound<PyAny>,
    b: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let _ = t;
    let tpu = py.import("tpdecomp.tpu")?;
    let marks = pyo3::types::PySet::empty(py)?;
    for r in b.getattr("relocs")?.try_iter()? {
        let r = r?;
        let rf = r.getattr("ref")?;
        if rf.eq("relative")? || rf.eq("offset")? {
            marks.add(r.getattr("offset")?)?;
            marks.add(r.getattr("offset")?.add(1)?)?;
        } else {
            marks.add(r.getattr("offset")?)?;
            marks.add(r.getattr("offset")?.add(1)?)?;
            marks.add(r.getattr("offset")?.add(2)?)?;
            marks.add(r.getattr("offset")?.add(3)?)?;
        }
    }
    Ok(tpu
        .getattr("disassemble")?
        .call1((b.getattr("code")?, 0, marks))?
        .unbind())
}

/// `tpu.alias_system_header` twin: respell `unit System;` to the alias.
#[pyfunction]
fn alias_system_header(
    py: Python<'_>,
    src: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let tpu = py.import("tpdecomp.tpu")?;
    let re = tpu.getattr("re")?;
    let alias = tpu.getattr("SYSTEM_UNIT_ALIAS")?;
    let one = "\\1".into_pyobject(py)?.into_any();
    let two = "\\2".into_pyobject(py)?.into_any();
    let repl = one.add(&alias)?.add(&two)?;
    let kwargs = pyo3::types::PyDict::new(py);
    kwargs.set_item("count", 1)?;
    let res = re.call_method(
        "subn",
        (
            "(?im)^(\\s*unit\\s+)system(\\s*;)",
            repl,
            src,
        ),
        Some(&kwargs),
    )?;
    let parts = crate::tpu::unpack_exact(&res, 2)?;
    if !parts[1].eq(1)? {
        return Err(pyo3::exceptions::PyAssertionError::new_err(
            "System emission lacks its unit header",
        ));
    }
    Ok(parts[0].clone().unbind())
}

/// `tpu._is_ident` twin: Pascal identifier byte shape.
#[pyfunction(name = "is_ident")]
fn is_ident_twin(py: Python<'_>, bs: &Bound<PyAny>) -> PyResult<bool> {
    let n = bs.len()?;
    if n < 1 || n > 32 {
        return Ok(false);
    }
    // NOTE: `lo <= x` keeps 65 on the left (reflected-error parity).
    let lo65 = 65i32.into_pyobject(py)?.into_any();
    let lo97 = 97i32.into_pyobject(py)?.into_any();
    let lo48 = 48i32.into_pyobject(py)?.into_any();
    if !bs.get_item(0)?.eq(95)? {
        let x = bs.get_item(0)?;
        if !(lo65.le(&x)? && x.le(90)?) {
            let y = bs.get_item(0)?;
            if !(lo97.le(&y)? && y.le(122)?) {
                return Ok(false);
            }
        }
    }
    for c in bs.try_iter()? {
        let c = c?;
        if c.eq(95)? {
            continue;
        }
        if lo48.le(&c)? && c.le(57)? {
            continue;
        }
        if lo65.le(&c)? && c.le(90)? {
            continue;
        }
        if lo97.le(&c)? && c.le(122)? {
            continue;
        }
        return Ok(false);
    }
    Ok(true)
}

/// `tpu._own_name` twin: the unit's own name at header.this_unit.
#[pyfunction(name = "own_name")]
fn own_name_twin(
    py: Python<'_>,
    data: &Bound<PyAny>,
    hdr: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let o = hdr.get_item("this_unit")?;
    let o4 = o.add(4)?;
    let n = data.len()?;
    if !o4.lt(n)? {
        return Ok("".into_pyobject(py)?.into_any().unbind());
    }
    let ln = data.get_item(o.add(3)?)?;
    let start = o.add(4)?;
    let stop = o.add(4)?.add(&ln)?;
    let sl = py
        .import("builtins")?
        .getattr("slice")?
        .call1((start, stop, py.None()))?;
    Ok(data
        .get_item(sl)?
        .call_method1("decode", ("latin1",))?
        .unbind())
}

/// `tpu._standin_name` twin: fresh P<entry> name, registered lowercase.
#[pyfunction]
fn standin_name(
    py: Python<'_>,
    entry: &Bound<PyAny>,
    taken: &Bound<PyAny>,
) -> PyResult<String> {
    let builtins = py.import("builtins")?;
    let base = format!(
        "P{}",
        builtins
            .call_method1("format", (entry, ""))?
            .extract::<String>()?
    );
    let mut name = base.clone();
    let mut k: i64 = 2;
    loop {
        let probe = name.clone().into_pyobject(py)?.into_any();
        if !taken.contains(&probe.call_method0("lower")?)? {
            break;
        }
        name = format!("{base}_{k}");
        k += 1;
    }
    let obj = name.clone().into_pyobject(py)?.into_any();
    taken.call_method1("add", (obj.call_method0("lower")?,))?;
    Ok(name)
}

/// `tpu._ident` twin: DOS-safe capitalized identifier stem.
#[pyfunction]
fn ident(py: Python<'_>, name: &Bound<PyAny>) -> PyResult<Py<PyAny>> {
    let tpu = py.import("tpdecomp.tpu")?;
    let os = tpu.getattr("os")?;
    let path = os.getattr("path")?;
    let base = path.call_method1("basename", (name,))?;
    let split = path.call_method1("splitext", (base,))?;
    let first = split.get_item(0)?;
    let stem0 = tpu
        .getattr("re")?
        .call_method1("sub", ("[^A-Za-z0-9_]", "_", first))?;
    let stem = if stem0.is_truthy()? {
        stem0
    } else {
        "Unit1".into_pyobject(py)?.into_any()
    };
    let stem = if stem
        .get_item(0)?
        .call_method0("isdigit")?
        .is_truthy()?
    {
        "U".into_pyobject(py)?.into_any().add(&stem)?
    } else {
        stem
    };
    let builtins = py.import("builtins")?;
    let slice_cls = builtins.getattr("slice")?;
    let stem =
        stem.get_item(slice_cls.call1((py.None(), 8, py.None()))?)?;
    let up = stem
        .get_item(slice_cls.call1((py.None(), 1, py.None()))?)?
        .call_method0("upper")?;
    let lo = stem
        .get_item(slice_cls.call1((1, py.None(), py.None()))?)?
        .call_method0("lower")?;
    Ok(up.add(&lo)?.unbind())
}

/// Unpack one (start, entry) pair with exact errors.
fn unpack_start_entry<'py>(
    item: &Bound<'py, PyAny>,
) -> PyResult<[Bound<'py, PyAny>; 2]> {
    let parts = crate::tpu::unpack_exact(item, 2)?;
    Ok([parts[0].clone(), parts[1].clone()])
}

/// `tpu._ctx_owner` twin: (start, entry) owning an absolute offset.
#[pyfunction]
fn ctx_owner(
    py: Python<'_>,
    ctx: &Bound<PyAny>,
    absolute: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let zero = 0i32.into_pyobject(py)?.into_any();
    if absolute.lt(&zero)? || absolute.ge(ctx.getattr("end")?)? {
        return Ok(py.None());
    }
    let mut owner: Option<Bound<PyAny>> = None;
    for item in ctx.getattr("starts")?.try_iter()? {
        let item = item?;
        let parts = unpack_start_entry(&item)?;
        if parts[0].gt(absolute)? {
            break;
        }
        owner = Some(
            pyo3::types::PyTuple::new(py, [parts[0].clone(), parts[1].clone()])?
                .into_any(),
        );
    }
    match owner {
        Some(o) => Ok(o.unbind()),
        None => Ok(py.None()),
    }
}

/// `tpu._signed_target` twin: slice-relative branch target.
#[pyfunction]
fn signed_target(
    py: Python<'_>,
    raw: &Bound<PyAny>,
    base: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let op = py.import("operator")?;
    if raw.ge(32768)? {
        let wrapped = op.call_method1("sub", (raw, 65536))?;
        let negbase = op.call_method1("neg", (base,))?;
        if negbase.le(&wrapped)? && wrapped.lt(0)? {
            return Ok(wrapped.unbind());
        }
        return Ok(py.None());
    }
    if raw.ge(op.call_method1("neg", (base,))?)? {
        return Ok(raw.clone().unbind());
    }
    Ok(py.None())
}

/// `tpu._var_type_text` twin: declaration for a variable group.
#[pyfunction]
fn var_type_text(
    py: Python<'_>,
    size: &Bound<PyAny>,
    kind: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    for fixed in [
        "ShortInt",
        "Byte",
        "Char",
        "Boolean",
        "Word",
        "Integer",
        "LongInt",
        "Real",
        "Pointer",
        "file",
        "Text",
    ] {
        if kind.eq(fixed)? {
            return Ok(kind.clone().unbind());
        }
    }
    if size.eq(256)? {
        return Ok("string".into_pyobject(py)?.into_any().unbind());
    }
    let one = size.sub(1)?;
    let builtins = py.import("builtins")?;
    let num = builtins.call_method1("format", (one, ""))?;
    let open = "array[0..".into_pyobject(py)?.into_any();
    let close = "] of Byte".into_pyobject(py)?.into_any();
    Ok(open.add(&num)?.add(&close)?.unbind())
}

/// `tpu._const_value_text` twin: source spelling of a const value.
#[pyfunction]
fn const_value_text(
    py: Python<'_>,
    t: &Bound<PyAny>,
    c: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let builtins = py.import("builtins")?;
    if c.getattr("kind")?.eq("Char")? {
        let v = builtins.call_method1(
            "format",
            (c.getattr("value")?, ""),
        )?;
        return Ok("#"
            .into_pyobject(py)?
            .into_any()
            .add(&v)?
            .unbind());
    }
    if c.getattr("kind")?.eq("Boolean")? {
        let opts = pyo3::types::PyTuple::new(
            py,
            [
                "False".into_pyobject(py)?.into_any(),
                "True".into_pyobject(py)?.into_any(),
            ],
        )?;
        return Ok(opts
            .into_any()
            .get_item(c.getattr("value")?)?
            .unbind());
    }
    if c.getattr("kind")?.eq("Pointer")? {
        return Ok("nil".into_pyobject(py)?.into_any().unbind());
    }
    if !c
        .getattr("kind")?
        .call_method1("startswith", ("array[",))?
        .is_truthy()?
    {
        return Ok(builtins
            .call_method1("str", (c.getattr("value")?,))?
            .unbind());
    }
    let blob = t
        .getattr("const_blocks")?
        .get_item(c.getattr("block")?)?
        .getattr("data")?;
    let lo = c.getattr("offset")?;
    let hi = c.getattr("offset")?.add(c.getattr("size")?)?;
    let sl = builtins
        .getattr("slice")?
        .call1((lo, hi, py.None()))?;
    let parts = pyo3::types::PyList::empty(py);
    for b in blob.get_item(sl)?.try_iter()? {
        parts.append(builtins.call_method1("str", (b?,))?)?;
    }
    let joined =
        ",".into_pyobject(py)?.call_method1("join", (parts,))?;
    let op = py.import("operator")?;
    Ok(op.call_method1("mod", ("(%s)", joined))?.unbind())
}

/// `tpu._proc_ranges` twin: name -> (block, start, end) ranges.
#[pyfunction]
fn proc_ranges(
    py: Python<'_>,
    t: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let collections = py.import("collections")?;
    let builtins = py.import("builtins")?;
    let byblock = collections
        .getattr("defaultdict")?
        .call1((builtins.getattr("list")?,))?;
    for p in t.getattr("procs")?.try_iter()? {
        let p = p?;
        let e = t.getattr("entries")?.get_item(p.getattr("entry")?)?;
        if e.getattr("block")?.is_none() {
            continue;
        }
        let pair = pyo3::types::PyTuple::new(
            py,
            [e.getattr("offset")?, p.getattr("name")?],
        )?;
        byblock
            .get_item(e.getattr("block")?)?
            .call_method1("append", (pair,))?;
    }
    let ranges = pyo3::types::PyDict::new(py);
    for item in byblock.call_method0("items")?.try_iter()? {
        let item = item?;
        let kv = unpack_start_entry(&item)?;
        let blk = &kv[0];
        let lst = builtins
            .getattr("sorted")?
            .call1((kv[1].clone(),))?;
        let sl = builtins
            .getattr("slice")?
            .call1((1i32.into_pyobject(py)?, py.None(), py.None()))?;
        let mut ends: Vec<Bound<PyAny>> = Vec::new();
        for tail in lst.get_item(sl)?.try_iter()? {
            let tail = tail?;
            let oe = unpack_start_entry(&tail)?;
            ends.push(oe[0].clone());
        }
        ends.push(
            t.getattr("blocks")?
                .get_item(blk)?
                .getattr("code")?
                .len()?
                .into_pyobject(py)?
                .into_any(),
        );
        let ends_list = pyo3::types::PyList::new(py, ends)?;
        for z in builtins
            .getattr("zip")?
            .call1((lst, ends_list))?
            .try_iter()?
        {
            let z = z?;
            let parts = unpack_start_entry(&z)?;
            let off_name = unpack_start_entry(&parts[0])?;
            let triple = pyo3::types::PyTuple::new(
                py,
                [blk.clone(), off_name[0].clone(), parts[1].clone()],
            )?;
            ranges.set_item(off_name[1].clone(), triple)?;
        }
    }
    Ok(ranges.into_any().unbind())
}

/// `tpu._grouped` twin: `A, B: T` groups of same-spell fields.
#[pyfunction]
fn grouped(py: Python<'_>, spells: &Bound<PyAny>) -> PyResult<Py<PyAny>> {
    let builtins = py.import("builtins")?;
    let out = pyo3::types::PyList::empty(py);
    let mut run = pyo3::types::PyList::empty(py);
    let mut key = py.None().into_bound(py).into_any();
    for item in spells.try_iter()? {
        let item = item?;
        let parts = unpack_start_entry(&item)?;
        let name = &parts[0];
        let spell = &parts[1];
        if spell.rich_compare(&key, pyo3::pyclass::CompareOp::Ne)?.is_truthy()? {
            if run.is_truthy()? {
                let j2 = ", "
                    .into_pyobject(py)?
                    .call_method1("join", (run.clone(),))?;
                let kf = builtins.call_method1("format", (&key, ""))?;
                let line = j2
                    .add(": ".into_pyobject(py)?.into_any())?
                    .add(&kf)?;
                out.append(line)?;
            }
            key = spell.clone();
            run = pyo3::types::PyList::empty(py);
        }
        run.append(name)?;
    }
    if run.is_truthy()? {
        let j2 = ", "
            .into_pyobject(py)?
            .call_method1("join", (run.clone(),))?;
        let kf = builtins.call_method1("format", (&key, ""))?;
        let line = j2
            .add(": ".into_pyobject(py)?.into_any())?
            .add(&kf)?;
        out.append(line)?;
    }
    Ok(out.into_any().unbind())
}

/// Unpack one 4-tuple with exact errors.
fn unpack_quad<'py>(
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

/// `tpu.system_refs_for` twin: SystemRefs for a toolchain build.
#[pyfunction]
fn system_refs_for(
    py: Python<'_>,
    version: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let sysentries = py.import("tpdecomp.sysentries")?;
    let system_data = sysentries.getattr("SYSTEM_DATA")?;
    let system_entries = sysentries.getattr("SYSTEM_ENTRIES")?;
    let system_iocheck = sysentries.getattr("SYSTEM_IOCHECK")?;
    if !system_entries.contains(version)?
        || !system_data.contains(version)?
    {
        return Ok(py.None());
    }
    let by_entry = pyo3::types::PyDict::new(py);
    for item in system_entries
        .get_item(version)?
        .call_method0("items")?
        .try_iter()?
    {
        let item = item?;
        let ne = unpack_start_entry(&item)?;
        by_entry.set_item(ne[1].clone(), ne[0].clone())?;
    }
    let tpu = py.import("tpdecomp.tpu")?;
    let sysrefs_cls = tpu.getattr("SystemRefs")?;
    let builtins = py.import("builtins")?;
    let data_copy = builtins
        .call_method1("dict", (system_data.get_item(version)?,))?;
    let iocheck =
        system_iocheck.call_method1("get", (version,))?;
    Ok(sysrefs_cls
        .call1((data_copy, by_entry, iocheck, version))?
        .unbind())
}

/// `tpu._mixed_var_lines` twin: typed var lines or None.
#[pyfunction]
fn mixed_var_lines(
    py: Python<'_>,
    members: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let builtins = py.import("builtins")?;
    if !members.is_truthy()? {
        return Ok(py.None());
    }
    let lines = pyo3::types::PyList::empty(py);
    for v in members.try_iter()? {
        let v = v?;
        if !v.getattr("kind")?.is_truthy()? {
            return Ok(py.None());
        }
        let nm =
            builtins.call_method1("format", (v.getattr("name")?, ""))?;
        let kd =
            builtins.call_method1("format", (v.getattr("kind")?, ""))?;
        let line = "  "
            .into_pyobject(py)?
            .into_any()
            .add(&nm)?
            .add(": ".into_pyobject(py)?.into_any())?
            .add(&kd)?
            .add(";".into_pyobject(py)?.into_any())?;
        lines.append(line)?;
    }
    Ok(lines.into_any().unbind())
}

/// `tpu._elem_spell` twin: (spelling, bytes) for a type ref.
#[pyfunction(name = "elem_spell")]
fn elem_spell_twin(
    py: Python<'_>,
    tagval: &Bound<PyAny>,
    scope: &Bound<PyAny>,
    syslink: &Bound<PyAny>,
    ownlink: &Bound<PyAny>,
    typemap: &Bound<PyAny>,
    sizes: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let op = py.import("operator")?;
    if scope.eq(syslink)? {
        let masked = op.call_method1("and_", (tagval, 0xFF00))?;
        if masked.eq(0)? || masked.eq(0x100)? {
            let tpu = py.import("tpdecomp.tpu")?;
            let fixed = tpu.getattr("TAG_KINDS")?.call_method1(
                "get",
                (op.call_method1("and_", (tagval, 0xFF))?,),
            )?;
            if !fixed.is_none() {
                return Ok(fixed.unbind());
            }
            return Ok(py.None());
        }
    }
    if ownlink.is_none()
        || !scope.eq(ownlink)?
        || typemap.is_none()
        || !typemap.contains(tagval)?
        || !sizes.contains(typemap.get_item(tagval)?)?
    {
        return Ok(py.None());
    }
    let spell = typemap.get_item(tagval)?;
    let size = sizes.get_item(typemap.get_item(tagval)?)?;
    let out = pyo3::types::PyTuple::new(py, [spell, size])?;
    Ok(out.into_any().unbind())
}

/// `tpu._stored_uses` twin: uses entries in stored order and case.
#[pyfunction]
fn stored_uses(
    py: Python<'_>,
    data: &Bound<PyAny>,
    t: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let tpu = py.import("tpdecomp.tpu")?;
    let builtins = py.import("builtins")?;
    let full = t.getattr("hdr")?.get_item("full_hash")?;
    let base = if full.is_truthy()? {
        full
    } else {
        t.getattr("hdr")?.get_item("hashtable")?
    };
    let objs = tpu.getattr("_hash_objects")?.call1((data, base))?;
    let mut pairs: Vec<Bound<PyAny>> = Vec::new();
    for item in objs.try_iter()? {
        let item = item?;
        let q = unpack_quad(&item)?;
        if q[1].eq(0x53)? {
            pairs.push(
                pyo3::types::PyTuple::new(
                    py,
                    [q[0].clone(), q[2].clone()],
                )?
                .into_any(),
            );
        }
    }
    let refs = builtins.getattr("sorted")?.call1((
        pyo3::types::PyList::new(py, pairs)?,
    ))?;
    let nm = t.getattr("name")?;
    let nm = if nm.is_truthy()? {
        nm
    } else {
        "".into_pyobject(py)?.into_any()
    };
    let own = nm.call_method0("lower")?;
    let out = pyo3::types::PyList::empty(py);
    for r in refs.try_iter()? {
        let r = r?;
        let un = unpack_start_entry(&r)?;
        let name = &un[1];
        let nl1 = name.call_method0("lower")?;
        if nl1.eq(&own)? || nl1.eq("system")? || !name.is_truthy()? {
            continue;
        }
        let mut lowered: Vec<Bound<PyAny>> = Vec::new();
        for u in out.try_iter()? {
            lowered.push(u?.call_method0("lower")?);
        }
        let nl2 = name.call_method0("lower")?;
        let mut found = false;
        for l in &lowered {
            if nl2.eq(l)? {
                found = true;
                break;
            }
        }
        if !found {
            out.append(name)?;
        }
    }
    Ok(out.into_any().unbind())
}

/// `tpu._partition` twin: OBJ-linked entries by provenance.
#[pyfunction]
fn partition(
    py: Python<'_>,
    t: &Bound<PyAny>,
    uname: &Bound<PyAny>,
    by_entry: &Bound<PyAny>,
    standins: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let builtins = py.import("builtins")?;
    if t.getattr("version")?.ne("7.0")? {
        return Ok(pyo3::types::PySet::empty(py)?.into_any().unbind());
    }
    let multi = pyo3::types::PySet::empty(py)?;
    for b in t.getattr("blocks")?.try_iter()? {
        let b = b?;
        let index = b.getattr("index")?;
        let offs = pyo3::types::PySet::empty(py)?;
        for e in t.getattr("entries")?.try_iter()? {
            let e = e?;
            if e.getattr("block")?.eq(&index)? {
                offs.add(e.getattr("offset")?)?;
            }
        }
        if offs.len() > 1 {
            multi.add(index)?;
        }
    }
    for e in t.getattr("entries")?.try_iter()? {
        let e = e?;
        if !multi.contains(e.getattr("block")?)? {
            continue;
        }
        let proc = by_entry.call_method1("get", (e.getattr("index")?,))?;
        if !proc.is_none() && !proc.getattr("external")?.is_truthy()? {
            let f0 = builtins.call_method1("format", (uname, ""))?;
            let f1 = builtins.call_method1(
                "format",
                (e.getattr("index")?, ""),
            )?;
            let f2 = builtins.call_method1(
                "format",
                (proc.getattr("name")?, ""),
            )?;
            let msg = "unit "
                .into_pyobject(py)?
                .into_any()
                .add(&f0)?
                .add(": entry ".into_pyobject(py)?.into_any())?
                .add(&f1)?
                .add(" (".into_pyobject(py)?.into_any())?
                .add(&f2)?
                .add(") is not external but shares a block"
                    .into_pyobject(py)?
                    .into_any())?;
            return Err(pyo3::exceptions::PyValueError::new_err(
                msg.extract::<String>()?,
            ));
        }
    }
    let entries = t.getattr("entries")?;
    if entries.is_truthy()?
        && multi.contains(entries.get_item(0)?.getattr("block")?)?
    {
        let f0 = builtins.call_method1("format", (uname, ""))?;
        let msg = "unit "
            .into_pyobject(py)?
            .into_any()
            .add(&f0)?
            .add(": init shares a block"
                .into_pyobject(py)?
                .into_any())?;
        return Err(pyo3::exceptions::PyValueError::new_err(
            msg.extract::<String>()?,
        ));
    }
    let out = pyo3::types::PySet::empty(py)?;
    for p in t.getattr("procs")?.try_iter()? {
        let p = p?;
        if p.getattr("external")?.is_truthy()?
            && !t
                .call_method1("block_of", (p.clone(),))?
                .is_none()
        {
            out.add(p.getattr("entry")?)?;
        }
    }
    let mut extra: Vec<Bound<PyAny>> = Vec::new();
    for e in t.getattr("entries")?.try_iter()? {
        let e = e?;
        if standins.contains(e.getattr("index")?)?
            && multi.contains(e.getattr("block")?)?
        {
            // NOTE: `e.index` read once per `in` plus once for
            // the element, exactly like `_py`.
            extra.push(e.getattr("index")?);
        }
    }
    let op = py.import("operator")?;
    let extra_set = builtins.call_method1("set", (extra,))?;
    Ok(op.call_method1("or_", (out, extra_set))?.unbind())
}

/// `tpu._param_groups` twin: `var P1: T` param-name groups.
#[pyfunction]
#[pyo3(signature = (params, names = None))]
fn param_groups(
    py: Python<'_>,
    params: &Bound<PyAny>,
    names: Option<&Bound<PyAny>>,
) -> PyResult<Py<PyAny>> {
    let builtins = py.import("builtins")?;
    if let Some(ns) = names {
        let ln = builtins.call_method1("len", (ns,))?;
        let lp = builtins.call_method1("len", (params,))?;
        if !ln.eq(&lp)? {
            let m1 = builtins.call_method1("len", (ns,))?;
            let m2 = builtins.call_method1("len", (params,))?;
            let msg = pyo3::types::PyTuple::new(py, [m1, m2])?;
            return Err(pyo3::PyErr::from_value(
                builtins.getattr("AssertionError")?.call1((msg,))?,
            ));
        }
    }
    let groups = pyo3::types::PyList::empty(py);
    let mut run = pyo3::types::PyList::empty(py);
    let mut key = py.None().into_bound(py).into_any();
    let mut counter: i64 = 0;
    for param in params.try_iter()? {
        let param = param?;
        counter += 1;
        let now = pyo3::types::PyTuple::new(
            py,
            [param.getattr("passing")?, param.getattr("kind")?],
        )?
        .into_any();
        if now.ne(&key)? {
            if run.is_truthy()? {
                let pair = unpack_start_entry(&key)?;
                let passing = &pair[0];
                let kind = &pair[1];
                let head = if passing.eq("var")? {
                    "var ".into_pyobject(py)?.into_any()
                } else if passing.eq("const")? {
                    "const ".into_pyobject(py)?.into_any()
                } else {
                    "".into_pyobject(py)?.into_any()
                };
                let joined = ", "
                    .into_pyobject(py)?
                    .call_method1("join", (run.clone(),))?;
                if kind.is_truthy()? {
                    let kf =
                        builtins.call_method1("format", (kind, ""))?;
                    groups.append(
                        head.add(&joined)?
                            .add(": ".into_pyobject(py)?.into_any())?
                            .add(&kf)?,
                    )?;
                } else {
                    groups.append(head.add(&joined)?)?;
                }
            }
            key = now;
            run = pyo3::types::PyList::empty(py);
        }
        if let Some(ns) = names {
            let k = (counter - 1).into_pyobject(py)?;
            run.append(ns.get_item(&k)?)?;
        } else {
            run.append(
                format!("P{counter}").into_pyobject(py)?.into_any(),
            )?;
        }
    }
    if run.is_truthy()? {
        let pair = unpack_start_entry(&key)?;
        let passing = &pair[0];
        let kind = &pair[1];
        let head = if passing.eq("var")? {
            "var ".into_pyobject(py)?.into_any()
        } else if passing.eq("const")? {
            "const ".into_pyobject(py)?.into_any()
        } else {
            "".into_pyobject(py)?.into_any()
        };
        let joined =
            ", ".into_pyobject(py)?.call_method1("join", (run.clone(),))?;
        if kind.is_truthy()? {
            let kf = builtins.call_method1("format", (kind, ""))?;
            groups.append(
                head.add(&joined)?
                    .add(": ".into_pyobject(py)?.into_any())?
                    .add(&kf)?,
            )?;
        } else {
            groups.append(head.add(&joined)?)?;
        }
    }
    Ok(groups.into_any().unbind())
}

/// Bind (version="7.0") exactly.
fn bind_system_tpu_candidate<'py>(
    py: Python<'py>,
    args: &Bound<'py, PyAny>,
    kwargs: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyAny>> {
    let pargs: Vec<Bound<PyAny>> = args.try_iter()?.collect::<PyResult<_>>()?;
    if pargs.len() > 1 {
        return Err(pyo3::exceptions::PyTypeError::new_err(format!(
            "_system_tpu_candidate() takes from 0 to 1 positional arguments but {} were given",
            pargs.len()
        )));
    }
    let mut version: Option<Bound<PyAny>> = pargs.into_iter().next();
    if let Some(kw) = kwargs {
        for item in kw.call_method0("items")?.try_iter()? {
            let item = item?;
            let kv = unpack_start_entry(&item)?;
            let ks: String = kv[0].extract().map_err(|_| {
                pyo3::exceptions::PyTypeError::new_err(
                    "keywords must be strings",
                )
            })?;
            if ks != "version" {
                return Err(pyo3::exceptions::PyTypeError::new_err(
                    format!(
                        "_system_tpu_candidate() got an unexpected keyword argument '{ks}'"
                    ),
                ));
            }
            if version.is_some() {
                return Err(pyo3::exceptions::PyTypeError::new_err(
                    "_system_tpu_candidate() got multiple values for argument 'version'",
                ));
            }
            version = Some(kv[1].clone());
        }
    }
    match version {
        Some(v) => Ok(v),
        None => Ok("7.0".into_pyobject(py)?.into_any()),
    }
}

/// `tpu._system_tpu_candidate` twin: first bundled System unit.
#[pyfunction]
#[pyo3(signature = (*args, **kwargs))]
fn system_tpu_candidate(
    py: Python<'_>,
    args: &Bound<PyAny>,
    kwargs: Option<&Bound<PyAny>>,
) -> PyResult<Py<PyAny>> {
    let version = bind_system_tpu_candidate(py, args, kwargs)?;
    let version = &version;
    let tpu = py.import("tpdecomp.tpu")?;
    let op = py.import("operator")?;
    let dirs = pyo3::types::PyDict::new(py);
    dirs.set_item(
        "7.0",
        pyo3::types::PyTuple::new(
            py,
            [
                "TP70_DIR".into_pyobject(py)?.into_any(),
                "tp70".into_pyobject(py)?.into_any(),
            ],
        )?,
    )?;
    dirs.set_item(
        "7.01",
        pyo3::types::PyTuple::new(
            py,
            [
                "TP701_DIR".into_pyobject(py)?.into_any(),
                "tp701".into_pyobject(py)?.into_any(),
            ],
        )?,
    )?;
    if !dirs.contains(version)? {
        return Ok(py.None());
    }
    let pair = unpack_start_entry(&dirs.as_any().get_item(version)?)?;
    let env = &pair[0];
    let sub = &pair[1];
    let os = tpu.getattr("os")?;
    let path_cls = tpu.getattr("Path")?;
    let file = tpu.getattr("__file__")?;
    let project_tools = op.call_method1(
        "truediv",
        (
            op.call_method1(
                "truediv",
                (
                    path_cls
                        .call1((file,))?
                        .call_method0("resolve")?
                        .getattr("parent")?
                        .getattr("parent")?,
                    "tools",
                ),
            )?,
            sub,
        ),
    )?;
    let environ = os.getattr("environ")?;
    let roots = if environ.call_method1("get", (env,))?.is_truthy()? {
        let one = pyo3::types::PyList::empty(py);
        one.append(path_cls.call1((environ.get_item(env)?,))?)?;
        let two = pyo3::types::PyList::empty(py);
        two.append(project_tools)?;
        one.add(two)?
    } else {
        let two = pyo3::types::PyList::empty(py);
        two.append(project_tools)?;
        let one = pyo3::types::PyList::empty(py);
        one.add(two)?
    };
    for root in roots.try_iter()? {
        let root = root?;
        let units = op.call_method1("truediv", (&root, "units"))?;
        let units_up = op.call_method1("truediv", (&root, "UNITS"))?;
        let parent_units = op.call_method1(
            "truediv",
            (root.getattr("parent")?, "UNITS"),
        )?;
        for directory in [units, units_up, parent_units] {
            let found: PyResult<Option<Bound<PyAny>>> = (|| {
                for candidate in
                    directory.call_method0("iterdir")?.try_iter()?
                {
                    let candidate = candidate?;
                    if candidate
                        .getattr("name")?
                        .call_method0("lower")?
                        .eq("system.tpu")?
                    {
                        return Ok(Some(candidate));
                    }
                }
                Ok(None)
            })();
            let path = match found {
                Ok(p) => p,
                Err(e)
                    if e.is_instance_of::<pyo3::exceptions::PyOSError>(
                        py,
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };
            let path = match path {
                Some(p) => p,
                None => continue,
            };
            let unit = match (|| {
                tpu.getattr("parse_tpu")?.call1((
                    path.call_method0("read_bytes")?,
                ))
            })() {
                Ok(u) => u,
                Err(e) => {
                    if e.is_instance_of::<pyo3::exceptions::PyOSError>(py)
                        || e.is_instance_of::<pyo3::exceptions::PyValueError>(
                            py,
                        )
                        || e.value(py).is_instance(
                            &tpu.getattr("struct")?.getattr("error")?,
                        )?
                    {
                        continue;
                    }
                    return Err(e);
                }
            };
            if unit.getattr("version")?.eq("7.0")?
                && unit
                    .getattr("name")?
                    .call_method0("lower")?
                    .eq("system")?
            {
                let out =
                    pyo3::types::PyTuple::new(py, [path, unit])?;
                return Ok(out.into_any().unbind());
            }
        }
        let tpl = op.call_method1("truediv", (&root, "TURBO.TPL"))?;
        let tpl_up = op.call_method1(
            "truediv",
            (root.getattr("parent")?, "TURBO.TPL"),
        )?;
        for path in [tpl, tpl_up] {
            let unit = match (|| {
                tpu.getattr("parse_tpu")?.call1((
                    path.call_method0("read_bytes")?,
                ))
            })() {
                Ok(u) => u,
                Err(e) => {
                    if e.is_instance_of::<pyo3::exceptions::PyOSError>(py)
                        || e.is_instance_of::<pyo3::exceptions::PyValueError>(
                            py,
                        )
                        || e.value(py).is_instance(
                            &tpu.getattr("struct")?.getattr("error")?,
                        )?
                    {
                        continue;
                    }
                    return Err(e);
                }
            };
            if unit.getattr("version")?.eq("7.0")?
                && unit
                    .getattr("name")?
                    .call_method0("lower")?
                    .eq("system")?
            {
                let out =
                    pyo3::types::PyTuple::new(py, [path, unit])?;
                return Ok(out.into_any().unbind());
            }
        }
    }
    Ok(py.None())
}

/// `tpu._const_text` twin: Pascal literal for a value param.
#[pyfunction]
fn const_text(
    py: Python<'_>,
    t: &Bound<PyAny>,
    entry: &Bound<PyAny>,
    is_system: &Bound<PyAny>,
    value: &Bound<PyAny>,
    sysrefs: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let kind: Bound<PyAny>;
    if is_system.is_truthy()? {
        let arity = py
            .import("tpdecomp.sysentries")?
            .getattr("SYSTEM_ARITY")?;
        let shape = arity.call_method1(
            "get",
            (
                sysrefs.getattr("version")?,
                pyo3::types::PyDict::new(py),
            ),
        )?;
        let shape = shape.call_method1(
            "get",
            (entry, pyo3::types::PyList::empty(py)),
        )?;
        let builtins = py.import("builtins")?;
        if shape.len()? != 1
            || !shape.get_item(0)?.get_item(0)?.eq("value")?
        {
            return Ok(py.None());
        }
        kind = shape.get_item(0)?.get_item(1)?;
        let _ = &builtins;
    } else {
        let proc = t
            .call_method1("proc_by_entry", ())?
            .call_method1("get", (entry,))?;
        if proc.is_none() {
            return Ok(py.None());
        }
        if proc.getattr("sig")?.is_none() {
            return Ok(py.None());
        }
        let builtins = py.import("builtins")?;
        if builtins
            .call_method1("len", (proc.getattr("sig")?.getattr("params")?,))?
            .ne(1)?
        {
            return Ok(py.None());
        }
        let param = proc
            .getattr("sig")?
            .getattr("params")?
            .get_item(0)?;
        if param.getattr("passing")?.ne("value")? {
            return Ok(py.None());
        }
        kind = param.getattr("kind")?;
        let _ = &builtins;
    }
    if kind.eq("Boolean")? {
        if value.eq(0)? {
            return Ok("False".into_pyobject(py)?.into_any().unbind());
        }
        if value.eq(1)? {
            return Ok("True".into_pyobject(py)?.into_any().unbind());
        }
        return Ok(py.None());
    }
    if kind.eq("Char")? {
        let lo = 0i32.into_pyobject(py)?.into_any();
        if lo.le(value)? && value.le(255)? {
            let builtins = py.import("builtins")?;
            let v = builtins.call_method1("format", (value, ""))?;
            return Ok("#"
                .into_pyobject(py)?
                .into_any()
                .add(&v)?
                .unbind());
        }
        return Ok(py.None());
    }
    let ranges = pyo3::types::PyDict::new(py);
    for (k, (lo, hi)) in [
        ("Byte", (0i32, 255i32)),
        ("ShortInt", (-128i32, 127i32)),
        ("Word", (0i32, 65535i32)),
        ("Integer", (-32768i32, 32767i32)),
    ] {
        ranges.set_item(
            k,
            pyo3::types::PyTuple::new(
                py,
                [
                    lo.into_pyobject(py)?.into_any(),
                    hi.into_pyobject(py)?.into_any(),
                ],
            )?,
        )?;
    }
    if ranges.contains(&kind)? {
        let blo = ranges.as_any().get_item(&kind)?.get_item(0)?;
        let bhi = ranges.as_any().get_item(&kind)?.get_item(1)?;
        if blo.le(value)? && value.le(&bhi)? {
            let builtins = py.import("builtins")?;
            return Ok(builtins
                .call_method1("str", (value,))?
                .unbind());
        }
    }
    Ok(py.None())
}

/// `tpu._sibling_tpus` twin: parsed sibling TPUs plus skips.
#[pyfunction]
fn sibling_tpus(
    py: Python<'_>,
    path: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let tpu = py.import("tpdecomp.tpu")?;
    let builtins = py.import("builtins")?;
    let os = tpu.getattr("os")?;
    let ospath = os.getattr("path")?;
    let sibs = pyo3::types::PyDict::new(py);
    let skipped = pyo3::types::PyList::empty(py);
    let (here, names) = match (|| -> PyResult<(Bound<PyAny>, Bound<PyAny>)> {
        let here = ospath.call_method1(
            "dirname",
            (ospath.call_method1("abspath", (path,))?,),
        )?;
        let names = builtins.call_method1(
            "sorted",
            (os.call_method1("listdir", (&here,))?,),
        )?;
        Ok((here, names))
    })() {
        Ok(v) => v,
        Err(e)
            if e.is_instance_of::<pyo3::exceptions::PyOSError>(py) =>
        {
            let out = pyo3::types::PyTuple::new(
                py,
                [sibs.into_any(), skipped.into_any()],
            )?;
            return Ok(out.into_any().unbind());
        }
        Err(e) => return Err(e),
    };
    let own = ospath.call_method1("abspath", (path,))?;
    for fn_ in names.try_iter()? {
        let fn_ = fn_?;
        if !fn_
            .call_method0("lower")?
            .call_method1("endswith", (".tpu",))?
            .is_truthy()?
        {
            continue;
        }
        let full = ospath.call_method1("join", (&here, &fn_))?;
        if ospath.call_method1("abspath", (&full,))?.eq(&own)? {
            continue;
        }
        let opened = builtins.call_method1("open", (&full, "rb"))?;
        let fh = match opened.call_method0("__enter__") {
            Ok(f) => f,
            // NOTE: `__enter__` failure skips `__exit__` (no context
            // was entered) and lands in the `except` below.
            Err(e) => {
                if e.is_instance_of::<pyo3::exceptions::PyException>(py) {
                    let msg = builtins.call_method1("str", (e.value(py),))?;
                    skipped.append(pyo3::types::PyTuple::new(
                        py,
                        [fn_.clone(), msg],
                    )?)?;
                    continue;
                }
                return Err(e);
            }
        };
        let sib = match (|| -> PyResult<Bound<PyAny>> {
            let parse = tpu.getattr("parse_tpu")?;
            let data = fh.call_method0("read")?;
            Ok(parse.call1((data,))?)
        })() {
            Ok(s) => s,
            Err(e) => {
                let suppressed = opened
                    .call_method(
                        "__exit__",
                        (
                            e.get_type(py),
                            e.value(py),
                            e.traceback(py),
                        ),
                        None,
                    )?
                    .is_truthy()?;
                if suppressed {
                    return Err(pyo3::exceptions::PyUnboundLocalError::new_err(
                        "cannot access local variable 'sib' where it is not associated with a value",
                    ));
                }
                if e.is_instance_of::<pyo3::exceptions::PyException>(py) {
                    let msg = builtins.call_method1("str", (e.value(py),))?;
                    skipped.append(pyo3::types::PyTuple::new(
                        py,
                        [fn_.clone(), msg],
                    )?)?;
                    continue;
                }
                return Err(e);
            }
        };
        opened.call_method(
            "__exit__",
            (py.None(), py.None(), py.None()),
            None,
        )?;
        let nm = sib.getattr("name")?;
        let nm = if nm.is_truthy()? {
            nm
        } else {
            "".into_pyobject(py)?.into_any()
        };
        let key = nm.call_method0("lower")?;
        if !key.is_truthy()? || sibs.contains(&key)? {
            continue;
        }
        sibs.set_item(key, sib)?;
    }
    let out = pyo3::types::PyTuple::new(
        py,
        [sibs.into_any(), skipped.into_any()],
    )?;
    Ok(out.into_any().unbind())
}

/// `tpu.CkScorer.score` twin: interface checksums per vector.
#[pyfunction(name = "ckscorer_score")]
fn ckscorer_score_twin(
    py: Python<'_>,
    slf: &Bound<PyAny>,
    vecs: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let builtins = py.import("builtins")?;
    if !vecs.is_truthy()? {
        return Ok(pyo3::types::PyList::empty(py)
            .into_any()
            .unbind());
    }
    let op = py.import("operator")?;
    let ev = slf.getattr("evals")?;
    slf.setattr(
        "evals",
        op.call_method1("iadd", (ev, vecs.len()?))?,
    )?;
    let np: Bound<PyAny> = match py.import("numpy") {
        Ok(m) => m.into_any(),
        Err(e)
            if e.is_instance_of::<pyo3::exceptions::PyImportError>(py) =>
        {
            let tpu = py.import("tpdecomp.tpu")?;
            let out = pyo3::types::PyList::empty(py);
            for v in vecs.try_iter()? {
                let v = v?;
                let zipped = builtins.call_method1(
                    "zip",
                    (slf.getattr("_names")?, v),
                )?;
                let d = builtins
                    .call_method1("dict", (zipped,))?;
                out.append(
                    tpu.getattr("predict_interface_ck")?.call1((
                        slf.getattr("_data")?,
                        d,
                    ))?,
                )?;
            }
            return Ok(out.into_any().unbind());
        }
        Err(e) => return Err(e),
    };
    let nprocs = slf.getattr("_counts")?.len()?;
    let u16 = np.getattr("uint16")?;
    let nvecs = vecs.len()?;
    let shape = pyo3::types::PyTuple::new(
        py,
        [
            nvecs.into_pyobject(py)?.into_any(),
            nprocs.into_pyobject(py)?.into_any(),
        ],
    )?;
    let dtkw = pyo3::types::PyDict::new(py);
    dtkw.set_item("dtype", &u16)?;
    let mat = np.call_method("array", (vecs,), Some(&dtkw))?;
    let delta =
        np.call_method("zeros", (shape.clone(),), Some(&dtkw))?;
    for (idx, v) in slf
        .getattr("_var_of")?
        .try_iter()?
        .enumerate()
    {
        let v = v?;
        if !v.is_none() {
            let col = mat.get_item(col_key(py, v.clone())?)?;
            let add = op.call_method1(
                "mul",
                (
                    3,
                    slf.getattr("_counts")?.get_item(idx)?,
                ),
            )?;
            delta.set_item(
                col_key(py, idx.into_pyobject(py)?.into_any())?,
                op.call_method1("add", (col, add))?,
            )?;
        } else {
            let val = op.call_method1(
                "mul",
                (
                    3,
                    slf.getattr("_counts")?.get_item(idx)?,
                ),
            )?;
            delta.set_item(col_key(py, idx.into_pyobject(py)?.into_any())?, val)?;
        }
    }
    let runs =
        np.call_method("zeros", (shape,), Some(&dtkw))?;
    if nprocs > 1 {
        let axkw = pyo3::types::PyDict::new(py);
        axkw.set_item("axis", 1)?;
        let dst = cols_from(py, 1i32.into_pyobject(py)?.into_any())?;
        let cs = np.call_method(
            "cumsum",
            (delta.get_item(cols_to(py, (-1i32).into_pyobject(py)?.into_any())?)?,),
            Some(&axkw),
        )?;
        runs.set_item(dst, cs)?;
    }
    let foll = op.call_method1(
        "add",
        (
            runs,
            np.call_method(
                "array",
                (slf.getattr("_caret")?,),
                Some(&dtkw),
            )?,
        ),
    )?;
    let words = np.call_method(
        "tile",
        (
            np.call_method(
                "array",
                (slf.getattr("_words")?,),
                Some(&dtkw),
            )?,
            pyo3::types::PyTuple::new(
                py,
                [
                    nvecs.into_pyobject(py)?.into_any(),
                    1i32.into_pyobject(py)?.into_any(),
                ],
            )?,
        ),
        None,
    )?;
    for (j, slot) in slf
        .getattr("_slots")?
        .try_iter()?
        .enumerate()
    {
        let slot = slot?;
        let kk = unpack_start_entry(&slot)?;
        let ka = &kk[0];
        let kb = &kk[1];
        if kb.lt(0)? {
            words.set_item(
                col_key(py, ka.clone())?,
                foll.get_item(col_key(py, j.into_pyobject(py)?.into_any())?)?,
            )?;
        } else {
            // NOTE: `x[k] |= rhs` reads the target before the RHS.
            let ka_key = col_key(py, ka.clone())?;
            let target = words.get_item(&ka_key)?;
            let hi = op.call_method1(
                "lshift",
                (
                    op.call_method1(
                        "and_",
                        (foll.get_item(col_key(py, j.into_pyobject(py)?.into_any())?)?, 0xFF),
                    )?,
                    8,
                ),
            )?;
            words.set_item(
                ka_key,
                op.call_method1("ior", (target, hi))?,
            )?;
            let kb_key = col_key(py, kb.clone())?;
            let target = words.get_item(&kb_key)?;
            let lo = op.call_method1(
                "and_",
                (
                    op.call_method1(
                        "rshift",
                        (foll.get_item(col_key(py, j.into_pyobject(py)?.into_any())?)?, 8),
                    )?,
                    0xFF,
                ),
            )?;
            words.set_item(
                kb_key,
                op.call_method1("ior", (target, lo))?,
            )?;
        }
    }
    let h = np.call_method(
        "zeros",
        (nvecs,),
        Some(&dtkw),
    )?;
    let mut h = h;
    let ncols = words.getattr("shape")?.get_item(1)?;
    for k in builtins.call_method1("range", (ncols,))?.try_iter()? {
        let k = k?;
        let rot = op.call_method1(
            "or_",
            (
                op.call_method1("lshift", (&h, 1))?,
                op.call_method1("rshift", (&h, 15))?,
            ),
        )?;
        let wcol = words.get_item(col_key(py, k.clone())?)?;
        h = op.call_method1("add", (rot, wcol))?;
    }
    let out = pyo3::types::PyList::empty(py);
    for x in h.try_iter()? {
        out.append(builtins.call_method1("int", (x?,))?)?;
    }
    Ok(out.into_any().unbind())
}

/// `[:, idx]` get/set key through builtins slices.
fn col_key<'py>(
    py: Python<'py>,
    idx: pyo3::Bound<'py, pyo3::PyAny>,
) -> PyResult<pyo3::Bound<'py, pyo3::types::PyTuple>> {
    let builtins = py.import("builtins")?;
    pyo3::types::PyTuple::new(
        py,
        [
            builtins
                .getattr("slice")?
                .call1((py.None(), py.None(), py.None()))?,
            idx,
        ],
    )
}

/// `[:, lo:]` get/set key through builtins slices.
fn cols_from<'py>(
    py: Python<'py>,
    lo: pyo3::Bound<'py, pyo3::PyAny>,
) -> PyResult<pyo3::Bound<'py, pyo3::types::PyTuple>> {
    let builtins = py.import("builtins")?;
    pyo3::types::PyTuple::new(
        py,
        [
            builtins
                .getattr("slice")?
                .call1((py.None(), py.None(), py.None()))?,
            builtins
                .getattr("slice")?
                .call1((lo, py.None(), py.None()))?,
        ],
    )
}

/// `[:, :hi]` get/set key through builtins slices.
fn cols_to<'py>(
    py: Python<'py>,
    hi: pyo3::Bound<'py, pyo3::PyAny>,
) -> PyResult<pyo3::Bound<'py, pyo3::types::PyTuple>> {
    let builtins = py.import("builtins")?;
    pyo3::types::PyTuple::new(
        py,
        [
            builtins
                .getattr("slice")?
                .call1((py.None(), py.None(), py.None()))?,
            builtins
                .getattr("slice")?
                .call1((py.None(), hi, py.None()))?,
        ],
    )
}

/// Bind (t, items, dialect, indent, allow_286=True) exactly.
fn bind_render_items<'py>(
    py: Python<'py>,
    args: &Bound<'py, PyAny>,
    kwargs: Option<&Bound<'py, PyAny>>,
) -> PyResult<[Bound<'py, PyAny>; 5]> {
    let names = ["t", "items", "dialect", "indent", "allow_286"];
    let pargs: Vec<Bound<PyAny>> = args.try_iter()?.collect::<PyResult<_>>()?;
    if pargs.len() > 5 {
        return Err(pyo3::exceptions::PyTypeError::new_err(format!(
            "_render_items() takes from 4 to 5 positional arguments but {} were given",
            pargs.len()
        )));
    }
    let mut out: Vec<Option<Bound<PyAny>>> = vec![None; 5];
    for (pos, v) in pargs.into_iter().enumerate() {
        out[pos] = Some(v);
    }
    if let Some(kw) = kwargs {
        for item in kw.call_method0("items")?.try_iter()? {
            let item = item?;
            let kv = unpack_start_entry(&item)?;
            let ks: String = kv[0].extract().map_err(|_| {
                pyo3::exceptions::PyTypeError::new_err(
                    "keywords must be strings",
                )
            })?;
            match names.iter().position(|n| *n == ks) {
                None => {
                    return Err(pyo3::exceptions::PyTypeError::new_err(
                        format!(
                            "_render_items() got an unexpected keyword argument '{ks}'"
                        ),
                    ));
                }
                Some(pos) => {
                    if out[pos].is_some() {
                        return Err(
                            pyo3::exceptions::PyTypeError::new_err(
                                format!(
                                    "_render_items() got multiple values for argument '{ks}'"
                                ),
                            ),
                        );
                    }
                    out[pos] = Some(kv[1].clone());
                }
            }
        }
    }
    let missing: Vec<&&str> = names[..4]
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
            "_render_items() missing {} required positional argument{s}: {listed}",
            missing.len()
        )));
    }
    if out[4].is_none() {
        out[4] = Some(
            pyo3::types::PyBool::new(py, true).to_owned().into_any(),
        );
    }
    Ok([
        out[0].clone().unwrap(),
        out[1].clone().unwrap(),
        out[2].clone().unwrap(),
        out[3].clone().unwrap(),
        out[4].clone().unwrap(),
    ])
}

/// `tpu._render_items` twin: asm/inline text for body items.
#[pyfunction]
#[pyo3(signature = (*args, **kwargs))]
fn render_items(
    py: Python<'_>,
    args: &Bound<PyAny>,
    kwargs: Option<&Bound<PyAny>>,
) -> PyResult<Py<PyAny>> {
    let bound = bind_render_items(py, args, kwargs)?;
    let [t, items, dialect, indent, allow_286] = bound;
    let (t, items, dialect, indent, allow_286) =
        (&t, &items, &dialect, &indent, &allow_286);
    let _ = &t;
    let tpu = py.import("tpdecomp.tpu")?;
    let builtins = py.import("builtins")?;
    let op = py.import("operator")?;
    if !dialect.eq("asm")? {
        let out = pyo3::types::PyList::empty(py);
        let run = pyo3::types::PyList::empty(py);
        for it in items.try_iter()? {
            let it = it?;
            if it.getattr("kind")?.eq("call")? {
                if run.is_truthy()? {
                    out.call_method1(
                        "extend",
                        (tpu
                            .getattr("render_inline")?
                            .call1((&run, indent))?,),
                    )?;
                    run.call_method0("clear")?;
                }
                let tg =
                    builtins.call_method1("format", (it.getattr("target")?, ""))?;
                out.append(
                    indent
                        .clone()
                        .add(&tg)?
                        .add(";".into_pyobject(py)?.into_any())?,
                )?;
            } else if it.getattr("kind")?.eq("ncall")?
                || it.getattr("kind")?.eq("jmp")?
                || it.getattr("kind")?.eq("reljmp")?
                || it.getattr("kind")?.eq("relcall")?
            {
                if run.is_truthy()? {
                    out.call_method1(
                        "extend",
                        (tpu
                            .getattr("render_inline")?
                            .call1((&run, indent))?,),
                    )?;
                    run.call_method0("clear")?;
                }
                let kf = builtins
                    .call_method1("format", (it.getattr("kind")?, ""))?;
                let tgt = it.getattr("target")?;
                let tgt = if tgt.is_truthy()? {
                    tgt
                } else {
                    it.getattr("text")?
                };
                let tf =
                    builtins.call_method1("format", (&tgt, ""))?;
                out.append(
                    indent
                        .clone()
                        .add("{ ".into_pyobject(py)?.into_any())?
                        .add(&kf)?
                        .add(" ".into_pyobject(py)?.into_any())?
                        .add(&tf)?
                        .add(": not expressible in TP 5.5 source }"
                            .into_pyobject(py)?
                            .into_any())?,
                )?;
            } else if it.getattr("kind")?.eq("far")? {
                if run.is_truthy()? {
                    out.call_method1(
                        "extend",
                        (tpu
                            .getattr("render_inline")?
                            .call1((&run, indent))?,),
                    )?;
                    run.call_method0("clear")?;
                }
                let tg = builtins.call_method1(
                    "format",
                    (it.getattr("target")?, ""),
                )?;
                out.append(
                    indent
                        .clone()
                        .add("{ call far "
                            .into_pyobject(py)?
                            .into_any())?
                        .add(&tg)?
                        .add(": not expressible in TP 5.5 source }"
                            .into_pyobject(py)?
                            .into_any())?,
                )?;
            } else {
                run.append(it.getattr("insn")?)?;
            }
        }
        if run.is_truthy()? {
            out.call_method1(
                "extend",
                (tpu.getattr("render_inline")?.call1((&run, indent))?,),
            )?;
            run.call_method0("clear")?;
        }
        return Ok(out.into_any().unbind());
    }
    let addrs = pyo3::types::PySet::empty(py)?;
    for it in items.try_iter()? {
        let it = it?;
        if it.getattr("insn")?.is_truthy()? {
            addrs.add(it.getattr("insn")?.getattr("addr")?)?;
        }
    }
    let labels = pyo3::types::PyDict::new(py);
    for it in items.try_iter()? {
        let it = it?;
        if it.getattr("insn")?.is_truthy()?
            && it.getattr("kind")?.eq("insn")?
            && addrs.contains(it.getattr("insn")?.getattr("branch_target")?)?
        {
            let bt = it.getattr("insn")?.getattr("branch_target")?;
            labels.set_item(
                bt.clone(),
                "@L".into_pyobject(py)?.into_any().add(
                    builtins.call_method1(
                        "format",
                        (
                            it.getattr("insn")?
                                .getattr("branch_target")?,
                            "04X",
                        ),
                    )?,
                )?,
            )?;
        }
    }
    if !items.is_truthy()? {
        return Ok(pyo3::types::PyList::empty(py)
            .into_any()
            .unbind());
    }
    let out = pyo3::types::PyList::empty(py);
    out.append(
        indent
            .clone()
            .add("asm".into_pyobject(py)?.into_any())?,
    )?;
    for it in items.try_iter()? {
        let it = it?;
        if !it.getattr("insn")?.is_none()
            && labels.contains(it.getattr("insn")?.getattr("addr")?)?
        {
            let lab = labels.as_any().get_item(
                it.getattr("insn")?.getattr("addr")?,
            )?;
            out.append(
                indent
                    .clone()
                    .add(" ".into_pyobject(py)?.into_any())?
                    .add(builtins.call_method1("format", (&lab, ""))?)?
                    .add(":".into_pyobject(py)?.into_any())?,
            )?;
        }
        if it.getattr("kind")?.eq("call")? {
            let tg =
                builtins.call_method1("format", (it.getattr("target")?, ""))?;
            out.append(
                indent
                    .clone()
                    .add("  call ".into_pyobject(py)?.into_any())?
                    .add(&tg)?,
            )?;
            continue;
        }
        if it.getattr("kind")?.eq("ncall")? {
            let tg =
                builtins.call_method1("format", (it.getattr("target")?, ""))?;
            out.append(
                indent
                    .clone()
                    .add("  call near ptr ".into_pyobject(py)?.into_any())?
                    .add(&tg)?,
            )?;
            continue;
        }
        if it.getattr("kind")?.eq("jmp")? {
            let tg =
                builtins.call_method1("format", (it.getattr("target")?, ""))?;
            out.append(
                indent
                    .clone()
                    .add("  jmp near ptr ".into_pyobject(py)?.into_any())?
                    .add(&tg)?,
            )?;
            continue;
        }
        if it.getattr("kind")?.eq("reljmp")? {
            let tx =
                builtins.call_method1("format", (it.getattr("text")?, ""))?;
            out.append(
                indent
                    .clone()
                    .add("  jmp ".into_pyobject(py)?.into_any())?
                    .add(&tx)?,
            )?;
            continue;
        }
        if it.getattr("kind")?.eq("relcall")? {
            let tx =
                builtins.call_method1("format", (it.getattr("text")?, ""))?;
            out.append(
                indent
                    .clone()
                    .add("  call ".into_pyobject(py)?.into_any())?
                    .add(&tx)?,
            )?;
            continue;
        }
        if it.getattr("kind")?.eq("far")? {
            let tg =
                builtins.call_method1("format", (it.getattr("target")?, ""))?;
            out.append(
                indent
                    .clone()
                    .add("  { call far ".into_pyobject(py)?.into_any())?
                    .add(&tg)?
                    .add(": not assemblable as-is }"
                        .into_pyobject(py)?
                        .into_any())?,
            )?;
            continue;
        }
        let insn = it.getattr("insn")?;
        let unnameable = !insn.is_none()
            && {
                let bt0 = insn.getattr("branch_target")?;
                (!bt0.is_none()
                    && !labels
                        .contains(&insn.getattr("branch_target")?)?)
                    || (insn.getattr("branch_target")?.is_none()
                    && tpu
                        .getattr("is_branch_bytes")?
                        .call1((insn.getattr("raw")?,))?
                        .is_truthy()?
                    && !tpu
                        .getattr("re")?
                        .call_method1(
                            "search",
                            (
                                "0x[0-9a-fA-F]+\\s*$",
                                insn.getattr("op_str")?,
                            ),
                        )?
                        .is_none())
        };
        if unnameable {
            let mut parts: Vec<Bound<PyAny>> = Vec::new();
            for b in insn.getattr("raw")?.try_iter()? {
                parts.push(op.call_method1("mod", ("$%02X", b?))?);
            }
            let raw = ", "
                .into_pyobject(py)?
                .call_method1(
                    "join",
                    (pyo3::types::PyList::new(py, parts)?,),
                )?;
            let bt = insn.getattr("branch_target")?;
            let why = if !bt.is_none() {
                let fm = builtins.call_method1(
                    "format",
                    (insn.getattr("mnemonic")?, ""),
                )?;
                let fb =
                    builtins.call_method1("format", (&bt, "04X"))?;
                fm.add(" ".into_pyobject(py)?.into_any())?
                    .add(&fb)?
                    .add("h: target outside reconstructed block"
                        .into_pyobject(py)?
                        .into_any())?
            } else {
                let fm = builtins.call_method1(
                    "format",
                    (insn.getattr("mnemonic")?, ""),
                )?;
                let fo = builtins.call_method1(
                    "format",
                    (insn.getattr("op_str")?, ""),
                )?;
                fm.add(" ".into_pyobject(py)?.into_any())?
                    .add(&fo)?
                    .add(": unspellable branch encoding"
                        .into_pyobject(py)?
                        .into_any())?
            };
            out.append(
                indent
                    .clone()
                    .add("  db ".into_pyobject(py)?.into_any())?
                    .add(&raw)?
                    .add(" { ".into_pyobject(py)?.into_any())?
                    .add(&why)?
                    .add(" }".into_pyobject(py)?.into_any())?,
            )?;
            continue;
        }
        if !allow_286.is_truthy()?
            && !insn.is_none()
            && tpu
                .getattr("is_286_only_encoding")?
                .call1((insn.getattr("raw")?,))?
                .is_truthy()?
        {
            let mut parts: Vec<Bound<PyAny>> = Vec::new();
            for b in insn.getattr("raw")?.try_iter()? {
                parts.push(op.call_method1("mod", ("$%02X", b?))?);
            }
            let raw = ", "
                .into_pyobject(py)?
                .call_method1(
                    "join",
                    (pyo3::types::PyList::new(py, parts)?,),
                )?;
            let fm = builtins
                .call_method1("format", (insn.getattr("mnemonic")?, ""))?;
            let fo = builtins
                .call_method1("format", (insn.getattr("op_str")?, ""))?;
            out.append(
                indent
                    .clone()
                    .add("  db ".into_pyobject(py)?.into_any())?
                    .add(&raw)?
                    .add(" ".into_pyobject(py)?.into_any())?
                    .add("{ ".into_pyobject(py)?.into_any())?
                    .add(&fm)?
                    .add(" ".into_pyobject(py)?.into_any())?
                    .add(&fo)?
                    .add(": 286-only, unit is not $G+ }"
                        .into_pyobject(py)?
                        .into_any())?,
            )?;
            continue;
        }
        let tail = tpu.getattr("basm")?.call1((
            it.getattr("insn")?,
            &labels,
            py.None(),
        ))?;
        out.append(
            indent
                .clone()
                .add("  ".into_pyobject(py)?.into_any())?
                .add(&tail)?,
        )?;
    }
    out.append(
        indent
            .clone()
            .add("end;".into_pyobject(py)?.into_any())?,
    )?;
    Ok(out.into_any().unbind())
}

/// `tpu._callee_arity` twin: [(passing, words)] per arg, else None.
#[pyfunction]
fn callee_arity(
    py: Python<'_>,
    t: &Bound<PyAny>,
    entry: &Bound<PyAny>,
    names: &Bound<PyAny>,
    sysrefs: &Bound<PyAny>,
    unit_is_system: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let tpu = py.import("tpdecomp.tpu")?;
    if unit_is_system.is_truthy()? {
        let arity = py
            .import("tpdecomp.sysentries")?
            .getattr("SYSTEM_ARITY")?;
        let shape = arity.call_method1(
            "get",
            (
                sysrefs.getattr("version")?,
                pyo3::types::PyDict::new(py),
            ),
        )?;
        let shape = shape.call_method1("get", (entry,))?;
        if shape.is_none() {
            return Ok(py.None());
        }
        let out = pyo3::types::PyList::empty(py);
        for item in shape.try_iter()? {
            let item = item?;
            let pair = unpack_start_entry(&item)?;
            let passing = &pair[0];
            let kind = &pair[1];
            if passing.eq("var")? {
                out.append(pyo3::types::PyTuple::new(
                    py,
                    [
                        "var".into_pyobject(py)?.into_any(),
                        2i32.into_pyobject(py)?.into_any(),
                    ],
                )?)?;
            } else if passing.eq("value")?
                && tpu
                    .getattr("_KIND_WORDS")?
                    .call_method1("get", (kind, 9))?
                    .le(1)?
            {
                out.append(pyo3::types::PyTuple::new(
                    py,
                    [
                        "value".into_pyobject(py)?.into_any(),
                        1i32.into_pyobject(py)?.into_any(),
                    ],
                )?)?;
            } else {
                return Ok(py.None());
            }
        }
        return Ok(out.into_any().unbind());
    }
    let by_entry = t.call_method0("proc_by_entry")?;
    if by_entry.contains(entry)? {
        let proc = by_entry.get_item(entry)?;
        if proc.getattr("sig")?.is_none() {
            if proc.getattr("num_args")?.eq(0)? {
                return Ok(pyo3::types::PyList::empty(py)
                    .into_any()
                    .unbind());
            }
            return Ok(py.None());
        }
        let out = pyo3::types::PyList::empty(py);
        for param in proc.getattr("sig")?.getattr("params")?.try_iter()? {
            let param = param?;
            let words = tpu
                .getattr("_KIND_WORDS")?
                .call_method1("get", (param.getattr("kind")?, 9))?;
            if param.getattr("passing")?.eq("var")? {
                out.append(pyo3::types::PyTuple::new(
                    py,
                    [
                        "var".into_pyobject(py)?.into_any(),
                        2i32.into_pyobject(py)?.into_any(),
                    ],
                )?)?;
            } else if param.getattr("passing")?.eq("value")? && words.le(1)? {
                out.append(pyo3::types::PyTuple::new(
                    py,
                    [
                        "value".into_pyobject(py)?.into_any(),
                        1i32.into_pyobject(py)?.into_any(),
                    ],
                )?)?;
            } else {
                return Ok(py.None());
            }
        }
        return Ok(out.into_any().unbind());
    }
    if names.contains(entry)? {
        return Ok(pyo3::types::PyList::empty(py)
            .into_any()
            .unbind());
    }
    Ok(py.None())
}

/// `tpu._stub_dangling_standins` twin: asm bodies for standins.
#[pyfunction]
fn stub_dangling_standins(
    py: Python<'_>,
    t: &Bound<PyAny>,
    out: &Bound<PyAny>,
    standins: &Bound<PyAny>,
    at: &Bound<PyAny>,
) -> PyResult<()> {
    let tpu = py.import("tpdecomp.tpu")?;
    let builtins = py.import("builtins")?;
    let op = py.import("operator")?;
    if !standins.is_truthy()? {
        return Ok(());
    }
    let text =
        "\n".into_pyobject(py)?.call_method1("join", (out,))?;
    let re = tpu.getattr("re")?;
    let dotall = pyo3::types::PyDict::new(py);
    dotall.set_item("flags", re.getattr("S")?)?;
    let code = re.call_method(
        "sub",
        ("\\{.*?\\}", "", &text),
        Some(&dotall),
    )?;
    let dotall = pyo3::types::PyDict::new(py);
    dotall.set_item("flags", re.getattr("S")?)?;
    let code = re.call_method(
        "sub",
        ("\\(\\*.*?\\*\\)", "", &code),
        Some(&dotall),
    )?;
    let code = re.call_method1(
        "sub",
        ("'(?:''|[^'])*'", "", &code),
    )?;
    let mut missing: Vec<Bound<PyAny>> = Vec::new();
    for item in builtins
        .getattr("sorted")?
        .call1((standins.call_method0("items")?,))?
        .try_iter()?
    {
        let item = item?;
        let pair = unpack_start_entry(&item)?;
        let e = &pair[0];
        let nm = &pair[1];
        let pat1 = op.call_method1(
            "mod",
            (
                "\\b%s\\b",
                re.call_method1("escape", (nm,))?,
            ),
        )?;
        if !re
            .call_method1("search", (pat1, &code))?
            .is_truthy()?
        {
            continue;
        }
        let pat2 = op.call_method1(
            "mod",
            (
                "(?im)^(procedure|function)\\s+%s\\b",
                re.call_method1("escape", (nm,))?,
            ),
        )?;
        if re
            .call_method1("search", (pat2, &code))?
            .is_truthy()?
        {
            continue;
        }
        missing.push(e.clone());
    }
    if missing.is_empty() {
        return Ok(());
    }
    let by_block = pyo3::types::PyDict::new(py);
    for e in t.getattr("entries")?.try_iter()? {
        let e = e?;
        if !e.getattr("block")?.is_none() {
            by_block
                .call_method1(
                    "setdefault",
                    (
                        e.getattr("block")?,
                        pyo3::types::PyList::empty(py),
                    ),
                )?
                .call_method1("append", (e.getattr("offset")?,))?;
        }
    }
    for offs in by_block.call_method0("values")?.try_iter()? {
        offs?.call_method0("sort")?;
    }
    let by_index = pyo3::types::PyDict::new(py);
    for e in t.getattr("entries")?.try_iter()? {
        let e = e?;
        by_index.set_item(e.getattr("index")?, e)?;
    }
    let stub = pyo3::types::PyList::empty(py);
    for entry in missing {
        let ent = by_index.as_any().get_item(&entry)?;
        let block = t.getattr("blocks")?.get_item(ent.getattr("block")?)?;
        let offs = by_block.as_any().get_item(ent.getattr("block")?)?;
        let start = ent.getattr("offset")?;
        let mut following: Vec<Bound<PyAny>> = Vec::new();
        for o in offs.try_iter()? {
            let o = o?;
            if o.gt(&start)? {
                following.push(o);
            }
        }
        let end = if following.is_empty() {
            block.getattr("code")?.len()?.into_pyobject(py)?.into_any()
        } else {
            builtins.call_method1(
                "min",
                (pyo3::types::PyList::new(py, following)?,),
            )?
        };
        let raw = builtins.call_method1(
            "bytes",
            (block.getattr("code")?.get_item(
                builtins.getattr("slice")?.call1((
                    &start,
                    &end,
                    py.None(),
                ))?,
            )?,),
        )?;
        let mut nfix: i64 = 0;
        for r in block.getattr("relocs")?.try_iter()? {
            let r = r?;
            let ro = r.getattr("offset")?;
            if start.le(&ro)? && ro.lt(&end)? {
                nfix += 1;
            }
        }
        let f_entry = builtins.call_method1("format", (&entry, ""))?;
        let f_len = builtins.call_method1(
            "format",
            (raw.len()?.into_pyobject(py)?, ""),
        )?;
        let f_nfix = builtins.call_method1(
            "format",
            (nfix.into_pyobject(py)?, ""),
        )?;
        stub.append(
            "{ standin entry "
                .into_pyobject(py)?
                .into_any()
                .add(&f_entry)?
                .add(": ".into_pyobject(py)?.into_any())?
                .add(&f_len)?
                .add(" bytes, ".into_pyobject(py)?.into_any())?
                .add(&f_nfix)?
                .add(" fixups shown raw }"
                    .into_pyobject(py)?
                    .into_any())?,
        )?;
        let nm = builtins.call_method1(
            "format",
            (standins.get_item(&entry)?, ""),
        )?;
        stub.append(
            "procedure "
                .into_pyobject(py)?
                .into_any()
                .add(&nm)?
                .add("; assembler;".into_pyobject(py)?.into_any())?,
        )?;
        stub.append("asm")?;
        if raw.is_truthy()? {
            let mut line = "  db".into_pyobject(py)?.into_any();
            for b in raw.try_iter()? {
                let b = b?;
                let sep = if line
                    .call_method1("endswith", ("db",))?
                    .is_truthy()?
                {
                    " "
                } else {
                    ", "
                };
                let addition = sep
                    .into_pyobject(py)?
                    .into_any()
                    .add(op.call_method1("mod", ("$%02X", &b))?)?;
                let llen: usize = line.len()?;
                let alen: usize = addition.len()?;
                if llen + alen > 78 {
                    stub.append(line)?;
                    line = op.call_method1(
                        "mod",
                        (
                            "  db $%02X"
                                .into_pyobject(py)?
                                .into_any(),
                            &b,
                        ),
                    )?;
                } else {
                    line = line.add(&addition)?;
                }
            }
            stub.append(line)?;
        } else {
            stub.append("  ret  { empty entry range }")?;
        }
        stub.append("end;")?;
    }
    out.set_item(
        builtins
            .getattr("slice")?
            .call1((at, at, py.None()))?,
        stub,
    )?;
    Ok(())
}

/// `tpu.SystemSymbols.__bool__` twin: nonempty offsets.
#[pyfunction]
fn systemsymbols_bool(_py: Python<'_>, slf: &Bound<PyAny>) -> PyResult<bool> {
    Ok(slf.getattr("offsets")?.is_truthy()?)
}

/// `tpu.system_public_offsets` twin: bundled System publics.
#[pyfunction]
fn system_public_offsets(py: Python<'_>) -> PyResult<Py<PyAny>> {
    let tpu = py.import("tpdecomp.tpu")?;
    let found = tpu.getattr("_system_tpu_candidate")?.call0()?;
    if found.is_truthy()? {
        Ok(found.get_item(1)?.getattr("public_offsets")?.unbind())
    } else {
        Ok(pyo3::types::PyDict::new(py).into_any().unbind())
    }
}

/// `tpu.init_body_texts` twin: init-block visible texts.
#[pyfunction]
fn init_body_texts(py: Python<'_>, data: &Bound<PyAny>) -> PyResult<Py<PyAny>> {
    let tpu = py.import("tpdecomp.tpu")?;
    let t = tpu.getattr("parse_tpu")?.call1((data,))?;
    let b = t.call_method0("init_block")?;
    if b.is_none() {
        Ok(py.None())
    } else {
        Ok(tpu.getattr("visible_texts")?.call1((&t, &b))?.unbind())
    }
}

/// `tpu.unit_body_texts` twin: per-routine visible texts.
#[pyfunction]
fn unit_body_texts(py: Python<'_>, data: &Bound<PyAny>) -> PyResult<Py<PyAny>> {
    let tpu = py.import("tpdecomp.tpu")?;
    let t = tpu.getattr("parse_tpu")?.call1((data,))?;
    let out = pyo3::types::PyDict::new(py);
    for p in t.getattr("procs")?.try_iter()? {
        let p = p?;
        if !t.call_method1("block_of", (&p,))?.is_truthy()? {
            continue;
        }
        let key = p.getattr("name")?;
        let texts = tpu.getattr("_texts")?;
        let blk = t.call_method1("block_of", (&p,))?;
        let frame = !(t.getattr("version")?.eq("7.0")?
            && p.getattr("assembler")?.is_truthy()?);
        out.set_item(key, texts.call1((&t, blk, frame))?)?;
    }
    Ok(out.into_any().unbind())
}

/// `tpu._type_decl_lines` twin: source lines for one type.
#[pyfunction]
fn type_decl_lines(
    py: Python<'_>,
    ty: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let tpu = py.import("tpdecomp.tpu")?;
    let builtins = py.import("builtins")?;
    let op = py.import("operator")?;
    if ty.getattr("kind")?.eq("string")? {
        return Ok(pyo3::types::PyList::new(
            py,
            ["  ".into_pyobject(py)?
                .into_any()
                .add(builtins.call_method1(
                    "format",
                    (ty.getattr("name")?, ""),
                )?)?
                .add(" = string[".into_pyobject(py)?.into_any())?
                .add(builtins.call_method1(
                    "format",
                    (ty.getattr("maxlen")?, ""),
                )?)?
                .add("];".into_pyobject(py)?.into_any())?],
        )?
        .into_any()
        .unbind());
    }
    if ty.getattr("kind")?.eq("array")? {
        return Ok(pyo3::types::PyList::new(
            py,
            ["  ".into_pyobject(py)?
                .into_any()
                .add(builtins.call_method1(
                    "format",
                    (ty.getattr("name")?, ""),
                )?)?
                .add(" = array[".into_pyobject(py)?.into_any())?
                .add(builtins.call_method1(
                    "format",
                    (ty.getattr("low")?, ""),
                )?)?
                .add("..".into_pyobject(py)?.into_any())?
                .add(builtins.call_method1(
                    "format",
                    (ty.getattr("high")?, ""),
                )?)?
                .add("] of ".into_pyobject(py)?.into_any())?
                .add(builtins.call_method1(
                    "format",
                    (ty.getattr("elem")?, ""),
                )?)?
                .add(";".into_pyobject(py)?.into_any())?],
        )?
        .into_any()
        .unbind());
    }
    if ty.getattr("kind")?.eq("pointer")? {
        return Ok(pyo3::types::PyList::new(
            py,
            ["  ".into_pyobject(py)?
                .into_any()
                .add(builtins.call_method1(
                    "format",
                    (ty.getattr("name")?, ""),
                )?)?
                .add(" = ^".into_pyobject(py)?.into_any())?
                .add(builtins.call_method1(
                    "format",
                    (ty.getattr("target")?, ""),
                )?)?
                .add(";".into_pyobject(py)?.into_any())?],
        )?
        .into_any()
        .unbind());
    }
    if ty.getattr("kind")?.eq("proc")? {
        if ty.getattr("sig")?.is_none() {
            return Err(pyo3::exceptions::PyAssertionError::new_err(
                (),
            ));
        }
        let groups = tpu
            .getattr("_param_groups")?
            .call1((ty.getattr("sig")?.getattr("params")?,))?;
        let head = if ty
            .getattr("sig")?
            .getattr("result_kind")?
            .is_truthy()?
        {
            "function"
        } else {
            "procedure"
        };
        let mut decl = "  "
            .into_pyobject(py)?
            .into_any()
            .add(builtins.call_method1(
                "format",
                (ty.getattr("name")?, ""),
            )?)?
            .add(" = ".into_pyobject(py)?.into_any())?
            .add(builtins.call_method1(
                "format",
                (head.into_pyobject(py)?, ""),
            )?)?;
        if groups.is_truthy()? {
            decl = op.call_method1(
                "iadd",
                (
                    &decl,
                    "(".into_pyobject(py)?
                        .into_any()
                        .add(
                            "; ".into_pyobject(py)?.call_method1(
                                "join",
                                (&groups,),
                            )?,
                        )?
                        .add(")".into_pyobject(py)?.into_any())?,
                ),
            )?;
        }
        if ty
            .getattr("sig")?
            .getattr("result_kind")?
            .is_truthy()?
        {
            decl = op.call_method1(
                "iadd",
                (
                    &decl,
                    ": ".into_pyobject(py)?
                        .into_any()
                        .add(builtins.call_method1(
                            "format",
                            (
                                ty.getattr("sig")?
                                    .getattr("result_kind")?,
                                "",
                            ),
                        )?)?,
                ),
            )?;
        }
        return Ok(pyo3::types::PyList::new(
            py,
            [op.call_method1(
                "add",
                (&decl, ";".into_pyobject(py)?),
            )?],
        )?
        .into_any()
        .unbind());
    }
    let lines = pyo3::types::PyList::empty(py);
    lines.append(
        "  ".into_pyobject(py)?
            .into_any()
            .add(builtins.call_method1(
                "format",
                (ty.getattr("name")?, ""),
            )?)?
            .add(" = record".into_pyobject(py)?.into_any())?,
    )?;
    if !ty.getattr("arms")?.is_truthy()? {
        let mut pairs: Vec<Bound<PyAny>> = Vec::new();
        for f in ty.getattr("fields")?.try_iter()? {
            let f = f?;
            pairs.push(
                pyo3::types::PyTuple::new(
                    py,
                    [f.getattr("name")?, f.getattr("spell")?],
                )?
                .into_any(),
            );
        }
        for g in tpu
            .getattr("_grouped")?
            .call1((pyo3::types::PyList::new(py, pairs)?,))?
            .try_iter()?
        {
            let g = g?;
            lines.append(
                "    ".into_pyobject(py)?
                    .into_any()
                    .add(builtins.call_method1(
                        "format",
                        (&g, ""),
                    )?)?
                    .add(";".into_pyobject(py)?.into_any())?,
            )?;
        }
        lines.append("  end;")?;
        return Ok(lines.into_any().unbind());
    }
    let mut pairs: Vec<Bound<PyAny>> = Vec::new();
    for f in ty.getattr("fixed")?.try_iter()? {
        let f = f?;
        pairs.push(
            pyo3::types::PyTuple::new(
                py,
                [f.getattr("name")?, f.getattr("spell")?],
            )?
            .into_any(),
        );
    }
    for g in tpu
        .getattr("_grouped")?
        .call1((pyo3::types::PyList::new(py, pairs)?,))?
        .try_iter()?
    {
        let g = g?;
        lines.append(
            "    ".into_pyobject(py)?
                .into_any()
                .add(builtins.call_method1("format", (&g, ""))?)?
                .add(";".into_pyobject(py)?.into_any())?,
        )?;
    }
    lines.append("    case Integer of")?;
    for item in builtins
        .getattr("enumerate")?
        .call1((ty.getattr("arms")?,))?
        .try_iter()?
    {
        let item = item?;
        let pair = crate::tpu::unpack_exact(&item, 2)?;
        let mut ap: Vec<Bound<PyAny>> = Vec::new();
        for f in pair[1].try_iter()? {
            let f = f?;
            ap.push(
                pyo3::types::PyTuple::new(
                    py,
                    [f.getattr("name")?, f.getattr("spell")?],
                )?
                .into_any(),
            );
        }
        let inner = "; "
            .into_pyobject(py)?
            .call_method1(
                "join",
                (tpu.getattr("_grouped")?.call1((
                    pyo3::types::PyList::new(py, ap)?,
                ))?,),
            )?;
        lines.append(
            "      ".into_pyobject(py)?
                .into_any()
                .add(builtins.call_method1(
                    "format",
                    (&pair[0], ""),
                )?)?
                .add(": (".into_pyobject(py)?.into_any())?
                .add(builtins.call_method1(
                    "format",
                    (&inner, ""),
                )?)?
                .add(");".into_pyobject(py)?.into_any())?,
        )?;
    }
    lines.append("  end;")?;
    Ok(lines.into_any().unbind())
}

/// `tpu._needs_forward` twin: proc needs an fwd declaration.
#[pyfunction]
fn needs_forward(
    py: Python<'_>,
    t: &Bound<PyAny>,
    proc: &Bound<PyAny>,
    c_of: &Bound<PyAny>,
) -> PyResult<bool> {
    let tpu = py.import("tpdecomp.tpu")?;
    let disassemble = py
        .import("tpdecomp.disasm")?
        .getattr("disassemble")?;
    let ranges =
        tpu.getattr("_proc_ranges")?.call1((t,))?;
    if !ranges.contains(proc.getattr("name")?)?
        || !c_of.contains(proc.getattr("name")?)?
    {
        return Ok(true);
    }
    let trio = crate::tpu::unpack_exact(
        &ranges.get_item(proc.getattr("name")?)?,
        3,
    )?;
    let pblk = &trio[0];
    let poff = &trio[1];
    let pc = c_of.get_item(proc.getattr("name")?)?;
    for item in ranges.call_method0("items")?.try_iter()? {
        let item = item?;
        let outer = crate::tpu::unpack_exact(&item, 2)?;
        let inner = crate::tpu::unpack_exact(&outer[1], 3)?;
        let name = &outer[0];
        let blk = &inner[0];
        let off = &inner[1];
        let end = &inner[2];
        if !c_of.contains(name)?
            || c_of
                .get_item(name)?
                .ge(&pc)?
            || end.le(off)?
        {
            continue;
        }
        let builtins = py.import("builtins")?;
        let insns = match disassemble.call1((
            builtins.call_method1(
                "bytes",
                (t
                    .getattr("blocks")?
                    .get_item(blk)?
                    .getattr("code")?
                    .get_item(
                        builtins.getattr("slice")?.call1((
                            off,
                            end,
                            py.None(),
                        ))?,
                    )?,),
            )?,
            off,
            pyo3::types::PySet::empty(py)?,
        )) {
            Ok(v) => v,
            Err(e)
                if e.is_instance_of::<
                    pyo3::exceptions::PyException,
                >(py) =>
            {
                return Ok(true);
            }
            Err(e) => return Err(e),
        };
        for ins in insns.try_iter()? {
            let ins = ins?;
            if (ins.getattr("id")?.eq(tpu.getattr("X86_INS_CALL")?)?
                && !tpu
                    .getattr("_has_pfx")?
                    .call1((
                        ins.getattr("raw")?,
                        pyo3::types::PyBytes::new(py, b"\xf2"),
                    ))?
                    .is_truthy()?)
                && !ins.getattr("branch_target")?.is_none()
            {
                if blk.eq(pblk)?
                    && ins
                        .getattr("branch_target")?
                        .eq(poff)?
                {
                    return Ok(true);
                }
            } else if ins
                .getattr("id")?
                .eq(tpu.getattr("X86_INS_LCALL")?)?
                && !ins.getattr("far_call")?.is_none()
            {
                if ins
                    .getattr("far_call")?
                    .get_item(1)?
                    .eq(poff)?
                {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// `tpu._called_entries` twin: entries a slice transfers to.
#[pyfunction]
fn called_entries(
    py: Python<'_>,
    t: &Bound<PyAny>,
    sb: &Bound<PyAny>,
    base: &Bound<PyAny>,
    block_idx: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let tpu = py.import("tpdecomp.tpu")?;
    let op = py.import("operator")?;
    let out = pyo3::types::PySet::empty(py)?;
    let es = tpu
        .getattr("ENTRY_SIZE")?
        .get_item(t.getattr("version")?)?;
    for r in sb.getattr("relocs")?.try_iter()? {
        let r = r?;
        if r.getattr("target")?.eq("code")?
            && r.getattr("roffset")?.eq(0)?
            && r.getattr("unit_num")?.eq(t.getattr("self_unit_num")?)?
            && {
                let rf = r.getattr("ref")?;
                rf.eq("relative")? || rf.eq("pointer")?
            }
        {
            out.add(op.call_method1(
                "floordiv",
                (r.getattr("rblock")?, &es),
            )?)?;
        }
    }
    let at =
        tpu.getattr("_reloc_at")?.call1((sb,))?;
    let starts = tpu
        .getattr("_entry_ranges")?
        .call1((t, block_idx))?;
    let end = t
        .getattr("blocks")?
        .get_item(block_idx)?
        .getattr("code")?
        .len()?;
    for i in tpu
        .getattr("_block_insns")?
        .call1((t, sb,))?
        .try_iter()?
    {
        let i = i?;
        let jumps = (i.getattr("id")?.eq(tpu.getattr("X86_INS_CALL")?)?
            && !tpu
                .getattr("_has_pfx")?
                .call1((
                    i.getattr("raw")?,
                    pyo3::types::PyBytes::new(py, b"\xf2"),
                ))?
                .is_truthy()?)
            || (i.getattr("id")?.eq(tpu.getattr("X86_INS_JMP")?)?
                && !tpu
                    .getattr("_has_pfx")?
                    .call1((
                        i.getattr("raw")?,
                        pyo3::types::PyBytes::new(py, b"\xf2"),
                    ))?
                    .is_truthy()?);
        if !jumps
            || !at
                .call_method1(
                    "get",
                    (op.call_method1(
                        "add",
                        (i.getattr("addr")?, 1),
                    )?,),
                )?
                .is_none()
            || i.getattr("branch_target")?.is_none()
        {
            continue;
        }
        let target = tpu
            .getattr("_signed_target")?
            .call1((i.getattr("branch_target")?, base))?;
        if target.is_none() {
            continue;
        }
        let absolute =
            op.call_method1("add", (&target, base))?;
        if absolute.lt(0)? || absolute.ge(end)? {
            continue;
        }
        let mut owner: Option<Bound<PyAny>> = None;
        for item in starts.try_iter()? {
            let item = item?;
            let pair = crate::tpu::unpack_exact(&item, 2)?;
            if pair[0].gt(&absolute)? {
                break;
            }
            owner = Some(pair[1].clone());
        }
        if let Some(o) = owner {
            out.add(o)?;
        }
    }
    Ok(out.into_any().unbind())
}

/// `tpu._sliced_entry` twin: one entry's bounded code slice.
#[pyfunction]
fn sliced_entry(
    py: Python<'_>,
    t: &Bound<PyAny>,
    entry: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let tpu = py.import("tpdecomp.tpu")?;
    let builtins = py.import("builtins")?;
    let op = py.import("operator")?;
    let e = t.getattr("entries")?.get_item(entry)?;
    if e.getattr("block")?.is_none() {
        return Ok(pyo3::types::PyTuple::new(
            py,
            [
                py.None().into_bound(py).into_any(),
                0i32.into_pyobject(py)?.into_any(),
            ],
        )?
        .into_any()
        .unbind());
    }
    let b = t
        .getattr("blocks")?
        .get_item(e.getattr("block")?)?;
    if e.getattr("offset")?.gt(builtins.call_method1(
        "len",
        (b.getattr("code")?,),
    )?)? {
        return Ok(pyo3::types::PyTuple::new(
            py,
            [
                py.None().into_bound(py).into_any(),
                builtins.call_method1("len", (b.getattr("code")?,))?,
            ],
        )?
        .into_any()
        .unbind());
    }
    let starts = tpu
        .getattr("_entry_ranges")?
        .call1((t, e.getattr("block")?))?;
    let mut sts: Vec<Bound<PyAny>> = Vec::new();
    for item in starts.try_iter()? {
        let item = item?;
        sts.push(crate::tpu::unpack_exact(&item, 2)?[0].clone());
    }
    let at = pyo3::types::PyList::new(py, sts)?
        .call_method1("index", (e.getattr("offset")?,))?;
    let end = if op
        .call_method1("add", (&at, 1))?
        .lt(starts.len()?)?
    {
        starts
            .get_item(op.call_method1("add", (&at, 1))?)?
            .get_item(0)?
    } else {
        builtins.call_method1("len", (b.getattr("code")?,))?
    };
    let relocs = pyo3::types::PyList::empty(py);
    for r in b.getattr("relocs")?.try_iter()? {
        let r = r?;
        let width =
            if r.getattr("ref")?.eq("pointer")? { 4 } else { 2 };
        if r.getattr("offset")?.lt(e.getattr("offset")?)?
            || op
                .call_method1(
                    "add",
                    (r.getattr("offset")?, width),
                )?
                .gt(&end)?
        {
            let ro = r.getattr("offset")?;
            if e.getattr("offset")?.le(&ro)? && ro.lt(&end)? {
                return Ok(pyo3::types::PyTuple::new(
                    py,
                    [
                py.None().into_bound(py).into_any(),
                0i32.into_pyobject(py)?.into_any(),
            ],
                )?
                .into_any()
                .unbind());
            }
            continue;
        }
        relocs.append(
            tpu.getattr("Reloc")?.call1((
                r.getattr("unit_num")?,
                r.getattr("rtype")?,
                r.getattr("rblock")?,
                r.getattr("roffset")?,
                op.call_method1(
                    "sub",
                    (r.getattr("offset")?, e.getattr("offset")?),
                )?,
            ))?,
        )?;
    }
    let litlen = if starts.len()? == 1 {
        e.getattr("offset")?
    } else {
        0i32.into_pyobject(py)?.into_any()
    };
    Ok(pyo3::types::PyTuple::new(
        py,
        [
            tpu.getattr("Block")?.call1((
                b.getattr("index")?,
                op.call_method1("sub", (&end, e.getattr("offset")?))?,
                b.getattr("code")?.get_item(
                    builtins.getattr("slice")?.call1((
                        e.getattr("offset")?,
                        &end,
                        py.None(),
                    ))?,
                )?,
                &relocs,
                b.getattr("owner")?,
            ))?,
            litlen,
        ],
    )?
    .into_any()
    .unbind())
}

/// `tpu._block_var_lines` twin: one var block's decl lines.
#[pyfunction]
fn block_var_lines(
    py: Python<'_>,
    idx: &Bound<PyAny>,
    vb: &Bound<PyAny>,
    members: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let tpu = py.import("tpdecomp.tpu")?;
    let builtins = py.import("builtins")?;
    let op = py.import("operator")?;
    if members.is_truthy()? {
        let kinds = pyo3::types::PySet::empty(py)?;
        for v in members.try_iter()? {
            let v = v?;
            kinds.add(pyo3::types::PyTuple::new(
                py,
                [v.getattr("size")?, v.getattr("kind")?],
            )?)?;
        }
        let uniform = kinds.len() == 1;
        let mut contiguous = true;
        for item in builtins
            .getattr("enumerate")?
            .call1((members,))?
            .try_iter()?
        {
            let item = item?;
            let pair = unpack_start_entry(&item)?;
            let k = &pair[0];
            let v = &pair[1];
            let mut parts: Vec<Bound<PyAny>> = Vec::new();
            for w in members
                .get_item(builtins.getattr("slice")?.call1((
                    py.None(),
                    k,
                    py.None(),
                ))?)?
                .try_iter()?
            {
                parts.push(w?.getattr("size")?);
            }
            if !v.getattr("offset")?.eq(builtins.call_method1(
                "sum",
                (pyo3::types::PyList::new(py, parts)?,),
            )?)? {
                contiguous = false;
                break;
            }
        }
        let mut sizes: Vec<Bound<PyAny>> = Vec::new();
        for v in members.try_iter()? {
            sizes.push(v?.getattr("size")?);
        }
        let total = builtins.call_method1(
            "sum",
            (pyo3::types::PyList::new(py, sizes)?,),
        )?;
        if uniform && contiguous && total.le(vb.getattr("size")?)? {
            let size = members.get_item(0)?.getattr("size")?;
            let kind = members.get_item(0)?.getattr("kind")?;
            let mut nms: Vec<Bound<PyAny>> = Vec::new();
            for v in members.try_iter()? {
                nms.push(v?.getattr("name")?);
            }
            let names = ", "
                .into_pyobject(py)?
                .call_method1(
                    "join",
                    (pyo3::types::PyList::new(py, nms)?,),
                )?;
            let typ = tpu
                .getattr("_var_type_text")?
                .call1((&size, &kind))?;
            let lines = pyo3::types::PyList::empty(py);
            lines.append(
                "  ".into_pyobject(py)?
                    .into_any()
                    .add(&names)?
                    .add(": ".into_pyobject(py)?.into_any())?
                    .add(builtins.call_method1(
                        "format",
                        (&typ, ""),
                    )?)?
                    .add(";".into_pyobject(py)?.into_any())?,
            )?;
            let slack = op.call_method1(
                "sub",
                (
                    vb.getattr("size")?,
                    op.call_method1(
                        "add",
                        (
                            &total,
                            op.call_method1("mod", (&total, 2))?,
                        ),
                    )?,
                ),
            )?;
            if slack.eq(1)? {
                lines.append(
                    "  _PAD"
                        .into_pyobject(py)?
                        .into_any()
                        .add(builtins.call_method1(
                            "format",
                            (idx, ""),
                        )?)?
                        .add(": Byte;".into_pyobject(py)?.into_any())?,
                )?;
            } else if slack.gt(1)? {
                lines.append(
                    "  _PAD"
                        .into_pyobject(py)?
                        .into_any()
                        .add(builtins.call_method1(
                            "format",
                            (idx, ""),
                        )?)?
                        .add(": ".into_pyobject(py)?.into_any())?
                        .add(
                            "array[0.."
                                .into_pyobject(py)?
                                .into_any(),
                        )?
                        .add(builtins.call_method1(
                            "format",
                            (
                                op.call_method1(
                                    "sub",
                                    (&slack, 1),
                                )?,
                                "",
                            ),
                        )?)?
                        .add(
                            "] of Byte;"
                                .into_pyobject(py)?
                                .into_any(),
                        )?,
                )?;
            }
            return Ok(lines.into_any().unbind());
        }
    }
    Ok(pyo3::types::PyList::new(
        py,
        ["  ".into_pyobject(py)?
            .into_any()
            .add(builtins.call_method1(
                "format",
                (tpu
                    .getattr("_array_decl")?
                    .call1((vb,))?, ""),
            )?)?
            .add(";".into_pyobject(py)?.into_any())?],
    )?
    .into_any()
    .unbind())
}

/// `tpu._parse_array_desc` twin: array bounds plus spelling.
#[pyfunction]
#[pyo3(signature = (data, base, syslink, ownlink, typemap, sizes, bound = None))]
fn parse_array_desc(
    py: Python<'_>,
    data: &Bound<PyAny>,
    base: &Bound<PyAny>,
    syslink: &Bound<PyAny>,
    ownlink: &Bound<PyAny>,
    typemap: &Bound<PyAny>,
    sizes: &Bound<PyAny>,
    bound: Option<&Bound<PyAny>>,
) -> PyResult<Py<PyAny>> {
    let tpu = py.import("tpdecomp.tpu")?;
    let builtins = py.import("builtins")?;
    let op = py.import("operator")?;
    let lim = match bound {
        Some(b) if !b.is_none() => b.clone(),
        _ => builtins.call_method1("len", (data,))?,
    };
    if op
        .call_method1("add", (base, 40))?
        .gt(&lim)?
    {
        return Ok(py.None());
    }
    let r16 = tpu.getattr("_r16")?;
    if r16.call1((data, base))?.eq(0)? {
        return Ok(py.None());
    }
    let low = r16.call1((
        data,
        op.call_method1("add", (base, 12))?,
    ))?;
    let high = r16.call1((
        data,
        op.call_method1("add", (base, 16))?,
    ))?;
    let size = r16.call1((
        data,
        op.call_method1("add", (base, 26))?,
    ))?;
    let elem = tpu.getattr("_elem_spell")?.call1((
        r16.call1((
            data,
            op.call_method1("add", (base, 32))?,
        ))?,
        r16.call1((
            data,
            op.call_method1("add", (base, 34))?,
        ))?,
        syslink,
        ownlink,
        typemap,
        sizes,
    ))?;
    if elem.is_none() || high.lt(&low)? {
        return Ok(py.None());
    }
    if size.ne(op.call_method1(
        "mul",
        (
            op.call_method1(
                "add",
                (op.call_method1("sub", (&high, &low))?, 1),
            )?,
            elem.get_item(1)?,
        ),
    )?)? {
        return Ok(py.None());
    }
    Ok(pyo3::types::PyTuple::new(
        py,
        [low, high, elem.get_item(0)?, size],
    )?
    .into_any()
    .unbind())
}

/// `tpu._proc_is_function` twin: entry proc carries a result.
#[pyfunction]
fn proc_is_function(
    py: Python<'_>,
    t: &Bound<PyAny>,
    data: &Bound<PyAny>,
    entry: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let tpu = py.import("tpdecomp.tpu")?;
    let op = py.import("operator")?;
    if t.getattr("version")?.ne("7.0")? {
        return Ok(pyo3::types::PyBool::new(py, false)
            .to_owned()
            .into_any()
            .unbind());
    }
    let proc = t
        .call_method0("proc_by_entry")?
        .call_method1("get", (entry,))?;
    if proc.is_none() {
        return Ok(pyo3::types::PyBool::new(py, false)
            .to_owned()
            .into_any()
            .unbind());
    }
    if !proc.getattr("sig")?.is_none() {
        let truthy = proc
            .getattr("sig")?
            .getattr("result_tag")?
            .is_truthy()?;
        return Ok(pyo3::types::PyBool::new(py, truthy)
            .to_owned()
            .into_any()
            .unbind());
    }
    let full = t.getattr("hdr")?.get_item("full_hash")?;
    let base = if full.is_truthy()? {
        full
    } else {
        t.getattr("hdr")?.get_item("hashtable")?
    };
    for item in tpu
        .getattr("_hash_objects")?
        .call1((data, base))?
        .try_iter()?
    {
        let item = item?;
        let q = unpack_quad(&item)?;
        if q[1].ne(tpu
            .getattr("PROC_ID")?
            .get_item(t.getattr("version")?)?)?
        {
            continue;
        }
        let entry_ofs = if t.getattr("version")?.eq("7.0")? {
            tpu.getattr("_r16")?.call1((
                data,
                op.call_method1("add", (&q[3], 2))?,
            ))?
        } else {
            tpu.getattr("_r16")?.call1((
                data,
                op.call_method1("add", (&q[3], 1))?,
            ))?
        };
        if op
            .call_method1(
                "floordiv",
                (
                    &entry_ofs,
                    tpu.getattr("ENTRY_SIZE")?
                        .get_item(t.getattr("version")?)?,
                ),
            )?
            .eq(entry)?
        {
            let yes = tpu
                .getattr("_r16")?
                .call1((
                    data,
                    op.call_method1("add", (&q[3], 18))?,
                ))?
                .ne(0)?;
            return Ok(pyo3::types::PyBool::new(py, yes)
                .to_owned()
                .into_any()
                .unbind());
        }
    }
    Ok(pyo3::types::PyBool::new(py, false)
        .to_owned()
        .into_any()
        .unbind())
}

/// `tpu._caret_target` twin: ^T descriptor target name.
#[pyfunction]
fn caret_target(
    py: Python<'_>,
    tlink: &Bound<PyAny>,
    tscope: &Bound<PyAny>,
    syslink: &Bound<PyAny>,
    ownlink: &Bound<PyAny>,
    selfmap: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let tpu = py.import("tpdecomp.tpu")?;
    let op = py.import("operator")?;
    if !syslink.is_none()
        && tscope.eq(syslink)?
        && {
            let masked =
                op.call_method1("and_", (tlink, 0xFF00))?;
            masked.eq(0x0000)? || masked.eq(0x0100)?
        }
    {
        return Ok(tpu
            .getattr("_tag_kind")?
            .call1((op.call_method1("and_", (tlink, 0xFF))?,))?
            .unbind());
    }
    if !ownlink.is_none() && tscope.eq(ownlink)? {
        return Ok(selfmap.call_method1("get", (tlink,))?.unbind());
    }
    Ok(py.None())
}

/// `tpu._slice_gplus` twin: 286 frame inside one body.
#[pyfunction]
fn slice_gplus(
    py: Python<'_>,
    sb: &Bound<PyAny>,
    t: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let tpu = py.import("tpdecomp.tpu")?;
    let ins = tpu.getattr("_block_insns")?.call1((t, sb))?;
    if !ins.is_truthy()? {
        return Ok(pyo3::types::PyBool::new(py, false)
            .to_owned()
            .into_any()
            .unbind());
    }
    if ins
        .get_item(0)?
        .getattr("id")?
        .eq(tpu.getattr("X86_INS_ENTER")?)?
    {
        return Ok(pyo3::types::PyBool::new(py, true)
            .to_owned()
            .into_any()
            .unbind());
    }
    if ins.len()? < 2 {
        return Ok(pyo3::types::PyBool::new(py, false)
            .to_owned()
            .into_any()
            .unbind());
    }
    if !ins.get_item(-2)?.getattr("text")?.eq("leave")? {
        return Ok(pyo3::types::PyBool::new(py, false)
            .to_owned()
            .into_any()
            .unbind());
    }
    Ok(tpu
        .getattr("_is_ret")?
        .call1((ins.get_item(-1)?,))?
        .unbind())
}

/// `tpu.load_system_symbols` twin: named System routines.
#[pyfunction]
fn load_system_symbols(py: Python<'_>) -> PyResult<Py<PyAny>> {
    let tpu = py.import("tpdecomp.tpu")?;
    let builtins = py.import("builtins")?;
    let found = tpu.getattr("_system_tpu_candidate")?.call0()?;
    if !found.is_truthy()? {
        return Ok(tpu
            .getattr("SystemSymbols")?
            .call1((pyo3::types::PyDict::new(py),))?
            .unbind());
    }
    let pair = unpack_start_entry(&found)?;
    Ok(tpu
        .getattr("SystemSymbols")?
        .call1((
            pair[1].getattr("public_offsets")?,
            builtins.call_method1("str", (&pair[0],))?,
            tpu
                .getattr("hashlib")?
                .call_method1(
                    "sha256",
                    (pair[0].call_method0("read_bytes")?,),
                )?
                .call_method0("hexdigest")?,
        ))?
        .unbind())
}

/// `tpu._hash_stream` twin: rol16 checksum walk.
#[pyfunction(name = "hash_stream")]
fn hash_stream_twin(py: Python<'_>, bs: &Bound<PyAny>) -> PyResult<Py<PyAny>> {
    let tpu = py.import("tpdecomp.tpu")?;
    let builtins = py.import("builtins")?;
    let op = py.import("operator")?;
    let bs = if op
        .call_method1(
            "mod",
            (builtins.call_method1("len", (bs,))?, 2),
        )?
        .eq(1)?
    {
        bs.get_item(builtins.getattr("slice")?.call1((
            py.None(),
            -1,
            py.None(),
        ))?)?
    } else {
        bs.clone()
    };
    let mut h = 0i32.into_pyobject(py)?.into_any();
    for i in builtins
        .call_method1(
            "range",
            (
                0,
                builtins.call_method1("len", (&bs,))?,
                2,
            ),
        )?
        .try_iter()?
    {
        let i = i?;
        h = op.call_method1(
            "and_",
            (
                op.call_method1(
                    "add",
                    (
                        tpu.getattr("_rol16")?.call1((&h,))?,
                        op.call_method1(
                            "or_",
                            (
                                bs.get_item(&i)?,
                                op.call_method1(
                                    "lshift",
                                    (
                                        bs.get_item(op.call_method1(
                                            "add",
                                            (&i, 1),
                                        )?)?,
                                        8,
                                    ),
                                )?,
                            ),
                        )?,
                    ),
                )?,
                0xFFFF,
            ),
        )?;
    }
    Ok(h.unbind())
}

/// `tpu._block_shows_gplus` twin: 286 frame spellings in block.
#[pyfunction]
fn block_shows_gplus(
    py: Python<'_>,
    t: &Bound<PyAny>,
    b: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let tpu = py.import("tpdecomp.tpu")?;
    let ins = tpu.getattr("_block_insns")?.call1((t, b))?;
    if !ins.is_truthy()? {
        return Ok(pyo3::types::PyBool::new(py, false)
            .to_owned()
            .into_any()
            .unbind());
    }
    if ins
        .get_item(0)?
        .getattr("id")?
        .eq(tpu.getattr("X86_INS_ENTER")?)?
    {
        return Ok(pyo3::types::PyBool::new(py, true)
            .to_owned()
            .into_any()
            .unbind());
    }
    if ins.len()? < 2 {
        return Ok(pyo3::types::PyBool::new(py, false)
            .to_owned()
            .into_any()
            .unbind());
    }
    if !ins.get_item(-2)?.getattr("text")?.eq("leave")? {
        return Ok(pyo3::types::PyBool::new(py, false)
            .to_owned()
            .into_any()
            .unbind());
    }
    Ok(tpu
        .getattr("_is_ret")?
        .call1((ins.get_item(-1)?,))?
        .unbind())
}

pub mod bridge {
    use super::*;

    #[pyfunction]
    fn unit_far_entries<'py>(
        py: Python<'py>,
        unit: &Bound<'py, PyAny>,
        standins: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let far = PyDict::new(py);
        for proc in unit.getattr("procs")?.try_iter()? {
            let proc = proc?;
            let code_type: i64 = proc.getattr("code_type")?.extract()?;
            far.set_item(proc.getattr("entry")?, code_type & 1 != 0)?;
        }
        if !unit.getattr("version")?.eq("7.0")? {
            return Ok(far);
        }
        let module = py.import("tpdecomp.tpu")?;
        let has_prefix = module.getattr("_has_pfx")?;
        let repne = PyBytes::new(py, b"\xf2");
        let own_unit = unit.getattr("self_unit_num")?;
        let entry_size: i64 = module.getattr("ENTRY_SIZE")?.get_item("7.0")?.extract()?;
        let mut push_cs = std::collections::HashSet::new();
        for block in unit.getattr("blocks")?.try_iter()? {
            let block = block?;
            let relocs = super::reloc_at(py, &block)?.into_bound(py);
            let relocs = relocs.cast::<PyDict>()?;
            let instructions = super::block_insns(py, unit, &block)?.into_bound(py);
            let mut previous: Option<Bound<PyAny>> = None;
            for instruction in instructions.try_iter()? {
                let instruction = instruction?;
                let addr: i64 = instruction.getattr("addr")?.extract()?;
                if instruction.getattr("id")?.eq(crate::x86_ids::X86_INS_CALL)?
                    && !has_prefix.call1((instruction.getattr("raw")?, &repne))?.is_truthy()?
                {
                    if let (Some(reloc), Some(prev)) = (relocs.get_item(addr + 1)?, &previous) {
                        if reloc.getattr("target")?.eq("code")?
                            && reloc.getattr("roffset")?.eq(0)?
                            && reloc.getattr("ref")?.eq("relative")?
                            && reloc.getattr("unit_num")?.eq(&own_unit)?
                            && prev.getattr("text")?.eq("push cs")?
                            && prev.getattr("end")?.eq(addr)?
                        {
                            let block: i64 = reloc.getattr("rblock")?.extract()?;
                            push_cs.insert(block.div_euclid(entry_size));
                        }
                    }
                }
                previous = Some(instruction);
            }
        }
        for entry in standins.try_iter()? {
            let entry = entry?;
            let sliced = super::sliced_entry(py, unit, &entry)?.into_bound(py);
            let block = sliced.get_item(0)?;
            let is_far = if block.is_none() {
                push_cs.contains(&entry.extract::<i64>()?)
            } else {
                let code = block.getattr("code")?;
                let code = code.cast::<PyBytes>()?.as_bytes();
                let return_with_pop = code.len().checked_sub(3).map(|index| code[index]);
                if code.ends_with(b"\xcb") || return_with_pop == Some(0xca) {
                    true
                } else if code.ends_with(b"\xc3") || return_with_pop == Some(0xc2) {
                    false
                } else {
                    push_cs.contains(&entry.extract::<i64>()?)
                }
            };
            far.set_item(entry, is_far)?;
        }
        Ok(far)
    }

    #[pyfunction]
    fn sliced_block(
        py: Python<'_>, tpu: &Bound<PyAny>, proc: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        super::sliced_entry(py, tpu, &proc.getattr("entry")?)
    }

    #[pyfunction]
    fn var_block_decl(
        py: Python<'_>,
        index: &Bound<PyAny>,
        block: &Bound<PyAny>,
        members: &Bound<PyAny>,
        compact: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let lines = super::block_var_lines(py, index, block, members)?.into_bound(py);
        if compact.is_truthy()? && lines.len()? == 1 {
            let one = "var ".into_pyobject(py)?.into_any()
                .add(lines.get_item(0)?.call_method0("strip")?)?;
            if one.len()? <= 127 {
                return Ok(pyo3::types::PyList::new(py, [one])?.into_any().unbind());
            }
        }
        Ok(pyo3::types::PyList::new(py, ["var"])?.into_any().add(lines)?.unbind())
    }

    #[pyfunction]
    fn unit_objects<'py>(
        py: Python<'py>, data: &Bound<PyAny>,
    ) -> PyResult<Bound<'py, pyo3::types::PyDict>> {
        use pyo3::types::PyDict;
        let module = py.import("tpdecomp.tpu")?;
        let empty = PyDict::new(py);
        let parsed = match module.getattr("parse_tpu")?.call1((data,)) {
            Ok(parsed) => parsed,
            Err(error) if error.is_instance_of::<pyo3::exceptions::PyValueError>(py)
                || error.value(py).is_instance(&module.getattr("struct")?.getattr("error")?)? =>
                return Ok(empty),
            Err(error) => return Err(error),
        };
        if !parsed.getattr("version")?.eq("7.0")? {
            return Ok(empty);
        }
        let system = module.getattr("system_refs_for")?.call1(("7.0",))?;
        if system.is_none() {
            return Ok(empty);
        }
        let standins = module.getattr("_standins")?.call1((&parsed,))?;
        let specs = module.getattr("_plan_external_objects")?
            .call1((&parsed, data, system, standins))?;
        if specs.is_none() {
            return Ok(empty);
        }
        let out = PyDict::new(py);
        for spec in specs.try_iter()? {
            let spec = spec?;
            let built = spec.getattr("built")?;
            if built.is_none() {
                return Ok(empty);
            }
            out.set_item(spec.getattr("filename")?, built)?;
        }
        Ok(out)
    }

    #[pyfunction]
    #[pyo3(signature = (data, path, text, progress=None, objects=None))]
    fn verify_unit_rebuild<'py>(
        py: Python<'py>,
        data: &Bound<'py, PyAny>,
        path: &Bound<'py, PyAny>,
        text: &Bound<'py, PyAny>,
        progress: Option<&Bound<'py, PyAny>>,
        objects: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, pyo3::types::PyTuple>> {
        use pyo3::exceptions::{PyException, PyFileNotFoundError, PyOSError};
        use pyo3::types::{PyDict, PyString, PyTuple};
        let module = py.import("tpdecomp.tpu")?;
        let emu = py.import("tpdecomp.emu")?;
        let none = py.None().into_bound(py);
        let skipped = |version: &Bound<'py, PyAny>, note: &str| {
            PyTuple::new(py, [none.clone(), version.clone(), PyString::new(py, note).into_any()])
        };
        let no_compiler = || skipped(&none, "no Turbo Pascal toolchain or DOSBox-X");
        let parse = module.getattr("parse_tpu")?;
        let parsed = match parse.call1((data,)) {
            Ok(parsed) => parsed,
            Err(err) if err.is_instance_of::<PyException>(py) =>
                return skipped(&none, &format!("input TPU does not parse ({})", err.value(py))),
            Err(err) => return Err(err),
        };
        let detected: String = parsed.getattr("version")?.extract()?;
        let mut versions = vec![detected.clone()];
        if detected != "5.5" {
            versions.extend(["7.01", "7.0"].into_iter()
                .filter(|&version| version != detected).map(str::to_owned));
        }
        let compiler = emu.getattr("compiler_dir")?;
        let mut version = None;
        for candidate in &versions {
            if !compiler.call1((candidate,))?.is_none() {
                version = Some(candidate.as_str());
                break;
            }
        }
        let Some(version) = version else { return no_compiler() };
        if emu.getattr("dosbox_cmd")?.call0()?.is_none() {
            return no_compiler();
        }
        let ver = PyString::new(py, version).into_any();
        let os = module.getattr("os")?;
        let pathname = os.getattr("path")?;
        let name = parsed.getattr("name")?;
        let name = if name.is_truthy()? {
            name
        } else {
            let basename = pathname.call_method1("basename", (path,))?;
            pathname.call_method1("splitext", (basename,))?.get_item(0)?
        };
        let is_system = module.getattr("is_system_unit")?;
        let (build_name, source) = if is_system.call1((&name,))?.is_truthy()? {
            (module.getattr("SYSTEM_UNIT_ALIAS")?,
             module.getattr("alias_system_header")?.call1((text,))?)
        } else {
            (name.clone(), text.clone())
        };
        let here = pathname.call_method1("dirname", (pathname.call_method1("abspath", (path,))?,))?;
        let own = pathname.call_method1("abspath", (path,))?;
        let siblings = match os.call_method1("listdir", (&here,)) {
            Ok(names) => py.import("builtins")?.getattr("sorted")?.call1((names,))?,
            Err(err) if err.is_instance_of::<PyOSError>(py) =>
                pyo3::types::PyList::empty(py).into_any(),
            Err(err) => return Err(err),
        };
        let read = py.import("pathlib")?.getattr("Path")?;
        let units = PyDict::new(py);
        for filename in siblings.try_iter()? {
            let filename = filename?;
            if !filename.call_method0("lower")?.call_method1("endswith", (".tpu",))?.is_truthy()? {
                continue;
            }
            let full = pathname.call_method1("join", (&here, &filename))?;
            if pathname.call_method1("abspath", (&full,))?.eq(&own)? {
                continue;
            }
            let blob = match read.call1((full,))?.call_method0("read_bytes")
                .and_then(|blob| parse.call1((&blob,)).map(|_| blob))
            {
                Ok(blob) => blob,
                Err(err) if err.is_instance_of::<PyException>(py) => continue,
                Err(err) => return Err(err),
            };
            let stem: String = pathname.call_method1("splitext", (filename,))?
                .get_item(0)?.call_method0("upper")?.extract()?;
            units.set_item(format!("{stem}.TPU"), blob)?;
        }
        let sources = PyDict::new(py);
        sources.set_item(&build_name, source)?;
        let mtime = parsed.getattr("build_time")?;
        let mtimes = if mtime.is_none() {
            none.clone()
        } else {
            let mtimes = PyDict::new(py);
            mtimes.set_item(&build_name, mtime)?;
            mtimes.into_any()
        };
        let kwargs = PyDict::new(py);
        kwargs.set_item("extra_units", units)?;
        kwargs.set_item("mtimes", mtimes)?;
        kwargs.set_item("objects", objects.unwrap_or(&none))?;
        if let Some(progress) = progress {
            progress.call1((format!("verify: rebuilding {name} (TPC {version})"),))?;
        }
        let out = match emu.getattr("compile_all")?.call((version, sources), Some(&kwargs)) {
            Ok(out) => out,
            Err(err) if err.is_instance_of::<PyFileNotFoundError>(py) => return no_compiler(),
            Err(err) => return Err(err),
        };
        let fresh = out.call_method1("get", (format!("{build_name}.TPU"),))?;
        if fresh.is_none() {
            return skipped(&ver, "rebuilt source does not compile");
        }
        if is_system.call1((name,))?.is_truthy()? {
            return skipped(&ver,
                "System is a reserved unit name (compile-checked as Systex, no byte-compare)");
        }
        PyTuple::new(py, [fresh, ver, none])
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(unit_far_entries, m)?)?;
        m.add_function(wrap_pyfunction!(sliced_block, m)?)?;
        m.add_function(wrap_pyfunction!(var_block_decl, m)?)?;
        m.add_function(wrap_pyfunction!(unit_objects, m)?)?;
        m.add_function(wrap_pyfunction!(verify_unit_rebuild, m)?)?;
        m.add_class::<ProcParam>()?;
        m.add_class::<ProcSig>()?;
        m.add_class::<FieldSym>()?;
        m.add_class::<TypeSym>()?;
        m.add_class::<ConstVarSym>()?;
        m.add_class::<Reloc>()?;
        m.add_class::<Block>()?;
        m.add_class::<Entry>()?;
        m.add_class::<ProcSym>()?;
        m.add_class::<VarSym>()?;
        m.add_class::<ConstSym>()?;
        m.add_class::<DataBlock>()?;
        m.add_class::<Tpu>()?;
        m.add_function(wrap_pyfunction!(hash_objects, m)?)?;
        m.add_function(wrap_pyfunction!(parse_sig_70, m)?)?;
        m.add_function(wrap_pyfunction!(parse_const, m)?)?;
        m.add_function(wrap_pyfunction!(parse_types_70, m)?)?;
        m.add_function(wrap_pyfunction!(parse_const_vars, m)?)?;
        m.add_function(wrap_pyfunction!(infer_consts, m)?)?;
        m.add_function(wrap_pyfunction!(file_records, m)?)?;
        m.add_function(wrap_pyfunction!(file_record_time, m)?)?;
        m.add_function(wrap_pyfunction!(parse_tpu, m)?)?;
        m.add_function(wrap_pyfunction!(repoint_init, m)?)?;
        m.add_function(wrap_pyfunction!(system_data_names, m)?)?;
        m.add_function(wrap_pyfunction!(strip_frame, m)?)?;
        m.add_function(wrap_pyfunction!(standins, m)?)?;
        m.add_function(wrap_pyfunction!(var_name_at, m)?)?;
        m.add_function(wrap_pyfunction!(const_name_at, m)?)?;
        m.add_function(wrap_pyfunction!(sys_data_at, m)?)?;
        m.add_function(wrap_pyfunction!(caret_sites, m)?)?;
        m.add_function(wrap_pyfunction!(predict_interface_ck, m)?)?;
        m.add_function(wrap_pyfunction!(read_debug_param_names, m)?)?;
        m.add_function(wrap_pyfunction!(r16_twin, m)?)?;
        m.add_function(wrap_pyfunction!(rol16, m)?)?;
        m.add_function(wrap_pyfunction!(system_symbols_bool, m)?)?;
        m.add_function(wrap_pyfunction!(reloc_at, m)?)?;
        m.add_function(wrap_pyfunction!(visible_texts, m)?)?;
        m.add_function(wrap_pyfunction!(texts, m)?)?;
        m.add_function(wrap_pyfunction!(array_decl, m)?)?;
        m.add_function(wrap_pyfunction!(is_system_unit, m)?)?;
        m.add_function(wrap_pyfunction!(is_ret, m)?)?;
        m.add_function(wrap_pyfunction!(tag_kind_twin, m)?)?;
        m.add_function(wrap_pyfunction!(entry_ranges, m)?)?;
        m.add_function(wrap_pyfunction!(looks_framed, m)?)?;
        m.add_function(wrap_pyfunction!(stack_check_len, m)?)?;
        m.add_function(wrap_pyfunction!(pop_push_cs, m)?)?;
        m.add_function(wrap_pyfunction!(block_insns, m)?)?;
        m.add_function(wrap_pyfunction!(alias_system_header, m)?)?;
        m.add_function(wrap_pyfunction!(is_ident_twin, m)?)?;
        m.add_function(wrap_pyfunction!(own_name_twin, m)?)?;
        m.add_function(wrap_pyfunction!(standin_name, m)?)?;
        m.add_function(wrap_pyfunction!(ident, m)?)?;
        m.add_function(wrap_pyfunction!(ctx_owner, m)?)?;
        m.add_function(wrap_pyfunction!(signed_target, m)?)?;
        m.add_function(wrap_pyfunction!(var_type_text, m)?)?;
        m.add_function(wrap_pyfunction!(const_value_text, m)?)?;
        m.add_function(wrap_pyfunction!(proc_ranges, m)?)?;
        m.add_function(wrap_pyfunction!(grouped, m)?)?;
        m.add_function(wrap_pyfunction!(system_refs_for, m)?)?;
        m.add_function(wrap_pyfunction!(mixed_var_lines, m)?)?;
        m.add_function(wrap_pyfunction!(elem_spell_twin, m)?)?;
        m.add_function(wrap_pyfunction!(stored_uses, m)?)?;
        m.add_function(wrap_pyfunction!(partition, m)?)?;
        m.add_function(wrap_pyfunction!(param_groups, m)?)?;
        m.add_function(wrap_pyfunction!(system_tpu_candidate, m)?)?;
        m.add_function(wrap_pyfunction!(const_text, m)?)?;
        m.add_function(wrap_pyfunction!(sibling_tpus, m)?)?;
        m.add_function(wrap_pyfunction!(ckscorer_score_twin, m)?)?;
        m.add_function(wrap_pyfunction!(callee_arity, m)?)?;
        m.add_function(wrap_pyfunction!(render_items, m)?)?;
        m.add_function(wrap_pyfunction!(stub_dangling_standins, m)?)?;
        m.add_function(wrap_pyfunction!(systemsymbols_bool, m)?)?;
        m.add_function(wrap_pyfunction!(system_public_offsets, m)?)?;
        m.add_function(wrap_pyfunction!(init_body_texts, m)?)?;
        m.add_function(wrap_pyfunction!(unit_body_texts, m)?)?;
        m.add_function(wrap_pyfunction!(block_shows_gplus, m)?)?;
        m.add_function(wrap_pyfunction!(hash_stream_twin, m)?)?;
        m.add_function(wrap_pyfunction!(load_system_symbols, m)?)?;
        m.add_function(wrap_pyfunction!(slice_gplus, m)?)?;
        m.add_function(wrap_pyfunction!(caret_target, m)?)?;
        m.add_function(wrap_pyfunction!(parse_array_desc, m)?)?;
        m.add_function(wrap_pyfunction!(block_var_lines, m)?)?;
        m.add_function(wrap_pyfunction!(sliced_entry, m)?)?;
        m.add_function(wrap_pyfunction!(called_entries, m)?)?;
        m.add_function(wrap_pyfunction!(needs_forward, m)?)?;
        m.add_function(wrap_pyfunction!(type_decl_lines, m)?)?;
        m.add_function(wrap_pyfunction!(proc_is_function, m)?)?;
        Ok(())
    }
}
