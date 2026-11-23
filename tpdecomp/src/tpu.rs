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
fn parse_tpu(py: Python<'_>, data: &[u8]) -> PyResult<Tpu> {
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

pub mod bridge {
    use super::*;

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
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
        Ok(())
    }
}
