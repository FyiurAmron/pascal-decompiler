//! SpanView + ProbeCtx + Val: the M1 FFI boundary (see docs/rust-porting-todo.md).
//!
//! Hot matchers take `(insns, pos)` plus context maps, so per-call
//! list conversion would lose. Instead each analyzed span builds
//! one `SpanView` (a mirror of the `Insn` list) plus one
//! `ProbeCtx` (the context maps) once, and probes are cheap
//! `(view, ctx, pos)` calls. Twins return `None` on a miss or a
//! `Val` tree on a hit; only hits pay Python-object conversion.

#[cfg(feature = "python")]
use pyo3::prelude::*;
#[cfg(feature = "python")]
use pyo3::types::{PyBytes, PyDict, PyList, PyNone, PySet, PyTuple};
use std::collections::{HashMap, HashSet};

pub use crate::s6::MInsn;
pub(crate) use crate::s6::py_space;

/// Convert a plain Insn sequence (attribute reads).
/// Shared by the S1 and S2 subsystem bridges.
#[cfg(feature = "python")]
pub fn insns_from_list(obj: &Bound<PyAny>) -> PyResult<Vec<MInsn>> {
    let mut insns = Vec::new();
    for item in obj.try_iter()? {
        let ins = item?;
        insns.push(MInsn {
            addr: ins.getattr("addr")?.extract()?,
            raw: ins.getattr("raw")?.extract::<Vec<u8>>()?,
            mnemonic: ins.getattr("mnemonic")?.extract()?,
            op_str: ins.getattr("op_str")?.extract()?,
            reloc: ins.getattr("reloc")?.extract()?,
            branch_target: ins.getattr("branch_target")?.extract()?,
            far_call: ins.getattr("far_call")?.extract()?,
            id: ins.getattr("id")?.extract()?,
            original: None,
        });
    }
    Ok(insns)
}

/// One analyzed span's instructions, built once per span.
#[cfg_attr(feature = "python", pyclass)]
pub struct SpanView {
    pub insns: Vec<MInsn>,
    /// `id()` of the mirrored Python list (stale-context guard).
    pub source_id: usize,
}

impl SpanView {
    pub fn snapshot(insns: &[MInsn], source_id: usize, enabled: bool) -> Option<Self> {
        enabled.then(|| Self { insns: insns.to_vec(), source_id })
    }

    pub fn matches_source(&self, source_id: usize, count: usize) -> bool {
        self.source_id == source_id && self.insns.len() == count
    }
}

pub fn accelerator_enabled(available: bool, setting: Option<&str>) -> bool {
    available && setting != Some("0")
}

/// Select the preserved span only while its source identity and length match.
pub fn probe_source<'a>(
    scope: Option<&'a SpanView>, source_id: usize, insns: &'a [MInsn],
) -> (bool, &'a [MInsn]) {
    match scope.filter(|view| view.matches_source(source_id, insns.len())) {
        Some(view) => (true, &view.insns),
        None => (false, insns),
    }
}

#[cfg(all(test, not(feature = "python")))]
mod native_accel_routing {
    use super::*;
    use crate::{m1, s1a, s6::disassemble_rs};

    fn instructions(bytes: &[u8]) -> Vec<MInsn> {
        disassemble_rs(bytes, 0, &HashSet::new())
    }

    // Standalone tests cover the snapshot guard and both source slices.
    // The Python shim's environment and dispatch counters belong to its own suite.
    #[test]
    fn accel_fallback_when_disabled() {
        let insns = instructions(b"\xc7\x06\x50\x00\x05\x00");
        let enabled = accelerator_enabled(true, Some("0"));
        assert!(!enabled);
        let scope = SpanView::snapshot(&insns, 1, enabled);
        let (probed, source) = probe_source(scope.as_ref(), 1, &insns);
        assert!(!probed);
        assert!(std::ptr::eq(source, insns.as_slice()));
        assert_eq!(s1a::word_const_assign(&source[0]), Some((0x50, 5)));
    }

    #[test]
    #[ignore = "standalone no-op: no optional accelerator"]
    fn accel_enabled_by_default() {
        // Standalone Rust has no optional accelerator to enable.
    }

    #[test]
    fn accel_path_pins_routing() {
        let insns = instructions(b"\x8d\x7e\xf0\x16\x57");
        let scope = SpanView::snapshot(&insns, 1, true).unwrap();
        let other = SpanView::snapshot(&instructions(b"\x90"), 2, true).unwrap();
        for (scope, expected_probe) in [(Some(&scope), true), (None, false), (Some(&other), false)] {
            let (probed, source) = probe_source(scope, 1, &insns);
            assert_eq!(probed, expected_probe);
            let expected_source = if expected_probe { scope.unwrap().insns.as_slice() } else { &insns };
            assert!(std::ptr::eq(source, expected_source));
            assert_eq!(m1::lea_str_arm(source, 0), Some((16, 5)));
        }
    }

    #[test]
    fn route_falls_back_when_list_grows() {
        let mut insns = instructions(b"\x8d\x7e\xf0\x16\x57");
        let scope = SpanView::snapshot(&insns, 1, true).unwrap();
        insns.extend(instructions(b"\x90"));
        let (probed, source) = probe_source(Some(&scope), 1, &insns);
        assert!(!probed);
        assert_eq!(source.len(), 4);
        assert_eq!(source[3].raw, b"\x90");
        assert!(std::ptr::eq(source, insns.as_slice()));
        assert_eq!(m1::lea_str_arm(source, 0), Some((16, 5)));
    }

    #[test]
    fn span_context_fallback_without_rust() {
        let insns = instructions(b"\x8d\x76\xf0\x16\x57");
        let scope = SpanView::snapshot(&insns, 1, accelerator_enabled(true, Some("0")));
        assert!(scope.is_none());
        let (probed, source) = probe_source(scope.as_ref(), 1, &insns);
        assert!(!probed);
        assert!(std::ptr::eq(source, insns.as_slice()));
        assert_eq!(m1::lea_str_arm(source, 0), None);
    }
}

#[cfg(feature = "python")]
#[pymethods]
impl SpanView {
    /// Build from `(addr, raw, mnemonic, op_str, reloc,
    /// branch_target, far_call)` tuples (a Python list comprehension
    /// assembles them; tuple indexing beats per-field getattr).
    #[new]
    fn new(rows: &Bound<PyList>, source_id: usize) -> PyResult<Self> {
        let mut insns = Vec::with_capacity(rows.len());
        for row in rows.iter() {
            let row = row.cast::<PyTuple>()?;
            let far: Option<(i64, i64)> = row.get_item(6)?.extract()?;
            insns.push(MInsn {
                addr: row.get_item(0)?.extract()?,
                raw: row.get_item(1)?.extract::<Vec<u8>>()?,
                mnemonic: row.get_item(2)?.extract()?,
                op_str: row.get_item(3)?.extract()?,
                reloc: row.get_item(4)?.extract()?,
                branch_target: row.get_item(5)?.extract()?,
                far_call: far,
                id: row.get_item(7)?.extract()?,
                original: None,
            });
        }
        Ok(SpanView { insns, source_id })
    }

    fn len(&self) -> usize {
        self.insns.len()
    }

    #[getter]
    fn source_id(&self) -> usize {
        self.source_id
    }

}

/// Argument shape checks shared by the standalone and Python-facing probes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeArgsError {
    Value,
    Index,
    Type,
}

#[cfg(feature = "python")]
impl From<ProbeArgsError> for PyErr {
    fn from(error: ProbeArgsError) -> Self {
        match error {
            ProbeArgsError::Value => pyo3::exceptions::PyValueError::new_err("bad probe arguments"),
            ProbeArgsError::Index => pyo3::exceptions::PyIndexError::new_err("probe index out of range"),
            ProbeArgsError::Type => pyo3::exceptions::PyTypeError::new_err("bad probe argument type"),
        }
    }
}

pub fn check_probe_arity(len: usize, expected: usize) -> Result<(), ProbeArgsError> {
    if len == expected { Ok(()) } else { Err(ProbeArgsError::Value) }
}

/// The context maps matchers consult, built once per span next to
/// the view. Only `HelperShape.name` is ever read (audit), so the
/// helper map keeps offset -> name only.
#[cfg_attr(feature = "python", pyclass)]
pub struct ProbeCtx {
    pub helper_names: HashMap<i64, String>,
    pub span_starts: HashSet<i64>,
    pub ret_bytes: HashMap<i64, i64>,
    pub cross_bytes: Option<HashMap<i64, i64>>,
    /// `id()`s of the mirrored Python maps (stale-context guard);
    /// `None` where the probe passes `None`.
    pub helpers_id: usize,
    pub starts_id: usize,
    pub ret_id: usize,
    pub cross_id: Option<usize>,
}

#[cfg(feature = "python")]
#[pymethods]
impl ProbeCtx {
    #[new]
    fn new(
        helpers: &Bound<PyDict>,
        span_starts: &Bound<PySet>,
        ret_bytes: &Bound<PyDict>,
        helpers_id: usize,
        starts_id: usize,
        ret_id: usize,
        cross_bytes: Option<&Bound<PyDict>>,
        cross_id: Option<usize>,
    ) -> PyResult<Self> {
        let mut helper_names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let name: String = value.getattr("name")?.extract()?;
            helper_names.insert(key.extract::<i64>()?, name);
        }
        let mut starts = HashSet::with_capacity(span_starts.len());
        for item in span_starts.iter() {
            starts.insert(item.extract::<i64>()?);
        }
        let mut rets = HashMap::with_capacity(ret_bytes.len());
        for (key, value) in ret_bytes.iter() {
            rets.insert(key.extract::<i64>()?, value.extract::<i64>()?);
        }
        let cross = match cross_bytes {
            Some(dict) => {
                let mut map = HashMap::with_capacity(dict.len());
                for (key, value) in dict.iter() {
                    map.insert(
                        key.extract::<i64>()?,
                        value.extract::<i64>()?,
                    );
                }
                Some(map)
            }
            None => None,
        };
        Ok(ProbeCtx {
            helper_names,
            span_starts: starts,
            ret_bytes: rets,
            cross_bytes: cross,
            helpers_id,
            starts_id,
            ret_id,
            cross_id,
        })
    }
}

/// A dynamically shaped hit value: nested tuples/lists of ints,
/// strings, bytes, and bools, converted to Python objects on
/// hits only.
#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Int(i64),
    Str(String),
    Bytes(Vec<u8>),
    Bool(bool),
    None,
    Tuple(Vec<Val>),
    List(Vec<Val>),
}

#[cfg(feature = "python")]
impl<'py> IntoPyObject<'py> for Val {
    type Target = pyo3::types::PyAny;
    type Output = Bound<'py, Self::Target>;
    type Error = PyErr;

    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, PyErr> {
        match self {
            Val::Int(v) => Ok(v.into_pyobject(py)?.into_any()),
            Val::Str(v) => Ok(v.into_pyobject(py)?.into_any()),
            Val::Bytes(v) => Ok(PyBytes::new(py, &v).into_any()),
            Val::Bool(v) => {
                Ok(v.into_pyobject(py)?.to_owned().into_any())
            }
            Val::None => Ok(PyNone::get(py).to_owned().into_any()),
            Val::Tuple(items) => {
                let objs: Vec<Bound<PyAny>> = items
                    .into_iter()
                    .map(|v| v.into_pyobject(py))
                    .collect::<Result<_, _>>()?;
                Ok(PyTuple::new(py, objs)?.into_any())
            }
            Val::List(items) => {
                let objs: Vec<Bound<PyAny>> = items
                    .into_iter()
                    .map(|v| v.into_pyobject(py))
                    .collect::<Result<_, _>>()?;
                Ok(PyList::new(py, objs)?.into_any())
            }
        }
    }
}

/// True when a wanted prefix byte leads the instruction (twin of
/// `disasm._has_pfx`; see it for why a membership test is wrong).
pub fn has_pfx(raw: &[u8], want: &[u8]) -> bool {
    for byte in raw {
        if want.contains(byte) {
            return true;
        }
        if !matches!(
            byte,
            0xF0 | 0xF2 | 0xF3 | 0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65 | 0x66 | 0x67
        ) {
            return false;
        }
    }
    false
}

/// `insns[i]` with Python negative-index wrap. Over-range panics
/// (the Python originals guard every access, so this only fires on
/// inputs that crash Python too - loud either way, never silent).
pub fn at(insns: &[MInsn], i: i64) -> &MInsn {
    let n = insns.len() as i64;
    let j = if i < 0 { n + i } else { i };
    &insns[j as usize]
}

/// Python slice bounds `[a:b]` clamped exactly (negatives wrap,
/// over-range clamps, start > stop gives empty).
fn clamped(n: i64, a: i64, b: i64) -> (usize, usize) {
    let lo = if a < 0 {
        0.max(n + a)
    } else {
        a.min(n)
    };
    let hi = if b < 0 {
        0.max(n + b)
    } else {
        b.min(n)
    };
    let lo = lo as usize;
    let hi = hi as usize;
    if lo > hi {
        (lo, lo)
    } else {
        (lo, hi)
    }
}

/// `insns[a:b]` iterated (never fails, may be empty).
pub fn slice_span(insns: &[MInsn], a: i64, b: i64) -> &[MInsn] {
    let (lo, hi) = clamped(insns.len() as i64, a, b);
    &insns[lo..hi]
}

/// `x, y, z = insns[pos:pos + 3]`: unpack panics unless the
/// clamped slice holds exactly 3 (mirrors ValueError loudly).
pub fn slice3(insns: &[MInsn], pos: i64) -> [&MInsn; 3] {
    let part = slice_span(insns, pos, pos + 3);
    assert!(part.len() == 3, "slice3 unpack of {}", part.len());
    [&part[0], &part[1], &part[2]]
}

/// `x, y = insns[pos:pos + 2]`: unpack panics unless exactly 2.
pub fn slice2(insns: &[MInsn], pos: i64) -> [&MInsn; 2] {
    let part = slice_span(insns, pos, pos + 2);
    assert!(part.len() == 2, "slice2 unpack of {}", part.len());
    [&part[0], &part[1]]
}

/// `a, b, c, d = insns[pos:pos + 4]`: unpack panics unless exactly 4.
pub fn slice4(insns: &[MInsn], pos: i64) -> [&MInsn; 4] {
    let part = slice_span(insns, pos, pos + 4);
    assert!(part.len() == 4, "slice4 unpack of {}", part.len());
    [&part[0], &part[1], &part[2], &part[3]]
}

/// `a, b, c, d, e = insns[pos:pos + 5]`: unpack panics unless exactly 5.
pub fn slice5(insns: &[MInsn], pos: i64) -> [&MInsn; 5] {
    let part = slice_span(insns, pos, pos + 5);
    assert!(part.len() == 5, "slice5 unpack of {}", part.len());
    [&part[0], &part[1], &part[2], &part[3], &part[4]]
}

/// Six-unpack; panics unless exactly 6.
pub fn slice6(insns: &[MInsn], pos: i64) -> [&MInsn; 6] {
    let part = slice_span(insns, pos, pos + 6);
    assert!(part.len() == 6, "slice6 unpack of {}", part.len());
    [&part[0], &part[1], &part[2], &part[3], &part[4], &part[5]]
}

/// Eight-unpack; panics unless exactly 8.
pub fn slice8(insns: &[MInsn], pos: i64) -> [&MInsn; 8] {
    let part = slice_span(insns, pos, pos + 8);
    assert!(part.len() == 8, "slice8 unpack of {}", part.len());
    [
        &part[0], &part[1], &part[2], &part[3], &part[4], &part[5], &part[6],
        &part[7],
    ]
}

macro_rules! slice_n {
    ($name:ident, $n:literal) => {
        /// Unpack of exactly $n; panics otherwise.
        pub fn $name(insns: &[MInsn], pos: i64) -> [&MInsn; $n] {
            let part = slice_span(insns, pos, pos + $n);
            assert!(part.len() == $n);
            std::array::from_fn(|i| &part[i])
        }
    };
}

slice_n!(slice11, 11);
slice_n!(slice13, 13);

/// Convert a plain Python value (int/bool/str/bytes/None/
/// tuple/list of those) into a `Val`. Anything else (floats,
/// dicts, custom objects) errors loudly: twins model their
/// inputs exactly, so an exotic value means the model - or the
/// test - is wrong, never a silent coercion.
#[cfg(feature = "python")]
pub fn val_from_py(obj: &Bound<PyAny>) -> PyResult<Val> {
    use pyo3::types::{PyBool, PyBytes, PyFloat, PyList, PyString, PyTuple};
    if obj.is_instance_of::<PyBool>() {
        return Ok(Val::Bool(obj.extract::<bool>()?));
    }
    if let Ok(v) = obj.extract::<i64>() {
        return Ok(Val::Int(v));
    }
    if obj.is_instance_of::<PyString>() {
        return Ok(Val::Str(obj.extract::<String>()?));
    }
    if obj.is_instance_of::<PyBytes>() {
        return Ok(Val::Bytes(obj.extract::<Vec<u8>>()?));
    }
    if obj.is_none() {
        return Ok(Val::None);
    }
    if let Ok(tuple) = obj.cast::<PyTuple>() {
        let mut items = Vec::with_capacity(tuple.len());
        for item in tuple.iter() {
            items.push(val_from_py(&item)?);
        }
        return Ok(Val::Tuple(items));
    }
    if let Ok(list) = obj.cast::<PyList>() {
        let mut items = Vec::with_capacity(list.len());
        for item in list.iter() {
            items.push(val_from_py(&item)?);
        }
        return Ok(Val::List(items));
    }
    if obj.is_instance_of::<PyFloat>() {
        return Err(pyo3::exceptions::PyTypeError::new_err(
            "float has no Val: extend the twin's model",
        ));
    }
    Err(pyo3::exceptions::PyTypeError::new_err(
        "unsupported Val input",
    ))
}

/// `int.from_bytes(b, "little")`; empty gives 0. Over 8 bytes
/// or over `i64::MAX` panics (every site passes <= 2 bytes, so
/// this only fires on inputs Python itself could never feed it).
pub fn u_le(b: &[u8]) -> i64 {
    assert!(b.len() <= 8, "u_le over 8 bytes");
    let mut v: u64 = 0;
    for (i, byte) in b.iter().enumerate() {
        v |= (*byte as u64) << (8 * i);
    }
    i64::try_from(v).expect("u_le exceeds i64")
}

/// `int.from_bytes(b, "little", signed=True)`.
pub fn i_le(b: &[u8]) -> i64 {
    assert!(b.len() <= 8, "i_le over 8 bytes");
    let v = u_le(b);
    let bits = b.len() * 8;
    if bits == 0 {
        0
    } else {
        (v << (64 - bits)) >> (64 - bits)
    }
}
