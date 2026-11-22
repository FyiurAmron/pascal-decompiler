//! SpanView + ProbeCtx + Val: the M1 FFI boundary (see docs/rust-porting-todo.md).
//!
//! Hot matchers take `(insns, pos)` plus context maps, so per-call
//! list conversion would lose. Instead each analyzed span builds
//! one `SpanView` (a mirror of the `Insn` list) plus one
//! `ProbeCtx` (the context maps) once, and probes are cheap
//! `(view, ctx, pos)` calls. Twins return `None` on a miss or a
//! `Val` tree on a hit; only hits pay Python-object conversion.

use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyNone, PySet, PyTuple};
use std::collections::{HashMap, HashSet};

/// Mirror of `tpdecomp.disasm.Insn` (only the fields matchers read,
/// plus `addr` for future slices; `Insn` objects are never mutated,
/// so the mirror cannot go stale within a span).
#[derive(Clone, Debug)]
pub struct MInsn {
    pub addr: i64,
    pub raw: Vec<u8>,
    pub mnemonic: String,
    pub op_str: String,
    pub reloc: bool,
    pub branch_target: Option<i64>,
    pub far_call: Option<(i64, i64)>,
    pub id: i64,
}

/// Convert a plain Insn sequence (attribute reads).
/// Shared by the S1 and S2 subsystem bridges.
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
        });
    }
    Ok(insns)
}

impl MInsn {
    /// Exact `Insn.text`: `f"{mnemonic} {op_str}".strip()`.
    pub fn text(&self) -> String {
        let joined = format!("{} {}", self.mnemonic, self.op_str);
        joined.trim_matches(py_space).to_string()
    }

    pub fn end(&self) -> i64 {
        self.addr + self.raw.len() as i64
    }
}

/// Python `str.strip()` character set: Rust `char::is_whitespace`
/// plus the ASCII/C1 controls Python strips that Unicode
/// `White_Space` omits.
pub(crate) fn py_space(c: char) -> bool {
    matches!(
        c,
        ' ' | '\t' | '\n' | '\r' | '\x0B' | '\x0C'
            | '\x1C' | '\x1D' | '\x1E' | '\x1F' | '\u{85}'
    ) || c.is_whitespace()
}

/// One analyzed span's instructions, built once per span.
#[pyclass]
pub struct SpanView {
    pub insns: Vec<MInsn>,
    /// `id()` of the mirrored Python list (stale-context guard).
    #[pyo3(get)]
    pub source_id: usize,
}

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
            });
        }
        Ok(SpanView { insns, source_id })
    }

    fn len(&self) -> usize {
        self.insns.len()
    }
}

/// The context maps matchers consult, built once per span next to
/// the view. Only `HelperShape.name` is ever read (audit), so the
/// helper map keeps offset -> name only.
#[pyclass]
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
