//! Mirrors of small Python data records the engine reads.
//!
//! Each mirror keeps exactly the fields twins consult (the
//! per-function audit decides); pass-through values the engine
//! never inspects stay on the Python side. All mirrors are
//! immutable: rows never mutate records, only engine-owned
//! accumulators.
//!
//! S1b keeps full mirrors (`SigMirror`, `HelperMirror`) next to
//! the older minimal ones: the span engine consults every
//! field across its 156 rows, so partial mirrors would only
//! defer the same converter work.

#[cfg(feature = "python")]
use pyo3::prelude::*;
#[cfg(feature = "python")]
use pyo3::types::PyAny;

/// The `Signature` fields matchers read: entry name plus the
/// Boolean-result flag (`extract_signatures_from_tpus.Signature`
/// carries more, but rows only consult these two).
#[derive(Clone, Debug)]
pub struct SigMin {
    pub name: String,
    pub returns_bool: bool,
}

/// Mirror of `reconstruct.ParamSlot` (all seven fields; rows
/// consult offset/size/is_var/typename/capacity/is_link/is_result
/// across the engine, so the mirror is complete from the start).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamSlotMirror {
    pub offset: i64,
    pub size: i64,
    pub is_var: bool,
    pub typename: String,
    pub capacity: Option<i64>,
    pub is_link: bool,
    pub is_result: bool,
}

impl ParamSlotMirror {
    /// Convert one `reconstruct.ParamSlot` (attribute reads only;
    /// `capacity`/`is_link`/`is_result` carry defaults, so a
    /// missing attribute falls back the way the dataclass does).
    #[cfg(feature = "python")]
    pub fn from_py(obj: &Bound<PyAny>) -> PyResult<Self> {
        let capacity: Option<i64> = obj.getattr("capacity")?.extract()?;
        Ok(ParamSlotMirror {
            offset: obj.getattr("offset")?.extract()?,
            size: obj.getattr("size")?.extract()?,
            is_var: obj.getattr("is_var")?.extract()?,
            typename: obj.getattr("typename")?.extract()?,
            capacity,
            is_link: obj.getattr("is_link").map_or(Ok(false), |v| v.extract())?,
            is_result: obj.getattr("is_result").map_or(Ok(false), |v| v.extract())?,
        })
    }
}

/// Full mirror of `extract_signatures_from_tpus.Signature`
/// (all ten fields; rows consult name/nargs/params/result_tag/
/// arg_bytes/returns_bool across the engine, and the rest rides
/// along so the converter never depends on a field audit).
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct SigMirror {
    pub unit: String,
    pub name: String,
    pub entry: i64,
    pub nargs: i64,
    pub params: Vec<(i64, i64)>,
    pub result_tag: Option<i64>,
    pub arg_bytes: Option<i64>,
    pub returns_bool: bool,
    pub build: String,
    pub source: String,
}

impl SigMirror {
    /// Convert one `Signature` (attribute reads only).
    #[cfg(feature = "python")]
    pub fn from_py(obj: &Bound<PyAny>) -> PyResult<Self> {
        let raw_params: Vec<(i64, i64)> =
            obj.getattr("params")?.extract()?;
        Ok(SigMirror {
            unit: obj.getattr("unit")?.extract()?,
            name: obj.getattr("name")?.extract()?,
            entry: obj.getattr("entry")?.extract()?,
            nargs: obj.getattr("nargs")?.extract()?,
            params: raw_params,
            result_tag: obj.getattr("result_tag")?.extract()?,
            arg_bytes: obj.getattr("arg_bytes")?.extract()?,
            returns_bool: obj.getattr("returns_bool")?.extract()?,
            build: obj.getattr("build")?.extract()?,
            source: obj.getattr("source")?.extract()?,
        })
    }
}

/// Mirror of `unit_reconstruct.RecordLayout`: the (count,
/// stride, fields) tuple plus the `lo` lower bound (plain
/// tuples default it to 0, exactly like `_layout_lo`'s
/// getattr).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordLayoutMirror {
    pub count: i64,
    pub stride: i64,
    pub fields: Vec<(i64, String, Option<i64>)>,
    pub lo: i64,
}

impl RecordLayoutMirror {
    /// Convert one layout (tuple positionally, `lo` by
    /// attribute with a 0 default for plain tuples).
    #[cfg(feature = "python")]
    pub fn from_py(obj: &Bound<PyAny>) -> PyResult<Self> {
        let tuple: (i64, i64, Vec<(i64, String, Option<i64>)>) =
            obj.extract()?;
        let lo: i64 =
            obj.getattr("lo").map_or(Ok(0), |v| v.extract())?;
        Ok(RecordLayoutMirror {
            count: tuple.0,
            stride: tuple.1,
            fields: tuple.2,
            lo,
        })
    }
}

/// Full mirror of `helpers.HelperShape` (all four fields).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelperMirror {
    pub name: String,
    pub pops: i64,
    pub framed: bool,
    pub note: String,
}

impl HelperMirror {
    /// Convert one `HelperShape` (attribute reads only).
    #[cfg(feature = "python")]
    pub fn from_py(obj: &Bound<PyAny>) -> PyResult<Self> {
        Ok(HelperMirror {
            name: obj.getattr("name")?.extract()?,
            pops: obj.getattr("pops")?.extract()?,
            framed: obj.getattr("framed")?.extract()?,
            note: obj.getattr("note")?.extract()?,
        })
    }
}
