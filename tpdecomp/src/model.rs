//! Small immutable data records the engine reads.
//!
//! Each record keeps the fields the matchers consult. `SigMirror` and
//! `HelperMirror` carry every field for the span rows.

/// The `Signature` fields matchers read: entry name plus the
/// Boolean-result flag (`extract_signatures_from_tpus.Signature`
/// carries more, but rows only consult these two).
#[derive(Clone, Debug)]
pub struct SigMin {
    pub name: String,
    pub returns_bool: bool,
}

/// One parameter slot of a routine.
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
}

/// A record array layout: count, stride, fields and lower bound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordLayoutMirror {
    pub count: i64,
    pub stride: i64,
    pub fields: Vec<(i64, String, Option<i64>)>,
    pub lo: i64,
}

impl RecordLayoutMirror {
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
}
