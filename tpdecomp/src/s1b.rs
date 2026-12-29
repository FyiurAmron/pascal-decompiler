//! S1b: the unit span engine (`unit_reconstruct._span_shapes`).
//!
//! The span engine is the second vertical slice: one bridge call
//! per span drives all 156 shape rows plus the scan loop and the
//! post-scan tail in Rust, with no per-row Python round trips.
//! This module mirrors the engine state exactly:
//!
//! * `Found` twins `_SpanShapes` (13 sinks, insertion-ordered);
//! * `SpanCtx` twins `_SpanCtx` (50 fields, converted once);
//! * `Engine` owns instructions, ctx, found, and the consumed
//!   set, and steps rows by table name for the lockstep tests.
//!
//! Row verdicts twin the `_drive_scan` protocol: `Next` falls
//! through, `Skip` advances one position, `Abort` fails the
//! scan, `Commit(stop)` claims through stop. The `_rolled_back`
//! wrapper (truncate `found.order` on any non-commit) lives in
//! the engine step path, exactly once per row call.

use std::collections::{HashMap, HashSet};

use crate::shared::Shared;

use indexmap::IndexMap;
#[cfg(feature = "python")]
use pyo3::prelude::*;
#[cfg(feature = "python")]
use pyo3::types::{PyAny, PyDict, PyList, PySet};

use crate::model::{HelperMirror, ParamSlotMirror, RecordLayoutMirror,
                         SigMirror};
#[cfg(feature = "python")]
use crate::s1b_nest::{StrOperand, TablePart};
use crate::s1a;
use crate::span::{MInsn, has_pfx};
use crate::x86_ids::{X86_INS_CALL};

/// One `case` arm: (test addr, body addr, body end, exit jmp
/// addr or None, label text).
pub type CaseArm = (i64, i64, i64, Option<i64>, String);

/// Twin of `unit_reconstruct._SpanShapes`: converted statements
/// of one span body, keyed by start address. Every map is
/// insertion-ordered: rows and the tail iterate sinks in commit
/// order (`list(found.gotos)`, `found.flats.items()`), so a
/// hash map would scramble the scan.
#[derive(Clone, Debug, Default)]
pub struct Found {
    /// Packed frame aliases referenced by committed unit statements.
    pub array_refs: HashSet<(i64, String)>,
    /// Two adjacent frame words used exclusively as a node pointer.
    pub node_local: Option<i64>,
    /// The entire four-byte frame is the compiler's WITH pointer.
    pub with_frame: bool,
    /// addr -> (stop, statement lines).
    pub flats: IndexMap<i64, (i64, Vec<String>)>,
    /// Extra statement-part cost for grouped file writes.
    pub write_costs: HashMap<i64, f64>,
    /// addr -> (target, statement, header stop).
    pub conds: IndexMap<i64, (i64, String, i64)>,
    /// addr -> (else_start, join, tail_start).
    pub elses: IndexMap<i64, (i64, i64, i64)>,
    /// addr -> (head, t, statement lines).
    pub ors: IndexMap<i64, (i64, i64, Vec<String>)>,
    /// addr -> (top, rep_stop, statement).
    pub repeats: IndexMap<i64, (i64, i64, String)>,
    /// addr -> (target, statement, end).
    pub gotos: IndexMap<i64, (i64, String, i64)>,
    /// head -> (body start, tail start, end, header text,
    /// counter depth, signed, limit depth).
    pub fors: IndexMap<i64, (i64, i64, i64, String, Option<i64>, bool, Option<i64>)>,
    /// selector -> (first test, end, header, arms, else or None).
    pub cases: IndexMap<i64, (i64, i64, String, Vec<CaseArm>, Option<i64>)>,
    pub eof_targets: HashSet<i64>,
    pub dropped: HashSet<i64>,
    pub order: Vec<i64>,
    pub pool: Vec<String>,
    pub crossed: HashSet<(i64, i64)>,
}

/// Extract one `(stop, lines)` flat entry.
#[cfg(feature = "python")]
fn flat_from_py(value: &Bound<PyAny>) -> PyResult<(i64, Vec<String>)> {
    let tuple: (i64, Vec<String>) = value.extract()?;
    Ok(tuple)
}

/// Convert a live `_SpanShapes` into the mirror (lockstep state
/// injection; every sink converts in iteration order).
#[cfg(feature = "python")]
pub fn found_from_py(obj: &Bound<PyAny>) -> PyResult<Found> {
    let get = |name: &str| obj.getattr(name);
    let mut found = Found::default();
    let flats: Bound<PyDict> = get("flats")?.extract()?;
    for (key, value) in flats.iter() {
        let addr: i64 = key.extract()?;
        found.flats.insert(addr, flat_from_py(&value)?);
    }
    let conds: Bound<PyDict> = get("conds")?.extract()?;
    for (key, value) in conds.iter() {
        let addr: i64 = key.extract()?;
        let entry: (i64, String, i64) = value.extract()?;
        found.conds.insert(addr, entry);
    }
    let elses: Bound<PyDict> = get("elses")?.extract()?;
    for (key, value) in elses.iter() {
        let addr: i64 = key.extract()?;
        let entry: (i64, i64, i64) = value.extract()?;
        found.elses.insert(addr, entry);
    }
    let ors: Bound<PyDict> = get("ors")?.extract()?;
    for (key, value) in ors.iter() {
        let addr: i64 = key.extract()?;
        let entry: (i64, i64, Vec<String>) = value.extract()?;
        found.ors.insert(addr, entry);
    }
    let repeats: Bound<PyDict> = get("repeats")?.extract()?;
    for (key, value) in repeats.iter() {
        let addr: i64 = key.extract()?;
        let entry: (i64, i64, String) = value.extract()?;
        found.repeats.insert(addr, entry);
    }
    let gotos: Bound<PyDict> = get("gotos")?.extract()?;
    for (key, value) in gotos.iter() {
        let addr: i64 = key.extract()?;
        let entry: (i64, String, i64) = value.extract()?;
        found.gotos.insert(addr, entry);
    }
    let fors: Bound<PyDict> = get("fors")?.extract()?;
    for (key, value) in fors.iter() {
        let addr: i64 = key.extract()?;
        let entry: (i64, i64, i64, String, Option<i64>, bool, Option<i64>) =
            value.extract()?;
        found.fors.insert(addr, entry);
    }
    let cases: Bound<PyDict> = get("cases")?.extract()?;
    for (key, value) in cases.iter() {
        let addr: i64 = key.extract()?;
        let entry: (i64, i64, String, Vec<CaseArm>, Option<i64>) =
            value.extract()?;
        found.cases.insert(addr, entry);
    }
    let eof_targets: HashSet<i64> = get("eof_targets")?.extract()?;
    found.eof_targets = eof_targets;
    let dropped: HashSet<i64> = get("dropped")?.extract()?;
    found.dropped = dropped;
    found.order = get("order")?.extract()?;
    found.pool = get("pool")?.extract()?;
    let crossed: HashSet<(i64, i64)> = get("crossed")?.extract()?;
    found.crossed = crossed;
    Ok(found)
}

/// Build a live `_SpanShapes` from the mirror (lockstep compare
/// and the final bridge return; dicts fill in mirror order so
/// insertion order survives the round trip).
#[cfg(feature = "python")]
pub fn found_to_py(py: Python<'_>, found: &Found) -> PyResult<Py<PyAny>> {
    let module = py.import("tpdecomp.unit_reconstruct")?;
    let cls = module.getattr("_SpanShapes")?;
    let obj = cls.call0()?;
    let flats = PyDict::new(py);
    for (addr, (stop, lines)) in found.flats.iter() {
        flats.set_item(addr, (stop, lines))?;
    }
    obj.setattr("flats", flats)?;
    let conds = PyDict::new(py);
    for (addr, entry) in found.conds.iter() {
        conds.set_item(addr, entry)?;
    }
    obj.setattr("conds", conds)?;
    let elses = PyDict::new(py);
    for (addr, entry) in found.elses.iter() {
        elses.set_item(addr, entry)?;
    }
    obj.setattr("elses", elses)?;
    let ors = PyDict::new(py);
    for (addr, entry) in found.ors.iter() {
        ors.set_item(addr, entry)?;
    }
    obj.setattr("ors", ors)?;
    let repeats = PyDict::new(py);
    for (addr, entry) in found.repeats.iter() {
        repeats.set_item(addr, entry)?;
    }
    obj.setattr("repeats", repeats)?;
    let gotos = PyDict::new(py);
    for (addr, entry) in found.gotos.iter() {
        gotos.set_item(addr, entry)?;
    }
    obj.setattr("gotos", gotos)?;
    let fors = PyDict::new(py);
    for (addr, entry) in found.fors.iter() {
        fors.set_item(addr, entry)?;
    }
    obj.setattr("fors", fors)?;
    let cases = PyDict::new(py);
    for (addr, entry) in found.cases.iter() {
        let (chain, end, header, arms, else_addr) = entry;
        let arms = pyo3::types::PyTuple::new(
            py,
            arms.iter().map(|arm| {
                (arm.0, arm.1, arm.2, arm.3, arm.4.clone())
            }),
        )?;
        cases.set_item(
            addr,
            (chain, end, header.clone(), arms, *else_addr),
        )?;
    }
    obj.setattr("cases", cases)?;
    let eof_targets = PySet::new(py, found.eof_targets.iter())?;
    obj.setattr("eof_targets", eof_targets)?;
    let dropped = PySet::new(py, found.dropped.iter())?;
    obj.setattr("dropped", dropped)?;
    obj.setattr("order", PyList::new(py, found.order.iter())?)?;
    obj.setattr("pool", PyList::new(py, found.pool.iter())?)?;
    let crossed = PySet::new(py, found.crossed.iter())?;
    obj.setattr("crossed", crossed)?;
    Ok(obj.into())
}

/// One `vsink` kind vote: `("var", offset, kind)` cast by
/// argument rendering, or `("slot", seg, off, slot offset,
/// kind, var)` recorded for a flippable slot (see
/// `_record_slot_vote`). Any other shape is a converter error:
/// the corpus fixtures pin the covered shapes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VsinkVote {
    Var(i64, String),
    Slot(i64, i64, i64, String, i64),
}

#[cfg(feature = "python")]
impl VsinkVote {
    /// Convert one vote tuple (the tag decides the shape).
    pub fn from_py(value: &Bound<PyAny>) -> PyResult<Self> {
        let tag: String = value.get_item(0)?.extract()?;
        match tag.as_str() {
            "var" => {
                let vote: (String, i64, String) = value.extract()?;
                Ok(VsinkVote::Var(vote.1, vote.2))
            }
            "slot" => {
                let vote: (String, i64, i64, i64, String, i64) =
                    value.extract()?;
                Ok(VsinkVote::Slot(
                    vote.1, vote.2, vote.3, vote.4, vote.5,
                ))
            }
            other => Err(pyo3::exceptions::PyValueError::new_err(
                format!("unknown vsink vote tag {other:?}"),
            )),
        }
    }

    /// Render one vote back to its tuple shape.
    pub fn to_py(&self, py: Python<'_>) -> Py<PyAny> {
        match self {
            VsinkVote::Var(offset, kind) => {
                ("var", offset, kind).into_pyobject(py).unwrap().into_any().unbind()
            }
            VsinkVote::Slot(seg, off, slot, kind, var) => {
                ("slot", seg, off, slot, kind, var)
                    .into_pyobject(py)
                    .unwrap()
                    .into_any()
                    .unbind()
            }
        }
    }
}

/// Twin of `unit_reconstruct._SpanCtx`: everything one span
/// scan consults. Converted once per span at the bridge; rows
/// read through shared refs, and the six write-back sinks
/// (`frame_ws`, `param_temps`, `chain_temps`, `vrelax`,
/// `vsink`, `i_minus`, plus copy-local `allow_for`) flow back
/// after the scan. Every map is insertion-ordered: rows
/// iterate `frame_locals`, `record_layouts`, `table_layouts`,
/// `param_temps`, and `variables` in definition order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpanCtx {
    pub profile: crate::compiler_profile::CompilerProfile,
    /// Words that the code does not treat as unsigned are Integers.
    pub prefer_integers: bool,
    pub helpers: Shared<IndexMap<i64, HelperMirror>>,
    pub variables: Shared<IndexMap<i64, (String, String)>>,
    /// Named program gaps, or visible unit array gaps and the unit's own Integer gaps.
    pub program_gaps: IndexMap<i64, i64>,
    /// Two-byte array tails of odd-address fillers. Keep separate from Integer gaps.
    pub word_array_gaps: std::collections::HashSet<i64>,
    pub real_gaps: std::collections::HashSet<i64>,
    /// This unit's LongInt fillers, usable only with paired word accesses.
    pub long_gaps: std::collections::HashSet<i64>,
    /// Exclusive end of a verified DS:0002 prefix in a trial source unit.
    pub linked_prefix_end: Option<i64>,
    /// The end of initialized program data that has no declaration.
    pub undeclared_end: i64,
    /// Absolute views of existing storage needed by recovered statements.
    pub index_views: IndexMap<String, String>,
    /// Stock Dos.Intr entry with its Registers layout confirmed by the TPU.
    pub intr_target: Option<(i64, i64)>,
    /// Segment immediates paired with a local interrupt entry offset.
    pub interrupt_refs: HashMap<i64, i64>,
    /// DS offset recovered from the linked Dos unit's own data references.
    pub dos_error: Option<i64>,
    /// Byte array declarations available as absolute anchors, by BP depth.
    pub frame_buffers: IndexMap<i64, (String, i64)>,
    pub outer_buffers: IndexMap<i64, IndexMap<i64, (String, i64)>>,
    pub prefix: String,
    pub record_text: Shared<IndexMap<i64, Vec<u8>>>,
    /// Bounds and sets between the strings of `record_text`.
    pub constants: std::collections::BTreeMap<i64, crate::pool_constants::PoolConstant>,
    pub run_order: Vec<i64>,
    pub run_ranges: Vec<(i64, i64)>,
    pub spans: Vec<i64>,
    pub entries: Shared<IndexMap<i64, IndexMap<i64, String>>>,
    pub own_entries: Shared<IndexMap<i64, IndexMap<i64, String>>>,
    pub code_units: Shared<IndexMap<i64, (String, String)>>,
    pub system_seg: Option<i64>,
    pub paragraph: i64,
    pub body_start: i64,
    pub body_end: i64,
    pub sigs: Shared<IndexMap<i64, IndexMap<i64, SigMirror>>>,
    pub arrays: Shared<IndexMap<i64, (String, i64)>>,
    /// Validated byte table stores, keyed by the start of the loop body.
    pub indexed_stores: IndexMap<i64, (i64, String)>,
    pub params: Shared<IndexMap<i64, Vec<ParamSlotMirror>>>,
    pub slots: Vec<ParamSlotMirror>,
    pub frame_locals: IndexMap<i64, (String, String)>,
    pub frame_caps: IndexMap<i64, i64>,
    pub table_layouts: Shared<IndexMap<i64, (i64, i64, String, Option<i64>)>>,
    pub local_tables: HashSet<i64>,
    pub local_names: HashSet<i64>,
    pub record_layouts: Shared<IndexMap<i64, RecordLayoutMirror>>,
    pub pointer_layouts:
        IndexMap<i64, IndexMap<i64, (String, Option<i64>)>>,
    pub string_caps: IndexMap<i64, i64>,
    pub param_temps: IndexMap<i64, String>,
    pub far_arity: Option<IndexMap<(i64, i64), i64>>,
    pub far_funcs: Shared<IndexMap<(i64, i64), String>>,
    pub data_syms: Shared<IndexMap<i64, i64>>,
    pub cross_bytes: Shared<IndexMap<i64, i64>>,
    pub cross_slots: Shared<IndexMap<(i64, i64), Vec<ParamSlotMirror>>>,
    pub cross_names: Shared<IndexMap<(i64, i64), String>>,
    pub cross_results: Shared<IndexMap<(i64, i64), String>>,
    /// String functions leave the caller's far result address on the stack.
    pub cross_strings: Shared<IndexMap<(i64, i64), (String, Vec<ParamSlotMirror>)>>,
    pub results: Shared<IndexMap<i64, String>>,
    pub g_plus: bool,
    pub allow_for: bool,
    pub allow_temps: bool,
    pub allow_near_long_else: bool,
    pub main_body: bool,
    /// Recover string expressions with the stack scan of `s1b_compose`.
    pub compose: bool,
    /// Pool literals through `string(Ptr(0, 0)^)` when no string variable
    /// is in scope, as `compose` does.
    pub pointer_pool: bool,
    /// Try the rows of `s1b_units` for unit procedures and their callers.
    pub bundle_rows: bool,
    /// Stock procedures with `var` or string parameters.
    pub stock_procedures: Option<std::sync::Arc<crate::stock_calls::StockProcedures>>,
    pub stock_records: Option<std::sync::Arc<crate::stock_calls::StockRecords>>,
    pub main_comments: bool,
    /// System routines by offset, for the notes on raw calls.
    pub far_names: std::sync::Arc<HashMap<i64, String>>,
    /// Declared variables, and the cells that stay numbers, for the
    /// accumulator moves that stay in assembly.
    pub accumulators: Option<std::sync::Arc<(IndexMap<i64, (String, String)>, HashSet<i64>)>>,
    /// Main-body heads kept as assembler after a blocked statement split.
    pub unlifted_sites: HashSet<i64>,
    /// Record types of value parameters of the program's procedures.
    pub value_records: IndexMap<String, crate::value_records::ValueRecord>,
    /// The declared globals of the program by offset, with their sizes if
    /// known. A typecast or an alias may name them.
    pub data_bases: Shared<IndexMap<i64, (String, Option<i64>)>>,
    /// Globals assigned a freshly allocated node by a recovered procedure.
    pub node_heads: HashSet<i64>,
    /// Procedures of the program that start like a constructor. Their
    /// first word is the method table, which only object types spell.
    pub constructors: HashSet<i64>,
    /// The frame of the owner of each nested procedure.
    pub outer_frames: IndexMap<i64, crate::nested::OuterFrame>,
    /// Declared Pointer aliases over two Words, keyed by owner and depth.
    pub outer_pointer_views: IndexMap<(i64, i64), String>,
    /// Proven lexical owners in the current program or unit, keyed by near entry.
    pub nested_owners: HashMap<i64, i64>,
    /// String arrays read by a child assigning its parent's function result.
    pub result_rows: HashMap<i64, crate::frame_layout::outer_strings::Evidence>,
    /// Unit parameter names that a descendant's own A<n> would hide.
    pub ancestor_param_names: HashMap<(i64, usize), String>,
    /// The unit renderer can declare aliases for shadowed ancestor locals.
    pub captured_local_views: bool,
    /// Packed views keyed by the actual owner reached through static links.
    pub unit_arrays: IndexMap<i64, crate::ancestor_arrays::Arrays>,
    /// Local row layouts inferred from the current procedure's children.
    pub owner_rows: Option<Box<crate::nested::unit_arrays::OwnerRows>>,
    pub funct: Option<String>,
    pub frame_ws: Vec<i64>,
    pub chain_temps: Vec<(i64, i64)>,
    pub sub_sp: i64,
    pub vrelax: Vec<bool>,
    pub vsink: Vec<VsinkVote>,
    pub i_minus: Vec<bool>,
    pub io_bare: bool,
    pub rtl_safe: bool,
    pub standard_files: Option<HashSet<i64>>,
    pub declined_calls: IndexMap<i64, i64>,
    pub expr_names_memo: Option<IndexMap<i64, (String, String)>>,
    pub span_set_memo: Option<HashSet<i64>>,
    pub ret_of_memo: Option<IndexMap<i64, i64>>,
}

/// `Dict[int, int]` in iteration order.
#[cfg(feature = "python")]
fn int_map(dict: &Bound<PyDict>) -> PyResult<IndexMap<i64, i64>> {
    let mut out = IndexMap::with_capacity(dict.len());
    for (key, value) in dict.iter() {
        out.insert(key.extract()?, value.extract()?);
    }
    Ok(out)
}

/// `Dict[int, str]` in iteration order.
#[cfg(feature = "python")]
fn str_map(dict: &Bound<PyDict>) -> PyResult<IndexMap<i64, String>> {
    let mut out = IndexMap::with_capacity(dict.len());
    for (key, value) in dict.iter() {
        out.insert(key.extract()?, value.extract()?);
    }
    Ok(out)
}

/// `Dict[int, (str, str)]` in iteration order.
#[cfg(feature = "python")]
fn pair_map(
    dict: &Bound<PyDict>,
) -> PyResult<IndexMap<i64, (String, String)>> {
    let mut out = IndexMap::with_capacity(dict.len());
    for (key, value) in dict.iter() {
        out.insert(key.extract()?, value.extract()?);
    }
    Ok(out)
}

/// `Dict[int, Dict[int, str]]` in iteration order, both levels.
#[cfg(feature = "python")]
fn nested_str_map(
    dict: &Bound<PyDict>,
) -> PyResult<IndexMap<i64, IndexMap<i64, String>>> {
    let mut out = IndexMap::with_capacity(dict.len());
    for (key, value) in dict.iter() {
        let inner: Bound<PyDict> = value.extract()?;
        out.insert(key.extract()?, str_map(&inner)?);
    }
    Ok(out)
}

/// Convert a live `_SpanCtx` into the mirror (one bridge call
/// per span; every map converts in iteration order).
#[cfg(feature = "python")]
pub fn span_ctx_from_py(obj: &Bound<PyAny>) -> PyResult<SpanCtx> {
    let get = |name: &str| obj.getattr(name);
    let get_dict = |name: &str| -> PyResult<Bound<PyDict>> {
        let value = get(name)?;
        Ok(value.cast::<PyDict>()?.to_owned())
    };
    let get_opt_dict =
        |name: &str| -> PyResult<Option<Bound<PyDict>>> {
            let value = get(name)?;
            if value.is_none() {
                Ok(None)
            } else {
                Ok(Some(value.cast::<PyDict>()?.to_owned()))
            }
        };
    let mut ctx = SpanCtx::default();
    let helpers = get_dict("helpers")?;
    ctx.helpers.reserve(helpers.len());
    for (key, value) in helpers.iter() {
        ctx.helpers.insert(
            key.extract()?,
            HelperMirror::from_py(&value)?,
        );
    }
    ctx.variables = pair_map(&get_dict("variables")?)?.into();
    ctx.prefix = get("prefix")?.extract()?;
    let record_text = get_dict("record_text")?;
    ctx.record_text.reserve(record_text.len());
    for (key, value) in record_text.iter() {
        let bytes: Vec<u8> = value.extract()?;
        ctx.record_text.insert(key.extract()?, bytes);
    }
    ctx.run_order = get("run_order")?.extract()?;
    ctx.run_ranges = get("run_ranges")?.extract()?;
    ctx.spans = get("spans")?.extract()?;
    ctx.entries = nested_str_map(&get_dict("entries")?)?.into();
    ctx.own_entries = nested_str_map(&get_dict("own_entries")?)?.into();
    let code_units = get_dict("code_units")?;
    ctx.code_units.reserve(code_units.len());
    for (key, value) in code_units.iter() {
        let entry: (String, String) = value.extract()?;
        ctx.code_units.insert(key.extract()?, entry);
    }
    ctx.system_seg = get("system_seg")?.extract()?;
    ctx.paragraph = get("paragraph")?.extract()?;
    ctx.body_start = get("body_start")?.extract()?;
    ctx.body_end = get("body_end")?.extract()?;
    let sigs = get_dict("sigs")?;
    ctx.sigs.reserve(sigs.len());
    for (key, value) in sigs.iter() {
        let inner: Bound<PyDict> = value.extract()?;
        let mut group = IndexMap::with_capacity(inner.len());
        for (off, sig) in inner.iter() {
            group.insert(off.extract()?, SigMirror::from_py(&sig)?);
        }
        ctx.sigs.insert(key.extract()?, group);
    }
    let arrays = get_dict("arrays")?;
    ctx.arrays.reserve(arrays.len());
    for (key, value) in arrays.iter() {
        let entry: (String, i64) = value.extract()?;
        ctx.arrays.insert(key.extract()?, entry);
    }
    let params = get_dict("params")?;
    ctx.params.reserve(params.len());
    for (key, value) in params.iter() {
        let raw: Vec<Bound<PyAny>> = value.extract()?;
        let mut slots = Vec::with_capacity(raw.len());
        for slot in raw.iter() {
            slots.push(ParamSlotMirror::from_py(slot)?);
        }
        ctx.params.insert(key.extract()?, slots);
    }
    let slots: Vec<Bound<PyAny>> = get("slots")?.extract()?;
    for slot in slots.iter() {
        ctx.slots.push(ParamSlotMirror::from_py(slot)?);
    }
    ctx.frame_locals = pair_map(&get_dict("frame_locals")?)?;
    ctx.frame_caps = int_map(&get_dict("frame_caps")?)?;
    let table_layouts = get_dict("table_layouts")?;
    ctx.table_layouts.reserve(table_layouts.len());
    for (key, value) in table_layouts.iter() {
        let entry: (i64, i64, String, Option<i64>) = value.extract()?;
        ctx.table_layouts.insert(key.extract()?, entry);
    }
    let local_tables = get("local_tables")?;
    ctx.local_tables = local_tables
        .try_iter()?
        .map(|v| v?.extract::<i64>())
        .collect::<PyResult<HashSet<i64>>>()?;
    let local_names = get("local_names")?;
    ctx.local_names = local_names
        .try_iter()?
        .map(|v| v?.extract::<i64>())
        .collect::<PyResult<HashSet<i64>>>()?;
    let record_layouts = get_dict("record_layouts")?;
    ctx.record_layouts.reserve(record_layouts.len());
    for (key, value) in record_layouts.iter() {
        ctx.record_layouts.insert(
            key.extract()?,
            RecordLayoutMirror::from_py(&value)?,
        );
    }
    let pointer_layouts = get_dict("pointer_layouts")?;
    ctx.pointer_layouts.reserve(pointer_layouts.len());
    for (key, value) in pointer_layouts.iter() {
        let inner: Bound<PyDict> = value.extract()?;
        let mut group = IndexMap::with_capacity(inner.len());
        for (off, entry) in inner.iter() {
            let pair: (String, Option<i64>) = entry.extract()?;
            group.insert(off.extract()?, pair);
        }
        ctx.pointer_layouts.insert(key.extract()?, group);
    }
    ctx.string_caps = int_map(&get_dict("string_caps")?)?;
    ctx.param_temps = str_map(&get_dict("param_temps")?)?;
    let far_arity = get_opt_dict("far_arity")?;
    if let Some(dict) = far_arity {
        let mut out = IndexMap::with_capacity(dict.len());
        for (key, value) in dict.iter() {
            let pair: (i64, i64) = key.extract()?;
            out.insert(pair, value.extract()?);
        }
        ctx.far_arity = Some(out);
    }
    let far_funcs = get_dict("far_funcs")?;
    ctx.far_funcs.reserve(far_funcs.len());
    for (key, value) in far_funcs.iter() {
        let pair: (i64, i64) = key.extract()?;
        ctx.far_funcs.insert(pair, value.extract()?);
    }
    ctx.data_syms = int_map(&get_dict("data_syms")?)?.into();
    ctx.cross_bytes = int_map(&get_dict("cross_bytes")?)?.into();
    let cross_slots = get_dict("cross_slots")?;
    ctx.cross_slots.reserve(cross_slots.len());
    for (key, value) in cross_slots.iter() {
        let pair: (i64, i64) = key.extract()?;
        let raw: Vec<Bound<PyAny>> = value.extract()?;
        let mut slots = Vec::with_capacity(raw.len());
        for slot in raw.iter() {
            slots.push(ParamSlotMirror::from_py(slot)?);
        }
        ctx.cross_slots.insert(pair, slots);
    }
    let cross_names = get_dict("cross_names")?;
    ctx.cross_names.reserve(cross_names.len());
    for (key, value) in cross_names.iter() {
        let pair: (i64, i64) = key.extract()?;
        ctx.cross_names.insert(pair, value.extract()?);
    }
    let cross_results = get_dict("cross_results")?;
    ctx.cross_results.reserve(cross_results.len());
    for (key, value) in cross_results.iter() {
        let pair: (i64, i64) = key.extract()?;
        ctx.cross_results.insert(pair, value.extract()?);
    }
    ctx.results = str_map(&get_dict("results")?)?.into();
    ctx.allow_for = get("allow_for")?.extract()?;
    ctx.allow_temps = get("allow_temps")?.extract()?;
    ctx.funct = get("funct")?.extract()?;
    ctx.frame_ws = get("frame_ws")?.extract()?;
    ctx.chain_temps = get("chain_temps")?.extract()?;
    ctx.sub_sp = get("sub_sp")?.extract()?;
    ctx.vrelax = get("vrelax")?.extract()?;
    let vsink: Vec<Bound<PyAny>> = get("vsink")?.extract()?;
    for vote in vsink.iter() {
        ctx.vsink.push(VsinkVote::from_py(vote)?);
    }
    ctx.i_minus = get("i_minus")?.extract()?;
    ctx.io_bare = get("io_bare")?.extract()?;
    ctx.rtl_safe = get("rtl_safe")?.extract()?;
    ctx.declined_calls = int_map(&get_dict("declined_calls")?)?;
    let expr_names_memo = get_opt_dict("expr_names_memo")?;
    if let Some(dict) = expr_names_memo {
        ctx.expr_names_memo = Some(pair_map(&dict)?);
    }
    let span_set_memo = get("span_set_memo")?;
    if !span_set_memo.is_none() {
        ctx.span_set_memo = Some(
            span_set_memo
                .try_iter()?
                .map(|v| v?.extract::<i64>())
                .collect::<PyResult<HashSet<i64>>>()?,
        );
    }
    let ret_of_memo = get_opt_dict("ret_of_memo")?;
    if let Some(dict) = ret_of_memo {
        ctx.ret_of_memo = Some(int_map(&dict)?);
    }
    Ok(ctx)
}

/// One row verdict in the `_drive_scan` protocol.
#[derive(Clone, Debug, PartialEq)]
pub enum RowVerdict {
    /// Fall through to the next row.
    Next,
    /// Advance one position.
    Skip,
    /// Fail the whole scan (demoted to `Next` under soft abort).
    Abort,
    /// Claim through stop (exclusive end position).
    Commit(i64),
}

/// The span scan state: instructions plus everything the rows
/// close over in `_span_shapes` (ctx, found, consumed, addr
/// maps). Prebuilt hash views (`variables_hm`, `label_addrs`)
/// serve the S1a twins' native signatures; the underlying maps
/// never mutate mid-span, so one build per engine is exact.
/// The prologue hoists (`span_set`, `ret_of`, `ret_plus`,
/// `helper_names`) build eagerly like `_span_shapes`; the
/// Real-parse cache fills lazily through `real_parses_cached`.
pub struct Engine {
    pub insns: Vec<MInsn>,
    pub ctx: SpanCtx,
    pub found: Found,
    pub consumed: HashSet<i64>,
    pub folded_targets: HashSet<i64>,
    pub by_addr: HashMap<i64, i64>,
    pub jumpers: HashMap<i64, Vec<i64>>,
    pub label_addrs: HashSet<i64>,
    pub variables_hm: Shared<HashMap<i64, (String, String)>>,
    pub entries_hm: Shared<HashMap<i64, HashMap<i64, String>>>,
    pub sigs_hm: Shared<HashMap<i64, HashMap<i64, (i64, Option<i64>)>>>,
    pub span_set: HashSet<i64>,
    pub ret_of: IndexMap<i64, i64>,
    pub ret_plus: HashMap<i64, i64>,
    pub helper_names: HashMap<i64, String>,
    pub parses_cache: HashMap<i64, Vec<(String, i64, i64)>>,
    pub probe_ctx: crate::span::ProbeCtx,
    pub fctx: crate::s1a::FunccallCtx,
    pub standard_files: HashSet<i64>,
    pub expr_names: IndexMap<i64, (String, String)>,
    pub soft: bool,
}

/// Twin of `_walk_stop`: index just past the instructions
/// covering `byte_length` bytes from pos, else None.
pub fn walk_stop(insns: &[MInsn], pos: i64, byte_length: i64) -> Option<i64> {
    let mut total = 0i64;
    let mut stop = pos;
    while stop < insns.len() as i64 && total < byte_length {
        total += insns[stop as usize].raw.len() as i64;
        stop += 1;
    }
    if total == byte_length {
        Some(stop)
    } else {
        None
    }
}

/// Statement length cap (`unit_reconstruct._STATEMENT_CAP`).
pub const STATEMENT_CAP: usize = 127;

/// The map that `$item` makes from the entries of a shared one. Each thread
/// keeps the last result, and with it the source, which so stays unchanged.
macro_rules! derived {
    ($source:expr, $from:ty => $to:ty, $item:expr) => {{
        thread_local! {
            static LAST: std::cell::RefCell<(Shared<$from>, Shared<$to>)> = std::cell::RefCell::default();
        }
        LAST.with_borrow_mut(|(source, made)| {
            if !source.same(&$source) {
                (*source, *made) = ($source.clone(), $source.iter().map($item).collect());
            }
            made.clone()
        })
    }};
}

impl Engine {
    /// Build the engine over converted instructions and ctx
    /// (prologue maps derive exactly like `_span_shapes`).
    pub fn new(insns: Vec<MInsn>, mut ctx: SpanCtx, soft: bool) -> Self {
        if ctx.frame_ws.is_empty() {
            ctx.frame_ws.push(0);
        }
        if !ctx.rtl_safe && !ctx.helpers.is_empty() {
            // No RTL-naming conversion may fire: the prologue
            // swaps in an empty fingerprint map while the rest
            // of ctx keeps the full map.
            ctx.helpers = Default::default();
        }
        let mut by_addr = HashMap::with_capacity(insns.len());
        for (pos, ins) in insns.iter().enumerate() {
            by_addr.insert(ins.addr, pos as i64);
        }
        let mut jumpers: HashMap<i64, Vec<i64>> = HashMap::new();
        for ins in insns.iter() {
            if let Some(target) = ins.branch_target {
                if ins.id != X86_INS_CALL || has_pfx(&ins.raw, &[0xF2]) {
                    jumpers.entry(target).or_default().push(ins.addr);
                }
            }
        }
        let mut label_addrs: HashSet<i64> = jumpers.keys().copied().collect();
        if ctx.main_body {
            // A local near call can land on the push inside a candidate
            // statement. It needs a label but is not a loop back edge.
            label_addrs.extend(insns.iter().filter_map(|ins| ins.branch_target)
                .filter(|target| by_addr.contains_key(target)));
        }
        // Most spans of a unit come with the same maps.
        let variables_hm = derived!(ctx.variables, IndexMap<i64, (String, String)> => HashMap<i64, (String, String)>,
            |(&off, pair)| (off, pair.clone()));
        let entries_hm = derived!(ctx.entries, IndexMap<i64, IndexMap<i64, String>> => HashMap<i64, HashMap<i64, String>>,
            |(&seg, group)| (seg, group.iter().map(|(&off, name)| (off, name.clone())).collect()));
        let sigs_hm = derived!(ctx.sigs, IndexMap<i64, IndexMap<i64, SigMirror>> => HashMap<i64, HashMap<i64, (i64, Option<i64>)>>,
            |(&seg, group)| (seg, group.iter().map(|(&off, sig)| (off, (sig.nargs, sig.arg_bytes))).collect()));
        // Prologue hoists, through the memo twins so presets
        // survive exactly like the original's eager build.
        let span_set = crate::s1b_help::ctx_span_set(&mut ctx);
        let ret_of = crate::s1b_help::ctx_ret_of(&mut ctx);
        let mut ret_plus = HashMap::new();
        for (target, ret) in ret_of.iter() {
            let string_result = ctx.params.get(target).is_some_and(|slots| {
                slots.iter().any(|s| s.is_result && s.typename == "string")
            });
            if string_result {
                ret_plus.insert(*target, ret + 4);
            }
        }
        let mut helper_names = HashMap::with_capacity(ctx.helpers.len());
        for (off, shape) in ctx.helpers.iter() {
            helper_names.insert(*off, shape.name.clone());
        }
        // The M1 twins' context, built once: every input is
        // span-fixed, so one build serves all scans.
        let mut ret_bytes = HashMap::with_capacity(ret_of.len());
        for (target, bytes) in ret_of.iter() {
            ret_bytes.insert(*target, *bytes);
        }
        let mut cross_map = HashMap::with_capacity(ctx.cross_bytes.len());
        for (key, bytes) in ctx.cross_bytes.iter() {
            cross_map.insert(*key, *bytes);
        }
        let probe_ctx = crate::span::ProbeCtx {
            helper_names: helper_names.clone(),
            span_starts: span_set.clone(),
            ret_bytes,
            cross_bytes: Some(cross_map),
            helpers_id: 0,
            starts_id: 0,
            ret_id: 0,
            cross_id: None,
        };
        // The longexpr-funccall context, built once: every
        // input is span-fixed, like the probe context.
        let params = derived!(ctx.params, IndexMap<i64, Vec<ParamSlotMirror>> => HashMap<i64, Vec<ParamSlotMirror>>,
            |(&target, slots)| (target, slots.clone()));
        let results = derived!(ctx.results, IndexMap<i64, String> => HashMap<i64, String>,
            |(&target, result)| (target, result.clone()));
        let mut fcross = HashMap::with_capacity(ctx.cross_bytes.len());
        for (key, bytes) in ctx.cross_bytes.iter() {
            fcross.insert(*key, *bytes);
        }
        let mut fret_of = HashMap::with_capacity(ret_of.len());
        for (target, bytes) in ret_of.iter() {
            fret_of.insert(*target, *bytes);
        }
        let fctx = crate::s1a::FunccallCtx {
            span_set: span_set.clone(),
            ret_of: fret_of,
            params,
            results,
            entries: entries_hm.clone(),
            paragraph: ctx.paragraph,
            body_start: ctx.body_start,
            cross_bytes: Some(fcross),
        };
        Engine {
            insns,
            ctx,
            found: Found::default(),
            consumed: HashSet::new(),
            folded_targets: HashSet::new(),
            by_addr,
            jumpers,
            label_addrs,
            variables_hm,
            entries_hm,
            sigs_hm,
            span_set,
            ret_of,
            ret_plus,
            helper_names,
            parses_cache: HashMap::new(),
            probe_ctx,
            fctx,
            standard_files: HashSet::new(),
            expr_names: IndexMap::new(),
            soft,
        }
    }

    /// Twin of the nested `real_parses`: `_real_parses` shared
    /// across rows within this scan (per-position cache).
    pub fn real_parses_cached(
        &mut self,
        pos: i64,
    ) -> Vec<(String, i64, i64)> {
        if let Some(hit) = self.parses_cache.get(&pos) {
            return hit.clone();
        }
        let hit = crate::s1b_help::real_parses(
            &mut self.ctx,
            &self.insns,
            pos,
            &self.helper_names,
        );
        self.parses_cache.insert(pos, hit.clone());
        hit
    }

    /// Whether a [first, target) cond would strictly cross
    /// a committed range (shared by `commit_cond` and the
    /// computed-compare row).
    pub fn cond_crossed(&self, first: i64, target: i64) -> bool {
        for (addr, (stop, _)) in self.found.flats.iter() {
            let (lo, hi) = (*addr, *stop);
            if first < lo && lo < target && target < hi
                || lo < first && first < hi && hi < target
            {
                return true;
            }
        }
        for (addr, (t, _, _)) in self.found.conds.iter() {
            let (lo, hi) = (*addr, *t);
            if first < lo && lo < target && target < hi
                || lo < first && first < hi && hi < target
            {
                return true;
            }
        }
        for (addr, (_, t, _)) in self.found.ors.iter() {
            let (lo, hi) = (*addr, *t);
            if first < lo && lo < target && target < hi
                || lo < first && first < hi && hi < target
            {
                return true;
            }
        }
        for (_, (t2, s2, _)) in self.found.repeats.iter() {
            let (lo, hi) = (*t2, *s2);
            if first < lo && lo < target && target < hi
                || lo < first && first < hi && hi < target
            {
                return true;
            }
        }
        false
    }

    /// Twin of the nested `take`: end position past
    /// `byte_length` bytes, unconsumed, or None.
    pub fn take(&self, pos: i64, byte_length: i64) -> Option<i64> {
        let stop = walk_stop(&self.insns, pos, byte_length)?;
        if (pos..stop).any(|n| self.consumed.contains(&n)) {
            return None;
        }
        Some(stop)
    }

    // Each flag skips one
    // literal assignment and a forward transfer.
    fn flag_string_goto(&self, pos: i64, stop: i64, target: i64) -> bool {
        if stop != pos + 2
            || !matches!(self.insns[pos as usize].raw.as_slice(), [0x80, 0x3e, _, _, 0])
            || self.insns[pos as usize + 1].raw.first() != Some(&0x74)
        {
            return false;
        }
        let Some(&join) = self.by_addr.get(&target) else { return false };
        if join <= stop + 1 {
            return false;
        }
        let tail = &self.insns[(join - 1) as usize];
        if tail.reloc || tail.raw.first() != Some(&0xe9) || tail.end() != target
            || !tail.branch_target.is_some_and(|dest| {
                dest - target > 127 && self.by_addr.contains_key(&dest)
            })
        {
            return false;
        }
        s1a::str_const_assign(&self.insns, stop, &self.helper_names)
            .is_some_and(|assign| self.take(stop, assign.3) == Some(join - 1))
    }

    /// Twin of the nested `commit_cond`: commit a then-block
    /// if for a recognized header, returning the new stop.
    /// `got` is the 8-tuple the `*_cond` twins return.
    pub fn commit_cond(
        &mut self,
        got: Option<(String, i64, i64, bool, i64, String, i64, i64)>,
        pos: i64,
        cond_text: Option<&str>,
    ) -> Option<i64> {
        self.commit_cond_scoped(got, pos, cond_text, false, false)
    }

    pub(crate) fn commit_cond_scoped(
        &mut self,
        got: Option<(String, i64, i64, bool, i64, String, i64, i64)>,
        pos: i64,
        cond_text: Option<&str>,
        exit_ok: bool,
        past_ok: bool,
    ) -> Option<i64> {
        let got = got?;
        if got.5.ends_with("-over") {
            return None;
        }
        let (_, _, _, _, _, _, target, length) = &got;
        let past_ok = past_ok || got.0 == "biased_table";
        let target = *target;
        let length = *length;
        let first_addr = self.insns[pos as usize].addr;
        let stop = self.take(pos, length);
        // A global empty test can skip a near call and a forward goto.
        // Preserve private else arms.
        let past_ok = past_ok || got.0 == "len" && got.2 == 0
            && matches!(got.5.as_str(), "je" | "jne")
            && self.variables_hm.get(&got.1).is_some_and(|v| v.1 == "string")
            && self.jumpers.get(&target).is_some_and(|origins| origins.len() > 1)
            && stop.is_some_and(|s| {
                let Some([call, tail]) = self.insns.get(s as usize..s as usize + 2) else {
                    return false;
                };
                call.raw.starts_with(&[0xe8]) && !call.reloc
                    && tail.raw.starts_with(&[0xe9]) && !tail.reloc
                    && tail.addr + tail.raw.len() as i64 == target
                    && tail.branch_target.is_some_and(|dest| {
                        self.by_addr.contains_key(&dest) && dest - target > 127
                    })
            });
        let cond = match cond_text {
            Some(text) => stop.map(|_| text.to_string()),
            None => stop.and_then(|_| {
                s1a::if_cond_text(got, &self.variables_hm, &self.ctx.prefix)
            }),
        };
        let header_stop = stop.map(|s| {
            let last = &self.insns[(s - 1) as usize];
            last.addr + last.raw.len() as i64
        });
        let mut ok = stop.is_some() && cond.is_some();
        if ok {
            let stop = stop.unwrap();
            let scoped = s1a::check_then_body(
                &self.insns,
                pos,
                stop - pos,
                target,
                self.ctx.body_end,
                &self.by_addr,
                &self.label_addrs,
                &self.jumpers,
                exit_ok,
                past_ok || self.flag_string_goto(pos, stop, target),
            );
            ok = scoped.is_some();
        }
        let statement =
            cond.map(|text| format!("  if {text} then")).unwrap_or_default();
        if ok && statement.lines().any(|line| line.len() > STATEMENT_CAP) {
            ok = false;
        }
        if ok {
            ok = !self.cond_crossed(first_addr, target);
        }
        if ok {
            let stop = stop.unwrap();
            for n in pos..stop {
                self.consumed.insert(n);
            }
            self.found.conds.insert(
                first_addr,
                (target, statement, header_stop.unwrap()),
            );
            return Some(stop);
        }
        None
    }

    // Both equalities enter the same long then arm. Only the string
    // comparison's fallthrough takes the near jump around that arm.
    fn local_string_alternative(&self, pos: i64, body: i64) -> Option<(String, i64)> {
        use crate::m1::OperandArm::Chain;
        let (Chain("lea", left), Chain("lea", right), target, length, "<>") =
            s1a::str_pair_cmp(&self.insns, pos, &self.helper_names)? else {
                return None;
            };
        let stop = self.take_rtl(pos, length)?;
        let around = self.insns.get(stop as usize)?;
        let join = around.branch_target?;
        if target != body || around.end() != body || around.reloc
            || !matches!(around.raw.as_slice(), [0xe9, _, _])
            || s1a::shortenable_jump(around) || join <= body
            || !self.by_addr.contains_key(&join)
        {
            return None;
        }
        let (_, lhs) = self.frame_string(left)?;
        let (_, rhs) = self.frame_string(right)?;
        Some((format!("{lhs} = {rhs}"), join))
    }

    /// A frame Byte widened into AX before comparison with a frame Word.
    fn widened_local_if(&mut self, pos: i64) -> Option<i64> {
        let [load, clear, cmp, skip] = self.insns.get(pos as usize..pos as usize + 4)? else {
            return None;
        };
        if clear.raw != [0x30, 0xe4] || clear.reloc || skip.reloc
            || !matches!(skip.raw.as_slice(), [0x74, 1..=127])
        {
            return None;
        }
        let left = self.frame_disp(pos, 0x8a, 0)?;
        let right = self.frame_disp(pos + 2, 0x3b, 0)?;
        if (load.raw.len() == 4) != (left > 128) || (cmp.raw.len() == 4) != (right > 128) {
            return None;
        }
        let (byte, byte_kind) = self.ctx.frame_locals.get(&left)?;
        let (word, word_kind) = self.ctx.frame_locals.get(&right)?;
        if byte_kind != "byte" || word_kind != "word" {
            return None;
        }
        let text = format!("{byte} <> {word}");
        let target = skip.branch_target?;
        // A nested test can share the outer join and jump beyond it on
        // success. Leave its comparison and goto to their own row.
        let past_ok = self.by_addr.get(&target).is_some_and(|&join| {
            if join < pos + 6 {
                return false;
            }
            let inner = &self.insns[join as usize - 2];
            let jump = &self.insns[join as usize - 1];
            inner.branch_target == Some(target) && inner.raw.first() == Some(&0x74)
                && matches!(jump.raw.first(), Some(0xeb | 0xe9))
                && jump.branch_target.is_some_and(|dest| dest > target)
        });
        let got = ("local".into(), left, right, false, 2, "je".into(),
                   target, skip.addr + 2 - load.addr);
        if past_ok {
            if let Some((strings, join)) = self.local_string_alternative(pos + 4, target) {
                let condition = format!("({byte} = {word}) or ({strings})");
                let mut combined = got.clone();
                combined.6 = join;
                combined.7 = target - load.addr;
                if let Some(stop) = self.commit_cond_scoped(
                    Some(combined), pos, Some(&condition), true, false,
                ) {
                    return Some(stop);
                }
            }
        }
        self.commit_cond_scoped(Some(got), pos, Some(&text), false, past_ok)
    }

    /// Twin of `attempt_bytefed_if`: weak byte-fed if header.
    pub fn attempt_bytefed_if(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.widened_local_if(pos) {
            return RowVerdict::Commit(stop);
        }
        let got = s1a::bytefed_cond(&self.insns, pos).map(
            |(form, a, b, is_imm, width, jcc, target, length)| {
                (
                    form.to_string(),
                    a,
                    b,
                    is_imm,
                    width,
                    jcc,
                    target,
                    length,
                )
            },
        );
        match self.commit_cond(got, pos, None) {
            Some(stop) => RowVerdict::Commit(stop),
            None => RowVerdict::Next,
        }
    }

    // TPC widens Length(S) in AX before comparing it with a local
    // Word or Integer. A long then-arm inverts JNE over one near JMP.
    fn frame_length_equality(&mut self, pos: i64) -> Option<i64> {
        let row = self.insns.get(pos as usize..)?;
        let [load, clear, cmp, skip, tail, ..] = row else { return None };
        if clear.raw != [0x30, 0xe4] || clear.reloc || skip.reloc {
            return None;
        }
        let source = self.frame_disp(pos, 0x8a, 0)?;
        let index = self.frame_disp(pos + 2, 0x3b, 0)?;
        if (source <= 128) != (load.raw.len() == 3)
            || (index <= 128) != (cmp.raw.len() == 3)
        {
            return None;
        }
        let (_, string) = self.frame_string(source)?;
        let (name, kind) = self.ctx.frame_locals.get(&index)?;
        if !matches!(kind.as_str(), "integer" | "word") {
            return None;
        }
        let branch = match skip.raw.as_slice() {
            [0x75, 1..=127] => skip,
            [0x74, 3] if !tail.reloc && tail.raw.first() == Some(&0xe9)
                && skip.branch_target == Some(tail.end())
                && tail.branch_target? - tail.end() > 127 => tail,
            _ => return None,
        };
        let cond = format!("{name} = Length({string})");
        let got = ("len".into(), source, index, false, 2, "jne".into(),
                   branch.branch_target?, branch.end() - load.addr);
        self.commit_cond(Some(got), pos, Some(&cond))
    }

    // The short jump skips the entire test. A different path enters at
    // MOV AL, so keep the goto and the condition as separate statements.
    fn skipped_length_if(&mut self, pos: i64) -> Option<i64> {
        let seq = self.insns.get(pos as usize..)?.get(..5)?;
        let [skip, load, widen, cmp, branch] = seq else { return None };
        let [0xeb, 1..=127] = skip.raw.as_slice() else { return None };
        let [0xa0, lo, hi] = load.raw.as_slice() else { return None };
        let join = branch.branch_target?;
        if widen.raw != [0x30, 0xe4] || !matches!(branch.raw.as_slice(), [0x75, 1..=127])
            || skip.branch_target != Some(join) || !self.by_addr.contains_key(&join)
            || seq.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || seq.windows(2).any(|w| w[0].end() != w[1].addr)
            || self.consumed.contains(&pos)
        {
            return None;
        }
        let depth = match cmp.raw.as_slice() {
            [0x3b, 0x46, disp] => -i64::from(*disp as i8),
            [0x3b, 0x86, a, b] => -i64::from(i16::from_le_bytes([*a, *b])),
            _ => return None,
        };
        let off = i64::from(u16::from_le_bytes([*lo, *hi]));
        let (name, kind) = self.variables_hm.get(&off)?;
        let (index, ty) = self.ctx.frame_locals.get(&depth)?;
        if kind != "string" || !matches!(ty.as_str(), "integer" | "word")
            || depth < 2 || (depth <= 128) != (cmp.raw.len() == 3)
        {
            return None;
        }
        let text = format!("Length({}{name}) = {index}", self.ctx.prefix);
        let (start, test) = (skip.addr, load.addr);
        let got = ("length_index".into(), off, depth, false, 2, "jne".into(), join, branch.end() - test);
        let stop = self.commit_cond(Some(got), pos + 1, Some(&text))?;
        self.found.gotos.insert(start, (join, format!("  goto L{join:04X};"), test));
        self.consumed.insert(pos);
        Some(stop)
    }

    /// Twin of `attempt_len_if`: length-byte header if.
    pub fn attempt_len_if(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.frame_length_equality(pos).or_else(|| self.skipped_length_if(pos)) {
            return RowVerdict::Commit(stop);
        }
        let got = s1a::len_cond(&self.insns, pos).map(
            |(form, a, b, is_imm, width, jcc, target, length)| {
                (
                    form.to_string(),
                    a,
                    b,
                    is_imm,
                    width,
                    jcc,
                    target,
                    length,
                )
            },
        );
        // A direct CMP can also name a character inside a global string
        // table. Preserve each read and its own short jump.
        let condition = got.as_ref().and_then(|(_, offset, value, _, _, jump, _, _)| {
            let op = match (jump.as_str(), *value) {
                ("je", 0) => "<>",
                ("jne", 0) => "=",
                _ => return None,
            };
            let byte = crate::s1b_help::string_table_byte(
                *offset, &self.ctx.variables, &self.ctx.table_layouts, &self.ctx.prefix,
            )?;
            Some(format!("{byte} {op} 0"))
        });
        match self.commit_cond(got, pos, condition.as_deref()) {
            Some(stop) => RowVerdict::Commit(stop),
            None => RowVerdict::Next,
        }
    }

    /// WB: the Byte actual is
    /// widened before the Word push; the other comparison operand
    /// sign-extends after the unsigned result has been saved.
    fn wide_byte_call_eq(&self, pos: i64) -> Option<(String, i64, i64)> {
        use crate::s1b_help::{own_name, widen_name};
        let row = self.insns.get(pos as usize..pos as usize + 16)?;
        if row[1].raw != [0x30, 0xe4]
            || row[2].raw != [0x50]
            || !matches!(row[3].raw.as_slice(), [0xb0, _])
            || row[4].raw != [0x50]
            || row[5].raw != [0x0e]
            || !matches!(row[6].raw.as_slice(), [0xe8, _, _])
            || row[7].raw != [0x31, 0xd2]
            || row[8].raw != [0x8b, 0xc8]
            || row[9].raw != [0x8b, 0xda]
            || row[11].raw != [0x99]
            || row[12].raw != [0x3b, 0xd3]
            || !matches!(row[13].raw.as_slice(), [0x75, _])
            || row[14].raw != [0x3b, 0xc1]
            || !matches!(row[15].raw.as_slice(), [0x75, _])
            || row.iter().any(|i| i.reloc)
        {
            return None;
        }
        let join = row[15].branch_target?;
        let target = row[6].branch_target?;
        let ctx = &self.ctx;
        let slots = ctx.params.get(&target)?;
        if row[13].branch_target != Some(join)
            || !ctx.spans.contains(&target)
            || ctx.results.get(&target)? != "Word"
            || slots.len() != 2
            || slots[0].typename != "Word"
            || slots[1].typename != "Byte"
            || slots.iter().any(|s| s.size != 2 || s.is_var || s.is_link || s.is_result)
        {
            return None;
        }
        let (scope, key) = s1a::widen_operand(&row[0].raw, true, false)?;
        let arg = widen_name(ctx, scope, key, &["byte"])?;
        let (scope, key) = s1a::widen_operand(&row[10].raw, true, true)?;
        let signed = widen_name(ctx, scope, key, &["integer"]).or_else(|| {
            widen_name(ctx, scope, key, &["word"]).map(|w| format!("Integer({w})"))
        })?;
        let text = format!("{}({arg}, {}) = {signed}", own_name(ctx, target), row[3].raw[1]);
        Some((text, join, row[15].end() - row[0].addr))
    }

    /// Signed frame word <= DS LongInt.
    fn commit_local_long_le(&mut self, pos: i64) -> Option<i64> {
        let header = self.insns.get(pos as usize..pos as usize + 7)?;
        let [load, cwd, high, less, greater, low, above] = header else { return None };
        let depth = match load.raw.as_slice() {
            [0x8b, 0x46, d] => -i64::from(*d as i8),
            [0x8b, 0x86, a, b] => -i64::from(i16::from_le_bytes([*a, *b])),
            _ => return None,
        };
        let target = above.branch_target?;
        let end = above.addr + above.raw.len() as i64;
        if depth < 2 || load.raw.len() != (if depth <= 128 { 3 } else { 4 })
            || cwd.raw != [0x99] || less.raw != [0x7c, 8]
            || !greater.raw.starts_with(&[0x7f]) || !above.raw.starts_with(&[0x77])
            || target <= end || greater.branch_target != Some(target)
            || header.iter().any(|i| i.reloc)
        {
            return None;
        }
        let [0x3b, 0x06, a, b] = low.raw.as_slice() else { return None };
        let [0x3b, 0x16, c, d] = high.raw.as_slice() else { return None };
        let off = i64::from(u16::from_le_bytes([*a, *b]));
        let (global, kind) = self.variables_hm.get(&off)?;
        if kind != "longint" || i64::from(u16::from_le_bytes([*c, *d])) != off + 2 {
            return None;
        }
        let (name, kind) = self.ctx.frame_locals.get(&depth)?;
        let lhs = match kind.as_str() {
            "integer" => name.clone(),
            "word" => format!("Integer({name})"),
            _ => return None,
        };
        let text = format!("{lhs} <= {}{global}", self.ctx.prefix);
        let got = ("local_long".into(), depth, off, false, 4, "le".into(), target, end - load.addr);
        self.commit_cond_scoped(Some(got), pos, Some(&text), true, false)
    }

    /// `(N >= low) and (N <= high)` with a shared short else branch.
    /// The signed high-word test skips the unsigned low-word comparison
    /// on success, first to the second test, then to the body.
    fn commit_long_interval(&mut self, pos: i64) -> Option<i64> {
        let rows = self.insns.get(pos as usize..pos as usize + 10)?;
        for half in rows.chunks_exact(5) {
            if !matches!(half[0].raw.as_slice(), [0x83, 0x3e, _, _, 0])
                || half[1].branch_target != Some(half[4].end())
                || half[2].branch_target != rows[4].branch_target
                || half[4].branch_target != rows[4].branch_target
            {
                return None;
            }
        }
        for (i, op) in [(1, 0x7f), (2, 0x7c), (4, 0x72), (6, 0x7c), (7, 0x7f), (9, 0x77)] {
            if rows[i].reloc || rows[i].raw.len() != 2 || rows[i].raw[0] != op {
                return None;
            }
        }
        let (off, low) = s1a::long_cmp(&rows[3])?;
        let (other, high) = s1a::long_cmp(&rows[8])?;
        if off != other || off > 0xfffc || rows[0].raw != rows[5].raw
            || s1a::long_cmp(&rows[0])? != (off + 2, 0) || rows[5].reloc
            || (rows[3].raw.len() == 5) != (-128..=127).contains(&low)
            || (rows[8].raw.len() == 5) != (-128..=127).contains(&high)
        {
            return None;
        }
        let entry = self.ctx.variables.get(&off)?;
        if entry.1 != "longint" {
            return None;
        }
        let name = crate::s1b_help::var_text(&self.ctx, off, entry);
        let cond = format!("({name} >= {}) and ({name} <= {})", low & 0xffff, high & 0xffff);
        let length = rows[9].end() - rows[0].addr;
        let got = ("long".into(), off, low, true, 2, "ge".into(), rows[4].branch_target?, length);
        self.commit_cond_else(pos, &got, &cond)
    }

    /// Twin of `attempt_long_if`: LongInt relational header if.
    pub fn attempt_long_if(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.commit_byte_diff(pos) {
            return RowVerdict::Commit(stop);
        }
        if let Some(stop) = self.commit_long_product_guard(pos) {
            return RowVerdict::Commit(stop);
        }
        if let Some(stop) = self.commit_long_order_guard(pos) {
            return RowVerdict::Commit(stop);
        }
        if let Some((text, join, length)) = self.wide_byte_call_eq(pos) {
            let got = ("wide_byte_call".into(), 0, 0, false, 4, "jne".into(), join, length);
            if let Some(stop) = self.commit_cond_scoped(Some(got), pos, Some(&text), true, false) {
                return RowVerdict::Commit(stop);
            }
        }
        if let Some(stop) = self.commit_local_long_le(pos) {
            return RowVerdict::Commit(stop);
        }
        if self.ctx.allow_near_long_else {
            if let Some(stop) = self.commit_long_interval(pos) {
                return RowVerdict::Commit(stop);
            }
        }
        let got = s1a::long_cond(&self.insns, pos);
        let alternative = self.ctx.allow_near_long_else.then(|| got.clone()).flatten();
        let stop = self.commit_cond(got, pos, None)
            .or_else(|| self.commit_near_long_else(pos, alternative));
        match stop {
            Some(stop) => RowVerdict::Commit(stop),
            None => RowVerdict::Next,
        }
    }

    /// `if C then A else B` with a short test: the then-part ends with a
    /// jump over the else-part. Used by the procedures of a program.
    pub(crate) fn commit_cond_else(
        &mut self, pos: i64, got: &(String, i64, i64, bool, i64, String, i64, i64), cond: &str,
    ) -> Option<i64> {
        let else_start = got.6;
        let stop = self.take(pos, got.7)?;
        let (_, tail, _, _) = s1a::check_then_else_body(
            &self.insns, pos, stop - pos, else_start, self.ctx.body_end,
            &self.by_addr, &self.label_addrs, &self.jumpers, true,
        )?;
        let trailing = &self.insns[tail as usize];
        let join = trailing.branch_target?;
        let first = self.insns[pos as usize].addr;
        let short = s1a::needless_jump(trailing);
        if self.consumed.contains(&tail) || short || self.cond_crossed(first, join) {
            return None;
        }
        let header = format!("  if {cond} then");
        if header.lines().any(|line| line.len() > STATEMENT_CAP) {
            return None;
        }
        let header_stop = self.insns[(stop - 1) as usize].end();
        self.consumed.extend(pos..stop);
        self.consumed.insert(tail);
        self.found.conds.insert(first, (join, header, header_stop));
        self.found.elses.insert(first, (else_start, join, trailing.addr));
        Some(stop)
    }

    fn commit_near_long_else(
        &mut self, pos: i64, got: Option<(String, i64, i64, bool, i64, String, i64, i64)>,
    ) -> Option<i64> {
        let got = got?;
        let else_start = got.6;
        let stop = self.take(pos, got.7)?;
        if stop - pos != 5 {
            return None;
        }
        let (_, tail, _, _) = s1a::check_then_else_body(
            &self.insns, pos, stop - pos, else_start, self.ctx.body_end,
            &self.by_addr, &self.label_addrs, &self.jumpers, true,
        )?;
        let trailing = &self.insns[tail as usize];
        let join = trailing.branch_target?;
        let first = self.insns[pos as usize].addr;
        if self.consumed.contains(&tail) || s1a::shortenable_jump(trailing)
            || self.cond_crossed(first, join)
        {
            return None;
        }
        let text = s1a::if_cond_text(got, &self.variables_hm, &self.ctx.prefix)?;
        let header = format!("  if {text} then");
        if header.len() > STATEMENT_CAP {
            return None;
        }
        let header_stop = self.insns[(stop - 1) as usize].end();
        self.consumed.extend(pos..stop);
        self.consumed.insert(tail);
        self.found.conds.insert(first, (join, header, header_stop));
        self.found.elses.insert(first, (else_start, join, trailing.addr));
        Some(stop)
    }

    /// Step one row by table name, with the `_rolled_back`
    /// wrapper (truncate `found.order` on any non-commit) and
    /// the `_soften_abort` wrapper (abort demotes to next)
    /// applied exactly like the table build.
    pub fn step(&mut self, name: &str, pos: i64) -> RowVerdict {
        let mark = self.found.order.len();
        let mut verdict = match name {
            "bytefed_if" => self.attempt_bytefed_if(pos),
            "len_if" => self.attempt_len_if(pos),
            "long_if" => self.attempt_long_if(pos),
            "new" => self.attempt_new(pos),
            "dispose" => self.attempt_dispose(pos),
            "num_if" => self.attempt_num_if(pos),
            "randomize" => self.attempt_randomize(pos),
            "dword_copy" => self.attempt_dword_copy(pos),
            "byte_copy" => self.attempt_byte_copy(pos),
            "word_copy" => self.attempt_word_copy(pos),
            "word_zero" => self.attempt_word_zero(pos),
            "long_div" => self.attempt_long_div(pos),
            "move" => self.attempt_move(pos),
            "real_if" => self.attempt_real_if(pos),
            "real_store" => self.attempt_real_store(pos),
            "write" => self.attempt_write(pos),
            "byte_self_arith" => self.attempt_byte_self_arith(pos),
            "fillchar" => self.attempt_fillchar(pos),
            "word_mod" => self.attempt_word_mod(pos),
            "expr_store" => self.attempt_expr_store(pos),
            "local_if" => self.attempt_local_if(pos),
            "real_trunc_callarg" => self.attempt_real_trunc_callarg(pos),
            "word_shr_div" => self.attempt_word_shr_div(pos),
            "word_div" => self.attempt_word_div(pos),
            "read_str_local" => self.attempt_read_str_local(pos),
            "repeat_bool_far" => self.attempt_repeat_bool_far(pos),
            "seek" => self.attempt_seek(pos),
            "repeat_cond" => self.attempt_repeat_cond(pos),
            "param_cond" => self.attempt_param_cond(pos),
            "random_int_self" => self.attempt_random_int_self(pos),
            "random_sub" => self.attempt_random_sub(pos),
            "close" => self.attempt_close(pos),
            "random_byte_self" => self.attempt_random_byte_self(pos),
            "byte_add_word" => self.attempt_byte_add_word(pos),
            "far_store" => self.attempt_far_store(pos),
            "halt" => self.attempt_halt(pos),
            "long_arith" => self.attempt_long_arith(pos),
            "near_call" => self.attempt_near_call(pos),
            "ifield_byte_if" => self.attempt_ifield_byte_if(pos),
            "read_int" => self.attempt_read_int(pos),
            "read_str_farfield" => self.attempt_read_str_farfield(pos),
            "ptr_assign" => self.attempt_ptr_assign(pos),
            "read_str_tablecell" => self.attempt_read_str_tablecell(pos),
            "str_eq_repeat" => self.attempt_str_eq_repeat(pos),
            "str_eq_table" => self.attempt_str_eq_table(pos),
            "local_repeat" => self.attempt_local_repeat(pos),
            "ptr_source" => self.attempt_ptr_source(pos),
            "read_int_wordcell" => self.attempt_read_int_wordcell(pos),
            "word_copy_frame" => self.attempt_word_copy_frame(pos),
            "ioresult_nonzero" => self.attempt_ioresult_nonzero(pos),
            "ifield_word_if" => self.attempt_ifield_word_if(pos),
            "ioresult_zero" => self.attempt_ioresult_zero(pos),
            "ptr_store" => self.attempt_ptr_store(pos),
            "random_cond" => self.attempt_random_cond(pos),
            "read_int_plaintable" => self.attempt_read_int_plaintable(pos),
            "read_int_tablecell" => self.attempt_read_int_tablecell(pos),
            "word_arith" => self.attempt_word_arith(pos),
            "random_add" => self.attempt_random_add(pos),
            "record_str_assign" => self.attempt_record_str_assign(pos),
            "assign" => self.attempt_assign(pos),
            "long_expr" => self.attempt_long_expr(pos),
            "long_sub_call" => self.attempt_long_sub_call(pos),
            "or_ands" => self.attempt_or_ands(pos),
            "str_repeat" => self.attempt_str_repeat(pos),
            "byte_widen" => self.attempt_byte_widen(pos),
            "delete" => self.attempt_delete(pos),
            "repeat_or" => self.attempt_repeat_or(pos),
            "upcase" => self.attempt_upcase(pos),
            "long_far" => self.attempt_long_far(pos),
            "random_two" => self.attempt_random_two(pos),
            "read_char" => self.attempt_read_char(pos),
            "read_str" => self.attempt_read_str(pos),
            "str_eq_local_far" => self.attempt_str_eq_local_far(pos),
            "str_assign" => self.attempt_str_assign(pos),
            "random" => self.attempt_random(pos),
            "random_divmod" => self.attempt_random_divmod(pos),
            "write_int_plaintable" => self.attempt_write_int_plaintable(pos),
            "or" => self.attempt_or(pos),
            "arith_if" => self.attempt_arith_if(pos),
            "eof_goto" => self.attempt_eof_goto(pos),
            "num_or" => self.attempt_num_or(pos),
            "str_eq_local" => self.attempt_str_eq_local(pos),
            "str_charelem" => self.attempt_str_charelem(pos),
            "word_table_goto" => self.attempt_word_table_goto(pos),
            "ifield_zero_store" => self.attempt_ifield_zero_store(pos),
            "ifield_word_goto" => self.attempt_ifield_word_goto(pos),
            "ifield_byte_goto" => self.attempt_ifield_byte_goto(pos),
            "ifield_byte_const" => self.attempt_ifield_byte_const(pos),
            "param_goto" => self.attempt_param_goto(pos),
            "str_far_assign" => self.attempt_str_far_assign(pos),
            "byte_table_store" => self.attempt_byte_table_store(pos),
            "repeat_near" => self.attempt_repeat_near(pos),
            "word_self_arith" => self.attempt_word_self_arith(pos),
            "word_zero_local" => self.attempt_word_zero_local(pos),
            "byte_table_if" => self.attempt_byte_table_if(pos),
            "open" => self.attempt_open(pos),
            "ifield_word_read" => self.attempt_ifield_word_read(pos),
            "ptr_empty" => self.attempt_ptr_empty(pos),
            "repeat_arith" => self.attempt_repeat_arith(pos),
            "byte_const" => self.attempt_byte_const(pos),
            "local_repeat_or" => self.attempt_local_repeat_or(pos),
            "bool_call_if" => self.attempt_bool_call_if(pos),
            "if_delete" => self.attempt_if_delete(pos),
            "arith_far" => self.attempt_arith_far(pos),
            "word_table_if" => self.attempt_word_table_if(pos),
            "call_result" => self.attempt_call_result(pos),
            "random_pushed_trunc" => self.attempt_random_pushed_trunc(pos),
            "word_table_read" => self.attempt_word_table_read(pos),
            "str_repeat_or" => self.attempt_str_repeat_or(pos),
            "bare_goto" => self.attempt_bare_goto(pos),
            "indexed_ptr_store" => self.attempt_indexed_ptr_store(pos),
            "blockrw" => self.attempt_blockrw(pos),
            "real_trunc" => self.attempt_real_trunc(pos),
            "indexed_assign" => self.attempt_indexed_assign(pos),
            "ioresult_check" => self.attempt_ioresult_check(pos),
            "str_pair_repeat" => self.attempt_str_pair_repeat(pos),
            "word_table_store" => self.attempt_word_table_store(pos),
            "byte_table_goto" => self.attempt_byte_table_goto(pos),
            "far_call_result" => self.attempt_far_call_result(pos),
            "str_empty_or" => self.attempt_str_empty_or(pos),
            "bool_call_or" => self.attempt_bool_call_or(pos),
            "real_trunc_store" => self.attempt_real_trunc_store(pos),
            "if_else_near" => self.attempt_if_else_near(pos),
            "random_frame" => self.attempt_random_frame(pos),
            "random_index" => self.attempt_random_index(pos),
            "real_trunc_selfop" => self.attempt_real_trunc_selfop(pos),
            "trivial" => self.attempt_trivial(pos),
            "val" => self.attempt_val(pos),
            "str_idx_cmp" => self.attempt_str_idx_cmp(pos),
            "str_pair_repeat_or" => self.attempt_str_pair_repeat_or(pos),
            "ioresult_near" => self.attempt_ioresult_near(pos),
            "random_call_arg" => self.attempt_random_call_arg(pos),
            "str_callres" => self.attempt_str_callres(pos),
            "word_table_sub" => self.attempt_word_table_sub(pos),
            "far_and" => self.attempt_far_and(pos),
            "real_trunc_pushleaf" => self.attempt_real_trunc_pushleaf(pos),
            "str_pair" => self.attempt_str_pair(pos),
            "str_eq" => self.attempt_str_eq(pos),
            "for_global" => self.attempt_for_global(pos),
            "lea_assign" => self.attempt_lea_assign(pos),
            "param_call" => self.attempt_param_call(pos),
            "real_trunc_arith" => self.attempt_real_trunc_arith(pos),
            "random_arith" => self.attempt_random_arith(pos),
            "readln" => self.attempt_readln(pos),
            "param_copy" => self.attempt_param_copy(pos),
            "record_copy" => self.attempt_record_copy(pos),
            "open_copy" => self.attempt_open_copy(pos),
            "chain_arg_call" => self.attempt_chain_arg_call(pos),
            "real_trunc_pushop" => self.attempt_real_trunc_pushop(pos),
            "goto" => self.attempt_goto(pos),
            "case" => self.attempt_case(pos),
            "case_ranges" => self.attempt_case_ranges(pos),
            "while" => self.attempt_while(pos),
            "range_test" => self.attempt_range_test(pos),
            "char_arg_call" => self.attempt_char_arg_call(pos),
            "str_num" => self.attempt_str_num(pos),
            "word_const" => self.attempt_word_const(pos),
            "for_local" => self.attempt_for_local(pos),
            "expr_call" => self.attempt_expr_call(pos),
            "incdec" => self.attempt_incdec(pos),
            "expr_chain" => self.attempt_expr_chain(pos),
            "for_byte" => self.attempt_for_byte(pos),
            _ => panic!("s1b covers only landed rows: {name}"),
        };
        if self.soft && verdict == RowVerdict::Abort {
            verdict = RowVerdict::Next;
        }
        if !matches!(verdict, RowVerdict::Commit(_)) {
            self.found.order.truncate(mark);
        }
        verdict
    }
}

/// Convert instruction rows from the 8-tuple layout the tests
/// assemble (`addr, raw, mnemonic, op_str, reloc,
/// branch_target, far_call, id`), the same layout `SpanView` takes.
#[cfg(feature = "python")]
pub fn insns_from_rows(rows: &Bound<PyAny>) -> PyResult<Vec<MInsn>> {
    let mut insns = Vec::new();
    for row in rows.try_iter()? {
        let row = row?;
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
    Ok(insns)
}

/// Parse a longexpr node tuple (unknown tags decline,
/// exactly like the original's final None).
#[cfg(feature = "python")]
fn long_node_from_py(
    obj: &Bound<PyAny>,
) -> PyResult<Option<crate::s1a::LongNode>> {
    use crate::s1a::LongNode;
    let items: Vec<Bound<PyAny>> = obj.extract()?;
    if items.is_empty() {
        return Err(pyo3::exceptions::PyIndexError::new_err(
            "empty node",
        ));
    }
    let tag: String = items[0].extract()?;
    let arity = |n: usize| {
        if items.len() != n {
            Err(pyo3::exceptions::PyValueError::new_err(
                "bad longexpr node",
            ))
        } else {
            Ok(())
        }
    };
    match tag.as_str() {
        "mem" => {
            arity(5)?;
            Ok(Some(LongNode::Mem(
                items[1].extract()?,
                items[2].extract()?,
                items[3].extract()?,
                items[4].extract()?,
            )))
        }
        "param" => {
            arity(4)?;
            Ok(Some(LongNode::Param(
                items[1].extract()?,
                items[2].extract()?,
                items[3].extract()?,
            )))
        }
        "const" => {
            arity(2)?;
            Ok(Some(LongNode::Const(items[1].extract()?)))
        }
        "byteprod" => {
            arity(4)?;
            Ok(Some(LongNode::ByteProd(
                items[1].extract()?,
                items[2].extract()?,
                items[3].is_truthy()?,
            )))
        }
        "random" => {
            arity(6)?;
            Ok(Some(LongNode::Random(
                items[1].extract()?,
                items[2].extract()?,
                items[3].extract()?,
                items[4].extract()?,
                items[5].extract()?,
            )))
        }
        "bin" => {
            arity(4)?;
            let Some(left) = long_node_from_py(&items[2])? else {
                return Ok(None);
            };
            let Some(right) = long_node_from_py(&items[3])? else {
                return Ok(None);
            };
            Ok(Some(LongNode::Bin(
                items[1].extract()?,
                Box::new(left),
                Box::new(right),
            )))
        }
        "helpercall" => {
            arity(2)?;
            Ok(Some(LongNode::HelperCall(items[1].extract()?)))
        }
        "fmem" => {
            arity(2)?;
            Ok(Some(LongNode::FMem(items[1].extract()?)))
        }
        "adj" => {
            arity(4)?;
            let Some(sub) = long_node_from_py(&items[3])? else {
                return Ok(None);
            };
            Ok(Some(LongNode::Adj(
                items[1].extract()?,
                items[2].extract()?,
                Box::new(sub),
            )))
        }
        "funccall" => {
            arity(3)?;
            let args: Vec<(String, i64, i64)> = items[2].extract()?;
            Ok(Some(LongNode::FuncCall(items[1].extract()?, args)))
        }
        _ => Ok(None),
    }
}

/// Render a longexpr node as tag-headed tuples.
#[cfg(feature = "python")]
fn long_node_to_val(node: &crate::s1a::LongNode) -> crate::span::Val {
    use crate::s1a::LongNode;
    use crate::span::Val;
    match node {
        LongNode::Mem(off, op, konst, widen) => Val::Tuple(vec![
            Val::Str("mem".to_string()),
            Val::Int(*off),
            Val::Str(op.clone()),
            Val::Int(*konst),
            Val::Str(widen.clone()),
        ]),
        LongNode::Param(disp, op, konst) => Val::Tuple(vec![
            Val::Str("param".to_string()),
            Val::Int(*disp),
            Val::Str(op.clone()),
            Val::Int(*konst),
        ]),
        LongNode::Const(value) => Val::Tuple(vec![
            Val::Str("const".to_string()),
            Val::Int(*value),
        ]),
        LongNode::ByteProd(off, factor, signed) => Val::Tuple(vec![
            Val::Str("byteprod".to_string()),
            Val::Int(*off),
            Val::Int(*factor),
            Val::Bool(*signed),
        ]),
        LongNode::Random(kind, value, shl, computed, addend) => {
            Val::Tuple(vec![
                Val::Str("random".to_string()),
                Val::Str(kind.clone()),
                Val::Int(*value),
                Val::Int(*shl),
                Val::Int(*computed),
                Val::Int(*addend),
            ])
        }
        LongNode::Bin(op, left, right) => Val::Tuple(vec![
            Val::Str("bin".to_string()),
            Val::Str(op.clone()),
            long_node_to_val(left),
            long_node_to_val(right),
        ]),
        LongNode::HelperCall(name) => Val::Tuple(vec![
            Val::Str("helpercall".to_string()),
            Val::Str(name.clone()),
        ]),
        LongNode::FMem(off) => Val::Tuple(vec![
            Val::Str("fmem".to_string()),
            Val::Int(*off),
        ]),
        LongNode::Adj(op, konst, sub) => Val::Tuple(vec![
            Val::Str("adj".to_string()),
            Val::Str(op.clone()),
            Val::Int(*konst),
            long_node_to_val(sub),
        ]),
        LongNode::FuncCall(target, args) => Val::Tuple(vec![
            Val::Str("funccall".to_string()),
            Val::Int(*target),
            Val::List(
                args.iter()
                    .map(|(kind, pushes, start)| {
                        Val::Tuple(vec![
                            Val::Str(kind.clone()),
                            Val::Int(*pushes),
                            Val::Int(*start),
                        ])
                    })
                    .collect(),
            ),
        ]),
    }
}

/// Guard a probe position the way direct indexing does
/// (negatives wrap, anything else out of range fails).
#[cfg(feature = "python")]
pub(crate) fn check_pos(total: i64, pos: i64) -> PyResult<()> {
    if pos < -total || pos >= total {
        return Err(pyo3::exceptions::PyIndexError::new_err(
            "position out of range",
        ));
    }
    Ok(())
}

/// Guard a probe position for twins that decline (rather
/// than index) past the end: only deep negatives fail.
#[cfg(feature = "python")]
pub(crate) fn check_pos_lo(total: i64, pos: i64) -> PyResult<()> {
    if pos < -total {
        return Err(pyo3::exceptions::PyIndexError::new_err(
            "position out of range",
        ));
    }
    Ok(())
}

/// Render a row verdict in Python shape.
#[cfg(feature = "python")]
fn verdict_to_py(py: Python<'_>, verdict: &RowVerdict) -> Py<PyAny> {
    match verdict {
        RowVerdict::Next => "next".into_pyobject(py).unwrap().into_any().unbind(),
        RowVerdict::Skip => "skip".into_pyobject(py).unwrap().into_any().unbind(),
        RowVerdict::Abort => {
            "abort".into_pyobject(py).unwrap().into_any().unbind()
        }
        RowVerdict::Commit(stop) => ("commit", stop)
            .into_pyobject(py)
            .unwrap()
            .into_any()
            .unbind(),
    }
}

/// Convert a string-operand probe value: ints pass through,
/// table/ptable arms take 6/7-tuples (tag plus fields).
#[cfg(feature = "python")]
fn str_operand_of(
    kind: &str,
    val: &Bound<PyAny>,
) -> PyResult<Option<StrOperand>> {
    if kind == "table" || kind == "ptable" {
        let items: Vec<Bound<PyAny>> = val.extract()?;
        if kind == "table" && items.len() != 6 {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "bad table part",
            ));
        }
        if kind == "ptable" && items.len() < 7 {
            // Short ptable parts decline (the twin's own
            // length gate), exactly like the original.
            return Ok(None);
        }
        let field = if kind == "ptable" {
            Some(items[6].extract()?)
        } else {
            None
        };
        return Ok(Some(StrOperand::Part(TablePart {
            space: items[1].extract()?,
            ident: items[2].extract()?,
            adjust: items[3].extract()?,
            factor: items[4].extract()?,
            base: items[5].extract()?,
            field,
        })));
    }
    Ok(Some(StrOperand::Int(val.extract()?)))
}

/// Test-only lockstep engine: the harness injects the Python
/// scan state before each ported row and compares the verdict
/// plus the resulting state after.
#[cfg(feature = "python")]
#[pyclass]
pub struct LockstepEngine {
    engine: Engine,
}

#[cfg(feature = "python")]
#[pymethods]
impl LockstepEngine {
    /// Build over instruction rows plus a live `_SpanCtx`.
    #[new]
    fn new(
        rows: &Bound<PyAny>,
        ctx: &Bound<PyAny>,
        soft: bool,
    ) -> PyResult<Self> {
        let insns = insns_from_rows(rows)?;
        let ctx = span_ctx_from_py(ctx)?;
        let mut engine = Engine::new(insns, ctx, soft);
        // The standard-file set is bundle-global mutable;
        // snapshot it per engine like the bridge will.
        let py = rows.py();
        let standard = py
            .import("tpdecomp.reconstruct")?
            .getattr("STANDARD_FILES")?;
        engine.standard_files = standard
            .try_iter()?
            .map(|v| v?.extract::<i64>())
            .collect::<PyResult<HashSet<i64>>>()?;
        Ok(LockstepEngine { engine })
    }

    /// Replace found/consumed/ctx sinks with the live Python
    /// scan state (injection before a ported row).
    fn sync(
        &mut self,
        found: &Bound<PyAny>,
        consumed: Vec<i64>,
        ctx: &Bound<PyAny>,
    ) -> PyResult<()> {
        self.engine.found = found_from_py(found)?;
        self.engine.consumed = consumed.into_iter().collect();
        // Only the write-back sinks can differ mid-span; the
        // rest of ctx is span-fixed (converted at build).
        self.engine.ctx.frame_ws = ctx.getattr("frame_ws")?.extract()?;
        let param_temps = ctx.getattr("param_temps")?;
        let param_temps = param_temps.cast::<PyDict>()?;
        self.engine.ctx.param_temps = str_map(&param_temps)?;
        self.engine.ctx.chain_temps =
            ctx.getattr("chain_temps")?.extract()?;
        self.engine.ctx.vrelax = ctx.getattr("vrelax")?.extract()?;
        let vsink: Vec<Bound<PyAny>> = ctx.getattr("vsink")?.extract()?;
        self.engine.ctx.vsink.clear();
        for vote in vsink.iter() {
            self.engine.ctx.vsink.push(VsinkVote::from_py(vote)?);
        }
        self.engine.ctx.i_minus = ctx.getattr("i_minus")?.extract()?;
        self.engine.ctx.allow_for = ctx.getattr("allow_for")?.extract()?;
        Ok(())
    }

    /// Step one row, returning its verdict in Python shape.
    /// Panics propagate like the original's exceptions.
    fn step(&mut self, name: &str, pos: i64) -> PyResult<Py<PyAny>> {
        let verdict = match std::panic::catch_unwind(
            std::panic::AssertUnwindSafe(|| self.engine.step(name, pos)),
        ) {
            Ok(verdict) => verdict,
            Err(payload) => std::panic::resume_unwind(payload),
        };
        Ok(Python::attach(|py| verdict_to_py(py, &verdict)))
    }

    /// The current found as a live `_SpanShapes`.
    fn found(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        found_to_py(py, &self.engine.found)
    }

    /// The current consumed positions, sorted.
    fn consumed(&self) -> Vec<i64> {
        let mut out: Vec<i64> =
            self.engine.consumed.iter().copied().collect();
        out.sort();
        out
    }

    /// Twin of the nested `_helper_named`.
    fn nest_helper_named(
        &self,
        pos: i64,
        name: &str,
    ) -> PyResult<bool> {
        check_pos(self.engine.insns.len() as i64, pos)?;
        Ok(self.engine.helper_named(pos, name))
    }

    /// Twin of the nested `note_literal`.
    fn nest_note_literal(&mut self, offset: i64) -> bool {
        self.engine.note_literal(offset)
    }

    /// Twin of the nested `slot_of`.
    fn nest_slot_of(&self, param: i64) -> Option<(String, Option<i64>)> {
        self.engine.slot_of(param)
    }

    /// Twin of the nested `want_depth`.
    fn nest_want_depth(&self, capacity: i64) -> i64 {
        self.engine.want_depth(capacity)
    }

    /// Twin of the nested `_frame_string`.
    fn nest_frame_string(&self, depth: i64) -> Option<(String, String)> {
        self.engine.frame_string(depth)
    }

    /// Twin of the nested `_counter_text`.
    fn nest_counter_text(
        &self,
        space: &str,
        ident: i64,
    ) -> Option<String> {
        self.engine.counter_text(space, ident)
    }

    /// Twin of the nested `_pointer_dest`.
    fn nest_pointer_dest(
        &self,
        pointer: &str,
        layout: &Bound<PyDict>,
        field: i64,
    ) -> PyResult<Option<String>> {
        let mut map = IndexMap::with_capacity(layout.len());
        for (key, value) in layout.iter() {
            let pair: (String, Option<i64>) = value.extract()?;
            map.insert(key.extract()?, pair);
        }
        Ok(self.engine.pointer_dest(pointer, &map, field))
    }

    /// Twin of the nested `frame_disp`.
    fn nest_frame_disp(
        &self,
        pos: i64,
        opcode: i64,
        reg: i64,
    ) -> PyResult<Option<i64>> {
        check_pos(self.engine.insns.len() as i64, pos)?;
        Ok(self.engine.frame_disp(pos, opcode, reg))
    }

    /// Twin of the nested `real_parses` (cached).
    fn nest_real_parses(
        &mut self,
        pos: i64,
    ) -> PyResult<Vec<(String, i64, i64)>> {
        check_pos_lo(self.engine.insns.len() as i64, pos)?;
        Ok(self.engine.real_parses_cached(pos))
    }

    /// Twin of the nested `_random_self_acc`.
    fn nest_random_self_acc(
        &self,
        space: &str,
        ident: i64,
        kind: &str,
    ) -> Option<String> {
        self.engine.random_self_acc(space, ident, kind)
    }

    /// Twin of the nested `_str_dst_text`.
    fn nest_str_dst_text(
        &self,
        kind: &str,
        val: i64,
        maxlen: i64,
    ) -> Option<String> {
        self.engine.str_dst_text(kind, val, maxlen)
    }

    /// Twin of the nested `_frame_file_arm`.
    fn nest_frame_file_arm(
        &self,
        pos: i64,
    ) -> PyResult<Option<(i64, i64)>> {
        check_pos(self.engine.insns.len() as i64, pos)?;
        Ok(self.engine.frame_file_arm(pos))
    }

    /// Twin of the nested `_temp_scratch_free`.
    fn nest_temp_scratch_free(
        &self,
        depth: i64,
        stop: Option<i64>,
    ) -> bool {
        self.engine.temp_scratch_free(depth, stop)
    }

    /// Twin of the nested `_str_src_text`.
    fn nest_str_src_text(
        &mut self,
        kind: &str,
        val: &Bound<PyAny>,
    ) -> PyResult<Option<String>> {
        let operand = str_operand_of(kind, val)?;
        let Some(operand) = operand else {
            return Ok(None);
        };
        Ok(self.engine.str_src_text(kind, &operand))
    }

    /// Twin of the nested `_str_side_text`.
    fn nest_str_side_text(
        &self,
        kind: &str,
        val: &Bound<PyAny>,
    ) -> PyResult<Option<String>> {
        let operand = str_operand_of(kind, val)?;
        let Some(operand) = operand else {
            return Ok(None);
        };
        Ok(self.engine.str_side_text(kind, &operand))
    }

    /// Twin of the nested `render_bool_call`.
    fn nest_render_bool_call(
        &mut self,
        callee: &str,
        args: Vec<(String, i64, i64)>,
        declarable: Vec<(i64, i64, bool, String, Option<i64>, bool, bool)>,
    ) -> Option<String> {
        let declarable: Vec<ParamSlotMirror> = declarable
            .iter()
            .map(|s| ParamSlotMirror {
                offset: s.0,
                size: s.1,
                is_var: s.2,
                typename: s.3.clone(),
                capacity: s.4,
                is_link: s.5,
                is_result: s.6,
            })
            .collect();
        let refs: Vec<(&str, i64, i64)> = args
            .iter()
            .map(|(k, p, s)| (k.as_str(), *p, *s))
            .collect();
        self.engine.render_bool_call(callee, &refs, &declarable)
    }

    /// Twin of the nested `_frame_upcase_text`.
    fn nest_frame_upcase_text(
        &self,
        depth: i64,
    ) -> PyResult<Option<String>> {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            || self.engine.frame_upcase_text(depth),
        )) {
            Ok(got) => Ok(got),
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }

    /// Twin of the nested `_temp_slot_write`.
    fn nest_temp_slot_write(
        &self,
        n: i64,
        depth: i64,
    ) -> PyResult<bool> {
        check_pos(self.engine.insns.len() as i64, n)?;
        Ok(self.engine.temp_slot_write(n, depth))
    }

    /// Twin of the nested `_temp_dead_slot`.
    fn nest_temp_dead_slot(
        &self,
        depth: i64,
        pos: i64,
        stop: i64,
    ) -> bool {
        self.engine.temp_dead_slot(depth, pos, stop)
    }

    /// Twin of the nested `_pointer_cell` (layout in map
    /// order for compare).
    fn nest_pointer_cell(
        &self,
        addr: i64,
    ) -> Option<(String, Vec<(i64, String, Option<i64>)>)> {
        self.engine.pointer_cell(addr).map(|(text, layout)| {
            (
                text,
                layout
                    .iter()
                    .map(|(off, (kind, cap))| {
                        (*off, kind.clone(), *cap)
                    })
                    .collect(),
            )
        })
    }

    /// Twin of the nested `_commit_upcase_indexed`.
    fn nest_commit_upcase_indexed(
        &mut self,
        pos: i64,
        got: (String, i64, i64, i64),
        py: Python<'_>,
    ) -> PyResult<Py<PyAny>> {
        check_pos(self.engine.insns.len() as i64, pos)?;
        let verdict = self.engine.commit_upcase_indexed(pos, got);
        Ok(verdict_to_py(py, &verdict))
    }

    /// Twin of the nested `_ifield_cmp_head`.
    fn nest_ifield_cmp_head(
        &self,
        pos: i64,
        width: i64,
    ) -> PyResult<Option<(String, String, i64, i64)>> {
        check_pos(self.engine.insns.len() as i64, pos)?;
        Ok(self.engine.ifield_cmp_head(pos, width))
    }

    /// Twin of the nested `_random_limit_text`.
    fn nest_random_limit_text(
        &self,
        kind: &str,
        value: i64,
        addend: i64,
        computed: i64,
    ) -> Option<String> {
        self.engine.random_limit_text(kind, value, addend, computed)
    }

    /// Twin of the nested `_random_tail_text`.
    fn nest_random_tail_text(
        &self,
        ops: Vec<Bound<PyAny>>,
        dest_kind: Option<String>,
    ) -> PyResult<Option<String>> {
        use crate::span::Val;
        let ops = ops.iter().map(|op| {
            let items: Vec<Bound<PyAny>> = op.extract()?;
            items.iter().enumerate().map(|(index, item)| {
                if index == 0 {
                    item.extract::<String>().map(Val::Str)
                } else if item.is_none() {
                    Ok(Val::None)
                } else {
                    Ok(item.extract::<i64>().map_or(Val::Str(String::new()), Val::Int))
                }
            }).collect::<PyResult<Vec<_>>>()
        }).collect::<PyResult<Vec<_>>>()?;
        Ok(self.engine.random_tail_probe(&ops, dest_kind.as_deref())?)
    }

    /// Twin of the nested `_random_sink_text`.
    fn nest_random_sink_text(
        &self,
        sink: &Bound<PyAny>,
    ) -> PyResult<Option<(String, String)>> {
        let items: Vec<Bound<PyAny>> = sink.extract()?;
        crate::span::check_probe_arity(items.len().min(3), 3)?;
        Ok(self.engine.random_sink_text(
            items[0].extract()?,
            items[1].extract()?,
            items[2].extract()?,
        ))
    }

    /// Twin of the nested `_alloc_element` (counter as a
    /// 3-tuple, tag ignored like the unpack).
    fn nest_alloc_element(
        &self,
        counter: &Bound<PyAny>,
        factor: i64,
        base: i64,
        size: i64,
    ) -> PyResult<Option<String>> {
        let items: Vec<Bound<PyAny>> = counter.extract()?;
        crate::span::check_probe_arity(items.len(), 3)?;
        Ok(self.engine.alloc_element(
            items[1].extract()?,
            items[2].extract()?,
            factor,
            base,
            size,
        ))
    }

    /// Twin of the nested `_alloc_shape`.
    fn nest_alloc_shape(
        &self,
        pos: i64,
        dispose: bool,
    ) -> PyResult<Option<(String, i64)>> {
        check_pos_lo(self.engine.insns.len() as i64, pos)?;
        Ok(self.engine.alloc_shape(pos, dispose))
    }

    /// Twin of the nested `loop_ok`.
    fn nest_loop_ok(
        &self,
        top: i64,
        test_pos: i64,
        stop_addr: i64,
    ) -> PyResult<bool> {
        Ok(self.engine.checked_loop_ok(top, test_pos, stop_addr)?)
    }

    /// Twin of the nested `_param_cond_text`.
    fn nest_param_cond_text(
        &self,
        first_pos: i64,
        jump_pos: i64,
    ) -> PyResult<Option<String>> {
        let total = self.engine.insns.len() as i64;
        check_pos(total, first_pos)?;
        check_pos(total, jump_pos)?;
        Ok(self.engine.param_cond_text(first_pos, jump_pos))
    }

    /// Twin of the nested `_real_store_at`.
    fn nest_real_store_at(
        &self,
        pos: i64,
    ) -> PyResult<Option<((String, i64), String, i64)>> {
        check_pos_lo(self.engine.insns.len() as i64, pos)?;
        Ok(self.engine.real_store_at(pos))
    }

    /// Twin of the nested `else_tail_ok`.
    fn nest_else_tail_ok(
        &self,
        first_addr: i64,
        body_start: i64,
        else_start: i64,
    ) -> Option<(i64, i64, i64)> {
        self.engine.else_tail_ok(first_addr, body_start, else_start)
    }

    /// Twin of the nested `or_chain_ok`.
    fn nest_or_chain_ok(
        &self,
        pos: i64,
        stop: i64,
        body: i64,
        join: i64,
        header_stop: i64,
    ) -> PyResult<bool> {
        check_pos(self.engine.insns.len() as i64, pos)?;
        if stop > self.engine.insns.len() as i64 {
            return Err(pyo3::exceptions::PyIndexError::new_err(
                "position out of range",
            ));
        }
        Ok(self.engine.or_chain_ok(pos, stop, body, join, header_stop))
    }

    /// Twin of the nested `_calldef_chain` (parts as
    /// tag-headed tuples, exactly like the original).
    fn nest_calldef_chain(
        &mut self,
        pos: i64,
        py: Python<'_>,
    ) -> PyResult<Py<PyAny>> {
        use crate::span::Val;
        let got = self.engine.calldef_chain(pos);
        let none = py.None();
        match got {
            None => Ok(none),
            Some((temp, parts, dst_kind, dst, maxlen, length)) => {
                let out = Val::Tuple(vec![
                    Val::Int(temp),
                    parts,
                    Val::Str(dst_kind),
                    dst,
                    Val::Int(maxlen),
                    Val::Int(length),
                ]);
                Ok(out
                    .into_pyobject(py)
                    .unwrap()
                    .into_any()
                    .unbind())
            }
        }
    }

    /// Twin of the nested `_index_text` (values as Val
    /// trees; malformed shapes decline).
    fn nest_index_text(
        &self,
        kind: &str,
        val: &Bound<PyAny>,
        length_ok: bool,
    ) -> PyResult<Option<String>> {
        let val = crate::span::val_from_py(val)?;
        Ok(self.engine.index_text(kind, &val, length_ok))
    }

    /// Twin of the nested `far_then_body_ok`.
    fn nest_far_then_body_ok(
        &self,
        first_addr: i64,
        body_start: i64,
        join: i64,
    ) -> bool {
        self.engine.far_then_body_ok(first_addr, body_start, join)
    }

    /// Twin of the nested `_longexpr_text`.
    fn nest_longexpr_text(
        &mut self,
        node: &Bound<PyAny>,
    ) -> PyResult<Option<String>> {
        let node = long_node_from_py(node)?;
        let Some(node) = node else {
            return Ok(None);
        };
        Ok(self.engine.longexpr_text(&node))
    }

    /// Twin of the nested `_longexpr_funccall`, via the S1a
    /// twin over the engine's cached context.
    fn nest_longexpr_funccall(
        &self,
        pos: i64,
        py: Python<'_>,
    ) -> PyResult<Py<PyAny>> {
        check_pos(self.engine.insns.len() as i64, pos)?;
        let got = crate::s1a::longexpr_funccall(
            &self.engine.insns,
            pos,
            &self.engine.helper_names,
            &self.engine.fctx,
        );
        let none = py.None();
        match got {
            None => Ok(none),
            Some((node, length)) => {
                use crate::span::Val;
                let out = Val::Tuple(vec![
                    long_node_to_val(&node),
                    Val::Int(length),
                ]);
                Ok(out
                    .into_pyobject(py)
                    .unwrap()
                    .into_any()
                    .unbind())
            }
        }
    }

    /// Twin of the nested `resolve_bool_call`.
    fn nest_resolve_bool_call(
        &self,
        pos: i64,
    ) -> Option<(
        i64,
        Vec<(String, i64, i64)>,
        i64,
        Vec<(i64, i64, bool, String, Option<i64>, bool, bool)>,
        String,
        Option<(i64, i64)>,
    )> {
        self.engine.resolve_bool_call(pos).map(
            |(target, args, byte_length, declarable, callee, crossed)| {
                (
                    target,
                    args,
                    byte_length,
                    declarable
                        .iter()
                        .map(|s| {
                            (
                                s.offset,
                                s.size,
                                s.is_var,
                                s.typename.clone(),
                                s.capacity,
                                s.is_link,
                                s.is_result,
                            )
                        })
                        .collect(),
                    callee,
                    crossed,
                )
            },
        )
    }

    /// The write-back sinks for compare (frame_ws, param_temps
    /// items, chain_temps, vrelax, vsink votes, i_minus).
    fn sinks(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let ctx = &self.engine.ctx;
        let param_temps = PyDict::new(py);
        for (depth, name) in ctx.param_temps.iter() {
            param_temps.set_item(depth, name)?;
        }
        let vsink = PyList::empty(py);
        for vote in ctx.vsink.iter() {
            vsink.append(vote.to_py(py))?;
        }
        let out = (
            ctx.frame_ws.clone(),
            param_temps,
            ctx.chain_temps.clone(),
            ctx.vrelax.clone(),
            vsink,
            ctx.i_minus.clone(),
        );
        Ok(out.into_pyobject(py).unwrap().into_any().unbind())
    }
}

/// Test-only probes: converters plus the lockstep engine.
#[cfg(feature = "python")]
pub mod probe {
    use super::*;

    /// Round-trip one `_SpanCtx` through the mirror (field
    /// counts plus a canonical re-render for compare).
    #[pyfunction]
    fn ctx_shape(ctx: &Bound<PyAny>) -> PyResult<(usize, usize, usize)> {
        let ctx = span_ctx_from_py(ctx)?;
        Ok((ctx.variables.len(), ctx.helpers.len(), ctx.slots.len()))
    }

    /// Round-trip one `_SpanShapes` through the mirror.
    #[pyfunction]
    fn found_roundtrip(found: &Bound<PyAny>) -> PyResult<Py<PyAny>> {
        let found = found_from_py(found)?;
        Python::attach(|py| found_to_py(py, &found))
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(ctx_shape, m)?)?;
        m.add_function(wrap_pyfunction!(found_roundtrip, m)?)?;
        m.add_class::<LockstepEngine>()?;
        Ok(())
    }
}

#[cfg(test)]
mod long_interval_tests {
    use super::*;

    fn interval() -> Engine {
        // Static TPC 7.01, N: LongInt; B: Byte;
        // if (N >= 1000) and (N <= 3000) then B := 2 else B := 1;
        let code = [
            0x83, 0x3e, 0x52, 0, 0, 0x7f, 10, 0x7c, 32,
            0x81, 0x3e, 0x50, 0, 0xe8, 3, 0x72, 24,
            0x83, 0x3e, 0x52, 0, 0, 0x7c, 10, 0x7f, 15,
            0x81, 0x3e, 0x50, 0, 0xb8, 11, 0x77, 7,
            0xc6, 6, 0x54, 0, 2, 0xeb, 5, 0xc6, 6, 0x54, 0, 1,
        ];
        let mut ctx = SpanCtx {
            body_end: code.len() as i64, allow_near_long_else: true,
            main_body: true, ..Default::default()
        };
        ctx.variables.insert(0x50, ("N".into(), "longint".into()));
        Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn both_bounds_share_one_else() {
        let mut e = interval();
        assert!(matches!(e.attempt_long_if(0), RowVerdict::Commit(10)));
        assert_eq!(e.found.conds[&0], (46, "  if (N >= 1000) and (N <= 3000) then".into(), 34));
        assert_eq!(e.found.elses[&0], (41, 46, 39));
    }

    #[test]
    fn reject_other_cell_or_different_failure_target() {
        let mut e = interval();
        e.insns[8].raw[2] += 4;
        assert!(e.commit_long_interval(0).is_none());
        let mut e = interval();
        e.insns[9].branch_target = Some(46);
        assert!(e.commit_long_interval(0).is_none());
    }
}
