//! S2: per-span sweep twins plus the bundle bridge.
//!
//! The 9 instruction sweeps of `convert_span` as nested
//! twins over the S1a/M1 matchers (no routing; the S2-F
//! bridge calls these once per span). Each matcher call
//! wraps in `catch_unwind` exactly where the original
//! wraps in `try/except`.

use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;

use crate::span::MInsn;
use crate::x86_ids::{X86_INS_LCALL};

/// Twin of `unit_reconstruct._block_file_key`.
pub fn block_file_key(file_off: i64) -> (bool, i64) {
    if file_off < 0 {
        (true, -file_off)
    } else {
        (false, file_off)
    }
}

/// Twin of `unit_reconstruct._block_recsize_span`.
pub fn block_recsize_span(
    body: &[MInsn],
    helper_names: &HashMap<i64, String>,
) -> HashMap<(bool, i64), i64> {
    let mut sizes: HashMap<(bool, i64), HashSet<i64>> = HashMap::new();
    for pos in 0..body.len() as i64 {
        let sized = std::panic::catch_unwind(|| {
            crate::s1a::reset_rewrite_sized_call(body, pos, helper_names)
        })
        .ok()
        .flatten();
        let Some(sized) = sized else {
            continue;
        };
        sizes
            .entry(block_file_key(sized.0))
            .or_default()
            .insert(sized.2);
    }
    sizes
        .into_iter()
        .filter_map(|(key, value)| {
            if value.len() == 1 {
                value.into_iter().next().map(|size| (key, size))
            } else {
                None
            }
        })
        .collect()
}

/// Twin of `unit_reconstruct.sweep_val_word_depths`.
pub fn sweep_val_word_depths(
    v: &[MInsn],
    helper_names: &HashMap<i64, String>,
) -> HashSet<i64> {
    let mut depths = HashSet::new();
    for pos in 0..v.len() as i64 {
        let hit = std::panic::catch_unwind(|| {
            crate::s1a::val_call(v, pos, helper_names)
        })
        .ok()
        .flatten();
        let Some(hit) = hit else {
            continue;
        };
        let (value, dest, _src, _length) = hit;
        if dest.0 == "local" {
            depths.insert(dest.1);
        }
        if value.0 == "lword" {
            depths.insert(value.1);
        }
    }
    depths
}

/// Twin of `unit_reconstruct.sweep_frame_chars`.
pub fn sweep_frame_chars(
    v: &[MInsn],
    helper_names: &HashMap<i64, String>,
) -> HashSet<i64> {
    let mut depths = HashSet::new();
    for pos in 0..v.len() as i64 {
        let hit = std::panic::catch_unwind(|| {
            crate::s1a::read_char_call(v, pos, helper_names)
        })
        .ok()
        .flatten();
        let Some(hit) = hit else {
            continue;
        };
        let (_file, dest, _terminator, _length) = hit;
        if dest.0 == "frame" {
            depths.insert(dest.1);
        }
    }
    depths
}

/// Twin of `unit_reconstruct.sweep_frame_files`.
pub fn sweep_frame_files(
    v: &[MInsn],
    helper_names: &HashMap<i64, String>,
) -> HashSet<i64> {
    let mut found = HashSet::new();
    for pos in 0..v.len() as i64 {
        let hit = std::panic::catch_unwind(|| {
            crate::s1a::assign_local_call(v, pos, helper_names)
        })
        .ok()
        .flatten();
        if let Some(hit) = hit {
            found.insert(hit.0);
            continue;
        }
        let depth = std::panic::catch_unwind(|| {
            crate::s1a::assign_file_depth(v, pos, helper_names)
        })
        .ok()
        .flatten();
        if let Some(depth) = depth {
            found.insert(depth);
        }
    }
    found
}

/// Twin of `unit_reconstruct.sweep_frame_caps`.
pub fn sweep_frame_caps(
    v: &[MInsn],
    helper_names: &HashMap<i64, String>,
) -> HashMap<i64, i64> {
    sweep_frame_caps_for_dialect(v, helper_names, false)
}

pub(crate) fn sweep_frame_caps_for_dialect(
    v: &[MInsn], helper_names: &HashMap<i64, String>, g_plus: bool,
) -> HashMap<i64, i64> {
    let ctx = crate::span::ProbeCtx {
        helper_names: helper_names.clone(),
        span_starts: HashSet::new(),
        ret_bytes: HashMap::new(),
        cross_bytes: None,
        helpers_id: 0,
        starts_id: 0,
        ret_id: 0,
        cross_id: None,
    };
    let mut caps: HashMap<i64, i64> = HashMap::new();
    let mut bad: HashSet<i64> = HashSet::new();
    let mut note = |dst: i64, maxlen: i64| {
        if bad.contains(&dst) {
            return;
        }
        match caps.get(&dst) {
            None => {
                caps.insert(dst, maxlen);
            }
            Some(&have) if have != maxlen => {
                bad.insert(dst);
                caps.remove(&dst);
            }
            Some(_) => {}
        }
    };
    for pos in 0..v.len() as i64 {
        let got = std::panic::catch_unwind(|| {
            crate::m1::str_expr_tail_for_dialect(v, &ctx, pos, g_plus)
        })
        .ok()
        .flatten();
        if let Some((dst, maxlen, _length)) = got {
            if let crate::m1::TailDst::Chain(kind, value) = dst {
                if kind == "lea" {
                    note(value, maxlen);
                }
            }
            continue;
        }
        let assign = std::panic::catch_unwind(|| {
            crate::m1::lea_str_assign(v, &ctx, pos)
        })
        .ok()
        .flatten();
        if let Some((_src, dst, maxlen, _length)) = assign {
            if let crate::m1::AsgArm::Lea(value) = dst {
                note(value, maxlen);
            }
            continue;
        }
        let called = std::panic::catch_unwind(|| {
            crate::m1::str_num_call_for_dialect(v, &ctx, pos, g_plus)
        })
        .ok()
        .flatten();
        if let Some((_value, (kind, val), maxlen, _length, _width)) = called {
            if kind == "lea" {
                note(val, maxlen);
            }
            continue;
        }
        let read = std::panic::catch_unwind(|| {
            crate::s1a::readln_local_call(v, pos, helper_names)
        })
        .ok()
        .flatten()
        .or_else(|| {
            std::panic::catch_unwind(|| {
                crate::s1a::read_str_local_call(v, pos, helper_names)
            })
            .ok()
            .flatten()
        });
        let Some(read) = read else {
            continue;
        };
        note(read.1, read.2);
    }
    // The original's closing `for dst in bad: caps.pop(dst)`
    // re-pops what note() already removed (bad entries only
    // enter alongside their pop), so it is dead; skipped.
    caps
}

/// The `helpers.UNTYPED_FILE_HELPERS` membership.
fn is_untyped_file_helper(name: &str) -> bool {
    matches!(
        name,
        "file_assign_untyped"
            | "file_open_reset_untyped"
            | "file_open_rewrite_untyped"
            | "file_close_untyped"
            | "file_block_read"
            | "file_block_write"
            | "file_seek"
            | "file_truncate"
    )
}

/// Twin of `unit_reconstruct.sweep_frame_bufs`.
pub fn sweep_frame_bufs(
    v: &[MInsn],
    helper_names: &HashMap<i64, String>,
) -> (HashMap<i64, i64>, HashSet<i64>, HashSet<i64>) {
    let mut bufs: HashMap<i64, i64> = HashMap::new();
    let mut ptrs: HashSet<i64> = HashSet::new();
    let results = sweep_transfer_buffers(v, helper_names, |kind, depth, extent| {
        if kind == "frame" && (1..=65520).contains(&extent) {
            if extent > bufs.get(&-depth).copied().unwrap_or(0) {
                bufs.insert(-depth, extent);
            }
        } else if kind == "fles" {
            ptrs.insert(-depth);
        }
    });
    (bufs, ptrs, results)
}

/// Twin of `unit_reconstruct.sweep_buf_offsets` over decoded scopes.
pub fn sweep_buf_offsets<'a>(
    bodies: impl IntoIterator<Item = &'a [MInsn]>,
    helper_names: &HashMap<i64, String>,
) -> (indexmap::IndexMap<i64, i64>, HashSet<i64>) {
    let mut buffers = indexmap::IndexMap::new();
    let mut pointers = HashSet::new();
    for body in bodies {
        sweep_transfer_buffers(body, helper_names, |kind, offset, extent| {
            if kind == "global" && (1..=65520).contains(&extent) {
                let widest = buffers.entry(offset).or_insert(0);
                *widest = (*widest).max(extent);
            } else if kind == "gles" {
                pointers.insert(offset);
            }
        });
    }
    (buffers, pointers)
}

/// Pair block transfers with record sizes within each scope before
/// collecting buffer addresses from block transfers, Move, and FillChar.
fn sweep_transfer_buffers(
    v: &[MInsn],
    helper_names: &HashMap<i64, String>,
    mut note: impl FnMut(&str, i64, i64),
) -> HashSet<i64> {
    let recsize = block_recsize_span(v, helper_names);
    let mut results = HashSet::new();
    let mut note = |kind, target, extent| {
        if let crate::s1a::MoveBufTarget::Addr(offset) = target {
            note(kind, offset, extent);
        }
    };
    for pos in 0..v.len() as i64 {
        let hit = std::panic::catch_unwind(|| {
            crate::s1a::block_transfer_call(v, pos, helper_names)
        })
        .ok()
        .flatten();
        let Some(hit) = hit else {
            continue;
        };
        let (file_off, _write, buf_kind, buf_target, count, res_kind,
             res_target, _length) = hit;
        let Some(size) = recsize.get(&block_file_key(file_off)) else {
            continue;
        };
        // Unbounded ints would fail the 65520 extent gate,
        // so a checked-multiply overflow skips identically.
        let Some(extent) = count.checked_mul(*size) else {
            continue;
        };
        note(buf_kind, buf_target, extent);
        if res_kind == Some("frame") {
            if let Some(target) = res_target {
                results.insert(-target);
            }
        }
    }
    for pos in 0..v.len() as i64 {
        let moved = std::panic::catch_unwind(|| {
            crate::s1a::move_call(v, pos, helper_names)
        })
        .ok()
        .flatten();
        if let Some(moved) = moved {
            let (src_kind, src_target, dst_kind, dst_target, count,
                 _length) = moved;
            note(src_kind, src_target, count);
            note(dst_kind, dst_target, count);
            continue;
        }
        let filled = std::panic::catch_unwind(|| {
            crate::s1a::fillchar_call(v, pos, helper_names)
        })
        .ok()
        .flatten();
        let Some(filled) = filled else {
            continue;
        };
        let (dst_kind, dst_target, count, _fill, _length) = filled;
        note(dst_kind, dst_target, count);
    }
    results
}

/// Twin of `unit_reconstruct.sweep_frame_arrays`.
///
/// `scope_is_main` mirrors the original's `scope != "main"`
/// gate (the span driver always passes a
/// `(paragraph, body_start)` tag, i.e. false); keys stay
/// consistent within the call either way, exactly like
/// the original's scope-tagged keys.
pub fn sweep_frame_arrays(
    v: &[MInsn],
    scope_is_main: bool,
) -> HashMap<(i64, i64), i64> {
    ordered_frame_arrays(v, scope_is_main).into_iter().collect()
}

fn ordered_frame_arrays(v: &[MInsn], scope_is_main: bool) -> IndexMap<(i64, i64), i64> {
    let tag = if scope_is_main {
        Some("main".to_string())
    } else {
        None
    };
    let bounds = crate::s1a::sweep_table_bounds(v, tag.clone());
    let mut found = IndexMap::new();
    for pos in 0..v.len() as i64 {
        let arm = std::panic::catch_unwind(|| {
            crate::m1::frame_array_arm(v, pos)
        })
        .ok()
        .flatten();
        let Some(arm) = arm else {
            continue;
        };
        let (folded, stride, (space, ident), _length) = arm;
        let key = (tag.clone(), space.to_string(), ident);
        let Some(bound) = bounds.get(&key) else {
            continue;
        };
        let entry = (folded, stride);
        if bound > &found.get(&entry).copied().unwrap_or(-1) {
            found.insert(entry, *bound);
        }
    }
    found
}

/// Twin of `unit_reconstruct.sweep_callarg_strings`.
pub fn sweep_callarg_strings(
    v: &[MInsn],
    spans: &HashSet<i64>,
    ret_of: &HashMap<i64, i64>,
    paragraph: Option<i64>,
    cross_bytes: Option<&HashMap<i64, i64>>,
) -> HashSet<i64> {
    // The original takes no helpers (names never enter the
    // shape), and the twin reads no names from its ctx.
    let ctx = crate::span::ProbeCtx {
        helper_names: HashMap::new(),
        span_starts: spans.clone(),
        ret_bytes: ret_of.clone(),
        cross_bytes: cross_bytes.cloned(),
        helpers_id: 0,
        starts_id: 0,
        ret_id: 0,
        cross_id: None,
    };
    let mut found = HashSet::new();
    for pos in 0..v.len() as i64 {
        let hit = std::panic::catch_unwind(|| {
            crate::m1::call_with_args(v, &ctx, pos, paragraph, false, 0)
        })
        .ok()
        .flatten();
        let Some(hit) = hit else {
            continue;
        };
        let (_target, args, _length) = hit;
        for (kind, _pushes, at) in args.iter() {
            if *kind != "far" {
                continue;
            }
            let arm = std::panic::catch_unwind(|| {
                crate::m1::lea_str_arm(v, *at)
            })
            .ok()
            .flatten();
            if let Some(arm) = arm {
                found.insert(arm.0);
            }
        }
    }
    found
}

/// Twin of `unit_reconstruct.sweep_string_op_depths`.
pub fn sweep_string_op_depths(
    v: &[MInsn],
    helper_names: &HashMap<i64, String>,
) -> HashSet<i64> {
    let ctx = crate::span::ProbeCtx {
        helper_names: helper_names.clone(),
        span_starts: HashSet::new(),
        ret_bytes: HashMap::new(),
        cross_bytes: None,
        helpers_id: 0,
        starts_id: 0,
        ret_id: 0,
        cross_id: None,
    };
    let mut depths = HashSet::new();
    for pos in 0..v.len() as i64 {
        let cond = std::panic::catch_unwind(|| {
            crate::s1a::str_eq_cmp(v, pos, helper_names, true, None)
        })
        .ok()
        .flatten();
        if let Some(cond) = cond {
            depths.insert(cond.0);
        }
        let pair = std::panic::catch_unwind(|| {
            crate::s1a::str_pair_cmp(v, pos, helper_names)
        })
        .ok()
        .flatten();
        if let Some(pair) = pair {
            for side in [pair.0, pair.1] {
                if let crate::m1::OperandArm::Chain(kind, value) = side {
                    if kind == "lea" {
                        depths.insert(value);
                    }
                }
            }
        }
        let assign = std::panic::catch_unwind(|| {
            crate::m1::lea_str_assign(v, &ctx, pos)
        })
        .ok()
        .flatten();
        if let Some(assign) = assign {
            // The source arm (pair[0]/pair[1]), not the
            // destination: a pushed bounded-copy source.
            if let crate::m1::AsgArm::Lea(value) = assign.0 {
                depths.insert(value);
            }
        }
        let delete = std::panic::catch_unwind(|| {
            crate::s1a::delete_call(v, pos, helper_names)
        })
        .ok()
        .flatten();
        if let Some(delete) = delete {
            if delete.0 == "lea" {
                depths.insert(delete.1);
            }
        }
        let opened = std::panic::catch_unwind(|| {
            crate::m1::str_expr_def(v, &ctx, pos)
        })
        .ok()
        .flatten();
        if let Some(opened) = opened {
            let src = match opened {
                crate::m1::DefHit::Copy(src, _, _) => Some(src),
                crate::m1::DefHit::CopyFn(src, _, _, _, _) => Some(src),
                crate::m1::DefHit::Char(..) => None,
            };
            if let Some(crate::m1::DefSrc::Chain(kind, value, _)) = src {
                if kind == "lea" {
                    depths.insert(value);
                }
            }
        }
        let written = std::panic::catch_unwind(|| {
            crate::s1a::write_stmt(
                v,
                pos,
                helper_names,
                None,
                None,
                None,
                None,
            )
        })
        .ok()
        .flatten();
        if let Some(written) = written {
            for group in written.1.iter() {
                if let crate::s1a::WriteGroup::Str(seg, off) = group {
                    if seg == "ss" {
                        depths.insert(*off);
                    }
                }
            }
        }
    }
    depths
}

/// Find DS offsets backed by Text-only I/O helpers in the supplied scopes.
pub fn sweep_file_offsets(
    bodies: &[&[MInsn]], helper_names: &HashMap<i64, String>,
) -> HashSet<i64> {
    let mut offsets = HashSet::new();
    for body in bodies {
        for pos in 0..body.len() as i64 {
            if let Some((offset, _)) = crate::m1::text_file_arm(body, pos) {
                if offset >= 0 && text_file_use(body, pos, helper_names, false) {
                    offsets.insert(offset);
                }
            }
        }
    }
    offsets
}

/// Probe one file setup; layout callers can treat a failed probe as a veto.
pub(crate) fn text_file_use(
    body: &[MInsn], pos: i64, helpers: &HashMap<i64, String>, on_panic: bool,
) -> bool {
    use crate::s1a::{read_char_call, read_int_call, read_str_local_call, readln_call,
        readln_local_call, write_stmt};
    use std::panic::{catch_unwind, UnwindSafe};

    fn matched<T>(probe: impl FnOnce() -> Option<T> + UnwindSafe, on_panic: bool) -> bool {
        catch_unwind(probe).map_or(on_panic, |result| result.is_some())
    }

    matched(|| readln_call(body, pos, helpers), on_panic)
        || matched(|| readln_local_call(body, pos, helpers), on_panic)
        || matched(|| read_str_local_call(body, pos, helpers), on_panic)
        || matched(|| read_int_call(body, pos, helpers), on_panic)
        || matched(|| read_char_call(body, pos, helpers), on_panic)
        || matched(|| write_stmt(body, pos, helpers, None, None, None, None), on_panic)
}

/// Find DS offsets passed to System untyped-file helpers, before layout checks.
pub fn sweep_untyped_offsets(
    bodies: &[&[MInsn]], system: i64, helper_names: &HashMap<i64, String>,
) -> HashSet<i64> {
    bodies.iter().flat_map(|body| untyped_file_arms(body, helper_names, Some(system)))
        .filter(|&offset| offset >= 0).collect()
}

/// Twin of `unit_reconstruct.sweep_frame_untyped`.
pub fn sweep_frame_untyped(
    v: &[MInsn],
    helper_names: &HashMap<i64, String>,
) -> HashSet<i64> {
    untyped_file_arms(v, helper_names, None)
        .filter(|&offset| offset < 0).map(|offset| -offset).collect()
}

// A computed filename can put the file outside the short argument
// window. Erase alone also accepts Text, so require the same local
// before the string workspace and after the untyped Assign.
fn erased_local(
    v: &[MInsn], pos: i64, segment: i64, helpers: &HashMap<i64, String>,
) -> Option<i64> {
    let (file, _) = crate::m1::text_file_arm(v, pos + 1)?;
    if file >= 0 || pos < 10 {
        return None;
    }
    for (delta, name) in [(4, "file_erase"), (-1, "str_append"), (-6, "str_append"), (-10, "str_copy")] {
        let (seg, target) = v.get((pos + delta) as usize)?.far_call?;
        if seg != segment || helpers.get(&target)? != name {
            return None;
        }
    }
    let prefix = &v[..pos as usize - 10];
    for at in ((pos - 48).max(0)..pos - 10).rev() {
        let i = &prefix[at as usize];
        if i.branch_target.is_some() || i.far_call.is_some() {
            break;
        }
        if crate::m1::text_file_arm(prefix, at) == Some((file, 3))
            && crate::m1::lea_str_arm(prefix, at + 3).is_some_and(|(temp, _)| temp >= 256 - file)
        {
            return Some(file);
        }
    }
    None
}

/// File arms of the untyped helper family within a single span.
fn untyped_file_arms<'a>(
    v: &'a [MInsn], helper_names: &'a HashMap<i64, String>, system: Option<i64>,
) -> impl Iterator<Item = i64> + 'a {
    v.iter().enumerate().filter_map(move |(pos, ins)| {
        let pos = pos as i64;
        std::panic::catch_unwind(|| {
            if ins.id != X86_INS_LCALL {
                return None;
            }
            let (segment, off) = ins.far_call?;
            if system.is_some_and(|system| system != segment) {
                return None;
            }
            let helper = helper_names.get(&off)?;
            if !is_untyped_file_helper(helper) {
                return None;
            }
            if system.is_none() && helper == "file_assign_untyped" {
                if let Some(file) = erased_local(v, pos, segment, helper_names) {
                    return Some(file);
                }
            }
            // Assign(F, literal) consumes two complete addresses. Do
            // not borrow an earlier procedure's buffer argument across
            // its call when the ten-instruction search windows overlap.
            if helper == "file_assign_untyped" && pos >= 7
                && matches!(v[pos as usize - 7].raw.first(), Some(0x9a | 0xe8))
                && crate::s1a::string_ptr_arm(v, pos - 3).is_some_and(|arm| arm.0 == "cs")
            {
                if let Some((file, 3)) = crate::m1::text_file_arm(v, pos - 6) {
                    return Some(file);
                }
            }
            // The first recognized arm ends the search, even when
            // it is not in the address space requested by the caller.
            ((pos - 10).max(0)..pos).find_map(|at| crate::m1::text_file_arm(v, at).map(|arm| arm.0))
        }).ok().flatten()
    })
}

/// Test-only probes (differentials; production uses the
/// S2-F bundle bridge, never these per-sweep calls).
#[cfg(feature = "python")]
pub mod probe {
    use pyo3::prelude::*;
    use pyo3::types::{PyDict, PySet};

    use super as twin;
    use crate::span::SpanView;
    use std::collections::{HashMap, HashSet};

    fn names_of(helpers: &Bound<PyDict>) -> Option<HashMap<i64, String>> {
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            let off: i64 = key.extract().ok()?;
            let name: String =
                value.getattr("name").ok()?.extract().ok()?;
            names.insert(off, name);
        }
        Some(names)
    }

    fn to_pyset(py: Python<'_>, items: &HashSet<i64>) -> Py<PySet> {
        PySet::new(py, items.iter()).unwrap().unbind()
    }

    fn to_pydict(
        py: Python<'_>,
        items: &HashMap<i64, i64>,
    ) -> PyResult<Py<PyDict>> {
        let out = PyDict::new(py);
        for (key, value) in items.iter() {
            out.set_item(key, value)?;
        }
        Ok(out.unbind())
    }

    #[pyfunction]
    fn sweep_val_word_depths(
        py: Python<'_>,
        view: &SpanView,
        helpers: &Bound<PyDict>,
    ) -> PyResult<Py<PySet>> {
        let names = names_of(helpers).ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err("helpers")
        })?;
        Ok(to_pyset(py, &twin::sweep_val_word_depths(&view.insns, &names)))
    }

    #[pyfunction]
    fn sweep_frame_chars(
        py: Python<'_>,
        view: &SpanView,
        helpers: &Bound<PyDict>,
    ) -> PyResult<Py<PySet>> {
        let names = names_of(helpers).ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err("helpers")
        })?;
        Ok(to_pyset(py, &twin::sweep_frame_chars(&view.insns, &names)))
    }

    #[pyfunction]
    fn sweep_frame_files(
        py: Python<'_>,
        view: &SpanView,
        helpers: &Bound<PyDict>,
    ) -> PyResult<Py<PySet>> {
        let names = names_of(helpers).ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err("helpers")
        })?;
        Ok(to_pyset(py, &twin::sweep_frame_files(&view.insns, &names)))
    }

    #[pyfunction]
    fn sweep_frame_caps(
        py: Python<'_>,
        view: &SpanView,
        helpers: &Bound<PyDict>,
    ) -> PyResult<Py<PyDict>> {
        let names = names_of(helpers).ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err("helpers")
        })?;
        to_pydict(py, &twin::sweep_frame_caps(&view.insns, &names))
    }

    #[pyfunction]
    fn sweep_frame_untyped(
        py: Python<'_>,
        view: &SpanView,
        helpers: &Bound<PyDict>,
    ) -> PyResult<Py<PySet>> {
        let names = names_of(helpers).ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err("helpers")
        })?;
        Ok(to_pyset(py, &twin::sweep_frame_untyped(&view.insns, &names)))
    }

    #[pyfunction]
    fn sweep_frame_bufs(
        py: Python<'_>,
        view: &SpanView,
        helpers: &Bound<PyDict>,
    ) -> PyResult<Py<pyo3::types::PyTuple>> {
        let names = names_of(helpers).ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err("helpers")
        })?;
        let (bufs, ptrs, results) =
            twin::sweep_frame_bufs(&view.insns, &names);
        let bufs = to_pydict(py, &bufs)?;
        let ptrs = to_pyset(py, &ptrs);
        let results = to_pyset(py, &results);
        let out = pyo3::types::PyTuple::new(
            py,
            [bufs.into_any(), ptrs.into_any(), results.into_any()],
        )?;
        Ok(out.unbind())
    }

    #[pyfunction]
    fn sweep_frame_arrays(
        py: Python<'_>,
        view: &SpanView,
        scope: &Bound<pyo3::types::PyAny>,
    ) -> PyResult<Py<PyDict>> {
        let is_main =
            scope.extract::<String>().map(|s| s == "main").unwrap_or(false);
        let found = twin::sweep_frame_arrays(&view.insns, is_main);
        let out = PyDict::new(py);
        for ((folded, stride), bound) in found.iter() {
            out.set_item((folded, stride), bound)?;
        }
        Ok(out.unbind())
    }

    #[pyfunction]
    #[pyo3(signature = (view, spans, ret_of, paragraph, cross_bytes=None))]
    fn sweep_callarg_strings(
        py: Python<'_>,
        view: &SpanView,
        spans: &Bound<pyo3::types::PyAny>,
        ret_of: &Bound<PyDict>,
        paragraph: Option<i64>,
        cross_bytes: Option<&Bound<PyDict>>,
    ) -> PyResult<Py<PySet>> {
        // The original takes any iterable (it copies into a
        // set); iterate so sets work as well as sequences
        // (pyo3 Vec extraction takes sequences only).
        let mut starts = HashSet::new();
        for item in spans.try_iter().map_err(|_| {
            pyo3::exceptions::PyValueError::new_err("spans")
        })? {
            starts.insert(item?.extract::<i64>()?);
        }
        let mut rets = HashMap::with_capacity(ret_of.len());
        for (key, value) in ret_of.iter() {
            rets.insert(
                key.extract::<i64>()?,
                value.extract::<i64>()?,
            );
        }
        let mut cross = None;
        if let Some(dict) = cross_bytes {
            let mut map = HashMap::with_capacity(dict.len());
            for (key, value) in dict.iter() {
                map.insert(
                    key.extract::<i64>()?,
                    value.extract::<i64>()?,
                );
            }
            cross = Some(map);
        }
        let found = twin::sweep_callarg_strings(
            &view.insns,
            &starts,
            &rets,
            paragraph,
            cross.as_ref(),
        );
        Ok(to_pyset(py, &found))
    }

    #[pyfunction]
    fn sweep_string_op_depths(
        py: Python<'_>,
        view: &SpanView,
        helpers: &Bound<PyDict>,
    ) -> PyResult<Py<PySet>> {
        let names = names_of(helpers).ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err("helpers")
        })?;
        Ok(to_pyset(py, &twin::sweep_string_op_depths(&view.insns, &names)))
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(
            sweep_val_word_depths,
            m
        )?)?;
        m.add_function(wrap_pyfunction!(sweep_frame_chars, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_frame_files, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_frame_caps, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_frame_untyped, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_frame_bufs, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_frame_arrays, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_callarg_strings, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_string_op_depths, m)?)?;
        Ok(())
    }
}

pub type FrameBufferSweep = (HashMap<i64, i64>, HashSet<i64>, HashSet<i64>);

/// The raw frame evidence before declaration-specific conflict resolution.
#[derive(Debug, PartialEq, Eq)]
pub struct FrameSweeps {
    pub words: HashSet<i64>,
    pub chars: HashSet<i64>,
    pub caps: HashMap<i64, i64>,
    pub files: HashSet<i64>,
    pub untyped: HashSet<i64>,
    pub buffers: FrameBufferSweep,
    pub arrays: IndexMap<(i64, i64), i64>,
    pub arguments: HashSet<i64>,
    pub string_ops: HashSet<i64>,
}

pub fn sweep_bundle(
    body: &[MInsn], helpers: &HashMap<i64, String>, starts: &HashSet<i64>,
    returns: &HashMap<i64, i64>, paragraph: Option<i64>, scope_is_main: bool,
    cross_bytes: Option<&HashMap<i64, i64>>, g_plus: bool,
) -> FrameSweeps {
    #[cfg(test)]
    let mut observed = HashSet::new();
    macro_rules! sweep {
        ($name:ident => $call:expr) => {{
            let value = $call;
            #[cfg(test)]
            observed.insert(stringify!($name));
            value
        }};
    }
    let result = FrameSweeps {
        words: sweep!(sweep_val_word_depths => sweep_val_word_depths(body, helpers)),
        chars: sweep!(sweep_frame_chars => sweep_frame_chars(body, helpers)),
        caps: sweep!(sweep_frame_caps => sweep_frame_caps_for_dialect(body, helpers, g_plus)),
        files: sweep!(sweep_frame_files => sweep_frame_files(body, helpers)),
        untyped: sweep!(sweep_frame_untyped => sweep_frame_untyped(body, helpers)),
        buffers: sweep!(sweep_frame_bufs => sweep_frame_bufs(body, helpers)),
        arrays: sweep!(sweep_frame_arrays => ordered_frame_arrays(body, scope_is_main)),
        arguments: sweep!(sweep_callarg_strings => sweep_callarg_strings(body, starts, returns, paragraph, cross_bytes)),
        string_ops: sweep!(sweep_string_op_depths => sweep_string_op_depths(body, helpers)),
    };
    #[cfg(test)]
    crate::live_capture::record(|calls| calls.frame_sweeps.push(observed));
    result
}

/// The S2 subsystem bridge: all 9 span sweeps in one FFI
/// crossing. Output order matches the `SWEEPS` ledger
/// order: val, chars, caps, files, untyped, bufs triple,
/// arrays, callarg, string_op.
#[cfg(feature = "python")]
pub mod bridge {
    use pyo3::prelude::*;
    use pyo3::types::{PyDict, PySet, PyTuple};

    use super as twin;
    use crate::span::insns_from_list;
    use std::collections::{HashMap, HashSet};

    #[pyfunction]
    #[pyo3(signature = (insns, helpers, starts, callee_rets, paragraph, scope, cross_bytes=None))]
    fn sweep_bundle(
        py: Python<'_>,
        insns: &Bound<pyo3::types::PyAny>,
        helpers: &Bound<PyDict>,
        starts: &Bound<pyo3::types::PyAny>,
        callee_rets: &Bound<PyDict>,
        paragraph: Option<i64>,
        scope: &Bound<pyo3::types::PyAny>,
        cross_bytes: Option<&Bound<PyDict>>,
    ) -> PyResult<Py<PyTuple>> {
        let v = insns_from_list(insns)?;
        let mut names = HashMap::with_capacity(helpers.len());
        for (key, value) in helpers.iter() {
            names.insert(
                key.extract::<i64>()?,
                value.getattr("name")?.extract::<String>()?,
            );
        }
        let mut span_set = HashSet::new();
        for item in starts.try_iter().map_err(|_| {
            pyo3::exceptions::PyValueError::new_err("starts")
        })? {
            span_set.insert(item?.extract::<i64>()?);
        }
        let mut rets = HashMap::with_capacity(callee_rets.len());
        for (key, value) in callee_rets.iter() {
            rets.insert(
                key.extract::<i64>()?,
                value.extract::<i64>()?,
            );
        }
        let mut cross = None;
        if let Some(dict) = cross_bytes {
            let mut map = HashMap::with_capacity(dict.len());
            for (key, value) in dict.iter() {
                map.insert(
                    key.extract::<i64>()?,
                    value.extract::<i64>()?,
                );
            }
            cross = Some(map);
        }
        let is_main =
            scope.extract::<String>().map(|s| s == "main").unwrap_or(false);
        let sweeps = twin::sweep_bundle(&v, &names, &span_set, &rets, paragraph, is_main,
            cross.as_ref(), false);
        let (bufs, ptrs, block) = sweeps.buffers;
        let pydict = |map: &HashMap<i64, i64>| -> PyResult<Py<PyDict>> {
            let out = PyDict::new(py);
            for (key, value) in map.iter() {
                out.set_item(key, value)?;
            }
            Ok(out.unbind())
        };
        let pyset = |items: &HashSet<i64>| -> Py<PySet> {
            PySet::new(py, items.iter()).unwrap().unbind()
        };
        let arrays_dict = PyDict::new(py);
        for ((folded, stride), bound) in sweeps.arrays.iter() {
            arrays_dict.set_item((folded, stride), bound)?;
        }
        let arrays_dict = arrays_dict.unbind().into_any();
        let bufs_out = pyo3::types::PyTuple::new(
            py,
            [
                pydict(&bufs)?.into_any(),
                pyset(&ptrs).into_any(),
                pyset(&block).into_any(),
            ],
        )?
        .unbind()
        .into_any();
        let out = PyTuple::new(
            py,
            [
                pyset(&sweeps.words).into_any(),
                pyset(&sweeps.chars).into_any(),
                pydict(&sweeps.caps)?.into_any(),
                pyset(&sweeps.files).into_any(),
                pyset(&sweeps.untyped).into_any(),
                bufs_out,
                arrays_dict,
                pyset(&sweeps.arguments).into_any(),
                pyset(&sweeps.string_ops).into_any(),
            ],
        )?;
        Ok(out.unbind())
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(sweep_bundle, m)?)?;
        Ok(())
    }
}
