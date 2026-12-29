//! Twins of `unit_reconstruct` leaves (twins-plus-routers).
//!
//! Each `#[pyfunction]` mirrors one kept-Python helper exactly
//! (same dispatch, same errors); routers in
//! `unit_reconstruct.py` select Rust by default with the
//! `TPDECOMP_RUST=0` fallback kept as the perf reference.

use pyo3::prelude::*;
use pyo3::types::PyDict;

/// `unit_reconstruct._raw_db` twin: raw `db` spelling.
///
/// NOTE: typed contract - bytes-like raw (callers pass
/// `bytes`); the `$%02X` items join exactly like `_py`.
#[pyfunction]
fn raw_db(ins: &Bound<'_, PyAny>) -> PyResult<String> {
    let raw: Vec<u8> = ins.getattr("raw")?.extract()?;
    let items: Vec<String> =
        raw.iter().map(|b| format!("${b:02X}")).collect();
    Ok(format!("db {}", items.join(", ")))
}

/// `unit_reconstruct._spans_overlap` twin: span overlap.
///
/// No narrowing (subscripts and `<` dispatch through
/// Python, short-circuiting in `_py` order).
#[pyfunction]
fn spans_overlap(
    a: &Bound<'_, PyAny>,
    b: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    Ok(a.get_item(0)?.lt(b.get_item(1)?)?
        && b.get_item(0)?.lt(a.get_item(1)?)?)
}

/// `unit_reconstruct._init_scan_shared` twin: shared spec.
///
/// A module-global store through `setattr` (exact
/// identity assignment, like `_py`).
#[pyfunction]
fn init_scan_shared(
    py: Python<'_>,
    spec: &Bound<'_, PyAny>,
) -> PyResult<()> {
    py.import("tpdecomp.unit_reconstruct")?
        .setattr("_SCAN_SHARED", spec)?;
    Ok(())
}

/// `unit_reconstruct._block_file_key` twin: file identity.
///
/// No narrowing (`<` and unary minus flow through
/// Python, so big offsets behave exactly like `_py`).
#[pyfunction]
fn block_file_key(
    py: Python<'_>,
    file_off: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    if file_off.lt(0)? {
        let neg = py
            .import("operator")?
            .call_method1("neg", (file_off,))?;
        Ok(("frame", neg).into_pyobject(py)?.into_any().unbind())
    } else {
        Ok(("global", file_off)
            .into_pyobject(py)?
            .into_any()
            .unbind())
    }
}

/// `unit_reconstruct._contiguous_shell` twin: gapless span.
///
/// No narrowing (every subscript, slice and `==`
/// dispatches through Python in `_py` order; the `all`
/// short-circuits over `zip` pairs exactly like `_py`).
#[pyfunction]
fn contiguous_shell(
    py: Python<'_>,
    full: &Bound<'_, PyAny>,
    start: &Bound<'_, PyAny>,
    end: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    use pyo3::types::PySlice;
    if !full.is_truthy()? {
        return Ok(false);
    }
    if !full.get_item(0)?.getattr("addr")?.eq(start)? {
        return Ok(false);
    }
    if !full.get_item(-1)?.getattr("end")?.eq(end)? {
        return Ok(false);
    }
    let tail = full.get_item(
        py.get_type::<PySlice>().call1((1, py.None(), py.None()))?,
    )?;
    let pairs: Vec<Bound<'_, PyAny>> = py
        .import("builtins")?
        .call_method1("zip", (full, tail,))?
        .try_iter()?
        .collect::<PyResult<_>>()?;
    for pair in &pairs {
        let (left, right) = unpack2(pair)?;
        if !left.getattr("end")?.eq(right.getattr("addr")?)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Unpack one n-sequence exactly (3.14 messages).
fn unpack_n<'py>(
    pair: &Bound<'py, PyAny>,
    n: usize,
) -> PyResult<Vec<Bound<'py, PyAny>>> {
    crate::tpu::unpack_exact(pair, n)
}

/// Unpack one 2-sequence exactly (3.14 messages).
fn unpack2<'py>(
    pair: &Bound<'py, PyAny>,
) -> PyResult<(Bound<'py, PyAny>, Bound<'py, PyAny>)> {
    let mut it = unpack_n(pair, 2)?.into_iter();
    Ok((it.next().unwrap(), it.next().unwrap()))
}

/// `unit_reconstruct._far_param_name` twin: far var name.
///
/// The local `param_slot_name` import runs per call (even
/// for empty slots, like `_py`); the slot scan keeps
/// `_py` dispatch order and returns the name or None.
#[pyfunction]
fn far_param_name(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    depth: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    let namer = py
        .import("tpdecomp.reconstruct")?
        .getattr("param_slot_name")?;
    let slots: Vec<Bound<'_, PyAny>> =
        ctx.getattr("slots")?.try_iter()?.collect::<PyResult<_>>()?;
    for (index, slot) in slots.iter().enumerate() {
        if slot.getattr("offset")?.eq(depth)?
            && slot.getattr("is_var")?.is_truthy()?
        {
            return Ok(Some(namer.call1((index as i64,))?.unbind()));
        }
    }
    Ok(None)
}

/// `unit_reconstruct._frame_fors` twin: frame `for` rows.
///
/// Rows pass through untouched (identity preserved);
/// the `[6] is not None` gate dispatches per row.
#[pyfunction]
fn frame_fors(shapes: &Bound<'_, PyAny>) -> PyResult<Vec<Py<PyAny>>> {
    let mut out: Vec<Py<PyAny>> = Vec::new();
    for row in shapes
        .getattr("fors")?
        .call_method0("values")?
        .try_iter()?
    {
        let row = row?;
        if !row.get_item(6)?.is_none() {
            out.push(row.unbind());
        }
    }
    Ok(out)
}

/// `unit_reconstruct._is_gplus` twin: {$G+} spellings.
///
/// The `X86_INS_ENTER` id resolves through the unit
/// globals per call (like `_py`); short-circuits in
/// `_py` order.
#[pyfunction]
fn is_gplus(
    py: Python<'_>,
    full: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    if !full.is_truthy()? {
        return Ok(false);
    }
    // NOTE: `full[0].id` reads before the global
    // resolves (exact `_py` order).
    let first = full.get_item(0)?.getattr("id")?;
    let enter = py
        .import("tpdecomp.unit_reconstruct")?
        .getattr("X86_INS_ENTER")?;
    if first.eq(enter)? {
        return Ok(true);
    }
    if full.len()? < 2 {
        return Ok(false);
    }
    Ok(full
        .get_item(-2)?
        .getattr("raw")?
        .eq(pyo3::types::PyBytes::new(py, b"\xC9"))?)
}

/// `unit_reconstruct._var_text` twin: variable spelling.
///
/// Membership through `contains`, the prefixed form
/// through `format` (exact f-string dispatch).
#[pyfunction]
fn var_text(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    offset: &Bound<'_, PyAny>,
    entry: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let op = py.import("operator")?;
    if op
        .call_method1("contains", (ctx.getattr("local_names")?, offset,))?
        .is_truthy()?
    {
        return Ok(entry.get_item(0)?.unbind());
    }
    let builtins = py.import("builtins")?;
    Ok(op
        .call_method1(
            "add",
            (
                builtins
                    .call_method1("format", (ctx.getattr("prefix")?, ""))?,
                builtins.call_method1("format", (entry.get_item(0)?, ""))?,
            ),
        )?
        .unbind())
}

/// `unit_reconstruct._previous_span_end` twin: prior end.
///
/// Span pairs unpack with exact errors; `>=` dispatches
/// un-narrowed and the running end passes through.
#[pyfunction]
fn previous_span_end(
    py: Python<'_>,
    start: &Bound<'_, PyAny>,
    spans: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let mut previous = 0i64.into_pyobject(py)?.into_any().unbind();
    for span in spans.try_iter()? {
        let (span_start, span_end) = unpack2(&span?)?;
        if span_start.ge(start)? {
            break;
        }
        previous = span_end.unbind();
    }
    Ok(previous)
}

/// `unit_reconstruct._copy_span_lines` twin: fresh lines.
///
/// The local `dataclasses.replace` import runs per call
/// (like `_py`); each row maps through it in order.
#[pyfunction]
fn copy_span_lines(
    py: Python<'_>,
    rows: &Bound<'_, PyAny>,
) -> PyResult<Vec<Py<PyAny>>> {
    let replace = py
        .import("dataclasses")?
        .getattr("replace")?;
    let mut out: Vec<Py<PyAny>> = Vec::new();
    for row in rows.try_iter()? {
        out.push(replace.call1((row?,))?.unbind());
    }
    Ok(out)
}

/// `unit_reconstruct._capped_string_alias` twin: TSTR name.
///
/// The capacity formats through `format` (exact
/// f-string dispatch, un-narrowed).
#[pyfunction]
fn capped_string_alias(
    py: Python<'_>,
    capacity: &Bound<'_, PyAny>,
) -> PyResult<String> {
    Ok(py
        .import("operator")?
        .call_method1(
            "add",
            (
                "TSTR",
                py.import("builtins")?
                    .call_method1("format", (capacity, ""))?,
            ),
        )?
        .extract()?)
}

/// `unit_reconstruct._value_param` twin: value slot.
///
/// The local `param_slot_name` import runs per call
/// (like `_py`); the guard chain short-circuits in
/// order and the hit pair passes through.
#[pyfunction]
fn value_param(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    depth: &Bound<'_, PyAny>,
) -> PyResult<Option<(Py<PyAny>, Py<PyAny>)>> {
    let namer = py
        .import("tpdecomp.reconstruct")?
        .getattr("param_slot_name")?;
    let slots: Vec<Bound<'_, PyAny>> =
        ctx.getattr("slots")?.try_iter()?.collect::<PyResult<_>>()?;
    for (index, slot) in slots.iter().enumerate() {
        if slot.getattr("offset")?.eq(depth)?
            && !slot.getattr("is_var")?.is_truthy()?
            && !slot.getattr("is_link")?.is_truthy()?
            && !slot.getattr("is_result")?.is_truthy()?
        {
            return Ok(Some((
                namer.call1((index as i64,))?.unbind(),
                slot.clone().unbind(),
            )));
        }
    }
    Ok(None)
}

/// `unit_reconstruct._ctx_ret_of` twin: argwords map.
///
/// Memoized on the ctx (identity preserved: the stored
/// object itself returns); the `sum` runs through the
/// real builtin over the filtered sizes.
#[pyfunction]
fn ctx_ret_of(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let got = ctx.getattr("ret_of_memo")?;
    if !got.is_none() {
        return Ok(got.unbind());
    }
    let built = PyDict::new(py);
    let items: Vec<Bound<'_, PyAny>> = ctx
        .getattr("params")?
        .call_method0("items")?
        .try_iter()?
        .collect::<PyResult<_>>()?;
    for item in &items {
        let (key, slots) = unpack2(item)?;
        let mut sizes: Vec<Bound<'_, PyAny>> = Vec::new();
        for slot in slots.try_iter()? {
            let slot = slot?;
            if !slot.getattr("is_result")?.is_truthy()? {
                sizes.push(slot.getattr("size")?);
            }
        }
        let total = py
            .import("builtins")?
            .call_method1("sum", (sizes,))?;
        built.set_item(key, total)?;
    }
    ctx.setattr("ret_of_memo", &built)?;
    Ok(built.into_any().unbind())
}

/// `unit_reconstruct._ctx_span_set` twin: span set.
///
/// Memoized on the ctx (identity preserved); the build
/// runs through the real `set`.
#[pyfunction]
fn ctx_span_set(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let got = ctx.getattr("span_set_memo")?;
    if !got.is_none() {
        return Ok(got.unbind());
    }
    let built = py
        .import("builtins")?
        .call_method1("set", (ctx.getattr("spans")?,))?;
    ctx.setattr("span_set_memo", &built)?;
    Ok(built.unbind())
}

/// `unit_reconstruct._chain_temps_land` twin: temp check.
///
/// The `all` short-circuits over exact-unpacked pairs;
/// the edge arithmetic flows through `operator`
/// un-narrowed (big depths behave like `_py`).
#[pyfunction]
fn chain_temps_land(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    sub_sp: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    let ws = ctx.getattr("frame_ws")?.get_item(0)?;
    if !ws.is_truthy()? {
        return Ok(true);
    }
    let op = py.import("operator")?;
    for item in ctx.getattr("chain_temps")?.try_iter()? {
        let (depth, _) = unpack2(&item?)?;
        // NOTE: `sub_sp - 256 * (ws - 1) - 2`
        // left-assoc through `operator`.
        let edge = op.call_method1(
            "sub",
            (
                op.call_method1(
                    "sub",
                    (
                        sub_sp,
                        op.call_method1(
                            "mul",
                            (256, op.call_method1("sub", (&ws, 1))?),
                        )?,
                    ),
                )?,
                2,
            ),
        )?;
        if !depth.ge(edge)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// `unit_reconstruct._unit_span_bodies` twin: span bodies.
///
/// Drivers (`parse_mz`, `analyse_unit`, `disassemble`)
/// resolve through the unit globals per call (like
/// `_py`); arithmetic and slices flow through Python
/// un-narrowed (big paragraphs behave like `_py`).
#[pyfunction]
fn unit_span_bodies(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    paragraph: &Bound<'_, PyAny>,
) -> PyResult<Vec<(Py<PyAny>, Py<PyAny>, Py<PyAny>)>> {
    use pyo3::types::PySlice;
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let mz = ur.getattr("parse_mz")?.call1((data,))?;
    let analysis =
        ur.getattr("analyse_unit")?.call1((data, paragraph))?;
    let base = op.call_method1("mul", (paragraph, 16))?;
    let size = analysis.getattr("size")?;
    let top = op.call_method1("add", (&base, &size))?;
    let segment = mz.getattr("image")?.get_item(
        py.get_type::<PySlice>().call1((&base, &top, py.None()))?,
    )?;
    let mut relocs: Vec<Bound<'_, PyAny>> = Vec::new();
    for item in mz.getattr("relocs")?.try_iter()? {
        let (seg, off) = unpack2(&item?)?;
        if seg.eq(paragraph)? {
            relocs.push(off);
        }
    }
    let mut out: Vec<(Py<PyAny>, Py<PyAny>, Py<PyAny>)> = Vec::new();
    for item in analysis.getattr("spans")?.try_iter()? {
        let (start, end) = unpack2(&item?)?;
        // NOTE: the `disassemble` callee resolves before
        // its args evaluate (exact call order).
        let disassemble = ur.getattr("disassemble")?;
        let body = segment.get_item(
            py.get_type::<PySlice>()
                .call1((&start, &end, py.None()))?,
        )?;
        let mut keep: Vec<Bound<'_, PyAny>> = Vec::new();
        for off in &relocs {
            // NOTE: chained `start <= o < end` (o once).
            if start.le(off)? && off.lt(&end)? {
                keep.push(off.clone());
            }
        }
        let kept = py
            .import("builtins")?
            .call_method1("set", (keep,))?;
        let full = disassemble.call1((body, &start, kept))?;
        out.push((start.unbind(), end.unbind(), full.unbind()));
    }
    Ok(out)
}

/// `unit_reconstruct._segment_data_symbol` twin: seg name.
///
/// `sorted` runs through the real builtin (exact order
/// and errors); the pattern resolves through the unit
/// globals per row (like `_py`).
#[pyfunction]
fn segment_data_symbol(
    py: Python<'_>,
    variables: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let rows: Vec<Bound<'_, PyAny>> = py
        .import("builtins")?
        .call_method1(
            "sorted",
            (variables.call_method0("items")?,),
        )?
        .try_iter()?
        .collect::<PyResult<_>>()?;
    for row in &rows {
        let (_, pair) = unpack2(row)?;
        let (name, _) = unpack2(&pair)?;
        // NOTE: `and` tests truthiness (not
        // None-ness), so exotic matchers behave.
        if ur
            .getattr("_SEGMENT_SYMBOL")?
            .call_method1("fullmatch", (&name,))?
            .is_truthy()?
            && !name.call_method1("startswith", ("_",))?.is_truthy()?
        {
            return Ok(Some(name.unbind()));
        }
    }
    Ok(None)
}

/// `unit_reconstruct._tail_ret` twin: tail pop count.
///
/// Slices and the `in` chains dispatch through Python
/// (un-narrowed); `int.from_bytes` runs through the
/// real `int`.
#[pyfunction]
fn tail_ret(
    py: Python<'_>,
    tail: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    use pyo3::types::{PyBytes, PySlice};
    // NOTE: each slice builds once, then the `in` tuple
    // compares in order (exact `_py` touch count).
    let last = tail.get_item(py.get_type::<PySlice>().call1((
        (-1i64).into_pyobject(py)?,
        py.None(),
        py.None(),
    ))?)?;
    if last.eq(PyBytes::new(py, b"\xCB"))?
        || last.eq(PyBytes::new(py, b"\xC3"))?
    {
        return Ok(Some(
            0i64.into_pyobject(py)?.into_any().unbind(),
        ));
    }
    if tail.len()? >= 3 {
        let mid = tail.get_item(py.get_type::<PySlice>().call1((
            (-3i64).into_pyobject(py)?,
            (-2i64).into_pyobject(py)?,
            py.None(),
        ))?)?;
        if mid.eq(PyBytes::new(py, b"\xCA"))?
            || mid.eq(PyBytes::new(py, b"\xC2"))?
        {
            // NOTE: `int.from_bytes` resolves before the
            // `[-2:]` arg evaluates (exact call order).
            let convert = py
                .import("builtins")?
                .getattr("int")?
                .getattr("from_bytes")?;
            let pair =
                tail.get_item(py.get_type::<PySlice>().call1((
                    (-2i64).into_pyobject(py)?,
                    py.None(),
                    py.None(),
                ))?)?;
            return Ok(Some(
                convert.call1((pair, "little"))?.unbind(),
            ));
        }
    }
    Ok(None)
}

/// `unit_reconstruct._real_helper` twin: block-34 name.
///
/// Guard chain plus the `next` short-circuit in `_py`
/// order; `getattr` runs through the real builtin and
/// `_REAL_WRAPPERS` resolves through the unit globals
/// per use (like `_py`).
#[pyfunction]
fn real_helper(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    ins: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let builtins = py.import("builtins")?;
    if ins.getattr("id")?.ne(ur.getattr("X86_INS_LCALL")?)?
        || ins.getattr("far_call")?.is_none()
        || ins
            .getattr("far_call")?
            .get_item(0)?
            .ne(ctx.getattr("system_seg")?)?
    {
        return Ok(None);
    }
    let off = ins.getattr("far_call")?.get_item(1)?;
    let shape = ctx
        .getattr("helpers")?
        .call_method1("get", (&off,))?;
    let name =
        builtins.call_method1("getattr", (shape, "name", py.None()))?;
    if py
        .import("operator")?
        .call_method1(
            "contains",
            (
                ur.getattr("_REAL_WRAPPERS")?.call_method0("values")?,
                &name,
            ),
        )?
        .is_truthy()?
    {
        return Ok(Some(name.unbind()));
    }
    let mut mul: Option<Bound<'_, PyAny>> = None;
    for item in ctx
        .getattr("helpers")?
        .call_method0("items")?
        .try_iter()?
    {
        let (at, shape) = unpack2(&item?)?;
        if builtins
            .call_method1(
                "getattr",
                (shape, "name", py.None()),
            )?
            .eq("real_mul")?
        {
            mul = Some(at);
            break;
        }
    }
    let mul = match mul {
        Some(m) => m,
        None => return Ok(None),
    };
    let key =
        py.import("operator")?.call_method1("sub", (&off, &mul))?;
    Ok(Some(
        ur.getattr("_REAL_WRAPPERS")?
            .call_method1("get", (key,))?
            .unbind(),
    ))
}

/// `unit_reconstruct._text_file_name` twin: Text arm name.
///
/// Sign dispatch plus `.get` lookups in `_py` order;
/// the prefixed form concats through `operator`
/// (untyped, un-narrowed).
#[pyfunction]
fn text_file_name(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    file_off: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    if file_off.lt(0)? {
        let neg = py
            .import("operator")?
            .call_method1("neg", (file_off,))?;
        let entry = ctx
            .getattr("frame_locals")?
            .call_method1("get", (neg,))?;
        if entry.is_none() || entry.get_item(1)?.ne("text")? {
            return Ok(None);
        }
        return Ok(Some(entry.get_item(0)?.unbind()));
    }
    let variable = ctx
        .getattr("variables")?
        .call_method1("get", (file_off,))?;
    if variable.is_none() || variable.get_item(1)?.ne("text")? {
        return Ok(None);
    }
    Ok(Some(
        py.import("operator")?
            .call_method1(
                "add",
                (ctx.getattr("prefix")?, variable.get_item(0)?),
            )?
            .unbind(),
    ))
}

/// `unit_reconstruct._untyped_file_name` twin: file arm name.
///
/// Same shape as the Text twin for kind `"file"`.
#[pyfunction]
fn untyped_file_name(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    file_off: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    if file_off.lt(0)? {
        let neg = py
            .import("operator")?
            .call_method1("neg", (file_off,))?;
        let entry = ctx
            .getattr("frame_locals")?
            .call_method1("get", (neg,))?;
        if entry.is_none() || entry.get_item(1)?.ne("file")? {
            return Ok(None);
        }
        return Ok(Some(entry.get_item(0)?.unbind()));
    }
    let variable = ctx
        .getattr("variables")?
        .call_method1("get", (file_off,))?;
    if variable.is_none() || variable.get_item(1)?.ne("file")? {
        return Ok(None);
    }
    Ok(Some(
        py.import("operator")?
            .call_method1(
                "add",
                (ctx.getattr("prefix")?, variable.get_item(0)?),
            )?
            .unbind(),
    ))
}

/// `unit_reconstruct._byte_target` twin: byte dest name.
///
/// Scalar cells dispatch through the unit `_var_text`
/// seam; array members format through `format` (exact
/// f-string dispatch).
#[pyfunction]
fn byte_target(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    offset: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let entry =
        ctx.getattr("variables")?.call_method1("get", (offset,))?;
    if !entry.is_none() {
        let kind = entry.get_item(1)?;
        if kind.eq("byte")? || kind.eq("shortint")? {
            return Ok(Some(
                ur.getattr("_var_text")?
                    .call1((ctx, offset, &entry,))?
                    .unbind(),
            ));
        }
    }
    let element = ur
        .getattr("_array_element")?
        .call1((ctx.getattr("arrays")?, offset))?;
    if element.is_none() {
        return Ok(None);
    }
    let builtins = py.import("builtins")?;
    let op = py.import("operator")?;
    Ok(Some(
        op.call_method1(
            "add",
            (
                op.call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (element.get_item(0)?, ""),
                        )?,
                        "[",
                    ),
                )?,
                op.call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (element.get_item(1)?, ""),
                        )?,
                        "]",
                    ),
                )?,
            ),
        )?
        .unbind(),
    ))
}

/// `unit_reconstruct._record_name` twin: record array name.
///
/// The `G%04X` suffix formats through `format` (exact,
/// un-narrowed); `split`/`endswith` dispatch per call.
#[pyfunction]
fn record_name(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    base: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    let var =
        ctx.getattr("variables")?.call_method1("get", (base,))?;
    if !var.is_none() && var.get_item(1)?.eq("record")? {
        let builtins = py.import("builtins")?;
        return Ok(Some(
            py.import("operator")?
                .call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (ctx.getattr("prefix")?, ""),
                        )?,
                        builtins.call_method1(
                            "format",
                            (var.get_item(0)?, ""),
                        )?,
                    ),
                )?
                .unbind(),
        ));
    }
    if var.is_none() {
        return Ok(None);
    }
    let head = var
        .get_item(0)?
        .call_method1("split", ("[", 1))?
        .get_item(0)?;
    let suffix = py
        .import("operator")?
        .call_method1(
            "add",
            (
                "G",
                py.import("builtins")?
                    .call_method1("format", (base, "04X"))?,
            ),
        )?;
    if head.call_method1("endswith", (suffix,))?.is_truthy()? {
        return Ok(Some(head.unbind()));
    }
    Ok(None)
}

/// `unit_reconstruct._far_string_param` twin: string slot.
///
/// The local `param_slot_name` import runs per call
/// (like `_py`); the guard chain keeps `_py` order and
/// `var_only` tests truthiness (untyped).
#[pyfunction]
#[pyo3(signature = (ctx, depth, var_only = None))]
fn far_string_param(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    depth: &Bound<'_, PyAny>,
    var_only: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<Py<PyAny>>> {
    let namer = py
        .import("tpdecomp.reconstruct")?
        .getattr("param_slot_name")?;
    let builtins = py.import("builtins")?;
    let slots: Vec<Bound<'_, PyAny>> =
        ctx.getattr("slots")?.try_iter()?.collect::<PyResult<_>>()?;
    for (index, slot) in slots.iter().enumerate() {
        if slot.getattr("offset")?.ne(depth)?
            || slot.getattr("typename")?.ne("string")?
            || builtins
                .call_method1(
                    "getattr",
                    (slot, "is_link", false),
                )?
                .is_truthy()?
            || builtins
                .call_method1(
                    "getattr",
                    (slot, "is_result", false),
                )?
                .is_truthy()?
        {
            continue;
        }
        let only = match var_only {
            Some(v) => v.is_truthy()?,
            None => false,
        };
        if only && !slot.getattr("is_var")?.is_truthy()? {
            continue;
        }
        return Ok(Some(namer.call1((index as i64,))?.unbind()));
    }
    Ok(None)
}

/// `unit_reconstruct._widen_name` twin: widened cell name.
///
/// Scope dispatch with `.get` lookups; the param path
/// lowers through the unit `_value_param` seam and the
/// `typename.lower()` membership test.
#[pyfunction]
fn widen_name(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    parsed: &Bound<'_, PyAny>,
    kinds: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let (scope, key) = unpack2(parsed)?;
    if scope.eq("global")? {
        let entry =
            ctx.getattr("variables")?.call_method1("get", (&key,))?;
        if entry.is_none()
            || !op
                .call_method1(
                    "contains",
                    (kinds, entry.get_item(1)?),
                )?
                .is_truthy()?
        {
            return Ok(None);
        }
        return Ok(Some(
            ur.getattr("_var_text")?.call1((ctx, &key, &entry,))?.unbind(),
        ));
    }
    if scope.eq("local")? {
        let entry = ctx
            .getattr("frame_locals")?
            .call_method1("get", (&key,))?;
        if entry.is_none()
            || !op
                .call_method1(
                    "contains",
                    (kinds, entry.get_item(1)?),
                )?
                .is_truthy()?
        {
            return Ok(None);
        }
        return Ok(Some(entry.get_item(0)?.unbind()));
    }
    let got = ur.getattr("_value_param")?.call1((ctx, &key,))?;
    if got.is_none() {
        return Ok(None);
    }
    if !op
        .call_method1(
            "contains",
            (
                kinds,
                got.get_item(1)?
                    .getattr("typename")?
                    .call_method0("lower")?,
            ),
        )?
        .is_truthy()?
    {
        return Ok(None);
    }
    Ok(Some(got.get_item(0)?.unbind()))
}

/// `unit_reconstruct._word_ref_entry` twin: word cell.
///
/// The mem path pairs `_var_text` output with the
/// declared kind; the negative frame path returns the
/// local entry untouched (as-is, unpacked or not); the
/// param path lowers through `_value_param` with the
/// typename spelling map.
#[pyfunction]
fn word_ref_entry(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    ref_: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    if ref_.get_item(0)?.eq("mem")? {
        let key = ref_.get_item(1)?;
        let entry =
            ctx.getattr("variables")?.call_method1("get", (&key,))?;
        if entry.is_none() {
            return Ok(None);
        }
        let name = ur
            .getattr("_var_text")?
            .call1((ctx, &key, &entry,))?;
        return Ok(Some(
            (name, entry.get_item(1)?)
                .into_pyobject(py)?
                .into_any()
                .unbind(),
        ));
    }
    if ref_.get_item(0)?.ne("frame")? {
        return Ok(None);
    }
    let disp = ref_.get_item(1)?;
    if disp.lt(0)? {
        let neg = py
            .import("operator")?
            .call_method1("neg", (&disp,))?;
        let got = ctx
            .getattr("frame_locals")?
            .call_method1("get", (neg,))?;
        if got.is_none() {
            return Ok(None);
        }
        return Ok(Some(got.unbind()));
    }
    let got = ur.getattr("_value_param")?.call1((ctx, &disp,))?;
    if got.is_none() {
        return Ok(None);
    }
    let kinds = PyDict::new(py);
    kinds.set_item("Integer", "integer")?;
    kinds.set_item("Word", "word")?;
    kinds.set_item("Byte", "byte")?;
    kinds.set_item("ShortInt", "shortint")?;
    kinds.set_item("LongInt", "longint")?;
    let kind = kinds.as_any().call_method1(
        "get",
        (got.get_item(1)?.getattr("typename")?,),
    )?;
    if kind.is_none() {
        return Ok(None);
    }
    Ok(Some(
        (got.get_item(0)?, kind)
            .into_pyobject(py)?
            .into_any()
            .unbind(),
    ))
}

/// `unit_reconstruct._fed_numer_text` twin: Random text.
///
/// Immediate and variable limits spell through
/// `format` (exact f-string dispatch); the addend
/// appends only when truthy.
#[pyfunction]
fn fed_numer_text(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    limit: &Bound<'_, PyAny>,
    is_var: &Bound<'_, PyAny>,
    addend: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    let builtins = py.import("builtins")?;
    let op = py.import("operator")?;
    let mut base = if is_var.is_truthy()? {
        let entry = ctx
            .getattr("variables")?
            .call_method1("get", (limit,))?;
        if entry.is_none() {
            return Ok(None);
        }
        let kind = entry.get_item(1)?;
        if !(kind.eq("word")? || kind.eq("integer")?) {
            return Ok(None);
        }
        let pre = builtins
            .call_method1("format", (ctx.getattr("prefix")?, ""))?;
        let name = builtins
            .call_method1("format", (entry.get_item(0)?, ""))?;
        op.call_method1(
            "add",
            (
                op.call_method1("add", ("Random(", pre))?,
                op.call_method1("add", (name, ")"))?,
            ),
        )?
    } else {
        let num =
            builtins.call_method1("format", (limit, ""))?;
        op.call_method1(
            "add",
            (op.call_method1("add", ("Random(", num))?, ")"),
        )?
    };
    if addend.is_truthy()? {
        let tail =
            builtins.call_method1("format", (addend, ""))?;
        base = op.call_method1(
            "add",
            (base, op.call_method1("add", (" + ", tail))?),
        )?;
    }
    Ok(Some(base.unbind()))
}

/// `unit_reconstruct._real_reg_leaf` twin: Real reg leaf.
///
/// Register loads check in order with exact subscripts;
/// contiguity steps through `operator` (un-narrowed)
/// and the frame path lowers through `_value_param`.
#[pyfunction]
fn real_reg_leaf(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    insns: &Bound<'_, PyAny>,
    pos: &Bound<'_, PyAny>,
    regs: &Bound<'_, PyAny>,
) -> PyResult<Option<(Py<PyAny>, Py<PyAny>)>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let mut loads: Vec<Bound<'_, PyAny>> = Vec::new();
    let mut cursor = pos.clone();
    for reg in regs.try_iter()? {
        let reg = reg?;
        if cursor.ge(insns.len()?)? {
            return Ok(None);
        }
        let hit =
            ur.getattr("_reg_load")?.call1((insns.get_item(&cursor)?,))?;
        if hit.is_none()
            || hit.get_item(0)?.ne(&reg)?
            || hit.get_item(1)?.get_item(0)?.eq("imm")?
        {
            return Ok(None);
        }
        loads.push(hit.get_item(1)?);
        cursor = op.call_method1("add", (&cursor, 1))?;
    }
    if loads.is_empty() {
        return Err(pyo3::exceptions::PyIndexError::new_err(
            "list index out of range",
        ));
    }
    let first = &loads[0];
    for (step, other) in loads.iter().skip(1).enumerate() {
        let want = op.call_method1(
            "add",
            (
                first.get_item(1)?,
                op.call_method1("mul", (2, (step + 1) as i64))?,
            ),
        )?;
        if other.get_item(0)?.ne(first.get_item(0)?)?
            || other.get_item(1)?.ne(want)?
        {
            return Ok(None);
        }
    }
    if first.get_item(0)?.eq("frame")? && first.get_item(1)?.gt(0)? {
        let at = first.get_item(1)?;
        let got = ur.getattr("_value_param")?.call1((ctx, &at,))?;
        if !got.is_none()
            && got.get_item(1)?.getattr("typename")?.eq("Real")?
        {
            return Ok(Some((
                got.get_item(0)?.unbind(),
                cursor.unbind(),
            )));
        }
    }
    Ok(None)
}

/// `unit_reconstruct._table_layout_declares` twin: decl gate.
///
/// The 4-tuple unpacks with exact errors; the string
/// arm adds through `operator` (un-narrowed).
#[pyfunction]
fn table_layout_declares(
    py: Python<'_>,
    layout: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    let items = unpack_n(layout, 4)?;
    let (stride, elem, capacity) =
        (&items[1], &items[2], &items[3]);
    if elem.eq("string")? {
        if capacity.is_none() {
            return Ok(false);
        }
        let need =
            py.import("operator")?.call_method1("add", (capacity, 1))?;
        return Ok(need.eq(stride)?);
    }
    if elem.eq("byte")? {
        return Ok(true);
    }
    if elem.eq("word")? {
        return Ok(stride.eq(2)?);
    }
    if elem.eq("pointer")? {
        return Ok(stride.eq(4)?);
    }
    Ok(false)
}

/// `unit_reconstruct._cell_full_bounds` twin: bound check.
///
/// The `.get ... or []` arms keep `_py` truthiness;
/// `isinstance` runs through the real builtin and the
/// `("pre",)` slice-compare dispatches exactly.
#[pyfunction]
fn cell_full_bounds(
    py: Python<'_>,
    cell: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    use pyo3::types::{PyList, PySlice, PyTuple};
    let builtins = py.import("builtins")?;
    let mut items: Vec<Bound<'_, PyAny>> = Vec::new();
    for key in ["immediate", "bounds"] {
        let got = cell.call_method1("get", (key,))?;
        let src = if got.is_truthy()? {
            got
        } else {
            PyList::empty(py).into_any()
        };
        items.extend(
            builtins
                .call_method1("list", (src,))?
                .try_iter()?
                .collect::<PyResult<Vec<_>>>()?,
        );
    }
    for item in &items {
        if !builtins
            .call_method1("isinstance", (item, py.get_type::<PyTuple>()))?
            .is_truthy()?
        {
            continue;
        }
        let (counter, _) = unpack2(item)?;
        let scope = if builtins
            .call_method1(
                "isinstance",
                (&counter, py.get_type::<PyTuple>()),
            )?
            .is_truthy()?
        {
            counter.get_item(0)?
        } else {
            counter
        };
        if builtins
            .call_method1(
                "isinstance",
                (&scope, py.get_type::<PyTuple>()),
            )?
            .is_truthy()?
            && scope
                .get_item(py.get_type::<PySlice>().call1((
                    py.None(),
                    1,
                    py.None(),
                ))?)?
                .eq(("pre",).into_pyobject(py)?)?
        {
            continue;
        }
        return Ok(true);
    }
    Ok(false)
}

/// `unit_reconstruct._reassigns_index` twin: index clobber.
///
/// Byte dispatch through `operator` (un-narrowed);
/// `raw[0]` re-reads per check exactly like `_py`.
#[pyfunction]
fn reassigns_index(
    py: Python<'_>,
    ins: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    let op = py.import("operator")?;
    let raw = ins.getattr("raw")?;
    if !raw.is_truthy()? {
        return Ok(false);
    }
    let first = raw.get_item(0)?;
    if first.eq(0x5E)? || first.eq(0x5F)? {
        return Ok(true);
    }
    let first = raw.get_item(0)?;
    if first.eq(0xBE)? || first.eq(0xBF)? {
        return Ok(true);
    }
    let first = raw.get_item(0)?;
    if (first.eq(0x8B)?
        || first.eq(0x8D)?
        || first.eq(0xC4)?
        || first.eq(0xC5)?)
        && raw.len()? >= 2
    {
        let reg = op.call_method1(
            "and_",
            (op.call_method1("rshift", (raw.get_item(1)?, 3))?, 7),
        )?;
        return Ok(reg.eq(6)? || reg.eq(7)?);
    }
    let first = raw.get_item(0)?;
    if first.eq(0x89)? && raw.len()? >= 2 {
        let modrm = raw.get_item(1)?;
        // NOTE: `>> 6 == 3` checks before `& 7`
        // evaluates (exact `_py` order).
        if !op
            .call_method1("rshift", (&modrm, 6))?
            .eq(3)?
        {
            return Ok(false);
        }
        let dst = op.call_method1("and_", (&modrm, 7))?;
        return Ok(dst.eq(6)? || dst.eq(7)?);
    }
    Ok(false)
}

/// `unit_reconstruct._word_anchor_kind` twin: anchor kind.
///
/// Slice/byte dispatch through Python; `pos + N`
/// re-evaluates per use exactly like `_py` (no
/// narrowing, so exotic tails behave).
#[pyfunction]
fn word_anchor_kind(
    py: Python<'_>,
    tail: &Bound<'_, PyAny>,
    pos: &Bound<'_, PyAny>,
) -> PyResult<String> {
    use pyo3::types::{PyBytes, PySlice};
    let op = py.import("operator")?;
    let ins = tail.get_item(pos)?;
    let head = ins.getattr("raw")?.get_item(
        py.get_type::<PySlice>().call1((
            py.None(),
            1,
            py.None(),
        ))?,
    )?;
    if !head.eq(PyBytes::new(py, b"\x8b"))? {
        return Ok("word".to_string());
    }
    if !op
        .call_method1("add", (pos, 1))?
        .lt(tail.len()?)?
    {
        return Ok("word".to_string());
    }
    let wide = tail.get_item(op.call_method1("add", (pos, 1))?)?;
    if !wide.getattr("reloc")?.is_truthy()?
        && wide.getattr("raw")?.eq(PyBytes::new(py, b"\x99"))?
    {
        if op.call_method1("add", (pos, 2))?.ge(tail.len()?)? {
            return Ok("integer".to_string());
        }
        let third =
            tail.get_item(op.call_method1("add", (pos, 2))?)?;
        let traw = third.getattr("raw")?;
        let f7 = traw.get_item(
            py.get_type::<PySlice>().call1((
                py.None(),
                1,
                py.None(),
            ))?,
        )?;
        if third.getattr("reloc")?.is_truthy()?
            || traw.len()? < 2
            || f7.ne(PyBytes::new(py, b"\xf7"))?
        {
            return Ok("integer".to_string());
        }
        let reg = op.call_method1(
            "and_",
            (op.call_method1("rshift", (traw.get_item(1)?, 3))?, 7),
        )?;
        if !(reg.eq(6)? || reg.eq(7)?) {
            return Ok("integer".to_string());
        }
    } else if !wide.getattr("reloc")?.is_truthy()?
        && wide.getattr("raw")?.eq(PyBytes::new(py, b"\x31\xd2"))?
    {
        return Ok("uword".to_string());
    }
    Ok("word".to_string())
}

/// `unit_reconstruct._split_raw_span_shell` twin: asm shell.
///
/// Head/tail globals resolve per use (like `_py`);
/// the text slices clamp in Rust exactly like
/// Python's (no overrun panics).
#[pyfunction]
fn split_raw_span_shell(
    py: Python<'_>,
    full: &Bound<'_, PyAny>,
    start: &Bound<'_, PyAny>,
    end: &Bound<'_, PyAny>,
) -> PyResult<Option<(String, Py<PyAny>)>> {
    use pyo3::types::PySlice;
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    // NOTE: `len(full)` reads before the globals
    // resolve (exact `_py` order).
    let full_len = full.len()?;
    let need = op.call_method1(
        "add",
        (
            op.call_method1(
                "add",
                (
                    ur.getattr("_RAW_SHELL_HEAD")?.len()?,
                    ur.getattr("_RAW_SHELL_TAIL")?.len()?,
                ),
            )?,
            1,
        ),
    )?;
    if op.call_method1("lt", (full_len, need))?.is_truthy()? {
        return Ok(None);
    }
    let mut texts: Vec<Bound<'_, PyAny>> = Vec::new();
    for ins in full.try_iter()? {
        texts.push(ins?.getattr("text")?);
    }
    let builtins = py.import("builtins")?;
    let head_len = ur.getattr("_RAW_SHELL_HEAD")?.len()?;
    let end_at = head_len.min(texts.len());
    if builtins
        .call_method1("tuple", (&texts[..end_at],))?
        .ne(ur.getattr("_RAW_SHELL_HEAD")?)?
    {
        return Ok(None);
    }
    let tail_len = ur.getattr("_RAW_SHELL_TAIL")?.len()?;
    // NOTE: `texts[-0:]` is the whole list (Python
    // clamps `-0` to `0`, unlike saturating_sub).
    let from_at = if tail_len == 0 {
        0
    } else {
        texts.len().saturating_sub(tail_len)
    };
    if builtins
        .call_method1("tuple", (&texts[from_at..],))?
        .ne(ur.getattr("_RAW_SHELL_TAIL")?)?
    {
        return Ok(None);
    }
    if !ur
        .getattr("_contiguous_shell")?
        .call1((full, start, end,))?
        .is_truthy()?
    {
        return Ok(None);
    }
    let rest = full.get_item(py.get_type::<PySlice>().call1((
        py.None(),
        (-1i64).into_pyobject(py)?,
        py.None(),
    ))?)?;
    Ok(Some(("assembler".to_string(), rest.unbind())))
}

/// `unit_reconstruct._unit_ret_map` twin: tail pop map.
///
/// `analyse_unit` failures pass only for `Exception`
/// subclasses (BaseExceptions propagate, like `_py`);
/// arithmetic and the tail slice flow un-narrowed.
#[pyfunction]
fn unit_ret_map(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    paras: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    use pyo3::types::PySlice;
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let mz = ur.getattr("parse_mz")?.call1((data,))?;
    let out = PyDict::new(py);
    for para in paras.try_iter()? {
        let para = para?;
        let analysis =
            match ur.getattr("analyse_unit")?.call1((data, &para)) {
                Ok(a) => a,
                Err(e)
                    if e.is_instance_of::<
                        pyo3::exceptions::PyException,
                    >(py) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };
        let base = op.call_method1("mul", (&para, 16))?;
        for item in analysis.getattr("spans")?.try_iter()? {
            let (start, end) = unpack2(&item?)?;
            if op
                .call_method1("sub", (&end, &start))?
                .lt(1)?
            {
                continue;
            }
            // NOTE: `base + end` evaluates twice
            // (slice `from`, then slice `to`).
            let from = op.call_method1(
                "sub",
                (op.call_method1("add", (&base, &end))?, 3),
            )?;
            let top = op.call_method1("add", (&base, &end))?;
            let tail = mz.getattr("image")?.get_item(
                py.get_type::<PySlice>()
                    .call1((&from, &top, py.None()))?,
            )?;
            let ret =
                ur.getattr("_tail_ret")?.call1((tail,))?;
            if !ret.is_none() {
                let key =
                    (para.clone(), start.clone()).into_pyobject(py)?;
                out.set_item(key, ret)?;
            }
        }
    }
    Ok(out.into_any().unbind())
}

/// `unit_reconstruct._block_recsize_span` twin: rec sizes.
///
/// `reset_rewrite_sized_call` failures pass only for
/// `Exception` subclasses (like `_py`); unanimity
/// resolves through `next(iter(...))` exactly.
#[pyfunction]
fn block_recsize_span(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    helpers: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let builtins = py.import("builtins")?;
    let sizes = PyDict::new(py);
    for pos in 0..body.len()? {
        let sized =
            match ur.getattr("reset_rewrite_sized_call")?.call1((
                body,
                pos as i64,
                helpers,
            )) {
                Ok(s) => s,
                Err(e)
                    if e.is_instance_of::<
                        pyo3::exceptions::PyException,
                    >(py) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };
        if sized.is_none() {
            continue;
        }
        let key = ur
            .getattr("_block_file_key")?
            .call1((sized.get_item(0)?,))?;
        sizes
            .as_any()
            .call_method(
                "setdefault",
                (key, builtins.call_method0("set")?),
                None,
            )?
            .call_method1("add", (sized.get_item(2)?,))?;
    }
    let out = PyDict::new(py);
    for item in sizes.call_method0("items")?.try_iter()? {
        let (key, value) = unpack2(&item?)?;
        if value.len()? != 1 {
            continue;
        }
        let only = builtins.call_method1(
            "next",
            (builtins.call_method1("iter", (&value,))?,),
        )?;
        out.set_item(key, only)?;
    }
    Ok(out.into_any().unbind())
}

/// `unit_reconstruct._ptr_push_pair` twin: seg:off pair.
///
/// `_bp_operands` resolves through the unit globals
/// per call; `pos +/- 1` re-evaluate per use exactly
/// like `_py` (no narrowing).
#[pyfunction]
fn ptr_push_pair(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    pos: &Bound<'_, PyAny>,
    base: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    if pos.lt(0)? || pos.ge(body.len()?)? {
        return Ok(false);
    }
    let here =
        ur.getattr("_bp_operands")?.call1((body.get_item(pos)?,))?;
    if here.len()? != 1 || here.get_item(0)?.get_item(1)?.ne(2)? {
        return Ok(false);
    }
    let first = here.get_item(0)?.get_item(0)?;
    let up2 = op.call_method1("add", (base, 2))?;
    if first.eq(&up2)?
        && op.call_method1("add", (pos, 1))?.lt(body.len()?)?
        && body
            .get_item(op.call_method1("add", (pos, 1))?)?
            .getattr("id")?
            .eq(ur.getattr("X86_INS_PUSH")?)?
    {
        let nxt = ur.getattr("_bp_operands")?.call1((
            body.get_item(op.call_method1("add", (pos, 1))?)?,
        ))?;
        return Ok(
            nxt.len()? == 1 && nxt.get_item(0)?.eq((base, 2))?,
        );
    }
    // NOTE: `here[0][0]` re-reads and `base + 2`
    // re-adds here (exact `_py` touch count).
    if here.get_item(0)?.get_item(0)?.eq(base)?
        && pos.gt(0)?
        && body
            .get_item(op.call_method1("sub", (pos, 1))?)?
            .getattr("id")?
            .eq(ur.getattr("X86_INS_PUSH")?)?
    {
        let prev = ur.getattr("_bp_operands")?.call1((
            body.get_item(op.call_method1("sub", (pos, 1))?)?,
        ))?;
        let up2b = op.call_method1("add", (base, 2))?;
        return Ok(
            prev.len()? == 1
                && prev.get_item(0)?.eq((&up2b, 2))?,
        );
    }
    Ok(false)
}

/// `unit_reconstruct._copy_span_shapes` twin: fresh shapes.
///
/// The local `copy` import runs per call (like `_py`);
/// each field group re-containers through the real
/// `dict`/`set`/`list` builtins in order.
#[pyfunction]
fn copy_span_shapes(
    py: Python<'_>,
    shapes: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let copy = py.import("copy")?;
    let builtins = py.import("builtins")?;
    let dup = copy.call_method1("copy", (shapes,))?;
    for field in [
        "flats", "conds", "elses", "ors", "repeats", "gotos",
        "fors", "cases",
    ] {
        dup.setattr(
            field,
            builtins.call_method1(
                "dict",
                (builtins.call_method1("getattr", (&dup, field))?,),
            )?,
        )?;
    }
    for field in ["eof_targets", "dropped", "crossed"] {
        dup.setattr(
            field,
            builtins.call_method1(
                "set",
                (builtins.call_method1("getattr", (&dup, field))?,),
            )?,
        )?;
    }
    for field in ["order", "pool"] {
        dup.setattr(
            field,
            builtins.call_method1(
                "list",
                (builtins.call_method1("getattr", (&dup, field))?,),
            )?,
        )?;
    }
    Ok(dup.unbind())
}

/// `unit_reconstruct._span_cache_fingerprint` twin: input key.
///
/// Per-insn facts read in `_py` order (`far_call`
/// twice when truthy); every passthrough stays
/// un-narrowed in the nested tuples.
#[pyfunction]
fn span_cache_fingerprint(
    py: Python<'_>,
    instructions: &Bound<'_, PyAny>,
    slots: &Bound<'_, PyAny>,
    sub_sp: &Bound<'_, PyAny>,
    starts: &Bound<'_, PyAny>,
    body_start: &Bound<'_, PyAny>,
    body_end: &Bound<'_, PyAny>,
    allow_temps: &Bound<'_, PyAny>,
    paragraph: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let builtins = py.import("builtins")?;
    let mut rows: Vec<Py<PyAny>> = Vec::new();
    for ins in instructions.try_iter()? {
        let ins = ins?;
        // NOTE: facts read left-to-right (`far_call`
        // last, twice when truthy), like `_py`.
        let addr = ins.getattr("addr")?;
        let raw = ins.getattr("raw")?;
        let op_str = ins.getattr("op_str")?;
        let reloc = ins.getattr("reloc")?;
        let branch = ins.getattr("branch_target")?;
        let far = if ins.getattr("far_call")?.is_truthy()? {
            builtins
                .call_method1("tuple", (ins.getattr("far_call")?,))?
                .unbind()
        } else {
            py.None()
        };
        rows.push(
            (addr, raw, op_str, reloc, branch, far)
                .into_pyobject(py)?
                .into_any()
                .unbind(),
        );
    }
    let head = builtins.call_method1("tuple", (rows,))?;
    let mid = if slots.is_none() {
        py.None()
    } else {
        builtins.call_method1("tuple", (slots,))?.unbind()
    };
    Ok((
        head,
        mid,
        sub_sp,
        builtins.call_method1("tuple", (starts,))?,
        body_start,
        body_end,
        allow_temps,
        paragraph,
    )
        .into_pyobject(py)?
        .into_any()
        .unbind())
}

/// `unit_reconstruct._capped_string_aliases` twin: TSTR map.
///
/// `capacity` reads twice per stored slot (key and
/// arg, like `_py`); the alias call dispatches
/// through the unit globals.
#[pyfunction]
fn capped_string_aliases(
    py: Python<'_>,
    callee_params: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let builtins = py.import("builtins")?;
    let out = PyDict::new(py);
    for slots in callee_params.call_method0("values")?.try_iter()? {
        let slots = slots?;
        if slots.is_none() {
            continue;
        }
        for slot in slots.try_iter()? {
            let slot = slot?;
            if !builtins
                .call_method1(
                    "getattr",
                    (&slot, "typename", py.None()),
                )?
                .eq("string")?
            {
                continue;
            }
            if builtins
                .call_method1(
                    "getattr",
                    (&slot, "capacity", py.None()),
                )?
                .is_none()
            {
                continue;
            }
            // NOTE: `slot.capacity` reads twice (key,
            // then arg), exactly like `_py`.
            let key = slot.getattr("capacity")?;
            let name = ur
                .getattr("_capped_string_alias")?
                .call1((slot.getattr("capacity")?,))?;
            out.set_item(key, name)?;
        }
    }
    Ok(out.into_any().unbind())
}

/// `unit_reconstruct._move_buf_text` twin: buffer text.
///
/// The elif chain keeps `_py` order (`isinstance`
/// through the real builtin); the `abs` arm unpacks
/// and formats un-narrowed.
#[pyfunction]
fn move_buf_text(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    buf_kind: &Bound<'_, PyAny>,
    buf_target: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    use pyo3::types::{PyInt, PyTuple};
    let builtins = py.import("builtins")?;
    let op = py.import("operator")?;
    let int_type = py.get_type::<PyInt>();
    if buf_kind.eq("global")?
        && builtins
            .call_method1("isinstance", (buf_target, &int_type,))?
            .is_truthy()?
    {
        let entry = ctx
            .getattr("arrays")?
            .call_method1("get", (buf_target,))?;
        if !entry.is_none() {
            return Ok(Some(entry.get_item(0)?.unbind()));
        }
    } else if buf_kind.eq("frame")?
        && builtins
            .call_method1("isinstance", (buf_target, &int_type,))?
            .is_truthy()?
    {
        let entry = ctx.getattr("frame_locals")?.call_method1(
            "get",
            (op.call_method1("neg", (buf_target,))?,),
        )?;
        if !entry.is_none() && entry.get_item(1)?.eq("buf")? {
            return Ok(Some(entry.get_item(0)?.unbind()));
        }
    } else if buf_kind.eq("gles")?
        && builtins
            .call_method1("isinstance", (buf_target, &int_type,))?
            .is_truthy()?
    {
        let variable = ctx
            .getattr("variables")?
            .call_method1("get", (buf_target,))?;
        if !variable.is_none() && variable.get_item(1)?.eq("pointer")? {
            return Ok(Some(
                op.call_method1(
                    "add",
                    (
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (ctx.getattr("prefix")?, ""),
                                )?,
                                builtins.call_method1(
                                    "format",
                                    (variable.get_item(0)?, ""),
                                )?,
                            ),
                        )?,
                        "^",
                    ),
                )?
                .unbind(),
            ));
        }
    } else if buf_kind.eq("fles")?
        && builtins
            .call_method1("isinstance", (buf_target, &int_type,))?
            .is_truthy()?
    {
        let entry = ctx.getattr("frame_locals")?.call_method1(
            "get",
            (op.call_method1("neg", (buf_target,))?,),
        )?;
        if !entry.is_none() && entry.get_item(1)?.eq("pointer")? {
            return Ok(Some(
                op.call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (entry.get_item(0)?, ""),
                        )?,
                        "^",
                    ),
                )?
                .unbind(),
            ));
        }
    } else if buf_kind.eq("abs")?
        && builtins
            .call_method1(
                "isinstance",
                (buf_target, py.get_type::<PyTuple>()),
            )?
            .is_truthy()?
    {
        let (seg, off) = unpack2(buf_target)?;
        return Ok(Some(
            op.call_method1(
                "add",
                (
                    op.call_method1(
                        "add",
                        (
                            op.call_method1(
                                "add",
                                (
                                    "Ptr($",
                                    builtins.call_method1(
                                        "format",
                                        (&seg, "X"),
                                    )?,
                                ),
                            )?,
                            op.call_method1(
                                "add",
                                (
                                    ", ",
                                    builtins.call_method1(
                                        "format",
                                        (&off, ""),
                                    )?,
                                ),
                            )?,
                        ),
                    )?,
                    ")^",
                ),
            )?
            .unbind(),
        ));
    }
    Ok(None)
}

/// `unit_reconstruct._frame_array_element` twin: `A[i]`.
///
/// Counter lookup per scope plus the `array:` kind
/// scan in `_py` order (un-narrowed throughout).
#[pyfunction]
fn frame_array_element(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    folded: &Bound<'_, PyAny>,
    stride: &Bound<'_, PyAny>,
    counter: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let head = counter.get_item(0)?;
    let at = counter.get_item(1)?;
    let index_text = if head.eq("local")? {
        let entry = ctx
            .getattr("frame_locals")?
            .call_method1("get", (&at,))?;
        if entry.is_none() {
            return Ok(None);
        }
        let kind = entry.get_item(1)?;
        if !(kind.eq("byte")?
            || kind.eq("shortint")?
            || kind.eq("word")?
            || kind.eq("integer")?)
        {
            return Ok(None);
        }
        entry.get_item(0)?
    } else {
        let var =
            ctx.getattr("variables")?.call_method1("get", (&at,))?;
        if var.is_none() {
            return Ok(None);
        }
        let kind = var.get_item(1)?;
        if !(kind.eq("byte")?
            || kind.eq("shortint")?
            || kind.eq("word")?
            || kind.eq("integer")?)
        {
            return Ok(None);
        }
        ur.getattr("_var_text")?.call1((ctx, &at, &var,))?
    };
    for row in ctx
        .getattr("frame_locals")?
        .call_method0("items")?
        .try_iter()?
    {
        let (_, pair) = unpack2(&row?)?;
        let (name, kind) = unpack2(&pair)?;
        if !kind
            .call_method1("startswith", ("array:",))?
            .is_truthy()?
        {
            continue;
        }
        let parts: Vec<Bound<'_, PyAny>> = kind
            .call_method1("split", (":",))?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        if parts.len() != 4 {
            continue;
        }
        if builtins.call_method1("int", (&parts[1],))?.eq(folded)?
            && builtins.call_method1("int", (&parts[2],))?.eq(stride)?
        {
            return Ok(Some(
                op.call_method1(
                    "add",
                    (
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (&name, ""),
                                )?,
                                "[",
                            ),
                        )?,
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (&index_text, ""),
                                )?,
                                "]",
                            ),
                        )?,
                    ),
                )?
                .unbind(),
            ));
        }
    }
    Ok(None)
}

/// `unit_reconstruct._word_ref_text` twin: leaf name.
///
/// The `_word_ref_entry` seam plus the kind gate.
#[pyfunction]
fn word_ref_text(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    ref_: &Bound<'_, PyAny>,
    kind: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    let entry = py
        .import("tpdecomp.unit_reconstruct")?
        .getattr("_word_ref_entry")?
        .call1((ctx, ref_,))?;
    if entry.is_none() || entry.get_item(1)?.ne(kind)? {
        return Ok(None);
    }
    Ok(Some(entry.get_item(0)?.unbind()))
}

/// `unit_reconstruct._word_signed_text` twin: cast leaf.
///
/// Unpack plus the cast ladder in `_py` order.
#[pyfunction]
fn word_signed_text(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    ref_: &Bound<'_, PyAny>,
    kind: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    let entry = py
        .import("tpdecomp.unit_reconstruct")?
        .getattr("_word_ref_entry")?
        .call1((ctx, ref_,))?;
    if entry.is_none() {
        return Ok(None);
    }
    let (name, declared) = unpack2(&entry)?;
    if declared.eq(kind)? {
        return Ok(Some(name.unbind()));
    }
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    if kind.eq("integer")? && declared.eq("word")? {
        let inner = op.call_method1(
            "add",
            (
                "Integer(",
                builtins.call_method1("format", (&name, ""))?,
            ),
        )?;
        return Ok(Some(
            op.call_method1("add", (inner, ")"))?.unbind(),
        ));
    }
    if kind.eq("word")? && declared.eq("integer")? {
        let inner = op.call_method1(
            "add",
            (
                "Word(",
                builtins.call_method1("format", (&name, ""))?,
            ),
        )?;
        return Ok(Some(
            op.call_method1("add", (inner, ")"))?.unbind(),
        ));
    }
    if kind.eq("word")? && declared.eq("byte")? {
        return Ok(Some(name.unbind()));
    }
    if kind.eq("byte")? && declared.eq("byte")? {
        return Ok(Some(name.unbind()));
    }
    if kind.eq("shortint")? && declared.eq("shortint")? {
        return Ok(Some(name.unbind()));
    }
    if kind.eq("longint")? && declared.eq("longint")? {
        return Ok(Some(name.unbind()));
    }
    Ok(None)
}

/// `unit_reconstruct._record_field_at` twin: field cell.
///
/// Layout scan with divmod and the element-zero
/// spelling (un-narrowed throughout).
#[pyfunction]
fn record_field_at(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    addr: &Bound<'_, PyAny>,
) -> PyResult<Option<(Py<PyAny>, Py<PyAny>, Py<PyAny>)>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    for row in ctx
        .getattr("record_layouts")?
        .call_method0("items")?
        .try_iter()?
    {
        let (rec_base, layout) = unpack2(&row?)?;
        let parts = unpack_n(&layout, 3)?;
        let (count, stride, fields) =
            (&parts[0], &parts[1], &parts[2]);
        let name =
            ur.getattr("_record_name")?.call1((ctx, &rec_base,))?;
        if name.is_none() || !stride.is_truthy()? {
            continue;
        }
        let rel = op.call_method1("sub", (addr, &rec_base))?;
        // NOTE: `not 0 <= rel < count * stride`.
        if !(op.call_method1("le", (0, &rel,))?.is_truthy()?
            && rel.lt(op.call_method1(
                "mul",
                (count, stride),
            )?)?)
        {
            continue;
        }
        let (index, off) = unpack2(
            &builtins.call_method1("divmod", (&rel, stride))?,
        )?;
        let index = op.call_method1(
            "add",
            (index, ur.getattr("_layout_lo")?.call1((&layout,))?),
        )?;
        for field in fields.try_iter()? {
            let got = unpack_n(&field?, 3)?;
            let (field_off, kind, capacity) =
                (&got[0], &got[1], &got[2]);
            if field_off.ne(&off)? {
                continue;
            }
            let text = op.call_method1(
                "add",
                (
                    op.call_method1(
                        "add",
                        (
                            op.call_method1(
                                "add",
                                (
                                    builtins.call_method1(
                                        "format",
                                        (&name, ""),
                                    )?,
                                    "[",
                                ),
                            )?,
                            op.call_method1(
                                "add",
                                (
                                    builtins.call_method1(
                                        "format",
                                        (&index, ""),
                                    )?,
                                    "].F",
                                ),
                            )?,
                        ),
                    )?,
                    builtins.call_method1("format", (&off, "04X"))?,
                ),
            )?;
            return Ok(Some((
                text.unbind(),
                kind.clone().unbind(),
                capacity.clone().unbind(),
            )));
        }
    }
    Ok(None)
}

/// `unit_reconstruct._record_field_ref` twin: scaled field.
///
/// (stride, address) match over layouts with 0/1-based
/// index spellings (un-narrowed throughout).
#[pyfunction]
fn record_field_ref(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    counter: &Bound<'_, PyAny>,
    factor: &Bound<'_, PyAny>,
    field_addr: &Bound<'_, PyAny>,
    width: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    for row in ctx
        .getattr("record_layouts")?
        .call_method0("items")?
        .try_iter()?
    {
        let (rec_base, layout) = unpack2(&row?)?;
        let parts = unpack_n(&layout, 3)?;
        let (stride, fields) = (&parts[1], &parts[2]);
        if stride.ne(factor)? {
            continue;
        }
        let name =
            ur.getattr("_record_name")?.call1((ctx, &rec_base,))?;
        if name.is_none() {
            continue;
        }
        let lo = ur.getattr("_layout_lo")?.call1((&layout,))?;
        for field in fields.try_iter()? {
            let got = unpack_n(&field?, 3)?;
            let (off, kind) = (&got[0], &got[1]);
            if width.eq(1)? && kind.ne("byte")? {
                continue;
            }
            if width.eq(2)?
                && !(kind.eq("word")? || kind.eq("integer")?)
            {
                continue;
            }
            // NOTE: the direct sum builds only
            // when the folded compare misses (exact
            // `_py` short-circuit).
            let folded = op.call_method1(
                "sub",
                (op.call_method1("add", (&rec_base, off))?, stride),
            )?;
            let index;
            if field_addr.eq(&folded)? {
                if lo.eq(1)? {
                    index = counter.clone();
                } else {
                    // NOTE: `any(c in counter for c in
                    // " +-")` over the 3-char string.
                    let mut paren = false;
                    for c in [" ", "+", "-"] {
                        if op
                            .call_method1(
                                "contains",
                                (counter, c),
                            )?
                            .is_truthy()?
                        {
                            paren = true;
                            break;
                        }
                    }
                    index = if paren {
                        op.call_method1(
                            "add",
                            (
                                op.call_method1(
                                    "add",
                                    (
                                        "(",
                                        builtins.call_method1(
                                            "format",
                                            (counter, ""),
                                        )?,
                                    ),
                                )?,
                                ") - 1",
                            ),
                        )?
                    } else {
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (counter, ""),
                                )?,
                                " - 1",
                            ),
                        )?
                    };
                }
            } else if field_addr.eq(op.call_method1(
                "add",
                (&rec_base, off),
            )?)? && lo.eq(0)?
            {
                index = counter.clone();
            } else {
                continue;
            }
            return Ok(Some(
                op.call_method1(
                    "add",
                    (
                        op.call_method1(
                            "add",
                            (
                                op.call_method1(
                                    "add",
                                    (
                                        builtins.call_method1(
                                            "format",
                                            (&name, ""),
                                        )?,
                                        "[",
                                    ),
                                )?,
                                op.call_method1(
                                    "add",
                                    (
                                        builtins.call_method1(
                                            "format",
                                            (&index, ""),
                                        )?,
                                        "].F",
                                    ),
                                )?,
                            ),
                        )?,
                        builtins.call_method1("format", (off, "04X"))?,
                    ),
                )?
                .unbind(),
            ));
        }
    }
    Ok(None)
}

/// `unit_reconstruct._counter_kind` twin: counter kind.
///
/// Scope dispatch over the flat tuple (exact unpack);
/// the param path lowercases through `str`.
#[pyfunction]
fn counter_kind(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    counter: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    if counter.get_item(0)?.ne("counter")? {
        return Ok(None);
    }
    let parts = unpack_n(counter, 4)?;
    let (space, ident) = (&parts[1], &parts[2]);
    if space.eq("local")? {
        let locals = ctx.getattr("frame_locals")?;
        let src = if locals.is_truthy()? {
            locals
        } else {
            PyDict::new(py).into_any()
        };
        let entry = src.call_method1("get", (ident,))?;
        if entry.is_none() {
            return Ok(None);
        }
        return Ok(Some(entry.get_item(1)?.unbind()));
    }
    if space.eq("param")? {
        for slot in ctx.getattr("slots")?.try_iter()? {
            let slot = slot?;
            if slot.getattr("offset")?.eq(ident)?
                && !slot.getattr("is_var")?.is_truthy()?
                && !slot.getattr("is_link")?.is_truthy()?
                && !slot.getattr("is_result")?.is_truthy()?
            {
                return Ok(Some(
                    py.import("builtins")?
                        .call_method1(
                            "str",
                            (slot.getattr("typename")?,),
                        )?
                        .call_method0("lower")?
                        .unbind(),
                ));
            }
        }
        return Ok(None);
    }
    let var =
        ctx.getattr("variables")?.call_method1("get", (ident,))?;
    if var.is_none() {
        return Ok(None);
    }
    Ok(Some(var.get_item(1)?.unbind()))
}

/// `unit_reconstruct._ifield_kind` twin: part kind.
///
/// Layout scan with the folded/direct address gates
/// (un-narrowed throughout).
#[pyfunction]
fn ifield_kind(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    part: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let items = unpack_n(part, 5)?;
    let (factor, disp, width) = (&items[2], &items[3], &items[4]);
    for row in ctx
        .getattr("record_layouts")?
        .call_method0("items")?
        .try_iter()?
    {
        let (rec_base, layout) = unpack2(&row?)?;
        let parts = unpack_n(&layout, 3)?;
        let (stride, fields) = (&parts[1], &parts[2]);
        if stride.ne(factor)? {
            continue;
        }
        if ur
            .getattr("_record_name")?
            .call1((ctx, &rec_base,))?
            .is_none()
        {
            continue;
        }
        let lo = ur.getattr("_layout_lo")?.call1((&layout,))?;
        for field in fields.try_iter()? {
            let got = unpack_n(&field?, 3)?;
            let (off, kind) = (&got[0], &got[1]);
            if width.eq(1)? && kind.ne("byte")? {
                continue;
            }
            if width.eq(2)?
                && !(kind.eq("word")? || kind.eq("integer")?)
            {
                continue;
            }
            let folded = op.call_method1(
                "sub",
                (op.call_method1("add", (&rec_base, off))?, stride),
            )?;
            if disp.eq(&folded)? {
                return Ok(Some(kind.clone().unbind()));
            }
            let direct = op.call_method1("add", (&rec_base, off))?;
            if disp.eq(&direct)? && lo.eq(0)? {
                return Ok(Some(kind.clone().unbind()));
            }
        }
    }
    Ok(None)
}

/// `unit_reconstruct.code_val_evidence` twin: Val words.
///
/// `val_call` failures pass only for `Exception`
/// subclasses (like `_py`); hits unpack and
/// `setdefault` into the evidence map.
#[pyfunction]
fn code_val_evidence(
    py: Python<'_>,
    code: &Bound<'_, PyAny>,
    helpers: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let out = PyDict::new(py);
    for pos in 0..code.len()? {
        let hit = match ur
            .getattr("val_call")?
            .call1((code, pos as i64, helpers))
        {
            Ok(h) => h,
            Err(e)
                if e.is_instance_of::<pyo3::exceptions::PyException>(
                    py,
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        };
        if hit.is_none() {
            continue;
        }
        let parts = unpack_n(&hit, 4)?;
        let (value, dest) = (&parts[0], &parts[1]);
        if dest.get_item(0)?.eq("global")? {
            out.as_any().call_method(
                "setdefault",
                (dest.get_item(1)?, "word"),
                None,
            )?;
        }
        if value.get_item(0)?.eq("word")? {
            out.as_any().call_method(
                "setdefault",
                (value.get_item(1)?, "word"),
                None,
            )?;
        }
    }
    Ok(out.into_any().unbind())
}

/// `unit_reconstruct.record_type_decl` twin: record decl.
///
/// Cursor-tiled field spellings (un-narrowed int
/// adds); any gap, overlap or unknown kind declines.
#[pyfunction]
fn record_type_decl(
    py: Python<'_>,
    offset: &Bound<'_, PyAny>,
    fields: &Bound<'_, PyAny>,
) -> PyResult<Option<(Py<PyAny>, Py<PyAny>)>> {
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    if !fields.is_truthy()? {
        return Ok(None);
    }
    let head = op.call_method1(
        "add",
        (
            "  T",
            op.call_method1(
                "add",
                (
                    builtins.call_method1("format", (offset, "04X"))?,
                    " = record",
                ),
            )?,
        ),
    )?;
    let mut lines: Vec<Bound<'_, PyAny>> = vec![head];
    let mut cursor = 0i64.into_pyobject(py)?.into_any();
    for field in fields.try_iter()? {
        let got = unpack_n(&field?, 3)?;
        let (off, kind, capacity) = (&got[0], &got[1], &got[2]);
        if off.ne(&cursor)? {
            return Ok(None);
        }
        let (text, size) = if kind.eq("byte")? {
            (
                "Byte".into_pyobject(py)?.into_any(),
                1i64.into_pyobject(py)?.into_any(),
            )
        } else if kind.eq("word")? {
            (
                "Word".into_pyobject(py)?.into_any(),
                2i64.into_pyobject(py)?.into_any(),
            )
        } else if kind.eq("integer")? {
            (
                "Integer".into_pyobject(py)?.into_any(),
                2i64.into_pyobject(py)?.into_any(),
            )
        } else if kind.eq("pointer")? {
            (
                "Pointer".into_pyobject(py)?.into_any(),
                4i64.into_pyobject(py)?.into_any(),
            )
        } else if kind.eq("string")? && !capacity.is_none() {
            let text = op.call_method1(
                "add",
                (
                    op.call_method1(
                        "add",
                        (
                            "string[",
                            builtins.call_method1(
                                "format",
                                (capacity, ""),
                            )?,
                        ),
                    )?,
                    "]",
                ),
            )?;
            let size = op.call_method1("add", (capacity, 1))?;
            (text, size)
        } else {
            return Ok(None);
        };
        lines.push(
            op.call_method1(
                "add",
                (
                    op.call_method1(
                        "add",
                        (
                            "    F",
                            builtins.call_method1(
                                "format",
                                (off, "04X"),
                            )?,
                        ),
                    )?,
                    op.call_method1(
                        "add",
                        (
                            op.call_method1(
                                "add",
                                (
                                    ": ",
                                    builtins.call_method1(
                                        "format",
                                        (&text, ""),
                                    )?,
                                ),
                            )?,
                            ";",
                        ),
                    )?,
                ),
            )?,
        );
        cursor = op.call_method1("add", (&cursor, &size))?;
    }
    lines.push("  end;".into_pyobject(py)?.into_any());
    let name = op.call_method1(
        "add",
        (
            "T",
            builtins.call_method1("format", (offset, "04X"))?,
        ),
    )?;
    let list = builtins.call_method1("list", (lines,))?;
    Ok(Some((name.unbind(), list.unbind())))
}

/// `unit_reconstruct._record_cover` twin: tiling cover.
///
/// `next` with default short-circuits manually (exact
/// evaluation count); the walk keeps `_py` order with
/// `min` through the real builtin.
#[pyfunction]
fn record_cover(
    py: Python<'_>,
    items: &Bound<'_, PyAny>,
    base: &Bound<'_, PyAny>,
    end: &Bound<'_, PyAny>,
) -> PyResult<Option<Vec<(Py<PyAny>, Py<PyAny>, Py<PyAny>)>>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    // NOTE: `items` stays live (a one-shot
    // iterator fails at `items[n]` exactly like `_py`).
    let mut first: Option<usize> = None;
    for (n, row) in items.try_iter()?.enumerate() {
        let parts = unpack_n(&row?, 3)?;
        if op
            .call_method1("add", (&parts[1], &parts[2],))?
            .gt(base)?
        {
            first = Some(n);
            break;
        }
    }
    let mut n = match first {
        Some(f) => f,
        None => return Ok(None),
    };
    let mut cover: Vec<(Py<PyAny>, Py<PyAny>, Py<PyAny>)> = Vec::new();
    let mut pos = base.clone();
    while pos.lt(end)? {
        if n as i64 >= items.len()? as i64 {
            return Ok(None);
        }
        let parts = unpack_n(&items.get_item(n as i64)?, 3)?;
        let (kind, off, size) = (&parts[0], &parts[1], &parts[2]);
        let top = op.call_method1("add", (off, size))?;
        if off.gt(&pos)? || top.le(&pos)? {
            return Ok(None);
        }
        if !op
            .call_method1(
                "contains",
                (ur.getattr("_OVERLAY_KINDS")?, kind),
            )?
            .is_truthy()?
        {
            return Ok(None);
        }
        if (off.lt(base)? || top.gt(end)?)
            && !op
                .call_method1(
                    "contains",
                    (ur.getattr("_TRIM_KINDS")?, kind),
                )?
                .is_truthy()?
        {
            return Ok(None);
        }
        cover.push((
            kind.clone().unbind(),
            off.clone().unbind(),
            size.clone().unbind(),
        ));
        pos = builtins.call_method1("min", (&end, &top))?;
        n += 1;
    }
    Ok(Some(cover))
}

/// `unit_reconstruct._carve_file_cells` twin: Text cells.
///
/// 256-byte extents through the shared carve core
/// (identical probes to `_py`).
#[pyfunction]
fn carve_file_cells(
    py: Python<'_>,
    items: &Bound<'_, PyAny>,
    file_offsets: &Bound<'_, PyAny>,
) -> PyResult<Vec<(Py<PyAny>, Py<PyAny>, Py<PyAny>)>> {
    carve_cells(py, items, file_offsets, 256, "text")
}

/// `unit_reconstruct._carve_untyped_cells` twin: file cells.
///
/// 128-byte extents through the shared carve core.
#[pyfunction]
fn carve_untyped_cells(
    py: Python<'_>,
    items: &Bound<'_, PyAny>,
    file_offsets: &Bound<'_, PyAny>,
) -> PyResult<Vec<(Py<PyAny>, Py<PyAny>, Py<PyAny>)>> {
    carve_cells(py, items, file_offsets, 128, "file")
}

/// `unit_reconstruct._carve_buf_pointers` twin: ptr cells.
///
/// 4-byte extents through the shared carve core.
#[pyfunction]
fn carve_buf_pointers(
    py: Python<'_>,
    items: &Bound<'_, PyAny>,
    ptrs: &Bound<'_, PyAny>,
) -> PyResult<Vec<(Py<PyAny>, Py<PyAny>, Py<PyAny>)>> {
    carve_cells(py, items, ptrs, 4, "pointer")
}

/// Shared carve core (identical shape, one extent).
fn carve_cells(
    py: Python<'_>,
    items: &Bound<'_, PyAny>,
    cuts_in: &Bound<'_, PyAny>,
    extent: i64,
    label: &str,
) -> PyResult<Vec<(Py<PyAny>, Py<PyAny>, Py<PyAny>)>> {
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let mut carved: Vec<(Py<PyAny>, Py<PyAny>, Py<PyAny>)> =
        Vec::new();
    for row in items.try_iter()? {
        let parts = unpack_n(&row?, 3)?;
        let (kind, off, size) = (&parts[0], &parts[1], &parts[2]);
        if !(kind.eq("filler")? || kind.eq("bytes")?) {
            carved.push((
                kind.clone().unbind(),
                off.clone().unbind(),
                size.clone().unbind(),
            ));
            continue;
        }
        let mut cuts: Vec<Bound<'_, PyAny>> = Vec::new();
        for base in cuts_in.try_iter()? {
            let base = base?;
            if !op
                .call_method1("mod", (&base, 2,))?
                .eq(0)?
            {
                continue;
            }
            if !off.le(&base)? {
                continue;
            }
            if !op
                .call_method1("add", (&base, extent,))?
                .le(op.call_method1("add", (off, size))?)?
            {
                continue;
            }
            cuts.push(base);
        }
        let cuts: Vec<Bound<'_, PyAny>> = builtins
            .call_method1("sorted", (cuts,))?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        let mut spans: Vec<(Bound<'_, PyAny>, Bound<'_, PyAny>)> =
            Vec::new();
        for base in &cuts {
            spans.push((
                base.clone(),
                op.call_method1("add", (base, extent))?,
            ));
        }
        let mut clash = false;
        for (k, (a, b)) in spans.iter().enumerate() {
            for (a2, b2) in spans.iter().skip(k + 1) {
                if a2.lt(b)? && a.lt(b2)? {
                    clash = true;
                    break;
                }
            }
            if clash {
                break;
            }
        }
        if clash {
            carved.push((
                kind.clone().unbind(),
                off.clone().unbind(),
                size.clone().unbind(),
            ));
            continue;
        }
        let mut cursor = off.clone();
        for (base, end) in &spans {
            if base.gt(&cursor)? {
                carved.push((
                    kind.clone().unbind(),
                    cursor.clone().unbind(),
                    op.call_method1("sub", (base, &cursor))?.unbind(),
                ));
            }
            carved.push((
                label.into_pyobject(py)?.into_any().unbind(),
                base.clone().unbind(),
                op.call_method1("sub", (end, base))?.unbind(),
            ));
            cursor = end.clone();
        }
        if cursor.lt(op.call_method1("add", (off, size))?)? {
            carved.push((
                kind.clone().unbind(),
                cursor.clone().unbind(),
                op.call_method1(
                    "sub",
                    (
                        op.call_method1("add", (off, size))?,
                        &cursor,
                    ),
                )?
                .unbind(),
            ));
        }
    }
    Ok(carved)
}

/// `unit_reconstruct._carve_pointer_cells` twin: ptr cells.
///
/// Layout-cut carve with the parity/extent/gap gates
/// in `_py` order (un-narrowed throughout).
#[pyfunction]
fn carve_pointer_cells(
    py: Python<'_>,
    items: &Bound<'_, PyAny>,
    layouts: &Bound<'_, PyAny>,
) -> PyResult<Vec<(Py<PyAny>, Py<PyAny>, Py<PyAny>)>> {
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let mut carved: Vec<(Py<PyAny>, Py<PyAny>, Py<PyAny>)> =
        Vec::new();
    for row in items.try_iter()? {
        let parts = unpack_n(&row?, 3)?;
        let (kind, off, size) = (&parts[0], &parts[1], &parts[2]);
        if kind.ne("filler")? {
            carved.push((
                kind.clone().unbind(),
                off.clone().unbind(),
                size.clone().unbind(),
            ));
            continue;
        }
        let mut raw: Vec<Bound<'_, PyAny>> = Vec::new();
        for o in layouts.try_iter()? {
            let o = o?;
            if off.le(&o)?
                && o.lt(op.call_method1("add", (off, size))?)?
            {
                raw.push(o);
            }
        }
        let cuts: Vec<Bound<'_, PyAny>> = builtins
            .call_method1("sorted", (raw,))?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        let mut bad = cuts.is_empty();
        if !bad {
            for o in &cuts {
                if op.call_method1("mod", (o, 2,))?.is_truthy()?
                    || op
                        .call_method1("add", (o, 4,))?
                        .gt(op.call_method1("add", (off, size))?)?
                {
                    bad = true;
                    break;
                }
            }
        }
        if !bad {
            for pair in cuts.windows(2) {
                if op
                    .call_method1("sub", (&pair[1], &pair[0],))?
                    .lt(4)?
                {
                    bad = true;
                    break;
                }
            }
        }
        if bad {
            carved.push((
                kind.clone().unbind(),
                off.clone().unbind(),
                size.clone().unbind(),
            ));
            continue;
        }
        let mut cursor = off.clone();
        for target in &cuts {
            if target.gt(&cursor)? {
                carved.push((
                    "filler".into_pyobject(py)?.into_any().unbind(),
                    cursor.clone().unbind(),
                    op.call_method1("sub", (target, &cursor,))?.unbind(),
                ));
            }
            carved.push((
                "pointer".into_pyobject(py)?.into_any().unbind(),
                target.clone().unbind(),
                4i64.into_pyobject(py)?.into_any().unbind(),
            ));
            cursor = op.call_method1("add", (target, 4))?;
        }
        if cursor.lt(op.call_method1("add", (off, size))?)? {
            carved.push((
                "filler".into_pyobject(py)?.into_any().unbind(),
                cursor.clone().unbind(),
                op.call_method1(
                    "sub",
                    (
                        op.call_method1("add", (off, size))?,
                        &cursor,
                    ),
                )?
                .unbind(),
            ));
        }
    }
    Ok(carved)
}

/// `unit_reconstruct.sweep_absolute_vars` twin: aliases.
///
/// Span bodies plus the table-arm gate per position
/// (un-narrowed subscripts throughout).
#[pyfunction]
fn sweep_absolute_vars(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    paragraph: &Bound<'_, PyAny>,
    variables: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    use pyo3::types::PySlice;
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let out = PyDict::new(py);
    for row in ur
        .getattr("_unit_span_bodies")?
        .call1((data, paragraph,))?
        .try_iter()?
    {
        let parts = unpack_n(&row?, 3)?;
        let instructions = &parts[2];
        for pos in 0..instructions.len()? {
            let table = ur
                .getattr("str_table_arm")?
                .call1((instructions, pos as i64))?;
            if table.is_none() {
                continue;
            }
            let (part, _) = unpack2(&table)?;
            let cells = unpack_n(&part, 6)?;
            let (space, ident) = (&cells[1], &cells[2]);
            if space.ne("global")?
                || op
                    .call_method1("contains", (variables, ident,))?
                    .is_truthy()?
                || op
                    .call_method1(
                        "contains",
                        (out.as_any(), ident),
                    )?
                    .is_truthy()?
            {
                continue;
            }
            let first = instructions.get_item(pos as i64)?;
            // NOTE: `first.raw` re-reads per check
            // (exact `_py` touch count).
            let head = first.getattr("raw")?.get_item(
                py.get_type::<PySlice>().call1((
                    py.None(),
                    1,
                    py.None(),
                ))?,
            )?;
            let byte = if head.eq(pyo3::types::PyBytes::new(py, b"\xa0"))? {
                true
            } else {
                let pair = first.getattr("raw")?.get_item(
                    py.get_type::<PySlice>().call1((
                        py.None(),
                        2,
                        py.None(),
                    ))?,
                )?;
                pair.eq(pyo3::types::PyBytes::new(py, b"\x8a\x86"))?
                    || pair.eq(pyo3::types::PyBytes::new(py, b"\x8a\x46"))?
            };
            let (kind, typename, tag) = if byte {
                ("byte", "Byte", "B")
            } else {
                ("word", "Word", "W")
            };
            let name = op.call_method1(
                "add",
                (
                    tag,
                    builtins.call_method1("format", (ident, "04X"))?,
                ),
            )?;
            out.set_item(
                ident,
                (name, kind, typename).into_pyobject(py)?,
            )?;
        }
    }
    Ok(out.into_any().unbind())
}

/// `unit_reconstruct._cell_bounds` twin: loop bounds.
///
/// Immediate pairs plus unowned tuple bounds in
/// `_py` order (exact unpacks, passthrough values).
#[pyfunction]
fn cell_bounds(
    py: Python<'_>,
    cell: &Bound<'_, PyAny>,
) -> PyResult<Vec<Py<PyAny>>> {
    let builtins = py.import("builtins")?;
    let op = py.import("operator")?;
    let raw = cell.call_method1("get", ("immediate",))?;
    let immediate = if raw.is_truthy()? {
        raw
    } else {
        pyo3::types::PyList::empty(py).into_any()
    };
    let owned = pyo3::types::PySet::empty(py)?.into_any();
    let mut vals: Vec<Py<PyAny>> = Vec::new();
    for item in immediate.try_iter()? {
        let (counter, bound) = unpack2(&item?)?;
        owned.call_method1("add", (&counter,))?;
        vals.push(bound.unbind());
    }
    for item in cell
        .call_method1(
            "get",
            ("bounds", pyo3::types::PyList::empty(py)),
        )?
        .try_iter()?
    {
        let item = item?;
        if builtins
            .call_method1(
                "isinstance",
                (&item, py.get_type::<pyo3::types::PyTuple>()),
            )?
            .is_truthy()?
        {
            let (counter, bound) = unpack2(&item)?;
            if op
                .call_method1("contains", (&owned, &counter,))?
                .is_truthy()?
            {
                continue;
            }
            vals.push(bound.unbind());
        } else {
            vals.push(item.unbind());
        }
    }
    Ok(vals)
}

/// `unit_reconstruct._split_interrupt_span_shell` twin.
///
/// Same shell shape plus the `mov ax, seg / mov ds, ax`
/// head drop (exact touch counts throughout).
#[pyfunction]
fn split_interrupt_span_shell(
    py: Python<'_>,
    full: &Bound<'_, PyAny>,
    start: &Bound<'_, PyAny>,
    end: &Bound<'_, PyAny>,
    data_para: &Bound<'_, PyAny>,
) -> PyResult<Option<(String, Py<PyAny>)>> {
    use pyo3::types::{PyBytes, PySlice};
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let full_len = full.len()?;
    let need = op.call_method1(
        "add",
        (
            op.call_method1(
                "add",
                (
                    ur.getattr("_INTERRUPT_SHELL_HEAD")?.len()?,
                    ur.getattr("_INTERRUPT_SHELL_TAIL")?.len()?,
                ),
            )?,
            1,
        ),
    )?;
    if op.call_method1("lt", (full_len, need))?.is_truthy()? {
        return Ok(None);
    }
    let mut texts: Vec<Bound<'_, PyAny>> = Vec::new();
    for ins in full.try_iter()? {
        texts.push(ins?.getattr("text")?);
    }
    let head_len = ur.getattr("_INTERRUPT_SHELL_HEAD")?.len()?;
    if builtins
        .call_method1("tuple", (&texts[..head_len.min(texts.len())],))?
        .ne(ur.getattr("_INTERRUPT_SHELL_HEAD")?)?
    {
        return Ok(None);
    }
    let tail_len = ur.getattr("_INTERRUPT_SHELL_TAIL")?.len()?;
    let from_at = if tail_len == 0 {
        0
    } else {
        texts.len().saturating_sub(tail_len)
    };
    if builtins
        .call_method1("tuple", (&texts[from_at..],))?
        .ne(ur.getattr("_INTERRUPT_SHELL_TAIL")?)?
    {
        return Ok(None);
    }
    if !ur
        .getattr("_contiguous_shell")?
        .call1((full, start, end,))?
        .is_truthy()?
    {
        return Ok(None);
    }
    let neg_tail =
        op.call_method1("neg", (tail_len as i64,))?;
    let mut body = full.get_item(py.get_type::<PySlice>().call1((
        (head_len as i64).into_pyobject(py)?,
        neg_tail,
        py.None(),
    ))?)?;
    if body.len()? >= 3 {
        let load = body.get_item(0)?;
        let loadds = body.get_item(1)?;
        if load.getattr("id")?.eq(ur.getattr("X86_INS_MOV")?)?
            && load
                .getattr("raw")?
                .get_item(py.get_type::<PySlice>().call1((
                    py.None(),
                    1,
                    py.None(),
                ))?)?
                .eq(PyBytes::new(py, b"\xb8"))?
            && load.getattr("raw")?.len()? == 3
            && load.getattr("reloc")?.is_truthy()?
            && builtins
                .getattr("int")?
                .getattr("from_bytes")?
                .call1((
                    load.getattr("raw")?.get_item(
                        py.get_type::<PySlice>().call1((
                            1,
                            3,
                            py.None(),
                        ))?,
                    )?,
                    "little",
                ))?
                .eq(data_para)?
            && loadds.getattr("raw")?.eq(PyBytes::new(py, b"\x8e\xd8"))?
            && !loadds.getattr("reloc")?.is_truthy()?
        {
            body = body.get_item(
                py.get_type::<PySlice>().call1((
                    2,
                    py.None(),
                    py.None(),
                ))?,
            )?;
        }
    }
    Ok(Some(("interrupt".to_string(), body.unbind())))
}

/// `unit_reconstruct._segment_const_symbol` twin: seg word.
///
/// Guard chain plus the data/code symbol pick in
/// `_py` order; the rewrite runs through the real
/// `replace` with exact kwargs.
#[pyfunction]
fn segment_const_symbol(
    py: Python<'_>,
    ins: &Bound<'_, PyAny>,
    paragraph: &Bound<'_, PyAny>,
    data_para: &Bound<'_, PyAny>,
    data_symbol: &Bound<'_, PyAny>,
    code_symbol: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    use pyo3::types::{PyBytes, PySlice};
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    if !ins.getattr("reloc")?.is_truthy()?
        || ins.getattr("id")?.ne(ur.getattr("X86_INS_MOV")?)?
        || ins.getattr("raw")?.len()? != 3
        || ins
            .getattr("raw")?
            .get_item(py.get_type::<PySlice>().call1((
                py.None(),
                1,
                py.None(),
            ))?)?
            .ne(PyBytes::new(py, b"\xB8"))?
    {
        return Ok(None);
    }
    let parts = unpack_n(
        &ins.getattr("op_str")?.call_method1("partition", (",",))?,
        3,
    )?;
    let (dest, comma, src) = (&parts[0], &parts[1], &parts[2]);
    let src = src.call_method0("strip")?;
    if !comma.is_truthy()?
        || op.call_method1("contains", (&src, "[",))?.is_truthy()?
        || op.call_method1("contains", (&src, "]",))?.is_truthy()?
    {
        return Ok(None);
    }
    if !ur
        .getattr("re")?
        .call_method1(
            "fullmatch",
            (r"(0[xX][0-9a-fA-F]+|[0-9]+)", &src),
        )?
        .is_truthy()?
    {
        return Ok(None);
    }
    let value = builtins
        .getattr("int")?
        .getattr("from_bytes")?
        .call1((
            ins.getattr("raw")?.get_item(
                py.get_type::<PySlice>().call1((1, 3, py.None()))?,
            )?,
            "little",
        ))?;
    let symbol = if value.eq(data_para)? && !data_symbol.is_none() {
        data_symbol.clone()
    } else if value.eq(paragraph)? && code_symbol.is_truthy()? {
        code_symbol.clone()
    } else {
        return Ok(None);
    };
    let text = op.call_method1(
        "add",
        (
            op.call_method1(
                "add",
                (
                    builtins.call_method1(
                        "format",
                        (
                            dest.call_method0("strip")?,
                            "",
                        ),
                    )?,
                    ", seg ",
                ),
            )?,
            builtins.call_method1("format", (&symbol, ""))?,
        ),
    )?;
    let kwargs = PyDict::new(py);
    kwargs.set_item("op_str", text)?;
    kwargs.set_item("reloc", false)?;
    Ok(Some(
        ur.getattr("replace")?.call((ins,), Some(&kwargs))?.unbind(),
    ))
}

/// `unit_reconstruct._table_field_text` twin: Write value.
///
/// 9-tuple unpack plus the counter scope dispatch;
/// the adjust folds through `operator` and the tail
/// call keeps `_py` argument order.
#[pyfunction]
fn table_field_text(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    group: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let parts = unpack_n(group, 9)?;
    let (space, ident, adjust, factor, addbase, fd, width, explicit) =
        (&parts[1], &parts[2], &parts[3], &parts[4], &parts[5],
         &parts[6], &parts[7], &parts[8]);
    if explicit.is_truthy()? {
        return Ok(None);
    }
    let mut counter = if space.eq("local")? {
        let entry = ctx
            .getattr("frame_locals")?
            .call_method1("get", (ident,))?;
        if entry.is_none() {
            return Ok(None);
        }
        let kind = entry.get_item(1)?;
        if !(kind.eq("byte")? || kind.eq("word")? || kind.eq("integer")?)
        {
            return Ok(None);
        }
        entry.get_item(0)?
    } else {
        let var =
            ctx.getattr("variables")?.call_method1("get", (ident,))?;
        if var.is_none() {
            return Ok(None);
        }
        let kind = var.get_item(1)?;
        if !(kind.eq("byte")? || kind.eq("word")? || kind.eq("integer")?)
        {
            return Ok(None);
        }
        ur.getattr("_var_text")?.call1((ctx, ident, &var,))?
    };
    if adjust.is_truthy()? {
        counter = if adjust.lt(0)? {
            op.call_method1(
                "add",
                (
                    op.call_method1(
                        "add",
                        (
                            builtins.call_method1(
                                "format",
                                (&counter, ""),
                            )?,
                            " - ",
                        ),
                    )?,
                    builtins.call_method1(
                        "format",
                        (op.call_method1("neg", (adjust,))?, ""),
                    )?,
                ),
            )?
        } else {
            op.call_method1(
                "add",
                (
                    op.call_method1(
                        "add",
                        (
                            builtins.call_method1(
                                "format",
                                (&counter, ""),
                            )?,
                            " + ",
                        ),
                    )?,
                    builtins.call_method1("format", (adjust, ""))?,
                ),
            )?
        };
    }
    let tail = if addbase.is_truthy()? {
        addbase.clone()
    } else {
        0i64.into_pyobject(py)?.into_any()
    };
    Ok(Some(
        ur.getattr("_record_field_ref")?
            .call1((
                ctx,
                &counter,
                factor,
                op.call_method1("add", (fd, &tail))?,
                width,
            ))?
            .unbind(),
    ))
}

/// `unit_reconstruct._run_pool_lines` twin: pool lines.
///
/// The string-var probe short-circuits manually
/// (exact evaluation count); duplicates and
/// unspellable records decline before rendering.
#[pyfunction]
fn run_pool_lines(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
) -> PyResult<Option<Vec<Py<PyAny>>>> {
    let pool = py
        .import("tpdecomp.reconstruct")?
        .getattr("_pool_statement_lines")?;
    let builtins = py.import("builtins")?;
    let op = py.import("operator")?;
    let mut string_var: Option<Bound<'_, PyAny>> = None;
    for row in builtins
        .call_method1(
            "sorted",
            (ctx.getattr("variables")?.call_method0("items")?,),
        )?
        .try_iter()?
    {
        let (off, pair) = unpack2(&row?)?;
        let _ = off;
        let (name, kind) = unpack2(&pair)?;
        if kind.eq("string")?
            && !op
                .call_method1("contains", (&name, "[",))?
                .is_truthy()?
        {
            string_var = Some(
                op.call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (ctx.getattr("prefix")?, ""),
                        )?,
                        builtins.call_method1("format", (&name, ""))?,
                    ),
                )?,
            );
            break;
        }
    }
    let mut texts: Vec<Bound<'_, PyAny>> = Vec::new();
    for off in ctx.getattr("run_order")?.try_iter()? {
        texts.push(
            ctx.getattr("record_text")?.call_method1("get", (off?,))?,
        );
    }
    let mut missing = false;
    for text in &texts {
        if text.is_none() {
            missing = true;
            break;
        }
    }
    if missing {
        return Ok(None);
    }
    if builtins.call_method1("set", (&texts,))?.len()?
        != texts.len()
    {
        return Ok(None);
    }
    let mut lines: Vec<Py<PyAny>> = Vec::new();
    for text in &texts {
        let wrapped = pool.call1((text, string_var.as_ref()))?;
        if wrapped.is_none() {
            return Ok(None);
        }
        for line in wrapped.try_iter()? {
            lines.push(line?.unbind());
        }
    }
    Ok(Some(lines))
}

/// `unit_reconstruct._deep_scaled_index` twin: wide index.
///
/// The disp8 loader wins first; the disp16 form
/// decodes through the real `int.from_bytes` with
/// the shift-count gate.
///
/// NOTE: typed contract - int `pos` (callers pass
/// positions); `scope` passes through un-narrowed.
#[pyfunction]
fn deep_scaled_index(
    py: Python<'_>,
    instructions: &Bound<'_, PyAny>,
    pos: i64,
    scope: &Bound<'_, PyAny>,
) -> PyResult<Option<(Py<PyAny>, Py<PyAny>, Py<PyAny>)>> {
    use pyo3::types::{PyBytes, PySlice};
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let got = ur
        .getattr("_scaled_index")?
        .call1((instructions, pos, scope))?;
    if !got.is_none() {
        let parts = unpack_n(&got, 3)?;
        return Ok(Some((
            parts[0].clone().unbind(),
            parts[1].clone().unbind(),
            parts[2].clone().unbind(),
        )));
    }
    if pos >= instructions.len()? as i64 {
        return Ok(None);
    }
    let first = instructions.get_item(pos)?;
    if first.getattr("reloc")?.is_truthy()?
        || first.getattr("id")?.ne(ur.getattr("X86_INS_MOV")?)?
        || first.getattr("raw")?.len()? != 4
        || first
            .getattr("raw")?
            .get_item(py.get_type::<PySlice>().call1((
                py.None(),
                2,
                py.None(),
            ))?)?
            .ne(PyBytes::new(py, b"\x8b\xbe"))?
    {
        return Ok(None);
    }
    // NOTE: `signed=True` rides kwargs (exact
    // `_py` call shape).
    let kw = PyDict::new(py);
    kw.set_item("signed", true)?;
    let disp: i64 = py
        .import("builtins")?
        .getattr("int")?
        .getattr("from_bytes")?
        .call(
            (
                first.getattr("raw")?.get_item(
                    py.get_type::<PySlice>().call1((
                        2,
                        4,
                        py.None(),
                    ))?,
                )?,
                "little",
            ),
            Some(&kw),
        )?
        .extract()?;
    if disp >= 0 || scope.eq("main")? {
        return Ok(None);
    }
    let mut cursor = pos + 1;
    let mut factor: i64 = 1;
    while cursor < instructions.len()? as i64
        && !instructions.get_item(cursor)?.getattr("reloc")?.is_truthy()?
        && instructions
            .get_item(cursor)?
            .getattr("raw")?
            .eq(PyBytes::new(py, b"\xd1\xe7"))?
    {
        factor *= 2;
        cursor += 1;
    }
    if factor == 1 {
        return Ok(None);
    }
    Ok(Some((
        (scope.clone(), "local", -disp)
            .into_pyobject(py)?
            .into_any()
            .unbind(),
        factor.into_pyobject(py)?.into_any().unbind(),
        cursor.into_pyobject(py)?.into_any().unbind(),
    )))
}

/// `unit_reconstruct.sweep_absolute_tables` twin: aliases.
///
/// Stride-unanimity per base through the span-body
/// and table-arm seams; counts cover through the
/// real `max` (un-narrowed).
#[pyfunction]
fn sweep_absolute_tables(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    paragraph: &Bound<'_, PyAny>,
    limit: &Bound<'_, PyAny>,
    known: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let uses = PyDict::new(py);
    for row in ur
        .getattr("_unit_span_bodies")?
        .call1((data, paragraph,))?
        .try_iter()?
    {
        let parts = unpack_n(&row?, 3)?;
        let instructions = &parts[2];
        for pos in 0..instructions.len()? {
            let table = ur
                .getattr("str_table_arm")?
                .call1((instructions, pos as i64))?;
            if table.is_none() {
                continue;
            }
            let (part, _) = unpack2(&table)?;
            let cells = unpack_n(&part, 6)?;
            let (factor, base) = (&cells[4], &cells[5]);
            if factor.lt(2)?
                || base.ge(limit)?
                || op
                    .call_method1("contains", (known, base,))?
                    .is_truthy()?
            {
                continue;
            }
            if op
                .call_method1("contains", (uses.as_any(), base,))?
                .is_truthy()?
                && uses.as_any().get_item(base)?.ne(factor)?
            {
                uses.set_item(base, py.None())?;
            } else {
                uses.as_any().call_method(
                    "setdefault",
                    (base, factor),
                    None,
                )?;
            }
        }
    }
    let out = PyDict::new(py);
    for row in builtins
        .call_method1("sorted", (uses.call_method0("items")?,))?
        .try_iter()?
    {
        let (base, factor) = unpack2(&row?)?;
        if factor.is_none() {
            continue;
        }
        let count = builtins.call_method1(
            "max",
            (
                1,
                op.call_method1(
                    "floordiv",
                    (
                        op.call_method1("sub", (limit, &base))?,
                        &factor,
                    ),
                )?,
            ),
        )?;
        out.set_item(
            &base,
            (count, factor.clone()).into_pyobject(py)?,
        )?;
    }
    Ok(out.into_any().unbind())
}

/// `unit_reconstruct._record_overlay_bases` twin: overlays.
///
/// Extent precompute plus the sorted record walk
/// with overlap/unanimity/cover gates in `_py`
/// order (un-narrowed throughout).
#[pyfunction]
fn record_overlay_bases(
    py: Python<'_>,
    records: &Bound<'_, PyAny>,
    tables: &Bound<'_, PyAny>,
    items: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let mut table_spans: Vec<(Bound<'_, PyAny>, Bound<'_, PyAny>)> =
        Vec::new();
    for row in tables.call_method0("items")?.try_iter()? {
        let (base, quad) = unpack2(&row?)?;
        let parts = unpack_n(&quad, 4)?;
        table_spans.push((
            base.clone(),
            op.call_method1(
                "add",
                (
                    &base,
                    op.call_method1(
                        "mul",
                        (&parts[0], &parts[1]),
                    )?,
                ),
            )?,
        ));
    }
    let mut record_spans: Vec<(Bound<'_, PyAny>, Bound<'_, PyAny>)> =
        Vec::new();
    for row in records.call_method0("items")?.try_iter()? {
        let (base, triple) = unpack2(&row?)?;
        let parts = unpack_n(&triple, 3)?;
        record_spans.push((
            base.clone(),
            op.call_method1(
                "add",
                (
                    &base,
                    op.call_method1(
                        "mul",
                        (&parts[0], &parts[1]),
                    )?,
                ),
            )?,
        ));
    }
    let overlaid = PyDict::new(py);
    for row in builtins
        .call_method1("sorted", (records.call_method0("items")?,))?
        .try_iter()?
    {
        let (base, triple) = unpack2(&row?)?;
        let parts = unpack_n(&triple, 3)?;
        let (count, stride, fields) =
            (&parts[0], &parts[1], &parts[2]);
        let mut string_bearing = false;
        for field in fields.try_iter()? {
            let got = unpack_n(&field?, 3)?;
            if got[1].eq("string")? {
                string_bearing = true;
                break;
            }
        }
        let span = (
            base.clone(),
            op.call_method1(
                "add",
                (
                    &base,
                    op.call_method1("mul", (count, stride))?,
                ),
            )?,
        );
        let span_any = (span.0.clone(), span.1.clone())
            .into_pyobject(py)?
            .into_any();
        let mut clash = false;
        for (a, b) in &table_spans {
            let other =
                (a.clone(), b.clone()).into_pyobject(py)?.into_any();
            if ur
                .getattr("_spans_overlap")?
                .call1((&span_any, &other,))?
                .is_truthy()?
            {
                clash = true;
                break;
            }
        }
        if clash {
            continue;
        }
        let mut hits: usize = 0;
        for (a, b) in &record_spans {
            let other =
                (a.clone(), b.clone()).into_pyobject(py)?.into_any();
            if ur
                .getattr("_spans_overlap")?
                .call1((&span_any, &other,))?
                .is_truthy()?
            {
                hits += 1;
            }
        }
        if hits != 1 {
            continue;
        }
        let cover = ur
            .getattr("_record_cover")?
            .call1((items, &span.0, &span.1))?;
        if cover.is_none() {
            continue;
        }
        if !string_bearing {
            let mut bad = false;
            for row in cover.try_iter()? {
                let got = unpack_n(&row?, 3)?;
                if !op
                    .call_method1(
                        "contains",
                        (
                            ur.getattr("_WORD_COVER_KINDS")?,
                            &got[0],
                        ),
                    )?
                    .is_truthy()?
                {
                    bad = true;
                    break;
                }
            }
            if bad {
                continue;
            }
        }
        overlaid.set_item(base, cover)?;
    }
    Ok(overlaid.into_any().unbind())
}

/// `unit_reconstruct._carve_buf_arrays` twin: buf cells.
///
/// Extent-filtered carve with re-indexed spans
/// (un-narrowed throughout, like `_py`).
#[pyfunction]
fn carve_buf_arrays(
    py: Python<'_>,
    items: &Bound<'_, PyAny>,
    bufs: &Bound<'_, PyAny>,
) -> PyResult<Vec<(Py<PyAny>, Py<PyAny>, Py<PyAny>)>> {
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let mut carved: Vec<(Py<PyAny>, Py<PyAny>, Py<PyAny>)> =
        Vec::new();
    for row in items.try_iter()? {
        let parts = unpack_n(&row?, 3)?;
        let (kind, off, size) = (&parts[0], &parts[1], &parts[2]);
        if !(kind.eq("filler")? || kind.eq("bytes")?) {
            carved.push((
                kind.clone().unbind(),
                off.clone().unbind(),
                size.clone().unbind(),
            ));
            continue;
        }
        let mut raw: Vec<Bound<'_, PyAny>> = Vec::new();
        for cell in bufs.call_method0("items")?.try_iter()? {
            let (base, extent) = unpack2(&cell?)?;
            if !op.call_method1("mod", (&base, 2,))?.eq(0)? {
                continue;
            }
            if !op.call_method1("mod", (&extent, 2,))?.eq(0)? {
                continue;
            }
            if !op.call_method1("le", (2, &extent,))?.is_truthy()?
                || !extent.le(65520)?
            {
                continue;
            }
            if !off.le(&base)? {
                continue;
            }
            if !op
                .call_method1("add", (&base, &extent,))?
                .le(op.call_method1("add", (off, size))?)?
            {
                continue;
            }
            raw.push(base);
        }
        let cuts: Vec<Bound<'_, PyAny>> = builtins
            .call_method1("sorted", (raw,))?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        let mut spans: Vec<(Bound<'_, PyAny>, Bound<'_, PyAny>)> =
            Vec::new();
        for base in &cuts {
            spans.push((
                base.clone(),
                op.call_method1(
                    "add",
                    (base, bufs.get_item(base)?),
                )?,
            ));
        }
        let mut clash = false;
        for (k, (a, b)) in spans.iter().enumerate() {
            for (a2, b2) in spans.iter().skip(k + 1) {
                if a2.lt(b)? && a.lt(b2)? {
                    clash = true;
                    break;
                }
            }
            if clash {
                break;
            }
        }
        if clash {
            carved.push((
                kind.clone().unbind(),
                off.clone().unbind(),
                size.clone().unbind(),
            ));
            continue;
        }
        let mut cursor = off.clone();
        for (base, end) in &spans {
            if base.gt(&cursor)? {
                carved.push((
                    kind.clone().unbind(),
                    cursor.clone().unbind(),
                    op.call_method1("sub", (base, &cursor,))?.unbind(),
                ));
            }
            carved.push((
                "bytes".into_pyobject(py)?.into_any().unbind(),
                base.clone().unbind(),
                op.call_method1("sub", (end, base))?.unbind(),
            ));
            cursor = end.clone();
        }
        if cursor.lt(op.call_method1("add", (off, size))?)? {
            carved.push((
                kind.clone().unbind(),
                cursor.clone().unbind(),
                op.call_method1(
                    "sub",
                    (
                        op.call_method1("add", (off, size))?,
                        &cursor,
                    ),
                )?
                .unbind(),
            ));
        }
    }
    Ok(carved)
}

/// `unit_reconstruct.fold_straddled_records` twin.
///
/// 0-based layouts straddled by evidenced cells fold
/// to base + stride (exact gates, un-narrowed).
#[pyfunction]
fn fold_straddled_records(
    py: Python<'_>,
    records: &Bound<'_, PyAny>,
    items: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let trim = builtins.call_method1(
        "set",
        (vec!["filler", "bytes", "shbytes"],),
    )?;
    let out = PyDict::new(py);
    for row in records.call_method0("items")?.try_iter()? {
        let (base, layout) = unpack2(&row?)?;
        let parts = unpack_n(&layout, 3)?;
        let (count, stride, fields) =
            (&parts[0], &parts[1], &parts[2]);
        if ur.getattr("_layout_lo")?.call1((&layout,))?.ne(0)?
            || count.le(1)?
            || !stride.is_truthy()?
        {
            out.set_item(&base, &layout)?;
            continue;
        }
        let mut straddled = false;
        for cell in items.try_iter()? {
            let got = unpack_n(&cell?, 3)?;
            let (kind, off, size) = (&got[0], &got[1], &got[2]);
            if off.lt(&base)?
                && base.lt(op.call_method1("add", (off, size))?)?
                && !op
                    .call_method1("contains", (&trim, kind,))?
                    .is_truthy()?
            {
                straddled = true;
                break;
            }
        }
        if !straddled {
            out.set_item(&base, &layout)?;
            continue;
        }
        let actual = op.call_method1("add", (&base, stride))?;
        if op.call_method1("sub", (count, 1))?.le(0)? {
            continue;
        }
        let mut blocked = false;
        for cell in items.try_iter()? {
            let got = unpack_n(&cell?, 3)?;
            let (kind, off, size) = (&got[0], &got[1], &got[2]);
            if off.lt(&actual)?
                && actual.lt(op.call_method1("add", (off, size))?)?
                && !op
                    .call_method1("contains", (&trim, kind,))?
                    .is_truthy()?
            {
                blocked = true;
                break;
            }
        }
        if blocked {
            continue;
        }
        out.set_item(
            &actual,
            ur.getattr("RecordLayout")?.call1((
                op.call_method1("sub", (count, 1))?,
                stride,
                fields,
                1,
            ))?,
        )?;
    }
    Ok(out.into_any().unbind())
}

/// `unit_reconstruct._offset_const_symbol` twin: offset word.
///
/// Prefix-skipped opcode gate plus the numeric-operand
/// checks; the rewrite runs through the real
/// `replace` with exact kwargs.
#[pyfunction]
fn offset_const_symbol(
    py: Python<'_>,
    ins: &Bound<'_, PyAny>,
    code_names: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    if ins.getattr("reloc")?.is_truthy()?
        || ins.getattr("id")?.ne(ur.getattr("X86_INS_MOV")?)?
    {
        return Ok(None);
    }
    let raw = ins.getattr("raw")?;
    let mut pos: i64 = 0;
    let pfx: [u8; 4] = [0x26, 0x2E, 0x36, 0x3E];
    while pos < raw.len()? as i64 {
        let mut is_pfx = false;
        for p in pfx {
            if raw.get_item(pos)?.eq(p)? {
                is_pfx = true;
                break;
            }
        }
        if !is_pfx {
            break;
        }
        pos += 1;
    }
    let first = if pos < raw.len()? as i64 {
        raw.get_item(pos)?
    } else {
        (-1i64).into_pyobject(py)?.into_any()
    };
    if (op.call_method1("le", (0xB0, &first,))?.is_truthy()?
        && first.le(0xB7)?)
        || first.eq(0xC6)?
    {
        return Ok(None);
    }
    let parts = unpack_n(
        &ins.getattr("op_str")?.call_method1("partition", (",",))?,
        3,
    )?;
    let (dest, comma, src) = (&parts[0], &parts[1], &parts[2]);
    let src = src.call_method0("strip")?;
    if !comma.is_truthy()?
        || op.call_method1("contains", (&src, "[",))?.is_truthy()?
        || op.call_method1("contains", (&src, "]",))?.is_truthy()?
    {
        return Ok(None);
    }
    if !ur
        .getattr("re")?
        .call_method1(
            "fullmatch",
            (r"(0[xX][0-9a-fA-F]+|[0-9]+)", &src),
        )?
        .is_truthy()?
    {
        return Ok(None);
    }
    let value = builtins.call_method1("int", (&src, 0))?;
    if value.eq(0)?
        || !op
            .call_method1("contains", (code_names, &value,))?
            .is_truthy()?
    {
        return Ok(None);
    }
    let text = op.call_method1(
        "add",
        (
            op.call_method1(
                "add",
                (
                    builtins.call_method1(
                        "format",
                        (dest.call_method0("strip")?, ""),
                    )?,
                    ", offset ",
                ),
            )?,
            builtins.call_method1(
                "format",
                (code_names.get_item(&value)?, ""),
            )?,
        ),
    )?;
    let kwargs = PyDict::new(py);
    kwargs.set_item("op_str", text)?;
    Ok(Some(
        ur.getattr("replace")?.call((ins,), Some(&kwargs))?.unbind(),
    ))
}

/// `unit_reconstruct._word_table_text` twin: table elem.
///
/// Counter scope dispatch plus the stride-2 layout
/// gate in `_py` order.
#[pyfunction]
fn word_table_text(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    part: &Bound<'_, PyAny>,
) -> PyResult<Option<(Py<PyAny>, Py<PyAny>)>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let cells = unpack_n(part, 6)?;
    let (space, ident, adjust, factor, base) =
        (&cells[1], &cells[2], &cells[3], &cells[4], &cells[5]);
    if factor.ne(2)? || adjust.is_truthy()? {
        return Ok(None);
    }
    let counter = if space.eq("local")? {
        let entry = ctx
            .getattr("frame_locals")?
            .call_method1("get", (ident,))?;
        if entry.is_none() || entry.get_item(1)?.ne("byte")? {
            return Ok(None);
        }
        entry.get_item(0)?
    } else if space.eq("param")? {
        let got =
            ur.getattr("_value_param")?.call1((ctx, ident,))?;
        if got.is_none()
            || builtins
                .call_method1(
                    "str",
                    (got.get_item(1)?.getattr("typename")?,),
                )?
                .call_method0("lower")?
                .ne("byte")?
        {
            return Ok(None);
        }
        got.get_item(0)?
    } else {
        let var =
            ctx.getattr("variables")?.call_method1("get", (ident,))?;
        if var.is_none() || var.get_item(1)?.ne("byte")? {
            return Ok(None);
        }
        if op
            .call_method1(
                "contains",
                (ctx.getattr("local_names")?, ident),
            )?
            .is_truthy()?
        {
            var.get_item(0)?
        } else {
            op.call_method1(
                "add",
                (
                    builtins.call_method1(
                        "format",
                        (ctx.getattr("prefix")?, ""),
                    )?,
                    builtins.call_method1(
                        "format",
                        (var.get_item(0)?, ""),
                    )?,
                ),
            )?
        }
    };
    let layout =
        ctx.getattr("table_layouts")?.call_method1("get", (base,))?;
    let var =
        ctx.getattr("variables")?.call_method1("get", (base,))?;
    if layout.is_none() || layout.get_item(1)?.ne(2)? {
        return Ok(None);
    }
    // NOTE: `layout[2]` reads once for the
    // `not in` pair (exact `_py` touch count).
    let elem = layout.get_item(2)?;
    if !(elem.eq("word")? || elem.eq("integer")?)
        || var.is_none()
        || var.get_item(1)?.ne("table")?
    {
        return Ok(None);
    }
    let name = if op
        .call_method1("contains", (ctx.getattr("local_tables")?, base,))?
        .is_truthy()?
    {
        var.get_item(0)?
    } else {
        op.call_method1(
            "add",
            (
                builtins.call_method1(
                    "format",
                    (ctx.getattr("prefix")?, ""),
                )?,
                builtins.call_method1(
                    "format",
                    (var.get_item(0)?, ""),
                )?,
            ),
        )?
    };
    Ok(Some((
        op.call_method1(
            "add",
            (
                op.call_method1(
                    "add",
                    (
                        builtins.call_method1("format", (&name, ""))?,
                        "[",
                    ),
                )?,
                op.call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (&counter, ""),
                        )?,
                        "]",
                    ),
                )?,
            ),
        )?
        .unbind(),
        layout.get_item(2)?.unbind(),
    )))
}

/// `unit_reconstruct.scrub_var_evidence` twin.
///
/// Uncarvable evidence drops in `_py` order
/// (un-narrowed positions throughout).
#[pyfunction]
#[pyo3(signature = (global_items, evidence, reserved = None))]
fn scrub_var_evidence(
    py: Python<'_>,
    global_items: &Bound<'_, PyAny>,
    evidence: &Bound<'_, PyAny>,
    reserved: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let op = py.import("operator")?;
    let out = PyDict::new(py);
    for row in evidence.call_method0("items")?.try_iter()? {
        let (offset, kind) = unpack2(&row?)?;
        let mut pos: Option<i64> = None;
        for (n, cell) in global_items.try_iter()?.enumerate() {
            let got = unpack_n(&cell?, 3)?;
            let (off, size) = (&got[1], &got[2]);
            if off.le(&offset)?
                && offset.lt(op.call_method1("add", (off, size))?)?
            {
                pos = Some(n as i64);
                break;
            }
        }
        let pos = match pos {
            Some(p) => p,
            None => continue,
        };
        if kind.eq("byte")? {
            if global_items
                .get_item(pos)?
                .get_item(0)?
                .ne("filler")?
            {
                continue;
            }
            if reserved.map(|r| r.is_truthy()).transpose()?.unwrap_or(false)
                && op
                    .call_method1(
                        "contains",
                        (reserved.unwrap(), &offset),
                    )?
                    .is_truthy()?
            {
                continue;
            }
            out.set_item(&offset, &kind)?;
            continue;
        }
        if op.call_method1("mod", (&offset, 2,))?.is_truthy()? {
            continue;
        }
        let cell = global_items.get_item(pos)?.get_item(0)?;
        if !(cell.eq("filler")? || cell.eq("word")? || cell.eq("integer")?)
        {
            continue;
        }
        out.set_item(&offset, &kind)?;
    }
    Ok(out.into_any().unbind())
}

/// `raw[:2]` slice helper (re-sliced per check
/// by the result-idiom twins, like `_py`).
fn raw_head2<'py>(
    py: Python<'py>,
    ins: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    Ok(ins.getattr("raw")?.get_item(
        py.get_type::<pyo3::types::PySlice>().call1((
            py.None(),
            2,
            py.None(),
        ))?,
    )?)
}

/// `unit_reconstruct._word_result_idiom` twin: exit idiom.
///
/// Byte-pattern gates over the tail pair with the
/// anywhere-before store scan (un-narrowed).
#[pyfunction]
fn word_result_idiom(
    py: Python<'_>,
    instructions: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    use pyo3::types::{PyBytes, PySlice};
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    if instructions.len()? < 2 {
        return Ok(false);
    }
    let load = instructions.get_item(-1)?;
    if load.getattr("reloc")?.is_truthy()?
        || load.getattr("id")?.ne(ur.getattr("X86_INS_MOV")?)?
    {
        return Ok(false);
    }
    // NOTE: `raw[:2]` re-slices per check
    // (exact `_py` touch count).
    let disp = if raw_head2(py, &load)?.eq(PyBytes::new(py, b"\x8b\x46"))?
        && load.getattr("raw")?.len()? == 3
    {
        load.getattr("raw")?.get_item(
            py.get_type::<PySlice>().call1((2, 3, py.None()))?,
        )?
    } else if raw_head2(py, &load)?.eq(PyBytes::new(py, b"\x8b\x86"))?
        && load.getattr("raw")?.len()? == 4
    {
        load.getattr("raw")?.get_item(
            py.get_type::<PySlice>().call1((2, 4, py.None()))?,
        )?
    } else {
        return Ok(false);
    };
    let body = instructions.get_item(
        py.get_type::<PySlice>().call1((py.None(), -1, py.None()))?,
    )?;
    for ins in body.try_iter()? {
        let ins = ins?;
        if ins.getattr("reloc")?.is_truthy()?
            || ins.getattr("id")?.ne(ur.getattr("X86_INS_MOV")?)?
        {
            continue;
        }
        if ins
            .getattr("raw")?
            .get_item(py.get_type::<PySlice>().call1((
                py.None(),
                2,
                py.None(),
            ))?)?
            .eq(PyBytes::new(py, b"\x89\x46"))?
            && ins.getattr("raw")?.len()? == 3
            && ins
                .getattr("raw")?
                .get_item(py.get_type::<PySlice>().call1((
                    2,
                    3,
                    py.None(),
                ))?)?
                .eq(&disp)?
        {
            return Ok(true);
        }
        if ins
            .getattr("raw")?
            .get_item(py.get_type::<PySlice>().call1((
                py.None(),
                2,
                py.None(),
            ))?)?
            .eq(PyBytes::new(py, b"\x89\x86"))?
            && ins.getattr("raw")?.len()? == 4
            && ins
                .getattr("raw")?
                .get_item(py.get_type::<PySlice>().call1((
                    2,
                    4,
                    py.None(),
                ))?)?
                .eq(&disp)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `unit_reconstruct._bool_result_idiom` twin: bool exit.
///
/// Same tail shape with the 0/1-kept store scan
/// (un-narrowed, exact subset gate).
#[pyfunction]
fn bool_result_idiom(
    py: Python<'_>,
    instructions: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    use pyo3::types::{PyBytes, PySlice};
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    if instructions.len()? < 3 {
        return Ok(false);
    }
    let load = instructions.get_item(-1)?;
    if load.getattr("reloc")?.is_truthy()?
        || load.getattr("id")?.ne(ur.getattr("X86_INS_MOV")?)?
    {
        return Ok(false);
    }
    // NOTE: `raw[:2]` re-slices per check
    // (exact `_py` touch count).
    let disp = if raw_head2(py, &load)?.eq(PyBytes::new(py, b"\x8a\x46"))?
        && load.getattr("raw")?.len()? == 3
    {
        load.getattr("raw")?.get_item(
            py.get_type::<PySlice>().call1((2, 3, py.None()))?,
        )?
    } else if raw_head2(py, &load)?.eq(PyBytes::new(py, b"\x8a\x86"))?
        && load.getattr("raw")?.len()? == 4
    {
        load.getattr("raw")?.get_item(
            py.get_type::<PySlice>().call1((2, 4, py.None()))?,
        )?
    } else {
        return Ok(false);
    };
    let seen = pyo3::types::PySet::empty(py)?.into_any();
    let mut kept = false;
    let body = instructions.get_item(
        py.get_type::<PySlice>().call1((py.None(), -1, py.None()))?,
    )?;
    for ins in body.try_iter()? {
        let ins = ins?;
        if ins.getattr("reloc")?.is_truthy()?
            || ins.getattr("id")?.ne(ur.getattr("X86_INS_MOV")?)?
        {
            continue;
        }
        // NOTE: `raw[:2]` re-slices per elif
        // (exact `_py` touch count).
        if raw_head2(py, &ins)?.eq(PyBytes::new(py, b"\xc6\x46"))?
            && ins.getattr("raw")?.len()? == 4
            && ins
                .getattr("raw")?
                .get_item(py.get_type::<PySlice>().call1((
                    2,
                    3,
                    py.None(),
                ))?)?
                .eq(&disp)?
        {
            seen.call_method1("add", (ins.getattr("raw")?.get_item(3)?,))?;
        } else if raw_head2(py, &ins)?.eq(PyBytes::new(py, b"\xc6\x86"))?
            && ins.getattr("raw")?.len()? == 5
            && ins
                .getattr("raw")?
                .get_item(py.get_type::<PySlice>().call1((
                    2,
                    4,
                    py.None(),
                ))?)?
                .eq(&disp)?
        {
            seen.call_method1("add", (ins.getattr("raw")?.get_item(4)?,))?;
        } else if raw_head2(py, &ins)?.eq(PyBytes::new(py, b"\x88\x46"))?
            && ins.getattr("raw")?.len()? == 3
            && ins
                .getattr("raw")?
                .get_item(py.get_type::<PySlice>().call1((
                    2,
                    3,
                    py.None(),
                ))?)?
                .eq(&disp)?
        {
            kept = true;
        } else if raw_head2(py, &ins)?.eq(PyBytes::new(py, b"\x88\x86"))?
            && ins.getattr("raw")?.len()? == 4
            && ins
                .getattr("raw")?
                .get_item(py.get_type::<PySlice>().call1((
                    2,
                    4,
                    py.None(),
                ))?)?
                .eq(&disp)?
        {
            kept = true;
        }
    }
    if kept {
        return Ok(true);
    }
    if !seen.is_truthy()? {
        return Ok(false);
    }
    let ones = pyo3::types::PySet::empty(py)?.into_any();
    ones.call_method1("add", (0,))?;
    ones.call_method1("add", (1,))?;
    Ok(seen.le(&ones)?)
}

/// `unit_reconstruct.low_data_unit_source` twin.
///
/// Overlapping variant decls plus the byte image
/// (un-narrowed offsets throughout; `%` through
/// `operator`, joins through `str.join`).
#[pyfunction]
fn low_data_unit_source(
    py: Python<'_>,
    raw: &Bound<'_, PyAny>,
    tables: &Bound<'_, PyAny>,
    unit_name: &Bound<'_, PyAny>,
) -> PyResult<Option<String>> {
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    if !tables.is_truthy()? || !raw.is_truthy()? {
        return Ok(None);
    }
    let mut variants: Vec<(
        Bound<'_, PyAny>,
        Bound<'_, PyAny>,
        Bound<'_, PyAny>,
        Bound<'_, PyAny>,
    )> = Vec::new();
    let used = pyo3::types::PySet::empty(py)?.into_any();
    for row in builtins
        .call_method1("sorted", (tables.call_method0("items")?,))?
        .try_iter()?
    {
        let (base, pair) = unpack2(&row?)?;
        let (count, factor) = unpack2(&pair)?;
        if factor.lt(2)? || count.lt(2)? {
            return Ok(None);
        }
        let offset = op.call_method1(
            "sub",
            (op.call_method1("add", (&base, &factor))?, 2),
        )?;
        let size = op.call_method1(
            "mul",
            (op.call_method1("sub", (&count, 1))?, &factor),
        )?;
        if offset.lt(0)?
            || op
                .call_method1("contains", (&used, &offset,))?
                .is_truthy()?
            || op
                .call_method1("add", (&offset, &size,))?
                .gt(raw.len()?)?
        {
            return Ok(None);
        }
        used.call_method1("add", (&offset,))?;
        variants.push((
            offset.clone(),
            factor,
            op.call_method1("sub", (&count, 1))?,
            op.call_method1(
                "add",
                (
                    "K",
                    builtins.call_method1("format", (op.call_method1("add", (&offset, 2))?, "04X"))?,
                ),
            )?,
        ));
    }
    if variants.is_empty() {
        return Ok(None);
    }
    let mut lines: Vec<Bound<'_, PyAny>> = vec![
        op.call_method1(
            "add",
            (
                op.call_method1(
                    "add",
                    (
                        "unit ",
                        builtins.call_method1(
                            "format",
                            (unit_name, ""),
                        )?,
                    ),
                )?,
                ";",
            ),
        )?,
        "interface".into_pyobject(py)?.into_any(),
        "type".into_pyobject(py)?.into_any(),
        "  TLow = packed record".into_pyobject(py)?.into_any(),
        "    case Integer of".into_pyobject(py)?.into_any(),
        op.call_method1(
            "mod",
            (
                "      0: (Bytes: array[0..%d] of Byte);",
                op.call_method1("sub", (raw.len()?, 1))?,
            ),
        )?,
    ];
    for (number, (offset, factor, count, name)) in
        variants.iter().enumerate()
    {
        let number = number as i64 + 1;
        let pad = if offset.is_truthy()? {
            op.call_method1(
                "add",
                (
                    op.call_method1(
                        "add",
                        (
                            "Pad",
                            op.call_method1(
                                "add",
                                (
                                    builtins.call_method1(
                                        "format",
                                        (offset, "04X"),
                                    )?,
                                    ": array[0..",
                                ),
                            )?,
                        ),
                    )?,
                    op.call_method1(
                        "add",
                        (
                            builtins.call_method1(
                                "format",
                                (
                                    op.call_method1(
                                        "sub",
                                        (offset, 1),
                                    )?,
                                    "",
                                ),
                            )?,
                            "] of Byte; ",
                        ),
                    )?,
                ),
            )?
        } else {
            "".into_pyobject(py)?.into_any()
        };
        lines.push(
            op.call_method1(
                "add",
                (
                    op.call_method1(
                        "add",
                        (
                            "      ",
                            builtins.call_method1(
                                "format",
                                (number, ""),
                            )?,
                        ),
                    )?,
                    op.call_method1(
                        "add",
                        (
                            ": (",
                            op.call_method1(
                                "add",
                                (
                                    pad,
                                    op.call_method1(
                                        "add",
                                        (
                                            builtins.call_method1(
                                                "format",
                                                (name, ""),
                                            )?,
                                            op.call_method1(
                                                "add",
                                                (
                                                    ": array[1..",
                                                    op.call_method1(
                                                        "add",
                                                        (
                                                            builtins.call_method1(
                                                                "format",
                                                                (
                                                                    count,
                                                                    "",
                                                                ),
                                                            )?,
                                                            op.call_method1(
                                                                "add",
                                                                (
                                                                    "] of ",
                                                                    op.call_method1(
                                                                        "add",
                                                                        (
                                                                            "string[",
                                                                            op.call_method1(
                                                                                "add",
                                                                                (
                                                                                    builtins.call_method1(
                                                                                        "format",
                                                                                        (
                                                                                            op.call_method1(
                                                                                                "sub",
                                                                                                (
                                                                                                    factor,
                                                                                                    1,
                                                                                                ),
                                                                                            )?,
                                                                                            "",
                                                                                        ),
                                                                                    )?,
                                                                                    "]);",
                                                                                ),
                                                                            )?,
                                                                        ),
                                                                    )?,
                                                                ),
                                                            )?,
                                                        ),
                                                    )?,
                                                ),
                                            )?,
                                        ),
                                    )?,
                                ),
                            )?,
                        ),
                    )?,
                ),
            )?,
        );
    }
    for tail in ["  end;", "const Low: TLow = (Bytes: ("] {
        lines.push(tail.into_pyobject(py)?.into_any());
    }
    let mut values: Vec<Bound<'_, PyAny>> = Vec::new();
    for byte in raw.try_iter()? {
        values.push(builtins.call_method1("str", (byte?,))?);
    }
    let mut pos: usize = 0;
    while pos < values.len() {
        let suffix = if pos + 16 < values.len() { "," } else { "" };
        let end = (pos + 16).min(values.len());
        lines.push(
            op.call_method1(
                "add",
                (
                    "      ",
                    op.call_method1(
                        "add",
                        (
                            ",".into_pyobject(py)?.call_method1(
                                "join",
                                (&values[pos..end],),
                            )?,
                            suffix,
                        ),
                    )?,
                ),
            )?,
        );
        pos += 16;
    }
    for tail in ["));", "implementation", "end.", ""] {
        lines.push(tail.into_pyobject(py)?.into_any());
    }
    Ok(Some(
        "\n".into_pyobject(py)?
            .call_method1("join", (lines,))?
            .extract()?,
    ))
}

/// Sorted `(key, mapping.get(key))` tuple slice.
fn snap_pairs<'py>(
    py: Python<'py>,
    src: &Bound<'py, PyAny>,
    mapping: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let builtins = py.import("builtins")?;
    let mut rows: Vec<Bound<'py, PyAny>> = Vec::new();
    for key in builtins.call_method1("sorted", (src,))?.try_iter()? {
        let key = key?;
        rows.push(
            (key.clone(), mapping.call_method1("get", (&key,))?)
                .into_pyobject(py)?
                .into_any(),
        );
    }
    builtins.call_method1("tuple", (rows,))
}

/// `unit_reconstruct._span_cache_snapshot` twin: cache key.
///
/// Ref/call sets plus the per-slice lookups in
/// `_py` order (un-narrowed throughout).
#[pyfunction]
fn span_cache_snapshot(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    instructions: &Bound<'_, PyAny>,
    callee_rets: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let refs = pyo3::types::PySet::empty(py)?.into_any();
    let near = pyo3::types::PySet::empty(py)?.into_any();
    let far = pyo3::types::PySet::empty(py)?.into_any();
    for ins in instructions.try_iter()? {
        let ins = ins?;
        for tok in ur
            .getattr("_SPAN_REF_TOKEN")?
            .call_method1("findall", (ins.getattr("op_str")?,))?
            .try_iter()?
        {
            let tok = tok?;
            let head = tok.get_item(
                py.get_type::<pyo3::types::PySlice>().call1((
                    py.None(),
                    2,
                    py.None(),
                ))?,
            )?;
            let value = if head.eq("0x")? || head.eq("0X")? {
                builtins.call_method1("int", (&tok, 16))?
            } else {
                builtins.call_method1("int", (&tok,))?
            };
            refs.call_method1("add", (&value,))?;
            refs.call_method1(
                "add",
                (op.call_method1("add", (&value, 2))?,),
            )?;
        }
        if !ins.getattr("far_call")?.is_none() {
            far.call_method1(
                "add",
                (builtins.call_method1(
                    "tuple",
                    (ins.getattr("far_call")?,),
                )?,),
            )?;
        }
        if ins.getattr("id")?.eq(ur.getattr("X86_INS_CALL")?)?
            && !ur
                .getattr("_has_pfx")?
                .call1((
                    ins.getattr("raw")?,
                    pyo3::types::PyBytes::new(py, b"\xf2"),
                ))?
                .is_truthy()?
            && !ins.getattr("branch_target")?.is_none()
        {
            near.call_method1(
                "add",
                (ins.getattr("branch_target")?,),
            )?;
        }
    }
    let variables = ctx.getattr("variables")?;
    let mut string_rows: Vec<Bound<'_, PyAny>> = Vec::new();
    for row in variables.call_method0("items")?.try_iter()? {
        let (off, entry) = unpack2(&row?)?;
        if entry.get_item(1)?.eq("string")? {
            string_rows.push(
                (off, entry.get_item(0)?)
                    .into_pyobject(py)?
                    .into_any(),
            );
        }
    }
    let strings =
        builtins.call_method1("tuple", (builtins.call_method1(
            "sorted",
            (string_rows,),
        )?,))?;
    let arrays = ctx.getattr("arrays")?;
    let params = ctx.getattr("params")?;
    let results = ctx.getattr("results")?;
    let cross_slots = ctx.getattr("cross_slots")?;
    let cross_results = ctx.getattr("cross_results")?;
    let cross_names = ctx.getattr("cross_names")?;
    let cross_bytes = ctx.getattr("cross_bytes")?;
    let far_arity = ctx.getattr("far_arity")?;
    let far_funcs = ctx.getattr("far_funcs")?;
    let mut cross_byte_rows: Vec<Bound<'_, PyAny>> = Vec::new();
    for key in builtins.call_method1("sorted", (&far,))?.try_iter()? {
        let key = key?;
        let (hi, lo) = unpack2(&key)?;
        cross_byte_rows.push(
            (
                key.clone(),
                cross_bytes.call_method1(
                    "get",
                    (op.call_method1(
                        "or_",
                        (
                            op.call_method1("lshift", (&hi, 16))?,
                            &lo,
                        ),
                    )?,),
                )?,
            )
                .into_pyobject(py)?
                .into_any(),
        );
    }
    let arity_src = if far_arity.is_truthy()? {
        far_arity.clone()
    } else {
        PyDict::new(py).into_any()
    };
    // NOTE: 15 elements exceed the tuple
    // IntoPyObject bound, hence PyTuple::new.
    let out = vec![
        ctx.getattr("prefix")?,
        snap_pairs(py, &refs, &variables)?,
        snap_pairs(py, &refs, &arrays)?,
        strings,
        snap_pairs(py, &near, &params)?,
        snap_pairs(py, &near, &results)?,
        snap_pairs(py, &near, callee_rets)?,
        snap_pairs(py, &far, &cross_slots)?,
        snap_pairs(py, &far, &cross_results)?,
        snap_pairs(py, &far, &cross_names)?,
        builtins.call_method1("tuple", (cross_byte_rows,))?,
        snap_pairs(py, &far, &arity_src)?,
        snap_pairs(py, &far, &far_funcs)?,
        builtins.call_method1(
            "tuple",
            (builtins.call_method1(
                "sorted",
                (op.call_method1(
                    "and_",
                    (ctx.getattr("local_names")?, &refs),
                )?,),
            )?,),
        )?,
        builtins.call_method1(
            "tuple",
            (builtins.call_method1(
                "sorted",
                (op.call_method1(
                    "and_",
                    (ctx.getattr("local_tables")?, &refs),
                )?,),
            )?,),
        )?,
    ];
    Ok(pyo3::types::PyTuple::new(py, out)?.into_any().unbind())
}

/// `unit_reconstruct._ptr_table_field` twin: ptable field.
///
/// 7-slice unpack plus the layout/field gates with
/// the string fast path (un-narrowed throughout).
#[pyfunction]
fn ptr_table_field(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    part: &Bound<'_, PyAny>,
) -> PyResult<Option<(Py<PyAny>, Py<PyAny>, Py<PyAny>)>> {
    use pyo3::types::PySlice;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    if part.len()? < 7 {
        return Ok(None);
    }
    let cells = unpack_n(
        &part.get_item(py.get_type::<PySlice>().call1((
            py.None(),
            7,
            py.None(),
        ))?)?,
        7,
    )?;
    let (space, ident, adjust, factor, base, field) =
        (&cells[1], &cells[2], &cells[3], &cells[4], &cells[5],
         &cells[6]);
    let mut counter = if space.eq("local")? {
        let entry = ctx
            .getattr("frame_locals")?
            .call_method1("get", (ident,))?;
        if entry.is_none() {
            return Ok(None);
        }
        let kind = entry.get_item(1)?;
        if !(kind.eq("byte")? || kind.eq("word")? || kind.eq("integer")?)
        {
            return Ok(None);
        }
        entry.get_item(0)?
    } else {
        let var =
            ctx.getattr("variables")?.call_method1("get", (ident,))?;
        if var.is_none() {
            return Ok(None);
        }
        let kind = var.get_item(1)?;
        if !(kind.eq("byte")? || kind.eq("word")? || kind.eq("integer")?)
        {
            return Ok(None);
        }
        py.import("tpdecomp.unit_reconstruct")?
            .getattr("_var_text")?
            .call1((ctx, ident, &var,))?
    };
    if adjust.is_truthy()? {
        counter = if adjust.lt(0)? {
            op.call_method1(
                "add",
                (
                    op.call_method1(
                        "add",
                        (
                            builtins.call_method1(
                                "format",
                                (&counter, ""),
                            )?,
                            " - ",
                        ),
                    )?,
                    builtins.call_method1(
                        "format",
                        (op.call_method1("neg", (adjust,))?, ""),
                    )?,
                ),
            )?
        } else {
            op.call_method1(
                "add",
                (
                    op.call_method1(
                        "add",
                        (
                            builtins.call_method1(
                                "format",
                                (&counter, ""),
                            )?,
                            " + ",
                        ),
                    )?,
                    builtins.call_method1("format", (adjust, ""))?,
                ),
            )?
        };
    }
    let layout =
        ctx.getattr("table_layouts")?.call_method1("get", (base,))?;
    let var =
        ctx.getattr("variables")?.call_method1("get", (base,))?;
    if layout.is_none()
        || var.is_none()
        || var.get_item(1)?.ne("table")?
        || layout.get_item(1)?.ne(factor)?
        || layout.get_item(2)?.ne("pointer")?
    {
        return Ok(None);
    }
    let count = layout.get_item(0)?;
    let stride = layout.get_item(1)?;
    if field.lt(0)?
        || field.ge(op.call_method1("mul", (&count, &stride))?)?
    {
        return Ok(None);
    }
    let mut fields: Option<Bound<'_, PyAny>> = None;
    for probe in builtins
        .call_method1(
            "range",
            (
                base,
                op.call_method1(
                    "add",
                    (
                        base,
                        op.call_method1("mul", (&count, &stride))?,
                    ),
                )?,
                &stride,
            ),
        )?
        .try_iter()?
    {
        let got = ctx
            .getattr("pointer_layouts")?
            .call_method1("get", (probe?,))?;
        if !got.is_none() {
            fields = Some(got);
            break;
        }
    }
    let fields = match fields {
        Some(f) => f,
        None => return Ok(None),
    };
    if !op
        .call_method1("contains", (&fields, field,))?
        .is_truthy()?
    {
        return Ok(None);
    }
    let (kind, capacity) = unpack2(&fields.get_item(field)?)?;
    let name = if op
        .call_method1("contains", (ctx.getattr("local_tables")?, base,))?
        .is_truthy()?
    {
        var.get_item(0)?
    } else {
        op.call_method1(
            "add",
            (
                builtins.call_method1(
                    "format",
                    (ctx.getattr("prefix")?, ""),
                )?,
                builtins.call_method1(
                    "format",
                    (var.get_item(0)?, ""),
                )?,
            ),
        )?
    };
    let element = op.call_method1(
        "add",
        (
            op.call_method1(
                "add",
                (
                    builtins.call_method1("format", (&name, ""))?,
                    "[",
                ),
            )?,
            op.call_method1(
                "add",
                (
                    builtins.call_method1("format", (&counter, ""))?,
                    "]",
                ),
            )?,
        ),
    )?;
    if field.eq(0)?
        && builtins.call_method1("set", (&fields,))?.eq(
            builtins.call_method1("set", ((0,),))?,
        )?
        && kind.eq("string")?
    {
        return Ok(Some((
            op.call_method1("add", (&element, "^"))?.unbind(),
            kind.unbind(),
            capacity.unbind(),
        )));
    }
    Ok(Some((
        op.call_method1(
            "add",
            (
                op.call_method1("add", (&element, "^.F"))?,
                builtins.call_method1("format", (field, "04X"))?,
            ),
        )?
        .unbind(),
        kind.unbind(),
        capacity.unbind(),
    )))
}

/// `unit_reconstruct._var_word_slot_unsigned` twin.
///
/// xor-fed LES walk with the clobber/call/ret gates
/// in `_py` order (un-narrowed offsets throughout).
#[pyfunction]
fn var_word_slot_unsigned(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    slot_off: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let builtins = py.import("builtins")?;
    for (i, ins) in body.try_iter()?.enumerate() {
        let ins = ins?;
        if ins.getattr("text")?.ne("xor dx, dx")? || i == 0 {
            continue;
        }
        let load = ur
            .getattr("_ES_WORD_LOAD_RE")?
            .call_method1(
                "match",
                (body.get_item((i - 1) as i64)?.getattr("text")?,),
            )?;
        if load.is_none() {
            continue;
        }
        let reg = load.call_method1("group", (1,))?;
        let mut back = i as i64 - 2;
        while back >= 0 {
            // NOTE: `prev.id` re-reads per `==`
            // (exact `_py` touch count).
            let prev = body.get_item(back)?;
            if (prev.getattr("id")?.eq(ur.getattr("X86_INS_CALL")?)?
                && !ur
                    .getattr("_has_pfx")?
                    .call1((
                        prev.getattr("raw")?,
                        pyo3::types::PyBytes::new(py, b"\xf2"),
                    ))?
                    .is_truthy()?)
                || prev.getattr("id")?.eq(ur.getattr("X86_INS_LCALL")?)?
                || (prev.getattr("id")?.eq(ur.getattr("X86_INS_RET")?)?
                    && !ur
                        .getattr("_has_pfx")?
                        .call1((
                            prev.getattr("raw")?,
                            pyo3::types::PyBytes::new(py, b"\xf2\xf3"),
                        ))?
                        .is_truthy()?)
                || (prev
                    .getattr("id")?
                    .eq(ur.getattr("X86_INS_RETF")?)?
                    && !ur
                        .getattr("_has_pfx")?
                        .call1((
                            prev.getattr("raw")?,
                            pyo3::types::PyBytes::new(py, b"\xf2"),
                        ))?
                        .is_truthy()?)
                || prev.getattr("id")?.eq(ur.getattr("X86_INS_IRET")?)?
            {
                break;
            }
            if prev.getattr("id")?.eq(ur.getattr("X86_INS_LES")?)? {
                let want = op_call_add3(
                    py,
                    "les ",
                    &builtins.call_method1("format", (&reg, ""))?,
                    ",",
                )?;
                if !prev
                    .getattr("text")?
                    .call_method1("startswith", (&want,))?
                    .is_truthy()?
                {
                    back -= 1;
                    continue;
                }
                let found = ur
                    .getattr("_LES_BP_RE")?
                    .call_method1(
                        "match",
                        (prev.getattr("text")?,),
                    )?;
                if !found.is_none()
                    && builtins
                        .call_method1(
                            "int",
                            (found.call_method1("group", (2,))?, 0),
                        )?
                        .eq(slot_off)?
                {
                    return Ok(true);
                }
                break;
            }
            // NOTE: `in (...)` reads `prev.id`
            // per member, then `reg` per member.
            let arith = prev.getattr("id")?.eq(ur.getattr("X86_INS_MUL")?)?
                || prev.getattr("id")?.eq(ur.getattr("X86_INS_DIV")?)?
                || prev.getattr("id")?.eq(ur.getattr("X86_INS_IMUL")?)?
                || prev.getattr("id")?.eq(ur.getattr("X86_INS_IDIV")?)?;
            if arith && (reg.eq("ax")? || reg.eq("dx")?) {
                break;
            }
            let wrote = ur
                .getattr("_REG_WRITE_RE")?
                .call_method1("match", (prev.getattr("text")?,))?;
            if !wrote.is_none()
                && wrote.call_method1("group", (2,))?.eq(&reg)?
            {
                break;
            }
            back -= 1;
        }
    }
    Ok(false)
}

/// Three-way concat helper (`a + b + c`, left-assoc).
fn op_call_add3<'py>(
    py: Python<'py>,
    a: &str,
    b: &Bound<'py, PyAny>,
    c: &str,
) -> PyResult<Bound<'py, PyAny>> {
    let op = py.import("operator")?;
    Ok(op.call_method1(
        "add",
        (op.call_method1("add", (a, b))?, c),
    )?)
}

/// `unit_reconstruct.pointer_type_decl` twin.
///
/// Capacity-gated record tiling with filler gaps
/// (bare asserts carry no message, like `_py`).
#[pyfunction]
fn pointer_type_decl(
    py: Python<'_>,
    offset: &Bound<'_, PyAny>,
    fields: &Bound<'_, PyAny>,
) -> PyResult<Option<(Py<PyAny>, Py<PyAny>)>> {
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    if !fields.is_truthy()? {
        return Ok(None);
    }
    for row in fields.call_method0("values")?.try_iter()? {
        let (kind, capacity) = unpack2(&row?)?;
        if kind.eq("string")? && capacity.is_none() {
            return Ok(None);
        }
        if !(kind.eq("string")? || kind.eq("byte")?) {
            return Ok(None);
        }
    }
    if builtins.call_method1("set", (fields,))?.eq(
        builtins.call_method1("set", ((0,),))?,
    )? && fields
        .get_item(0)?
        .get_item(0)?
        .eq("string")?
    {
        let capacity = fields.get_item(0)?.get_item(1)?;
        if capacity.is_none() {
            return Err(pyo3::exceptions::PyAssertionError::new_err(""));
        }
        let name = op.call_method1(
            "add",
            (
                "T",
                builtins.call_method1("format", (offset, "04X"))?,
            ),
        )?;
        let line = op.call_method1(
            "add",
            (
                op.call_method1(
                    "add",
                    (
                        "  ",
                        builtins.call_method1("format", (&name, ""))?,
                    ),
                )?,
                op.call_method1(
                    "add",
                    (
                        " = string[",
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (&capacity, ""),
                                )?,
                                "];",
                            ),
                        )?,
                    ),
                )?,
            ),
        )?;
        return Ok(Some((
            name.unbind(),
            builtins.call_method1("list", ((line,),))?.unbind(),
        )));
    }
    let mut sized: Vec<Bound<'_, PyAny>> = Vec::new();
    for row in fields.call_method0("items")?.try_iter()? {
        let (field, pair) = unpack2(&row?)?;
        let (kind, capacity) = unpack2(&pair)?;
        if kind.eq("string")? {
            if capacity.is_none() {
                return Err(
                    pyo3::exceptions::PyAssertionError::new_err(""),
                );
            }
            sized.push(
                (
                    field.clone(),
                    op.call_method1("add", (&capacity, 1))?,
                    op.call_method1(
                        "add",
                        (
                            op.call_method1(
                                "add",
                                (
                                    "F",
                                    op.call_method1(
                                        "add",
                                        (
                                            builtins.call_method1(
                                                "format",
                                                (&field, "04X"),
                                            )?,
                                            ": string[",
                                        ),
                                    )?,
                                ),
                            )?,
                            op.call_method1(
                                "add",
                                (
                                    builtins.call_method1(
                                        "format",
                                        (&capacity, ""),
                                    )?,
                                    "];",
                                ),
                            )?,
                        ),
                    )?,
                )
                    .into_pyobject(py)?
                    .into_any(),
            );
        } else {
            sized.push(
                (
                    field.clone(),
                    1i64.into_pyobject(py)?.into_any(),
                    op.call_method1(
                        "add",
                        (
                            op.call_method1(
                                "add",
                                (
                                    "F",
                                    builtins.call_method1(
                                        "format",
                                        (&field, "04X"),
                                    )?,
                                ),
                            )?,
                            ": Byte;",
                        ),
                    )?,
                )
                    .into_pyobject(py)?
                    .into_any(),
            );
        }
    }
    let sized_list =
        builtins.call_method1("list", (sized,))?;
    sized_list.call_method0("sort")?;
    let mut extent = 0i64.into_pyobject(py)?.into_any();
    for row in sized_list.try_iter()? {
        let got = unpack_n(&row?, 3)?;
        let (field, size) = (&got[0], &got[1]);
        extent = builtins.call_method1(
            "max",
            (
                &extent,
                op.call_method1("add", (field, size))?,
            ),
        )?;
    }
    let _ = &extent;
    let mut lines: Vec<Bound<'_, PyAny>> = vec![op.call_method1(
        "add",
        (
            "  T",
            op.call_method1(
                "add",
                (
                    builtins.call_method1("format", (offset, "04X"))?,
                    " = record",
                ),
            )?,
        ),
    )?];
    let mut cursor = 0i64.into_pyobject(py)?.into_any();
    for row in sized_list.try_iter()? {
        let got = unpack_n(&row?, 3)?;
        let (field, size, decl) = (&got[0], &got[1], &got[2]);
        if field.lt(&cursor)? {
            return Ok(None);
        }
        if field.gt(&cursor)? {
            let gap = op.call_method1("sub", (field, &cursor))?;
            if gap.eq(1)? {
                lines.push(
                    op.call_method1(
                        "add",
                        (
                            "    F",
                            op.call_method1(
                                "add",
                                (
                                    builtins.call_method1(
                                        "format",
                                        (&cursor, "04X"),
                                    )?,
                                    ": Byte;",
                                ),
                            )?,
                        ),
                    )?,
                );
            } else {
                lines.push(
                    op.call_method1(
                        "add",
                        (
                            "    F",
                            op.call_method1(
                                "add",
                                (
                                    builtins.call_method1(
                                        "format",
                                        (&cursor, "04X"),
                                    )?,
                                    op.call_method1(
                                        "add",
                                        (
                                            ": ",
                                            op.call_method1(
                                                "add",
                                                (
                                                    "array[0..",
                                                    op.call_method1(
                                                        "add",
                                                        (
                                                            builtins.call_method1(
                                                                "format",
                                                                (
                                                                    op.call_method1(
                                                                        "sub",
                                                                        (
                                                                            &gap,
                                                                            1,
                                                                        ),
                                                                    )?,
                                                                    "",
                                                                ),
                                                            )?,
                                                            "] of Byte;",
                                                        ),
                                                    )?,
                                                ),
                                            )?,
                                        ),
                                    )?,
                                ),
                            )?,
                        ),
                    )?,
                );
            }
        }
        lines.push(
            op.call_method1(
                "add",
                ("    ", builtins.call_method1("format", (decl, ""))?),
            )?,
        );
        cursor = op.call_method1("add", (field, size))?;
    }
    lines.push("  end;".into_pyobject(py)?.into_any());
    Ok(Some((
        op.call_method1(
            "add",
            (
                "T",
                builtins.call_method1("format", (offset, "04X"))?,
            ),
        )?
        .unbind(),
        builtins.call_method1("list", (lines,))?.unbind(),
    )))
}

/// `unit_reconstruct._carve_frame_arrays` twin.
///
/// Pad cells hosting folded arrays split in place
/// (un-narrowed depths throughout; the descending
/// order keeps `_py` stability exactly).
#[pyfunction]
fn carve_frame_arrays(
    py: Python<'_>,
    decls: &Bound<'_, PyAny>,
    locals_map: &Bound<'_, PyAny>,
    arrays: &Bound<'_, PyAny>,
) -> PyResult<()> {
    use pyo3::types::PyList;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    if !arrays.is_truthy()? {
        return Ok(());
    }
    // NOTE: descending-folded order via decorate /
    // undecorate (index tiebreak reproduces the
    // key-lambda stability exactly); each row
    // unpacks once, like `_py`.
    let mut parts: Vec<(
        Bound<'_, PyAny>,
        Bound<'_, PyAny>,
        Bound<'_, PyAny>,
    )> = Vec::new();
    let mut decor: Vec<Bound<'_, PyAny>> = Vec::new();
    for (n, row) in
        arrays.call_method0("items")?.try_iter()?.enumerate()
    {
        let (pair, bound) = unpack2(&row?)?;
        let (folded, stride) = unpack2(&pair)?;
        decor.push(
            (
                op.call_method1("neg", (&folded,))?,
                (n as i64).into_pyobject(py)?,
            )
                .into_pyobject(py)?
                .into_any(),
        );
        parts.push((folded, stride, bound));
    }
    let mut order: Vec<usize> = Vec::new();
    for row in builtins.call_method1("sorted", (decor,))?.try_iter()? {
        order.push(row?.get_item(1)?.extract::<usize>()?);
    }
    for n in order {
        let (folded, stride, bound) = parts[n].clone();
        let mut cursor = 1i64.into_pyobject(py)?.into_any();
        let decl_list: Vec<Bound<'_, PyAny>> =
            decls.try_iter()?.collect::<PyResult<_>>()?;
        for (k, decl) in decl_list.iter().enumerate() {
            let (name, _typename, size) = unpack3(decl)?;
            let end = op.call_method1(
                "sub",
                (op.call_method1("add", (&cursor, &size))?, 1),
            )?;
            cursor = op.call_method1("add", (&end, 1))?;
            if !name
                .call_method1("startswith", ("Pad",))?
                .is_truthy()?
            {
                continue;
            }
            let delta = op.call_method1("sub", (&folded, &end))?;
            if delta.lt(0)?
                || op
                    .call_method1("mod", (&delta, &stride,))?
                    .is_truthy()?
            {
                continue;
            }
            let lo =
                op.call_method1("floordiv", (&delta, &stride))?;
            if lo.ne(0)? && lo.ne(1)? {
                continue;
            }
            let count = op.call_method1("sub", (&bound, &lo))?;
            if count.lt(1)? {
                continue;
            }
            let asize = op.call_method1("mul", (&count, &stride))?;
            if asize.gt(&size)?
                || op
                    .call_method1("mod", (&asize, 2,))?
                    .is_truthy()?
                || op
                    .call_method1("mod", (&end, 2,))?
                    .is_truthy()?
            {
                continue;
            }
            let prefix = op.call_method1("sub", (&size, &asize))?;
            let mut replacement: Vec<Bound<'_, PyAny>> = Vec::new();
            if prefix.is_truthy()? {
                replacement.push(
                    (
                        name.clone(),
                        op.call_method1(
                            "add",
                            (
                                "array[0..",
                                op.call_method1(
                                    "add",
                                    (
                                        builtins.call_method1(
                                            "format",
                                            (
                                                op.call_method1(
                                                    "sub",
                                                    (&prefix, 1),
                                                )?,
                                                "",
                                            ),
                                        )?,
                                        "] of Byte",
                                    ),
                                )?,
                            ),
                        )?,
                        prefix.clone(),
                    )
                        .into_pyobject(py)?
                        .into_any(),
                );
            }
            let lo_num = lo.clone();
            let arr_name = op.call_method1(
                "add",
                (
                    "L",
                    builtins.call_method1("format", (&end, "X"))?,
                ),
            )?;
            replacement.push(
                (
                    arr_name.clone(),
                    op.call_method1(
                        "add",
                        (
                            op.call_method1(
                                "add",
                                (
                                    "array[",
                                    builtins.call_method1(
                                        "format",
                                        (&lo_num, ""),
                                    )?,
                                ),
                            )?,
                            op.call_method1(
                                "add",
                                (
                                    "..",
                                    op.call_method1(
                                        "add",
                                        (
                                            builtins.call_method1(
                                                "format",
                                                (
                                                    op.call_method1(
                                                        "sub",
                                                        (
                                                            op.call_method1(
                                                                "add",
                                                                (
                                                                    &lo_num,
                                                                    &count,
                                                                ),
                                                            )?,
                                                            1,
                                                        ),
                                                    )?,
                                                    "",
                                                ),
                                            )?,
                                            op.call_method1(
                                                "add",
                                                (
                                                    "] of string[",
                                                    op.call_method1(
                                                        "add",
                                                        (
                                                            builtins.call_method1(
                                                                "format",
                                                                (
                                                                    op.call_method1(
                                                                        "sub",
                                                                        (
                                                                            &stride,
                                                                            1,
                                                                        ),
                                                                    )?,
                                                                    "",
                                                                ),
                                                            )?,
                                                            "]",
                                                        ),
                                                    )?,
                                                ),
                                            )?,
                                        ),
                                    )?,
                                ),
                            )?,
                        ),
                    )?,
                    asize.clone(),
                )
                    .into_pyobject(py)?
                    .into_any(),
            );
            decls.set_item(
                py.get_type::<pyo3::types::PySlice>().call1((
                    (k as i64).into_pyobject(py)?,
                    ((k + 1) as i64).into_pyobject(py)?,
                    py.None(),
                ))?,
                PyList::new(py, replacement)?,
            )?;
            locals_map.set_item(
                &end,
                (
                    arr_name,
                    op.call_method1(
                        "add",
                        (
                            "array:",
                            op.call_method1(
                                "add",
                                (
                                    builtins.call_method1(
                                        "format",
                                        (&folded, ""),
                                    )?,
                                    op.call_method1(
                                        "add",
                                        (
                                            ":",
                                            op.call_method1(
                                                "add",
                                                (
                                                    builtins.call_method1(
                                                        "format",
                                                        (
                                                            &stride,
                                                            "",
                                                        ),
                                                    )?,
                                                    op.call_method1(
                                                        "add",
                                                        (
                                                            ":",
                                                            builtins.call_method1(
                                                                "format",
                                                                (
                                                                    &lo_num,
                                                                    "",
                                                                ),
                                                            )?,
                                                        ),
                                                    )?,
                                                ),
                                            )?,
                                        ),
                                    )?,
                                ),
                            )?,
                        ),
                    )?,
                )
                    .into_pyobject(py)?,
            )?;
            break;
        }
    }
    Ok(())
}

/// Unpack one 3-sequence exactly (3.14 messages).
fn unpack3<'py>(
    row: &Bound<'py, PyAny>,
) -> PyResult<(Bound<'py, PyAny>, Bound<'py, PyAny>, Bound<'py, PyAny>)> {
    let mut it = unpack_n(row, 3)?.into_iter();
    Ok((
        it.next().unwrap(),
        it.next().unwrap(),
        it.next().unwrap(),
    ))
}

/// Inline `size_of(o)` for the string carve
/// (re-reads `caps[o]` per call, like `_py`).
fn string_cap_extent<'py>(
    py: Python<'py>,
    caps: &Bound<'py, PyAny>,
    o: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let cap = caps.get_item(o)?;
    if cap.eq(0xFF)? {
        Ok(256i64.into_pyobject(py)?.into_any())
    } else {
        Ok(py
            .import("operator")?
            .call_method1("add", (caps.get_item(o)?, 1))?)
    }
}

/// `unit_reconstruct._carve_string_cells` twin.
///
/// Capacity-evidenced string carve with the shrink
/// arm and the pairwise gap check (un-narrowed).
#[pyfunction]
fn carve_string_cells(
    py: Python<'_>,
    items: &Bound<'_, PyAny>,
    caps: &Bound<'_, PyAny>,
) -> PyResult<Vec<(Py<PyAny>, Py<PyAny>, Py<PyAny>)>> {
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let mut carved: Vec<(Py<PyAny>, Py<PyAny>, Py<PyAny>)> =
        Vec::new();
    for row in items.try_iter()? {
        let parts = unpack_n(&row?, 3)?;
        let (kind, off, size) = (&parts[0], &parts[1], &parts[2]);
        if kind.eq("string")? {
            let capacity = caps.call_method1("get", (off,))?;
            if size.eq(256)?
                && !capacity.is_none()
                && capacity.ne(0xFF)?
            {
                let extent =
                    op.call_method1("add", (&capacity, 1))?;
                carved.push((
                    kind.clone().unbind(),
                    off.clone().unbind(),
                    extent.clone().unbind(),
                ));
                if extent.lt(size)? {
                    carved.push((
                        "filler"
                            .into_pyobject(py)?
                            .into_any()
                            .unbind(),
                        op.call_method1("add", (off, &extent,))?.unbind(),
                        op.call_method1("sub", (size, &extent,))?.unbind(),
                    ));
                }
                continue;
            }
            carved.push((
                kind.clone().unbind(),
                off.clone().unbind(),
                size.clone().unbind(),
            ));
            continue;
        }
        if !(kind.eq("filler")? || kind.eq("bytes")?) {
            carved.push((
                kind.clone().unbind(),
                off.clone().unbind(),
                size.clone().unbind(),
            ));
            continue;
        }
        let mut raw: Vec<Bound<'_, PyAny>> = Vec::new();
        for o in caps.try_iter()? {
            let o = o?;
            if off.le(&o)?
                && o.lt(op.call_method1("add", (off, size))?)?
                && !op.call_method1("mod", (&o, 2,))?.is_truthy()?
            {
                raw.push(o);
            }
        }
        let cuts: Vec<Bound<'_, PyAny>> = builtins
            .call_method1("sorted", (raw,))?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        let mut bad = false;
        for o in &cuts {
            if op
                .call_method1("add", (o, string_cap_extent(py, caps, o)?))?
                .gt(op.call_method1("add", (off, size))?)?
            {
                bad = true;
                break;
            }
        }
        if !bad {
            for pair in cuts.windows(2) {
                if pair[1].lt(op.call_method1(
                    "add",
                    (
                        &pair[0],
                        string_cap_extent(py, caps, &pair[0])?,
                    ),
                )?)?
                {
                    bad = true;
                    break;
                }
            }
        }
        if bad {
            carved.push((
                kind.clone().unbind(),
                off.clone().unbind(),
                size.clone().unbind(),
            ));
            continue;
        }
        let mut cursor = off.clone();
        for target in &cuts {
            if target.gt(&cursor)? {
                carved.push((
                    kind.clone().unbind(),
                    cursor.clone().unbind(),
                    op.call_method1("sub", (target, &cursor,))?.unbind(),
                ));
            }
            let extent = string_cap_extent(py, caps, target)?;
            carved.push((
                "string".into_pyobject(py)?.into_any().unbind(),
                target.clone().unbind(),
                extent.clone().unbind(),
            ));
            cursor = op.call_method1("add", (target, &extent,))?;
        }
        if cursor.lt(op.call_method1("add", (off, size))?)? {
            carved.push((
                kind.clone().unbind(),
                cursor.clone().unbind(),
                op.call_method1(
                    "sub",
                    (
                        op.call_method1("add", (off, size))?,
                        &cursor,
                    ),
                )?
                .unbind(),
            ));
        }
    }
    Ok(carved)
}

/// `unit_reconstruct._table_source_text` twin: source elem.
///
/// Counter scope dispatch plus the folded/direct
/// record scan and the table fallback (un-narrowed).
#[pyfunction]
#[pyo3(signature = (ctx, part, capacity = None))]
fn table_source_text(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    part: &Bound<'_, PyAny>,
    capacity: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<Py<PyAny>>> {
    let ur = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let cells = unpack_n(part, 6)?;
    let (space, ident, adjust, factor, base) =
        (&cells[1], &cells[2], &cells[3], &cells[4], &cells[5]);
    let mut counter = if space.eq("local")? {
        let entry = ctx
            .getattr("frame_locals")?
            .call_method1("get", (ident,))?;
        if entry.is_none() {
            return Ok(None);
        }
        let kind = entry.get_item(1)?;
        if !(kind.eq("byte")? || kind.eq("word")? || kind.eq("integer")?)
        {
            return Ok(None);
        }
        entry.get_item(0)?
    } else {
        let var =
            ctx.getattr("variables")?.call_method1("get", (ident,))?;
        if var.is_none() {
            return Ok(None);
        }
        let kind = var.get_item(1)?;
        if !(kind.eq("byte")? || kind.eq("word")? || kind.eq("integer")?)
        {
            return Ok(None);
        }
        if op
            .call_method1(
                "contains",
                (ctx.getattr("local_names")?, ident),
            )?
            .is_truthy()?
        {
            var.get_item(0)?
        } else {
            op.call_method1(
                "add",
                (
                    builtins.call_method1(
                        "format",
                        (ctx.getattr("prefix")?, ""),
                    )?,
                    builtins.call_method1(
                        "format",
                        (var.get_item(0)?, ""),
                    )?,
                ),
            )?
        }
    };
    if adjust.is_truthy()? {
        counter = if adjust.lt(0)? {
            op.call_method1(
                "add",
                (
                    op.call_method1(
                        "add",
                        (
                            builtins.call_method1(
                                "format",
                                (&counter, ""),
                            )?,
                            " - ",
                        ),
                    )?,
                    builtins.call_method1(
                        "format",
                        (op.call_method1("neg", (adjust,))?, ""),
                    )?,
                ),
            )?
        } else {
            op.call_method1(
                "add",
                (
                    op.call_method1(
                        "add",
                        (
                            builtins.call_method1(
                                "format",
                                (&counter, ""),
                            )?,
                            " + ",
                        ),
                    )?,
                    builtins.call_method1("format", (adjust, ""))?,
                ),
            )?
        };
    }
    for row in ctx
        .getattr("record_layouts")?
        .call_method0("items")?
        .try_iter()?
    {
        let (rec_base, layout) = unpack2(&row?)?;
        let parts = unpack_n(&layout, 3)?;
        let (stride, rfields) = (&parts[1], &parts[2]);
        if stride.ne(factor)? {
            continue;
        }
        let name =
            ur.getattr("_record_name")?.call1((ctx, &rec_base,))?;
        if name.is_none() {
            continue;
        }
        for field in rfields.try_iter()? {
            let got = unpack_n(&field?, 3)?;
            let (off, kind, cap) = (&got[0], &got[1], &got[2]);
            if kind.ne("string")? {
                continue;
            }
            if let Some(want) = capacity {
                if cap.ne(want)? {
                    continue;
                }
            }
            let folded = op.call_method1(
                "sub",
                (op.call_method1("add", (&rec_base, off))?, stride),
            )?;
            if !base.eq(&folded)? {
                let direct =
                    op.call_method1("add", (&rec_base, off))?;
                if !base.eq(&direct)?
                    || !ur
                        .getattr("_layout_lo")?
                        .call1((&layout,))?
                        .eq(0)?
                {
                    continue;
                }
                return Ok(Some(
                    elem_text(
                        py,
                        &name,
                        &counter,
                        off,
                    )?
                    .unbind(),
                ));
            }
            if ur
                .getattr("_layout_lo")?
                .call1((&layout,))?
                .eq(1)?
            {
                return Ok(Some(
                    elem_text(py, &name, &counter, off)?.unbind(),
                ));
            }
            let mut paren = false;
            for c in [" ", "+", "-"] {
                if op
                    .call_method1("contains", (&counter, c,))?
                    .is_truthy()?
                {
                    paren = true;
                    break;
                }
            }
            let folded_idx = if paren {
                op.call_method1(
                    "add",
                    (
                        op.call_method1(
                            "add",
                            (
                                "(",
                                builtins.call_method1(
                                    "format",
                                    (&counter, ""),
                                )?,
                            ),
                        )?,
                        ") - 1",
                    ),
                )?
            } else {
                op.call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (&counter, ""),
                        )?,
                        " - 1",
                    ),
                )?
            };
            return Ok(Some(
                elem_text(py, &name, &folded_idx, off)?.unbind(),
            ));
        }
    }
    let layout =
        ctx.getattr("table_layouts")?.call_method1("get", (base,))?;
    let var =
        ctx.getattr("variables")?.call_method1("get", (base,))?;
    if layout.is_none()
        || layout.get_item(1)?.ne(factor)?
        || layout.get_item(2)?.ne("string")?
        || var.is_none()
        || var.get_item(1)?.ne("table")?
    {
        return Ok(None);
    }
    if let Some(want) = capacity {
        if layout.get_item(3)?.ne(want)? {
            return Ok(None);
        }
    }
    let name = if op
        .call_method1("contains", (ctx.getattr("local_tables")?, base,))?
        .is_truthy()?
    {
        var.get_item(0)?
    } else {
        op.call_method1(
            "add",
            (
                builtins.call_method1(
                    "format",
                    (ctx.getattr("prefix")?, ""),
                )?,
                builtins.call_method1(
                    "format",
                    (var.get_item(0)?, ""),
                )?,
            ),
        )?
    };
    Ok(Some(
        op.call_method1(
            "add",
            (
                op.call_method1(
                    "add",
                    (
                        builtins.call_method1("format", (&name, ""))?,
                        "[",
                    ),
                )?,
                op.call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (&counter, ""),
                        )?,
                        "]",
                    ),
                )?,
            ),
        )?
        .unbind(),
    ))
}

/// `f"{name}[{index}].F{off:04X}"` element spelling.
fn elem_text<'py>(
    py: Python<'py>,
    name: &Bound<'py, PyAny>,
    index: &Bound<'py, PyAny>,
    off: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    Ok(op.call_method1(
        "add",
        (
            op.call_method1(
                "add",
                (
                    op.call_method1(
                        "add",
                        (
                            builtins.call_method1("format", (name, ""))?,
                            "[",
                        ),
                    )?,
                    op.call_method1(
                        "add",
                        (
                            builtins.call_method1("format", (index, ""))?,
                            "].F",
                        ),
                    )?,
                ),
            )?,
            builtins.call_method1("format", (off, "04X"))?,
        ),
    )?)
}

/// `unit_reconstruct._ptr_table_text` twin.
///
/// String-kind pointer-table field text with the
/// capacity gate (the 3-tuple unpacks exactly).
#[pyfunction]
#[pyo3(signature = (ctx, part, capacity = None))]
fn ptr_table_text(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    part: &Bound<'_, PyAny>,
    capacity: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<Py<PyAny>>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let got = uc.getattr("_ptr_table_field")?.call1((ctx, part))?;
    if got.is_none() {
        return Ok(None);
    }
    let trio = unpack_n(&got, 3)?;
    if trio[1].ne("string")? {
        return Ok(None);
    }
    if !capacity.is_none() && trio[2].ne(capacity)? {
        return Ok(None);
    }
    Ok(Some(trio[0].clone().unbind()))
}

/// `unit_reconstruct._pre_entry_ret_map` twin.
///
/// Offset to popped bytes over the raw pre-entry
/// spans (near tails only, exotic exits unknown).
#[pyfunction]
fn pre_entry_ret_map(
    py: Python<'_>,
    pre_entry: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let out = PyDict::new(py);
    for item in uc
        .getattr("_procedure_spans")?
        .call1((pre_entry,))?
        .try_iter()?
    {
        let pair = unpack_n(&item?, 2)?;
        let (start, end) = (&pair[0], &pair[1]);
        if op.call_method1("lt", (op.call_method1("sub", (end, start))?, 1))?.is_truthy()?
        {
            continue;
        }
        let ret = uc.getattr("_tail_ret")?.call1((pre_entry.get_item(
            py.get_type::<pyo3::types::PySlice>().call1((
                op.call_method1("sub", (end, 3))?,
                end,
                py.None(),
            ))?,
        )?,))?;
        if !ret.is_none() {
            out.set_item(start, ret)?;
        }
    }
    Ok(out.into_any().unbind())
}

/// `unit_reconstruct._rewrite_link_consts` twin.
///
/// Loader-fixed and code-offset words as link-safe
/// spellings (an unspellable relocation keeps the
/// original body, like `_py`).
#[pyfunction]
fn rewrite_link_consts(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    paragraph: &Bound<'_, PyAny>,
    data_para: &Bound<'_, PyAny>,
    data_symbol: &Bound<'_, PyAny>,
    code_symbol: &Bound<'_, PyAny>,
    code_names: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let mut fixed: Vec<Bound<'_, PyAny>> = Vec::new();
    for item in body.try_iter()? {
        let ins = item?;
        if ins.getattr("reloc")?.is_truthy()?
            && ins.getattr("far_call")?.is_none()
        {
            let new = uc.getattr("_segment_const_symbol")?.call1((
                &ins,
                paragraph,
                data_para,
                data_symbol,
                code_symbol,
            ))?;
            if new.is_none() {
                return Ok(body.clone().unbind());
            }
            fixed.push(new);
        } else {
            let spelled = uc
                .getattr("_offset_const_symbol")?
                .call1((&ins, code_names))?;
            if spelled.is_truthy()? {
                fixed.push(spelled);
            } else {
                fixed.push(ins);
            }
        }
    }
    Ok(pyo3::types::PyList::new(py, fixed)?.into_any().unbind())
}

/// `unit_reconstruct._result_decl_text` twin.
///
/// Return-type suffix for function callees (the
/// result-slot scan precedes the idiom seams).
#[pyfunction]
fn result_decl_text(
    py: Python<'_>,
    slots: &Bound<'_, PyAny>,
    instructions: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let builtins = py.import("builtins")?;
    for item in slots.try_iter()? {
        let slot = item?;
        if builtins
            .call_method(
                "getattr",
                (&slot, "is_result", false),
                None,
            )?
            .is_truthy()?
        {
            if slot.getattr("typename")?.eq("string")? {
                return Ok(Some(
                    "string".into_pyobject(py)?.into_any().unbind(),
                ));
            }
            return Ok(None);
        }
    }
    if uc
        .getattr("_word_result_idiom")?
        .call1((instructions,))?
        .is_truthy()?
    {
        return Ok(Some(
            "Word".into_pyobject(py)?.into_any().unbind(),
        ));
    }
    if uc
        .getattr("_bool_result_idiom")?
        .call1((instructions,))?
        .is_truthy()?
    {
        return Ok(Some(
            "Boolean".into_pyobject(py)?.into_any().unbind(),
        ));
    }
    Ok(None)
}

/// `unit_reconstruct._scoped_bodies` twin.
///
/// Main body plus per-paragraph unit spans and
/// per-procedure pre-entry scopes (the reloc set
/// filters per span like `_py`).
///
/// NOTE: explicit `pre_entry=None`/`pre_relocs=None`
/// read as omitted (no in-tree caller passes None;
/// `_py` would slice None and raise).
#[pyfunction]
#[pyo3(signature = (data, paragraphs, main_insns, pre_entry = None, pre_relocs = None))]
fn scoped_bodies(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    paragraphs: &Bound<'_, PyAny>,
    main_insns: &Bound<'_, PyAny>,
    pre_entry: Option<&Bound<'_, PyAny>>,
    pre_relocs: Option<&Bound<'_, PyAny>>,
) -> PyResult<Vec<Py<PyAny>>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let entry: Bound<'_, PyAny> = match pre_entry {
        Some(e) => e.clone(),
        None => pyo3::types::PyBytes::new(py, b"").into_any(),
    };
    let relocs: Bound<'_, PyAny> = match pre_relocs {
        Some(r) => r.clone(),
        None => pyo3::types::PyFrozenSet::empty(py)?.into_any(),
    };
    let mut scoped: Vec<Bound<'_, PyAny>> = vec![
        ("main", main_insns.clone()).into_pyobject(py)?.into_any(),
    ];
    for paragraph in paragraphs.try_iter()? {
        let paragraph = paragraph?;
        for item in uc
            .getattr("_unit_span_bodies")?
            .call1((data, &paragraph))?
            .try_iter()?
        {
            let trio = unpack_n(&item?, 3)?;
            scoped.push(
                (
                    (paragraph.clone(), trio[0].clone())
                        .into_pyobject(py)?,
                    trio[2].clone(),
                )
                    .into_pyobject(py)?
                    .into_any(),
            );
        }
    }
    for item in uc
        .getattr("_procedure_spans")?
        .call1((&entry,))?
        .try_iter()?
    {
        let pair = unpack_n(&item?, 2)?;
        let (start, end) = (&pair[0], &pair[1]);
        let mut kept: Vec<Bound<'_, PyAny>> = Vec::new();
        for off in relocs.try_iter()? {
            let off = off?;
            if op.call_method1("le", (start, &off))?.is_truthy()?
                && op.call_method1("lt", (&off, end))?.is_truthy()?
            {
                kept.push(off);
            }
        }
        let window = entry.get_item(
            py.get_type::<pyo3::types::PySlice>().call1((
                start,
                end,
                py.None(),
            ))?,
        )?;
        let block = uc.getattr("disassemble")?.call1((
            &window,
            start,
            pyo3::types::PySet::new(py, kept)?,
        ))?;
        scoped.push(
            (
                ("pre", start.clone()).into_pyobject(py)?,
                block,
            )
                .into_pyobject(py)?
                .into_any(),
        );
    }
    Ok(scoped.into_iter().map(|b| b.unbind()).collect())
}

/// `unit_reconstruct._real_literal` twin.
///
/// Shortest Turbo Real decimal spelling (full-seam:
/// Fraction/format/string ladder through the exact
/// modules; the except pair lets BaseExceptions
/// propagate like `_py`).
#[pyfunction]
fn real_literal(
    py: Python<'_>,
    raw: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let math = py.import("math")?;
    let fractions = py.import("fractions")?;
    let exp = raw.get_item(0)?;
    let mantissa = builtins
        .getattr("int")?
        .getattr("from_bytes")?
        .call1((
            raw.get_item(
                py.get_type::<pyo3::types::PySlice>().call1((
                    1,
                    6,
                    py.None(),
                ))?,
            )?,
            "little",
        ))?;
    if exp.eq(0)? {
        return Ok("0.0".into_pyobject(py)?.into_any().unbind());
    }
    let negative = op
        .call_method1(
            "and_",
            (&mantissa, op.call_method1("lshift", (1, 39))?),
        )?
        .is_truthy()?;
    let mantissa = op.call_method1(
        "and_",
        (
            &mantissa,
            op.call_method1(
                "sub",
                (op.call_method1("lshift", (1, 39))?, 1),
            )?,
        ),
    )?;
    let value = math.call_method1(
        "ldexp",
        (
            op.call_method1(
                "add",
                (
                    1.0,
                    op.call_method1(
                        "truediv",
                        (
                            &mantissa,
                            builtins.call_method1(
                                "float",
                                (op.call_method1(
                                    "lshift",
                                    (1, 39),
                                )?,),
                            )?,
                        ),
                    )?,
                ),
            )?,
            op.call_method1("sub", (&exp, 0x81))?,
        ),
    )?;
    let value = if negative {
        op.call_method1("neg", (&value,))?
    } else {
        value
    };
    let target = fractions.call_method1("Fraction", (&value,))?;
    let unit = fractions.call_method1(
        "Fraction",
        (math.call_method1(
            "ldexp",
            (
                1.0,
                op.call_method1(
                    "sub",
                    (
                        op.call_method1("sub", (&exp, 0x81))?,
                        39,
                    ),
                )?,
            ),
        )?,),
    )?;
    let mut best: Option<(Bound<'_, PyAny>, Bound<'_, PyAny>)> = None;
    for digits in builtins
        .call_method("range", (1, 15), None)?
        .try_iter()?
    {
        let digits = digits?;
        let spec_f = op.call_method1(
            "add",
            (
                ".",
                op.call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (&digits, ""),
                        )?,
                        "f",
                    ),
                )?,
            ),
        )?;
        let spec_g = op.call_method1(
            "add",
            (
                ".",
                op.call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (&digits, ""),
                        )?,
                        "g",
                    ),
                )?,
            ),
        )?;
        for spec in [spec_f, spec_g] {
            let text =
                builtins.call_method1("format", (&value, &spec))?;
            let fits = (|| -> PyResult<bool> {
                let gap = builtins.call_method1("abs", (op
                    .call_method1(
                        "sub",
                        (
                            fractions.call_method1(
                                "Fraction",
                                (&text,),
                            )?,
                            &target,
                        ),
                    )?,))?;
                let half =
                    op.call_method1("truediv", (&unit, 2))?;
                Ok(!gap.gt(&half)?)
            })();
            let fits = match fits {
                Ok(f) => f,
                Err(e) => {
                    if e.is_instance_of::<pyo3::exceptions::PyValueError>(
                        py,
                    ) || e.is_instance_of::<
                        pyo3::exceptions::PyZeroDivisionError,
                    >(py) {
                        continue;
                    }
                    return Err(e);
                }
            };
            if !fits {
                continue;
            }
            let mut text = text;
            if op
                .call_method1("contains", (&text, "e",))?
                .is_truthy()?
                || op
                    .call_method1("contains", (&text, "E",))?
                    .is_truthy()?
            {
                text = text
                    .call_method1("replace", ("e", "E"))?;
            } else if op
                .call_method1("contains", (&text, ".",))?
                .is_truthy()?
            {
                text = text.call_method1("rstrip", ("0",))?;
                if text
                    .call_method1("endswith", (".",))?
                    .is_truthy()?
                {
                    text =
                        op.call_method1("add", (&text, "0"))?;
                }
            } else {
                text = op.call_method1("add", (&text, ".0"))?;
            }
            let key = (
                op.call_method1("contains", (&text, "E",))?,
                text.len()?,
                text.clone(),
            )
                .into_pyobject(py)?;
            if best.is_none()
                || key
                    .as_any()
                    .lt(&best.as_ref().unwrap().0)?
            {
                best = Some((key.into_any(), text));
            }
        }
    }
    if let Some((_, text)) = best {
        return Ok(text.unbind());
    }
    let back = builtins.call_method1("float", (&value,))?;
    let spelled = back
        .repr()?
        .call_method1("replace", ("e", "E"))?;
    Ok(spelled.unbind())
}

/// `unit_reconstruct._char_src_text` twin.
///
/// Char-operand spelling across the indexed/local/
/// global arms (the `adjust` slot rides along
/// unused like `_py`; its default reads None
/// instead of 0, unobservable downstream).
#[pyfunction]
#[pyo3(signature = (ctx, space, ident, adjust = None, index = None))]
fn char_src_text(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    space: &Bound<'_, PyAny>,
    ident: &Bound<'_, PyAny>,
    adjust: Option<&Bound<'_, PyAny>>,
    index: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<Py<PyAny>>> {
    let _ = adjust;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    if space.eq("indexed")? {
        let idepth = match index {
            Some(i) => i.clone(),
            None => py.None().into_bound(py).into_any(),
        };
        if idepth.is_none() {
            return Ok(None);
        }
        let ientry = ctx
            .getattr("frame_locals")?
            .call_method1("get", (&idepth,))?;
        if ientry.is_none() {
            return Ok(None);
        }
        let kind = ientry.get_item(1)?;
        if !(kind.eq("byte")?
            || kind.eq("shortint")?
            || kind.eq("word")?
            || kind.eq("integer")?)
        {
            return Ok(None);
        }
        for item in ctx
            .getattr("param_temps")?
            .call_method0("items")?
            .try_iter()?
        {
            let pair = unpack_n(&item?, 2)?;
            if pair[0].eq(ident)? {
                let text = op.call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (&pair[1], ""),
                        )?,
                        op.call_method1(
                            "add",
                            (
                                "[",
                                op.call_method1(
                                    "add",
                                    (
                                        builtins.call_method1(
                                            "format",
                                            (
                                                ientry.get_item(0)?,
                                                "",
                                            ),
                                        )?,
                                        "]",
                                    ),
                                )?,
                            ),
                        )?,
                    ),
                )?;
                return Ok(Some(text.unbind()));
            }
        }
        for item in ctx
            .getattr("frame_locals")?
            .call_method0("items")?
            .try_iter()?
        {
            let pair = unpack_n(&item?, 2)?;
            let inner = unpack_n(&pair[1], 2)?;
            if inner[1].eq("string")? && pair[0].eq(ident)? {
                let text = op.call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (&inner[0], ""),
                        )?,
                        op.call_method1(
                            "add",
                            (
                                "[",
                                op.call_method1(
                                    "add",
                                    (
                                        builtins.call_method1(
                                            "format",
                                            (
                                                ientry.get_item(0)?,
                                                "",
                                            ),
                                        )?,
                                        "]",
                                    ),
                                )?,
                            ),
                        )?,
                    ),
                )?;
                return Ok(Some(text.unbind()));
            }
        }
        return Ok(None);
    }
    if space.eq("local")? {
        let mut best: Option<(Bound<'_, PyAny>, Bound<'_, PyAny>)> =
            None;
        for item in ctx
            .getattr("param_temps")?
            .call_method0("items")?
            .try_iter()?
        {
            let pair = unpack_n(&item?, 2)?;
            let k =
                op.call_method1("sub", (&pair[0], ident))?;
            if op.call_method1("le", (1, &k))?.is_truthy()?
                && op.call_method1("le", (&k, 255))?.is_truthy()?
                && (best.is_none()
                    || k.lt(&best.as_ref().unwrap().0)?)
            {
                let text = op.call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (&pair[1], ""),
                        )?,
                        op.call_method1(
                            "add",
                            (
                                "[",
                                op.call_method1(
                                    "add",
                                    (
                                        builtins.call_method1(
                                            "format",
                                            (&k, ""),
                                        )?,
                                        "]",
                                    ),
                                )?,
                            ),
                        )?,
                    ),
                )?;
                best = Some((k, text));
            }
        }
        for item in ctx
            .getattr("frame_locals")?
            .call_method0("items")?
            .try_iter()?
        {
            let pair = unpack_n(&item?, 2)?;
            let inner = unpack_n(&pair[1], 2)?;
            if inner[1].ne("string")? {
                continue;
            }
            let cap = ctx.getattr("frame_caps")?.call_method(
                "get",
                (&pair[0], 0xFF),
                None,
            )?;
            let k =
                op.call_method1("sub", (&pair[0], ident))?;
            if op.call_method1("le", (1, &k))?.is_truthy()?
                && op.call_method1("le", (&k, &cap))?.is_truthy()?
                && (best.is_none()
                    || k.lt(&best.as_ref().unwrap().0)?)
            {
                let text = op.call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (&inner[0], ""),
                        )?,
                        op.call_method1(
                            "add",
                            (
                                "[",
                                op.call_method1(
                                    "add",
                                    (
                                        builtins.call_method1(
                                            "format",
                                            (&k, ""),
                                        )?,
                                        "]",
                                    ),
                                )?,
                            ),
                        )?,
                    ),
                )?;
                best = Some((k, text));
            }
        }
        if let Some((_, text)) = best {
            return Ok(Some(text.unbind()));
        }
        let entry = ctx
            .getattr("frame_locals")?
            .call_method1("get", (ident,))?;
        if entry.is_none() {
            return Ok(None);
        }
        let kind = entry.get_item(1)?;
        if kind.eq("byte")? || kind.eq("shortint")? {
            let text = op.call_method1(
                "add",
                (
                    "Chr(",
                    op.call_method1(
                        "add",
                        (
                            builtins.call_method1(
                                "format",
                                (entry.get_item(0)?, ""),
                            )?,
                            ")",
                        ),
                    )?,
                ),
            )?;
            return Ok(Some(text.unbind()));
        }
        return Ok(None);
    }
    let mut best: Option<(Bound<'_, PyAny>, Bound<'_, PyAny>)> = None;
    for item in ctx
        .getattr("variables")?
        .call_method0("items")?
        .try_iter()?
    {
        let pair = unpack_n(&item?, 2)?;
        let inner = unpack_n(&pair[1], 2)?;
        if inner[1].ne("string")? {
            continue;
        }
        let cap = ctx
            .getattr("string_caps")?
            .call_method("get", (&pair[0], 0xFF), None)?;
        let k = op.call_method1("sub", (ident, &pair[0]))?;
        if op.call_method1("le", (1, &k))?.is_truthy()?
            && op.call_method1("le", (&k, &cap))?.is_truthy()?
            && (best.is_none() || k.lt(&best.as_ref().unwrap().0)?)
        {
            let text = op.call_method1(
                "add",
                (
                    builtins.call_method1(
                        "format",
                        (ctx.getattr("prefix")?, ""),
                    )?,
                    op.call_method1(
                        "add",
                        (
                            builtins.call_method1(
                                "format",
                                (&inner[0], ""),
                            )?,
                            op.call_method1(
                                "add",
                                (
                                    "[",
                                    op.call_method1(
                                        "add",
                                        (
                                            builtins.call_method1(
                                                "format",
                                                (&k, ""),
                                            )?,
                                            "]",
                                        ),
                                    )?,
                                ),
                            )?,
                        ),
                    )?,
                ),
            )?;
            best = Some((k, text));
        }
    }
    if let Some((_, text)) = best {
        return Ok(Some(text.unbind()));
    }
    let var =
        ctx.getattr("variables")?.call_method1("get", (ident,))?;
    if var.is_none() {
        return Ok(None);
    }
    let kind = var.get_item(1)?;
    if kind.eq("byte")? || kind.eq("shortint")? {
        let text = op.call_method1(
            "add",
            (
                "Chr(",
                op.call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (ctx.getattr("prefix")?, ""),
                        )?,
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (var.get_item(0)?, ""),
                                )?,
                                ")",
                            ),
                        )?,
                    ),
                )?,
            ),
        )?;
        return Ok(Some(text.unbind()));
    }
    Ok(None)
}

/// `unit_reconstruct._loop_bound_after` twin.
///
/// Bound of the loop enclosing a use (the cmp-form
/// ladder plus the backward je/jne gate; the
/// signed from_bytes calls keep hoisted kwargs).
#[pyfunction]
fn loop_bound_after(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    end: &Bound<'_, PyAny>,
    counter: &Bound<'_, PyAny>,
    scope: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    use pyo3::types::PyBytes;
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let limit = builtins.call_method(
        "min",
        (body.len()?, op.call_method1("add", (end, 256))?),
        None,
    )?;
    let use_addr = if op
        .call_method1("lt", (end, body.len()?))?
        .is_truthy()?
    {
        body.get_item(end)?.getattr("addr")?
    } else {
        body.get_item(-1)?.getattr("end")?
    };
    for pos in builtins
        .call_method("range", (end, &limit), None)?
        .try_iter()?
    {
        let pos = pos?;
        let first = body.get_item(&pos)?;
        if first.getattr("id")?.ne(uc.getattr("X86_INS_CMP")?)?
            || first.getattr("reloc")?.is_truthy()?
        {
            continue;
        }
        let mut found: Bound<'_, PyAny> =
            py.None().into_bound(py).into_any();
        let mut value: Bound<'_, PyAny> =
            0i64.into_pyobject(py)?.into_any();
        let raw = first.getattr("raw")?;
        let int_from = builtins.getattr("int")?.getattr("from_bytes")?;
        let signed = {
            let kw = PyDict::new(py);
            kw.set_item("signed", true)?;
            kw
        };
        // NOTE: `_py` slices `raw[:2]` per arm, only
        // after its length matches - the closure
        // below keeps that laziness (and the exact
        // exception order for exotic raws).
        let head_is = |want: &[u8]| -> PyResult<bool> {
            let head = raw.get_item(
                py.get_type::<pyo3::types::PySlice>().call1((
                    py.None(),
                    2,
                    py.None(),
                ))?,
            )?;
            head.eq(PyBytes::new(py, want))
        };
        if raw.len()? == 4 && head_is(b"\x80\x7e")? {
            let disp = int_from.call(
                (raw.get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        2,
                        3,
                        py.None(),
                    ))?,
                )?,
                "little"),
                Some(&signed),
            )?;
            if disp.lt(0)? && scope.ne("main")? {
                found = (
                    scope.clone(),
                    "local",
                    op.call_method1("neg", (&disp,))?,
                )
                    .into_pyobject(py)?
                    .into_any();
            }
            value = raw.get_item(3)?;
        } else if raw.len()? == 5 && head_is(b"\x80\x3e")?
        {
            found = (
                scope.clone(),
                "global",
                int_from.call1((
                    raw.get_item(
                        py.get_type::<pyo3::types::PySlice>().call1((
                            2,
                            4,
                            py.None(),
                        ))?,
                    )?,
                    "little",
                ))?,
            )
                .into_pyobject(py)?
                .into_any();
            value = raw.get_item(4)?;
        } else if raw.len()? == 4 && head_is(b"\x83\x7e")?
        {
            let disp = int_from.call(
                (raw.get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        2,
                        3,
                        py.None(),
                    ))?,
                )?,
                "little"),
                Some(&signed),
            )?;
            if disp.lt(0)? && scope.ne("main")? {
                found = (
                    scope.clone(),
                    "local",
                    op.call_method1("neg", (&disp,))?,
                )
                    .into_pyobject(py)?
                    .into_any();
            }
            value = raw.get_item(3)?;
        } else if raw.len()? == 5 && head_is(b"\x83\x3e")?
        {
            found = (
                scope.clone(),
                "global",
                int_from.call1((
                    raw.get_item(
                        py.get_type::<pyo3::types::PySlice>().call1((
                            2,
                            4,
                            py.None(),
                        ))?,
                    )?,
                    "little",
                ))?,
            )
                .into_pyobject(py)?
                .into_any();
            value = raw.get_item(4)?;
        } else if raw.len()? == 5 && head_is(b"\x83\xbe")?
        {
            let disp = int_from.call(
                (raw.get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        2,
                        4,
                        py.None(),
                    ))?,
                )?,
                "little"),
                Some(&signed),
            )?;
            if disp.lt(0)? && scope.ne("main")? {
                found = (
                    scope.clone(),
                    "local",
                    op.call_method1("neg", (&disp,))?,
                )
                    .into_pyobject(py)?
                    .into_any();
            }
            value = raw.get_item(4)?;
        } else if raw.len()? == 5 && head_is(b"\x80\xbe")?
        {
            let disp = int_from.call(
                (raw.get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        2,
                        4,
                        py.None(),
                    ))?,
                )?,
                "little"),
                Some(&signed),
            )?;
            if disp.lt(0)? && scope.ne("main")? {
                found = (
                    scope.clone(),
                    "local",
                    op.call_method1("neg", (&disp,))?,
                )
                    .into_pyobject(py)?
                    .into_any();
            }
            value = raw.get_item(4)?;
        } else if raw.len()? == 6 && head_is(b"\x81\xbe")?
        {
            let disp = int_from.call(
                (raw.get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        2,
                        4,
                        py.None(),
                    ))?,
                )?,
                "little"),
                Some(&signed),
            )?;
            if disp.lt(0)? && scope.ne("main")? {
                found = (
                    scope.clone(),
                    "local",
                    op.call_method1("neg", (&disp,))?,
                )
                    .into_pyobject(py)?
                    .into_any();
            } else {
                continue;
            }
            value = int_from.call1((
                raw.get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        4,
                        6,
                        py.None(),
                    ))?,
                )?,
                "little",
            ))?;
        } else if raw.len()? == 5 && head_is(b"\x81\x7e")?
        {
            let disp = int_from.call(
                (raw.get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        2,
                        3,
                        py.None(),
                    ))?,
                )?,
                "little"),
                Some(&signed),
            )?;
            if disp.lt(0)? && scope.ne("main")? {
                found = (
                    scope.clone(),
                    "local",
                    op.call_method1("neg", (&disp,))?,
                )
                    .into_pyobject(py)?
                    .into_any();
            } else {
                continue;
            }
            value = int_from.call1((
                raw.get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        3,
                        5,
                        py.None(),
                    ))?,
                )?,
                "little",
            ))?;
        } else if raw.len()? == 6 && head_is(b"\x81\x3e")?
        {
            found = (
                scope.clone(),
                "global",
                int_from.call1((
                    raw.get_item(
                        py.get_type::<pyo3::types::PySlice>().call1((
                            2,
                            4,
                            py.None(),
                        ))?,
                    )?,
                    "little",
                ))?,
            )
                .into_pyobject(py)?
                .into_any();
            value = int_from.call1((
                raw.get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        4,
                        6,
                        py.None(),
                    ))?,
                )?,
                "little",
            ))?;
        }
        if found.ne(counter)?
            || op
                .call_method1(
                    "ge",
                    (
                        op.call_method1("add", (&pos, 1))?,
                        body.len()?,
                    ),
                )?
                .is_truthy()?
        {
            continue;
        }
        let jump = body.get_item(op.call_method1("add", (&pos, 1))?)?;
        // NOTE: the jne half evaluates only when the
        // je half fails (the `_py` or short-circuit).
        let plain = (jump.getattr("id")?.eq(uc.getattr("X86_INS_JE")?)?
            && !uc
                .getattr("_has_pfx")?
                .call1((
                    jump.getattr("raw")?,
                    PyBytes::new(py, b"\xf2"),
                ))?
                .is_truthy()?)
            || (jump.getattr("id")?.eq(uc.getattr("X86_INS_JNE")?)?
                && !uc
                    .getattr("_has_pfx")?
                    .call1((
                        jump.getattr("raw")?,
                        PyBytes::new(py, b"\xf2"),
                    ))?
                    .is_truthy()?);
        if !plain
            || jump.getattr("reloc")?.is_truthy()?
            || jump.getattr("branch_target")?.is_none()
        {
            continue;
        }
        if op
            .call_method1(
                "le",
                (jump.getattr("branch_target")?, &use_addr),
            )?
            .is_truthy()?
        {
            return Ok(Some(value.unbind()));
        }
    }
    Ok(None)
}

/// `unit_reconstruct._trunccall_at` twin.
///
/// `(call text, stop, result)` for `F(Trunc)`
/// across the near/same-far/cross-unit callee
/// shapes (single-word-param gate included).
#[pyfunction]
fn trunccall_at(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    instructions: &Bound<'_, PyAny>,
    mid: &Bound<'_, PyAny>,
    text: &Bound<'_, PyAny>,
    span_set: &Bound<'_, PyAny>,
    ret_of: &Bound<'_, PyAny>,
) -> PyResult<Option<(Py<PyAny>, Py<PyAny>, Py<PyAny>)>> {
    use pyo3::types::PyBytes;
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    if op
        .call_method1("ge", (mid, instructions.len()?))?
        .is_truthy()?
        || uc
            .getattr("_real_helper")?
            .call1((ctx, instructions.get_item(mid)?,))?
            .ne("real_trunc")?
    {
        return Ok(None);
    }
    let arg = op.call_method1("add", (mid, 1))?;
    if op
        .call_method1("ge", (&arg, instructions.len()?))?
        .is_truthy()?
    {
        return Ok(None);
    }
    let push = instructions.get_item(&arg)?;
    if push.getattr("reloc")?.is_truthy()?
        || push.getattr("raw")?.ne(PyBytes::new(py, b"\x50"))?
    {
        return Ok(None);
    }
    let mut call_at = op.call_method1("add", (&arg, 1))?;
    if op
        .call_method1(
            "lt",
            (
                op.call_method1("add", (&call_at, 1))?,
                instructions.len()?,
            ),
        )?
        .is_truthy()?
        && instructions
            .get_item(&call_at)?
            .getattr("raw")?
            .eq(PyBytes::new(py, b"\x0e"))?
        && !instructions
            .get_item(&call_at)?
            .getattr("reloc")?
            .is_truthy()?
        && (instructions
            .get_item(op.call_method1("add", (&call_at, 1))?)?
            .getattr("id")?
            .eq(uc.getattr("X86_INS_CALL")?)?
            && !uc
                .getattr("_has_pfx")?
                .call1((
                    instructions
                        .get_item(op.call_method1(
                            "add",
                            (&call_at, 1),
                        )?)?
                        .getattr("raw")?,
                    PyBytes::new(py, b"\xf2"),
                ))?
                .is_truthy()?)
    {
        call_at = op.call_method1("add", (&call_at, 1))?;
    }
    if op
        .call_method1("ge", (&call_at, instructions.len()?))?
        .is_truthy()?
    {
        return Ok(None);
    }
    let call = instructions.get_item(&call_at)?;
    let (name, slots, result);
    if (call.getattr("id")?.eq(uc.getattr("X86_INS_CALL")?)?
        && !uc
            .getattr("_has_pfx")?
            .call1((
                call.getattr("raw")?,
                PyBytes::new(py, b"\xf2"),
            ))?
            .is_truthy()?)
        && call
            .getattr("raw")?
            .get_item(
                py.get_type::<pyo3::types::PySlice>().call1((
                    py.None(),
                    1,
                    py.None(),
                ))?,
            )?
            .eq(PyBytes::new(py, b"\xe8"))?
        && call.getattr("raw")?.len()? == 3
        && !call.getattr("reloc")?.is_truthy()?
    {
        let target = call.getattr("branch_target")?;
        if target.is_none()
            || !op
                .call_method1("contains", (span_set, &target,))?
                .is_truthy()?
        {
            return Ok(None);
        }
        if ret_of.call_method1("get", (&target,))?.ne(2)? {
            return Ok(None);
        }
        let observed = ctx.getattr("entries")?.call_method(
            "get",
            (ctx.getattr("paragraph")?, PyDict::new(py)),
            None,
        )?;
        if !op
            .call_method1("contains", (&observed, &target,))?
            .is_truthy()?
            && op
                .call_method1(
                    "ge",
                    (
                        &target,
                        op.call_method1(
                            "sub",
                            (ctx.getattr("body_start")?, 3),
                        )?,
                    ),
                )?
                .is_truthy()?
        {
            return Ok(None);
        }
        slots = ctx.getattr("params")?.call_method1("get", (&target,))?;
        name = ctx.getattr("own_name")?.call1((&target,))?;
        result =
            ctx.getattr("results")?.call_method1("get", (&target,))?;
    } else if call.getattr("id")?.eq(uc.getattr("X86_INS_LCALL")?)?
        && call.getattr("raw")?.len()? == 5
        && !call.getattr("far_call")?.is_none()
    {
        let pair = unpack_n(&call.getattr("far_call")?, 2)?;
        let (seg, off) = (&pair[0], &pair[1]);
        if seg.eq(ctx.getattr("paragraph")?)? {
            if !op
                .call_method1("contains", (span_set, off,))?
                .is_truthy()?
                || ret_of.call_method1("get", (off,))?.ne(2)?
            {
                return Ok(None);
            }
            let observed = ctx.getattr("entries")?.call_method(
                "get",
                (ctx.getattr("paragraph")?, PyDict::new(py)),
                None,
            )?;
            if !op
                .call_method1("contains", (&observed, off,))?
                .is_truthy()?
                && op
                    .call_method1(
                        "ge",
                        (
                            off,
                            op.call_method1(
                                "sub",
                                (ctx.getattr("body_start")?, 3),
                            )?,
                        ),
                    )?
                    .is_truthy()?
            {
                return Ok(None);
            }
            slots =
                ctx.getattr("params")?.call_method1("get", (off,))?;
            name = ctx.getattr("own_name")?.call1((off,))?;
            result =
                ctx.getattr("results")?.call_method1("get", (off,))?;
        } else {
            let key = op.call_method1(
                "or_",
                (
                    op.call_method1("lshift", (seg, 16))?,
                    off,
                ),
            )?;
            if ctx
                .getattr("cross_bytes")?
                .call_method1("get", (&key,))?
                .ne(2)?
            {
                return Ok(None);
            }
            let observed = ctx
                .getattr("entries")?
                .call_method("get", (seg, PyDict::new(py)), None)?;
            if !op
                .call_method1("contains", (&observed, off,))?
                .is_truthy()?
            {
                return Ok(None);
            }
            let pair_key = (seg.clone(), off.clone())
                .into_pyobject(py)?
                .into_any();
            slots = ctx
                .getattr("cross_slots")?
                .call_method1("get", (&pair_key,))?;
            name = ctx
                .getattr("cross_names")?
                .call_method1("get", (&pair_key,))?;
            result = ctx
                .getattr("cross_results")?
                .call_method1("get", (&pair_key,))?;
        }
    } else {
        return Ok(None);
    }
    if slots.is_none() || name.is_none() {
        return Ok(None);
    }
    let mut declarable: Vec<Bound<'_, PyAny>> = Vec::new();
    for item in slots.try_iter()? {
        let s = item?;
        if !s.getattr("is_link")?.is_truthy()?
            && !s.getattr("is_result")?.is_truthy()?
        {
            declarable.push(s);
        }
    }
    if declarable.len() != 1 || declarable[0].getattr("size")?.ne(2)? {
        return Ok(None);
    }
    let spelled = op.call_method1(
        "add",
        (
            builtins.call_method1("format", (&name, ""))?,
            op.call_method1(
                "add",
                (
                    "(Trunc(",
                    op.call_method1(
                        "add",
                        (
                            builtins.call_method1(
                                "format",
                                (text, ""),
                            )?,
                            "))",
                        ),
                    )?,
                ),
            )?,
        ),
    )?;
    Ok(Some((
        spelled.unbind(),
        op.call_method1("add", (&call_at, 1))?.unbind(),
        result.unbind(),
    )))
}

/// `unit_reconstruct._carve_table_cells` twin.
///
/// Layout-backed array cells with the overlay
/// merge and exact-tiling gates (the sort key
/// rides as a closure, like the `_py` lambda).
#[pyfunction]
fn carve_table_cells(
    py: Python<'_>,
    items: &Bound<'_, PyAny>,
    tables: &Bound<'_, PyAny>,
    records: &Bound<'_, PyAny>,
) -> PyResult<Vec<Py<PyAny>>> {
    use pyo3::types::{PyCFunction, PyDict};
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let mut overlays: Vec<Bound<'_, PyAny>> = Vec::new();
    let bases = builtins.call_method1(
        "sorted",
        (uc
            .getattr("_record_overlay_bases")?
            .call1((records, tables, items,))?
            .call_method0("items")?,),
    )?;
    for item in bases.try_iter()? {
        let pair = unpack_n(&item?, 2)?;
        let trio = unpack_n(&records.get_item(&pair[0])?, 3)?;
        overlays.push(
            (
                (pair[0].clone(), op.call_method1(
                    "add",
                    (
                        &pair[0],
                        op.call_method1(
                            "mul",
                            (&trio[0], &trio[1]),
                        )?,
                    ),
                )?)
                    .into_pyobject(py)?,
                pair[1].clone(),
            )
                .into_pyobject(py)?
                .into_any(),
        );
    }
    let ordered = builtins.call_method1(
        "sorted",
        (tables.call_method0("items")?,),
    )?;
    for item in ordered.try_iter()? {
        let pair = unpack_n(&item?, 2)?;
        let quad = unpack_n(&pair[1], 4)?;
        if quad[2].ne("pointer")? {
            continue;
        }
        let span = (
            pair[0].clone(),
            op.call_method1(
                "add",
                (
                    &pair[0],
                    op.call_method1("mul", (&quad[0], &quad[1]))?,
                ),
            )?,
        )
            .into_pyobject(py)?
            .into_any();
        let mut record_spans: Vec<Bound<'_, PyAny>> = Vec::new();
        for entry in records.call_method0("items")?.try_iter()? {
            let epair = unpack_n(&entry?, 2)?;
            let etrio = unpack_n(&epair[1], 3)?;
            record_spans.push(
                (
                    epair[0].clone(),
                    op.call_method1(
                        "add",
                        (
                            &epair[0],
                            op.call_method1(
                                "mul",
                                (&etrio[0], &etrio[1]),
                            )?,
                        ),
                    )?,
                )
                    .into_pyobject(py)?
                    .into_any(),
            );
        }
        let mut hit = false;
        for other in &record_spans {
            if uc
                .getattr("_spans_overlap")?
                .call1((&span, other))?
                .is_truthy()?
            {
                hit = true;
                break;
            }
        }
        if hit {
            continue;
        }
        let span_pair = unpack_n(&span, 2)?;
        let cover = uc.getattr("_record_cover")?.call1((
            items,
            &span_pair[0],
            &span_pair[1],
        ))?;
        if !cover.is_none() {
            overlays.push(
                (span, cover).into_pyobject(py)?.into_any(),
            );
        }
    }
    let sorts = pyo3::types::PyList::new(py, overlays)?;
    let key_fn = PyCFunction::new_closure(
        py,
        None,
        None,
        |args: &Bound<'_, pyo3::types::PyTuple>,
         _kwargs: Option<&Bound<'_, pyo3::types::PyDict>>|
         -> PyResult<Py<PyAny>> {
            let item = args.get_item(0)?;
            Ok(item.get_item(0)?.get_item(0)?.unbind())
        },
    )?;
    let kwargs = PyDict::new(py);
    kwargs.set_item("key", key_fn)?;
    sorts.call_method("sort", (), Some(&kwargs))?;
    let mut items = items.clone();
    if sorts.as_any().len()? > 0 {
        let source =
            builtins.call_method1("list", (&items,))?;
        let mut merged: Vec<Bound<'_, PyAny>> = Vec::new();
        let mut pos: usize = 0;
        for item in sorts.try_iter()? {
            let pair = unpack_n(&item?, 2)?;
            let ends = unpack_n(&pair[0], 2)?;
            let (base, end) = (&ends[0], &ends[1]);
            while pos < source.len()?
                && op
                    .call_method1(
                        "le",
                        (
                            op.call_method1(
                                "add",
                                (
                                    source.get_item(pos)?.get_item(1)?,
                                    source.get_item(pos)?.get_item(2)?,
                                ),
                            )?,
                            base,
                        ),
                    )?
                    .is_truthy()?
            {
                merged.push(source.get_item(pos)?);
                pos += 1;
            }
            if pos < source.len()?
                && source.get_item(pos)?.get_item(1)?.lt(base)?
            {
                let trio = unpack_n(&source.get_item(pos)?, 3)?;
                merged.push(
                    (
                        trio[0].clone(),
                        trio[1].clone(),
                        op.call_method1("sub", (base, &trio[1]))?,
                    )
                        .into_pyobject(py)?
                        .into_any(),
                );
                source.set_item(
                    pos,
                    (trio[0].clone(), base.clone(), op.call_method1(
                        "sub",
                        (
                            op.call_method1(
                                "add",
                                (&trio[1], &trio[2]),
                            )?,
                            base,
                        ),
                    )?)
                        .into_pyobject(py)?
                        .into_any(),
                )?;
            }
            while pos < source.len()?
                && source.get_item(pos)?.get_item(1)?.lt(end)?
            {
                let trio = unpack_n(&source.get_item(pos)?, 3)?;
                if op
                    .call_method1(
                        "gt",
                        (
                            op.call_method1(
                                "add",
                                (&trio[1], &trio[2]),
                            )?,
                            end,
                        ),
                    )?
                    .is_truthy()?
                {
                    source.set_item(
                        pos,
                        (trio[0].clone(), end.clone(), op.call_method1(
                            "sub",
                            (
                                op.call_method1(
                                    "add",
                                    (&trio[1], &trio[2]),
                                )?,
                                end,
                            ),
                        )?)
                            .into_pyobject(py)?
                            .into_any(),
                    )?;
                    break;
                }
                pos += 1;
            }
            merged.push(
                (
                    "filler",
                    base.clone(),
                    op.call_method1("sub", (end, base))?,
                )
                    .into_pyobject(py)?
                    .into_any(),
            );
        }
        let rest = source.get_item(
            py.get_type::<pyo3::types::PySlice>().call1((
                pos,
                py.None(),
                py.None(),
            ))?,
        )?;
        let merged_list = pyo3::types::PyList::new(py, merged)?;
        merged_list.call_method1("extend", (&rest,))?;
        items = merged_list.into_any();
    }
    let mut carved: Vec<Bound<'_, PyAny>> = Vec::new();
    for item in items.try_iter()? {
        let trio = unpack_n(&item?, 3)?;
        let (kind, off, size) = (&trio[0], &trio[1], &trio[2]);
        if !(kind.eq("filler")? || kind.eq("bytes")?) {
            carved.push(
                (kind.clone(), off.clone(), size.clone())
                    .into_pyobject(py)?
                    .into_any(),
            );
            continue;
        }
        let mut cuts: Vec<Bound<'_, PyAny>> = Vec::new();
        for entry in tables.call_method0("items")?.try_iter()? {
            let epair = unpack_n(&entry?, 2)?;
            let equad = unpack_n(&epair[1], 4)?;
            if op.call_method1("le", (off, &epair[0]))?.is_truthy()?
                && op
                    .call_method1(
                        "lt",
                        (
                            &epair[0],
                            op.call_method1("add", (off, size))?,
                        ),
                    )?
                    .is_truthy()?
            {
                cuts.push(
                    (
                        epair[0].clone(),
                        op.call_method1(
                            "mul",
                            (&equad[0], &equad[1]),
                        )?,
                        "table",
                    )
                        .into_pyobject(py)?
                        .into_any(),
                );
            }
        }
        for entry in records.call_method0("items")?.try_iter()? {
            let epair = unpack_n(&entry?, 2)?;
            let etrio = unpack_n(&epair[1], 3)?;
            if op.call_method1("le", (off, &epair[0]))?.is_truthy()?
                && op
                    .call_method1(
                        "lt",
                        (
                            &epair[0],
                            op.call_method1("add", (off, size))?,
                        ),
                    )?
                    .is_truthy()?
            {
                cuts.push(
                    (
                        epair[0].clone(),
                        op.call_method1(
                            "mul",
                            (&etrio[0], &etrio[1]),
                        )?,
                        "record",
                    )
                        .into_pyobject(py)?
                        .into_any(),
                );
            }
        }
        let sorted_cuts: Vec<Bound<'_, PyAny>> = builtins
            .call_method1(
                "sorted",
                (pyo3::types::PyList::new(py, cuts)?,),
            )?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        let mut spans: Vec<Bound<'_, PyAny>> = Vec::new();
        for cut in &sorted_cuts {
            let trio = unpack_n(cut, 3)?;
            spans.push(
                (
                    trio[0].clone(),
                    op.call_method1("add", (&trio[0], &trio[1]))?,
                )
                    .into_pyobject(py)?
                    .into_any(),
            );
        }
        let mut bad = sorted_cuts.is_empty();
        if !bad {
            for span in &spans {
                let pair = unpack_n(span, 2)?;
                if pair[0].lt(off)?
                    || op
                        .call_method1(
                            "gt",
                            (
                                &pair[1],
                                op.call_method1("add", (off, size))?,
                            ),
                        )?
                        .is_truthy()?
                {
                    bad = true;
                    break;
                }
            }
        }
        if !bad {
            for (k, span) in spans.iter().enumerate() {
                let pair = unpack_n(span, 2)?;
                let rest: Vec<Bound<'_, PyAny>> = spans
                    [k + 1..]
                    .to_vec();
                for other in &rest {
                    let opair = unpack_n(other, 2)?;
                    if opair[0].lt(&pair[1])?
                        && pair[0].lt(&opair[1])?
                    {
                        bad = true;
                        break;
                    }
                }
                if bad {
                    break;
                }
            }
        }
        if bad {
            carved.push(
                (kind.clone(), off.clone(), size.clone())
                    .into_pyobject(py)?
                    .into_any(),
            );
            continue;
        }
        let mut cursor = off.clone();
        for (span, cut) in spans.iter().zip(sorted_cuts.iter()) {
            let pair = unpack_n(span, 2)?;
            let trio = unpack_n(cut, 3)?;
            if pair[0].gt(&cursor)? {
                carved.push(
                    (
                        kind.clone(),
                        cursor.clone(),
                        op.call_method1(
                            "sub",
                            (&pair[0], &cursor),
                        )?,
                    )
                        .into_pyobject(py)?
                        .into_any(),
                );
            }
            carved.push(
                (
                    trio[2].clone(),
                    pair[0].clone(),
                    op.call_method1("sub", (&pair[1], &pair[0]))?,
                )
                    .into_pyobject(py)?
                    .into_any(),
            );
            cursor = pair[1].clone();
        }
        if cursor.lt(&op.call_method1("add", (off, size))?)? {
            carved.push(
                (
                    kind.clone(),
                    cursor.clone(),
                    op.call_method1(
                        "sub",
                        (
                            op.call_method1("add", (off, size))?,
                            &cursor,
                        ),
                    )?,
                )
                    .into_pyobject(py)?
                    .into_any(),
            );
        }
    }
    Ok(carved.into_iter().map(|b| b.unbind()).collect())
}

/// `unit_reconstruct.refine_global_items` twin.
///
/// Filler refinement with unit-evidenced kinds
/// (the covering-item search is a manual
/// next-with-default; carves tile exactly).
#[pyfunction]
#[pyo3(signature = (global_items, evidence, word_cells = None))]
fn refine_global_items(
    py: Python<'_>,
    global_items: &Bound<'_, PyAny>,
    evidence: &Bound<'_, PyAny>,
    word_cells: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<Vec<Py<PyAny>>>> {
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    for kind in evidence.call_method0("values")?.try_iter()? {
        let kind = kind?;
        if !(kind.eq("word")?
            || kind.eq("integer")?
            || kind.eq("pointer")?
            || kind.eq("byte")?)
        {
            return Ok(None);
        }
    }
    let items = builtins.call_method1("list", (global_items,))?;
    let filler_hits = PyDict::new(py);
    for entry in evidence.call_method0("items")?.try_iter()? {
        let pair = unpack_n(&entry?, 2)?;
        let (offset, kind) = (&pair[0], &pair[1]);
        let mut pos: Option<usize> = None;
        for (n, item) in items.try_iter()?.enumerate() {
            let trio = unpack_n(&item?, 3)?;
            if op.call_method1("le", (&trio[1], offset))?.is_truthy()?
                && op
                    .call_method1(
                        "lt",
                        (
                            offset,
                            op.call_method1(
                                "add",
                                (&trio[1], &trio[2]),
                            )?,
                        ),
                    )?
                    .is_truthy()?
            {
                pos = Some(n);
                break;
            }
        }
        let pos = match pos {
            Some(p) => p,
            None => return Ok(None),
        };
        let trio = unpack_n(&items.get_item(pos)?, 3)?;
        if kind.eq("byte")? && trio[0].ne("filler")? {
            continue;
        }
        if trio[0].eq("filler")? {
            filler_hits
                .call_method(
                    "setdefault",
                    (pos, pyo3::types::PyList::empty(py)),
                    None,
                )?
                .call_method1(
                    "append",
                    ((offset.clone(), kind.clone())
                        .into_pyobject(py)?,),
                )?;
        } else if trio[0].eq("integer")? {
            continue;
        } else if trio[0].eq("word")? && kind.eq("word")? {
            continue;
        } else if trio[0].eq("word")? && kind.eq("integer")? {
            let cell = unpack_n(&items.get_item(pos)?, 3)?;
            if offset.ne(&cell[1])? || cell[2].ne(2)? {
                return Ok(None);
            }
            items.set_item(
                pos,
                ("integer", cell[1].clone(), cell[2].clone())
                    .into_pyobject(py)?
                    .into_any(),
            )?;
        } else if trio[0].eq("pointer")? {
            if kind.ne("pointer")? {
                return Ok(None);
            }
            continue;
        } else if trio[0].eq("bytes")? {
            continue;
        } else if trio[0].eq("longint")? {
            continue;
        } else {
            return Ok(None);
        }
    }
    let mut out: Vec<Bound<'_, PyAny>> = Vec::new();
    for (pos, item) in items.try_iter()?.enumerate() {
        let trio = unpack_n(&item?, 3)?;
        let (kind, off, size) = (&trio[0], &trio[1], &trio[2]);
        if !op
            .call_method1("contains", (&filler_hits, pos))?
            .is_truthy()?
        {
            out.push(
                (kind.clone(), off.clone(), size.clone())
                    .into_pyobject(py)?
                    .into_any(),
            );
            continue;
        }
        let mut cursor = off.clone();
        let hits: Vec<Bound<'_, PyAny>> = builtins
            .call_method1(
                "sorted",
                (filler_hits.as_any().get_item(pos)?,),
            )?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        for hit in &hits {
            let hpair = unpack_n(hit, 2)?;
            let (target, mut name) = (&hpair[0], hpair[1].clone());
            let width: i64 = if name.eq("pointer")? {
                4
            } else if name.eq("byte")? {
                1
            } else {
                2
            };
            if name.eq("byte")? {
                if target.lt(&cursor)?
                    || op
                        .call_method1(
                            "gt",
                            (
                                op.call_method1(
                                    "add",
                                    (target, width),
                                )?,
                                op.call_method1("add", (off, size))?,
                            ),
                        )?
                        .is_truthy()?
                {
                    continue;
                }
            } else if target.lt(&cursor)?
                || op
                    .call_method1(
                        "gt",
                        (
                            op.call_method1("add", (target, width))?,
                            op.call_method1("add", (off, size))?,
                        ),
                    )?
                    .is_truthy()?
                || op
                    .call_method1("mod", (target, 2))?
                    .is_truthy()?
            {
                return Ok(None);
            }
            if name.eq("word")?
                && !word_cells.is_none()
                && !op
                    .call_method1(
                        "contains",
                        (word_cells, target),
                    )?
                    .is_truthy()?
            {
                name = "integer".into_pyobject(py)?.into_any();
            }
            if target.gt(&cursor)? {
                out.push(
                    (
                        "filler",
                        cursor.clone(),
                        op.call_method1("sub", (target, &cursor))?,
                    )
                        .into_pyobject(py)?
                        .into_any(),
                );
            }
            out.push(
                (name, target.clone(), width)
                    .into_pyobject(py)?
                    .into_any(),
            );
            cursor = op.call_method1("add", (target, width))?;
        }
        if cursor.lt(&op.call_method1("add", (off, size))?)? {
            out.push(
                (
                    "filler",
                    cursor.clone(),
                    op.call_method1(
                        "sub",
                        (
                            op.call_method1("add", (off, size))?,
                            &cursor,
                        ),
                    )?,
                )
                    .into_pyobject(py)?
                    .into_any(),
            );
        }
    }
    Ok(Some(out.into_iter().map(|b| b.unbind()).collect()))
}

/// `unit_reconstruct._split_span_shell` twin.
///
/// Shell cut points for one span (head/check/sub
/// ladder plus the epilogue pairing rules; the
/// 7-tuple keeps `_py` order).
#[pyfunction]
#[pyo3(signature = (insns, start, end, system_seg, near = false))]
fn split_span_shell(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    start: &Bound<'_, PyAny>,
    end: &Bound<'_, PyAny>,
    system_seg: &Bound<'_, PyAny>,
    near: bool,
) -> PyResult<
    Option<(
        Py<PyAny>,
        Py<PyAny>,
        Py<PyAny>,
        Py<PyAny>,
        Py<PyAny>,
        Py<PyAny>,
        Py<PyAny>,
    )>,
> {
    use pyo3::types::PyBytes;
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let builtins = py.import("builtins")?;
    if insns.len()? < 3 {
        return Ok(None);
    }
    let enter = insns.get_item(0)?.getattr("id")?.eq(
        uc.getattr("X86_INS_ENTER")?,
    )?
        && insns.get_item(0)?.getattr("raw")?.len()? == 4
        && insns.get_item(0)?.getattr("raw")?.get_item(3)?.eq(0)?;
    if !enter
        && !(insns
            .get_item(0)?
            .getattr("raw")?
            .eq(PyBytes::new(py, b"\x55"))?
            && insns
                .get_item(1)?
                .getattr("raw")?
                .eq(PyBytes::new(py, b"\x89\xE5"))?)
    {
        return Ok(None);
    }
    if insns.get_item(0)?.getattr("addr")?.ne(start)?
        || insns.get_item(-1)?.getattr("end")?.ne(end)?
    {
        return Ok(None);
    }
    let tail = insns.get_item(
        py.get_type::<pyo3::types::PySlice>().call1((
            1,
            py.None(),
            py.None(),
        ))?,
    )?;
    for pair in builtins
        .call_method("zip", (insns, &tail), None)?
        .try_iter()?
    {
        let two = unpack_n(&pair?, 2)?;
        if two[0].getattr("end")?.ne(two[1].getattr("addr")?)? {
            return Ok(None);
        }
    }
    let mut pos: usize = if enter { 1 } else { 2 };
    let mut check_off: Bound<'_, PyAny> =
        py.None().into_bound(py).into_any();
    let mut mov_size: Option<Bound<'_, PyAny>> = None;
    if !enter && pos + 1 < insns.len()? {
        let setup = insns.get_item(pos)?;
        let call = insns.get_item(pos + 1)?;
        if call.getattr("raw")?.len()? == 5
            && !call.getattr("far_call")?.is_none()
            && call
                .getattr("far_call")?
                .get_item(0)?
                .eq(system_seg)?
        {
            if setup.getattr("raw")?.eq(PyBytes::new(py, b"\x31\xC0"))?
            {
                mov_size =
                    Some(0i64.into_pyobject(py)?.into_any());
            } else if setup
                .getattr("raw")?
                .get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        py.None(),
                        1,
                        py.None(),
                    ))?,
                )?
                .eq(PyBytes::new(py, b"\xB8"))?
                && setup.getattr("raw")?.len()? == 3
            {
                mov_size = Some(
                    builtins
                        .getattr("int")?
                        .getattr("from_bytes")?
                        .call1((
                            setup.getattr("raw")?.get_item(
                                py.get_type::<pyo3::types::PySlice>()
                                    .call1((1, 3, py.None()))?,
                            )?,
                            "little",
                        ))?,
                );
            }
            if mov_size.is_some() {
                check_off =
                    call.getattr("far_call")?.get_item(1)?;
                pos += 2;
            }
        }
    }
    let check_end = if pos < insns.len()? {
        insns.get_item(pos)?.getattr("addr")?
    } else {
        end.clone()
    };
    let mut sub_sp = if enter {
        builtins.getattr("int")?.getattr("from_bytes")?.call1((
            insns.get_item(0)?.getattr("raw")?.get_item(
                py.get_type::<pyo3::types::PySlice>()
                    .call1((1, 3, py.None()))?,
            )?,
            "little",
        ))?
    } else {
        0i64.into_pyobject(py)?.into_any()
    };
    let mut sub_end = check_end.clone();
    if !enter
        && pos < insns.len()?
        && insns
            .get_item(pos)?
            .getattr("raw")?
            .get_item(
                py.get_type::<pyo3::types::PySlice>().call1((
                    py.None(),
                    2,
                    py.None(),
                ))?,
            )?
            .eq(PyBytes::new(py, b"\x81\xEC"))?
        && insns.get_item(pos)?.getattr("raw")?.len()? == 4
    {
        sub_sp =
            builtins.getattr("int")?.getattr("from_bytes")?.call1((
                insns.get_item(pos)?.getattr("raw")?.get_item(
                    py.get_type::<pyo3::types::PySlice>()
                        .call1((2, 4, py.None()))?,
                )?,
                "little",
            ))?;
        pos += 1;
        sub_end = if pos < insns.len()? {
            insns.get_item(pos)?.getattr("addr")?
        } else {
            end.clone()
        };
    } else if !enter
        && pos < insns.len()?
        && insns
            .get_item(pos)?
            .getattr("raw")?
            .get_item(
                py.get_type::<pyo3::types::PySlice>().call1((
                    py.None(),
                    2,
                    py.None(),
                ))?,
            )?
            .eq(PyBytes::new(py, b"\x83\xEC"))?
        && insns.get_item(pos)?.getattr("raw")?.len()? == 3
    {
        sub_sp = insns.get_item(pos)?.getattr("raw")?.get_item(2)?;
        pos += 1;
        sub_end = if pos < insns.len()? {
            insns.get_item(pos)?.getattr("addr")?
        } else {
            end.clone()
        };
    }
    if let Some(ms) = &mov_size {
        if ms.ne(&sub_sp)? {
            return Ok(None);
        }
    }
    if insns.len()? - pos < 2 {
        return Ok(None);
    }
    let last = insns.get_item(-1)?;
    let (ret_op, retn_op) = if near {
        (b"\xC3".as_slice(), b"\xC2".as_slice())
    } else {
        (b"\xCB".as_slice(), b"\xCA".as_slice())
    };
    let mut ret: Bound<'_, PyAny> =
        0i64.into_pyobject(py)?.into_any();
    if last.getattr("raw")?.eq(PyBytes::new(py, ret_op))? {
        // NOTE: `ret` stays 0, like `_py`.
    } else if last.getattr("raw")?.len()? == 3
        && last
            .getattr("raw")?
            .get_item(
                py.get_type::<pyo3::types::PySlice>().call1((
                    py.None(),
                    1,
                    py.None(),
                ))?,
            )?
            .eq(PyBytes::new(py, retn_op))?
    {
        ret = builtins.getattr("int")?.getattr("from_bytes")?.call1((
            last.getattr("raw")?.get_item(
                py.get_type::<pyo3::types::PySlice>()
                    .call1((1, 3, py.None()))?,
            )?,
            "little",
        ))?;
    } else {
        return Ok(None);
    }
    let far = !near;
    let prev = insns.get_item(-2)?;
    let mut epi_start: Bound<'_, PyAny>;
    if prev.getattr("raw")?.eq(PyBytes::new(py, b"\xC9"))? {
        epi_start = prev.getattr("addr")?;
    } else if prev.getattr("raw")?.eq(PyBytes::new(py, b"\x5D"))? {
        epi_start = prev.getattr("addr")?;
        let mut has_mov_sp = false;
        if insns.len()? >= 3
            && pos <= insns.len()? - 3
            && insns
                .get_item(-3)?
                .getattr("raw")?
                .eq(PyBytes::new(py, b"\x89\xEC"))?
        {
            epi_start = insns.get_item(-3)?.getattr("addr")?;
            has_mov_sp = true;
        }
        if has_mov_sp != sub_sp.is_truthy()? {
            return Ok(None);
        }
    } else {
        return Ok(None);
    }
    if sub_end.gt(&epi_start)? {
        return Ok(None);
    }
    let far_obj = if far {
        pyo3::types::PyBool::new(py, true).to_owned().into_any()
    } else {
        pyo3::types::PyBool::new(py, false).to_owned().into_any()
    };
    Ok(Some((
        check_end.unbind(),
        sub_end.unbind(),
        epi_start.unbind(),
        check_off.unbind(),
        sub_sp.unbind(),
        ret.unbind(),
        far_obj.unbind(),
    )))
}

/// The `_asm_block` inner `proc_call` as a helper.
///
/// Same-unit near-call spelling (the closure
/// captures ride as explicit params).
fn asm_proc_call<'py>(
    py: Python<'py>,
    uc: &Bound<'py, PyAny>,
    op: &Bound<'py, PyAny>,
    builtins: &Bound<'py, PyAny>,
    ins: &Bound<'py, PyAny>,
    proc_starts: &Bound<'py, PyAny>,
    rendered: &Bound<'py, PyAny>,
    unit_entries: &Bound<'py, PyAny>,
    own_para: &Bound<'py, PyAny>,
) -> PyResult<Option<Bound<'py, PyAny>>> {
    use pyo3::types::PyBytes;
    if ins.getattr("id")?.ne(uc.getattr("X86_INS_CALL")?)?
        || uc
            .getattr("_has_pfx")?
            .call1((
                ins.getattr("raw")?,
                PyBytes::new(py, b"\xf2"),
            ))?
            .is_truthy()?
        || ins.getattr("raw")?.len()? != 3
        || ins.getattr("reloc")?.is_truthy()?
    {
        return Ok(None);
    }
    let target = ins.getattr("branch_target")?;
    if target.is_none()
        || !op
            .call_method1("contains", (proc_starts, &target,))?
            .is_truthy()?
        || op
            .call_method1("contains", (rendered, &target,))?
            .is_truthy()?
    {
        return Ok(None);
    }
    let name = if !own_para.is_none() {
        unit_entries
            .call_method(
                "get",
                (own_para, PyDict::new(py)),
                None,
            )?
            .call_method(
                "get",
                (
                    &target,
                    op.call_method1(
                        "add",
                        (
                            "P",
                            builtins.call_method1(
                                "format",
                                (&target, "04X"),
                            )?,
                        ),
                    )?,
                ),
                None,
            )?
    } else {
        op.call_method1(
            "add",
            (
                "P",
                builtins.call_method1("format", (&target, "04X"))?,
            ),
        )?
    };
    Ok(Some(op.call_method1(
        "add",
        (
            "call near ptr ",
            builtins.call_method1("format", (&name, ""))?,
        ),
    )?))
}

/// The `_asm_block` inner `rendered_line` as a helper.
fn asm_rendered_line<'py>(
    py: Python<'py>,
    uc: &Bound<'py, PyAny>,
    op: &Bound<'py, PyAny>,
    ins: &Bound<'py, PyAny>,
    rendered: &Bound<'py, PyAny>,
    system_seg: &Bound<'py, PyAny>,
    code_units: &Bound<'py, PyAny>,
    unit_entries: &Bound<'py, PyAny>,
    data_syms: &Bound<'py, PyAny>,
    data_names: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let kwargs = PyDict::new(py);
    kwargs.set_item("unit_entries", unit_entries)?;
    kwargs.set_item("data_syms", data_syms)?;
    kwargs.set_item("data_names", data_names)?;
    let text = op.call_method1(
        "add",
        (
            "    ",
            uc.getattr("basm")?.call(
                (ins, rendered, system_seg, code_units),
                Some(&kwargs),
            )?,
        ),
    )?;
    let refs = if op
        .call_method1("contains", (rendered, ins.getattr("branch_target")?))?
        .is_truthy()?
    {
        (ins.getattr("branch_target")?,).into_pyobject(py)?.into_any()
    } else {
        pyo3::types::PyTuple::empty(py).into_any()
    };
    let lkwargs = PyDict::new(py);
    lkwargs.set_item("stmt", true)?;
    lkwargs.set_item("nbytes", ins.getattr("raw")?.len()?)?;
    lkwargs.set_item("insn", ins)?;
    lkwargs.set_item(
        "span",
        (ins.getattr("addr")?, ins.getattr("end")?)
            .into_pyobject(py)?,
    )?;
    lkwargs.set_item("refs", refs)?;
    Ok(uc.getattr("_Line")?.call((text,), Some(&lkwargs))?)
}

/// `unit_reconstruct._asm_block` twin.
///
/// One BASM statement as identity-bearing lines
/// (nested spellers ride as helpers; the shortener
/// and verdict arms keep `_py` order).
#[pyfunction]
#[pyo3(signature = (insns, code_units, unit_entries, system_seg, pascal_labels = None, proc_starts = None, own_para = None, data_syms = None, data_names = None))]
fn asm_block(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    code_units: &Bound<'_, PyAny>,
    unit_entries: &Bound<'_, PyAny>,
    system_seg: &Bound<'_, PyAny>,
    pascal_labels: Option<&Bound<'_, PyAny>>,
    proc_starts: Option<&Bound<'_, PyAny>>,
    own_para: Option<&Bound<'_, PyAny>>,
    data_syms: Option<&Bound<'_, PyAny>>,
    data_names: Option<&Bound<'_, PyAny>>,
) -> PyResult<Vec<Py<PyAny>>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    if !insns.is_truthy()? {
        return Ok(vec![]);
    }
    let labels_arg: Bound<'_, PyAny> = match pascal_labels {
        Some(l) if l.is_truthy()? => l.clone(),
        _ => PyDict::new(py).into_any(),
    };
    let starts_arg: Bound<'_, PyAny> = match proc_starts {
        Some(s) if s.is_truthy()? => s.clone(),
        _ => pyo3::types::PyFrozenSet::empty(py)?.into_any(),
    };
    let own: Bound<'_, PyAny> = match own_para {
        Some(o) => o.clone(),
        None => py.None().into_bound(py).into_any(),
    };
    let syms: Bound<'_, PyAny> = match data_syms {
        Some(s) => s.clone(),
        None => py.None().into_bound(py).into_any(),
    };
    let names: Bound<'_, PyAny> = match data_names {
        Some(s) => s.clone(),
        None => py.None().into_bound(py).into_any(),
    };
    let mut starts: Vec<Bound<'_, PyAny>> = Vec::new();
    for item in insns.try_iter()? {
        starts.push(item?.getattr("addr")?);
    }
    let starts = pyo3::types::PySet::new(py, starts)?;
    let end = insns.get_item(-1)?.getattr("end")?;
    let mut targets: Vec<Bound<'_, PyAny>> = Vec::new();
    for item in insns.try_iter()? {
        let ins = item?;
        if !ins.getattr("branch_target")?.is_none() {
            targets.push(ins.getattr("branch_target")?);
        }
    }
    let branch_targets = pyo3::types::PySet::new(py, targets)?;
    let mut local: Vec<Bound<'_, PyAny>> = Vec::new();
    for target in branch_targets.try_iter()? {
        let target = target?;
        if (op
            .call_method1("contains", (&starts, &target,))?
            .is_truthy()?
            || target.eq(&end)?)
            && !op
                .call_method1("contains", (&labels_arg, &target,))?
                .is_truthy()?
        {
            local.push(target);
        }
    }
    // NOTE: `_py` iterates the local-targets
    // SET for the dict comp (its own rehash), so
    // the twin builds that set first - dict order
    // then matches exactly.
    let local_set = pyo3::types::PySet::new(py, local)?;
    let labels = PyDict::new(py);
    for target in local_set.try_iter()? {
        let target = target?;
        labels.set_item(
            &target,
            op.call_method1(
                "add",
                (
                    "@L",
                    builtins.call_method1(
                        "format",
                        (&target, "04X"),
                    )?,
                ),
            )?,
        )?;
    }
    let rendered = builtins.call_method1("dict", (&labels,))?;
    rendered.call_method1("update", (&labels_arg,))?;
    let first_kwargs = PyDict::new(py);
    first_kwargs.set_item("stmt", true)?;
    let mut lines: Vec<Bound<'_, PyAny>> = vec![
        uc.getattr("_Line")?.call(("  asm",), Some(&first_kwargs))?,
    ];
    for item in insns.try_iter()? {
        let ins = item?;
        if op
            .call_method1(
                "contains",
                (labels.as_any(), ins.getattr("addr")?),
            )?
            .is_truthy()?
        {
            let text = op.call_method1(
                "add",
                (
                    "    ",
                    op.call_method1(
                        "add",
                        (
                            builtins.call_method1(
                                "format",
                                (
                                    labels
                                        .as_any()
                                        .get_item(ins.getattr("addr")?)?,
                                    "",
                                ),
                            )?,
                            ":",
                        ),
                    )?,
                ),
            )?;
            let kwargs = PyDict::new(py);
            kwargs.set_item("stmt", true)?;
            lines.push(
                uc.getattr("_Line")?.call((text,), Some(&kwargs))?,
            );
        }
        let proc = asm_proc_call(
            py,
            &uc,
            &op,
            &builtins,
            &ins,
            &starts_arg,
            &rendered,
            unit_entries,
            &own,
        )?;
        if let Some(proc) = proc {
            let text = op.call_method1(
                "add",
                (
                    "    ",
                    builtins.call_method1("format", (&proc, ""))?,
                ),
            )?;
            let kwargs = PyDict::new(py);
            kwargs.set_item("stmt", true)?;
            kwargs.set_item("nbytes", ins.getattr("raw")?.len()?)?;
            kwargs.set_item("insn", &ins)?;
            kwargs.set_item(
                "span",
                (ins.getattr("addr")?, ins.getattr("end")?)
                    .into_pyobject(py)?,
            )?;
            lines.push(
                uc.getattr("_Line")?.call((text,), Some(&kwargs))?,
            );
            continue;
        }
        if ins.getattr("id")?.eq(0)?
            || (!ins.getattr("branch_target")?.is_none()
                && !op
                    .call_method1(
                        "contains",
                        (
                            &rendered,
                            ins.getattr("branch_target")?,
                        ),
                    )?
                    .is_truthy()?)
        {
            let text = op.call_method1(
                "add",
                (
                    "    ",
                    builtins.call_method1(
                        "format",
                        (
                            uc.getattr("_raw_db")?.call1((&ins,))?,
                            "",
                        ),
                    )?,
                ),
            )?;
            let kwargs = PyDict::new(py);
            kwargs.set_item("stmt", true)?;
            kwargs.set_item("nbytes", ins.getattr("raw")?.len()?)?;
            let mut db_line =
                uc.getattr("_Line")?.call((text,), Some(&kwargs))?;
            if ins.getattr("id")?.ne(0)?
                && uc
                    .getattr("comments_enabled")?
                    .call0()?
                    .is_truthy()?
            {
                let out_reason =
                    uc.getattr("db_note")?.call1((
                        &ins,
                        &rendered,
                        system_seg,
                    ))?;
                if !out_reason.is_none() {
                    let trailed = uc.getattr("_trailing_note")?.call1((
                        db_line.getattr("text")?,
                        ins.getattr("text")?,
                        &out_reason,
                        120,
                    ))?;
                    if !trailed.is_none() {
                        let rkwargs = PyDict::new(py);
                        rkwargs.set_item("text", trailed)?;
                        db_line = uc.getattr("replace")?.call(
                            (&db_line,),
                            Some(&rkwargs),
                        )?;
                    }
                }
            }
            lines.push(db_line);
            continue;
        }
        if !ins.getattr("branch_target")?.is_none()
            && uc
                .getattr("shortenable_jump")?
                .call1((&ins,))?
                .is_truthy()?
            && op
                .call_method1(
                    "contains",
                    (&rendered, ins.getattr("branch_target")?),
                )?
                .is_truthy()?
        {
            let mut disp = op.call_method1(
                "and_",
                (
                    op.call_method1(
                        "sub",
                        (
                            ins.getattr("branch_target")?,
                            ins.getattr("end")?,
                        ),
                    )?,
                    0xFFFF,
                ),
            )?;
            if disp.ge(0x8000)? {
                disp = op.call_method1("sub", (&disp, 0x10000))?;
            }
            if builtins
                .call_method1("abs", (&disp,))?
                .gt(127)?
            {
                lines.push(asm_rendered_line(
                    py,
                    &uc,
                    &op,
                    &ins,
                    &rendered,
                    system_seg,
                    code_units,
                    unit_entries,
                    &syms,
                    &names,
                )?);
                continue;
            }
        }
        let db_reason = uc.getattr("db_note")?.call1((
            &ins,
            &rendered,
            system_seg,
        ))?;
        if !db_reason.is_none() && ins.getattr("far_call")?.is_none() {
            let text = op.call_method1(
                "add",
                (
                    "    ",
                    builtins.call_method1(
                        "format",
                        (
                            uc.getattr("_raw_db")?.call1((&ins,))?,
                            "",
                        ),
                    )?,
                ),
            )?;
            let kwargs = PyDict::new(py);
            kwargs.set_item("stmt", true)?;
            kwargs.set_item("nbytes", ins.getattr("raw")?.len()?)?;
            let mut db_line =
                uc.getattr("_Line")?.call((text,), Some(&kwargs))?;
            if uc
                .getattr("comments_enabled")?
                .call0()?
                .is_truthy()?
            {
                let trailed = uc.getattr("_trailing_note")?.call1((
                    db_line.getattr("text")?,
                    ins.getattr("text")?,
                    &db_reason,
                    120,
                ))?;
                if !trailed.is_none() {
                    let rkwargs = PyDict::new(py);
                    rkwargs.set_item("text", trailed)?;
                    db_line = uc.getattr("replace")?.call(
                        (&db_line,),
                        Some(&rkwargs),
                    )?;
                }
            }
            lines.push(db_line);
            continue;
        }
        let mut line = asm_rendered_line(
            py,
            &uc,
            &op,
            &ins,
            &rendered,
            system_seg,
            code_units,
            unit_entries,
            &syms,
            &names,
        )?;
        if (ins.getattr("id")?.eq(uc.getattr("X86_INS_INT")?)?
            || ins.getattr("id")?.eq(uc.getattr("X86_INS_INT3")?)?)
            && uc.getattr("comments_enabled")?.call0()?.is_truthy()?
        {
            let verdict = op.call_method1(
                "add",
                (
                    builtins.call_method1(
                        "format",
                        (line.getattr("text")?, ""),
                    )?,
                    " { non-liftable, no pure Pascal spelling }",
                ),
            )?;
            if verdict.len()? <= 120 {
                let rkwargs = PyDict::new(py);
                rkwargs.set_item("text", &verdict)?;
                line = uc.getattr("replace")?.call(
                    (&line,),
                    Some(&rkwargs),
                )?;
            }
        }
        lines.push(line);
    }
    if op
        .call_method1("contains", (labels.as_any(), &end,))?
        .is_truthy()?
    {
        let text = op.call_method1(
            "add",
            (
                "    ",
                op.call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (
                                labels.as_any().get_item(&end)?,
                                "",
                            ),
                        )?,
                        ":",
                    ),
                )?,
            ),
        )?;
        let kwargs = PyDict::new(py);
        kwargs.set_item("stmt", true)?;
        lines.push(
            uc.getattr("_Line")?.call((text,), Some(&kwargs))?,
        );
    }
    let end_kwargs = PyDict::new(py);
    end_kwargs.set_item("stmt", true)?;
    lines.push(
        uc.getattr("_Line")?.call(("  end;",), Some(&end_kwargs))?,
    );
    Ok(lines.into_iter().map(|b| b.unbind()).collect())
}

/// The `_global_record` inner `note` as a helper.
fn global_note<'py>(
    py: Python<'py>,
    op: &Bound<'py, PyAny>,
    builtins: &Bound<'py, PyAny>,
    notes: bool,
    text: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    if notes {
        Ok(op.call_method1(
            "add",
            (
                " ",
                builtins.call_method1("format", (text, ""))?,
            ),
        )?)
    } else {
        Ok("".into_pyobject(py)?.into_any())
    }
}

/// `unit_reconstruct._global_record` twin.
///
/// Plain-var spelling of the main data layout
/// (gap/item/overlay arms with the exact note
/// texts; the kind table subscripts for real).
#[pyfunction]
#[pyo3(signature = (items, base = None, skip = None, pointer_layouts = None, table_layouts = None, record_layouts = None))]
fn global_record(
    py: Python<'_>,
    items: &Bound<'_, PyAny>,
    base: Option<&Bound<'_, PyAny>>,
    skip: Option<&Bound<'_, PyAny>>,
    pointer_layouts: Option<&Bound<'_, PyAny>>,
    table_layouts: Option<&Bound<'_, PyAny>>,
    record_layouts: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<(Vec<Py<PyAny>>, Py<PyAny>, Py<PyAny>)>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    // NOTE: omitted `base`/`skip` read 0x52 and an
    // empty frozenset (no in-tree caller passes
    // None; `_py` would compare None and raise).
    let base_val: Bound<'_, PyAny> = match base {
        Some(b) => b.clone(),
        None => 0x52i64.into_pyobject(py)?.into_any(),
    };
    let skip_val: Bound<'_, PyAny> = match skip {
        Some(s) => s.clone(),
        None => pyo3::types::PyFrozenSet::empty(py)?.into_any(),
    };
    let mut fields: Vec<Bound<'_, PyAny>> = Vec::new();
    let names = PyDict::new(py);
    let common_types =
        uc.getattr("gap_filler_types")?.call1((items,))?;
    let possibly_padding = uc
        .getattr("padding_filler_offsets")?
        .call1((items, &skip_val))?;
    let mut cursor = base_val.clone();
    let notes = uc
        .getattr("comments_enabled")?
        .call0()?
        .is_truthy()?;
    if !items.is_truthy()? {
        return Ok(Some((
            vec![],
            PyDict::new(py).into_any().unbind(),
            base_val.unbind(),
        )));
    }
    for item in items.try_iter()? {
        let trio = unpack_n(&item?, 3)?;
        let (kind, offset, size) = (&trio[0], &trio[1], &trio[2]);
        if kind.eq("pad")?
            && offset.eq(0x50)?
            && base_val.eq(0x52)?
        {
            continue;
        }
        if offset.lt(&base_val)? {
            continue;
        }
        if offset.lt(&cursor)?
            || op.call_method1("le", (size, 0))?.is_truthy()?
        {
            return Ok(None);
        }
        if offset.gt(&cursor)? {
            let gap = op.call_method1("sub", (offset, &cursor))?;
            if gap.gt(1)?
                && op
                    .call_method1("mod", (&cursor, 2))?
                    .is_truthy()?
            {
                // `  F{cursor:04X}: {gap_filler_type(1, items)};`
                // plus the gap note.
                let scalar = uc
                    .getattr("gap_filler_type")?
                    .call1((1, items))?;
                let head = op.call_method1(
                    "add",
                    (
                        "  F",
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (&cursor, "04X"),
                                )?,
                                op.call_method1(
                                    "add",
                                    (
                                        ": ",
                                        op.call_method1(
                                            "add",
                                            (
                                                builtins.call_method1(
                                                    "format",
                                                    (&scalar, ""),
                                                )?,
                                                ";",
                                            ),
                                        )?,
                                    ),
                                )?,
                            ),
                        )?,
                    ),
                )?;
                let note_text = op.call_method1(
                    "add",
                    (
                        "{ unreferenced gap at ds:",
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (&cursor, "04X"),
                                )?,
                                "h }",
                            ),
                        )?,
                    ),
                )?;
                let note =
                    global_note(py, &op, &builtins, notes, &note_text)?;
                fields.push(op.call_method1("add", (&head, &note))?);
                // `  F{cursor + 1:04X}: array[0..{gap - 2}] of Byte;`
                let run = op.call_method1(
                    "add",
                    (
                        "  F",
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (
                                        op.call_method1(
                                            "add",
                                            (&cursor, 1),
                                        )?,
                                        "04X",
                                    ),
                                )?,
                                op.call_method1(
                                    "add",
                                    (
                                        ": array[0..",
                                        op.call_method1(
                                            "add",
                                            (
                                                builtins.call_method1(
                                                    "format",
                                                    (
                                                        op.call_method1(
                                                            "sub",
                                                            (&gap, 2),
                                                        )?,
                                                        "",
                                                    ),
                                                )?,
                                                "] of Byte;",
                                            ),
                                        )?,
                                    ),
                                )?,
                            ),
                        )?,
                    ),
                )?;
                fields.push(run);
            } else {
                let hit =
                    common_types.call_method1("get", (&gap,))?;
                let mut type_name = if hit.is_truthy()? {
                    hit
                } else {
                    uc.getattr("gap_filler_type")?.call1((&gap,))?
                };
                if type_name.is_none() {
                    type_name = op.call_method1(
                        "add",
                        (
                            "array[0..",
                            op.call_method1(
                                "add",
                                (
                                    builtins.call_method1(
                                        "format",
                                        (
                                            op.call_method1(
                                                "sub",
                                                (&gap, 1),
                                            )?,
                                            "",
                                        ),
                                    )?,
                                    "] of Byte",
                                ),
                            )?,
                        ),
                    )?;
                }
                let head = op.call_method1(
                    "add",
                    (
                        "  F",
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (&cursor, "04X"),
                                )?,
                                op.call_method1(
                                    "add",
                                    (
                                        ": ",
                                        op.call_method1(
                                            "add",
                                            (
                                                builtins.call_method1(
                                                    "format",
                                                    (&type_name, ""),
                                                )?,
                                                ";",
                                            ),
                                        )?,
                                    ),
                                )?,
                            ),
                        )?,
                    ),
                )?;
                let note_text = op.call_method1(
                    "add",
                    (
                        "{ unreferenced gap at ds:",
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (&cursor, "04X"),
                                )?,
                                "h }",
                            ),
                        )?,
                    ),
                )?;
                let note =
                    global_note(py, &op, &builtins, notes, &note_text)?;
                fields.push(op.call_method1("add", (&head, &note))?);
            }
        }
        let (name, mut type_name);
        if kind.eq("word")?
            || kind.eq("integer")?
            || kind.eq("longint")?
            || kind.eq("string")?
            || kind.eq("text")?
            || kind.eq("file")?
        {
            name = op.call_method1(
                "add",
                (
                    "G",
                    builtins.call_method1("format", (offset, "04X"))?,
                ),
            )?;
            if kind.eq("string")? && size.ne(256)? {
                type_name = op.call_method1(
                    "add",
                    (
                        "string[",
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (
                                        op.call_method1(
                                            "sub",
                                            (size, 1),
                                        )?,
                                        "",
                                    ),
                                )?,
                                "]",
                            ),
                        )?,
                    ),
                )?;
            } else {
                let table = PyDict::new(py);
                table.set_item("word", "Word")?;
                table.set_item("integer", "Integer")?;
                table.set_item("longint", "LongInt")?;
                table.set_item("string", "string")?;
                table.set_item("text", "Text")?;
                table.set_item("file", "file")?;
                type_name = table.as_any().get_item(kind)?;
            }
            names.set_item(
                offset,
                (name.clone(), kind.clone()).into_pyobject(py)?,
            )?;
        } else if kind.eq("table")? {
            let layouts = match table_layouts {
                Some(t) if t.is_truthy()? => t.clone(),
                _ => PyDict::new(py).into_any(),
            };
            let layout = layouts.call_method1("get", (offset,))?;
            if layout.is_none() {
                return Ok(None);
            }
            let quad = unpack_n(&layout, 4)?;
            let (count, stride, elem, capacity) =
                (&quad[0], &quad[1], &quad[2], &quad[3]);
            let elem_text;
            if elem.eq("string")? {
                if capacity.is_none()
                    || op
                        .call_method1("add", (capacity, 1))?
                        .ne(stride)?
                {
                    return Ok(None);
                }
                elem_text = op.call_method1(
                    "add",
                    (
                        "string[",
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (capacity, ""),
                                )?,
                                "]",
                            ),
                        )?,
                    ),
                )?;
            } else if elem.eq("byte")? {
                if stride.eq(1)? {
                    elem_text = "Byte".into_pyobject(py)?.into_any();
                } else {
                    elem_text = op.call_method1(
                        "add",
                        (
                            "array[0..",
                            op.call_method1(
                                "add",
                                (
                                    builtins.call_method1(
                                        "format",
                                        (
                                            op.call_method1(
                                                "sub",
                                                (stride, 1),
                                            )?,
                                            "",
                                        ),
                                    )?,
                                    "] of Byte",
                                ),
                            )?,
                        ),
                    )?;
                }
            } else if elem.eq("word")? {
                if stride.ne(2)? {
                    return Ok(None);
                }
                elem_text = "Word".into_pyobject(py)?.into_any();
            } else if elem.eq("integer")? {
                if stride.ne(2)? {
                    return Ok(None);
                }
                elem_text = "Integer".into_pyobject(py)?.into_any();
            } else if elem.eq("pointer")? {
                if stride.ne(4)? {
                    return Ok(None);
                }
                let pl = match pointer_layouts {
                    Some(p) if p.is_truthy()? => p.clone(),
                    _ => PyDict::new(py).into_any(),
                };
                let at = op.call_method1("add", (offset, stride))?;
                let pointer_layout =
                    pl.call_method1("get", (&at,))?;
                if !pointer_layout.is_none() {
                    let got = uc
                        .getattr("pointer_type_decl")?
                        .call1((&at, &pointer_layout))?;
                    if got.is_none() {
                        return Ok(None);
                    }
                    elem_text = op.call_method1(
                        "add",
                        (
                            "^",
                            builtins.call_method1(
                                "format",
                                (got.get_item(0)?, ""),
                            )?,
                        ),
                    )?;
                } else {
                    elem_text =
                        "Pointer".into_pyobject(py)?.into_any();
                }
            } else {
                return Ok(None);
            }
            name = op.call_method1(
                "add",
                (
                    "G",
                    builtins.call_method1("format", (offset, "04X"))?,
                ),
            )?;
            names.set_item(
                offset,
                (name.clone(), kind.clone()).into_pyobject(py)?,
            )?;
            type_name = op.call_method1(
                "add",
                (
                    "array[0..",
                    op.call_method1(
                        "add",
                        (
                            builtins.call_method1(
                                "format",
                                (
                                    op.call_method1(
                                        "sub",
                                        (count, 1),
                                    )?,
                                    "",
                                ),
                            )?,
                            op.call_method1(
                                "add",
                                (
                                    "] of ",
                                    builtins.call_method1(
                                        "format",
                                        (&elem_text, ""),
                                    )?,
                                ),
                            )?,
                        ),
                    )?,
                ),
            )?;
        } else if kind.eq("record")? {
            let layouts = match record_layouts {
                Some(r) if r.is_truthy()? => r.clone(),
                _ => PyDict::new(py).into_any(),
            };
            let layout = layouts.call_method1("get", (offset,))?;
            if layout.is_none() {
                return Ok(None);
            }
            let trio = unpack_n(&layout, 3)?;
            let got = uc
                .getattr("record_type_decl")?
                .call1((offset, &trio[2]))?;
            if got.is_none() {
                return Ok(None);
            }
            let gpair = unpack_n(&got, 2)?;
            name = op.call_method1(
                "add",
                (
                    "G",
                    builtins.call_method1("format", (offset, "04X"))?,
                ),
            )?;
            names.set_item(
                offset,
                (name.clone(), kind.clone()).into_pyobject(py)?,
            )?;
            let lo = uc.getattr("_layout_lo")?.call1((&layout,))?;
            type_name = op.call_method1(
                "add",
                (
                    "array[",
                    op.call_method1(
                        "add",
                        (
                            builtins.call_method1(
                                "format",
                                (&lo, ""),
                            )?,
                            op.call_method1(
                                "add",
                                (
                                    "..",
                                    op.call_method1(
                                        "add",
                                        (
                                            builtins.call_method1(
                                                "format",
                                                (
                                                    op.call_method1(
                                                        "add",
                                                        (
                                                            op.call_method1(
                                                                "sub",
                                                                (
                                                                    &trio[0],
                                                                    1,
                                                                ),
                                                            )?,
                                                            &lo,
                                                        ),
                                                    )?,
                                                    "",
                                                ),
                                            )?,
                                            op.call_method1(
                                                "add",
                                                (
                                                    "] of ",
                                                    builtins.call_method1(
                                                        "format",
                                                        (
                                                            &gpair[0],
                                                            "",
                                                        ),
                                                    )?,
                                                ),
                                            )?,
                                        ),
                                    )?,
                                ),
                            )?,
                        ),
                    )?,
                ),
            )?;
        } else if kind.eq("pointer")? {
            let layouts = match pointer_layouts {
                Some(p) if p.is_truthy()? => p.clone(),
                _ => PyDict::new(py).into_any(),
            };
            let layout = layouts.call_method1("get", (offset,))?;
            name = op.call_method1(
                "add",
                (
                    "G",
                    builtins.call_method1("format", (offset, "04X"))?,
                ),
            )?;
            names.set_item(
                offset,
                (name.clone(), kind.clone()).into_pyobject(py)?,
            )?;
            if layout.is_none() {
                type_name = "Pointer".into_pyobject(py)?.into_any();
            } else {
                let got = uc
                    .getattr("pointer_type_decl")?
                    .call1((offset, &layout))?;
                if got.is_none() {
                    return Ok(None);
                }
                let gpair = unpack_n(&got, 2)?;
                type_name = op.call_method1(
                    "add",
                    (
                        "^",
                        builtins.call_method1(
                            "format",
                            (&gpair[0], ""),
                        )?,
                    ),
                )?;
            }
        } else if kind.eq("pad")? {
            name = op.call_method1(
                "add",
                (
                    "P",
                    builtins.call_method1("format", (offset, "04X"))?,
                ),
            )?;
            type_name = "Word".into_pyobject(py)?.into_any();
        } else {
            if kind.ne("filler")? {
                name = op.call_method1(
                    "add",
                    (
                        "B",
                        builtins.call_method1(
                            "format",
                            (offset, "04X"),
                        )?,
                    ),
                )?;
            } else {
                name = op.call_method1(
                    "add",
                    (
                        "F",
                        builtins.call_method1(
                            "format",
                            (offset, "04X"),
                        )?,
                    ),
                )?;
            }
            if kind.eq("byte")? || kind.eq("shortint")? {
                if kind.eq("shortint")? {
                    type_name =
                        "ShortInt".into_pyobject(py)?.into_any();
                } else {
                    type_name =
                        "Byte".into_pyobject(py)?.into_any();
                }
            } else if kind.eq("shbytes")? {
                type_name = op.call_method1(
                    "add",
                    (
                        "array[0..",
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (
                                        op.call_method1(
                                            "sub",
                                            (size, 1),
                                        )?,
                                        "",
                                    ),
                                )?,
                                "] of ShortInt",
                            ),
                        )?,
                    ),
                )?;
            } else {
                if kind.eq("filler")? {
                    let hit =
                        common_types.call_method1("get", (size,))?;
                    if hit.is_truthy()? {
                        type_name = hit;
                    } else {
                        type_name = uc
                            .getattr("gap_filler_type")?
                            .call1((size,))?;
                    }
                    if type_name.is_none() {
                        type_name = op.call_method1(
                            "add",
                            (
                                "array[0..",
                                op.call_method1(
                                    "add",
                                    (
                                        builtins.call_method1(
                                            "format",
                                            (
                                                op.call_method1(
                                                    "sub",
                                                    (size, 1),
                                                )?,
                                                "",
                                            ),
                                        )?,
                                        "] of Byte",
                                    ),
                                )?,
                            ),
                        )?;
                    }
                } else {
                    type_name = op.call_method1(
                        "add",
                        (
                            "array[0..",
                            op.call_method1(
                                "add",
                                (
                                    builtins.call_method1(
                                        "format",
                                        (
                                            op.call_method1(
                                                "sub",
                                                (size, 1),
                                            )?,
                                            "",
                                        ),
                                    )?,
                                    "] of Byte",
                                ),
                            )?,
                        ),
                    )?;
                }
            }
        }
        // NOTE: the skip-range only runs for
        // filler kinds with the text arm down
        // (the `_py` or short-circuit).
        let dropped = (kind.eq("text")?
            && op
                .call_method1("contains", (&skip_val, offset,))?
                .is_truthy()?)
            || (kind.eq("filler")? && {
                let mut all = true;
                for o in builtins
                    .call_method(
                        "range",
                        (
                            offset,
                            op.call_method1("add", (offset, size))?,
                        ),
                        None,
                    )?
                    .try_iter()?
                {
                    let o = o?;
                    if !op
                        .call_method1("contains", (&skip_val, &o,))?
                        .is_truthy()?
                    {
                        all = false;
                        break;
                    }
                }
                all
            });
        if !dropped {
            if kind.ne("filler")?
                && size.gt(1)?
                && op.call_method1("mod", (offset, 2))?.is_truthy()?
            {
                let scalar = uc
                    .getattr("gap_filler_type")?
                    .call1((1, items))?;
                fields.push(op.call_method1(
                    "add",
                    (
                        "  F",
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (offset, "04X"),
                                )?,
                                op.call_method1(
                                    "add",
                                    (
                                        ": ",
                                        op.call_method1(
                                            "add",
                                            (
                                                builtins.call_method1(
                                                    "format",
                                                    (&scalar, ""),
                                                )?,
                                                ";",
                                            ),
                                        )?,
                                    ),
                                )?,
                            ),
                        )?,
                    ),
                )?);
                fields.push(op.call_method1(
                    "add",
                    (
                        "  F",
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (
                                        op.call_method1(
                                            "add",
                                            (offset, 1),
                                        )?,
                                        "04X",
                                    ),
                                )?,
                                op.call_method1(
                                    "add",
                                    (
                                        ": array[0..",
                                        op.call_method1(
                                            "add",
                                            (
                                                builtins.call_method1(
                                                    "format",
                                                    (
                                                        op.call_method1(
                                                            "sub",
                                                            (size, 2),
                                                        )?,
                                                        "",
                                                    ),
                                                )?,
                                                "] of Byte;",
                                            ),
                                        )?,
                                    ),
                                )?,
                            ),
                        )?,
                    ),
                )?);
                fields.push(op.call_method1(
                    "add",
                    (
                        "  ",
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (&name, ""),
                                )?,
                                op.call_method1(
                                    "add",
                                    (
                                        ": ",
                                        op.call_method1(
                                            "add",
                                            (
                                                builtins.call_method1(
                                                    "format",
                                                    (&type_name, ""),
                                                )?,
                                                op.call_method1(
                                                    "add",
                                                    (
                                                        " absolute F",
                                                        op.call_method1(
                                                            "add",
                                                            (
                                                                builtins
                                                                    .call_method1(
                                                                        "format",
                                                                        (
                                                                            offset,
                                                                            "04X",
                                                                        ),
                                                                    )?,
                                                                ";",
                                                            ),
                                                        )?,
                                                    ),
                                                )?,
                                            ),
                                        )?,
                                    ),
                                )?,
                            ),
                        )?,
                    ),
                )?);
            } else if kind.eq("filler")? {
                let suffix = if op
                    .call_method1(
                        "contains",
                        (&possibly_padding, offset),
                    )?
                    .is_truthy()?
                {
                    "; possibly padding"
                        .into_pyobject(py)?
                        .into_any()
                } else {
                    "".into_pyobject(py)?.into_any()
                };
                if size.gt(1)?
                    && op
                        .call_method1("mod", (offset, 2))?
                        .is_truthy()?
                {
                    let scalar = uc
                        .getattr("gap_filler_type")?
                        .call1((1, items))?;
                    let head = op.call_method1(
                        "add",
                        (
                            "  ",
                            op.call_method1(
                                "add",
                                (
                                    builtins.call_method1(
                                        "format",
                                        (&name, ""),
                                    )?,
                                    op.call_method1(
                                        "add",
                                        (
                                            ": ",
                                            op.call_method1(
                                                "add",
                                                (
                                                    builtins.call_method1(
                                                        "format",
                                                        (&scalar, ""),
                                                    )?,
                                                    ";",
                                                ),
                                            )?,
                                        ),
                                    )?,
                                ),
                            )?,
                        ),
                    )?;
                    let note_text = op.call_method1(
                        "add",
                        (
                            "{ unreferenced gap at ds:",
                            op.call_method1(
                                "add",
                                (
                                    builtins.call_method1(
                                        "format",
                                        (offset, "04X"),
                                    )?,
                                    op.call_method1(
                                        "add",
                                        (
                                            "h",
                                            op.call_method1(
                                                "add",
                                                (
                                                    builtins.call_method1(
                                                        "format",
                                                        (&suffix, ""),
                                                    )?,
                                                    " }",
                                                ),
                                            )?,
                                        ),
                                    )?,
                                ),
                            )?,
                        ),
                    )?;
                    let note = global_note(
                        py,
                        &op,
                        &builtins,
                        notes,
                        &note_text,
                    )?;
                    fields
                        .push(op.call_method1("add", (&head, &note))?);
                    fields.push(op.call_method1(
                        "add",
                        (
                            "  F",
                            op.call_method1(
                                "add",
                                (
                                    builtins.call_method1(
                                        "format",
                                        (
                                            op.call_method1(
                                                "add",
                                                (offset, 1),
                                            )?,
                                            "04X",
                                        ),
                                    )?,
                                    op.call_method1(
                                        "add",
                                        (
                                            ": array[0..",
                                            op.call_method1(
                                                "add",
                                                (
                                                    builtins.call_method1(
                                                        "format",
                                                        (
                                                            op.call_method1(
                                                                "sub",
                                                                (size, 2),
                                                            )?,
                                                            "",
                                                        ),
                                                    )?,
                                                    "] of Byte;",
                                                ),
                                            )?,
                                        ),
                                    )?,
                                ),
                            )?,
                        ),
                    )?);
                } else {
                    let head = op.call_method1(
                        "add",
                        (
                            "  ",
                            op.call_method1(
                                "add",
                                (
                                    builtins.call_method1(
                                        "format",
                                        (&name, ""),
                                    )?,
                                    op.call_method1(
                                        "add",
                                        (
                                            ": ",
                                            op.call_method1(
                                                "add",
                                                (
                                                    builtins.call_method1(
                                                        "format",
                                                        (&type_name, ""),
                                                    )?,
                                                    ";",
                                                ),
                                            )?,
                                        ),
                                    )?,
                                ),
                            )?,
                        ),
                    )?;
                    let note_text = op.call_method1(
                        "add",
                        (
                            "{ unreferenced gap at ds:",
                            op.call_method1(
                                "add",
                                (
                                    builtins.call_method1(
                                        "format",
                                        (offset, "04X"),
                                    )?,
                                    op.call_method1(
                                        "add",
                                        (
                                            "h",
                                            op.call_method1(
                                                "add",
                                                (
                                                    builtins.call_method1(
                                                        "format",
                                                        (&suffix, ""),
                                                    )?,
                                                    " }",
                                                ),
                                            )?,
                                        ),
                                    )?,
                                ),
                            )?,
                        ),
                    )?;
                    let note = global_note(
                        py,
                        &op,
                        &builtins,
                        notes,
                        &note_text,
                    )?;
                    fields
                        .push(op.call_method1("add", (&head, &note))?);
                }
            } else if kind.eq("pad")? {
                let head = op.call_method1(
                    "add",
                    (
                        "  ",
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (&name, ""),
                                )?,
                                op.call_method1(
                                    "add",
                                    (
                                        ": ",
                                        op.call_method1(
                                            "add",
                                            (
                                                builtins.call_method1(
                                                    "format",
                                                    (&type_name, ""),
                                                )?,
                                                ";",
                                            ),
                                        )?,
                                    ),
                                )?,
                            ),
                        )?,
                    ),
                )?;
                let pad_note = "{ pads TPC's ds:0050h base to ds:0052h \
                                when no transfer is visible }"
                    .into_pyobject(py)?
                    .into_any();
                let note =
                    global_note(py, &op, &builtins, notes, &pad_note)?;
                fields.push(op.call_method1("add", (&head, &note))?);
            } else {
                let head = op.call_method1(
                    "add",
                    (
                        "  ",
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (&name, ""),
                                )?,
                                op.call_method1(
                                    "add",
                                    (
                                        ": ",
                                        op.call_method1(
                                            "add",
                                            (
                                                builtins.call_method1(
                                                    "format",
                                                    (&type_name, ""),
                                                )?,
                                                ";",
                                            ),
                                        )?,
                                    ),
                                )?,
                            ),
                        )?,
                    ),
                )?;
                let note_text = op.call_method1(
                    "add",
                    (
                        "{ ds:",
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (offset, "04X"),
                                )?,
                                "h }",
                            ),
                        )?,
                    ),
                )?;
                let note =
                    global_note(py, &op, &builtins, notes, &note_text)?;
                fields.push(op.call_method1("add", (&head, &note))?);
            }
        }
        cursor = op.call_method1("add", (offset, size))?;
    }
    let overlays = match table_layouts {
        Some(t) if t.is_truthy()? => t.clone(),
        _ => PyDict::new(py).into_any(),
    };
    let ordered =
        builtins.call_method1("sorted", (overlays.call_method0("items")?,))?;
    for item in ordered.try_iter()? {
        let pair = unpack_n(&item?, 2)?;
        let (obase, layout) = (&pair[0], &pair[1]);
        if !builtins
            .call_method1(
                "isinstance",
                (layout, uc.getattr("OverlayLayout")?),
            )?
            .is_truthy()?
        {
            continue;
        }
        let count = layout.get_item(0)?;
        let stride = layout.get_item(1)?;
        let elem = layout.get_item(2)?;
        let probe =
            (stride.clone(), elem.clone()).into_pyobject(py)?.into_any();
        let pair_w2 =
            (2, "word").into_pyobject(py)?.into_any();
        let pair_i2 =
            (2, "integer").into_pyobject(py)?.into_any();
        let pair_b1 =
            (1, "byte").into_pyobject(py)?.into_any();
        if !(probe.eq(&pair_w2)?
            || probe.eq(&pair_i2)?
            || probe.eq(&pair_b1)?)
        {
            continue;
        }
        if op
            .call_method1("contains", (&names, obase,))?
            .is_truthy()?
        {
            continue;
        }
        let mut kinds: Vec<Bound<'_, PyAny>> = Vec::new();
        for cell in items.try_iter()? {
            let trio = unpack_n(&cell?, 3)?;
            if trio[1].eq(obase)? {
                kinds.push(trio[0].clone());
            }
        }
        let kinds = pyo3::types::PySet::new(py, kinds)?;
        let want = pyo3::types::PySet::new(
            py,
            ["filler".into_pyobject(py)?.into_any()],
        )?;
        if kinds.as_any().ne(want.as_any())? {
            continue;
        }
        let table = PyDict::new(py);
        table.set_item("integer", "Integer")?;
        table.set_item("word", "Word")?;
        table.set_item("byte", "Byte")?;
        let elem_text = table.as_any().get_item(&elem)?;
        let name = op.call_method1(
            "add",
            (
                "G",
                builtins.call_method1("format", (obase, "04X"))?,
            ),
        )?;
        names.set_item(
            obase,
            (name.clone(), "table").into_pyobject(py)?,
        )?;
        fields.push(op.call_method1(
            "add",
            (
                "  ",
                op.call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (&name, ""),
                        )?,
                        op.call_method1(
                            "add",
                            (
                                ": array[0..",
                                op.call_method1(
                                    "add",
                                    (
                                        builtins.call_method1(
                                            "format",
                                            (
                                                op.call_method1(
                                                    "sub",
                                                    (&count, 1),
                                                )?,
                                                "",
                                            ),
                                        )?,
                                        op.call_method1(
                                            "add",
                                            (
                                                "] of ",
                                                op.call_method1(
                                                    "add",
                                                    (
                                                        builtins.call_method1(
                                                            "format",
                                                            (
                                                                &elem_text,
                                                                "",
                                                            ),
                                                        )?,
                                                        op.call_method1(
                                                            "add",
                                                            (
                                                                " absolute F",
                                                                op.call_method1(
                                                                    "add",
                                                                    (
                                                                        builtins.call_method1(
                                                                            "format",
                                                                            (
                                                                                obase,
                                                                                "04X",
                                                                            ),
                                                                        )?,
                                                                        ";",
                                                                    ),
                                                                )?,
                                                            ),
                                                        )?,
                                                    ),
                                                )?,
                                            ),
                                        )?,
                                    ),
                                )?,
                            ),
                        )?,
                    ),
                )?,
            ),
        )?);
    }
    if cursor.eq(&base_val)? || fields.is_empty() {
        if cursor.gt(&base_val)? && fields.is_empty() {
            let mut all_text = true;
            for cell in items.try_iter()? {
                let trio = unpack_n(&cell?, 3)?;
                if !(trio[0].eq("text")?
                    && op
                        .call_method1(
                            "contains",
                            (&skip_val, &trio[1]),
                        )?
                        .is_truthy()?)
                {
                    all_text = false;
                    break;
                }
            }
            if all_text {
                return Ok(Some((
                    vec![],
                    names.into_any().unbind(),
                    op.call_method1("sub", (&cursor, &base_val))?.unbind(),
                )));
            }
        }
        return Ok(None);
    }
    Ok(Some((
        fields.into_iter().map(|b| b.unbind()).collect(),
        names.into_any().unbind(),
        op.call_method1("sub", (&cursor, &base_val))?.unbind(),
    )))
}

/// `unit_reconstruct._param_arg_text` twin.
///
/// Pascal text for one call argument (word/low-byte/
/// longint/string/var arms with the sink/vsink
/// side channels; the local reconstruct import
/// resolves through the same module object).
///
/// NOTE: explicit `own_slots=None` reads as omitted
/// (no in-tree caller passes None; `_py` would
/// enumerate None and raise).
#[pyfunction]
#[pyo3(signature = (instructions, pos, slot, variables, record_text, prefix, order, frame_locals = None, own_slots = None, table_layouts = None, frame_caps = None, string_caps = None, sink = None, vsink = None, param_temps = None))]
fn param_arg_text(
    py: Python<'_>,
    instructions: &Bound<'_, PyAny>,
    pos: &Bound<'_, PyAny>,
    slot: &Bound<'_, PyAny>,
    variables: &Bound<'_, PyAny>,
    record_text: &Bound<'_, PyAny>,
    prefix: &Bound<'_, PyAny>,
    order: &Bound<'_, PyAny>,
    frame_locals: Option<&Bound<'_, PyAny>>,
    own_slots: Option<&Bound<'_, PyAny>>,
    table_layouts: Option<&Bound<'_, PyAny>>,
    frame_caps: Option<&Bound<'_, PyAny>>,
    string_caps: Option<&Bound<'_, PyAny>>,
    sink: Option<&Bound<'_, PyAny>>,
    vsink: Option<&Bound<'_, PyAny>>,
    param_temps: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<Py<PyAny>>> {
    use pyo3::types::PyBytes;
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let rc = py.import("tpdecomp.reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let re_mod = py.import("re")?;
    let own: Bound<'_, PyAny> = match own_slots {
        Some(o) => o.clone(),
        None => pyo3::types::PyTuple::empty(py).into_any(),
    };
    if slot.getattr("size")?.eq(2)? {
        let setup = instructions.get_item(pos)?;
        if setup.getattr("raw")?.eq(PyBytes::new(py, b"\x31\xc0"))?
            && slot.getattr("typename")?.eq("Word")?
        {
            let next = pos.extract::<isize>()? + 1;
            if next < instructions.len()? as isize
                && instructions.get_item(next)?.getattr("raw")?.eq(PyBytes::new(py, b"\x50"))?
            {
                return Ok(Some(pyo3::types::PyString::new(py, "0").into_any().unbind()));
            }
        }
        if setup.getattr("id")?.eq(uc.getattr("X86_INS_PUSH")?)? {
            if setup
                .getattr("raw")?
                .get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        py.None(),
                        2,
                        py.None(),
                    ))?,
                )?
                .eq(PyBytes::new(py, b"\xff\x36"))?
                && setup.getattr("raw")?.len()? == 4
            {
                let entry = variables.call_method1(
                    "get",
                    (builtins
                        .getattr("int")?
                        .getattr("from_bytes")?
                        .call1((
                            setup.getattr("raw")?.get_item(
                                py.get_type::<pyo3::types::PySlice>()
                                    .call1((2, 4, py.None()))?,
                            )?,
                            "little",
                        ))?,),
                )?;
                if entry.is_none() {
                    return Ok(None);
                }
                let ekind = entry.get_item(1)?;
                if !(ekind.eq("word")?
                    || ekind.eq("integer")?
                    || ekind.eq("byte")?)
                {
                    return Ok(None);
                }
                let text = op.call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (prefix, ""),
                        )?,
                        builtins.call_method1(
                            "format",
                            (entry.get_item(0)?, ""),
                        )?,
                    ),
                )?;
                return Ok(Some(text.unbind()));
            }
            let raw1 = setup.getattr("raw")?.get_item(1)?;
            if !(setup.getattr("raw")?.len()? == 3
                || setup.getattr("raw")?.len()? == 4)
                || setup
                    .getattr("raw")?
                    .get_item(
                        py.get_type::<pyo3::types::PySlice>().call1((
                            py.None(),
                            1,
                            py.None(),
                        ))?,
                    )?
                    .ne(PyBytes::new(py, b"\xff"))?
                || op
                    .call_method1(
                        "and_",
                        (
                            op.call_method1("rshift", (&raw1, 3))?,
                            7,
                        ),
                    )?
                    .ne(6)?
                || {
                    let masked = op.call_method1(
                        "and_",
                        (
                            setup.getattr("raw")?.get_item(1)?,
                            0xC7,
                        ),
                    )?;
                    !(masked.eq(0x46)? || masked.eq(0x86)?)
                }
                || !(setup.getattr("raw")?.len()? == 4
                    || op
                        .call_method1(
                            "and_",
                            (
                                setup.getattr("raw")?.get_item(1)?,
                                0xC0,
                            ),
                        )?
                        .eq(0x40)?)
            {
                return Ok(None);
            }
            let size = if op
                .call_method1(
                    "and_",
                    (setup.getattr("raw")?.get_item(1)?, 0xC0),
                )?
                .eq(0x40)?
            {
                3i64
            } else {
                4i64
            };
            if setup.getattr("raw")?.len()? as i64 != size {
                return Ok(None);
            }
            let signed = {
                let kw = PyDict::new(py);
                kw.set_item("signed", true)?;
                kw
            };
            let disp = builtins
                .getattr("int")?
                .getattr("from_bytes")?
                .call(
                    (
                        setup.getattr("raw")?.get_item(
                            py.get_type::<pyo3::types::PySlice>().call1((
                                2,
                                size,
                                py.None(),
                            ))?,
                        )?,
                        "little",
                    ),
                    Some(&signed),
                )?;
            if disp.ge(0)? {
                let mut slot_no: Option<Bound<'_, PyAny>> = None;
                for (n, own_item) in own.try_iter()?.enumerate() {
                    let own_item = own_item?;
                    if own_item.getattr("offset")?.eq(&disp)?
                        && own_item.getattr("size")?.eq(2)?
                    {
                        slot_no = Some(
                            (n as i64).into_pyobject(py)?.into_any(),
                        );
                        break;
                    }
                }
                if slot_no.is_none() {
                    return Ok(None);
                }
                return Ok(Some(
                    rc.getattr("param_slot_name")?
                        .call1((slot_no,))?
                        .unbind(),
                ));
            }
            let fmap = match frame_locals {
                Some(f) if f.is_truthy()? => f.clone(),
                _ => PyDict::new(py).into_any(),
            };
            let entry = fmap.call_method1(
                "get",
                (op.call_method1("neg", (&disp,))?,),
            )?;
            if entry.is_none() {
                return Ok(None);
            }
            let ekind = entry.get_item(1)?;
            if !(ekind.eq("word")?
                || ekind.eq("integer")?
                || ekind.eq("byte")?)
            {
                return Ok(None);
            }
            return Ok(Some(entry.get_item(0)?.unbind()));
        }
        if setup.getattr("id")?.ne(uc.getattr("X86_INS_MOV")?)?
            || op
                .call_method1(
                    "ge",
                    (
                        op.call_method1("add", (pos, 1))?,
                        instructions.len()?,
                    ),
                )?
                .is_truthy()?
        {
            return Ok(None);
        }
        if slot.getattr("typename")?.eq("Boolean")? {
            let raw = setup.getattr("raw")?.extract::<Vec<u8>>()?;
            if let [0xa0, lo, hi] = raw.as_slice() {
                let next = instructions.get_item(op.call_method1("add", (pos, 1))?)?;
                let addr = u16::from_le_bytes([*lo, *hi]);
                let entry = variables.call_method1("get", (addr,))?;
                if next.getattr("raw")?.eq(PyBytes::new(py, b"\x50"))?
                    && !entry.is_none()
                    && (entry.get_item(1)?.eq("byte")? || entry.get_item(1)?.eq("shortint")?)
                {
                    let name = entry.get_item(0)?;
                    return Ok(Some(pyo3::types::PyString::new(
                        py, &format!("Boolean({prefix}{name})"),
                    ).into_any().unbind()));
                }
            }
        }
        let vec = re_mod.call_method1(
            "match",
            (
                "^mov (al|bl|cl|dl), byte ptr (\\[0x[0-9a-f]+\\]|\\[bp ([-+]) (0x[0-9a-f]+)\\])$",
                setup.getattr("text")?,
            ),
        )?;
        if !vec.is_none() {
            let boolean = slot.getattr("typename")?.eq("Boolean")?;
            if boolean {
                if vec.call_method1("group", (1,))?.ne("al")?
                    || vec.call_method1("group", (3,))?.ne("-")?
                    || instructions
                        .get_item(op.call_method1("add", (pos, 1))?)?
                        .getattr("raw")?
                        .ne(PyBytes::new(py, b"\x50"))?
                {
                    return Ok(None);
                }
            } else if slot.getattr("typename")?.ne("Byte")? {
                return Ok(None);
            }
            let name;
            let entry;
            if vec.call_method1("group", (3,))?.is_none() {
                entry = variables.call_method1(
                    "get",
                    (builtins.call_method1(
                        "int",
                        (
                            vec.call_method1("group", (2,))?.get_item(
                                py.get_type::<pyo3::types::PySlice>()
                                    .call1((
                                        1,
                                        -1,
                                        py.None(),
                                    ))?,
                            )?,
                            16,
                        ),
                    )?,),
                )?;
                if entry.is_none() {
                    return Ok(None);
                }
                name = op.call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (prefix, ""),
                        )?,
                        builtins.call_method1(
                            "format",
                            (entry.get_item(0)?, ""),
                        )?,
                    ),
                )?;
            } else {
                let mut disp = builtins.call_method1(
                    "int",
                    (vec.call_method1("group", (4,))?, 16),
                )?;
                if vec.call_method1("group", (3,))?.eq("-")? {
                    disp = op.call_method1("neg", (&disp,))?;
                }
                if disp.ge(0)? {
                    return Ok(None);
                }
                let fmap = match frame_locals {
                    Some(f) if f.is_truthy()? => f.clone(),
                    _ => PyDict::new(py).into_any(),
                };
                entry = fmap.call_method1(
                    "get",
                    (op.call_method1("neg", (&disp,))?,),
                )?;
                if entry.is_none() {
                    return Ok(None);
                }
                name = entry.get_item(0)?;
            }
            if boolean {
                if entry.get_item(1)?.ne("byte")? {
                    return Ok(None);
                }
                let text = format!("Boolean({})", name.str()?);
                return Ok(Some(text.into_pyobject(py)?.into_any().unbind()));
            }
            if entry.get_item(1)?.eq("byte")? {
                return Ok(Some(name.unbind()));
            }
            if entry.get_item(1)?.eq("word")?
                || entry.get_item(1)?.eq("integer")?
            {
                let text = op.call_method1(
                    "add",
                    (
                        "Byte(",
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (&name, ""),
                                )?,
                                ")",
                            ),
                        )?,
                    ),
                )?;
                return Ok(Some(text.unbind()));
            }
            return Ok(None);
        }
        let matched = re_mod.call_method1(
            "match",
            (
                "^mov (ax|bx|cx|dx|si|di|al|bl|cl|dl|ah|bh|ch|dh), (0x[0-9a-f]+|\\d+|\\[0x[0-9a-f]+\\])$",
                setup.getattr("text")?,
            ),
        )?;
        if matched.is_none() {
            return Ok(None);
        }
        let src = matched.call_method1("group", (2,))?;
        if src.call_method1("startswith", ("[",))?.is_truthy()? {
            let entry = variables.call_method1(
                "get",
                (builtins.call_method1(
                    "int",
                    (
                        src.get_item(
                            py.get_type::<pyo3::types::PySlice>().call1((
                                1,
                                -1,
                                py.None(),
                            ))?,
                        )?,
                        16,
                    ),
                )?,),
            )?;
            if entry.is_none() {
                return Ok(None);
            }
            let ekind = entry.get_item(1)?;
            if !(ekind.eq("word")?
                || ekind.eq("integer")?
                || ekind.eq("byte")?)
            {
                return Ok(None);
            }
            let text = op.call_method1(
                "add",
                (
                    builtins.call_method1("format", (prefix, ""))?,
                    builtins.call_method1(
                        "format",
                        (entry.get_item(0)?, ""),
                    )?,
                ),
            )?;
            return Ok(Some(text.unbind()));
        }
        let digits = src.get_item(
            py.get_type::<pyo3::types::PySlice>().call1((
                py.None(),
                2,
                py.None(),
            ))?,
        )?;
        let value = if digits.eq("0x")? {
            builtins.call_method1("int", (&src, 16))?
        } else {
            builtins.call_method1("int", (&src,))?
        };
        if slot.getattr("typename")?.eq("Boolean")?
            && (value.eq(0)? || value.eq(1)?)
        {
            if value.is_truthy()? {
                return Ok(Some(
                    "True".into_pyobject(py)?.into_any().unbind(),
                ));
            }
            return Ok(Some(
                "False".into_pyobject(py)?.into_any().unbind(),
            ));
        }
        return Ok(Some(
            builtins.call_method1("str", (&value,))?.unbind(),
        ));
    }
    if slot.getattr("size")?.eq(4)? {
        if slot.getattr("typename")?.eq("LongInt")? {
            if op
                .call_method1(
                    "ge",
                    (
                        op.call_method1("add", (pos, 3))?,
                        instructions.len()?,
                    ),
                )?
                .is_truthy()?
            {
                return Ok(None);
            }
            let window = instructions.get_item(
                py.get_type::<pyo3::types::PySlice>().call1((
                    pos,
                    op.call_method1("add", (pos, 4))?,
                    py.None(),
                ))?,
            )?;
            let quad = unpack_n(&window, 4)?;
            if quad[1].getattr("raw")?.ne(PyBytes::new(py, b"\x99"))?
                || quad[2].getattr("raw")?.ne(PyBytes::new(py, b"\x52"))?
                || quad[3].getattr("raw")?.ne(PyBytes::new(py, b"\x50"))?
            {
                return Ok(None);
            }
            let matched = re_mod.call_method1(
                "match",
                (
                    "^mov ax, (?:word ptr )?(0x[0-9a-f]+|\\d+|\\[0x[0-9a-f]+\\])$",
                    quad[0].getattr("text")?,
                ),
            )?;
            if matched.is_none() {
                return Ok(None);
            }
            let src = matched.call_method1("group", (1,))?;
            if src.call_method1("startswith", ("[",))?.is_truthy()? {
                let entry = variables.call_method1(
                    "get",
                    (builtins.call_method1(
                        "int",
                        (
                            src.get_item(
                                py.get_type::<pyo3::types::PySlice>()
                                    .call1((
                                        1,
                                        -1,
                                        py.None(),
                                    ))?,
                            )?,
                            16,
                        ),
                    )?,),
                )?;
                if entry.is_none() || entry.get_item(1)?.ne("integer")?
                {
                    return Ok(None);
                }
                let text = op.call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (prefix, ""),
                        )?,
                        builtins.call_method1(
                            "format",
                            (entry.get_item(0)?, ""),
                        )?,
                    ),
                )?;
                return Ok(Some(text.unbind()));
            }
            let digits = src.get_item(
                py.get_type::<pyo3::types::PySlice>().call1((
                    py.None(),
                    2,
                    py.None(),
                ))?,
            )?;
            let value = if digits.eq("0x")? {
                builtins.call_method1("int", (&src, 16))?
            } else {
                builtins.call_method1("int", (&src,))?
            };
            return Ok(Some(
                builtins.call_method1("str", (&value,))?.unbind(),
            ));
        }
        if slot.getattr("typename")?.eq("string")? {
            // NOTE: a `None` *value* is not a hit
            // (`_py` tests `is not None` after the
            // except-Exception arm).
            let arm = match uc
                .getattr("frame_array_arm")?
                .call1((instructions, pos))
            {
                Ok(a) if a.is_none() => None,
                Ok(a) => Some(a),
                Err(e)
                    if e.is_instance_of::<
                        pyo3::exceptions::PyException,
                    >(py) =>
                {
                    None
                }
                Err(e) => return Err(e),
            };
            if let Some(arm) = arm {
                if builtins
                    .call_method(
                        "getattr",
                        (slot, "is_var", false),
                        None,
                    )?
                    .is_truthy()?
                {
                    return Ok(None);
                }
                let quad = unpack_n(&arm, 4)?;
                let (folded, stride, counter) =
                    (&quad[0], &quad[1], &quad[2]);
                let fmap = match frame_locals {
                    Some(f) if f.is_truthy()? => f.clone(),
                    _ => PyDict::new(py).into_any(),
                };
                let mut name: Option<Bound<'_, PyAny>> = None;
                for entry in fmap
                    .call_method0("values")?
                    .try_iter()?
                {
                    let entry = entry?;
                    if entry
                        .get_item(1)?
                        .call_method1("startswith", ("array:",))?
                        .is_truthy()?
                        && entry
                            .get_item(1)?
                            .call_method1("split", (":",))?
                            .get_item(
                                py.get_type::<pyo3::types::PySlice>()
                                    .call1((
                                        1,
                                        3,
                                        py.None(),
                                    ))?,
                            )?
                            .eq(pyo3::types::PyList::new(
                                py,
                                [
                                    builtins.call_method1(
                                        "str",
                                        (folded,),
                                    )?,
                                    builtins.call_method1(
                                        "str",
                                        (stride,),
                                    )?,
                                ],
                            )?)?
                    {
                        name = Some(entry.get_item(0)?);
                        break;
                    }
                }
                if name.is_none() {
                    return Ok(None);
                }
                let name = name.unwrap();
                let index_text;
                if counter.get_item(0)?.eq("local")? {
                    let entry = fmap.call_method1(
                        "get",
                        (counter.get_item(1)?,),
                    )?;
                    if entry.is_none() {
                        return Ok(None);
                    }
                    let ekind = entry.get_item(1)?;
                    if !(ekind.eq("byte")?
                        || ekind.eq("word")?
                        || ekind.eq("integer")?)
                    {
                        return Ok(None);
                    }
                    index_text = entry.get_item(0)?;
                } else {
                    let entry = variables.call_method1(
                        "get",
                        (counter.get_item(1)?,),
                    )?;
                    if entry.is_none() {
                        return Ok(None);
                    }
                    let ekind = entry.get_item(1)?;
                    if !(ekind.eq("byte")?
                        || ekind.eq("word")?
                        || ekind.eq("integer")?)
                    {
                        return Ok(None);
                    }
                    index_text = op.call_method1(
                        "add",
                        (
                            builtins.call_method1(
                                "format",
                                (prefix, ""),
                            )?,
                            builtins.call_method1(
                                "format",
                                (entry.get_item(0)?, ""),
                            )?,
                        ),
                    )?;
                }
                let text = op.call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (&name, ""),
                        )?,
                        op.call_method1(
                            "add",
                            (
                                "[",
                                op.call_method1(
                                    "add",
                                    (
                                        builtins.call_method1(
                                            "format",
                                            (&index_text, ""),
                                        )?,
                                        "]",
                                    ),
                                )?,
                            ),
                        )?,
                    ),
                )?;
                return Ok(Some(text.unbind()));
            }
        }
        if !builtins
            .call_method("getattr", (slot, "is_var", false), None)?
            .is_truthy()?
            && slot.getattr("typename")?.eq("string")?
            && !table_layouts.is_none()
        {
            let table = uc
                .getattr("str_table_arm")?
                .call1((instructions, pos))?;
            if !table.is_none() {
                let tpair = unpack_n(&table, 2)?;
                let sext = unpack_n(&tpair[0], 6)?;
                let (space, ident, adjust, factor, tbase) =
                    (&sext[1], &sext[2], &sext[3], &sext[4], &sext[5]);
                let layout = table_layouts
                    .unwrap()
                    .call_method1("get", (tbase,))?;
                let entry =
                    variables.call_method1("get", (tbase,))?;
                if layout.is_none()
                    || layout.get_item(1)?.ne(factor)?
                    || layout.get_item(2)?.ne("string")?
                    || entry.is_none()
                    || entry.get_item(1)?.ne("table")?
                {
                    return Ok(None);
                }
                let index_text;
                if space.eq("local")? {
                    let fmap = match frame_locals {
                        Some(f) if f.is_truthy()? => f.clone(),
                        _ => PyDict::new(py).into_any(),
                    };
                    let counter =
                        fmap.call_method1("get", (ident,))?;
                    if counter.is_none() {
                        return Ok(None);
                    }
                    let ckind = counter.get_item(1)?;
                    if !(ckind.eq("byte")?
                        || ckind.eq("word")?
                        || ckind.eq("integer")?)
                    {
                        return Ok(None);
                    }
                    index_text = counter.get_item(0)?;
                } else {
                    let counter =
                        variables.call_method1("get", (ident,))?;
                    if counter.is_none() {
                        return Ok(None);
                    }
                    let ckind = counter.get_item(1)?;
                    if !(ckind.eq("byte")?
                        || ckind.eq("word")?
                        || ckind.eq("integer")?)
                    {
                        return Ok(None);
                    }
                    index_text = op.call_method1(
                        "add",
                        (
                            builtins.call_method1(
                                "format",
                                (prefix, ""),
                            )?,
                            builtins.call_method1(
                                "format",
                                (counter.get_item(0)?, ""),
                            )?,
                        ),
                    )?;
                }
                let mut index_text = index_text;
                if adjust.is_truthy()? {
                    if adjust.lt(0)? {
                        index_text = op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (&index_text, ""),
                                )?,
                                op.call_method1(
                                    "add",
                                    (
                                        " - ",
                                        builtins.call_method1(
                                            "format",
                                            (
                                                op.call_method1(
                                                    "neg",
                                                    (adjust,),
                                                )?,
                                                "",
                                            ),
                                        )?,
                                    ),
                                )?,
                            ),
                        )?;
                    } else {
                        index_text = op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (&index_text, ""),
                                )?,
                                op.call_method1(
                                    "add",
                                    (
                                        " + ",
                                        builtins.call_method1(
                                            "format",
                                            (adjust, ""),
                                        )?,
                                    ),
                                )?,
                            ),
                        )?;
                    }
                }
                let text = op.call_method1(
                    "add",
                    (
                        builtins.call_method1(
                            "format",
                            (prefix, ""),
                        )?,
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "format",
                                    (entry.get_item(0)?, ""),
                                )?,
                                op.call_method1(
                                    "add",
                                    (
                                        "[",
                                        op.call_method1(
                                            "add",
                                            (
                                                builtins.call_method1(
                                                    "format",
                                                    (&index_text, ""),
                                                )?,
                                                "]",
                                            ),
                                        )?,
                                    ),
                                )?,
                            ),
                        )?,
                    ),
                )?;
                return Ok(Some(text.unbind()));
            }
        }
        if op
            .call_method1(
                "ge",
                (
                    op.call_method1("add", (pos, 2))?,
                    instructions.len()?,
                ),
            )?
            .is_truthy()?
        {
            return Ok(None);
        }
        let setup = instructions.get_item(pos)?;
        let seg = instructions
            .get_item(op.call_method1("add", (pos, 1))?)?;
        let off = instructions
            .get_item(op.call_method1("add", (pos, 2))?)?;
        let matched = re_mod.call_method1(
            "match",
            (
                "^(mov|lea) (di|si|bx), (.+)$",
                setup.getattr("text")?,
            ),
        )?;
        if matched.is_none() {
            return Ok(None);
        }
        let groups = unpack_n(
            &matched.call_method0("groups")?,
            3,
        )?;
        let (reg, src) = (&groups[1], &groups[2]);
        if !(seg.getattr("text")?.eq("push ds")?
            || seg.getattr("text")?.eq("push ss")?
            || seg.getattr("text")?.eq("push cs")?
            || seg.getattr("text")?.eq("push es")?)
            || off.getattr("text")?.ne(op.call_method1(
                "add",
                (
                    "push ",
                    builtins.call_method1("format", (reg, ""))?,
                ),
            )?)?
        {
            return Ok(None);
        }
        if setup.getattr("id")?.eq(uc.getattr("X86_INS_LEA")?)?
            || seg.getattr("text")?.eq("push ss")?
        {
            let reg_no = PyDict::new(py);
            reg_no.set_item("bx", 3)?;
            reg_no.set_item("si", 6)?;
            reg_no.set_item("di", 7)?;
            if setup.getattr("id")?.ne(uc.getattr("X86_INS_LEA")?)?
                || seg.getattr("text")?.ne("push ss")?
                || off.getattr("text")?.ne(op.call_method1(
                    "add",
                    (
                        "push ",
                        builtins.call_method1("format", (reg, ""))?,
                    ),
                )?)?
                || setup.getattr("reloc")?.is_truthy()?
                || !(setup.getattr("raw")?.len()? == 3
                    || setup.getattr("raw")?.len()? == 4)
                || setup
                    .getattr("raw")?
                    .get_item(
                        py.get_type::<pyo3::types::PySlice>().call1((
                            py.None(),
                            1,
                            py.None(),
                        ))?,
                    )?
                    .ne(PyBytes::new(py, b"\x8d"))?
                || {
                    let masked = op.call_method1(
                        "and_",
                        (
                            setup.getattr("raw")?.get_item(1)?,
                            0xC7,
                        ),
                    )?;
                    !(masked.eq(0x46)? || masked.eq(0x86)?)
                }
                || op
                    .call_method1(
                        "and_",
                        (
                            op.call_method1(
                                "rshift",
                                (
                                    setup.getattr("raw")?.get_item(1)?,
                                    3,
                                ),
                            )?,
                            7,
                        ),
                    )?
                    .ne(reg_no.as_any().get_item(reg)?)?
            {
                return Ok(None);
            }
            let disp = if setup.getattr("raw")?.len()? == 4 {
                setup.getattr("raw")?.get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        2,
                        py.None(),
                        py.None(),
                    ))?,
                )?
            } else {
                builtins.call_method1(
                    "bytes",
                    ([
                        setup.getattr("raw")?.get_item(2)?,
                    ],),
                )?
            };
            let signed = {
                let kw = PyDict::new(py);
                kw.set_item("signed", true)?;
                kw
            };
            let depth = op.call_method1(
                "neg",
                (builtins
                    .getattr("int")?
                    .getattr("from_bytes")?
                    .call(
                        (&disp, "little"),
                        Some(&signed),
                    )?,),
            )?;
            if depth.le(0)? {
                return Ok(None);
            }
            let want = PyDict::new(py);
            want.set_item("Byte", "byte")?;
            want.set_item("Boolean", "byte")?;
            want.set_item("Word", "word")?;
            want.set_item("Integer", "integer")?;
            want.set_item("Text", "text")?;
            want.set_item("string", "string")?;
            want.set_item("Pointer", "pointer")?;
            let fmap = match frame_locals {
                Some(f) if f.is_truthy()? => f.clone(),
                _ => PyDict::new(py).into_any(),
            };
            let entry = fmap.call_method1("get", (&depth,))?;
            let entry = if entry.is_none() {
                let tmap = match param_temps {
                    Some(t) if t.is_truthy()? => t.clone(),
                    _ => PyDict::new(py).into_any(),
                };
                let temp = tmap.call_method1("get", (&depth,))?;
                if temp.is_none() {
                    return Ok(None);
                }
                (temp, "string").into_pyobject(py)?.into_any()
            } else {
                entry
            };
            if builtins
                .call_method(
                    "getattr",
                    (slot, "is_var", false),
                    None,
                )?
                .is_truthy()?
            {
                if entry.get_item(1)?.ne(want
                    .as_any()
                    .call_method1(
                        "get",
                        (slot.getattr("typename")?,),
                    )?)?
                {
                    return Ok(None);
                }
                if slot.getattr("typename")?.eq("string")? {
                    let cmap = match frame_caps {
                        Some(c) if c.is_truthy()? => c.clone(),
                        _ => PyDict::new(py).into_any(),
                    };
                    if cmap
                        .call_method(
                            "get",
                            (&depth, 0xFF),
                            None,
                        )?
                        .ne(0xFF)?
                    {
                        if sink.is_none() {
                            return Ok(None);
                        }
                        sink.unwrap().call_method1(
                            "append",
                            (true,),
                        )?;
                    }
                }
            } else if slot.getattr("typename")?.ne("Pointer")?
                && (entry.get_item(1)?.ne("string")?
                    || slot.getattr("typename")?.ne("string")?)
            {
                return Ok(None);
            }
            if slot.getattr("typename")?.eq("Pointer")?
                && !builtins
                    .call_method(
                        "getattr",
                        (slot, "is_var", false),
                        None,
                    )?
                    .is_truthy()?
            {
                let text = op.call_method1(
                    "add",
                    (
                        "@",
                        builtins.call_method1(
                            "format",
                            (entry.get_item(0)?, ""),
                        )?,
                    ),
                )?;
                return Ok(Some(text.unbind()));
            }
            return Ok(Some(entry.get_item(0)?.unbind()));
        }
        let addr = re_mod.call_method1(
            "fullmatch",
            (r"(0x[0-9a-f]+|\d+)", src),
        )?;
        if addr.is_none() {
            return Ok(None);
        }
        let digits = addr.call_method1("group", (1,))?.get_item(
            py.get_type::<pyo3::types::PySlice>().call1((
                py.None(),
                2,
                py.None(),
            ))?,
        )?;
        let value = if digits.eq("0x")? {
            builtins.call_method1(
                "int",
                (addr.call_method1("group", (1,))?, 16),
            )?
        } else {
            builtins.call_method1(
                "int",
                (addr.call_method1("group", (1,))?,),
            )?
        };
        if seg.getattr("text")?.eq("push ds")? {
            let entry = variables.call_method1("get", (&value,))?;
            if entry.is_none() {
                return Ok(None);
            }
            if builtins
                .call_method(
                    "getattr",
                    (slot, "is_var", false),
                    None,
                )?
                .is_truthy()?
            {
                let want = PyDict::new(py);
                want.set_item("Byte", "byte")?;
                want.set_item("Boolean", "byte")?;
                want.set_item("Word", "word")?;
                want.set_item("Integer", "integer")?;
                want.set_item("Text", "text")?;
                want.set_item("string", "string")?;
                want.set_item("Pointer", "pointer")?;
                let need = want.as_any().call_method1(
                    "get",
                    (slot.getattr("typename")?,),
                )?;
                if entry.get_item(1)?.ne(&need)? {
                    if !vsink.is_none()
                        && (need.eq("byte")?
                            || need.eq("word")?
                            || need.eq("integer")?)
                        && ({
                            let ek = entry.get_item(1)?;
                            ek.eq("byte")?
                                || ek.eq("shortint")?
                                || ek.eq("word")?
                                || ek.eq("integer")?
                        })
                        && uc
                            .getattr("_SCALAR_WIDTHS")?
                            .get_item(entry.get_item(1)?)?
                            .eq(uc
                                .getattr("_SCALAR_WIDTHS")?
                                .get_item(&need)?)?
                    {
                        vsink.unwrap().call_method1(
                            "append",
                            (("var", value.clone(), need)
                                .into_pyobject(py)?,),
                        )?;
                    }
                    return Ok(None);
                }
                if slot.getattr("typename")?.eq("string")? {
                    let cmap = match string_caps {
                        Some(c) if c.is_truthy()? => c.clone(),
                        _ => PyDict::new(py).into_any(),
                    };
                    if cmap
                        .call_method("get", (&value,), None)?
                        .ne(0xFF)?
                    {
                        // NOTE: `_py` re-reads the capacity
                        // here (two `.get` calls, not one).
                        let smap = match string_caps {
                            Some(c) if c.is_truthy()? => c.clone(),
                            _ => PyDict::new(py).into_any(),
                        };
                        if smap
                            .call_method1("get", (&value,))?
                            .is_none()
                        {
                            return Ok(None);
                        }
                        if sink.is_none() {
                            return Ok(None);
                        }
                        sink.unwrap().call_method1(
                            "append",
                            (true,),
                        )?;
                    }
                }
            } else if slot.getattr("typename")?.ne("Pointer")?
                && ({
                    let ek = entry.get_item(1)?;
                    !(ek.eq("string")? || ek.eq("text")?)
                })
            {
                return Ok(None);
            }
            let name = op.call_method1(
                "add",
                (
                    builtins.call_method1("format", (prefix, ""))?,
                    builtins.call_method1(
                        "format",
                        (entry.get_item(0)?, ""),
                    )?,
                ),
            )?;
            if slot.getattr("typename")?.eq("Pointer")?
                && !builtins
                    .call_method(
                        "getattr",
                        (slot, "is_var", false),
                        None,
                    )?
                    .is_truthy()?
            {
                let text = op.call_method1(
                    "add",
                    (
                        "@",
                        builtins.call_method1(
                            "format",
                            (&name, ""),
                        )?,
                    ),
                )?;
                return Ok(Some(text.unbind()));
            }
            return Ok(Some(name.unbind()));
        }
        if seg.getattr("text")?.eq("push cs")? {
            if builtins
                .call_method(
                    "getattr",
                    (slot, "is_var", false),
                    None,
                )?
                .is_truthy()?
                || slot.getattr("typename")?.ne("string")?
            {
                return Ok(None);
            }
            if !op
                .call_method1("contains", (record_text, &value,))?
                .is_truthy()?
            {
                return Ok(None);
            }
            if !op
                .call_method1("contains", (order, &value,))?
                .is_truthy()?
            {
                order.call_method1("append", (&value,))?;
            }
            return Ok(Some(
                rc.getattr("_pas_string_literal")?
                    .call1((record_text.get_item(&value,)?,))?
                    .unbind(),
            ));
        }
        return Ok(None);
    }
    Ok(None)
}

/// The `_partition_frame_locals` inner `pad_to`.
///
/// Covers [cursor..end] with pad decls (state rides
/// as explicit mut refs).
fn frame_pad_to<'py>(
    py: Python<'py>,
    op: &Bound<'py, PyAny>,
    builtins: &Bound<'py, PyAny>,
    decls: &mut Vec<Bound<'py, PyAny>>,
    cursor: &mut Bound<'py, PyAny>,
    pad_no: &mut i64,
    end: &Bound<'py, PyAny>,
) -> PyResult<()> {
    let mut parts: Vec<(&str, Bound<'_, PyAny>, Bound<'_, PyAny>)> =
        Vec::new();
    let lo = cursor.clone();
    let mut hi = end.clone();
    if op.call_method1("mod", (&hi, 2))?.eq(1)?
        && op.call_method1("le", (&lo, &hi))?.is_truthy()?
    {
        parts.push(("byte", hi.clone(), hi.clone()));
        hi = op.call_method1("sub", (&hi, 1))?;
    }
    if op.call_method1("le", (&lo, &hi))?.is_truthy()? {
        if lo.eq(&hi)? {
            parts.push(("byte", lo.clone(), hi.clone()));
        } else {
            parts.push(("array", lo.clone(), hi.clone()));
        }
    }
    if parts.len() == 2 && parts[1].1.lt(&parts[0].1)? {
        parts.swap(0, 1);
    }
    for (kind, a, b) in &parts {
        *pad_no += 1;
        let tag = format!("Pad{}", *pad_no);
        if *kind == "byte" {
            decls.push(
                (tag, "Byte", 1).into_pyobject(py)?.into_any(),
            );
        } else {
            decls.push(
                (
                    tag,
                    op.call_method1(
                        "add",
                        (
                            "array[0..",
                            op.call_method1(
                                "add",
                                (
                                    builtins.call_method1(
                                        "format",
                                        (
                                            op.call_method1(
                                                "sub",
                                                (b, a),
                                            )?,
                                            "",
                                        ),
                                    )?,
                                    "] of Byte",
                                ),
                            )?,
                        ),
                    )?,
                    op.call_method1(
                        "add",
                        (
                            op.call_method1("sub", (b, a))?,
                            1,
                        ),
                    )?,
                )
                    .into_pyobject(py)?
                    .into_any(),
            );
        }
    }
    *cursor = op.call_method1("add", (end, 1))?;
    Ok(())
}

/// `unit_reconstruct._partition_frame_locals` twin.
///
/// (decls, locals_map) partitioning the locals
/// area (evidence sweeps plus the placement
/// ladder; pad emission rides as a helper).
#[pyfunction]
#[pyo3(signature = (body, sub_sp, temps, caps = None, op_depths = None, file_depths = None, untyped_depths = None, arg_depths = None, word_depths = None, array_depths = None, buf_depths = None, ptr_depths = None, char_depths = None))]
fn partition_frame_locals(
    py: Python<'_>,
    body: &Bound<'_, PyAny>,
    sub_sp: &Bound<'_, PyAny>,
    temps: &Bound<'_, PyAny>,
    caps: Option<&Bound<'_, PyAny>>,
    op_depths: Option<&Bound<'_, PyAny>>,
    file_depths: Option<&Bound<'_, PyAny>>,
    untyped_depths: Option<&Bound<'_, PyAny>>,
    arg_depths: Option<&Bound<'_, PyAny>>,
    word_depths: Option<&Bound<'_, PyAny>>,
    array_depths: Option<&Bound<'_, PyAny>>,
    buf_depths: Option<&Bound<'_, PyAny>>,
    ptr_depths: Option<&Bound<'_, PyAny>>,
    char_depths: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<(Vec<Py<PyAny>>, Py<PyAny>)>> {
    use pyo3::types::PyBytes;
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let total = op.call_method1("sub", (sub_sp, temps))?;
    if total.lt(0)? {
        return Ok(None);
    }
    if total.eq(0)? {
        return Ok(Some((
            vec![],
            PyDict::new(py).into_any().unbind(),
        )));
    }
    let signed = {
        let kw = PyDict::new(py);
        kw.set_item("signed", true)?;
        kw
    };
    let mut stored: Vec<Bound<'_, PyAny>> = Vec::new();
    for item in body.try_iter()? {
        let ins = item?;
        if ins.getattr("id")?.ne(uc.getattr("X86_INS_MOV")?)?
            || !(ins.getattr("raw")?.len()? == 4
                || ins.getattr("raw")?.len()? == 5)
            || ins
                .getattr("raw")?
                .get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        py.None(),
                        1,
                        py.None(),
                    ))?,
                )?
                .ne(PyBytes::new(py, b"\xC6"))?
        {
            continue;
        }
        let modrm = ins.getattr("raw")?.get_item(1)?;
        let masked =
            op.call_method1("and_", (&modrm, 0xC7))?;
        if !(masked.eq(0x46)? || masked.eq(0x86)?)
            || op
                .call_method1(
                    "and_",
                    (
                        op.call_method1("rshift", (&modrm, 3))?,
                        7,
                    ),
                )?
                .ne(0)?
        {
            continue;
        }
        let size = if op
            .call_method1("and_", (&modrm, 0xC0))?
            .eq(0x40)?
        {
            4i64
        } else {
            5i64
        };
        if ins.getattr("raw")?.len()? as i64 != size {
            continue;
        }
        let disp = builtins
            .getattr("int")?
            .getattr("from_bytes")?
            .call(
                (
                    ins.getattr("raw")?.get_item(
                        py.get_type::<pyo3::types::PySlice>().call1((
                            2,
                            size - 1,
                            py.None(),
                        ))?,
                    )?,
                    "little",
                ),
                Some(&signed),
            )?;
        if disp.lt(0)? {
            stored.push(op.call_method1("neg", (&disp,))?);
        }
    }
    let stored = pyo3::types::PySet::new(py, stored)?;
    let mut used: Vec<Bound<'_, PyAny>> = Vec::new();
    for item in body.try_iter()? {
        let ins = item?;
        if ins.getattr("id")?.ne(uc.getattr("X86_INS_LEA")?)?
            || !(ins.getattr("raw")?.len()? == 3
                || ins.getattr("raw")?.len()? == 4)
            || ins
                .getattr("raw")?
                .get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        py.None(),
                        1,
                        py.None(),
                    ))?,
                )?
                .ne(PyBytes::new(py, b"\x8D"))?
        {
            continue;
        }
        let modrm = ins.getattr("raw")?.get_item(1)?;
        let masked =
            op.call_method1("and_", (&modrm, 0xC7))?;
        if !(masked.eq(0x46)? || masked.eq(0x86)?) {
            continue;
        }
        let reg = op.call_method1(
            "and_",
            (op.call_method1("rshift", (&modrm, 3))?, 7),
        )?;
        if !(reg.eq(3)? || reg.eq(6)? || reg.eq(7)?) {
            continue;
        }
        let disp = builtins
            .getattr("int")?
            .getattr("from_bytes")?
            .call(
                (
                    ins.getattr("raw")?.get_item(
                        py.get_type::<pyo3::types::PySlice>().call1((
                            2,
                            py.None(),
                            py.None(),
                        ))?,
                    )?,
                    "little",
                ),
                Some(&signed),
            )?;
        if disp.lt(0)? {
            used.push(op.call_method1("neg", (&disp,))?);
        }
    }
    let used = pyo3::types::PySet::new(py, used)?;
    let widths = PyDict::new(py);
    for item in body.try_iter()? {
        let ins = item?;
        if ins.getattr("id")?.eq(uc.getattr("X86_INS_LEA")?)? {
            continue;
        }
        for pair in uc
            .getattr("_bp_operands")?
            .call1((&ins,))?
            .try_iter()?
        {
            let two = unpack_n(&pair?, 2)?;
            if two[0].ge(0)?
                || !(two[1].eq(1)? || two[1].eq(2)?)
            {
                continue;
            }
            let depth = op.call_method1("neg", (&two[0],))?;
            if depth.le(temps)? {
                continue;
            }
            if two[1].eq(2)? {
                widths.set_item(&depth, 2)?;
            } else {
                widths.call_method(
                    "setdefault",
                    (&depth, 1),
                    None,
                )?;
            }
        }
    }
    let wdepths: Bound<'_, PyAny> = match word_depths {
        Some(w) if w.is_truthy()? => w.clone(),
        _ => pyo3::types::PyTuple::empty(py).into_any(),
    };
    for depth in wdepths.try_iter()? {
        let depth = depth?;
        if depth.gt(temps)? {
            widths.set_item(
                &depth,
                builtins.call_method(
                    "max",
                    (
                        widths.call_method(
                            "get",
                            (&depth, 0),
                            None,
                        )?,
                        2,
                    ),
                    None,
                )?,
            )?;
        }
    }
    let cdepths: Bound<'_, PyAny> = match char_depths {
        Some(c) if c.is_truthy()? => c.clone(),
        _ => pyo3::types::PyTuple::empty(py).into_any(),
    };
    for depth in cdepths.try_iter()? {
        let depth = depth?;
        if depth.gt(temps)?
            && widths
                .call_method("get", (&depth, 1), None)?
                .eq(1)?
        {
            widths.set_item(&depth, 4)?;
        }
    }
    // NOTE: `_py` slices `body[1:]` afresh per
    // pair loop (and probes the jcc chain only
    // after the earlier guard halves fail).
    let tail_of = || -> PyResult<Bound<'_, PyAny>> {
        body.get_item(
            py.get_type::<pyo3::types::PySlice>().call1((
                1,
                py.None(),
                py.None(),
            ))?,
        )
    };
    for pair in builtins
        .call_method("zip", (body, tail_of()?), None)?
        .try_iter()?
    {
        let two = unpack_n(&pair?, 2)?;
        let (first, second) = (&two[0], &two[1]);
        // NOTE: each jcc half runs only while all
        // previous halves failed (the `_py` ors).
        let plain_jump = || -> PyResult<bool> {
            Ok((second.getattr("id")?.eq(uc.getattr("X86_INS_JL")?)?
                && !uc
                    .getattr("_has_pfx")?
                    .call1((
                        second.getattr("raw")?,
                        PyBytes::new(py, b"\xf2"),
                    ))?
                    .is_truthy()?)
                || (second.getattr("id")?.eq(
                    uc.getattr("X86_INS_JGE")?,
                )?
                    && !uc
                        .getattr("_has_pfx")?
                        .call1((
                            second.getattr("raw")?,
                            PyBytes::new(py, b"\xf2"),
                        ))?
                        .is_truthy()?)
                || (second
                    .getattr("id")?
                    .eq(uc.getattr("X86_INS_JLE")?)?
                    && !uc
                        .getattr("_has_pfx")?
                        .call1((
                            second.getattr("raw")?,
                            PyBytes::new(py, b"\xf2"),
                        ))?
                        .is_truthy()?)
                || (second.getattr("id")?.eq(
                    uc.getattr("X86_INS_JG")?,
                )?
                    && !uc
                        .getattr("_has_pfx")?
                        .call1((
                            second.getattr("raw")?,
                            PyBytes::new(py, b"\xf2"),
                        ))?
                        .is_truthy()?))
        };
        if second.getattr("branch_target")?.is_none()
            || first.getattr("reloc")?.is_truthy()?
            || second.getattr("reloc")?.is_truthy()?
            || first.getattr("id")?.ne(uc.getattr("X86_INS_CMP")?)?
            || !plain_jump()?
            || second.getattr("raw")?.len()? != 2
        {
            continue;
        }
        let disp = if first.getattr("raw")?.len()? == 4
            && first
                .getattr("raw")?
                .get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        py.None(),
                        2,
                        py.None(),
                    ))?,
                )?
                .eq(PyBytes::new(py, b"\x83\x7e"))?
        {
            Some(
                builtins
                    .getattr("int")?
                    .getattr("from_bytes")?
                    .call(
                        (
                            first.getattr("raw")?.get_item(
                                py.get_type::<pyo3::types::PySlice>()
                                    .call1((
                                        2,
                                        3,
                                        py.None(),
                                    ))?,
                            )?,
                            "little",
                        ),
                        Some(&signed),
                    )?,
            )
        } else if first.getattr("raw")?.len()? == 6
            && first
                .getattr("raw")?
                .get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        py.None(),
                        2,
                        py.None(),
                    ))?,
                )?
                .eq(PyBytes::new(py, b"\x81\xbe"))?
        {
            Some(
                builtins
                    .getattr("int")?
                    .getattr("from_bytes")?
                    .call(
                        (
                            first.getattr("raw")?.get_item(
                                py.get_type::<pyo3::types::PySlice>()
                                    .call1((
                                        2,
                                        4,
                                        py.None(),
                                    ))?,
                            )?,
                            "little",
                        ),
                        Some(&signed),
                    )?,
            )
        } else {
            None
        };
        let disp = match disp {
            Some(d) => d,
            None => continue,
        };
        let depth = op.call_method1("neg", (&disp,))?;
        if disp.lt(0)?
            && op
                .call_method1("contains", (&widths, &depth,))?
                .is_truthy()?
            && widths
                .as_any()
                .get_item(&depth)?
                .eq(2)?
            && depth.gt(temps)?
        {
            widths.set_item(&depth, 3)?;
        }
    }
    for pair in builtins
        .call_method("zip", (body, tail_of()?), None)?
        .try_iter()?
    {
        let two = unpack_n(&pair?, 2)?;
        let (first, second) = (&two[0], &two[1]);
        if first.getattr("reloc")?.is_truthy()?
            || second.getattr("reloc")?.is_truthy()?
            || first.getattr("id")?.ne(uc.getattr("X86_INS_MOV")?)?
            || second.getattr("raw")?.ne(PyBytes::new(py, b"\x99"))?
            || !(first.getattr("raw")?.len()? == 3
                || first.getattr("raw")?.len()? == 4)
            || first
                .getattr("raw")?
                .get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        py.None(),
                        1,
                        py.None(),
                    ))?,
                )?
                .ne(PyBytes::new(py, b"\x8b"))?
        {
            continue;
        }
        let modrm = first.getattr("raw")?.get_item(1)?;
        let masked =
            op.call_method1("and_", (&modrm, 0xC7))?;
        if !(masked.eq(0x46)? || masked.eq(0x86)?) {
            continue;
        }
        if op
            .call_method1(
                "and_",
                (op.call_method1("rshift", (&modrm, 3))?, 7),
            )?
            .ne(0)?
        {
            continue;
        }
        let size = if op
            .call_method1("and_", (&modrm, 0xC0))?
            .eq(0x40)?
        {
            3i64
        } else {
            4i64
        };
        if first.getattr("raw")?.len()? as i64 != size {
            continue;
        }
        let disp = builtins
            .getattr("int")?
            .getattr("from_bytes")?
            .call(
                (
                    first.getattr("raw")?.get_item(
                        py.get_type::<pyo3::types::PySlice>().call1((
                            2,
                            size,
                            py.None(),
                        ))?,
                    )?,
                    "little",
                ),
                Some(&signed),
            )?;
        let depth = op.call_method1("neg", (&disp,))?;
        if disp.lt(0)?
            && op
                .call_method1("contains", (&widths, &depth,))?
                .is_truthy()?
            && widths
                .as_any()
                .get_item(&depth)?
                .eq(2)?
            && depth.gt(temps)?
        {
            widths.set_item(&depth, 3)?;
        }
    }
    let mut scalar_regions: Vec<(Bound<'_, PyAny>, Bound<'_, PyAny>, Bound<'_, PyAny>)> =
        Vec::new();
    for depth in builtins
        .call_method1("sorted", (&widths,))?
        .try_iter()?
    {
        let depth = depth?;
        let code = widths.as_any().get_item(&depth)?;
        let kind = if code.eq(1)? {
            "byte"
        } else if code.eq(4)? {
            "char"
        } else if code.eq(3)? {
            "integer"
        } else {
            "word"
        };
        let size = if kind == "byte" || kind == "char" {
            1i64
        } else {
            2i64
        };
        let lo = op.call_method1(
            "add",
            (
                op.call_method1("sub", (&depth, size))?,
                1,
            ),
        )?;
        if lo.lt(&op.call_method1("add", (temps, 1))?)?
            || depth.gt(&op.call_method1("add", (temps, &total))?)?
        {
            continue;
        }
        let mut overlaps = false;
        for (olo, ohi, _) in &scalar_regions {
            if op.call_method1("le", (&lo, ohi))?.is_truthy()?
                && op.call_method1("le", (olo, &depth))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        scalar_regions.push((
            lo,
            depth,
            kind.into_pyobject(py)?.into_any(),
        ));
    }
    let clean_span = |base: &Bound<'_, PyAny>,
                      extent: &Bound<'_, PyAny>|
     -> PyResult<bool> {
        for item in body.try_iter()? {
            let ins = item?;
            for pair in uc
                .getattr("_bp_operands")?
                .call1((&ins,))?
                .try_iter()?
            {
                let two = unpack_n(&pair?, 2)?;
                if two[1].lt(2)?
                    || ins.getattr("id")?.eq(
                        uc.getattr("X86_INS_LEA")?,
                    )?
                {
                    continue;
                }
                if op.call_method1("le", (base, &two[0]))?.is_truthy()?
                    && op
                        .call_method1(
                            "lt",
                            (
                                &two[0],
                                op.call_method1(
                                    "add",
                                    (base, extent),
                                )?,
                            ),
                        )?
                        .is_truthy()?
                {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    };
    let caps_map: Bound<'_, PyAny> = match caps {
        Some(c) if c.is_truthy()? => c.clone(),
        _ => PyDict::new(py).into_any(),
    };
    let mut ff_len: Vec<Bound<'_, PyAny>> = Vec::new();
    let mut sized_at: Vec<Bound<'_, PyAny>> = Vec::new();
    for item in caps_map.call_method0("items")?.try_iter()? {
        let pair = unpack_n(&item?, 2)?;
        if pair[1].eq(0xFF)? {
            ff_len.push(pair[0].clone());
        }
        if pair[1].ne(0xFF)? {
            sized_at.push(pair[0].clone());
        }
    }
    let ff_len = pyo3::types::PySet::new(py, ff_len)?;
    let sized_at = pyo3::types::PySet::new(py, sized_at)?;
    let op_set: Bound<'_, PyAny> = match op_depths {
        Some(o) if o.is_truthy()? => o.clone(),
        _ => pyo3::types::PySet::empty(py)?.into_any(),
    };
    let arg_set: Bound<'_, PyAny> = match arg_depths {
        Some(a) if a.is_truthy()? => a.clone(),
        _ => pyo3::types::PySet::empty(py)?.into_any(),
    };
    let open_union = op.call_method1(
        "or_",
        (
            op.call_method1(
                "or_",
                (
                    op.call_method1(
                        "or_",
                        (&stored, &ff_len),
                    )?,
                    &op_set,
                ),
            )?,
            &arg_set,
        ),
    )?;
    let mut kept: Vec<Bound<'_, PyAny>> = Vec::new();
    for depth in builtins
        .call_method1(
            "sorted",
            (op.call_method1("and_", (&open_union, &used))?,),
        )?
        .try_iter()?
    {
        let depth = depth?;
        let buf_map: Bound<'_, PyAny> = match buf_depths {
            Some(b) if b.is_truthy()? => b.clone(),
            _ => PyDict::new(py).into_any(),
        };
        if op
            .call_method1("contains", (&buf_map, &depth,))?
            .is_truthy()?
            && !op
                .call_method1(
                    "contains",
                    (
                        op.call_method1(
                            "or_",
                            (
                                op.call_method1(
                                    "or_",
                                    (&stored, &ff_len),
                                )?,
                                &op_set,
                            ),
                        )?,
                        &depth,
                    ),
                )?
                .is_truthy()?
        {
            continue;
        }
        if op
            .call_method1("contains", (&sized_at, &depth,))?
            .is_truthy()?
        {
            continue;
        }
        if depth.lt(256)?
            || op.call_method1("mod", (&depth, 2))?.is_truthy()?
            || depth.gt(&op.call_method1("add", (temps, &total))?)?
            || op
                .call_method1("sub", (&depth, 255))?
                .lt(&op.call_method1("add", (temps, 1))?)?
        {
            continue;
        }
        let base = op.call_method1("neg", (&depth,))?;
        let e256 = 256i64.into_pyobject(py)?.into_any();
        if !clean_span(&base, &e256)? {
            continue;
        }
        let lo = op.call_method1("sub", (&depth, 255))?;
        let mut overlaps = false;
        for d in &kept {
            let klo = op.call_method1("sub", (d, 255))?;
            if op.call_method1("le", (&lo, d))?.is_truthy()?
                && op.call_method1("le", (&klo, &depth))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        kept.push(depth);
    }
    let mut decls: Vec<Bound<'_, PyAny>> = Vec::new();
    let locals_map = PyDict::new(py);
    let mut cursor = op.call_method1("add", (temps, 1))?;
    let mut pad_no: i64 = 0;
    let mut sized: Vec<(
        Bound<'_, PyAny>,
        Bound<'_, PyAny>,
        Bound<'_, PyAny>,
    )> = Vec::new();
    for item in builtins
        .call_method1("sorted", (caps_map.call_method0("items")?,))?
        .try_iter()?
    {
        let pair = unpack_n(&item?, 2)?;
        let (depth, capacity) = (&pair[0], &pair[1]);
        if capacity.eq(0xFF)? {
            continue;
        }
        let size = op.call_method1("add", (capacity, 1))?;
        let lo = op.call_method1("sub", (depth, capacity))?;
        if op.call_method1("mod", (depth, 2))?.is_truthy()?
            || lo.lt(&op.call_method1("add", (temps, 1))?)?
            || depth.gt(&op.call_method1("add", (temps, &total))?)?
        {
            continue;
        }
        let mut overlaps = false;
        for d in &kept {
            let klo = op.call_method1("sub", (d, 255))?;
            if op.call_method1("le", (&lo, d))?.is_truthy()?
                && op.call_method1("le", (&klo, depth))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        for (lo2, hi2, kind) in &scalar_regions {
            if kind.ne("byte")?
                && op.call_method1("le", (&lo, hi2))?.is_truthy()?
                && op.call_method1("le", (lo2, depth))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        let base = op.call_method1("neg", (depth,))?;
        if !clean_span(&base, &size)? {
            continue;
        }
        sized.push((lo, depth.clone(), size));
    }
    let shallow: Vec<Bound<'_, PyAny>> = builtins
        .call_method1(
            "sorted",
            (op.call_method1(
                "sub",
                (
                    op.call_method1(
                        "sub",
                        (
                            op.call_method1(
                                "and_",
                                (&op_set, &used),
                            )?,
                            &sized_at,
                        ),
                    )?,
                    &ff_len,
                ),
            )?,),
        )?
        .try_iter()?
        .collect::<PyResult<_>>()?;
    let bounds = pyo3::types::PySet::new(py, shallow.clone())?;
    for depth in &shallow {
        if op.call_method1("mod", (depth, 2))?.is_truthy()?
            || depth.ge(256)?
        {
            continue;
        }
        let mut lo = depth.clone();
        while op
            .call_method1("sub", (&lo, 1))?
            .ge(&op.call_method1("add", (temps, 1))?)?
        {
            let prev = op.call_method1("sub", (&lo, 1))?;
            if op
                .call_method1("contains", (&bounds, &prev,))?
                .is_truthy()?
            {
                break;
            }
            let mut blocked = false;
            for (lo2, hi2, _) in &sized {
                if op.call_method1("le", (lo2, &prev))?.is_truthy()?
                    && op
                        .call_method1("le", (&prev, hi2))?
                        .is_truthy()?
                {
                    blocked = true;
                    break;
                }
            }
            if blocked {
                break;
            }
            for d in &kept {
                let klo = op.call_method1("sub", (d, 255))?;
                if op.call_method1("le", (&klo, &prev))?.is_truthy()?
                    && op
                        .call_method1("le", (&prev, d))?
                        .is_truthy()?
                {
                    blocked = true;
                    break;
                }
            }
            if blocked {
                break;
            }
            for (lo2, hi2, kind) in &scalar_regions {
                if kind.ne("byte")?
                    && op
                        .call_method1("le", (lo2, &prev))?
                        .is_truthy()?
                    && op
                        .call_method1("le", (&prev, hi2))?
                        .is_truthy()?
                {
                    blocked = true;
                    break;
                }
            }
            if blocked {
                break;
            }
            lo = prev;
        }
        let size = op.call_method1(
            "add",
            (op.call_method1("sub", (depth, &lo))?, 1),
        )?;
        if size.lt(2)?
            || depth.gt(&op.call_method1("add", (temps, &total))?)?
        {
            continue;
        }
        let base = op.call_method1("neg", (depth,))?;
        if !clean_span(&base, &size)? {
            continue;
        }
        sized.push((lo, depth.clone(), size));
    }
    let fit_candidates: Vec<Bound<'_, PyAny>> = builtins
        .call_method1(
            "sorted",
            (op.call_method1(
                "sub",
                (
                    op.call_method1(
                        "sub",
                        (
                            op.call_method1(
                                "and_",
                                (&open_union, &used),
                            )?,
                            pyo3::types::PySet::new(py, kept.clone())?,
                        ),
                    )?,
                    &sized_at,
                ),
            )?,),
        )?
        .try_iter()?
        .collect::<PyResult<_>>()?;
    for depth in &fit_candidates {
        let buf_map: Bound<'_, PyAny> = match buf_depths {
            Some(b) if b.is_truthy()? => b.clone(),
            _ => PyDict::new(py).into_any(),
        };
        if op
            .call_method1("contains", (&buf_map, depth,))?
            .is_truthy()?
            && !op
                .call_method1(
                    "contains",
                    (
                        op.call_method1(
                            "or_",
                            (
                                op.call_method1(
                                    "or_",
                                    (&stored, &ff_len),
                                )?,
                                &op_set,
                            ),
                        )?,
                        depth,
                    ),
                )?
                .is_truthy()?
        {
            continue;
        }
        if op.call_method1("mod", (depth, 2))?.is_truthy()?
            || depth.gt(&op.call_method1("add", (temps, &total))?)?
        {
            continue;
        }
        let mut overlaps = false;
        for (lo2, hi2, _) in &sized {
            if op.call_method1("le", (lo2, depth))?.is_truthy()?
                && op.call_method1("le", (depth, hi2))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        let mut lo = op.call_method1("add", (temps, 1))?;
        let mut inside = false;
        let mut obstacles: Vec<(Bound<'_, PyAny>, Bound<'_, PyAny>)> =
            Vec::new();
        for d in &kept {
            obstacles.push((
                op.call_method1("sub", (d, 255))?,
                d.clone(),
            ));
        }
        for (a, b, _) in &scalar_regions {
            obstacles.push((a.clone(), b.clone()));
        }
        for (a, b, _) in &sized {
            obstacles.push((a.clone(), b.clone()));
        }
        for (olo, ohi) in &obstacles {
            if op.call_method1("le", (olo, depth))?.is_truthy()?
                && op.call_method1("le", (depth, ohi))?.is_truthy()?
            {
                inside = true;
                break;
            }
            if ohi.lt(depth)? {
                lo = builtins.call_method(
                    "max",
                    (lo, op.call_method1("add", (ohi, 1))?),
                    None,
                )?;
            }
        }
        if inside {
            continue;
        }
        let size = op.call_method1(
            "add",
            (op.call_method1("sub", (depth, &lo))?, 1),
        )?;
        if size.lt(2)? || size.gt(255)? {
            continue;
        }
        let base = op.call_method1("neg", (depth,))?;
        if !clean_span(&base, &size)? {
            continue;
        }
        sized.push((lo, depth.clone(), size));
    }
    let mut bufs: Vec<(
        Bound<'_, PyAny>,
        Bound<'_, PyAny>,
        Bound<'_, PyAny>,
    )> = Vec::new();
    let buf_map: Bound<'_, PyAny> = match buf_depths {
        Some(b) if b.is_truthy()? => b.clone(),
        _ => PyDict::new(py).into_any(),
    };
    for item in builtins
        .call_method1("sorted", (buf_map.call_method0("items")?,))?
        .try_iter()?
    {
        let pair = unpack_n(&item?, 2)?;
        let (depth, extent) = (&pair[0], &pair[1]);
        if extent.lt(2)?
            || op.call_method1("mod", (extent, 2))?.is_truthy()?
            || op.call_method1("mod", (depth, 2))?.is_truthy()?
        {
            continue;
        }
        let lo = op.call_method1(
            "add",
            (op.call_method1("sub", (depth, extent))?, 1),
        )?;
        if lo.lt(&op.call_method1("add", (temps, 1))?)?
            || depth.gt(&op.call_method1("add", (temps, &total))?)?
        {
            continue;
        }
        let mut overlaps = false;
        for d in &kept {
            let klo = op.call_method1("sub", (d, 255))?;
            if op.call_method1("le", (&lo, d))?.is_truthy()?
                && op.call_method1("le", (&klo, depth))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        for (lo2, hi2, kind) in &scalar_regions {
            if kind.ne("byte")?
                && op.call_method1("le", (&lo, hi2))?.is_truthy()?
                && op.call_method1("le", (lo2, depth))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        for (lo2, hi2, _) in &sized {
            if op.call_method1("le", (&lo, hi2))?.is_truthy()?
                && op.call_method1("le", (lo2, depth))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        let base = op.call_method1("neg", (depth,))?;
        if !clean_span(&base, extent)? {
            continue;
        }
        bufs.push((lo, depth.clone(), extent.clone()));
    }
    let mut ptrs: Vec<(Bound<'_, PyAny>, Bound<'_, PyAny>)> =
        Vec::new();
    let pdepths: Bound<'_, PyAny> = match ptr_depths {
        Some(p) if p.is_truthy()? => p.clone(),
        _ => pyo3::types::PyTuple::empty(py).into_any(),
    };
    for depth in builtins
        .call_method1("sorted", (&pdepths,))?
        .try_iter()?
    {
        let depth = depth?;
        if op.call_method1("mod", (&depth, 2))?.is_truthy()?
            || depth.lt(4)?
            || depth.gt(&op.call_method1("add", (temps, &total))?)?
            || op
                .call_method1("sub", (&depth, 3))?
                .lt(&op.call_method1("add", (temps, 1))?)?
        {
            continue;
        }
        let lo = op.call_method1("sub", (&depth, 3))?;
        let mut overlaps = false;
        for d in &kept {
            let klo = op.call_method1("sub", (d, 255))?;
            if op.call_method1("le", (&lo, d))?.is_truthy()?
                && op.call_method1("le", (&klo, &depth))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        for (lo2, hi2, _) in &sized {
            if op.call_method1("le", (&lo, hi2))?.is_truthy()?
                && op.call_method1("le", (lo2, &depth))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        for (lo2, hi2, kind) in &scalar_regions {
            if (kind.eq("byte")?
                || lo2.lt(&lo)?
                || hi2.gt(&depth)?)
                && op.call_method1("le", (&lo, hi2))?.is_truthy()?
                && op.call_method1("le", (lo2, &depth))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        let base = op.call_method1("neg", (&depth,))?;
        let mut clean = true;
        for (npos, item) in body.try_iter()?.enumerate() {
            let ins = item?;
            for pair in uc
                .getattr("_bp_operands")?
                .call1((&ins,))?
                .try_iter()?
            {
                let two = unpack_n(&pair?, 2)?;
                if ins.getattr("id")?.eq(uc.getattr("X86_INS_LEA")?)? {
                    continue;
                }
                if (ins.getattr("id")?.eq(uc.getattr("X86_INS_LES")?)?
                    || ins.getattr("id")?.eq(
                        uc.getattr("X86_INS_LDS")?,
                    )?)
                    && two[0].eq(&base)?
                    && two[1].eq(4)?
                {
                    continue;
                }
                if !(op
                    .call_method1("le", (&base, &two[0]))?
                    .is_truthy()?
                    && op
                        .call_method1(
                            "lt",
                            (
                                &two[0],
                                op.call_method1("add", (&base, 4))?,
                            ),
                        )?
                        .is_truthy()?)
                {
                    continue;
                }
                if two[1].lt(2)? {
                    clean = false;
                    break;
                }
                if ins.getattr("id")?.eq(uc.getattr("X86_INS_MOV")?)?
                    && two[1].eq(2)?
                    && op
                        .call_method1(
                            "contains",
                            (
                                ins.getattr("op_str")?
                                    .call_method1(
                                        "split",
                                        (",",),
                                    )?
                                    .get_item(0)?,
                                "[",
                            ),
                        )?
                        .is_truthy()?
                {
                    continue;
                }
                if ins.getattr("id")?.eq(uc.getattr("X86_INS_PUSH")?)?
                    && two[1].eq(2)?
                    && uc
                        .getattr("_ptr_push_pair")?
                        .call1((
                            body,
                            (npos as i64)
                                .into_pyobject(py)?
                                .into_any(),
                            &base,
                        ))?
                        .is_truthy()?
                {
                    continue;
                }
                clean = false;
                break;
            }
            if !clean {
                break;
            }
        }
        if !clean {
            continue;
        }
        ptrs.push((lo, depth));
    }
    for (lo, hi, _) in &sized {
        let mut next: Vec<(
            Bound<'_, PyAny>,
            Bound<'_, PyAny>,
            Bound<'_, PyAny>,
        )> = Vec::new();
        for (a, b, kind) in &scalar_regions {
            if kind.ne("byte")?
                || b.lt(lo)?
                || a.gt(hi)?
            {
                next.push((a.clone(), b.clone(), kind.clone()));
            }
        }
        scalar_regions = next;
    }
    for (lo, hi, _) in &bufs {
        let mut next: Vec<(
            Bound<'_, PyAny>,
            Bound<'_, PyAny>,
            Bound<'_, PyAny>,
        )> = Vec::new();
        for (a, b, kind) in &scalar_regions {
            if kind.ne("byte")?
                || b.lt(lo)?
                || a.gt(hi)?
            {
                next.push((a.clone(), b.clone(), kind.clone()));
            }
        }
        scalar_regions = next;
    }
    for (lo, hi) in &ptrs {
        let mut next: Vec<(
            Bound<'_, PyAny>,
            Bound<'_, PyAny>,
            Bound<'_, PyAny>,
        )> = Vec::new();
        for (a, b, kind) in &scalar_regions {
            if kind.eq("byte")?
                || b.lt(lo)?
                || a.gt(hi)?
            {
                next.push((a.clone(), b.clone(), kind.clone()));
            }
        }
        scalar_regions = next;
    }
    let mut combined: Vec<(
        Bound<'_, PyAny>,
        Bound<'_, PyAny>,
        Bound<'_, PyAny>,
        Bound<'_, PyAny>,
    )> = Vec::new();
    for d in &kept {
        combined.push((
            op.call_method1("sub", (d, 255))?,
            d.clone(),
            "string".into_pyobject(py)?.into_any(),
            256i64.into_pyobject(py)?.into_any(),
        ));
    }
    for (lo, hi, kind) in &scalar_regions {
        let mut overlaps = false;
        for d in &kept {
            let klo = op.call_method1("sub", (d, 255))?;
            if op.call_method1("le", (lo, d))?.is_truthy()?
                && op.call_method1("le", (&klo, hi))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        combined.push((
            lo.clone(),
            hi.clone(),
            kind.clone(),
            op.call_method1(
                "add",
                (op.call_method1("sub", (hi, lo))?, 1),
            )?,
        ));
    }
    for (lo, hi, size) in &sized {
        combined.push((
            lo.clone(),
            hi.clone(),
            "string".into_pyobject(py)?.into_any(),
            size.clone(),
        ));
    }
    let fdepths: Bound<'_, PyAny> = match file_depths {
        Some(f) if f.is_truthy()? => f.clone(),
        _ => pyo3::types::PyTuple::empty(py).into_any(),
    };
    for depth in builtins
        .call_method1("sorted", (&fdepths,))?
        .try_iter()?
    {
        let depth = depth?;
        if op.call_method1("mod", (&depth, 2))?.is_truthy()?
            || depth.lt(256)?
            || depth.gt(&op.call_method1("add", (temps, &total))?)?
            || op
                .call_method1("sub", (&depth, 255))?
                .lt(&op.call_method1("add", (temps, 1))?)?
        {
            continue;
        }
        let lo = op.call_method1("sub", (&depth, 255))?;
        let mut overlaps = false;
        for d in &kept {
            let klo = op.call_method1("sub", (d, 255))?;
            if op.call_method1("le", (&lo, d))?.is_truthy()?
                && op.call_method1("le", (&klo, &depth))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        for (lo2, hi2, _) in &scalar_regions {
            if op.call_method1("le", (&lo, hi2))?.is_truthy()?
                && op.call_method1("le", (lo2, &depth))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        for (lo2, hi2, _) in &sized {
            if op.call_method1("le", (&lo, hi2))?.is_truthy()?
                && op.call_method1("le", (lo2, &depth))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        for (lo2, hi2, _, _) in &combined {
            if op.call_method1("le", (&lo, hi2))?.is_truthy()?
                && op.call_method1("le", (lo2, &depth))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        let base = op.call_method1("neg", (&depth,))?;
        let e256 = 256i64.into_pyobject(py)?.into_any();
        if !clean_span(&base, &e256)? {
            continue;
        }
        combined.push((
            lo,
            depth,
            "text".into_pyobject(py)?.into_any(),
            256i64.into_pyobject(py)?.into_any(),
        ));
    }
    let udepths: Bound<'_, PyAny> = match untyped_depths {
        Some(u) if u.is_truthy()? => u.clone(),
        _ => pyo3::types::PyTuple::empty(py).into_any(),
    };
    for depth in builtins
        .call_method1("sorted", (&udepths,))?
        .try_iter()?
    {
        let depth = depth?;
        if op.call_method1("mod", (&depth, 2))?.is_truthy()?
            || depth.lt(128)?
            || depth.gt(&op.call_method1("add", (temps, &total))?)?
            || op
                .call_method1("sub", (&depth, 127))?
                .lt(&op.call_method1("add", (temps, 1))?)?
        {
            continue;
        }
        let lo = op.call_method1("sub", (&depth, 127))?;
        let mut overlaps = false;
        for d in &kept {
            let klo = op.call_method1("sub", (d, 255))?;
            if op.call_method1("le", (&lo, d))?.is_truthy()?
                && op.call_method1("le", (&klo, &depth))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        for (lo2, hi2, _) in &scalar_regions {
            if op.call_method1("le", (&lo, hi2))?.is_truthy()?
                && op.call_method1("le", (lo2, &depth))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        for (lo2, hi2, _) in &sized {
            if op.call_method1("le", (&lo, hi2))?.is_truthy()?
                && op.call_method1("le", (lo2, &depth))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        for (lo2, hi2, _, _) in &combined {
            if op.call_method1("le", (&lo, hi2))?.is_truthy()?
                && op.call_method1("le", (lo2, &depth))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        let base = op.call_method1("neg", (&depth,))?;
        let e128 = 128i64.into_pyobject(py)?.into_any();
        if !clean_span(&base, &e128)? {
            continue;
        }
        combined.push((
            lo,
            depth,
            "file".into_pyobject(py)?.into_any(),
            128i64.into_pyobject(py)?.into_any(),
        ));
    }
    for (lo, hi) in &ptrs {
        let mut overlaps = false;
        for (lo2, hi2, _, _) in &combined {
            if op.call_method1("le", (lo, hi2))?.is_truthy()?
                && op.call_method1("le", (lo2, hi))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        combined.push((
            lo.clone(),
            hi.clone(),
            "pointer".into_pyobject(py)?.into_any(),
            4i64.into_pyobject(py)?.into_any(),
        ));
    }
    for (lo, hi, size) in &bufs {
        let mut overlaps = false;
        for (lo2, hi2, _, _) in &combined {
            if op.call_method1("le", (lo, hi2))?.is_truthy()?
                && op.call_method1("le", (lo2, hi))?.is_truthy()?
            {
                overlaps = true;
                break;
            }
        }
        if overlaps {
            continue;
        }
        combined.push((
            lo.clone(),
            hi.clone(),
            "buf".into_pyobject(py)?.into_any(),
            size.clone(),
        ));
    }
    let pylist = pyo3::types::PyList::new(
        py,
        combined
            .iter()
            .map(|(lo, hi, kind, size)| {
                (lo.clone(), hi.clone(), kind.clone(), size.clone())
                    .into_pyobject(py)
                    .map(|t| t.into_any())
            })
            .collect::<PyResult<Vec<_>>>()?,
    )?;
    let ordered = builtins.call_method1("sorted", (&pylist,))?;
    for row in ordered.try_iter()? {
        let quad = unpack_n(&row?, 4)?;
        let (lo, hi, kind, size) = (&quad[0], &quad[1], &quad[2], &quad[3]);
        frame_pad_to(
            py,
            &op,
            &builtins,
            &mut decls,
            &mut cursor,
            &mut pad_no,
            &op.call_method1("sub", (lo, 1))?,
        )?;
        frame_pad_to(
            py,
            &op,
            &builtins,
            &mut decls,
            &mut cursor,
            &mut pad_no,
            &op.call_method1("sub", (lo, 1))?,
        )?;
        let name = op.call_method1(
            "add",
            (
                "L",
                builtins.call_method1("format", (hi, ""))?,
            ),
        )?;
        if kind.eq("string")? && size.eq(256)? {
            decls.push(
                (name.clone(), "string", 256)
                    .into_pyobject(py)?
                    .into_any(),
            );
            locals_map.set_item(
                hi,
                (name, "string").into_pyobject(py)?,
            )?;
        } else if kind.eq("text")? {
            decls.push(
                (name.clone(), "Text", 256)
                    .into_pyobject(py)?
                    .into_any(),
            );
            locals_map.set_item(
                hi,
                (name, "text").into_pyobject(py)?,
            )?;
        } else if kind.eq("file")? {
            decls.push(
                (name.clone(), "file", 128)
                    .into_pyobject(py)?
                    .into_any(),
            );
            locals_map.set_item(
                hi,
                (name, "file").into_pyobject(py)?,
            )?;
        } else if kind.eq("pointer")? {
            decls.push(
                (name.clone(), "Pointer", 4)
                    .into_pyobject(py)?
                    .into_any(),
            );
            locals_map.set_item(
                hi,
                (name, "pointer").into_pyobject(py)?,
            )?;
        } else if kind.eq("buf")? {
            decls.push(
                (
                    name.clone(),
                    op.call_method1(
                        "add",
                        (
                            "array[0..",
                            op.call_method1(
                                "add",
                                (
                                    builtins.call_method1(
                                        "format",
                                        (
                                            op.call_method1(
                                                "sub",
                                                (size, 1),
                                            )?,
                                            "",
                                        ),
                                    )?,
                                    "] of Byte",
                                ),
                            )?,
                        ),
                    )?,
                    size.clone(),
                )
                    .into_pyobject(py)?
                    .into_any(),
            );
            locals_map.set_item(
                hi,
                (name, "buf").into_pyobject(py)?,
            )?;
        } else if kind.eq("string")? {
            decls.push(
                (
                    name.clone(),
                    op.call_method1(
                        "add",
                        (
                            "string[",
                            op.call_method1(
                                "add",
                                (
                                    builtins.call_method1(
                                        "format",
                                        (
                                            op.call_method1(
                                                "sub",
                                                (size, 1),
                                            )?,
                                            "",
                                        ),
                                    )?,
                                    "]",
                                ),
                            )?,
                        ),
                    )?,
                    size.clone(),
                )
                    .into_pyobject(py)?
                    .into_any(),
            );
            locals_map.set_item(
                hi,
                (name, "string").into_pyobject(py)?,
            )?;
        } else {
            let table = PyDict::new(py);
            table.set_item("byte", "Byte")?;
            table.set_item("word", "Word")?;
            table.set_item("integer", "Integer")?;
            table.set_item("char", "Char")?;
            let pascal = table.as_any().get_item(kind)?;
            decls.push(
                (
                    name.clone(),
                    pascal,
                    op.call_method1(
                        "add",
                        (
                            op.call_method1("sub", (hi, lo))?,
                            1,
                        ),
                    )?,
                )
                    .into_pyobject(py)?
                    .into_any(),
            );
            locals_map.set_item(
                hi,
                (name, kind.clone()).into_pyobject(py)?,
            )?;
        }
        cursor = op.call_method1("add", (hi, 1))?;
    }
    frame_pad_to(
        py,
        &op,
        &builtins,
        &mut decls,
        &mut cursor,
        &mut pad_no,
        &op.call_method1("add", (temps, &total))?,
    )?;
    let decls_list = pyo3::types::PyList::new(py, decls)?;
    let arr: Bound<'_, PyAny> = match array_depths {
        Some(a) => a.clone(),
        None => py.None().into_bound(py).into_any(),
    };
    uc.getattr("_carve_frame_arrays")?.call1((
        &decls_list,
        &locals_map,
        &arr,
    ))?;
    if cursor.ne(&op.call_method1(
        "add",
        (op.call_method1("add", (temps, &total))?, 1),
    )?)?
        || builtins
            .call_method1(
                "sum",
                (decls_list
                    .try_iter()?
                    .map(|r| {
                        r.and_then(|row| {
                            unpack_n(&row, 3)
                                .map(|t| t[2].clone())
                        })
                    })
                    .collect::<PyResult<Vec<_>>>()?,),
            )?
            .ne(&total)?
    {
        return Ok(None);
    }
    Ok(Some((
        decls_list.try_iter()?.collect::<PyResult<Vec<_>>>()?
            .into_iter()
            .map(|b| b.unbind())
            .collect(),
        locals_map.into_any().unbind(),
    )))
}

/// `unit_reconstruct._real_const` twin.
///
/// (literal, stop) for a Real constant loaded
/// into `regs` (immediate and zeroed lanes).
#[pyfunction]
fn real_const(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    pos: &Bound<'_, PyAny>,
    regs: &Bound<'_, PyAny>,
) -> PyResult<Option<(Py<PyAny>, Py<PyAny>)>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let mut words: Vec<Bound<'_, PyAny>> = Vec::new();
    let mut cursor = pos.clone();
    for reg in regs.try_iter()? {
        let reg = reg?;
        if op
            .call_method1("ge", (&cursor, insns.len()?))?
            .is_truthy()?
        {
            return Ok(None);
        }
        let hit = uc
            .getattr("_reg_load")?
            .call1((insns.get_item(&cursor)?,))?;
        if !hit.is_none()
            && hit.get_item(0)?.eq(&reg)?
            && hit.get_item(1)?.get_item(0)?.eq("imm")?
        {
            words.push(hit.get_item(1)?.get_item(1)?);
            cursor = op.call_method1("add", (&cursor, 1))?;
            continue;
        }
        if uc
            .getattr("_reg_zero")?
            .call1((insns.get_item(&cursor)?,))?
            .eq(&reg)?
        {
            words.push(0i64.into_pyobject(py)?.into_any());
            cursor = op.call_method1("add", (&cursor, 1))?;
            continue;
        }
        return Ok(None);
    }
    let words_list = pyo3::types::PyList::new(py, words)?;
    let raw = builtins.call_method1(
        "bytes",
        (pyo3::types::PyList::new(
            py,
            [
                op.call_method1(
                    "and_",
                    (words_list.get_item(0)?, 0xFF),
                )?,
                op.call_method1(
                    "and_",
                    (
                        op.call_method1(
                            "rshift",
                            (words_list.get_item(0)?, 8),
                        )?,
                        0xFF,
                    ),
                )?,
                op.call_method1(
                    "and_",
                    (words_list.get_item(1)?, 0xFF),
                )?,
                op.call_method1(
                    "and_",
                    (
                        op.call_method1(
                            "rshift",
                            (words_list.get_item(1)?, 8),
                        )?,
                        0xFF,
                    ),
                )?,
                op.call_method1(
                    "and_",
                    (words_list.get_item(2)?, 0xFF),
                )?,
                op.call_method1(
                    "and_",
                    (
                        op.call_method1(
                            "rshift",
                            (words_list.get_item(2)?, 8),
                        )?,
                        0xFF,
                    ),
                )?,
            ],
        )?,),
    )?;
    Ok(Some((
        uc.getattr("_real_literal")?.call1((&raw,))?.unbind(),
        cursor.unbind(),
    )))
}

/// `unit_reconstruct._table_scopes_counts` twin.
///
/// Scoped bodies plus the max loop bound per
/// scope-tagged counter (0-based maximum wins).
#[pyfunction]
#[pyo3(signature = (data, paragraphs, main_insns, pre_entry = None, pre_relocs = None))]
fn table_scopes_counts(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    paragraphs: &Bound<'_, PyAny>,
    main_insns: &Bound<'_, PyAny>,
    pre_entry: Option<&Bound<'_, PyAny>>,
    pre_relocs: Option<&Bound<'_, PyAny>>,
) -> PyResult<(Py<PyAny>, Py<PyAny>)> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let entry: Bound<'_, PyAny> = match pre_entry {
        Some(e) => e.clone(),
        None => pyo3::types::PyBytes::new(py, b"").into_any(),
    };
    let relocs: Bound<'_, PyAny> = match pre_relocs {
        Some(r) => r.clone(),
        None => pyo3::types::PyFrozenSet::empty(py)?.into_any(),
    };
    let scoped = uc.getattr("_scoped_bodies")?.call1((
        data,
        paragraphs,
        main_insns,
        &entry,
        &relocs,
    ))?;
    let counts = PyDict::new(py);
    for item in scoped.try_iter()? {
        let pair = unpack_n(&item?, 2)?;
        for cell in uc
            .getattr("sweep_table_bounds")?
            .call1((&pair[1], &pair[0]))?
            .call_method0("items")?
            .try_iter()?
        {
            let kv = unpack_n(&cell?, 2)?;
            if !op
                .call_method1("contains", (&counts, &kv[0],))?
                .is_truthy()?
                || kv[1].gt(counts.as_any().get_item(&kv[0])?)?
            {
                counts.set_item(&kv[0], &kv[1])?;
            }
        }
    }
    Ok((
        scoped.unbind(),
        counts.into_any().unbind(),
    ))
}

/// `unit_reconstruct._special_shell_lines` twin.
///
/// BASM lines for a non-frame shell body (the
/// convert_span link-safety gates, verbatim).
#[pyfunction]
fn special_shell_lines(
    py: Python<'_>,
    kind: &Bound<'_, PyAny>,
    body: &Bound<'_, PyAny>,
    paragraph: &Bound<'_, PyAny>,
    data_para: &Bound<'_, PyAny>,
    data_symbol: &Bound<'_, PyAny>,
    code_symbol: &Bound<'_, PyAny>,
    code_names: &Bound<'_, PyAny>,
    code_units: &Bound<'_, PyAny>,
    unit_entries: &Bound<'_, PyAny>,
    system_seg: &Bound<'_, PyAny>,
    starts: &Bound<'_, PyAny>,
) -> PyResult<(Py<PyAny>, Py<PyAny>)> {
    let _ = kind;
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let builtins = py.import("builtins")?;
    let mut rewritten: Vec<Bound<'_, PyAny>> = Vec::new();
    for item in body.try_iter()? {
        let ins = item?;
        if !ins.getattr("far_call")?.is_none() {
            return Ok((
                py.None().into_bound(py).into_any().unbind(),
                "far-call".into_pyobject(py)?.into_any().unbind(),
            ));
        }
        if ins.getattr("reloc")?.is_truthy()? {
            let fixed =
                uc.getattr("_segment_const_symbol")?.call1((
                    &ins,
                    paragraph,
                    data_para,
                    data_symbol,
                    code_symbol,
                ))?;
            if fixed.is_none() {
                return Ok((
                    py.None().into_bound(py).into_any().unbind(),
                    "reloc".into_pyobject(py)?.into_any().unbind(),
                ));
            }
            rewritten.push(fixed);
        } else {
            let spelled = uc
                .getattr("_offset_const_symbol")?
                .call1((&ins, code_names))?;
            if spelled.is_truthy()? {
                rewritten.push(spelled);
            } else {
                rewritten.push(ins);
            }
        }
    }
    let kwargs = PyDict::new(py);
    kwargs.set_item(
        "proc_starts",
        builtins.call_method1("frozenset", (starts,))?,
    )?;
    kwargs.set_item("own_para", paragraph)?;
    let lines = uc.getattr("_asm_block")?.call(
        (
            builtins.call_method1(
                "list",
                (pyo3::types::PyList::new(py, rewritten)?,),
            )?,
            code_units,
            unit_entries,
            system_seg,
        ),
        Some(&kwargs),
    )?;
    let mut texts: Vec<Py<PyAny>> = Vec::new();
    for line in lines.try_iter()? {
        texts.push(line?.getattr("text")?.unbind());
    }
    Ok((
        texts.into_pyobject(py)?.into_any().unbind(),
        "".into_pyobject(py)?.into_any().unbind(),
    ))
}

/// `unit_reconstruct._call_args_text` twin.
///
/// Pascal texts for call_with_args shapes (slot
/// widths gate the push shapes; each spells
/// through `_param_arg_text`).
#[pyfunction]
fn call_args_text(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    instructions: &Bound<'_, PyAny>,
    declarable: &Bound<'_, PyAny>,
    raw_args: &Bound<'_, PyAny>,
    order: &Bound<'_, PyAny>,
) -> PyResult<Option<Vec<Py<PyAny>>>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let builtins = py.import("builtins")?;
    if declarable.len()? != raw_args.len()? {
        return Ok(None);
    }
    let mut items: Vec<Py<PyAny>> = Vec::new();
    for pair in builtins
        .call_method("zip", (declarable, raw_args), None)?
        .try_iter()?
    {
        let two = unpack_n(&pair?, 2)?;
        let trio = unpack_n(&two[1], 3)?;
        let word_shape =
            ("word", 1).into_pyobject(py)?.into_any();
        let is_word_pair = (trio[0].clone(), trio[1].clone())
            .into_pyobject(py)?
            .into_any()
            .eq(&word_shape)?;
        if two[0].getattr("size")?.eq(2)? && !is_word_pair {
            return Ok(None);
        }
        let size = two[0].getattr("size")?;
        if (size.eq(4)? || size.eq(6)?) && {
            let probe = (trio[0].clone(), trio[1].clone())
                .into_pyobject(py)?
                .into_any();
            !(probe.eq(
                ("far", 2).into_pyobject(py)?.into_any(),
            )? || probe.eq(
                ("frame", 2).into_pyobject(py)?.into_any(),
            )? || probe.eq(
                ("table", 2).into_pyobject(py)?.into_any(),
            )? || probe.eq(
                ("long", 2).into_pyobject(py)?.into_any(),
            )?)
        } {
            return Ok(None);
        }
        let kwargs = PyDict::new(py);
        kwargs.set_item("sink", ctx.getattr("vrelax")?)?;
        let text = uc.getattr("_param_arg_text")?.call(
            (
                instructions,
                &trio[2],
                &two[0],
                ctx.getattr("variables")?,
                ctx.getattr("record_text")?,
                ctx.getattr("prefix")?,
                order,
                ctx.getattr("frame_locals")?,
                ctx.getattr("slots")?,
                ctx.getattr("table_layouts")?,
                ctx.getattr("frame_caps")?,
                ctx.getattr("string_caps")?,
            ),
            Some(&kwargs),
        )?;
        if text.is_none() {
            return Ok(None);
        }
        items.push(text.unbind());
    }
    Ok(Some(items))
}

/// `unit_reconstruct.unit_data_refs` twin.
///
/// Bare ds-referenced data offsets from one
/// unit's spans (clean-decode gate, push triads
/// included).
#[pyfunction]
fn unit_data_refs(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    paragraph: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let rc = py.import("tpdecomp.reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let mz = uc.getattr("parse_mz")?.call1((data,))?;
    let analysis =
        uc.getattr("analyse_unit")?.call1((data, paragraph))?;
    let five = unpack_n(
        &rc.getattr("analyse")?.call1((data,))?,
        5,
    )?;
    if five[0].getattr("version")?.ne("7.0")? || five[2].is_none()
    {
        return Ok(None);
    }
    let bounds = builtins
        .call_method1("dict", (mz.call_method0(
            "relocation_segment_ranges",
        )?,))?;
    if !op
        .call_method1("contains", (&bounds, &five[2],))?
        .is_truthy()?
    {
        return Ok(None);
    }
    let mut relocs: Vec<Bound<'_, PyAny>> = Vec::new();
    for rel in mz.getattr("relocs")?.try_iter()? {
        let pair = unpack_n(&rel?, 2)?;
        if pair[0].eq(paragraph)? {
            relocs.push(pair[1].clone());
        }
    }
    let relocs = pyo3::types::PySet::new(py, relocs)?;
    let base = op.call_method1("mul", (paragraph, 16))?;
    let segment = mz.getattr("image")?.get_item(
        py.get_type::<pyo3::types::PySlice>().call1((
            &base,
            op.call_method1(
                "add",
                (&base, analysis.getattr("size")?),
            )?,
            py.None(),
        ))?,
    )?;
    let mut insns: Vec<Bound<'_, PyAny>> = Vec::new();
    for span in analysis.getattr("spans")?.try_iter()? {
        let pair = unpack_n(&span?, 2)?;
        let body_start =
            op.call_method1("add", (&pair[0], 3))?;
        let body_end =
            op.call_method1("sub", (&pair[1], 2))?;
        if body_start.ge(&body_end)? {
            continue;
        }
        let mut scope: Vec<Bound<'_, PyAny>> = Vec::new();
        for o in relocs.try_iter()? {
            let o = o?;
            if op
                .call_method1("le", (&body_start, &o))?
                .is_truthy()?
                && op
                    .call_method1("lt", (&o, &body_end))?
                    .is_truthy()?
            {
                scope.push(o);
            }
        }
        let body: Vec<Bound<'_, PyAny>> = uc
            .getattr("disassemble")?
            .call1((
                segment.get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        &body_start,
                        &body_end,
                        py.None(),
                    ))?,
                )?,
                &body_start,
                pyo3::types::PySet::new(py, scope)?,
            ))?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        if body.is_empty()
            || body[0].getattr("addr")?.ne(&body_start)?
            || body[body.len() - 1].getattr("end")?.ne(&body_end)?
        {
            return Ok(None);
        }
        let mut gapped = false;
        for win in body.windows(2) {
            if win[0].getattr("end")?.ne(win[1].getattr("addr")?)? {
                gapped = true;
                break;
            }
        }
        if gapped {
            return Ok(None);
        }
        insns.extend(body);
    }
    let refs = unpack_n(
        &rc.getattr("_collect_ds_refs")?.call1((
            pyo3::types::PyList::new(py, insns)?,
        ))?,
        3,
    )?;
    let mut sites: Vec<Bound<'_, PyAny>> = Vec::new();
    for site in refs[2].try_iter()? {
        sites.push(unpack_n(&site?, 2)?[0].clone());
    }
    let sites = pyo3::types::PySet::new(py, sites)?;
    Ok(Some(
        op.call_method1(
            "or_",
            (
                op.call_method1(
                    "or_",
                    (&refs[0], &refs[1]),
                )?,
                &sites,
            ),
        )?
        .unbind(),
    ))
}

/// `unit_reconstruct.sweep_untyped_offsets` twin.
///
/// Data offsets used as untyped/typed files (the
/// per-instruction try/except lets BaseExceptions
/// propagate while recognizers fail closed).
#[pyfunction]
fn sweep_untyped_offsets(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    paragraphs: &Bound<'_, PyAny>,
    main_insns: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let rc = py.import("tpdecomp.reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let mz = uc.getattr("parse_mz")?.call1((data,))?;
    let five =
        unpack_n(&rc.getattr("analyse")?.call1((data,))?, 5)?;
    if five[0].getattr("version")?.ne("7.0")? || five[2].is_none()
    {
        return Ok(pyo3::types::PySet::empty(py)?.into_any().unbind());
    }
    let bounds = builtins.call_method1(
        "dict",
        (mz.call_method0("relocation_segment_ranges")?,),
    )?;
    if !op
        .call_method1("contains", (&bounds, &five[2],))?
        .is_truthy()?
    {
        return Ok(pyo3::types::PySet::empty(py)?.into_any().unbind());
    }
    let helpers = uc.getattr("shape_offsets")?.call1((mz
        .getattr("image")?
        .get_item(
            py.get_type::<pyo3::types::PySlice>().call1((
                op.call_method1("mul", (&five[2], 16))?,
                op.call_method1(
                    "mul",
                    (bounds.as_any().get_item(&five[2])?, 16),
                )?,
                py.None(),
            ))?,
        )?,))?;
    let found = pyo3::types::PySet::empty(py)?;
    for item in uc
        .getattr("_scoped_bodies")?
        .call1((data, paragraphs, main_insns))?
        .try_iter()?
    {
        let pair = unpack_n(&item?, 2)?;
        let body: Vec<Bound<'_, PyAny>> = builtins
            .call_method1("list", (&pair[1],))?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        for (pos, ins) in body.iter().enumerate() {
            let step = || -> PyResult<()> {
                if ins.getattr("id")?.ne(
                    uc.getattr("X86_INS_LCALL")?,
                )? || ins.getattr("far_call")?.is_none()
                {
                    return Ok(());
                }
                let fpair =
                    unpack_n(&ins.getattr("far_call")?, 2)?;
                if fpair[0].ne(&five[2])? {
                    return Ok(());
                }
                let helper =
                    helpers.call_method1("get", (&fpair[1],))?;
                if helper.is_none()
                    || !op
                        .call_method1(
                            "contains",
                            (
                                uc.getattr(
                                    "UNTYPED_FILE_HELPERS",
                                )?,
                                helper.getattr("name")?,
                            ),
                        )?
                        .is_truthy()?
                {
                    return Ok(());
                }
                let body_list =
                    pyo3::types::PyList::new(py, body.clone())?;
                for back in builtins
                    .call_method(
                        "range",
                        (
                            builtins.call_method(
                                "max",
                                (
                                    0,
                                    (pos as i64)
                                        .saturating_sub(10),
                                ),
                                None,
                            )?,
                            pos,
                        ),
                        None,
                    )?
                    .try_iter()?
                {
                    let back = back?;
                    let arm = uc
                        .getattr("text_file_arm")?
                        .call1((&body_list, &back,))?;
                    if !arm.is_none() {
                        if arm.get_item(0)?.ge(0)? {
                            found.add(arm.get_item(0)?)?;
                        }
                        break;
                    }
                }
                Ok(())
            };
            match step() {
                Ok(()) => {}
                Err(e)
                    if e.is_instance_of::<
                        pyo3::exceptions::PyException,
                    >(py) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }
    Ok(found.into_any().unbind())
}

/// One fail-closed recognizer probe.
fn probe_hit<'py>(
    py: Python<'py>,
    uc: &Bound<'py, PyAny>,
    name: &str,
    body: &Bound<'py, PyAny>,
    pos: &Bound<'py, PyAny>,
    helpers: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    match uc.getattr(name)?.call1((body, pos, helpers)) {
        Ok(v) => Ok(v),
        Err(e)
            if e.is_instance_of::<pyo3::exceptions::PyException>(py) =>
        {
            Ok(py.None().into_bound(py).into_any())
        }
        Err(e) => Err(e),
    }
}

/// `unit_reconstruct.sweep_file_offsets` twin.
///
/// Data offsets used as Text files (five
/// fail-closed recognizer probes per site).
#[pyfunction]
fn sweep_file_offsets(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    paragraphs: &Bound<'_, PyAny>,
    main_insns: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let rc = py.import("tpdecomp.reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let mz = uc.getattr("parse_mz")?.call1((data,))?;
    let five =
        unpack_n(&rc.getattr("analyse")?.call1((data,))?, 5)?;
    if five[0].getattr("version")?.ne("7.0")? || five[2].is_none()
    {
        return Ok(pyo3::types::PySet::empty(py)?.into_any().unbind());
    }
    let bounds = builtins.call_method1(
        "dict",
        (mz.call_method0("relocation_segment_ranges")?,),
    )?;
    if !op
        .call_method1("contains", (&bounds, &five[2],))?
        .is_truthy()?
    {
        return Ok(pyo3::types::PySet::empty(py)?.into_any().unbind());
    }
    let helpers = uc.getattr("shape_offsets")?.call1((mz
        .getattr("image")?
        .get_item(
            py.get_type::<pyo3::types::PySlice>().call1((
                op.call_method1("mul", (&five[2], 16))?,
                op.call_method1(
                    "mul",
                    (bounds.as_any().get_item(&five[2])?, 16),
                )?,
                py.None(),
            ))?,
        )?,))?;
    let found = pyo3::types::PySet::empty(py)?;
    for item in uc
        .getattr("_scoped_bodies")?
        .call1((data, paragraphs, main_insns))?
        .try_iter()?
    {
        let pair = unpack_n(&item?, 2)?;
        for pos in builtins
            .call_method1("range", (pair[1].len()?,))?
            .try_iter()?
        {
            let pos = pos?;
            let hit = probe_hit(
                py, &uc, "readln_call", &pair[1], &pos, &helpers,
            )?;
            if !hit.is_none() {
                if hit.get_item(0)?.ge(0)? {
                    found.add(hit.get_item(0)?)?;
                }
                continue;
            }
            let mut local = probe_hit(
                py,
                &uc,
                "readln_local_call",
                &pair[1],
                &pos,
                &helpers,
            )?;
            if local.is_none() {
                local = probe_hit(
                    py,
                    &uc,
                    "read_str_local_call",
                    &pair[1],
                    &pos,
                    &helpers,
                )?;
            }
            if !local.is_none() {
                if local.get_item(0)?.ge(0)? {
                    found.add(local.get_item(0)?)?;
                }
                continue;
            }
            let numbered = probe_hit(
                py, &uc, "read_int_call", &pair[1], &pos, &helpers,
            )?;
            if !numbered.is_none() {
                if numbered.get_item(0)?.ge(0)? {
                    found.add(numbered.get_item(0)?)?;
                }
                continue;
            }
            let ch = probe_hit(
                py, &uc, "read_char_call", &pair[1], &pos,
                &helpers,
            )?;
            if !ch.is_none() {
                if ch.get_item(0)?.ge(0)? {
                    found.add(ch.get_item(0)?)?;
                }
                continue;
            }
            let written = probe_hit(
                py, &uc, "write_stmt", &pair[1], &pos, &helpers,
            )?;
            if !written.is_none() && written.get_item(0)?.ge(0)? {
                found.add(written.get_item(0)?)?;
            }
        }
    }
    Ok(found.into_any().unbind())
}

/// Shared sweep scaffold: (mz, art, system_seg, bounds).
///
/// NOTE: `helpers` stays with the caller (`_py`
/// builds it past the version/bounds gates).
fn sweep_scaffold<'py>(
    py: Python<'py>,
    uc: &Bound<'py, PyAny>,
    rc: &Bound<'py, PyAny>,
    data: &Bound<'py, PyAny>,
) -> PyResult<(
    Bound<'py, PyAny>,
    Bound<'py, PyAny>,
    Bound<'py, PyAny>,
    Bound<'py, PyAny>,
)> {
    let builtins = py.import("builtins")?;
    let mz = uc.getattr("parse_mz")?.call1((data,))?;
    let five =
        unpack_n(&rc.getattr("analyse")?.call1((data,))?, 5)?;
    let (art, system_seg) = (five[0].clone(), five[2].clone());
    let bounds = builtins.call_method1(
        "dict",
        (mz.call_method0("relocation_segment_ranges")?,),
    )?;
    Ok((mz, art, system_seg, bounds))
}

/// The post-gate `shape_offsets` window.
fn sweep_helpers<'py>(
    py: Python<'py>,
    uc: &Bound<'py, PyAny>,
    mz: &Bound<'py, PyAny>,
    system_seg: &Bound<'py, PyAny>,
    bounds: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let op = py.import("operator")?;
    Ok(uc.getattr("shape_offsets")?.call1((mz
        .getattr("image")?
        .get_item(
            py.get_type::<pyo3::types::PySlice>().call1((
                op.call_method1("mul", (system_seg, 16))?,
                op.call_method1(
                    "mul",
                    (
                        bounds.get_item(system_seg)?,
                        16,
                    ),
                )?,
                py.None(),
            ))?,
        )?,))?)
}

/// `unit_reconstruct.sweep_buf_offsets` twin.
///
/// (buffer extents, pointer offsets) for block,
/// move, and fillchar transfer buffers.
#[pyfunction]
fn sweep_buf_offsets(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    paragraphs: &Bound<'_, PyAny>,
    main_insns: &Bound<'_, PyAny>,
) -> PyResult<(Py<PyAny>, Py<PyAny>)> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let rc = py.import("tpdecomp.reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let (mz, art, system_seg, bounds) =
        sweep_scaffold(py, &uc, &rc, data)?;
    if art.getattr("version")?.ne("7.0")? || system_seg.is_none() {
        return Ok((
            PyDict::new(py).into_any().unbind(),
            pyo3::types::PySet::empty(py)?.into_any().unbind(),
        ));
    }
    if !op
        .call_method1("contains", (&bounds, &system_seg,))?
        .is_truthy()?
    {
        return Ok((
            PyDict::new(py).into_any().unbind(),
            pyo3::types::PySet::empty(py)?.into_any().unbind(),
        ));
    }
    let helpers =
        sweep_helpers(py, &uc, &mz, &system_seg, &bounds)?;
    let bufs = PyDict::new(py);
    let ptrs = pyo3::types::PySet::empty(py)?;
    for item in uc
        .getattr("_scoped_bodies")?
        .call1((data, paragraphs, main_insns))?
        .try_iter()?
    {
        let pair = unpack_n(&item?, 2)?;
        let body: Vec<Bound<'_, PyAny>> = builtins
            .call_method1("list", (&pair[1],))?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        let body_list = pyo3::types::PyList::new(py, body)?;
        let recsize = uc
            .getattr("_block_recsize_span")?
            .call1((&body_list, &helpers))?;
        for pos in builtins
            .call_method1("range", (body_list.len(),))?
            .try_iter()?
        {
            let pos = pos?;
            let hit = probe_hit(
                py,
                &uc,
                "block_transfer_call",
                &body_list.as_any(),
                &pos,
                &helpers,
            )?;
            if hit.is_none() {
                continue;
            }
            let oct = unpack_n(&hit, 8)?;
            let size = recsize.call_method1(
                "get",
                (uc
                    .getattr("_block_file_key")?
                    .call1((&oct[0],))?,),
            )?;
            if size.is_none() {
                continue;
            }
            buf_note(
                py,
                &bufs,
                &ptrs,
                &oct[2],
                &oct[3],
                &op.call_method1("mul", (&oct[4], &size))?,
            )?;
        }
        for pos in builtins
            .call_method1("range", (body_list.len(),))?
            .try_iter()?
        {
            let pos = pos?;
            let moved = probe_hit(
                py,
                &uc,
                "move_call",
                &body_list.as_any(),
                &pos,
                &helpers,
            )?;
            if !moved.is_none() {
                let sext = unpack_n(&moved, 6)?;
                buf_note(
                    py, &bufs, &ptrs, &sext[0], &sext[1],
                    &sext[4],
                )?;
                buf_note(
                    py, &bufs, &ptrs, &sext[2], &sext[3],
                    &sext[4],
                )?;
                continue;
            }
            let filled = probe_hit(
                py,
                &uc,
                "fillchar_call",
                &body_list.as_any(),
                &pos,
                &helpers,
            )?;
            if filled.is_none() {
                continue;
            }
            let quint = unpack_n(&filled, 5)?;
            buf_note(
                py, &bufs, &ptrs, &quint[0], &quint[1],
                &quint[2],
            )?;
        }
    }
    Ok((
        bufs.into_any().unbind(),
        ptrs.into_any().unbind(),
    ))
}

/// The `sweep_buf_offsets` inner `note`.
fn buf_note(
    py: Python<'_>,
    bufs: &Bound<'_, pyo3::types::PyDict>,
    ptrs: &Bound<'_, pyo3::types::PySet>,
    kind: &Bound<'_, PyAny>,
    target: &Bound<'_, PyAny>,
    extent: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let builtins = py.import("builtins")?;
    let op = py.import("operator")?;
    if kind.eq("global")?
        && builtins
            .call_method1(
                "isinstance",
                (
                    target,
                    py.get_type::<pyo3::types::PyInt>(),
                ),
            )?
            .is_truthy()?
        && op.call_method1("le", (1, extent))?.is_truthy()?
        && op.call_method1("le", (extent, 65520))?.is_truthy()?
    {
        if extent.gt(bufs.call_method("get", (target, 0), None)?)? {
            bufs.set_item(target, extent)?;
        }
    } else if kind.eq("gles")?
        && builtins
            .call_method1(
                "isinstance",
                (
                    target,
                    py.get_type::<pyo3::types::PyInt>(),
                ),
            )?
            .is_truthy()?
    {
        ptrs.add(target)?;
    }
    Ok(())
}

/// The `sweep_pointer_fields` inner `note`.
fn ptr_note(
    layouts: &Bound<'_, pyo3::types::PyDict>,
    bad: &Bound<'_, pyo3::types::PySet>,
    ptr: &Bound<'_, PyAny>,
    field: &Bound<'_, PyAny>,
    entry: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let op = layouts.py().import("operator")?;
    if op.call_method1("contains", (bad, ptr))?.is_truthy()? {
        return Ok(());
    }
    let fields = layouts.call_method(
        "setdefault",
        (ptr, PyDict::new(layouts.py())),
        None,
    )?;
    if !op
        .call_method1("contains", (&fields, field,))?
        .is_truthy()?
    {
        fields.set_item(field, entry)?;
        return Ok(());
    }
    let old = fields.get_item(field)?;
    if old.eq(entry)? {
        return Ok(());
    }
    if old.get_item(0)?.eq("string")?
        && entry.get_item(0)?.eq("string")?
        && (old.get_item(1)?.is_none()
            || entry.get_item(1)?.is_none())
    {
        fields.set_item(
            field,
            (
                "string",
                if entry.get_item(1)?.is_none() {
                    old.get_item(1)?
                } else {
                    entry.get_item(1)?
                },
            )
                .into_pyobject(fields.py())?
                .into_any(),
        )?;
        return Ok(());
    }
    bad.add(ptr)?;
    layouts.call_method("pop", (ptr, layouts.py().None()), None)?;
    Ok(())
}

/// `unit_reconstruct.sweep_pointer_fields` twin.
///
/// Pointer-field layouts from through-pointer
/// access (capacity upgrades; conflicts drop
/// the pointer outright).
#[pyfunction]
fn sweep_pointer_fields(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    paragraphs: &Bound<'_, PyAny>,
    main_insns: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let rc = py.import("tpdecomp.reconstruct")?;
    let op = py.import("operator")?;
    let (mz, art, system_seg, bounds) =
        sweep_scaffold(py, &uc, &rc, data)?;
    if art.getattr("version")?.ne("7.0")? || system_seg.is_none() {
        return Ok(PyDict::new(py).into_any().unbind());
    }
    if !op
        .call_method1("contains", (&bounds, &system_seg,))?
        .is_truthy()?
    {
        return Ok(PyDict::new(py).into_any().unbind());
    }
    let helpers =
        sweep_helpers(py, &uc, &mz, &system_seg, &bounds)?;
    let mut bodies: Vec<Bound<'_, PyAny>> = vec![main_insns.clone()];
    for paragraph in paragraphs.try_iter()? {
        let paragraph = paragraph?;
        let analysis = uc
            .getattr("analyse_unit")?
            .call1((data, &paragraph))?;
        let base = op.call_method1("mul", (&paragraph, 16))?;
        let segment = mz.getattr("image")?.get_item(
            py.get_type::<pyo3::types::PySlice>().call1((
                &base,
                op.call_method1(
                    "add",
                    (&base, analysis.getattr("size")?),
                )?,
                py.None(),
            ))?,
        )?;
        let mut prel: Vec<Bound<'_, PyAny>> = Vec::new();
        for rel in mz.getattr("relocs")?.try_iter()? {
            let pair = unpack_n(&rel?, 2)?;
            if pair[0].eq(&paragraph)? {
                prel.push(pair[1].clone());
            }
        }
        let prel = pyo3::types::PySet::new(py, prel)?;
        for span in analysis.getattr("spans")?.try_iter()? {
            let pair = unpack_n(&span?, 2)?;
            let mut scope: Vec<Bound<'_, PyAny>> = Vec::new();
            for o in prel.try_iter()? {
                let o = o?;
                if op
                    .call_method1("le", (&pair[0], &o))?
                    .is_truthy()?
                    && op
                        .call_method1("lt", (&o, &pair[1]))?
                        .is_truthy()?
                {
                    scope.push(o);
                }
            }
            bodies.push(
                uc.getattr("disassemble")?.call1((
                    segment.get_item(
                        py.get_type::<pyo3::types::PySlice>().call1((
                            &pair[0],
                            &pair[1],
                            py.None(),
                        ))?,
                    )?,
                    &pair[0],
                    pyo3::types::PySet::new(py, scope)?,
                ))?,
            );
        }
    }
    let layouts = PyDict::new(py);
    let bad = pyo3::types::PySet::empty(py)?;
    for body in &bodies {
        let mut pos: usize = 0;
        while pos < body.len()? {
            let poso = (pos as i64).into_pyobject(py)?.into_any();
            let assign = probe_hit(
                py, &uc, "ptr_str_assign", body, &poso, &helpers,
            )?;
            if !assign.is_none() {
                let quint = unpack_n(&assign, 5)?;
                let load = uc.getattr("les_ptr_load")?.call1((
                    body,
                    op.call_method1("add", (&poso, 3))?,
                ))?;
                if !load.is_none()
                    && !load.get_item(2)?.is_truthy()?
                {
                    let entry = ("string", quint[3].clone())
                        .into_pyobject(py)?
                        .into_any();
                    ptr_note(
                        &layouts,
                        &bad,
                        &quint[0],
                        &quint[1],
                        &entry,
                    )?;
                }
                pos += 1;
                continue;
            }
            let source = probe_hit(
                py, &uc, "ptr_str_source", body, &poso, &helpers,
            )?;
            if !source.is_none() {
                let quad = unpack_n(&source, 4)?;
                let load = uc.getattr("les_ptr_load")?.call1((
                    body,
                    &poso,
                ))?;
                if !load.is_none()
                    && !load.get_item(2)?.is_truthy()?
                {
                    let entry = ("string", py.None())
                        .into_pyobject(py)?
                        .into_any();
                    let zero =
                        0i64.into_pyobject(py)?.into_any();
                    ptr_note(
                        &layouts,
                        &bad,
                        &quad[0],
                        &zero,
                        &entry,
                    )?;
                }
                pos += 1;
                continue;
            }
            let store = probe_hit(
                py, &uc, "ptr_byte_store", body, &poso, &helpers,
            )?;
            if !store.is_none() {
                let quint = unpack_n(&store, 5)?;
                let load = uc.getattr("les_ptr_load")?.call1((
                    body,
                    &poso,
                ))?;
                if !load.is_none()
                    && !load.get_item(2)?.is_truthy()?
                {
                    let entry = ("byte", py.None())
                        .into_pyobject(py)?
                        .into_any();
                    let field = op.call_method1(
                        "add",
                        (&quint[1], &quint[2]),
                    )?;
                    ptr_note(
                        &layouts,
                        &bad,
                        &quint[0],
                        &field,
                        &entry,
                    )?;
                }
                pos += 1;
                continue;
            }
            pos += 1;
        }
    }
    Ok(layouts.into_any().unbind())
}

/// The `sweep_string_capacities` inner `note`.
fn caps_note(
    caps: &Bound<'_, pyo3::types::PyDict>,
    bad: &Bound<'_, pyo3::types::PySet>,
    off: &Bound<'_, PyAny>,
    capacity: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let op = caps.py().import("operator")?;
    if op.call_method1("contains", (bad, off))?.is_truthy()? {
        return Ok(());
    }
    if !op
        .call_method1("contains", (caps, off,))?
        .is_truthy()?
    {
        caps.set_item(off, capacity)?;
        return Ok(());
    }
    if caps
        .as_any()
        .get_item(off)?
        .ne(capacity)?
    {
        bad.add(off)?;
        caps.call_method("pop", (off, caps.py().None()), None)?;
    }
    Ok(())
}

/// `unit_reconstruct.sweep_string_capacities` twin.
///
/// String capacities from bounded-copy dests
/// (conflicts and interior static refs drop
/// the offset outright).
#[pyfunction]
#[pyo3(signature = (data, paragraphs, main_insns, main_pre = None, main_relocs = None))]
fn sweep_string_capacities(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    paragraphs: &Bound<'_, PyAny>,
    main_insns: &Bound<'_, PyAny>,
    main_pre: Option<&Bound<'_, PyAny>>,
    main_relocs: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let rc = py.import("tpdecomp.reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let (mz, art, system_seg, bounds) =
        sweep_scaffold(py, &uc, &rc, data)?;
    if art.getattr("version")?.ne("7.0")? || system_seg.is_none() {
        return Ok(PyDict::new(py).into_any().unbind());
    }
    if !op
        .call_method1("contains", (&bounds, &system_seg,))?
        .is_truthy()?
    {
        return Ok(PyDict::new(py).into_any().unbind());
    }
    let helpers =
        sweep_helpers(py, &uc, &mz, &system_seg, &bounds)?;
    let re_mod = py.import("re")?;
    let memref = re_mod.call_method1(
        "compile",
        (r"(byte|word|dword) ptr \[(0x[0-9a-f]+)\]",),
    )?;
    let mut bodies: Vec<Bound<'_, PyAny>> =
        vec![main_insns.clone()];
    if main_pre.is_some()
        && main_pre.unwrap().is_truthy()?
    {
        for span in rc
            .getattr("_procedure_spans")?
            .call1((main_pre,))?
            .try_iter()?
        {
            let pair = unpack_n(&span?, 2)?;
            let relocs_arg: Bound<'_, PyAny> = match main_relocs
            {
                Some(r) => r.clone(),
                None => {
                    pyo3::types::PyFrozenSet::empty(py)?.into_any()
                }
            };
            let mut scope: Vec<Bound<'_, PyAny>> = Vec::new();
            for o in relocs_arg.try_iter()? {
                let o = o?;
                if op
                    .call_method1("le", (&pair[0], &o))?
                    .is_truthy()?
                    && op
                        .call_method1("lt", (&o, &pair[1]))?
                        .is_truthy()?
                {
                    scope.push(o);
                }
            }
            bodies.push(
                uc.getattr("disassemble")?.call1((
                    main_pre.unwrap().get_item(
                        py.get_type::<pyo3::types::PySlice>().call1((
                            &pair[0],
                            &pair[1],
                            py.None(),
                        ))?,
                    )?,
                    &pair[0],
                    pyo3::types::PySet::new(py, scope)?,
                ))?,
            );
        }
    }
    for paragraph in paragraphs.try_iter()? {
        let paragraph = paragraph?;
        let analysis = uc
            .getattr("analyse_unit")?
            .call1((data, &paragraph))?;
        let base = op.call_method1("mul", (&paragraph, 16))?;
        let segment = mz.getattr("image")?.get_item(
            py.get_type::<pyo3::types::PySlice>().call1((
                &base,
                op.call_method1(
                    "add",
                    (&base, analysis.getattr("size")?),
                )?,
                py.None(),
            ))?,
        )?;
        let mut prel: Vec<Bound<'_, PyAny>> = Vec::new();
        for rel in mz.getattr("relocs")?.try_iter()? {
            let pair = unpack_n(&rel?, 2)?;
            if pair[0].eq(&paragraph)? {
                prel.push(pair[1].clone());
            }
        }
        let prel = pyo3::types::PySet::new(py, prel)?;
        for span in analysis.getattr("spans")?.try_iter()? {
            let pair = unpack_n(&span?, 2)?;
            let mut scope: Vec<Bound<'_, PyAny>> = Vec::new();
            for o in prel.try_iter()? {
                let o = o?;
                if op
                    .call_method1("le", (&pair[0], &o))?
                    .is_truthy()?
                    && op
                        .call_method1("lt", (&o, &pair[1]))?
                        .is_truthy()?
                {
                    scope.push(o);
                }
            }
            bodies.push(
                uc.getattr("disassemble")?.call1((
                    segment.get_item(
                        py.get_type::<pyo3::types::PySlice>().call1((
                            &pair[0],
                            &pair[1],
                            py.None(),
                        ))?,
                    )?,
                    &pair[0],
                    pyo3::types::PySet::new(py, scope)?,
                ))?,
            );
        }
    }
    let caps = PyDict::new(py);
    let bad = pyo3::types::PySet::empty(py)?;
    let static_refs = pyo3::types::PySet::empty(py)?;
    for body in &bodies {
        for (pos, ins) in body.try_iter()?.enumerate() {
            let ins = ins?;
            for matched in memref
                .call_method1(
                    "finditer",
                    (ins.getattr("text")?,),
                )?
                .try_iter()?
            {
                let matched = matched?;
                if matched
                    .call_method1("group", (1,))?
                    .ne("byte")?
                {
                    static_refs.add(
                        builtins.call_method1(
                            "int",
                            (
                                matched.call_method1(
                                    "group",
                                    (2,),
                                )?,
                                16,
                            ),
                        )?,
                    )?;
                }
            }
            let poso =
                (pos as i64).into_pyobject(py)?.into_any();
            let assign = probe_hit(
                py, &uc, "str_const_assign", body, &poso,
                &helpers,
            )?;
            if !assign.is_none() {
                let quad = unpack_n(&assign, 4)?;
                caps_note(&caps, &bad, &quad[0], &quad[2])?;
                continue;
            }
            let pair = probe_hit(
                py, &uc, "lea_str_assign", body, &poso, &helpers,
            )?;
            if !pair.is_none() {
                let sext = unpack_n(&pair, 6)?;
                if sext[2].eq("mov")? {
                    caps_note(&caps, &bad, &sext[3], &sext[4])?;
                }
                continue;
            }
            let tail = probe_hit(
                py, &uc, "str_expr_tail", body, &poso, &helpers,
            )?;
            if !tail.is_none() {
                let quad = unpack_n(&tail, 4)?;
                if quad[0].eq("mov")? {
                    caps_note(&caps, &bad, &quad[1], &quad[2])?;
                }
                continue;
            }
            let called = probe_hit(
                py, &uc, "str_num_call", body, &poso, &helpers,
            )?;
            if !called.is_none() {
                let quad = unpack_n(&called, 4)?;
                let dest = unpack_n(&quad[1], 2)?;
                if dest[0].eq("mov")? {
                    caps_note(&caps, &bad, &dest[1], &quad[2])?;
                }
                continue;
            }
            let read = probe_hit(
                py, &uc, "readln_call", body, &poso, &helpers,
            )?;
            if !read.is_none() {
                let quad = unpack_n(&read, 4)?;
                caps_note(&caps, &bad, &quad[1], &quad[2])?;
            }
        }
    }
    for item in builtins
        .call_method1("list", (caps.call_method0("items")?,))?
        .try_iter()?
    {
        let pair = unpack_n(&item?, 2)?;
        let size = if pair[1].eq(0xFF)? {
            256i64.into_pyobject(py)?.into_any()
        } else {
            op.call_method1("add", (&pair[1], 1))?
        };
        let mut conflict = false;
        for rf in static_refs.try_iter()? {
            let rf = rf?;
            if pair[0].lt(&rf)?
                && op
                    .call_method1(
                        "lt",
                        (
                            &rf,
                            op.call_method1(
                                "add",
                                (&pair[0], &size),
                            )?,
                        ),
                    )?
                    .is_truthy()?
            {
                conflict = true;
                break;
            }
        }
        if conflict {
            bad.add(pair[0].clone())?;
            caps.call_method(
                "pop",
                (&pair[0], py.None()),
                None,
            )?;
        }
    }
    for off in bad.try_iter()? {
        let off = off?;
        caps.call_method("pop", (&off, py.None()), None)?;
    }
    Ok(caps.into_any().unbind())
}

/// The `unit_var_evidence` inner `note`.
fn var_note(
    evidence: &Bound<'_, pyo3::types::PyDict>,
    offset: &Bound<'_, PyAny>,
    kind: &str,
) -> PyResult<()> {
    let op = evidence.py().import("operator")?;
    if kind == "integer"
        || !op
            .call_method1("contains", (evidence, offset,))?
            .is_truthy()?
    {
        evidence.set_item(offset, kind)?;
    }
    Ok(())
}

/// `unit_reconstruct.unit_var_evidence` twin.
///
/// Word/integer/pointer variable evidence from
/// one unit's spans (airtight signedness wins;
/// dirty decodes decline the unit).
#[pyfunction]
fn unit_var_evidence(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    paragraph: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    use pyo3::types::PyBytes;
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let rc = py.import("tpdecomp.reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let mz = uc.getattr("parse_mz")?.call1((data,))?;
    let analysis =
        uc.getattr("analyse_unit")?.call1((data, paragraph))?;
    let five =
        unpack_n(&rc.getattr("analyse")?.call1((data,))?, 5)?;
    if five[0].getattr("version")?.ne("7.0")? || five[2].is_none()
    {
        return Ok(None);
    }
    let bounds = builtins.call_method1(
        "dict",
        (mz.call_method0("relocation_segment_ranges")?,),
    )?;
    if !op
        .call_method1("contains", (&bounds, &five[2],))?
        .is_truthy()?
    {
        return Ok(None);
    }
    let helpers =
        sweep_helpers(py, &uc, &mz, &five[2], &bounds)?;
    let mut relocs: Vec<Bound<'_, PyAny>> = Vec::new();
    for rel in mz.getattr("relocs")?.try_iter()? {
        let pair = unpack_n(&rel?, 2)?;
        if pair[0].eq(paragraph)? {
            relocs.push(pair[1].clone());
        }
    }
    let relocs = pyo3::types::PySet::new(py, relocs)?;
    let base = op.call_method1("mul", (paragraph, 16))?;
    let segment = mz.getattr("image")?.get_item(
        py.get_type::<pyo3::types::PySlice>().call1((
            &base,
            op.call_method1(
                "add",
                (&base, analysis.getattr("size")?),
            )?,
            py.None(),
        ))?,
    )?;
    let evidence = PyDict::new(py);
    for span in analysis.getattr("spans")?.try_iter()? {
        let pair = unpack_n(&span?, 2)?;
        let body_start =
            op.call_method1("add", (&pair[0], 3))?;
        let body_end =
            op.call_method1("sub", (&pair[1], 2))?;
        let mut scope: Vec<Bound<'_, PyAny>> = Vec::new();
        for o in relocs.try_iter()? {
            let o = o?;
            if op
                .call_method1("le", (&body_start, &o))?
                .is_truthy()?
                && op
                    .call_method1("lt", (&o, &body_end))?
                    .is_truthy()?
            {
                scope.push(o);
            }
        }
        let body: Vec<Bound<'_, PyAny>> = uc
            .getattr("disassemble")?
            .call1((
                segment.get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        &body_start,
                        &body_end,
                        py.None(),
                    ))?,
                )?,
                &body_start,
                pyo3::types::PySet::new(py, scope)?,
            ))?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        if body.is_empty()
            || body[0].getattr("addr")?.ne(&body_start)?
            || body[body.len() - 1]
                .getattr("end")?
                .ne(&body_end)?
        {
            return Ok(None);
        }
        let mut gapped = false;
        for win in body.windows(2) {
            if win[0].getattr("end")?.ne(win[1].getattr("addr")?)? {
                gapped = true;
                break;
            }
        }
        if gapped {
            return Ok(None);
        }
        let mut pos: usize = 0;
        while pos < body.len() {
            let poso =
                (pos as i64).into_pyobject(py)?.into_any();
            let body_list =
                pyo3::types::PyList::new(py, body.clone())?;
            let hit = uc.getattr("write_stmt")?.call1((
                &body_list,
                &poso,
                &helpers,
            ))?;
            if !hit.is_none() {
                for group in hit.get_item(1)?.try_iter()? {
                    let group = group?;
                    if group.get_item(0)?.eq("long")? {
                        var_note(
                            &evidence,
                            &group.get_item(1)?,
                            "integer",
                        )?;
                    }
                }
                pos += 1;
                continue;
            }
            let hit = uc.getattr("random_call")?.call1((
                &body_list,
                &poso,
                &helpers,
            ))?;
            if !hit.is_none() {
                let sext = unpack_n(&hit, 6)?;
                let mut total: Bound<'_, PyAny> =
                    0i64.into_pyobject(py)?.into_any();
                // NOTE: signed, through the live list:
                // `_py` indexes (and fails) exactly so.
                let mut sub = pos as i64;
                while total.lt(&sext[5])? {
                    total = op.call_method1(
                        "add",
                        (
                            &total,
                            body_list
                                .as_any()
                                .get_item(sub)?
                                .getattr("raw")?
                                .len()?,
                        ),
                    )?;
                    sub += 1;
                }
                if body_list
                    .as_any()
                    .get_item(sub - 1)?
                    .getattr("raw")?
                    .get_item(
                        py.get_type::<pyo3::types::PySlice>().call1((
                            py.None(),
                            1,
                            py.None(),
                        ))?,
                    )?
                    .eq(PyBytes::new(py, b"\xa3"))?
                {
                    var_note(&evidence, &sext[0], "word")?;
                }
                if sext[2].is_truthy()? {
                    var_note(&evidence, &sext[1], "word")?;
                }
                pos += 1;
                continue;
            }
            let hit = uc
                .getattr("word_const_assign")?
                .call1((&body[pos],))?;
            if !hit.is_none() {
                var_note(&evidence, &hit.get_item(0)?, "word")?;
                pos += 1;
                continue;
            }
            let hit = uc
                .getattr("word_copy")?
                .call1((&body_list, &poso))?;
            if !hit.is_none() {
                var_note(&evidence, &hit.get_item(0)?, "word")?;
                var_note(&evidence, &hit.get_item(1)?, "word")?;
                pos += 1;
                continue;
            }
            let hit = uc
                .getattr("word_arith_assign")?
                .call1((&body_list, &poso))?;
            if !hit.is_none() {
                var_note(&evidence, &hit.get_item(0)?, "word")?;
                var_note(&evidence, &hit.get_item(1)?, "word")?;
                if !hit.get_item(4)?.is_truthy()? {
                    var_note(
                        &evidence,
                        &hit.get_item(3)?,
                        "word",
                    )?;
                }
                pos += 1;
                continue;
            }
            let hit = uc.getattr("_param_global_sub")?.call1((&body_list, &poso))?;
            if !hit.is_none() {
                var_note(&evidence, &hit.get_item(1)?, "word")?;
                pos += 1;
                continue;
            }
            let got = uc
                .getattr("les_ptr_load")?
                .call1((&body_list, &poso))?;
            if !got.is_none() && !got.get_item(2)?.is_truthy()? {
                var_note(&evidence, &got.get_item(0)?, "pointer")?;
                pos += 1;
                continue;
            }
            if pos + 1 < body.len() {
                let cmp_ = &body[pos];
                let jump = &body[pos + 1];
                let head = cmp_.getattr("raw")?.get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        py.None(),
                        2,
                        py.None(),
                    ))?,
                )?;
                let probe = (
                    cmp_.getattr("raw")?.len()?,
                    head.clone(),
                )
                    .into_pyobject(py)?
                    .into_any();
                let want5 = (
                    5,
                    PyBytes::new(py, b"\x83\x3e"),
                )
                    .into_pyobject(py)?
                    .into_any();
                let want6 = (
                    6,
                    PyBytes::new(py, b"\x81\x3e"),
                )
                    .into_pyobject(py)?
                    .into_any();
                if !jump.getattr("branch_target")?.is_none()
                    && !cmp_.getattr("reloc")?.is_truthy()?
                    && !jump.getattr("reloc")?.is_truthy()?
                    && cmp_
                        .getattr("id")?
                        .eq(uc.getattr("X86_INS_CMP")?)?
                    && (head.eq(PyBytes::new(py, b"\x83\x3e"))?
                        || head.eq(PyBytes::new(py, b"\x81\x3e"))?)
                    && (probe.eq(&want5)? || probe.eq(&want6)?)
                    && ((jump
                        .getattr("id")?
                        .eq(uc.getattr("X86_INS_JL")?)?
                        && !uc
                            .getattr("_has_pfx")?
                            .call1((
                                jump.getattr("raw")?,
                                PyBytes::new(py, b"\xf2"),
                            ))?
                            .is_truthy()?)
                        || (jump
                            .getattr("id")?
                            .eq(uc.getattr("X86_INS_JGE")?)?
                            && !uc
                                .getattr("_has_pfx")?
                                .call1((
                                    jump.getattr("raw")?,
                                    PyBytes::new(py, b"\xf2"),
                                ))?
                                .is_truthy()?)
                        || (jump
                            .getattr("id")?
                            .eq(uc.getattr("X86_INS_JLE")?)?
                            && !uc
                                .getattr("_has_pfx")?
                                .call1((
                                    jump.getattr("raw")?,
                                    PyBytes::new(py, b"\xf2"),
                                ))?
                                .is_truthy()?)
                        || (jump
                            .getattr("id")?
                            .eq(uc.getattr("X86_INS_JG")?)?
                            && !uc
                                .getattr("_has_pfx")?
                                .call1((
                                    jump.getattr("raw")?,
                                    PyBytes::new(py, b"\xf2"),
                                ))?
                                .is_truthy()?))
                    && jump.getattr("raw")?.len()? == 2
                {
                    var_note(
                        &evidence,
                        &builtins
                            .getattr("int")?
                            .getattr("from_bytes")?
                            .call1((
                                cmp_.getattr("raw")?.get_item(
                                    py.get_type::<
                                        pyo3::types::PySlice,
                                    >()
                                    .call1((
                                        2,
                                        4,
                                        py.None(),
                                    ))?,
                                )?,
                                "little",
                            ))?,
                        "integer",
                    )?;
                }
            }
            pos += 1;
        }
        let body_list = pyo3::types::PyList::new(py, body)?;
        let refs = unpack_n(
            &rc.getattr("_collect_ds_refs")?.call1((
                &body_list,
            ))?,
            3,
        )?;
        for off in builtins
            .call_method1("sorted", (&refs[1],))?
            .try_iter()?
        {
            var_note(&evidence, &off?, "byte")?;
        }
        for item in uc
            .getattr("code_val_evidence")?
            .call1((
                &body_list,
                &helpers,
            ))?
            .call_method0("items")?
            .try_iter()?
        {
            let pair = unpack_n(&item?, 2)?;
            var_note(&evidence, &pair[0], pair[1].extract()?)?;
        }
    }
    Ok(Some(evidence.into_any().unbind()))
}

/// Shared `_emit_span` render state.
struct EmitCx<'py> {
    py: Python<'py>,
    uc: Bound<'py, PyAny>,
    op: Bound<'py, PyAny>,
    builtins: Bound<'py, PyAny>,
    instructions: Bound<'py, PyAny>,
    by_addr: Bound<'py, pyo3::types::PyDict>,
    pascal_labels: Bound<'py, pyo3::types::PyDict>,
    converted_starts: Bound<'py, pyo3::types::PySet>,
    repeat_tops: Bound<'py, pyo3::types::PyDict>,
    shapes: Bound<'py, PyAny>,
    ctx: Bound<'py, PyAny>,
    data_names: Bound<'py, PyAny>,
    span_starts: Bound<'py, PyAny>,
    source_ids: Vec<Bound<'py, PyAny>>,
    asm_run: Vec<Bound<'py, PyAny>>,
    used: Bound<'py, pyo3::types::PySet>,
}

impl<'py> EmitCx<'py> {
    /// The `flush` closure: pending asm run out.
    fn flush(&mut self) -> PyResult<()> {
        use pyo3::types::PyBytes;
        if self.asm_run.is_empty() {
            return Ok(());
        }
        for ins in &self.asm_run {
            if !ins.getattr("branch_target")?.is_none()
                && !((ins.getattr("id")?.eq(
                    self.uc.getattr("X86_INS_CALL")?,
                )? && !self
                    .uc
                    .getattr("_has_pfx")?
                    .call1((
                        ins.getattr("raw")?,
                        PyBytes::new(self.py, b"\xf2"),
                    ))?
                    .is_truthy()?)
                    || ins.getattr("id")?.eq(
                        self.uc.getattr("X86_INS_LCALL")?,
                    )?)
                && self
                    .op
                    .call_method1(
                        "contains",
                        (
                            &self.pascal_labels,
                            ins.getattr("branch_target")?,
                        ),
                    )?
                    .is_truthy()?
            {
                self.used.add(ins.getattr("branch_target")?)?;
            }
        }
        let kwargs = PyDict::new(self.py);
        kwargs.set_item("own_para", self.ctx.getattr("paragraph")?)?;
        kwargs.set_item("data_syms", self.ctx.getattr("data_syms")?)?;
        kwargs.set_item("data_names", &self.data_names)?;
        let lines: Vec<Bound<'py, PyAny>> = self
            .uc
            .getattr("_asm_block")?
            .call(
                (
                    std::mem::take(&mut self.asm_run),
                    self.ctx.getattr("code_units")?,
                    self.ctx.getattr("own_entries")?,
                    self.ctx.getattr("system_seg")?,
                    &self.pascal_labels,
                    &self.span_starts,
                ),
                Some(&kwargs),
            )?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        self.source_ids.extend(lines);
        Ok(())
    }

    /// A `  Label:` definition row.
    fn label_row(
        &mut self,
        addr: &Bound<'py, PyAny>,
    ) -> PyResult<()> {
        let text = self.op.call_method1(
            "add",
            (
                "  ",
                self.op.call_method1(
                    "add",
                    (
                        self.builtins.call_method1(
                            "format",
                            (
                                self.pascal_labels
                                    .as_any()
                                    .get_item(addr)?,
                                "",
                            ),
                        )?,
                        ":",
                    ),
                )?,
            ),
        )?;
        let kwargs = PyDict::new(self.py);
        kwargs.set_item("plabel", true)?;
        kwargs.set_item(
            "defs",
            (addr.clone(),).into_pyobject(self.py)?,
        )?;
        self.source_ids.push(
            self.uc.getattr("_Line")?.call((text,), Some(&kwargs))?,
        );
        Ok(())
    }

    /// The cases arm of `emit_range`.
    fn emit_case(
        &mut self,
        addr: &Bound<'py, PyAny>,
        hi: &Bound<'py, PyAny>,
    ) -> PyResult<bool> {
        let quint = unpack_n(
            &self.shapes.getattr("cases")?.get_item(addr)?,
            5,
        )?;
        let (first_test, end, header, arms, else_addr) =
            (&quint[0], &quint[1], &quint[2], &quint[3],
             &quint[4]);
        if end.gt(hi)? {
            return Ok(false);
        }
        self.flush()?;
        if self
            .op
            .call_method1(
                "contains",
                (&self.pascal_labels, addr),
            )?
            .is_truthy()?
        {
            self.label_row(addr)?;
        }
        self.shaped_row(header, addr, first_test)?;
        let mut ok = true;
        let arms_list: Vec<Bound<'py, PyAny>> = arms
            .try_iter()?
            .collect::<PyResult<_>>()?;
        for (n, arm) in arms_list.iter().enumerate() {
            let aquint = unpack_n(arm, 5)?;
            let text = self.op.call_method1(
                "add",
                (
                    "  ",
                    self.op.call_method1(
                        "add",
                        (
                            self.builtins.call_method1(
                                "format",
                                (&aquint[4], ""),
                            )?,
                            ": begin",
                        ),
                    )?,
                ),
            )?;
            self.shaped_row(&text, &aquint[0], &aquint[1])?;
            if !self.emit_range(&aquint[1], &aquint[2])? {
                ok = false;
                break;
            }
            if !aquint[3].is_none() {
                let exit_end = if n + 1 < arms_list.len() {
                    arms_list[n + 1].get_item(0)?
                } else if !else_addr.is_none() {
                    else_addr.clone()
                } else {
                    end.clone()
                };
                self.shaped_row(
                    &"  end;"
                        .into_pyobject(self.py)?
                        .into_any(),
                    &aquint[3],
                    &exit_end,
                )?;
            } else {
                let kwargs = PyDict::new(self.py);
                kwargs.set_item("stmt", true)?;
                self.source_ids.push(
                    self.uc.getattr("_Line")?.call(
                        ("  end;",),
                        Some(&kwargs),
                    )?,
                );
            }
        }
        if ok && !else_addr.is_none() {
            let kwargs = PyDict::new(self.py);
            kwargs.set_item("stmt", true)?;
            self.source_ids.push(
                self.uc.getattr("_Line")?.call(
                    ("  else begin",),
                    Some(&kwargs),
                )?,
            );
            if !self.emit_range(else_addr, end)? {
                ok = false;
            } else {
                let kwargs = PyDict::new(self.py);
                kwargs.set_item("stmt", true)?;
                self.source_ids.push(
                    self.uc.getattr("_Line")?.call(
                        ("  end;",),
                        Some(&kwargs),
                    )?,
                );
            }
        }
        if !ok {
            return Ok(false);
        }
        let kwargs = PyDict::new(self.py);
        kwargs.set_item("stmt", true)?;
        self.source_ids.push(
            self.uc.getattr("_Line")?.call(
                ("  end;",),
                Some(&kwargs),
            )?,
        );
        Ok(true)
    }

    /// The conds/ors/gotos arms of `emit_range`.
    ///
    /// Tri-state: Some(true) = matched (`pos`
    /// set), Some(false) = decline, None = pass.
    fn emit_cond_or_goto(
        &mut self,
        addr: &Bound<'py, PyAny>,
        hi: &Bound<'py, PyAny>,
        pos: &mut Bound<'py, PyAny>,
    ) -> PyResult<Option<bool>> {
        if self
            .op
            .call_method1(
                "contains",
                (self.shapes.getattr("conds")?, addr),
            )?
            .is_truthy()?
        {
            let trio = unpack_n(
                &self.shapes.getattr("conds")?.get_item(addr)?,
                3,
            )?;
            if trio[0].gt(hi)? {
                return Ok(Some(false));
            }
            self.flush()?;
            if self
                .op
                .call_method1(
                    "contains",
                    (&self.pascal_labels, addr),
                )?
                .is_truthy()?
            {
                self.label_row(addr)?;
            }
            self.shaped_row(&trio[1], addr, &trio[2])?;
            let kwargs = PyDict::new(self.py);
            kwargs.set_item("stmt", true)?;
            self.source_ids.push(
                self.uc.getattr("_Line")?.call(
                    ("  begin",),
                    Some(&kwargs),
                )?,
            );
            if self
                .op
                .call_method1(
                    "contains",
                    (self.shapes.getattr("elses")?, addr),
                )?
                .is_truthy()?
            {
                let etrio = unpack_n(
                    &self
                        .shapes
                        .getattr("elses")?
                        .get_item(addr)?,
                    3,
                )?;
                if trio[0].ne(&etrio[1])? {
                    return Ok(Some(false));
                }
                if !self.emit_range(&trio[2], &etrio[2])? {
                    return Ok(Some(false));
                }
                self.shaped_row(
                    &"  end else begin"
                        .into_pyobject(self.py)?
                        .into_any(),
                    &etrio[2],
                    &etrio[0],
                )?;
                if !self.emit_range(&etrio[0], &etrio[1])? {
                    return Ok(Some(false));
                }
                let kwargs = PyDict::new(self.py);
                kwargs.set_item("stmt", true)?;
                self.source_ids.push(
                    self.uc.getattr("_Line")?.call(
                        ("  end;",),
                        Some(&kwargs),
                    )?,
                );
            } else {
                if !self.emit_range(&trio[2], &trio[0])? {
                    return Ok(Some(false));
                }
                let kwargs = PyDict::new(self.py);
                kwargs.set_item("stmt", true)?;
                self.source_ids.push(
                    self.uc.getattr("_Line")?.call(
                        ("  end;",),
                        Some(&kwargs),
                    )?,
                );
            }
            *pos = self.by_addr.call_method(
                "get",
                (&trio[0], self.instructions.len()?),
                None,
            )?;
            return Ok(Some(true));
        }
        if self
            .op
            .call_method1(
                "contains",
                (self.shapes.getattr("ors")?, addr),
            )?
            .is_truthy()?
        {
            let trio = unpack_n(
                &self.shapes.getattr("ors")?.get_item(addr)?,
                3,
            )?;
            if trio[1].gt(hi)? {
                return Ok(Some(false));
            }
            self.flush()?;
            if self
                .op
                .call_method1(
                    "contains",
                    (&self.pascal_labels, addr),
                )?
                .is_truthy()?
            {
                self.label_row(addr)?;
            }
            self.shaped_row(
                &trio[2].get_item(0)?,
                addr,
                &trio[0],
            )?;
            for line in trio[2]
                .get_item(
                    self.py
                        .get_type::<pyo3::types::PySlice>()
                        .call1((
                            1,
                            pyo3::types::PyNone::get(self.py),
                            pyo3::types::PyNone::get(self.py),
                        ))?,
                )?
                .try_iter()?
            {
                let kwargs = PyDict::new(self.py);
                kwargs.set_item("stmt", true)?;
                kwargs.set_item("cont", true)?;
                self.source_ids.push(
                    self.uc.getattr("_Line")?.call(
                        (line?,),
                        Some(&kwargs),
                    )?,
                );
            }
            let kwargs = PyDict::new(self.py);
            kwargs.set_item("stmt", true)?;
            self.source_ids.push(
                self.uc.getattr("_Line")?.call(
                    ("  begin",),
                    Some(&kwargs),
                )?,
            );
            if !self.emit_range(&trio[0], &trio[1])? {
                return Ok(Some(false));
            }
            let kwargs = PyDict::new(self.py);
            kwargs.set_item("stmt", true)?;
            self.source_ids.push(
                self.uc.getattr("_Line")?.call(
                    ("  end;",),
                    Some(&kwargs),
                )?,
            );
            *pos = self.by_addr.call_method(
                "get",
                (&trio[1], self.instructions.len()?),
                None,
            )?;
            return Ok(Some(true));
        }
        if self
            .op
            .call_method1(
                "contains",
                (self.shapes.getattr("gotos")?, addr),
            )?
            .is_truthy()?
        {
            let trio = unpack_n(
                &self
                    .shapes
                    .getattr("gotos")?
                    .get_item(addr)?,
                3,
            )?;
            if trio[2].gt(hi)? {
                return Ok(Some(false));
            }
            self.flush()?;
            if self
                .op
                .call_method1(
                    "contains",
                    (&self.pascal_labels, addr),
                )?
                .is_truthy()?
            {
                self.label_row(addr)?;
            }
            let kwargs = PyDict::new(self.py);
            kwargs.set_item("stmt", true)?;
            kwargs.set_item(
                "nbytes",
                self.op.call_method1(
                    "sub",
                    (&trio[2], addr),
                )?,
            )?;
            kwargs.set_item(
                "span",
                (addr.clone(), trio[2].clone())
                    .into_pyobject(self.py)?,
            )?;
            kwargs.set_item(
                "refs",
                (trio[0].clone(),)
                    .into_pyobject(self.py)?
                    .into_any(),
            )?;
            self.source_ids.push(
                self.uc.getattr("_Line")?.call(
                    (&trio[1],),
                    Some(&kwargs),
                )?,
            );
            if trio[0].lt(&self.ctx.getattr("body_end")?)? {
                self.used.add(trio[0].clone())?;
            }
            *pos = self.by_addr.call_method(
                "get",
                (&trio[2], self.instructions.len()?),
                None,
            )?;
            return Ok(Some(true));
        }
        Ok(None)
    }

    /// One `_Line` with text/span/nbytes shape.
    fn shaped_row(
        &mut self,
        text: &Bound<'py, PyAny>,
        addr: &Bound<'py, PyAny>,
        stop: &Bound<'py, PyAny>,
    ) -> PyResult<()> {
        let kwargs = PyDict::new(self.py);
        kwargs.set_item("stmt", true)?;
        kwargs.set_item(
            "nbytes",
            self.op.call_method1("sub", (stop, addr))?,
        )?;
        kwargs.set_item(
            "span",
            (addr.clone(), stop.clone())
                .into_pyobject(self.py)?,
        )?;
        self.source_ids.push(
            self.uc.getattr("_Line")?.call((text,), Some(&kwargs))?,
        );
        Ok(())
    }

    /// The `emit_range` closure (direct recursion).
    fn emit_range(
        &mut self,
        lo: &Bound<'py, PyAny>,
        hi: &Bound<'py, PyAny>,
    ) -> PyResult<bool> {
        let mut pos = self.by_addr.call_method(
            "get",
            (lo, self.instructions.len()?),
            None,
        )?;
        while self
            .op
            .call_method1("lt", (&pos, self.instructions.len()?))?
            .is_truthy()?
        {
            let ins = self.instructions.get_item(&pos)?;
            if ins.getattr("addr")?.ge(hi)? {
                break;
            }
            let addr = ins.getattr("addr")?;
            if self
                .op
                .call_method1(
                    "contains",
                    (&self.pascal_labels, &addr),
                )?
                .is_truthy()?
                && !self
                    .op
                    .call_method1(
                        "contains",
                        (&self.converted_starts, &addr),
                    )?
                    .is_truthy()?
            {
                self.flush()?;
                self.label_row(&addr)?;
            }
            if self
                .op
                .call_method1(
                    "contains",
                    (&self.repeat_tops, &addr),
                )?
                .is_truthy()?
            {
                if self
                    .repeat_tops
                    .as_any()
                    .get_item(&addr)?
                    .get_item(1)?
                    .gt(hi)?
                {
                    return Ok(false);
                }
                self.flush()?;
                let kwargs = PyDict::new(self.py);
                kwargs.set_item("stmt", true)?;
                self.source_ids.push(
                    self.uc.getattr("_Line")?.call(
                        ("  repeat",),
                        Some(&kwargs),
                    )?,
                );
            }
            let in_fors = self
                .op
                .call_method1(
                    "contains",
                    (self.shapes.getattr("fors")?, &addr),
                )?
                .is_truthy()?;
            if in_fors {
                let sept = unpack_n(
                    &self
                        .shapes
                        .getattr("fors")?
                        .get_item(&addr)?,
                    7,
                )?;
                if sept[2].gt(hi)? {
                    return Ok(false);
                }
                self.flush()?;
                if self
                    .op
                    .call_method1(
                        "contains",
                        (&self.pascal_labels, &addr),
                    )?
                    .is_truthy()?
                {
                    self.label_row(&addr)?;
                }
                self.shaped_row(&sept[3], &addr, &sept[0])?;
                let kwargs = PyDict::new(self.py);
                kwargs.set_item("stmt", true)?;
                self.source_ids.push(
                    self.uc.getattr("_Line")?.call(
                        ("  begin",),
                        Some(&kwargs),
                    )?,
                );
                if !self.emit_range(&sept[0], &sept[1])? {
                    return Ok(false);
                }
                if self
                    .op
                    .call_method1(
                        "contains",
                        (&self.pascal_labels, &sept[1]),
                    )?
                    .is_truthy()?
                {
                    self.label_row(&sept[1])?;
                }
                self.shaped_row(
                    &"  end;".into_pyobject(self.py)?.into_any(),
                    &sept[1],
                    &sept[2],
                )?;
                pos = self.by_addr.call_method(
                    "get",
                    (
                        &sept[2],
                        self.instructions.len()?,
                    ),
                    None,
                )?;
                continue;
            }
            if self
                .op
                .call_method1(
                    "contains",
                    (self.shapes.getattr("cases")?, &addr),
                )?
                .is_truthy()?
            {
                if !self.emit_case(&addr, hi)? {
                    return Ok(false);
                }
                let end = self
                    .shapes
                    .getattr("cases")?
                    .get_item(&addr)?
                    .get_item(1)?;
                pos = self.by_addr.call_method(
                    "get",
                    (&end, self.instructions.len()?),
                    None,
                )?;
                continue;
            }
            if self
                .op
                .call_method1(
                    "contains",
                    (self.shapes.getattr("flats")?, &addr),
                )?
                .is_truthy()?
            {
                let pair = unpack_n(
                    &self
                        .shapes
                        .getattr("flats")?
                        .get_item(&addr)?,
                    2,
                )?;
                if pair[0].gt(hi)? {
                    return Ok(false);
                }
                self.flush()?;
                if self
                    .op
                    .call_method1(
                        "contains",
                        (&self.pascal_labels, &addr),
                    )?
                    .is_truthy()?
                {
                    self.label_row(&addr)?;
                }
                self.shaped_row(
                    &pair[1].get_item(0)?,
                    &addr,
                    &pair[0],
                )?;
                for line in pair[1]
                    .get_item(
                        self.py
                            .get_type::<pyo3::types::PySlice>()
                            .call1((
                                1,
                                pyo3::types::PyNone::get(
                                    self.py,
                                ),
                                pyo3::types::PyNone::get(
                                    self.py,
                                ),
                            ))?,
                    )?
                    .try_iter()?
                {
                    let kwargs = PyDict::new(self.py);
                    kwargs.set_item("stmt", true)?;
                    kwargs.set_item("cont", true)?;
                    self.source_ids.push(
                        self.uc.getattr("_Line")?.call(
                            (line?,),
                            Some(&kwargs),
                        )?,
                    );
                }
                pos = self.by_addr.call_method(
                    "get",
                    (&pair[0], self.instructions.len()?),
                    None,
                )?;
                continue;
            }
            // Tri-state: Some(true) = matched (pos
            // set inside), Some(false) = decline,
            // None = no arm matched (fall through).
            match self.emit_cond_or_goto(&addr, hi, &mut pos)? {
                Some(true) => continue,
                Some(false) => return Ok(false),
                None => {}
            }
            if self
                .op
                .call_method1(
                    "contains",
                    (self.shapes.getattr("repeats")?, &addr),
                )?
                .is_truthy()?
            {
                let trio = unpack_n(
                    &self
                        .shapes
                        .getattr("repeats")?
                        .get_item(&addr)?,
                    3,
                )?;
                if trio[0].lt(lo)? || trio[1].gt(hi)? {
                    return Ok(false);
                }
                self.flush()?;
                if self
                    .op
                    .call_method1(
                        "contains",
                        (&self.pascal_labels, &addr),
                    )?
                    .is_truthy()?
                {
                    self.label_row(&addr)?;
                }
                self.shaped_row(&trio[2], &addr, &trio[1])?;
                pos = self.by_addr.call_method(
                    "get",
                    (&trio[1], self.instructions.len()?),
                    None,
                )?;
                continue;
            }
            if self
                .op
                .call_method1(
                    "contains",
                    (self.shapes.getattr("dropped")?, &pos),
                )?
                .is_truthy()?
            {
                pos = self
                    .op
                    .call_method1("add", (&pos, 1))?;
                continue;
            }
            self.asm_run.push(
                self.instructions.get_item(&pos)?,
            );
            pos = self.op.call_method1("add", (&pos, 1))?;
        }
        self.flush()?;
        Ok(true)
    }
}

/// `unit_reconstruct._emit_span` twin.
///
/// Identity-bearing lines for one converted span
/// body (shape emission with asm flushes plus
/// the label/peel/fusion tail).
#[pyfunction]
fn emit_span(
    py: Python<'_>,
    instructions: &Bound<'_, PyAny>,
    shapes: &Bound<'_, PyAny>,
    ctx: &Bound<'_, PyAny>,
) -> PyResult<Option<(Py<PyAny>, Py<PyAny>)>> {
    use pyo3::types::PyBytes;
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let rc = py.import("tpdecomp.reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let mut starts: Vec<Bound<'_, PyAny>> = Vec::new();
    for part in [
        shapes.getattr("flats")?,
        shapes.getattr("conds")?,
        shapes.getattr("ors")?,
        shapes.getattr("gotos")?,
        shapes.getattr("fors")?,
        shapes.getattr("cases")?,
    ] {
        for key in part.try_iter()? {
            starts.push(key?);
        }
    }
    for tail in shapes
        .getattr("fors")?
        .call_method0("values")?
        .try_iter()?
    {
        let sept = unpack_n(&tail?, 7)?;
        starts.push(sept[1].clone());
    }
    let converted_starts = pyo3::types::PySet::new(py, starts)?;
    let pascal_labels = PyDict::new(py);
    for ins in instructions.try_iter()? {
        let ins = ins?;
        let target = ins.getattr("branch_target")?;
        if target.is_none()
            || ((ins.getattr("id")?.eq(uc.getattr("X86_INS_CALL")?)?
                && !uc
                    .getattr("_has_pfx")?
                    .call1((
                        ins.getattr("raw")?,
                        PyBytes::new(py, b"\xf2"),
                    ))?
                    .is_truthy()?)
                || ins
                    .getattr("id")?
                    .eq(uc.getattr("X86_INS_LCALL")?)?)
            || !op
                .call_method1(
                    "contains",
                    (&converted_starts, &target),
                )?
                .is_truthy()?
            || op
                .call_method1(
                    "contains",
                    (&pascal_labels, &target),
                )?
                .is_truthy()?
            || uc
                .getattr("shortenable_jump")?
                .call1((&ins,))?
                .is_truthy()?
        {
            continue;
        }
        pascal_labels.set_item(
            &target,
            op.call_method1(
                "add",
                (
                    "L",
                    builtins.call_method1(
                        "format",
                        (&target, "04X"),
                    )?,
                ),
            )?,
        )?;
    }
    for item in shapes
        .getattr("gotos")?
        .call_method0("items")?
        .try_iter()?
    {
        let pair = unpack_n(&item?, 2)?;
        let trio = unpack_n(&pair[1], 3)?;
        if !op
            .call_method1(
                "contains",
                (&pascal_labels, &trio[0]),
            )?
            .is_truthy()?
        {
            pascal_labels.set_item(
                &trio[0],
                op.call_method1(
                    "add",
                    (
                        "L",
                        builtins.call_method1(
                            "format",
                            (&trio[0], "04X"),
                        )?,
                    ),
                )?,
            )?;
        }
    }
    let by_addr = PyDict::new(py);
    for (pos, ins) in instructions.try_iter()?.enumerate() {
        by_addr.set_item(
            ins?.getattr("addr")?,
            (pos as i64).into_pyobject(py)?,
        )?;
    }
    let repeat_tops = PyDict::new(py);
    for item in shapes
        .getattr("repeats")?
        .call_method0("items")?
        .try_iter()?
    {
        let pair = unpack_n(&item?, 2)?;
        let trio = unpack_n(&pair[1], 3)?;
        repeat_tops.set_item(
            &trio[0],
            (pair[0].clone(), trio[1].clone())
                .into_pyobject(py)?,
        )?;
    }
    let data_names = PyDict::new(py);
    for item in ctx
        .getattr("variables")?
        .call_method0("items")?
        .try_iter()?
    {
        let pair = unpack_n(&item?, 2)?;
        let inner = unpack_n(&pair[1], 2)?;
        data_names.set_item(
            &pair[0],
            op.call_method1(
                "add",
                (ctx.getattr("prefix")?, &inner[0]),
            )?,
        )?;
    }
    let mut span_starts: Vec<Bound<'_, PyAny>> = Vec::new();
    for span in ctx.getattr("spans")?.try_iter()? {
        span_starts.push(span?);
    }
    let span_starts =
        pyo3::types::PyFrozenSet::new(py, span_starts.as_slice())?;
    let mut cx = EmitCx {
        py,
        uc: uc.clone().into_any(),
        op: op.clone().into_any(),
        builtins: builtins.clone().into_any(),
        instructions: instructions.clone(),
        by_addr,
        pascal_labels,
        converted_starts,
        repeat_tops,
        shapes: shapes.clone(),
        ctx: ctx.clone(),
        data_names: data_names.into_any(),
        span_starts: span_starts.into_any(),
        source_ids: Vec::new(),
        asm_run: Vec::new(),
        used: pyo3::types::PySet::empty(py)?,
    };
    if shapes.getattr("pool")?.is_truthy()? {
        for line in shapes.getattr("pool")?.try_iter()? {
            let kwargs = PyDict::new(py);
            kwargs.set_item("stmt", true)?;
            cx.source_ids.push(
                uc.getattr("_Line")?.call(
                    (line?,),
                    Some(&kwargs),
                )?,
            );
        }
    }
    let (body_start, body_end) = (
        ctx.getattr("body_start")?,
        ctx.getattr("body_end")?,
    );
    if !cx.emit_range(&body_start, &body_end)? {
        return Ok(None);
    }
    cx.flush()?;
    let ordered: Vec<Bound<'_, PyAny>> = builtins
        .call_method1("sorted", (&cx.used,))?
        .try_iter()?
        .collect::<PyResult<_>>()?;
    for addr in &ordered {
        if addr.ge(&ctx.getattr("body_end")?)?
            && op
                .call_method1(
                    "contains",
                    (&cx.pascal_labels, addr),
                )?
                .is_truthy()?
        {
            cx.label_row(addr)?;
        }
    }
    let mut live: Vec<(Bound<'_, PyAny>, Bound<'_, PyAny>)> =
        Vec::new();
    let mut dead: Vec<Bound<'_, PyAny>> = Vec::new();
    for item in cx
        .pascal_labels
        .call_method0("items")?
        .try_iter()?
    {
        let pair = unpack_n(&item?, 2)?;
        if op
            .call_method1("contains", (&cx.used, &pair[0],))?
            .is_truthy()?
        {
            live.push((pair[0].clone(), pair[1].clone()));
        } else {
            dead.push(op.call_method1(
                "add",
                (
                    "  ",
                    op.call_method1(
                        "add",
                        (
                            builtins.call_method1(
                                "format",
                                (&pair[1], ""),
                            )?,
                            ":",
                        ),
                    )?,
                ),
            )?);
        }
    }
    let dead = pyo3::types::PySet::new(py, dead)?;
    let mut kept: Vec<Bound<'_, PyAny>> = Vec::new();
    for line in cx.source_ids {
        if !op
            .call_method1(
                "contains",
                (&dead, line.getattr("text")?),
            )?
            .is_truthy()?
        {
            kept.push(line);
        }
    }
    let mut or_lines: Vec<Bound<'_, PyAny>> = Vec::new();
    for item in shapes
        .getattr("ors")?
        .call_method0("values")?
        .try_iter()?
    {
        let trio = unpack_n(&item?, 3)?;
        for line in trio[2].try_iter()? {
            or_lines.push(line?);
        }
    }
    let or_lines = pyo3::types::PySet::new(py, or_lines)?;
    let mut texts: Vec<Bound<'_, PyAny>> = Vec::new();
    for line in &kept {
        texts.push(line.getattr("text")?);
    }
    let texts = pyo3::types::PyList::new(py, texts)?;
    let kept = pyo3::types::PyList::new(py, kept)?;
    rc.getattr("_goto_peephole")?.call1((
        &texts,
        &or_lines,
        &kept,
    ))?;
    rc.getattr("_fuse_and_strings")?.call1((
        &texts,
        &or_lines,
        &kept,
    ))?;
    let mut fused_texts: Vec<Bound<'_, PyAny>> = Vec::new();
    let mut fused_ids: Vec<Bound<'_, PyAny>> = Vec::new();
    for pair in builtins
        .call_method("zip", (&texts, &kept), None)?
        .try_iter()?
    {
        let two = unpack_n(&pair?, 2)?;
        if !fused_texts.is_empty()
            && !fused_texts[fused_texts.len() - 1]
                .call_method0("lstrip")?
                .call_method1("startswith", ("{",))?
                .is_truthy()?
            && !two[0]
                .call_method0("lstrip")?
                .call_method1("startswith", ("{",))?
                .is_truthy()?
        {
            let last = fused_texts.len() - 1;
            let merged = rc
                .getattr("_then_begin_merged")?
                .call1((
                    &fused_texts[last],
                    &two[0],
                ))?;
            if !merged.is_none() {
                fused_texts[last] = merged.clone();
                fused_ids[fused_ids.len() - 1]
                    .setattr("text", &merged)?;
                continue;
            }
        }
        fused_texts.push(two[0].clone());
        fused_ids.push(two[1].clone());
    }
    let mut out: Vec<Py<PyAny>> = Vec::new();
    for line in &fused_ids {
        if !op
            .call_method1(
                "contains",
                (&dead, line.getattr("text")?),
            )?
            .is_truthy()?
        {
            out.push(line.clone().unbind());
        }
    }
    let live_map = PyDict::new(py);
    for (addr, name) in live {
        live_map.set_item(&addr, &name)?;
    }
    Ok(Some((
        out.into_pyobject(py)?.into_any().unbind(),
        live_map.into_any().unbind(),
    )))
}

/// `unit_reconstruct._real_second` twin.
///
/// (text, stop) for a right-hand Real operand
/// (constant lane first, register leaf after).
#[pyfunction]
fn real_second(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    insns: &Bound<'_, PyAny>,
    pos: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let regs = (1, 6, 7).into_pyobject(py)?.into_any();
    let got = uc
        .getattr("_real_const")?
        .call1((insns, pos, &regs))?;
    if got.is_none() {
        let leaf = uc
            .getattr("_real_reg_leaf")?
            .call1((ctx, insns, pos, &regs))?;
        if leaf.is_none() {
            return Ok(None);
        }
        return Ok(Some(leaf.unbind()));
    }
    Ok(Some(got.unbind()))
}

/// `unit_reconstruct._call_fed_leaf` twin.
///
/// (text, kind, stop) for a call result widened
/// into dx:ax (owned literals decline; only
/// Word/Integer callees spell).
#[pyfunction]
fn call_fed_leaf(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    insns: &Bound<'_, PyAny>,
    pos: &Bound<'_, PyAny>,
) -> PyResult<Option<(Py<PyAny>, Py<PyAny>, Py<PyAny>)>> {
    use pyo3::types::PyBytes;
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let first = insns.get_item(pos)?;
    if !((first.getattr("id")?.eq(uc.getattr("X86_INS_PUSH")?)?
        || (first.getattr("id")?.eq(uc.getattr("X86_INS_CALL")?)?
            && !uc
                .getattr("_has_pfx")?
                .call1((
                    first.getattr("raw")?,
                    PyBytes::new(py, b"\xf2"),
                ))?
                .is_truthy()?)
        || first.getattr("id")?.eq(uc.getattr("X86_INS_LCALL")?)?
        || first.getattr("id")?.eq(uc.getattr("X86_INS_MOV")?)?
        || first.getattr("id")?.eq(uc.getattr("X86_INS_LEA")?)?
        || first.getattr("id")?.eq(uc.getattr("X86_INS_LES")?)?
        || first.getattr("id")?.eq(uc.getattr("X86_INS_LDS")?)?
        || (first.getattr("id")?.eq(uc.getattr("X86_INS_XOR")?)?
            && !uc
                .getattr("_has_pfx")?
                .call1((
                    first.getattr("raw")?,
                    PyBytes::new(py, b"\xf0"),
                ))?
                .is_truthy()?)))
    {
        return Ok(None);
    }
    let span_set = uc.getattr("_ctx_span_set")?.call1((ctx,))?;
    let ret_of = uc.getattr("_ctx_ret_of")?.call1((ctx,))?;
    let seq = if builtins
        .call_method1(
            "isinstance",
            (insns, py.get_type::<pyo3::types::PyList>()),
        )?
        .is_truthy()?
    {
        insns.clone()
    } else {
        builtins.call_method1("list", (insns,))?
    };
    let kwargs = PyDict::new(py);
    kwargs.set_item("cross_bytes", ctx.getattr("cross_bytes")?)?;
    let hit = match uc.getattr("call_with_args")?.call(
        (
            &seq,
            pos,
            &span_set,
            &ret_of,
            ctx.getattr("paragraph")?,
        ),
        Some(&kwargs),
    ) {
        Ok(h) => h,
        Err(e)
            if e.is_instance_of::<pyo3::exceptions::PyException>(py) =>
        {
            py.None().into_bound(py).into_any()
        }
        Err(e) => return Err(e),
    };
    if hit.is_none() {
        return Ok(None);
    }
    let trio = unpack_n(&hit, 3)?;
    let stop = uc
        .getattr("_walk_stop")?
        .call1((insns, pos, &trio[2]))?;
    if stop.is_none()
        || op
            .call_method1("ge", (&stop, insns.len()?))?
            .is_truthy()?
    {
        return Ok(None);
    }
    let (slots, callee, result);
    if trio[0].ge(0x10000)? {
        let seg =
            op.call_method1("rshift", (&trio[0], 16))?;
        let off =
            op.call_method1("and_", (&trio[0], 0xFFFF))?;
        let key = (seg, off).into_pyobject(py)?.into_any();
        slots = ctx.getattr("cross_slots")?.call_method1(
            "get",
            (&key,),
        )?;
        callee = ctx.getattr("cross_names")?.call_method1(
            "get",
            (&key,),
        )?;
        result = ctx.getattr("cross_results")?.call_method1(
            "get",
            (&key,),
        )?;
    } else {
        slots = ctx
            .getattr("params")?
            .call_method1("get", (&trio[0],))?;
        callee = ctx.getattr("own_name")?.call1((&trio[0],))?;
        result = ctx
            .getattr("results")?
            .call_method1("get", (&trio[0],))?;
    }
    if slots.is_none()
        || callee.is_none()
        || !(result.eq("Word")? || result.eq("Integer")?)
    {
        return Ok(None);
    }
    let mut declarable: Vec<Bound<'_, PyAny>> = Vec::new();
    for s in slots.try_iter()? {
        let s = s?;
        if !s.getattr("is_link")?.is_truthy()?
            && !s.getattr("is_result")?.is_truthy()?
        {
            declarable.push(s);
        }
    }
    let probe_order = pyo3::types::PyList::empty(py);
    let items = uc.getattr("_call_args_text")?.call1((
        ctx,
        insns,
        pyo3::types::PyList::new(py, declarable)?,
        &trio[1],
        &probe_order,
    ))?;
    if items.is_none() || probe_order.as_any().is_truthy()? {
        return Ok(None);
    }
    let wide = insns.get_item(&stop)?;
    if result.eq("Word")?
        && !wide.getattr("reloc")?.is_truthy()?
        && wide.getattr("raw")?.eq(PyBytes::new(py, b"\x31\xd2"))?
    {
        let text = op.call_method1(
            "add",
            (
                builtins.call_method1("format", (&callee, ""))?,
                op.call_method1(
                    "add",
                    (
                        "(",
                        op.call_method1(
                            "add",
                            (
                                ", ".into_pyobject(py)?
                                    .call_method1(
                                        "join",
                                        (&items,),
                                    )?,
                                ")",
                            ),
                        )?,
                    ),
                )?,
            ),
        )?;
        return Ok(Some((
            text.unbind(),
            "word".into_pyobject(py)?.into_any().unbind(),
            op.call_method1("add", (&stop, 1))?.unbind(),
        )));
    }
    if result.eq("Integer")?
        && !wide.getattr("reloc")?.is_truthy()?
        && wide.getattr("raw")?.eq(PyBytes::new(py, b"\x99"))?
    {
        let text = op.call_method1(
            "add",
            (
                builtins.call_method1("format", (&callee, ""))?,
                op.call_method1(
                    "add",
                    (
                        "(",
                        op.call_method1(
                            "add",
                            (
                                ", ".into_pyobject(py)?
                                    .call_method1(
                                        "join",
                                        (&items,),
                                    )?,
                                ")",
                            ),
                        )?,
                    ),
                )?,
            ),
        )?;
        return Ok(Some((
            text.unbind(),
            "integer".into_pyobject(py)?.into_any().unbind(),
            op.call_method1("add", (&stop, 1))?.unbind(),
        )));
    }
    Ok(None)
}

/// `unit_reconstruct.sweep_byte_overlays` twin.
///
/// (overlay layouts, anchor splits) for
/// scalar-hosted byte tables (unanimous byte
/// evidence, no table/record overlap).
#[pyfunction]
#[pyo3(signature = (data, paragraphs, main_insns, tables, records, pre_entry = None, pre_relocs = None))]
fn sweep_byte_overlays(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    paragraphs: &Bound<'_, PyAny>,
    main_insns: &Bound<'_, PyAny>,
    tables: &Bound<'_, PyAny>,
    records: &Bound<'_, PyAny>,
    pre_entry: Option<&Bound<'_, PyAny>>,
    pre_relocs: Option<&Bound<'_, PyAny>>,
) -> PyResult<(Py<PyAny>, Py<PyAny>)> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let rc = py.import("tpdecomp.reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let entry: Bound<'_, PyAny> = match pre_entry {
        Some(e) => e.clone(),
        None => pyo3::types::PyBytes::new(py, b"").into_any(),
    };
    let relocs_arg: Bound<'_, PyAny> = match pre_relocs {
        Some(r) => r.clone(),
        None => pyo3::types::PyFrozenSet::empty(py)?.into_any(),
    };
    // NOTE: `_py` skips the segment-bounds
    // gate here (no helpers window either).
    let _mz = uc.getattr("parse_mz")?.call1((data,))?;
    let five =
        unpack_n(&rc.getattr("analyse")?.call1((data,))?, 5)?;
    let (art, system_seg) = (five[0].clone(), five[2].clone());
    if art.getattr("version")?.ne("7.0")? || system_seg.is_none() {
        return Ok((
            PyDict::new(py).into_any().unbind(),
            pyo3::types::PyList::empty(py).into_any().unbind(),
        ));
    }
    let scoped_counts =
        uc.getattr("_table_scopes_counts")?.call1((
            data,
            paragraphs,
            main_insns,
            &entry,
            &relocs_arg,
        ))?;
    let both = unpack_n(&scoped_counts, 2)?;
    let raw = PyDict::new(py);
    for item in both[0].try_iter()? {
        let pair = unpack_n(&item?, 2)?;
        let (scope, body) = (&pair[0], &pair[1]);
        if builtins
            .call_method1(
                "isinstance",
                (scope, py.get_type::<pyo3::types::PyTuple>()),
            )?
            .is_truthy()?
            && scope.is_truthy()?
            && scope.get_item(0)?.eq("pre")?
        {
            uc.getattr("_word_index_fills")?.call1((body, &raw))?;
            continue;
        }
        if scope.eq("main")? {
            continue;
        }
        let seq: Vec<Bound<'_, PyAny>> = builtins
            .call_method1("list", (body,))?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        let seq_list = pyo3::types::PyList::new(py, seq)?;
        for cell in uc
            .getattr("sweep_byte_uses")?
            .call1((&seq_list, scope,))?
            .try_iter()?
        {
            let quad = unpack_n(&cell?, 4)?;
            let bound = uc.getattr("_loop_bound_after")?.call1((
                &seq_list,
                &quad[2],
                &quad[0],
                scope,
            ))?;
            let bound = if bound.is_none()
                && op
                    .call_method1(
                        "contains",
                        (&both[1], &quad[0]),
                    )?
                    .is_truthy()?
            {
                both[1].get_item(&quad[0])?
            } else {
                bound
            };
            if bound.is_none() {
                continue;
            }
            let elems = pyo3::types::PySet::empty(py)?;
            let bounds_list = pyo3::types::PyList::empty(py);
            let fresh = PyDict::new(py);
            fresh.set_item("elems", &elems)?;
            fresh.set_item("bounds", &bounds_list)?;
            let cell =
                raw.call_method("setdefault", (&quad[1], &fresh), None)?;
            cell.get_item("elems")?.call_method1(
                "add",
                (&quad[3],),
            )?;
            cell.get_item("bounds")?.call_method1(
                "append",
                (&bound,),
            )?;
        }
    }
    let overlays = PyDict::new(py);
    let mut splits: Vec<Bound<'_, PyAny>> = Vec::new();
    for base in builtins
        .call_method1("sorted", (&raw,))?
        .try_iter()?
    {
        let base = base?;
        let cell = raw.as_any().get_item(&base)?;
        let want = pyo3::types::PySet::new(
            py,
            ["byte".into_pyobject(py)?.into_any()],
        )?;
        if cell.get_item("elems")?.ne(want.as_any())?
            || !cell.get_item("bounds")?.is_truthy()?
        {
            continue;
        }
        let count = op.call_method1(
            "add",
            (
                builtins.call_method1(
                    "max",
                    (cell.get_item("bounds")?,),
                )?,
                1,
            ),
        )?;
        let extent = count.clone();
        let mut spans: Vec<Bound<'_, PyAny>> = Vec::new();
        for item in tables.call_method0("items")?.try_iter()? {
            let pair = unpack_n(&item?, 2)?;
            let quad = unpack_n(&pair[1], 4)?;
            spans.push(
                (
                    pair[0].clone(),
                    op.call_method1(
                        "add",
                        (
                            &pair[0],
                            op.call_method1(
                                "mul",
                                (&quad[0], &quad[1]),
                            )?,
                        ),
                    )?,
                )
                    .into_pyobject(py)?
                    .into_any(),
            );
        }
        let mut clash = false;
        for span in &spans {
            let ends = unpack_n(span, 2)?;
            if ends[0].lt(&op.call_method1(
                "add",
                (&base, &extent),
            )?)?
                && base.lt(&ends[1])?
            {
                clash = true;
                break;
            }
        }
        if clash {
            continue;
        }
        for item in records.call_method0("items")?.try_iter()? {
            let pair = unpack_n(&item?, 2)?;
            let other_end = op.call_method1(
                "add",
                (
                    &pair[0],
                    op.call_method1(
                        "mul",
                        (
                            pair[1].get_item(0)?,
                            pair[1].get_item(1)?,
                        ),
                    )?,
                ),
            )?;
            if pair[0].lt(&op.call_method1(
                "add",
                (&base, &extent),
            )?)?
                && base.lt(&other_end)?
            {
                clash = true;
                break;
            }
        }
        if clash {
            continue;
        }
        overlays.set_item(
            &base,
            uc.getattr("OverlayLayout")?.call1((
                &count,
                1,
                "byte",
                py.None(),
            ))?,
        )?;
        splits.push(
            (base, 1).into_pyobject(py)?.into_any(),
        );
    }
    let splits = pyo3::types::PyList::new(py, splits)?;
    splits.call_method0("sort")?;
    Ok((
        overlays.into_any().unbind(),
        splits.into_any().unbind(),
    ))
}

/// `unit_reconstruct.sweep_overlay_tables` twin.
///
/// (overlay layouts, record truncations, anchor
/// splits) for record-hosted word/integer tables
/// (single-host claims win, in base order).
#[pyfunction]
#[pyo3(signature = (data, paragraphs, main_insns, tables, records, pre_entry = None, pre_relocs = None))]
fn sweep_overlay_tables(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    paragraphs: &Bound<'_, PyAny>,
    main_insns: &Bound<'_, PyAny>,
    tables: &Bound<'_, PyAny>,
    records: &Bound<'_, PyAny>,
    pre_entry: Option<&Bound<'_, PyAny>>,
    pre_relocs: Option<&Bound<'_, PyAny>>,
) -> PyResult<(Py<PyAny>, Py<PyAny>, Py<PyAny>)> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let rc = py.import("tpdecomp.reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let entry: Bound<'_, PyAny> = match pre_entry {
        Some(e) => e.clone(),
        None => pyo3::types::PyBytes::new(py, b"").into_any(),
    };
    let relocs_arg: Bound<'_, PyAny> = match pre_relocs {
        Some(r) => r.clone(),
        None => pyo3::types::PyFrozenSet::empty(py)?.into_any(),
    };
    let (mz, art, system_seg, bounds) =
        sweep_scaffold(py, &uc, &rc, data)?;
    let empty3 = || -> PyResult<(Py<PyAny>, Py<PyAny>, Py<PyAny>)> {
        Ok((
            PyDict::new(py).into_any().unbind(),
            PyDict::new(py).into_any().unbind(),
            pyo3::types::PyList::empty(py).into_any().unbind(),
        ))
    };
    if art.getattr("version")?.ne("7.0")? || system_seg.is_none() {
        return empty3();
    }
    if !op
        .call_method1("contains", (&bounds, &system_seg,))?
        .is_truthy()?
    {
        return empty3();
    }
    let scoped_counts =
        uc.getattr("_table_scopes_counts")?.call1((
            data,
            paragraphs,
            main_insns,
            &entry,
            &relocs_arg,
        ))?;
    let both = unpack_n(&scoped_counts, 2)?;
    let helpers =
        sweep_helpers(py, &uc, &mz, &system_seg, &bounds)?;
    let raw = PyDict::new(py);
    for item in both[0].try_iter()? {
        let pair = unpack_n(&item?, 2)?;
        let (scope, body) = (&pair[0], &pair[1]);
        if builtins
            .call_method1(
                "isinstance",
                (scope, py.get_type::<pyo3::types::PyTuple>()),
            )?
            .is_truthy()?
            && scope.is_truthy()?
            && scope.get_item(0)?.eq("pre")?
        {
            continue;
        }
        if scope.eq("main")? {
            continue;
        }
        let seq: Vec<Bound<'_, PyAny>> = builtins
            .call_method1("list", (body,))?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        let total = seq.len();
        let seq_list = pyo3::types::PyList::new(py, seq)?;
        for pos in 0..total {
            let probe = uc
                .getattr("write_int_plaintable_call")?
                .call1((&seq_list, pos, &helpers));
            let hit = match probe {
                Ok(h) => h,
                Err(e) => {
                    if e.is_instance_of::<pyo3::exceptions::PyException>(py)
                    {
                        py.None().into_bound(py).into_any()
                    } else {
                        return Err(e);
                    }
                }
            };
            if hit.is_none() {
                continue;
            }
            let six = unpack_n(&hit, 6)?;
            let part = unpack_n(&six[1], 6)?;
            let (space, ident, factor, base) =
                (&part[1], &part[2], &part[4], &part[5]);
            let (signed, byte_length) = (&six[2], &six[5]);
            if factor.ne(2)? || space.eq("param")? {
                continue;
            }
            let counter = (scope.clone(), space.clone(), ident.clone())
                .into_pyobject(py)?
                .into_any();
            let mut stop = pos;
            let mut got = 0i64.into_pyobject(py)?.into_any();
            while stop < total && got.lt(byte_length)? {
                got = op.call_method1(
                    "add",
                    (
                        &got,
                        seq_list.get_item(stop)?.getattr("raw")?.len()?,
                    ),
                )?;
                stop += 1;
            }
            if got.ne(byte_length)? {
                continue;
            }
            let bound = uc.getattr("_loop_bound_after")?.call1((
                &seq_list,
                stop,
                &counter,
                scope,
            ))?;
            let bound = if bound.is_none()
                && op
                    .call_method1(
                        "contains",
                        (&both[1], &counter),
                    )?
                    .is_truthy()?
            {
                both[1].get_item(&counter)?
            } else {
                bound
            };
            if bound.is_none() {
                continue;
            }
            let elems = pyo3::types::PySet::empty(py)?;
            let bounds_list = pyo3::types::PyList::empty(py);
            let fresh = pyo3::types::PyDict::new(py);
            fresh.set_item("elems", &elems)?;
            fresh.set_item("bounds", &bounds_list)?;
            let cell =
                raw.call_method("setdefault", (base, &fresh), None)?;
            let vote =
                if signed.is_truthy()? { "integer" } else { "word" };
            cell.get_item("elems")?.call_method1(
                "add",
                (vote,),
            )?;
            cell.get_item("bounds")?.call_method1(
                "append",
                (&bound,),
            )?;
        }
    }
    let overlays = pyo3::types::PyDict::new(py);
    let truncations = pyo3::types::PyDict::new(py);
    let mut splits: Vec<Bound<'_, PyAny>> = Vec::new();
    let claimed_hosts = pyo3::types::PySet::empty(py)?;
    for base in builtins
        .call_method1("sorted", (&raw,))?
        .try_iter()?
    {
        let base = base?;
        let cell = raw.as_any().get_item(&base)?;
        if cell.get_item("elems")?.len()? != 1
            || !cell.get_item("bounds")?.is_truthy()?
        {
            continue;
        }
        let elems = cell.get_item("elems")?;
        let count = op.call_method1(
            "add",
            (
                builtins.call_method1(
                    "max",
                    (cell.get_item("bounds")?,),
                )?,
                1,
            ),
        )?;
        let extent = op.call_method1("mul", (&count, 2))?;
        let mut host: Option<Bound<'_, PyAny>> = None;
        for item in records.call_method0("items")?.try_iter()? {
            let pair = unpack_n(&item?, 2)?;
            let rec_count = pair[1].get_item(0)?;
            let stride = pair[1].get_item(1)?;
            if !stride.is_truthy()?
                || op
                    .call_method1(
                        "contains",
                        (&claimed_hosts, &pair[0]),
                    )?
                    .is_truthy()?
            {
                continue;
            }
            let rec_end = op.call_method1(
                "add",
                (
                    &pair[0],
                    op.call_method1("mul", (&rec_count, &stride))?,
                ),
            )?;
            if pair[0].lt(&base)?
                && base.lt(&rec_end)?
            {
                host = Some(pair[0].clone());
                break;
            }
        }
        let host = match host {
            Some(h) => h,
            None => continue,
        };
        let rec_count =
            records.get_item(&host)?.get_item(0)?;
        let stride = records.get_item(&host)?.get_item(1)?;
        let rec_end = op.call_method1(
            "add",
            (
                &host,
                op.call_method1("mul", (&rec_count, &stride))?,
            ),
        )?;
        let new_count = op.call_method1(
            "floordiv",
            (op.call_method1("sub", (&base, &host))?, &stride),
        )?;
        if new_count.lt(1)? {
            continue;
        }
        let split_at = op.call_method1(
            "add",
            (
                &host,
                op.call_method1("mul", (&new_count, &stride))?,
            ),
        )?;
        if split_at.gt(&base)? {
            continue;
        }
        let mut spans: Vec<Bound<'_, PyAny>> = Vec::new();
        for item in tables.call_method0("items")?.try_iter()? {
            let pair = unpack_n(&item?, 2)?;
            let quad = unpack_n(&pair[1], 4)?;
            spans.push(
                (
                    pair[0].clone(),
                    op.call_method1(
                        "add",
                        (
                            &pair[0],
                            op.call_method1(
                                "mul",
                                (&quad[0], &quad[1]),
                            )?,
                        ),
                    )?,
                )
                    .into_pyobject(py)?
                    .into_any(),
            );
        }
        let mut clash = false;
        for span in &spans {
            let ends = unpack_n(span, 2)?;
            if ends[0].lt(&op.call_method1(
                "add",
                (&base, &extent),
            )?)?
                && base.lt(&ends[1])?
            {
                clash = true;
                break;
            }
        }
        if clash {
            continue;
        }
        for item in records.call_method0("items")?.try_iter()? {
            let pair = unpack_n(&item?, 2)?;
            if pair[0].eq(&host)? {
                continue;
            }
            let other_end = op.call_method1(
                "add",
                (
                    &pair[0],
                    op.call_method1(
                        "mul",
                        (
                            pair[1].get_item(0)?,
                            pair[1].get_item(1)?,
                        ),
                    )?,
                ),
            )?;
            if pair[0].lt(&op.call_method1(
                "add",
                (&base, &extent),
            )?)?
                && base.lt(&other_end)?
            {
                clash = true;
                break;
            }
        }
        if clash {
            continue;
        }
        claimed_hosts.add(host.clone())?;
        truncations.set_item(&host, &new_count)?;
        if split_at.lt(&base)? {
            splits.push(
                (
                    split_at.clone(),
                    op.call_method1("sub", (&base, &split_at))?,
                )
                    .into_pyobject(py)?
                    .into_any(),
            );
        }
        splits.push(
            (
                base.clone(),
                op.call_method1("sub", (&rec_end, &base))?,
            )
                .into_pyobject(py)?
                .into_any(),
        );
        let mut first: Option<Bound<'_, PyAny>> = None;
        for e in elems.try_iter()? {
            first = Some(e?);
            break;
        }
        let first = match first {
            Some(f) => f,
            None => {
                return Err(
                    pyo3::exceptions::PyStopIteration::new_err(()),
                );
            }
        };
        overlays.set_item(
            &base,
            uc.getattr("OverlayLayout")?.call1((
                &count,
                2,
                &first,
                py.None(),
            ))?,
        )?;
    }
    let splits = pyo3::types::PyList::new(py, splits)?;
    splits.call_method0("sort")?;
    Ok((
        overlays.into_any().unbind(),
        truncations.into_any().unbind(),
        splits.into_any().unbind(),
    ))
}

/// The folded `[di + D]` store base, else None.
fn folded_store_base<'py>(
    py: Python<'py>,
    uc: &Bound<'py, PyAny>,
    end: &Bound<'py, PyAny>,
    body: &Bound<'py, PyAny>,
    factor: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    use pyo3::types::PyBytes;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let none = || py.None().into_bound(py).into_any();
    if end.ge(&body.len()?)? {
        return Ok(none());
    }
    let head = body.get_item(end)?;
    if head.getattr("id")?.ne(uc.getattr("X86_INS_MOV")?)?
        || head.getattr("reloc")?.is_truthy()?
        || head.getattr("raw")?.len()? != 4
        || {
            let b0 = head.getattr("raw")?.get_item(0)?;
            !(b0.eq(0x88)? || b0.eq(0x89)?)
        }
        || op
            .call_method1(
                "and_",
                (head.getattr("raw")?.get_item(1)?, 0xC7),
            )?
            .ne(0x85)?
    {
        return Ok(none());
    }
    let base = builtins
        .getattr("int")?
        .getattr("from_bytes")?
        .call1((
            head.getattr("raw")?.get_item(
                py.get_type::<pyo3::types::PySlice>()
                    .call1((2, 4, py.None()))?,
            )?,
            "little",
        ))?;
    let mut pos = op.call_method1("sub", (end, 1))?;
    let mut shifts: i64 = 0;
    while pos.ge(0)?
        && !body.get_item(&pos)?.getattr("reloc")?.is_truthy()?
        && body
            .get_item(&pos)?
            .getattr("raw")?
            .eq(PyBytes::new(py, b"\xd1\xe7"))?
    {
        shifts += 1;
        pos = op.call_method1("sub", (&pos, 1))?;
    }
    let two_pow: Bound<'py, PyAny> = builtins.call_method(
        "pow",
        (2, shifts),
        None,
    )?;
    if shifts < 1 || two_pow.ne(factor)? || pos.lt(1)? {
        return Ok(none());
    }
    let index = body.get_item(&pos)?;
    if index.getattr("reloc")?.is_truthy()?
        || index
            .getattr("raw")?
            .get_item(
                py.get_type::<pyo3::types::PySlice>().call1((
                    py.None(),
                    2,
                    py.None(),
                ))?,
            )?
            .ne(PyBytes::new(py, b"\x8b\x7e"))?
        || index.getattr("raw")?.len()? != 3
    {
        return Ok(none());
    }
    let signed = {
        let kw = pyo3::types::PyDict::new(py);
        kw.set_item("signed", true)?;
        kw
    };
    let slot = op.call_method1(
        "neg",
        (builtins
            .getattr("int")?
            .getattr("from_bytes")?
            .call(
                (
                    index.getattr("raw")?.get_item(
                        py.get_type::<pyo3::types::PySlice>().call1((
                            2,
                            3,
                            py.None(),
                        ))?,
                    )?,
                    "little",
                ),
                Some(&signed),
            )?,),
    )?;
    if slot.le(0)? {
        return Ok(none());
    }
    let value = body.get_item(op.call_method1("sub", (&pos, 1))?)?;
    let want: u8 = if head.getattr("raw")?.get_item(0)?.eq(0x89)? {
        0x8b
    } else {
        0x8a
    };
    if value.getattr("reloc")?.is_truthy()?
        || value
            .getattr("raw")?
            .get_item(
                py.get_type::<pyo3::types::PySlice>().call1((
                    py.None(),
                    1,
                    py.None(),
                ))?,
            )?
            .ne(pyo3::types::PyBytes::new(py, &[want]))?
        || !(value.getattr("raw")?.len()? == 3
            || value.getattr("raw")?.len()? == 4)
        || op
            .call_method1(
                "and_",
                (
                    op.call_method1(
                        "rshift",
                        (value.getattr("raw")?.get_item(1)?, 3),
                    )?,
                    7,
                ),
            )?
            .ne(op.call_method1(
                "and_",
                (
                    op.call_method1(
                        "rshift",
                        (head.getattr("raw")?.get_item(1)?, 3),
                    )?,
                    7,
                ),
            )?)?
    {
        return Ok(none());
    }
    let vslot = if value.getattr("raw")?.len()? == 3 {
        if op
            .call_method1(
                "and_",
                (value.getattr("raw")?.get_item(1)?, 0xC7),
            )?
            .ne(0x46)?
        {
            return Ok(none());
        }
        op.call_method1(
            "neg",
            (builtins
                .getattr("int")?
                .getattr("from_bytes")?
                .call(
                    (
                        value.getattr("raw")?.get_item(
                            py.get_type::<pyo3::types::PySlice>().call1((
                                2,
                                3,
                                py.None(),
                            ))?,
                        )?,
                        "little",
                    ),
                    Some(&signed),
                )?,),
        )?
    } else {
        if op
            .call_method1(
                "and_",
                (value.getattr("raw")?.get_item(1)?, 0xC7),
            )?
            .ne(0x86)?
        {
            return Ok(none());
        }
        op.call_method1(
            "neg",
            (builtins
                .getattr("int")?
                .getattr("from_bytes")?
                .call(
                    (
                        value.getattr("raw")?.get_item(
                            py.get_type::<pyo3::types::PySlice>().call1((
                                2,
                                4,
                                py.None(),
                            ))?,
                        )?,
                        "little",
                    ),
                    Some(&signed),
                )?,),
        )?
    };
    if vslot.ne(&slot)? || vslot.le(0)? {
        return Ok(none());
    }
    Ok(base)
}

/// The shared scaled-use anchor helper.
fn table_anchor<'py>(
    py: Python<'py>,
    uc: &Bound<'py, PyAny>,
    base: &Bound<'py, PyAny>,
    end: &Bound<'py, PyAny>,
    body: &Bound<'py, PyAny>,
    factor: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    use pyo3::types::PyBytes;
    let builtins = py.import("builtins")?;
    if base.is_none() && end.lt(&body.len()?)? {
        let les = body.get_item(end)?;
        if les.getattr("id")?.eq(uc.getattr("X86_INS_LES")?)?
            && !les.getattr("reloc")?.is_truthy()?
            && (les.getattr("raw")?.len()? == 3
                || les.getattr("raw")?.len()? == 4)
            && les
                .getattr("raw")?
                .get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        py.None(),
                        1,
                        py.None(),
                    ))?,
                )?
                .eq(PyBytes::new(py, b"\xc4"))?
            && {
                let b1 = les.getattr("raw")?.get_item(1)?;
                b1.eq(0x3D)? || b1.eq(0x7D)? || b1.eq(0xBD)?
            }
        {
            if les.getattr("raw")?.len()? == 4 {
                return Ok(builtins
                    .getattr("int")?
                    .getattr("from_bytes")?
                    .call1((
                        les.getattr("raw")?.get_item(
                            py.get_type::<pyo3::types::PySlice>().call1((
                                2,
                                4,
                                py.None(),
                            ))?,
                        )?,
                        "little",
                    ))?);
            }
            return Ok(les.getattr("raw")?.get_item(2)?);
        }
    }
    if base.is_none() {
        return folded_store_base(py, uc, end, body, factor);
    }
    Ok(base.clone())
}

/// The `sweep_data_tables` element-evidence probe.
fn table_elem_kind<'py>(
    py: Python<'py>,
    uc: &Bound<'py, PyAny>,
    counter: &Bound<'py, PyAny>,
    factor: &Bound<'py, PyAny>,
    base: &Bound<'py, PyAny>,
    end: &Bound<'py, PyAny>,
    body: &Bound<'py, PyAny>,
    helpers: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    use pyo3::types::PyBytes;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let none = || py.None().into_bound(py).into_any();
    if base.is_none() {
        return Ok(none());
    }
    let tail: Vec<Bound<'py, PyAny>> = body
        .get_item(
            py.get_type::<pyo3::types::PySlice>()
                .call1((end, py.None(), py.None()))?,
        )?
        .try_iter()?
        .collect::<PyResult<_>>()?;
    let _ = (counter, factor);
    if tail.len() >= 5
        && tail[0].getattr("raw")?.eq(PyBytes::new(py, b"\x1e"))?
        && tail[1].getattr("raw")?.eq(PyBytes::new(py, b"\x57"))?
    {
        let direct = &tail[2];
        if direct.getattr("id")?.eq(uc.getattr("X86_INS_LCALL")?)?
            && !direct.getattr("far_call")?.is_none()
        {
            let found = helpers.call_method1(
                "get",
                (direct.getattr("far_call")?.get_item(1)?,),
            )?;
            if !found.is_none()
                && found.getattr("name")?.eq("str_eq")?
            {
                return Ok(("string", py.None())
                    .into_pyobject(py)?
                    .into_any());
            }
        }
        let (mov, push, call) = (&tail[2], &tail[3], &tail[4]);
        if mov
            .getattr("raw")?
            .get_item(
                py.get_type::<pyo3::types::PySlice>().call1((
                    py.None(),
                    1,
                    py.None(),
                ))?,
            )?
            .eq(PyBytes::new(py, b"\xb8"))?
            && mov.getattr("raw")?.len()? == 3
            && !mov.getattr("reloc")?.is_truthy()?
            && push.getattr("raw")?.eq(PyBytes::new(py, b"\x50"))?
            && !push.getattr("reloc")?.is_truthy()?
            && call.getattr("id")?.eq(uc.getattr("X86_INS_LCALL")?)?
            && !call.getattr("far_call")?.is_none()
        {
            let found = helpers.call_method1(
                "get",
                (call.getattr("far_call")?.get_item(1)?,),
            )?;
            if !found.is_none()
                && found.getattr("name")?.eq("str_insert")?
            {
                let capacity = builtins
                    .getattr("int")?
                    .getattr("from_bytes")?
                    .call1((
                        mov.getattr("raw")?.get_item(
                            py.get_type::<pyo3::types::PySlice>().call1((
                                1,
                                3,
                                py.None(),
                            ))?,
                        )?,
                        "little",
                    ))?;
                if op
                    .call_method1("add", (&capacity, 1))?
                    .eq(factor)?
                {
                    return Ok(("string", capacity)
                        .into_pyobject(py)?
                        .into_any());
                }
                return Ok(none());
            }
        }
        if mov.getattr("raw")?.eq(PyBytes::new(py, b"\x31\xc0"))?
            && push.getattr("raw")?.eq(PyBytes::new(py, b"\x50"))?
            && !push.getattr("reloc")?.is_truthy()?
            && call.getattr("id")?.eq(uc.getattr("X86_INS_LCALL")?)?
            && !call.getattr("far_call")?.is_none()
        {
            let found = helpers.call_method1(
                "get",
                (call.getattr("far_call")?.get_item(1)?,),
            )?;
            if !found.is_none()
                && found.getattr("name")?.eq("text_write_str")?
            {
                return Ok(("string", py.None())
                    .into_pyobject(py)?
                    .into_any());
            }
        }
        return Ok(none());
    }
    if !tail.is_empty()
        && tail[0].getattr("id")?.eq(uc.getattr("X86_INS_MOV")?)?
    {
        let text = tail[0].getattr("text")?;
        if op
            .call_method1("contains", (&text, "byte ptr"),)?
            .is_truthy()?
            && op
                .call_method1("contains", (&text, "[di +"),)?
                .is_truthy()?
        {
            return Ok(("byte", py.None())
                .into_pyobject(py)?
                .into_any());
        }
        if op
            .call_method1("contains", (&text, "word ptr"),)?
            .is_truthy()?
            && op
                .call_method1("contains", (&text, "[di +"),)?
                .is_truthy()?
        {
            return Ok(("word", py.None())
                .into_pyobject(py)?
                .into_any());
        }
    }
    if !tail.is_empty()
        && tail[0].getattr("id")?.eq(uc.getattr("X86_INS_LES")?)?
    {
        return Ok(("pointer", py.None())
            .into_pyobject(py)?
            .into_any());
    }
    Ok(none())
}

/// `unit_reconstruct.sweep_data_tables` twin.
///
/// Data-table layouts from index bounds and uses
/// (unanimous element evidence; anchor clusters
/// and overlaps decline).
#[pyfunction]
#[pyo3(signature = (data, paragraphs, main_insns, pre_entry = None, pre_relocs = None))]
fn sweep_data_tables(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    paragraphs: &Bound<'_, PyAny>,
    main_insns: &Bound<'_, PyAny>,
    pre_entry: Option<&Bound<'_, PyAny>>,
    pre_relocs: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let rc = py.import("tpdecomp.reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let entry: Bound<'_, PyAny> = match pre_entry {
        Some(e) => e.clone(),
        None => pyo3::types::PyBytes::new(py, b"").into_any(),
    };
    let relocs_arg: Bound<'_, PyAny> = match pre_relocs {
        Some(r) => r.clone(),
        None => pyo3::types::PyFrozenSet::empty(py)?.into_any(),
    };
    let (mz, art, system_seg, bounds) =
        sweep_scaffold(py, &uc, &rc, data)?;
    let _ = mz;
    if art.getattr("version")?.ne("7.0")? || system_seg.is_none() {
        return Ok(PyDict::new(py).into_any().unbind());
    }
    if !op
        .call_method1("contains", (&bounds, &system_seg,))?
        .is_truthy()?
    {
        return Ok(PyDict::new(py).into_any().unbind());
    }
    let helpers =
        sweep_helpers(py, &uc, &mz, &system_seg, &bounds)?;
    let scoped_counts =
        uc.getattr("_table_scopes_counts")?.call1((
            data,
            paragraphs,
            main_insns,
            &entry,
            &relocs_arg,
        ))?;
    let both = unpack_n(&scoped_counts, 2)?;
    let raw = PyDict::new(py);
    let anchors = PyDict::new(py);
    for item in both[0].try_iter()? {
        let pair = unpack_n(&item?, 2)?;
        let (scope, body) = (&pair[0], &pair[1]);
        let seq: Vec<Bound<'_, PyAny>> = builtins
            .call_method1("list", (body,))?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        let seq_list = pyo3::types::PyList::new(py, seq)?;
        for cell in uc
            .getattr("sweep_table_uses")?
            .call1((&seq_list, scope,))?
            .try_iter()?
        {
            let quad = unpack_n(&cell?, 4)?;
            if quad[1].le(0)? {
                continue;
            }
            let anchor = table_anchor(
                py,
                &uc,
                &quad[2],
                &quad[3],
                &seq_list.as_any(),
                &quad[1],
            )?;
            if anchor.is_none() {
                continue;
            }
            anchors
                .call_method(
                    "setdefault",
                    (
                        (quad[0].clone(), quad[1].clone())
                            .into_pyobject(py)?,
                        pyo3::types::PySet::empty(py)?,
                    ),
                    None,
                )?
                .call_method1("add", (&anchor,))?;
        }
    }
    let clustered = pyo3::types::PySet::empty(py)?;
    for item in anchors.call_method0("items")?.try_iter()? {
        let pair = unpack_n(&item?, 2)?;
        let ordered: Vec<Bound<'_, PyAny>> = builtins
            .call_method1("sorted", (&pair[1],))?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        let mut near = false;
        for win in ordered.windows(2) {
            if op
                .call_method1("sub", (&win[1], &win[0]))?
                .lt(&pair[0].get_item(1)?)?
            {
                near = true;
                break;
            }
        }
        if near {
            clustered.add(pair[0].clone())?;
        }
    }
    for item in both[0].try_iter()? {
        let pair = unpack_n(&item?, 2)?;
        let (scope, body) = (&pair[0], &pair[1]);
        let seq: Vec<Bound<'_, PyAny>> = builtins
            .call_method1("list", (body,))?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        let seq_list = pyo3::types::PyList::new(py, seq)?;
        for cell in uc
            .getattr("sweep_table_uses")?
            .call1((&seq_list, scope,))?
            .try_iter()?
        {
            let quad = unpack_n(&cell?, 4)?;
            let (counter, factor, base, end) =
                (&quad[0], &quad[1], &quad[2], &quad[3]);
            let mut explicit_pointer = false;
            let mut base = base.clone();
            if base.is_none() && end.lt(&seq_list.len())? {
                let les = seq_list.as_any().get_item(end)?;
                if les.getattr("id")?.eq(
                    uc.getattr("X86_INS_LES")?,
                )? && !les.getattr("reloc")?.is_truthy()?
                    && (les.getattr("raw")?.len()? == 3
                        || les.getattr("raw")?.len()? == 4)
                    && les
                        .getattr("raw")?
                        .get_item(
                            py.get_type::<pyo3::types::PySlice>().call1((
                                py.None(),
                                1,
                                py.None(),
                            ))?,
                        )?
                        .eq(pyo3::types::PyBytes::new(py, b"\xc4"))?
                    && {
                        let b1 =
                            les.getattr("raw")?.get_item(1)?;
                        b1.eq(0x3D)?
                            || b1.eq(0x7D)?
                            || b1.eq(0xBD)?
                    }
                {
                    base = if les.getattr("raw")?.len()? == 4 {
                        builtins
                            .getattr("int")?
                            .getattr("from_bytes")?
                            .call1((
                                les.getattr("raw")?.get_item(
                                    py.get_type::<
                                        pyo3::types::PySlice,
                                    >()
                                    .call1((
                                        2,
                                        4,
                                        py.None(),
                                    ))?,
                                )?,
                                "little",
                            ))?
                    } else {
                        les.getattr("raw")?.get_item(2)?
                    };
                    explicit_pointer = true;
                }
            }
            if base.is_none() {
                base = folded_store_base(
                    py,
                    &uc,
                    end,
                    &seq_list.as_any(),
                    factor,
                )?;
            }
            if base.is_none() || factor.le(0)? {
                continue;
            }
            let entry = if explicit_pointer {
                ("pointer", py.None())
                    .into_pyobject(py)?
                    .into_any()
            } else {
                table_elem_kind(
                    py, &uc, counter, factor, &base, end,
                    &seq_list.as_any(), &helpers,
                )?
            };
            if entry.is_none() {
                continue;
            }
            let entry = if entry.eq(
                ("string", py.None())
                    .into_pyobject(py)?
                    .into_any(),
            )? {
                (
                    "string",
                    op.call_method1("sub", (factor, 1))?,
                )
                    .into_pyobject(py)?
                    .into_any()
            } else {
                entry
            };
            let key = (base.clone(), factor.clone())
                .into_pyobject(py)?
                .into_any();
            let elems = pyo3::types::PySet::empty(py)?;
            let bounds_list = pyo3::types::PyList::empty(py);
            let fresh = pyo3::types::PyDict::new(py);
            fresh.set_item("elems", &elems)?;
            fresh.set_item("bounds", &bounds_list)?;
            fresh.set_item("full", false)?;
            let cell =
                raw.call_method("setdefault", (&key, &fresh), None)?;
            cell.get_item("elems")?.call_method1("add", (&entry,))?;
            if !(builtins
                .call_method1(
                    "isinstance",
                    (scope, py.get_type::<pyo3::types::PyTuple>()),
                )?
                .is_truthy()?
                && scope.is_truthy()?
                && scope.get_item(0)?.eq("pre")?)
            {
                cell.set_item(
                    "full",
                    pyo3::types::PyBool::new(py, true),
                )?;
            }
            let bound = uc.getattr("_loop_bound_after")?.call1((
                &seq_list,
                end,
                counter,
                scope,
            ))?;
            let bound = if bound.is_none()
                && op
                    .call_method1(
                        "contains",
                        (&both[1], counter),
                    )?
                    .is_truthy()?
            {
                both[1].get_item(counter)?
            } else {
                bound
            };
            if !bound.is_none()
                && !op
                    .call_method1(
                        "contains",
                        (
                            &clustered,
                            (counter.clone(), factor.clone())
                                .into_pyobject(py)?,
                        ),
                    )?
                    .is_truthy()?
            {
                cell.get_item("bounds")?.call_method1(
                    "append",
                    (&bound,),
                )?;
            }
        }
    }
    let mut spans: Vec<Bound<'_, PyAny>> = Vec::new();
    for item in raw.call_method0("items")?.try_iter()? {
        let pair = unpack_n(&item?, 2)?;
        let key = unpack_n(&pair[0], 2)?;
        if pair[1].get_item("bounds")?.is_truthy()?
            && pair[1]
                .get_item("elems")?
                .len()? == 1
            && pair[1].get_item("full")?.is_truthy()?
        {
            spans.push(
                (
                    key[0].clone(),
                    op.call_method1(
                        "add",
                        (
                            &key[0],
                            op.call_method1(
                                "mul",
                                (
                                    op.call_method1(
                                        "add",
                                        (
                                            builtins.call_method1(
                                                "max",
                                                (
                                                    pair[1].get_item(
                                                        "bounds",
                                                    )?,
                                                ),
                                            )?,
                                            1,
                                        ),
                                    )?,
                                    &key[1],
                                ),
                            )?,
                        ),
                    )?,
                )
                    .into_pyobject(py)?
                    .into_any(),
            );
        }
    }
    let spans_list = pyo3::types::PyList::new(py, spans)?;
    let spans: Vec<Bound<'_, PyAny>> = builtins
        .call_method1("sorted", (&spans_list,))?
        .try_iter()?
        .collect::<PyResult<_>>()?;
    let mut accepted: Vec<Bound<'_, PyAny>> = spans.clone();
    let key_fn = pyo3::types::PyCFunction::new_closure(
        py,
        None,
        None,
        |args: &Bound<'_, pyo3::types::PyTuple>,
         _kwargs: Option<&Bound<'_, pyo3::types::PyDict>>|
         -> PyResult<Py<PyAny>> {
            Ok(args.get_item(0)?.get_item(0)?.unbind())
        },
    )?;
    let key_kwargs = pyo3::types::PyDict::new(py);
    key_kwargs.set_item("key", key_fn)?;
    let layouts = PyDict::new(py);
    for key in builtins
        .call_method("sorted", (&raw,), Some(&key_kwargs))?
        .try_iter()?
    {
        let key = key?;
        let pair = unpack_n(&key, 2)?;
        let cell = raw.as_any().get_item(&key)?;
        if !cell.get_item("bounds")?.is_truthy()?
            || cell.get_item("elems")?.len()? != 1
        {
            continue;
        }
        let count = op.call_method1(
            "add",
            (
                builtins.call_method1(
                    "max",
                    (cell.get_item("bounds")?,),
                )?,
                1,
            ),
        )?;
        let kind: Bound<'_, PyAny>;
        let capacity: Bound<'_, PyAny>;
        {
            let mut first: Option<Bound<'_, PyAny>> = None;
            for e in cell.get_item("elems")?.try_iter()? {
                first = Some(e?);
                break;
            }
            let first = match first {
                Some(f) => f,
                None => {
                    return Err(
                        pyo3::exceptions::PyStopIteration::new_err(
                            (),
                        ),
                    );
                }
            };
            let ek = unpack_n(&first, 2)?;
            kind = ek[0].clone();
            capacity = ek[1].clone();
        }
        let extent =
            op.call_method1("mul", (&count, &pair[1]))?;
        let pool = if cell.get_item("full")?.is_truthy()? {
            spans.clone()
        } else {
            accepted.clone()
        };
        if kind.ne("pointer")? {
            let mut clash = false;
            for span in &pool {
                let ends = unpack_n(span, 2)?;
                if ends[0].lt(&op.call_method1(
                    "add",
                    (&pair[0], &extent),
                )?)?
                    && pair[0].lt(&ends[1])?
                    && (ends[0].clone(), ends[1].clone())
                        .into_pyobject(py)?
                        .into_any()
                        .ne((pair[0].clone(), op.call_method1(
                            "add",
                            (&pair[0], &extent),
                        )?)
                        .into_pyobject(py)?
                        .into_any())?
                {
                    clash = true;
                    break;
                }
            }
            if clash {
                continue;
            }
        }
        if !cell.get_item("full")?.is_truthy()? {
            accepted.push(
                (
                    pair[0].clone(),
                    op.call_method1(
                        "add",
                        (&pair[0], &extent),
                    )?,
                )
                    .into_pyobject(py)?
                    .into_any(),
            );
        }
        layouts.set_item(
            &pair[0],
            (
                count,
                pair[1].clone(),
                kind,
                capacity,
            )
                .into_pyobject(py)?,
        )?;
    }
    Ok(layouts.into_any().unbind())
}

/// The `sweep_record_tables` field-anchor probe.
#[allow(clippy::too_many_arguments)]
fn record_anchors<'py>(
    py: Python<'py>,
    uc: &Bound<'py, PyAny>,
    op: &Bound<'py, PyAny>,
    builtins: &Bound<'py, PyAny>,
    re_mod: &Bound<'py, PyAny>,
    counter: &Bound<'py, PyAny>,
    factor: &Bound<'py, PyAny>,
    base: &Bound<'py, PyAny>,
    end: &Bound<'py, PyAny>,
    body: &Bound<'py, PyAny>,
    helpers: &Bound<'py, PyAny>,
) -> PyResult<Vec<(Bound<'py, PyAny>, Bound<'py, PyAny>, Bound<'py, PyAny>)>> {
    use pyo3::types::PyBytes;
    let _ = counter;
    let mut hits: Vec<(Bound<'py, PyAny>, Bound<'py, PyAny>, Bound<'py, PyAny>)> =
        Vec::new();
    let none = || py.None().into_bound(py).into_any();
    let slice_t = py.get_type::<pyo3::types::PySlice>();
    let tail: Vec<Bound<'py, PyAny>> = body
        .get_item(slice_t.call1((
            end,
            op.call_method1("add", (end, 6))?,
            py.None(),
        ))?,)?
        .try_iter()?
        .collect::<PyResult<_>>()?;
    if !base.is_none() {
        if tail.len() >= 5
            && tail[0].getattr("raw")?.eq(PyBytes::new(py, b"\x1e"))?
            && tail[1].getattr("raw")?.eq(PyBytes::new(py, b"\x57"))?
        {
            let (mov, push, call) =
                (&tail[2], &tail[3], &tail[4]);
            if mov
                .getattr("raw")?
                .get_item(slice_t.call1((
                    py.None(),
                    1,
                    py.None(),
                ))?,)?
                .eq(PyBytes::new(py, b"\xb8"))?
                && mov.getattr("raw")?.len()? == 3
                && !mov.getattr("reloc")?.is_truthy()?
                && push.getattr("raw")?.eq(PyBytes::new(py, b"\x50"))?
                && !push.getattr("reloc")?.is_truthy()?
                && call.getattr("id")?.eq(uc.getattr("X86_INS_LCALL")?)?
                && !call.getattr("far_call")?.is_none()
            {
                let shape = helpers.call_method1(
                    "get",
                    (call.getattr("far_call")?.get_item(1)?,),
                )?;
                if !shape.is_none()
                    && shape.getattr("name")?.eq("str_insert")?
                {
                    let capacity = builtins
                        .getattr("int")?
                        .getattr("from_bytes")?
                        .call1((
                            mov.getattr("raw")?.get_item(slice_t.call1((
                                1,
                                3,
                                py.None(),
                            ))?,)?,
                            "little",
                        ))?;
                    hits.push((
                        base.clone(),
                        "string".into_pyobject(py)?.into_any(),
                        capacity,
                    ));
                }
            } else if mov.getattr("raw")?.eq(PyBytes::new(py, b"\x31\xc0"))?
                && push.getattr("raw")?.eq(PyBytes::new(py, b"\x50"))?
                && !push.getattr("reloc")?.is_truthy()?
                && call.getattr("id")?.eq(uc.getattr("X86_INS_LCALL")?)?
                && !call.getattr("far_call")?.is_none()
            {
                let shape = helpers.call_method1(
                    "get",
                    (call.getattr("far_call")?.get_item(1)?,),
                )?;
                if !shape.is_none()
                    && shape.getattr("name")?.eq("text_write_str")?
                {
                    hits.push((
                        base.clone(),
                        "string".into_pyobject(py)?.into_any(),
                        op.call_method1("sub", (factor, 1))?,
                    ));
                }
            } else {
                let wide: Vec<Bound<'py, PyAny>> = body
                    .get_item(slice_t.call1((
                        end,
                        op.call_method1("add", (end, 8))?,
                        py.None(),
                    ))?,)?
                    .try_iter()?
                    .collect::<PyResult<_>>()?;
                let rest = if wide.len() > 2 {
                    wide[2..].to_vec()
                } else {
                    Vec::new()
                };
                if rest.len() >= 6
                    && rest[0].getattr("id")?.eq(uc.getattr("X86_INS_LEA")?)?
                    && !rest[0].getattr("reloc")?.is_truthy()?
                    && rest[1].getattr("raw")?.eq(PyBytes::new(py, b"\x16"))?
                    && !rest[1].getattr("reloc")?.is_truthy()?
                    && rest[2].getattr("raw")?.eq(PyBytes::new(py, b"\x57"))?
                    && !rest[2].getattr("reloc")?.is_truthy()?
                    && rest[3]
                        .getattr("raw")?
                        .get_item(slice_t.call1((
                            py.None(),
                            1,
                            py.None(),
                        ))?,)?
                        .eq(PyBytes::new(py, b"\xb8"))?
                    && rest[3].getattr("raw")?.len()? == 3
                    && !rest[3].getattr("reloc")?.is_truthy()?
                    && rest[4].getattr("raw")?.eq(PyBytes::new(py, b"\x50"))?
                    && !rest[4].getattr("reloc")?.is_truthy()?
                    && rest[5].getattr("id")?.eq(uc.getattr("X86_INS_LCALL")?)?
                    && !rest[5].getattr("far_call")?.is_none()
                {
                    let shape = helpers.call_method1(
                        "get",
                        (rest[5].getattr("far_call")?.get_item(1)?,),
                    )?;
                    if !shape.is_none()
                        && shape.getattr("name")?.eq("str_insert")?
                    {
                        hits.push((
                            base.clone(),
                            "string".into_pyobject(py)?.into_any(),
                            none(),
                        ));
                    }
                }
            }
        }
        return Ok(hits);
    }
    let tail_list = pyo3::types::PyList::new(py, tail.clone())?;
    for (pos, ins) in tail.iter().enumerate() {
        if ins.getattr("reloc")?.is_truthy()? {
            continue;
        }
        if uc
            .getattr("_reassigns_index")?
            .call1((ins,))?
            .is_truthy()?
        {
            break;
        }
        let found = re_mod.call_method1(
            "search",
            (
                r"\[(di|si) \+ (0x[0-9a-f]+)\]",
                ins.getattr("text")?,
            ),
        )?;
        if found.is_none() {
            continue;
        }
        let disp = builtins.getattr("int")?.call1((
            found.call_method1("group", (2,))?,
            16,
        ))?;
        let text = ins.getattr("text")?;
        if op
            .call_method1("contains", (&text, "byte ptr"),)?
            .is_truthy()?
        {
            hits.push((
                disp,
                "byte".into_pyobject(py)?.into_any(),
                none(),
            ));
        } else if op
            .call_method1("contains", (&text, "word ptr"),)?
            .is_truthy()?
        {
            let kind = uc
                .getattr("_word_anchor_kind")?
                .call1((&tail_list, pos))?;
            hits.push((disp, kind, none()));
        } else if ins.getattr("id")?.eq(uc.getattr("X86_INS_LES")?)? {
            hits.push((
                disp,
                "pointer".into_pyobject(py)?.into_any(),
                none(),
            ));
        }
    }
    Ok(hits)
}

/// The `sweep_record_tables` folded-row resolver.
fn record_folded_table<'py>(
    py: Python<'py>,
    op: &Bound<'py, PyAny>,
    tables: &Bound<'py, PyAny>,
    actual: &Bound<'py, PyAny>,
    off: &Bound<'py, PyAny>,
    factor: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let base = op.call_method1(
        "sub",
        (
            op.call_method1("add", (actual, off))?,
            factor,
        ),
    )?;
    let layout = tables.call_method1("get", (&base,))?;
    if layout.is_none()
        || layout.get_item(1)?.ne(factor)?
        || layout.get_item(2)?.ne("string")?
    {
        return Ok(py.None().into_bound(py).into_any());
    }
    Ok(base)
}

/// The `sweep_record_tables` displacement grouper.
fn record_groups<'py>(
    op: &Bound<'py, PyAny>,
    builtins: &Bound<'py, PyAny>,
    by_factor: &Bound<'py, PyAny>,
    factor: &Bound<'py, PyAny>,
) -> PyResult<Vec<Vec<Bound<'py, PyAny>>>> {
    let mut out: Vec<Vec<Bound<'py, PyAny>>> = Vec::new();
    let ordered: Vec<Bound<'py, PyAny>> = builtins
        .call_method1(
            "sorted",
            (builtins
                .call_method1("set", (by_factor.get_item(factor)?,))?,),
        )?
        .try_iter()?
        .collect::<PyResult<_>>()?;
    for disp in ordered {
        if !out.is_empty()
            && op
                .call_method1(
                    "sub",
                    (&disp, &out[out.len() - 1][0]),
                )?
                .lt(factor)?
        {
            let last = out.len() - 1;
            out[last].push(disp);
        } else {
            out.push(vec![disp]);
        }
    }
    Ok(out)
}


/// The `sweep_record_tables` field tiler.
#[allow(clippy::too_many_arguments)]
fn record_tile<'py>(
    py: Python<'py>,
    op: &Bound<'py, PyAny>,
    builtins: &Bound<'py, PyAny>,
    cells: &[(Bound<'py, PyAny>, Bound<'py, PyAny>)],
    base: &Bound<'py, PyAny>,
    factor: &Bound<'py, PyAny>,
    direct_bytes: &Bound<'py, PyAny>,
    direct_words: &Bound<'py, PyAny>,
    direct_strings: &Bound<'py, PyAny>,
    actual: &Bound<'py, PyAny>,
    shifted: bool,
    need_direct: bool,
) -> PyResult<Option<Vec<(Bound<'py, PyAny>, Bound<'py, PyAny>, Bound<'py, PyAny>)>>> {
    let mut offsets: Vec<(Bound<'py, PyAny>, Bound<'py, PyAny>, Bound<'py, PyAny>)> =
        Vec::new();
    let mut direct_hits: i64 = 0;
    for (anchor, cell) in cells {
        let off = op.call_method1("sub", (anchor, base))?;
        let mut elems: Vec<(Bound<'py, PyAny>, Bound<'py, PyAny>)> = Vec::new();
        for e in cell.get_item("elems")?.try_iter()? {
            let pair = unpack_n(&e?, 2)?;
            elems.push((pair[0].clone(), pair[1].clone()));
        }
        if shifted {
            let mut has_string = false;
            for (kind, _) in &elems {
                if kind.eq("string")? {
                    has_string = true;
                    break;
                }
            }
            if has_string {
                let mut kept = Vec::new();
                for (kind, cap) in elems {
                    if kind.eq("string")? {
                        kept.push((kind, cap));
                    }
                }
                elems = kept;
            }
        }
        let mut neutral = true;
        for (kind, cap) in &elems {
            if !cap.is_none() {
                neutral = false;
                break;
            }
            if kind.ne("word")? && kind.ne("integer")? && kind.ne("uword")? {
                neutral = false;
                break;
            }
        }
        if neutral {
            let mut has_integer = false;
            let mut has_uword = false;
            for (kind, _) in &elems {
                if kind.eq("integer")? {
                    has_integer = true;
                }
                if kind.eq("uword")? {
                    has_uword = true;
                }
            }
            let vote = if has_integer && !has_uword {
                "integer"
            } else {
                "word"
            };
            elems = vec![(
                vote.into_pyobject(py)?.into_any(),
                py.None().into_bound(py).into_any(),
            )];
        }
        if elems.len() != 1 {
            let minus_one = op.call_method1("sub", (factor, 1))?;
            let mut strcaps: Vec<Bound<'py, PyAny>> = Vec::new();
            for (kind, cap) in &elems {
                if kind.eq("string")? && !cap.is_none() {
                    strcaps.push(cap.clone());
                }
            }
            let mut has_default = false;
            for cap in &strcaps {
                if cap.eq(&minus_one)? {
                    has_default = true;
                    break;
                }
            }
            let mut sibling_cap = false;
            if !strcaps.is_empty() && has_default && strcaps.len() == 1 {
                for (anchor2, cell2) in cells {
                    if anchor2.eq(anchor)? {
                        continue;
                    }
                    for e in cell2.get_item("elems")?.try_iter()? {
                        let pair = unpack_n(&e?, 2)?;
                        if pair[0].eq("string")? && !pair[1].is_none() {
                            sibling_cap = true;
                            break;
                        }
                    }
                    if sibling_cap {
                        break;
                    }
                }
            }
            // NOTE: `_py` discards the factor-1
            // default when another measured cap sits
            // in this cell or a sibling anchor.
            let drop_default = !strcaps.is_empty()
                && has_default
                && (strcaps.len() > 1 || sibling_cap);
            if drop_default {
                let mut kept = Vec::new();
                for cap in strcaps {
                    if cap.ne(&minus_one)? {
                        kept.push(cap);
                    }
                }
                strcaps = kept;
            }
            let mut capped_kinds_ok = true;
            for (kind, cap) in &elems {
                if cap.is_none() {
                    continue;
                }
                if kind.ne("string")? && kind.ne("byte")? {
                    capped_kinds_ok = false;
                    break;
                }
            }
            // NOTE: strcaps holds distinct caps (it
            // came from a set); len 1 resolves.
            let mut distinct: Vec<Bound<'py, PyAny>> = Vec::new();
            for cap in &strcaps {
                let mut seen = false;
                for prev in &distinct {
                    if cap.eq(prev)? {
                        seen = true;
                        break;
                    }
                }
                if !seen {
                    distinct.push(cap.clone());
                }
            }
            let mut all_string = true;
            for (kind, _) in &elems {
                if kind.ne("string")? {
                    all_string = false;
                    break;
                }
            }
            if capped_kinds_ok && distinct.len() == 1 {
                elems = vec![(
                    "string".into_pyobject(py)?.into_any(),
                    distinct[0].clone(),
                )];
            } else if all_string && distinct.len() == 1 {
                elems = vec![(
                    "string".into_pyobject(py)?.into_any(),
                    distinct[0].clone(),
                )];
            } else {
                return Ok(None);
            }
        }
        let (kind, mut capacity) =
            (elems[0].0.clone(), elems[0].1.clone());
        let addr = op.call_method1("add", (actual, &off))?;
        if kind.eq("byte")? {
            if shifted
                && op
                    .call_method1("contains", (direct_bytes, &addr),)?
                    .is_truthy()?
            {
                direct_hits += 1;
            }
        } else if kind.eq("word")? || kind.eq("integer")? {
            if shifted
                && op
                    .call_method1("contains", (direct_words, &addr),)?
                    .is_truthy()?
            {
                direct_hits += 1;
            }
        } else if kind.eq("pointer")? {
            if shifted
                && op
                    .call_method1("contains", (direct_words, &addr),)?
                    .is_truthy()?
            {
                direct_hits += 1;
            }
        } else if kind.eq("string")? {
            if shifted {
                if op
                    .call_method1("contains", (direct_strings, &addr),)?
                    .is_truthy()?
                {
                    capacity = direct_strings.get_item(&addr)?;
                    direct_hits += 1;
                } else if capacity.eq(&op.call_method1(
                    "sub",
                    (factor, 1),
                )?)? {
                    return Ok(None);
                }
            }
            if capacity.is_none() && !shifted {
                let mut later = Vec::new();
                for (anchor2, _) in cells {
                    let rel =
                        op.call_method1("sub", (anchor2, base))?;
                    if rel.gt(&off)? {
                        later.push(rel);
                    }
                }
                if later.is_empty() {
                    return Ok(None);
                }
                let later_list = pyo3::types::PyList::new(py, later)?;
                capacity = op.call_method1(
                    "sub",
                    (
                        op.call_method1(
                            "sub",
                            (
                                builtins
                                    .call_method1("min", (&later_list,))?,
                                &off,
                            ),
                        )?,
                        1,
                    ),
                )?;
                if capacity.is_none() || capacity.lt(0)? {
                    return Ok(None);
                }
            }
            if capacity.is_none() {
                return Ok(None);
            }
        } else {
            return Ok(None);
        }
        offsets.push((off, kind, capacity));
    }
    let mut listed: Vec<Bound<'py, PyAny>> = Vec::new();
    for (off, kind, cap) in &offsets {
        listed.push(
            (off.clone(), kind.clone(), cap.clone())
                .into_pyobject(py)?
                .into_any(),
        );
    }
    // NOTE: `_py` sorts field triples in place;
    // tuple order decides ties deterministically.
    let ordered = pyo3::types::PyList::new(py, listed)?;
    ordered.call_method0("sort")?;
    let triples: Vec<Bound<'py, PyAny>> =
        ordered.try_iter()?.collect::<PyResult<_>>()?;
    if triples.is_empty() || triples[0].get_item(0)?.ne(0)? {
        return Ok(None);
    }
    let mut cursor = 0i64.into_pyobject(py)?.into_any();
    let mut sized: Vec<(Bound<'py, PyAny>, Bound<'py, PyAny>, Bound<'py, PyAny>)> =
        Vec::new();
    for triple in &triples {
        let parts = unpack_n(triple, 3)?;
        let (off, kind, capacity) =
            (parts[0].clone(), parts[1].clone(), parts[2].clone());
        if off.ne(&cursor)? {
            return Ok(None);
        }
        if kind.eq("byte")? {
            cursor = op.call_method1("add", (&cursor, 1))?;
        } else if kind.eq("word")? || kind.eq("integer")? {
            cursor = op.call_method1("add", (&cursor, 2))?;
        } else if kind.eq("pointer")? {
            cursor = op.call_method1("add", (&cursor, 4))?;
        } else if kind.eq("string")? && !capacity.is_none() {
            cursor = op.call_method1(
                "add",
                (
                    &cursor,
                    op.call_method1("add", (&capacity, 1))?,
                ),
            )?;
        } else {
            return Ok(None);
        }
        sized.push((off, kind, capacity));
    }
    if cursor.ne(factor)? {
        return Ok(None);
    }
    if shifted && need_direct && direct_hits == 0 {
        return Ok(None);
    }
    Ok(Some(sized))
}

/// `unit_reconstruct.sweep_record_tables` twin.
///
/// Record-table layouts from clustered index uses
/// (unanimous tiled fields; folded 1-based arrays
/// shift to confirmed bases).
#[pyfunction]
#[pyo3(signature = (data, paragraphs, main_insns, tables, pre_entry = None, pre_relocs = None))]
fn sweep_record_tables(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    paragraphs: &Bound<'_, PyAny>,
    main_insns: &Bound<'_, PyAny>,
    tables: &Bound<'_, PyAny>,
    pre_entry: Option<&Bound<'_, PyAny>>,
    pre_relocs: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let rc = py.import("tpdecomp.reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let re_mod = py.import("re")?;
    let slice_t = py.get_type::<pyo3::types::PySlice>();
    let entry: Bound<'_, PyAny> = match pre_entry {
        Some(e) => e.clone(),
        None => pyo3::types::PyBytes::new(py, b"").into_any(),
    };
    let relocs_arg: Bound<'_, PyAny> = match pre_relocs {
        Some(r) => r.clone(),
        None => pyo3::types::PyFrozenSet::empty(py)?.into_any(),
    };
    let (mz, art, system_seg, bounds) =
        sweep_scaffold(py, &uc, &rc, data)?;
    if art.getattr("version")?.ne("7.0")? || system_seg.is_none() {
        return Ok(PyDict::new(py).into_any().unbind());
    }
    if !op
        .call_method1("contains", (&bounds, &system_seg,))?
        .is_truthy()?
    {
        return Ok(PyDict::new(py).into_any().unbind());
    }
    let helpers =
        sweep_helpers(py, &uc, &mz, &system_seg, &bounds)?;
    let scoped_counts =
        uc.getattr("_table_scopes_counts")?.call1((
            data,
            paragraphs,
            main_insns,
            &entry,
            &relocs_arg,
        ))?;
    let both = unpack_n(&scoped_counts, 2)?;
    let (scoped, counts) = (&both[0], &both[1]);
    let fields = PyDict::new(py);
    for item in scoped.try_iter()? {
        let pair = unpack_n(&item?, 2)?;
        let (scope, body) = (&pair[0], &pair[1]);
        for cell in uc
            .getattr("sweep_table_uses")?
            .call1((body, scope,))?
            .try_iter()?
        {
            let quad = unpack_n(&cell?, 4)?;
            let (counter, factor, base, end) =
                (&quad[0], &quad[1], &quad[2], &quad[3]);
            if factor.le(0)? {
                continue;
            }
            for (disp, kind, capacity) in record_anchors(
                py, &uc, &op, &builtins, &re_mod, counter, factor, base,
                end, body, &helpers,
            )? {
                let key = (factor.clone(), disp)
                    .into_pyobject(py)?
                    .into_any();
                let elems = pyo3::types::PySet::empty(py)?;
                let bounds_list = pyo3::types::PyList::empty(py);
                let immediate = pyo3::types::PyList::empty(py);
                let fresh = pyo3::types::PyDict::new(py);
                fresh.set_item("elems", &elems)?;
                fresh.set_item("bounds", &bounds_list)?;
                fresh.set_item("immediate", &immediate)?;
                let cell = fields.call_method(
                    "setdefault",
                    (&key, &fresh),
                    None,
                )?;
                cell.get_item("elems")?.call_method1(
                    "add",
                    ((kind, capacity).into_pyobject(py)?,),
                )?;
                let bound = uc.getattr("_loop_bound_after")?.call1((
                    body, end, counter, scope,
                ))?;
                if !bound.is_none() {
                    cell.get_item("immediate")?.call_method1(
                        "append",
                        (
                            (counter.clone(), bound)
                                .into_pyobject(py)?,
                        ),
                    )?;
                } else if op
                    .call_method1("contains", (counts, counter),)?
                    .is_truthy()?
                {
                    cell.get_item("bounds")?.call_method1(
                        "append",
                        (
                            (
                                counter.clone(),
                                counts.get_item(counter)?,
                            )
                                .into_pyobject(py)?,
                        ),
                    )?;
                }
            }
        }
    }
    let direct_bytes = pyo3::types::PySet::empty(py)?;
    let direct_words = pyo3::types::PySet::empty(py)?;
    let direct_strings = PyDict::new(py);
    for item in scoped.try_iter()? {
        let pair = unpack_n(&item?, 2)?;
        let (scope, body) = (&pair[0], &pair[1]);
        if builtins
            .call_method1(
                "isinstance",
                (scope, py.get_type::<pyo3::types::PyTuple>()),
            )?
            .is_truthy()?
            && scope
                .get_item(slice_t.call1((
                    py.None(),
                    1,
                    py.None(),
                ))?,)?
                .eq(("pre",).into_pyobject(py)?)?
        {
            continue;
        }
        let seq: Vec<Bound<'_, PyAny>> = body
            .try_iter()?
            .collect::<PyResult<_>>()?;
        for (pos, ins) in seq.iter().enumerate() {
            if ins.getattr("reloc")?.is_truthy()? {
                continue;
            }
            let found = re_mod.call_method1(
                "search",
                (
                    r"\[(0x[0-9a-f]+)\]",
                    ins.getattr("text")?,
                ),
            )?;
            if !found.is_none() {
                let addr = builtins.getattr("int")?.call1((
                    found.call_method1("group", (1,))?,
                    16,
                ))?;
                let text = ins.getattr("text")?;
                if op
                    .call_method1("contains", (&text, "byte ptr"),)?
                    .is_truthy()?
                {
                    direct_bytes.add(addr)?;
                } else if op
                    .call_method1("contains", (&text, "word ptr"),)?
                    .is_truthy()?
                {
                    direct_words.add(addr)?;
                }
            }
            if pos + 5 < seq.len() {
                let window = body.get_item(slice_t.call1((
                    pos,
                    pos + 6,
                    py.None(),
                ))?,)?;
                let six = unpack_n(&window, 6)?;
                let (mov, push_ds, push_di, size, push_size, call) =
                    (
                        &six[0], &six[1], &six[2], &six[3], &six[4],
                        &six[5],
                    );
                if mov
                    .getattr("raw")?
                    .get_item(slice_t.call1((
                        py.None(),
                        1,
                        py.None(),
                    ))?,)?
                    .eq(pyo3::types::PyBytes::new(py, b"\xbf"))?
                    && mov.getattr("raw")?.len()? == 3
                    && !mov.getattr("reloc")?.is_truthy()?
                    && push_ds
                        .getattr("raw")?
                        .eq(pyo3::types::PyBytes::new(py, b"\x1e"))?
                    && push_di
                        .getattr("raw")?
                        .eq(pyo3::types::PyBytes::new(py, b"\x57"))?
                    && size
                        .getattr("raw")?
                        .get_item(slice_t.call1((
                            py.None(),
                            1,
                            py.None(),
                        ))?,)?
                        .eq(pyo3::types::PyBytes::new(py, b"\xb8"))?
                    && size.getattr("raw")?.len()? == 3
                    && !size.getattr("reloc")?.is_truthy()?
                    && push_size
                        .getattr("raw")?
                        .eq(pyo3::types::PyBytes::new(py, b"\x50"))?
                    && call
                        .getattr("id")?
                        .eq(uc.getattr("X86_INS_LCALL")?)?
                    && !call.getattr("far_call")?.is_none()
                {
                    let shape = helpers.call_method1(
                        "get",
                        (call.getattr("far_call")?.get_item(1)?,),
                    )?;
                    if !shape.is_none()
                        && shape.getattr("name")?.eq("str_insert")?
                    {
                        direct_strings.set_item(
                            builtins
                                .getattr("int")?
                                .getattr("from_bytes")?
                                .call1((
                                    mov.getattr("raw")?.get_item(
                                        slice_t.call1((
                                            1,
                                            3,
                                            py.None(),
                                        ))?,
                                    )?,
                                    "little",
                                ))?,
                            builtins
                                .getattr("int")?
                                .getattr("from_bytes")?
                                .call1((
                                    size.getattr("raw")?.get_item(
                                        slice_t.call1((
                                            1,
                                            3,
                                            py.None(),
                                        ))?,
                                    )?,
                                    "little",
                                ))?,
                        )?;
                    }
                }
            }
        }
    }
    let mut spans0: Vec<Bound<'_, PyAny>> = Vec::new();
    for item in tables.call_method0("items")?.try_iter()? {
        let pair = unpack_n(&item?, 2)?;
        let spec = unpack_n(&pair[1], 4)?;
        spans0.push(
            (
                pair[0].clone(),
                op.call_method1(
                    "add",
                    (
                        &pair[0],
                        op.call_method1(
                            "mul",
                            (&spec[0], &spec[1]),
                        )?,
                    ),
                )?,
            )
                .into_pyobject(py)?
                .into_any(),
        );
    }
    let other_list = pyo3::types::PyList::new(py, spans0)?;
    let other: Vec<Bound<'_, PyAny>> = builtins
        .call_method1("sorted", (&other_list,))?
        .try_iter()?
        .collect::<PyResult<_>>()?;
    let layouts = PyDict::new(py);
    let by_factor = PyDict::new(py);
    for key in fields.call_method0("keys")?.try_iter()? {
        let key = key?;
        let pair = unpack_n(&key, 2)?;
        by_factor
            .call_method(
                "setdefault",
                (&pair[0], pyo3::types::PyList::empty(py)),
                None,
            )?
            .call_method1("append", (&pair[1],))?;
    }
    for factor in builtins
        .call_method1("sorted", (&by_factor,))?
        .try_iter()?
    {
        let factor = factor?;
        for group in
            record_groups(&op, &builtins, &by_factor, &factor)?
        {
            if group.len() != 1 {
                continue;
            }
            let disp = &group[0];
            let cell = fields.as_any().get_item(
                (factor.clone(), disp.clone()).into_pyobject(py)?,
            )?;
            let minus_one = op.call_method1("sub", (&factor, 1))?;
            let have: Vec<Bound<'_, PyAny>> = cell
                .get_item("elems")?
                .try_iter()?
                .collect::<PyResult<_>>()?;
            let want = (
                "string".into_pyobject(py)?.into_any(),
                minus_one,
            )
                .into_pyobject(py)?
                .into_any();
            let have_set = pyo3::types::PySet::new(py, &have)?;
            let want_set = pyo3::types::PySet::new(py, &[want])?;
            if have_set.ne(&want_set)?
                || !uc
                    .getattr("_cell_bounds")?
                    .call1((&cell,))?
                    .is_truthy()?
            {
                continue;
            }
            let actual = op.call_method1("add", (disp, &factor))?;
            let minus_one = op.call_method1("sub", (&factor, 1))?;
            if direct_strings
                .call_method1("get", (&actual,))?
                .ne(&minus_one)?
            {
                continue;
            }
            let table = tables.call_method1("get", (disp,))?;
            if table.is_none()
                || table.get_item(1)?.ne(&factor)?
                || table.get_item(2)?.ne("string")?
            {
                continue;
            }
            let count = builtins.call_method1(
                "max",
                (uc.getattr("_cell_bounds")?.call1((&cell,))?,),
            )?;
            if count.le(0)? {
                continue;
            }
            let own = (
                disp.clone(),
                op.call_method1(
                    "add",
                    (
                        disp,
                        op.call_method1(
                            "mul",
                            (table.get_item(0)?, &factor),
                        )?,
                    ),
                )?,
            )
                .into_pyobject(py)?
                .into_any();
            let extent = op.call_method1("mul", (&count, &factor))?;
            let mut clash = false;
            for span in &other {
                let ends = unpack_n(span, 2)?;
                if ends[0].lt(&op.call_method1(
                    "add",
                    (&actual, &extent),
                )?)?
                    && actual.lt(&ends[1])?
                    && span.ne(&own)?
                {
                    clash = true;
                    break;
                }
            }
            if clash {
                continue;
            }
            tables.call_method1("__delitem__", (disp,))?;
            layouts.set_item(
                &actual,
                uc.getattr("RecordLayout")?.call1((
                    &count,
                    &factor,
                    ((
                        0,
                        "string",
                        op.call_method1("sub", (&factor, 1))?,
                    )
                        .into_pyobject(py)?,),
                    1,
                ))?,
            )?;
        }
    }
    let mut other: Vec<Bound<'_, PyAny>> = Vec::new();
    for item in tables.call_method0("items")?.try_iter()? {
        let pair = unpack_n(&item?, 2)?;
        let spec = unpack_n(&pair[1], 4)?;
        other.push(
            (
                pair[0].clone(),
                op.call_method1(
                    "add",
                    (
                        &pair[0],
                        op.call_method1(
                            "mul",
                            (&spec[0], &spec[1]),
                        )?,
                    ),
                )?,
            )
                .into_pyobject(py)?
                .into_any(),
        );
    }
    let other_list = pyo3::types::PyList::new(py, other)?;
    let mut spans: Vec<Bound<'_, PyAny>> = builtins
        .call_method1("sorted", (&other_list,))?
        .try_iter()?
        .collect::<PyResult<_>>()?;
    for item in layouts.call_method0("items")?.try_iter()? {
        let pair = unpack_n(&item?, 2)?;
        spans.push(
            (
                pair[0].clone(),
                op.call_method1(
                    "add",
                    (
                        &pair[0],
                        op.call_method1(
                            "mul",
                            (
                                pair[1].get_item(0)?,
                                pair[1].get_item(1)?,
                            ),
                        )?,
                    ),
                )?,
            )
                .into_pyobject(py)?
                .into_any(),
        );
    }
    let rev_kwargs = PyDict::new(py);
    rev_kwargs.set_item("reverse", true)?;
    for factor in builtins
        .call_method("sorted", (&by_factor,), Some(&rev_kwargs))?
        .try_iter()?
    {
        let factor = factor?;
        let disps: Vec<Bound<'_, PyAny>> = builtins
            .call_method1(
                "sorted",
                (builtins.call_method1(
                    "set",
                    (by_factor.get_item(&factor)?,),
                )?,),
            )?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        let mut clusters: Vec<Vec<Bound<'_, PyAny>>> = Vec::new();
        let mut cluster: Vec<Bound<'_, PyAny>> = Vec::new();
        for disp in &disps {
            if !cluster.is_empty()
                && op
                    .call_method1("sub", (disp, &cluster[0]))?
                    .ge(&factor)?
            {
                if cluster.len() == 1 {
                    clusters.push(cluster.clone());
                }
                cluster = vec![disp.clone()];
            } else {
                cluster.push(disp.clone());
                if cluster.len() >= 2 {
                    clusters.push(cluster.clone());
                }
            }
        }
        if cluster.len() == 1 {
            clusters.push(cluster);
        }
        let mut listed: Vec<Bound<'_, PyAny>> = Vec::new();
        for group in &clusters {
            listed.push(pyo3::types::PyList::new(py, group.clone())?.into_any());
        }
        let cluster_list = pyo3::types::PyList::new(py, listed)?;
        let len_kwargs = PyDict::new(py);
        len_kwargs.set_item("key", builtins.getattr("len")?)?;
        len_kwargs.set_item("reverse", true)?;
        cluster_list.call_method(
            "sort",
            (),
            Some(&len_kwargs),
        )?;
        let clusters: Vec<Vec<Bound<'_, PyAny>>> = cluster_list
            .try_iter()?
            .map(|g| {
                g?.try_iter()?
                    .collect::<PyResult<Vec<Bound<'_, PyAny>>>>()
            })
            .collect::<PyResult<_>>()?;
        for cluster in &clusters {
            if cluster.len() == 1
                && !uc
                    .getattr("_cell_full_bounds")?
                    .call1((fields.as_any().get_item(
                        (
                            factor.clone(),
                            cluster[0].clone(),
                        )
                            .into_pyobject(py)?,
                    )?,))?
                    .is_truthy()?
            {
                continue;
            }
            let base = cluster[0].clone();
            let mut cells: Vec<(Bound<'_, PyAny>, Bound<'_, PyAny>)> =
                Vec::new();
            for anchor in cluster {
                cells.push((
                    anchor.clone(),
                    fields.as_any().get_item(
                        (
                            factor.clone(),
                            anchor.clone(),
                        )
                            .into_pyobject(py)?,
                    )?,
                ));
            }
            let mut missing = false;
            for (_, cell) in &cells {
                if !uc
                    .getattr("_cell_bounds")?
                    .call1((cell,))?
                    .is_truthy()?
                {
                    missing = true;
                    break;
                }
            }
            if missing {
                continue;
            }
            let mut bound_vals: Vec<Bound<'_, PyAny>> = Vec::new();
            for (_, cell) in &cells {
                for b in uc
                    .getattr("_cell_bounds")?
                    .call1((cell,))?
                    .try_iter()?
                {
                    bound_vals.push(b?);
                }
            }
            let bound_list = pyo3::types::PyList::new(py, bound_vals)?;
            let actual = op.call_method1("add", (&base, &factor))?;
            let count =
                builtins.call_method1("max", (&bound_list,))?;
            let shifted_sized = if count.gt(0)? {
                record_tile(
                    py,
                    &op,
                    &builtins,
                    &cells,
                    &base,
                    &factor,
                    direct_bytes.as_any(),
                    direct_words.as_any(),
                    direct_strings.as_any(),
                    &actual,
                    true,
                    true,
                )?
            } else {
                None
            };
            let mut shifted_sized = shifted_sized;
            if shifted_sized.is_none() && count.gt(0)? {
                let code_sound = record_tile(
                    py,
                    &op,
                    &builtins,
                    &cells,
                    &base,
                    &factor,
                    direct_bytes.as_any(),
                    direct_words.as_any(),
                    direct_strings.as_any(),
                    &base,
                    false,
                    true,
                )?
                .is_some();
                if code_sound {
                    let reach = op.call_method1(
                        "add",
                        (
                            &base,
                            op.call_method1(
                                "mul",
                                (
                                    op.call_method1(
                                        "add",
                                        (&count, 1),
                                    )?,
                                    &factor,
                                ),
                            )?,
                        ),
                    )?;
                    let mut blocked = false;
                    for span in &spans {
                        let ends = unpack_n(span, 2)?;
                        if ends[0].lt(&reach)? && base.lt(&ends[1])? {
                            blocked = true;
                            break;
                        }
                    }
                    if blocked {
                        shifted_sized = record_tile(
                            py,
                            &op,
                            &builtins,
                            &cells,
                            &base,
                            &factor,
                            direct_bytes.as_any(),
                            direct_words.as_any(),
                            direct_strings.as_any(),
                            &actual,
                            true,
                            false,
                        )?;
                    }
                }
            }
            if let Some(sized) = shifted_sized {
                let folded =
                    pyo3::types::PySet::empty(py)?;
                for (off, kind, _) in &sized {
                    if kind.eq("string")? {
                        folded.add(record_folded_table(
                            py, &op, tables, &actual, off, &factor,
                        )?)?;
                    }
                }
                folded.discard(py.None())?;
                let extent = op.call_method1("mul", (&count, &factor))?;
                let superseded = pyo3::types::PySet::empty(py)?;
                for fb in folded.try_iter()? {
                    let fb = fb?;
                    if fb.is_none() {
                        continue;
                    }
                    superseded.add(
                        (
                            fb.clone(),
                            op.call_method1(
                                "add",
                                (
                                    &fb,
                                    op.call_method1(
                                        "mul",
                                        (
                                            tables
                                                .get_item(&fb)?
                                                .get_item(0)?,
                                            &factor,
                                        ),
                                    )?,
                                ),
                            )?,
                        )
                            .into_pyobject(py)?,
                    )?;
                }
                let mut clash = false;
                for span in &spans {
                    let ends = unpack_n(span, 2)?;
                    if op
                        .call_method1(
                            "contains",
                            (&superseded, span),
                        )?
                        .is_truthy()?
                    {
                        continue;
                    }
                    if ends[0].lt(&op.call_method1(
                        "add",
                        (&actual, &extent),
                    )?)?
                        && actual.lt(&ends[1])?
                    {
                        clash = true;
                        break;
                    }
                }
                if !clash {
                    for fb in folded.try_iter()? {
                        tables.call_method1("__delitem__", (fb?,))?;
                    }
                    let mut kept: Vec<Bound<'_, PyAny>> = Vec::new();
                    for span in &spans {
                        if !op
                            .call_method1(
                                "contains",
                                (&superseded, span),
                            )?
                            .is_truthy()?
                        {
                            kept.push(span.clone());
                        }
                    }
                    spans = kept;
                    spans.push(
                        (
                            actual.clone(),
                            op.call_method1(
                                "add",
                                (&actual, &extent),
                            )?,
                        )
                            .into_pyobject(py)?
                            .into_any(),
                    );
                    let mut triples: Vec<Bound<'_, PyAny>> = Vec::new();
                    for (off, kind, cap) in &sized {
                        triples.push(
                            (
                                off.clone(),
                                kind.clone(),
                                cap.clone(),
                            )
                                .into_pyobject(py)?
                                .into_any(),
                        );
                    }
                    layouts.set_item(
                        &actual,
                        uc.getattr("RecordLayout")?.call1((
                            &count,
                            &factor,
                            pyo3::types::PyTuple::new(py, triples)?,
                            1,
                        ))?,
                    )?;
                    continue;
                }
            }
            if let Some(sized) = record_tile(
                py,
                &op,
                &builtins,
                &cells,
                &base,
                &factor,
                direct_bytes.as_any(),
                direct_words.as_any(),
                direct_strings.as_any(),
                &base,
                false,
                true,
            )? {
                let count = op.call_method1(
                    "add",
                    (
                        builtins
                            .call_method1("max", (&bound_list,))?,
                        1,
                    ),
                )?;
                let extent =
                    op.call_method1("mul", (&count, &factor))?;
                let mut clash = false;
                for span in &spans {
                    let ends = unpack_n(span, 2)?;
                    if ends[0].lt(&op.call_method1(
                        "add",
                        (&base, &extent),
                    )?)?
                        && base.lt(&ends[1])?
                    {
                        clash = true;
                        break;
                    }
                }
                if !clash {
                    spans.push(
                        (
                            base.clone(),
                            op.call_method1(
                                "add",
                                (&base, &extent),
                            )?,
                        )
                            .into_pyobject(py)?
                            .into_any(),
                    );
                    let mut triples: Vec<Bound<'_, PyAny>> = Vec::new();
                    for (off, kind, cap) in &sized {
                        triples.push(
                            (
                                off.clone(),
                                kind.clone(),
                                cap.clone(),
                            )
                                .into_pyobject(py)?
                                .into_any(),
                        );
                    }
                    layouts.set_item(
                        &base,
                        (
                            count,
                            factor.clone(),
                            pyo3::types::PyTuple::new(py, triples)?,
                        )
                            .into_pyobject(py)?,
                    )?;
                    continue;
                }
            }
            let actual = op.call_method1("add", (&base, &factor))?;
            let count = builtins.call_method1("max", (&bound_list,))?;
            if count.le(0)? {
                continue;
            }
            let sized = record_tile(
                py,
                &op,
                &builtins,
                &cells,
                &base,
                &factor,
                direct_bytes.as_any(),
                direct_words.as_any(),
                direct_strings.as_any(),
                &actual,
                true,
                true,
            )?;
            let sized = match sized {
                Some(s) => s,
                None => continue,
            };
            let folded = pyo3::types::PySet::empty(py)?;
            for (off, kind, _) in &sized {
                if kind.eq("string")? {
                    folded.add(record_folded_table(
                        py, &op, tables, &actual, off, &factor,
                    )?)?;
                }
            }
            folded.discard(py.None())?;
            let extent = op.call_method1("mul", (&count, &factor))?;
            let superseded = pyo3::types::PySet::empty(py)?;
            for fb in folded.try_iter()? {
                let fb = fb?;
                if fb.is_none() {
                    continue;
                }
                superseded.add(
                    (
                        fb.clone(),
                        op.call_method1(
                            "add",
                            (
                                &fb,
                                op.call_method1(
                                    "mul",
                                    (
                                        tables
                                            .get_item(&fb)?
                                            .get_item(0)?,
                                        &factor,
                                    ),
                                )?,
                            ),
                        )?,
                    )
                        .into_pyobject(py)?,
                )?;
            }
            let mut clash = false;
            for span in &spans {
                let ends = unpack_n(span, 2)?;
                if op
                    .call_method1("contains", (&superseded, span),)?
                    .is_truthy()?
                {
                    continue;
                }
                if ends[0].lt(&op.call_method1(
                    "add",
                    (&actual, &extent),
                )?)?
                    && actual.lt(&ends[1])?
                {
                    clash = true;
                    break;
                }
            }
            if clash {
                continue;
            }
            for fb in folded.try_iter()? {
                tables.call_method1("__delitem__", (fb?,))?;
            }
            let mut kept: Vec<Bound<'_, PyAny>> = Vec::new();
            for span in &spans {
                if !op
                    .call_method1("contains", (&superseded, span),)?
                    .is_truthy()?
                {
                    kept.push(span.clone());
                }
            }
            spans = kept;
            spans.push(
                (
                    actual.clone(),
                    op.call_method1("add", (&actual, &extent))?,
                )
                    .into_pyobject(py)?
                    .into_any(),
            );
            let mut triples: Vec<Bound<'_, PyAny>> = Vec::new();
            for (off, kind, cap) in &sized {
                triples.push(
                    (off.clone(), kind.clone(), cap.clone())
                        .into_pyobject(py)?
                        .into_any(),
                );
            }
            layouts.set_item(
                &actual,
                uc.getattr("RecordLayout")?.call1((
                    &count,
                    &factor,
                    pyo3::types::PyTuple::new(py, triples)?,
                    1,
                ))?,
            )?;
        }
    }
    Ok(layouts.into_any().unbind())
}

/// Near-call targets into located pre-entry starts.
fn scan_near_targets<'py>(
    py: Python<'py>,
    uc: &Bound<'py, PyAny>,
    starts: &Bound<'py, pyo3::types::PySet>,
    instructions: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, pyo3::types::PySet>> {
    use pyo3::types::PyBytes;
    let op = py.import("operator")?;
    let out = pyo3::types::PySet::empty(py)?;
    for item in instructions.try_iter()? {
        let ins = item?;
        if ins.getattr("id")?.eq(uc.getattr("X86_INS_CALL")?)?
            && !uc
                .getattr("_has_pfx")?
                .call1((
                    ins.getattr("raw")?,
                    PyBytes::new(py, b"\xf2"),
                ))?
                .is_truthy()?
            && ins
                .getattr("raw")?
                .get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        py.None(),
                        1,
                        py.None(),
                    ))?,
                )?
                .eq(PyBytes::new(py, b"\xE8"))?
            && !ins.getattr("reloc")?.is_truthy()?
            && op
                .call_method1(
                    "contains",
                    (starts, ins.getattr("branch_target")?),
                )?
                .is_truthy()?
        {
            out.add(ins.getattr("branch_target")?)?;
        }
    }
    Ok(out)
}

/// `unit_reconstruct.scan_pre_entry_spans` twin.
///
/// The unit statement backend over near
/// pre-entry procedures.
#[pyfunction]
#[pyo3(signature = (pre_entry, relocs, helpers, variables, arrays, system_seg, main_body, code_units = None, unit_entries = None, sigs = None, protected_literals = None, recovered = None, ifaces = None, string_caps = None, table_layouts = None, pointer_layouts = None, record_layouts = None, low_tables = None, low_unit = None, rtl_safe = None, span_cache = None))]
#[allow(clippy::too_many_arguments)]
fn scan_pre_entry_spans(
    py: Python<'_>,
    pre_entry: &Bound<'_, PyAny>,
    relocs: &Bound<'_, PyAny>,
    helpers: &Bound<'_, PyAny>,
    variables: &Bound<'_, PyAny>,
    arrays: &Bound<'_, PyAny>,
    system_seg: &Bound<'_, PyAny>,
    main_body: &Bound<'_, PyAny>,
    code_units: Option<&Bound<'_, PyAny>>,
    unit_entries: Option<&Bound<'_, PyAny>>,
    sigs: Option<&Bound<'_, PyAny>>,
    protected_literals: Option<&Bound<'_, PyAny>>,
    recovered: Option<&Bound<'_, PyAny>>,
    ifaces: Option<&Bound<'_, PyAny>>,
    string_caps: Option<&Bound<'_, PyAny>>,
    table_layouts: Option<&Bound<'_, PyAny>>,
    pointer_layouts: Option<&Bound<'_, PyAny>>,
    record_layouts: Option<&Bound<'_, PyAny>>,
    low_tables: Option<&Bound<'_, PyAny>>,
    low_unit: Option<&Bound<'_, PyAny>>,
    rtl_safe: Option<&Bound<'_, PyAny>>,
    span_cache: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let rc = py.import("tpdecomp.reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let none = py.None().into_bound(py).into_any();
    let code_units = code_units.cloned().unwrap_or_else(|| none.clone());
    let unit_entries =
        unit_entries.cloned().unwrap_or_else(|| none.clone());
    let sigs = sigs.cloned().unwrap_or_else(|| none.clone());
    let recovered_arg =
        recovered.cloned().unwrap_or_else(|| none.clone());
    let ifaces = ifaces.cloned().unwrap_or_else(|| none.clone());
    let string_caps =
        string_caps.cloned().unwrap_or_else(|| none.clone());
    let table_layouts =
        table_layouts.cloned().unwrap_or_else(|| none.clone());
    let pointer_layouts =
        pointer_layouts.cloned().unwrap_or_else(|| none.clone());
    let record_layouts =
        record_layouts.cloned().unwrap_or_else(|| none.clone());
    let low_tables =
        low_tables.cloned().unwrap_or_else(|| none.clone());
    let low_unit = low_unit.cloned().unwrap_or_else(|| none.clone());
    let span_cache =
        span_cache.cloned().unwrap_or_else(|| none.clone());
    let frozen = pyo3::types::PyFrozenSet::empty(py)?.into_any();
    let protected_literals: Bound<'_, PyAny> =
        match protected_literals {
            Some(p) => p.clone(),
            None => frozen,
        };
    let rtl_true = pyo3::types::PyBool::new(py, true)
        .to_owned()
        .into_any();
    let rtl_safe: Bound<'_, PyAny> = match rtl_safe {
        Some(r) => r.clone(),
        None => rtl_true,
    };
    let pre_entry_segments = rc.getattr("_pre_entry_segments")?;
    let procedure_spans = rc.getattr("_procedure_spans")?;
    let mut located: Vec<(Bound<'_, PyAny>, Bound<'_, PyAny>)> =
        Vec::new();
    for item in
        procedure_spans.call1((pre_entry,))?.try_iter()?
    {
        let pair = unpack_n(&item?, 2)?;
        if located.is_empty()
            || pair[0].ge(&located[located.len() - 1].1)?
        {
            located.push((pair[0].clone(), pair[1].clone()));
        }
    }
    let starts = pyo3::types::PySet::empty(py)?;
    for (start, _) in &located {
        starts.add(start)?;
    }
    let span_insns = PyDict::new(py);
    let entries = builtins.call_method1(
        "set",
        (scan_near_targets(py, &uc, &starts, main_body)?,),
    )?;
    for (start, end) in &located {
        let full: Vec<Bound<'_, PyAny>> = uc
            .getattr("disassemble")?
            .call1((
                pre_entry.get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        start, end, py.None(),
                    ))?,
                )?,
                start,
                relocs,
            ))?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        let full_list = pyo3::types::PyList::new(py, full)?;
        span_insns.set_item(start, &full_list)?;
        entries.call_method1(
            "update",
            (scan_near_targets(py, &uc, &starts, full_list.as_any())?,),
        )?;
    }
    let recovered: Bound<'_, PyAny> = if recovered_arg.is_none() {
        uc.getattr("recover_pre_entry_params")?.call1((
            pre_entry,
            relocs,
            helpers,
            variables,
            main_body,
        ))?
    } else {
        recovered_arg
    };
    let param_map = PyDict::new(py);
    for item in recovered.call_method0("items")?.try_iter()? {
        let pair = unpack_n(&item?, 2)?;
        param_map.set_item(
            &pair[0],
            unpack_n(&pair[1], 2)?[0].clone(),
        )?;
    }
    let callee_rets = PyDict::new(py);
    for item in param_map.call_method0("items")?.try_iter()? {
        let pair = unpack_n(&item?, 2)?;
        let mut total = 0i64.into_pyobject(py)?.into_any();
        for slot in pair[1].try_iter()? {
            let slot = slot?;
            if !slot.getattr("is_result")?.is_truthy()? {
                total = op.call_method1(
                    "add",
                    (&total, slot.getattr("size")?),
                )?;
            }
        }
        callee_rets.set_item(&pair[0], &total)?;
    }
    let three = unpack_n(
        &pre_entry_segments.call1((pre_entry, relocs))?,
        3,
    )?;
    let mut records: Vec<(Bound<'_, PyAny>, Bound<'_, PyAny>)> =
        Vec::new();
    for item in three[0].try_iter()? {
        let quad = unpack_n(&item?, 4)?;
        if quad[0].eq("string")? {
            records.push((
                quad[1].clone(),
                builtins.call_method1("bytes", (&quad[3],))?,
            ));
        }
    }
    let record_text = PyDict::new(py);
    for (start, text) in &records {
        record_text.set_item(start, text)?;
    }
    let mut run_ranges: Vec<Bound<'_, PyAny>> = Vec::new();
    let mut previous = 0i64.into_pyobject(py)?.into_any();
    for (start, end) in &located {
        run_ranges.push(
            (previous.clone(), start.clone())
                .into_pyobject(py)?
                .into_any(),
        );
        previous = end.clone();
    }
    let pseudo_para = (-1i64).into_pyobject(py)?.into_any();
    let entry_maps = builtins.call_method1(
        "dict",
        (if unit_entries.is_truthy()? {
            unit_entries.clone()
        } else {
            PyDict::new(py).into_any()
        },),
    )?;
    let mut names: Vec<Bound<'_, PyAny>> = Vec::new();
    for addr in builtins
        .call_method1("sorted", (&entries,))?
        .try_iter()?
    {
        let addr = addr?;
        let hex: String = builtins
            .call_method1("format", (&addr, "04X"))?
            .extract()?;
        names.push(
            (addr, format!("P{hex}").into_pyobject(py)?)
                .into_pyobject(py)?
                .into_any(),
        );
    }
    entry_maps.set_item(
        &pseudo_para,
        builtins.call_method1(
            "dict",
            (pyo3::types::PyList::new(py, names)?,),
        )?,
    )?;
    let mut starts_vec: Vec<Bound<'_, PyAny>> = Vec::new();
    for (start, _) in &located {
        starts_vec.push(start.clone());
    }
    let all_starts = pyo3::types::PyTuple::new(py, starts_vec)?;
    let ifaces_eff: Bound<'_, PyAny> = if ifaces.is_truthy()? {
        ifaces.clone()
    } else {
        PyDict::new(py).into_any()
    };
    let far_funcs = PyDict::new(py);
    for item in ifaces_eff.call_method0("items")?.try_iter()? {
        let pair = unpack_n(&item?, 2)?;
        let (key, entry) = (&pair[0], &pair[1]);
        if entry.get_item(2)?.eq("Word")? && entry.get_item(3)?.eq(1)?
        {
            let seg_map: Bound<'_, PyAny> =
                if unit_entries.is_truthy()? {
                    unit_entries.clone()
                } else {
                    PyDict::new(py).into_any()
                };
            let name = seg_map
                .call_method(
                    "get",
                    (
                        key.get_item(0)?,
                        PyDict::new(py),
                    ),
                    None,
                )?
                .call_method1("get", (key.get_item(1)?,))?;
            if name.is_truthy()? {
                far_funcs.set_item(key, name)?;
            }
        }
    }
    let far_arity = PyDict::new(py);
    for item in ifaces_eff.call_method0("items")?.try_iter()? {
        let pair = unpack_n(&item?, 2)?;
        let (key, entry) = (&pair[0], &pair[1]);
        let mut bad = false;
        for slot in entry.get_item(4)?.try_iter()? {
            let slot = slot?;
            if slot.getattr("is_link")?.is_truthy()?
                || slot.getattr("is_result")?.is_truthy()?
            {
                continue;
            }
            if slot.getattr("is_var")?.is_truthy()?
                || slot.getattr("size")?.gt(2)?
            {
                bad = true;
                break;
            }
        }
        if !bad {
            far_arity.set_item(key, entry.get_item(3)?)?;
        }
    }
    let cross_slots = PyDict::new(py);
    let cross_names = PyDict::new(py);
    let cross_results = PyDict::new(py);
    let crossed_bytes = PyDict::new(py);
    for item in builtins
        .call_method1("sorted", (ifaces_eff.call_method0("items")?,))?
        .try_iter()?
    {
        let pair = unpack_n(&item?, 2)?;
        let key = unpack_n(&pair[0], 2)?;
        let (seg, off) = (&key[0], &key[1]);
        let rec = &pair[1];
        let code_eff: Bound<'_, PyAny> =
            if code_units.is_truthy()? {
                code_units.clone()
            } else {
                PyDict::new(py).into_any()
            };
        let seg_entries: Bound<'_, PyAny> =
            if unit_entries.is_truthy()? {
                unit_entries.clone()
            } else {
                PyDict::new(py).into_any()
            };
        if seg.eq(&pseudo_para)?
            || !op
                .call_method1("contains", (&code_eff, seg),)?
                .is_truthy()?
            || !op
                .call_method1(
                    "contains",
                    (
                        seg_entries.call_method(
                            "get",
                            (seg, PyDict::new(py)),
                            None,
                        )?,
                        off,
                    ),
                )?
                .is_truthy()?
        {
            continue;
        }
        let five = unpack_n(rec, 5)?;
        let (cross_result, argwords, callee_slots) =
            (&five[2], &five[3], &five[4]);
        let mut linked = false;
        for slot in callee_slots.try_iter()? {
            let slot = slot?;
            if builtins
                .call_method(
                    "getattr",
                    (&slot, "is_link", false),
                    None,
                )?
                .is_truthy()?
                || builtins
                    .call_method(
                        "getattr",
                        (&slot, "is_result", false),
                        None,
                    )?
                    .is_truthy()?
            {
                linked = true;
                break;
            }
        }
        if linked {
            continue;
        }
        cross_slots.set_item(
            &pair[0],
            builtins.call_method1("tuple", (callee_slots,))?,
        )?;
        crossed_bytes.set_item(
            op.call_method1(
                "or_",
                (
                    op.call_method1("lshift", (seg, 16))?,
                    off,
                ),
            )?,
            op.call_method1("mul", (argwords, 2))?,
        )?;
        let seg_name: String = builtins
            .call_method1(
                "format",
                (code_eff.get_item(seg)?.get_item(0)?, ""),
            )?
            .extract()?;
        let proc: String = builtins
            .call_method1(
                "format",
                (seg_entries
                    .call_method(
                        "get",
                        (seg, PyDict::new(py)),
                        None,
                    )?
                    .call_method(
                        "get",
                        (
                            off,
                            format!(
                                "P{}",
                                builtins
                                    .call_method1(
                                        "format",
                                        (off, "04X"),
                                    )?
                                    .extract::<String>()?
                            ),
                        ),
                        None,
                    )?,),
            )?
            .extract()?;
        cross_names.set_item(
            &pair[0],
            format!("{seg_name}.{proc}").into_pyobject(py)?,
        )?;
        if !cross_result.is_none() {
            cross_results.set_item(&pair[0], cross_result)?;
        }
    }
    let shells = PyDict::new(py);
    for (start, end) in &located {
        let kwargs = PyDict::new(py);
        kwargs.set_item("near", true)?;
        shells.set_item(
            start,
            uc.getattr("_split_span_shell")?.call(
                (
                    span_insns.as_any().get_item(start)?,
                    start,
                    end,
                    system_seg,
                ),
                Some(&kwargs),
            )?,
        )?;
    }
    let check_offs = pyo3::types::PySet::empty(py)?;
    for shell in shells.call_method0("values")?.try_iter()? {
        let shell = shell?;
        if !shell.is_none() && !shell.get_item(3)?.is_none() {
            check_offs.add(shell.get_item(3)?)?;
        }
    }
    let shell_check: Bound<'_, PyAny> = if check_offs.len() == 1 {
        let mut first: Option<Bound<'_, PyAny>> = None;
        for off in check_offs.try_iter()? {
            first = Some(off?);
            break;
        }
        first.unwrap()
    } else {
        py.None().into_bound(py).into_any()
    };
    let out_list = pyo3::types::PyList::empty(py);
    let mut pendings: Vec<(
        Bound<'_, PyAny>,
        Bound<'_, PyAny>,
        Bound<'_, PyAny>,
        Bound<'_, PyAny>,
        bool,
        bool,
        Bound<'_, PyAny>,
        bool,
    )> = Vec::new();
    let mut jobs: Vec<Bound<'_, PyAny>> = Vec::new();
    let mut rejected: Vec<Bound<'_, PyAny>> = Vec::new();
    let mut previous = 0i64.into_pyobject(py)?.into_any();
    for (start, end) in &located {
        let run_start = previous.clone();
        let full: Vec<Bound<'_, PyAny>> = span_insns
            .as_any()
            .get_item(start)?
            .try_iter()?
            .collect::<PyResult<_>>()?;
        if !op
            .call_method1("contains", (&entries, start),)?
            .is_truthy()?
        {
            rejected.push(
                (start.clone(), "no-entry-hint")
                    .into_pyobject(py)?
                    .into_any(),
            );
            previous = end.clone();
            continue;
        }
        let head_len: usize = if !full.is_empty()
            && full[0].getattr("id")?.eq(uc.getattr("X86_INS_ENTER")?)?
            && full[0].getattr("raw")?.len()? == 4
        {
            1
        } else {
            2
        };
        let framed = full.len() >= 4
            && (head_len == 1
                && full[0].getattr("raw")?.get_item(3)?.eq(0)?
                || head_len == 2
                    && full[0]
                        .getattr("raw")?
                        .eq(pyo3::types::PyBytes::new(py, b"\x55"))?
                    && full[1].getattr("raw")?.eq(
                        pyo3::types::PyBytes::new(py, b"\x89\xE5"),
                    )?)
            && {
                let tail = full[full.len() - 2].getattr("raw")?;
                tail.eq(pyo3::types::PyBytes::new(py, b"\x5D"))?
                    || tail.eq(pyo3::types::PyBytes::new(py, b"\xC9"))?
            };
        let mut slots: Bound<'_, PyAny> =
            pyo3::types::PyTuple::empty(py).into_any();
        if framed
            && full[full.len() - 1]
                .getattr("raw")?
                .get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        py.None(),
                        1,
                        py.None(),
                    ))?,
                )?
                .eq(pyo3::types::PyBytes::new(py, b"\xC2"))?
            && full[full.len() - 1].getattr("raw")?.len()? == 3
            && op
                .call_method1("contains", (&recovered, start),)?
                .is_truthy()?
        {
            slots = unpack_n(
                &recovered.as_any().get_item(start)?,
                2,
            )?[0]
                .clone();
        } else if {
            let tail_ok = framed
                && if full.is_empty() {
                    return Err(
                        pyo3::exceptions::PyIndexError::new_err(
                            "list index out of range",
                        ),
                    );
                } else {
                    full[full.len() - 1].getattr("raw")?.eq(
                        pyo3::types::PyBytes::new(py, b"\xC3"),
                    )?
                };
            !tail_ok
        } {
            rejected.push(
                (start.clone(), "not-plain-near-frame")
                    .into_pyobject(py)?
                    .into_any(),
            );
            previous = end.clone();
            continue;
        }
        let mut cursor = previous.clone();
        let mut run: Vec<Bound<'_, PyAny>> = Vec::new();
        let mut tiled = true;
        for (offset, text) in &records {
            if !(previous.le(offset)? && offset.lt(start)?) {
                continue;
            }
            if offset.ne(&cursor)? {
                tiled = false;
                break;
            }
            run.push(offset.clone());
            cursor = op.call_method1(
                "add",
                (
                    &cursor,
                    op.call_method1(
                        "add",
                        (text.len()?, 1),
                    )?,
                ),
            )?;
        }
        previous = end.clone();
        if !tiled || cursor.ne(start)? {
            rejected.push(
                (start.clone(), "literal-run-not-tiled")
                    .into_pyobject(py)?
                    .into_any(),
            );
            continue;
        }
        let mut owned = false;
        for offset in &run {
            if op
                .call_method1(
                    "contains",
                    (&protected_literals, offset),
                )?
                .is_truthy()?
            {
                owned = true;
                break;
            }
        }
        let hi = full.len().saturating_sub(2);
        let instructions: Vec<Bound<'_, PyAny>> =
            if head_len < hi { full[head_len..hi].to_vec() } else { Vec::new() };
        let body_start: Bound<'_, PyAny> = if !instructions.is_empty() {
            instructions[0].getattr("addr")?
        } else {
            match full.get(head_len - 1) {
                Some(ins) => ins.getattr("end")?,
                None => {
                    return Err(
                        pyo3::exceptions::PyIndexError::new_err(
                            "list index out of range",
                        ),
                    );
                }
            }
        };
        let body_end: Bound<'_, PyAny> = if full.len() >= 2 {
            full[full.len() - 2].getattr("addr")?
        } else {
            return Err(pyo3::exceptions::PyIndexError::new_err(
                "list index out of range",
            ));
        };
        let mut sized = false;
        if head_len == 2
            && full.len() >= 5
            && full[2]
                .getattr("raw")?
                .get_item(
                    py.get_type::<pyo3::types::PySlice>().call1((
                        py.None(),
                        1,
                        py.None(),
                    ))?,
                )?
                .eq(pyo3::types::PyBytes::new(py, b"\xB8"))?
            && full[2].getattr("raw")?.len()? == 3
        {
            let mut rest: Vec<Bound<'_, PyAny>> = full[3..].to_vec();
            if !rest.is_empty()
                && rest[0].getattr("id")?.eq(uc.getattr("X86_INS_LCALL")?)?
            {
                rest.remove(0);
            }
            if !rest.is_empty()
                && ((rest[0]
                    .getattr("raw")?
                    .get_item(
                        py.get_type::<pyo3::types::PySlice>().call1((
                            py.None(),
                            1,
                            py.None(),
                        ))?,
                    )?
                    .eq(pyo3::types::PyBytes::new(py, b"\x83"))?
                    && rest[0]
                        .getattr("raw")?
                        .get_item(
                            py.get_type::<pyo3::types::PySlice>().call1((
                                1, 2, py.None(),
                            ))?,
                        )?
                        .eq(pyo3::types::PyBytes::new(py, b"\xEC"))?
                    && rest[0].getattr("raw")?.len()? == 3)
                    || (rest[0]
                        .getattr("raw")?
                        .get_item(
                            py.get_type::<pyo3::types::PySlice>().call1((
                                py.None(),
                                1,
                                py.None(),
                            ))?,
                        )?
                        .eq(pyo3::types::PyBytes::new(py, b"\x81"))?
                        && rest[0]
                            .getattr("raw")?
                            .get_item(
                                py.get_type::<pyo3::types::PySlice>().call1((
                                    1, 2, py.None(),
                                ))?,
                            )?
                            .eq(pyo3::types::PyBytes::new(py, b"\xEC"))?
                        && rest[0].getattr("raw")?.len()? == 4))
            {
                sized = true;
            }
        }
        let mut params = false;
        for ins in &full {
            let off = uc
                .getattr("_bp_offset")?
                .call1((ins.getattr("op_str")?,))?;
            let num: Bound<'_, PyAny> = if off.is_truthy()? {
                off
            } else {
                0i64.into_pyobject(py)?.into_any()
            };
            if num.gt(0)? {
                params = true;
                break;
            }
        }
        let mut linkable = true;
        for ins in &instructions {
            if ins.getattr("reloc")?.is_truthy()?
                && ins.getattr("far_call")?.is_none()
            {
                linkable = false;
                break;
            }
            if !ins.getattr("far_call")?.is_none() {
                let pair = unpack_n(&ins.getattr("far_call")?, 2)?;
                let code_eff: Bound<'_, PyAny> =
                    if code_units.is_truthy()? {
                        code_units.clone()
                    } else {
                        PyDict::new(py).into_any()
                    };
                if !op
                    .call_method1(
                        "contains",
                        (&code_eff, &pair[0]),
                    )?
                    .is_truthy()?
                {
                    linkable = false;
                    break;
                }
                if pair[0].eq(&pseudo_para)?
                    && !op
                        .call_method1(
                            "contains",
                            (&entries, &pair[1]),
                        )?
                        .is_truthy()?
                {
                    linkable = false;
                    break;
                }
            }
        }
        if !linkable {
            rejected.push(
                (start.clone(), "far-target-unnamed")
                    .into_pyobject(py)?
                    .into_any(),
            );
            previous = end.clone();
            continue;
        }
        let run_records = PyDict::new(py);
        for offset in &run {
            run_records.set_item(
                offset,
                record_text.as_any().get_item(offset)?,
            )?;
        }
        let mut span_variables: Bound<'_, PyAny> = variables.clone();
        let mut span_tables: Bound<'_, PyAny> = if table_layouts
            .is_truthy()?
        {
            table_layouts.clone()
        } else {
            PyDict::new(py).into_any()
        };
        if table_layouts.is_truthy()? {
            let declared = PyDict::new(py);
            for item in table_layouts
                .call_method0("items")?
                .try_iter()?
            {
                let pair = unpack_n(&item?, 2)?;
                let (base, layout) = (&pair[0], &pair[1]);
                let low_eff: Bound<'_, PyAny> =
                    if low_tables.is_truthy()? {
                        low_tables.clone()
                    } else {
                        PyDict::new(py).into_any()
                    };
                if op
                    .call_method1("contains", (variables, base),)?
                    .is_truthy()?
                    || op
                        .call_method1("contains", (&low_eff, base),)?
                        .is_truthy()?
                    || !uc
                        .getattr("_table_layout_declares")?
                        .call1((layout,))?
                        .is_truthy()?
                {
                    continue;
                }
                let hex: String = builtins
                    .call_method1("format", (base, "04X"))?
                    .extract()?;
                declared.set_item(
                    base,
                    (
                        format!("G{hex}").into_pyobject(py)?,
                        "table",
                    )
                        .into_pyobject(py)?,
                )?;
            }
            if declared.len() != 0 {
                span_variables =
                    builtins.call_method1("dict", (&span_variables,))?;
                span_variables.call_method1("update", (&declared,))?;
            }
        }
        if low_tables.is_truthy()? {
            span_variables =
                builtins.call_method1("dict", (&span_variables,))?;
            let mut kept: Vec<Bound<'_, PyAny>> = Vec::new();
            for item in span_tables.call_method0("items")?.try_iter()? {
                let pair = unpack_n(&item?, 2)?;
                if !op
                    .call_method1(
                        "contains",
                        (&low_tables, &pair[0]),
                    )?
                    .is_truthy()?
                {
                    kept.push(
                        (pair[0].clone(), pair[1].clone())
                            .into_pyobject(py)?
                            .into_any(),
                    );
                }
            }
            span_tables = builtins.call_method1(
                "dict",
                (pyo3::types::PyList::new(py, kept)?,),
            )?;
            for item in
                low_tables.call_method0("items")?.try_iter()?
            {
                let pair = unpack_n(&item?, 2)?;
                let (low_base, low_layout) = (&pair[0], &pair[1]);
                let hex: String = builtins
                    .call_method1("format", (low_base, "04X"))?
                    .extract()?;
                let low_name: Bound<'_, PyAny> = if low_unit.is_none() {
                    format!("K{hex}").into_pyobject(py)?.into_any()
                } else {
                    let unit: String = builtins
                        .call_method1("format", (&low_unit, ""))?
                        .extract()?;
                    let start: i64 = low_base.extract::<i64>()? + low_layout.get_item(1)?.extract::<i64>()?;
                    format!("{unit}.Low.K{start:04X}")
                        .into_pyobject(py)?
                        .into_any()
                };
                span_variables.call_method(
                    "setdefault",
                    (
                        low_base,
                        (low_name, "table").into_pyobject(py)?,
                    ),
                    None,
                )?;
                span_tables.call_method(
                    "setdefault",
                    (
                        low_base,
                        (
                            low_layout.get_item(0)?,
                            low_layout.get_item(1)?,
                            "string",
                            op.call_method1(
                                "sub",
                                (low_layout.get_item(1)?, 1),
                            )?,
                        )
                            .into_pyobject(py)?,
                    ),
                    None,
                )?;
            }
        }
        let mut shell: Bound<'_, PyAny> =
            shells.as_any().get_item(start)?;
        if !shell.is_none()
            && !(shell.get_item(3)?.is_none()
                || shell.get_item(3)?.eq(&shell_check)?)
        {
            shell = py.None().into_bound(py).into_any();
        }
        let rec_slots: Bound<'_, PyAny> = if op
            .call_method1("contains", (&recovered, start),)?
            .is_truthy()?
        {
            unpack_n(&recovered.as_any().get_item(start)?, 2)?[0]
                .clone()
        } else {
            py.None().into_bound(py).into_any()
        };
        let instructions_list =
            pyo3::types::PyList::new(py, instructions)?;
        let full_list =
            pyo3::types::PyList::new(py, full.clone())?;
        jobs.push(
            (
                start.clone(),
                full_list,
                instructions_list,
                body_start,
                body_end,
                slots.clone(),
                shell,
                rec_slots,
                (
                    span_variables,
                    span_tables,
                    run_records,
                    pyo3::types::PyTuple::new(py, run.clone())?,
                )
                    .into_pyobject(py)?,
            )
                .into_pyobject(py)?
                .into_any(),
        );
        pendings.push((
            start.clone(),
            end.clone(),
            run_start,
            pyo3::types::PyTuple::new(py, run)?.into_any(),
            sized,
            params,
            slots,
            owned,
        ));
    }
    let shared = PyDict::new(py);
    shared.set_item("helpers", helpers)?;
    shared.set_item(
        "run_ranges",
        pyo3::types::PyTuple::new(py, run_ranges)?,
    )?;
    shared.set_item("all_starts", &all_starts)?;
    shared.set_item("entry_maps", &entry_maps)?;
    shared.set_item(
        "code_units",
        if code_units.is_truthy()? {
            code_units.clone()
        } else {
            PyDict::new(py).into_any()
        },
    )?;
    shared.set_item("system_seg", system_seg)?;
    shared.set_item("pseudo_para", &pseudo_para)?;
    shared.set_item(
        "sigs",
        if sigs.is_truthy()? {
            sigs.clone()
        } else {
            PyDict::new(py).into_any()
        },
    )?;
    shared.set_item("arrays", arrays)?;
    shared.set_item("param_map", &param_map)?;
    shared.set_item("far_arity", &far_arity)?;
    shared.set_item("far_funcs", &far_funcs)?;
    shared.set_item(
        "string_caps",
        if string_caps.is_truthy()? {
            string_caps.clone()
        } else {
            PyDict::new(py).into_any()
        },
    )?;
    shared.set_item(
        "pointer_layouts",
        if pointer_layouts.is_truthy()? {
            pointer_layouts.clone()
        } else {
            PyDict::new(py).into_any()
        },
    )?;
    shared.set_item(
        "record_layouts",
        if record_layouts.is_truthy()? {
            record_layouts.clone()
        } else {
            PyDict::new(py).into_any()
        },
    )?;
    shared.set_item("crossed_bytes", &crossed_bytes)?;
    shared.set_item("cross_slots", &cross_slots)?;
    shared.set_item("cross_names", &cross_names)?;
    shared.set_item("cross_results", &cross_results)?;
    shared.set_item(
        "local_tables",
        builtins.call_method1(
            "frozenset",
            (if low_tables.is_truthy()? {
                low_tables.clone()
            } else {
                pyo3::types::PyTuple::empty(py).into_any()
            },),
        )?,
    )?;
    shared.set_item("callee_rets", &callee_rets)?;
    shared.set_item("rtl_safe", &rtl_safe)?;
    shared.set_item("span_cache", &span_cache)?;
    uc.getattr("_init_scan_shared")?.call1((&shared,))?;
    let run_kwargs = PyDict::new(py);
    run_kwargs.set_item(
        "initializer",
        uc.getattr("_init_scan_shared")?,
    )?;
    run_kwargs.set_item(
        "initargs",
        (shared.clone(),).into_pyobject(py)?,
    )?;
    let outcomes = PyDict::new(py);
    for outcome in uc
        .getattr("run_jobs")?
        .call(
            (
                uc.getattr("_scan_span_job")?,
                pyo3::types::PyList::new(py, jobs)?,
            ),
            Some(&run_kwargs),
        )?
        .try_iter()?
    {
        let outcome = outcome?;
        outcomes.set_item(outcome.get_item(0)?, &outcome)?;
    }
    if !span_cache.is_none() {
        for outcome in outcomes.call_method0("values")?.try_iter()? {
            let outcome = outcome?;
            span_cache.call_method1(
                "update",
                (builtins.call_method1(
                    "dict",
                    (outcome.get_item(-1i32)?,),
                )?,),
            )?;
        }
    }
    for (start, end, run_start, run, sized, params, slots, owned) in
        &pendings
    {
        let outcome = outcomes.as_any().get_item(start)?;
        if outcome.get_item(1)?.eq("reject")? {
            rejected.push(
                (start.clone(), outcome.get_item(2)?)
                    .into_pyobject(py)?
                    .into_any(),
            );
        } else if *owned
            && (outcome.get_item(1)?.ne("shell")?
                || {
                    let run_set = pyo3::types::PySet::new(
                        py,
                        run.try_iter()?.collect::<PyResult<Vec<_>>>()?,
                    )?
                    .into_any();
                    let got_set = pyo3::types::PySet::new(
                        py,
                        outcome
                            .get_item(-2i32)?
                            .try_iter()?
                            .collect::<PyResult<Vec<_>>>()?,
                    )?
                    .into_any();
                    !run_set.le(&got_set)?
                })
        {
            rejected.push(
                (start.clone(), "literal-run-owned-elsewhere")
                    .into_pyobject(py)?
                    .into_any(),
            );
        } else if outcome.get_item(1)?.eq("shell")? {
            let wide = unpack_n(&outcome, 13)?;
            let kwargs = PyDict::new(py);
            kwargs.set_item("votes", &wide[10])?;
            out_list.call_method1(
                "append",
                (uc.getattr("PreEntrySpan")?.call(
                    (
                        start,
                        end,
                        run_start,
                        run,
                        builtins.call_method1(
                            "tuple",
                            (&wide[2],),
                        )?,
                        builtins.call_method1(
                            "tuple",
                            (&wide[3],),
                        )?,
                        false,
                        &wide[6],
                        &wide[8],
                        (
                            &wide[7],
                            uc.getattr("param_decl_text")?
                                .call1((&wide[8],))?,
                            builtins.call_method1(
                                "tuple",
                                (&wide[4],),
                            )?,
                            &wide[5],
                        )
                            .into_pyobject(py)?,
                        &wide[9],
                    ),
                    Some(&kwargs),
                )?,),
            )?;
        } else {
            let narrow = unpack_n(&outcome, 8)?;
            let kwargs = PyDict::new(py);
            kwargs.set_item("needs_vrelax", &narrow[4])?;
            kwargs.set_item("votes", &narrow[5])?;
            out_list.call_method1(
                "append",
                (uc.getattr("PreEntrySpan")?.call(
                    (
                        start,
                        end,
                        run_start,
                        run,
                        builtins.call_method1(
                            "tuple",
                            (&narrow[2],),
                        )?,
                        builtins.call_method1(
                            "tuple",
                            (&narrow[3],),
                        )?,
                        sized,
                        params,
                        slots,
                    ),
                    Some(&kwargs),
                )?,),
            )?;
        }
    }
    let rejected_list = pyo3::types::PyList::new(py, rejected)?;
    Ok(uc
        .getattr("PreEntryScan")?
        .call1((
            builtins.call_method1("tuple", (builtins.call_method1(
                "sorted",
                (&entries,),
            )?,))?,
            builtins.call_method1("tuple", (&out_list,))?,
            builtins.call_method1("tuple", (&rejected_list,))?,
        ))?
        .unbind())
}

/// `unit_reconstruct._ifield_counter_text` twin.
///
/// Pascal text for a scaled-field counter.
#[pyfunction]
fn ifield_counter_text(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    counter: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let builtins = py.import("builtins")?;
    let none = py.None().into_bound(py).into_any();
    if counter.get_item(0)?.eq("counter")? {
        let quad = unpack_n(counter, 4)?;
        let (space, ident, adjust) =
            (&quad[1], &quad[2], &quad[3]);
        let text: Bound<'_, PyAny>;
        if space.eq("local")? {
            let entry = ctx
                .getattr("frame_locals")?
                .call_method1("get", (ident,))?;
            if entry.is_none()
                || entry.get_item(1)?.ne("byte")?
                    && entry.get_item(1)?.ne("word")?
                    && entry.get_item(1)?.ne("integer")?
            {
                return Ok(none.unbind());
            }
            text = entry.get_item(0)?;
        } else if space.eq("param")? {
            let mut found: Bound<'_, PyAny> =
                py.None().into_bound(py).into_any();
            for (index, slot) in ctx
                .getattr("slots")?
                .try_iter()?
                .enumerate()
            {
                let slot = slot?;
                if slot.getattr("offset")?.eq(ident)?
                    && builtins
                        .call_method1(
                            "str",
                            (slot.getattr("typename")?,),
                        )?
                        .call_method0("lower")?
                        .eq("byte")?
                        || slot.getattr("offset")?.eq(ident)?
                            && builtins
                                .call_method1(
                                    "str",
                                    (
                                        slot.getattr(
                                            "typename",
                                        )?,
                                    ),
                                )?
                                .call_method0("lower")?
                                .eq("word")?
                    || slot.getattr("offset")?.eq(ident)?
                        && builtins
                            .call_method1(
                                "str",
                                (
                                    slot.getattr(
                                        "typename",
                                    )?,
                                ),
                            )?
                            .call_method0("lower")?
                            .eq("integer")?
                {
                    found = py
                        .import("tpdecomp.reconstruct")?
                        .getattr("param_slot_name")?
                        .call1((index,))?;
                    break;
                }
            }
            if found.is_none() {
                return Ok(none.unbind());
            }
            text = found;
        } else {
            let var = ctx
                .getattr("variables")?
                .call_method1("get", (ident,))?;
            if var.is_none()
                || var.get_item(1)?.ne("byte")?
                    && var.get_item(1)?.ne("word")?
                    && var.get_item(1)?.ne("integer")?
            {
                return Ok(none.unbind());
            }
            text = uc
                .getattr("_var_text")?
                .call1((ctx, ident, &var))?;
        }
        if adjust.is_truthy()? {
            let spelled = if adjust.lt(0)? {
                format!(
                    "{} - {}",
                    fstr_unit(&builtins, &text)?,
                    fstr_unit(
                        &builtins,
                        &py.import("operator")?.call_method1(
                            "neg",
                            (adjust,),
                        )?,
                    )?,
                )
            } else {
                format!(
                    "{} + {}",
                    fstr_unit(&builtins, &text)?,
                    fstr_unit(&builtins, adjust)?,
                )
            };
            return Ok(spelled
                .into_pyobject(py)?
                .into_any()
                .unbind());
        }
        return Ok(text.unbind());
    }
    if counter.get_item(0)?.eq("ifield")? {
        return Ok(uc
            .getattr("_indexed_field_text")?
            .call1((ctx, counter))?
            .unbind());
    }
    Ok(none.unbind())
}

/// `format(value, "")`, the f-string spelling.
fn fstr_unit(
    builtins: &Bound<'_, PyAny>,
    value: &Bound<'_, PyAny>,
) -> PyResult<String> {
    builtins.call_method1("format", (value, ""))?.extract()
}

/// `unit_reconstruct._indexed_field_text` twin.
///
/// Pascal text for one scaled word-field part.
#[pyfunction]
fn indexed_field_text(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    part: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let five = unpack_n(part, 5)?;
    let text = uc
        .getattr("_ifield_counter_text")?
        .call1((ctx, &five[1]))?;
    if text.is_none() {
        return Ok(py.None().into_bound(py).unbind());
    }
    Ok(uc
        .getattr("_record_field_ref")?
        .call1((ctx, &text, &five[2], &five[3], &five[4]))?
        .unbind())
}

/// `unit_reconstruct._real_int_leaf` twin.
///
/// (text, stop) for an Integer/Word/LongInt
/// promoted to Real.
#[pyfunction]
fn real_int_leaf(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    insns: &Bound<'_, PyAny>,
    pos: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let none = py.None().into_bound(py).into_any();
    let got = uc
        .getattr("_int_leaf_load")?
        .call1((ctx, insns, pos))?;
    if got.is_none() {
        return Ok(none.unbind());
    }
    let triple = unpack_n(&got, 3)?;
    if triple[2].ge(insns.len()?)?
        || uc
            .getattr("_real_helper")?
            .call1((ctx, insns.get_item(&triple[2])?))?
            .ne("int_to_real")?
    {
        return Ok(none.unbind());
    }
    Ok((
        triple[0].clone(),
        py.import("operator")?
            .call_method1("add", (&triple[2], 1))?,
    )
        .into_pyobject(py)?
        .into_any()
        .unbind())
}

/// `unit_reconstruct._long_leaf` twin.
///
/// (text, kind, stop) for a 32-bit leaf in dx:ax.
#[pyfunction]
fn long_leaf(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    insns: &Bound<'_, PyAny>,
    pos: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    use pyo3::types::PyBytes;
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let none = py.None().into_bound(py).into_any();
    if pos.ge(insns.len()?)? {
        return Ok(none.unbind());
    }
    let ins = insns.get_item(pos)?;
    let raw = ins.getattr("raw")?;
    let slice_t = py.get_type::<pyo3::types::PySlice>();
    if raw
        .get_item(slice_t.call1((py.None(), 2, py.None()))?,)?
        .eq(PyBytes::new(py, b"\xc4\x7e"))?
        && raw.len()? == 3
    {
        let kwargs = PyDict::new(py);
        kwargs.set_item("signed", true)?;
        let disp = builtins.getattr("int")?.getattr("from_bytes")?.call(
            (
                raw.get_item(slice_t.call1((
                    2,
                    3,
                    py.None(),
                ))?,)?,
                "little",
            ),
            Some(&kwargs),
        )?;
        if op
            .call_method1("add", (pos, 1))?
            .ge(insns.len()?)?
            || insns
                .get_item(op.call_method1("add", (pos, 1))?)?
                .getattr("raw")?
                .ne(PyBytes::new(py, b"\x26\x8b\x05"))?
        {
            return Ok(none.unbind());
        }
        let name =
            uc.getattr("_far_param_name")?.call1((ctx, &disp))?;
        if name.is_none() {
            return Ok(none.unbind());
        }
        let mut kind: Bound<'_, PyAny> =
            py.None().into_bound(py).into_any();
        for slot in ctx.getattr("slots")?.try_iter()? {
            let slot = slot?;
            if slot.getattr("offset")?.eq(&disp)?
                && slot.getattr("is_var")?.is_truthy()?
            {
                kind = slot.getattr("typename")?;
                break;
            }
        }
        if kind.eq("LongInt")?
            && op
                .call_method1("add", (pos, 2))?
                .lt(insns.len()?)?
            && insns
                .get_item(op.call_method1("add", (pos, 2))?)?
                .getattr("raw")?
                .eq(PyBytes::new(py, b"\x26\x8b\x55\x02"))?
        {
            return Ok((
                name,
                "longint",
                op.call_method1("add", (pos, 3))?,
            )
                .into_pyobject(py)?
                .into_any()
                .unbind());
        }
        if kind.eq("Word")?
            && op
                .call_method1("add", (pos, 2))?
                .lt(insns.len()?)?
            && uc
                .getattr("_reg_zero")?
                .call1((insns.get_item(
                    op.call_method1("add", (pos, 2))?,
                )?,))?
                .eq(2)?
        {
            return Ok((
                name,
                "word",
                op.call_method1("add", (pos, 3))?,
            )
                .into_pyobject(py)?
                .into_any()
                .unbind());
        }
        if kind.eq("Integer")?
            && op
                .call_method1("add", (pos, 2))?
                .lt(insns.len()?)?
            && insns
                .get_item(op.call_method1("add", (pos, 2))?)?
                .getattr("raw")?
                .eq(PyBytes::new(py, b"\x99"))?
        {
            return Ok((
                name,
                "integer",
                op.call_method1("add", (pos, 3))?,
            )
                .into_pyobject(py)?
                .into_any()
                .unbind());
        }
        return Ok(none.unbind());
    }
    Ok(uc
        .getattr("_int_leaf_load")?
        .call1((ctx, insns, pos))?
        .unbind())
}

/// `unit_reconstruct._int_leaf_load` twin.
///
/// (text, kind, stop) for a scalar integer
/// widened into dx:ax.
#[pyfunction]
fn int_leaf_load(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    insns: &Bound<'_, PyAny>,
    pos: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    use pyo3::types::PyBytes;
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?.into_any();
    let none = py.None().into_bound(py).into_any();
    if pos.ge(insns.len()?)? {
        return Ok(none.unbind());
    }
    let fed = uc.getattr("_call_fed_leaf")?.call1((ctx, insns, pos))?;
    if !fed.is_none() {
        return Ok(fed.unbind());
    }
    let mul_hit = match uc.getattr("scaled_word_mul")?.call1((insns, pos)) {
        Ok(h) => h,
        Err(e) => {
            if e.is_instance_of::<pyo3::exceptions::PyException>(py) {
                py.None().into_bound(py).into_any()
            } else {
                return Err(e);
            }
        }
    };
    if !mul_hit.is_none() {
        let triple = unpack_n(&mul_hit, 3)?;
        let text = uc
            .getattr("_indexed_field_text")?
            .call1((ctx, &triple[0]))?;
        let kind =
            uc.getattr("_ifield_kind")?.call1((ctx, &triple[0]))?;
        let after = op.call_method1("add", (pos, &triple[2]))?;
        if !text.is_none()
            && kind.eq("integer")?
            && after.lt(insns.len()?)?
        {
            let wide = insns.get_item(&after)?;
            if !wide.getattr("reloc")?.is_truthy()?
                && wide.getattr("raw")?.eq(PyBytes::new(py, b"\x99"))?
            {
                return Ok((
                    format!(
                        "{} * {}",
                        fstr_unit(
                            &builtins,
                            &triple[1],
                        )?,
                        fstr_unit(
                            &builtins,
                            &text,
                        )?,
                    )
                    .into_pyobject(py)?,
                    "integer",
                    op.call_method1("add", (&after, 1))?,
                )
                    .into_pyobject(py)?
                    .into_any()
                    .unbind());
            }
        }
    }
    let scaled = match uc.getattr("scaled_word_field")?.call1((insns, pos))
    {
        Ok(h) => h,
        Err(e) => {
            if e.is_instance_of::<pyo3::exceptions::PyException>(py) {
                py.None().into_bound(py).into_any()
            } else {
                return Err(e);
            }
        }
    };
    if !scaled.is_none() {
        let pair = unpack_n(&scaled, 2)?;
        let text = uc
            .getattr("_indexed_field_text")?
            .call1((ctx, &pair[0]))?;
        let kind =
            uc.getattr("_ifield_kind")?.call1((ctx, &pair[0]))?;
        if !text.is_none() && !kind.is_none() {
            let width = pair[0].get_item(4)?;
            let after = op.call_method1("add", (pos, &pair[1]))?;
            if width.eq(2)? && after.lt(insns.len()?)? {
                let wide = insns.get_item(&after)?;
                if !wide.getattr("reloc")?.is_truthy()?
                    && wide
                        .getattr("raw")?
                        .eq(PyBytes::new(py, b"\x99"))?
                    && kind.eq("integer")?
                {
                    return Ok((
                        text,
                        "integer",
                        op.call_method1("add", (&after, 1))?,
                    )
                        .into_pyobject(py)?
                        .into_any()
                        .unbind());
                }
                if !wide.getattr("reloc")?.is_truthy()?
                    && wide
                        .getattr("raw")?
                        .eq(PyBytes::new(py, b"\x99"))?
                {
                    return Ok((
                        format!(
                            "Integer({})",
                            fstr_unit(
                                &builtins,
                                &text,
                            )?,
                        )
                        .into_pyobject(py)?,
                        "integer",
                        op.call_method1("add", (&after, 1))?,
                    )
                        .into_pyobject(py)?
                        .into_any()
                        .unbind());
                }
                if !wide.getattr("reloc")?.is_truthy()?
                    && wide
                        .getattr("raw")?
                        .eq(PyBytes::new(py, b"\x31\xd2"))?
                    && kind.eq("word")?
                {
                    return Ok((
                        text,
                        "word",
                        op.call_method1("add", (&after, 1))?,
                    )
                        .into_pyobject(py)?
                        .into_any()
                        .unbind());
                }
            } else if width.eq(1)?
                && op
                    .call_method1("add", (&after, 1))?
                    .lt(insns.len()?)?
            {
                let pair = unpack_n(
                    &insns.get_item(
                        py.get_type::<pyo3::types::PySlice>().call1((
                            &after,
                            op.call_method1(
                                "add",
                                (&after, 2),
                            )?,
                            py.None(),
                        ))?,
                    )?,
                    2,
                )?;
                if !pair[0].getattr("reloc")?.is_truthy()?
                    && pair[0]
                        .getattr("raw")?
                        .eq(PyBytes::new(py, b"\x30\xe4"))?
                    && !pair[1].getattr("reloc")?.is_truthy()?
                    && pair[1]
                        .getattr("raw")?
                        .eq(PyBytes::new(py, b"\x31\xd2"))?
                    && kind.eq("byte")?
                {
                    return Ok((
                        text,
                        "byte",
                        op.call_method1("add", (&after, 2))?,
                    )
                        .into_pyobject(py)?
                        .into_any()
                        .unbind());
                }
            }
        }
    }
    let load = uc.getattr("_reg_load")?.call1((insns.get_item(pos)?,))?;
    if !load.is_none()
        && load.get_item(0)?.eq(0)?
        && load.get_item(1)?.get_item(0)?.ne("imm")?
    {
        let cur = op.call_method1("add", (pos, 1))?;
        if cur.ge(insns.len()?)? {
            return Ok(none.unbind());
        }
        if insns
            .get_item(&cur)?
            .getattr("raw")?
            .eq(PyBytes::new(py, b"\x99"))?
        {
            let text = uc.getattr("_word_signed_text")?.call1((
                ctx,
                load.get_item(1)?,
                "integer",
            ))?;
            if text.is_none() {
                return Ok(none.unbind());
            }
            return Ok((
                text,
                "integer",
                op.call_method1("add", (&cur, 1))?,
            )
                .into_pyobject(py)?
                .into_any()
                .unbind());
        }
        if uc
            .getattr("_reg_zero")?
            .call1((insns.get_item(&cur)?,))?
            .eq(2)?
        {
            let text = uc.getattr("_word_signed_text")?.call1((
                ctx,
                load.get_item(1)?,
                "word",
            ))?;
            if text.is_none() {
                return Ok(none.unbind());
            }
            return Ok((
                text,
                "word",
                op.call_method1("add", (&cur, 1))?,
            )
                .into_pyobject(py)?
                .into_any()
                .unbind());
        }
        let high =
            uc.getattr("_reg_load")?.call1((insns.get_item(&cur)?,))?;
        if !high.is_none()
            && high.get_item(0)?.eq(2)?
            && high.get_item(1)?.get_item(0)?.eq(
                load.get_item(1)?.get_item(0)?,
            )?
            && high.get_item(1)?.get_item(1)?.eq(op.call_method1(
                "add",
                (load.get_item(1)?.get_item(1)?, 2),
            )?)?
        {
            let text = uc.getattr("_word_signed_text")?.call1((
                ctx,
                load.get_item(1)?,
                "longint",
            ))?;
            if text.is_none() {
                return Ok(none.unbind());
            }
            return Ok((
                text,
                "longint",
                op.call_method1("add", (&cur, 1))?,
            )
                .into_pyobject(py)?
                .into_any()
                .unbind());
        }
        return Ok(none.unbind());
    }
    let byte_ref = uc
        .getattr("_byte_load")?
        .call1((insns.get_item(pos)?,))?;
    if byte_ref.is_none() {
        return Ok(none.unbind());
    }
    let mut cur = op.call_method1("add", (pos, 1))?;
    if cur.ge(insns.len()?)? {
        return Ok(none.unbind());
    }
    if insns
        .get_item(&cur)?
        .getattr("raw")?
        .eq(PyBytes::new(py, b"\x30\xe4"))?
    {
        cur = op.call_method1("add", (&cur, 1))?;
        if cur.lt(insns.len()?)?
            && uc
                .getattr("_reg_zero")?
                .call1((insns.get_item(&cur)?,))?
                .eq(2)?
        {
            let text = uc.getattr("_word_signed_text")?.call1((
                ctx,
                &byte_ref,
                "byte",
            ))?;
            if text.is_none() {
                return Ok(none.unbind());
            }
            return Ok((
                text,
                "byte",
                op.call_method1("add", (&cur, 1))?,
            )
                .into_pyobject(py)?
                .into_any()
                .unbind());
        }
        return Ok(none.unbind());
    }
    if insns.get_item(&cur)?.getattr("raw")?.eq(PyBytes::new(
        py, b"\x98",
    ))? && op
        .call_method1("add", (&cur, 1))?
        .lt(insns.len()?)?
        && insns
            .get_item(op.call_method1("add", (&cur, 1))?)?
            .getattr("raw")?
            .eq(PyBytes::new(py, b"\x99"))?
    {
        let text = uc.getattr("_word_signed_text")?.call1((
            ctx,
            &byte_ref,
            "shortint",
        ))?;
        if text.is_none() {
            return Ok(none.unbind());
        }
        return Ok((
            text,
            "shortint",
            op.call_method1("add", (&cur, 2))?,
        )
            .into_pyobject(py)?
            .into_any()
            .unbind());
    }
    Ok(none.unbind())
}

/// `unit_reconstruct._real_cmp_at` twin.
///
/// (left, right, relation, stop, header_stop)
/// for a Real compare.
#[pyfunction]
fn real_cmp_at(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    insns: &Bound<'_, PyAny>,
    pos: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    use pyo3::types::PyBytes;
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let none = py.None().into_bound(py).into_any();
    for item in uc
        .getattr("_real_parses")?
        .call1((ctx, insns, pos))?
        .try_iter()?
    {
        let triple = unpack_n(&item?, 3)?;
        let arg = uc
            .getattr("_real_second")?
            .call1((ctx, insns, &triple[1]))?;
        if !arg.is_none()
            && arg.get_item(1)?.lt(insns.len()?)?
            && uc
                .getattr("_real_helper")?
                .call1((ctx, insns.get_item(arg.get_item(1)?)?))?
                .eq("real_compare")?
        {
            let j = op.call_method1("add", (arg.get_item(1)?, 1))?;
            if j.lt(insns.len()?)?
                && op
                    .call_method1(
                        "contains",
                        (
                            uc.getattr("_REAL_SKIP_JCC_ID")?,
                            insns.get_item(&j)?.getattr("id")?,
                        ),
                    )?
                    .is_truthy()?
                && !uc
                    .getattr("_has_pfx")?
                    .call1((
                        insns.get_item(&j)?.getattr("raw")?,
                        PyBytes::new(py, b"\xf2"),
                    ))?
                    .is_truthy()?
            {
                let id = insns.get_item(&j)?.getattr("id")?;
                return Ok((
                    triple[0].clone(),
                    arg.get_item(0)?,
                    uc.getattr("_REAL_SKIP_JCC_ID")?.get_item(&id)?,
                    op.call_method1("add", (&j, 1))?,
                    insns.get_item(&j)?.getattr("end")?,
                )
                    .into_pyobject(py)?
                    .into_any()
                    .unbind());
            }
        }
        if !uc
            .getattr("_push_acc")?
            .call1((insns, &triple[1]))?
            .is_truthy()?
        {
            continue;
        }
        for item in uc
            .getattr("_real_parses")?
            .call1((
                ctx,
                insns,
                op.call_method1("add", (&triple[1], 3))?,
            ))?
            .try_iter()?
        {
            let triple2 = unpack_n(&item?, 3)?;
            if !uc
                .getattr("_pop_arg")?
                .call1((insns, &triple2[1]))?
                .is_truthy()?
                || op
                    .call_method1("add", (&triple2[1], 3))?
                    .ge(insns.len()?)?
            {
                continue;
            }
            if uc
                .getattr("_real_helper")?
                .call1((
                    ctx,
                    insns.get_item(op.call_method1(
                        "add",
                        (&triple2[1], 3),
                    )?,)?,
                ))?
                .ne("real_compare")?
            {
                continue;
            }
            let j = op.call_method1("add", (&triple2[1], 4))?;
            if j.lt(insns.len()?)?
                && op
                    .call_method1(
                        "contains",
                        (
                            uc.getattr("_REAL_SKIP_JCC_ID")?,
                            insns.get_item(&j)?.getattr("id")?,
                        ),
                    )?
                    .is_truthy()?
                && !uc
                    .getattr("_has_pfx")?
                    .call1((
                        insns.get_item(&j)?.getattr("raw")?,
                        PyBytes::new(py, b"\xf2"),
                    ))?
                    .is_truthy()?
            {
                let id = insns.get_item(&j)?.getattr("id")?;
                return Ok((
                    triple2[0].clone(),
                    triple[0].clone(),
                    uc.getattr("_REAL_SKIP_JCC_ID")?.get_item(&id)?,
                    op.call_method1("add", (&j, 1))?,
                    insns.get_item(&j)?.getattr("end")?,
                )
                    .into_pyobject(py)?
                    .into_any()
                    .unbind());
            }
        }
    }
    Ok(none.unbind())
}

/// `unit_reconstruct._realtruncx_text` twin.
///
/// `Trunc(...)` for a delimited Real expression.
#[pyfunction]
fn realtruncx_text(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    instructions: &Bound<'_, PyAny>,
    start: &Bound<'_, PyAny>,
    end: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let builtins = py.import("builtins")?.into_any();
    let none = py.None().into_bound(py).into_any();
    if !(start.ge(0)?
        && start.lt(end)?
        && end.le(instructions.len()?)?)
    {
        return Ok(none.unbind());
    }
    let blade = instructions.get_item(
        py.get_type::<pyo3::types::PySlice>().call1((
            start,
            end,
            py.None(),
        ))?,
    )?;
    let parses = match uc
        .getattr("_real_parses")?
        .call1((ctx, &blade, 0))
    {
        Ok(p) => p,
        Err(e) => {
            if e.is_instance_of::<pyo3::exceptions::PyException>(py) {
                return Ok(none.unbind());
            } else {
                return Err(e);
            }
        }
    };
    for item in parses.try_iter()? {
        let triple = unpack_n(&item?, 3)?;
        if triple[1].eq(blade.len()?)? {
            return Ok(format!(
                "Trunc({})",
                fstr_unit(
                    &builtins,
                    &triple[0],
                )?,
            )
            .into_pyobject(py)?
            .into_any()
            .unbind());
        }
    }
    Ok(none.unbind())
}

/// `unit_reconstruct._real_parses` twin.
///
/// Every (text, stop, precedence) parse of a
/// Real expression. Recursion goes through the
/// router seam (shared memo).
#[pyfunction]
#[pyo3(signature = (ctx, insns, pos, depth = None, memo = None))]
fn real_parses(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    insns: &Bound<'_, PyAny>,
    pos: &Bound<'_, PyAny>,
    depth: Option<&Bound<'_, PyAny>>,
    memo: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?.into_any();
    let memo: Bound<'_, PyAny> = match memo {
        Some(m) => {
            if m.is_none() {
                PyDict::new(py).into_any()
            } else {
                m.clone()
            }
        }
        None => PyDict::new(py).into_any(),
    };
    let depth: Bound<'_, PyAny> = match depth {
        Some(d) => d.clone(),
        None => 0i64.into_pyobject(py)?.into_any(),
    };
    if depth.gt(8)? || pos.ge(insns.len()?)? {
        return Ok(pyo3::types::PyList::empty(py)
            .into_any()
            .unbind());
    }
    if op
        .call_method1("contains", (&memo, pos),)?
        .is_truthy()?
    {
        return Ok(memo.get_item(pos)?.unbind());
    }
    memo.set_item(pos, pyo3::types::PyList::empty(py))?;
    let mut cands: Vec<(Bound<'_, PyAny>, Bound<'_, PyAny>, Bound<'_, PyAny>)> =
        Vec::new();
    let leaf =
        uc.getattr("_real_int_leaf")?.call1((ctx, insns, pos))?;
    if !leaf.is_none() {
        let pair = unpack_n(&leaf, 2)?;
        cands.push((
            pair[0].clone(),
            pair[1].clone(),
            uc.getattr("_leaf_prec")?.call1((&pair[0],))?,
        ));
    }
    let fed = match uc
        .getattr("random_feed_trunc")?
        .call1((insns, pos, ctx.getattr("helpers")?))
    {
        Ok(f) => f,
        Err(e) => {
            if e.is_instance_of::<pyo3::exceptions::PyException>(py) {
                py.None().into_bound(py).into_any()
            } else {
                return Err(e);
            }
        }
    };
    if !fed.is_none() {
        let mut end = pos.clone();
        let mut seen =
            0i64.into_pyobject(py)?.into_any();
        while seen.lt(fed.get_item(3)?)? {
            seen = op.call_method1(
                "add",
                (
                    &seen,
                    insns.get_item(&end)?.getattr("raw")?.len()?,
                ),
            )?;
            end = op.call_method1("add", (&end, 1))?;
        }
        if seen.eq(fed.get_item(3)?)?
            && end.lt(insns.len()?)?
            && uc
                .getattr("_real_helper")?
                .call1((ctx, insns.get_item(&end)?))?
                .eq("int_to_real")?
        {
            let text = uc.getattr("_fed_numer_text")?.call1((
                ctx,
                fed.get_item(0)?,
                fed.get_item(1)?,
                fed.get_item(2)?,
            ))?;
            if !text.is_none() {
                let prec: Bound<'_, PyAny> =
                    if fed.get_item(2)?.is_truthy()? {
                        2i64.into_pyobject(py)?.into_any()
                    } else {
                        0i64.into_pyobject(py)?.into_any()
                    };
                cands.push((
                    text,
                    op.call_method1("add", (&end, 1))?,
                    prec,
                ));
            }
        }
    }
    let raw = insns.get_item(pos)?;
    if raw.getattr("id")?.eq(uc.getattr("X86_INS_LCALL")?)?
        && !raw.getattr("far_call")?.is_none()
        && raw.getattr("far_call")?.get_item(0)?.eq(
            ctx.getattr("system_seg")?,
        )?
        && py
            .import("builtins")?
            .call_method(
                "getattr",
                (
                    ctx.getattr("helpers")?.call_method1(
                        "get",
                        (raw.getattr("far_call")?.get_item(1)?,),
                    )?,
                    "name",
                    py.None(),
                ),
                None,
            )?
            .eq("real_random")?
    {
        cands.push((
            "Random".into_pyobject(py)?.into_any(),
            op.call_method1("add", (pos, 1))?,
            0i64.into_pyobject(py)?.into_any(),
        ));
    }
    let reg = uc
        .getattr("_real_reg_leaf")?
        .call1((ctx, insns, pos, (0, 3, 2).into_pyobject(py)?))?;
    if !reg.is_none() {
        let pair = unpack_n(&reg, 2)?;
        cands.push((
            pair[0].clone(),
            pair[1].clone(),
            0i64.into_pyobject(py)?.into_any(),
        ));
    }
    let got = uc
        .getattr("_real_const")?
        .call1((insns, pos, (0, 3, 2).into_pyobject(py)?))?;
    if !got.is_none() {
        let pair = unpack_n(&got, 2)?;
        cands.push((
            pair[0].clone(),
            pair[1].clone(),
            0i64.into_pyobject(py)?.into_any(),
        ));
    }
    let mut out = cands;
    if depth.lt(8)? {
        for _ in 0..4 {
            let grown = out.len();
            for (ltext, mid, lprec) in out.clone() {
                let arg = uc
                    .getattr("_real_second")?
                    .call1((ctx, insns, &mid))?;
                if arg.is_none()
                    || arg.get_item(1)?.ge(insns.len()?)?
                {
                    continue;
                }
                let oper = uc
                    .getattr("_REAL_BINARY")?
                    .call_method1(
                        "get",
                        (uc.getattr("_real_helper")?.call1((
                            ctx,
                            insns.get_item(arg.get_item(1)?)?,
                        ))?,),
                    )?;
                if oper.is_none() {
                    continue;
                }
                let pair = unpack_n(
                    &uc.getattr("_real_prec")?.call1((
                        &ltext,
                        &lprec,
                        &oper,
                        arg.get_item(0)?,
                        0,
                    ))?,
                    2,
                )?;
                out.push((
                    pair[0].clone(),
                    op.call_method1(
                        "add",
                        (arg.get_item(1)?, 1),
                    )?,
                    pair[1].clone(),
                ));
            }
            for (rtext, mid, rprec) in out.clone() {
                if !uc
                    .getattr("_push_acc")?
                    .call1((insns, &mid,))?
                    .is_truthy()?
                {
                    continue;
                }
                for item in uc
                    .getattr("_real_parses")?
                    .call1((
                        ctx,
                        insns,
                        op.call_method1("add", (&mid, 3))?,
                        op.call_method1("add", (&depth, 1))?,
                        &memo,
                    ))?
                    .try_iter()?
                {
                    let triple = unpack_n(&item?, 3)?;
                    if !uc
                        .getattr("_pop_arg")?
                        .call1((insns, &triple[1]))?
                        .is_truthy()?
                        || triple[1].ge(insns.len()?)?
                    {
                        continue;
                    }
                    let oper: Bound<'_, PyAny> = if op
                        .call_method1("add", (&triple[1], 3))?
                        .lt(insns.len()?)?
                    {
                        uc.getattr("_REAL_BINARY")?
                            .call_method1(
                                "get",
                                (uc.getattr(
                                    "_real_helper",
                                )?
                                .call1((
                                    ctx,
                                    insns.get_item(
                                        op.call_method1(
                                            "add",
                                            (
                                                &triple[1],
                                                3,
                                            ),
                                        )?,
                                    )?,
                                ))?,),
                            )?
                    } else {
                        py.None().into_bound(py).into_any()
                    };
                    if oper.is_none() {
                        continue;
                    }
                    let pair = unpack_n(
                        &uc.getattr("_real_prec")?.call1((
                            &triple[0],
                            &triple[2],
                            &oper,
                            &rtext,
                            &rprec,
                        ))?,
                        2,
                    )?;
                    out.push((
                        pair[0].clone(),
                        op.call_method1(
                            "add",
                            (&triple[1], 4),
                        )?,
                        pair[1].clone(),
                    ));
                }
            }
            for (ttext, mid, _) in out.clone() {
                if op
                    .call_method1("add", (&mid, 1))?
                    .ge(insns.len()?)?
                {
                    continue;
                }
                if uc
                    .getattr("_real_helper")?
                    .call1((ctx, insns.get_item(&mid)?))?
                    .ne("real_trunc")?
                {
                    continue;
                }
                if uc
                    .getattr("_real_helper")?
                    .call1((
                        ctx,
                        insns.get_item(op.call_method1(
                            "add",
                            (&mid, 1),
                        )?,)?,
                    ))?
                    .ne("int_to_real")?
                {
                    continue;
                }
                out.push((
                    format!(
                        "Trunc({})",
                        fstr_unit(
                            &builtins,
                            &ttext,
                        )?,
                    )
                    .into_pyobject(py)?
                    .into_any(),
                    op.call_method1("add", (&mid, 2))?,
                    0i64.into_pyobject(py)?.into_any(),
                ));
            }
            if out.len() == grown {
                break;
            }
        }
        for (rtext, mid, rprec) in out.clone() {
            let arg = uc
                .getattr("_real_second")?
                .call1((ctx, insns, &mid))?;
            if arg.is_none() || arg.get_item(1)?.ge(insns.len()?)? {
                continue;
            }
            let oper = uc
                .getattr("_REAL_BINARY")?
                .call_method1(
                    "get",
                    (uc.getattr("_real_helper")?.call1((
                        ctx,
                        insns.get_item(arg.get_item(1)?)?,
                    ))?,),
                )?;
            if oper.ne("+")? && oper.ne("*")? {
                continue;
            }
            let pair = unpack_n(
                &uc.getattr("_real_prec")?.call1((
                    arg.get_item(0)?,
                    0,
                    &oper,
                    &rtext,
                    &rprec,
                ))?,
                2,
            )?;
            out.push((
                pair[0].clone(),
                op.call_method1("add", (arg.get_item(1)?, 1))?,
                pair[1].clone(),
            ));
        }
    }
    let seen = pyo3::types::PySet::empty(py)?;
    let mut unique: Vec<Bound<'_, PyAny>> = Vec::new();
    for (text, stop, prec) in &out {
        let key = (text.clone(), stop.clone())
            .into_pyobject(py)?
            .into_any();
        if op
            .call_method1("contains", (&seen, &key),)?
            .is_truthy()?
        {
            continue;
        }
        seen.add(&key)?;
        unique.push(
            (text.clone(), stop.clone(), prec.clone())
                .into_pyobject(py)?
                .into_any(),
        );
    }
    let kept: Vec<Bound<'_, PyAny>> =
        unique.into_iter().take(64).collect();
    let stored = pyo3::types::PyList::new(py, kept)?;
    memo.set_item(pos, &stored)?;
    Ok(stored.into_any().unbind())
}

/// `unit_reconstruct._render_write` twin.
///
/// Pascal text for a compositional
/// Write/WriteLn statement.
#[pyfunction]
fn render_write(
    py: Python<'_>,
    ctx: &Bound<'_, PyAny>,
    file_off: &Bound<'_, PyAny>,
    groups: &Bound<'_, PyAny>,
    is_writeln: &Bound<'_, PyAny>,
    instructions: &Bound<'_, PyAny>,
    order: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let uc = py.import("tpdecomp.unit_reconstruct")?;
    let op = py.import("operator")?;
    let builtins = py.import("builtins")?;
    let none = py.None().into_bound(py).into_any();
    let pas_string_literal = py
        .import("tpdecomp.reconstruct")?
        .getattr("_pas_string_literal")?;
    let file_name =
        uc.getattr("_text_file_name")?.call1((ctx, file_off))?;
    if file_name.is_none() {
        return Ok(none.unbind());
    }
    let mut args: Vec<String> = Vec::new();
    for group in groups.try_iter()? {
        let group = group?;
        let kind = group.get_item(0)?;
        if kind.eq("str")? && group.get_item(1)?.eq("cs")? {
            let literal = ctx
                .getattr("record_text")?
                .call_method1("get", (group.get_item(2)?,))?;
            if literal.is_none() {
                return Ok(none.unbind());
            }
            args.push(fstr_unit(
                &builtins,
                &pas_string_literal.call1((&literal,))?,
            )?);
        } else if kind.eq("str")? {
            if group.get_item(1)?.eq("ss")? {
                if op
                    .call_method1(
                        "contains",
                        (
                            ctx.getattr("param_temps")?,
                            group.get_item(2)?,
                        ),
                    )?
                    .is_truthy()?
                {
                    args.push(fstr_unit(
                        &builtins,
                        &ctx
                            .getattr("param_temps")?
                            .get_item(group.get_item(2)?)?,
                    )?);
                    continue;
                }
                let var = ctx
                    .getattr("frame_locals")?
                    .call_method1("get", (group.get_item(2)?,))?;
                if var.is_none() || var.get_item(1)?.ne("string")? {
                    return Ok(none.unbind());
                }
                args.push(fstr_unit(
                    &builtins,
                    &var.get_item(0)?,
                )?);
                continue;
            }
            let var = ctx
                .getattr("variables")?
                .call_method1("get", (group.get_item(2)?,))?;
            if var.is_none() || var.get_item(1)?.ne("string")? {
                return Ok(none.unbind());
            }
            args.push(format!(
                "{}{}",
                fstr_unit(&builtins, &ctx.getattr("prefix")?)?,
                fstr_unit(&builtins, &var.get_item(0)?)?,
            ));
        } else if kind.eq("farstr")? {
            let text = uc.getattr("_ptr_table_text")?.call1((
                ctx,
                op.call_method1(
                    "add",
                    (
                        ("ptable",).into_pyobject(py)?,
                        group.get_item(
                            py.get_type::<pyo3::types::PySlice>().call1((
                                1,
                                7,
                                py.None(),
                            ))?,
                        )?,
                    ),
                )?,
            ))?;
            if text.is_none() {
                return Ok(none.unbind());
            }
            let width = group.get_item(7)?;
            args.push(format!(
                "{}{}",
                fstr_unit(&builtins, &text)?,
                if width.is_truthy()? {
                    format!(
                        ":{}",
                        fstr_unit(&builtins, &width)?
                    )
                } else {
                    String::new()
                },
            ));
        } else if kind.eq("long")? {
            let var = ctx
                .getattr("variables")?
                .call_method1("get", (group.get_item(1)?,))?;
            if var.is_none()
                || var.get_item(1)?.ne("integer")?
                    && var.get_item(1)?.ne("longint")?
            {
                return Ok(none.unbind());
            }
            let width: Bound<'_, PyAny> =
                if group.len()? > 2 {
                    group.get_item(2)?
                } else {
                    0i64.into_pyobject(py)?.into_any()
                };
            args.push(format!(
                "{}{}{}",
                fstr_unit(&builtins, &ctx.getattr("prefix")?)?,
                fstr_unit(&builtins, &var.get_item(0)?)?,
                if width.is_truthy()? {
                    format!(
                        ":{}",
                        fstr_unit(&builtins, &width)?
                    )
                } else {
                    String::new()
                },
            ));
        } else if kind.eq("realtrunc")? {
            let source = group.get_item(1)?;
            let operator = group.get_item(2)?;
            let raw_real = group.get_item(3)?;
            let width = group.get_item(4)?;
            let source_text: String;
            if source.get_item(0)?.eq("long")?
                || source.get_item(0)?.eq("int")?
            {
                let wanted =
                    if source.get_item(0)?.eq("long")? {
                        "longint"
                    } else {
                        "integer"
                    };
                let entry = ctx
                    .getattr("variables")?
                    .call_method1("get", (source.get_item(1)?,))?;
                if entry.is_none() || entry.get_item(1)?.ne(wanted)? {
                    return Ok(none.unbind());
                }
                source_text = fstr_unit(
                    &builtins,
                    &uc.getattr("_var_text")?.call1((
                        ctx,
                        source.get_item(1)?,
                        &entry,
                    ))?,
                )?;
            } else {
                let disp = source.get_item(1)?;
                let longint = source.get_item(0)?.eq("framelong")?;
                let wanted =
                    if longint { "LongInt" } else { "Integer" };
                if disp.gt(0)? {
                    let got = uc
                        .getattr("_value_param")?
                        .call1((ctx, &disp))?;
                    if got.is_none()
                        || got
                            .get_item(1)?
                            .getattr("typename")?
                            .ne(wanted)?
                    {
                        return Ok(none.unbind());
                    }
                    source_text =
                        fstr_unit(&builtins, &got.get_item(0)?)?;
                } else {
                    let entry = ctx
                        .getattr("frame_locals")?
                        .call_method1(
                            "get",
                            (op.call_method1(
                                "neg",
                                (&disp,),
                            )?,),
                        )?;
                    if entry.is_none()
                        || entry.get_item(1)?.ne(
                            wanted.to_lowercase().as_str(),
                        )?
                    {
                        return Ok(none.unbind());
                    }
                    source_text =
                        fstr_unit(&builtins, &entry.get_item(0)?)?;
                }
            }
            args.push(format!(
                "Trunc({} {} {}){}",
                source_text,
                fstr_unit(&builtins, &operator)?,
                fstr_unit(
                    &builtins,
                    &uc.getattr("_real_literal")?
                        .call1((&raw_real,))?,
                )?,
                if width.is_truthy()? {
                    format!(
                        ":{}",
                        fstr_unit(&builtins, &width)?
                    )
                } else {
                    String::new()
                },
            ));
        } else if kind.eq("realtruncx")? {
            let (start, end, width) = (
                group.get_item(1)?,
                group.get_item(2)?,
                group.get_item(3)?,
            );
            let rendered = uc
                .getattr("_realtruncx_text")?
                .call1((ctx, instructions, &start, &end))?;
            if rendered.is_none() {
                return Ok(none.unbind());
            }
            args.push(format!(
                "{}{}",
                fstr_unit(&builtins, &rendered)?,
                if width.is_truthy()? {
                    format!(
                        ":{}",
                        fstr_unit(&builtins, &width)?
                    )
                } else {
                    String::new()
                },
            ));
        } else if kind.eq("wordlong")? {
            let var = ctx
                .getattr("variables")?
                .call_method1("get", (group.get_item(1)?,))?;
            if var.is_none() || var.get_item(1)?.ne("word")? {
                return Ok(none.unbind());
            }
            let width: Bound<'_, PyAny> =
                if group.len()? > 2 {
                    group.get_item(2)?
                } else {
                    0i64.into_pyobject(py)?.into_any()
                };
            args.push(format!(
                "{}{}{}",
                fstr_unit(&builtins, &ctx.getattr("prefix")?)?,
                fstr_unit(&builtins, &var.get_item(0)?)?,
                if width.is_truthy()? {
                    format!(
                        ":{}",
                        fstr_unit(&builtins, &width)?
                    )
                } else {
                    String::new()
                },
            ));
        } else if kind.eq("wordlocal")? {
            let entry = ctx
                .getattr("frame_locals")?
                .call_method1("get", (group.get_item(1)?,))?;
            if entry.is_none() || entry.get_item(1)?.ne("word")? {
                return Ok(none.unbind());
            }
            let width: Bound<'_, PyAny> =
                if group.len()? > 2 {
                    group.get_item(2)?
                } else {
                    0i64.into_pyobject(py)?.into_any()
                };
            args.push(format!(
                "{}{}",
                fstr_unit(&builtins, &entry.get_item(0)?)?,
                if width.is_truthy()? {
                    format!(
                        ":{}",
                        fstr_unit(&builtins, &width)?
                    )
                } else {
                    String::new()
                },
            ));
        } else if kind.eq("bytelong")? {
            let (space, ident) =
                (group.get_item(1)?, group.get_item(2)?);
            let name: String;
            if space.eq("local")? {
                let entry = ctx
                    .getattr("frame_locals")?
                    .call_method1("get", (&ident,))?;
                if entry.is_none() || entry.get_item(1)?.ne("byte")?
                {
                    return Ok(none.unbind());
                }
                name = fstr_unit(&builtins, &entry.get_item(0)?)?;
            } else {
                let entry = ctx
                    .getattr("variables")?
                    .call_method1("get", (&ident,))?;
                if entry.is_none() || entry.get_item(1)?.ne("byte")?
                {
                    return Ok(none.unbind());
                }
                name = fstr_unit(
                    &builtins,
                    &uc.getattr("_var_text")?.call1((
                        ctx,
                        &ident,
                        &entry,
                    ))?,
                )?;
            }
            let width: Bound<'_, PyAny> =
                if group.len()? > 3 {
                    group.get_item(3)?
                } else {
                    0i64.into_pyobject(py)?.into_any()
                };
            args.push(format!(
                "{name}{}",
                if width.is_truthy()? {
                    format!(
                        ":{}",
                        fstr_unit(&builtins, &width)?
                    )
                } else {
                    String::new()
                },
            ));
        } else if kind.eq("cbw")? {
            let var = ctx
                .getattr("variables")?
                .call_method1("get", (group.get_item(1)?,))?;
            if var.is_none()
                || var.get_item(1)?.ne("byte")?
                    && var.get_item(1)?.ne("shortint")?
            {
                return Ok(none.unbind());
            }
            let width: Bound<'_, PyAny> =
                if group.len()? > 2 {
                    group.get_item(2)?
                } else {
                    0i64.into_pyobject(py)?.into_any()
                };
            let name = format!(
                "{}{}",
                fstr_unit(&builtins, &ctx.getattr("prefix")?)?,
                fstr_unit(&builtins, &var.get_item(0)?)?,
            );
            let source = if var.get_item(1)?.eq("shortint")? {
                name
            } else {
                format!("ShortInt({name})")
            };
            args.push(format!(
                "{source}{}",
                if width.is_truthy()? {
                    format!(
                        ":{}",
                        fstr_unit(&builtins, &width)?
                    )
                } else {
                    String::new()
                },
            ));
        } else if kind.eq("llocal")? {
            if group.len()? > 2 && group.get_item(2)?.is_truthy()? {
                return Ok(none.unbind());
            }
            let entry = ctx
                .getattr("frame_locals")?
                .call_method1("get", (group.get_item(1)?,))?;
            if entry.is_none() || entry.get_item(1)?.ne("integer")? {
                return Ok(none.unbind());
            }
            args.push(fstr_unit(&builtins, &entry.get_item(0)?)?);
        } else if kind.eq("sub")?
            || kind.eq("mul")?
            || kind.eq("shl")?
            || kind.eq("add")?
            || kind.eq("add4")?
            || kind.eq("shl4")?
            || kind.eq("inc2")?
            || kind.eq("div")?
            || kind.eq("div1")?
            || kind.eq("lmul")?
            || kind.eq("dxsub")?
            || kind.eq("dxshl")?
            || kind.eq("randsub")?
            || kind.eq("incmulsub")?
        {
            let computed = py
                .import("tpdecomp.reconstruct")?
                .getattr("_computed_text")?;
            let mut renamed: Vec<Bound<'_, PyAny>> = Vec::new();
            for item in ctx
                .getattr("variables")?
                .call_method0("items")?
                .try_iter()?
            {
                let pair = unpack_n(&item?, 2)?;
                let entry = unpack_n(&pair[1], 2)?;
                renamed.push(
                    (
                        pair[0].clone(),
                        (
                            format!(
                                "{}{}",
                                fstr_unit(
                                    &builtins,
                                    &ctx.getattr("prefix")?,
                                )?,
                                fstr_unit(
                                    &builtins,
                                    &entry[0],
                                )?,
                            )
                            .into_pyobject(py)?,
                            entry[1].clone(),
                        )
                            .into_pyobject(py)?,
                    )
                        .into_pyobject(py)?
                        .into_any(),
                );
            }
            let rendered = computed.call1((
                &group,
                builtins.call_method1(
                    "dict",
                    (pyo3::types::PyList::new(py, renamed)?,),
                )?,
            ))?;
            if rendered.is_none() {
                return Ok(none.unbind());
            }
            args.push(fstr_unit(
                &builtins,
                &rendered.get_item(0)?,
            )?);
        } else if kind.eq("wordcall")? {
            let (target, raw_args, width) = (
                group.get_item(1)?,
                group.get_item(2)?,
                group.get_item(3)?,
            );
            if width.is_truthy()? {
                return Ok(none.unbind());
            }
            let (slots, callee): (Bound<'_, PyAny>, Bound<'_, PyAny>);
            if target.ge(1 << 16)? {
                let seg = op.call_method1("rshift", (&target, 16))?;
                let off = op.call_method1(
                    "and_",
                    (&target, 0xFFFF),
                )?;
                let key = (seg, off).into_pyobject(py)?.into_any();
                slots = ctx
                    .getattr("cross_slots")?
                    .call_method1("get", (&key,))?;
                callee = ctx
                    .getattr("cross_names")?
                    .call_method1("get", (&key,))?;
                if slots.is_none()
                    || callee.is_none()
                    || ctx
                        .getattr("cross_results")?
                        .call_method1("get", (&key,))?
                        .ne("Word")?
                {
                    return Ok(none.unbind());
                }
            } else {
                if ctx
                    .getattr("results")?
                    .call_method1("get", (&target,))?
                    .ne("Word")?
                {
                    return Ok(none.unbind());
                }
                slots = ctx
                    .getattr("params")?
                    .call_method1("get", (&target,))?;
                if slots.is_none() {
                    return Ok(none.unbind());
                }
                callee = ctx.call_method1("own_name", (&target,))?;
            }
            let mut declarable: Vec<Bound<'_, PyAny>> = Vec::new();
            for slot in slots.try_iter()? {
                let slot = slot?;
                if !slot.getattr("is_link")?.is_truthy()?
                    && !slot.getattr("is_result")?.is_truthy()?
                {
                    declarable.push(slot);
                }
            }
            let items = uc.getattr("_call_args_text")?.call1((
                ctx,
                instructions,
                pyo3::types::PyList::new(py, declarable)?,
                &raw_args,
                order,
            ))?;
            if items.is_none() {
                return Ok(none.unbind());
            }
            args.push(format!(
                "{}({})",
                fstr_unit(&builtins, &callee)?,
                fstr_unit(
                    &builtins,
                    &", "
                        .into_pyobject(py)?
                        .call_method1("join", (&items,))?,
                )?,
            ));
        } else if kind.eq("table")? {
            let text = uc
                .getattr("_table_source_text")?
                .call1((ctx, &group))?;
            if text.is_none() {
                return Ok(none.unbind());
            }
            args.push(fstr_unit(&builtins, &text)?);
        } else if kind.eq("farparam")? {
            let name = uc
                .getattr("_far_param_name")?
                .call1((ctx, group.get_item(1)?))?;
            if name.is_none() {
                return Ok(none.unbind());
            }
            args.push(fstr_unit(&builtins, &name)?);
        } else if kind.eq("tablefield")? {
            let text = uc
                .getattr("_table_field_text")?
                .call1((ctx, &group))?;
            if text.is_none() {
                return Ok(none.unbind());
            }
            args.push(fstr_unit(&builtins, &text)?);
        } else if kind.eq("recfield")? {
            let five = unpack_n(&group, 5)?;
            let (signed, part, mult, width) =
                (&five[1], &five[2], &five[3], &five[4]);
            let text = uc
                .getattr("_indexed_field_text")?
                .call1((ctx, part))?;
            let fkind =
                uc.getattr("_ifield_kind")?.call1((ctx, part))?;
            if text.is_none() || fkind.is_none() {
                return Ok(none.unbind());
            }
            let mut text = fstr_unit(&builtins, &text)?;
            if part.get_item(4)?.eq(1)? {
                if signed.is_truthy()? || fkind.ne("byte")? {
                    return Ok(none.unbind());
                }
            } else if signed.is_truthy()? && fkind.eq("word")? {
                text = format!("Integer({text})");
            } else if signed.is_truthy()? && fkind.ne("integer")? {
                return Ok(none.unbind());
            } else if !signed.is_truthy()? && fkind.ne("word")? {
                return Ok(none.unbind());
            }
            if mult.ne(1)? {
                text = format!(
                    "{} * {text}",
                    fstr_unit(&builtins, mult)?,
                );
            }
            args.push(format!(
                "{text}{}",
                if width.is_truthy()? {
                    format!(
                        ":{}",
                        fstr_unit(&builtins, width)?
                    )
                } else {
                    String::new()
                },
            ));
        } else if kind.eq("char")? {
            args.push(fstr_unit(
                &builtins,
                &pas_string_literal.call1((builtins.call_method1(
                    "bytes",
                    (pyo3::types::PyList::new(
                        py,
                        [group.get_item(1)?],
                    )?,),
                )?,))?,
            )?);
        } else if kind.eq("charat")? {
            let quad = unpack_n(&group, 4)?;
            let text = if quad[1].eq("indexed")? {
                let kwargs = PyDict::new(py);
                kwargs.set_item("index", &quad[3])?;
                uc.getattr("_char_src_text")?.call(
                    (ctx, &quad[1], &quad[2]),
                    Some(&kwargs),
                )?
            } else {
                uc.getattr("_char_src_text")?.call1((
                    ctx,
                    &quad[1],
                    &quad[2],
                ))?
            };
            if text.is_none() {
                return Ok(none.unbind());
            }
            args.push(fstr_unit(&builtins, &text)?);
        } else {
            return Ok(none.unbind());
        }
    }
    let name = if is_writeln.is_truthy()? {
        "WriteLn"
    } else {
        "Write"
    };
    let mut items: Vec<String> = args;
    if !op
        .call_method1(
            "contains",
            (uc.getattr("STANDARD_FILES")?, file_off),
        )?
        .is_truthy()?
    {
        items.insert(0, fstr_unit(&builtins, &file_name)?);
    }
    if items.is_empty() {
        return Ok(pyo3::types::PyList::new(
            py,
            [format!("  {name};")],
        )?
        .into_any()
        .unbind());
    }
    let folded: Vec<Bound<'_, PyAny>> = uc
        .getattr("_fold_call")?
        .call1((
            format!("  {name}("),
            pyo3::types::PyList::new(py, items)?,
        ))?
        .try_iter()?
        .collect::<PyResult<_>>()?;
    let cap = uc.getattr("_STATEMENT_CAP")?;
    for line in &folded {
        if builtins
            .call_method1("len", (line,))?
            .gt(&cap)?
        {
            return Ok(none.unbind());
        }
    }
    Ok(pyo3::types::PyList::new(py, folded)?
        .into_any()
        .unbind())
}

/// `unit_reconstruct.RecordLayout.__getnewargs__` twin: pickle args.
#[pyfunction(name = "recordlayout_getnewargs")]
fn recordlayout_getnewargs_twin(
    py: Python<'_>,
    slf: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let out = pyo3::types::PyTuple::new(
        py,
        [
            slf.get_item(0)?,
            slf.get_item(1)?,
            slf.get_item(2)?,
        ],
    )?;
    Ok(out.into_any().unbind())
}

/// `unit_reconstruct.OverlayLayout.__getnewargs__` twin: pickle args.
#[pyfunction(name = "overlaylayout_getnewargs")]
fn overlaylayout_getnewargs_twin(
    py: Python<'_>,
    slf: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let out = pyo3::types::PyTuple::new(
        py,
        [
            slf.get_item(0)?,
            slf.get_item(1)?,
            slf.get_item(2)?,
            slf.get_item(3)?,
        ],
    )?;
    Ok(out.into_any().unbind())
}

/// `unit_reconstruct._SpanCtx.own_name` twin: span-start declared name.
#[pyfunction(name = "spanctx_own_name")]
fn spanctx_own_name_twin(
    py: Python<'_>,
    slf: &Bound<PyAny>,
    target: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let builtins = py.import("builtins")?;
    let inner = slf.getattr("entries")?.call_method1(
        "get",
        (
            slf.getattr("paragraph")?,
            pyo3::types::PyDict::new(py),
        ),
    )?;
    let num = builtins.call_method1("format", (target, "04X"))?;
    let default = "P".into_pyobject(py)?.into_any().add(&num)?;
    Ok(inner.call_method1("get", (target, default))?.unbind())
}

// ---------------------------------------------------------------------------
// bridge
// ---------------------------------------------------------------------------

pub mod bridge {
    use super::*;

    #[pyfunction]
    #[pyo3(signature = (spans, init, entries, extra=None))]
    fn linked_entries(
        spans: Vec<(i64, i64)>,
        init: Option<i64>,
        entries: indexmap::IndexMap<i64, String>,
        extra: Option<std::collections::BTreeMap<i64, String>>,
    ) -> (Vec<i64>, indexmap::IndexMap<i64, String>, Option<&'static str>) {
        use crate::exe::EntryGate;
        match crate::exe::linked_entries(&spans, init, entries, extra.unwrap_or_default()) {
            Ok((starts, entries)) => (starts, entries, None),
            Err(error) => {
                let gate = match error {
                    EntryGate::NoSpans => "no-spans",
                    EntryGate::Unsorted => "unsorted",
                    EntryGate::Entries => "entries",
                };
                (Vec::new(), indexmap::IndexMap::new(), Some(gate))
            }
        }
    }

    #[pyfunction]
    fn tiled_literal_ranges(
        spans: Vec<(i64, i64)>,
        records: Vec<(i64, i64)>,
    ) -> Option<Vec<(i64, i64)>> {
        crate::exe::tiled_literal_ranges(&spans, &records)
    }

    #[pyfunction]
    fn carve_io_cells(
        items: Vec<crate::data_layout::DataItem>,
        files: std::collections::HashSet<i64>,
        untyped: std::collections::HashSet<i64>,
        pointers: std::collections::HashSet<i64>,
        buffers: indexmap::IndexMap<i64, i64>,
    ) -> Vec<crate::data_layout::DataItem> {
        crate::data_layout::carve_io_cells(items, &files, &untyped, &pointers, &buffers)
    }

    #[pyfunction]
    fn carve_linked_data(
        items: Vec<crate::data_layout::DataItem>,
        offsets: Vec<i64>,
        tables: indexmap::IndexMap<i64, crate::data_layout::TableLayout>,
        records: indexmap::IndexMap<i64, crate::data_layout::RecordLayout>,
        capacities: indexmap::IndexMap<i64, i64>,
        files: std::collections::HashSet<i64>,
        untyped: std::collections::HashSet<i64>,
        pointers: std::collections::HashSet<i64>,
        buffers: indexmap::IndexMap<i64, i64>,
    ) -> Vec<crate::data_layout::DataItem> {
        use crate::data_layout;

        let items = data_layout::carve_pointer_cells(items, &offsets);
        let items = data_layout::carve_table_cells(items, &tables, &records);
        let items = data_layout::carve_string_cells(items, &capacities);
        data_layout::carve_io_cells(items, &files, &untyped, &pointers, &buffers)
    }

    #[pyfunction]
    #[pyo3(signature = (items, layouts, tables, records, fields_range=None))]
    fn linked_type_declarations(
        items: Vec<crate::data_layout::DataItem>,
        layouts: indexmap::IndexMap<i64, crate::data_layout::PointerLayout>,
        tables: indexmap::IndexMap<i64, crate::data_layout::TableLayout>,
        records: indexmap::IndexMap<i64, crate::data_layout::RecordLayout>,
        fields_range: Option<(i64, i64)>,
    ) -> Option<Vec<String>> {
        crate::data_layout::linked_type_declarations(&items, &layouts, &tables, &records, fields_range)
    }

    #[pyfunction]
    fn linked_global_record(
        items: Vec<crate::data_layout::DataItem>,
        base: i64,
        skip: std::collections::HashSet<i64>,
        pointers: indexmap::IndexMap<i64, crate::data_layout::PointerLayout>,
        tables: indexmap::IndexMap<i64, crate::data_layout::TableLayout>,
        records: indexmap::IndexMap<i64, crate::data_layout::RecordLayout>,
        record_bases: indexmap::IndexMap<i64, i64>,
        overlays: std::collections::HashSet<i64>,
        comments: bool,
    ) -> Option<(Vec<String>, indexmap::IndexMap<i64, (String, String)>, i64)> {
        use crate::data_layout::{global_record, GlobalLayouts};

        let layouts = GlobalLayouts {
            pointers: &pointers, tables: &tables, records: &records,
            record_bases: &record_bases, overlays: &overlays,
        };
        let record = global_record(&items, base, &skip, layouts, comments)?;
        Some((record.fields, record.names, record.size))
    }

    type ShellCuts = (i64, i64, i64, Option<i64>, i64, i64, bool);
    type SpecialShell = (&'static str, usize, usize);
    type MiddleCut = (Vec<usize>, i64, i64, bool);
    type MiddleCuts = (Option<MiddleCut>, Option<MiddleCut>);

    #[pyfunction]
    fn decode_linked_span(
        py: Python<'_>, code: &[u8], start: i64, end: i64,
        relocs: std::collections::HashSet<i64>, system: Option<i64>, data: i64,
    ) -> PyResult<(Vec<Py<PyAny>>, bool, Option<ShellCuts>, Option<SpecialShell>, Option<MiddleCuts>, Vec<i64>)> {
        let insns = crate::s6::disassemble_rs(code, start, &relocs);
        let gplus = crate::exe::span_uses_gplus(&insns);
        let shell = crate::exe::split_span_shell(&insns, start, end, system);
        let middles = shell.as_ref().map(|shell| {
            let cut = |check| crate::exe::span_middle(&insns, start, shell, check).map(|middle| {
                (middle.indices, middle.start, middle.end, middle.needs_recovery)
            });
            (cut(false), if shell.check_offset.is_some() { cut(true) } else { None })
        });
        let shell = shell.map(|shell| (
            shell.check_end, shell.local_end, shell.epilogue, shell.check_offset,
            shell.local_bytes, shell.return_bytes, shell.far,
        ));
        let special = if shell.is_none() {
            crate::exe::special_span_shell(&insns, start, end, data)
                .map(|(kind, range)| (kind, range.start, range.end))
        } else {
            None
        };
        let call_body: &[crate::s6::MInsn] = if let Some((_, start, end)) = special {
            &insns[start..end]
        } else if shell.is_some() {
            &insns
        } else {
            &[]
        };
        let calls = crate::exe::near_call_targets(call_body);
        Ok((crate::s6::bridge::python_insns(py, insns)?, gplus, shell, special, middles, calls))
    }

    type ProcedureTextArgs = (
        i64, String, String, Option<String>, Vec<(String, String, i64)>,
        Vec<String>, std::collections::BTreeMap<i64, String>, bool, Option<i64>,
    );

    #[pyfunction]
    fn finish_linked_unit(
        lines: Vec<String>, slots: Vec<ProcedureTextArgs>, init: Option<i64>,
        special: std::collections::BTreeMap<i64, String>,
        near_forwards: std::collections::HashSet<i64>,
        publics: std::collections::HashSet<i64>, near: std::collections::HashSet<i64>,
    ) -> String {
        use crate::unit_text::{finish_unit, ProcedureText};

        let procedures = slots.into_iter().map(|(
            start, name, header, result, locals, statements, labels, stack_check, recorded_line,
        )| ProcedureText {
            start, name, header, result, locals, statements, labels, stack_check, recorded_line,
        }).collect();
        finish_unit(lines, procedures, init, &special, &near_forwards, &publics, &near)
    }

    #[pyfunction]
    fn linked_unit_preamble(
        unit_name: &str, source: Option<(String, String)>, directives: (bool, bool, bool),
        interface_uses: Vec<String>, aliases: Vec<String>, types: Vec<String>, fields: Vec<String>,
        declares_block: bool, comments: bool,
    ) -> Vec<String> {
        use crate::unit_text::{unit_preamble, UnitPreamble};

        unit_preamble(UnitPreamble {
            unit_name, source: source.as_ref().map(|(name, version)| (name.as_str(), version.as_str())),
            directives, interface_uses: &interface_uses, aliases: &aliases, types: &types,
            fields: &fields, declares_block, comments,
        })
    }

    #[pyfunction]
    fn linked_unit_declarations(
        procedures: Vec<crate::unit_text::ProcedureHeading>,
        publics: std::collections::HashSet<i64>,
        near_forwards: std::collections::HashSet<i64>,
        special: std::collections::BTreeMap<i64, String>,
        implementation_uses: Vec<String>,
        absolute_tables: std::collections::BTreeMap<i64, (i64, i64)>,
        absolute_vars: std::collections::BTreeMap<i64, (String, String, String)>,
        absolute_lines: Vec<String>,
        init_labels: std::collections::BTreeMap<i64, String>,
    ) -> Vec<String> {
        use crate::unit_text::{unit_declarations, UnitDeclarations};

        unit_declarations(UnitDeclarations {
            procedures: &procedures, publics: &publics, near_forwards: &near_forwards,
            special: &special, implementation_uses: &implementation_uses,
            absolute_tables: &absolute_tables, absolute_vars: &absolute_vars,
            absolute_lines: &absolute_lines, init_labels: &init_labels,
        })
    }

    #[pyfunction]
    fn linked_unit_returns(
        py: Python<'_>, data: &[u8], paragraphs: Vec<i64>,
    ) -> PyResult<indexmap::IndexMap<(i64, i64), i64>> {
        let exe = crate::mz::parse_mz(py, data)?;
        if crate::artifact::detect_default(data)
            .is_none_or(|artifact| artifact.kind != "exe" || artifact.version.as_deref() != Some("7.0"))
        {
            return Ok(indexmap::IndexMap::new());
        }
        Ok(crate::exe::unit_return_map(&exe, &paragraphs))
    }

    #[pyfunction]
    fn pre_entry_returns(code: &[u8]) -> indexmap::IndexMap<i64, i64> {
        crate::exe::pre_entry_return_map(code)
    }

    #[pyfunction]
    fn linked_public_entries(
        starts: Vec<i64>, entries: std::collections::HashSet<i64>,
        calls: indexmap::IndexMap<i64, Vec<i64>>, init: Option<i64>,
        special: std::collections::HashSet<i64>, near: std::collections::HashSet<i64>,
    ) -> (std::collections::HashSet<i64>, std::collections::HashSet<i64>) {
        crate::exe::linked_public_entries(&starts, &entries, &calls, init, &special, &near)
    }

    type FramePlanArgs = (Option<&'static str>, usize, i64, i64, i64, i64, Option<&'static str>);

    #[pyfunction]
    fn linked_span_frame(
        instructions: &Bound<'_, PyAny>, slots: &Bound<'_, PyAny>,
        sub_sp: i64, start: i64, end: i64,
        segments: std::collections::HashSet<i64>, paragraph: i64,
    ) -> PyResult<(Option<FramePlanArgs>, Option<&'static str>)> {
        let insns = crate::span::insns_from_list(instructions)?;
        let slots: Vec<_> = slots.try_iter()?.map(|slot| {
            crate::model::ParamSlotMirror::from_py(&slot?)
        }).collect::<PyResult<_>>()?;
        let frame = match crate::exe::prepare_span_frame(&insns, &slots, sub_sp, start, end) {
            Ok(frame) => frame,
            Err(reason) => return Ok((None, Some(reason))),
        };
        let relocation = crate::exe::span_relocation_gate(
            &insns[..frame.instructions], &segments, paragraph,
        );
        Ok((Some((
            frame.result, frame.instructions, frame.start, frame.end, frame.temps, frame.locals, relocation,
        )), None))
    }

    type FrameEvidenceArgs = (
        std::collections::BTreeMap<i64, i64>, std::collections::BTreeSet<i64>,
        std::collections::BTreeSet<i64>, std::collections::BTreeSet<i64>,
        std::collections::BTreeSet<i64>, std::collections::BTreeSet<i64>,
        indexmap::IndexMap<(i64, i64), i64>, std::collections::BTreeMap<i64, i64>,
        std::collections::BTreeSet<i64>, std::collections::BTreeSet<i64>,
    );

    #[pyfunction]
    fn linked_frame_locals(
        body: &Bound<'_, PyAny>, sub_sp: i64, temps: i64, evidence: FrameEvidenceArgs,
    ) -> PyResult<Option<(crate::frame_layout::LocalDeclarations, crate::frame_layout::LocalNames)>> {
        let (caps, operations, files, untyped, arguments, words, arrays, buffers, pointers, chars) = evidence;
        let evidence = crate::frame_layout::FrameEvidence {
            caps, operations, files, untyped, arguments, words, arrays, buffers, pointers, chars,
            ..Default::default()
        };
        let insns = crate::span::insns_from_list(body)?;
        Ok(crate::frame_layout::partition_locals(&insns, sub_sp, temps, &evidence))
    }

    type SpanLineArgs = (String, Option<(i64, i64)>, Option<i64>, Option<i64>, bool);
    type SpanOperation = (Option<SpanLineArgs>, Vec<usize>);
    type SpanStructure = (
        Vec<SpanOperation>, indexmap::IndexMap<i64, String>, indexmap::IndexMap<i64, String>,
        std::collections::HashSet<String>,
    );

    #[pyfunction]
    fn linked_span_structure(
        instructions: &Bound<'_, PyAny>, shapes: &Bound<'_, PyAny>, start: i64, end: i64,
    ) -> PyResult<Option<SpanStructure>> {
        let insns = crate::span::insns_from_list(instructions)?;
        let found = crate::s1b::found_from_py(shapes)?;
        Ok(crate::span_text::structure_span(&insns, &found, start, end).map(|span| {
            let operations = span.operations.into_iter().map(|op| match op {
                crate::span_text::SpanOp::Line(line) => (
                    Some((line.text, line.span, line.defines, line.references, line.continuation)),
                    Vec::new(),
                ),
                crate::span_text::SpanOp::Assembler(indices) => (None, indices),
            }).collect();
            (operations, span.labels, span.live, span.dead)
        }))
    }

    #[pyfunction]
    #[pyo3(signature = (body, helpers, starts, returns, paragraph, cross, sub_sp, temps))]
    fn prepare_linked_locals(
        body: &Bound<'_, PyAny>, helpers: &Bound<'_, PyDict>,
        starts: &Bound<'_, PyAny>, returns: std::collections::HashMap<i64, i64>,
        paragraph: i64, cross: Option<std::collections::HashMap<i64, i64>>,
        sub_sp: i64, temps: i64,
    ) -> PyResult<(
        crate::frame_layout::LocalDeclarations, crate::frame_layout::LocalNames, bool, FrameEvidenceArgs,
    )> {
        use crate::frame_layout::{linked_frame_evidence, prepare_local_declarations, FrameEvidence};
        let body = crate::span::insns_from_list(body)?;
        let helpers = helpers.iter().map(|(key, value)| {
            Ok((key.extract()?, value.getattr("name")?.extract()?))
        }).collect::<PyResult<_>>()?;
        let starts = starts.try_iter()?.map(|item| item?.extract()).collect::<PyResult<_>>()?;
        let mut evidence = linked_frame_evidence(
            &body, &helpers, &starts, &returns, paragraph, cross.as_ref(),
        );
        let (declarations, names, partitioned) =
            prepare_local_declarations(&body, sub_sp, temps, &mut evidence);
        let FrameEvidence {
            caps, operations, files, untyped, arguments, words, arrays, buffers, pointers, chars, ..
        } = evidence;
        Ok((declarations, names, partitioned, (
            caps, operations, files, untyped, arguments, words, arrays, buffers, pointers, chars,
        )))
    }

    type LineEdit = (usize, String, Option<usize>, Vec<usize>, Vec<String>);

    #[pyfunction]
    fn linked_line_rewrites(
        lines: Vec<String>, excluded: std::collections::HashSet<String>,
    ) -> Vec<LineEdit> {
        use crate::span_text::LineRewrite;
        crate::span_text::fold_linked_lines(lines, &excluded).into_iter().map(|edit| match edit {
            LineRewrite::Goto { index, jump, count, text } =>
                (index, text, Some(jump), (index + 1..index + count).rev().collect(), Vec::new()),
            LineRewrite::And { index, inner_end, text, parts } =>
                (index, text, Some(index + 2), vec![inner_end, index + 3, index + 2], parts),
            LineRewrite::Begin { index, text } =>
                (index, text, None, vec![index + 1], Vec::new()),
        }).collect()
    }

    type AssemblyLineArgs = (String, usize, Option<usize>, Option<i64>);

    #[pyfunction]
    fn linked_assembler_lines(
        instructions: &Bound<'_, PyAny>,
        code_units: std::collections::HashMap<i64, (String, String)>,
        entries: std::collections::HashMap<i64, std::collections::HashMap<i64, String>>,
        system: Option<i64>, labels: std::collections::HashMap<i64, String>,
        starts: std::collections::HashSet<i64>, paragraph: Option<i64>,
        data_symbols: std::collections::HashMap<i64, i64>,
        data_names: std::collections::HashMap<i64, String>, comments: bool,
    ) -> PyResult<Vec<AssemblyLineArgs>> {
        let insns = crate::span::insns_from_list(instructions)?;
        let context = crate::span_text::AssemblyContext {
            code_units: &code_units, entries: &entries, system, labels: &labels,
            far_names: None,
            procedure_starts: &starts, paragraph, data_symbols: &data_symbols,
            data_names: &data_names, comments, assembler: true,
        };
        Ok(crate::span_text::assembler_lines(&insns, context).into_iter().map(|line| {
            (line.text, line.bytes, line.instruction, line.reference)
        }).collect())
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(linked_entries, m)?)?;
        m.add_function(wrap_pyfunction!(tiled_literal_ranges, m)?)?;
        m.add_function(wrap_pyfunction!(carve_io_cells, m)?)?;
        m.add_function(wrap_pyfunction!(carve_linked_data, m)?)?;
        m.add_function(wrap_pyfunction!(linked_type_declarations, m)?)?;
        m.add_function(wrap_pyfunction!(linked_global_record, m)?)?;
        m.add_function(wrap_pyfunction!(decode_linked_span, m)?)?;
        m.add_function(wrap_pyfunction!(finish_linked_unit, m)?)?;
        m.add_function(wrap_pyfunction!(linked_unit_preamble, m)?)?;
        m.add_function(wrap_pyfunction!(linked_unit_declarations, m)?)?;
        m.add_function(wrap_pyfunction!(linked_unit_returns, m)?)?;
        m.add_function(wrap_pyfunction!(pre_entry_returns, m)?)?;
        m.add_function(wrap_pyfunction!(linked_public_entries, m)?)?;
        m.add_function(wrap_pyfunction!(linked_span_frame, m)?)?;
        m.add_function(wrap_pyfunction!(linked_frame_locals, m)?)?;
        m.add_function(wrap_pyfunction!(prepare_linked_locals, m)?)?;
        m.add_function(wrap_pyfunction!(linked_span_structure, m)?)?;
        m.add_function(wrap_pyfunction!(linked_assembler_lines, m)?)?;
        m.add_function(wrap_pyfunction!(linked_line_rewrites, m)?)?;
        m.add_function(wrap_pyfunction!(raw_db, m)?)?;
        m.add_function(wrap_pyfunction!(spans_overlap, m)?)?;
        m.add_function(wrap_pyfunction!(init_scan_shared, m)?)?;
        m.add_function(wrap_pyfunction!(block_file_key, m)?)?;
        m.add_function(wrap_pyfunction!(contiguous_shell, m)?)?;
        m.add_function(wrap_pyfunction!(far_param_name, m)?)?;
        m.add_function(wrap_pyfunction!(frame_fors, m)?)?;
        m.add_function(wrap_pyfunction!(is_gplus, m)?)?;
        m.add_function(wrap_pyfunction!(var_text, m)?)?;
        m.add_function(wrap_pyfunction!(previous_span_end, m)?)?;
        m.add_function(wrap_pyfunction!(copy_span_lines, m)?)?;
        m.add_function(wrap_pyfunction!(capped_string_alias, m)?)?;
        m.add_function(wrap_pyfunction!(value_param, m)?)?;
        m.add_function(wrap_pyfunction!(ctx_ret_of, m)?)?;
        m.add_function(wrap_pyfunction!(ctx_span_set, m)?)?;
        m.add_function(wrap_pyfunction!(chain_temps_land, m)?)?;
        m.add_function(wrap_pyfunction!(unit_span_bodies, m)?)?;
        m.add_function(wrap_pyfunction!(segment_data_symbol, m)?)?;
        m.add_function(wrap_pyfunction!(tail_ret, m)?)?;
        m.add_function(wrap_pyfunction!(real_helper, m)?)?;
        m.add_function(wrap_pyfunction!(text_file_name, m)?)?;
        m.add_function(wrap_pyfunction!(untyped_file_name, m)?)?;
        m.add_function(wrap_pyfunction!(byte_target, m)?)?;
        m.add_function(wrap_pyfunction!(record_name, m)?)?;
        m.add_function(wrap_pyfunction!(far_string_param, m)?)?;
        m.add_function(wrap_pyfunction!(widen_name, m)?)?;
        m.add_function(wrap_pyfunction!(word_ref_entry, m)?)?;
        m.add_function(wrap_pyfunction!(fed_numer_text, m)?)?;
        m.add_function(wrap_pyfunction!(real_reg_leaf, m)?)?;
        m.add_function(wrap_pyfunction!(table_layout_declares, m)?)?;
        m.add_function(wrap_pyfunction!(cell_full_bounds, m)?)?;
        m.add_function(wrap_pyfunction!(reassigns_index, m)?)?;
        m.add_function(wrap_pyfunction!(word_anchor_kind, m)?)?;
        m.add_function(wrap_pyfunction!(split_raw_span_shell, m)?)?;
        m.add_function(wrap_pyfunction!(unit_ret_map, m)?)?;
        m.add_function(wrap_pyfunction!(block_recsize_span, m)?)?;
        m.add_function(wrap_pyfunction!(ptr_push_pair, m)?)?;
        m.add_function(wrap_pyfunction!(copy_span_shapes, m)?)?;
        m.add_function(wrap_pyfunction!(span_cache_fingerprint, m)?)?;
        m.add_function(wrap_pyfunction!(capped_string_aliases, m)?)?;
        m.add_function(wrap_pyfunction!(move_buf_text, m)?)?;
        m.add_function(wrap_pyfunction!(frame_array_element, m)?)?;
        m.add_function(wrap_pyfunction!(word_ref_text, m)?)?;
        m.add_function(wrap_pyfunction!(word_signed_text, m)?)?;
        m.add_function(wrap_pyfunction!(record_field_at, m)?)?;
        m.add_function(wrap_pyfunction!(record_field_ref, m)?)?;
        m.add_function(wrap_pyfunction!(counter_kind, m)?)?;
        m.add_function(wrap_pyfunction!(ifield_kind, m)?)?;
        m.add_function(wrap_pyfunction!(code_val_evidence, m)?)?;
        m.add_function(wrap_pyfunction!(record_type_decl, m)?)?;
        m.add_function(wrap_pyfunction!(record_cover, m)?)?;
        m.add_function(wrap_pyfunction!(carve_file_cells, m)?)?;
        m.add_function(wrap_pyfunction!(carve_untyped_cells, m)?)?;
        m.add_function(wrap_pyfunction!(carve_buf_pointers, m)?)?;
        m.add_function(wrap_pyfunction!(carve_pointer_cells, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_absolute_vars, m)?)?;
        m.add_function(wrap_pyfunction!(cell_bounds, m)?)?;
        m.add_function(wrap_pyfunction!(split_interrupt_span_shell, m)?)?;
        m.add_function(wrap_pyfunction!(segment_const_symbol, m)?)?;
        m.add_function(wrap_pyfunction!(table_field_text, m)?)?;
        m.add_function(wrap_pyfunction!(run_pool_lines, m)?)?;
        m.add_function(wrap_pyfunction!(deep_scaled_index, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_absolute_tables, m)?)?;
        m.add_function(wrap_pyfunction!(record_overlay_bases, m)?)?;
        m.add_function(wrap_pyfunction!(carve_buf_arrays, m)?)?;
        m.add_function(wrap_pyfunction!(fold_straddled_records, m)?)?;
        m.add_function(wrap_pyfunction!(offset_const_symbol, m)?)?;
        m.add_function(wrap_pyfunction!(word_table_text, m)?)?;
        m.add_function(wrap_pyfunction!(scrub_var_evidence, m)?)?;
        m.add_function(wrap_pyfunction!(word_result_idiom, m)?)?;
        m.add_function(wrap_pyfunction!(bool_result_idiom, m)?)?;
        m.add_function(wrap_pyfunction!(low_data_unit_source, m)?)?;
        m.add_function(wrap_pyfunction!(span_cache_snapshot, m)?)?;
        m.add_function(wrap_pyfunction!(ptr_table_field, m)?)?;
        m.add_function(wrap_pyfunction!(var_word_slot_unsigned, m)?)?;
        m.add_function(wrap_pyfunction!(pointer_type_decl, m)?)?;
        m.add_function(wrap_pyfunction!(carve_frame_arrays, m)?)?;
        m.add_function(wrap_pyfunction!(carve_string_cells, m)?)?;
        m.add_function(wrap_pyfunction!(table_source_text, m)?)?;
        m.add_function(wrap_pyfunction!(ptr_table_text, m)?)?;
        m.add_function(wrap_pyfunction!(pre_entry_ret_map, m)?)?;
        m.add_function(wrap_pyfunction!(rewrite_link_consts, m)?)?;
        m.add_function(wrap_pyfunction!(result_decl_text, m)?)?;
        m.add_function(wrap_pyfunction!(scoped_bodies, m)?)?;
        m.add_function(wrap_pyfunction!(real_literal, m)?)?;
        m.add_function(wrap_pyfunction!(char_src_text, m)?)?;
        m.add_function(wrap_pyfunction!(loop_bound_after, m)?)?;
        m.add_function(wrap_pyfunction!(trunccall_at, m)?)?;
        m.add_function(wrap_pyfunction!(carve_table_cells, m)?)?;
        m.add_function(wrap_pyfunction!(refine_global_items, m)?)?;
        m.add_function(wrap_pyfunction!(split_span_shell, m)?)?;
        m.add_function(wrap_pyfunction!(asm_block, m)?)?;
        m.add_function(wrap_pyfunction!(global_record, m)?)?;
        m.add_function(wrap_pyfunction!(param_arg_text, m)?)?;
        m.add_function(wrap_pyfunction!(partition_frame_locals, m)?)?;
        m.add_function(wrap_pyfunction!(real_const, m)?)?;
        m.add_function(wrap_pyfunction!(table_scopes_counts, m)?)?;
        m.add_function(wrap_pyfunction!(special_shell_lines, m)?)?;
        m.add_function(wrap_pyfunction!(call_args_text, m)?)?;
        m.add_function(wrap_pyfunction!(unit_data_refs, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_untyped_offsets, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_file_offsets, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_buf_offsets, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_pointer_fields, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_string_capacities, m)?)?;
        m.add_function(wrap_pyfunction!(unit_var_evidence, m)?)?;
        m.add_function(wrap_pyfunction!(emit_span, m)?)?;
        m.add_function(wrap_pyfunction!(real_second, m)?)?;
        m.add_function(wrap_pyfunction!(call_fed_leaf, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_byte_overlays, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_overlay_tables, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_data_tables, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_record_tables, m)?)?;
        m.add_function(wrap_pyfunction!(scan_pre_entry_spans, m)?)?;
        m.add_function(wrap_pyfunction!(ifield_counter_text, m)?)?;
        m.add_function(wrap_pyfunction!(indexed_field_text, m)?)?;
        m.add_function(wrap_pyfunction!(real_int_leaf, m)?)?;
        m.add_function(wrap_pyfunction!(long_leaf, m)?)?;
        m.add_function(wrap_pyfunction!(int_leaf_load, m)?)?;
        m.add_function(wrap_pyfunction!(real_parses, m)?)?;
        m.add_function(wrap_pyfunction!(real_cmp_at, m)?)?;
        m.add_function(wrap_pyfunction!(realtruncx_text, m)?)?;
        m.add_function(wrap_pyfunction!(render_write, m)?)?;
        m.add_function(wrap_pyfunction!(
            recordlayout_getnewargs_twin,
            m
        )?)?;
        m.add_function(wrap_pyfunction!(
            overlaylayout_getnewargs_twin,
            m
        )?)?;
        m.add_function(wrap_pyfunction!(spanctx_own_name_twin, m)?)?;
        Ok(())
    }
}
