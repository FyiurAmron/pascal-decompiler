//! CLI twin (leaves only): colors, verbose paint, report lines, table.
//!
//! Twin of the pure leaves of `cli.py` (that file keeps its
//! Python originals as the `TPDECOMP_RUST=0` fallback; routing
//! is decided per function by the committed benchmark). Covered
//! here: the hue-wheel escapes, the verbose line painter, the
//! per-unit ratio line and the bundle table builder. `main`,
//! `_main_program_text`, `_offer_stock_patches`,
//! `_report_byte_perfect` and `_object_marker` stay Python
//! (argparse orchestration, I/O, C-hash, thin ledger composers).

use std::collections::HashMap;
use std::sync::OnceLock;

use pyo3::exceptions::{PyOverflowError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PySet;

// ---------------------------------------------------------------------------
// hue wheel
// ---------------------------------------------------------------------------

/// Hue step between dots, in degrees (matches `cli._DOT_HUE_STEP`).
const DOT_HUE_STEP: i64 = 30;
const STEP_HUE_INDEX: i64 = 6;
const NUMBER_HUE_INDEX: i64 = 2;
const CLEAN_HUE_INDEX: i64 = 4;
const BLOCKED_HUE_INDEX: i64 = 0;
const TPU_HUE_INDEX: i64 = 6;
const RESET: &str = "\x1b[0m";
const WHITE: &str = "\x1b[97m";
const DIM: &str = "\x1b[90m";

/// `colorsys.hls_to_rgb`, same operations in the same order.
fn hls_to_rgb(h: f64, l: f64, s: f64) -> (f64, f64, f64) {
    const ONE_THIRD: f64 = 1.0 / 3.0;
    const ONE_SIXTH: f64 = 1.0 / 6.0;
    const TWO_THIRD: f64 = 2.0 / 3.0;
    fn v(m1: f64, m2: f64, hue: f64) -> f64 {
        // NOTE: sign branch, not ((h % 1.0) + 1.0) % 1.0: the
        // double addition can round-trip a fraction by 1 ulp
        // (e.g. 0.1), while CPython adjusts negatives only.
        let hue = if hue < 0.0 { hue % 1.0 + 1.0 } else { hue % 1.0 };
        if hue < ONE_SIXTH {
            m1 + (m2 - m1) * hue * 6.0
        } else if hue < 0.5 {
            m2
        } else if hue < TWO_THIRD {
            m1 + (m2 - m1) * (TWO_THIRD - hue) * 6.0
        } else {
            m1
        }
    }
    if s == 0.0 {
        return (l, l, l);
    }
    let m2 = if l <= 0.5 { l * (1.0 + s) } else { l + s - l * s };
    let m1 = 2.0 * l - m2;
    (v(m1, m2, h + ONE_THIRD), v(m1, m2, h), v(m1, m2, h - ONE_THIRD))
}

/// `round(x)` to an integer (banker's; N.5 is exact in binary, so the
/// floor test matches CPython's correctly-rounded round exactly).
fn bankers(x: f64) -> PyResult<i64> {
    if x.is_nan() {
        return Err(PyValueError::new_err(
            "cannot convert float NaN to integer",
        ));
    }
    if x.is_infinite() {
        return Err(PyOverflowError::new_err(
            "cannot convert float infinity to integer",
        ));
    }
    let f = x.floor();
    let d = x - f;
    if d < 0.5 {
        Ok(f as i64)
    } else if d > 0.5 {
        Ok((f + 1.0) as i64)
    } else if f % 2.0 == 0.0 {
        Ok(f as i64)
    } else {
        Ok((f + 1.0) as i64)
    }
}

fn hue_rgb_str(h: f64) -> PyResult<String> {
    let (red, green, blue) = hls_to_rgb(h, 0.5, 1.0);
    Ok(format!(
        "\x1b[38;2;{};{};{}m",
        bankers(red * 255.0)?,
        bankers(green * 255.0)?,
        bankers(blue * 255.0)?
    ))
}

fn hue_esc_full_str(hue: f64) -> PyResult<String> {
    // NOTE: sign branch like CPython float_rem (negatives get
    // one +360.0 adjustment, positives pass fmod through), so
    // fractions never take a rounding round-trip.
    let h = if hue < 0.0 {
        (hue % 360.0 + 360.0) / 360.0
    } else {
        (hue % 360.0) / 360.0
    };
    hue_rgb_str(h)
}

/// `cli._hue_esc_full` twin: truecolor escape for a hue in degrees.
#[pyfunction]
fn hue_esc_full(py: Python<'_>, hue: &Bound<'_, PyAny>) -> PyResult<String> {
    // NOTE: ints take an exact remainder at any size (the f64
    // parameter form would round huge ints before the mod);
    // other non-float types convert via float() (typed
    // contract: exact except at sub-ulp Decimal/Fraction
    // cliffs, which no caller passes).
    use pyo3::types::{PyFloat, PyInt};
    let t = hue.get_type();
    if t.is(py.get_type::<PyFloat>()) {
        return hue_esc_full_str(hue.extract::<f64>()?);
    }
    if t.is(py.get_type::<PyInt>()) {
        if let Ok(i) = hue.extract::<i64>() {
            let m = ((i as i128 % 360) + 360) % 360;
            return hue_rgb_str(m as f64 / 360.0);
        }
        let op = py.import("operator")?;
        let m = op.call_method1("mod", (hue, 360))?;
        return hue_rgb_str(m.extract::<f64>()? / 360.0);
    }
    let op = py.import("operator")?;
    let m = op.call_method1("mod", (hue, 360))?;
    hue_rgb_str(op.call_method1("truediv", (m, 360))?.extract::<f64>()?)
}

/// Hue-wheel escape from an exact `index * 30` product.
fn hue_esc_from_product(product_mod: i128) -> PyResult<String> {
    // NOTE: mod first in i128 (an i64 index times 30 needs 70
    // bits at most), so gigantic indexes keep Python's exact
    // integer remainder instead of an f64-rounded one.
    let m = ((product_mod % 360) + 360) % 360;
    hue_esc_full_str(m as f64)
}

/// `cli._hue_esc` twin: truecolor escape for a hue-wheel index.
#[pyfunction]
fn hue_esc(py: Python<'_>, index: &Bound<'_, PyAny>) -> PyResult<String> {
    // NOTE: fast exact path for plain ints only (a subclass
    // may override __mul__/__mod__); anything else replays
    // the very `index * 30` / `% 360` operations, so floats,
    // huge ints and exotic operands error exactly like `_py`.
    use pyo3::types::PyInt;
    if index.get_type().is(py.get_type::<PyInt>()) {
        if let Ok(i) = index.extract::<i64>() {
            return hue_esc_from_product(i as i128 * DOT_HUE_STEP as i128);
        }
    }
    let op = py.import("operator")?;
    let product = op.call_method1("mul", (index, DOT_HUE_STEP))?;
    let m = op.call_method1("mod", (product, 360))?;
    hue_esc_full_str(m.extract::<f64>()?)
}

/// `cli._hue_dot` twin: one hue-shifted progress dot.
#[pyfunction]
fn hue_dot(py: Python<'_>, index: &Bound<'_, PyAny>) -> PyResult<String> {
    Ok(format!("{}.{}", hue_esc(py, index)?, RESET))
}

/// `cli._hue_text` twin: text painted at a hue-wheel index.
#[pyfunction]
fn hue_text(
    py: Python<'_>,
    text: &str,
    index: &Bound<'_, PyAny>,
) -> PyResult<String> {
    Ok(format!("{}{text}{RESET}", hue_esc(py, index)?))
}

/// `cli._rainbow_text` twin: text across the full hue wheel.
#[pyfunction]
fn rainbow_text(text: &str) -> PyResult<String> {
    let len = text.chars().count();
    let mut out = String::new();
    for (pos, char) in text.chars().enumerate() {
        let hue = (pos as f64 * 360.0 / len as f64) % 360.0;
        out.push_str(&hue_esc_full_str(hue)?);
        out.push(char);
        out.push_str(RESET);
    }
    Ok(out)
}

/// `cli._white` twin: bright white text, reset after.
#[pyfunction]
fn white(text: &str) -> String {
    format!("{WHITE}{text}{RESET}")
}

/// `cli._dim` twin: dimmed gray text, reset after.
#[pyfunction]
fn dim(text: &str) -> String {
    format!("{DIM}{text}{RESET}")
}

/// Painted text at a plain hue-wheel index (internal fast path).
fn hue_text_const(text: &str, index: i64) -> PyResult<String> {
    Ok(format!(
        "{}{text}{RESET}",
        hue_esc_from_product(index as i128 * DOT_HUE_STEP as i128)?
    ))
}

/// `cli._paint_subject` twin: subject in step cyan.
#[pyfunction]
fn paint_subject(subject: &str) -> PyResult<String> {
    hue_text_const(subject, STEP_HUE_INDEX)
}

// ---------------------------------------------------------------------------
// verbose paint
// ---------------------------------------------------------------------------

fn compiled(pattern: &str) -> PyResult<regex::Regex> {
    regex::Regex::new(pattern)
        .map_err(|e| PyValueError::new_err(e.to_string()))
}

static STAMP_LINE: OnceLock<regex::Regex> = OnceLock::new();
static NUMBER_INNER: OnceLock<regex::Regex> = OnceLock::new();

fn stamp_line() -> PyResult<&'static regex::Regex> {
    if let Some(r) = STAMP_LINE.get() {
        return Ok(r);
    }
    let r = compiled(r"^(\[[^\]]*\])(.*)\z")?;
    Ok(STAMP_LINE.get_or_init(|| r))
}

fn number_inner() -> PyResult<&'static regex::Regex> {
    if let Some(r) = NUMBER_INNER.get() {
        return Ok(r);
    }
    let r = compiled(r"\d+(?:\.\d+)?")?;
    Ok(NUMBER_INNER.get_or_init(|| r))
}

static WORD_CHAR: OnceLock<regex::Regex> = OnceLock::new();

/// Python `re` word character: ASCII alnum or `_`, else Unicode
/// Letter or Number (L*/N* general categories, fuzz-verified
/// over 59K points against the real class; `char::is_alphanumeric`
/// is broader - it also takes Other_Alphabetic marks like U+093E).
fn is_word_char(c: char) -> bool {
    if c.is_ascii_alphanumeric() || c == '_' {
        return true;
    }
    if c.is_ascii() {
        return false;
    }
    let rx = WORD_CHAR.get_or_init(|| {
        regex::Regex::new(r"^[\p{L}\p{N}]$").expect("word class")
    });
    let mut buf = [0u8; 4];
    rx.is_match(c.encode_utf8(&mut buf))
}

/// `cli._color_verbose` twin: painted verbose phase line.
#[pyfunction]
fn color_verbose(line: &str) -> PyResult<String> {
    let probe = line.strip_suffix('\n').unwrap_or(line);
    let caps = match stamp_line()?.captures(probe) {
        Some(c) => c,
        None => return Ok(line.to_string()),
    };
    let stamp = caps.get(1).map(|m| m.as_str()).unwrap_or("");
    let rest = caps.get(2).map(|m| m.as_str()).unwrap_or("");
    let message = rest.trim_start_matches(' ');
    let indent = &rest[..rest.len() - message.len()];
    let (subject, colon, detail) = match message.split_once(':') {
        Some((s, d)) => (s, ":", d),
        None => (message, "", message),
    };
    let mut out = format!("{DIM}{stamp}{RESET}") + indent;
    if !colon.is_empty() {
        out.push_str(&hue_text_const(
            &format!("{subject}{colon}"),
            STEP_HUE_INDEX,
        )?);
    }
    let rx = number_inner()?;
    let yellow = hue_esc_from_product(
        NUMBER_HUE_INDEX as i128 * DOT_HUE_STEP as i128,
    )?;

    let mut painted = String::new();
    let mut last = 0;
    for m in rx.find_iter(detail) {
        let prev_ok = detail[..m.start()].chars().next_back().is_none_or(|c| {
            !(is_word_char(c) || c == '.')
        });
        let next_ok = detail[m.end()..].chars().next().is_none_or(|c| {
            !(is_word_char(c) || c == '.')
        });
        if !(prev_ok && next_ok) {
            continue;
        }
        painted.push_str(&detail[last..m.start()]);
        painted.push_str(&yellow);
        painted.push_str(m.as_str());
        painted.push_str(RESET);
        last = m.end();
    }
    painted.push_str(&detail[last..]);
    out.push_str(&painted);
    Ok(out)
}

// ---------------------------------------------------------------------------
// report lines
// ---------------------------------------------------------------------------

/// `pascal, asm = code_ratio(contents)` with exact unpack errors.
fn code_ratio_counts(
    code_ratio_fn: &Bound<'_, PyAny>,
    contents: &Bound<'_, PyAny>,
) -> PyResult<(i64, i64)> {
    let value = code_ratio_fn.call1((contents,))?;
    let parts = crate::tpu::unpack_exact(&value, 2)?;
    Ok((parts[0].extract::<i64>()?, parts[1].extract::<i64>()?))
}

/// `cli._report_ratio` twin: per-unit metric line on stderr.
#[pyfunction]
#[pyo3(signature = (filename, contents, has_object = false, color = false))]
fn report_ratio(
    py: Python<'_>,
    filename: &str,
    contents: &Bound<'_, PyAny>,
    has_object: bool,
    color: bool,
) -> PyResult<()> {
    // NOTE: seams resolve through `tpdecomp.cli` (where `_py`
    // binds them at import), so monkeypatches land identically.
    let cli = py.import("tpdecomp.cli")?;
    let (pascal, asm) =
        code_ratio_counts(&cli.getattr("code_ratio")?, contents)?;
    let total = pascal.checked_add(asm).ok_or_else(|| {
        PyOverflowError::new_err("pascal + asm exceeds i64")
    })?;
    let share = if total != 0 { 100.0 * pascal as f64 / total as f64 } else { 0.0 };
    let mut marker = String::new();
    if has_object {
        marker = " [PAS+OBJ]".to_string();
        let name: Option<String> = cli
            .getattr("doc_only_name")?
            .call1((contents,))?
            .extract()?;
        if name.as_deref() == Some("System") {
            marker = " [PAS+OBJ == System equiv]".to_string();
        } else if let Some(name) = name {
            marker = format!(" [PAS+OBJ == {name} equiv]");
        }
    }
    let line = if color {
        let yellow = hue_esc_from_product(
            NUMBER_HUE_INDEX as i128 * DOT_HUE_STEP as i128,
        )?;
        format!(
            "  {}: {yellow}{pascal}{RESET} pascal, {yellow}{asm}{RESET} asm \
             ({yellow}{share:.1}{RESET}% pas){marker}",
            white(filename)
        )
    } else {
        format!("  {filename}: {pascal} pascal, {asm} asm ({share:.1}% pas){marker}")
    };
    py.import("sys")?
        .getattr("stderr")?
        .call_method1("write", (format!("{line}\n"),))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// bundle table
// ---------------------------------------------------------------------------

fn cell(py: Python<'_>, value: &Py<PyAny>) -> PyResult<String> {
    let bound = value.bind(py);
    if bound.is_none() {
        return Ok("-".to_string());
    }
    Ok(bound.str()?.to_string())
}

fn pad_left(cell: &str, width: usize) -> String {
    let n = cell.chars().count();
    if n >= width {
        cell.to_string()
    } else {
        format!("{}{cell}", " ".repeat(width - n))
    }
}

fn pad_right(cell: &str, width: usize) -> String {
    let n = cell.chars().count();
    if n >= width {
        cell.to_string()
    } else {
        format!("{cell}{}", " ".repeat(width - n))
    }
}

/// One ledger row view (fields read once per displayed row).
struct RowView {
    orig_size: Py<PyAny>,
    linked_size: Py<PyAny>,
    linked_para: Option<i64>,
    content_diffs: Py<PyAny>,
    orig_relocs: Py<PyAny>,
    new_relocs: Py<PyAny>,
}

fn row_view(row: &Bound<'_, PyAny>) -> PyResult<RowView> {
    Ok(RowView {
        orig_size: row.getattr("orig_size")?.unbind(),
        linked_size: row.getattr("linked_size")?.unbind(),
        linked_para: row.getattr("linked_para")?.extract()?,
        content_diffs: row.getattr("content_diffs")?.unbind(),
        orig_relocs: row.getattr("orig_relocs")?.unbind(),
        new_relocs: row.getattr("new_relocs")?.unbind(),
    })
}

fn size_is_red(py: Python<'_>, row: &RowView) -> PyResult<bool> {
    Ok(!row.orig_size.bind(py).is_none()
        && !row.orig_size.bind(py).eq(&row.linked_size.bind(py))?)
}

fn diffs_is_red(py: Python<'_>, row: &RowView) -> PyResult<bool> {
    Ok(!row.content_diffs.bind(py).is_none()
        && !row.content_diffs.bind(py).eq(0)?)
}

fn relocs_is_red(
    py: Python<'_>,
    row: &RowView,
    system_shim: bool,
) -> PyResult<bool> {
    if system_shim {
        return Ok(!row.new_relocs.bind(py).eq(0)?);
    }
    if row.orig_relocs.bind(py).is_none() && row.new_relocs.bind(py).is_none() {
        return Ok(false);
    }
    Ok(!row.orig_relocs.bind(py).eq(&row.new_relocs.bind(py))?)
}

/// `cli._cell` twin: ledger number cell, dashed when valueless.
#[pyfunction(name = "cell")]
fn cell_twin(value: &Bound<PyAny>) -> PyResult<String> {
    if value.is_none() {
        return Ok("-".to_string());
    }
    Ok(value.str()?.to_string())
}

/// `cli._cyan_row` twin: TPU rows paint whole-row cyan.
#[pyfunction]
fn cyan_row(filename: &Bound<PyAny>) -> PyResult<Py<PyAny>> {
    Ok(filename
        .call_method1("endswith", (".TPU",))?
        .unbind())
}

/// `cli._size_is_red` twin: size cell paints red when links differ.
#[pyfunction(name = "size_is_red")]
fn size_is_red_twin(py: Python<'_>, row: &Bound<PyAny>) -> PyResult<Py<PyAny>> {
    if row.is_none() {
        return Ok(pyo3::types::PyBool::new(py, false).to_owned().into_any().unbind());
    }
    if row.getattr("orig_size")?.is_none() {
        return Ok(pyo3::types::PyBool::new(py, false).to_owned().into_any().unbind());
    }
    let orig = row.getattr("orig_size")?;
    let linked = row.getattr("linked_size")?;
    Ok(orig
        .rich_compare(linked, pyo3::pyclass::CompareOp::Ne)?
        .unbind())
}

/// `cli._diffs_is_red` twin: diffs cell paints red when nonzero known.
#[pyfunction(name = "diffs_is_red")]
fn diffs_is_red_twin(py: Python<'_>, row: &Bound<PyAny>) -> PyResult<Py<PyAny>> {
    if row.is_none() {
        return Ok(pyo3::types::PyBool::new(py, false).to_owned().into_any().unbind());
    }
    if row.getattr("content_diffs")?.is_none() {
        return Ok(pyo3::types::PyBool::new(py, false).to_owned().into_any().unbind());
    }
    let diffs = row.getattr("content_diffs")?;
    Ok(diffs
        .rich_compare(0, pyo3::pyclass::CompareOp::Ne)?
        .unbind())
}

/// `cli._relocs_is_red` twin: relocs cell paints red when tally dropped.
#[pyfunction(name = "relocs_is_red")]
#[pyo3(signature = (row, system_shim = None))]
fn relocs_is_red_twin(
    py: Python<'_>,
    row: &Bound<PyAny>,
    system_shim: Option<&Bound<PyAny>>,
) -> PyResult<Py<PyAny>> {
    if row.is_none() {
        return Ok(pyo3::types::PyBool::new(py, false).to_owned().into_any().unbind());
    }
    let shim = match system_shim {
        Some(s) => s.is_truthy()?,
        None => false,
    };
    if shim {
        let new = row.getattr("new_relocs")?;
        return Ok(new
            .rich_compare(0, pyo3::pyclass::CompareOp::Ne)?
            .unbind());
    }
    if row.getattr("orig_relocs")?.is_none()
        && row.getattr("new_relocs")?.is_none()
    {
        return Ok(pyo3::types::PyBool::new(py, false).to_owned().into_any().unbind());
    }
    let orig = row.getattr("orig_relocs")?;
    let new = row.getattr("new_relocs")?;
    Ok(orig
        .rich_compare(new, pyo3::pyclass::CompareOp::Ne)?
        .unbind())
}

/// `cli._shim_at` twin: stdlib shim behind a bundle file, else None.
#[pyfunction(name = "shim_at")]
fn shim_at_twin(
    py: Python<'_>,
    files: &Bound<PyAny>,
    filename: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let text = files.call_method1("get", (filename,))?;
    if !text.is_instance_of::<pyo3::types::PyString>() {
        return Ok(py.None());
    }
    let cli = py.import("tpdecomp.cli")?;
    Ok(cli.getattr("stdlib_shim")?.call1((text,))?.unbind())
}

/// `cli._color_enabled` twin: ANSI color allowed on stderr.
#[pyfunction]
fn color_enabled(py: Python<'_>) -> PyResult<Py<PyAny>> {
    let cli = py.import("tpdecomp.cli")?;
    let sys = cli.getattr("sys")?;
    let t1 = sys.getattr("stderr")?.call_method0("isatty")?;
    if !t1.is_truthy()? {
        return Ok(t1.unbind());
    }
    let os = cli.getattr("os")?;
    let t2 = os
        .getattr("environ")?
        .call_method1("get", ("NO_COLOR",))?;
    if !t2.is_none() {
        return Ok(pyo3::types::PyBool::new(py, false)
            .to_owned()
            .into_any()
            .unbind());
    }
    let t3 = os
        .getattr("environ")?
        .call_method1("get", ("TERM",))?;
    Ok(t3
        .rich_compare("dumb", pyo3::pyclass::CompareOp::Ne)?
        .unbind())
}

/// Unpack one triple with exact errors.
fn unpack_trio_cli<'py>(
    item: &Bound<'py, PyAny>,
) -> PyResult<[Bound<'py, PyAny>; 3]> {
    let parts = crate::tpu::unpack_exact(item, 3)?;
    Ok([parts[0].clone(), parts[1].clone(), parts[2].clone()])
}

/// Unpack one 4-tuple with exact errors.
fn unpack_quad_cli<'py>(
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

/// Unpack one pair with exact errors.
fn unpack_pair_cli<'py>(
    item: &Bound<'py, PyAny>,
) -> PyResult<[Bound<'py, PyAny>; 2]> {
    let parts = crate::tpu::unpack_exact(item, 2)?;
    Ok([parts[0].clone(), parts[1].clone()])
}

/// Bind (data, path, symbols, log, solve_budget_s=3600.0) exactly.
fn bind_main_program_text<'py>(
    py: Python<'py>,
    args: &Bound<'py, PyAny>,
    kwargs: Option<&Bound<'py, PyAny>>,
) -> PyResult<[Bound<'py, PyAny>; 5]> {
    let names = ["data", "path", "symbols", "log", "solve_budget_s"];
    let pargs: Vec<Bound<PyAny>> = args.try_iter()?.collect::<PyResult<_>>()?;
    if pargs.len() > 5 {
        return Err(pyo3::exceptions::PyTypeError::new_err(format!(
            "_main_program_text() takes from 4 to 5 positional arguments but {} were given",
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
            let kv = unpack_pair_cli(&item)?;
            let k = &kv[0];
            let v = &kv[1];
            let ks: String = k.extract().map_err(|_| {
                pyo3::exceptions::PyTypeError::new_err(
                    "keywords must be strings",
                )
            })?;
            match names.iter().position(|n| *n == ks) {
                None => {
                    return Err(pyo3::exceptions::PyTypeError::new_err(
                        format!(
                            "_main_program_text() got an unexpected keyword argument '{ks}'"
                        ),
                    ));
                }
                Some(pos) => {
                    if out[pos].is_some() {
                        return Err(
                            pyo3::exceptions::PyTypeError::new_err(
                                format!(
                                    "_main_program_text() got multiple values for argument '{ks}'"
                                ),
                            ),
                        );
                    }
                    out[pos] = Some(v.clone());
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
                let head: Vec<String> =
                    missing[..missing.len() - 1]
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
            "_main_program_text() missing {} required positional argument{s}: {listed}",
            missing.len()
        )));
    }
    if out[4].is_none() {
        out[4] = Some(3600.0f64.into_pyobject(py)?.into_any());
    }
    Ok([
        out[0].clone().unwrap(),
        out[1].clone().unwrap(),
        out[2].clone().unwrap(),
        out[3].clone().unwrap(),
        out[4].clone().unwrap(),
    ])
}

/// `cli._main_program_text` twin: main program source of a bundle.
#[pyfunction]
#[pyo3(signature = (*args, **kwargs))]
fn main_program_text(
    py: Python<'_>,
    args: &Bound<PyAny>,
    kwargs: Option<&Bound<PyAny>>,
) -> PyResult<Py<PyAny>> {
    let bound = bind_main_program_text(py, args, kwargs)?;
    let [data, path, symbols, log, solve_budget_s] = bound;
    let (data, path, symbols, log, solve_budget_s) =
        (&data, &path, &symbols, &log, &solve_budget_s);
    let cli = py.import("tpdecomp.cli")?;
    let art = cli.getattr("detect")?.call1((data,))?;
    if !art.getattr("kind")?.eq("exe")?
        || !art.getattr("version")?.eq("7.0")?
    {
        if art.getattr("kind")?.eq("tpu")? {
            let sibs = cli.getattr("_sibling_tpus")?.call1((path,))?;
            let pair = unpack_pair_cli(&sibs)?;
            let skipped = &pair[1];
            for item in skipped.try_iter()? {
                let item = item?;
                let fr = unpack_pair_cli(&item)?;
                let builtins = py.import("builtins")?;
                let f0 =
                    builtins.call_method1("format", (&fr[0], ""))?;
                let f1 =
                    builtins.call_method1("format", (&fr[1], ""))?;
                let msg = "tpdecomp: skipping sibling "
                    .into_pyobject(py)?
                    .into_any()
                    .add(&f0)?
                    .add(": ".into_pyobject(py)?.into_any())?
                    .add(&f1)?;
                let kwargs = pyo3::types::PyDict::new(py);
                kwargs.set_item(
                    "file",
                    cli.getattr("sys")?.getattr("stderr")?,
                )?;
                builtins.call_method("print", (msg,), Some(&kwargs))?;
            }
            let kwargs = pyo3::types::PyDict::new(py);
            kwargs.set_item("far_names", symbols)?;
            kwargs.set_item("progress", log)?;
            kwargs.set_item("siblings", pair[0].clone())?;
            kwargs.set_item("solve_budget_s", solve_budget_s)?;
            return Ok(cli
                .getattr("reconstruct")?
                .call((data, path), Some(&kwargs))?
                .unbind());
        }
        let kwargs = pyo3::types::PyDict::new(py);
        kwargs.set_item("far_names", symbols)?;
        kwargs.set_item("progress", log)?;
        return Ok(cli
            .getattr("reconstruct")?
            .call((data, path), Some(&kwargs))?
            .unbind());
    }
    let kwargs = pyo3::types::PyDict::new(py);
    kwargs.set_item("far_names", symbols)?;
    kwargs.set_item("progress", log)?;
    let files = cli
        .getattr("reconstruct_bundle")?
        .call((data, path), Some(&kwargs))?;
    Ok(files
        .get_item(
            cli.getattr("main_program_file")?.call1((path,))?,
        )?
        .unbind())
}

/// Bind (original, rebuilt, directory, color, kind="EXE") exactly.
fn bind_report_byte_perfect<'py>(
    py: Python<'py>,
    args: &Bound<'py, PyAny>,
    kwargs: Option<&Bound<'py, PyAny>>,
) -> PyResult<[Bound<'py, PyAny>; 5]> {
    let names = ["original", "rebuilt", "directory", "color", "kind"];
    let pargs: Vec<Bound<PyAny>> = args.try_iter()?.collect::<PyResult<_>>()?;
    if pargs.len() > 5 {
        return Err(pyo3::exceptions::PyTypeError::new_err(format!(
            "_report_byte_perfect() takes from 4 to 5 positional arguments but {} were given",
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
            let kv = unpack_pair_cli(&item)?;
            let k = &kv[0];
            let v = &kv[1];
            let ks: String = k.extract().map_err(|_| {
                pyo3::exceptions::PyTypeError::new_err(
                    "keywords must be strings",
                )
            })?;
            match names.iter().position(|n| *n == ks) {
                None => {
                    return Err(pyo3::exceptions::PyTypeError::new_err(
                        format!(
                            "_report_byte_perfect() got an unexpected keyword argument '{ks}'"
                        ),
                    ));
                }
                Some(pos) => {
                    if out[pos].is_some() {
                        return Err(
                            pyo3::exceptions::PyTypeError::new_err(
                                format!(
                                    "_report_byte_perfect() got multiple values for argument '{ks}'"
                                ),
                            ),
                        );
                    }
                    out[pos] = Some(v.clone());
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
                let head: Vec<String> =
                    missing[..missing.len() - 1]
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
            "_report_byte_perfect() missing {} required positional argument{s}: {listed}",
            missing.len()
        )));
    }
    if out[4].is_none() {
        out[4] = Some("EXE".into_pyobject(py)?.into_any());
    }
    Ok([
        out[0].clone().unwrap(),
        out[1].clone().unwrap(),
        out[2].clone().unwrap(),
        out[3].clone().unwrap(),
        out[4].clone().unwrap(),
    ])
}

/// `cli._report_byte_perfect` twin: announce an exact rebuild.
#[pyfunction]
#[pyo3(signature = (*args, **kwargs))]
fn report_byte_perfect(
    py: Python<'_>,
    args: &Bound<PyAny>,
    kwargs: Option<&Bound<PyAny>>,
) -> PyResult<()> {
    let bound = bind_report_byte_perfect(py, args, kwargs)?;
    let [original, rebuilt, directory, color, kind] = bound;
    let (original, rebuilt, directory, color, kind) =
        (&original, &rebuilt, &directory, &color, &kind);
    let cli = py.import("tpdecomp.cli")?;
    let builtins = py.import("builtins")?;
    let hashlib = cli.getattr("hashlib")?;
    let orig_sha = hashlib
        .call_method1("sha256", (original,))?
        .call_method0("hexdigest")?;
    let new_sha = hashlib
        .call_method1("sha256", (rebuilt,))?
        .call_method0("hexdigest")?;
    let head = "Decompiled byte-perfect."
        .into_pyobject(py)?
        .into_any();
    let head = if color.is_truthy()? {
        cli.getattr("_hue_text")?.call1((
            head,
            cli.getattr("_CLEAN_HUE_INDEX")?,
        ))?
    } else {
        head
    };
    let kwargs = pyo3::types::PyDict::new(py);
    kwargs.set_item("file", cli.getattr("sys")?.getattr("stderr")?)?;
    builtins.call_method("print", (head,), Some(&kwargs))?;
    if directory.is_none() {
        return Ok(());
    }
    let op = py.import("operator")?;
    let dest =
        op.call_method1("truediv", (directory, "byte-perfect.txt"))?;
    let kf = builtins.call_method1("format", (kind, ""))?;
    let kf2 = builtins.call_method1("format", (kind, ""))?;
    let text = "SHA256 "
        .into_pyobject(py)?
        .into_any()
        .add(&kf)?
        .add(" source: ".into_pyobject(py)?.into_any())?
        .add(&orig_sha)?
        .add("\n".into_pyobject(py)?.into_any())?
        .add("SHA256 ".into_pyobject(py)?.into_any())?
        .add(&kf2)?
        .add(" decomp: ".into_pyobject(py)?.into_any())?
        .add(&new_sha)?
        .add("\n".into_pyobject(py)?.into_any())?;
    let wkwargs = pyo3::types::PyDict::new(py);
    wkwargs.set_item("encoding", "ascii")?;
    dest.call_method("write_text", (text,), Some(&wkwargs))?;
    Ok(())
}

/// `cli._object_marker` twin: binary-object note for a bundle file.
#[pyfunction]
fn object_marker(
    py: Python<'_>,
    files: &Bound<PyAny>,
    filename: &Bound<PyAny>,
) -> PyResult<Py<PyAny>> {
    let ledger = py.import("tpdecomp.ledger")?;
    let patch_tag_name = ledger.getattr("patch_tag_name")?;
    let tpu_side_text = ledger.getattr("tpu_side_text")?;
    let builtins = py.import("builtins")?;
    if filename.call_method1("endswith", (".TPU",))?.is_truthy()?
        && files
            .call_method1("get", (filename,))?
            .is_instance_of::<pyo3::types::PyBytes>()
    {
        let stem = filename.get_item(
            builtins
                .getattr("slice")?
                .call1((py.None(), -4, py.None()))?,
        )?;
        let side = tpu_side_text.call1((files, stem))?;
        if filename.eq("SYSTEM.TPU")?
            && ledger.getattr("system_link_text")?.call1((files,))?.is_truthy()?
        {
            return Ok(ledger.getattr("system_layout_marker")?.call1((files,))?.unbind());
        }
        let tag = patch_tag_name.call1((side.clone(),))?;
        if !tag.is_none() {
            let tf = builtins.call_method1("format", (tag, ""))?;
            return Ok("[TPU == "
                .into_pyobject(py)?
                .into_any()
                .add(&tf)?
                .add(" patch]".into_pyobject(py)?.into_any())?
                .unbind());
        }
        if side.contains("tpdecomp init-entry:")? {
            return Ok("[TPU: init]"
                .into_pyobject(py)?
                .into_any()
                .unbind());
        }
        return Ok("[TPU]".into_pyobject(py)?.into_any().unbind());
    }
    if filename.call_method1("endswith", (".PAS",))?.is_truthy()? {
        let obj = filename
            .get_item(
                builtins
                    .getattr("slice")?
                    .call1((py.None(), -4, py.None()))?,
            )?
            .add(".OBJ")?;
        if files.contains(&obj)? {
            let cli = py.import("tpdecomp.cli")?;
            let name = cli
                .getattr("doc_only_name")?
                .call1((files.get_item(filename)?,))?;
            if !name.is_none() {
                let nf =
                    builtins.call_method1("format", (name, ""))?;
                return Ok("[PAS+OBJ == "
                    .into_pyobject(py)?
                    .into_any()
                    .add(&nf)?
                    .add(" equiv]".into_pyobject(py)?.into_any())?
                    .unbind());
            }
            return Ok(cli
                .getattr("unit_stock_marker")?
                .call1((files.get_item(filename)?,))?
                .unbind());
        }
    }
    let text = files.call_method1("get", (filename,))?;
    if filename.call_method1("endswith", (".PAS",))?.is_truthy()?
        && text.is_instance_of::<pyo3::types::PyString>()
    {
        let cli = py.import("tpdecomp.cli")?;
        if !cli
            .getattr("tpu_symbols_source")?
            .call1((text,))?
            .is_none()
        {
            return Ok("[symbol names from TPU]"
                .into_pyobject(py)?
                .into_any()
                .unbind());
        }
    }
    Ok("".into_pyobject(py)?.into_any().unbind())
}

/// `cli._offer_stock_patches` twin: record stock patches, maybe ask.
#[pyfunction]
fn offer_stock_patches(
    py: Python<'_>,
    data: &Bound<PyAny>,
    accept: &Bound<PyAny>,
) -> PyResult<f64> {
    let stockunits = py.import("tpdecomp.stockunits")?;
    let build_patch_record =
        stockunits.getattr("build_patch_record")?;
    let find_matching_record =
        stockunits.getattr("find_matching_record")?;
    let scan_stock_windows =
        stockunits.getattr("scan_stock_windows")?;
    let stock_patches_dir =
        stockunits.getattr("stock_patches_dir")?;
    let stock_tpu_image =
        stockunits.getattr("stock_tpu_image")?;
    let write_stock_patch =
        stockunits.getattr("write_stock_patch")?;
    let cli = py.import("tpdecomp.cli")?;
    let builtins = py.import("builtins")?;
    let mut scans: Vec<Bound<PyAny>> = Vec::new();
    for s in scan_stock_windows.call1((data,))?.try_iter()? {
        let s = s?;
        if s.getattr("spans")?.is_truthy()? {
            scans.push(s);
        }
    }
    if scans.is_empty() {
        return Ok(0.0);
    }
    let mut waited: f64 = 0.0;
    for scan in scans {
        let mut lens: Vec<Bound<PyAny>> = Vec::new();
        for item in scan.getattr("spans")?.try_iter()? {
            let item = item?;
            let q = unpack_quad_cli(&item)?;
            lens.push(
                q[3].len()?.into_pyobject(py)?.into_any(),
            );
        }
        let total = builtins.call_method1(
            "sum",
            (pyo3::types::PyList::new(py, lens)?,),
        )?;
        let quad = match (|| -> PyResult<
            [Bound<PyAny>; 4],
        > {
            let v = stock_tpu_image.call1((
                scan.getattr("unit")?,
                scan.getattr("builds")?.get_item(0)?,
            ))?;
            unpack_quad_cli(&v)
        })() {
            Ok(q) => q,
            Err(e)
                if e.is_instance_of::<pyo3::exceptions::PyValueError>(
                    py,
                ) =>
            {
                let fu = builtins
                    .call_method1("format", (scan.getattr("unit")?, ""))?;
                let fe =
                    builtins.call_method1("format", (e.value(py), ""))?;
                let msg = "  patch skipped ("
                    .into_pyobject(py)?
                    .into_any()
                    .add(&fu)?
                    .add(": ".into_pyobject(py)?.into_any())?
                    .add(&fe)?
                    .add(")".into_pyobject(py)?.into_any())?;
                let kwargs = pyo3::types::PyDict::new(py);
                kwargs.set_item(
                    "file",
                    cli.getattr("sys")?.getattr("stderr")?,
                )?;
                builtins.call_method("print", (msg,), Some(&kwargs))?;
                continue;
            }
            Err(e) => return Err(e),
        };
        let stock_tpu = &quad[0];
        let source = &quad[1];
        let sha256 = &quad[2];
        let tpu_offset = &quad[3];
        let directory = stock_patches_dir
            .call1((scan.getattr("builds")?.get_item(0)?,))?;
        let text = match (|| -> PyResult<Bound<PyAny>> {
            let v = build_patch_record.call1((
                &scan,
                stock_tpu,
                source,
                sha256,
                tpu_offset,
            ))?;
            Ok(unpack_trio_cli(&v)?[1].clone())
        })() {
            Ok(t) => t,
            Err(e)
                if e.is_instance_of::<pyo3::exceptions::PyValueError>(
                    py,
                ) =>
            {
                let fu = builtins
                    .call_method1("format", (scan.getattr("unit")?, ""))?;
                let fe =
                    builtins.call_method1("format", (e.value(py), ""))?;
                let msg = "  patch skipped ("
                    .into_pyobject(py)?
                    .into_any()
                    .add(&fu)?
                    .add(": ".into_pyobject(py)?.into_any())?
                    .add(&fe)?
                    .add(")".into_pyobject(py)?.into_any())?;
                let kwargs = pyo3::types::PyDict::new(py);
                kwargs.set_item(
                    "file",
                    cli.getattr("sys")?.getattr("stderr")?,
                )?;
                builtins.call_method("print", (msg,), Some(&kwargs))?;
                continue;
            }
            Err(e) => return Err(e),
        };
        if !find_matching_record
            .call1((
                &directory,
                scan.getattr("unit")?.call_method0("lower")?,
                &text,
            ))?
            .is_none()
        {
            continue;
        }
        let fu =
            builtins.call_method1("format", (scan.getattr("unit")?, ""))?;
        let fb = builtins.call_method1(
            "format",
            (scan.getattr("block")?, ""),
        )?;
        let fn_ = builtins.call_method1(
            "format",
            (
                scan.getattr("spans")?.len()?.into_pyobject(py)?,
                "",
            ),
        )?;
        let ft = builtins.call_method1("format", (&total, ""))?;
        let fp = builtins.call_method1(
            "format",
            (scan.getattr("paragraph")?, "04X"),
        )?;
        let question = "Stock patch detected: "
            .into_pyobject(py)?
            .into_any()
            .add(&fu)?
            .add(" block ".into_pyobject(py)?.into_any())?
            .add(&fb)?
            .add(", ".into_pyobject(py)?.into_any())?
            .add(&fn_)?
            .add(" spans ".into_pyobject(py)?.into_any())?
            .add("(")?
            .add(&ft)?
            .add(" bytes) at ".into_pyobject(py)?.into_any())?
            .add(&fp)?
            .add("h. Create patch entry? [y/N] "
                .into_pyobject(py)?
                .into_any())?;
        let py_false = pyo3::types::PyBool::new(py, false);
        if accept.is(&py_false) {
            let fu = builtins
                .call_method1("format", (scan.getattr("unit")?, ""))?;
            let fb = builtins.call_method1(
                "format",
                (scan.getattr("block")?, ""),
            )?;
            let ft = builtins.call_method1("format", (&total, ""))?;
            let msg = "  patch available: "
                .into_pyobject(py)?
                .into_any()
                .add(&fu)?
                .add(" block ".into_pyobject(py)?.into_any())?
                .add(&fb)?
                .add(" (".into_pyobject(py)?.into_any())?
                .add(&ft)?
                .add(" bytes); -y records it"
                    .into_pyobject(py)?
                    .into_any())?;
            let kwargs = pyo3::types::PyDict::new(py);
            kwargs.set_item(
                "file",
                cli.getattr("sys")?.getattr("stderr")?,
            )?;
            builtins.call_method("print", (msg,), Some(&kwargs))?;
            continue;
        }
        if accept.is_none() {
            if !cli
                .getattr("sys")?
                .getattr("stdin")?
                .call_method0("isatty")?
                .is_truthy()?
            {
                let fu = builtins.call_method1(
                    "format",
                    (scan.getattr("unit")?, ""),
                )?;
                let fb = builtins.call_method1(
                    "format",
                    (scan.getattr("block")?, ""),
                )?;
                let ft =
                    builtins.call_method1("format", (&total, ""))?;
                let msg = "  patch available: "
                    .into_pyobject(py)?
                    .into_any()
                    .add(&fu)?
                    .add(" block ".into_pyobject(py)?.into_any())?
                    .add(&fb)?
                    .add(" (".into_pyobject(py)?.into_any())?
                    .add(&ft)?
                    .add(" bytes); -y records it"
                        .into_pyobject(py)?
                        .into_any())?;
                let kwargs = pyo3::types::PyDict::new(py);
                kwargs.set_item(
                    "file",
                    cli.getattr("sys")?.getattr("stderr")?,
                )?;
                builtins.call_method("print", (msg,), Some(&kwargs))?;
                continue;
            }
            let fq = builtins.call_method1("format", (&question, ""))?;
            let msg = "  "
                .into_pyobject(py)?
                .into_any()
                .add(&fq)?;
            let kwargs = pyo3::types::PyDict::new(py);
            kwargs.set_item("end", "")?;
            kwargs.set_item(
                "file",
                cli.getattr("sys")?.getattr("stderr")?,
            )?;
            kwargs.set_item("flush", true)?;
            builtins.call_method("print", (msg,), Some(&kwargs))?;
            let time = cli.getattr("time")?;
            let asked: f64 =
                time.call_method0("monotonic")?.extract()?;
            let answer = cli
                .getattr("sys")?
                .getattr("stdin")?
                .call_method0("readline")?
                .call_method0("strip")?
                .call_method0("lower")?;
            let now: f64 =
                time.call_method0("monotonic")?.extract()?;
            waited += now - asked;
            if !answer.eq("y")? && !answer.eq("yes")? {
                continue;
            }
        }
        let trio = match (|| -> PyResult<
            [Bound<PyAny>; 3],
        > {
            let v = write_stock_patch.call1((
                &directory,
                &scan,
                stock_tpu,
                source,
                sha256,
                tpu_offset,
            ))?;
            unpack_trio_cli(&v)
        })() {
            Ok(t) => t,
            Err(e)
                if e.is_instance_of::<pyo3::exceptions::PyValueError>(
                    py,
                ) =>
            {
                let fu = builtins.call_method1(
                    "format",
                    (scan.getattr("unit")?, ""),
                )?;
                let fe =
                    builtins.call_method1("format", (e.value(py), ""))?;
                let msg = "  patch skipped ("
                    .into_pyobject(py)?
                    .into_any()
                    .add(&fu)?
                    .add(": ".into_pyobject(py)?.into_any())?
                    .add(&fe)?
                    .add(")".into_pyobject(py)?.into_any())?;
                let kwargs = pyo3::types::PyDict::new(py);
                kwargs.set_item(
                    "file",
                    cli.getattr("sys")?.getattr("stderr")?,
                )?;
                builtins.call_method("print", (msg,), Some(&kwargs))?;
                continue;
            }
            Err(e) => return Err(e),
        };
        let fp = builtins.call_method1("format", (&trio[0], ""))?;
        let ft = builtins.call_method1("format", (&trio[1], ""))?;
        let fd = builtins.call_method1(
            "format",
            (directory.getattr("name")?, ""),
        )?;
        let msg = "  patch recorded: "
            .into_pyobject(py)?
            .into_any()
            .add(&fd)?
            .add("/".into_pyobject(py)?.into_any())?
            .add(&fp)?
            .add(" + ".into_pyobject(py)?.into_any())?
            .add(&ft)?;
        let kwargs = pyo3::types::PyDict::new(py);
        kwargs.set_item(
            "file",
            cli.getattr("sys")?.getattr("stderr")?,
        )?;
        builtins.call_method("print", (msg,), Some(&kwargs))?;
    }
    Ok(waited)
}

/// `census.get(filename)` through the mapping protocol, with the
/// minted-TPU fallback onto the wrapper's PAS census entry.
fn census_get<'py>(
    census: Option<&Bound<'py, PyAny>>,
    filename: &str,
) -> PyResult<Option<Bound<'py, PyAny>>> {
    let census = match census {
        Some(c) => c,
        None => return Ok(None),
    };
    let hit = census.call_method1("get", (filename,))?;
    if !hit.is_none() {
        return Ok(Some(hit));
    }
    if filename.ends_with(".TPU") {
        let base = &filename[..filename.len() - 4];
        let hit = census.call_method1("get", (&format!("{base}.PAS"),))?;
        if !hit.is_none() {
            return Ok(Some(hit));
        }
    }
    Ok(None)
}

/// `converted, total, _ = hit` with exact unpack errors.
fn unpack_census<'py>(
    hit: &Bound<'py, PyAny>,
) -> PyResult<(Bound<'py, PyAny>, Bound<'py, PyAny>)> {
    let parts = crate::tpu::unpack_exact(hit, 3)?;
    Ok((parts[0].clone(), parts[1].clone()))
}

/// `fn, hit = pair` with exact unpack errors (the blocked set).
fn unpack_pair(
    pair: Bound<'_, PyAny>,
) -> PyResult<(Bound<'_, PyAny>, Bound<'_, PyAny>)> {
    let parts = crate::tpu::unpack_exact(&pair, 2)?;
    Ok((parts[0].clone(), parts[1].clone()))
}

/// `cli._bundle_table` twin: per-file table lines on stderr.
#[pyfunction]
#[pyo3(signature = (files, rows, color = false, census = None))]
fn bundle_table(
    py: Python<'_>,
    files: &Bound<'_, PyAny>,
    rows: Option<&Bound<'_, PyAny>>,
    color: bool,
    census: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    // NOTE: seams resolve where `_py` binds them: `tpu_shadowed`
    // via `tpdecomp.ledger` (a function-local import there), the
    // rest via `tpdecomp.cli` (module-top imports), so
    // monkeypatches land identically.
    let cli = py.import("tpdecomp.cli")?;
    let shadowed = py
        .import("tpdecomp.ledger")?
        .getattr("tpu_shadowed")?;
    let code_ratio_fn = cli.getattr("code_ratio")?;
    let marker_fn = cli.getattr("_object_marker")?;
    let shim_fn = cli.getattr("stdlib_shim")?;
    let doc_only_fn = cli.getattr("doc_only_name")?;
    // NOTE: filenames are typed str (the bundle map only ever
    // holds str keys); every lookup below dispatches through
    // the mapping protocol exactly like `_py`.
    let mut names: Vec<String> = Vec::new();
    for key in files.try_iter()? {
        let key = key?;
        let is_pas: bool = key
            .getattr("endswith")?
            .call1((".PAS",))?
            .extract()?;
        // NOTE: same short-circuit as the `or` in `_py`: a
        // shadowed .PAS still evaluates the .TPU clause.
        let mut pushed = false;
        if is_pas {
            let fn_: String = key.extract()?;
            if !shadowed
                .call1((fn_.as_str(), files))?
                .extract::<bool>()?
            {
                names.push(fn_);
                pushed = true;
            }
        }
        if !pushed {
            let is_tpu: bool = key
                .getattr("endswith")?
                .call1((".TPU",))?
                .extract()?;
            if is_tpu {
                let underscored: bool = key
                    .getattr("startswith")?
                    .call1(("_",))?
                    .extract()?;
                if !underscored {
                    let content =
                        files.call_method1("__getitem__", (key.clone(),))?;
                    if content.is_instance_of::<pyo3::types::PyBytes>() {
                        names.push(key.extract::<String>()?);
                    }
                }
            }
        }
    }
    names.sort();
    // NOTE: two passes like `_py` (a generator exhausts partway).
    let mut by_row: HashMap<String, Py<PyAny>> = HashMap::new();
    if let Some(r) = rows {
        if r.is_truthy()? {
            for row in r.try_iter()? {
                let row = row?;
                let filename: String = row.getattr("filename")?.extract()?;
                by_row.insert(filename, row.unbind());
            }
        }
    }
    let mut extra: Vec<String> = Vec::new();
    if let Some(r) = rows {
        if r.is_truthy()? {
            for row in r.try_iter()? {
                let row = row?;
                let filename: String = row.getattr("filename")?.extract()?;
                let present: bool = files
                    .call_method1("__contains__", (filename.as_str(),))?
                    .extract()?;
                if !present {
                    extra.push(filename);
                }
            }
        }
    }
    // NOTE: falsy census behaves as {} (`or` evaluates once).
    let census: Option<Bound<'_, PyAny>> = match census {
        Some(c) if c.is_truthy()? => Some(c.clone()),
        _ => None,
    };
    let mut keyed: Vec<((bool, i64, String), String)> = Vec::new();
    for filename in names.into_iter().chain(extra.into_iter()) {
        let para: Option<i64> = match by_row.get(&filename) {
            Some(r) => r.bind(py).getattr("linked_para")?.extract()?,
            None => None,
        };
        keyed.push((
            (para.is_none(), para.unwrap_or(0), filename.clone()),
            filename,
        ));
    }
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    let order: Vec<String> = keyed.into_iter().map(|(_, f)| f).collect();

    // NOTE: lazy row reads in `_py` touch order: the keyed
    // loop reads linked_para only, the pre-pass reads the four
    // width fields (never content_diffs, so a census error wins
    // over a missing diffs field exactly like `_py`), the body
    // builds one cached view per row, the paint reuses it.
    let mut views: HashMap<String, Option<RowView>> = HashMap::new();

    // NOTE: per-side width pre-pass over `order` (the slashes
    // align top-to-bottom); the pre-pass subscripts hit[0]/[1]
    // while the body unpacks, exactly like `_py`.
    let mut orig_w = 0usize;
    let mut linked_w = 0usize;
    let mut reloc_o_w = 0usize;
    let mut reloc_n_w = 0usize;
    let mut spans_c_w = 0usize;
    let mut spans_t_w = 0usize;
    for filename in &order {
        if let Some(rb) = by_row.get(filename) {
            let bound = rb.bind(py);
            let orig = bound.getattr("orig_size")?.unbind();
            let linked = bound.getattr("linked_size")?.unbind();
            let reloc_o = bound.getattr("orig_relocs")?.unbind();
            let reloc_n = bound.getattr("new_relocs")?.unbind();
            orig_w = orig_w.max(cell(py, &orig)?.chars().count());
            linked_w = linked_w.max(cell(py, &linked)?.chars().count());
            reloc_o_w = reloc_o_w.max(cell(py, &reloc_o)?.chars().count());
            reloc_n_w = reloc_n_w.max(cell(py, &reloc_n)?.chars().count());
        }
        if let Some(hit) = census_get(census.as_ref(), filename)? {
            spans_c_w = spans_c_w.max(
                hit.get_item(0)?.str()?.to_string().chars().count(),
            );
            spans_t_w = spans_t_w.max(
                hit.get_item(1)?.str()?.to_string().chars().count(),
            );
        }
    }

    let file_text = |filename: &str| -> PyResult<Option<Bound<'_, PyAny>>> {
        let present: bool = files
            .call_method1("__contains__", (filename,))?
            .extract()?;
        if !present {
            return Ok(None);
        }
        let content = files.call_method1("__getitem__", (filename,))?;
        if content.is_instance_of::<pyo3::types::PyString>() {
            Ok(Some(content))
        } else {
            Ok(None)
        }
    };

    let mut body: Vec<(Vec<String>, String)> = Vec::new();
    for filename in &order {
        // NOTE: code_ratio runs before the row fields are read
        // (error precedence matches `_py`).
        let counts: Option<(i64, i64)> = match file_text(filename)? {
            Some(t) => Some(code_ratio_counts(&code_ratio_fn, &t)?),
            None => None,
        };
        let row: Option<RowView> = match by_row.get(filename) {
            Some(rb) => Some(row_view(&rb.bind(py))?),
            None => None,
        };
        let ledger: Vec<String> = match &row {
            None => vec![
                "-".to_string(),
                "-".to_string(),
                "-".to_string(),
                "-".to_string(),
            ],
            Some(rv) => {
                let reloc_cell = if rv.orig_relocs.bind(py).is_none()
                    && rv.new_relocs.bind(py).is_none()
                {
                    pad_left("-", reloc_o_w + 3 + reloc_n_w)
                } else {
                    format!(
                        "{} / {}",
                        pad_left(&cell(py, &rv.orig_relocs)?, reloc_o_w),
                        pad_left(&cell(py, &rv.new_relocs)?, reloc_n_w)
                    )
                };
                vec![
                    format!(
                        "{} / {}",
                        pad_left(&cell(py, &rv.orig_size)?, orig_w),
                        pad_left(&cell(py, &rv.linked_size)?, linked_w)
                    ),
                    match rv.linked_para {
                        Some(p) => format!("{p:04X}"),
                        None => "-".to_string(),
                    },
                    cell(py, &rv.content_diffs)?,
                    reloc_cell,
                ]
            }
        };
        views.insert(filename.clone(), row);
        let spans = match census_get(census.as_ref(), filename)? {
            Some(hit) => {
                let (c, t) = unpack_census(&hit)?;
                format!(
                    "{} / {}",
                    pad_left(&c.str()?.to_string(), spans_c_w),
                    pad_left(&t.str()?.to_string(), spans_t_w)
                )
            }
            None => "-".to_string(),
        };
        let marker: String =
            marker_fn.call1((files, filename.as_str()))?.extract()?;
        // A wrapper only declares its OBJ: a linked one lifted
        // nothing, a documentary one adds no code to the link.
        let counts = match counts {
            Some(_) if marker.starts_with("[PAS+OBJ") => {
                let text = files.call_method1("__getitem__", (filename.as_str(),))?;
                if doc_only_fn.call1((text,))?.is_none() { Some((0, 0)) } else { None }
            }
            counts => counts,
        };
        let cells = match counts {
            Some((p, a)) => {
                let total = p.checked_add(a).ok_or_else(|| {
                    PyOverflowError::new_err("pascal + asm exceeds i64")
                })?;
                let share = if total != 0 {
                    100.0 * p as f64 / total as f64
                } else {
                    0.0
                };
                vec![
                    filename.clone(),
                    p.to_string(),
                    a.to_string(),
                    format!("{share:.1}"),
                    ledger[0].clone(),
                    ledger[1].clone(),
                    ledger[2].clone(),
                    ledger[3].clone(),
                    spans,
                ]
            }
            _ => vec![
                filename.clone(),
                "-".to_string(),
                "-".to_string(),
                "-".to_string(),
                ledger[0].clone(),
                ledger[1].clone(),
                ledger[2].clone(),
                ledger[3].clone(),
                spans,
            ],
        };
        body.push((cells, marker));
    }

    let header = vec![
        "file",
        "pas",
        "asm",
        "%pas",
        "size orig/link",
        "para",
        "diffs",
        "relocs",
        "spans",
    ];
    // NOTE: a real Python set (unhashable keys and exotic
    // equality behave exactly like the comprehension in `_py`).
    let blocked = PySet::empty(py)?;
    if let Some(census) = census.as_ref() {
        let items = census.call_method0("items")?;
        for pair in items.try_iter()? {
            let (k, v) = unpack_pair(pair?)?;
            if !v.get_item(2)?.is_none() {
                blocked.add(k)?;
            }
        }
    }
    let mut widths: Vec<usize> =
        header.iter().map(|c| c.chars().count()).collect();
    for (cells, _) in &body {
        for (pos, cell) in cells.iter().enumerate() {
            widths[pos] = widths[pos].max(cell.chars().count());
        }
    }
    let stderr = py.import("sys")?.getattr("stderr")?;
    let mut lines: Vec<String> = vec![format!(
        "  {}",
        header
            .iter()
            .enumerate()
            .map(|(pos, cell)| if pos == 0 {
                pad_right(cell, widths[pos])
            } else {
                pad_left(cell, widths[pos])
            })
            .collect::<Vec<_>>()
            .join("  ")
    )];

    let shim_at = |filename: &str| -> PyResult<Option<(String, bool)>> {
        let content = files.call_method1("get", (filename,))?;
        if content.is_none()
            || !content.is_instance_of::<pyo3::types::PyString>()
        {
            return Ok(None);
        }
        Ok(shim_fn.call1((content,))?.extract()?)
    };

    for (cells, marker) in &body {
        let filename = cells[0].trim().to_string();
        let row = views.get(&filename).and_then(|o| o.as_ref());
        if color {
            // NOTE: `_white_row` probes the shim even when the
            // row is missing (stdlib_shim errors surface first).
            let shimmed = shim_at(&filename)?
                .is_some_and(|(_, demoted)| demoted);
            let use_white = shimmed
                || match row {
                    Some(rv) => {
                        rv.orig_size.bind(py).is_none()
                            && filename.to_lowercase() == "system"
                    }
                    None => false,
                };
            if use_white {
                let painted: Vec<String> = cells
                    .iter()
                    .enumerate()
                    .map(|(pos, cell)| {
                        let padded = if pos == 0 {
                            pad_right(cell, widths[pos])
                        } else {
                            pad_left(cell, widths[pos])
                        };
                        white(&padded)
                    })
                    .collect();
                let mut line = format!("  {}", painted.join("  "));
                if !marker.is_empty() {
                    line += &format!("  {}", white(marker));
                }
                lines.push(line);
                continue;
            }
            if filename.ends_with(".TPU") {
                let mut painted: Vec<String> = Vec::new();
                for (pos, cell) in cells.iter().enumerate() {
                    let padded = if pos == 0 {
                        pad_right(cell, widths[pos])
                    } else {
                        pad_left(cell, widths[pos])
                    };
                    painted.push(hue_text_const(&padded, TPU_HUE_INDEX)?);
                }
                let mut line = format!("  {}", painted.join("  "));
                if !marker.is_empty() {
                    line += &format!(
                        "  {}",
                        hue_text_const(marker, TPU_HUE_INDEX)?
                    );
                }
                lines.push(line);
                continue;
            }
        }
        let mut painted: Vec<String> = Vec::new();
        for (pos, cell) in cells.iter().enumerate() {
            let padded = if pos == 0 {
                pad_right(cell, widths[pos])
            } else {
                pad_left(cell, widths[pos])
            };
            if pos == 0 {
                if !color {
                    painted.push(padded);
                    continue;
                }
                let name = cell.trim().to_string();
                let row2 = views.get(&name).and_then(|o| o.as_ref());
                let shim = shim_at(&name)?;
                let system_shim =
                    shim.as_ref().is_some_and(|(lib, _)| lib == "System");
                let red = match row2 {
                    Some(rv) => {
                        size_is_red(py, rv)?
                            || diffs_is_red(py, rv)?
                            || relocs_is_red(py, rv, system_shim)?
                    }
                    None => false,
                };
                if red {
                    painted.push(hue_text_const(&padded, BLOCKED_HUE_INDEX)?);
                } else if cells[3] == "100.0" && !marker.starts_with("[PAS+OBJ") {
                    painted.push(hue_text_const(&padded, CLEAN_HUE_INDEX)?);
                } else {
                    painted.push(hue_text_const(&padded, NUMBER_HUE_INDEX)?);
                }
                continue;
            }
            if !color {
                painted.push(padded);
                continue;
            }
            if pos == 8 {
                // NOTE: keyed by the filename cell (cells[0]), and
                // the painter lookup takes no TPU fallback (`_py`
                // line 356 is a plain `.get`).
                if blocked.contains(cells[0].trim())? {
                    painted.push(hue_text_const(&padded, BLOCKED_HUE_INDEX)?);
                    continue;
                }
                if let Some(census) = census.as_ref() {
                    let hit =
                        census.call_method1("get", (cells[0].trim(),))?;
                    if !hit.is_none()
                        && hit.get_item(0)?.eq(hit.get_item(1)?)?
                    {
                        painted.push(hue_text_const(&padded, CLEAN_HUE_INDEX)?);
                        continue;
                    }
                }
            } else if pos == 3 && cell == "100.0" && !marker.starts_with("[PAS+OBJ") {
                painted.push(hue_text_const(&padded, CLEAN_HUE_INDEX)?);
                continue;
            } else if pos == 3 && cell != "100.0" && cell != "-" {
                painted.push(hue_text_const(&padded, BLOCKED_HUE_INDEX)?);
                continue;
            } else if (pos == 1 || pos == 2)
                && cells[2] == "0"
                && cells[3] == "100.0"
                && !marker.starts_with("[PAS+OBJ")
                && !cells[0].trim().ends_with(".TPU")
            {
                painted.push(hue_text_const(&padded, CLEAN_HUE_INDEX)?);
                continue;
            } else if let Some(rv) = row {
                if pos == 4
                    && !rv.orig_size.bind(py).is_none()
                    && rv.orig_size.bind(py).eq(&rv.linked_size.bind(py))?
                {
                    painted.push(hue_text_const(&padded, CLEAN_HUE_INDEX)?);
                    continue;
                }
                if pos == 4 && size_is_red(py, rv)? {
                    painted.push(hue_text_const(&padded, BLOCKED_HUE_INDEX)?);
                    continue;
                }
                if pos == 6 {
                    if rv.content_diffs.bind(py).eq(0)? {
                        painted.push(hue_text_const(&padded, CLEAN_HUE_INDEX)?);
                        continue;
                    }
                    if diffs_is_red(py, rv)? {
                        painted.push(hue_text_const(&padded, BLOCKED_HUE_INDEX)?);
                        continue;
                    }
                }
                if pos == 7 {
                    let shim = shim_at(cells[0].trim())?;
                    let system_shim =
                        shim.as_ref().is_some_and(|(lib, _)| lib == "System");
                    if system_shim {
                        painted.push(hue_text_const(
                            &padded,
                            if rv.new_relocs.bind(py).eq(0)? {
                                CLEAN_HUE_INDEX
                            } else {
                                BLOCKED_HUE_INDEX
                            },
                        )?);
                        continue;
                    }
                    if rv.orig_relocs.bind(py).is_none()
                        && rv.new_relocs.bind(py).is_none()
                    {
                    } else if rv
                        .orig_relocs
                        .bind(py)
                        .eq(&rv.new_relocs.bind(py))?
                    {
                        painted.push(hue_text_const(&padded, CLEAN_HUE_INDEX)?);
                        continue;
                    } else if relocs_is_red(py, rv, system_shim)? {
                        painted.push(hue_text_const(&padded, BLOCKED_HUE_INDEX)?);
                        continue;
                    }
                }
            }
            painted.push(hue_text_const(&padded, NUMBER_HUE_INDEX)?);
        }
        let mut line = format!("  {}", painted.join("  "));
        if !marker.is_empty() {
            line += &format!("  {marker}");
        }
        lines.push(line);
    }
    for line in &lines {
        stderr.call_method1("write", (format!("{line}\n"),))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// bridge
// ---------------------------------------------------------------------------

pub mod bridge {
    use super::*;

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(hue_esc_full, m)?)?;
        m.add_function(wrap_pyfunction!(hue_esc, m)?)?;
        m.add_function(wrap_pyfunction!(hue_dot, m)?)?;
        m.add_function(wrap_pyfunction!(hue_text, m)?)?;
        m.add_function(wrap_pyfunction!(rainbow_text, m)?)?;
        m.add_function(wrap_pyfunction!(white, m)?)?;
        m.add_function(wrap_pyfunction!(dim, m)?)?;
        m.add_function(wrap_pyfunction!(paint_subject, m)?)?;
        m.add_function(wrap_pyfunction!(color_verbose, m)?)?;
        m.add_function(wrap_pyfunction!(report_ratio, m)?)?;
        m.add_function(wrap_pyfunction!(bundle_table, m)?)?;
        m.add_function(wrap_pyfunction!(cell_twin, m)?)?;
        m.add_function(wrap_pyfunction!(cyan_row, m)?)?;
        m.add_function(wrap_pyfunction!(size_is_red_twin, m)?)?;
        m.add_function(wrap_pyfunction!(diffs_is_red_twin, m)?)?;
        m.add_function(wrap_pyfunction!(relocs_is_red_twin, m)?)?;
        m.add_function(wrap_pyfunction!(shim_at_twin, m)?)?;
        m.add_function(wrap_pyfunction!(color_enabled, m)?)?;
        m.add_function(wrap_pyfunction!(main_program_text, m)?)?;
        m.add_function(wrap_pyfunction!(report_byte_perfect, m)?)?;
        m.add_function(wrap_pyfunction!(object_marker, m)?)?;
        m.add_function(wrap_pyfunction!(offer_stock_patches, m)?)?;
        m.add_function(wrap_pyfunction!(white_row, m)?)?;
        Ok(())
    }

    /// `cli._white_row` twin: ungradable bundle rows.
    #[pyfunction]
    fn white_row(
        py: Python<'_>,
        files: &Bound<PyAny>,
        row: &Bound<PyAny>,
        filename: &Bound<PyAny>,
    ) -> PyResult<bool> {
        let cli = py.import("tpdecomp.cli")?;
        let shim = cli
            .getattr("_shim_at")?
            .call1((files, filename))?;
        if !shim.is_none() && shim.get_item(1)?.is_truthy()? {
            return Ok(true);
        }
        Ok(!row.is_none()
            && row.getattr("orig_size")?.is_none()
            && filename.call_method0("lower")?.eq("system")?)
    }
}
