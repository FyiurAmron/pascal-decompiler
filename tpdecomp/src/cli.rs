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
    let parts: Vec<Bound<'_, PyAny>> = match value.try_iter() {
        Ok(it) => it.collect::<PyResult<_>>()?,
        Err(_) => {
            return Err(PyTypeError::new_err(format!(
                "cannot unpack non-iterable {} object",
                value.get_type().name()?
            )));
        }
    };
    if parts.len() != 2 {
        if parts.len() < 2 {
            return Err(PyValueError::new_err(format!(
                "not enough values to unpack (expected 2, got {})",
                parts.len()
            )));
        }
        return Err(PyValueError::new_err(format!(
            "too many values to unpack (expected 2, got {})",
            parts.len()
        )));
    }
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
    let parts: Vec<Bound<'_, PyAny>> = match hit.try_iter() {
        Ok(it) => it.collect::<PyResult<_>>()?,
        Err(_) => {
            return Err(PyTypeError::new_err(format!(
                "cannot unpack non-iterable {} object",
                hit.get_type().name()?
            )));
        }
    };
    if parts.len() != 3 {
        if parts.len() < 3 {
            return Err(PyValueError::new_err(format!(
                "not enough values to unpack (expected 3, got {})",
                parts.len()
            )));
        }
        return Err(PyValueError::new_err(format!(
            "too many values to unpack (expected 3, got {})",
            parts.len()
        )));
    }
    Ok((parts[0].clone(), parts[1].clone()))
}

/// `fn, hit = pair` with exact unpack errors (the blocked set).
fn unpack_pair(
    pair: Bound<'_, PyAny>,
) -> PyResult<(Bound<'_, PyAny>, Bound<'_, PyAny>)> {
    let parts: Vec<Bound<'_, PyAny>> = match pair.try_iter() {
        Ok(it) => it.collect::<PyResult<_>>()?,
        Err(_) => {
            return Err(PyTypeError::new_err(format!(
                "cannot unpack non-iterable {} object",
                pair.get_type().name()?
            )));
        }
    };
    if parts.len() != 2 {
        if parts.len() < 2 {
            return Err(PyValueError::new_err(format!(
                "not enough values to unpack (expected 2, got {})",
                parts.len()
            )));
        }
        return Err(PyValueError::new_err(format!(
            "too many values to unpack (expected 2, got {})",
            parts.len()
        )));
    }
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
        Ok(())
    }
}
