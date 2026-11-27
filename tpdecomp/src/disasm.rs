//! Disasm twin, batches D1a-D1b: tiny pure leaves (predicates,
//! spellers, matchers). `_has_pfx`, `_long_imm`,
//! `_value_operand`, `_char_literal`, `_bare_string_mnemonic`
//! and `_strip_bare_ptr` already have pinned twins (s6/s1a
//! probe exports) and route to those; the rest is fresh below.
//! Contracts: raw buffers are bytes-like (`Vec<u8>` takes bytes
//! and bytearray); id/reloc comparisons stay rich so exotic
//! field values compare exactly like `_py`; positions are i64
//! (guards compare in i128 so huge positions stay exact,
//! endpos values overflow loudly).

use pyo3::prelude::*;
use pyo3::types::PyDict;

/// Capstone MOV id (drift-pinned against the Python const in
/// the bench).
const X86_INS_MOV: i64 = 460;
const X86_INS_ADD: i64 = 8;
const X86_INS_LCALL: i64 = 170;
const X86_INS_LES: i64 = 334;
const X86_INS_PUSH: i64 = 609;
const X86_INS_CDQ: i64 = 64;
const X86_INS_IDIV: i64 = 226;
const X86_INS_LEA: i64 = 332;
const X86_INS_SUB: i64 = 715;
const X86_INS_CWDE: i64 = 143;
const X86_INS_SHL: i64 = 683;
const X86_INS_XOR: i64 = 1503;

/// `_PFX_BYTES` / `_BRANCH_PREFIXES` (identical 11-byte sets,
/// drift-pinned in the bench).
fn is_pfx_byte(byte: u8) -> bool {
    matches!(
        byte,
        0xF0 | 0xF2 | 0xF3 | 0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65 | 0x66 | 0x67
    )
}

/// `_BRANCH_FIRST` (drift-pinned in the bench).
fn is_branch_first(op: u8) -> bool {
    matches!(
        op,
        0xE8 | 0xE9 | 0xEB | 0xE0 | 0xE1 | 0xE2 | 0xE3 | 0x9A | 0xEA
    )
}

/// `_286_FIRST` (drift-pinned in the bench).
fn is_286_first(op: u8) -> bool {
    matches!(
        op,
        0x0F | 0x60
            | 0x61
            | 0x62
            | 0x63
            | 0x68
            | 0x69
            | 0x6A
            | 0x6B
            | 0x6C
            | 0x6D
            | 0x6E
            | 0x6F
            | 0xC8
            | 0xC9
    )
}

/// Raw buffer as bytes (bytes/bytearray only; anything else
/// fails loudly - a list would compare by value where `_py`
/// compares by type, so silent acceptance would lie).
fn raw_bytes(obj: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    use pyo3::types::{PyByteArray, PyBytes};
    if !obj.is_instance_of::<PyBytes>()
        && !obj.is_instance_of::<PyByteArray>()
    {
        return Err(pyo3::exceptions::PyTypeError::new_err(format!(
            "expected bytes or bytearray, got {}",
            obj.get_type().name()?
        )));
    }
    obj.extract()
}

/// `endpos = pos + n` with a loud overflow (an i64 boundary the
/// `_py` big-int arithmetic never hits; broadening the return
/// to big ints would cost every hot call).
fn endpos(pos: i64, n: i64) -> PyResult<i64> {
    pos.checked_add(n).ok_or_else(|| {
        pyo3::exceptions::PyOverflowError::new_err(
            "pos + n exceeds i64",
        )
    })
}

/// `a, b, ... = insns[pos:pos + n]` with exact unpack errors.
///
/// Slicing goes through the sequence protocol (negative
/// indexes wrap, short slices raise ValueError like `_py`);
/// bounds use i128 so gigantic positions compare exactly.
fn unpack_slice<'py>(
    py: Python<'py>,
    insns: &Bound<'py, PyAny>,
    pos: i64,
    n: usize,
) -> PyResult<Vec<Bound<'py, PyAny>>> {
    use pyo3::types::PySlice;
    let start = pos.into_pyobject(py)?;
    let stop = start.call_method1("__add__", (n as i64,))?;
    let full = py.get_type::<PySlice>().call1((start, stop, 1))?;
    let got = insns.get_item(full)?;
    crate::tpu::unpack_exact(&got, n)
}

/// `disasm.is_branch_bytes` twin: branch opener past prefixes.
#[pyfunction]
fn is_branch_bytes(raw: &Bound<'_, PyAny>) -> PyResult<bool> {
    let raw = raw_bytes(raw)?;
    let mut i = 0;
    while i < raw.len() && is_pfx_byte(raw[i]) {
        i += 1;
    }
    if i >= raw.len() {
        return Ok(false);
    }
    let op = raw[i];
    Ok(is_branch_first(op) || (0x70..=0x7F).contains(&op))
}

/// `disasm._pas_hex` twin: one `0x..` match in Pascal spelling.
///
/// Group/upper/int all dispatch through Python, so odd match
/// objects error exactly like `_py` (the int is never
/// extracted - only compared and stringified).
#[pyfunction]
fn pas_hex(py: Python<'_>, m: &Bound<'_, PyAny>) -> PyResult<String> {
    use pyo3::types::PyInt;
    let group = m.call_method1("group", (1,))?;
    let upper = group.call_method0("upper")?;
    let text: String = upper.extract()?;
    let num = py.get_type::<PyInt>().call1((&upper, 16))?;
    if num.gt(9)? {
        let first = text.chars().next().ok_or_else(|| {
            pyo3::exceptions::PyIndexError::new_err(
                "string index out of range",
            )
        })?;
        let body = if matches!(first, 'A'..='F') {
            format!("0{text}")
        } else {
            text
        };
        Ok(format!("{body}h"))
    } else {
        Ok(num.str()?.to_string())
    }
}

/// `disasm.byte_const_assign` twin: `mov byte ptr [imm], imm`.
#[pyfunction]
fn byte_const_assign(
    ins: &Bound<'_, PyAny>,
) -> PyResult<Option<(u16, u8)>> {
    if ins.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if ins.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let raw = raw_bytes(&ins.getattr("raw")?)?;
    if raw.len() < 2 || raw[..2] != *b"\xc6\x06" {
        return Ok(None);
    }
    if raw.len() != 5 {
        return Ok(None);
    }
    Ok(Some((
        u16::from_le_bytes([raw[2], raw[3]]),
        raw[4],
    )))
}

/// `disasm._ifield_adjust` twin: index pre-add/subtract.
#[pyfunction]
fn ifield_adjust(
    insns: &Bound<'_, PyAny>,
    pos: i64,
    total: i64,
) -> PyResult<(i64, i64)> {
    if pos < total {
        let ins = insns.get_item(pos)?;
        if !ins.getattr("reloc")?.is_truthy()? {
            let raw = raw_bytes(&ins.getattr("raw")?)?;
            if raw.len() == 3 && raw[0] == 0x2d {
                let mag =
                    u16::from_le_bytes([raw[1], raw[2]]) as i64;
                let end = pos.checked_add(1).ok_or_else(|| {
                    pyo3::exceptions::PyOverflowError::new_err(
                        "pos + 1 exceeds i64",
                    )
                })?;
                return Ok((-mag, end));
            }
            if raw.len() == 3 && raw[0] == 0x05 {
                let mag =
                    u16::from_le_bytes([raw[1], raw[2]]) as i64;
                let end = pos.checked_add(1).ok_or_else(|| {
                    pyo3::exceptions::PyOverflowError::new_err(
                        "pos + 1 exceeds i64",
                    )
                })?;
                return Ok((mag, end));
            }
        }
    }
    Ok((0, pos))
}

/// `disasm._ifield_consumer` twin: one folded field load.
#[pyfunction]
fn ifield_consumer(
    insns: &Bound<'_, PyAny>,
    pos: i64,
    total: i64,
) -> PyResult<Option<(u16, u8, i64)>> {
    if pos >= total {
        return Ok(None);
    }
    let load = insns.get_item(pos)?;
    if load.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if load.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let raw = raw_bytes(&load.getattr("raw")?)?;
    let end = || {
        pos.checked_add(1).ok_or_else(|| {
            pyo3::exceptions::PyOverflowError::new_err(
                "pos + 1 exceeds i64",
            )
        })
    };
    if raw.len() >= 2
        && (raw[..2] == *b"\x8b\x85" || raw[..2] == *b"\x8b\x45")
        && matches!(raw.len(), 3 | 4)
    {
        let disp = if raw.len() == 3 {
            raw[2] as u16
        } else {
            u16::from_le_bytes([raw[2], raw[3]])
        };
        return Ok(Some((disp, 2, end()?)));
    }
    if raw.len() >= 2
        && (raw[..2] == *b"\x8a\x85" || raw[..2] == *b"\x8a\x45")
        && matches!(raw.len(), 3 | 4)
    {
        let disp = if raw.len() == 3 {
            raw[2] as u16
        } else {
            u16::from_le_bytes([raw[2], raw[3]])
        };
        return Ok(Some((disp, 1, end()?)));
    }
    Ok(None)
}

/// `disasm._word_index_load` twin: counter of a direct load.
///
/// `scope` passes through untouched (any object, like `_py`).
#[pyfunction]
fn word_index_load(
    ins: &Bound<'_, PyAny>,
    scope: &Bound<'_, PyAny>,
) -> PyResult<Option<(Py<PyAny>, String, i64)>> {
    if ins.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if ins.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let raw = raw_bytes(&ins.getattr("raw")?)?;
    if raw.len() == 3 && raw[..2] == *b"\x8b\x7e" {
        let disp = raw[2] as i8 as i64;
        if disp < 0 && scope.ne("main")? {
            return Ok(Some((
                scope.clone().unbind(),
                "local".to_string(),
                -disp,
            )));
        }
    }
    if raw.len() == 4 && raw[..2] == *b"\x8b\x3e" {
        return Ok(Some((
            scope.clone().unbind(),
            "global".to_string(),
            u16::from_le_bytes([raw[2], raw[3]]) as i64,
        )));
    }
    Ok(None)
}

/// `disasm.boolean_call` twin: known-Boolean call target name.
///
/// Lookups dispatch through the mapping protocol and the
/// signature stays duck-typed, exactly like `_py`.
#[pyfunction]
fn boolean_call(
    py: Python<'_>,
    sigs: &Bound<'_, PyAny>,
    seg: &Bound<'_, PyAny>,
    off: &Bound<'_, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    let inner = sigs.call_method1("get", (seg,))?;
    let inner = if inner.is_truthy()? {
        inner
    } else {
        PyDict::new(py).into_any()
    };
    let sig = inner.call_method1("get", (off,))?;
    if sig.is_none() {
        return Ok(None);
    }
    if sig.getattr("returns_bool")?.is_truthy()? {
        return Ok(Some(sig.getattr("name")?.unbind()));
    }
    Ok(None)
}

/// `disasm._long_jcc` twin: the wanted short conditional jump.
#[pyfunction]
fn long_jcc(
    ins: &Bound<'_, PyAny>,
    want: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    // NOTE: length-only (no bytes check): `len()` behaves
    // identically for every sequence type here.
    Ok(ins.getattr("id")?.eq(want)?
        && !ins.getattr("reloc")?.is_truthy()?
        && ins.getattr("raw")?.len()? == 2
        && !ins.getattr("branch_target")?.is_none())
}

/// `disasm._label_decl` twin: wrapped `label` declaration.
///
/// NOTE: typed contract - integer address keys (i64) and str
/// names; exotic keys fail with the same error classes `_py`
/// raises, but messages may differ. Converts through the
/// mapping protocol (no `unwrap`), then runs the pinned
/// `s1a::label_decl` core.
#[pyfunction]
fn label_decl(labels: &Bound<'_, PyAny>) -> PyResult<Vec<String>> {
    let mut map = std::collections::HashMap::new();
    for key in labels.try_iter()? {
        let key = key?;
        let addr: i64 = key.extract()?;
        let name: String =
            labels.get_item(addr)?.extract::<String>()?;
        map.insert(addr, name);
    }
    Ok(crate::s1a::label_decl(&map))
}

/// `disasm.is_286_only_encoding` twin: needs 286+.
#[pyfunction]
fn is_286_only_encoding(raw: &Bound<'_, PyAny>) -> PyResult<bool> {
    let raw = raw_bytes(raw)?;
    let mut i = 0;
    while i < raw.len() && is_pfx_byte(raw[i]) {
        if raw[i] == 0x66 || raw[i] == 0x67 {
            return Ok(true);
        }
        i += 1;
    }
    if i >= raw.len() {
        return Ok(false);
    }
    let op = raw[i];
    if op == 0xC0 || op == 0xC1 {
        return Ok(raw.len() - i < 3 || raw[raw.len() - 1] != 1);
    }
    Ok(is_286_first(op))
}

/// `disasm.sweep_until` twin: sweep to the first match.
///
/// The Capstone handle resolves fresh per call (a
/// monkeypatchable seam, like `_py`'s module global) and the
/// code buffer passes through untouched, so every buffer type
/// `_py` takes behaves identically here.
#[pyfunction]
fn sweep_until(
    py: Python<'_>,
    code: &Bound<'_, PyAny>,
    base: &Bound<'_, PyAny>,
    is_match: &Bound<'_, PyAny>,
) -> PyResult<Option<i64>> {
    let md = py.import("tpdecomp.disasm")?.getattr("_MD_FAST")?;
    let mut prev = py.None().into_bound(py).into_any();
    for ins in md.call_method1("disasm", (code, base))?.try_iter()? {
        let ins = ins?;
        if is_match.call1((&prev, &ins))?.is_truthy()? {
            let addr: i64 = ins.getattr("address")?.extract()?;
            let size = ins.getattr("bytes")?.len()? as i64;
            return Ok(Some(endpos(addr, size)?));
        }
        let text = format!(
            "{} {}",
            ins.getattr("mnemonic")?.extract::<String>()?,
            ins.getattr("op_str")?.extract::<String>()?
        );
        // NOTE: `str.strip()` splits a wider set than Rust's
        // `trim` (plus U+001C-U+001F); Capstone text is ASCII.
        prev = text.trim().into_pyobject(py)?.into_any();
    }
    Ok(None)
}

/// `disasm._byte_index_load` twin: counter of a byte load.
#[pyfunction]
fn byte_index_load(
    ins: &Bound<'_, PyAny>,
    scope: &Bound<'_, PyAny>,
) -> PyResult<Option<(Py<PyAny>, String, i64)>> {
    if ins.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if ins.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let raw = raw_bytes(&ins.getattr("raw")?)?;
    if raw.len() == 3 && raw[..1] == *b"\xa0" {
        return Ok(Some((
            scope.clone().unbind(),
            "global".to_string(),
            u16::from_le_bytes([raw[1], raw[2]]) as i64,
        )));
    }
    if raw.len() == 3 && raw[..2] == *b"\x8a\x46" {
        let disp = raw[2] as i8 as i64;
        if disp < 0 && scope.ne("main")? {
            return Ok(Some((
                scope.clone().unbind(),
                "local".to_string(),
                -disp,
            )));
        }
    }
    if raw.len() == 4 && raw[..2] == *b"\x8a\x86" {
        let disp =
            i16::from_le_bytes([raw[2], raw[3]]) as i64;
        if disp < 0 && scope.ne("main")? {
            return Ok(Some((
                scope.clone().unbind(),
                "local".to_string(),
                -disp,
            )));
        }
    }
    Ok(None)
}

/// `disasm._ifield_mul_consumer` twin: const-first multiply.
#[pyfunction]
fn ifield_mul_consumer(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    pos: i64,
    total: i64,
) -> PyResult<Option<(i64, i64, i64)>> {
    if pos as i128 + 2 > total as i128 {
        return Ok(None);
    }
    let pair = unpack_slice(py, insns, pos, 2)?;
    let (mov_ax, mul) = (&pair[0], &pair[1]);
    if mov_ax.getattr("reloc")?.is_truthy()?
        || mul.getattr("reloc")?.is_truthy()?
    {
        return Ok(None);
    }
    let ax = raw_bytes(&mov_ax.getattr("raw")?)?;
    if ax.len() < 1 || ax[..1] != *b"\xb8" || ax.len() != 3 {
        return Ok(None);
    }
    let raw = raw_bytes(&mul.getattr("raw")?)?;
    if raw.len() < 2
        || (raw[..2] != *b"\xf7\xa5" && raw[..2] != *b"\xf7\x65")
        || !matches!(raw.len(), 3 | 4)
    {
        return Ok(None);
    }
    let mult = u16::from_le_bytes([ax[1], ax[2]]) as i64;
    if mult == 0 {
        return Ok(None);
    }
    let disp = if raw.len() == 3 {
        raw[2] as i64
    } else {
        u16::from_le_bytes([raw[2], raw[3]]) as i64
    };
    Ok(Some((mult, disp, endpos(pos, 2)?)))
}

/// `disasm._block_abs_ptr` twin: Ptr(seg, off) buffer push.
#[pyfunction]
fn block_abs_ptr(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    pos: i64,
) -> PyResult<Option<(i64, i64, i64)>> {
    if pos as i128 + 4 > insns.len()? as i128 {
        return Ok(None);
    }
    let quad = unpack_slice(py, insns, pos, 4)?;
    for ins in &quad {
        if ins.getattr("reloc")?.is_truthy()? {
            return Ok(None);
        }
    }
    let off = raw_bytes(&quad[0].getattr("raw")?)?;
    if off.len() < 1 || off[..1] != *b"\xbf" || off.len() != 3 {
        return Ok(None);
    }
    let seg = raw_bytes(&quad[1].getattr("raw")?)?;
    if seg.len() < 1 || seg[..1] != *b"\xb8" || seg.len() != 3 {
        return Ok(None);
    }
    let push_seg = raw_bytes(&quad[2].getattr("raw")?)?;
    let push_off = raw_bytes(&quad[3].getattr("raw")?)?;
    if push_seg != b"\x50" || push_off != b"\x57" {
        return Ok(None);
    }
    Ok(Some((
        u16::from_le_bytes([seg[1], seg[2]]) as i64,
        u16::from_le_bytes([off[1], off[2]]) as i64,
        4,
    )))
}

/// `disasm.far_slot_ptr_load` twin: `les di, [bp + D]`.
#[pyfunction]
fn far_slot_ptr_load(
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(i64, i64)>> {
    if index >= insns.len()? as i64 {
        return Ok(None);
    }
    let ins = insns.get_item(index)?;
    if ins.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if ins.getattr("id")?.ne(X86_INS_LES)? {
        return Ok(None);
    }
    let raw = raw_bytes(&ins.getattr("raw")?)?;
    if raw.len() == 3 && raw[..2] == *b"\xc4\x7e" {
        return Ok(Some((raw[2] as i64, raw.len() as i64)));
    }
    if raw.len() == 4 && raw[..2] == *b"\xc4\xbe" {
        return Ok(Some((
            u16::from_le_bytes([raw[2], raw[3]]) as i64,
            raw.len() as i64,
        )));
    }
    Ok(None)
}

/// `disasm.shortenable_jump` twin: TPC would shorten it.
///
/// NOTE: typed contract - branch target and end narrow to i64
/// (OverflowError past it); real targets are segment offsets.
#[pyfunction]
fn shortenable_jump(ins: &Bound<'_, PyAny>) -> PyResult<bool> {
    let target = ins.getattr("branch_target")?;
    if target.is_none() {
        return Ok(false);
    }
    let raw = raw_bytes(&ins.getattr("raw")?)?;
    let near = !raw.is_empty() && raw[..1] == *b"\xe9";
    let long = raw.len() >= 2
        && raw[0] == 0x0F
        && (0x80..=0x8F).contains(&raw[1]);
    if !(near || long) {
        return Ok(false);
    }
    let goal: i64 = target.extract()?;
    let end: i64 = ins.getattr("end")?.extract()?;
    let disp = ((goal as i128 - end as i128) % 0x10000 + 0x10000)
        % 0x10000;
    let mut disp = disp as i64;
    if disp >= 0x8000 {
        disp -= 0x10000;
    }
    Ok(disp.abs() <= 127 + 16)
}

/// `disasm._ifield_outer_mul` twin: nested index multiply.
#[pyfunction]
fn ifield_outer_mul(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    pos: i64,
    total: i64,
) -> PyResult<Option<(i64, i64, i64)>> {
    if pos as i128 + 3 > total as i128 {
        return Ok(None);
    }
    let trio = unpack_slice(py, insns, pos, 3)?;
    let (mov_ax, mul, mov_di) = (&trio[0], &trio[1], &trio[2]);
    if mov_ax.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let ax = raw_bytes(&mov_ax.getattr("raw")?)?;
    if ax.len() < 1 || ax[..1] != *b"\xb8" || ax.len() != 3 {
        return Ok(None);
    }
    if mul.getattr("reloc")?.is_truthy()?
        || mov_di.getattr("reloc")?.is_truthy()?
    {
        return Ok(None);
    }
    let di = raw_bytes(&mov_di.getattr("raw")?)?;
    if di != b"\x8b\xf8" {
        return Ok(None);
    }
    let raw = raw_bytes(&mul.getattr("raw")?)?;
    if raw.len() < 2
        || (raw[..2] != *b"\xf7\xa5" && raw[..2] != *b"\xf7\x65")
        || !matches!(raw.len(), 3 | 4)
    {
        return Ok(None);
    }
    let factor = u16::from_le_bytes([ax[1], ax[2]]) as i64;
    if factor == 0 {
        return Ok(None);
    }
    let disp = if raw.len() == 3 {
        raw[2] as i64
    } else {
        u16::from_le_bytes([raw[2], raw[3]]) as i64
    };
    Ok(Some((factor, disp, endpos(pos, 3)?)))
}

/// `disasm.word_const_assign` twin: `mov word ptr [imm], imm`.
#[pyfunction]
fn word_const_assign(
    ins: &Bound<'_, PyAny>,
) -> PyResult<Option<(u16, u16)>> {
    if ins.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if ins.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let raw = raw_bytes(&ins.getattr("raw")?)?;
    if raw.len() < 2 || raw[..2] != *b"\xc7\x06" {
        return Ok(None);
    }
    if raw.len() != 6 {
        return Ok(None);
    }
    Ok(Some((
        u16::from_le_bytes([raw[2], raw[3]]),
        u16::from_le_bytes([raw[4], raw[5]]),
    )))
}

/// `disasm._ifield_shifts` twin: shl/factor-3 scale.
#[pyfunction]
fn ifield_shifts(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    pos: i64,
    total: i64,
) -> PyResult<Option<(i64, i64)>> {
    if pos as i128 + 3 <= total as i128 {
        let trio = unpack_slice(py, insns, pos, 3)?;
        let (mov_si, shl, add) = (&trio[0], &trio[1], &trio[2]);
        let si_reloc = mov_si.getattr("reloc")?.is_truthy()?;
        let si = raw_bytes(&mov_si.getattr("raw")?)?;
        let sh_reloc = shl.getattr("reloc")?.is_truthy()?;
        let sraw = raw_bytes(&shl.getattr("raw")?)?;
        let ad_reloc = add.getattr("reloc")?.is_truthy()?;
        let araw = raw_bytes(&add.getattr("raw")?)?;
        if !si_reloc
            && si == b"\x8b\xf7"
            && !sh_reloc
            && sraw == b"\xd1\xe7"
            && !ad_reloc
            && (araw == b"\x01\xf7" || araw == b"\x03\xf7")
        {
            return Ok(Some((3, endpos(pos, 3)?)));
        }
    }
    let mut factor: i64 = 1;
    let mut end = pos;
    while end < total {
        let shl = insns.get_item(end)?;
        if shl.getattr("reloc")?.is_truthy()? {
            break;
        }
        let raw = raw_bytes(&shl.getattr("raw")?)?;
        if raw != b"\xd1\xe7" {
            break;
        }
        factor = factor.checked_mul(2).ok_or_else(|| {
            pyo3::exceptions::PyOverflowError::new_err(
                "shift factor exceeds i64",
            )
        })?;
        end = endpos(end, 1)?;
    }
    if factor == 1 {
        return Ok(None);
    }
    Ok(Some((factor, end)))
}

/// `disasm._long_fold_side` twin: 16-bit fold after a call.
#[pyfunction]
fn long_fold_side(
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(String, i64)>> {
    if index >= insns.len()? as i64 {
        return Ok(None);
    }
    let fold = insns.get_item(index)?;
    if fold.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let raw = raw_bytes(&fold.getattr("raw")?)?;
    if raw.len() != 4 {
        return Ok(None);
    }
    let op = if !raw.is_empty() && raw[..1] == *b"\x03" {
        "+"
    } else if !raw.is_empty() && raw[..1] == *b"\x2b" {
        "-"
    } else {
        return Ok(None);
    };
    if raw.len() < 2 || raw[1..2] != *b"\x06" {
        return Ok(None);
    }
    Ok(Some((
        op.to_string(),
        u16::from_le_bytes([raw[2], raw[3]]) as i64,
    )))
}

/// `disasm._const_word_push` twin: one constant word push.
#[pyfunction]
fn const_word_push(
    insns: &Bound<'_, PyAny>,
    pos: i64,
) -> PyResult<Option<(i64, i64)>> {
    if pos >= insns.len()? as i64 {
        return Ok(None);
    }
    let ins = insns.get_item(pos)?;
    if ins.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let raw = raw_bytes(&ins.getattr("raw")?)?;
    if raw.len() == 2 && raw[..1] == *b"\x6a" {
        let signed = raw[1] as i8 as i64;
        return Ok(Some((signed & 0xFFFF, endpos(pos, 1)?)));
    }
    if raw.len() == 3 && raw[..1] == *b"\x68" {
        return Ok(Some((
            u16::from_le_bytes([raw[1], raw[2]]) as i64,
            endpos(pos, 1)?,
        )));
    }
    if raw.len() == 3
        && raw[..1] == *b"\xb8"
        && pos as i128 + 1 < insns.len()? as i128
    {
        let next = insns.get_item(pos + 1)?;
        let nraw = raw_bytes(&next.getattr("raw")?)?;
        if nraw == b"\x50" && !next.getattr("reloc")?.is_truthy()? {
            return Ok(Some((
                u16::from_le_bytes([raw[1], raw[2]]) as i64,
                endpos(pos, 2)?,
            )));
        }
    }
    Ok(None)
}

/// `disasm._move_count_word` twin: pushed Move/FillChar count.
#[pyfunction]
fn move_count_word(
    insns: &Bound<'_, PyAny>,
    pos: i64,
) -> PyResult<Option<(i64, i64)>> {
    if pos >= insns.len()? as i64 {
        return Ok(None);
    }
    let first = insns.get_item(pos)?;
    if first.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    // NOTE: id before raw, like `_py` (a wrong id declines
    // before any bytes check can fail).
    let id = first.getattr("id")?;
    let is_push = id.eq(X86_INS_PUSH)?;
    let raw = raw_bytes(&first.getattr("raw")?)?;
    if is_push && raw.len() == 2 && raw[..1] == *b"\x6a" {
        return Ok(Some((raw[1] as i64, endpos(pos, 1)?)));
    }
    if is_push && raw.len() == 3 && raw[..1] == *b"\x68" {
        return Ok(Some((
            u16::from_le_bytes([raw[1], raw[2]]) as i64,
            endpos(pos, 1)?,
        )));
    }
    let is_mov = id.eq(X86_INS_MOV)?;
    if is_mov && raw.len() == 3 && raw[..1] == *b"\xb8"
        && pos as i128 + 1 < insns.len()? as i128
    {
        let second = insns.get_item(pos + 1)?;
        if second.getattr("reloc")?.is_truthy()? {
            return Ok(None);
        }
        let sraw = raw_bytes(&second.getattr("raw")?)?;
        if sraw != b"\x50" {
            return Ok(None);
        }
        return Ok(Some((
            u16::from_le_bytes([raw[1], raw[2]]) as i64,
            endpos(pos, 2)?,
        )));
    }
    Ok(None)
}

/// `disasm._fill_value_word` twin: pushed FillChar value.
#[pyfunction]
fn fill_value_word(
    insns: &Bound<'_, PyAny>,
    pos: i64,
) -> PyResult<Option<(i64, i64)>> {
    if pos >= insns.len()? as i64 {
        return Ok(None);
    }
    let first = insns.get_item(pos)?;
    if first.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let id = first.getattr("id")?;
    let is_push = id.eq(X86_INS_PUSH)?;
    let raw = raw_bytes(&first.getattr("raw")?)?;
    if is_push && raw.len() == 2 && raw[..1] == *b"\x6a" {
        return Ok(Some((raw[1] as i64, endpos(pos, 1)?)));
    }
    let is_mov = id.eq(X86_INS_MOV)?;
    if is_mov
        && raw.len() == 2
        && raw[..1] == *b"\xb0"
        && pos as i128 + 1 < insns.len()? as i128
    {
        let second = insns.get_item(pos + 1)?;
        if second.getattr("reloc")?.is_truthy()? {
            return Ok(None);
        }
        let sraw = raw_bytes(&second.getattr("raw")?)?;
        if sraw != b"\x50" {
            return Ok(None);
        }
        return Ok(Some((raw[1] as i64, endpos(pos, 2)?)));
    }
    Ok(None)
}

/// `disasm.byte_add_word` twin: `D := S + ShortInt(B[i])`.
#[pyfunction]
fn byte_add_word(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(i64, i64, i64, i64)>> {
    if index as i128 + 4 > insns.len()? as i128 {
        return Ok(None);
    }
    let quad = unpack_slice(py, insns, index, 4)?;
    let (load, ext, add, store) = (&quad[0], &quad[1], &quad[2], &quad[3]);
    if load.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if load.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let lraw = raw_bytes(&load.getattr("raw")?)?;
    if lraw.len() < 1 || lraw[..1] != *b"\xa0" || lraw.len() != 3 {
        return Ok(None);
    }
    if ext.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let eraw = raw_bytes(&ext.getattr("raw")?)?;
    if eraw != b"\x98" {
        return Ok(None);
    }
    if add.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if add.getattr("id")?.ne(X86_INS_ADD)? {
        return Ok(None);
    }
    let araw = raw_bytes(&add.getattr("raw")?)?;
    if araw.len() < 2 || araw[..2] != *b"\x03\x06" || araw.len() != 4 {
        return Ok(None);
    }
    if store.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if store.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let sraw = raw_bytes(&store.getattr("raw")?)?;
    if sraw.len() < 1 || sraw[..1] != *b"\xa3" || sraw.len() != 3 {
        return Ok(None);
    }
    let total = lraw.len() as i64 + eraw.len() as i64
        + araw.len() as i64
        + sraw.len() as i64;
    Ok(Some((
        u16::from_le_bytes([sraw[1], sraw[2]]) as i64,
        u16::from_le_bytes([araw[2], araw[3]]) as i64,
        u16::from_le_bytes([lraw[1], lraw[2]]) as i64,
        total,
    )))
}

/// `disasm.randomize_call` twin: byte length of `Randomize;`.
#[pyfunction]
fn randomize_call(
    insns: &Bound<'_, PyAny>,
    index: i64,
    helpers: &Bound<'_, PyAny>,
) -> PyResult<Option<i64>> {
    if index >= insns.len()? as i64 {
        return Ok(None);
    }
    let ins = insns.get_item(index)?;
    if ins.getattr("id")?.ne(X86_INS_LCALL)? {
        return Ok(None);
    }
    let far = ins.getattr("far_call")?;
    if far.is_none() {
        return Ok(None);
    }
    let found = helpers.call_method1("get", (far.get_item(1)?,))?;
    if found.is_none() {
        return Ok(None);
    }
    if found.getattr("name")?.ne("randomize")? {
        return Ok(None);
    }
    Ok(Some(ins.getattr("raw")?.len()? as i64))
}

/// `disasm.frame_byte_const` twin: `mov byte [bp-N], imm`.
#[pyfunction]
fn frame_byte_const(
    ins: &Bound<'_, PyAny>,
) -> PyResult<Option<(i64, u8, i64)>> {
    if ins.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if ins.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let raw = raw_bytes(&ins.getattr("raw")?)?;
    if raw.is_empty() || raw[..1] != *b"\xc6" {
        return Ok(None);
    }
    let modrm = if raw.len() > 1 { raw[1] } else { 0 };
    if modrm & 0xC7 != 0x46
        && modrm & 0xC7 != 0x86
        || (modrm >> 3) & 7 != 0
    {
        return Ok(None);
    }
    if modrm & 0xC0 == 0x40 {
        if raw.len() != 4 {
            return Ok(None);
        }
        let disp = raw[2] as i8 as i64;
        if disp >= 0 {
            return Ok(None);
        }
        return Ok(Some((-disp, raw[3], raw.len() as i64)));
    }
    if modrm & 0xC0 == 0x80 {
        if raw.len() != 5 {
            return Ok(None);
        }
        let disp = i16::from_le_bytes([raw[2], raw[3]]) as i64;
        if disp >= 0 {
            return Ok(None);
        }
        return Ok(Some((-disp, raw[4], raw.len() as i64)));
    }
    Ok(None)
}

/// `disasm.frame_word_const` twin: `mov word [bp-N], imm`.
#[pyfunction]
fn frame_word_const(
    ins: &Bound<'_, PyAny>,
) -> PyResult<Option<(i64, u16, i64)>> {
    if ins.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if ins.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let raw = raw_bytes(&ins.getattr("raw")?)?;
    if raw.is_empty() || raw[..1] != *b"\xc7" {
        return Ok(None);
    }
    let modrm = if raw.len() > 1 { raw[1] } else { 0 };
    if modrm & 0xC7 != 0x46
        && modrm & 0xC7 != 0x86
        || (modrm >> 3) & 7 != 0
    {
        return Ok(None);
    }
    if modrm & 0xC0 == 0x40 {
        if raw.len() != 5 {
            return Ok(None);
        }
        let disp = raw[2] as i8 as i64;
        if disp >= 0 {
            return Ok(None);
        }
        return Ok(Some((
            -disp,
            u16::from_le_bytes([raw[3], raw[4]]),
            raw.len() as i64,
        )));
    }
    if modrm & 0xC0 == 0x80 {
        if raw.len() != 6 {
            return Ok(None);
        }
        let disp = i16::from_le_bytes([raw[2], raw[3]]) as i64;
        if disp >= 0 {
            return Ok(None);
        }
        return Ok(Some((
            -disp,
            u16::from_le_bytes([raw[4], raw[5]]),
            raw.len() as i64,
        )));
    }
    Ok(None)
}

/// `disasm.lea_str_arm` twin: local string address arm.
#[pyfunction]
fn lea_str_arm(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(i64, i64)>> {
    if index as i128 + 3 > insns.len()? as i128 {
        return Ok(None);
    }
    let trio = unpack_slice(py, insns, index, 3)?;
    let (lea, push_ss, push_di) = (&trio[0], &trio[1], &trio[2]);
    if lea.getattr("id")?.ne(X86_INS_LEA)? {
        return Ok(None);
    }
    if lea.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let raw = raw_bytes(&lea.getattr("raw")?)?;
    if !matches!(raw.len(), 3 | 4) || raw[..1] != *b"\x8d" {
        return Ok(None);
    }
    let modrm = raw[1];
    if modrm & 0xC7 != 0x46
        && modrm & 0xC7 != 0x86
        || (modrm >> 3) & 7 != 7
    {
        return Ok(None);
    }
    let depth = if raw.len() == 3 {
        raw[2] as i8 as i64
    } else {
        i16::from_le_bytes([raw[2], raw[3]]) as i64
    };
    if depth >= 0 {
        return Ok(None);
    }
    let ss = raw_bytes(&push_ss.getattr("raw")?)?;
    let di = raw_bytes(&push_di.getattr("raw")?)?;
    if ss != b"\x16"
        || push_ss.getattr("reloc")?.is_truthy()?
        || di != b"\x57"
        || push_di.getattr("reloc")?.is_truthy()?
    {
        return Ok(None);
    }
    Ok(Some((
        -depth,
        raw.len() as i64 + ss.len() as i64 + di.len() as i64,
    )))
}

/// `disasm.word_copy` twin: `W := W` pair.
#[pyfunction]
fn word_copy(
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(i64, i64, i64)>> {
    if index as i128 + 2 > insns.len()? as i128 {
        return Ok(None);
    }
    // NOTE: direct indexing (IndexError), not slice-unpack
    // (ValueError) - `_py` spells it that way.
    let first = insns.get_item(index)?;
    let second = insns.get_item(index + 1)?;
    if first.getattr("reloc")?.is_truthy()?
        || second.getattr("reloc")?.is_truthy()?
    {
        return Ok(None);
    }
    if first.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let fra = raw_bytes(&first.getattr("raw")?)?;
    if fra.len() < 1 || fra[..1] != *b"\xa1" || fra.len() != 3 {
        return Ok(None);
    }
    if second.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let sra = raw_bytes(&second.getattr("raw")?)?;
    if sra.len() < 1 || sra[..1] != *b"\xa3" || sra.len() != 3 {
        return Ok(None);
    }
    Ok(Some((
        u16::from_le_bytes([sra[1], sra[2]]) as i64,
        u16::from_le_bytes([fra[1], fra[2]]) as i64,
        fra.len() as i64 + sra.len() as i64,
    )))
}

/// `disasm.byte_copy` twin: `B := B` pair.
#[pyfunction]
fn byte_copy(
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(i64, i64, i64)>> {
    if index as i128 + 2 > insns.len()? as i128 {
        return Ok(None);
    }
    let first = insns.get_item(index)?;
    let second = insns.get_item(index + 1)?;
    if first.getattr("reloc")?.is_truthy()?
        || second.getattr("reloc")?.is_truthy()?
    {
        return Ok(None);
    }
    if first.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let fra = raw_bytes(&first.getattr("raw")?)?;
    if fra.len() < 1 || fra[..1] != *b"\xa0" || fra.len() != 3 {
        return Ok(None);
    }
    if second.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let sra = raw_bytes(&second.getattr("raw")?)?;
    if sra.len() < 1 || sra[..1] != *b"\xa2" || sra.len() != 3 {
        return Ok(None);
    }
    Ok(Some((
        u16::from_le_bytes([sra[1], sra[2]]) as i64,
        u16::from_le_bytes([fra[1], fra[2]]) as i64,
        fra.len() as i64 + sra.len() as i64,
    )))
}

/// `disasm.text_file_arm` twin: Text file setup.
#[pyfunction]
fn text_file_arm(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(i64, i64)>> {
    // NOTE: the pre-check reads before the guard, exactly
    // like `_py` (a very negative index raises IndexError).
    if index < insns.len()? as i64 {
        let pre = raw_bytes(&insns.get_item(index)?.getattr("raw")?)?;
        if pre.len() < 1
            || (pre[..1] != *b"\xbf" && pre[..1] != *b"\x8d")
        {
            return Ok(None);
        }
    }
    if index as i128 + 3 > insns.len()? as i128 {
        return Ok(None);
    }
    let trio = unpack_slice(py, insns, index, 3)?;
    let (first, push_seg, push_di) = (&trio[0], &trio[1], &trio[2]);
    if first.getattr("reloc")?.is_truthy()?
        || push_seg.getattr("reloc")?.is_truthy()?
        || push_di.getattr("reloc")?.is_truthy()?
    {
        return Ok(None);
    }
    if push_di.getattr("id")?.ne(X86_INS_PUSH)? {
        return Ok(None);
    }
    let draw = raw_bytes(&push_di.getattr("raw")?)?;
    if draw != b"\x57" {
        return Ok(None);
    }
    let fra = raw_bytes(&first.getattr("raw")?)?;
    let sra = raw_bytes(&push_seg.getattr("raw")?)?;
    if first.getattr("id")?.eq(X86_INS_MOV)?
        && fra.len() >= 1
        && fra[..1] == *b"\xbf"
        && fra.len() == 3
        && sra == b"\x1e"
    {
        return Ok(Some((
            u16::from_le_bytes([fra[1], fra[2]]) as i64,
            3,
        )));
    }
    if first.getattr("id")?.eq(X86_INS_LEA)?
        && fra.len() >= 2
        && (fra[..2] == *b"\x8d\xbe" || fra[..2] == *b"\x8d\x7e")
        && matches!(fra.len(), 3 | 4)
        && sra == b"\x16"
    {
        let disp = if fra.len() == 3 {
            fra[2] as i8 as i64
        } else {
            i16::from_le_bytes([fra[2], fra[3]]) as i64
        };
        if disp < 0 {
            return Ok(Some((disp, 3)));
        }
    }
    Ok(None)
}

/// `disasm.string_ptr_arm` twin: short-string pointer.
#[pyfunction]
fn string_ptr_arm(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(String, i64, i64)>> {
    if index as i128 + 3 > insns.len()? as i128 {
        return Ok(None);
    }
    let trio = unpack_slice(py, insns, index, 3)?;
    let (first, push_seg, push_di) = (&trio[0], &trio[1], &trio[2]);
    if first.getattr("reloc")?.is_truthy()?
        || push_seg.getattr("reloc")?.is_truthy()?
        || push_di.getattr("reloc")?.is_truthy()?
    {
        return Ok(None);
    }
    let draw = raw_bytes(&push_di.getattr("raw")?)?;
    if draw != b"\x57" {
        return Ok(None);
    }
    let fra = raw_bytes(&first.getattr("raw")?)?;
    let sra = raw_bytes(&push_seg.getattr("raw")?)?;
    if first.getattr("id")?.eq(X86_INS_MOV)?
        && fra.len() >= 1
        && fra[..1] == *b"\xbf"
        && fra.len() == 3
    {
        if sra == b"\x0e" {
            return Ok(Some((
                "cs".to_string(),
                u16::from_le_bytes([fra[1], fra[2]]) as i64,
                3,
            )));
        }
        if sra == b"\x1e" {
            return Ok(Some((
                "ds".to_string(),
                u16::from_le_bytes([fra[1], fra[2]]) as i64,
                3,
            )));
        }
        return Ok(None);
    }
    if first.getattr("id")?.eq(X86_INS_LEA)?
        && fra.len() >= 2
        && (fra[..2] == *b"\x8d\xbe" || fra[..2] == *b"\x8d\x7e")
        && matches!(fra.len(), 3 | 4)
        && sra == b"\x16"
    {
        let disp = if fra.len() == 3 {
            fra[2] as i8 as i64
        } else {
            i16::from_le_bytes([fra[2], fra[3]]) as i64
        };
        if disp < 0 {
            return Ok(Some(("ss".to_string(), -disp, 3)));
        }
    }
    Ok(None)
}

/// `disasm.assign_file_depth` twin: `Assign(f, name)` depth.
#[pyfunction]
fn assign_file_depth(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
    helpers: &Bound<'_, PyAny>,
) -> PyResult<Option<i64>> {
    if index as i128 + 7 > insns.len()? as i128 {
        return Ok(None);
    }
    let trio = unpack_slice(py, insns, index, 3)?;
    let (lea, push_ss, push_reg) = (&trio[0], &trio[1], &trio[2]);
    if lea.getattr("id")?.ne(X86_INS_LEA)? {
        return Ok(None);
    }
    if lea.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let lra = raw_bytes(&lea.getattr("raw")?)?;
    if !matches!(lra.len(), 3 | 4) || lra[..1] != *b"\x8d" {
        return Ok(None);
    }
    let modrm = lra[1];
    if modrm & 0xC7 != 0x46 && modrm & 0xC7 != 0x86 {
        return Ok(None);
    }
    let reg = (modrm >> 3) & 7;
    let sra = raw_bytes(&push_ss.getattr("raw")?)?;
    let rra = raw_bytes(&push_reg.getattr("raw")?)?;
    if !matches!(reg, 3 | 6 | 7)
        || sra != b"\x16"
        || push_ss.getattr("reloc")?.is_truthy()?
        || rra.len() != 1
        || rra[0] != 0x50 + reg
        || push_reg.getattr("reloc")?.is_truthy()?
    {
        return Ok(None);
    }
    let call = insns.get_item(index + 6)?;
    if call.getattr("id")?.ne(X86_INS_LCALL)? {
        return Ok(None);
    }
    let far = call.getattr("far_call")?;
    if far.is_none() {
        return Ok(None);
    }
    let found = helpers.call_method1("get", (far.get_item(1)?,))?;
    if found.is_none() {
        return Ok(None);
    }
    if found.getattr("name")?.ne("file_assign")? {
        return Ok(None);
    }
    let disp = if lra.len() == 3 {
        lra[2] as i8 as i64
    } else {
        i16::from_le_bytes([lra[2], lra[3]]) as i64
    };
    let depth = -disp;
    if depth > 0 { Ok(Some(depth)) } else { Ok(None) }
}

/// `disasm._block_mem_ptr` twin: Mem[seg:off] buffer push.
#[pyfunction]
fn block_mem_ptr(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    pos: i64,
) -> PyResult<Option<(i64, i64, i64)>> {
    if pos as i128 + 6 > insns.len()? as i128 {
        return Ok(None);
    }
    let win = unpack_slice(py, insns, pos, 6)?;
    for ins in &win {
        if ins.getattr("reloc")?.is_truthy()? {
            return Ok(None);
        }
    }
    let seg = raw_bytes(&win[0].getattr("raw")?)?;
    if seg.len() < 1 || seg[..1] != *b"\xb8" || seg.len() != 3 {
        return Ok(None);
    }
    let push_seg = raw_bytes(&win[1].getattr("raw")?)?;
    if push_seg != b"\x50" {
        return Ok(None);
    }
    let off = raw_bytes(&win[2].getattr("raw")?)?;
    let target = if off == b"\x31\xff" || off == b"\x33\xff" {
        0
    } else if off.len() >= 1 && off[..1] == *b"\xbf" && off.len() == 3
    {
        u16::from_le_bytes([off[1], off[2]]) as i64
    } else {
        return Ok(None);
    };
    let pop_es = raw_bytes(&win[3].getattr("raw")?)?;
    let push_es = raw_bytes(&win[4].getattr("raw")?)?;
    let push_di = raw_bytes(&win[5].getattr("raw")?)?;
    if pop_es != b"\x07" || push_es != b"\x06" || push_di != b"\x57" {
        return Ok(None);
    }
    Ok(Some((
        u16::from_le_bytes([seg[1], seg[2]]) as i64,
        target,
        6,
    )))
}

/// `disasm._real_const_triple` twin: cx/si/di Real constant.
#[pyfunction]
fn real_const_triple(
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(Vec<u8>, i64)>> {
    let mut words: Vec<i64> = Vec::new();
    let mut pos = index;
    let loaders: [(u8, &[u8]); 3] =
        [(0xb9, b"\x31\xc9"), (0xbe, b"\x31\xf6"), (0xbf, b"\x31\xff")];
    for (mov, zero) in loaders {
        if pos >= insns.len()? as i64 {
            return Ok(None);
        }
        let ins = insns.get_item(pos)?;
        if ins.getattr("reloc")?.is_truthy()? {
            return Ok(None);
        }
        let raw = raw_bytes(&ins.getattr("raw")?)?;
        if raw.len() >= 1 && raw[0] == mov && raw.len() == 3 {
            words.push(u16::from_le_bytes([raw[1], raw[2]]) as i64);
            pos = endpos(pos, 1)?;
        } else if raw == zero {
            words.push(0);
            pos = endpos(pos, 1)?;
        } else {
            return Ok(None);
        }
    }
    let packed = vec![
        (words[0] & 0xFF) as u8,
        ((words[0] >> 8) & 0xFF) as u8,
        (words[1] & 0xFF) as u8,
        ((words[1] >> 8) & 0xFF) as u8,
        (words[2] & 0xFF) as u8,
        ((words[2] >> 8) & 0xFF) as u8,
    ];
    Ok(Some((packed, pos)))
}

/// `disasm.les_ptr_load` twin: pointer load.
#[pyfunction]
fn les_ptr_load(
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(i64, i64, bool, i64)>> {
    if index >= insns.len()? as i64 {
        return Ok(None);
    }
    let first = insns.get_item(index)?;
    if first.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if first.getattr("id")?.ne(X86_INS_LES)? {
        return Ok(None);
    }
    let fra = raw_bytes(&first.getattr("raw")?)?;
    if fra.len() != 4 {
        return Ok(None);
    }
    let (ptr, indexed) = if fra[..2] == *b"\xc4\x3e" {
        (u16::from_le_bytes([fra[2], fra[3]]) as i64, false)
    } else if fra[..2] == *b"\xc4\xbd" {
        (u16::from_le_bytes([fra[2], fra[3]]) as i64, true)
    } else {
        return Ok(None);
    };
    let mut field: i64 = 0;
    let mut length = fra.len() as i64;
    if index as i128 + 1 < insns.len()? as i128 {
        let nxt = insns.get_item(index + 1)?;
        if !nxt.getattr("reloc")?.is_truthy()?
            && nxt.getattr("id")?.eq(X86_INS_ADD)?
        {
            let nra = raw_bytes(&nxt.getattr("raw")?)?;
            if nra.len() >= 2
                && nra[..2] == *b"\x81\xc7"
                && nra.len() == 4
            {
                field = u16::from_le_bytes([nra[2], nra[3]]) as i64;
                length += nra.len() as i64;
            }
        }
    }
    Ok(Some((ptr, field, indexed, length)))
}

/// `disasm._byte_counter_load` twin: unscaled frame index load.
#[pyfunction]
fn byte_counter_load(
    insns: &Bound<'_, PyAny>,
    index: i64,
    scope: &Bound<'_, PyAny>,
) -> PyResult<Option<((Py<PyAny>, String, i64), bool, i64)>> {
    let total = insns.len()? as i64;
    if index >= total {
        return Ok(None);
    }
    let first = insns.get_item(index)?;
    if first.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let fra = raw_bytes(&first.getattr("raw")?)?;
    if !fra.is_empty()
        && fra[0] == 0x8a
        && ((fra.len() == 3 && fra[1] == 0x46)
            || (fra.len() == 4 && fra[1] == 0x86))
    {
        if index as i128 + 3 > total as i128 {
            return Ok(None);
        }
        let clear = insns.get_item(index + 1)?;
        let to_di = insns.get_item(index + 2)?;
        if clear.getattr("reloc")?.is_truthy()?
            || to_di.getattr("reloc")?.is_truthy()?
        {
            return Ok(None);
        }
        let cra = raw_bytes(&clear.getattr("raw")?)?;
        if cra != b"\x30\xe4" || cra.len() != 2 {
            return Ok(None);
        }
        let tra = raw_bytes(&to_di.getattr("raw")?)?;
        if tra != b"\x8b\xf8" || tra.len() != 2 {
            return Ok(None);
        }
        let disp = if fra.len() == 3 {
            fra[2] as i8 as i64
        } else {
            i16::from_le_bytes([fra[2], fra[3]]) as i64
        };
        if disp >= 0 || scope.eq("main")? {
            return Ok(None);
        }
        return Ok(Some((
            (scope.clone().unbind(), "local".to_string(), -disp),
            true,
            endpos(index, 3)?,
        )));
    }
    if !fra.is_empty()
        && fra[0] == 0x8b
        && ((fra.len() == 3 && fra[1] == 0x7e)
            || (fra.len() == 4 && fra[1] == 0xbe))
    {
        let disp = if fra.len() == 3 {
            fra[2] as i8 as i64
        } else {
            i16::from_le_bytes([fra[2], fra[3]]) as i64
        };
        if disp >= 0 || scope.eq("main")? {
            return Ok(None);
        }
        return Ok(Some((
            (scope.clone().unbind(), "local".to_string(), -disp),
            false,
            endpos(index, 1)?,
        )));
    }
    Ok(None)
}

/// `disasm._index_counter_load` twin: one index-counter load.
#[pyfunction]
fn index_counter_load(
    ins: &Bound<'_, PyAny>,
) -> PyResult<Option<(String, i64, i64)>> {
    if ins.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if ins.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let raw = raw_bytes(&ins.getattr("raw")?)?;
    if raw.len() >= 1 && raw[0] == 0xa1 && raw.len() == 3 {
        return Ok(Some((
            "global".to_string(),
            u16::from_le_bytes([raw[1], raw[2]]) as i64,
            2,
        )));
    }
    if raw.len() >= 1 && raw[0] == 0xa0 && raw.len() == 3 {
        return Ok(Some((
            "global".to_string(),
            u16::from_le_bytes([raw[1], raw[2]]) as i64,
            1,
        )));
    }
    if raw.len() == 4 && raw[..2] == *b"\x8b\x86" {
        let disp = i16::from_le_bytes([raw[2], raw[3]]) as i64;
        if disp < 0 {
            return Ok(Some(("local".to_string(), -disp, 2)));
        }
        if disp > 0 {
            return Ok(Some(("param".to_string(), disp, 2)));
        }
    }
    if raw.len() == 3 && raw[..2] == *b"\x8b\x46" {
        let disp = raw[2] as i8 as i64;
        if disp < 0 {
            return Ok(Some(("local".to_string(), -disp, 2)));
        }
        if disp > 0 {
            return Ok(Some(("param".to_string(), disp, 2)));
        }
    }
    if raw.len() == 4 && raw[..2] == *b"\x8a\x86" {
        let disp = i16::from_le_bytes([raw[2], raw[3]]) as i64;
        if disp < 0 {
            return Ok(Some(("local".to_string(), -disp, 1)));
        }
        if disp > 0 {
            return Ok(Some(("param".to_string(), disp, 1)));
        }
    }
    if raw.len() == 3 && raw[..2] == *b"\x8a\x46" {
        let disp = raw[2] as i8 as i64;
        if disp < 0 {
            return Ok(Some(("local".to_string(), -disp, 1)));
        }
        if disp > 0 {
            return Ok(Some(("param".to_string(), disp, 1)));
        }
    }
    Ok(None)
}

/// `disasm.str_expr_threaded_copyfn` twin: threaded Copy.
///
/// `str_expr_def` and `_adv_chain` have no direct twins (both
/// SKIPped: slice/probe-covered), so this twin calls back
/// into their Python originals; the `except Exception` maps
/// onto an `Exception`-subclass check (BaseExceptions like
/// KeyboardInterrupt propagate, like `_py`).
#[pyfunction]
fn str_expr_threaded_copyfn(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
    helpers: &Bound<'_, PyAny>,
) -> PyResult<Option<(Py<PyAny>, Py<PyAny>, i64)>> {
    use pyo3::exceptions::PyException;
    let cli = py.import("tpdecomp.disasm")?;
    let got = match cli.call_method1(
        "str_expr_def",
        (insns, index, helpers),
    ) {
        Ok(v) => v,
        Err(e) if e.is_instance_of::<PyException>(py) => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    if got.is_none() {
        return Ok(None);
    }
    if got.get_item(0)?.ne("copyfn")? {
        return Ok(None);
    }
    // NOTE: `_, temp, inputs, deflen = got` unpacks exactly 4.
    let parts = crate::tpu::unpack_exact(&got, 4)?;
    let temp = parts[1].clone().unbind();
    let inputs = parts[2].clone().unbind();
    let deflen = parts[3].clone();
    let pos =
        cli.call_method1("_adv_chain", (insns, index, &deflen))?;
    if pos.is_none() {
        return Ok(None);
    }
    let op = py.import("operator")?;
    if op.call_method1("ge", (&pos, insns.len()?))?.is_truthy()? {
        return Ok(None);
    }
    let append = insns.get_item(&pos)?;
    if append.getattr("id")?.ne(X86_INS_LCALL)? {
        return Ok(None);
    }
    let far = append.getattr("far_call")?;
    if far.is_none() {
        return Ok(None);
    }
    let found = helpers.call_method1("get", (far.get_item(1)?,))?;
    if found.is_none() {
        return Ok(None);
    }
    if found.getattr("name")?.ne("str_append")? {
        return Ok(None);
    }
    // NOTE: the sum narrows to i64 (OverflowError past it);
    // non-int summands keep their TypeError.
    let rawlen = append.getattr("raw")?.len()?;
    let length: i64 =
        op.call_method1("add", (&deflen, rawlen))?.extract()?;
    Ok(Some((inputs, temp, length)))
}

/// `disasm.dword_copy` twin: `L := L` quad.
#[pyfunction]
fn dword_copy(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(i64, i64, i64)>> {
    if index as i128 + 4 > insns.len()? as i128 {
        return Ok(None);
    }
    let quad = unpack_slice(py, insns, index, 4)?;
    for ins in &quad {
        if ins.getattr("reloc")?.is_truthy()? {
            return Ok(None);
        }
    }
    if quad[0].getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let first = raw_bytes(&quad[0].getattr("raw")?)?;
    if first.len() < 1
        || first[..1] != *b"\xa1"
        || first.len() != 3
    {
        return Ok(None);
    }
    if quad[1].getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let second = raw_bytes(&quad[1].getattr("raw")?)?;
    if second.len() < 2
        || second[..2] != *b"\x8b\x16"
        || second.len() != 4
    {
        return Ok(None);
    }
    if quad[2].getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let third = raw_bytes(&quad[2].getattr("raw")?)?;
    if third.len() < 1
        || third[..1] != *b"\xa3"
        || third.len() != 3
    {
        return Ok(None);
    }
    if quad[3].getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let fourth = raw_bytes(&quad[3].getattr("raw")?)?;
    if fourth.len() < 2
        || fourth[..2] != *b"\x89\x16"
        || fourth.len() != 4
    {
        return Ok(None);
    }
    let src = u16::from_le_bytes([first[1], first[2]]) as i64;
    let dst = u16::from_le_bytes([third[1], third[2]]) as i64;
    if u16::from_le_bytes([second[2], second[3]]) as i64 != src + 2 {
        return Ok(None);
    }
    if u16::from_le_bytes([fourth[2], fourth[3]]) as i64 != dst + 2 {
        return Ok(None);
    }
    Ok(Some((
        dst,
        src,
        first.len() as i64
            + second.len() as i64
            + third.len() as i64
            + fourth.len() as i64,
    )))
}

/// `disasm.word_mod_assign` twin: `I := I mod 4`.
#[pyfunction]
fn word_mod_assign(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(i64, i64, i64, i64)>> {
    if index as i128 + 6 > insns.len()? as i128 {
        return Ok(None);
    }
    let win = unpack_slice(py, insns, index, 6)?;
    let (first, widen, setup, divide, swap, store) =
        (&win[0], &win[1], &win[2], &win[3], &win[4], &win[5]);
    if first.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if first.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let fra = raw_bytes(&first.getattr("raw")?)?;
    if fra.len() < 1 || fra[..1] != *b"\xa1" || fra.len() != 3 {
        return Ok(None);
    }
    if widen.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let wra = raw_bytes(&widen.getattr("raw")?)?;
    if wra != b"\x99" {
        return Ok(None);
    }
    if setup.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if setup.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let sra = raw_bytes(&setup.getattr("raw")?)?;
    if sra.len() < 1 || sra[..1] != *b"\xb9" || sra.len() != 3 {
        return Ok(None);
    }
    if u16::from_le_bytes([sra[1], sra[2]]) != 4 {
        return Ok(None);
    }
    if divide.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if divide.getattr("id")?.ne(X86_INS_IDIV)? {
        return Ok(None);
    }
    let dra = raw_bytes(&divide.getattr("raw")?)?;
    if dra != b"\xf7\xf9" {
        return Ok(None);
    }
    if swap.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let wra2 = raw_bytes(&swap.getattr("raw")?)?;
    if wra2 != b"\x92" {
        return Ok(None);
    }
    if store.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if store.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let tra = raw_bytes(&store.getattr("raw")?)?;
    if tra.len() < 1 || tra[..1] != *b"\xa3" || tra.len() != 3 {
        return Ok(None);
    }
    let src = u16::from_le_bytes([fra[1], fra[2]]) as i64;
    let dst = u16::from_le_bytes([tra[1], tra[2]]) as i64;
    if dst != src {
        return Ok(None);
    }
    // NOTE: `_py` re-slices for the length (an exotic
    // sequence could answer differently per call) and
    // iterates without unpacking.
    use pyo3::types::PySlice;
    let start = index.into_pyobject(py)?;
    let stop = start.call_method1("__add__", (6,))?;
    let full = py.get_type::<PySlice>().call1((start, stop, 1))?;
    let mut length: i64 = 0;
    for ins in insns.get_item(full)?.try_iter()? {
        let raw = raw_bytes(&ins?.getattr("raw")?)?;
        length = length.checked_add(raw.len() as i64).ok_or_else(
            || {
                pyo3::exceptions::PyOverflowError::new_err(
                    "length sum exceeds i64",
                )
            },
        )?;
    }
    Ok(Some((dst, src, 4, length)))
}

/// Shared `mov ax, [mem]` plus optional imm16 plus `cwd` tail.
fn widened_tail(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(String, i64, i64)>> {
    let mut op = String::new();
    let mut cnst: i64 = 0;
    let mut pos = index + 1;
    if pos < insns.len()? as i64 {
        let mid = insns.get_item(pos)?;
        if !mid.getattr("reloc")?.is_truthy()? {
            let mid_id = mid.getattr("id")?;
            if mid_id.eq(X86_INS_SUB)? || mid_id.eq(X86_INS_ADD)? {
                let mraw = raw_bytes(&mid.getattr("raw")?)?;
                if mraw.len() == 3
                    && (mraw[..1] == *b"\x2d" || mraw[..1] == *b"\x05")
                {
                    op = if mraw[..1] == *b"\x2d" {
                        "-".to_string()
                    } else {
                        "+".to_string()
                    };
                    cnst = u16::from_le_bytes([mraw[1], mraw[2]])
                        as i64;
                    pos = endpos(pos, 1)?;
                }
            }
        }
    }
    if pos >= insns.len()? as i64 {
        return Ok(None);
    }
    let tail = insns.get_item(pos)?;
    if tail.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if tail.getattr("id")?.ne(X86_INS_CDQ)? {
        return Ok(None);
    }
    let traw = raw_bytes(&tail.getattr("raw")?)?;
    if traw != b"\x99" {
        return Ok(None);
    }
    pos = endpos(pos, 1)?;
    use pyo3::types::PySlice;
    let start = index.into_pyobject(py)?;
    let stop = pos.into_pyobject(py)?;
    let full = py.get_type::<PySlice>().call1((start, stop, 1))?;
    let mut length: i64 = 0;
    for ins in insns.get_item(full)?.try_iter()? {
        length = length
            .checked_add(ins?.getattr("raw")?.len()? as i64)
            .ok_or_else(|| {
                pyo3::exceptions::PyOverflowError::new_err(
                    "length sum exceeds i64",
                )
            })?;
    }
    Ok(Some((op, cnst, length)))
}

/// `disasm._widened_minteger` twin: widened Integer operand.
#[pyfunction]
fn widened_minteger(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(i64, String, i64, i64)>> {
    if index as i128 + 2 > insns.len()? as i128 {
        return Ok(None);
    }
    let first = insns.get_item(index)?;
    if first.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if first.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let fra = raw_bytes(&first.getattr("raw")?)?;
    if fra.len() != 3 || fra[..1] != *b"\xa1" {
        return Ok(None);
    }
    let mem = u16::from_le_bytes([fra[1], fra[2]]) as i64;
    match widened_tail(py, insns, index)? {
        Some((op, cnst, length)) => Ok(Some((mem, op, cnst, length))),
        None => Ok(None),
    }
}

/// `disasm._long_paramside_leaf` twin: widened param side.
#[pyfunction]
fn long_paramside_leaf(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(i64, String, i64, i64)>> {
    if index as i128 + 2 > insns.len()? as i128 {
        return Ok(None);
    }
    let first = insns.get_item(index)?;
    if first.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if first.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let fra = raw_bytes(&first.getattr("raw")?)?;
    if fra.len() != 3 || fra.len() < 2 || fra[..2] != *b"\x8b\x46"
    {
        return Ok(None);
    }
    let disp = fra[2] as i8 as i64;
    if disp <= 0 {
        return Ok(None);
    }
    match widened_tail(py, insns, index)? {
        Some((op, cnst, length)) => {
            Ok(Some((disp, op, cnst, length)))
        }
        None => Ok(None),
    }
}

/// `disasm.upcase_assign` twin: `X := UpCase(X)`.
#[pyfunction]
fn upcase_assign(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
    helpers: &Bound<'_, PyAny>,
) -> PyResult<Option<(String, i64, i64)>> {
    if index as i128 + 4 > insns.len()? as i128 {
        return Ok(None);
    }
    let quad = unpack_slice(py, insns, index, 4)?;
    let (load, push, call, store) = (&quad[0], &quad[1], &quad[2], &quad[3]);
    let pra = raw_bytes(&push.getattr("raw")?)?;
    if pra != b"\x50"
        || push.getattr("reloc")?.is_truthy()?
        || load.getattr("reloc")?.is_truthy()?
        || store.getattr("reloc")?.is_truthy()?
    {
        return Ok(None);
    }
    if call.getattr("id")?.ne(X86_INS_LCALL)? {
        return Ok(None);
    }
    let far = call.getattr("far_call")?;
    if far.is_none() {
        return Ok(None);
    }
    let found = helpers.call_method1("get", (far.get_item(1)?,))?;
    if found.is_none() {
        return Ok(None);
    }
    if found.getattr("name")?.ne("upcase")? {
        return Ok(None);
    }
    let lra = raw_bytes(&load.getattr("raw")?)?;
    let sra = raw_bytes(&store.getattr("raw")?)?;
    if lra.len() >= 1
        && lra[..1] == *b"\xa0"
        && lra.len() == 3
        && sra.len() >= 1
        && sra[..1] == *b"\xa2"
        && sra.len() == lra.len()
        && &sra[1..] == &lra[1..]
    {
        return Ok(Some((
            "mem".to_string(),
            u16::from_le_bytes([lra[1], lra[2]]) as i64,
            lra.len() as i64
                + pra.len() as i64
                + call.getattr("raw")?.len()? as i64
                + sra.len() as i64,
        )));
    }
    if lra.len() >= 1
        && lra[..1] == *b"\x8a"
        && sra.len() >= 1
        && sra[..1] == *b"\x88"
        && matches!(lra.len(), 3 | 4)
        && sra.len() == lra.len()
        && &lra[1..] == &sra[1..]
        && matches!(lra[1], 0x46 | 0x86)
        && lra.len() == (if lra[1] == 0x46 { 3 } else { 4 })
    {
        let disp = if lra.len() == 3 {
            lra[2] as i8 as i64
        } else {
            i16::from_le_bytes([lra[2], lra[3]]) as i64
        };
        if disp >= 0 {
            return Ok(None);
        }
        return Ok(Some((
            "frame".to_string(),
            -disp,
            lra.len() as i64
                + pra.len() as i64
                + call.getattr("raw")?.len()? as i64
                + sra.len() as i64,
        )));
    }
    Ok(None)
}

/// `disasm._data_symbol_text` twin: symbolic data spelling.
///
/// Full-protocol twin: every lookup, slice, regex and format
/// dispatches through Python, so exotic inputs behave exactly
/// like `_py`. Only the address arithmetic narrows to i64
/// (loud OverflowError past it) and `text`/`name` spellings
/// stay str-typed.
#[pyfunction]
fn data_symbol_text(
    py: Python<'_>,
    ins: &Bound<'_, PyAny>,
    text: &str,
    syms: &Bound<'_, PyAny>,
    names: &Bound<'_, PyAny>,
) -> PyResult<String> {
    use pyo3::exceptions::PyOverflowError;
    let addr: i64 = ins.getattr("addr")?.extract()?;
    let raw = raw_bytes(&ins.getattr("raw")?)?;
    let end = addr.checked_add(raw.len() as i64).ok_or_else(|| {
        PyOverflowError::new_err("addr + len exceeds i64")
    })?;
    let first = end.checked_sub(2).ok_or_else(|| {
        PyOverflowError::new_err("site exceeds i64")
    })?;
    let mut cands = vec![first];
    if !raw.is_empty() && raw[..1] == *b"\xc7" {
        cands.push(end.checked_sub(4).ok_or_else(|| {
            PyOverflowError::new_err("site exceeds i64")
        })?);
    }
    let re_mod = py.import("re")?;
    let int_ty = py.get_type::<pyo3::types::PyInt>();
    for site in cands {
        let off = syms.call_method1("get", (site,))?;
        if off.is_none() {
            continue;
        }
        let name = names.call_method1("get", (&off,))?;
        if name.is_none() {
            continue;
        }
        // NOTE: `ins.raw[at:at + 2]` with Python slice
        // clamping (negative `at` wraps into range).
        let len = raw.len() as i64;
        let norm = |v: i64| -> usize {
            (if v < 0 { v + len } else { v }).clamp(0, len) as usize
        };
        let at = site.checked_sub(addr).ok_or_else(|| {
            PyOverflowError::new_err("site - addr exceeds i64")
        })?;
        // NOTE: `at + 2` overflowing means a huge positive
        // bound, which clamps to the end either way; a start
        // past the end slices empty, like `_py`.
        let lo = norm(at);
        let hi = at.checked_add(2).map(norm).unwrap_or(raw.len());
        let part = if lo <= hi { &raw[lo..hi] } else { &[] };
        let got =
            int_ty.call_method1("from_bytes", (part, "little"))?;
        if got.ne(&off)? {
            continue;
        }
        if site == first {
            if raw.len() == 3 && (0xB8..=0xBF).contains(&raw[0]) {
                let repl = format!(
                    ", offset {}",
                    name.call_method1("__format__", ("",))?
                        .extract::<String>()?
                );
                return Ok(re_mod
                    .call_method1(
                        "sub",
                        (",\\s*[0-9A-Fa-f]+h?\\s*$", repl, text),
                    )?
                    .extract::<String>()?);
            }
            if raw.len() >= 1 && raw[..1] == *b"\xc7" && raw.len() == 6
            {
                continue;
            }
        }
        let found = re_mod.call_method1(
            "search",
            ("\\[([0-9A-Fa-f]+)h?\\]", text),
        )?;
        if found.is_none() {
            continue;
        }
        let group = found.call_method1("group", (1,))?;
        let val = int_ty.call1((group, 16))?;
        if val.eq(&off)? {
            let chars: Vec<char> = text.chars().collect();
            let s: usize =
                found.call_method0("start")?.extract()?;
            let e: usize = found.call_method0("end")?.extract()?;
            let nm: String = name
                .call_method1("__format__", ("",))?
                .extract()?;
            let mut out = chars[..s].iter().collect::<String>();
            out.push('[');
            out.push_str(&nm);
            out.push(']');
            out.push_str(&chars[e..].iter().collect::<String>());
            return Ok(out);
        }
    }
    Ok(text.to_string())
}

/// `disasm.byte_self_arith` twin: signed byte self-arithmetic.
#[pyfunction]
fn byte_self_arith(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(i64, String, i64, i64)>> {
    if index as i128 + 4 > insns.len()? as i128 {
        return Ok(None);
    }
    let quad = unpack_slice(py, insns, index, 4)?;
    let (load, ext, op, store) = (&quad[0], &quad[1], &quad[2], &quad[3]);
    if load.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if load.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let lra = raw_bytes(&load.getattr("raw")?)?;
    if lra.len() < 1 || lra[..1] != *b"\xa0" || lra.len() != 3 {
        return Ok(None);
    }
    if ext.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let era = raw_bytes(&ext.getattr("raw")?)?;
    if era != b"\x98" {
        return Ok(None);
    }
    if op.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let ora = raw_bytes(&op.getattr("raw")?)?;
    let (oper, arg) = if ora.len() >= 1
        && ora[..1] == *b"\x2d"
        && ora.len() == 3
    {
        ("-".to_string(), u16::from_le_bytes([ora[1], ora[2]]) as i64)
    } else if ora.len() >= 1 && ora[..1] == *b"\x05" && ora.len() == 3
    {
        ("+".to_string(), u16::from_le_bytes([ora[1], ora[2]]) as i64)
    } else if ora == b"\x40" {
        ("+".to_string(), 1)
    } else if ora == b"\x48" {
        ("-".to_string(), 1)
    } else {
        return Ok(None);
    };
    if store.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if store.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let sra = raw_bytes(&store.getattr("raw")?)?;
    if sra.len() < 1 || sra[..1] != *b"\xa2" || sra.len() != 3 {
        return Ok(None);
    }
    let addr = u16::from_le_bytes([lra[1], lra[2]]) as i64;
    if u16::from_le_bytes([sra[1], sra[2]]) as i64 != addr {
        return Ok(None);
    }
    Ok(Some((
        addr,
        oper,
        arg,
        lra.len() as i64
            + era.len() as i64
            + ora.len() as i64
            + sra.len() as i64,
    )))
}

/// One `(id, opcode, size)` window check; `Ok(None)` declines.
fn window_check(
    ins: &Bound<'_, PyAny>,
    want_id: i64,
    opcode: &[u8],
    size: usize,
) -> PyResult<bool> {
    if ins.getattr("id")?.ne(want_id)? {
        return Ok(false);
    }
    if ins.getattr("reloc")?.is_truthy()? {
        return Ok(false);
    }
    let raw = raw_bytes(&ins.getattr("raw")?)?;
    if raw.len() < opcode.len() || &raw[..opcode.len()] != opcode {
        return Ok(false);
    }
    Ok(raw.len() == size)
}

/// `disasm.writeln_call` twin: `WriteLn(f, s)`.
#[pyfunction]
fn writeln_call(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
    helpers: &Bound<'_, PyAny>,
) -> PyResult<Option<(i64, i64, i64)>> {
    const WANT: &[(i64, &[u8], usize)] = &[
        (X86_INS_MOV, b"\xbf", 3),
        (X86_INS_PUSH, b"\x1e", 1),
        (X86_INS_PUSH, b"\x57", 1),
        (X86_INS_MOV, b"\xbf", 3),
        (X86_INS_PUSH, b"\x0e", 1),
        (X86_INS_PUSH, b"\x57", 1),
        (X86_INS_XOR, b"\x31\xc0", 2),
        (X86_INS_PUSH, b"\x50", 1),
    ];
    const NAMES: &[&str] = &["text_write_str", "text_writeln", "io_check"];
    let total = WANT.len() + NAMES.len();
    if index as i128 + total as i128 > insns.len()? as i128 {
        return Ok(None);
    }
    let window = unpack_slice(py, insns, index, WANT.len())?;
    for (ins, (want_id, opcode, size)) in window.iter().zip(WANT) {
        // NOTE: `_py` spells id-first here (unlike the
        // reloc-first matchers); order preserved.
        if !window_check(ins, *want_id, opcode, *size)? {
            return Ok(None);
        }
    }
    use pyo3::types::PySlice;
    let base = index.into_pyobject(py)?;
    let lo = base.call_method1("__add__", (WANT.len() as i64,))?;
    let hi = base.call_method1("__add__", (total as i64,))?;
    let full = py.get_type::<PySlice>().call1((lo, hi, 1))?;
    let calls: Vec<Bound<'_, PyAny>> =
        insns.get_item(full)?.try_iter()?.collect::<PyResult<_>>()?;
    for (ins, name) in calls.iter().zip(NAMES) {
        let far = ins.getattr("far_call")?;
        if far.is_none() {
            return Ok(None);
        }
        if ins.getattr("id")?.ne(X86_INS_LCALL)? {
            return Ok(None);
        }
        let found =
            helpers.call_method1("get", (far.get_item(1)?,))?;
        if found.is_none() {
            return Ok(None);
        }
        if found.getattr("name")?.ne(*name)? {
            return Ok(None);
        }
    }
    let w0 = raw_bytes(&window[0].getattr("raw")?)?;
    let w3 = raw_bytes(&window[3].getattr("raw")?)?;
    let mut length: i64 = 0;
    for ins in window.iter().chain(calls.iter()) {
        let raw = raw_bytes(&ins.getattr("raw")?)?;
        length = length.checked_add(raw.len() as i64).ok_or_else(
            || {
                pyo3::exceptions::PyOverflowError::new_err(
                    "length sum exceeds i64",
                )
            },
        )?;
    }
    Ok(Some((
        u16::from_le_bytes([w0[1], w0[2]]) as i64,
        u16::from_le_bytes([w3[1], w3[2]]) as i64,
        length,
    )))
}

/// `disasm.word_div_assign` twin: `J := I div K`.
#[pyfunction]
fn word_div_assign(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(i64, i64, i64, i64)>> {
    if index as i128 + 5 > insns.len()? as i128 {
        return Ok(None);
    }
    // NOTE: direct indexing (IndexError), like `_py`.
    let first = insns.get_item(index)?;
    if first.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if first.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let fra = raw_bytes(&first.getattr("raw")?)?;
    if fra.len() < 1 || fra[..1] != *b"\xa1" || fra.len() != 3 {
        return Ok(None);
    }
    let wide = insns.get_item(index + 1)?;
    if wide.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let wra = raw_bytes(&wide.getattr("raw")?)?;
    if wra != b"\x99" || wra.len() != 1 {
        return Ok(None);
    }
    if wide.getattr("mnemonic")?.ne("cwd")?
        && wide.getattr("mnemonic")?.ne("cdq")?
    {
        return Ok(None);
    }
    let denom = insns.get_item(index + 2)?;
    if denom.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if denom.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let dra = raw_bytes(&denom.getattr("raw")?)?;
    if dra.len() < 1 || dra[..1] != *b"\xb9" || dra.len() != 3 {
        return Ok(None);
    }
    let divisor = u16::from_le_bytes([dra[1], dra[2]]) as i64;
    if !matches!(divisor, 2 | 3 | 4 | 8 | 16) {
        return Ok(None);
    }
    let quo = insns.get_item(index + 3)?;
    if quo.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if quo.getattr("id")?.ne(X86_INS_IDIV)? {
        return Ok(None);
    }
    let qra = raw_bytes(&quo.getattr("raw")?)?;
    if qra != b"\xf7\xf9" {
        return Ok(None);
    }
    let last = insns.get_item(index + 4)?;
    if last.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if last.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let lra = raw_bytes(&last.getattr("raw")?)?;
    if lra.len() < 1 || lra[..1] != *b"\xa3" || lra.len() != 3 {
        return Ok(None);
    }
    let src = u16::from_le_bytes([fra[1], fra[2]]) as i64;
    let dst = u16::from_le_bytes([lra[1], lra[2]]) as i64;
    use pyo3::types::PySlice;
    let start = index.into_pyobject(py)?;
    let stop = start.call_method1("__add__", (5,))?;
    let full = py.get_type::<PySlice>().call1((start, stop, 1))?;
    let mut length: i64 = 0;
    for ins in insns.get_item(full)?.try_iter()? {
        length = length
            .checked_add(ins?.getattr("raw")?.len()? as i64)
            .ok_or_else(|| {
                pyo3::exceptions::PyOverflowError::new_err(
                    "length sum exceeds i64",
                )
            })?;
    }
    Ok(Some((dst, src, divisor, length)))
}

/// `disasm._widened_byteprod` twin: widened byte product.
#[pyfunction]
fn widened_byteprod(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(i64, i64, i64)>> {
    if index as i128 + 3 > insns.len()? as i128 {
        return Ok(None);
    }
    let first = insns.get_item(index)?;
    if first.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if first.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let fra = raw_bytes(&first.getattr("raw")?)?;
    if fra.len() != 3 || fra[..1] != *b"\xa0" {
        return Ok(None);
    }
    let second = insns.get_item(index + 1)?;
    if second.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if second.getattr("id")?.ne(X86_INS_CWDE)? {
        return Ok(None);
    }
    let sra = raw_bytes(&second.getattr("raw")?)?;
    if sra != b"\x98" {
        return Ok(None);
    }
    let third = insns.get_item(index + 2)?;
    if third.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if third.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let tra = raw_bytes(&third.getattr("raw")?)?;
    if tra != b"\x8b\xf0" {
        return Ok(None);
    }
    let mut pos = index + 3;
    let mut shifts: i64 = 0;
    while pos < insns.len()? as i64 && shifts < 2 {
        let cur = insns.get_item(pos)?;
        if cur.getattr("reloc")?.is_truthy()? {
            break;
        }
        if cur.getattr("id")?.ne(X86_INS_SHL)? {
            break;
        }
        let cra = raw_bytes(&cur.getattr("raw")?)?;
        if cra != b"\xd1\xe0" {
            break;
        }
        shifts += 1;
        pos = endpos(pos, 1)?;
    }
    if shifts == 0 {
        return Ok(None);
    }
    let mut factor: i64 = 1 << shifts;
    if pos < insns.len()? as i64 {
        let cur = insns.get_item(pos)?;
        if !cur.getattr("reloc")?.is_truthy()? {
            let add = cur.getattr("id")?.eq(X86_INS_ADD)?;
            if add {
                let cra = raw_bytes(&cur.getattr("raw")?)?;
                if cra == b"\x01\xf0" {
                    factor += 1;
                    pos = endpos(pos, 1)?;
                }
            }
        }
    }
    if pos >= insns.len()? as i64 {
        return Ok(None);
    }
    let tail = insns.get_item(pos)?;
    if tail.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if tail.getattr("id")?.ne(X86_INS_CDQ)? {
        return Ok(None);
    }
    let traw = raw_bytes(&tail.getattr("raw")?)?;
    if traw != b"\x99" {
        return Ok(None);
    }
    pos = endpos(pos, 1)?;
    use pyo3::types::PySlice;
    let start = index.into_pyobject(py)?;
    let stop = pos.into_pyobject(py)?;
    let full = py.get_type::<PySlice>().call1((start, stop, 1))?;
    let mut length: i64 = 0;
    for ins in insns.get_item(full)?.try_iter()? {
        length = length
            .checked_add(ins?.getattr("raw")?.len()? as i64)
            .ok_or_else(|| {
                pyo3::exceptions::PyOverflowError::new_err(
                    "length sum exceeds i64",
                )
            })?;
    }
    let off = u16::from_le_bytes([fra[1], fra[2]]) as i64;
    Ok(Some((off, factor, length)))
}

/// `disasm.random_index_use` twin: Random-fed scaled index.
#[pyfunction]
fn random_index_use(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(String, i64, i64, i64)>> {
    let total = insns.len()? as i64;
    if index as i128 + 2 > total as i128 {
        return Ok(None);
    }
    let first = insns.get_item(index)?;
    if first.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if first.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let fra = raw_bytes(&first.getattr("raw")?)?;
    if fra != b"\x8b\xf8" {
        return Ok(None);
    }
    let mut pos = index + 1;
    if pos < total {
        let cur = insns.get_item(pos)?;
        if !cur.getattr("reloc")?.is_truthy()? {
            let cra = raw_bytes(&cur.getattr("raw")?)?;
            if cra == b"\xd1\xe7" {
                pos = endpos(pos, 1)?;
                if pos < total {
                    let load = insns.get_item(pos)?;
                    if !load.getattr("reloc")?.is_truthy()? {
                        let lra =
                            raw_bytes(&load.getattr("raw")?)?;
                        if load.getattr("id")?.eq(X86_INS_MOV)?
                            && lra.len() == 4
                            && lra[..2] == *b"\x8b\x85"
                        {
                            return Ok(Some((
                                "wordtab".to_string(),
                                u16::from_le_bytes([lra[2], lra[3]])
                                    as i64,
                                2,
                                span_len(py, insns, index, pos + 1)?,
                            )));
                        }
                        if load.getattr("id")?.eq(X86_INS_MOV)?
                            && lra.len() == 4
                            && lra[..2] == *b"\x89\x85"
                        {
                            return Ok(Some((
                                "store".to_string(),
                                u16::from_le_bytes([lra[2], lra[3]])
                                    as i64,
                                2,
                                span_len(py, insns, index, pos + 1)?,
                            )));
                        }
                    }
                }
                return Ok(None);
            }
        }
    }
    if pos as i128 + 1 < total as i128 {
        let cur = insns.get_item(pos)?;
        let nxt = insns.get_item(pos + 1)?;
        if !cur.getattr("reloc")?.is_truthy()?
            && !nxt.getattr("reloc")?.is_truthy()?
            && cur.getattr("id")?.eq(X86_INS_MOV)?
        {
            let cra = raw_bytes(&cur.getattr("raw")?)?;
            let nra = raw_bytes(&nxt.getattr("raw")?)?;
            if cra.len() == 4
                && cra[..2] == *b"\x8a\x85"
                && nra == b"\x30\xe4"
            {
                return Ok(Some((
                    "bytetab".to_string(),
                    u16::from_le_bytes([cra[2], cra[3]]) as i64,
                    1,
                    span_len(py, insns, index, pos + 2)?,
                )));
            }
        }
    }
    Ok(None)
}

/// `sum(len(i.raw) for i in insns[lo:hi])` with exact slicing.
fn span_len(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    lo: i64,
    hi: i64,
) -> PyResult<i64> {
    use pyo3::types::PySlice;
    let start = lo.into_pyobject(py)?;
    let stop = hi.into_pyobject(py)?;
    let full = py.get_type::<PySlice>().call1((start, stop, 1))?;
    let mut total: i64 = 0;
    for ins in insns.get_item(full)?.try_iter()? {
        total = total
            .checked_add(ins?.getattr("raw")?.len()? as i64)
            .ok_or_else(|| {
                pyo3::exceptions::PyOverflowError::new_err(
                    "length sum exceeds i64",
                )
            })?;
    }
    Ok(total)
}

/// `disasm.assign_call` twin: `Assign(f, name)`.
#[pyfunction]
fn assign_call(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
    helpers: &Bound<'_, PyAny>,
) -> PyResult<Option<(i64, i64, i64)>> {
    const WANT: &[(i64, &[u8], usize)] = &[
        (X86_INS_MOV, b"\xbf", 3),
        (X86_INS_PUSH, b"\x1e", 1),
        (X86_INS_PUSH, b"\x57", 1),
        (X86_INS_MOV, b"\xbf", 3),
        (X86_INS_PUSH, b"\x0e", 1),
        (X86_INS_PUSH, b"\x57", 1),
    ];
    if index as i128 + WANT.len() as i128 + 1 > insns.len()? as i128
    {
        return Ok(None);
    }
    let window = unpack_slice(py, insns, index, WANT.len())?;
    for (ins, (want_id, opcode, size)) in window.iter().zip(WANT) {
        if !window_check(ins, *want_id, opcode, *size)? {
            return Ok(None);
        }
    }
    let call = insns.get_item(index + WANT.len() as i64)?;
    let far = call.getattr("far_call")?;
    if far.is_none() {
        return Ok(None);
    }
    if call.getattr("id")?.ne(X86_INS_LCALL)? {
        return Ok(None);
    }
    let found = helpers.call_method1("get", (far.get_item(1)?,))?;
    if found.is_none() {
        return Ok(None);
    }
    let name = found.getattr("name")?;
    if name.ne("file_assign")? && name.ne("file_assign_untyped")? {
        return Ok(None);
    }
    let w0 = raw_bytes(&window[0].getattr("raw")?)?;
    let w3 = raw_bytes(&window[3].getattr("raw")?)?;
    let cra = raw_bytes(&call.getattr("raw")?)?;
    let mut length = cra.len() as i64;
    for ins in &window {
        let raw = raw_bytes(&ins.getattr("raw")?)?;
        length = length.checked_add(raw.len() as i64).ok_or_else(
            || {
                pyo3::exceptions::PyOverflowError::new_err(
                    "length sum exceeds i64",
                )
            },
        )?;
    }
    Ok(Some((
        u16::from_le_bytes([w0[1], w0[2]]) as i64,
        u16::from_le_bytes([w3[1], w3[2]]) as i64,
        length,
    )))
}

/// `disasm.assign_local_call` twin: `Assign(f, local)`.
#[pyfunction]
fn assign_local_call(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
    helpers: &Bound<'_, PyAny>,
) -> PyResult<Option<(i64, i64, i64)>> {
    if index as i128 + 7 > insns.len()? as i128 {
        return Ok(None);
    }
    let setup = unpack_slice(py, insns, index, 3)?;
    let (lea, push_ss, push_di) = (&setup[0], &setup[1], &setup[2]);
    if lea.getattr("id")?.ne(X86_INS_LEA)? {
        return Ok(None);
    }
    if lea.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let lra = raw_bytes(&lea.getattr("raw")?)?;
    if !matches!(lra.len(), 3 | 4) || lra[..1] != *b"\x8d" {
        return Ok(None);
    }
    let modrm = lra[1];
    if modrm & 0xC7 != 0x46 && modrm & 0xC7 != 0x86 {
        return Ok(None);
    }
    let reg = (modrm >> 3) & 7;
    let sra = raw_bytes(&push_ss.getattr("raw")?)?;
    let rra = raw_bytes(&push_di.getattr("raw")?)?;
    if !matches!(reg, 3 | 6 | 7)
        || sra != b"\x16"
        || push_ss.getattr("reloc")?.is_truthy()?
        || rra.len() != 1
        || rra[0] != 0x50 + reg
        || push_di.getattr("reloc")?.is_truthy()?
    {
        return Ok(None);
    }
    let disp = if lra.len() == 3 {
        lra[2] as i8 as i64
    } else {
        i16::from_le_bytes([lra[2], lra[3]]) as i64
    };
    let depth = -disp;
    if depth <= 0 {
        return Ok(None);
    }
    const TAIL: &[(i64, &[u8], usize)] = &[
        (X86_INS_MOV, b"\xbf", 3),
        (X86_INS_PUSH, b"\x0e", 1),
        (X86_INS_PUSH, b"\x57", 1),
    ];
    use pyo3::types::PySlice;
    let base = index.into_pyobject(py)?;
    let lo = base.call_method1("__add__", (3,))?;
    let hi = base.call_method1("__add__", (6,))?;
    let full = py.get_type::<PySlice>().call1((lo, hi, 1))?;
    let tail: Vec<Bound<'_, PyAny>> =
        insns.get_item(full)?.try_iter()?.collect::<PyResult<_>>()?;
    for (ins, (want_id, opcode, size)) in tail.iter().zip(TAIL) {
        if !window_check(ins, *want_id, opcode, *size)? {
            return Ok(None);
        }
    }
    let call = insns.get_item(index + 6)?;
    let far = call.getattr("far_call")?;
    if far.is_none() {
        return Ok(None);
    }
    if call.getattr("id")?.ne(X86_INS_LCALL)? {
        return Ok(None);
    }
    let found = helpers.call_method1("get", (far.get_item(1)?,))?;
    if found.is_none() {
        return Ok(None);
    }
    if found.getattr("name")?.ne("file_assign")? {
        return Ok(None);
    }
    let n0 = tail.first().ok_or_else(|| {
        pyo3::exceptions::PyIndexError::new_err("list index out of range")
    })?;
    let nra = raw_bytes(&n0.getattr("raw")?)?;
    let start = index.into_pyobject(py)?;
    let stop = start.call_method1("__add__", (7,))?;
    let full = py.get_type::<PySlice>().call1((start, stop, 1))?;
    let mut length: i64 = 0;
    for ins in insns.get_item(full)?.try_iter()? {
        length = length
            .checked_add(ins?.getattr("raw")?.len()? as i64)
            .ok_or_else(|| {
                pyo3::exceptions::PyOverflowError::new_err(
                    "length sum exceeds i64",
                )
            })?;
    }
    Ok(Some((
        depth,
        u16::from_le_bytes([nra[1], nra[2]]) as i64,
        length,
    )))
}

/// `disasm.word_sub_byte_assign` twin: word minus widened byte.
#[pyfunction]
fn word_sub_byte_assign(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(i64, i64, bool, i64, bool, i64)>> {
    if index as i128 + 7 > insns.len()? as i128 {
        return Ok(None);
    }
    let pair = unpack_slice(py, insns, index, 2)?;
    let (load, ext) = (&pair[0], &pair[1]);
    if load.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if load.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let lra = raw_bytes(&load.getattr("raw")?)?;
    if lra.len() < 1 || lra[..1] != *b"\xa0" || lra.len() != 3 {
        return Ok(None);
    }
    if ext.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let era = raw_bytes(&ext.getattr("raw")?)?;
    if era != b"\x98" {
        return Ok(None);
    }
    let byte_off = u16::from_le_bytes([lra[1], lra[2]]) as i64;
    let mut pos = index + 2;
    let mut doubled = false;
    {
        let cur = insns.get_item(pos)?;
        if !cur.getattr("reloc")?.is_truthy()? {
            let cra = raw_bytes(&cur.getattr("raw")?)?;
            if cra == b"\xd1\xe0" {
                doubled = true;
                pos = endpos(pos, 1)?;
            }
        }
    }
    if pos as i128 + 5 > insns.len()? as i128 {
        return Ok(None);
    }
    let pair2 = unpack_slice(py, insns, pos, 2)?;
    let (save, wload) = (&pair2[0], &pair2[1]);
    if save.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let sra = raw_bytes(&save.getattr("raw")?)?;
    if sra != b"\x8b\xd0" {
        return Ok(None);
    }
    if wload.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if wload.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let wra = raw_bytes(&wload.getattr("raw")?)?;
    if wra.len() < 1 || wra[..1] != *b"\xa1" || wra.len() != 3 {
        return Ok(None);
    }
    let word_off = u16::from_le_bytes([wra[1], wra[2]]) as i64;
    pos = endpos(pos, 2)?;
    let store = insns.get_item(pos + 2)?;
    if store.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if store.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let tra = raw_bytes(&store.getattr("raw")?)?;
    if tra.len() < 1 || tra[..1] != *b"\xa3" || tra.len() != 3 {
        return Ok(None);
    }
    if u16::from_le_bytes([tra[1], tra[2]]) as i64 != word_off {
        return Ok(None);
    }
    let mut kinds: Vec<&str> = Vec::new();
    let mut arg: Option<i64> = None;
    use pyo3::types::PySlice;
    let start = pos.into_pyobject(py)?;
    let stop = start.call_method1("__add__", (2,))?;
    let full = py.get_type::<PySlice>().call1((start, stop, 1))?;
    for op in insns.get_item(full)?.try_iter()? {
        let op = op?;
        if op.getattr("reloc")?.is_truthy()? {
            return Ok(None);
        }
        let ora = raw_bytes(&op.getattr("raw")?)?;
        if ora.len() >= 1 && ora[..1] == *b"\x2d" && ora.len() == 3 {
            kinds.push("imm");
            arg = Some(u16::from_le_bytes([ora[1], ora[2]]) as i64);
        } else if ora == b"\x2b\xc2" {
            kinds.push("dx");
        } else {
            return Ok(None);
        }
    }
    let arg = match arg {
        Some(a) if a < 0x8000 => a,
        _ => return Ok(None),
    };
    // NOTE: `sorted()` checks a copy; `kinds[0]` below reads
    // the original op order.
    let mut ordered = kinds.clone();
    ordered.sort_unstable();
    if ordered != ["dx", "imm"] {
        return Ok(None);
    }
    // NOTE: `_py` sums by direct range indexing.
    let mut length: i64 = 0;
    let mut k = index;
    let end = endpos(pos, 3)?;
    while k < end {
        let raw = insns.get_item(k)?.getattr("raw")?;
        length = length.checked_add(raw.len()? as i64).ok_or_else(
            || {
                pyo3::exceptions::PyOverflowError::new_err(
                    "length sum exceeds i64",
                )
            },
        )?;
        k = endpos(k, 1)?;
    }
    Ok(Some((
        word_off,
        byte_off,
        doubled,
        arg,
        kinds[0] == "imm",
        length,
    )))
}

/// `disasm.word_sub_mul_assign` twin: `G := G - (A - B) * N`.
#[pyfunction]
fn word_sub_mul_assign(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(i64, i64, i64, i64, i64)>> {
    if index as i128 + 9 > insns.len()? as i128 {
        return Ok(None);
    }
    let win = unpack_slice(py, insns, index, 8)?;
    // NOTE: `_py` checks the store first, then head to tail.
    if win[7].getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if win[7].getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let store = raw_bytes(&win[7].getattr("raw")?)?;
    if store.len() < 1 || store[..1] != *b"\xa3" || store.len() != 3
    {
        return Ok(None);
    }
    if win[0].getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if win[0].getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let load_a = raw_bytes(&win[0].getattr("raw")?)?;
    if load_a.len() < 1 || load_a[..1] != *b"\xa1" || load_a.len() != 3
    {
        return Ok(None);
    }
    if win[1].getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let sub_b = raw_bytes(&win[1].getattr("raw")?)?;
    if sub_b.len() < 2 || sub_b[..2] != *b"\x2b\x06" || sub_b.len() != 4
    {
        return Ok(None);
    }
    if win[2].getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let set_mul = raw_bytes(&win[2].getattr("raw")?)?;
    if set_mul.len() < 1
        || set_mul[..1] != *b"\xba"
        || set_mul.len() != 3
    {
        return Ok(None);
    }
    if win[3].getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let mul = raw_bytes(&win[3].getattr("raw")?)?;
    if mul != b"\xf7\xe2" {
        return Ok(None);
    }
    if win[4].getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let save = raw_bytes(&win[4].getattr("raw")?)?;
    if save != b"\x8b\xd0" {
        return Ok(None);
    }
    if win[5].getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if win[5].getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let load_g = raw_bytes(&win[5].getattr("raw")?)?;
    if load_g.len() < 1 || load_g[..1] != *b"\xa1" || load_g.len() != 3
    {
        return Ok(None);
    }
    if win[6].getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let sub_dx = raw_bytes(&win[6].getattr("raw")?)?;
    if sub_dx != b"\x2b\xc2" {
        return Ok(None);
    }
    let word_off = u16::from_le_bytes([store[1], store[2]]) as i64;
    if u16::from_le_bytes([load_g[1], load_g[2]]) as i64 != word_off {
        return Ok(None);
    }
    let term_a = u16::from_le_bytes([load_a[1], load_a[2]]) as i64;
    let term_b = u16::from_le_bytes([sub_b[2], sub_b[3]]) as i64;
    if term_a == term_b {
        return Ok(None);
    }
    let mul_val = u16::from_le_bytes([set_mul[1], set_mul[2]]) as i64;
    let mut length: i64 = 0;
    for k in 0..8i64 {
        let raw = insns.get_item(index + k)?.getattr("raw")?;
        length = length.checked_add(raw.len()? as i64).ok_or_else(
            || {
                pyo3::exceptions::PyOverflowError::new_err(
                    "length sum exceeds i64",
                )
            },
        )?;
    }
    Ok(Some((word_off, term_a, term_b, mul_val, length)))
}

/// `disasm.random_word_sink` twin: Random word sink.
#[pyfunction]
fn random_word_sink(
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(String, i64, i64, i64)>> {
    let total = insns.len()? as i64;
    if index >= total {
        return Ok(None);
    }
    let first = insns.get_item(index)?;
    if first.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let raw = raw_bytes(&first.getattr("raw")?)?;
    let id = first.getattr("id")?;
    if id.eq(X86_INS_MOV)? && raw.len() == 3 && raw[..1] == *b"\xa3" {
        return Ok(Some((
            "global".to_string(),
            u16::from_le_bytes([raw[1], raw[2]]) as i64,
            2,
            raw.len() as i64,
        )));
    }
    if id.eq(X86_INS_MOV)?
        && matches!(raw.len(), 3 | 4)
        && raw.len() >= 2
        && (raw[..2] == *b"\x89\x46"
            || raw[..2] == *b"\x89\x86"
            || raw[..2] == *b"\x88\x46"
            || raw[..2] == *b"\x88\x86")
    {
        let size = if raw[1] & 0xC0 == 0x80 { 4 } else { 3 };
        if raw.len() != size {
            return Ok(None);
        }
        let disp = if raw.len() == 3 {
            raw[2] as i8 as i64
        } else {
            i16::from_le_bytes([raw[2], raw[3]]) as i64
        };
        if disp >= 0 {
            return Ok(None);
        }
        let width = if raw[..1] == *b"\x89" { 2 } else { 1 };
        return Ok(Some((
            "frame".to_string(),
            -disp,
            width,
            raw.len() as i64,
        )));
    }
    if id.eq(X86_INS_LES)?
        && matches!(raw.len(), 3 | 4)
        && raw.len() >= 1
        && raw[..1] == *b"\xc4"
        && raw[1] == 0x7E
    {
        let disp = if raw.len() == 3 {
            raw[2] as i8 as i64
        } else {
            i16::from_le_bytes([raw[2], raw[3]]) as i64
        };
        if disp < 0 || index + 1 >= total {
            return Ok(None);
        }
        let store = insns.get_item(index + 1)?;
        if store.getattr("reloc")?.is_truthy()? {
            return Ok(None);
        }
        let sra = raw_bytes(&store.getattr("raw")?)?;
        if sra != b"\x26\x89\x05" && sra != b"\x26\x88\x05" {
            return Ok(None);
        }
        let width = if sra == b"\x26\x89\x05" { 2 } else { 1 };
        return Ok(Some((
            "far".to_string(),
            disp,
            width,
            raw.len() as i64 + sra.len() as i64,
        )));
    }
    if id.eq(X86_INS_PUSH)? && raw == b"\x50" {
        return Ok(Some((
            "push".to_string(),
            0,
            2,
            raw.len() as i64,
        )));
    }
    Ok(None)
}

/// `disasm._plaintable_byte_arm` twin: shl table arm.
#[pyfunction]
fn plaintable_byte_arm(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    pos: i64,
) -> PyResult<Option<((String, i64), i64)>> {
    let total = insns.len()? as i64;
    if pos as i128 + 4 > total as i128 {
        return Ok(None);
    }
    let load = insns.get_item(pos)?;
    if load.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if load.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let raw = raw_bytes(&load.getattr("raw")?)?;
    let (space, ident) = if raw.len() >= 1
        && raw[..1] == *b"\xa0"
        && raw.len() == 3
    {
        (
            "global".to_string(),
            u16::from_le_bytes([raw[1], raw[2]]) as i64,
        )
    } else if raw.len() >= 1 && raw[..1] == *b"\x8a" && matches!(raw.len(), 3 | 4) {
        let modrm = raw[1];
        if modrm & 0xC7 == 0x46 && (modrm >> 3) & 7 == 0 {
            let disp = if raw.len() == 3 {
                raw[2] as i8 as i64
            } else {
                i16::from_le_bytes([raw[2], raw[3]]) as i64
            };
            if disp >= 0 {
                if disp < 4 {
                    return Ok(None);
                }
                ("param".to_string(), disp)
            } else {
                ("local".to_string(), -disp)
            }
        } else if modrm & 0xC7 == 0x86
            && (modrm >> 3) & 7 == 0
            && raw.len() == 4
        {
            let disp = i16::from_le_bytes([raw[2], raw[3]]) as i64;
            if disp >= 0 {
                if disp < 4 {
                    return Ok(None);
                }
                ("param".to_string(), disp)
            } else {
                ("local".to_string(), -disp)
            }
        } else {
            return Ok(None);
        }
    } else {
        return Ok(None);
    };
    let trio = unpack_slice(py, insns, pos + 1, 3)?;
    let (zero, mov_di, shl) = (&trio[0], &trio[1], &trio[2]);
    if zero.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let zra = raw_bytes(&zero.getattr("raw")?)?;
    if zra != b"\x30\xe4" {
        return Ok(None);
    }
    if mov_di.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let mra = raw_bytes(&mov_di.getattr("raw")?)?;
    if mra != b"\x8b\xf8" {
        return Ok(None);
    }
    if shl.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    let sra = raw_bytes(&shl.getattr("raw")?)?;
    if sra != b"\xd1\xe7" {
        return Ok(None);
    }
    Ok(Some(((space, ident), 4)))
}

/// `disasm.word_shr_div_assign` twin: `V := W div K`.
#[pyfunction]
fn word_shr_div_assign(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
) -> PyResult<Option<(i64, i64, i64, i64)>> {
    if index as i128 + 3 > insns.len()? as i128 {
        return Ok(None);
    }
    let first = insns.get_item(index)?;
    if first.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if first.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let fra = raw_bytes(&first.getattr("raw")?)?;
    if fra.len() < 1 || fra[..1] != *b"\xa1" || fra.len() != 3 {
        return Ok(None);
    }
    let mut pos = index + 1;
    let mut count: i64 = 0;
    while pos < insns.len()? as i64 && count < 2 {
        let shr = insns.get_item(pos)?;
        if shr.getattr("reloc")?.is_truthy()? {
            break;
        }
        let sra = raw_bytes(&shr.getattr("raw")?)?;
        if sra != b"\xd1\xe8" {
            break;
        }
        count += 1;
        pos = endpos(pos, 1)?;
    }
    if count == 0 {
        if pos + 1 >= insns.len()? as i64 {
            return Ok(None);
        }
        let setup = insns.get_item(pos)?;
        if setup.getattr("reloc")?.is_truthy()? {
            return Ok(None);
        }
        let sra = raw_bytes(&setup.getattr("raw")?)?;
        if sra.len() < 1 || sra[..1] != *b"\xb1" || sra.len() != 2 {
            return Ok(None);
        }
        let shr = insns.get_item(pos + 1)?;
        if shr.getattr("reloc")?.is_truthy()? {
            return Ok(None);
        }
        let hraw = raw_bytes(&shr.getattr("raw")?)?;
        if hraw != b"\xd3\xe8" {
            return Ok(None);
        }
        count = sra[1] as i64;
        if count != 3 && count != 4 {
            return Ok(None);
        }
        pos = endpos(pos, 2)?;
    }
    if pos >= insns.len()? as i64 {
        return Ok(None);
    }
    let store = insns.get_item(pos)?;
    if store.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if store.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let tra = raw_bytes(&store.getattr("raw")?)?;
    if tra.len() < 1 || tra[..1] != *b"\xa3" || tra.len() != 3 {
        return Ok(None);
    }
    let src = u16::from_le_bytes([fra[1], fra[2]]) as i64;
    let dst = u16::from_le_bytes([tra[1], tra[2]]) as i64;
    Ok(Some((dst, src, 1 << count, span_len(py, insns, index, pos + 1)?)))
}

/// `disasm.long_div_assign` twin: LongInt `L := L div M`.
#[pyfunction]
fn long_div_assign(
    insns: &Bound<'_, PyAny>,
    index: i64,
    helpers: &Bound<'_, PyAny>,
) -> PyResult<Option<(i64, i64, i64)>> {
    use pyo3::types::PySlice;
    if index as i128 + 9 > insns.len()? as i128 {
        return Ok(None);
    }
    // NOTE: `_py` keeps the slice and subscripts it
    // (IndexError style), never unpacking.
    let py = insns.py();
    let start = index.into_pyobject(py)?;
    let stop = start.call_method1("__add__", (9,))?;
    let full = py.get_type::<PySlice>().call1((start, stop, 1))?;
    let window: Vec<Bound<'_, PyAny>> =
        insns.get_item(full)?.try_iter()?.collect::<PyResult<_>>()?;
    let at = |i: usize| -> PyResult<&Bound<'_, PyAny>> {
        window.get(i).ok_or_else(|| {
            pyo3::exceptions::PyIndexError::new_err(
                "list index out of range",
            )
        })
    };
    let w0 = raw_bytes(&at(0)?.getattr("raw")?)?;
    if w0.len() < 1 || w0[..1] != *b"\xa1" {
        return Ok(None);
    }
    if at(0)?.getattr("reloc")?.is_truthy()? || w0.len() != 3 {
        return Ok(None);
    }
    let w1 = raw_bytes(&at(1)?.getattr("raw")?)?;
    let w2 = raw_bytes(&at(2)?.getattr("raw")?)?;
    let w3 = raw_bytes(&at(3)?.getattr("raw")?)?;
    if w1 != b"\x99" || w2 != b"\x8b\xc8" || w3 != b"\x8b\xda" {
        return Ok(None);
    }
    let w4 = raw_bytes(&at(4)?.getattr("raw")?)?;
    if w4.len() < 1 || w4[..1] != *b"\xa1" {
        return Ok(None);
    }
    if at(4)?.getattr("reloc")?.is_truthy()? || w4.len() != 3 {
        return Ok(None);
    }
    let w5 = raw_bytes(&at(5)?.getattr("raw")?)?;
    if w5.len() < 2 || w5[..2] != *b"\x8b\x16" {
        return Ok(None);
    }
    if at(5)?.getattr("reloc")?.is_truthy()? || w5.len() != 4 {
        return Ok(None);
    }
    let w6 = at(6)?;
    let far = w6.getattr("far_call")?;
    if far.is_none() {
        return Ok(None);
    }
    if w6.getattr("id")?.ne(X86_INS_LCALL)? {
        return Ok(None);
    }
    let found = helpers.call_method1("get", (far.get_item(1)?,))?;
    if found.is_none() {
        return Ok(None);
    }
    if found.getattr("name")?.ne("long_div")? {
        return Ok(None);
    }
    let w7 = raw_bytes(&at(7)?.getattr("raw")?)?;
    if w7.len() < 1 || w7[..1] != *b"\xa3" {
        return Ok(None);
    }
    if at(7)?.getattr("reloc")?.is_truthy()? || w7.len() != 3 {
        return Ok(None);
    }
    let w8 = raw_bytes(&at(8)?.getattr("raw")?)?;
    if w8.len() < 2 || w8[..2] != *b"\x89\x16" {
        return Ok(None);
    }
    if at(8)?.getattr("reloc")?.is_truthy()? || w8.len() != 4 {
        return Ok(None);
    }
    let src = u16::from_le_bytes([w0[1], w0[2]]) as i64;
    let dst_lo = u16::from_le_bytes([w4[1], w4[2]]) as i64;
    let dst_hi = u16::from_le_bytes([w5[2], w5[3]]) as i64;
    let store_lo = u16::from_le_bytes([w7[1], w7[2]]) as i64;
    let store_hi = u16::from_le_bytes([w8[2], w8[3]]) as i64;
    if dst_lo + 2 != dst_hi || dst_lo != store_lo || dst_hi != store_hi
    {
        return Ok(None);
    }
    let mut length: i64 = 0;
    for ins in &window {
        let raw = ins.getattr("raw")?;
        length = length.checked_add(raw.len()? as i64).ok_or_else(
            || {
                pyo3::exceptions::PyOverflowError::new_err(
                    "length sum exceeds i64",
                )
            },
        )?;
    }
    Ok(Some((dst_lo, src, length)))
}

/// `disasm.upcase_indexed_assign` twin: `S[I] := UpCase(S[I])`.
#[pyfunction]
fn upcase_indexed_assign(
    py: Python<'_>,
    insns: &Bound<'_, PyAny>,
    index: i64,
    helpers: &Bound<'_, PyAny>,
) -> PyResult<Option<(String, i64, i64, i64)>> {
    if index as i128 + 11 > insns.len()? as i128 {
        return Ok(None);
    }
    use pyo3::types::PySlice;
    let base = index.into_pyobject(py)?;
    let sl = |a: i64, b: i64| -> PyResult<Vec<Bound<'_, PyAny>>> {
        let lo = base.call_method1("__add__", (a,))?;
        let hi = base.call_method1("__add__", (b,))?;
        let full = py.get_type::<PySlice>().call1((lo, hi, 1))?;
        Ok(insns.get_item(full)?.try_iter()?.collect::<PyResult<_>>()?)
    };
    let head = sl(0, 3)?;
    let mid = unpack_slice(py, insns, index + 3, 4)?;
    let (load, push, call, saved) = (&mid[0], &mid[1], &mid[2], &mid[3]);
    let repeat = sl(7, 10)?;
    let store = insns.get_item(index + 10)?;
    let pra = raw_bytes(&push.getattr("raw")?)?;
    let vra = raw_bytes(&saved.getattr("raw")?)?;
    if pra != b"\x50" || vra != b"\x8a\xd0" {
        return Ok(None);
    }
    let h1 = raw_bytes(
        &head.get(1).ok_or_else(|| {
            pyo3::exceptions::PyIndexError::new_err(
                "list index out of range",
            )
        })?.getattr("raw")?,
    )?;
    let h2 = raw_bytes(
        &head.get(2).ok_or_else(|| {
            pyo3::exceptions::PyIndexError::new_err(
                "list index out of range",
            )
        })?.getattr("raw")?,
    )?;
    if h1 != b"\x30\xe4" || h2 != b"\x8b\xf8" {
        return Ok(None);
    }
    // NOTE: `any()` short-circuits head, load, push, saved,
    // repeat, store in order.
    let mut order: Vec<&Bound<'_, PyAny>> = Vec::new();
    order.extend(head.iter());
    order.extend([load, push, saved]);
    order.extend(repeat.iter());
    order.push(&store);
    for ins in &order {
        if ins.getattr("reloc")?.is_truthy()? {
            return Ok(None);
        }
    }
    let rraw: Vec<Vec<u8>> = repeat
        .iter()
        .map(|i| raw_bytes(&i.getattr("raw")?))
        .collect::<PyResult<_>>()?;
    let hraw: Vec<Vec<u8>> = head
        .iter()
        .map(|i| raw_bytes(&i.getattr("raw")?))
        .collect::<PyResult<_>>()?;
    if rraw != hraw {
        return Ok(None);
    }
    let first = head.first().ok_or_else(|| {
        pyo3::exceptions::PyIndexError::new_err("list index out of range")
    })?;
    let fra = raw_bytes(&first.getattr("raw")?)?;
    let (kind, operand) = if fra.len() >= 1
        && fra[..1] == *b"\xa0"
        && fra.len() == 3
    {
        (
            "mem".to_string(),
            u16::from_le_bytes([fra[1], fra[2]]) as i64,
        )
    } else if fra.len() >= 2 && fra[..2] == *b"\x8a\x46" && fra.len() == 3
    {
        let disp = fra[2] as i8 as i64;
        if disp >= 0 {
            return Ok(None);
        }
        ("frame".to_string(), -disp)
    } else {
        return Ok(None);
    };
    if call.getattr("id")?.ne(X86_INS_LCALL)? {
        return Ok(None);
    }
    let far = call.getattr("far_call")?;
    if far.is_none() {
        return Ok(None);
    }
    let found = helpers.call_method1("get", (far.get_item(1)?,))?;
    if found.is_none() {
        return Ok(None);
    }
    if found.getattr("name")?.ne("upcase")? {
        return Ok(None);
    }
    let lra = raw_bytes(&load.getattr("raw")?)?;
    if lra.len() != 4 || lra.len() < 2 || lra[..2] != *b"\x8a\x85" {
        return Ok(None);
    }
    let tra = raw_bytes(&store.getattr("raw")?)?;
    if tra.len() != 4 || tra.len() < 2 || tra[..2] != *b"\x88\x95" {
        return Ok(None);
    }
    if tra.len() < 2
        || lra.len() < 2
        || &tra[2..] != &lra[2..]
        || tra.len() != lra.len()
    {
        // NOTE: `_py` compares the full tails; equal tails
        // imply equal lengths, so the extra guard only pins
        // the exotic empty-tail corner identically.
        return Ok(None);
    }
    let base = u16::from_le_bytes([lra[2], lra[3]]) as i64;
    // NOTE: `_py` sums head + load/push/call/saved + repeat +
    // store (the length includes the call the `any()` skips).
    let mut length: i64 = 0;
    for ins in order.iter().chain(std::iter::once(&call)) {
        let raw = raw_bytes(&ins.getattr("raw")?)?;
        length = length.checked_add(raw.len() as i64).ok_or_else(
            || {
                pyo3::exceptions::PyOverflowError::new_err(
                    "length sum exceeds i64",
                )
            },
        )?;
    }
    Ok(Some((kind, operand, base, length)))
}

/// `disasm._index_di_load` twin: `mov di, [counter]`.
#[pyfunction]
fn index_di_load(
    ins: &Bound<'_, PyAny>,
) -> PyResult<Option<(String, i64)>> {
    if ins.getattr("reloc")?.is_truthy()? {
        return Ok(None);
    }
    if ins.getattr("id")?.ne(X86_INS_MOV)? {
        return Ok(None);
    }
    let raw = raw_bytes(&ins.getattr("raw")?)?;
    if raw.len() == 4 && raw[..2] == *b"\x8b\x3e" {
        return Ok(Some((
            "global".to_string(),
            u16::from_le_bytes([raw[2], raw[3]]) as i64,
        )));
    }
    if raw.len() == 4 && raw[..2] == *b"\x8b\xbe" {
        let disp = i16::from_le_bytes([raw[2], raw[3]]) as i64;
        if disp < 0 {
            return Ok(Some(("local".to_string(), -disp)));
        }
        if disp > 0 {
            return Ok(Some(("param".to_string(), disp)));
        }
    }
    if raw.len() == 3 && raw[..2] == *b"\x8b\x7e" {
        let disp = raw[2] as i8 as i64;
        if disp < 0 {
            return Ok(Some(("local".to_string(), -disp)));
        }
        if disp > 0 {
            return Ok(Some(("param".to_string(), disp)));
        }
    }
    Ok(None)
}

/// `disasm.repeat_cond_text` twin.
///
/// `A <> 5` text for a numeric repeat exit
/// (taken-meaning jump through the shared
/// repeat_exit_text), else None.
#[pyfunction]
#[pyo3(signature = (entry, width, value, jcc, prefix = None))]
fn repeat_cond_text(
    py: Python<'_>,
    entry: &Bound<'_, PyAny>,
    width: &Bound<'_, PyAny>,
    value: &Bound<'_, PyAny>,
    jcc: &Bound<'_, PyAny>,
    prefix: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    if entry.is_none() {
        return Ok(py.None().into_bound(py).into_any().unbind());
    }
    let empty = "".into_pyobject(py)?.into_any();
    let prefix: &Bound<'_, PyAny> = match prefix {
        Some(p) => p,
        None => &empty,
    };
    let ds = py.import("tpdecomp.disasm")?;
    let vars = PyDict::new(py);
    vars.set_item(0, entry)?;
    Ok(ds
        .getattr("repeat_exit_text")?
        .call1((
            ("mem", 0, value, width, jcc, 0, 0, 0)
                .into_pyobject(py)?,
            &vars,
            prefix,
        ))?
        .unbind())
}

// ---------------------------------------------------------------------------
// bridge
// ---------------------------------------------------------------------------

pub mod bridge {
    use super::*;

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(is_branch_bytes, m)?)?;
        m.add_function(wrap_pyfunction!(pas_hex, m)?)?;
        m.add_function(wrap_pyfunction!(byte_const_assign, m)?)?;
        m.add_function(wrap_pyfunction!(ifield_adjust, m)?)?;
        m.add_function(wrap_pyfunction!(ifield_consumer, m)?)?;
        m.add_function(wrap_pyfunction!(word_index_load, m)?)?;
        m.add_function(wrap_pyfunction!(boolean_call, m)?)?;
        m.add_function(wrap_pyfunction!(long_jcc, m)?)?;
        m.add_function(wrap_pyfunction!(label_decl, m)?)?;
        m.add_function(wrap_pyfunction!(is_286_only_encoding, m)?)?;
        m.add_function(wrap_pyfunction!(sweep_until, m)?)?;
        m.add_function(wrap_pyfunction!(byte_index_load, m)?)?;
        m.add_function(wrap_pyfunction!(ifield_mul_consumer, m)?)?;
        m.add_function(wrap_pyfunction!(block_abs_ptr, m)?)?;
        m.add_function(wrap_pyfunction!(far_slot_ptr_load, m)?)?;
        m.add_function(wrap_pyfunction!(shortenable_jump, m)?)?;
        m.add_function(wrap_pyfunction!(index_di_load, m)?)?;
        m.add_function(wrap_pyfunction!(ifield_outer_mul, m)?)?;
        m.add_function(wrap_pyfunction!(word_const_assign, m)?)?;
        m.add_function(wrap_pyfunction!(ifield_shifts, m)?)?;
        m.add_function(wrap_pyfunction!(long_fold_side, m)?)?;
        m.add_function(wrap_pyfunction!(const_word_push, m)?)?;
        m.add_function(wrap_pyfunction!(move_count_word, m)?)?;
        m.add_function(wrap_pyfunction!(fill_value_word, m)?)?;
        m.add_function(wrap_pyfunction!(byte_add_word, m)?)?;
        m.add_function(wrap_pyfunction!(randomize_call, m)?)?;
        m.add_function(wrap_pyfunction!(frame_byte_const, m)?)?;
        m.add_function(wrap_pyfunction!(frame_word_const, m)?)?;
        m.add_function(wrap_pyfunction!(lea_str_arm, m)?)?;
        m.add_function(wrap_pyfunction!(word_copy, m)?)?;
        m.add_function(wrap_pyfunction!(byte_copy, m)?)?;
        m.add_function(wrap_pyfunction!(text_file_arm, m)?)?;
        m.add_function(wrap_pyfunction!(string_ptr_arm, m)?)?;
        m.add_function(wrap_pyfunction!(assign_file_depth, m)?)?;
        m.add_function(wrap_pyfunction!(block_mem_ptr, m)?)?;
        m.add_function(wrap_pyfunction!(real_const_triple, m)?)?;
        m.add_function(wrap_pyfunction!(les_ptr_load, m)?)?;
        m.add_function(wrap_pyfunction!(byte_counter_load, m)?)?;
        m.add_function(wrap_pyfunction!(index_counter_load, m)?)?;
        m.add_function(wrap_pyfunction!(str_expr_threaded_copyfn, m)?)?;
        m.add_function(wrap_pyfunction!(dword_copy, m)?)?;
        m.add_function(wrap_pyfunction!(word_mod_assign, m)?)?;
        m.add_function(wrap_pyfunction!(widened_minteger, m)?)?;
        m.add_function(wrap_pyfunction!(long_paramside_leaf, m)?)?;
        m.add_function(wrap_pyfunction!(upcase_assign, m)?)?;
        m.add_function(wrap_pyfunction!(data_symbol_text, m)?)?;
        m.add_function(wrap_pyfunction!(word_sub_byte_assign, m)?)?;
        m.add_function(wrap_pyfunction!(word_sub_mul_assign, m)?)?;
        m.add_function(wrap_pyfunction!(word_shr_div_assign, m)?)?;
        m.add_function(wrap_pyfunction!(random_word_sink, m)?)?;
        m.add_function(wrap_pyfunction!(plaintable_byte_arm, m)?)?;
        m.add_function(wrap_pyfunction!(upcase_indexed_assign, m)?)?;
        m.add_function(wrap_pyfunction!(long_div_assign, m)?)?;
        m.add_function(wrap_pyfunction!(word_sub_byte_assign, m)?)?;
        m.add_function(wrap_pyfunction!(word_sub_mul_assign, m)?)?;
        m.add_function(wrap_pyfunction!(word_shr_div_assign, m)?)?;
        m.add_function(wrap_pyfunction!(random_word_sink, m)?)?;
        m.add_function(wrap_pyfunction!(plaintable_byte_arm, m)?)?;
        m.add_function(wrap_pyfunction!(byte_self_arith, m)?)?;
        m.add_function(wrap_pyfunction!(writeln_call, m)?)?;
        m.add_function(wrap_pyfunction!(word_div_assign, m)?)?;
        m.add_function(wrap_pyfunction!(widened_byteprod, m)?)?;
        m.add_function(wrap_pyfunction!(random_index_use, m)?)?;
        m.add_function(wrap_pyfunction!(assign_call, m)?)?;
        m.add_function(wrap_pyfunction!(assign_local_call, m)?)?;
        m.add_function(wrap_pyfunction!(repeat_cond_text, m)?)?;
        m.add_function(wrap_pyfunction!(insn_text, m)?)?;
        m.add_function(wrap_pyfunction!(insn_end, m)?)?;
        m.add_function(wrap_pyfunction!(insn_post_init, m)?)?;
        Ok(())
    }

    /// `disasm.Insn.text` twin: mnemonic plus operands.
    #[pyfunction]
    fn insn_text(
        py: Python<'_>,
        slf: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let builtins = py.import("builtins")?;
        let fm = builtins
            .call_method1("format", (slf.getattr("mnemonic")?, ""))?;
        let fo = builtins
            .call_method1("format", (slf.getattr("op_str")?, ""))?;
        let s = fm
            .add(" ".into_pyobject(py)?.into_any())?
            .add(&fo)?;
        Ok(s.call_method0("strip")?.unbind())
    }

    /// `disasm.Insn.end` twin: address past the encoding.
    #[pyfunction]
    fn insn_end(
        py: Python<'_>,
        slf: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let op = py.import("operator")?;
        Ok(op
            .call_method1(
                "add",
                (
                    slf.getattr("addr")?,
                    slf.getattr("raw")?.len()?,
                ),
            )?
            .unbind())
    }

    /// `disasm.Insn.__post_init__` twin: id from mnemonic.
    #[pyfunction]
    fn insn_post_init(
        py: Python<'_>,
        slf: &Bound<PyAny>,
    ) -> PyResult<()> {
        let disasm = py.import("tpdecomp.disasm")?;
        if !slf.getattr("id")?.is_truthy()?
            && slf.getattr("mnemonic")?.is_truthy()?
        {
            slf.setattr(
                "id",
                disasm.getattr("MNEMONIC_TO_ID")?.call_method1(
                    "get",
                    (slf.getattr("mnemonic")?, 0),
                )?,
            )?;
        }
        Ok(())
    }
}
