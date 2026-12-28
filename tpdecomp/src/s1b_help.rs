//! S1b-1: module-level helper twins (`unit_reconstruct`).
//!
//! These twin the module functions the span rows and nested
//! helpers call. Twins take `&SpanCtx` (or `&mut` for the two
//! memoizing helpers) plus native args; the engine calls them
//! directly, and the test-only probes convert a live ctx per
//! call.

use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;
use num_bigint::BigInt;
use num_rational::BigRational;
use num_traits::{One, Signed, Zero};
#[cfg(feature = "python")]
use pyo3::prelude::*;
#[cfg(feature = "python")]
use pyo3::types::PyAny;

use crate::model::ParamSlotMirror;
use crate::s1a;
pub(crate) use crate::s1a::gplus_push_constant as push_immediate;

/// TPC sign-extends the low byte even for unsigned Byte and Char formals.
pub(crate) fn immediate_argument(value: i64, slot: &ParamSlotMirror) -> Option<String> {
    if slot.size != 2 || slot.is_var || slot.is_link || slot.is_result {
        return None;
    }
    let byte = || i8::try_from(value).ok();
    match slot.typename.as_str() {
        "Word" => Some((value as u16).to_string()),
        "Integer" => Some(value.to_string()),
        "Byte" => Some((byte()? as u8).to_string()),
        "ShortInt" => Some(byte()?.to_string()),
        "Char" => Some(format!("#{}", byte()? as u8)),
        "Boolean" if value == 0 => Some("False".into()),
        "Boolean" if value == 1 => Some("True".into()),
        _ => None,
    }
}

#[cfg(all(test, not(feature = "python")))]
#[test]
fn immediate_push_requires_the_shortest_signed_encoding() {
    let decode = |code: &[u8]| {
        let instructions = crate::s6::disassemble_rs(code, 0, &Default::default());
        push_immediate(&instructions[0])
    };
    assert_eq!(decode(&[0x6a, 0x80]), Some(-128));
    assert_eq!(decode(&[0x6a, 0x7f]), Some(127));
    assert_eq!(decode(&[0x68, 0x80, 0xff]), None);
    assert_eq!(decode(&[0x68, 0x7f, 0]), None);
    assert_eq!(decode(&[0x68, 0x7f, 0xff]), Some(-129));
    assert_eq!(decode(&[0x68, 0x80, 0]), Some(128));
}
#[cfg(feature = "python")]
use crate::s1b::{insns_from_rows, span_ctx_from_py};
use crate::s1b::SpanCtx;
use crate::span::{MInsn, has_pfx};
use crate::x86_ids::{X86_INS_CALL, X86_INS_JA, X86_INS_JAE, X86_INS_JB, X86_INS_JBE, X86_INS_JE, X86_INS_JG, X86_INS_JGE, X86_INS_JL, X86_INS_JLE, X86_INS_JNE, X86_INS_LCALL, X86_INS_LDS, X86_INS_LEA, X86_INS_LES, X86_INS_MOV, X86_INS_PUSH, X86_INS_XOR};

#[cfg(all(test, not(feature = "python")))]
#[path = "../../tests/native_helpers/render.rs"]
mod native_render_helpers;
#[cfg(all(test, not(feature = "python")))]
#[path = "../../tests/native_helpers/span.rs"]
mod native_span_helpers;
#[cfg(all(test, not(feature = "python")))]
#[path = "../../tests/native_helpers/tpu_sweeps.rs"]
mod native_tpu_helpers;
#[cfg(all(test, not(feature = "python")))]
#[path = "../../tests/native_helpers/long_var_arg.rs"]
mod long_var_arg;

/// Non-indexed sources of the three-operand G+ IMUL.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ImulSource {
    Register(u8),
    Frame(i64),
    Global(i64),
    Outer(i64),
    Es(i64),
}

/// Destination register, source and signed factor. The caller checks G+.
/// TPC uses 6B whenever sign extension gives the same word as 69.
pub(crate) fn imul_immediate(insn: &MInsn) -> Option<(u8, ImulSource, i64)> {
    if insn.reloc {
        return None;
    }
    let (segment, raw) = match insn.raw.as_slice() {
        [seg @ (0x26 | 0x36), rest @ ..] => (Some(*seg), rest),
        raw => (None, raw),
    };
    let (operand, factor) = match raw {
        [0x6b, operand @ .., imm] => (operand, i64::from(*imm as i8)),
        [0x69, operand @ .., lo, hi] => {
            let factor = i16::from_le_bytes([*lo, *hi]);
            if i8::try_from(factor).is_ok() {
                return None;
            }
            (operand, i64::from(factor))
        }
        _ => return None,
    };
    let (reg, source) = index_operand(segment, operand)?;
    Some((reg, source, factor))
}

/// ModR/M and displacement shared by IMUL and the index load/add forms.
pub(crate) fn index_operand(segment: Option<u8>, operand: &[u8]) -> Option<(u8, ImulSource)> {
    let (&modrm, disp) = operand.split_first()?;
    let source = match (segment, modrm & 0xc7, disp) {
        (None, 0xc0..=0xc7, []) => ImulSource::Register(modrm & 7),
        (None, 0x06, [lo, hi]) => ImulSource::Global(i64::from(u16::from_le_bytes([*lo, *hi]))),
        (Some(0x26), 5, []) => ImulSource::Es(0),
        (None, 0x46, [_]) | (Some(0x36 | 0x26), 0x45, [_])
        | (None, 0x86, [_, _]) | (Some(0x36 | 0x26), 0x85, [_, _]) => {
            let offset = match disp {
                [lo] => i64::from(*lo as i8),
                [lo, hi] => i64::from(i16::from_le_bytes([*lo, *hi])),
                _ => return None,
            };
            if disp.len() == 2 && i8::try_from(offset).is_ok() {
                return None;
            }
            match segment {
                Some(0x36) => ImulSource::Outer(offset),
                Some(0x26) if offset != 0 => ImulSource::Es(offset),
                None => ImulSource::Frame(offset),
                _ => return None,
            }
        }
        _ => return None,
    };
    Some(((modrm >> 3) & 7, source))
}

/// A call as an expression. TPC takes no empty parentheses.
pub(crate) fn call_text(name: &str, arguments: &[String]) -> String {
    if arguments.is_empty() { name.to_owned() } else { format!("{name}({})", arguments.join(", ")) }
}

/// Twin of `reconstruct.param_slot_name`: Pascal name of the
/// index-th recovered parameter.
pub fn param_slot_name(index: i64) -> String {
    format!("A{index}")
}

/// G+ immediate shifts. Keep the addressing bits and displacement together
/// so a memory shift can never be mistaken for a register operation.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ImmediateShift<'a> {
    pub op: &'static str,
    pub width: u8,
    pub rm: u8,
    pub displacement: &'a [u8],
    pub count: u8,
}

pub(crate) fn shift_immediate(insn: &MInsn) -> Option<ImmediateShift<'_>> {
    let &[opcode @ (0xc0 | 0xc1), modrm, ref displacement @ .., count] = insn.raw.as_slice()
        else { return None };
    let rm = modrm & 0xc7;
    let size = match rm {
        0x06 | 0x80..=0x87 => 2,
        0x40..=0x47 => 1,
        _ => 0,
    };
    if insn.reloc || displacement.len() != size {
        return None;
    }
    let op = match (modrm >> 3) & 7 {
        0 => "rol",
        1 => "ror",
        2 => "rcl",
        3 => "rcr",
        4 => "shl",
        5 => "shr",
        7 => "sar",
        _ => return None,
    };
    Some(ImmediateShift { op, width: 1 + (opcode & 1), rm, displacement, count })
}

/// Twin of `unit_reconstruct._far_param_name`: parameter name
/// for a far `var` slot at stack depth `depth`.
pub fn far_param_name(ctx: &SpanCtx, depth: i64) -> Option<String> {
    for (index, slot) in ctx.slots.iter().enumerate() {
        if slot.offset == depth && slot.is_var {
            return Some(param_slot_name(index as i64));
        }
    }
    None
}

/// Twin of `unit_reconstruct._var_text`: Pascal text for a
/// named variable.
pub fn var_text(
    ctx: &SpanCtx,
    offset: i64,
    entry: &(String, String),
) -> String {
    if ctx.local_names.contains(&offset) {
        entry.0.clone()
    } else {
        format!("{}{}", ctx.prefix, entry.0)
    }
}

/// Twin of `unit_reconstruct._value_param`: (source name,
/// slot) for a value parameter at `[bp+depth]`.
pub fn value_param(
    ctx: &SpanCtx,
    depth: i64,
) -> Option<(String, ParamSlotMirror)> {
    for (index, slot) in ctx.slots.iter().enumerate() {
        if slot.offset == depth
            && !slot.is_var
            && !slot.is_link
            && !slot.is_result
        {
            return Some((
                param_slot_name(index as i64),
                slot.clone(),
            ));
        }
    }
    None
}

/// Twin of `unit_reconstruct._ctx_ret_of`: this span's callee
/// argwords map, memoized on the ctx (lazy like the original:
/// computed on first call, then reused).
pub fn ctx_ret_of(ctx: &mut SpanCtx) -> IndexMap<i64, i64> {
    if ctx.ret_of_memo.is_none() {
        let mut got = IndexMap::with_capacity(ctx.params.len());
        for (target, slots) in ctx.params.iter() {
            let total: i64 = slots
                .iter()
                .filter(|s| !s.is_result)
                .map(|s| s.size)
                .sum();
            got.insert(*target, total);
        }
        ctx.ret_of_memo = Some(got);
    }
    ctx.ret_of_memo.clone().unwrap()
}

/// Twin of `unit_reconstruct._ctx_span_set`: this span's
/// located-span set, memoized on the ctx.
pub fn ctx_span_set(ctx: &mut SpanCtx) -> HashSet<i64> {
    if ctx.span_set_memo.is_none() {
        ctx.span_set_memo = Some(ctx.spans.iter().copied().collect());
    }
    ctx.span_set_memo.clone().unwrap()
}

/// System block-34 wrapper offsets relative to `real_mul`
/// (`unit_reconstruct._REAL_WRAPPERS`).
pub const REAL_WRAPPERS: [(i64, &str); 7] = [
    (-0x12, "real_add"),
    (-0x0C, "real_sub"),
    (0x00, "real_mul"),
    (0x06, "real_div"),
    (0x10, "real_compare"),
    (0x14, "int_to_real"),
    (0x18, "real_trunc"),
];

/// Twin of `unit_reconstruct._real_helper`: name of a System
/// block-34 wrapper call, else None.
pub fn real_helper(ctx: &SpanCtx, ins: &MInsn) -> Option<String> {
    if ins.id != X86_INS_LCALL {
        return None;
    }
    let far = ins.far_call?;
    if Some(far.0) != ctx.system_seg {
        return None;
    }
    let off = far.1;
    if let Some(shape) = ctx.helpers.get(&off) {
        if REAL_WRAPPERS.iter().any(|(_, name)| *name == shape.name) {
            return Some(shape.name.clone());
        }
    }
    let mul = ctx
        .helpers
        .iter()
        .find(|(_, shape)| shape.name == "real_mul")
        .map(|(at, _)| *at)?;
    REAL_WRAPPERS
        .iter()
        .find(|(delta, _)| *delta == off - mul)
        .map(|(_, name)| name.to_string())
}

/// Twin of `unit_reconstruct._fed_numer_text`: `Random(N)[ + C]`
/// numerator text fed to Real.
pub fn fed_numer_text(
    ctx: &SpanCtx,
    limit: i64,
    is_var: bool,
    addend: i64,
) -> Option<String> {
    let mut base = if is_var {
        let entry = ctx.variables.get(&limit)?;
        if entry.1 != "word" && entry.1 != "integer" {
            return None;
        }
        format!("Random({}{})", ctx.prefix, entry.0)
    } else {
        format!("Random({limit})")
    };
    if addend != 0 {
        base.push_str(&format!(" + {addend}"));
    }
    Some(base)
}

/// Twin of `unit_reconstruct._record_name`: Pascal name of a
/// carved record array, with its prefix applied.
pub fn record_name(ctx: &SpanCtx, base: i64) -> Option<String> {
    let var = ctx.variables.get(&base)?;
    if var.1 == "record" {
        return Some(format!("{}{}", ctx.prefix, var.0));
    }
    let head = var.0.split('[').next().unwrap_or(&var.0);
    if head.ends_with(&format!("G{base:04X}")) {
        return Some(head.to_string());
    }
    None
}

/// Twin of `unit_reconstruct._text_file_name`: Pascal name for
/// a Text file arm, global or frame-local.
pub fn text_file_name(ctx: &SpanCtx, file_off: i64) -> Option<String> {
    if file_off < 0 {
        let entry = ctx.frame_locals.get(&-file_off)?;
        if entry.1 != "text" {
            return None;
        }
        return Some(entry.0.clone());
    }
    let variable = ctx.variables.get(&file_off)?;
    if variable.1 != "text" {
        return None;
    }
    Some(format!("{}{}", ctx.prefix, variable.0))
}

/// Twin of `unit_reconstruct._untyped_file_name`: Pascal name
/// for an untyped/typed file arm, global or frame-local.
pub fn untyped_file_name(
    ctx: &SpanCtx,
    file_off: i64,
) -> Option<String> {
    if file_off < 0 {
        let entry = ctx.frame_locals.get(&-file_off)?;
        if entry.1 != "file" {
            return None;
        }
        return Some(entry.0.clone());
    }
    let variable = ctx.variables.get(&file_off)?;
    // A typed file (`file of Integer`) has the record of an untyped one.
    if variable.1 != "file" && !variable.1.starts_with("typed:") {
        return None;
    }
    Some(format!("{}{}", ctx.prefix, variable.0))
}

/// Twin of `unit_reconstruct._far_string_param`: string
/// parameter name for a far pointer slot at `depth`.
pub fn far_string_param(
    ctx: &SpanCtx,
    depth: i64,
    var_only: bool,
) -> Option<String> {
    for (index, slot) in ctx.slots.iter().enumerate() {
        if slot.offset != depth
            || slot.typename != "string"
            || slot.is_link
            || slot.is_result
        {
            continue;
        }
        if var_only && !slot.is_var {
            continue;
        }
        return Some(param_slot_name(index as i64));
    }
    None
}

/// Twin of `unit_reconstruct._counter_kind`: lowercase kind of
/// a flat ("counter", space, ident, adjust) tuple, else None.
/// `tag`/`space` are the first two elements; the adjust never
/// matters.
pub fn counter_kind(
    ctx: &SpanCtx,
    tag: &str,
    space: &str,
    ident: i64,
) -> Option<String> {
    if tag != "counter" {
        return None;
    }
    if space == "local" {
        let entry = ctx.frame_locals.get(&ident)?;
        return Some(entry.1.clone());
    }
    if space == "param" {
        for slot in ctx.slots.iter() {
            if slot.offset == ident
                && !slot.is_var
                && !slot.is_link
                && !slot.is_result
            {
                return Some(slot.typename.to_lowercase());
            }
        }
        return None;
    }
    let var = ctx.variables.get(&ident)?;
    Some(var.1.clone())
}

/// A Move/FillChar buffer target: a plain offset, or a
/// (segment, offset) pair for absolute buffers. The offset
/// renders through `{}` (infallible, like `str()`), so the
/// probe pre-renders it; only the segment's `:X` format can
/// fail.
#[derive(Clone, Debug)]
pub enum MoveBufTarget {
    Int(i64),
    Pair(i64, String),
}

#[cfg(any(test, feature = "python"))]
#[derive(Clone, Debug)]
pub enum BufferProbeInput {
    Integer(i64),
    Tuple(usize, Result<i64, crate::span::ProbeArgsError>, String),
    Unsupported,
}

#[cfg(any(test, feature = "python"))]
pub fn move_buf_probe(
    ctx: &SpanCtx, kind: &str, target: BufferProbeInput,
) -> Result<Option<String>, crate::span::ProbeArgsError> {
    let operand = match target {
        BufferProbeInput::Integer(value) => MoveBufTarget::Int(value),
        BufferProbeInput::Tuple(len, segment, offset) if kind == "abs" => {
            crate::span::check_probe_arity(len, 2)?;
            MoveBufTarget::Pair(segment?, offset)
        }
        _ => return Ok(None),
    };
    Ok(move_buf_text(ctx, kind, &operand))
}

#[cfg(any(test, feature = "python"))]
pub fn has_pointer_table_field(len: usize) -> bool {
    len >= 7
}

/// Twin of `unit_reconstruct._move_buf_text`: Pascal text for
/// a Move/FillChar buffer arm.
pub fn move_buf_text(
    ctx: &SpanCtx,
    buf_kind: &str,
    buf_target: &MoveBufTarget,
) -> Option<String> {
    match (buf_kind, buf_target) {
        ("global", MoveBufTarget::Int(target)) => {
            let entry = ctx.arrays.get(target)?;
            Some(entry.0.clone())
        }
        ("frame", MoveBufTarget::Int(target)) => {
            let entry = ctx.frame_locals.get(&-target)?;
            if entry.1 != "buf" {
                return None;
            }
            Some(entry.0.clone())
        }
        ("gles", MoveBufTarget::Int(target)) => {
            let variable = ctx.variables.get(target)?;
            if variable.1 != "pointer" {
                return None;
            }
            Some(format!("{}{}^", ctx.prefix, variable.0))
        }
        ("fles", MoveBufTarget::Int(target)) => {
            let entry = ctx.frame_locals.get(&-target)?;
            if entry.1 != "pointer" {
                return None;
            }
            Some(format!("{}^", entry.0))
        }
        ("abs", MoveBufTarget::Pair(seg, off)) => {
            Some(format!("Ptr(${seg:X}, {off})^"))
        }
        // A mistargeted tuple only unpacks in the abs arm;
        // anywhere else it declines silently.
        (_, MoveBufTarget::Pair(_, _)) => None,
        _ => None,
    }
}

/// Twin of `unit_reconstruct._deep_scaled_index`:
/// `_scaled_index` plus the disp16 word index load.
pub fn deep_scaled_index(
    insns: &[MInsn],
    pos: i64,
    scope: Option<String>,
) -> Option<((Option<String>, &'static str, i64), i64, i64)> {
    if let Some(got) = s1a::scaled_index(insns, pos, scope.clone()) {
        return Some(got);
    }
    if pos >= insns.len() as i64 {
        return None;
    }
    let first = &insns[pos as usize];
    if first.reloc
        || first.id != X86_INS_MOV
        || first.raw.len() != 4
        || first.raw[..2] != [0x8b, 0xbe]
    {
        return None;
    }
    let disp =
        i16::from_le_bytes([first.raw[2], first.raw[3]]) as i64;
    if disp >= 0 || scope.as_deref() == Some("main") {
        return None;
    }
    let mut cursor = pos + 1;
    let mut factor = 1i64;
    while cursor < insns.len() as i64
        && !insns[cursor as usize].reloc
        && insns[cursor as usize].raw == [0xd1, 0xe7]
    {
        factor = factor.checked_mul(2)?;
        cursor += 1;
    }
    if factor == 1 {
        return None;
    }
    Some(((scope, "local", -disp), factor, cursor))
}

/// Twin of `unit_reconstruct._char_src_text`: Char-operand
/// spelling for the str_of_char rows and the Write char
/// group. `adjust` rides along unused, exactly like the
/// original's ignored default.
pub fn char_src_text(
    ctx: &SpanCtx,
    space: &str,
    ident: i64,
    _adjust: i64,
    index: Option<i64>,
) -> Option<String> {
    if space == "indexed" {
        let idepth = index?;
        let ientry = ctx.frame_locals.get(&idepth)?;
        if ientry.1 != "byte"
            && ientry.1 != "shortint"
            && ientry.1 != "word"
            && ientry.1 != "integer"
        {
            return None;
        }
        for (base, name) in ctx.param_temps.iter() {
            if *base == ident {
                return Some(format!("{name}[{}]", ientry.0));
            }
        }
        for (base, (name, kind)) in ctx.frame_locals.iter() {
            if kind == "string" && *base == ident {
                return Some(format!("{name}[{}]", ientry.0));
            }
        }
        return None;
    }
    if space == "local" {
        let mut best: Option<(i64, String)> = None;
        for (base, name) in ctx.param_temps.iter() {
            let k = base - ident;
            if (1..=255).contains(&k)
                && (best.is_none() || k < best.as_ref().unwrap().0)
            {
                best = Some((k, format!("{name}[{k}]")));
            }
        }
        for (base, (name, kind)) in ctx.frame_locals.iter() {
            if kind != "string" {
                continue;
            }
            let cap = ctx.frame_caps.get(base).copied().unwrap_or(0xff);
            let k = base - ident;
            if (1..=cap).contains(&k)
                && (best.is_none() || k < best.as_ref().unwrap().0)
            {
                best = Some((k, format!("{name}[{k}]")));
            }
        }
        if let Some((_, text)) = best {
            return Some(text);
        }
        let entry = ctx.frame_locals.get(&ident)?;
        if entry.1 == "byte" || entry.1 == "shortint" {
            return Some(format!("Chr({})", entry.0));
        }
        return None;
    }
    let mut best: Option<(i64, String)> = None;
    for (base, (name, kind)) in ctx.variables.iter() {
        if kind != "string" {
            continue;
        }
        let cap = ctx.string_caps.get(base).copied().unwrap_or(0xff);
        let k = ident - base;
        if (1..=cap).contains(&k)
            && (best.is_none() || k < best.as_ref().unwrap().0)
        {
            best = Some((k, format!("{}{name}[{k}]", ctx.prefix)));
        }
    }
    if let Some((_, text)) = best {
        return Some(text);
    }
    let var = ctx.variables.get(&ident)?;
    if var.1 == "byte" || var.1 == "shortint" {
        return Some(format!("Chr({}{})", ctx.prefix, var.0));
    }
    None
}

/// Exact rational value of a finite f64 (what
/// `fractions.Fraction(value)` spells: the binary value, not
/// the decimal round-trip).
fn frac_of_f64(value: f64) -> BigRational {
    let bits = value.to_bits();
    let negative = bits >> 63 != 0;
    let exp_bits = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & 0xf_ffff_ffff_ffff;
    let (mantissa, exp) = if exp_bits == 0 {
        (BigInt::from(frac), -1074)
    } else {
        (
            BigInt::from((1u64 << 52) | frac),
            exp_bits - 1075,
        )
    };
    let mut rational = if exp >= 0 {
        BigRational::from(mantissa << (exp as usize))
    } else {
        BigRational::new(mantissa, BigInt::one() << ((-exp) as usize))
    };
    if negative {
        rational = -rational;
    }
    rational
}

/// Exact rational of a machine-generated decimal text
/// (`[-]digits[.digits][e[+-]digits]`, the `.f`/`.g` output
/// shape `Fraction(text)` parses here).
fn frac_of_decimal(text: &str) -> Option<BigRational> {
    let bytes = text.as_bytes();
    let mut pos = 0;
    let negative = bytes.first() == Some(&b'-');
    if negative || bytes.first() == Some(&b'+') {
        pos += 1;
    }
    let mut digits = Vec::new();
    let mut point: Option<usize> = None;
    while pos < bytes.len() && (bytes[pos].is_ascii_digit() || bytes[pos] == b'.') {
        if bytes[pos] == b'.' {
            if point.is_some() {
                return None;
            }
            point = Some(digits.len());
        } else {
            digits.push(bytes[pos]);
        }
        pos += 1;
    }
    if digits.is_empty() {
        return None;
    }
    let mut exp: i32 = 0;
    if pos < bytes.len() && (bytes[pos] == b'e' || bytes[pos] == b'E') {
        pos += 1;
        let exp_negative = bytes.get(pos) == Some(&b'-');
        if exp_negative || bytes.get(pos) == Some(&b'+') {
            pos += 1;
        }
        let start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        if start == pos || pos != bytes.len() {
            return None;
        }
        exp = text[start..pos].parse::<i32>().ok()?;
        if exp_negative {
            exp = -exp;
        }
    } else if pos != bytes.len() {
        return None;
    }
    let frac_len = digits.len() as i32 - point.unwrap_or(digits.len()) as i32;
    let shift = exp - frac_len;
    let mut num = BigInt::zero();
    for digit in digits {
        num = num * 10 + BigInt::from(digit - b'0');
    }
    if negative {
        num = -num;
    }
    let mut rational = BigRational::from(num);
    if shift >= 0 {
        rational *= BigRational::from(BigInt::from(10).pow(shift as u32));
    } else {
        rational /= BigRational::from(BigInt::from(10).pow((-shift) as u32));
    }
    Some(rational)
}

/// Python `format(value, f".{prec}g")` for a finite nonzero
/// f64: `prec` significant digits, fixed when the decimal
/// exponent sits in `[-4, prec)`, scientific otherwise, no
/// trailing zeros. The significant digits come from Rust's
/// correctly-rounded scientific format, so the rounding
/// matches; only the fixed/scientific choice and the
/// zero-stripping are re-spelled here.
fn py_g_format(value: f64, prec: usize) -> String {
    assert!(value.is_finite() && value != 0.0 && prec >= 1);
    let sign = if value < 0.0 { "-" } else { "" };
    let sci = format!("{:.*e}", prec - 1, value.abs());
    let epos = sci.find('e').unwrap();
    let exp: i32 = sci[epos + 1..].parse().unwrap();
    let mut digits: Vec<u8> = sci[..epos]
        .bytes()
        .filter(|b| *b != b'.')
        .collect();
    while digits.len() < prec {
        digits.push(b'0');
    }
    digits.truncate(prec);
    if -4 <= exp && exp < prec as i32 {
        // Fixed: point after exp + 1 digits.
        let mut out = String::from(sign);
        if exp < 0 {
            out.push_str("0.");
            for _ in exp..-1 {
                out.push('0');
            }
            for digit in digits.iter() {
                out.push(*digit as char);
            }
        } else {
            let point = exp as usize + 1;
            for (i, digit) in digits.iter().enumerate() {
                if i == point {
                    out.push('.');
                }
                out.push(*digit as char);
            }
            for _ in digits.len()..point {
                out.push('0');
            }
        }
        while out.ends_with('0') {
            out.pop();
        }
        if out.ends_with('.') {
            out.pop();
        }
        out
    } else {
        // Scientific: d[.ddd]e[+-]XX.
        let mut out = String::from(sign);
        out.push(digits[0] as char);
        let mut frac: Vec<u8> =
            digits[1..].iter().copied().collect();
        while frac.last() == Some(&b'0') {
            frac.pop();
        }
        if !frac.is_empty() {
            out.push('.');
            for digit in frac {
                out.push(digit as char);
            }
        }
        out.push('e');
        if exp < 0 {
            out.push('-');
        } else {
            out.push('+');
        }
        let exp_text = exp.abs().to_string();
        if exp_text.len() < 2 {
            out.push('0');
        }
        out.push_str(&exp_text);
        out
    }
}

/// Twin of `unit_reconstruct._real_literal`: Pascal decimal
/// literal for one six-byte Turbo Real value. The interval
/// check runs over exact big rationals (f64-exact target,
/// exact decimal parses, exact power-of-two unit), so the
/// shortest-valid choice matches bit for bit.
pub fn real_literal(raw: &[u8]) -> String {
    let exp = raw[0] as i32;
    let mut mantissa = 0u64;
    for (i, byte) in raw.iter().skip(1).take(5).enumerate() {
        mantissa |= (*byte as u64) << (8 * i);
    }
    if exp == 0 {
        return "0.0".to_string();
    }
    let negative = mantissa & (1u64 << 39) != 0;
    mantissa &= (1u64 << 39) - 1;
    let mut value = (1.0 + mantissa as f64 / ((1u64 << 39) as f64))
        * 2f64.powi(exp - 0x81);
    if negative {
        value = -value;
    }
    let target = frac_of_f64(value);
    let unit_shift = exp - 0x81 - 39;
    let unit = if unit_shift >= 0 {
        BigRational::from(BigInt::one() << (unit_shift as usize))
    } else {
        BigRational::new(
            BigInt::one(),
            BigInt::one() << ((-unit_shift) as usize),
        )
    };
    let half_unit = unit / BigRational::from(BigInt::from(2));
    let mut best: Option<((bool, usize, String), String)> = None;
    for digits in 1..15usize {
        let fixed = format!("{value:.digits$}");
        let sci = py_g_format(value, digits);
        for text in [fixed, sci] {
            let parsed = frac_of_decimal(&text);
            let ok = parsed.is_some_and(|candidate| {
                (candidate - &target).abs() <= half_unit
            });
            if !ok {
                continue;
            }
            let mut text = text;
            if text.contains('e') || text.contains('E') {
                text = text.replace('e', "E");
            } else if text.contains('.') {
                while text.ends_with('0') {
                    text.pop();
                }
                if text.ends_with('.') {
                    text.push('0');
                }
            } else {
                text.push_str(".0");
            }
            let key = (text.contains('E'), text.len(), text.clone());
            let worse = best.as_ref().is_none_or(|(old, _)| key < *old);
            if worse {
                best = Some((key, text));
            }
        }
    }
    if let Some((_, text)) = best {
        return text;
    }
    // Unreachable in practice (the 14-digit candidates always
    // validate: their relative error beats the 2^-40 interval
    // by two orders of magnitude); a plain fallback keeps the
    // twin total.
    format!("{value:?}").replace('e', "E")
}

/// Skip-meaning table (`disasm.JCC_SKIP`): (relation,
/// signedness or None) by mnemonic; overflow/parity jumps
/// decline like missing ones.
pub fn jcc_skip(id: i64, raw: &[u8]) -> Option<(&'static str, Option<&'static str>)> {
    if has_pfx(raw, &[0xF2]) {
        return None;
    }
    match id {
        X86_INS_JE => Some(("<>", None)),
        X86_INS_JNE => Some(("=", None)),
        X86_INS_JA => Some(("<=", Some("u"))),
        X86_INS_JAE => Some(("<", Some("u"))),
        X86_INS_JB => Some((">=", Some("u"))),
        X86_INS_JBE => Some((">", Some("u"))),
        X86_INS_JG => Some(("<=", Some("s"))),
        X86_INS_JGE => Some(("<", Some("s"))),
        X86_INS_JL => Some((">=", Some("s"))),
        X86_INS_JLE => Some((">", Some("s"))),
        _ => None,
    }
}

/// The shared `cmp [bp+OFF], IMM` text pattern (compiled
/// once; the original's `re.match` compiles per call).
pub fn param_cmp_pattern() -> &'static regex::Regex {
    static PATTERN: std::sync::OnceLock<regex::Regex> =
        std::sync::OnceLock::new();
    PATTERN.get_or_init(|| {
        regex::Regex::new(
            r"^cmp (byte|word) ptr \[bp \+ (0x[0-9a-f]+|\d+)\], (-)?(0x[0-9a-f]+|\d+)$",
        )
        .unwrap()
    })
}

/// Twin of `reconstruct._pas_string_parts`: juxtaposed
/// literal elements spelling a short-string payload.
pub fn pas_string_parts(text: &[u8]) -> Vec<String> {
    let mut parts = Vec::new();
    let mut literal = String::new();
    for byte in text.iter() {
        if (0x20..=0x7e).contains(byte) {
            if *byte == b'\'' {
                literal.push_str("''");
            } else {
                literal.push(*byte as char);
            }
        } else {
            if !literal.is_empty() {
                parts.push(format!("'{literal}'"));
            }
            literal.clear();
            parts.push(format!("#{byte}"));
        }
    }
    if !literal.is_empty() {
        parts.push(format!("'{literal}'"));
    }
    parts
}

/// Twin of `reconstruct._pas_string_literal`: Pascal source
/// spelling of a short-string payload.
pub fn pas_string_literal(text: &[u8]) -> String {
    let joined = pas_string_parts(text).join("");
    if joined.is_empty() {
        "''".to_string()
    } else {
        joined
    }
}

/// Widths of the sign-flippable scalar cell kinds
/// (`unit_reconstruct._SCALAR_WIDTHS`).
pub fn scalar_width(kind: &str) -> Option<i64> {
    match kind {
        "byte" | "shortint" => Some(1),
        "word" | "integer" => Some(2),
        _ => None,
    }
}

/// The `var`-slot kind a cell kind must spell
/// (`unit_reconstruct._param_arg_text`'s `want` map).
pub fn var_want(typename: &str) -> Option<&'static str> {
    match typename {
        "Byte" | "Boolean" => Some("byte"),
        "Word" => Some("word"),
        "Integer" => Some("integer"),
        "Text" => Some("text"),
        "string" => Some("string"),
        "Pointer" => Some("pointer"),
        _ => None,
    }
}

use std::sync::OnceLock;

/// Compiled `_param_arg_text` text patterns (module-level
/// `re.match` calls compile per call in the original; the
/// patterns are constant so one build serves all scans).
pub struct ArgPatterns {
    /// `mov al, byte ptr [...]` low-byte cell load.
    pub byte_cell: regex::Regex,
    /// `mov r16, imm/[mem]` word setup.
    pub word_setup: regex::Regex,
    /// `mov ax, ...` LongInt low setup.
    pub long_setup: regex::Regex,
    /// `(mov|lea) (di|si|bx), ...` far arm setup.
    pub far_setup: regex::Regex,
    /// Bare numeric far-arm source.
    pub bare_num: regex::Regex,
}

static ARG_PATTERNS: OnceLock<ArgPatterns> = OnceLock::new();

/// The shared compiled patterns.
pub fn arg_patterns() -> &'static ArgPatterns {
    ARG_PATTERNS.get_or_init(|| ArgPatterns {
        byte_cell: regex::Regex::new(
            r"^mov (al|bl|cl|dl), byte ptr (\[0x[0-9a-f]+\]|\[bp ([-+]) (0x[0-9a-f]+)\])$",
        )
        .unwrap(),
        word_setup: regex::Regex::new(
            r"^mov (ax|bx|cx|dx|si|di|al|bl|cl|dl|ah|bh|ch|dh), (0x[0-9a-f]+|\d+|\[0x[0-9a-f]+\])$",
        )
        .unwrap(),
        long_setup: regex::Regex::new(
            r"^mov ax, (?:word ptr )?(0x[0-9a-f]+|\d+|\[0x[0-9a-f]+\])$",
        )
        .unwrap(),
        far_setup: regex::Regex::new(r"^(mov|lea) (di|si|bx), (.+)$")
            .unwrap(),
        bare_num: regex::Regex::new(r"^(0x[0-9a-f]+|\d+)$").unwrap(),
    })
}

/// Capstone text of one instruction (`Insn.text`).
fn insn_text(ins: &MInsn) -> String {
    format!("{} {}", ins.mnemonic, ins.op_str)
        .trim_end()
        .to_string()
}

/// Parse a regex-2/3 numeric source (hex or decimal, unbounded
/// like the original's `int()`).
fn parse_bigint(text: &str) -> num_bigint::BigInt {
    if let Some(hex) = text.strip_prefix("0x") {
        num_bigint::BigInt::parse_bytes(hex.as_bytes(), 16).unwrap()
    } else {
        num_bigint::BigInt::parse_bytes(text.as_bytes(), 10).unwrap()
    }
}

/// Constant character indices fold into DS addresses. Only mutable
/// zero-based string tables qualify; exclude length bytes and Low aliases.
pub(crate) fn string_table_byte(
    value: i64,
    variables: &IndexMap<i64, (String, String)>,
    table_layouts: &IndexMap<i64, (i64, i64, String, Option<i64>)>,
    prefix: &str,
) -> Option<String> {
    if variables.contains_key(&value) {
        return None;
    }
    let mut actual = None;
    for (&base, (count, stride, kind, cap)) in table_layouts {
        if kind != "string" || !(2..=256).contains(stride)
            || *cap != Some(*stride - 1) || value <= base
        {
            continue;
        }
        let delta = value.checked_sub(base)?;
        let index = delta / *stride;
        let Some((name, ty)) = variables.get(&base) else { continue };
        if index >= *count || ty != "table"
            || name.rsplit('.').next()? != format!("G{base:04X}")
        {
            continue;
        }
        let offset = delta % *stride;
        if offset == 0 || actual.is_some() {
            return None;
        }
        actual = Some(format!("Byte({prefix}{name}[{index}][{offset}])"));
    }
    actual
}

/// Twin of `unit_reconstruct._param_arg_text`: Pascal text for
/// one call argument, else None. Every map but `variables`,
/// `record_text`, and `own_slots` stays optional exactly like
/// the original (live callers pass Some for the four ctx maps
/// and vary only `sink`/`vsink`/`param_temps`); `order`,
/// `sink`, and `vsink` mutate in place.
#[allow(clippy::too_many_arguments)]
pub fn param_arg_text(
    insns: &[MInsn],
    pos: i64,
    slot: &ParamSlotMirror,
    variables: &IndexMap<i64, (String, String)>,
    record_text: &IndexMap<i64, Vec<u8>>,
    prefix: &str,
    order: &mut Vec<i64>,
    frame_locals: Option<&IndexMap<i64, (String, String)>>,
    own_slots: &[ParamSlotMirror],
    table_layouts: Option<&IndexMap<i64, (i64, i64, String, Option<i64>)>>,
    frame_caps: Option<&IndexMap<i64, i64>>,
    string_caps: Option<&IndexMap<i64, i64>>,
    sink: Option<&mut Vec<bool>>,
    vsink: Option<&mut Vec<crate::s1b::VsinkVote>>,
    param_temps: Option<&IndexMap<i64, String>>,
) -> Option<String> {
    let pats = arg_patterns();
    let no_frame: IndexMap<i64, (String, String)> = IndexMap::new();
    let frame = frame_locals.unwrap_or(&no_frame);
    if slot.size == 2 {
        let setup = crate::span::at(insns, pos);
        if setup.raw.as_slice() == b"\x31\xc0"
            && slot.typename == "Word" && !slot.is_var && !slot.is_link && !slot.is_result
            && !setup.reloc
            && pos + 1 < insns.len() as i64
            && !crate::span::at(insns, pos + 1).reloc
            && crate::span::at(insns, pos + 1).raw.as_slice() == b"\x50"
        {
            return Some("0".into());
        }
        if setup.id == X86_INS_PUSH {
            if setup.raw.len() >= 2
                && setup.raw[..2] == [0xff, 0x36]
                && setup.raw.len() == 4
            {
                let addr = u16::from_le_bytes([
                    setup.raw[2],
                    setup.raw[3],
                ]) as i64;
                let entry = variables.get(&addr)?;
                if entry.1 != "word"
                    && entry.1 != "integer"
                    && entry.1 != "byte"
                {
                    return None;
                }
                return Some(format!("{prefix}{}", entry.0));
            }
            if ![3, 4].contains(&setup.raw.len())
                || setup.raw[..1] != [0xff]
                || (setup.raw[1] >> 3) & 7 != 6
                || ![0x46, 0x86].contains(&(setup.raw[1] & 0xc7))
                || !(setup.raw.len() == 4
                    || setup.raw[1] & 0xc0 == 0x40)
            {
                return None;
            }
            let size =
                if setup.raw[1] & 0xc0 == 0x40 { 3 } else { 4 };
            if setup.raw.len() != size {
                return None;
            }
            let disp = if size == 3 {
                setup.raw[2] as i8 as i64
            } else {
                i16::from_le_bytes([setup.raw[2], setup.raw[3]])
                    as i64
            };
            if disp >= 0 {
                let slot_no = own_slots
                    .iter()
                    .enumerate()
                    .find(|(_, own)| {
                        own.offset == disp && own.size == 2
                    })
                    .map(|(n, _)| n)?;
                return Some(param_slot_name(slot_no as i64));
            }
            let entry = frame.get(&-disp)?;
            if entry.1 != "word"
                && entry.1 != "integer"
                && entry.1 != "byte"
            {
                return None;
            }
            return Some(entry.0.clone());
        }
        if setup.id != X86_INS_MOV || pos + 1 >= insns.len() as i64 {
            return None;
        }
        // Boolean(global) keeps AL intact.
        if slot.typename == "Boolean"
            && setup.raw.len() == 3 && setup.raw[0] == 0xa0
            && crate::span::at(insns, pos + 1).raw == [0x50]
        {
            let addr = u16::from_le_bytes([setup.raw[1], setup.raw[2]]);
            let entry = variables.get(&i64::from(addr))?;
            return matches!(entry.1.as_str(), "byte" | "shortint")
                .then(|| format!("Boolean({prefix}{})", entry.0));
        }
        let text = insn_text(setup);
        if let Some(vec) = pats.byte_cell.captures(&text) {
            // No AH cleanup or normalization.
            if slot.typename == "Boolean" {
                if &vec[1] != "al"
                    || vec.get(3)?.as_str() != "-"
                    || crate::span::at(insns, pos + 1).raw != [0x50]
                {
                    return None;
                }
                let depth = i64::from_str_radix(vec[4].strip_prefix("0x")?, 16).ok()?;
                let entry = frame.get(&depth)?;
                return (entry.1 == "byte").then(|| format!("Boolean({})", entry.0));
            }
            if slot.typename != "Byte" {
                return None;
            }
            let name;
            let entry;
            if vec.get(3).is_none() {
                let bracket = vec.get(2).unwrap().as_str();
                let digits = &bracket[1..bracket.len() - 1];
                let digits =
                    digits.strip_prefix("0x").unwrap_or(digits);
                let addr = i64::from_str_radix(digits, 16).ok()?;
                entry = variables.get(&addr)?;
                name = format!("{prefix}{}", entry.0);
            } else {
                let digits = vec.get(4).unwrap().as_str();
                let digits =
                    digits.strip_prefix("0x").unwrap_or(digits);
                let mut disp =
                    i64::from_str_radix(digits, 16).ok()?;
                if vec.get(3).unwrap().as_str() == "-" {
                    disp = -disp;
                }
                if disp >= 0 {
                    return None;
                }
                entry = frame.get(&-disp)?;
                name = entry.0.clone();
            }
            if entry.1 == "byte" {
                return Some(name);
            }
            if entry.1 == "word" || entry.1 == "integer" {
                return Some(format!("Byte({name})"));
            }
            return None;
        }
        let matched = pats.word_setup.captures(&text)?;
        let src = matched.get(2).unwrap().as_str();
        if let Some(bracket) = src.strip_prefix('[') {
            let digits = &bracket[..bracket.len() - 1];
            let digits = digits.strip_prefix("0x").unwrap_or(digits);
            let addr = i64::from_str_radix(digits, 16).ok()?;
            let entry = variables.get(&addr)?;
            if entry.1 != "word"
                && entry.1 != "integer"
                && entry.1 != "byte"
            {
                return None;
            }
            return Some(format!("{prefix}{}", entry.0));
        }
        let value = parse_bigint(src);
        if slot.typename == "Boolean"
            && (value == num_bigint::BigInt::from(0)
                || value == num_bigint::BigInt::from(1))
        {
            return Some(if value == num_bigint::BigInt::from(0) {
                "False".to_string()
            } else {
                "True".to_string()
            });
        }
        return Some(value.to_string());
    }
    if slot.size == 4 {
        if slot.typename == "LongInt" {
            // A var LongInt passes the address of the low word. Keep
            // this distinct from the high/low pushes of a value actual.
            if slot.is_var {
                let [setup, seg, off, ..] = insns.get(usize::try_from(pos).ok()?..)? else {
                    return None;
                };
                let &[0xbf, lo, hi] = setup.raw.as_slice() else { return None };
                if setup.reloc || seg.reloc || off.reloc || seg.raw != [0x1e] || off.raw != [0x57] {
                    return None;
                }
                let addr = i64::from(u16::from_le_bytes([lo, hi]));
                let entry = variables.get(&addr)?;
                return (addr <= 0xfffc && entry.1 == "longint")
                    .then(|| format!("{prefix}{}", entry.0));
            }
            if let Some(addr) = crate::s3::global_long_push(insns, pos) {
                let entry = variables.get(&addr)?;
                return (entry.1 == "longint")
                    .then(|| format!("{prefix}{}", entry.0));
            }
            if pos + 3 >= insns.len() as i64 {
                return None;
            }
            let setup = crate::span::at(insns, pos);
            let ext = crate::span::at(insns, pos + 1);
            let hi = crate::span::at(insns, pos + 2);
            let lo = crate::span::at(insns, pos + 3);
            if ext.raw != [0x99] || hi.raw != [0x52] || lo.raw != [0x50] {
                return None;
            }
            let setup_text = insn_text(setup);
            let matched = pats.long_setup.captures(&setup_text)?;
            let src = matched.get(1).unwrap().as_str();
            if let Some(bracket) = src.strip_prefix('[') {
                let digits = &bracket[..bracket.len() - 1];
                let digits =
                    digits.strip_prefix("0x").unwrap_or(digits);
                let addr = i64::from_str_radix(digits, 16).ok()?;
                let entry = variables.get(&addr)?;
                if entry.1 != "integer" {
                    return None;
                }
                return Some(format!("{prefix}{}", entry.0));
            }
            return Some(parse_bigint(src).to_string());
        }
        if slot.typename == "string" {
            let arm = crate::m1::frame_array_arm(insns, pos);
            if let Some((folded, stride, counter, _)) = arm {
                let folded_text = folded.to_string();
                let stride_text = stride.to_string();
                let name = frame.values().find_map(|entry| {
                    let parts: Vec<&str> =
                        entry.1.split(':').collect();
                    if parts.len() >= 3 && parts[0] == "array"
                        && parts[1] == folded_text
                        && parts[2] == stride_text
                    {
                        Some(entry.0.clone())
                    } else {
                        None
                    }
                })?;
                let index_text = if counter.0 == "local" {
                    let entry = frame.get(&counter.1)?;
                    if entry.1 != "byte"
                        && entry.1 != "word"
                        && entry.1 != "integer"
                    {
                        return None;
                    }
                    entry.0.clone()
                } else {
                    let entry = variables.get(&counter.1)?;
                    if !matches!(entry.1.as_str(), "byte" | "word" | "integer") {
                        return None;
                    }
                    format!("{prefix}{}", entry.0)
                };
                if slot.is_var {
                    // A sized element passed by reference needs {$V-}.
                    if stride > 256 {
                        return None;
                    }
                    sink?.push(true);
                }
                return Some(format!("{name}[{index_text}]"));
            }
        }
        if !slot.is_var
            && slot.typename == "string"
            && table_layouts.is_some()
        {
            let table = crate::m1::str_table_arm(insns, pos);
            if let Some(((space, ident, adjust, factor, base), _)) =
                table
            {
                let layout = table_layouts.unwrap().get(&base)?;
                let entry = variables.get(&base)?;
                if layout.1 != factor
                    || layout.2 != "string"
                    || entry.1 != "table"
                {
                    return None;
                }
                let mut index_text;
                if space == "local" {
                    let counter = frame.get(&ident)?;
                    if counter.1 != "byte"
                        && counter.1 != "word"
                        && counter.1 != "integer"
                    {
                        return None;
                    }
                    index_text = counter.0.clone();
                } else {
                    let counter = variables.get(&ident)?;
                    if counter.1 != "byte"
                        && counter.1 != "word"
                        && counter.1 != "integer"
                    {
                        return None;
                    }
                    index_text =
                        format!("{prefix}{}", counter.0);
                }
                if adjust != 0 {
                    index_text = if adjust < 0 {
                        format!("{index_text} - {}", -adjust)
                    } else {
                        format!("{index_text} + {adjust}")
                    };
                }
                return Some(format!(
                    "{prefix}{}[{index_text}]",
                    entry.0
                ));
            }
        }
        if pos + 2 >= insns.len() as i64 {
            return None;
        }
        let setup = crate::span::at(insns, pos);
        let seg = crate::span::at(insns, pos + 1);
        let off = crate::span::at(insns, pos + 2);
        let setup_text = insn_text(setup);
        let matched = pats.far_setup.captures(&setup_text)?;
        let reg = matched.get(2).unwrap().as_str();
        let src = matched.get(3).unwrap().as_str();
        let seg_text = insn_text(seg);
        if seg_text != "push ds"
            && seg_text != "push ss"
            && seg_text != "push cs"
            && seg_text != "push es"
            || insn_text(off) != format!("push {reg}")
        {
            return None;
        }
        if setup.id == X86_INS_LEA || seg_text == "push ss" {
            let want_reg = match reg {
                "bx" => 3,
                "si" => 6,
                "di" => 7,
                _ => return None,
            };
            if setup.id != X86_INS_LEA
                || seg_text != "push ss"
                || insn_text(off) != format!("push {reg}")
                || setup.reloc
                || ![3, 4].contains(&setup.raw.len())
                || setup.raw[..1] != [0x8d]
                || ![0x46, 0x86].contains(&(setup.raw[1] & 0xc7))
                || (setup.raw[1] >> 3) & 7 != want_reg
            {
                return None;
            }
            let depth = if setup.raw.len() == 4 {
                -i16::from_le_bytes([setup.raw[2], setup.raw[3]])
                    as i64
            } else {
                -(setup.raw[2] as i8 as i64)
            };
            if depth <= 0 {
                return None;
            }
            let entry;
            let owned;
            if let Some(found) = frame.get(&depth) {
                entry = found;
            } else {
                let temp = param_temps?.get(&depth)?;
                owned = (temp.clone(), "string".to_string());
                entry = &owned;
            }
            if slot.is_var {
                if var_want(&slot.typename).as_deref() != Some(entry.1.as_str()) {
                    // TPC passes Word(I) by address for an Integer local:
                    // the cast keeps the same SS:DI pair without a temporary.
                    if slot.typename == "Word" && entry.1 == "integer"
                        && crate::m1::lea_str_arm(insns, pos)
                            == Some((depth, if depth <= 128 { 5 } else { 6 }))
                    {
                        return Some(format!("Word({})", entry.0));
                    }
                    return None;
                }
                if slot.typename == "string"
                    && frame_caps.map_or(0xff, |caps| {
                        caps.get(&depth).copied().unwrap_or(0xff)
                    }) != 0xff
                {
                    match sink {
                        Some(list) => list.push(true),
                        None => return None,
                    }
                }
            } else if slot.typename != "Pointer"
                && (entry.1 != "string" || slot.typename != "string")
            {
                return None;
            }
            if slot.typename == "Pointer" && !slot.is_var {
                return Some(format!("@{}", entry.0));
            }
            return Some(entry.0.clone());
        }
        let addr = pats.bare_num.captures(src)?;
        let digits = addr.get(1).unwrap().as_str();
        let value: i64 = if let Some(hex) = digits.strip_prefix("0x") {
            i64::from_str_radix(hex, 16).ok()?
        } else {
            digits.parse::<i64>().ok()?
        };
        if seg_text == "push ds" {
            // Constant var Byte indices fold to DS offsets.
            // Only mutable zero-based global tables qualify, never Low aliases.
            if !variables.contains_key(&value) && slot.is_var && slot.typename == "Byte"
                && reg == "di" && setup.raw.first() == Some(&0xbf) && !setup.reloc
            {
                return string_table_byte(value, variables, table_layouts?, prefix);
            }
            let entry = variables.get(&value)?;
            if slot.is_var {
                let need = var_want(&slot.typename);
                if need.as_deref() != Some(entry.1.as_str()) {
                    if let (Some(votes), Some(need)) = (vsink, need) {
                        if (need == "byte"
                            || need == "word"
                            || need == "integer")
                            && scalar_width(&entry.1)
                                == scalar_width(need)
                        {
                            votes.push(
                                crate::s1b::VsinkVote::Var(
                                    value,
                                    need.to_string(),
                                ),
                            );
                        }
                    }
                    return None;
                }
                if slot.typename == "string" {
                    let capacity = string_caps?.get(&value)?;
                    if *capacity != 0xff {
                        sink?.push(true);
                    }
                }
            } else if slot.typename != "Pointer"
                && entry.1 != "string"
                && entry.1 != "text"
            {
                return None;
            }
            let name = format!("{prefix}{}", entry.0);
            if slot.typename == "Pointer" && !slot.is_var {
                return Some(format!("@{name}"));
            }
            return Some(name);
        }
        if seg_text == "push cs" {
            if slot.is_var || slot.typename != "string" {
                return None;
            }
            let text = record_text.get(&value)?;
            if !order.contains(&value) {
                order.push(value);
            }
            return Some(pas_string_literal(text));
        }
        return None;
    }
    None
}

/// Twin of `reconstruct._array_element`: (array name, index)
/// holding `offset`, else None (first match in map order).
pub fn array_element(
    arrays: &IndexMap<i64, (String, i64)>,
    offset: i64,
) -> Option<(String, i64)> {
    for (base, (name, size)) in arrays.iter() {
        if *base <= offset && offset < base + size {
            return Some((name.clone(), offset - base));
        }
    }
    None
}

/// Twin of `_SpanCtx.own_name`: the entries spelling of an
/// intra-paragraph target, defaulting to `Pxxxx`.
pub fn own_name(ctx: &SpanCtx, target: i64) -> String {
    ctx.entries
        .get(&ctx.paragraph)
        .and_then(|group| group.get(&target))
        .cloned()
        .unwrap_or_else(|| format!("P{target:04X}"))
}

/// Twin of `unit_reconstruct._byte_target`: Pascal name for a
/// byte destination, scalar cell or array member.
pub fn byte_target(ctx: &SpanCtx, offset: i64) -> Option<String> {
    if let Some(entry) = ctx.variables.get(&offset) {
        if entry.1 == "byte" || entry.1 == "shortint" {
            return Some(var_text(ctx, offset, entry));
        }
    }
    let (name, index) = array_element(&ctx.arrays, offset)?;
    Some(format!("{name}[{index}]"))
}

/// Twin of `unit_reconstruct._widen_name`: Pascal name for a
/// widened cell of one of `kinds`.
pub fn widen_name(
    ctx: &SpanCtx,
    scope: &str,
    key: i64,
    kinds: &[&str],
) -> Option<String> {
    if scope == "global" {
        let entry = ctx.variables.get(&key)?;
        if !kinds.contains(&entry.1.as_str()) {
            return None;
        }
        return Some(var_text(ctx, key, entry));
    }
    if scope == "local" {
        let entry = ctx.frame_locals.get(&key)?;
        if !kinds.contains(&entry.1.as_str()) {
            return None;
        }
        return Some(entry.0.clone());
    }
    let (name, slot) = value_param(ctx, key)?;
    if !kinds.contains(&slot.typename.to_lowercase().as_str()) {
        return None;
    }
    Some(name)
}

/// Twin of `unit_reconstruct._ifield_kind`: layout kind for
/// one scaled word-field part, else None. Only the factor,
/// displacement, and width matter (the tag and counter ride
/// along unused).
pub fn ifield_kind(
    ctx: &SpanCtx,
    factor: i64,
    disp: i64,
    width: i64,
) -> Option<String> {
    for (rec_base, layout) in ctx.record_layouts.iter() {
        if layout.stride != factor {
            continue;
        }
        if record_name(ctx, *rec_base).is_none() {
            continue;
        }
        for (off, kind, _) in layout.fields.iter() {
            if (width == 1 && kind != "byte")
                || (width == 2 && kind != "word" && kind != "integer")
            {
                continue;
            }
            if disp == rec_base + off - layout.stride
                || (disp == rec_base + off && layout.lo == 0)
            {
                return Some(kind.clone());
            }
        }
    }
    None
}

/// Twin of `unit_reconstruct._word_ref_entry`: (Pascal name,
/// declared kind) for a scalar word cell.
pub fn word_ref_entry(
    ctx: &SpanCtx,
    tag: &str,
    val: i64,
) -> Option<(String, String)> {
    if tag == "mem" {
        let entry = ctx.variables.get(&val)?;
        return Some((var_text(ctx, val, entry), entry.1.clone()));
    }
    if tag != "frame" {
        return None;
    }
    if val < 0 {
        return ctx.frame_locals.get(&-val).cloned();
    }
    let (name, slot) = value_param(ctx, val)?;
    let kind = match slot.typename.as_str() {
        "Integer" => "integer",
        "Word" => "word",
        "Byte" => "byte",
        "ShortInt" => "shortint",
        "LongInt" => "longint",
        _ => return None,
    };
    Some((name, kind.to_string()))
}

pub(crate) fn signed_global_byte(ctx: &SpanCtx, addr: i64) -> Option<String> {
    let (name, kind) = word_ref_entry(ctx, "mem", addr)?;
    match kind.as_str() {
        "shortint" => Some(name),
        "byte" => Some(format!("ShortInt({name})")),
        _ => None,
    }
}

/// Resolve a word reference whose tag has not yet been validated.
#[cfg(any(test, feature = "python"))]
pub fn word_ref_entry_with_tag(
    ctx: &SpanCtx,
    tag: &crate::span::Val,
    val: i64,
) -> Option<(String, String)> {
    let crate::span::Val::Str(tag) = tag else { return None };
    word_ref_entry(ctx, tag, val)
}

/// Twin of `unit_reconstruct._real_const`: (literal, stop)
/// for a Real constant loaded into `regs`.
pub fn real_const(
    insns: &[MInsn],
    pos: i64,
    regs: (i64, i64, i64),
) -> Option<(String, i64)> {
    let mut words = Vec::with_capacity(3);
    let mut cursor = pos;
    for reg in [regs.0, regs.1, regs.2] {
        if cursor >= insns.len() as i64 {
            return None;
        }
        let ins = crate::span::at(insns, cursor);
        if let Some((got, (kind, value))) = s1a::reg_load(ins) {
            if got == reg && kind == "imm" {
                words.push(value);
                cursor += 1;
                continue;
            }
        }
        if s1a::reg_zero(ins) == Some(reg) {
            words.push(0);
            cursor += 1;
            continue;
        }
        return None;
    }
    let raw = [
        (words[0] & 0xff) as u8,
        ((words[0] >> 8) & 0xff) as u8,
        (words[1] & 0xff) as u8,
        ((words[1] >> 8) & 0xff) as u8,
        (words[2] & 0xff) as u8,
        ((words[2] >> 8) & 0xff) as u8,
    ];
    Some((real_literal(&raw), cursor))
}

/// Twin of `unit_reconstruct._real_reg_leaf`: (text, stop)
/// for a six-byte Real parameter loaded into `regs`.
pub fn real_reg_leaf(
    ctx: &SpanCtx,
    insns: &[MInsn],
    pos: i64,
    regs: (i64, i64, i64),
) -> Option<(String, i64)> {
    let mut loads = Vec::with_capacity(3);
    let mut cursor = pos;
    for reg in [regs.0, regs.1, regs.2] {
        if cursor >= insns.len() as i64 {
            return None;
        }
        let hit = s1a::reg_load(crate::span::at(insns, cursor))?;
        if hit.0 != reg || hit.1 .0 == "imm" {
            return None;
        }
        loads.push(hit.1);
        cursor += 1;
    }
    let anchor = &loads[0];
    for (step, other) in loads[1..].iter().enumerate() {
        if other.0 != anchor.0
            || other.1 != anchor.1 + 2 * (step as i64 + 1)
        {
            return None;
        }
    }
    if anchor.0 == "frame" && anchor.1 > 0 {
        if let Some((name, slot)) = value_param(ctx, anchor.1) {
            if slot.typename == "Real" {
                return Some((name, cursor));
            }
        }
    }
    // Only the Rust data model types a global as Real.
    if anchor.0 == "mem" {
        if let Some(entry) = ctx.variables.get(&anchor.1).filter(|entry| entry.1 == "real") {
            return Some((var_text(ctx, anchor.1, entry), cursor));
        }
    }
    None
}

/// The Real routines that take their operand in dx:bx:ax and leave the
/// result there, by the Pascal function they implement.
pub(crate) fn real_function(ctx: &SpanCtx, ins: &MInsn) -> Option<&'static str> {
    let (segment, offset) = ins.far_call?;
    if ins.id != X86_INS_LCALL || Some(segment) != ctx.system_seg {
        return None;
    }
    let name = &ctx.helpers.get(&offset)?.name;
    crate::helpers::REAL_FUNCTIONS.iter().find(|(helper, _)| helper == name).map(|&(_, function)| function)
}

/// A Real argument pushed high word first: a value parameter or a global,
/// or the accumulator after an expression. Returns (text, stop).
pub fn real_pushed_leaf(ctx: &SpanCtx, insns: &[MInsn], pos: i64) -> Option<(String, i64)> {
    let words: Vec<_> = insns.get(pos as usize..pos as usize + 3)?.iter().map(|ins| {
        if ins.reloc {
            return None;
        }
        match *ins.raw.as_slice() {
            [0xff, 0x36, low, high] => Some(("mem", i64::from(u16::from_le_bytes([low, high])))),
            [0xff, 0x76, disp] => Some(("frame", i64::from(disp as i8))),
            [0xff, 0xb6, low, high] => Some(("frame", i64::from(i16::from_le_bytes([low, high])))),
            _ => None,
        }
    }).collect::<Option<_>>()?;
    let (space, low) = words[2];
    if words[1] != (space, low + 2) || words[0] != (space, low + 4) {
        return None;
    }
    let text = if space == "mem" {
        let entry = ctx.variables.get(&low).filter(|entry| entry.1 == "real")?;
        var_text(ctx, low, entry)
    } else {
        let (name, slot) = value_param(ctx, low)?;
        (slot.typename == "Real").then_some(name)?
    };
    Some((text, pos + 3))
}

/// A call of an own function with a Real result. Its Real arguments are
/// pushed in declaration order. Returns (text, stop).
fn real_call_leaf(
    ctx: &mut SpanCtx,
    insns: &[MInsn],
    pos: i64,
    depth: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(String, i64)> {
    if depth >= 4 || !(ctx.compose || ctx.main_body) || !ctx.results.values().any(|kind| kind == "Real") {
        return None;
    }
    real_call_from(ctx, insns, pos, Vec::new(), depth, helper_names)
}

/// The rest of `real_call_leaf` after the arguments in `args`. An argument
/// can end where a longer one would also end, so each parse is tried.
fn real_call_from(
    ctx: &mut SpanCtx,
    insns: &[MInsn],
    cursor: i64,
    mut args: Vec<String>,
    depth: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(String, i64)> {
    let ins = insns.get(cursor as usize)?;
    if args.len() > 8 {
        return None;
    }
    if let (Some(target), [0xe8, _, _], false) = (ins.branch_target, ins.raw.as_slice(), ins.reloc) {
        if ctx.results.get(&target).map(String::as_str) != Some("Real") {
            return None;
        }
        let slots = ctx.params.get(&target)?;
        let declared: Vec<_> = slots.iter().filter(|slot| !slot.is_result && !slot.is_link).collect();
        if declared.len() != args.len() || declared.iter().any(|slot| slot.typename != "Real" || slot.is_var) {
            return None;
        }
        let name = own_name(ctx, target);
        let text = if args.is_empty() { name } else { format!("{name}({})", args.join(", ")) };
        return Some((text, cursor + 1));
    }
    if let Some((text, stop)) = real_pushed_leaf(ctx, insns, cursor) {
        args.push(text);
        return real_call_from(ctx, insns, stop, args, depth, helper_names);
    }
    // The caller is still parsing its own position, so an argument gets a
    // memo of its own.
    let mut parses = real_parses_memo(ctx, insns, cursor, depth + 1, &mut HashMap::new(), helper_names, &HashMap::new());
    parses.retain(|(_, stop, _)| s1a::push_acc(insns, *stop));
    parses.sort_by_key(|(_, stop, _)| std::cmp::Reverse(*stop));
    for (text, stop, _) in parses {
        let mut longer = args.clone();
        longer.push(text);
        if let Some(found) = real_call_from(ctx, insns, stop + 3, longer, depth, helper_names) {
            return Some(found);
        }
    }
    None
}

/// `-X` for the accumulator: TPC flips the sign bit unless the exponent
/// is zero (probe NEG).
fn real_negation(insns: &[MInsn], mid: i64) -> bool {
    insns.get(mid as usize..mid as usize + 3).is_some_and(|three| {
        three[0].raw == [0x08, 0xc0] && three[1].raw == [0x74, 0x03] && three[2].raw == [0x80, 0xf6, 0x80]
            && three.iter().all(|ins| !ins.reloc)
    })
}

/// Twin of `unit_reconstruct._record_field_at`: (field text,
/// kind, capacity) for a direct record-field address.
pub fn record_field_at(
    ctx: &SpanCtx,
    addr: i64,
) -> Option<(String, String, Option<i64>)> {
    for (rec_base, layout) in ctx.record_layouts.iter() {
        let Some(name) = record_name(ctx, *rec_base) else {
            continue;
        };
        if layout.stride == 0 {
            continue;
        }
        let rel = addr - rec_base;
        if rel < 0 || rel >= layout.count * layout.stride {
            continue;
        }
        let index = rel / layout.stride + layout.lo;
        let off = rel % layout.stride;
        for (field_off, kind, capacity) in layout.fields.iter() {
            if *field_off != off {
                continue;
            }
            return Some((
                format!("{name}[{index}].F{off:04X}"),
                kind.clone(),
                *capacity,
            ));
        }
    }
    None
}

/// Twin of `unit_reconstruct._frame_array_element`: Pascal
/// text for a frame string-array element `A[i]`. A malformed
/// `array:` kind (non-numeric parts) skips instead of raising:
/// the carver only writes numeric triples, so the raise is
/// unreachable in practice.
pub fn frame_array_element(
    ctx: &SpanCtx,
    folded: i64,
    stride: i64,
    space: &str,
    ident: i64,
) -> Option<String> {
    let index_text;
    if space == "local" {
        let entry = ctx.frame_locals.get(&ident)?;
        if entry.1 != "byte"
            && entry.1 != "shortint"
            && entry.1 != "word"
            && entry.1 != "integer"
        {
            return None;
        }
        index_text = entry.0.clone();
    } else {
        let var = ctx.variables.get(&ident)?;
        if var.1 != "byte"
            && var.1 != "shortint"
            && var.1 != "word"
            && var.1 != "integer"
        {
            return None;
        }
        index_text = var_text(ctx, ident, var);
    }
    for (_, (name, kind)) in ctx.frame_locals.iter() {
        if !kind.starts_with("array:") {
            continue;
        }
        let parts: Vec<&str> = kind.split(':').collect();
        if parts.len() != 4 {
            continue;
        }
        let got_folded: i64 = parts[1].parse().ok()?;
        let got_stride: i64 = parts[2].parse().ok()?;
        if got_folded == folded && got_stride == stride {
            return Some(format!("{name}[{index_text}]"));
        }
    }
    None
}

/// Twin of `unit_reconstruct._call_args_text`: Pascal texts
/// for call shapes over declarable slots. The ctx maps ride
/// as refs (every caller passes the live maps); `order` and
/// `vrelax` mutate in place with no rollback, exactly like
/// the original (the row wrapper only rewinds found.order).
#[allow(clippy::too_many_arguments)]
pub fn call_args_text(
    insns: &[MInsn],
    declarable: &[ParamSlotMirror],
    raw_args: &[(&str, i64, i64)],
    variables: &IndexMap<i64, (String, String)>,
    record_text: &IndexMap<i64, Vec<u8>>,
    prefix: &str,
    order: &mut Vec<i64>,
    frame_locals: &IndexMap<i64, (String, String)>,
    own_slots: &[ParamSlotMirror],
    table_layouts: &IndexMap<i64, (i64, i64, String, Option<i64>)>,
    frame_caps: &IndexMap<i64, i64>,
    string_caps: &IndexMap<i64, i64>,
    vrelax: &mut Vec<bool>,
) -> Option<Vec<String>> {
    if declarable.len() != raw_args.len() {
        return None;
    }
    let mut items = Vec::with_capacity(declarable.len());
    for (slot, (arg_kind, pushes, start)) in
        declarable.iter().zip(raw_args.iter())
    {
        if (slot.size == 2 && (*arg_kind, *pushes) != ("word", 1))
            || ((slot.size == 4 || slot.size == 6)
                && (*arg_kind, *pushes) != ("far", 2)
                && (*arg_kind, *pushes) != ("frame", 2)
                && (*arg_kind, *pushes) != ("table", 2)
                && (*arg_kind, *pushes) != ("long", 2))
        {
            return None;
        }
        let text = param_arg_text(
            insns,
            *start,
            slot,
            variables,
            record_text,
            prefix,
            order,
            Some(frame_locals),
            own_slots,
            Some(table_layouts),
            Some(frame_caps),
            Some(string_caps),
            Some(vrelax),
            None,
            None,
        )?;
        items.push(text);
    }
    Some(items)
}

/// Twin of `unit_reconstruct._record_field_ref`:
/// `Name[idx].Fxxxx` for one scaled record field.
pub fn record_field_ref(
    ctx: &SpanCtx,
    counter: &str,
    factor: i64,
    field_addr: i64,
    width: i64,
) -> Option<String> {
    record_field_matching(ctx, counter, factor, field_addr, |kind| {
        (width != 1 || kind == "byte")
            && (width != 2 || kind == "word" || kind == "integer")
    })
}

pub(crate) fn record_field_matching(
    ctx: &SpanCtx,
    counter: &str,
    factor: i64,
    field_addr: i64,
    accepts: impl Fn(&str) -> bool,
) -> Option<String> {
    for (rec_base, layout) in ctx.record_layouts.iter() {
        if layout.stride != factor {
            continue;
        }
        let Some(name) = record_name(ctx, *rec_base) else {
            continue;
        };
        for (off, kind, _) in layout.fields.iter() {
            if !accepts(kind) {
                continue;
            }
            let index;
            if field_addr == rec_base + off - layout.stride {
                if layout.lo == 1 {
                    index = counter.to_string();
                } else if counter.contains(' ')
                    || counter.contains('+')
                    || counter.contains('-')
                {
                    index = format!("({counter}) - 1");
                } else {
                    index = format!("{counter} - 1");
                }
            } else if field_addr == rec_base + off && layout.lo == 0 {
                index = counter.to_string();
            } else {
                continue;
            }
            return Some(format!("{name}[{index}].F{off:04X}"));
        }
    }
    None
}

/// Twin of `unit_reconstruct._word_table_text`: (element
/// text, elem kind) for a plain word/integer table. Only the
/// space, ident, adjust, factor, and base matter (the tag
/// rides along unused).
pub fn word_table_text(
    ctx: &SpanCtx,
    space: &str,
    ident: i64,
    adjust: i64,
    factor: i64,
    base: i64,
) -> Option<(String, String)> {
    if factor != 2 || adjust != 0 {
        return None;
    }
    let counter;
    if space == "local" {
        let entry = ctx.frame_locals.get(&ident)?;
        if entry.1 != "byte" {
            return None;
        }
        counter = entry.0.clone();
    } else if space == "param" {
        let (name, slot) = value_param(ctx, ident)?;
        if slot.typename.to_lowercase() != "byte" {
            return None;
        }
        counter = name;
    } else {
        let var = ctx.variables.get(&ident)?;
        if space == "global_word" {
            if !matches!(var.1.as_str(), "integer" | "word") { return None; }
        } else if var.1 != "byte" {
            return None;
        }
        counter = var_text(ctx, ident, var);
    }
    let layout = ctx.table_layouts.get(&base)?;
    let var = ctx.variables.get(&base)?;
    if layout.1 != 2
        || (layout.2 != "word" && layout.2 != "integer")
        || var.1 != "table"
    {
        return None;
    }
    let name = if ctx.local_tables.contains(&base) {
        var.0.clone()
    } else {
        format!("{}{}", ctx.prefix, var.0)
    };
    Some((format!("{name}[{counter}]"), layout.2.clone()))
}

/// Twin of `unit_reconstruct._ptr_table_field`: (field text,
/// kind, capacity) for a pointer table field. A zero stride
/// declines instead of raising: strides stay positive from
/// arms and carves alike, so the range error is unreachable
/// in practice.
pub fn ptr_table_field(
    ctx: &SpanCtx,
    space: &str,
    ident: i64,
    adjust: i64,
    factor: i64,
    base: i64,
    field: i64,
) -> Option<(String, String, Option<i64>)> {
    let mut counter;
    if space == "local" {
        let entry = ctx.frame_locals.get(&ident)?;
        if entry.1 != "byte" && entry.1 != "word" && entry.1 != "integer"
        {
            return None;
        }
        counter = entry.0.clone();
    } else {
        let var = ctx.variables.get(&ident)?;
        if var.1 != "byte" && var.1 != "word" && var.1 != "integer" {
            return None;
        }
        counter = var_text(ctx, ident, var);
    }
    if adjust != 0 {
        counter = if adjust < 0 {
            format!("{counter} - {}", -adjust)
        } else {
            format!("{counter} + {adjust}")
        };
    }
    pointer_field_at(ctx, &counter, factor, base, field)
}

pub(crate) fn pointer_field_at(
    ctx: &SpanCtx, counter: &str, factor: i64, base: i64, field: i64,
) -> Option<(String, String, Option<i64>)> {
    let layout = ctx.table_layouts.get(&base)?;
    let var = ctx.variables.get(&base)?;
    if var.1 != "table" || layout.1 != factor || layout.2 != "pointer" {
        return None;
    }
    let (count, stride) = (layout.0, layout.1);
    if stride <= 0 || field < 0 || field >= count * stride {
        return None;
    }
    let mut fields = None;
    let mut probe = base;
    while probe < base + count * stride {
        if let Some(got) = ctx.pointer_layouts.get(&probe) {
            fields = Some(got);
            break;
        }
        probe += stride;
    }
    let fields = fields?;
    let (kind, capacity) = fields.get(&field)?;
    let name = if ctx.local_tables.contains(&base) {
        var.0.clone()
    } else {
        format!("{}{}", ctx.prefix, var.0)
    };
    let element = format!("{name}[{counter}]");
    if field == 0 && fields.len() == 1 && fields.contains_key(&0) && kind == "string" {
        return Some((format!("{element}^"), kind.clone(), *capacity));
    }
    Some((format!("{element}^.F{field:04X}"), kind.clone(), *capacity))
}

/// The MUL-form string length load at the head of a Byte `for` loop.
pub(crate) fn byte_for_table_bound(insns: &[MInsn]) -> Option<(&'static str, i64, i64, i64)> {
    let [load, mul, mov_di, mov_al] = insns.get(..4)? else { return None };
    if insns[..4].iter().any(|ins| ins.reloc) || load.id != X86_INS_MOV || mov_di.raw != [0x8b, 0xf8] {
        return None;
    }
    let [0xb8, stride_lo, stride_hi] = load.raw.as_slice() else { return None };
    let [0x8a, 0x85, base_lo, base_hi] = mov_al.raw.as_slice() else { return None };
    let (space, offset) = match mul.raw.as_slice() {
        [0xf7, 0xa6, lo, hi] => ("local", -i64::from(i16::from_le_bytes([*lo, *hi]))),
        [0xf7, 0x66, disp] => ("local", -i64::from(*disp as i8)),
        [0xf7, 0x26, lo, hi] => ("global", i64::from(u16::from_le_bytes([*lo, *hi]))),
        _ => return None,
    };
    let stride = i64::from(u16::from_le_bytes([*stride_lo, *stride_hi]));
    let base = i64::from(u16::from_le_bytes([*base_lo, *base_hi]));
    (space == "global" || offset > 0).then_some((space, offset, stride, base))
}

/// Twin of `unit_reconstruct._table_source_text`: Pascal text
/// for one scaled string-table or record field.
pub fn table_source_text(
    ctx: &SpanCtx,
    space: &str,
    ident: i64,
    adjust: i64,
    factor: i64,
    base: i64,
    capacity: Option<i64>,
) -> Option<String> {
    let counter;
    if space == "local" {
        let entry = ctx.frame_locals.get(&ident)?;
        if entry.1 != "byte" && entry.1 != "word" && entry.1 != "integer"
        {
            return None;
        }
        counter = entry.0.clone();
    } else {
        let var = ctx.variables.get(&ident)?;
        if var.1 != "byte" && var.1 != "word" && var.1 != "integer" {
            return None;
        }
        counter = var_text(ctx, ident, var);
    }
    let mut index_text = counter;
    if adjust != 0 {
        index_text = if adjust < 0 {
            format!("{index_text} - {}", -adjust)
        } else {
            format!("{index_text} + {adjust}")
        };
    }
    if let Some(field) = record_string_ref(ctx, &index_text, factor, base, capacity, true) {
        return Some(field);
    }
    let layout = ctx.table_layouts.get(&base)?;
    let var = ctx.variables.get(&base)?;
    if layout.1 != factor || layout.2 != "string" || var.1 != "table" {
        return None;
    }
    if capacity.is_some() && layout.3 != capacity {
        return None;
    }
    let name = if ctx.local_tables.contains(&base) {
        var.0.clone()
    } else {
        format!("{}{}", ctx.prefix, var.0)
    };
    Some(format!("{name}[{index_text}]"))
}

/// Value string from a scaled record.
pub fn record_string_arg(
    ctx: &SpanCtx,
    insns: &[MInsn],
    pos: i64,
    slot: &ParamSlotMirror,
) -> Option<String> {
    if slot.size != 4 || slot.is_var || slot.typename != "string" {
        return None;
    }
    let ((space, ident, adjust, factor, base), _) =
        crate::m1::str_table_arm(insns, pos)?;
    if s1a::index_counter_load(insns.get(pos as usize)?) != Some((space, ident, 1))
        || counter_kind(ctx, "counter", space, ident)? != "byte"
    {
        return None;
    }
    let counter = IfieldCounter::from_counter4("counter", space, ident, adjust);
    let text = ifield_counter_text(ctx, &counter)?;
    record_string_ref(ctx, &text, factor, base, None, false)
}

/// Twin of `unit_reconstruct._record_string_ref`.
pub fn record_string_ref(
    ctx: &SpanCtx,
    index_text: &str,
    factor: i64,
    base: i64,
    capacity: Option<i64>,
    allow_adjust: bool,
) -> Option<String> {
    for (rec_base, layout) in ctx.record_layouts.iter() {
        if layout.stride != factor {
            continue;
        }
        let Some(name) = record_name(ctx, *rec_base) else {
            continue;
        };
        for (off, kind, cap) in layout.fields.iter() {
            if kind != "string" {
                continue;
            }
            if capacity.is_some() && *cap != capacity {
                continue;
            }
            if base == rec_base + off - layout.stride {
                if layout.lo == 1 {
                    return Some(format!(
                        "{name}[{index_text}].F{off:04X}"
                    ));
                }
                if !allow_adjust {
                    continue;
                }
                let folded = if index_text.contains(' ')
                    || index_text.contains('+')
                    || index_text.contains('-')
                {
                    format!("({index_text}) - 1")
                } else {
                    format!("{index_text} - 1")
                };
                return Some(format!("{name}[{folded}].F{off:04X}"));
            }
            if base == rec_base + off && layout.lo == 0 {
                return Some(format!(
                    "{name}[{index_text}].F{off:04X}"
                ));
            }
        }
    }
    None
}

/// Twin of `unit_reconstruct._trunccall_at`: (call text, stop,
/// result) for `F(Trunc(text))` at `mid`.
pub fn trunccall_at(
    ctx: &SpanCtx,
    insns: &[MInsn],
    mid: i64,
    text: &str,
    span_set: &HashSet<i64>,
    ret_of: &IndexMap<i64, i64>,
) -> Option<(String, i64, Option<String>)> {
    if mid >= insns.len() as i64
        || real_helper(ctx, crate::span::at(insns, mid))
            != Some("real_trunc".to_string())
    {
        return None;
    }
    let arg = mid + 1;
    if arg >= insns.len() as i64 {
        return None;
    }
    let push = crate::span::at(insns, arg);
    if push.reloc || push.raw != [0x50] {
        return None;
    }
    let mut call_at = arg + 1;
    if call_at + 1 < insns.len() as i64
        && crate::span::at(insns, call_at).raw == [0x0e]
        && !crate::span::at(insns, call_at).reloc
        && (crate::span::at(insns, call_at + 1).id == X86_INS_CALL && !has_pfx(&crate::span::at(insns, call_at + 1).raw, &[0xF2]))
    {
        call_at += 1;
    }
    if call_at >= insns.len() as i64 {
        return None;
    }
    let call = crate::span::at(insns, call_at);
    let (name, slots, result);
    if (call.id == X86_INS_CALL && !has_pfx(&call.raw, &[0xF2]))
        && call.raw.first().copied() == Some(0xe8)
        && call.raw.len() == 3
        && !call.reloc
    {
        let target = call.branch_target?;
        if !span_set.contains(&target) {
            return None;
        }
        if ret_of.get(&target) != Some(&2) {
            return None;
        }
        let observed = ctx.entries.get(&ctx.paragraph);
        let seen = observed.is_some_and(|group| group.contains_key(&target));
        if !seen && target >= ctx.body_start - 3 {
            return None;
        }
        slots = ctx.params.get(&target);
        name = Some(own_name(ctx, target));
        result = ctx.results.get(&target).cloned();
    } else if call.id == X86_INS_LCALL
        && call.raw.len() == 5
        && call.far_call.is_some()
    {
        let (seg, off) = call.far_call.unwrap();
        if seg == ctx.paragraph {
            if !span_set.contains(&off) || ret_of.get(&off) != Some(&2) {
                return None;
            }
            let observed = ctx.entries.get(&ctx.paragraph);
            let seen =
                observed.is_some_and(|group| group.contains_key(&off));
            if !seen && off >= ctx.body_start - 3 {
                return None;
            }
            slots = ctx.params.get(&off);
            name = Some(own_name(ctx, off));
            result = ctx.results.get(&off).cloned();
        } else {
            if ctx.cross_bytes.get(&(seg << 16 | off)) != Some(&2) {
                return None;
            }
            if !ctx
                .entries
                .get(&seg)
                .is_some_and(|group| group.contains_key(&off))
            {
                return None;
            }
            slots = ctx.cross_slots.get(&(seg, off));
            name = ctx.cross_names.get(&(seg, off)).cloned();
            result = ctx.cross_results.get(&(seg, off)).cloned();
        }
    } else {
        return None;
    }
    let slots = slots?;
    let name = name?;
    let declarable: Vec<&ParamSlotMirror> = slots
        .iter()
        .filter(|s| !s.is_link && !s.is_result)
        .collect();
    if declarable.len() != 1 || declarable[0].size != 2 {
        return None;
    }
    Some((format!("{name}(Trunc({text}))"), call_at + 1, result))
}

/// One scaled-field counter: a flat ("counter", space,
/// ident, adjust) or a nested ("ifield", ...) part.
#[derive(Clone, Debug)]
pub enum IfieldCounter {
    Flat(String, String, i64, i64),
    Nested(Box<IfieldPart>),
}

/// One ("ifield", counter, factor, disp, width) part.
#[derive(Clone, Debug)]
pub struct IfieldPart {
    pub counter: IfieldCounter,
    pub factor: i64,
    pub disp: i64,
    pub width: i64,
}

impl IfieldCounter {
    /// Convert a twin `Counter4` (tag checked by the twin,
    /// like the original's comparisons).
    pub fn from_counter4(
        tag: &str,
        space: &str,
        ident: i64,
        adjust: i64,
    ) -> Self {
        IfieldCounter::Flat(
            tag.to_string(),
            space.to_string(),
            ident,
            adjust,
        )
    }

    /// Convert a twin `ScaledInner` (a nested multiply reads
    /// width 2, exactly like the original's hardcoded part).
    pub fn from_scaled(inner: &crate::m1::ScaledInner) -> Self {
        match inner {
            crate::m1::ScaledInner::Counter(c) => {
                IfieldCounter::from_counter4(c.0, c.1, c.2, c.3)
            }
            crate::m1::ScaledInner::Ifield(c, factor, disp) => {
                IfieldCounter::Nested(Box::new(IfieldPart {
                    counter: IfieldCounter::from_counter4(
                        c.0, c.1, c.2, c.3,
                    ),
                    factor: *factor,
                    disp: *disp,
                    width: 2,
                }))
            }
        }
    }
}

/// Twin of `unit_reconstruct._ifield_counter_text`: Pascal
/// text for a scaled-field counter, else None.
pub fn ifield_counter_text(
    ctx: &SpanCtx,
    counter: &IfieldCounter,
) -> Option<String> {
    match counter {
        IfieldCounter::Flat(tag, space, ident, adjust) => {
            if tag != "counter" {
                return None;
            }
            let mut text;
            if space == "local" {
                let entry = ctx.frame_locals.get(ident)?;
                if entry.1 != "byte"
                    && entry.1 != "word"
                    && entry.1 != "integer"
                {
                    return None;
                }
                text = entry.0.clone();
            } else if space == "param" {
                let mut found = None;
                for (index, slot) in ctx.slots.iter().enumerate() {
                    if slot.offset == *ident
                        && ["byte", "word", "integer"].contains(
                            &slot.typename.to_lowercase().as_str(),
                        )
                    {
                        found = Some(param_slot_name(index as i64));
                        break;
                    }
                }
                text = found?;
            } else {
                let var = ctx.variables.get(ident)?;
                if var.1 != "byte"
                    && var.1 != "word"
                    && var.1 != "integer"
                {
                    return None;
                }
                text = var_text(ctx, *ident, var);
            }
            if *adjust != 0 {
                text = if *adjust < 0 {
                    format!("{text} - {}", -adjust)
                } else {
                    format!("{text} + {adjust}")
                };
            }
            Some(text)
        }
        IfieldCounter::Nested(part) => indexed_field_text(ctx, part),
    }
}

/// Twin of `unit_reconstruct._indexed_field_text`: Pascal
/// text for one scaled word-field part, else None.
pub fn indexed_field_text(
    ctx: &SpanCtx,
    part: &IfieldPart,
) -> Option<String> {
    let text = ifield_counter_text(ctx, &part.counter)?;
    record_field_ref(ctx, &text, part.factor, part.disp, part.width)
}

/// Twin of `unit_reconstruct._real_second`: (text, stop) for
/// a right-hand Real operand in cx:si:di.
pub fn real_second(
    ctx: &SpanCtx,
    insns: &[MInsn],
    pos: i64,
) -> Option<(String, i64)> {
    if let Some(got) = real_const(insns, pos, (1, 6, 7)) {
        return Some(got);
    }
    real_reg_leaf(ctx, insns, pos, (1, 6, 7))
}

/// Twin of `unit_reconstruct._word_ref_text`: Pascal name for
/// a scalar word leaf of the given kind, else None.
pub fn word_ref_text(
    ctx: &SpanCtx,
    tag: &str,
    val: i64,
    kind: &str,
) -> Option<String> {
    let (name, declared) = word_ref_entry(ctx, tag, val)?;
    if declared != kind {
        return None;
    }
    Some(name)
}

/// Twin of `unit_reconstruct._ptr_table_text`: Pascal string
/// text for a pointer table field.
/// Twin of `unit_reconstruct._table_source_text` over a
/// twin part value (the expr rows carry table/ptable
/// parts as Vals).
pub fn table_source_text_full(
    ctx: &SpanCtx,
    part: &crate::span::Val,
    capacity: Option<i64>,
) -> Option<String> {
    use crate::span::Val;
    let items = match part {
        Val::Tuple(items) => items,
        _ => return None,
    };
    let (space, ident, adjust, factor, base) = match &items[..] {
        [
            _,
            Val::Str(space),
            Val::Int(ident),
            Val::Int(adjust),
            Val::Int(factor),
            Val::Int(base),
        ] => (space.as_str(), *ident, *adjust, *factor, *base),
        _ => return None,
    };
    table_source_text(ctx, space, ident, adjust, factor, base, capacity)
}

/// Twin of `unit_reconstruct._ptr_table_text` over a twin
/// part value.
pub fn ptr_table_text_full(
    ctx: &SpanCtx,
    part: &crate::span::Val,
    capacity: Option<i64>,
) -> Option<String> {
    use crate::span::Val;
    let items = match part {
        Val::Tuple(items) => items,
        _ => return None,
    };
    let (space, ident, adjust, factor, base, field) = match &items[..] {
        [
            _,
            Val::Str(space),
            Val::Int(ident),
            Val::Int(adjust),
            Val::Int(factor),
            Val::Int(base),
            Val::Int(field),
        ] => (
            space.as_str(),
            *ident,
            *adjust,
            *factor,
            *base,
            *field,
        ),
        _ => return None,
    };
    ptr_table_text(ctx, space, ident, adjust, factor, base, field, capacity)
}

pub fn ptr_table_text(
    ctx: &SpanCtx,
    space: &str,
    ident: i64,
    adjust: i64,
    factor: i64,
    base: i64,
    field: i64,
    capacity: Option<i64>,
) -> Option<String> {
    let (text, kind, cap) =
        ptr_table_field(ctx, space, ident, adjust, factor, base, field)?;
    if kind != "string" {
        return None;
    }
    if capacity.is_some() && cap != capacity {
        return None;
    }
    Some(text)
}

/// Twin of `unit_reconstruct._table_field_text`: Pascal text
/// for a scaled record byte/word used as Write value.
#[allow(clippy::too_many_arguments)]
pub fn table_field_text(
    ctx: &SpanCtx,
    space: &str,
    ident: i64,
    adjust: i64,
    factor: i64,
    addbase: Option<i64>,
    fd: i64,
    width: i64,
    explicit: bool,
) -> Option<String> {
    if explicit {
        return None;
    }
    let mut counter;
    if space == "local" {
        let entry = ctx.frame_locals.get(&ident)?;
        if entry.1 != "byte" && entry.1 != "word" && entry.1 != "integer"
        {
            return None;
        }
        counter = entry.0.clone();
    } else {
        let var = ctx.variables.get(&ident)?;
        if var.1 != "byte" && var.1 != "word" && var.1 != "integer" {
            return None;
        }
        counter = var_text(ctx, ident, var);
    }
    if adjust != 0 {
        counter = if adjust < 0 {
            format!("{counter} - {}", -adjust)
        } else {
            format!("{counter} + {adjust}")
        };
    }
    record_field_ref(ctx, &counter, factor, fd + addbase.unwrap_or(0), width)
}

/// Twin of `unit_reconstruct._word_signed_text`: name for a
/// leaf widened as `kind`, casting a differing cell.
pub fn word_signed_text(
    ctx: &SpanCtx,
    tag: &str,
    val: i64,
    kind: &str,
) -> Option<String> {
    let (name, declared) = word_ref_entry(ctx, tag, val)?;
    if declared == kind {
        return Some(name);
    }
    if kind == "integer" && declared == "word" {
        return Some(format!("Integer({name})"));
    }
    if kind == "word" && declared == "integer" {
        return Some(format!("Word({name})"));
    }
    if kind == "word" && declared == "byte" {
        return Some(name);
    }
    if kind == "byte" && declared == "byte" {
        return Some(name);
    }
    if kind == "shortint" && declared == "shortint" {
        return Some(name);
    }
    if kind == "longint" && declared == "longint" {
        return Some(name);
    }
    None
}

/// Twin of `unit_reconstruct._call_fed_leaf`: (text, kind,
/// stop) for a call result widened into dx:ax. The ctx memos
/// and vrelax mutate in place, exactly like the original (a
/// failed row leaves its relaxation votes behind; only
/// found.order rewinds).
pub fn call_fed_leaf(
    ctx: &mut SpanCtx,
    insns: &[MInsn],
    pos: i64,
) -> Option<(String, String, i64)> {
    let first = crate::span::at(insns, pos);
    if !((first.id == X86_INS_CALL && !has_pfx(&first.raw, &[0xF2]))
        || (first.id == X86_INS_XOR && !has_pfx(&first.raw, &[0xF0]))
        || matches!(
            first.id,
            X86_INS_PUSH
                | X86_INS_LCALL
                | X86_INS_MOV
                | X86_INS_LEA
                | X86_INS_LES
                | X86_INS_LDS
        ))
    {
        return None;
    }
    let span_set = ctx_span_set(ctx);
    let ret_of = ctx_ret_of(ctx);
    let mut ret_bytes = HashMap::with_capacity(ret_of.len());
    for (target, bytes) in ret_of.iter() {
        ret_bytes.insert(*target, *bytes);
    }
    let mut cross_bytes = HashMap::with_capacity(ctx.cross_bytes.len());
    for (key, bytes) in ctx.cross_bytes.iter() {
        cross_bytes.insert(*key, *bytes);
    }
    let probe = crate::span::ProbeCtx {
        helper_names: HashMap::new(),
        span_starts: span_set,
        ret_bytes,
        cross_bytes: Some(cross_bytes),
        helpers_id: 0,
        starts_id: 0,
        ret_id: 0,
        cross_id: None,
    };
    let paragraph = ctx.paragraph;
    let hit = std::panic::catch_unwind(|| {
        crate::m1::call_with_args(insns, &probe, pos, Some(paragraph), false, 0)
    })
    .ok()??;
    let (target, raw_args, byte_length) = hit;
    let stop = crate::s1b::walk_stop(insns, pos, byte_length)?;
    if stop >= insns.len() as i64 {
        return None;
    }
    let (callee, result, slots);
    if target >= 1 << 16 {
        let (seg, off) = (target >> 16, target & 0xffff);
        slots = ctx.cross_slots.get(&(seg, off));
        callee = ctx.cross_names.get(&(seg, off)).cloned();
        result = ctx.cross_results.get(&(seg, off)).cloned();
    } else {
        slots = ctx.params.get(&target);
        callee = Some(own_name(ctx, target));
        result = ctx.results.get(&target).cloned();
    }
    let slots = slots?;
    let callee = callee?;
    if result.as_deref() != Some("Word") && result.as_deref() != Some("Integer")
    {
        return None;
    }
    let result = result.unwrap();
    let declarable: Vec<ParamSlotMirror> = slots
        .iter()
        .filter(|s| !s.is_link && !s.is_result)
        .cloned()
        .collect();
    let mut probe_order = Vec::new();
    let items = call_args_text(
        insns,
        &declarable,
        &raw_args,
        &ctx.variables,
        &ctx.record_text,
        &ctx.prefix,
        &mut probe_order,
        &ctx.frame_locals,
        &ctx.slots,
        &ctx.table_layouts,
        &ctx.frame_caps,
        &ctx.string_caps,
        &mut ctx.vrelax,
    )?;
    if !probe_order.is_empty() {
        return None;
    }
    let wide = crate::span::at(insns, stop);
    if result == "Word" && !wide.reloc && wide.raw == [0x31, 0xd2] {
        return Some((format!("{callee}({})", items.join(", ")), "word".to_string(), stop + 1));
    }
    if result == "Integer" && !wide.reloc && wide.raw == [0x99] {
        return Some((
            format!("{callee}({})", items.join(", ")),
            "integer".to_string(),
            stop + 1,
        ));
    }
    None
}

/// Twin of `unit_reconstruct._int_leaf_load`: (text, kind,
/// stop) for a scalar integer widened into dx:ax.
pub fn int_leaf_load(
    ctx: &mut SpanCtx,
    insns: &[MInsn],
    pos: i64,
) -> Option<(String, String, i64)> {
    if pos >= insns.len() as i64 {
        return None;
    }
    if let Some(fed) = call_fed_leaf(ctx, insns, pos) {
        return Some(fed);
    }
    let mul_hit = std::panic::catch_unwind(|| {
        s1a::scaled_word_mul(insns, pos)
    })
    .ok()
    .flatten();
    if let Some(((inner, factor, disp, width), mult, used)) = mul_hit {
        let part = IfieldPart {
            counter: IfieldCounter::from_scaled(&inner),
            factor,
            disp,
            width,
        };
        let text = indexed_field_text(ctx, &part);
        let kind = ifield_kind(ctx, factor, disp, width);
        let after = pos + used;
        if text.is_some() && kind.as_deref() == Some("integer") && after < insns.len() as i64
        {
            let wide = crate::span::at(insns, after);
            if !wide.reloc && wide.raw == [0x99] {
                return Some((format!("{mult} * {}", text.unwrap()), "integer".to_string(), after + 1));
            }
        }
    }
    let scaled = std::panic::catch_unwind(|| {
        crate::m1::scaled_word_field(insns, pos)
    })
    .ok()
    .flatten();
    if let Some((inner, factor, disp, width, used)) = scaled {
        let part = IfieldPart {
            counter: IfieldCounter::from_scaled(&inner),
            factor,
            disp,
            width,
        };
        let text = indexed_field_text(ctx, &part);
        let kind = ifield_kind(ctx, factor, disp, width);
        if text.is_some() && kind.is_some() {
            let text = text.unwrap();
            let kind = kind.unwrap();
            let after = pos + used;
            if width == 2 && after < insns.len() as i64 {
                let wide = crate::span::at(insns, after);
                if !wide.reloc && wide.raw == [0x99] && kind == "integer" {
                    return Some((text, "integer".to_string(), after + 1));
                }
                if !wide.reloc && wide.raw == [0x99] {
                    return Some((format!("Integer({text})"), "integer".to_string(), after + 1));
                }
                if !wide.reloc && wide.raw == [0x31, 0xd2] && kind == "word" {
                    return Some((text, "word".to_string(), after + 1));
                }
            } else if width == 1 && after + 1 < insns.len() as i64 {
                let zero = crate::span::at(insns, after);
                let widen = crate::span::at(insns, after + 1);
                if !zero.reloc
                    && zero.raw == [0x30, 0xe4]
                    && !widen.reloc
                    && widen.raw == [0x31, 0xd2]
                    && kind == "byte"
                {
                    return Some((text, "byte".to_string(), after + 2));
                }
            }
        }
    }
    let load = s1a::reg_load(crate::span::at(insns, pos));
    if let Some((reg, (space, val))) = load {
        if reg == 0 && space != "imm" {
            let cur = pos + 1;
            if cur >= insns.len() as i64 {
                return None;
            }
            if crate::span::at(insns, cur).raw == [0x99] {
                let text = word_signed_text(ctx, space, val, "integer")?;
                return Some((text, "integer".to_string(), cur + 1));
            }
            if s1a::reg_zero(crate::span::at(insns, cur)) == Some(2) {
                let text = word_signed_text(ctx, space, val, "word")?;
                return Some((text, "word".to_string(), cur + 1));
            }
            if let Some((high, (hspace, hval))) =
                s1a::reg_load(crate::span::at(insns, cur))
            {
                if high == 2 && hspace == space && hval == val + 2 {
                    let text = word_signed_text(ctx, space, val, "longint")?;
                    return Some((text, "longint".to_string(), cur + 1));
                }
            }
            return None;
        }
    }
    let (space, val) = s1a::byte_load(crate::span::at(insns, pos))?;
    let cur = pos + 1;
    if cur >= insns.len() as i64 {
        return None;
    }
    if crate::span::at(insns, cur).raw == [0x30, 0xe4] {
        let next = cur + 1;
        if next < insns.len() as i64
            && s1a::reg_zero(crate::span::at(insns, next)) == Some(2)
        {
            let text = word_signed_text(ctx, space, val, "byte")?;
            return Some((text, "byte".to_string(), next + 1));
        }
        return None;
    }
    if crate::span::at(insns, cur).raw == [0x98]
        && cur + 1 < insns.len() as i64
        && crate::span::at(insns, cur + 1).raw == [0x99]
    {
        let text = word_signed_text(ctx, space, val, "shortint")?;
        return Some((text, "shortint".to_string(), cur + 2));
    }
    None
}

/// Twin of `unit_reconstruct._long_leaf`: (text, kind, stop)
/// for a 32-bit integer leaf in dx:ax.
pub fn long_leaf(
    ctx: &mut SpanCtx,
    insns: &[MInsn],
    pos: i64,
) -> Option<(String, String, i64)> {
    if pos >= insns.len() as i64 {
        return None;
    }
    let ins = crate::span::at(insns, pos);
    let raw = &ins.raw;
    if raw.len() >= 2 && raw[..2] == [0xc4, 0x7e] && raw.len() == 3 {
        let disp = raw[2] as i8 as i64;
        if pos + 1 >= insns.len() as i64
            || crate::span::at(insns, pos + 1).raw != [0x26, 0x8b, 0x05]
        {
            return None;
        }
        let name = far_param_name(ctx, disp)?;
        let kind = ctx
            .slots
            .iter()
            .find(|slot| slot.offset == disp && slot.is_var)
            .map(|slot| slot.typename.clone());
        if kind.as_deref() == Some("LongInt")
            && pos + 2 < insns.len() as i64
            && crate::span::at(insns, pos + 2).raw
                == [0x26, 0x8b, 0x55, 0x02]
        {
            return Some((name, "longint".to_string(), pos + 3));
        }
        if kind.as_deref() == Some("Word")
            && pos + 2 < insns.len() as i64
            && s1a::reg_zero(crate::span::at(insns, pos + 2)) == Some(2)
        {
            return Some((name, "word".to_string(), pos + 3));
        }
        if kind.as_deref() == Some("Integer")
            && pos + 2 < insns.len() as i64
            && crate::span::at(insns, pos + 2).raw == [0x99]
        {
            return Some((name, "integer".to_string(), pos + 3));
        }
        return None;
    }
    int_leaf_load(ctx, insns, pos)
}

/// Real operator spellings (`unit_reconstruct._REAL_BINARY`).
pub fn real_binary(name: &str) -> Option<&'static str> {
    match name {
        "real_add" => Some("+"),
        "real_sub" => Some("-"),
        "real_mul" => Some("*"),
        "real_div" => Some("/"),
        _ => None,
    }
}

/// Real-compare skip relations (`unit_reconstruct._REAL_SKIP_JCC`).
pub fn real_skip_jcc(id: i64, raw: &[u8]) -> Option<&'static str> {
    if has_pfx(raw, &[0xF2]) {
        return None;
    }
    match id {
        X86_INS_JB => Some(">="),
        X86_INS_JAE => Some("<"),
        X86_INS_JBE => Some(">"),
        X86_INS_JA => Some("<="),
        X86_INS_JNE => Some("="),
        X86_INS_JE => Some("<>"),
        _ => None,
    }
}

/// Twin of `unit_reconstruct._real_int_leaf`: (text, stop)
/// for an Integer/Word/LongInt promoted to Real.
pub fn real_int_leaf(
    ctx: &mut SpanCtx,
    insns: &[MInsn],
    pos: i64,
) -> Option<(String, i64)> {
    let (text, _, stop) = int_leaf_load(ctx, insns, pos)?;
    if stop >= insns.len() as i64
        || real_helper(ctx, crate::span::at(insns, stop))
            != Some("int_to_real".to_string())
    {
        return None;
    }
    Some((text, stop + 1))
}

/// Twin of `unit_reconstruct._real_parses`: every (text, stop,
/// precedence) parse of a Real expression at `pos`. The memo
/// is per top-level call (the engine layers its own
/// per-position cache on top, like the nested real_parses).
pub fn real_parses(
    ctx: &mut SpanCtx,
    insns: &[MInsn],
    pos: i64,
    helper_names: &HashMap<i64, String>,
) -> Vec<(String, i64, i64)> {
    let mut memo = HashMap::new();
    real_parses_memo(ctx, insns, pos, 0, &mut memo, helper_names, &HashMap::new())
}

fn real_parses_memo(
    ctx: &mut SpanCtx,
    insns: &[MInsn],
    pos: i64,
    depth: i64,
    memo: &mut HashMap<i64, Vec<(String, i64, i64)>>,
    helper_names: &HashMap<i64, String>,
    indexed: &HashMap<i64, (String, i64)>,
) -> Vec<(String, i64, i64)> {
    if depth > 8 || pos >= insns.len() as i64 {
        return Vec::new();
    }
    if let Some(hit) = memo.get(&pos) {
        return hit.clone();
    }
    memo.insert(pos, Vec::new());
    let mut cands = Vec::new();
    if let Some((text, stop)) = indexed.get(&pos) {
        cands.push((text.clone(), *stop, 0));
    }
    if let Some((text, stop)) = real_int_leaf(ctx, insns, pos) {
        let prec = s1a::leaf_prec(&text);
        cands.push((text, stop, prec));
    }
    let fed = std::panic::catch_unwind(|| {
        s1a::random_feed_trunc(insns, pos, helper_names)
    })
    .ok()
    .flatten();
    if let Some((limit, is_var, addend, fed_len)) = fed {
        let mut end = pos;
        let mut seen = 0i64;
        while seen < fed_len {
            seen += crate::span::at(insns, end).raw.len() as i64;
            end += 1;
        }
        if seen == fed_len
            && end < insns.len() as i64
            && real_helper(ctx, crate::span::at(insns, end))
                == Some("int_to_real".to_string())
        {
            if let Some(text) = fed_numer_text(ctx, limit, is_var, addend) {
                cands.push((text, end + 1, if addend != 0 { 2 } else { 0 }));
            }
        }
    }
    let raw = crate::span::at(insns, pos);
    if raw.id == X86_INS_LCALL {
        if let Some(far) = raw.far_call {
            if Some(far.0) == ctx.system_seg
                && ctx
                    .helpers
                    .get(&far.1)
                    .is_some_and(|shape| shape.name == "real_random")
            {
                cands.push(("Random".to_string(), pos + 1, 0));
            }
        }
    }
    if let Some((text, stop)) = real_reg_leaf(ctx, insns, pos, (0, 3, 2)) {
        cands.push((text, stop, 0));
    }
    if let Some((text, stop)) = real_const(insns, pos, (0, 3, 2)) {
        cands.push((text, stop, 0));
    }
    if let Some((text, stop)) = real_call_leaf(ctx, insns, pos, depth, helper_names) {
        cands.push((text, stop, 0));
    }
    let mut out = cands;
    if depth < 8 {
        for _ in 0..4 {
            let grown = out.len();
            for (ltext, mid, lprec) in out.clone() {
                let Some((atext, astop)) = real_second(ctx, insns, mid) else {
                    continue;
                };
                if astop >= insns.len() as i64 {
                    continue;
                }
                let helper = real_helper(ctx, crate::span::at(insns, astop));
                let Some(op) = helper.as_deref().and_then(real_binary) else {
                    continue;
                };
                let (text, prec) = s1a::real_prec(&ltext, lprec, op, &atext, 0);
                out.push((text, astop + 1, prec));
            }
            for (rtext, mid, rprec) in out.clone() {
                if !s1a::push_acc(insns, mid) {
                    continue;
                }
                let inner = real_parses_memo(
                    ctx,
                    insns,
                    mid + 3,
                    depth + 1,
                    memo,
                    helper_names,
                    indexed,
                );
                for (ltext, mid2, lprec) in inner {
                    if !s1a::pop_arg(insns, mid2) || mid2 >= insns.len() as i64
                    {
                        continue;
                    }
                    let op = if mid2 + 3 < insns.len() as i64 {
                        real_helper(ctx, crate::span::at(insns, mid2 + 3))
                            .as_deref()
                            .and_then(real_binary)
                    } else {
                        None
                    };
                    let Some(op) = op else { continue };
                    let (text, prec) =
                        s1a::real_prec(&ltext, lprec, op, &rtext, rprec);
                    out.push((text, mid2 + 4, prec));
                }
            }
            for (ttext, mid, _) in out.clone() {
                if mid + 1 >= insns.len() as i64 {
                    continue;
                }
                if real_helper(ctx, crate::span::at(insns, mid))
                    != Some("real_trunc".to_string())
                {
                    continue;
                }
                if real_helper(ctx, crate::span::at(insns, mid + 1))
                    != Some("int_to_real".to_string())
                {
                    continue;
                }
                out.push((format!("Trunc({ttext})"), mid + 2, 0));
            }
            // Functions of a Real, which leave the result in dx:bx:ax.
            let own = ctx.compose || ctx.main_body;
            for (text, mid, prec) in out.clone() {
                let Some(ins) = insns.get(mid as usize) else { continue };
                if let Some(function) = real_function(ctx, ins) {
                    out.push((format!("{function}({text})"), mid + 1, 0));
                } else if own && real_negation(insns, mid) {
                    let text = if prec != 0 || text.starts_with('-') { format!("-({text})") } else { format!("-{text}") };
                    out.push((text, mid + 3, 2));
                } else if (own || indexed.contains_key(&pos)) && !ins.reloc && ins.raw == [0x80, 0xe6, 0x7f] {
                    out.push((format!("Abs({text})"), mid + 1, 0));
                }
            }
            if out.len() == grown {
                break;
            }
        }
        for (rtext, mid, rprec) in out.clone() {
            let Some((atext, astop)) = real_second(ctx, insns, mid) else {
                continue;
            };
            if astop >= insns.len() as i64 {
                continue;
            }
            let helper = real_helper(ctx, crate::span::at(insns, astop));
            let op = helper.as_deref().and_then(real_binary);
            if op != Some("+") && op != Some("*") {
                continue;
            }
            let (text, prec) =
                s1a::real_prec(&atext, 0, op.unwrap(), &rtext, rprec);
            out.push((text, astop + 1, prec));
        }
    }
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for (text, stop, prec) in out {
        if seen.insert((text.clone(), stop)) {
            unique.push((text, stop, prec));
        }
    }
    unique.truncate(64);
    memo.insert(pos, unique.clone());
    unique
}

/// Twin of `unit_reconstruct._real_cmp_at`: (left, right,
/// relation, stop, header_stop) for a Real compare.
pub fn real_cmp_at(
    ctx: &mut SpanCtx,
    insns: &[MInsn],
    pos: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<(String, String, String, i64, i64)> {
    real_cmp_with_leaves(ctx, insns, pos, helper_names, &HashMap::new())
}

pub(crate) fn real_cmp_with_leaves(
    ctx: &mut SpanCtx,
    insns: &[MInsn],
    pos: i64,
    helper_names: &HashMap<i64, String>,
    indexed: &HashMap<i64, (String, i64)>,
) -> Option<(String, String, String, i64, i64)> {
    let parse = |ctx: &mut SpanCtx, at| {
        real_parses_memo(ctx, insns, at, 0, &mut HashMap::new(), helper_names, indexed)
    };
    for (ltext, mid, _) in parse(ctx, pos) {
        if let Some((atext, astop)) = real_second(ctx, insns, mid) {
            if astop < insns.len() as i64
                && real_helper(ctx, crate::span::at(insns, astop))
                    == Some("real_compare".to_string())
            {
                let j = astop + 1;
                if j < insns.len() as i64 {
                    let jump = crate::span::at(insns, j);
                    if let Some(rel) = real_skip_jcc(jump.id, &jump.raw) {
                        let end = jump.addr + jump.raw.len() as i64;
                        return Some((ltext, atext, rel.to_string(), j + 1, end));
                    }
                }
            }
        }
        if !s1a::push_acc(insns, mid) {
            continue;
        }
        for (ltext2, mid2, _) in parse(ctx, mid + 3)
        {
            if !s1a::pop_arg(insns, mid2) || mid2 + 3 >= insns.len() as i64 {
                continue;
            }
            if real_helper(ctx, crate::span::at(insns, mid2 + 3))
                != Some("real_compare".to_string())
            {
                continue;
            }
            let j = mid2 + 4;
            if j < insns.len() as i64 {
                let jump = crate::span::at(insns, j);
                if let Some(rel) = real_skip_jcc(jump.id, &jump.raw) {
                    let end = jump.addr + jump.raw.len() as i64;
                    return Some((ltext2, ltext, rel.to_string(), j + 1, end));
                }
            }
        }
    }
    None
}

/// Twin of `unit_reconstruct._realtruncx_text`: `Trunc(...)`
/// for a write_stmt-delimited Real expression.
pub fn realtruncx_text(
    ctx: &mut SpanCtx,
    insns: &[MInsn],
    start: i64,
    end: i64,
    helper_names: &HashMap<i64, String>,
) -> Option<String> {
    if !(0 <= start && start < end && end <= insns.len() as i64) {
        return None;
    }
    let blade = &insns[start as usize..end as usize];
    let parses = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        real_parses(ctx, blade, 0, helper_names)
    }))
    .ok()?;
    for (text, stop, _) in parses {
        if stop == blade.len() as i64 {
            return Some(format!("Trunc({text})"));
        }
    }
    None
}

/// One computed-long operand: an immediate or a variable
/// offset (any non-imm tag reads as a variable).
#[derive(Clone, Debug)]
pub enum ComputedOperand {
    Imm(i64),
    Var(i64),
}

/// One computed-long group (the 14 `_computed_text` kinds).
#[derive(Clone, Debug)]
pub enum ComputedGroup {
    Shl(i64, i64),
    Shl4(i64, i64),
    Inc2(i64, i64),
    Sub(ComputedOperand, ComputedOperand, i64),
    Mul(ComputedOperand, ComputedOperand, i64, i64),
    Div(ComputedOperand, ComputedOperand, i64),
    Div1(ComputedOperand, ComputedOperand, i64),
    DxSub(ComputedOperand, ComputedOperand, ComputedOperand, i64),
    DxShl(ComputedOperand, ComputedOperand, ComputedOperand, i64),
    RandSub(i64, i64, i64),
    LMul(i64, i64, i64),
    Add(ComputedOperand, ComputedOperand, i64),
    Add4(ComputedOperand, ComputedOperand, i64),
    IncMulSub(i64, i64, i64, i64),
}

/// Twin of `reconstruct._computed_text`: (Pascal text, metric
/// anchor) for a computed long group. `var_names` spells
/// every variable with the unit prefix applied.
pub fn computed_text(
    group: &ComputedGroup,
    var_names: &IndexMap<i64, (String, String)>,
) -> Option<(String, Option<i64>)> {
    fn operand(
        op: &ComputedOperand,
        var_names: &IndexMap<i64, (String, String)>,
    ) -> Option<(String, Option<i64>)> {
        match op {
            ComputedOperand::Imm(val) => {
                let shown =
                    if *val >= 0x8000 { val - 0x10000 } else { *val };
                Some((shown.to_string(), None))
            }
            ComputedOperand::Var(val) => {
                let entry = var_names.get(val)?;
                if entry.1 == "integer" || entry.1 == "shortint" {
                    return Some((entry.0.clone(), Some(*val)));
                }
                if entry.1 == "byte" {
                    return Some((
                        format!("ShortInt({})", entry.0),
                        Some(*val),
                    ));
                }
                None
            }
        }
    }
    fn binary(
        left_op: &ComputedOperand,
        right_op: &ComputedOperand,
        operator: &str,
        var_names: &IndexMap<i64, (String, String)>,
    ) -> Option<(String, Option<i64>)> {
        let (left_text, left_anchor) = operand(left_op, var_names)?;
        let (right_text, right_anchor) = operand(right_op, var_names)?;
        let anchor = left_anchor.or(right_anchor);
        Some((format!("{left_text} {operator} {right_text}"), anchor))
    }
    fn suffix(width: i64) -> String {
        if width != 0 {
            format!(":{width}")
        } else {
            String::new()
        }
    }
    match group {
        ComputedGroup::Shl(off, width) => {
            let entry = var_names.get(off)?;
            if entry.1 != "integer" {
                return None;
            }
            Some((format!("{} * 2{}", entry.0, suffix(*width)), Some(*off)))
        }
        ComputedGroup::Shl4(off, width) => {
            let entry = var_names.get(off)?;
            if entry.1 != "integer" {
                return None;
            }
            Some((format!("{} * 4{}", entry.0, suffix(*width)), Some(*off)))
        }
        ComputedGroup::Inc2(off, width) => {
            let entry = var_names.get(off)?;
            if entry.1 != "integer" {
                return None;
            }
            Some((format!("{} + 2{}", entry.0, suffix(*width)), Some(*off)))
        }
        ComputedGroup::Sub(left, right, width) => {
            let (base, anchor) = binary(left, right, "-", var_names)?;
            Some((format!("{base}{}", suffix(*width)), anchor))
        }
        ComputedGroup::Mul(left, right, mult, width) => {
            let (base, anchor) = binary(left, right, "-", var_names)?;
            Some((format!("({base}) * {mult}{}", suffix(*width)), anchor))
        }
        ComputedGroup::Div(left, right, width) => {
            let (base, anchor) = binary(left, right, "div", var_names)?;
            Some((format!("{base}{}", suffix(*width)), anchor))
        }
        ComputedGroup::Div1(left, right, width) => {
            let (base, anchor) = binary(left, right, "*", var_names)?;
            Some((format!("({base}) div 1{}", suffix(*width)), anchor))
        }
        ComputedGroup::DxSub(first, second, third, width) => {
            let (btext, banchor) = operand(first, var_names)?;
            let (immtext, _) = operand(second, var_names)?;
            let (mtext, manchor) = operand(third, var_names)?;
            let anchor = manchor.or(banchor);
            Some((
                format!("{immtext} - {mtext} + {btext}{}", suffix(*width)),
                anchor,
            ))
        }
        ComputedGroup::DxShl(first, second, third, width) => {
            let (btext, banchor) = operand(first, var_names)?;
            let (immtext, _) = operand(second, var_names)?;
            let (mtext, manchor) = operand(third, var_names)?;
            let anchor = manchor.or(banchor);
            Some((
                format!("{immtext} - {mtext} + {btext} * 2{}", suffix(*width)),
                anchor,
            ))
        }
        ComputedGroup::RandSub(off, imm, width) => {
            let entry = var_names.get(off)?;
            if entry.1 != "integer" {
                return None;
            }
            let shown = if *imm >= 0x8000 { imm - 0x10000 } else { *imm };
            Some((
                format!(
                    "{shown} * {} - Random({} * 2){}",
                    entry.0,
                    entry.0,
                    suffix(*width)
                ),
                Some(*off),
            ))
        }
        ComputedGroup::LMul(int_off, long_off, width) => {
            let intentry = var_names.get(int_off)?;
            let longentry = var_names.get(long_off)?;
            if intentry.1 != "integer" || longentry.1 != "longint" {
                return None;
            }
            Some((
                format!("{} * {}{}", intentry.0, longentry.0, suffix(*width)),
                Some(*int_off),
            ))
        }
        ComputedGroup::Add(left, right, width) => {
            let (base, anchor) = binary(left, right, "+", var_names)?;
            Some((format!("{base}{}", suffix(*width)), anchor))
        }
        ComputedGroup::Add4(left, right, width) => {
            let (base, anchor) = binary(left, right, "+", var_names)?;
            Some((format!("({base}) * 4{}", suffix(*width)), anchor))
        }
        ComputedGroup::IncMulSub(int_off, mult, long_off, width) => {
            let intentry = var_names.get(int_off)?;
            let longentry = var_names.get(long_off)?;
            if intentry.1 != "integer" || longentry.1 != "longint" {
                return None;
            }
            let shown =
                if *mult >= 0x8000 { mult - 0x10000 } else { *mult };
            Some((
                format!(
                    "({} + 1) * {shown} - {}{}",
                    intentry.0,
                    longentry.0,
                    suffix(*width)
                ),
                Some(*int_off),
            ))
        }
    }
}

/// One `_render_write` group: the tag plus the tag's payload.
/// Widths ride as ints (the matchers only build ints or
/// nothing, and only zero-ness matters).
#[derive(Clone, Debug)]
pub enum WriteGroup {
    Str(String, i64),
    FarStr {
        space: String,
        ident: i64,
        adjust: i64,
        factor: i64,
        base: i64,
        field: i64,
        width: i64,
    },
    Long(i64, i64),
    RealTrunc {
        source_tag: String,
        source_val: i64,
        operator: String,
        raw: Vec<u8>,
        width: i64,
    },
    RealTruncX(i64, i64, i64),
    WordLong(i64, i64),
    WordLocal(i64, i64),
    ByteLong(String, i64, i64),
    Cbw(i64, i64),
    LLocal(i64, bool),
    Computed(ComputedGroup),
    WordCall {
        target: i64,
        raw_args: Vec<(String, i64, i64)>,
        width: i64,
    },
    Table(String, i64, i64, i64, i64),
    FarParam(i64),
    TableField {
        space: String,
        ident: i64,
        adjust: i64,
        factor: i64,
        addbase: Option<i64>,
        fd: i64,
        width: i64,
        explicit: bool,
    },
    RecField {
        signed: bool,
        part: IfieldPart,
        mult: i64,
        width: i64,
    },
    Char(u8),
    CharAt(String, i64, i64),
    Unknown,
}

/// Twin of `unit_reconstruct._render_write`: Pascal text for
/// a compositional Write/WriteLn statement. `order` notes
/// the literals the args name; the standard-file set rides
/// along because the global is bundle-mutable.
#[allow(clippy::too_many_arguments)]
pub fn render_write(
    ctx: &mut SpanCtx,
    file_off: i64,
    groups: &[WriteGroup],
    is_writeln: bool,
    insns: &[MInsn],
    order: &mut Vec<i64>,
    standard_files: &HashSet<i64>,
    helper_names: &HashMap<i64, String>,
) -> Option<Vec<String>> {
    fn width_suffix(width: i64) -> String {
        if width != 0 {
            format!(":{width}")
        } else {
            String::new()
        }
    }
    let file_name = text_file_name(ctx, file_off)?;
    let mut args = Vec::with_capacity(groups.len());
    // TPC pools direct strings and nested call arguments in source order.
    // Commit their first uses only after the entire statement fits.
    let mut literals = Vec::new();
    for group in groups.iter() {
        match group {
            WriteGroup::Str(seg, off) => {
                if seg == "cs" {
                    let literal = ctx.record_text.get(off)?;
                    literals.push(*off);
                    args.push(pas_string_literal(literal));
                } else if seg == "ss" {
                    if let Some(temp) = ctx.param_temps.get(off) {
                        args.push(temp.clone());
                        continue;
                    }
                    let var = ctx.frame_locals.get(off)?;
                    if var.1 != "string" {
                        return None;
                    }
                    args.push(var.0.clone());
                } else {
                    let var = ctx.variables.get(off)?;
                    if var.1 != "string" {
                        return None;
                    }
                    args.push(format!("{}{}", ctx.prefix, var.0));
                }
            }
            WriteGroup::FarStr {
                space,
                ident,
                adjust,
                factor,
                base,
                field,
                width,
            } => {
                let text = ptr_table_text(
                    ctx, space, *ident, *adjust, *factor, *base, *field, None,
                )?;
                args.push(format!("{text}{}", width_suffix(*width)));
            }
            WriteGroup::Long(var_off, width) => {
                let var = ctx.variables.get(var_off)?;
                if var.1 != "integer" && var.1 != "longint" {
                    return None;
                }
                args.push(format!(
                    "{}{}{}",
                    ctx.prefix,
                    var.0,
                    width_suffix(*width)
                ));
            }
            WriteGroup::RealTrunc {
                source_tag,
                source_val,
                operator,
                raw,
                width,
            } => {
                let source_text;
                if source_tag == "long" || source_tag == "int" {
                    let entry = ctx.variables.get(source_val)?;
                    let wanted =
                        if source_tag == "long" { "longint" } else { "integer" };
                    if entry.1 != wanted {
                        return None;
                    }
                    source_text = var_text(ctx, *source_val, entry);
                } else {
                    let longint = source_tag == "framelong";
                    let wanted = if longint { "LongInt" } else { "Integer" };
                    if *source_val > 0 {
                        let (name, slot) = value_param(ctx, *source_val)?;
                        if slot.typename != wanted {
                            return None;
                        }
                        source_text = name;
                    } else {
                        let entry = ctx.frame_locals.get(&-source_val)?;
                        if entry.1 != wanted.to_lowercase() {
                            return None;
                        }
                        source_text = entry.0.clone();
                    }
                }
                let rendered = format!(
                    "Trunc({source_text} {operator} {})",
                    real_literal(raw)
                );
                args.push(format!("{rendered}{}", width_suffix(*width)));
            }
            WriteGroup::RealTruncX(start, end, width) => {
                let rendered =
                    realtruncx_text(ctx, insns, *start, *end, helper_names)?;
                args.push(format!("{rendered}{}", width_suffix(*width)));
            }
            WriteGroup::WordLong(var_off, width) => {
                let var = ctx.variables.get(var_off)?;
                if var.1 != "word" {
                    return None;
                }
                args.push(format!(
                    "{}{}{}",
                    ctx.prefix,
                    var.0,
                    width_suffix(*width)
                ));
            }
            WriteGroup::WordLocal(depth, width) => {
                let entry = ctx.frame_locals.get(depth)?;
                if entry.1 != "word" {
                    return None;
                }
                args.push(format!("{}{}", entry.0, width_suffix(*width)));
            }
            WriteGroup::ByteLong(space, ident, width) => {
                let name;
                if space == "local" {
                    let entry = ctx.frame_locals.get(ident)?;
                    if entry.1 != "byte" {
                        return None;
                    }
                    name = entry.0.clone();
                } else {
                    let entry = ctx.variables.get(ident)?;
                    if entry.1 != "byte" {
                        return None;
                    }
                    name = var_text(ctx, *ident, entry);
                }
                args.push(format!("{name}{}", width_suffix(*width)));
            }
            WriteGroup::Cbw(var_off, width) => {
                let var = ctx.variables.get(var_off)?;
                if var.1 != "byte" && var.1 != "shortint" {
                    return None;
                }
                let name = format!("{}{}", ctx.prefix, var.0);
                let source = if var.1 == "shortint" {
                    name
                } else {
                    format!("ShortInt({name})")
                };
                args.push(format!("{source}{}", width_suffix(*width)));
            }
            WriteGroup::LLocal(depth, extra) => {
                if *extra {
                    return None;
                }
                let entry = ctx.frame_locals.get(depth)?;
                if entry.1 != "integer" {
                    return None;
                }
                args.push(entry.0.clone());
            }
            WriteGroup::Computed(computed) => {
                let mut names =
                    IndexMap::with_capacity(ctx.variables.len());
                for (off, (name, kind)) in ctx.variables.iter() {
                    names.insert(
                        *off,
                        (format!("{}{}", ctx.prefix, name), kind.clone()),
                    );
                }
                let (rendered, _) = computed_text(computed, &names)?;
                args.push(rendered);
            }
            WriteGroup::WordCall {
                target,
                raw_args,
                width,
            } => {
                if *width != 0 {
                    return None;
                }
                let (callee, slots);
                if *target >= 1 << 16 {
                    let (seg, off) = (target >> 16, target & 0xffff);
                    slots = ctx.cross_slots.get(&(seg, off));
                    callee = ctx.cross_names.get(&(seg, off)).cloned();
                    if slots.is_none()
                        || callee.is_none()
                        || ctx.cross_results.get(&(seg, off))
                            != Some(&"Word".to_string())
                    {
                        return None;
                    }
                } else {
                    if ctx.results.get(target) != Some(&"Word".to_string()) {
                        return None;
                    }
                    slots = ctx.params.get(target);
                    if slots.is_none() {
                        return None;
                    }
                    callee = Some(own_name(ctx, *target));
                }
                let slots = slots.unwrap();
                let callee = callee.unwrap();
                let declarable: Vec<ParamSlotMirror> = slots
                    .iter()
                    .filter(|s| !s.is_link && !s.is_result)
                    .cloned()
                    .collect();
                let refs: Vec<(&str, i64, i64)> = raw_args
                    .iter()
                    .map(|(k, p, s)| (k.as_str(), *p, *s))
                    .collect();
                let items = call_args_text(
                    insns,
                    &declarable,
                    &refs,
                    &ctx.variables,
                    &ctx.record_text,
                    &ctx.prefix,
                    &mut literals,
                    &ctx.frame_locals,
                    &ctx.slots,
                    &ctx.table_layouts,
                    &ctx.frame_caps,
                    &ctx.string_caps,
                    &mut ctx.vrelax,
                )?;
                args.push(call_text(&callee, &items));
            }
            WriteGroup::Table(space, ident, adjust, factor, base) => {
                let text = table_source_text(
                    ctx, space, *ident, *adjust, *factor, *base, None,
                )?;
                args.push(text);
            }
            WriteGroup::FarParam(depth) => {
                args.push(far_param_name(ctx, *depth)?);
            }
            WriteGroup::TableField {
                space,
                ident,
                adjust,
                factor,
                addbase,
                fd,
                width,
                explicit,
            } => {
                let text = table_field_text(
                    ctx, space, *ident, *adjust, *factor, *addbase, *fd,
                    *width, *explicit,
                )?;
                args.push(text);
            }
            WriteGroup::RecField {
                signed,
                part,
                mult,
                width,
            } => {
                let mut text = indexed_field_text(ctx, part)?;
                let fkind = ifield_kind(ctx, part.factor, part.disp, part.width)?;
                if part.width == 1 {
                    if *signed || fkind != "byte" {
                        return None;
                    }
                } else if *signed && fkind == "word" {
                    text = format!("Integer({text})");
                } else if *signed && fkind != "integer" {
                    return None;
                } else if !signed && fkind != "word" {
                    return None;
                }
                if *mult != 1 {
                    text = format!("{mult} * {text}");
                }
                args.push(format!("{text}{}", width_suffix(*width)));
            }
            WriteGroup::Char(byte) => {
                args.push(pas_string_literal(&[*byte]));
            }
            WriteGroup::CharAt(space, ident, adjust) => {
                let text;
                if space == "indexed" {
                    text = char_src_text(ctx, space, *ident, 0, Some(*adjust))?;
                } else {
                    text = char_src_text(ctx, space, *ident, 0, None)?;
                }
                args.push(text);
            }
            WriteGroup::Unknown => return None,
        }
    }
    let name = if is_writeln { "WriteLn" } else { "Write" };
    let mut items = args;
    if !standard_files.contains(&file_off) {
        items.insert(0, file_name);
    }
    if items.is_empty() {
        return Some(vec![format!("  {name};")]);
    }
    let folded = s1a::fold_call(
        &format!("  {name}("),
        &items,
        ");",
        ",",
        100,
        crate::s1b::STATEMENT_CAP as i64,
    );
    if folded.iter().any(|line| line.len() > crate::s1b::STATEMENT_CAP) {
        return None;
    }
    for off in literals {
        if !order.contains(&off) {
            order.push(off);
        }
    }
    Some(folded)
}

/// Twin of `reconstruct.expr_stmt`: (statement, byte
/// length) for a word/byte expression store. The first
/// matching shape family wins (its text deciding); the
/// expr_store site bridges native-to-Val for its text twin.
pub fn expr_stmt(
    insns: &[MInsn],
    pos: i64,
    var_names: &IndexMap<i64, (String, String)>,
) -> Option<(String, i64)> {
    use crate::span::Val;
    if let Some((dst, (kind, val), ops, len)) =
        s1a::expr_store_assign(insns, pos)
    {
        let site = (
            Val::Int(dst),
            Val::Tuple(vec![
                Val::Str(kind.to_string()),
                Val::Int(val),
            ]),
            ops.iter()
                .map(|(name, operand)| {
                    (
                        Val::Str(name.to_string()),
                        operand.map(Val::Int).unwrap_or(Val::None),
                    )
                })
                .collect::<Vec<_>>(),
            Val::Int(len),
        );
        let text = s1a::expr_text(site, var_names)?;
        return Some((text, len));
    }
    if let Some(site) = s1a::byte_expr_word(insns, pos) {
        let len = site.5;
        let text = s1a::byteexpr_text(site, var_names)?;
        return Some((text, len));
    }
    if let Some(site) = s1a::word_sub_mul_assign(insns, pos) {
        let text = s1a::wordmul_text(site, var_names)?;
        return Some((text, site.4));
    }
    if let Some(site) = s1a::word_sub_byte_assign(insns, pos) {
        let text = s1a::wordsub_text(site, var_names)?;
        return Some((text, site.5));
    }
    None
}

/// Taken-meaning jcc relation (`reconstruct._JCC_REL`).
pub fn jcc_rel(mnemonic: &str) -> Option<&'static str> {
    match mnemonic {
        "je" => Some("="),
        "jne" => Some("<>"),
        "jl" => Some("<"),
        "jle" => Some("<="),
        "jg" => Some(">"),
        "jge" => Some(">="),
        "jb" => Some("<"),
        "jbe" => Some("<="),
        "ja" => Some(">"),
        "jae" => Some(">="),
        _ => None,
    }
}

/// Flipped relation (`reconstruct._REL_FLIP`).
pub fn rel_flip(rel: &str) -> Option<&'static str> {
    match rel {
        "<" => Some(">"),
        "<=" => Some(">="),
        ">" => Some("<"),
        ">=" => Some("<="),
        "=" => Some("="),
        "<>" => Some("<>"),
        _ => None,
    }
}

/// Complement relation (`reconstruct._REL_NOT`).
pub fn rel_not(rel: &str) -> Option<&'static str> {
    match rel {
        "<" => Some(">="),
        "<=" => Some(">"),
        ">" => Some("<="),
        ">=" => Some("<"),
        "=" => Some("<>"),
        "<>" => Some("="),
        _ => None,
    }
}

/// Taken-to-skip jcc map (`disasm._TAKEN_TO_SKIP`).
pub fn taken_to_skip(mnemonic: &str) -> Option<&'static str> {
    match mnemonic {
        "je" => Some("jne"),
        "jne" => Some("je"),
        "ja" => Some("jbe"),
        "jbe" => Some("ja"),
        "jae" => Some("jb"),
        "jb" => Some("jae"),
        "jg" => Some("jle"),
        "jle" => Some("jg"),
        "jge" => Some("jl"),
        "jl" => Some("jge"),
        _ => None,
    }
}

/// Twin of `reconstruct._arith_guard_text`: condition text
/// for one byte_arith_test guard, or None.
pub fn arith_guard_text(
    got: &(String, i64, i64, i64, String, i64, i64),
    role: &str,
    var_names: &HashMap<i64, (String, String)>,
    prefix: &str,
) -> Option<String> {
    let (kind, byte_off, imm, word_off, jcc, _, _) = got;
    let mut rel = jcc_rel(jcc)?.to_string();
    let bentry = var_names.get(byte_off)?;
    let wentry = var_names.get(word_off)?;
    if bentry.1 != "byte" && bentry.1 != "shortint" {
        return None;
    }
    if wentry.1 != "word" && wentry.1 != "integer" {
        return None;
    }
    if role == "false" {
        rel = rel_not(&rel)?.to_string();
    }
    let expr = if kind == "add" {
        format!("{prefix}{} + {imm}", bentry.0)
    } else {
        format!("{prefix}{} + {imm} + {prefix}{}", bentry.0, bentry.0)
    };
    Some(format!("{prefix}{} {} {expr}", wentry.0, rel_flip(&rel)?))
}

/// Render an OR-of-ANDs header, using the main body's folding
/// convention or the unit renderer's 118-column listing width.
pub fn or_ands_text(
    disjuncts: &[Vec<(String, s1a::OrGuard, String, i64)>],
    var_names: &HashMap<i64, (String, String)>,
    literals: &IndexMap<i64, Vec<u8>>,
    prefix: &str,
    fold: bool,
) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    for run in disjuncts.iter() {
        let mut terms = Vec::new();
        for (kind, got, role, _) in run.iter() {
            let text;
            if kind == "num" {
                let s1a::OrGuard::Num((
                    form,
                    a,
                    b,
                    is_imm,
                    width,
                    jcc,
                    target,
                    glen,
                )) = got
                else {
                    return None;
                };
                if role == "true" {
                    let skip = taken_to_skip(jcc)?;
                    text = s1a::if_cond_text(
                        (
                            form.clone(),
                            *a,
                            *b,
                            *is_imm,
                            *width,
                            skip.to_string(),
                            *target,
                            *glen,
                        ),
                        var_names,
                        prefix,
                    )?;
                } else {
                    text = s1a::if_cond_text(
                        (
                            form.clone(),
                            *a,
                            *b,
                            *is_imm,
                            *width,
                            jcc.clone(),
                            *target,
                            *glen,
                        ),
                        var_names,
                        prefix,
                    )?;
                }
            } else if kind == "str" {
                let s1a::OrGuard::Str((
                    var_off,
                    literal,
                    _,
                    _,
                    skip_cond,
                )) = got
                else {
                    return None;
                };
                let entry = var_names.get(var_off)?;
                let text_lit = literals.get(literal)?;
                if entry.1 != "string" || text_lit.is_empty() {
                    return None;
                }
                let equal_taken = skip_cond == "<>";
                let rel = if (role == "true") == equal_taken {
                    "="
                } else {
                    "<>"
                };
                text = format!(
                    "{prefix}{} {rel} {}",
                    entry.0,
                    pas_string_literal(text_lit)
                );
            } else {
                let s1a::OrGuard::Arith((
                    kind,
                    byte_off,
                    imm,
                    word_off,
                    jcc,
                    target,
                    length,
                )) = got
                else {
                    return None;
                };
                text = arith_guard_text(
                    &(
                        kind.clone(),
                        *byte_off,
                        *imm,
                        *word_off,
                        jcc.clone(),
                        *target,
                        *length,
                    ),
                    role,
                    var_names,
                    prefix,
                )?;
            }
            terms.push(format!("({text})"));
        }
        let part = terms.join(" and ");
        parts.push(if fold && terms.len() > 1 { format!("({part})") } else { part });
    }
    if parts.is_empty() {
        return None;
    }
    if fold {
        return Some(s1a::fold_call(
            "  if ", &parts, " then", " or", 100, crate::s1b::STATEMENT_CAP as i64,
        ));
    }
    let mut cond_lines = Vec::new();
    for (n, part) in parts.iter().enumerate() {
        let head = if n == 0 { "if " } else { "  or " };
        let last = n == parts.len() - 1;
        let line =
            format!("{head}{part}{}", if last { " then" } else { "" });
        if line.len() > 118 {
            return None;
        }
        cond_lines.push(format!("  {line}"));
    }
    Some(cond_lines)
}

/// Twin of `reconstruct._pool_statement_lines`: dead
/// statements pooling one record, wrapped past the cap.
pub fn pool_statement_lines(
    text: &[u8],
    string_var: Option<&str>,
) -> Option<Vec<String>> {
    let literal = pas_string_literal(text);
    if text.len() == 1 {
        let var = string_var?;
        let line = format!("  if False then {var} := {literal};");
        return if line.len() <= 120 { Some(vec![line]) } else { None };
    }
    let line = format!("  if False then Write({literal});");
    if line.len() <= 120 {
        return Some(vec![line]);
    }
    wrapped_literal(text, "  if False then Write(", ");")
}

pub(crate) fn wrapped_literal(text: &[u8], opener: &str, closer: &str) -> Option<Vec<String>> {
    let indent = "    ";
    let parts = pas_string_parts(text);
    let mut lines = Vec::new();
    let mut current = opener.to_string();
    for (i, part) in parts.iter().enumerate() {
        let last = i == parts.len() - 1;
        let end = if last { closer } else { " +" };
        if current.len() + part.len() + end.len() <= 120 {
            current += part;
            continue;
        }
        lines.push(if current == opener {
            current.clone()
        } else {
            format!("{current} +")
        });
        current = format!("{indent}{part}");
        if current.len() + end.len() > 120 {
            return None;
        }
    }
    lines.push(format!("{current}{closer}"));
    Some(lines)
}

/// Twin of `unit_reconstruct._run_pool_lines`: dead
/// statements pooling a span's whole literal run.
pub fn run_pool_lines(ctx: &SpanCtx) -> Option<Vec<String>> {
    // TPC gives up on a statement part after about 800 of these.
    if ctx.compose && ctx.run_order.len() > 700 {
        return None;
    }
    let mut offsets: Vec<i64> = ctx.variables.keys().copied().collect();
    offsets.sort();
    let mut string_var = None;
    for off in offsets {
        let (name, kind) = &ctx.variables[&off];
        if kind == "string" && !name.contains('[') {
            string_var = Some(format!("{}{}", ctx.prefix, name));
            break;
        }
    }
    let mut texts = Vec::new();
    for off in ctx.run_order.iter().filter(|off| !ctx.constants.contains_key(off)) {
        match ctx.record_text.get(off) {
            Some(text) => texts.push(text),
            None => return None,
        }
    }
    let mut seen = std::collections::HashSet::new();
    for text in texts.iter() {
        if !seen.insert(*text) {
            return None;
        }
    }
    let mut lines = Vec::new();
    // The program route has probed evidence for a target without storage.
    if (ctx.compose || ctx.pointer_pool) && string_var.is_none() {
        string_var = Some("string(Ptr(0, 0)^)".to_owned());
    }
    for off in &ctx.run_order {
        if let Some(constant) = ctx.constants.get(off) {
            lines.extend(constant.statement());
            continue;
        }
        let wrapped = pool_statement_lines(&ctx.record_text[off], string_var.as_deref())?;
        lines.extend(wrapped);
    }
    Some(lines)
}

/// Test-only probes: one per twin, converting a live ctx per
/// call (the S1a differential style).
#[cfg(feature = "python")]
pub mod probe {
    use super::*;

    #[pyfunction]
    fn h_param_slot_name(index: i64) -> String {
        param_slot_name(index)
    }

    #[pyfunction]
    fn h_far_param_name(
        ctx: &Bound<PyAny>,
        depth: i64,
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        Ok(far_param_name(&ctx, depth))
    }

    #[pyfunction]
    fn h_var_text(
        ctx: &Bound<PyAny>,
        offset: i64,
        entry: (String, String),
    ) -> PyResult<String> {
        let ctx = span_ctx_from_py(ctx)?;
        Ok(var_text(&ctx, offset, &entry))
    }

    #[pyfunction]
    fn h_value_param(
        ctx: &Bound<PyAny>,
        depth: i64,
    ) -> PyResult<Option<(String, (i64, i64, bool, String, Option<i64>, bool, bool))>> {
        let ctx = span_ctx_from_py(ctx)?;
        Ok(value_param(&ctx, depth).map(|(name, slot)| {
            (
                name,
                (
                    slot.offset,
                    slot.size,
                    slot.is_var,
                    slot.typename,
                    slot.capacity,
                    slot.is_link,
                    slot.is_result,
                ),
            )
        }))
    }

    #[pyfunction]
    fn h_ctx_ret_of(
        ctx: &Bound<PyAny>,
    ) -> PyResult<(Vec<(i64, i64)>, Vec<(i64, i64)>)> {
        let mut ctx = span_ctx_from_py(ctx)?;
        let got = ctx_ret_of(&mut ctx);
        let memo: Vec<(i64, i64)> = ctx
            .ret_of_memo
            .as_ref()
            .unwrap()
            .iter()
            .map(|(k, v)| (*k, *v))
            .collect();
        Ok((got.into_iter().collect(), memo))
    }

    #[pyfunction]
    fn h_ctx_span_set(ctx: &Bound<PyAny>) -> PyResult<(Vec<i64>, Vec<i64>)> {
        let mut ctx = span_ctx_from_py(ctx)?;
        let got = ctx_span_set(&mut ctx);
        let mut items: Vec<i64> = got.into_iter().collect();
        items.sort();
        let mut memo: Vec<i64> = ctx
            .span_set_memo
            .as_ref()
            .unwrap()
            .iter()
            .copied()
            .collect();
        memo.sort();
        Ok((items, memo))
    }

    #[pyfunction]
    fn h_real_helper(
        ctx: &Bound<PyAny>,
        row: (i64, Vec<u8>, String, String, bool, Option<i64>, Option<(i64, i64)>, i64),
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        let ins = MInsn {
            addr: row.0,
            raw: row.1,
            mnemonic: row.2,
            op_str: row.3,
            reloc: row.4,
            branch_target: row.5,
            far_call: row.6,
            id: row.7,
            original: None,
        };
        Ok(real_helper(&ctx, &ins))
    }

    #[pyfunction]
    fn h_fed_numer_text(
        ctx: &Bound<PyAny>,
        limit: i64,
        is_var: bool,
        addend: i64,
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        Ok(fed_numer_text(&ctx, limit, is_var, addend))
    }

    #[pyfunction]
    fn h_record_name(
        ctx: &Bound<PyAny>,
        base: i64,
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        Ok(record_name(&ctx, base))
    }

    #[pyfunction]
    fn h_text_file_name(
        ctx: &Bound<PyAny>,
        file_off: i64,
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        Ok(text_file_name(&ctx, file_off))
    }

    #[pyfunction]
    fn h_untyped_file_name(
        ctx: &Bound<PyAny>,
        file_off: i64,
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        Ok(untyped_file_name(&ctx, file_off))
    }

    #[pyfunction]
    fn h_far_string_param(
        ctx: &Bound<PyAny>,
        depth: i64,
        var_only: bool,
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        Ok(far_string_param(&ctx, depth, var_only))
    }

    #[pyfunction]
    fn h_counter_kind(
        ctx: &Bound<PyAny>,
        counter: (String, String, i64, i64),
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        Ok(counter_kind(&ctx, &counter.0, &counter.1, counter.2))
    }

    #[pyfunction]
    fn h_move_buf_text(
        ctx: &Bound<PyAny>,
        buf_kind: &str,
        target: &Bound<PyAny>,
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        if buf_kind == "abs" {
            // Only the abs arm unpacks (and formats) the
            // target; every other shape declines silently.
            // Only the segment's `:X` format can fail (the
            // offset renders through `{}`): str/float fail
            // with ValueError, anything else with TypeError.
            if let Ok(tuple) = target.cast::<pyo3::types::PyTuple>() {
                use crate::span::ProbeArgsError;
                crate::span::check_probe_arity(tuple.len(), 2)?;
                let seg = tuple.get_item(0)?;
                let (segment, offset) = if let Ok(seg) = seg.extract::<i64>() {
                    (Ok(seg), tuple.get_item(1)?.str()?.to_string())
                } else if seg.is_instance_of::<pyo3::types::PyString>()
                    || seg.is_instance_of::<pyo3::types::PyFloat>()
                {
                    (Err(ProbeArgsError::Value), String::new())
                } else {
                    (Err(ProbeArgsError::Type), String::new())
                };
                return Ok(move_buf_probe(&ctx, buf_kind, BufferProbeInput::Tuple(tuple.len(), segment, offset))?);
            }
            return Ok(move_buf_probe(&ctx, buf_kind, BufferProbeInput::Unsupported)?);
        }
        let input = target.extract::<i64>().map_or(BufferProbeInput::Unsupported, BufferProbeInput::Integer);
        Ok(move_buf_probe(&ctx, buf_kind, input)?)
    }

    #[pyfunction]
    fn h_deep_scaled_index(
        rows: &Bound<PyAny>,
        pos: i64,
        scope: Option<String>,
    ) -> PyResult<Option<((Option<String>, String, i64), i64, i64)>> {
        let insns = insns_from_rows(rows)?;
        crate::s1b::check_pos_lo(insns.len() as i64, pos)?;
        Ok(deep_scaled_index(&insns, pos, scope).map(
            |((scope, space, ident), factor, cursor)| {
                ((scope, space.to_string(), ident), factor, cursor)
            },
        ))
    }

    #[pyfunction]
    fn h_real_literal(raw: Vec<u8>) -> PyResult<String> {
        if raw.is_empty() {
            // Crash-class parity: the original indexes raw[0].
            return Err(pyo3::exceptions::PyIndexError::new_err(
                "index out of range",
            ));
        }
        Ok(real_literal(&raw))
    }

    #[pyfunction]
    fn h_pas_string_literal(text: Vec<u8>) -> String {
        pas_string_literal(&text)
    }

    #[pyfunction]
    fn h_array_element(
        ctx: &Bound<PyAny>,
        offset: i64,
    ) -> PyResult<Option<(String, i64)>> {
        let ctx = span_ctx_from_py(ctx)?;
        Ok(array_element(&ctx.arrays, offset))
    }

    #[pyfunction]
    fn h_own_name(ctx: &Bound<PyAny>, target: i64) -> PyResult<String> {
        let ctx = span_ctx_from_py(ctx)?;
        Ok(own_name(&ctx, target))
    }

    #[pyfunction]
    fn h_byte_target(
        ctx: &Bound<PyAny>,
        offset: i64,
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        Ok(byte_target(&ctx, offset))
    }

    #[pyfunction]
    fn h_widen_name(
        ctx: &Bound<PyAny>,
        parsed: (String, i64),
        kinds: Vec<String>,
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        let kinds: Vec<&str> =
            kinds.iter().map(|k| k.as_str()).collect();
        Ok(widen_name(&ctx, &parsed.0, parsed.1, &kinds))
    }

    #[pyfunction]
    fn h_ifield_kind(
        ctx: &Bound<PyAny>,
        part: &Bound<PyAny>,
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        let items: Vec<Bound<PyAny>> = part.extract()?;
        crate::span::check_probe_arity(items.len(), 5)?;
        let factor: i64 = items[2].extract()?;
        let disp: i64 = items[3].extract()?;
        let width: i64 = items[4].extract()?;
        Ok(ifield_kind(&ctx, factor, disp, width))
    }

    #[pyfunction]
    fn h_word_ref_entry(
        ctx: &Bound<PyAny>,
        tag: &Bound<PyAny>,
        val: i64,
    ) -> PyResult<Option<(String, String)>> {
        let ctx = span_ctx_from_py(ctx)?;
        // Only strings matter to the resolver. Keep integer tags as integers
        // and let any other unsupported value use the same miss path.
        let tag = if let Ok(tag) = tag.extract::<String>() {
            crate::span::Val::Str(tag)
        } else if tag.is_instance_of::<pyo3::types::PyInt>() {
            tag.extract::<i64>().map_or(crate::span::Val::None, crate::span::Val::Int)
        } else {
            crate::span::Val::None
        };
        Ok(word_ref_entry_with_tag(&ctx, &tag, val))
    }

    #[pyfunction]
    fn h_real_const(
        rows: &Bound<PyAny>,
        pos: i64,
        regs: (i64, i64, i64),
    ) -> PyResult<Option<(String, i64)>> {
        let insns = insns_from_rows(rows)?;
        crate::s1b::check_pos_lo(insns.len() as i64, pos)?;
        Ok(real_const(&insns, pos, regs))
    }

    #[pyfunction]
    fn h_real_reg_leaf(
        rows: &Bound<PyAny>,
        pos: i64,
        regs: (i64, i64, i64),
        ctx: &Bound<PyAny>,
    ) -> PyResult<Option<(String, i64)>> {
        let insns = insns_from_rows(rows)?;
        crate::s1b::check_pos_lo(insns.len() as i64, pos)?;
        let ctx = span_ctx_from_py(ctx)?;
        Ok(real_reg_leaf(&ctx, &insns, pos, regs))
    }

    #[pyfunction]
    fn h_record_field_at(
        ctx: &Bound<PyAny>,
        addr: i64,
    ) -> PyResult<Option<(String, String, Option<i64>)>> {
        let ctx = span_ctx_from_py(ctx)?;
        Ok(record_field_at(&ctx, addr))
    }

    #[pyfunction]
    fn h_frame_array_element(
        ctx: &Bound<PyAny>,
        folded: i64,
        stride: i64,
        counter: (String, i64),
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        Ok(frame_array_element(
            &ctx,
            folded,
            stride,
            &counter.0,
            counter.1,
        ))
    }

    #[pyfunction]
    fn h_call_args_text(
        rows: &Bound<PyAny>,
        declarable: Vec<(i64, i64, bool, String, Option<i64>, bool, bool)>,
        raw_args: Vec<(String, i64, i64)>,
        ctx: &Bound<PyAny>,
        order: Vec<i64>,
    ) -> PyResult<(Option<Vec<String>>, Vec<i64>, Vec<bool>)> {
        let insns = insns_from_rows(rows)?;
        let ctx = span_ctx_from_py(ctx)?;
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
        let refs: Vec<(&str, i64, i64)> = raw_args
            .iter()
            .map(|(k, p, s)| (k.as_str(), *p, *s))
            .collect();
        let mut order = order;
        let mut vrelax = Vec::new();
        let texts = call_args_text(
            &insns,
            &declarable,
            &refs,
            &ctx.variables,
            &ctx.record_text,
            &ctx.prefix,
            &mut order,
            &ctx.frame_locals,
            &ctx.slots,
            &ctx.table_layouts,
            &ctx.frame_caps,
            &ctx.string_caps,
            &mut vrelax,
        );
        Ok((texts, order, vrelax))
    }

    #[pyfunction]
    fn h_record_field_ref(
        ctx: &Bound<PyAny>,
        counter: &str,
        factor: i64,
        field_addr: i64,
        width: i64,
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        Ok(record_field_ref(&ctx, counter, factor, field_addr, width))
    }

    /// Unpack a 6-tuple table part (tag ignored, the rest
    /// typed), with unpack-arity parity.
    fn table_part(
        part: &Bound<PyAny>,
    ) -> PyResult<(String, i64, i64, i64, i64)> {
        let items: Vec<Bound<PyAny>> = part.extract()?;
        crate::span::check_probe_arity(items.len(), 6)?;
        Ok((
            items[1].extract()?,
            items[2].extract()?,
            items[3].extract()?,
            items[4].extract()?,
            items[5].extract()?,
        ))
    }

    #[pyfunction]
    fn h_word_table_text(
        ctx: &Bound<PyAny>,
        part: &Bound<PyAny>,
    ) -> PyResult<Option<(String, String)>> {
        let ctx = span_ctx_from_py(ctx)?;
        let (space, ident, adjust, factor, base) = table_part(part)?;
        Ok(word_table_text(&ctx, &space, ident, adjust, factor, base))
    }

    #[pyfunction]
    fn h_ptr_table_field(
        ctx: &Bound<PyAny>,
        part: &Bound<PyAny>,
    ) -> PyResult<Option<(String, String, Option<i64>)>> {
        let ctx = span_ctx_from_py(ctx)?;
        let items: Vec<Bound<PyAny>> = part.extract()?;
        if !has_pointer_table_field(items.len()) {
            return Ok(None);
        }
        let space: String = items[1].extract()?;
        let ident: i64 = items[2].extract()?;
        let adjust: i64 = items[3].extract()?;
        let factor: i64 = items[4].extract()?;
        let base: i64 = items[5].extract()?;
        let field: i64 = items[6].extract()?;
        Ok(ptr_table_field(
            &ctx, &space, ident, adjust, factor, base, field,
        ))
    }

    #[pyfunction]
    fn h_table_source_text(
        ctx: &Bound<PyAny>,
        part: &Bound<PyAny>,
        capacity: Option<i64>,
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        let (space, ident, adjust, factor, base) = table_part(part)?;
        Ok(table_source_text(
            &ctx, &space, ident, adjust, factor, base, capacity,
        ))
    }

    #[pyfunction]
    fn h_trunccall_at(
        rows: &Bound<PyAny>,
        pos: i64,
        text: &str,
        ctx: &Bound<PyAny>,
    ) -> PyResult<Option<(String, i64, Option<String>)>> {
        let insns = insns_from_rows(rows)?;
        crate::s1b::check_pos_lo(insns.len() as i64, pos)?;
        let mut ctx = span_ctx_from_py(ctx)?;
        let span_set = ctx_span_set(&mut ctx);
        let ret_of = ctx_ret_of(&mut ctx);
        Ok(trunccall_at(&ctx, &insns, pos, text, &span_set, &ret_of))
    }

    /// Convert a live ctx's helpers to the name map the Real
    /// twins consult (the engine caches this per span).
    fn helper_names_of(ctx: &SpanCtx) -> HashMap<i64, String> {
        let mut out = HashMap::with_capacity(ctx.helpers.len());
        for (off, shape) in ctx.helpers.iter() {
            out.insert(*off, shape.name.clone());
        }
        out
    }

    /// Parse a counter tuple (flat or nested ifield part).
    fn counter_from_py(obj: &Bound<PyAny>) -> PyResult<IfieldCounter> {
        let items: Vec<Bound<PyAny>> = obj.extract()?;
        if items.is_empty() {
            return Err(pyo3::exceptions::PyIndexError::new_err(
                "empty counter",
            ));
        }
        let tag: String = items[0].extract()?;
        if tag == "ifield" {
            return Ok(IfieldCounter::Nested(Box::new(part_from_py(obj)?)));
        }
        crate::span::check_probe_arity(items.len(), 4)?;
        Ok(IfieldCounter::Flat(
            tag,
            items[1].extract()?,
            items[2].extract()?,
            items[3].extract()?,
        ))
    }

    /// Parse an ("ifield", counter, factor, disp, width) part.
    fn part_from_py(obj: &Bound<PyAny>) -> PyResult<IfieldPart> {
        let items: Vec<Bound<PyAny>> = obj.extract()?;
        crate::span::check_probe_arity(items.len(), 5)?;
        Ok(IfieldPart {
            counter: counter_from_py(&items[1])?,
            factor: items[2].extract()?,
            disp: items[3].extract()?,
            width: items[4].extract()?,
        })
    }

    #[pyfunction]
    fn h_ifield_counter_text(
        ctx: &Bound<PyAny>,
        counter: &Bound<PyAny>,
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        let counter = counter_from_py(counter)?;
        Ok(ifield_counter_text(&ctx, &counter))
    }

    #[pyfunction]
    fn h_indexed_field_text(
        ctx: &Bound<PyAny>,
        part: &Bound<PyAny>,
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        let part = part_from_py(part)?;
        Ok(indexed_field_text(&ctx, &part))
    }

    #[pyfunction]
    fn h_real_second(
        rows: &Bound<PyAny>,
        pos: i64,
        ctx: &Bound<PyAny>,
    ) -> PyResult<Option<(String, i64)>> {
        let insns = insns_from_rows(rows)?;
        crate::s1b::check_pos_lo(insns.len() as i64, pos)?;
        let ctx = span_ctx_from_py(ctx)?;
        Ok(real_second(&ctx, &insns, pos))
    }

    #[pyfunction]
    fn h_word_ref_text(
        ctx: &Bound<PyAny>,
        tag: &str,
        val: i64,
        kind: &str,
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        Ok(word_ref_text(&ctx, tag, val, kind))
    }

    #[pyfunction]
    fn h_ptr_table_text(
        ctx: &Bound<PyAny>,
        part: &Bound<PyAny>,
        capacity: Option<i64>,
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        let items: Vec<Bound<PyAny>> = part.extract()?;
        if items.len() < 7 {
            return Ok(None);
        }
        Ok(ptr_table_text(
            &ctx,
            items[1].extract()?,
            items[2].extract()?,
            items[3].extract()?,
            items[4].extract()?,
            items[5].extract()?,
            items[6].extract()?,
            capacity,
        ))
    }

    #[pyfunction]
    fn h_table_field_text(
        ctx: &Bound<PyAny>,
        group: &Bound<PyAny>,
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        let items: Vec<Bound<PyAny>> = group.extract()?;
        crate::span::check_probe_arity(items.len(), 9)?;
        let addbase: Option<i64> = items[5].extract()?;
        let explicit: bool = items[8].is_truthy()?;
        Ok(table_field_text(
            &ctx,
            items[1].extract()?,
            items[2].extract()?,
            items[3].extract()?,
            items[4].extract()?,
            addbase,
            items[6].extract()?,
            items[7].extract()?,
            explicit,
        ))
    }

    #[pyfunction]
    fn h_word_signed_text(
        ctx: &Bound<PyAny>,
        tag: &str,
        val: i64,
        kind: &str,
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        Ok(word_signed_text(&ctx, tag, val, kind))
    }

    #[pyfunction]
    fn h_call_fed_leaf(
        rows: &Bound<PyAny>,
        pos: i64,
        ctx: &Bound<PyAny>,
    ) -> PyResult<(Option<(String, String, i64)>, Vec<bool>)> {
        let insns = insns_from_rows(rows)?;
        crate::s1b::check_pos(insns.len() as i64, pos)?;
        let mut ctx = span_ctx_from_py(ctx)?;
        let got = call_fed_leaf(&mut ctx, &insns, pos);
        Ok((got, ctx.vrelax.clone()))
    }

    #[pyfunction]
    fn h_int_leaf_load(
        rows: &Bound<PyAny>,
        pos: i64,
        ctx: &Bound<PyAny>,
    ) -> PyResult<(Option<(String, String, i64)>, Vec<bool>)> {
        let insns = insns_from_rows(rows)?;
        crate::s1b::check_pos_lo(insns.len() as i64, pos)?;
        let mut ctx = span_ctx_from_py(ctx)?;
        let got = int_leaf_load(&mut ctx, &insns, pos);
        Ok((got, ctx.vrelax.clone()))
    }

    #[pyfunction]
    fn h_long_leaf(
        rows: &Bound<PyAny>,
        pos: i64,
        ctx: &Bound<PyAny>,
    ) -> PyResult<(Option<(String, String, i64)>, Vec<bool>)> {
        let insns = insns_from_rows(rows)?;
        crate::s1b::check_pos_lo(insns.len() as i64, pos)?;
        let mut ctx = span_ctx_from_py(ctx)?;
        let got = long_leaf(&mut ctx, &insns, pos);
        Ok((got, ctx.vrelax.clone()))
    }

    #[pyfunction]
    fn h_real_int_leaf(
        rows: &Bound<PyAny>,
        pos: i64,
        ctx: &Bound<PyAny>,
    ) -> PyResult<Option<(String, i64)>> {
        let insns = insns_from_rows(rows)?;
        crate::s1b::check_pos_lo(insns.len() as i64, pos)?;
        let mut ctx = span_ctx_from_py(ctx)?;
        Ok(real_int_leaf(&mut ctx, &insns, pos))
    }

    #[pyfunction]
    fn h_real_parses(
        rows: &Bound<PyAny>,
        pos: i64,
        ctx: &Bound<PyAny>,
    ) -> PyResult<Vec<(String, i64, i64)>> {
        let insns = insns_from_rows(rows)?;
        crate::s1b::check_pos_lo(insns.len() as i64, pos)?;
        let mut ctx = span_ctx_from_py(ctx)?;
        let names = helper_names_of(&ctx);
        Ok(real_parses(&mut ctx, &insns, pos, &names))
    }

    #[pyfunction]
    fn h_real_cmp_at(
        rows: &Bound<PyAny>,
        pos: i64,
        ctx: &Bound<PyAny>,
    ) -> PyResult<Option<(String, String, String, i64, i64)>> {
        let insns = insns_from_rows(rows)?;
        crate::s1b::check_pos_lo(insns.len() as i64, pos)?;
        let mut ctx = span_ctx_from_py(ctx)?;
        let names = helper_names_of(&ctx);
        Ok(real_cmp_at(&mut ctx, &insns, pos, &names))
    }

    #[pyfunction]
    fn h_pool_statement_lines(
        text: Vec<u8>,
        string_var: Option<String>,
    ) -> Option<Vec<String>> {
        pool_statement_lines(&text, string_var.as_deref())
    }

    #[pyfunction]
    fn h_run_pool_lines(ctx: &Bound<PyAny>) -> Option<Vec<String>> {
        let ctx = span_ctx_from_py(ctx).ok()?;
        run_pool_lines(&ctx)
    }

    #[pyfunction]
    fn h_realtruncx_text(
        rows: &Bound<PyAny>,
        start: i64,
        end: i64,
        ctx: &Bound<PyAny>,
    ) -> PyResult<Option<String>> {
        let insns = insns_from_rows(rows)?;
        let mut ctx = span_ctx_from_py(ctx)?;
        let names = helper_names_of(&ctx);
        Ok(realtruncx_text(&mut ctx, &insns, start, end, &names))
    }

    /// Parse one computed-group operand tuple.
    fn operand_from_py(obj: &Bound<PyAny>) -> PyResult<ComputedOperand> {
        let pair: (String, i64) = obj.extract()?;
        if pair.0 == "imm" {
            Ok(ComputedOperand::Imm(pair.1))
        } else {
            Ok(ComputedOperand::Var(pair.1))
        }
    }

    /// Parse one computed-long group tuple.
    fn computed_from_py(obj: &Bound<PyAny>) -> PyResult<ComputedGroup> {
        let items: Vec<Bound<PyAny>> = obj.extract()?;
        let kind: String = items[0].extract()?;
        let width: i64 = items[items.len() - 1].extract()?;
        let op = |i: usize| operand_from_py(&items[i]);
        match kind.as_str() {
            "shl" => Ok(ComputedGroup::Shl(items[1].extract()?, width)),
            "shl4" => Ok(ComputedGroup::Shl4(items[1].extract()?, width)),
            "inc2" => Ok(ComputedGroup::Inc2(items[1].extract()?, width)),
            "sub" => Ok(ComputedGroup::Sub(op(1)?, op(2)?, width)),
            "mul" => Ok(ComputedGroup::Mul(
                op(1)?,
                op(2)?,
                items[3].extract()?,
                width,
            )),
            "div" => Ok(ComputedGroup::Div(op(1)?, op(2)?, width)),
            "div1" => Ok(ComputedGroup::Div1(op(1)?, op(2)?, width)),
            "dxsub" => Ok(ComputedGroup::DxSub(op(1)?, op(2)?, op(3)?, width)),
            "dxshl" => Ok(ComputedGroup::DxShl(op(1)?, op(2)?, op(3)?, width)),
            "randsub" => Ok(ComputedGroup::RandSub(
                items[1].extract()?,
                items[2].extract()?,
                width,
            )),
            "lmul" => Ok(ComputedGroup::LMul(
                items[1].extract()?,
                items[2].extract()?,
                width,
            )),
            "add" => Ok(ComputedGroup::Add(op(1)?, op(2)?, width)),
            "add4" => Ok(ComputedGroup::Add4(op(1)?, op(2)?, width)),
            "incmulsub" => Ok(ComputedGroup::IncMulSub(
                items[1].extract()?,
                items[2].extract()?,
                items[3].extract()?,
                width,
            )),
            other => Err(pyo3::exceptions::PyValueError::new_err(
                format!("bad computed kind {other}"),
            )),
        }
    }

    /// Parse one `_render_write` group tuple.
    fn write_group_from_py(obj: &Bound<PyAny>) -> PyResult<WriteGroup> {
        let items: Vec<Bound<PyAny>> = obj.extract()?;
        if items.is_empty() {
            return Err(pyo3::exceptions::PyIndexError::new_err(
                "empty group",
            ));
        }
        let kind: String = items[0].extract()?;
        let need = |n: usize| {
            if items.len() < n {
                Err(pyo3::exceptions::PyIndexError::new_err(
                    "short group",
                ))
            } else {
                Ok(())
            }
        };
        let opt_width = |i: usize| {
            if items.len() > i {
                items[i].extract::<i64>()
            } else {
                Ok(0)
            }
        };
        match kind.as_str() {
            "str" => {
                need(3)?;
                Ok(WriteGroup::Str(items[1].extract()?, items[2].extract()?))
            }
            "farstr" => {
                need(8)?;
                Ok(WriteGroup::FarStr {
                    space: items[1].extract()?,
                    ident: items[2].extract()?,
                    adjust: items[3].extract()?,
                    factor: items[4].extract()?,
                    base: items[5].extract()?,
                    field: items[6].extract()?,
                    width: items[7].extract()?,
                })
            }
            "long" => {
                need(2)?;
                Ok(WriteGroup::Long(items[1].extract()?, opt_width(2)?))
            }
            "realtrunc" => {
                need(5)?;
                let source: Vec<Bound<PyAny>> = items[1].extract()?;
                Ok(WriteGroup::RealTrunc {
                    source_tag: source[0].extract()?,
                    source_val: source[1].extract()?,
                    operator: items[2].extract()?,
                    raw: items[3].extract::<Vec<u8>>()?,
                    width: items[4].extract()?,
                })
            }
            "realtruncx" => {
                need(4)?;
                Ok(WriteGroup::RealTruncX(
                    items[1].extract()?,
                    items[2].extract()?,
                    items[3].extract()?,
                ))
            }
            "wordlong" => {
                need(2)?;
                Ok(WriteGroup::WordLong(items[1].extract()?, opt_width(2)?))
            }
            "wordlocal" => {
                need(2)?;
                Ok(WriteGroup::WordLocal(items[1].extract()?, opt_width(2)?))
            }
            "bytelong" => {
                need(3)?;
                Ok(WriteGroup::ByteLong(
                    items[1].extract()?,
                    items[2].extract()?,
                    opt_width(3)?,
                ))
            }
            "cbw" => {
                need(2)?;
                Ok(WriteGroup::Cbw(items[1].extract()?, opt_width(2)?))
            }
            "llocal" => {
                need(2)?;
                let extra = items.len() > 2 && items[2].is_truthy()?;
                Ok(WriteGroup::LLocal(items[1].extract()?, extra))
            }
            "sub" | "mul" | "shl" | "add" | "add4" | "shl4" | "inc2"
            | "div" | "div1" | "lmul" | "dxsub" | "dxshl" | "randsub"
            | "incmulsub" => Ok(WriteGroup::Computed(computed_from_py(obj)?)),
            "wordcall" => {
                need(4)?;
                let raw: Vec<(String, i64, i64)> = items[2].extract()?;
                Ok(WriteGroup::WordCall {
                    target: items[1].extract()?,
                    raw_args: raw,
                    width: items[3].extract()?,
                })
            }
            "table" => {
                let (space, ident, adjust, factor, base) = table_part(obj)?;
                Ok(WriteGroup::Table(space, ident, adjust, factor, base))
            }
            "farparam" => {
                need(2)?;
                Ok(WriteGroup::FarParam(items[1].extract()?))
            }
            "tablefield" => {
                if items.len() != 9 {
                    return Err(pyo3::exceptions::PyValueError::new_err(
                        "bad tablefield group",
                    ));
                }
                Ok(WriteGroup::TableField {
                    space: items[1].extract()?,
                    ident: items[2].extract()?,
                    adjust: items[3].extract()?,
                    factor: items[4].extract()?,
                    addbase: items[5].extract()?,
                    fd: items[6].extract()?,
                    width: items[7].extract()?,
                    explicit: items[8].is_truthy()?,
                })
            }
            "recfield" => {
                if items.len() != 5 {
                    return Err(pyo3::exceptions::PyValueError::new_err(
                        "bad recfield group",
                    ));
                }
                Ok(WriteGroup::RecField {
                    signed: items[1].is_truthy()?,
                    part: part_from_py(&items[2])?,
                    mult: items[3].extract()?,
                    width: items[4].extract()?,
                })
            }
            "char" => {
                need(2)?;
                let byte: i64 = items[1].extract()?;
                if !(0..256).contains(&byte) {
                    return Err(pyo3::exceptions::PyValueError::new_err(
                        "bad char byte",
                    ));
                }
                Ok(WriteGroup::Char(byte as u8))
            }
            "charat" => {
                if items.len() != 4 {
                    return Err(pyo3::exceptions::PyValueError::new_err(
                        "bad charat group",
                    ));
                }
                Ok(WriteGroup::CharAt(
                    items[1].extract()?,
                    items[2].extract()?,
                    items[3].extract()?,
                ))
            }
            _ => Ok(WriteGroup::Unknown),
        }
    }

    #[pyfunction]
    fn h_computed_text(
        group: &Bound<PyAny>,
        ctx: &Bound<PyAny>,
    ) -> PyResult<Option<(String, Option<i64>)>> {
        let ctx = span_ctx_from_py(ctx)?;
        let group = computed_from_py(group)?;
        let mut names = IndexMap::with_capacity(ctx.variables.len());
        for (off, (name, kind)) in ctx.variables.iter() {
            names.insert(
                *off,
                (format!("{}{}", ctx.prefix, name), kind.clone()),
            );
        }
        Ok(computed_text(&group, &names))
    }

    #[pyfunction]
    fn h_render_write(
        ctx: &Bound<PyAny>,
        file_off: i64,
        groups: Vec<Bound<PyAny>>,
        is_writeln: bool,
        rows: &Bound<PyAny>,
        order: Vec<i64>,
    ) -> PyResult<(Option<Vec<String>>, Vec<i64>, Vec<bool>)> {
        let py = ctx.py();
        let insns = insns_from_rows(rows)?;
        let mut ctx = span_ctx_from_py(ctx)?;
        let names = helper_names_of(&ctx);
        let parsed: Vec<WriteGroup> = groups
            .iter()
            .map(write_group_from_py)
            .collect::<PyResult<_>>()?;
        let standard = py
            .import("tpdecomp.reconstruct")?
            .getattr("STANDARD_FILES")?;
        let standard_files: HashSet<i64> = standard
            .try_iter()?
            .map(|v| v?.extract::<i64>())
            .collect::<PyResult<_>>()?;
        let mut order = order;
        let got = render_write(
            &mut ctx,
            file_off,
            &parsed,
            is_writeln,
            &insns,
            &mut order,
            &standard_files,
            &names,
        );
        Ok((got, order, ctx.vrelax.clone()))
    }

    #[pyfunction]
    #[allow(clippy::too_many_arguments)]
    fn h_param_arg_text(
        rows: &Bound<PyAny>,
        pos: i64,
        slot: (i64, i64, bool, String, Option<i64>, bool, bool),
        ctx: &Bound<PyAny>,
        order: Vec<i64>,
        maps_on: bool,
        own_on: bool,
        sink_on: bool,
        vsink_on: bool,
        temps_on: bool,
    ) -> PyResult<(
        Option<String>,
        Vec<i64>,
        Option<Vec<bool>>,
        Option<Vec<(String, i64, String)>>,
    )> {
        let insns = insns_from_rows(rows)?;
        let total = insns.len() as i64;
        if pos < -total || pos >= total {
            return Err(pyo3::exceptions::PyIndexError::new_err(
                "position out of range",
            ));
        }
        let ctx = span_ctx_from_py(ctx)?;
        let slot = ParamSlotMirror {
            offset: slot.0,
            size: slot.1,
            is_var: slot.2,
            typename: slot.3,
            capacity: slot.4,
            is_link: slot.5,
            is_result: slot.6,
        };
        let mut order = order;
        let mut sink_vec = Vec::new();
        let mut vsink_vec = Vec::new();
        let text = param_arg_text(
            &insns,
            pos,
            &slot,
            &ctx.variables,
            &ctx.record_text,
            &ctx.prefix,
            &mut order,
            maps_on.then_some(&ctx.frame_locals),
            if own_on { &ctx.slots } else { &[] },
            maps_on.then_some(&ctx.table_layouts),
            maps_on.then_some(&ctx.frame_caps),
            maps_on.then_some(&ctx.string_caps),
            sink_on.then_some(&mut sink_vec),
            vsink_on.then_some(&mut vsink_vec),
            temps_on.then_some(&ctx.param_temps),
        );
        let votes: Vec<(String, i64, String)> = vsink_vec
            .iter()
            .map(|vote| match vote {
                crate::s1b::VsinkVote::Var(off, kind) => {
                    ("var".to_string(), *off, kind.clone())
                }
                // Only _record_slot_vote casts slot votes;
                // this twin purely appends var votes.
                crate::s1b::VsinkVote::Slot(..) => {
                    unreachable!("slot vote from param_arg_text")
                }
            })
            .collect();
        Ok((
            text,
            order,
            sink_on.then_some(sink_vec),
            vsink_on.then_some(votes),
        ))
    }

    #[pyfunction]
    fn h_char_src_text(
        ctx: &Bound<PyAny>,
        space: &str,
        ident: i64,
        adjust: i64,
        index: Option<i64>,
    ) -> PyResult<Option<String>> {
        let ctx = span_ctx_from_py(ctx)?;
        Ok(char_src_text(&ctx, space, ident, adjust, index))
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(h_param_slot_name, m)?)?;
        m.add_function(wrap_pyfunction!(h_far_param_name, m)?)?;
        m.add_function(wrap_pyfunction!(h_var_text, m)?)?;
        m.add_function(wrap_pyfunction!(h_value_param, m)?)?;
        m.add_function(wrap_pyfunction!(h_ctx_ret_of, m)?)?;
        m.add_function(wrap_pyfunction!(h_ctx_span_set, m)?)?;
        m.add_function(wrap_pyfunction!(h_real_helper, m)?)?;
        m.add_function(wrap_pyfunction!(h_fed_numer_text, m)?)?;
        m.add_function(wrap_pyfunction!(h_record_name, m)?)?;
        m.add_function(wrap_pyfunction!(h_text_file_name, m)?)?;
        m.add_function(wrap_pyfunction!(h_untyped_file_name, m)?)?;
        m.add_function(wrap_pyfunction!(h_far_string_param, m)?)?;
        m.add_function(wrap_pyfunction!(h_counter_kind, m)?)?;
        m.add_function(wrap_pyfunction!(h_move_buf_text, m)?)?;
        m.add_function(wrap_pyfunction!(h_deep_scaled_index, m)?)?;
        m.add_function(wrap_pyfunction!(h_real_literal, m)?)?;
        m.add_function(wrap_pyfunction!(h_char_src_text, m)?)?;
        m.add_function(wrap_pyfunction!(h_pas_string_literal, m)?)?;
        m.add_function(wrap_pyfunction!(h_param_arg_text, m)?)?;
        m.add_function(wrap_pyfunction!(h_array_element, m)?)?;
        m.add_function(wrap_pyfunction!(h_own_name, m)?)?;
        m.add_function(wrap_pyfunction!(h_byte_target, m)?)?;
        m.add_function(wrap_pyfunction!(h_widen_name, m)?)?;
        m.add_function(wrap_pyfunction!(h_ifield_kind, m)?)?;
        m.add_function(wrap_pyfunction!(h_word_ref_entry, m)?)?;
        m.add_function(wrap_pyfunction!(h_real_const, m)?)?;
        m.add_function(wrap_pyfunction!(h_real_reg_leaf, m)?)?;
        m.add_function(wrap_pyfunction!(h_record_field_at, m)?)?;
        m.add_function(wrap_pyfunction!(h_frame_array_element, m)?)?;
        m.add_function(wrap_pyfunction!(h_call_args_text, m)?)?;
        m.add_function(wrap_pyfunction!(h_record_field_ref, m)?)?;
        m.add_function(wrap_pyfunction!(h_word_table_text, m)?)?;
        m.add_function(wrap_pyfunction!(h_ptr_table_field, m)?)?;
        m.add_function(wrap_pyfunction!(h_table_source_text, m)?)?;
        m.add_function(wrap_pyfunction!(h_trunccall_at, m)?)?;
        m.add_function(wrap_pyfunction!(h_ifield_counter_text, m)?)?;
        m.add_function(wrap_pyfunction!(h_indexed_field_text, m)?)?;
        m.add_function(wrap_pyfunction!(h_real_second, m)?)?;
        m.add_function(wrap_pyfunction!(h_word_ref_text, m)?)?;
        m.add_function(wrap_pyfunction!(h_ptr_table_text, m)?)?;
        m.add_function(wrap_pyfunction!(h_table_field_text, m)?)?;
        m.add_function(wrap_pyfunction!(h_word_signed_text, m)?)?;
        m.add_function(wrap_pyfunction!(h_call_fed_leaf, m)?)?;
        m.add_function(wrap_pyfunction!(h_int_leaf_load, m)?)?;
        m.add_function(wrap_pyfunction!(h_long_leaf, m)?)?;
        m.add_function(wrap_pyfunction!(h_real_int_leaf, m)?)?;
        m.add_function(wrap_pyfunction!(h_real_parses, m)?)?;
        m.add_function(wrap_pyfunction!(h_real_cmp_at, m)?)?;
        m.add_function(wrap_pyfunction!(h_pool_statement_lines, m)?)?;
        m.add_function(wrap_pyfunction!(h_run_pool_lines, m)?)?;
        m.add_function(wrap_pyfunction!(h_realtruncx_text, m)?)?;
        m.add_function(wrap_pyfunction!(h_computed_text, m)?)?;
        m.add_function(wrap_pyfunction!(h_render_write, m)?)?;
        Ok(())
    }
}
