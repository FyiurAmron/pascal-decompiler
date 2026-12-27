//! Rust twins of the M1 string/arm matcher family (see docs/rust-porting-todo.md).
//!
//! Each twin mirrors one pure `tpdecomp.disasm` matcher exactly over
//! a `SpanView` (+ `ProbeCtx` where the original takes context
//! maps). Internal calls stay in Rust; only routed entry points go
//! through `_accel` probes. Ported bottom-up in dependency layers;
//! this file grows one layer per batch.

use crate::span::{has_pfx, MInsn, ProbeCtx, Val, at, i_le, slice2, slice3, slice4, slice5, slice6, slice_span, u_le};
use crate::x86_ids::{X86_INS_ADD, X86_INS_CALL, X86_INS_JE, X86_INS_JNE, X86_INS_LCALL, X86_INS_LDS, X86_INS_LEA, X86_INS_LES, X86_INS_MOV, X86_INS_PUSH};

// ---- L0 leaves ----

/// Twin of `disasm._adv_chain`.
pub fn adv_chain(v: &[MInsn], mut pos: i64, bytelen: i64) -> Option<i64> {
    let mut total: i64 = 0;
    while pos < v.len() as i64 && total < bytelen {
        total += at(v, pos).raw.len() as i64;
        pos += 1;
    }
    if total == bytelen {
        Some(pos)
    } else {
        None
    }
}

/// Twin of `disasm._ifield_adjust`.
pub fn ifield_adjust(v: &[MInsn], pos: i64, total: i64) -> (i64, i64) {
    if pos < total && !at(v, pos).reloc {
        let raw = &at(v, pos).raw;
        if raw.first() == Some(&0x2d) && raw.len() == 3 {
            return (-u_le(&raw[1..3]), pos + 1);
        }
        if raw.first() == Some(&0x05) && raw.len() == 3 {
            return (u_le(&raw[1..3]), pos + 1);
        }
    }
    (0, pos)
}

/// Twin of `disasm._ifield_consumer`.
pub fn ifield_consumer(
    v: &[MInsn],
    pos: i64,
    total: i64,
) -> Option<(i64, i64, i64)> {
    if pos >= total {
        return None;
    }
    let load = at(v, pos);
    if load.reloc || load.id != X86_INS_MOV {
        return None;
    }
    if (load.raw.starts_with(b"\x8b\x85") || load.raw.starts_with(b"\x8b\x45"))
        && (load.raw.len() == 3 || load.raw.len() == 4)
    {
        return Some((u_le(&load.raw[2..]), 2, pos + 1));
    }
    if (load.raw.starts_with(b"\x8a\x85") || load.raw.starts_with(b"\x8a\x45"))
        && (load.raw.len() == 3 || load.raw.len() == 4)
    {
        return Some((u_le(&load.raw[2..]), 1, pos + 1));
    }
    None
}

/// Twin of `disasm._ifield_outer_mul`.
pub fn ifield_outer_mul(
    v: &[MInsn],
    pos: i64,
    total: i64,
) -> Option<(i64, i64, i64)> {
    if pos + 3 > total {
        return None;
    }
    let [mov_ax, mul, mov_di] = slice3(v, pos);
    if mov_ax.reloc
        || mov_ax.raw.first() != Some(&0xb8)
        || mov_ax.raw.len() != 3
    {
        return None;
    }
    if mul.reloc || mov_di.reloc || mov_di.raw.as_slice() != b"\x8b\xf8" {
        return None;
    }
    if !(mul.raw.starts_with(b"\xf7\xa5") || mul.raw.starts_with(b"\xf7\x65"))
        || (mul.raw.len() != 3 && mul.raw.len() != 4)
    {
        return None;
    }
    let factor = u_le(&mov_ax.raw[1..3]);
    if factor == 0 {
        return None;
    }
    let disp = u_le(&mul.raw[2..]);
    Some((factor, disp, pos + 3))
}

/// Twin of `disasm._index_di_load` (single insn; internal use plus
/// a positional probe for differential tests).
pub fn index_di_load(m: &MInsn) -> Option<(&'static str, i64)> {
    if m.reloc || m.id != X86_INS_MOV {
        return None;
    }
    if m.raw.starts_with(b"\x8b\x3e") && m.raw.len() == 4 {
        return Some(("global", u_le(&m.raw[2..4])));
    }
    if m.raw.starts_with(b"\x8b\xbe") && m.raw.len() == 4 {
        let disp = i_le(&m.raw[2..4]);
        if disp < 0 {
            return Some(("local", -disp));
        }
        if disp > 0 {
            return Some(("param", disp));
        }
    }
    if m.raw.starts_with(b"\x8b\x7e") && m.raw.len() == 3 {
        let disp = i_le(&m.raw[2..3]);
        if disp < 0 {
            return Some(("local", -disp));
        }
        if disp > 0 {
            return Some(("param", disp));
        }
    }
    None
}

/// Twin of `disasm._ifield_shifts`.
pub fn ifield_shifts(
    v: &[MInsn],
    pos: i64,
    total: i64,
) -> Option<(i64, i64)> {
    if pos + 3 <= total {
        let [mov_si, shl, add] = slice3(v, pos);
        if !mov_si.reloc
            && mov_si.raw.as_slice() == b"\x8b\xf7"
            && !shl.reloc
            && shl.raw.as_slice() == b"\xd1\xe7"
            && !add.reloc
            && (add.raw.as_slice() == b"\x01\xf7"
                || add.raw.as_slice() == b"\x03\xf7")
        {
            return Some((3, pos + 3));
        }
    }
    let mut factor: i64 = 1;
    let mut end = pos;
    while end < total {
        let shl = at(v, end);
        if shl.reloc || shl.raw.as_slice() != b"\xd1\xe7" {
            break;
        }
        factor = factor.checked_mul(2)?;
        end += 1;
    }
    if factor == 1 {
        return None;
    }
    Some((factor, end))
}

/// Twin of `disasm._word_push_cell`.
pub fn word_push_cell(
    v: &[MInsn],
    index: i64,
) -> Option<(&'static str, i64, &'static str)> {
    if index >= v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    if first.id != X86_INS_MOV || first.reloc {
        return None;
    }
    for (prefix, size, kind) in [
        (b"\x8a\x46".as_slice(), 3, "byte"),
        (b"\x8a\x86".as_slice(), 4, "byte"),
        (b"\x8b\x46".as_slice(), 3, "word"),
        (b"\x8b\x86".as_slice(), 4, "word"),
    ] {
        if first.raw.starts_with(prefix) && first.raw.len() == size {
            let disp = i_le(&first.raw[2..]);
            if disp < 0 {
                return Some(("local", -disp, kind));
            }
            return None;
        }
    }
    if first.raw.first() == Some(&0xa0) && first.raw.len() == 3 {
        return Some(("global", u_le(&first.raw[1..3]), "byte"));
    }
    if first.raw.first() == Some(&0xa1) && first.raw.len() == 3 {
        return Some(("global", u_le(&first.raw[1..3]), "word"));
    }
    None
}

/// Twin of `disasm.lea_str_arm`.
pub fn lea_str_arm(v: &[MInsn], index: i64) -> Option<(i64, i64)> {
    if index + 3 > v.len() as i64 {
        return None;
    }
    let [lea, push_ss, push_di] = slice3(v, index);
    if lea.id != X86_INS_LEA
        || lea.reloc
        || (lea.raw.len() != 3 && lea.raw.len() != 4)
        || lea.raw.first() != Some(&0x8d)
    {
        return None;
    }
    let modrm = lea.raw[1];
    if modrm & 0xc7 != 0x46 && modrm & 0xc7 != 0x86 {
        return None;
    }
    if (modrm >> 3) & 7 != 7 {
        return None;
    }
    let depth = i_le(&lea.raw[2..]);
    if depth >= 0 {
        return None;
    }
    if push_ss.raw.as_slice() != b"\x16"
        || push_ss.reloc
        || push_di.raw.as_slice() != b"\x57"
        || push_di.reloc
    {
        return None;
    }
    let bytelen =
        lea.raw.len() as i64 + push_ss.raw.len() as i64 + push_di.raw.len() as i64;
    Some((-depth, bytelen))
}

/// Twin of `disasm.text_file_arm`.
pub fn text_file_arm(v: &[MInsn], index: i64) -> Option<(i64, i64)> {
    if index < v.len() as i64
        && !matches!(at(v, index).raw.first(), Some(0xbf) | Some(0x8d))
    {
        return None;
    }
    if index + 3 > v.len() as i64 {
        return None;
    }
    let [first, push_seg, push_di] = slice3(v, index);
    if first.reloc
        || push_seg.reloc
        || push_di.reloc
        || push_di.id != X86_INS_PUSH
        || push_di.raw.as_slice() != b"\x57"
    {
        return None;
    }
    if first.id == X86_INS_MOV
        && first.raw.first() == Some(&0xbf)
        && first.raw.len() == 3
        && push_seg.raw.as_slice() == b"\x1e"
    {
        return Some((u_le(&first.raw[1..3]), 3));
    }
    if first.id == X86_INS_LEA
        && (first.raw.starts_with(b"\x8d\xbe")
            || first.raw.starts_with(b"\x8d\x7e"))
        && (first.raw.len() == 4 || first.raw.len() == 3)
        && push_seg.raw.as_slice() == b"\x16"
    {
        let disp = i_le(&first.raw[2..]);
        if disp < 0 {
            return Some((disp, 3));
        }
    }
    None
}

/// Twin of `disasm._word_push_adjust` (never misses).
pub fn word_push_adjust(v: &[MInsn], mut pos: i64) -> (i64, i64, i64) {
    let mut imm: i64 = 0;
    let mut steps: i64 = 0;
    if pos < v.len() as i64 {
        let nxt = at(v, pos);
        if !nxt.reloc && nxt.raw.first() == Some(&0x05) && nxt.raw.len() == 3 {
            imm = u_le(&nxt.raw[1..3]);
            pos += 1;
        } else if !nxt.reloc
            && nxt.raw.first() == Some(&0x2d)
            && nxt.raw.len() == 3
        {
            imm = -u_le(&nxt.raw[1..3]);
            pos += 1;
        }
    }
    while pos < v.len() as i64 {
        let nxt = at(v, pos);
        if nxt.reloc {
            break;
        }
        if nxt.raw.as_slice() == b"\x48" {
            steps -= 1;
            pos += 1;
        } else if nxt.raw.as_slice() == b"\x40" {
            steps += 1;
            pos += 1;
        } else {
            break;
        }
    }
    (imm, steps, pos)
}

/// Twin of `disasm._index_counter_load` (single insn; internal use
/// plus a positional probe for differential tests).
pub fn index_counter_load(m: &MInsn) -> Option<(&'static str, i64, i64)> {
    if m.reloc || m.id != X86_INS_MOV {
        return None;
    }
    if m.raw.first() == Some(&0xa1) && m.raw.len() == 3 {
        return Some(("global", u_le(&m.raw[1..3]), 2));
    }
    if m.raw.first() == Some(&0xa0) && m.raw.len() == 3 {
        return Some(("global", u_le(&m.raw[1..3]), 1));
    }
    if m.raw.starts_with(b"\x8b\x86") && m.raw.len() == 4 {
        let disp = i_le(&m.raw[2..4]);
        if disp < 0 {
            return Some(("local", -disp, 2));
        }
        if disp > 0 {
            return Some(("param", disp, 2));
        }
    }
    if m.raw.starts_with(b"\x8b\x46") && m.raw.len() == 3 {
        let disp = i_le(&m.raw[2..3]);
        if disp < 0 {
            return Some(("local", -disp, 2));
        }
        if disp > 0 {
            return Some(("param", disp, 2));
        }
    }
    if m.raw.starts_with(b"\x8a\x86") && m.raw.len() == 4 {
        let disp = i_le(&m.raw[2..4]);
        if disp < 0 {
            return Some(("local", -disp, 1));
        }
        if disp > 0 {
            return Some(("param", disp, 1));
        }
    }
    if m.raw.starts_with(b"\x8a\x46") && m.raw.len() == 3 {
        let disp = i_le(&m.raw[2..3]);
        if disp < 0 {
            return Some(("local", -disp, 1));
        }
        if disp > 0 {
            return Some(("param", disp, 1));
        }
    }
    None
}

#[cfg(feature = "python")]
fn val3(a: Val, b: Val, c: Val) -> Val {
    Val::Tuple(vec![a, b, c])
}

#[cfg(feature = "python")]
fn val2(a: Val, b: Val) -> Val {
    Val::Tuple(vec![a, b])
}

// ---- L0 big leaves (B2) ----

/// Twin of `disasm._indexed_length_arg`.
pub fn indexed_length_arg(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, i64, (&'static str, i64), i64, i64)> {
    let mut pos = index;
    let mut counter: Option<(&'static str, i64)> = None;
    let mut is_byte_load = false;
    if pos < v.len() as i64 {
        let load = at(v, pos);
        if load.id == X86_INS_MOV && !load.reloc {
            if load.raw.starts_with(b"\x8a\x46") && load.raw.len() == 3 {
                let disp = i_le(&load.raw[2..3]);
                if disp < 0 {
                    counter = Some(("local", -disp));
                }
            } else if load.raw.starts_with(b"\x8a\x86") && load.raw.len() == 4
            {
                let disp = i_le(&load.raw[2..4]);
                if disp < 0 {
                    counter = Some(("local", -disp));
                }
            } else if load.raw.starts_with(b"\x8b\x46") && load.raw.len() == 3
            {
                let disp = i_le(&load.raw[2..3]);
                if disp < 0 {
                    counter = Some(("local", -disp));
                }
            } else if load.raw.starts_with(b"\x8b\x86") && load.raw.len() == 4
            {
                let disp = i_le(&load.raw[2..4]);
                if disp < 0 {
                    counter = Some(("local", -disp));
                }
            }
            if counter.is_some() {
                is_byte_load = load.raw[0] == 0x8a;
            }
        }
    }
    if counter.is_none() {
        return None;
    }
    let counter = counter.unwrap();
    pos += 1;
    if is_byte_load {
        if pos >= v.len() as i64 {
            return None;
        }
        let widen = at(v, pos);
        if widen.reloc || widen.raw.as_slice() != b"\x30\xe4" {
            return None;
        }
        pos += 1;
    }
    if pos + 3 > v.len() as i64 {
        return None;
    }
    let [stride_at, mul, mov_di] = slice3(v, pos);
    if stride_at.reloc
        || stride_at.raw.len() != 3
        || (stride_at.raw.first() != Some(&0xba)
            && stride_at.raw.first() != Some(&0xb9))
    {
        return None;
    }
    let use_ax = stride_at.raw[0] == 0xba;
    if mul.reloc
        || mul.raw.as_slice() != (if use_ax { b"\xf7\xe2" } else { b"\xf7\xe1" })
    {
        return None;
    }
    if mov_di.reloc || mov_di.raw.as_slice() != b"\x8b\xf8" {
        return None;
    }
    let stride = u_le(&stride_at.raw[1..3]);
    if stride < 3 {
        return None;
    }
    pos += 3;
    if pos + 3 > v.len() as i64 {
        return None;
    }
    let [eload, widen, push] = slice3(v, pos);
    if eload.reloc
        || eload.id != X86_INS_MOV
        || eload.raw.first() != Some(&0x8a)
        || eload.raw.len() != 4
        || eload.raw[1] != 0x83
    {
        return None;
    }
    let folded = -i_le(&eload.raw[2..4]);
    if folded <= 0 {
        return None;
    }
    if widen.reloc
        || widen.raw.as_slice() != b"\x30\xe4"
        || push.reloc
        || push.raw.as_slice() != b"\x50"
    {
        return None;
    }
    let length: i64 =
        slice_span(v, index, pos + 3).iter().map(|m| m.raw.len() as i64).sum();
    Some((folded, stride, counter, length, pos + 3 - index))
}

/// Twin of `disasm.frame_array_arm`.
pub fn frame_array_arm(
    v: &[MInsn],
    index: i64,
) -> Option<(i64, i64, (&'static str, i64), i64)> {
    if index >= v.len() as i64 {
        return None;
    }
    let load = at(v, index);
    if load.reloc || load.id != X86_INS_MOV {
        return None;
    }
    let raw = &load.raw;
    let mut byte = false;
    let mut counter: Option<(&'static str, i64)> = None;
    if raw.starts_with(b"\x8a\x46") && raw.len() == 3 {
        let disp = i_le(&raw[2..3]);
        if disp < 0 {
            counter = Some(("local", -disp));
            byte = true;
        }
    } else if raw.starts_with(b"\x8a\x86") && raw.len() == 4 {
        let disp = i_le(&raw[2..4]);
        if disp < 0 {
            counter = Some(("local", -disp));
            byte = true;
        }
    } else if raw.first() == Some(&0xa0) && raw.len() == 3 {
        counter = Some(("global", u_le(&raw[1..3])));
        byte = true;
    } else if raw.starts_with(b"\x8b\x46") && raw.len() == 3 {
        let disp = i_le(&raw[2..3]);
        if disp < 0 {
            counter = Some(("local", -disp));
        }
    } else if raw.starts_with(b"\x8b\x86") && raw.len() == 4 {
        let disp = i_le(&raw[2..4]);
        if disp < 0 {
            counter = Some(("local", -disp));
        }
    } else if raw.first() == Some(&0xa1) && raw.len() == 3 {
        counter = Some(("global", u_le(&raw[1..3])));
    }
    let counter = counter?;
    let mut pos = index + 1;
    if byte {
        if pos >= v.len() as i64 {
            return None;
        }
        let widen = at(v, pos);
        if widen.reloc || widen.raw.as_slice() != b"\x30\xe4" {
            return None;
        }
        pos += 1;
    }
    if pos + 4 > v.len() as i64 {
        return None;
    }
    let [stride_at, mul, mov_di, lea] = slice4(v, pos);
    if stride_at.reloc
        || stride_at.raw.len() != 3
        || (stride_at.raw.first() != Some(&0xba)
            && stride_at.raw.first() != Some(&0xb9))
    {
        return None;
    }
    let use_ax = stride_at.raw[0] == 0xba;
    if mul.reloc
        || mul.raw.as_slice() != (if use_ax { b"\xf7\xe2" } else { b"\xf7\xe1" })
    {
        return None;
    }
    if mov_di.reloc || mov_di.raw.as_slice() != b"\x8b\xf8" {
        return None;
    }
    if lea.reloc
        || lea.id != X86_INS_LEA
        || lea.raw.len() != 4
        || lea.raw.first() != Some(&0x8d)
        || lea.raw[1] != 0xbb
    {
        return None;
    }
    let folded = -i_le(&lea.raw[2..4]);
    if folded <= 0 {
        return None;
    }
    let stride = u_le(&stride_at.raw[1..3]);
    if stride < 3 {
        return None;
    }
    Some((folded, stride, counter, pos + 4 - index))
}

/// Twin of `disasm.str_char_operand`.
pub fn str_char_operand(
    v: &[MInsn],
    index: i64,
) -> Option<((&'static str, i64, i64), i64)> {
    if index >= v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    if first.reloc || first.id != X86_INS_MOV {
        return None;
    }
    if first.raw.first() == Some(&0x8b)
        && (first.raw.len() == 3 || first.raw.len() == 4)
        && ((first.raw[1] & 0xc7) == 0x46 || (first.raw[1] & 0xc7) == 0x86)
        && index + 1 < v.len() as i64
    {
        let idepth = i_le(&first.raw[2..]);
        if idepth < 0 {
            let second = at(v, index + 1);
            if !second.reloc
                && second.raw.first() == Some(&0x8a)
                && second.raw.len() == 4
                && second.raw[1] == 0x83
            {
                let base = i_le(&second.raw[2..]);
                if base < 0 {
                    let operand = ("indexed", -base, -idepth);
                    let mut pos = index + 2;
                    if pos < v.len() as i64
                        && !at(v, pos).reloc
                        && at(v, pos).raw.as_slice() == b"\x30\xe4"
                    {
                        pos += 1;
                    }
                    if pos < v.len() as i64
                        && !at(v, pos).reloc
                        && at(v, pos).raw.as_slice() == b"\x50"
                    {
                        return Some((operand, pos + 1 - index));
                    }
                }
            }
        }
        return None;
    }
    let (operand, mut pos);
    if first.raw.first() == Some(&0x8a)
        && (first.raw.len() == 3 || first.raw.len() == 4)
    {
        let modrm = first.raw[1];
        if (modrm & 0xc7) == 0x46 || (modrm & 0xc7) == 0x86 {
            let disp = i_le(&first.raw[2..]);
            if disp >= 0 {
                return None;
            }
            if index + 3 < v.len() as i64 {
                let [widen, to_di, elem] = slice3(v, index + 1);
                if !widen.reloc
                    && widen.raw.as_slice() == b"\x30\xe4"
                    && !to_di.reloc
                    && to_di.raw.as_slice() == b"\x8b\xf8"
                    && !elem.reloc
                    && elem.raw.len() == 4
                    && elem.raw.starts_with(b"\x8a\x83")
                {
                    let base = i_le(&elem.raw[2..]);
                    if base < 0
                        && index + 4 < v.len() as i64
                        && !at(v, index + 4).reloc
                        && at(v, index + 4).raw.as_slice() == b"\x50"
                    {
                        return Some((("indexed", -base, -disp), 5));
                    }
                }
            }
            operand = ("local", -disp, 0);
            pos = index + 1;
        } else {
            return None;
        }
    } else if first.raw.first() == Some(&0xa0) && first.raw.len() == 3 {
        operand = ("global", u_le(&first.raw[1..3]), 0);
        pos = index + 1;
    } else {
        return None;
    }
    if pos < v.len() as i64
        && !at(v, pos).reloc
        && at(v, pos).raw.as_slice() == b"\x30\xe4"
    {
        pos += 1;
    }
    if pos >= v.len() as i64
        || at(v, pos).reloc
        || at(v, pos).raw.as_slice() != b"\x50"
    {
        return None;
    }
    Some((operand, pos + 1 - index))
}

/// Twin of `disasm.ptr_table_arm`.
pub fn ptr_table_arm(
    v: &[MInsn],
    index: i64,
) -> Option<((&'static str, i64, i64, i64, i64), i64)> {
    let mut pos = index;
    let total = v.len() as i64;
    if pos >= total {
        return None;
    }
    let load = at(v, pos);
    let mut space: Option<&'static str> = None;
    let mut ident: i64 = 0;
    let mut size: i64 = 2;
    if load.id == X86_INS_MOV && !load.reloc {
        if load.raw.starts_with(b"\x8b\x86") && load.raw.len() == 4 {
            let disp = i_le(&load.raw[2..4]);
            if disp < 0 {
                space = Some("local");
                ident = -disp;
            }
        } else if load.raw.starts_with(b"\x8b\x46") && load.raw.len() == 3 {
            let disp = i_le(&load.raw[2..3]);
            if disp < 0 {
                space = Some("local");
                ident = -disp;
            }
        } else if load.raw.first() == Some(&0xa1) && load.raw.len() == 3 {
            space = Some("global");
            ident = u_le(&load.raw[1..3]);
        } else if load.raw.starts_with(b"\x8a\x86") && load.raw.len() == 4 {
            let disp = i_le(&load.raw[2..4]);
            if disp < 0 {
                space = Some("local");
                ident = -disp;
                size = 1;
            }
        } else if load.raw.starts_with(b"\x8a\x46") && load.raw.len() == 3 {
            let disp = i_le(&load.raw[2..3]);
            if disp < 0 {
                space = Some("local");
                ident = -disp;
                size = 1;
            }
        } else if load.raw.first() == Some(&0xa0) && load.raw.len() == 3 {
            space = Some("global");
            ident = u_le(&load.raw[1..3]);
            size = 1;
        } else if load.raw.starts_with(b"\x8b\x3e") && load.raw.len() == 4 {
            space = Some("global");
            ident = u_le(&load.raw[2..4]);
        } else if load.raw.starts_with(b"\x8b\xbe") && load.raw.len() == 4 {
            let disp = i_le(&load.raw[2..4]);
            if disp < 0 {
                space = Some("local");
                ident = -disp;
            }
        } else if load.raw.starts_with(b"\x8b\x7e") && load.raw.len() == 3 {
            let disp = i_le(&load.raw[2..3]);
            if disp < 0 {
                space = Some("local");
                ident = -disp;
            }
        }
    }
    let space = space?;
    pos += 1;
    if size == 1 {
        if pos + 2 > total {
            return None;
        }
        let [xor, mov_di] = slice2(v, pos);
        if xor.raw.as_slice() != b"\x30\xe4"
            || xor.reloc
            || mov_di.raw.as_slice() != b"\x8b\xf8"
            || mov_di.reloc
        {
            return None;
        }
        pos += 2;
    }
    let mut factor: i64 = 1;
    if pos + 2 < total {
        let [mov_si, shl, add] = slice3(v, pos);
        if !mov_si.reloc
            && mov_si.raw.as_slice() == b"\x8b\xf7"
            && !shl.reloc
            && shl.raw.as_slice() == b"\xd1\xe7"
            && !add.reloc
            && (add.raw.as_slice() == b"\x01\xf7"
                || add.raw.as_slice() == b"\x03\xf7")
        {
            factor = 3;
            pos += 3;
        }
    }
    while factor != 3 && pos < total {
        let shl = at(v, pos);
        if shl.reloc || shl.raw.as_slice() != b"\xd1\xe7" {
            break;
        }
        factor = factor.checked_mul(2)?;
        pos += 1;
    }
    if factor <= 1 {
        return None;
    }
    if pos >= total {
        return None;
    }
    let les = at(v, pos);
    let mut base: Option<i64> = None;
    if !les.reloc && les.id == X86_INS_LES {
        if les.raw.starts_with(b"\xc4\xbd") && les.raw.len() == 4 {
            base = Some(u_le(&les.raw[2..4]));
        } else if les.raw.starts_with(b"\xc4\x7d") && les.raw.len() == 3 {
            base = Some(les.raw[2] as i64);
        }
    }
    let base = base?;
    if factor != 4 {
        return None;
    }
    Some(((space, ident, 0, factor, base), pos + 1 - index))
}

/// Twin of `disasm.str_table_arm`.
pub fn str_table_arm(
    v: &[MInsn],
    index: i64,
) -> Option<((&'static str, i64, i64, i64, i64), i64)> {
    let mut pos = index;
    let total = v.len() as i64;
    if pos >= total {
        return None;
    }
    let load = at(v, pos);
    let mut space: Option<&'static str> = None;
    let mut ident: i64 = 0;
    let mut size: i64 = 2;
    if load.id == X86_INS_MOV && !load.reloc {
        if load.raw.starts_with(b"\x8b\x86") && load.raw.len() == 4 {
            let disp = i_le(&load.raw[2..4]);
            if disp < 0 {
                space = Some("local");
                ident = -disp;
            }
        } else if load.raw.starts_with(b"\x8b\x46") && load.raw.len() == 3 {
            let disp = i_le(&load.raw[2..3]);
            if disp < 0 {
                space = Some("local");
                ident = -disp;
            }
        } else if load.raw.first() == Some(&0xa1) && load.raw.len() == 3 {
            space = Some("global");
            ident = u_le(&load.raw[1..3]);
        } else if load.raw.starts_with(b"\x8a\x86") && load.raw.len() == 4 {
            let disp = i_le(&load.raw[2..4]);
            if disp < 0 {
                space = Some("local");
                ident = -disp;
                size = 1;
            }
        } else if load.raw.starts_with(b"\x8a\x46") && load.raw.len() == 3 {
            let disp = i_le(&load.raw[2..3]);
            if disp < 0 {
                space = Some("local");
                ident = -disp;
                size = 1;
            }
        } else if load.raw.first() == Some(&0xa0) && load.raw.len() == 3 {
            space = Some("global");
            ident = u_le(&load.raw[1..3]);
            size = 1;
        } else if load.raw.starts_with(b"\x8b\x3e") && load.raw.len() == 4 {
            space = Some("global");
            ident = u_le(&load.raw[2..4]);
        } else if load.raw.starts_with(b"\x8b\xbe") && load.raw.len() == 4 {
            let disp = i_le(&load.raw[2..4]);
            if disp < 0 {
                space = Some("local");
                ident = -disp;
            }
        } else if load.raw.starts_with(b"\x8b\x7e") && load.raw.len() == 3 {
            let disp = i_le(&load.raw[2..3]);
            if disp < 0 {
                space = Some("local");
                ident = -disp;
            }
        }
    }
    if space.is_some() && size == 2 && pos + 3 <= total {
        let second = at(v, pos + 1);
        let mut factor: i64 = 0;
        let mut addpos: i64 = 0;
        if second.raw.as_slice() == b"\xd1\xe7" && !second.reloc {
            factor = 2;
            addpos = pos + 2;
        } else if second.raw.as_slice() == b"\x8b\xf7"
            && !second.reloc
            && pos + 4 <= total
            && at(v, pos + 2).raw.as_slice() == b"\xd1\xe7"
            && !at(v, pos + 2).reloc
            && (at(v, pos + 3).raw.as_slice() == b"\x01\xf7"
                || at(v, pos + 3).raw.as_slice() == b"\x03\xf7")
            && !at(v, pos + 3).reloc
        {
            factor = 3;
            addpos = pos + 4;
        }
        if factor != 0 {
            if addpos + 3 > total {
                return None;
            }
            let add = at(v, addpos);
            let [push_ds, push_di] = slice2(v, addpos + 1);
            if !add.raw.starts_with(b"\x81\xc7")
                || add.raw.len() != 4
                || add.reloc
                || push_ds.raw.as_slice() != b"\x1e"
                || push_ds.reloc
                || push_di.raw.as_slice() != b"\x57"
                || push_di.reloc
            {
                return None;
            }
            let base = u_le(&add.raw[2..4]);
            let space = space.unwrap();
            return Some(((space, ident, 0, factor, base), addpos + 3 - index));
        }
    }
    if space.is_some() && size == 1 && pos + 4 <= total {
        let [xor, mov_di] = slice2(v, pos + 1);
        if xor.raw.as_slice() == b"\x30\xe4"
            && !xor.reloc
            && mov_di.raw.as_slice() == b"\x8b\xf8"
            && !mov_di.reloc
        {
            let mut factor: i64 = 1;
            let mut addpos = pos + 3;
            while addpos < total {
                let shl = at(v, addpos);
                if shl.reloc || shl.raw.as_slice() != b"\xd1\xe7" {
                    break;
                }
                factor = factor.checked_mul(2)?;
                addpos += 1;
            }
            if factor > 1 && addpos + 3 <= total {
                let add = at(v, addpos);
                let [push_ds, push_di] = slice2(v, addpos + 1);
                if add.raw.starts_with(b"\x81\xc7")
                    && add.raw.len() == 4
                    && !add.reloc
                    && push_ds.raw.as_slice() == b"\x1e"
                    && !push_ds.reloc
                    && push_di.raw.as_slice() == b"\x57"
                    && !push_di.reloc
                {
                    let base = u_le(&add.raw[2..4]);
                    let space = space.unwrap();
                    return Some((
                        (space, ident, 0, factor, base),
                        addpos + 3 - index,
                    ));
                }
            }
        }
    }
    if space.is_none()
        && load.raw.first() == Some(&0xb8)
        && load.raw.len() == 3
        && !load.reloc
        && pos + 6 <= total
    {
        let factor = u_le(&load.raw[1..3]);
        let mul = at(v, pos + 1);
        let mov_di = at(v, pos + 2);
        let add = at(v, pos + 3);
        let mut ispace: Option<&'static str> = None;
        let mut iident: i64 = 0;
        if mul.raw.starts_with(b"\xf7\xa6")
            && mul.raw.len() == 4
            && !mul.reloc
        {
            let disp = i_le(&mul.raw[2..4]);
            if disp < 0 {
                ispace = Some("local");
                iident = -disp;
            }
        } else if mul.raw.starts_with(b"\xf7\x26")
            && mul.raw.len() == 4
            && !mul.reloc
        {
            ispace = Some("global");
            iident = u_le(&mul.raw[2..4]);
        }
        if ispace.is_none()
            || factor == 0
            || mov_di.raw.as_slice() != b"\x8b\xf8"
            || mov_di.reloc
            || !add.raw.starts_with(b"\x81\xc7")
            || add.raw.len() != 4
            || add.reloc
        {
            return None;
        }
        let base = u_le(&add.raw[2..4]);
        let [push_ds, push_di] = slice2(v, pos + 4);
        if push_ds.raw.as_slice() != b"\x1e"
            || push_ds.reloc
            || push_di.raw.as_slice() != b"\x57"
            || push_di.reloc
        {
            return None;
        }
        let ispace = ispace.unwrap();
        return Some(((ispace, iident, 0, factor, base), pos + 6 - index));
    }
    let space = space?;
    pos += 1;
    if size == 1 {
        if pos >= total
            || at(v, pos).raw.as_slice() != b"\x30\xe4"
            || at(v, pos).reloc
        {
            return None;
        }
        pos += 1;
    }
    let mut adjust: i64 = 0;
    if pos < total
        && at(v, pos).raw.first() == Some(&0x2d)
        && at(v, pos).raw.len() == 3
        && !at(v, pos).reloc
    {
        adjust = -u_le(&at(v, pos).raw[1..3]);
        pos += 1;
    } else if pos < total
        && at(v, pos).raw.first() == Some(&0x05)
        && at(v, pos).raw.len() == 3
        && !at(v, pos).reloc
    {
        adjust = u_le(&at(v, pos).raw[1..3]);
        pos += 1;
    }
    if pos + 4 > total {
        return None;
    }
    let [mov_dx, mul, mov_di, add] = slice4(v, pos);
    if mov_dx.raw.first() != Some(&0xba)
        || mov_dx.raw.len() != 3
        || mov_dx.reloc
        || mul.raw.as_slice() != b"\xf7\xe2"
        || mul.reloc
        || mov_di.raw.as_slice() != b"\x8b\xf8"
        || mov_di.reloc
        || !add.raw.starts_with(b"\x81\xc7")
        || add.raw.len() != 4
        || add.reloc
    {
        return None;
    }
    let factor = u_le(&mov_dx.raw[1..3]);
    let base = u_le(&add.raw[2..4]);
    pos += 4;
    if pos + 2 > total {
        return None;
    }
    let [push_ds, push_di] = slice2(v, pos);
    if push_ds.raw.as_slice() != b"\x1e"
        || push_ds.reloc
        || push_di.raw.as_slice() != b"\x57"
        || push_di.reloc
    {
        return None;
    }
    Some(((space, ident, adjust, factor, base), pos + 2 - index))
}

// ---- L1 (B3) ----

/// Twin of `disasm._ifield_chain`.
pub fn ifield_chain(
    v: &[MInsn],
    index: i64,
    total: i64,
) -> Option<((&'static str, &'static str, i64, i64), i64, i64)> {
    let first = at(v, index);
    let di_load = index_di_load(first);
    if di_load.is_some() && index + 1 < total {
        let (space, ident) = di_load.unwrap();
        let got = ifield_shifts(v, index + 1, total);
        if let Some((factor, end)) = got {
            return Some((("counter", space, ident, 0), factor, end));
        }
        return None;
    }
    let load = index_counter_load(first)?;
    let (space, ident, size) = load;
    let mut pos = index + 1;
    if size == 1 {
        if pos >= total
            || at(v, pos).raw.as_slice() != b"\x30\xe4"
            || at(v, pos).reloc
        {
            return None;
        }
        pos += 1;
    }
    let (adjust, apos) = ifield_adjust(v, pos, total);
    pos = apos;
    if pos + 3 <= total {
        let [mov_dx, mul, mov_di] = slice3(v, pos);
        if mov_dx.raw.first() == Some(&0xba)
            && mov_dx.raw.len() == 3
            && !mov_dx.reloc
            && mul.raw.as_slice() == b"\xf7\xe2"
            && !mul.reloc
            && mov_di.raw.as_slice() == b"\x8b\xf8"
            && !mov_di.reloc
        {
            let factor = u_le(&mov_dx.raw[1..3]);
            if factor != 0 {
                return Some((
                    ("counter", space, ident, adjust),
                    factor,
                    pos + 3,
                ));
            }
        }
    }
    if pos >= total
        || at(v, pos).raw.as_slice() != b"\x8b\xf8"
        || at(v, pos).reloc
    {
        return None;
    }
    let got = ifield_shifts(v, pos + 1, total)?;
    let (factor, end) = got;
    Some((("counter", space, ident, adjust), factor, end))
}

/// Twin of `disasm._word_push_diff`.
pub fn word_push_diff(
    v: &[MInsn],
    pos: i64,
) -> Option<((&'static str, i64, &'static str, i64, i64), i64)> {
    let (mspace, mident, mkind) = word_push_cell(v, pos)?;
    let mut pos = pos + 1;
    if mkind == "byte" {
        if pos >= v.len() as i64
            || at(v, pos).raw.as_slice() != b"\x30\xe4"
            || at(v, pos).reloc
        {
            return None;
        }
        pos += 1;
    }
    let (mimm, msteps, endpos) = word_push_adjust(v, pos);
    Some(((mspace, mident, mkind, mimm, msteps), endpos))
}

/// Twin of `disasm.ptr_table_field_arm`.
pub fn ptr_table_field_arm(
    v: &[MInsn],
    index: i64,
) -> Option<((&'static str, i64, i64, i64, i64), i64, i64)> {
    let (part, mut length) = ptr_table_arm(v, index)?;
    let pos = index + length;
    let mut field: i64 = 0;
    if pos < v.len() as i64 {
        let add = at(v, pos);
        if !add.reloc
            && add.id == X86_INS_ADD
            && (add.raw.starts_with(b"\x81\xc7")
                || add.raw.starts_with(b"\x83\xc7"))
            && (add.raw.len() == 4 || add.raw.len() == 3)
        {
            field = u_le(&add.raw[2..]);
            length += 1;
        }
    }
    Some((part, field, length))
}

/// Twin of `disasm.str_chain_arm`.
pub fn str_chain_arm(
    v: &[MInsn],
    index: i64,
) -> Option<(&'static str, i64, i64)> {
    if index + 3 > v.len() as i64 {
        return None;
    }
    let [first, second, third] = slice3(v, index);
    if first.id == X86_INS_MOV
        && !first.reloc
        && first.raw.first() == Some(&0xbf)
        && first.raw.len() == 3
        && second.raw.as_slice() == b"\x0e"
        && !second.reloc
        && third.raw.as_slice() == b"\x57"
        && !third.reloc
    {
        return Some((
            "lit",
            u_le(&first.raw[1..3]),
            first.raw.len() as i64 + 2,
        ));
    }
    if first.id == X86_INS_MOV
        && !first.reloc
        && first.raw.first() == Some(&0xbf)
        && first.raw.len() == 3
        && second.raw.as_slice() == b"\x1e"
        && !second.reloc
        && third.raw.as_slice() == b"\x57"
        && !third.reloc
    {
        return Some((
            "mov",
            u_le(&first.raw[1..3]),
            first.raw.len() as i64 + 2,
        ));
    }
    if let Some((depth, length)) = lea_str_arm(v, index) {
        return Some(("lea", depth, length));
    }
    if !first.reloc
        && first.id == X86_INS_LES
        && first.raw.starts_with(b"\xc4\x7e")
        && first.raw.len() == 3
        && second.raw.as_slice() == b"\x06"
        && !second.reloc
        && third.raw.as_slice() == b"\x57"
        && !third.reloc
    {
        let depth = i_le(&first.raw[2..3]);
        if depth > 0 {
            return Some(("ptr", depth, first.raw.len() as i64 + 2));
        }
    }
    None
}

// ---- L2 (B4) ----

/// `("counter", space, ident, adjust)`.
pub type Counter4 = (&'static str, &'static str, i64, i64);

/// The inner part of an `_ifield_scaled` hit.
#[derive(Clone, Copy)]
pub enum ScaledInner {
    Counter(Counter4),
    Ifield(Counter4, i64, i64),
}

/// Twin of `disasm._ifield_scaled`.
pub fn ifield_scaled(
    v: &[MInsn],
    index: i64,
    total: i64,
) -> Option<(ScaledInner, i64, i64)> {
    if let Some((counter, factor, end)) = ifield_chain(v, index, total) {
        if let Some((factor_out, disp_in, end_out)) =
            ifield_outer_mul(v, end, total)
        {
            let inner = ScaledInner::Ifield(counter, factor, disp_in);
            return Some((inner, factor_out, end_out));
        }
        return Some((ScaledInner::Counter(counter), factor, end));
    }
    let first = at(v, index);
    if first.id == X86_INS_MOV
        && !first.reloc
        && first.raw.first() == Some(&0xb8)
        && first.raw.len() == 3
        && index + 2 < total
    {
        let factor = u_le(&first.raw[1..3]);
        let [mul, mov_di] = slice2(v, index + 1);
        let mut counter: Option<Counter4> = None;
        if !mul.reloc && !mov_di.reloc && mov_di.raw.as_slice() == b"\x8b\xf8" && factor != 0
        {
            if mul.raw.starts_with(b"\xf7\x26") && mul.raw.len() == 4 {
                counter = Some((
                    "counter",
                    "global",
                    u_le(&mul.raw[2..4]),
                    0,
                ));
            } else if (mul.raw.starts_with(b"\xf7\xa6")
                || mul.raw.starts_with(b"\xf7\x66"))
                && (mul.raw.len() == 3 || mul.raw.len() == 4)
            {
                let disp = i_le(&mul.raw[2..]);
                if disp < 0 {
                    counter =
                        Some(("counter", "local", -disp, 0));
                } else if disp > 0 {
                    counter =
                        Some(("counter", "param", disp, 0));
                }
            }
            if let Some(counter) = counter {
                return Some((
                    ScaledInner::Counter(counter),
                    factor,
                    index + 3,
                ));
            }
        }
    }
    None
}

/// Twin of `disasm.ptr_table_push_arm`.
pub fn ptr_table_push_arm(
    v: &[MInsn],
    index: i64,
) -> Option<((&'static str, i64, i64, i64, i64), i64, i64)> {
    let (part, field, length) = ptr_table_field_arm(v, index)?;
    let pos = index + length;
    if pos + 2 > v.len() as i64 {
        return None;
    }
    let [push_es, push_di] = slice2(v, pos);
    if push_es.raw.as_slice() != b"\x06"
        || push_es.reloc
        || push_di.raw.as_slice() != b"\x57"
        || push_di.reloc
    {
        return None;
    }
    Some((part, field, length + 2))
}

/// The minuend half of a `word_push_arg` sub2 shape.
#[derive(Clone, Copy)]
pub enum Minu {
    Adj((&'static str, i64, i64, &'static str)),
    Adj2((&'static str, i64, i64, i64, &'static str)),
}

/// The hit shapes of `word_push_arg`.
#[derive(Clone, Copy)]
pub enum PushArg {
    Imm(i64),
    Local(i64, i64),
    MovGlobal(i64, i64, i64),
    LenArg(i64, i64, (&'static str, i64), i64, i64),
    Adj((&'static str, i64, i64, &'static str), i64, i64),
    Adj2((&'static str, i64, i64, i64, &'static str), i64, i64),
    Sub2(Minu, (&'static str, i64), i64, i64),
    Sub2a(Minu, (&'static str, i64), i64, i64, i64),
}

impl PushArg {
    /// The instruction count (`idx[3]`): literals carry it.
    pub fn count(&self) -> i64 {
        match self {
            PushArg::Imm(_) => 2,
            PushArg::Local(_, _) => 1,
            PushArg::MovGlobal(_, _, count) => *count,
            PushArg::LenArg(_, _, _, _, count) => *count,
            PushArg::Adj(_, _, count) => *count,
            PushArg::Adj2(_, _, count) => *count,
            PushArg::Sub2(_, _, _, count) => *count,
            PushArg::Sub2a(_, _, _, _, count) => *count,
        }
    }

    /// The exact 4-tuple hit value.
    pub fn val(&self) -> Val {
        match *self {
            PushArg::Imm(v) => Val::Tuple(vec![
                Val::Str("imm".to_string()),
                Val::Int(v),
                Val::Int(4),
                Val::Int(2),
            ]),
            PushArg::Local(depth, len) => Val::Tuple(vec![
                Val::Str("local".to_string()),
                Val::Int(depth),
                Val::Int(len),
                Val::Int(1),
            ]),
            PushArg::MovGlobal(v, len, count) => Val::Tuple(vec![
                Val::Str("mov".to_string()),
                Val::Int(v),
                Val::Int(len),
                Val::Int(count),
            ]),
            PushArg::LenArg(folded, stride, (space, ident), length, count) => {
                Val::Tuple(vec![
                    Val::Str("adj".to_string()),
                    Val::Tuple(vec![
                        Val::Str("farray".to_string()),
                        Val::Tuple(vec![
                            Val::Int(folded),
                            Val::Int(stride),
                            Val::Tuple(vec![
                                Val::Str(space.to_string()),
                                Val::Int(ident),
                            ]),
                        ]),
                        Val::Int(0),
                        Val::Str("byte".to_string()),
                    ]),
                    Val::Int(length),
                    Val::Int(count),
                ])
            }
            PushArg::Adj((space, ident, val, kind), length, count) => {
                Val::Tuple(vec![
                    Val::Str("adj".to_string()),
                    Val::Tuple(vec![
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                        Val::Int(val),
                        Val::Str(kind.to_string()),
                    ]),
                    Val::Int(length),
                    Val::Int(count),
                ])
            }
            PushArg::Adj2((space, ident, imm, steps, kind), length, count) => {
                Val::Tuple(vec![
                    Val::Str("adj2".to_string()),
                    Val::Tuple(vec![
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                        Val::Int(imm),
                        Val::Int(steps),
                        Val::Str(kind.to_string()),
                    ]),
                    Val::Int(length),
                    Val::Int(count),
                ])
            }
            PushArg::Sub2(minu, (space, ident), length, count) => {
                Val::Tuple(vec![
                    Val::Str("sub2".to_string()),
                    Val::Tuple(vec![
                        minu.val(),
                        Val::Tuple(vec![
                            Val::Str(space.to_string()),
                            Val::Int(ident),
                        ]),
                    ]),
                    Val::Int(length),
                    Val::Int(count),
                ])
            }
            PushArg::Sub2a(minu, (space, ident), asteps, length, count) => {
                Val::Tuple(vec![
                    Val::Str("sub2a".to_string()),
                    Val::Tuple(vec![
                        minu.val(),
                        Val::Tuple(vec![
                            Val::Str(space.to_string()),
                            Val::Int(ident),
                        ]),
                        Val::Int(asteps),
                    ]),
                    Val::Int(length),
                    Val::Int(count),
                ])
            }
        }
    }
}

impl Minu {
    /// The exact minuend tuple.
    pub fn val(&self) -> Val {
        match *self {
            Minu::Adj((space, ident, val, kind)) => Val::Tuple(vec![
                Val::Str("adj".to_string()),
                Val::Tuple(vec![
                    Val::Str(space.to_string()),
                    Val::Int(ident),
                    Val::Int(val),
                    Val::Str(kind.to_string()),
                ]),
            ]),
            Minu::Adj2((space, ident, imm, steps, kind)) => Val::Tuple(vec![
                Val::Str("adj2".to_string()),
                Val::Tuple(vec![
                    Val::Str(space.to_string()),
                    Val::Int(ident),
                    Val::Int(imm),
                    Val::Int(steps),
                    Val::Str(kind.to_string()),
                ]),
            ]),
        }
    }
}

/// The exact `("counter", space, ident, adjust)` tuple.
pub fn counter4_val(c: Counter4) -> Val {
    let (tag, space, ident, adjust) = c;
    Val::Tuple(vec![
        Val::Str(tag.to_string()),
        Val::Str(space.to_string()),
        Val::Int(ident),
        Val::Int(adjust),
    ])
}

/// The exact tagged table part tuple.
pub fn table_part_val(tag: &str, part: (&str, i64, i64, i64, i64)) -> Val {
    let (space, ident, adjust, factor, base) = part;
    Val::Tuple(vec![
        Val::Str(tag.to_string()),
        Val::Str(space.to_string()),
        Val::Int(ident),
        Val::Int(adjust),
        Val::Int(factor),
        Val::Int(base),
    ])
}

/// The exact 7-tuple pointer-table part (field appended).
pub fn ptable7_val(part: (&str, i64, i64, i64, i64, i64)) -> Val {
    let (space, ident, adjust, factor, base, field) = part;
    Val::Tuple(vec![
        Val::Str("ptable".to_string()),
        Val::Str(space.to_string()),
        Val::Int(ident),
        Val::Int(adjust),
        Val::Int(factor),
        Val::Int(base),
        Val::Int(field),
    ])
}

impl DefSrc {
    /// The exact source value.
    pub fn val(&self) -> Val {
        match *self {
            DefSrc::Chain(kind, value, bytelen) => Val::Tuple(vec![
                Val::Str(kind.to_string()),
                Val::Int(value),
                Val::Int(bytelen),
            ]),
            DefSrc::Table(part) => table_part_val("table", part),
            DefSrc::Farray(folded, stride, (space, ident)) => Val::Tuple(vec![
                Val::Str("farray".to_string()),
                Val::Tuple(vec![
                    Val::Int(folded),
                    Val::Int(stride),
                    Val::Tuple(vec![
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                    ]),
                ]),
            ]),
            DefSrc::Ptable(part) => ptable7_val(part),
        }
    }
}

impl AppendPart {
    /// The exact source-part value.
    pub fn val(&self) -> Val {
        match *self {
            AppendPart::Src(kind, value) => Val::Tuple(vec![
                Val::Str("src".to_string()),
                Val::Str(kind.to_string()),
                Val::Int(value),
            ]),
            AppendPart::Table(part) => table_part_val("table", part),
            AppendPart::Ptable(part) => ptable7_val(part),
        }
    }
}

impl DefHit {
    /// The core tag (`hit[0]`).
    pub fn core(&self) -> &'static str {
        match self {
            DefHit::Copy(_, _, _) => "copy",
            DefHit::CopyFn(_, _, _, _, _) => "copyfn",
            DefHit::Char(_, _, _) => "char",
        }
    }

    /// The temp depth (`hit[1]`).
    pub fn temp(&self) -> i64 {
        match *self {
            DefHit::Copy(_, temp, _) => temp,
            DefHit::CopyFn(_, _, _, temp, _) => temp,
            DefHit::Char(temp, _, _) => temp,
        }
    }

    /// The byte length (`hit[3]`).
    pub fn deflen(&self) -> i64 {
        match *self {
            DefHit::Copy(_, _, len) => len,
            DefHit::CopyFn(_, _, _, _, len) => len,
            DefHit::Char(_, _, len) => len,
        }
    }

    /// The exact inputs value (`hit[2]`).
    pub fn inputs_val(&self) -> Val {
        match *self {
            DefHit::Copy(src, _, _) => Val::Tuple(vec![src.val()]),
            DefHit::CopyFn(src, idx, cnt, _, _) => Val::Tuple(vec![
                src.val(),
                idx.val(),
                cnt.val(),
            ]),
            DefHit::Char(_, (space, ident, adjust), _) => Val::Tuple(vec![
                Val::Str(space.to_string()),
                Val::Int(ident),
                Val::Int(adjust),
            ]),
        }
    }
}

/// Twin of `disasm.word_push_arg`.
pub fn word_push_arg(v: &[MInsn], index: i64) -> Option<PushArg> {
    if index >= v.len() as i64 {
        return None;
    }
    let first = at(v, index);
    if first.reloc {
        return None;
    }
    if first.id == X86_INS_MOV
        && first.raw.first() == Some(&0xb8)
        && first.raw.len() == 3
        && index + 1 < v.len() as i64
        && at(v, index + 1).raw.as_slice() == b"\x50"
        && !at(v, index + 1).reloc
    {
        return Some(PushArg::Imm(u_le(&first.raw[1..3])));
    }
    if first.id == X86_INS_PUSH && !first.reloc {
        if first.raw.len() == 4 && first.raw.starts_with(b"\xff\xb6") {
            let depth = i_le(&first.raw[2..4]);
            if depth < 0 {
                return Some(PushArg::Local(-depth, 4));
            }
            return None;
        }
        if first.raw.len() == 3 && first.raw.starts_with(b"\xff\x76") {
            let depth = i_le(&first.raw[2..3]);
            if depth < 0 {
                return Some(PushArg::Local(-depth, 3));
            }
            return None;
        }
        if first.raw.len() == 4 && first.raw.starts_with(b"\xff\x36") {
            return Some(PushArg::MovGlobal(u_le(&first.raw[2..4]), 4, 1));
        }
        return None;
    }
    if first.id == X86_INS_MOV
        && first.raw.first() == Some(&0xa1)
        && first.raw.len() == 3
        && index + 1 < v.len() as i64
        && at(v, index + 1).raw.as_slice() == b"\x50"
        && !at(v, index + 1).reloc
    {
        return Some(PushArg::MovGlobal(u_le(&first.raw[1..3]), 6, 2));
    }
    // `_indexed_length_arg` is total (proven by its sweep), so the
    // `try/except` around it is dead defense; call it directly.
    if let Some((folded, stride, counter, length, count)) =
        indexed_length_arg(v, index)
    {
        return Some(PushArg::LenArg(folded, stride, counter, length, count));
    }
    let (space, ident, kind) = word_push_cell(v, index)?;
    let mut pos = index + 1;
    if kind == "byte" {
        if pos >= v.len() as i64
            || at(v, pos).raw.as_slice() != b"\x30\xe4"
            || at(v, pos).reloc
        {
            return None;
        }
        pos += 1;
    }
    if kind == "byte"
        && pos < v.len() as i64
        && at(v, pos).raw.as_slice() == b"\x8b\xd0"
        && !at(v, pos).reloc
    {
        let ((mspace, mident, mkind, mimm, msteps), mut stop) =
            word_push_diff(v, pos + 1)?;
        let minu = if mimm != 0 && msteps != 0 {
            Minu::Adj2((mspace, mident, mimm, msteps, mkind))
        } else {
            Minu::Adj((mspace, mident, mimm + msteps, mkind))
        };
        if stop >= v.len() as i64 {
            return None;
        }
        let sub = at(v, stop);
        if sub.raw.as_slice() != b"\x2b\xc2" || sub.reloc {
            return None;
        }
        stop += 1;
        let (aimm, asteps, stop) = word_push_adjust(v, stop);
        if aimm != 0 || asteps < 0 || stop >= v.len() as i64 {
            return None;
        }
        let push = at(v, stop);
        if push.raw.as_slice() != b"\x50" || push.reloc {
            return None;
        }
        let stop = stop + 1;
        let length: i64 = slice_span(v, index, stop)
            .iter()
            .map(|m| m.raw.len() as i64)
            .sum();
        if asteps == 0 {
            return Some(PushArg::Sub2(
                minu,
                (space, ident),
                length,
                stop - index,
            ));
        }
        return Some(PushArg::Sub2a(
            minu,
            (space, ident),
            asteps,
            length,
            stop - index,
        ));
    }
    let (imm, steps, endpos) = word_push_adjust(v, pos);
    if endpos >= v.len() as i64
        || at(v, endpos).raw.as_slice() != b"\x50"
        || at(v, endpos).reloc
    {
        return None;
    }
    let length: i64 = slice_span(v, index, endpos + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    if imm != 0 && steps != 0 {
        return Some(PushArg::Adj2(
            (space, ident, imm, steps, kind),
            length,
            endpos + 1 - index,
        ));
    }
    Some(PushArg::Adj(
        (space, ident, imm + steps, kind),
        length,
        endpos + 1 - index,
    ))
}

/// Twin of `disasm.str_table_eq_cmp`.
pub fn str_table_eq_cmp(
    v: &[MInsn],
    ctx: &ProbeCtx,
    index: i64,
) -> Option<((&'static str, i64, i64, i64, i64), i64, i64, i64, &'static str)>
{
    let (part, arm) = str_table_arm(v, index)?;
    let mut pos = index + arm;
    let (kind, literal, _) = str_chain_arm(v, pos)?;
    if kind != "lit" {
        return None;
    }
    pos += 3;
    if pos + 2 > v.len() as i64 {
        return None;
    }
    let call = at(v, pos);
    let jump = at(v, pos + 1);
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    let (_seg, off) = call.far_call.unwrap();
    match ctx.helper_names.get(&off) {
        Some(name) if name == "str_eq" => {}
        _ => return None,
    }
    if jump.reloc
        || ((jump.id != X86_INS_JE || has_pfx(&jump.raw, &[0xF2])) && (jump.id != X86_INS_JNE || has_pfx(&jump.raw, &[0xF2])))
        || jump.raw.len() != 2
        || jump.branch_target.is_none()
    {
        return None;
    }
    let text = if jump.id == X86_INS_JNE && !has_pfx(&jump.raw, &[0xF2]) { "=" } else { "<>" };
    let length: i64 = slice_span(v, index, pos + 2)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((part, literal, jump.branch_target.unwrap(), length, text))
}

// ---- L3 (B5) ----

/// `disasm._STR_ARM_FIRST`: accepted head bytes of string arms.
fn is_str_arm_first(b: u8) -> bool {
    matches!(
        b,
        0xbf | 0x8d | 0xc4 | 0x8a | 0x8b | 0xa0 | 0xa1 | 0xb8
    )
}

/// Twin of `disasm.scaled_word_field`.
pub fn scaled_word_field(
    v: &[MInsn],
    index: i64,
) -> Option<(ScaledInner, i64, i64, i64, i64)> {
    let total = v.len() as i64;
    if index >= total {
        return None;
    }
    let (inner, factor, end) = ifield_scaled(v, index, total)?;
    let (disp, width, stop) = ifield_consumer(v, end, total)?;
    Some((inner, factor, disp, width, stop - index))
}

/// The hit shapes of `str_operand_arm`.
#[derive(Clone, Copy)]
pub enum OperandArm {
    Chain(&'static str, i64),
    Table((&'static str, i64, i64, i64, i64), i64),
    Ptable((&'static str, i64, i64, i64, i64, i64), i64),
}

/// Twin of `disasm.str_operand_arm`.
pub fn str_operand_arm(v: &[MInsn], index: i64) -> Option<OperandArm> {
    if index < v.len() as i64 {
        let head = at(v, index);
        if head.reloc
            || head.raw.is_empty()
            || !is_str_arm_first(head.raw[0])
        {
            return None;
        }
    }
    if let Some((kind, value, _)) = str_chain_arm(v, index) {
        if kind == "lit" {
            return None;
        }
        return Some(OperandArm::Chain(kind, value));
    }
    if let Some((part, length)) = str_table_arm(v, index) {
        return Some(OperandArm::Table(part, length));
    }
    if let Some((part, field, length)) = ptr_table_push_arm(v, index) {
        let (space, ident, adjust, factor, base) = part;
        return Some(OperandArm::Ptable(
            (space, ident, adjust, factor, base, field),
            length,
        ));
    }
    None
}

/// The source part of a `str_expr_append` hit.
#[derive(Clone, Copy)]
pub enum AppendPart {
    Src(&'static str, i64),
    Table((&'static str, i64, i64, i64, i64)),
    Ptable((&'static str, i64, i64, i64, i64, i64)),
}

/// Twin of `disasm.str_expr_append`.
pub fn str_expr_append(
    v: &[MInsn],
    ctx: &ProbeCtx,
    index: i64,
) -> Option<(AppendPart, i64)> {
    let (part, pos) = if let Some((kind, value, _)) =
        str_chain_arm(v, index)
    {
        (AppendPart::Src(kind, value), index + 3)
    } else if let Some((part, arm)) = str_table_arm(v, index) {
        (AppendPart::Table(part), index + arm)
    } else {
        let (got, field, arm) = ptr_table_push_arm(v, index)?;
        let (space, ident, adjust, factor, base) = got;
        (
            AppendPart::Ptable((space, ident, adjust, factor, base, field)),
            index + arm,
        )
    };
    if pos >= v.len() as i64 {
        return None;
    }
    let call = at(v, pos);
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    let (_seg, off) = call.far_call.unwrap();
    match ctx.helper_names.get(&off) {
        Some(name) if name == "str_append" => {}
        _ => return None,
    }
    let length: i64 = slice_span(v, index, pos + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((part, length))
}

/// The destination of a `str_expr_tail` hit.
#[derive(Clone, Copy)]
pub enum TailDst {
    Chain(&'static str, i64),
    Table((&'static str, i64, i64, i64, i64)),
    Farray(i64, i64, (&'static str, i64)),
    Ptable((&'static str, i64, i64, i64, i64, i64)),
}

/// Twin of `disasm.str_expr_tail`.
pub fn str_expr_tail(
    v: &[MInsn],
    ctx: &ProbeCtx,
    index: i64,
) -> Option<(TailDst, i64, i64)> {
    str_expr_tail_for_dialect(v, ctx, index, false)
}

pub(crate) fn str_expr_tail_for_dialect(
    v: &[MInsn], ctx: &ProbeCtx, index: i64, g_plus: bool,
) -> Option<(TailDst, i64, i64)> {
    let (dst, pos) = if let Some((kind, val, _)) = str_chain_arm(v, index)
    {
        (TailDst::Chain(kind, val), index + 3)
    } else if let Some((part, armlen)) = str_table_arm(v, index) {
        (TailDst::Table(part), index + armlen)
    } else if let Some((folded, stride, counter, arm_len)) =
        frame_array_arm(v, index)
    {
        if index + arm_len + 2 > v.len() as i64 {
            return None;
        }
        let [push_ss, push_di] = slice2(v, index + arm_len);
        if push_ss.reloc
            || push_ss.raw.as_slice() != b"\x16"
            || push_di.reloc
            || push_di.raw.as_slice() != b"\x57"
        {
            return None;
        }
        (
            TailDst::Farray(folded, stride, counter),
            index + arm_len + 2,
        )
    } else {
        let (got, field, armlen) = ptr_table_push_arm(v, index)?;
        let (space, ident, adjust, factor, base) = got;
        (
            TailDst::Ptable((space, ident, adjust, factor, base, field)),
            index + armlen,
        )
    };
    let (maxlen, call_at) = string_capacity_push(v, pos, g_plus)?;
    let call = v.get(call_at as usize)?;
    if call.far_call.is_none() || call.id != X86_INS_LCALL {
        return None;
    }
    let (_seg, off) = call.far_call.unwrap();
    match ctx.helper_names.get(&off) {
        Some(name) if name == "str_insert" => {}
        _ => return None,
    }
    let length = slice_span(v, index, call_at + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((dst, maxlen, length))
}

/// Read the bounded string's final argument, and return the call index.
fn string_capacity_push(v: &[MInsn], pos: i64, g_plus: bool) -> Option<(i64, i64)> {
    if g_plus {
        let capacity = crate::s1a::gplus_push_constant(v.get(pos as usize)?)?;
        return (0..=255).contains(&capacity).then_some((capacity, pos + 1));
    }
    let [mov_ax, push_ax] = v.get(pos as usize..pos as usize + 2)? else { return None };
    let [0xb8, lo, hi] = mov_ax.raw.as_slice() else { return None };
    if mov_ax.reloc || push_ax.raw != [0x50] || push_ax.reloc {
        return None;
    }
    Some((i64::from(u16::from_le_bytes([*lo, *hi])), pos + 2))
}

/// CS literal and fixed SS local with an immediate capacity. The caller
/// checks the helper identity (or requires independent capacity evidence).
pub(crate) fn immediate_local_copy(v: &[MInsn]) -> Option<(i64, i64, i64)> {
    if v.first()?.raw.first() != Some(&0xbf) {
        return None;
    }
    let ("lit", offset, _) = str_chain_arm(v, 0)? else { return None };
    let (depth, _) = lea_str_arm(v, 3)?;
    let (cap, call) = string_capacity_push(v, 6, true)?;
    if depth <= cap || (depth <= 128) != (v[3].raw.len() == 3)
        || v.get(call as usize)?.id != X86_INS_LCALL
    {
        return None;
    }
    Some((offset, depth, cap))
}

/// One address arm of a `lea_str_assign` hit.
#[derive(Clone, Copy)]
pub enum AsgArm {
    Lit(i64),
    Mov(i64),
    Lea(i64),
    Farray(i64, i64, (&'static str, i64)),
    Ptr(i64),
    Table((&'static str, i64, i64, i64, i64)),
    Ptable((&'static str, i64, i64, i64, i64, i64)),
}

impl AsgArm {
    fn is_far(&self) -> bool {
        matches!(
            self,
            AsgArm::Lea(_)
                | AsgArm::Ptr(_)
                | AsgArm::Farray(_, _, _)
                | AsgArm::Table(_)
        )
    }
}

/// Twin of `disasm.lea_str_assign`.
pub fn lea_str_assign(
    v: &[MInsn],
    ctx: &ProbeCtx,
    index: i64,
) -> Option<(AsgArm, AsgArm, i64, i64)> {
    if index >= v.len() as i64 {
        return None;
    }
    let head = at(v, index);
    if head.reloc || head.raw.is_empty() || !is_str_arm_first(head.raw[0])
    {
        return None;
    }
    let mut arms: Vec<AsgArm> = Vec::with_capacity(2);
    let mut pos = index;
    for _ in 0..2 {
        if pos + 3 > v.len() as i64 {
            return None;
        }
        let [first, second, third] = slice3(v, pos);
        if first.id == X86_INS_MOV
            && !first.reloc
            && first.raw.first() == Some(&0xbf)
            && first.raw.len() == 3
            && second.raw.as_slice() == b"\x0e"
            && !second.reloc
            && third.raw.as_slice() == b"\x57"
            && !third.reloc
        {
            arms.push(AsgArm::Lit(u_le(&first.raw[1..3])));
            pos += 3;
        } else if first.id == X86_INS_MOV
            && !first.reloc
            && first.raw.first() == Some(&0xbf)
            && first.raw.len() == 3
            && second.raw.as_slice() == b"\x1e"
            && !second.reloc
            && third.raw.as_slice() == b"\x57"
            && !third.reloc
        {
            arms.push(AsgArm::Mov(u_le(&first.raw[1..3])));
            pos += 3;
        } else if let Some((depth, _)) = lea_str_arm(v, pos) {
            arms.push(AsgArm::Lea(depth));
            pos += 3;
        } else if let Some((folded, stride, counter, arm_len)) =
            frame_array_arm(v, pos)
        {
            if pos + arm_len + 2 > v.len() as i64 {
                return None;
            }
            let [push_ss, push_di] = slice2(v, pos + arm_len);
            if push_ss.reloc
                || push_ss.raw.as_slice() != b"\x16"
                || push_di.reloc
                || push_di.raw.as_slice() != b"\x57"
            {
                return None;
            }
            arms.push(AsgArm::Farray(folded, stride, counter));
            pos += arm_len + 2;
        } else if first.id == X86_INS_LES
            && !first.reloc
            && first.raw.starts_with(b"\xc4\x7e")
            && first.raw.len() == 3
            && second.raw.as_slice() == b"\x06"
            && !second.reloc
            && third.raw.as_slice() == b"\x57"
            && !third.reloc
        {
            let depth = i_le(&first.raw[2..3]);
            if depth <= 0 {
                return None;
            }
            arms.push(AsgArm::Ptr(depth));
            pos += 3;
        } else if let Some((part, field, armlen)) =
            ptr_table_push_arm(v, pos)
        {
            let (space, ident, adjust, factor, base) = part;
            arms.push(AsgArm::Ptable((
                space, ident, adjust, factor, base, field,
            )));
            pos += armlen;
        } else if let Some((part, armlen)) = str_table_arm(v, pos) {
            arms.push(AsgArm::Table(part));
            pos += armlen;
        } else {
            return None;
        }
    }
    if arms.iter().all(|a| !a.is_far()) {
        return None;
    }
    if pos + 3 > v.len() as i64 {
        return None;
    }
    let [mov_ax, push_ax, call] = slice3(v, pos);
    if mov_ax.raw.first() != Some(&0xb8)
        || mov_ax.raw.len() != 3
        || mov_ax.reloc
        || push_ax.raw.as_slice() != b"\x50"
        || push_ax.reloc
    {
        return None;
    }
    if call.far_call.is_none() || call.id != X86_INS_LCALL {
        return None;
    }
    let (_seg, off) = call.far_call.unwrap();
    match ctx.helper_names.get(&off) {
        Some(name) if name == "str_insert" => {}
        _ => return None,
    }
    let maxlen = u_le(&mov_ax.raw[1..3]);
    let length: i64 = slice_span(v, index, pos + 2)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum::<i64>()
        + call.raw.len() as i64;
    let mut it = arms.into_iter();
    Some((it.next().unwrap(), it.next().unwrap(), maxlen, length))
}

/// The source of a `str_expr_def` hit.
#[derive(Clone, Copy)]
pub enum DefSrc {
    Chain(&'static str, i64, i64),
    Table((&'static str, i64, i64, i64, i64)),
    Farray(i64, i64, (&'static str, i64)),
    Ptable((&'static str, i64, i64, i64, i64, i64)),
}

/// The hit shapes of `str_expr_def`.
#[derive(Clone, Copy)]
pub enum DefHit {
    Copy(DefSrc, i64, i64),
    CopyFn(DefSrc, PushArg, PushArg, i64, i64),
    Char(i64, (&'static str, i64, i64), i64),
}

/// Twin of `disasm.str_expr_def`.
pub fn str_expr_def(
    v: &[MInsn],
    ctx: &ProbeCtx,
    index: i64,
) -> Option<DefHit> {
    if index >= v.len() as i64 {
        return None;
    }
    if at(v, index).raw.first() != Some(&0x8d) {
        return None;
    }
    let temp = match str_chain_arm(v, index) {
        Some(("lea", temp, _)) => temp,
        _ => return None,
    };
    let mut pos = index + 3;
    let src = if let Some((kind, value, bytelen)) = str_chain_arm(v, pos) {
        pos += 3;
        DefSrc::Chain(kind, value, bytelen)
    } else if let Some((part, arm)) = str_table_arm(v, pos) {
        pos += arm;
        DefSrc::Table(part)
    } else if let Some((folded, stride, counter, arm_len)) =
        frame_array_arm(v, pos)
    {
        if pos + arm_len + 2 > v.len() as i64 {
            return None;
        }
        let [push_ss, push_di] = slice2(v, pos + arm_len);
        if push_ss.reloc
            || push_ss.raw.as_slice() != b"\x16"
            || push_di.reloc
            || push_di.raw.as_slice() != b"\x57"
        {
            return None;
        }
        pos += arm_len + 2;
        DefSrc::Farray(folded, stride, counter)
    } else if let Some((part, field, arm)) = ptr_table_push_arm(v, pos) {
        let (space, ident, adjust, factor, base) = part;
        pos += arm;
        DefSrc::Ptable((space, ident, adjust, factor, base, field))
    } else {
        let ((kind, ident, adjust), used) = str_char_operand(v, pos)?;
        pos += used;
        if pos >= v.len() as i64 {
            return None;
        }
        let call = at(v, pos);
        if call.id != X86_INS_LCALL || call.far_call.is_none() {
            return None;
        }
        let (_seg, off) = call.far_call.unwrap();
        match ctx.helper_names.get(&off) {
            Some(name) if name == "str_of_char" => {}
            _ => return None,
        }
        pos += 1;
        let length: i64 = slice_span(v, index, pos)
            .iter()
            .map(|m| m.raw.len() as i64)
            .sum();
        return Some(DefHit::Char(temp, (kind, ident, adjust), length));
    };
    if pos >= v.len() as i64 {
        return None;
    }
    let nxt = at(v, pos);
    if nxt.id == X86_INS_LCALL && nxt.far_call.is_some() {
        let (_seg, off) = nxt.far_call.unwrap();
        match ctx.helper_names.get(&off) {
            Some(name) if name == "str_copy" => {}
            _ => return None,
        }
        pos += 1;
        let length: i64 = slice_span(v, index, pos)
            .iter()
            .map(|m| m.raw.len() as i64)
            .sum();
        return Some(DefHit::Copy(src, temp, length));
    }
    let idx = word_push_arg(v, pos)?;
    pos += idx.count();
    let cnt = word_push_arg(v, pos)?;
    pos += cnt.count();
    if pos >= v.len() as i64 {
        return None;
    }
    let call = at(v, pos);
    if call.id != X86_INS_LCALL || call.far_call.is_none() {
        return None;
    }
    let (_seg, off) = call.far_call.unwrap();
    match ctx.helper_names.get(&off) {
        Some(name) if name == "str_copy_fn" => {}
        _ => return None,
    }
    pos += 1;
    let length: i64 = slice_span(v, index, pos)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some(DefHit::CopyFn(src, idx, cnt, temp, length))
}

// ---- L4 (B6) ----

/// One chain argument: `(temp, parts)`.
pub type ChainArg = (i64, Vec<Val>);

/// One mixed-call item.
pub enum MixedItem {
    Chain(i64, Vec<Val>),
    Plain(&'static str, i64, i64),
}

/// Collect one definer plus its appends, advancing past them.
/// Returns `(temp, parts, endpos)`.
fn chain_parts(
    v: &[MInsn],
    ctx: &ProbeCtx,
    pos: i64,
) -> Option<(i64, Vec<Val>, i64)> {
    let hit = str_expr_def(v, ctx, pos)?;
    let mut pos = adv_chain(v, pos, hit.deflen())?;
    let mut parts = vec![Val::Tuple(vec![
        Val::Str("def".to_string()),
        Val::Str(hit.core().to_string()),
        hit.inputs_val(),
    ])];
    loop {
        let (apart, alen) = match str_expr_append(v, ctx, pos) {
            Some(got) => got,
            None => break,
        };
        parts.push(apart.val());
        pos = adv_chain(v, pos, alen)?;
    }
    Some((hit.temp(), parts, pos))
}

/// Twin of `disasm.str_chain_arg_call` (`paragraph` is dead in
/// the original too - kept for signature parity).
pub fn str_chain_arg_call(
    v: &[MInsn],
    ctx: &ProbeCtx,
    index: i64,
    _paragraph: Option<i64>,
) -> Option<(i64, Vec<ChainArg>, i64)> {
    let total = v.len() as i64;
    let mut pos = index;
    let mut args: Vec<ChainArg> = Vec::new();
    loop {
        match chain_parts(v, ctx, pos) {
            Some((temp, parts, end)) => {
                args.push((temp, parts));
                pos = end;
            }
            None => break,
        }
    }
    if args.is_empty() || pos >= total {
        return None;
    }
    let call = at(v, pos);
    let (target, want, stop) =
        if call.id == X86_INS_LCALL && call.far_call.is_some() && call.raw.len() == 5
        {
            let (seg, off) = call.far_call.unwrap();
            let key128 = ((seg as i128) << 16) | (off as i128);
            let key: Option<i64> = i64::try_from(key128).ok();
            let want = match (&ctx.cross_bytes, key) {
                (Some(cross), Some(k)) => cross.get(&k).copied(),
                _ => None,
            };
            (key.unwrap_or(0), want, pos + 1)
        } else if (call.id == X86_INS_CALL && !has_pfx(&call.raw, &[0xF2]))
            && call.raw.first() == Some(&0xe8)
            && call.raw.len() == 3
            && !call.reloc
        {
            let target = call.branch_target?;
            if !ctx.span_starts.contains(&target) {
                return None;
            }
            (target, ctx.ret_bytes.get(&target).copied(), pos + 1)
        } else {
            return None;
        };
    // An overflowing far key misses, exactly like Python (real
    // keys are u16 pairs; only adversarial maps could match).
    if want.is_none() || want.unwrap() != 4 * args.len() as i64 {
        return None;
    }
    let length: i64 = slice_span(v, index, stop)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((target, args, length))
}

/// Twin of `disasm.str_mixed_arg_call` (`paragraph` is dead in
/// the original too - kept for signature parity).
pub fn str_mixed_arg_call(
    v: &[MInsn],
    ctx: &ProbeCtx,
    index: i64,
    _paragraph: Option<i64>,
) -> Option<(i64, Vec<MixedItem>, i64)> {
    let total = v.len() as i64;
    let mut pos = index;
    let mut items: Vec<MixedItem> = Vec::new();
    let mut pushed: i64 = 0;
    while pos < total {
        if let Some((temp, parts, end)) = chain_parts(v, ctx, pos) {
            items.push(MixedItem::Chain(temp, parts));
            pushed += 4;
            pos = end;
            continue;
        }
        let ins = at(v, pos);
        if ins.reloc {
            break;
        }
        if let Some((_, _, _, armlen)) = frame_array_arm(v, pos) {
            if pos + armlen + 2 <= total {
                let [seg, off] = slice2(v, pos + armlen);
                if seg.raw.as_slice() == b"\x16"
                    && !seg.reloc
                    && off.raw.as_slice() == b"\x57"
                    && !off.reloc
                {
                    items.push(MixedItem::Plain("frame", 2, pos));
                    pushed += 4;
                    pos += armlen + 2;
                    continue;
                }
            }
        }
        if let Some((_, arm)) = str_table_arm(v, pos) {
            items.push(MixedItem::Plain("table", 2, pos));
            pushed += 4;
            pos += arm;
            continue;
        }
        if pos + 3 < total {
            let [setup, ext, hi, lo] = slice4(v, pos);
            if setup.id == X86_INS_MOV
                && !setup.reloc
                && setup.text().as_bytes().starts_with(b"mov ax, ")
                && ext.raw.as_slice() == b"\x99"
                && !ext.reloc
                && hi.raw.as_slice() == b"\x52"
                && !hi.reloc
                && lo.raw.as_slice() == b"\x50"
                && !lo.reloc
            {
                items.push(MixedItem::Plain("long", 2, pos));
                pushed += 4;
                pos += 4;
                continue;
            }
        }
        if pos + 2 < total {
            let setup = at(v, pos);
            let seg = at(v, pos + 1);
            let off = at(v, pos + 2);
            if (setup.id == X86_INS_MOV
                || setup.id == X86_INS_LEA
                || setup.id == X86_INS_LES
                || setup.id == X86_INS_LDS)
                && !setup.reloc
                && seg.id == X86_INS_PUSH
                && !seg.reloc
                && is_push_seg(&seg.text())
                && off.id == X86_INS_PUSH
                && !off.reloc
                && is_push_reg(&off.text())
            {
                items.push(MixedItem::Plain("far", 2, pos));
                pushed += 4;
                pos += 3;
                continue;
            }
        }
        if pos + 1 < total {
            let setup = at(v, pos);
            let push = at(v, pos + 1);
            // Zero Word actual.
            let zero = setup.raw.as_slice() == b"\x31\xc0"
                && push.raw.as_slice() == b"\x50";
            if (setup.id == X86_INS_MOV || zero)
                && !setup.reloc
                && push.id == X86_INS_PUSH
                && !push.reloc
                && matches!(
                    push.raw.as_slice(),
                    b"\x50" | b"\x53" | b"\x51" | b"\x52" | b"\x56" | b"\x57"
                )
            {
                items.push(MixedItem::Plain("word", 1, pos));
                pushed += 2;
                pos += 2;
                continue;
            }
        }
        if ins.id == X86_INS_PUSH
            && !ins.reloc
            && ((ins.raw.starts_with(b"\xff\x36") && ins.raw.len() == 4)
                || ((ins.raw.len() == 3 || ins.raw.len() == 4)
                    && ins.raw.first() == Some(&0xff)
                    && (ins.raw[1] >> 3) & 7 == 6
                    && ((ins.raw[1] & 0xc7) == 0x46
                        || (ins.raw[1] & 0xc7) == 0x86)
                    && (ins.raw.len() == 4 || (ins.raw[1] & 0xc0) == 0x40)))
        {
            items.push(MixedItem::Plain("word", 1, pos));
            pushed += 2;
            pos += 1;
            continue;
        }
        break;
    }
    let mut has_chain = false;
    let mut has_plain = false;
    for item in &items {
        match item {
            MixedItem::Chain(_, _) => has_chain = true,
            MixedItem::Plain(_, _, _) => has_plain = true,
        }
    }
    if !has_chain || !has_plain || pos >= total {
        return None;
    }
    let call = at(v, pos);
    let (target, want, stop) =
        if call.id == X86_INS_LCALL
            && call.far_call.is_some()
            && call.raw.len() == 5
        {
            let (seg, off) = call.far_call.unwrap();
            let key128 = ((seg as i128) << 16) | (off as i128);
            let key: Option<i64> = i64::try_from(key128).ok();
            let want = match (&ctx.cross_bytes, key) {
                (Some(cross), Some(k)) => cross.get(&k).copied(),
                _ => None,
            };
            (key.unwrap_or(0), want, pos + 1)
        } else if (call.id == X86_INS_CALL && !has_pfx(&call.raw, &[0xF2]))
            && call.raw.first() == Some(&0xe8)
            && call.raw.len() == 3
            && !call.reloc
        {
            let target = call.branch_target?;
            if !ctx.span_starts.contains(&target) {
                return None;
            }
            (target, ctx.ret_bytes.get(&target).copied(), pos + 1)
        } else {
            return None;
        };
    if want.is_none() || want.unwrap() != pushed {
        return None;
    }
    let length: i64 = slice_span(v, index, stop)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((target, items, length))
}

/// The value of a `str_num_call` hit.
#[derive(Clone, Copy)]
pub enum NumValue {
    AdjustedByte(i64, i64), // signed BP displacement, +/- 1
    // Outer Byte displacement, optionally plus a saved Byte. Positive
    // means local depth (one-based index correction); negative means
    // another SS:[DI+disp] in the same outer frame (plain sum).
    OuterByte(i64, Option<i64>),
    Long(i64, i64),
    Mem(bool, &'static str, i64, i64),
    Indexed(bool, i64, i64),
    Recfield(bool, ScaledInner, i64, i64, i64),
}

/// Twin of `disasm.str_num_call`.
pub fn str_num_call(
    v: &[MInsn],
    ctx: &ProbeCtx,
    index: i64,
) -> Option<(NumValue, (&'static str, i64), i64, i64)> {
    str_num_call_for_dialect(v, ctx, index, false)
        .map(|(value, dest, cap, length, _)| (value, dest, cap, length))
}

fn adjusted_byte_str(v: &[MInsn]) -> Option<(NumValue, i64)> {
    use crate::index_expr::{parse, Expr, LiveDi, Source, Widen};
    // TPC promotes Byte +/- 1 to Integer before widening it for Str.
    let [_, _, adjust, cwd, dx, ax] = v.get(..6)? else { return None };
    if !matches!(adjust.raw.as_slice(), [0x40 | 0x48])
        || cwd.raw != [0x99] || dx.raw != [0x52] || ax.raw != [0x50]
        || cwd.reloc || dx.reloc || ax.reloc
    {
        return None;
    }
    let Expr::Offset(base, delta) = parse(&v[..3], LiveDi::None)?.expr else { return None };
    let Expr::Leaf(Source::Frame(disp), Widen::Unsigned) = *base else { return None };
    (disp != 0).then_some((NumValue::AdjustedByte(disp, delta), 6))
}

fn outer_byte_str(v: &[MInsn]) -> Option<(NumValue, i64)> {
    use crate::index_expr::{parse, Expr::{Add, Leaf}, LiveDi, Source::{Frame, Outer}, Widen::Unsigned};
    // A link reload splits the local + outer calculation into two
    // scalar prefixes. With two captured operands DI stays live.
    let (local, start) = if v.first()?.raw == [0x8b, 0x7e, 4] {
        (None, 0)
    } else {
        if v.get(2)?.raw != [0x8b, 0xd0] || v.get(3)?.raw != [0x8b, 0x7e, 4] {
            return None;
        }
        let saved = parse(&v[..2], LiveDi::None)?;
        let Leaf(Frame(d), Unsigned) = saved.expr else { return None };
        if d >= 0 { return None }
        (Some(-d), 3)
    };
    let parsed = parse(&v[start + 1..], LiveDi::Outer(1))?;
    let end = start + 1 + parsed.end;
    let (disp, saved, ext) = match (parsed.expr, local, parsed.end) {
        (Leaf(Outer(1, d), Unsigned), None, 2) => (d, None, end),
        (Leaf(Outer(1, d), Unsigned), Some(depth), 2)
            if v.get(end)?.raw == [3, 0xc2] && v.get(end + 1)?.raw == [0x48] =>
                (d, Some(depth), end + 2),
        (Add(left, right), None, 6) => {
            let (Leaf(Outer(1, d), Unsigned), Leaf(Outer(1, rhs), Unsigned)) = (*left, *right)
                else { return None };
            if rhs >= 0 { return None }
            (d, Some(rhs), end)
        }
        _ => return None,
    };
    let [extend, dx, ax] = v.get(ext..ext + 3)? else { return None };
    let expected: &[u8] = if saved.is_some() { &[0x99] } else { &[0x31, 0xd2] };
    (disp < 0 && extend.raw == expected && dx.raw == [0x52] && ax.raw == [0x50]
        && !v[..ext + 3].iter().any(|i| i.reloc))
        .then_some((NumValue::OuterByte(disp, saved), (ext + 3) as i64))
}

pub(crate) fn str_num_call_for_dialect(
    v: &[MInsn], ctx: &ProbeCtx, index: i64, g_plus: bool,
) -> Option<(NumValue, (&'static str, i64), i64, i64, i64)> {
    let total = v.len() as i64;
    let mut pos = index;
    let mut value: Option<NumValue> = None;
    if pos + 2 <= total {
        let [first, second] = slice2(v, pos);
        if first.id == X86_INS_PUSH
            && !first.reloc
            && first.raw.starts_with(b"\xff\x36")
            && first.raw.len() == 4
            && second.id == X86_INS_PUSH
            && !second.reloc
            && second.raw.starts_with(b"\xff\x36")
            && second.raw.len() == 4
        {
            value = Some(NumValue::Long(
                u_le(&first.raw[2..4]),
                u_le(&second.raw[2..4]),
            ));
            pos += 2;
        }
    }
    if value.is_none() && pos + 5 <= total {
        let [load, cbw, zero, push_dx, push_ax] = slice5(v, pos);
        if load.id == X86_INS_MOV
            && !load.reloc
            && cbw.raw.as_slice() == b"\x30\xe4"
            && !cbw.reloc
            && zero.raw.as_slice() == b"\x31\xd2"
            && !zero.reloc
            && push_dx.raw.as_slice() == b"\x52"
            && !push_dx.reloc
            && push_ax.raw.as_slice() == b"\x50"
            && !push_ax.reloc
        {
            let mut space: Option<&'static str> = None;
            let mut ident: i64 = 0;
            if load.raw.starts_with(b"\x8a\x46") && load.raw.len() == 3 {
                let disp = i_le(&load.raw[2..3]);
                if disp < 0 {
                    space = Some("local");
                    ident = -disp;
                } else if disp > 0 {
                    space = Some("param");
                    ident = disp;
                }
            } else if load.raw.starts_with(b"\x8a\x86") && load.raw.len() == 4
            {
                let disp = i_le(&load.raw[2..4]);
                if disp < 0 {
                    space = Some("local");
                    ident = -disp;
                } else if disp > 0 {
                    space = Some("param");
                    ident = disp;
                }
            }
            if let Some(space) = space {
                value = Some(NumValue::Mem(false, space, ident, 1));
                pos += 5;
            }
        }
    }
    if value.is_none() && pos + 5 <= total {
        let [load, cbw, cwd, push_dx, push_ax] = slice5(v, pos);
        if load.id == X86_INS_MOV
            && !load.reloc
            && cbw.raw.as_slice() == b"\x98"
            && !cbw.reloc
            && cwd.raw.as_slice() == b"\x99"
            && !cwd.reloc
            && push_dx.raw.as_slice() == b"\x52"
            && !push_dx.reloc
            && push_ax.raw.as_slice() == b"\x50"
            && !push_ax.reloc
        {
            let mut space: Option<&'static str> = None;
            let mut ident: i64 = 0;
            if load.raw.first() == Some(&0xa0) && load.raw.len() == 3 {
                space = Some("global");
                ident = u_le(&load.raw[1..3]);
            } else if load.raw.starts_with(b"\x8a\x46") && load.raw.len() == 3
            {
                let disp = i_le(&load.raw[2..3]);
                if disp < 0 {
                    space = Some("local");
                    ident = -disp;
                }
            } else if load.raw.starts_with(b"\x8a\x86") && load.raw.len() == 4
            {
                let disp = i_le(&load.raw[2..4]);
                if disp < 0 {
                    space = Some("local");
                    ident = -disp;
                }
            }
            if let Some(space) = space {
                value = Some(NumValue::Mem(true, space, ident, 1));
                pos += 5;
            }
        }
    }
    if value.is_none() && pos + 6 <= total {
        let [setup_lo, setup_shl, load, conv, push_dx, push_ax] =
            slice6(v, pos);
        if setup_lo.raw.starts_with(b"\x8b\x7e")
            && setup_lo.raw.len() == 3
            && !setup_lo.reloc
            && setup_shl.raw.as_slice() == b"\xd1\xe7"
            && !setup_shl.reloc
            && load.raw.starts_with(b"\x8b\x85")
            && load.raw.len() == 4
            && !load.reloc
            && conv.raw.as_slice() == b"\x99"
            && !conv.reloc
            && push_dx.raw.as_slice() == b"\x52"
            && !push_dx.reloc
            && push_ax.raw.as_slice() == b"\x50"
            && !push_ax.reloc
        {
            let disp = i_le(&setup_lo.raw[2..3]);
            if disp < 0 {
                value = Some(NumValue::Indexed(
                    true,
                    u_le(&load.raw[2..4]),
                    -disp,
                ));
                pos += 6;
            }
        }
    }
    if value.is_none() {
        if let Some((inner, factor, disp, width, used)) =
            scaled_word_field(v, pos)
        {
            let mut after = pos + used;
            let mut ok = true;
            if width == 1 {
                if after < total
                    && at(v, after).raw.as_slice() == b"\x30\xe4"
                    && !at(v, after).reloc
                {
                    after += 1;
                } else {
                    ok = false;
                }
            }
            if ok && after + 3 <= total {
                let [conv, push_dx, push_ax] = slice3(v, after);
                let mut signed: Option<bool> = None;
                if conv.raw.as_slice() == b"\x99"
                    && !conv.reloc
                    && width == 2
                {
                    signed = Some(true);
                } else if conv.raw.as_slice() == b"\x31\xd2" && !conv.reloc
                {
                    signed = Some(false);
                }
                if signed.is_some()
                    && push_dx.raw.as_slice() == b"\x52"
                    && !push_dx.reloc
                    && push_ax.raw.as_slice() == b"\x50"
                    && !push_ax.reloc
                {
                    value = Some(NumValue::Recfield(
                        signed.unwrap(),
                        inner,
                        factor,
                        disp,
                        width,
                    ));
                    pos = after + 3;
                }
            }
        }
    }
    if value.is_none() && pos + 4 <= total {
        let [load, conv, push_dx, push_ax] = slice4(v, pos);
        if load.id == X86_INS_MOV
            && !load.reloc
            && push_dx.raw.as_slice() == b"\x52"
            && !push_dx.reloc
            && push_ax.raw.as_slice() == b"\x50"
            && !push_ax.reloc
        {
            let mut signed: Option<bool> = None;
            if conv.raw.as_slice() == b"\x99" && !conv.reloc {
                signed = Some(true);
            } else if conv.raw.as_slice() == b"\x31\xd2" && !conv.reloc {
                signed = Some(false);
            }
            let mut space: Option<&'static str> = None;
            let mut ident: i64 = 0;
            if signed.is_some()
                && load.raw.first() == Some(&0xa1)
                && load.raw.len() == 3
            {
                space = Some("global");
                ident = u_le(&load.raw[1..3]);
            } else if signed.is_some()
                && load.raw.starts_with(b"\x8b\x46")
                && load.raw.len() == 3
            {
                let disp = i_le(&load.raw[2..3]);
                if disp < 0 {
                    space = Some("local");
                    ident = -disp;
                } else if disp > 0 {
                    space = Some("param");
                    ident = disp;
                }
            } else if signed.is_some()
                && load.raw.starts_with(b"\x8b\x86")
                && load.raw.len() == 4
            {
                let disp = i_le(&load.raw[2..4]);
                if disp < 0 {
                    space = Some("local");
                    ident = -disp;
                } else if disp > 0 {
                    space = Some("param");
                    ident = disp;
                }
            }
            if let Some(space) = space {
                value = Some(NumValue::Mem(
                    signed.unwrap(),
                    space,
                    ident,
                    2,
                ));
                pos += 4;
            }
        }
    }
    if g_plus && value.is_none() {
        let rows = v.get(pos as usize..)?;
        let (byte, count) = adjusted_byte_str(rows).or_else(|| outer_byte_str(rows))?;
        value = Some(byte);
        pos += count;
    }
    let value = value?;
    let width = if g_plus {
        // TPC uses the shortest immediate encoding under {$G+}, even
        // for the implicit zero width (strval_gplus_probe.py).
        let width = crate::s1b_help::push_immediate(v.get(pos as usize)?)?;
        pos += 1;
        width
    } else {
        let [xor_ax, push_ax] = v.get(pos as usize..pos as usize + 2)? else { return None };
        if xor_ax.raw != [0x31, 0xc0] || xor_ax.reloc || push_ax.raw != [0x50] || push_ax.reloc {
            return None;
        }
        pos += 2;
        0
    };
    // `str_chain_arm` is total (proven by its sweep), so the
    // `try/except` around it is dead defense; call it directly.
    let (kind, val, _) = str_chain_arm(v, pos)?;
    if kind != "mov" && kind != "lea" && !(g_plus && kind == "ptr") {
        return None;
    }
    pos += 3;
    let (maxlen, call_at) = string_capacity_push(v, pos, g_plus)?;
    let call = v.get(call_at as usize)?;
    if call.far_call.is_none() || call.id != X86_INS_LCALL {
        return None;
    }
    let (_seg, off) = call.far_call.unwrap();
    match ctx.helper_names.get(&off) {
        Some(name) if name == "str_of_long" => {}
        _ => return None,
    }
    let length = slice_span(v, index, call_at + 1)
        .iter()
        .map(|m| m.raw.len() as i64)
        .sum();
    Some((value, (kind, val), maxlen, length, width))
}

/// `re.fullmatch(r"push (ds|ss|cs|es)", text)`: no metacharacters,
/// so exact set membership.
fn is_push_seg(text: &str) -> bool {
    matches!(text.as_bytes(), b"push ds" | b"push ss" | b"push cs" | b"push es")
}

/// `re.fullmatch(r"push (di|si|bx)", text)`.
fn is_push_reg(text: &str) -> bool {
    matches!(text.as_bytes(), b"push di" | b"push si" | b"push bx")
}

/// `text[4:].partition(",")[0]` on bytes (exact for every input;
/// short texts give empty, like Python slicing).
fn text_head(text: &str) -> &[u8] {
    let after = text.as_bytes().get(4..).unwrap_or(b"");
    after.split(|b| *b == b',').next().unwrap_or(b"")
}

#[path = "scaled_outer_args.rs"]
mod scaled_outer_args;

type CallArgs = (i64, Vec<(&'static str, i64, i64)>, i64);

/// Twin of `disasm.call_with_args`.
#[allow(clippy::too_many_arguments)]
pub fn call_with_args(
    v: &[MInsn],
    ctx: &ProbeCtx,
    index: i64,
    paragraph: Option<i64>,
    shapes_only: bool,
    pushed_bias: i64,
) -> Option<CallArgs> {
    scan_call_args(v, ctx, index, paragraph, shapes_only, pushed_bias, false, false)
}

/// Only callers checking each recovered formal can distinguish a pushed
/// zero Word from an untyped register clear.
pub(crate) fn typed_call_args(
    v: &[MInsn], ctx: &ProbeCtx, index: i64, paragraph: i64,
) -> Option<CallArgs> {
    scan_call_args(v, ctx, index, Some(paragraph), false, 0, true, false)
}

pub(crate) fn bool_call_args(
    v: &[MInsn], ctx: &ProbeCtx, index: i64, paragraph: i64, g_plus: bool,
) -> Option<CallArgs> {
    if g_plus && v.get(index as usize)?.raw == [0x8b, 0x7e, 4]
        && scaled_outer_args::pair(v, index).is_some()
    {
        let tail = index + 11;
        let (target, args, length) =
            scan_call_args(v, ctx, tail, Some(paragraph), false, 4, false, true)?;
        if args.iter().any(|arg| arg.0 != "immediate") {
            return None;
        }
        let mut all = vec![("scaled_outer", 1, index), ("scaled_outer", 1, index + 6)];
        all.extend(args);
        let prefix: i64 = slice_span(v, index, tail).iter().map(|ins| ins.raw.len() as i64).sum();
        return Some((target, all, prefix + length));
    }
    scan_call_args(v, ctx, index, Some(paragraph), false, 0, false, g_plus)
}

fn scan_call_args(
    v: &[MInsn], ctx: &ProbeCtx, index: i64, paragraph: Option<i64>,
    shapes_only: bool, pushed_bias: i64, typed: bool, g_plus: bool,
) -> Option<CallArgs> {
    let total = v.len() as i64;
    if index >= total {
        return None;
    }
    let mut args: Vec<(&'static str, i64, i64)> = Vec::new();
    let mut pushed: i64 = 0;
    let mut pos = index;
    let cross_present = ctx.cross_bytes.as_ref().is_some_and(|m| !m.is_empty());
    while pos < total {
        let billed =
            pushed.checked_add(pushed_bias).expect("pushed+bias overflows");
        let ins = at(v, pos);
        if ins.reloc && !shapes_only {
            if !(ins.id == X86_INS_LCALL
                && ins.raw.len() == 5
                && ins.far_call.is_some()
                && (paragraph.is_some() || cross_present))
            {
                return None;
            }
        }
        if (ins.id == X86_INS_CALL && !has_pfx(&ins.raw, &[0xF2]))
            && ins.raw.first() == Some(&0xe8)
            && ins.raw.len() == 3
        {
            let target = ins.branch_target?;
            if !ctx.span_starts.contains(&target) {
                return None;
            }
            let want = ctx.ret_bytes.get(&target);
            if want.is_none()
                || billed != *want.unwrap()
                || (args.is_empty() && pushed_bias == 0)
            {
                return None;
            }
            let length: i64 = slice_span(v, index, pos + 1)
                .iter()
                .map(|m| m.raw.len() as i64)
                .sum();
            return Some((target, args, length));
        }
        if ins.id == X86_INS_PUSH
            && ins.raw.as_slice() == b"\x0e"
            && (shapes_only || !ins.reloc)
            && pos + 1 < total
        {
            let nxt = at(v, pos + 1);
            if (nxt.id == X86_INS_CALL && !has_pfx(&nxt.raw, &[0xF2]))
                && nxt.raw.first() == Some(&0xe8)
                && nxt.raw.len() == 3
                && (shapes_only || !nxt.reloc)
            {
                let target = nxt.branch_target?;
                if !ctx.span_starts.contains(&target) {
                    return None;
                }
                let want = ctx.ret_bytes.get(&target);
                if want.is_none()
                    || billed != *want.unwrap()
                    || (args.is_empty() && pushed_bias == 0)
                {
                    return None;
                }
                let length: i64 = slice_span(v, index, pos + 2)
                    .iter()
                    .map(|m| m.raw.len() as i64)
                    .sum();
                return Some((target, args, length));
            }
            return None;
        }
        if ins.id == X86_INS_LCALL
            && ins.raw.len() == 5
            && ins.far_call.is_some()
        {
            let (seg, off) = ins.far_call.unwrap();
            if Some(seg) == paragraph && ctx.span_starts.contains(&off) {
                let want = ctx.ret_bytes.get(&off);
                if want.is_none()
                    || billed != *want.unwrap()
                    || (args.is_empty() && pushed_bias == 0)
                {
                    return None;
                }
                let length: i64 = slice_span(v, index, pos + 1)
                    .iter()
                    .map(|m| m.raw.len() as i64)
                    .sum();
                return Some((off, args, length));
            }
            if let Some(cross) = ctx.cross_bytes.as_ref() {
                // Real keys fit (u16 segment/offset); a huge key
                // misses every real entry, exactly like Python.
                let key128 = ((seg as i128) << 16) | (off as i128);
                let key: Option<i64> = i64::try_from(key128).ok();
                let want = key.and_then(|k| cross.get(&k).copied());
                if want.is_none()
                    || billed != want.unwrap()
                    || (args.is_empty() && pushed_bias == 0)
                {
                    return None;
                }
                let length: i64 = slice_span(v, index, pos + 1)
                    .iter()
                    .map(|m| m.raw.len() as i64)
                    .sum();
                return Some((key.unwrap(), args, length));
            }
            return None;
        }
        // Both far arguments use one LES.
        if !shapes_only && ins.raw.len() == 3 && ins.raw.starts_with(b"\xc4\x7e")
            && (1..128).contains(&ins.raw[2]) && pos + 5 <= total
            && slice_span(v, pos + 1, pos + 5).iter().zip([6, 0x57, 6, 0x57])
                .all(|(item, opcode)| !item.reloc && item.raw == [opcode])
        {
            args.extend([("far", 2, pos); 2]);
            pushed += 8;
            pos += 5;
            continue;
        }
        if let Some((_, _, _, armlen)) = frame_array_arm(v, pos) {
            if pos + armlen + 2 <= total {
                let [seg, off] = slice2(v, pos + armlen);
                if seg.raw.as_slice() == b"\x16"
                    && !seg.reloc
                    && off.raw.as_slice() == b"\x57"
                    && !off.reloc
                {
                    args.push(("frame", 2, pos));
                    pushed += 4;
                    pos += armlen + 2;
                    continue;
                }
            }
        }
        if !shapes_only {
            // Word local, wide field add.
            if ins.raw.starts_with(b"\x8b\x7e") || ins.raw.starts_with(b"\x8b\xbe") {
                if let Some((_, field, arm)) = ptr_table_push_arm(v, pos) {
                    if field != 0 && at(v, pos + arm - 3).raw.starts_with(b"\x81\xc7") {
                        args.push(("ptable", 2, pos));
                        pushed += 4;
                        pos += arm;
                        continue;
                    }
                }
            }
            if let Some((_, arm)) = str_table_arm(v, pos) {
                args.push(("table", 2, pos));
                pushed += 4;
                pos += arm;
                continue;
            }
        }
        if shapes_only && pos + 6 <= total {
            let seq = slice_span(v, pos, pos + 6);
            if seq[0].id == X86_INS_MOV
                && (seq[0].raw.starts_with(b"\x8a\x46")
                    || seq[0].raw.starts_with(b"\x8a\x86"))
                && seq[1].raw.as_slice() == b"\x30\xe4"
                && seq[2].raw.first() == Some(&0xba)
                && seq[2].raw.len() == 3
                && seq[3].raw.as_slice() == b"\xf7\xe2"
                && seq[4].raw.as_slice() == b"\x8b\xf8"
                && seq[5].id == X86_INS_PUSH
                && (seq[5].raw.starts_with(b"\xff\xb5")
                    || seq[5].raw.starts_with(b"\xff\x75"))
            {
                args.push(("word", 1, pos));
                pushed += 2;
                pos += 6;
                continue;
            }
        }
        if shapes_only && pos + 8 <= total {
            let seq = slice_span(v, pos, pos + 8);
            if seq[0].id == X86_INS_MOV
                && (seq[0].raw.starts_with(b"\x8a\x46")
                    || seq[0].raw.starts_with(b"\x8a\x86"))
                && seq[1].raw.as_slice() == b"\x30\xe4"
                && seq[2].raw.first() == Some(&0xba)
                && seq[2].raw.len() == 3
                && seq[3].raw.as_slice() == b"\xf7\xe2"
                && seq[4].raw.as_slice() == b"\x8b\xf8"
                && seq[5].id == X86_INS_ADD
                && (seq[5].raw.starts_with(b"\x81\xc7")
                    || seq[5].raw.starts_with(b"\x83\xc7"))
                && seq[6].raw.as_slice() == b"\x1e"
                && seq[7].raw.as_slice() == b"\x57"
            {
                args.push(("far", 2, pos));
                pushed += 4;
                pos += 8;
                continue;
            }
        }
        if pos + 3 < total {
            let [setup, ext, hi, lo] = slice4(v, pos);
            if setup.id == X86_INS_MOV
                && (shapes_only || !setup.reloc)
                && setup.text().as_bytes().starts_with(b"mov ax, ")
                && ext.raw.as_slice() == b"\x99"
                && !ext.reloc
                && hi.raw.as_slice() == b"\x52"
                && !hi.reloc
                && lo.raw.as_slice() == b"\x50"
                && !lo.reloc
            {
                args.push(("long", 2, pos));
                pushed += 4;
                pos += 4;
                continue;
            }
        }
        if shapes_only && pos + 3 < total {
            let [setup, add, seg, off] = slice4(v, pos);
            let setup_text = setup.text();
            let base = if setup.id == X86_INS_MOV {
                text_head(&setup_text)
            } else {
                b""
            };
            let regno = match base {
                b"bx" => Some(3),
                b"si" => Some(6),
                b"di" => Some(7),
                _ => None,
            };
            if let Some(reg) = regno {
                if add.id == X86_INS_ADD
                    && text_head(&add.text()) == base
                    && (add.raw.first() == Some(&0x81)
                        || add.raw.first() == Some(&0x83))
                    && add.raw.len() >= 3
                    && add.raw[1] == 0xc0 | reg
                    && seg.id == X86_INS_PUSH
                    && is_push_seg(&seg.text())
                    && off
                        .text()
                        .as_bytes()
                        .strip_prefix(b"push ")
                        .map_or(false, |rest| rest == base)
                {
                    args.push(("far", 2, pos));
                    pushed += 4;
                    pos += 4;
                    continue;
                }
            }
        }
        if pos + 2 < total {
            let setup = at(v, pos);
            let seg = at(v, pos + 1);
            let off = at(v, pos + 2);
            if (setup.id == X86_INS_MOV
                || setup.id == X86_INS_LEA
                || setup.id == X86_INS_LES
                || setup.id == X86_INS_LDS
                || (shapes_only && (setup.id == X86_INS_ADD && !has_pfx(&setup.raw, &[0xF0]))))
                && (shapes_only || !setup.reloc)
                && seg.id == X86_INS_PUSH
                && (shapes_only || !seg.reloc)
                && is_push_seg(&seg.text())
                && off.id == X86_INS_PUSH
                && (shapes_only || !off.reloc)
                && is_push_reg(&off.text())
            {
                args.push(("far", 2, pos));
                pushed += 4;
                pos += 3;
                continue;
            }
        }
        if pos + 1 < total {
            let setup = at(v, pos);
            let push = at(v, pos + 1);
            // TPC emits XOR AX,AX; PUSH AX for a zero Word argument.
            // As in the mixed call scanner, param_arg_text checks the formal.
            let zero = typed && setup.raw == [0x31, 0xc0] && push.raw == [0x50];
            if (setup.id == X86_INS_MOV || zero)
                && (shapes_only || !setup.reloc)
                && push.id == X86_INS_PUSH
                && (shapes_only || !push.reloc)
                && matches!(
                    push.raw.as_slice(),
                    b"\x50" | b"\x53" | b"\x51" | b"\x52" | b"\x56" | b"\x57"
                )
            {
                args.push(("word", 1, pos));
                pushed += 2;
                pos += 2;
                continue;
            }
        }
        if ins.id == X86_INS_PUSH
            && (shapes_only || !ins.reloc)
            && ((ins.raw.starts_with(b"\xff\x36") && ins.raw.len() == 4)
                || ((ins.raw.len() == 3 || ins.raw.len() == 4)
                    && ins.raw.first() == Some(&0xff)
                    && (ins.raw[1] >> 3) & 7 == 6
                    && ((ins.raw[1] & 0xc7) == 0x46
                        || (ins.raw[1] & 0xc7) == 0x86)
                    && (ins.raw.len() == 4 || (ins.raw[1] & 0xc0) == 0x40)))
        {
            args.push(("word", 1, pos));
            pushed += 2;
            pos += 1;
            continue;
        }
        if g_plus && crate::s1b_help::push_immediate(ins).is_some() {
            args.push(("immediate", 1, pos));
            pushed += 2;
            pos += 1;
            continue;
        }
        if shapes_only
            && ins.id == X86_INS_PUSH
            && ((ins.raw.len() == 2 && ins.raw.first() == Some(&0x6a))
                || (ins.raw.len() == 3 && ins.raw.first() == Some(&0x68)))
        {
            args.push(("word", 1, pos));
            pushed += 2;
            pos += 1;
            continue;
        }
        if shapes_only
            && ins.id == X86_INS_PUSH
            && ins.raw.as_slice() == b"\x55"
        {
            args.push(("word", 1, pos));
            pushed += 2;
            pos += 1;
            continue;
        }
        return None;
    }
    None
}

/// `_accel` probes for the L0 twins (free functions: PyO3 allows
/// only one `#[pymethods]` block per class).
#[cfg(feature = "python")]
pub mod probe {
    use pyo3::prelude::*;

    use super as twin;
    use crate::span::{ProbeCtx, SpanView, Val, at};

    #[pyfunction]
    fn adv_chain(view: &SpanView, pos: i64, bytelen: i64) -> Option<i64> {
        twin::adv_chain(&view.insns, pos, bytelen)
    }

    #[pyfunction]
    fn probe_ifield_adjust(view: &SpanView, pos: i64, total: i64) -> (i64, i64) {
        twin::ifield_adjust(&view.insns, pos, total)
    }

    #[pyfunction]
    fn probe_ifield_consumer(
        view: &SpanView,
        pos: i64,
        total: i64,
    ) -> Option<Val> {
        twin::ifield_consumer(&view.insns, pos, total)
            .map(|(a, b, c)| twin::val3(Val::Int(a), Val::Int(b), Val::Int(c)))
    }

    #[pyfunction]
    fn probe_ifield_outer_mul(
        view: &SpanView,
        pos: i64,
        total: i64,
    ) -> Option<Val> {
        twin::ifield_outer_mul(&view.insns, pos, total)
            .map(|(a, b, c)| twin::val3(Val::Int(a), Val::Int(b), Val::Int(c)))
    }

    #[pyfunction]
    fn index_di_load_at(view: &SpanView, pos: i64) -> Option<Val> {
        twin::index_di_load(at(&view.insns, pos)).map(|(s, v)| {
            twin::val2(Val::Str(s.to_string()), Val::Int(v))
        })
    }

    #[pyfunction]
    fn probe_ifield_shifts(
        view: &SpanView,
        pos: i64,
        total: i64,
    ) -> Option<Val> {
        twin::ifield_shifts(&view.insns, pos, total)
            .map(|(a, b)| twin::val2(Val::Int(a), Val::Int(b)))
    }

    #[pyfunction]
    fn word_push_cell(view: &SpanView, index: i64) -> Option<Val> {
        twin::word_push_cell(&view.insns, index).map(|(s, v, k)| {
            twin::val3(
                Val::Str(s.to_string()),
                Val::Int(v),
                Val::Str(k.to_string()),
            )
        })
    }

    #[pyfunction]
    fn probe_lea_str_arm(view: &SpanView, index: i64) -> Option<Val> {
        twin::lea_str_arm(&view.insns, index)
            .map(|(a, b)| twin::val2(Val::Int(a), Val::Int(b)))
    }

    #[pyfunction]
    fn probe_text_file_arm(view: &SpanView, index: i64) -> Option<Val> {
        twin::text_file_arm(&view.insns, index)
            .map(|(a, b)| twin::val2(Val::Int(a), Val::Int(b)))
    }

    #[pyfunction]
    fn word_push_adjust(view: &SpanView, pos: i64) -> (i64, i64, i64) {
        twin::word_push_adjust(&view.insns, pos)
    }

    #[pyfunction]
    fn index_counter_load_at(view: &SpanView, pos: i64) -> Option<Val> {
        twin::index_counter_load(at(&view.insns, pos)).map(|(s, v, z)| {
            twin::val3(Val::Str(s.to_string()), Val::Int(v), Val::Int(z))
        })
    }

    #[pyfunction]
    fn indexed_length_arg(view: &SpanView, index: i64) -> Option<Val> {
        twin::indexed_length_arg(&view.insns, index).map(
            |(folded, stride, (space, ident), length, count)| {
                Val::Tuple(vec![
                    Val::Str("adj".to_string()),
                    Val::Tuple(vec![
                        Val::Str("farray".to_string()),
                        Val::Tuple(vec![
                            Val::Int(folded),
                            Val::Int(stride),
                            Val::Tuple(vec![
                                Val::Str(space.to_string()),
                                Val::Int(ident),
                            ]),
                        ]),
                        Val::Int(0),
                        Val::Str("byte".to_string()),
                    ]),
                    Val::Int(length),
                    Val::Int(count),
                ])
            },
        )
    }

    #[pyfunction]
    fn frame_array_arm(view: &SpanView, index: i64) -> Option<Val> {
        twin::frame_array_arm(&view.insns, index).map(
            |(folded, stride, (space, ident), count)| {
                Val::Tuple(vec![
                    Val::Int(folded),
                    Val::Int(stride),
                    Val::Tuple(vec![
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                    ]),
                    Val::Int(count),
                ])
            },
        )
    }

    #[pyfunction]
    fn str_char_operand(view: &SpanView, index: i64) -> Option<Val> {
        twin::str_char_operand(&view.insns, index).map(
            |((space, ident, adjust), count)| {
                Val::Tuple(vec![
                    Val::Tuple(vec![
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                        Val::Int(adjust),
                    ]),
                    Val::Int(count),
                ])
            },
        )
    }

    #[pyfunction]
    fn ptr_table_arm(view: &SpanView, index: i64) -> Option<Val> {
        twin::ptr_table_arm(&view.insns, index).map(
            |((space, ident, adjust, factor, base), count)| {
                Val::Tuple(vec![
                    Val::Tuple(vec![
                        Val::Str("ptable".to_string()),
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                        Val::Int(adjust),
                        Val::Int(factor),
                        Val::Int(base),
                    ]),
                    Val::Int(count),
                ])
            },
        )
    }

    #[pyfunction]
    fn ifield_chain(
        view: &SpanView,
        index: i64,
        total: i64,
    ) -> Option<Val> {
        twin::ifield_chain(&view.insns, index, total).map(
            |((tag, space, ident, adjust), factor, end)| {
                Val::Tuple(vec![
                    Val::Tuple(vec![
                        Val::Str(tag.to_string()),
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                        Val::Int(adjust),
                    ]),
                    Val::Int(factor),
                    Val::Int(end),
                ])
            },
        )
    }

    #[pyfunction]
    fn word_push_diff(view: &SpanView, pos: i64) -> Option<Val> {
        twin::word_push_diff(&view.insns, pos).map(
            |((space, ident, kind, imm, steps), endpos)| {
                Val::Tuple(vec![
                    Val::Tuple(vec![
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                        Val::Str(kind.to_string()),
                        Val::Int(imm),
                        Val::Int(steps),
                    ]),
                    Val::Int(endpos),
                ])
            },
        )
    }

    #[pyfunction]
    fn ptr_table_field_arm(view: &SpanView, index: i64) -> Option<Val> {
        twin::ptr_table_field_arm(&view.insns, index).map(
            |((space, ident, adjust, factor, base), field, length)| {
                Val::Tuple(vec![
                    Val::Tuple(vec![
                        Val::Str("ptable".to_string()),
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                        Val::Int(adjust),
                        Val::Int(factor),
                        Val::Int(base),
                    ]),
                    Val::Int(field),
                    Val::Int(length),
                ])
            },
        )
    }

    #[pyfunction]
    #[pyo3(signature = (view, ctx, index, paragraph=None, shapes_only=false, pushed_bias=0))]
    fn call_with_args(
        view: &SpanView,
        ctx: &ProbeCtx,
        index: i64,
        paragraph: Option<i64>,
        shapes_only: bool,
        pushed_bias: i64,
    ) -> Option<Val> {
        twin::call_with_args(
            &view.insns,
            ctx,
            index,
            paragraph,
            shapes_only,
            pushed_bias,
        )
        .map(|(target, args, length)| {
            Val::Tuple(vec![
                Val::Int(target),
                Val::List(
                    args.into_iter()
                        .map(|(kind, count, start)| {
                            Val::Tuple(vec![
                                Val::Str(kind.to_string()),
                                Val::Int(count),
                                Val::Int(start),
                            ])
                        })
                        .collect(),
                ),
                Val::Int(length),
            ])
        })
    }

    fn counter4_val(c: twin::Counter4) -> Val {
        twin::counter4_val(c)
    }

    fn table_part_val(
        tag: &str,
        part: (&str, i64, i64, i64, i64),
    ) -> Val {
        twin::table_part_val(tag, part)
    }

    fn push_arg_val(hit: twin::PushArg) -> Val {
        hit.val()
    }

    #[pyfunction]
    fn ifield_scaled(
        view: &SpanView,
        index: i64,
        total: i64,
    ) -> Option<Val> {
        twin::ifield_scaled(&view.insns, index, total).map(
            |(inner, factor, end)| {
                let inner_val = match inner {
                    twin::ScaledInner::Counter(c) => counter4_val(c),
                    twin::ScaledInner::Ifield(c, f, disp) => Val::Tuple(vec![
                        Val::Str("ifield".to_string()),
                        counter4_val(c),
                        Val::Int(f),
                        Val::Int(disp),
                        Val::Int(2),
                    ]),
                };
                Val::Tuple(vec![
                    Val::Tuple(vec![inner_val, Val::Int(factor)]),
                    Val::Int(end),
                ])
            },
        )
    }

    #[pyfunction]
    fn ptr_table_push_arm(view: &SpanView, index: i64) -> Option<Val> {
        twin::ptr_table_push_arm(&view.insns, index).map(
            |(part, field, length)| {
                Val::Tuple(vec![
                    table_part_val("ptable", part),
                    Val::Int(field),
                    Val::Int(length),
                ])
            },
        )
    }

    #[pyfunction]
    fn word_push_arg(view: &SpanView, index: i64) -> Option<Val> {
        twin::word_push_arg(&view.insns, index).map(push_arg_val)
    }

    #[pyfunction]
    fn str_table_eq_cmp(
        view: &SpanView,
        ctx: &ProbeCtx,
        index: i64,
    ) -> Option<Val> {
        twin::str_table_eq_cmp(&view.insns, ctx, index).map(
            |(part, literal, target, length, text)| {
                Val::Tuple(vec![
                    table_part_val("table", part),
                    Val::Int(literal),
                    Val::Int(target),
                    Val::Int(length),
                    Val::Str(text.to_string()),
                ])
            },
        )
    }

    fn ptable7_val(part: (&str, i64, i64, i64, i64, i64)) -> Val {
        twin::ptable7_val(part)
    }

    fn asg_arm_val(arm: twin::AsgArm) -> (Val, Val) {
        match arm {
            twin::AsgArm::Lit(v) => {
                (Val::Str("lit".to_string()), Val::Int(v))
            }
            twin::AsgArm::Mov(v) => {
                (Val::Str("mov".to_string()), Val::Int(v))
            }
            twin::AsgArm::Lea(v) => {
                (Val::Str("lea".to_string()), Val::Int(v))
            }
            twin::AsgArm::Farray(folded, stride, (space, ident)) => (
                Val::Str("farray".to_string()),
                Val::Tuple(vec![
                    Val::Int(folded),
                    Val::Int(stride),
                    Val::Tuple(vec![
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                    ]),
                ]),
            ),
            twin::AsgArm::Ptr(v) => {
                (Val::Str("ptr".to_string()), Val::Int(v))
            }
            twin::AsgArm::Table(part) => (
                Val::Str("table".to_string()),
                table_part_val("table", part),
            ),
            twin::AsgArm::Ptable(part) => (
                Val::Str("ptable".to_string()),
                ptable7_val(part),
            ),
        }
    }

    fn def_src_val(src: twin::DefSrc) -> Val {
        src.val()
    }

    #[pyfunction]
    fn scaled_word_field(view: &SpanView, index: i64) -> Option<Val> {
        twin::scaled_word_field(&view.insns, index).map(
            |(inner, factor, disp, width, count)| {
                let inner_val = match inner {
                    twin::ScaledInner::Counter(c) => counter4_val(c),
                    twin::ScaledInner::Ifield(c, f, d) => Val::Tuple(vec![
                        Val::Str("ifield".to_string()),
                        counter4_val(c),
                        Val::Int(f),
                        Val::Int(d),
                        Val::Int(2),
                    ]),
                };
                Val::Tuple(vec![
                    Val::Tuple(vec![
                        Val::Str("ifield".to_string()),
                        inner_val,
                        Val::Int(factor),
                        Val::Int(disp),
                        Val::Int(width),
                    ]),
                    Val::Int(count),
                ])
            },
        )
    }

    #[pyfunction]
    fn str_operand_arm(view: &SpanView, index: i64) -> Option<Val> {
        twin::str_operand_arm(&view.insns, index).map(|arm| match arm {
            twin::OperandArm::Chain(kind, value) => Val::Tuple(vec![
                Val::Str(kind.to_string()),
                Val::Int(value),
                Val::Int(3),
            ]),
            twin::OperandArm::Table(part, length) => Val::Tuple(vec![
                Val::Str("table".to_string()),
                table_part_val("table", part),
                Val::Int(length),
            ]),
            twin::OperandArm::Ptable(part, length) => Val::Tuple(vec![
                Val::Str("ptable".to_string()),
                ptable7_val(part),
                Val::Int(length),
            ]),
        })
    }

    #[pyfunction]
    fn str_expr_append(
        view: &SpanView,
        ctx: &ProbeCtx,
        index: i64,
    ) -> Option<Val> {
        twin::str_expr_append(&view.insns, ctx, index).map(
            |(part, length)| Val::Tuple(vec![part.val(), Val::Int(length)]),
        )
    }

    #[pyfunction]
    fn str_expr_tail(
        view: &SpanView,
        ctx: &ProbeCtx,
        index: i64,
    ) -> Option<Val> {
        twin::str_expr_tail(&view.insns, ctx, index).map(
            |(dst, maxlen, length)| {
                let (kind, val) = match dst {
                    twin::TailDst::Chain(kind, value) => (
                        Val::Str(kind.to_string()),
                        Val::Int(value),
                    ),
                    twin::TailDst::Table(part) => (
                        Val::Str("table".to_string()),
                        table_part_val("table", part),
                    ),
                    twin::TailDst::Farray(folded, stride, (space, ident)) => (
                        Val::Str("farray".to_string()),
                        Val::Tuple(vec![
                            Val::Int(folded),
                            Val::Int(stride),
                            Val::Tuple(vec![
                                Val::Str(space.to_string()),
                                Val::Int(ident),
                            ]),
                        ]),
                    ),
                    twin::TailDst::Ptable(part) => (
                        Val::Str("ptable".to_string()),
                        ptable7_val(part),
                    ),
                };
                Val::Tuple(vec![
                    kind,
                    val,
                    Val::Int(maxlen),
                    Val::Int(length),
                ])
            },
        )
    }

    #[pyfunction]
    fn lea_str_assign(
        view: &SpanView,
        ctx: &ProbeCtx,
        index: i64,
    ) -> Option<Val> {
        twin::lea_str_assign(&view.insns, ctx, index).map(
            |(src, dst, maxlen, length)| {
                let (src_kind, src_val) = asg_arm_val(src);
                let (dst_kind, dst_val) = asg_arm_val(dst);
                Val::Tuple(vec![
                    src_kind,
                    src_val,
                    dst_kind,
                    dst_val,
                    Val::Int(maxlen),
                    Val::Int(length),
                ])
            },
        )
    }

    #[pyfunction]
    fn str_expr_def(
        view: &SpanView,
        ctx: &ProbeCtx,
        index: i64,
    ) -> Option<Val> {
        twin::str_expr_def(&view.insns, ctx, index).map(|hit| match hit {
            twin::DefHit::Copy(src, temp, length) => Val::Tuple(vec![
                Val::Str("copy".to_string()),
                Val::Int(temp),
                Val::Tuple(vec![def_src_val(src)]),
                Val::Int(length),
            ]),
            twin::DefHit::CopyFn(src, idx, cnt, temp, length) => {
                Val::Tuple(vec![
                    Val::Str("copyfn".to_string()),
                    Val::Int(temp),
                    Val::Tuple(vec![
                        def_src_val(src),
                        push_arg_val(idx),
                        push_arg_val(cnt),
                    ]),
                    Val::Int(length),
                ])
            }
            twin::DefHit::Char(temp, (space, ident, adjust), length) => {
                Val::Tuple(vec![
                    Val::Str("char".to_string()),
                    Val::Int(temp),
                    Val::Tuple(vec![
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                        Val::Int(adjust),
                    ]),
                    Val::Int(length),
                ])
            }
        })
    }

    #[pyfunction]
    #[pyo3(signature = (view, ctx, index, paragraph=None))]
    fn str_chain_arg_call(
        view: &SpanView,
        ctx: &ProbeCtx,
        index: i64,
        paragraph: Option<i64>,
    ) -> Option<Val> {
        twin::str_chain_arg_call(&view.insns, ctx, index, paragraph).map(
            |(target, args, length)| {
                Val::Tuple(vec![
                    Val::Int(target),
                    Val::List(
                        args.into_iter()
                            .map(|(temp, parts)| {
                                Val::Tuple(vec![
                                    Val::Int(temp),
                                    Val::List(parts),
                                ])
                            })
                            .collect(),
                    ),
                    Val::Int(length),
                ])
            },
        )
    }

    #[pyfunction]
    #[pyo3(signature = (view, ctx, index, paragraph=None))]
    fn str_mixed_arg_call(
        view: &SpanView,
        ctx: &ProbeCtx,
        index: i64,
        paragraph: Option<i64>,
    ) -> Option<Val> {
        twin::str_mixed_arg_call(&view.insns, ctx, index, paragraph).map(
            |(target, items, length)| {
                Val::Tuple(vec![
                    Val::Int(target),
                    Val::List(
                        items
                            .into_iter()
                            .map(|item| match item {
                                twin::MixedItem::Chain(temp, parts) => {
                                    Val::Tuple(vec![
                                        Val::Str("chain".to_string()),
                                        Val::Int(temp),
                                        Val::List(parts),
                                    ])
                                }
                                twin::MixedItem::Plain(kind, pushes, start) => {
                                    Val::Tuple(vec![
                                        Val::Str("plain".to_string()),
                                        Val::Str(kind.to_string()),
                                        Val::Int(pushes),
                                        Val::Int(start),
                                    ])
                                }
                            })
                            .collect(),
                    ),
                    Val::Int(length),
                ])
            },
        )
    }

    #[pyfunction]
    fn str_num_call(
        view: &SpanView,
        ctx: &ProbeCtx,
        index: i64,
    ) -> Option<Val> {
        twin::str_num_call(&view.insns, ctx, index).map(
            |(value, (kind, val), maxlen, length)| {
                let value_val = match value {
                    twin::NumValue::AdjustedByte(..) | twin::NumValue::OuterByte(..) => unreachable!("G+ only"),
                    twin::NumValue::Long(hi, lo) => Val::Tuple(vec![
                        Val::Str("long".to_string()),
                        Val::Int(hi),
                        Val::Int(lo),
                    ]),
                    twin::NumValue::Mem(signed, space, ident, size) => {
                        Val::Tuple(vec![
                            Val::Str("mem".to_string()),
                            Val::Bool(signed),
                            Val::Str(space.to_string()),
                            Val::Int(ident),
                            Val::Int(size),
                        ])
                    }
                    twin::NumValue::Indexed(signed, base, slot) => {
                        Val::Tuple(vec![
                            Val::Str("indexed".to_string()),
                            Val::Bool(signed),
                            Val::Int(base),
                            Val::Int(slot),
                        ])
                    }
                    twin::NumValue::Recfield(
                        signed,
                        inner,
                        factor,
                        disp,
                        width,
                    ) => {
                        let inner_val = match inner {
                            twin::ScaledInner::Counter(c) => {
                                counter4_val(c)
                            }
                            twin::ScaledInner::Ifield(c, f, d) => {
                                Val::Tuple(vec![
                                    Val::Str("ifield".to_string()),
                                    counter4_val(c),
                                    Val::Int(f),
                                    Val::Int(d),
                                    Val::Int(2),
                                ])
                            }
                        };
                        Val::Tuple(vec![
                            Val::Str("recfield".to_string()),
                            Val::Bool(signed),
                            Val::Tuple(vec![
                                Val::Str("ifield".to_string()),
                                inner_val,
                                Val::Int(factor),
                                Val::Int(disp),
                                Val::Int(width),
                            ]),
                        ])
                    }
                };
                Val::Tuple(vec![
                    value_val,
                    Val::Tuple(vec![
                        Val::Str(kind.to_string()),
                        Val::Int(val),
                    ]),
                    Val::Int(maxlen),
                    Val::Int(length),
                ])
            },
        )
    }

    #[pyfunction]
    fn str_chain_arm(view: &SpanView, index: i64) -> Option<Val> {
        twin::str_chain_arm(&view.insns, index).map(|(kind, value, len)| {
            Val::Tuple(vec![
                Val::Str(kind.to_string()),
                Val::Int(value),
                Val::Int(len),
            ])
        })
    }

    #[pyfunction]
    fn str_table_arm(view: &SpanView, index: i64) -> Option<Val> {
        twin::str_table_arm(&view.insns, index).map(
            |((space, ident, adjust, factor, base), count)| {
                Val::Tuple(vec![
                    Val::Tuple(vec![
                        Val::Str("table".to_string()),
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                        Val::Int(adjust),
                        Val::Int(factor),
                        Val::Int(base),
                    ]),
                    Val::Int(count),
                ])
            },
        )
    }

    pub fn register(m: &Bound<PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(adv_chain, m)?)?;
        m.add_function(wrap_pyfunction!(probe_ifield_adjust, m)?)?;
        m.add_function(wrap_pyfunction!(probe_ifield_consumer, m)?)?;
        m.add_function(wrap_pyfunction!(probe_ifield_outer_mul, m)?)?;
        m.add_function(wrap_pyfunction!(index_di_load_at, m)?)?;
        m.add_function(wrap_pyfunction!(probe_ifield_shifts, m)?)?;
        m.add_function(wrap_pyfunction!(word_push_cell, m)?)?;
        m.add_function(wrap_pyfunction!(probe_lea_str_arm, m)?)?;
        m.add_function(wrap_pyfunction!(probe_text_file_arm, m)?)?;
        m.add_function(wrap_pyfunction!(word_push_adjust, m)?)?;
        m.add_function(wrap_pyfunction!(index_counter_load_at, m)?)?;
        m.add_function(wrap_pyfunction!(indexed_length_arg, m)?)?;
        m.add_function(wrap_pyfunction!(frame_array_arm, m)?)?;
        m.add_function(wrap_pyfunction!(str_char_operand, m)?)?;
        m.add_function(wrap_pyfunction!(ptr_table_arm, m)?)?;
        m.add_function(wrap_pyfunction!(str_table_arm, m)?)?;
        m.add_function(wrap_pyfunction!(call_with_args, m)?)?;
        m.add_function(wrap_pyfunction!(ifield_chain, m)?)?;
        m.add_function(wrap_pyfunction!(ifield_scaled, m)?)?;
        m.add_function(wrap_pyfunction!(ptr_table_push_arm, m)?)?;
        m.add_function(wrap_pyfunction!(word_push_arg, m)?)?;
        m.add_function(wrap_pyfunction!(str_table_eq_cmp, m)?)?;
        m.add_function(wrap_pyfunction!(scaled_word_field, m)?)?;
        m.add_function(wrap_pyfunction!(str_operand_arm, m)?)?;
        m.add_function(wrap_pyfunction!(str_expr_append, m)?)?;
        m.add_function(wrap_pyfunction!(str_expr_tail, m)?)?;
        m.add_function(wrap_pyfunction!(lea_str_assign, m)?)?;
        m.add_function(wrap_pyfunction!(str_expr_def, m)?)?;
        m.add_function(wrap_pyfunction!(str_chain_arg_call, m)?)?;
        m.add_function(wrap_pyfunction!(str_mixed_arg_call, m)?)?;
        m.add_function(wrap_pyfunction!(str_num_call, m)?)?;
        m.add_function(wrap_pyfunction!(word_push_diff, m)?)?;
        m.add_function(wrap_pyfunction!(ptr_table_field_arm, m)?)?;
        m.add_function(wrap_pyfunction!(str_chain_arm, m)?)?;
        Ok(())
    }
}
