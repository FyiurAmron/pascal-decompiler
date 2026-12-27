//! Value parameters of an open array type.
//!
//! TPC passes `A: array of T` as the address of the actual and High(A),
//! the address above. The callee copies (High + 1) * SizeOf(T) bytes below
//! its frame and restores SP at the end:
//!
//! ```text
//! mov bx, ss; mov es, bx; mov bx, ds; cld
//! mov ax, [bp + high]; inc ax; <shl ax, 1 per power of two>; mov cx, ax
//! [mov ds, bx; call stack check]       with {$S+}
//! sub sp, cx; [and sp, 0FFFEh]         the AND for one-byte elements
//! mov di, sp; lds si, [bp + high + 2]; mov [bp + high + 2], di
//! mov [bp + high + 4], es; rep movsb; mov ds, bx
//! ```
//!
//! A `var` or `const` open array has no copy, so it stays two plain slots.

use crate::model::ParamSlotMirror;
use crate::s1b::{Engine, RowVerdict};
use crate::s6::MInsn;

/// One copy: the bp offset of High and the element size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenCopy {
    pub high: i64,
    pub element: i64,
}

fn displacement(raw: &[u8]) -> Option<i64> {
    match raw {
        [low] => Some(i64::from(*low as i8)),
        [low, high] => Some(i64::from(i16::from_le_bytes([*low, *high]))),
        _ => None,
    }
}

/// The element type of a copy, by its size.
pub fn element_type(size: i64) -> Option<&'static str> {
    match size {
        1 => Some("Byte"),
        2 => Some("Word"),
        4 => Some("LongInt"),
        _ => None,
    }
}

/// The copy at the start of a body, and the number of instructions it takes.
pub fn prologue(body: &[MInsn]) -> Option<(OpenCopy, usize)> {
    const HEAD: [&[u8]; 4] = [&[0x8c, 0xd3], &[0x8e, 0xc3], &[0x8c, 0xdb], &[0xfc]];
    if body.len() < 16 || body.iter().take(4).zip(HEAD).any(|(insn, raw)| insn.reloc || insn.raw != raw) {
        return None;
    }
    let raw = |at: usize| body.get(at).filter(|insn| !insn.reloc).map(|insn| insn.raw.as_slice());
    let &[0x8b, 0x46, high] = raw(4)? else { return None };
    let high = i64::from(high as i8);
    if raw(5)? != [0x40] {
        return None;
    }
    let mut at = 6;
    let mut shifts = 0;
    while raw(at)? == [0xd1, 0xe0] {
        shifts += 1;
        at += 1;
    }
    if raw(at)? != [0x89, 0xc1] {
        return None;
    }
    at += 1;
    if raw(at)? == [0x8e, 0xdb] {
        // The stack check of the copy, under {$S+}.
        body.get(at + 1)?.far_call?;
        at += 2;
    }
    if raw(at)? != [0x29, 0xcc] {
        return None;
    }
    at += 1;
    let element = 1 << shifts;
    if element == 1 {
        if raw(at)? != [0x83, 0xe4, 0xfe] {
            return None;
        }
        at += 1;
    }
    let pointer = high + 2;
    let tail: [&[u8]; 6] = [
        &[0x89, 0xe7], &[0xc5, 0x76, pointer as u8], &[0x89, 0x7e, pointer as u8],
        &[0x8c, 0x46, (pointer + 2) as u8], &[0xf3, 0xa4], &[0x8e, 0xdb],
    ];
    for expected in tail {
        if raw(at)? != expected {
            return None;
        }
        at += 1;
    }
    (high > 0 && displacement(&[pointer as u8]) == Some(pointer)).then_some((OpenCopy { high, element }, at))
}

/// Declare a copied open array as one parameter in place of its address and
/// High slots.
pub fn retype(body: &[MInsn], slots: &mut Vec<ParamSlotMirror>) {
    let Some((copy, _)) = prologue(body) else { return };
    let Some(element) = element_type(copy.element) else { return };
    let plain = |slot: &ParamSlotMirror, offset, size, typename: &str| {
        slot.offset == offset && slot.size == size && slot.typename == typename
            && !slot.is_var && !slot.is_link && !slot.is_result
    };
    let Some(pointer) = slots.iter().position(|slot| plain(slot, copy.high + 2, 4, "Pointer")) else { return };
    let Some(high) = slots.iter().position(|slot| plain(slot, copy.high, 2, "Word") || plain(slot, copy.high, 2, "Integer"))
    else { return };
    if high != pointer + 1 {
        return;
    }
    slots[pointer] = ParamSlotMirror {
        offset: copy.high, size: 6, is_var: false, typename: format!("array of {element}"),
        capacity: None, is_link: false, is_result: false,
    };
    slots.remove(high);
}

/// The element type of an open array slot.
pub fn open_element(slot: &ParamSlotMirror) -> Option<&str> {
    slot.typename.strip_prefix("array of ").filter(|_| slot.size == 6 && !slot.is_var)
}

/// A named array type with `count` elements, which an actual can take.
pub fn actual_type(count: i64, element: &str) -> String {
    format!("TA{count}{element}")
}

/// The size of an actual type named by `actual_type`.
pub fn actual_size(name: &str) -> Option<i64> {
    let rest = name.strip_prefix("TA")?;
    let digits = rest.find(|byte: char| !byte.is_ascii_digit())?;
    let count: i64 = rest[..digits].parse().ok()?;
    let element = match &rest[digits..] {
        "Byte" => 1, "Word" => 2, "LongInt" => 4, _ => return None,
    };
    Some(count * element)
}

/// Declare the actual types that `lines` name.
pub fn actual_declarations<'a>(lines: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    static NAME: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"(?:\b|_)TA([0-9]+)(Byte|Word|LongInt)\b").unwrap());
    let mut found = indexmap::IndexSet::new();
    for line in lines {
        for capture in NAME.captures_iter(line) {
            let Ok(count) = capture[1].parse::<i64>() else { continue };
            if count > 0 {
                found.insert((count, capture[2].to_owned()));
            }
        }
    }
    found.into_iter().map(|(count, element)| {
        format!("  {} = array[0..{}] of {element};", actual_type(count, &element), count - 1)
    }).collect()
}

impl Engine {
    /// Drop the copy of an open array and the restore of SP before the
    /// epilogue; the declaration makes TPC emit them again.
    pub fn attempt_open_copy(&mut self, pos: i64) -> RowVerdict {
        if !self.ctx.compose || self.insns[pos as usize].addr != self.ctx.body_start {
            return RowVerdict::Next;
        }
        let Some((copy, used)) = prologue(&self.insns[pos as usize..]) else { return RowVerdict::Next };
        if !self.ctx.slots.iter().any(|slot| slot.offset == copy.high && open_element(slot).is_some()) {
            return RowVerdict::Next;
        }
        let stop = pos + used as i64;
        let last = self.insns.len() as i64 - 1;
        let restore = self.ctx.sub_sp == 0 && self.insns.last().is_some_and(|insn| insn.raw == [0x89, 0xec] && !insn.reloc);
        if !restore || last < stop || (pos..stop).chain([last]).any(|at| self.consumed.contains(&at)) {
            return RowVerdict::Next;
        }
        self.consumed.extend((pos..stop).chain([last]));
        self.found.dropped.extend((pos..stop).chain([last]));
        RowVerdict::Commit(stop)
    }
}

#[cfg(all(test, not(feature = "python")))]
mod native_tests {
    use super::*;

    #[test]
    fn open_array_copy_declares_one_parameter() {
        // `procedure P(A: array of Integer)` of `OI`.
        let bytes = [
            0x8c, 0xd3, 0x8e, 0xc3, 0x8c, 0xdb, 0xfc, 0x8b, 0x46, 0x04, 0x40, 0xd1, 0xe0, 0x89, 0xc1, 0x8e,
            0xdb, 0x9a, 0xcd, 0x02, 0x08, 0x00, 0x29, 0xcc, 0x89, 0xe7, 0xc5, 0x76, 0x06, 0x89, 0x7e, 0x06,
            0x8c, 0x46, 0x08, 0xf3, 0xa4, 0x8e, 0xdb,
        ];
        let body = crate::s6::disassemble_rs(&bytes, 0, &Default::default());
        assert_eq!(prologue(&body), Some((OpenCopy { high: 4, element: 2 }, body.len())));
        let slot = |offset, size, typename: &str| ParamSlotMirror {
            offset, size, is_var: false, typename: typename.into(), capacity: None, is_link: false, is_result: false,
        };
        let mut slots = vec![slot(6, 4, "Pointer"), slot(4, 2, "Word")];
        retype(&body, &mut slots);
        assert_eq!(slots, [slot(4, 6, "array of Word")]);
        assert_eq!(actual_declarations(["  P(TA3Word(F0052));"]), ["  TA3Word = array[0..2] of Word;"]);
        assert_eq!(actual_declarations(["  P(V0052_TA3Byte);"]), ["  TA3Byte = array[0..2] of Byte;"]);
        assert_eq!(actual_size("TA3Word"), Some(6));
    }
}
