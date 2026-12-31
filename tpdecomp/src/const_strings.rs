//! `const S: string` parameters that the body reads only the length of.
//!
//! TPC passes a `const` string by address and copies nothing. A body that
//! reads only `Length(S)` loads one byte through the address, like a
//! `var B: Byte` would, so parameter recovery sees a var Byte. A caller
//! that passes a string literal (`mov di, lit; push cs; push di`) tells the
//! two apart: a literal is no variable, so the formal is a `const` string.
//! `corpus/synthetic/small/M30.EXE` has `P(const S: string; var N: Word)`.

use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;

use crate::model::ParamSlotMirror;
use crate::s6::MInsn;

/// The type name that marks a `const` string slot. It is no `var` slot and
/// has no copy, so the string temporaries leave it alone.
pub const CONST_STRING: &str = "const string";

/// Whether every access of the slot loads the length byte.
fn reads_length_only(body: &[MInsn], offset: i64) -> bool {
    let mut loads = 0;
    for (index, insn) in body.iter().enumerate() {
        let operands = crate::param_recovery::parameter_operands(insn);
        if !operands.iter().any(|&(at, _)| (offset..offset + 4).contains(&at)) {
            continue;
        }
        let load = insn.mnemonic == "les" && operands == [(offset, 4)];
        if !load || body.get(index + 1).is_none_or(|next| next.raw != [0x26, 0x8a, 0x05] || next.reloc) {
            return false;
        }
        loads += 1;
    }
    loads > 0
}

/// A read-only short string accessed both at index zero and through
/// an index in AX. Require a caller to pass a known string from CS.
pub(crate) fn indexed_string(body: &[MInsn], offset: i64) -> bool {
    let (mut length, mut indexed) = (false, false);
    for (i, insn) in body.iter().enumerate() {
        let operands = crate::param_recovery::parameter_operands(insn);
        if !operands.iter().any(|&(at, _)| (offset..offset + 4).contains(&at)) {
            continue;
        }
        if insn.mnemonic != "les" || operands != [(offset, 4)] { return false; }
        let read = |j| body.get(j).is_some_and(|v: &MInsn| v.raw == [0x26, 0x8a, 0x05] && !v.reloc);
        if read(i + 1) {
            length = true;
        } else if body.get(i + 1).is_some_and(|v| v.raw == [3, 0xf8]) && read(i + 2) {
            indexed = true;
        } else {
            return false;
        }
    }
    length && indexed
}

/// The code offset of a literal pushed as a far pointer at `pos`.
pub(crate) fn literal_at(stream: &[MInsn], pos: usize) -> Option<i64> {
    let [load, segment, offset, ..] = stream.get(pos..)? else { return None };
    let &[0xbf, low, high] = load.raw.as_slice() else { return None };
    (segment.raw == [0x0e] && offset.raw == [0x57] && !load.reloc)
        .then(|| i64::from(u16::from_le_bytes([low, high])))
}

/// Retype var Byte slots read only for their length when every call passes
/// a code literal there.
pub fn retype(
    bodies: &[(i64, &[MInsn])], streams: &[&[MInsn]], slots: &mut IndexMap<i64, Vec<ParamSlotMirror>>,
) {
    let ret_bytes: HashMap<i64, i64> = slots.iter()
        .map(|(&start, slots)| (start, slots.iter().filter(|slot| !slot.is_result).map(|slot| slot.size).sum()))
        .collect();
    let context = crate::span::ProbeCtx {
        helper_names: HashMap::new(), span_starts: slots.keys().copied().collect(), ret_bytes,
        cross_bytes: None,
    };
    // For each slot, whether all its call sites pass a literal.
    let mut literal: HashMap<(i64, usize), bool> = HashMap::new();
    for stream in streams {
        for start in 0..stream.len() {
            let Some((target, args, _)) = crate::m1::call_with_args(stream, &context, start as i64, None, false, 0)
            else { continue };
            let Some(declared) = slots.get(&target) else { continue };
            let declared: Vec<_> = declared.iter().enumerate().filter(|(_, slot)| !slot.is_result).collect();
            if declared.len() != args.len() {
                continue;
            }
            for ((index, _), (kind, _, pos)) in declared.iter().zip(&args) {
                let passed = *kind == "far" && literal_at(stream, *pos as usize).is_some();
                let entry = literal.entry((target, *index)).or_insert(true);
                *entry &= passed;
            }
        }
    }
    let readers: HashSet<_> = bodies.iter().map(|&(start, _)| start).collect();
    for (&(target, index), &all) in &literal {
        if !all || !readers.contains(&target) {
            continue;
        }
        let Some(body) = bodies.iter().find(|(start, _)| *start == target).map(|(_, body)| *body) else { continue };
        let Some(slot) = slots.get_mut(&target).and_then(|slots| slots.get_mut(index)) else { continue };
        if slot.is_var && slot.size == 4 && slot.typename == "Byte" && reads_length_only(body, slot.offset) {
            slot.is_var = false;
            slot.typename = CONST_STRING.into();
        }
    }
}

#[cfg(test)]
mod native_tests {
    use super::*;

    #[test]
    fn indexed_reader_needs_a_length_and_character_load() {
        let code = b"\xc4\x7e\x04\x26\x8a\x05\xc4\x7e\x04\x03\xf8\x26\x8a\x05";
        let mut body = crate::s6::disassemble_rs(code, 0, &Default::default());
        assert!(indexed_string(&body, 4));
        assert!(!indexed_string(&body[2..], 4));
        body[4].raw[1] = 0x88;
        assert!(!indexed_string(&body, 4));
    }

    #[test]
    fn literal_argument_makes_a_length_read_a_const_string() {
        // M30: `procedure P(const S: string; var N: Word); begin N := Length(S) end`.
        let body = crate::s6::disassemble_rs(
            &[0xc4, 0x7e, 0x08, 0x26, 0x8a, 0x05, 0x30, 0xe4, 0xc4, 0x7e, 0x04, 0x26, 0x89, 0x05], 11, &Default::default(),
        );
        // `P('ab', W)` in the main block.
        let main = crate::s6::disassemble_rs(
            &[0xbf, 0x1c, 0x00, 0x0e, 0x57, 0xbf, 0x52, 0x00, 0x1e, 0x57, 0xe8, 0xc5, 0xff], 0x2e, &Default::default(),
        );
        let slot = |offset, typename: &str| ParamSlotMirror {
            offset, size: 4, is_var: true, typename: typename.into(), capacity: None, is_link: false, is_result: false,
        };
        let mut slots = IndexMap::from([(0x0000, vec![slot(8, "Byte"), slot(4, "Word")])]);
        assert_eq!(main[6].branch_target, Some(0));
        retype(&[(0, &body)], &[&main], &mut slots);
        assert_eq!(slots[&0][0].typename, CONST_STRING);
        assert!(!slots[&0][0].is_var);
        assert_eq!(slots[&0][1].typename, "Word");
    }
}
