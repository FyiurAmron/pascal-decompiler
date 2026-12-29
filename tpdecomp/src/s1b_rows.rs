//! S1b-3: shape-row twins (`_span_shapes` table rows).
//!
//! Each row twins one table entry as an `Engine` method,
//! driven by table name through `Engine::step` (dispatch
//! keeps table priority; porting order runs small to
//! large). Matcher-side S1a shapes convert to the
//! render-side twins through small `From` maps.

use std::collections::HashMap;

#[path = "linked_scalars.rs"]
mod linked_scalars;

#[path = "guarded_word_add.rs"]
mod guarded_word_add;
#[path = "captured_counter.rs"]
mod captured_counter;
#[path = "frame_relations.rs"]
mod frame_relations;
#[path = "frame_byte_chain.rs"]
mod frame_byte_chain;
#[path = "word_wrap.rs"]
mod word_wrap;
#[path = "row_guard.rs"]
mod row_guard;
#[path = "flag_word_exit.rs"]
mod flag_word_exit;
#[path = "segment_memory.rs"]
mod segment_memory;
#[path = "port_io.rs"]
mod port_io;
#[path = "command_line.rs"]
mod command_line;
#[path = "frame_scale.rs"]
mod frame_scale;
#[path = "frame_string_literal.rs"]
pub(crate) mod frame_string_literal;
#[path = "field_remainder.rs"]
pub(crate) mod field_remainder;
#[path = "frame_offsets.rs"]
mod frame_offsets;
#[path = "outer_byte_arithmetic.rs"]
pub(crate) mod outer_byte_arithmetic;
#[path = "indexed_buffers.rs"]
mod indexed_buffers;
#[path = "outer_char.rs"]
mod outer_char;
#[path = "outer_string_concat.rs"]
mod outer_string_concat;
#[path = "guarded_append.rs"]
mod guarded_append;
#[path = "guarded_char.rs"]
mod guarded_char;
#[path = "indexed_string_copy.rs"]
mod indexed_string_copy;
#[path = "record_call.rs"]
mod record_call;
#[path = "outer_string.rs"]
mod outer_string;
#[path = "directory_scan.rs"]
mod directory_scan;
#[path = "outer_ordinal_sum.rs"]
mod outer_ordinal_sum;
#[path = "outer_concat.rs"]
mod outer_concat;
#[path = "buffer_flags.rs"]
pub(crate) mod buffer_flags;
#[path = "word_inequality.rs"]
mod word_inequality;
#[path = "literal_call.rs"]
mod literal_call;
#[path = "linked_literal_call.rs"]
mod linked_literal_call;
#[path = "scaled_product.rs"]
mod scaled_product;
#[path = "gplus_write.rs"]
mod gplus_write;
#[path = "far_predicate.rs"]
mod far_predicate;
#[path = "frame_readln.rs"]
pub(crate) mod frame_readln;
#[path = "self_index_call.rs"]
mod self_index_call;
#[path = "linked_buffers.rs"]
mod linked_buffers;
#[path = "forward_pair.rs"]
pub(crate) mod forward_pair;
#[path = "linked_string_tail.rs"]
mod linked_string_tail;
#[path = "matrix_call.rs"]
mod matrix_call;
#[path = "outer_start_for.rs"]
mod outer_start_for;
#[path = "scaled_byte_store.rs"]
mod scaled_byte_store;
#[path = "shifted_rows.rs"]
mod shifted_rows;
#[path = "indexed_file.rs"]
mod indexed_file;
#[path = "typed_file.rs"]
mod typed_file;

#[cfg(test)]
#[path = "frame_char_case_tests.rs"]
mod frame_char_case_tests;

#[cfg(test)]
#[path = "saved_byte_bound_tests.rs"]
mod saved_byte_bound_tests;

#[path = "saved_byte_for.rs"]
mod saved_byte_for;
#[path = "counted_rows.rs"]
mod counted_rows;
#[path = "saved_word_for.rs"]
mod saved_word_for;

use crate::s1a;
use crate::s1b::{Engine, RowVerdict};
use crate::s1b_help::{self, ComputedGroup, ComputedOperand, MoveBufTarget};
use crate::s1b_nest::{StrOperand, TablePart};
use crate::span::{MInsn, has_pfx};

#[cfg(test)]
mod shortint_call_exit_tests {
    use crate::model::ParamSlotMirror;
    use crate::s1b::{Engine, RowVerdict, SpanCtx};
    use crate::s6::disassemble_rs;

    fn scan(skip: u8, value: u8, distance: u8) -> Engine {
        // TPC 7.0: the sibling call pushes its parent's frame before CALL.
        let mut code = vec![
            0x80, 0x7e, 6, value, skip, 10, 0x8b, 0x7e, 4, 0x57,
            0xe8, 0xd3, 0xff, 0xe9, distance, 0,
        ];
        code.extend([0x90; 160]);
        let ctx = SpanCtx {
            slots: vec![ParamSlotMirror {
                offset: 6, size: 2, is_var: false, typename: "ShortInt".into(),
                capacity: None, is_link: false, is_result: false,
            }],
            body_start: 32, body_end: 32 + code.len() as i64,
            ..Default::default()
        };
        Engine::new(disassemble_rs(&code, 32, &Default::default()), ctx, true)
    }

    #[test]
    fn signed_byte_comparison_leaves_call_and_exit_available() {
        for (skip, imm, text) in [(0x75, 0, "= 0"), (0x7d, 0, "< 0"), (0x7c, 255, ">= -1")] {
            let mut e = scan(skip, imm, 160);
            assert!(matches!(e.attempt_param_cond(0), RowVerdict::Commit(2)));
            assert_eq!(e.found.conds[&32], (48, format!("  if A0 {text} then"), 38));
            assert_eq!(e.consumed.len(), 2);
        }
    }

    #[test]
    fn reject_unsigned_jump_reference_or_private_join() {
        let mut reference = scan(0x75, 0, 160);
        reference.ctx.slots[0].is_var = true;
        for mut e in [reference, scan(0x73, 0, 160), scan(0x7d, 0, 140)] {
            assert!(matches!(e.attempt_param_cond(0), RowVerdict::Next));
            assert!(e.consumed.is_empty());
        }
    }
}

#[cfg(test)]
mod parameter_condition_tests {
    use crate::model::ParamSlotMirror;
    use crate::s1b::{Engine, RowVerdict, SpanCtx};
    use crate::s6::disassemble_rs;

    fn engine(code: &[u8], lhs: &str) -> Engine {
        let slot = |offset, kind: &str| ParamSlotMirror {
            offset, size: 2, is_var: false, typename: kind.into(),
            capacity: None, is_link: false, is_result: false,
        };
        let ctx = SpanCtx {
            slots: vec![slot(8, "Integer"), slot(6, lhs)],
            body_end: code.len() as i64,
            ..SpanCtx::default()
        };
        Engine::new(disassemble_rs(code, 0, &Default::default()), ctx, false)
    }

    fn scan(compare: &[u8], lhs: &str, skip: u8) -> Engine {
        // TPC 7.0/7.01: if B >= A (or 25, 200) then X := 3 else Fallback.
        let mut code = compare.to_vec();
        code.extend([0x7c, 8, 0xc7, 6, 0x50, 0, 3, 0, 0xeb, skip, 0x0e, 0xe8, 0xd1, 0xff]);
        engine(&code, lhs)
    }

    #[test]
    fn signed_byte_bounds_keep_separate_assignments() {
        let code = [
            0x80, 0x7e, 6, 0xfd, 0x7d, 4, 0xc6, 0x46, 6, 0xfd,
            0x80, 0x7e, 6, 12, 0x7e, 4, 0xc6, 0x46, 6, 12,
        ];
        let mut e = engine(&code, "Byte");
        assert_eq!(e.attempt_param_cond(0), RowVerdict::Commit(2));
        assert_eq!(e.attempt_param_cond(3), RowVerdict::Commit(5));
        assert_eq!(e.found.conds[&0], (10, "  if ShortInt(A1) < -3 then".into(), 6));
        assert_eq!(e.found.conds[&10], (20, "  if ShortInt(A1) > 12 then".into(), 16));

        let mut indirect = engine(&code, "Byte");
        indirect.ctx.slots[1].is_var = true;
        assert_eq!(indirect.attempt_param_cond(0), RowVerdict::Next);
        assert!(indirect.consumed.is_empty());
    }

    #[test]
    fn signed_parameter_branches() {
        for (compare, rhs, stop) in [
            (&[0x8b, 0x46, 6, 0x3b, 0x46, 8][..], "A0", 3),
            (&[0x83, 0x7e, 6, 25][..], "25", 2),
            (&[0x81, 0x7e, 6, 200, 0][..], "200", 2),
        ] {
            let mut e = scan(compare, "Integer", 4);
            assert!(matches!(e.attempt_param_cond(0), RowVerdict::Commit(n) if n == stop));
            let join = e.ctx.body_end;
            assert_eq!(e.found.conds[&0].1, format!("  if A1 >= {rhs} then"));
            assert_eq!(e.found.elses[&0], (join - 4, join, join - 6));
            assert!(e.consumed.contains(&(stop + 1)));
        }
    }

    #[test]
    fn reject_unsigned_operand_or_bad_join() {
        let pair = [0x8b, 0x46, 6, 0x3b, 0x46, 8];
        for mut e in [scan(&pair, "Word", 4), scan(&pair, "Integer", 3)] {
            assert!(matches!(e.attempt_param_cond(0), RowVerdict::Next));
            assert!(e.consumed.is_empty());
        }
    }
}

#[cfg(test)]
mod boolean_param_tests {
    use crate::model::ParamSlotMirror;
    use crate::s1b::{Engine, RowVerdict, SpanCtx};
    use crate::s6::disassemble_rs;

    #[test]
    fn boolean_parameter_allows_a_nested_exit_before_the_join() {
        let scan = |dest| {
            let code = [
                0x80, 0x7e, 6, 0, 0x74, 9,
                0x80, 0x7e, 0xff, 0, 0x75, 2, 0xeb, dest,
                0x90, 0x90, 0x90,
            ];
            let ctx = SpanCtx {
                slots: vec![ParamSlotMirror {
                    offset: 6, size: 2, is_var: false, typename: "Boolean".into(),
                    capacity: None, is_link: false, is_result: false,
                }],
                body_end: code.len() as i64,
                ..SpanCtx::default()
            };
            Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
        };
        let mut e = scan(3);
        assert_eq!(e.attempt_param_cond(0), RowVerdict::Commit(2));
        assert_eq!(e.found.conds[&0], (15, "  if A0 then".into(), 6));
        let mut past = scan(2);
        assert_eq!(past.attempt_param_cond(0), RowVerdict::Next);
        assert!(past.consumed.is_empty());
    }
}
use crate::x86_ids::{X86_INS_CALL, X86_INS_CMP, X86_INS_DEC, X86_INS_INC, X86_INS_JA, X86_INS_JAE, X86_INS_JB, X86_INS_JBE, X86_INS_JE, X86_INS_JG, X86_INS_JGE, X86_INS_JL, X86_INS_JLE, X86_INS_JMP, X86_INS_JNE, X86_INS_LCALL, X86_INS_LES, X86_INS_MOV, X86_INS_PUSH, X86_INS_XOR};

#[cfg(test)]
mod local_scan_tests {
    use crate::s1b::{Engine, RowVerdict, SpanCtx};

    fn scan(code: &[u8]) -> Engine {
        let mut ctx = SpanCtx { g_plus: true, body_end: code.len() as i64, ..Default::default() };
        ctx.frame_locals.extend([
            (1, ("I".into(), "byte".into())), (2, ("J".into(), "byte".into())),
            (256, ("Text".into(), "string".into())),
        ]);
        Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, true)
    }

    #[test]
    fn empty_string_splits_share_a_join() {
        let mut e = scan(b"\x80\xbe\x00\xff\x00\x74\x05\xfe\x46\xff\xeb\x0f\
            \x80\xbe\x00\xff\x00\x75\x05\xfe\x46\xfe\xeb\x03\xfe\x4e\xfe\x90");
        assert_eq!(e.attempt_local_if(0), RowVerdict::Commit(2));
        assert_eq!(e.attempt_local_if(4), RowVerdict::Commit(6));
        assert_eq!(e.found.conds[&0].1, "  if Text <> '' then");
        assert_eq!(e.found.conds[&12].1, "  if Text = '' then");
        assert_eq!(e.found.elses[&0], (12, 27, 10));
        assert_eq!(e.found.elses[&12], (24, 27, 22));
    }

    #[test]
    fn copy_precedes_the_reload_at_loop_entry() {
        let code = b"\x8a\x46\xff\x88\x46\xfe\x8a\x46\xfe\x50\x58\x75\xf9";
        let mut e = scan(code);
        assert_eq!(e.attempt_byte_copy(0), RowVerdict::Commit(2));
        assert_eq!(e.found.flats[&0].1, ["  J := I;"]);
        for case in 0..3 {
            let mut e = scan(code);
            match case {
                0 => e.jumpers.clear(),
                1 => e.insns[2].raw[2] = 255,
                _ => { e.label_addrs.insert(3); }
            }
            assert_eq!(e.local_counter_copy(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn near_repeat_or_requires_private_jump_and_common_exit() {
        let mut code = vec![0x90; 160];
        code.extend([0x80, 0x7e, 255, 7, 0x74, 9, 0x80, 0x7e, 254, 8, 0x75, 3, 0xe9, 81, 255]);
        for case in 0..3 {
            let mut e = scan(&code);
            e.commit_flat(0, 1, "  P;".into());
            match case {
                0 => e.insns[161].branch_target = Some(172),
                1 => { e.jumpers.insert(172, vec![5]); }
                _ => {
                    assert_eq!(e.attempt_local_repeat_or(160), RowVerdict::Commit(165));
                    assert_eq!(e.found.repeats[&160], (0, 175, "  until (I = 7) or (J <> 8);".into()));
                    continue;
                }
            }
            assert_eq!(e.attempt_local_repeat_or(160), RowVerdict::Next);
            assert!(e.found.repeats.is_empty());
        }
    }
}

#[cfg(test)]
mod repeat_local_long_eq_tests {
    use crate::s1b::{Engine, SpanCtx};

    fn example() -> Engine {
        // Static TPC 7.01: var G: LongInt; procedure P; var I: Integer;
        // begin I := 1; repeat {20 copies of Inc(G)} until I = G end;
        let mut code = [0x83, 6, 0x50, 0, 1, 0x83, 0x16, 0x52, 0, 0].repeat(20);
        code.extend([
            0x8b, 0x46, 0xfe, 0x99, 0x3b, 0x16, 0x52, 0, 0x74, 3, 0xe9, 0x2b, 0xff,
            0x3b, 6, 0x50, 0, 0x74, 3, 0xe9, 0x22, 0xff,
        ]);
        let mut ctx = SpanCtx::default();
        ctx.body_end = code.len() as i64;
        ctx.frame_locals.insert(2, ("I".into(), "integer".into()));
        ctx.variables.insert(0x50, ("G".into(), "longint".into()));
        Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn matches_two_near_back_edges() {
        let mut e = example();
        assert_eq!(e.repeat_local_long_eq(40), Some(48));
        assert_eq!(e.found.repeats.get(&200), Some(&(0, 222, "  until I = G;".into())));
    }

    #[test]
    fn rejects_split_targets_and_external_entry() {
        let mut e = example();
        e.insns[47].branch_target = Some(5);
        assert_eq!(e.repeat_local_long_eq(40), None);
        let mut e = example();
        e.jumpers.entry(e.insns[45].addr).or_default().push(0);
        assert_eq!(e.repeat_local_long_eq(40), None);
        assert!(e.consumed.is_empty());
    }
}

#[cfg(test)]
mod signed_message_guards {
    use super::Engine;
    use crate::s1b::SpanCtx;
    use crate::s6::disassemble_rs;

    fn lift(header: &[u8], segment: u8, exit: bool, shared: bool) -> Option<String> {
        let mut code = header.to_vec();
        code.extend([0xbf, 0x40, 0, segment, 0x57, 0x9a, 1, 0, 2, 0, 0xe9, 128, 0]);
        let join = code.len();
        code.resize(join + 128, 0x90);
        if shared {
            code[join + 126..].copy_from_slice(&[0xeb, 0]);
        }
        if !exit {
            code.push(0x90);
        }
        let mut ctx = SpanCtx::default();
        ctx.body_end = code.len() as i64;
        ctx.variables.insert(32, ("Level".into(), "integer".into()));
        let rows = disassemble_rs(&code, 0, &Default::default());
        let mut engine = Engine::new(rows, ctx, false);
        engine.attempt_num_if(0);
        engine.found.conds.get(&0).map(|row| {
            assert_eq!((row.0, row.2), (join as i64, header.len() as i64));
            row.1.clone()
        })
    }

    #[test]
    fn signed_message_then_exit_or_shared_goto() {
        let small = [0x83, 0x3e, 32, 0, 4, 0x7d, 13];
        let large = [0x81, 0x3e, 32, 0, 0, 2, 0x7e, 13];
        assert_eq!(lift(&small, 0x0e, true, false).as_deref(), Some("  if Level < 4 then"));
        assert_eq!(lift(&large, 0x0e, false, true).as_deref(), Some("  if Level > 512 then"));
        assert_eq!(lift(&large, 0x0e, false, false), None);
        assert_eq!(lift(&small, 0x1e, true, false), None);
    }
}

#[cfg(test)]
mod adjusted_word_guards {
    use crate::s1b::{Engine, RowVerdict, SpanCtx};

    #[test]
    fn long_flag_skip_and_short_empty_string_exit() {
        // TPC 7.01: if Flags[I + 1000] <> 0 then begin
        //   if Names[I - 200] = '' then goto Done; ... end;
        let mut code = vec![
            0x8b, 0x86, 0xfe, 0xfd, 0x05, 0xe8, 3, 0x8b, 0xf8,
            0x80, 0xbd, 0, 0x20, 0, 0x75, 3, 0xe9, 0x88, 0,
            0x8b, 0x86, 0xfe, 0xfd, 0x2d, 200, 0, 0xba, 31, 0, 0xf7, 0xe2,
            0x8b, 0xf8, 0x80, 0xbd, 0, 0x30, 0, 0x75, 2, 0xeb, 124,
        ];
        code.resize(155, 0x90);
        code.extend([0x81, 0xbe, 0xfe, 0xfd, 210, 0, 0x74, 3, 0xe9, 0x56, 0xff, 0x90]);
        let mut ctx = SpanCtx { body_start: 256, body_end: 423, ..Default::default() };
        ctx.frame_locals.insert(514, ("I".into(), "word".into()));
        ctx.variables.insert(0x2000, ("Flags".into(), "table".into()));
        ctx.variables.insert(0x3000, ("Names".into(), "table".into()));
        ctx.table_layouts.insert(0x2000, (2001, 1, "byte".into(), None));
        ctx.table_layouts.insert(0x3000, (11, 31, "string".into(), Some(30)));
        let insns = crate::s6::disassemble_rs(&code, 256, &Default::default());
        let mut engine = Engine::new(insns, ctx, false);
        assert_eq!(engine.attempt_byte_table_goto(0), RowVerdict::Commit(6));
        assert_eq!(engine.found.conds[&256], (411, "  if Flags[I + 1000] <> 0 then".into(), 275));
        assert_eq!(engine.attempt_ifield_zero_store(6), RowVerdict::Commit(14));
        assert_eq!(engine.found.gotos[&275], (422, "  if Names[I - 200] = '' then goto L01A6;".into(), 298));
    }
}

/// TPC leaves a DS string address on the stack across a Word function,
/// then pushes its result, a constant and three frame addresses. The last
/// output may only occur as an address, so it also supplies frame evidence.
pub(crate) fn nested_output_call(v: &[MInsn], ctx: &crate::s1b::SpanCtx)
    -> Option<(i64, i64, i64, [i64; 3])>
{
    let &[0xbf, lo, hi] = v.first()?.raw.as_slice() else { return None };
    let base = i64::from(u16::from_le_bytes([lo, hi]));
    let v = v.get(..22)?;
    let &[0xb8, lo, hi] = v[9].raw.as_slice() else { return None };
    let value = i64::from(u16::from_le_bytes([lo, hi]));
    if v[1].raw != [0x1e] || v[2].raw != [0x57]
        || !matches!(v[3].raw.as_slice(), [0xff, 0x76, _] | [0xff, 0xb6, _, _])
        || !matches!(v[4].raw.as_slice(), [0xb0, _]) || v[5].raw != [0x50] || v[6].raw != [0x0e]
        || v[7].id != X86_INS_CALL || v[8].raw != [0x50] || v[10].raw != [0x50]
        || v[20].raw != [0x0e] || !matches!(v[21].raw.as_slice(), [0xe8, _, _])
        || v.iter().any(|i| i.reloc) || ctx.variables.get(&base)?.1 != "string"
        || ctx.results.get(&v[7].branch_target?)? != "Word"
    {
        return None;
    }
    let target = v[21].branch_target?;
    let slots = ctx.params.get(&target)?;
    if ctx.results.contains_key(&target) || !ctx.spans.contains(&target)
        || slots.iter().any(|s| s.is_result || s.is_link)
        || !slots.iter().map(|s| (s.size, s.is_var, s.typename.as_str())).eq([
            (4, false, "string"), (2, false, "Word"), (2, false, "Word"),
            (4, true, "Byte"), (4, true, "Byte"), (4, true, "Word"),
        ])
    {
        return None;
    }
    let [a, b, w] = [crate::m1::lea_str_arm(v, 11)?.0, crate::m1::lea_str_arm(v, 14)?.0,
                     crate::m1::lea_str_arm(v, 17)?.0];
    if w % 2 != 0 || [a, b].iter().any(|d| (w - 1..=w).contains(d)) {
        return None;
    }
    Some((target, base, value, [a, b, w]))
}

#[cfg(all(test, not(feature = "python")))]
#[path = "../../tests/native_helpers/frame_ord_read.rs"]
mod frame_ord_read;

#[cfg(test)]
mod local_word_count_tests {
    use crate::s1b::{Engine, RowVerdict, SpanCtx};

    #[test]
    fn shared_back_edges_form_one_until_conjunction() {
        let code = [
            0x90, 0x90,
            0x83, 0x7e, 0xfe, 60, 0x73, 0xf8,
            0x83, 0x7e, 0xfc, 24, 0x73, 0xf2,
        ];
        let mut ctx = SpanCtx::default();
        ctx.body_end = code.len() as i64;
        ctx.frame_locals.insert(2, ("Minute".into(), "word".into()));
        ctx.frame_locals.insert(4, ("Hour".into(), "word".into()));
        let mut e = Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false);
        e.label_addrs.insert(8);
        assert_eq!(e.attempt_local_repeat(2), RowVerdict::Next);
        assert!(e.consumed.is_empty());
        e.label_addrs.remove(&8);
        assert_eq!(e.attempt_local_repeat(2), RowVerdict::Commit(6));
        assert_eq!(e.found.repeats[&2], (0, 14, "  until (Minute < 60) and (Hour < 24);".into()));
    }

    fn example() -> Engine {
        // Static TPC 7.01: N := N - 20; repeat ReadLn(F,S); I := I + 1
        // until I = N. Omit the ReadLn calls and shorten the back edge.
        let code = [
            0x8b, 0x46, 0xfe, 0x2d, 20, 0, 0x89, 0x46, 0xfe,
            0x8b, 0x46, 0xfc, 0x40, 0x89, 0x46, 0xfc,
            0x8b, 0x46, 0xfc, 0x3b, 0x46, 0xfe, 0x75, 0xf1,
        ];
        let mut ctx = SpanCtx::default();
        ctx.body_end = code.len() as i64;
        ctx.frame_locals.insert(2, ("N".into(), "word".into()));
        ctx.frame_locals.insert(4, ("I".into(), "word".into()));
        Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn subtract_and_repeat_to_local_bound() {
        let mut e = example();
        assert_eq!(e.attempt_word_self_arith(0), RowVerdict::Commit(3));
        assert_eq!(e.found.flats[&0].1, ["  N := N - 20;"]);
        assert_eq!(e.attempt_word_self_arith(3), RowVerdict::Commit(6));
        assert_eq!(e.attempt_local_repeat(6), RowVerdict::Commit(9));
        assert_eq!(e.found.repeats.get(&16), Some(&(9, 24, "  until I = N;".into())));
    }

    #[test]
    fn reject_other_destination_and_targeted_compare() {
        let mut e = example();
        e.insns[2].raw[2] = 0xfc;
        assert_eq!(e.attempt_word_self_arith(0), RowVerdict::Next);
        e.label_addrs.insert(e.insns[7].addr);
        assert_eq!(e.attempt_local_repeat(6), RowVerdict::Next);
        assert!(e.consumed.is_empty());
    }
}

impl From<&s1a::MoveBufTarget> for MoveBufTarget {
    /// Matcher buffer targets spell render-side (absolute
    /// offsets render numerically, exactly like `{}`).
    fn from(target: &s1a::MoveBufTarget) -> Self {
        match target {
            s1a::MoveBufTarget::Addr(off) => MoveBufTarget::Int(*off),
            s1a::MoveBufTarget::Abs(seg, off) => {
                MoveBufTarget::Pair(*seg, off.to_string())
            }
        }
    }
}

#[cfg(test)]
mod signed_frame_guards {
    use crate::model::ParamSlotMirror;
    use crate::s1b::{Engine, RowVerdict, SpanCtx};

    #[test]
    fn final_private_call_requires_no_link_or_result() {
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 16], body_start: 16, body_end: 19,
            ..Default::default()
        };
        ctx.params.insert(0, vec![]);
        let code = crate::s6::disassemble_rs(&[0xe8, 0xed, 0xff], 16, &Default::default());
        let mut e = Engine::new(code, ctx, false);
        e.ctx.nested_owners.insert(0, 16);
        assert_eq!(e.attempt_near_call(0), RowVerdict::Next);
        e.ctx.nested_owners.clear();
        e.ctx.results.insert(0, "Byte".into());
        assert_eq!(e.attempt_near_call(0), RowVerdict::Next);
        e.ctx.results.clear();
        assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(1));
        assert_eq!(e.found.flats[&16].1, ["  P0000;"]);
    }

    #[test]
    fn adjusted_unsigned_bound_and_store() {
        let build = |suffix: &[u8]| {
            let mut code = vec![0xa0, 0, 1, 0x30, 0xe4, 0x2d, 7, 0];
            code.extend_from_slice(suffix);
            let mut ctx = SpanCtx::default();
            ctx.body_end = code.len() as i64;
            ctx.frame_locals.insert(256, ("Index".into(), "byte".into()));
            ctx.variables.insert(256, ("Limit".into(), "shortint".into()));
            Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false)
        };
        let mut tail = [0x8b, 0xd0, 0x8a, 0x86, 0, 0xff, 0x30, 0xe4, 0x3b, 0xc2, 0x7d, 1, 0x90];
        let mut e = build(&tail);
        assert_eq!(e.adjusted_byte_guard(0), Some(8));
        assert_eq!(e.found.conds[&0].1, "  if Index < Byte(Limit) - 7 then");
        tail[10] = 0x73;
        assert_eq!(build(&tail).adjusted_byte_guard(0), None);
        assert_eq!(build(&[0x88, 0x86, 0, 0xff]).byte_adjust(0),
            Some((4, "  Index := Byte(Limit) - 7;".into())));
    }

    #[test]
    fn signed_bound_boolean_chain() {
        let mut ctx = SpanCtx::default();
        ctx.bundle_rows = true;
        ctx.funct = Some("Boolean".into());
        ctx.spans.push(0);
        ctx.entries.entry(ctx.paragraph).or_default().insert(0, "Fits".into());
        ctx.variables.insert(100, ("Ready".into(), "byte".into()));
        ctx.variables.insert(102, ("Count".into(), "word".into()));
        ctx.variables.insert(104, ("Flags".into(), "integer".into()));
        ctx.slots.push(ParamSlotMirror {
            offset: 6, size: 2, is_var: false, typename: "Word".into(),
            capacity: None, is_link: false, is_result: false,
        });
        let mut code = [
            0x80, 0x3e, 100, 0, 0, 0x74, 34,
            0x8b, 0x46, 6, 0x99, 0x8b, 0xc8, 0x8b, 0xda, 0xa1, 102, 0,
            0x31, 0xd2, 0x3b, 0xd3, 0x7f, 6, 0x7c, 15, 0x3b, 0xc1, 0x72, 11,
            0xa1, 104, 0, 0x25, 1, 0, 0x3d, 1, 0, 0x74, 4,
            0xb0, 0, 0xeb, 2, 0xb0, 1, 0x88, 0x46, 0xff,
        ];
        ctx.body_end = code.len() as i64;
        let lift = |bytes: &[u8]| {
            let insns = crate::s6::disassemble_rs(bytes, 0, &Default::default());
            let mut engine = Engine::new(insns, ctx.clone(), false);
            engine.bounded_boolean_result(0)?;
            Some(engine.found.flats[&0].1.join("\n"))
        };
        assert_eq!(lift(&code).as_deref(), Some(
            "  Fits := (Ready <> 0) and\n    (Count >= Integer(A0)) and\n    ((Flags and 1) = 1);"
        ));
        code[29] = 17;
        assert_eq!(lift(&code), None);
    }

    fn guard(code: &[u8], mut ctx: SpanCtx) -> Option<String> {
        ctx.body_end = code.len() as i64;
        let insns = crate::s6::disassemble_rs(code, 0, &Default::default());
        let mut engine = Engine::new(insns, ctx, false);
        match engine.attempt_local_if(0) {
            RowVerdict::Commit(3) => Some(engine.found.conds[&0].1.clone()),
            RowVerdict::Next => None,
            other => panic!("unexpected guard verdict: {other:?}"),
        }
    }

    #[test]
    fn signed_global_bytes_keep_the_compare_in_al() {
        let sample = |branch, kind: &str| {
            let code = [0xa0, 0, 1, 0x3a, 6, 1, 1, branch, 1, 0x90];
            let mut ctx = SpanCtx::default();
            ctx.g_plus = true;
            ctx.body_end = code.len() as i64;
            ctx.variables.insert(256, ("Count".into(), "byte".into()));
            ctx.variables.insert(257, ("Limit".into(), kind.into()));
            Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false)
        };
        let mut e = sample(0x7e, "shortint");
        assert!(matches!(e.attempt_num_if(0), RowVerdict::Commit(3)));
        assert_eq!(e.found.conds[&0].1, "  if ShortInt(Count) > Limit then");
        let mut e = sample(0x7d, "byte");
        assert_eq!(e.signed_global_byte_guard(0), Some(3));
        assert_eq!(e.found.conds[&0].1, "  if ShortInt(Count) < ShortInt(Limit) then");
        assert_eq!(sample(0x76, "byte").signed_global_byte_guard(0), None);
        assert_eq!(sample(0x7e, "word").signed_global_byte_guard(0), None);
        let mut e = sample(0x7e, "shortint");
        e.jumpers.insert(3, vec![9]);
        assert_eq!(e.signed_global_byte_guard(0), None);
        assert!(e.consumed.is_empty());
    }

    #[test]
    fn signed_local_against_global() {
        let mut ctx = SpanCtx::default();
        ctx.frame_locals.insert(2, ("Count".into(), "word".into()));
        ctx.variables.insert(256, ("Limit".into(), "integer".into()));
        let mut code = [0x8b, 0x46, 0xfe, 0x3b, 6, 0, 1, 0x7e, 1, 0x90];
        assert_eq!(guard(&code, ctx.clone()).as_deref(), Some("  if Integer(Count) > Limit then"));
        code[7] = 0x76;
        assert_eq!(guard(&code, ctx), None);
    }

    #[test]
    fn signed_value_parameters_only() {
        let mut ctx = SpanCtx::default();
        ctx.slots = [10, 8].map(|offset| ParamSlotMirror {
            offset, size: 2, is_var: false, typename: "Integer".into(),
            capacity: None, is_link: false, is_result: false,
        }).to_vec();
        let code = [0x8b, 0x46, 10, 0x3b, 0x46, 8, 0x7e, 1, 0x90];
        assert_eq!(guard(&code, ctx.clone()).as_deref(), Some("  if A0 > A1 then"));
        ctx.slots[1].is_var = true;
        assert_eq!(guard(&code, ctx), None);
    }
}

impl From<&s1a::ComputedOperand> for ComputedOperand {
    /// Matcher operands: immediates stay immediates, every
    /// other tag reads as a variable lookup.
    fn from(op: &s1a::ComputedOperand) -> Self {
        match op {
            s1a::ComputedOperand::Imm(val) => ComputedOperand::Imm(*val),
            s1a::ComputedOperand::Mem(off) => ComputedOperand::Var(*off),
            s1a::ComputedOperand::Byte(off) => ComputedOperand::Var(*off),
        }
    }
}

impl From<&s1a::ComputedValue> for ComputedGroup {
    /// Matcher computed values spell render-side groups.
    fn from(value: &s1a::ComputedValue) -> Self {
        match value {
            s1a::ComputedValue::Shl(off) => ComputedGroup::Shl(*off, 0),
            s1a::ComputedValue::Shl4(off) => ComputedGroup::Shl4(*off, 0),
            s1a::ComputedValue::Inc2(off) => ComputedGroup::Inc2(*off, 0),
            s1a::ComputedValue::Sub(left, right) => ComputedGroup::Sub(
                left.into(),
                right.into(),
                0,
            ),
            s1a::ComputedValue::Mul(left, right, mult) => {
                ComputedGroup::Mul(
                    left.into(),
                    right.into(),
                    *mult,
                    0,
                )
            }
            s1a::ComputedValue::Div(left, right) => ComputedGroup::Div(
                left.into(),
                right.into(),
                0,
            ),
            s1a::ComputedValue::Div1(left, right) => ComputedGroup::Div1(
                left.into(),
                right.into(),
                0,
            ),
            s1a::ComputedValue::Add(left, right) => ComputedGroup::Add(
                left.into(),
                right.into(),
                0,
            ),
            s1a::ComputedValue::Add4(left, right) => ComputedGroup::Add4(
                left.into(),
                right.into(),
                0,
            ),
            s1a::ComputedValue::DxSub(first, second, third) => {
                ComputedGroup::DxSub(
                    first.into(),
                    second.into(),
                    third.into(),
                    0,
                )
            }
            s1a::ComputedValue::DxShl(first, second, third) => {
                ComputedGroup::DxShl(
                    first.into(),
                    second.into(),
                    third.into(),
                    0,
                )
            }
        }
    }
}

/// Set the width on a converted computed group (the matcher
/// carries widths beside the value).
fn with_width(group: ComputedGroup, width: i64) -> ComputedGroup {
    match group {
        ComputedGroup::Shl(off, _) => ComputedGroup::Shl(off, width),
        ComputedGroup::Shl4(off, _) => ComputedGroup::Shl4(off, width),
        ComputedGroup::Inc2(off, _) => ComputedGroup::Inc2(off, width),
        ComputedGroup::Sub(left, right, _) => {
            ComputedGroup::Sub(left, right, width)
        }
        ComputedGroup::Mul(left, right, mult, _) => {
            ComputedGroup::Mul(left, right, mult, width)
        }
        ComputedGroup::Div(left, right, _) => {
            ComputedGroup::Div(left, right, width)
        }
        ComputedGroup::Div1(left, right, _) => {
            ComputedGroup::Div1(left, right, width)
        }
        ComputedGroup::Add(left, right, _) => {
            ComputedGroup::Add(left, right, width)
        }
        ComputedGroup::Add4(left, right, _) => {
            ComputedGroup::Add4(left, right, width)
        }
        ComputedGroup::DxSub(first, second, third, _) => {
            ComputedGroup::DxSub(first, second, third, width)
        }
        ComputedGroup::DxShl(first, second, third, _) => {
            ComputedGroup::DxShl(first, second, third, width)
        }
        ComputedGroup::RandSub(off, imm, _) => {
            ComputedGroup::RandSub(off, imm, width)
        }
        ComputedGroup::LMul(int_off, long_off, _) => {
            ComputedGroup::LMul(int_off, long_off, width)
        }
        ComputedGroup::IncMulSub(int_off, mult, long_off, _) => {
            ComputedGroup::IncMulSub(int_off, mult, long_off, width)
        }
    }
}

impl From<&s1a::WriteGroup> for s1b_help::WriteGroup {
    /// Matcher write groups spell render-side groups. A
    /// `LongStar` has no renderer arm (the original falls
    /// through to None), so it maps to `Unknown`.
    fn from(group: &s1a::WriteGroup) -> Self {
        match group {
            s1a::WriteGroup::WordCall(target, args, width) => {
                s1b_help::WriteGroup::WordCall {
                    target: *target,
                    raw_args: args
                        .iter()
                        .map(|(kind, pushes, start)| {
                            (kind.to_string(), *pushes, *start)
                        })
                        .collect(),
                    width: *width,
                }
            }
            s1a::WriteGroup::FarParam(depth) => {
                s1b_help::WriteGroup::FarParam(*depth)
            }
            s1a::WriteGroup::StrTable(space, ident, adjust, factor, base) => {
                s1b_help::WriteGroup::Table(
                    space.to_string(),
                    *ident,
                    *adjust,
                    *factor,
                    *base,
                )
            }
            s1a::WriteGroup::RealTrunc(_, source, op, literal, width) => {
                s1b_help::WriteGroup::RealTrunc {
                    source_tag: source.0.clone(),
                    source_val: source.1,
                    operator: op.clone(),
                    raw: literal.clone(),
                    width: *width,
                }
            }
            s1a::WriteGroup::Str(seg, off) => {
                s1b_help::WriteGroup::Str(seg.clone(), *off)
            }
            s1a::WriteGroup::FarStr(
                space,
                ident,
                adjust,
                factor,
                base,
                field,
                width,
            ) => s1b_help::WriteGroup::FarStr {
                space: space.to_string(),
                ident: *ident,
                adjust: *adjust,
                factor: *factor,
                base: *base,
                field: *field,
                width: *width,
            },
            s1a::WriteGroup::TableField(
                space,
                ident,
                adjust,
                factor,
                addbase,
                fd,
                width,
                explicit,
            ) => s1b_help::WriteGroup::TableField {
                space: space.to_string(),
                ident: *ident,
                adjust: *adjust,
                factor: *factor,
                addbase: *addbase,
                fd: *fd,
                width: *width,
                explicit: *explicit != 0,
            },
            s1a::WriteGroup::RecField(
                signed,
                inner,
                factor,
                disp,
                width,
                mult,
                wide,
            ) => s1b_help::WriteGroup::RecField {
                signed: *signed,
                part: s1b_help::IfieldPart {
                    counter: s1b_help::IfieldCounter::from_scaled(inner),
                    factor: *factor,
                    disp: *disp,
                    width: *width,
                },
                mult: *mult,
                width: *wide,
            },
            s1a::WriteGroup::CharAt(space, ident, adjust) => {
                s1b_help::WriteGroup::CharAt(
                    space.to_string(),
                    *ident,
                    *adjust,
                )
            }
            s1a::WriteGroup::Char(byte) => {
                // Matcher-built bytes; anything else is
                // unreachable (the original raises there).
                let byte: u8 = (*byte).try_into().unwrap_or_else(
                    |_| panic!("char group byte out of range"),
                );
                s1b_help::WriteGroup::Char(byte)
            }
            s1a::WriteGroup::Long(off, width) => {
                s1b_help::WriteGroup::Long(*off, *width)
            }
            s1a::WriteGroup::WordLong(off, width) => {
                s1b_help::WriteGroup::WordLong(*off, *width)
            }
            s1a::WriteGroup::ByteLong(space, ident, width) => {
                s1b_help::WriteGroup::ByteLong(
                    space.clone(),
                    *ident,
                    *width,
                )
            }
            s1a::WriteGroup::Cbw(off, width) => {
                s1b_help::WriteGroup::Cbw(*off, *width)
            }
            s1a::WriteGroup::Lmul(int_off, long_off, width) => {
                s1b_help::WriteGroup::Computed(ComputedGroup::LMul(
                    *int_off, *long_off, *width,
                ))
            }
            s1a::WriteGroup::RandSub(off, imm, width) => {
                s1b_help::WriteGroup::Computed(ComputedGroup::RandSub(
                    *off, *imm, *width,
                ))
            }
            s1a::WriteGroup::Llocal(depth, extra) => {
                s1b_help::WriteGroup::LLocal(*depth, *extra != 0)
            }
            s1a::WriteGroup::WordLocal(depth, width) => {
                s1b_help::WriteGroup::WordLocal(*depth, *width)
            }
            s1a::WriteGroup::IncMulSub(mem, mult, long, width) => {
                s1b_help::WriteGroup::Computed(
                    ComputedGroup::IncMulSub(*mem, *mult, *long, *width),
                )
            }
            s1a::WriteGroup::Computed(value, width) => {
                s1b_help::WriteGroup::Computed(with_width(
                    value.into(),
                    *width,
                ))
            }
            s1a::WriteGroup::LongStar(_) => s1b_help::WriteGroup::Unknown,
            s1a::WriteGroup::RealTruncX(start, end, width) => {
                s1b_help::WriteGroup::RealTruncX(*start, *end, *width)
            }
        }
    }
}

/// The end address of one instruction (`Insn.end`).
fn insn_end(ins: &MInsn) -> i64 {
    ins.addr + ins.raw.len() as i64
}

/// A push-arg hit as the (kind, value) `_index_text` takes
/// (the hit's own length/count ride along unused).
fn push_arg_kind_val(
    arg: &crate::m1::PushArg,
) -> (&'static str, crate::span::Val) {
    use crate::m1::{Minu, PushArg};
    use crate::span::Val;
    fn minu_val(minu: &Minu) -> Val {
        match minu {
            Minu::Adj((space, ident, val, kind)) => Val::Tuple(vec![
                Val::Str("adj".to_string()),
                Val::Tuple(vec![
                    Val::Str(space.to_string()),
                    Val::Int(*ident),
                    Val::Int(*val),
                    Val::Str(kind.to_string()),
                ]),
            ]),
            Minu::Adj2((space, ident, imm, steps, kind)) => {
                Val::Tuple(vec![
                    Val::Str("adj2".to_string()),
                    Val::Tuple(vec![
                        Val::Str(space.to_string()),
                        Val::Int(*ident),
                        Val::Int(*imm),
                        Val::Int(*steps),
                        Val::Str(kind.to_string()),
                    ]),
                ])
            }
        }
    }
    match arg {
        PushArg::Imm(v) => ("imm", Val::Int(*v)),
        PushArg::Local(depth, _) => ("local", Val::Int(*depth)),
        PushArg::MovGlobal(v, _, _) => ("mov", Val::Int(*v)),
        PushArg::LenArg(folded, stride, (space, ident), _, _) => (
            "adj",
            Val::Tuple(vec![
                Val::Str("farray".to_string()),
                Val::Tuple(vec![
                    Val::Int(*folded),
                    Val::Int(*stride),
                    Val::Tuple(vec![
                        Val::Str(space.to_string()),
                        Val::Int(*ident),
                    ]),
                ]),
                Val::Int(0),
                Val::Str("byte".to_string()),
            ]),
        ),
        PushArg::Adj((space, ident, val, kind), _, _) => (
            "adj",
            Val::Tuple(vec![
                Val::Str(space.to_string()),
                Val::Int(*ident),
                Val::Int(*val),
                Val::Str(kind.to_string()),
            ]),
        ),
        PushArg::Adj2((space, ident, imm, steps, kind), _, _) => (
            "adj2",
            Val::Tuple(vec![
                Val::Str(space.to_string()),
                Val::Int(*ident),
                Val::Int(*imm),
                Val::Int(*steps),
                Val::Str(kind.to_string()),
            ]),
        ),
        PushArg::Sub2(minu, (space, ident), _, _) => (
            "sub2",
            Val::Tuple(vec![
                minu_val(minu),
                Val::Tuple(vec![
                    Val::Str(space.to_string()),
                    Val::Int(*ident),
                ]),
            ]),
        ),
        PushArg::Sub2a(minu, (space, ident), asteps, _, _) => (
            "sub2a",
            Val::Tuple(vec![
                minu_val(minu),
                Val::Tuple(vec![
                    Val::Str(space.to_string()),
                    Val::Int(*ident),
                ]),
                Val::Int(*asteps),
            ]),
        ),
    }
}

impl Engine {
    /// Commit one flat statement over [pos, stop).
    pub(crate) fn commit_flat(&mut self, pos: i64, stop: i64, line: String) {
        let first_addr = self.insns[pos as usize].addr;
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found.flats.insert(first_addr, (end, vec![line]));
    }

    /// Record a slot-vote for the just-cast var-vote, if flippable.
    ///
    /// VsinkVote twin of `_record_slot_vote`: `provisional`
    /// carries only param_arg_text's own Var pushes (i64
    /// offsets, never bools), so the general Val twin's
    /// bool-offset arm cannot fire here.
    fn record_slot_vote(
        provisional: &mut Vec<crate::s1b::VsinkVote>,
        variables: &indexmap::IndexMap<i64, (String, String)>,
        ckey: (i64, i64),
        slot: &crate::model::ParamSlotMirror,
    ) {
        let Some(crate::s1b::VsinkVote::Var(off, kind)) = provisional.last()
        else {
            return;
        };
        if kind != "word" {
            return;
        }
        let off = *off;
        match variables.get(&off) {
            Some((_, entry_kind)) if entry_kind == "integer" => {}
            _ => return,
        }
        if !slot.is_var || slot.typename != "Word" {
            return;
        }
        provisional.push(crate::s1b::VsinkVote::Slot(
            ckey.0,
            ckey.1,
            slot.offset,
            "Integer".to_string(),
            off,
        ));
    }

    /// Render one chain-definer source operand (table, ptable,
    /// or plain source triple) through the string models.
    fn chain_src_text(&mut self, src: &crate::span::Val) -> Option<String> {
        use crate::span::Val;
        let items = match src {
            Val::Tuple(items) => items,
            _ => return None,
        };
        let tag = match items.first() {
            Some(Val::Str(tag)) => tag.as_str(),
            _ => return None,
        };
        if tag == "table" {
            let (space, ident, adjust, factor, base) = match &items[..] {
                [_, Val::Str(space), Val::Int(ident), Val::Int(adjust), Val::Int(factor), Val::Int(base)] => {
                    (space.as_str(), *ident, *adjust, *factor, *base)
                }
                _ => return None,
            };
            return s1b_help::table_source_text(
                &self.ctx,
                space,
                ident,
                adjust,
                factor,
                base,
                None,
            );
        }
        if tag == "ptable" {
            let (space, ident, adjust, factor, base, field) = match &items[..]
            {
                [_, Val::Str(space), Val::Int(ident), Val::Int(adjust), Val::Int(factor), Val::Int(base), Val::Int(field)] => {
                    (
                        space.as_str(),
                        *ident,
                        *adjust,
                        *factor,
                        *base,
                        *field,
                    )
                }
                _ => return None,
            };
            return s1b_help::ptr_table_text(
                &self.ctx,
                space,
                ident,
                adjust,
                factor,
                base,
                field,
                None,
            );
        }
        if tag == "farray" {
            let (folded, stride, space, ident) = match &items[..] {
                [_, Val::Tuple(inner)] => match &inner[..] {
                    [
                        Val::Int(folded),
                        Val::Int(stride),
                        Val::Tuple(counter),
                    ] => match &counter[..] {
                        [Val::Str(space), Val::Int(ident)] => {
                            (*folded, *stride, space.as_str(), *ident)
                        }
                        _ => return None,
                    },
                    _ => return None,
                },
                _ => return None,
            };
            return s1b_help::frame_array_element(
                &self.ctx,
                folded,
                stride,
                space,
                ident,
            );
        }
        let (kind, val) = match &items[..] {
            [Val::Str(kind), Val::Int(val), ..] => (kind.as_str(), *val),
            _ => return None,
        };
        self.str_src_text(kind, &StrOperand::Int(val))
    }

    /// Render one chain argument's parts to `a + b` text.
    fn render_chain_parts(
        &mut self,
        parts: &[crate::span::Val],
    ) -> Option<String> {
        use crate::span::Val;
        let mut rendered = Vec::new();
        for part in parts.iter() {
            let items = match part {
                Val::Tuple(items) => items,
                _ => return None,
            };
            let tag = match items.first() {
                Some(Val::Str(tag)) => tag.as_str(),
                _ => return None,
            };
            if tag == "def" {
                let (core, inputs) = match &items[..] {
                    [_, Val::Str(core), Val::Tuple(inputs)] => {
                        (core.as_str(), inputs)
                    }
                    _ => return None,
                };
                if core == "char" {
                    let (space, ident, adjust) = match &inputs[..] {
                        [Val::Str(space), Val::Int(ident), Val::Int(adjust)] => {
                            (space.as_str(), *ident, *adjust)
                        }
                        _ => return None,
                    };
                    let ctext = if space == "indexed" {
                        s1b_help::char_src_text(
                            &self.ctx,
                            space,
                            ident,
                            0,
                            Some(adjust),
                        )
                    } else {
                        s1b_help::char_src_text(
                            &self.ctx,
                            space,
                            ident,
                            0,
                            None,
                        )
                    };
                    if ctext.is_none() {
                        return None;
                    }
                    rendered.push(ctext.unwrap());
                    continue;
                }
                if core != "copy" && core != "copyfn" {
                    return None;
                }
                let src_text = if core == "copy" {
                    let src = inputs.first()?;
                    self.chain_src_text(src)
                } else {
                    let (src, idx, cnt) = match &inputs[..] {
                        [src, idx, cnt] => (src, idx, cnt),
                        _ => return None,
                    };
                    let src_text = self.chain_src_text(src);
                    let (ikind, ival) = match idx {
                        Val::Tuple(items) => match &items[..] {
                            [Val::Str(kind), val, ..] => (kind.as_str(), val),
                            _ => return None,
                        },
                        _ => return None,
                    };
                    let (ckind, cval) = match cnt {
                        Val::Tuple(items) => match &items[..] {
                            [Val::Str(kind), val, ..] => (kind.as_str(), val),
                            _ => return None,
                        },
                        _ => return None,
                    };
                    let idx_text = self.index_text(ikind, ival, true);
                    let cnt_text = self.index_text(ckind, cval, true);
                    if src_text.is_none()
                        || idx_text.is_none()
                        || cnt_text.is_none()
                    {
                        return None;
                    }
                    Some(format!(
                        "Copy({}, {}, {})",
                        src_text.unwrap(),
                        idx_text.unwrap(),
                        cnt_text.unwrap()
                    ))
                };
                if src_text.is_none() {
                    return None;
                }
                rendered.push(src_text.unwrap());
            } else if tag == "src" {
                let (kind, val) = match &items[..] {
                    [_, Val::Str(kind), Val::Int(val), ..] => (kind.as_str(), *val),
                    _ => return None,
                };
                match self.str_src_text(kind, &StrOperand::Int(val)) {
                    Some(text) => rendered.push(text),
                    None => return None,
                }
            } else if tag == "table" {
                let text = self.chain_src_text(part);
                if text.is_none() {
                    return None;
                }
                rendered.push(text.unwrap());
            } else if tag == "ptable" {
                let text = self.chain_src_text(part);
                if text.is_none() {
                    return None;
                }
                rendered.push(text.unwrap());
            } else {
                return None;
            }
        }
        if rendered.is_empty() {
            return None;
        }
        let mut expr = rendered[0].clone();
        for add in rendered.iter().skip(1) {
            expr = format!("{expr} + {add}");
        }
        Some(expr)
    }

    /// Render one `str_operand_arm` side through str_side_text.
    fn operand_side_text(&self, arm: &crate::m1::OperandArm) -> Option<String> {
        match arm {
            crate::m1::OperandArm::Chain(kind, value) => {
                self.str_side_text(kind, &StrOperand::Int(*value))
            }
            crate::m1::OperandArm::Table(part, _) => {
                self.str_side_text(
                    "table",
                    &StrOperand::Part(TablePart {
                        space: part.0.to_string(),
                        ident: part.1,
                        adjust: part.2,
                        factor: part.3,
                        base: part.4,
                        field: None,
                    }),
                )
            }
            crate::m1::OperandArm::Ptable(part, _) => {
                self.str_side_text(
                    "ptable",
                    &StrOperand::Part(TablePart {
                        space: part.0.to_string(),
                        ident: part.1,
                        adjust: part.2,
                        factor: part.3,
                        base: part.4,
                        field: Some(part.5),
                    }),
                )
            }
        }
    }

    /// Twin of `attempt_new`: `New(P[i])` over a pointer table.
    pub fn attempt_new(&mut self, pos: i64) -> RowVerdict {
        let Some((element, stop)) = self.alloc_shape(pos, false) else {
            return RowVerdict::Next;
        };
        let statement = format!("  New({element});");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        self.commit_flat(pos, stop, statement);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_dispose`.
    pub fn attempt_dispose(&mut self, pos: i64) -> RowVerdict {
        let Some((element, stop)) = self.alloc_shape(pos, true) else {
            return RowVerdict::Next;
        };
        let statement = format!("  Dispose({element});");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        self.commit_flat(pos, stop, statement);
        RowVerdict::Commit(stop)
    }

    // A short guard can skip a message call followed by Exit
    // or a goto shared by several guards. A private jump past the
    // join may instead delimit an else arm.
    fn message_escape(&self, pos: i64, join: i64) -> bool {
        let Some(&end) = self.by_addr.get(&join) else { return false };
        let Some([body @ .., tail]) = self.insns.get(pos as usize + 2..end as usize) else {
            return false;
        };
        let Some(dest) = tail.branch_target else { return false };
        if !matches!(tail.raw.as_slice(), [0xe9, _, _]) || tail.reloc
            || tail.end() != join || dest - join <= 127
            || self.label_addrs.contains(&tail.addr)
            || !(dest == self.ctx.body_end || (self.by_addr.contains_key(&dest)
                && self.jumpers.get(&dest).is_some_and(|sources| sources.len() > 1)))
        {
            return false;
        }
        // A near procedure can receive a frame string via SS:DI.
        // Leave the argument, call and shared goto to their own rows.
        if let [_, _, _, call] = body {
            if let Some((depth, _)) = crate::m1::lea_str_arm(body, 0) {
                return matches!(call.raw.as_slice(), [0xe8, _, _]) && !call.reloc
                    && call.branch_target.is_some_and(|target| self.span_set.contains(&target))
                    && self.ctx.frame_locals.get(&depth).is_some_and(|entry| entry.1 == "string");
            }
        }
        body.last().is_some_and(|i| i.id == X86_INS_LCALL)
            && body.iter().all(|i| i.branch_target.is_none())
            && body.windows(3).any(|w| {
                matches!(w[0].raw.as_slice(), [0xbf, _, _]) && !w[0].reloc
                    && w[1].raw == [0x0e] && w[2].raw == [0x57]
            })
    }

    // `if Status = 0 then ... else goto Done` just before an until test.
    // EB 02 skips the exit, not the test. Keep it as the then-arm tail so
    // no source goto targets the latch and forces a goto-loop rewrite.
    fn status_else_loop_exit(
        &mut self, pos: i64, head: &(String, i64, i64, bool, i64, String, i64, i64),
    ) -> Option<i64> {
        if head.0 != "mem" || head.2 != 0 || !head.3 || head.4 != 1 || head.5 != "jne" {
            return None;
        }
        let otherwise = *self.by_addr.get(&head.6)?;
        if otherwise <= pos + 3 {
            return None;
        }
        let [skip, escape, test, back] =
            self.insns.get(otherwise as usize - 1..otherwise as usize + 3)? else { return None };
        let latch = s1a::local_cmp_cond(&self.insns, otherwise + 1)?;
        if !matches!(self.ctx.variables.get(&head.1)?.1.as_str(), "integer" | "word")
            || !matches!(self.ctx.frame_locals.get(&latch.1)?.1.as_str(), "word" | "integer")
        {
            return None;
        }
        let exit = back.end();
        let first = self.insns[pos as usize].addr;
        if skip.raw != [0xeb, 2] || skip.branch_target != Some(test.addr)
            || escape.raw.first() != Some(&0xeb) || escape.reloc
            || escape.branch_target != Some(exit) || !self.by_addr.contains_key(&exit)
            || latch.4 != 1 || latch.5 != "jne" || latch.6 >= first
            || !self.by_addr.contains_key(&latch.6)
            || self.jumpers.get(&test.addr)?.as_slice() != [skip.addr]
            || self.jumpers.get(&escape.addr)?.as_slice() != [self.insns[pos as usize + 1].addr]
            || self.jumpers.contains_key(&skip.addr) || self.jumpers.contains_key(&back.addr)
            || self.cond_crossed(first, test.addr)
        {
            return None;
        }
        let stop = self.take(pos, head.7)?;
        self.take(otherwise - 1, exit - skip.addr)?;
        // The loop exit is the sole permitted escape from this if/else.
        s1a::check_then_else_body(
            &self.insns, pos, stop - pos, head.6, exit, &self.by_addr,
            &self.label_addrs, &self.jumpers, true,
        )?;
        let cond = s1a::if_cond_text(head.clone(), &self.variables_hm, &self.ctx.prefix)?;
        let header = format!("  if {cond} then");
        if header.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        self.consumed.extend(pos..stop);
        self.consumed.extend([otherwise - 1, otherwise]);
        self.found.conds.insert(first, (test.addr, header, self.insns[stop as usize].addr));
        self.found.elses.insert(first, (escape.addr, test.addr, skip.addr));
        self.found.gotos.insert(escape.addr, (exit, format!("  goto L{exit:04X};"), test.addr));
        Some(stop)
    }

    // JL skips one flag store. Its destination may also be the common
    // case exit; leave the store to the existing Boolean result row.
    fn signed_global_flag_guard(&mut self, pos: i64) -> Option<i64> {
        let [load, cmp, skip, store] = self.insns.get(pos as usize..pos as usize + 4)?
            else { return None };
        let &[0xa1, lo, hi] = load.raw.as_slice() else { return None };
        let depth = self.frame_disp(pos + 1, 0x3b, 0)?;
        let (flag, value, size) = s1a::frame_byte_const(store)?;
        if load.reloc || skip.reloc || (depth <= 128) != (cmp.raw.len() == 3)
            || (flag <= 128) != (size == 4) || value > 1
            || skip.raw != [0x7c, size as u8] || skip.branch_target != Some(store.end())
            || [cmp, skip, store].iter().any(|i| self.jumpers.contains_key(&i.addr))
            || self.take(pos, store.end() - load.addr)? != pos + 4
        {
            return None;
        }
        let addr = i64::from(u16::from_le_bytes([lo, hi]));
        let left = s1b_help::word_ref_text(&self.ctx, "mem", addr, "integer")?;
        let right = s1b_help::word_signed_text(&self.ctx, "frame", -depth, "integer")?;
        let head = ("mem".into(), addr, -depth, false, 2, "jl".into(),
                    store.end(), skip.end() - load.addr);
        self.commit_cond(Some(head), pos, Some(&format!("{left} >= {right}")))
    }

    // TPC promotes Word versus Integer to LongInt. Each signed high
    // comparison can bypass its unsigned low test on success.
    fn bounded_boolean_result(&mut self, pos: i64) -> Option<i64> {
        let rows = self.insns.get(pos as usize..)?;
        let [flag, skip, ..] = rows else { return None };
        let &[0x80, 0x3e, lo, hi, 0] = flag.raw.as_slice() else { return None };
        let addr = |lo, hi| i64::from(u16::from_le_bytes([lo, hi]));
        let name = s1b_help::word_ref_text(&self.ctx, "mem", addr(lo, hi), "byte")?;
        if skip.raw.first() != Some(&0x74) { return None; }
        let result = self.boolean_result_name()?;
        let fail = skip.branch_target?;
        let n = usize::try_from(*self.by_addr.get(&fail)? - pos).ok()?;
        let mut lines = vec![format!("  {result} := ({name} <> 0) and")];
        let tests = rows.get(2..n.checked_sub(4)?)?.chunks_exact(11);
        if tests.len() == 0 || !tests.remainder().is_empty() { return None; }
        for test in tests {
            let [arg, sign, cx, bx, load, zero, high, pass, reject, low, last] = test
                else { return None };
            let &[0x8b, 0x46, disp @ 1..=127] = arg.raw.as_slice() else { return None };
            let &[0xa1, lo, hi] = load.raw.as_slice() else { return None };
            if sign.raw != [0x99] || cx.raw != [0x8b, 0xc8] || bx.raw != [0x8b, 0xda]
                || zero.raw != [0x31, 0xd2] || high.raw != [0x3b, 0xd3]
                || low.raw != [0x3b, 0xc1] || pass.branch_target != Some(last.end())
                || reject.branch_target != Some(fail) || last.branch_target != Some(fail)
            { return None; }
            let op = match (pass.raw.as_slice(), reject.raw.as_slice(), last.raw.as_slice()) {
                ([0x7f, 6], [0x7c, _], [0x72, _]) => ">=",
                ([0x7c, 6], [0x7f, _], [0x77, _]) => "<=",
                _ => return None,
            };
            let left = s1b_help::word_ref_text(&self.ctx, "mem", addr(lo, hi), "word")?;
            let (param, slot) = s1b_help::value_param(&self.ctx, i64::from(disp))?;
            let right = match (slot.size, slot.typename.as_str()) {
                (2, "Integer") => param,
                (2, "Word") => format!("Integer({param})"),
                _ => return None,
            };
            lines.push(format!("    ({left} {op} {right}) and"));
        }
        let [load, mask, cmp, yes, off, join, on, store] = rows.get(n-4..n+4)?
            else { return None };
        let &[0xa1, lo, hi] = load.raw.as_slice() else { return None };
        let &[0x25, bits @ 1..=127, 0] = mask.raw.as_slice() else { return None };
        let value = s1b_help::word_ref_text(&self.ctx, "mem", addr(lo, hi), "integer")?;
        lines.push(format!("    (({value} and {bits}) = {bits});"));
        if cmp.raw != [0x3d, bits, 0] || yes.raw != [0x74, 4] || off.raw != [0xb0, 0]
            || join.raw != [0xeb, 2] || on.raw != [0xb0, 1] || store.raw != [0x88, 0x46, 0xff]
            || lines.iter().any(|line| line.len() > crate::s1b::STATEMENT_CAP)
            || rows[..n+4].iter().any(|i| i.reloc)
            || self.jumpers.iter().any(|(&target, sources)| flag.addr < target
                && target < store.end() && sources.iter().any(|s| !(flag.addr..store.end()).contains(s)))
        { return None; }
        let stop = self.take(pos, store.end() - flag.addr)?;
        self.found.flats.insert(flag.addr, (store.end(), lines));
        self.consumed.extend(pos..stop);
        Some(stop)
    }

    // TPC compares two ShortInts directly in AL. A Byte operand needs
    // a cast to avoid widening the comparison to word width.
    fn signed_global_byte_guard(&mut self, pos: i64) -> Option<i64> {
        let [load, cmp, skip, ..] = self.insns.get(pos as usize..)? else { return None };
        let &[0xa0, a, b] = load.raw.as_slice() else { return None };
        let &[0x3a, 6, c, d] = cmp.raw.as_slice() else { return None };
        if !self.ctx.g_plus || !matches!(skip.raw.as_slice(), [0x7c..=0x7f, 1..=127])
            || self.straight_group(pos, 3)? != pos + 3
        {
            return None;
        }
        let (op, Some("s")) = s1b_help::jcc_skip(skip.id, &skip.raw)? else { return None };
        let left = i64::from(u16::from_le_bytes([a, b]));
        let right = i64::from(u16::from_le_bytes([c, d]));
        let lhs = s1b_help::signed_global_byte(&self.ctx, left)?;
        let rhs = s1b_help::signed_global_byte(&self.ctx, right)?;
        let head = ("reg".into(), left, right, false, 0, skip.mnemonic.clone(),
            skip.branch_target?, skip.end() - load.addr);
        self.commit_cond(Some(head), pos, Some(&format!("{lhs} {op} {rhs}")))
    }

    /// Twin of `attempt_num_if`: weak numeric if header.
    pub fn attempt_num_if(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.bounded_boolean_result(pos) {
            return RowVerdict::Commit(stop);
        }
        if let Some(stop) = self.captured_counter_tail(pos) {
            return RowVerdict::Commit(stop);
        }
        if let Some(stop) = self.signed_global_flag_guard(pos).or_else(|| self.signed_global_byte_guard(pos)) {
            return RowVerdict::Commit(stop);
        }
        if let Some(stop) = self.guarded_word_add(pos) {
            return RowVerdict::Commit(stop);
        }
        let got = std::panic::catch_unwind(|| {
            s1a::num_cond(&self.insns, pos, false)
        })
        .ok()
        .flatten()
        .map(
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
        if let Some(stop) = got.as_ref().and_then(|head| self.status_else_loop_exit(pos, head)) {
            return RowVerdict::Commit(stop);
        }
        // A nonzero status bypasses both
        // unsigned bounds and enters the body directly.
        let range = got.as_ref().and_then(|head| {
            if head.0 != "mem" || head.2 != 0 || !head.3 || head.4 != 1
                || head.5 != "jne" || head.6 != self.insns.get(pos as usize + 6)?.addr
            {
                return None;
            }
            let low = s1a::local_cmp_cond(&self.insns, pos + 2)?;
            let high = s1a::local_cmp_cond(&self.insns, pos + 4)?;
            if low.1 != high.1 || low.6 != high.6 || low.4 != 2 || high.4 != 2
                || low.5 != "jb" || high.5 != "ja" || low.1 <= 128
                || low.2 < 128 || low.2 > high.2 || high.2 >= 0xff80
            {
                return None;
            }
            let (name, kind) = self.ctx.frame_locals.get(&low.1)?;
            if kind != "word" {
                return None;
            }
            let status = s1a::or_rung_text(head.clone(), &self.variables_hm, &self.ctx.prefix)?;
            let cond = format!("({status}) or (({name} >= {}) and ({name} <= {}))", low.2, high.2);
            let full = (high.0.to_string(), high.1, high.2, high.3, high.4,
                        high.5, high.6, head.7 + low.7 + high.7);
            Some((full, cond))
        });
        if let Some((full, cond)) = range {
            if let Some(stop) = self.commit_cond(Some(full), pos, Some(&cond)) {
                return RowVerdict::Commit(stop);
            }
        }
        let escape = got.as_ref().is_some_and(|head| {
            head.0 == "mem" && head.3 && head.4 != 0
                && matches!(head.5.as_str(), "jl" | "jle" | "jg" | "jge")
                && self.message_escape(pos, head.6)
        });
        // A Byte test can skip a nested procedure call followed by Exit.
        // Keep the call and the short jump for their own statement rows.
        let child_exit = got.as_ref().is_some_and(|head| {
            if head.0 != "mem" || !head.3 || head.4 != 0
                || !matches!(head.5.as_str(), "je" | "jne")
                || !self.ctx.variables.get(&head.1).is_some_and(|v| v.1 == "byte")
            {
                return false;
            }
            let Some([link, _, jump, ..]) = self.insns.get(pos as usize + 2..) else {
                return false;
            };
            link.raw == [0x55] && self.unit_link_call(pos + 2).is_some()
                && matches!(jump.raw.as_slice(), [0xeb, 1..=127]) && !jump.reloc
                && jump.end() == head.6 && jump.branch_target == Some(self.ctx.body_end)
                && !self.label_addrs.contains(&jump.addr)
        });
        match self.commit_cond_scoped(got, pos, None, child_exit, escape) {
            Some(stop) => RowVerdict::Commit(stop),
            None => RowVerdict::Next,
        }
    }

    /// Helper fingerprints are offsets within System. A linked entry can
    /// share the offset, including in the same expression as a real helper.
    fn is_helper(&self, call: &MInsn, name: &str) -> bool {
        call.id == X86_INS_LCALL && call.far_call.is_some_and(|(seg, off)| {
            self.ctx.system_seg.is_none_or(|system| system == seg)
                && self.ctx.helpers.get(&off).is_some_and(|shape| shape.name == name)
        })
    }

    /// The low-level matchers only have the offset map. Validate the
    /// helper-only part of the match before absorbing any of its calls.
    pub(crate) fn take_rtl(&self, pos: i64, byte_length: i64) -> Option<i64> {
        let stop = self.take(pos, byte_length)?;
        if self.main_call_has_interior_label(pos, stop) {
            return None;
        }
        s1a::runtime_calls(&self.insns[pos as usize..stop as usize], self.ctx.system_seg).then_some(stop)
    }

    /// Twin of `attempt_randomize`: bare `Randomize;`.
    pub fn attempt_randomize(&mut self, pos: i64) -> RowVerdict {
        if !self.is_helper(crate::span::at(&self.insns, pos), "randomize") {
            return RowVerdict::Next;
        }
        let stop = pos + 1;
        self.commit_flat(pos, stop, "  Randomize;".to_string());
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_dword_copy`.
    pub fn attempt_dword_copy(&mut self, pos: i64) -> RowVerdict {
        let Some((dst, src, _)) = s1a::dword_copy(&self.insns, pos) else {
            return RowVerdict::Next;
        };
        let dst_var = self.ctx.variables.get(&dst);
        let src_var = self.ctx.variables.get(&src);
        if dst_var.is_none_or(|entry| entry.1 != "longint")
            || src_var.is_none_or(|entry| entry.1 != "longint")
        {
            return RowVerdict::Abort;
        }
        let line = format!(
            "  {}{} := {}{};",
            self.ctx.prefix,
            dst_var.unwrap().0,
            self.ctx.prefix,
            src_var.unwrap().0
        );
        self.commit_flat(pos, pos + 4, line);
        RowVerdict::Commit(pos + 4)
    }

    /// Byte globals and Byte(IntegerGlobal) load AL directly. A following ShortInt
    /// conversion belongs to the next expression (tests/native_low_byte_copy.rs).
    fn low_byte_to_local(&self, pos: i64) -> Option<String> {
        let load = self.insns.get(pos as usize)?;
        let [0xa0, lo, hi] = load.raw.as_slice() else { return None };
        let store = self.insns.get(pos as usize + 1)?;
        let depth = self.frame_disp(pos + 1, 0x88, 0)?;
        if load.reloc || self.label_addrs.contains(&store.addr)
            || (depth <= 128) != (store.raw.len() == 3)
            || self.take(pos, store.end() - load.addr)? != pos + 2
        {
            return None;
        }
        let addr = i64::from(u16::from_le_bytes([*lo, *hi]));
        let src = self.ctx.variables.get(&addr)?;
        let (dst, kind) = self.ctx.frame_locals.get(&depth)?;
        if kind != "byte" {
            return None;
        }
        let name = s1b_help::var_text(&self.ctx, addr, src);
        let value = match src.1.as_str() {
            "byte" => name,
            "integer" => format!("Byte({name})"),
            "shortint" if self.ctx.g_plus => format!("Byte({name})"),
            _ => return None,
        };
        let line = format!("  {dst} := {value};");
        (line.len() <= crate::s1b::STATEMENT_CAP).then_some(line)
    }

    // A copy initializes a local counter before the loop reloads it
    // as a byte argument. The back edge must bypass the assignment.
    fn local_counter_copy(&mut self, pos: i64) -> Option<i64> {
        let [load, save, reload, push, ..] = self.insns.get(pos as usize..)? else { return None };
        if !self.ctx.g_plus || load.raw.first() != Some(&0x8a) || push.raw != [0x50]
            || reload.raw.first() != Some(&0x8a) || reload.raw.get(1..) != save.raw.get(1..)
            || !self.jumpers.get(&reload.addr)?.iter().any(|&from| from > reload.addr)
        {
            return None;
        }
        let src = self.frame_disp(pos, 0x8a, 0)?;
        let dst = self.frame_disp(pos + 1, 0x88, 0)?;
        if src == dst || (src <= 128) != (load.raw.len() == 3)
            || (dst <= 128) != (save.raw.len() == 3) { return None; }
        let rhs = self.scalar_local_text(-src, &["byte"])?;
        let lhs = self.scalar_local_text(-dst, &["byte"])?;
        self.far_span(pos, pos + 2)?;
        self.commit_line(pos, pos + 2, format!("  {lhs} := {rhs};"))
    }

    /// Twin of `attempt_byte_copy`.
    pub fn attempt_byte_copy(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.local_counter_copy(pos) {
            return RowVerdict::Commit(stop);
        }
        if let Some(stop) = self.linked_byte_copy(pos) {
            return RowVerdict::Commit(stop);
        }
        if let Some(line) = self.low_byte_to_local(pos) {
            self.commit_flat(pos, pos + 2, line);
            return RowVerdict::Commit(pos + 2);
        }
        let Some((dst, src, _)) = s1a::byte_copy(&self.insns, pos) else {
            return RowVerdict::Next;
        };
        let dst_var = self.ctx.variables.get(&dst);
        let src_var = self.ctx.variables.get(&src);
        if dst_var.is_none_or(|entry| {
            entry.1 != "byte" && entry.1 != "shortint"
        }) || src_var.is_none_or(|entry| {
            entry.1 != "byte" && entry.1 != "shortint"
        }) {
            return RowVerdict::Abort;
        }
        let line = format!(
            "  {}{} := {}{};",
            self.ctx.prefix,
            dst_var.unwrap().0,
            self.ctx.prefix,
            src_var.unwrap().0
        );
        self.commit_flat(pos, pos + 2, line);
        RowVerdict::Commit(pos + 2)
    }

    /// Twin of `attempt_word_copy`.
    pub fn attempt_word_copy(&mut self, pos: i64) -> RowVerdict {
        let Some((dst, src, _)) = s1a::word_copy(&self.insns, pos) else {
            return RowVerdict::Next;
        };
        let dst_var = self.ctx.variables.get(&dst);
        let src_var = self.ctx.variables.get(&src);
        if dst_var.is_none_or(|entry| {
            entry.1 != "word" && entry.1 != "integer"
        }) || src_var.is_none_or(|entry| {
            entry.1 != "word" && entry.1 != "integer"
        }) {
            return RowVerdict::Abort;
        }
        let line = format!(
            "  {}{} := {}{};",
            self.ctx.prefix,
            dst_var.unwrap().0,
            self.ctx.prefix,
            src_var.unwrap().0
        );
        self.commit_flat(pos, pos + 2, line);
        RowVerdict::Commit(pos + 2)
    }

    pub(crate) fn paired_long_target(&self, low: i64, high: i64) -> Option<String> {
        if high != low + 2 || high > 0xfffe { return None }
        if self.ctx.variables.contains_key(&low) {
            return s1b_help::word_ref_text(&self.ctx, "mem", low, "longint");
        }
        self.ctx.long_gaps.contains(&low).then(|| format!("F{low:04X}"))
    }

    // TPC reuses the cleared AX for both halves of a LongInt.
    fn paired_zero_store(&mut self, pos: i64, offset: i64) -> Option<i64> {
        let group = self.insns.get(pos as usize..pos as usize + 3)?;
        let &[0xa3, lo, hi] = group[2].raw.as_slice() else { return None };
        let name = self.paired_long_target(offset, u16::from_le_bytes([lo, hi]).into())?;
        if !self.ctx.g_plus || group[1..].iter().any(|i| self.label_addrs.contains(&i.addr)) {
            return None;
        }
        let stop = self.straight_group(pos, 3)?;
        self.commit_line(pos, stop, format!("  {name} := 0;"))
    }

    /// Twin of `attempt_word_zero`.
    pub fn attempt_word_zero(&mut self, pos: i64) -> RowVerdict {
        let Some((offset, byte_length)) =
            s1a::word_zero_assign(&self.insns, pos)
        else {
            return RowVerdict::Next;
        };
        if let Some(stop) = self.paired_zero_store(pos, offset) {
            return RowVerdict::Commit(stop);
        }
        if self.jumpers.contains_key(&self.insns[pos as usize + 1].addr) {
            return RowVerdict::Next;
        }
        let Some(stop) = self.take(pos, byte_length) else {
            return RowVerdict::Abort;
        };
        let target = self.ctx.variables.get(&offset)
            .filter(|entry| matches!(entry.1.as_str(), "word" | "integer"))
            .map(|entry| s1b_help::var_text(&self.ctx, offset, entry))
            .or_else(|| {
                let entry = self.ctx.variables.get(&offset)?;
                let (count, stride, kind, _) = self.ctx.table_layouts.get(&offset)?;
                if entry.1 != "table" || *count < 1 || *stride != 2
                    || !matches!(kind.as_str(), "integer" | "word")
                {
                    return None;
                }
                let prefix = if self.ctx.local_tables.contains(&offset) { "" } else { &self.ctx.prefix };
                Some(format!("{prefix}{}[0]", entry.0))
            })
            .or_else(|| {
                let (name, kind, _) = s1b_help::record_field_at(&self.ctx, offset)?;
                matches!(kind.as_str(), "word" | "integer").then_some(name)
            });
        let Some(target) = target else {
            return RowVerdict::Skip;
        };
        self.commit_flat(pos, stop, format!("  {target} := 0;"));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_long_div`.
    pub fn attempt_long_div(&mut self, pos: i64) -> RowVerdict {
        let Some((dst, src, byte_length)) =
            s1a::long_div_assign(&self.insns, pos, &self.helper_names)
        else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let dentry = self.ctx.variables.get(&dst);
        let sentry = self.ctx.variables.get(&src);
        if stop.is_none()
            || dentry.is_none_or(|entry| entry.1 != "longint")
            || sentry.is_none_or(|entry| entry.1 != "integer")
        {
            return RowVerdict::Skip;
        }
        let stop = stop.unwrap();
        let dst_text =
            s1b_help::var_text(&self.ctx, dst, dentry.unwrap());
        let src_text =
            s1b_help::var_text(&self.ctx, src, sentry.unwrap());
        self.commit_flat(
            pos,
            stop,
            format!("  {dst_text} := {dst_text} div {src_text};"),
        );
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_move`.
    pub fn attempt_move(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.adjacent_buffer_assignment(pos) {
            return RowVerdict::Commit(stop);
        }
        if let Some(stop) = self.indexed_transfer(pos, false) {
            return RowVerdict::Commit(stop);
        }
        let Some((src_kind, src_target, dst_kind, dst_target, count, byte_length)) =
            s1a::move_call(&self.insns, pos, &self.helper_names)
        else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        if stop.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let src_text = s1b_help::move_buf_text(
            &self.ctx,
            src_kind,
            &MoveBufTarget::from(&src_target),
        );
        let dst_text = s1b_help::move_buf_text(
            &self.ctx,
            dst_kind,
            &MoveBufTarget::from(&dst_target),
        );
        if src_text.is_none() || dst_text.is_none() {
            return RowVerdict::Abort;
        }
        self.commit_flat(
            pos,
            stop,
            format!(
                "  Move({}, {}, {count});",
                src_text.unwrap(),
                dst_text.unwrap()
            ),
        );
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_real_if`.
    pub fn attempt_real_if(&mut self, pos: i64) -> RowVerdict {
        let mut views = indexmap::IndexMap::new();
        let Some((left, right, relation, stop, header_stop)) =
            s1b_help::real_cmp_at(
                &mut self.ctx,
                &self.insns,
                pos,
                &self.helper_names,
            ).or_else(|| self.indexed_real_cmp(pos, &mut views))
        else {
            return RowVerdict::Next;
        };
        let target =
            crate::span::at(&self.insns, stop - 1).branch_target;
        if target.is_none_or(|t| t <= header_stop) {
            return RowVerdict::Next;
        }
        let target = target.unwrap();
        if target != self.ctx.body_end && !self.by_addr.contains_key(&target)
        {
            return RowVerdict::Abort;
        }
        let statement = format!("  if {left} {relation} {right} then");
        let statement = if views.is_empty() {
            if statement.len() > crate::s1b::STATEMENT_CAP {
                return RowVerdict::Abort;
            }
            statement
        } else {
            let Some(header) = crate::s1b_real_index::fold_indexed_real(statement) else {
                return RowVerdict::Abort;
            };
            header
        };
        let first_addr = self.insns[pos as usize].addr;
        self.ctx.index_views.extend(views);
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found
            .conds
            .insert(first_addr, (target, statement, header_stop));
        RowVerdict::Commit(stop)
    }

    /// The variable that three word stores, low word first, fill with a
    /// Real. `words` says how each word is stored: (opcode, modrm with the
    /// register, immediate length). Returns (name, the six bytes when they
    /// are immediates).
    fn real_store_target(&self, at: i64, immediate: bool) -> Option<(String, Vec<u8>)> {
        let three = self.insns.get(at as usize..at as usize + 3)?;
        let mut cells = Vec::with_capacity(3);
        let mut bytes = Vec::with_capacity(6);
        for (insn, register) in three.iter().zip([0u8, 3, 2]) {
            if insn.reloc {
                return None;
            }
            let (space, offset, value) = match (immediate, insn.raw.as_slice()) {
                (false, &[0xa3, low, high]) if register == 0 => ("mem", i64::from(u16::from_le_bytes([low, high])), None),
                (false, &[0x89, modrm, low, high]) if modrm == 0x06 | register << 3 => {
                    ("mem", i64::from(u16::from_le_bytes([low, high])), None)
                }
                (false, &[0x89, modrm, disp]) if modrm == 0x46 | register << 3 => ("frame", i64::from(disp as i8), None),
                (false, &[0x89, modrm, low, high]) if modrm == 0x86 | register << 3 => {
                    ("frame", i64::from(i16::from_le_bytes([low, high])), None)
                }
                (true, &[0xc7, 0x06, low, high, a, b]) => ("mem", i64::from(u16::from_le_bytes([low, high])), Some([a, b])),
                (true, &[0xc7, 0x46, disp, a, b]) => ("frame", i64::from(disp as i8), Some([a, b])),
                _ => return None,
            };
            cells.push((space, offset));
            bytes.extend(value.into_iter().flatten());
        }
        let (space, low) = cells[0];
        if cells[1] != (space, low + 2) || cells[2] != (space, low + 4) {
            return None;
        }
        let name = if space == "mem" {
            let entry = self.ctx.variables.get(&low).filter(|entry| entry.1 == "real")?;
            s1b_help::var_text(&self.ctx, low, entry)
        } else if low > 0 {
            let (name, slot) = s1b_help::value_param(&self.ctx, low)?;
            (slot.typename == "Real").then_some(name)?
        } else if low == -6 && self.ctx.funct.as_deref() == Some("Real") {
            let own = self.ctx.spans.iter().copied().filter(|&start| start <= self.ctx.body_start).max()?;
            s1b_help::own_name(&self.ctx, own)
        } else {
            return None;
        };
        Some((name, bytes))
    }

    /// `R := <Real expression>` and `R := <literal>` for a Real global, a
    /// Real value parameter or the result of a Real function (probes RP and
    /// FUNC). The data model of the Python
    /// implementation has no Real variable, so only program code reaches it.
    pub fn attempt_real_store(&mut self, pos: i64) -> RowVerdict {
        if self.ctx.g_plus && (self.ctx.bundle_rows || self.ctx.compose) {
            if let Some((line, stop)) = self.indexed_real_assignment(pos) {
                self.commit_flat(pos, stop, line);
                return RowVerdict::Commit(stop);
            }
        }
        if !self.ctx.compose {
            return RowVerdict::Next;
        }
        let first_addr = self.insns[pos as usize].addr;
        let mut found = self.real_store_target(pos, true)
            .map(|(name, bytes)| (name, s1b_help::real_literal(&bytes), pos + 3));
        if found.is_none() {
            for (text, mid, _) in self.real_parses_cached(pos) {
                if let Some((name, _)) = self.real_store_target(mid, false) {
                    found = Some((name, text, mid + 3));
                    break;
                }
            }
        }
        let Some((name, text, stop)) = found else { return RowVerdict::Next };
        let statement = format!("  {name} := {text};");
        if statement.len() > crate::s1b::STATEMENT_CAP || (pos..stop).any(|n| self.consumed.contains(&n))
            || self.main_call_has_interior_label(pos, stop)
        {
            return RowVerdict::Next;
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found.flats.insert(first_addr, (end, vec![statement]));
        RowVerdict::Commit(stop)
    }

    fn write_shape(&self, pos: i64) -> Option<(i64, Vec<s1a::WriteGroup>, bool, i64)> {
        s1a::write_stmt_in_segment(
            &self.insns,
            pos,
            &self.helper_names,
            Some(&self.span_set),
            Some(&self.probe_ctx.ret_bytes),
            Some(self.ctx.paragraph),
            self.probe_ctx.cross_bytes.as_ref(),
            self.ctx.system_seg,
        )
    }

    /// Twin of `attempt_write`.
    pub fn attempt_write(&mut self, pos: i64) -> RowVerdict {
        if self.ctx.g_plus {
            if let Some(stop) = self.gplus_write(pos) {
                return RowVerdict::Commit(stop);
            }
        }
        let Some((file_off, groups, is_writeln, byte_length)) = self.write_shape(pos) else {
            return RowVerdict::Next;
        };
        // A WordCall argument may itself call a user function. Validate
        // the surrounding RTL transfers in the matcher, not as one block.
        let stop = self.take(pos, byte_length).filter(|&end| !self.main_call_has_interior_label(pos, end));
        let rendered: Vec<s1b_help::WriteGroup> =
            groups.iter().map(s1b_help::WriteGroup::from).collect();
        let statement = match stop {
            Some(_) => s1b_help::render_write(
                &mut self.ctx,
                file_off,
                &rendered,
                is_writeln,
                &self.insns,
                &mut self.found.order,
                &self.standard_files,
                &self.helper_names,
            ),
            None => None,
        };
        if statement.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let first_addr = self.insns[pos as usize].addr;
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let cost = 0.54 + groups.iter().map(|group| match group {
            s1a::WriteGroup::Str(..) | s1a::WriteGroup::StrTable(..) | s1a::WriteGroup::FarStr(..) => 7.51,
            s1a::WriteGroup::Char(..) | s1a::WriteGroup::CharAt(..) => 5.0,
            _ => 9.0,
        }).sum::<f64>();
        self.found.write_costs.insert(first_addr, cost);
        self.found.flats.insert(first_addr, (end, statement.unwrap()));
        RowVerdict::Commit(stop)
    }

    /// Boolean inversion on a byte cell.
    fn boolean_toggle(&self, pos: i64) -> Option<(i64, String)> {
        let seq = self.insns.get(pos as usize..pos as usize + 5)?;
        if seq[1].raw != [0xb0, 0] || seq[2].raw != [0x75, 1] || seq[3].raw != [0x40]
            || seq[2].branch_target != Some(seq[4].addr) || seq.iter().any(|i| i.reloc)
        {
            return None;
        }
        let (scope, key) = match (seq[0].raw.as_slice(), seq[4].raw.as_slice()) {
            ([0x80, 0x3e, lo, hi, 0], [0xa2, a, b]) if lo == a && hi == b =>
                ("global", i64::from(u16::from_le_bytes([*lo, *hi]))),
            ([0x80, 0x7e, d, 0], [0x88, 0x46, a]) if d == a && *d >= 128 =>
                ("local", -i64::from(*d as i8)),
            ([0x80, 0xbe, lo, hi, 0], [0x88, 0x86, a, b]) if lo == a && hi == b => {
                let depth = -i64::from(i16::from_le_bytes([*lo, *hi]));
                if depth <= 128 {
                    return None;
                }
                ("local", depth)
            }
            _ => return None,
        };
        let name = s1b_help::widen_name(&self.ctx, scope, key, &["byte", "shortint"])?;
        Some((pos + 5, format!("  Boolean({name}) := not Boolean({name});")))
    }

    /// Twin of `_byte_adjust`.
    fn adjusted_byte_expr(&self, pos: i64) -> Option<(usize, String)> {
        let seq = self.insns.get(pos as usize..)?;
        if seq.get(1)?.raw != [0x30, 0xe4] {
            return None;
        }
        let load = &seq[0].raw;
        let (scope, key) = s1a::widen_operand(load, true, false)?;
        if scope == "param" || (scope == "local" && load.len() == 4 && key <= 128) {
            return None;
        }
        let op = seq.get(2)?.raw.as_slice();
        let (sign, amount, store) = match op {
            [0x40] | [0x48] => {
                let n = if seq.get(3)?.raw.as_slice() == op { 2 } else { 1 };
                (if op[0] == 0x40 { "+" } else { "-" }, n, 2 + n)
            }
            [0x05, n, 0] if *n >= 3 => ("+", *n as usize, 3),
            [0x2d, n, 0] if *n >= 3 => ("-", *n as usize, 3),
            _ => return None,
        };
        let name = s1b_help::widen_name(&self.ctx, scope, key, &["byte"]).or_else(|| {
            s1b_help::widen_name(&self.ctx, scope, key, &["shortint"])
                .map(|name| format!("Byte({name})"))
        })?;
        Some((store, format!("{name} {sign} {amount}")))
    }

    // TPC saves the adjusted bound in DX, then compares in signed
    // word precision: the subtraction can produce a negative bound.
    fn adjusted_byte_guard(&mut self, pos: i64) -> Option<i64> {
        let (save, bound) = self.adjusted_byte_expr(pos)?;
        let seq = self.insns.get(pos as usize..)?;
        let [dx, load, widen, cmp, jump] = seq.get(save..save + 5)? else { return None };
        if dx.raw != [0x8b, 0xd0] || widen.raw != [0x30, 0xe4]
            || cmp.raw != [0x3b, 0xc2] || !matches!(jump.raw.as_slice(), [0x7d, 1..=127])
            || seq[..save + 5].iter().any(|i| i.reloc)
            || seq[1..save + 5].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let ("local", depth) = s1a::widen_operand(&load.raw, true, false)? else { return None };
        if depth <= 128 && load.raw.len() == 4 { return None }
        let left = s1b_help::widen_name(&self.ctx, "local", depth, &["byte"])?;
        self.commit_word_guard(pos, pos as usize + save + 4, &format!("{left} < {bound}"))
    }

    fn byte_adjust(&self, pos: i64) -> Option<(i64, String)> {
        let (store, expr) = self.adjusted_byte_expr(pos)?;
        let seq = self.insns.get(pos as usize..)?;
        let last = seq.get(store)?;
        if seq[..=store].iter().any(|i| i.reloc) {
            return None;
        }
        let (dst, offset) = match last.raw.as_slice() {
            [0xa2, lo, hi] => ("global", i64::from(u16::from_le_bytes([*lo, *hi]))),
            [0x88, 0x46, disp] if *disp >= 128 => ("local", -i64::from(*disp as i8)),
            [0x88, 0x86, lo, hi] => {
                let depth = -i64::from(i16::from_le_bytes([*lo, *hi]));
                if depth <= 128 {
                    return None;
                }
                ("local", depth)
            }
            _ => return None,
        };
        // XOR AH,AH widens an unsigned read even when the low byte is
        // written back to a ShortInt. Inc(S) would update memory directly.
        let target = s1b_help::widen_name(&self.ctx, dst, offset, &["byte"]).or_else(|| {
            if dst != "global" || s1a::widen_operand(&seq[0].raw, true, false)? != (dst, offset) {
                return None;
            }
            s1b_help::widen_name(&self.ctx, dst, offset, &["shortint"])
        })?;
        Some((pos + store as i64 + 1, format!("  {target} := {expr};")))
    }

    // TPC 7.0/7.01 sign-extend the counter for addition, then reload
    // the stored low byte for the unsigned comparison (native_signed_step).
    fn signed_step_backedge(&mut self, pos: i64) -> Option<i64> {
        let rows = self.insns.get(pos as usize..pos as usize + 8)?;
        if rows[1].raw != [0x98] || rows[2].raw != [0x40]
            || rows[4].raw != rows[0].raw || rows[6].raw != [0x74, 3]
            || !matches!(rows[7].raw.as_slice(), [0xe9, _, _])
            || rows.iter().any(|i| i.reloc)
        {
            return None;
        }
        let depth = self.frame_disp(pos, 0x8a, 0)?;
        let limit = self.frame_disp(pos + 5, 0x3a, 0)?;
        let (counter, kind) = self.ctx.frame_locals.get(&depth)?;
        let (bound, bound_kind) = self.ctx.frame_locals.get(&limit)?;
        let signed = match kind.as_str() {
            "shortint" => counter.clone(),
            "byte" => format!("ShortInt({counter})"),
            _ => return None,
        };
        if bound_kind != "byte"
            || self.frame_disp(pos + 3, 0x88, 0)? != depth
            || [(0usize, depth), (3, depth), (5, limit)].iter()
                .any(|&(i, d)| rows[i].raw.len() == 4 && d <= 128)
        {
            return None;
        }
        let target = rows[7].branch_target?;
        let end = rows[7].end();
        if rows[6].branch_target != Some(end) || end - target <= 129
            || !self.found.flats.contains_key(&target)
            || (rows[0].addr + 1..end).any(|a| self.jumpers.contains_key(&a))
            || self.take(pos, end - rows[0].addr)? != pos + 8
        {
            return None;
        }
        let step = format!("  {counter} := {signed} + 1;");
        let branch = format!("  if Byte({counter}) <> {bound} then goto L{target:04X};");
        if step.len().max(branch.len()) > crate::s1b::STATEMENT_CAP {
            return None;
        }
        self.found.gotos.insert(rows[4].addr, (target, branch, end));
        self.consumed.extend(pos + 4..pos + 8);
        self.commit_flat(pos, pos + 4, step);
        Some(pos + 8)
    }

    /// Twin of `attempt_byte_self_arith`.
    pub fn attempt_byte_self_arith(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.adjusted_byte_guard(pos) {
            return RowVerdict::Commit(stop);
        }
        if let Some(stop) = self.signed_step_backedge(pos) {
            return RowVerdict::Commit(stop);
        }
        let hit = std::panic::catch_unwind(|| {
            s1a::byte_self_arith(&self.insns, pos)
        })
        .ok()
        .flatten();
        let Some((offset, oper, arg, byte_length)) = hit else {
            let boolean = self.boolean_toggle(pos).or_else(|| self.word_inequality(pos));
            let has_skip = boolean.is_some();
            let Some((stop, line)) = boolean.or_else(|| self.byte_adjust(pos)) else {
                return RowVerdict::Next;
            };
            let start = self.insns[pos as usize].addr;
            let end = self.insns[stop as usize - 1].end();
            if self.take(pos, end - start) != Some(stop)
                || line.len() > crate::s1b::STATEMENT_CAP
                || (start + 1..end).any(|addr| self.jumpers.get(&addr).is_some_and(|sources| {
                    !(has_skip && addr == self.insns[stop as usize - 1].addr
                        && sources.as_slice() == [self.insns[stop as usize - 3].addr])
                }))
            {
                return RowVerdict::Skip;
            }
            self.commit_flat(pos, stop, line);
            return RowVerdict::Commit(stop);
        };
        let stop = self.take(pos, byte_length);
        let target = match stop {
            Some(_) => s1b_help::byte_target(&self.ctx, offset),
            None => None,
        };
        if stop.is_none() || target.is_none() {
            return RowVerdict::Skip;
        }
        let stop = stop.unwrap();
        let target = target.unwrap();
        let entry = self.ctx.variables.get(&offset);
        let cast =
            if entry.is_some_and(|entry| entry.1 == "shortint") {
                ""
            } else {
                "ShortInt("
            };
        let close = if cast.is_empty() { "" } else { ")" };
        self.commit_flat(
            pos,
            stop,
            format!("  {target} := {cast}{target}{close} {oper} {arg};"),
        );
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_fillchar`.
    pub fn attempt_fillchar(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.indexed_transfer(pos, true) {
            return RowVerdict::Commit(stop);
        }
        let Some((dst_kind, dst_target, count, value, byte_length)) =
            s1a::fillchar_call(&self.insns, pos, &self.helper_names)
        else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        if stop.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let dst_text = s1b_help::move_buf_text(
            &self.ctx,
            dst_kind,
            &MoveBufTarget::from(&dst_target),
        );
        if dst_text.is_none() {
            return RowVerdict::Abort;
        }
        self.commit_flat(
            pos,
            stop,
            format!("  FillChar({}, {count}, {value});", dst_text.unwrap()),
        );
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_expr_store`: the main rows'
    /// expression stores.
    pub fn attempt_expr_store(&mut self, pos: i64) -> RowVerdict {
        let first = crate::span::at(&self.insns, pos);
        if first.id != X86_INS_MOV || first.reloc {
            return RowVerdict::Next;
        }
        // The unit memo wins; otherwise the span-local names
        // build once (refilled while empty, like `if not`).
        // Borrowed, never cloned: the original passes the
        // dict by reference, and per-attempt full-map String
        // clones dominated big-span wall time (DIGIWARR).
        if self.ctx.expr_names_memo.is_none() && self.expr_names.is_empty() {
            for (off, entry) in self.ctx.variables.iter() {
                let text = s1b_help::var_text(&self.ctx, *off, entry);
                let kind = entry.1.clone();
                self.expr_names.insert(*off, (text, kind));
            }
        }
        let names: &indexmap::IndexMap<i64, (String, String)> =
            if let Some(memo) = self.ctx.expr_names_memo.as_ref() {
                memo
            } else {
                &self.expr_names
            };
        let Some((statement, byte_length)) =
            s1b_help::expr_stmt(&self.insns, pos, &names)
        else {
            return RowVerdict::Next;
        };
        let stop = self.take(pos, byte_length);
        if stop.is_none() || statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Skip;
        }
        let stop = stop.unwrap();
        self.commit_flat(pos, stop, statement);
        RowVerdict::Commit(stop)
    }

    // TPC keeps both the else skip
    // and the else arm's explicit goto to the next statement or Exit.
    fn local_branch_tail(&mut self, pos: i64, cond: &str) -> Option<i64> {
        let [test, je, back, skip, last] = self.insns.get(pos as usize..pos as usize + 5)?
            else { return None };
        let top = back.branch_target?;
        let target = last.branch_target?;
        let join = insn_end(last);
        if je.raw != [0x74, 5] || je.branch_target != Some(last.addr)
            || back.raw.len() != 3 || back.raw[0] != 0xe9 || insn_end(back) - top <= 128
            || !self.found.flats.contains_key(&top)
            || skip.raw != [0xeb, 2] || last.raw.first() != Some(&0xeb)
            || skip.branch_target != Some(join) || (target != join && target != self.ctx.body_end)
            || !self.by_addr.contains_key(&join) || join >= self.ctx.body_end
            || [je, back, skip].iter().any(|i| i.reloc || self.jumpers.contains_key(&i.addr))
            || last.reloc || self.jumpers.get(&last.addr)?.as_slice() != [je.addr]
            || self.take(pos, join - test.addr)? != pos + 5
        {
            return None;
        }
        let header = format!("  if {cond} then");
        if header.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        self.found.conds.insert(test.addr, (join, header, back.addr));
        self.found.elses.insert(test.addr, (last.addr, join, skip.addr));
        self.found.gotos.insert(back.addr, (top, format!("  goto L{top:04X};"), insn_end(back)));
        let arm = if target == self.ctx.body_end {
            "  Exit;".to_string()
        } else {
            format!("  goto L{join:04X};")
        };
        self.found.gotos.insert(last.addr, (target, arm, join));
        self.consumed.extend(pos..pos + 5);
        Some(pos + 5)
    }

    // TPC's nested Integer threshold jumps over one far failure call
    // directly to the outer flag's else skip. Leave the threshold and
    // the call to their normal rows; only the outer skip belongs here.
    fn flag_threshold_else(&self, pos: i64) -> Option<()> {
        let start = usize::try_from(pos).ok()?;
        let [test, je, cmp, jl] = self.insns.get(start..start + 4)? else { return None };
        if !matches!(cmp.raw.as_slice(), [0x81, 0x3e, _, _, _, _] | [0x83, 0x3e, _, _, _])
            || !matches!(jl.raw.as_slice(), [0x7c, _])
            || [je, cmp, jl].iter().any(|i| self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        let threshold = s1a::num_cond(&self.insns, pos + 2, false)?;
        s1a::if_cond_text(threshold, &self.variables_hm, &self.ctx.prefix)?;
        let outer = self.else_tail_ok(test.addr, je.end(), je.branch_target?)?;
        let inner = self.else_tail_ok(cmp.addr, jl.end(), jl.branch_target?)?;
        let call = self.insns.get(*self.by_addr.get(&inner.0)? as usize)?;
        if inner.1 != outer.2 || inner.2 <= jl.end()
            || call.id != X86_INS_LCALL || call.far_call.is_none() || call.end() != outer.2
            || self.jumpers.get(&outer.0)?.as_slice() != [je.addr]
            || self.jumpers.get(&outer.2)?.as_slice() != [inner.2]
            || self.jumpers.get(&inner.0)?.as_slice() != [jl.addr]
            || self.jumpers.contains_key(&inner.2)
            || !self.far_then_body_ok(cmp.addr, jl.end(), inner.2)
        {
            return None;
        }
        Some(())
    }

    // A[I][1] compared with S[1].
    fn array_char_if(&mut self, pos: i64) -> Option<i64> {
        let start = usize::try_from(pos).ok()?;
        let seq = self.insns.get(start..start + 8)?;
        let (cmp, jump) = (&seq[6], &seq[7]);
        let &[0x3a, 0x86, lo, hi] = cmp.raw.as_slice() else { return None };
        let op = match jump.raw.as_slice() {
            [0x75, _] => "=",
            [0x74, _] => "<>",
            _ => return None,
        };
        let target = jump.branch_target?;
        let depth = 1 - i64::from(i16::from_le_bytes([lo, hi]));
        let (name, kind) = self.ctx.frame_locals.get(&depth)?;
        if cmp.reloc || jump.reloc || target <= jump.end() || depth <= 129 || kind != "string"
            || self.ctx.frame_caps.get(&depth) == Some(&0)
            || seq[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        let left = self.array_first_char(start)?;
        let cond = format!("{left} {op} {name}[1]");
        let got = ("char".to_string(), 0, depth, false, 1, jump.mnemonic.clone(),
                   target, jump.end() - seq[0].addr);
        self.commit_cond(Some(got), pos, Some(&cond))
    }

    // Each nested else rejoins at its parent's skip.
    fn far_byte_veto(&mut self, pos: i64, flag: &str) -> Option<i64> {
        let start = usize::try_from(pos).ok()?;
        let w = self.insns.get(start..start + 10)?;
        if w[1].raw != b"\x75\x03" || !w[2].raw.starts_with(b"\xe9")
            || !w[3].raw.starts_with(b"\xc4\x7e") || w[4].raw != b"\x26\x80\x3d\x00"
            || !w[5].raw.starts_with(b"\x75") || !w[7].raw.starts_with(b"\x74")
            || !matches!(w[8].raw.as_slice(), [0x83, 0x7e, _, _] | [0x81, 0x7e, _, _, _])
            || !w[9].raw.starts_with(b"\x7c") || w.iter().any(|i| i.reloc)
            || (1..10).any(|i| i != 3 && self.jumpers.contains_key(&w[i].addr))
            || self.jumpers.get(&w[3].addr)?.as_slice() != [w[1].addr]
        {
            return None;
        }
        let join = w[2].branch_target?;
        if !self.by_addr.contains_key(&join) || join - insn_end(&w[2]) <= 127 {
            return None;
        }
        let index = self.ctx.slots.iter().position(|s| {
            s.offset == w[3].raw[2] as i64 && s.is_var && s.typename == "Byte"
        })?;
        let veto = format!("{} = 0", s1b_help::param_slot_name(index as i64));
        let inner = s1a::local_cmp_cond(&self.insns, pos + 6)?;
        let threshold = self.param_cond_text(pos + 8, pos + 9)?;
        let entry = self.ctx.frame_locals.get(&inner.1)?;
        if inner.2 != 0 || inner.4 != 0 || entry.1 != "byte"
            || self.take(pos, insn_end(&w[9]) - w[0].addr)? != pos + 10
        {
            return None;
        }
        let text = format!("{} <> 0", entry.0);
        let mut pending = Vec::new();
        let mut expected = join;
        for (head, skip, cond) in [(3usize, 5usize, veto), (6, 7, text), (8, 9, threshold)] {
            let end = insn_end(&w[skip]);
            let tail = self.else_tail_ok(w[head].addr, end, w[skip].branch_target?)?;
            let tail_pos = *self.by_addr.get(&tail.2)?;
            if tail.1 != expected || tail.2 <= insn_end(&w[9])
                || self.jumpers.get(&tail.0)?.as_slice() != [w[skip].addr]
                || cond.len() + 10 > crate::s1b::STATEMENT_CAP
                || !self.insns[tail_pos as usize].raw.starts_with(b"\xeb")
            {
                return None;
            }
            pending.push((w[head].addr, cond, end, tail, tail_pos));
            expected = tail.2;
        }
        if !self.far_then_body_ok(w[0].addr, insn_end(&w[2]), join) {
            return None;
        }
        self.found.conds.insert(w[0].addr, (join, format!("  if {flag} <> 0 then"), insn_end(&w[2])));
        for (addr, cond, end, tail, tail_pos) in pending {
            self.found.conds.insert(addr, (tail.1, format!("  if {cond} then"), end));
            self.found.elses.insert(addr, tail);
            self.consumed.insert(tail_pos);
        }
        self.consumed.extend(pos..pos + 10);
        Some(pos + 10)
    }

    // Both the local and the Boolean parameter skip the same body.
    fn local_boolean_guard(&self, pos: i64, target: i64, flag: &str) -> Option<(String, i64)> {
        let param = s1a::param_cmp_cond(&self.insns, pos)?;
        if param.2 != 0 || param.4 != 0 || param.6 != target
            || (param.1 <= 127) != (param.7 == 6)
        {
            return None;
        }
        let (name, slot) = s1b_help::value_param(&self.ctx, param.1)?;
        if slot.typename != "Boolean" || slot.size != 2 {
            return None;
        }
        let invert = match param.5.as_str() {
            "je" => "",
            "jne" => "not ",
            _ => return None,
        };
        Some((format!("({flag} = 0) and {invert}{name}"), param.7))
    }

    // TPC evaluates two Word locals in source order. JE skips the
    // near transfer in `if I <> Bound then goto Again`.
    fn deep_word_goto(&mut self, pos: i64) -> Option<i64> {
        let start = usize::try_from(pos).ok()?;
        let code = self.insns.get(start..start + 4)?;
        let [load, cmp, skip, jump] = code else { return None };
        let &[0x8b, 0x86, a, b] = load.raw.as_slice() else { return None };
        let &[0x3b, 0x86, c, d] = cmp.raw.as_slice() else { return None };
        let target = jump.branch_target?;
        let delta = target - jump.end();
        if skip.raw != [0x74, 3] || skip.branch_target != Some(jump.end())
            || !matches!(jump.raw.as_slice(), [0xe9, _, _])
            || !self.by_addr.contains_key(&target)
            || !(delta > 127 || (delta < -129 && self.found.flats.contains_key(&target)))
            || code.iter().any(|i| i.reloc)
            || code[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
            || self.take(pos, jump.end() - load.addr)? != pos + 4
        {
            return None;
        }
        let word = |lo, hi| {
            let depth = -i64::from(i16::from_le_bytes([lo, hi]));
            let (name, kind) = self.ctx.frame_locals.get(&depth)?;
            (depth > 128 && kind == "word").then_some(name)
        };
        let text = format!("  if {} <> {} then goto L{target:04X};", word(a, b)?, word(c, d)?);
        if text.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        // A forward transfer can land on the repeat's until test,
        // which cannot carry a Pascal label. Try the structured arm
        // before this earlier scan row consumes its comparison.
        let (addr, end) = (load.addr, jump.end());
        if delta > 0 {
            if let Some(stop) = self.local_word_pair(pos) {
                return Some(stop);
            }
        }
        self.found.gotos.insert(addr, (target, text, end));
        self.consumed.extend(pos..pos + 4);
        Some(pos + 4)
    }

    // The successful threshold arm jumps past both failure arms. Its
    // compiler-generated else skip lands on the outer else skip.
    fn nested_flag_threshold(&mut self, pos: i64, flag: &str) -> Option<i64> {
        let start = usize::try_from(pos).ok()?;
        let [test, je, cmp, next, ..] = self.insns.get(start..)? else { return None };
        let integer = |off: u8| {
            let (name, slot) = s1b_help::value_param(&self.ctx, i64::from(off))?;
            (slot.size == 2 && slot.typename == "Integer").then_some(name)
        };
        // An Integer threshold can also be another value parameter.
        // The MOV that loads the left operand starts the inner header.
        let (threshold, count) = match (cmp.raw.as_slice(), next.raw.as_slice()) {
            ([0x83, 0x7e, slot @ 1..=127, 0..=127], _) => {
                integer(*slot)?;
                (self.param_cond_text(pos + 2, pos + 3)?, 4)
            }
            ([0x8b, 0x46, lhs @ 4..=127], [0x3b, 0x46, rhs @ 4..=127]) => {
                (format!("{} >= {}", integer(*lhs)?, integer(*rhs)?), 5)
            }
            _ => return None,
        };
        let stop = pos + count;
        let jl = self.insns.get(stop as usize - 1)?;
        if !matches!(jl.raw.as_slice(), [0x7c, _])
            || self.insns[start + 1..stop as usize].iter()
                .any(|i| i.reloc || self.jumpers.contains_key(&i.addr))
            || self.take(pos, jl.end() - test.addr)? != stop
        {
            return None;
        }
        let outer = self.else_tail_ok(test.addr, je.end(), je.branch_target?)?;
        let inner = self.else_tail_ok(cmp.addr, jl.end(), jl.branch_target?)?;
        if inner.1 != outer.2 || inner.2 <= jl.end()
            || self.cond_crossed(test.addr, outer.1)
            || self.cond_crossed(cmp.addr, inner.1)
        {
            return None;
        }
        let outer_skip = *self.by_addr.get(&outer.2)?;
        let inner_skip = *self.by_addr.get(&inner.2)?;
        let escape = self.insns.get(inner_skip as usize - 1)?;
        let target = escape.branch_target?;
        if !matches!(escape.raw.as_slice(), [0xe9, _, _]) || escape.reloc
            || target <= outer.1 || target - escape.end() <= 127
            || !self.by_addr.contains_key(&target)
            || self.jumpers.contains_key(&inner.2)
            || self.jumpers.get(&outer.2)?.as_slice() != [inner.2]
            || self.jumpers.get(&outer.0)?.as_slice() != [je.addr]
            || self.jumpers.get(&inner.0)?.as_slice() != [jl.addr]
            || !self.far_then_body_ok(cmp.addr, jl.end(), inner.2)
        {
            return None;
        }
        let guards = [
            (test.addr, je.end(), outer, outer_skip, format!("  if {flag} <> 0 then")),
            (cmp.addr, jl.end(), inner, inner_skip, format!("  if {threshold} then")),
        ];
        if guards.iter().any(|(_, _, _, skip, text)| {
            self.insns[*skip as usize].raw.first() != Some(&0xeb)
                || text.len() > crate::s1b::STATEMENT_CAP
        }) {
            return None;
        }
        for (addr, end, tail, skip, text) in guards {
            self.found.conds.insert(addr, (tail.1, text, end));
            self.found.elses.insert(addr, tail);
            self.consumed.insert(skip);
        }
        self.consumed.extend(pos..stop);
        Some(stop)
    }

    // A retry flag after the counter check skips local constant stores
    // and a backward goto. The normal then-body check forbids that exit.
    fn local_retry_guard(&mut self, pos: i64, cond: &str) -> Option<i64> {
        let start = usize::try_from(pos).ok()?;
        let test = self.insns.get(start)?;
        let skip = self.insns.get(start + 1)?;
        let join = skip.branch_target?;
        let end = usize::try_from(*self.by_addr.get(&join)?).ok()?;
        let (back, stores) = self.insns.get(start + 2..end)?.split_last()?;
        let top = back.branch_target?;
        // A retry can reload both bounds by re-entering the completed
        // for statement. Its counter test alone is not a restart point.
        let restart = self.found.fors.get(&top).is_some_and(|row| row.2 == test.addr)
            && self.frame_bound_loop_label(top);
        let header = format!("  if {cond} then");
        if !matches!(test.raw.as_slice(), [0x80, 0xbe, _, _, 0])
            || skip.raw.first() != Some(&0x74) || join - skip.end() > 122
            || !matches!(back.raw.as_slice(), [0xe9, _, _]) || join - top <= 129
            || !(restart || self.found.flats.contains_key(&top)) || stores.is_empty()
            || stores.iter().any(|i| !matches!(i.raw.as_slice(),
                [0xc6, 0x86, _, _, _] | [0xc7, 0x86, _, _, _, _]))
            || self.insns[start + 1..end].iter().any(|i| i.reloc || self.label_addrs.contains(&i.addr))
            || header.len() > crate::s1b::STATEMENT_CAP || self.cond_crossed(test.addr, join)
            || self.take(pos, join - test.addr)? != end as i64
        {
            return None;
        }
        self.found.conds.insert(test.addr, (join, header, skip.end()));
        self.consumed.extend(pos..pos + 2);
        Some(pos + 2)
    }

    // A deep local can also use CMP r/m16, imm8 before a forward
    // call guard. Keep every comparison separate: the call can change W.
    fn deep_word_call_guard(&mut self, pos: i64) -> Option<i64> {
        let [cmp, skip] = self.insns.get(pos as usize..pos as usize + 2)? else {
            return None;
        };
        let &[0x83, 0xbe, lo, hi, value] = cmp.raw.as_slice() else { return None };
        let depth = -i64::from(i16::from_le_bytes([lo, hi]));
        if depth <= 128 || value >= 128 || cmp.reloc || skip.reloc
            || !matches!(skip.raw.as_slice(), [0x75, 1..=127])
        {
            return None;
        }
        let (name, kind) = self.ctx.frame_locals.get(&depth)?;
        let target = skip.branch_target?;
        let join = if target == self.ctx.body_end {
            self.insns.len()
        } else {
            *self.by_addr.get(&target)? as usize
        };
        let (call, args) = self.insns.get(pos as usize + 2..join)?.split_last()?;
        if kind != "word" || call.raw.first() != Some(&0x9a) || call.far_call.is_none()
            || args.iter().any(|i| i.branch_target.is_some() || i.far_call.is_some())
        {
            return None;
        }
        let cond = format!("{name} = {value}");
        let got = ("mem".into(), depth, i64::from(value), true, 1,
                   "jne".into(), target, skip.end() - cmp.addr);
        self.commit_cond(Some(got), pos, Some(&cond))
    }

    // A nonzero Byte enters a long arm. Its final short jump shares
    // a destination with a test in the following arm. Keep that jump
    // separate: inner branches can land directly on it.
    fn long_flag_arm(&mut self, pos: i64, flag: &str) -> Option<i64> {
        let [cmp, skip, jump] = self.insns.get(pos as usize..pos as usize + 3)? else {
            return None;
        };
        let target = jump.branch_target?;
        let end = jump.end();
        if skip.raw != [0x75, 3] || skip.branch_target != Some(end)
            || jump.reloc || !matches!(jump.raw.as_slice(), [0xe9, _, _])
            || target - end <= 127
        {
            return None;
        }
        let got = ("mem".into(), 0, 0, true, 0, "je".into(), target, end - cmp.addr);
        let text = format!("{flag} <> 0");
        // Nested tests at the end of a for body can all skip to the
        // counter comparison. The loop retains ownership of its tail.
        if self.found.fors.values().any(|row| row.0 <= cmp.addr && row.1 == target) {
            return self.commit_cond(Some(got), pos, Some(&text));
        }
        if self.jumpers.get(&target)?.as_slice() != [jump.addr] {
            return None;
        }
        let next = *self.by_addr.get(&target)? as usize;
        let tail = self.insns.get(next.checked_sub(1)?)?;
        let join = tail.branch_target?;
        if tail.reloc || tail.end() != target || !matches!(tail.raw.as_slice(), [0xeb, _])
            || join <= target || !self.by_addr.contains_key(&join)
            || !self.jumpers.get(&join)?.iter().any(|&src| (target..join).contains(&src))
        {
            return None;
        }
        self.commit_cond_scoped(Some(got), pos, Some(&text), false, true)
    }

    // Two independent tests of a deep Word local, each ending in
    // `goto Done`. TPC retains the second compare and even the EB 00
    // before Done. Claim only the headers so both gotos stay visible.
    fn paired_word_zero_guards(&mut self, pos: i64) -> Option<i64> {
        let [first, jne] = self.insns.get(pos as usize..pos as usize + 2)? else { return None };
        let &[0x83, 0xbe, lo, hi, 0] = first.raw.as_slice() else { return None };
        let depth = -i64::from(i16::from_le_bytes([lo, hi]));
        let (name, kind) = self.ctx.frame_locals.get(&depth)?;
        if depth <= 128 || kind != "word" || jne.raw.first() != Some(&0x75) {
            return None;
        }
        let second_pos = *self.by_addr.get(&jne.branch_target?)?;
        let [second, je] = self.insns.get(second_pos as usize..second_pos as usize + 2)?
            else { return None };
        if second_pos <= pos + 3 || second.raw != first.raw || je.raw.first() != Some(&0x74)
            || self.jumpers.get(&second.addr)?.as_slice() != [jne.addr]
        {
            return None;
        }
        let join = je.branch_target?;
        let join_pos = *self.by_addr.get(&join)?;
        if join_pos <= second_pos + 3 {
            return None;
        }
        let mut headers = Vec::new();
        for (start, end, op) in [(pos, second_pos, "="), (second_pos, join_pos, "<>")] {
            let test = &self.insns[start as usize];
            let skip = &self.insns[start as usize + 1];
            let tail = &self.insns[end as usize - 1];
            let target = skip.branch_target?;
            let text = format!("  if {name} {op} 0 then");
            if test.reloc || skip.reloc || tail.reloc || tail.raw.first() != Some(&0xeb)
                || tail.branch_target != Some(join) || self.jumpers.contains_key(&skip.addr)
                || text.len() > crate::s1b::STATEMENT_CAP || self.cond_crossed(test.addr, target)
                || self.take(start, target - test.addr)? != end
            {
                return None;
            }
            s1a::check_then_body(
                &self.insns, start, 2, target, self.ctx.body_end, &self.by_addr,
                &self.label_addrs, &self.jumpers, false, start == pos,
            )?;
            headers.push((start, test.addr, (target, text, insn_end(skip))));
        }
        for (start, addr, header) in headers {
            self.consumed.extend(start..start + 2);
            self.found.conds.insert(addr, header);
        }
        Some(pos + 2)
    }

    fn same_far_call_arms(&self, else_start: i64) -> bool {
        let Some(&split) = self.by_addr.get(&else_start) else { return false };
        if split < 2 {
            return false;
        }
        let call = &self.insns[split as usize - 2];
        if call.raw.first() != Some(&0x9a) || call.raw.len() != 5 {
            return false;
        }
        let skip = &self.insns[split as usize - 1];
        let Some(join) = skip.branch_target else { return false };
        if skip.raw.first() != Some(&0xeb) || join <= else_start {
            return false;
        }
        let Some(&end) = self.by_addr.get(&join) else { return false };
        end > split && self.insns[end as usize - 1].raw == call.raw
    }

    // Inside a case arm, JE over a near jump can introduce an equality
    // test with a short jump over the else block. Claim both transfers
    // before the ordinary local goto row can split them.
    fn case_byte_else(&mut self, pos: i64, name: &str, value: i64) -> Option<i64> {
        let [cmp, hit, miss] = self.insns.get(pos as usize..pos as usize + 3)? else {
            return None;
        };
        // A direct JE to the else arm tests a nonzero flag. Its then
        // arm ends in a near goto out of the case followed by the
        // compiler's short skip over the else arm. Keep the goto live.
        let direct = value == 0 && matches!(hit.raw.as_slice(), [0x74, 4..=127]);
        let (branch, count, op) = if direct {
            (hit, 2, "<>")
        } else {
            if hit.raw != [0x74, 3] || hit.branch_target? != miss.end()
                || miss.reloc || !matches!(miss.raw.as_slice(), [0xe9, _, _])
                || miss.branch_target? - miss.end() <= 127 || self.label_addrs.contains(&miss.addr)
            {
                return None;
            }
            (miss, 3, "=")
        };
        let target = branch.branch_target?;
        if self.label_addrs.contains(&hit.addr)
            || self.take(pos, branch.end() - cmp.addr)? != pos + count
            || self.jumpers.get(&target)?.as_slice() != [branch.addr]
        {
            return None;
        }
        let tail = self.else_tail_ok(cmp.addr, branch.end(), target)?;
        let tail_pos = *self.by_addr.get(&tail.2)?;
        let case_end = self.found.cases.values().find_map(|case| {
            case.3.iter().any(|arm| arm.1 <= cmp.addr && tail.1 <= arm.2).then_some(case.1)
        })?;
        if tail.2 <= branch.end() || self.insns[tail_pos as usize].raw.first() != Some(&0xeb)
            || self.label_addrs.contains(&tail.2)
            || self.cond_crossed(cmp.addr, tail.1)
        {
            return None;
        }
        if direct {
            let exit = &self.insns[tail_pos as usize - 1];
            if exit.addr <= branch.end() || exit.reloc || exit.branch_target != Some(case_end)
                || !matches!(exit.raw.as_slice(), [0xe9, _, _]) || case_end - exit.end() <= 127
                || self.consumed.contains(&(tail_pos - 1))
            {
                return None;
            }
        }
        let boundary = if direct { case_end } else { self.ctx.body_end };
        s1a::check_then_body(&self.insns, pos, count, tail.1, boundary,
            &self.by_addr, &self.label_addrs, &self.jumpers, direct, false)?;
        let header = format!("  if {name} {op} {value} then");
        if header.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        self.found.conds.insert(cmp.addr, (tail.1, header, branch.end()));
        self.found.elses.insert(cmp.addr, tail);
        self.consumed.extend(pos..pos + count);
        self.consumed.insert(tail_pos);
        Some(pos + count)
    }

    // TPC tests the full Word, then loads only its low byte for the
    // argument. Leave the push and call to the regular call matcher.
    fn positive_word_byte_call(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?.get(..5)?;
        let [0x83, 0xbe, lo, hi, 0] = code[0].raw.as_slice() else { return None };
        let depth = -i64::from(i16::from_le_bytes([*lo, *hi]));
        if depth <= 128 || code[1].raw != [0x76, 8]
            || code[1].branch_target != Some(code[4].end())
            || code[2].raw != [0x8a, 0x86, *lo, *hi] || code[3].raw != [0x50]
            || !matches!(code[4].raw.as_slice(), [0xe8, _, _])
            || code.iter().any(|i| i.reloc)
        {
            return None;
        }
        let (name, kind) = self.ctx.frame_locals.get(&depth)?;
        if kind != "word" {
            return None;
        }
        let cond = format!("{name} > 0");
        let got = ("mem".into(), depth, 0, true, 1, "jbe".into(),
                   code[4].end(), code[1].end() - code[0].addr);
        self.commit_cond(Some(got), pos, Some(&cond))
    }

    // MOV AX,[BP+d]; CMP AX,mem; JLE join. JLE compares signed
    // values, even when the frame partition named the local a Word.
    fn signed_frame_guard(&mut self, pos: i64) -> Option<i64> {
        let [load, cmp, skip] = self.insns.get(pos as usize..pos as usize + 3)? else {
            return None;
        };
        if cmp.reloc || skip.reloc || !matches!(skip.raw.as_slice(), [0x7e, 1..=127]) {
            return None;
        }
        let (space, offset, 2) = s1a::index_counter_load(load)? else { return None };
        let integer_param = |depth| {
            let (name, slot) = s1b_help::value_param(&self.ctx, depth)?;
            (slot.size == 2 && slot.typename.eq_ignore_ascii_case("integer")).then_some(name)
        };
        let (left, right) = match (space, cmp.raw.as_slice()) {
            ("local", &[0x3b, 0x06, lo, hi]) => {
                let (name, kind) = self.ctx.frame_locals.get(&offset)?;
                let left = match kind.as_str() {
                    "word" => format!("Integer({name})"),
                    "integer" => name.clone(),
                    _ => return None,
                };
                let base = i64::from(u16::from_le_bytes([lo, hi]));
                (left, s1b_help::widen_name(&self.ctx, "global", base, &["integer"])?)
            }
            ("param", &[0x3b, 0x46, disp @ 1..=127]) => {
                (integer_param(offset)?, integer_param(i64::from(disp))?)
            }
            _ => return None,
        };
        let got = ("frame".into(), 0, 0, false, 2, "jle".into(),
                   skip.branch_target?, skip.end() - load.addr);
        self.commit_cond(Some(got), pos, Some(&format!("{left} > {right}")))
    }

    // A local zero test skips the entire assignment and the short Exit.
    // Check the closing transfer before allowing it out of the then-body.
    fn widened_store_exit(&self, pos: i64, target: i64) -> Option<String> {
        let span = self.insns.get(pos as usize..pos as usize + 7)?;
        let [_, skip, load, clear, les, store, exit] = span else { return None };
        let ("local", depth, 1) = s1a::index_counter_load(load)? else { return None };
        let &[0xc4, 0x7e, disp @ 1..=127] = les.raw.as_slice() else { return None };
        if (depth <= 128) != (load.raw.len() == 3)
            || clear.raw != [0x30, 0xe4] || store.raw != [0x26, 0x89, 5]
            || skip.raw.first() != Some(&0x74) || exit.raw.first() != Some(&0xeb)
            || exit.branch_target != Some(self.ctx.body_end) || exit.end() != target
            || target >= self.ctx.body_end || span.iter().any(|i| i.reloc)
            || span[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
            || self.take(pos, target - span[0].addr)? != pos + 7
        {
            return None;
        }
        let source = s1b_help::widen_name(&self.ctx, "local", depth, &["byte"])?;
        let n = self.ctx.slots.iter().position(|slot| {
            slot.offset == i64::from(disp) && slot.is_var && slot.size == 4
                && slot.typename == "Word" && !slot.is_link && !slot.is_result
        })?;
        let line = format!("  {} := {source};", s1b_help::param_slot_name(n as i64));
        (line.len() <= crate::s1b::STATEMENT_CAP).then_some(line)
    }

    // At the last statement of a for loop the nonempty path reloads
    // the counter. Only a jump across that exact tail is a Break,
    // even when the procedure epilogue happens to follow the loop.
    fn empty_string_break(&mut self, pos: i64, depth: i64) -> Option<i64> {
        let (_, name) = self.frame_string(depth)?;
        let [cmp, skip, jump] = self.insns.get(pos as usize..pos as usize + 3)? else {
            return None;
        };
        let latch = jump.end();
        let exit = jump.branch_target?;
        if (depth <= 128) != (cmp.raw.len() == 4)
            || skip.raw != [0x75, 2] || skip.branch_target != Some(latch)
            || jump.reloc || !matches!(jump.raw.as_slice(), [0xeb, _])
            || self.jumpers.contains_key(&skip.addr) || self.jumpers.contains_key(&jump.addr)
            || !self.found.fors.values().any(|(start, tail, end, ..)| {
                *start <= cmp.addr && *tail == latch && *end == exit
            })
        {
            return None;
        }
        let line = format!("  if {name} = '' then Break;");
        if line.len() > crate::s1b::STATEMENT_CAP || self.take(pos, latch - cmp.addr)? != pos + 3 {
            return None;
        }
        self.commit_flat(pos, pos + 3, line);
        Some(pos + 3)
    }

    // Both output arms rejoin at an inversion of the tested flag.
    // Leave the calls and literal ordering to the ordinary Write row.
    fn alternating_output(&mut self, pos: i64, cond: &str) -> Option<i64> {
        let test = &self.insns[pos as usize];
        let skip = &self.insns[pos as usize + 1];
        let body = insn_end(skip);
        let other = skip.branch_target?;
        if !(1..=122).contains(&(other - body)) || self.jumpers.contains_key(&skip.addr)
            || self.jumpers.get(&other)?.as_slice() != [skip.addr]
            || self.take(pos, body - test.addr)? != pos + 2
        {
            return None;
        }
        let tail = self.else_tail_ok(test.addr, body, other)?;
        let join = *self.by_addr.get(&tail.1)?;
        let transfer = *self.by_addr.get(&tail.2)?;
        if self.insns[join as usize].raw != test.raw
            || self.insns[transfer as usize].raw.first() != Some(&0xeb)
            || self.jumpers.contains_key(&tail.2)
        {
            return None;
        }
        self.boolean_toggle(join)?;
        let (file, _, true, then_len) = self.write_shape(pos + 2)? else { return None };
        let (other_file, _, false, else_len) = self.write_shape(transfer + 1)? else { return None };
        let header = format!("  if {cond} then");
        if file != other_file || body + then_len != tail.2 || other + else_len != tail.1
            || header.len() > crate::s1b::STATEMENT_CAP
            || !self.far_then_body_ok(test.addr, body, tail.1)
        {
            return None;
        }
        self.found.conds.insert(test.addr, (tail.1, header, body));
        self.found.elses.insert(test.addr, tail);
        self.consumed.extend([pos, pos + 1, transfer]);
        Some(pos + 2)
    }

    /// Twin of `attempt_local_if`: frame-local compare-skip.
    pub fn attempt_local_if(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.frame_byte_chain(pos) {
            return RowVerdict::Commit(stop);
        }
        if let Some(stop) = self.local_word_wrap(pos).or_else(|| self.local_word_reset_guard(pos)) {
            return RowVerdict::Commit(stop);
        }
        if let Some(stop) = self.wide_integer_bound(pos) {
            return RowVerdict::Commit(stop);
        }
        if let Some(stop) = self.empty_or_literal_guard(pos)
            .or_else(|| self.deep_frame_guard(pos))
            .or_else(|| self.deep_word_step(pos))
            .or_else(|| self.paired_word_zero_guards(pos))
            .or_else(|| self.deep_word_goto(pos))
            .or_else(|| self.positive_word_byte_call(pos))
        {
            return RowVerdict::Commit(stop);
        }
        let got = std::panic::catch_unwind(|| {
            s1a::local_cmp_cond(&self.insns, pos)
        })
        .ok()
        .flatten();
        let Some(got) = got else {
            return self.deep_word_call_guard(pos).or_else(|| self.signed_frame_guard(pos))
                // The copy reuses DI from the test. Match both before
                // the standalone guard consumes the static link.
                .or_else(|| self.guarded_row_copy(pos))
                .or_else(|| self.ancestor_boolean_guard(pos))
                .or_else(|| self.frame_relation_guard(pos))
                .or_else(|| self.array_char_if(pos))
                .map_or(RowVerdict::Next, RowVerdict::Commit);
        };
        let depth = got.1;
        if got.4 == 0 && got.2 == 0 && got.5 == "jne" {
            if let Some(stop) = self.empty_string_break(pos, depth) {
                return RowVerdict::Commit(stop);
            }
        }
        let entry = match self.ctx.frame_locals.get(&depth) {
            Some(entry) => entry.clone(),
            // S[1] is one byte above the length at BP-(depth+1).
            // Keep each comparison independent: Delete can change S[1].
            None if got.4 == 0 && matches!(got.5.as_str(), "je" | "jne")
                && (depth <= 128) == (self.insns[pos as usize].raw.len() == 4) =>
            {
                let base = depth + 1;
                let Some((name, kind)) = self.ctx.frame_locals.get(&base) else {
                    return RowVerdict::Next;
                };
                if kind != "string" || self.ctx.frame_caps.get(&base) == Some(&0) {
                    return RowVerdict::Next;
                }
                (format!("{name}[1]"), "char".to_string())
            }
            None => return RowVerdict::Next,
        };
        let owned = (
            got.0.to_string(),
            got.1,
            got.2,
            got.3,
            got.4,
            got.5,
            got.6,
            got.7,
        );
        let byte_test = entry.1 == "byte" && owned.4 == 0
            && matches!(owned.5.as_str(), "je" | "jne");
        // TPC uses 83 /7 for small constants and 81 /7 for a full
        // immediate (see local_word_escape tests). Keep the canonical
        // displacement and immediate widths for the two frame forms.
        let word_test = entry.1 == "word" && owned.5 == "jne"
            && match owned.4 {
                1 => depth <= 128 && owned.2 < 128,
                2 => depth > 128 && (128..=0xff7f).contains(&owned.2),
                _ => false,
            };
        if byte_test && owned.2 == 0 && owned.5 == "je" {
            if let Some(stop) = self.nested_flag_threshold(pos, &entry.0) {
                return RowVerdict::Commit(stop);
            }
        }
        let byte_threshold = entry.1 == "byte" && owned.4 == 0
            && (depth <= 128) == (self.insns[pos as usize].raw.len() == 4);
        if byte_test && owned.5 == "je" && (depth <= 128) == (self.insns[pos as usize].raw.len() == 4) {
            if let Some(stop) = self.case_byte_else(pos, &entry.0, owned.2) {
                return RowVerdict::Commit(stop);
            }
        }
        if byte_test && owned.2 == 0 && owned.5 == "jne" {
            if let Some(stop) = self.far_byte_veto(pos, &entry.0) {
                return RowVerdict::Commit(stop);
            }
            if let Some((text, length)) = self.local_boolean_guard(pos + 2, owned.6, &entry.0) {
                let mut pair = owned.clone();
                pair.7 += length;
                if (depth <= 128) == (owned.7 == 6) {
                    if let Some(stop) = self.commit_cond_scoped(
                        Some(pair), pos, Some(&text), true, false,
                    ) {
                        return RowVerdict::Commit(stop);
                    }
                }
            }
            if (depth <= 128) == (self.insns[pos as usize].raw.len() == 4) {
                if let Some(stop) = self.long_flag_arm(pos, &entry.0) {
                    return RowVerdict::Commit(stop);
                }
            }
        }
        let bounded_step = byte_threshold
            && matches!(owned.5.as_str(), "jbe" | "jae" | "jle" | "jge")
            && self.byte_step_else(pos);
        let string_split = self.ctx.g_plus && entry.1 == "string" && owned.4 == 0 && owned.2 == 0
            && matches!(owned.5.as_str(), "je" | "jne") && (depth <= 128) == (owned.7 == 6)
            && self.far_span(pos, pos + 2).is_some()
            && self.jumpers.get(&owned.6).is_some_and(|from| {
                from.as_slice() == [self.insns[pos as usize + 1].addr]
            })
            && self.by_addr.get(&owned.6).is_some_and(|&alt| alt > pos + 3
                && matches!(self.insns[alt as usize - 1].raw.as_slice(), [0xeb, 1..=127]));
        let mut single = HashMap::with_capacity(1);
        single.insert(depth, entry);
        let cond = s1a::if_cond_text(owned.clone(), &single, "");
        if bounded_step || string_split {
            if let Some(stop) = cond.as_deref().and_then(|text| self.commit_cond_else(pos, &owned, text)) {
                return RowVerdict::Commit(stop);
            }
        }
        if self.ctx.g_plus && byte_threshold && matches!(owned.5.as_str(), "jbe" | "jae")
            && self.byte_update_else(pos, depth, owned.6).is_some()
        {
            if let Some(stop) = cond.as_deref().and_then(|text| self.commit_cond_else(pos, &owned, text)) {
                return RowVerdict::Commit(stop);
            }
        }
        if self.ctx.g_plus && byte_test && owned.5 == "jne" && (depth <= 128) == (owned.7 == 6)
            && self.byte_remap_arms(pos, depth, owned.6).is_some()
        {
            if let Some(stop) = cond.as_deref().and_then(|text| self.commit_cond_else(pos, &owned, text)) {
                return RowVerdict::Commit(stop);
            }
        }
        if byte_test && owned.2 == 0 && owned.5 == "je" && (depth <= 128) == (owned.7 == 6)
            && self.flag_threshold_else(pos).is_some()
        {
            if let Some(stop) = cond.as_deref().and_then(|text| self.commit_cond_else(pos, &owned, text)) {
                return RowVerdict::Commit(stop);
            }
        }
        if byte_test && owned.2 == 0 && owned.5 == "je" {
            if let Some(stop) = cond.as_deref().and_then(|text| self.alternating_output(pos, text)) {
                return RowVerdict::Commit(stop);
            }
        }
        if byte_test && owned.2 == 0 && depth > 128 {
            if let Some(stop) = cond.as_deref().and_then(|text| self.local_retry_guard(pos, text)) {
                return RowVerdict::Commit(stop);
            }
        }
        // A short unsigned threshold selects two argument lists for
        // the same far call. The trailing EB belongs to the else split.
        if byte_threshold && owned.5 == "jb" && self.same_far_call_arms(owned.6) {
            if let Some(stop) = cond.as_deref().and_then(|text| self.commit_cond_else(pos, &owned, text)) {
                return RowVerdict::Commit(stop);
            }
        }
        if byte_test && owned.2 == 0 && owned.5 == "je"
            && (depth <= 128) == (self.insns[pos as usize].raw.len() == 4)
        {
            if let (Some(text), Some(line)) = (&cond, self.widened_store_exit(pos, owned.6)) {
                if self.commit_cond_scoped(Some(owned.clone()), pos, Some(text), true, false).is_some() {
                    self.commit_flat(pos + 2, pos + 6, line);
                    // The normal transfer row handles Exit.
                    return RowVerdict::Commit(pos + 6);
                }
            }
        }
        // Nested byte guards with separate joins can share a forward
        // escape. Commit both headers or fall back to a single guard.
        if cond.is_some() && owned.4 == 0 && owned.2 == 0
            && matches!(owned.5.as_str(), "je" | "jne")
        {
            if let Some(inner) = s1a::local_cmp_cond(&self.insns, pos + 2) {
                let outer_jump = &self.insns[pos as usize + 1];
                let inner_jump = &self.insns[pos as usize + 3];
                if inner.4 == 0 && inner.2 == 0
                    && matches!(inner.5.as_str(), "je" | "jne")
                    && inner_jump.addr + (inner_jump.raw.len() as i64) < inner.6
                    && inner.6 < owned.6
                    && owned.6 - outer_jump.addr - outer_jump.raw.len() as i64 <= 122
                {
                    let leg = (inner.0.to_string(), inner.1, inner.2, inner.3,
                               inner.4, inner.5, inner.6, inner.7);
                    single.clear();
                    if let Some(entry) = self.ctx.frame_locals.get(&leg.1) {
                        single.insert(leg.1, entry.clone());
                    }
                    let text = s1a::if_cond_text(leg.clone(), &single, "");
                    if text.is_some() && self.commit_cond_scoped(
                        Some(owned.clone()), pos, cond.as_deref(), false, true,
                    ).is_some() {
                        if let Some(stop) = self.commit_cond_scoped(
                            Some(leg), pos + 2, text.as_deref(), false, true,
                        ) {
                            return RowVerdict::Commit(stop);
                        }
                        self.found.conds.shift_remove(&self.insns[pos as usize].addr);
                        self.consumed.remove(&pos);
                        self.consumed.remove(&(pos + 1));
                    }
                }
            }
        }
        if owned.4 == 0 && owned.2 == 0 {
            if let Some(stop) = cond.as_deref().and_then(|text| self.local_branch_tail(pos, text)) {
                return RowVerdict::Commit(stop);
            }
        }
        // A flag guards a call followed by a short skip over the else
        // arm. An inner if may also end at that skip.
        if self.ctx.compose && byte_test && owned.2 == 0
            && (depth <= 128) == (self.insns[pos as usize].raw.len() == 4)
        {
            if let (Some(text), Some(&alt)) = (&cond, self.by_addr.get(&owned.6)) {
                if alt >= pos + 4
                    && matches!(self.insns[alt as usize - 2].id, X86_INS_CALL | X86_INS_LCALL)
                    && self.insns[alt as usize - 1].raw.first() == Some(&0xeb)
                {
                    if let Some(stop) = self.commit_cond_else(pos, &owned, text) {
                        return RowVerdict::Commit(stop);
                    }
                }
            }
        }
        // LOCGOTO: JE/JNE skips one E9.
        if (byte_test || word_test) && pos + 2 < self.insns.len() as i64 {
            let first = &self.insns[pos as usize];
            let skip = &self.insns[pos as usize + 1];
            let jmp = &self.insns[pos as usize + 2];
            if let (Some(text), Some(target)) = (&cond, jmp.branch_target) {
                let end = insn_end(jmp);
                let disp = target - end;
                let near = disp > 127 || (disp < -129 && self.found.flats.contains_key(&target));
                let transfer = if word_test {
                    matches!(jmp.raw.as_slice(), [0xeb, _] if (1..=127).contains(&disp))
                        || matches!(jmp.raw.as_slice(), [0xe9, _, _] if disp > 127)
                } else {
                    jmp.raw.first() == Some(&0xe9) && near
                };
                let exit = target == self.ctx.body_end && disp > 127
                    && ((byte_test && owned.2 == 0) || (word_test && owned.4 == 1));
                let statement = if exit {
                    format!("  if {text} then Exit;")
                } else {
                    format!("  if {text} then goto L{target:04X};")
                };
                if transfer && !jmp.reloc
                    && (exit || self.by_addr.contains_key(&target)) && owned.6 == end
                    && !self.jumpers.contains_key(&skip.addr)
                    && !self.jumpers.contains_key(&jmp.addr)
                    && (depth <= 128) == (first.raw.len() == 4)
                    && statement.len() <= crate::s1b::STATEMENT_CAP
                    && self.take(pos, owned.7 + jmp.raw.len() as i64) == Some(pos + 3)
                {
                    self.consumed.extend(pos..pos + 3);
                    self.found.gotos.insert(first.addr, (target, statement, end));
                    return RowVerdict::Commit(pos + 3);
                }
            }
        }
        // A guard may skip `F := True; Exit` to a final `F := False`.
        // The Exit targets the result reload, beyond the then-block.
        let exit_ok = byte_test && owned.2 == 0 && owned.5 == "je"
            && self.insns.get(pos as usize + 2..pos as usize + 5).is_some_and(|tail| {
                let (yes, exit, no) = (&tail[0], &tail[1], &tail[2]);
                owned.6 == no.addr && no.end() == self.ctx.body_end
                    && exit.raw == [0xeb, 4] && !exit.reloc
                    && exit.branch_target == Some(self.ctx.body_end)
                    && yes.raw == [0xc6, 0x46, 0xff, 1] && !yes.reloc
                    && no.raw == [0xc6, 0x46, 0xff, 0] && !no.reloc
                    && self.boolean_result_name().is_some()
            });
        // A local string's length byte guards WriteLn followed by Exit.
        // Allow only the procedure exit, not a jump past a private else.
        let empty_exit = owned.4 == 0 && owned.2 == 0 && owned.5 == "jne"
            && (depth <= 128) == (owned.7 == 6)
            && self.ctx.frame_locals.get(&depth).is_some_and(|v| v.1 == "string")
            && self.message_escape(pos, owned.6);
        // Nested unsigned bounds can share a join immediately after a
        // near Exit. The scoped check still rejects outside entries.
        let bound_exit = self.ctx.g_plus && byte_threshold && owned.5 == "jbe"
            && self.by_addr.get(&owned.6).is_some_and(|&join| {
                if join <= pos + 2 { return false; }
                let jump = &self.insns[join as usize - 1];
                !jump.reloc && matches!(jump.raw.as_slice(), [0xe9, _, _])
                    && jump.branch_target == Some(self.ctx.body_end)
                    && self.ctx.body_end - jump.end() > 127
            });
        let step_exit = byte_threshold && owned.2 == 0 && owned.5 == "je"
            && self.captured_step_exit(pos, owned.6).is_some();
        let stop = self.commit_cond_scoped(
            Some(owned), pos, cond.as_deref(), exit_ok || empty_exit || bound_exit || step_exit, false,
        );
        match stop {
            Some(stop) => RowVerdict::Commit(stop),
            None => RowVerdict::Next,
        }
    }

    /// Only the final transfer consumes the actuals. Nested helpers in
    /// the expression are not evidence for the parked callee's header.
    fn record_cross_argument(&mut self, stop: i64) {
        if let Some(key) = self.insns[(stop - 1) as usize].far_call {
            if self.ctx.cross_slots.contains_key(&key) {
                self.found.crossed.insert(key);
            }
        }
    }

    /// Twin of `_local_word_call_update`.
    fn local_word_call_update(&self, pos: i64) -> Option<(String, &'static str)> {
        let tail = self.insns.get(pos as usize..pos as usize + 8)?;
        if tail.iter().any(|i| i.reloc)
            || tail[0].raw != [0x31, 0xd2]
            || tail[1].raw != [0x8b, 0xc8]
            || tail[2].raw != [0x8b, 0xda]
            || tail[4].raw != [0x99]
        {
            return None;
        }
        let (0, ("frame", disp)) = s1a::reg_load(&tail[3])? else {
            return None;
        };
        if disp >= 0 || tail[7].raw.first() != Some(&0x89)
            || tail[7].raw[1..] != tail[3].raw[1..]
        {
            return None;
        }
        let dest = s1b_help::word_ref_text(&self.ctx, "frame", disp, "integer")?;
        let op = match (&tail[5].raw[..], &tail[6].raw[..]) {
            ([0x03, 0xc1], [0x13, 0xd3]) => "+",
            ([0x2b, 0xc1], [0x1b, 0xd3]) => "-",
            _ => return None,
        };
        Some((dest, op))
    }

    /// Twin of `attempt_real_trunc_callarg`.
    pub fn attempt_real_trunc_callarg(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        for (text, mid, _) in self.real_parses_cached(pos) {
            let got = s1b_help::trunccall_at(
                &self.ctx,
                &self.insns,
                mid,
                &text,
                &self.span_set,
                &self.ret_of,
            );
            let Some((calltext, call_stop, result)) = got else {
                continue;
            };
            let mut stop = call_stop;
            let mut statement = format!("  {calltext};");
            if result.as_deref() == Some("Word") {
                if let Some((dest, op)) = self.local_word_call_update(call_stop) {
                    statement = format!("  {dest} := {dest} {op} {calltext};");
                    stop += 8;
                }
            }
            if statement.len() > crate::s1b::STATEMENT_CAP {
                continue;
            }
            let end = insn_end(&self.insns[(stop - 1) as usize]);
            for n in pos..stop {
                self.consumed.insert(n);
            }
            self.record_cross_argument(call_stop);
            self.found.flats.insert(first_addr, (end, vec![statement]));
            return RowVerdict::Commit(stop);
        }
        RowVerdict::Next
    }

    /// Twin of `attempt_word_shr_div`.
    pub fn attempt_word_shr_div(&mut self, pos: i64) -> RowVerdict {
        let Some((dst, src, divisor, byte_length)) =
            s1a::word_shr_div_assign(&self.insns, pos)
        else {
            return RowVerdict::Next;
        };
        let stop = self.take(pos, byte_length);
        if stop.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let entry = self.ctx.variables.get(&dst);
        let sentry = self.ctx.variables.get(&src);
        if entry.is_none_or(|entry| entry.1 != "word")
            || sentry.is_none_or(|entry| entry.1 != "word")
        {
            return RowVerdict::Skip;
        }
        let dst_text =
            s1b_help::var_text(&self.ctx, dst, entry.unwrap());
        let src_text =
            s1b_help::var_text(&self.ctx, src, sentry.unwrap());
        self.commit_flat(
            pos,
            stop,
            format!("  {dst_text} := {src_text} div {divisor};"),
        );
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_word_div`.
    pub fn attempt_word_div(&mut self, pos: i64) -> RowVerdict {
        let Some((dst, src, divisor, byte_length)) =
            s1a::word_div_assign(&self.insns, pos)
        else {
            return RowVerdict::Next;
        };
        let stop = self.take(pos, byte_length);
        if stop.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let entry = self.ctx.variables.get(&dst);
        let sentry = self.ctx.variables.get(&src);
        if entry.is_none_or(|entry| entry.1 != "integer")
            || sentry.is_none_or(|entry| entry.1 != "integer")
        {
            return RowVerdict::Skip;
        }
        let dst_text =
            s1b_help::var_text(&self.ctx, dst, entry.unwrap());
        let src_text =
            s1b_help::var_text(&self.ctx, src, sentry.unwrap());
        self.commit_flat(
            pos,
            stop,
            format!("  {dst_text} := {src_text} div {divisor};"),
        );
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_read_str_local`.
    pub fn attempt_read_str_local(&mut self, pos: i64) -> RowVerdict {
        let Some((file_off, depth, maxlen, byte_length)) =
            s1a::read_str_local_call(&self.insns, pos, &self.helper_names)
        else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let file_name = s1b_help::text_file_name(&self.ctx, file_off);
        if stop.is_none() || file_name.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        if self.ctx.frame_caps.get(&depth).copied().unwrap_or(0xff) != maxlen
        {
            return RowVerdict::Skip;
        }
        let resolved = match self.frame_string(depth) {
            Some(resolved) => resolved,
            None => return RowVerdict::Abort,
        };
        let file_name = file_name.unwrap();
        let statement = format!(
            "  Read({}{});",
            s1a::file_argument(&self.standard_files, &file_name, file_off),
            resolved.1
        );
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        self.commit_flat(pos, stop, statement);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_repeat_bool_far`.
    pub fn attempt_repeat_bool_far(&mut self, pos: i64) -> RowVerdict {
        let Some((seg, off, top, byte_length, inverted)) =
            s1a::repeat_bool_far_end(&self.insns, pos).map(|(seg, off, top, bytes, jump)| {
                (seg, off, top, bytes, jump != "jne")
            }).or_else(|| {
                s1a::repeat_bool_end(&self.insns, pos).filter(|&(seg, off, ..)| {
                    self.ctx.main_body || (
                        self.sigs_hm.get(&seg).and_then(|group| group.get(&off))
                            .is_some_and(|&(args, bytes)| args == 0 && bytes.unwrap_or(0) == 0)
                        && !(pos + 1..pos + 3).any(|i| self.jumpers.contains_key(&self.insns[i as usize].addr))
                    )
                }).map(|(seg, off, top, bytes, jump)| {
                    (seg, off, top, bytes, jump != "je")
                })
            })
        else {
            return RowVerdict::Next;
        };
        let stop = self.take(pos, byte_length);
        let mut sigs_min = HashMap::with_capacity(self.ctx.sigs.len());
        for (seg, group) in self.ctx.sigs.iter() {
            let mut inner = HashMap::with_capacity(group.len());
            for (off, sig) in group.iter() {
                inner.insert(
                    *off,
                    crate::model::SigMin {
                        name: sig.name.clone(),
                        returns_bool: sig.returns_bool,
                    },
                );
            }
            sigs_min.insert(*seg, inner);
        }
        let name = s1a::boolean_call(&sigs_min, seg, off);
        if stop.is_none() || name.is_none() {
            return RowVerdict::Next;
        }
        let stop = stop.unwrap();
        if self.main_call_has_interior_label(pos, stop) {
            return RowVerdict::Next;
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        if !self.loop_ok(top, pos, end) {
            return RowVerdict::Next;
        }
        let name = name.unwrap();
        let cond = if inverted {
            format!("not {name}")
        } else {
            name
        };
        let first_addr = self.insns[pos as usize].addr;
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found.repeats.insert(
            first_addr,
            (top, end, format!("  until {cond};")),
        );
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_seek`.
    pub fn attempt_seek(&mut self, pos: i64) -> RowVerdict {
        let Some((file_off, position, byte_length)) =
            s1a::seek_const_call(&self.insns, pos, &self.helper_names)
        else {
            return self.indexed_file(pos, true).unwrap_or(RowVerdict::Next);
        };
        let stop = self.take_rtl(pos, byte_length);
        let file_name = s1b_help::untyped_file_name(&self.ctx, file_off);
        if stop.is_none()
            || file_name.is_none()
            || self.standard_files.contains(&file_off)
        {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let statement =
            format!("  Seek({}, {position});", file_name.unwrap());
        self.commit_file_io(pos, stop, statement)
    }

    fn commit_file_io(&mut self, pos: i64, stop: i64, statement: String) -> RowVerdict {
        self.ctx.i_minus.push(true);
        let body = if self.ctx.io_bare {
            vec![statement]
        } else {
            vec![
                "  {$I-}".to_string(),
                statement,
                "  {$I+}".to_string(),
            ]
        };
        let first_addr = self.insns[pos as usize].addr;
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found.flats.insert(first_addr, (end, body));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_repeat_cond`.
    pub fn attempt_repeat_cond(&mut self, pos: i64) -> RowVerdict {
        let Some(got) = s1a::repeat_cond_end(&self.insns, pos) else {
            return RowVerdict::Next;
        };
        let endlen = got.7;
        let top = got.5;
        let exit = got.6;
        let stop = self.take(pos, endlen);
        let back = stop.map(|stop| stop - 1);
        let cond =
            s1a::repeat_exit_text(got, &self.variables_hm, &self.ctx.prefix);
        if stop.is_none() || cond.is_none() {
            return RowVerdict::Next;
        }
        let stop = stop.unwrap();
        let back = &self.insns[back.unwrap() as usize];
        if s1a::shortenable_jump(back) {
            return RowVerdict::Next;
        }
        if exit != self.ctx.body_end && !self.by_addr.contains_key(&exit) {
            return RowVerdict::Next;
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        if !self.loop_ok(top, pos, end) {
            return RowVerdict::Next;
        }
        let first_addr = self.insns[pos as usize].addr;
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found.repeats.insert(
            first_addr,
            (top, end, format!("  until {};", cond.unwrap())),
        );
        RowVerdict::Commit(stop)
    }

    // TPC tests a var Byte in place through ES:DI.
    fn var_byte_guard(&mut self, pos: i64) -> Option<i64> {
        let row = self.insns.get(pos as usize..pos as usize + 3)?;
        let [load, cmp, jump] = row else { return None };
        let &[0xc4, 0x7e, depth @ 1..=127] = load.raw.as_slice() else { return None };
        if cmp.raw != [0x26, 0x80, 0x3d, 0] || !matches!(jump.raw.as_slice(), [0x74 | 0x75, _])
            || row.iter().any(|i| i.reloc)
        {
            return None;
        }
        let index = self.ctx.slots.iter().position(|s| {
            s.offset == i64::from(depth) && s.is_var && s.size == 4
                && s.typename == "Byte" && !s.is_link && !s.is_result
        })?;
        let name = s1b_help::param_slot_name(index as i64);
        let got = ("param".into(), 0, 0, true, 1, jump.mnemonic.clone(),
                   jump.branch_target?, jump.end() - load.addr);
        if jump.raw[0] == 0x75 {
            return self.commit_cond_else(pos, &got, &format!("{name} = 0"));
        }
        // A guarded assignment can change the flag through an alias.
        // Keep the following independent zero test and transfer intact.
        let next = *self.by_addr.get(&got.6)?;
        if next <= pos + 3 || self.insns[next as usize].raw != load.raw
            || self.var_byte_goto_cond(next)? != format!("{name} = 0")
        {
            return None;
        }
        self.commit_cond(Some(got), pos, Some(&format!("{name} <> 0")))
    }

    // Str and unsigned comparisons use the ordinal even for a Boolean formal.
    fn ordinal_byte_param(name: String, slot: &crate::model::ParamSlotMirror) -> Option<String> {
        if slot.size != 2 { return None }
        match slot.typename.as_str() {
            "Boolean" => Some(format!("Byte({name})")),
            "Byte" => Some(name),
            _ => None,
        }
    }

    fn ordinal_param_else(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || !self.insns.get(pos as usize)?.raw.starts_with(&[0x80, 0x7e]) {
            return None;
        }
        let (_, off, n, byte, width, jump, target, len) = s1a::param_cmp_cond(&self.insns, pos)?;
        let op = match (jump.as_str(), n) {
            ("jne", 1..=255) => "=",
            ("jbe", 0) => ">",
            _ => return None,
        };
        let (name, slot) = s1b_help::value_param(&self.ctx, off)?;
        let value = Self::ordinal_byte_param(name, &slot)?;
        let got = ("param".into(), off, n, byte, width, jump, target, len);
        self.commit_cond_else(pos, &got, &format!("{value} {op} {n}"))
    }

    // TPC compares two Integer parameters through AX, but compares a
    // constant in memory. JL skips the then arm and its jump over else.
    fn integer_param_else(&mut self, pos: i64) -> Option<i64> {
        let start = pos as usize;
        let first = self.insns.get(start)?;
        let integer = |off: u8| {
            let (name, slot) = s1b_help::value_param(&self.ctx, i64::from(off))?;
            (off < 128 && slot.size == 2 && slot.typename == "Integer").then_some(name)
        };
        let (left, right, count) = match *first.raw.as_slice() {
            [0x8b, 0x46, lhs] => {
                let &[0x3b, 0x46, rhs] = self.insns.get(start + 1)?.raw.as_slice() else {
                    return None;
                };
                (integer(lhs)?, integer(rhs)?, 3)
            }
            [0x83, 0x7e, lhs, n] if n < 128 => (integer(lhs)?, n.to_string(), 2),
            [0x81, 0x7e, lhs, lo, hi] => {
                let n = i16::from_le_bytes([lo, hi]);
                if n < 128 {
                    return None;
                }
                (integer(lhs)?, n.to_string(), 2)
            }
            _ => return None,
        };
        let header = self.insns.get(start..start + count)?;
        let jump = header.last()?;
        if !matches!(jump.raw.as_slice(), [0x7c, _]) || header.iter().any(|i| i.reloc) {
            return None;
        }
        let target = jump.branch_target?;
        let tail = self.by_addr.get(&target)?.checked_sub(1)?;
        let transfer = self.insns.get(tail as usize)?;
        if self.jumpers.get(&target)?.len() != 1
            || self.jumpers.contains_key(&transfer.addr)
            || !matches!(transfer.raw.as_slice(), [0xeb, 1..=127])
        {
            return None;
        }
        let length = insn_end(jump) - first.addr;
        let got = ("param".into(), 0, 0, count == 2, 2, "jl".into(), target, length);
        self.commit_cond_else(pos, &got, &format!("{left} >= {right}"))
    }

    // A successful threshold test ends in a forward goto. TPC still
    // emits a second jump around the failure call for the Pascal else.
    fn threshold_else(&self, pos: i64) -> Option<(i64, i64, i64)> {
        let cmp = &self.insns[pos as usize];
        let skip = &self.insns[pos as usize + 1];
        if cmp.reloc || skip.reloc || !matches!(skip.raw.as_slice(), [0x7c, _])
            || !matches!(cmp.raw.as_slice(), [0x83, 0x7e, _, _] | [0x81, 0x7e, _, _, _])
        {
            return None;
        }
        let tail = self.else_tail_ok(cmp.addr, insn_end(skip), skip.branch_target?)?;
        let (failure, join, around) = tail;
        let index = *self.by_addr.get(&around)?;
        if index <= pos + 2 || self.jumpers.contains_key(&around)
            || self.jumpers.get(&failure)?.as_slice() != [skip.addr]
        {
            return None;
        }
        let success = &self.insns[index as usize - 1];
        let dest = success.branch_target?;
        let call_start = *self.by_addr.get(&failure)? as usize;
        let call_end = *self.by_addr.get(&join)? as usize;
        let call = self.insns.get(call_start..call_end)?;
        let one_call = matches!(call, [c] if c.id == X86_INS_CALL || c.id == X86_INS_LCALL)
            || matches!(call, [cs, c] if cs.raw == [0x0e] && c.id == X86_INS_CALL);
        if !matches!(success.raw.as_slice(), [0xeb, _] | [0xe9, _, _])
            || success.reloc || insn_end(success) != around || s1a::shortenable_jump(success)
            || dest <= join || !self.by_addr.contains_key(&dest)
            || !one_call
            || self.insns[pos as usize + 2..index as usize - 1].iter()
                .any(|i| i.id != X86_INS_CALL && i.branch_target.is_some())
        {
            return None;
        }
        Some(tail)
    }

    fn boolean_param_skip(&self, pos: i64) -> Option<&MInsn> {
        let [head, jump] = self.insns.get(pos as usize..pos as usize + 2)? else { return None };
        let &[0x80, 0x7e, off @ 1..=127, 0] = head.raw.as_slice() else { return None };
        let (_, slot) = s1b_help::value_param(&self.ctx, i64::from(off))?;
        if slot.typename != "Boolean" || slot.size != 2 || head.reloc || jump.reloc
            || !matches!(jump.raw.as_slice(), [0x74, 1..=127])
        {
            return None;
        }
        Some(jump)
    }

    // A Boolean parameter can guard a block containing an early Exit
    // followed by more statements. Leave a trailing jump for else recovery.
    fn boolean_block_exit(&self, pos: i64) -> Option<()> {
        let join = self.boolean_param_skip(pos)?.branch_target?;
        let end = *self.by_addr.get(&join)? as usize;
        let body = self.insns.get(pos as usize + 2..end)?;
        (body.last()?.id != X86_INS_JMP && body.iter().any(|i| i.id == X86_INS_JMP
            && !i.reloc && i.branch_target == Some(self.ctx.body_end))).then_some(())
    }

    // Match equal call sequences or a call and a poll. Leave argument
    // recovery to the call rows.
    fn boolean_call_arms(&self, pos: i64) -> Option<()> {
        let jump = self.boolean_param_skip(pos)?;
        let other = jump.branch_target?;
        let split = *self.by_addr.get(&other)?;
        let skip = self.insns.get(split.checked_sub(1)? as usize)?;
        if !matches!(skip.raw.as_slice(), [0xeb, 1..=127])
            || self.jumpers.contains_key(&skip.addr)
        {
            return None;
        }
        let join = skip.branch_target?;
        let stop = if join == self.ctx.body_end { self.insns.len() as i64 } else { *self.by_addr.get(&join)? };
        let calls = |start: i64, end: i64| {
            let arm = self.insns.get(start as usize..end as usize)?;
            let [args @ .., cs, call] = arm else { return None };
            if arm.iter().any(|i| i.reloc) { return None; }
            if cs.raw == [0x0e] && matches!(call.raw.as_slice(), [0xe8, _, _])
                && args.iter().all(|i| i.branch_target.is_none())
            {
                return Some((call.branch_target?, 1));
            }
            self.repeated_nested_calls(arm)
        };
        let target = calls(pos + 2, split - 1)?;
        let origins = self.jumpers.get(&other)?;
        if self.ctx.g_plus && target.1 == 1 && origins.len() == 2 {
            let [call, test, ..] = self.insns.get(split as usize..stop as usize)? else { return None };
            let retry = *origins.iter().find(|&&addr| addr != jump.addr)?;
            let branch = self.insns.get(*self.by_addr.get(&retry)? as usize)?;
            return (call.reloc && call.far_call.is_some() && test.raw == [8, 0xc0]
                && retry > test.addr && retry < join && matches!(branch.raw.as_slice(), [0x70..=0x7f, _])
                && branch.branch_target == Some(other)).then_some(());
        }
        (origins.len() == 1 && target == calls(split, stop)?).then_some(())
    }

    // A ShortInt occupies a stack word, but the comparison reads only
    // its low byte. Leave the call (including any static link) and Exit
    // to their own rows. A transfer to a private join could be an else.
    fn shortint_call_exit(&mut self, pos: i64) -> Option<i64> {
        let (_, off, imm, true, 0, jump, join, 6) = s1a::param_cmp_cond(&self.insns, pos)? else {
            return None;
        };
        let skip = &self.insns[pos as usize + 1];
        let (op, signed) = s1b_help::jcc_skip(skip.id, &skip.raw)?;
        if signed == Some("u") {
            return None;
        }
        let (name, slot) = s1b_help::value_param(&self.ctx, off)?;
        if slot.size != 2 || slot.typename != "ShortInt" {
            return None;
        }
        let end = *self.by_addr.get(&join)? as usize;
        let [args @ .., call, exit] = self.insns.get(pos as usize + 2..end)? else {
            return None;
        };
        if args.iter().any(|i| i.branch_target.is_some())
            || !matches!(call.raw.as_slice(), [0xe8, _, _]) || call.reloc
            || !matches!(exit.raw.as_slice(), [0xe9, _, _]) || exit.reloc
            || exit.end() != join || self.ctx.body_end - join <= 127
            || exit.branch_target != Some(self.ctx.body_end)
            || self.jumpers.contains_key(&exit.addr)
        {
            return None;
        }
        let text = format!("{name} {op} {}", imm as i8);
        let got = ("param".into(), off, imm, true, 0, jump, join, 6);
        self.commit_cond_scoped(Some(got), pos, Some(&text), true, false)
    }

    // A Boolean test can skip a child procedure call followed by Exit.
    // Validate the static link and leave both statements to their own rows.
    fn boolean_child_exit(&self, pos: i64) -> Option<()> {
        let [cmp, skip, push, call, exit, ..] = self.insns.get(pos as usize..)? else { return None };
        let &[0x80, 0x7e, offset @ 1..=127, 0] = cmp.raw.as_slice() else { return None };
        let (_, slot) = s1b_help::value_param(&self.ctx, i64::from(offset))?;
        if slot.typename != "Boolean" || slot.size != 2 || cmp.reloc || skip.reloc || exit.reloc
            || !matches!(skip.raw.as_slice(), [0x74 | 0x75, 1..=127])
            || push.raw != [0x55] || self.ctx.declined_calls.contains_key(&call.addr)
            || skip.branch_target != Some(exit.end()) || exit.end() >= self.ctx.body_end
            || !matches!(exit.raw.as_slice(), [0xeb, _] | [0xe9, _, _])
            || exit.branch_target != Some(self.ctx.body_end) || s1a::shortenable_jump(exit)
        {
            return None;
        }
        self.unit_link_call(pos + 2)?;
        Some(())
    }

    /// Twin of `attempt_param_cond`.
    pub fn attempt_param_cond(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.word_pair_equality(pos) {
            return RowVerdict::Commit(stop);
        }
        if self.ctx.slots.is_empty() || pos + 1 >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        if let Some(stop) = self.var_byte_guard(pos) {
            return RowVerdict::Commit(stop);
        }
        if !self.ctx.compose {
            if let Some(stop) = self.ordinal_param_else(pos) {
                return RowVerdict::Commit(stop);
            }
            if let Some(stop) = self.integer_param_else(pos) {
                return RowVerdict::Commit(stop);
            }
        }
        let first = crate::span::at(&self.insns, pos);
        let jump = crate::span::at(&self.insns, pos + 1);
        if first.id != X86_INS_CMP || jump.branch_target.is_none() {
            return RowVerdict::Next;
        }
        if jump.raw.len() != 2 {
            return RowVerdict::Next;
        }
        let cond = match self.param_cond_text(pos, pos + 1) {
            Some(cond) => cond,
            None if matches!(first.raw.as_slice(), [0x80, 0x7e, 1..=127, _]) => {
                return self.shortint_call_exit(pos).map_or(RowVerdict::Next, RowVerdict::Commit);
            }
            // In a by-value string copy S[1] is one byte above the
            // length. JE skips the whole then block on a prefix match.
            None if matches!(jump.raw[0], 0x74 | 0x75) => {
                let Some((_, cell, value, true, 0, _, join, _)) =
                    s1a::local_cmp_cond(&self.insns, pos) else {
                    return RowVerdict::Next;
                };
                if cell <= 128 {
                    return RowVerdict::Next;
                }
                let depth = cell + 1;
                let Some(name) = self.ctx.param_temps.get(&depth) else {
                    return RowVerdict::Next;
                };
                let op = if jump.raw[0] == 0x74 {
                    "<>"
                } else {
                    let Some(("lea", dest, _, _, length)) =
                        s1a::delete_call(&self.insns, pos + 2, &self.helper_names)
                    else { return RowVerdict::Next };
                    if dest != depth || join != jump.end() + length {
                        return RowVerdict::Next;
                    }
                    "="
                };
                format!("{name}[1] {op} {}", s1a::char_literal(value))
            }
            None => return RowVerdict::Next,
        };
        let length = first.raw.len() as i64 + jump.raw.len() as i64;
        let text = format!("{} {}", first.mnemonic, first.op_str);
        let width = if text.starts_with("cmp byte") { 1 } else { 2 };
        let got = (
            "param".to_string(),
            0,
            0,
            true,
            width,
            jump.mnemonic.clone(),
            jump.branch_target.unwrap(),
            length,
        );
        // A Word parameter can guard a diagnostic followed by Exit.
        // Only permit the out-of-block jump to the procedure epilogue.
        let exit_ok = matches!(first.raw.as_slice(), [0x83, 0x7e, 1..=127, 0])
            && !first.reloc && !jump.reloc && jump.raw[0] == 0x75
            && s1b_help::value_param(&self.ctx, i64::from(first.raw[2]))
                .is_some_and(|(_, slot)| slot.typename == "Word" && slot.size == 2)
            && self.message_escape(pos, got.6)
            || self.boolean_child_exit(pos).is_some()
            || self.boolean_block_exit(pos).is_some();
        if let Some(tail) = self.threshold_else(pos) {
            let mut scoped = got.clone();
            scoped.6 = tail.1;
            let addr = first.addr;
            if let Some(stop) = self.commit_cond_scoped(Some(scoped), pos, Some(&cond), false, true) {
                self.consumed.insert(self.by_addr[&tail.2]);
                self.found.elses.insert(addr, tail);
                return RowVerdict::Commit(stop);
            }
        }
        let header = Some(got.clone());
        match self.commit_cond_scoped(Some(got), pos, Some(&cond), exit_ok, false) {
            Some(stop) => RowVerdict::Commit(stop),
            None => match header.filter(|_| self.ctx.compose || self.boolean_call_arms(pos).is_some())
                .and_then(|got| self.commit_cond_else(pos, &got, &cond)) {
                Some(stop) => RowVerdict::Commit(stop),
                None => RowVerdict::Next,
            },
        }
    }

    /// MOV AX,[BP+a]; CMP AX,[BP+b]; JNE past a then arm.
    fn word_pair_equality(&mut self, pos: i64) -> Option<i64> {
        let [load, cmp, skip] = self.insns.get(pos as usize..pos as usize + 3)? else {
            return None;
        };
        let [0x8b, 0x46, a @ 4..=127] = load.raw.as_slice() else { return None };
        let [0x3b, 0x46, b @ 4..=127] = cmp.raw.as_slice() else { return None };
        if load.reloc || cmp.reloc || skip.reloc || !matches!(skip.raw.as_slice(), [0x75, 1..=127]) {
            return None;
        }
        let word = |off: u8| {
            let (name, slot) = s1b_help::value_param(&self.ctx, i64::from(off))?;
            (slot.size == 2 && slot.typename == "Word").then_some(name)
        };
        let text = format!("{} = {}", word(*a)?, word(*b)?);
        let got = ("param".into(), 0, 0, true, 2, "jne".into(),
                   skip.branch_target?, insn_end(skip) - load.addr);
        self.commit_cond_scoped(Some(got), pos, Some(&text), false, true)
    }

    /// Twin of `attempt_random_int_self`.
    pub fn attempt_random_int_self(&mut self, pos: i64) -> RowVerdict {
        let hit = std::panic::catch_unwind(|| {
            s1a::random_int_self_op(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some((space, ident, limit, op, byte_length)) = hit else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let acc = match stop {
            Some(_) => self.random_self_acc(space, ident, "integer"),
            None => None,
        };
        if stop.is_none() || acc.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let acc = acc.unwrap();
        let statement = format!("  {acc} := {acc} {op} Random({limit});");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        self.commit_flat(pos, stop, statement);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_random_sub`.
    pub fn attempt_random_sub(&mut self, pos: i64) -> RowVerdict {
        let hit = std::panic::catch_unwind(|| {
            s1a::random_sub_call(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some((dst_off, limit, sub, byte_length)) = hit else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        if stop.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let Some((variable, kind)) = self.ctx.variables.get(&dst_off) else { return RowVerdict::Abort };
        let name = format!("{}{variable}", self.ctx.prefix);
        // Two Words would subtract in AX alone. Preserve the high word
        // when TPC zero-extended the load before SUB/SBB.
        let left = match (kind.as_str(), self.insns[pos as usize + 7].raw.as_slice()) {
            ("integer", [0x99]) => name.clone(),
            ("word", [0x31, 0xd2]) => format!("LongInt({name})"),
            _ => return RowVerdict::Abort,
        };
        let statement = format!("  {name} := {left} - Random({limit}) - {sub};");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        self.commit_flat(pos, stop, statement);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_close`.
    pub fn attempt_close(&mut self, pos: i64) -> RowVerdict {
        let mut hit =
            s1a::close_call(&self.insns, pos, &self.helper_names);
        let mut unchecked = false;
        if hit.is_none() {
            hit = s1a::close_call_unchecked(
                &self.insns,
                pos,
                &self.helper_names,
            );
            unchecked = hit.is_some();
        }
        let Some((file_off, byte_length)) = hit else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let mut file_name = s1b_help::text_file_name(&self.ctx, file_off);
        if file_name.is_none() {
            file_name = s1b_help::untyped_file_name(&self.ctx, file_off);
        }
        if stop.is_none()
            || file_name.is_none()
            || self.standard_files.contains(&file_off)
        {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let statement = format!("  Close({});", file_name.unwrap());
        let lines;
        if unchecked {
            self.ctx.i_minus.push(true);
            lines = if self.ctx.io_bare {
                vec![statement]
            } else {
                vec![
                    "  {$I-}".to_string(),
                    statement,
                    "  {$I+}".to_string(),
                ]
            };
        } else {
            lines = vec![statement];
        }
        let first_addr = self.insns[pos as usize].addr;
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found.flats.insert(first_addr, (end, lines));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_random_byte_self`.
    pub fn attempt_random_byte_self(&mut self, pos: i64) -> RowVerdict {
        let hit = std::panic::catch_unwind(|| {
            s1a::random_byte_self_op(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some((space, ident, limit, op, byte_length)) = hit else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let acc = match stop {
            Some(_) => self.random_self_acc(space, ident, "byte"),
            None => None,
        };
        if stop.is_none() || acc.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let acc = acc.unwrap();
        let statement = format!("  {acc} := {acc} {op} Random({limit});");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        self.commit_flat(pos, stop, statement);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_byte_add_word`.
    pub fn attempt_byte_add_word(&mut self, pos: i64) -> RowVerdict {
        let hit = std::panic::catch_unwind(|| {
            s1a::byte_add_word(&self.insns, pos)
        })
        .ok()
        .flatten();
        let Some((store_addr, word_addr, byte_addr, byte_length)) = hit
        else {
            return RowVerdict::Next;
        };
        let stop = self.take(pos, byte_length);
        let variable = stop
            .map(|_| self.ctx.variables.get(&word_addr))
            .flatten();
        let stored = stop
            .map(|_| self.ctx.variables.get(&store_addr))
            .flatten();
        let target = match stop {
            Some(_) => s1b_help::byte_target(&self.ctx, byte_addr),
            None => None,
        };
        let bentry = self.ctx.variables.get(&byte_addr);
        if stop.is_none()
            || target.is_none()
            || variable.is_none_or(|entry| {
                entry.1 != "word" && entry.1 != "integer"
            })
            || stored.is_none_or(|entry| {
                entry.1 != "word" && entry.1 != "integer"
            })
        {
            return RowVerdict::Skip;
        }
        let target = target.unwrap();
        let source = if bentry.is_some_and(|entry| entry.1 == "shortint") {
            target.clone()
        } else {
            format!("ShortInt({target})")
        };
        let stop = stop.unwrap();
        let line = format!(
            "  {}{} := {}{} + {};",
            self.ctx.prefix,
            stored.unwrap().0,
            self.ctx.prefix,
            variable.unwrap().0,
            source
        );
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    /// Smaller literals use one or two INC/DEC.
    fn far_word_delta(&self, pos: i64) -> Option<(i64, String)> {
        let tail = self.insns.get(pos as usize..)?;
        let &[0x8b, 0x46, src @ 1..=127] = tail.first()?.raw.as_slice() else {
            return None;
        };
        let (op, value, count) = match tail.get(1)?.raw.as_slice() {
            &[opcode @ (0x40 | 0x48)] => {
                let twice = tail.get(2)?.raw == [opcode];
                (if opcode == 0x40 { "+" } else { "-" },
                 if twice { 2 } else { 1 }, if twice { 5 } else { 4 })
            }
            &[opcode @ (0x05 | 0x2d), lo, hi] => {
                let value = u16::from_le_bytes([lo, hi]);
                if !(3..=32767).contains(&value) {
                    return None;
                }
                (if opcode == 0x05 { "+" } else { "-" }, value, 4)
            }
            _ => return None,
        };
        let span = tail.get(..count)?;
        let &[0xc4, 0x7e, dst @ 1..=127] = span[count - 2].raw.as_slice() else {
            return None;
        };
        let store = span.last()?;
        if store.raw != [0x26, 0x89, 0x05] || span.iter().any(|i| i.reloc)
            || span[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        let (source, slot) = s1b_help::value_param(&self.ctx, i64::from(src))?;
        if slot.size != 2 || !matches!(slot.typename.as_str(), "Word" | "Integer") {
            return None;
        }
        let n = self.ctx.slots.iter().position(|s| {
            s.offset == i64::from(dst) && s.is_var && s.size == 4
                && matches!(s.typename.as_str(), "Word" | "Integer")
                && !s.is_link && !s.is_result
        })?;
        let dest = s1b_help::param_slot_name(n as i64);
        let stop = self.take(pos, store.end() - span[0].addr)?;
        (stop == pos + count as i64).then(|| (stop, format!("  {dest} := {source} {op} {value};")))
    }

    // TPC triples AX via SI. Mixing Integer and Word without the cast
    // widens the addition (tests/native_tripled_param.rs).
    fn tripled_param_store(&self, pos: i64) -> Option<String> {
        let v = self.insns.get(pos as usize..)?.get(..7)?;
        let &[0x8b, 0x46, x @ 1..=127] = v[0].raw.as_slice() else { return None };
        let &[0x03, 0x46, base @ 1..=127] = v[4].raw.as_slice() else { return None };
        let &[0xc4, 0x7e, dst @ 1..=127] = v[5].raw.as_slice() else { return None };
        if v[1].raw != [0x8b, 0xf0] || v[2].raw != [0xd1, 0xe0]
            || v[3].raw != [0x01, 0xf0] || v[6].raw != [0x26, 0x89, 0x05]
            || v.iter().any(|i| i.reloc)
            || v[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
            || self.take(pos, 18) != Some(pos + 7)
        {
            return None;
        }
        let (x, factor) = s1b_help::value_param(&self.ctx, i64::from(x))?;
        let (base, addend) = s1b_help::value_param(&self.ctx, i64::from(base))?;
        if factor.size != 2 || addend.size != 2 || addend.typename != "Word" {
            return None;
        }
        let term = match factor.typename.as_str() {
            "Integer" => format!("Word({x})"),
            "Word" => x,
            _ => return None,
        };
        let n = self.ctx.slots.iter().position(|s| {
            s.offset == i64::from(dst) && s.is_var && s.size == 4 && s.typename == "Word"
                && !s.is_link && !s.is_result
        })?;
        let dest = s1b_help::param_slot_name(n as i64);
        Some(format!("  {dest} := {term} * 3 + {base};"))
    }

    // LES, MOV AX, ES:[DI], MOV [DS:off], AX.
    fn far_word_global(&self, pos: i64) -> Option<String> {
        let span = self.insns.get(pos as usize..pos as usize + 3)?;
        let &[0xc4, 0x7e, depth @ 1..=127] = span[0].raw.as_slice() else { return None };
        let &[0xa3, lo, hi] = span[2].raw.as_slice() else { return None };
        if span[1].raw != [0x26, 0x8b, 5] || span.iter().any(|i| i.reloc)
            || span[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
            || self.take(pos, 9) != Some(pos + 3)
        {
            return None;
        }
        let offset = i64::from(u16::from_le_bytes([lo, hi]));
        let dest = self.ctx.variables.get(&offset)?;
        if !matches!(dest.1.as_str(), "word" | "integer") {
            return None;
        }
        let n = self.ctx.slots.iter().position(|s| {
            s.offset == i64::from(depth) && s.is_var && s.size == 4
                && !s.is_link && !s.is_result && matches!(s.typename.as_str(), "Word" | "Integer")
        })?;
        let name = s1b_help::var_text(&self.ctx, offset, dest);
        Some(format!("  {name} := {};", s1b_help::param_slot_name(n as i64)))
    }

    // Two LES stores to the same var Byte.
    fn string_flag(&self, pos: i64) -> Option<String> {
        let span = self.insns.get(pos as usize..pos as usize + 7)?;
        let [cmp, jne, yes, one, skip, no, zero] = span else { return None };
        let &[0x80, 0xbe, lo, hi, ch] = cmp.raw.as_slice() else { return None };
        let &[0xc4, 0x7e, dst @ 1..=127] = yes.raw.as_slice() else { return None };
        let depth = -i64::from(i16::from_le_bytes([lo, hi]));
        if depth <= 128 || jne.raw != [0x75, 9] || skip.raw != [0xeb, 7]
            || yes.raw != no.raw || one.raw != [0x26, 0xc6, 5, 1]
            || zero.raw != [0x26, 0xc6, 5, 0] || span.iter().any(|i| i.reloc)
            || self.jumpers.get(&no.addr)?.as_slice() != [jne.addr]
            || [jne, yes, one, skip, zero].iter().any(|i| self.jumpers.contains_key(&i.addr))
            || self.take(pos, 23)? != pos + 7
        {
            return None;
        }
        let n = self.ctx.slots.iter().position(|s| {
            s.offset == i64::from(dst) && s.is_var && s.size == 4
                && s.typename == "Byte" && !s.is_link && !s.is_result
        })?;
        let dest = s1b_help::param_slot_name(n as i64);
        let src = s1b_help::char_src_text(&self.ctx, "local", depth, 0, None)?;
        if !src.ends_with(']') {
            return None;
        }
        let literal = if (32..=126).contains(&ch) && ch != 39 {
            format!("'{}'", char::from(ch))
        } else {
            format!("#{ch}")
        };
        let line = format!("  if {src} = {literal} then {dest} := 1 else {dest} := 0;");
        (line.len() <= crate::s1b::STATEMENT_CAP).then_some(line)
    }

    /// TPC keeps ES:DI across the assignment and the signed upper clamp.
    /// A Word addend needs an Integer cast to avoid LongInt arithmetic.
    /// See tests/native_tripled_sum_clamp.rs for the compiler bytes.
    fn tripled_sum_clamp(&self, pos: i64) -> Option<Vec<String>> {
        let code = self.insns.get(pos as usize..)?.get(..12)?;
        let raw = |n: usize| code[n].raw.as_slice();
        let &[0x8b, 0x46, x @ 1..=127] = raw(0) else { return None };
        let &[0x03, 0x46, y @ 1..=127] = raw(4) else { return None };
        let &[0xc4, 0x7e, dst @ 1..=127] = raw(5) else { return None };
        let &[0x3b, 0x46, bound @ 1..=127] = raw(8) else { return None };
        if raw(1) != [0x8b, 0xf0] || raw(2) != [0xd1, 0xe0] || raw(3) != [0x01, 0xf0]
            || raw(6) != [0x26, 0x89, 0x05] || raw(7) != [0x26, 0x8b, 0x05]
            || raw(9) != [0x7e, 6] || raw(10) != [0x8b, 0x46, bound] || raw(11) != raw(6)
            || code[9].branch_target != Some(code[11].end())
            || code.iter().any(|i| i.reloc)
            || code[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
            || self.take(pos, 32)? != pos + 12
        {
            return None;
        }
        let value = |offset: u8, allow_word: bool| {
            let (name, slot) = s1b_help::value_param(&self.ctx, i64::from(offset))?;
            match (slot.size, slot.typename.as_str()) {
                (2, "Integer") => Some(name),
                (2, "Word") if allow_word => Some(format!("Integer({name})")),
                _ => None,
            }
        };
        let x = value(x, false)?;
        let y = value(y, true)?;
        let bound = value(bound, false)?;
        let index = self.ctx.slots.iter().position(|s| {
            s.offset == i64::from(dst) && s.is_var && s.size == 4
                && s.typename == "Integer" && !s.is_link && !s.is_result
        })?;
        let dest = s1b_help::param_slot_name(index as i64);
        Some(vec![
            format!("  {dest} := {x} * 3 + {y};"),
            format!("  if {dest} > {bound} then {dest} := {bound};"),
        ])
    }

    /// Twin of `attempt_far_param_store`.
    pub fn attempt_far_store(&mut self, pos: i64) -> RowVerdict {
        if self.ctx.g_plus {
            if let Some(stop) = self.far_record_moves(pos) {
                return RowVerdict::Commit(stop);
            }
        }
        if let Some(line) = self.tripled_param_store(pos) {
            self.commit_flat(pos, pos + 7, line);
            return RowVerdict::Commit(pos + 7);
        }
        if let Some(statement) = self.far_word_global(pos) {
            self.commit_flat(pos, pos + 3, statement);
            return RowVerdict::Commit(pos + 3);
        }
        if let Some(line) = self.string_flag(pos) {
            self.commit_flat(pos, pos + 7, line);
            return RowVerdict::Commit(pos + 7);
        }
        if let Some((stop, statement)) = self.far_word_delta(pos) {
            self.commit_flat(pos, stop, statement);
            return RowVerdict::Commit(stop);
        }
        // Signed var clamp: TPC reuses ES:DI.
        if let Some(span) = self.insns.get(pos as usize..pos as usize + 5) {
            if let [0xc4, 0x7e, disp @ 1..=127] = span[0].raw.as_slice() {
                let depth = i64::from(*disp);
                if span[1].raw == [0x26, 0x83, 0x3d, 0]
                    && span[2].raw == [0x7d, 5]
                    && span[3].raw == [0x31, 0xc0]
                    && span[4].raw == [0x26, 0x89, 5]
                    && !span.iter().any(|i| i.reloc)
                    && !span[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
                    && self.take(pos, 14) == Some(pos + 5)
                {
                    if let Some(slot) = self.ctx.slots.iter().find(|s| s.offset == depth
                        && s.size == 4 && s.is_var && !s.is_link && !s.is_result
                        && matches!(s.typename.as_str(), "Word" | "Integer"))
                    {
                        if let Some(name) = s1b_help::far_param_name(&self.ctx, depth) {
                            let test = if slot.typename == "Word" {
                                format!("Integer({name})")
                            } else {
                                name.clone()
                            };
                            self.commit_flat(pos, pos + 5, format!("  if {test} < 0 then {name} := 0;"));
                            return RowVerdict::Commit(pos + 5);
                        }
                    }
                }
            }
        }
        let got = std::panic::catch_unwind(|| {
            s1a::far_slot_store(&self.insns, pos)
        })
        .ok()
        .flatten();
        let Some((depth, kind, value, byte_length)) = got else {
            return self.attempt_far_word_update(pos);
        };
        let name = s1b_help::far_param_name(&self.ctx, depth);
        let stop = self.take(pos, byte_length);
        if name.is_none() || stop.is_none() {
            return RowVerdict::Next;
        }
        let name = name.unwrap();
        let stop = stop.unwrap();
        let slot = self
            .ctx
            .slots
            .iter()
            .find(|slot| slot.offset == depth && slot.is_var);
        // Turbo Pascal stores both words of a LongInt constant.
        if self.ctx.compose && slot.is_some_and(|slot| slot.typename == "LongInt") {
            let high = self.insns.get(stop as usize).map(|ins| ins.raw.as_slice());
            let Some(&[0x26, 0xc7, 0x45, 0x02, low, high]) = high else { return RowVerdict::Next };
            let value = (value & 0xffff) | i64::from(i16::from_le_bytes([low, high])) << 16;
            if self.consumed.contains(&stop) || self.label_addrs.contains(&self.insns[stop as usize].addr) {
                return RowVerdict::Next;
            }
            self.commit_flat(pos, stop + 1, format!("  {name} := {value};"));
            return RowVerdict::Commit(stop + 1);
        }
        let statement = if slot.is_some_and(|slot| {
            slot.typename == "string"
        }) && kind == "byte"
            && value == 0
        {
            format!("  {name} := '';")
        } else {
            format!("  {name} := {value};")
        };
        self.commit_flat(pos, stop, statement);
        RowVerdict::Commit(stop)
    }

    // D := D +/- X reuses ES:DI.
    fn attempt_far_word_update(&mut self, pos: i64) -> RowVerdict {
        let Some([les, load, delta, store]) = self.insns.get(pos as usize..pos as usize + 4)
        else {
            return RowVerdict::Next;
        };
        let &[0xc4, 0x7e, dst @ 1..=127] = les.raw.as_slice() else {
            return RowVerdict::Next;
        };
        if load.raw.as_slice() != [0x26, 0x8b, 0x05]
            || store.raw.as_slice() != [0x26, 0x89, 0x05]
            || les.reloc
            || [load, delta, store].iter().any(|i| i.reloc || self.jumpers.contains_key(&i.addr))
            || self.take(pos, 12) != Some(pos + 4)
        {
            return RowVerdict::Next;
        }
        let Some((n, target)) = self.ctx.slots.iter().enumerate().find(|(_, s)| {
            s.offset == i64::from(dst) && s.is_var && s.size == 4
                && matches!(s.typename.as_str(), "Word" | "Integer") && !s.is_link && !s.is_result
        }) else {
            return RowVerdict::Next;
        };
        let dest = s1b_help::param_slot_name(n as i64);
        let rhs = match delta.raw.as_slice() {
            &[0x05 | 0x2d, lo, hi] => {
                let value = u16::from_le_bytes([lo, hi]);
                if !(3..=32767).contains(&value) {
                    return RowVerdict::Next;
                }
                value.to_string()
            }
            &[0x03 | 0x2b, 0x46, src @ 1..=127] => {
                let Some((name, slot)) = s1b_help::value_param(&self.ctx, i64::from(src)) else {
                    return RowVerdict::Next;
                };
                if slot.size != 2 || !matches!(slot.typename.as_str(), "Word" | "Integer") {
                    return RowVerdict::Next;
                }
                if slot.typename == target.typename {
                    name
                } else {
                    format!("{}({name})", target.typename)
                }
            }
            _ => return RowVerdict::Next,
        };
        let op = if matches!(delta.raw[0], 0x05 | 0x03) { "+" } else { "-" };
        self.commit_flat(pos, pos + 4, format!("  {dest} := {dest} {op} {rhs};"));
        RowVerdict::Commit(pos + 4)
    }

    /// Twin of `attempt_halt`.
    pub fn attempt_halt(&mut self, pos: i64) -> RowVerdict {
        if pos + 2 > self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let setup = crate::span::at(&self.insns, pos);
        let call = crate::span::at(&self.insns, pos + 1);
        if !self.is_helper(call, "halt") || self.main_call_has_interior_label(pos, pos + 2) {
            return RowVerdict::Next;
        }
        let code;
        if (setup.raw == [0x31, 0xc0] || setup.raw == [0x33, 0xc0])
            && !setup.reloc
        {
            code = 0;
        } else if setup.raw.first() == Some(&0xb8)
            && setup.raw.len() == 3
            && !setup.reloc
        {
            code = u16::from_le_bytes([setup.raw[1], setup.raw[2]]) as i64;
        } else {
            return RowVerdict::Next;
        }
        let statement = if code == 0 {
            "  Halt;".to_string()
        } else {
            format!("  Halt({code});")
        };
        let length = setup.raw.len() as i64 + call.raw.len() as i64;
        let Some(stop) = self.take(pos, length) else {
            return RowVerdict::Next;
        };
        self.commit_flat(pos, stop, statement);
        RowVerdict::Commit(stop)
    }

    /// Preserve carry propagation and the order of the two word stores.
    fn far_long_update(&self, pos: i64) -> Option<(String, i64)> {
        let body = self.insns.get(pos as usize..)?;
        if body.len() < 6 || body[1].raw != [0x99] {
            return None;
        }
        let (0, ("frame", disp)) = s1a::reg_load(&body[0])? else {
            return None;
        };
        if disp >= 0 {
            return None;
        }
        let src = s1b_help::word_ref_text(&self.ctx, "frame", disp, "integer")?;
        let sub = body[2].raw == [0x8b, 0xc8];
        if sub && body[3].raw != [0x8b, 0xda] {
            return None;
        }
        let (op, les, len) = if sub { ("-", 4, 11) } else { ("+", 2, 7) };
        let opcode: &[u8] = if sub { &[0xa1] } else { &[0x03, 0x06] };
        if let Some(low) = body[les].raw.strip_prefix(opcode) {
            let [a, b] = *low else { return None };
            let addr = u16::from_le_bytes([a, b]);
            let seq = body.get(..len - 1)?;
            if addr > 0xfffc || seq.iter().any(|i| i.reloc) {
                return None;
            }
            let [c, d] = (addr + 2).to_le_bytes();
            if seq[len - 3].raw != [0xa3, a, b] || seq[len - 2].raw != [0x89, 0x16, c, d]
                || (sub && (seq[5].raw != [0x8b, 0x16, c, d]
                    || seq[6].raw != [0x2b, 0xc1] || seq[7].raw != [0x1b, 0xd3]))
                || (!sub && seq[3].raw != [0x13, 0x16, c, d])
            {
                return None;
            }
            let dest = s1b_help::word_ref_text(&self.ctx, "mem", addr as i64, "longint")?;
            return Some((format!("  {dest} := {dest} {op} {src};"), pos + seq.len() as i64));
        }
        if sub {
            if body.len() < 11
                || body[5].raw != [0x26, 0x8b, 0x05]
                || body[6].raw != [0x26, 0x8b, 0x55, 0x02]
                || body[7].raw != [0x2b, 0xc1] || body[8].raw != [0x1b, 0xd3]
            {
                return None;
            }
        } else {
            if body.len() < 7 || body[3].raw != [0x26, 0x03, 0x05]
                || body[4].raw != [0x26, 0x13, 0x55, 0x02]
            {
                return None;
            }
        };
        if body[..len].iter().any(|i| i.reloc)
            || body[len - 2].raw != [0x26, 0x89, 0x05]
            || body[len - 1].raw != [0x26, 0x89, 0x55, 0x02]
        {
            return None;
        }
        let ptr = &body[les].raw;
        if ptr.len() != 3 || ptr[..2] != [0xc4, 0x7e] || !(1..128).contains(&ptr[2]) {
            return None;
        }
        let depth = ptr[2] as i64;
        if !self.ctx.slots.iter().any(|s| {
            s.offset == depth && s.is_var && s.size == 4 && s.typename == "LongInt"
        }) {
            return None;
        }
        let dest = s1b_help::far_param_name(&self.ctx, depth)?;
        Some((format!("  {dest} := {dest} {op} {src};"), pos + len as i64))
    }

    /// Twin of `attempt_long_arith`.
    pub fn attempt_long_arith(&mut self, pos: i64) -> RowVerdict {
        if let Some((line, stop)) = self.far_long_update(pos) {
            self.commit_flat(pos, stop, line);
            return RowVerdict::Commit(stop);
        }
        let Some((lo, src, op, arg, is_imm, sext, byte_length)) =
            s1a::long_arith_assign(&self.insns, pos)
        else {
            return RowVerdict::Next;
        };
        let stop = self.take(pos, byte_length);
        if stop.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let entry = self.ctx.variables.get(&lo);
        // LongInt gaps have declarations outside the variable map. The
        // long_arith row precedes word_zero, so Skip would hide the clear.
        if op == "=" && entry.is_none() {
            return self.paired_zero_store(pos, lo)
                .map_or(RowVerdict::Skip, RowVerdict::Commit);
        }
        if entry.is_none_or(|entry| entry.1 != "longint") {
            return RowVerdict::Skip;
        }
        let entry = entry.unwrap();
        let rhs;
        if op == "=" {
            rhs = "0".to_string();
        } else if is_imm && arg.is_some() {
            rhs = format!(
                "{}{} {op} {}",
                self.ctx.prefix, entry.0, arg.unwrap()
            );
        } else if !is_imm {
            let ventry = self.ctx.variables.get(&src);
            if ventry.is_none_or(|ventry| ventry.1 != sext.unwrap_or("")) {
                return RowVerdict::Skip;
            }
            rhs = format!(
                "{}{} + {}{}",
                self.ctx.prefix, entry.0, self.ctx.prefix, ventry.unwrap().0
            );
        } else {
            return RowVerdict::Abort;
        }
        let line = format!("  {}{} := {rhs};", self.ctx.prefix, entry.0);
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    /// A near procedure without parameters or a result. In a unit, only
    /// accept a final call to an earlier private routine without a link.
    fn own_near_call(&self, pos: i64) -> Option<(i64, i64)> {
        let call = crate::span::at(&self.insns, pos);
        let target = call.branch_target?;
        // A fresh global assignment also starts a statement: it cannot
        // consume an AL or AX result from the preceding procedure.
        let fresh_store = self.insns.get(pos as usize + 1..).is_some_and(|rest| match rest {
            [load, store, ..] if matches!(load.raw.as_slice(), [0xa1, _, _]) =>
                matches!(store.raw.as_slice(), [0xa3, _, _]),
            [store, ..] => matches!(store.raw.as_slice(), [0xc6, 6, _, _, 0 | 1]),
            _ => false,
        });
        let unit_tail = self.ctx.g_plus && !self.ctx.main_body && (call.end() == self.ctx.body_end || fresh_store)
            && target < self.ctx.body_start && !self.ctx.nested_owners.contains_key(&target)
            && !self.ctx.declined_calls.contains_key(&call.addr)
            && !self.ctx.entries.get(&self.ctx.paragraph).is_some_and(|group| group.contains_key(&target))
            && (pos == 0 || self.insns[pos as usize - 1].raw != [0x0e]);
        let plain = (self.ctx.compose || unit_tail) && call.raw.len() == 3 && call.raw[0] == 0xe8 && !call.reloc
            && self.span_set.contains(&target) && self.ret_of.get(&target) == Some(&0)
            && !self.ctx.results.contains_key(&target)
            && self.ctx.params.get(&target).is_none_or(|slots| slots.is_empty());
        plain.then_some((target, 3))
    }

    // The byte reload identifies a Boolean-sized result. Keep the raw
    // byte comparison even for values outside the Boolean range.
    fn repeat_byte_call(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || self.ctx.compose || self.ctx.main_body { return None; }
        let [call, cmp, back, ..] = self.insns.get(pos as usize..)? else { return None };
        let &[0x3c, value] = cmp.raw.as_slice() else { return None };
        if value == 0 || !matches!(call.raw.as_slice(), [0xe8, _, _])
            || back.raw != [0x75, 0xf9] || back.branch_target? != call.addr
            || self.label_addrs.contains(&cmp.addr) || self.label_addrs.contains(&back.addr)
        {
            return None;
        }
        let target = call.branch_target?;
        if target >= self.ctx.body_start || !self.span_set.contains(&target)
            || self.ret_of.get(&target) != Some(&0) || self.ctx.declined_calls.contains_key(&target)
            || self.ctx.results.get(&target)?.as_str() != "Boolean"
            || !self.ctx.params.get(&target)?.is_empty()
        {
            return None;
        }
        let name = s1b_help::own_name(&self.ctx, target);
        let stop = self.straight_group(pos, 3)?;
        self.commit_line(pos, stop, format!("  repeat until Byte({name}) = {value};"))
    }

    /// Twin of `attempt_near_call`.
    pub fn attempt_near_call(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.repeat_byte_call(pos) {
            return RowVerdict::Commit(stop);
        }
        if self.ctx.g_plus && !self.ctx.nested_owners.is_empty() {
            if let Some(stop) = self.self_index_call(pos).or_else(|| self.linked_buffer_call(pos))
                .or_else(|| self.child_byte_guard(pos))
                .or_else(|| self.unit_link_updates(pos)) {
                return RowVerdict::Commit(stop);
            }
        }
        let mut declined = HashMap::with_capacity(self.ctx.declined_calls.len());
        for (key, val) in self.ctx.declined_calls.iter() {
            declined.insert(*key, *val);
        }
        let hit = s1a::near_call_pair(
            &self.insns,
            pos,
            &self.span_set,
            &declined,
        );
        let Some((target, byte_length)) = hit.or_else(|| self.own_near_call(pos))
            .or_else(|| self.unit_link_call(pos)) else {
            return RowVerdict::Next;
        };
        let stop = self.take(pos, byte_length);
        if stop.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let mut back = pos - 1;
        while back >= 0
            && crate::span::at(&self.insns, back).id == X86_INS_PUSH
            && !self.consumed.contains(&back)
        {
            back -= 1;
        }
        if back != pos - 1 {
            return RowVerdict::Next;
        }
        let observed = self.ctx.entries.get(&self.ctx.paragraph);
        let seen =
            observed.is_some_and(|group| group.contains_key(&target));
        if !seen && target >= self.ctx.body_start - 3 {
            return RowVerdict::Abort;
        }
        let name = s1b_help::own_name(&self.ctx, target);
        // An empty repeat has its back edge on the call itself. There is
        // no separate body to register with the repeat renderer.
        if self.ctx.g_plus && self.ctx.bundle_rows && seen && byte_length == 4
            && self.ctx.results.get(&target).is_some_and(|kind| kind == "Boolean")
            && self.ctx.params.get(&target).is_none_or(|slots| slots.is_empty())
        {
            if let Some([push, call, test, retry]) = self.insns.get(pos as usize..pos as usize + 4) {
                let line = format!("  repeat until {name};");
                if push.raw == [0x0e] && call.branch_target == Some(target)
                    && test.raw == [0x08, 0xc0] && matches!(retry.raw.as_slice(), [0x74, _])
                    && retry.branch_target == Some(push.addr) && line.len() <= crate::s1b::STATEMENT_CAP
                    && self.jumpers.get(&push.addr).is_some_and(|j| j.as_slice() == [retry.addr])
                    && [push, call, test, retry].iter().all(|i| !self.ctx.unlifted_sites.contains(&i.addr))
                    && [call, test, retry].iter().all(|i| !i.reloc && !self.label_addrs.contains(&i.addr))
                    && self.take(pos, retry.end() - push.addr) == Some(stop + 2)
                {
                    self.commit_flat(pos, stop + 2, line);
                    return RowVerdict::Commit(stop + 2);
                }
            }
        }
        let line = format!("  {name};");
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    /// TPC 7.01 widens a Byte field to DX:AX before testing it against
    /// a LongInt value parameter. See tests/native_field_long_else.rs.
    fn field_long_else(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?.get(..13)?;
        let [0x8a, 0x85, lo, hi] = code[5].raw.as_slice() else { return None };
        let [0x3b, 0x46, low] = code[11].raw.as_slice() else { return None };
        let target = code[12].branch_target?;
        if !(4..=125).contains(low)
            || code[6].raw != [0x30, 0xe4] || code[7].raw != [0x31, 0xd2]
            || code[8].raw != [0x3b, 0x56, *low + 2]
            || code[9].raw != [0x7c, 7] || code[9].branch_target != Some(code[12].end())
            || !matches!(code[10].raw.as_slice(), [0x7f, _])
            || code[10].branch_target != Some(target)
            || !matches!(code[12].raw.as_slice(), [0x77, _])
            || code.iter().any(|i| i.reloc)
        {
            return None;
        }
        let (("counter", "local", depth, 0), stride, 5) =
            crate::m1::ifield_chain(code, 0, 13)? else { return None };
        if code[0].raw.first() != Some(&0x8a) || code[2].raw.first() != Some(&0xba)
            || code[0].raw.len() != (if depth <= 128 { 3 } else { 4 })
        {
            return None;
        }
        let index = self.ctx.frame_locals.get(&depth).filter(|v| v.1 == "byte")?;
        let addr = i64::from(u16::from_le_bytes([*lo, *hi]));
        let field = s1b_help::record_field_ref(&self.ctx, &index.0, stride, addr, 1)?;
        let param = self.ctx.slots.iter().position(|s| {
            s.offset == i64::from(*low) && s.size == 4 && s.typename == "LongInt"
                && !s.is_var && !s.is_result && !s.is_link
        })?;
        let cond = format!("{field} <= {}", s1b_help::param_slot_name(param as i64));
        let len = code[12].end() - code[0].addr;
        let got = ("table".into(), 0, 0, false, 4, "ja".into(), target, len);
        self.commit_cond_else(pos, &got, &cond)
    }

    // TPC widens the Byte field before a signed Integer comparison.
    // For a distant join JLE enters the body, jumping over the near JMP.
    fn widened_field_param_guard(&mut self, pos: i64) -> Option<i64> {
        let rows = self.insns.get(pos as usize..pos as usize + 8)?;
        let [scale, _, _, load, widen, cmp, enter, skip] = rows else { return None };
        let &[0x8a, 0x85, lo, hi] = load.raw.as_slice() else { return None };
        let &[0x3b, 0x46, offset] = cmp.raw.as_slice() else { return None };
        let body = insn_end(skip);
        let join = skip.branch_target?;
        if scale.raw.first() != Some(&0xb8) || widen.raw != [0x30, 0xe4]
            || offset == 0 || offset > 127 || enter.raw != [0x7e, 3]
            || enter.branch_target != Some(body) || skip.raw.first() != Some(&0xe9)
            || join - body <= 127 || rows.iter().any(|i| i.reloc)
            || rows[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
            || self.take(pos, body - scale.addr)? != pos + 8
        {
            return None;
        }
        let (crate::m1::ScaledInner::Counter(("counter", "local", depth, 0)), stride, end) =
            crate::m1::ifield_scaled(&self.insns, pos, self.insns.len() as i64)?
        else { return None };
        let (index, kind) = self.ctx.frame_locals.get(&depth)?;
        let (param, slot) = s1b_help::value_param(&self.ctx, i64::from(offset))?;
        if end != pos + 3 || kind != "word" || slot.size != 2 || slot.typename != "Integer" {
            return None;
        }
        let disp = i64::from(u16::from_le_bytes([lo, hi]));
        let field = s1b_help::record_field_ref(&self.ctx, index, stride, disp, 1)?;
        let header = format!("  if {field} <= {param} then");
        if field.contains(" - ") || header.len() > crate::s1b::STATEMENT_CAP
            || !self.far_then_body_ok(scale.addr, body, join)
        {
            return None;
        }
        self.found.conds.insert(scale.addr, (join, header, body));
        self.consumed.extend(pos..pos + 8);
        Some(pos + 8)
    }

    /// Twin of `attempt_ifield_byte_if`.
    pub fn attempt_ifield_byte_if(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.field_long_else(pos).or_else(|| self.widened_field_param_guard(pos)) {
            return RowVerdict::Commit(stop);
        }
        let head = self.ifield_cmp_head(pos, 1)
            .map(|(field, kind, imm, end)| (field, kind, imm.to_string(), end))
            .or_else(|| self.folded_byte_guard(pos, false));
        let Some((field_ref, fkind, imm, jcpos)) = head else {
            return RowVerdict::Next;
        };
        if jcpos + 1 >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let jcc = crate::span::at(&self.insns, jcpos + 1);
        if has_pfx(&jcc.raw, &[0xF2]) {
            return RowVerdict::Next;
        }
        let cond = match jcc.id {
            X86_INS_JNE => "=",
            X86_INS_JE => "<>",
            X86_INS_JB => ">=",
            X86_INS_JAE => "<",
            X86_INS_JBE => ">",
            X86_INS_JA => "<=",
            _ => return RowVerdict::Next,
        };
        if jcc.raw.len() != 2 || jcc.reloc || jcc.branch_target.is_none() {
            return RowVerdict::Next;
        }
        if fkind != "byte" {
            return RowVerdict::Next;
        }
        let cond_text = format!("{field_ref} {cond} {imm}");
        let length: i64 = self.insns[pos as usize..(jcpos + 2) as usize]
            .iter()
            .map(|ins| ins.raw.len() as i64)
            .sum();
        let got = (
            "table".to_string(),
            0,
            0,
            true,
            1,
            jcc.mnemonic.clone(),
            jcc.branch_target.unwrap(),
            length,
        );
        match self.commit_cond(Some(got), pos, Some(&cond_text)) {
            Some(stop) => RowVerdict::Commit(stop),
            None => RowVerdict::Next,
        }
    }

    /// Twin of `attempt_read_int`.
    pub fn attempt_read_int(&mut self, pos: i64) -> RowVerdict {
        let Some((file_off, dest, terminator, byte_length)) =
            s1a::read_int_call(&self.insns, pos, &self.helper_names)
        else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let file_name = s1b_help::text_file_name(&self.ctx, file_off);
        if stop.is_none() || file_name.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let entry = self.ctx.variables.get(&dest.1);
        let ok = match dest.0 {
            "word" => {
                entry.is_some_and(|entry| {
                    entry.1 == "word" || entry.1 == "integer"
                })
            }
            "long" => {
                entry.is_some_and(|entry| entry.1 == "longint")
            }
            "byte" => {
                entry.is_some_and(|entry| {
                    entry.1 == "byte" || entry.1 == "shortint"
                })
            }
            _ => false,
        };
        if !ok {
            return RowVerdict::Abort;
        }
        let entry = entry.unwrap();
        let name = if terminator { "ReadLn" } else { "Read" };
        let line = format!(
            "  {name}({}{});",
            s1a::file_argument(
                &self.standard_files,
                &file_name.unwrap(),
                file_off
            ),
            format!("{}{}", self.ctx.prefix, entry.0)
        );
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_read_str_farfield`.
    pub fn attempt_read_str_farfield(&mut self, pos: i64) -> RowVerdict {
        let hit = std::panic::catch_unwind(|| {
            s1a::read_str_farfield_call(
                &self.insns,
                pos,
                &self.helper_names,
            )
        })
        .ok()
        .flatten();
        let Some((file_off, part, maxlen, terminator, byte_length)) = hit
        else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let file_name = s1b_help::text_file_name(&self.ctx, file_off);
        if stop.is_none() || file_name.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let dest = s1b_help::ptr_table_text(
            &self.ctx,
            part.0,
            part.1,
            part.2,
            part.3,
            part.4,
            part.5,
            Some(maxlen),
        );
        if dest.is_none() {
            return RowVerdict::Next;
        }
        let name = if terminator { "ReadLn" } else { "Read" };
        let line = format!(
            "  {name}({}{});",
            s1a::file_argument(
                &self.standard_files,
                &file_name.unwrap(),
                file_off
            ),
            dest.unwrap()
        );
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_ptr_assign`.
    pub fn attempt_ptr_assign(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.frame_pointer_parts(pos) {
            return RowVerdict::Commit(stop);
        }
        let got = std::panic::catch_unwind(|| {
            s1a::ptr_str_assign(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some((ptr, field, literal, maxlen, byte_length)) = got else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let cell = self.pointer_cell(ptr);
        if stop.is_none() || cell.is_none() {
            return RowVerdict::Next;
        }
        let stop = stop.unwrap();
        let (pointer, layout) = cell.unwrap();
        let dest = self.pointer_dest(&pointer, &layout, field);
        let entry = layout.get(&field);
        if dest.is_none()
            || entry.is_none_or(|entry| entry.0 != "string")
            || entry.is_some_and(|entry| entry.1 != Some(maxlen))
            || !self.note_literal(literal)
        {
            return RowVerdict::Next;
        }
        let line = format!(
            "  {} := {};",
            dest.unwrap(),
            s1b_help::pas_string_literal(
                self.ctx.record_text.get(&literal).unwrap()
            )
        );
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_read_str_tablecell`.
    pub fn attempt_read_str_tablecell(&mut self, pos: i64) -> RowVerdict {
        let hit = std::panic::catch_unwind(|| {
            s1a::read_str_tablecell_call(
                &self.insns,
                pos,
                &self.helper_names,
            )
        })
        .ok()
        .flatten();
        let Some((file_off, part, maxlen, terminator, byte_length)) = hit
        else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let file_name = s1b_help::text_file_name(&self.ctx, file_off);
        if stop.is_none() || file_name.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let dest = s1b_help::table_source_text(
            &self.ctx,
            part.0,
            part.1,
            part.2,
            part.3,
            part.4,
            Some(maxlen),
        );
        if dest.is_none() {
            return RowVerdict::Next;
        }
        let name = if terminator { "ReadLn" } else { "Read" };
        let line = format!(
            "  {name}({}{});",
            s1a::file_argument(
                &self.standard_files,
                &file_name.unwrap(),
                file_off
            ),
            dest.unwrap()
        );
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_str_eq_repeat`.
    pub fn attempt_str_eq_repeat(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let cond = std::panic::catch_unwind(|| {
            s1a::str_eq_cmp(&self.insns, pos, &self.helper_names, false, None)
        })
        .ok()
        .flatten();
        let Some((var_off, literal, target, byte_length, text)) = cond
        else {
            return RowVerdict::Next;
        };
        if target >= first_addr {
            return RowVerdict::Next;
        }
        let vname = match self.ctx.variables.get(&var_off) {
            Some(entry) if entry.1 == "string" => entry.0.clone(),
            _ => return RowVerdict::Next,
        };
        let stop = self.take_rtl(pos, byte_length);
        if stop.is_none() || !self.note_literal(literal) {
            return RowVerdict::Next;
        }
        let stop = stop.unwrap();
        let line = format!(
            "  until {}{} {text} {};",
            self.ctx.prefix,
            vname,
            s1b_help::pas_string_literal(
                self.ctx.record_text.get(&literal).unwrap()
            )
        );
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        if !self.loop_ok(target, pos, end) {
            return RowVerdict::Next;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found.repeats.insert(first_addr, (target, end, line));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_str_eq_table`.
    pub fn attempt_str_eq_table(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let cond = std::panic::catch_unwind(|| {
            crate::m1::str_table_eq_cmp(&self.insns, &self.probe_ctx, pos)
        })
        .ok()
        .flatten();
        let Some((part, literal, target, byte_length, text)) = cond else {
            return RowVerdict::Next;
        };
        let side = s1b_help::table_source_text(
            &self.ctx,
            part.0,
            part.1,
            part.2,
            part.3,
            part.4,
            None,
        );
        if side.is_none() {
            return RowVerdict::Next;
        }
        let stop = self.take(pos, byte_length);
        if stop.is_none() || !self.note_literal(literal) {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let header_stop = insn_end(&self.insns[(stop - 1) as usize]);
        if target <= header_stop {
            return RowVerdict::Next;
        }
        if target != self.ctx.body_end && !self.by_addr.contains_key(&target)
        {
            return RowVerdict::Abort;
        }
        let line = format!(
            "  if {} {text} {} then",
            side.unwrap(),
            s1b_help::pas_string_literal(
                self.ctx.record_text.get(&literal).unwrap()
            )
        );
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found
            .conds
            .insert(first_addr, (target, line, header_stop));
        RowVerdict::Commit(stop)
    }

    // Both sides of the equality test are named frame Words.
    fn local_word_pair(&mut self, pos: i64) -> Option<i64> {
        let rows = self.insns.get(pos as usize..pos as usize + 3)?;
        let [load, cmp, branch] = rows else { return None };
        let ("local", lhs) = s1a::widen_operand(&load.raw, true, true)? else {
            return None;
        };
        let rhs = match cmp.raw.as_slice() {
            &[0x3b, 0x46, d] => -i64::from(d as i8),
            &[0x3b, 0x86, l, h] => -i64::from(i16::from_le_bytes([l, h])),
            _ => return None,
        };
        let target = branch.branch_target?;
        if lhs < 2 || rhs < 2 || lhs == rhs || (lhs <= 128) != (load.raw.len() == 3)
            || (rhs <= 128) != (cmp.raw.len() == 3) || rows.iter().any(|i| i.reloc)
            || self.label_addrs.contains(&cmp.addr) || self.label_addrs.contains(&branch.addr)
        {
            return None;
        }
        let left = s1b_help::widen_name(&self.ctx, "local", lhs, &["word"])?;
        let right = s1b_help::widen_name(&self.ctx, "local", rhs, &["word"])?;
        // For a distant then-block, JE steps over a near jump to the
        // join. A final goto can bypass the enclosing repeat's test.
        if branch.raw == [0x74, 3] {
            let jump = self.insns.get(pos as usize + 3)?;
            let join = jump.branch_target?;
            if !matches!(jump.raw.as_slice(), [0xe9, _, _]) || jump.reloc
                || target != jump.end() || join - target <= 127 || self.label_addrs.contains(&jump.addr)
            {
                return None;
            }
            let tail = self.insns.get((*self.by_addr.get(&join)? - 1) as usize)?;
            if tail.raw.first() != Some(&0xeb) || tail.reloc || tail.branch_target? <= join
                || !self.by_addr.contains_key(&tail.branch_target?)
                || !self.far_then_body_ok(load.addr, target, join)
            {
                return None;
            }
            let got = ("local".into(), lhs, rhs, false, 2, "jne".into(), join, target - load.addr);
            let text = format!("{left} = {right}");
            return self.commit_cond_scoped(Some(got), pos, Some(&text), false, true);
        }
        if branch.raw.first() != Some(&0x75) || target >= load.addr {
            return None;
        }
        let line = format!("  until {left} = {right};");
        let stop = self.take(pos, branch.end() - load.addr)?;
        if line.len() > crate::s1b::STATEMENT_CAP || !self.loop_ok(target, pos, branch.end()) {
            return None;
        }
        self.consumed.extend(pos..stop);
        self.found.repeats.insert(load.addr, (target, branch.end(), line));
        Some(stop)
    }

    /// TPC loads the frame Word first for both `until I = A` and
    /// `if I = A then Exit`. Only the latter skips a jump to the epilogue.
    fn local_word_param_eq(&mut self, pos: i64) -> Option<i64> {
        let seq = self.insns.get(pos as usize..)?;
        let [load, cmp, jne, ..] = seq else { return None };
        let &[0x8b, 0x86, lo, hi] = load.raw.as_slice() else { return None };
        let &[0x3b, 0x46, disp @ 1..=127] = cmp.raw.as_slice() else { return None };
        let depth = -i64::from(i16::from_le_bytes([lo, hi]));
        let (local, kind) = self.ctx.frame_locals.get(&depth)?;
        let (param, slot) = s1b_help::value_param(&self.ctx, i64::from(disp))?;
        if depth <= 128 || kind != "word" || slot.size != 2 || slot.typename != "Word"
            || !matches!(jne.raw.as_slice(), [0x75, _]) || load.reloc
            || [cmp, jne].iter().any(|i| i.reloc || self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        let target = jne.branch_target?;
        let start = load.addr;
        let stop = if target < start {
            let end = jne.end();
            let line = format!("  until {local} = {param};");
            if line.len() > crate::s1b::STATEMENT_CAP || !self.loop_ok_with_entry(target, pos, end, true)
                || self.jumpers.contains_key(&start) || self.take(pos, end - start)? != pos + 3
            {
                return None;
            }
            self.found.repeats.insert(start, (target, end, line));
            pos + 3
        } else {
            let jump = seq.get(3)?;
            let exit = jump.branch_target?;
            let line = format!("  if {local} = {param} then Exit;");
            if !matches!(jump.raw.as_slice(), [0xeb, _]) || jump.reloc
                || self.jumpers.contains_key(&jump.addr) || target != jump.end()
                || exit != self.ctx.body_end || exit <= target
                || line.len() > crate::s1b::STATEMENT_CAP || self.take(pos, target - start)? != pos + 4
            {
                return None;
            }
            self.found.gotos.insert(start, (exit, line, target));
            pos + 4
        };
        self.consumed.extend(pos..stop);
        Some(stop)
    }

    // The failed match falls through to `until I = N`; the successful
    // arm ends in a Pascal goto past that test. No raw edge needs a
    // label on `until` (tests/native_search_latch.rs).
    fn word_search_latch(&self, pos: i64, top: i64, depth: i64) -> bool {
        let test = &self.insns[pos as usize];
        let back = &self.insns[pos as usize + 1];
        let exit = &self.insns[pos as usize - 1];
        let Some(&step_pos) = self.by_addr.get(&top) else { return false };
        let step = &self.insns[step_pos as usize];
        let Some(&[origin]) = self.jumpers.get(&test.addr).map(Vec::as_slice) else {
            return false;
        };
        // A lifted status test can follow other statements (e.g. Val).
        // Its then arm jumps over the exit to the counter comparison.
        // The structured else owns that jump, so `until` needs no label.
        let status_else = self.found.elses.iter().any(|(&head, &(otherwise, join, skip))| {
            step.end() <= head && head < skip && skip == origin
                && otherwise == exit.addr && join == test.addr
                && self.found.conds.get(&head).is_some_and(|c| c.0 == join && c.2 < skip)
                && self.consumed.contains(&(pos - 1))
        });
        let direct = self.found.conds.get(&step.end()).is_some_and(|&(join, _, body)| {
            join == test.addr && origin >= step.end() && origin < body && body < exit.addr
                && self.found.flats.get(&top).is_some_and(|v| v.0 == step.end())
        });
        self.ctx.frame_locals.get(&depth).is_some_and(|v| v.1 == "word")
            && self.frame_disp(step_pos, 0xff, 0) == Some(depth)
            && (direct || status_else)
            && self.by_addr.get(&origin).is_some_and(|p| self.consumed.contains(p))
            && back.raw.first() == Some(&0x75) && !self.label_addrs.contains(&back.addr)
            && self.found.gotos.get(&exit.addr).is_some_and(|(dest, _, end)| {
                *dest == back.end() && *end == test.addr
            })
    }

    /// Twin of `attempt_local_repeat`.
    pub fn attempt_local_repeat(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.local_word_pair(pos).or_else(|| self.local_word_param_eq(pos)) {
            return RowVerdict::Commit(stop);
        }
        let first = crate::span::at(&self.insns, pos);
        let got = std::panic::catch_unwind(|| {
            s1a::local_cmp_cond(&self.insns, pos)
        })
        .ok()
        .flatten();
        // A value parameter is a local of the callee too.
        let param = got.is_none() && self.ctx.compose;
        let got = got.or_else(|| param.then(|| s1a::param_cmp_cond(&self.insns, pos)).flatten());
        let Some(got) = got else {
            return RowVerdict::Next;
        };
        let target = got.6;
        if target >= first.addr {
            return RowVerdict::Next;
        }
        let depth = got.1;
        // Keep local assembly jumps across a targeted counter test intact.
        if !param && depth > 128 && got.4 == 1 && self.jumpers.contains_key(&first.addr)
            && pos > 0 && self.insns[(pos - 1) as usize].id == X86_INS_JMP
            && (!self.consumed.contains(&(pos - 1))
                || self.found.gotos.contains_key(&self.insns[(pos - 1) as usize].addr))
            && !self.word_search_latch(pos, target, depth)
        {
            return RowVerdict::Next;
        }
        let entry = if param {
            s1b_help::word_ref_entry(&self.ctx, "frame", depth)
        } else {
            self.ctx.frame_locals.get(&depth).cloned()
        };
        let Some(entry) = entry else {
            return RowVerdict::Next;
        };
        let mut single = HashMap::with_capacity(1);
        single.insert(depth, entry);
        let owned = (
            got.0.to_string(),
            got.1,
            got.2,
            got.3,
            got.4,
            got.5,
            got.6,
            got.7,
        );
        let text = s1a::if_cond_text(owned, &single, "");
        if text.is_none() {
            return RowVerdict::Next;
        }
        let stop = self.take(pos, got.7);
        if stop.is_none() {
            return RowVerdict::Next;
        }
        let mut stop = stop.unwrap();
        let mut condition = text.unwrap();
        // In a short-circuit conjunction each failed comparison jumps
        // directly to the loop head. Validate the entire latch together.
        if !param && !self.label_addrs.contains(&self.insns[(stop - 1) as usize].addr) {
            let first_stop = stop;
            while let Some(next) = s1a::local_cmp_cond(&self.insns, stop) {
                if next.6 != target {
                    break;
                }
                let Some(end) = self.take(stop, next.7) else { return RowVerdict::Next };
                if (stop..end).any(|i| self.label_addrs.contains(&self.insns[i as usize].addr)) {
                    return RowVerdict::Next;
                }
                let Some(entry) = self.ctx.frame_locals.get(&next.1) else { return RowVerdict::Next };
                single.clear();
                single.insert(next.1, entry.clone());
                let owned = (next.0.into(), next.1, next.2, next.3, next.4, next.5, next.6, next.7);
                let Some(term) = s1a::if_cond_text(owned, &single, "") else {
                    return RowVerdict::Next;
                };
                if stop == first_stop {
                    condition = format!("({condition})");
                }
                condition.push_str(&format!(" and ({term})"));
                stop = end;
            }
        }
        let line = format!("  until {condition};");
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        if !self.loop_ok(target, pos, end) {
            return RowVerdict::Next;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found.repeats.insert(first.addr, (target, end, line));
        self.fold_word_table_continue(target, first.addr);
        RowVerdict::Commit(stop)
    }

    // Only replace the resolved guard after the enclosing repeat survived
    // loop validation. Its until test cannot carry a Pascal label.
    fn fold_word_table_continue(&mut self, top: i64, test: i64) -> Option<()> {
        let pos = *self.by_addr.get(&top)? as usize + 1;
        let addr = self.insns.get(pos)?.addr;
        let (dest, line, end) = self.found.gotos.get(&addr)?;
        let (base, bound, target) = s1a::word_table_continue(&self.insns, pos)?;
        if target != test || *dest != test || self.ctx.table_layouts.get(&base)?.0 <= bound {
            return None;
        }
        let head = line.strip_suffix(&format!("goto L{test:04X};"))?;
        self.found.flats.insert(addr, (*end, vec![format!("{head}Continue;")]));
        self.found.gotos.shift_remove(&addr);
        Some(())
    }

    /// Twin of `attempt_ptr_source`.
    pub fn attempt_ptr_source(&mut self, pos: i64) -> RowVerdict {
        let got = std::panic::catch_unwind(|| {
            s1a::ptr_str_source(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some((ptr, var_off, maxlen, byte_length)) = got else {
            return RowVerdict::Next;
        };
        if maxlen != 0xff {
            return RowVerdict::Skip;
        }
        let stop = self.take_rtl(pos, byte_length);
        let cell = self.pointer_cell(ptr);
        let target = self.ctx.variables.get(&var_off);
        if stop.is_none()
            || cell.is_none()
            || target.is_none_or(|entry| entry.1 != "string")
        {
            return RowVerdict::Next;
        }
        let stop = stop.unwrap();
        let target = target.unwrap();
        let (pointer, layout) = cell.unwrap();
        let dest = self.pointer_dest(&pointer, &layout, 0);
        if dest.is_none()
            || layout.get(&0).is_none_or(|entry| entry.0 != "string")
        {
            return RowVerdict::Next;
        }
        let line = format!(
            "  {}{} := {};",
            self.ctx.prefix,
            target.0,
            dest.unwrap()
        );
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_read_int_wordcell`.
    pub fn attempt_read_int_wordcell(&mut self, pos: i64) -> RowVerdict {
        let hit = std::panic::catch_unwind(|| {
            s1a::read_int_wordcell_call(
                &self.insns,
                pos,
                &self.helper_names,
            )
        })
        .ok()
        .flatten();
        let Some((file_off, part, terminator, byte_length)) = hit else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let file_name = s1b_help::text_file_name(&self.ctx, file_off);
        if stop.is_none() || file_name.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let part = s1b_help::IfieldPart {
            counter: s1b_help::IfieldCounter::from_scaled(&part.0),
            factor: part.1,
            disp: part.2,
            width: part.3,
        };
        let dest = s1b_help::indexed_field_text(&self.ctx, &part);
        let kind = s1b_help::ifield_kind(
            &self.ctx,
            part.factor,
            part.disp,
            part.width,
        );
        if dest.is_none() || kind.as_deref() != Some("word") && kind.as_deref() != Some("integer")
        {
            return RowVerdict::Next;
        }
        let name = if terminator { "ReadLn" } else { "Read" };
        let line = format!(
            "  {name}({}{});",
            s1a::file_argument(
                &self.standard_files,
                &file_name.unwrap(),
                file_off
            ),
            dest.unwrap()
        );
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_word_copy_frame`.
    pub fn attempt_word_copy_frame(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.record_scatter(pos) {
            return RowVerdict::Commit(stop);
        }
        if !self.ctx.unit_arrays.is_empty() {
            if let Some(stop) = self.unit_array_copy(pos).or_else(|| self.unit_row_store(pos)) {
                return RowVerdict::Commit(stop);
            }
        }
        if pos + 2 > self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let first = crate::span::at(&self.insns, pos);
        let second = crate::span::at(&self.insns, pos + 1);
        if first.reloc || second.reloc {
            return RowVerdict::Next;
        }
        if first.id != X86_INS_MOV || second.id != X86_INS_MOV {
            return RowVerdict::Next;
        }
        let src = s1a::widen_operand(&first.raw, true, true);
        let dst = s1a::widen_operand(&second.raw, false, false);
        if src.is_none() || dst.is_none() {
            return RowVerdict::Next;
        }
        let src = src.unwrap();
        let dst = dst.unwrap();
        if src.0 == "global" && dst.0 == "global" {
            return RowVerdict::Next;
        }
        let kinds = ["word", "integer"];
        let sname = s1b_help::widen_name(&self.ctx, src.0, src.1, &kinds);
        let dname = s1b_help::widen_name(&self.ctx, dst.0, dst.1, &kinds);
        if sname.is_none() || dname.is_none() {
            return RowVerdict::Skip;
        }
        let byte_length = first.raw.len() as i64 + second.raw.len() as i64;
        let stop = self.take(pos, byte_length);
        if stop.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let line = format!("  {} := {};", dname.unwrap(), sname.unwrap());
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Skip;
        }
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_ioresult_nonzero`.
    pub fn attempt_ioresult_nonzero(&mut self, pos: i64) -> RowVerdict {
        self.ioresult_condition(pos, X86_INS_JE, "<>")
    }

    fn ioresult_condition(&mut self, pos: i64, skip: i64, relation: &str) -> RowVerdict {
        let first = crate::span::at(&self.insns, pos);
        if !self.is_helper(first, "ioresult") {
            return RowVerdict::Next;
        }
        if pos + 2 >= self.insns.len() as i64 || self.main_call_has_interior_label(pos, pos + 3) {
            return RowVerdict::Next;
        }
        let test = crate::span::at(&self.insns, pos + 1);
        let jump = crate::span::at(&self.insns, pos + 2);
        if test.reloc || test.raw != [0x09, 0xc0] {
            return RowVerdict::Next;
        }
        if jump.reloc || jump.id != skip || has_pfx(&jump.raw, &[0xF2])
            || jump.raw.len() != 2
            || jump.branch_target.is_none_or(|t| t <= insn_end(jump))
        {
            return RowVerdict::Next;
        }
        let target = jump.branch_target.unwrap();
        if target - insn_end(jump) > 127
            || target != self.ctx.body_end && !self.by_addr.contains_key(&target)
            || self.cond_crossed(first.addr, target)
        {
            return RowVerdict::Next;
        }
        // A transfer across the join in either direction must stay in
        // BASM. A nested guard wholly inside this body is still eligible.
        if self.ctx.main_body && s1a::check_then_body(
            &self.insns, pos, 3, target, self.ctx.body_end, &self.by_addr,
            &self.label_addrs, &self.jumpers, false, false,
        ).is_none() {
            return RowVerdict::Next;
        }
        let statement = format!("  if IOResult {relation} 0 then");
        let header_stop = insn_end(jump);
        for n in pos..pos + 3 {
            self.consumed.insert(n);
        }
        self.found
            .conds
            .insert(first.addr, (target, statement, header_stop));
        RowVerdict::Commit(pos + 3)
    }

    fn indexed_equalities(&self, start: usize) -> Option<(String, i64, i64)> {
        let code = self.insns.get(start..start + 28)?;
        let target = code[13].branch_target?;
        let term = |offset: usize| {
            let cmp = &code[offset + 12];
            let branch = &code[offset + 13];
            if cmp.raw != [0x3b, 0xc2] || cmp.reloc || branch.reloc
                || branch.raw.len() != 2 || branch.raw[0] != 0x75
                || branch.branch_target != Some(target)
            {
                return None;
            }
            // TPC evaluates the right operand into DX before loading AX.
            let right = self.local_dx_field(start + offset, [0x8b, 0x95])?;
            let left = self.local_dx_field(start + offset + 6, [0x8b, 0x85])?;
            Some(format!("({left} = {right})"))
        };
        let text = format!("{} and {}", term(0)?, term(14)?);
        let length = code.iter().map(|ins| ins.raw.len() as i64).sum();
        Some((text, target, length))
    }

    /// Direct equality loads the field into AX. With an adjusted global,
    /// TPC keeps the field in DX while computing the left operand in AX.
    fn field_global_head(&self, pos: i64) -> Option<(String, String, String, i64)> {
        let rows = self.insns.get(pos as usize..)?;
        if rows.len() < 6 || rows[0].raw.first() != Some(&0xb8)
            || rows[3].reloc || rows[4].reloc
        {
            return None;
        }
        let [0x8b, reg, lo, hi] = rows[3].raw.as_slice() else { return None };
        let disp = i64::from(u16::from_le_bytes([*lo, *hi]));
        let (lo, hi) = match (*reg, rows[4].raw.as_slice()) {
            (0x85, [0x3b, 0x06, lo, hi]) if rows[5].raw.first() == Some(&0x75) => (lo, hi),
            (0x95, [0xa1, lo, hi]) if rows.len() >= 8 => (lo, hi),
            _ => return None,
        };
        let addr = i64::from(u16::from_le_bytes([*lo, *hi]));
        let var = self.ctx.variables.get(&addr)?;
        if var.1 != "integer" {
            return None;
        }
        let (crate::m1::ScaledInner::Counter(c), factor, end) =
            crate::m1::ifield_scaled(&self.insns, pos, self.insns.len() as i64)?
        else { return None };
        if end != pos + 3 || c.0 != "counter" || c.1 != "local"
            || s1b_help::counter_kind(&self.ctx, c.0, c.1, c.2)? != "integer"
            || s1b_help::ifield_kind(&self.ctx, factor, disp, 2)? != "integer"
        {
            return None;
        }
        let counter = s1b_help::IfieldCounter::from_counter4(c.0, c.1, c.2, c.3);
        let index = s1b_help::ifield_counter_text(&self.ctx, &counter)?;
        let field = s1b_help::record_field_ref(&self.ctx, &index, factor, disp, 2)
            .filter(|field| !field.contains(" - "))?;
        let name = s1b_help::var_text(&self.ctx, addr, var);
        if *reg == 0x85 {
            return Some((field, "integer".into(), name, pos + 4));
        }
        let (op, magnitude, cmp) = match rows[5].raw.as_slice() {
            [0x40] | [0x48] => {
                let op = if rows[5].raw[0] == 0x40 { "+" } else { "-" };
                if rows[6].raw == rows[5].raw { (op, 2, 7) } else { (op, 1, 6) }
            }
            [0x05, 3, 0] => ("+", 3, 6),
            [0x2d, 3, 0] => ("-", 3, 6),
            _ => return None,
        };
        if rows[cmp].raw != [0x3b, 0xc2] || rows[5..=cmp].iter().any(|i| i.reloc) {
            return None;
        }
        Some((format!("{name} {op} {magnitude}"), "integer".into(), field, pos + cmp as i64))
    }

    // TPC short-circuits (T[I].A <> 0) and (T[I].B = 0) with JE
    // and JNE to the same continuation. The body may Exit before
    // reaching that continuation (tests/native_field_zero_pair.rs).
    fn field_zero_pair(&self, next: i64, target: i64) -> Option<(String, i64)> {
        let (right, _, 0, cmp) = self.ifield_cmp_head(next, 2)? else { return None };
        let jump = self.insns.get(cmp as usize + 1)?;
        if jump.reloc || !matches!(jump.raw.as_slice(), [0x75, _])
            || jump.branch_target != Some(target)
        {
            return None;
        }
        Some((right, insn_end(jump)))
    }

    /// Two zero tests skip a straight-line block ending in a backward
    /// goto. Leave the stores and the transfer for their ordinary rows.
    fn paired_field_zero_goto(&mut self, pos: i64) -> Option<i64> {
        let rows = self.insns.get(pos as usize..pos as usize + 14)?;
        let first = rows[0].addr;
        if !matches!(rows[0].raw.first(), Some(0x8a))
            || rows[6].raw.first() != Some(&0x75) || rows[13].raw.first() != Some(&0x75)
            || rows[..5].iter().zip(&rows[7..12]).any(|(a, b)| a.raw != b.raw)
            || rows.iter().any(|i| i.reloc)
            || rows[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        let (left, _, 0, cmp1) = self.ifield_cmp_head(pos, 2)? else { return None };
        let (right, _, 0, cmp2) = self.ifield_cmp_head(pos + 7, 2)? else { return None };
        let target = rows[6].branch_target?;
        if cmp1 != pos + 5 || cmp2 != pos + 12 || rows[13].branch_target != Some(target)
            || left == right || left.contains(" - ") || right.contains(" - ")
        {
            return None;
        }
        let stop = pos + 14;
        let header_end = insn_end(&rows[13]);
        let join = *self.by_addr.get(&target)?;
        let body = self.insns.get(stop as usize..join as usize)?;
        let (tail, stores) = body.split_last()?;
        let dest = tail.branch_target?;
        if stores.is_empty() || stores.iter().any(|i| i.branch_target.is_some())
            || body.iter().any(|i| self.jumpers.contains_key(&i.addr))
            || !matches!(tail.raw.as_slice(), [0xe9, _, _]) || tail.reloc
            || dest >= first || !self.by_addr.contains_key(&dest) || s1a::shortenable_jump(tail)
            || self.take(pos, header_end - first) != Some(stop) || self.cond_crossed(first, target)
        {
            return None;
        }
        let statement = format!("  if ({left} = 0) and ({right} = 0) then");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        self.consumed.extend(pos..stop);
        self.found.conds.insert(first, (target, statement, header_end));
        Some(stop)
    }

    /// A byte-indexed field compared directly to a Word value parameter.
    /// Mixed Integer/Word comparisons otherwise widen to LongInt in TPC.
    fn field_param_eq(&self, start: usize) -> Option<(String, i64, i64)> {
        let rows = self.insns.get(start..start + 8)?;
        let (cmp, jump) = (&rows[6], &rows[7]);
        let &[0x3b, 0x46, offset @ 1..=127] = cmp.raw.as_slice() else { return None };
        if cmp.reloc || jump.reloc || !matches!(jump.raw.as_slice(), [0x75, _]) {
            return None;
        }
        let field = self.local_dx_field(start, [0x8b, 0x85])?;
        if field.contains(" - ") {
            return None;
        }
        let index = self.ctx.slots.iter().position(|slot| {
            slot.offset == i64::from(offset) && slot.size == 2 && slot.typename == "Word"
                && !slot.is_var && !slot.is_result && !slot.is_link
        })?;
        let param = s1b_help::param_slot_name(index as i64);
        let read = &rows[5].raw;
        let disp = i64::from(u16::from_le_bytes([read[2], read[3]]));
        let rhs = match s1b_help::ifield_kind(&self.ctx, 4, disp, 2)?.as_str() {
            "integer" => format!("Integer({param})"),
            "word" => param,
            _ => return None,
        };
        Some((format!("{field} = {rhs}"), jump.branch_target?, jump.end() - rows[0].addr))
    }

    // A previous signed field guard jumps past this zero test's body.
    // The enclosed search may transfer back to an earlier statement
    // (tests/native_field_search_guard.rs). Leave its loop and goto
    // unclaimed for the usual rows.
    fn field_search_guard(&mut self, pos: i64, target: i64, text: &str) -> Option<i64> {
        let start = usize::try_from(pos).ok()?;
        let prior = start.checked_sub(8)?;
        let stop = start + 7;
        let rows = self.insns.get(prior..stop)?;
        let (dest, _, end) = self.found.gotos.get(&rows[0].addr)?;
        let first = rows[8].addr;
        let body = rows[14].end();
        if *dest != target || *end != first || rows[6].raw != [0x7f, 3]
            || rows[7].raw.first() != Some(&0xe9)
            || !matches!(rows[0].raw.as_slice(), [0x8a, 0x46 | 0x86, ..])
            || rows[3].raw != [0xd1, 0xe7] || rows[4].raw != [0xd1, 0xe7]
            || rows[..5].iter().zip(&rows[8..13]).any(|(a, b)| a.raw != b.raw)
            || !matches!(rows[5].raw.as_slice(), [0x83, 0xbd, _, _, 0])
            || rows[5].raw == rows[13].raw
            || rows.iter().any(|i| i.reloc)
            || rows[9..].iter().any(|i| self.jumpers.contains_key(&i.addr))
            || self.take(pos, body - first) != Some(stop as i64)
            || self.cond_crossed(first, target)
        {
            return None;
        }
        let join = *self.by_addr.get(&target)? as usize;
        let mut escape = false;
        for ins in self.insns.get(stop..join)? {
            if self.jumpers.get(&ins.addr).is_some_and(|sources| {
                sources.iter().any(|origin| !(body..target).contains(origin))
            }) {
                return None;
            }
            if let Some(to) = ins.branch_target {
                if (body..=target).contains(&to) {
                    continue;
                }
                if escape || to >= rows[0].addr || !self.by_addr.contains_key(&to)
                    || ins.reloc || !matches!(ins.raw.as_slice(), [0xe9, _, _])
                    || s1a::shortenable_jump(ins)
                {
                    return None;
                }
                escape = true;
            }
        }
        let header = format!("  if {text} then");
        if !escape || header.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        self.consumed.extend(pos..stop as i64);
        self.found.conds.insert(first, (target, header, body));
        Some(stop as i64)
    }

    /// Twin of `attempt_ifield_word_if`.
    pub fn attempt_ifield_word_if(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.paired_field_zero_goto(pos) {
            return RowVerdict::Commit(stop);
        }
        if let Some((text, target, length)) = self.indexed_equalities(pos as usize)
            .or_else(|| self.field_param_eq(pos as usize))
        {
            let got = ("table".to_string(), 0, 0, true, 2, "jne".to_string(), target, length);
            return match self.commit_cond(Some(got), pos, Some(&text)) {
                Some(stop) => RowVerdict::Commit(stop),
                None => RowVerdict::Next,
            };
        }
        if let Some((text, target, length)) = self.field_local_eq(pos) {
            let got = ("field-local".into(), 0, 0, false, 2, "jne".into(), target, length);
            return match self.commit_cond_scoped(Some(got), pos, Some(&text), false, true) {
                Some(stop) => RowVerdict::Commit(stop),
                None => RowVerdict::Next,
            };
        }
        let head = self.ifield_cmp_head(pos, 2);
        let head = head.map(|(field, kind, imm, cmp)| (field, kind, imm.to_string(), cmp))
            .or_else(|| self.field_global_head(pos));
        let Some((field_ref, fkind, rhs, jcpos)) = head else {
            return RowVerdict::Next;
        };
        if jcpos + 1 >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let jcc = crate::span::at(&self.insns, jcpos + 1);
        if has_pfx(&jcc.raw, &[0xF2]) {
            return RowVerdict::Next;
        }
        let cond = match jcc.id {
            X86_INS_JNE => "=",
            X86_INS_JE => "<>",
            X86_INS_JL => ">=",
            X86_INS_JGE => "<",
            X86_INS_JLE => ">",
            X86_INS_JG => "<=",
            X86_INS_JB => ">=",
            X86_INS_JAE => "<",
            X86_INS_JBE => ">",
            X86_INS_JA => "<=",
            _ => return RowVerdict::Next,
        };
        if jcc.raw.len() != 2 || jcc.reloc || jcc.branch_target.is_none() {
            return RowVerdict::Next;
        }
        if fkind == "integer" {
            if !has_pfx(&jcc.raw, &[0xF2])
                && matches!(
                    jcc.id,
                    X86_INS_JB | X86_INS_JAE | X86_INS_JBE | X86_INS_JA
                )
            {
                return RowVerdict::Next;
            }
        } else if !has_pfx(&jcc.raw, &[0xF2])
            && matches!(
                jcc.id,
                X86_INS_JL | X86_INS_JGE | X86_INS_JLE | X86_INS_JG
            )
        {
            return RowVerdict::Next;
        }
        let cond_text = format!("{field_ref} {cond} {rhs}");
        if jcpos == pos + 5 && jcc.id == X86_INS_JNE && rhs == "0" && fkind == "integer" {
            let target = jcc.branch_target.unwrap();
            if let Some(stop) = self.field_search_guard(pos, target, &cond_text) {
                return RowVerdict::Commit(stop);
            }
        }
        let jcc = crate::span::at(&self.insns, jcpos + 1);
        if jcc.id == X86_INS_JE && rhs == "0" && jcpos + 2 < self.insns.len() as i64 {
            let target = jcc.branch_target.unwrap();
            if let Some((right, end)) = self.field_zero_pair(jcpos + 2, target) {
                let text = format!("({cond_text}) and ({right} = 0)");
                let length = end - self.insns[pos as usize].addr;
                let got = ("table".into(), 0, 0, true, 2, "jne".into(), target, length);
                return self.commit_cond_scoped(Some(got), pos, Some(&text), true, false)
                    .map_or(RowVerdict::Next, RowVerdict::Commit);
            }
        }
        let length: i64 = self.insns[pos as usize..(jcpos + 2) as usize]
            .iter()
            .map(|ins| ins.raw.len() as i64)
            .sum();
        let got = (
            "table".to_string(),
            0,
            0,
            true,
            2,
            jcc.mnemonic.clone(),
            jcc.branch_target.unwrap(),
            length,
        );
        match self.commit_cond(Some(got), pos, Some(&cond_text)) {
            Some(stop) => RowVerdict::Commit(stop),
            None => RowVerdict::Next,
        }
    }

    /// Word field equality before a possible Break.
    fn field_local_eq(&self, pos: i64) -> Option<(String, i64, i64)> {
        let rows = self.insns.get(pos as usize..pos as usize + 6)?;
        let (read, cmp, jump) = (&rows[3], &rows[4], &rows[5]);
        if rows[0].raw.first() != Some(&0xb8) || read.reloc || cmp.reloc || jump.reloc
            || jump.raw.len() != 2 || jump.raw[0] != 0x75
        {
            return None;
        }
        let &[0x8b, 0x85, lo, hi] = read.raw.as_slice() else { return None };
        let disp = i64::from(u16::from_le_bytes([lo, hi]));
        let depth = match cmp.raw.as_slice() {
            &[0x3b, 0x46, d] => -i64::from(d as i8),
            &[0x3b, 0x86, lo, hi] => -i64::from(i16::from_le_bytes([lo, hi])),
            _ => return None,
        };
        let (rhs, kind) = self.ctx.frame_locals.get(&depth)?;
        if depth <= 0 || kind != "word" { return None; }
        let (crate::m1::ScaledInner::Counter(counter), stride, end) =
            crate::m1::ifield_scaled(&self.insns, pos, self.insns.len() as i64)?
        else { return None };
        if end != pos + 3 || counter.1 != "local"
            || s1b_help::counter_kind(&self.ctx, counter.0, counter.1, counter.2)? != "word"
            || s1b_help::ifield_kind(&self.ctx, stride, disp, 2)? != "word"
        {
            return None;
        }
        let index = &self.ctx.frame_locals.get(&counter.2)?.0;
        let field = s1b_help::record_field_ref(&self.ctx, index, stride, disp, 2)?;
        if field.contains(" - ") { return None; }
        let length = jump.addr + 2 - rows[0].addr;
        Some((format!("{field} = {rhs}"), jump.branch_target?, length))
    }

    /// Twin of `attempt_ioresult_zero`.
    pub fn attempt_ioresult_zero(&mut self, pos: i64) -> RowVerdict {
        self.ioresult_condition(pos, X86_INS_JNE, "=")
    }

    /// Twin of `attempt_ptr_store`.
    pub fn attempt_ptr_store(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.segment_memory(pos).or_else(|| self.port_io(pos)) {
            return RowVerdict::Commit(stop);
        }
        let got = std::panic::catch_unwind(|| {
            s1a::ptr_byte_store(&self.insns, pos)
        })
        .ok()
        .flatten();
        let Some((ptr, field, disp, value, byte_length)) = got else {
            return RowVerdict::Next;
        };
        let stop = self.take(pos, byte_length);
        let cell = self.pointer_cell(ptr);
        if stop.is_none() || cell.is_none() {
            return RowVerdict::Next;
        }
        let stop = stop.unwrap();
        let (pointer, layout) = cell.unwrap();
        let at = field + disp;
        let dest = self.pointer_dest(&pointer, &layout, at);
        let entry = layout.get(&at);
        if dest.is_none() || entry.is_none() {
            return RowVerdict::Next;
        }
        let entry = entry.unwrap();
        let statement;
        if entry.0 == "string" {
            if value != 0 {
                return RowVerdict::Next;
            }
            statement = format!("  {} := '';", dest.unwrap());
        } else if entry.0 == "byte" {
            statement = format!("  {} := {value};", dest.unwrap());
        } else {
            return RowVerdict::Next;
        }
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        self.commit_flat(pos, stop, statement);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_random_cond`.
    pub fn attempt_random_cond(&mut self, pos: i64) -> RowVerdict {
        let got = std::panic::catch_unwind(|| {
            s1a::random_cond_cmp(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some((lkind, limit, addend, konst, head_len)) = got else {
            return RowVerdict::Next;
        };
        let base = self.random_limit_text(lkind, limit, addend, 0);
        if base.is_none() {
            return RowVerdict::Next;
        }
        let Some(stop) = self.take_rtl(pos, head_len + 2) else {
            return RowVerdict::Next;
        };
        let jump = crate::span::at(&self.insns, stop - 1);
        if jump.reloc || jump.branch_target.is_none() || jump.raw.len() != 2
        {
            return RowVerdict::Next;
        }
        let (rel, signed) = match s1b_help::jcc_skip(jump.id, &jump.raw) {
            Some(pair) => pair,
            None => return RowVerdict::Next,
        };
        if signed == Some("s") {
            return RowVerdict::Next;
        }
        let cond = format!("{} {rel} {konst}", base.unwrap());
        let got_tuple = (
            "mem".to_string(),
            0,
            0,
            true,
            2,
            jump.mnemonic.clone(),
            jump.branch_target.unwrap(),
            head_len + 2,
        );
        // The Python row contract passes a complete header. The source
        // emitter uses only one wrapper for this single branch.
        let statement = format!("  if {cond} then");
        match self.commit_cond(Some(got_tuple), pos, Some(&statement)) {
            Some(stop) => RowVerdict::Commit(stop),
            None => RowVerdict::Next,
        }
    }

    /// Twin of `attempt_read_int_plaintable`.
    pub fn attempt_read_int_plaintable(&mut self, pos: i64) -> RowVerdict {
        let hit = std::panic::catch_unwind(|| {
            s1a::read_int_plaintable_call(
                &self.insns,
                pos,
                &self.helper_names,
            )
        })
        .ok()
        .flatten();
        let Some((file_off, part, terminator, byte_length)) = hit else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let file_name = s1b_help::text_file_name(&self.ctx, file_off);
        if stop.is_none() || file_name.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let got = s1b_help::word_table_text(
            &self.ctx,
            part.0,
            part.1,
            part.2,
            part.3,
            part.4,
        );
        if got.is_none() {
            return RowVerdict::Next;
        }
        let name = if terminator { "ReadLn" } else { "Read" };
        let line = format!(
            "  {name}({}{});",
            s1a::file_argument(
                &self.standard_files,
                &file_name.unwrap(),
                file_off
            ),
            got.unwrap().0
        );
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_read_int_tablecell`.
    pub fn attempt_read_int_tablecell(&mut self, pos: i64) -> RowVerdict {
        let hit = std::panic::catch_unwind(|| {
            s1a::read_int_tablecell_call(
                &self.insns,
                pos,
                &self.helper_names,
            )
        })
        .ok()
        .flatten();
        let Some((file_off, part, terminator, byte_length)) = hit else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let file_name = s1b_help::text_file_name(&self.ctx, file_off);
        if stop.is_none() || file_name.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let dest = s1b_help::table_field_text(
            &self.ctx,
            part.0,
            part.1,
            part.2,
            part.3,
            Some(0),
            part.4,
            1,
            false,
        );
        if dest.is_none() {
            return RowVerdict::Next;
        }
        let name = if terminator { "ReadLn" } else { "Read" };
        let line = format!(
            "  {name}({}{});",
            s1a::file_argument(
                &self.standard_files,
                &file_name.unwrap(),
                file_off
            ),
            dest.unwrap()
        );
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    // G := G +/- L.
    fn local_delta(&self, pos: i64) -> Option<(i64, i64, String, i64, bool, i64)> {
        let code = self.insns.get(pos as usize..)?;
        let [load, delta, store, ..] = code else { return None };
        let [0xa1, lo, hi] = load.raw.as_slice() else { return None };
        if load.reloc || store.reloc || store.raw.as_slice() != [0xa3, *lo, *hi] {
            return None;
        }
        let opcode = *delta.raw.first()?;
        let op = match opcode {
            0x03 => "+",
            0x2b => "-",
            _ => return None,
        };
        let depth = self.frame_disp(pos + 1, opcode as i64, 0)?;
        if depth <= 128 && delta.raw.len() != 3 {
            return None;
        }
        let addr = u16::from_le_bytes([*lo, *hi]) as i64;
        Some((addr, addr, op.into(), depth, false, 6 + delta.raw.len() as i64))
    }

    // TPC evaluates the parenthesized increment in AX before loading
    // the multiplier in DX. Constant record indices fold into the store.
    fn incremented_field_product(&self, pos: i64) -> Option<(i64, String)> {
        let rows = self.insns.get(pos as usize..)?.get(..5)?;
        let [load, inc, scale, mul, store] = rows else { return None };
        let &[0xa1, sl, sh] = load.raw.as_slice() else { return None };
        let &[0xba, ml, mh] = scale.raw.as_slice() else { return None };
        let &[0xa3, dl, dh] = store.raw.as_slice() else { return None };
        let factor = u16::from_le_bytes([ml, mh]);
        if inc.raw != [0x40] || mul.raw != [0xf7, 0xe2]
            || !(7..=32767).contains(&factor) || factor.is_power_of_two()
            || rows.iter().any(|i| i.reloc)
            || rows[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        let src = i64::from(u16::from_le_bytes([sl, sh]));
        let dst = i64::from(u16::from_le_bytes([dl, dh]));
        let source = s1b_help::word_ref_text(&self.ctx, "mem", src, "integer")?;
        let (target, kind, _) = s1b_help::record_field_at(&self.ctx, dst)?;
        let line = format!("  {target} := ({source} + 1) * {factor};");
        if kind != "integer" || line.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        Some((self.take(pos, store.end() - load.addr)?, line))
    }

    /// Twin of `attempt_word_arith`.
    pub fn attempt_word_arith(&mut self, pos: i64) -> RowVerdict {
        if self.ctx.g_plus {
            if let Some((stop, line)) = self.frame_scale(pos) {
                self.commit_flat(pos, stop, line);
                return RowVerdict::Commit(stop);
            }
        }
        if let Some((stop, line)) = self.incremented_field_product(pos) {
            self.commit_flat(pos, stop, line);
            return RowVerdict::Commit(stop);
        }
        // Only ModR/M 06 is an absolute AX operand.
        let hit = s1a::word_arith_assign(&self.insns, pos)
            .filter(|hit| hit.4 || self.insns[pos as usize + 1].raw[1] == 6);
        let local = hit.is_none();
        let Some((dst, src, op, arg, is_imm, byte_length)) =
            hit.or_else(|| self.local_delta(pos))
        else {
            return RowVerdict::Next;
        };
        let stop = self.take(pos, byte_length);
        if stop.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let word = |offset| s1b_help::word_ref_entry(&self.ctx, "mem", offset)
            .filter(|(_, kind)| matches!(kind.as_str(), "word" | "integer"));
        let destination = word(dst).or_else(|| {
            let (name, kind, _) = s1b_help::record_field_at(&self.ctx, dst)?;
            matches!(kind.as_str(), "word" | "integer").then_some((name, kind))
        });
        let (Some((target, kind)), Some((source, source_kind))) = (destination, word(src)) else {
            return RowVerdict::Skip;
        };
        let rhs = if is_imm {
            let mut value = arg;
            if kind == "integer" && value >= 0x8000 {
                value -= 0x10000;
            }
            format!("{source} {op} {value}")
        } else {
            let operand = if local {
                s1b_help::word_ref_entry(&self.ctx, "frame", -arg)
            } else {
                word(arg)
            };
            let Some((operand, operand_kind)) = operand else {
                return RowVerdict::Skip;
            };
            if operand_kind != source_kind {
                return RowVerdict::Skip;
            }
            format!("{source} {op} {operand}")
        };
        let line = format!("  {target} := {rhs};");
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_random_add`.
    pub fn attempt_random_add(&mut self, pos: i64) -> RowVerdict {
        let hit = std::panic::catch_unwind(|| {
            s1a::random_add_call(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some((dst_off, byte_off, konst, byte_length)) = hit else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        if stop.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let entry = self.ctx.variables.get(&dst_off);
        let target;
        if let Some(entry) = entry {
            if entry.1 == "word" || entry.1 == "integer" {
                target = format!("{}{}", self.ctx.prefix, entry.0);
            } else {
                target = match s1b_help::byte_target(&self.ctx, dst_off) {
                    Some(target) => target,
                    None => return RowVerdict::Abort,
                };
            }
        } else {
            target = match s1b_help::byte_target(&self.ctx, dst_off) {
                Some(target) => target,
                None => return RowVerdict::Abort,
            };
        }
        let bentry = self.ctx.variables.get(&byte_off);
        if bentry.is_none_or(|entry| {
            entry.1 != "byte" && entry.1 != "shortint"
        }) {
            return RowVerdict::Abort;
        }
        let bentry = bentry.unwrap();
        let source = if bentry.1 == "shortint" {
            format!("{}{}", self.ctx.prefix, bentry.0)
        } else {
            format!("ShortInt({}{})", self.ctx.prefix, bentry.0)
        };
        let line = format!(
            "  {target} := Random({konst}) + Random({source});"
        );
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_record_str_assign`.
    pub fn attempt_record_str_assign(&mut self, pos: i64) -> RowVerdict {
        let lit = std::panic::catch_unwind(|| {
            crate::m1::str_chain_arm(&self.insns, pos)
        })
        .ok()
        .flatten();
        let dest = std::panic::catch_unwind(|| {
            crate::m1::str_chain_arm(&self.insns, pos + 3)
        })
        .ok()
        .flatten();
        if lit.is_none_or(|(kind, _, _)| kind != "lit")
            || dest.is_none_or(|(kind, _, _)| kind != "mov")
        {
            return RowVerdict::Next;
        }
        let stop = pos + 6;
        if stop + 3 > self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let mov_ax = crate::span::at(&self.insns, stop);
        let push_ax = crate::span::at(&self.insns, stop + 1);
        let call = crate::span::at(&self.insns, stop + 2);
        if mov_ax.raw.first() != Some(&0xb8)
            || mov_ax.raw.len() != 3
            || mov_ax.reloc
            || push_ax.raw != [0x50]
            || push_ax.reloc
            || call.id != X86_INS_LCALL
            || call.far_call.is_none()
        {
            return RowVerdict::Next;
        }
        if !self.is_helper(call, "str_insert") {
            return RowVerdict::Next;
        }
        let maxlen =
            u16::from_le_bytes([mov_ax.raw[1], mov_ax.raw[2]]) as i64;
        let field = s1b_help::record_field_at(&self.ctx, dest.unwrap().1);
        if field.is_none() {
            return RowVerdict::Next;
        }
        let (target, kind, capacity) = field.unwrap();
        if kind != "string" || capacity != Some(maxlen) {
            return RowVerdict::Next;
        }
        let literal = lit.unwrap().1;
        let text = match self.ctx.record_text.get(&literal) {
            Some(text) => text.clone(),
            None => return RowVerdict::Next,
        };
        if !self.note_literal(literal) {
            return RowVerdict::Next;
        }
        let line = format!(
            "  {target} := {};",
            s1b_help::pas_string_literal(&text)
        );
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        for n in pos..stop + 3 {
            self.consumed.insert(n);
        }
        let first_addr = self.insns[pos as usize].addr;
        let end = insn_end(&self.insns[(stop + 2) as usize]);
        self.found.flats.insert(first_addr, (end, vec![line]));
        RowVerdict::Commit(stop + 3)
    }

    /// Twin of `attempt_assign`.
    pub fn attempt_assign(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.captured_word_update(pos) {
            return RowVerdict::Commit(stop);
        }
        let hit = s1a::assign_variable_call(
            &self.insns,
            pos,
            &self.helper_names,
        );
        let Some((file_off, space, value, byte_length)) = hit else {
            return self.assign_concat(pos).unwrap_or(RowVerdict::Next);
        };
        let stop = self.take_rtl(pos, byte_length);
        let mut file_name = s1b_help::text_file_name(&self.ctx, file_off);
        let mut untyped = false;
        if file_name.is_none() {
            file_name = s1b_help::untyped_file_name(&self.ctx, file_off);
            untyped = file_name.is_some();
        }
        if stop.is_none() || file_name.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let name_text;
        if space == "cs" {
            if !self.note_literal(value) {
                return RowVerdict::Abort;
            }
            name_text = s1b_help::pas_string_literal(
                self.ctx.record_text.get(&value).unwrap(),
            );
        } else if space == "ds" {
            name_text = match self.ctx.variables.get(&value) {
                Some((name, kind)) if kind == "string" => format!("{}{name}", self.ctx.prefix),
                None if self.ctx.g_plus && untyped && !self.standard_files.contains(&file_off)
                    && self.is_helper(&self.insns[stop as usize - 1], "file_assign_untyped")
                    && !self.insns[pos as usize + 1..stop as usize].iter()
                        .any(|i| self.label_addrs.contains(&i.addr)) =>
                {
                    let Some(cell) = self.file_gap_byte(value, 1) else { return RowVerdict::Abort };
                    format!("String((@{cell})^)")
                }
                _ => return RowVerdict::Abort,
            };
        } else {
            let resolved = self.frame_string(value);
            if resolved.is_none() {
                return RowVerdict::Abort;
            }
            name_text = resolved.unwrap().1;
        }
        let line = format!(
            "  Assign({}, {name_text});",
            file_name.unwrap()
        );
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    fn param_long_copy(&mut self, pos: i64) -> Option<i64> {
        let (disp, depth) = crate::param_recovery::param_long_copy(&self.insns, pos as usize)?;
        let (text, source) = s1b_help::value_param(&self.ctx, disp)?;
        if source.size != 4 || source.typename != "LongInt" {
            return None;
        }
        let stop = self.take(pos, 16)?;
        if stop != pos + 5 || self.insns[pos as usize + 1..stop as usize]
            .iter().any(|ins| self.jumpers.contains_key(&ins.addr))
        {
            return None;
        }
        let target = self.var_long_target(depth)?;
        self.commit_flat(pos, stop, format!("  {target} := {text};"));
        Some(stop)
    }

    fn var_long_target(&self, depth: i64) -> Option<String> {
        if depth <= 0 || !self.ctx.slots.iter().any(|s| {
            s.offset == depth && s.is_var && s.size == 4 && !s.is_link
                && !s.is_result && s.typename == "LongInt"
        }) {
            return None;
        }
        s1b_help::far_param_name(&self.ctx, depth)
    }

    /// Narrow DX:AX before the signed limit test.
    fn narrowed_wrap(&mut self, pos: i64, disp: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..pos as usize + 10)?;
        let [_, _, low, high, store, cmp, skip, load, sub, last] = code else { return None };
        let [0x03, 0x06, a, b] = low.raw.as_slice() else { return None };
        let [0x13, 0x16, c, d] = high.raw.as_slice() else { return None };
        let [0x89, 0x46, dest] = store.raw.as_slice() else { return None };
        let [0x81, 0x7e, lhs, x, y] = cmp.raw.as_slice() else { return None };
        let base = i64::from(u16::from_le_bytes([*a, *b]));
        let limit = u16::from_le_bytes([*x, *y]);
        let depth = -i64::from(*dest as i8);
        if code[1..].iter().any(|i| i.reloc || self.jumpers.contains_key(&i.addr))
            || i64::from(u16::from_le_bytes([*c, *d])) != base + 2
            || depth <= 0 || dest != lhs || !(128..32768).contains(&limit)
            || skip.raw != [0x7e, 9] || skip.branch_target != Some(last.end())
            || load.raw != [0x8b, 0x46, *dest] || sub.raw != [0x2d, *x, *y]
            || last.raw != store.raw || self.take(pos, 31)? != pos + 10
        {
            return None;
        }
        let (source, slot) = s1b_help::value_param(&self.ctx, disp)?;
        let global = self.ctx.variables.get(&base)?;
        let (name, kind) = self.ctx.frame_locals.get(&depth)?;
        if slot.size != 2 || slot.typename != "Integer" || global.1 != "longint" || kind != "integer" {
            return None;
        }
        let rhs = s1b_help::var_text(&self.ctx, base, global);
        let sum = format!("  {name} := Integer({source} + {rhs});");
        let header = format!("  if {name} > {limit} then");
        let wrap = format!("  {name} := {name} - {limit};");
        self.found.conds.insert(cmp.addr, (last.end(), header, load.addr));
        self.consumed.extend(pos + 5..pos + 7);
        self.commit_flat(pos, pos + 5, sum);
        self.commit_flat(pos + 7, pos + 10, wrap);
        Some(pos + 10)
    }

    /// Signed parameter arithmetic into a narrowed local or full var LongInt.
    fn signed_param_long_store(&mut self, pos: i64) -> Option<i64> {
        let (disp, op, constant, length) = s1a::long_paramside_leaf(&self.insns, pos)?;
        if op.is_empty() {
            return self.narrowed_wrap(pos, disp);
        }
        // +/-1 and +/-2 use INC/DEC; negative literals can widen a Word first.
        if !(3..0x8000).contains(&constant) {
            return None;
        }
        let (_, source) = s1b_help::value_param(&self.ctx, disp)?;
        if !matches!(source.typename.as_str(), "Word" | "Integer") {
            return None;
        }
        let stop = self.take(pos, length + 10)?;
        if stop != pos + 6 || self.insns[pos as usize + 1..stop as usize]
            .iter().any(|ins| self.jumpers.contains_key(&ins.addr))
        {
            return None;
        }
        let [les, low, high] = &self.insns[pos as usize + 3..stop as usize] else {
            return None;
        };
        let [0xc4, 0x7e, depth] = les.raw.as_slice() else { return None };
        if les.reloc || low.reloc || high.reloc
            || low.raw != [0x26, 0x89, 0x05]
            || high.raw != [0x26, 0x89, 0x55, 0x02]
        {
            return None;
        }
        let depth = i64::from(*depth as i8);
        let target = self.var_long_target(depth)?;
        let text = self.longexpr_text(&s1a::LongNode::Param(disp, op.into(), constant))?;
        self.commit_flat(pos, stop, format!("  {target} := {text};"));
        Some(stop)
    }

    /// TPC evaluates the Word call first and saves its zero-extended
    /// result in BX:CX. The nested Integer field and its product stay
    /// 16-bit until CWD, then the sum is narrowed on assignment.
    fn nested_product_plus_call(&self, pos: i64) -> Option<(i64, (i64, i64), String)> {
        let rows = self.insns.get(pos as usize..)?;
        let [arg, push, call, widen, low, high] = rows.get(..6)? else { return None };
        let [0xb8, lo, hi] = arg.raw.as_slice() else { return None };
        if push.raw != [0x50] || call.id != X86_INS_LCALL || call.raw.len() != 5
            || widen.raw != [0x31, 0xd2] || low.raw != [0x8b, 0xc8] || high.raw != [0x8b, 0xda]
        {
            return None;
        }
        let key = call.far_call?;
        let [slot] = self.ctx.cross_slots.get(&key)?.as_slice() else { return None };
        if slot.is_link || slot.is_result || slot.is_var || slot.size != 2 || slot.typename != "Word"
            || self.ctx.cross_results.get(&key)? != "Word"
        {
            return None;
        }
        let name = self.ctx.cross_names.get(&key)?;
        let argument = u16::from_le_bytes([*lo, *hi]);
        let (inner, factor, disp, 2, count) = crate::m1::scaled_word_field(rows, 6)? else { return None };
        let crate::m1::ScaledInner::Ifield(("counter", "local", depth, 0), stride, offset) = inner
        else { return None };
        if s1a::index_counter_load(&rows[6])? != ("local", depth, 1)
            || self.ctx.frame_locals.get(&depth)?.1 != "byte"
            || s1b_help::ifield_kind(&self.ctx, stride, offset, 2)? != "integer"
            || s1b_help::ifield_kind(&self.ctx, factor, disp, 2)? != "integer"
        {
            return None;
        }
        let field = s1b_help::indexed_field_text(&self.ctx, &s1b_help::IfieldPart {
            counter: s1b_help::IfieldCounter::from_scaled(&inner), factor, disp, width: 2,
        })?;
        let end = 6 + count as usize;
        let [inc1, inc2, sub, scale, mul, cwd, add, adc, store] = rows.get(end..end + 9)?
        else { return None };
        let [0x2b, 0x06, sl, sh] = sub.raw.as_slice() else { return None };
        let [0xba, ml, mh] = scale.raw.as_slice() else { return None };
        let [0xa3, dl, dh] = store.raw.as_slice() else { return None };
        let multiplier = u16::from_le_bytes([*ml, *mh]);
        if inc1.raw != [0x40] || inc2.raw != [0x40] || mul.raw != [0xf7, 0xe2]
            || cwd.raw != [0x99] || add.raw != [0x03, 0xc1] || adc.raw != [0x13, 0xd3]
            || multiplier == 0 || multiplier.is_power_of_two() || multiplier > i16::MAX as u16
            || field.contains(" - 1")
            || rows[..end + 9].iter().enumerate().any(|(i, ins)| {
                (i != 2 && ins.reloc) || (i != 0 && self.jumpers.contains_key(&ins.addr))
            })
        {
            return None;
        }
        let integer = |l, h| s1b_help::word_ref_text(
            &self.ctx, "mem", i64::from(u16::from_le_bytes([l, h])), "integer",
        );
        let side = integer(*sl, *sh)?;
        let dest = integer(*dl, *dh)?;
        let line = format!("  {dest} := ({field} + 2 - {side}) * {multiplier} + {name}({argument});");
        if line.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        Some((self.take(pos, store.end() - arg.addr)?, key, line))
    }

    /// Twin of `attempt_long_expr`.
    pub fn attempt_long_expr(&mut self, pos: i64) -> RowVerdict {
        if let Some((stop, key, line)) = self.nested_product_plus_call(pos) {
            self.found.crossed.insert(key);
            self.commit_flat(pos, stop, line);
            return RowVerdict::Commit(stop);
        }
        let first = crate::span::at(&self.insns, pos);
        if let Some((value, depth, dest)) =
            crate::param_recovery::long_value_sub(&self.insns[pos as usize..])
        {
            let name = |off, by_ref| {
                self.ctx.slots.iter().position(|s| {
                    s.offset == off && s.typename == "LongInt" && s.size == 4
                        && !s.is_link && !s.is_result && s.is_var == by_ref
                }).map(|i| s1b_help::param_slot_name(i as i64))
            };
            if let (Some(src), Some(dst), Some((local, kind))) =
                (name(value, false), name(dest, true), self.ctx.frame_locals.get(&depth))
            {
                let len = self.insns[pos as usize + 10].end() - first.addr;
                if let Some(stop) = self.take(pos, len).filter(|_| kind == "integer") {
                    self.commit_flat(pos, stop, format!("  {dst} := {src} - {local};"));
                    return RowVerdict::Commit(stop);
                }
            }
        }
        let got = std::panic::catch_unwind(|| {
            s1a::long_expr_chain_in_segment(
                &self.insns,
                pos,
                &self.helper_names,
                Some(&self.fctx),
                self.ctx.system_seg,
            )
        })
        .ok()
        .flatten();
        let Some((dst, tree, byte_length)) = got else {
            return self.signed_param_long_store(pos)
                .or_else(|| self.param_long_copy(pos))
                .map_or(RowVerdict::Next, RowVerdict::Commit);
        };
        let target;
        if let s1a::LongDst::Far(off) = dst {
            let named = self.random_sink_text("far", off, 2);
            if named.is_none() {
                return RowVerdict::Next;
            }
            target = named.unwrap().0;
        } else {
            let s1a::LongDst::Global(off) = dst else {
                return RowVerdict::Next;
            };
            let dentry = self.ctx.variables.get(&off);
            if dentry.is_none_or(|entry| {
                entry.1 != "word" && entry.1 != "integer"
            }) {
                return RowVerdict::Next;
            }
            target = s1b_help::var_text(&self.ctx, off, dentry.unwrap());
        }
        let text = self.longexpr_text(&tree);
        if text.is_none() {
            return RowVerdict::Next;
        }
        let line = format!("  {target} := {};", text.unwrap());
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let stop = self.take(pos, byte_length);
        if stop.is_none() {
            return RowVerdict::Next;
        }
        let stop = stop.unwrap();
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_long_sub_call`.
    pub fn attempt_long_sub_call(&mut self, pos: i64) -> RowVerdict {
        let hit = std::panic::catch_unwind(|| {
            s1a::long_sub_call_assign(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some((dst, kind, value, callee, byte_length)) = hit else {
            return RowVerdict::Next;
        };
        let fname;
        if let s1a::RandomCallee::Helper(name) = &callee {
            if name != "random_limit" || self.take_rtl(pos, byte_length).is_none() {
                return RowVerdict::Next;
            }
            fname = "Random".to_string();
        } else if let s1a::RandomCallee::Far(seg, off) = callee {
            match self.ctx.far_funcs.get(&(seg, off)) {
                Some(name) => fname = name.clone(),
                None => return RowVerdict::Next,
            }
        } else {
            return RowVerdict::Next;
        }
        let dentry = self.ctx.variables.get(&dst);
        if dentry.is_none_or(|entry| entry.1 != "longint") {
            return RowVerdict::Next;
        }
        let limit_text;
        if kind == "imm" {
            limit_text = value.to_string();
        } else if kind == "varpush" {
            let lentry = self.ctx.variables.get(&value);
            if lentry.is_none_or(|entry| {
                entry.1 != "word" && entry.1 != "integer"
            }) {
                return RowVerdict::Next;
            }
            limit_text =
                s1b_help::var_text(&self.ctx, value, lentry.unwrap());
        } else {
            return RowVerdict::Next;
        }
        let stop = self.take(pos, byte_length);
        if stop.is_none() {
            return RowVerdict::Next;
        }
        let stop = stop.unwrap();
        let name = s1b_help::var_text(&self.ctx, dst, dentry.unwrap());
        let line = format!("  {name} := {name} - {fname}({limit_text});");
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    // A nested compound test can have a private else arm ending at
    // the enclosing then arm's jump. Preserve that outer jump.
    fn string_chain_else(&self, first: i64, body: i64, otherwise: i64) -> Option<(i64, i64, i64)> {
        let tail = self.else_tail_ok(first, body, otherwise)?;
        let (_, join, around) = tail;
        if !self.found.elses.iter().any(|(&outer, &(_, _, jump))| outer < first && jump == join)
            || self.cond_crossed(first, join)
            || self.jumpers.get(&otherwise)?.iter().any(|&addr| addr < first || addr >= body)
        {
            return None;
        }
        let index = *self.by_addr.get(&around)? as usize;
        if !matches!(self.insns[index].raw.as_slice(), [0xeb, _]) {
            return None;
        }
        if let Some(sources) = self.jumpers.get(&around) {
            // After scanning the then arm, its final nested if/else may
            // own the only jump here. No emitted goto may need this label.
            let &[source] = sources.as_slice() else { return None };
            if !self.found.elses.iter().any(|(&inner, &(_, end, skip))| {
                inner >= body && inner < source && end == around && skip == source
            }) {
                return None;
            }
            let start = *self.by_addr.get(&otherwise)?;
            let (_, literal, length) = s1a::writeln_call(&self.insns, start, &self.helper_names)?;
            return (self.ctx.record_text.contains_key(&literal) && otherwise + length == join
                && self.take_rtl(start, length)? == *self.by_addr.get(&join)?).then_some(tail);
        }
        let call = self.insns.get(index.checked_sub(1)?)?;
        if call.addr < body || insn_end(call) != around || call.reloc
            || !matches!(call.raw.as_slice(), [0xe8, _, _])
        {
            return None;
        }
        Some(tail)
    }

    /// Twin of `attempt_or_ands`.
    pub fn attempt_or_ands(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.flag_word_exit(pos) {
            return RowVerdict::Commit(stop);
        }
        if !self.ctx.unit_arrays.is_empty()
            || self.insns.get(pos as usize).is_some_and(|i| i.raw == [0x8b, 0x7e, 4])
        {
            if let Some(stop) = self.unit_row_guard(pos) {
                return RowVerdict::Commit(stop);
            }
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let site = std::panic::catch_unwind(|| {
            s1a::or_ands_chain(
                &self.insns,
                pos,
                Some(&self.helper_names),
            )
        })
        .ok()
        .flatten();
        let Some((runs, body, join, byte_length)) = site else {
            return RowVerdict::Next;
        };
        if runs.iter().all(|run| run.len() == 1) {
            return RowVerdict::Next;
        }
        // A condition reaches its exit with one branch if that is near
        // enough. A branch over a jump to it is `if C then goto L`.
        let direct = |pair: &[MInsn]| matches!(pair[0].raw.as_slice(), [0x70..=0x7f, 2])
            && pair[1].raw.first() == Some(&0xeb)
            && pair[1].branch_target.is_some_and(|target| (0..=127).contains(&(target - pair[0].end())));
        if self.insns[pos as usize..].windows(2).take_while(|pair| pair[1].end() <= first_addr + byte_length).any(direct) {
            return RowVerdict::Next;
        }
        let stop = self.take_rtl(pos, byte_length);
        if stop.is_none() {
            return RowVerdict::Next;
        }
        let stop = stop.unwrap();
        for run in runs.iter() {
            for (kind, got, _, _) in run.iter() {
                if *kind == "str" {
                    let s1a::OrGuard::Str((_, literal, _, _, _)) = got
                    else {
                        return RowVerdict::Next;
                    };
                    if !self.note_literal(*literal) {
                        return RowVerdict::Next;
                    }
                }
            }
        }
        let owned: Vec<Vec<(String, s1a::OrGuard, String, i64)>> = runs
            .iter()
            .map(|run| {
                run.iter()
                    .map(|(kind, got, role, len)| {
                        (
                            kind.to_string(),
                            got.clone(),
                            role.to_string(),
                            *len,
                        )
                    })
                    .collect()
            })
            .collect();
        let mut var_names = HashMap::with_capacity(self.ctx.variables.len());
        for (off, pair) in self.ctx.variables.iter() {
            var_names.insert(*off, pair.clone());
        }
        let Some(header) = s1b_help::or_ands_text(
            &owned,
            &var_names,
            &self.ctx.record_text,
            &self.ctx.prefix,
            self.ctx.main_body,
        ) else {
            return RowVerdict::Next;
        };
        if header.iter().any(|line| line.len() > crate::s1b::STATEMENT_CAP) {
            return RowVerdict::Next;
        }
        let header_stop = insn_end(&self.insns[(stop - 1) as usize]);
        if body < header_stop
            || join <= header_stop
            || !self.by_addr.contains_key(&body)
            || (join != self.ctx.body_end && !self.by_addr.contains_key(&join))
        {
            return RowVerdict::Next;
        }
        if !self.or_chain_ok(pos, stop, body, join, header_stop) {
            return RowVerdict::Next;
        }
        let mut end = join;
        if body == header_stop && runs.iter().flatten().all(|term| term.0 == "str") {
            if let Some(tail) = self.string_chain_else(first_addr, body, join) {
                self.consumed.insert(self.by_addr[&tail.2]);
                self.found.elses.insert(first_addr, tail);
                end = tail.1;
            }
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found.ors.insert(first_addr, (body, end, header));
        RowVerdict::Commit(stop)
    }

    // The local string's first character is one byte above its length.
    // Only the confirmed repeat supplies the destination for Break.
    fn string_sentinel_break(&mut self, pos: i64, top: i64, end: i64, depth: i64) {
        if pos < 3 || self.ctx.frame_caps.get(&depth) == Some(&0) {
            return;
        }
        let start = pos - 3;
        let Some((_, cell, value, true, 0, branch, skip, _)) =
            s1a::local_cmp_cond(&self.insns, start) else { return };
        let cmp = &self.insns[start as usize];
        let jump = &self.insns[(pos - 1) as usize];
        if cmp.addr < top || cell + 1 != depth || (cell <= 128) != (cmp.raw.len() == 4)
            || branch != "jne" || skip != self.insns[pos as usize].addr
            || jump.reloc || !matches!(jump.raw.as_slice(), [0xeb, _])
            || jump.branch_target != Some(end)
            || self.jumpers.contains_key(&self.insns[(start + 1) as usize].addr)
            || self.jumpers.contains_key(&jump.addr)
            || self.take(start, skip - cmp.addr) != Some(pos)
        {
            return;
        }
        let Some((name, kind)) = self.ctx.frame_locals.get(&depth) else { return };
        let line = format!("  if {name}[1] = {} then Break;", s1a::char_literal(value));
        if kind == "string" && line.len() <= crate::s1b::STATEMENT_CAP {
            self.commit_flat(start, pos, line);
        }
    }

    /// Twin of `attempt_str_repeat`.
    pub fn attempt_str_repeat(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let cond = std::panic::catch_unwind(|| {
            s1a::str_eq_cmp(&self.insns, pos, &self.helper_names, true, None)
        })
        .ok()
        .flatten();
        let Some((depth, literal, target, byte_length, text)) = cond else {
            return RowVerdict::Next;
        };
        if target >= first_addr {
            return RowVerdict::Next;
        }
        let variable = match self.ctx.frame_locals.get(&depth) {
            Some(entry) => entry.clone(),
            None => match self.ctx.param_temps.get(&depth) {
                Some(temp) => (temp.clone(), "string".to_string()),
                None => return RowVerdict::Next,
            },
        };
        if variable.1 != "string" {
            return RowVerdict::Next;
        }
        let stop = self.take_rtl(pos, byte_length);
        if stop.is_none() || !self.note_literal(literal) {
            return RowVerdict::Next;
        }
        let stop = stop.unwrap();
        let line = format!(
            "  until {} {text} {};",
            variable.0,
            s1b_help::pas_string_literal(
                self.ctx.record_text.get(&literal).unwrap()
            )
        );
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        if !self.loop_ok(target, pos, end) {
            return RowVerdict::Next;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found.repeats.insert(first_addr, (target, end, line));
        self.string_sentinel_break(pos, target, end, depth);
        RowVerdict::Commit(stop)
    }

    /// Signed frame byte comparison or subtraction.
    fn signed_local_delta(&mut self, pos: i64) -> Option<i64> {
        let depth = self.frame_disp(pos, 0x8a, 0)?;
        let tail = &self.insns[pos as usize..];
        let first = &tail[0];
        let local = self.ctx.frame_locals.get(&depth)?;
        if first.raw.len() != (if depth <= 128 { 3 } else { 4 }) || local.1 != "byte" {
            return None;
        }
        let value = format!("ShortInt({})", local.0);
        let op = &tail[2].raw;
        let count = if op.as_slice() == [0x8b, 0xd0] { 6 } else { 4 };
        if tail.get(1..count)?.iter().any(|i| i.reloc || self.jumpers.contains_key(&i.addr)) {
            return None;
        }
        if op.len() == 4 && op.starts_with(&[0x3b, 0x06]) {
            let jump = &tail[3];
            let (jcc, rel) = match jump.raw.as_slice() {
                [0x7c, _] => ("jl", ">="),
                [0x7d, _] => ("jge", "<"),
                _ => return None,
            };
            let addr = i64::from(u16::from_le_bytes([op[2], op[3]]));
            let var = self.ctx.variables.get(&addr).filter(|v| v.1 == "integer")?;
            let name = s1b_help::var_text(&self.ctx, addr, var);
            let cond = format!("{value} {rel} {name}");
            let got = ("arith".into(), 0, 0, false, 2, jcc.into(),
                       jump.branch_target?, jump.end() - first.addr);
            return self.commit_cond(Some(got), pos, Some(&cond));
        }
        if count != 6 {
            return None;
        }
        let [0xa1, lo, hi] = tail[3].raw.as_slice() else { return None };
        if tail[4].raw != [0x2b, 0xc2] || tail[5].raw != [0xa3, *lo, *hi] {
            return None;
        }
        let addr = i64::from(u16::from_le_bytes([*lo, *hi]));
        let var = self.ctx.variables.get(&addr).filter(|v| v.1 == "integer")?;
        let name = s1b_help::var_text(&self.ctx, addr, var);
        let line = format!("  {name} := {name} - {value};");
        if line.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        let stop = self.take(pos, tail[5].end() - first.addr)?;
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    /// Twin of `attempt_byte_widen`.
    pub fn attempt_byte_widen(&mut self, pos: i64) -> RowVerdict {
        if pos + 3 > self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let first = crate::span::at(&self.insns, pos);
        let middle = crate::span::at(&self.insns, pos + 1);
        let last = crate::span::at(&self.insns, pos + 2);
        if first.reloc || middle.reloc || last.reloc {
            return RowVerdict::Next;
        }
        if middle.raw == [0x98] {
            return self.signed_local_delta(pos).map_or(RowVerdict::Next, RowVerdict::Commit);
        }
        if (middle.id != X86_INS_XOR || has_pfx(&middle.raw, &[0xF0])) || middle.raw != [0x30, 0xe4] {
            return RowVerdict::Next;
        }
        if first.id != X86_INS_MOV || last.id != X86_INS_MOV {
            return RowVerdict::Next;
        }
        let src = s1a::widen_operand(&first.raw, true, false);
        let dst = s1a::widen_operand(&last.raw, false, false);
        if src.is_none() || dst.is_none() {
            return RowVerdict::Next;
        }
        let (src_scope, src_key) = src.unwrap();
        let (dst_scope, dst_key) = dst.unwrap();
        if dst_scope == "param" {
            return RowVerdict::Next;
        }
        let kinds = ["byte"];
        let sname =
            s1b_help::widen_name(&self.ctx, src_scope, src_key, &kinds);
        let kinds = ["word", "integer"];
        let dname = s1b_help::widen_name(&self.ctx, dst_scope, dst_key, &kinds)
            .or_else(|| {
                if dst_scope != "global" {
                    return None;
                }
                let (name, kind, _) = s1b_help::record_field_at(&self.ctx, dst_key)?;
                kinds.contains(&kind.as_str()).then_some(name)
            });
        if sname.is_none() || dname.is_none() {
            return RowVerdict::Skip;
        }
        let byte_length =
            first.raw.len() as i64 + 2 + last.raw.len() as i64;
        let stop = self.take(pos, byte_length);
        if stop.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let line =
            format!("  {} := {};", dname.unwrap(), sname.unwrap());
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Skip;
        }
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    // G+ leaves the destination of a var parameter in ES:DI. Only a
    // complete LES arm establishes the identity of the length byte.
    fn delete_immediate_count(&self, pos: i64) -> Option<(String, String, String, i64)> {
        let (kind, dst, index) = s1a::delete_destination(&self.insns, pos)?;
        let name = match kind {
            "ptr" => s1b_help::far_string_param(&self.ctx, dst, true)?,
            "lea" => self.frame_string(dst)?.1,
            _ => return None,
        };
        let v = &self.insns;
        let (text, count_pos) = if kind == "ptr" && v.get(index as usize)?.raw == [0x26, 0x8a, 0x05] {
            if v.get(index as usize + 1)?.raw != [0x30, 0xe4] {
                return None;
            }
            let (imm, steps, push) = crate::m1::word_push_adjust(v, index + 2);
            if imm != 0 || !(-1..=1).contains(&steps) || push != index + 2 + steps.abs()
                || v.get(push as usize)?.raw != [0x50]
                || v[index as usize..=push as usize].iter().any(|i| i.reloc)
            {
                return None;
            }
            let suffix = match steps { -1 => " - 1", 1 => " + 1", _ => "" };
            (format!("Length({name}){suffix}"), push + 1)
        } else {
            let arg = crate::m1::word_push_arg(v, index)?;
            let (tag, val) = push_arg_kind_val(&arg);
            (self.index_text(tag, &val, true)?, index + arg.count())
        };
        let count = s1b_help::push_immediate(v.get(count_pos as usize)?)?;
        let call = v.get(count_pos as usize + 1)?;
        if !self.is_helper(call, "str_delete") {
            return None;
        }
        Some((name, text, count.to_string(), call.end() - v[pos as usize].addr))
    }

    fn delete_args(&mut self, pos: i64) -> Option<(String, String, String, i64)> {
        if self.ctx.g_plus {
            if let Some(args) = self.delete_immediate_count(pos) {
                return Some(args);
            }
        }
        let hit = std::panic::catch_unwind(|| {
            s1a::delete_call(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let (dst_kind, dst, iarg, carg, byte_length) = hit?;
        if dst_kind == "split" {
            return None;
        }
        let dst_text = if dst_kind == "ptr" {
            s1b_help::far_string_param(&self.ctx, dst, true)
        } else {
            // Non-ptr dests are plain offsets (the caller's
            // shapes never carry table parts).
            self.str_src_text(
                dst_kind,
                &crate::s1b_nest::StrOperand::Int(dst),
            )
        };
        let (ikind, ival) = push_arg_kind_val(&iarg);
        let (ckind, cval) = push_arg_kind_val(&carg);
        let index_text = self.index_text(ikind, &ival, true);
        let count_text = self.index_text(ckind, &cval, true);
        Some((dst_text?, index_text?, count_text?, byte_length))
    }

    pub fn attempt_delete(&mut self, pos: i64) -> RowVerdict {
        let Some((dst, index, count, byte_length)) = self.delete_args(pos) else {
            return RowVerdict::Next;
        };
        let line = format!("  Delete({dst}, {index}, {count});");
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let stop = self.take_rtl(pos, byte_length);
        if stop.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_repeat_or`.
    pub fn attempt_repeat_or(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let got = s1a::repeat_cond_or_end(&self.insns, pos);
        let Some((tests, top, exit, byte_length)) = got else {
            return RowVerdict::Next;
        };
        let stop = self.take(pos, byte_length);
        let mut conds = Vec::new();
        if stop.is_some() {
            for (form, a, b, is_imm, width, jcc, _, _) in tests.iter() {
                let text = s1a::or_rung_text(
                    (
                        form.to_string(),
                        *a,
                        *b,
                        *is_imm,
                        *width,
                        jcc.to_string(),
                        exit,
                        0,
                    ),
                    &self.variables_hm,
                    &self.ctx.prefix,
                );
                if text.is_none() {
                    break;
                }
                conds.push(text.unwrap());
            }
        }
        let mut ok = stop.is_some() && conds.len() == tests.len();
        let mut statement = String::new();
        if ok {
            if conds.len() == 1 {
                statement = format!("  until {};", conds[0]);
            } else {
                let header = s1a::fold_call(
                    "  until ",
                    &conds
                        .iter()
                        .map(|text| format!("({text})"))
                        .collect::<Vec<_>>(),
                    ";",
                    " or",
                    100,
                    crate::s1b::STATEMENT_CAP as i64,
                );
                if header.iter().any(|line| {
                    line.len() > crate::s1b::STATEMENT_CAP
                }) {
                    ok = false;
                } else {
                    statement = header.join("\n");
                }
            }
        }
        if ok && exit != self.ctx.body_end && !self.by_addr.contains_key(&exit)
        {
            ok = false;
        }
        if ok {
            let stop = stop.unwrap();
            let end = insn_end(&self.insns[(stop - 1) as usize]);
            if self.loop_ok(top, pos, end) {
                for n in pos..stop {
                    self.consumed.insert(n);
                }
                self.found.repeats.insert(first_addr, (top, end, statement));
                return RowVerdict::Commit(stop);
            }
        }
        RowVerdict::Next
    }

    /// UPD and UPR. A value string lives
    /// in a frame copy. TPC recomputes the same subscript after the call.
    fn frame_indexed_upcase(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let &[0x8b, reg @ (0xbe | 0x86), lo, hi] = code.first()?.raw.as_slice() else { return None };
        let depth = -i64::from(i16::from_le_bytes([lo, hi]));
        let (index, kind) = self.ctx.frame_locals.get(&depth)?;
        let checked = reg == 0x86;
        if checked {
            if kind != "integer" || code.get(1)?.raw != [0x99]
                || self.ctx.checked_bounds(code.get(2..4)?)? != (0, 255)
                || code.get(4)?.raw != [0x8b, 0xf8] {
                return None;
            }
        } else if kind != "word" && kind != "integer" {
            return None;
        }
        let n = if checked { 5 } else { 1 };
        let &[0x8a, 0x83, a, b] = code.get(n)?.raw.as_slice() else { return None };
        let base = -i64::from(i16::from_le_bytes([a, b]));
        let string = self.ctx.param_temps.get(&base)?;
        let repeat = n + 3 + usize::from(checked);
        if code.get(n + 1)?.raw != [0x50] || !self.is_helper(code.get(n + 2)?, "upcase")
            || checked && code.get(n + 3)?.raw != [0x8a, 0xc8]
            || !code[..n].iter().zip(code.get(repeat..repeat + n)?).all(|(x, y)| x.raw == y.raw && x.reloc == y.reloc)
            || code.get(repeat + n)?.raw != [0x88, if checked { 0x8b } else { 0x83 }, a, b]
        {
            return None;
        }
        let span = &code[..=repeat + n];
        if span.iter().any(|i| i.reloc && i.far_call.is_none())
            || span[1..].iter().any(|i| self.label_addrs.contains(&i.addr)) {
            return None;
        }
        let stop = self.take_rtl(pos, span.last()?.end() - span[0].addr)?;
        let cell = format!("{string}[{index}]");
        let line = format!("{cell} := UpCase({cell});");
        self.commit_flat(pos, stop, if checked { format!("  {{$R+}} {line} {{$R-}}") } else { format!("  {line}") });
        Some(stop)
    }

    /// Twin of `attempt_upcase`.
    pub fn attempt_upcase(&mut self, pos: i64) -> RowVerdict {
        if self.ctx.compose || (self.ctx.bundle_rows && self.ctx.g_plus) {
            if let Some(stop) = self.child_upcase(pos) {
                return RowVerdict::Commit(stop);
            }
            if let Some(stop) = self.outer_char_store(pos) {
                return RowVerdict::Commit(stop);
            }
            if self.ctx.compose {
                if let Some(stop) = self.frame_indexed_upcase(pos) {
                    return RowVerdict::Commit(stop);
                }
            }
            if let Some(stop) = self.buffer_upcase(pos) {
                return RowVerdict::Commit(stop);
            }
        }
        let first = crate::span::at(&self.insns, pos);
        if first.id != X86_INS_MOV || first.reloc {
            return RowVerdict::Next;
        }
        let hit = std::panic::catch_unwind(|| {
            s1a::upcase_assign(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        if hit.is_none() {
            let got = std::panic::catch_unwind(|| {
                s1a::upcase_indexed_assign(
                    &self.insns,
                    pos,
                    &self.helper_names,
                )
            })
            .ok()
            .flatten();
            if let Some((kind, operand, base, length)) = got {
                return self.commit_upcase_indexed(
                    pos,
                    (kind.to_string(), operand, base, length),
                );
            }
            return RowVerdict::Next;
        }
        let (tag, off, length) = hit.unwrap();
        let statement = if tag == "mem" {
            let entry = self.ctx.variables.get(&off);
            s1a::upcase_text(entry.map(|entry| {
                (
                    s1b_help::var_text(&self.ctx, off, entry),
                    entry.1.clone(),
                )
            }))
        } else if tag == "frame" {
            self.frame_upcase_text(off)
        } else {
            return RowVerdict::Next;
        };
        if statement.is_none()
            || statement.as_ref().is_some_and(|text| {
                text.len() > crate::s1b::STATEMENT_CAP
            })
        {
            return RowVerdict::Next;
        }
        let stop = self.take_rtl(pos, length);
        if stop.is_none() {
            return RowVerdict::Next;
        }
        let stop = stop.unwrap();
        let first_addr = first.addr;
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found
            .flats
            .insert(first_addr, (end, vec![statement.unwrap()]));
        RowVerdict::Commit(stop)
    }

    /// Word arithmetic before zero extension.
    fn commit_word_products(&mut self, pos: i64) -> Option<i64> {
        let w = self.insns.get(pos as usize..)?;
        let raw = |n: usize| w[n].raw.as_slice();
        if w.len() < 13 || !raw(1).starts_with(&[0xf7, 0xa6])
            || raw(2) != [0x8b, 0xc8] || raw(6) != [3, 0xc1] || raw(8) != [0xf7, 0xe2]
            || !raw(4).starts_with(&[0xf7, 0xa6]) || !raw(5).starts_with(&[3, 0x86])
            || !raw(9).starts_with(&[3, 0x86])
        {
            return None;
        }
        let factor = |n, op| {
            let &[opcode, a, b] = raw(n) else { return None };
            let f = u16::from_le_bytes([a, b]);
            (opcode == op && (7..=32767).contains(&f) && !f.is_power_of_two()).then_some(f)
        };
        let (x, y, z) = (factor(0, 0xb8)?, factor(3, 0xb8)?, factor(7, 0xba)?);
        let depth = |n| {
            let &[_, _, a, b] = raw(n) else { return None };
            Some(-i64::from(i16::from_le_bytes([a, b])))
        };
        let word = |n| self.ctx.frame_locals.get(&depth(n)?)
            .filter(|v| v.1 == "word").map(|v| &v.0);
        let (a, b, c, d) = (word(1)?, word(4)?, word(5)?, word(9)?);
        let expr = format!("({b} * {y} + {c} + {a} * {x}) * {z} + {d}");
        let store = raw(10) == [0x31, 0xd2];
        let count = if store { 13 } else { 18 };
        let code = w.get(..count)?;
        if code.iter().any(|i| i.reloc) || code.iter().enumerate().skip(1).any(|(n, i)| {
            self.jumpers.get(&i.addr).is_some_and(|origins| {
                n != 17 || origins.as_slice() != [code[13].addr]
            })
        }) {
            return None;
        }
        let dst = depth(if store { 11 } else { 15 })?;
        let name = &self.ctx.frame_locals.get(&dst).filter(|v| v.1 == "longint")?.0;
        let [l, h] = (-dst as i16).to_le_bytes();
        let [u, v] = ((2 - dst) as i16).to_le_bytes();
        let (line, target) = if store {
            if raw(11) != [0x89, 0x86, l, h] || raw(12) != [0x89, 0x96, u, v] {
                return None;
            }
            (format!("  {name} := {expr};"), None)
        } else {
            let &[0x2d, i, j] = raw(10) else { return None };
            let delta = u16::from_le_bytes([i, j]);
            let target = code[17].branch_target?;
            if !(3..=32767).contains(&delta) || raw(11) != [0x31, 0xd2]
                || raw(12) != [0x3b, 0x96, u, v] || raw(13) != [0x7f, 8]
                || raw(14) != [0x7c, 8] || raw(15) != [0x3b, 0x86, l, h]
                || raw(16) != [0x76, 2] || !matches!(raw(17), [0xeb, _])
                || target <= insn_end(&code[17]) || !self.by_addr.contains_key(&target)
            {
                return None;
            }
            (format!("  if {expr} - {delta} > {name} then goto L{target:04X};"), Some(target))
        };
        let start = code[0].addr;
        let end = insn_end(code.last()?);
        let stop = self.take(pos, end - start)?;
        if stop != pos + count as i64 || line.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        if let Some(target) = target {
            self.found.gotos.insert(start, (target, line, end));
            self.folded_targets.insert(target);
            self.consumed.extend(pos..stop);
        } else {
            self.commit_flat(pos, stop, line);
        }
        Some(stop)
    }

    /// Twin of `_long_product_guard`.
    pub(crate) fn commit_long_product_guard(&mut self, pos: i64) -> Option<i64> {
        if self.insns.get(pos as usize)?.raw.first() == Some(&0xb8) {
            if let Some(stop) = self.commit_word_products(pos) {
                return Some(stop);
            }
        }
        let tail = self.insns.get(pos as usize..)?;
        let delta = tail.get(3)?.raw.starts_with(&[0x2b, 0x06]);
        let (count, size, body, branch) = if delta { (19, 59, 10, 6) } else { (13, 37, 8, 4) };
        let code = tail.get(..count)?;
        let raw = |n: usize| code[n].raw.as_slice();
        let &[0xb8, a, b] = raw(0) else { return None };
        let &[0xf7, 0x26, c, d] = raw(1) else { return None };
        let &[0xa3, e, f] = raw(count - 2) else { return None };
        let factor = u16::from_le_bytes([a, b]);
        let src = i64::from(u16::from_le_bytes([c, d]));
        let dst = u16::from_le_bytes([e, f]);
        // The nonnegative Integer sweep keeps MUL for zero as well.
        if factor > 32767 || (1..=6).contains(&factor) || factor.is_power_of_two() || dst > 0xfffc {
            return None;
        }
        let [g, h] = (dst + 2).to_le_bytes();
        if raw(2) != [0x99] || (0..3).any(|n| raw(n) != raw(n + body))
            || raw(count - 1) != [0x89, 0x16, g, h]
            || code.iter().any(|i| i.reloc)
        {
            return None;
        }
        let op = if delta {
            // Repeat SUB/SBB before ADD/ADC.
            if raw(3) != [0x2b, 0x06, e, f] || raw(4) != [0x1b, 0x16, g, h]
                || raw(5) != [0x83, 0xfa, 0] || raw(6) != [0x7f, 7]
                || raw(7) != [0x7c, 36] || raw(8) != [0x3d, 0, 0]
                || raw(9) != [0x76, 31] || raw(13) != raw(3) || raw(14) != raw(4)
                || raw(15) != [0x03, 0x06, e, f] || raw(16) != [0x13, 0x16, g, h]
            {
                return None;
            }
            ">"
        } else {
            if raw(3) != [0x3b, 0x16, g, h] || raw(6) != [0x3b, 0x06, e, f] {
                return None;
            }
            match (raw(4), raw(5), raw(7)) {
                ([0x7f, 8], [0x7c, 21], [0x76, 15]) => ">",
                ([0x7f, 8], [0x7c, 21], [0x72, 15]) => ">=",
                ([0x7c, 8], [0x7f, 21], [0x73, 15]) => "<",
                ([0x7c, 8], [0x7f, 21], [0x77, 15]) => "<=",
                _ => return None,
            }
        };
        let stop = self.take(pos, size)?;
        if stop != pos + count as i64 || self.jumpers.iter().any(|(&addr, origins)| {
            code[0].addr < addr && addr < insn_end(&code[count - 1])
                && (addr != code[body].addr || origins.as_slice() != [code[branch].addr])
        }) {
            return None;
        }
        let dst = i64::from(dst);
        let source = self.ctx.variables.get(&src).filter(|v| v.1 == "integer")?;
        let target = self.ctx.variables.get(&dst).filter(|v| v.1 == "longint")?;
        let product = format!("{factor} * {}", s1b_help::var_text(&self.ctx, src, source));
        let name = s1b_help::var_text(&self.ctx, dst, target);
        let line = if delta {
            let diff = format!("{product} - {name}");
            format!("  if {diff} > 0 then {name} := {diff} + {name};")
        } else {
            format!("  if {product} {op} {name} then {name} := {product};")
        };
        if line.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    /// The else arm repeats the
    /// subtraction tested against zero, then stores both halves.
    pub(crate) fn commit_byte_diff(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?.get(..14)?;
        let raw = |n: usize| code[n].raw.as_slice();
        let &[0x8a, 0x46, disp] = raw(0) else { return None };
        let &[0xa1, lo, hi] = raw(5) else { return None };
        let offset = u16::from_le_bytes([lo, hi]);
        let [a, b] = offset.checked_add(2)?.to_le_bytes();
        let other = code[13].branch_target?;
        if disp < 128 || offset > 0xfffc || raw(1) != [0x30, 0xe4]
            || raw(2) != [0x31, 0xd2] || raw(3) != [0x8b, 0xc8]
            || raw(4) != [0x8b, 0xda] || raw(6) != [0x8b, 0x16, a, b]
            || raw(7) != [0x2b, 0xc1] || raw(8) != [0x1b, 0xd3]
            || raw(9) != [0x83, 0xfa, 0] || raw(10) != [0x7c, 7]
            || !matches!(raw(11), [0x7f, _]) || code[11].branch_target != Some(other)
            || raw(12) != [0x3d, 0, 0] || !matches!(raw(13), [0x73, _])
            || code.iter().any(|i| i.reloc)
        {
            return None;
        }
        let alt = *self.by_addr.get(&other)?;
        if alt <= pos + 14 {
            return None;
        }
        let trail = &self.insns[alt as usize - 1];
        let update = self.insns.get(alt as usize..)?.get(..11)?;
        let end = update[10].end();
        if trail.branch_target? < end || self.jumpers.contains_key(&trail.addr)
            || self.jumpers.get(&other)?.as_slice() != [code[11].addr, code[13].addr]
            || update.iter().any(|i| i.reloc)
            || update[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
            || (0..9).any(|n| raw(n) != update[n].raw.as_slice())
            || update[9].raw != [0xa3, lo, hi] || update[10].raw != [0x89, 0x16, a, b]
            || self.take(alt, end - other)? != alt + 11
        {
            return None;
        }
        let depth = 256 - i64::from(disp);
        let local = self.ctx.frame_locals.get(&depth).filter(|v| v.1 == "byte")?;
        let off = i64::from(offset);
        let entry = self.ctx.variables.get(&off).filter(|v| v.1 == "longint")?;
        let name = s1b_help::var_text(&self.ctx, off, entry);
        let expr = format!("{name} - {}", local.0);
        let line = format!("  {name} := {expr};");
        if line.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        let got = ("byte_diff".into(), 0, 0, false, 4, "jae".into(), other,
                   code[13].end() - code[0].addr);
        let stop = self.commit_cond_else(pos, &got, &format!("{expr} < 0"))?;
        self.commit_flat(alt, alt + 11, line);
        Some(stop)
    }

    /// Signed global limit against a widened call sum.
    fn global_call_sum(&mut self, pos: i64) -> Option<(String, i64, i64)> {
        let start = usize::try_from(pos).ok()?;
        let w = self.insns.get(start..start + 23)?;
        if !w[0].raw.starts_with(b"\xff\x36") || w.iter().any(|i| i.reloc) {
            return None;
        }
        let raw = |n: usize| w[n].raw.as_slice();
        if !raw(1).starts_with(b"\xb0") || raw(2) != b"\x50"
            || raw(3) != b"\x0e" || !raw(4).starts_with(b"\xe8")
            || raw(5) != b"\x31\xd2" || raw(6) != b"\x8b\xc8" || raw(7) != b"\x8b\xda"
            || !raw(8).starts_with(b"\xa1") || raw(9) != b"\x99"
            || raw(10) != b"\x03\xc1" || raw(11) != b"\x13\xd3"
            || raw(12) != raw(6) || raw(13) != raw(7)
            || !raw(14).starts_with(b"\xa1") || raw(15) != b"\x99"
            || raw(16) != b"\x3b\xd3" || raw(17) != b"\x7f\x0c" || raw(18) != b"\x7d\x03"
            || !raw(19).starts_with(b"\xe9") || raw(20) != b"\x3b\xc1"
            || raw(21) != b"\x73\x03" || !raw(22).starts_with(b"\xe9")
        {
            return None;
        }
        let target = w[22].branch_target?;
        if target - insn_end(&w[22]) <= 127 || w[19].branch_target != Some(target)
            || w[1..].iter().any(|i| {
            self.jumpers.get(&i.addr).is_some_and(|origins| {
                origins.iter().any(|&origin| origin != w[18].addr)
            })
        }) {
            return None;
        }
        let arg = u16::from_le_bytes(raw(0)[2..].try_into().ok()?) as i64;
        let callee = w[4].branch_target?;
        let slots = self.ctx.params.get(&callee)?;
        if !matches!(self.ctx.variables.get(&arg)?.1.as_str(), "integer" | "word")
            || !self.fctx.span_set.contains(&callee) || self.fctx.ret_of.get(&callee) != Some(&4)
            || self.fctx.results.get(&callee)? != "Word"
            || slots.len() != 2 || slots[0].typename != "Word" || slots[1].typename != "Byte"
            || slots.iter().any(|s| s.is_var || s.is_link || s.is_result)
        {
            return None;
        }
        let length = insn_end(&w[22]) - w[0].addr;
        let limit = u16::from_le_bytes(raw(14)[1..].try_into().ok()?) as i64;
        let base = u16::from_le_bytes(raw(8)[1..].try_into().ok()?) as i64;
        let left = self.longexpr_text(&s1a::LongNode::FMem(limit))?;
        let right = self.longexpr_text(&s1a::LongNode::FMem(base))?;
        let call = self.longexpr_text(&s1a::LongNode::FuncCall(
            callee, vec![("word".into(), 1, pos), ("word".into(), 1, pos + 1)],
        ))?;
        Some((format!("{left} >= {right} + {call}"), target, length))
    }

    /// Twin of `attempt_long_far`.
    pub fn attempt_long_far(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let got = std::panic::catch_unwind(|| {
            s1a::long_cond(&self.insns, pos)
        })
        .ok()
        .flatten();
        let (text, target, length) = if let Some(got) = got {
            if got.0 != "long" {
                return RowVerdict::Next;
            }
            let (target, length) = (got.6, got.7);
            (s1a::if_cond_text(got, &self.variables_hm, &self.ctx.prefix), target, length)
        } else if let Some((text, target, length)) = self.global_call_sum(pos) {
            (Some(text), target, length)
        } else {
            return RowVerdict::Next;
        };
        let stop = self.take(pos, length);
        if stop.is_none() || stop.is_some_and(|stop| stop <= pos + 5) {
            return RowVerdict::Next;
        }
        let stop = stop.unwrap();
        if !(pos..stop).any(|k| {
            crate::span::at(&self.insns, k).raw.first() == Some(&0xe9)
        }) {
            return RowVerdict::Next;
        }
        let header_stop = insn_end(&self.insns[(stop - 1) as usize]);
        if text.is_none() {
            return RowVerdict::Next;
        }
        let header = format!("  if {} then", text.unwrap());
        if header.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let tail = self.else_tail_ok(first_addr, header_stop, target);
        let join = tail.map(|(_, join, _)| join).unwrap_or(target);
        if !self.far_then_body_ok(first_addr, header_stop, join) {
            return RowVerdict::Next;
        }
        if let Some((else_start, join, tail_start)) = tail {
            if let Some(tpos) = self.by_addr.get(&tail_start) {
                self.consumed.insert(*tpos);
            }
            let _ = (else_start, join);
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found
            .conds
            .insert(first_addr, (join, header, header_stop));
        if let Some(tail) = tail {
            self.found.elses.insert(first_addr, tail);
        }
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_random_two`.
    pub fn attempt_random_two(&mut self, pos: i64) -> RowVerdict {
        let got = std::panic::catch_unwind(|| {
            s1a::random_two_call(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some(((k1, v1, a1), (k2, v2, a2), op, byte_length)) = got
        else {
            return RowVerdict::Next;
        };
        let right = self.random_limit_text(k1, v1, a1, 0);
        let left = self.random_limit_text(k2, v2, a2, 0);
        if right.is_none() || left.is_none() {
            return RowVerdict::Next;
        }
        let end = crate::s1b::walk_stop(&self.insns, pos, byte_length);
        if end.is_none() {
            return RowVerdict::Next;
        }
        let end = end.unwrap();
        let sink = std::panic::catch_unwind(|| {
            s1a::random_word_sink(&self.insns, end)
        })
        .ok()
        .flatten();
        if sink.is_none_or(|(kind, _, _, _)| kind == "push") {
            return RowVerdict::Next;
        }
        let (kind, value, width, sink_len) = sink.unwrap();
        let named = self.random_sink_text(kind, value, width);
        if named.is_none() {
            return RowVerdict::Next;
        }
        let symbol = match op {
            "add" => "+",
            "sub" => "-",
            "mul" => "*",
            _ => return RowVerdict::Next,
        };
        let line = format!(
            "  {} := {} {symbol} {};",
            named.unwrap().0,
            left.unwrap(),
            right.unwrap()
        );
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let stop = self.take_rtl(pos, byte_length + sink_len);
        if stop.is_none() {
            return RowVerdict::Next;
        }
        let stop = stop.unwrap();
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_read_char`.
    pub fn attempt_read_char(&mut self, pos: i64) -> RowVerdict {
        let hit = std::panic::catch_unwind(|| {
            s1a::read_char_call(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some((file_off, dest, terminator, byte_length)) = hit else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let file_name = s1b_help::text_file_name(&self.ctx, file_off);
        if stop.is_none() || file_name.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let dest_text;
        if dest.0 == "frame" {
            let entry = self.ctx.frame_locals.get(&dest.1);
            if entry.is_none_or(|entry| entry.1 != "char") {
                return RowVerdict::Next;
            }
            dest_text = entry.unwrap().0.clone();
        } else {
            let variable = self.ctx.variables.get(&dest.1);
            if variable.is_none_or(|entry| entry.1 != "char") {
                return RowVerdict::Next;
            }
            dest_text =
                format!("{}{}", self.ctx.prefix, variable.unwrap().0);
        }
        let name = if terminator { "ReadLn" } else { "Read" };
        let line = format!(
            "  {name}({}{dest_text});",
            s1a::file_argument(
                &self.standard_files,
                &file_name.unwrap(),
                file_off
            )
        );
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_read_str`.
    pub fn attempt_read_str(&mut self, pos: i64) -> RowVerdict {
        let hit = s1a::read_str_call(&self.insns, pos, &self.helper_names);
        if hit.is_none() {
            let names = [
                "text_read_str".to_string(),
                "text_write_close".to_string(),
                "io_check".to_string(),
            ];
            let elem = std::panic::catch_unwind(|| {
                s1a::read_frame_array_call(
                    &self.insns,
                    pos,
                    &self.helper_names,
                    &names,
                )
            })
            .ok()
            .flatten();
            let Some((file_off, folded, stride, counter, maxlen, byte_length)) =
                elem
            else {
                return RowVerdict::Next;
            };
            let stop = self.take_rtl(pos, byte_length);
            let file_name = s1b_help::text_file_name(&self.ctx, file_off);
            let element = s1b_help::frame_array_element(
                &self.ctx,
                folded,
                stride,
                counter.0,
                counter.1,
            );
            if stop.is_none()
                || file_name.is_none()
                || element.is_none()
                || maxlen != stride - 1
            {
                return RowVerdict::Abort;
            }
            let stop = stop.unwrap();
            let line = format!(
                "  Read({}{});",
                s1a::file_argument(
                    &self.standard_files,
                    &file_name.unwrap(),
                    file_off
                ),
                element.unwrap()
            );
            if line.len() > crate::s1b::STATEMENT_CAP {
                return RowVerdict::Abort;
            }
            self.commit_flat(pos, stop, line);
            return RowVerdict::Commit(stop);
        }
        let (file_off, str_off, maxlen, byte_length) = hit.unwrap();
        let stop = self.take_rtl(pos, byte_length);
        let file_name = s1b_help::text_file_name(&self.ctx, file_off);
        let target = self.ctx.variables.get(&str_off);
        if stop.is_none()
            || file_name.is_none()
            || target.is_none()
            || target.is_some_and(|entry| entry.1 != "string")
        {
            return RowVerdict::Abort;
        }
        if self.ctx.string_caps.get(&str_off).copied().unwrap_or(0xff)
            != maxlen
        {
            return RowVerdict::Skip;
        }
        let stop = stop.unwrap();
        let line = format!(
            "  Read({}{});",
            s1a::file_argument(
                &self.standard_files,
                &file_name.unwrap(),
                file_off
            ),
            s1b_help::var_text(&self.ctx, str_off, target.unwrap())
        );
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_str_eq_local_far`.
    pub fn attempt_str_eq_local_far(&mut self, pos: i64) -> RowVerdict {
        if self.ctx.frame_locals.is_empty() && self.ctx.param_temps.is_empty()
        {
            return RowVerdict::Next;
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let cond = std::panic::catch_unwind(|| {
            s1a::str_eq_cmp(&self.insns, pos, &self.helper_names, true, None)
        })
        .ok()
        .flatten();
        let Some((depth, literal, target, byte_length, text)) = cond else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let variable = match self.ctx.frame_locals.get(&depth) {
            Some(entry) => Some(entry.clone()),
            None => self.ctx.param_temps.get(&depth).map(|temp| {
                (temp.clone(), "string".to_string())
            }),
        };
        if variable.as_ref().is_none_or(|entry| entry.1 != "string")
            || stop.is_none()
            || !self.note_literal(literal)
        {
            return RowVerdict::Next;
        }
        let stop = stop.unwrap();
        if stop >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let jmp = crate::span::at(&self.insns, stop);
        if jmp.reloc || (jmp.id != X86_INS_JMP || has_pfx(&jmp.raw, &[0xF2])) || jmp.branch_target.is_none() {
            return RowVerdict::Next;
        }
        let join = jmp.branch_target.unwrap();
        if target != insn_end(jmp) {
            return RowVerdict::Next;
        }
        let taken_rel = if text == "<>" { "=" } else { "<>" };
        let variable = variable.unwrap();
        if join < first_addr {
            // TPC measures a possible short back edge from the end of
            // the Jcc, three bytes before the end of the expanded form.
            // See tests/native_near_string_until.rs.
            let jcc = &self.insns[(stop - 1) as usize];
            if !matches!(jcc.raw.as_slice(), [0x74 | 0x75, 3]) || jcc.reloc
                || !matches!(jmp.raw.as_slice(), [0xe9, _, _])
                || join - jmp.addr >= -128
                || self.consumed.contains(&stop)
                || self.insns[pos as usize + 1..=stop as usize].iter()
                    .any(|ins| self.jumpers.contains_key(&ins.addr))
                || !self.loop_ok(join, pos, target)
            {
                return RowVerdict::Next;
            }
            let literal = s1b_help::pas_string_literal(&self.ctx.record_text[&literal]);
            let line = format!("  until {} {taken_rel} {literal};", variable.0);
            if line.len() > crate::s1b::STATEMENT_CAP {
                return RowVerdict::Next;
            }
            self.consumed.extend(pos..=stop);
            self.found.repeats.insert(first_addr, (join, target, line));
            return RowVerdict::Commit(stop + 1);
        }
        if join <= target {
            return RowVerdict::Next;
        }
        let line = format!(
            "  if {} {taken_rel} {} then",
            variable.0,
            s1b_help::pas_string_literal(
                self.ctx.record_text.get(&literal).unwrap()
            )
        );
        if line.len() > crate::s1b::STATEMENT_CAP
            || !self.far_then_body_ok(first_addr, insn_end(jmp), join)
        {
            return RowVerdict::Next;
        }
        for n in pos..stop + 1 {
            self.consumed.insert(n);
        }
        self.found
            .conds
            .insert(first_addr, (join, line, insn_end(jmp)));
        RowVerdict::Commit(stop + 1)
    }

    /// Twin of `attempt_str_assign`.
    pub fn attempt_str_assign(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.outer_string_assignment(pos) {
            return RowVerdict::Commit(stop);
        }
        let assign = std::panic::catch_unwind(|| {
            s1a::str_const_assign(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some((var_off, literal, maxlen, byte_length)) = assign else {
            return RowVerdict::Next;
        };
        if let Some((target, kind, capacity)) =
            s1b_help::record_field_at(&self.ctx, var_off)
        {
            if kind != "string" || capacity != Some(maxlen) {
                return RowVerdict::Skip;
            }
            let stop = self.take_rtl(pos, byte_length);
            let literal_text = match self.ctx.record_text.get(&literal) {
                Some(text) => text.clone(),
                None => return RowVerdict::Abort,
            };
            if stop.is_none() || !self.note_literal(literal) {
                return RowVerdict::Abort;
            }
            let stop = stop.unwrap();
            let line = format!(
                "  {target} := {};",
                s1b_help::pas_string_literal(&literal_text)
            );
            if line.len() > crate::s1b::STATEMENT_CAP {
                return RowVerdict::Abort;
            }
            self.commit_flat(pos, stop, line);
            return RowVerdict::Commit(stop);
        }
        if self.ctx.string_caps.get(&var_off).copied().unwrap_or(0xff)
            != maxlen
        {
            return RowVerdict::Skip;
        }
        let stop = self.take_rtl(pos, byte_length);
        let vname = match self.ctx.variables.get(&var_off) {
            Some(entry) if entry.1 == "string" => entry.0.clone(),
            _ => return RowVerdict::Abort,
        };
        let literal_text = match self.ctx.record_text.get(&literal) {
            Some(text) => text.clone(),
            None => return RowVerdict::Abort,
        };
        if stop.is_none() || !self.note_literal(literal) {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let line = format!(
            "  {}{} := {};",
            self.ctx.prefix,
            vname,
            s1b_help::pas_string_literal(&literal_text)
        );
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_random`.
    pub fn attempt_random(&mut self, pos: i64) -> RowVerdict {
        let hit =
            s1a::random_call(&self.insns, pos, &self.helper_names);
        let Some((var_off, limit, is_var, addend, callee, byte_length)) =
            hit
        else {
            return RowVerdict::Next;
        };
        let mut fname = "Random".to_string();
        match &callee {
            s1a::RandomCallee::Far(seg, off) => {
                match self.ctx.far_funcs.get(&(*seg, *off)) {
                    Some(name) => fname = name.clone(),
                    None => return RowVerdict::Abort,
                }
            }
            s1a::RandomCallee::Helper(name) if name == "random_limit" => {}
            _ => return RowVerdict::Abort,
        }
        let stop = if callee.is_random_limit() {
            self.take_rtl(pos, byte_length)
        } else {
            self.take(pos, byte_length).filter(|&end| !self.main_call_has_interior_label(pos, end))
        };
        let Some(stop) = stop else { return RowVerdict::Next };
        let target;
        if let Some(entry) = self.ctx.variables.get(&var_off) {
            if entry.1 == "word" || entry.1 == "integer" {
                target = format!("{}{}", self.ctx.prefix, entry.0);
            } else {
                target = match s1b_help::byte_target(&self.ctx, var_off) {
                    Some(target) => target,
                    None => return RowVerdict::Abort,
                };
            }
        } else {
            target = match s1b_help::byte_target(&self.ctx, var_off) {
                Some(target) => target,
                None => return RowVerdict::Abort,
            };
        }
        let limit_text;
        if is_var {
            let lentry = self.ctx.variables.get(&limit);
            if lentry.is_none_or(|entry| {
                entry.1 != "word" && entry.1 != "integer"
            }) {
                return RowVerdict::Abort;
            }
            limit_text =
                format!("{}{}", self.ctx.prefix, lentry.unwrap().0);
        } else {
            limit_text = limit.to_string();
        }
        let plus = if addend != 0 {
            format!(" + {addend}")
        } else {
            String::new()
        };
        let line = format!("  {target} := {fname}({limit_text}){plus};");
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_random_divmod`.
    pub fn attempt_random_divmod(&mut self, pos: i64) -> RowVerdict {
        let got = std::panic::catch_unwind(|| {
            s1a::random_divmod(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some((lkind, limit, addend, form, divisor, div_len)) = got
        else {
            return RowVerdict::Next;
        };
        let end = crate::s1b::walk_stop(&self.insns, pos, div_len);
        if end.is_none() {
            return RowVerdict::Next;
        }
        let end = end.unwrap();
        let sink = std::panic::catch_unwind(|| {
            s1a::random_word_sink(&self.insns, end)
        })
        .ok()
        .flatten();
        if sink.is_none_or(|(kind, _, _, _)| kind == "push") {
            return RowVerdict::Next;
        }
        let (kind, value, width, sink_len) = sink.unwrap();
        let base = self.random_limit_text(lkind, limit, addend, 0);
        if base.is_none() {
            return RowVerdict::Next;
        }
        let dtext;
        if divisor.0 == "imm" {
            dtext = divisor.1.to_string();
        } else {
            let entry = self.ctx.variables.get(&divisor.1);
            if entry.is_none_or(|entry| {
                entry.1 != "word" && entry.1 != "integer"
            }) {
                return RowVerdict::Next;
            }
            dtext = s1b_help::var_text(&self.ctx, divisor.1, entry.unwrap());
        }
        let named = self.random_sink_text(kind, value, width);
        if named.is_none() {
            return RowVerdict::Next;
        }
        let line = format!(
            "  {} := {} {form} {dtext};",
            named.unwrap().0,
            base.unwrap()
        );
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let stop = self.take_rtl(pos, div_len + sink_len);
        if stop.is_none() {
            return RowVerdict::Next;
        }
        let stop = stop.unwrap();
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_write_int_plaintable`.
    pub fn attempt_write_int_plaintable(&mut self, pos: i64) -> RowVerdict {
        let hit = std::panic::catch_unwind(|| {
            s1a::write_int_plaintable_call(
                &self.insns,
                pos,
                &self.helper_names,
            )
        })
        .ok()
        .flatten();
        let Some((file_off, part, signed, terminator, width, byte_length)) =
            hit
        else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let file_name = s1b_help::text_file_name(&self.ctx, file_off);
        if stop.is_none() || file_name.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let got = s1b_help::word_table_text(
            &self.ctx,
            part.0,
            part.1,
            part.2,
            part.3,
            part.4,
        );
        if got.is_none() {
            return RowVerdict::Next;
        }
        let (mut text, kind) = got.unwrap();
        if signed && kind == "word" {
            text = format!("Integer({text})");
        } else if signed && kind != "integer" {
            return RowVerdict::Next;
        } else if !signed && kind != "word" {
            return RowVerdict::Next;
        }
        let name = if terminator { "WriteLn" } else { "Write" };
        let line = format!(
            "  {name}({}{text}{});",
            s1a::file_argument(
                &self.standard_files,
                &file_name.unwrap(),
                file_off
            ),
            if width != 0 { format!(":{width}") } else { String::new() }
        );
        if line.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        self.commit_flat(pos, stop, line);
        RowVerdict::Commit(stop)
    }

    // Compare the high words signed,
    // then the low words unsigned when the high words are equal.
    fn interval_prefix(&self, pos: i64) -> Option<(i64, Vec<String>)> {
        let start = pos as usize;
        if !self.insns[start].raw.starts_with(&[0x83, 0x3e]) || start + 10 >= self.insns.len() {
            return None;
        }
        let prefix = &self.insns[start..start + 10];
        let [high, lt, gt, low, le, high2, gt2, lt2, low2, ge] = prefix else { return None };
        if high.raw.len() != 5 || high.raw[4] != 0 || high2.raw != high.raw
            || low.raw.len() != 6 || !low.raw.starts_with(&[0x81, 0x3e])
            || low2.raw.len() != 6 || low2.raw[..4] != low.raw[..4]
            || gt.raw != [0x7f, 8] || lt2.raw != [0x7c, 8] || prefix.iter().any(|i| i.reloc)
        {
            return None;
        }
        let body = lt.branch_target?;
        for (ins, op) in [(lt, 0x7c), (le, 0x76), (gt2, 0x7f), (ge, 0x73)] {
            if ins.raw.len() != 2 || ins.raw[0] != op || ins.branch_target != Some(body) {
                return None;
            }
        }
        let word = |bytes: &[u8]| i64::from(u16::from_le_bytes([bytes[0], bytes[1]]));
        let off = word(&low.raw[2..]);
        let entry = self.ctx.variables.get(&off)?;
        let lower = word(&low.raw[4..]);
        let upper = word(&low2.raw[4..]);
        if off + 2 != word(&high.raw[2..]) || entry.1 != "longint"
            || lower < 128 || lower >= upper || upper > 32767
        {
            return None;
        }
        let name = s1b_help::var_text(&self.ctx, off, entry);
        Some((body, vec![format!("({name} <= {lower})"), format!("({name} >= {upper})")]))
    }

    /// Twin of `attempt_or`.
    pub fn attempt_or(&mut self, pos: i64) -> RowVerdict {
        let interval = self.interval_prefix(pos);
        let start = if interval.is_some() { pos + 10 } else { pos };
        for local in [false, true] {
            if local
                && self.ctx.frame_locals.is_empty()
                && self.ctx.param_temps.is_empty()
            {
                return RowVerdict::Next;
            }
            let chain = std::panic::catch_unwind(|| {
                s1a::or_chain(&self.insns, start, &self.helper_names, local)
            })
            .ok()
            .flatten();
            if chain.is_none() {
                continue;
            }
            let (disjuncts, head, target, byte_length) = chain.unwrap();
            let extra = self.insns[start as usize].addr - self.insns[pos as usize].addr;
            let stop = self.take_rtl(pos, byte_length + extra);
            if let Some((body, _)) = &interval {
                if *body != head || stop.is_none_or(|stop| !self.or_chain_ok(pos, stop, head, target, head)) {
                    return RowVerdict::Next;
                }
            }
            if stop.is_none() {
                return RowVerdict::Abort;
            }
            let stop = stop.unwrap();
            let mut parts = interval.map(|(_, parts)| parts).unwrap_or_default();
            for (var_off, literal) in disjuncts.iter() {
                let variable;
                let name;
                if local {
                    variable = match self.ctx.frame_locals.get(var_off) {
                        Some(entry) => entry.clone(),
                        None => match self.ctx.param_temps.get(var_off) {
                            Some(temp) => {
                                (temp.clone(), "string".to_string())
                            }
                            None => return RowVerdict::Abort,
                        },
                    };
                    name = variable.0.clone();
                } else {
                    variable = match self.ctx.variables.get(var_off) {
                        Some(entry) => entry.clone(),
                        None => return RowVerdict::Abort,
                    };
                    name = format!("{}{}", self.ctx.prefix, variable.0);
                }
                if variable.1 != "string" || !self.note_literal(*literal) {
                    return RowVerdict::Abort;
                }
                parts.push(format!(
                    "({name} = {})",
                    s1b_help::pas_string_literal(
                        self.ctx.record_text.get(literal).unwrap()
                    )
                ));
            }
            let header = s1a::fold_call(
                "  if ",
                &parts,
                " then",
                " or",
                100,
                crate::s1b::STATEMENT_CAP as i64,
            );
            if header.iter().any(|line| {
                line.len() > crate::s1b::STATEMENT_CAP
            }) {
                return RowVerdict::Abort;
            }
            if target != self.ctx.body_end && !self.by_addr.contains_key(&target)
            {
                return RowVerdict::Abort;
            }
            for n in pos..stop {
                self.consumed.insert(n);
            }
            let first_addr = self.insns[pos as usize].addr;
            self.found.ors.insert(first_addr, (head, target, header));
            return RowVerdict::Commit(stop);
        }
        RowVerdict::Next
    }

    /// Signed X * 2 [+ B] vs Y.
    fn double_compare(&self, pos: i64) -> Option<(String, i64, i64, String)> {
        let rows = self.insns.get(pos as usize..)?;
        let (start, stop, addend) = match *rows.first()?.raw.first()? {
            0x8a if rows.len() >= 8 => {
                let ("local", key) = s1a::widen_operand(&rows[0].raw, true, false)? else {
                    return None;
                };
                let name = s1b_help::widen_name(&self.ctx, "local", key, &["byte"])?;
                if rows[1].raw != [0x30, 0xe4] || rows[2].raw != [0x8b, 0xd0]
                    || rows[5].raw != [0x03, 0xc2]
                {
                    return None;
                }
                (3, 8, format!(" + {name}"))
            }
            0xa1 if rows.len() >= 4 => (0, 4, String::new()),
            _ => return None,
        };
        let &[0xa1, xl, xh] = rows[start].raw.as_slice() else { return None };
        let &[0x3b, 0x06, yl, yh] = rows[stop - 2].raw.as_slice() else { return None };
        if rows[start + 1].raw != [0xd1, 0xe0] || rows[..stop].iter().any(|i| i.reloc) {
            return None;
        }
        let jump = &rows[stop - 1];
        let op = match jump.raw.as_slice() {
            [0x7e, _] => ">",
            [0x7d, _] => "<",
            _ => return None,
        };
        let global = |bytes| s1b_help::widen_name(
            &self.ctx, "global", i64::from(u16::from_le_bytes(bytes)), &["integer"],
        );
        let x = global([xl, xh])?;
        let y = global([yl, yh])?;
        let length = insn_end(jump) - rows[0].addr;
        Some((format!("{x} * 2{addend} {op} {y}"), jump.branch_target?, length, jump.mnemonic.clone()))
    }

    // A straight-line then-body can finish with a near goto to a
    // shared exit. Keep private joins available to the if/else rows.
    fn arithmetic_exit_tail(&self, stop: i64, join: i64) -> bool {
        let Some(&end) = self.by_addr.get(&join) else { return false };
        let Some([body @ .., tail]) = self.insns.get(stop as usize..end as usize) else {
            return false;
        };
        let Some(exit) = tail.branch_target else { return false };
        !body.is_empty() && !tail.reloc && matches!(tail.raw.as_slice(), [0xe9, _, _])
            && tail.end() == join && exit - join > 127 && self.by_addr.contains_key(&exit)
            && !self.jumpers.contains_key(&tail.addr)
            && self.jumpers.get(&exit).is_some_and(|sources| sources.len() > 1)
            && body.iter().all(|i| i.branch_target.is_none() || i.id == X86_INS_CALL)
    }

    // INC AX changes only the temporary. Comparing an Integer directly
    // with a Word would widen both operands to LongInt.
    fn incremented_word_compare(&self, pos: i64) -> Option<(String, i64, i64, String)> {
        let rows = self.insns.get(pos as usize..pos as usize + 4)?;
        let [load, inc, cmp, skip] = rows else { return None };
        if inc.raw != [0x40] || !matches!(skip.raw.as_slice(), [0x75, 1..=127])
            || rows.iter().any(|i| i.reloc)
            || rows[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        let left = self.frame_disp(pos, 0x8b, 0)?;
        let right = self.frame_disp(pos + 2, 0x3b, 0)?;
        if (left <= 128) != (load.raw.len() == 3) || (right <= 128) != (cmp.raw.len() == 3) {
            return None;
        }
        let (name, kind) = self.ctx.frame_locals.get(&left)?;
        let lhs = match kind.as_str() {
            "integer" => format!("Word({name})"),
            "word" => name.clone(),
            _ => return None,
        };
        let rhs = s1b_help::widen_name(&self.ctx, "local", right, &["word"])?;
        Some((format!("{lhs} + 1 = {rhs}"), skip.branch_target?,
              skip.end() - load.addr, skip.mnemonic.clone()))
    }

    /// Twin of `attempt_arith_if`.
    pub fn attempt_arith_if(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.scaled_product_exit(pos) {
            return RowVerdict::Commit(stop);
        }
        if let Some(lines) = self.tripled_sum_clamp(pos) {
            let stop = pos + 12;
            let first = self.insns[pos as usize].addr;
            let end = self.insns[stop as usize - 1].end();
            self.consumed.extend(pos..stop);
            self.found.flats.insert(first, (end, lines));
            return RowVerdict::Commit(stop);
        }
        if let Some((text, target, length, mnemonic)) = self.double_compare(pos)
            .or_else(|| self.incremented_word_compare(pos))
        {
            let header = ("arith".into(), 0, 0, false, 2, mnemonic, target, length);
            return match self.commit_cond(Some(header), pos, Some(&text)) {
                Some(stop) => RowVerdict::Commit(stop),
                None => RowVerdict::Next,
            };
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let got = std::panic::catch_unwind(|| {
            s1a::arith_test(&self.insns, pos)
        })
        .ok()
        .flatten();
        let Some(got) = got else {
            return RowVerdict::Next;
        };
        let target = got.5;
        let stop = self.take(pos, got.6);
        let cond = match stop {
            Some(_) => s1a::arith_cond_text(
                (
                    got.0.clone(),
                    got.1,
                    got.2,
                    got.3,
                    got.4.clone(),
                    got.5,
                    got.6,
                ),
                &self.variables_hm,
                &self.ctx.prefix,
                false,
            ),
            None => None,
        };
        let header_stop =
            stop.map(|stop| insn_end(&self.insns[(stop - 1) as usize]));
        let mut ok = stop.is_some() && cond.is_some();
        if ok {
            let stop = stop.unwrap();
            // TPC uses DEC for subtraction by one or two.
            let past_ok = got.0 == "sub" && (3..=32767).contains(&got.2)
                && self.arithmetic_exit_tail(stop, target);
            let scoped = s1a::check_then_body(
                &self.insns,
                pos,
                stop - pos,
                target,
                self.ctx.body_end,
                &self.by_addr,
                &self.label_addrs,
                &self.jumpers,
                false,
                past_ok,
            );
            ok = scoped.is_some();
        }
        let mut statement = String::new();
        if ok {
            statement = format!("  if {} then", cond.unwrap());
            if statement.len() > crate::s1b::STATEMENT_CAP {
                ok = false;
            }
        }
        if ok {
            let crossed = self.cond_crossed(first_addr, target);
            ok = !crossed;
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
            return RowVerdict::Commit(stop);
        }
        RowVerdict::Next
    }

    /// Twin of `attempt_word_mod`.
    pub fn attempt_word_mod(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.outer_byte_arithmetic(pos) {
            return RowVerdict::Commit(stop);
        }
        if let Some(stop) = self.frame_offset_sum(pos) {
            return RowVerdict::Commit(stop);
        }
        if let Some(stop) = self.field_remainder(pos) {
            return RowVerdict::Commit(stop);
        }
        let Some((dst, src, divisor, byte_length)) =
            s1a::word_mod_assign(&self.insns, pos)
        else {
            return RowVerdict::Next;
        };
        let stop = self.take(pos, byte_length);
        if stop.is_none() {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let entry = self.ctx.variables.get(&dst);
        let sentry = self.ctx.variables.get(&src);
        if entry.is_none_or(|entry| entry.1 != "integer")
            || sentry.is_none_or(|entry| entry.1 != "integer")
        {
            return RowVerdict::Skip;
        }
        let dst_text =
            s1b_help::var_text(&self.ctx, dst, entry.unwrap());
        let src_text =
            s1b_help::var_text(&self.ctx, src, sentry.unwrap());
        self.commit_flat(
            pos,
            stop,
            format!("  {dst_text} := {src_text} mod {divisor};"),
        );
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_eof_goto`: `if Eof(F) then goto L;`.
    pub fn attempt_eof_goto(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let Some((depth, cursor)) = self.frame_file_arm(pos) else {
            return RowVerdict::Next;
        };
        if cursor + 5 > self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let eof_call = cursor;
        let check = cursor + 1;
        let test = &self.insns[cursor as usize + 2];
        let skip = &self.insns[cursor as usize + 3];
        let jump = &self.insns[cursor as usize + 4];
        if !self.helper_named(eof_call, "eof")
            || !self.helper_named(check, "io_check")
        {
            return RowVerdict::Next;
        }
        if test.reloc || test.raw != [0x08, 0xc0] {
            return RowVerdict::Next;
        }
        if skip.reloc
            || skip.raw.len() != 2
            || (skip.id != X86_INS_JE || has_pfx(&skip.raw, &[0xF2]))
            || skip.branch_target.is_none()
        {
            return RowVerdict::Next;
        }
        if jump.reloc
            || (jump.id != X86_INS_JMP || has_pfx(&jump.raw, &[0xF2]))
            || jump.branch_target.is_none()
        {
            return RowVerdict::Next;
        }
        let jump_end = insn_end(jump);
        if skip.branch_target != Some(jump_end) {
            return RowVerdict::Next;
        }
        let target = jump.branch_target.unwrap();
        if target != self.ctx.body_end && !self.by_addr.contains_key(&target)
        {
            return RowVerdict::Next;
        }
        let entry = self.ctx.frame_locals.get(&depth);
        if entry.is_none_or(|entry| entry.1 != "text") {
            return RowVerdict::Next;
        }
        let disp = target - jump_end;
        if jump.raw.len() == 3 && disp.abs() <= 127 {
            return RowVerdict::Next;
        }
        if jump.raw.len() == 2 && disp.abs() > 127 {
            return RowVerdict::Next;
        }
        let file = entry.unwrap().0.clone();
        // A distant `while not Eof(F)` exit uses JE over the near
        // jump. The last instruction before cleanup must jump to Eof.
        if disp > 127 && jump.raw.first() == Some(&0xe9)
            && !self.jumpers.contains_key(&(target - 3))
        {
            let text = format!("not Eof({file})");
            if let Some(stop) = self.commit_while_body(pos, &text, target, jump_end - first_addr) {
                return RowVerdict::Commit(stop);
            }
        }
        let tail = if target == self.ctx.body_end {
            "Exit;".to_string()
        } else {
            format!("goto L{target:04X};")
        };
        let statement = format!("  if Eof({file}) then {tail}");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let stop = cursor + 5;
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found.gotos.insert(first_addr, (target, statement, jump_end));
        self.found.eof_targets.insert(target);
        RowVerdict::Commit(stop)
    }

    // TPC expands each failed half of Integer = LongInt into a near
    // back edge. The first JE skips only the high-half back edge.
    fn repeat_local_long_eq(&mut self, pos: i64) -> Option<i64> {
        let tail = self.insns.get(pos as usize..pos as usize + 8)?;
        let [load, cwd, high, skip, back, low, exit, last] = tail else { return None };
        let ("local", depth) = s1a::widen_operand(&load.raw, true, true)? else {
            return None;
        };
        let top = back.branch_target?;
        let end = last.end();
        if depth < 2 || (depth <= 128) != (load.raw.len() == 3)
            || cwd.raw != [0x99] || skip.raw != [0x74, 3] || exit.raw != [0x74, 3]
            || skip.branch_target != Some(low.addr) || exit.branch_target != Some(end)
            || !back.raw.starts_with(&[0xe9]) || !last.raw.starts_with(&[0xe9])
            || last.branch_target != Some(top) || top >= load.addr
            || top - skip.end() >= -128 || tail.iter().any(|i| i.reloc)
        {
            return None;
        }
        let [0x3b, 0x16, h0, h1] = high.raw.as_slice() else { return None };
        let [0x3b, 0x06, l0, l1] = low.raw.as_slice() else { return None };
        let off = i64::from(u16::from_le_bytes([*l0, *l1]));
        if i64::from(u16::from_le_bytes([*h0, *h1])) != off + 2 {
            return None;
        }
        let lhs = s1b_help::widen_name(&self.ctx, "local", depth, &["integer"])?;
        let rhs = s1b_help::widen_name(&self.ctx, "global", off, &["longint"])?;
        let line = format!("  until {lhs} = {rhs};");
        let stop = self.take(pos, end - load.addr)?;
        if line.len() > crate::s1b::STATEMENT_CAP || !self.loop_ok(top, pos, end)
            || tail[1..].iter().any(|i| {
                self.jumpers.get(&i.addr).is_some_and(|sources| {
                    sources.iter().any(|&src| i.addr != low.addr || src != skip.addr)
                })
            })
        {
            return None;
        }
        self.consumed.extend(pos..stop);
        self.found.repeats.insert(load.addr, (top, end, line));
        Some(stop)
    }

    // A call can still be in BASM while the preceding Pascal statement
    // fixes its start. TPC pushes constant arguments before reserving
    // the stack address of a temporary string. Leave the call intact.
    fn repeat_call_head(&self, top: i64) -> Option<()> {
        let start = *self.by_addr.get(&top)?;
        let mut at = start;
        while s1b_help::push_immediate(self.insns.get(at as usize)?).is_some() {
            at += 1;
        }
        if at == start || !self.found.flats.values().any(|(end, _)| *end == top) {
            return None;
        }
        let (depth, _) = crate::m1::lea_str_arm(&self.insns, at)?;
        if depth < 256 || (start..at + 3).any(|p| self.consumed.contains(&p)) {
            return None;
        }
        self.far_span(start, at + 3)
    }

    // A local byte test exits over the near back edge. A counter loop
    // may start with a conditional that exits the procedure.
    fn repeat_local_byte_flag(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || self.ctx.main_body { return None; }
        let [cmp, skip, back, ..] = self.insns.get(pos as usize..)? else { return None };
        let &[0x80, 0x7e, disp @ 128..=255, value] = cmp.raw.as_slice() else { return None };
        let top = back.branch_target?;
        let end = back.end();
        let op = match skip.raw.as_slice() {
            [0x75, 3] if value == 0 && !self.ctx.compose
                && (self.found.flats.contains_key(&top) || self.repeat_call_head(top).is_some()) => "<>",
            [0x74, 3] if self.found.conds.get(&top).is_some_and(|(join, _, _)| *join <= cmp.addr) => "=",
            _ => return None,
        };
        if skip.branch_target != Some(end)
            || !matches!(back.raw.as_slice(), [0xe9, _, _]) || top - skip.end() >= -128
            || !self.loop_ok(top, pos, end)
        {
            return None;
        }
        self.far_span(pos, pos + 3)?;
        let stop = self.take(pos, end - cmp.addr)?;
        let flag = self.scalar_local_text(i64::from(disp as i8), &["byte"])?;
        let line = format!("  until {flag} {op} {value};");
        if line.len() > crate::s1b::STATEMENT_CAP { return None; }
        self.consumed.extend(pos..stop);
        self.found.repeats.insert(cmp.addr, (top, end, line));
        Some(stop)
    }

    /// Twin of `attempt_repeat_near`: near repeat terminator.
    pub fn attempt_repeat_near(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.repeat_local_long_eq(pos).or_else(|| self.repeat_local_byte_flag(pos)) {
            return RowVerdict::Commit(stop);
        }
        // The main-body renderer leaves near numeric loop tails in BASM.
        if self.ctx.main_body {
            return RowVerdict::Next;
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let got = s1a::repeat_cond_near_end(&self.insns, pos);
        let Some((tests, top, byte_length, xfer_term)) = got else {
            return RowVerdict::Next;
        };
        let stop = self.take(pos, byte_length);
        let mut conds = Vec::new();
        if stop.is_some() {
            for (num, (form, a, b, is_imm, width, jcc, _, _)) in
                tests.iter().enumerate()
            {
                let owned = (
                    form.to_string(),
                    *a,
                    *b,
                    *is_imm,
                    *width,
                    (*jcc).clone(),
                    top,
                    0,
                );
                let text = if num < tests.len() - 1 || !xfer_term {
                    s1a::if_cond_text(
                        owned,
                        &self.variables_hm,
                        &self.ctx.prefix,
                    )
                } else {
                    s1a::or_rung_text(
                        owned,
                        &self.variables_hm,
                        &self.ctx.prefix,
                    )
                };
                if text.is_none() {
                    break;
                }
                conds.push(text.unwrap());
            }
        }
        let mut ok = stop.is_some() && conds.len() == tests.len();
        let mut statement = String::new();
        if ok {
            if conds.len() == 1 {
                statement = format!("  until {};", conds[0]);
            } else {
                let header = s1a::fold_call(
                    "  until ",
                    &conds
                        .iter()
                        .map(|text| format!("({text})"))
                        .collect::<Vec<_>>(),
                    ";",
                    " and",
                    100,
                    crate::s1b::STATEMENT_CAP as i64,
                );
                if header.iter().any(|line| {
                    line.len() > crate::s1b::STATEMENT_CAP
                }) {
                    ok = false;
                } else {
                    statement = header.join("\n");
                }
            }
        }
        if ok {
            let stop = stop.unwrap();
            let end = insn_end(&self.insns[(stop - 1) as usize]);
            if self.loop_ok(top, pos, end) {
                for n in pos..stop {
                    self.consumed.insert(n);
                }
                self.found.repeats.insert(first_addr, (top, end, statement));
                return RowVerdict::Commit(stop);
            }
        }
        RowVerdict::Next
    }

    /// CL preserves the sum across repeated indexing.
    fn byte_field_update(&self, pos: i64, end: i64, counter: crate::m1::Counter4,
                         factor: i64, kind: &str) -> Option<(String, i64)> {
        let n = (end - pos) as usize;
        if counter.1 != "local" || counter.3 != 0
            || !matches!((kind, n), ("word", 3) | ("byte", 5))
        {
            return None;
        }
        let rows = self.insns.get(pos as usize..end as usize + n + 5)?;
        let [0x8a, 0x85, lo, hi] = rows[n].raw.as_slice() else { return None };
        if rows[n + 1].raw != [0x30, 0xe4] || rows[n + 3].raw != [0x8a, 0xc8]
            || rows[..n].iter().zip(&rows[n + 4..]).any(|(a, b)| a.raw != b.raw)
            || rows.last()?.raw != [0x88, 0x8d, *lo, *hi]
            || rows.iter().any(|i| i.reloc)
            || rows[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        let rhs = if rows[n + 2].raw == [0x40] {
            "1"
        } else {
            let depth = self.frame_disp(end + 2, 0x03, 0)?;
            let local = self.ctx.frame_locals.get(&depth)?;
            if local.1 != "word" { return None; }
            local.0.as_str()
        };
        let index = &self.ctx.frame_locals.get(&counter.2)?.0;
        let disp = i64::from(u16::from_le_bytes([*lo, *hi]));
        let dest = s1b_help::record_field_ref(&self.ctx, index, factor, disp, 1)?;
        let line = format!("  {dest} := {dest} + {rhs};");
        if !dest.contains(&format!("[{index}].")) || line.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        let length = rows.iter().map(|i| i.raw.len() as i64).sum();
        Some((line, self.take(pos, length)?))
    }

    /// Twin of `attempt_ifield_byte_const`: `T[i].B := K`.
    pub fn attempt_ifield_byte_const(&mut self, pos: i64) -> RowVerdict {
        let total = self.insns.len() as i64;
        let got = std::panic::catch_unwind(|| {
            crate::m1::ifield_scaled(&self.insns, pos, total)
        })
        .ok()
        .flatten();
        let Some((inner, factor, end)) = got else {
            return RowVerdict::Next;
        };
        let crate::m1::ScaledInner::Counter(counter) = inner else {
            return RowVerdict::Next;
        };
        if counter.0 != "counter" {
            return RowVerdict::Next;
        }
        if end >= total {
            return RowVerdict::Next;
        }
        let load = s1a::index_counter_load(crate::span::at(&self.insns, pos));
        let widened = load.is_some_and(|load| load.2 == 1);
        let kind = s1b_help::counter_kind(
            &self.ctx,
            counter.0,
            counter.1,
            counter.2,
        );
        let kind = match kind {
            Some(kind)
                if kind == "byte"
                    || kind == "word"
                    || kind == "integer" =>
            {
                kind
            }
            _ => return RowVerdict::Next,
        };
        if (kind == "byte") != widened {
            return RowVerdict::Next;
        }
        let store = &self.insns[end as usize];
        if store.raw.starts_with(&[0x8a, 0x85]) {
            if let Some((line, stop)) = self.byte_field_update(pos, end, counter, factor, &kind) {
                self.commit_flat(pos, stop, line);
                return RowVerdict::Commit(stop);
            }
            return RowVerdict::Next;
        }
        if store.reloc
            || store.id != X86_INS_MOV
            || store.raw.len() != 5
            || store.raw[0] != 0xc6
            || store.raw[1] != 0x85
        {
            return RowVerdict::Next;
        }
        let base = i64::from(store.raw[2]) | (i64::from(store.raw[3]) << 8);
        let text = s1b_help::ifield_counter_text(
            &self.ctx,
            &s1b_help::IfieldCounter::Flat(
                counter.0.to_string(),
                counter.1.to_string(),
                counter.2,
                counter.3,
            ),
        );
        let Some(text) = text else {
            return RowVerdict::Next;
        };
        let mut reference =
            s1b_help::record_field_ref(&self.ctx, &text, factor, base, 1);
        let mut value = store.raw[4].to_string();
        if reference.is_none() && store.raw[4] == 0 {
            reference = s1b_help::record_string_ref(
                &self.ctx, &text, factor, base, None, false,
            );
            value = "''".into();
        }
        let Some(reference) = reference else {
            return RowVerdict::Next;
        };
        let byte_length: i64 = self.insns[pos as usize..=end as usize]
            .iter()
            .map(|i| i.raw.len() as i64)
            .sum();
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        let statement = format!("  {reference} := {value};");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        self.commit_flat(pos, stop, statement);
        RowVerdict::Commit(stop)
    }

    // A taken string comparison enters the then-body directly; the
    // indexed comparison skips it. Only fuse when the two landings agree.
    fn string_or_word_field(&self, stop: i64, body: i64) -> Option<(String, i64, i64)> {
        let first = self.insns.get((stop - 1) as usize)?;
        if first.reloc || first.raw.len() != 2 || stop >= self.insns.len() as i64 {
            return None;
        }
        let (field, kind, value, cmp) = self.ifield_cmp_head(stop, 2)?;
        let skip = self.insns.get((cmp + 1) as usize)?;
        if skip.end() != body || skip.reloc || skip.raw.len() != 2 {
            return None;
        }
        let (rel, signed) = s1b_help::jcc_skip(skip.id, &skip.raw)?;
        if (kind == "integer" && signed == Some("u"))
            || (kind == "word" && (signed == Some("s") || value < 0))
        {
            return None;
        }
        Some((format!("({field} {rel} {value})"), skip.branch_target?, cmp + 2))
    }

    /// Twin of `attempt_str_eq_local`: frame-local string if.
    pub fn attempt_str_eq_local(&mut self, pos: i64) -> RowVerdict {
        if self.ctx.frame_locals.is_empty() && self.ctx.param_temps.is_empty()
        {
            return RowVerdict::Next;
        }
        let first = crate::span::at(&self.insns, pos);
        let first_addr = first.addr;
        // Empty literals test the length byte.
        if let [0x80, 0xbe, lo, hi, 0] = first.raw.as_slice() {
            let depth = -i64::from(i16::from_le_bytes([*lo, *hi]));
            if first.reloc || depth <= 128 || pos + 1 >= self.insns.len() as i64 {
                return RowVerdict::Next;
            }
            let Some((_, name)) = self.frame_string(depth) else {
                return RowVerdict::Next;
            };
            let jump = crate::span::at(&self.insns, pos + 1);
            let Some(target) = jump.branch_target else {
                return RowVerdict::Next;
            };
            let rel = match jump.raw.as_slice() {
                [0x74, _] if !jump.reloc => "<>",
                [0x75, _] if !jump.reloc => "=",
                _ => return RowVerdict::Next,
            };
            let got = ("length".to_string(), depth, 0, true, 1, jump.mnemonic.clone(), target, 7);
            let cond = format!("{name} {rel} ''");
            // TPC skips a short goto on nonempty input. An earlier
            // branch to the same destination distinguishes the shared
            // exit from a private then/else boundary.
            if let Some(tail) = self.insns.get(pos as usize + 2).filter(|tail| {
                jump.raw == [0x75, 2] && !tail.reloc && tail.end() == target
                    && matches!(tail.raw.as_slice(), [0xeb, 1..=127])
                    && !self.label_addrs.contains(&jump.addr)
                    && !self.label_addrs.contains(&tail.addr)
            }) {
                let Some(dest) = tail.branch_target else { return RowVerdict::Next };
                let line = format!("  if {cond} then goto L{dest:04X};");
                if self.by_addr.contains_key(&dest)
                    && self.jumpers.get(&dest).is_some_and(|from| from.iter().any(|&a| a < first_addr))
                    && self.take(pos, target - first_addr) == Some(pos + 3)
                    && line.len() <= crate::s1b::STATEMENT_CAP
                {
                    self.found.gotos.insert(first_addr, (dest, line, target));
                    self.consumed.extend(pos..pos + 3);
                    return RowVerdict::Commit(pos + 3);
                }
            }
            return match self.commit_cond(Some(got), pos, Some(&cond)) {
                Some(stop) => RowVerdict::Commit(stop),
                None => RowVerdict::Next,
            };
        }
        let cond = std::panic::catch_unwind(|| {
            s1a::str_eq_cmp(&self.insns, pos, &self.helper_names, true, None)
        })
        .ok()
        .flatten();
        let Some((depth, literal, target, byte_length, text)) = cond else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let variable = match self.ctx.frame_locals.get(&depth) {
            Some(entry) if entry.1 != "string" => {
                return RowVerdict::Abort;
            }
            Some(entry) => Some(entry.clone()),
            None => match self.ctx.param_temps.get(&depth) {
                Some(temp) => {
                    Some((temp.clone(), "string".to_string()))
                }
                None => return RowVerdict::Abort,
            },
        };
        if stop.is_none() || !self.note_literal(literal) {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let header_stop = insn_end(&self.insns[(stop - 1) as usize]);
        if target <= header_stop {
            return RowVerdict::Next;
        }
        if target != self.ctx.body_end && !self.by_addr.contains_key(&target)
        {
            return RowVerdict::Abort;
        }
        let name = variable.unwrap().0;
        let value = s1b_help::pas_string_literal(self.ctx.record_text.get(&literal).unwrap());
        if let Some((right, join, end)) = self.string_or_word_field(stop, target) {
            let taken = if text == "=" { "<>" } else { "=" };
            let parts = vec![format!("({name} {taken} {value})"), right];
            let span = self.take(pos, target - first_addr);
            if span == Some(end) {
                if let RowVerdict::Commit(next) = self.finish_num_or(pos, span, parts, target, join) {
                    return RowVerdict::Commit(next);
                }
            }
        }
        let statement = format!("  if {name} {text} {value} then");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found.conds.insert(first_addr, (target, statement, header_stop));
        RowVerdict::Commit(stop)
    }

    /// Short Exit to the Word result reload.
    fn byte_param_exit(&mut self, pos: i64) -> RowVerdict {
        if self.ctx.funct.as_deref() != Some("Word") || pos + 4 >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let Some(depth) = self.frame_disp(pos, 0x8a, 0) else {
            return RowVerdict::Next;
        };
        let load = &self.insns[pos as usize];
        let cmp = &self.insns[pos as usize + 1];
        let skip = &self.insns[pos as usize + 2];
        let transfer = &self.insns[pos as usize + 3];
        let end = insn_end(transfer);
        if (depth <= 128) != (load.raw.len() == 3)
            || cmp.reloc
            || !matches!(cmp.raw.as_slice(), [0x3a, 0x46, 1..=127])
            || skip.reloc
            || skip.raw != [0x75, 2]
            || transfer.reloc
            || !matches!(transfer.raw.as_slice(), [0xeb, _])
            || transfer.branch_target != Some(self.ctx.body_end)
            || end >= self.ctx.body_end
        {
            return RowVerdict::Next;
        }
        let Some((local, kind)) = self.ctx.frame_locals.get(&depth) else {
            return RowVerdict::Next;
        };
        let Some((param, slot)) = s1b_help::value_param(&self.ctx, cmp.raw[2] as i64) else {
            return RowVerdict::Next;
        };
        if kind != "byte" || slot.typename != "Byte" || slot.size != 2
            || self.take(pos, end - load.addr) != Some(pos + 4)
            || [cmp, skip, transfer].iter().any(|i| self.jumpers.contains_key(&i.addr))
        {
            return RowVerdict::Next;
        }
        let text = format!("  if {local} = {param} then Exit;");
        if text.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        self.consumed.extend(pos..pos + 4);
        self.found.gotos.insert(load.addr, (self.ctx.body_end, text, end));
        RowVerdict::Commit(pos + 4)
    }

    // LES loads a var Byte address. JE skips the transfer on zero,
    // while JNE skips it on nonzero. A string length uses the same
    // memory operand, so require a recovered Byte slot.
    fn var_byte_goto_cond(&self, pos: i64) -> Option<String> {
        let start = usize::try_from(pos).ok()?;
        let [load, cmp, skip, transfer] = self.insns.get(start..start + 4)? else {
            return None;
        };
        let [0xc4, 0x7e, disp @ 1..=127] = load.raw.as_slice() else {
            return None;
        };
        if load.reloc || cmp.reloc || skip.reloc || cmp.raw != [0x26, 0x80, 0x3d, 0]
            || !matches!(transfer.raw.as_slice(), [0xeb, _])
            || insn_end(load) != cmp.addr || insn_end(cmp) != skip.addr
            || insn_end(skip) != transfer.addr
        {
            return None;
        }
        let op = match skip.raw.as_slice() {
            [0x74, 2] => "<>",
            [0x75, 2] => "=",
            _ => return None,
        };
        let index = self.ctx.slots.iter().position(|slot| {
            slot.offset == i64::from(*disp) && slot.is_var && slot.size == 4
                && slot.typename == "Byte" && !slot.is_link && !slot.is_result
        })?;
        Some(format!("{} {op} 0", s1b_help::param_slot_name(index as i64)))
    }

    /// Twin of `attempt_param_goto`: param `if` goto.
    pub fn attempt_param_goto(&mut self, pos: i64) -> RowVerdict {
        if self.ctx.slots.is_empty()
            || pos + 2 >= self.insns.len() as i64
        {
            return RowVerdict::Next;
        }
        let first = crate::span::at(&self.insns, pos);
        if first.raw.first() == Some(&0x8a) {
            return self.byte_param_exit(pos);
        }
        let (cmp_pos, cond) = if first.id == X86_INS_LES {
            (pos + 1, self.var_byte_goto_cond(pos))
        } else if first.id == X86_INS_CMP {
            (pos, self.param_cond_text(pos, pos + 1))
        } else {
            return RowVerdict::Next;
        };
        let Some(cond) = cond else {
            return RowVerdict::Next;
        };
        let jump = crate::span::at(&self.insns, cmp_pos + 1);
        let jmp = crate::span::at(&self.insns, cmp_pos + 2);
        if jump.raw.len() != 2
            || (jmp.id != X86_INS_JMP || has_pfx(&jmp.raw, &[0xF2]))
            || jmp.reloc
            || jmp.branch_target.is_none()
        {
            return RowVerdict::Next;
        }
        let jmp_end = insn_end(jmp);
        if jump.branch_target != Some(jmp_end) {
            return RowVerdict::Next;
        }
        let gtarget = jmp.branch_target.unwrap();
        let first_addr = first.addr;
        let tail = if gtarget == self.ctx.body_end {
            "Exit;".to_string()
        } else {
            if gtarget <= first_addr || !self.by_addr.contains_key(&gtarget)
            {
                return RowVerdict::Next;
            }
            format!("goto L{gtarget:04X};")
        };
        let disp = gtarget - jmp_end;
        match jmp.raw.first() {
            Some(0xeb) => {
                if disp.abs() > 127 {
                    return RowVerdict::Next;
                }
            }
            Some(0xe9) => {
                if disp.abs() <= 127 {
                    return RowVerdict::Next;
                }
            }
            _ => return RowVerdict::Next,
        }
        let length = self.insns[pos as usize..=cmp_pos as usize + 2]
            .iter().map(|ins| ins.raw.len() as i64).sum();
        let total = self.take(pos, length);
        let Some(total) = total else {
            return RowVerdict::Next;
        };
        if (pos + 1..total)
            .any(|k| self.jumpers.contains_key(&self.insns[k as usize].addr))
        {
            return RowVerdict::Next;
        }
        let statement = format!("  if {cond} then {tail}");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        for n in pos..total {
            self.consumed.insert(n);
        }
        self.found.gotos.insert(first_addr, (gtarget, statement, jmp_end));
        RowVerdict::Commit(total)
    }

    /// Twin of `attempt_str_far_assign`: far string param assign.
    pub fn attempt_str_far_assign(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let src = std::panic::catch_unwind(|| {
            crate::m1::str_chain_arm(&self.insns, pos)
        })
        .ok()
        .flatten();
        if src.is_none_or(|(kind, _, _)| kind != "lit") {
            return RowVerdict::Next;
        }
        let mut stop = pos + 3;
        if stop + 5 > self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let les = crate::span::at(&self.insns, stop);
        let push_es = crate::span::at(&self.insns, stop + 1);
        let push_di = crate::span::at(&self.insns, stop + 2);
        let mov_ax = crate::span::at(&self.insns, stop + 3);
        let push_ax = crate::span::at(&self.insns, stop + 4);
        if les.reloc
            || les.raw.len() != 3
            || les.raw[0] != 0xc4
            || les.raw[1] != 0x7e
            || push_es.raw != [0x06]
            || push_es.reloc
            || push_di.raw != [0x57]
            || push_di.reloc
            || mov_ax.raw.first() != Some(&0xb8)
            || mov_ax.raw.len() != 3
            || mov_ax.reloc
            || push_ax.raw != [0x50]
            || push_ax.reloc
        {
            return RowVerdict::Next;
        }
        stop += 5;
        if stop >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let call = crate::span::at(&self.insns, stop);
        if call.id != X86_INS_LCALL || call.far_call.is_none() {
            return RowVerdict::Next;
        }
        if !self.is_helper(call, "str_insert") {
            return RowVerdict::Next;
        }
        let maxlen =
            u16::from_le_bytes([mov_ax.raw[1], mov_ax.raw[2]]) as i64;
        if maxlen != 0xff {
            return RowVerdict::Next;
        }
        let depth = i64::from(les.raw[2] as i8);
        let slot = self.ctx.slots.iter().find(|s| {
            s.offset == depth && s.is_var
        });
        let name = s1b_help::far_param_name(&self.ctx, depth);
        if slot.is_none_or(|slot| slot.typename != "string")
            || name.is_none()
        {
            return RowVerdict::Next;
        }
        let literal = match self.ctx.record_text.get(&src.unwrap().1) {
            Some(text) => text.clone(),
            None => return RowVerdict::Next,
        };
        if !self.note_literal(src.unwrap().1) {
            return RowVerdict::Next;
        }
        let statement = format!(
            "  {} := {};",
            name.unwrap(),
            s1b_help::pas_string_literal(&literal)
        );
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        for n in pos..stop + 1 {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[stop as usize]);
        self.found.flats.insert(first_addr, (end, vec![statement]));
        RowVerdict::Commit(stop + 1)
    }

    // TPC reloads AX from a record field before adjusting the byte-table
    // index. See the two STORE cases in tests/native_field_byte_store.rs.
    fn adjusted_field_index(&self, pos: usize) -> Option<String> {
        let rows = self.insns.get(pos..pos + 9)?;
        let &[0x05, lo, hi] = rows[6].raw.as_slice() else { return None };
        let adjust = i16::from_le_bytes([lo, hi]);
        // Smaller positive offsets use INC AX instead of ADD AX,imm16.
        if adjust < 3 || rows[7].raw != [0x8b, 0xf8]
            || rows[6].reloc || rows[7].reloc
            || rows[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
            || rows.windows(2).any(|p| insn_end(&p[0]) != p[1].addr)
        {
            return None;
        }
        let field = self.local_dx_field(pos, [0x8b, 0x85])?;
        let disp = i64::from(u16::from_le_bytes([rows[5].raw[2], rows[5].raw[3]]));
        if field.contains(" - 1") || s1b_help::ifield_kind(&self.ctx, 4, disp, 2)? != "integer" {
            return None;
        }
        Some(format!("{field} + {adjust}"))
    }

    // TPC emits both ADD AX instructions for T[I + A + B]. Combining
    // the constants would shorten the index setup by three bytes.
    fn twice_adjusted_byte_index(&self, pos: i64) -> Option<String> {
        let rows = self.insns.get(pos as usize..pos as usize + 5)?;
        if rows[1].raw != [0x30, 0xe4] || rows[4].raw != [0x8b, 0xf8]
            || rows.iter().any(|i| i.reloc)
            || rows[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        let ("local", depth, 1) = s1a::index_counter_load(&rows[0])? else { return None };
        let name = s1b_help::widen_name(&self.ctx, "local", depth, &["byte"])?;
        let addend = |raw: &[u8]| {
            let &[0x05, lo, hi] = raw else { return None };
            let value = i16::from_le_bytes([lo, hi]);
            (value >= 3).then_some(value)
        };
        let a = addend(&rows[2].raw)?;
        let b = addend(&rows[3].raw)?;
        Some(format!("{name} + {a} + {b}"))
    }

    // A one-based fill supplies the bounds of a byte view over adjacent
    // frame cells. Index 1 is at the deepest (lowest-addressed) cell.
    fn frame_byte_fill(&mut self, pos: i64) -> Option<i64> {
        let start = usize::try_from(pos).ok()?.checked_sub(3)?;
        let v = self.insns.get(start..start + 9)?;
        let &[0x8a, 0x46, disp @ 128..=255] = v[3].raw.as_slice() else { return None };
        let &[0xc6, 0x83, lo, hi, value] = v[6].raw.as_slice() else { return None };
        let &[0x80, 0x7e, counter, bound] = v[7].raw.as_slice() else { return None };
        if counter != disp || bound < 2 || v[0].raw != [0xc6, 0x46, disp, 1]
            || v[1].raw != [0xeb, 3] || v[2].raw != [0xfe, 0x46, disp]
            || v[4].raw != [0x30, 0xe4] || v[5].raw != [0x8b, 0xf8]
            || v[8].raw.first() != Some(&0x75) || v[8].branch_target != Some(v[2].addr)
            || v.iter().any(|i| i.reloc) || v[4..7].iter().any(|i| self.jumpers.contains_key(&i.addr))
            || self.take(pos, v[6].end() - v[3].addr)? != pos + 4
        {
            return None;
        }
        let depth = -i64::from(i16::from_le_bytes([lo, hi])) - 1;
        let index = 256 - i64::from(disp);
        let (counter, kind) = self.ctx.frame_locals.get(&index)?;
        let cells = depth + 1 - i64::from(bound)..=depth;
        if depth < 128 || depth > self.ctx.sub_sp || kind != "byte" || cells.contains(&index)
            || !cells.into_iter().all(|d| self.ctx.frame_locals.get(&d).is_some_and(|c| c.1 == "byte"))
        {
            return None;
        }
        let anchor = &self.ctx.frame_locals.get(&depth)?.0;
        let name = format!("Arr{anchor}");
        let view = format!("array[1..{bound}] of Byte absolute {anchor}");
        let line = format!("  {name}[{counter}] := {value};");
        if line.len() > crate::s1b::STATEMENT_CAP
            || self.ctx.index_views.get(&name).is_some_and(|prev| prev != &view)
        {
            return None;
        }
        self.ctx.index_views.insert(name, view);
        self.commit_flat(pos, pos + 4, line);
        Some(pos + 4)
    }

    // TPC saves the Boolean in DL while it recomputes the Byte index.
    fn frame_byte_result(&mut self, pos: i64) -> Option<i64> {
        let v = self.insns.get(pos as usize..)?.get(..14)?;
        let &[0x88, 0x93, lo, hi] = v[13].raw.as_slice() else { return None };
        let depth = -i64::from(i16::from_le_bytes([lo, hi])) - 1;
        let name = format!("Arr{}", self.ctx.frame_locals.get(&depth)?.0);
        let (folded, stride, ("local", index), 6) = crate::m1::frame_array_arm(v, 0)? else { return None };
        let target = v[8].branch_target?;
        if !self.ctx.index_views.contains_key(&name) || !self.span_set.contains(&target)
            || v[2].raw.first() != Some(&0xba)
            || v[6].raw != [0x16] || v[7].raw != [0x57] || v[8].raw.first() != Some(&0xe8)
            || v[9].raw != [0x8a, 0xd0] || v[10].raw != v[0].raw
            || v[11].raw != [0x30, 0xe4] || v[12].raw != [0x8b, 0xf8]
            || v.iter().any(|i| i.reloc) || v[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
            || self.take(pos, v[13].end() - v[0].addr)? != pos + 14
            || self.ctx.results.get(&target)? != "Boolean"
            || !crate::pre_entry_text::single_string_input(self.ctx.params.get(&target)?)
            || self.ctx.frame_locals.get(&index)?.1 != "byte"
        {
            return None;
        }
        let counter = &self.ctx.frame_locals[&index].0;
        let arg = s1b_help::frame_array_element(&self.ctx, folded, stride, "local", index)?;
        let callee = s1b_help::own_name(&self.ctx, target);
        let line = format!("  {name}[{counter}] := Ord({callee}({arg}));");
        if line.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        self.commit_flat(pos, pos + 14, line);
        Some(pos + 14)
    }

    /// Twin of `attempt_byte_table_store`: `T[C] := K`.
    pub fn attempt_byte_table_store(&mut self, pos: i64) -> RowVerdict {
        if self.ctx.g_plus {
            if let Some(stop) = self.shifted_row_mod(pos) {
                return RowVerdict::Commit(stop);
            }
            if let Some(stop) = self.scaled_byte_store(pos) {
                return RowVerdict::Commit(stop);
            }
        }
        if self.ctx.g_plus && !self.ctx.main_body
            && matches!(self.insns[pos as usize].raw.first(), Some(0x8a | 0xa0 | 0xc4))
        {
            if let Some(stop) = self.matrix_field_transfer(pos) {
                return RowVerdict::Commit(stop);
            }
            if let Some((stop, line)) = self.matrix_byte_store(pos) {
                self.commit_flat(pos, stop, line);
                return RowVerdict::Commit(stop);
            }
        }
        // Spliced spans use -1; linked program procedures keep their code
        // paragraph. Claim the full store before param_call takes its prefix.
        if (self.ctx.paragraph == -1 || (self.ctx.compose && !self.ctx.main_body))
            && self.insns[pos as usize].raw.first() == Some(&0x8a)
        {
            if let Some(stop) = self.frame_byte_fill(pos).or_else(|| self.frame_byte_result(pos)) {
                return RowVerdict::Commit(stop);
            }
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        if let Some((count, line)) = self.ctx.indexed_stores.get(&first_addr).cloned().filter(|_| self.ctx.main_body) {
            let stop = pos + count;
            if stop <= self.insns.len() as i64 && (pos..stop).all(|n| !self.consumed.contains(&n)) {
                self.commit_flat(pos, stop, line);
                return RowVerdict::Commit(stop);
            }
        }
        let first = crate::span::at(&self.insns, pos);
        let (index, endpos) = if let Some(("global", key)) = s1a::index_di_load(first) {
            let Some(name) = s1b_help::widen_name(&self.ctx, "global", key, &["word", "integer"]) else {
                return RowVerdict::Next;
            };
            (name, pos + 1)
        } else if let Some(index) = self.adjusted_field_index(pos as usize) {
            (index, pos + 8)
        } else if let Some(index) = self.twice_adjusted_byte_index(pos) {
            (index, pos + 5)
        } else if let Some(("global", key, 1)) = s1a::index_counter_load(first) {
            // The Byte loaded into AL can differ from the enclosing
            // loop's counter (tests/native_global_byte_index.rs).
            let Some([clear, copy]) = self.insns.get(pos as usize + 1..pos as usize + 3) else {
                return RowVerdict::Next;
            };
            if clear.raw != [0x30, 0xe4] || copy.raw != [0x8b, 0xf8]
                || [clear, copy].iter().any(|i| i.reloc || self.jumpers.contains_key(&i.addr))
            {
                return RowVerdict::Next;
            }
            let Some(name) = s1b_help::widen_name(&self.ctx, "global", key, &["byte"]) else {
                return RowVerdict::Next;
            };
            (name, pos + 3)
        } else {
            let Some((counter, widened, adjust, endpos)) =
                s1a::byte_counter_load_adjust(&self.insns, pos, Some("unit".to_string()))
            else {
                return RowVerdict::Next;
            };
            let Some(entry) = self.ctx.frame_locals.get(&counter.2) else {
                return RowVerdict::Next;
            };
            if !matches!(entry.1.as_str(), "byte" | "word" | "integer")
                || (entry.1 == "byte") != widened
            {
                return RowVerdict::Next;
            }
            let index = if adjust == 0 { entry.0.clone() } else { format!("{} + {adjust}", entry.0) };
            (index, endpos)
        };
        if endpos >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let store = &self.insns[endpos as usize];
        if self.jumpers.contains_key(&store.addr) || store.reloc
            || store.id != X86_INS_MOV
            || store.raw.len() != 5
            || store.raw[0] != 0xc6
            || store.raw[1] != 0x85
        {
            return RowVerdict::Next;
        }
        let base = i64::from(store.raw[2]) | (i64::from(store.raw[3]) << 8);
        let layout = self.ctx.table_layouts.get(&base);
        let var = self.ctx.variables.get(&base);
        if layout.is_none_or(|layout| layout.1 != 1 || layout.2 != "byte")
            || var.is_none_or(|var| var.1 != "table")
        {
            return RowVerdict::Next;
        }
        let var = var.unwrap();
        let name = if self.ctx.local_tables.contains(&base) {
            var.0.clone()
        } else {
            format!("{}{}", self.ctx.prefix, var.0)
        };
        let statement =
            format!("  {name}[{index}] := {};", store.raw[4]);
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let byte_length: i64 = self.insns[pos as usize..=endpos as usize]
            .iter()
            .map(|i| i.raw.len() as i64)
            .sum();
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[endpos as usize]);
        self.found.flats.insert(first_addr, (end, vec![statement]));
        RowVerdict::Commit(stop)
    }

    /// Distant transfer after comparing an indexed string field's length.
    fn field_length_exit(&self, pos: i64) -> Option<(String, String, String, i64)> {
        let rest = self.insns.get(pos as usize + 3..pos as usize + 7)?;
        let [field, cmp, skip, jump] = rest else { return None };
        let [0x8a, 0x85, lo, hi] = field.raw.as_slice() else { return None };
        let [0x3a, 0x86, dl, dh] = cmp.raw.as_slice() else { return None };
        if field.reloc || cmp.reloc || skip.raw.as_slice() != [0x75, 3]
            || jump.raw.first() != Some(&0xe9) || jump.branch_target? - insn_end(jump) <= 127
        {
            return None;
        }
        let depth = -i64::from(i16::from_le_bytes([*dl, *dh]));
        let rhs = self.ctx.frame_locals.get(&depth)?;
        if depth <= 128 || rhs.1 != "byte" {
            return None;
        }
        let (inner, stride, end) =
            crate::m1::ifield_scaled(&self.insns, pos, self.insns.len() as i64)?;
        let crate::m1::ScaledInner::Counter(("counter", "local", id, 0)) = inner else {
            return None;
        };
        let index = self.ctx.frame_locals.get(&id)?;
        if end != pos + 3 || !matches!(index.1.as_str(), "word" | "integer") {
            return None;
        }
        let disp = i64::from(u16::from_le_bytes([*lo, *hi]));
        let name = s1b_help::record_string_ref(&self.ctx, &index.0, stride, disp, None, false)?;
        Some((format!("Length({name})"), "byte".into(), rhs.0.clone(), end + 1))
    }

    /// Byte field versus a frame Byte. The goto row also accepts length tests.
    fn folded_byte_guard(&self, pos: i64, allow_length: bool) -> Option<(String, String, String, i64)> {
        if allow_length && self.insns.get(pos as usize)?.raw.first() == Some(&0xb8) {
            return self.field_length_exit(pos);
        }
        let ("local", depth, 1) = s1a::index_counter_load(self.insns.get(pos as usize)?)? else {
            return None;
        };
        let index = self.ctx.frame_locals.get(&depth)?;
        if index.1 != "byte" {
            return None;
        }
        // A constant record index folds the field address into CMP AL,[disp16].
        let direct = self.insns.get(pos as usize + 1)?;
        if let [0x3a, 0x06, lo, hi] = direct.raw.as_slice() {
            if direct.reloc {
                return None;
            }
            let addr = i64::from(u16::from_le_bytes([*lo, *hi]));
            let (field, kind, _) = s1b_help::record_field_at(&self.ctx, addr)?;
            return (kind == "byte").then(|| (index.0.clone(), kind, field, pos + 1));
        }
        let (inner, stride, mut end) =
            crate::m1::ifield_scaled(&self.insns, pos, self.insns.len() as i64)?;
        let crate::m1::ScaledInner::Counter(counter) = inner else {
            return None;
        };
        if counter != ("counter", "local", depth, 0) || end != pos + 5 {
            return None;
        }
        let field = self.insns.get(end as usize)?;
        let cmp = self.insns.get(end as usize + 1)?;
        if field.reloc {
            return None;
        }
        let (kind, rhs) = match field.raw.as_slice() {
            [0x8a, 0x85, _, _] => {
                let depth = self.frame_disp(end + 1, 0x3a, 0)?;
                // TPC uses disp8 through BP-128, then disp16.
                if cmp.reloc || (depth <= 128) != (cmp.raw.len() == 3) {
                    return None;
                }
                let local = self.ctx.frame_locals.get(&depth)?;
                if local.1 != "byte" {
                    return None;
                }
                end += 1;
                ("byte", local.0.clone())
            }
            [0x80, 0xbd, _, _, 0] if allow_length => ("string", "0".to_string()),
            _ => return None,
        };
        let disp = i64::from(u16::from_le_bytes([field.raw[2], field.raw[3]]));
        for (base, layout) in self.ctx.record_layouts.iter() {
            if layout.stride != stride || layout.lo != 1 {
                continue;
            }
            let off = disp + stride - base;
            let Some(name) = s1b_help::record_name(&self.ctx, *base) else {
                continue;
            };
            if layout.fields.iter().any(|(o, k, _)| *o == off && k == kind) {
                let mut text = format!("{name}[{}].F{off:04X}", index.0);
                if kind == "string" {
                    text = format!("Length({text})");
                }
                return Some((text, "byte".into(), rhs, end));
            }
        }
        None
    }

    // A word field supplies the second index, either biased for a byte
    // table or scaled for a record. See tests/native_nested_zero_guard.rs.
    fn nested_zero_guard(&self, pos: i64, width: i64) -> Option<(String, String, i64, i64)> {
        let rows = self.insns.get(pos as usize..pos as usize + 11)?;
        let ("local", depth, 1) = s1a::index_counter_load(&rows[0])? else { return None };
        let (index, kind) = self.ctx.frame_locals.get(&depth)?;
        if kind != "byte" || rows[7].raw != [0x8b, 0xf8] || rows[..9].iter().any(|i| i.reloc) {
            return None;
        }
        let (counter, stride, end) =
            crate::m1::ifield_chain(&self.insns, pos, self.insns.len() as i64)?;
        if counter != ("counter", "local", depth, 0) || end != pos + 5 {
            return None;
        }
        let addr = |lo, hi| i64::from(u16::from_le_bytes([lo, hi]));
        let &[op, 0xbd, lo, hi, 0] = rows[8].raw.as_slice() else { return None };
        let outer = addr(lo, hi);
        let inner = |base| {
            if s1b_help::ifield_kind(&self.ctx, stride, base, 2)? != "integer" {
                return None;
            }
            s1b_help::record_field_ref(&self.ctx, index, stride, base, 2)
                .filter(|field| !field.contains(" - "))
        };
        let (text, kind) = match (width, op, rows[5].raw.as_slice(), rows[6].raw.as_slice()) {
            (1, 0x80, &[0x8b, 0x85, a, b], &[0x05, c, d]) => {
                let bias = addr(c, d);
                let (_, size, kind, _) = self.ctx.table_layouts.get(&outer)?;
                let (name, ty) = self.ctx.variables.get(&outer)?;
                if !(3..=32767).contains(&bias) || *size != 1 || kind != "byte" || ty != "table" {
                    return None;
                }
                let prefix = if self.ctx.local_tables.contains(&outer) { "" } else { &self.ctx.prefix };
                let key = inner(addr(a, b))?;
                (format!("{prefix}{name}[{key} + {bias}]"), "byte")
            }
            (2, 0x83, &[0xb8, a, b], &[0xf7, 0xa5, c, d]) => {
                let factor = addr(a, b);
                let key = inner(addr(c, d))?;
                if s1b_help::ifield_kind(&self.ctx, factor, outer, 2)? != "integer" {
                    return None;
                }
                let field = s1b_help::record_field_ref(&self.ctx, &key, factor, outer, 2)
                    .filter(|field| !field.contains(" - "))?;
                (field, "integer")
            }
            _ => return None,
        };
        Some((text, kind.into(), 0, pos + 8))
    }

    /// Twin of `attempt_ifield_byte_goto`: byte field if-goto.
    pub fn attempt_ifield_byte_goto(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let head = self.ifield_cmp_head(pos, 1).or_else(|| self.nested_zero_guard(pos, 1));
        let folded = head.is_none();
        let head = head.map(|(field, kind, imm, end)| (field, kind, imm.to_string(), end))
            .or_else(|| self.folded_byte_guard(pos, true));
        let Some((field_ref, fkind, imm, jcpos)) = head else {
            return RowVerdict::Next;
        };
        if jcpos + 2 >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let jcc = crate::span::at(&self.insns, jcpos + 1);
        let jump = crate::span::at(&self.insns, jcpos + 2);
        if jump.reloc
            || (jump.id != X86_INS_JMP || has_pfx(&jump.raw, &[0xF2]))
            || (jump.raw.len() != 2 && jump.raw.len() != 3)
            || jump.branch_target.is_none()
        {
            return RowVerdict::Next;
        }
        if has_pfx(&jcc.raw, &[0xF2]) {
            return RowVerdict::Next;
        }
        let cond = match jcc.id {
            X86_INS_JNE => "=",
            X86_INS_JE => "<>",
            X86_INS_JL => ">=",
            X86_INS_JGE => "<",
            X86_INS_JLE => ">",
            X86_INS_JG => "<=",
            X86_INS_JB => ">=",
            X86_INS_JAE => "<",
            X86_INS_JBE => ">",
            X86_INS_JA => "<=",
            _ => return RowVerdict::Next,
        };
        if jcc.raw.len() != 2 || jcc.reloc || jcc.branch_target.is_none() {
            return RowVerdict::Next;
        }
        let jump_end = insn_end(jump);
        if jcc.branch_target != Some(jump_end)
            || jump.branch_target == Some(jump_end)
        {
            return RowVerdict::Next;
        }
        if fkind != "byte"
            || matches!(
                jcc.mnemonic.as_str(),
                "jl" | "jge" | "jle" | "jg"
            )
        {
            return RowVerdict::Next;
        }
        let target = jump.branch_target.unwrap();
        let byte_length: i64 = self.insns[pos as usize..(jcpos + 3) as usize]
            .iter()
            .map(|ins| ins.raw.len() as i64)
            .sum();
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        if target != self.ctx.body_end && !self.by_addr.contains_key(&target)
        {
            return RowVerdict::Next;
        }
        if (pos + 1..stop)
            .any(|m| self.jumpers.contains_key(&self.insns[m as usize].addr))
        {
            return RowVerdict::Next;
        }
        let tail = if target == self.ctx.body_end {
            "Exit;".to_string()
        } else {
            format!("goto L{target:04X};")
        };
        let statement = format!("  if {field_ref} {cond} {imm} then {tail}");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.found.gotos.insert(first_addr, (target, statement, end));
        if folded {
            self.folded_targets.insert(target);
        }
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_ifield_word_goto`: word field if-goto.
    pub fn attempt_ifield_word_goto(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let head = self.ifield_cmp_head(pos, 2).or_else(|| self.nested_zero_guard(pos, 2));
        let Some((field_ref, fkind, imm, jcpos)) = head else {
            return RowVerdict::Next;
        };
        if jcpos + 2 >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let jcc = crate::span::at(&self.insns, jcpos + 1);
        let jump = crate::span::at(&self.insns, jcpos + 2);
        if jump.reloc
            || (jump.id != X86_INS_JMP || has_pfx(&jump.raw, &[0xF2]))
            || (jump.raw.len() != 2 && jump.raw.len() != 3)
            || jump.branch_target.is_none()
        {
            return RowVerdict::Next;
        }
        if has_pfx(&jcc.raw, &[0xF2]) {
            return RowVerdict::Next;
        }
        let cond = match jcc.id {
            X86_INS_JNE => "=",
            X86_INS_JE => "<>",
            X86_INS_JL => ">=",
            X86_INS_JGE => "<",
            X86_INS_JLE => ">",
            X86_INS_JG => "<=",
            X86_INS_JB => ">=",
            X86_INS_JAE => "<",
            X86_INS_JBE => ">",
            X86_INS_JA => "<=",
            _ => return RowVerdict::Next,
        };
        if jcc.raw.len() != 2 || jcc.reloc || jcc.branch_target.is_none() {
            return RowVerdict::Next;
        }
        let jump_end = insn_end(jump);
        if jcc.branch_target != Some(jump_end)
            || jump.branch_target == Some(jump_end)
        {
            return RowVerdict::Next;
        }
        if fkind == "integer" {
            if matches!(jcc.mnemonic.as_str(), "jb" | "jae" | "jbe" | "ja")
            {
                return RowVerdict::Next;
            }
        } else if !has_pfx(&jcc.raw, &[0xF2])
            && matches!(
                jcc.id,
                X86_INS_JL | X86_INS_JGE | X86_INS_JLE | X86_INS_JG
            )
        {
            return RowVerdict::Next;
        }
        let target = jump.branch_target.unwrap();
        let byte_length: i64 = self.insns[pos as usize..(jcpos + 3) as usize]
            .iter()
            .map(|ins| ins.raw.len() as i64)
            .sum();
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        if target != self.ctx.body_end && !self.by_addr.contains_key(&target)
        {
            return RowVerdict::Next;
        }
        if (pos + 1..stop)
            .any(|m| self.jumpers.contains_key(&self.insns[m as usize].addr))
        {
            return RowVerdict::Next;
        }
        let statement = format!(
            "  if {field_ref} {cond} {imm} then goto L{target:04X};"
        );
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.found.gotos.insert(first_addr, (target, statement, end));
        RowVerdict::Commit(stop)
    }

    /// ShortInt-indexed zero compare or DX store.
    fn signed_word_field(&self, pos: usize, store: bool) -> Option<String> {
        let rows = self.insns.get(pos..pos + 6)?;
        let ("local", depth, 1) = s1a::index_counter_load(&rows[0])? else {
            return None;
        };
        if rows.iter().any(|i| i.reloc)
            || rows[0].raw.len() != (if depth <= 128 { 3 } else { 4 })
            || rows[1].raw != [0x98] || rows[2].raw != [0x8b, 0xf8]
            || rows[3].raw != [0xd1, 0xe7] || rows[4].raw != rows[3].raw
        {
            return None;
        }
        let (name, kind) = self.ctx.frame_locals.get(&depth)?;
        let index = match kind.as_str() {
            "byte" => format!("ShortInt({name})"),
            "shortint" => name.clone(),
            _ => return None,
        };
        let addr = match rows[5].raw.as_slice() {
            [0x89, 0x95, lo, hi] if store => u16::from_le_bytes([*lo, *hi]),
            [0x83, 0xbd, lo, hi, 0] if !store => u16::from_le_bytes([*lo, *hi]),
            _ => return None,
        };
        s1b_help::record_field_ref(&self.ctx, &index, 4, i64::from(addr), 2)
    }

    // Integer +/- Word widens both operands, then saves just the low
    // word in CX while evaluating the destination index. See the TPC
    // sequences in tests/native_mixed_field_store.rs.
    fn mixed_field_rhs(&self, pos: i64) -> Option<String> {
        let rows = self.insns.get(pos as usize..)?.get(..9)?;
        let ("local", depth, 2) = s1a::index_counter_load(&rows[0])? else { return None };
        let (word, kind) = self.ctx.frame_locals.get(&depth)?;
        let &[0xa1, lo, hi] = rows[4].raw.as_slice() else { return None };
        let off = i64::from(u16::from_le_bytes([lo, hi]));
        let (integer, signed) = s1b_help::word_ref_entry(&self.ctx, "mem", off)?;
        if kind != "word" || signed != "integer" || rows[1].raw != [0x31, 0xd2]
            || rows[2].raw != [0x8b, 0xc8] || rows[3].raw != [0x8b, 0xda]
            || rows[5].raw != [0x99] || rows[8].raw != [0x8b, 0xc8]
        {
            return None;
        }
        let op = match (rows[6].raw.as_slice(), rows[7].raw.as_slice()) {
            ([0x03, 0xc1], [0x13, 0xd3]) => "+",
            ([0x2b, 0xc1], [0x1b, 0xd3]) => "-",
            _ => return None,
        };
        Some(format!("{integer} {op} {word}"))
    }

    /// Twin of `attempt_ifield_zero_store` (T581/T582/T466): constants and CX-held words.
    pub fn attempt_ifield_zero_store(&mut self, pos: i64) -> RowVerdict {
        let total = self.insns.len() as i64;
        let rows = &self.insns[pos as usize..];
        if rows.len() >= 14 && rows[0].raw.starts_with(&[0x8a]) && rows[1].raw == [0x98] {
            let (a, b) = (&rows[6], &rows[13]);
            if let (Some(left), Some(right), Some(target)) = (
                self.signed_word_field(pos as usize, false),
                self.signed_word_field(pos as usize + 7, false),
                a.branch_target,
            ) {
                if b.branch_target == Some(target)
                    && [a, b].iter().all(|i| !i.reloc && i.raw.starts_with(&[0x75]))
                {
                    let len = insn_end(b) - rows[0].addr;
                    let got = ("table".into(), 0, 0, true, 2, "jne".into(), target, len);
                    let cond = format!("({left} = 0) and ({right} = 0)");
                    return self.commit_cond_scoped(Some(got), pos, Some(&cond), false, true)
                        .map_or(RowVerdict::Next, RowVerdict::Commit);
                }
            }
        }
        if let [0x8b, 0x16, lo, hi] = rows[0].raw.as_slice() {
            let off = i64::from(u16::from_le_bytes([*lo, *hi]));
            let (Some(field), Some(var)) = (
                self.signed_word_field(pos as usize + 1, true),
                self.ctx.variables.get(&off),
            ) else {
                return RowVerdict::Next;
            };
            if rows[0].reloc || (var.1 != "word" && var.1 != "integer") {
                return RowVerdict::Next;
            }
            let line = format!("  {field} := {};", s1b_help::var_text(&self.ctx, off, var));
            let Some(stop) = self.take(pos, insn_end(&rows[6]) - rows[0].addr) else {
                return RowVerdict::Next;
            };
            if line.len() > crate::s1b::STATEMENT_CAP
                || rows[1..7].iter().any(|i| self.jumpers.contains_key(&i.addr))
            {
                return RowVerdict::Next;
            }
            self.commit_flat(pos, stop, line);
            return RowVerdict::Commit(stop);
        }
        let mut index = pos;
        let mut rhs = None;
        let mut multiplier = None;
        let mut raw = rows[0].raw.as_slice();
        match raw {
            [0x8b, 0x46 | 0x86, ..] if rows.len() > 9 => {
                if let Some(value) = self.mixed_field_rhs(pos) {
                    rhs = Some(value);
                    index += 9;
                }
            }
            [0xb8, lo, hi] if rows.len() > 3 && rows[2].raw == [0x8b, 0xc8] => {
                let value = u16::from_le_bytes([*lo, *hi]);
                if !(2..=32767).contains(&value) {
                    return RowVerdict::Next;
                }
                multiplier = Some(value);
                raw = rows[1].raw.as_slice();
                if !matches!(raw, [0xf7, 0x66 | 0xa6, ..]) {
                    return RowVerdict::Next;
                }
                index += 3;
            }
            [0x8b, 0x4e | 0x8e, ..] => index += 1,
            _ => {}
        }
        let mixed = rhs.is_some();
        if index != pos && !mixed {
            if index >= total || rows[..(index - pos) as usize].iter().any(|i| i.reloc) {
                return RowVerdict::Next;
            }
            let disp = match raw {
                [_, 0x4e | 0x66, d] => i64::from(*d as i8),
                [_, 0x8e | 0xa6, lo, hi] => i64::from(i16::from_le_bytes([*lo, *hi])),
                _ => return RowVerdict::Next,
            };
            let Some((name, kind)) = self.ctx.frame_locals.get(&-disp) else {
                return RowVerdict::Next;
            };
            if disp >= 0 || kind != "word" {
                return RowVerdict::Next;
            }
            rhs = Some(match multiplier {
                Some(value) => format!("{value} * {name}"),
                None => name.clone(),
            });
        }
        let got = std::panic::catch_unwind(|| {
            crate::m1::ifield_scaled(&self.insns, index, total)
        })
        .ok()
        .flatten();
        let Some((inner, factor, end)) = got else {
            return RowVerdict::Next;
        };
        let crate::m1::ScaledInner::Counter(counter) = inner else {
            return RowVerdict::Next;
        };
        if counter.0 != "counter" {
            return RowVerdict::Next;
        }
        if end >= total {
            return RowVerdict::Next;
        }
        let load = s1a::index_counter_load(crate::span::at(&self.insns, index));
        let widened = load.is_some_and(|load| load.2 == 1);
        let mut store = &self.insns[end as usize];
        let mut limit = end + 1;
        // A Word index with a subtracted lower bound uses the same
        // instruction count as a zero-extended Byte index.
        let adjusted_word = !widened && (-32767..=-2).contains(&counter.3)
            && rows.get(1).is_some_and(|ins| ins.raw.first() == Some(&0x2d))
            && store.raw.first() == Some(&0x80);
        if rhs.is_none() && counter.1 == "local"
            && ((widened && counter.3 == 0) || adjusted_word)
            && end == pos + 5 && rows[3].raw == [0xf7, 0xe2]
            && matches!(store.raw.as_slice(), [0xc6, 0x85, _, _, 0] | [0x80, 0xbd, _, _, 0])
        {
            let base = i64::from(u16::from_le_bytes([store.raw[2], store.raw[3]]));
            let kind = if adjusted_word { "word" } else { "byte" };
            if !self.ctx.frame_locals.get(&counter.2).is_some_and(|v| v.1 == kind)
                || !self.ctx.table_layouts.get(&base).is_some_and(|v|
                    v.1 == factor && v.2 == "string" && v.3 == Some(factor - 1))
            {
                return RowVerdict::Next;
            }
            let Some(cell) = s1b_help::table_source_text(
                &self.ctx, "local", counter.2, counter.3, factor, base, None,
            ) else { return RowVerdict::Next };
            let (target, line) = if store.raw[0] == 0x80 {
                let Some(jump) = rows.get(7) else { return RowVerdict::Next };
                let Some(target) = jump.branch_target else { return RowVerdict::Next };
                if rows[6].raw != [0x75, 2] || jump.raw.first() != Some(&0xeb)
                    || !self.by_addr.contains_key(&target) || target <= insn_end(jump)
                {
                    return RowVerdict::Next;
                }
                limit += 2;
                (Some(target), format!("  if {cell} = '' then goto L{target:04X};"))
            } else {
                (None, format!("  {cell} := '';"))
            };
            let start = rows[0].addr;
            let finish = insn_end(&self.insns[limit as usize - 1]);
            if line.len() > crate::s1b::STATEMENT_CAP || self.take(pos, finish - start) != Some(limit)
                || rows[1..(limit - pos) as usize].iter().any(|i| i.reloc || self.jumpers.contains_key(&i.addr))
            {
                return RowVerdict::Next;
            }
            if let Some(target) = target {
                self.consumed.extend(pos..limit);
                self.found.gotos.insert(start, (target, line, finish));
            } else {
                self.commit_flat(pos, limit, line);
            }
            return RowVerdict::Commit(limit);
        }
        let rhs = match (rhs, store.raw.as_slice()) {
            (Some(value), [0x89, 0x8d, _, _])
                if widened && end >= 2
                    && self.insns[end as usize - 1].raw == [0x8b, 0xf8]
                    && self.insns[end as usize - 2].raw == [0xf7, 0xe2] => value,
            (None, [0xc7, 0x85, _, _, lo, hi]) => {
                let value = u16::from_le_bytes([*lo, *hi]);
                if !(1..=32767).contains(&value) {
                    return RowVerdict::Next;
                }
                value.to_string()
            }
            (None, [0x31, 0xc0]) if !store.reloc && limit < total => {
                store = &self.insns[limit as usize];
                limit += 1;
                if !matches!(store.raw.as_slice(), [0x89, 0x85, _, _]) {
                    return RowVerdict::Next;
                }
                "0".to_string()
            }
            _ => return RowVerdict::Next,
        };
        if store.reloc || store.id != X86_INS_MOV {
            return RowVerdict::Next;
        }
        let base = i64::from(store.raw[2]) | (i64::from(store.raw[3]) << 8);
        if mixed && (s1b_help::ifield_kind(&self.ctx, factor, base, 2).as_deref() != Some("integer")
            || rows[..(limit - pos) as usize].iter().enumerate().any(|(n, i)| {
                i.reloc || (n > 0 && self.jumpers.contains_key(&i.addr))
            }))
        {
            return RowVerdict::Next;
        }
        let kind = s1b_help::counter_kind(
            &self.ctx,
            counter.0,
            counter.1,
            counter.2,
        );
        let kind = match kind {
            Some(kind)
                if kind == "byte"
                    || kind == "word"
                    || kind == "integer" =>
            {
                kind
            }
            _ => return RowVerdict::Next,
        };
        if (kind == "byte") != widened {
            return RowVerdict::Next;
        }
        let text = s1b_help::ifield_counter_text(
            &self.ctx,
            &s1b_help::IfieldCounter::Flat(
                counter.0.to_string(),
                counter.1.to_string(),
                counter.2,
                counter.3,
            ),
        );
        let Some(text) = text else {
            return RowVerdict::Next;
        };
        let reference =
            s1b_help::record_field_ref(&self.ctx, &text, factor, base, 2);
        let Some(reference) = reference else {
            return RowVerdict::Next;
        };
        let byte_length: i64 = self.insns[pos as usize..limit as usize]
            .iter()
            .map(|i| i.raw.len() as i64)
            .sum();
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        let statement = format!("  {reference} := {rhs};");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        self.commit_flat(pos, stop, statement);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_word_zero_local`: `V := 0` frame word.
    pub fn attempt_word_zero_local(&mut self, pos: i64) -> RowVerdict {
        if pos + 2 > self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let first = crate::span::at(&self.insns, pos);
        let second = crate::span::at(&self.insns, pos + 1);
        if first.reloc || second.reloc {
            return RowVerdict::Next;
        }
        if (first.id != X86_INS_XOR || has_pfx(&first.raw, &[0xF0])) || first.raw != [0x31, 0xc0] {
            return RowVerdict::Next;
        }
        if second.id != X86_INS_MOV {
            return RowVerdict::Next;
        }
        let raw = &second.raw;
        let disp = if raw.len() == 3 && raw[0] == 0x89 && raw[1] == 0x46 {
            i64::from(raw[2] as i8)
        } else if raw.len() == 4 && raw[0] == 0x89 && raw[1] == 0x86 {
            i64::from(i16::from_le_bytes([raw[2], raw[3]]))
        } else {
            return RowVerdict::Next;
        };
        if disp >= 0 {
            return RowVerdict::Next;
        }
        if pos + 2 < self.insns.len() as i64 {
            let nxt = crate::span::at(&self.insns, pos + 2);
            if !nxt.reloc && nxt.id == X86_INS_MOV {
                let nraw = &nxt.raw;
                let ndisp = if nraw.len() == 3
                    && nraw[0] == 0x89
                    && nraw[1] == 0x46
                {
                    Some(i64::from(nraw[2] as i8))
                } else if nraw.len() == 4
                    && nraw[0] == 0x89
                    && nraw[1] == 0x86
                {
                    Some(i64::from(i16::from_le_bytes([
                        nraw[2], nraw[3],
                    ])))
                } else {
                    None
                };
                if ndisp.is_some_and(|ndisp| (ndisp - disp).abs() == 2) {
                    return RowVerdict::Next;
                }
            }
        }
        let entry = self.ctx.frame_locals.get(&-disp);
        // A Word function can end with an explicit zero result after
        // earlier guarded returns. Its slot is absent from frame_locals.
        if entry.is_none() && self.ctx.g_plus && raw.as_slice() == [0x89, 0x46, 0xfe]
            && second.end() == self.ctx.body_end && self.straight_group(pos, 2) == Some(pos + 2)
        {
            return self.unit_result_name(pos, "Word")
                .and_then(|name| self.commit_line(pos, pos + 2, format!("  {name} := 0;")))
                .map_or(RowVerdict::Skip, RowVerdict::Commit);
        }
        if entry.is_none_or(|entry| {
            entry.1 != "word" && entry.1 != "integer"
        }) {
            return RowVerdict::Skip;
        }
        let byte_length = 2 + raw.len() as i64;
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Abort;
        };
        let statement = format!("  {} := 0;", entry.unwrap().0);
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Skip;
        }
        self.commit_flat(pos, stop, statement);
        RowVerdict::Commit(stop)
    }

    /// Two field-first equalities.
    fn field_byte_or(&self, pos: i64) -> Option<(Vec<String>, i64, i64, i64)> {
        let start = usize::try_from(pos).ok()?;
        let header = self.insns.get(start..start + 22)?;
        let (a, b) = header.split_at(11);
        if !a[0].raw.starts_with(b"\x8a\x86") || header.iter().any(|i| i.reloc)
            || (0..8).any(|i| a[i].raw != b[i].raw)
            || a[1].raw.as_slice() != b"\x30\xe4" || a[2].raw.as_slice() != b"\x8b\xd0"
            || a[4].raw.as_slice() != b"\x30\xe4" || a[5].raw.as_slice() != b"\x8b\xf8"
            || a[6].raw.as_slice() != b"\xd1\xe7" || a[7].raw.as_slice() != b"\xd1\xe7"
        {
            return None;
        }
        for (rung, opcode) in [(a, 0x74), (b, 0x75)] {
            if rung[8].raw.len() != 4 || !rung[8].raw.starts_with(b"\x8b\x85")
                || rung[9].raw.as_slice() != b"\x3b\xc2"
                || rung[10].raw.len() != 2 || rung[10].raw[0] != opcode
            {
                return None;
            }
        }
        let body = b[10].end();
        if a[10].branch_target? != body {
            return None;
        }
        let local = |ins: &MInsn| {
            let [0x8a, 0x86, lo, hi] = ins.raw.as_slice() else { return None };
            let depth = -i64::from(i16::from_le_bytes([*lo, *hi]));
            self.ctx.frame_locals.get(&depth).filter(|v| v.1 == "byte")
        };
        let value = &local(&a[0])?.0;
        let index = &local(&a[3])?.0;
        let disp = |i: &MInsn| i64::from(u16::from_le_bytes([i.raw[2], i.raw[3]]));
        let base = disp(&a[8]);
        let layout = self.ctx.record_layouts.get(&base)?;
        if disp(&b[8]) != base + 2 || layout.stride != 4 || layout.lo != 0 {
            return None;
        }
        let name = s1b_help::record_name(&self.ctx, base)?;
        let mut parts = Vec::new();
        for off in [0, 2] {
            if !layout.fields.iter().any(|(o, k, _)| *o == off && (k == "integer" || k == "word")) {
                return None;
            }
            parts.push(format!("({name}[{index}].F{off:04X} = {value})"));
        }
        Some((parts, body, b[10].branch_target?, body - a[0].addr))
    }

    /// Twin of `attempt_num_or`: numeric or-chain if.
    pub fn attempt_num_or(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.shifted_row_exit(pos) {
            return RowVerdict::Commit(stop);
        }
        if let Some((parts, body, join, length)) = self.field_byte_or(pos) {
            return self.finish_num_or(pos, self.take(pos, length), parts, body, join);
        }
        let chain = std::panic::catch_unwind(|| {
            s1a::num_or_chain(&self.insns, pos)
        })
        .ok()
        .flatten();
        let Some((disjuncts, body, join, byte_length)) = chain else {
            return RowVerdict::Next;
        };
        let stop = self.take(pos, byte_length);
        let mut parts = Vec::new();
        if stop.is_some() {
            for (num, got) in disjuncts.iter().enumerate() {
                let owned = (
                    got.0.clone(),
                    got.1,
                    got.2,
                    got.3,
                    got.4,
                    got.5.clone(),
                    got.6,
                    got.7,
                );
                let text = if num < disjuncts.len() - 1 || got.6 == body {
                    s1a::or_rung_text(
                        owned,
                        &self.variables_hm,
                        &self.ctx.prefix,
                    )
                } else {
                    s1a::if_cond_text(
                        owned,
                        &self.variables_hm,
                        &self.ctx.prefix,
                    )
                };
                if text.is_none() {
                    break;
                }
                parts.push(format!("({})", text.unwrap()));
            }
        }
        if parts.len() != disjuncts.len() {
            return RowVerdict::Next;
        }
        self.finish_num_or(pos, stop, parts, body, join)
    }

    fn finish_num_or(
        &mut self, pos: i64, stop: Option<i64>, parts: Vec<String>, body: i64, join: i64,
    ) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let mut ok = stop.is_some();
        let header_stop = if ok {
            Some(insn_end(&self.insns[(stop.unwrap() - 1) as usize]))
        } else {
            None
        };
        if ok {
            let header_stop = header_stop.unwrap();
            if body < header_stop
                || join <= header_stop
                || !self.by_addr.contains_key(&body)
                || (join != self.ctx.body_end
                    && !self.by_addr.contains_key(&join))
            {
                ok = false;
            }
        }
        let mut header = Vec::new();
        if ok {
            header = s1a::fold_call(
                "  if ",
                &parts,
                " then",
                " or",
                100,
                crate::s1b::STATEMENT_CAP as i64,
            );
            if header.iter().any(|line| {
                line.len() > crate::s1b::STATEMENT_CAP
            }) {
                ok = false;
            }
        }
        if ok {
            let stop = stop.unwrap();
            ok = self.or_chain_ok(
                pos,
                stop,
                body,
                join,
                header_stop.unwrap(),
            );
        }
        if ok {
            let stop = stop.unwrap();
            for n in pos..stop {
                self.consumed.insert(n);
            }
            self.found.ors.insert(first_addr, (body, join, header));
            return RowVerdict::Commit(stop);
        }
        RowVerdict::Next
    }

    /// Twin of `attempt_str_charelem`: char-element string if.
    pub fn attempt_str_charelem(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let got = std::panic::catch_unwind(|| {
            s1a::str_charelem_cmp(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some((temp, cpart, arm, join, byte_length, text)) = got else {
            return RowVerdict::Next;
        };
        let (ckind, cbase, cidx) = cpart;
        let left = if ckind == "indexed" {
            s1b_help::char_src_text(
                &self.ctx,
                ckind,
                cbase,
                0,
                Some(cidx),
            )
        } else {
            s1b_help::char_src_text(&self.ctx, ckind, cbase, 0, None)
        };
        if left.is_none() {
            return RowVerdict::Next;
        }
        let right = self.operand_side_text(&arm);
        if right.is_none() {
            return RowVerdict::Next;
        }
        let stop = self.take_rtl(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        let header_stop = insn_end(&self.insns[(stop - 1) as usize]);
        if join <= header_stop {
            return RowVerdict::Next;
        }
        if join != self.ctx.body_end && !self.by_addr.contains_key(&join) {
            return RowVerdict::Next;
        }
        let end_pos = self
            .by_addr
            .get(&join)
            .copied()
            .unwrap_or(self.insns.len() as i64);
        if (stop..end_pos).any(|mid| {
            let ins = &self.insns[mid as usize];
            ins.branch_target.is_some_and(|target| {
                (ins.id != X86_INS_CALL || has_pfx(&ins.raw, &[0xF2])) && target <= first_addr
            })
        }) {
            return RowVerdict::Next;
        }
        if !self.temp_scratch_free(temp, Some(stop))
            && !self.temp_dead_slot(temp, pos, stop)
        {
            return RowVerdict::Next;
        }
        if !self.ctx.allow_temps {
            return RowVerdict::Next;
        }
        let statement = format!(
            "  if {} {text} {} then",
            left.unwrap(),
            right.unwrap()
        );
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        let level = s1a::string_chain_levels(&[crate::span::Val::Tuple(
            vec![
                crate::span::Val::Str("char".to_string()),
                crate::span::Val::Str(ckind.to_string()),
                crate::span::Val::Int(cbase),
                crate::span::Val::Int(cidx),
            ],
        )]);
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let head = &mut self.ctx.frame_ws[0];
        *head = (*head).max(level);
        self.ctx.chain_temps.push((temp, level));
        self.found.conds.insert(first_addr, (join, statement, header_stop));
        RowVerdict::Commit(stop)
    }

    /// Cast before adding the signed global.
    fn local_product_update(&mut self, pos: i64) -> RowVerdict {
        let Some([load, mul, add, store]) =
            self.insns.get(pos as usize..pos as usize + 4)
        else {
            return RowVerdict::Next;
        };
        if add.reloc || store.reloc || add.raw.len() != 4
            || !add.raw.starts_with(&[0x03, 0x06])
            || !store.raw.starts_with(&[0xa3]) || store.raw[1..] != add.raw[2..]
        {
            return RowVerdict::Next;
        }
        let (Some(left), Some(right)) =
            (self.frame_disp(pos, 0x8b, 0), self.frame_disp(pos + 1, 0xf7, 4))
        else {
            return RowVerdict::Next;
        };
        if load.raw.len() != 3 + usize::from(left > 128)
            || mul.raw.len() != 3 + usize::from(right > 128)
        {
            return RowVerdict::Next;
        }
        let offset = i64::from(u16::from_le_bytes([add.raw[2], add.raw[3]]));
        let (Some(a), Some(b)) = (
            self.ctx.frame_locals.get(&left),
            self.ctx.frame_locals.get(&right),
        ) else {
            return RowVerdict::Next;
        };
        if a.1 != "word" || b.1 != "word" {
            return RowVerdict::Next;
        }
        let dst = match self.ctx.variables.get(&offset) {
            Some(entry) if entry.1 == "integer" => s1b_help::var_text(&self.ctx, offset, entry),
            // Unit gap bindings only include declared Integer cells.
            None if !self.ctx.main_body && !self.ctx.compose && self.ctx.bundle_rows
                && self.ctx.program_gaps.get(&offset) == Some(&2) => format!("F{offset:04X}"),
            _ => return RowVerdict::Next,
        };
        let statement = format!("  {dst} := Integer({} * {}) + {dst};", a.0, b.0);
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Skip;
        }
        let Some(stop) = self.take(pos, (load.raw.len() + mul.raw.len() + 7) as i64) else {
            return RowVerdict::Abort;
        };
        self.commit_flat(pos, stop, statement);
        RowVerdict::Commit(stop)
    }

    /// Word self-update by a constant or a product.
    pub fn attempt_word_self_arith(&mut self, pos: i64) -> RowVerdict {
        if pos + 3 > self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let first = crate::span::at(&self.insns, pos);
        let middle = crate::span::at(&self.insns, pos + 1);
        let last = crate::span::at(&self.insns, pos + 2);
        if middle.raw.starts_with(&[0xf7]) {
            return self.local_product_update(pos);
        }
        if first.reloc || middle.reloc || last.reloc {
            return RowVerdict::Next;
        }
        if first.id != X86_INS_MOV || last.id != X86_INS_MOV {
            return RowVerdict::Next;
        }
        if let Some((disp, offset)) = s1a::param_global_sub(&self.insns, pos) {
            let Some((name, slot)) = s1b_help::value_param(&self.ctx, disp) else {
                return RowVerdict::Next;
            };
            let Some((cell, kind)) = s1b_help::word_ref_entry(&self.ctx, "mem", offset) else {
                return RowVerdict::Next;
            };
            if slot.size != 2 || !matches!(slot.typename.as_str(), "Word" | "Integer")
                || !matches!(kind.as_str(), "word" | "integer")
                || self.jumpers.contains_key(&middle.addr) || self.jumpers.contains_key(&last.addr)
                || self.take(pos, 10) != Some(pos + 3)
            {
                return RowVerdict::Next;
            }
            let rhs = if slot.typename.eq_ignore_ascii_case(&kind) {
                cell
            } else {
                format!("{}({cell})", slot.typename)
            };
            let statement = format!("  {name} := {name} - {rhs};");
            if statement.len() > crate::s1b::STATEMENT_CAP {
                return RowVerdict::Next;
            }
            self.commit_flat(pos, pos + 3, statement);
            return RowVerdict::Commit(pos + 3);
        }
        let (op, amount) = match middle.raw.as_slice() {
            [0x40] if middle.id == X86_INS_INC => ("+", 1),
            [0x48] if middle.id == X86_INS_DEC => ("-", 1),
            // TPC uses two INC/DEC instructions for a step of two.
            &[opcode @ (0x05 | 0x2d), lo, hi] => {
                let n = u16::from_le_bytes([lo, hi]);
                if !(3..=32767).contains(&n) || [middle.addr, last.addr].iter().any(|addr| {
                    self.label_addrs.contains(addr) || self.jumpers.contains_key(addr)
                })
                {
                    return RowVerdict::Next;
                }
                (if opcode == 0x05 { "+" } else { "-" }, n)
            }
            _ => return RowVerdict::Next,
        };
        let (load, store) = (&first.raw, &last.raw);
        let disp = if load.len() == 3
            && load[0] == 0x8b
            && load[1] == 0x46
            && store.len() == 3
            && store[0] == 0x89
            && store[1] == 0x46
            && load[2] == store[2]
        {
            i64::from(load[2] as i8)
        } else if load.len() == 4
            && load[0] == 0x8b
            && load[1] == 0x86
            && store.len() == 4
            && store[0] == 0x89
            && store[1] == 0x86
            && load[2] == store[2]
            && load[3] == store[3]
        {
            i64::from(i16::from_le_bytes([load[2], load[3]]))
        } else {
            return RowVerdict::Next;
        };
        let name = if disp > 0 {
            let got = s1b_help::value_param(&self.ctx, disp);
            if amount != 1 && ((disp <= 127 && load.len() != 3)
                || got.as_ref().is_none_or(|(_, slot)| slot.size != 2 || slot.typename != "Word")) {
                return RowVerdict::Next;
            }
            if got.as_ref().is_none_or(|got| {
                got.1.typename != "Word" && got.1.typename != "Integer"
            }) {
                return RowVerdict::Skip;
            }
            got.unwrap().0
        } else if amount != 1 {
            if disp > -2 || (disp >= -128) != (load.len() == 3) {
                return RowVerdict::Next;
            }
            let Some(name) = s1b_help::widen_name(&self.ctx, "local", -disp, &["word"]) else {
                return RowVerdict::Next;
            };
            name
        } else {
            let entry = self.ctx.frame_locals.get(&-disp);
            if entry.is_none_or(|entry| {
                entry.1 != "word" && entry.1 != "integer"
            }) {
                return RowVerdict::Skip;
            }
            entry.unwrap().0.clone()
        };
        let byte_length =
            (first.raw.len() + middle.raw.len() + last.raw.len()) as i64;
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Abort;
        };
        let statement = format!("  {name} := {name} {op} {amount};");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Skip;
        }
        self.commit_flat(pos, stop, statement);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_word_table_goto`: table element if-goto.
    pub fn attempt_word_table_goto(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let got = std::panic::catch_unwind(|| {
            s1a::word_table_idx_cmp(&self.insns, pos)
        })
        .ok()
        .flatten();
        let Some((depth, widened, width, base, imm, target, cond, jcc, byte_length)) =
            got
        else {
            return RowVerdict::Next;
        };
        if width != "word" {
            return RowVerdict::Next;
        }
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        let entry = self.ctx.frame_locals.get(&depth);
        if entry.is_none_or(|entry| {
            entry.1 != "byte" && entry.1 != "word" && entry.1 != "integer"
        }) {
            return RowVerdict::Next;
        }
        let entry = entry.unwrap();
        if (entry.1 == "byte") != widened {
            return RowVerdict::Next;
        }
        let layout = self.ctx.table_layouts.get(&base);
        let var = self.ctx.variables.get(&base);
        if layout.is_none_or(|layout| {
            layout.1 != 2 || (layout.2 != "word" && layout.2 != "integer")
        }) || var.is_none_or(|var| var.1 != "table")
        {
            return RowVerdict::Next;
        }
        let layout = layout.unwrap();
        if layout.2 == "integer" {
            if matches!(jcc.as_str(), "jb" | "jae" | "jbe" | "ja") {
                return RowVerdict::Next;
            }
        } else if matches!(jcc.as_str(), "jl" | "jge" | "jle" | "jg") {
            return RowVerdict::Next;
        }
        if target != self.ctx.body_end && !self.by_addr.contains_key(&target)
        {
            return RowVerdict::Next;
        }
        if (pos + 1..stop)
            .any(|m| self.jumpers.contains_key(&self.insns[m as usize].addr))
        {
            return RowVerdict::Next;
        }
        let var = var.unwrap();
        let name = if self.ctx.local_tables.contains(&base) {
            var.0.clone()
        } else {
            format!("{}{}", self.ctx.prefix, var.0)
        };
        let statement = format!(
            "  if {name}[{}] {cond} {imm} then goto L{target:04X};",
            entry.0
        );
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.found.gotos.insert(first_addr, (target, statement, end));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_byte_table_if`: `if T[C] = K then`.
    pub fn attempt_byte_table_if(&mut self, pos: i64) -> RowVerdict {
        if self.ctx.g_plus {
            if let Some(stop) = self.indexed_byte_guard(pos) {
                return RowVerdict::Commit(stop);
            }
        }
        let got = std::panic::catch_unwind(|| {
            s1a::byte_counter_load_adjust(
                &self.insns,
                pos,
                Some("unit".to_string()),
            )
        })
        .ok()
        .flatten();
        let Some((counter, widened, adjust, loadpos)) = got else {
            return RowVerdict::Next;
        };
        let depth = counter.2;
        let entry = self.ctx.frame_locals.get(&depth);
        if entry.is_none_or(|entry| {
            entry.1 != "byte" && entry.1 != "word" && entry.1 != "integer"
        }) {
            return RowVerdict::Next;
        }
        let entry = entry.unwrap();
        if (entry.1 == "byte") != widened {
            return RowVerdict::Next;
        }
        if loadpos + 1 >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let cmp_ins = &self.insns[loadpos as usize];
        if cmp_ins.reloc
            || cmp_ins.raw.len() != 5
            || cmp_ins.raw[0] != 0x80
            || cmp_ins.raw[1] != 0xbd
        {
            return RowVerdict::Next;
        }
        let base =
            i64::from(cmp_ins.raw[2]) | (i64::from(cmp_ins.raw[3]) << 8);
        let jcc = &self.insns[loadpos as usize + 1];
        if has_pfx(&jcc.raw, &[0xF2]) {
            return RowVerdict::Next;
        }
        let cond = match jcc.id {
            X86_INS_JNE => "=",
            X86_INS_JE => "<>",
            X86_INS_JB => ">=",
            X86_INS_JAE => "<",
            X86_INS_JBE => ">",
            X86_INS_JA => "<=",
            _ => return RowVerdict::Next,
        };
        if jcc.raw.len() != 2 || jcc.reloc || jcc.branch_target.is_none() {
            return RowVerdict::Next;
        }
        let layout = self.ctx.table_layouts.get(&base);
        let var = self.ctx.variables.get(&base);
        if layout.is_none_or(|layout| layout.1 != 1 || layout.2 != "byte")
            || var.is_none_or(|var| var.1 != "table")
        {
            return RowVerdict::Next;
        }
        let var = var.unwrap();
        let name = if self.ctx.local_tables.contains(&base) {
            var.0.clone()
        } else {
            format!("{}{}", self.ctx.prefix, var.0)
        };
        let index = if adjust == 0 {
            entry.0.clone()
        } else {
            format!("{} + {adjust}", entry.0)
        };
        let cond_text =
            format!("{name}[{index}] {cond} {}", cmp_ins.raw[4]);
        // Zero extension bounds a Byte index without a counted loop.
        // Permit a nested distant goto only when its short skip rejoins
        // the outer table guard (tests/native_biased_byte_exit.rs).
        let count = layout.unwrap().0;
        let bounded = adjust > 0 && if widened {
            adjust + i64::from(u8::MAX) < count && jcc.branch_target
                .and_then(|target| self.by_addr.get(&target))
                .is_some_and(|&join| {
                    if join < loadpos + 4 {
                        return false;
                    }
                    let skip = &self.insns[join as usize - 2];
                    let jump = &self.insns[join as usize - 1];
                    !skip.reloc && !jump.reloc && skip.raw == [0x75, 3]
                        && skip.branch_target == jcc.branch_target
                        && jump.raw.first() == Some(&0xe9)
                        && jump.branch_target.is_some_and(|dest| {
                            dest - jump.end() > 127
                                && (dest == self.ctx.body_end || self.by_addr.contains_key(&dest))
                        })
                })
        } else {
            s1a::biased_byte_bound(&self.insns, pos as usize, loadpos as usize, depth, adjust)
                .is_some_and(|limit| limit < count)
        };
        let length: i64 = self.insns[pos as usize..(loadpos + 2) as usize]
            .iter()
            .map(|i| i.raw.len() as i64)
            .sum();
        let got = (
            (if bounded { "biased_table" } else { "table" }).to_string(),
            0,
            0,
            true,
            1,
            jcc.mnemonic.clone(),
            jcc.branch_target.unwrap(),
            length,
        );
        // A direct Word index can guard a block ending in Exit. Keep
        // the JNE destination outside the block, even for a shared join.
        let exit_ok = loadpos == pos + 1 && entry.1 == "word" && jcc.id == X86_INS_JNE
            && self.by_addr.get(&got.6).is_some_and(|&join| {
                if join <= loadpos + 2 {
                    return false;
                }
                let last = &self.insns[join as usize - 1];
                !last.reloc && matches!(last.raw.as_slice(), [0xeb, _] | [0xe9, _, _])
                    && last.branch_target == Some(self.ctx.body_end)
                    && !s1a::shortenable_jump(last)
            });
        match self.commit_cond_scoped(Some(got), pos, Some(&cond_text), exit_ok, false) {
            Some(stop) => RowVerdict::Commit(stop),
            None => RowVerdict::Next,
        }
    }

    /// Twin of `attempt_open`: Reset/Rewrite(f).
    pub fn attempt_open(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let mut size = None;
        let mut iminus = false;
        let mut hit =
            s1a::reset_rewrite_call(&self.insns, pos, &self.helper_names);
        if hit.is_none() {
            let sized = s1a::reset_rewrite_sized_call(
                &self.insns,
                pos,
                &self.helper_names,
            );
            if let Some((file_off, is_rewrite, size_out, byte_length)) =
                sized
            {
                size = Some(size_out);
                hit = Some((file_off, is_rewrite, byte_length));
            }
        }
        if hit.is_none() {
            let unchecked = s1a::reset_rewrite_unchecked(
                &self.insns,
                pos,
                &self.helper_names,
            );
            if let Some((file_off, is_rewrite, byte_length)) = unchecked {
                hit = Some((file_off, is_rewrite, byte_length));
                iminus = true;
            }
        }
        let Some((file_off, is_rewrite, byte_length)) = hit else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let mut file_name =
            s1b_help::text_file_name(&self.ctx, file_off);
        if file_name.is_none() {
            file_name = s1b_help::untyped_file_name(&self.ctx, file_off);
        }
        if stop.is_none()
            || file_name.is_none()
            || self.standard_files.contains(&file_off)
        {
            return RowVerdict::Abort;
        }
        let name = if is_rewrite { "Rewrite" } else { "Reset" };
        // A typed file has its record size from its declaration.
        let typed = self.ctx.variables.get(&file_off).is_some_and(|entry| entry.1.starts_with("typed:"));
        let statement = match size {
            Some(size) if !typed => {
                format!("  {name}({}, {size});", file_name.unwrap())
            }
            _ => format!("  {name}({});", file_name.unwrap()),
        };
        let lines = if size.is_some() || iminus {
            self.ctx.i_minus.push(true);
            if self.ctx.io_bare {
                vec![statement]
            } else {
                vec![
                    "  {$I-}".to_string(),
                    statement,
                    "  {$I+}".to_string(),
                ]
            }
        } else {
            vec![statement]
        };
        let stop = stop.unwrap();
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.found.flats.insert(first_addr, (end, lines));
        RowVerdict::Commit(stop)
    }

    /// Word-indexed Integer updates.
    fn word_field_update(&self, pos: i64, counter: crate::m1::Counter4, factor: i64)
        -> Option<(String, i64)>
    {
        let rows = self.insns.get(pos as usize..)?;
        if counter.1 != "local" || factor < 5 || factor % 2 == 0
            || rows[0].raw.first() != Some(&0xb8) || rows.get(5)?.raw != [0x8b, 0xc8]
            || s1b_help::counter_kind(&self.ctx, counter.0, counter.1, counter.2)?.as_str() != "word"
        {
            return None;
        }
        let index = s1b_help::ifield_counter_text(&self.ctx, &s1b_help::IfieldCounter::Flat(
            counter.0.into(), counter.1.into(), counter.2, counter.3,
        ))?;
        let field = |raw: &[u8], opcode: [u8; 2]| {
            let disp = i64::from(u16::from_le_bytes(raw.strip_prefix(&opcode)?.try_into().ok()?));
            if s1b_help::ifield_kind(&self.ctx, factor, disp, 2)? != "integer" {
                return None;
            }
            s1b_help::record_field_ref(&self.ctx, &index, factor, disp, 2)
                .filter(|name| name.contains(&format!("[{index}].")))
        };
        let repeated = |start: usize, count: usize| {
            rows[..count].iter().zip(&rows[start..start + count]).all(|(a, b)| a.raw == b.raw)
        };
        let (statement, read, count) = match (rows[3].raw.as_slice(), rows[4].raw.as_slice()) {
            (read, [0x05, lo, hi]) => {
                let dest = field(read, [0x8b, 0x85])?;
                let value = i16::from_le_bytes([*lo, *hi]);
                if value <= 0 { return None; }
                (format!("  {dest} := {dest} + {value};"), read, 10)
            }
            ([0xb8, lo, hi], mul) => {
                let body = rows.get(12..22)?;
                let read = rows[9].raw.as_slice();
                let dest = field(read, [0x8b, 0x85])?;
                let src = field(mul, [0xf7, 0xa5])?;
                let scale = u16::from_le_bytes([*lo, *hi]);
                let skip = body.iter().map(|i| i.raw.len()).sum::<usize>();
                if !(3..=32767).contains(&scale) || scale.is_power_of_two()
                    || rows[10].raw != [0x3b, 0xc1] || rows[11].raw != [0x7e, skip as u8]
                    || !repeated(12, 9)
                {
                    return None;
                }
                let rhs = format!("{scale} * {src}");
                (format!("  if {dest} > {rhs} then {dest} := {rhs};"), read, 22)
            }
            _ => return None,
        };
        let window = rows.get(..count)?;
        if !repeated(6, 3) || window.last()?.raw != [0x89, 0x8d, read[2], read[3]]
            || window.iter().any(|i| i.reloc)
            || window[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
            || statement.len() > crate::s1b::STATEMENT_CAP
        {
            return None;
        }
        let length = window.iter().map(|i| i.raw.len() as i64).sum();
        Some((statement, self.take(pos, length)?))
    }

    /// CX holds either the widened byte or just the final result.
    fn nested_field_update(&self, pos: i64, start: usize) -> Option<(i64, String)> {
        let v = &self.insns;
        let p = pos as usize;
        let (inner, factor, disp, 2, length) =
            crate::m1::scaled_word_field(v, start as i64)?
        else {
            return None;
        };
        let crate::m1::ScaledInner::Ifield(
            ("counter", "local", key, 0), stride, offset,
        ) = inner else {
            return None;
        };
        let end = start + length as usize;
        let repeat = end + 2;
        let limit = repeat + length as usize;
        let span = v.get(p..limit)?;
        let [lo, hi] = (disp as u16).to_le_bytes();
        if v[end + 1].raw[..] != [0x8b, 0xc8]
            || v[end - 1].raw[..] != [0x8b, 0x85, lo, hi]
            || v[limit - 1].raw[..] != [0x89, 0x8d, lo, hi]
            || span.iter().any(|i| i.reloc)
            || span[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
            || (0..length as usize - 1).any(|k| v[start + k].raw != v[repeat + k].raw)
            || s1a::index_counter_load(&v[start])? != ("local", key, 1)
            || self.ctx.frame_locals.get(&key)?.1 != "byte"
            || s1b_help::ifield_kind(&self.ctx, stride, offset, 2)? != "integer"
            || s1b_help::ifield_kind(&self.ctx, factor, disp, 2)? != "integer"
        {
            return None;
        }
        let part = s1b_help::IfieldPart {
            counter: s1b_help::IfieldCounter::from_scaled(&inner),
            factor,
            disp,
            width: 2,
        };
        let field = s1b_help::indexed_field_text(&self.ctx, &part)?;
        let raw = v[end].raw.as_slice();
        let (op, delta) = if start != p {
            let ("local", depth, 1) = s1a::index_counter_load(&v[p])? else {
                return None;
            };
            let (delta, kind) = self.ctx.frame_locals.get(&depth)?;
            if kind != "byte" || v[p + 1].raw != [0x30, 0xe4] || raw != [0x2b, 0xc1] {
                return None;
            }
            ("-", delta.clone())
        } else if let [0x2d, lo, hi] = raw {
            let value = i16::from_le_bytes([*lo, *hi]);
            if value <= 0 {
                return None;
            }
            ("-", value.to_string())
        } else {
            let offset = match raw {
                [_, 0x46, d] => *d as i8 as i64,
                [_, 0x86, lo, hi] => i16::from_le_bytes([*lo, *hi]) as i64,
                _ => return None,
            };
            if offset >= 0 || !matches!(raw[0], 0x03 | 0x2b) {
                return None;
            }
            let delta = s1b_help::word_signed_text(&self.ctx, "frame", offset, "integer")?;
            (if raw[0] == 0x03 { "+" } else { "-" }, delta)
        };
        let line = format!("  {field} := {field} {op} {delta};");
        if field.contains(" - 1") || line.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        let stop = self.take(pos, span.iter().map(|i| i.raw.len() as i64).sum())?;
        Some((stop, line))
    }

    // DX survives the two shifts used to scale a second byte local.
    fn local_dx_field(&self, pos: usize, opcode: [u8; 2]) -> Option<String> {
        let code = self.insns.get(pos..pos + 6)?;
        let ("local", depth, 1) = s1a::index_counter_load(&code[0])? else {
            return None;
        };
        let (index, kind) = self.ctx.frame_locals.get(&depth)?;
        let access = &code[5].raw;
        if kind != "byte"
            || code[1].raw != [0x30, 0xe4]
            || code[2].raw != [0x8b, 0xf8]
            || code[3].raw != [0xd1, 0xe7]
            || code[4].raw != code[3].raw
            || access.len() != 4
            || access[..2] != opcode
            || code.iter().any(|i| i.reloc)
        {
            return None;
        }
        let base = i64::from(u16::from_le_bytes([access[2], access[3]]));
        s1b_help::record_field_ref(&self.ctx, index, 4, base, 2)
    }

    // A value parameter survives in DX while the byte index is scaled in DI.
    fn param_dx_store(&self, pos: i64) -> Option<(i64, String)> {
        let start = pos as usize;
        let rows = self.insns.get(start..start + 7)?;
        let [0x8b, 0x56, offset @ 1..=127] = rows[0].raw.as_slice() else { return None };
        let (source, slot) = s1b_help::value_param(&self.ctx, i64::from(*offset))?;
        if rows[0].reloc || slot.size != 2 || slot.typename != "Word"
            || rows[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        let target = self.local_dx_field(start + 1, [0x89, 0x95])?;
        let statement = format!("  {target} := {source};");
        if target.contains(" - ") || statement.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        let stop = self.take(pos, insn_end(&rows[6]) - rows[0].addr)?;
        Some((stop, statement))
    }

    // The same nested address can feed a local, a word push or a zero store.
    // Match each independently: an intervening call can change the index.
    fn nested_word_use(
        &self, pos: i64, inner: &crate::m1::ScaledInner, factor: i64, end: i64,
    ) -> Option<(i64, String)> {
        let crate::m1::ScaledInner::Ifield(("counter", "local", key, 0), _, _) = inner
            else { return None };
        let v = &self.insns;
        if s1a::index_counter_load(&v[pos as usize])? != ("local", *key, 1)
            || self.ctx.frame_locals.get(key)?.1 != "byte"
        {
            return None;
        }
        let tail = v.get(end as usize..)?;
        let (disp, call, stop) = match tail.first()?.raw.as_slice() {
            [0x8b, 0x85, lo, hi] => {
                let span = v.get(pos as usize..end as usize + 2)?;
                let depth = self.frame_disp(end + 1, 0x89, 0)?;
                let (name, kind) = self.ctx.frame_locals.get(&depth)?;
                if kind != "integer" || span.iter().any(|i| i.reloc)
                    || span[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
                {
                    return None;
                }
                let base = i64::from(u16::from_le_bytes([*lo, *hi]));
                let field = self.nested_integer_field(pos, inner, factor, base)?;
                let line = format!("  {name} := {field};");
                if line.len() > crate::s1b::STATEMENT_CAP {
                    return None;
                }
                let length = span.iter().map(|i| i.raw.len() as i64).sum();
                return Some((self.take(pos, length)?, line));
            }
            [0x31, 0xc0] => {
                let [0x89, 0x85, lo, hi] = tail.get(1)?.raw.as_slice() else { return None };
                (u16::from_le_bytes([*lo, *hi]), None, end + 2)
            }
            [0xff, 0xb5, lo, hi] => {
                let (depth, _) = crate::m1::lea_str_arm(v, end + 1)?;
                let (out, kind) = self.ctx.frame_locals.get(&depth)?;
                let transfer = tail.get(4)?;
                if transfer.raw.first() != Some(&0x9a) {
                    return None;
                }
                let target = transfer.far_call?;
                let [arg, dest] = self.ctx.cross_slots.get(&target)?.as_slice() else { return None };
                if kind != "byte" || self.ctx.cross_results.contains_key(&target)
                    || arg.is_link || arg.is_result || arg.is_var || arg.size != 2
                    || !matches!(arg.typename.as_str(), "Word" | "Integer")
                    || dest.is_link || dest.is_result || !dest.is_var
                    || dest.size != 4 || dest.typename != "Byte"
                {
                    return None;
                }
                let name = self.ctx.cross_names.get(&target)?;
                (u16::from_le_bytes([*lo, *hi]), Some((name, out)), end + 5)
            }
            _ => return None,
        };
        let span = v.get(pos as usize..stop as usize)?;
        if span[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
            || span[..span.len() - usize::from(call.is_some())].iter().any(|i| i.reloc)
        {
            return None;
        }
        let field = s1b_help::indexed_field_text(&self.ctx, &s1b_help::IfieldPart {
            counter: s1b_help::IfieldCounter::from_scaled(inner),
            factor, disp: i64::from(disp), width: 2,
        })?;
        let line = match call {
            Some((name, out)) => format!("  {name}({field}, {out});"),
            None => format!("  {field} := 0;"),
        };
        if field.contains(" - 1") || line.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        Some((self.take(pos, span.iter().map(|i| i.raw.len() as i64).sum())?, line))
    }

    /// TPC saves K * T[I].B in CX while recomputing DI for T[I].A.
    fn byte_indexed_product(&self, pos: i64, counter: crate::m1::Counter4, stride: i64)
        -> Option<(String, i64)>
    {
        let ("counter", "local", depth, 0) = counter else { return None };
        let rows = self.insns.get(pos as usize..pos as usize + 14)?;
        let (index, kind) = self.ctx.frame_locals.get(&depth)?;
        if kind != "byte" || s1a::index_counter_load(&rows[0])? != ("local", depth, 1)
            || rows[0].raw.len() != (if depth <= 128 { 3 } else { 4 })
            || rows[2].raw.first() != Some(&0xba) || stride < 5 || stride % 2 == 0
            || rows[7].raw != [0x8b, 0xc8]
            || !rows[..5].iter().zip(&rows[8..13]).all(|(a, b)| a.raw == b.raw)
            || rows.iter().any(|i| i.reloc)
            || rows[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        let (scale, source, _) = s1a::ifield_mul_consumer(rows, 5, 14)?;
        if !rows[6].raw.starts_with(&[0xf7, 0xa5]) || rows[6].raw.len() != 4
            || !(7..=32767).contains(&scale) || scale & (scale - 1) == 0
        {
            return None;
        }
        let &[0x89, 0x8d, lo, hi] = rows[13].raw.as_slice() else { return None };
        let dest = i64::from(u16::from_le_bytes([lo, hi]));
        for (&base, layout) in &self.ctx.record_layouts {
            if layout.stride != stride || !matches!(layout.lo, 0 | 1) {
                continue;
            }
            let origin = base - layout.lo * stride;
            let (src, dst) = (source - origin, dest - origin);
            let integer = |off| layout.fields.iter().any(|(o, k, _)| *o == off && k == "integer");
            if !integer(src) || !integer(dst) {
                continue;
            }
            let name = s1b_help::record_name(&self.ctx, base)?;
            let item = format!("{name}[{index}]");
            let line = format!("  {item}.F{dst:04X} := {scale} * {item}.F{src:04X};");
            if line.len() > crate::s1b::STATEMENT_CAP {
                return None;
            }
            return Some((line, self.take(pos, rows[13].end() - rows[0].addr)?));
        }
        None
    }

    /// Twin of `attempt_ifield_word_read`: `W := T[i].F`.
    pub fn attempt_ifield_word_read(&mut self, pos: i64) -> RowVerdict {
        let total = self.insns.len() as i64;
        if let Some((stop, line)) = self.param_dx_store(pos) {
            self.commit_flat(pos, stop, line);
            return RowVerdict::Commit(stop);
        }
        if pos + 3 < total && self.insns[pos as usize + 2].raw[..] == [0x8b, 0xc8] {
            let Some((stop, line)) = self.nested_field_update(pos, pos as usize + 3) else {
                return RowVerdict::Next;
            };
            self.commit_flat(pos, stop, line);
            return RowVerdict::Commit(stop);
        }
        let start = pos as usize;
        if pos + 12 <= total && self.insns[start].raw.starts_with(&[0x8a]) {
            if let Some(source) = self.local_dx_field(start, [0x8b, 0x95]) {
                let Some(target) = self.local_dx_field(start + 6, [0x89, 0x95]) else {
                    return RowVerdict::Next;
                };
                let statement = format!("  {target} := {source};");
                if statement.len() > crate::s1b::STATEMENT_CAP {
                    return RowVerdict::Next;
                }
                let len = self.insns[start..start + 12].iter().map(|i| i.raw.len() as i64).sum();
                let Some(stop) = self.take(pos, len) else {
                    return RowVerdict::Next;
                };
                self.commit_flat(pos, stop, statement);
                return RowVerdict::Commit(stop);
            }
        }
        let got = std::panic::catch_unwind(|| {
            crate::m1::ifield_scaled(&self.insns, pos, total)
        })
        .ok()
        .flatten();
        let Some((inner, factor, end)) = got else {
            return RowVerdict::Next;
        };
        let crate::m1::ScaledInner::Counter(counter) = inner else {
            if let Some((stop, line)) = self.nested_field_update(pos, start)
                .or_else(|| self.nested_word_use(pos, &inner, factor, end))
            {
                self.commit_flat(pos, stop, line);
                return RowVerdict::Commit(stop);
            }
            return RowVerdict::Next;
        };
        if counter.0 != "counter" {
            return RowVerdict::Next;
        }
        if end + 2 > total {
            return RowVerdict::Next;
        }
        if end == pos + 5 {
            if let Some((statement, stop)) = self.byte_indexed_product(pos, counter, factor) {
                self.commit_flat(pos, stop, statement);
                return RowVerdict::Commit(stop);
            }
        }
        if end == pos + 3 {
            if let Some((statement, stop)) = self.word_field_update(pos, counter, factor) {
                self.commit_flat(pos, stop, statement);
                return RowVerdict::Commit(stop);
            }
        }
        let read = &self.insns[end as usize];
        let dest = &self.insns[end as usize + 1];
        if read.reloc
            || read.id != X86_INS_MOV
            || read.raw.len() != 4
            || read.raw[0] != 0x8b
            || read.raw[1] != 0x85
        {
            return RowVerdict::Next;
        }
        let base = i64::from(read.raw[2]) | (i64::from(read.raw[3]) << 8);
        if dest.reloc || dest.id != X86_INS_MOV {
            return RowVerdict::Next;
        }
        let dst = s1a::widen_operand(&dest.raw, false, false);
        if dst.is_none_or(|dst| dst.0 == "param") {
            return RowVerdict::Next;
        }
        let dst = dst.unwrap();
        let load = s1a::index_counter_load(crate::span::at(&self.insns, pos));
        let widened = load.is_some_and(|load| load.2 == 1);
        let kind = s1b_help::counter_kind(
            &self.ctx,
            counter.0,
            counter.1,
            counter.2,
        );
        let kind = match kind {
            Some(kind)
                if kind == "byte"
                    || kind == "word"
                    || kind == "integer" =>
            {
                kind
            }
            _ => return RowVerdict::Next,
        };
        if (kind == "byte") != widened {
            return RowVerdict::Next;
        }
        let text = s1b_help::ifield_counter_text(
            &self.ctx,
            &s1b_help::IfieldCounter::Flat(
                counter.0.to_string(),
                counter.1.to_string(),
                counter.2,
                counter.3,
            ),
        );
        let Some(text) = text else {
            return RowVerdict::Next;
        };
        let reference =
            s1b_help::record_field_ref(&self.ctx, &text, factor, base, 2);
        let Some(reference) = reference else {
            return RowVerdict::Next;
        };
        let kinds = ["word", "integer"];
        let dname = s1b_help::widen_name(&self.ctx, dst.0, dst.1, &kinds);
        let Some(dname) = dname else {
            return RowVerdict::Next;
        };
        let byte_length: i64 = self.insns[pos as usize..(end + 2) as usize]
            .iter()
            .map(|i| i.raw.len() as i64)
            .sum();
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        let statement = format!("  {dname} := {reference};");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        self.commit_flat(pos, stop, statement);
        RowVerdict::Commit(stop)
    }

    /// TPC widens the length byte from ES:DI to AX before either
    /// saving a bound or comparing it with a word-sized local. Keep
    /// the saved slot explicit: other loops may share its frame space.
    fn pointer_length_use(&mut self, pos: i64) -> Option<i64> {
        let row = self.insns.get(pos as usize..pos as usize + 7)?;
        let field = match row[4].raw.as_slice() {
            [0x26, 0x8a, 0x05] => 0,
            [0x26, 0x8a, 0x45, d @ 1..=127] => i64::from(*d),
            _ => return None,
        };
        if row[5].raw != [0x30, 0xe4] || row.iter().any(|i| i.reloc)
            || !matches!(row[3].raw.as_slice(), [0xc4, 0xbd, _, _])
        {
            return None;
        }
        let index = self.frame_disp(pos, 0x8b, 7)?;
        let (("local", id, 0, 4, base), 4) = crate::m1::ptr_table_arm(&self.insns, pos)? else {
            return None;
        };
        if id != index || !matches!(self.ctx.frame_locals.get(&index)?.1.as_str(), "integer" | "word") {
            return None;
        }
        let name = s1b_help::ptr_table_text(&self.ctx, "local", id, 0, 4, base, field, None)?;
        let op = *row[6].raw.first()?;
        let stop = match op {
            0x89 => pos + 7,
            0x3b => pos + 8,
            _ => return None,
        };
        let depth = self.frame_disp(pos + 6, i64::from(op), 0)?;
        let local = self.ctx.frame_locals.get(&depth)?;
        if !matches!(local.1.as_str(), "integer" | "word")
            || stop > self.insns.len() as i64
            || (pos..stop).any(|k| self.consumed.contains(&k)
                || (k != pos && self.jumpers.contains_key(&self.insns[k as usize].addr)))
        {
            return None;
        }
        if op == 0x89 {
            let line = format!("  {} := Length({name});", local.0);
            if line.len() > crate::s1b::STATEMENT_CAP {
                return None;
            }
            self.commit_flat(pos, stop, line);
        } else {
            let jump = &self.insns[(stop - 1) as usize];
            let body = insn_end(jump);
            let join = jump.branch_target?;
            let header = format!("  if Length({name}) = {} then", local.0);
            if jump.reloc || !matches!(jump.raw.as_slice(), [0x75, _])
                || join <= body || (join != self.ctx.body_end && !self.by_addr.contains_key(&join))
                || header.len() > crate::s1b::STATEMENT_CAP
                || !self.or_chain_ok(pos, stop, body, join, body)
            {
                return None;
            }
            self.found.conds.insert(row[0].addr, (join, header, body));
            self.consumed.extend(pos..stop);
        }
        Some(stop)
    }

    /// Twin of `attempt_ptr_empty`: pointer field empty test.
    pub fn attempt_ptr_empty(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.pointer_length_use(pos) {
            return RowVerdict::Commit(stop);
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let cond = std::panic::catch_unwind(|| {
            s1a::ptr_table_empty_cmp(&self.insns, pos)
        })
        .ok()
        .flatten();
        let Some((part, field, value, count)) = cond else {
            return RowVerdict::Next;
        };
        // The matcher counts instructions. Require the direct DI word
        // index, two shifts, LES and field compare.
        let stop = pos + count;
        let index = if part.0 == "local" {
            self.ctx.frame_locals.get(&part.1)
        } else {
            self.ctx.variables.get(&part.1)
        };
        if value != 0 || count != 5 || field > 127
            || !matches!(self.insns[pos as usize].raw.as_slice(), [0x8b, 0x3e | 0xbe | 0x7e, ..])
            || index.is_none_or(|v| !matches!(v.1.as_str(), "word" | "integer"))
            || stop >= self.insns.len() as i64
            || (pos + 1..=stop).any(|n| self.consumed.contains(&n)
                || self.jumpers.contains_key(&self.insns[n as usize].addr))
        {
            return RowVerdict::Next;
        }
        let side = s1b_help::ptr_table_field(
            &self.ctx,
            part.0,
            part.1,
            part.2,
            part.3,
            part.4,
            field,
        );
        if side.as_ref().is_none_or(|side| side.1 != "string") {
            return RowVerdict::Next;
        }
        let text = side.unwrap().0;
        let jcc = crate::span::at(&self.insns, stop);
        if jcc.reloc
            || !matches!(jcc.raw.as_slice(), [0x74 | 0x75, _])
            || jcc.branch_target.is_none()
        {
            return RowVerdict::Next;
        }
        let then_start = insn_end(jcc);
        if stop + 1 < self.insns.len() as i64
            && (self.insns[stop as usize + 1].id == X86_INS_JMP && !has_pfx(&self.insns[stop as usize + 1].raw, &[0xF2]))
            && !self.insns[stop as usize + 1].reloc
        {
            let jump = &self.insns[stop as usize + 1];
            let join = jump.branch_target;
            let jump_end = insn_end(jump);
            if join.is_none()
                || jcc.branch_target != Some(jump_end)
                || jump.raw.first() != Some(&0xe9)
                || join.is_some_and(|join| join - jump_end <= 122)
                || self.jumpers.contains_key(&jump.addr)
                || self.consumed.contains(&(stop + 1))
            {
                return RowVerdict::Next;
            }
            let join = join.unwrap();
            let rel = if jcc.id == X86_INS_JE && !has_pfx(&jcc.raw, &[0xF2]) { "=" } else { "<>" };
            let header = format!("  if {text} {rel} '' then");
            if header.len() > crate::s1b::STATEMENT_CAP
                || !self.far_then_body_ok(first_addr, jump_end, join)
            {
                return RowVerdict::Next;
            }
            for n in pos..stop + 2 {
                self.consumed.insert(n);
            }
            self.found.conds.insert(first_addr, (join, header, jump_end));
            return RowVerdict::Commit(stop + 2);
        }
        // Taken JE skips another empty test or a string equality
        // on this field.
        if jcc.raw[0] == 0x74 {
            let cur = stop + 1;
            let body = jcc.branch_target.unwrap();
            let Some(&end) = self.by_addr.get(&body) else {
                return RowVerdict::Next;
            };
            if end <= cur || (cur..end).any(|n| self.consumed.contains(&n)) {
                return RowVerdict::Next;
            }
            let last = &self.insns[(end - 1) as usize];
            let Some(join) = last.branch_target else {
                return RowVerdict::Next;
            };
            if last.reloc || last.raw.first() != Some(&0x75) || join <= body
                || (join != self.ctx.body_end && !self.by_addr.contains_key(&join))
                || !self.or_chain_ok(pos, end, body, join, body)
            {
                return RowVerdict::Next;
            }
            let rhs = if let Some((key, offset, imm, size)) =
                s1a::ptr_table_empty_cmp(&self.insns, cur)
            {
                if key != part || imm != 0 || offset > 127 || size != count
                    || cur + size + 1 != end
                    || self.insns[cur as usize].raw != self.insns[pos as usize].raw
                {
                    return RowVerdict::Next;
                }
                let Some(name) = s1b_help::ptr_table_text(
                    &self.ctx, key.0, key.1, key.2, key.3, key.4, offset, None,
                ) else {
                    return RowVerdict::Next;
                };
                format!("({name} = '')")
            } else {
                let Some((left, right, target, size, rel)) =
                    s1a::str_pair_cmp(&self.insns, cur, &self.helper_names)
                else {
                    return RowVerdict::Next;
                };
                if target != join || rel != "=" || self.take(cur, size) != Some(end)
                    || self.operand_side_text(&left).as_deref() != Some(text.as_str())
                {
                    return RowVerdict::Next;
                }
                let Some(name) = self.operand_side_text(&right) else {
                    return RowVerdict::Next;
                };
                format!("({text} = {name})")
            };
            let header = s1a::fold_call(
                "  if ", &[format!("({text} = '')"), rhs], " then", " or",
                100, crate::s1b::STATEMENT_CAP as i64,
            );
            if header.iter().any(|line| line.len() > crate::s1b::STATEMENT_CAP) {
                return RowVerdict::Next;
            }
            self.consumed.extend(pos..end);
            self.found.ors.insert(first_addr, (body, join, header));
            return RowVerdict::Commit(end);
        }
        let join = jcc.branch_target.unwrap();
        if join <= then_start
            || (join != self.ctx.body_end && !self.by_addr.contains_key(&join))
            || !self.or_chain_ok(pos, stop + 1, then_start, join, then_start)
        {
            return RowVerdict::Next;
        }
        let header = format!("  if {text} = '' then");
        if header.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        for n in pos..stop + 1 {
            self.consumed.insert(n);
        }
        let jcc_end = insn_end(&self.insns[stop as usize]);
        self.found.conds.insert(first_addr, (join, header, jcc_end));
        RowVerdict::Commit(stop + 1)
    }

    /// Twin of `attempt_repeat_arith`: computed repeat exit.
    pub fn attempt_repeat_arith(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let total = self.insns.len() as i64;
        let mut tests = Vec::new();
        let mut top = -1;
        let mut nbytes = 0;
        let mut p = pos;
        loop {
            if p + 3 >= total {
                break;
            }
            let got = std::panic::catch_unwind(|| {
                s1a::arith_test(&self.insns, p)
            })
            .ok()
            .flatten();
            let Some(got) = got else {
                break;
            };
            let target = got.5;
            let length = got.6;
            let jins = &self.insns[(p + 3) as usize];
            if jins.raw.len() != 2 || target >= jins.addr {
                break;
            }
            if top < 0 {
                top = target;
            } else if target != top {
                break;
            }
            let text = s1a::arith_cond_text(
                got,
                &self.variables_hm,
                &self.ctx.prefix,
                false,
            );
            if text.is_none() {
                break;
            }
            tests.push(text.unwrap());
            nbytes += length;
            p += 4;
        }
        if tests.is_empty() {
            return RowVerdict::Next;
        }
        let stop = self.take(pos, nbytes);
        let mut ok = stop.is_some();
        let mut statement = String::new();
        if ok {
            if tests.len() == 1 {
                statement = format!("  until {};", tests[0]);
            } else {
                let header = s1a::fold_call(
                    "  until ",
                    &tests
                        .iter()
                        .map(|text| format!("({text})"))
                        .collect::<Vec<_>>(),
                    ";",
                    " and",
                    100,
                    crate::s1b::STATEMENT_CAP as i64,
                );
                if header.iter().any(|line| {
                    line.len() > crate::s1b::STATEMENT_CAP
                }) {
                    ok = false;
                } else {
                    statement = header.join("\n");
                }
            }
        }
        if ok {
            let stop = stop.unwrap();
            let end = insn_end(&self.insns[(stop - 1) as usize]);
            if self.loop_ok(top, pos, end) {
                for n in pos..stop {
                    self.consumed.insert(n);
                }
                self.found.repeats.insert(first_addr, (top, end, statement));
                return RowVerdict::Commit(stop);
            }
        }
        RowVerdict::Next
    }

    /// Unit functions reserve the byte at BP-1 before copying value strings.
    fn boolean_result_name(&self) -> Option<&str> {
        if !self.ctx.bundle_rows || self.ctx.main_body
            || self.ctx.funct.as_deref() != Some("Boolean")
            || self.ctx.frame_locals.contains_key(&1)
        {
            return None;
        }
        let start = self.ctx.spans.iter().filter(|&&s| s <= self.ctx.body_start).max()?;
        self.ctx.entries.get(&self.ctx.paragraph)?.get(start).map(String::as_str)
    }

    /// Twin of `attempt_byte_const`: byte constant stores.
    pub fn attempt_byte_const(&mut self, pos: i64) -> RowVerdict {
        let first = crate::span::at(&self.insns, pos);
        // A Byte value occupies one stack word, but assignment only
        // writes its low byte. Leave negative displacements to locals.
        if let &[0xc6, 0x46, disp @ 1..=127, value] = first.raw.as_slice() {
            if first.reloc {
                return RowVerdict::Next;
            }
            let Some((name, slot)) = s1b_help::value_param(&self.ctx, i64::from(disp)) else {
                return RowVerdict::Next;
            };
            if slot.size != 2 || slot.typename != "Byte" {
                return RowVerdict::Next;
            }
            self.commit_flat(pos, pos + 1, format!("  {name} := {value};"));
            return RowVerdict::Commit(pos + 1);
        }
        let bhit = std::panic::catch_unwind(|| {
            s1a::byte_const_assign(first)
        })
        .ok()
        .flatten();
        if bhit.is_none() {
            let frame_hit = std::panic::catch_unwind(|| {
                s1a::frame_byte_const(first)
            })
            .ok()
            .flatten();
            let Some((depth, value, _)) = frame_hit else {
                return RowVerdict::Next;
            };
            let private_result;
            let (name, kind) = if let Some((name, kind)) = self.ctx.frame_locals.get(&depth) {
                (name.as_str(), kind.as_str())
            } else if depth == 1 && first.raw.len() == 4 && self.ctx.funct.as_deref() == Some("Byte") {
                let Some(name) = self.unit_result_name(pos, "Byte") else { return RowVerdict::Skip };
                self.commit_flat(pos, pos + 1, format!("  {name} := {value};"));
                return RowVerdict::Commit(pos + 1);
            } else if depth == 1 && value <= 1 && first.raw.len() == 4 {
                if let Some(name) = self.boolean_result_name() {
                    (name, "boolean")
                } else if self.ctx.bundle_rows && self.ctx.g_plus && !self.ctx.main_body {
                    private_result = self.unit_result_name(pos, "Boolean");
                    let Some(name) = private_result.as_deref() else { return RowVerdict::Skip };
                    (name, "boolean")
                } else {
                    return RowVerdict::Skip;
                }
            } else {
                return RowVerdict::Skip;
            };
            let statement = if kind == "string" && value == 0 {
                format!("  {name} := '';")
            } else if kind == "char" && self.ctx.compose {
                // A Char local of a program procedure, such as one that
                // receives `ReadKey`.
                format!("  {name} := {};", s1a::char_literal(value))
            } else if kind == "byte" || kind == "boolean" {
                let text = if kind == "boolean" {
                    if value != 0 { "True" } else { "False" }.to_string()
                } else {
                    format!("{value}")
                };
                format!("  {name} := {text};")
            } else {
                return RowVerdict::Skip;
            };
            let first_addr = first.addr;
            let end = insn_end(first);
            self.found.flats.insert(first_addr, (end, vec![statement]));
            self.consumed.insert(pos);
            return RowVerdict::Commit(pos + 1);
        }
        let (offset, value) = bhit.unwrap();
        let record = s1b_help::record_field_at(&self.ctx, offset);
        if let Some((target, kind, _)) = record {
            let statement = if kind == "string" && value == 0 {
                format!("  {target} := '';")
            } else if kind == "byte" {
                format!("  {target} := {value};")
            } else {
                return RowVerdict::Skip;
            };
            let first_addr = first.addr;
            let end = insn_end(first);
            self.found.flats.insert(first_addr, (end, vec![statement]));
            self.consumed.insert(pos);
            return RowVerdict::Commit(pos + 1);
        }
        let variable = self.ctx.variables.get(&offset).cloned();
        if value == 0
            && variable.as_ref().is_some_and(|entry| entry.1 == "string")
        {
            let statement = format!(
                "  {} := '';",
                s1b_help::var_text(&self.ctx, offset, &variable.unwrap())
            );
            let first_addr = first.addr;
            let end = insn_end(first);
            self.found.flats.insert(first_addr, (end, vec![statement]));
            self.consumed.insert(pos);
            return RowVerdict::Commit(pos + 1);
        }
        let target = s1b_help::byte_target(&self.ctx, offset);
        if target.is_none() {
            return RowVerdict::Skip;
        }
        let statement = format!("  {} := {value};", target.unwrap());
        let first_addr = first.addr;
        let end = insn_end(first);
        self.found.flats.insert(first_addr, (end, vec![statement]));
        self.consumed.insert(pos);
        RowVerdict::Commit(pos + 1)
    }

    /// Twin of `attempt_local_repeat_or`: local or-repeat exit.
    pub fn attempt_local_repeat_or(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let total = self.insns.len() as i64;
        let mut rungs = Vec::new();
        let mut cur = pos;
        let mut top = None;
        let mut near = false;
        while cur < total && rungs.len() <= 16 {
            let got = std::panic::catch_unwind(|| {
                s1a::local_cmp_cond(&self.insns, cur)
            })
            .ok()
            .flatten();
            let Some(got) = got else {
                break;
            };
            let stop_i = self.take(cur, got.7);
            let Some(stop_i) = stop_i else {
                return RowVerdict::Next;
            };
            let owned = (
                got.0.to_string(),
                got.1,
                got.2,
                got.3,
                got.4,
                got.5,
                got.6,
                got.7,
            );
            if got.6 < first_addr {
                top = Some(got.6);
                rungs.push((owned, stop_i));
                break;
            }
            // A distant loop head needs a near back edge. The final
            // comparison then branches to the exit like every earlier one.
            if self.ctx.g_plus && !rungs.is_empty() && self.insns.get(stop_i as usize).is_some_and(|back| {
                matches!(back.raw.as_slice(), [0xe9, _, _]) && got.6 == back.end()
                    && back.branch_target.is_some_and(|addr| addr < first_addr && self.found.flats.contains_key(&addr))
                    && !s1a::shortenable_jump(back) && self.far_span(pos, stop_i + 1).is_some()
                    && self.take(pos, back.end() - first_addr) == Some(stop_i + 1)
            }) {
                top = self.insns[stop_i as usize].branch_target;
                near = true;
                rungs.push((owned, stop_i + 1));
                break;
            }
            rungs.push((owned, stop_i));
            cur = stop_i;
        }
        if top.is_none() || rungs.len() < 2 {
            return RowVerdict::Next;
        }
        let top = top.unwrap();
        let stop = rungs[rungs.len() - 1].1;
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        if rungs[..rungs.len() - 1].iter().any(|(got, _)| got.6 != end) {
            return RowVerdict::Next;
        }
        let mut parts = Vec::new();
        for (got, after) in &rungs {
            let entry = match self.ctx.frame_locals.get(&got.1) {
                Some(entry) => entry.clone(),
                None => return RowVerdict::Next,
            };
            if near && (entry.1 != "byte" || got.4 != 0 || (got.1 <= 128) != (got.7 == 6)) {
                return RowVerdict::Next;
            }
            let mut single = HashMap::with_capacity(1);
            single.insert(got.1, entry);
            let text = if !near && *after == stop {
                s1a::if_cond_text(got.clone(), &single, "")
            } else {
                s1a::or_rung_text(got.clone(), &single, "")
            };
            if text.is_none() {
                return RowVerdict::Next;
            }
            parts.push(format!("({})", text.unwrap()));
        }
        let header = s1a::fold_call(
            "  until ",
            &parts,
            ";",
            " or",
            100,
            crate::s1b::STATEMENT_CAP as i64,
        );
        if header.iter().any(|line| line.len() > crate::s1b::STATEMENT_CAP) {
            return RowVerdict::Next;
        }
        if !self.loop_ok(top, pos, end) {
            return RowVerdict::Next;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found.repeats.insert(first_addr, (top, end, header.join("\n")));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_bool_call_if`: `if F(args) then`.
    pub fn attempt_bool_call_if(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let got = self.resolve_bool_call(pos);
        let Some((_, args, byte_length, declarable, callee, crossed)) =
            got
        else {
            return RowVerdict::Next;
        };
        let call_stop = self.take(pos, byte_length);
        if call_stop.is_none_or(|stop| stop + 1 >= self.insns.len() as i64)
        {
            return RowVerdict::Next;
        }
        let call_stop = call_stop.unwrap();
        let test = &self.insns[call_stop as usize];
        let jump = &self.insns[call_stop as usize + 1];
        if test.raw != [0x08, 0xc0]
            || test.reloc
            || jump.reloc
            || jump.raw.len() != 2
            || ((jump.id != X86_INS_JE || has_pfx(&jump.raw, &[0xF2])) && (jump.id != X86_INS_JNE || has_pfx(&jump.raw, &[0xF2])))
            || jump.branch_target.is_none()
        {
            return RowVerdict::Next;
        }
        let total = byte_length
            + test.raw.len() as i64
            + jump.raw.len() as i64;
        let stop = self.take(pos, total);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        let join = jump.branch_target.unwrap();
        let is_jne = jump.id == X86_INS_JNE && !has_pfx(&jump.raw, &[0xF2]);
        let header_stop = insn_end(&self.insns[(stop - 1) as usize]);
        if join <= header_stop {
            return RowVerdict::Next;
        }
        let scoped = s1a::check_then_body(
            &self.insns,
            pos,
            stop - pos,
            join,
            self.ctx.body_end,
            &self.by_addr,
            &self.label_addrs,
            &self.jumpers,
            false,
            true,
        );
        let goto = scoped.is_none().then(|| self.bool_call_goto(pos, stop, join)).flatten();
        if scoped.is_none() && goto.is_none() {
            return RowVerdict::Next;
        }
        let arg_refs: Vec<(&str, i64, i64)> = args
            .iter()
            .map(|(kind, pushes, start)| {
                (kind.as_str(), *pushes, *start)
            })
            .collect();
        let call_text =
            self.render_bool_call(&callee, &arg_refs, &declarable);
        if call_text.is_none() {
            return RowVerdict::Next;
        }
        let mut call_text = call_text.unwrap();
        if is_jne {
            call_text = format!("not {call_text}");
        }
        if let Some(target) = goto {
            let tail = if target == self.ctx.body_end { "Exit;".to_owned() } else { format!("goto L{target:04X};") };
            let statement = format!("  if {call_text} then {tail}");
            if statement.len() > crate::s1b::STATEMENT_CAP {
                return RowVerdict::Next;
            }
            self.consumed.extend(pos..=stop);
            self.found.gotos.insert(first_addr, (target, statement, join));
            if let Some(crossed) = crossed {
                self.found.crossed.insert(crossed);
            }
            return RowVerdict::Commit(stop + 1);
        }
        let statement = format!("  if {call_text} then");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        if self.cond_crossed(first_addr, join) {
            return RowVerdict::Next;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found.conds.insert(first_addr, (join, statement, header_stop));
        if let Some(crossed) = crossed {
            self.found.crossed.insert(crossed);
        }
        RowVerdict::Commit(stop)
    }

    /// The target of `if F then goto L`, where the then-part is only the
    /// jump back to a statement. TPC compiles `L: if not F then goto L` and
    /// `while not F do` alike (cases R3 and R4).
    fn bool_call_goto(&self, pos: i64, stop: i64, join: i64) -> Option<i64> {
        let jump = self.insns.get(stop as usize).filter(|_| self.ctx.compose)?;
        let first_addr = self.insns[pos as usize].addr;
        let target = jump.branch_target?;
        if jump.reloc || jump.id != X86_INS_JMP || has_pfx(&jump.raw, &[0xF2]) || insn_end(jump) != join
            || self.jumpers.contains_key(&jump.addr) || self.consumed.contains(&stop)
        {
            return None;
        }
        let statement = target == first_addr || self.found.flats.contains_key(&target)
            || self.found.conds.contains_key(&target) || self.found.ors.contains_key(&target);
        let short = (target - join).abs() <= 127;
        (target <= first_addr && statement && short == (jump.raw.first() == Some(&0xeb))).then_some(target)
    }

    fn guarded_delete_loop(&self, start: i64, stop: i64) -> bool {
        let Some(run) = self.insns.get(start as usize..stop as usize + 3) else {
            return false;
        };
        let [load, _, skip, top, chr, jne, .., reload, check, back] = run else {
            return false;
        };
        if load.raw != top.raw || load.raw != reload.raw
            || !skip.raw.starts_with(&[0x76]) || skip.branch_target != Some(insn_end(back))
            || !chr.raw.starts_with(&[0x26, 0x80, 0x7d, 1]) || chr.raw.len() != 5
            || check.raw != chr.raw || jne.branch_target != Some(reload.addr)
            || !back.raw.starts_with(&[0x74]) || back.branch_target != Some(top.addr)
            || run[..3].iter().chain(&run[run.len() - 3..]).any(|i| i.reloc)
            || run.windows(2).any(|p| insn_end(&p[0]) != p[1].addr)
            || self.take(start, insn_end(back) - load.addr) != Some(stop + 3)
        {
            return false;
        }
        run[1..].iter().all(|i| {
            let origins = self.jumpers.get(&i.addr).map(Vec::as_slice).unwrap_or_default();
            if i.addr == top.addr {
                origins == [back.addr]
            } else if i.addr == reload.addr {
                origins == [jne.addr]
            } else {
                origins.is_empty()
            }
        })
    }

    // The guard keeps ES:DI live for both the destination and Length.
    fn delete_last_character(&mut self, pos: i64, slot: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let [load, cmp, skip, es, di, length, widen, push, count, call, next, ..] = code else { return None };
        if !self.ctx.g_plus || cmp.raw != [0x26, 0x80, 0x3d, 0]
            || !matches!(skip.raw.as_slice(), [0x74, _]) || es.raw != [6] || di.raw != [0x57]
            || length.raw != [0x26, 0x8a, 5] || widen.raw != [0x30, 0xe4] || push.raw != [0x50]
            || count.raw != [0x6a, 1] || !self.is_helper(call, "str_delete")
            || load.raw.len() == 4 && slot <= 127 { return None; }
        let name = s1b_help::far_string_param(&self.ctx, slot, true)?;
        let (counter, last, stop) = match next.raw.as_slice() {
            [0xfe, 0x4e, d] if *d >= 128 => {
                let (local, kind) = self.ctx.frame_locals.get(&-i64::from(*d as i8))?;
                if kind != "byte" { return None; }
                (local.clone(), next, pos + 11)
            }
            [0x8b, 0x7e, 4] if self.has_link() => {
                let dec = code.get(11)?;
                let [0x36, 0xfe, operand @ ..] = dec.raw.as_slice() else { return None };
                if !matches!(operand.first(), Some(0x4d | 0x8d)) { return None; }
                let (local, kind) = self.outer_local(crate::far_record::disp(operand)?)?;
                if kind != "byte" { return None; }
                (local, dec, pos + 12)
            }
            _ => return None,
        };
        if skip.branch_target != Some(last.end()) || self.take_rtl(pos, last.end() - load.addr)? != stop
            || code[1..(stop - pos) as usize].iter().any(|i| self.jumpers.contains_key(&i.addr)
                || self.label_addrs.contains(&i.addr)) { return None; }
        let lines = vec![format!("  if Length({name}) <> 0 then begin"),
            format!("    Delete({name}, Length({name}), 1);"), format!("    Dec({counter});"), "  end;".into()];
        self.found.flats.insert(load.addr, (last.end(), lines));
        self.consumed.extend(pos..stop);
        Some(stop)
    }

    pub fn attempt_if_delete(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.local_row_operation(pos) {
            return RowVerdict::Commit(stop);
        }
        let first = crate::span::at(&self.insns, pos);
        if first.id != X86_INS_LES
            || first.reloc
            || pos + 3 >= self.insns.len() as i64
        {
            return RowVerdict::Next;
        }
        let mut slot = None;
        if first.raw.len() == 3
            && first.raw[0] == 0xc4
            && first.raw[1] == 0x7e
        {
            let disp = i64::from(first.raw[2] as i8);
            if disp > 0 {
                slot = Some(disp);
            }
        } else if first.raw.len() == 4
            && first.raw[0] == 0xc4
            && first.raw[1] == 0xbe
        {
            let disp = i64::from(i16::from_le_bytes([
                first.raw[2],
                first.raw[3],
            ]));
            if disp > 0 {
                slot = Some(disp);
            }
        }
        let Some(slot) = slot else {
            return RowVerdict::Next;
        };
        if let Some(stop) = self.guarded_append(pos, slot).or_else(|| self.delete_last_character(pos, slot)) {
            return RowVerdict::Commit(stop);
        }
        let start = pos;
        let pos = if self.insns[pos as usize + 1].raw == [0x26, 0x80, 0x3d, 0] {
            if pos + 6 >= self.insns.len() as i64 {
                return RowVerdict::Next;
            }
            pos + 3
        } else {
            pos
        };
        let cmp_ins = &self.insns[pos as usize + 1];
        let jne = &self.insns[pos as usize + 2];
        if cmp_ins.reloc
            || jne.reloc
            || (jne.id != X86_INS_JNE || has_pfx(&jne.raw, &[0xF2]))
            || jne.raw.len() != 2
            || jne.branch_target.is_none()
        {
            return RowVerdict::Next;
        }
        if cmp_ins.raw.len() != 5
            || cmp_ins.raw[0] != 0x26
            || cmp_ins.raw[1] != 0x80
            || cmp_ins.raw[2] != 0x7d
        {
            return RowVerdict::Next;
        }
        let index = cmp_ins.raw[3];
        if index < 1 {
            return RowVerdict::Next;
        }
        if start == pos {
            if let Some(stop) = self.guarded_char_store(pos, slot) {
                return RowVerdict::Commit(stop);
            }
        }
        let first = crate::span::at(&self.insns, start);
        let cmp_ins = &self.insns[pos as usize + 1];
        let jne = &self.insns[pos as usize + 2];
        let hit = std::panic::catch_unwind(|| {
            s1a::delete_call(&self.insns, pos + 3, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some((dst_kind, _, iarg, carg, length)) = hit else {
            return RowVerdict::Next;
        };
        if dst_kind != "split" {
            return RowVerdict::Next;
        }
        let stop = self.take_rtl(pos + 3, length);
        if stop.is_none_or(|stop| {
            jne.branch_target != Some(insn_end(&self.insns[stop as usize - 1]))
        }) {
            return RowVerdict::Next;
        }
        let stop = stop.unwrap();
        if (pos + 1..stop)
            .any(|m| self.jumpers.contains_key(&self.insns[m as usize].addr))
        {
            return RowVerdict::Next;
        }
        let dst_text = s1b_help::far_string_param(&self.ctx, slot, true);
        let (ikind, ival) = push_arg_kind_val(&iarg);
        let (ckind, cval) = push_arg_kind_val(&carg);
        let index_text = self.index_text(ikind, &ival, true);
        let count_text = self.index_text(ckind, &cval, true);
        if dst_text.is_none() || index_text.is_none() || count_text.is_none()
        {
            return RowVerdict::Next;
        }
        let literal = s1b_help::pas_string_literal(&[cmp_ins.raw[4]]);
        let dst_text = dst_text.unwrap();
        let statement = format!(
            "  if {dst_text}[{index}] = {literal} then \
             Delete({dst_text}, {}, {});",
            index_text.unwrap(),
            count_text.unwrap()
        );
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let (stop, lines) = if start != pos {
            if !self.guarded_delete_loop(start, stop) {
                return RowVerdict::Next;
            }
            (stop + 3, vec![
                format!("  if Length({dst_text}) > 0 then"),
                "    repeat".to_string(),
                format!("    {statement}"),
                format!("    until {dst_text}[1] <> {literal};"),
            ])
        } else {
            (stop, vec![statement])
        };
        for n in start..stop {
            self.consumed.insert(n);
        }
        let first_addr = first.addr;
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.found.flats.insert(first_addr, (end, lines));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_arith_far`: far computed if.
    pub fn attempt_arith_far(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let got = std::panic::catch_unwind(|| {
            s1a::arith_test(&self.insns, pos)
        })
        .ok()
        .flatten();
        let Some(got) = got else {
            return RowVerdict::Next;
        };
        if pos + 4 >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let tr = crate::span::at(&self.insns, pos + 4);
        if tr.reloc
            || (tr.id != X86_INS_JMP || has_pfx(&tr.raw, &[0xF2]))
            || tr.raw.first() != Some(&0xe9)
            || tr.raw.len() != 3
            || tr.branch_target.is_none()
        {
            return RowVerdict::Next;
        }
        let tr_end = insn_end(tr);
        if got.5 != tr_end {
            return RowVerdict::Next;
        }
        let join = tr.branch_target.unwrap();
        if join == tr_end || join <= first_addr {
            return RowVerdict::Next;
        }
        let disp = join - tr_end;
        if disp.abs() <= 127 {
            return RowVerdict::Next;
        }
        let taken_text = s1a::arith_cond_text(
            got.clone(),
            &self.variables_hm,
            &self.ctx.prefix,
            true,
        );
        if taken_text.is_none() {
            return RowVerdict::Next;
        }
        let header = format!("  if {} then", taken_text.unwrap());
        if header.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        if !self.far_then_body_ok(first_addr, tr_end, join) {
            let skip_text = s1a::arith_cond_text(
                got,
                &self.variables_hm,
                &self.ctx.prefix,
                false,
            );
            if skip_text.is_none() {
                return RowVerdict::Next;
            }
            let statement =
                format!("  if {} then goto L{join:04X};", skip_text.unwrap());
            if statement.len() > crate::s1b::STATEMENT_CAP {
                return RowVerdict::Next;
            }
            if join != self.ctx.body_end && !self.by_addr.contains_key(&join)
            {
                return RowVerdict::Next;
            }
            for n in pos..pos + 5 {
                self.consumed.insert(n);
            }
            let end = insn_end(&self.insns[pos as usize + 4]);
            self.found.gotos.insert(first_addr, (join, statement, end));
            return RowVerdict::Commit(pos + 5);
        }
        let tail = self.else_tail_ok(first_addr, tr_end, join);
        let mut final_join = join;
        if let Some((_, final_, tail_start)) = tail {
            final_join = final_;
            if let Some(tpos) = self.by_addr.get(&tail_start) {
                self.consumed.insert(*tpos);
            }
        }
        for n in pos..pos + 5 {
            self.consumed.insert(n);
        }
        self.found.conds.insert(first_addr, (final_join, header, tr_end));
        if let Some(tail) = tail {
            self.found.elses.insert(first_addr, tail);
        }
        RowVerdict::Commit(pos + 5)
    }

    /// Twin of `attempt_word_table_if`: `if T[C] < K then`.
    pub fn attempt_word_table_if(&mut self, pos: i64) -> RowVerdict {
        let scaled = std::panic::catch_unwind(|| {
            s1b_help::deep_scaled_index(
                &self.insns,
                pos,
                Some("unit".to_string()),
            )
        })
        .ok()
        .flatten();
        let Some((counter, factor, loadpos)) = scaled else {
            return RowVerdict::Next;
        };
        if factor != 2 || counter.1 != "local" {
            return RowVerdict::Next;
        }
        let depth = counter.2;
        let entry = self.ctx.frame_locals.get(&depth);
        if entry.is_none_or(|entry| {
            entry.1 != "byte" && entry.1 != "word" && entry.1 != "integer"
        }) {
            return RowVerdict::Next;
        }
        let entry = entry.unwrap();
        if (entry.1 == "byte") != (loadpos - pos - 1 == 3) {
            return RowVerdict::Next;
        }
        if loadpos + 1 >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let cmp_ins = &self.insns[loadpos as usize];
        if cmp_ins.reloc
            || cmp_ins.raw.len() != 5
            || cmp_ins.raw[0] != 0x83
            || cmp_ins.raw[1] != 0xbd
        {
            return RowVerdict::Next;
        }
        let base =
            i64::from(cmp_ins.raw[2]) | (i64::from(cmp_ins.raw[3]) << 8);
        let jcc = &self.insns[loadpos as usize + 1];
        if has_pfx(&jcc.raw, &[0xF2]) {
            return RowVerdict::Next;
        }
        let cond = match jcc.id {
            X86_INS_JNE => "=",
            X86_INS_JE => "<>",
            X86_INS_JL => ">=",
            X86_INS_JGE => "<",
            X86_INS_JLE => ">",
            X86_INS_JG => "<=",
            X86_INS_JB => ">=",
            X86_INS_JAE => "<",
            X86_INS_JBE => ">",
            X86_INS_JA => "<=",
            _ => return RowVerdict::Next,
        };
        if jcc.raw.len() != 2 || jcc.reloc || jcc.branch_target.is_none() {
            return RowVerdict::Next;
        }
        let layout = self.ctx.table_layouts.get(&base);
        let var = self.ctx.variables.get(&base);
        if layout.is_none_or(|layout| {
            layout.1 != 2 || (layout.2 != "word" && layout.2 != "integer")
        }) || var.is_none_or(|var| var.1 != "table")
        {
            return RowVerdict::Next;
        }
        let layout = layout.unwrap();
        if layout.2 == "integer" {
            if matches!(jcc.mnemonic.as_str(), "jb" | "jae" | "jbe" | "ja")
            {
                return RowVerdict::Next;
            }
        } else if !has_pfx(&jcc.raw, &[0xF2])
            && matches!(
                jcc.id,
                X86_INS_JL | X86_INS_JGE | X86_INS_JLE | X86_INS_JG
            )
        {
            return RowVerdict::Next;
        }
        let var = var.unwrap();
        let name = if self.ctx.local_tables.contains(&base) {
            var.0.clone()
        } else {
            format!("{}{}", self.ctx.prefix, var.0)
        };
        let mut imm = i64::from(cmp_ins.raw[4]);
        if imm >= 0x80 {
            imm -= 0x100;
        }
        let cond_text = format!("{name}[{}] {cond} {imm}", entry.0);
        let length: i64 = self.insns[pos as usize..(loadpos + 2) as usize]
            .iter()
            .map(|i| i.raw.len() as i64)
            .sum();
        let got = (
            "table".to_string(),
            0,
            0,
            true,
            2,
            jcc.mnemonic.clone(),
            jcc.branch_target.unwrap(),
            length,
        );
        match self.commit_cond(Some(got), pos, Some(&cond_text)) {
            Some(stop) => RowVerdict::Commit(stop),
            None => RowVerdict::Next,
        }
    }

    /// Twin of `attempt_call_result`: user function result store.
    pub fn attempt_call_result(&mut self, pos: i64) -> RowVerdict {
        let hit = s1a::random_call(&self.insns, pos, &self.helper_names);
        let frame = hit.is_none();
        let (destination, argument, addend, callee, byte_length) =
            if let Some((off, limit, is_var, addend, callee, length)) = hit {
                let Some((name, kind)) = self.ctx.variables.get(&off) else {
                    return RowVerdict::Next;
                };
                if kind != "word" && kind != "integer" {
                    return RowVerdict::Next;
                }
                let argument = if is_var {
                    let Some((arg, kind)) = self.ctx.variables.get(&limit) else {
                        return RowVerdict::Next;
                    };
                    if kind != "word" && kind != "integer" {
                        return RowVerdict::Next;
                    }
                    format!("{}{arg}", self.ctx.prefix)
                } else {
                    limit.to_string()
                };
                (format!("{}{name}", self.ctx.prefix), argument, addend, callee, length)
            } else if let Some(store) = self.frame_call_store(pos) {
                store
            } else {
                return RowVerdict::Next;
            };
        let slots;
        let name;
        let result;
        match &callee {
            s1a::RandomCallee::Helper(_) => return RowVerdict::Next,
            s1a::RandomCallee::Manual(target)
            | s1a::RandomCallee::Near(target) => {
                let Some(target) = target else {
                    return RowVerdict::Next;
                };
                slots = self.ctx.params.get(target).cloned();
                result = self.ctx.results.get(target).cloned();
                let seen = self
                    .ctx
                    .entries
                    .get(&self.ctx.paragraph)
                    .is_some_and(|observed| observed.contains_key(target));
                if !seen && *target >= self.ctx.body_start - 3 {
                    return RowVerdict::Next;
                }
                name = Some(s1b_help::own_name(&self.ctx, *target));
            }
            s1a::RandomCallee::Far(seg, off) => {
                if *seg == self.ctx.paragraph {
                    slots = self.ctx.params.get(off).cloned();
                    result = self.ctx.results.get(off).cloned();
                    let seen = self
                        .ctx
                        .entries
                        .get(&self.ctx.paragraph)
                        .is_some_and(|observed| observed.contains_key(off));
                    if !seen && *off >= self.ctx.body_start - 3 {
                        return RowVerdict::Next;
                    }
                    name = Some(s1b_help::own_name(&self.ctx, *off));
                } else {
                    let key = (*seg, *off);
                    slots = self.ctx.cross_slots.get(&key).cloned();
                    result = self.ctx.cross_results.get(&key).cloned();
                    name = self.ctx.cross_names.get(&key).cloned();
                    let seen = self
                        .ctx
                        .entries
                        .get(seg)
                        .is_some_and(|observed| observed.contains_key(off));
                    if !seen {
                        return RowVerdict::Next;
                    }
                }
            }
        }
        if slots.is_none() || name.is_none() || result.as_deref() != Some("Word")
        {
            return RowVerdict::Next;
        }
        let slots = slots.unwrap();
        let declarable: Vec<_> = slots
            .iter()
            .filter(|s| !s.is_link && !s.is_result)
            .cloned()
            .collect();
        if declarable.len() != 1 || declarable[0].size != 2 {
            return RowVerdict::Next;
        }
        if frame && (slots.len() != 1 || declarable[0].is_var || declarable[0].typename != "Word") {
            return RowVerdict::Next;
        }
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Abort;
        };
        let suffix = if addend != 0 {
            format!(" + {addend}")
        } else {
            String::new()
        };
        let statement = format!("  {destination} := {}({argument}){suffix};", name.unwrap());
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        self.commit_flat(pos, stop, statement);
        RowVerdict::Commit(stop)
    }

    /// Arithmetic precedes AL truncation (tests/native_length_word_result.rs).
    fn frame_call_store(&self, pos: i64) -> Option<(String, String, i64, s1a::RandomCallee, i64)> {
        if self.ctx.frame_locals.is_empty() {
            return None;
        }
        let first = &self.insns[pos as usize];
        let length_arg = first.raw.first() == Some(&0x8a);
        let (argument, push, addend, callee, length) = match first.raw.first()? {
            0xb8 => {
                let ("imm", limit, 0, 0, addend, callee, length) =
                    s1a::random_head(&self.insns, pos, &self.helper_names)? else { return None };
                if limit > 32767 {
                    return None;
                }
                (limit.to_string(), pos + 1, addend, callee, length)
            }
            0x8a => {
                // Length(S) widens the local string's length byte before PUSH AX.
                let depth = self.frame_disp(pos, 0x8a, 0)?;
                let (name, kind) = self.ctx.frame_locals.get(&depth)?;
                let widen = self.insns.get(pos as usize + 1)?;
                if kind != "string" || (depth <= 128) != (first.raw.len() == 3)
                    || widen.reloc || widen.raw != [0x30, 0xe4]
                {
                    return None;
                }
                let ("regax", _, 0, 0, 1, callee, length) =
                    s1a::random_head(&self.insns, pos + 2, &self.helper_names)? else { return None };
                (format!("Length({name})"), pos + 2, 1, callee,
                 length + (first.raw.len() + widen.raw.len()) as i64)
            }
            _ => return None,
        };
        let end = self.take(pos, length)?;
        let store = self.insns.get(end as usize)?;
        let call = push + if matches!(callee, s1a::RandomCallee::Manual(_)) { 2 } else { 1 };
        if self.consumed.contains(&end)
            || (pos + 1..=end).any(|i| self.jumpers.contains_key(&self.insns[i as usize].addr))
            || end != call + 1 + i64::from(addend != 0)
            || (matches!(callee, s1a::RandomCallee::Far(..)) && !self.insns[call as usize].reloc)
            || (addend == 1 && self.insns[end as usize - 1].raw != [0x40])
            || addend == 2 || addend > 32767
        {
            return None;
        }
        let narrow = store.raw.first() == Some(&0x88);
        let depth = self.frame_disp(end, if narrow { 0x88 } else { 0x89 }, 0)?;
        let (name, kind) = self.ctx.frame_locals.get(&depth)?;
        if (depth <= 128) != (store.raw.len() == 3)
            || (length_arg && !narrow)
            || (narrow && kind != "byte")
            || (!narrow && kind != "word" && kind != "integer")
        {
            return None;
        }
        Some((name.clone(), argument, addend, callee, length + store.raw.len() as i64))
    }

    /// Twin of `attempt_random_pushed_trunc`: pushed-trunc long.
    pub fn attempt_random_pushed_trunc(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let got = std::panic::catch_unwind(|| {
            s1a::random_pushed_trunc_long(
                &self.insns,
                pos,
                &self.helper_names,
            )
        })
        .ok()
        .flatten();
        let Some((reference, signed, const0, const1, addend, is_add, push_len)) =
            got
        else {
            return RowVerdict::Next;
        };
        let side_text = match reference {
            s1a::TruncRef::Mem(off) => {
                let side = self.ctx.variables.get(&off);
                if side.is_none_or(|side| {
                    side.1 != "word" && side.1 != "integer"
                }) {
                    return RowVerdict::Next;
                }
                s1b_help::var_text(&self.ctx, off, side.unwrap())
            }
            s1a::TruncRef::FramePlus(depth) => {
                let got_param = s1b_help::value_param(&self.ctx, depth);
                if got_param.as_ref().is_none_or(|got| got.1.size != 2) {
                    return RowVerdict::Next;
                }
                let (name, slot) = got_param.unwrap();
                if slot.typename == "Word" {
                    format!("Integer({name})")
                } else if !signed {
                    format!("Word({name})")
                } else {
                    name
                }
            }
        };
        let lit0 = std::panic::catch_unwind(|| {
            s1b_help::real_literal(&const0)
        })
        .ok();
        let lit1 = std::panic::catch_unwind(|| {
            s1b_help::real_literal(&const1)
        })
        .ok();
        if lit0.is_none() || lit1.is_none() {
            return RowVerdict::Next;
        }
        let (lit0, lit1) = (lit0.unwrap(), lit1.unwrap());
        let mut base =
            format!("Random(Trunc({side_text} * {lit0}))");
        if addend != 0 {
            base = format!("({base} + {addend})");
        }
        let symbol = if is_add { "+" } else { "-" };
        let statement = format!(
            "{side_text} + Trunc({side_text} * {lit1}) {symbol} {base}"
        );
        let end = crate::s1b::walk_stop(&self.insns, pos, push_len);
        if end.is_none() {
            return RowVerdict::Next;
        }
        let sink = std::panic::catch_unwind(|| {
            s1a::random_word_sink(&self.insns, end.unwrap())
        })
        .ok()
        .flatten();
        if sink.is_none_or(|(kind, _, _, _)| {
            kind != "global" && kind != "far"
        }) {
            return RowVerdict::Next;
        }
        let (kind, value, width, sink_len) = sink.unwrap();
        let named = self.random_sink_text(kind, value, width);
        if named.is_none() {
            return RowVerdict::Next;
        }
        let target = named.unwrap().0;
        let statement = format!("  {target} := {statement};");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let stop = self.take_rtl(pos, push_len + sink_len);
        if stop.is_none() {
            return RowVerdict::Next;
        }
        let stop = stop.unwrap();
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.found.flats.insert(first_addr, (end, vec![statement]));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_word_table_read`: `L := T[C]`.
    pub fn attempt_word_table_read(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let scaled = std::panic::catch_unwind(|| {
            s1b_help::deep_scaled_index(
                &self.insns,
                pos,
                Some("unit".to_string()),
            )
        })
        .ok()
        .flatten();
        let Some((counter, factor, loadpos)) = scaled else {
            return RowVerdict::Next;
        };
        let direct = counter.1 == "global";
        if factor != 2 || (!direct && counter.1 != "local") {
            return RowVerdict::Next;
        }
        // Direct DS index and A3 store.
        let entry = if direct {
            if loadpos != pos + 2
                || !self.insns[pos as usize].raw.starts_with(&[0x8b, 0x3e])
                || self.insns[pos as usize + 1].raw != [0xd1, 0xe7]
            {
                return RowVerdict::Next;
            }
            s1b_help::word_ref_entry(&self.ctx, "mem", counter.2)
        } else {
            self.ctx.frame_locals.get(&counter.2).cloned()
        };
        if entry.as_ref().is_none_or(|entry| {
            entry.1 != "byte" && entry.1 != "word" && entry.1 != "integer"
        }) {
            return RowVerdict::Next;
        }
        let entry = entry.unwrap();
        let widened = loadpos - pos - 1 == 3;
        if (entry.1 == "byte") != widened {
            return RowVerdict::Next;
        }
        if loadpos + 1 >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let read = &self.insns[loadpos as usize];
        if read.reloc
            || read.id != X86_INS_MOV
            || read.raw.len() != 4
            || read.raw[0] != 0x8b
            || read.raw[1] != 0x85
        {
            return RowVerdict::Next;
        }
        let base = i64::from(read.raw[2]) | (i64::from(read.raw[3]) << 8);
        let dest = &self.insns[loadpos as usize + 1];
        if dest.reloc || dest.id != X86_INS_MOV {
            return RowVerdict::Next;
        }
        let target = match (direct, dest.raw.as_slice()) {
            (true, [0xa3, lo, hi]) => {
                if (pos + 1..loadpos + 2).any(|n| self.jumpers.contains_key(&self.insns[n as usize].addr)) {
                    return RowVerdict::Next;
                }
                let offset = i64::from(u16::from_le_bytes([*lo, *hi]));
                s1b_help::word_ref_entry(&self.ctx, "mem", offset)
            }
            (false, [0x89, 0x46, disp]) if *disp >= 128 => {
                self.ctx.frame_locals.get(&-i64::from(*disp as i8)).cloned()
            }
            (false, [0x89, 0x86, lo, hi]) if *hi >= 128 => {
                let disp = i64::from(i16::from_le_bytes([*lo, *hi]));
                self.ctx.frame_locals.get(&-disp).cloned()
            }
            _ => return RowVerdict::Next,
        };
        if target.as_ref().is_none_or(|target| {
            target.1 != "word" && target.1 != "integer"
        }) {
            return RowVerdict::Next;
        }
        let target = target.unwrap();
        let layout = self.ctx.table_layouts.get(&base);
        let var = self.ctx.variables.get(&base);
        if layout.is_none_or(|layout| {
            layout.1 != 2 || (layout.2 != "word" && layout.2 != "integer")
        }) || var.is_none_or(|var| var.1 != "table")
        {
            return RowVerdict::Next;
        }
        let var = var.unwrap();
        let name = if self.ctx.local_tables.contains(&base) {
            var.0.clone()
        } else {
            format!("{}{}", self.ctx.prefix, var.0)
        };
        let statement =
            format!("  {} := {name}[{}];", target.0, entry.0);
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let byte_length: i64 = self.insns[pos as usize..(loadpos + 2) as usize]
            .iter()
            .map(|i| i.raw.len() as i64)
            .sum();
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[loadpos as usize + 1]);
        self.found.flats.insert(first_addr, (end, vec![statement]));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_str_repeat_or`: string or-repeat exit.
    pub fn attempt_str_repeat_or(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.string_search(pos) {
            return RowVerdict::Commit(stop);
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let total = self.insns.len() as i64;
        let mut rungs = Vec::new();
        let mut early = Vec::new();
        let mut length = 0;
        let mut cur = pos;
        let mut top = None;
        while cur + 8 <= total {
            let got = std::panic::catch_unwind(|| {
                s1a::str_eq_cmp(
                    &self.insns,
                    cur,
                    &self.helper_names,
                    false,
                    None,
                )
            })
            .ok()
            .flatten();
            let Some((var_off, literal, target, nbytes, cond)) = got
            else {
                break;
            };
            rungs.push((var_off, literal));
            length += nbytes;
            if cond == "<>" {
                early.push(target);
                cur += 8;
                continue;
            }
            let chain_end = self.insns[cur as usize].addr + nbytes;
            if target < first_addr
                && early.iter().all(|t| *t == chain_end)
            {
                top = Some(target);
            }
            break;
        }
        if top.is_none()
            && rungs.len() >= 2
            && early.len() == rungs.len()
            && cur < total
        {
            let jmp = &self.insns[cur as usize];
            if (jmp.id == X86_INS_JMP && !has_pfx(&jmp.raw, &[0xF2]))
                && !jmp.reloc
                && jmp.raw.first() == Some(&0xe9)
                && jmp.raw.len() == 3
                && jmp.branch_target.is_some_and(|target| {
                    target < first_addr
                })
                && early.iter().all(|t| *t == insn_end(jmp))
            {
                top = jmp.branch_target;
                length += jmp.raw.len() as i64;
            }
        }
        if top.is_none() || rungs.len() < 2 {
            return RowVerdict::Next;
        }
        let top = top.unwrap();
        let stop = self.take_rtl(pos, length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        let mut parts = Vec::new();
        for (var_off, literal) in rungs.iter() {
            let name = match self.ctx.variables.get(var_off) {
                Some(entry) if entry.1 == "string" => entry.0.clone(),
                _ => return RowVerdict::Next,
            };
            if !self.note_literal(*literal) {
                return RowVerdict::Next;
            }
            parts.push(format!(
                "({}{} = {})",
                self.ctx.prefix,
                name,
                s1b_help::pas_string_literal(
                    self.ctx.record_text.get(literal).unwrap()
                )
            ));
        }
        let header = s1a::fold_call(
            "  until ",
            &parts,
            ";",
            " or",
            100,
            crate::s1b::STATEMENT_CAP as i64,
        );
        if header.iter().any(|line| line.len() > crate::s1b::STATEMENT_CAP) {
            return RowVerdict::Next;
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        if end != self.ctx.body_end && !self.by_addr.contains_key(&end) {
            return RowVerdict::Next;
        }
        if !self.loop_ok(top, pos, end) {
            return RowVerdict::Next;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found.repeats.insert(first_addr, (top, end, header.join("\n")));
        RowVerdict::Commit(stop)
    }

    // TPC keeps the jump to fallthrough.
    fn common_exit_pair(&self, pos: i64) -> bool {
        let pos = pos as usize;
        let Some([left, right]) = self.insns.get(pos..pos + 2) else { return false };
        !left.reloc && !right.reloc && insn_end(left) == right.addr
            && left.raw == [0xeb, 2] && right.raw == [0xeb, 0]
            && left.branch_target == Some(insn_end(right))
            && right.branch_target == left.branch_target
    }

    // TPC retains `goto Finish; goto Join; Fail: F; Join: goto Done`.
    // The branch to Fail enters at PUSH CS, never inside the call pair.
    fn skips_guarded_call(&self, pos: i64) -> bool {
        let p = pos as usize;
        let Some([prev, skip, push, call, join]) = self.insns.get(p - 1..p + 4)
            else { return false };
        let (Some(finish), Some(done)) = (prev.branch_target, join.branch_target)
            else { return false };
        self.found.gotos.contains_key(&prev.addr)
            && skip.raw == [0xeb, 4] && skip.branch_target == Some(join.addr)
            && push.raw == [0x0e] && !push.reloc && !call.reloc
            && matches!(call.raw.as_slice(), [0xe8, _, _])
            && call.branch_target.is_some_and(|t| self.span_set.contains(&t))
            && !self.label_addrs.contains(&call.addr)
            && self.jumpers.get(&push.addr).is_some_and(|edges| edges.iter().any(|&a| a < prev.addr))
            && !join.reloc && matches!(join.raw.as_slice(), [0xeb, 1..=127])
            && done < finish && self.by_addr.contains_key(&done)
    }

    // A match jumps from inside the loop to the statement immediately
    // after `goto Done`. Only exhaustion executes that forward goto.
    fn exhausted_search_goto(&self, pos: i64) -> bool {
        let jump = &self.insns[pos as usize];
        let back = &self.insns[pos as usize - 1];
        if !matches!(jump.raw.as_slice(), [0xe9, _, _])
            || !matches!(back.raw.as_slice(), [0xe9, _, _])
            || !jump.branch_target.is_some_and(|target| target > jump.end() + 127
                && target < self.ctx.body_end)
            || !self.consumed.contains(&(pos - 1)) || back.end() != jump.addr
        {
            return false;
        }
        self.found.fors.values().any(|&(body, tail, end, ..)| {
            end == jump.addr && back.branch_target.is_some_and(|step| step < body)
                && self.found.gotos.iter().any(|(&origin, &(target, _, stop))| {
                    body <= origin && stop <= tail && target == jump.end()
                })
        })
    }

    // DUPRET: two Exits before a back edge.
    fn repeated_exit(&self, pos: i64) -> bool {
        let pos = pos as usize;
        let Some([left, right, back]) = self.insns.get(pos - 1..pos + 2) else { return false };
        self.found.gotos.contains_key(&left.addr) && left.raw == [0xeb, 5]
            && right.raw == [0xeb, 3] && insn_end(right) == back.addr
            && left.branch_target == Some(self.ctx.body_end)
            && right.branch_target == left.branch_target && insn_end(back) == self.ctx.body_end
            && !back.reloc && back.raw.first() == Some(&0xe9)
            && back.branch_target.is_some_and(|target| target < left.addr)
    }

    // `goto Update; goto Leave; ... Leave: Exit; Update: ...`.
    // The second destination need not have another incoming jump:
    // the first transfer independently identifies the end of Exit.
    fn adjacent_exit_label(&self, prev: &MInsn, jump: &MInsn) -> bool {
        let Some(target) = jump.branch_target else { return false };
        let Some(&pos) = self.by_addr.get(&target) else { return false };
        let exit = &self.insns[pos as usize];
        matches!(jump.raw.as_slice(), [0xeb, 1..=127])
            && matches!(exit.raw.as_slice(), [0xeb, 1..=127])
            && !exit.reloc && !self.consumed.contains(&pos)
            && exit.branch_target == Some(self.ctx.body_end)
            && prev.branch_target == Some(insn_end(exit))
    }

    // The successful character comparison skips the mismatch store
    // and exit, landing on the compiler-owned counter test.
    fn string_match_continue(&self, pos: i64, target: i64) -> bool {
        let Ok(at) = usize::try_from(pos) else { return false };
        let Some(start) = at.checked_sub(7) else { return false };
        let Some([yes, set, jump, no, clear, exit]) = self.insns.get(at - 2..at + 4)
            else { return false };
        if !matches!(yes.raw.as_slice(), [0xc4, 0x7e, 1..=127])
            || yes.raw != no.raw || set.raw != [0x26, 0xc6, 5, 1]
            || clear.raw != [0x26, 0xc6, 5, 0]
            || jump.raw.first() != Some(&0xeb) || exit.raw.first() != Some(&0xeb)
            || exit.end() != target || self.insns[at - 2..at + 4].iter().any(|i| i.reloc)
        {
            return false;
        }
        let Some((index, _, _, _, mismatch)) = s1a::same_idx_char_cmp(&self.insns, start as i64)
            else { return false };
        let body = self.insns[start].addr;
        mismatch == no.addr && self.found.conds.contains_key(&body)
            && self.found.fors.values().any(|row| {
                row.0 == body && row.1 == target && row.4 == Some(index)
                    && exit.branch_target == Some(row.2)
            })
    }

    /// `if I <> K then goto Top; goto Done; Retry: goto Again;`
    /// The conditional back edge is already Pascal. An earlier branch
    /// enters Retry independently, so each remaining jump needs its own
    /// statement and the second must retain its label.
    fn split_loop_transfers(&mut self, pos: i64) -> Option<i64> {
        let p = usize::try_from(pos).ok()?;
        let [test, skip, back, forward, retry] = self.insns.get(p.checked_sub(3)?..p + 2)?
            else { return None };
        let (top, _, end) = self.found.gotos.get(&test.addr)?;
        let done = forward.branch_target?;
        let again = retry.branch_target?;
        if skip.raw != [0x74, 3] || skip.branch_target != Some(forward.addr)
            || back.raw.first() != Some(&0xe9) || back.branch_target != Some(*top)
            || *end != forward.addr || *top >= test.addr || again >= *top
            || !matches!(forward.raw.as_slice(), [0xeb, _]) || forward.end() != retry.addr
            || !matches!(retry.raw.as_slice(), [0xe9, _, _]) || retry.reloc
            || s1a::shortenable_jump(retry) || self.ctx.unlifted_sites.contains(&retry.addr)
            || done <= retry.end() || done >= self.ctx.body_end || !self.by_addr.contains_key(&done)
            || !self.found.flats.contains_key(&again)
            || !self.jumpers.get(&retry.addr)?.iter().any(|&origin| origin < test.addr)
            || self.take(pos, retry.end() - forward.addr)? != pos + 2
        {
            return None;
        }
        for (jump, target) in [(forward, done), (retry, again)] {
            let line = format!("  goto L{target:04X};");
            self.found.gotos.insert(jump.addr, (target, line, jump.end()));
        }
        self.consumed.extend(pos..pos + 2);
        Some(pos + 2)
    }

    // A completed repeat owns its backward branch. The following
    // Exit skips an independently entered outer counter test.
    fn exit_after_inner_repeat(&self, pos: i64) -> bool {
        if pos < 2 { return false; }
        let Some([test, back, exit, outer, done, again]) =
            self.insns.get(pos as usize - 2..pos as usize + 4)
        else { return false };
        let Some((top, end, _)) = self.found.repeats.get(&test.addr) else { return false };
        *end == exit.addr && back.branch_target == Some(*top)
            && self.consumed.contains(&(pos - 1))
            && exit.raw.first() == Some(&0xeb) && exit.branch_target == Some(self.ctx.body_end)
            && self.jumpers.get(&outer.addr).is_some_and(|edges| edges.iter().any(|a| a < top))
            && outer.raw.starts_with(&[0x80, 0x7e]) && done.raw == [0x74, 3]
            && done.branch_target == exit.branch_target && insn_end(again) == self.ctx.body_end
            && again.raw.first() == Some(&0xe9) && again.branch_target.is_some_and(|a| a < *top)
            && !outer.reloc && !done.reloc && !again.reloc
    }

    // TPC retains the else skip after a goto to shared cleanup. The
    // diagnostic can fall through or jump to that same cleanup. The
    // jump at the join belongs to the enclosing statement.
    fn diagnostic_else_skip(&mut self, pos: i64) -> Option<i64> {
        let [success, skip] = self.insns.get(pos as usize - 1..=pos as usize)? else {
            return None;
        };
        let (cleanup, _, end) = self.found.gotos.get(&success.addr)?;
        let otherwise = skip.end();
        let join = skip.branch_target?;
        if *end != skip.addr || !matches!(success.raw.as_slice(), [0xe9, _, _])
            || !matches!(skip.raw.as_slice(), [0xeb, 1..=127])
            || self.jumpers.contains_key(&skip.addr) || self.consumed.contains(&pos)
            || *cleanup <= join || !self.by_addr.contains_key(cleanup)
        {
            return None;
        }
        let last = *self.by_addr.get(&join)? as usize;
        if self.insns[last].id != X86_INS_JMP {
            return None;
        }
        let arm = self.insns.get(pos as usize + 1..last)?;
        let (tail, calls) = arm.split_last()?;
        let calls = if tail.id == X86_INS_JMP {
            if tail.reloc || tail.branch_target != Some(*cleanup) || s1a::shortenable_jump(tail) {
                return None;
            }
            calls
        } else {
            arm
        };
        if !calls.iter().any(|i| i.id == X86_INS_LCALL)
            || calls.iter().any(|i| i.branch_target.is_some())
            || arm[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        let (&first, &(_, _, body)) = self.found.conds.iter().rev().find(|(addr, c)| {
            c.0 == otherwise && c.2 <= success.addr && !self.found.elses.contains_key(*addr)
        })?;
        let head = *self.by_addr.get(&first)?;
        let len = *self.by_addr.get(&body)? - head;
        if len <= 0 {
            return None;
        }
        // Validate both arms with the local cleanup as the permitted exit.
        let (_, trail, _, _) = s1a::check_then_else_body(
            &self.insns, head, len, otherwise, *cleanup, &self.by_addr,
            &self.label_addrs, &self.jumpers, true,
        )?;
        if trail != pos || self.cond_crossed(first, join) {
            return None;
        }
        self.found.conds.get_mut(&first)?.0 = join;
        self.found.elses.insert(first, (otherwise, join, skip.addr));
        self.consumed.insert(pos);
        Some(pos + 1)
    }

    /// Twin of `attempt_bare_goto`: source-level goto.
    pub fn attempt_bare_goto(&mut self, pos: i64) -> RowVerdict {
        let first = crate::span::at(&self.insns, pos);
        if first.reloc
            || (first.id != X86_INS_JMP || has_pfx(&first.raw, &[0xF2]))
            || first.branch_target.is_none()
        {
            return RowVerdict::Next;
        }
        if let Some(stop) = self.split_loop_transfers(pos) {
            return RowVerdict::Commit(stop);
        }
        if pos > 0 {
            if let Some(stop) = self.diagnostic_else_skip(pos) {
                return RowVerdict::Commit(stop);
            }
        }
        let first = crate::span::at(&self.insns, pos);
        // Retry the compound header once its nested else has been recorded.
        // Leave the diagnostic itself to the ordinary WriteLn row.
        if first.raw.first() == Some(&0xeb) && self.jumpers.contains_key(&first.addr) {
            let otherwise = first.end();
            if let Some((&head, &(body, _, _))) = self.found.ors.iter()
                .find(|&(&head, &(_, end, _))| end == otherwise && !self.found.elses.contains_key(&head))
            {
                if let Some(tail) = self.string_chain_else(head, body, otherwise) {
                    self.found.ors.get_mut(&head).unwrap().1 = tail.1;
                    self.found.elses.insert(head, tail);
                    self.consumed.insert(pos);
                    return RowVerdict::Commit(pos + 1);
                }
            }
        }
        if pos > 0 {
            let prev = crate::span::at(&self.insns, pos - 1);
            // `if IOResult <> 0 then Exit` skips over the jump alone, and
            // its condition is already a recorded header. A jump to a label
            // stays for the `if C then goto L` fold.
            let whole_arm = first.branch_target == Some(self.ctx.body_end)
                && ((crate::config::active().layout_flags().runtime_evidence
                    && self.found.conds.values().any(|&(target, _, header_stop)| {
                        header_stop == first.addr && target == insn_end(first)
                    }))
                    || (self.ctx.g_plus && self.found.ors.values().any(|&(body, join, _)| {
                        body == first.addr && join == insn_end(first)
                    }))
                    // A final case arm containing only Exit follows
                    // the selector branch directly. TPC emits no
                    // separate jump to the case join for this arm.
                    || (self.ctx.g_plus && prev.branch_target == Some(first.end())
                        && self.found.cases.values().any(|(_, join, _, arms, otherwise)| {
                            *join == first.end() && otherwise.is_none()
                                && arms.last().is_some_and(|arm| arm.1 == first.addr
                                    && arm.2 == *join && arm.3.is_none())
                        })));
            // A transfer ending a then arm can be followed by the jump
            // around its else arm. Keep both when the first is already
            // Pascal and another edge identifies the join or skips Exit.
            let shared_join = prev.id == X86_INS_JMP && insn_end(prev) == first.addr
                && self.found.gotos.contains_key(&prev.addr)
                && (first.branch_target.is_some_and(|target| {
                    self.jumpers.get(&target).is_some_and(|edges| edges.len() > 1)
                }) || self.adjacent_exit_label(prev, first));
            if !prev.reloc
                && (prev.id != X86_INS_CALL || has_pfx(&prev.raw, &[0xF2]))
                && prev.id != X86_INS_LCALL
                && prev.branch_target.is_some()
                && !self.exit_after_inner_repeat(pos)
                && !whole_arm
                && !shared_join
                && !(prev.id == X86_INS_JMP && insn_end(prev) == first.addr
                    && (self.common_exit_pair(pos) || self.common_exit_pair(pos - 1)
                        || self.repeated_exit(pos) || self.skips_guarded_call(pos)
                        // The failed test skips both Exits to retry the loop.
                        || (pos >= 2 && self.repeated_exit(pos - 1)
                            && self.found.gotos.contains_key(&prev.addr)
                            && self.found.conds.values().any(|c| c.0 == first.addr))))
                && !self.exhausted_search_goto(pos)
            {
                return RowVerdict::Next;
            }
        }
        let target = first.branch_target.unwrap();
        let first_addr = first.addr;
        let first_end = insn_end(first);
        let first_short = first.raw.first() == Some(&0xeb);
        let length = first.raw.len() as i64;
        let stop = self.take(pos, length);
        let fwd = target > first_addr;
        let mut ok = stop.is_some();
        if ok {
            if target != self.ctx.body_end && !self.by_addr.contains_key(&target)
            {
                ok = false;
            } else if !fwd && target >= first_addr {
                ok = false;
            } else if fwd && target <= first_addr {
                ok = false;
            }
        }
        if ok && !fwd {
            let starts = self.found.flats.contains_key(&target)
                || self.found.conds.contains_key(&target)
                || self.found.ors.contains_key(&target)
                || self.frame_bound_loop_label(target);
            if !starts {
                ok = false;
            }
        }
        let mut statement = String::new();
        if ok {
            let tail = if target == self.ctx.body_end {
                "Exit;".to_string()
            } else {
                format!("goto L{target:04X};")
            };
            statement = format!("  {tail}");
            if statement.len() > crate::s1b::STATEMENT_CAP {
                ok = false;
            }
        }
        if ok {
            let disp = target - first_end;
            if first_short {
                if disp.abs() > 127 {
                    ok = false;
                }
            } else if disp.abs() <= 127 {
                ok = false;
            }
        }
        if ok {
            let stop = stop.unwrap();
            if first_short && self.string_match_continue(pos, target) {
                self.commit_flat(pos, stop, "  Continue;".into());
                return RowVerdict::Commit(stop);
            }
            for n in pos..stop {
                self.consumed.insert(n);
            }
            self.found.gotos.insert(first_addr, (target, statement, first_end));
            return RowVerdict::Commit(stop);
        }
        RowVerdict::Next
    }

    /// Twin of `attempt_indexed_ptr_store`: ptable field store.
    pub fn attempt_indexed_ptr_store(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let scaled = std::panic::catch_unwind(|| {
            s1b_help::deep_scaled_index(
                &self.insns,
                pos,
                Some("unit".to_string()),
            )
        })
        .ok()
        .flatten();
        let Some((counter, factor, loadpos)) = scaled else {
            return RowVerdict::Next;
        };
        if loadpos >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let les = &self.insns[loadpos as usize];
        if les.reloc
            || les.id != X86_INS_LES
            || les.raw.len() != 4
            || les.raw[0] != 0xc4
            || les.raw[1] != 0xbd
        {
            return RowVerdict::Next;
        }
        let base = i64::from(les.raw[2]) | (i64::from(les.raw[3]) << 8);
        let mut cursor = loadpos + 1;
        let mut field = 0;
        if cursor < self.insns.len() as i64 {
            let add = &self.insns[cursor as usize];
            if !add.reloc
                && add.mnemonic == "add"
                && add.raw.len() == 4
                && add.raw[0] == 0x81
                && add.raw[1] == 0xc7
            {
                field =
                    i64::from(add.raw[2]) | (i64::from(add.raw[3]) << 8);
                cursor += 1;
            }
        }
        if cursor >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let store = &self.insns[cursor as usize];
        let raw = &store.raw;
        if store.reloc
            || store.id != X86_INS_MOV
            || raw.len() < 2
            || raw[0] != 0x26
            || raw[1] != 0xc6
        {
            return RowVerdict::Next;
        }
        let (disp, value) = if raw[2] == 0x45 && raw.len() == 5 {
            (i64::from(raw[3]), i64::from(raw[4]))
        } else if raw[2] == 0x05 && raw.len() == 4 {
            (0, i64::from(raw[3]))
        } else if raw[2] == 0x85 && raw.len() == 6 {
            (
                i64::from(raw[3]) | (i64::from(raw[4]) << 8),
                i64::from(raw[5]),
            )
        } else {
            return RowVerdict::Next;
        };
        let got = s1b_help::ptr_table_field(
            &self.ctx,
            counter.1,
            counter.2,
            0,
            factor,
            base,
            0,
        );
        if got.is_none() {
            return RowVerdict::Next;
        }
        let pointer = got.unwrap().0;
        let pointer = pointer.split('^').next().unwrap_or("");
        let cell = self.pointer_cell(base);
        if cell.is_none() {
            return RowVerdict::Next;
        }
        let (_, layout) = cell.unwrap();
        let dest = self.pointer_dest(pointer, &layout, field + disp);
        let entry = layout.get(&(field + disp));
        if dest.is_none() || entry.is_none() {
            return RowVerdict::Next;
        }
        let statement = if entry.unwrap().0 == "string" {
            if value != 0 {
                return RowVerdict::Next;
            }
            format!("  {} := '';", dest.unwrap())
        } else if entry.unwrap().0 == "byte" {
            format!("  {} := {value};", dest.unwrap())
        } else {
            return RowVerdict::Next;
        };
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let stop = cursor + 1;
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[cursor as usize]);
        self.found.flats.insert(first_addr, (end, vec![statement]));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_blockrw`: BlockRead/BlockWrite.
    pub fn attempt_blockrw(&mut self, pos: i64) -> RowVerdict {
        if let Some(hit) = self.typed_frame_transfer(pos) {
            return hit;
        }
        let hit = s1a::block_transfer_call(
            &self.insns,
            pos,
            &self.helper_names,
        );
        let Some(hit) = hit else {
            return self.indexed_file(pos, false).unwrap_or(RowVerdict::Next);
        };
        let (
            file_off,
            is_write,
            buf_kind,
            buf_target,
            count,
            res_kind,
            res_target,
            byte_length,
        ) = hit;
        let stop = self.take_rtl(pos, byte_length);
        let file_name = s1b_help::untyped_file_name(&self.ctx, file_off);
        if stop.is_none()
            || file_name.is_none()
            || self.standard_files.contains(&file_off)
        {
            return RowVerdict::Abort;
        }
        let buf_text = match (buf_kind, buf_target) {
            ("global", s1a::MoveBufTarget::Addr(target)) => {
                self.ctx.arrays.get(&target).map(|entry| entry.0.clone())
            }
            ("frame", s1a::MoveBufTarget::Addr(target)) => {
                self.ctx.frame_locals.get(&-target).and_then(|entry| {
                    if entry.1 == "buf" {
                        Some(entry.0.clone())
                    } else {
                        None
                    }
                })
            }
            ("gles", s1a::MoveBufTarget::Addr(target)) => {
                self.ctx.variables.get(&target).and_then(|variable| {
                    if variable.1 == "pointer" {
                        Some(format!("{}{}^", self.ctx.prefix, variable.0))
                    } else {
                        self.heap_buffer(target)
                    }
                })
            }
            ("fles", s1a::MoveBufTarget::Addr(target)) => {
                self.ctx.frame_locals.get(&-target).and_then(|entry| {
                    if entry.1 == "pointer" {
                        Some(format!("{}^", entry.0))
                    } else {
                        self.heap_buffer(target)
                    }
                })
            }
            ("abs", s1a::MoveBufTarget::Abs(seg, off)) => {
                Some(format!("Ptr(${seg:X}, {off})^"))
            }
            ("mem", s1a::MoveBufTarget::Abs(seg, off)) => {
                Some(format!("Mem[${seg:X}:{off}]"))
            }
            _ => None,
        };
        let Some(buf_text) = buf_text else {
            return RowVerdict::Abort;
        };
        let name = if is_write { "BlockWrite" } else { "BlockRead" };
        let file_name = file_name.unwrap();
        let Some(statement) = self.block_statement(name, &file_name, &buf_text, &count.to_string(), res_kind, res_target) else {
            return RowVerdict::Abort;
        };
        self.commit_file_io(pos, stop.unwrap(), statement)
    }

    fn block_statement(&self, name: &str, file_name: &str, buf_text: &str, count: &str,
                       res_kind: Option<&str>, res_target: Option<i64>) -> Option<String> {
        let statement = match (res_kind, res_target) {
            (None, _) => {
                format!("  {name}({file_name}, {buf_text}, {count});")
            }
            (Some("global"), Some(target)) => {
                let variable = self.ctx.variables.get(&target);
                if variable.is_none_or(|entry| entry.1 != "word") {
                    return None;
                }
                format!(
                    "  {name}({file_name}, {buf_text}, {count}, {}{});",
                    self.ctx.prefix,
                    variable.unwrap().0
                )
            }
            (Some("frame"), Some(target)) => {
                let entry = self.ctx.frame_locals.get(&-target);
                if entry.is_none_or(|entry| entry.1 != "word") {
                    return None;
                }
                format!(
                    "  {name}({file_name}, {buf_text}, {count}, {});",
                    entry.unwrap().0
                )
            }
            _ => return None,
        };
        Some(statement)
    }

    /// Twin of `attempt_real_trunc`: far Trunc div store.
    pub fn attempt_real_trunc(&mut self, pos: i64) -> RowVerdict {
        if pos + 10 > self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let load = &self.insns[pos as usize];
        if load.reloc
            || load.id != X86_INS_MOV
            || (load.raw.len() != 3 && load.raw.len() != 4)
            || load.raw.first() != Some(&0x8b)
        {
            return RowVerdict::Next;
        }
        let modrm = load.raw[1];
        if modrm & 0xc7 != 0x46 {
            return RowVerdict::Next;
        }
        let src_depth = if load.raw.len() == 3 {
            i64::from(load.raw[2] as i8)
        } else {
            i64::from(i16::from_le_bytes([load.raw[2], load.raw[3]]))
        };
        if src_depth <= 0 {
            return RowVerdict::Next;
        }
        let extend = &self.insns[pos as usize + 1];
        if extend.reloc || extend.raw != [0x99] {
            return RowVerdict::Next;
        }
        if !self.helper_named(pos + 2, "int_to_real") {
            return RowVerdict::Next;
        }
        let mantissa = &self.insns[pos as usize + 3];
        if mantissa.reloc || mantissa.raw != [0xb9, 0x82, 0x00] {
            return RowVerdict::Next;
        }
        let zero_si = &self.insns[pos as usize + 4];
        let zero_di = &self.insns[pos as usize + 5];
        if zero_si.reloc
            || zero_si.raw != [0x31, 0xf6]
            || zero_di.reloc
            || zero_di.raw != [0x31, 0xff]
        {
            return RowVerdict::Next;
        }
        if !self.helper_named(pos + 6, "real_div")
            || !self.helper_named(pos + 7, "real_trunc")
        {
            return RowVerdict::Next;
        }
        let les = &self.insns[pos as usize + 8];
        if les.reloc
            || les.id != X86_INS_LES
            || (les.raw.len() != 3 && les.raw.len() != 4)
            || les.raw.first() != Some(&0xc4)
            || les.raw[1] & 0xc7 != 0x46
        {
            return RowVerdict::Next;
        }
        let dst_depth = if les.raw.len() == 3 {
            i64::from(les.raw[2] as i8)
        } else {
            i64::from(i16::from_le_bytes([les.raw[2], les.raw[3]]))
        };
        if dst_depth <= 0 {
            return RowVerdict::Next;
        }
        let store = &self.insns[pos as usize + 9];
        if store.reloc || store.raw != [0x26, 0x89, 0x05] {
            return RowVerdict::Next;
        }
        let source = match s1b_help::value_param(&self.ctx, src_depth) {
            Some(source) => Some(source),
            None => {
                let var_slot = self.ctx.slots.iter().find(|slot| {
                    slot.offset == src_depth
                        && slot.is_var
                        && !slot.is_link
                        && !slot.is_result
                });
                if var_slot.is_none_or(|slot| slot.size != 2) {
                    return RowVerdict::Next;
                }
                let index = self
                    .ctx
                    .slots
                    .iter()
                    .position(|slot| slot.offset == src_depth)
                    .unwrap();
                Some((
                    s1b_help::param_slot_name(index as i64),
                    var_slot.unwrap().clone(),
                ))
            }
        };
        let destination = s1b_help::far_param_name(&self.ctx, dst_depth);
        let dst_slot = self
            .ctx
            .slots
            .iter()
            .find(|slot| slot.offset == dst_depth && slot.is_var);
        if source.is_none() || destination.is_none() || dst_slot.is_none() {
            return RowVerdict::Next;
        }
        let (source_name, source_slot) = source.unwrap();
        let dst_slot = dst_slot.unwrap();
        if source_slot.size != 2
            || (source_slot.typename != "Integer"
                && source_slot.typename != "Word")
            || (dst_slot.typename != "Integer" && dst_slot.typename != "Word")
        {
            return RowVerdict::Next;
        }
        let argument = if source_slot.typename == "Integer" {
            source_name
        } else {
            format!("Integer({source_name})")
        };
        let statement = format!(
            "  {} := Trunc({argument} / 2.0);",
            destination.unwrap()
        );
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        for n in pos..pos + 10 {
            self.consumed.insert(n);
        }
        let first_addr = self.insns[pos as usize].addr;
        let end = insn_end(&self.insns[pos as usize + 9]);
        self.found.flats.insert(first_addr, (end, vec![statement]));
        RowVerdict::Commit(pos + 10)
    }

    /// Twin of `attempt_indexed_assign`: `T[C] := 'lit'`.
    pub fn attempt_indexed_assign(&mut self, pos: i64) -> RowVerdict {
        let access = s1a::frame_char_store(&self.insns, pos)
            .map(|(d, i, v, wide, len)| (d, i, v, wide, len, None))
            .or_else(|| {
                s1a::frame_char_read(&self.insns, pos)
                    .map(|(d, i, v, wide, k, len)| (d, i, v, wide, len, Some(k)))
            });
        if let Some((depth, counter, source, widened, length, adjust)) = access {
            let (Some(stop), Some((_, base)), Some(idx), Some(value)) = (
                self.take(pos, length),
                self.frame_string(depth),
                self.ctx.frame_locals.get(&counter),
                self.ctx.frame_locals.get(&source),
            ) else {
                return RowVerdict::Next;
            };
            let types_ok = if widened {
                idx.1 == "byte" && value.1 == "byte"
            } else {
                (idx.1 == "word" || idx.1 == "integer")
                    && (value.1 == "integer" || (adjust.is_some() && value.1 == "word"))
            };
            if !types_ok || (pos + 1..stop)
                .any(|m| self.jumpers.contains_key(&self.insns[m as usize].addr))
            {
                return RowVerdict::Next;
            }
            let line = if adjust == Some(0) {
                format!("  {} := Ord({base}[{}]);", value.0, idx.0)
            } else if let Some(k) = adjust {
                format!("  {} := Ord({base}[{} + {k}]);", value.0, idx.0)
            } else {
                format!("  {base}[{}] := Chr({});", idx.0, value.0)
            };
            if line.len() > crate::s1b::STATEMENT_CAP {
                return RowVerdict::Next;
            }
            self.commit_flat(pos, stop, line);
            return RowVerdict::Commit(stop);
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let got = std::panic::catch_unwind(|| {
            s1a::indexed_str_assign(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some((literal, counter, factor, base, maxlen, byte_length)) =
            got
        else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        let index_text = self.counter_text(counter.0, counter.1).or_else(|| {
            if counter.0 != "global" {
                return None;
            }
            let entry = self.ctx.variables.get(&counter.1)?;
            // The indexed assignment zero-extends the loaded byte.
            (entry.1 == "shortint").then(|| {
                format!("Byte({})", s1b_help::var_text(&self.ctx, counter.1, entry))
            })
        });
        if index_text.is_none() {
            return RowVerdict::Next;
        }
        let index_text = index_text.unwrap();
        if let Some(layout) = self.ctx.table_layouts.get(&base) {
            if layout.1 == factor {
                if layout.2 != "string" || layout.3 != Some(maxlen) {
                    return RowVerdict::Next;
                }
                let name = match self.ctx.variables.get(&base) {
                    Some(entry) if entry.1 == "table" => entry.0.clone(),
                    _ => return RowVerdict::Next,
                };
                if !self.note_literal(literal) {
                    return RowVerdict::Next;
                }
                let statement = format!(
                    "  {}{}[{index_text}] := {};",
                    self.ctx.prefix,
                    name,
                    s1b_help::pas_string_literal(
                        self.ctx.record_text.get(&literal).unwrap()
                    )
                );
                if statement.len() > crate::s1b::STATEMENT_CAP {
                    return RowVerdict::Next;
                }
                for n in pos..stop {
                    self.consumed.insert(n);
                }
                let end = insn_end(&self.insns[(stop - 1) as usize]);
                self.found.flats.insert(first_addr, (end, vec![statement]));
                return RowVerdict::Commit(stop);
            }
        }
        let rec_bases: Vec<(i64, i64, i64, Vec<(i64, String, Option<i64>)>)> =
            self.ctx.record_layouts.iter().map(|(base, layout)| {
                (*base, layout.stride, layout.lo, layout.fields.clone())
            }).collect();
        for (rec_base, stride, lo, fields) in rec_bases.iter() {
            if *stride != factor {
                continue;
            }
            let name = s1b_help::record_name(&self.ctx, *rec_base);
            if name.is_none() {
                continue;
            }
            let name = name.unwrap();
            for (off, kind, capacity) in fields.iter() {
                if kind != "string" || *capacity != Some(maxlen) {
                    continue;
                }
                let folded = base == *rec_base + *off - *stride;
                if !(folded || (base == *rec_base + *off && *lo == 0)) {
                    continue;
                }
                let mut target = index_text.clone();
                if folded && *lo == 0 {
                    target = if target.contains(' ')
                        || target.contains('+')
                        || target.contains('-')
                    {
                        format!("({target}) - 1")
                    } else {
                        format!("{target} - 1")
                    };
                }
                if !self.note_literal(literal) {
                    return RowVerdict::Next;
                }
                let statement = format!(
                    "  {name}[{target}].F{off:04X} := {};",
                    s1b_help::pas_string_literal(
                        self.ctx.record_text.get(&literal).unwrap()
                    )
                );
                if statement.len() > crate::s1b::STATEMENT_CAP {
                    return RowVerdict::Next;
                }
                for n in pos..stop {
                    self.consumed.insert(n);
                }
                let end = insn_end(&self.insns[(stop - 1) as usize]);
                self.found.flats.insert(first_addr, (end, vec![statement]));
                return RowVerdict::Commit(stop);
            }
        }
        RowVerdict::Next
    }

    /// Match the span landing gate: a short-circuit expression owns its
    /// internal jumps. Only an incoming transfer needs an interior label.
    fn main_call_has_interior_label(&self, pos: i64, stop: i64) -> bool {
        if !self.ctx.main_body || !(pos + 1..stop).any(|i| self.label_addrs.contains(&self.insns[i as usize].addr)) {
            return false;
        }
        let start = self.insns[pos as usize].addr;
        let end = self.insns[stop as usize - 1].end();
        self.insns[..pos as usize].iter().chain(&self.insns[stop as usize..])
            .any(|ins| ins.branch_target.is_some_and(|target| start < target && target < end))
    }

    /// An own procedure can shadow an imported custom entry. Keep the
    /// qualified spelling only when the caller can actually name the unit.
    fn simple_call_name<'a>(&'a self, key: (i64, i64), name: &'a str) -> Option<&'a str> {
        if key.0 != self.ctx.paragraph && self.ctx.code_units.contains_key(&key.0)
            && self.sigs_hm.get(&key.0).and_then(|group| group.get(&key.1)).is_none()
            && self.ctx.spans.iter().any(|&s| s1b_help::own_name(&self.ctx, s).eq_ignore_ascii_case(name))
        {
            self.ctx.cross_names.get(&key).map(String::as_str)
        } else {
            Some(name)
        }
    }

    /// Leave Boolean loop exits intact even when the repeat row could not name the function.
    fn main_call_allowed(&self, pos: i64, call_pos: i64, words: i64) -> bool {
        if self.main_call_has_interior_label(pos, call_pos + 1) {
            return false;
        }
        if words == 0 && (s1a::repeat_bool_end(&self.insns, call_pos).is_some()
            || s1a::repeat_bool_far_end(&self.insns, call_pos).is_some())
        {
            return false;
        }
        let Some((seg, off)) = self.insns[call_pos as usize].far_call else { return false };
        if let Some(&(nargs, bytes)) = self.sigs_hm.get(&seg).and_then(|group| group.get(&off)) {
            return nargs == i64::from(words != 0) && bytes.is_none_or(|size| size == words * 2);
        }
        self.ctx.far_arity.as_ref().is_some_and(|arity| arity.get(&(seg, off)) == Some(&words))
    }

    /// Twin of `attempt_ioresult_check`: IOResult error call.
    pub fn attempt_ioresult_check(&mut self, pos: i64) -> RowVerdict {
        let first = crate::span::at(&self.insns, pos);
        if !self.is_helper(first, "ioresult") {
            return RowVerdict::Next;
        }
        if pos + 4 >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let first_addr = first.addr;
        let test = &self.insns[pos as usize + 1];
        let jump = &self.insns[pos as usize + 2];
        let push = &self.insns[pos as usize + 3];
        let mut call_pos = pos + 4;
        if test.reloc || test.raw != [0x09, 0xc0] {
            return RowVerdict::Next;
        }
        if jump.reloc
            || (jump.id != X86_INS_JE || has_pfx(&jump.raw, &[0xF2]))
            || jump.raw.len() != 2
            || jump.branch_target.is_none()
            || jump.branch_target.is_some_and(|target| {
                target <= insn_end(jump)
            })
        {
            return RowVerdict::Next;
        }
        if push.reloc {
            return RowVerdict::Next;
        }
        let arg;
        if push.raw.first() == Some(&0x6a)
            && push.raw.len() == 2
            && push.raw[1] < 0x80
        {
            arg = i64::from(push.raw[1]);
        } else if push.raw.first() == Some(&0x68) && push.raw.len() == 3 {
            arg = i64::from(push.raw[1]) | (i64::from(push.raw[2]) << 8);
            if arg <= 0x7f {
                return RowVerdict::Next;
            }
        } else if push.raw.first() == Some(&0xb8)
            && push.raw.len() == 3
            && pos + 5 < self.insns.len() as i64
        {
            let nxt = &self.insns[pos as usize + 4];
            if nxt.reloc || nxt.raw != [0x50] {
                return RowVerdict::Next;
            }
            arg = i64::from(push.raw[1]) | (i64::from(push.raw[2]) << 8);
            call_pos = pos + 5;
        } else {
            return RowVerdict::Next;
        }
        let call = &self.insns[call_pos as usize];
        if call.id != X86_INS_LCALL || call.far_call.is_none() {
            return RowVerdict::Next;
        }
        // In the main program a longer skip owns the following statements
        // too. Let the ordinary IOResult condition retain the whole body.
        if self.ctx.main_body && jump.branch_target != Some(insn_end(call)) {
            return RowVerdict::Next;
        }
        let (seg, off) = call.far_call.unwrap();
        if seg == self.ctx.paragraph || !self.ctx.code_units.contains_key(&seg)
        {
            return RowVerdict::Next;
        }
        let entry = self
            .ctx
            .entries
            .get(&seg)
            .and_then(|group| group.get(&off));
        if entry.is_none() {
            return RowVerdict::Next;
        }
        if self.ctx.main_body {
            if !self.main_call_allowed(pos, call_pos, 1) {
                return RowVerdict::Next;
            }
        } else if self.ctx.far_arity.as_ref().is_some_and(|arity| {
            arity.get(&(seg, off)) != Some(&1)
        }) {
            return RowVerdict::Next;
        }
        let mut lname = entry.unwrap().clone();
        if self.ctx.spans.iter().any(|s| {
            s1b_help::own_name(&self.ctx, *s) == lname
        }) {
            match self.ctx.cross_names.get(&(seg, off)) {
                Some(qualified) => lname = qualified.clone(),
                None => return RowVerdict::Next,
            }
        }
        let byte_length = insn_end(call) - first_addr;
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        let statement =
            format!("  if IOResult <> 0 then {lname}({arg});");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        self.found.crossed.insert((seg, off));
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.found.flats.insert(first_addr, (end, vec![statement]));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_str_pair_repeat`: `until A = B`.
    pub fn attempt_str_pair_repeat(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let got = std::panic::catch_unwind(|| {
            s1a::str_pair_cmp(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some((left_arm, right_arm, target, byte_length, text)) = got
        else {
            return RowVerdict::Next;
        };
        if target < first_addr {
            let left = self.operand_side_text(&left_arm);
            if left.is_none() {
                return RowVerdict::Next;
            }
            let right = self.operand_side_text(&right_arm);
            if right.is_none() {
                return RowVerdict::Next;
            }
            let stop = self.take_rtl(pos, byte_length);
            let Some(stop) = stop else {
                return RowVerdict::Next;
            };
            let statement = format!(
                "  until {} {text} {};",
                left.unwrap(),
                right.unwrap()
            );
            if statement.len() > crate::s1b::STATEMENT_CAP {
                return RowVerdict::Next;
            }
            let end = insn_end(&self.insns[(stop - 1) as usize]);
            if !self.loop_ok(target, pos, end) {
                return RowVerdict::Next;
            }
            for n in pos..stop {
                self.consumed.insert(n);
            }
            self.found.repeats.insert(first_addr, (target, end, statement));
            return RowVerdict::Commit(stop);
        }
        if target != self.ctx.body_end && !self.by_addr.contains_key(&target)
        {
            return RowVerdict::Next;
        }
        let fstop = self.take_rtl(pos, byte_length);
        if fstop.is_none_or(|fstop| fstop >= self.insns.len() as i64) {
            return RowVerdict::Next;
        }
        let fstop = fstop.unwrap();
        let jmp = &self.insns[fstop as usize];
        let top = if (jmp.id == X86_INS_JMP && !has_pfx(&jmp.raw, &[0xF2])) && !jmp.reloc {
            jmp.branch_target
        } else {
            None
        };
        let total = match top {
            Some(_) => {
                self.take(pos, byte_length + jmp.raw.len() as i64)
            }
            None => None,
        };
        let mut fok = total.is_some()
            && top.is_some_and(|top| {
                self.by_addr.contains_key(&top) && top < first_addr
            });
        if fok && top.is_some() {
            let top = top.unwrap();
            let disp = top - insn_end(jmp);
            if jmp.raw.first() == Some(&0xeb) {
                fok = disp.abs() <= 127;
            } else {
                fok = disp.abs() > 127;
            }
        }
        if !fok || top.is_none() {
            return RowVerdict::Next;
        }
        let top = top.unwrap();
        let total = total.unwrap();
        if (pos + 1..total)
            .any(|k| self.jumpers.contains_key(&self.insns[k as usize].addr))
        {
            return RowVerdict::Next;
        }
        let left = self.operand_side_text(&left_arm);
        if left.is_none() {
            return RowVerdict::Next;
        }
        let right = self.operand_side_text(&right_arm);
        if right.is_none() {
            return RowVerdict::Next;
        }
        let taken_rel = if text == "<>" { "=" } else { "<>" };
        let statement = format!(
            "  until {} {taken_rel} {};",
            left.unwrap(),
            right.unwrap()
        );
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let end = insn_end(&self.insns[(total - 1) as usize]);
        if !self.loop_ok(top, pos, end) {
            return RowVerdict::Next;
        }
        for n in pos..total {
            self.consumed.insert(n);
        }
        self.found.repeats.insert(first_addr, (top, end, statement));
        RowVerdict::Commit(total)
    }

    /// Twin of `attempt_word_table_store`: `T[C] := V`.
    pub fn attempt_word_table_store(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let mut value = None;
        let mut chain = pos;
        let load = crate::span::at(&self.insns, pos);
        if !load.reloc
            && load.id == X86_INS_MOV
            && load.raw[0] == 0x8b
            && ((load.raw.len() == 3 && load.raw[1] == 0x46)
                || (load.raw.len() == 4 && load.raw[1] == 0x86))
        {
            let disp = if load.raw.len() == 3 {
                i64::from(load.raw[2] as i8)
            } else {
                i64::from(i16::from_le_bytes([load.raw[2], load.raw[3]]))
            };
            if disp < 0 {
                let entry = self.ctx.frame_locals.get(&-disp);
                if entry.is_some_and(|entry| {
                    entry.1 == "word" || entry.1 == "integer"
                }) {
                    value = Some(entry.unwrap().0.clone());
                    chain = pos + 1;
                }
            }
        }
        let scaled = std::panic::catch_unwind(|| {
            s1b_help::deep_scaled_index(
                &self.insns,
                chain,
                Some("unit".to_string()),
            )
        })
        .ok()
        .flatten();
        let Some((counter, factor, mut loadpos)) = scaled else {
            return RowVerdict::Next;
        };
        if factor != 2 || counter.1 != "local" {
            return RowVerdict::Next;
        }
        let depth = counter.2;
        let entry = self.ctx.frame_locals.get(&depth);
        if entry.is_none_or(|entry| {
            entry.1 != "byte" && entry.1 != "word" && entry.1 != "integer"
        }) {
            return RowVerdict::Next;
        }
        let entry = entry.unwrap();
        let widened = loadpos - chain - 1 == 3;
        if (entry.1 == "byte") != widened {
            return RowVerdict::Next;
        }
        if value.is_none() {
            if loadpos >= self.insns.len() as i64
                || self.insns[loadpos as usize].raw != [0x31, 0xc0]
                || self.insns[loadpos as usize].reloc
            {
                return RowVerdict::Next;
            }
            value = Some("0".to_string());
            loadpos += 1;
        }
        if loadpos >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let store = &self.insns[loadpos as usize];
        if store.reloc
            || store.id != X86_INS_MOV
            || store.raw.len() != 4
            || store.raw[0] != 0x89
            || store.raw[1] != 0x85
        {
            return RowVerdict::Next;
        }
        let base = i64::from(store.raw[2]) | (i64::from(store.raw[3]) << 8);
        let layout = self.ctx.table_layouts.get(&base);
        let var = self.ctx.variables.get(&base);
        if layout.is_none_or(|layout| {
            layout.1 != 2 || (layout.2 != "word" && layout.2 != "integer")
        }) || var.is_none_or(|var| var.1 != "table")
        {
            return RowVerdict::Next;
        }
        let var = var.unwrap();
        let name = if self.ctx.local_tables.contains(&base) {
            var.0.clone()
        } else {
            format!("{}{}", self.ctx.prefix, var.0)
        };
        let statement =
            format!("  {name}[{}] := {};", entry.0, value.unwrap());
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let byte_length: i64 = self.insns[pos as usize..(loadpos + 1) as usize]
            .iter()
            .map(|i| i.raw.len() as i64)
            .sum();
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[loadpos as usize]);
        self.found.flats.insert(first_addr, (end, vec![statement]));
        RowVerdict::Commit(stop)
    }

    /// Length goto then first-character if.
    fn frame_string_guards(&mut self, pos: i64) -> Option<RowVerdict> {
        let seq = self.insns.get(pos as usize..)?.get(..15)?;
        let &[0x8a, 0x46, disp @ 128..=255] = seq[0].raw.as_slice() else { return None };
        let &[0xba, lo, hi] = seq[2].raw.as_slice() else { return None };
        let stride = i64::from(u16::from_le_bytes([lo, hi]));
        let &[0x80, 0xbb, lo, hi, 0] = seq[5].raw.as_slice() else { return None };
        let folded = -i64::from(i16::from_le_bytes([lo, hi]));
        let &[0x80, 0xbb, lo, hi, value] = seq[13].raw.as_slice() else { return None };
        let depth = 256 - i64::from(disp);
        if seq[1].raw != [0x30, 0xe4] || seq[3].raw != [0xf7, 0xe2]
            || seq[4].raw != [0x8b, 0xf8] || seq[6].raw != [0x75, 3]
            || seq[7].raw.first() != Some(&0xe9) || seq[14].raw.first() != Some(&0x75)
            || (0..5).any(|i| seq[i].raw != seq[i + 8].raw) || seq.iter().any(|i| i.reloc)
            || folded <= 1 || folded != 1 - i64::from(i16::from_le_bytes([lo, hi]))
            || !(3..=256).contains(&stride) || self.ctx.frame_locals.get(&depth)?.1 != "byte"
        {
            return None;
        }
        let name = s1b_help::frame_array_element(&self.ctx, folded, stride, "local", depth)?;
        let (start, end) = (seq[0].addr, seq[7].end());
        let (target, join) = (seq[7].branch_target?, seq[14].branch_target?);
        let line = format!("  if Length({name}) = 0 then goto L{target:04X};");
        if !self.by_addr.contains_key(&target) || target <= end + 127
            || join <= seq[14].end() || join >= target || line.len() > crate::s1b::STATEMENT_CAP
            || self.take(pos, end - start)? != pos + 8
            || seq[1..8].iter().any(|i| self.jumpers.contains_key(&i.addr))
            || self.jumpers.get(&seq[8].addr)?.as_slice() != [seq[6].addr]
        {
            return None;
        }
        let cond = format!("{name}[1] = {}", s1a::char_literal(i64::from(value)));
        let got = ("table".into(), 0, 0, true, 1, "jne".into(), join, seq[14].end() - seq[8].addr);
        let stop = self.commit_cond(Some(got), pos + 8, Some(&cond))?;
        self.found.gotos.insert(start, (target, line, end));
        self.consumed.extend(pos..pos + 8);
        Some(RowVerdict::Commit(stop))
    }

    // Both false paths use E9 to the same join. TPC skips the first
    // transfer on a nonzero table byte and the second on a clear flag.
    fn table_and_local_flag(
        &mut self, pos: i64, second: i64, target: i64, table: &str,
    ) -> Option<i64> {
        let (_, depth, 0, true, 0, branch, skip, _) =
            s1a::local_cmp_cond(&self.insns, second)? else { return None };
        let transfer = self.insns.get(second as usize + 2)?;
        let end = insn_end(transfer);
        if branch != "je" || skip != end || transfer.reloc
            || !matches!(transfer.raw.as_slice(), [0xe9, _, _])
            || transfer.branch_target != Some(target) || target - end <= 127
        {
            return None;
        }
        let flag = self.ctx.frame_locals.get(&depth)?;
        if flag.1 != "byte" {
            return None;
        }
        let text = format!("({table} <> 0) and ({} = 0)", flag.0);
        let length = end - self.insns[pos as usize].addr;
        let got = ("table".into(), 0, 0, true, 1, branch, target, length);
        self.commit_cond_scoped(Some(got), pos, Some(&text), false, true)
    }

    /// Twin of `attempt_byte_table_goto`: table if-goto.
    pub fn attempt_byte_table_goto(&mut self, pos: i64) -> RowVerdict {
        if let Some(result) = self.frame_string_guards(pos) {
            return result;
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let got = std::panic::catch_unwind(|| {
            s1a::byte_counter_load_adjust(
                &self.insns,
                pos,
                Some("unit".to_string()),
            )
        })
        .ok()
        .flatten();
        let Some((counter, widened, adjust, loadpos)) = got else {
            return RowVerdict::Next;
        };
        if loadpos + 3 > self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let cmp_ins = &self.insns[loadpos as usize];
        let jcc = &self.insns[loadpos as usize + 1];
        let jump = &self.insns[loadpos as usize + 2];
        if cmp_ins.reloc
            || cmp_ins.raw.len() != 5
            || cmp_ins.raw[0] != 0x80
            || !matches!(cmp_ins.raw[1], 0xbd | 0xbb)
        {
            return RowVerdict::Next;
        }
        if jump.reloc
            || (jump.id != X86_INS_JMP || has_pfx(&jump.raw, &[0xF2]))
            || (jump.raw.len() != 2 && jump.raw.len() != 3)
            || jump.branch_target.is_none()
        {
            return RowVerdict::Next;
        }
        if has_pfx(&jcc.raw, &[0xF2]) {
            return RowVerdict::Next;
        }
        let cond = match jcc.id {
            X86_INS_JNE => "=",
            X86_INS_JE => "<>",
            X86_INS_JL => ">=",
            X86_INS_JGE => "<",
            X86_INS_JLE => ">",
            X86_INS_JG => "<=",
            X86_INS_JB => ">=",
            X86_INS_JAE => "<",
            X86_INS_JBE => ">",
            X86_INS_JA => "<=",
            _ => return RowVerdict::Next,
        };
        if jcc.raw.len() != 2 || jcc.reloc || jcc.branch_target.is_none() {
            return RowVerdict::Next;
        }
        let jump_end = insn_end(jump);
        if jcc.branch_target != Some(jump_end)
            || jump.branch_target == Some(jump_end)
        {
            return RowVerdict::Next;
        }
        let base =
            i64::from(cmp_ins.raw[2]) | (i64::from(cmp_ins.raw[3]) << 8);
        let imm = cmp_ins.raw[4];
        let target = jump.branch_target.unwrap();
        let byte_length: i64 = self.insns[pos as usize..(loadpos + 3) as usize]
            .iter()
            .map(|i| i.raw.len() as i64)
            .sum();
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        let depth = counter.2;
        let entry = self.ctx.frame_locals.get(&depth);
        if entry.is_none_or(|entry| {
            entry.1 != "byte" && entry.1 != "word" && entry.1 != "integer"
        }) {
            return RowVerdict::Next;
        }
        let entry = entry.unwrap();
        if (entry.1 == "byte") != widened {
            return RowVerdict::Next;
        }
        if matches!(jcc.mnemonic.as_str(), "jl" | "jge" | "jle" | "jg") {
            return RowVerdict::Next;
        }
        if target != self.ctx.body_end && !self.by_addr.contains_key(&target)
        {
            return RowVerdict::Next;
        }
        if (pos + 1..stop)
            .any(|m| self.jumpers.contains_key(&self.insns[m as usize].addr))
        {
            return RowVerdict::Next;
        }
        let (name, literal) = if cmp_ins.raw[1] == 0xbb {
            // TPC compares S[I] at [bp+di-depth]. A long forward
            // character guard skips the near jump on the inverse test.
            let depth = -i64::from(base as i16);
            if depth <= 128 || widened || adjust != 0 || target <= jump_end + 127
                || !matches!(jcc.raw.as_slice(), [0x74 | 0x75, 3])
                || jump.raw.first() != Some(&0xe9)
            {
                return RowVerdict::Next;
            }
            let Some((_, name)) = self.frame_string(depth) else {
                return RowVerdict::Next;
            };
            (name, s1a::char_literal(i64::from(imm)))
        } else {
            let layout = self.ctx.table_layouts.get(&base);
            let var = self.ctx.variables.get(&base);
            if layout.is_none_or(|layout| layout.1 != 1 || layout.2 != "byte")
                || var.is_none_or(|var| var.1 != "table")
            {
                return RowVerdict::Next;
            }
            let var = var.unwrap();
            let name = if self.ctx.local_tables.contains(&base) {
                var.0.clone()
            } else {
                format!("{}{}", self.ctx.prefix, var.0)
            };
            (name, imm.to_string())
        };
        let index = if adjust == 0 {
            entry.0.clone()
        } else {
            format!("{} + {adjust}", entry.0)
        };
        let flag_pair = widened && adjust > 0 && imm == 0 && cond == "=" && jump.raw[0] == 0xe9;
        // A long then-body reverses the short test and jumps over
        // the body. A bounded loop may contain a forward break.
        if !widened && entry.1 == "word" && (2..=32767).contains(&adjust)
            && imm == 0 && jcc.raw == [0x75, 3] && jump.raw.first() == Some(&0xe9)
            && target > jump_end + 127
        {
            let bounded = s1a::biased_byte_bound(
                &self.insns, pos as usize, loadpos as usize, depth, adjust,
            ).is_some_and(|limit| self.ctx.table_layouts.get(&base).is_some_and(|layout| limit < layout.0));
            let got = ("table".into(), 0, 0, true, 1, "je".into(), target, byte_length);
            let text = format!("{name}[{index}] <> 0");
            if let Some(end) = self.commit_cond_scoped(Some(got), pos, Some(&text), false, bounded) {
                return RowVerdict::Commit(end);
            }
        }
        if flag_pair {
            if let Some(end) = self.table_and_local_flag(
                pos, stop, target, &format!("{name}[{index}]"),
            ) {
                return RowVerdict::Commit(end);
            }
        }
        let statement = format!(
            "  if {name}[{index}] {cond} {literal} then goto L{target:04X};"
        );
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.found.gotos.insert(first_addr, (target, statement, end));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_far_call_result`: far result store.
    pub fn attempt_far_call_result(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let hit = std::panic::catch_unwind(|| {
            s1a::far_slot_random(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some((depth, _, limit, is_var, addend, callee, byte_length)) =
            hit
        else {
            return RowVerdict::Next;
        };
        let name = s1b_help::far_param_name(&self.ctx, depth);
        if name.is_none() {
            return RowVerdict::Next;
        }
        let name = name.unwrap();
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Abort;
        };
        let argument = if is_var {
            let entry = self.ctx.variables.get(&limit);
            if entry.is_none_or(|entry| {
                entry.1 != "word" && entry.1 != "integer"
            }) {
                return RowVerdict::Next;
            }
            format!("{}{}", self.ctx.prefix, entry.unwrap().0)
        } else {
            format!("{limit}")
        };
        let suffix = if addend != 0 {
            format!(" + {addend}")
        } else {
            String::new()
        };
        let statement = match &callee {
            s1a::RandomCallee::Helper(helper)
                if helper == "random_limit" && self.take_rtl(pos, byte_length).is_some() =>
            {
                format!("  {name} := Random({argument}){suffix};")
            }
            s1a::RandomCallee::Helper(_) => return RowVerdict::Next,
            _ => {
                let slots;
                let call_name;
                let result;
                match &callee {
                    s1a::RandomCallee::Manual(target)
                    | s1a::RandomCallee::Near(target) => {
                        let Some(target) = target else {
                            return RowVerdict::Next;
                        };
                        slots = self.ctx.params.get(target).cloned();
                        result = self.ctx.results.get(target).cloned();
                        let seen = self
                            .ctx
                            .entries
                            .get(&self.ctx.paragraph)
                            .is_some_and(|observed| {
                                observed.contains_key(target)
                            });
                        if !seen && *target >= self.ctx.body_start - 3 {
                            return RowVerdict::Next;
                        }
                        call_name = Some(s1b_help::own_name(
                            &self.ctx,
                            *target,
                        ));
                    }
                    s1a::RandomCallee::Far(seg, off) => {
                        if *seg == self.ctx.paragraph {
                            slots = self.ctx.params.get(off).cloned();
                            result = self.ctx.results.get(off).cloned();
                            let seen = self
                                .ctx
                                .entries
                                .get(&self.ctx.paragraph)
                                .is_some_and(|observed| {
                                    observed.contains_key(off)
                                });
                            if !seen && *off >= self.ctx.body_start - 3 {
                                return RowVerdict::Next;
                            }
                            call_name = Some(s1b_help::own_name(
                                &self.ctx,
                                *off,
                            ));
                        } else {
                            let key = (*seg, *off);
                            slots =
                                self.ctx.cross_slots.get(&key).cloned();
                            result =
                                self.ctx.cross_results.get(&key).cloned();
                            call_name =
                                self.ctx.cross_names.get(&key).cloned();
                            let seen = self
                                .ctx
                                .entries
                                .get(seg)
                                .is_some_and(|observed| {
                                    observed.contains_key(off)
                                });
                            if !seen {
                                return RowVerdict::Next;
                            }
                        }
                    }
                    s1a::RandomCallee::Helper(_) => {
                        return RowVerdict::Next;
                    }
                }
                if slots.is_none()
                    || call_name.is_none()
                    || result.as_deref() != Some("Word")
                {
                    return RowVerdict::Next;
                }
                let declarable: Vec<_> = slots
                    .unwrap()
                    .iter()
                    .filter(|s| !s.is_link && !s.is_result)
                    .cloned()
                    .collect();
                if declarable.len() != 1 || declarable[0].size != 2 {
                    return RowVerdict::Next;
                }
                format!(
                    "  {name} := {}({argument}){suffix};",
                    call_name.unwrap()
                )
            }
        };
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.found.flats.insert(first_addr, (end, vec![statement]));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_str_empty_or`: empty-or-pair or-if.
    pub fn attempt_str_empty_or(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        if pos + 5 > self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let mov = &self.insns[pos as usize];
        let mul = &self.insns[pos as usize + 1];
        let todi = &self.insns[pos as usize + 2];
        let cmp_ins = &self.insns[pos as usize + 3];
        let je = &self.insns[pos as usize + 4];
        if mov.reloc
            || mov.raw.first() != Some(&0xb8)
            || mov.raw.len() != 3
        {
            return RowVerdict::Next;
        }
        let factor = i64::from(mov.raw[1]) | (i64::from(mov.raw[2]) << 8);
        if factor == 0
            || mul.reloc
            || mul.raw.len() != 4
            || mul.raw[0] != 0xf7
            || mul.raw[1] != 0xa6
        {
            return RowVerdict::Next;
        }
        let disp = i64::from(i16::from_le_bytes([mul.raw[2], mul.raw[3]]));
        if disp >= 0 {
            return RowVerdict::Next;
        }
        if todi.reloc || todi.raw != [0x8b, 0xf8] {
            return RowVerdict::Next;
        }
        if cmp_ins.reloc
            || cmp_ins.raw.len() != 5
            || cmp_ins.raw[0] != 0x80
            || cmp_ins.raw[1] != 0xbd
            || cmp_ins.raw[4] != 0
        {
            return RowVerdict::Next;
        }
        let base =
            i64::from(cmp_ins.raw[2]) | (i64::from(cmp_ins.raw[3]) << 8);
        if je.reloc
            || je.raw.first() != Some(&0x74)
            || je.raw.len() != 2
            || je.branch_target.is_none()
            || je.branch_target.is_some_and(|target| target <= first_addr)
        {
            return RowVerdict::Next;
        }
        let head = je.branch_target.unwrap();
        let cur = pos + 5;
        let got = std::panic::catch_unwind(|| {
            s1a::str_pair_cmp(&self.insns, cur, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some((left_arm, right_arm, target, nbytes, text)) = got
        else {
            return RowVerdict::Next;
        };
        if text != "<>" || target != head {
            return RowVerdict::Next;
        }
        let table_ok = match &left_arm {
            crate::m1::OperandArm::Table(part, _) => {
                part.0 == "local"
                    && part.1 == -disp
                    && part.2 == 0
                    && part.3 == factor
                    && part.4 == base
            }
            _ => false,
        };
        if !table_ok {
            return RowVerdict::Next;
        }
        let nstop = self.take_rtl(cur, nbytes);
        if nstop.is_none_or(|nstop| nstop >= self.insns.len() as i64) {
            return RowVerdict::Next;
        }
        let nstop = nstop.unwrap();
        let jmp = &self.insns[nstop as usize];
        if jmp.reloc
            || (jmp.id != X86_INS_JMP || has_pfx(&jmp.raw, &[0xF2]))
            || jmp.raw.first() != Some(&0xe9)
            || jmp.raw.len() != 3
            || jmp.branch_target.is_none()
            || jmp.branch_target.is_some_and(|join| {
                join - insn_end(jmp) <= 127
            })
            || insn_end(jmp) != head
        {
            return RowVerdict::Next;
        }
        let join = jmp.branch_target.unwrap();
        let field = self.operand_side_text(&left_arm);
        let side = self.operand_side_text(&right_arm);
        if field.is_none() || side.is_none() {
            return RowVerdict::Next;
        }
        let field = field.unwrap();
        let parts = vec![
            format!("({field} = '')"),
            format!("({field} = {})", side.unwrap()),
        ];
        let header = s1a::fold_call(
            "  if ",
            &parts,
            " then",
            " or",
            100,
            crate::s1b::STATEMENT_CAP as i64,
        );
        if header.iter().any(|line| line.len() > crate::s1b::STATEMENT_CAP) {
            return RowVerdict::Next;
        }
        let length: i64 = self.insns[pos as usize..(nstop + 1) as usize]
            .iter()
            .map(|i| i.raw.len() as i64)
            .sum();
        let stop = self.take(pos, length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        if (pos + 1..stop)
            .any(|k| self.jumpers.contains_key(&self.insns[k as usize].addr))
        {
            return RowVerdict::Next;
        }
        if join != self.ctx.body_end && !self.by_addr.contains_key(&join) {
            return RowVerdict::Next;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found.ors.insert(first_addr, (head, join, header));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_bool_call_or`: `if F1 or F2 then`.
    pub fn attempt_bool_call_or(&mut self, pos: i64) -> RowVerdict {
        if pos >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let mark = self.found.order.len();
        let mut calls = Vec::new();
        let mut crossed_all = Vec::new();
        let mut cur = pos;
        let mut body = None;
        let (join, stop) = loop {
            let got = self.resolve_bool_call(cur);
            let Some((_, args, byte_length, declarable, callee, crossed)) =
                got
            else {
                self.found.order.truncate(mark);
                return RowVerdict::Next;
            };
            let call_stop = self.take(cur, byte_length);
            if call_stop
                .is_none_or(|stop| stop + 1 >= self.insns.len() as i64)
            {
                self.found.order.truncate(mark);
                return RowVerdict::Next;
            }
            let call_stop = call_stop.unwrap();
            let jump_mnemonic =
                self.insns[call_stop as usize + 1].mnemonic.clone();
            let jump_target =
                self.insns[call_stop as usize + 1].branch_target;
            let test = &self.insns[call_stop as usize];
            let jump = &self.insns[call_stop as usize + 1];
            if test.raw != [0x08, 0xc0]
                || test.reloc
                || jump.reloc
                || jump.raw.len() != 2
                || ((jump.id != X86_INS_JE || has_pfx(&jump.raw, &[0xF2])) && (jump.id != X86_INS_JNE || has_pfx(&jump.raw, &[0xF2])))
                || jump.branch_target.is_none()
            {
                self.found.order.truncate(mark);
                return RowVerdict::Next;
            }
            let arg_refs: Vec<(&str, i64, i64)> = args
                .iter()
                .map(|(kind, pushes, start)| {
                    (kind.as_str(), *pushes, *start)
                })
                .collect();
            let text =
                self.render_bool_call(&callee, &arg_refs, &declarable);
            if text.is_none() {
                self.found.order.truncate(mark);
                return RowVerdict::Next;
            }
            calls.push(text.unwrap());
            if let Some(crossed) = crossed {
                crossed_all.push(crossed);
            }
            let stop_slot = call_stop + 2;
            if jump_mnemonic == "jne" {
                if body.is_none() {
                    body = jump_target;
                } else if jump_target != body {
                    self.found.order.truncate(mark);
                    return RowVerdict::Next;
                }
                cur = stop_slot;
                continue;
            }
            break (jump_target, stop_slot);
        };
        if calls.len() < 2 || body.is_none() || join.is_none() {
            self.found.order.truncate(mark);
            return RowVerdict::Next;
        }
        let body = body.unwrap();
        let join = join.unwrap();
        let body_start = if stop >= self.insns.len() as i64 {
            self.ctx.body_end
        } else {
            self.insns[stop as usize].addr
        };
        if body != body_start {
            self.found.order.truncate(mark);
            return RowVerdict::Next;
        }
        let header_stop = insn_end(&self.insns[(stop - 1) as usize]);
        if join <= header_stop {
            self.found.order.truncate(mark);
            return RowVerdict::Next;
        }
        if join != self.ctx.body_end && !self.by_addr.contains_key(&join) {
            self.found.order.truncate(mark);
            return RowVerdict::Next;
        }
        let scoped = s1a::check_then_body(
            &self.insns,
            pos,
            stop - pos,
            join,
            self.ctx.body_end,
            &self.by_addr,
            &self.label_addrs,
            &self.jumpers,
            false,
            false,
        );
        if scoped.is_none() {
            self.found.order.truncate(mark);
            return RowVerdict::Next;
        }
        let header = s1a::fold_call(
            "  if ",
            &calls,
            " then",
            " or",
            100,
            crate::s1b::STATEMENT_CAP as i64,
        );
        if header.iter().any(|line| line.len() > crate::s1b::STATEMENT_CAP) {
            self.found.order.truncate(mark);
            return RowVerdict::Next;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found.conds.insert(
            first_addr,
            (join, header.join("\n"), header_stop),
        );
        for crossed in crossed_all {
            self.found.crossed.insert(crossed);
        }
        RowVerdict::Commit(stop)
    }

    // The saved Byte bound can occupy
    // the same frame slot as a later Integer loop's Length bound.
    fn trunc_byte_loop(&mut self, pos: i64, store: i64, bound: &str) -> Option<i64> {
        if !self.ctx.allow_for {
            return None;
        }
        let [_, start, _, guard, far, init, skip, step] =
            self.insns.get(store as usize..store as usize + 8)? else { return None };
        let depth = self.frame_disp(store, 0x88, 0)?;
        let [0xa2, lo, hi] = init.raw.as_slice() else { return None };
        if start.raw != [0xb0, 1] || self.frame_disp(store + 2, 0x3a, 0) != Some(depth)
            || guard.raw != [0x76, 3] || far.raw.first() != Some(&0xe9)
            || skip.raw != [0xeb, 4] || step.raw != [0xfe, 6, *lo, *hi]
        {
            return None;
        }
        let off = i64::from(u16::from_le_bytes([*lo, *hi]));
        let entry = self.ctx.variables.get(&off)?;
        let exit = far.branch_target?;
        let end = *self.by_addr.get(&exit)?;
        if !matches!(entry.1.as_str(), "byte" | "shortint") || end <= store + 12 {
            return None;
        }
        let [reload, _, done, back] = &self.insns[end as usize - 4..end as usize]
            else { return None };
        if reload.raw != [0xa0, *lo, *hi] || self.frame_disp(end - 3, 0x3a, 0) != Some(depth)
            || done.raw != [0x74, 3] || back.raw.first() != Some(&0xe9)
            || back.branch_target != Some(step.addr)
        {
            return None;
        }
        let head = self.insns[pos as usize].addr;
        let control = (pos..store + 8).chain(end - 4..end);
        if control.clone().any(|k| self.consumed.contains(&k)
            || (k >= store && self.insns[k as usize].reloc))
            || self.jumpers.iter().any(|(&target, origins)| head < target && target < exit
                && origins.iter().any(|origin| !(head..exit).contains(origin)))
        {
            return None;
        }
        let counter = s1b_help::var_text(&self.ctx, off, entry);
        let header = format!("  for {counter} := 1 to {bound} do");
        if header.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        if entry.1 == "shortint" {
            self.ctx.vsink.push(crate::s1b::VsinkVote::Var(off, "byte".into()));
        }
        self.found.fors.insert(head, (insn_end(step), reload.addr, exit, header,
            None, false, Some(depth + 1)));
        self.consumed.extend(control);
        Some(store + 8)
    }

    /// Twin of `attempt_real_trunc_store`: Trunc store.
    pub fn attempt_real_trunc_store(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let total = self.insns.len() as i64;
        let mut fed = std::panic::catch_unwind(|| {
            s1a::random_feed_trunc(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten()
        .filter(|&(_, _, _, len)| self.take_rtl(pos, len).is_some());
        let mut fed_text = None;
        if let Some((limit, is_var, addend, _)) = fed {
            let text =
                s1b_help::fed_numer_text(&self.ctx, limit, is_var, addend);
            if text.is_none() {
                fed = None;
            } else {
                fed_text = text;
            }
        }
        let mut fed_end = match fed {
            Some((_, _, _, length)) => {
                crate::s1b::walk_stop(&self.insns, pos, length)
            }
            None => None,
        };
        if let Some(end) = fed_end {
            fed_end = Some(end + 1);
        }
        let file = self.file_size_sqrt(pos);
        let from_file = file.is_some();
        let mut parses = match file {
            Some(parse) => vec![parse],
            None => self.real_parses_cached(pos),
        };
        if fed.is_some() {
            let direct = match fed_end {
                Some(end) if end < total => {
                    s1b_help::real_helper(&self.ctx, &self.insns[end as usize])
                        == Some("real_trunc".to_string())
                }
                _ => false,
            };
            if direct {
                parses = vec![(fed_text.unwrap(), fed_end.unwrap(), 0)];
            }
        }
        for (text, mid, _) in parses {
            if mid >= total {
                continue;
            }
            // `real_round` is a Rust-only fingerprint (`helpers::SHAPES_RUNTIME`).
            let function = if s1b_help::real_helper(&self.ctx, &self.insns[mid as usize]).as_deref() == Some("real_trunc") {
                "Trunc"
            } else if self.is_helper(&self.insns[mid as usize], "real_round") {
                "Round"
            } else {
                continue;
            };
            let mut stop = mid + 1;
            let mut delta = String::new();
            if stop + 2 <= total {
                let a = &self.insns[stop as usize];
                let b = &self.insns[stop as usize + 1];
                if a.raw == [0x05, 0x01, 0x00] && b.raw == [0x83, 0xd2, 0x00]
                {
                    delta = " + 1".to_string();
                    stop += 2;
                } else if a.raw == [0x2d, 0x01, 0x00]
                    && b.raw == [0x83, 0xda, 0x00]
                {
                    delta = " - 1".to_string();
                    stop += 2;
                }
            }
            // Under {$R+} the value goes to the range check with the bounds of
            // the destination (probe RCHK).
            let mut bounds = None;
            if (self.ctx.compose || self.ctx.main_body) && stop + 2 <= total {
                let (load, check) = (&self.insns[stop as usize], &self.insns[stop as usize + 1]);
                if load.raw.first() == Some(&0xbf) && self.is_helper(check, "range_check") {
                    let Some(range) = self.ctx.checked_bounds(&self.insns[stop as usize..stop as usize + 2])
                    else { continue };
                    bounds = Some(range);
                    stop += 2;
                }
            }
            let store = self.real_store_at(stop);
            let Some(((tag, val), kind, length)) = store else {
                continue;
            };
            let dest = if kind == "longint" {
                s1b_help::word_ref_text(&self.ctx, &tag, val, "longint")
            } else if kind == "word" {
                s1b_help::word_ref_text(&self.ctx, &tag, val, "word")
                    .or_else(|| {
                        s1b_help::word_ref_text(
                            &self.ctx,
                            &tag,
                            val,
                            "integer",
                        )
                    })
            } else {
                s1b_help::word_ref_text(&self.ctx, &tag, val, "byte")
                    .or_else(|| {
                        s1b_help::word_ref_text(
                            &self.ctx,
                            &tag,
                            val,
                            "shortint",
                        )
                    })
            };
            let Some(dest) = dest else {
                continue;
            };
            if bounds.is_none() && kind == "byte" && function == "Trunc" && delta == " + 1" {
                if let Some(next) = self.trunc_byte_loop(pos, stop, &format!("Trunc({text}){delta}")) {
                    return RowVerdict::Commit(next);
                }
            }
            let statement = match bounds {
                None => format!("  {dest} := {function}({text}){delta};"),
                Some(bounds) => {
                    let declared = s1b_help::word_ref_entry(&self.ctx, &tag, val).map(|entry| entry.1);
                    let range = match declared.as_deref() {
                        Some("integer") => (-32768, 32767),
                        Some("word") => (0, 65535),
                        Some("byte") => (0, 255),
                        Some("shortint") => (-128, 127),
                        _ => continue,
                    };
                    if range != bounds {
                        continue;
                    }
                    format!("  {{$R+}} {dest} := {function}({text}){delta}; {{$R-}}")
                }
            };
            if from_file {
                if delta != " - 1" || self.insns[mid as usize + 1..stop as usize].iter().any(|i| i.reloc) {
                    continue;
                }
                let line = if self.ctx.io_bare {
                    statement
                } else {
                    format!("  {{$I-}} {} {{$I+}}", statement.trim_start())
                };
                if let Some(end) = self.commit_line(pos, stop + length, line) {
                    self.ctx.i_minus.push(true);
                    return RowVerdict::Commit(end);
                }
                continue;
            }
            if statement.len() > crate::s1b::STATEMENT_CAP {
                continue;
            }
            stop += length;
            for n in pos..stop {
                self.consumed.insert(n);
            }
            let end = insn_end(&self.insns[(stop - 1) as usize]);
            self.found.flats.insert(first_addr, (end, vec![statement]));
            return RowVerdict::Commit(stop);
        }
        RowVerdict::Next
    }

    // IE8: the short tail skips the
    // else body and lands on the case arm's separate exit jump.
    fn word_call_else(&mut self, pos: i64) -> Option<RowVerdict> {
        let first = &self.insns[pos as usize];
        if first.id != X86_INS_PUSH || first.raw.first() != Some(&0xff) {
            return None;
        }
        let addr = first.addr;
        let (target, args, length) = crate::m1::call_with_args(
            &self.insns, &self.probe_ctx, pos, Some(self.ctx.paragraph), false, 0,
        )?;
        let slots = self.ctx.params.get(&target)?;
        if self.ctx.results.get(&target)? != "Word"
            || slots.is_empty() || slots.len() != args.len()
            || slots.iter().any(|s| s.is_link || s.is_result || s.size != 2)
        {
            return None;
        }
        let mid = self.take(pos, length)? as usize;
        let test = self.insns.get(mid)?;
        let jump = self.insns.get(mid + 1)?;
        let header_stop = insn_end(jump);
        let dest = jump.branch_target?;
        if test.reloc || test.raw.len() != 3 || test.raw[0] != 0x3d
            || jump.reloc || jump.raw.len() != 2 || dest <= header_stop
        {
            return None;
        }
        let op = match jump.raw[0] {
            0x74 => "<>",
            0x75 => "=",
            _ => return None,
        };
        let value = u16::from_le_bytes([test.raw[1], test.raw[2]]);
        let stop = self.take(pos, length + 5)?;
        if (pos + 1..stop).any(|n| self.jumpers.contains_key(&self.insns[n as usize].addr)) {
            return None;
        }
        let tail = self.else_tail_ok(addr, header_stop, dest)?;
        let (_, join, tail_start) = tail;
        let tpos = *self.by_addr.get(&tail_start)?;
        let exit = &self.insns[self.by_addr[&join] as usize];
        if !matches!(exit.raw.first(), Some(0xeb | 0xe9))
            || exit.reloc || exit.branch_target? <= insn_end(exit)
            || self.insns[tpos as usize].raw.first() != Some(&0xeb)
            || tpos <= stop
            || self.insns[stop as usize..tpos as usize].iter().any(|i| i.branch_target.is_some())
            || !self.far_then_body_ok(addr, header_stop, join)
        {
            return None;
        }
        let slots = slots.to_vec();
        let name = s1b_help::own_name(&self.ctx, target);
        let call = self.render_bool_call(&name, &args, &slots)?;
        let header = format!("  if {call} {op} {value} then");
        if header.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        self.consumed.extend(pos..stop);
        self.consumed.insert(tpos);
        self.found.conds.insert(addr, (join, header, header_stop));
        self.found.elses.insert(addr, tail);
        Some(RowVerdict::Commit(stop))
    }

    /// Twin of `attempt_if_else_near`: near then-else.
    pub fn attempt_if_else_near(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.byte_length_else(pos) {
            return RowVerdict::Commit(stop);
        }
        fn taken_ok(jcc: &str) -> bool {
            matches!(
                jcc,
                "je" | "jne"
                    | "ja"
                    | "jae"
                    | "jb"
                    | "jbe"
                    | "jg"
                    | "jge"
                    | "jl"
                    | "jle"
            )
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let cond = std::panic::catch_unwind(|| {
            s1a::num_cond(&self.insns, pos, false).or_else(|| {
                s1a::bytefed_cond(&self.insns, pos).map(
                    |(form, left, right, immediate, width, jump, target, bytes)| {
                        (form.into(), left, right, immediate, width, jump, target, bytes)
                    },
                )
            })
        })
        .ok()
        .flatten();
        let Some(cond) = cond else {
            return self.word_call_else(pos).unwrap_or(RowVerdict::Next);
        };
        if cond.5.ends_with("-over") || !taken_ok(&cond.5) {
            return RowVerdict::Next;
        }
        let target = cond.6;
        let stop = self.take(pos, cond.7);
        if stop.is_none_or(|stop| stop <= pos) {
            return RowVerdict::Next;
        }
        let stop0 = stop.unwrap();
        let jmp = &self.insns[(stop0 - 1) as usize];
        if jmp.raw.len() != 2 || jmp.reloc {
            return RowVerdict::Next;
        }
        let mut header_stop = insn_end(&self.insns[(stop0 - 1) as usize]);
        let disp = target - header_stop;
        if target <= first_addr || disp.abs() > 127 {
            return RowVerdict::Next;
        }
        let text = s1a::if_cond_text(
            cond,
            &self.variables_hm,
            &self.ctx.prefix,
        );
        if text.is_none() {
            return RowVerdict::Next;
        }
        let mut texts = vec![text.unwrap()];
        let mut stop = stop0;
        while stop < self.insns.len() as i64 {
            let leg = std::panic::catch_unwind(|| {
                s1a::num_cond(&self.insns, stop, false)
            })
            .ok()
            .flatten();
            let Some(leg) = leg else {
                break;
            };
            if leg.6 != target
                || leg.5.ends_with("-over")
                || !taken_ok(&leg.5)
            {
                break;
            }
            let leg_stop = self.take(stop, leg.7);
            if leg_stop.is_none_or(|leg_stop| leg_stop <= stop) {
                break;
            }
            let leg_stop = leg_stop.unwrap();
            let ljmp = &self.insns[(leg_stop - 1) as usize];
            if ljmp.raw.len() != 2 || ljmp.reloc {
                break;
            }
            if (stop..leg_stop).any(|k| {
                self.jumpers.contains_key(&self.insns[k as usize].addr)
            }) {
                break;
            }
            let text2 = s1a::if_cond_text(
                leg,
                &self.variables_hm,
                &self.ctx.prefix,
            );
            if text2.is_none() {
                break;
            }
            texts.push(text2.unwrap());
            stop = leg_stop;
        }
        let cond_text = if texts.len() > 1 {
            header_stop = insn_end(&self.insns[(stop - 1) as usize]);
            texts
                .iter()
                .map(|leg| format!("({leg})"))
                .collect::<Vec<_>>()
                .join(" and ")
        } else {
            texts[0].clone()
        };
        let header = format!("  if {cond_text} then");
        if header.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let tail = self.else_tail_ok(first_addr, header_stop, target);
        let Some(tail) = tail else {
            return RowVerdict::Next;
        };
        let (else_start, join, tail_start) = tail;
        if !self.far_then_body_ok(first_addr, header_stop, join) {
            return RowVerdict::Next;
        }
        // A jump from the then part into the else part is not an `if`. TPC
        // emits it for a Boolean expression such as `P := (A = 1) or B`.
        let standalone = self.ctx.compose || self.ctx.main_body && crate::config::active().layout_flags().runtime_evidence;
        if standalone && self.insns.iter().any(|ins| {
            (header_stop..tail_start).contains(&ins.addr)
                && ins.branch_target.is_some_and(|target| (else_start..join).contains(&target))
        }) {
            return RowVerdict::Next;
        }
        if let Some(tpos) = self.by_addr.get(&tail_start) {
            self.consumed.insert(*tpos);
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found.conds.insert(first_addr, (join, header, header_stop));
        self.found.elses.insert(first_addr, tail);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_random_frame`: frame Random store.
    pub fn attempt_random_frame(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let hit = std::panic::catch_unwind(|| {
            s1a::random_frame_call(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some((depth, width, lkind, limit, addend, byte_length)) = hit
        else {
            return RowVerdict::Next;
        };
        let entry = match self.ctx.frame_locals.get(&depth) {
            Some(entry) => Some(entry.clone()),
            None => {
                let temps = s1a::frame_temp_bytes(&self.ctx.slots);
                let result = s1a::result_temp_bytes(
                    self.ctx.funct.clone(),
                    &self.ctx.slots,
                );
                let Some(result) = result else {
                    return RowVerdict::Next;
                };
                let temps = temps + result;
                if self.ctx.funct.as_deref() != Some("Word")
                    && self.ctx.funct.as_deref() != Some("Boolean")
                    || depth != temps
                    || width != 2
                {
                    return RowVerdict::Next;
                }
                let span = self
                    .ctx
                    .spans
                    .iter()
                    .filter(|s| **s <= first_addr)
                    .max();
                let name = match span {
                    Some(span) => self
                        .ctx
                        .entries
                        .get(&self.ctx.paragraph)
                        .and_then(|group| group.get(span)),
                    None => None,
                };
                let Some(name) = name else {
                    return RowVerdict::Next;
                };
                Some((name.clone(), "word".to_string()))
            }
        };
        let entry = entry.unwrap();
        if width == 2 {
            if entry.1 != "word" && entry.1 != "integer" {
                return RowVerdict::Next;
            }
        } else if entry.1 != "byte" && entry.1 != "shortint" {
            return RowVerdict::Next;
        }
        let argument = if lkind == "imm" {
            format!("{limit}")
        } else if lkind == "local" {
            let got = s1b_help::value_param(&self.ctx, limit);
            if got.as_ref().is_none_or(|got| got.1.size != 2) {
                return RowVerdict::Next;
            }
            got.unwrap().0
        } else if lkind == "byte" || lkind == "cbwbyte" {
            let var = self.ctx.variables.get(&limit);
            if var.is_none_or(|var| {
                var.1 != "byte" && var.1 != "shortint"
            }) {
                return RowVerdict::Next;
            }
            let var = var.unwrap();
            let text = s1b_help::var_text(&self.ctx, limit, var);
            if lkind == "cbwbyte" || var.1 == "shortint" {
                format!("ShortInt({text})")
            } else {
                text
            }
        } else if lkind == "frame" {
            let fentry = self.ctx.frame_locals.get(&limit);
            if fentry.is_none_or(|entry| {
                entry.1 != "byte"
                    && entry.1 != "shortint"
                    && entry.1 != "word"
                    && entry.1 != "integer"
            }) {
                return RowVerdict::Next;
            }
            fentry.unwrap().0.clone()
        } else {
            let var = self.ctx.variables.get(&limit);
            if var.is_none_or(|var| {
                var.1 != "word" && var.1 != "integer"
            }) {
                return RowVerdict::Next;
            }
            format!("{}{}", self.ctx.prefix, var.unwrap().0)
        };
        let suffix = if addend != 0 {
            format!(" + {addend}")
        } else {
            String::new()
        };
        let statement =
            format!("  {} := Random({argument}){suffix};", entry.0);
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let stop = self.take_rtl(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.found.flats.insert(first_addr, (end, vec![statement]));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_random_index`: Random table index.
    pub fn attempt_random_index(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let got = std::panic::catch_unwind(|| {
            s1a::random_head(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some((lkind, limit, doublings, computed, addend, callee, head_len)) =
            got
        else {
            return RowVerdict::Next;
        };
        if doublings != 0 || computed != 0 || !callee.is_random_limit() {
            return RowVerdict::Next;
        }
        let base = self.random_limit_text(lkind, limit, addend, 0);
        let Some(base) = base else {
            return RowVerdict::Next;
        };
        let mid = crate::s1b::walk_stop(&self.insns, pos, head_len);
        let Some(mid) = mid else {
            return RowVerdict::Next;
        };
        let got = std::panic::catch_unwind(|| {
            s1a::random_index_use(&self.insns, mid)
        })
        .ok()
        .flatten();
        let Some((form, basis, factor, use_len)) = got else {
            return RowVerdict::Next;
        };
        let end = crate::s1b::walk_stop(&self.insns, mid, use_len);
        let Some(end) = end else {
            return RowVerdict::Next;
        };
        let layout = self.ctx.table_layouts.get(&basis);
        let Some(layout) = layout else {
            return RowVerdict::Next;
        };
        if layout.1 != factor {
            return RowVerdict::Next;
        }
        let elem_ok = layout.2 == "word"
            || (layout.2 == "byte" && form == "bytetab");
        if !elem_ok {
            return RowVerdict::Next;
        }
        let variable = self.ctx.variables.get(&basis);
        let Some(variable) = variable else {
            return RowVerdict::Next;
        };
        if variable.1 != "table" {
            return RowVerdict::Next;
        }
        let acc = format!("{}{}[{base}]", self.ctx.prefix, variable.0);
        if form == "wordtab" || form == "bytetab" {
            let sink = std::panic::catch_unwind(|| {
                s1a::random_word_sink(&self.insns, end)
            })
            .ok()
            .flatten();
            if sink.is_none_or(|(kind, _, _, _)| kind == "push") {
                return RowVerdict::Next;
            }
            let (kind, value, width, sink_len) = sink.unwrap();
            let named = self.random_sink_text(kind, value, width);
            let Some((target, _)) = named else {
                return RowVerdict::Next;
            };
            let statement = format!("  {target} := {acc};");
            let stop = self.take_rtl(pos, head_len + use_len + sink_len);
            let Some(stop) = stop else {
                return RowVerdict::Next;
            };
            for n in pos..stop {
                self.consumed.insert(n);
            }
            let end = insn_end(&self.insns[(stop - 1) as usize]);
            self.found.flats.insert(first_addr, (end, vec![statement]));
            return RowVerdict::Commit(stop);
        }
        if end >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let store = &self.insns[end as usize];
        if store.reloc
            || store.id != X86_INS_MOV
            || store.raw.len() != 3
            || store.raw[0] != 0xa1
        {
            return RowVerdict::Next;
        }
        let off =
            u16::from_le_bytes([store.raw[1], store.raw[2]]) as i64;
        let entry = self.ctx.variables.get(&off);
        if entry.is_none_or(|entry| {
            entry.1 != "word" && entry.1 != "integer"
        }) {
            return RowVerdict::Next;
        }
        let value =
            s1b_help::var_text(&self.ctx, off, entry.unwrap());
        let statement = format!("  {acc} := {value};");
        let stop =
            self.take_rtl(pos, head_len + use_len + store.raw.len() as i64);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.found.flats.insert(first_addr, (end, vec![statement]));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_real_trunc_selfop`: indexed Trunc self-op.
    pub fn attempt_real_trunc_selfop(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let total = self.insns.len() as i64;
        for (text, mid, _) in self.real_parses_cached(pos) {
            if mid + 3 >= total
                || s1b_help::real_helper(&self.ctx, &self.insns[mid as usize])
                    != Some("real_trunc".to_string())
            {
                continue;
            }
            let stash0 = &self.insns[mid as usize + 1];
            let stash1 = &self.insns[mid as usize + 2];
            if stash0.reloc
                || stash1.reloc
                || stash0.raw != [0x8b, 0xc8]
                || stash1.raw != [0x8b, 0xda]
            {
                continue;
            }
            let leaf = std::panic::catch_unwind(
                std::panic::AssertUnwindSafe(|| {
                    s1b_help::int_leaf_load(&mut self.ctx, &self.insns, mid + 3)
                }),
            )
            .ok()
            .flatten();
            let Some((ltext, _, stop)) = leaf else {
                continue;
            };
            if stop < mid + 5 {
                continue;
            }
            let load = &self.insns[(stop - 2) as usize];
            let wide = &self.insns[(stop - 1) as usize];
            if load.reloc
                || wide.reloc
                || load.raw.first() != Some(&0x8b)
                || (load.raw[1] != 0x45 && load.raw[1] != 0x85)
                || load.raw.len() != (if load.raw[1] == 0x45 { 3 } else { 4 })
                || (wide.raw != [0x99] && wide.raw != [0x31, 0xd2])
            {
                continue;
            }
            let disp = if load.raw.len() == 3 {
                i64::from(load.raw[2] as i8)
            } else {
                i64::from(i16::from_le_bytes([load.raw[2], load.raw[3]]))
            };
            if stop - 2 <= mid + 3 {
                continue;
            }
            let idx_lo = (mid + 3) as usize;
            let idx_hi = (stop - 2) as usize;
            if stop + 2 >= total {
                continue;
            }
            let low = &self.insns[stop as usize];
            let high = &self.insns[stop as usize + 1];
            if low.reloc
                || high.reloc
                || low.raw != [0x03, 0xc1]
                || high.raw != [0x13, 0xd3]
            {
                continue;
            }
            let save_at = stop + 2;
            if save_at >= total {
                continue;
            }
            let save = &self.insns[save_at as usize];
            if save.reloc || save.raw != [0x8b, 0xc8] {
                continue;
            }
            let recomp_at = save_at + 1;
            let idx_len = idx_hi - idx_lo;
            if recomp_at + idx_len as i64 > total {
                continue;
            }
            let recomp_ok = (0..idx_len).all(|k| {
                let mine = &self.insns[recomp_at as usize + k];
                let theirs = &self.insns[idx_lo + k];
                mine.raw == theirs.raw && !mine.reloc && !theirs.reloc
            });
            if !recomp_ok {
                continue;
            }
            let store_at = recomp_at + idx_len as i64;
            if store_at >= total {
                continue;
            }
            let store = &self.insns[store_at as usize];
            if store.reloc
                || store.raw.first() != Some(&0x89)
                || (store.raw[1] != 0x4d && store.raw[1] != 0x8d)
                || store.raw.len()
                    != (if store.raw[1] == 0x4d { 3 } else { 4 })
            {
                continue;
            }
            let store_disp = if store.raw.len() == 3 {
                i64::from(store.raw[2] as i8)
            } else {
                i64::from(i16::from_le_bytes([
                    store.raw[2],
                    store.raw[3],
                ]))
            };
            if store_disp != disp {
                continue;
            }
            let stop = store_at + 1;
            let statement =
                format!("  {ltext} := {ltext} + Trunc({text});");
            if statement.len() > crate::s1b::STATEMENT_CAP {
                continue;
            }
            for n in pos..stop {
                self.consumed.insert(n);
            }
            let end = insn_end(&self.insns[(stop - 1) as usize]);
            self.found.flats.insert(first_addr, (end, vec![statement]));
            return RowVerdict::Commit(stop);
        }
        RowVerdict::Next
    }

    /// Twin of `_local_word_call`.
    fn local_word_call(&self, mut pos: i64) -> Option<(i64, String)> {
        let mut args = Vec::new();
        while let Some((depth, size)) = crate::m1::lea_str_arm(&self.insns, pos) {
            let (name, kind) = self.ctx.frame_locals.get(&depth)?;
            if kind != "word" || size != (if depth <= 128 { 5 } else { 6 }) {
                return None;
            }
            args.push(name.as_str());
            pos += 3;
        }
        let call = self.insns.get(pos as usize)?;
        let (seg, off) = call.far_call?;
        if args.is_empty() || call.raw.len() != 5 || !call.reloc {
            return None;
        }
        let sig = self.ctx.sigs.get(&seg)?.get(&off)?;
        let name = self.ctx.entries.get(&seg)?.get(&off)?;
        if name.is_empty() || sig.result_tag.is_some()
            || sig.nargs != args.len() as i64 || sig.arg_bytes != Some(4 * sig.nargs)
            || sig.params.len() != args.len() || sig.params.iter().any(|&p| p != (0x013e, 6))
        {
            return None;
        }
        Some((pos + 1, format!("  {name}({});", args.join(", "))))
    }

    /// Twin of `attempt_trivial`.
    pub fn attempt_trivial(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        if self.insns[pos as usize].raw.first() == Some(&0x8d) {
            let Some((stop, text)) = self.local_word_call(pos) else {
                return RowVerdict::Next;
            };
            let call = &self.insns[(stop - 1) as usize];
            let end = insn_end(call);
            if text.len() > crate::s1b::STATEMENT_CAP
                || (pos + 1..stop).any(|n| self.jumpers.contains_key(&self.insns[n as usize].addr))
                || (pos > 0 && self.insns[(pos - 1) as usize].id == X86_INS_PUSH
                    && !self.consumed.contains(&(pos - 1)))
                || self.take(pos, end - first_addr) != Some(stop)
            {
                return RowVerdict::Next;
            }
            self.found.crossed.insert(call.far_call.unwrap());
            self.consumed.extend(pos..stop);
            self.found.flats.insert(first_addr, (end, vec![text]));
            return RowVerdict::Commit(stop);
        }
        let hit = s1a::trivial_call(
            &self.insns,
            pos,
            &self.entries_hm,
            &self.sigs_hm,
            true,
        );
        let Some((name, args, byte_length)) = hit else {
            return RowVerdict::Next;
        };
        // Pascal calls a routine of the same unit with `push cs`.
        if self.insns[pos as usize..].iter().find_map(|insn| insn.far_call)
            .is_some_and(|(segment, _)| segment == self.ctx.paragraph && Some(segment) != self.ctx.system_seg)
            && !self.ctx.main_body
        {
            return RowVerdict::Next;
        }
        let words: i64 = args.iter().map(|(kind, _)| if kind == "longvar" { 2 } else { 1 }).sum();
        if let (false, Some(arity)) = (self.ctx.main_body, &self.ctx.far_arity) {
            let Some((seg, off)) = self.insns[pos as usize..].iter().find_map(|ins| ins.far_call) else {
                return RowVerdict::Next;
            };
            if self.ctx.sigs.get(&seg).and_then(|group| group.get(&off)).is_none()
                && arity.get(&(seg, off)) != Some(&words)
            {
                return RowVerdict::Next;
            }
        }
        let Some(stop) = self.take(pos, byte_length) else {
            return RowVerdict::Abort;
        };
        if self.ctx.main_body && !self.main_call_allowed(pos, stop - 1, words) {
            return RowVerdict::Next;
        }
        let mut back = pos - 1;
        while back >= 0
            && self.insns[back as usize].id == X86_INS_PUSH
            && !self.consumed.contains(&back)
        {
            back -= 1;
        }
        // A confirmed bare main call can follow an unrelated register save.
        if back != pos - 1 && !(self.ctx.main_body && args.is_empty()) {
            return RowVerdict::Next;
        }
        let Some(target) = self.insns[(stop - 1) as usize].far_call else { return RowVerdict::Next };
        let Some(lname) = self.simple_call_name(target, &name) else { return RowVerdict::Next };
        let text = if args.is_empty() {
            format!("  {lname};")
        } else if self.ctx.main_body {
            let Some(arg) = s1a::trivial_arg_text(&args, &self.variables_hm) else {
                return RowVerdict::Next;
            };
            format!("  {lname}({arg});")
        } else if args[0].0 == "imm" {
            format!("  {lname}({});", args[0].1)
        } else {
            let variable = self.ctx.variables.get(&args[0].1);
            if variable.is_none_or(|entry| {
                entry.1 != "word" && entry.1 != "integer"
            }) {
                return RowVerdict::Abort;
            }
            format!(
                "  {lname}({}{});",
                self.ctx.prefix,
                variable.unwrap().0
            )
        };
        if !args.is_empty() && target.0 != self.ctx.paragraph {
            self.found.crossed.insert(target);
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.found.flats.insert(first_addr, (end, vec![text]));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_val`: `Val(S, V, Code)`.
    pub fn attempt_val(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.param_count_guard(pos) {
            return RowVerdict::Commit(stop);
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let hit = std::panic::catch_unwind(|| {
            s1a::val_call(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten()
        .or_else(|| self.param_str_val(pos));
        let Some((dest, code, src, byte_length)) = hit else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Abort;
        };
        let mut temp = None;
        let mut part = None;
        let source = match &src {
            s1a::ValSource::Char(t, space, ident, adjust) => {
                temp = Some(*t);
                part = Some(("char", *space, *ident, *adjust));
                if *space == "indexed" {
                    s1b_help::char_src_text(
                        &self.ctx,
                        space,
                        *ident,
                        0,
                        Some(*adjust),
                    )
                } else {
                    s1b_help::char_src_text(
                        &self.ctx,
                        space,
                        *ident,
                        0,
                        None,
                    )
                }
            }
            s1a::ValSource::Arm("paramstr", index) => {
                temp = Some(self.ctx.sub_sp);
                Some(format!("ParamStr({index})"))
            }
            s1a::ValSource::Arm(kind, val) => {
                self.str_src_text(kind, &StrOperand::Int(*val))
            }
        };
        if source.is_none() {
            return RowVerdict::Next;
        }
        let source = source.unwrap();
        if let Some(temp) = temp {
            if !self.temp_scratch_free(temp, Some(stop))
                && !self.temp_dead_slot(temp, pos, stop)
            {
                return RowVerdict::Next;
            }
            if !self.ctx.allow_temps {
                return RowVerdict::Next;
            }
        }
        let name;
        if dest.0 == "fword" || dest.0 == "fbyte" || dest.0 == "flong" {
            let param_name = s1b_help::far_param_name(&self.ctx, dest.1);
            let slot = self
                .ctx
                .slots
                .iter()
                .find(|s| s.offset == dest.1 && s.is_var);
            let wanted: &[&str] = match dest.0.as_str() {
                "fword" => &["Word", "Integer"],
                "fbyte" => &["Byte", "ShortInt"],
                _ => &["LongInt"],
            };
            if param_name.is_none()
                || slot.is_none_or(|slot| {
                    !wanted.contains(&slot.typename.as_str())
                })
            {
                return RowVerdict::Next;
            }
            name = param_name.unwrap();
        } else {
            let kinds: &[&str] = match dest.0.as_str() {
                "word" | "lword" => &["word", "integer"],
                "byte" | "lbyte" => &["byte", "shortint"],
                "long" | "llong" => &["longint"],
                _ => return RowVerdict::Next,
            };
            if dest.0 == "word" || dest.0 == "byte" || dest.0 == "long" {
                let entry = self.ctx.variables.get(&dest.1);
                if entry
                    .is_none_or(|entry| !kinds.contains(&entry.1.as_str()))
                {
                    return RowVerdict::Next;
                }
                name = s1b_help::var_text(&self.ctx, dest.1, entry.unwrap());
            } else {
                let entry = self.ctx.frame_locals.get(&dest.1);
                if entry
                    .is_none_or(|entry| !kinds.contains(&entry.1.as_str()))
                {
                    return RowVerdict::Next;
                }
                name = entry.unwrap().0.clone();
            }
        }
        let code_name;
        if code.0 == "global" {
            let entry = self.ctx.variables.get(&code.1);
            if entry.is_none_or(|entry| {
                entry.1 != "word" && entry.1 != "integer"
            }) {
                return RowVerdict::Next;
            }
            code_name =
                s1b_help::var_text(&self.ctx, code.1, entry.unwrap());
        } else {
            let entry = self.ctx.frame_locals.get(&code.1);
            if entry.is_none_or(|entry| {
                entry.1 != "word" && entry.1 != "integer"
            }) {
                return RowVerdict::Next;
            }
            code_name = entry.unwrap().0.clone();
        }
        let statement = format!("  Val({source}, {name}, {code_name});");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        if let Some(temp) = temp {
            let level = part.map_or(1, |(_, space, ident, adjust)| s1a::string_chain_levels(&[
                crate::span::Val::Tuple(vec![
                    crate::span::Val::Str("char".to_string()),
                    crate::span::Val::Str(space.to_string()),
                    crate::span::Val::Int(ident),
                    crate::span::Val::Int(adjust),
                ]),
            ]));
            let head = &mut self.ctx.frame_ws[0];
            *head = (*head).max(level);
            self.ctx.chain_temps.push((temp, level));
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.found.flats.insert(first_addr, (end, vec![statement]));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_str_idx_cmp`: indexed char if-goto.
    pub fn attempt_str_idx_cmp(&mut self, pos: i64) -> RowVerdict {
        // S[Length(S)] uses the very same frame displacement twice:
        // the length byte in AL and the indexed character through DI.
        if let Some([load, widen, index, cmp, skip]) =
            self.insns.get(pos as usize..pos as usize + 5)
        {
            if let &[0x8a, 0x86, lo, hi] = load.raw.as_slice() {
                let depth = -i64::from(i16::from_le_bytes([lo, hi]));
                if depth > 128 && widen.raw == [0x30, 0xe4] && index.raw == [0x8b, 0xf8]
                    && cmp.raw.len() == 5 && cmp.raw[..4] == [0x80, 0xbb, lo, hi]
                    && skip.raw.len() == 2 && skip.raw[0] == 0x75
                    && ![load, widen, index, cmp, skip].iter().any(|i| i.reloc)
                {
                    if let (Some((_, name)), Some(target)) =
                        (self.frame_string(depth), skip.branch_target)
                    {
                        let literal = s1b_help::pas_string_literal(&cmp.raw[4..]);
                        let cond = format!("{name}[Length({name})] = {literal}");
                        let got = ("char".into(), depth, 0, true, 1, "jne".into(), target, 15);
                        if let Some(stop) = self.commit_cond_scoped(Some(got), pos, Some(&cond), true, false) {
                            return RowVerdict::Commit(stop);
                        }
                    }
                }
            }
        }
        if let Some((depth, lhs, space, rhs, target)) = s1a::same_idx_char_cmp(&self.insns, pos) {
            let Some((idx, kind)) = self.ctx.frame_locals.get(&depth) else {
                return RowVerdict::Next;
            };
            if !matches!(kind.as_str(), "integer" | "word") {
                return RowVerdict::Next;
            }
            let Some((_, left)) = self.frame_string(lhs) else {
                return RowVerdict::Next;
            };
            let name = if space == "frame" {
                let Some((_, right)) = self.frame_string(rhs) else {
                    return RowVerdict::Next;
                };
                right
            } else {
                let Some(var) = self.ctx.variables.get(&rhs).filter(|v| v.1 == "string") else {
                    return RowVerdict::Next;
                };
                format!("{}{}", self.ctx.prefix, var.0)
            };
            let cond = format!("{left}[{idx}] = {name}[{idx}]");
            let got = ("char".into(), lhs, rhs, false, 1, "jne".into(), target, 18);
            return match self.commit_cond_scoped(Some(got), pos, Some(&cond), false, true) {
                Some(stop) => RowVerdict::Commit(stop),
                None => RowVerdict::Next,
            };
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let got = std::panic::catch_unwind(|| {
            s1a::str_idx_char_cmp(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some(hit) = got else {
            return RowVerdict::Next;
        };
        let (
            temp,
            idxtype,
            idxval,
            basekind,
            baseval,
            imm,
            target,
            cond,
            byte_length,
        ) = hit;
        let stop = self.take_rtl(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        // A long then-arm starts with JE over the near jump to the
        // counter reload. The goto reading of JE has opposite polarity.
        // See tests/native_delimiter_guard.rs.
        let delimiter = idxtype == "word" && basekind == "frame" && cond == "<>"
            && baseval > 128 && self.ctx.param_temps.contains_key(&baseval)
            && stop == pos + 4 && self.insns[pos as usize + 2].raw == [0x74, 3]
            && self.insns[pos as usize + 3].raw.first() == Some(&0xe9)
            && target - (first_addr + byte_length) > 127
            && matches!(&idxval, s1a::IdxVal::Var("frame", depth)
                if (*depth > 128 || self.insns[pos as usize].raw.len() == 3)
                    && self.found.fors.values().any(|row| row.0 == first_addr
                        && row.1 == target && row.4 == Some(*depth)))
            && !self.cond_crossed(first_addr, target);
        let block = idxtype == "var_block" || delimiter;
        let idx_text = if matches!(idxtype, "var" | "word") || block {
            let s1a::IdxVal::Var(space, ident) = idxval else {
                return RowVerdict::Next;
            };
            if space == "frame" {
                let entry = self.ctx.frame_locals.get(&ident);
                let expected = if idxtype == "word" { "word" } else { "byte" };
                if entry.is_none_or(|entry| entry.1 != expected
                    && !(delimiter && entry.1 == "integer"))
                {
                    return RowVerdict::Next;
                }
                entry.unwrap().0.clone()
            } else {
                let var = self.ctx.variables.get(&ident);
                if var.is_none_or(|var| var.1 != "byte") {
                    return RowVerdict::Next;
                }
                format!("{}{}", self.ctx.prefix, var.unwrap().0)
            }
        } else {
            let s1a::IdxVal::CopyFn(src, idx, cnt) = idxval else {
                return RowVerdict::Next;
            };
            let src_text = match &src {
                crate::m1::DefSrc::Table(part) => {
                    s1b_help::table_source_text(
                        &self.ctx,
                        part.0,
                        part.1,
                        part.2,
                        part.3,
                        part.4,
                        None,
                    )
                }
                crate::m1::DefSrc::Ptable(part) => {
                    s1b_help::ptr_table_text(
                        &self.ctx,
                        part.0,
                        part.1,
                        part.2,
                        part.3,
                        part.4,
                        part.5,
                        None,
                    )
                }
                crate::m1::DefSrc::Chain(kind, val, _) => {
                    self.str_src_text(kind, &StrOperand::Int(*val))
                }
                // A farray source falls through to
                // _frame_string(tuple) in the original,
                // which never resolves (locals key ints),
                // so the row always declines it.
                crate::m1::DefSrc::Farray(_, _, _) => None,
            };
            let (ikind, ival) = push_arg_kind_val(&idx);
            let (ckind, cval) = push_arg_kind_val(&cnt);
            let idx_text = self.index_text(ikind, &ival, true);
            let cnt_text = self.index_text(ckind, &cval, true);
            if src_text.is_none() || idx_text.is_none() || cnt_text.is_none()
            {
                return RowVerdict::Next;
            }
            format!(
                "Length(Copy({}, {}, {}))",
                src_text.unwrap(),
                idx_text.unwrap(),
                cnt_text.unwrap()
            )
        };
        let base_text = if basekind == "frame" {
            let resolved = self.frame_string(baseval);
            if resolved.is_none() {
                return RowVerdict::Next;
            }
            resolved.unwrap().1
        } else {
            let var = self.ctx.variables.get(&baseval);
            if var.is_none_or(|var| var.1 != "string") {
                return RowVerdict::Next;
            }
            format!("{}{}", self.ctx.prefix, var.unwrap().0)
        };
        if target != self.ctx.body_end && !self.by_addr.contains_key(&target)
        {
            return RowVerdict::Next;
        }
        if (pos + 1..stop)
            .any(|m| self.jumpers.contains_key(&self.insns[m as usize].addr))
        {
            return RowVerdict::Next;
        }
        if let Some(temp) = temp {
            if !self.temp_scratch_free(temp, Some(stop))
                && !self.temp_dead_slot(temp, pos, stop)
            {
                return RowVerdict::Next;
            }
            if !self.ctx.allow_temps {
                return RowVerdict::Next;
            }
        }
        let literal = s1b_help::pas_string_literal(&[imm as u8]);
        let relation = if delimiter { "=" } else { cond };
        let mut test = format!("{base_text}[{idx_text}] {relation} {literal}");
        if idxtype == "word" && !delimiter {
            test = format!("({test})");
        }
        let mut statement = format!("  if {test} then");
        if !block {
            statement.push_str(&format!(" goto L{target:04X};"));
        }
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        if let Some(temp) = temp {
            let level = s1a::string_chain_levels(&[
                crate::span::Val::Tuple(vec![crate::span::Val::Str(
                    "copyfn".to_string(),
                )]),
            ]);
            let head = &mut self.ctx.frame_ws[0];
            *head = (*head).max(level);
            self.ctx.chain_temps.push((temp, level));
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        if block {
            self.found.conds.insert(first_addr, (target, statement, end));
        } else {
            self.found.gotos.insert(first_addr, (target, statement, end));
        }
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_str_pair_repeat_or`: pair or-repeat.
    pub fn attempt_str_pair_repeat_or(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let total = self.insns.len() as i64;
        let mut rungs = Vec::new();
        let mut early = Vec::new();
        let mut length = 0;
        let mut cur = pos;
        let mut top = None;
        let mut end = None;
        loop {
            let got = std::panic::catch_unwind(|| {
                s1a::str_pair_cmp(&self.insns, cur, &self.helper_names)
            })
            .ok()
            .flatten();
            let Some((left_arm, right_arm, target, nbytes, text)) = got
            else {
                break;
            };
            let nstop = self.take_rtl(cur, nbytes);
            if nstop.is_none() {
                break;
            }
            let nstop = nstop.unwrap();
            if text == "<>" && target > first_addr {
                let rung_end = self.insns[cur as usize].addr + nbytes;
                let nxt = if nstop < total {
                    Some(&self.insns[nstop as usize])
                } else {
                    None
                };
                if let Some(nxt) = nxt {
                    if (nxt.id == X86_INS_JMP && !has_pfx(&nxt.raw, &[0xF2]))
                        && !nxt.reloc
                        && nxt.branch_target.is_some_and(|top| {
                            top < first_addr
                        })
                        && rung_end + nxt.raw.len() as i64 == target
                        && !rungs.is_empty()
                    {
                        let top_addr = nxt.branch_target.unwrap();
                        top = Some(top_addr);
                        let disp = top_addr - insn_end(nxt);
                        let fok = if nxt.raw.first() == Some(&0xeb) {
                            disp.abs() <= 127
                        } else {
                            disp.abs() > 127
                        };
                        if fok && early.iter().all(|t| *t == target) {
                            rungs.push((left_arm, right_arm));
                            length += nbytes + nxt.raw.len() as i64;
                            end = Some(target);
                        }
                        break;
                    }
                }
                rungs.push((left_arm, right_arm));
                early.push(target);
                length += nbytes;
                cur = nstop;
                continue;
            }
            if text == "=" && target < first_addr && rungs.len() >= 1 {
                let chain_end = self.insns[cur as usize].addr + nbytes;
                if early.iter().all(|t| *t == chain_end) {
                    rungs.push((left_arm, right_arm));
                    length += nbytes;
                    top = Some(target);
                    end = Some(chain_end);
                }
                break;
            }
            break;
        }
        if top.is_none() || end.is_none() || rungs.len() < 2 {
            return RowVerdict::Next;
        }
        let top = top.unwrap();
        let end = end.unwrap();
        let stop = self.take(pos, length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        if (pos + 1..stop)
            .any(|k| self.jumpers.contains_key(&self.insns[k as usize].addr))
        {
            return RowVerdict::Next;
        }
        let mut parts = Vec::new();
        for (left_arm, right_arm) in rungs.iter() {
            let left = self.operand_side_text(left_arm);
            let right = self.operand_side_text(right_arm);
            if left.is_none() || right.is_none() {
                return RowVerdict::Next;
            }
            parts.push(format!(
                "({} = {})",
                left.unwrap(),
                right.unwrap()
            ));
        }
        let header = s1a::fold_call(
            "  until ",
            &parts,
            ";",
            " or",
            100,
            crate::s1b::STATEMENT_CAP as i64,
        );
        if header.iter().any(|line| line.len() > crate::s1b::STATEMENT_CAP) {
            return RowVerdict::Next;
        }
        if end != self.ctx.body_end && !self.by_addr.contains_key(&end) {
            return RowVerdict::Next;
        }
        if !self.loop_ok(top, pos, end) {
            return RowVerdict::Next;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found.repeats.insert(first_addr, (top, end, header.join("\n")));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_ioresult_near`: near IOResult call.
    pub fn attempt_ioresult_near(&mut self, pos: i64) -> RowVerdict {
        let first = crate::span::at(&self.insns, pos);
        if !self.is_helper(first, "ioresult") {
            return RowVerdict::Next;
        }
        if pos + 4 >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let first_addr = first.addr;
        let test = &self.insns[pos as usize + 1];
        let jump = &self.insns[pos as usize + 2];
        let push = &self.insns[pos as usize + 3];
        if test.reloc || test.raw != [0x09, 0xc0] {
            return RowVerdict::Next;
        }
        if jump.reloc
            || (jump.id != X86_INS_JE || has_pfx(&jump.raw, &[0xF2]))
            || jump.raw.len() != 2
            || jump.branch_target.is_none()
            || jump.branch_target.is_some_and(|target| {
                target <= insn_end(jump)
            })
        {
            return RowVerdict::Next;
        }
        if push.reloc {
            return RowVerdict::Next;
        }
        let mut call_at = pos + 4;
        let arg;
        if push.raw.first() == Some(&0x6a)
            && push.raw.len() == 2
            && push.raw[1] < 0x80
        {
            arg = i64::from(push.raw[1]);
        } else if push.raw.first() == Some(&0x68) && push.raw.len() == 3 {
            arg = i64::from(push.raw[1]) | (i64::from(push.raw[2]) << 8);
            if arg <= 0x7f {
                return RowVerdict::Next;
            }
        } else if push.raw.first() == Some(&0xb8)
            && push.raw.len() == 3
            && pos + 5 < self.insns.len() as i64
        {
            let nxt = &self.insns[pos as usize + 4];
            if nxt.reloc || nxt.raw != [0x50] {
                return RowVerdict::Next;
            }
            arg = i64::from(push.raw[1]) | (i64::from(push.raw[2]) << 8);
            call_at = pos + 5;
        } else {
            return RowVerdict::Next;
        }
        let call = &self.insns[call_at as usize];
        if (call.id != X86_INS_CALL || has_pfx(&call.raw, &[0xF2]))
            || call.raw.first() != Some(&0xe8)
            || call.raw.len() != 3
            || call.branch_target.is_none()
            || call
                .branch_target
                .is_some_and(|target| !self.span_set.contains(&target))
        {
            return RowVerdict::Next;
        }
        let target = call.branch_target.unwrap();
        if self.ret_of.get(&target) != Some(&2) {
            return RowVerdict::Next;
        }
        let declarable: Vec<_> = match self.ctx.params.get(&target) {
            Some(slots) => slots
                .iter()
                .filter(|s| !s.is_link && !s.is_result)
                .collect(),
            None => Vec::new(),
        };
        if declarable.len() != 1 || declarable[0].size != 2 {
            return RowVerdict::Next;
        }
        let text = match declarable[0].typename.as_str() {
            "Boolean" => {
                if arg != 0 && arg != 1 {
                    return RowVerdict::Next;
                }
                if arg != 0 {
                    "True".to_string()
                } else {
                    "False".to_string()
                }
            }
            "Word" => format!("{arg}"),
            "Integer" => {
                if arg > 0x7fff {
                    return RowVerdict::Next;
                }
                format!("{arg}")
            }
            _ => return RowVerdict::Next,
        };
        let seen = self
            .ctx
            .entries
            .get(&self.ctx.paragraph)
            .is_some_and(|observed| observed.contains_key(&target));
        if !seen && target >= self.ctx.body_start - 3 {
            return RowVerdict::Next;
        }
        let byte_length = insn_end(call) - first_addr;
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        let callee = s1b_help::own_name(&self.ctx, target);
        let statement =
            format!("  if IOResult <> 0 then {callee}({text});");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.found.flats.insert(first_addr, (end, vec![statement]));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_random_call_arg`: Random call argument.
    pub fn attempt_random_call_arg(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let got = std::panic::catch_unwind(|| {
            s1a::random_call_push(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let Some((lkind, limit, addend, push_len)) = got else {
            return RowVerdict::Next;
        };
        let call_at = self.take_rtl(pos, push_len);
        if call_at.is_none_or(|at| at >= self.insns.len() as i64) {
            return RowVerdict::Next;
        }
        let call_at = call_at.unwrap();
        let call = &self.insns[call_at as usize];
        let base = self.random_limit_text(lkind, limit, addend, 0);
        if base.is_none() {
            return RowVerdict::Next;
        }
        let base = base.unwrap();
        if call.id == X86_INS_LCALL
            && call.far_call.is_some()
            && call_at + 1 <= self.insns.len() as i64
        {
            let (seg, off) = call.far_call.unwrap();
            let mut name =
                self.ctx.entries.get(&seg).and_then(|group| group.get(&off));
            if self.ctx.main_body {
                if !self.main_call_allowed(pos, call_at, 1) {
                    return RowVerdict::Next;
                }
            } else if name.is_some() {
                let sig = self
                    .ctx
                    .sigs
                    .get(&seg)
                    .and_then(|group| group.get(&off));
                if sig.map_or_else(
                    || self.ctx.far_arity.as_ref().is_some_and(|arity| arity.get(&(seg, off)) != Some(&1)),
                    |sig| sig.nargs != 1 || sig.arg_bytes.is_some_and(|bytes| bytes != 2),
                ) {
                    name = None;
                }
            }
            let Some(name) = name.and_then(|s| self.simple_call_name((seg, off), s)) else {
                return RowVerdict::Next;
            };
            let mut back = pos - 1;
            while back >= 0
                && self.insns[back as usize].id == X86_INS_PUSH
                && !self.consumed.contains(&back)
            {
                back -= 1;
            }
            if back != pos - 1 {
                return RowVerdict::Next;
            }
            let statement = format!("  {name}({base});");
            let stop = self.take(pos, push_len + call.raw.len() as i64);
            if stop.is_none() {
                return RowVerdict::Next;
            }
            let stop = stop.unwrap();
            for n in pos..stop {
                self.consumed.insert(n);
            }
            let end = insn_end(&self.insns[(stop - 1) as usize]);
            self.record_cross_argument(stop);
            self.found.flats.insert(first_addr, (end, vec![statement]));
            return RowVerdict::Commit(stop);
        }
        if (call.id == X86_INS_CALL && !has_pfx(&call.raw, &[0xF2]))
            && !call.reloc
            && call.raw.first() == Some(&0xe8)
            && call.raw.len() == 3
            && call.branch_target.is_some()
        {
            let target = call.branch_target.unwrap();
            let slots = self.ctx.params.get(&target);
            let result = self.ctx.results.get(&target);
            let observed = self.ctx.entries.get(&self.ctx.paragraph);
            let seen = observed
                .is_some_and(|group| group.contains_key(&target));
            if slots.is_none() || result.is_some() {
                return RowVerdict::Next;
            }
            if !seen && target >= self.ctx.body_start - 3 {
                return RowVerdict::Next;
            }
            let declarable: Vec<_> = slots
                .unwrap()
                .iter()
                .filter(|s| !s.is_link && !s.is_result)
                .collect();
            if declarable.len() != 1
                || declarable[0].size != 2
                || (declarable[0].typename != "Word"
                    && declarable[0].typename != "Integer")
            {
                return RowVerdict::Next;
            }
            let mut back = pos - 1;
            while back >= 0
                && self.insns[back as usize].id == X86_INS_PUSH
                && !self.consumed.contains(&back)
            {
                back -= 1;
            }
            if back != pos - 1 {
                return RowVerdict::Next;
            }
            let statement = format!(
                "  {}({base});",
                s1b_help::own_name(&self.ctx, target)
            );
            let stop = self.take(pos, push_len + call.raw.len() as i64);
            if stop.is_none() {
                return RowVerdict::Next;
            }
            let stop = stop.unwrap();
            for n in pos..stop {
                self.consumed.insert(n);
            }
            let end = insn_end(&self.insns[(stop - 1) as usize]);
            self.found.flats.insert(first_addr, (end, vec![statement]));
            return RowVerdict::Commit(stop);
        }
        RowVerdict::Next
    }

    /// Twin of `attempt_str_callres`: `if S = F(args) then`.
    pub fn attempt_str_callres(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        if self.ret_plus.is_empty() {
            return RowVerdict::Next;
        }
        let got = std::panic::catch_unwind(|| {
            s1a::str_callres_cmp(
                &self.insns,
                pos,
                &self.span_set,
                &self.ret_plus,
                &self.helper_names,
                Some(self.ctx.paragraph),
            )
        })
        .ok()
        .flatten();
        let Some((arm, temp, target, args, call_pos, join, byte_length, text)) =
            got
        else {
            return RowVerdict::Next;
        };
        let left = self.operand_side_text(&arm);
        if left.is_none() {
            return RowVerdict::Next;
        }
        let left = left.unwrap();
        let slots = self.ctx.params.get(&target);
        if slots.is_none() {
            return RowVerdict::Next;
        }
        let slots = slots.unwrap();
        let result = slots.iter().find(|s| s.is_result);
        if result.is_none_or(|slot| slot.typename != "string") {
            return RowVerdict::Next;
        }
        let declarable: Vec<_> = slots
            .iter()
            .filter(|s| !s.is_link && !s.is_result)
            .collect();
        if args.len() as i64 - 1 != declarable.len() as i64 {
            return RowVerdict::Next;
        }
        let mut texts = Vec::new();
        let mut cursor = call_pos + 3;
        for (slot, (kind, pushes, _)) in
            declarable.iter().zip(args.iter().skip(1))
        {
            if (slot.size == 2 && (*kind, *pushes) != ("word", 1))
                || ((slot.size == 4 || slot.size == 6)
                    && (*kind, *pushes) != ("far", 2)
                    && (*kind, *pushes) != ("long", 2))
            {
                return RowVerdict::Next;
            }
            let arg = s1b_help::param_arg_text(
                &self.insns,
                cursor,
                slot,
                &self.ctx.variables,
                &self.ctx.record_text,
                &self.ctx.prefix,
                &mut self.found.order,
                Some(&self.ctx.frame_locals),
                &self.ctx.slots,
                Some(&self.ctx.table_layouts),
                Some(&self.ctx.frame_caps),
                Some(&self.ctx.string_caps),
                Some(&mut self.ctx.vrelax),
                None,
                None,
            );
            if arg.is_none() {
                return RowVerdict::Next;
            }
            texts.push(arg.unwrap());
            if *kind == "word" {
                cursor += if self.insns[cursor as usize].id == X86_INS_MOV {
                    2
                } else {
                    1
                };
            } else {
                cursor += 3;
            }
        }
        let right = s1b_help::call_text(&s1b_help::own_name(&self.ctx, target), &texts);
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        let header_stop = insn_end(&self.insns[(stop - 1) as usize]);
        if join <= header_stop {
            return RowVerdict::Next;
        }
        if join != self.ctx.body_end && !self.by_addr.contains_key(&join) {
            return RowVerdict::Next;
        }
        let end_pos = self
            .by_addr
            .get(&join)
            .copied()
            .unwrap_or(self.insns.len() as i64);
        if (stop..end_pos).any(|mid| {
            let ins = &self.insns[mid as usize];
            ins.branch_target.is_some()
                && (ins.id != X86_INS_CALL || has_pfx(&ins.raw, &[0xF2]))
                && ins.branch_target.is_some_and(|target| target <= first_addr)
        }) {
            return RowVerdict::Next;
        }
        if !self.temp_scratch_free(temp, Some(stop))
            && !self.temp_dead_slot(temp, pos, stop)
        {
            return RowVerdict::Next;
        }
        if !self.ctx.allow_temps {
            return RowVerdict::Next;
        }
        let statement = format!("  if {left} {text} {right} then");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        let level = s1a::string_chain_levels(&[
            crate::span::Val::Tuple(vec![
                crate::span::Val::Str("call".to_string()),
                crate::span::Val::Int(target),
                crate::span::Val::Tuple(
                    texts
                        .iter()
                        .map(|text| {
                            crate::span::Val::Str(text.clone())
                        })
                        .collect(),
                ),
            ]),
        ]);
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let head = &mut self.ctx.frame_ws[0];
        *head = (*head).max(level);
        self.ctx.chain_temps.push((temp, level));
        self.found.conds.insert(first_addr, (join, statement, header_stop));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_word_table_sub`: `T[C] -= A`.
    pub fn attempt_word_table_sub(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        if pos + 2 >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let load = &self.insns[pos as usize];
        let clear = &self.insns[pos as usize + 1];
        let park = &self.insns[pos as usize + 2];
        if load.reloc
            || load.id != X86_INS_MOV
            || load.raw[0] != 0x8a
            || !((load.raw.len() == 3 && load.raw[1] == 0x46)
                || (load.raw.len() == 4 && load.raw[1] == 0x86))
            || clear.raw != [0x30, 0xe4]
            || clear.reloc
            || park.raw != [0x8b, 0xd0]
            || park.reloc
        {
            return RowVerdict::Next;
        }
        let disp = if load.raw.len() == 3 {
            i64::from(load.raw[2] as i8)
        } else {
            i64::from(i16::from_le_bytes([load.raw[2], load.raw[3]]))
        };
        if disp <= 0 {
            return RowVerdict::Next;
        }
        let got_param = s1b_help::value_param(&self.ctx, disp);
        if got_param.as_ref().is_none_or(|got| {
            got.1.size != 2 || got.1.typename != "Byte"
        }) {
            return RowVerdict::Next;
        }
        let arg = got_param.unwrap().0;
        let scaled = std::panic::catch_unwind(|| {
            s1b_help::deep_scaled_index(
                &self.insns,
                pos + 3,
                Some("unit".to_string()),
            )
        })
        .ok()
        .flatten();
        let Some((counter, factor, loadpos)) = scaled else {
            return RowVerdict::Next;
        };
        if factor != 2 || counter.1 != "local" {
            return RowVerdict::Next;
        }
        let depth = counter.2;
        let entry = self.ctx.frame_locals.get(&depth);
        if entry.is_none_or(|entry| {
            entry.1 != "byte" && entry.1 != "word" && entry.1 != "integer"
        }) {
            return RowVerdict::Next;
        }
        let entry = entry.unwrap();
        if (entry.1 == "byte") != (loadpos - pos - 4 == 3) {
            return RowVerdict::Next;
        }
        if loadpos + 1 >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let read = &self.insns[loadpos as usize];
        if read.reloc
            || read.id != X86_INS_MOV
            || read.raw.len() != 4
            || read.raw[0] != 0x8b
            || read.raw[1] != 0x85
        {
            return RowVerdict::Next;
        }
        let base = i64::from(read.raw[2]) | (i64::from(read.raw[3]) << 8);
        let sub = &self.insns[loadpos as usize + 1];
        if sub.reloc || sub.raw != [0x2b, 0xc2] {
            return RowVerdict::Next;
        }
        let rescaled = std::panic::catch_unwind(|| {
            s1b_help::deep_scaled_index(
                &self.insns,
                loadpos + 2,
                Some("unit".to_string()),
            )
        })
        .ok()
        .flatten();
        let Some((counter2, factor2, loadpos2)) = rescaled else {
            return RowVerdict::Next;
        };
        if factor2 != 2 || counter2 != counter {
            return RowVerdict::Next;
        }
        if loadpos2 >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let store = &self.insns[loadpos2 as usize];
        if store.reloc
            || store.id != X86_INS_MOV
            || store.raw.len() != 4
            || store.raw[0] != 0x89
            || store.raw[1] != 0x85
        {
            return RowVerdict::Next;
        }
        if i64::from(store.raw[2]) | (i64::from(store.raw[3]) << 8) != base {
            return RowVerdict::Next;
        }
        let layout = self.ctx.table_layouts.get(&base);
        let var = self.ctx.variables.get(&base);
        if layout.is_none_or(|layout| {
            layout.1 != 2 || (layout.2 != "word" && layout.2 != "integer")
        }) || var.is_none_or(|var| var.1 != "table")
        {
            return RowVerdict::Next;
        }
        let var = var.unwrap();
        let name = if self.ctx.local_tables.contains(&base) {
            var.0.clone()
        } else {
            format!("{}{}", self.ctx.prefix, var.0)
        };
        let statement = format!(
            "  {name}[{}] := {name}[{}] - {arg};",
            entry.0, entry.0
        );
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let byte_length: i64 = self.insns[pos as usize..(loadpos2 + 1) as usize]
            .iter()
            .map(|i| i.raw.len() as i64)
            .sum();
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[loadpos2 as usize]);
        self.found.flats.insert(first_addr, (end, vec![statement]));
        RowVerdict::Commit(stop)
    }

    // Consecutive parameter characters with a shared short failure edge.
    // Consecutive short comparisons on string parameters.
    fn prefix_and(&self, pos: i64) -> Option<(Vec<String>, i64, i64, i64)> {
        let rest = self.insns.get(pos as usize..)?;
        let first = rest.first()?;
        let [0x80, 0xbe, lo, hi, _] = first.raw.as_slice() else {
            return None;
        };
        let depth = 1 - i64::from(i16::from_le_bytes([*lo, *hi]));
        let name = self.ctx.param_temps.get(&depth)?;
        let mut parts = Vec::new();
        let mut join = None;
        for pair in rest.chunks_exact(2) {
            let (cmp, jump) = (&pair[0], &pair[1]);
            let [0x80, 0xbe, lo, hi, c] = cmp.raw.as_slice() else {
                break;
            };
            let i = parts.len() as i64 + 1;
            if cmp.reloc || i64::from(i16::from_le_bytes([*lo, *hi])) != i - depth
                || jump.reloc || jump.raw.len() != 2 || jump.raw[0] != 0x75
                || jump.branch_target.is_none()
                || (join.is_some() && jump.branch_target != join)
            {
                break;
            }
            join = jump.branch_target;
            parts.push(format!("({name}[{i}] = {})", s1a::char_literal(i64::from(*c))));
        }
        if parts.len() < 2 {
            return None;
        }
        let body = insn_end(&rest[2 * parts.len() - 1]);
        Some((parts, body, join?, body - first.addr))
    }

    // Two exclusions on S[1], then the length byte. Keep the tests in
    // compiler order, including when a separate empty-string exit precedes them.
    fn string_exclusions_else(&mut self, pos: i64) -> Option<i64> {
        let leg = |at| {
            let (_, depth, value, true, 0, jump, dest, len) =
                s1a::local_cmp_cond(&self.insns, at)? else { return None };
            (jump == "je" && len == if depth <= 128 { 6 } else { 7 })
                .then_some((depth, value, dest))
        };
        let (first, a, dest) = leg(pos)?;
        let (second, b, other) = leg(pos + 2)?;
        let (base, 0, empty) = leg(pos + 4)? else { return None };
        if first != second || first + 1 != base || dest != other || dest != empty
            || self.ctx.frame_caps.get(&base) == Some(&0)
            || self.ctx.frame_locals.contains_key(&first)
        {
            return None;
        }
        let (name, kind) = self.ctx.frame_locals.get(&base)?;
        if kind != "string" {
            return None;
        }
        let start = self.insns[pos as usize].addr;
        let body = self.insns[pos as usize + 5].end();
        let stop = self.take(pos, body - start)?;
        let tail = self.else_tail_ok(start, body, dest)?;
        let (_, join, skip) = tail;
        let skip_pos = *self.by_addr.get(&skip)?;
        if stop != pos + 6 || skip_pos <= stop
            || (pos + 1..stop).any(|i| self.jumpers.contains_key(&self.insns[i as usize].addr))
            || self.insns[stop as usize..skip_pos as usize].iter()
                .any(|ins| ins.branch_target.is_some() && ins.id != X86_INS_CALL)
            || !self.far_then_body_ok(start, body, join)
        {
            return None;
        }
        let header = format!(
            "  if ({name}[1] <> {}) and ({name}[1] <> {}) and (Length({name}) <> 0) then",
            s1a::char_literal(a), s1a::char_literal(b),
        );
        if header.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        self.consumed.extend(pos..stop);
        self.consumed.insert(skip_pos);
        self.found.conds.insert(start, (join, header, body));
        self.found.elses.insert(start, tail);
        Some(stop)
    }

    /// Twin of `attempt_far_and`: far and-chain or short prefix test.
    pub fn attempt_far_and(&mut self, pos: i64) -> RowVerdict {
        if self.insns.get(pos as usize).is_some_and(|i| i.raw.first() == Some(&0xc4))
            && self.shifted_triple(pos).is_some()
        {
            if let RowVerdict::Commit(end) = self.attempt_case(pos) {
                return RowVerdict::Commit(end);
            }
        }
        if let Some(stop) = self.far_record_predicate(pos) {
            return RowVerdict::Commit(stop);
        }
        if let Some(stop) = self.string_exclusions_else(pos) {
            return RowVerdict::Commit(stop);
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let chain = std::panic::catch_unwind(|| {
            s1a::and_chain(&self.insns, pos)
        })
        .ok()
        .flatten();
        let prefix = chain.is_none();
        let (disjuncts, mut parts, body, join, byte_length) = if let Some((d, b, j, n)) = chain {
            (d, Vec::new(), b, j, n)
        } else if let Some((parts, b, j, n)) = self.prefix_and(pos) {
            (Vec::new(), parts, b, j, n)
        } else {
            return RowVerdict::Next;
        };
        let stop = self.take(pos, byte_length);
        if stop.is_some() {
            for got in disjuncts.iter() {
                let owned = (
                    got.0.to_string(),
                    got.1,
                    got.2,
                    got.3,
                    got.4,
                    got.5.clone(),
                    got.6,
                    got.7,
                );
                let text = s1a::or_rung_text(
                    owned,
                    &self.variables_hm,
                    &self.ctx.prefix,
                );
                if text.is_none() {
                    break;
                }
                parts.push(format!("({})", text.unwrap()));
            }
        }
        let mut ok = stop.is_some() && (prefix || parts.len() == disjuncts.len());
        let header_stop = if ok {
            Some(insn_end(&self.insns[(stop.unwrap() - 1) as usize]))
        } else {
            None
        };
        if ok {
            let header_stop = header_stop.unwrap();
            if body < header_stop
                || join <= header_stop
                || !self.by_addr.contains_key(&body)
                || (join != self.ctx.body_end
                    && !self.by_addr.contains_key(&join))
            {
                ok = false;
            }
        }
        let mut header = Vec::new();
        if ok {
            header = s1a::fold_call(
                "  if ",
                &parts,
                " then",
                " and",
                100,
                crate::s1b::STATEMENT_CAP as i64,
            );
            if header.iter().any(|line| {
                line.len() > crate::s1b::STATEMENT_CAP
            }) {
                ok = false;
            }
        }
        if ok {
            let stop = stop.unwrap();
            let own: std::collections::HashSet<i64> = (pos + 1..stop)
                .step_by(3)
                .map(|k| self.insns[k as usize].addr)
                .collect();
            for k in pos + 1..stop {
                if !ok {
                    break;
                }
                let addr = self.insns[k as usize].addr;
                if let Some(origins) = self.jumpers.get(&addr) {
                    for origin in origins.iter() {
                        if !prefix && own.contains(origin) {
                            continue;
                        }
                        if self
                            .by_addr
                            .get(origin)
                            .is_some_and(|pos| self.consumed.contains(pos))
                        {
                            continue;
                        }
                        ok = false;
                        break;
                    }
                }
            }
        }
        if ok {
            let stop = stop.unwrap();
            let header_stop = header_stop.unwrap();
            let end_at = self
                .by_addr
                .get(&join)
                .copied()
                .unwrap_or(self.insns.len() as i64);
            for m in stop..end_at {
                if m >= self.insns.len() as i64
                    || self.insns[m as usize].addr >= join
                {
                    break;
                }
                let ins = &self.insns[m as usize];
                if ins.branch_target.is_some()
                    && (ins.id != X86_INS_CALL || has_pfx(&ins.raw, &[0xF2]))
                    && ins.branch_target.is_some_and(|target| {
                        !(header_stop <= target && target <= join)
                    })
                {
                    ok = false;
                    break;
                }
                if let Some(origins) = self.jumpers.get(&ins.addr) {
                    for origin in origins.iter() {
                        if *origin < first_addr || *origin >= join {
                            ok = false;
                            break;
                        }
                    }
                    if !ok {
                        break;
                    }
                }
            }
        }
        if ok {
            ok = !self.cond_crossed(first_addr, join);
        }
        if ok {
            let stop = stop.unwrap();
            for n in pos..stop {
                self.consumed.insert(n);
            }
            self.found.ors.insert(first_addr, (body, join, header));
            return RowVerdict::Commit(stop);
        }
        RowVerdict::Next
    }

    /// Twin of `attempt_real_trunc_pushleaf`: Trunc pushleaf op.
    pub fn attempt_real_trunc_pushleaf(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let total = self.insns.len() as i64;
        let mut cands = Vec::new();
        let leaf = std::panic::catch_unwind(
            std::panic::AssertUnwindSafe(|| {
                s1b_help::int_leaf_load(&mut self.ctx, &self.insns, pos)
            }),
        )
        .ok()
        .flatten();
        if let Some((ltext, _, stop)) = leaf {
            cands.push((ltext, stop));
        }
        for (text, mid, _) in self.real_parses_cached(pos) {
            let got = s1b_help::trunccall_at(
                &self.ctx,
                &self.insns,
                mid,
                &text,
                &self.span_set,
                &self.ret_of,
            );
            let Some((calltext, call_stop, result)) = got else {
                continue;
            };
            if result.as_deref() == Some("Word") && call_stop < total {
                let wide = &self.insns[call_stop as usize];
                if !wide.reloc && wide.raw == [0x31, 0xd2] {
                    cands.push((calltext, call_stop + 1));
                }
            } else if result.as_deref() == Some("Integer") && call_stop < total
            {
                let wide = &self.insns[call_stop as usize];
                if !wide.reloc && wide.raw == [0x99] {
                    cands.push((calltext, call_stop + 1));
                }
            }
        }
        for (ltext, cur) in cands {
            if cur + 1 >= total {
                continue;
            }
            let stash0 = &self.insns[cur as usize];
            let stash1 = &self.insns[cur as usize + 1];
            if stash0.reloc
                || stash1.reloc
                || stash0.raw != [0x52]
                || stash1.raw != [0x50]
            {
                continue;
            }
            for (rtext, mid, _) in self.real_parses_cached(cur + 2) {
                if mid + 4 >= total
                    || s1b_help::real_helper(
                        &self.ctx,
                        &self.insns[mid as usize],
                    ) != Some("real_trunc".to_string())
                {
                    continue;
                }
                let pop0 = &self.insns[mid as usize + 1];
                let pop1 = &self.insns[mid as usize + 2];
                if pop0.reloc
                    || pop1.reloc
                    || pop0.raw != [0x59]
                    || pop1.raw != [0x5b]
                {
                    continue;
                }
                let low = &self.insns[mid as usize + 3];
                let high = &self.insns[mid as usize + 4];
                if low.reloc || high.reloc {
                    continue;
                }
                let op = if low.raw == [0x03, 0xc1]
                    && high.raw == [0x13, 0xd3]
                {
                    "+"
                } else if low.raw == [0x2b, 0xc1]
                    && high.raw == [0x1b, 0xd3]
                {
                    "-"
                } else {
                    continue;
                };
                let dest_at = mid + 5;
                if dest_at >= total {
                    continue;
                }
                let store = &self.insns[dest_at as usize];
                let mut dest = None;
                if !store.reloc
                    && store.raw.first() == Some(&0x88)
                    && (store.raw.len() == 3 || store.raw.len() == 4)
                    && (store.raw[1] == 0x46 || store.raw[1] == 0x86)
                {
                    let depth = if store.raw.len() == 3 {
                        i64::from(store.raw[2] as i8)
                    } else {
                        i64::from(i16::from_le_bytes([
                            store.raw[2],
                            store.raw[3],
                        ]))
                    };
                    if depth < 0 {
                        let entry = self.ctx.frame_locals.get(&-depth);
                        if entry.is_some_and(|entry| {
                            entry.1 == "byte" || entry.1 == "shortint"
                        }) {
                            dest = Some(entry.unwrap().0.clone());
                        }
                    }
                } else if !store.reloc
                    && store.raw.first() == Some(&0x89)
                    && (store.raw.len() == 3 || store.raw.len() == 4)
                    && (store.raw[1] == 0x46 || store.raw[1] == 0x86)
                {
                    let depth = if store.raw.len() == 3 {
                        i64::from(store.raw[2] as i8)
                    } else {
                        i64::from(i16::from_le_bytes([
                            store.raw[2],
                            store.raw[3],
                        ]))
                    };
                    if depth < 0 {
                        let entry = self.ctx.frame_locals.get(&-depth);
                        if entry.is_some_and(|entry| {
                            entry.1 == "word" || entry.1 == "integer"
                        }) {
                            dest = Some(entry.unwrap().0.clone());
                        }
                    }
                }
                let Some(dest) = dest else {
                    continue;
                };
                let stop = dest_at + 1;
                let statement =
                    format!("  {dest} := Trunc({rtext}) {op} {ltext};");
                if statement.len() > crate::s1b::STATEMENT_CAP {
                    continue;
                }
                for n in pos..stop {
                    self.consumed.insert(n);
                }
                let end = insn_end(&self.insns[(stop - 1) as usize]);
                self.found.flats.insert(first_addr, (end, vec![statement]));
                return RowVerdict::Commit(stop);
            }
        }
        RowVerdict::Next
    }

    /// Twin of `attempt_str_pair`: `if A = B then`.
    pub fn attempt_str_pair(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let got = std::panic::catch_unwind(|| {
            s1a::str_pair_relation(&self.insns, pos, &self.helper_names, self.ctx.compose)
        })
        .ok()
        .flatten();
        let Some((left, right, target, byte_length, text)) = got
            .and_then(|(lhs, rhs, target, len, op)| {
                Some((self.operand_side_text(&lhs)?, self.operand_side_text(&rhs)?, target, len, op))
            })
            .or_else(|| self.outer_row_relation(pos))
        else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        let header_stop = insn_end(&self.insns[(stop - 1) as usize]);
        if target <= header_stop {
            return RowVerdict::Next;
        }
        if target != self.ctx.body_end && !self.by_addr.contains_key(&target)
        {
            return RowVerdict::Next;
        }
        let end_pos = self
            .by_addr
            .get(&target)
            .copied()
            .unwrap_or(self.insns.len() as i64);
        if (stop..end_pos).any(|mid| {
            let ins = &self.insns[mid as usize];
            ins.branch_target.is_some()
                && (ins.id != X86_INS_CALL || has_pfx(&ins.raw, &[0xF2]))
                && ins.branch_target.is_some_and(|target| target <= first_addr)
        }) {
            return RowVerdict::Next;
        }
        if stop < self.insns.len() as i64 {
            let jmp = &self.insns[stop as usize];
            let gtarget = if (jmp.id == X86_INS_JMP && !has_pfx(&jmp.raw, &[0xF2])) && !jmp.reloc {
                jmp.branch_target
            } else {
                None
            };
            let total = match gtarget {
                Some(_) => self.take(pos, byte_length + jmp.raw.len() as i64),
                None => None,
            };
            let mut gok = total.is_some()
                && gtarget.is_some_and(|gtarget| {
                    gtarget == self.ctx.body_end
                        || self.by_addr.contains_key(&gtarget)
                });
            if gok && gtarget.is_some_and(|gtarget| gtarget <= first_addr) {
                gok = false;
            }
            if gok {
                let gtarget = gtarget.unwrap();
                let disp = gtarget - insn_end(jmp);
                if jmp.raw.first() == Some(&0xeb) {
                    gok = disp.abs() <= 127;
                } else {
                    gok = disp.abs() > 127;
                }
            }
            if gok {
                let total = total.unwrap();
                if (pos + 1..total).any(|k| {
                    self.jumpers.contains_key(&self.insns[k as usize].addr)
                }) {
                    gok = false;
                }
            }
            if gok {
                let gtarget = gtarget.unwrap();
                let total = total.unwrap();
                let tail = if gtarget == self.ctx.body_end {
                    "Exit;".to_string()
                } else {
                    format!("goto L{gtarget:04X};")
                };
                let statement =
                    format!("  if {left} {text} {right} then {tail}");
                if statement.len() <= crate::s1b::STATEMENT_CAP {
                    let mut flipped = None;
                    if gtarget != self.ctx.body_end && matches!(text, "=" | "<>") {
                        let jmp = &self.insns[(total - 1) as usize];
                        let taken_rel =
                            if text == "<>" { "=" } else { "<>" };
                        let header = format!(
                            "  if {left} {taken_rel} {right} then"
                        );
                        if jmp.raw.first() == Some(&0xe9)
                            && gtarget - jmp.addr > 122
                            && header.len() <= crate::s1b::STATEMENT_CAP
                            && self.far_then_body_ok(
                                first_addr,
                                insn_end(jmp),
                                gtarget,
                            )
                        {
                            flipped = Some(header);
                        }
                    }
                    if let Some(flipped) = flipped {
                        for n in pos..total {
                            self.consumed.insert(n);
                        }
                        let end =
                            insn_end(&self.insns[(total - 1) as usize]);
                        self.found.conds.insert(
                            first_addr,
                            (gtarget, flipped, end),
                        );
                        return RowVerdict::Commit(total);
                    }
                    for n in pos..total {
                        self.consumed.insert(n);
                    }
                    let end = insn_end(&self.insns[(total - 1) as usize]);
                    self.found.gotos.insert(
                        first_addr,
                        (gtarget, statement, end),
                    );
                    return RowVerdict::Commit(total);
                }
            }
        }
        let statement = format!("  if {left} {text} {right} then");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found.conds.insert(first_addr, (target, statement, header_stop));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_str_eq`: `if S = 'lit' then`.
    pub fn attempt_str_eq(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let cond = std::panic::catch_unwind(|| {
            s1a::str_eq_cmp(&self.insns, pos, &self.helper_names, false, None)
        })
        .ok()
        .flatten();
        let Some((var_off, literal, target, byte_length, text)) = cond else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let variable = self.ctx.variables.get(&var_off).cloned();
        if stop.is_none()
            || variable.as_ref().is_none_or(|entry| entry.1 != "string")
            || !self.note_literal(literal)
        {
            return RowVerdict::Abort;
        }
        let stop = stop.unwrap();
        let variable = variable.unwrap();
        let header_stop = insn_end(&self.insns[(stop - 1) as usize]);
        if target <= header_stop {
            return RowVerdict::Next;
        }
        if target != self.ctx.body_end && !self.by_addr.contains_key(&target)
        {
            return RowVerdict::Abort;
        }
        if stop < self.insns.len() as i64 {
            let mut jmp_pos = stop;
            let jmp = &self.insns[stop as usize];
            let gtarget = if (jmp.id == X86_INS_JMP && !has_pfx(&jmp.raw, &[0xF2])) && !jmp.reloc {
                jmp.branch_target
            } else {
                None
            };
            let total = match gtarget {
                Some(_) => self.take(pos, byte_length + jmp.raw.len() as i64),
                None => None,
            };
            let mut gok = total.is_some()
                && gtarget.is_some_and(|gtarget| {
                    gtarget == self.ctx.body_end
                        || self.by_addr.contains_key(&gtarget)
                });
            if gok && gtarget.is_some_and(|gtarget| gtarget <= first_addr) {
                gok = false;
            }
            if total.is_some()
                && gtarget.is_some_and(|gtarget| {
                    gtarget != self.ctx.body_end
                        && self.by_addr.contains_key(&gtarget)
                        && gtarget > first_addr
                })
            {
                let total = total.unwrap();
                let gtarget = gtarget.unwrap();
                if !(pos + 1..total).any(|k| {
                    self.jumpers.contains_key(&self.insns[k as usize].addr)
                }) {
                    jmp_pos = total - 1;
                    let jmp = &self.insns[(total - 1) as usize];
                    let taken_rel = if text == "<>" { "=" } else { "<>" };
                    let header = format!(
                        "  if {}{} {taken_rel} {} then",
                        self.ctx.prefix,
                        variable.0,
                        s1b_help::pas_string_literal(
                            self.ctx.record_text.get(&literal).unwrap()
                        )
                    );
                    if jmp.raw.first() == Some(&0xe9)
                        && gtarget - jmp.addr > 122
                        && header.len() <= crate::s1b::STATEMENT_CAP
                        && self.far_then_body_ok(
                            first_addr,
                            insn_end(jmp),
                            gtarget,
                        )
                    {
                        for n in pos..total {
                            self.consumed.insert(n);
                        }
                        let end = insn_end(&self.insns[(total - 1) as usize]);
                        self.found.conds.insert(
                            first_addr,
                            (gtarget, header, end),
                        );
                        return RowVerdict::Commit(total);
                    }
                }
            }
            if gok {
                let gtarget = gtarget.unwrap();
                let jmp = &self.insns[jmp_pos as usize];
                let disp = gtarget - insn_end(jmp);
                if jmp.raw.first() == Some(&0xeb) {
                    gok = disp.abs() <= 127;
                } else {
                    gok = disp.abs() > 127;
                }
            }
            if gok {
                let total = total.unwrap();
                if (pos + 1..total).any(|k| {
                    self.jumpers.contains_key(&self.insns[k as usize].addr)
                }) {
                    gok = false;
                }
            }
            if gok {
                let gtarget = gtarget.unwrap();
                let total = total.unwrap();
                let tail = if gtarget == self.ctx.body_end {
                    "Exit;".to_string()
                } else {
                    format!("goto L{gtarget:04X};")
                };
                let statement = format!(
                    "  if {}{} {text} {} then {tail}",
                    self.ctx.prefix,
                    variable.0,
                    s1b_help::pas_string_literal(
                        self.ctx.record_text.get(&literal).unwrap()
                    )
                );
                if statement.len() <= crate::s1b::STATEMENT_CAP {
                    for n in pos..total {
                        self.consumed.insert(n);
                    }
                    let end = insn_end(&self.insns[jmp_pos as usize]);
                    self.found.gotos.insert(
                        first_addr,
                        (gtarget, statement, end),
                    );
                    return RowVerdict::Commit(total);
                }
            }
        }
        let statement = format!(
            "  if {}{} {text} {} then",
            self.ctx.prefix,
            variable.0,
            s1b_help::pas_string_literal(
                self.ctx.record_text.get(&literal).unwrap()
            )
        );
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.found.conds.insert(first_addr, (target, statement, header_stop));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_for_global`: global-counter for loop.
    pub fn attempt_for_global(&mut self, pos: i64) -> RowVerdict {
        self.global_counter_loop(pos, None)
    }

    pub(crate) fn global_counter_loop(&mut self, pos: i64, gap: Option<String>) -> RowVerdict {
        if self.ctx.main_body {
            let code = &self.insns[pos as usize..];
            if let Some(line) = self.ctx.string_clear_loop(code) {
                if (pos..pos + 9).all(|n| !self.consumed.contains(&n))
                    && !self.jumpers.iter().any(|(target, origins)| {
                        code[0].addr < *target && *target < insn_end(&code[8])
                            && origins.iter().any(|origin| *origin != code[1].addr && *origin != code[8].addr)
                    })
                {
                    self.commit_flat(pos, pos + 9, line);
                    return RowVerdict::Commit(pos + 9);
                }
            }
            if let Some(store) = crate::main_arrays::byte_store_loop(code) {
                let stop = pos + 9;
                let start = code[0].addr;
                let end = insn_end(&code[8]);
                if let (Some(counter), Some(table), Some((count, 1, kind, _))) = (
                    self.ctx.variables.get(&store.counter),
                    self.ctx.variables.get(&store.base),
                    self.ctx.table_layouts.get(&store.base),
                ) {
                    if matches!(counter.1.as_str(), "byte" | "shortint")
                        && table.1 == "table" && kind == "byte" && *count > i64::from(store.high)
                        && (pos..stop).all(|n| !self.consumed.contains(&n))
                        && !self.jumpers.iter().any(|(target, origins)| {
                            start < *target && *target < end && origins.iter().any(|origin|
                                *origin != code[1].addr && *origin != code[8].addr)
                        })
                    {
                        let name = s1b_help::var_text(&self.ctx, store.counter, counter);
                        let dest = s1b_help::var_text(&self.ctx, store.base, table);
                        let index = if counter.1 == "byte" { name.clone() } else { format!("Byte({name})") };
                        let line = format!("  for {name} := {} to {} do {dest}[{index}] := {};",
                                           store.low, store.high, store.value);
                        self.commit_flat(pos, stop, line);
                        return RowVerdict::Commit(stop);
                    }
                }
            }
        }
        // The reference main renderer fuses already lifted loop tails.
        // A raw short JNE stays in BASM; the unit row consumes it directly.
        // The standalone main takes the loop here when its tail stays raw.
        if self.ctx.main_body && !crate::config::active().layout_flags().runtime_evidence
            && !(self.ctx.compose && self.ctx.allow_for && self.descending_loop(pos + 3).is_some())
            && !self.insns.get(pos as usize + 3).is_some_and(|ins| self.ctx.indexed_stores.contains_key(&ins.addr))
        {
            return RowVerdict::Next;
        }
        let total = self.insns.len() as i64;
        if pos + 3 > total {
            return RowVerdict::Next;
        }
        let init = &self.insns[pos as usize];
        // A zero Integer initializer uses xor ax,ax; mov [counter],ax.
        let zero = (self.ctx.main_body || gap.is_some()) && init.raw == [0x31, 0xc0];
        let body_pos = pos + 3 + i64::from(zero);
        if body_pos > total { return RowVerdict::Next; }
        let skip = &self.insns[body_pos as usize - 2];
        let step = &self.insns[body_pos as usize - 1];
        if init.reloc || skip.reloc || step.reloc {
            return RowVerdict::Next;
        }
        let (width, mut start_val) = if zero {
            let store = &self.insns[pos as usize + 1];
            if store.reloc || !matches!(store.raw.as_slice(), [0xa3, _, _]) {
                return RowVerdict::Next;
            }
            (2, 0)
        } else if init.raw.len() == 6
            && init.raw[0] == 0xc7
            && init.raw[1] == 0x06
        {
            (
                2,
                i64::from(init.raw[4]) | (i64::from(init.raw[5]) << 8),
            )
        } else if init.raw.len() == 5
            && init.raw[0] == 0xc6
            && init.raw[1] == 0x06
        {
            (1, i64::from(init.raw[4]))
        } else {
            return RowVerdict::Next;
        };
        let dest = if zero { &self.insns[pos as usize + 1].raw[1..] } else { &init.raw[2..] };
        let var_off = i64::from(u16::from_le_bytes([dest[0], dest[1]]));
        if skip.raw != [0xeb, 0x04]
            || step.raw.len() != 4
            || step.addr != insn_end(skip)
            || i64::from(step.raw[2]) | (i64::from(step.raw[3]) << 8)
                != var_off
        {
            return RowVerdict::Next;
        }
        let op = if width == 2 { 0xff } else { 0xfe };
        let direction = if step.raw[0] == op && step.raw[1] == 0x06 {
            "to"
        } else if step.raw[0] == op && step.raw[1] == 0x0e {
            "downto"
        } else {
            return RowVerdict::Next;
        };
        let loop_top = step.addr;
        let body_start = insn_end(step);
        let mut tail_pos = None;
        for k in body_pos..total {
            let ins = &self.insns[k as usize];
            if (ins.id == X86_INS_JNE && !has_pfx(&ins.raw, &[0xF2]))
                && ins.raw.len() == 2
                && ins.branch_target == Some(loop_top)
            {
                tail_pos = Some(k - 1);
                break;
            }
        }
        let Some(tail_pos) = tail_pos else {
            return RowVerdict::Next;
        };
        if tail_pos < body_pos {
            return RowVerdict::Next;
        }
        let tcmp = &self.insns[tail_pos as usize];
        let tcmp_off = {
            let slice = if tcmp.raw.len() > 2 {
                &tcmp.raw[2..tcmp.raw.len().min(4)]
            } else {
                &[][..]
            };
            let mut buf = [0u8; 2];
            buf[..slice.len()].copy_from_slice(slice);
            u16::from_le_bytes(buf) as i64
        };
        if tcmp.reloc || tcmp_off != var_off {
            return RowVerdict::Next;
        }
        let mut limit = if width == 2
            && tcmp.raw.len() == 6
            && tcmp.raw[0] == 0x81
            && tcmp.raw[1] == 0x3e
        {
            i64::from(tcmp.raw[4]) | (i64::from(tcmp.raw[5]) << 8)
        } else if width == 2
            && tcmp.raw.len() == 5
            && tcmp.raw[0] == 0x83
            && tcmp.raw[1] == 0x3e
        {
            if tcmp.raw[4] >= 0x80 {
                i64::from(tcmp.raw[4]) - 0x100
            } else {
                i64::from(tcmp.raw[4])
            }
        } else if width == 1
            && tcmp.raw.len() == 5
            && tcmp.raw[0] == 0x80
            && tcmp.raw[1] == 0x3e
        {
            i64::from(tcmp.raw[4])
        } else {
            return RowVerdict::Next;
        };
        let end_pos = tail_pos + 2;
        let end = if end_pos < total {
            self.insns[end_pos as usize].addr
        } else {
            self.ctx.body_end
        };
        let tail_start = tcmp.addr;
        if (pos..body_pos).any(|k| self.consumed.contains(&k))
            || (tail_pos..end_pos).any(|k| self.consumed.contains(&k))
        {
            return RowVerdict::Next;
        }
        let mut own = std::collections::HashSet::new();
        for k in pos..body_pos {
            own.insert(self.insns[k as usize].addr);
        }
        for k in tail_pos..end_pos {
            if k < total {
                own.insert(self.insns[k as usize].addr);
            }
        }
        for (target, origins) in self.jumpers.iter() {
            for origin in origins.iter() {
                if own.contains(target)
                    && *target != init.addr
                    && !own.contains(origin)
                {
                    if !(*target == tail_start
                        && body_start <= *origin
                        && *origin < tail_start)
                    {
                        return RowVerdict::Next;
                    }
                }
                if body_start < *target
                    && *target < tail_start
                    && !(body_start <= *origin && *origin < tail_start)
                {
                    return RowVerdict::Next;
                }
            }
        }
        for k in body_pos..tail_pos {
            let ins = &self.insns[k as usize];
            let target = ins.branch_target;
            if target.is_none()
                || (ins.id == X86_INS_CALL && !has_pfx(&ins.raw, &[0xF2]))
                || ins.id == X86_INS_LCALL
            {
                continue;
            }
            let target = target.unwrap();
            if !((body_start <= target && target <= tail_start)
                || target == end
                || target == self.ctx.body_end)
            {
                return RowVerdict::Next;
            }
        }
        let gap_entry = gap.map(|name| (name, String::from("word")));
        let entry = self.ctx.variables.get(&var_off).or(gap_entry.as_ref());
        if width == 2 {
            if entry.is_none_or(|entry| {
                entry.1 != "word" && entry.1 != "integer"
            }) {
                return RowVerdict::Next;
            }
        } else if entry.is_none_or(|entry| entry.1 != "byte") {
            return RowVerdict::Next;
        }
        let entry = entry.unwrap();
        if entry.1 == "integer" {
            if start_val >= 0x8000 {
                start_val -= 0x10000;
            }
            if limit >= 0x8000 {
                limit -= 0x10000;
            }
        } else if limit < 0 {
            return RowVerdict::Next;
        }
        if (direction == "to" && start_val >= limit)
            || (direction == "downto" && start_val <= limit)
        {
            return RowVerdict::Next;
        }
        let header = format!(
            "  for {} := {start_val} {direction} {limit} do",
            gap_entry.as_ref().map(|e| e.0.clone()).unwrap_or_else(|| s1b_help::var_text(&self.ctx, var_off, entry))
        );
        if header.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let init_addr = init.addr;
        let is_integer = entry.1 == "integer";
        for n in pos..body_pos {
            self.consumed.insert(n);
        }
        for n in tail_pos..end_pos {
            self.consumed.insert(n);
        }
        self.found.fors.insert(
            init_addr,
            (body_start, tail_start, end, header, None, is_integer, None),
        );
        RowVerdict::Commit(body_pos)
    }

    /// G+ pushes the capacity directly. Only accept the fixed local
    /// form here; indexed and far destinations have separate rules.
    fn literal_to_local(&self, pos: i64) -> Option<(crate::m1::AsgArm, crate::m1::AsgArm, i64, i64)> {
        use crate::m1::{immediate_local_copy, AsgArm};
        if !self.ctx.g_plus {
            return None;
        }
        let copy = self.insns.get(pos as usize..pos as usize + 8)?;
        let (offset, depth, cap) = immediate_local_copy(copy)?;
        if !self.is_helper(&copy[7], "str_insert")
            || self.ctx.param_temps.contains_key(&depth)
            || copy[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        let length = copy.iter().map(|insn| insn.raw.len() as i64).sum();
        Some((AsgArm::Lit(offset), AsgArm::Lea(depth), cap, length))
    }

    /// Twin of `attempt_lea_assign`: frame string assign.
    pub fn attempt_lea_assign(&mut self, pos: i64) -> RowVerdict {
        if self.ctx.g_plus {
            if let Some(stop) = self.frame_literal_store(pos) {
                return RowVerdict::Commit(stop);
            }
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let got = std::panic::catch_unwind(|| {
            self.literal_to_local(pos)
                .or_else(|| crate::m1::lea_str_assign(&self.insns, &self.probe_ctx, pos))
        })
        .ok()
        .flatten();
        let Some((src_arm, dst_arm, maxlen, byte_length)) = got else {
            return RowVerdict::Next;
        };
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        let source = match &src_arm {
            crate::m1::AsgArm::Lit(val) => {
                if !self.note_literal(*val) {
                    return RowVerdict::Next;
                }
                s1b_help::pas_string_literal(
                    self.ctx.record_text.get(val).unwrap(),
                )
            }
            crate::m1::AsgArm::Mov(val) => {
                let var = self.ctx.variables.get(val);
                if var.is_none_or(|var| var.1 != "string") {
                    return RowVerdict::Next;
                }
                format!("{}{}", self.ctx.prefix, var.unwrap().0)
            }
            crate::m1::AsgArm::Ptable(part) => {
                match s1b_help::ptr_table_text(
                    &self.ctx,
                    part.0,
                    part.1,
                    part.2,
                    part.3,
                    part.4,
                    part.5,
                    None,
                ) {
                    Some(text) => text,
                    None => return RowVerdict::Next,
                }
            }
            crate::m1::AsgArm::Table(part) => {
                match s1b_help::table_source_text(
                    &self.ctx,
                    part.0,
                    part.1,
                    part.2,
                    part.3,
                    part.4,
                    None,
                ) {
                    Some(text) => text,
                    None => return RowVerdict::Next,
                }
            }
            crate::m1::AsgArm::Ptr(depth) => {
                match s1b_help::far_string_param(&self.ctx, *depth, false) {
                    Some(text) => text,
                    None => return RowVerdict::Next,
                }
            }
            crate::m1::AsgArm::Farray(folded, stride, (space, ident)) => {
                match s1b_help::frame_array_element(
                    &self.ctx,
                    *folded,
                    *stride,
                    space,
                    *ident,
                ) {
                    Some(text) => text,
                    None => return RowVerdict::Next,
                }
            }
            crate::m1::AsgArm::Lea(depth) => {
                match self.frame_string(*depth) {
                    Some(resolved) => resolved.1,
                    None => return RowVerdict::Next,
                }
            }
        };
        let dest = match &dst_arm {
            crate::m1::AsgArm::Mov(val) => {
                if let Some((target, kind, capacity)) = s1b_help::record_field_at(&self.ctx, *val) {
                    if kind != "string" || capacity != Some(maxlen) {
                        return RowVerdict::Next;
                    }
                    target
                } else {
                    let var = self.ctx.variables.get(val);
                    if var.is_none_or(|var| var.1 != "string")
                        || self.ctx.string_caps.get(val).copied().unwrap_or(0xff) != maxlen
                    {
                        return RowVerdict::Next;
                    }
                    format!("{}{}", self.ctx.prefix, var.unwrap().0)
                }
            }
            crate::m1::AsgArm::Ptable(part) => {
                match s1b_help::ptr_table_text(
                    &self.ctx,
                    part.0,
                    part.1,
                    part.2,
                    part.3,
                    part.4,
                    part.5,
                    Some(maxlen),
                ) {
                    Some(text) => text,
                    None => return RowVerdict::Next,
                }
            }
            crate::m1::AsgArm::Table(part) => {
                match s1b_help::table_source_text(
                    &self.ctx,
                    part.0,
                    part.1,
                    part.2,
                    part.3,
                    part.4,
                    Some(maxlen),
                ) {
                    Some(text) => text,
                    None => return RowVerdict::Next,
                }
            }
            crate::m1::AsgArm::Ptr(depth) => {
                if maxlen != 0xff {
                    return RowVerdict::Next;
                }
                match s1b_help::far_string_param(&self.ctx, *depth, true) {
                    Some(text) => text,
                    None => {
                        if self.ctx.funct.as_deref() != Some("string") {
                            return RowVerdict::Next;
                        }
                        let span = self
                            .ctx
                            .spans
                            .iter()
                            .filter(|s| **s <= first_addr)
                            .max();
                        let Some(span) = span else {
                            return RowVerdict::Next;
                        };
                        let found = self.ctx.slots.iter().any(|slot| {
                            slot.offset == *depth
                                && slot.is_result
                                && slot.typename == "string"
                        });
                        if !found {
                            return RowVerdict::Next;
                        }
                        s1b_help::own_name(&self.ctx, *span)
                    }
                }
            }
            crate::m1::AsgArm::Lea(depth) => {
                match self.frame_string(*depth) {
                    Some(resolved) => {
                        if self
                            .ctx
                            .frame_caps
                            .get(depth)
                            .copied()
                            .unwrap_or(0xff)
                            != maxlen
                        {
                            return RowVerdict::Next;
                        }
                        resolved.1
                    }
                    None => return RowVerdict::Next,
                }
            }
            // A literal destination falls into the same
            // frame_string else-branch in the original; a
            // farray tuple never resolves there.
            crate::m1::AsgArm::Lit(val) => {
                match self.frame_string(*val) {
                    Some(resolved) => {
                        if self
                            .ctx
                            .frame_caps
                            .get(val)
                            .copied()
                            .unwrap_or(0xff)
                            != maxlen
                        {
                            return RowVerdict::Next;
                        }
                        resolved.1
                    }
                    None => return RowVerdict::Next,
                }
            }
            _ => return RowVerdict::Next,
        };
        let statement = format!("  {dest} := {source};");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.found.flats.insert(first_addr, (end, vec![statement]));
        RowVerdict::Commit(stop)
    }

    /// Recover two Integer arguments before the output string.
    fn nested_product_args(&self, pos: i64) -> Option<(i64, Vec<String>)> {
        let v = &self.insns;
        let p = pos as usize;
        let first = v.get(p)?;
        let (depth, start) = match first.raw.as_slice() {
            &[0xff, 0x76, d] => (-i64::from(d as i8), pos + 1),
            &[0xff, 0xb6, a, b] => (-i64::from(i16::from_le_bytes([a, b])), pos + 1),
            _ => {
                let ("local", depth, 1) = s1a::index_counter_load(first)? else { return None };
                if v.get(p + 1)?.raw != [0x30, 0xe4] || v.get(p + 2)?.raw != [0x50] {
                    return None;
                }
                (depth, pos + 3)
            }
        };
        let (local, kind) = self.ctx.frame_locals.get(&depth)?;
        if !matches!((start - pos, kind.as_str()), (1, "word" | "integer") | (3, "byte")) {
            return None;
        }
        let ((inner, factor, disp, width), mult, used) = s1a::scaled_word_mul(v, start)?;
        let crate::m1::ScaledInner::Ifield(
            ("counter", "local", key, 0), stride, offset,
        ) = inner else { return None };
        let push = (start + used) as usize;
        if s1a::index_counter_load(&v[start as usize])? != ("local", key, 1)
            || self.ctx.frame_locals.get(&key)?.1 != "byte"
            || s1b_help::ifield_kind(&self.ctx, stride, offset, 2)? != "integer"
            || s1b_help::ifield_kind(&self.ctx, factor, disp, width)? != "integer"
            || !(7..=32767).contains(&mult) || mult & (mult - 1) == 0
            || v.get(push)?.raw != [0x50] || v[p..=push].iter().any(|i| i.reloc)
        {
            return None;
        }
        let part = s1b_help::IfieldPart {
            counter: s1b_help::IfieldCounter::from_scaled(&inner),
            factor, disp, width,
        };
        let field = s1b_help::indexed_field_text(&self.ctx, &part)?;
        if field.contains(" - 1") {
            return None;
        }
        Some((push as i64 + 1, vec![local.clone(), format!("{mult} * {field}")]))
    }

    /// TPC pushes Word(G) directly from the low half of G. Require the
    /// same global as a var LongInt in this call (tests/native_low_word_arg.rs).
    fn low_word_alias(
        &self, slots: &[&crate::model::ParamSlotMirror], args: &[(&str, i64, i64)],
    ) -> Option<(i64, i64, String)> {
        if slots.len() != args.len() {
            return None;
        }
        for (slot, &(kind, pushes, value)) in slots.iter().zip(args) {
            if (kind, pushes) != ("word", 1) || slot.is_var || slot.size != 2
                || slot.typename != "Word"
            {
                continue;
            }
            let [0xff, 0x36, lo, hi] = self.insns[value as usize].raw.as_slice() else {
                continue;
            };
            let addr = i64::from(u16::from_le_bytes([*lo, *hi]));
            let Some(entry) = self.ctx.variables.get(&addr) else { continue };
            if entry.1 != "longint" {
                continue;
            }
            for (dest, &(shape, count, reference)) in slots.iter().zip(args) {
                if (shape, count) != ("far", 2) || !dest.is_var || dest.size != 4
                    || dest.typename != "LongInt"
                {
                    continue;
                }
                let i = reference as usize;
                if self.insns[i].raw == [0xbf, *lo, *hi]
                    && self.insns[i + 1].raw == [0x1e] && self.insns[i + 2].raw == [0x57]
                {
                    return Some((value, reference, s1b_help::var_text(&self.ctx, addr, entry)));
                }
            }
        }
        None
    }

    // Two short-circuit gotos on the returned flags. The first jumps
    // over the second, which reverses the test on the second flag.
    fn output_flag_gotos(&mut self, pos: i64, depths: [i64; 3]) -> Option<i64> {
        let v = self.insns.get(pos as usize..)?.get(..10)?;
        let flag = |i: usize, depth: i64| {
            let [0x80, 0xbe, lo, hi, 0] = v[i].raw.as_slice() else { return false };
            -i64::from(i16::from_le_bytes([*lo, *hi])) == depth
        };
        let join = v[4].branch_target?;
        let target = v[9].branch_target?;
        if !flag(0, depths[0]) || !flag(2, depths[1])
            || v[0].raw != v[5].raw || v[2].raw != v[7].raw
            || v[1].raw != [0x74, 9] || v[3].raw != [0x74, 2] || v[4].raw != [0xeb, 17]
            || v[6].raw != [0x74, 10] || v[8].raw != [0x75, 3] || v[9].raw.first() != Some(&0xe9)
            || join != v[9].end() || target <= join + 127
            || !self.by_addr.contains_key(&join) || !self.by_addr.contains_key(&target)
            || v.iter().enumerate().any(|(i, ins)| ins.reloc || self.consumed.contains(&(pos + i as i64))
                || i != 5 && self.jumpers.contains_key(&ins.addr))
            || self.jumpers.get(&v[5].addr)?.as_slice() != [v[1].addr, v[3].addr]
        {
            return None;
        }
        let a = &self.ctx.frame_locals.get(&depths[0])?.0;
        let b = &self.ctx.frame_locals.get(&depths[1])?.0;
        let first = format!("  if ({a} <> 0) and ({b} <> 0) then goto L{join:04X};");
        let second = format!("  if ({a} <> 0) and ({b} = 0) then goto L{target:04X};");
        if first.len().max(second.len()) > crate::s1b::STATEMENT_CAP {
            return None;
        }
        self.found.gotos.insert(v[0].addr, (join, first, v[4].end()));
        self.found.gotos.insert(v[5].addr, (target, second, join));
        self.consumed.extend(pos..pos + 10);
        Some(pos + 10)
    }

    fn nested_output_statement(&mut self, pos: i64) -> Option<i64> {
        let (target, base, value, depths) = nested_output_call(self.insns.get(pos as usize..)?, &self.ctx)?;
        let stop = pos + 22;
        if self.probe_ctx.ret_bytes.get(&target) != Some(&20)
            || (pos..stop).any(|n| self.consumed.contains(&n)
                || n != pos && self.jumpers.contains_key(&self.insns[n as usize].addr))
        {
            return None;
        }
        let inner = self.local_word_call_text(pos + 3)?;
        let string = s1b_help::var_text(&self.ctx, base, self.ctx.variables.get(&base)?);
        let callee = s1b_help::own_name(&self.ctx, target);
        let mut args = vec![string, inner, value.to_string()];
        for (depth, expected) in depths.into_iter().zip(["byte", "byte", "word"]) {
            let (name, kind) = self.ctx.frame_locals.get(&depth)?;
            if kind != expected {
                return None;
            }
            args.push(name.clone());
        }
        let statement = format!("  {callee}({});", args.join(", "));
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        self.commit_flat(pos, stop, statement);
        Some(self.output_flag_gotos(stop, depths).unwrap_or(stop))
    }

    /// Twin of `attempt_param_call`: recovered-signature call.
    pub fn attempt_param_call(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.shifted_pair_call(pos) {
            return RowVerdict::Commit(stop);
        }
        if let Some(stop) = self.linked_literal_call(pos) {
            return RowVerdict::Commit(stop);
        }
        if self.ctx.g_plus {
            if let Some(stop) = self.guarded_forward_call(pos) {
                return RowVerdict::Commit(stop);
            }
            if let Some(stop) = self.forward_pair_call(pos).or_else(|| self.frame_string_call(pos))
                .or_else(|| self.nested_memory_call(pos)) {
                return RowVerdict::Commit(stop);
            }
        }
        if let Some(stop) = self.linked_string_tail(pos) {
            return RowVerdict::Commit(stop);
        }
        if (self.ctx.params.is_empty() && self.ctx.cross_slots.is_empty())
            || pos >= self.insns.len() as i64
        {
            return RowVerdict::Next;
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        if let Some((stop, line)) = self.linked_scalar_call(pos) {
            self.commit_flat(pos, stop, line);
            return RowVerdict::Commit(stop);
        }
        let hit = std::panic::catch_unwind(|| {
            crate::m1::typed_call_args(&self.insns, &self.probe_ctx, pos, self.ctx.paragraph)
                .or_else(|| self.literal_call_args(pos))
        })
        .ok()
        .flatten();
        let mut items = Vec::new();
        let (target, args, byte_length) = if let Some(hit) = hit {
            hit
        } else {
            if let Some(stop) = self.matrix_call(pos) {
                return RowVerdict::Commit(stop);
            }
            if let Some(stop) = self.record_field_call(pos).or_else(|| self.nested_output_statement(pos))
                .or_else(|| self.buffer_flag_call(pos))
            {
                return RowVerdict::Commit(stop);
            }
            let Some((tail, prefix)) = self.nested_product_args(pos) else {
                return RowVerdict::Next;
            };
            let Some((target, args, length)) =
                crate::m1::call_with_args(&self.insns, &self.probe_ctx, tail, None, false, 4)
            else { return RowVerdict::Next };
            if target >= 1 << 16 || args.as_slice() != [("far", 2, tail)] {
                return RowVerdict::Next;
            }
            items = prefix;
            (target, args, length + self.insns[tail as usize].addr - first_addr)
        };
        let slots;
        let callee;
        if target >= 1 << 16 {
            let key = (target >> 16, target & 0xffff);
            slots = self.ctx.cross_slots.get(&key);
            callee = self.ctx.cross_names.get(&key).cloned();
            if slots.is_none() || callee.is_none() {
                return RowVerdict::Next;
            }
        } else {
            slots = self.ctx.params.get(&target);
            if slots.is_none() {
                return RowVerdict::Next;
            }
            callee = Some(s1b_help::own_name(&self.ctx, target));
        }
        let callee = callee.unwrap();
        if !items.is_empty() && !slots.unwrap().iter()
            .map(|s| (s.size, s.is_var, s.typename.as_str()))
            .eq([(2, false, "Integer"), (2, false, "Integer"), (4, true, "string")])
        {
            return RowVerdict::Next;
        }
        let declarable: Vec<_> = slots
            .unwrap()
            .iter()
            .filter(|s| !s.is_link && !s.is_result)
            .collect();
        let ckey = if target >= 1 << 16 {
            (target >> 16, target & 0xffff)
        } else {
            (self.ctx.paragraph, target)
        };
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        let mut ok = true;
        let mut kind_only = true;
        let mut provisional = Vec::new();
        let args = if args.len() > declarable.len() {
            let joined = crate::s3::global_long_args(&self.insns, args, |addr| {
                self.ctx.variables.get(&addr).is_some_and(|entry| entry.1 == "longint")
            });
            if joined.len() != declarable.len() {
                return RowVerdict::Next;
            }
            joined
        } else {
            args
        };
        let alias = self.low_word_alias(&declarable, &args);
        let mut record_arg = false;
        for (slot, (kind, pushes, start)) in
            declarable.iter().skip(items.len()).zip(args.iter())
        {
            if matches!(*kind, "segment" | "offset") {
                let Some(text) = self.pointer_component(&self.insns[*start as usize], kind, slot) else {
                    return RowVerdict::Next;
                };
                items.push(text);
                continue;
            }
            if *kind == "immediate" {
                let Some(text) = literal_call::argument(&self.insns[*start as usize], slot) else {
                    return RowVerdict::Next;
                };
                items.push(text);
                continue;
            }
            if let Some((value, reference, name)) = &alias {
                if start == value {
                    items.push(format!("Word({name})"));
                    continue;
                }
                if start == reference {
                    items.push(name.clone());
                    continue;
                }
            }
            if *kind == "ptable" {
                let Some(((space, id, adjust, factor, base), field, _)) =
                    crate::m1::ptr_table_push_arm(&self.insns, *start)
                else {
                    return RowVerdict::Next;
                };
                if slot.size != 4 || slot.typename != "string"
                    || !matches!(self.ctx.frame_locals.get(&id).map(|v| v.1.as_str()),
                                 Some("word" | "integer"))
                {
                    return RowVerdict::Next;
                }
                let Some((name, ty, Some(cap))) = s1b_help::ptr_table_field(
                    &self.ctx, space, id, adjust, factor, base, field,
                ) else {
                    return RowVerdict::Next;
                };
                if ty != "string" {
                    return RowVerdict::Next;
                }
                if slot.is_var && cap != 255 {
                    self.ctx.vrelax.push(true);
                }
                items.push(name);
                continue;
            }
            if (slot.size == 2 && (*kind, *pushes) != ("word", 1))
                || ((slot.size == 4 || slot.size == 6)
                    && (*kind, *pushes) != ("far", 2)
                    && (*kind, *pushes) != ("frame", 2)
                    && (*kind, *pushes) != ("table", 2)
                    && (*kind, *pushes) != ("global_long", 2)
                    && (*kind, *pushes) != ("long", 2))
            {
                ok = false;
                kind_only = false;
                break;
            }
            if *kind == "far" {
                if let [0xc4, 0x7e, depth] = crate::span::at(&self.insns, *start).raw.as_slice() {
                    if slot.size != 4 || slot.typename != "string" {
                        return RowVerdict::Next;
                    }
                    let Some(name) = s1b_help::far_string_param(&self.ctx, i64::from(*depth), true)
                    else {
                        return RowVerdict::Next;
                    };
                    items.push(name);
                    continue;
                }
            }
            if *kind == "table" {
                if let Some(field) = s1b_help::record_string_arg(
                    &self.ctx, &self.insns, *start, slot,
                ) {
                    record_arg = true;
                    items.push(field);
                    continue;
                }
            }
            let before = provisional.len();
            let mut text = s1b_help::param_arg_text(
                &self.insns,
                *start,
                slot,
                &self.ctx.variables,
                &self.ctx.record_text,
                &self.ctx.prefix,
                &mut self.found.order,
                Some(&self.ctx.frame_locals),
                &self.ctx.slots,
                Some(&self.ctx.table_layouts),
                Some(&self.ctx.frame_caps),
                Some(&self.ctx.string_caps),
                Some(&mut self.ctx.vrelax),
                Some(&mut provisional),
                Some(&self.ctx.param_temps),
            );
            if (record_arg || alias.is_some()) && text.is_none() && provisional.len() > before
                && slot.is_var && slot.typename == "Word"
            {
                if let Some(crate::s1b::VsinkVote::Var(addr, need)) = provisional.last() {
                    if let Some(entry) = self.ctx.variables.get(addr) {
                        if need == "word" && entry.1 == "integer" {
                            let name = s1b_help::var_text(&self.ctx, *addr, entry);
                            text = Some(format!("Word({name})"));
                            provisional.pop();
                        }
                    }
                }
            }
            if text.is_none() {
                ok = false;
                if provisional.len() == before {
                    kind_only = false;
                    break;
                }
                Self::record_slot_vote(
                    &mut provisional,
                    &self.ctx.variables,
                    ckey,
                    slot,
                );
                continue;
            }
            items.push(text.unwrap());
        }
        if !ok {
            if kind_only {
                self.ctx.vsink.extend(provisional);
            }
            return RowVerdict::Next;
        }
        if items.len() != declarable.len() {
            return RowVerdict::Next;
        }
        if target >= 1 << 16 {
            if !self
                .ctx
                .entries
                .get(&(target >> 16))
                .is_some_and(|group| group.contains_key(&(target & 0xffff)))
            {
                return RowVerdict::Next;
            }
        } else {
            let seen = self
                .ctx
                .entries
                .get(&self.ctx.paragraph)
                .is_some_and(|observed| observed.contains_key(&target));
            if !seen && target >= self.ctx.body_start - 3 {
                return RowVerdict::Next;
            }
        }
        let lines = s1a::fold_call(
            &format!("  {callee}("),
            &items,
            ");",
            ",",
            100,
            crate::s1b::STATEMENT_CAP as i64,
        );
        if lines.iter().any(|line| line.len() > crate::s1b::STATEMENT_CAP) {
            return RowVerdict::Next;
        }
        if target >= 1 << 16 {
            self.found.crossed.insert((target >> 16, target & 0xffff));
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.found.flats.insert(first_addr, (end, lines));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_real_trunc_arith`: Trunc arith store.
    pub fn attempt_real_trunc_arith(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let total = self.insns.len() as i64;
        let mut fed = std::panic::catch_unwind(|| {
            s1a::random_feed_trunc(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten()
        .filter(|&(_, _, _, len)| self.take_rtl(pos, len).is_some());
        let mut fed_text = None;
        if let Some((limit, is_var, addend, _)) = fed {
            let text =
                s1b_help::fed_numer_text(&self.ctx, limit, is_var, addend);
            if text.is_none() {
                fed = None;
            } else {
                fed_text = text;
            }
        }
        let mut fed_end = match fed {
            Some((_, _, _, length)) => {
                crate::s1b::walk_stop(&self.insns, pos, length)
            }
            None => None,
        };
        if let Some(end) = fed_end {
            fed_end = Some(end + 1);
        }
        let mut parses = self.real_parses_cached(pos);
        if fed.is_some() {
            let direct = match fed_end {
                Some(end) if end < total => {
                    s1b_help::real_helper(&self.ctx, &self.insns[end as usize])
                        == Some("real_trunc".to_string())
                }
                _ => false,
            };
            if direct {
                parses = vec![(fed_text.unwrap(), fed_end.unwrap(), 0)];
            }
        }
        for (text, mid, _) in parses {
            if mid >= total {
                continue;
            }
            if s1b_help::real_helper(&self.ctx, &self.insns[mid as usize])
                != Some("real_trunc".to_string())
            {
                continue;
            }
            let mut stop = mid + 1;
            if stop + 2 > total
                || (self.insns[stop as usize].raw != [0x8b, 0xc8]
                    && self.insns[stop as usize].raw != [0x89, 0xc1])
                || (self.insns[stop as usize + 1].raw != [0x8b, 0xda]
                    && self.insns[stop as usize + 1].raw != [0x89, 0xd3])
            {
                continue;
            }
            stop += 2;
            let source =
                s1b_help::long_leaf(&mut self.ctx, &self.insns, stop);
            let Some((source_text, _, stop)) = source else {
                continue;
            };
            if stop + 2 > total {
                continue;
            }
            let a = &self.insns[stop as usize];
            let b = &self.insns[stop as usize + 1];
            let operator = if a.raw == [0x03, 0xc1] && b.raw == [0x13, 0xd3]
            {
                "+"
            } else if a.raw == [0x2b, 0xc1] && b.raw == [0x1b, 0xd3] {
                "-"
            } else {
                continue;
            };
            let mut stop = stop + 2;
            let mut tail = String::new();
            if stop + 2 <= total {
                let a = &self.insns[stop as usize];
                let b = &self.insns[stop as usize + 1];
                if a.raw.first() == Some(&0x05)
                    && a.raw.len() == 3
                    && b.raw == [0x83, 0xd2, 0x00]
                {
                    let mut delta = i64::from(a.raw[1])
                        | (i64::from(a.raw[2]) << 8);
                    if delta >= 0x8000 {
                        delta -= 0x10000;
                    }
                    tail = format!(" + {delta}");
                } else if a.raw.first() == Some(&0x2d)
                    && a.raw.len() == 3
                    && b.raw == [0x83, 0xda, 0x00]
                {
                    let mut delta = i64::from(a.raw[1])
                        | (i64::from(a.raw[2]) << 8);
                    if delta >= 0x8000 {
                        delta -= 0x10000;
                    }
                    tail = format!(" - {delta}");
                }
                if !tail.is_empty() {
                    stop += 2;
                }
            }
            let store = self.real_store_at(stop);
            let Some(((tag, val), kind, length)) = store else {
                continue;
            };
            let dest = if tag == "far" {
                let name = s1b_help::far_param_name(&self.ctx, val);
                let want = match kind.as_str() {
                    "longint" => "LongInt",
                    "word" => "Word",
                    "integer" => "Integer",
                    _ => panic!("unknown far dest kind"),
                };
                let slot = self
                    .ctx
                    .slots
                    .iter()
                    .find(|s| s.offset == val && s.is_var);
                if name.is_none()
                    || slot.is_none_or(|slot| slot.typename != want)
                {
                    None
                } else {
                    name
                }
            } else if kind == "longint" {
                s1b_help::word_ref_text(&self.ctx, &tag, val, "longint")
            } else if kind == "word" {
                s1b_help::word_ref_text(&self.ctx, &tag, val, "word")
                    .or_else(|| {
                        s1b_help::word_ref_text(
                            &self.ctx,
                            &tag,
                            val,
                            "integer",
                        )
                    })
            } else {
                s1b_help::word_ref_text(&self.ctx, &tag, val, "byte")
                    .or_else(|| {
                        s1b_help::word_ref_text(
                            &self.ctx,
                            &tag,
                            val,
                            "shortint",
                        )
                    })
            };
            let Some(dest) = dest else {
                continue;
            };
            let statement = format!(
                "  {dest} := {source_text} {operator} Trunc({text}){tail};"
            );
            if statement.len() > crate::s1b::STATEMENT_CAP {
                continue;
            }
            stop += length;
            for n in pos..stop {
                self.consumed.insert(n);
            }
            let end = insn_end(&self.insns[(stop - 1) as usize]);
            self.found.flats.insert(first_addr, (end, vec![statement]));
            return RowVerdict::Commit(stop);
        }
        RowVerdict::Next
    }

    /// Twin of `attempt_random_arith`: Random arith store.
    pub fn attempt_random_arith(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let first = crate::span::at(&self.insns, pos);
        if first.reloc || first.raw == [0x50] || first.raw == [0x31, 0xd2] {
            return RowVerdict::Next;
        }
        let got = std::panic::catch_unwind(|| {
            s1a::random_rev_sub(&self.insns, pos, &self.helper_names)
        })
        .ok()
        .flatten();
        let (base, mid, head_len): (String, i64, i64) =
            if let Some((lkind, limit, subtr, op, rev_len)) = got {
                let left = if subtr.0 == "imm" {
                    subtr.1.to_string()
                } else {
                    let entry = self.ctx.variables.get(&subtr.1);
                    if entry.is_none_or(|entry| {
                        entry.1 != "word" && entry.1 != "integer"
                    }) {
                        return RowVerdict::Next;
                    }
                    s1b_help::var_text(&self.ctx, subtr.1, entry.unwrap())
                };
                let base = self.random_limit_text(lkind, limit, 0, 0);
                let Some(base) = base else {
                    return RowVerdict::Next;
                };
                let base = format!("{left} {op} {base}");
                let mid =
                    crate::s1b::walk_stop(&self.insns, pos, rev_len);
                let Some(mid) = mid else {
                    return RowVerdict::Next;
                };
                (base, mid, rev_len)
            } else {
                let got = std::panic::catch_unwind(|| {
                    s1a::random_head(
                        &self.insns,
                        pos,
                        &self.helper_names,
                    )
                })
                .ok()
                .flatten();
                let Some((
                    lkind,
                    limit,
                    doublings,
                    computed,
                    addend,
                    callee,
                    head_len,
                )) = got
                else {
                    return RowVerdict::Next;
                };
                if doublings != 0 || !callee.is_random_limit() {
                    return RowVerdict::Next;
                }
                let base =
                    self.random_limit_text(lkind, limit, addend, computed);
                let Some(base) = base else {
                    return RowVerdict::Next;
                };
                let mid =
                    crate::s1b::walk_stop(&self.insns, pos, head_len);
                let Some(mid) = mid else {
                    return RowVerdict::Next;
                };
                (base, mid, head_len)
            };
        let stop_at =
            if mid < self.insns.len() as i64 && self.insns[mid as usize].raw
                == [0x31, 0xd2]
            {
                Some(mid)
            } else {
                None
            };
        let tail = std::panic::catch_unwind(|| {
            s1a::random_arith_tail(&self.insns, mid, stop_at, true)
        })
        .ok()
        .flatten();
        let Some((ops, tail_len)) = tail else {
            return RowVerdict::Next;
        };
        if ops.is_empty() {
            return RowVerdict::Next;
        }
        let end = crate::s1b::walk_stop(&self.insns, mid, tail_len);
        if end.is_none() {
            return RowVerdict::Next;
        }
        let end = end.unwrap();
        let sink = std::panic::catch_unwind(|| {
            s1a::random_word_sink(&self.insns, end)
        })
        .ok()
        .flatten();
        if sink.is_none_or(|(kind, _, _, _)| kind == "push") {
            return RowVerdict::Next;
        }
        let (kind, value, width, sink_len) = sink.unwrap();
        let named = self.random_sink_text(kind, value, width);
        if named.is_none() {
            return RowVerdict::Next;
        }
        let (target, dest_kind) = named.unwrap();
        let tail_text = self.random_tail_text(&ops, Some(&dest_kind));
        if tail_text.is_none() {
            return RowVerdict::Next;
        }
        let byte_length = head_len + tail_len + sink_len;
        let statement = format!("  {target} := {base}{};", tail_text.unwrap());
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let stop = self.take_rtl(pos, byte_length);
        if stop.is_none() {
            return RowVerdict::Next;
        }
        let stop = stop.unwrap();
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.found.flats.insert(first_addr, (end, vec![statement]));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_readln`: ReadLn forms.
    pub fn attempt_readln(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.frame_readln(pos) {
            return RowVerdict::Commit(stop);
        }
        let hit = s1a::readln_call(&self.insns, pos, &self.helper_names);
        if hit.is_none() {
            let local = std::panic::catch_unwind(|| {
                s1a::readln_local_call(&self.insns, pos, &self.helper_names)
            })
            .ok()
            .flatten();
            if local.is_none() {
                let elem = std::panic::catch_unwind(|| {
                    s1a::readln_frame_array_call(
                        &self.insns,
                        pos,
                        &self.helper_names,
                    )
                })
                .ok()
                .flatten();
                if elem.is_none() {
                    let far = std::panic::catch_unwind(|| {
                        s1a::readln_farparam_call(
                            &self.insns,
                            pos,
                            &self.helper_names,
                        )
                    })
                    .ok()
                    .flatten();
                    if far.is_none() {
                        let bare = std::panic::catch_unwind(|| {
                            s1a::read_bare_call(
                                &self.insns,
                                pos,
                                &self.helper_names,
                            )
                        })
                        .ok()
                        .flatten();
                        let Some((file_off, byte_length)) = bare else {
                            return RowVerdict::Next;
                        };
                        let stop = self.take_rtl(pos, byte_length);
                        let file_name = s1b_help::text_file_name(
                            &self.ctx,
                            file_off,
                        );
                        if stop.is_none() || file_name.is_none() {
                            return RowVerdict::Abort;
                        }
                        let file_name = file_name.unwrap();
                        let arg = s1a::file_argument(
                            &self.standard_files,
                            &file_name,
                            file_off,
                        );
                        let statement = if arg.is_empty() {
                            "  ReadLn;".to_string()
                        } else {
                            format!("  ReadLn({file_name});")
                        };
                        if statement.len() > crate::s1b::STATEMENT_CAP {
                            return RowVerdict::Abort;
                        }
                        self.commit_flat(pos, stop.unwrap(), statement);
                        return RowVerdict::Commit(stop.unwrap());
                    }
                    let (file_off, depth, maxlen, byte_length) =
                        far.unwrap();
                    let stop = self.take_rtl(pos, byte_length);
                    let file_name = s1b_help::text_file_name(
                        &self.ctx,
                        file_off,
                    );
                    let name =
                        s1b_help::far_string_param(&self.ctx, depth, true);
                    let slot = self.ctx.slots.iter().find(|s| {
                        s.offset == depth
                            && s.is_var
                            && s.typename == "string"
                            && !s.is_link
                            && !s.is_result
                    });
                    let cap = match slot {
                        Some(slot) if slot.capacity.is_some() => {
                            slot.capacity.unwrap()
                        }
                        _ => 0xff,
                    };
                    if stop.is_none()
                        || file_name.is_none()
                        || name.is_none()
                        || slot.is_none()
                        || cap != maxlen
                    {
                        return RowVerdict::Abort;
                    }
                    let line = format!(
                        "  ReadLn({}{});",
                        s1a::file_argument(
                            &self.standard_files,
                            &file_name.unwrap(),
                            file_off
                        ),
                        name.unwrap()
                    );
                    if line.len() > crate::s1b::STATEMENT_CAP {
                        return RowVerdict::Abort;
                    }
                    self.commit_flat(pos, stop.unwrap(), line);
                    return RowVerdict::Commit(stop.unwrap());
                }
                let (file_off, folded, stride, counter, maxlen, byte_length) =
                    elem.unwrap();
                let stop = self.take_rtl(pos, byte_length);
                let file_name =
                    s1b_help::text_file_name(&self.ctx, file_off);
                let element = s1b_help::frame_array_element(
                    &self.ctx,
                    folded,
                    stride,
                    counter.0,
                    counter.1,
                );
                if stop.is_none()
                    || file_name.is_none()
                    || element.is_none()
                    || maxlen != stride - 1
                {
                    return RowVerdict::Abort;
                }
                let line = format!(
                    "  ReadLn({}{});",
                    s1a::file_argument(
                        &self.standard_files,
                        &file_name.unwrap(),
                        file_off
                    ),
                    element.unwrap()
                );
                if line.len() > crate::s1b::STATEMENT_CAP {
                    return RowVerdict::Abort;
                }
                self.commit_flat(pos, stop.unwrap(), line);
                return RowVerdict::Commit(stop.unwrap());
            }
            let (file_off, depth, maxlen, byte_length) = local.unwrap();
            let stop = self.take_rtl(pos, byte_length);
            let file_name =
                s1b_help::text_file_name(&self.ctx, file_off);
            if stop.is_none() || file_name.is_none() {
                return RowVerdict::Abort;
            }
            if self.ctx.frame_caps.get(&depth).copied().unwrap_or(0xff)
                != maxlen
            {
                return RowVerdict::Skip;
            }
            let resolved = self.frame_string(depth);
            if resolved.is_none() {
                return RowVerdict::Abort;
            }
            let line = format!(
                "  ReadLn({}{});",
                s1a::file_argument(
                    &self.standard_files,
                    &file_name.unwrap(),
                    file_off
                ),
                resolved.unwrap().1
            );
            if line.len() > crate::s1b::STATEMENT_CAP {
                return RowVerdict::Abort;
            }
            self.commit_flat(pos, stop.unwrap(), line);
            return RowVerdict::Commit(stop.unwrap());
        }
        let (file_off, str_off, maxlen, byte_length) = hit.unwrap();
        let stop = self.take_rtl(pos, byte_length);
        let file_name = s1b_help::text_file_name(&self.ctx, file_off);
        let target = self.ctx.variables.get(&str_off);
        if stop.is_none()
            || file_name.is_none()
            || target.is_none_or(|entry| entry.1 != "string")
        {
            return RowVerdict::Abort;
        }
        if self.ctx.string_caps.get(&str_off).copied().unwrap_or(0xff)
            != maxlen
        {
            return RowVerdict::Skip;
        }
        let line = format!(
            "  ReadLn({}{});",
            s1a::file_argument(
                &self.standard_files,
                &file_name.unwrap(),
                file_off
            ),
            format!("{}{}", self.ctx.prefix, target.unwrap().0)
        );
        self.commit_flat(pos, stop.unwrap(), line);
        RowVerdict::Commit(stop.unwrap())
    }

    /// Twin of `attempt_param_copy`: value-string prologue.
    pub fn attempt_param_copy(&mut self, pos: i64) -> RowVerdict {
        fn slot_of(
            ctx: &crate::s1b::SpanCtx,
            param: i64,
        ) -> Option<(String, Option<i64>)> {
            for (n, slot) in ctx.slots.iter().enumerate() {
                if slot.offset == param
                    && !slot.is_var
                    && slot.typename == "string"
                    && !slot.is_link
                    && !slot.is_result
                {
                    return Some((
                        s1b_help::param_slot_name(n as i64),
                        slot.capacity,
                    ));
                }
            }
            None
        }
        fn want_depth(ctx: &crate::s1b::SpanCtx, capacity: i64) -> i64 {
            let mut temp = (capacity + 2).div_euclid(2) * 2;
            if ctx.funct.as_deref() == Some("Word") {
                temp += 2;
            }
            temp
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let strings = self.ctx.slots.iter().filter(|slot| {
            !slot.is_var
                && slot.typename == "string"
                && slot.capacity.is_none()
                && !slot.is_link
                && !slot.is_result
        }).count() as i64;
        let capped = self.ctx.slots.iter().filter(|slot| {
            !slot.is_var
                && slot.typename == "string"
                && slot.capacity.is_some()
                && !slot.is_link
                && !slot.is_result
        }).count() as i64;
        if first_addr == self.ctx.body_start {
            let prologue = std::panic::catch_unwind(|| {
                s1a::param_copy_prologue(&self.insns, pos)
            })
            .ok()
            .flatten();
            if let Some((copies, byte_length)) = prologue {
                if let Some(names) = self.mixed_string_copies(&copies) {
                    if let Some(stop) = self.take(pos, byte_length) {
                        self.ctx.param_temps.extend(names);
                        self.consumed.extend(pos..stop);
                        self.found.dropped.extend(pos..stop);
                        return RowVerdict::Commit(stop);
                    }
                }
                let pure_open =
                    capped == 0 && copies.len() as i64 == strings;
                let lone_capped = strings == 0
                    && capped == 1
                    && copies.len() == 1;
                if pure_open || lone_capped {
                    let stop = self.take(pos, byte_length);
                    let mut names = Vec::new();
                    let mut broken = false;
                    for (param, depth, clamp) in copies.iter() {
                        let hit = slot_of(&self.ctx, *param);
                        let Some((name, capacity)) = hit else {
                            broken = true;
                            break;
                        };
                        match capacity {
                            None => {
                                if clamp.is_some()
                                    || depth.div_euclid(0x100) < 1
                                    || depth.div_euclid(0x100) > strings
                                {
                                    broken = true;
                                    break;
                                }
                            }
                            Some(capacity) => {
                                if *clamp != Some(capacity) {
                                    broken = true;
                                    break;
                                }
                                let want = want_depth(&self.ctx, capacity);
                                if *depth != want || *depth > self.ctx.sub_sp
                                {
                                    broken = true;
                                    break;
                                }
                            }
                        }
                        if self.ctx.param_temps.get(depth).is_some_and(
                            |prior| prior != &name,
                        ) {
                            broken = true;
                            break;
                        }
                        names.push((*depth, name));
                    }
                    if broken {
                        names.clear();
                    }
                    if !names.is_empty() && stop.is_some() {
                        let stop = stop.unwrap();
                        for n in pos..stop {
                            self.consumed.insert(n);
                        }
                        for (depth, name) in names {
                            self.ctx.param_temps.insert(depth, name);
                        }
                        for n in pos..stop {
                            self.found.dropped.insert(n);
                        }
                        return RowVerdict::Commit(stop);
                    }
                }
            }
        }
        let got = std::panic::catch_unwind(|| {
            s1a::param_copy_sequence(&self.insns, pos)
        })
        .ok()
        .flatten();
        let Some((param, depth, byte_length, _, clamp)) = got else {
            return RowVerdict::Next;
        };
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        let hit = slot_of(&self.ctx, param);
        let Some((name, capacity)) = hit else {
            return RowVerdict::Next;
        };
        match capacity {
            None => {
                if clamp.is_some()
                    || depth.div_euclid(0x100) < 1
                    || depth.div_euclid(0x100) > strings
                {
                    return RowVerdict::Next;
                }
            }
            Some(capacity) => {
                if clamp != Some(capacity) {
                    return RowVerdict::Next;
                }
                let want = want_depth(&self.ctx, capacity);
                if depth != want || depth > self.ctx.sub_sp {
                    return RowVerdict::Next;
                }
            }
        }
        if self.ctx.param_temps.get(&depth).is_some_and(|prior| prior != &name)
        {
            return RowVerdict::Next;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        self.ctx.param_temps.insert(depth, name);
        RowVerdict::Commit(stop)
    }

    /// Name the copies of value strings of different sizes. TPC allocates
    /// them in declaration order, below the result.
    fn mixed_string_copies(&self, copies: &[(i64, i64, Option<i64>)]) -> Option<Vec<(i64, String)>> {
        if !self.ctx.compose {
            return None;
        }
        let mut depth = if self.ctx.funct.as_deref() == Some("Word") { 2 } else { 0 };
        let strings: Vec<_> = self.ctx.slots.iter().enumerate().filter(|(_, slot)| {
            !slot.is_var && slot.typename == "string" && !slot.is_link && !slot.is_result
        }).collect();
        if strings.len() != copies.len() || strings.iter().all(|(_, slot)| slot.capacity.is_none()) {
            return None;
        }
        strings.into_iter().map(|(index, slot)| {
            depth += slot.capacity.map_or(256, |capacity| (capacity + 2) / 2 * 2);
            copies.contains(&(slot.offset, depth, slot.capacity))
                .then(|| (depth, s1b_help::param_slot_name(index as i64)))
        }).collect()
    }

    /// Twin of `attempt_chain_arg_call`: chain-arg call.
    pub fn attempt_chain_arg_call(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let hit = std::panic::catch_unwind(|| {
            crate::m1::str_chain_arg_call(
                &self.insns,
                &self.probe_ctx,
                pos,
                Some(self.ctx.paragraph),
            )
        })
        .ok()
        .flatten();
        let Some((target, args, byte_length)) = hit else {
            return self.attempt_mixed_chain_call(pos);
        };
        let slots;
        let callee;
        if target >= 1 << 16 {
            let key = (target >> 16, target & 0xffff);
            slots = self.ctx.cross_slots.get(&key);
            callee = self.ctx.cross_names.get(&key).cloned();
        } else {
            slots = self.ctx.params.get(&target);
            callee = Some(s1b_help::own_name(&self.ctx, target));
        }
        if slots.is_none() || callee.is_none() {
            return RowVerdict::Next;
        }
        let callee = callee.unwrap();
        let declarable: Vec<_> = slots
            .unwrap()
            .iter()
            .filter(|s| !s.is_link && !s.is_result)
            .cloned()
            .collect();
        if declarable.len() != args.len() {
            return RowVerdict::Next;
        }
        if declarable.iter().any(|s| {
            s.size != 4 || s.typename != "string" || s.is_var
        }) {
            return RowVerdict::Next;
        }
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        for mid in pos..stop {
            let addr = self.insns[mid as usize].addr;
            if let Some(origins) = self.jumpers.get(&addr) {
                for origin in origins.iter() {
                    let opos = self.by_addr.get(origin).copied();
                    if opos.is_none()
                        || (opos.is_some_and(|opos| opos < pos) && mid > pos)
                    {
                        return RowVerdict::Next;
                    }
                }
            }
        }
        let mut texts = Vec::new();
        let mut level = 0;
        for (temp, parts) in args.iter() {
            if !self.temp_scratch_free(*temp, Some(stop))
                && !self.temp_dead_slot(*temp, pos, stop)
            {
                return RowVerdict::Next;
            }
            let expr = self.render_chain_parts(parts);
            if expr.is_none() {
                return RowVerdict::Next;
            }
            texts.push(expr.unwrap());
            level += 1.max(s1a::string_chain_levels(parts));
        }
        let statement = format!("  {callee}({});", texts.join(", "));
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        if !self.ctx.allow_temps {
            return RowVerdict::Next;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let head = &mut self.ctx.frame_ws[0];
        *head = (*head).max(level);
        let mut at = 0;
        for (temp, parts) in args.iter() {
            at += 1.max(s1a::string_chain_levels(parts));
            self.ctx.chain_temps.push((*temp, at));
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.record_cross_argument(stop);
        self.found.flats.insert(first_addr, (end, vec![statement]));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_mixed_chain_call`: mixed-arg call.
    pub fn attempt_mixed_chain_call(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let hit = std::panic::catch_unwind(|| {
            crate::m1::str_mixed_arg_call(
                &self.insns,
                &self.probe_ctx,
                pos,
                Some(self.ctx.paragraph),
            )
        })
        .ok()
        .flatten();
        let Some((target, items, byte_length)) = hit else {
            return RowVerdict::Next;
        };
        let slots;
        let callee;
        if target >= 1 << 16 {
            let key = (target >> 16, target & 0xffff);
            slots = self.ctx.cross_slots.get(&key);
            callee = self.ctx.cross_names.get(&key).cloned();
        } else {
            slots = self.ctx.params.get(&target);
            callee = Some(s1b_help::own_name(&self.ctx, target));
        }
        if slots.is_none() || callee.is_none() {
            return RowVerdict::Next;
        }
        let callee = callee.unwrap();
        let declarable: Vec<_> = slots
            .unwrap()
            .iter()
            .filter(|s| !s.is_link && !s.is_result)
            .cloned()
            .collect();
        if declarable.len() != items.len() {
            return RowVerdict::Next;
        }
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        for mid in pos..stop {
            let addr = self.insns[mid as usize].addr;
            if let Some(origins) = self.jumpers.get(&addr) {
                for origin in origins.iter() {
                    let opos = self.by_addr.get(origin).copied();
                    if opos.is_none()
                        || (opos.is_some_and(|opos| opos < pos) && mid > pos)
                    {
                        return RowVerdict::Next;
                    }
                }
            }
        }
        let mut texts = Vec::new();
        let mut level = 0;
        for (item, slot) in items.iter().zip(declarable.iter()) {
            if let crate::m1::MixedItem::Chain(temp, parts) = item {
                if slot.size != 4
                    || slot.typename != "string"
                    || slot.is_var
                {
                    return RowVerdict::Next;
                }
                if !self.temp_scratch_free(*temp, Some(stop))
                    && !self.temp_dead_slot(*temp, pos, stop)
                {
                    return RowVerdict::Next;
                }
                let expr = self.render_chain_parts(parts);
                if expr.is_none() {
                    return RowVerdict::Next;
                }
                texts.push(expr.unwrap());
                level += 1.max(s1a::string_chain_levels(parts));
                continue;
            }
            let crate::m1::MixedItem::Plain(kind, pushes, start) = item
            else {
                return RowVerdict::Next;
            };
            if (slot.size == 2 && (*kind, *pushes) != ("word", 1))
                || ((slot.size == 4 || slot.size == 6)
                    && (*kind, *pushes) != ("far", 2)
                    && (*kind, *pushes) != ("frame", 2)
                    && (*kind, *pushes) != ("table", 2)
                    && (*kind, *pushes) != ("long", 2))
            {
                return RowVerdict::Next;
            }
            let text = s1b_help::param_arg_text(
                &self.insns,
                *start,
                slot,
                &self.ctx.variables,
                &self.ctx.record_text,
                &self.ctx.prefix,
                &mut self.found.order,
                Some(&self.ctx.frame_locals),
                &self.ctx.slots,
                Some(&self.ctx.table_layouts),
                Some(&self.ctx.frame_caps),
                Some(&self.ctx.string_caps),
                Some(&mut self.ctx.vrelax),
                None,
                None,
            );
            if text.is_none() {
                return RowVerdict::Next;
            }
            texts.push(text.unwrap());
        }
        let statement = format!("  {callee}({});", texts.join(", "));
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        if !self.ctx.allow_temps {
            return RowVerdict::Next;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let head = &mut self.ctx.frame_ws[0];
        *head = (*head).max(level);
        let mut at = 0;
        for item in items.iter() {
            let crate::m1::MixedItem::Chain(temp, parts) = item else {
                continue;
            };
            at += 1.max(s1a::string_chain_levels(parts));
            self.ctx.chain_temps.push((*temp, at));
        }
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.record_cross_argument(stop);
        self.found.flats.insert(first_addr, (end, vec![statement]));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_real_trunc_pushop`: Trunc pushop store.
    pub fn attempt_real_trunc_pushop(&mut self, pos: i64) -> RowVerdict {
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let total = self.insns.len() as i64;
        for (text, mid, _) in self.real_parses_cached(pos) {
            if mid + 6 >= total
                || s1b_help::real_helper(&self.ctx, &self.insns[mid as usize])
                    != Some("real_trunc".to_string())
            {
                continue;
            }
            let mut cur = mid + 1;
            let mut ttext = format!("Trunc({text})");
            if cur + 1 < total {
                let add = &self.insns[cur as usize];
                let adc = &self.insns[cur as usize + 1];
                if !add.reloc
                    && !adc.reloc
                    && add.raw.len() == 3
                    && add.raw.first() == Some(&0x05)
                    && adc.raw == [0x83, 0xd2, 0x00]
                {
                    let imm = i64::from(add.raw[1])
                        | (i64::from(add.raw[2]) << 8);
                    if imm >= 0x8000 {
                        continue;
                    }
                    ttext = format!("({ttext} + {imm})");
                    cur += 2;
                }
            }
            if cur + 1 >= total {
                continue;
            }
            let stash0 = &self.insns[cur as usize];
            let stash1 = &self.insns[cur as usize + 1];
            if stash0.reloc || stash1.reloc {
                continue;
            }
            let stacked = if stash0.raw == [0x52] && stash1.raw == [0x50] {
                true
            } else if stash0.raw == [0x8b, 0xc8]
                && stash1.raw == [0x8b, 0xda]
            {
                false
            } else {
                continue;
            };
            let leaf = std::panic::catch_unwind(
                std::panic::AssertUnwindSafe(|| {
                    s1b_help::int_leaf_load(&mut self.ctx, &self.insns, cur + 2)
                }),
            )
            .ok()
            .flatten();
            let Some((ltext, _, mut stop)) = leaf else {
                continue;
            };
            if stacked {
                if stop + 1 >= total {
                    continue;
                }
                let pop0 = &self.insns[stop as usize];
                let pop1 = &self.insns[stop as usize + 1];
                if pop0.reloc
                    || pop1.reloc
                    || pop0.raw != [0x59]
                    || pop1.raw != [0x5b]
                {
                    continue;
                }
                stop += 2;
            }
            if stop + 3 >= total {
                continue;
            }
            let low = &self.insns[stop as usize];
            let high = &self.insns[stop as usize + 1];
            if low.reloc || high.reloc {
                continue;
            }
            let op = if low.raw == [0x03, 0xc1] && high.raw == [0x13, 0xd3] {
                "+"
            } else if low.raw == [0x2b, 0xc1] && high.raw == [0x1b, 0xd3] {
                "-"
            } else {
                continue;
            };
            let mut dest_at = stop + 2;
            if dest_at >= total {
                continue;
            }
            let store = &self.insns[dest_at as usize];
            let mut dest = None;
            if !store.reloc
                && store.raw.first() == Some(&0xa3)
                && store.raw.len() == 3
            {
                let off = i64::from(store.raw[1])
                    | (i64::from(store.raw[2]) << 8);
                let entry = self.ctx.variables.get(&off);
                if entry.is_some_and(|entry| {
                    entry.1 == "word" || entry.1 == "integer"
                }) {
                    dest = Some(format!(
                        "{}{}",
                        self.ctx.prefix,
                        entry.unwrap().0
                    ));
                }
            } else if !store.reloc
                && (store.raw.len() == 3 || store.raw.len() == 4)
                && store.raw.first() == Some(&0x89)
                && (store.raw[1] == 0x46 || store.raw[1] == 0x86)
            {
                let depth = if store.raw.len() == 3 {
                    i64::from(store.raw[2] as i8)
                } else {
                    i64::from(i16::from_le_bytes([
                        store.raw[2],
                        store.raw[3],
                    ]))
                };
                if depth < 0 {
                    let entry = self.ctx.frame_locals.get(&-depth);
                    if entry.is_some_and(|entry| {
                        entry.1 == "word" || entry.1 == "integer"
                    }) {
                        dest = Some(entry.unwrap().0.clone());
                    }
                }
            } else if dest_at + 1 < total {
                let les = store;
                let esta = &self.insns[dest_at as usize + 1];
                if !les.reloc
                    && !esta.reloc
                    && les.id == X86_INS_LES
                    && (les.raw.len() == 3 || les.raw.len() == 4)
                    && les.raw.first() == Some(&0xc4)
                    && les.raw[1] & 0xc7 == 0x46
                    && esta.raw == [0x26, 0x89, 0x05]
                {
                    let far_depth = if les.raw.len() == 3 {
                        i64::from(les.raw[2] as i8)
                    } else {
                        i64::from(i16::from_le_bytes([
                            les.raw[2],
                            les.raw[3],
                        ]))
                    };
                    if far_depth > 0 {
                        let dst_slot = self.ctx.slots.iter().find(|slot| {
                            slot.offset == far_depth && slot.is_var
                        });
                        if dst_slot.is_some_and(|slot| {
                            slot.typename == "Integer" || slot.typename == "Word"
                        }) {
                            dest = s1b_help::far_param_name(
                                &self.ctx,
                                far_depth,
                            );
                            dest_at += 1;
                        }
                    }
                }
            }
            let Some(dest) = dest else {
                continue;
            };
            let stop = dest_at + 1;
            let statement = format!("  {dest} := {ltext} {op} {ttext};");
            if statement.len() > crate::s1b::STATEMENT_CAP {
                continue;
            }
            for n in pos..stop {
                self.consumed.insert(n);
            }
            let end = insn_end(&self.insns[(stop - 1) as usize]);
            self.found.flats.insert(first_addr, (end, vec![statement]));
            return RowVerdict::Commit(stop);
        }
        RowVerdict::Next
    }

    /// A frame byte or string length skips a short forward goto.
    /// At a loop tail this can be followed by the counter's near
    /// backward goto. Keep the tests separate: each has its own skip.
    fn frame_exit_goto(&mut self, pos: i64) -> Option<i64> {
        let [cmp, skip, jump] = self.insns.get(pos as usize..pos as usize + 3)? else {
            return None;
        };
        let target = jump.branch_target?;
        let end = jump.end();
        if cmp.reloc || skip.reloc || jump.reloc || skip.branch_target != Some(end)
            || self.jumpers.contains_key(&skip.addr) || self.jumpers.contains_key(&jump.addr)
            || !self.by_addr.contains_key(&target) || target >= self.ctx.body_end
        {
            return None;
        }
        let depth = match cmp.raw.as_slice() {
            [0x80, 0xbe, lo, hi, 0] | [0x81, 0xbe, lo, hi, _, _] => {
                -i64::from(i16::from_le_bytes([*lo, *hi]))
            }
            _ => return None,
        };
        if depth <= 128 {
            return None;
        }
        let condition = match (cmp.raw.as_slice(), skip.raw.as_slice(), jump.raw.as_slice()) {
            // A value string's stack copy may have been modified through
            // a var argument. Test its current length at the branch.
            ([0x80, ..], [0x75, 3], [0xe9, _, _])
                if target > end && !s1a::shortenable_jump(jump)
                    && !self.ctx.frame_locals.contains_key(&depth) =>
            {
                let name = self.ctx.param_temps.get(&depth)?;
                format!("{name} = ''")
            }
            ([0x80, ..], [op @ (0x75 | 0x76), 2], [0xeb, _]) if target > end => {
                let (name, kind) = self.ctx.frame_locals.get(&depth)?;
                let value = match kind.as_str() {
                    "string" => format!("Length({name})"),
                    "byte" => name.clone(),
                    _ => return None,
                };
                let relation = if *op == 0x76 { ">" } else { "=" };
                format!("{value} {relation} 0")
            }
            ([0x81, 0xbe, _, _, lo, hi], [0x74, 3], [0xe9, _, _])
                if target < cmp.addr && end - target > 128 =>
            {
                let (name, kind) = self.ctx.frame_locals.get(&depth)?;
                let prev = self.insns.get((pos - 3) as usize)?;
                let (exit, _, stop) = self.found.gotos.get(&prev.addr)?;
                let limit = u16::from_le_bytes([*lo, *hi]);
                if *exit != end || *stop != cmp.addr || !(128..=32767).contains(&limit)
                    || !matches!(kind.as_str(), "word" | "integer")
                    || !self.found.flats.contains_key(&target)
                {
                    return None;
                }
                format!("{name} <> {limit}")
            }
            _ => return None,
        };
        let line = format!("  if {condition} then goto L{target:04X};");
        if line.len() > crate::s1b::STATEMENT_CAP || self.take(pos, end - cmp.addr)? != pos + 3 {
            return None;
        }
        self.found.gotos.insert(cmp.addr, (target, line, end));
        // The loop exit can start an unconverted comparison.
        self.folded_targets.insert(target);
        self.consumed.extend(pos..pos + 3);
        Some(pos + 3)
    }

    /// Twin of `attempt_goto`: `if C then goto L`.
    pub fn attempt_goto(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.frame_exit_goto(pos) {
            return RowVerdict::Commit(stop);
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let mut goif = std::panic::catch_unwind(|| {
            s1a::goto_cond(&self.insns, pos, false, true)
        })
        .ok()
        .flatten();
        let mut fwd = false;
        if goif.is_none() {
            goif = std::panic::catch_unwind(|| {
                s1a::goto_cond(&self.insns, pos, true, true)
            })
            .ok()
            .flatten();
            fwd = true;
        }
        // The first half of a LongInt compare also looks like a Word test.
        let long = s1a::long_goto(&self.insns, pos)
            .filter(|_| crate::config::active().layout_flags().runtime_evidence);
        if let Some(long) = long {
            fwd = long.6 > first_addr;
            goif = Some(long);
        }
        let Some(goif) = goif else {
            return RowVerdict::Next;
        };
        let target = goif.6;
        let length = goif.7;
        let stop = self.take(pos, length);
        let cond = match stop {
            Some(_) => s1a::if_cond_text(
                goif.clone(),
                &self.variables_hm,
                &self.ctx.prefix,
            ),
            None => None,
        };
        let header_stop =
            stop.map(|stop| insn_end(&self.insns[(stop - 1) as usize]));
        let mut ok = stop.is_some() && cond.is_some();
        if ok {
            if target != self.ctx.body_end && !self.by_addr.contains_key(&target)
            {
                ok = false;
            } else if !fwd && target >= first_addr {
                ok = false;
            } else if fwd && target <= first_addr {
                ok = false;
            }
        }
        if ok && !fwd {
            let starts = self.found.flats.contains_key(&target)
                || self.found.conds.contains_key(&target)
                || self.found.ors.contains_key(&target);
            if !starts {
                ok = false;
            }
        }
        let mut statement = String::new();
        if ok {
            let tail = if target == self.ctx.body_end {
                "Exit;".to_string()
            } else {
                format!("goto L{target:04X};")
            };
            statement = format!("  if {} then {tail}", cond.unwrap());
            if statement.len() > crate::s1b::STATEMENT_CAP {
                ok = false;
            }
        }
        let mut mirror_ok = true;
        if ok {
            let stop = stop.unwrap();
            let jmp = &self.insns[(stop - 1) as usize];
            let disp = target - insn_end(jmp);
            if jmp.raw.first() == Some(&0xeb) {
                if disp.abs() > 127 {
                    mirror_ok = false;
                }
            } else if jmp.raw.first() == Some(&0xe9) {
                if disp.abs() <= 127 {
                    mirror_ok = false;
                }
            } else if disp.abs() > 127 {
                mirror_ok = false;
            }
        }
        if ok {
            let stop = stop.unwrap();
            // The compare of a LongInt has branches of its own.
            let own = first_addr..insn_end(&self.insns[(stop - 1) as usize]);
            if (pos + 1..stop).any(|k| {
                self.jumpers.get(&self.insns[k as usize].addr).is_some_and(|sources| {
                    goif.0 != "long" || sources.iter().any(|source| !own.contains(source))
                })
            }) {
                ok = false;
            }
        }
        if ok && fwd && target != self.ctx.body_end {
            let stop = stop.unwrap();
            let jmp = &self.insns[(stop - 1) as usize];
            let mut flipped = None;
            let mut tail = None;
            if jmp.raw.first() == Some(&0xe9) && target - jmp.addr > 122 {
                let taken_text = s1a::or_rung_text(
                    goif,
                    &self.variables_hm,
                    &self.ctx.prefix,
                );
                if let Some(taken_text) = taken_text {
                    let header = format!("  if {taken_text} then");
                    if header.len() <= crate::s1b::STATEMENT_CAP {
                        tail = self.else_tail_ok(
                            first_addr,
                            insn_end(jmp),
                            target,
                        );
                        let join =
                            tail.map(|(_, join, _)| join).unwrap_or(target);
                        if self.far_then_body_ok(
                            first_addr,
                            insn_end(jmp),
                            join,
                        ) {
                            flipped = Some(header);
                        }
                    }
                }
            }
            if let Some(flipped) = flipped {
                if let Some((_, join, tail_start)) = tail {
                    if let Some(tpos) = self.by_addr.get(&tail_start) {
                        self.consumed.insert(*tpos);
                    }
                    for n in pos..stop {
                        self.consumed.insert(n);
                    }
                    let end = insn_end(&self.insns[(stop - 1) as usize]);
                    self.found.conds.insert(first_addr, (join, flipped, end));
                    self.found.elses.insert(first_addr, tail.unwrap());
                    return RowVerdict::Commit(stop);
                }
                for n in pos..stop {
                    self.consumed.insert(n);
                }
                let end = insn_end(&self.insns[(stop - 1) as usize]);
                self.found.conds.insert(first_addr, (target, flipped, end));
                return RowVerdict::Commit(stop);
            }
        }
        if ok && mirror_ok {
            let stop = stop.unwrap();
            for n in pos..stop {
                self.consumed.insert(n);
            }
            self.found.gotos.insert(
                first_addr,
                (target, statement, header_stop.unwrap()),
            );
            return RowVerdict::Commit(stop);
        }
        RowVerdict::Next
    }

    /// Name the frame operand of a Word function used as a selector.
    fn local_word_call_text(&self, pos: i64) -> Option<String> {
        let (target, depth, value) = s1a::local_word_call(&self.insns, pos, &self.fctx)?;
        if (pos + 1..pos + 5).any(|p| self.jumpers.contains_key(&self.insns[p as usize].addr)) {
            return None;
        }
        let name = if depth < 0 {
            let (name, slot) = s1b_help::value_param(&self.ctx, -depth)?;
            (slot.size == 2 && slot.typename == "Word").then_some(name)?
        } else {
            let (name, kind) = self.ctx.frame_locals.get(&depth)?;
            matches!(kind.as_str(), "word" | "integer").then(|| name.clone())?
        };
        Some(format!("{}({name}, {value})", s1b_help::own_name(&self.ctx, target)))
    }

    fn word_call_store(&mut self, pos: i64, text: &str) -> Option<i64> {
        let at = pos + 5;
        let tail = self.insns.get(at as usize..)?;
        let (name, stop) = match tail.first()?.raw.as_slice() {
            [0x89, 0x46, _] | [0x89, 0x86, _, _] => {
                let raw = &tail[0].raw;
                let depth = match raw.len() {
                    3 => -i64::from(raw[2] as i8),
                    _ => -i64::from(i16::from_le_bytes([raw[2], raw[3]])),
                };
                let (name, kind) = self.ctx.frame_locals.get(&depth)?;
                if depth <= 0 || !matches!(kind.as_str(), "integer" | "word") {
                    return None;
                }
                (name.clone(), at + 1)
            }
            [0xc4, 0x7e, d] => {
                let off = i64::from(*d as i8);
                let slot = self.ctx.slots.iter().find(|s| s.offset == off && s.is_var && s.size == 4)?;
                match (tail.get(1)?.raw.as_slice(), slot.typename.as_str()) {
                    ([0x26, 0x89, 5], "Integer" | "Word") | ([0x26, 0x88, 5], "Byte") => {}
                    _ => return None,
                }
                (s1b_help::far_param_name(&self.ctx, off)?, at + 2)
            }
            _ => return None,
        };
        let line = format!("  {name} := {text};");
        if line.len() > crate::s1b::STATEMENT_CAP || (at..stop).any(|p| {
            let i = &self.insns[p as usize];
            i.reloc || self.jumpers.contains_key(&i.addr)
        }) {
            return None;
        }
        let length = self.insns[stop as usize - 1].end() - self.insns[pos as usize].addr;
        self.take(pos, length)?;
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    // Keep repeated evaluations in a short-circuit OR. Each JE must
    // land immediately after the final JNE (wordselector_probe.py).
    fn word_call_tests(&self, at: usize, first: &str) -> Option<(String, usize)> {
        let mut tests = Vec::new();
        let mut body = None;
        let mut text = first.to_owned();
        let mut p = at;
        loop {
            let [0x3d, l, h] = self.insns.get(p)?.raw.as_slice() else { return None };
            let value = u16::from_le_bytes([*l, *h]);
            let jump = self.insns.get(p + 1)?;
            p += 2;
            if matches!(jump.raw.as_slice(), [0x74, _]) {
                if body.is_none() && jump.raw == [0x74, 3]
                    && self.insns.get(p).is_some_and(|i| i.raw.first() == Some(&0xe9))
                {
                    return Some((format!("{text} = {value}"), p + 1 - at));
                }
                let next = self.local_word_call_text(p as i64);
                if body.is_none() && next.is_none() {
                    return Some((format!("{text} <> {value}"), p - at));
                }
                if body.is_some() && body != jump.branch_target {
                    return None;
                }
                body = Some(jump.branch_target?);
                tests.push(format!("({text} = {value})"));
                text = next?;
                p += 5;
                continue;
            }
            if let Some(target) = body {
                if jump.end() != target || !matches!(jump.raw.as_slice(), [0x75, _]) {
                    return None;
                }
                tests.push(format!("({text} = {value})"));
                return Some((tests.join(" or "), p - at));
            }
            let op = match jump.raw.as_slice() {
                [0x75, _] => "=",
                [0x76, _] => ">",
                [0x77, _] => "<=",
                _ => return None,
            };
            return Some((format!("{text} {op} {value}"), p - at));
        }
    }

    // Signed high and unsigned low comparisons. The two failure edges
    // must agree, including the near jumps used for larger bodies.
    fn word_call_wide(&self, at: usize, text: &str) -> Option<(String, usize)> {
        let tail = self.insns.get(at..)?;
        let raw = |n: usize| tail.get(n).map(|ins| ins.raw.as_slice());
        if let [0xc4, 0x7e, d] = raw(1)? {
            let depth = i64::from(*d as i8);
            if raw(2)? == [0x26, 0x3b, 0x55, 2] && raw(3)? == [0x7c, 13]
                && raw(4)? == [0x7e, 3] && raw(5)?[0] == 0xe9 && raw(6)? == [0x26, 0x3b, 5]
                && raw(7)? == [0x76, 3] && raw(8)?[0] == 0xe9
                && tail[5].branch_target == tail[8].branch_target
                && self.ctx.slots.iter().any(|s| s.offset == depth && s.is_var && s.size == 4 && s.typename == "LongInt")
            {
                let name = s1b_help::far_param_name(&self.ctx, depth)?;
                return Some((format!("{text} <= {name}"), 9));
            }
            return None;
        }
        let signed_global = |start: usize| -> Option<String> {
            if raw(start)? != [0x8b, 0xc8] || raw(start + 1)? != [0x8b, 0xda] || raw(start + 3)? != [0x99] {
                return None;
            }
            let [0xa1, l, h] = raw(start + 2)? else { return None };
            let off = i64::from(u16::from_le_bytes([*l, *h]));
            let (name, kind) = s1b_help::word_ref_entry(&self.ctx, "mem", off)?;
            (kind == "integer").then_some(name)
        };
        let side = signed_global(1)?;
        if raw(5)? == [0x3b, 0xd3] && raw(6)? == [0x7c, 6] && raw(7)?[0] == 0x7f
            && raw(8)? == [0x3b, 0xc1] && raw(9)?[0] == 0x73 && tail[7].branch_target == tail[9].branch_target
        {
            return Some((format!("{side} < {text}"), 10));
        }
        if raw(5)? != [0x03, 0xc1] || raw(6)? != [0x13, 0xd3] || raw(11)? != [0x3b, 0xd3] {
            return None;
        }
        let cond = format!("{} >= {side} + {text}", signed_global(7)?);
        if raw(12)? == [0x7f, 6] && raw(13)?[0] == 0x7c && raw(14)? == [0x3b, 0xc1]
            && raw(15)?[0] == 0x72 && tail[13].branch_target == tail[15].branch_target
        {
            return Some((cond, 16));
        }
        if raw(12)? == [0x7f, 12] && raw(13)? == [0x7d, 3] && raw(14)?[0] == 0xe9
            && raw(15)? == [0x3b, 0xc1] && raw(16)? == [0x73, 3] && raw(17)?[0] == 0xe9
            && tail[14].branch_target == tail[17].branch_target
        {
            return Some((cond, 18));
        }
        None
    }

    // TPC keeps a short jump after Exit to skip the failure calls and
    // their Exit. The join can be an enclosing else jump already claimed
    // by its header, or a separate goto. Neither belongs to this if.
    fn exiting_word_arms(&self, otherwise: i64) -> Option<()> {
        let start = usize::try_from(*self.by_addr.get(&otherwise)?).ok()?;
        let [success, skip] = self.insns.get(start.checked_sub(2)?..start)? else {
            return None;
        };
        let join = skip.branch_target?;
        if skip.reloc || !matches!(skip.raw.as_slice(), [0xeb, _])
            || self.jumpers.contains_key(&skip.addr) || join <= otherwise
        {
            return None;
        }
        let end = usize::try_from(*self.by_addr.get(&join)?).ok()?;
        let (failure, calls) = self.insns.get(start..end)?.split_last()?;
        for exit in [success, failure] {
            if exit.reloc || !matches!(exit.raw.as_slice(), [0xeb, _] | [0xe9, _, _])
                || exit.branch_target != Some(self.ctx.body_end) || s1a::shortenable_jump(exit)
            {
                return None;
            }
        }
        if !calls.iter().any(|i| matches!(i.id, X86_INS_CALL | X86_INS_LCALL))
            || calls.iter().any(|i| i.branch_target.is_some() && i.id != X86_INS_CALL)
        {
            return None;
        }
        Some(())
    }

    fn commit_word_guard(&mut self, pos: i64, last: usize, cond: &str) -> Option<i64> {
        let jump = self.insns.get(last)?;
        let target = jump.branch_target?;
        let length = jump.end() - self.insns[pos as usize].addr;
        let got = ("reg".into(), 0, 1, false, 0, jump.mnemonic.clone(), target, length);
        if self.exiting_word_arms(target).is_some() {
            if let Some(stop) = self.commit_cond_else(pos, &got, cond) {
                return Some(stop);
            }
        }
        self.commit_cond_scoped(Some(got), pos, Some(cond), true, true)
    }

    fn word_call_if(&mut self, pos: i64, text: &str) -> Option<i64> {
        let at = pos + 5;
        let tail = self.insns.get(at as usize..)?;
        let raw = |n: usize| tail.get(n).map(|ins| ins.raw.as_slice());
        let (cond, n) = match raw(0)? {
            [0x3d, _, _] => self.word_call_tests(at as usize, text)?,
            [0x50] if raw(6)? == [0x5a] && raw(7)? == [0x3b, 0xc2]
                && raw(8)? == [0x74, 3] && matches!(raw(9)?, [0xe9, _, _]) => {
                (format!("{} = {text}", self.local_word_call_text(at + 1)?), 10)
            }
            [0x31, 0xd2] if raw(1)? == [0x8b, 0xc8] && raw(2)? == [0x8b, 0xda]
                && raw(4)? == [0x99] && raw(5)? == [0x3b, 0xd3]
                && matches!(raw(6)?, [0x75, _]) && raw(7)? == [0x3b, 0xc1]
                && matches!(raw(8)?, [0x75, _]) && tail[6].branch_target == tail[8].branch_target => {
                let [0x8b, 0x46, disp] = raw(3)? else { return None };
                let (name, slot) = s1b_help::value_param(&self.ctx, i64::from(*disp as i8))?;
                let left = match slot.typename.as_str() {
                    "Integer" => name,
                    "Word" => format!("Integer({name})"),
                    _ => return None,
                };
                (format!("{left} = {text}"), 9)
            }
            [0x31, 0xd2] => self.word_call_wide(at as usize, text)?,
            _ => return self.word_call_store(pos, text),
        };
        if tail[..n].iter().any(|i| i.reloc) {
            return None;
        }
        self.commit_word_guard(pos, at as usize + n - 1, &cond)
    }

    // A single long case arm compares AL, while the equivalent if
    // compares memory directly. A Char selector needs a character label.
    fn frame_byte_case(&mut self, pos: i64) -> Option<RowVerdict> {
        let at = pos as usize;
        let [load, cmp, hit, miss] = self.insns.get(at..at + 4)? else {
            return None;
        };
        let depth = match load.raw.as_slice() {
            &[0x8a, 0x46, d] => -i64::from(d as i8),
            &[0x8a, 0x86, lo, hi] => {
                let depth = -i64::from(i16::from_le_bytes([lo, hi]));
                if depth <= 128 {
                    return None;
                }
                depth
            }
            _ => return None,
        };
        let (name, kind) = self.ctx.frame_locals.get(&depth)?;
        let &[0x3c, value] = cmp.raw.as_slice() else {
            return None;
        };
        let end = miss.branch_target?;
        if depth <= 0 || !matches!(kind.as_str(), "byte" | "char") || hit.raw.as_slice() != [0x74, 3]
            || hit.branch_target != Some(miss.end())
            || !matches!(miss.raw.as_slice(), [0xe9, _, _])
            || end <= miss.end() + 127 || end > self.ctx.body_end
            || (end != self.ctx.body_end && !self.by_addr.contains_key(&end))
            || (pos..pos + 4).any(|k| self.insns[k as usize].reloc || self.consumed.contains(&k))
            || [cmp, hit, miss].iter().any(|i| self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        let stop = self.by_addr.get(&end).map_or(self.insns.len(), |&n| n as usize);
        for i in self.insns.get(at + 4..stop)? {
            if self.jumpers.get(&i.addr).is_some_and(|sources| {
                sources.iter().any(|&src| src < load.addr || src >= end)
            }) {
                return None;
            }
        }
        let header = format!("  case {name} of");
        if header.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        let label = if kind == "char" {
            s1a::char_literal(i64::from(value))
        } else {
            value.to_string()
        };
        let arm = (cmp.addr, miss.end(), end, None, label);
        self.found.cases.insert(load.addr, (cmp.addr, end, header, vec![arm], None));
        self.consumed.extend(pos..pos + 4);
        Some(RowVerdict::Commit(pos + 4))
    }

    // ARRAY: A[i][1] reduces the
    // folded displacement of the string-array address by one.
    fn array_first_char(&self, pos: usize) -> Option<String> {
        let seq = self.insns.get(pos..pos + 6)?;
        if seq.iter().any(|i| i.reloc) {
            return None;
        }
        let &[0x8a, 0x46, disp @ 128..=255] = seq[0].raw.as_slice() else { return None };
        let &[0xba, lo, hi] = seq[2].raw.as_slice() else { return None };
        let stride = i64::from(u16::from_le_bytes([lo, hi]));
        let &[0x8a, 0x83, lo, hi] = seq[5].raw.as_slice() else { return None };
        let folded = 1 - i64::from(i16::from_le_bytes([lo, hi]));
        let depth = 256 - i64::from(disp);
        if seq[1].raw.as_slice() != [0x30, 0xe4] || seq[3].raw.as_slice() != [0xf7, 0xe2]
            || seq[4].raw.as_slice() != [0x8b, 0xf8] || !(3..=256).contains(&stride)
            || folded <= 1 || self.ctx.frame_locals.get(&depth)?.1 != "byte"
        {
            return None;
        }
        let element = s1b_help::frame_array_element(&self.ctx, folded, stride, "local", depth)?;
        Some(format!("{element}[1]"))
    }

    // GUARD: the nonzero flag
    // bypasses the call; the value byte is read only after it.
    fn word_call_guard(&mut self, pos: i64) -> Option<i64> {
        let header = self.insns.get(pos as usize..pos as usize + 13)?;
        let jump = &header[12];
        if header[1].raw.first() != Some(&0x75) || header[1].branch_target != Some(jump.end())
            || header[7].raw != [0x8b, 0xd0] || header[9].raw != [0x30, 0xe4]
            || header[10].raw != [0x3b, 0xc2] || header[11].raw != [0x74, 3]
            || jump.raw.first() != Some(&0xe9) || header.iter().any(|i| i.reloc)
        {
            return None;
        }
        let flag = match header[0].raw.as_slice() {
            [0x80, 0x7e, d, 0] => -i64::from(*d as i8),
            [0x80, 0xbe, l, h, 0] => -i64::from(i16::from_le_bytes([*l, *h])),
            _ => return None,
        };
        let value = match header[8].raw.as_slice() {
            [0x8a, 0x46, d] => -i64::from(*d as i8),
            [0x8a, 0x86, l, h] => -i64::from(i16::from_le_bytes([*l, *h])),
            _ => return None,
        };
        let (flag, fk) = self.ctx.frame_locals.get(&flag)?;
        let (value, vk) = self.ctx.frame_locals.get(&value)?;
        if fk != "byte" || vk != "byte" {
            return None;
        }
        let text = self.local_word_call_text(pos + 2)?;
        let cond = format!("({flag} <> 0) or ({value} = {text})");
        self.commit_word_guard(pos, pos as usize + 12, &cond)
    }

    /// Word function with a constant Word argument followed by INC AX.
    /// The call owns only the selector; case_chain validates the arm exits.
    fn incremented_case_call(&self, pos: i64) -> Option<(String, i64, Option<(i64, i64)>)> {
        let code = self.insns.get(pos as usize..)?;
        let [0xb8, lo, hi] = code.first()?.raw.as_slice() else { return None };
        if code.get(1)?.raw != [0x50] {
            return None;
        }
        let inc = match code.get(2)?.raw.as_slice() {
            [0x0e] if matches!(code.get(3)?.raw.as_slice(), [0xe8, _, _]) => 4,
            [0x9a, _, _, _, _] if code[2].reloc => 3,
            _ => return None,
        };
        if code.get(inc)?.raw != [0x40] || code[inc].reloc
            || code.get(inc + 1)?.raw.first() != Some(&0x3d)
            || code[1..=inc + 1].iter().any(|i| self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        let (target, args, length) = crate::m1::call_with_args(
            &self.insns, &self.probe_ctx, pos, Some(self.ctx.paragraph), false, 0,
        )?;
        if args.as_slice() != [("word", 1, pos)] || code[0].addr + length != code[inc].addr {
            return None;
        }
        let (name, slots, result, crossed) = if target >= 1 << 16 {
            let key = (target >> 16, target & 0xffff);
            self.ctx.entries.get(&key.0)?.get(&key.1)?;
            (self.ctx.cross_names.get(&key)?.clone(), self.ctx.cross_slots.get(&key)?,
             self.ctx.cross_results.get(&key)?, Some(key))
        } else {
            let name = self.ctx.entries.get(&self.ctx.paragraph)?.get(&target)?;
            (name.clone(), self.ctx.params.get(&target)?, self.ctx.results.get(&target)?, None)
        };
        let [slot] = slots.as_slice() else { return None };
        if result != "Word" || slot.size != 2 || slot.typename != "Word"
            || slot.is_var || slot.is_link || slot.is_result
        {
            return None;
        }
        let arg = u16::from_le_bytes([*lo, *hi]);
        Some((format!("{name}({arg}) + 1"), pos + inc as i64 + 1, crossed))
    }

    /// Twin of `attempt_case`: `case SEL of` dispatch.
    pub fn attempt_case(&mut self, pos: i64) -> RowVerdict {
        if pos >= self.insns.len() as i64 {
            return RowVerdict::Next;
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        if self.insns[pos as usize].raw.first() == Some(&0x80) {
            if let Some(stop) = self.word_call_guard(pos) {
                return RowVerdict::Commit(stop);
            }
        }
        let mut sel_text = None;
        let mut sel_kind = None;
        let mut require_multiple_arms = false;
        let mut local_byte_selector = false;
        let mut chain_pos = None;
        if crate::span::at(&self.insns, pos).raw.first() == Some(&0x8a) {
            if let Some(result) = self.frame_byte_case(pos) {
                return result;
            }
        }
        let ins = crate::span::at(&self.insns, pos);
        let mut selector_cross = None;
        let mut incremented = false;
        let indexed = self.insns.get(pos as usize + 6)
            .filter(|i| i.raw.first() == Some(&0x3c))
            .and_then(|_| self.array_first_char(pos as usize));
        let mut retained_al = false;
        let mut selector_view = None;
        let mut selector_array = None;
        if let Some((text, name, view)) = self.shifted_triple(pos) {
            selector_view = Some((name, view));
            retained_al = true;
            require_multiple_arms = true;
            sel_text = Some(text);
            sel_kind = Some("byte".into());
            chain_pos = Some(pos + 8);
        } else if let Some(field) = self.unit_row_field(pos).filter(|field| {
            field.width == 1
                && matches!(self.insns[field.access as usize].raw.as_slice(), [0x36, 0x8a, 0x45 | 0x85, ..])
                && self.insns.get(field.access as usize + 1).is_some_and(|i| matches!(i.raw.as_slice(), [0x3c, _]))
        }) {
            // A packed row byte stays in AL across the case misses.
            // Publish the ancestor alias only after proving the whole dispatch.
            selector_array = Some(field.key);
            retained_al = true;
            require_multiple_arms = true;
            sel_text = Some(field.text);
            sel_kind = Some("byte".into());
            chain_pos = Some(field.access + 1);
        } else if let Some((text, kind, chain)) = self.retained_case_selector(pos as usize) {
            retained_al = matches!(kind.as_str(), "byte" | "char" | "shortint");
            require_multiple_arms = true;
            sel_text = Some(text);
            sel_kind = Some(kind);
            chain_pos = Some(chain);
        } else if let Some((text, chain, crossed)) = self.incremented_case_call(pos) {
            incremented = true;
            selector_cross = crossed;
            sel_text = Some(text);
            sel_kind = Some("word".into());
            chain_pos = Some(chain);
        } else if let Some(text) = &indexed {
            sel_text = Some(text.clone());
            sel_kind = Some("char".to_string());
            chain_pos = Some(pos + 6);
        } else if !ins.reloc && ins.id == X86_INS_MOV {
            let raw = &ins.raw;
            if raw.first() == Some(&0xa1) && raw.len() == 3 {
                let off = i64::from(raw[1]) | (i64::from(raw[2]) << 8);
                let var = self.ctx.variables.get(&off);
                if var.is_some_and(|var| {
                    var.1 == "word" || var.1 == "integer"
                }) {
                    let var = var.unwrap();
                    sel_text =
                        Some(format!("{}{}", self.ctx.prefix, var.0));
                    sel_kind = Some(var.1.clone());
                    chain_pos = Some(pos + 1);
                } else if let Some(var) = var.filter(|v| v.1 == "longint") {
                    // AX tests only the low half.
                    sel_text = Some(format!("Word({})", s1b_help::var_text(&self.ctx, off, var)));
                    sel_kind = Some("word".to_string());
                    chain_pos = Some(pos + 1);
                }
            } else if raw.first() == Some(&0xa0) && raw.len() == 3 {
                let off = i64::from(raw[1]) | (i64::from(raw[2]) << 8);
                let var = self.ctx.variables.get(&off);
                if var.is_some_and(|var| var.1 == "char" || self.ctx.compose && var.1 == "byte") {
                    sel_text = Some(format!(
                        "{}{}",
                        self.ctx.prefix,
                        var.unwrap().0
                    ));
                    sel_kind = Some(var.unwrap().1.clone());
                    chain_pos = Some(pos + 1);
                }
            } else if (raw.first() == Some(&0x8b)
                || raw.first() == Some(&0x8a))
                && (raw.len() == 3 || raw.len() == 4)
                && (raw[1] & 0xc7 == 0x46 || raw[1] & 0xc7 == 0x86)
                && (raw[1] >> 3) & 7 == 0
            {
                let size = if raw[1] & 0xc0 == 0x40 { 3 } else { 4 };
                if raw.len() == size {
                    let disp = if size == 3 {
                        i64::from(raw[2] as i8)
                    } else {
                        i64::from(i16::from_le_bytes([raw[2], raw[3]]))
                    };
                    // A value parameter selects like a local of the callee.
                    // Unit procedures also load a Byte/Char value parameter
                    // directly into AL. A long first test requires a second
                    // arm and a common exit in case_chain, unlike a lone if.
                    let long_byte = raw[0] == 0x8a && disp > 0
                        && self.insns.get(pos as usize + 2).is_some_and(|j| j.raw == [0x74, 3])
                        && self.insns.get(pos as usize + 1).is_some_and(|c| c.raw.first() == Some(&0x3c));
                    let unit_param = !self.ctx.compose && self.ctx.g_plus && disp > 0 && !long_byte;
                    let param = ((self.ctx.compose || long_byte || unit_param) && disp > 0)
                        .then(|| s1b_help::value_param(&self.ctx, disp))
                        .flatten()
                        .filter(|(_, slot)| self.ctx.compose || slot.size == 2)
                        .map(|(name, slot)| (name, slot.typename.to_lowercase()));
                    let entry = if disp < 0 {
                        self.ctx.frame_locals.get(&-disp).cloned()
                    } else {
                        param
                    };
                    let wanted: &[&str] = if raw.first() == Some(&0x8b) {
                        &["word", "integer"]
                    } else if self.ctx.compose || long_byte || unit_param || (disp < 0 && (size == 3 || disp < -128)) {
                        &["char", "byte"]
                    } else {
                        &["char"]
                    };
                    if entry.is_none() && disp < 0 && raw[0] == 0x8a
                        && self.insns.get(pos as usize + 1)
                            .is_some_and(|next| next.raw.first() == Some(&0x3c))
                    {
                        if let Some(text) = s1b_help::char_src_text(&self.ctx, "local", -disp, 0, None) {
                            require_multiple_arms = true;
                            sel_text = Some(text);
                            sel_kind = Some("char".to_string());
                            chain_pos = Some(pos + 1);
                        }
                    } else if let Some(entry) = entry.filter(|entry| {
                        wanted.contains(&entry.1.as_str())
                    }) {
                        // A unit's local Byte uses the same AL dispatch as
                        // Char, with numeric labels. Require a chain here;
                        // frame_byte_case handles a single long arm.
                        require_multiple_arms = unit_param || (!self.ctx.compose && entry.1 == "byte");
                        local_byte_selector = disp < 0 && entry.1 == "byte";
                        sel_text = Some(entry.0);
                        sel_kind = Some(entry.1);
                        chain_pos = Some(pos + 1);
                    }
                }
            }
        }
        let word_call = self.local_word_call_text(pos);
        if let Some(text) = &word_call {
            sel_text = Some(text.clone());
            sel_kind = Some("word".into());
            chain_pos = Some(pos + 5);
        }
        let mut got = None;
        if let Some(chain_pos) = chain_pos {
            got = std::panic::catch_unwind(|| {
                s1a::case_chain(&self.insns, chain_pos)
            })
            .ok()
            .flatten();
        }
        if let Some(text) = word_call {
            if got.as_ref().is_none_or(|g| g.0.len() == 1 && g.2.is_none()) {
                // A short jump over the else branch lands on the case
                // exit. A goto there would name a label hidden by the arm.
                if self.found.cases.values().any(|case| case.3.iter().any(|arm| {
                    arm.1 == first_addr && arm.3 == Some(arm.2)
                })) {
                    if let Some(result) = self.word_call_else(pos) {
                        return result;
                    }
                }
                return self.word_call_if(pos, &text).map_or(RowVerdict::Next, RowVerdict::Commit);
            }
        }
        if incremented && got.as_ref().is_none_or(|g| g.0.len() < 2) {
            return RowVerdict::Next;
        }
        if got.is_none() && selector_array.is_none() {
            let total = self.insns.len() as i64;
            let mut probe_pos = pos + 1;
            while probe_pos < total.min(pos + 65) {
                let prev = &self.insns[probe_pos as usize - 1];
                if prev.id != X86_INS_LCALL
                    || s1b_help::real_helper(&self.ctx, prev)
                        != Some("real_trunc".to_string())
                {
                    probe_pos += 1;
                    continue;
                }
                let cand = std::panic::catch_unwind(|| {
                    s1a::case_chain(&self.insns, probe_pos)
                })
                .ok()
                .flatten();
                if cand.is_none() {
                    probe_pos += 1;
                    continue;
                }
                let text = s1b_help::realtruncx_text(
                    &mut self.ctx,
                    &self.insns,
                    pos,
                    probe_pos - 1,
                    &self.helper_names,
                );
                if text.is_none() {
                    probe_pos += 1;
                    continue;
                }
                sel_text = text;
                sel_kind = Some("integer".to_string());
                chain_pos = Some(probe_pos);
                got = cand;
                break;
            }
        }
        let (Some(got), Some(sel_text), Some(sel_kind), Some(chain_pos)) =
            (got, sel_text, sel_kind, chain_pos)
        else {
            return RowVerdict::Next;
        };
        let (arms_raw, end, else_addr, _) = got;
        if end > self.ctx.body_end || (require_multiple_arms && arms_raw.len() < 2) {
            return RowVerdict::Next;
        }
        // PAIR: each empty arm has its own exit jump.
        if indexed.is_some() && !arms_raw.windows(2).any(|pair| {
            pair.iter().all(|arm| arm.3 == arm.4 && arm.5 == Some(arm.4))
        }) {
            return RowVerdict::Next;
        }
        let mut arms = Vec::new();
        for (value, form, test_addr, body_addr, body_end, exit_addr) in
            arms_raw.iter()
        {
            // TPC compares a Byte selector with `cmp al`, as a Char.
            if *form != matches!(sel_kind.as_str(), "char" | "byte" | "shortint") {
                return RowVerdict::Next;
            }
            let label = if sel_kind == "char" {
                s1a::char_literal(*value)
            } else if sel_kind == "shortint" {
                (*value as i8).to_string()
            } else if sel_kind == "integer" && *value >= 0x8000 {
                (*value - 0x10000).to_string()
            } else if sel_kind == "word" && *value < 0 {
                return RowVerdict::Next;
            } else {
                value.to_string()
            };
            arms.push((*test_addr, *body_addr, *body_end, *exit_addr, label));
        }
        let mut labels: Vec<&str> =
            arms.iter().map(|arm| arm.4.as_str()).collect();
        labels.sort();
        labels.dedup();
        if labels.len() != arms.len() {
            return RowVerdict::Next;
        }
        let start = first_addr;
        let end_pos = self
            .by_addr
            .get(&end)
            .copied()
            .unwrap_or(self.insns.len() as i64);
        // An enclosing arm can branch straight to the local byte load.
        // It reloads AL, but entry at a comparison would bypass the load.
        let first_checked = pos + i64::from(selector_view.is_some() || selector_array.is_some()
            || (local_byte_selector && arms.len() > 1));
        for m in first_checked..end_pos {
            let addr = self.insns[m as usize].addr;
            if let Some(origins) = self.jumpers.get(&addr) {
                for origin in origins.iter() {
                    if (*origin < start || *origin >= end)
                        && self
                            .by_addr
                            .get(origin)
                            .is_none_or(|opos| !self.consumed.contains(opos))
                    {
                        return RowVerdict::Next;
                    }
                }
            }
        }
        let mut claim = std::collections::HashSet::new();
        for n in pos..chain_pos {
            claim.insert(n);
        }
        for (test_addr, body_addr, _, exit_addr, _) in arms.iter() {
            let tpos = self.by_addr.get(test_addr).copied();
            if tpos.is_none() {
                return RowVerdict::Next;
            }
            let tpos = tpos.unwrap();
            let body = self.by_addr.get(body_addr).copied().unwrap_or(self.insns.len() as i64);
            claim.extend(tpos..body);
            if let Some(exit_addr) = exit_addr {
                let epos = self.by_addr.get(exit_addr).copied();
                if epos.is_none() {
                    return RowVerdict::Next;
                }
                claim.insert(epos.unwrap());
            }
        }
        if retained_al && !self.valid_al_dispatch(pos, &arms, &claim) {
            return RowVerdict::Next;
        }
        if claim.iter().any(|k| self.consumed.contains(k)) {
            return RowVerdict::Next;
        }
        let header = format!("  case {sel_text} of");
        if header.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        for n in claim.iter() {
            self.consumed.insert(*n);
        }
        let chain_addr = self.insns[chain_pos as usize].addr;
        if let Some(key) = selector_cross {
            self.found.crossed.insert(key);
        }
        if let Some((name, view)) = selector_view {
            self.ctx.index_views.insert(name, view);
        }
        self.found.array_refs.extend(selector_array);
        self.found.cases.insert(
            start,
            (chain_addr, end, header, arms, else_addr),
        );
        RowVerdict::Commit(chain_pos)
    }

    /// Twin of `attempt_char_arg_call`: coerced-char call.
    pub fn attempt_char_arg_call(&mut self, pos: i64) -> RowVerdict {
        if (self.ctx.params.is_empty() && self.ctx.cross_slots.is_empty())
            || pos >= self.insns.len() as i64
        {
            return RowVerdict::Next;
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let defin = std::panic::catch_unwind(|| {
            crate::m1::str_expr_def(&self.insns, &self.probe_ctx, pos)
        })
        .ok()
        .flatten();
        let Some(crate::m1::DefHit::Char(temp, operand, deflen)) = defin
        else {
            return RowVerdict::Next;
        };
        let call_pos = self.take(pos, deflen);
        let Some(call_pos) = call_pos else {
            return RowVerdict::Next;
        };
        let hit = std::panic::catch_unwind(|| {
            crate::m1::call_with_args(
                &self.insns,
                &self.probe_ctx,
                call_pos,
                Some(self.ctx.paragraph),
                false,
                4,
            )
        })
        .ok()
        .flatten();
        let Some((target, args, byte_length)) = hit else {
            return RowVerdict::Next;
        };
        let slots;
        let callee;
        if target >= 1 << 16 {
            let key = (target >> 16, target & 0xffff);
            slots = self.ctx.cross_slots.get(&key);
            callee = self.ctx.cross_names.get(&key).cloned();
            if slots.is_none() || callee.is_none() {
                return RowVerdict::Next;
            }
        } else {
            slots = self.ctx.params.get(&target);
            if slots.is_none() {
                return RowVerdict::Next;
            }
            callee = Some(s1b_help::own_name(&self.ctx, target));
        }
        let callee = callee.unwrap();
        let declarable: Vec<_> = slots
            .unwrap()
            .iter()
            .filter(|s| !s.is_link && !s.is_result)
            .collect();
        if declarable.is_empty() {
            return RowVerdict::Next;
        }
        let head = declarable[0];
        if head.size != 4 || head.is_var || head.typename != "string" {
            return RowVerdict::Next;
        }
        let (space, ident, adjust) = operand;
        let arg0 = if space == "indexed" {
            s1b_help::char_src_text(&self.ctx, space, ident, 0, Some(adjust))
        } else {
            s1b_help::char_src_text(&self.ctx, space, ident, 0, None)
        };
        if arg0.is_none() {
            return RowVerdict::Next;
        }
        let stop = self.take(call_pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        let mut items = vec![arg0.unwrap()];
        let mut ok = true;
        let mut kind_only = true;
        let ckey = if target >= 1 << 16 {
            (target >> 16, target & 0xffff)
        } else {
            (self.ctx.paragraph, target)
        };
        let mut provisional = Vec::new();
        for (slot, (akind, apushes, astart)) in
            declarable.iter().skip(1).zip(args.iter())
        {
            if (slot.size == 2 && (*akind, *apushes) != ("word", 1))
                || ((slot.size == 4 || slot.size == 6)
                    && (*akind, *apushes) != ("far", 2)
                    && (*akind, *apushes) != ("frame", 2)
                    && (*akind, *apushes) != ("table", 2)
                    && (*akind, *apushes) != ("long", 2))
            {
                ok = false;
                kind_only = false;
                break;
            }
            let before = provisional.len();
            let text = s1b_help::param_arg_text(
                &self.insns,
                *astart,
                slot,
                &self.ctx.variables,
                &self.ctx.record_text,
                &self.ctx.prefix,
                &mut self.found.order,
                Some(&self.ctx.frame_locals),
                &self.ctx.slots,
                Some(&self.ctx.table_layouts),
                Some(&self.ctx.frame_caps),
                Some(&self.ctx.string_caps),
                Some(&mut self.ctx.vrelax),
                Some(&mut provisional),
                None,
            );
            if text.is_none() {
                ok = false;
                if provisional.len() == before {
                    kind_only = false;
                    break;
                }
                Self::record_slot_vote(
                    &mut provisional,
                    &self.ctx.variables,
                    ckey,
                    slot,
                );
                continue;
            }
            items.push(text.unwrap());
        }
        if !ok {
            if kind_only {
                self.ctx.vsink.extend(provisional);
            }
            return RowVerdict::Next;
        }
        if items.len() != declarable.len() {
            return RowVerdict::Next;
        }
        if target >= 1 << 16 {
            if !self
                .ctx
                .entries
                .get(&(target >> 16))
                .is_some_and(|group| group.contains_key(&(target & 0xffff)))
            {
                return RowVerdict::Next;
            }
        } else {
            let seen = self
                .ctx
                .entries
                .get(&self.ctx.paragraph)
                .is_some_and(|observed| observed.contains_key(&target));
            if !seen && target >= self.ctx.body_start - 3 {
                return RowVerdict::Next;
            }
        }
        if !self.temp_scratch_free(temp, Some(stop))
            && !self.temp_dead_slot(temp, pos, stop)
        {
            return RowVerdict::Next;
        }
        if !self.ctx.allow_temps {
            return RowVerdict::Next;
        }
        let lines = s1a::fold_call(
            &format!("  {callee}("),
            &items,
            ");",
            ",",
            100,
            crate::s1b::STATEMENT_CAP as i64,
        );
        if lines.iter().any(|line| line.len() > crate::s1b::STATEMENT_CAP) {
            return RowVerdict::Next;
        }
        if target >= 1 << 16 {
            self.found.crossed.insert((target >> 16, target & 0xffff));
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let head_ws = &mut self.ctx.frame_ws[0];
        *head_ws = (*head_ws).max(1);
        self.ctx.chain_temps.push((temp, 1));
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.found.flats.insert(first_addr, (end, lines));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_str_num`: `Str(v, s)`.
    pub fn attempt_str_num(&mut self, pos: i64) -> RowVerdict {
        let got = std::panic::catch_unwind(|| {
            crate::m1::str_num_call_for_dialect(&self.insns, &self.probe_ctx, pos, self.ctx.g_plus)
        })
        .ok()
        .flatten();
        let Some((value, dest, maxlen, byte_length, width)) = got else {
            return RowVerdict::Next;
        };
        let stop = self.take_rtl(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        if self.ctx.g_plus && self.insns[pos as usize + 1..stop as usize].iter()
            .any(|ins| self.label_addrs.contains(&ins.addr))
        {
            return RowVerdict::Next;
        }
        if matches!(value, crate::m1::NumValue::AdjustedByte(..) | crate::m1::NumValue::OuterByte(..)) {
            let code = &self.insns[pos as usize..stop as usize];
            if !self.helper_named(stop - 1, "str_of_long")
                || self.straight_group(pos, code.len()) != Some(stop)
                || code.windows(2).any(|p| p[0].end() != p[1].addr)
            {
                return RowVerdict::Next;
            }
        }
        let mut value_text = None;
        match &value {
            crate::m1::NumValue::AdjustedByte(disp, delta) => {
                let name = if *disp > 0 {
                    s1b_help::value_param(&self.ctx, *disp)
                        .filter(|(_, s)| s.size == 2 && s.typename.eq_ignore_ascii_case("byte"))
                        .map(|(name, _)| name)
                } else {
                    self.ctx.frame_locals.get(&-*disp)
                        .filter(|(_, kind)| kind == "byte")
                        .map(|(name, _)| name.clone())
                };
                let op = if *delta == 1 { '+' } else { '-' };
                value_text = name.map(|name| format!("{name} {op} 1"));
            }
            crate::m1::NumValue::OuterByte(disp, saved) => {
                if !self.has_link() {
                    return RowVerdict::Next;
                }
                let Some((outer, _)) = self.outer_local(*disp).filter(|(_, kind)| kind == "byte") else {
                    return RowVerdict::Next;
                };
                // TPC saves the right operand in DX before loading the left.
                value_text = match saved {
                    None => Some(outer),
                    Some(rhs) if *rhs < 0 => {
                        if dest.0 != "lea" || self.ctx.frame_caps.get(&dest.1) != Some(&maxlen)
                            || self.frame_string(dest.1).is_none_or(|(kind, _)| kind != "local")
                        {
                            return RowVerdict::Next;
                        }
                        self.outer_local(*rhs).filter(|(_, kind)| kind == "byte")
                            .map(|(name, _)| format!("{outer} + {name}"))
                    }
                    Some(depth) => self.ctx.frame_locals.get(depth)
                        .filter(|(_, kind)| kind == "byte")
                        .map(|(name, _)| format!("{outer} + {name} - 1")),
                };
            }
            crate::m1::NumValue::Long(hi, lo) => {
                let var = self.ctx.variables.get(lo);
                if var.is_some_and(|var| var.1 == "longint") && *hi == lo + 2
                {
                    value_text = Some(format!(
                        "{}{}",
                        self.ctx.prefix,
                        var.unwrap().0
                    ));
                }
            }
            crate::m1::NumValue::Indexed(signed, base, slot) => {
                let layout = self.ctx.table_layouts.get(base);
                let var = self.ctx.variables.get(base);
                let entry = self.ctx.frame_locals.get(slot);
                if *signed
                    && layout.is_some_and(|layout| {
                        layout.1 == 2 && layout.2 == "word"
                    })
                    && var.is_some_and(|var| var.1 == "table")
                    && entry.is_some_and(|entry| {
                        entry.1 == "byte"
                            || entry.1 == "word"
                            || entry.1 == "integer"
                    })
                {
                    let var = var.unwrap();
                    let name = if self.ctx.local_tables.contains(base) {
                        var.0.clone()
                    } else {
                        format!("{}{}", self.ctx.prefix, var.0)
                    };
                    value_text = Some(format!(
                        "Integer({name}[{}])",
                        entry.unwrap().0
                    ));
                }
            }
            crate::m1::NumValue::Recfield(signed, inner, factor, disp, width) => {
                let part = s1b_help::IfieldPart {
                    counter:
                        s1b_help::IfieldCounter::from_scaled(inner),
                    factor: *factor,
                    disp: *disp,
                    width: *width,
                };
                let text = s1b_help::indexed_field_text(&self.ctx, &part);
                let kind =
                    s1b_help::ifield_kind(&self.ctx, *factor, *disp, *width);
                match (text, kind) {
                    (Some(text), Some(kind)) => {
                        if *signed && kind == "word" {
                            value_text = Some(format!("Integer({text})"));
                        } else if *signed || kind == "word" {
                            value_text = Some(text);
                        }
                    }
                    _ => {}
                }
            }
            crate::m1::NumValue::Mem(signed, space, ident, size) => {
                if *signed && *size == 1 {
                    if *space == "global" {
                        let var = self.ctx.variables.get(ident);
                        match var {
                            Some(var) if var.1 == "shortint" => {
                                value_text = Some(format!(
                                    "{}{}",
                                    self.ctx.prefix, var.0
                                ));
                            }
                            Some(var) if var.1 == "byte" => {
                                value_text = Some(format!(
                                    "ShortInt({}{})",
                                    self.ctx.prefix, var.0
                                ));
                            }
                            _ => {}
                        }
                    } else if *space == "local" {
                        let entry = self.ctx.frame_locals.get(ident);
                        match entry {
                            Some(entry) if entry.1 == "shortint" => {
                                value_text = Some(entry.0.clone());
                            }
                            Some(entry) if entry.1 == "byte" => {
                                value_text = Some(format!(
                                    "ShortInt({})",
                                    entry.0
                                ));
                            }
                            _ => {}
                        }
                    }
                } else {
                    let want = if *signed {
                        "integer"
                    } else if *size == 1 {
                        "byte"
                    } else {
                        "word"
                    };
                    if *space == "global" {
                        let var = self.ctx.variables.get(ident);
                        if var.is_some_and(|var| var.1 == want) {
                            value_text = Some(format!(
                                "{}{}",
                                self.ctx.prefix,
                                var.unwrap().0
                            ));
                        }
                    } else if *space == "param" {
                        let got_param =
                            s1b_help::value_param(&self.ctx, *ident);
                        if let Some((name, slot)) = got_param {
                            if slot.typename.eq_ignore_ascii_case(want) {
                                value_text = Some(name);
                            } else if self.ctx.g_plus && want == "byte" {
                                value_text = Self::ordinal_byte_param(name, &slot);
                            } else if self.ctx.g_plus && *signed && *size == 2
                                && slot.size == 2 && slot.typename.eq_ignore_ascii_case("word")
                            {
                                value_text = Some(format!("Integer({name})"));
                            }
                        }
                    } else {
                        let entry = self.ctx.frame_locals.get(ident);
                        if entry.is_some_and(|entry| entry.1 == want) {
                            value_text = Some(entry.unwrap().0.clone());
                        }
                    }
                }
            }
        }
        let Some(value_text) = value_text else {
            return RowVerdict::Next;
        };
        let (dest_kind, dest_val) = dest;
        let dest_text = if dest_kind == "ptr" {
            if maxlen != 255 || !self.ctx.slots.iter().any(|slot| {
                slot.offset == dest_val && slot.is_var && !slot.is_result && !slot.is_link
                    && slot.size == 4 && slot.typename.eq_ignore_ascii_case("string")
                    && slot.capacity.unwrap_or(255) == maxlen
            }) {
                return RowVerdict::Next;
            }
            let Some(name) = s1b_help::far_param_name(&self.ctx, dest_val) else {
                return RowVerdict::Next;
            };
            name
        } else if dest_kind == "mov" {
            if self.ctx.string_caps.get(&dest_val).copied().unwrap_or(0xff)
                != maxlen
            {
                return RowVerdict::Skip;
            }
            let var = self.ctx.variables.get(&dest_val);
            if var.is_none_or(|var| var.1 != "string") {
                return RowVerdict::Abort;
            }
            format!("{}{}", self.ctx.prefix, var.unwrap().0)
        } else {
            if self.ctx.frame_caps.get(&dest_val).copied().unwrap_or(0xff)
                != maxlen
            {
                return RowVerdict::Skip;
            }
            let resolved = self.frame_string(dest_val);
            if resolved.is_none() {
                return RowVerdict::Abort;
            }
            resolved.unwrap().1
        };
        let width = if width == 0 { String::new() } else { format!(":{width}") };
        let statement = format!("  Str({value_text}{width}, {dest_text});");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Abort;
        }
        self.commit_flat(pos, stop, statement);
        RowVerdict::Commit(stop)
    }

    /// TPC widens a global Integer with CWD, but a short string's
    /// length byte with two zero extensions. Both store DX:AX low first.
    fn widened_global_pair(&self, pos: i64) -> Option<(i64, String, i64)> {
        let rows = self.insns.get(pos as usize..)?;
        let &[op @ (0xa0 | 0xa1), lo, hi] = rows.first()?.raw.as_slice() else {
            return None;
        };
        let src = i64::from(u16::from_le_bytes([lo, hi]));
        let entry = self.ctx.variables.get(&src)?;
        let (rhs, store) = match (op, entry.1.as_str()) {
            (0xa1, "integer") if rows.get(1)?.raw == [0x99] => {
                (s1b_help::var_text(&self.ctx, src, entry), 2)
            }
            (0xa0, "string") if rows.get(1)?.raw == [0x30, 0xe4]
                && rows.get(2)?.raw == [0x31, 0xd2] => {
                (format!("Length({})", s1b_help::var_text(&self.ctx, src, entry)), 3)
            }
            _ => return None,
        };
        let span = rows.get(..store + 2)?;
        let &[0xa3, lo, hi] = span[store].raw.as_slice() else { return None };
        let off = u16::from_le_bytes([lo, hi]);
        let [lo, hi] = off.checked_add(2)?.to_le_bytes();
        if off > 0xfffc || span[store + 1].raw != [0x89, 0x16, lo, hi]
            || span.iter().any(|i| i.reloc)
            || span[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        Some((i64::from(off), rhs, span.iter().map(|i| i.raw.len() as i64).sum()))
    }

    /// Widen after summing.
    fn tripled_word_sum(&self, pos: i64) -> Option<(i64, String, i64)> {
        let p = pos as usize;
        let v = self.insns.get(p..p + 12)?;
        if v[1].raw != [0x8b, 0xf0]
            || v[2].raw != [0xd1, 0xe0]
            || v[3].raw != [0x01, 0xf0]
            || v[4].raw != [0x8b, 0xd0]
            || v[8].raw != [0x03, 0xc2]
            || v[9].raw != [0x31, 0xd2]
            || v.iter().any(|i| i.reloc)
        {
            return None;
        }
        let &[0xa3, lo, hi] = v[10].raw.as_slice() else {
            return None;
        };
        let off = u16::from_le_bytes([lo, hi]);
        let [lo, hi] = off.checked_add(2)?.to_le_bytes();
        if off > 0xfffc || v[11].raw != [0x89, 0x16, lo, hi] {
            return None;
        }
        let mut names = Vec::new();
        for (k, opcode) in [(5usize, 0x8b), (6, 0x03), (7, 0x03), (0, 0x8b)] {
            let disp = match v[k].raw.as_slice() {
                &[op, 0x46, d] if op == opcode => i64::from(d as i8),
                &[op, 0x86, l, h] if op == opcode => i64::from(i16::from_le_bytes([l, h])),
                _ => return None,
            };
            let (name, kind) = self.ctx.frame_locals.get(&-disp)?;
            if disp >= 0 || kind != "word" {
                return None;
            }
            names.push(name.as_str());
        }
        let length = v.iter().map(|i| i.raw.len() as i64).sum();
        Some((i64::from(off), names.join(" + ") + " * 3", length))
    }

    /// Twin of `attempt_word_const`: word constant stores.
    pub fn attempt_word_const(&mut self, pos: i64) -> RowVerdict {
        let first = crate::span::at(&self.insns, pos);
        let hit = s1a::word_const_assign(first);
        if hit.is_none() {
            let seed = std::panic::catch_unwind(|| {
                s1a::random_seed_store(&self.insns, pos, &self.helper_names)
            })
            .ok()
            .flatten();
            let (off, base_text, seed_len) = if let Some((off, kind, limit, add, len)) = seed {
                let Some(text) = self.random_limit_text(kind, limit, add, 0) else {
                    return RowVerdict::Next;
                };
                (off, text, len)
            } else if let Some(sum) = self.tripled_word_sum(pos) {
                sum
            } else if let Some(pair) = self.widened_global_pair(pos) {
                pair
            } else {
                let frame_hit = std::panic::catch_unwind(|| {
                    s1a::frame_word_const(first)
                })
                .ok()
                .flatten();
                let Some((depth, mut value, _)) = frame_hit else {
                    return RowVerdict::Next;
                };
                let entry = self.ctx.frame_locals.get(&depth);
                if entry.is_none_or(|entry| {
                    entry.1 != "word" && entry.1 != "integer"
                }) {
                    return RowVerdict::Skip;
                }
                if value == 0 {
                    return RowVerdict::Next;
                }
                let entry = entry.unwrap();
                if entry.1 == "integer" && value >= 0x8000 {
                    value -= 0x10000;
                }
                let first_addr = first.addr;
                let end = insn_end(first);
                self.found.flats.insert(
                    first_addr,
                    (end, vec![format!("  {} := {value};", entry.0)]),
                );
                self.consumed.insert(pos);
                return RowVerdict::Commit(pos + 1);
            };
            let low = self.ctx.variables.get(&off).cloned();
            let high = self.ctx.variables.get(&(off + 2)).cloned();
            if low.as_ref().is_none_or(|low| {
                !low.0.ends_with("[0]")
                    || (low.1 != "word" && low.1 != "integer")
            }) || high.as_ref().is_none_or(|high| {
                !high.0.ends_with("[1]")
                    || high.1
                        != low.as_ref().map(|low| low.1.clone()).unwrap_or_default()
            }) || low.as_ref().map(|low| low.0[..low.0.len() - 3].to_string())
                != high.as_ref().map(|high| high.0[..high.0.len() - 3].to_string())
            {
                return RowVerdict::Next;
            }
            let low = low.unwrap();
            let mut base = s1b_help::var_text(&self.ctx, off, &low);
            base.truncate(base.len() - 3);
            let statement = format!("  LongInt({base}) := {base_text};");
            if statement.len() > crate::s1b::STATEMENT_CAP {
                return RowVerdict::Next;
            }
            let stop = self.take_rtl(pos, seed_len);
            let Some(stop) = stop else {
                return RowVerdict::Next;
            };
            let first_addr = first.addr;
            let end = insn_end(&self.insns[(stop - 1) as usize]);
            self.found.flats.insert(
                first_addr,
                (end, vec![statement]),
            );
            for n in pos..stop {
                self.consumed.insert(n);
            }
            return RowVerdict::Commit(stop);
        }
        let (offset, value) = hit.unwrap();
        let pair = s1a::long_const_assign(&self.insns, pos);
        let low = self.ctx.variables.get(&offset).cloned();
        let high = self.ctx.variables.get(&(offset + 2)).cloned();
        if pair.is_some()
            && low.as_ref().is_some_and(|low| {
                low.0.ends_with("[0]")
                    && (low.1 == "word" || low.1 == "integer")
            })
            && high.as_ref().is_some_and(|high| {
                high.0.ends_with("[1]")
                    && high.1
                        == low.as_ref().map(|low| low.1.clone()).unwrap_or_default()
            })
            && low.as_ref().map(|low| low.0[..low.0.len() - 3].to_string())
                == high.as_ref().map(|high| {
                    high.0[..high.0.len() - 3].to_string()
                })
        {
            let low = low.unwrap();
            let mut base = s1b_help::var_text(&self.ctx, offset, &low);
            base.truncate(base.len() - 3);
            let stop = pos + 2;
            let first_addr = first.addr;
            let end = insn_end(&self.insns[pos as usize + 1]);
            self.found.flats.insert(
                first_addr,
                (
                    end,
                    vec![format!(
                        "  LongInt({base}) := {};",
                        pair.unwrap().1
                    )],
                ),
            );
            for n in pos..stop {
                self.consumed.insert(n);
            }
            return RowVerdict::Commit(stop);
        }
        let record = s1b_help::record_field_at(&self.ctx, offset);
        if let Some((target, kind, _)) = record {
            if kind != "word" && kind != "integer" {
                return RowVerdict::Skip;
            }
            if value == 0 {
                return RowVerdict::Next;
            }
            let first_addr = first.addr;
            let end = insn_end(first);
            self.found.flats.insert(
                first_addr,
                (end, vec![format!("  {target} := {value};")]),
            );
            self.consumed.insert(pos);
            return RowVerdict::Commit(pos + 1);
        }
        let variable = self.ctx.variables.get(&offset).cloned();
        if pair.is_some()
            && variable.as_ref().is_some_and(|entry| entry.1 == "longint")
            && pair.as_ref().is_some_and(|pair| pair.0 == offset)
        {
            let variable = variable.unwrap();
            let name = s1b_help::var_text(&self.ctx, offset, &variable);
            let statement = format!("  {name} := {};", pair.unwrap().1);
            let stop = pos + 2;
            let first_addr = first.addr;
            let end = insn_end(&self.insns[pos as usize + 1]);
            self.found.flats.insert(first_addr, (end, vec![statement]));
            for n in pos..stop {
                self.consumed.insert(n);
            }
            return RowVerdict::Commit(stop);
        }
        if variable.as_ref().is_some_and(|entry| entry.1 == "longint") {
            if value == 0 {
                return RowVerdict::Next;
            }
            let variable = variable.unwrap();
            let first_addr = first.addr;
            let end = insn_end(first);
            self.found.flats.insert(
                first_addr,
                (
                    end,
                    vec![format!(
                        "  Word({}) := {value};",
                        s1b_help::var_text(&self.ctx, offset, &variable)
                    )],
                ),
            );
            self.consumed.insert(pos);
            return RowVerdict::Commit(pos + 1);
        }
        if value == 0 {
            return RowVerdict::Next;
        }
        let variable = variable.as_ref();
        if variable.is_none_or(|entry| {
            entry.1 != "word" && entry.1 != "integer"
        }) {
            return RowVerdict::Abort;
        }
        let variable = variable.unwrap();
        let mut value = value;
        if variable.1 == "integer" && value >= 0x8000 {
            value -= 0x10000;
        }
        let first_addr = first.addr;
        let end = insn_end(first);
        self.found.flats.insert(
            first_addr,
            (
                end,
                vec![format!(
                    "  {} := {value};",
                    s1b_help::var_text(&self.ctx, offset, variable)
                )],
            ),
        );
        self.consumed.insert(pos);
        RowVerdict::Commit(pos + 1)
    }

    // A preceding counted loop can reach the Length load via both
    // its short break and its final JE over the near back jump. The
    // emitter labels the load, so both paths still evaluate the bound.
    fn preceding_loop_exit(&self, pos: i64, origin: i64) -> bool {
        if pos < 4 || self.frame_disp(pos, 0x8a, 0).is_none() {
            return false;
        }
        let p = pos as usize;
        let [leave, _, done, back] = &self.insns[p - 4..p] else {
            return false;
        };
        let head = self.insns[p].addr;
        let Some(top) = back.branch_target.and_then(|addr| self.by_addr.get(&addr)) else {
            return false;
        };
        let Some((_, depth, _, _, 1 | 2, _, target, _)) =
            s1a::local_cmp_cond(&self.insns, pos - 3)
        else {
            return false;
        };
        (origin == leave.addr || origin == done.addr)
            && *top < pos - 4
            && !leave.reloc && leave.raw.first() == Some(&0xeb)
            && leave.branch_target == Some(head)
            && self.frame_disp(*top, 0xff, 0) == Some(depth)
            && done.raw == [0x74, 3] && target == head
            && !back.reloc && back.raw.first() == Some(&0xe9)
    }

    /// TPC saves the signed search key in BX:CX, then zero-extends the
    /// indexed Word in DX:AX. Both unequal halves skip the copy and Break.
    fn record_search_loop(&mut self, pos: i64) -> Option<i64> {
        let start = usize::try_from(pos).ok()?;
        let r = self.insns.get(start..start + 24)?;
        let &[0xc7, 0x86, lo, hi, 1, 0] = r[0].raw.as_slice() else { return None };
        let depth = -i64::from(i16::from_le_bytes([lo, hi]));
        let &[0x83, 0xbe, a, b, bound @ 1..=127] = r[22].raw.as_slice() else { return None };
        if depth <= 128 || (a, b) != (lo, hi)
            || r[1].raw != [0xeb, 4] || r[2].raw != [0xff, 0x86, lo, hi]
            || r[4].raw != [0x99] || r[5].raw != [0x8b, 0xc8] || r[6].raw != [0x8b, 0xda]
            || r[8].raw != [0xf7, 0xa6, lo, hi] || r[9].raw != [0x8b, 0xf8]
            || r[11].raw != [0x31, 0xd2] || r[12].raw != [0x3b, 0xd3]
            || r[14].raw != [0x3b, 0xc1] || (7usize..10).any(|i| r[i].raw != r[i + 9].raw)
            || r[21].raw != [0xeb, 7] || r[21].branch_target != Some(r[23].end())
            || r[1].branch_target != Some(r[3].addr)
            || [(13usize, 22usize), (15, 22), (23, 2)].iter().any(|&(j, to)| {
                !matches!(r[j].raw.as_slice(), [0x75, _]) || r[j].branch_target != Some(r[to].addr)
            })
        {
            return None;
        }
        let end = r[23].end();
        if r.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || r[1..].iter().any(|i| self.jumpers.get(&i.addr).is_some_and(|sources| {
                sources.iter().any(|&src| src < r[0].addr || src >= end)
            }))
            || self.cond_crossed(r[0].addr, end)
        {
            return None;
        }
        let key = self.frame_disp(pos + 3, 0x8b, 0)?;
        let dest = self.frame_disp(pos + 20, 0x88, 0)?;
        let (index, index_kind) = self.ctx.frame_locals.get(&depth)?;
        let (rhs, rhs_kind) = self.ctx.frame_locals.get(&key)?;
        let (out, out_kind) = self.ctx.frame_locals.get(&dest)?;
        if index_kind != "word" || rhs_kind != "integer" || out_kind != "byte"
            || (key <= 128) != (r[3].raw.len() == 3)
            || (dest <= 128) != (r[20].raw.len() == 3)
        {
            return None;
        }
        let &[0xb8, sl, sh] = r[7].raw.as_slice() else { return None };
        let &[0x8b, 0x85, wl, wh] = r[10].raw.as_slice() else { return None };
        let &[0x8a, 0x85, bl, bh] = r[19].raw.as_slice() else { return None };
        let stride = i64::from(u16::from_le_bytes([sl, sh]));
        let word = i64::from(u16::from_le_bytes([wl, wh]));
        let byte = i64::from(u16::from_le_bytes([bl, bh]));
        // Resolve both folded displacements within one declared array.
        let (&base, _) = self.ctx.record_layouts.iter().find(|&(&base, layout)| {
            layout.lo == 1 && layout.count == i64::from(bound) && layout.stride == stride
                && layout.fields.iter().any(|(off, kind, _)| kind == "word" && base + off - stride == word)
                && layout.fields.iter().any(|(off, kind, _)| kind == "byte" && base + off - stride == byte)
        })?;
        let table = s1b_help::record_name(&self.ctx, base)?;
        let lines = vec![
            format!("  for {index} := 1 to {bound} do"),
            format!("    if {table}[{index}].F{:04X} = {rhs} then begin", word + stride - base),
            format!("      {out} := {table}[{index}].F{:04X};", byte + stride - base),
            "      Break;".to_string(),
            "    end;".to_string(),
        ];
        if lines.iter().any(|line| line.len() > crate::s1b::STATEMENT_CAP) {
            return None;
        }
        let stop = self.take(pos, end - r[0].addr)?;
        self.consumed.extend(pos..stop);
        self.found.flats.insert(r[0].addr, (end, lines));
        Some(stop)
    }

    // A previous Length loop may own the very same frame slot as
    // a global-string loop. Its bound is a pointed-to string field.
    fn shared_length_field(&self, pos: i64) -> Option<String> {
        let row = self.insns.get(pos as usize..pos as usize + 7)?;
        let [0x26, 0x8a, 0x45, field @ 1..=127] = row[4].raw.as_slice() else {
            return None;
        };
        if row[5].raw != [0x30, 0xe4] || row.iter().any(|i| i.reloc) {
            return None;
        }
        let (("local", id, 0, 4, base), 4) = crate::m1::ptr_table_arm(&self.insns, pos)? else {
            return None;
        };
        if self.frame_disp(pos, 0x8b, 7)? != id
            || !matches!(self.ctx.frame_locals.get(&id)?.1.as_str(), "integer" | "word")
        {
            return None;
        }
        let depth = self.frame_disp(pos + 6, 0x89, 0)?;
        let n = self.insns.len() as i64;
        if !(pos + 7..n - 2).any(|k| {
            matches!(self.insns[k as usize].raw.as_slice(), [0xa0, _, _])
                && self.insns[k as usize + 1].raw == [0x30, 0xe4]
                && self.frame_disp(k + 2, 0x89, 0) == Some(depth)
        }) {
            return None;
        }
        s1b_help::ptr_table_text(&self.ctx, "local", id, 0, 4, base, i64::from(*field), None)
    }

    // A successful search skips the inner counter test. Exhaustion
    // falls through to the same second jump, past the outer test.
    fn nested_search_for(&mut self, pos: i64) -> Option<i64> {
        let p = pos as usize;
        let [init, skip, step] = self.insns.get(p..p + 3)? else { return None };
        let &[0xc7, 0x86, lo, hi, 1, 0] = init.raw.as_slice() else { return None };
        let depth = -i64::from(i16::from_le_bytes([lo, hi]));
        let (counter, kind) = self.ctx.frame_locals.get(&depth)?;
        if depth <= 128 || kind != "word" || skip.raw != [0xeb, 4]
            || step.raw != [0xff, 0x86, lo, hi] || skip.branch_target != Some(step.end())
        {
            return None;
        }
        let &[back] = self.jumpers.get(&step.addr)?.as_slice() else { return None };
        let tail = *self.by_addr.get(&back)? as usize;
        if tail <= p + 5 { return None; }
        let [hit, cmp, again, leave, outer, done, next] = self.insns.get(tail - 2..tail + 5)?
            else { return None };
        let &[0x83, 0xbe, a, b, limit @ 1..=127] = cmp.raw.as_slice() else { return None };
        let &[0x81, 0xbe, x, y, _, _] = outer.raw.as_slice() else { return None };
        let outer_step = *self.by_addr.get(&next.branch_target?)?;
        let exit = leave.branch_target?;
        if (a, b) != (lo, hi) || hit.raw != [0xeb, 7] || hit.branch_target != Some(leave.addr)
            || !matches!(again.raw.as_slice(), [0x75, _]) || again.branch_target != Some(step.addr)
            || leave.raw != [0xeb, 11] || exit != next.end() || !self.by_addr.contains_key(&exit)
            || (x, y) == (lo, hi) || self.insns[outer_step as usize].raw != [0xff, 0x86, x, y]
            || done.raw != [0x74, 3] || done.branch_target != Some(exit)
            || !matches!(next.raw.as_slice(), [0xe9, _, _]) || next.branch_target? >= init.addr
            || self.jumpers.get(&leave.addr)?.as_slice() != [hit.addr]
            || !self.jumpers.get(&cmp.addr)?.iter().any(|&src| step.end() <= src && src < hit.addr)
        {
            return None;
        }
        let header = format!("  for {counter} := 1 to {limit} do");
        if header.len() > crate::s1b::STATEMENT_CAP
            || self.take(pos, step.end() - init.addr)? != pos + 3
            || self.take(tail as i64 - 2, leave.end() - hit.addr)? != tail as i64 + 2
            || [init, skip, step, hit, cmp, again, leave, outer, done, next].iter()
                .any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || self.insns[p + 1..=tail].iter().any(|i| self.jumpers.get(&i.addr)
                .is_some_and(|from| from.iter().any(|&src| src < init.addr || src >= leave.addr)))
            || self.insns[p + 3..tail - 2].iter().any(|i| matches!(i.raw.as_slice(),
                [0x89 | 0xc7 | 0xff, mode, x, y, ..] if mode & 0xc7 == 0x86 && (*x, *y) == (lo, hi)))
        {
            return None;
        }
        self.found.fors.insert(init.addr, (step.end(), cmp.addr, leave.addr, header,
            Some(depth), false, None));
        self.found.flats.insert(hit.addr, (cmp.addr, vec!["  Break;".into()]));
        if self.found.fors.values().any(|r| r.0 <= init.addr && r.1 == outer.addr && r.2 == exit) {
            self.found.flats.insert(leave.addr, (outer.addr, vec!["  Break;".into()]));
        } else {
            self.found.gotos.insert(leave.addr, (exit, format!("  goto L{exit:04X};"), outer.addr));
            self.folded_targets.insert(exit);
        }
        self.consumed.extend(pos..pos + 3);
        self.consumed.extend(tail as i64 - 2..=tail as i64 + 1);
        Some(pos + 3)
    }

    // Both the upper-bound load and the counter test can carry a label.
    pub(crate) fn frame_bound_loop_label(&self, target: i64) -> bool {
        self.found.fors.iter().any(|(head, row)| {
            (*head == target || row.1 == target) && row.4.is_some() && row.6.is_some()
                && self.by_addr.get(head).is_some_and(|&p| self.frame_disp(p, 0x8b, 0).is_some()
                    || self.saved_word_input(p).is_some())
        })
    }

    /// Twin of `attempt_for_local`: frame-local for loop.
    pub fn attempt_for_local(&mut self, pos: i64) -> RowVerdict {
        if self.ctx.allow_for && self.ctx.g_plus {
            if let Some(body) = self.outer_start_for(pos) {
                return RowVerdict::Commit(body);
            }
        }
        self.frame_for_with_bounds(pos, None)
    }

    fn frame_for_with_bounds(&mut self, pos: i64, bounds: Option<saved_byte_for::Bounds>) -> RowVerdict {
        if !self.ctx.allow_for {
            return RowVerdict::Next;
        }
        let n = self.insns.len() as i64;
        let mut cur = pos;
        let load = crate::span::at(&self.insns, cur);
        if load.raw.first() == Some(&0xc7) {
            if load.raw.get(1) == Some(&0x46) {
                return self.shallow_word_for(pos).map_or(RowVerdict::Next, RowVerdict::Commit);
            }
            return self.record_search_loop(pos).or_else(|| self.nested_search_for(pos))
                .map_or(RowVerdict::Next, RowVerdict::Commit);
        }
        let limit: Option<String>;
        let mut shared_field = false;
        let mut local_start = None;
        let mut byte_kind = None;
        let bounds = bounds.or_else(|| self.unsigned_byte_bounds(pos));
        let word = self.saved_word_input(pos);
        let ordinal = self.outer_ordinal_bound(pos);
        let signed_length = self.signed_length_bound(pos);
        let row = self.signed_row_bound(pos);
        let successor = self.captured_successor_bound(pos);
        if let Some(ref w) = word {
            limit = Some(w.upper.clone());
            cur = w.save;
        } else if let Some(ref b) = bounds {
            byte_kind = Some("byte");
            limit = Some(b.upper.clone());
            cur = b.save;
        } else if let Some(ref b) = ordinal {
            byte_kind = Some("byte");
            limit = Some(b.text.clone());
            cur = b.save;
        } else if let Some((save, text)) = &signed_length {
            byte_kind = Some("byte");
            limit = Some(text.clone());
            cur = *save;
        } else if let Some((text, _, _)) = &row {
            byte_kind = Some("byte");
            limit = Some(text.clone());
            cur += 5;
        } else if let Some(text) = &successor {
            byte_kind = Some("shortint");
            limit = Some(text.clone());
            cur += 4;
        } else if self.ctx.g_plus && !load.reloc && cur + 8 <= n
            && matches!(load.raw.as_slice(), [0xa0, _, _])
            && self.frame_disp(cur + 1, 0x88, 0).is_some()
        {
            let off = i64::from(u16::from_le_bytes([load.raw[1], load.raw[2]]));
            let Some(entry) = self.ctx.variables.get(&off) else { return RowVerdict::Next };
            if !matches!(entry.1.as_str(), "byte" | "shortint") {
                return RowVerdict::Next;
            }
            byte_kind = Some(entry.1.as_str());
            limit = Some(s1b_help::var_text(&self.ctx, off, entry));
            cur += 1;
        } else if load.raw.first() == Some(&0xa0)
            && load.raw.len() == 3
            && !load.reloc
            && cur + 1 < n
            && self.insns[cur as usize + 1].raw == [0x30, 0xe4]
        {
            let off = i64::from(load.raw[1]) | (i64::from(load.raw[2]) << 8);
            let var = self.ctx.variables.get(&off);
            if var.is_none_or(|var| var.1 != "string") {
                return RowVerdict::Next;
            }
            limit = Some(format!(
                "Length({}{})",
                self.ctx.prefix,
                var.unwrap().0
            ));
            cur += 2;
        } else if self.frame_disp(cur, 0x8a, 0).is_some()
            && cur + 1 < n
            && self.insns[cur as usize + 1].raw == [0x30, 0xe4]
        {
            let resolved =
                self.frame_string(self.frame_disp(cur, 0x8a, 0).unwrap());
            if resolved.is_none() {
                return RowVerdict::Next;
            }
            limit = Some(format!("Length({})", resolved.unwrap().1));
            cur += 2;
        } else if load.raw.first() == Some(&0xa1)
            && load.raw.len() == 3
            && !load.reloc
        {
            let off = i64::from(load.raw[1]) | (i64::from(load.raw[2]) << 8);
            let var = self.ctx.variables.get(&off);
            if var.is_none_or(|var| {
                var.1 != "word" && var.1 != "integer"
            }) {
                return RowVerdict::Next;
            }
            limit = Some(format!("{}{}", self.ctx.prefix, var.unwrap().0));
            cur += 1;
        } else if let Some(field) = self.shared_length_field(pos) {
            limit = Some(format!("Length({field})"));
            shared_field = true;
            cur += 6;
        } else if cur + 9 <= n && self.insns[cur as usize + 4].raw == [0x7e, 3] {
            // TPC saves the upper bound before fetching the lower into AX.
            let bound = |at| {
                let depth = self.frame_disp(at, 0x8b, 0)?;
                let (name, kind) = self.ctx.frame_locals.get(&depth)?;
                (kind == "word").then_some((depth, name.clone()))
            };
            let (Some((hi, upper)), Some((lo, lower)), Some(temp)) =
                (bound(cur), bound(cur + 2), self.frame_disp(cur + 1, 0x89, 0))
            else { return RowVerdict::Next };
            if hi >= temp || lo >= temp || temp != self.ctx.sub_sp {
                return RowVerdict::Next;
            }
            limit = Some(upper);
            local_start = Some(lower);
            cur += 1;
        } else {
            return RowVerdict::Next;
        }
        if cur + 6 > n {
            return RowVerdict::Next;
        }
        let byte = byte_kind.is_some();
        let width_bit = i64::from(!byte);
        let ldepth = self.frame_disp(cur, 0x88 + width_bit, 0);
        let start_ins = &self.insns[cur as usize + 1];
        let compare = word.as_ref().map(|w| w.compare)
            .or_else(|| bounds.as_ref().map(|b| b.compare)).unwrap_or(cur + 2);
        if ldepth.is_none()
            || start_ins.reloc
            || (byte && bounds.is_none() && !matches!(start_ins.raw.as_slice(), [0xb0, _]))
            || (!byte && local_start.is_none() && word.is_none()
                && (start_ins.raw.first() != Some(&0xb8) || start_ins.raw.len() != 3))
            || self.frame_disp(compare, 0x3a + width_bit, 0) != ldepth
        {
            return RowVerdict::Next;
        }
        let ldepth = ldepth.unwrap();
        let jcc = &self.insns[compare as usize + 1];
        cur = compare + 2;
        if jcc.reloc || jcc.raw.len() != 2 || jcc.branch_target.is_none() {
            return RowVerdict::Next;
        }
        let (direction, signed, end) = match jcc.mnemonic.as_str() {
            "ja" => ("to", false, jcc.branch_target.unwrap()),
            "jg" => ("to", true, jcc.branch_target.unwrap()),
            "jb" => ("downto", false, jcc.branch_target.unwrap()),
            "jl" => ("downto", true, jcc.branch_target.unwrap()),
            "jbe" | "jle" | "jae" | "jge" => {
                if cur >= n {
                    return RowVerdict::Next;
                }
                let far = &self.insns[cur as usize];
                if far.reloc
                    || (far.id != X86_INS_JMP || has_pfx(&far.raw, &[0xF2]))
                    || far.raw.first() != Some(&0xe9)
                    || jcc.branch_target != Some(insn_end(far))
                    || far.branch_target.is_none()
                {
                    return RowVerdict::Next;
                }
                let (direction, signed) = match jcc.mnemonic.as_str() {
                    "jbe" => ("to", false),
                    "jle" => ("to", true),
                    "jae" => ("downto", false),
                    _ => ("downto", true),
                };
                let end = far.branch_target.unwrap();
                cur += 1;
                (direction, signed, end)
            }
            _ => return RowVerdict::Next,
        };
        if cur + 3 > n {
            return RowVerdict::Next;
        }
        let op = if direction == "to" { 0 } else { 1 };
        let idepth = self.frame_disp(cur, 0x88 + width_bit, 0);
        let skip = &self.insns[cur as usize + 1];
        let step = &self.insns[cur as usize + 2];
        if idepth.is_none()
            || idepth == Some(ldepth)
            || self.frame_disp(cur + 2, 0xfe + width_bit, op) != idepth
            || skip.reloc
            || skip.raw.first() != Some(&0xeb)
            || skip.raw.len() != 2
            || skip.branch_target != Some(insn_end(step))
        {
            return RowVerdict::Next;
        }
        let idepth = idepth.unwrap();
        let loop_top = step.addr;
        let body_start = insn_end(step);
        let head_stop = cur + 3;
        // A final loop can branch directly to the omitted epilogue.
        let end_pos = if end == self.ctx.body_end && insn_end(self.insns.last().unwrap()) == end {
            Some(n)
        } else {
            self.by_addr.get(&end).copied()
        };
        if end_pos.is_none_or(|end_pos| end_pos < head_stop + 3) {
            return RowVerdict::Next;
        }
        let end_pos = end_pos.unwrap();
        let last = &self.insns[end_pos as usize - 1];
        let tail_pos = if (last.id == X86_INS_JMP && !has_pfx(&last.raw, &[0xF2]))
            && last.raw.first() == Some(&0xe9)
            && !last.reloc
            && last.branch_target == Some(loop_top)
            && end_pos >= head_stop + 4
        {
            let back = &self.insns[end_pos as usize - 2];
            if (back.id != X86_INS_JE || has_pfx(&back.raw, &[0xF2]))
                || back.raw.len() != 2
                || back.branch_target != Some(insn_end(last))
            {
                return RowVerdict::Next;
            }
            end_pos - 4
        } else if (last.id == X86_INS_JNE && !has_pfx(&last.raw, &[0xF2]))
            && last.raw.len() == 2
            && last.branch_target == Some(loop_top)
        {
            end_pos - 3
        } else {
            return RowVerdict::Next;
        };
        if tail_pos < head_stop {
            return RowVerdict::Next;
        }
        if self.frame_disp(tail_pos, 0x8a + width_bit, 0) != Some(idepth)
            || self.frame_disp(tail_pos + 1, 0x3a + width_bit, 0) != Some(ldepth)
        {
            return RowVerdict::Next;
        }
        let tail_start = self.insns[tail_pos as usize].addr;
        if let Some(w) = &word {
            if !self.saved_word_edges(w, pos..head_stop, tail_pos..end_pos, idepth, ldepth) {
                return RowVerdict::Next;
            }
        }
        let near_byte = byte && matches!(jcc.raw.as_slice(), [0x7e | 0x76, 3]);
        if byte && (near_byte || bounds.is_some() || signed_length.is_some() || successor.is_some()) && !self.saved_byte_edges(
            pos, head_stop, tail_pos, end_pos, compare, idepth, ldepth, bounds.is_some(),
        ) {
            return RowVerdict::Next;
        }
        if byte && (idepth >= ldepth || ldepth > self.ctx.sub_sp || head_stop == tail_pos
            || (!near_byte && (!matches!(jcc.raw.as_slice(), [0x77 | 0x7f | 0x72 | 0x7c, _])
                || !matches!(last.raw.as_slice(), [0x75, _])))
            || !(self.ctx.frame_locals.get(&ldepth).is_some_and(|(_, kind)| kind == "byte" || kind == "shortint")
                || signed_length.is_some() && self.expired_string_bound(ldepth))
            || self.jumpers.get(&loop_top).is_none_or(|sources| sources.as_slice() != [last.addr])
            || self.jumpers.get(&body_start).is_none_or(|sources| sources.as_slice() != [skip.addr])
            || (pos..head_stop).chain(tail_pos..end_pos).any(|k| {
                let i = &self.insns[k as usize];
                i.reloc || self.ctx.unlifted_sites.contains(&i.addr)
            })
            || self.insns[head_stop as usize..tail_pos as usize].iter().any(|i| {
                crate::param_recovery::parameter_operands(i).iter().any(|&(offset, size)| {
                    offset <= -ldepth && -ldepth < offset + size.max(1)
                })
            }))
        {
            return RowVerdict::Next;
        }
        // A guarded Length(global) loop can reuse the saved bound of
        // an earlier loop. Removing its explicit slot while that loop
        // is still assembly shifts the earlier body's string workspace.
        let guarded_length = load.raw.first() == Some(&0xa0)
            && pos >= 2
            && matches!(self.insns[pos as usize - 2].raw.as_slice(), [0x74 | 0x75, 3])
            && self.insns[pos as usize - 1].raw.first() == Some(&0xe9)
            && self.insns[pos as usize - 1].branch_target == Some(end);
        if guarded_length && (0..pos).any(|k| {
            self.frame_disp(k, 0x89, 0) == Some(ldepth)
                && !self.found.fors.iter().any(|(&head, row)| {
                    row.6 == Some(ldepth) && (head..row.0).contains(&self.insns[k as usize].addr)
                })
        }) {
            return RowVerdict::Next;
        }
        if local_start.is_some()
            && (end - self.insns[pos as usize + 5].end() <= 127
                || last.raw.first() != Some(&0xe9)
                || self.insns[tail_pos as usize + 2].reloc)
        {
            return RowVerdict::Next;
        }
        if (pos..head_stop).any(|k| self.consumed.contains(&k))
            || (tail_pos..end_pos).any(|k| self.consumed.contains(&k))
        {
            return RowVerdict::Next;
        }
        let mut own = std::collections::HashSet::new();
        for k in pos..head_stop {
            own.insert(self.insns[k as usize].addr);
        }
        for k in tail_pos..end_pos {
            own.insert(self.insns[k as usize].addr);
        }
        // A matching case key jumps over the near jump to the next test.
        // This edge enters the Length load, before any loop setup.
        let case_entry = pos >= 2 && jcc.raw[0] == 0x7f
            && self.frame_disp(pos, 0x8a, 0).is_some()
            && self.insns[pos as usize - 2].raw == [0x74, 3]
            && self.insns[pos as usize - 1].raw.first() == Some(&0xe9)
            && self.consumed.contains(&(pos - 2)) && self.consumed.contains(&(pos - 1))
            && self.found.cases.values().any(|case| case.3.iter().any(|arm| {
                arm.0 <= self.insns[pos as usize - 2].addr && arm.1 == load.addr && end <= arm.2
            }));
        // A guarded loop arm can finish with its own jump to the join.
        // The inverse short guard skips exactly the near jump to the next arm.
        let byte_arm = byte && pos >= 2 && end_pos < n
            && matches!(self.insns[pos as usize - 2].raw.as_slice(), [0x74 | 0x75, 3])
            && matches!(self.insns[end_pos as usize].raw.as_slice(), [0xe9, _, _] | [0xeb, _])
            && self.insns[pos as usize - 1].branch_target == Some(self.insns[end_pos as usize].end());
        for (target, origins) in self.jumpers.iter() {
            for origin in origins.iter() {
                if own.contains(target)
                    && !(word.is_some() && *target == load.addr && *origin < load.addr)
                    // A recovered statement (e.g. an IOResult guard) can
                    // branch to its own end, before any bound is saved.
                    && !(byte && *target == load.addr && *origin < load.addr
                        && (self.found.flats.iter().any(|(&start, (stop, _))| {
                            start <= *origin && *stop == load.addr
                        }) || self.found.conds.iter().any(|(&start, (stop, _, header_end))| {
                            (start..*header_end).contains(origin) && *stop == load.addr
                        })))
                    // A captured Exit guard skips its epilogue jump and
                    // lands exactly at the following bound's link load.
                    && !(successor.is_some() && *target == load.addr && pos >= 2
                        && *origin == self.insns[pos as usize - 2].addr
                        && self.found.gotos.iter().any(|(&start, (dest, _, stop))| {
                            *dest == self.ctx.body_end && *stop == load.addr && start <= *origin
                        }))
                    && !(byte && *target == load.addr && self.found.fors.iter().any(|(&head, row)| {
                        row.0 == load.addr && end <= row.1 && (head..row.0).contains(origin)
                    }))
                    && !(case_entry && *target == load.addr && *origin == self.insns[pos as usize - 2].addr)
                    && !(local_start.is_some() && *target == load.addr && *origin >= end)
                    && !(*target == load.addr && self.preceding_loop_exit(pos, *origin))
                    && !(shared_field && *target == load.addr && *origin < load.addr
                        && pos > 0 && self.insns[pos as usize - 1].branch_target == Some(end)
                        && self.insns[pos as usize - 1].raw.first() == Some(&0xe9))
                    && !(*target == load.addr && pos >= 2
                        && *origin == self.insns[pos as usize - 2].addr
                        && self.insns[pos as usize - 1].raw.first() == Some(&0xe9)
                        && (self.insns[pos as usize - 1].branch_target == Some(end) || byte_arm)
                        && (self.frame_disp(pos, 0x8a, 0).is_some() || guarded_length || byte))
                    && !own.contains(origin)
                    && !(*target == tail_start
                        && body_start <= *origin
                        && *origin < tail_start)
                {
                    return RowVerdict::Next;
                }
                if body_start < *target
                    && *target < tail_start
                    && !(body_start <= *origin && *origin < tail_start)
                {
                    return RowVerdict::Next;
                }
            }
        }
        for k in head_stop..tail_pos {
            let ins = &self.insns[k as usize];
            let target = ins.branch_target;
            if target.is_none()
                || (ins.id == X86_INS_CALL && !has_pfx(&ins.raw, &[0xF2]))
                || ins.id == X86_INS_LCALL
            {
                continue;
            }
            let target = target.unwrap();
            // A final `if flag = 0 then goto ...` can skip the code
            // immediately following a Length loop. The inverse branch
            // must still land on the checked counter reload.
            if k + 1 == tail_pos && k > head_stop && signed && direction == "to"
                && self.frame_disp(pos, 0x8a, 0).is_some()
                && ins.raw.first() == Some(&0xeb) && !ins.reloc
                && end < target && target < self.ctx.body_end && self.by_addr.contains_key(&target)
            {
                let guard = &self.insns[k as usize - 1];
                if guard.raw == [0x75, 2] && !guard.reloc && guard.branch_target == Some(tail_start)
                    && !self.label_addrs.contains(&ins.addr)
                {
                    continue;
                }
            }
            if !((body_start <= target && target <= tail_start)
                || target == end
                || (shared_field && target > end && self.by_addr.contains_key(&target)
                    && ins.raw.first() == Some(&0xe9) && !ins.reloc)
                || target == self.ctx.body_end)
            {
                return RowVerdict::Next;
            }
        }
        let counter = self.ctx.frame_locals.get(&idepth);
        if counter.is_none_or(|counter| {
            if byte { !matches!(counter.1.as_str(), "byte" | "shortint") }
            else { counter.1 != "word" && counter.1 != "integer" }
        }) {
            return RowVerdict::Next;
        }
        let counter = counter.unwrap();
        // A cast on the control variable selects signed branches without
        // changing Word comparisons that use it elsewhere in this frame.
        let cast = local_start.is_some() && counter.1 == "word";
        let byte_operand = |name: &str, kind: &str| {
            if signed == (kind == "shortint") { name.to_owned() }
            else if signed { format!("ShortInt({name})") } else { format!("Byte({name})") }
        };
        let control = if byte { byte_operand(&counter.0, &counter.1) }
            else if cast { format!("Integer({})", counter.0) } else { counter.0.clone() };
        let lower = local_start.or_else(|| bounds.as_ref().map(|b| b.lower.clone()))
            .or_else(|| word.as_ref().map(|w| w.lower.clone())).unwrap_or_else(|| {
            if byte {
                let value = start_ins.raw[1];
                return if signed { (value as i8).to_string() } else { value.to_string() };
            }
            let value = u16::from_le_bytes([start_ins.raw[1], start_ins.raw[2]]);
            if signed { (value as i16).to_string() } else { value.to_string() }
        });
        let mut limit = limit.unwrap();
        if let Some(kind) = byte_kind {
            limit = byte_operand(&limit, kind);
        }
        let header = format!("  for {control} := {lower} {direction} {limit} do");
        if header.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        if let Some((name, view)) = word.and_then(|w| w.view) {
            self.ctx.index_views.insert(name, view);
        }
        if let Some((_, name, view)) = row {
            self.ctx.index_views.insert(name, view);
        }
        if let Some(prefix) = bounds.and_then(|b| b.prefix) {
            prefix.commit(self, head_stop, tail_pos, end_pos);
        }
        for n in pos..head_stop {
            self.consumed.insert(n);
        }
        for n in tail_pos..end_pos {
            self.consumed.insert(n);
        }
        let head = if let Some(b) = ordinal {
            self.ctx.index_views.insert(b.name, b.view);
            self.commit_flat(pos, pos + 2, b.store);
            pos + 2
        } else {
            pos
        };
        let load_addr = self.insns[head as usize].addr;
        self.found.fors.insert(
            load_addr,
            (
                body_start,
                tail_start,
                end,
                header,
                Some(idepth),
                signed && !cast && !byte,
                Some(ldepth),
            ),
        );
        RowVerdict::Commit(head_stop)
    }

    // TPC skips the three-byte INC on entry. Only the short JNE from
    // the constant comparison may enter it, including inside a repeat.
    fn shallow_word_for(&mut self, pos: i64) -> Option<i64> {
        let start = usize::try_from(pos).ok()?;
        let [init, skip, step] = self.insns.get(start..start + 3)? else { return None };
        let &[0xc7, 0x46, disp, 1, 0] = init.raw.as_slice() else { return None };
        let depth = -i64::from(disp as i8);
        let (counter, kind) = self.ctx.frame_locals.get(&depth)?;
        if depth < 2 || kind != "word" || skip.raw != [0xeb, 3]
            || step.raw != [0xff, 0x46, disp] || skip.branch_target != Some(step.end())
            || self.jumpers.contains_key(&skip.addr)
        {
            return None;
        }
        let &[source] = self.jumpers.get(&step.addr)?.as_slice() else { return None };
        let back = *self.by_addr.get(&source)? as usize;
        if back <= start + 4 { return None; }
        let [cmp, jne] = self.insns.get(back - 1..=back)? else { return None };
        let &[0x81, 0x7e, d, lo, hi] = cmp.raw.as_slice() else { return None };
        let bound = u16::from_le_bytes([lo, hi]);
        if d != disp || !(128..=32767).contains(&bound)
            || !matches!(jne.raw.as_slice(), [0x75, _]) || jne.branch_target != Some(step.addr)
            || self.jumpers.contains_key(&jne.addr)
            || [init, skip, step, cmp, jne].iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || self.take(pos, step.end() - init.addr)? != pos + 3
            || self.take(back as i64 - 1, jne.end() - cmp.addr)? != back as i64 + 1
            || self.cond_crossed(init.addr, jne.end())
        {
            return None;
        }
        let body = step.end()..cmp.addr;
        for ins in &self.insns[start + 3..back] {
            if self.jumpers.get(&ins.addr).is_some_and(|sources| sources.iter().any(|&a| {
                !body.contains(&a) && !(ins.addr == body.start && a == skip.addr)
            })) {
                return None;
            }
            if ins.addr == cmp.addr { break; }
            if ins.branch_target.is_some_and(|to| !(body.start..=body.end).contains(&to)) {
                return None;
            }
            // Only reads may overlap either byte of the control variable.
            if s1a::bp_operands(ins.id, &ins.op_str).iter().any(|&(off, width)| {
                off < 2 - depth && off + width > -depth
            }) && !matches!(ins.raw.as_slice(), [0x8b, _, _] | [0xf7, 0x66, _]) {
                return None;
            }
        }
        let header = format!("  for {counter} := 1 to {bound} do");
        if header.len() > crate::s1b::STATEMENT_CAP { return None; }
        self.found.fors.insert(init.addr, (body.start, body.end, jne.end(), header,
            Some(depth), false, None));
        self.consumed.extend(pos..pos + 3);
        self.consumed.extend(back as i64 - 1..=back as i64);
        Some(pos + 3)
    }

    /// Twin of `attempt_expr_call`: expression-arg call.
    pub fn attempt_expr_call(&mut self, pos: i64) -> RowVerdict {
        use crate::span::Val;
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let mut parts: Vec<Val> = Vec::new();
        let defn = std::panic::catch_unwind(|| {
            crate::m1::str_expr_def(&self.insns, &self.probe_ctx, pos)
        })
        .ok()
        .flatten();
        let (temp, call_pos) = if let Some(defn) = defn {
            let temp = defn.temp();
            let deflen = defn.deflen();
            let cursor =
                crate::m1::adv_chain(&self.insns, pos, deflen);
            if cursor.is_none() {
                return RowVerdict::Next;
            }
            let mut cursor = cursor.unwrap();
            match &defn {
                crate::m1::DefHit::CopyFn(src, idx, cnt, _, _) => {
                    parts.push(Val::Tuple(vec![
                        Val::Str("copyfn".to_string()),
                        src.val(),
                        idx.val(),
                        cnt.val(),
                    ]));
                }
                crate::m1::DefHit::Char(_, counter, _) => {
                    parts.push(Val::Tuple(vec![
                        Val::Str("char".to_string()),
                        Val::Str(counter.0.to_string()),
                        Val::Int(counter.1),
                        Val::Int(counter.2),
                    ]));
                }
                crate::m1::DefHit::Copy(src, _, _) => {
                    let first = src.val();
                    let is_table = match &first {
                        Val::Tuple(items) => matches!(
                            items.first(),
                            Some(Val::Str(tag))
                                if tag == "table" || tag == "ptable"
                        ),
                        _ => false,
                    };
                    if is_table {
                        parts.push(first);
                    } else {
                        let mut items =
                            vec![Val::Str("src".to_string())];
                        match first {
                            Val::Tuple(inner) => items.extend(inner),
                            other => items.push(other),
                        }
                        parts.push(Val::Tuple(items));
                    }
                }
            }
            loop {
                let got = std::panic::catch_unwind(|| {
                    crate::m1::str_expr_append(
                        &self.insns,
                        &self.probe_ctx,
                        cursor,
                    )
                })
                .ok()
                .flatten();
                if let Some((part, alen)) = got {
                    let next =
                        crate::m1::adv_chain(&self.insns, cursor, alen);
                    if next.is_none() {
                        return RowVerdict::Next;
                    }
                    cursor = next.unwrap();
                    match part {
                        crate::m1::AppendPart::Src(kind, val) => {
                            parts.push(Val::Tuple(vec![
                                Val::Str("src".to_string()),
                                Val::Str(kind.to_string()),
                                Val::Int(val),
                            ]));
                        }
                        crate::m1::AppendPart::Table(part) => {
                            parts.push(Val::Tuple(vec![
                                Val::Str("table".to_string()),
                                Val::Str(part.0.to_string()),
                                Val::Int(part.1),
                                Val::Int(part.2),
                                Val::Int(part.3),
                                Val::Int(part.4),
                            ]));
                        }
                        crate::m1::AppendPart::Ptable(part) => {
                            parts.push(Val::Tuple(vec![
                                Val::Str("ptable".to_string()),
                                Val::Str(part.0.to_string()),
                                Val::Int(part.1),
                                Val::Int(part.2),
                                Val::Int(part.3),
                                Val::Int(part.4),
                                Val::Int(part.5),
                            ]));
                        }
                    }
                    continue;
                }
                if self.ret_plus.is_empty() {
                    break;
                }
                let cgot = std::panic::catch_unwind(|| {
                    s1a::str_expr_append_calldef(
                        &self.insns,
                        cursor,
                        &self.span_set,
                        &self.ret_plus,
                        &self.helper_names,
                        Some(self.ctx.paragraph),
                    )
                })
                .ok()
                .flatten();
                let Some(((_, target, args), alen)) = cgot else {
                    break;
                };
                let next =
                    crate::m1::adv_chain(&self.insns, cursor, alen);
                if next.is_none() {
                    return RowVerdict::Next;
                }
                cursor = next.unwrap();
                parts.push(Val::Tuple(vec![
                    Val::Str("callsrc".to_string()),
                    Val::Int(target),
                    Val::Tuple(
                        args.iter()
                            .map(|(kind, pushes, start)| {
                                Val::Tuple(vec![
                                    Val::Str(kind.to_string()),
                                    Val::Int(*pushes),
                                    Val::Int(*start),
                                ])
                            })
                            .collect(),
                    ),
                ]));
            }
            (temp, cursor)
        } else {
            if self.ret_plus.is_empty() {
                return RowVerdict::Next;
            }
            let cgot = std::panic::catch_unwind(|| {
                s1a::str_expr_calldef(
                    &self.insns,
                    pos,
                    &self.span_set,
                    &self.ret_plus,
                    &self.helper_names,
                    Some(self.ctx.paragraph),
                )
            })
            .ok()
            .flatten();
            let Some((temp, target, args, deflen)) = cgot else {
                return RowVerdict::Next;
            };
            parts.push(Val::Tuple(vec![
                Val::Str("callsrc".to_string()),
                Val::Int(target),
                Val::Tuple(
                    args.iter()
                        .map(|(kind, pushes, start)| {
                            Val::Tuple(vec![
                                Val::Str(kind.to_string()),
                                Val::Int(*pushes),
                                Val::Int(*start),
                            ])
                        })
                        .collect(),
                ),
            ]));
            let call_pos = crate::m1::adv_chain(&self.insns, pos, deflen);
            if call_pos.is_none() {
                return RowVerdict::Next;
            }
            (temp, call_pos.unwrap())
        };
        let hit = std::panic::catch_unwind(|| {
            crate::m1::call_with_args(
                &self.insns,
                &self.probe_ctx,
                call_pos,
                Some(self.ctx.paragraph),
                false,
                4,
            )
        })
        .ok()
        .flatten();
        let Some((target, args, call_len)) = hit else {
            return RowVerdict::Next;
        };
        let slots = self.ctx.params.get(&target);
        if slots.is_none() {
            return RowVerdict::Next;
        }
        let declarable: Vec<_> = slots
            .unwrap()
            .iter()
            .filter(|s| !s.is_link && !s.is_result)
            .cloned()
            .collect();
        if declarable.is_empty()
            || declarable[0].size != 4
            || declarable[0].typename != "string"
            || declarable.len() != args.len() + 1
        {
            return RowVerdict::Next;
        }
        let mut rendered: Vec<String> = Vec::new();
        for part in parts.iter() {
            let items = match part {
                Val::Tuple(items) => items,
                _ => return RowVerdict::Next,
            };
            let tag = match items.first() {
                Some(Val::Str(tag)) => tag.as_str(),
                _ => return RowVerdict::Next,
            };
            if tag == "char" {
                let (space, ident, adjust) = match &items[..] {
                    [_, Val::Str(space), Val::Int(ident), Val::Int(adjust)] => {
                        (space.as_str(), *ident, *adjust)
                    }
                    _ => return RowVerdict::Next,
                };
                let text = if space == "indexed" {
                    s1b_help::char_src_text(
                        &self.ctx,
                        space,
                        ident,
                        0,
                        Some(adjust),
                    )
                } else {
                    s1b_help::char_src_text(&self.ctx, space, ident, 0, None)
                };
                if text.is_none() {
                    return RowVerdict::Next;
                }
                rendered.push(text.unwrap());
            } else if tag == "copyfn" {
                let (src, idx, cnt) = match &items[..] {
                    [_, src, idx, cnt] => (src, idx, cnt),
                    _ => return RowVerdict::Next,
                };
                let src_text = self.chain_src_text(src);
                let (ikind, ival) = match idx {
                    Val::Tuple(items) => match &items[..] {
                        [Val::Str(kind), val, ..] => (kind.as_str(), val),
                        _ => return RowVerdict::Next,
                    },
                    _ => return RowVerdict::Next,
                };
                let (ckind, cval) = match cnt {
                    Val::Tuple(items) => match &items[..] {
                        [Val::Str(kind), val, ..] => (kind.as_str(), val),
                        _ => return RowVerdict::Next,
                    },
                    _ => return RowVerdict::Next,
                };
                let idx_text = self.index_text(ikind, ival, true);
                let cnt_text = self.index_text(ckind, cval, true);
                if src_text.is_none()
                    || idx_text.is_none()
                    || cnt_text.is_none()
                {
                    return RowVerdict::Next;
                }
                rendered.push(format!(
                    "Copy({}, {}, {})",
                    src_text.unwrap(),
                    idx_text.unwrap(),
                    cnt_text.unwrap()
                ));
            } else if tag == "callsrc" {
                let (callee, cargs) = match &items[..] {
                    [_, Val::Int(callee), Val::Tuple(cargs)] => {
                        (callee, cargs)
                    }
                    _ => return RowVerdict::Next,
                };
                let cslots = self.ctx.params.get(callee);
                if cslots.is_none() {
                    return RowVerdict::Next;
                }
                let cdecl: Vec<_> = cslots
                    .unwrap()
                    .iter()
                    .filter(|s| !s.is_link && !s.is_result)
                    .collect();
                if cdecl.len() as i64 != cargs.len() as i64 - 1 {
                    return RowVerdict::Next;
                }
                let mut texts = Vec::new();
                for (slot, arg) in cdecl.iter().zip(cargs.iter().skip(1)) {
                    let (kind, pushes, start) = match arg {
                        Val::Tuple(items) => match &items[..] {
                            [Val::Str(kind), Val::Int(pushes), Val::Int(start)] => {
                                (
                                    kind.as_str(),
                                    *pushes,
                                    *start,
                                )
                            }
                            _ => return RowVerdict::Next,
                        },
                        _ => return RowVerdict::Next,
                    };
                    if (slot.size == 2 && (kind, pushes) != ("word", 1))
                        || ((slot.size == 4 || slot.size == 6)
                            && (kind, pushes) != ("far", 2)
                            && (kind, pushes) != ("frame", 2)
                            && (kind, pushes) != ("table", 2)
                            && (kind, pushes) != ("long", 2))
                    {
                        return RowVerdict::Next;
                    }
                    let text = s1b_help::param_arg_text(
                        &self.insns,
                        start,
                        slot,
                        &self.ctx.variables,
                        &self.ctx.record_text,
                        &self.ctx.prefix,
                        &mut self.found.order,
                        Some(&self.ctx.frame_locals),
                        &self.ctx.slots,
                        Some(&self.ctx.table_layouts),
                        Some(&self.ctx.frame_caps),
                        Some(&self.ctx.string_caps),
                        Some(&mut self.ctx.vrelax),
                        None,
                        None,
                    );
                    if text.is_none() {
                        return RowVerdict::Next;
                    }
                    texts.push(text.unwrap());
                }
                rendered.push(s1b_help::call_text(&s1b_help::own_name(&self.ctx, *callee), &texts));
            } else if tag == "table" || tag == "ptable" {
                let text = self.chain_src_text(part);
                if text.is_none() {
                    return RowVerdict::Next;
                }
                rendered.push(text.unwrap());
            } else {
                let (kind, val) = match &items[..] {
                    [_, Val::Str(kind), Val::Int(val), ..] => {
                        (kind.as_str(), *val)
                    }
                    _ => return RowVerdict::Next,
                };
                match self.str_src_text(kind, &StrOperand::Int(val)) {
                    Some(text) => rendered.push(text),
                    None => return RowVerdict::Next,
                }
            }
        }
        let mut expr = rendered[0].clone();
        for add in rendered.iter().skip(1) {
            expr = format!("{expr} + {add}");
        }
        let mut texts = vec![expr];
        for (slot, (kind, pushes, start)) in
            declarable.iter().skip(1).zip(args.iter())
        {
            if (slot.size == 2 && (*kind, *pushes) != ("word", 1))
                || ((slot.size == 4 || slot.size == 6)
                    && (*kind, *pushes) != ("far", 2)
                    && (*kind, *pushes) != ("frame", 2)
                    && (*kind, *pushes) != ("table", 2)
                    && (*kind, *pushes) != ("long", 2))
            {
                return RowVerdict::Next;
            }
            let text = s1b_help::param_arg_text(
                &self.insns,
                *start,
                slot,
                &self.ctx.variables,
                &self.ctx.record_text,
                &self.ctx.prefix,
                &mut self.found.order,
                Some(&self.ctx.frame_locals),
                &self.ctx.slots,
                Some(&self.ctx.table_layouts),
                Some(&self.ctx.frame_caps),
                Some(&self.ctx.string_caps),
                Some(&mut self.ctx.vrelax),
                None,
                None,
            );
            if text.is_none() {
                return RowVerdict::Next;
            }
            texts.push(text.unwrap());
        }
        let statement = format!(
            "  {}({});",
            s1b_help::own_name(&self.ctx, target),
            texts.join(", ")
        );
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        let stop_pos = crate::m1::adv_chain(&self.insns, call_pos, call_len);
        if stop_pos.is_none() {
            return RowVerdict::Next;
        }
        let stop_pos = stop_pos.unwrap();
        let byte_length =
            insn_end(&self.insns[(stop_pos - 1) as usize]) - first_addr;
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        for mid in pos..stop {
            let addr = self.insns[mid as usize].addr;
            if let Some(origins) = self.jumpers.get(&addr) {
                for origin in origins.iter() {
                    let opos = self.by_addr.get(origin).copied();
                    if opos.is_none()
                        || (opos.is_some_and(|opos| opos < pos) && mid > pos)
                    {
                        return RowVerdict::Next;
                    }
                }
            }
        }
        if !self.temp_scratch_free(temp, Some(stop))
            && !self.temp_dead_slot(temp, pos, stop)
        {
            return RowVerdict::Next;
        }
        if !self.ctx.allow_temps {
            return RowVerdict::Next;
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let level = s1a::string_chain_levels(&parts);
        let head = &mut self.ctx.frame_ws[0];
        *head = (*head).max(level);
        self.ctx.chain_temps.push((temp, level));
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.found.flats.insert(first_addr, (end, vec![statement]));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_incdec`: lone `Inc`/`Dec`.
    pub fn attempt_incdec(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.local_word_stride(pos) {
            return RowVerdict::Commit(stop);
        }
        let ins = crate::span::at(&self.insns, pos);
        if ins.reloc || ((ins.id != X86_INS_INC || has_pfx(&ins.raw, &[0xF0])) && (ins.id != X86_INS_DEC || has_pfx(&ins.raw, &[0xF0]))) {
            return RowVerdict::Next;
        }
        let raw = &ins.raw;
        if raw.len() < 3 || (raw[0] != 0xfe && raw[0] != 0xff) {
            return RowVerdict::Next;
        }
        let modrm = raw[1];
        let want = if ins.id == X86_INS_INC && !has_pfx(&ins.raw, &[0xF0]) { 0 } else { 1 };
        if (modrm >> 3) & 7 != want || modrm & 7 != 6 {
            return RowVerdict::Next;
        }
        let is_inc = ins.id == X86_INS_INC && !has_pfx(&ins.raw, &[0xF0]);
        let name = match modrm >> 6 {
            0 if raw.len() == 4 => {
                let width = if raw[0] == 0xfe { 1 } else { 2 };
                let addr =
                    i64::from(raw[2]) | (i64::from(raw[3]) << 8);
                let entry = self.ctx.variables.get(&addr);
                if entry.is_none() {
                    return RowVerdict::Skip;
                }
                let entry = entry.unwrap();
                let ok = if width == 1 {
                    entry.1 == "byte"
                        || entry.1 == "shortint"
                        || entry.1 == "char"
                        || entry.1 == "boolean"
                } else {
                    entry.1 == "word" || entry.1 == "integer"
                };
                if !ok {
                    return RowVerdict::Skip;
                }
                s1b_help::var_text(&self.ctx, addr, entry)
            }
            mode @ (1 | 2) if raw.len() == mode as usize + 2 => {
                let disp = if raw.len() == 3 {
                    i64::from(raw[2] as i8)
                } else {
                    i64::from(i16::from_le_bytes([raw[2], raw[3]]))
                };
                let width = if raw[0] == 0xfe { 1 } else { 2 };
                // A value parameter is a local of the callee too.
                let param = (self.ctx.compose && disp > 0).then(|| s1b_help::value_param(&self.ctx, disp)).flatten()
                    .filter(|(_, slot)| match width {
                        1 => matches!(slot.typename.as_str(), "Byte" | "ShortInt" | "Char" | "Boolean"),
                        _ => matches!(slot.typename.as_str(), "Word" | "Integer"),
                    });
                if let Some((name, _)) = param {
                    name
                } else if disp > 0 && self.ctx.g_plus && width == 2
                    && (mode == 1 || disp > i8::MAX as i64)
                    && frame_scale::update_flags_dead(&self.insns[pos as usize + 1..], false)
                {
                    // Unit rows can resolve a scalar parameter without the
                    // expression stack. Leave flag-dependent steps in BASM.
                    let Some(name) = self.scalar_slot(disp, "word")
                        .or_else(|| self.scalar_slot(disp, "integer"))
                    else { return RowVerdict::Skip };
                    name
                } else {
                    if disp >= 0 {
                        return RowVerdict::Skip;
                    }
                    let entry = self.ctx.frame_locals.get(&-disp);
                    if entry.is_none() {
                        return RowVerdict::Skip;
                    }
                    let entry = entry.unwrap();
                    let ok = if width == 1 {
                        entry.1 == "byte"
                            || entry.1 == "shortint"
                            || entry.1 == "char"
                            || entry.1 == "boolean"
                    } else {
                        entry.1 == "word" || entry.1 == "integer"
                    };
                    if !ok {
                        return RowVerdict::Skip;
                    }
                    entry.0.clone()
                }
            }
            _ => return RowVerdict::Next,
        };
        let byte_length = ins.raw.len() as i64;
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Abort;
        };
        let verb = if is_inc { "Inc" } else { "Dec" };
        let statement = format!("  {verb}({name});");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Skip;
        }
        self.commit_flat(pos, stop, statement);
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_expr_chain`: string chain assign.
    pub fn attempt_expr_chain(&mut self, pos: i64) -> RowVerdict {
        if let Some(stop) = self.indexed_string_copy(pos) {
            return RowVerdict::Commit(stop);
        }
        if let Some(stop) = self.outer_row_delete(pos).or_else(|| self.outer_string_concat(pos)) {
            return RowVerdict::Commit(stop);
        }
        use crate::span::Val;
        fn part_val(part: s1a::ChainPart) -> Val {
            match part {
                s1a::ChainPart::CopyFn(src, idx, cnt) => Val::Tuple(vec![
                    Val::Str("copyfn".to_string()),
                    src.val(),
                    idx.val(),
                    cnt.val(),
                ]),
                s1a::ChainPart::Char(space, ident, adjust) => {
                    Val::Tuple(vec![
                        Val::Str("char".to_string()),
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                        Val::Int(adjust),
                    ])
                }
                s1a::ChainPart::Bare(src) => src.val(),
                s1a::ChainPart::Src(src) => {
                    let mut items = vec![Val::Str("src".to_string())];
                    match src.val() {
                        Val::Tuple(inner) => items.extend(inner),
                        other => items.push(other),
                    }
                    Val::Tuple(items)
                }
                s1a::ChainPart::Append(part) => part.val(),
                s1a::ChainPart::Threaded(kind, ident, adjust, temp) => {
                    Val::Tuple(vec![
                        Val::Str("threaded".to_string()),
                        Val::Str("char".to_string()),
                        Val::Str(kind.to_string()),
                        Val::Int(ident),
                        Val::Int(adjust),
                        Val::Int(temp),
                    ])
                }
                s1a::ChainPart::TCopyFn(src, idx, cnt, temp) => {
                    Val::Tuple(vec![
                        Val::Str("tcopyfn".to_string()),
                        src.val(),
                        idx.val(),
                        cnt.val(),
                        Val::Int(temp),
                    ])
                }
                s1a::ChainPart::CallSrc(target, args) => Val::Tuple(vec![
                    Val::Str("callsrc".to_string()),
                    Val::Int(target),
                    Val::Tuple(
                        args.into_iter()
                            .map(|(kind, pushes, start)| {
                                Val::Tuple(vec![
                                    Val::Str(kind.to_string()),
                                    Val::Int(pushes),
                                    Val::Int(start),
                                ])
                            })
                            .collect(),
                    ),
                ]),
            }
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let chain = std::panic::catch_unwind(|| {
            s1a::str_expr_chain_for_dialect(
                &self.insns,
                pos,
                &self.helper_names,
                Some(&self.span_set),
                Some(&self.ret_plus),
                Some(self.ctx.paragraph),
                self.ctx.g_plus,
            )
        })
        .ok()
        .flatten()
        .or_else(|| self.outer_concat(pos));
        let mut concat_views = Vec::new();
        let (temp, parts, dst_kind, dst, maxlen, byte_length) = match chain {
            Some((temp, parts, dst, maxlen, length)) => {
                let parts =
                    parts.into_iter().map(part_val).collect::<Vec<_>>();
                let (dst_kind, dst) = match dst {
                    crate::m1::TailDst::Chain(kind, value) => {
                        (kind.to_string(), Val::Int(value))
                    }
                    crate::m1::TailDst::Table(part) => (
                        "table".to_string(),
                        crate::m1::table_part_val("table", part),
                    ),
                    crate::m1::TailDst::Farray(
                        folded,
                        stride,
                        (space, ident),
                    ) => (
                        "farray".to_string(),
                        Val::Tuple(vec![
                            Val::Int(folded),
                            Val::Int(stride),
                            Val::Tuple(vec![
                                Val::Str(space.to_string()),
                                Val::Int(ident),
                            ]),
                        ]),
                    ),
                    crate::m1::TailDst::Ptable(part) => (
                        "ptable".to_string(),
                        crate::m1::ptable7_val(part),
                    ),
                };
                (temp, parts, dst_kind, dst, maxlen, length)
            }
            None => {
                let got = self.calldef_chain(pos);
                let Some((temp, parts, dst_kind, dst, maxlen, length)) = got
                else {
                    return RowVerdict::Next;
                };
                let parts = match parts {
                    Val::List(parts) => parts,
                    Val::Tuple(parts) => parts,
                    _ => return RowVerdict::Next,
                };
                (temp, parts, dst_kind, dst, maxlen, length)
            }
        };
        let stop = self.take(pos, byte_length);
        let Some(stop) = stop else {
            return RowVerdict::Next;
        };
        for mid in pos..stop {
            let addr = self.insns[mid as usize].addr;
            if let Some(origins) = self.jumpers.get(&addr) {
                for origin in origins.iter() {
                    let opos = self.by_addr.get(origin).copied();
                    if opos.is_none() {
                        return RowVerdict::Next;
                    }
                    let opos = opos.unwrap();
                    if (opos >= stop || opos < pos) && mid > pos {
                        return RowVerdict::Next;
                    }
                }
            }
        }
        let dest = if dst_kind == "outer" {
            let Val::Int(disp) = dst else { return RowVerdict::Next };
            let Some((name, cap)) = self.outer_string_slot(disp) else { return RowVerdict::Next };
            if cap != maxlen {
                return RowVerdict::Next;
            }
            name
        } else if dst_kind == "mov" {
            let dst = match dst {
                Val::Int(dst) => dst,
                _ => return RowVerdict::Next,
            };
            let record = s1b_help::record_field_at(&self.ctx, dst);
            if let Some((target, kind, capacity)) = record {
                if kind != "string" || capacity != Some(maxlen) {
                    return RowVerdict::Next;
                }
                target
            } else {
                let var = self.ctx.variables.get(&dst);
                if var.is_none_or(|var| var.1 != "string")
                    || self.ctx.string_caps.get(&dst).copied().unwrap_or(0xff)
                        != maxlen
                {
                    return RowVerdict::Next;
                }
                format!("{}{}", self.ctx.prefix, var.unwrap().0)
            }
        } else if dst_kind == "table" {
            match s1b_help::table_source_text_full(&self.ctx, &dst, Some(maxlen))
            {
                Some(text) => text,
                None => return RowVerdict::Next,
            }
        } else if dst_kind == "farray" {
            let (folded, stride, space, ident) = match dst {
                Val::Tuple(items) => match &items[..] {
                    [Val::Int(folded), Val::Int(stride), Val::Tuple(counter)] => {
                        match &counter[..] {
                            [Val::Str(space), Val::Int(ident)] => {
                                (*folded, *stride, space.clone(), *ident)
                            }
                            _ => return RowVerdict::Next,
                        }
                    }
                    _ => return RowVerdict::Next,
                },
                _ => return RowVerdict::Next,
            };
            if maxlen != stride - 1 {
                return RowVerdict::Next;
            }
            match s1b_help::frame_array_element(
                &self.ctx,
                folded,
                stride,
                &space,
                ident,
            ) {
                Some(text) => text,
                None => return RowVerdict::Next,
            }
        } else if dst_kind == "ptable" {
            match s1b_help::ptr_table_text_full(&self.ctx, &dst, Some(maxlen)) {
                Some(text) => text,
                None => return RowVerdict::Next,
            }
        } else if dst_kind == "ptr" {
            let dst = match dst {
                Val::Int(dst) => dst,
                _ => return RowVerdict::Next,
            };
            if maxlen != 0xff {
                return RowVerdict::Next;
            }
            match s1b_help::far_string_param(&self.ctx, dst, true) {
                Some(text) => text,
                None => return RowVerdict::Next,
            }
        } else {
            let dst = match dst {
                Val::Int(dst) => dst,
                _ => return RowVerdict::Next,
            };
            let resolved = self.frame_string(dst);
            if resolved.is_none() {
                return RowVerdict::Next;
            }
            if self.ctx.frame_caps.get(&dst).copied().unwrap_or(0xff)
                != maxlen
            {
                return RowVerdict::Next;
            }
            resolved.unwrap().1
        };
        let mut rendered: Vec<String> = Vec::new();
        for part in parts.iter() {
            let items = match part {
                Val::Tuple(items) => items,
                _ => return RowVerdict::Next,
            };
            let tag = match items.first() {
                Some(Val::Str(tag)) => tag.as_str(),
                _ => return RowVerdict::Next,
            };
            if tag == "threaded" {
                let (space, ident, adjust) = match &items[..] {
                    [_, _, Val::Str(space), Val::Int(ident), Val::Int(adjust), _] => {
                        (space.as_str(), *ident, *adjust)
                    }
                    _ => return RowVerdict::Next,
                };
                let text = if space == "indexed" {
                    s1b_help::char_src_text(
                        &self.ctx,
                        space,
                        ident,
                        0,
                        Some(adjust),
                    )
                } else {
                    s1b_help::char_src_text(&self.ctx, space, ident, 0, None)
                };
                if text.is_none() {
                    return RowVerdict::Next;
                }
                rendered.push(text.unwrap());
            } else if tag == "char" {
                let (space, ident, adjust) = match &items[..] {
                    [_, Val::Str(space), Val::Int(ident), Val::Int(adjust)] => {
                        (space.as_str(), *ident, *adjust)
                    }
                    _ => return RowVerdict::Next,
                };
                let text = if space == "indexed" {
                    s1b_help::char_src_text(
                        &self.ctx,
                        space,
                        ident,
                        0,
                        Some(adjust),
                    )
                } else {
                    s1b_help::char_src_text(&self.ctx, space, ident, 0, None)
                };
                if text.is_none() {
                    return RowVerdict::Next;
                }
                rendered.push(text.unwrap());
            } else if tag == "copyfn" || tag == "tcopyfn" {
                let (src, idx, cnt) = if tag == "copyfn" {
                    match &items[..] {
                        [_, src, idx, cnt] => (src, idx, cnt),
                        _ => return RowVerdict::Next,
                    }
                } else {
                    match &items[..] {
                        [_, src, idx, cnt, _] => (src, idx, cnt),
                        _ => return RowVerdict::Next,
                    }
                };
                let src_text = self.chain_src_text(src);
                let (ikind, ival) = match idx {
                    Val::Tuple(items) => match &items[..] {
                        [Val::Str(kind), val, ..] => (kind.as_str(), val),
                        _ => return RowVerdict::Next,
                    },
                    _ => return RowVerdict::Next,
                };
                let (ckind, cval) = match cnt {
                    Val::Tuple(items) => match &items[..] {
                        [Val::Str(kind), val, ..] => (kind.as_str(), val),
                        _ => return RowVerdict::Next,
                    },
                    _ => return RowVerdict::Next,
                };
                let idx_text = self.index_text(ikind, ival, true);
                let cnt_text = self.index_text(ckind, cval, true);
                if src_text.is_none()
                    || idx_text.is_none()
                    || cnt_text.is_none()
                {
                    return RowVerdict::Next;
                }
                rendered.push(format!(
                    "Copy({}, {}, {})",
                    src_text.unwrap(),
                    idx_text.unwrap(),
                    cnt_text.unwrap()
                ));
            } else if tag == "callsrc" {
                let (callee, cargs) = match &items[..] {
                    [_, Val::Int(callee), Val::Tuple(cargs)] => {
                        (callee, cargs)
                    }
                    [_, Val::Int(callee), Val::List(cargs)] => {
                        (callee, cargs)
                    }
                    _ => return RowVerdict::Next,
                };
                let cslots = self.ctx.params.get(callee);
                if cslots.is_none() {
                    return RowVerdict::Next;
                }
                let cdecl: Vec<_> = cslots
                    .unwrap()
                    .iter()
                    .filter(|s| !s.is_link && !s.is_result)
                    .collect();
                if cdecl.len() as i64 != cargs.len() as i64 - 1 {
                    return RowVerdict::Next;
                }
                let mut texts = Vec::new();
                for (slot, arg) in cdecl.iter().zip(cargs.iter().skip(1)) {
                    let (kind, pushes, start) = match arg {
                        Val::Tuple(items) => match &items[..] {
                            [Val::Str(kind), Val::Int(pushes), Val::Int(start)] => {
                                (
                                    kind.as_str(),
                                    *pushes,
                                    *start,
                                )
                            }
                            _ => return RowVerdict::Next,
                        },
                        _ => return RowVerdict::Next,
                    };
                    if (slot.size == 2 && (kind, pushes) != ("word", 1))
                        || ((slot.size == 4 || slot.size == 6)
                            && (kind, pushes) != ("far", 2)
                            && (kind, pushes) != ("frame", 2)
                            && (kind, pushes) != ("table", 2)
                            && (kind, pushes) != ("long", 2))
                    {
                        return RowVerdict::Next;
                    }
                    let text = s1b_help::param_arg_text(
                        &self.insns,
                        start,
                        slot,
                        &self.ctx.variables,
                        &self.ctx.record_text,
                        &self.ctx.prefix,
                        &mut self.found.order,
                        Some(&self.ctx.frame_locals),
                        &self.ctx.slots,
                        Some(&self.ctx.table_layouts),
                        Some(&self.ctx.frame_caps),
                        Some(&self.ctx.string_caps),
                        Some(&mut self.ctx.vrelax),
                        None,
                        None,
                    );
                    if text.is_none() {
                        return RowVerdict::Next;
                    }
                    texts.push(text.unwrap());
                }
                rendered.push(s1b_help::call_text(&s1b_help::own_name(&self.ctx, *callee), &texts));
            } else if tag == "call" {
                let (target, texts) = match &items[..] {
                    [_, Val::Int(target), Val::Tuple(texts)] => {
                        (target, texts)
                    }
                    [_, Val::Int(target), Val::List(texts)] => {
                        (target, texts)
                    }
                    _ => return RowVerdict::Next,
                };
                let mut names = Vec::new();
                for text in texts.iter() {
                    match text {
                        Val::Str(text) => names.push(text.clone()),
                        _ => return RowVerdict::Next,
                    }
                }
                rendered.push(s1b_help::call_text(&s1b_help::own_name(&self.ctx, *target), &names));
            } else if tag == "table" || tag == "ptable" {
                let text = self.chain_src_text(part);
                if text.is_none() {
                    return RowVerdict::Next;
                }
                rendered.push(text.unwrap());
            } else {
                let (kind, val) = match &items[..] {
                    [_, Val::Str(kind), Val::Int(val), ..] => {
                        (kind.as_str(), *val)
                    }
                    _ => return RowVerdict::Next,
                };
                if kind == "outer" {
                    let Some((name, _)) = self.outer_string_slot(val) else { return RowVerdict::Next };
                    rendered.push(name);
                    continue;
                }
                if kind == "outer_row" {
                    let Some((_, row)) = self.appended_outer_row(val) else { return RowVerdict::Next };
                    rendered.push(row);
                    continue;
                }
                if kind == "string_view" {
                    let Some(view) = self.concat_string_view(val) else { return RowVerdict::Next };
                    rendered.push(view.0.clone());
                    concat_views.push(view);
                    continue;
                }
                match self.str_src_text(kind, &StrOperand::Int(val)) {
                    Some(text) => rendered.push(text),
                    None => return RowVerdict::Next,
                }
            }
        }
        let mut expr = rendered[0].clone();
        for add in rendered.iter().skip(1) {
            expr = format!("{expr} + {add}");
        }
        let mut deeper = false;
        for part in parts.iter() {
            let (is_callsrc, args) = match part {
                Val::Tuple(items) => match &items[..] {
                    [Val::Str(tag), _, Val::Tuple(args)]
                        if tag == "callsrc" =>
                    {
                        (true, args)
                    }
                    [Val::Str(tag), _, Val::List(args)]
                        if tag == "callsrc" =>
                    {
                        (true, args)
                    }
                    _ => (false, &vec![] as &Vec<Val>),
                },
                _ => (false, &vec![] as &Vec<Val>),
            };
            if is_callsrc && !args.is_empty() {
                let start = match &args[0] {
                    Val::Tuple(items) => match &items[..] {
                        [_, _, Val::Int(start)] => Some(*start),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(start) = start {
                    let arm = crate::m1::lea_str_arm(&self.insns, start);
                    if arm.is_some_and(|(depth, _)| depth > temp) {
                        deeper = true;
                    }
                }
            }
        }
        let threaded_concat = parts.iter().any(|part| match part {
            Val::Tuple(items) => match &items[..] {
                [Val::Str(tag), _, _, _, _, Val::Int(otemp)]
                    if tag == "threaded" =>
                {
                    *otemp > temp
                }
                _ => false,
            },
            _ => false,
        });
        let tcopy_concat = parts.iter().any(|part| match part {
            Val::Tuple(items) => match &items[..] {
                [Val::Str(tag), _, _, _, Val::Int(otemp)]
                    if tag == "tcopyfn" =>
                {
                    *otemp > temp
                }
                _ => false,
            },
            _ => false,
        });
        if deeper && rendered.len() > 1 {
            expr = format!("Concat({})", rendered.join(", "));
        } else if threaded_concat || tcopy_concat {
            expr = format!("Concat({})", rendered.join(", "));
        }
        let statement = format!("  {dest} := {expr};");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        if !self.temp_scratch_free(temp, Some(stop))
            && !self.temp_dead_slot(temp, pos, stop)
        {
            return RowVerdict::Next;
        }
        if !self.ctx.allow_temps {
            return RowVerdict::Next;
        }
        let level = s1a::string_chain_levels(&parts);
        for part in parts.iter() {
            let otemp = match part {
                Val::Tuple(items) => match &items[..] {
                    [Val::Str(tag), _, _, _, _, Val::Int(otemp)]
                        if tag == "threaded" =>
                    {
                        Some(*otemp)
                    }
                    _ => None,
                },
                _ => None,
            };
            let Some(otemp) = otemp else {
                continue;
            };
            if otemp <= temp {
                return RowVerdict::Next;
            }
            if !self.temp_scratch_free(otemp, Some(stop))
                && !self.temp_dead_slot(otemp, pos, stop)
            {
                return RowVerdict::Next;
            }
            if otemp != self.ctx.sub_sp - 256 * (level - 2) - 2
                && otemp != self.ctx.sub_sp - 256 * (level - 2)
            {
                return RowVerdict::Next;
            }
            self.ctx.chain_temps.push((otemp, level - 1));
        }
        for part in parts.iter() {
            let otemp = match part {
                Val::Tuple(items) => match &items[..] {
                    [Val::Str(tag), _, _, _, Val::Int(otemp)]
                        if tag == "tcopyfn" =>
                    {
                        Some(*otemp)
                    }
                    _ => None,
                },
                _ => None,
            };
            let Some(otemp) = otemp else {
                continue;
            };
            if otemp <= temp {
                return RowVerdict::Next;
            }
            if !self.temp_scratch_free(otemp, Some(stop))
                && !self.temp_dead_slot(otemp, pos, stop)
            {
                return RowVerdict::Next;
            }
            if otemp != self.ctx.sub_sp - 256 * (level - 2) - 2
                && otemp != self.ctx.sub_sp - 256 * (level - 2)
            {
                return RowVerdict::Next;
            }
            self.ctx.chain_temps.push((otemp, level - 1));
        }
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let head = &mut self.ctx.frame_ws[0];
        *head = (*head).max(level);
        self.ctx.chain_temps.push((temp, level));
        self.ctx.index_views.extend(concat_views);
        let end = insn_end(&self.insns[(stop - 1) as usize]);
        self.found.flats.insert(first_addr, (end, vec![statement]));
        RowVerdict::Commit(stop)
    }

    /// Twin of `attempt_for_byte`: frame Byte for loop.
    pub fn attempt_for_byte(&mut self, pos: i64) -> RowVerdict {
        if !self.ctx.allow_for {
            return RowVerdict::Next;
        }
        // The frame loop row records the physical byte depth and casts
        // the control variable without changing other uses of the local.
        if self.ctx.g_plus && (self.unsigned_byte_bounds(pos).is_some()
            || (self.insns[pos as usize].raw.first() == Some(&0xa0)
                && self.insns.get(pos as usize + 4).is_some_and(|i| i.raw == [0x7e, 3])))
        {
            return self.attempt_for_local(pos);
        }
        let mut signed = false;
        let n = self.insns.len() as i64;
        let mut cur = pos;
        let load_addr = crate::span::at(&self.insns, cur).addr;
        let load = crate::span::at(&self.insns, cur);
        let mut limit = None;
        let mut local_start = None;
        if cur + 4 <= n
            && !load.reloc
            && load.id == X86_INS_MOV
            && load.raw.first() == Some(&0xb8)
            && load.raw.len() == 3
        {
            let Some((space, ident, factor, base)) = s1b_help::byte_for_table_bound(&self.insns[cur as usize..]) else {
                return RowVerdict::Next;
            };
            let Some(field) = s1b_help::table_source_text(&self.ctx, space, ident, 0, factor, base, None) else {
                return RowVerdict::Next;
            };
            limit = Some(format!("Length({field})"));
            cur += 4;
        } else if !load.reloc
            && load.id == X86_INS_LES
            && cur + 1 < n
            && (load.raw.len() == 3 || load.raw.len() == 4)
        {
            let modrm = load.raw[1];
            let size = if modrm & 0xc0 == 0x40 { 3 } else { 4 };
            let moval = &self.insns[cur as usize + 1];
            if (modrm >> 3) & 7 != 7
                || (modrm & 0xc7 != 0x46 && modrm & 0xc7 != 0x86)
                || load.raw.len() != size
                || moval.reloc
                || moval.raw != [0x26, 0x8a, 0x05]
            {
                return RowVerdict::Next;
            }
            let disp = if size == 3 {
                i64::from(load.raw[2] as i8)
            } else {
                i64::from(i16::from_le_bytes([load.raw[2], load.raw[3]]))
            };
            let pname = if disp > 0 {
                s1b_help::far_string_param(&self.ctx, disp, false)
            } else {
                None
            };
            if pname.is_none() {
                return RowVerdict::Next;
            }
            limit = Some(format!("Length({})", pname.unwrap()));
            cur += 2;
        } else if load.reloc
            || (load.raw.len() != 3 && load.raw.len() != 4)
            || (load.raw.first() != Some(&0x8a)
                && load.raw.first() != Some(&0xa0))
        {
            return RowVerdict::Next;
        }
        if limit.is_none() {
            let load = crate::span::at(&self.insns, pos);
            let modrm = load.raw[1];
            if load.raw.first() == Some(&0x8a)
                && (modrm & 0xc7 == 0x46 || modrm & 0xc7 == 0x86)
            {
                let lboff = if load.raw.len() == 3 {
                    i64::from(load.raw[2] as i8)
                } else {
                    i64::from(i16::from_le_bytes([
                        load.raw[2],
                        load.raw[3],
                    ]))
                };
                if lboff > 0 && self.ctx.compose {
                    // A Byte value parameter of a program procedure.
                    let Some((name, _)) = s1b_help::value_param(&self.ctx, lboff)
                        .filter(|(_, slot)| slot.typename == "Byte") else { return RowVerdict::Next };
                    limit = Some(name);
                } else {
                    if lboff >= 0 {
                        return RowVerdict::Next;
                    }
                    if let Some((_, name)) = self.frame_string(-lboff) {
                        limit = Some(format!("Length({name})"));
                    } else {
                        // TPC saves the upper Byte before fetching the lower
                        // Byte into AL. Only accept the paired local loads
                        // with the JBE-over-E9 guard checked below.
                        if pos + 9 > n {
                            return RowVerdict::Next;
                        }
                        let bound = |at| {
                            let depth = self.frame_disp(at, 0x8a, 0)?;
                            let (name, kind) = self.ctx.frame_locals.get(&depth)?;
                            (kind == "byte").then_some((depth, name.clone()))
                        };
                        let (Some((hi, upper)), Some((lo, lower)), Some(temp)) =
                            (bound(pos), bound(pos + 2), self.frame_disp(pos + 1, 0x88, 0))
                        else {
                            return RowVerdict::Next;
                        };
                        if hi >= temp || lo >= temp
                            || self.insns[pos as usize + 4].raw != [0x76, 3]
                        {
                            return RowVerdict::Next;
                        }
                        limit = Some(upper);
                        local_start = Some(lower);
                    }
                }
                cur += 1;
            } else if load.raw.len() == 3
                && load.raw.first() == Some(&0xa0)
            {
                let off = i64::from(load.raw[1])
                    | (i64::from(load.raw[2]) << 8);
                let var = self.ctx.variables.get(&off);
                if var.is_none() {
                    return RowVerdict::Next;
                }
                let var = var.unwrap();
                if matches!(var.1.as_str(), "byte" | "shortint") {
                    signed = var.1 == "shortint";
                    limit = Some(format!("{}{}", self.ctx.prefix, var.0));
                } else if var.1 == "string"
                    || var.1.starts_with("string[")
                {
                    limit = Some(format!(
                        "Length({}{})",
                        self.ctx.prefix, var.0
                    ));
                } else {
                    return RowVerdict::Next;
                }
                cur += 1;
            } else {
                return RowVerdict::Next;
            }
        }
        let mut direction = None;
        let mut start_val = None;
        let mut start_text = None;
        let mut end = None;
        let mut ldepth = None;
        if !signed && cur + 7 <= n && self.ctx.compose {
            // `for I := A to B`, both Byte value parameters of a program
            // procedure: the start is loaded like the limit.
            let sdepth = self.frame_disp(cur, 0x88, 0);
            let start_ins = &self.insns[cur as usize + 1];
            let jcc = &self.insns[cur as usize + 3];
            let start = match start_ins.raw.as_slice() {
                &[0x8a, 0x46, disp] if !start_ins.reloc && (disp as i8) > 0 => {
                    s1b_help::value_param(&self.ctx, i64::from(disp as i8))
                        .filter(|(_, slot)| slot.typename == "Byte").map(|(name, _)| name)
                }
                _ => None,
            };
            if let (Some(sdepth), Some(start)) = (sdepth, start) {
                if self.frame_disp(cur + 2, 0x3a, 0) == Some(sdepth)
                    && !jcc.reloc && jcc.raw.len() == 2 && jcc.branch_target.is_some()
                    && jcc.id == X86_INS_JA && !has_pfx(&jcc.raw, &[0xF2])
                {
                    ldepth = Some(sdepth + 1);
                    start_val = Some(0);
                    start_text = Some(start);
                    direction = Some("to");
                    end = jcc.branch_target;
                    cur += 4;
                }
            }
        }
        if !signed && direction.is_none() && cur + 7 <= n {
            let sdepth = self.frame_disp(cur, 0x88, 0);
            let start_ins = &self.insns[cur as usize + 1];
            let jcc = &self.insns[cur as usize + 3];
            if sdepth.is_some()
                && !start_ins.reloc
                && start_ins.raw.first() == Some(&0xb0)
                && start_ins.raw.len() == 2
                && self.frame_disp(cur + 2, 0x3a, 0) == sdepth
                && !jcc.reloc
                && jcc.raw.len() == 2
                && jcc.branch_target.is_some()
                && ((jcc.id == X86_INS_JA && !has_pfx(&jcc.raw, &[0xF2])) || (jcc.id == X86_INS_JB && !has_pfx(&jcc.raw, &[0xF2])))
            {
                let dir = if jcc.id == X86_INS_JA && !has_pfx(&jcc.raw, &[0xF2]) { "to" } else { "downto" };
                if dir == "to" {
                    ldepth = Some(sdepth.unwrap() + 1);
                    start_val = Some(i64::from(start_ins.raw[1]));
                    direction = Some(dir);
                    end = jcc.branch_target;
                    cur += 4;
                }
            }
        }
        if direction.is_none() && cur + 8 <= n {
            let sdepth = self.frame_disp(cur, 0x88, 0);
            let start_ins = &self.insns[cur as usize + 1];
            let jcc = &self.insns[cur as usize + 3];
            let far = &self.insns[cur as usize + 4];
            if sdepth.is_some()
                && !start_ins.reloc
                && (local_start.is_some()
                    || (start_ins.raw.first() == Some(&0xb0) && start_ins.raw.len() == 2))
                && self.frame_disp(cur + 2, 0x3a, 0) == sdepth
                && !jcc.reloc
                && jcc.raw.len() == 2
                && jcc.branch_target.is_some()
                && jcc.id == (if signed { X86_INS_JLE } else { X86_INS_JBE })
                && !has_pfx(&jcc.raw, &[0xF2])
                && !far.reloc
                && (far.id == X86_INS_JMP && !has_pfx(&far.raw, &[0xF2]))
                && far.raw.first() == Some(&0xe9)
                && far.branch_target.is_some()
                && jcc.branch_target == Some(insn_end(far))
            {
                ldepth = Some(sdepth.unwrap() + 1);
                start_val = Some(if local_start.is_some() {
                    0
                } else {
                    i64::from(start_ins.raw[1])
                });
                start_text = local_start;
                direction = Some("to");
                end = far.branch_target;
                cur += 5;
            }
        }
        if !signed && direction.is_none() && cur + 5 <= n {
            let cmp_ins = &self.insns[cur as usize];
            let jcc = &self.insns[cur as usize + 1];
            if !cmp_ins.reloc
                && cmp_ins.raw.first() == Some(&0x3c)
                && cmp_ins.raw.len() == 2
                && !jcc.reloc
                && jcc.raw.len() == 2
                && jcc.branch_target.is_some()
                && ((jcc.id == X86_INS_JA && !has_pfx(&jcc.raw, &[0xF2])) || (jcc.id == X86_INS_JB && !has_pfx(&jcc.raw, &[0xF2])))
            {
                let dir = if jcc.id == X86_INS_JA && !has_pfx(&jcc.raw, &[0xF2]) { "to" } else { "downto" };
                if dir == "downto" {
                    start_val = Some(i64::from(cmp_ins.raw[1]));
                    direction = Some(dir);
                    end = jcc.branch_target;
                    cur += 2;
                }
            }
        }
        let (Some(direction), Some(start_val), Some(end)) =
            (direction, start_val, end)
        else {
            return RowVerdict::Next;
        };
        if cur + 3 > n {
            return RowVerdict::Next;
        }
        let op = if direction == "to" { 0 } else { 1 };
        let idepth = self.frame_disp(cur, 0x88, 0);
        let skip = &self.insns[cur as usize + 1];
        let step = &self.insns[cur as usize + 2];
        if idepth.is_none()
            || (ldepth.is_some_and(|ldepth| idepth == Some(ldepth - 1)))
            || self.frame_disp(cur + 2, 0xfe, op) != idepth
            || skip.reloc
            || skip.raw.first() != Some(&0xeb)
            || skip.raw.len() != 2
            || skip.branch_target != Some(insn_end(step))
        {
            return RowVerdict::Next;
        }
        let idepth = idepth.unwrap();
        let loop_top = step.addr;
        let body_start = insn_end(step);
        let head_stop = cur + 3;
        let end_pos = match self.by_addr.get(&end).copied() {
            Some(end_pos) => end_pos,
            None => {
                if end != self.ctx.body_end {
                    return RowVerdict::Next;
                }
                n
            }
        };
        if end_pos < head_stop + 2 {
            return RowVerdict::Next;
        }
        let last = &self.insns[end_pos as usize - 1];
        let mut tail_pos = if (last.id == X86_INS_JMP && !has_pfx(&last.raw, &[0xF2]))
            && last.raw.first() == Some(&0xe9)
            && !last.reloc
            && last.branch_target == Some(loop_top)
            && end_pos >= head_stop + 4
        {
            let back = &self.insns[end_pos as usize - 2];
            if (back.id != X86_INS_JE || has_pfx(&back.raw, &[0xF2]))
                || back.raw.len() != 2
                || back.branch_target != Some(insn_end(last))
            {
                return RowVerdict::Next;
            }
            end_pos - 4
        } else if (last.id == X86_INS_JNE && !has_pfx(&last.raw, &[0xF2]))
            && last.raw.len() == 2
            && last.branch_target == Some(loop_top)
        {
            end_pos - 3
        } else {
            return RowVerdict::Next;
        };
        if direction == "to" {
            if tail_pos < head_stop {
                return RowVerdict::Next;
            }
            if self.frame_disp(tail_pos, 0x8a, 0) != Some(idepth)
                || self.frame_disp(tail_pos + 1, 0x3a, 0)
                    != ldepth.map(|ldepth| ldepth - 1)
            {
                return RowVerdict::Next;
            }
        } else {
            tail_pos = end_pos - 2;
            let tcmp = &self.insns[tail_pos as usize];
            if tcmp.reloc
                || tcmp.raw.first() != Some(&0x80)
                || (tcmp.raw.len() != 4 && tcmp.raw.len() != 5)
            {
                return RowVerdict::Next;
            }
            let modrm = tcmp.raw[1];
            if (modrm >> 3) & 7 != 7
                || (modrm & 0xc7 != 0x7e && modrm & 0xc7 != 0xbe)
            {
                return RowVerdict::Next;
            }
            let size = if modrm & 0xc0 == 0x40 { 4 } else { 5 };
            if tcmp.raw.len() != size {
                return RowVerdict::Next;
            }
            let disp = if size == 4 {
                i64::from(tcmp.raw[2] as i8)
            } else {
                i64::from(i16::from_le_bytes([tcmp.raw[2], tcmp.raw[3]]))
            };
            if disp != -idepth || tcmp.raw[size - 1] != start_val as u8 {
                return RowVerdict::Next;
            }
        }
        let tail_start = self.insns[tail_pos as usize].addr;
        if (pos..head_stop).any(|k| self.consumed.contains(&k))
            || (tail_pos..end_pos).any(|k| self.consumed.contains(&k))
        {
            return RowVerdict::Next;
        }
        let mut own = std::collections::HashSet::new();
        for k in pos..head_stop {
            own.insert(self.insns[k as usize].addr);
        }
        for k in tail_pos..end_pos {
            own.insert(self.insns[k as usize].addr);
        }
        for (target, origins) in self.jumpers.iter() {
            for origin in origins.iter() {
                if own.contains(target)
                    && *target != load_addr
                    && !own.contains(origin)
                    && !(*target == tail_start
                        && body_start <= *origin
                        && *origin < tail_start)
                {
                    return RowVerdict::Next;
                }
                if body_start < *target
                    && *target < tail_start
                    && !(body_start <= *origin && *origin < tail_start)
                {
                    return RowVerdict::Next;
                }
            }
        }
        for k in head_stop..tail_pos {
            let ins = &self.insns[k as usize];
            let target = ins.branch_target;
            if target.is_none()
                || (ins.id == X86_INS_CALL && !has_pfx(&ins.raw, &[0xF2]))
                || ins.id == X86_INS_LCALL
            {
                continue;
            }
            let target = target.unwrap();
            if !((body_start <= target && target <= tail_start)
                || target == end
                || target == self.ctx.body_end
                || target >= end)
            {
                return RowVerdict::Next;
            }
        }
        let counter = self.ctx.frame_locals.get(&idepth);
        if counter.is_none_or(|counter| counter.1 != "byte") {
            return RowVerdict::Next;
        }
        let counter = counter.unwrap();
        // Reject conflicting
        // zero extensions before changing the local declaration.
        if signed && (start_val >= 128 || self.insns.windows(2).enumerate().any(|(i, pair)| {
            pair[1].raw == [0x30, 0xe4] && self.frame_disp(i as i64, 0x8a, 0) == Some(idepth)
        })) {
            return RowVerdict::Next;
        }
        let start = start_text.unwrap_or_else(|| start_val.to_string());
        let header = format!(
            "  for {} := {start} {direction} {} do",
            counter.0,
            limit.unwrap()
        );
        if header.len() > crate::s1b::STATEMENT_CAP {
            return RowVerdict::Next;
        }
        for n in pos..head_stop {
            self.consumed.insert(n);
        }
        for n in tail_pos..end_pos {
            self.consumed.insert(n);
        }
        self.found.fors.insert(
            load_addr,
            (body_start, tail_start, end, header, Some(idepth), signed, ldepth),
        );
        RowVerdict::Commit(head_stop)
    }
}

#[cfg(all(test, not(feature = "python")))]
mod local_word_param_eq_tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::SpanCtx;

    #[test]
    fn repeat_and_exit_compare_same_value_parameter() {
        // TPC 7.01, far P(A: Word); var S: string; I: Word;
        // repeat I := I + 1 until I = A; if I = A then Exit; Inc(I)
        let code = [
            0x8b, 0x86, 0xfe, 0xfe, 0x40, 0x89, 0x86, 0xfe, 0xfe,
            0x8b, 0x86, 0xfe, 0xfe, 0x3b, 0x46, 6, 0x75, 0xee,
            0x8b, 0x86, 0xfe, 0xfe, 0x3b, 0x46, 6, 0x75, 2, 0xeb, 4,
            0xff, 0x86, 0xfe, 0xfe,
        ];
        let mut ctx = SpanCtx::default();
        ctx.body_end = code.len() as i64;
        ctx.frame_locals.insert(258, ("I".into(), "word".into()));
        ctx.slots.push(ParamSlotMirror {
            offset: 6, size: 2, typename: "Word".into(), capacity: None,
            is_var: false, is_link: false, is_result: false,
        });
        let mut engine = Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false);
        engine.ctx.slots[0].is_var = true;
        assert_eq!(engine.local_word_param_eq(3), None);
        engine.ctx.slots[0].is_var = false;
        engine.ctx.body_end += 1;
        assert_eq!(engine.local_word_param_eq(6), None);
        engine.ctx.body_end -= 1;
        assert_eq!(engine.local_word_param_eq(3), Some(6));
        assert_eq!(engine.found.repeats[&9], (0, 18, "  until I = A0;".into()));
        assert_eq!(engine.local_word_param_eq(6), Some(10));
        assert_eq!(engine.found.gotos[&18], (33, "  if I = A0 then Exit;".into(), 29));
    }
}

#[cfg(all(test, not(feature = "python")))]
mod frame_exit_goto_tests {
    use super::*;
    use crate::s1b::SpanCtx;

    #[test]
    fn short_frame_guards_and_near_counter_jump() {
        // TPC 7.01: var S: string; B: Byte; I: Word;
        // Back: Inc(I) repeated 32 times; three guards around Inc(I);
        // More: if B > 0 then goto Done; if I <> 300 then goto Back.
        let mut code = [0xff, 0x86, 0xfc, 0xfe].repeat(32);
        code.extend_from_slice(&[
            0x80, 0xbe, 0x00, 0xff, 0, 0x76, 2, 0xeb, 0x32, 0xff, 0x86, 0xfc, 0xfe,
            0x80, 0xbe, 0xff, 0xfe, 0, 0x76, 2, 0xeb, 0x25, 0xff, 0x86, 0xfc, 0xfe,
            0x80, 0xbe, 0x00, 0xff, 0, 0x75, 2, 0xeb, 4, 0xff, 0x86, 0xfc, 0xfe,
            0x80, 0xbe, 0xff, 0xfe, 0, 0x76, 2, 0xeb, 11,
            0x81, 0xbe, 0xfc, 0xfe, 0x2c, 1, 0x74, 3, 0xe9, 0x45, 0xff,
            0xc6, 0x86, 0xff, 0xfe, 0,
        ]);
        let mut ctx = SpanCtx::default();
        ctx.body_end = code.len() as i64;
        for (depth, name, kind) in [(256, "S", "string"), (257, "B", "byte"), (260, "I", "word")] {
            ctx.frame_locals.insert(depth, (name.into(), kind.into()));
        }
        let mut engine = Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false);
        engine.found.flats.insert(0, (4, vec!["  Inc(I);".into()]));
        engine.insns[34].reloc = true;
        assert_eq!(engine.frame_exit_goto(32), None);
        engine.insns[34].reloc = false;
        assert_eq!(engine.frame_exit_goto(47), None);
        for (pos, expected) in [
            (32, "  if Length(S) > 0 then goto L00BB;"),
            (36, "  if B > 0 then goto L00BB;"),
            (40, "  if Length(S) = 0 then goto L00A7;"),
            (44, "  if B > 0 then goto L00BB;"),
            (47, "  if I <> 300 then goto L0000;"),
        ] {
            assert_eq!(engine.frame_exit_goto(pos), Some(pos + 3));
            let addr = engine.insns[pos as usize].addr;
            assert_eq!(engine.found.gotos[&addr].1, expected);
        }
    }
}

#[cfg(test)]
mod guarded_length_loop {
    use super::{Engine, RowVerdict};
    use crate::s1b::SpanCtx;

    fn scan(skip: u8, jump: u8) -> Engine {
        // TPC 7.01: for I := 1 to Length(S) do begin B := 1;
        // if B = 0 then goto Done end; B := 2; Done: B := 3;
        let code = [
            0x8a, 0x86, 0, 0xff, 0x30, 0xe4, 0x89, 0x86, 0xfc, 0xfe,
            0xb8, 1, 0, 0x3b, 0x86, 0xfc, 0xfe, 0x7f, 0x23,
            0x89, 0x86, 0xfe, 0xfe, 0xeb, 4, 0xff, 0x86, 0xfe, 0xfe,
            0xc4, 0x7e, 6, 0x26, 0xc6, 5, 1, 0x26, 0x80, 0x3d, 0,
            0x75, skip, 0xeb, jump, 0x8b, 0x86, 0xfe, 0xfe,
            0x3b, 0x86, 0xfc, 0xfe, 0x75, 0xe3,
            0xc4, 0x7e, 6, 0x26, 0xc6, 5, 2, 0xc4, 0x7e, 6, 0x26, 0xc6, 5, 3,
        ];
        let mut ctx = SpanCtx::default();
        ctx.body_end = code.len() as i64;
        ctx.allow_for = true;
        ctx.param_temps.insert(256, "S".into());
        ctx.frame_locals.insert(258, ("I".into(), "word".into()));
        Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn final_guard_must_skip_to_reload_and_jump_to_instruction() {
        let mut engine = scan(2, 17);
        assert!(matches!(engine.attempt_for_local(0), RowVerdict::Commit(9)));
        let row = engine.found.fors.get(&0).unwrap();
        assert_eq!((row.0, row.1, row.2), (29, 44, 54));
        assert_eq!(row.3, "  for I := 1 to Length(S) do");
        assert!(matches!(scan(1, 17).attempt_for_local(0), RowVerdict::Next));
        assert!(matches!(scan(2, 18).attempt_for_local(0), RowVerdict::Next));
    }
}

#[cfg(test)]
mod widened_global_pair_tests {
    use super::*;
    use crate::s1b::SpanCtx;

    fn engine() -> Engine {
        // Static TPC 7.01: pair: array[0..1] of Integer absolute System.RandSeed;
        // I: Integer; S: string; LongInt(pair) := I; LongInt(pair) := Length(S);
        let code = [
            0xa1, 0x50, 0, 0x99, 0xa3, 0x3e, 0, 0x89, 0x16, 0x40, 0,
            0xa0, 0x52, 0, 0x30, 0xe4, 0x31, 0xd2, 0xa3, 0x3e, 0, 0x89, 0x16, 0x40, 0,
        ];
        let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
        for (off, name, kind) in [
            (0x3e, "Pair[0]", "integer"), (0x40, "Pair[1]", "integer"),
            (0x50, "I", "integer"), (0x52, "S", "string"),
        ] {
            ctx.variables.insert(off, (name.into(), kind.into()));
        }
        Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn distinguishes_signed_word_and_length() {
        let mut e = engine();
        assert!(matches!(e.attempt_word_const(0), RowVerdict::Commit(4)));
        assert!(matches!(e.attempt_word_const(4), RowVerdict::Commit(9)));
        assert_eq!(e.found.flats[&0].1[0], "  LongInt(Pair) := I;");
        assert_eq!(e.found.flats[&11].1[0], "  LongInt(Pair) := Length(S);");
    }

    #[test]
    fn requires_matching_types_and_contiguous_alias() {
        let mut e = engine();
        e.ctx.variables.get_mut(&0x50).unwrap().1 = "word".into();
        e.ctx.variables.get_mut(&0x52).unwrap().1 = "byte".into();
        assert!(e.widened_global_pair(0).is_none());
        assert!(e.widened_global_pair(4).is_none());
        let mut e = engine();
        e.insns[3].raw[2] += 2;
        assert!(e.widened_global_pair(0).is_none());
        e.ctx.variables.get_mut(&0x40).unwrap().0 = "Elsewhere[1]".into();
        assert!(matches!(e.attempt_word_const(4), RowVerdict::Next));
    }
}
