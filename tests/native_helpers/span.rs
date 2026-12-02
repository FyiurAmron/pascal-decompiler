use std::collections::HashMap;

use tpdecomp_rs::model::{HelperMirror, ParamSlotMirror, RecordLayoutMirror};
use tpdecomp_rs::s1b::SpanCtx;
use tpdecomp_rs::s1b_help::{self, ComputedGroup, ComputedOperand, IfieldCounter, IfieldPart};
use tpdecomp_rs::s6::{disassemble_rs, MInsn};

#[path = "../support/match_value.rs"]
#[allow(dead_code)]
mod match_value;
use match_value::SweepValue;

fn entries<const N: usize>(rows: [(i64, &str, &str); N]) -> [(i64, (String, String)); N] {
    rows.map(|(offset, name, kind)| (offset, (name.into(), kind.into())))
}

fn slot(offset: i64, size: i64, is_var: bool, typename: &str) -> ParamSlotMirror {
    ParamSlotMirror {
        offset, size, is_var, typename: typename.into(),
        capacity: None, is_link: false, is_result: false,
    }
}

fn helper(name: &str) -> HelperMirror {
    HelperMirror { name: name.into(), pops: 0, framed: false, note: String::new() }
}

fn hand_ctx() -> SpanCtx {
    SpanCtx { body_end: 99, allow_for: true, allow_temps: true, frame_ws: vec![0], rtl_safe: true,
        ..Default::default() }
}

fn layout_ctx() -> SpanCtx {
    SpanCtx {
        variables: entries([
            (0x100, "R0", "record"), (0x200, "R1", "record"), (0x300, "T", "table"),
            (0x400, "P", "table"), (0x500, "W", "word"), (0x501, "B", "byte"),
            (0x502, "S", "string"),
        ]).into(),
        prefix: "G".into(),
        arrays: [(0x600, ("A".into(), 10)), (0x610, ("C".into(), 4))].into(),
        frame_locals: entries([(8, "L", "byte"), (12, "M", "word"), (16, "AR", "array:6:2:0")]).into(),
        slots: vec![slot(6, 2, false, "Byte"), slot(8, 4, true, "Real")],
        table_layouts: [
            (0x300, (10, 2, "word".into(), None)), (0x400, (5, 4, "pointer".into(), None)),
            (0x410, (8, 2, "string".into(), Some(20))),
        ].into(),
        record_layouts: [
            (0x100, RecordLayoutMirror { count: 4, stride: 8, lo: 0, fields: vec![
                (0, "word".into(), None), (2, "byte".into(), None), (4, "string".into(), Some(10)),
            ] }),
            (0x200, RecordLayoutMirror { count: 3, stride: 8, lo: 1, fields: vec![
                (0, "integer".into(), None), (4, "string".into(), None),
            ] }),
        ].into(),
        pointer_layouts: [(0x400, [(0, ("string".into(), None))].into())].into(),
        string_caps: [(0x502, 12)].into(),
        helpers: [(0x118, helper("real_trunc"))].into(),
        system_seg: Some(0x90),
        ..hand_ctx()
    }
}

fn reference(section: &str) -> std::str::Lines<'static> {
    [
        include_str!("../fixtures/span-helper-reference.txt"),
        include_str!("../fixtures/span-helper-argument-reference.txt"),
    ].into_iter().flat_map(|file| file.split("\n@").skip(1)).find_map(|part| {
        let (name, rows) = part.split_once('\n').unwrap();
        (name == section).then_some(rows.lines())
    }).unwrap()
}

#[test]
fn ifield_kind() {
    use tpdecomp_rs::span::{check_probe_arity, ProbeArgsError};
    let ctx = layout_ctx();
    for (factor, disp, width, expected) in [
        (8, 0x100, 2, Some("word")), (8, 0x100, 1, None),
        (8, 0x102, 1, Some("byte")), (8, 0x104, 2, None),
        (8, 0x200, 2, None), (8, 0x204, 2, None),
        (4, 0x100, 2, None), (8, 0x999, 2, None), (8, 0x100, 3, Some("word")),
        (8, 0x101, 1, None),
    ] {
        assert_eq!(s1b_help::ifield_kind(&ctx, factor, disp, width).as_deref(), expected,
            "{factor}, {disp:#x}, {width}");
    }
    // The bridge rejects the short part before the typed helper can run.
    assert_eq!(check_probe_arity(4, 5), Err(ProbeArgsError::Value));
}

#[test]
fn word_table_text() {
    use tpdecomp_rs::span::{check_probe_arity, ProbeArgsError};
    let ctx = layout_ctx();
    let mut expected = reference("word_table_text");
    for space in ["local", "param", "global", "bogus"] {
        for ident in [8, 12, 6, 0x501, 0x500, 99] {
            for adjust in [0, 1, -1] {
                for factor in [2, 4] {
                    for base in [0x300, 0x400, 0x410, 0x999] {
                        check(&mut expected, s1b_help::word_table_text(&ctx, space, ident, adjust, factor, base),
                            (space, ident, adjust, factor, base));
                    }
                }
            }
        }
    }
    assert!(expected.next().is_none());
    assert_eq!(s1b_help::word_table_text(&ctx, "local", 8, 0, 2, 0x300), Some(("GT[L]".into(), "word".into())));
    // Native takes separate typed fields; tuple unpacking belongs to the bridge.
    assert_eq!(check_probe_arity(5, 6), Err(ProbeArgsError::Value));
}

#[test]
fn ptr_table_field() {
    let ctx = layout_ctx();
    let mut expected = reference("ptr_table_field");
    for space in ["local", "global", "bogus"] {
        for ident in [8, 12, 0x500, 99] {
            for adjust in [0, 2, -2] {
                for factor in [4, 2] {
                    for field in [0, 3, 19, 20, -1] {
                        check(&mut expected, s1b_help::ptr_table_field(&ctx, space, ident, adjust, factor, 0x400, field),
                            (space, ident, adjust, factor, field));
                    }
                }
            }
        }
    }
    assert!(expected.next().is_none());
    assert_eq!(s1b_help::ptr_table_field(&ctx, "local", 8, 0, 4, 0x400, 0),
        Some(("GP[L]^".into(), "string".into(), None)));
    // The bridge returns None for the short tuple before entering the helper.
    assert!(!s1b_help::has_pointer_table_field(5));
    assert!(!s1b_help::has_pointer_table_field(6));
    assert!(s1b_help::has_pointer_table_field(7));
}

#[test]
fn ifield_counter_text() {
    use tpdecomp_rs::span::{check_probe_arity, ProbeArgsError};
    let mut ctx = layout_ctx();
    ctx.frame_locals.insert(20, ("K".into(), "integer".into()));
    ctx.slots = vec![slot(6, 2, false, "Word"), slot(10, 2, false, "Byte")];
    let mut expected = reference("ifield_counter_text");
    for tag in ["counter", "bogus"] {
        for space in ["local", "param", "global", "bogus"] {
            for ident in [8, 12, 20, 6, 10, 0x500, 99] {
                for adjust in [0, 2, -3] {
                    let input = IfieldCounter::from_counter4(tag, space, ident, adjust);
                    check(&mut expected, s1b_help::ifield_counter_text(&ctx, &input), &input);
                }
            }
        }
    }
    for (space, ident) in [("local", 8), ("global", 0x500)] {
        let input = IfieldCounter::Nested(Box::new(IfieldPart {
            counter: IfieldCounter::from_counter4("counter", space, ident, 0),
            factor: 8, disp: 0x100, width: 2,
        }));
        check(&mut expected, s1b_help::ifield_counter_text(&ctx, &input), &input);
    }
    assert!(expected.next().is_none());
    for (space, ident, adjust, text) in [("local", 8, 0, "L"), ("param", 6, 0, "A0"), ("param", 6, -3, "A0 - 3")] {
        let input = IfieldCounter::from_counter4("counter", space, ident, adjust);
        assert_eq!(s1b_help::ifield_counter_text(&ctx, &input).as_deref(), Some(text));
    }
    // A malformed tuple cannot be expressed as a typed IfieldCounter; these
    // are the native guards the bridge uses before constructing one.
    assert_eq!(check_probe_arity(3, 4), Err(ProbeArgsError::Value));
    assert_eq!(check_probe_arity(4, 5), Err(ProbeArgsError::Value));
}

#[test]
fn table_field_text() {
    use tpdecomp_rs::span::{check_probe_arity, ProbeArgsError};
    let ctx = layout_ctx();
    let mut expected = reference("table_field_text");
    for space in ["local", "global", "bogus"] {
        for ident in [8, 12, 0x500, 99] {
            for adjust in [0, 1] {
                for addbase in [None, Some(0), Some(8)] {
                    for field in [0x100, 0xf8, 0x104] {
                        for width in [1, 2] {
                            for explicit in [false, true] {
                                check(&mut expected, s1b_help::table_field_text(
                                    &ctx, space, ident, adjust, 8, addbase, field, width, explicit),
                                    (space, ident, adjust, addbase, field, width, explicit));
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(expected.next().is_none());
    // The typed helper always receives an explicit flag.
    assert_eq!(check_probe_arity(8, 9), Err(ProbeArgsError::Value));
}

fn check(expected: &mut std::str::Lines<'_>, got: impl SweepValue, input: impl std::fmt::Debug) {
    let mut actual = String::new();
    got.encode(&mut actual);
    assert_eq!(actual, expected.next().unwrap(), "{input:?}");
}

#[test]
fn array_element() {
    let ctx = layout_ctx();
    for (offset, expected) in [
        (0x5ff, None), (0x600, Some(("A", 0))), (0x605, Some(("A", 5))),
        (0x609, Some(("A", 9))), (0x60a, None), (0x610, Some(("C", 0))),
        (0x613, Some(("C", 3))), (0x614, None), (0, None), (-1, None),
        (0x607, Some(("A", 7))),
    ] {
        assert_eq!(s1b_help::array_element(&ctx.arrays, offset),
            expected.map(|(name, index)| (name.into(), index)), "{offset:x}");
    }
}

#[test]
fn own_name() {
    let mut ctx = layout_ctx();
    ctx.entries = [(7, [(0x10, "PROC".into())].into())].into();
    ctx.paragraph = 7;
    for (target, expected) in [(0x10, "PROC"), (0x20, "P0020"), (0, "P0000")] {
        assert_eq!(s1b_help::own_name(&ctx, target), expected);
    }
    ctx.paragraph = 9;
    assert_eq!(s1b_help::own_name(&ctx, 0x10), "P0010");
}

#[test]
fn byte_target() {
    let ctx = layout_ctx();
    for (offset, expected) in [
        (0x500, None), (0x501, Some("GB")), (0x502, None), (0x600, Some("A[0]")),
        (0x607, Some("A[7]")), (0x610, Some("C[0]")), (0x613, Some("C[3]")),
        (0x700, None), (0, None), (-1, None),
    ] {
        assert_eq!(s1b_help::byte_target(&ctx, offset).as_deref(), expected, "{offset:x}");
    }
}

#[test]
fn widen_name() {
    let ctx = layout_ctx();
    let mut expected = reference("widen_name");
    for scope in ["global", "local", "param", "bogus"] {
        for offset in [0x500, 0x501, 8, 12, 6, 8, 99, -1] {
            let kinds: &[&[&str]] = &[&["byte"], &["word", "integer"], &["byte", "word"], &[], &["bogus"]];
            for &kinds in kinds {
                check(&mut expected, s1b_help::widen_name(&ctx, scope, offset, kinds), (scope, offset, kinds));
            }
        }
    }
    assert!(expected.next().is_none());
}

#[test]
fn word_ref_entry() {
    use tpdecomp_rs::span::Val;

    let ctx = layout_ctx();
    // Python's _word_ref_entry on _layout_ctx(), in reference test order.
    let offsets = [0x500, 0x501, 0x999, 8, 12, 6, -8, -12, -99, 0];
    let missing = [None; 10];
    for (tag, expected) in [
        (Val::Str("mem".into()), [
            Some(("GW", "word")), Some(("GB", "byte")), None, None, None,
            None, None, None, None, None,
        ]),
        (Val::Str("frame".into()), [
            None, None, None, None, None, Some(("A0", "byte")), Some(("L", "byte")),
            Some(("M", "word")), None, None,
        ]),
        (Val::Str("imm".into()), missing),
        (Val::Str("bogus".into()), missing),
        (Val::Int(7), missing),
    ] {
        for (offset, want) in offsets.into_iter().zip(expected) {
            let got = s1b_help::word_ref_entry_with_tag(&ctx, &tag, offset);
            assert_eq!(got, want.map(|(name, kind)| (name.into(), kind.into())), "{tag:?}, {offset:#x}");
        }
    }
}

#[test]
fn record_field_at() {
    let ctx = layout_ctx();
    let mut expected = reference("record_field_at");
    for addr in [
        0x100, 0x102, 0x104, 0x108, 0x110, 0x118, 0x11f, 0x120, 0x200, 0x204, 0x208,
        0x210, 0x218, 0xff, 0, -1, 0x300,
    ] {
        check(&mut expected, s1b_help::record_field_at(&ctx, addr), addr);
    }
    assert!(expected.next().is_none());
    for (addr, name, kind, capacity) in [
        (0x100, "GR0[0].F0000", "word", None), (0x204, "GR1[1].F0004", "string", None),
        (0x104, "GR0[0].F0004", "string", Some(10)),
    ] {
        assert_eq!(s1b_help::record_field_at(&ctx, addr), Some((name.into(), kind.into(), capacity)));
    }
}

#[test]
fn frame_array_element() {
    let ctx = layout_ctx();
    let mut expected = reference("frame_array_element");
    for folded in [6, 7] {
        for stride in [2, 3] {
            for (space, ident) in [
                ("local", 8), ("local", 12), ("local", 99), ("global", 0x501),
                ("global", 0x500), ("global", 0x999), ("bogus", 8),
            ] {
                check(&mut expected, s1b_help::frame_array_element(&ctx, folded, stride, space, ident),
                    (folded, stride, space, ident));
            }
        }
    }
    assert!(expected.next().is_none());
    assert_eq!(s1b_help::frame_array_element(&ctx, 6, 2, "local", 8).as_deref(), Some("AR[L]"));
}

#[test]
fn record_field_ref() {
    let ctx = layout_ctx();
    let mut expected = reference("record_field_ref");
    for counter in ["I", "I + 1", "X-2"] {
        for addr in [0x100, 0x102, 0xf8, 0xfa, 0x200, 0x1f8, 0x999] {
            for width in [1, 2, 3] {
                check(&mut expected, s1b_help::record_field_ref(&ctx, counter, 8, addr, width), (counter, addr, width));
            }
        }
    }
    assert!(expected.next().is_none());
    assert_eq!(s1b_help::record_field_ref(&ctx, "I", 8, 0x100, 2).as_deref(), Some("GR0[I].F0000"));
    assert_eq!(s1b_help::record_field_ref(&ctx, "I + 1", 8, 0xf8, 2).as_deref(), Some("GR0[(I + 1) - 1].F0000"));
}

#[test]
fn table_source_text() {
    let ctx = layout_ctx();
    let mut expected = reference("table_source_text");
    for space in ["local", "global", "bogus"] {
        for ident in [8, 12, 0x500, 99] {
            for adjust in [0, 1, -1] {
                for base in [0x104, 0xfc, 0x204, 0x410, 0x999] {
                    for cap in [None, Some(10), Some(20), Some(7)] {
                        check(&mut expected, s1b_help::table_source_text(&ctx, space, ident, adjust, 8, base, cap),
                            (space, ident, adjust, base, cap));
                    }
                }
            }
        }
    }
    assert!(expected.next().is_none());
    assert_eq!(s1b_help::table_source_text(&ctx, "local", 8, 0, 8, 0x104, None).as_deref(), Some("GR0[L].F0004"));
    assert_eq!(s1b_help::table_source_text(&ctx, "local", 8, 0, 8, 0xfc, None).as_deref(), Some("GR0[L - 1].F0004"));
}

#[test]
fn word_ref_text() {
    let ctx = layout_ctx();
    let mut expected = reference("word_ref_text");
    for tag in ["mem", "frame", "imm", "bogus"] {
        for value in [0x500, 0x501, 8, 12, 6, -8, 99] {
            for kind in ["word", "integer", "byte", "bogus"] {
                check(&mut expected, s1b_help::word_ref_text(&ctx, tag, value, kind), (tag, value, kind));
            }
        }
    }
    assert!(expected.next().is_none());
}

#[test]
fn word_signed_text() {
    let ctx = layout_ctx();
    let mut expected = reference("word_signed_text");
    for tag in ["mem", "frame", "imm"] {
        for value in [0x500, 0x501, 8, 12, 6, -8, 99] {
            for kind in ["word", "integer", "byte", "shortint", "longint", "bogus"] {
                check(&mut expected, s1b_help::word_signed_text(&ctx, tag, value, kind), (tag, value, kind));
            }
        }
    }
    assert!(expected.next().is_none());
    assert_eq!(s1b_help::word_signed_text(&ctx, "mem", 0x500, "integer").as_deref(), Some("Integer(GW)"));
    assert_eq!(s1b_help::word_signed_text(&ctx, "mem", 0x500, "word").as_deref(), Some("GW"));
}

#[test]
fn ptr_table_text() {
    let ctx = layout_ctx();
    let mut expected = reference("ptr_table_text");
    for space in ["local", "global", "bogus"] {
        for ident in [8, 12, 0x500, 99] {
            for adjust in [0, 1] {
                for field in [0, 1] {
                    for cap in [None, Some(10)] {
                        check(&mut expected, s1b_help::ptr_table_text(&ctx, space, ident, adjust, 4, 0x400, field, cap),
                            (space, ident, adjust, field, cap));
                    }
                }
            }
        }
    }
    assert!(expected.next().is_none());
    assert_eq!(s1b_help::ptr_table_text(&ctx, "local", 8, 0, 4, 0x400, 0, None).as_deref(), Some("GP[L]^"));
}

#[test]
fn indexed_field_text() {
    let mut ctx = layout_ctx();
    ctx.frame_locals.insert(20, ("K".into(), "integer".into()));
    ctx.slots = vec![slot(6, 2, false, "Word"), slot(10, 2, false, "Byte")];
    let mut expected = reference("indexed_field_text");
    for (tag, space, ident, adjust) in [
        ("counter", "local", 8, 0), ("counter", "global", 0x500, 1), ("bogus", "local", 8, 0),
    ] {
        let counter = IfieldCounter::from_counter4(tag, space, ident, adjust);
        for disp in [0x100, 0xf8, 0x200, 0x999] {
            for width in [1, 2, 3] {
                let part = IfieldPart { counter: counter.clone(), factor: 8, disp, width };
                check(&mut expected, s1b_help::indexed_field_text(&ctx, &part), &part);
            }
        }
    }
    assert!(expected.next().is_none());
    let part = IfieldPart { counter: IfieldCounter::from_counter4("counter", "local", 8, 0),
        factor: 8, disp: 0x100, width: 2 };
    assert_eq!(s1b_help::indexed_field_text(&ctx, &part).as_deref(), Some("GR0[L].F0000"));
}

#[test]
fn computed_text() {
    use ComputedGroup::*;
    use ComputedOperand::{Imm, Var};

    let ctx = SpanCtx {
        variables: entries([
            (0x100, "I", "integer"), (0x102, "J", "integer"), (0x104, "L", "longint"),
            (0x106, "B", "byte"), (0x108, "S", "shortint"), (0x10a, "W", "word"),
        ]).into(),
        prefix: "G".into(),
        ..Default::default()
    };
    let vars = ctx.variables.iter().map(|(&off, (name, kind))| {
        (off, (format!("{}{name}", ctx.prefix), kind.clone()))
    }).collect();
    let i = || Var(0x100);
    let j = || Var(0x102);
    let mut expected = reference("computed_text");
    for group in [
        Shl(0x100, 0), Shl(0x100, 8), Shl(0x10a, 0), Shl4(0x100, 0), Inc2(0x100, 0),
        Sub(i(), j(), 0), Sub(i(), Imm(5), 6), Sub(i(), Var(0x106), 0), Sub(i(), Var(0x108), 0),
        Sub(i(), Var(0x10a), 0), Sub(i(), Var(0x999), 0), Mul(i(), Imm(0x8001), 3, 0),
        Div(i(), j(), 0), Div1(i(), j(), 0), Add(i(), Imm(5), 0), Add4(i(), j(), 2),
        DxSub(i(), Imm(5), j(), 0), DxSub(Var(0x999), Imm(5), j(), 0), DxShl(i(), Imm(5), j(), 0),
        RandSub(0x100, 7, 0), RandSub(0x100, 0x8002, 0), LMul(0x100, 0x104, 0),
        LMul(0x100, 0x102, 0), IncMulSub(0x100, 9, 0x104, 0), IncMulSub(0x10a, 9, 0x104, 0),
    ] {
        check(&mut expected, s1b_help::computed_text(&group, &vars), &group);
    }
    assert!(expected.next().is_none());
    assert_eq!(s1b_help::computed_text(&Shl(0x100, 0), &vars), Some(("GI * 2".into(), Some(0x100))));
    assert_eq!(s1b_help::computed_text(&Sub(i(), Imm(0x8001), 0), &vars), Some(("GI - -32767".into(), Some(0x100))));
}

fn program(bytes: &[u8]) -> Vec<MInsn> {
    disassemble_rs(bytes, 0, &Default::default())
}

#[test]
fn call_args_text() {
    let instructions = program(b"\xb8\x05\x00\x50\xb8\x01\x00\x50");
    let ctx = hand_ctx();
    let declarable = [slot(6, 2, false, "Word"), slot(8, 2, false, "Boolean")];
    let run = |slots: &[ParamSlotMirror], args: &[(&str, i64, i64)]| {
        let (mut order, mut relax) = (vec![], vec![]);
        let text = s1b_help::call_args_text(&instructions, slots, args, &ctx.variables, &ctx.record_text,
            &ctx.prefix, &mut order, &ctx.frame_locals, &ctx.slots, &ctx.table_layouts,
            &ctx.frame_caps, &ctx.string_caps, &mut relax);
        assert!(order.is_empty());
        assert!(relax.is_empty());
        text
    };
    let word_args = [("word", 1, 0), ("word", 1, 2)];
    assert_eq!(run(&declarable, &word_args), Some(vec!["5".into(), "True".into()]));
    assert_eq!(run(&declarable[..1], &word_args), None);
    assert_eq!(run(&declarable, &[("far", 2, 0), ("word", 1, 2)]), None);
    assert_eq!(run(&declarable, &[("word", 1, 0), ("word", 2, 2)]), None);
}

#[test]
fn trunccall_at() {
    let mut ctx = layout_ctx();
    ctx.entries = [(7, [(0x40, "F".into())].into())].into();
    ctx.paragraph = 7;
    ctx.params = [(0x40, vec![slot(6, 2, false, "Word")])].into();
    ctx.spans = vec![0x40];
    let mut instructions = program(b"\x9a\x18\x01\x90\x00\x50\xe8\x00\x00");
    instructions[2].branch_target = Some(0x40);
    instructions[2].op_str = "0x40".into();
    let run = |entry: &SpanCtx, pos| {
        // The probe converts a fresh context for each call and derives both
        // maps from it. Do not retain the old return map across the slot edit.
        let mut ctx = entry.clone();
        let starts = s1b_help::ctx_span_set(&mut ctx);
        let ret = s1b_help::ctx_ret_of(&mut ctx);
        s1b_help::trunccall_at(&ctx, &instructions, pos, "X", &starts, &ret)
    };
    assert_eq!(run(&ctx, 0),
        Some(("F(Trunc(X))".into(), 3, None)));
    assert_eq!(run(&ctx, 1), None);
    ctx.params = [(0x40, vec![slot(8, 4, false, "string")])].into();
    assert_eq!(run(&ctx, 0), None);
}

#[test]
fn realtruncx_text() {
    let mut ctx = SpanCtx {
        variables: entries([(0x200, "I", "integer")]).into(),
        helpers: [(0x100, helper("real_mul"))].into(),
        system_seg: Some(0x90),
        ..hand_ctx()
    };
    let mut instructions = program(b"\xa1\x00\x02\x99\x9a\x14\x01\x90\x00\xb9\x05\x00\xbe\x00\x00\xbf\x00\x00\x9a\x00\x01\x90\x00");
    for (index, insn) in instructions.iter_mut().enumerate() {
        insn.addr = index as i64;
    }
    instructions[0].op_str = "ax, word ptr [0x200]".into();
    let helpers: HashMap<_, _> = ctx.helpers.iter()
        .map(|(&off, shape)| (off, shape.name.clone())).collect();
    assert_eq!(s1b_help::realtruncx_text(&mut ctx, &instructions, 0, 3, &helpers).as_deref(), Some("Trunc(I)"));
    for (start, end) in [(0, 0), (2, 2), (-1, 3), (0, 99), (3, 0)] {
        assert_eq!(s1b_help::realtruncx_text(&mut ctx, &instructions, start, end, &helpers), None);
    }
}
