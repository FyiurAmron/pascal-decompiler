#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::{ParamSlotMirror, RecordLayoutMirror};
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01: if R[I].A = Integer(P) then F := 3;
// Omitting the cast on P: Word produced a two-word comparison.
fn example(offset: u8, kind: &str) -> Engine {
    let code = [
        0x8a, 0x46, 0xff, 0x30, 0xe4, 0x8b, 0xf8, 0xd1, 0xe7, 0xd1, 0xe7,
        0x8b, 0x85, 0x50 + offset, 0, 0x3b, 0x46, 8, 0x75, 4, 0xc6, 0x46, 0xfe, 3,
    ];
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
    ctx.variables.insert(0x50, ("R".into(), "record".into()));
    ctx.record_layouts.insert(0x50, RecordLayoutMirror {
        count: 9, stride: 4, lo: 0,
        fields: vec![(0, kind.into(), None), (2, kind.into(), None)],
    });
    ctx.slots.push(ParamSlotMirror {
        offset: 8, size: 2, is_var: false, typename: "Word".into(),
        capacity: None, is_link: false, is_result: false,
    });
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn field_equality_keeps_the_comparison_word_sized() {
    for (offset, kind, expected) in [
        (0, "integer", "  if R[I].F0000 = Integer(A0) then"),
        (2, "integer", "  if R[I].F0002 = Integer(A0) then"),
        (0, "word", "  if R[I].F0000 = A0 then"),
    ] {
        let mut engine = example(offset, kind);
        assert!(matches!(engine.attempt_ifield_word_if(0), RowVerdict::Commit(8)));
        assert_eq!(engine.found.conds[&0], (24, expected.to_string(), 20));
    }
}

#[test]
fn field_equality_requires_a_value_parameter_and_named_field() {
    let mut engine = example(0, "integer");
    engine.ctx.slots[0].is_var = true;
    assert!(matches!(engine.attempt_ifield_word_if(0), RowVerdict::Next));
    assert!(matches!(example(1, "integer").attempt_ifield_word_if(0), RowVerdict::Next));
}
