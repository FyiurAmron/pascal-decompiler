#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: procedure P(X: Integer; B: Word; var D: Word); far;
// begin D := Word(X) * 3 + B end;
fn example() -> Engine {
    let code = [
        0x8b, 0x46, 12, 0x8b, 0xf0, 0xd1, 0xe0, 0x01, 0xf0, 0x03, 0x46, 10, 0xc4, 0x7e,
        6, 0x26, 0x89, 0x05,
    ];
    let slot = |offset, is_var: bool, kind: &str| ParamSlotMirror {
        offset,
        size: if is_var { 4 } else { 2 },
        is_var,
        typename: kind.into(),
        capacity: None,
        is_link: false,
        is_result: false,
    };
    let ctx = SpanCtx {
        slots: vec![slot(12, false, "Integer"), slot(10, false, "Word"), slot(6, true, "Word")],
        body_end: code.len() as i64,
        ..Default::default()
    };
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn triple_keeps_word_arithmetic() {
    let mut engine = example();
    assert!(matches!(engine.attempt_far_store(0), RowVerdict::Commit(7)));
    assert_eq!(engine.found.flats[&0], (18, vec!["  A2 := Word(A0) * 3 + A1;".to_string()]));
}

#[test]
fn triple_requires_word_addend_and_uninterrupted_store() {
    let mut engine = example();
    engine.ctx.slots[1].typename = "Integer".into();
    assert!(matches!(engine.attempt_far_store(0), RowVerdict::Next));
    let mut engine = example();
    engine.jumpers.insert(engine.insns[4].addr, vec![30]);
    assert!(matches!(engine.attempt_far_store(0), RowVerdict::Next));
}
