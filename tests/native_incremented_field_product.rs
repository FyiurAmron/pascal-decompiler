#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::RecordLayoutMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: Items[45].F0000 := (Level + 1) * 20 in OTCHLAN.
// Rebase both addresses and use a nonzero field offset.
fn product(factor: u8, offset: u8) -> Engine {
    let code = [0xa1, 0x20, 1, 0x40, 0xba, factor, 0, 0xf7, 0xe2, 0xa3, offset, 2];
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.variables.insert(0x120, ("Level".into(), "integer".into()));
    ctx.variables.insert(0x200, ("Items".into(), "record".into()));
    ctx.record_layouts.insert(0x200, RecordLayoutMirror {
        count: 8, stride: 15, lo: 1, fields: vec![(2, "integer".into(), None)],
    });
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn increment_precedes_multiply_into_constant_field() {
    let mut e = product(20, 32);
    assert!(matches!(e.attempt_word_arith(0), RowVerdict::Commit(5)));
    assert_eq!(e.found.flats[&0], (12, vec!["  Items[3].F0002 := (Level + 1) * 20;".into()]));
}

#[test]
fn require_matching_field_factor_and_uninterrupted_expression() {
    for mut e in [product(6, 32), product(16, 32), product(20, 31)] {
        assert!(matches!(e.attempt_word_arith(0), RowVerdict::Next));
    }
    let mut e = product(20, 32);
    e.jumpers.insert(3, vec![30]);
    assert!(matches!(e.attempt_word_arith(0), RowVerdict::Next));
}
