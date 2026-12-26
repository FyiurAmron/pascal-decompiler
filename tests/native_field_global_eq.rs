#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::RecordLayoutMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: G: Integer; T: array[1..8] of record A, B, C: Integer;
// S: string[8] end. The displacement of B is $52 - 15 + 2 = $45.
const DIRECT: &[u8] = &[0x8b, 0x85, 0x45, 0, 0x3b, 0x06, 0x50, 0, 0x75, 6];
const ADJUSTED: &[u8] = &[0x8b, 0x95, 0x45, 0, 0xa1, 0x50, 0, 0x40, 0x3b, 0xc2, 0x75, 6];

fn example(compare: &[u8]) -> Engine {
    let mut code = vec![0xb8, 15, 0, 0xf7, 0xa6, 0xfe, 0xfe, 0x8b, 0xf8];
    code.extend_from_slice(compare);
    code.extend([0xc7, 6, 0x50, 0, 4, 0]);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.variables.insert(0x50, ("G".into(), "integer".into()));
    ctx.variables.insert(0x52, ("T".into(), "record".into()));
    ctx.record_layouts.insert(0x52, RecordLayoutMirror {
        count: 8, stride: 15, lo: 1, fields: vec![(2, "integer".into(), None)],
    });
    ctx.frame_locals.insert(258, ("I".into(), "integer".into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn field_global_equality_preserves_operand_order() {
    for (bytes, stop, text) in [
        (DIRECT, 6, "  if T[I].F0002 = G then"),
        (ADJUSTED, 8, "  if G + 1 = T[I].F0002 then"),
    ] {
        let mut engine = example(bytes);
        assert!(matches!(engine.attempt_ifield_word_if(0), RowVerdict::Commit(n) if n == stop));
        let end = engine.ctx.body_end;
        assert_eq!(engine.found.conds[&0], (end, text.to_string(), end - 6));
    }
}

#[test]
fn direct_field_equality_requires_ax_and_matching_integer_types() {
    let mut mismatch = example(DIRECT);
    mismatch.ctx.variables.get_mut(&0x50).unwrap().1 = "word".into();
    assert!(matches!(mismatch.attempt_ifield_word_if(0), RowVerdict::Next));
    let mut wrong_register = DIRECT.to_vec();
    wrong_register[1] = 0x95;
    assert!(matches!(example(&wrong_register).attempt_ifield_word_if(0), RowVerdict::Next));
    let mut relocated = example(DIRECT);
    relocated.insns[4].reloc = true;
    assert!(matches!(relocated.attempt_ifield_word_if(0), RowVerdict::Next));
}
