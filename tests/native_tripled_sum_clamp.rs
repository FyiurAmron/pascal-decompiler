#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.0 and 7.01, procedure Apply(X: Integer; Y: Word; Limit: Integer;
// var D: Integer); far; begin D := X * 3 + Integer(Y);
// if D > Limit then D := Limit end. Without Integer(Y), TPC widens the sum.
const BODY: [u8; 32] = [
    0x8b, 0x46, 14, 0x8b, 0xf0, 0xd1, 0xe0, 0x01, 0xf0, 0x03, 0x46, 12,
    0xc4, 0x7e, 6, 0x26, 0x89, 5, 0x26, 0x8b, 5, 0x3b, 0x46, 10, 0x7e, 6,
    0x8b, 0x46, 10, 0x26, 0x89, 5,
];

fn example(body: &[u8]) -> Engine {
    let mut ctx = SpanCtx { body_end: body.len() as i64, ..Default::default() };
    for (offset, typename, is_var) in [
        (14, "Integer", false), (12, "Word", false),
        (10, "Integer", false), (6, "Integer", true),
    ] {
        ctx.slots.push(ParamSlotMirror {
            offset, typename: typename.into(), is_var, size: if is_var { 4 } else { 2 },
            capacity: None, is_link: false, is_result: false,
        });
    }
    Engine::new(disassemble_rs(body, 0, &Default::default()), ctx, false)
}

#[test]
fn tripled_sum_keeps_signed_bound_and_word_cast() {
    let mut engine = example(&BODY);
    assert!(matches!(engine.attempt_arith_if(0), RowVerdict::Commit(12)));
    assert_eq!(engine.found.flats[&0], (32, vec![
        "  A3 := A0 * 3 + Integer(A1);".to_string(),
        "  if A3 > A2 then A3 := A2;".to_string(),
    ]));
}

#[test]
fn tripled_sum_requires_matching_bound_and_uninterrupted_reference() {
    for (at, replacement) in [(24, 0x76), (25, 5), (28, 14)] {
        let mut bad = BODY;
        bad[at] = replacement;
        assert!(matches!(example(&bad).attempt_arith_if(0), RowVerdict::Next));
    }
    let mut engine = example(&BODY);
    engine.jumpers.insert(18, vec![50]);
    assert!(matches!(engine.attempt_arith_if(0), RowVerdict::Next));
    let mut engine = example(&BODY);
    engine.ctx.slots[3].typename = "Word".into();
    assert!(matches!(engine.attempt_arith_if(0), RowVerdict::Next));
}
