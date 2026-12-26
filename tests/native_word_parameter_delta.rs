#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01, {$F+}, W: Word followed by seven LongInt value parameters.
fn example(op: u8, amount: u16, destination: u8) -> Engine {
    let [lo, hi] = amount.to_le_bytes();
    let code = [0x8b, 0x46, 0x22, op, lo, hi, 0x89, 0x46, destination];
    let mut ctx = SpanCtx { body_end: 9, ..Default::default() };
    ctx.slots.push(ParamSlotMirror {
        offset: 0x22, size: 2, typename: "Word".into(), is_var: false,
        capacity: None, is_link: false, is_result: false,
    });
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn word_parameter_immediate_arithmetic() {
    for (op, sign) in [(0x05, "+"), (0x2d, "-")] {
        for amount in [3, 180, 32767] {
            let mut engine = example(op, amount, 0x22);
            assert!(matches!(engine.attempt_word_self_arith(0), RowVerdict::Commit(3)));
            assert_eq!(engine.found.flats[&0], (9, vec![format!("  A0 := A0 {sign} {amount};")]));
        }
    }
}

#[test]
fn word_parameter_requires_identical_value_slot_and_canonical_encoding() {
    let mut reference = example(5, 180, 0x22);
    reference.ctx.slots[0].is_var = true;
    let mut entered = example(5, 180, 0x22);
    entered.jumpers.insert(3, vec![20]);
    let mut narrow = example(5, 180, 0x22);
    narrow.ctx.slots[0].typename = "Byte".into();
    for mut engine in [reference, entered, narrow, example(5, 180, 0x20),
                       example(5, 2, 0x22), example(5, 32768, 0x22)] {
        assert!(matches!(engine.attempt_word_self_arith(0), RowVerdict::Next));
    }
}
