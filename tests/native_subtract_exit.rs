#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01, OTCHLAN 0000:7708: signed subtraction, short JGE over
// a statement and a near jump. Use a smaller body and rebased globals.
fn example(shared: bool, amount: u8, jump: u8) -> Engine {
    let mut bytes = vec![
        0xa1, 0x52, 0, 0x2d, amount, 0, 0x3b, 6, 0x50, 0, jump, 7,
        0xff, 6, 0x54, 0, 0xe9, 131, 0,
    ];
    if shared {
        bytes.extend_from_slice(&[0xe9, 128, 0]);
    }
    bytes.resize(151, 0x90);
    let mut ctx = SpanCtx { body_end: bytes.len() as i64, ..Default::default() };
    ctx.variables.insert(0x52, ("Limit".into(), "integer".into()));
    ctx.variables.insert(0x50, ("Value".into(), "integer".into()));
    Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
}

#[test]
fn subtraction_guard_leaves_the_shared_goto_to_the_body() {
    let mut engine = example(true, 30, 0x7d);
    assert!(matches!(engine.attempt_arith_if(0), RowVerdict::Commit(4)));
    assert_eq!(engine.found.conds[&0], (19, "  if (Limit - 30) < Value then".into(), 12));
    assert!(!engine.consumed.contains(&5));
}

#[test]
fn subtraction_guard_rejects_private_exit_small_immediate_and_unsigned_skip() {
    for mut engine in [example(false, 30, 0x7d), example(true, 2, 0x7d), example(true, 30, 0x73)] {
        assert!(matches!(engine.attempt_arith_if(0), RowVerdict::Next));
    }
}
