#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01: A: Integer; B: Word; C: Byte;
// if Word(A) + 1 = B then C := 0;
fn example(left: &str, right: &str) -> Engine {
    let code = [0x8b, 0x46, 0xfe, 0x40, 0x3b, 0x46, 0xfc, 0x75, 4,
                0xc6, 0x46, 0xfb, 0];
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(2, ("A".into(), left.into()));
    ctx.frame_locals.insert(4, ("B".into(), right.into()));
    ctx.frame_locals.insert(5, ("C".into(), "byte".into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn increment_is_only_in_the_condition() {
    for (kind, lhs) in [("integer", "Word(A)"), ("word", "A")] {
        let mut e = example(kind, "word");
        assert!(matches!(e.attempt_arith_if(0), RowVerdict::Commit(4)));
        assert_eq!(e.found.conds[&0], (13, format!("  if {lhs} + 1 = B then"), 9));
        assert!(e.found.flats.is_empty());
        assert!(!e.consumed.contains(&4));
    }
}

#[test]
fn increment_guard_checks_width_and_control_flow() {
    for (left, right) in [("byte", "word"), ("integer", "byte")] {
        assert!(matches!(example(left, right).attempt_arith_if(0), RowVerdict::Next));
    }
    let mut e = example("word", "word");
    e.jumpers.insert(e.insns[2].addr, vec![30]);
    assert!(matches!(e.attempt_arith_if(0), RowVerdict::Next));
}
