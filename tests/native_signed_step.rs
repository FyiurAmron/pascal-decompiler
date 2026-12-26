#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.0/7.01: I: ShortInt; X,N: Byte; Again: X := 1 (40 times);
// I := I + 1; if Byte(I) <> N then goto Again.
fn sample() -> Engine {
    let mut code = [0xc6, 0x46, 0xfe, 1].repeat(40);
    code.extend_from_slice(&[
        0x8a, 0x46, 0xff, 0x98, 0x40, 0x88, 0x46, 0xff,
        0x8a, 0x46, 0xff, 0x3a, 0x46, 0xfd, 0x74, 3, 0xe9, 0x4d, 0xff,
    ]);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(1, ("I".into(), "shortint".into()));
    ctx.frame_locals.insert(3, ("N".into(), "byte".into()));
    let mut engine = Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false);
    engine.found.flats.insert(0, (4, vec!["  X := 1;".into()]));
    engine
}

#[test]
fn signed_increment_reloads_low_byte_before_comparing() {
    for (kind, expected) in [
        ("shortint", "  I := I + 1;"),
        ("byte", "  I := ShortInt(I) + 1;"),
    ] {
        let mut engine = sample();
        engine.ctx.frame_locals.get_mut(&1).unwrap().1 = kind.into();
        assert!(matches!(engine.attempt_byte_self_arith(40), RowVerdict::Commit(48)));
        assert_eq!(engine.found.flats[&160], (168, vec![expected.to_string()]));
        assert_eq!(engine.found.gotos[&168], (0, "  if Byte(I) <> N then goto L0000;".into(), 179));
    }
}

#[test]
fn signed_increment_requires_same_cell_and_closed_sequence() {
    let mut other = sample();
    other.insns[43].raw[2] = 0xfe;
    let mut entered = sample();
    entered.jumpers.insert(168, vec![20]);
    let mut wrong_type = sample();
    wrong_type.ctx.frame_locals.get_mut(&3).unwrap().1 = "word".into();
    for mut engine in [other, entered, wrong_type] {
        assert!(!matches!(engine.attempt_byte_self_arith(40), RowVerdict::Commit(_)));
        assert!(engine.found.gotos.is_empty());
        assert!(engine.consumed.is_empty());
    }
}
