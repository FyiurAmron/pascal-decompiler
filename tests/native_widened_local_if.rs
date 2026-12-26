#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01: I: Byte; W: Word; S,T: string;
// if I <> W then if S <> T then goto 1; B := 1; 1:
fn example() -> Engine {
    let code = [
        0x8a, 0x86, 0xff, 0xfd, 0x30, 0xe4, 0x3b, 0x86, 0xfc, 0xfd, 0x74, 0x15,
        0x8d, 0xbe, 0xfc, 0xfc, 0x16, 0x57, 0x8d, 0xbe, 0xfc, 0xfb, 0x16, 0x57,
        0x9a, 0x8a, 5, 0x0d, 0, 0x74, 2, 0xeb, 5, 0xc6, 6, 0x50, 0, 1,
    ];
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(513, ("I".into(), "byte".into()));
    ctx.frame_locals.insert(516, ("W".into(), "word".into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn widened_guard_preserves_nested_string_goto() {
    let mut e = example();
    assert!(matches!(e.attempt_bytefed_if(0), RowVerdict::Commit(4)));
    assert_eq!(e.found.conds[&0], (33, "  if I <> W then".to_string(), 12));
    assert!(!e.consumed.contains(&4));
}

#[test]
fn widened_guard_requires_zero_extension_and_word() {
    let mut e = example();
    e.insns[1].raw[1] = 0xc0;
    assert!(matches!(e.attempt_bytefed_if(0), RowVerdict::Next));
    let mut e = example();
    e.ctx.frame_locals.get_mut(&516).unwrap().1 = "byte".into();
    assert!(matches!(e.attempt_bytefed_if(0), RowVerdict::Next));
}
