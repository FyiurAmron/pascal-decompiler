#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: Again: Inc(I); if G = 0 then goto Step; <24 stores>;
// J := 0; repeat Inc(J) until J = 5; Exit; Step: if I <> 7 then goto Again;
fn example() -> Engine {
    let mut code = vec![
        0xfe, 0x46, 0xff, 0x83, 0x3e, 0x50, 0, 0, 0x75, 3, 0xe9, 0x9f, 0,
    ];
    for n in (1..=6).cycle().take(24) {
        code.extend_from_slice(&[0xc7, 6, 0x50, 0, n, 0]);
    }
    code.extend_from_slice(&[
        0xc6, 0x46, 0xfe, 0, 0xfe, 0x46, 0xfe, 0x80, 0x7e, 0xfe, 5, 0x75, 0xf7,
        0xeb, 9, 0x80, 0x7e, 0xff, 7, 0x74, 3, 0xe9, 0x4b, 0xff,
    ]);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
    ctx.frame_locals.insert(2, ("J".into(), "byte".into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn exit_leaves_the_outer_test_available() {
    let mut e = example();
    assert!(matches!(e.attempt_local_repeat(30), RowVerdict::Commit(32)));
    assert!(matches!(e.attempt_bare_goto(32), RowVerdict::Commit(33)));
    assert_eq!(e.found.gotos[&170], (181, "  Exit;".into(), 172));
    assert!(!e.consumed.contains(&33));
    assert_eq!(e.jumpers[&172], vec![10]);
}

#[test]
fn exit_requires_a_recovered_repeat_and_separate_entry() {
    let mut e = example();
    assert!(matches!(e.attempt_bare_goto(32), RowVerdict::Next));
    assert!(matches!(e.attempt_local_repeat(30), RowVerdict::Commit(32)));
    e.jumpers.remove(&172);
    assert!(matches!(e.attempt_bare_goto(32), RowVerdict::Next));
}
