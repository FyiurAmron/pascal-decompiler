#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01, with a deep local Byte I and 24 assignments between Top
// and the test to force both backward transfers beyond short range.
fn loop_tail() -> Engine {
    let mut code = vec![
        0xc7, 6, 0x50, 0, 1, 0, // Again: X := 1
        0x83, 0x3e, 0x50, 0, 0, 0x75, 3, 0xe9, 0xa5, 0, // if X = 0 then goto Retry
        0xc6, 0x86, 0xff, 0xfe, 1, // I := 1
        0xfe, 0x86, 0xff, 0xfe, // Top: Inc(I)
    ];
    for n in 1..=24 {
        code.extend([0xc7, 6, 0x50, 0, n, 0]);
    }
    code.extend([
        0x80, 0xbe, 0xff, 0xfe, 8, 0x74, 3, 0xe9, 0x62, 0xff, // if I <> 8 then goto Top
        0xeb, 9, 0xe9, 0x48, 0xff, // goto Done; Retry: goto Again
        0xc7, 6, 0x50, 0, 2, 0, 0xc7, 6, 0x50, 0, 3, 0, // X := 2; Done: X := 3
    ]);
    let mut ctx = SpanCtx { body_start: 15, body_end: 15 + code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(257, ("I".into(), "byte".into()));
    let mut engine = Engine::new(disassemble_rs(&code, 15, &Default::default()), ctx, false);
    engine.found.flats.insert(15, (21, vec!["  X := 1;".into()]));
    engine.found.flats.insert(36, (40, vec!["  Inc(I);".into()]));
    assert_eq!(engine.attempt_local_if(30), RowVerdict::Commit(33));
    engine
}

#[test]
fn separately_targeted_retry_keeps_both_gotos() {
    let mut engine = loop_tail();
    assert_eq!(engine.attempt_bare_goto(33), RowVerdict::Commit(35));
    assert_eq!(engine.found.gotos[&0xc2], (0xcd, "  goto L00CD;".into(), 0xc4));
    assert_eq!(engine.found.gotos[&0xc4], (15, "  goto L000F;".into(), 0xc7));
}

#[test]
fn requires_an_independent_retry_entry_and_both_available_jumps() {
    let mut engine = loop_tail();
    engine.jumpers.remove(&0xc4);
    assert_eq!(engine.attempt_bare_goto(33), RowVerdict::Next);
    let mut engine = loop_tail();
    engine.consumed.insert(34);
    assert_eq!(engine.attempt_bare_goto(33), RowVerdict::Next);
}
