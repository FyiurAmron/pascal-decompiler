#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn dispatch(skip: u8, distance: u8) -> Engine {
    // TPC 7.01: Trim(S, S); if S = '' then goto Done;
    // Substitute NOPs for the skipped WriteLn calls.
    let mut code = vec![
        0x8d, 0xbe, 0, 0xff, 0x16, 0x57, 0x8d, 0xbe, 0, 0xff, 0x16, 0x57,
        0xe8, 0x8b, 0xff, 0x80, 0xbe, 0, 0xff, 0, 0x75, skip, 0xe9, distance, 0,
    ];
    code.resize(258, 0x90);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.param_temps.insert(256, "S".into());
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn empty_goto_reads_the_copy_after_an_aliased_call() {
    let mut e = dispatch(3, 232);
    assert!(matches!(e.attempt_goto(7), RowVerdict::Commit(10)));
    assert_eq!(e.found.gotos[&15], (257, "  if S = '' then goto L0101;".into(), 25));
}

#[test]
fn empty_goto_requires_a_known_copy_and_complete_near_jump() {
    let mut e = dispatch(3, 232);
    e.ctx.param_temps.clear();
    assert!(matches!(e.attempt_goto(7), RowVerdict::Next));
    assert!(matches!(dispatch(2, 232).attempt_goto(7), RowVerdict::Next));
    assert!(matches!(dispatch(3, 30).attempt_goto(7), RowVerdict::Next));
}
