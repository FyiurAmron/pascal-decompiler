#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01, OTCHLAN 0000:19BC: the near jump skips the reset
// and reaches the epilogue. Replace intervening work with NOPs.
fn counter(displacement: u8) -> Engine {
    let mut code = vec![0x83, 0x7e, 0xa6, 4, 0x75, 3, 0xe9, displacement, 0];
    code.resize(214, 0x90);
    code.extend_from_slice(&[0x31, 0xc0, 0x89, 0x46, 0xa6]);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(90, ("Count".into(), "word".into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn counter_exit_leaves_the_reset_on_fallthrough() {
    let mut engine = counter(210);
    assert!(matches!(engine.attempt_local_if(0), RowVerdict::Commit(3)));
    assert_eq!(engine.found.gotos[&0], (219, "  if Count = 4 then Exit;".into(), 9));
    assert_eq!(engine.consumed.len(), 3);
}

#[test]
fn counter_jump_to_reset_is_still_a_goto() {
    let mut engine = counter(205);
    assert!(matches!(engine.attempt_local_if(0), RowVerdict::Commit(3)));
    assert_eq!(engine.found.gotos[&0].1, "  if Count = 4 then goto L00D6;");
}
