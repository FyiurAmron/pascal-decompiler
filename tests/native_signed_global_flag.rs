#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01: the final case arm's signed guard and result store
// share the preceding arm's exit. The local remains declared Word.
fn sample(branch: u8, skip: u8, kind: &str) -> Engine {
    let code = [
        0xeb, 13, 0xa1, 0x50, 0, 0x3b, 0x86, 0xe6, 0xfe,
        branch, skip, 0xc6, 0x46, 0xff, 1,
    ];
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.variables.insert(0x50, ("Total".into(), "integer".into()));
    ctx.frame_locals.insert(282, ("Limit".into(), kind.into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn signed_flag_guard_keeps_shared_exit() {
    let mut engine = sample(0x7c, 4, "word");
    assert!(matches!(engine.attempt_num_if(1), RowVerdict::Commit(4)));
    assert_eq!(engine.found.conds[&2], (15, "  if Total >= Integer(Limit) then".into(), 11));
    assert!(!engine.consumed.contains(&4));
    for mut bad in [sample(0x72, 4, "word"), sample(0x7c, 3, "word"), sample(0x7c, 4, "byte")] {
        assert!(matches!(bad.attempt_num_if(1), RowVerdict::Next));
    }
}
