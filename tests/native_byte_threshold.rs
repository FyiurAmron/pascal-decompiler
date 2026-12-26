#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: if I >= 201 then P(T[I - 200], 3, 2, D) else P(S, 1, 2, D).
// The two argument sequences stay available to the call renderer.
fn example(second: u8) -> Engine {
    let code = [
        0x80, 0xbe, 0xff, 0xfd, 201, 0x72, 42,
        0x8a, 0x86, 0xff, 0xfd, 0x30, 0xe4, 0x2d, 200, 0, 0xba, 31, 0, 0xf7, 0xe2,
        0x8b, 0xf8, 0x81, 0xc7, 0, 4, 0x1e, 0x57, 0xb8, 3, 0, 0x50, 0xb0, 2, 0x50,
        0x8d, 0xbe, 0xf2, 0xfa, 0x16, 0x57, 0x9a, 1, 0, 2, 0, 0xeb, 24,
        0x8d, 0xbe, 0xf2, 0xf7, 0x16, 0x57, 0xb8, 1, 0, 0x50, 0xb0, 2, 0x50,
        0x8d, 0xbe, 0xf2, 0xfa, 0x16, 0x57, 0x9a, second, 0, 2, 0, 0x90,
    ];
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(513, ("I".into(), "byte".into()));
    Engine::new(disassemble_rs(&code, 0, &[45, 71].into()), ctx, false)
}

#[test]
fn unsigned_threshold_selects_call_arguments() {
    let mut engine = example(1);
    assert!(matches!(engine.attempt_local_if(0), RowVerdict::Commit(2)));
    assert_eq!(engine.found.conds[&0], (73, "  if I >= 201 then".into(), 7));
    assert_eq!(engine.found.elses[&0], (49, 73, 47));
    assert_eq!(engine.consumed.len(), 3);
}

#[test]
fn threshold_requires_private_arms_and_matching_calls() {
    let mut entered = example(1);
    entered.jumpers.get_mut(&49).unwrap().push(73);
    for mut engine in [entered, example(3)] {
        assert!(matches!(engine.attempt_local_if(0), RowVerdict::Next));
        assert!(engine.found.elses.is_empty());
    }
}
