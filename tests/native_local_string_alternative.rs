#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01, TPD17C6: both equalities enter the body, which can
// Exit before the repeat test. Shorten the body but keep a near jump.
fn example() -> Engine {
    let mut code = vec![
        0x8a, 0x86, 0xff, 0xfd, 0x30, 0xe4, 0x3b, 0x86, 0xf2, 0xfd, 0x74, 22,
        0x8d, 0xbe, 0xf2, 0xfb, 0x16, 0x57, 0x8d, 0xbe, 0xf2, 0xf6, 0x16, 0x57,
        0x9a, 0x20, 0, 7, 0, 0x74, 3, 0xe9, 160, 0,
    ];
    code.resize(192, 0x90);
    code.extend_from_slice(&[0xeb, 1, 0x90]);
    let mut ctx = SpanCtx { body_end: 195, system_seg: Some(7), ..Default::default() };
    ctx.frame_locals.insert(513, ("I".into(), "byte".into()));
    ctx.frame_locals.insert(526, ("N".into(), "word".into()));
    ctx.frame_locals.insert(1038, ("S".into(), "string".into()));
    ctx.frame_locals.insert(2318, ("T".into(), "string".into()));
    let mut engine = Engine::new(disassemble_rs(&code, 0, &[27].into()), ctx, false);
    engine.helper_names.insert(0x20, "str_eq".into());
    engine
}

#[test]
fn shared_equalities_guard_the_long_body() {
    let mut engine = example();
    assert_eq!(engine.attempt_bytefed_if(0), RowVerdict::Commit(13));
    assert_eq!(engine.found.conds[&0], (194, "  if (I = N) or (S = T) then".into(), 34));
}

#[test]
fn preserve_the_numeric_guard_when_string_evidence_is_missing() {
    let mut engine = example();
    engine.ctx.frame_locals.swap_remove(&2318);
    assert_eq!(engine.attempt_bytefed_if(0), RowVerdict::Commit(4));
    assert_eq!(engine.found.conds[&0], (34, "  if I <> N then".into(), 12));
}
