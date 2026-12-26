#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01: if G < 0 then begin Show(S); goto Done end;
// 32 Inc(G) statements; if G = 0 then goto Done; Inc(G); Done: Dec(G).
fn guard(shared: bool) -> Engine {
    let mut code = vec![
        0x83, 0x3e, 0x50, 0, 0, 0x7d, 12, 0x8d, 0xbe, 0xf8, 0xfe,
        0x16, 0x57, 0xe8, 0xbc, 0xff, 0xe9, 0x8d, 0,
    ];
    code.extend([0xff, 6, 0x50, 0].repeat(32));
    code.extend([0x83, 0x3e, 0x50, 0, 0, 0x75, 2, 0xeb, if shared { 4 } else { 0 }]);
    code.extend([0xff, 6, 0x50, 0, 0xff, 0x0e, 0x50, 0]);
    let mut ctx = SpanCtx { body_start: 52, body_end: 52 + code.len() as i64,
        spans: vec![0], ..Default::default() };
    ctx.variables.insert(0x50, ("G".into(), "integer".into()));
    ctx.frame_locals.insert(264, ("S".into(), "string".into()));
    Engine::new(disassemble_rs(&code, 52, &Default::default()), ctx, false)
}

#[test]
fn negative_guard_preserves_call_and_shared_goto() {
    let mut engine = guard(true);
    assert!(matches!(engine.attempt_num_if(0), RowVerdict::Commit(2)));
    assert_eq!(engine.found.conds[&52], (71, "  if G < 0 then".to_string(), 59));
    assert!(!engine.consumed.contains(&5) && !engine.consumed.contains(&6));
}

#[test]
fn decline_private_else_tail_or_untyped_argument() {
    assert!(matches!(guard(false).attempt_num_if(0), RowVerdict::Next));
    let mut engine = guard(true);
    engine.ctx.frame_locals.clear();
    assert!(matches!(engine.attempt_num_if(0), RowVerdict::Next));
}
