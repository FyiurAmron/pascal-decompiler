#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01: two Length(S) > 0 guards jump to Done, then
// Done: if S = '' then begin WriteLn('empty'); Exit end;
fn example(shared_goto: bool) -> Engine {
    let mut code = vec![
        0x80, 0xbe, 0, 0xff, 0, 0x76, 2, 0xeb, 9,
        0x80, 0xbe, 0, 0xff, 0, 0x76, 2, 0xeb, 0,
        0x80, 0xbe, 0, 0xff, 0, 0x75, 0x1f,
        0xbf, 0x52, 1, 0x1e, 0x57, 0xbf, 0, 0, 0x0e, 0x57, 0x31, 0xc0, 0x50,
        0x9a, 0x70, 6, 0x11, 0, 0x9a, 0xdd, 5, 0x11, 0, 0x9a, 0x91, 2, 0x11, 0,
        0xe9, 0x8c, 0,
    ];
    code.resize(code.len() + 0x8c, 0x90);
    if shared_goto {
        let target = code.len();
        code[target - 2..].copy_from_slice(&[0xeb, 0]);
        code.push(0x90);
    }
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(256, ("S".into(), "string".into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn shared_search_join_keeps_message_and_exit_in_then_body() {
    let mut engine = example(false);
    assert!(matches!(engine.attempt_local_if(6), RowVerdict::Commit(8)));
    assert_eq!(engine.found.conds[&18], (56, "  if S = '' then".into(), 25));
}

#[test]
fn empty_message_exit_requires_string_and_epilogue() {
    let mut byte = example(false);
    byte.ctx.frame_locals.get_mut(&256).unwrap().1 = "byte".into();
    assert!(matches!(byte.attempt_local_if(6), RowVerdict::Next));

    let mut shared = example(true);
    assert!(matches!(shared.attempt_local_if(6), RowVerdict::Next));
}
