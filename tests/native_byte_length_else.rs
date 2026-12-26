#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: for I := 1 to Length(S) do
//   if I < Length(S) then Write(S[I]) else WriteLn(S[I])
fn example() -> Engine {
    let mut code = vec![0x8a, 0x86, 0xff, 0xfe, 0x3a, 0x86, 0, 0xff, 0x73, 0x26];
    let write = |finish| [
        0xbf, 0x52, 1, 0x1e, 0x57, 0x8a, 0x86, 0xff, 0xfe, 0x30, 0xe4, 0x8b,
        0xf8, 0x8a, 0x83, 0, 0xff, 0x50, 0x31, 0xc0, 0x50, 0x9a, 0x7b, 6, 13,
        0, 0x9a, finish, 5, 13, 0, 0x9a, 0x91, 2, 13, 0,
    ];
    code.extend(write(0xfe));
    code.extend([0xeb, 0x24]);
    code.extend(write(0xdd));
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(257, ("I".into(), "byte".into()));
    ctx.param_temps.insert(256, "S".into());
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn live_length_selects_output_arm() {
    let mut e = example();
    assert!(matches!(e.attempt_if_else_near(0), RowVerdict::Commit(3)));
    assert_eq!(e.found.conds[&0], (84, "  if I < Length(S) then".to_string(), 10));
    assert_eq!(e.found.elses[&0], (48, 84, 46));
    assert_eq!(e.consumed.len(), 4);
}

#[test]
fn length_requires_string_and_private_branch() {
    let mut e = example();
    e.ctx.param_temps.clear();
    e.ctx.frame_locals.insert(256, ("Limit".into(), "byte".into()));
    assert!(matches!(e.attempt_if_else_near(0), RowVerdict::Next));
    let mut e = example();
    e.jumpers.entry(48).or_default().push(123);
    assert!(matches!(e.attempt_if_else_near(0), RowVerdict::Next));
}
