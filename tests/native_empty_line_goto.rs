#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn scan(previous_target: u8) -> Engine {
    // TPC 7.01: repeat ReadLn(Line); if Line = '' then goto Done;
    // WriteLn(Line) until Line = '@'. Keep the exact empty test and
    // short jump, replacing the surrounding I/O with padding.
    let mut code = vec![
        0xeb, previous_target - 2, 0x80, 0xbe, 0, 0xfe, 0, 0x75, 2, 0xeb, 0x2f,
    ];
    code.resize(59, 0x90);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(512, ("Line".into(), "string".into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn empty_line_jumps_to_shared_exit() {
    let mut engine = scan(58);
    assert!(matches!(engine.attempt_str_eq_local(1), RowVerdict::Commit(4)));
    assert_eq!(engine.found.gotos[&2], (58, "  if Line = '' then goto L003A;".into(), 11));
}

#[test]
fn empty_line_requires_shared_target_and_named_string() {
    let mut missing = scan(58);
    missing.ctx.frame_locals.clear();
    let mut split = scan(58);
    split.label_addrs.insert(9);
    for mut engine in [scan(11), split, missing] {
        let _ = engine.attempt_str_eq_local(1);
        assert!(!engine.found.gotos.contains_key(&2));
    }
}
