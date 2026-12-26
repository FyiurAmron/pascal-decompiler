#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn guard() -> Engine {
    // TPC 7.01: Scan(S: string), Pad: LongInt, I: Integer, inside
    // for I := 1 to Length(S) do begin if S[I] <> ';' then goto Done;
    // twenty WriteLn(I) statements precede Done at the loop latch.
    let mut code = vec![
        0x8b, 0xbe, 0xfa, 0xfe, 0x80, 0xbb, 0x00, 0xff, 0x3b, 0x74, 3, 0xe9, 0x58, 2,
    ];
    code.resize(0x267, 0x90);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(262, ("I".into(), "integer".into()));
    ctx.param_temps.insert(256, "S".into());
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn indexed_frame_character_skips_long_jump_on_equality() {
    let mut engine = guard();
    assert!(matches!(engine.attempt_byte_table_goto(0), RowVerdict::Commit(4)));
    assert_eq!(engine.found.gotos[&0], (0x266, "  if S[I] <> ';' then goto L0266;".into(), 14));
}

#[test]
fn indexed_frame_character_requires_named_string_and_intact_guard() {
    let mut missing = guard();
    missing.ctx.param_temps.clear();
    assert!(matches!(missing.attempt_byte_table_goto(0), RowVerdict::Next));
    let mut split = guard();
    split.jumpers.insert(4, vec![100]);
    assert!(matches!(split.attempt_byte_table_goto(0), RowVerdict::Next));
    let mut narrow = guard();
    narrow.ctx.frame_locals.get_mut(&262).unwrap().1 = "byte".into();
    assert!(matches!(narrow.attempt_byte_table_goto(0), RowVerdict::Next));
}
