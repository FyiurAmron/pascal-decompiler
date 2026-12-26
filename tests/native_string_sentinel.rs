#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01 TPD0D57: first-character Break immediately before a
// local string comparison. Rebase the frame, literal and helper.
fn repeat(cell: u8, distance: u8) -> Engine {
    let code = [
        0x90, 0x80, 0xbe, cell, 0xfe, b'{', 0x75, 2, 0xeb, distance,
        0x8d, 0xbe, 0x00, 0xfe, 0x16, 0x57, 0xbf, 0x40, 0, 0x0e, 0x57,
        0x9a, 0x80, 0, 0x10, 0, 0x75, 0xe4, 0x90,
    ];
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(512, ("Line".into(), "string".into()));
    ctx.record_text.insert(0x40, b"done".to_vec());
    let mut engine = Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false);
    engine.helper_names.insert(0x80, "str_eq".into());
    engine
}

#[test]
fn sentinel_preserves_the_until_comparison() {
    let mut engine = repeat(1, 18);
    assert!(matches!(engine.attempt_str_repeat(4), RowVerdict::Commit(12)));
    assert_eq!(engine.found.flats[&1], (10, vec!["  if Line[1] = '{' then Break;".into()]));
    assert_eq!(engine.found.repeats[&10], (0, 28, "  until Line = 'done';".into()));
}

#[test]
fn sentinel_requires_first_character_private_jump_and_loop_end() {
    let mut entered = repeat(1, 18);
    entered.jumpers.insert(8, vec![0]);
    for mut engine in [repeat(2, 18), repeat(1, 19), entered] {
        assert!(matches!(engine.attempt_str_repeat(4), RowVerdict::Commit(12)));
        assert!(engine.found.flats.is_empty());
    }
}
