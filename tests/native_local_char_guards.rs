#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: nested character tests share a join at the next comparison.
// Each Delete(S, 1, 1) can change the character tested there.
fn guards() -> Engine {
    let delete = [
        0x8d, 0xbe, 0, 0xff, 0x16, 0x57, 0xb8, 1, 0, 0x50,
        0xb8, 1, 0, 0x50, 0x9a, 0x41, 6, 7, 0,
    ];
    let mut code = vec![
        0x80, 0xbe, 1, 0xff, b'-', 0x74, 26,
        0x80, 0xbe, 1, 0xff, b'^', 0x75, 19,
    ];
    code.extend(delete);
    code.extend([0x80, 0xbe, 1, 0xff, b'-', 0x75, 19]);
    code.extend(delete);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(256, ("S".into(), "string".into()));
    Engine::new(disassemble_rs(&code, 0, &[31, 57].into()), ctx, false)
}

#[test]
fn first_char_is_reloaded_after_conditional_delete() {
    let mut e = guards();
    for (pos, addr, join, condition) in [
        (0, 0, 33, "S[1] <> '-'"),
        (2, 7, 33, "S[1] = '^'"),
        (12, 33, 59, "S[1] = '-'"),
    ] {
        assert!(matches!(e.attempt_local_if(pos), RowVerdict::Commit(stop) if stop == pos + 2));
        assert_eq!(e.found.conds[&addr], (join, format!("  if {condition} then"), addr + 7));
    }
}

#[test]
fn first_char_needs_a_string_with_room_for_one_char() {
    let mut e = guards();
    e.ctx.frame_caps.insert(256, 0);
    assert!(matches!(e.attempt_local_if(0), RowVerdict::Next));
    e.ctx.frame_caps.clear();
    e.ctx.frame_locals.insert(256, ("W".into(), "word".into()));
    assert!(matches!(e.attempt_local_if(0), RowVerdict::Next));
}
