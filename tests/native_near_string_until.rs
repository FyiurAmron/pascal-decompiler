#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01, local string S, repeat N one-byte instructions
// until S = '@'. N=110 ends in 75 80; N=111 in 74 03 E9 7C FF.
// The near jump starts at N+18, and its displacement is relative to N+21.
fn example(n: usize, tail: &[u8]) -> Engine {
    let mut code = vec![0x90; n];
    code.extend([
        0x8d, 0xbe, 0x00, 0xff, 0x16, 0x57, 0xbf, 0x40, 0, 0x0e, 0x57,
        0x9a, 0x8a, 5, 0x0c, 0,
    ]);
    code.extend_from_slice(tail);
    code.push(0x90);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(256, ("S".into(), "string".into()));
    ctx.record_text.insert(0x40, b"@".to_vec());
    let mut engine = Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false);
    engine.helper_names.insert(0x58a, "str_eq".into());
    engine
}

#[test]
fn local_string_until_changes_encoding_beyond_minus_128() {
    let mut short = example(110, &[0x75, 0x80]);
    assert!(matches!(short.attempt_str_repeat(110), RowVerdict::Commit(118)));
    assert_eq!(short.found.repeats[&110], (0, 128, "  until S = '@';".into()));
    for (n, branch, disp, op) in [(111, 0x74, 0x7c, "="), (115, 0x74, 0x78, "="),
                                  (116, 0x75, 0x77, "<>")] {
        let mut engine = example(n, &[branch, 3, 0xe9, disp, 0xff]);
        let pos = n as i64;
        assert!(matches!(engine.attempt_str_eq_local_far(pos),
            RowVerdict::Commit(stop) if stop == pos + 9));
        assert_eq!(engine.found.repeats[&pos], (0, pos + 21, format!("  until S {op} '@';")));
    }
}

#[test]
fn reject_shortenable_or_entered_near_jump() {
    let mut fits = example(110, &[0x74, 3, 0xe9, 0x7d, 0xff]);
    assert!(matches!(fits.attempt_str_eq_local_far(110), RowVerdict::Next));
    let mut entered = example(111, &[0x74, 3, 0xe9, 0x7c, 0xff]);
    entered.jumpers.insert(129, vec![1]);
    assert!(matches!(entered.attempt_str_eq_local_far(111), RowVerdict::Next));
}
