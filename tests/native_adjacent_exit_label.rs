#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: goto Update; goto Leave; Inc(X); Leave: Exit; Update: X := X - 4.
fn example(first_disp: u8, exit_disp: u8) -> Engine {
    let code = [
        0xeb, first_disp, 0xeb, 4, 0xff, 6, 0x50, 0, 0xeb, exit_disp,
        0xa1, 0x50, 0, 0x2d, 4, 0, 0xa3, 0x50, 0,
    ];
    let ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn second_jump_lands_on_exit_skipped_by_first() {
    let mut e = example(8, 9);
    assert!(matches!(e.attempt_bare_goto(1), RowVerdict::Next));
    assert!(matches!(e.attempt_bare_goto(0), RowVerdict::Commit(1)));
    assert!(matches!(e.attempt_bare_goto(1), RowVerdict::Commit(2)));
    assert_eq!(e.found.gotos[&2], (8, "  goto L0008;".into(), 4));
    assert!(matches!(e.attempt_bare_goto(3), RowVerdict::Commit(4)));
    assert_eq!(e.found.gotos[&8], (19, "  Exit;".into(), 10));
}

#[test]
fn adjacent_transfers_require_the_exact_exit_boundary() {
    for mut e in [example(11, 9), example(8, 6)] {
        assert!(matches!(e.attempt_bare_goto(0), RowVerdict::Commit(1)));
        assert!(matches!(e.attempt_bare_goto(1), RowVerdict::Next));
    }
}
