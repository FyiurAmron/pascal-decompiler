#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01: if B = 0 then goto Fail; B := 2; goto Finish;
// goto Join; Fail: F; Join: goto Done; B := 3; Done: B := 4; Finish: B := 5;
fn example() -> Engine {
    let code = [
        0x80, 0x3e, 0x50, 0, 0, 0x75, 2, 0xeb, 9, 0xc6, 6, 0x50, 0, 2,
        0xeb, 0x12, 0xeb, 4, 0x0e, 0xe8, 0xcf, 0xff, 0xeb, 5,
        0xc6, 6, 0x50, 0, 3, 0xc6, 6, 0x50, 0, 4, 0xc6, 6, 0x50, 0, 5,
    ];
    let ctx = SpanCtx {
        body_start: 0x1b, body_end: 0x42, spans: vec![0], ..Default::default()
    };
    Engine::new(disassemble_rs(&code, 0x1b, &Default::default()), ctx, false)
}

#[test]
fn adjacent_skip_keeps_call_and_join_separate() {
    let mut e = example();
    assert!(matches!(e.attempt_bare_goto(4), RowVerdict::Commit(5)));
    assert!(matches!(e.attempt_bare_goto(5), RowVerdict::Commit(6)));
    assert_eq!(e.found.gotos[&0x2b], (0x31, "  goto L0031;".into(), 0x2d));
    assert!(!e.consumed.contains(&6));
    assert!(matches!(e.attempt_bare_goto(8), RowVerdict::Commit(9)));
}

#[test]
fn skip_requires_separate_entry_at_start_of_call() {
    let mut e = example();
    assert!(matches!(e.attempt_bare_goto(4), RowVerdict::Commit(5)));
    e.jumpers.remove(&0x2d);
    assert!(matches!(e.attempt_bare_goto(5), RowVerdict::Next));
    let mut e = example();
    assert!(matches!(e.attempt_bare_goto(4), RowVerdict::Commit(5)));
    e.label_addrs.insert(0x2e);
    assert!(matches!(e.attempt_bare_goto(5), RowVerdict::Next));
}
