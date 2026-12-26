#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: if F(W, 3) = 7 then begin Q; goto Finish end
// else begin WriteLn('no'); {optional goto Finish} end; goto Next;
// Keep the 1Ch/1Eh skips, with padding before the shared cleanup.
fn diagnostic(exit: bool) -> Engine {
    let mut code = vec![
        0xff, 0x76, 0xfe, 0xb0, 3, 0x50, 0x0e, 0xe8, 0, 0,
        0x3d, 7, 0, 0x75, 8, 0xe8, 0, 0, 0xe9, 149, 0,
        0xeb, if exit { 30 } else { 28 },
        0xbf, 0, 0, 0x1e, 0x57, 0xbf, 0, 0, 0x0e, 0x57, 0x31, 0xc0, 0x50,
    ];
    for n in 1..=3 {
        code.extend([0x9a, n, 0, 0, 0]);
    }
    if exit {
        code.extend([0xeb, 117]);
    }
    code.extend([0xeb, 3, 0xe8, 0, 0]);
    code.resize(171, 0x90);
    let ctx = SpanCtx { body_end: 171, ..Default::default() };
    let mut e = Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false);
    e.found.conds.insert(0, (23, "  if F(W, 3) = 7 then".into(), 15));
    let success = e.by_addr[&18];
    assert!(matches!(e.attempt_bare_goto(success), RowVerdict::Commit(_)));
    e
}

#[test]
fn diagnostic_skip_preserves_cleanup_and_outer_jump() {
    for (exit, join) in [(false, 51), (true, 53)] {
        let mut e = diagnostic(exit);
        let pos = e.by_addr[&21];
        assert!(matches!(e.attempt_bare_goto(pos), RowVerdict::Commit(n) if n == pos + 1));
        assert_eq!(e.found.conds[&0].0, join);
        assert_eq!(e.found.elses[&0], (23, join, 21));
        assert_eq!(e.found.gotos[&18].0, 170);
        assert!(!e.consumed.contains(&e.by_addr[&join]));
    }
}

#[test]
fn diagnostic_rejects_an_entry_into_the_message() {
    let mut e = diagnostic(true);
    e.jumpers.insert(36, vec![170]);
    let pos = e.by_addr[&21];
    assert!(matches!(e.attempt_bare_goto(pos), RowVerdict::Next));
    assert_eq!(e.found.conds[&0].0, 23);
}
