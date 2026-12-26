#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: if S[Length(S)] = ';' then begin ...; Exit; Exit end;
// goto Retry. Shorten the assignments to a NOP and rebase both jumps.
fn example(index_lo: u8) -> Engine {
    let mut code = vec![0x90; 128];
    code.extend_from_slice(&[
        0x8a, 0x86, 0, 0xff, 0x30, 0xe4, 0x8b, 0xf8,
        0x80, 0xbb, index_lo, 0xff, b';', 0x75, 5,
        0x90, 0xeb, 5, 0xeb, 3, 0xe9, 0x69, 0xff,
    ]);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(256, ("S".into(), "string".into()));
    let mut engine = Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false);
    engine.found.flats.insert(0, (128, vec!["  ReadLn(S);".into()]));
    engine
}

#[test]
fn last_char_failure_retries_after_two_exits() {
    let mut e = example(0);
    assert!(matches!(e.attempt_str_idx_cmp(128), RowVerdict::Commit(133)));
    assert_eq!(e.found.conds[&128], (148, "  if S[Length(S)] = ';' then".into(), 143));
    for pos in 134..=136 {
        assert!(matches!(e.attempt_bare_goto(pos), RowVerdict::Commit(n) if n == pos + 1));
    }
    assert_eq!(e.found.gotos[&148], (0, "  goto L0000;".into(), 151));
}

#[test]
fn last_char_requires_matching_string_and_guarded_retry() {
    let mut e = example(1);
    assert!(matches!(e.attempt_str_idx_cmp(128), RowVerdict::Next));
    assert!(matches!(e.attempt_bare_goto(134), RowVerdict::Commit(135)));
    assert!(matches!(e.attempt_bare_goto(135), RowVerdict::Commit(136)));
    assert!(matches!(e.attempt_bare_goto(136), RowVerdict::Next));
}
