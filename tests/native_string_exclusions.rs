#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: if Length(S) = 0 then goto Done; followed by an if/else
// assigning 1 or 2 to a global Byte, and Inc on the same variable.
fn guard(change: impl FnOnce(&mut [u8])) -> Engine {
    let mut code = [
        0x80, 0xbe, 0, 0xff, 0, 0x75, 2, 0xeb, 37,
        0x80, 0xbe, 1, 0xff, b'+', 0x74, 21,
        0x80, 0xbe, 1, 0xff, b'-', 0x74, 14,
        0x80, 0xbe, 0, 0xff, 0, 0x74, 7,
        0xc6, 6, 0x50, 0, 1, 0xeb, 5,
        0xc6, 6, 0x50, 0, 2, 0xfe, 6, 0x50, 0,
    ];
    change(&mut code);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(256, ("S".into(), "string".into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn exclusions_keep_the_initial_escape_separate() {
    let mut e = guard(|_| {});
    assert!(matches!(e.attempt_far_and(3), RowVerdict::Commit(9)));
    assert_eq!(e.found.conds[&9], (42,
        "  if (S[1] <> '+') and (S[1] <> '-') and (Length(S) <> 0) then".into(), 30));
    assert_eq!(e.found.elses[&9], (37, 42, 35));
    assert!((0..3).all(|p| !e.consumed.contains(&p)));
}

#[test]
fn exclusions_require_one_string_and_one_alternative() {
    for (index, value) in [(18, 2), (22, 19), (27, 1), (6, 9)] {
        let mut e = guard(|code| code[index] = value);
        assert!(matches!(e.attempt_far_and(3), RowVerdict::Next));
    }
}
