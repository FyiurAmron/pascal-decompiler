#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01: var pad: string; W: Word;
// if W > 0 then UseByte(Byte(W)); W := 0
fn example(kind: &str, low: u8, branch: u8) -> Engine {
    let code = [
        0x83, 0xbe, 0xfe, 0xfe, 0, branch, 8, 0x8a, 0x86, low, 0xfe,
        0x50, 0xe8, 0xd4, 0xff, 0x31, 0xc0, 0x89, 0x86, 0xfe, 0xfe,
    ];
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(258, ("W".into(), kind.into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn unsigned_word_guard_leaves_call_available() {
    let mut e = example("word", 0xfe, 0x76);
    assert!(matches!(e.attempt_local_if(0), RowVerdict::Commit(2)));
    assert_eq!(e.found.conds[&0], (15, "  if W > 0 then".into(), 7));
    assert!((2..5).all(|n| !e.consumed.contains(&n)));
}

#[test]
fn unsigned_word_guard_requires_matching_operand_and_branch() {
    for mut e in [
        example("integer", 0xfe, 0x76),
        example("word", 0xff, 0x76),
        example("word", 0xfe, 0x7e),
    ] {
        assert!(matches!(e.attempt_local_if(0), RowVerdict::Next));
    }
}
