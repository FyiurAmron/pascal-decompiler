#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01: var Pad: string; W: Word;
// if W = 11 then F('abc', A, B); if W = 12 then F('def', A, B);
fn guards() -> Engine {
    let mut code = Vec::new();
    for (value, literal) in [(11, 0), (12, 4)] {
        code.extend_from_slice(&[
            0x83, 0xbe, 0xfe, 0xfe, value, 0x75, 0x14,
            0xbf, literal, 0, 0x0e, 0x57, 0xbf, 0x50, 0, 0x1e, 0x57,
            0xbf, 0x51, 0, 0x1e, 0x57, 0x9a, 0, 0, 8, 0,
        ]);
    }
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(258, ("W".into(), "word".into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn each_call_has_its_own_word_guard() {
    let mut e = guards();
    assert!(matches!(e.attempt_local_if(0), RowVerdict::Commit(2)));
    assert!(matches!(e.attempt_local_if(12), RowVerdict::Commit(14)));
    assert_eq!(e.found.conds[&0], (27, "  if W = 11 then".into(), 7));
    assert_eq!(e.found.conds[&27], (54, "  if W = 12 then".into(), 34));
    assert_eq!(e.consumed.len(), 4);
}

#[test]
fn deep_call_guard_requires_word_and_nonnegative_immediate() {
    let mut e = guards();
    e.ctx.frame_locals.get_mut(&258).unwrap().1 = "byte".into();
    assert!(matches!(e.attempt_local_if(0), RowVerdict::Next));
    let mut e = guards();
    e.insns[0].raw[4] = 0xff;
    assert!(matches!(e.attempt_local_if(0), RowVerdict::Next));
    let mut e = guards();
    e.insns[11].raw[0] = 0xea;
    assert!(matches!(e.attempt_local_if(0), RowVerdict::Next));
}
