#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01, G: Integer; Pad: string; F: Byte;
// if F <> 0 then begin if G >= 130 then G := G - 130 else Fail end
// else G := G - 10;  Fail is a procedure in a separate unit.
fn example() -> Engine {
    let code = [
        0x80, 0xbe, 0xff, 0xfe, 0, 0x74, 0x1a, 0x81, 0x3e, 0x50, 0, 0x82, 0, 0x7c, 0x0b,
        0xa1, 0x50, 0, 0x2d, 0x82, 0, 0xa3, 0x50, 0, 0xeb, 5, 0x9a, 0, 0, 6, 0,
        0xeb, 9, 0xa1, 0x50, 0, 0x2d, 10, 0, 0xa3, 0x50, 0, 0x90,
    ];
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(257, ("F".into(), "byte".into()));
    ctx.variables.insert(0x50, ("G".into(), "integer".into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn nested_threshold_keeps_separate_failure_arms() {
    let mut e = example();
    assert!(matches!(e.attempt_local_if(0), RowVerdict::Commit(2)));
    assert_eq!(e.found.conds[&0], (42, "  if F <> 0 then".into(), 7));
    assert_eq!(e.found.elses[&0], (33, 42, 31));
    assert!(matches!(e.attempt_if_else_near(2), RowVerdict::Commit(4)));
    assert_eq!(e.found.elses[&7], (26, 31, 24));
    assert!(!e.consumed.contains(&8));
}

#[test]
fn nested_threshold_rejects_shared_or_redirected_skips() {
    let mut shared = example();
    shared.jumpers.get_mut(&31).unwrap().push(42);
    let mut redirected = example();
    redirected.insns[7].branch_target = Some(42);
    let mut missing = example();
    missing.insns[8].far_call = None;
    for mut e in [shared, redirected, missing] {
        e.attempt_local_if(0);
        assert!(e.found.elses.is_empty());
        assert!(!e.consumed.contains(&9));
    }
}
