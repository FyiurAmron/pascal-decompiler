#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01, two value strings, a string local and a Byte flag:
// if F <> 0 then begin Check := True; Exit end; Check := False
fn example() -> Engine {
    let code = [
        0x80, 0xbe, 0xfd, 0xfc, 0x00, 0x74, 0x06,
        0xc6, 0x46, 0xff, 0x01, 0xeb, 0x04, 0xc6, 0x46, 0xff, 0x00,
    ];
    let mut ctx = SpanCtx {
        body_end: code.len() as i64,
        bundle_rows: true,
        spans: vec![0],
        funct: Some("Boolean".into()),
        ..Default::default()
    };
    ctx.entries.entry(0).or_default().insert(0, "Check".into());
    ctx.frame_locals.insert(771, ("F".into(), "byte".into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn boolean_result_with_exit_and_fallback() {
    let mut engine = example();
    assert!(matches!(engine.attempt_local_if(0), RowVerdict::Commit(2)));
    assert_eq!(engine.found.conds[&0], (13, "  if F <> 0 then".into(), 7));
    assert!(matches!(engine.attempt_byte_const(2), RowVerdict::Commit(3)));
    assert!(matches!(engine.attempt_byte_const(4), RowVerdict::Commit(5)));
    assert_eq!(engine.found.flats[&7].1, vec!["  Check := True;"]);
    assert_eq!(engine.found.flats[&13].1, vec!["  Check := False;"]);
}

#[test]
fn boolean_result_requires_a_free_slot_and_canonical_value() {
    let mut engine = example();
    engine.ctx.funct = Some("Byte".into());
    assert!(matches!(engine.attempt_byte_const(2), RowVerdict::Commit(3)));
    assert_eq!(engine.found.flats[&7].1, vec!["  Check := 1;"]);
    let mut engine = example();
    engine.ctx.funct = Some("Word".into());
    assert!(matches!(engine.attempt_byte_const(2), RowVerdict::Skip));
    let mut engine = example();
    engine.insns[2].raw[3] = 2;
    assert!(matches!(engine.attempt_byte_const(2), RowVerdict::Skip));
    let mut engine = example();
    engine.ctx.frame_locals.insert(1, ("Local".into(), "byte".into()));
    assert!(matches!(engine.attempt_byte_const(2), RowVerdict::Commit(3)));
    assert_eq!(engine.found.flats[&7].1, vec!["  Local := 1;"]);
}
