#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::RecordLayoutMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01: T: array[1..20] of record A,B,C: Integer; S: string[8] end;
// local I: Byte; T[I].A := 20 * T[I].B.
fn product() -> Engine {
    let index = [0x8a, 0x46, 0xff, 0x30, 0xe4, 0xba, 15, 0, 0xf7, 0xe2, 0x8b, 0xf8];
    let mut code = index.to_vec();
    code.extend_from_slice(&[0xb8, 20, 0, 0xf7, 0xa5, 0x43, 0, 0x8b, 0xc8]);
    code.extend_from_slice(&index);
    code.extend_from_slice(&[0x89, 0x8d, 0x41, 0]);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
    ctx.variables.insert(0x50, ("T".into(), "record".into()));
    ctx.record_layouts.insert(0x50, RecordLayoutMirror {
        count: 20, stride: 15, lo: 1,
        fields: vec![(0, "integer".into(), None), (2, "integer".into(), None)],
    });
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn product_recomputes_destination_index() {
    let mut engine = product();
    assert!(matches!(engine.attempt_ifield_word_read(0), RowVerdict::Commit(14)));
    assert_eq!(engine.found.flats[&0], (37, vec!["  T[I].F0000 := 20 * T[I].F0002;".to_string()]));
}

#[test]
fn product_requires_matching_index_and_integer_fields() {
    let mut changed = product();
    changed.insns[8].raw[2] = 0xfe;
    assert!(matches!(changed.attempt_ifield_word_read(0), RowVerdict::Next));
    let mut unsigned = product();
    unsigned.ctx.record_layouts.get_mut(&0x50).unwrap().fields[0].1 = "word".into();
    assert!(matches!(unsigned.attempt_ifield_word_read(0), RowVerdict::Next));
    let mut entered = product();
    entered.jumpers.insert(entered.insns[7].addr, vec![100]);
    assert!(matches!(entered.attempt_ifield_word_read(0), RowVerdict::Next));
}
