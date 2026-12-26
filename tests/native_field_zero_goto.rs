#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::RecordLayoutMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: if (T[I].A = 0) and (T[I].B = 0) then begin
//   T[I].A := 0; T[I].B := T[J].A; I := 0; goto Again end.
// Retain the two short skips and rebase the long goto over a NOP prefix.
fn example() -> Engine {
    let mut code = vec![0x90; 64];
    let index = |depth| [0x8a, 0x86, depth, 0xfe, 0x30, 0xe4, 0x8b, 0xf8, 0xd1, 0xe7, 0xd1, 0xe7];
    for (field, skip) in [(0x50, 0x4d), (0x52, 0x3a)] {
        code.extend(index(0xff));
        code.extend([0x83, 0xbd, field, 0, 0, 0x75, skip]);
    }
    code.extend(index(0xff));
    code.extend([0x31, 0xc0, 0x89, 0x85, 0x50, 0]);
    code.extend(index(0xfe));
    code.extend([0x8b, 0x95, 0x50, 0]);
    code.extend(index(0xff));
    code.extend([0x89, 0x95, 0x52, 0, 0xc6, 0x86, 0xff, 0xfe, 0, 0xe9, 0x60, 0xff, 0x90]);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.variables.insert(0x50, ("T".into(), "record".into()));
    ctx.record_layouts.insert(0x50, RecordLayoutMirror {
        count: 9, stride: 4, lo: 0,
        fields: vec![(0, "integer".into(), None), (2, "integer".into(), None)],
    });
    ctx.frame_locals.insert(257, ("I".into(), "byte".into()));
    ctx.frame_locals.insert(258, ("J".into(), "byte".into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn paired_zero_tests_consume_only_the_header() {
    let mut engine = example();
    assert!(matches!(engine.attempt_ifield_word_if(64), RowVerdict::Commit(78)));
    assert_eq!(engine.found.conds[&64],
        (160, "  if (T[I].F0000 = 0) and (T[I].F0002 = 0) then".into(), 102));
    assert_eq!(engine.consumed.len(), 14);
}

#[test]
fn paired_zero_tests_require_a_private_body_and_common_join() {
    let mut engine = example();
    engine.jumpers.insert(102, vec![1]);
    assert!(matches!(engine.attempt_ifield_word_if(64), RowVerdict::Next));
    let mut engine = example();
    engine.insns[77].branch_target = Some(159);
    assert!(matches!(engine.attempt_ifield_word_if(64), RowVerdict::Next));
}
