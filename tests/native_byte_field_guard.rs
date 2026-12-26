#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::RecordLayoutMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: T is a one-based array of records (A, B: Byte; C: string[31]).
// A Boolean function with a local string before I, J: Byte puts them at
// BP-259 and BP-260. Both tests load T[I].B and compare AL against J.
fn guard(tail: &[u8]) -> Engine {
    let mut code = vec![
        0x8a, 0x86, 0xfd, 0xfe, 0x30, 0xe4, 0xba, 0x22, 0, 0xf7, 0xe2, 0x8b, 0xf8,
        0x8a, 0x85, 0x31, 0, 0x3a, 0x86, 0xfc, 0xfe,
    ];
    code.extend_from_slice(tail);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.variables.insert(0x52, ("T".into(), "record".into()));
    ctx.record_layouts.insert(0x52, RecordLayoutMirror {
        count: 40, stride: 34, lo: 1, fields: vec![(1, "byte".into(), None)],
    });
    ctx.frame_locals.insert(259, ("I".into(), "byte".into()));
    ctx.frame_locals.insert(260, ("J".into(), "byte".into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn field_comparison_guards_result_and_near_goto() {
    let mut short = guard(&[0x72, 4, 0xc6, 0x46, 0xff, 1, 0x90]);
    assert!(matches!(short.attempt_ifield_byte_if(0), RowVerdict::Commit(8)));
    assert_eq!(short.found.conds[&0], (27, "  if T[I].F0001 >= J then".into(), 23));

    let mut tail = vec![0x73, 3, 0xe9, 0xa5, 0];
    tail.extend([0x90; 166]);
    let mut long = guard(&tail);
    assert!(matches!(long.attempt_ifield_byte_goto(0), RowVerdict::Commit(9)));
    assert_eq!(long.found.gotos[&0], (191, "  if T[I].F0001 < J then goto L00BF;".into(), 26));
}

#[test]
fn field_comparison_requires_matching_byte_operands() {
    let tail = [0x72, 4, 0xc6, 0x46, 0xff, 1, 0x90];
    let mut signed = guard(&tail);
    signed.ctx.frame_locals.get_mut(&260).unwrap().1 = "shortint".into();
    assert!(matches!(signed.attempt_ifield_byte_if(0), RowVerdict::Next));
    let mut relocated = guard(&tail);
    relocated.insns[6].reloc = true;
    assert!(matches!(relocated.attempt_ifield_byte_if(0), RowVerdict::Next));
    let mut unknown = guard(&tail);
    unknown.ctx.record_layouts.clear();
    assert!(matches!(unknown.attempt_ifield_byte_if(0), RowVerdict::Next));
}
