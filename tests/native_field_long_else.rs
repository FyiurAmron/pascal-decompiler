#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::{ParamSlotMirror, RecordLayoutMirror};
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: if Rows[I].X <= Limit then Rows[I].Flag := 1 else
// Rows[I].Flag := 0. One-based array of 34-byte records at DS:1022h.
fn example() -> Engine {
    let index = [0x8a, 0x46, 0xff, 0x30, 0xe4, 0xba, 34, 0, 0xf7, 0xe2, 0x8b, 0xf8];
    let mut code = index.to_vec();
    code.extend([
        0x8a, 0x85, 0, 0x10, 0x30, 0xe4, 0x31, 0xd2, 0x3b, 0x56, 8,
        0x7c, 7, 0x7f, 24, 0x3b, 0x46, 6, 0x77, 19,
    ]);
    code.extend(index);
    code.extend([0xc6, 0x85, 33, 0x10, 1, 0xeb, 17]);
    code.extend(index);
    code.extend([0xc6, 0x85, 33, 0x10, 0]);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.slots.push(ParamSlotMirror {
        offset: 6, size: 4, typename: "LongInt".into(), capacity: None,
        is_var: false, is_link: false, is_result: false,
    });
    ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
    ctx.variables.insert(0x1022, ("Rows".into(), "record".into()));
    ctx.record_layouts.insert(0x1022, RecordLayoutMirror {
        count: 40, stride: 34, lo: 1,
        fields: vec![(0, "byte".into(), None), (33, "byte".into(), None)],
    });
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn widened_field_uses_signed_high_unsigned_low_and_shared_else() {
    let mut e = example();
    assert!(matches!(e.attempt_ifield_byte_if(0), RowVerdict::Commit(13)));
    assert_eq!(e.found.conds[&0], (68, "  if Rows[I].F0000 <= A0 then".into(), 32));
    assert_eq!(e.found.elses[&0], (51, 68, 49));
}

#[test]
fn widened_field_requires_matching_branches_and_value_parameter() {
    let mut e = example();
    e.insns[10].branch_target = Some(49);
    assert!(matches!(e.attempt_ifield_byte_if(0), RowVerdict::Next));
    let mut e = example();
    e.ctx.slots[0].is_var = true;
    assert!(matches!(e.attempt_ifield_byte_if(0), RowVerdict::Next));
    let mut e = example();
    e.insns[6].reloc = true;
    assert!(matches!(e.attempt_ifield_byte_if(0), RowVerdict::Next));
}
