#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::{ParamSlotMirror, RecordLayoutMirror};
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01: T[1..40] of record B: Byte; S: string[32] end,
// local I: Word after a string, value parameter A: Integer.
// `if T[I].B <= A then` encloses 24 Word assignments (144 bytes).
fn guard() -> Engine {
    let mut code = vec![
        0xb8, 0x22, 0, 0xf7, 0xa6, 0xfe, 0xfe, 0x8b, 0xf8,
        0x8a, 0x85, 0x2e, 0, 0x30, 0xe4, 0x3b, 0x46, 4,
        0x7e, 3, 0xe9, 0x90, 0,
    ];
    for n in (1..=6).cycle().take(24) {
        code.extend_from_slice(&[0xc7, 6, 0xa0, 5, n, 0]);
    }
    code.extend_from_slice(&[0xc7, 6, 0xa0, 5, 7, 0]);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.variables.insert(0x50, ("T".into(), "record".into()));
    ctx.record_layouts.insert(0x50, RecordLayoutMirror {
        count: 40, stride: 34, lo: 1,
        fields: vec![(0, "byte".into(), None), (1, "string".into(), Some(32))],
    });
    ctx.frame_locals.insert(258, ("I".into(), "word".into()));
    ctx.slots.push(ParamSlotMirror {
        offset: 4, size: 2, typename: "Integer".into(), is_var: false,
        capacity: None, is_link: false, is_result: false,
    });
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn signed_guard_enters_then_body_over_near_jump() {
    let mut e = guard();
    assert!(matches!(e.attempt_ifield_byte_if(0), RowVerdict::Commit(8)));
    assert_eq!(e.found.conds[&0], (167, "  if T[I].F0000 <= A0 then".into(), 23));
    assert!(!e.consumed.contains(&8));
}

#[test]
fn signed_guard_requires_integer_and_private_header() {
    let mut unsigned = guard();
    unsigned.ctx.slots[0].typename = "Word".into();
    let mut entered = guard();
    entered.jumpers.insert(20, vec![167]);
    let mut relocated = guard();
    relocated.insns[3].reloc = true;
    for mut e in [unsigned, entered, relocated] {
        assert!(matches!(e.attempt_ifield_byte_if(0), RowVerdict::Next));
        assert!(e.found.conds.is_empty());
        assert!(e.consumed.is_empty());
    }
}
