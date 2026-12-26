#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::{ParamSlotMirror, RecordLayoutMirror};
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01, OTCHLAN main: push a nested Integer for a Word value
// parameter, then recompute the address for the guarded zero store.
// The two record bases, local depths and far call are rebased here.
const CALL: &[u8] = &[
    0xff, 0xb5, 0xf5, 0x1f, 0x8d, 0xbe, 0xff, 0xfe, 0x16, 0x57,
    0x9a, 0x34, 0x12, 0x78, 0x56,
];
const CLEAR: &[u8] = &[0x31, 0xc0, 0x89, 0x85, 0xf5, 0x1f];

fn example(tail: &[u8]) -> Engine {
    let mut code = vec![
        0x8a, 0x86, 0xfe, 0xfe, 0x30, 0xe4, 0x8b, 0xf8, 0xd1, 0xe7, 0xd1, 0xe7,
        0xb8, 15, 0, 0xf7, 0xa5, 2, 0x10, 0x8b, 0xf8,
    ];
    code.extend_from_slice(tail);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    for (base, name, stride, lo, offset) in [(0x1000, "Keys", 4, 0, 2), (0x2000, "Items", 15, 1, 4)] {
        ctx.variables.insert(base, (name.into(), "record".into()));
        ctx.record_layouts.insert(base, RecordLayoutMirror {
            count: 8, stride, lo, fields: vec![(offset, "integer".into(), None)],
        });
    }
    ctx.frame_locals.insert(258, ("I".into(), "byte".into()));
    ctx.frame_locals.insert(257, ("Flag".into(), "byte".into()));
    let key = (0x5678, 0x1234);
    ctx.cross_names.insert(key, "U.Check".into());
    ctx.cross_slots.insert(key, vec![
        ParamSlotMirror { offset: 10, size: 2, is_var: false, typename: "Word".into(),
            capacity: None, is_link: false, is_result: false },
        ParamSlotMirror { offset: 6, size: 4, is_var: true, typename: "Byte".into(),
            capacity: None, is_link: false, is_result: false },
    ]);
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn nested_field_call_and_clear_consume_separate_statements() {
    for (tail, expected) in [
        (CALL, "  U.Check(Items[Keys[I].F0002].F0004, Flag);"),
        (CLEAR, "  Items[Keys[I].F0002].F0004 := 0;"),
    ] {
        let mut engine = example(tail);
        assert!(matches!(engine.attempt_ifield_word_read(0),
            RowVerdict::Commit(stop) if stop == engine.insns.len() as i64));
        assert_eq!(engine.found.flats[&0], (engine.ctx.body_end, vec![expected.to_string()]));
    }
}

#[test]
fn nested_word_use_requires_signature_and_uninterrupted_address() {
    let mut call = example(CALL);
    call.ctx.cross_slots.get_mut(&(0x5678, 0x1234)).unwrap()[1].is_var = false;
    assert!(matches!(call.attempt_ifield_word_read(0), RowVerdict::Next));
    let mut jump = CALL.to_vec();
    jump[10] = 0xea;
    assert!(matches!(example(&jump).attempt_ifield_word_read(0), RowVerdict::Next));
    let mut clear = example(CLEAR);
    clear.jumpers.insert(clear.insns[8].addr, vec![100]);
    assert!(matches!(clear.attempt_ifield_word_read(0), RowVerdict::Next));
    let mut missing = example(CLEAR);
    missing.ctx.record_layouts.clear();
    assert!(matches!(missing.attempt_ifield_word_read(0), RowVerdict::Next));
}
