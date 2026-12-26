#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::RecordLayoutMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: I: Byte; V: Integer; Keys[0..8], Items[1..20].
// if Items[Keys[I].A].C <> 0 then V := 1;
// V := Items[Keys[I].A].B
fn example() -> Engine {
    let address = [
        0x8a, 0x86, 0xff, 0xfe, 0x30, 0xe4, 0x8b, 0xf8, 0xd1, 0xe7, 0xd1, 0xe7,
        0xb8, 15, 0, 0xf7, 0xa5, 0x50, 0, 0x8b, 0xf8,
    ];
    let mut code = address.to_vec();
    code.extend([0x83, 0xbd, 0x69, 0, 0, 0x74, 6, 0xc7, 0x86, 0xfc, 0xfe, 1, 0]);
    code.extend(address);
    code.extend([0x8b, 0x85, 0x67, 0, 0x89, 0x86, 0xfc, 0xfe]);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(257, ("I".into(), "byte".into()));
    ctx.frame_locals.insert(260, ("V".into(), "integer".into()));
    for (base, name, stride, lo, count, fields) in [
        (0x50, "Keys", 4, 0, 9, 2),
        (0x74, "Items", 15, 1, 20, 3),
    ] {
        ctx.variables.insert(base, (name.into(), "record".into()));
        ctx.record_layouts.insert(base, RecordLayoutMirror {
            stride, lo, count,
            fields: (0..fields)
                .map(|n| (2 * n, "integer".into(), None)).collect(),
        });
    }
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn nested_integer_guard_and_read() {
    let mut e = example();
    assert!(matches!(e.attempt_ifield_word_if(0), RowVerdict::Commit(10)));
    assert_eq!(e.found.conds[&0], (34, "  if Items[Keys[I].F0000].F0004 <> 0 then".to_string(), 28));
    assert!(matches!(e.attempt_ifield_word_read(11), RowVerdict::Commit(21)));
    assert_eq!(e.found.flats[&34], (63, vec!["  V := Items[Keys[I].F0000].F0002;".to_string()]));
}

#[test]
fn nested_integer_requires_matching_slots_and_uninterrupted_code() {
    let mut e = example();
    e.ctx.frame_locals.get_mut(&257).unwrap().1 = "word".into();
    assert!(matches!(e.attempt_ifield_word_if(0), RowVerdict::Next));
    let mut e = example();
    e.jumpers.insert(e.insns[19].addr, vec![0]);
    assert!(matches!(e.attempt_ifield_word_read(11), RowVerdict::Next));
    let mut e = example();
    e.ctx.frame_locals.get_mut(&260).unwrap().1 = "byte".into();
    assert!(matches!(e.attempt_ifield_word_read(11), RowVerdict::Next));
}
