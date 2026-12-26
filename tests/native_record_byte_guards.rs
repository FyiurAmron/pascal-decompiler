#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::{ParamSlotMirror, RecordLayoutMirror};
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01, FIELD.PAS: R: array[1..20] of record X,Y: Byte;
// Z: string[31] end; procedure Check(S:string; A,C:Word; var Flag:Byte);
// var I,J:Byte; ... if I > R[9].Y then goto 1; if A=C then B:=1;
// if R[I].Y >= J then Flag:=1; 1: end;
fn example() -> Engine {
    let code = [
        0x8a, 0x86, 0xff, 0xfe, 0x3a, 0x06, 0x61, 0x01, 0x76, 2, 0xeb, 0x2b,
        0x8b, 0x46, 10, 0x3b, 0x46, 8, 0x75, 5, 0xc6, 6, 0xf8, 2, 1,
        0x8a, 0x86, 0xff, 0xfe, 0x30, 0xe4, 0xba, 34, 0, 0xf7, 0xe2, 0x8b, 0xf8,
        0x8a, 0x85, 0x2f, 0, 0x3a, 0x86, 0xfe, 0xfe, 0x72, 7,
        0xc4, 0x7e, 4, 0x26, 0xc6, 5, 1,
    ];
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.variables.insert(0x50, ("R".into(), "record".into()));
    ctx.record_layouts.insert(0x50, RecordLayoutMirror {
        count: 20, stride: 34, lo: 1, fields: vec![(1, "byte".into(), None)],
    });
    for (depth, name) in [(257, "I"), (258, "J")] {
        ctx.frame_locals.insert(depth, (name.into(), "byte".into()));
    }
    for (offset, size, typename, is_var) in [
        (12, 4, "string", false), (10, 2, "Word", false),
        (8, 2, "Word", false), (4, 4, "Byte", true),
    ] {
        ctx.slots.push(ParamSlotMirror {
            offset, size, is_var, typename: typename.into(), capacity: None,
            is_link: false, is_result: false,
        });
    }
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn direct_and_scaled_byte_guards() {
    let mut e = example();
    assert!(matches!(e.attempt_ifield_byte_goto(0), RowVerdict::Commit(4)));
    assert_eq!(e.found.gotos[&0].1, "  if I > R[9].F0001 then Exit;");
    assert!(matches!(e.attempt_param_cond(4), RowVerdict::Commit(7)));
    assert_eq!(e.found.conds[&12].1, "  if A1 = A2 then");
    assert!(matches!(e.attempt_ifield_byte_if(8), RowVerdict::Commit(16)));
    assert_eq!(e.found.conds[&25].1, "  if R[I].F0001 >= J then");
}

#[test]
fn byte_guards_require_matching_types() {
    let mut e = example();
    e.ctx.record_layouts.get_mut(&0x50).unwrap().fields[0].1 = "word".into();
    e.ctx.slots[2].is_var = true;
    assert!(matches!(e.attempt_ifield_byte_goto(0), RowVerdict::Next));
    assert!(matches!(e.attempt_param_cond(4), RowVerdict::Next));
    assert!(matches!(e.attempt_ifield_byte_if(8), RowVerdict::Next));
}
