#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: procedure F(B: Byte; X,Y,Z: string); far; begin B := 4 end;
// The Word control emits C7 46 12 04 00, with the same RETF 14.
fn example() -> Engine {
    let mut ctx = SpanCtx { body_end: 4, ..Default::default() };
    ctx.slots.push(ParamSlotMirror {
        offset: 18, size: 2, typename: "Byte".into(), capacity: None,
        is_var: false, is_link: false, is_result: false,
    });
    let code = [0xc6, 0x46, 0x12, 4];
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn assigns_only_the_byte_value() {
    let mut engine = example();
    assert!(matches!(engine.attempt_byte_const(0), RowVerdict::Commit(1)));
    assert_eq!(engine.found.flats[&0], (4, vec!["  A0 := 4;".to_string()]));
}

#[test]
fn rejects_incompatible_parameter_slots() {
    for (offset, size, kind, is_var) in [
        (18, 2, "Word", false), (18, 4, "Byte", false),
        (18, 2, "Byte", true), (16, 2, "Byte", false),
    ] {
        let mut engine = example();
        let slot = &mut engine.ctx.slots[0];
        slot.offset = offset;
        slot.size = size;
        slot.typename = kind.into();
        slot.is_var = is_var;
        assert!(matches!(engine.attempt_byte_const(0), RowVerdict::Next));
    }
}
