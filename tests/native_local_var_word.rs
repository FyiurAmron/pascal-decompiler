#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: Test(S: string); var I: Integer; B: Byte;
// begin Use(S, 11, B, Word(I)) end. Substitute a cross-unit far transfer.
fn caller(kind: &str) -> Engine {
    let bytes = [
        0x8d, 0xbe, 0x00, 0xff, 0x16, 0x57, 0xb8, 11, 0, 0x50,
        0x8d, 0xbe, 0xfd, 0xfe, 0x16, 0x57,
        0x8d, 0xbe, 0xfe, 0xfe, 0x16, 0x57, 0x9a, 0x34, 0x12, 0x78, 0x56,
    ];
    let mut ctx = SpanCtx { body_end: bytes.len() as i64, ..Default::default() };
    ctx.param_temps.insert(256, "S".into());
    ctx.frame_locals.insert(259, ("B".into(), "byte".into()));
    ctx.frame_locals.insert(258, ("I".into(), kind.into()));
    let key = (0x5678, 0x1234);
    ctx.entries.entry(key.0).or_default().insert(key.1, "Use".into());
    ctx.cross_names.insert(key, "U.Use".into());
    ctx.cross_bytes.insert((key.0 << 16) | key.1, 14);
    ctx.cross_slots.insert(key, [
        (16, 4, false, "string"), (14, 2, false, "Word"),
        (10, 4, true, "Byte"), (6, 4, true, "Word"),
    ].into_iter().map(|(offset, size, is_var, ty)| ParamSlotMirror {
        offset, size, is_var, typename: ty.into(), capacity: None,
        is_link: false, is_result: false,
    }).collect());
    Engine::new(disassemble_rs(&bytes, 0, &[25].into()), ctx, false)
}

#[test]
fn local_integer_passed_as_var_word_keeps_its_address() {
    for (kind, actual) in [("integer", "Word(I)"), ("word", "I")] {
        let mut engine = caller(kind);
        assert!(matches!(engine.attempt_param_call(0), RowVerdict::Commit(12)));
        assert_eq!(engine.found.flats[&0], (27, vec![format!("  U.Use(S, 11, B, {actual});")]));
    }
    for kind in ["byte", "longint", "string"] {
        assert!(matches!(caller(kind).attempt_param_call(0), RowVerdict::Next));
    }
}
