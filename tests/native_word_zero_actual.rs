#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: Use(S, 0, 2, D) with two local strings. Replace the
// probe's near call with a relocated far call to a recovered unit.
fn example(push: u8, formal: &str) -> Engine {
    let bytes = [
        0x8d, 0xbe, 0, 0xff, 0x16, 0x57, 0x31, 0xc0, push, 0xb0, 2, 0x50,
        0x8d, 0xbe, 0, 0xfe, 0x16, 0x57, 0x9a, 0x34, 0x12, 0x78, 0x56,
    ];
    let mut ctx = SpanCtx { body_end: bytes.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(256, ("S".into(), "string".into()));
    ctx.frame_locals.insert(512, ("D".into(), "string".into()));
    let key = (0x5678, 0x1234);
    ctx.entries.entry(key.0).or_default().insert(key.1, "Use".into());
    ctx.cross_names.insert(key, "U.Use".into());
    ctx.cross_bytes.insert((key.0 << 16) | key.1, 12);
    ctx.cross_slots.insert(key, [
        (14, 4, false, "string"), (12, 2, false, formal),
        (10, 2, false, "Byte"), (6, 4, true, "string"),
    ].into_iter().map(|(offset, size, is_var, name)| ParamSlotMirror {
        offset, size, is_var, typename: name.into(), capacity: None,
        is_link: false, is_result: false,
    }).collect());
    Engine::new(disassemble_rs(&bytes, 0, &[21].into()), ctx, false)
}

#[test]
fn zero_word_between_string_and_byte() {
    let mut engine = example(0x50, "Word");
    assert!(matches!(engine.attempt_param_call(0), RowVerdict::Commit(11)));
    assert_eq!(engine.found.flats[&0], (23, vec!["  U.Use(S, 0, 2, D);".to_string()]));
}

#[test]
fn zero_requires_ax_push_and_word_formal() {
    for mut engine in [example(0x52, "Word"), example(0x50, "Byte")] {
        assert!(matches!(engine.attempt_param_call(0), RowVerdict::Next));
    }
}
