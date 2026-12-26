#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: I := Pick(Length(S)) + 1, replacing the near call with
// a relocated call to another unit's Word function.
fn example(argument: &[u8]) -> Engine {
    let mut code = argument.to_vec();
    let relocation = code.len() as i64 + 3;
    code.extend_from_slice(b"\x9a\x34\x12\x78\x56\x40\x88\x86\xff\xfe");
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(256, ("S".into(), "string".into()));
    ctx.frame_locals.insert(257, ("I".into(), "byte".into()));
    let key = (0x5678, 0x1234);
    ctx.entries.entry(key.0).or_default().insert(key.1, "Pick".into());
    ctx.cross_names.insert(key, "U.Pick".into());
    ctx.cross_results.insert(key, "Word".into());
    ctx.cross_slots.insert(key, vec![ParamSlotMirror {
        offset: 6, size: 2, is_var: false, typename: "Word".into(),
        capacity: None, is_link: false, is_result: false,
    }]);
    Engine::new(disassemble_rs(&code, 0, &[relocation].into()), ctx, false)
}

const LENGTH: &[u8] = b"\x8a\x86\x00\xff\x30\xe4\x50";

#[test]
fn narrow_incremented_word_call() {
    for (arg, text) in [(LENGTH, "Length(S)"), (&b"\xb8\x03\x00\x50"[..], "3")] {
        let mut engine = example(arg);
        assert!(matches!(engine.attempt_call_result(0),
            RowVerdict::Commit(end) if end == engine.insns.len() as i64));
        assert_eq!(engine.found.flats[&0],
            (engine.ctx.body_end, vec![format!("  I := U.Pick({text}) + 1;")]));
    }
}

#[test]
fn require_string_word_signature_and_no_interior_jump() {
    let mut byte = example(LENGTH);
    byte.ctx.frame_locals.get_mut(&256).unwrap().1 = "byte".into();
    let mut wrong = example(LENGTH);
    wrong.ctx.cross_slots.get_mut(&(0x5678, 0x1234)).unwrap()[0].typename = "Byte".into();
    let mut entered = example(LENGTH);
    entered.jumpers.insert(12, vec![100]);
    for mut engine in [byte, wrong, entered, example(b"\x8a\x86\x00\xff\x98\x50")] {
        assert!(matches!(engine.attempt_call_result(0), RowVerdict::Next));
    }
}
