#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.0 and 7.01, function Pick(Key: Byte): Word; far;
// var Pad: string; Value: Word; Index: Byte;
// Pick := Value; if Index = Key then Exit; Inc(Index)
fn example() -> Engine {
    let bytes = [
        0x8b, 0x86, 0xfc, 0xfe, 0x89, 0x46, 0xfe,
        0x8a, 0x86, 0xfb, 0xfe, 0x3a, 0x46, 6, 0x75, 2, 0xeb, 4,
        0xfe, 0x86, 0xfb, 0xfe,
    ];
    let mut ctx = SpanCtx {
        bundle_rows: true,
        funct: Some("Word".into()),
        spans: vec![0x100, 0x200],
        body_start: 0x110,
        body_end: 0x110 + bytes.len() as i64,
        ..Default::default()
    };
    ctx.results.insert(0x100, "Word".into());
    ctx.frame_locals.insert(260, ("Value".into(), "word".into()));
    ctx.frame_locals.insert(261, ("Index".into(), "byte".into()));
    ctx.slots.push(ParamSlotMirror {
        offset: 6, size: 2, typename: "Byte".into(), is_var: false,
        capacity: None, is_link: false, is_result: false,
    });
    Engine::new(disassemble_rs(&bytes, 0x110, &Default::default()), ctx, false)
}

#[test]
fn private_word_copy_precedes_conditional_exit() {
    let mut engine = example();
    assert!(matches!(engine.attempt_bundle_rows(0, false), RowVerdict::Commit(2)));
    assert_eq!(engine.found.flats[&0x110], (0x117, vec!["  P0100 := Value;".to_string()]));
    assert!(matches!(engine.attempt_param_goto(2), RowVerdict::Commit(6)));
    assert_eq!(engine.found.gotos[&0x117].1, "  if Index = A0 then Exit;");
}

#[test]
fn private_result_requires_evidence_and_respects_renames() {
    let mut engine = example();
    engine.ctx.results.clear();
    assert!(matches!(engine.attempt_bundle_rows(0, false), RowVerdict::Next));
    let paragraph = engine.ctx.paragraph;
    engine.ctx.entries.entry(paragraph).or_default().insert(0x100, "Pick".into());
    assert!(matches!(engine.attempt_bundle_rows(0, false), RowVerdict::Commit(2)));
    assert_eq!(engine.found.flats[&0x110].1[0], "  Pick := Value;");
}
