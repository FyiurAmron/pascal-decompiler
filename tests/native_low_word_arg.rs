#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01, MIX.PAS:
// var G: LongInt; S: string[8]; I, J: Integer;
// procedure P(L: Word; T: string; V, W: Word; var X: Word; var Y: LongInt); far;
// begin X := V; Y := W end;
// begin P(Word(G), S, I, J, Word(I), G) end.
fn caller(reference: u8, by_ref: bool) -> Engine {
    let raw = [
        0xff, 0x36, 0x50, 0, 0xbf, 0x54, 0, 0x1e, 0x57,
        0xff, 0x36, 0x5e, 0, 0xff, 0x36, 0x60, 0,
        0xbf, 0x5e, 0, 0x1e, 0x57, 0xbf, reference, 0, 0x1e, 0x57,
        0x0e, 0xe8, 0x8e, 0xff,
    ];
    let mut ctx = SpanCtx {
        spans: vec![0, 0x53], paragraph: 1, body_start: 0x53, body_end: 0x72,
        ..Default::default()
    };
    ctx.entries.insert(1, [(0, "P".into())].into());
    ctx.params.insert(0, [
        (22, 2, false, "Word"), (18, 4, false, "string"),
        (16, 2, false, "Word"), (14, 2, false, "Word"),
        (10, 4, true, "Word"), (6, 4, by_ref, "LongInt"),
    ].into_iter().map(|(offset, size, is_var, ty)| ParamSlotMirror {
        offset, size, is_var, typename: ty.into(),
        capacity: None, is_link: false, is_result: false,
    }).collect());
    for (addr, name, kind) in [
        (0x50, "G", "longint"), (0x54, "S", "string"),
        (0x5e, "I", "integer"), (0x60, "J", "integer"), (0x62, "H", "longint"),
    ] {
        ctx.variables.insert(addr, (name.into(), kind.into()));
    }
    Engine::new(disassemble_rs(&raw, 0x53, &Default::default()), ctx, false)
}

#[test]
fn global_low_word_and_reference() {
    let mut engine = caller(0x50, true);
    assert!(matches!(engine.attempt_param_call(0), RowVerdict::Commit(_)));
    assert_eq!(engine.found.flats[&0x53].1, ["  P(Word(G), S, I, J, Word(I), G);"]);
    assert!(engine.ctx.vsink.is_empty());
}

#[test]
fn require_matching_longint_reference() {
    for mut engine in [caller(0x62, true), caller(0x50, false)] {
        assert!(matches!(engine.attempt_param_call(0), RowVerdict::Next));
    }
}
