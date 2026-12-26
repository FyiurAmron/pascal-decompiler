#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::{ParamSlotMirror, RecordLayoutMirror};
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01, with UF.F(Word): Word and a local Byte index:
// D := (Outer[Inner[I].Y].B + 2 - G) * 40 + UF.F(20)
const CODE: &[u8] = &[
    0xb8, 20, 0, 0x50, 0x9a, 0, 0, 7, 0, 0x31, 0xd2, 0x8b, 0xc8, 0x8b, 0xda,
    0x8a, 0x46, 0xff, 0x30, 0xe4, 0x8b, 0xf8, 0xd1, 0xe7, 0xd1, 0xe7,
    0xb8, 15, 0, 0xf7, 0xa5, 0x52, 0, 0x8b, 0xf8, 0x8b, 0x85, 0x67, 0,
    0x40, 0x40, 0x2b, 6, 0xc2, 0x0c, 0xba, 40, 0, 0xf7, 0xe2, 0x99,
    0x03, 0xc1, 0x13, 0xd3, 0xa3, 0xc4, 0x0c,
];

fn example() -> Engine {
    let mut ctx = SpanCtx { body_end: CODE.len() as i64, ..Default::default() };
    for (base, name, stride, count, lo) in [(0x50, "Inner", 4, 9, 0), (0x74, "Outer", 15, 210, 1)] {
        ctx.variables.insert(base, (name.into(), "record".into()));
        ctx.record_layouts.insert(base, RecordLayoutMirror {
            count, stride, lo, fields: vec![(2, "integer".into(), None)],
        });
    }
    ctx.variables.insert(0x0cc2, ("G".into(), "integer".into()));
    ctx.variables.insert(0x0cc4, ("D".into(), "integer".into()));
    ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
    ctx.cross_results.insert((7, 0), "Word".into());
    ctx.cross_names.insert((7, 0), "UF.F".into());
    ctx.cross_slots.insert((7, 0), vec![ParamSlotMirror {
        offset: 6, size: 2, typename: "Word".into(), is_var: false,
        capacity: None, is_link: false, is_result: false,
    }]);
    Engine::new(disassemble_rs(CODE, 0, &[7].into()), ctx, false)
}

#[test]
fn nested_product_and_call_are_one_statement() {
    let mut engine = example();
    assert!(matches!(engine.attempt_long_expr(0),
        RowVerdict::Commit(stop) if stop == engine.insns.len() as i64));
    let expected = "  D := (Outer[Inner[I].F0002].F0002 + 2 - G) * 40 + UF.F(20);";
    assert_eq!(engine.found.flats[&0], (CODE.len() as i64, vec![expected.to_string()]));
    assert!(engine.found.crossed.contains(&(7, 0)));
}

#[test]
fn require_matching_extensions_and_an_uninterrupted_expression() {
    let mut signed = example();
    signed.ctx.cross_results.insert((7, 0), "Integer".into());
    assert!(matches!(signed.attempt_long_expr(0), RowVerdict::Next));
    let mut unsigned = example();
    unsigned.ctx.variables.insert(0x0cc2, ("G".into(), "word".into()));
    assert!(matches!(unsigned.attempt_long_expr(0), RowVerdict::Next));
    let mut split = example();
    split.jumpers.insert(split.insns[6].addr, vec![100]);
    assert!(matches!(split.attempt_long_expr(0), RowVerdict::Next));
}
