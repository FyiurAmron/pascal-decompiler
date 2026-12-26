#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01 SEL.PAS: function F(N: Word): Word; far;
// case F(3) + 1 of 1: G := 10; 2: G := 20; 3: G := 30 end
fn selector(cross: bool, result: &str) -> Engine {
    let mut raw = vec![0xb8, 3, 0, 0x50];
    let mut ctx = SpanCtx {
        spans: vec![0, 0x32], paragraph: 1, body_start: 0x32,
        ..Default::default()
    };
    let slot = ParamSlotMirror {
        offset: 6, size: 2, is_var: false, typename: "Word".into(),
        capacity: None, is_link: false, is_result: false,
    };
    let mut relocs = std::collections::HashSet::new();
    if cross {
        raw.extend([0x9a, 0, 0, 2, 0]);
        relocs.insert(0x39);
        ctx.entries.insert(2, [(0, "F".into())].into());
        ctx.cross_slots.insert((2, 0), vec![slot]);
        ctx.cross_bytes.insert(2 << 16, 2);
        ctx.cross_names.insert((2, 0), "UnitA.F".into());
        ctx.cross_results.insert((2, 0), result.into());
    } else {
        raw.extend([0x0e, 0xe8, 0xc6, 0xff]);
        ctx.entries.insert(1, [(0, "F".into())].into());
        ctx.params.insert(0, vec![slot]);
        ctx.results.insert(0, result.into());
    }
    raw.extend([
        0x40,
        0x3d, 1, 0, 0x75, 8, 0xc7, 6, 0x50, 0, 10, 0, 0xeb, 0x18,
        0x3d, 2, 0, 0x75, 8, 0xc7, 6, 0x50, 0, 20, 0, 0xeb, 0x0b,
        0x3d, 3, 0, 0x75, 6, 0xc7, 6, 0x50, 0, 30, 0,
    ]);
    ctx.body_end = ctx.body_start + raw.len() as i64;
    Engine::new(disassemble_rs(&raw, ctx.body_start, &relocs), ctx, false)
}

#[test]
fn incremented_word_case_claims_call_and_tests() {
    for (cross, name) in [(false, "F"), (true, "UnitA.F")] {
        let mut engine = selector(cross, "Word");
        assert!(matches!(engine.attempt_case(0), RowVerdict::Commit(_)));
        let (_, end, header, arms, otherwise) = &engine.found.cases[&0x32];
        assert_eq!(*end, engine.ctx.body_end);
        assert_eq!(header, &format!("  case {name}(3) + 1 of"));
        assert_eq!(arms.len(), 3);
        assert!(otherwise.is_none());
        assert_eq!(engine.found.crossed.contains(&(2, 0)), cross);
    }
}

#[test]
fn incremented_case_requires_word_and_unbroken_selector() {
    let mut engine = selector(true, "Byte");
    assert!(matches!(engine.attempt_case(0), RowVerdict::Next));
    assert!(engine.found.crossed.is_empty());
    let mut engine = selector(false, "Word");
    engine.insns[4].raw[0] = 0x48;
    assert!(matches!(engine.attempt_case(0), RowVerdict::Next));
}
