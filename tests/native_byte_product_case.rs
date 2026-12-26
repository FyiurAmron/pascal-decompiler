#![cfg(not(feature = "python"))]

use tpdecomp_rs::data_layout::{global_record, GlobalLayouts};
use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: case C of 109: if F(A,5) <> 7 then X := Integer(A*B)+X
// else Y := Integer(A*B)+Y; 100: Z := Integer(A*B)+Z; 99: X := ... end.
// The first arm's short then jump targets the arm exit, not the case end.
fn example() -> Engine {
    let bytes = [
        0x8a, 0x86, 0xff, 0xfe, 0x3c, 0x6d, 0x75, 0x32,
        0xff, 0xb6, 0xfc, 0xfe, 0xb0, 5, 0x50, 0x0e, 0xe8, 0xbc, 0xff,
        0x3d, 7, 0, 0x74, 0x11,
        0x8b, 0x86, 0xfc, 0xfe, 0xf7, 0xa6, 0xfa, 0xfe, 3, 6, 0x50, 0, 0xa3, 0x50, 0,
        0xeb, 0x0f,
        0x8b, 0x86, 0xfc, 0xfe, 0xf7, 0xa6, 0xfa, 0xfe, 3, 6, 0x52, 0, 0xa3, 0x52, 0,
        0xeb, 0x28, 0x3c, 0x64, 0x75, 0x11,
        0x8b, 0x86, 0xfc, 0xfe, 0xf7, 0xa6, 0xfa, 0xfe, 3, 6, 0x54, 0, 0xa3, 0x54, 0,
        0xeb, 0x13, 0x3c, 0x63, 0x75, 0x0f,
        0x8b, 0x86, 0xfc, 0xfe, 0xf7, 0xa6, 0xfa, 0xfe, 3, 6, 0x50, 0, 0xa3, 0x50, 0,
    ];
    let mut ctx = SpanCtx {
        body_start: 0x31, body_end: 0x93, spans: vec![0], bundle_rows: true,
        ..Default::default()
    };
    for (depth, name, kind) in [(257, "C", "byte"), (260, "A", "word"), (262, "B", "word")] {
        ctx.frame_locals.insert(depth, (name.into(), kind.into()));
    }
    let slot = |offset, kind: &str| ParamSlotMirror {
        offset, size: 2, is_var: false, typename: kind.into(),
        capacity: None, is_link: false, is_result: false,
    };
    ctx.params.insert(0, vec![slot(8, "Word"), slot(6, "Byte")]);
    ctx.results.insert(0, "Word".into());
    ctx.program_gaps.insert(0x54, 2);
    Engine::new(disassemble_rs(&bytes, 0x31, &Default::default()), ctx, false)
}

#[test]
fn byte_case_keeps_else_inside_arm() {
    let mut e = example();
    assert!(matches!(e.attempt_case(0), RowVerdict::Commit(1)));
    let case = &e.found.cases[&0x31];
    assert_eq!(case.2, "  case C of");
    assert_eq!(case.3.len(), 3);
    assert!(matches!(e.attempt_case(3), RowVerdict::Commit(10)));
    assert_eq!(e.found.elses[&0x39], (0x5a, 0x69, 0x58));
    let pos = e.by_addr[&0x6f];
    assert!(matches!(e.attempt_word_self_arith(pos), RowVerdict::Commit(_)));
    assert_eq!(e.found.flats[&0x6f].1[0], "  F0054 := Integer(A * B) + F0054;");
}

#[test]
fn reject_incoming_arm_jump_and_unknown_gap() {
    let mut e = example();
    e.jumpers.entry(0x6f).or_default().push(0);
    assert!(matches!(e.attempt_case(0), RowVerdict::Next));
    e.ctx.program_gaps.clear();
    let pos = e.by_addr[&0x6f];
    assert!(matches!(e.attempt_word_self_arith(pos), RowVerdict::Next));
}

#[test]
fn only_declared_integer_fillers_supply_product_destinations() {
    for kind in ["integer", "word"] {
        let items = [(kind.into(), 0x50, 2), ("filler".into(), 0x52, 2)];
        let block = global_record(&items, 0x50, &Default::default(), GlobalLayouts {
            pointers: &Default::default(), tables: &Default::default(), records: &Default::default(),
            record_bases: &Default::default(), overlays: &Default::default(),
        }, false).unwrap();
        assert_eq!(block.integer_gaps.contains(&0x52), kind == "integer");
    }
}
