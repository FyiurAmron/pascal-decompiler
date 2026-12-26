#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn example() -> Engine {
    // Static TPC 7.01: for I := 1 to 5 do Flags[I] := 1;
    // Flags[I] := Ord(F(Rows[I])); with Flags absolute the fifth Byte.
    let code = [
        0xc6, 0x46, 0xfe, 1, 0xeb, 3, 0xfe, 0x46, 0xfe,
        0x8a, 0x46, 0xfe, 0x30, 0xe4, 0x8b, 0xf8, 0xc6, 0x83, 0x9b, 0xf9, 1,
        0x80, 0x7e, 0xfe, 5, 0x75, 0xeb,
        0x8a, 0x46, 0xfe, 0x30, 0xe4, 0xba, 0x51, 0, 0xf7, 0xe2, 0x8b, 0xf8,
        0x8d, 0xbb, 0x51, 0xf9, 0x16, 0x57, 0xe8, 0x95, 0xff, 0x8a, 0xd0,
        0x8a, 0x46, 0xfe, 0x30, 0xe4, 0x8b, 0xf8, 0x88, 0x93, 0x9b, 0xf9,
    ];
    let mut ctx = SpanCtx {
        body_start: 0x3b, body_end: 0x78, sub_sp: 1636, spans: vec![0],
        paragraph: -1, ..Default::default()
    };
    for d in [2, 1632, 1633, 1634, 1635, 1636] {
        ctx.frame_locals.insert(d, (format!("L{d}"), "byte".into()));
    }
    ctx.frame_locals.insert(1630, ("Rows".into(), "array:1711:81:1".into()));
    ctx.params.insert(0, vec![ParamSlotMirror {
        offset: 4, size: 4, typename: "string".into(), is_var: false,
        is_result: false, is_link: false, capacity: None,
    }]);
    ctx.results.insert(0, "Boolean".into());
    Engine::new(disassemble_rs(&code, 0x3b, &Default::default()), ctx, false)
}

#[test]
fn fill_and_boolean_result_share_one_frame_view() {
    let mut e = example();
    assert!(matches!(e.attempt_byte_table_store(3), RowVerdict::Commit(7)));
    assert!(matches!(e.attempt_byte_table_store(9), RowVerdict::Commit(23)));
    assert_eq!(e.ctx.index_views["ArrL1636"], "array[1..5] of Byte absolute L1636");
    assert_eq!(e.found.flats[&0x44].1[0], "  ArrL1636[L2] := 1;");
    assert_eq!(e.found.flats[&0x56].1[0], "  ArrL1636[L2] := Ord(P0000(Rows[L2]));");
}

#[test]
fn program_scan_keeps_the_boolean_call_with_its_indexed_store() {
    // Linked program procedures use the real code paragraph and resolved
    // names. A standalone call would leave MOV DL,AL and the store behind.
    let mut e = example();
    e.ctx.paragraph = 0;
    e.ctx.compose = true;
    e.ctx.allow_for = true;
    e.ctx.allow_temps = true;
    e.ctx.frame_ws = vec![0];
    e.ctx.entries.entry(0).or_default().insert(0, "Check".into());
    e.ctx.own_entries.clone_from(&e.ctx.entries);
    assert_eq!(tpdecomp_rs::s1b_drive::drive_scan(&mut e, false), Some(true));
    assert_eq!(e.found.flats[&0x44].1[0], "  ArrL1636[L2] := 1;");
    assert_eq!(e.found.flats[&0x56], (0x78, vec!["  ArrL1636[L2] := Ord(Check(Rows[L2]));".into()]));
    assert_eq!(e.ctx.index_views["ArrL1636"], "array[1..5] of Byte absolute L1636");
}

#[test]
fn view_requires_contiguous_bytes_and_boolean_callee() {
    let mut e = example();
    e.ctx.frame_locals.shift_remove(&1634);
    e.attempt_byte_table_store(3);
    assert!(e.ctx.index_views.is_empty());
    let mut e = example();
    assert!(matches!(e.attempt_byte_table_store(3), RowVerdict::Commit(7)));
    e.ctx.results.clear();
    e.attempt_byte_table_store(9);
    assert!(!e.found.flats.contains_key(&0x56));
}
