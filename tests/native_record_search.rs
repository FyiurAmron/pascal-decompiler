#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::RecordLayoutMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01 reproduced OTCHLAN 0D57:4067..40AD with the loop below.
fn search() -> Engine {
    let bytes = [
        0xc7, 0x86, 0xf4, 0xf9, 1, 0, 0xeb, 4, 0xff, 0x86, 0xf4, 0xf9,
        0x8b, 0x86, 0xf6, 0xf9, 0x99, 0x8b, 0xc8, 0x8b, 0xda,
        0xb8, 0x68, 0, 0xf7, 0xa6, 0xf4, 0xf9, 0x8b, 0xf8, 0x8b, 0x85, 0xdf, 0x16,
        0x31, 0xd2, 0x3b, 0xd3, 0x75, 0x17, 0x3b, 0xc1, 0x75, 0x13,
        0xb8, 0x68, 0, 0xf7, 0xa6, 0xf4, 0xf9, 0x8b, 0xf8, 0x8a, 0x85, 0xe1, 0x16,
        0x88, 0x86, 0xee, 0xf9, 0xeb, 7, 0x83, 0xbe, 0xf4, 0xf9, 30, 0x75, 0xc2,
    ];
    let mut ctx = SpanCtx { body_end: bytes.len() as i64, allow_for: true, ..Default::default() };
    ctx.variables.insert(0x16e2, ("Items".into(), "record".into()));
    ctx.record_layouts.insert(0x16e2, RecordLayoutMirror {
        count: 30, stride: 104, lo: 1,
        fields: vec![(101, "word".into(), None), (103, "byte".into(), None)],
    });
    ctx.frame_locals.insert(1546, ("Key".into(), "integer".into()));
    ctx.frame_locals.insert(1548, ("I".into(), "word".into()));
    ctx.frame_locals.insert(1554, ("Value".into(), "byte".into()));
    Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
}

#[test]
fn record_search_breaks_after_the_first_match() {
    let mut engine = search();
    assert!(tpdecomp_rs::s1b_drive::shapes(&mut engine, false));
    let (end, lines) = &engine.found.flats[&0];
    assert_eq!(*end, engine.ctx.body_end);
    assert_eq!(lines.join("\n"), concat!(
        "  for I := 1 to 30 do\n",
        "    if Items[I].F0065 = Key then begin\n",
        "      Value := Items[I].F0067;\n",
        "      Break;\n",
        "    end;",
    ));
}

#[test]
fn record_search_requires_matching_types_and_control_flow() {
    let mut engine = search();
    engine.ctx.frame_locals.get_mut(&1546).unwrap().1 = "word".into();
    assert!(matches!(engine.attempt_for_local(0), RowVerdict::Next));
    let mut engine = search();
    engine.insns[13].branch_target = Some(engine.ctx.body_end);
    assert!(matches!(engine.attempt_for_local(0), RowVerdict::Next));
    let mut engine = search();
    engine.jumpers.insert(engine.insns[19].addr, vec![100]);
    assert!(matches!(engine.attempt_for_local(0), RowVerdict::Next));
}
