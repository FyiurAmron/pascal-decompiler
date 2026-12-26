#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

#[test]
fn word_deltas_resolve_opposite_sides_of_the_same_frame() {
    // TPC 7.01: A0 := A0 + 180 (TPD13ED.P2B96), then the same
    // update at the mirrored local displacement.
    let code = [
        0x8b, 0x46, 0x22, 0x05, 0xb4, 0, 0x89, 0x46, 0x22,
        0x8b, 0x46, 0xde, 0x05, 0xb4, 0, 0x89, 0x46, 0xde,
    ];
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.slots.push(ParamSlotMirror {
        offset: 34, size: 2, typename: "Word".into(), is_var: false,
        capacity: None, is_link: false, is_result: false,
    });
    ctx.frame_locals.insert(34, ("N".into(), "word".into()));
    let mut engine = Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false);
    assert!(tpdecomp_rs::s1b_drive::shapes(&mut engine, false));
    assert_eq!(engine.found.flats[&0].1, ["  A0 := A0 + 180;"]);
    assert_eq!(engine.found.flats[&9].1, ["  N := N + 180;"]);
}
