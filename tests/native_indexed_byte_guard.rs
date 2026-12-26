#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn grid() -> Engine {
    // TPC 7.0 {$G+}: Outer has I,J: Integer; A: array[0..999] of Byte.
    // Inner: T: array[0..19,0..49] of Byte absolute A;
    // if T[I,J]=13 then Inc(I)
    let code = [
        0x8b, 0x7e, 4, 0x36, 0x8b, 0x55, 0xfc, 0x36, 0x6b, 0x45, 0xfe, 50,
        3, 0xf8, 3, 0xfa, 0x36, 0x80, 0xbd, 0x14, 0xfc, 13, 0x75, 7,
        0x8b, 0x7e, 4, 0x36, 0xff, 0x45, 0xfe,
    ];
    let mut ctx = SpanCtx { g_plus: true, spans: vec![0], body_end: code.len() as i64, ..Default::default() };
    ctx.slots.push(ParamSlotMirror {
        offset: 4, size: 2, is_var: false, typename: "Word".into(), capacity: None,
        is_link: true, is_result: false,
    });
    ctx.outer_frames.insert(0, tpdecomp_rs::nested::frame_of(&[
        ("L2".into(), "Integer".into(), 2), ("L4".into(), "Integer".into(), 2),
        ("L1004".into(), "array[0..999] of Byte".into(), 1000),
    ]));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn wide_grid_skips_a_near_transfer_on_equality() {
    // Same declaration after a 256-byte pad, with 32 alternating
    // Inc(I); Inc(J) statements. Only the guard belongs to this row.
    let mut code = vec![
        0x8b, 0x7e, 4, 0x36, 0x8b, 0x95, 0xfc, 0xfe, 0x36, 0x6b, 0x85, 0xfe, 0xfe, 50,
        3, 0xf8, 3, 0xfa, 0x36, 0x80, 0xbd, 0x14, 0xfb, 13, 0x74, 3, 0xe9, 0xa3, 0,
    ];
    code.resize(code.len() + 0xa3, 0x90);
    let mut ctx = grid().ctx;
    ctx.body_end = code.len() as i64;
    ctx.outer_frames.insert(0, tpdecomp_rs::nested::frame_of(&[
        ("L258".into(), "Integer".into(), 2), ("L260".into(), "Integer".into(), 2),
        ("L1260".into(), "array[0..999] of Byte".into(), 1000),
    ]));
    let mut e = Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false);
    assert!(matches!(e.attempt_byte_table_if(0), RowVerdict::Commit(8)));
    assert_eq!(e.found.conds[&0], (192, "  if GridL1260[L258, L260] = 13 then".into(), 29));
}

#[test]
fn owner_grid_needs_private_address_and_unshadowed_link() {
    let mut e = grid();
    assert!(matches!(e.attempt_byte_table_if(0), RowVerdict::Commit(7)));
    assert_eq!(e.found.conds[&0].1, "  if GridL1004[L2, L4] = 13 then");
    assert_eq!(e.ctx.index_views["GridL1004"], "array[0..19,0..49] of Byte absolute L1004");
    for case in 0..4 {
        let mut bad = grid();
        match case {
            0 => bad.ctx.slots.clear(),
            1 => { bad.ctx.frame_locals.insert(2, ("L2".into(), "integer".into())); }
            2 => { bad.jumpers.insert(3, vec![28]); }
            _ => bad.ctx.g_plus = false,
        }
        assert!(matches!(bad.attempt_byte_table_if(0), RowVerdict::Next));
        assert!(bad.ctx.index_views.is_empty());
    }
}

fn pointer(long: bool) -> Engine {
    // TPC 7.0 {$G+}: T: array[0..9] of ^R; I: Integer; J: Byte;
    // R = record A,B:Byte end. Extend the second body for a near skip.
    let code = if long {
        let mut bytes = vec![
            0xa0, 0x7a, 0, 0x98, 0x8b, 0xf8, 0xc1, 0xe7, 2, 0xc4, 0xbd, 0x50, 0,
            0x26, 0x80, 0x3d, 0, 0x74, 3, 0xe9, 128, 0,
        ];
        bytes.resize(bytes.len() + 128, 0x90);
        bytes
    } else {
        vec![0x8b, 0x3e, 0x78, 0, 0xc1, 0xe7, 2, 0xc4, 0xbd, 0x50, 0,
             0x26, 0x80, 0x7d, 1, 254, 0x73, 4, 0xff, 6, 0x78, 0]
    };
    let mut ctx = SpanCtx { g_plus: true, body_end: code.len() as i64, ..Default::default() };
    ctx.variables.insert(0x50, ("T".into(), "table".into()));
    ctx.variables.insert(0x78, ("I".into(), "integer".into()));
    ctx.variables.insert(0x7a, ("J".into(), "byte".into()));
    ctx.table_layouts.insert(0x50, (10, 4, "pointer".into(), None));
    for offset in [0, 1] {
        ctx.pointer_layouts.entry(0x50).or_default().insert(offset, ("byte".into(), None));
    }
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn pointer_fields_preserve_sign_extension_and_branch_polarity() {
    let mut e = pointer(false);
    assert!(matches!(e.attempt_byte_table_if(0), RowVerdict::Commit(5)));
    assert_eq!(e.found.conds[&0].1, "  if T[I]^.F0001 < 254 then");
    let mut e = pointer(true);
    assert!(matches!(e.attempt_byte_table_if(0), RowVerdict::Commit(8)));
    assert_eq!(e.found.conds[&0].1, "  if T[ShortInt(J)]^.F0000 = 0 then");
    let mut e = pointer(true);
    e.insns[6].branch_target = Some(21);
    assert!(matches!(e.attempt_byte_table_if(0), RowVerdict::Next));
    let mut e = pointer(false);
    e.ctx.pointer_layouts.clear();
    assert!(matches!(e.attempt_byte_table_if(0), RowVerdict::Next));
}
