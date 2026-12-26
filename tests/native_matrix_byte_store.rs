#![cfg(not(feature = "python"))]

use tpdecomp_rs::data_layout::{global_record, GlobalLayouts};
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.0 {$G+}, local X,Y: Byte. B is a three-dimensional
// byte array absolute a 4096-byte global at DS:0050. The dimensions
// after the row are 0..8,0..12. TPC folds the constant last subscript.
const ADDRESS: &[u8] = &[
    0x8a, 0x46, 0xff, 0x98, 0x6b, 0xc0, 13, 0x8b, 0xd0,
    0x8a, 0x46, 0xfe, 0x98, 0x6b, 0xf8, 117, 0x03, 0xfa,
];

fn example(parts: &[&[u8]]) -> Engine {
    let bytes = parts.concat();
    let mut ctx = SpanCtx { g_plus: true, body_end: bytes.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(1, ("X".into(), "byte".into()));
    ctx.frame_locals.insert(2, ("Y".into(), "byte".into()));
    let record = global_record(&[("filler".into(), 0x50, 4096)], 0x50, &Default::default(), GlobalLayouts {
        pointers: &Default::default(), tables: &Default::default(), records: &Default::default(),
        record_bases: &Default::default(), overlays: &Default::default(),
    }, false).unwrap();
    ctx.program_gaps.extend(record.array_gaps);
    Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
}

#[test]
fn immediate_and_recomputed_cl_destination() {
    let mut engine = example(&[
        ADDRESS, &[0xc6, 0x85, 0x5a, 0, 1],
        &ADDRESS[..13], &[0x48], &ADDRESS[13..], &[0x8a, 0x8d, 0x58, 0],
        ADDRESS, &[0x88, 0x8d, 0x5b, 0],
    ]);
    assert!(matches!(engine.attempt_byte_table_store(0), RowVerdict::Commit(9)));
    assert!(matches!(engine.attempt_byte_table_store(9), RowVerdict::Commit(28)));
    assert_eq!(engine.ctx.index_views.len(), 1);
    assert_eq!(engine.ctx.index_views["M0050_117_13"],
        "array[0..34,0..8,0..12] of Byte absolute F0050");
    assert_eq!(engine.found.flats[&0].1[0], "  M0050_117_13[ShortInt(Y),ShortInt(X),10] := 1;");
    assert_eq!(engine.found.flats[&23].1[0],
        "  M0050_117_13[ShortInt(Y),ShortInt(X),11] := M0050_117_13[ShortInt(Y) - 1,ShortInt(X),8];");
}

#[test]
fn dependent_ds_lookups_supply_cl() {
    let mut engine = example(&[
        &[0x8a, 0x46, 0xff, 0x98, 0x6b, 0xf8, 13, 0x8a, 0x85, 0xce, 0,
          0x98, 0x6b, 0xf8, 80, 0x8a, 0x8d, 0x20, 1],
        ADDRESS, &[0x88, 0x8d, 0x58, 0],
    ]);
    assert!(matches!(engine.attempt_byte_table_store(0), RowVerdict::Commit(16)));
    assert_eq!(engine.ctx.index_views["M00F0_80"], "array[-2..48,0..79] of Byte absolute F0050");
    assert_eq!(engine.found.flats[&0].1[0],
        "  M0050_117_13[ShortInt(Y),ShortInt(X),8] := M00F0_80[ShortInt(M00C5_13[ShortInt(X),9]),48];");
}

#[test]
fn require_complete_value_address_and_visible_storage() {
    for case in 0..7 {
        let mut engine = example(&[ADDRESS, &[0xc6, 0x85, 0x5a, 0, 1]]);
        match case {
            0 => engine.ctx.g_plus = false,
            1 => engine.ctx.program_gaps.clear(),
            2 => engine.insns[6].raw[2] = 116,
            3 => engine.insns[8].reloc = true,
            4 => { engine.label_addrs.insert(engine.insns[4].addr); }
            5 => engine.insns[8].raw = vec![0x88, 0x8d, 0x5a, 0],
            _ => engine.insns[8].raw = vec![0x58],
        }
        assert!(matches!(engine.attempt_byte_table_store(0), RowVerdict::Next));
        assert!(engine.ctx.index_views.is_empty());
    }
}
