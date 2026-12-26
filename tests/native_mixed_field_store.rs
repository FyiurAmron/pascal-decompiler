#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::RecordLayoutMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01, T[I+200].B := G +/- W with G,B: Integer, W: Word,
// I: Byte after a string, T: array[1..210] of 15-byte records.
// The two DS relocations are resolved to synthetic addresses.
fn sample(low: u8, high: u8) -> Engine {
    let raw = [
        0x8b, 0x86, 0xfc, 0xfe, 0x31, 0xd2, 0x8b, 0xc8, 0x8b, 0xda,
        0xa1, 0x00, 0x10, 0x99, low, 0xc1, high, 0xd3, 0x8b, 0xc8,
        0x8a, 0x86, 0xff, 0xfe, 0x30, 0xe4, 0x05, 200, 0, 0xba, 15, 0,
        0xf7, 0xe2, 0x8b, 0xf8, 0x89, 0x8d, 0xf3, 0x1f,
    ];
    let mut ctx = SpanCtx { body_end: raw.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(260, ("W".into(), "word".into()));
    ctx.frame_locals.insert(257, ("I".into(), "byte".into()));
    ctx.variables.insert(0x1000, ("G".into(), "integer".into()));
    ctx.variables.insert(0x2000, ("T".into(), "record".into()));
    ctx.record_layouts.insert(0x2000, RecordLayoutMirror {
        count: 210, stride: 15, lo: 1, fields: vec![(2, "integer".into(), None)],
    });
    Engine::new(disassemble_rs(&raw, 0, &Default::default()), ctx, false)
}

#[test]
fn mixed_sum_and_difference_store_the_low_word() {
    for (low, high, op) in [(0x03, 0x13, "+"), (0x2b, 0x1b, "-")] {
        let mut engine = sample(low, high);
        assert!(matches!(engine.attempt_ifield_zero_store(0), RowVerdict::Commit(16)));
        assert_eq!(engine.found.flats[&0], (
            engine.ctx.body_end, vec![format!("  T[I + 200].F0002 := G {op} W;")],
        ));
    }
}

#[test]
fn require_matching_carry_types_and_uninterrupted_index() {
    let mut signed = sample(3, 0x13);
    signed.ctx.frame_locals.get_mut(&260).unwrap().1 = "integer".into();
    let mut split = sample(3, 0x13);
    split.jumpers.insert(split.insns[9].addr, vec![200]);
    let mut relocated = sample(3, 0x13);
    relocated.insns[4].reloc = true;
    for mut engine in [sample(3, 0x1b), signed, split, relocated] {
        assert!(matches!(engine.attempt_ifield_zero_store(0), RowVerdict::Next));
    }
}
