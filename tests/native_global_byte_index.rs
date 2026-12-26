#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: for N := 1 to 1024 do T[I] := 0;
// N: Word; I: Byte; T: array[0..1024] of Byte. DS fixups rebased.
fn sample() -> Engine {
    let raw = [
        0xc7, 6, 0, 1, 1, 0, 0xeb, 4, 0xff, 6, 0, 1,
        0xa0, 2, 1, 0x30, 0xe4, 0x8b, 0xf8, 0xc6, 0x85, 4, 1, 0,
        0x81, 0x3e, 0, 1, 0, 4, 0x75, 0xe8,
    ];
    let mut ctx = SpanCtx { body_end: raw.len() as i64, main_body: true, ..Default::default() };
    ctx.variables.insert(0x100, ("N".into(), "word".into()));
    ctx.variables.insert(0x102, ("I".into(), "byte".into()));
    ctx.variables.insert(0x104, ("T".into(), "table".into()));
    ctx.table_layouts.insert(0x104, (1025, 1, "byte".into(), None));
    Engine::new(disassemble_rs(&raw, 0, &Default::default()), ctx, false)
}

#[test]
fn global_byte_index_is_independent_of_word_counter() {
    let mut e = sample();
    assert!(matches!(e.attempt_byte_table_store(3), RowVerdict::Commit(7)));
    assert_eq!(e.found.flats[&12], (24, vec!["  T[I] := 0;".to_string()]));
    assert_eq!(e.consumed.len(), 4);
}

#[test]
fn global_byte_index_requires_an_uninterrupted_unsigned_load() {
    let mut signed = sample();
    signed.ctx.variables.get_mut(&0x102).unwrap().1 = "shortint".into();
    let mut split = sample();
    split.jumpers.insert(split.insns[4].addr, vec![100]);
    let mut relocated = sample();
    relocated.insns[5].reloc = true;
    for mut e in [signed, split, relocated] {
        assert!(matches!(e.attempt_byte_table_store(3), RowVerdict::Next));
    }
}
