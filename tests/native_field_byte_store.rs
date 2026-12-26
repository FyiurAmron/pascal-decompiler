#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::RecordLayoutMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.0 and 7.01 STORE: Keys: array[0..8] of record X,Y: Integer end;
// Flags: array[0..2000] of Byte; procedure P has 257 bytes of pad then I: Byte.
// Flags[Keys[I].Y + 1000] := 0; Flags[Keys[I].X + 3] := 1
fn store(field: u8, adjust: i16, value: u8) -> Engine {
    let [lo, hi] = adjust.to_le_bytes();
    let code = [
        0x8a, 0x86, 0xfd, 0xfe, 0x30, 0xe4, 0x8b, 0xf8, 0xd1, 0xe7, 0xd1, 0xe7,
        0x8b, 0x85, field, 0, 0x05, lo, hi, 0x8b, 0xf8, 0xc6, 0x85, 0x74, 0, value,
    ];
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(259, ("I".into(), "byte".into()));
    ctx.variables.insert(0x50, ("Keys".into(), "record".into()));
    ctx.record_layouts.insert(0x50, RecordLayoutMirror {
        count: 9, stride: 4, lo: 0,
        fields: vec![(0, "integer".into(), None), (2, "integer".into(), None)],
    });
    ctx.variables.insert(0x74, ("Flags".into(), "table".into()));
    ctx.table_layouts.insert(0x74, (2001, 1, "byte".into(), None));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn byte_store_indexes_by_adjusted_record_field() {
    for (mut engine, line) in [
        (store(0x52, 1000, 0), "  Flags[Keys[I].F0002 + 1000] := 0;"),
        (store(0x50, 3, 1), "  Flags[Keys[I].F0000 + 3] := 1;"),
    ] {
        assert!(matches!(engine.attempt_byte_table_store(0), RowVerdict::Commit(9)));
        assert_eq!(engine.found.flats[&0], (26, vec![line.to_string()]));
    }
}

#[test]
fn field_index_requires_uninterrupted_load_and_known_layouts() {
    let mut branch = store(0x52, 1000, 0);
    branch.jumpers.insert(branch.insns[6].addr, vec![99]);
    let mut relocated = store(0x52, 1000, 0);
    relocated.insns[6].reloc = true;
    let mut unknown = store(0x52, 1000, 0);
    unknown.ctx.table_layouts.clear();
    for mut engine in [branch, relocated, unknown, store(0x51, 1000, 0), store(0x52, 2, 0)] {
        assert!(matches!(engine.attempt_byte_table_store(0), RowVerdict::Next));
    }
}
