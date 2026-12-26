#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: T is array[0..2000] of Byte, I follows a local string.
fn store(a: u16, b: u16, value: u8) -> Engine {
    let mut code = vec![0x8a, 0x86, 0xff, 0xfe, 0x30, 0xe4];
    for addend in [a, b] {
        code.push(0x05);
        code.extend(addend.to_le_bytes());
    }
    code.extend([0x8b, 0xf8, 0xc6, 0x85, 0x50, 0, value]);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.variables.insert(80, ("T".into(), "table".into()));
    ctx.table_layouts.insert(80, (2001, 1, "byte".into(), None));
    ctx.frame_locals.insert(257, ("I".into(), "byte".into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn byte_store_preserves_the_order_of_two_additions() {
    for (a, b, k) in [(1000, 200, 1), (1000, 200, 0), (3, 4, 7)] {
        let mut engine = store(a, b, k);
        assert!(matches!(engine.attempt_byte_table_store(0), RowVerdict::Commit(6)));
        assert_eq!(engine.found.flats[&0], (19, vec![format!("  T[I + {a} + {b}] := {k};")]));
    }
}

#[test]
fn two_additions_require_an_uninterrupted_byte_index() {
    let mut engine = store(1000, 200, 1);
    engine.jumpers.insert(9, vec![40]);
    assert!(matches!(engine.attempt_byte_table_store(0), RowVerdict::Next));
    let mut engine = store(1000, 200, 0);
    engine.ctx.frame_locals.get_mut(&257).unwrap().1 = "word".into();
    assert!(matches!(engine.attempt_byte_table_store(0), RowVerdict::Next));
    assert!(matches!(store(1000, 0, 1).attempt_byte_table_store(0), RowVerdict::Next));
}
