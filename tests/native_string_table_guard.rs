#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01: if Byte(T[0][22]) <> 0 then S := S + 'a'.
// The three string helper calls retain their TPU placeholders.
fn guards(offsets: &[(u8, u8)]) -> Engine {
    let mut code = Vec::new();
    for &(offset, jump) in offsets {
        code.extend_from_slice(&[
            0x80, 0x3e, offset, 0x10, 0, jump, 42,
            0x8d, 0xbe, 0, 0xfe, 0x16, 0x57, 0x8d, 0xbe, 0, 0xff, 0x16, 0x57,
            0x9a, 0, 0, 0, 0, 0xbf, 0, 0, 0x0e, 0x57, 0x9a, 0, 0, 0, 0,
            0x8d, 0xbe, 0, 0xff, 0x16, 0x57, 0xb8, 0xff, 0, 0x50, 0x9a, 0, 0, 0, 0,
        ]);
    }
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.variables.insert(0x1000, ("G1000".into(), "table".into()));
    ctx.table_layouts.insert(0x1000, (3, 31, "string".into(), Some(30)));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn consecutive_character_guards_keep_separate_joins() {
    let mut engine = guards(&[(22, 0x74), (23, 0x74), (66, 0x75)]);
    for (start, expected) in [
        (0, "  if Byte(G1000[0][22]) <> 0 then"),
        (49, "  if Byte(G1000[0][23]) <> 0 then"),
        (98, "  if Byte(G1000[2][4]) = 0 then"),
    ] {
        let pos = engine.by_addr[&start];
        assert!(matches!(engine.attempt_len_if(pos), RowVerdict::Commit(end) if end == pos + 2));
        assert_eq!(engine.found.conds[&start], (start + 49, expected.into(), start + 7));
    }
}

#[test]
fn reject_length_bytes_outside_cells_and_ambiguous_tables() {
    for off in [31, 62, 94] {
        assert!(matches!(guards(&[(off, 0x74)]).attempt_len_if(0), RowVerdict::Next));
    }
    let mut engine = guards(&[(22, 0x74)]);
    engine.ctx.variables.insert(0x1010, ("G1010".into(), "table".into()));
    engine.ctx.table_layouts.insert(0x1010, (2, 8, "string".into(), Some(7)));
    assert!(matches!(engine.attempt_len_if(0), RowVerdict::Next));
}
