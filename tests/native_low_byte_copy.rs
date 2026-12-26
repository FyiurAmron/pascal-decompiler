#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01 LOW.PAS: G: Integer; B: Byte after a Byte or string.
// B := Byte(G); if ShortInt(B) < G then G := 1
fn caller(code: &[u8], depth: i64, kind: &str) -> Engine {
    let mut ctx = SpanCtx::default();
    ctx.variables.insert(0x50, ("G".into(), "integer".into()));
    ctx.frame_locals.insert(depth, ("B".into(), kind.into()));
    Engine::new(disassemble_rs(code, 0, &Default::default()), ctx, false)
}

#[test]
fn narrow_integer_without_consuming_signed_reload() {
    for (depth, code, end) in [
        (2, &b"\xa0\x50\x00\x88\x46\xfe\x8a\x46\xfe\x98"[..], 6),
        (257, &b"\xa0\x50\x00\x88\x86\xff\xfe\x8a\x86\xff\xfe\x98"[..], 7),
    ] {
        let mut engine = caller(code, depth, "byte");
        assert!(matches!(engine.attempt_byte_copy(0), RowVerdict::Commit(2)));
        assert_eq!(engine.found.flats[&0], (end, vec!["  B := Byte(G);".into()]));
        assert!(!engine.consumed.contains(&2));
    }
}

#[test]
fn reject_wrong_kind_noncanonical_depth_and_interior_jump() {
    let raw = b"\xa0\x50\x00\x88\x46\xfe";
    let mut wrong = caller(raw, 2, "word");
    let mut wide = caller(b"\xa0\x50\x00\x88\x86\xfe\xff", 2, "byte");
    let mut branch = caller(b"\xa0\x50\x00\x88\x46\xfe\xeb\xfb", 2, "byte");
    for engine in [&mut wrong, &mut wide, &mut branch] {
        assert!(matches!(engine.attempt_byte_copy(0), RowVerdict::Next));
    }
}
