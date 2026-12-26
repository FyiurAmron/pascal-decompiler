#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn scan(bytes: &[u8], end: Option<i64>) -> Engine {
    let mut ctx = SpanCtx {
        g_plus: true, linked_prefix_end: end, body_end: bytes.len() as i64,
        ..Default::default()
    };
    ctx.frame_locals.insert(2, ("I".into(), "integer".into()));
    ctx.frame_locals.insert(261, ("N".into(), "byte".into()));
    ctx.variables.insert(2000, ("W".into(), "word".into()));
    ctx.entries.insert(2, [(0, "F".into())].into());
    ctx.cross_names.insert((2,0), "U.F".into());
    ctx.cross_slots.insert((2,0), vec![]);
    ctx.cross_results.insert((2,0), "Boolean".into());
    ctx.cross_bytes.insert(2 << 16, 0);
    Engine::new(disassemble_rs(bytes, 0, &[143].into()), ctx, false)
}

#[test]
fn narrow_word_into_verified_storage_only() {
    let code = [0x8a, 0x46, 0xfe, 0xa2, 6, 0];
    for limit in [None, Some(6)] {
        assert_eq!(scan(&code, limit).attempt_bundle_rows(0, false), RowVerdict::Next);
    }
    let mut e = scan(&code, Some(7));
    assert_eq!(e.attempt_bundle_rows(0, false), RowVerdict::Commit(2));
    assert_eq!(e.found.flats[&0].1, ["  LinkedDataPrefix[4] := Byte(I);"]);
}

#[test]
fn poll_rechecks_the_same_prefix_byte() {
    let mut code = vec![0x90; 140];
    code.extend_from_slice(&[
        0x9a,0,0,2,0, 8,0xc0, 0x75,24, 0xa1,0xd0,7, 0x25,4,0, 0x3d,4,0, 0x74,13,
        0x8a,0x86,0xfb,0xfe, 0x3a,6,6,0, 0x74,3, 0xe9,0x53,0xff,
        0x8a,0x86,0xfb,0xfe, 0x3a,6,6,0, 0x75,1, 0x90,0x90,
    ]);
    let mut e = scan(&code, Some(7));
    assert_eq!(e.attempt_bundle_rows(140, false), RowVerdict::Commit(154));
    assert_eq!(e.found.repeats[&140].2, "  until U.F or ((W and 4) = 4) or (N = LinkedDataPrefix[4]);");
    code[179] = 5;
    let mut bad = scan(&code, Some(7));
    assert_eq!(bad.attempt_bundle_rows(140, false), RowVerdict::Next);
    assert!(bad.consumed.is_empty());
}
