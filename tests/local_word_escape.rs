#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn engine(bytes: &[u8]) -> Engine {
    let mut ctx = SpanCtx::default();
    ctx.body_end = bytes.len() as i64;
    ctx.frame_locals.insert(90, ("W".into(), "word".into()));
    ctx.frame_locals.insert(562, ("D".into(), "word".into()));
    Engine::new(disassemble_rs(bytes, 0, &Default::default()), ctx, false)
}

#[test]
fn local_word_escape_to_shared_label() {
    // TPC 7.01: if W = 4 then goto Done; {45 Inc(W) statements}
    // if D = 9999 then goto Done; Inc(W); Done: ...
    let mut bytes = b"\x83\x7e\xa6\x04\x75\x03\xe9\x94\x00".to_vec();
    bytes.extend(b"\xff\x46\xa6".repeat(45));
    bytes.extend_from_slice(b"\x81\xbe\xce\xfd\x0f\x27\x75\x02\xeb\x03\xff\x46\xa6\x90");
    let mut e = engine(&bytes);
    assert!(matches!(e.attempt_local_if(0), RowVerdict::Commit(3)));
    assert!(matches!(e.attempt_local_if(48), RowVerdict::Commit(51)));
    assert_eq!(e.found.gotos[&0].1, "  if W = 4 then goto L009D;");
    assert_eq!(e.found.gotos[&144].1, "  if D = 9999 then goto L009D;");
}

#[test]
fn local_word_escape_rejects_shortenable_near_jump() {
    let mut e = engine(b"\x83\x7e\xa6\x04\x75\x03\xe9\x03\x00\xff\x46\xa6\x90");
    let _ = e.attempt_local_if(0);
    assert!(e.found.gotos.is_empty());
}
