#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn engine(bytes: &[u8], parameter: bool) -> Engine {
    let mut ctx = SpanCtx::default();
    ctx.body_end = bytes.len() as i64;
    if parameter {
        ctx.param_temps.insert(256, "S".into());
    } else {
        ctx.frame_locals.insert(256, ("S".into(), "string".into()));
    }
    ctx.frame_locals.insert(258, ("I".into(), "integer".into()));
    ctx.frame_locals.insert(260, ("W".into(), "word".into()));
    Engine::new(disassemble_rs(bytes, 0, &Default::default()), ctx, false)
}

#[test]
fn widened_length_short_and_near() {
    // TPC 7.01: if W = Length(S) then Inc(I);
    let short = b"\x8a\x86\x00\xff\x30\xe4\x3b\x86\xfc\xfe\x75\x04\xff\x86\xfe\xfe";
    let mut e = engine(short, false);
    assert_eq!(e.attempt_len_if(0), RowVerdict::Commit(4));
    assert_eq!(e.found.conds[&0], (16, "  if W = Length(S) then".into(), 12));

    // if I = Length(S) then begin {36 Inc(W) statements} end;
    let mut near = b"\x8a\x86\x00\xff\x30\xe4\x3b\x86\xfe\xfe\x74\x03\xe9\x90\x00".to_vec();
    near.extend(b"\xff\x86\xfc\xfe".repeat(36));
    let mut e = engine(&near, true);
    assert_eq!(e.attempt_len_if(0), RowVerdict::Commit(5));
    assert_eq!(e.found.conds[&0], (159, "  if I = Length(S) then".into(), 15));
}

#[test]
fn widened_length_requires_string_and_canonical_jump() {
    let bytes = b"\x8a\x86\x00\xff\x30\xe4\x3b\x86\xfc\xfe\x75\x04\xff\x86\xfe\xfe";
    let mut e = engine(bytes, false);
    e.ctx.frame_locals.insert(256, ("B".into(), "byte".into()));
    assert_eq!(e.attempt_len_if(0), RowVerdict::Next);
    let near = b"\x8a\x86\x00\xff\x30\xe4\x3b\x86\xfe\xfe\x74\x03\xe9\x04\x00\xff\x86\xfc\xfe";
    assert_eq!(engine(near, true).attempt_len_if(0), RowVerdict::Next);
}
