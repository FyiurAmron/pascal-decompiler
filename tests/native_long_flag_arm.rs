#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: if B <> 0 then begin Inc(I) {35 times}; goto Done end;
// if Length(S) = I then Inc(I); Done: Inc(I).
fn example() -> Engine {
    let mut code = vec![0x80, 0xbe, 0xff, 0xfe, 0, 0x75, 3, 0xe9, 142, 0];
    let inc = [0xff, 0x86, 0xfc, 0xfe];
    for _ in 0..35 {
        code.extend(inc);
    }
    code.extend([0xeb, 15, 0xa0, 0, 0x10, 0x30, 0xe4, 0x3b, 0x86, 0xfc, 0xfe, 0x75, 4]);
    code.extend(inc);
    code.extend(inc);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(257, ("B".into(), "byte".into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn inverted_byte_guard_keeps_short_arm_exit() {
    let mut e = example();
    assert!(matches!(e.attempt_local_if(0), RowVerdict::Commit(3)));
    assert_eq!(e.found.conds[&0], (152, "  if B <> 0 then".into(), 10));
    assert!(!e.consumed.contains(&38));
}

#[test]
fn no_long_arm_without_shared_join_or_private_header() {
    let mut e = example();
    e.jumpers.remove(&167);
    e.attempt_local_if(0);
    assert!(!e.found.conds.contains_key(&0));
    let mut e = example();
    e.jumpers.insert(7, vec![166]);
    e.label_addrs.insert(7);
    e.attempt_local_if(0);
    assert!(!e.found.conds.contains_key(&0));
}
