#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn example() -> Engine {
    // TPC 7.01: I := 3; goto Body; repeat Inc(I); Body: Inc(Status);
    // if Status = 0 then Pad := '' else goto Done until I = 6; Done: Pad := ''
    let code = b"\xc7\x86\xfe\xfe\x03\x00\xeb\x04\xff\x86\xfe\xfe\xff\x06\x50\x00\
                 \x83\x3e\x50\x00\x00\x75\x07\xc6\x86\x00\xff\x00\xeb\x02\xeb\x07\
                 \x83\xbe\xfe\xfe\x06\x75\xe1\xc6\x86\x00\xff\x00";
    let ctx = SpanCtx {
        body_end: code.len() as i64,
        variables: [(80, ("Status".into(), "integer".into()))].into(),
        frame_locals: [(258, ("I".into(), "word".into()))].into(),
        ..Default::default()
    };
    let mut e = Engine::new(disassemble_rs(code, 0, &Default::default()), ctx, false);
    e.consumed.extend(0..4);
    e.found.gotos.insert(6, (12, "  goto L000C;".into(), 8));
    e.found.flats.insert(8, (12, vec!["  Inc(I);".into()]));
    e.found.flats.insert(12, (16, vec!["  Inc(Status);".into()]));
    assert!(matches!(e.attempt_num_if(4), RowVerdict::Commit(6)));
    e.consumed.insert(6);
    e.found.flats.insert(23, (28, vec!["  Pad := '';".into()]));
    e
}

#[test]
fn status_else_owns_the_jump_to_until() {
    let mut e = example();
    assert!(matches!(e.attempt_local_repeat(9), RowVerdict::Commit(11)));
    assert_eq!(e.found.repeats[&32], (8, 39, "  until I = 6;".into()));
    assert_eq!(e.found.elses[&16], (30, 32, 28));
    assert_eq!(e.found.gotos[&30].0, 39);
}

#[test]
fn status_repeat_needs_a_private_consumed_skip() {
    let mut shared = example();
    shared.jumpers.get_mut(&32).unwrap().push(39);
    let mut raw = example();
    raw.consumed.remove(&7);
    let mut missing = example();
    missing.found.elses.clear();
    for mut e in [shared, raw, missing] {
        assert!(matches!(e.attempt_local_repeat(9), RowVerdict::Next));
    }
}
