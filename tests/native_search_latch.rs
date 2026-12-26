#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn search() -> Engine {
    // Static TPC 7.01: I := 1; goto Body; repeat Inc(I); Body:
    // if I = 8 then begin S := ''; goto Done end until I = 30; Done: S := ''
    let code = b"\xc7\x86\xfe\xfe\x01\x00\xeb\x04\xff\x86\xfe\xfe\
                 \x83\xbe\xfe\xfe\x08\x75\x07\xc6\x86\x00\xff\x00\xeb\x07\
                 \x83\xbe\xfe\xfe\x1e\x75\xe7\xc6\x86\x00\xff\x00";
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(258, ("I".into(), "word".into()));
    let mut e = Engine::new(disassemble_rs(code, 0, &Default::default()), ctx, false);
    // Model the statements already recovered before the counter test.
    e.consumed.extend(0..7);
    e.found.gotos.insert(6, (12, "  goto L000C;".into(), 8));
    e.found.flats.insert(8, (12, vec!["  Inc(I);".into()]));
    e.found.conds.insert(12, (26, "  if I = 8 then".into(), 19));
    e.found.flats.insert(19, (24, vec!["  S := '';".into()]));
    e.found.gotos.insert(24, (33, "  goto L0021;".into(), 26));
    e
}

#[test]
fn match_exits_after_counter_test() {
    let mut e = search();
    assert!(matches!(e.attempt_local_repeat(7), RowVerdict::Commit(9)));
    assert_eq!(e.found.repeats[&26], (8, 33, "  until I = 30;".into()));
    assert_eq!(e.found.gotos[&24].0, 33);
}

#[test]
fn keep_raw_or_shared_counter_targets() {
    let mut shared = search();
    shared.jumpers.get_mut(&26).unwrap().push(40);
    let mut raw = search();
    raw.consumed.remove(&4);
    let mut other = search();
    other.found.gotos.get_mut(&24).unwrap().0 = 38;
    for mut e in [shared, raw, other] {
        assert!(matches!(e.attempt_local_repeat(7), RowVerdict::Next));
        assert!(e.found.repeats.is_empty());
    }
}
