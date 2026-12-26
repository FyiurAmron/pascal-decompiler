#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s1b_drive::drive_scan;
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: two deep Word locals compared inside a repeat. The
// equality arm ends in a short goto past the repeat test.
fn example() -> Engine {
    let mut code = vec![
        0x90, 0x90, 0x8b, 0x86, 0xf6, 0xfd, 0x3b, 0x86, 0xfe, 0xfd,
        0x74, 3, 0xe9, 130, 0,
    ];
    code.extend([0x90; 128]);
    code.extend([0xeb, 2, 0x90, 0x90, 0x90, 0x90]);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(522, ("Value".into(), "word".into()));
    ctx.frame_locals.insert(514, ("Index".into(), "word".into()));
    let mut e = Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false);
    e.found.conds.insert(0, (149, "  if Ready then".into(), 1));
    e.found.conds.insert(147, (149, "  if Done then".into(), 148));
    e
}

#[test]
fn distant_equality_keeps_surrounding_guards_and_goto() {
    let mut e = example();
    let original = e.found.conds.clone();
    assert_eq!(drive_scan(&mut e, true), Some(true));
    assert!(!e.found.gotos.contains_key(&2), "the until test cannot carry a goto label");
    assert_eq!(e.found.conds[&2], (145, "  if Value = Index then".into(), 15));
    for (addr, guard) in original {
        assert_eq!(e.found.conds[&addr], guard);
    }
    assert_eq!(e.found.gotos[&143].0, 147);
}

#[test]
fn distant_equality_requires_private_header_and_matching_words() {
    let mut entered = example();
    entered.label_addrs.insert(12);
    entered.jumpers.insert(12, vec![147]);
    let mut wrong_type = example();
    wrong_type.ctx.frame_locals.get_mut(&514).unwrap().1 = "byte".into();
    let mut crossing = example();
    crossing.found.conds.insert(1, (143, "  if Earlier then".into(), 2));
    for mut e in [entered, wrong_type, crossing] {
        let original = e.found.conds.clone();
        assert!(matches!(e.attempt_local_repeat(2), RowVerdict::Next));
        assert_eq!(e.found.conds, original);
        assert!(e.consumed.is_empty());
    }
}
