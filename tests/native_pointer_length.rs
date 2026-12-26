#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: G is an array of pointers to records with a string
// after nine bytes. A local string precedes the three Word locals.
fn example(tail: &[u8]) -> Engine {
    let mut code = vec![
        0x8b, 0xbe, 0xfe, 0xfe, 0xd1, 0xe7, 0xd1, 0xe7,
        0xc4, 0xbd, 0x52, 0, 0x26, 0x8a, 0x45, 9, 0x30, 0xe4,
    ];
    code.extend_from_slice(tail);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.variables.insert(0x52, ("G".into(), "table".into()));
    ctx.table_layouts.insert(0x52, (101, 4, "pointer".into(), None));
    ctx.pointer_layouts.insert(0x52, [(9, ("string".into(), Some(255)))].into());
    for (depth, name) in [(258, "I"), (260, "J"), (262, "N")] {
        ctx.frame_locals.insert(depth, (name.into(), "word".into()));
    }
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

const SAVE: &[u8] = &[0x89, 0x86, 0xfa, 0xfe];

#[test]
fn saves_and_tests_widened_string_length() {
    let mut save = example(SAVE);
    assert!(matches!(save.attempt_ptr_empty(0), RowVerdict::Commit(7)));
    assert_eq!(save.found.flats[&0], (22, vec!["  N := Length(G[I]^.F0009);".into()]));
    let mut test = example(&[0x3b, 0x86, 0xfc, 0xfe, 0x75, 1, 0x90]);
    assert!(matches!(test.attempt_ptr_empty(0), RowVerdict::Commit(8)));
    assert_eq!(test.found.conds[&0], (25, "  if Length(G[I]^.F0009) = J then".into(), 24));
}

#[test]
fn length_needs_string_field_word_counter_and_unbroken_setup() {
    let mut missing = example(SAVE);
    missing.ctx.pointer_layouts.clear();
    let mut narrow = example(SAVE);
    narrow.ctx.frame_locals.get_mut(&258).unwrap().1 = "byte".into();
    let mut entered = example(SAVE);
    entered.jumpers.insert(12, vec![100]);
    for mut bad in [missing, narrow, entered, example(&[0x3b, 0x86, 0xfc, 0xfe])] {
        assert!(matches!(bad.attempt_ptr_empty(0), RowVerdict::Next));
        assert!(bad.consumed.is_empty());
    }
}
