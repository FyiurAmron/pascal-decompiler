#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01, TPD13ED.P3CFB: retain the short jump over the rest
// of the body, reduced here to one NOP, and its repeat test.
fn loop_body(count: i64, test_slot: u8) -> Engine {
    let code = [
        0xff, 0x46, 0xfe,                         // Inc(I)
        0x8b, 0x7e, 0xfe, 0xd1, 0xe7,             // DI := 2 * I
        0x83, 0xbd, 0x00, 0x10, 0,               // cmp T[I], 0
        0x75, 2, 0xeb, 1, 0x90,                  // jne body; jmp test
        0x83, 0x7e, test_slot, 60, 0x75, 0xe8,   // until I = 60
    ];
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(2, ("I".into(), "word".into()));
    ctx.frame_locals.insert(4, ("J".into(), "word".into()));
    ctx.variables.insert(0x1000, ("T".into(), "table".into()));
    ctx.table_layouts.insert(0x1000, (count, 2, "integer".into(), None));
    let mut e = Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false);
    assert!(matches!(e.attempt_word_table_goto(1), RowVerdict::Commit(6)));
    assert!(matches!(e.attempt_local_repeat(7), RowVerdict::Commit(9)));
    e
}

#[test]
fn guarded_table_continue_targets_the_until_test() {
    let e = loop_body(61, 0xfe);
    assert_eq!(e.found.flats[&3], (17, vec!["  if T[I] = 0 then Continue;".into()]));
    assert!(e.found.gotos.is_empty());
    assert_eq!(e.found.repeats[&18], (0, 24, "  until I = 60;".into()));
}

#[test]
fn short_table_or_different_counter_keeps_transfer_for_fixup() {
    for e in [loop_body(60, 0xfe), loop_body(61, 0xfc)] {
        assert!(e.found.flats.is_empty());
        assert_eq!(e.found.gotos[&3].0, 18);
    }
}
