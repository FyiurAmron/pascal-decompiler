#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, SpanCtx};
use tpdecomp_rs::s1b_drive::tail;
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.0/7.01: if Buf = S then begin Delete(S, I, 1); goto Done end
// else Buf := ''; followed by the for-loop tail. Shorten the condition
// and then body, retaining both jumps and the original frame depths.
fn example() -> Engine {
    let bytes = [
        0x90, 0x75, 4, 0xeb, 0x11, 0xeb, 5, 0xc6, 0x86, 0xf8, 0xfe, 0,
        0x8b, 0x86, 0xfe, 0xfe, 0x3b, 0x86, 0xf6, 0xfe, 0x75, 0xeb, 0x90,
    ];
    let ctx = SpanCtx { body_end: 23, ..Default::default() };
    let mut engine = Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
    engine.found.fors.insert(0, (1, 12, 22, "  for I := 1 to N do".into(), None, true, None));
    engine.found.conds.insert(1, (7, "  if Buf = S then".into(), 3));
    engine.found.gotos.insert(3, (22, "  goto L0016;".into(), 5));
    engine.found.gotos.insert(5, (12, "  goto L000C;".into(), 7));
    engine.found.flats.insert(7, (12, vec!["  Buf := '';".into()]));
    engine.found.flats.insert(22, (23, vec!["  WriteLn;".into()]));
    engine.consumed.extend(0..9);
    engine
}

#[test]
fn loop_exit_and_else_jump_have_distinct_owners() {
    let mut engine = example();
    assert_eq!(tail(&mut engine), Some(false));
    assert_eq!(engine.found.elses[&1], (7, 12, 5));
    assert_eq!(engine.found.conds[&1].0, 12);
    assert_eq!(engine.found.gotos[&3].0, 22);
    assert!(!engine.found.gotos.contains_key(&5));
    assert!(engine.consumed.contains(&3));
}

#[test]
fn reset_with_another_entry_stays_separate() {
    let mut engine = example();
    engine.jumpers.get_mut(&7).unwrap().push(0);
    assert_eq!(tail(&mut engine), Some(false));
    assert!(engine.found.elses.is_empty());
    assert_eq!(engine.found.conds[&1].0, 7);
}
