#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: if Flags[I] = 1 then begin Close(F); Exit end; Close(F).
// Reduce each Close to its call to isolate the two control-flow edges.
fn example(displacement: u8) -> Engine {
    let code = [
        0x8b, 0xbe, 0xfe, 0xfe, 0x80, 0xbd, 0, 4, 1, 0x75, 7,
        0x9a, 1, 0, 2, 0, 0xeb, displacement, 0x9a, 1, 0, 2, 0,
    ];
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(258, ("I".into(), "word".into()));
    ctx.variables.insert(1024, ("Flags".into(), "table".into()));
    ctx.table_layouts.insert(1024, (32, 1, "byte".into(), None));
    Engine::new(disassemble_rs(&code, 0, &[14, 21].into()), ctx, false)
}

#[test]
fn exit_stays_inside_guard_and_second_call_outside() {
    let mut engine = example(5);
    assert!(matches!(engine.attempt_byte_table_if(0), RowVerdict::Commit(3)));
    assert_eq!(engine.found.conds[&0], (18, "  if Flags[I] = 1 then".into(), 11));
    assert_eq!(engine.consumed.len(), 3);
}

#[test]
fn table_guard_rejects_other_escapes_and_external_entries() {
    let mut entered = example(5);
    entered.label_addrs.insert(11);
    entered.jumpers.insert(11, vec![18]);
    for mut engine in [entered, example(6)] {
        assert!(matches!(engine.attempt_byte_table_if(0), RowVerdict::Next));
        assert!(engine.consumed.is_empty());
    }
}
