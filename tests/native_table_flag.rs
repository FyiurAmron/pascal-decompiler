#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Rebased TPD17C6 pair. Static TPC 7.01 emitted the same executable
// for the two raw skips and the combined condition in the unit.
fn guards(second_distance: u8) -> Engine {
    let mut code = vec![
        0x8a, 0x86, 0xff, 0xfe, 0x30, 0xe4, 0x05, 0x00, 0x02, 0x8b, 0xf8,
        0x80, 0xbd, 0x00, 0x10, 0, 0x75, 3, 0xe9, 170, 0,
        0x80, 0xbe, 0xfe, 0xfe, 0, 0x74, 3, 0xe9, second_distance, 0,
    ];
    code.resize(189, 0x90);
    // The true arm jumps past the instruction at the shared join.
    code.extend_from_slice(&[0xeb, 1, 0x90, 0x90]);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(257, ("I".into(), "byte".into()));
    ctx.frame_locals.insert(258, ("Flag".into(), "byte".into()));
    ctx.variables.insert(0x1000, ("T".into(), "table".into()));
    ctx.table_layouts.insert(0x1000, (1024, 1, "byte".into(), None));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn biased_table_and_flag_have_one_far_join() {
    let mut engine = guards(160);
    assert!(matches!(engine.attempt_byte_table_goto(0), RowVerdict::Commit(10)));
    assert_eq!(engine.found.conds[&0],
        (191, "  if (T[I + 512] <> 0) and (Flag = 0) then".to_string(), 31));
    assert!(engine.found.gotos.is_empty());
}

#[test]
fn separate_joins_or_external_entry_keep_the_first_goto() {
    let mut entered = guards(160);
    entered.jumpers.get_mut(&21).unwrap().push(192);
    for mut engine in [guards(161), entered] {
        assert!(matches!(engine.attempt_byte_table_goto(0), RowVerdict::Commit(7)));
        assert!(engine.found.conds.is_empty());
    }
}
