#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn example() -> Engine {
    // TPC 7.01: if B then Select(3) else Select(1); Inc(G)
    let code = [
        0x80, 0x7e, 6, 0, 0x74, 10,
        0xb8, 3, 0, 0x50, 0x0e, 0xe8, 0xd4, 0xff, 0xeb, 8,
        0xb8, 1, 0, 0x50, 0x0e, 0xe8, 0xca, 0xff, 0xff, 6, 0x50, 0,
    ];
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.slots.push(ParamSlotMirror {
        offset: 6, size: 2, typename: "Boolean".into(), capacity: None,
        is_var: false, is_link: false, is_result: false,
    });
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn boolean_selects_call_argument() {
    let mut e = example();
    assert!(matches!(e.attempt_param_cond(0), RowVerdict::Commit(2)));
    assert_eq!(e.found.conds[&0], (24, "  if A0 then".into(), 6));
    assert_eq!(e.found.elses[&0], (16, 24, 14));
    assert!(e.consumed.contains(&6));
}

#[test]
fn require_boolean_and_matching_calls() {
    let mut e = example();
    e.ctx.slots[0].typename = "Byte".into();
    assert!(matches!(e.attempt_param_cond(0), RowVerdict::Next));
    let mut e = example();
    e.insns[10].branch_target = Some(42);
    assert!(matches!(e.attempt_param_cond(0), RowVerdict::Next));
}
