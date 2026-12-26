#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01 retains the jump around the failure arm after Exit.
// Model both a join already owned by an outer else and a free goto.
fn example(long: bool) -> Engine {
    let mut code = vec![
        0xff, 0x76, 0xfe, 0xb0, 5, 0x50, 0x0e, 0xe8, 0xf6, 0xfe,
        0x3d, 7, 0, 0x74, 5, 0xe9, 0, 0, 0xeb, 27,
    ];
    for call in 1..=5 {
        code.extend([0x9a, call, 0, 2, 0]);
    }
    if long {
        code[19] = 28;
        code.extend([0xe9, 160, 0]);
    } else {
        code.extend([0xeb, 120]);
    }
    let join = code.len();
    code.extend([0xeb, 2]);
    code.resize(join + if long { 160 } else { 120 }, 0x90);
    let displacement = (code.len() - 18) as u16;
    code[16..18].copy_from_slice(&displacement.to_le_bytes());
    let mut ctx = SpanCtx {
        body_start: 0x100, body_end: 0x100 + code.len() as i64, spans: vec![0],
        ..Default::default()
    };
    ctx.frame_locals.insert(2, ("W".into(), "word".into()));
    let slot = |offset, kind: &str| ParamSlotMirror {
        offset, size: 2, is_var: false, typename: kind.into(),
        capacity: None, is_link: false, is_result: false,
    };
    ctx.params.insert(0, vec![slot(8, "Word"), slot(6, "Byte")]);
    ctx.results.insert(0, "Word".into());
    Engine::new(disassemble_rs(&code, 0x100, &Default::default()), ctx, false)
}

#[test]
fn exit_else_preserves_join_ownership() {
    for long in [false, true] {
        let mut engine = example(long);
        if long {
            engine.consumed.insert(15);
        }
        assert!(matches!(engine.attempt_case(0), RowVerdict::Commit(7)));
        let join = if long { 0x130 } else { 0x12f };
        assert_eq!(engine.found.elses[&0x100], (0x114, join, 0x112));
        assert_eq!(engine.found.conds[&0x100].0, join);
        assert!(engine.consumed.contains(&8));
        assert_eq!(engine.consumed.contains(&15), long);
    }
}

#[test]
fn exit_else_requires_both_exits_and_private_skip() {
    for index in [7, 14] {
        let mut engine = example(true);
        engine.insns[index].branch_target = Some(0x130);
        engine.attempt_case(0);
        assert!(engine.found.elses.is_empty());
    }
    let mut engine = example(true);
    engine.jumpers.insert(0x112, vec![0x110]);
    engine.attempt_case(0);
    assert!(engine.found.elses.is_empty());
}
