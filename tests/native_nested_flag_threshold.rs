#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: if F <> 0 then begin if X >= 22 then begin Inc(G);
// goto Done end else Dec(G) end else G := 0. Keep the 165-byte
// distance from the join to Done without depending on WriteLn calls.
fn example() -> Engine {
    let mut code = vec![
        0x80, 0xbe, 0xff, 0xfe, 0, 0x74, 0x15, 0x83, 0x7e, 4, 22, 0x7c, 9,
        0xff, 6, 0x52, 0, 0xe9, 0xb2, 0, 0xeb, 4, 0xff, 0x0e, 0x52, 0,
        0xeb, 5, 0x31, 0xc0, 0xa3, 0x52, 0,
    ];
    code.extend([0x90; 166]);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(257, ("F".into(), "byte".into()));
    ctx.slots.push(ParamSlotMirror {
        offset: 4, size: 2, is_var: false, typename: "Integer".into(),
        capacity: None, is_link: false, is_result: false,
    });
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn nested_guards_preserve_success_transfer() {
    let mut engine = example();
    assert!(matches!(engine.attempt_local_if(0), RowVerdict::Commit(4)));
    assert_eq!(engine.found.conds[&0], (33, "  if F <> 0 then".into(), 7));
    assert_eq!(engine.found.conds[&7], (26, "  if A0 >= 22 then".into(), 13));
    assert_eq!(engine.found.elses[&0], (28, 33, 26));
    assert_eq!(engine.found.elses[&7], (22, 26, 20));
    assert!(engine.consumed.contains(&6) && engine.consumed.contains(&8));
    assert!(!engine.consumed.contains(&5));
}

#[test]
fn nested_guards_need_private_arms_and_signed_threshold() {
    let mut shared = example();
    shared.jumpers.get_mut(&22).unwrap().push(198);
    let mut unsigned = example();
    unsigned.ctx.slots[0].typename = "Word".into();
    let mut wrong_join = example();
    wrong_join.insns[6].branch_target = Some(33);
    for mut engine in [shared, unsigned, wrong_join] {
        assert!(matches!(engine.attempt_local_if(0), RowVerdict::Next));
        assert!(engine.found.elses.is_empty());
        assert!(engine.consumed.is_empty());
    }
}
