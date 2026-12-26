#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01, procedure P(S: string; N: Word); far;
// if S[1] <> '*' then begin S := '*' + S; N := N + 1 end; G := N
fn example() -> Engine {
    let code = [
        0x80, 0xbe, 1, 0xff, 0x2a, 0x74, 0x31,
        0x8d, 0xbe, 0, 0xfe, 0x16, 0x57, 0xbf, 0, 0, 0x0e, 0x57,
        0x9a, 0x3e, 4, 9, 0, 0x8d, 0xbe, 0, 0xff, 0x16, 0x57,
        0x9a, 0xbd, 4, 9, 0, 0x8d, 0xbe, 0, 0xff, 0x16, 0x57,
        0xb8, 0xff, 0, 0x50, 0x9a, 0x58, 4, 9, 0,
        0x8b, 0x46, 6, 0x40, 0x89, 0x46, 6, 0x8b, 0x46, 6, 0xa3, 0x50, 0,
    ];
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    for (offset, size, kind) in [(8, 4, "string"), (6, 2, "Word")] {
        ctx.slots.push(ParamSlotMirror {
            offset, size, typename: kind.into(), is_var: false, capacity: None,
            is_link: false, is_result: false,
        });
    }
    ctx.param_temps.insert(256, "A0".into());
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn prefix_guard_includes_word_increment() {
    let mut engine = example();
    assert!(matches!(engine.attempt_param_cond(0), RowVerdict::Commit(2)));
    assert_eq!(engine.found.conds[&0], (56, "  if A0[1] <> '*' then".into(), 7));
    assert_eq!(engine.consumed.len(), 2);
}

#[test]
fn prefix_guard_requires_first_character_and_closed_body() {
    let mut wrong_depth = example();
    wrong_depth.ctx.param_temps.clear();
    wrong_depth.ctx.param_temps.insert(257, "A0".into());
    assert!(matches!(wrong_depth.attempt_param_cond(0), RowVerdict::Next));
    let mut external = example();
    external.jumpers.insert(49, vec![56]);
    external.label_addrs.insert(49);
    assert!(matches!(external.attempt_param_cond(0), RowVerdict::Next));
}
