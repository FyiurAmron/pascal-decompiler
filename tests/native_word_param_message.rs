#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.0/7.01: far P(A: Word); if A = 0 then begin WriteLn('empty');
// Exit end; for I := 1 to 5 do begin Inc(A) {40 times} end
fn sample() -> Engine {
    let mut code = vec![
        0x83, 0x7e, 6, 0, 0x75, 31, 0xbf, 0x52, 1, 0x1e, 0x57,
        0xbf, 0, 0, 0x0e, 0x57, 0x31, 0xc0, 0x50, 0x9a, 0x70, 6, 15, 0,
        0x9a, 0xdd, 5, 15, 0, 0x9a, 0x91, 2, 15, 0, 0xe9, 0x8b, 0,
        0xc7, 0x46, 0xfe, 1, 0, 0xeb, 3, 0xff, 0x46, 0xfe,
    ];
    code.extend_from_slice(&[0xff, 0x46, 6].repeat(40));
    code.extend([0x83, 0x7e, 0xfe, 5, 0x74, 3, 0xe9, 0x7c, 0xff]);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.slots.push(ParamSlotMirror {
        offset: 6, size: 2, typename: "Word".into(), capacity: None,
        is_var: false, is_link: false, is_result: false,
    });
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn word_zero_skips_message_and_exit() {
    let mut e = sample();
    assert!(matches!(e.attempt_param_cond(0), RowVerdict::Commit(2)));
    assert_eq!(e.found.conds[&0], (37, "  if A0 = 0 then".into(), 6));
    assert_eq!(e.consumed.len(), 2);
}

#[test]
fn require_value_parameter_and_exit_destination() {
    let mut e = sample();
    e.ctx.slots[0].is_var = true;
    assert!(matches!(e.attempt_param_cond(0), RowVerdict::Next));
    let mut e = sample();
    e.ctx.body_end += 1;
    assert!(matches!(e.attempt_param_cond(0), RowVerdict::Next));
}
