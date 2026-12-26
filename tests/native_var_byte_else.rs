#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: procedure Test(var Flag: Byte);
// begin if Flag = 0 then Inc(G) else Dec(G) end;
const CODE: [u8; 19] = [
    0xc4, 0x7e, 4, 0x26, 0x80, 0x3d, 0, 0x75, 6,
    0xfe, 6, 0x50, 0, 0xeb, 4, 0xfe, 0x0e, 0x50, 0,
];

fn engine(code: &[u8]) -> Engine {
    let ctx = SpanCtx {
        body_end: code.len() as i64,
        slots: vec![ParamSlotMirror {
            offset: 4, size: 4, is_var: true, typename: "Byte".into(),
            capacity: None, is_link: false, is_result: false,
        }],
        ..SpanCtx::default()
    };
    Engine::new(disassemble_rs(code, 0, &Default::default()), ctx, false)
}

#[test]
fn var_byte_zero_else() {
    let mut e = engine(&CODE);
    assert!(matches!(e.attempt_param_cond(0), RowVerdict::Commit(3)));
    assert_eq!(e.found.conds[&0], (19, "  if A0 = 0 then".into(), 9));
    assert_eq!(e.found.elses[&0], (15, 19, 13));
    assert!(e.consumed.contains(&4));
}

#[test]
fn require_byte_reference_and_closed_arms() {
    let mut e = engine(&CODE);
    e.ctx.slots[0].is_var = false;
    assert!(matches!(e.attempt_param_cond(0), RowVerdict::Next));
    e.ctx.slots[0].is_var = true;
    e.ctx.slots[0].typename = "Word".into();
    assert!(matches!(e.attempt_param_cond(0), RowVerdict::Next));
    let mut code = CODE;
    code[14] = 3; // Jump into the final instruction.
    assert!(matches!(engine(&code).attempt_param_cond(0), RowVerdict::Next));
    let mut code = CODE.to_vec();
    code.extend([0xeb, 0xee]); // External branch into CMP.
    assert!(matches!(engine(&code).attempt_param_cond(0), RowVerdict::Next));
}
