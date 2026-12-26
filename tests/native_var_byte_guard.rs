#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01, far procedure P(var S: string; var B: Byte):
// if B <> 0 then S := G; if B = 0 then goto Done; B := 0; Done:
const CODE: &[u8] = &[
    0xc4, 0x7e, 6, 0x26, 0x80, 0x3d, 0, 0x74, 0x13,
    0xbf, 0x50, 0, 0x1e, 0x57, 0xc4, 0x7e, 10, 6, 0x57,
    0xb8, 0xff, 0, 0x50, 0x9a, 0xb3, 4, 7, 0,
    0xc4, 0x7e, 6, 0x26, 0x80, 0x3d, 0, 0x75, 2, 0xeb, 7,
    0xc4, 0x7e, 6, 0x26, 0xc6, 5, 0,
];

fn example(code: &[u8]) -> Engine {
    let slot = |offset, typename: &str| ParamSlotMirror {
        offset, size: 4, is_var: true, typename: typename.into(),
        capacity: None, is_link: false, is_result: false,
    };
    let ctx = SpanCtx {
        body_end: code.len() as i64,
        slots: vec![slot(10, "string"), slot(6, "Byte")],
        ..Default::default()
    };
    Engine::new(disassemble_rs(code, 0, &Default::default()), ctx, false)
}

#[test]
fn guards_only_the_copy() {
    let mut e = example(CODE);
    assert_eq!(e.attempt_param_cond(0), RowVerdict::Commit(3));
    assert_eq!(e.found.conds[&0], (28, "  if A1 <> 0 then".into(), 9));
    assert_eq!(e.consumed.len(), 3);
    let next = e.by_addr[&28];
    assert_eq!(e.attempt_param_goto(next), RowVerdict::Commit(next + 4));
}

#[test]
fn requires_an_independent_test_of_the_same_byte() {
    let mut e = example(CODE);
    e.ctx.slots[1].typename = "string".into();
    assert_eq!(e.attempt_param_cond(0), RowVerdict::Next);
    let mut code = CODE.to_vec();
    code[30] = 10;
    assert_eq!(example(&code).attempt_param_cond(0), RowVerdict::Next);
    let mut code = CODE.to_vec();
    code.extend([0xeb, 0xd3]); // External branch into CMP.
    assert_eq!(example(&code).attempt_param_cond(0), RowVerdict::Next);
}
