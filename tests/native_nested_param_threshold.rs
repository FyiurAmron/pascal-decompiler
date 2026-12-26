#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01, procedure P(Y, X: Integer); var S: string; F: Byte;
// if F <> 0 then begin if X >= Y then begin Inc(G); goto Done end
// else Fail end else G := 0; ... Done: Inc(G). Fail is a far procedure.
fn example() -> Engine {
    let mut code = vec![
        0x80, 0xbe, 0xff, 0xfe, 0, 0x74, 0x17,
        0x8b, 0x46, 4, 0x3b, 0x46, 6, 0x7c, 9,
        0xff, 6, 0x50, 0, 0xe9, 0x9d, 0,
        0xeb, 4, 0x0e, 0xe8, 0xc5, 0xff,
        0xeb, 5, 0x31, 0xc0, 0xa3, 0x50, 0,
    ];
    for n in 1..=24 {
        code.extend([0xc7, 6, 0x50, 0, n, 0]);
    }
    code.extend([0xff, 6, 0x50, 0]);
    let mut ctx = SpanCtx { body_start: 31, body_end: 31 + code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(257, ("F".into(), "byte".into()));
    for offset in [6, 4] {
        ctx.slots.push(ParamSlotMirror {
            offset, size: 2, is_var: false, typename: "Integer".into(),
            capacity: None, is_link: false, is_result: false,
        });
    }
    Engine::new(disassemble_rs(&code, 31, &Default::default()), ctx, false)
}

#[test]
fn nested_signed_parameters_keep_both_else_arms() {
    let mut engine = example();
    assert_eq!(engine.attempt_local_if(0), RowVerdict::Commit(5));
    assert_eq!(engine.found.conds[&31], (66, "  if F <> 0 then".into(), 38));
    assert_eq!(engine.found.conds[&38], (59, "  if A1 >= A0 then".into(), 46));
    assert_eq!(engine.found.elses[&31], (61, 66, 59));
    assert_eq!(engine.found.elses[&38], (55, 59, 53));
    assert!(engine.consumed.contains(&7) && engine.consumed.contains(&10));
    assert!(!(5..=9).any(|p| p != 7 && engine.consumed.contains(&p)));
}

#[test]
fn rejects_unsigned_or_reference_operands_and_external_entry() {
    let mut unsigned = example();
    unsigned.ctx.slots[0].typename = "Word".into();
    let mut reference = example();
    reference.ctx.slots[1].is_var = true;
    let mut shared = example();
    shared.jumpers.insert(41, vec![66]);
    for mut engine in [unsigned, reference, shared] {
        assert_eq!(engine.attempt_local_if(0), RowVerdict::Next);
        assert!(engine.found.elses.is_empty());
    }
}
