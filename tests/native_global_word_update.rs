#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.0/7.01: X,Y: Integer; function F(A: Word; B: Byte): Word; far;
// Y := Y +/- F(X, 3). Rebase the call to a later private unit span.
fn update(pair: [u8; 4], arg: &str, formal: &str) -> Option<String> {
    let mut code = vec![
        0xff, 0x36, 0x50, 0, 0xb0, 3, 0x50, 0x0e, 0xe8, 0xf5, 0,
        0x31, 0xd2, 0x8b, 0xc8, 0x8b, 0xda, 0xa1, 0x52, 0, 0x99,
    ];
    code.extend(pair);
    code.extend([0xa3, 0x52, 0]);
    let slot = |offset, ty: &str| ParamSlotMirror {
        offset, size: 2, typename: ty.into(), is_var: false,
        capacity: None, is_link: false, is_result: false,
    };
    let mut ctx = SpanCtx {
        spans: vec![0x100, 0x200], body_start: 0x100,
        body_end: 0x100 + code.len() as i64, ..Default::default()
    };
    ctx.params.insert(0x200, vec![slot(8, "Word"), slot(6, formal)]);
    ctx.results.insert(0x200, "Word".into());
    ctx.variables.insert(0x50, ("X".into(), arg.into()));
    ctx.variables.insert(0x52, ("Y".into(), "integer".into()));
    let mut engine = Engine::new(disassemble_rs(&code, 0x100, &Default::default()), ctx, false);
    engine.attempt_long_expr(0);
    Some(engine.found.flats.get(&0x100)?.1[0].clone())
}

#[test]
fn global_word_argument_in_widened_updates() {
    let add = [0x03, 0xc1, 0x13, 0xd3];
    let sub = [0x2b, 0xc1, 0x1b, 0xd3];
    assert_eq!(update(add, "integer", "Byte").as_deref(), Some("  Y := Y + P0200(X, 3);"));
    assert_eq!(update(sub, "word", "Byte").as_deref(), Some("  Y := Y - P0200(X, 3);"));
    assert!(update(add, "byte", "Byte").is_none());
    assert!(update(sub, "integer", "Word").is_none());
    assert!(update([0x03, 0xc1, 0x1b, 0xd3], "integer", "Byte").is_none());
}
