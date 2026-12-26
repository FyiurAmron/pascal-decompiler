#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: the short transfers in TPD0D57.P5C57 and P5EBF,
// rebased with a one-byte fallthrough before the destination.
fn example(skip: u8, typename: &str) -> Engine {
    let code = [0xc4, 0x7e, 6, 0x26, 0x80, 0x3d, 0, skip, 2, 0xeb, 1, 0x90, 0x90];
    let ctx = SpanCtx {
        body_end: code.len() as i64,
        slots: vec![ParamSlotMirror {
            offset: 6, size: 4, is_var: true, typename: typename.into(),
            capacity: None, is_link: false, is_result: false,
        }],
        ..Default::default()
    };
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn var_byte_goto_inverts_the_short_skip() {
    for (skip, op) in [(0x75, "="), (0x74, "<>")] {
        let mut engine = example(skip, "Byte");
        assert_eq!(engine.attempt_param_goto(0), RowVerdict::Commit(4));
        assert_eq!(engine.found.gotos[&0], (12, format!("  if A0 {op} 0 then goto L000C;"), 11));
    }
}

#[test]
fn var_byte_goto_requires_a_byte_and_unshared_setup() {
    let mut string = example(0x75, "string");
    assert_eq!(string.attempt_param_goto(0), RowVerdict::Next);
    let mut shared = example(0x74, "Byte");
    shared.jumpers.insert(3, vec![12]);
    assert_eq!(shared.attempt_param_goto(0), RowVerdict::Next);
    assert!(shared.consumed.is_empty());
}
