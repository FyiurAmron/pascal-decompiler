#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01, TPD13ED.P16CF: signed threshold, successful forward
// transfer and one failure call. Shorten the success arm for the test.
fn threshold(cmp: &[u8], typename: &str) -> Engine {
    let mut code = cmp.to_vec();
    code.extend_from_slice(&[
        0x7c, 5, 0x90, 0xeb, 7, 0xeb, 4, 0x0e, 0xe8, 0x20, 0, 0x90, 0x90,
    ]);
    let ctx = SpanCtx {
        body_end: code.len() as i64,
        slots: vec![ParamSlotMirror {
            offset: 6, size: 2, is_var: false, typename: typename.into(),
            capacity: None, is_link: false, is_result: false,
        }],
        ..Default::default()
    };
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn signed_threshold_leaves_success_goto_for_the_transfer_row() {
    for (cmp, value) in [
        (&[0x83, 0x7e, 6, 100][..], 100),
        (&[0x81, 0x7e, 6, 0x58, 2][..], 600),
    ] {
        let mut engine = threshold(cmp, "Integer");
        let end = cmp.len() as i64 + 2;
        assert_eq!(engine.attempt_param_cond(0), RowVerdict::Commit(2));
        assert_eq!(engine.found.conds[&0], (end + 9, format!("  if A0 >= {value} then"), end));
        assert_eq!(engine.found.elses[&0], (end + 5, end + 9, end + 3));
        assert!(engine.consumed.contains(&4));
        assert!(!engine.consumed.contains(&3));
    }
}

#[test]
fn signed_threshold_requires_private_failure_and_signed_parameter() {
    let cmp = [0x83, 0x7e, 6, 100];
    let mut shared = threshold(&cmp, "Integer");
    shared.jumpers.get_mut(&11).unwrap().push(16);
    assert_eq!(shared.attempt_param_cond(0), RowVerdict::Next);
    let mut unsigned = threshold(&cmp, "Word");
    assert_eq!(unsigned.attempt_param_cond(0), RowVerdict::Next);
}
