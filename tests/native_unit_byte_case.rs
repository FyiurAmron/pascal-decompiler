#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::span_text::{structure_span, SpanOp};
use tpdecomp_rs::{s1b_drive, s6};

fn unit_case(kind: &str) -> Engine {
    // Two long arms as in TPD13ED.P16CF. The first body jumps to
    // the implicit arm exit, before the next CMP AL.
    let mut code = vec![
        0x8a, 0x46, 6, 0x3c, 7, 0x74, 3, 0xe9, 131, 0, 0xeb, 126,
    ];
    code.resize(138, 0x90);
    code.extend([0xe9, 135, 0, 0x3c, 9, 0x74, 3, 0xe9, 128, 0]);
    code.resize(276, 0x90);
    let mut ctx = SpanCtx::default();
    ctx.body_end = code.len() as i64;
    ctx.slots.push(ParamSlotMirror {
        offset: 6, size: 2, is_var: false, typename: kind.into(),
        capacity: None, is_link: false, is_result: false,
    });
    Engine::new(s6::disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn long_byte_case_keeps_arm_exit_label() {
    let mut engine = unit_case("Byte");
    assert!(matches!(engine.attempt_case(0), RowVerdict::Commit(1)));
    let case = &engine.found.cases[&0];
    assert_eq!(case.2, "  case A0 of");
    assert_eq!(case.3.len(), 2);
    assert_eq!(case.3[0].3, Some(138));
    engine.found.gotos.insert(10, (138, "  goto L008A;".into(), 12));
    assert_eq!(s1b_drive::tail(&mut engine), Some(false));
    assert!(engine.found.gotos.contains_key(&10));
    let text = structure_span(&engine.insns, &engine.found, 0, 276).unwrap();
    assert!(text.operations.iter().any(|op| {
        matches!(op, SpanOp::Line(line) if line.defines == Some(138))
    }));
    assert!(matches!(unit_case("Word").attempt_case(0), RowVerdict::Next));
}
