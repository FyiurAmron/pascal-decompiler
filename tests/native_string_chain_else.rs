#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;
use tpdecomp_rs::span_text::{structure_span, SpanOp};

// OTCHLAN main, rebased: two pairs of string tests, a near call
// and two nested else arms shortened to single instructions.
fn example() -> Engine {
    let mut code = vec![0x80, 0x7e, 0xfe, 0, 0x74, 81];
    let mut ctx = SpanCtx::default();
    ctx.variables.insert(0x100, ("S".into(), "string".into()));
    ctx.system_seg = Some(7);
    for (lit, branch, delta) in [(1, 0x75, 17), (2, 0x74, 34), (3, 0x75, 27), (4, 0x75, 10)] {
        ctx.record_text.insert(lit as i64, vec![b'a' + lit; 2]);
        code.extend_from_slice(&[
            0xbf, 0, 1, 0x1e, 0x57, 0xbf, lit, 0, 0x0e, 0x57,
            0x9a, 0x20, 0, 7, 0, branch, delta,
        ]);
    }
    code.extend_from_slice(&[0xbf, 0, 1, 0x1e, 0x57, 0xe8, 0x30, 0, 0xeb, 1, 0x90, 0xeb, 1, 0x90]);
    ctx.body_end = code.len() as i64;
    let insns = disassemble_rs(&code, 0, &[19, 36, 53, 70].into());
    let mut engine = Engine::new(insns, ctx, false);
    engine.helper_names.insert(0x20, "str_eq".into());
    engine.found.conds.insert(0, (88, "  if Flag then".into(), 6));
    engine.found.elses.insert(0, (87, 88, 85));
    engine
}

#[test]
fn nested_string_chain_preserves_both_else_boundaries() {
    let mut engine = example();
    assert_eq!(engine.attempt_or_ands(2), RowVerdict::Commit(34));
    assert_eq!(engine.found.elses[&6], (84, 85, 82));
    let span = structure_span(&engine.insns, &engine.found, 0, 88).unwrap();
    let tails: Vec<_> = span.operations.iter().filter_map(|op| match op {
        SpanOp::Line(line) if line.text.trim() == "end else begin" => line.span,
        _ => None,
    }).collect();
    assert_eq!(tails, [(82, 84), (85, 87)]);
}

#[test]
fn nested_string_chain_leaves_shared_failure_alone() {
    let mut engine = example();
    engine.jumpers.get_mut(&84).unwrap().push(87);
    assert_eq!(engine.attempt_or_ands(2), RowVerdict::Commit(34));
    assert!(!engine.found.elses.contains_key(&6));
}
