#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::Found;
use tpdecomp_rs::s6::disassemble_rs;
use tpdecomp_rs::span_text::{structure_span, SpanOp};

#[test]
fn short_goto_skips_continue_only_for_the_innermost_loop() {
    // At +128 the E9 is long enough for Continue, but the assembler
    // fallback suppresses labels through +143. Exercise both boundaries.
    check_continue(128, false);
    check_continue(143, false);
    check_continue(144, true);
}

fn check_continue(displacement: u8, expect_label: bool) {
    let tail = 6 + i64::from(displacement);
    let end = tail + 1;
    let mut code = vec![0x90, 0xeb, 3, 0xe9, displacement, 0];
    code.resize(end as usize, 0x90);
    let insns = disassemble_rs(&code, 0, &Default::default());
    assert_eq!(insns[2].branch_target, Some(tail));
    let mut shapes = Found::default();
    shapes.fors.insert(0, (1, tail, end, "  for I := 1 to 5 do".into(), None, false, None));
    shapes.gotos.insert(1, (6, "  goto L0006;".into(), 3));
    shapes.flats.insert(6, (tail - 1, vec!["  Work;".into()]));
    let render = |shapes: &Found| structure_span(&insns, shapes, 0, end).unwrap();
    let outer = render(&shapes);
    assert!(outer.operations.iter().any(|op| matches!(op, SpanOp::Line(line)
        if line.text.trim() == "Continue;" && line.span == Some((3, 6)))));
    assert!(outer.live.contains_key(&6));
    assert!(!outer.live.contains_key(&tail));

    shapes.repeats.insert(tail - 1, (1, tail, "  until Done;".into()));
    let nested = render(&shapes);
    assert_eq!(nested.live.contains_key(&tail), expect_label);
    assert!(nested.operations.iter().any(|op| matches!(op, SpanOp::Assembler(run)
        if run.contains(&2))));
    assert!(!nested.operations.iter().any(|op| matches!(op, SpanOp::Line(line)
        if line.text.trim() == "Continue;")));
}
