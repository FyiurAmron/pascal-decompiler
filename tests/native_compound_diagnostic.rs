#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;
use tpdecomp_rs::span_text::{structure_span, SpanOp};

// TPC 7.01, OTCHLAN 0000:B797. Shorten the three guards and seed
// their scan results immediately before the jump over WriteLn.
fn diagnostic() -> Engine {
    let code = [
        0x74, 40, 0x75, 8, 0x74, 3, 0x90, 0xeb, 1, 0x90, 0xeb, 28,
        0xbf, 0x50, 0, 0x1e, 0x57, 0xbf, 1, 0, 0x0e, 0x57, 0x31, 0xc0, 0x50,
        0x9a, 1, 0, 7, 0, 0x9a, 2, 0, 7, 0, 0x9a, 3, 0, 7, 0,
        0xeb, 1, 0x90,
    ];
    let mut ctx = SpanCtx { body_end: 43, system_seg: Some(7), ..Default::default() };
    ctx.record_text.insert(1, b"Wrong location".to_vec());
    let mut e = Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false);
    for (offset, name) in [(1, "text_write_str"), (2, "text_writeln"), (3, "io_check")] {
        e.helper_names.insert(offset, name.into());
    }
    e.found.conds.insert(0, (43, "  if Outer then".into(), 2));
    e.found.elses.insert(0, (42, 43, 40));
    e.found.ors.insert(2, (4, 12, vec!["  if A or B then".into()]));
    e.found.conds.insert(4, (10, "  if Inner then".into(), 6));
    e.found.elses.insert(4, (9, 10, 7));
    e
}

#[test]
fn nested_else_owns_the_only_jump_to_the_diagnostic_skip() {
    let mut e = diagnostic();
    assert_eq!(e.attempt_bare_goto(6), RowVerdict::Commit(7));
    assert_eq!(e.found.elses[&2], (12, 40, 10));
    assert_eq!(e.found.ors[&2].1, 40);
    assert!(!e.consumed.contains(&7));
    let span = structure_span(&e.insns, &e.found, 0, 43).unwrap();
    let tails: Vec<_> = span.operations.iter().filter_map(|op| match op {
        SpanOp::Line(line) if line.text.trim() == "end else begin" => line.span,
        _ => None,
    }).collect();
    assert_eq!(tails, [(7, 9), (10, 12), (40, 42)]);
}

#[test]
fn shared_skip_or_missing_diagnostic_keeps_the_jump() {
    let mut shared = diagnostic();
    shared.jumpers.get_mut(&10).unwrap().push(42);
    let mut missing = diagnostic();
    missing.helper_names.remove(&2);
    for mut e in [shared, missing] {
        e.attempt_bare_goto(6);
        assert!(!e.found.elses.contains_key(&2));
        assert_eq!(e.found.ors[&2].1, 12);
    }
}
