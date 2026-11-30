#![cfg(not(feature = "python"))]

use std::collections::HashSet;

use tpdecomp_rs::model::{HelperMirror, ParamSlotMirror};
use tpdecomp_rs::s1b::{Engine, SpanCtx};
use tpdecomp_rs::s6::MInsn;
use tpdecomp_rs::{s1a, s1b_drive};

#[path = "support/instruction_rows.rs"]
mod instruction_rows;
#[path = "support/match_value.rs"]
mod match_value;
#[path = "support/span_output.rs"]
mod span_output;
use span_output::{encoded, sinks};

fn instructions(rows: &str) -> Vec<MInsn> {
    rows.lines().filter(|line| !line.is_empty()).map(instruction_rows::instruction).collect()
}

#[track_caller]
fn replay(
    case: usize, rows: &str, ctx: SpanCtx, standard_files: HashSet<i64>, soft: bool,
    expected: &str, expected_sinks: &str,
) {
    let mut engine = Engine::new(instructions(rows), ctx, soft);
    engine.standard_files = standard_files;
    let ok = s1b_drive::shapes(&mut engine, soft);
    let actual = ok.then(|| encoded(&engine.found));
    assert_eq!(actual.as_deref().unwrap_or("null"), expected, "case {case}: shapes");
    assert_eq!(encoded(&sinks(&engine.ctx)), expected_sinks, "case {case}: context sinks");
}

#[test]
fn chunk_bare_write_statements() {
    use tpdecomp_rs::s1b::RowVerdict;
    use tpdecomp_rs::s6::disassemble_rs;

    let context = SpanCtx {
        helpers: [(0x1010, "text_writeln"), (0x1020, "io_check")].into_iter()
            .map(|(offset, name)| (offset, HelperMirror {
                name: name.into(), pops: 0, framed: false, note: String::new(),
            })).collect(),
        variables: [(0x06a2, ("Output".into(), "text".into())), (0x5a02, ("G5A02".into(), "text".into()))].into(),
        rtl_safe: true, body_start: 0, body_end: 0x300, ..SpanCtx::default()
    };
    for (address, file, text) in [
        (0x100, 0x06a2u16, "  WriteLn;"),
        (0x200, 0x5a02, "  WriteLn(G5A02);"),
    ] {
        let [lo, hi] = file.to_le_bytes();
        let code = [
            0xbf, lo, hi, 0x1e, 0x57,             // file address
            0x9a, 0x10, 0x10, 0x90, 0,           // WriteLn tail
            0x9a, 0x20, 0x10, 0x90, 0,           // I/O check
        ];
        let insns = disassemble_rs(&code, address, &Default::default());
        let mut engine = Engine::new(insns, context.clone(), false);
        engine.standard_files = [0x06a2].into();
        assert_eq!(engine.step("write", 0), RowVerdict::Commit(5));
        let (end, statement) = &engine.found.flats[&address];
        assert_eq!(statement, &[text]);
        assert_eq!(end - address, 15);
        assert!(engine.found.order.is_empty());
    }
}

#[test]
fn counted_loop_lowering_fuses_to_for() {
    use tpdecomp_rs::s6::disassemble_rs;
    use tpdecomp_rs::span_text::{fold_linked_lines, recover_span_text, LineRewrite, SpanOp};

    let recover = |bound: u16, extra_branch: bool| {
        let [lo, hi] = bound.to_le_bytes();
        let mut code = vec![
            0xc7, 0x06, 0x4e, 0x10, 0x01, 0x00, // G104E := 1
            0xeb, 0x04,                         // jump to the loop body
            0xff, 0x06, 0x4e, 0x10,             // Inc(G104E)
            0xc6, 0x06, 0x01, 0x00, 0x07,       // B0001 := 7
            0x81, 0x3e, 0x4e, 0x10, lo, hi,     // compare the bound
            0x75, 0xef,                         // jump back to the increment
            0xc6, 0x06, 0x02, 0x00, 0x01,       // B0002 := 1
        ];
        if extra_branch {
            code.extend([0xeb, 0xe8]); // another jump to the increment
        }
        let context = SpanCtx {
            variables: [
                (0x104e, ("G104E".into(), "word".into())),
                (1, ("B0001".into(), "byte".into())),
                (2, ("B0002".into(), "byte".into())),
            ].into(),
            body_end: code.len() as i64, allow_for: true, rtl_safe: true, ..SpanCtx::default()
        };
        recover_span_text(disassemble_rs(&code, 0, &Default::default()), context)
    };
    let (_, converted) = recover(210, false);
    let converted = converted.unwrap();
    let lines: Vec<_> = converted.operations.iter().filter_map(|operation| {
        let SpanOp::Line(line) = operation else { panic!("counted loop kept BASM") };
        (!converted.dead.contains(&line.text)).then_some(line)
    }).collect();
    let mut text: Vec<_> = lines.iter().map(|line| line.text.clone()).collect();
    for change in fold_linked_lines(text.clone(), &HashSet::new()) {
        let LineRewrite::Begin { index, text: header } = change else { panic!("unexpected fold") };
        text[index] = header;
        text.remove(index + 1);
    }
    assert_eq!(text, [
        "  for G104E := 1 to 210 do begin", "  B0001 := 7;", "  end;", "  B0002 := 1;",
    ]);
    assert_eq!(lines[0].span, Some((0, 12)));
    assert_eq!(lines[0].span.map(|(start, end)| end - start), Some(12));
    assert!(lines[0].defines.is_none() && !lines[0].continuation);
    assert!(lines[2].defines.is_none());
    for (bound, extra_branch) in [(210, true), (1, false)] {
        let (engine, _) = recover(bound, extra_branch);
        assert_eq!(engine.found.flats[&0].1, ["  G104E := 1;"]);
    }
}

include!("fixtures/span-shape-cases.rs");
