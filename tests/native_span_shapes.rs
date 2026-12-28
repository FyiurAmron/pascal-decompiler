#![cfg(not(feature = "python"))]

use std::collections::HashSet;

use tpdecomp_rs::model::{HelperMirror, ParamSlotMirror};
use tpdecomp_rs::s1b::{Engine, SpanCtx};
use tpdecomp_rs::s6::MInsn;
use tpdecomp_rs::span_text::{render_span_lines, structure_span, AssemblyContext};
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
) -> Engine {
    // test_common calls _span_shapes directly on prepared rows and context.
    // The linked driver retries declines with soft abort and is a different entry point.
    let mut engine = Engine::new(instructions(rows), ctx, soft);
    engine.standard_files = standard_files;
    let ok = s1b_drive::shapes(&mut engine, soft);
    let actual = ok.then(|| encoded(&engine.found));
    let expected = (expected != "null").then_some(expected);
    assert_eq!(actual.as_deref(), expected, "case {case}: shapes");
    assert_eq!(encoded(&sinks(&engine.ctx)), expected_sinks, "case {case}: context sinks");
    engine
}

#[track_caller]
fn assert_flat_emission(engine: &Engine, expected: &[&str], consumed_bytes: i64) {
    let start = engine.ctx.body_start;
    let end = engine.ctx.body_end;
    let span = structure_span(&engine.insns, &engine.found, start, end).unwrap();
    let lines = render_span_lines(&engine.insns, span, &engine.found, AssemblyContext {
        code_units: &Default::default(),
        entries: &Default::default(),
        system: engine.ctx.system_seg,
        far_names: None,
        labels: &Default::default(),
        procedure_starts: &Default::default(),
        paragraph: Some(engine.ctx.paragraph),
        data_symbols: &Default::default(),
        data_names: &Default::default(),
        comments: false, assembler: true,
    }).unwrap();
    let text: Vec<_> = lines.iter().map(|line| line.text.as_str()).collect();
    assert_eq!(text, expected);
    assert_eq!(lines[0].nbytes, consumed_bytes);
    assert!(!lines[0].cont);
    for line in &lines[1..] {
        assert_eq!(line.nbytes, 0);
        assert!(line.cont);
    }
    assert!(lines.iter().all(|line| !line.has_insn && !line.plabel));
}

#[test]
fn chunk_bare_write_statements() {
    use tpdecomp_rs::s6::disassemble_rs;
    use tpdecomp_rs::span_text::{recover_span_text, span_budget_items, AssemblyContext};

    let context = SpanCtx {
        helpers: [(0x1010, "text_writeln"), (0x1020, "io_check")].into_iter()
            .map(|(offset, name)| (offset, HelperMirror {
                name: name.into(), pops: 0, framed: false, note: String::new(),
            })).collect(),
        variables: [(0x06a2, ("Output".into(), "text".into())), (0x5a02, ("G5A02".into(), "text".into()))].into(),
        rtl_safe: true, main_body: true, system_seg: Some(0x90),
        standard_files: Some([0x06a2].into()), ..SpanCtx::default()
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
        let context = SpanCtx { body_start: address, body_end: address + 15, ..context.clone() };
        let (engine, span) = recover_span_text(insns, context);
        let rows = span_budget_items(&engine.insns, span.unwrap(), AssemblyContext {
            code_units: &Default::default(), entries: &Default::default(), system: Some(0x90),
            far_names: None, labels: &Default::default(), procedure_starts: &Default::default(),
            paragraph: None, data_symbols: &Default::default(), data_names: &Default::default(),
            comments: false, assembler: true,
        }).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].text.as_str(), rows[0].nbytes, rows[0].refs.as_slice()), (text, 15, &[][..]));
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
