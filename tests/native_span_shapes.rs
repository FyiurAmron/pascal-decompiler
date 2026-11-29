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

include!("fixtures/span-shape-cases.rs");
