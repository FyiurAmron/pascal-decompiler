#![cfg(not(feature = "python"))]

use std::collections::{HashMap, HashSet};

use tpdecomp_rs::s6::MInsn;
use tpdecomp_rs::{m1, s1a};

#[path = "support/instruction_rows.rs"]
mod instruction_rows;
#[path = "support/match_value.rs"]
mod match_value;
#[path = "support/matcher_shapes.rs"]
#[allow(dead_code)]
mod matcher_shapes;
use match_value::{List, SweepValue, Tuple};
use matcher_shapes::{assignment_arm, context, delete_operand, operand_pair};

fn instructions(rows: &str) -> Vec<MInsn> {
    rows.lines().filter(|line| !line.is_empty()).map(instruction_rows::instruction).collect()
}

#[track_caller]
fn check(index: usize, got: impl SweepValue, expected: &str) {
    let mut text = String::new();
    got.encode(&mut text);
    assert_eq!(text, expected, "case {index}");
}

fn word_call(
    insns: &[MInsn], pos: i64, starts: HashSet<i64>, returns: HashMap<i64, i64>,
    paragraph: Option<i64>, shapes: bool, cross: Option<HashMap<i64, i64>>, bias: i64,
) -> impl SweepValue {
    let ctx = context(HashMap::new(), starts, returns, cross);
    m1::call_with_args(insns, &ctx, pos, paragraph, shapes, bias)
        .map(|(target, args, len)| (target, List(args), len))
}

fn string_number(insns: &[MInsn], pos: i64, helpers: &HashMap<i64, String>) -> impl SweepValue {
    let ctx = context(helpers.clone(), HashSet::new(), HashMap::new(), None);
    m1::str_num_call(insns, &ctx, pos)
}

fn lea_assignment(insns: &[MInsn], pos: i64, helpers: &HashMap<i64, String>) -> impl SweepValue {
    let ctx = context(helpers.clone(), HashSet::new(), HashMap::new(), None);
    m1::lea_str_assign(insns, &ctx, pos).map(|(source, dest, maxlen, len)| {
        let (source_kind, source_value) = assignment_arm(source);
        let (dest_kind, dest_value) = assignment_arm(dest);
        (source_kind, source_value, dest_kind, dest_value, maxlen, len)
    })
}

fn deletion(insns: &[MInsn], pos: i64, helpers: &HashMap<i64, String>) -> impl SweepValue {
    s1a::delete_call(insns, pos, helpers).map(|(kind, value, index, count, len)| {
        let (index_kind, index_value) = delete_operand(index);
        let (count_kind, count_value) = delete_operand(count);
        (kind, value, index_kind, index_value, count_kind, count_value, len)
    })
}

fn bounds(values: HashMap<(Option<String>, String, i64), i64>) -> impl SweepValue {
    let mut rows: Vec<_> = values.into_iter().map(|row| {
        let mut text = String::new();
        row.encode(&mut text);
        text
    }).collect();
    rows.sort_unstable();
    EncodedList(rows)
}

struct EncodedList(Vec<String>);

impl SweepValue for EncodedList {
    fn encode(&self, output: &mut String) {
        output.push('[');
        output.push_str(&self.0.join(","));
        output.push(']');
    }
}

include!("fixtures/shape-matcher-cases.rs");
