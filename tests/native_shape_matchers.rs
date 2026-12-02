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
#[path = "support/shape_oracle.rs"]
mod shape_oracle;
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

#[test]
fn live_shape_parity() {
    use shape_oracle::arg;
    use tpdecomp_rs::span::{at, slice_span};

    let Some(cases) = shape_oracle::cases() else {
        return;
    };
    assert_eq!(cases.len(), 15);
    for (name, calls) in cases {
        assert!(!calls.is_empty(), "{name}");
        for (index, call) in calls.into_iter().enumerate() {
            let args = &call.args;
            let rows: Vec<String> = arg(args, 0);
            let view = instructions(&rows.join("\n"));
            let expected = call.expected.as_deref().expect("expected probe return");
            assert!(call.panic.is_none());
            let mut actual = String::new();
            match call.probe.as_str() {
                "call_with_args" => {
                    let (helpers, starts, rets, cross) = arg(args, 1);
                    let ctx = context(helpers, starts, rets, cross);
                    let paragraph = args.get(3).and_then(|value| value.as_i64());
                    let shapes = args.get(4).and_then(|value| value.as_bool()).unwrap_or(false);
                    let bias = args.get(5).and_then(|value| value.as_i64()).unwrap_or(0);
                    m1::call_with_args(&view, &ctx, arg(args, 2), paragraph, shapes, bias)
                        .map(|(target, args, len)| (target, List(args), len))
                        .encode(&mut actual);
                }
                "push_acc" => s1a::push_acc(&view, arg(args, 1)).encode(&mut actual),
                "pop_arg" => s1a::pop_arg(&view, arg(args, 1)).encode(&mut actual),
                "bp_operands" => {
                    let insn = at(&view, arg(args, 1));
                    List(s1a::bp_operands(insn.id, &insn.op_str)).encode(&mut actual);
                }
                "walk_stop" => s1a::walk_stop(&view, arg(args, 1), arg(args, 2)).encode(&mut actual),
                "probe_data_symbol_text" => s1a::data_symbol_text(
                    at(&view, arg(args, 1)), &arg::<String>(args, 2), &arg(args, 3), &arg(args, 4),
                ).encode(&mut actual),
                "read_frame_array_call" => s1a::read_frame_array_call(
                    &view, arg(args, 1), &arg(args, 2), &arg::<Vec<String>>(args, 3),
                ).encode(&mut actual),
                "read_local_call" => s1a::read_local_call(
                    &view, arg(args, 1), &arg(args, 2), &arg::<Vec<String>>(args, 3),
                ).encode(&mut actual),
                "readln_local_call" => s1a::readln_local_call(&view, arg(args, 1), &arg(args, 2))
                    .encode(&mut actual),
                "read_str_local_call" => s1a::read_str_local_call(&view, arg(args, 1), &arg(args, 2))
                    .encode(&mut actual),
                "check_then_body" => s1a::check_then_body(
                    &view, arg(args, 1), arg(args, 2), arg(args, 3), arg(args, 4),
                    &arg(args, 5), &arg(args, 6), &arg(args, 7), arg(args, 8), arg(args, 9),
                ).encode(&mut actual),
                "check_then_else_body" => s1a::check_then_else_body(
                    &view, arg(args, 1), arg(args, 2), arg(args, 3), arg(args, 4),
                    &arg(args, 5), &arg(args, 6), &arg(args, 7), arg(args, 8),
                ).encode(&mut actual),
                "sweep_table_uses" => List(s1a::sweep_table_uses(&view, arg(args, 1))).encode(&mut actual),
                "sweep_table_bounds" => bounds(s1a::sweep_table_bounds(&view, arg(args, 1)))
                    .encode(&mut actual),
                "sweep_byte_uses" => List(s1a::sweep_byte_uses(&view, arg(args, 1))).encode(&mut actual),
                "computed_value" => s1a::computed_value(slice_span(&view, arg(args, 1), arg(args, 2)))
                    .encode(&mut actual),
                "long_expr_chain" => {
                    assert!(!arg::<bool>(args, 3), "expected disabled function context");
                    assert!(args[4..9].iter().all(|value| value.as_array().is_some_and(Vec::is_empty)
                        || value.as_object().is_some_and(serde_json::Map::is_empty)));
                    assert_eq!((arg::<i64>(args, 9), arg::<i64>(args, 10)), (0, 0));
                    assert!(args[11].is_null());
                    s1a::long_expr_chain(&view, arg(args, 1), &arg(args, 2), None)
                        .encode(&mut actual);
                }
                probe => panic!("unsupported shape probe {probe}"),
            }
            assert_eq!(actual, expected, "{name} call {index} ({})", call.probe);
        }
    }
}
