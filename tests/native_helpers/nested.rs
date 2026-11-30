use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1a::{self, LongNode};
use tpdecomp_rs::s1b::{Engine, Found, RowVerdict};
use tpdecomp_rs::s1b_drive;
use tpdecomp_rs::s1b_nest::{StrOperand, TablePart};
use tpdecomp_rs::span::Val;

#[path = "../support/fixture_value.rs"]
mod fixture_value;
#[path = "../support/instruction_rows.rs"]
mod instruction_rows;
#[path = "../support/match_value.rs"]
mod match_value;
#[path = "../support/span_fixture.rs"]
mod span_fixture;
#[path = "../support/span_output.rs"]
mod span_output;
#[path = "../support/span_replay.rs"]
mod span_replay;
use fixture_value as fv;
use fixture_value::FixtureValue;
use span_output::{encoded, sinks};
use span_replay::Corpus;

#[path = "lockstep_rows.rs"]
mod lockstep_rows;

fn corpus() -> &'static Corpus {
    static TEXT: OnceLock<String> = OnceLock::new();
    static CORPUS: OnceLock<Corpus> = OnceLock::new();
    CORPUS.get_or_init(|| Corpus::load(TEXT.get_or_init(|| {
        span_replay::inflate(include_bytes!("../fixtures/nested-span-cases.txt.zlib"))
    })))
}

impl FixtureValue for Found {
    fn from_value(value: Val) -> Self {
        let (flats, conds, elses, ors, repeats, gotos, fors, cases, eof_targets, dropped, order, pool, crossed) =
            fv::from(value);
        Self { flats, conds, elses, ors, repeats, gotos, fors, cases, eof_targets, dropped, order, pool, crossed }
    }
}

fn sync(engine: &mut Engine, snapshot: Val) {
    let (found, consumed, context) = fv::from::<(Found, HashSet<i64>, Val)>(snapshot);
    let (frame_ws, param_temps, chain_temps, vrelax, vsink, i_minus, allow_for) = fv::from(context);
    engine.found = found;
    engine.consumed = consumed;
    engine.ctx.frame_ws = frame_ws;
    engine.ctx.param_temps = param_temps;
    engine.ctx.chain_temps = chain_temps;
    engine.ctx.vrelax = vrelax;
    engine.ctx.vsink = vsink;
    engine.ctx.i_minus = i_minus;
    engine.ctx.allow_for = allow_for;
}

fn slot_tuple(slot: ParamSlotMirror) -> (i64, i64, bool, String, Option<i64>, bool, bool) {
    (slot.offset, slot.size, slot.is_var, slot.typename, slot.capacity, slot.is_link, slot.is_result)
}

fn operand(kind: &str, value: Val) -> Option<StrOperand> {
    if kind != "table" && kind != "ptable" {
        return Some(StrOperand::Int(fv::from(value)));
    }
    let mut values = fv::items(value);
    if kind == "ptable" && values.len() < 7 {
        return None;
    }
    let field = (kind == "ptable").then(|| fv::from(values.pop().unwrap()));
    let (_tag, space, ident, adjust, factor, base): (String, _, _, _, _, _) = fv::from(Val::Tuple(values));
    Some(StrOperand::Part(TablePart { space, ident, adjust, factor, base, field }))
}

fn long_node(value: Val) -> Option<LongNode> {
    let mut fields = fv::items(value).into_iter();
    let tag: String = fv::from(fields.next().unwrap());
    let args = Val::Tuple(fields.collect());
    Some(match tag.as_str() {
        "mem" => { let (off, op, constant, widen) = fv::from(args); LongNode::Mem(off, op, constant, widen) }
        "param" => { let (disp, op, constant) = fv::from(args); LongNode::Param(disp, op, constant) }
        "const" => { let (value,) = fv::from(args); LongNode::Const(value) }
        "byteprod" => { let (off, factor, signed) = fv::from(args); LongNode::ByteProd(off, factor, signed) }
        "random" => { let (kind, value, shl, computed, addend) = fv::from(args); LongNode::Random(kind, value, shl, computed, addend) }
        "bin" => { let (op, l, r) = fv::from(args); LongNode::Bin(op, Box::new(long_node(l)?), Box::new(long_node(r)?)) }
        "helpercall" => { let (name,) = fv::from(args); LongNode::HelperCall(name) }
        "fmem" => { let (off,) = fv::from(args); LongNode::FMem(off) }
        "adj" => { let (op, constant, sub) = fv::from(args); LongNode::Adj(op, constant, Box::new(long_node(sub)?)) }
        "funccall" => { let (target, calls) = fv::from(args); LongNode::FuncCall(target, calls) }
        _ => return None,
    })
}

fn run(engine: &mut Engine, method: &str, args: Val) -> String {
    macro_rules! simple {
        ($($name:ident($($arg:ident),+)),+ $(,)?) => {
            match method {
                $(
                    concat!("nest_", stringify!($name)) => {
                        let ($($arg,)+) = fv::from(args);
                        encoded(&engine.$name($($arg),+))
                    }
                )+
                _ => panic!("unknown nested helper: {method}"),
            }
        };
    }
    match method {
        "nest_counter_text" => {
            let (space, ident): (String, _) = fv::from(args);
            encoded(&engine.counter_text(&space, ident))
        }
        "nest_pointer_dest" => {
            let (name, layout, field): (String, _, _) = fv::from(args);
            encoded(&engine.pointer_dest(&name, &layout, field))
        }
        "nest_real_parses" => {
            let (pos,) = fv::from(args);
            encoded(&engine.real_parses_cached(pos))
        }
        "nest_random_self_acc" => {
            let (space, ident, kind): (String, _, String) = fv::from(args);
            encoded(&engine.random_self_acc(&space, ident, &kind))
        }
        "nest_str_dst_text" => {
            let (kind, value, maxlen): (String, _, _) = fv::from(args);
            encoded(&engine.str_dst_text(&kind, value, maxlen))
        }
        "nest_str_src_text" | "nest_str_side_text" => {
            let (kind, value): (String, Val) = fv::from(args);
            let result = operand(&kind, value).and_then(|value| {
                if method == "nest_str_src_text" {
                    engine.str_src_text(&kind, &value)
                } else {
                    engine.str_side_text(&kind, &value)
                }
            });
            encoded(&result)
        }
        "nest_render_bool_call" => {
            let (callee, args, slots): (String, Vec<(String, i64, i64)>, Vec<ParamSlotMirror>) = fv::from(args);
            let args: Vec<_> = args.iter().map(|(kind, size, pos)| (kind.as_str(), *size, *pos)).collect();
            encoded(&engine.render_bool_call(&callee, &args, &slots))
        }
        "nest_frame_upcase_text" => {
            let (depth,) = fv::from(args);
            encoded(&engine.frame_upcase_text(depth))
        }
        "nest_pointer_cell" => {
            let (addr,) = fv::from(args);
            let result = engine.pointer_cell(addr).map(|(name, layout)| {
                (name, layout.into_iter().map(|(off, (kind, cap))| (off, kind, cap)).collect::<Vec<_>>())
            });
            encoded(&result)
        }
        "nest_commit_upcase_indexed" => {
            let (pos, got) = fv::from(args);
            match engine.commit_upcase_indexed(pos, got) {
                RowVerdict::Next => encoded(&"next"),
                RowVerdict::Skip => encoded(&"skip"),
                RowVerdict::Abort => encoded(&"abort"),
                RowVerdict::Commit(end) => encoded(&("commit", end)),
            }
        }
        "nest_random_limit_text" => {
            let (kind, value, addend, computed): (String, _, _, _) = fv::from(args);
            encoded(&engine.random_limit_text(&kind, value, addend, computed))
        }
        "nest_resolve_bool_call" => {
            let (pos,) = fv::from(args);
            encoded(&engine.resolve_bool_call(pos).map(|(target, args, len, slots, callee, crossed)| {
                (target, args, len, slots.into_iter().map(slot_tuple).collect::<Vec<_>>(), callee, crossed)
            }))
        }
        "nest_index_text" => {
            let (kind, value, length_ok): (String, Val, bool) = fv::from(args);
            encoded(&engine.index_text(&kind, &value, length_ok))
        }
        "nest_longexpr_text" => {
            let (node,) = fv::from(args);
            encoded(&long_node(node).and_then(|node| engine.longexpr_text(&node)))
        }
        "nest_longexpr_funccall" => {
            let (pos,) = fv::from(args);
            encoded(&s1a::longexpr_funccall(&engine.insns, pos, &engine.helper_names, &engine.fctx))
        }
        _ => simple!(
            note_literal(offset), slot_of(param), want_depth(capacity), frame_string(depth),
            frame_disp(pos, opcode, reg), frame_file_arm(pos), temp_scratch_free(depth, stop),
            temp_slot_write(pos, depth), temp_dead_slot(depth, pos, stop), ifield_cmp_head(pos, width),
            alloc_shape(pos, dispose), param_cond_text(first, jump), real_store_at(pos),
            else_tail_ok(first, body, other), or_chain_ok(pos, stop, body, join, header_stop),
            calldef_chain(pos), far_then_body_ok(first, body, join),
        ),
    }
}

fn replay(test: &str, minimum: usize) {
    let corpus = corpus();
    let rows = &corpus.tests[test];
    let mut sessions = HashMap::new();
    let mut checked = 0;
    for row in rows.rows.lines() {
        let fields: Vec<_> = row.splitn(5, '\t').collect();
        let [method, setup, pre, args, expected] = fields.as_slice() else {
            panic!("invalid nested testcase {test}: {row}");
        };
        let (session, ctx, insns, files, soft): (i64, i64, i64, HashSet<i64>, bool) = fv::from(fv::parse(setup));
        let engine = sessions.entry(session).or_insert_with(|| {
            let mut engine = Engine::new(corpus.streams[insns as usize].clone(), corpus.contexts[ctx as usize].clone(), soft);
            engine.standard_files = files;
            engine
        });
        let pre = fv::parse(&unpack(pre));
        if !matches!(pre, Val::None) {
            sync(engine, pre);
        }
        let args = unpack(args);
        let actual = if *method == "full_span" {
            let accepted = s1b_drive::shapes(engine, soft);
            encoded(&(accepted.then_some(&engine.found), sinks(&engine.ctx)))
        } else {
            let result = run(engine, method, fv::parse(&args));
            let mut consumed: Vec<_> = engine.consumed.iter().copied().collect();
            consumed.sort_unstable();
            let result = fv::parse(&result);
            encoded(&(result, &engine.found, consumed, sinks(&engine.ctx)))
        };
        assert_eq!(actual, unpack(expected), "{test}: {method} call {checked} {args}");
        checked += 1;
    }
    assert_eq!(checked, rows.count);
    assert!(checked > minimum, "{test}: only {checked} calls");
}

fn unpack(value: &str) -> String {
    String::from_utf8(fv::from(fv::parse(value))).unwrap()
}

type SpanSetup = (i64, i64, i64, HashSet<i64>, bool);

fn full_span_records() -> impl Iterator<Item = (SpanSetup, &'static str)> {
    corpus().tests["span_shapes_ledger"].rows.lines().map(|row| {
        let fields: Vec<_> = row.split('\t').collect();
        let [method, setup, _, _, expected] = fields.as_slice() else { panic!("{row}") };
        let (method, setup, expected) = (*method, *setup, *expected);
        assert_eq!(method, "full_span");
        (fv::from(fv::parse(setup)), expected)
    })
}

#[test]
fn capture_spans() {
    let fixture = corpus();
    let setups: Vec<_> = full_span_records().map(|(setup, _)| setup).collect();
    let mut spans = setups.chunks_exact(2);
    assert_eq!(spans.len(), 62);
    for pair in &mut spans {
        let [(_, first_ctx, first_stream, first_files, first_soft),
            (_, second_ctx, second_stream, second_files, second_soft)] = pair else { unreachable!() };
        assert_eq!((first_ctx, first_stream, first_files), (second_ctx, second_stream, second_files));
        assert!(!first_soft && *second_soft);
        assert!((*first_ctx as usize) < fixture.contexts.len());
        assert!((*first_stream as usize) < fixture.streams.len());
    }
    assert!(spans.remainder().is_empty());
}

#[test]
fn ctx_convert() {
    let want_variables = [131; 37].into_iter().chain([2; 24]).chain([22]);
    let mut checked = 0;
    for (((_, ctx, _, _, _), _), variables) in full_span_records().step_by(2).zip(want_variables) {
        let ctx = &corpus().contexts[ctx as usize];
        assert_eq!((ctx.variables.len(), ctx.helpers.len(), ctx.slots.len()), (variables, 52, 0),
            "span {checked}: ctx shape");
        checked += 1;
    }
    assert_eq!(checked, 62);
}

#[test]
fn found_roundtrip() {
    // Production TPU renders retry just these spans in soft mode.
    const SOFT: &[usize] = &[2, 5, 30, 38, 40, 42, 44, 46, 48, 50, 52, 54, 56, 58, 60];
    let fixture = corpus();
    let mut checked = 0;
    for (index, ((_, ctx, stream, files, soft), expected)) in full_span_records().enumerate() {
        if soft != SOFT.contains(&(index / 2)) {
            continue;
        }
        let mut engine = Engine::new(fixture.streams[stream as usize].clone(),
            fixture.contexts[ctx as usize].clone(), soft);
        engine.standard_files = files;
        let (want, _): (Option<Val>, Val) = fv::from(fv::parse(&unpack(expected)));
        let actual = s1b_drive::shapes(&mut engine, soft).then(|| encoded(&engine.found));
        assert_eq!(actual, want.as_ref().map(encoded), "span {}", index / 2);
        if let Some(actual) = actual {
            let found: Found = fv::from(fv::parse(&actual));
            // Encoding keeps each sink's insertion order as well as its values.
            assert_eq!(encoded(&found), actual, "span {}", index / 2);
            checked += 1;
        }
    }
    assert!(checked > 0);
}

#[test]
fn vsink_shapes() {
    use tpdecomp_rs::s1b::SpanCtx;
    use tpdecomp_rs::s6::disassemble_rs;

    let instructions = disassemble_rs(b"\x90", 0, &Default::default());
    let engine = |votes| Engine::new(instructions.clone(), SpanCtx {
        body_end: 1, vsink: fv::from(fv::parse(votes)), ..SpanCtx::default()
    }, false);
    let votes = "[(s3:var,10,s4:word),(s4:slot,1,2,3,s7:Integer,4)]";
    assert_eq!(encoded(&engine(votes).ctx.vsink), votes);
    assert!(std::panic::catch_unwind(|| engine("[(s5:bogus,1)]")).is_err());
}

macro_rules! cases {
    ($($name:ident ($min:literal)),+ $(,)?) => {
        $(
            #[test]
            fn $name() {
                replay(stringify!($name), $min);
            }
        )+
    };
}

cases!(
    nest_note_literal(0), nest_slot_want(0), nest_frame_string(0), nest_counter_text(0),
    nest_pointer_dest(0), nest_frame_disp(100), nest_real_parses(200), nest_random_self_acc(0),
    nest_str_dst(0), nest_frame_file_arm(101), nest_temp_scratch(0), nest_str_src(0),
    nest_str_side(0), nest_render_bool_call(0), nest_frame_upcase(0), nest_temp_slot_write(100),
    nest_temp_dead_slot(0), nest_pointer_cell(0), nest_commit_upcase(0), nest_ifield_cmp_head(4),
    nest_random_limit(0), nest_resolve_bool_call(101), nest_alloc_shape(0), nest_param_cond(0),
    nest_real_store(0), nest_else_tail(0), nest_or_chain(0), nest_calldef_chain(100), nest_index_text(0),
    nest_far_then_body(0), nest_longexpr_text(0), nest_longexpr_funccall(101), span_shapes_ledger(100),
);
