use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

use tpdecomp_rs::s1b::SpanCtx;
use tpdecomp_rs::s1b_help as helpers;
use tpdecomp_rs::s6::MInsn;
use tpdecomp_rs::span::Val;

#[path = "../support/fixture_value.rs"]
mod fixture_value;
#[path = "../support/instruction_rows.rs"]
mod instruction_rows;
#[path = "../support/match_value.rs"]
mod match_value;
#[path = "../support/span_fixture.rs"]
mod span_fixture;
#[path = "../support/span_replay.rs"]
mod span_replay;
use fixture_value as fv;
use match_value::{List, SweepValue};
use span_replay::Corpus;

#[path = "param_args.rs"]
mod arg_replay;

fn corpus() -> &'static Corpus {
    static TEXT: OnceLock<String> = OnceLock::new();
    static CORPUS: OnceLock<Corpus> = OnceLock::new();
    CORPUS.get_or_init(|| Corpus::load(TEXT.get_or_init(|| {
        span_replay::inflate(include_bytes!("../fixtures/tpu-helper-sweeps.txt.zlib"))
    })))
}

struct Call {
    method: &'static str,
    ctx: Option<&'static SpanCtx>,
    insns: Option<&'static [MInsn]>,
    args: Val,
}

fn check<R: SweepValue>(name: &str, minimum: usize, mut run: impl FnMut(Call) -> R) {
    check_in(sweep_capture(), name, minimum, &mut run);
}

fn check_in<R: SweepValue>(corpus: &'static Corpus, name: &str, minimum: usize, mut run: impl FnMut(Call) -> R) {
    // Both live and frozen captures use the same typed call and result rows.
    let test = &corpus.tests[name];
    let mut checked = 0;
    let mut actual = String::new();
    for row in test.rows.lines() {
        let mut fields = row.splitn(5, '\t');
        let method = fields.next().unwrap();
        let ctx = fields.next().unwrap();
        let insns = fields.next().unwrap();
        let args = fields.next().unwrap();
        let expected = fields.next().unwrap();
        let ctx = (ctx != "-").then(|| &corpus.contexts[ctx.parse::<usize>().unwrap()]);
        let insns = (insns != "-").then(|| corpus.streams[insns.parse::<usize>().unwrap()].as_slice());
        let call = Call { method, ctx, insns, args: fv::parse(args) };
        actual.clear();
        run(call).encode(&mut actual);
        assert_eq!(actual, expected, "{name}: {method} call {checked}, args {args}");
        checked += 1;
    }
    assert_eq!(checked, test.count, "{name}: fixture length");
    assert!(checked > minimum, "{name}: only {checked} calls");
}

fn live_capture() -> Option<(&'static Corpus, usize)> {
    static LIVE_TEXT: OnceLock<Option<(usize, String)>> = OnceLock::new();
    static LIVE_CORPUS: OnceLock<Corpus> = OnceLock::new();
    let text = LIVE_TEXT.get_or_init(|| std::env::var_os("TPDECOMP_TEST_NATIVE_ORACLE").map(|path| {
        let json = std::fs::read(path).expect("read live helper oracle");
        serde_json::from_slice(&json).expect("decode live helper oracle")
    }));
    text.as_ref().map(|(entry_count, text)| {
        (LIVE_CORPUS.get_or_init(|| Corpus::load(text)), *entry_count)
    })
}

fn sweep_capture() -> &'static Corpus {
    live_capture().map_or_else(corpus, |(live, _)| live)
}

// Each capture supplies its entry contexts and independent expected answers.
// Build the actual calls from those contexts rather than trusting saved inputs.
fn context_matrix<A: SweepValue, R: SweepValue>(
    name: &str,
    mut arguments: impl FnMut(&SpanCtx) -> Vec<(&'static str, A)>,
    mut run: impl FnMut(&SpanCtx, &str, A) -> R,
) {
    let (corpus, context_count) = live_capture().unwrap_or_else(|| (corpus(), 62));
    assert!(context_count > 40, "only {context_count} captured span contexts");
    let test = &corpus.tests[name];
    let mut rows = test.rows.lines();
    let mut encoded = String::new();
    let mut checked = 0;
    for (index, ctx) in corpus.contexts[..context_count].iter().enumerate() {
        let context_id = index.to_string();
        for (method, args) in arguments(ctx) {
            let row = rows.next().expect("missing reference call");
            let mut fields = row.splitn(5, '\t');
            assert_eq!(fields.next(), Some(method), "{name}, context {index}");
            assert_eq!(fields.next(), Some(context_id.as_str()), "{name}, {method}");
            assert_eq!(fields.next(), Some("-"), "{name}, {method}");
            encoded.clear();
            args.encode(&mut encoded);
            assert_eq!(fields.next(), Some(encoded.as_str()), "{name}, context {index}");
            encoded.clear();
            run(ctx, method, args).encode(&mut encoded);
            assert_eq!(fields.next(), Some(encoded.as_str()), "{name}: {row}");
            checked += 1;
        }
    }
    assert!(rows.next().is_none(), "{name}: unused reference call");
    assert_eq!(checked, test.count, "{name}");
    assert!(checked > 100, "{name}: only {checked} calls");
}

fn slot_depths(ctx: &SpanCtx) -> BTreeSet<i64> {
    ctx.slots.iter().flat_map(|slot| (slot.offset - 2)..=(slot.offset + 2))
        .chain([-1, 0, 1, 99]).collect()
}

fn sample<T: Copy>(items: impl IntoIterator<Item = T>, cap: usize) -> Vec<T> {
    let items: Vec<_> = items.into_iter().collect();
    if items.len() <= cap {
        return items;
    }
    let mut picks: Vec<_> = items.iter().copied().step_by(items.len() / cap).take(cap).collect();
    picks[cap - 1] = items[items.len() - 1];
    picks
}

fn move_buffer_corpus() -> &'static Corpus {
    static TEXT: OnceLock<String> = OnceLock::new();
    static CORPUS: OnceLock<Corpus> = OnceLock::new();
    CORPUS.get_or_init(|| Corpus::load(TEXT.get_or_init(|| {
        span_replay::inflate(include_bytes!("../fixtures/move-buffer-arguments.txt.zlib"))
    })))
}

fn check_live_buffers(name: &str, minimum: usize) {
    use helpers::BufferProbeInput::{Integer, Tuple, Unsupported};
    use tpdecomp_rs::span::ProbeArgsError::{Index, Type, Value};

    check(name, minimum, |call| {
        let (kind, shape, arity, segment, offset): (String, String, i64, Option<i64>, String) =
            fv::from(call.args);
        let input = match shape.as_str() {
            "integer" => Integer(segment.unwrap()),
            "unsupported" => Unsupported,
            "tuple" => Tuple(arity as usize, segment.ok_or(Type), offset),
            "TypeError" => Tuple(2, Err(Type), offset),
            "ValueError" => Tuple(2, Err(Value), offset),
            _ => panic!("unknown buffer input {shape}"),
        };
        match helpers::move_buf_probe(call.ctx.unwrap(), &kind, input) {
            Ok(text) => ("ok", text),
            Err(Type) => ("TypeError", None),
            Err(Value) => ("ValueError", None),
            Err(Index) => ("IndexError", None),
        }
    });
}

#[test]
fn move_buf_text_sweep() {
    use helpers::BufferProbeInput;

    // The Rust probe takes a formatted offset and a classified segment. The
    // original Python objects and their extraction are covered by the pytest pair.
    if live_capture().is_some() {
        return check_live_buffers("move_buf_text_sweep", 1000);
    }
    check_in(move_buffer_corpus(), "move_buf_text_sweep", 1000, |call| {
        let (kind, shape, segment, offset): (String, String, i64, String) = fv::from(call.args);
        let input = match shape.as_str() {
            "int" => BufferProbeInput::Integer(segment),
            "tuple" => BufferProbeInput::Tuple(2, Ok(segment), offset),
            "string" | "none" | "float" | "list" => BufferProbeInput::Unsupported,
            _ => panic!("unknown buffer input {shape}"),
        };
        helpers::move_buf_probe(call.ctx.unwrap(), &kind, input).unwrap()
    });
}

#[test]
fn move_buf_text_crashes() {
    use helpers::BufferProbeInput::Tuple;
    use tpdecomp_rs::span::ProbeArgsError::{Type, Value};

    // The bridge classifies the segment object. Native still checks tuple
    // arity, error propagation, and the abs-only guard.
    if live_capture().is_some() {
        return check_live_buffers("move_buf_text_crashes", 24);
    }
    let ctx = &move_buffer_corpus().contexts[0];
    let targets = [
        (Tuple(3, Ok(1), "2".into()), Value),
        (Tuple(1, Ok(1), String::new()), Value),
        (Tuple(2, Err(Value), "b".into()), Value),
        (Tuple(2, Err(Value), "2".into()), Value),
        (Tuple(2, Err(Type), "1".into()), Type),
    ];
    for (target, expected) in &targets {
        assert_eq!(helpers::move_buf_probe(ctx, "abs", target.clone()), Err(*expected));
    }
    for index in [0, 1, 2, 4] {
        for kind in ["global", "frame", "gles", "fles", "bogus"] {
            assert_eq!(helpers::move_buf_probe(ctx, kind, targets[index].0.clone()), Ok(None));
        }
    }
}

macro_rules! cases {
    ($($name:ident ($min:literal) => $run:expr),+ $(,)?) => {
        $(
            #[test]
            fn $name() {
                check(stringify!($name), $min, $run);
            }
        )+
    };
}

#[test]
fn far_param_name_sweep() {
    context_matrix("far_param_name_sweep", |ctx| {
        slot_depths(ctx).into_iter().map(|d| ("_far_param_name", (d,))).collect()
    }, |ctx, _, (d,)| helpers::far_param_name(ctx, d));
}

#[test]
fn var_text_sweep() {
    context_matrix("var_text_sweep", |ctx| {
        ctx.variables.iter().map(|(&off, entry)| ("_var_text", (off, entry.clone()))).collect()
    }, |ctx, _, (off, entry)| helpers::var_text(ctx, off, &entry));
}

#[test]
fn value_param_sweep() {
    context_matrix("value_param_sweep", |ctx| {
        slot_depths(ctx).into_iter().map(|d| ("_value_param", (d,))).collect()
    }, |ctx, _, (d,)| {
        helpers::value_param(ctx, d).map(|(name, slot)| {
            (name, (slot.offset, slot.size, slot.is_var, slot.typename, slot.capacity, slot.is_link, slot.is_result))
        })
    });
}

#[test]
fn fed_numer_text_sweep() {
    context_matrix("fed_numer_text_sweep", |ctx| {
        let limits = sample(ctx.variables.keys().copied().chain([0, 1, 255])
            .collect::<BTreeSet<_>>(), 10);
        let mut calls = Vec::new();
        for limit in limits {
            for variable in [false, true] {
                for addend in [0, 1, -5] {
                    calls.push(("_fed_numer_text", (limit, variable, addend)));
                }
            }
        }
        calls
    }, |ctx, _, (limit, variable, addend)| helpers::fed_numer_text(ctx, limit, variable, addend));
}

#[test]
fn record_name_sweep() {
    context_matrix("record_name_sweep", |ctx| {
        ctx.variables.keys().copied().chain([0xffff, -1, 0]).collect::<BTreeSet<_>>()
            .into_iter().map(|base| ("_record_name", (base,))).collect()
    }, |ctx, _, (base,)| helpers::record_name(ctx, base));
}

#[test]
fn file_names_sweep() {
    context_matrix("file_names_sweep", |ctx| {
        let offsets: BTreeSet<_> = ctx.frame_locals.keys().map(|depth| -depth)
            .chain(ctx.variables.keys().copied()).chain([0, -1, 99, -99]).collect();
        ["_text_file_name", "_untyped_file_name"].into_iter().flat_map(|method| {
            offsets.iter().map(move |&off| (method, (off,)))
        }).collect()
    }, |ctx, method, (off,)| match method {
        "_text_file_name" => helpers::text_file_name(ctx, off),
        "_untyped_file_name" => helpers::untyped_file_name(ctx, off),
        _ => unreachable!("{method}"),
    });
}

#[test]
fn far_string_param_sweep() {
    context_matrix("far_string_param_sweep", |ctx| {
        slot_depths(ctx).into_iter().flat_map(|depth| {
            [false, true].map(|var_only| ("_far_string_param", (depth, var_only)))
        }).collect()
    }, |ctx, _, (depth, var_only)| helpers::far_string_param(ctx, depth, var_only));
}

#[test]
fn counter_kind_sweep() {
    context_matrix("counter_kind_sweep", |ctx| {
        let idents = sample(ctx.frame_locals.keys().copied().chain(ctx.slots.iter().map(|s| s.offset))
            .chain(ctx.variables.keys().copied()).chain([-1, 0, 99]).collect::<BTreeSet<_>>(), 8);
        let mut calls = Vec::new();
        for tag in ["counter", "ifield", ""] {
            for space in ["local", "param", "global", "bogus"] {
                for &ident in &idents {
                    calls.push(("_counter_kind", ((tag, space, ident, 0_i64),)));
                }
            }
        }
        calls
    }, |ctx, _, ((tag, space, ident, _adjust),)| {
        // The native helper takes just the three fields used for kind lookup.
        helpers::counter_kind(ctx, tag, space, ident)
    });
}

#[test]
fn char_src_text_sweep() {
    context_matrix("char_src_text_sweep", |ctx| {
        let idents = sample(ctx.frame_locals.keys().chain(ctx.variables.keys())
            .chain(ctx.param_temps.keys()).copied().chain([-1, 0, 1, 99]).collect::<BTreeSet<_>>(), 4);
        let indexes = sample(ctx.frame_locals.keys().copied().chain([-1, 99]).collect::<BTreeSet<_>>(), 2);
        let mut calls = Vec::new();
        for space in ["indexed", "local", "global", "bogus", ""] {
            for &ident in &idents {
                for adjust in [0, 5] {
                    for index in std::iter::once(None).chain(indexes.iter().copied().map(Some)) {
                        calls.push(("_char_src_text", (space, ident, adjust, index)));
                    }
                }
            }
        }
        calls
    }, |ctx, _, (space, ident, adjust, index)| helpers::char_src_text(ctx, space, ident, adjust, index));
}

cases!(
    real_helper_sweep(1000) => |c| helpers::real_helper(c.ctx.unwrap(), &c.insns.unwrap()[0]),
    deep_scaled_index_sweep(1000) => |c| {
        let (pos, scope) = fv::from(c.args);
        helpers::deep_scaled_index(c.insns.unwrap(), pos, scope)
    },
    real_const(101) => |c| {
        let (pos, regs) = fv::from(c.args);
        helpers::real_const(c.insns.unwrap(), pos, regs)
    },
    real_reg_leaf(103) => |c| {
        let (pos, regs) = fv::from(c.args);
        helpers::real_reg_leaf(c.ctx.unwrap(), c.insns.unwrap(), pos, regs)
    },
    real_second(101) => |c| {
        let (pos,) = fv::from(c.args);
        helpers::real_second(c.ctx.unwrap(), c.insns.unwrap(), pos)
    },
    real_int_leaf(102) => |c| {
        let (pos,) = fv::from(c.args);
        helpers::real_int_leaf(&mut c.ctx.unwrap().clone(), c.insns.unwrap(), pos)
    },
    real_parses(102) => |c| {
        let (pos,) = fv::from(c.args);
        let mut ctx = c.ctx.unwrap().clone();
        let names = helper_names(&ctx);
        List(helpers::real_parses(&mut ctx, c.insns.unwrap(), pos, &names))
    },
    real_cmp_at(101) => |c| {
        let (pos,) = fv::from(c.args);
        let mut ctx = c.ctx.unwrap().clone();
        let names = helper_names(&ctx);
        helpers::real_cmp_at(&mut ctx, c.insns.unwrap(), pos, &names)
    },
    run_pool_lines(43) => |c| helpers::run_pool_lines(c.ctx.unwrap()).map(List),
);

fn helper_names(ctx: &SpanCtx) -> HashMap<i64, String> {
    ctx.helpers.iter().map(|(&off, helper)| (off, helper.name.clone())).collect()
}

#[test]
fn ctx_memos() {
    let mut fresh = false;
    let mut memoized = false;
    check("ctx_memos", 0, |c| {
        let mut ctx = c.ctx.unwrap().clone();
        match c.method {
            "_ctx_ret_of" => {
                fresh |= ctx.ret_of_memo.is_none();
                memoized |= ctx.ret_of_memo.is_some();
                let result = helpers::ctx_ret_of(&mut ctx);
                ctx.params.clear();
                let memoized_result = helpers::ctx_ret_of(&mut ctx);
                assert!(result.iter().eq(memoized_result.iter()));
                Val::Tuple(vec![pairs(result), pairs(ctx.ret_of_memo.unwrap())])
            }
            "_ctx_span_set" => {
                let result = helpers::ctx_span_set(&mut ctx);
                ctx.spans.clear();
                assert_eq!(helpers::ctx_span_set(&mut ctx), result);
                Val::Tuple(vec![sorted_set(result), sorted_set(ctx.span_set_memo.unwrap())])
            }
            _ => panic!("unexpected memo helper {}", c.method),
        }
    });
    assert!(fresh && memoized);
}

fn pairs(entries: impl IntoIterator<Item = (i64, i64)>) -> Val {
    Val::List(entries.into_iter().map(|(k, v)| Val::Tuple(vec![Val::Int(k), Val::Int(v)])).collect())
}

fn sorted_set(values: impl IntoIterator<Item = i64>) -> Val {
    let mut values: Vec<_> = values.into_iter().collect();
    values.sort_by_key(i64::to_string);
    Val::List(values.into_iter().map(Val::Int).collect())
}

fn real_leaf(
    name: &str,
    minimum: usize,
    hand_cases: usize,
    run: fn(&mut SpanCtx, &[MInsn], i64) -> Option<(String, String, i64)>,
) -> usize {
    let sampled_calls = sweep_capture().tests[name].count - hand_cases;
    let (mut sampled_hits, mut index) = (0, 0);
    check(name, minimum, |c| {
        let (pos,) = fv::from(c.args);
        let mut ctx = c.ctx.unwrap().clone();
        // The sampled Python calls reset the sink on their copied contexts.
        // Keep the captured sink for hand calls and compare its full writeback.
        if index < sampled_calls {
            assert!(ctx.vrelax.is_empty(), "{name}: sampled call {index} did not reset the sink");
        }
        let result = run(&mut ctx, c.insns.unwrap(), pos);
        if index < sampled_calls && result.is_some() {
            sampled_hits += 1;
        }
        index += 1;
        (result, List(ctx.vrelax))
    });
    sampled_hits
}

#[test]
fn call_fed_leaf() {
    real_leaf("call_fed_leaf", 101, 1, helpers::call_fed_leaf);
}

#[test]
fn int_leaf_load() {
    assert!(real_leaf("int_leaf_load", 105, 5, helpers::int_leaf_load) > 0);
}

#[test]
fn long_leaf() {
    real_leaf("long_leaf", 101, 1, helpers::long_leaf);
}
