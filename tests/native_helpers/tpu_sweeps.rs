use std::collections::HashMap;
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
    let corpus = corpus();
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

cases!(
    far_param_name_sweep(100) => |c| {
        let (depth,) = fv::from(c.args);
        helpers::far_param_name(c.ctx.unwrap(), depth)
    },
    var_text_sweep(100) => |c| {
        let (offset, entry) = fv::from(c.args);
        helpers::var_text(c.ctx.unwrap(), offset, &entry)
    },
    value_param_sweep(100) => |c| {
        let (depth,) = fv::from(c.args);
        helpers::value_param(c.ctx.unwrap(), depth).map(|(name, slot)| {
            (name, (slot.offset, slot.size, slot.is_var, slot.typename, slot.capacity, slot.is_link, slot.is_result))
        })
    },
    real_helper_sweep(1000) => |c| helpers::real_helper(c.ctx.unwrap(), &c.insns.unwrap()[0]),
    fed_numer_text_sweep(1000) => |c| {
        let (limit, variable, addend) = fv::from(c.args);
        helpers::fed_numer_text(c.ctx.unwrap(), limit, variable, addend)
    },
    record_name_sweep(100) => |c| {
        let (base,) = fv::from(c.args);
        helpers::record_name(c.ctx.unwrap(), base)
    },
    file_names_sweep(200) => |c| {
        let (offset,) = fv::from(c.args);
        match c.method {
            "_text_file_name" => helpers::text_file_name(c.ctx.unwrap(), offset),
            "_untyped_file_name" => helpers::untyped_file_name(c.ctx.unwrap(), offset),
            _ => panic!("unexpected file helper {}", c.method),
        }
    },
    far_string_param_sweep(100) => |c| {
        let (depth, var_only) = fv::from(c.args);
        helpers::far_string_param(c.ctx.unwrap(), depth, var_only)
    },
    counter_kind_sweep(1000) => |c| {
        let ((tag, space, ident, _adjust),): ((String, String, i64, i64),) = fv::from(c.args);
        helpers::counter_kind(c.ctx.unwrap(), &tag, &space, ident)
    },
    deep_scaled_index_sweep(1000) => |c| {
        let (pos, scope) = fv::from(c.args);
        helpers::deep_scaled_index(c.insns.unwrap(), pos, scope)
    },
    char_src_text_sweep(1000) => |c| {
        let (space, ident, adjust, index): (String, _, _, _) = fv::from(c.args);
        helpers::char_src_text(c.ctx.unwrap(), &space, ident, adjust, index)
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
                Val::Tuple(vec![pairs(result), pairs(ctx.ret_of_memo.unwrap())])
            }
            "_ctx_span_set" => {
                let result = helpers::ctx_span_set(&mut ctx);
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
    require_hit: bool,
    run: fn(&mut SpanCtx, &[MInsn], i64) -> Option<(String, String, i64)>,
) {
    let mut hits = 0;
    check(name, minimum, |c| {
        let (pos,) = fv::from(c.args);
        let mut ctx = c.ctx.unwrap().clone();
        let result = run(&mut ctx, c.insns.unwrap(), pos);
        hits += usize::from(result.is_some());
        (result, List(ctx.vrelax))
    });
    assert!(!require_hit || hits > 5, "{name}: no corpus hit");
}

#[test]
fn call_fed_leaf() {
    real_leaf("call_fed_leaf", 101, false, helpers::call_fed_leaf);
}

#[test]
fn int_leaf_load() {
    real_leaf("int_leaf_load", 105, true, helpers::int_leaf_load);
}

#[test]
fn long_leaf() {
    real_leaf("long_leaf", 101, false, helpers::long_leaf);
}
