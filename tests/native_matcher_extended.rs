#![cfg(not(feature = "python"))]

use std::collections::{HashMap, HashSet};
use std::str::FromStr;

use tpdecomp_rs::s1a::{ChainPart, ComputedValue, OrGuard, WriteGroup};
use tpdecomp_rs::span::Val;
use tpdecomp_rs::{m1, s1a};

#[path = "support/match_value.rs"]
mod match_value;
#[path = "support/matcher_edges.rs"]
mod matcher_edges;
#[path = "support/matcher_shapes.rs"]
mod matcher_shapes;
use match_value::{List, SweepValue, Tuple};
use matcher_edges::{edge_cases, helpers, instructions, no_args, scope, windows};
use matcher_shapes::{
    assignment_arm, context, delete_operand, ifield, operand_pair, operand_with_len, tail_destination,
};

const FIXTURE: &str = include_str!("fixtures/matcher-edges-extended.txt");

fn fields<const N: usize>(field: &str) -> [&str; N] {
    field.split('|').collect::<Vec<_>>().try_into().unwrap()
}

fn optional<T>(field: &str, parse: impl FnOnce(&str) -> T) -> Option<T> {
    (field != "-").then(|| parse(field))
}

fn number(field: &str) -> i64 {
    field.parse().unwrap()
}

fn flag(field: &str) -> bool {
    field.parse().unwrap()
}

fn starts(field: &str) -> HashSet<i64> {
    field.split_whitespace().map(number).collect()
}

fn pairs<T: FromStr>(field: &str) -> HashMap<i64, T>
where
    T::Err: std::fmt::Debug,
{
    field.split_whitespace().map(|entry| {
        let (offset, value) = entry.split_once(':').unwrap();
        (number(offset), value.parse().unwrap())
    }).collect()
}

windows!(
    word_table_idx_cmp_edges => s1a::word_table_idx_cmp,
    param_copy_sequence_edges => s1a::param_copy_sequence,
    long_arith_assign_edges => s1a::long_arith_assign,
    long_cond_edges => s1a::long_cond,
    real_const_triple_edges => s1a::real_const_triple,
    val_store_edges => s1a::val_store,
    long_const_assign_edges => s1a::long_const_assign,
);

instructions!(
    string_op_text_edges => s1a::string_op_text,
    word_const_assign_edges => s1a::word_const_assign,
    pas_text_edges => s1a::pas_text,
    form_db_reason_edges => s1a::form_db_reason,
    reg_zero_edges => s1a::reg_zero,
    reg_load_edges => s1a::reg_load,
    byte_load_edges => s1a::byte_load,
    frame_word_const_edges => s1a::frame_word_const,
);

edge_cases!(no_args;
    m1_indexed_length_arg_edges => |v, p, _| m1::indexed_length_arg(v, p)
        .map(|(folded, stride, counter, length, count)| (
            "adj", ("farray", (folded, stride, counter), 0, "byte"), length, count,
        )),
    m1_word_push_arg_edges => |v, p, _| m1::word_push_arg(v, p).map(|arg| arg.val()),
    m1_scaled_word_field_edges => |v, p, _| m1::scaled_word_field(v, p)
        .map(|(inner, factor, disp, width, count)| (ifield(inner, factor, disp, width), count)),
    m1_str_operand_arm_edges => |v, p, _| m1::str_operand_arm(v, p).map(operand_with_len),
    and_chain_edges => |v, p, _| s1a::and_chain(v, p)
        .map(|(tests, body, join, len)| (List(tests), body, join, len)),
    scaled_word_mul_edges => |v, p, _| s1a::scaled_word_mul(v, p)
        .map(|((inner, factor, disp, width), multiplier, len)| (ifield(inner, factor, disp, width), multiplier, len)),
    repeat_cond_or_end_edges => |v, p, _| s1a::repeat_cond_or_end(v, p)
        .map(|(tests, top, exit, len)| (List(tests), top, exit, len)),
    param_copy_prologue_edges => |v, p, _| s1a::param_copy_prologue(v, p)
        .map(|(copies, len)| (Tuple(copies), len)),
    expr_store_assign_edges => |v, p, _| s1a::expr_store_assign(v, p)
        .map(|(dest, source, ops, len)| (dest, source, Tuple(ops), len)),
    case_chain_edges => |v, p, _| s1a::case_chain(v, p)
        .map(|(arms, end, else_addr, len)| (Tuple(arms), end, else_addr, len)),
    repeat_cond_near_end_edges => |v, p, _| s1a::repeat_cond_near_end(v, p)
        .map(|(tests, top, len, transfer)| (List(tests), top, len, transfer)),
    num_or_chain_edges => |v, p, _| s1a::num_or_chain(v, p)
        .map(|(tests, body, join, len)| (List(tests), body, join, len)),
);

edge_cases!(number;
    m1_ifield_scaled_edges => |v, p, n| m1::ifield_scaled(v, p, *n)
        .map(|(inner, factor, end)| ((inner, factor), end)),
    m1_adv_chain_edges => |v, p, len| m1::adv_chain(v, p, *len),
    far_field_dest_edges => |v, p, n| s1a::far_field_dest(v, p, *n),
);

edge_cases!(helpers;
    readln_call_edges => s1a::readln_call,
    far_slot_write_group_edges => s1a::far_slot_write_group,
    read_str_farfield_call_edges => |v, p, h| s1a::read_str_farfield_call(v, p, h)
        .map(|(file, part, maxlen, readln, len)| (file, m1::ptable7_val(part), maxlen, readln, len)),
    reset_rewrite_unchecked_edges => s1a::reset_rewrite_unchecked,
    str_expr_threaded_copyfn_edges => |v, p, h| s1a::str_expr_threaded_copyfn(v, p, h)
        .map(|(hit, temp, len)| (hit.inputs_val(), temp, len)),
    str_expr_threaded_append_edges => |v, p, h| s1a::str_expr_threaded_append(v, p, h)
        .map(|((kind, ident, adjust), temp, len)| (("char", kind, ident, adjust), temp, len)),
    reset_rewrite_call_edges => s1a::reset_rewrite_call,
    str_const_assign_edges => s1a::str_const_assign,
    str_charelem_cmp_edges => |v, p, h| s1a::str_charelem_cmp(v, p, h)
        .map(|(temp, left, right, target, len, op)| (temp, left, operand_pair(right), target, len, op)),
    reset_rewrite_sized_call_edges => s1a::reset_rewrite_sized_call,
    random_byte_self_op_edges => s1a::random_byte_self_op,
    read_int_plaintable_call_edges => |v, p, h| s1a::read_int_plaintable_call(v, p, h)
        .map(|(file, part, readln, len)| (file, m1::table_part_val("table", part), readln, len)),
    read_int_wordcell_call_edges => |v, p, h| s1a::read_int_wordcell_call(v, p, h)
        .map(|(file, (inner, factor, disp, width), readln, len)| (file, ifield(inner, factor, disp, width), readln, len)),
    indexed_str_assign_edges => s1a::indexed_str_assign,
    random_int_self_op_edges => s1a::random_int_self_op,
    read_char_call_edges => s1a::read_char_call,
    str_pair_cmp_edges => |v, p, h| s1a::str_pair_cmp(v, p, h)
        .map(|(left, right, target, len, op)| (operand_pair(left), operand_pair(right), target, len, op)),
    writeln_call_edges => s1a::writeln_call,
    val_call_edges => s1a::val_call,
    write_mixed_call_edges => s1a::write_mixed_call,
    read_str_tablecell_call_edges => |v, p, h| s1a::read_str_tablecell_call(v, p, h)
        .map(|(file, part, maxlen, readln, len)| (file, m1::table_part_val("table", part), maxlen, readln, len)),
    write_int_plaintable_call_edges => |v, p, h| s1a::write_int_plaintable_call(v, p, h)
        .map(|(file, part, flag, writeln, width, len)| (file, m1::table_part_val("table", part), flag, writeln, width, len)),
    read_int_call_edges => s1a::read_int_call,
    seek_const_call_edges => s1a::seek_const_call,
    delete_call_edges => |v, p, h| s1a::delete_call(v, p, h)
        .map(|(kind, value, index, count, len)| {
            let (index_kind, index_value) = delete_operand(index);
            let (count_kind, count_value) = delete_operand(count);
            (kind, value, index_kind, index_value, count_kind, count_value, len)
        }),
    read_int_tablecell_call_edges => |v, p, h| s1a::read_int_tablecell_call(v, p, h)
        .map(|(file, part, readln, len)| (file, m1::table_part_val("table", part), readln, len)),
    real_trunc_group_edges => s1a::real_trunc_group,
    random_head_edges => s1a::random_head,
    long_random_leaf_edges => s1a::long_random_leaf,
    stashed_random_edges => s1a::stashed_random,
    far_slot_random_edges => s1a::far_slot_random,
    random_call_edges => s1a::random_call,
    random_call_push_edges => s1a::random_call_push,
    random_cond_cmp_edges => s1a::random_cond_cmp,
    random_divmod_edges => s1a::random_divmod,
    random_feed_trunc_edges => s1a::random_feed_trunc,
    random_frame_call_edges => s1a::random_frame_call,
    random_rev_sub_edges => s1a::random_rev_sub,
    random_seed_store_edges => s1a::random_seed_store,
    random_two_call_edges => s1a::random_two_call,
    long_random_assign_edges => s1a::long_random_assign,
    long_sub_call_assign_edges => s1a::long_sub_call_assign,
    long_sub_random_assign_edges => s1a::long_sub_random_assign,
    block_transfer_call_edges => s1a::block_transfer_call,
    str_idx_char_cmp_edges => s1a::str_idx_char_cmp,
    random_pushed_trunc_long_edges => s1a::random_pushed_trunc_long,
);

edge_cases!(scope;
    scaled_index_edges => |v, p, scope| s1a::scaled_index(v, p, scope.clone()),
);

edge_cases!(|field| {
    let [labels, system, far] = fields(field);
    (pairs(labels), optional(system, number), optional(far, pairs))
};
    db_note_edges => |v, _, (labels, system, far)| s1a::db_note(&v[0], labels, *system, far.as_ref()),
);

fn code_units(field: &str) -> HashMap<i64, (String, String)> {
    field.split_whitespace().map(|entry| {
        let (segment, rest) = entry.split_once(':').unwrap();
        let (mode, name) = rest.split_once(':').unwrap();
        (number(segment), (mode.to_owned(), name.to_owned()))
    }).collect()
}

fn unit_entries(field: &str) -> HashMap<i64, HashMap<i64, String>> {
    let mut entries = HashMap::<_, HashMap<_, _>>::new();
    for entry in field.split_whitespace() {
        let (segment, rest) = entry.split_once(':').unwrap();
        let (offset, name) = rest.split_once(':').unwrap();
        entries.entry(number(segment)).or_default().insert(number(offset), name.to_owned());
    }
    entries
}

edge_cases!(|field| {
    let [labels, system, units, far, entries, symbols, names] = fields(field);
    (
        pairs(labels), optional(system, number), optional(units, code_units),
        optional(far, pairs), optional(entries, unit_entries),
        optional(symbols, pairs), optional(names, pairs),
    )
};
    basm_edges => |v, _, (labels, system, units, far, entries, symbols, names)| s1a::basm(
        &v[0], labels, *system, units.as_ref(), far.as_ref(), entries.as_ref(), symbols.as_ref(), names.as_ref(),
    ),
);

edge_cases!(|field| {
    let [forward, over_ok] = fields(field);
    (flag(forward), flag(over_ok))
};
    goto_cond_edges => |v, p, &(forward, over_ok)| s1a::goto_cond(v, p, forward, over_ok),
);

edge_cases!(|field| {
    let [stop, no_zero] = fields(field);
    (optional(stop, number), flag(no_zero))
};
    random_arith_tail_edges => |v, p, &(stop, no_zero)| s1a::random_arith_tail(v, p, stop, no_zero)
        .map(|(ops, len)| (List(ops), len)),
);

edge_cases!(|field| {
    let [targets, declined] = fields(field);
    (starts(targets), pairs(declined))
};
    near_call_pair_edges => |v, p, (targets, declined)| s1a::near_call_pair(v, p, targets, declined),
);

edge_cases!(|field| {
    let [names, local, system] = fields(field);
    (helpers(names), flag(local), optional(system, number))
};
    str_eq_cmp_edges => |v, p, (names, local, system)| s1a::str_eq_cmp(v, p, names, *local, *system),
);

edge_cases!(|field| {
    let [names, local] = fields(field);
    (helpers(names), flag(local))
};
    or_chain_edges => |v, p, (names, local)| s1a::or_chain(v, p, names, *local)
        .map(|(tests, body, end, len)| (List(tests), body, end, len)),
);

impl SweepValue for OrGuard {
    fn encode(&self, output: &mut String) {
        match self {
            Self::Num(test) => test.encode(output),
            Self::Arith(test) => test.encode(output),
            Self::Str(test) => test.encode(output),
        }
    }
}

edge_cases!(|field| optional(field, helpers);
    or_ands_chain_edges => |v, p, names| s1a::or_ands_chain(v, p, names.as_ref())
        .map(|(tests, body, end, len)| (List(tests.into_iter().map(List).collect()), body, end, len)),
);

impl SweepValue for ChainPart {
    fn encode(&self, output: &mut String) {
        match self {
            Self::CopyFn(src, index, count) => ("copyfn", src.val(), index.val(), count.val()).encode(output),
            Self::Char(space, ident, adjust) => ("char", *space, *ident, *adjust).encode(output),
            Self::Bare(src) => src.val().encode(output),
            Self::Src(src) => {
                let Val::Tuple(mut fields) = src.val() else { panic!("expected tagged source"); };
                fields.insert(0, Val::Str("src".to_owned()));
                Tuple(fields).encode(output);
            }
            Self::Append(part) => part.val().encode(output),
            Self::Threaded(kind, ident, adjust, temp) => {
                ("threaded", "char", *kind, *ident, *adjust, *temp).encode(output);
            }
            Self::TCopyFn(src, index, count, temp) => {
                ("tcopyfn", src.val(), index.val(), count.val(), *temp).encode(output);
            }
            Self::CallSrc(target, args) => {
                ("callsrc", *target, List(args.clone())).encode(output);
            }
        }
    }
}

edge_cases!(|field| {
    let [names, targets, ret, paragraph] = fields(field);
    (helpers(names), optional(targets, starts), optional(ret, pairs), optional(paragraph, number))
};
    str_expr_chain_edges => |v, p, (names, targets, ret, paragraph)| {
        s1a::str_expr_chain(v, p, names, targets.as_ref(), ret.as_ref(), *paragraph)
            .map(|(temp, parts, dest, maxlen, len)| {
                let (kind, value) = tail_destination(dest);
                (temp, List(parts), kind, value, maxlen, len)
            })
    },
);

edge_cases!(|field| {
    let [targets, ret, names, paragraph] = fields(field);
    (starts(targets), pairs(ret), helpers(names), optional(paragraph, number))
};
    str_expr_calldef_edges => |v, p, (targets, ret, names, paragraph)| {
        s1a::str_expr_calldef(v, p, targets, ret, names, *paragraph)
            .map(|(temp, target, args, len)| (temp, target, List(args), len))
    },
    str_expr_append_calldef_edges => |v, p, (targets, ret, names, paragraph)| {
        s1a::str_expr_append_calldef(v, p, targets, ret, names, *paragraph)
            .map(|((tag, target, args), len)| ((tag, target, List(args)), len))
    },
    str_callres_cmp_edges => |v, p, (targets, ret, names, paragraph)| {
        s1a::str_callres_cmp(v, p, targets, ret, names, *paragraph)
            .map(|(left, temp, target, args, call_pos, jump, len, op)| (
                operand_pair(left), temp, target, List(args), call_pos, jump, len, op,
            ))
    },
);

impl SweepValue for WriteGroup {
    fn encode(&self, output: &mut String) {
        match self {
            Self::WordCall(target, args, width) => {
                ("wordcall", *target, Tuple(args.clone()), *width).encode(output);
            }
            Self::FarParam(depth) => ("farparam", *depth).encode(output),
            Self::StrTable(space, ident, adjust, factor, base) => {
                ("table", *space, *ident, *adjust, *factor, *base).encode(output);
            }
            Self::RealTrunc(tag, (space, ident), op, literal, width) => {
                (tag.as_str(), (space.as_str(), *ident), op.as_str(), literal.clone(), *width).encode(output);
            }
            Self::Str(segment, offset) => ("str", segment.as_str(), *offset).encode(output),
            Self::FarStr(space, ident, adjust, factor, base, field, width) => {
                ("farstr", *space, *ident, *adjust, *factor, *base, *field, *width).encode(output);
            }
            Self::TableField(space, ident, adjust, factor, base, field, width, explicit) => {
                ("tablefield", space.as_str(), *ident, *adjust, *factor, *base, *field, *width, *explicit)
                    .encode(output);
            }
            Self::RecField(signed, inner, factor, disp, width, multiplier, display_width) => {
                ("recfield", *signed, ifield(*inner, *factor, *disp, *width), *multiplier, *display_width)
                    .encode(output);
            }
            Self::CharAt(space, ident, adjust) => ("charat", *space, *ident, *adjust).encode(output),
            Self::Char(byte) => ("char", *byte).encode(output),
            Self::Long(offset, width) => ("long", *offset, *width).encode(output),
            Self::WordLong(offset, width) => ("wordlong", *offset, *width).encode(output),
            Self::ByteLong(space, ident, width) => ("bytelong", space.as_str(), *ident, *width).encode(output),
            Self::Cbw(offset, width) => ("cbw", *offset, *width).encode(output),
            Self::Lmul(into, long, width) => ("lmul", *into, *long, *width).encode(output),
            Self::RandSub(mem, constant, width) => ("randsub", *mem, *constant, *width).encode(output),
            Self::Llocal(depth, width) => ("llocal", *depth, *width).encode(output),
            Self::WordLocal(depth, width) => ("wordlocal", *depth, *width).encode(output),
            Self::IncMulSub(mem, mult, long, width) => ("incmulsub", *mem, *mult, *long, *width).encode(output),
            Self::LongStar(hexes) => ("long*", Tuple(hexes.clone())).encode(output),
            Self::RealTruncX(pos, stop, width) => ("realtruncx", *pos, *stop, *width).encode(output),
            Self::Computed(node, width) => {
                let operand = |value: &s1a::ComputedOperand| (value.tag(), value.value());
                let width = *width;
                match node {
                    ComputedValue::Shl(offset) => ("shl", *offset, width).encode(output),
                    ComputedValue::Shl4(offset) => ("shl4", *offset, width).encode(output),
                    ComputedValue::Inc2(offset) => ("inc2", *offset, width).encode(output),
                    ComputedValue::Sub(l, r) => ("sub", operand(l), operand(r), width).encode(output),
                    ComputedValue::Add(l, r) => ("add", operand(l), operand(r), width).encode(output),
                    ComputedValue::Div1(l, r) => ("div1", operand(l), operand(r), width).encode(output),
                    ComputedValue::Mul(l, r, n) => ("mul", operand(l), operand(r), *n, width).encode(output),
                    ComputedValue::Add4(l, r) => ("add4", operand(l), operand(r), width).encode(output),
                    ComputedValue::Div(l, r) => ("div", operand(l), operand(r), width).encode(output),
                    ComputedValue::DxSub(a, b, c) => ("dxsub", operand(a), operand(b), operand(c), width).encode(output),
                    ComputedValue::DxShl(a, b, c) => ("dxshl", operand(a), operand(b), operand(c), width).encode(output),
                }
            }
        }
    }
}

edge_cases!(|field| {
    let [names, targets, ret, paragraph, cross] = fields(field);
    (helpers(names), optional(targets, starts), optional(ret, pairs), optional(paragraph, number), optional(cross, pairs))
};
    write_stmt_edges => |v, p, (names, targets, ret, paragraph, cross)| {
        s1a::write_stmt(v, p, names, targets.as_ref(), ret.as_ref(), *paragraph, cross.as_ref())
            .map(|(file, groups, writeln, len)| (file, Tuple(groups), writeln, len))
    },
);

edge_cases!(|field| context(helpers(field), HashSet::new(), HashMap::new(), None);
    m1_str_table_eq_cmp_edges => |v, p, ctx| m1::str_table_eq_cmp(v, ctx, p)
        .map(|(part, literal, target, len, op)| (m1::table_part_val("table", part), literal, target, len, op)),
    m1_str_expr_append_edges => |v, p, ctx| m1::str_expr_append(v, ctx, p)
        .map(|(part, len)| (part.val(), len)),
    m1_str_expr_tail_edges => |v, p, ctx| m1::str_expr_tail(v, ctx, p)
        .map(|(dest, maxlen, len)| {
            let (kind, value) = tail_destination(dest);
            (kind, value, maxlen, len)
        }),
    m1_lea_str_assign_edges => |v, p, ctx| m1::lea_str_assign(v, ctx, p)
        .map(|(source, dest, maxlen, len)| {
            let (source_kind, source_value) = assignment_arm(source);
            let (dest_kind, dest_value) = assignment_arm(dest);
            (source_kind, source_value, dest_kind, dest_value, maxlen, len)
        }),
    m1_str_expr_def_edges => |v, p, ctx| m1::str_expr_def(v, ctx, p)
        .map(|hit| (hit.core(), hit.temp(), hit.inputs_val(), hit.deflen())),
    m1_str_num_call_edges => |v, p, ctx| m1::str_num_call(v, ctx, p),
);

edge_cases!(|field| {
    let [targets, ret, names, paragraph, cross] = fields(field);
    let ctx = context(helpers(names), starts(targets), pairs(ret), optional(cross, pairs));
    (ctx, optional(paragraph, number))
};
    m1_str_chain_arg_call_edges => |v, p, (ctx, paragraph)| {
        m1::str_chain_arg_call(v, ctx, p, *paragraph).map(|(target, args, len)| {
            let args = args.into_iter().map(|(temp, parts)| (temp, List(parts))).collect();
            (target, List(args), len)
        })
    },
    m1_str_mixed_arg_call_edges => |v, p, (ctx, paragraph)| {
        m1::str_mixed_arg_call(v, ctx, p, *paragraph)
            .map(|(target, args, len)| (target, List(args), len))
    },
);

edge_cases!(|field| {
    let [targets, ret, paragraph, shapes, cross, bias] = fields(field);
    let ctx = context(HashMap::new(), starts(targets), pairs(ret), optional(cross, pairs));
    (ctx, optional(paragraph, number), flag(shapes), number(bias))
};
    m1_call_with_args_lcall => |v, p, (ctx, paragraph, shapes, bias)| {
        m1::call_with_args(v, ctx, p, *paragraph, *shapes, *bias)
            .map(|(target, args, len)| (target, List(args), len))
    },
    m1_call_with_args_shapes => |v, p, (ctx, paragraph, shapes, bias)| {
        m1::call_with_args(v, ctx, p, *paragraph, *shapes, *bias)
            .map(|(target, args, len)| (target, List(args), len))
    },
);
