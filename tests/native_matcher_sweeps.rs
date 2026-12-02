#![cfg(not(feature = "python"))]

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use capstone::arch::x86::X86Insn;
use tpdecomp_rs::m1;
use tpdecomp_rs::s1a;
use tpdecomp_rs::s6::MInsn;
use tpdecomp_rs::span::ProbeCtx;

#[path = "native_corpus/inputs.rs"]
mod inputs;
#[path = "support/match_value.rs"]
mod match_value;
#[path = "support/matcher_shapes.rs"]
mod matcher_shapes;
#[path = "native_corpus/sweep.rs"]
mod sweep;
use match_value::{List, Tuple};
use matcher_shapes::{assignment_arm, context, delete_operand, ifield, operand_pair, operand_with_len, tail_destination};
use sweep::{helper_names, sweeps, Fixture};

fn fixture() -> &'static Fixture {
    static TEXT: OnceLock<String> = OnceLock::new();
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let text = TEXT.get_or_init(|| {
            let compressed = include_bytes!("fixtures/matcher-sweep-results.txt.zlib");
            let bytes = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(
                compressed, 2 * 1024 * 1024,
            ).unwrap();
            String::from_utf8(bytes).unwrap()
        });
        Fixture::from_reference(text)
    })
}

fn plain(_: &[MInsn]) -> Vec<(&'static str, ())> {
    vec![("-", ())]
}

fn total(insns: &[MInsn]) -> Vec<(&'static str, i64)> {
    vec![("-", insns.len() as i64)]
}

sweeps!(10000, plain;
    ptr_table_byte_store_sweep => |v, p, _| s1a::ptr_table_byte_store(v, p)
        .map(|(part, field, value, len)| (m1::table_part_val("ptable", part), field, value, len)),
    ptr_table_empty_cmp_sweep => |v, p, _| s1a::ptr_table_empty_cmp(v, p)
        .map(|(part, field, target, len)| (m1::table_part_val("ptable", part), field, target, len)),
    and_chain_sweep => |v, p, _| s1a::and_chain(v, p)
        .map(|(tests, body, join, len)| (List(tests), body, join, len)),
    repeat_cond_or_end_sweep => |v, p, _| s1a::repeat_cond_or_end(v, p)
        .map(|(tests, top, exit, len)| (List(tests), top, exit, len)),
    repeat_cond_near_end_sweep => |v, p, _| s1a::repeat_cond_near_end(v, p)
        .map(|(tests, top, len, transfer)| (List(tests), top, len, transfer)),
    num_or_chain_sweep => |v, p, _| s1a::num_or_chain(v, p)
        .map(|(tests, body, join, len)| (List(tests), body, join, len)),
    scaled_word_mul_sweep => |v, p, _| s1a::scaled_word_mul(v, p)
        .map(|((inner, factor, disp, width), multiplier, len)| (ifield(inner, factor, disp, width), multiplier, len)),
    expr_store_assign_sweep => |v, p, _| s1a::expr_store_assign(v, p)
        .map(|(dest, source, ops, len)| (dest, source, Tuple(ops), len)),
    case_chain_sweep => |v, p, _| s1a::case_chain(v, p)
        .map(|(arms, end, else_addr, len)| (Tuple(arms), end, else_addr, len)),
    param_copy_prologue_sweep => |v, p, _| s1a::param_copy_prologue(v, p)
        .map(|(copies, len)| (Tuple(copies), len)),
    param_copy_sequence_sweep => |v, p, _| s1a::param_copy_sequence(v, p),
    pas_text_sweep => |v, p, _| s1a::pas_text(&v[p as usize]),
    form_db_reason_sweep => |v, p, _| s1a::form_db_reason(&v[p as usize]),
    long_arith_assign_sweep => |v, p, _| s1a::long_arith_assign(v, p),
    long_cond_sweep => |v, p, _| s1a::long_cond(v, p),
    bp_operands_sweep => |v, p, _| {
        let insn = &v[p as usize];
        List(s1a::bp_operands(insn.id, &insn.op_str))
    },
);

sweeps!(10000, total;
    far_field_dest_sweep => |v, p, n| s1a::far_field_dest(v, p, *n),
);

sweeps!(50000, |_| vec![
    ("je", X86Insn::X86_INS_JE),
    ("jne", X86Insn::X86_INS_JNE),
    ("jmp", X86Insn::X86_INS_JMP),
    ("call", X86Insn::X86_INS_CALL),
    ("mov", X86Insn::X86_INS_MOV),
];
    long_jcc_sweep => |v, p, wanted| s1a::long_jcc(&v[p as usize], *wanted as i64),
);

// Python counts each position once for this pair; the fixture has one run per matcher.
sweeps!(20000, |_| vec![
    ("push_acc", s1a::push_acc as fn(&[MInsn], i64) -> bool),
    ("pop_arg", s1a::pop_arg),
];
    push_pop_acc_sweep => |v, p, matcher| matcher(v, p),
);

sweeps!(10000, |insns| {
    let starts: HashSet<_> = insns.iter().filter_map(|insn| insn.branch_target).collect();
    vec![("-", starts)]
};
    near_call_pair_sweep => |v, p, starts| s1a::near_call_pair(v, p, starts, &HashMap::new()),
);

sweeps!(10000, |insns| {
    let labels: HashMap<_, _> = insns.iter().filter_map(|insn| insn.branch_target)
        .map(|target| (target, format!("L{target:x}"))).collect();
    vec![("-", labels)]
};
    db_note_sweep => |v, p, labels| s1a::db_note(&v[p as usize], labels, None, None),
    basm_sweep => |v, p, labels| s1a::basm(&v[p as usize], labels, None, None, None, None, None, None),
);

sweeps!(10000, |_| vec![
    ("back-tight", (false, false)),
    ("back-over", (false, true)),
    ("forward-tight", (true, false)),
    ("forward-over", (true, true)),
];
    goto_cond_sweep => |v, p, &(forward, over_ok)| s1a::goto_cond(v, p, forward, over_ok),
);

sweeps!(10000, |v| vec![
    ("full", (None, false)),
    ("nonzero", (None, true)),
    ("half", (Some(v.len() as i64 / 2), false)),
];
    random_arith_tail_sweep => |v, p, &(end, no_zero)| s1a::random_arith_tail(v, p, end, no_zero)
        .map(|(ops, len)| (List(ops), len)),
);

macro_rules! with_helpers {
    ($($name:ident [$($helper:literal),+] => $matcher:expr),+ $(,)?) => {
        $(
            sweeps!(10000, |insns| vec![("-", helper_names(insns, &[$($helper),+]))];
                $name => $matcher,
            );
        )+
    };
}

with_helpers!(
    read_str_farfield_call_sweep ["text_read_str", "text_readln", "text_write_close", "io_check"] =>
        |v, p, h| s1a::read_str_farfield_call(v, p, h)
            .map(|(file, part, maxlen, readln, len)| (file, m1::ptable7_val(part), maxlen, readln, len)),
    str_expr_threaded_copyfn_sweep ["str_copy_fn", "str_append", "str_copy", "str_of_char"] =>
        |v, p, h| s1a::str_expr_threaded_copyfn(v, p, h)
            .map(|(hit, temp, len)| (hit.inputs_val(), temp, len)),
    str_charelem_cmp_sweep ["str_of_char", "str_eq"] =>
        |v, p, h| s1a::str_charelem_cmp(v, p, h)
            .map(|(temp, left, right, target, len, op)| (temp, left, operand_pair(right), target, len, op)),
    read_int_plaintable_call_sweep ["text_read_int", "text_readln", "text_write_close", "io_check"] =>
        |v, p, h| s1a::read_int_plaintable_call(v, p, h)
            .map(|(file, part, readln, len)| (file, m1::table_part_val("table", part), readln, len)),
    read_int_wordcell_call_sweep ["text_read_int", "text_readln", "text_write_close", "io_check"] =>
        |v, p, h| s1a::read_int_wordcell_call(v, p, h)
            .map(|(file, (inner, factor, disp, width), readln, len)| (file, ifield(inner, factor, disp, width), readln, len)),
    str_pair_cmp_sweep ["str_eq"] => |v, p, h| s1a::str_pair_cmp(v, p, h)
        .map(|(left, right, target, len, op)| (operand_pair(left), operand_pair(right), target, len, op)),
    val_call_sweep ["str_of_char", "val_core"] => s1a::val_call,
    write_mixed_call_sweep ["text_write_long", "text_write_str", "text_write_char", "text_write_close", "io_check"] =>
        s1a::write_mixed_call,
    read_str_tablecell_call_sweep ["text_read_str", "text_readln", "text_write_close", "io_check"] =>
        |v, p, h| s1a::read_str_tablecell_call(v, p, h)
            .map(|(file, part, maxlen, readln, len)| (file, m1::table_part_val("table", part), maxlen, readln, len)),
    write_int_plaintable_call_sweep ["text_write_long", "text_writeln", "text_write_close", "io_check"] =>
        |v, p, h| s1a::write_int_plaintable_call(v, p, h)
            .map(|(file, part, flag, writeln, width, len)| (file, m1::table_part_val("table", part), flag, writeln, width, len)),
    read_int_call_sweep ["text_read_int", "text_readln", "text_write_close", "io_check"] => s1a::read_int_call,
    seek_const_call_sweep ["file_seek"] => s1a::seek_const_call,
    delete_call_sweep ["str_delete"] => |v, p, h| s1a::delete_call(v, p, h)
        .map(|(kind, value, index, count, len)| {
            let (index_kind, index_value) = delete_operand(index);
            let (count_kind, count_value) = delete_operand(count);
            (kind, value, index_kind, index_value, count_kind, count_value, len)
        }),
    read_int_tablecell_call_sweep ["text_read_int", "text_readln", "text_write_close", "io_check"] =>
        |v, p, h| s1a::read_int_tablecell_call(v, p, h)
            .map(|(file, part, readln, len)| (file, m1::table_part_val("table", part), readln, len)),
    real_trunc_group_sweep ["int_to_real", "real_div", "real_mul", "real_trunc", "text_write_long", "text_writeln", "text_write_close", "io_check"] =>
        s1a::real_trunc_group,
    random_head_sweep ["random_limit"] => s1a::random_head,
    long_random_leaf_sweep ["random_limit"] => s1a::long_random_leaf,
    stashed_random_sweep ["random_limit"] => s1a::stashed_random,
    far_slot_random_sweep ["random_limit"] => s1a::far_slot_random,
    random_call_sweep ["random_limit"] => s1a::random_call,
    random_call_push_sweep ["random_limit"] => s1a::random_call_push,
    random_cond_cmp_sweep ["random_limit"] => s1a::random_cond_cmp,
    random_divmod_sweep ["random_limit"] => s1a::random_divmod,
    random_feed_trunc_sweep ["random_limit"] => s1a::random_feed_trunc,
    random_frame_call_sweep ["random_limit"] => s1a::random_frame_call,
    random_rev_sub_sweep ["random_limit"] => s1a::random_rev_sub,
    random_seed_store_sweep ["random_limit"] => s1a::random_seed_store,
    random_two_call_sweep ["random_limit"] => s1a::random_two_call,
    long_random_assign_sweep ["random_limit"] => s1a::long_random_assign,
    long_sub_call_assign_sweep ["random_limit"] => s1a::long_sub_call_assign,
    long_sub_random_assign_sweep ["random_limit"] => s1a::long_sub_random_assign,
    block_transfer_call_sweep ["file_block_read", "file_block_write"] => s1a::block_transfer_call,
    str_idx_char_cmp_sweep ["str_copy_fn", "str_copy"] => s1a::str_idx_char_cmp,
    random_pushed_trunc_long_sweep ["int_to_real", "real_mul", "real_trunc", "random_limit"] =>
        s1a::random_pushed_trunc_long,
);

sweeps!(10000, total;
    m1_ifield_adjust_sweep => |v, p, n| m1::ifield_adjust(v, p, *n),
    m1_ifield_consumer_sweep => |v, p, n| m1::ifield_consumer(v, p, *n),
    m1_ifield_outer_mul_sweep => |v, p, n| m1::ifield_outer_mul(v, p, *n),
    m1_ifield_shifts_sweep => |v, p, n| m1::ifield_shifts(v, p, *n),
    m1_ifield_chain_sweep => |v, p, n| m1::ifield_chain(v, p, *n),
    m1_ifield_scaled_sweep => |v, p, n| m1::ifield_scaled(v, p, *n)
        .map(|(inner, factor, end)| ((inner, factor), end)),
);

sweeps!(10000, plain;
    m1_index_di_load_sweep => |v, p, _| m1::index_di_load(&v[p as usize]),
    m1_index_counter_load_sweep => |v, p, _| m1::index_counter_load(&v[p as usize]),
    m1_word_push_cell_sweep => |v, p, _| m1::word_push_cell(v, p),
    m1_lea_str_arm_sweep => |v, p, _| m1::lea_str_arm(v, p),
    m1_text_file_arm_sweep => |v, p, _| m1::text_file_arm(v, p),
    m1_word_push_adjust_sweep => |v, p, _| m1::word_push_adjust(v, p),
    m1_indexed_length_arg_sweep => |v, p, _| m1::indexed_length_arg(v, p)
        .map(|(folded, stride, counter, length, count)| (
            "adj", ("farray", (folded, stride, counter), 0, "byte"), length, count,
        )),
    m1_frame_array_arm_sweep => |v, p, _| m1::frame_array_arm(v, p),
    m1_str_char_operand_sweep => |v, p, _| m1::str_char_operand(v, p),
    m1_ptr_table_arm_sweep => |v, p, _| m1::ptr_table_arm(v, p)
        .map(|(part, count)| (m1::table_part_val("ptable", part), count)),
    m1_str_table_arm_sweep => |v, p, _| m1::str_table_arm(v, p)
        .map(|(part, count)| (m1::table_part_val("table", part), count)),
    m1_word_push_diff_sweep => |v, p, _| m1::word_push_diff(v, p),
    m1_ptr_table_field_arm_sweep => |v, p, _| m1::ptr_table_field_arm(v, p)
        .map(|(part, field, length)| (m1::table_part_val("ptable", part), field, length)),
    m1_str_chain_arm_sweep => |v, p, _| m1::str_chain_arm(v, p),
    m1_ptr_table_push_arm_sweep => |v, p, _| m1::ptr_table_push_arm(v, p)
        .map(|(part, field, length)| (m1::table_part_val("ptable", part), field, length)),
    m1_word_push_arg_sweep => |v, p, _| m1::word_push_arg(v, p).map(|arg| arg.val()),
    m1_scaled_word_field_sweep => |v, p, _| m1::scaled_word_field(v, p)
        .map(|(inner, factor, disp, width, count)| (ifield(inner, factor, disp, width), count)),
    m1_str_operand_arm_sweep => |v, p, _| m1::str_operand_arm(v, p).map(operand_with_len),
);

fn harvest(insns: &[MInsn]) -> (HashSet<i64>, HashMap<i64, i64>, Option<i64>) {
    let mut starts = HashSet::new();
    let mut cross = HashMap::new();
    let mut paragraph = None;
    for insn in insns {
        starts.extend(insn.branch_target);
        if let Some((segment, offset)) = insn.far_call {
            starts.insert(offset);
            cross.insert((segment << 16) | offset, 2);
            paragraph.get_or_insert(segment);
        }
    }
    (starts, cross, paragraph)
}

fn contexts(
    insns: &[MInsn], variants: &[(&'static str, Option<&str>)], calls: bool,
) -> Vec<(&'static str, ProbeCtx)> {
    let (starts, cross, _) = if calls { harvest(insns) } else { Default::default() };
    variants.iter().map(|&(label, name)| {
        let helpers = name.map_or_else(HashMap::new, |name| helper_names(insns, &[name]));
        let cross_bytes = calls.then(|| cross.clone());
        (label, context(helpers, starts.clone(), cross.clone(), cross_bytes))
    }).collect()
}

fn str_def_contexts(insns: &[MInsn], calls: bool) -> Vec<(&'static str, ProbeCtx)> {
    contexts(insns, &[
        ("empty", None),
        ("copy", Some("str_copy")),
        ("copyfn", Some("str_copy_fn")),
        ("char", Some("str_of_char")),
        ("wrong", Some("str_insert")),
    ], calls)
}

fn insert_contexts(insns: &[MInsn]) -> Vec<(&'static str, ProbeCtx)> {
    contexts(insns, &[("empty", None), ("insert", Some("str_insert")), ("wrong", Some("str_append"))], false)
}

sweeps!(30000, |v| contexts(v, &[("empty", None), ("eq", Some("str_eq")), ("wrong", Some("str_insert"))], false);
    m1_str_table_eq_cmp_sweep => |v, p, ctx| m1::str_table_eq_cmp(v, ctx, p)
        .map(|(part, literal, target, len, op)| (m1::table_part_val("table", part), literal, target, len, op)),
);

sweeps!(30000, |v| contexts(v, &[("empty", None), ("append", Some("str_append")), ("wrong", Some("str_insert"))], false);
    m1_str_expr_append_sweep => |v, p, ctx| m1::str_expr_append(v, ctx, p)
        .map(|(part, len)| (part.val(), len)),
);

sweeps!(30000, insert_contexts;
    m1_str_expr_tail_sweep => |v, p, ctx| m1::str_expr_tail(v, ctx, p)
        .map(|(dest, maxlen, len)| {
            let (kind, value) = tail_destination(dest);
            (kind, value, maxlen, len)
        }),
    m1_lea_str_assign_sweep => |v, p, ctx| m1::lea_str_assign(v, ctx, p)
        .map(|(source, dest, maxlen, len)| {
            let (source_kind, source_value) = assignment_arm(source);
            let (dest_kind, dest_value) = assignment_arm(dest);
            (source_kind, source_value, dest_kind, dest_value, maxlen, len)
        }),
);

sweeps!(50000, |v| str_def_contexts(v, false);
    m1_str_expr_def_sweep => |v, p, ctx| m1::str_expr_def(v, ctx, p)
        .map(|hit| (hit.core(), hit.temp(), hit.inputs_val(), hit.deflen())),
);

sweeps!(50000, |v| str_def_contexts(v, true);
    m1_str_chain_arg_call_sweep => |v, p, ctx| m1::str_chain_arg_call(v, ctx, p, None)
        .map(|(target, args, len)| {
            let args = args.into_iter().map(|(temp, parts)| (temp, List(parts))).collect();
            (target, List(args), len)
        }),
);

sweeps!(30000, |v| contexts(v, &[("empty", None), ("copy", Some("str_copy")), ("wrong", Some("str_insert"))], true);
    m1_str_mixed_arg_call_sweep => |v, p, ctx| m1::str_mixed_arg_call(v, ctx, p, None)
        .map(|(target, args, len)| (target, List(args), len)),
);

sweeps!(30000, |v| contexts(v, &[("empty", None), ("long", Some("str_of_long")), ("wrong", Some("str_insert"))], false);
    m1_str_num_call_sweep => |v, p, ctx| m1::str_num_call(v, ctx, p),
);

sweeps!(50000, |v| {
    let (starts, cross, segment) = harvest(v);
    let ret: HashMap<_, _> = starts.iter().map(|&target| (target, 2)).collect();
    let with_context = |cross| context(HashMap::new(), starts.clone(), ret.clone(), cross);
    vec![
        ("empty", (context(HashMap::new(), HashSet::new(), HashMap::new(), None), None, false, 0)),
        ("full", (with_context(None), None, false, 0)),
        ("lcall", (with_context(Some(cross.clone())), segment, false, 0)),
        ("shapes", (with_context(Some(cross)), Some(0xDEAD), true, 0)),
        ("bias", (with_context(None), None, false, 2)),
    ]
};
    m1_call_with_args_sweep => |v, p, (ctx, paragraph, shapes_only, bias)| {
        m1::call_with_args(v, ctx, p, *paragraph, *shapes_only, *bias)
            .map(|(target, args, len)| (target, List(args), len))
    },
);
