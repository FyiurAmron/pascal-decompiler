#![cfg(not(feature = "python"))]

use tpdecomp_rs::span::at;
use tpdecomp_rs::{m1, s1a};

#[path = "support/instruction_rows.rs"]
mod instruction_rows;
#[path = "support/match_value.rs"]
#[allow(dead_code)]
mod match_value;
#[path = "support/matcher_edges.rs"]
mod matcher_edges;
use matcher_edges::{edge_cases, helpers, instructions, no_args, scope, windows};

const FIXTURE: &str = include_str!("fixtures/matcher-edges.txt");

windows!(
    m1_word_push_cell_edges => m1::word_push_cell,
    m1_lea_str_arm_edges => m1::lea_str_arm,
    m1_text_file_arm_edges => m1::text_file_arm,
    m1_word_push_adjust_edges => m1::word_push_adjust,
    m1_frame_array_arm_edges => m1::frame_array_arm,
    m1_str_char_operand_edges => m1::str_char_operand,
    m1_word_push_diff_edges => m1::word_push_diff,
    m1_str_chain_arm_edges => m1::str_chain_arm,
    block_abs_ptr_edges => s1a::block_abs_ptr,
    far_slot_ptr_load_edges => s1a::far_slot_ptr_load,
    long_wordside_leaf_edges => s1a::long_wordside_leaf,
    long_fold_side_edges => s1a::long_fold_side,
    const_word_push_edges => s1a::const_word_push,
    fill_value_word_edges => s1a::fill_value_word,
    long_constside_leaf_edges => s1a::long_constside_leaf,
    len_cond_edges => s1a::len_cond,
    move_count_word_edges => s1a::move_count_word,
    byte_add_word_edges => s1a::byte_add_word,
    word_zero_assign_edges => s1a::word_zero_assign,
    block_mem_ptr_edges => s1a::block_mem_ptr,
    byte_copy_edges => s1a::byte_copy,
    bytefed_cond_edges => s1a::bytefed_cond,
    word_copy_edges => s1a::word_copy,
    case_test_edges => s1a::case_test,
    string_ptr_arm_edges => s1a::string_ptr_arm,
    les_ptr_load_edges => s1a::les_ptr_load,
    long_paramside_leaf_edges => s1a::long_paramside_leaf,
    widened_minteger_edges => s1a::widened_minteger,
    and_head_edges => s1a::and_head,
    byte_self_arith_edges => s1a::byte_self_arith,
    dword_copy_edges => s1a::dword_copy,
    word_mod_assign_edges => s1a::word_mod_assign,
    local_cmp_cond_edges => s1a::local_cmp_cond,
    random_index_use_edges => s1a::random_index_use,
    word_div_assign_edges => s1a::word_div_assign,
    random_word_sink_edges => s1a::random_word_sink,
    plaintable_byte_arm_edges => s1a::plaintable_byte_arm,
    word_sub_mul_assign_edges => s1a::word_sub_mul_assign,
    word_shr_div_assign_edges => s1a::word_shr_div_assign,
    long_byteprod_leaf_edges => s1a::long_byteprod_leaf,
    word_sub_byte_assign_edges => s1a::word_sub_byte_assign,
    byte_expr_word_edges => s1a::byte_expr_word,
    byte_arith_test_edges => s1a::byte_arith_test,
    word_arith_assign_edges => s1a::word_arith_assign,
    repeat_cond_end_edges => s1a::repeat_cond_end,
    arith_test_edges => s1a::arith_test,
    ptr_byte_store_edges => s1a::ptr_byte_store,
    far_slot_store_edges => s1a::far_slot_store,
    block_far_ptr_edges => s1a::block_far_ptr,
    move_buf_ptr_edges => s1a::move_buf_ptr,
    widened_byteprod_edges => s1a::widened_byteprod,
    repeat_bool_end_edges => s1a::repeat_bool_end,
    repeat_bool_far_end_edges => s1a::repeat_bool_far_end,
);

edge_cases!(no_args;
    m1_ptr_table_arm_edges => |v, p, _| m1::ptr_table_arm(v, p)
        .map(|(part, len)| (m1::table_part_val("ptable", part), len)),
    m1_str_table_arm_edges => |v, p, _| m1::str_table_arm(v, p)
        .map(|(part, len)| (m1::table_part_val("table", part), len)),
    m1_ptr_table_field_arm_edges => |v, p, _| m1::ptr_table_field_arm(v, p)
        .map(|(part, field, len)| (m1::table_part_val("ptable", part), field, len)),
    m1_ptr_table_push_arm_edges => |v, p, _| m1::ptr_table_push_arm(v, p)
        .map(|(part, field, len)| (m1::table_part_val("ptable", part), field, len)),
    ptr_table_byte_store_edges => |v, p, _| s1a::ptr_table_byte_store(v, p)
        .map(|(part, field, value, len)| (m1::table_part_val("ptable", part), field, value, len)),
    ptr_table_empty_cmp_edges => |v, p, _| s1a::ptr_table_empty_cmp(v, p)
        .map(|(part, field, target, len)| (m1::table_part_val("ptable", part), field, target, len)),
);

instructions!(
    m1_index_di_load_edges => m1::index_di_load,
    m1_index_counter_load_edges => m1::index_counter_load,
    byte_const_assign_edges => s1a::byte_const_assign,
    shortenable_jump_edges => s1a::shortenable_jump,
    frame_byte_const_edges => s1a::frame_byte_const,
    long_cmp_edges => s1a::long_cmp,
    index_di_load_edges => s1a::index_di_load,
    index_counter_load_edges => s1a::index_counter_load,
);

edge_cases!(|field| field.parse::<i64>().unwrap();
    m1_ifield_adjust_edges => |v, p, n| m1::ifield_adjust(v, p, *n),
    m1_ifield_consumer_edges => |v, p, n| m1::ifield_consumer(v, p, *n),
    m1_ifield_outer_mul_edges => |v, p, n| m1::ifield_outer_mul(v, p, *n),
    m1_ifield_shifts_edges => |v, p, n| m1::ifield_shifts(v, p, *n),
    m1_ifield_chain_edges => |v, p, n| m1::ifield_chain(v, p, *n),
    ifield_mul_consumer_edges => |v, p, n| s1a::ifield_mul_consumer(v, p, *n),
    width_at_edges => |v, p, n| s1a::width_at(v, p, *n),
);

edge_cases!(helpers;
    randomize_call_edges => s1a::randomize_call,
    upcase_assign_edges => s1a::upcase_assign,
    long_div_assign_edges => s1a::long_div_assign,
    upcase_indexed_assign_edges => s1a::upcase_indexed_assign,
    random_add_call_edges => s1a::random_add_call,
    random_sub_call_edges => s1a::random_sub_call,
    long_helpcall_leaf_edges => s1a::long_helpcall_leaf,
    assign_file_depth_edges => s1a::assign_file_depth,
    assign_variable_call_edges => s1a::assign_variable_call,
    close_call_unchecked_edges => s1a::close_call_unchecked,
    read_bare_call_edges => s1a::read_bare_call,
    close_call_edges => s1a::close_call,
    assign_local_call_edges => s1a::assign_local_call,
    assign_call_edges => s1a::assign_call,
    ptr_str_assign_edges => s1a::ptr_str_assign,
    ptr_str_source_edges => s1a::ptr_str_source,
    readln_frame_array_call_edges => s1a::readln_frame_array_call,
    read_str_call_edges => s1a::read_str_call,
    fillchar_call_edges => s1a::fillchar_call,
    move_call_edges => s1a::move_call,
    readln_farparam_call_edges => s1a::readln_farparam_call,
);

edge_cases!(scope;
    word_index_load_edges => |v, p, scope| s1a::word_index_load(at(v, p), scope.clone()),
    byte_index_load_edges => |v, p, scope| s1a::byte_index_load(at(v, p), scope.clone()),
    byte_counter_load_edges => |v, p, scope| s1a::byte_counter_load(v, p, scope.clone()),
    byte_counter_load_adjust_edges => |v, p, scope| s1a::byte_counter_load_adjust(v, p, scope.clone()),
);

edge_cases!(|field| field.parse::<bool>().unwrap();
    num_cond_edges => |v, p, over_ok| s1a::num_cond(v, p, *over_ok),
);
