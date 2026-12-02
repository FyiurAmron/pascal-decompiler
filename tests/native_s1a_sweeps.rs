#![cfg(not(feature = "python"))]

use std::sync::OnceLock;

use tpdecomp_rs::s1a;

#[path = "native_corpus/inputs.rs"]
mod inputs;
#[path = "support/match_value.rs"]
#[allow(dead_code)]
mod match_value;
#[path = "native_corpus/sweep.rs"]
mod sweep;
use sweep::{helper_names, sweeps, Fixture};

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| Fixture::from_reference(include_str!("fixtures/s1a-sweep-results.txt")))
}

macro_rules! single_instruction {
    ($($name:ident => $matcher:ident),+ $(,)?) => {
        sweeps!(10000, |_| vec![("-", ())];
            $($name => |insns, pos, _| s1a::$matcher(&insns[pos as usize])),+
        );
    };
}

single_instruction!(
    reg_zero_sweep => reg_zero,
    byte_const_assign_sweep => byte_const_assign,
    shortenable_jump_sweep => shortenable_jump,
    byte_load_sweep => byte_load,
    frame_byte_const_sweep => frame_byte_const,
    reg_load_sweep => reg_load,
    frame_word_const_sweep => frame_word_const,
    long_cmp_sweep => long_cmp,
    index_di_load_sweep => index_di_load,
    index_counter_load_sweep => index_counter_load,
    string_op_text_sweep => string_op_text,
    word_const_assign_sweep => word_const_assign,
);

macro_rules! windows {
    ($($name:ident => $matcher:ident),+ $(,)?) => {
        sweeps!(10000, |_| vec![("-", ())];
            $($name => |insns, pos, _| s1a::$matcher(insns, pos)),+
        );
    };
}

windows!(
    block_abs_ptr_sweep => block_abs_ptr,
    far_slot_ptr_load_sweep => far_slot_ptr_load,
    long_wordside_leaf_sweep => long_wordside_leaf,
    long_fold_side_sweep => long_fold_side,
    const_word_push_sweep => const_word_push,
    fill_value_word_sweep => fill_value_word,
    long_constside_leaf_sweep => long_constside_leaf,
    len_cond_sweep => len_cond,
    move_count_word_sweep => move_count_word,
    byte_add_word_sweep => byte_add_word,
    word_zero_assign_sweep => word_zero_assign,
    block_mem_ptr_sweep => block_mem_ptr,
    byte_copy_sweep => byte_copy,
    real_const_triple_sweep => real_const_triple,
    bytefed_cond_sweep => bytefed_cond,
    word_copy_sweep => word_copy,
    case_test_sweep => case_test,
    string_ptr_arm_sweep => string_ptr_arm,
    les_ptr_load_sweep => les_ptr_load,
    long_paramside_leaf_sweep => long_paramside_leaf,
    widened_minteger_sweep => widened_minteger,
    and_head_sweep => and_head,
    byte_self_arith_sweep => byte_self_arith,
    dword_copy_sweep => dword_copy,
    word_mod_assign_sweep => word_mod_assign,
    local_cmp_cond_sweep => local_cmp_cond,
    random_index_use_sweep => random_index_use,
    word_div_assign_sweep => word_div_assign,
    random_word_sink_sweep => random_word_sink,
    plaintable_byte_arm_sweep => plaintable_byte_arm,
    word_sub_mul_assign_sweep => word_sub_mul_assign,
    word_shr_div_assign_sweep => word_shr_div_assign,
    long_byteprod_leaf_sweep => long_byteprod_leaf,
    word_sub_byte_assign_sweep => word_sub_byte_assign,
    byte_expr_word_sweep => byte_expr_word,
    byte_arith_test_sweep => byte_arith_test,
    word_arith_assign_sweep => word_arith_assign,
    repeat_cond_end_sweep => repeat_cond_end,
    arith_test_sweep => arith_test,
    ptr_byte_store_sweep => ptr_byte_store,
    far_slot_store_sweep => far_slot_store,
    block_far_ptr_sweep => block_far_ptr,
    move_buf_ptr_sweep => move_buf_ptr,
    widened_byteprod_sweep => widened_byteprod,
    repeat_bool_end_sweep => repeat_bool_end,
    repeat_bool_far_end_sweep => repeat_bool_far_end,
    word_table_idx_cmp_sweep => word_table_idx_cmp,
);

sweeps!(10000, |insns| vec![("-", insns.len() as i64)];
    ifield_mul_consumer_sweep => |insns, pos, count| s1a::ifield_mul_consumer(insns, pos, *count),
    width_at_sweep => |insns, pos, count| s1a::width_at(insns, pos, *count),
);

sweeps!(30000, |_| vec![("unit", Some("unit")), ("main", Some("main")), ("none", None)];
    word_index_load_sweep => |insns, pos, scope| s1a::word_index_load(&insns[pos as usize], scope.map(str::to_owned)),
    byte_index_load_sweep => |insns, pos, scope| s1a::byte_index_load(&insns[pos as usize], scope.map(str::to_owned)),
    byte_counter_load_sweep => |insns, pos, scope| s1a::byte_counter_load(insns, pos, scope.map(str::to_owned)),
);

sweeps!(10000, |_| vec![("none", None), ("main", Some("main"))];
    byte_counter_load_adjust_sweep => |insns, pos, scope| s1a::byte_counter_load_adjust(insns, pos, scope.map(str::to_owned)),
);

sweeps!(10000, |_| vec![("none", None), ("u1", Some("u1")), ("main", Some("main"))];
    scaled_index_sweep => |insns, pos, scope| s1a::scaled_index(insns, pos, scope.map(str::to_owned)),
);

sweeps!(20000, |_| vec![("false", false), ("true", true)];
    num_cond_sweep => |insns, pos, over_ok| s1a::num_cond(insns, pos, *over_ok),
);

macro_rules! with_helpers {
    ($($name:ident => $matcher:ident [$($helper:literal),+]),+ $(,)?) => {
        $(
            sweeps!(10000, |insns| vec![("-", helper_names(insns, &[$($helper),+]))];
                $name => s1a::$matcher,
            );
        )+
    };
}

with_helpers!(
    randomize_call_sweep => randomize_call ["randomize"],
    upcase_assign_sweep => upcase_assign ["upcase"],
    long_div_assign_sweep => long_div_assign ["long_div"],
    upcase_indexed_assign_sweep => upcase_indexed_assign ["upcase"],
    random_add_call_sweep => random_add_call ["random_limit"],
    random_sub_call_sweep => random_sub_call ["random_limit"],
    long_helpcall_leaf_sweep => long_helpcall_leaf ["ioresult"],
    assign_file_depth_sweep => assign_file_depth ["file_assign"],
    assign_variable_call_sweep => assign_variable_call ["file_assign"],
    close_call_unchecked_sweep => close_call_unchecked ["file_close"],
    read_bare_call_sweep => read_bare_call ["text_readln", "io_check"],
    close_call_sweep => close_call ["file_close", "io_check"],
    assign_local_call_sweep => assign_local_call ["file_assign"],
    assign_call_sweep => assign_call ["file_assign"],
    ptr_str_assign_sweep => ptr_str_assign ["str_insert"],
    ptr_str_source_sweep => ptr_str_source ["str_insert"],
    readln_frame_array_call_sweep => readln_frame_array_call ["text_read_str", "text_readln", "io_check"],
    read_str_call_sweep => read_str_call ["text_read_str", "text_write_close", "io_check"],
    fillchar_call_sweep => fillchar_call ["fill_char"],
    move_call_sweep => move_call ["move"],
    readln_farparam_call_sweep => readln_farparam_call ["text_read_str", "text_readln", "io_check"],
    readln_call_sweep => readln_call ["text_read_str", "text_readln", "io_check"],
    far_slot_write_group_sweep => far_slot_write_group ["text_write_long"],
    reset_rewrite_unchecked_sweep => reset_rewrite_unchecked ["file_open_reset", "file_open_rewrite"],
    reset_rewrite_call_sweep => reset_rewrite_call ["file_open_reset", "file_open_rewrite", "io_check"],
    str_const_assign_sweep => str_const_assign ["str_insert"],
    reset_rewrite_sized_call_sweep => reset_rewrite_sized_call ["file_open_reset_untyped", "file_open_rewrite_untyped"],
    random_byte_self_op_sweep => random_byte_self_op ["random_limit"],
    indexed_str_assign_sweep => indexed_str_assign ["str_insert"],
    random_int_self_op_sweep => random_int_self_op ["random_limit"],
    read_char_call_sweep => read_char_call ["text_read_char", "text_readln", "text_write_close", "io_check"],
    writeln_call_sweep => writeln_call ["text_write_str", "text_writeln", "io_check"],
);

sweeps!(10000, |insns| vec![("-", helper_names(insns, &["str_of_char", "str_append"]))];
    str_expr_threaded_append_sweep => |v, p, h| s1a::str_expr_threaded_append(v, p, h)
        .map(|((kind, ident, adjust), temp, len)| (("char", kind, ident, adjust), temp, len)),
);
