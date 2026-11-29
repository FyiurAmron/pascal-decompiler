use tpdecomp_rs::model::{HelperMirror, ParamSlotMirror, RecordLayoutMirror, SigMirror};
use tpdecomp_rs::s1b::{SpanCtx, VsinkVote};
use tpdecomp_rs::span::Val;

use super::fixture_value::{self as fv, FixtureValue};

impl FixtureValue for HelperMirror {
    fn from_value(value: Val) -> Self {
        let (name, pops, framed, note) = fv::from(value);
        Self { name, pops, framed, note }
    }
}

impl FixtureValue for ParamSlotMirror {
    fn from_value(value: Val) -> Self {
        let (offset, size, is_var, typename, capacity, is_link, is_result) = fv::from(value);
        Self { offset, size, is_var, typename, capacity, is_link, is_result }
    }
}

impl FixtureValue for RecordLayoutMirror {
    fn from_value(value: Val) -> Self {
        let (count, stride, lo, fields) = fv::from(value);
        Self { count, stride, lo, fields }
    }
}

impl FixtureValue for SigMirror {
    fn from_value(value: Val) -> Self {
        let (unit, name, entry, nargs, params, result_tag, arg_bytes, returns_bool, build, source) = fv::from(value);
        Self { unit, name, entry, nargs, params, result_tag, arg_bytes, returns_bool, build, source }
    }
}

impl FixtureValue for VsinkVote {
    fn from_value(value: Val) -> Self {
        let mut fields = fv::items(value).into_iter();
        let tag: String = fv::from(fields.next().unwrap());
        let rest = Val::Tuple(fields.collect());
        match tag.as_str() {
            "var" => {
                let (off, kind) = fv::from(rest);
                Self::Var(off, kind)
            }
            "slot" => {
                let (seg, target, slot, kind, actual) = fv::from(rest);
                Self::Slot(seg, target, slot, kind, actual)
            }
            _ => panic!("unknown fixture vote: {tag}"),
        }
    }
}

impl FixtureValue for SpanCtx {
    fn from_value(value: Val) -> Self {
        let mut ctx = SpanCtx::default();
        for (name, value) in fv::from::<Vec<(String, Val)>>(value) {
            macro_rules! fields {
                ($($field:ident),+ $(,)?) => {
                    match name.as_str() {
                        $(stringify!($field) => ctx.$field = fv::from(value),)+
                        _ => panic!("unknown span context field: {name}"),
                    }
                };
            }
            fields!(
                helpers, variables, prefix, record_text, run_order, run_ranges, spans,
                entries, own_entries, code_units, system_seg, paragraph, body_start,
                body_end, sigs, arrays, params, slots, frame_locals, frame_caps,
                table_layouts, local_tables, local_names, record_layouts, pointer_layouts,
                string_caps, param_temps, far_arity, far_funcs, data_syms, cross_bytes,
                cross_slots, cross_names, cross_results, results, g_plus, allow_for,
                allow_temps, funct, frame_ws, chain_temps, sub_sp, vrelax, vsink,
                i_minus, io_bare, rtl_safe, standard_files, declined_calls, expr_names_memo,
                span_set_memo, ret_of_memo,
            );
        }
        ctx
    }
}
