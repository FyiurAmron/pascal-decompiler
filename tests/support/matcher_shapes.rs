use std::collections::{HashMap, HashSet};

use tpdecomp_rs::m1::{self, AsgArm, MixedItem, NumValue, OperandArm, ScaledInner, TailDst};
use tpdecomp_rs::span::{ProbeCtx, Val};

use super::match_value::{sequence, SweepValue};

pub fn context(
    helper_names: HashMap<i64, String>,
    span_starts: HashSet<i64>,
    ret_bytes: HashMap<i64, i64>,
    cross_bytes: Option<HashMap<i64, i64>>,
) -> ProbeCtx {
    ProbeCtx {
        helper_names, span_starts, ret_bytes, cross_bytes,
        helpers_id: 0, starts_id: 0, ret_id: 0, cross_id: None,
    }
}

pub fn ifield(inner: ScaledInner, factor: i64, displacement: i64, width: i64) -> impl SweepValue {
    ("ifield", inner, factor, displacement, width)
}

pub fn operand_pair(arm: OperandArm) -> (&'static str, Val) {
    match arm {
        OperandArm::Chain(kind, value) => (kind, Val::Int(value)),
        OperandArm::Table(part, _) => ("table", m1::table_part_val("table", part)),
        OperandArm::Ptable(part, _) => ("ptable", m1::ptable7_val(part)),
    }
}

pub fn operand_with_len(arm: OperandArm) -> (&'static str, Val, i64) {
    match arm {
        OperandArm::Chain(kind, value) => (kind, Val::Int(value), 3),
        OperandArm::Table(part, len) => ("table", m1::table_part_val("table", part), len),
        OperandArm::Ptable(part, len) => ("ptable", m1::ptable7_val(part), len),
    }
}

pub fn delete_operand(arg: m1::PushArg) -> (Val, Val) {
    let Val::Tuple(fields) = arg.val() else {
        panic!("expected tagged push argument");
    };
    let mut fields = fields.into_iter();
    (fields.next().unwrap(), fields.next().unwrap())
}

fn frame_array(folded: i64, stride: i64, space: &str, ident: i64) -> Val {
    Val::Tuple(vec![
        Val::Int(folded),
        Val::Int(stride),
        Val::Tuple(vec![Val::Str(space.to_owned()), Val::Int(ident)]),
    ])
}

pub fn assignment_arm(arm: AsgArm) -> (&'static str, Val) {
    match arm {
        AsgArm::Lit(value) => ("lit", Val::Int(value)),
        AsgArm::Mov(value) => ("mov", Val::Int(value)),
        AsgArm::Lea(value) => ("lea", Val::Int(value)),
        AsgArm::Ptr(value) => ("ptr", Val::Int(value)),
        AsgArm::Farray(folded, stride, (space, ident)) => {
            ("farray", frame_array(folded, stride, space, ident))
        }
        AsgArm::Table(part) => ("table", m1::table_part_val("table", part)),
        AsgArm::Ptable(part) => ("ptable", m1::ptable7_val(part)),
    }
}

pub fn tail_destination(dest: TailDst) -> (&'static str, Val) {
    match dest {
        TailDst::Chain(kind, value) => (kind, Val::Int(value)),
        TailDst::Farray(folded, stride, (space, ident)) => {
            ("farray", frame_array(folded, stride, space, ident))
        }
        TailDst::Table(part) => ("table", m1::table_part_val("table", part)),
        TailDst::Ptable(part) => ("ptable", m1::ptable7_val(part)),
    }
}

impl SweepValue for MixedItem {
    fn encode(&self, output: &mut String) {
        match self {
            Self::Chain(temp, parts) => {
                output.push('(');
                "chain".encode(output);
                output.push(',');
                temp.encode(output);
                output.push(',');
                sequence(parts, ('[', ']'), output);
                output.push(')');
            }
            Self::Plain(kind, pushes, start) => ("plain", *kind, *pushes, *start).encode(output),
        }
    }
}

impl SweepValue for NumValue {
    fn encode(&self, output: &mut String) {
        match *self {
            Self::Long(hi, lo) => ("long", hi, lo).encode(output),
            Self::OuterByte(disp, local) => ("outer_byte", disp, local).encode(output),
            Self::AdjustedByte(disp, delta) => ("adjusted_byte", disp, delta).encode(output),
            Self::Mem(signed, space, ident, size) => ("mem", signed, space, ident, size).encode(output),
            Self::Indexed(signed, base, slot) => ("indexed", signed, base, slot).encode(output),
            Self::Recfield(signed, inner, factor, disp, width) => {
                ("recfield", signed, ifield(inner, factor, disp, width)).encode(output);
            }
        }
    }
}
