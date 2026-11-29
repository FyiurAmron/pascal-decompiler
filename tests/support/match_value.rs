use std::fmt::Write;

use tpdecomp_rs::m1::ScaledInner;
use tpdecomp_rs::s1a::{
    ArithOp, ChainPart, ComputedValue, IdxVal, LongDst, LongNode, MoveBufTarget, OrGuard,
    RandomCallee, TruncRef, ValSource, WriteGroup,
};
use tpdecomp_rs::span::Val;

pub trait SweepValue {
    fn encode(&self, output: &mut String);
}

pub struct List<T>(pub Vec<T>);
pub struct Tuple<T>(pub Vec<T>);

impl<T: SweepValue> SweepValue for List<T> {
    fn encode(&self, output: &mut String) {
        sequence(&self.0, ('[', ']'), output);
    }
}

impl<T: SweepValue> SweepValue for Tuple<T> {
    fn encode(&self, output: &mut String) {
        sequence(&self.0, ('(', ')'), output);
    }
}

impl SweepValue for i64 {
    fn encode(&self, output: &mut String) {
        write!(output, "{self}").unwrap();
    }
}

impl SweepValue for bool {
    fn encode(&self, output: &mut String) {
        write!(output, "{self}").unwrap();
    }
}

impl SweepValue for &str {
    fn encode(&self, output: &mut String) {
        write!(output, "s{}:{self}", self.len()).unwrap();
    }
}

impl SweepValue for String {
    fn encode(&self, output: &mut String) {
        self.as_str().encode(output);
    }
}

impl SweepValue for Vec<u8> {
    fn encode(&self, output: &mut String) {
        output.push_str("b:");
        for byte in self {
            write!(output, "{byte:02x}").unwrap();
        }
    }
}

impl<T: SweepValue> SweepValue for Option<T> {
    fn encode(&self, output: &mut String) {
        match self {
            Some(value) => value.encode(output),
            None => output.push_str("null"),
        }
    }
}

pub fn sequence<T: SweepValue>(items: &[T], delimiters: (char, char), output: &mut String) {
    output.push(delimiters.0);
    for (index, item) in items.iter().enumerate() {
        if index != 0 {
            output.push(',');
        }
        item.encode(output);
    }
    output.push(delimiters.1);
}

impl SweepValue for Val {
    fn encode(&self, output: &mut String) {
        match self {
            Self::Int(value) => value.encode(output),
            Self::Str(value) => value.encode(output),
            Self::Bytes(value) => value.encode(output),
            Self::Bool(value) => value.encode(output),
            Self::None => output.push_str("null"),
            Self::Tuple(items) => sequence(items, ('(', ')'), output),
            Self::List(items) => sequence(items, ('[', ']'), output),
        }
    }
}

impl SweepValue for MoveBufTarget {
    fn encode(&self, output: &mut String) {
        match *self {
            Self::Addr(offset) => offset.encode(output),
            Self::Abs(segment, offset) => (segment, offset).encode(output),
        }
    }
}

impl SweepValue for ScaledInner {
    fn encode(&self, output: &mut String) {
        match *self {
            Self::Counter(counter) => counter.encode(output),
            Self::Ifield(counter, factor, displacement) => {
                ("ifield", counter, factor, displacement, 2).encode(output);
            }
        }
    }
}

impl SweepValue for RandomCallee {
    fn encode(&self, output: &mut String) {
        match self {
            Self::Helper(name) => ("helper", name.as_str()).encode(output),
            Self::Far(segment, offset) => ("far", *segment, *offset).encode(output),
            Self::Manual(target) => ("manual", *target).encode(output),
            Self::Near(target) => ("near", *target).encode(output),
        }
    }
}

impl SweepValue for TruncRef {
    fn encode(&self, output: &mut String) {
        match *self {
            Self::Mem(offset) => ("mem", offset),
            Self::FramePlus(displacement) => ("frame+", displacement),
        }.encode(output);
    }
}

impl SweepValue for ValSource {
    fn encode(&self, output: &mut String) {
        match *self {
            Self::Arm(kind, value) => (kind, value).encode(output),
            Self::Char(temp, space, ident, adjust) => {
                ("char", temp, space, ident, adjust).encode(output);
            }
        }
    }
}

impl SweepValue for IdxVal {
    fn encode(&self, output: &mut String) {
        match self {
            Self::CopyFn(src, index, count) => (src.val(), index.val(), count.val()).encode(output),
            Self::Var(space, ident) => (*space, *ident).encode(output),
        }
    }
}

impl SweepValue for ArithOp {
    fn encode(&self, output: &mut String) {
        match *self {
            Self::Inc => ("inc",).encode(output),
            Self::Dec => ("dec",).encode(output),
            Self::Shl => ("shl",).encode(output),
            Self::Shr => ("shr",).encode(output),
            Self::AddImm(value) => ("add", Some(value), None::<i64>).encode(output),
            Self::SubImm(value) => ("sub", Some(value), None::<i64>).encode(output),
            Self::AddMem(offset) => ("add", None::<i64>, Some(offset)).encode(output),
            Self::SubMem(offset) => ("sub", None::<i64>, Some(offset)).encode(output),
            Self::Mul(offset) => ("mul", offset).encode(output),
        }
    }
}

impl SweepValue for OrGuard {
    fn encode(&self, output: &mut String) {
        match self {
            Self::Num(test) => test.encode(output),
            Self::Arith(test) => test.encode(output),
            Self::Str(test) => test.encode(output),
        }
    }
}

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

impl SweepValue for ComputedValue {
    fn encode(&self, output: &mut String) {
        use tpdecomp_rs::s1a::ComputedOperand;

        let operand = |value: &ComputedOperand| (value.tag(), value.value());
        match self {
            Self::Shl(offset) => ("shl", *offset).encode(output),
            Self::Shl4(offset) => ("shl4", *offset).encode(output),
            Self::Inc2(offset) => ("inc2", *offset).encode(output),
            Self::Sub(l, r) => ("sub", operand(l), operand(r)).encode(output),
            Self::Add(l, r) => ("add", operand(l), operand(r)).encode(output),
            Self::Div1(l, r) => ("div1", operand(l), operand(r)).encode(output),
            Self::Mul(l, r, n) => ("mul", operand(l), operand(r), *n).encode(output),
            Self::Add4(l, r) => ("add4", operand(l), operand(r)).encode(output),
            Self::Div(l, r) => ("div", operand(l), operand(r)).encode(output),
            Self::DxSub(a, b, c) => ("dxsub", operand(a), operand(b), operand(c)).encode(output),
            Self::DxShl(a, b, c) => ("dxshl", operand(a), operand(b), operand(c)).encode(output),
        }
    }
}

impl SweepValue for WriteGroup {
    fn encode(&self, output: &mut String) {
        match self {
            Self::WordCall(target, args, width) => ("wordcall", *target, Tuple(args.clone()), *width).encode(output),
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
                ("recfield", *signed, ("ifield", *inner, *factor, *disp, *width), *multiplier, *display_width)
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
                let mut fields = String::new();
                node.encode(&mut fields);
                output.push_str(fields.strip_suffix(')').unwrap());
                output.push(',');
                width.encode(output);
                output.push(')');
            }
        }
    }
}

impl SweepValue for LongNode {
    fn encode(&self, output: &mut String) {
        match self {
            Self::Mem(off, op, constant, widen) => ("mem", *off, op.as_str(), *constant, widen.as_str()).encode(output),
            Self::Param(disp, op, constant) => ("param", *disp, op.as_str(), *constant).encode(output),
            Self::Const(value) => ("const", *value).encode(output),
            Self::ByteProd(off, factor, signed) => ("byteprod", *off, *factor, *signed).encode(output),
            Self::Random(kind, value, shl, computed, addend) => {
                ("random", kind.as_str(), *value, *shl, *computed, *addend).encode(output);
            }
            Self::Bin(op, left, right) => ("bin", op.as_str(), left.as_ref(), right.as_ref()).encode(output),
            Self::HelperCall(name) => ("helpercall", name.as_str()).encode(output),
            Self::FMem(off) => ("fmem", *off).encode(output),
            Self::Adj(op, constant, sub) => ("adj", op.as_str(), *constant, sub.as_ref()).encode(output),
            Self::FuncCall(target, args) => ("funccall", *target, List(args.clone())).encode(output),
        }
    }
}

impl<T: SweepValue> SweepValue for &T {
    fn encode(&self, output: &mut String) {
        (*self).encode(output);
    }
}

impl SweepValue for LongDst {
    fn encode(&self, output: &mut String) {
        match self {
            Self::Global(off) => off.encode(output),
            Self::Far(disp) => ("far", *disp).encode(output),
        }
    }
}

macro_rules! tuple_value {
    ($($name:ident $index:tt),+) => {
        impl<A: SweepValue, $($name: SweepValue),+> SweepValue for (A, $($name),+) {
            fn encode(&self, output: &mut String) {
                output.push('(');
                self.0.encode(output);
                $(
                    output.push(',');
                    self.$index.encode(output);
                )+
                output.push(')');
            }
        }
    };
}

impl<T: SweepValue> SweepValue for (T,) {
    fn encode(&self, output: &mut String) {
        output.push('(');
        self.0.encode(output);
        output.push(')');
    }
}

tuple_value!(B 1);
tuple_value!(B 1, C 2);
tuple_value!(B 1, C 2, D 3);
tuple_value!(B 1, C 2, D 3, E 4);
tuple_value!(B 1, C 2, D 3, E 4, F 5);
tuple_value!(B 1, C 2, D 3, E 4, F 5, G 6);
tuple_value!(B 1, C 2, D 3, E 4, F 5, G 6, H 7);
tuple_value!(B 1, C 2, D 3, E 4, F 5, G 6, H 7, I 8);
tuple_value!(B 1, C 2, D 3, E 4, F 5, G 6, H 7, I 8, J 9, K 10);
tuple_value!(B 1, C 2, D 3, E 4, F 5, G 6, H 7, I 8, J 9, K 10, L 11, M 12);
