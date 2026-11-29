use std::fmt::Write;

use tpdecomp_rs::m1::ScaledInner;
use tpdecomp_rs::s1a::{ArithOp, IdxVal, MoveBufTarget, RandomCallee, TruncRef, ValSource};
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
