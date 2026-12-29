use std::collections::{HashMap, HashSet};
use std::hash::Hash;

use indexmap::IndexMap;
use tpdecomp_rs::span::Val;

pub fn parse(text: &str) -> Val {
    let mut parser = Parser(text.as_bytes());
    let value = parser.value();
    assert!(parser.0.is_empty(), "trailing fixture value: {text}");
    value
}

struct Parser<'a>(&'a [u8]);

impl Parser<'_> {
    fn take(&mut self, count: usize) -> &[u8] {
        let (head, tail) = self.0.split_at(count);
        self.0 = tail;
        head
    }

    fn integer(&mut self) -> i64 {
        let mut end = usize::from(self.0[0] == b'-');
        while self.0.get(end).is_some_and(u8::is_ascii_digit) {
            end += 1;
        }
        std::str::from_utf8(self.take(end)).unwrap().parse().unwrap()
    }

    fn items(&mut self, close: u8) -> Vec<Val> {
        self.take(1);
        let mut values = Vec::new();
        if self.0[0] != close {
            loop {
                values.push(self.value());
                if self.0[0] == close {
                    break;
                }
                assert_eq!(self.take(1), b",");
            }
        }
        self.take(1);
        values
    }

    fn value(&mut self) -> Val {
        match self.0[0] {
            b'(' => Val::Tuple(self.items(b')')),
            b'[' => Val::List(self.items(b']')),
            b'n' => {
                assert_eq!(self.take(4), b"null");
                Val::None
            }
            b't' => {
                assert_eq!(self.take(4), b"true");
                Val::Bool(true)
            }
            b'f' => {
                assert_eq!(self.take(5), b"false");
                Val::Bool(false)
            }
            b's' => {
                self.take(1);
                let count = usize::try_from(self.integer()).unwrap();
                assert_eq!(self.take(1), b":");
                Val::Str(std::str::from_utf8(self.take(count)).unwrap().to_owned())
            }
            b'b' => {
                assert_eq!(self.take(2), b"b:");
                let end = self.0.iter().position(|byte| !byte.is_ascii_hexdigit()).unwrap_or(self.0.len());
                let raw = self.take(end);
                assert_eq!(raw.len() % 2, 0);
                Val::Bytes(raw.chunks_exact(2).map(|pair| {
                    u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()
                }).collect())
            }
            _ => Val::Int(self.integer()),
        }
    }
}

pub trait FixtureValue: Sized {
    fn from_value(value: Val) -> Self;
}

pub fn from<T: FixtureValue>(value: Val) -> T {
    T::from_value(value)
}

impl FixtureValue for Val {
    fn from_value(value: Val) -> Self {
        value
    }
}

macro_rules! scalar {
    ($kind:ty, $variant:ident) => {
        impl FixtureValue for $kind {
            fn from_value(value: Val) -> Self {
                match value {
                    Val::$variant(value) => value,
                    _ => panic!("fixture expected {}", stringify!($kind)),
                }
            }
        }
    };
}
scalar!(i64, Int);
scalar!(bool, Bool);
scalar!(String, Str);
scalar!(Vec<u8>, Bytes);

pub fn items(value: Val) -> Vec<Val> {
    match value {
        Val::Tuple(items) | Val::List(items) => items,
        _ => panic!("fixture expected a sequence"),
    }
}

impl<T: FixtureValue> FixtureValue for Option<T> {
    fn from_value(value: Val) -> Self {
        match value {
            Val::None => None,
            _ => Some(from(value)),
        }
    }
}

impl<T: FixtureValue> FixtureValue for Vec<T> {
    fn from_value(value: Val) -> Self {
        items(value).into_iter().map(from).collect()
    }
}

impl<T: FixtureValue + Hash + Eq> FixtureValue for HashSet<T> {
    fn from_value(value: Val) -> Self {
        items(value).into_iter().map(from).collect()
    }
}

impl<K: FixtureValue + Hash + Eq, V: FixtureValue> FixtureValue for IndexMap<K, V> {
    fn from_value(value: Val) -> Self {
        items(value).into_iter().map(from).collect()
    }
}

impl<K: FixtureValue + Hash + Eq, V: FixtureValue> FixtureValue for HashMap<K, V> {
    fn from_value(value: Val) -> Self {
        items(value).into_iter().map(from).collect()
    }
}

macro_rules! tuple {
    ($($ty:ident),+) => {
        impl<$($ty: FixtureValue),+> FixtureValue for ($($ty,)+) {
            fn from_value(value: Val) -> Self {
                let mut values = items(value).into_iter();
                let result = ($( $ty::from_value(values.next().unwrap()), )+);
                assert!(values.next().is_none(), "too many fixture tuple fields");
                result
            }
        }
    };
}
tuple!(A);
tuple!(A, B);
tuple!(A, B, C);
tuple!(A, B, C, D);
tuple!(A, B, C, D, E);
tuple!(A, B, C, D, E, F);
tuple!(A, B, C, D, E, F, G);
tuple!(A, B, C, D, E, F, G, H);
tuple!(A, B, C, D, E, F, G, H, I, J);
tuple!(A, B, C, D, E, F, G, H, I, J, K, L, M);

impl<T: FixtureValue> FixtureValue for tpdecomp_rs::shared::Shared<T> {
    fn from_value(value: Val) -> Self {
        Self::new(T::from_value(value))
    }
}
