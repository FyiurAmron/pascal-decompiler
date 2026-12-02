use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::OnceLock;

use tpdecomp_rs::s6::MInsn;

use super::instruction_rows::instruction;
use super::match_value::SweepValue;

pub fn replay<C, R: SweepValue>(
    fixture: &str,
    test: &str,
    parse: impl Fn(&str) -> C,
    matcher: impl Fn(&[MInsn], i64, &C) -> R,
) {
    static LIVE_FIXTURE: OnceLock<Option<String>> = OnceLock::new();
    let fixture = LIVE_FIXTURE
        .get_or_init(|| {
            std::env::var_os("TPDECOMP_LIVE_MATCHER_EDGES").map(|path| {
                std::fs::read_to_string(&path)
                    .unwrap_or_else(|err| panic!("cannot read live matcher fixture {path:?}: {err}"))
            })
        })
        .as_deref()
        .unwrap_or(fixture);
    let (header, windows) = fixture.split("\n@").skip(1).find_map(|group| {
        let (header, windows) = group.split_once('\n').unwrap();
        let (name, count) = header.split_once(' ').unwrap();
        (name == test).then_some((count, windows))
    }).unwrap_or_else(|| panic!("missing synthetic fixture: {test}"));
    let expected_calls: usize = header.parse().unwrap();
    assert!(expected_calls > 0, "{test}: empty fixture");
    let mut checked = 0;
    for (window, cases) in windows.strip_prefix('%').unwrap().split("\n%").enumerate() {
        let (length, cases) = cases.split_once('\n').unwrap();
        let length: usize = length.parse().unwrap();
        let mut rows = cases.lines();
        let insns: Vec<_> = rows.by_ref().take(length).map(instruction).collect();
        assert_eq!(insns.len(), length, "{test}: incomplete window {window}");
        for row in rows {
            let (pos, rest) = row.split_once('\t').unwrap();
            let (config, expected) = rest.split_once('\t').unwrap();
            let pos = pos.parse().unwrap();
            let settings = parse(config);
            if expected == "panic" || expected.starts_with("panic: ") {
                let message = expected.strip_prefix("panic: ").unwrap_or("");
                let context = format!("{test}: window {window}, {pos}, {config:?}");
                expect_panic(message, &context, || matcher(&insns, pos, &settings));
            } else {
                let mut actual = String::new();
                matcher(&insns, pos, &settings).encode(&mut actual);
                assert_eq!(actual, expected, "{test}: window {window}, {pos}, {config:?}");
            }
            checked += 1;
        }
    }
    assert_eq!(checked, expected_calls, "{test}: wrong number of calls");
}

#[track_caller]
fn expect_panic<R>(message: &str, context: &str, run: impl FnOnce() -> R) {
    let Err(payload) = catch_unwind(AssertUnwindSafe(run)) else {
        panic!("{context}: expected panic containing {message:?}");
    };
    if !message.is_empty() {
        let actual = payload.downcast_ref::<String>().map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied());
        assert!(actual.is_some_and(|text| text.contains(message)),
                "{context}: expected panic containing {message:?}, got {actual:?}");
    }
}

pub fn no_args(field: &str) {
    assert_eq!(field, "-");
}

pub fn scope(field: &str) -> Option<String> {
    (field != "-").then(|| field.to_owned())
}

pub fn helpers(field: &str) -> HashMap<i64, String> {
    field.split_whitespace().map(|entry| {
        let (offset, name) = entry.split_once(':').unwrap();
        (offset.parse().unwrap(), name.to_owned())
    }).collect()
}

macro_rules! edge_cases {
    ($parse:expr; $($name:ident => $matcher:expr),+ $(,)?) => {
        $(
            #[test]
            fn $name() {
                crate::matcher_edges::replay(crate::FIXTURE, stringify!($name), $parse, $matcher);
            }
        )+
    };
}

macro_rules! windows {
    ($($name:ident => $matcher:path),+ $(,)?) => {
        $crate::matcher_edges::edge_cases!($crate::matcher_edges::no_args;
            $($name => |insns, pos, _| $matcher(insns, pos)),+
        );
    };
}

macro_rules! instructions {
    ($($name:ident => $matcher:path),+ $(,)?) => {
        $crate::matcher_edges::edge_cases!($crate::matcher_edges::no_args;
            $($name => |insns, pos, _| $matcher(tpdecomp_rs::span::at(insns, pos))),+
        );
    };
}

pub(crate) use {edge_cases, instructions, windows};
