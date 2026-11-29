use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};

use tpdecomp_rs::s6::MInsn;

use super::match_value::SweepValue;

fn optional_number(field: &str) -> Option<i64> {
    (field != "-").then(|| field.parse().unwrap())
}

fn instruction(row: &str) -> MInsn {
    let fields: Vec<_> = row.split('\t').collect();
    let [addr, raw, mnemonic, op_str, reloc, branch_target, far_call, id] = fields[..] else {
        panic!("expected eight instruction fields: {row:?}");
    };
    assert_eq!(raw.len() % 2, 0, "malformed instruction bytes: {raw}");
    let raw = (0..raw.len()).step_by(2)
        .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
        .collect();
    let far_call = (far_call != "-").then(|| {
        let (segment, offset) = far_call.split_once(':').unwrap();
        (segment.parse().unwrap(), offset.parse().unwrap())
    });
    MInsn {
        addr: addr.parse().unwrap(),
        raw,
        mnemonic: mnemonic.to_owned(),
        op_str: op_str.to_owned(),
        reloc: reloc.parse().unwrap(),
        branch_target: optional_number(branch_target),
        far_call,
        id: id.parse().unwrap(),
    }
}

pub fn replay<C, R: SweepValue>(
    fixture: &str,
    test: &str,
    parse: impl Fn(&str) -> C,
    matcher: impl Fn(&[MInsn], i64, &C) -> R,
) {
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
            if expected == "panic" {
                let outcome = catch_unwind(AssertUnwindSafe(|| matcher(&insns, pos, &settings)));
                assert!(outcome.is_err(), "{test}: expected panic at window {window}, {pos}, {config:?}");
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
            $($name => |insns, _, _| $matcher(&insns[0])),+
        );
    };
}

pub(crate) use {edge_cases, instructions, windows};
