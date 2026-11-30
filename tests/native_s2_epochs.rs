#![cfg(not(feature = "python"))]

use std::collections::{HashMap, HashSet};
use std::fmt::Debug;
use std::str::FromStr;
use std::sync::OnceLock;

use tpdecomp_rs::s2;
use tpdecomp_rs::s6::MInsn;

#[path = "support/instruction_rows.rs"]
mod instruction_rows;
use instruction_rows::instruction;

fn parse_set(line: &str) -> HashSet<i64> {
    line.split_whitespace().map(|value| value.parse().unwrap()).collect()
}

fn parse_pairs<T: FromStr>(line: &str) -> HashMap<i64, T>
where
    T::Err: Debug,
{
    line.split_whitespace().map(|entry| {
        let (key, value) = entry.split_once(':').unwrap();
        (key.parse().unwrap(), value.parse().unwrap())
    }).collect()
}

struct Epoch {
    instructions: Vec<MInsn>,
    helpers: HashMap<i64, String>,
    scope_is_main: bool,
    paragraph: Option<i64>,
    starts: Vec<i64>,
    returns: HashMap<i64, i64>,
    cross: Option<HashMap<i64, i64>>,
    expected: HashMap<&'static str, &'static str>,
}

fn epochs() -> &'static [Epoch] {
    static TEXT: OnceLock<String> = OnceLock::new();
    static EPOCHS: OnceLock<Vec<Epoch>> = OnceLock::new();
    EPOCHS.get_or_init(|| {
        let text = TEXT.get_or_init(|| {
            let raw = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(
                include_bytes!("fixtures/s2-span-epochs.txt.zlib"), 12 * 1024 * 1024,
            ).unwrap();
            String::from_utf8(raw).unwrap()
        });
        text.split("\n@").skip(1).map(|record| {
            let mut lines = record.lines();
            let count = lines.next().unwrap().parse().unwrap();
            let helpers = parse_pairs(lines.next().unwrap());
            let (scope, paragraph) = lines.next().unwrap().split_once('|').unwrap();
            let scope_is_main = scope.parse().unwrap();
            let paragraph = (paragraph != "-").then(|| paragraph.parse().unwrap());
            let starts = lines.next().unwrap().split_whitespace().map(|value| value.parse().unwrap()).collect();
            let returns = parse_pairs(lines.next().unwrap());
            let cross = lines.next().unwrap();
            let cross = (cross != "-").then(|| parse_pairs(cross));
            let instructions: Vec<_> = lines.by_ref().take(count).map(instruction).collect();
            assert_eq!(instructions.len(), count);
            let expected: HashMap<_, _> = lines.map(|line| line.split_once('\t').unwrap()).collect();
            assert_eq!(expected.len(), 9);
            Epoch { instructions, helpers, scope_is_main, paragraph, starts, returns, cross, expected }
        }).collect()
    })
}

#[test]
fn capture_epochs() {
    let sweeps = HashSet::from([
        "sweep_val_word_depths", "sweep_frame_chars", "sweep_frame_caps",
        "sweep_frame_files", "sweep_frame_untyped", "sweep_frame_bufs",
        "sweep_frame_arrays", "sweep_callarg_strings", "sweep_string_op_depths",
    ]);
    assert!(epochs().len() > 100);
    for (index, epoch) in epochs().iter().enumerate() {
        assert_eq!(epoch.expected.keys().copied().collect::<HashSet<_>>(), sweeps, "epoch {index}");
    }
}

fn parse_buffers(line: &str) -> s2::FrameBufferSweep {
    let (buffers, rest) = line.split_once('|').unwrap();
    let (pointers, results) = rest.split_once('|').unwrap();
    (parse_pairs(buffers), parse_set(pointers), parse_set(results))
}

fn parse_arrays(line: &str) -> HashMap<(i64, i64), i64> {
    line.split_whitespace().map(|entry| {
        let (offset, rest) = entry.split_once(':').unwrap();
        let (stride, bound) = rest.split_once(':').unwrap();
        ((offset.parse().unwrap(), stride.parse().unwrap()), bound.parse().unwrap())
    }).collect()
}

#[test]
fn sweep_bundle_ledger() {
    let mut checked = 0;
    for (index, epoch) in epochs().iter().enumerate() {
        let starts = epoch.starts.iter().copied().collect();
        let expected = &epoch.expected;
        let want = s2::FrameSweeps {
            words: parse_set(expected["sweep_val_word_depths"]),
            chars: parse_set(expected["sweep_frame_chars"]),
            caps: parse_pairs(expected["sweep_frame_caps"]),
            files: parse_set(expected["sweep_frame_files"]),
            untyped: parse_set(expected["sweep_frame_untyped"]),
            buffers: parse_buffers(expected["sweep_frame_bufs"]),
            arrays: parse_arrays(expected["sweep_frame_arrays"]),
            arguments: parse_set(expected["sweep_callarg_strings"]),
            string_ops: parse_set(expected["sweep_string_op_depths"]),
        };
        let got = s2::sweep_bundle(&epoch.instructions, &epoch.helpers, &starts,
            &epoch.returns, epoch.paragraph, epoch.scope_is_main, epoch.cross.as_ref(), false);
        assert_eq!(got, want, "bundle epoch {index}");
        checked += 1;
    }
    assert!(checked > 100);
}

fn check<T: Debug + PartialEq>(
    name: &str, expected: impl Fn(&str) -> T, sweep: impl Fn(&Epoch) -> T,
) {
    let mut checked = 0;
    for (index, epoch) in epochs().iter().enumerate() {
        assert_eq!(sweep(epoch), expected(epoch.expected[name]), "{name} epoch {index}");
        checked += 1;
    }
    assert!(checked > 100, "{name}: {checked} epochs");
}

macro_rules! sets {
    ($($name:ident),+ $(,)?) => {
        $(
            #[test]
            fn $name() {
                check(stringify!($name), parse_set, |epoch| {
                    s2::$name(&epoch.instructions, &epoch.helpers)
                });
            }
        )+
    };
}

sets!(
    sweep_val_word_depths, sweep_frame_chars, sweep_frame_files, sweep_frame_untyped, sweep_string_op_depths,
);

#[test]
fn sweep_frame_caps() {
    check("sweep_frame_caps", parse_pairs, |epoch| {
        s2::sweep_frame_caps(&epoch.instructions, &epoch.helpers)
    });
}

#[test]
fn sweep_frame_bufs() {
    check("sweep_frame_bufs", parse_buffers, |epoch| {
        s2::sweep_frame_bufs(&epoch.instructions, &epoch.helpers)
    });
}

#[test]
fn sweep_frame_arrays() {
    check("sweep_frame_arrays", parse_arrays, |epoch| {
        s2::sweep_frame_arrays(&epoch.instructions, epoch.scope_is_main)
    });
}

#[test]
fn sweep_callarg_strings() {
    let mut checked = 0;
    for (index, epoch) in epochs().iter().enumerate() {
        let starts = epoch.starts.iter().copied().collect();
        let want = parse_set(epoch.expected["sweep_callarg_strings"]);
        let run = |starts| s2::sweep_callarg_strings(
            &epoch.instructions, starts, &epoch.returns, epoch.paragraph, epoch.cross.as_ref(),
        );
        assert_eq!(run(&starts), want, "callarg epoch {index}");
        if index < 3 {
            let reverse = epoch.starts.iter().rev().copied().collect();
            assert_eq!(run(&reverse), want, "callarg unordered epoch {index}");
        }
        checked += 1;
    }
    assert!(checked > 100);
}
