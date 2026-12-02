use std::collections::HashMap;
use std::sync::OnceLock;

use tpdecomp_rs::mz::parse_mz_bytes;
use tpdecomp_rs::s6::{disassemble_rs, MInsn};

use super::inputs::{instruction_digest, BOMBKI, DIGIWARR, OTCHLAN};
use super::match_value::SweepValue;

pub fn helper_names(insns: &[MInsn], names: &[&str]) -> HashMap<i64, String> {
    insns.iter().filter_map(|insn| insn.far_call)
        .map(|(_, offset)| (offset, names[offset as usize % names.len()].to_owned()))
        .collect()
}

macro_rules! sweeps {
    ($minimum:literal, $configuration:expr; $($name:ident => $matcher:expr),+ $(,)?) => {
        $(
            #[test]
            fn $name() {
                crate::fixture().check(stringify!($name), $minimum, $configuration, $matcher);
            }
        )+
    };
}

pub(crate) use sweeps;

type GroupKey = (&'static str, &'static str, &'static str);

struct Group {
    count: usize,
    default: &'static str,
    rows: &'static str,
}

pub struct Fixture {
    streams: [(&'static str, &'static [MInsn]); 3],
    groups: HashMap<GroupKey, Group>,
    inputs: HashMap<&'static str, &'static str>,
    live: bool,
}

impl Fixture {
    pub fn from_reference(text: &'static str) -> Self {
        static LIVE: OnceLock<String> = OnceLock::new();
        match std::env::var_os("TPDECOMP_SWEEP_ORACLE") {
            Some(path) => Self::load(LIVE.get_or_init(|| {
                std::fs::read_to_string(&path)
                    .unwrap_or_else(|err| panic!("cannot read sweep oracle {path:?}: {err}"))
            }), true),
            None => Self::load(text, false),
        }
    }

    fn load(text: &'static str, live: bool) -> Self {
        static STREAMS: OnceLock<[(&str, Vec<MInsn>, String); 3]> = OnceLock::new();
        let streams = STREAMS.get_or_init(|| {
            [("BOMBKI", BOMBKI), ("OTCHLAN", OTCHLAN), ("DIGIWARR", DIGIWARR)].map(|(name, raw)| {
                let image = parse_mz_bytes(raw).unwrap();
                let insns = disassemble_rs(&image.image, 0, &Default::default());
                let digest = instruction_digest(&insns);
                (name, insns, digest)
            })
        });

        for (name, insns, digest) in streams {
            let prefix = format!("# {name} ");
            let expected = text.lines().find_map(|line| line.strip_prefix(&prefix)).unwrap();
            let (count, expected_digest) = expected.split_once(' ').unwrap();
            assert_eq!(insns.len(), count.parse::<usize>().unwrap(), "{name}");
            assert_eq!(digest, expected_digest, "{name}: decoded instruction stream");
        }

        let mut groups = HashMap::new();
        let mut inputs = HashMap::new();
        for line in text.lines().filter_map(|line| line.strip_prefix("# input ")) {
            let (key, value) = line.split_once('\t').unwrap();
            if let Some(previous) = inputs.insert(key, value) {
                assert_eq!(previous, value, "conflicting sweep inputs for {key}");
            }
        }
        for group in text.split("\n@").skip(1) {
            let (header, rows) = group.split_once('\n').unwrap_or((group, ""));
            let mut fields = header.split_whitespace();
            let key = (fields.next().unwrap(), fields.next().unwrap(), fields.next().unwrap());
            let count = fields.next().unwrap().parse().unwrap();
            let default = fields.next().unwrap();
            assert!(fields.next().is_none(), "{header}");
            assert!(groups.insert(key, Group { count, default, rows }).is_none(), "{header}");
        }
        Self {
            streams: streams.each_ref().map(|(name, insns, _)| (*name, insns.as_slice())),
            groups,
            inputs,
            live,
        }
    }

    #[allow(dead_code)]
    pub fn live_input<T: serde::de::DeserializeOwned>(&self, key: &str) -> Option<T> {
        self.live.then(|| {
            let value = self.inputs.get(key).unwrap_or_else(|| panic!("missing sweep input {key}"));
            serde_json::from_str(value).unwrap_or_else(|err| panic!("invalid sweep input {key}: {err}"))
        })
    }

    #[allow(dead_code)]
    pub fn image_name(&self, insns: &[MInsn]) -> &'static str {
        self.streams.iter().find_map(|&(name, stream)| {
            std::ptr::eq(insns, stream).then_some(name)
        }).expect("full corpus stream")
    }

    pub fn check<C, R: SweepValue>(
        &self,
        test: &'static str,
        minimum: usize,
        configurations: impl Fn(&[MInsn]) -> Vec<(&'static str, C)>,
        matcher: impl Fn(&[MInsn], i64, &C) -> R,
    ) {
        self.check_calls(test, minimum, configurations, |insns, _| {
            positions(insns.len()).map(|pos| (pos, pos as i64))
        }, matcher);
    }

    #[allow(dead_code)]
    pub fn check_indexed<C, A, I, R>(
        &self,
        test: &'static str,
        minimum: usize,
        configurations: impl Fn(&[MInsn]) -> Vec<(&'static str, C)>,
        calls: impl Fn(&[MInsn], &C) -> I,
        matcher: impl Fn(&[MInsn], A, &C) -> R,
    ) where
        I: IntoIterator<Item = A>,
        R: SweepValue,
    {
        self.check_calls(test, minimum, configurations,
            |insns, config| calls(insns, config).into_iter().enumerate(), matcher);
    }

    fn check_calls<C, A, I, R>(
        &self,
        test: &'static str,
        minimum: usize,
        configurations: impl Fn(&[MInsn]) -> Vec<(&'static str, C)>,
        calls: impl Fn(&[MInsn], &C) -> I,
        matcher: impl Fn(&[MInsn], A, &C) -> R,
    ) where
        I: IntoIterator<Item = (usize, A)>,
        R: SweepValue,
    {
        let mut checked = 0;
        let mut groups = 0;
        for (image, insns) in self.streams {
            for (setting, config) in configurations(insns) {
                let group = self.groups.get(&(test, image, setting))
                    .unwrap_or_else(|| panic!("{test}: missing oracle group for {image} {setting}"));
                let mut hits = group.rows.lines().filter(|row| !row.starts_with("# input ")).map(|row| {
                    let (index, value) = row.split_once('\t').unwrap();
                    (index.parse::<usize>().unwrap(), value)
                }).peekable();
                let mut count = 0;
                let mut encoded = String::new();
                for (index, args) in calls(insns, &config) {
                    let expected = hits.next_if(|&(pos, _)| pos == index)
                        .map_or(group.default, |(_, value)| value);
                    encoded.clear();
                    matcher(insns, args, &config).encode(&mut encoded);
                    assert_eq!(encoded, expected, "{test}: {image} {setting}, call {index}");
                    count += 1;
                }
                assert!(hits.next().is_none(), "{test}: {image} {setting}, unused expected hit");
                assert_eq!(count, group.count, "{test}: {image} {setting}");
                checked += count;
                groups += 1;
            }
        }
        assert_eq!(groups, self.groups.keys().filter(|&&(name, _, _)| name == test).count());
        assert!(checked > minimum, "{test}: checked {checked} positions");
    }
}

pub fn positions(len: usize) -> impl Iterator<Item = usize> {
    (0..len.min(1000)).chain((1000..len).step_by(13))
}
