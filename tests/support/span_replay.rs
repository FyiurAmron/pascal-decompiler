use std::collections::HashMap;

use tpdecomp_rs::s1b::SpanCtx;
use tpdecomp_rs::s6::MInsn;

use super::{fixture_value, instruction_rows};

pub struct TestRows {
    pub count: usize,
    pub rows: &'static str,
}

pub struct Corpus {
    pub contexts: Vec<SpanCtx>,
    pub streams: Vec<Vec<MInsn>>,
    pub tests: HashMap<&'static str, TestRows>,
}

pub fn inflate(compressed: &[u8]) -> String {
    let bytes = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(
        compressed, 24 * 1024 * 1024,
    ).unwrap();
    String::from_utf8(bytes).unwrap()
}

impl Corpus {
    pub fn load(text: &'static str) -> Self {
        let mut contexts = Vec::new();
        let mut streams = Vec::new();
        let mut tests = HashMap::new();
        for section in text.split("\n@").skip(1) {
            let (header, rows) = section.split_once('\n').unwrap();
            let fields: Vec<_> = header.split_whitespace().collect();
            match fields.as_slice() {
                ["ctx", index] => {
                    assert_eq!(contexts.len(), index.parse::<usize>().unwrap());
                    contexts.push(fixture_value::from(fixture_value::parse(rows.trim_end_matches('\n'))));
                }
                ["insns", index] => {
                    assert_eq!(streams.len(), index.parse::<usize>().unwrap());
                    streams.push(rows.lines().map(instruction_rows::instruction).collect());
                }
                ["test", name, count] => {
                    let count = count.parse().unwrap();
                    assert!(tests.insert(*name, TestRows { count, rows }).is_none());
                }
                _ => panic!("invalid corpus fixture header {header:?}"),
            }
        }
        Self { contexts, streams, tests }
    }
}
