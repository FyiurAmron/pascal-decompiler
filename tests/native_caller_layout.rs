#![cfg(not(feature = "python"))]

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use tpdecomp_rs::s3::{pops_resolve, unit_caller_shapes, PopsMaps};
use tpdecomp_rs::s5::{var_layout, LayoutFlags};
use tpdecomp_rs::s6::{disassemble_rs, MInsn};

#[path = "support/fixture_value.rs"]
mod fixture_value;
#[path = "support/instruction_rows.rs"]
mod instruction_rows;
use fixture_value::{from, items, parse};

fn inflate(raw: &[u8]) -> String {
    String::from_utf8(miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(
        raw, 32 * 1024 * 1024,
    ).unwrap()).unwrap()
}

type CallerShapes = HashMap<i64, (Vec<i64>, Vec<Vec<(String, i64)>>)>;

struct CallerEpoch {
    paragraph: i64,
    maps: PopsMaps,
    bodies: HashMap<i64, Vec<MInsn>>,
    streams: Vec<(String, Vec<MInsn>)>,
    pins: Vec<Vec<Option<i64>>>,
    ret_of: HashMap<i64, i64>,
    far_of: HashMap<i64, bool>,
    expected: CallerShapes,
}

fn caller_epochs() -> &'static [CallerEpoch] {
    static EPOCHS: OnceLock<Vec<CallerEpoch>> = OnceLock::new();
    EPOCHS.get_or_init(|| {
        let data = inflate(include_bytes!("fixtures/s3-caller-epochs.txt.zlib"));
        let mut sections = data.split("\n@stream ");
        let epochs = sections.next().unwrap();
        let streams: Vec<Vec<_>> = sections.enumerate().map(|(index, stream)| {
            let (id, rows) = stream.split_once('\n').unwrap();
            assert_eq!(id.parse::<usize>().unwrap(), index);
            rows.lines().map(instruction_rows::instruction).collect()
        }).collect();
        epochs.lines().skip(1).map(|row| {
            let (paragraph, pops_paragraph, keys, bodies, ret_of, far_of, calls, pins,
                system_seg, unit_rets, pre_rets, helper_pops, expected) = from(parse(row));
            let keys: Vec<String> = keys;
            assert_eq!(keys, ["helper_map", "paragraph", "pre_rets", "system_seg", "unit_rets"]);
            assert_eq!(paragraph, pops_paragraph);
            let resolve = |id: i64| streams[usize::try_from(id).unwrap()].clone();
            let bodies = Vec::<(i64, i64)>::into_iter(bodies)
                .map(|(entry, id)| (entry, resolve(id))).collect();
            let streams = Vec::<(String, i64)>::into_iter(calls)
                .map(|(kind, id)| (kind, resolve(id))).collect();
            let maps = PopsMaps { paragraph: pops_paragraph, system_seg, unit_rets, pre_rets, helper_pops };
            CallerEpoch { paragraph, maps, bodies, streams, pins, ret_of, far_of, expected }
        }).collect()
    })
}

#[test]
fn recorded_pops_matches_driver() {
    if let Some(path) = std::env::var_os("TPDECOMP_TEST_NATIVE_ORACLE") {
        let input = std::fs::read(&path)
            .unwrap_or_else(|err| panic!("cannot read live caller pops {path:?}: {err}"));
        let epochs: Vec<LivePopsEpoch> = serde_json::from_slice(&input).unwrap();
        assert!(epochs.len() > 5);
        let mut checked = 0;
        for (index, epoch) in epochs.into_iter().enumerate() {
            let maps = epoch.maps.resolve(epoch.paragraph);
            for (kind, row, expected) in epoch.calls {
                let insn = instruction_rows::instruction(&row);
                assert!(matches!(insn.mnemonic.as_str(), "call" | "lcall"));
                assert_eq!(
                    pops_resolve(&kind, &insn, &maps), expected,
                    "live epoch {index}, {kind}:{:04x}", insn.addr,
                );
                checked += 1;
            }
        }
        assert!(checked > 100);
        return;
    }

    let mut checked = 0;
    for (epoch, inputs) in caller_epochs().iter().enumerate() {
        assert_eq!(inputs.streams.len(), inputs.pins.len());
        for ((kind, stream), pins) in inputs.streams.iter().zip(&inputs.pins) {
            assert_eq!(stream.len(), pins.len());
            for (insn, expected) in stream.iter().zip(pins) {
                if matches!(insn.mnemonic.as_str(), "call" | "lcall") {
                    assert_eq!(pops_resolve(kind, insn, &inputs.maps), *expected, "epoch {epoch}, {kind}:{:04x}", insn.addr);
                    checked += 1;
                }
            }
        }
    }
    assert!(checked > 100);
}

#[derive(serde::Deserialize)]
struct LivePopsEpoch {
    paragraph: i64,
    maps: LivePopsMaps,
    calls: Vec<(String, String, Option<i64>)>,
}

#[derive(serde::Deserialize)]
struct LivePopsMaps {
    pops_paragraph: i64,
    system_seg: i64,
    unit_rets: Vec<((i64, i64), i64)>,
    pre_rets: HashMap<i64, i64>,
    helper_pops: HashMap<i64, i64>,
}

impl LivePopsMaps {
    fn resolve(self, paragraph: i64) -> PopsMaps {
        assert_eq!(paragraph, self.pops_paragraph);
        PopsMaps {
            paragraph,
            system_seg: self.system_seg,
            unit_rets: self.unit_rets.into_iter().collect(),
            pre_rets: self.pre_rets,
            helper_pops: self.helper_pops,
        }
    }
}

#[test]
fn unit_caller_shapes_ledger() {
    if let Some(path) = std::env::var_os("TPDECOMP_TEST_NATIVE_ORACLE") {
        #[derive(serde::Deserialize)]
        struct LiveEpoch {
            paragraph: i64,
            maps: LivePopsMaps,
            bodies: HashMap<i64, Vec<String>>,
            streams: Vec<(String, Vec<String>)>,
            ret_of: HashMap<i64, i64>,
            far_of: HashMap<i64, bool>,
            expected: CallerShapes,
        }

        let epochs: Vec<LiveEpoch> = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert!(epochs.len() > 5);
        let decode = |rows: Vec<String>| {
            rows.iter().map(|row| instruction_rows::instruction(row)).collect()
        };
        for (index, epoch) in epochs.into_iter().enumerate() {
            let maps = epoch.maps.resolve(epoch.paragraph);
            let bodies = epoch.bodies.into_iter().map(|(entry, rows)| (entry, decode(rows))).collect();
            let streams = epoch.streams.into_iter().map(|(kind, rows)| (kind, decode(rows))).collect::<Vec<_>>();
            let actual = unit_caller_shapes(
                epoch.paragraph, &bodies, &epoch.ret_of, &epoch.far_of, &streams, &maps,
            );
            assert_eq!(actual, epoch.expected, "live epoch {index}");
        }
        return;
    }

    let epochs = caller_epochs();
    assert!(epochs.len() > 5);
    for (index, epoch) in epochs.iter().enumerate() {
        let actual = unit_caller_shapes(epoch.paragraph, &epoch.bodies, &epoch.ret_of,
            &epoch.far_of, &epoch.streams, &epoch.maps);
        assert_eq!(actual, epoch.expected, "epoch {index}");
    }
}

fn check_layouts(raw: &[u8]) -> usize {
    let fixture = match std::env::var_os("TPDECOMP_TEST_NATIVE_ORACLE") {
        Some(path) => serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap(),
        None => inflate(raw),
    };
    for (index, row) in fixture.lines().enumerate() {
        let fields = items(parse(row));
        assert_eq!(fields.len(), 17);
        let mut fields = fields.into_iter();
        let mut next = || fields.next().unwrap();
        let base = from(next());
        let size = from(next());
        let word = from(next());
        let byte = from(next());
        let pushes = from(next());
        let pairs = from::<HashMap<(i64, i64), i64>>(next()).into_iter()
            .map(|(pair, bits)| (pair, u8::try_from(bits).unwrap())).collect();
        let strings = from(next());
        let word_cells = from(next());
        let shortstrings = from(next());
        let short_cells = from(next());
        let extra_bytes = from(next());
        let elements = from(next());
        let caps = from::<Option<HashMap<i64, i64>>>(next()).unwrap_or_default();
        let foreign_refs = from::<Option<HashSet<i64>>>(next()).unwrap_or_default();
        let flags = LayoutFlags {
            runtime_evidence: false,
            conservative_bytes: false, scalar_bytes: from(next()), scalar_run_max: from(next()),
        };
        let expected = from::<Option<Vec<(String, i64, i64)>>>(next());
        let actual = var_layout(base, size, &word, &byte, &pushes, &pairs,
            &strings, &word_cells, &shortstrings, &short_cells, &extra_bytes, &elements,
            &caps, &foreign_refs, &flags);
        assert_eq!(actual, expected, "layout {index}");
    }
    fixture.lines().count()
}

#[test]
fn s5_var_layout_harvested() {
    assert!(check_layouts(include_bytes!("fixtures/s5-layout-harvested.txt.zlib")) >= 2);
}

#[test]
fn s5_var_layout_fuzz() {
    assert_eq!(check_layouts(include_bytes!("fixtures/s5-layout-fuzz.txt.zlib")), 300);
}

#[test]
fn chain_push_total_peels_chains() {
    use tpdecomp_rs::s3::chain_push_total;

    let decode = |raw: &[u8]| disassemble_rs(raw, 0, &Default::default());
    let maps = |targets| PopsMaps {
        paragraph: 0, system_seg: 0, pre_rets: targets,
        unit_rets: HashMap::new(), helper_pops: HashMap::new(),
    };
    let empty = maps(HashMap::new());
    let mut plain = decode(b"\x50\x53\xe8\x00\x00");
    plain[2].branch_target = Some(0x100);
    assert_eq!(chain_push_total(&plain, 2, 4, false, None, &empty), 4);
    assert_eq!(chain_push_total(&plain, 2, 6, false, None, &empty), 4);

    let mut split = decode(b"\x50\xe8\x00\x00\x53\xe8\x00\x00");
    split[1].branch_target = Some(0x50);
    split[3].branch_target = Some(0x60);
    let no_pop = maps([(0x50, 0)].into());
    let pop = maps([(0x50, 2)].into());
    assert_eq!(chain_push_total(&split, 3, 2, false, Some("main"), &no_pop), 2);
    assert_eq!(chain_push_total(&split, 3, 4, false, Some("main"), &no_pop), 4);
    assert_eq!(chain_push_total(&split, 3, 4, false, Some("main"), &pop), 2);
    assert_eq!(chain_push_total(&split, 1, 2, false, Some("main"), &pop), 2);
    assert_eq!(chain_push_total(&split, 3, 6, false, Some("main"), &empty), 2);

    let mut jumped = decode(b"\x50\xeb\x00\x53\xe8\x00\x00");
    jumped[3].branch_target = Some(0x100);
    assert_eq!(chain_push_total(&jumped, 3, 4, false, Some("main"), &no_pop), 2);

    let mut synth = decode(b"\x50\x0e\xe8\x00\x00");
    synth[2].branch_target = Some(0x100);
    assert_eq!(chain_push_total(&synth, 2, 2, true, Some("main"), &empty), 2);
    assert_eq!(chain_push_total(&synth, 2, 4, true, Some("main"), &empty), 2);
    assert_eq!(chain_push_total(&synth, 2, 4, false, Some("main"), &empty), 4);
}

#[test]
fn recover_params_unused_slot_defaults_word() {
    use tpdecomp_rs::param_recovery::recover_parameters;

    let recover = |code: &[MInsn]| recover_parameters(
        code, 4, false, &[4], &Default::default(), &Default::default(), &[],
    );
    let body = disassemble_rs(b"\x8b\x46\x06", 0, &Default::default());
    let (slots, reason) = recover(&body).unwrap();
    let fields: Vec<_> = slots.iter().map(|slot| (slot.offset, slot.size, slot.typename.as_str())).collect();
    assert_eq!(fields, [(6, 2, "Word"), (4, 2, "Word")]);
    assert!(reason.contains("unused@4"));
    assert!(recover(&[]).unwrap_err().contains("unaccessed"));
}
