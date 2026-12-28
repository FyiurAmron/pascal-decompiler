use super::{drop_asm_def, instruction_as_data, pascal_label_name, split_items, split_tape, MetricConsts,
    MirrorLine, SplitOp, SplitOutcome};
use crate::s6::MInsn;
use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

const METRIC: MetricConsts = MetricConsts {
    def_extra: 1.9, stmt_extra: 5.0, if_extra: 18.3, numif_extra: 13.0,
};

#[derive(Clone)]
struct CapturedLine<'a> {
    source: MirrorLine,
    frame: &'a str,
    and_parts: &'a str,
}

fn optional_number(field: &str) -> Option<i64> {
    (field != "-").then(|| field.parse().unwrap())
}

fn numbers(field: &str) -> Vec<i64> {
    if field == "-" {
        Vec::new()
    } else {
        field.split(',').map(|value| value.parse().unwrap()).collect()
    }
}

fn optional_pair(field: &str) -> Option<(i64, i64)> {
    if field == "-" {
        return None;
    }
    let (first, second) = field.split_once(',').unwrap();
    Some((first.parse().unwrap(), second.parse().unwrap()))
}

fn source_text(field: &str) -> String {
    let mut bytes = Vec::with_capacity(field.len());
    let mut remainder = field;
    while let Some((plain, escaped)) = remainder.split_once('%') {
        bytes.extend_from_slice(plain.as_bytes());
        bytes.push(u8::from_str_radix(&escaped[..2], 16).unwrap());
        remainder = &escaped[2..];
    }
    bytes.extend_from_slice(remainder.as_bytes());
    String::from_utf8(bytes).unwrap()
}

fn raw_bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len()).step_by(2)
        .map(|offset| u8::from_str_radix(&hex[offset..offset + 2], 16).unwrap())
        .collect()
}

fn decoded_line(row: &str) -> CapturedLine<'_> {
    type InsnRow = (i64, String, i64, bool, Option<i64>, Option<(i64, i64)>, String, String);
    let row = row.strip_suffix("\t.").unwrap();
    let (row, metadata) = row.split_once("\tmeta\t").map_or((row, None), |(row, metadata)| {
        (row, Some(metadata))
    });
    let (shape_insns, twin_insns, jump_target): (Option<Vec<InsnRow>>, Option<Vec<InsnRow>>, Option<i64>) =
        metadata.map(|field| serde_json::from_str(field).unwrap()).unwrap_or_default();
    let instructions = |rows: Option<Vec<InsnRow>>| rows.map(|rows| rows.into_iter()
        .map(|(addr, raw, id, reloc, branch_target, far_call, mnemonic, op_str)| {
            MInsn { addr, raw: raw_bytes(&raw), id, reloc, branch_target, far_call, mnemonic, op_str, original: None }
        }).collect());
    let fields = row.split('\t').collect::<Vec<_>>();
    let flags = fields[0].parse::<u8>().unwrap();
    let insn = match &fields[11..] {
        [] => None,
        [addr, raw, id, reloc, branch_target, far_call, mnemonic, op_str] => {
            Some(MInsn {
                addr: addr.parse().unwrap(),
                raw: raw_bytes(raw),
                id: id.parse().unwrap(),
                reloc: *reloc == "1",
                branch_target: optional_number(branch_target),
                far_call: optional_pair(far_call),
                mnemonic: source_text(mnemonic),
                op_str: source_text(op_str),
                original: None,
            })
        }
        _ => panic!("invalid captured instruction: {row}"),
    };
    CapturedLine {
        source: MirrorLine {
            is_comment: flags & 1 != 0,
            stmt: flags & 2 != 0,
            plabel: flags & 4 != 0,
            cont: flags & 8 != 0,
            literal_note_at: None,
            main_branch_target: false,
            nbytes: fields[1].parse().unwrap(),
            defs: numbers(fields[2]),
            refs: numbers(fields[3]),
            span: optional_pair(fields[4]),
            call_to: optional_number(fields[5]),
            site: optional_number(fields[6]),
            extra_cost: fields[7].parse().unwrap(),
            text: source_text(fields[8]),
            insn,
            shape_insns: instructions(shape_insns),
            twin_insns: instructions(twin_insns),
            jump_target,
        },
        frame: fields[9],
        and_parts: fields[10],
    }
}

fn replay(items: &mut Vec<CapturedLine<'_>>, ops: &[SplitOp]) {
    for op in ops {
        match op {
            SplitOp::DbFallback(index) => {
                let data = instruction_as_data(&items[*index].source, Some(true));
                items.splice(*index..*index + 1, data.into_iter().map(|source| CapturedLine {
                    source, frame: "-", and_parts: "-",
                }));
            }
            SplitOp::TextReplace(index, old, new) => {
                let text = &mut items[*index].source.text;
                *text = text.replace(old, new);
            }
            SplitOp::DropDef(target) => items.retain(|line| !drop_asm_def(&line.source, *target)),
            SplitOp::InsertPlabel(index, target) => {
                items[*index].source.defs.push(*target);
                items.insert(*index, CapturedLine {
                    source: MirrorLine {
                        text: format!("  {}:", pascal_label_name(*target)),
                        defs: vec![*target],
                        refs: vec![*target],
                        plabel: true,
                        ..MirrorLine::default()
                    },
                    frame: "-",
                    and_parts: "-",
                });
            }
        }
    }
}

fn assert_line(actual: &CapturedLine<'_>, expected: &CapturedLine<'_>, epoch: usize, index: usize) {
    assert_source(&actual.source, &expected.source, epoch, index);
    assert_eq!((actual.frame, actual.and_parts), (expected.frame, expected.and_parts),
        "epoch {epoch}, line {index}");
}

fn assert_source(a: &MirrorLine, b: &MirrorLine, epoch: usize, index: usize) {
    assert_eq!(
        (&a.text, a.nbytes, a.is_comment, &a.defs, &a.refs, a.span, a.call_to, a.stmt,
            a.plabel, a.site, a.extra_cost, a.cont),
        (&b.text, b.nbytes, b.is_comment, &b.defs, &b.refs, b.span, b.call_to, b.stmt,
            b.plabel, b.site, b.extra_cost, b.cont),
        "epoch {epoch}, line {index}",
    );
    let insn_fields = |insn: &MInsn| {
        (insn.addr, insn.raw.clone(), insn.mnemonic.clone(), insn.op_str.clone(),
            insn.reloc, insn.branch_target, insn.far_call, insn.id)
    };
    assert_eq!(a.insn.as_ref().map(insn_fields), b.insn.as_ref().map(insn_fields),
        "epoch {epoch}, line {index}");
    assert_eq!((&a.shape_insns, &a.twin_insns, a.jump_target), (&b.shape_insns, &b.twin_insns, b.jump_target),
        "epoch {epoch}, line {index}");
}

struct Captures {
    dictionary: Vec<CapturedLine<'static>>,
    cases: Vec<&'static str>,
}

impl Captures {
    fn input_lines(&self) -> impl Iterator<Item = &MirrorLine> {
        self.cases.chunks_exact(4).flat_map(|case| {
            case[1].split_whitespace().map(|index| {
                &self.dictionary[index.parse::<usize>().unwrap()].source
            })
        })
    }
}

fn reference_captures() -> &'static Captures {
    // zlib-compressed Python reference replays from tests/shared_capture.py.
    static TEXT: OnceLock<String> = OnceLock::new();
    static CAPTURES: OnceLock<Captures> = OnceLock::new();
    CAPTURES.get_or_init(|| {
        let fixture = TEXT.get_or_init(|| {
            let compressed = include_bytes!("../fixtures/s4-split-ledger.txt.zlib");
            let bytes = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(compressed, 6 * 1024 * 1024).unwrap();
            String::from_utf8(bytes).unwrap()
        });
        let (_, fixture) = fixture.split_once("@lines\n").unwrap();
        let (dictionary, cases) = fixture.split_once("@cases\n").unwrap();
        let cases = cases.lines().collect::<Vec<_>>();
        assert_eq!(cases.len(), 103 * 4);
        Captures { dictionary: dictionary.lines().map(decoded_line).collect(), cases }
    })
}

fn reference_leaf_results(section: &str) -> &'static str {
    static TEXT: OnceLock<String> = OnceLock::new();
    let fixture = TEXT.get_or_init(|| {
        let compressed = include_bytes!("../fixtures/s4-leaf-results.txt.zlib");
        let bytes = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(compressed, 512 * 1024).unwrap();
        String::from_utf8(bytes).unwrap()
    });
    fixture.split('@').find_map(|part| {
        let (name, data) = part.split_once('\n')?;
        (section == name).then_some(data)
    }).unwrap()
}

#[derive(serde::Deserialize)]
struct LiveSplit {
    dictionary: Vec<String>,
    epochs: Vec<LiveEpoch>,
    bytes: Vec<String>,
    db: HashMap<String, Vec<i64>>,
    edges: Vec<(String, String)>,
    labels: Vec<(i64, String)>,
}

#[derive(serde::Deserialize)]
struct LiveEpoch {
    items: Vec<usize>,
    mutated: Vec<usize>,
    costs: Vec<String>,
    conditions: Vec<(String, String)>,
    metric: [String; 4],
    block_extra: String,
    cap: String,
    ranges: Option<Vec<(usize, usize)>>,
    far_pins: Option<Vec<i64>>,
}

impl LiveEpoch {
    fn metric(&self) -> MetricConsts {
        let [def_extra, stmt_extra, if_extra, numif_extra] =
            self.metric.each_ref().map(|value| value.parse::<f64>().unwrap());
        MetricConsts { def_extra, stmt_extra, if_extra, numif_extra }
    }
}

impl LiveSplit {
    fn items(&self, indices: &[usize]) -> Vec<CapturedLine<'_>> {
        indices.iter().map(|&index| decoded_line(&self.dictionary[index])).collect()
    }
}

fn live_split() -> Option<&'static LiveSplit> {
    static LIVE: OnceLock<LiveSplit> = OnceLock::new();
    let path = std::env::var_os("TPDECOMP_TEST_NATIVE_ORACLE")?;
    Some(LIVE.get_or_init(|| serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()))
}

#[test]
fn s4_data_byte_exhaustive() {
    if let Some(live) = live_split() {
        assert_eq!(live.bytes.len(), 256);
        for (byte, expected) in (0..=255).zip(&live.bytes) {
            assert_eq!(super::data_byte_text(byte), *expected, "{byte:02x}");
        }
        return;
    }
    let results = reference_leaf_results("bytes").split_whitespace().collect::<Vec<_>>();
    assert_eq!(results.len(), 256);
    for (byte, expected) in (0..=255).zip(results) {
        assert_eq!(super::data_byte_text(byte), expected, "{byte:02x}");
    }
}

#[test]
fn s4_db_split_corpus() {
    if let Some(live) = live_split() {
        assert!(live.db.len() > 100);
        for (raw, expected) in &live.db {
            assert_eq!(super::db_nbytes_split(&raw_bytes(raw)), *expected, "{raw}");
        }
        return;
    }
    let expected: HashMap<_, _> = reference_leaf_results("db").lines().map(|row| {
        let (raw, counts) = row.split_once('\t').unwrap();
        let raw = if raw == "-" { Vec::new() } else { raw_bytes(raw) };
        (raw, numbers(counts))
    }).collect();
    let edges = [vec![], vec![0], (0..=255).collect(), vec![0; 400]];
    let corpus = reference_captures().input_lines().filter_map(|line| line.insn.as_ref())
        .map(|insn| &insn.raw);
    let mut checked = 0;
    for raw in corpus.chain(edges.iter()) {
        assert_eq!(super::db_nbytes_split(raw), expected[raw], "{raw:02x?}");
        checked += 1;
    }
    assert!(checked > 100);
}

#[test]
fn s4_cond_extra_corpus() {
    if let Some(live) = live_split() {
        assert!(!live.epochs.is_empty());
        assert_eq!(live.edges.len(), 4);
        for (index, epoch) in live.epochs.iter().enumerate() {
            let edges = if index == 0 { live.edges.as_slice() } else { &[] };
            let metric = epoch.metric();
            for (text, expected) in epoch.conditions.iter().chain(edges) {
                assert_eq!(super::cond_extra(text, &metric), expected.parse::<f64>().unwrap(),
                    "epoch {index}: {text}");
            }
        }
        return;
    }
    let expected: HashMap<_, _> = reference_leaf_results("conditions").lines().map(|row| {
        let (text, cost) = row.split_once('\t').unwrap();
        (source_text(text), cost.parse::<f64>().unwrap())
    }).collect();
    let corpus = reference_captures().input_lines().filter(|line| line.stmt)
        .map(|line| line.text.trim_matches(crate::span::py_space))
        .filter(|line| line.starts_with("if "));
    let mut checked = 0;
    for text in corpus.chain(["if A = 'x' then", "if A <> 'x' then", "if A > 3 then", "if B then"]) {
        assert_eq!(super::cond_extra(text, &METRIC), expected[text], "{text}");
        checked += 1;
    }
    assert!(checked > 0);
}

#[test]
fn s4_pascal_label_name_targets() {
    if let Some(live) = live_split() {
        assert!(live.labels.len() >= 4);
        for (target, expected) in &live.labels {
            assert_eq!(pascal_label_name(*target), *expected, "{target:04x}");
        }
        return;
    }
    let mut targets = BTreeSet::from([0, 1, 0xffff, 0x10000]);
    for line in reference_captures().input_lines() {
        targets.extend(line.defs.iter().chain(&line.refs).copied());
    }
    let expected = reference_leaf_results("labels").lines().map(|row| {
        let (target, name) = row.split_once('\t').unwrap();
        (target.parse::<i64>().unwrap(), name)
    }).collect::<Vec<_>>();
    assert_eq!(targets.len(), expected.len());
    for (target, (offset, expected)) in targets.into_iter().zip(expected) {
        assert_eq!(target, offset);
        assert_eq!(pascal_label_name(target), expected, "{target:04x}");
    }
}

#[test]
fn s4_line_cost_corpus() {
    if let Some(live) = live_split() {
        let mut checked = 0;
        for (index, epoch) in live.epochs.iter().enumerate() {
            let items = live.items(&epoch.items);
            let metric = epoch.metric();
            let definitions = items.iter().enumerate().flat_map(|(slot, line)| {
                line.source.defs.iter().map(move |&target| (target, slot))
            }).collect::<HashMap<_, _>>();
            assert_eq!(items.len(), epoch.costs.len());
            for (slot, (line, expected)) in items.iter().zip(&epoch.costs).enumerate() {
                assert_eq!(line.source.cost(&definitions, slot, &metric), expected.parse::<f64>().unwrap(),
                    "epoch {index}, line {slot}");
                checked += 1;
            }
        }
        assert!(checked > 1000);
        return;
    }
    let captures = reference_captures();
    let expected = reference_leaf_results("line_cost").lines().collect::<Vec<_>>();
    assert_eq!(expected.len(), captures.cases.len() / 4);
    let mut checked = 0;
    for (epoch, (case, costs)) in captures.cases.chunks_exact(4).zip(expected).enumerate() {
        let items = case[1].split_whitespace().map(|index| {
            &captures.dictionary[index.parse::<usize>().unwrap()].source
        }).collect::<Vec<_>>();
        let definitions = items.iter().enumerate().flat_map(|(index, line)| {
            line.defs.iter().map(move |&target| (target, index))
        }).collect::<HashMap<_, _>>();
        let costs = costs.split_whitespace().map(|cost| cost.parse::<f64>().unwrap()).collect::<Vec<_>>();
        assert_eq!(items.len(), costs.len(), "epoch {epoch}");
        for (index, (line, expected)) in items.into_iter().zip(costs).enumerate() {
            assert_eq!(line.cost(&definitions, index, &METRIC), expected, "epoch {epoch}, line {index}");
            checked += 1;
        }
    }
    assert!(checked > 1000);
}

#[test]
fn split_bundle_ledger() {
    if let Some(live) = live_split() {
        assert!(live.epochs.len() > 50);
        for (index, epoch) in live.epochs.iter().enumerate() {
            let mut items = live.items(&epoch.items);
            let expected = live.items(&epoch.mutated);
            let (tape, written) = split_items(items.iter().map(|line| line.source.clone()).collect(),
                epoch.block_extra.parse().unwrap(), epoch.cap.parse().unwrap(), &epoch.metric(), true, Some(true));
            let outcome = match (&epoch.ranges, &epoch.far_pins) {
                (Some(ranges), None) => SplitOutcome::Groups(ranges.clone()),
                (None, Some(pins)) => SplitOutcome::FarBlocked(pins.clone()),
                (None, None) => SplitOutcome::Irreducible,
                (Some(_), Some(_)) => panic!("conflicting outcomes for epoch {index}"),
            };
            assert_eq!(tape.outcome, outcome, "epoch {index}");
            assert!(tape.notes.iter().all(|note| note.starts_with("  groups: split ")));
            assert_eq!(written.len(), expected.len(), "epoch {index}");
            for (slot, (actual, expected)) in written.iter().zip(&expected).enumerate() {
                assert_source(actual, &expected.source, index, slot);
            }
            replay(&mut items, &tape.ops);
            assert_eq!(items.len(), expected.len(), "epoch {index}");
            for (slot, (actual, expected)) in items.iter().zip(&expected).enumerate() {
                assert_line(actual, expected, index, slot);
            }
        }
        return;
    }
    let captures = reference_captures();
    let line_list = |indices: &str| indices.split_whitespace()
        .map(|index| captures.dictionary[index.parse::<usize>().unwrap()].clone()).collect::<Vec<_>>();

    for (epoch, case) in captures.cases.chunks_exact(4).enumerate() {
        let (block, cap) = case[0].split_once(' ').unwrap();
        let mut items = line_list(case[1]);
        let expected = line_list(if case[2] == "same" { case[1] } else { case[2] });
        let tape = split_tape(items.iter().map(|line| line.source.clone()).collect(),
            block.parse().unwrap(), cap.parse().unwrap(), &METRIC, true);
        let mut fields = case[3].split_whitespace();
        let expected_outcome = match fields.next().unwrap() {
            "groups" => SplitOutcome::Groups(fields.map(|range| {
                let (start, end) = range.split_once(':').unwrap();
                (start.parse().unwrap(), end.parse().unwrap())
            }).collect()),
            "far" => SplitOutcome::FarBlocked(fields.map(|pin| pin.parse().unwrap()).collect()),
            "raise" => SplitOutcome::Irreducible,
            kind => panic!("unexpected recorded outcome: {kind}"),
        };
        assert_eq!(tape.outcome, expected_outcome, "epoch {epoch}");
        for note in &tape.notes {
            assert!(note.starts_with("  groups: split "), "epoch {epoch}: {note}");
        }
        replay(&mut items, &tape.ops);
        assert_eq!(items.len(), expected.len(), "epoch {epoch}");
        for (index, (actual, expected)) in items.iter().zip(&expected).enumerate() {
            assert_line(actual, expected, epoch, index);
        }
    }
}
