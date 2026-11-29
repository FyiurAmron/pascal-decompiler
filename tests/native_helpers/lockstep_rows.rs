use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

use sha2::{Digest, Sha256};

use super::{encoded, fv, sinks, span_replay, sync, Corpus, Engine, RowVerdict, Val};

type RowRun = Vec<(String, Val)>;

struct RowsFixture {
    corpus: Corpus,
    states: Vec<String>,
    runs: Vec<RowRun>,
}

fn fixture() -> &'static RowsFixture {
    static TEXT: OnceLock<String> = OnceLock::new();
    static FIXTURE: OnceLock<RowsFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let text = TEXT.get_or_init(|| span_replay::inflate(include_bytes!("../fixtures/s1b-row-lockstep.txt.zlib")));
        let corpus = Corpus::load(text);
        let states = &corpus.tests["_states"];
        let mut snapshots = Vec::<String>::with_capacity(states.count);
        for row in states.rows.lines() {
            let (prefix, suffix, changed): (i64, i64, Vec<u8>) = fv::from(fv::parse(row));
            let (prefix, suffix) = (usize::try_from(prefix).unwrap(), usize::try_from(suffix).unwrap());
            let last = snapshots.last().map_or(&[][..], |state| state.as_bytes());
            assert!(prefix + suffix <= last.len());
            let state = [&last[..prefix], &changed, &last[last.len() - suffix..]].concat();
            snapshots.push(String::from_utf8(state).unwrap());
        }
        assert_eq!(snapshots.len(), states.count);
        let runs = &corpus.tests["_runs"];
        let patterns: Vec<RowRun> = runs.rows.lines().map(|row| fv::from(fv::parse(row))).collect();
        assert_eq!(patterns.len(), runs.count);
        RowsFixture { corpus, states: snapshots, runs: patterns }
    })
}

fn verdict(record: &Val) -> RowVerdict {
    match record {
        Val::Str(tag) if tag == "next" => RowVerdict::Next,
        Val::Str(tag) if tag == "skip" => RowVerdict::Skip,
        Val::Str(tag) if tag == "abort" => RowVerdict::Abort,
        Val::Tuple(values) => {
            let [Val::Str(tag), Val::Int(end)] = values.as_slice() else {
                panic!("invalid commit verdict: {record:?}");
            };
            assert_eq!(tag, "commit");
            RowVerdict::Commit(*end)
        }
        _ => panic!("unknown row verdict: {record:?}"),
    }
}

fn replay(name: &str, check: impl Fn(&RowVerdict)) -> (usize, BTreeSet<String>) {
    let fixture = fixture();
    let case = &fixture.corpus.tests[name];
    let mut sessions = HashMap::new();
    let mut rows = BTreeSet::new();
    let mut synced = 0;
    for line in case.rows.lines() {
        let (setup, state, pos, run, after): (Val, i64, i64, i64, String) = fv::from(fv::parse(line));
        let (session, ctx, insns, files, soft): (i64, i64, i64, HashSet<i64>, bool) = fv::from(setup);
        let engine = sessions.entry(session).or_insert_with(|| {
            let mut engine = Engine::new(
                fixture.corpus.streams[insns as usize].clone(),
                fixture.corpus.contexts[ctx as usize].clone(), soft,
            );
            engine.standard_files = files;
            engine
        });
        sync(engine, fv::parse(&fixture.states[state as usize]));
        for (row, predicted) in &fixture.runs[run as usize] {
            let actual = engine.step(row, pos);
            assert_eq!(actual, verdict(predicted), "{name}, span {session}, {row} at {pos}");
            check(&actual);
            rows.insert(row.clone());
        }
        let mut consumed: Vec<_> = engine.consumed.iter().copied().collect();
        consumed.sort_unstable();
        let state = encoded(&(&engine.found, consumed, sinks(&engine.ctx)));
        assert_eq!(format!("{:x}", Sha256::digest(state.as_bytes())), after,
            "{name}, span {session}, state after position {pos}");
        synced += 1;
    }
    assert_eq!(synced, case.count);
    (synced, rows)
}

#[test]
fn len_if_hand_commit() {
    assert_eq!(replay("len_if_hand_commit", |v| assert_eq!(*v, RowVerdict::Commit(2))).0, 1);
}

#[test]
fn ptr_empty_dead_shape() {
    assert_eq!(replay("ptr_empty_dead_shape", |v| assert_eq!(*v, RowVerdict::Next)).0, 1);
}

#[test]
fn bool_call_if_crossing_declines() {
    assert_eq!(replay("bool_call_if_crossing_declines", |v| assert_eq!(*v, RowVerdict::Next)).0, 1);
}

#[test]
fn random_index_commits() {
    assert_eq!(replay("random_index_commits", |v| assert!(matches!(v, RowVerdict::Commit(_)))).0, 1);
}

#[test]
fn lockstep_commits_hand() {
    assert_eq!(replay("lockstep_commits_hand", |v| assert!(matches!(v, RowVerdict::Commit(_)))).0, 124);
}

#[test]
fn lockstep_pilots() {
    let ported = &fixture().corpus.tests["_ported"];
    let names: BTreeSet<_> = ported.rows.lines().map(str::to_owned).collect();
    assert_eq!(names.len(), ported.count);
    let (_, seen) = replay("lockstep_pilots", |_| {});
    assert_eq!(seen, names);
}
