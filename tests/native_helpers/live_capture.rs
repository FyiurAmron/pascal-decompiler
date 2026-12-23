use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

use crate::exe_bundle::reconstruct_exe_main;
use crate::s4::SplitOutcome;
use crate::toolchain::system_symbols_at;
use crate::tpu_source::reconstruct_tpu;

#[derive(Default)]
pub(crate) struct Calls {
    pub(crate) span_modes: Vec<bool>,
    pub(crate) frame_sweeps: Vec<HashSet<&'static str>>,
    pub(crate) caller_maps: Vec<(i64, HashMap<&'static str, i64>)>,
    pub(crate) split_outcomes: Vec<(SplitOutcome, usize)>,
    pub(crate) variable_scans: usize,
    pub(crate) layouts: usize,
}

thread_local! {
    static CALLS: RefCell<Option<Calls>> = const { RefCell::new(None) };
}

pub(crate) fn record(event: impl FnOnce(&mut Calls)) {
    CALLS.with_borrow_mut(|calls| {
        if let Some(calls) = calls {
            event(calls);
        }
    });
}

fn capture(run: impl FnOnce()) -> Calls {
    CALLS.with_borrow_mut(|calls| assert!(calls.replace(Calls::default()).is_none()));
    run();
    CALLS.with_borrow_mut(|calls| calls.take().unwrap())
}

pub(crate) fn capture_worker<T>(run: impl FnOnce() -> T) -> (T, Calls) {
    let mut result = None;
    let calls = capture(|| result = Some(run()));
    (result.unwrap(), calls)
}

pub(crate) fn merge_worker<T>((result, worker): (T, Calls)) -> T {
    record(|calls| {
        calls.span_modes.extend(worker.span_modes);
        calls.frame_sweeps.extend(worker.frame_sweeps);
        calls.caller_maps.extend(worker.caller_maps);
        calls.split_outcomes.extend(worker.split_outcomes);
        calls.variable_scans += worker.variable_scans;
        calls.layouts += worker.layouts;
    });
    result
}

fn exe_calls() -> &'static Calls {
    static CALLS: OnceLock<Calls> = OnceLock::new();
    CALLS.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let symbols = system_symbols_at(root);
        capture(|| {
            // Select the main from each full bundle without sibling TPUs.
            for (name, raw) in [
                ("BOMBKI.EXE", include_bytes!("../../corpus/BOMBKI/BOMBKI.EXE").as_slice()),
                ("OTCHLAN.EXE", include_bytes!("../../corpus/OTCHLAN.EXE").as_slice()),
            ] {
                let path = Path::new(name);
                let source = reconstruct_exe_main(
                    raw, path, root, symbols.as_ref(), &mut |_| {},
                ).unwrap();
                assert!(source.contains("program "), "{name}");
            }
        })
    })
}

#[test]
fn capture_spans() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let calls = capture(|| {
        for (name, raw) in [
            ("PRZEDM", include_bytes!("../../corpus/BOMBKI/PRZEDM.TPU").as_slice()),
            ("SWIAT", include_bytes!("../../corpus/BOMBKI/SWIAT.TPU").as_slice()),
            ("MONSTRA", include_bytes!("../../corpus/BOMBKI/MONSTRA.TPU").as_slice()),
        ] {
            let source = reconstruct_tpu(root, raw, Path::new(name), &Default::default(), &Default::default()).unwrap();
            assert!(source.contains(&format!("unit {name};")), "{name}");
        }
    });
    let soft = calls.span_modes.iter().filter(|&&mode| mode).count();
    assert_eq!(calls.span_modes.len(), 62, "Rust span calls include {soft} soft retries");
}

#[test]
fn capture_frame_sweep_epochs() {
    let epochs = &exe_calls().frame_sweeps;
    assert!(epochs.len() > 100, "{} frame sweep epochs", epochs.len());
    let expected = [
        "sweep_val_word_depths", "sweep_frame_chars", "sweep_frame_caps",
        "sweep_frame_files", "sweep_frame_untyped", "sweep_frame_bufs",
        "sweep_frame_arrays", "sweep_callarg_strings", "sweep_string_op_depths",
    ].into();
    for epoch in epochs {
        assert_eq!(epoch, &expected);
    }
}

#[test]
fn capture_caller_epochs() {
    let epochs = &exe_calls().caller_maps;
    assert!(epochs.len() > 5, "{} caller shape epochs", epochs.len());
    let expected = ["unit_rets", "pre_rets", "helper_map", "paragraph", "system_seg"].into();
    for (paragraph, maps) in epochs {
        assert_eq!(maps.keys().copied().collect::<HashSet<_>>(), expected);
        assert_eq!(maps["paragraph"], *paragraph, "caller resolver for {paragraph:04X}h");
    }
}

#[test]
fn capture_split_epochs() {
    let epochs = &exe_calls().split_outcomes;
    let far = epochs.iter().filter(|(outcome, _)| matches!(outcome, SplitOutcome::FarBlocked(_))).count();
    let errors = epochs.iter().filter(|(outcome, _)| matches!(outcome, SplitOutcome::Irreducible)).count();
    let notes: usize = epochs.iter().map(|(_, count)| count).sum();
    assert!(!epochs.is_empty(), "{} splits: {far} far blocked, {errors} irreducible, {notes} notes", epochs.len());
}

#[test]
fn capture_layout_epochs() {
    let calls = exe_calls();
    assert!(calls.variable_scans >= 2, "{} variable scans", calls.variable_scans);
    assert!(calls.layouts >= 2, "{} variable layouts", calls.layouts);
}
