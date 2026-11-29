use std::collections::BTreeSet;

use super::{demotion_plan, LedgerRow};

fn row(filename: &str, diffs: Option<i64>, linked_size: i64) -> LedgerRow {
    LedgerRow {
        filename: filename.into(), orig_size: Some(100), linked_size: Some(linked_size),
        linked_para: Some(0), content_diffs: diffs, orig_relocs: Some(0), new_relocs: Some(0),
    }
}

#[test]
fn plan_demotion_picks_units_escalates_rest() {
    let (demote, notes) = demotion_plan(&[
        row("TPD0BB0.PAS", Some(100), 100),
        row("TPD174C.PAS", Some(0), 100),
        row("TPD19FF.PAS", None, 100),
    ], &BTreeSet::new(), "", &Default::default());
    assert_eq!(demote, [0x0BB0].into());
    assert!(notes.is_empty());

    let (demote, notes) = demotion_plan(&[row("TPD0BB0.PAS", Some(4), 100)], &[0x0BB0].into(), "", &Default::default());
    assert!(demote.is_empty());
    assert_eq!(notes, ["TPD0BB0.PAS: 4 diffs while demoted"]);

    let (demote, notes) = demotion_plan(&[
        row("DIGIWARR.PAS", Some(3), 100),
        row("TPD0C6B.TPU", Some(5), 100),
        row("TPD0176.PAS", Some(7), 104),
    ], &BTreeSet::new(), "", &Default::default());
    assert!(demote.is_empty());
    assert_eq!(notes, [
        "DIGIWARR.PAS: 3 diffs (no row demote)",
        "TPD0C6B.TPU: 5 diffs (no row demote)",
        "TPD0176.PAS: size 100/104",
    ]);
}

#[test]
fn plan_demotion_reports_main_without_demoting_it() {
    for size in [100, 104] {
        let (demote, notes) = demotion_plan(&[
            row("MAIN.PAS", Some(3), size),
            row("TPD0BB0.PAS", Some(1), 100),
        ], &BTreeSet::new(), "MAIN.PAS", &Default::default());
        assert_eq!(demote, [0x0BB0].into());
        assert_eq!(notes, ["MAIN.PAS: 3 main diffs"]);
    }
}
