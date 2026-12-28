use std::collections::BTreeSet;

use super::{demotion_plan, rejected_source_unit, verify_rounds, BundleFiles, BundleVerification,
    LedgerRow, LinkedBundle, VerifiedBundleLink};

fn units(names: &[&str]) -> BundleFiles {
    let mut files = BundleFiles::default();
    for name in names {
        files.sources.insert(format!("{name}.PAS"), format!("unit {name};\ninterface\nimplementation\nend.\n"));
    }
    files
}

fn linked(files: &BundleFiles, rows: Vec<LedgerRow>) -> VerifiedBundleLink {
    VerifiedBundleLink {
        files: files.clone(),
        link: LinkedBundle { executable: Vec::new(), map: Vec::new(), minted_tpus: Default::default() },
        verification: BundleVerification { byte_exact: false, image_exact: false, rows, differences: Vec::new() },
    }
}

fn row(filename: &str, diffs: Option<i64>, linked_size: i64) -> LedgerRow {
    LedgerRow {
        filename: filename.into(), orig_size: Some(100), linked_size: Some(linked_size),
        linked_para: Some(0), content_diffs: diffs, orig_relocs: Some(0), new_relocs: Some(0),
    }
}

#[test]
fn plan_demotion_picks_units_escalates_rest() {
    let files = units(&["TPD0BB0", "TPD174C", "TPD19FF", "TPD0176"]);
    let (demote, notes) = demotion_plan(&[
        row("TPD0BB0.PAS", Some(100), 100),
        row("TPD174C.PAS", Some(0), 100),
        row("TPD19FF.PAS", None, 100),
    ], &BTreeSet::new(), "", &files);
    assert_eq!(demote, [0x0BB0].into());
    assert!(notes.is_empty());

    let (demote, notes) = demotion_plan(&[row("TPD0BB0.PAS", Some(4), 100)], &[0x0BB0].into(), "", &files);
    assert!(demote.is_empty());
    assert_eq!(notes, ["TPD0BB0.PAS: 4 diffs while demoted"]);

    let (demote, notes) = demotion_plan(&[
        row("DIGIWARR.PAS", Some(3), 100),
        row("TPD0C6B.TPU", Some(5), 100),
        row("TPD0176.PAS", Some(7), 104),
    ], &BTreeSet::new(), "", &files);
    assert!(demote.is_empty());
    assert_eq!(notes, [
        "DIGIWARR.PAS: 3 diffs (no row demote)",
        "TPD0C6B.TPU: 5 diffs (no row demote)",
        "TPD0176.PAS: size 100/104",
    ]);
}

#[test]
fn plan_demotion_reports_main_without_demoting_it() {
    let files = units(&["TPD0BB0"]);
    for size in [100, 104] {
        let (demote, notes) = demotion_plan(&[
            row("MAIN.PAS", Some(3), size),
            row("TPD0BB0.PAS", Some(1), 100),
        ], &BTreeSet::new(), "MAIN.PAS", &files);
        assert_eq!(demote, [0x0BB0].into());
        assert_eq!(notes, ["MAIN.PAS: 3 main diffs"]);
    }
}

const REJECTION: &str = r#"TPD0001.PAS(5): Error 88: "(" expected."#;

#[test]
fn retry_requires_an_active_numbered_unit() {
    let names = ["_TPD0001", "XTPD0001", "TPD0002", "TPD0003", "TPD0004", "TPD0005", "TPD0006", "TPD0007"];
    let mut files = units(&names);
    files.sources["_TPD0001.PAS"].push_str("{ documentation only: stdlib Dos equivalent, never linked }\n");
    files.sources["TPD0002.PAS"] = "program TPD0002; begin end.".into();
    files.sources["TPD0003.PAS"] = "unit Other; interface implementation end.".into();
    files.sources["TPD0004.PAS"] = "unit TPD0004; interface {$L OTHER.OBJ} implementation end.".into();
    files.binaries.insert("tpd0005.obj".into(), Vec::new());
    files.binaries.insert("tpd0006.TPU".into(), Vec::new());
    files.sources["TPD0007.PAS"].push_str("{ original paragraph 0007h } { TPU symbols from TPD0007.TPU }\n");
    for name in names.into_iter().chain(["TPD0001"]) {
        let filename = format!("{name}.PAS");
        let (demote, notes) = demotion_plan(&[row(&filename, Some(1), 100)], &BTreeSet::new(), "P.PAS", &files);
        assert!(demote.is_empty(), "{filename}");
        assert_eq!(notes, [format!("{filename}: 1 diffs (no row demote)")]);
        assert_eq!(rejected_source_unit(&REJECTION.replace("TPD0001", name), &files, "P.PAS"), None);
    }
    let mut files = units(&["TPD0001"]);
    for (body, expected) in [
        ("WriteLn('It''s {$L TPD}');", Some(1)),
        ("(* {$L TPD} *)", Some(1)),
        ("(*$L OTHER.OBJ *)", None),
        ("{$L OTHER.OBJ}", None),
    ] {
        files.sources["TPD0001.PAS"] = format!("unit TPD0001; interface implementation {body} end.");
        assert_eq!(rejected_source_unit(REJECTION, &files, "P.PAS"), expected, "{body}");
    }
}

#[test]
fn compiler_errors_are_terminal_unless_the_whole_diagnostic_matches() {
    let files = units(&["TPD0001"]);
    assert_eq!(rejected_source_unit(REJECTION, &files, "tpd0001.pas"), None);
    assert_eq!(rejected_source_unit(&REJECTION.to_ascii_lowercase(), &files, "P.PAS"), Some(1));
    for error in [
        "TPD0001.PAS(5): Error 88", "TPD0001.PAS(5): Error 15: File not found.",
        "TPD0001.PAS(5): Fatal error", &format!("X.{REJECTION}"), &format!("not a compiler message: {REJECTION}"),
        &format!("{REJECTION}; P.PAS(2): Error 5: Syntax error."),
    ] {
        let result = verify_rounds("P.PAS", 3, |_, _, first| {
            assert!(first, "{error}");
            Ok(files.clone())
        }, |_| Err(error.into()), |_, _| None).unwrap();
        assert_eq!(result.outcome.err().unwrap().error, error);
        assert!(!result.report.verified);
        assert!(result.report.rtl_unsafe.is_empty());
        assert_eq!(result.report.escalated, [error]);
    }
}

#[test]
fn compiler_retry_preserves_rejection_and_reports_actual_artifact() {
    for (object, recover_system, shim) in [
        (false, false, false), (true, false, false), (true, true, true), (true, true, false),
    ] {
        let mut attempt = 0;
        let result = verify_rounds("P.PAS", 2, |unsafe_units, _, first| {
            let mut files = units(&["TPD0001"]);
            if !first {
                assert_eq!(unsafe_units, &BTreeSet::from([1]));
                if object {
                    files.sources["TPD0001.PAS"] = "unit TPD0001; interface {$L TPD0001.OBJ} implementation end.".into();
                    files.binaries.insert("TPD0001.OBJ".into(), Vec::new());
                }
                if recover_system {
                    files.sources.insert("TPD0002.PAS".into(), crate::system_recovery::ALIAS_NOTE.into());
                }
            }
            Ok(files)
        }, |files| {
            attempt += 1;
            if attempt == 1 { return Err(REJECTION.into()); }
            Ok(linked(files, vec![row("TPD0001.PAS", Some(0), 100)]))
        }, |files, _| {
            let mut result = linked(files, vec![row("TPD0001.PAS", Some(0), 100)]);
            if shim {
                result.files.sources.insert("SYSLINK.PAS".into(), "unit SYSLINK;".into());
            }
            result.verification.byte_exact = true;
            Some((result, None))
        }).unwrap();
        assert!(result.report.verified);
        assert_eq!(result.report.rounds, 2);
        assert_eq!(result.report.aliases.contains("SYSLINK"), shim);
        let artifact = if object { "TPD0001.OBJ" } else { "TPD0001.PAS" };
        assert_eq!(result.report.escalated, [format!("{REJECTION} (retry: {artifact})")]);
    }
}

#[test]
fn rejected_unit_keeps_its_diagnostic_if_reconstruction_fails() {
    let result = verify_rounds("P.PAS", 2, |_, _, first| {
        if first { Ok(units(&["TPD0001"])) } else { Err("cannot render unit".into()) }
    }, |_| Err(REJECTION.into()), |_, _| None);
    assert_eq!(result.err().unwrap(), format!("{REJECTION}; retry failed: cannot render unit"));
}

#[test]
fn named_source_and_tpu_differences_escalate_together() {
    let mut files = units(&["X"]);
    files.sources["X.PAS"].insert_str(0, "{ TPU symbols from X.TPU }\n{ original paragraph 0001h }\n");
    let rows = [row("X.PAS", Some(1), 100), row("X.TPU", Some(1), 100)];
    let (demote, notes) = demotion_plan(&rows, &BTreeSet::new(), "P.PAS", &files);
    assert!(demote.is_empty());
    assert_eq!(notes, ["X.PAS: 1 diffs (no row demote)", "X.TPU: 1 diffs (no row demote)"]);
    assert_eq!(rejected_source_unit(&REJECTION.replace("TPD0001", "X"), &files, "P.PAS"), None);

    // Retrying another paragraph may resolve both rows, but cannot simply drop them.
    for (retained, paired) in [(false, false), (true, false), (true, true)] {
        let mut attempt = 0;
        let result = verify_rounds("P.PAS", 2, |unsafe_units, _, first| {
            if !first {
                assert_eq!(unsafe_units, &BTreeSet::from([2]));
            }
            let mut bundle = units(&["TPD0002"]);
            if first || retained {
                bundle.sources.extend(files.sources.clone());
            } else {
                bundle.sources.extend(units(&["TPD0001"]).sources);
            }
            Ok(bundle)
        }, |files| {
            attempt += 1;
            let diff = Some(i64::from(attempt == 1));
            let mut rows = vec![row("TPD0002.PAS", diff, 100)];
            if attempt == 1 || retained { rows.push(row("X.PAS", diff, 100)); }
            if attempt == 1 || paired { rows.push(row("X.TPU", diff, 100)); }
            Ok(linked(files, rows))
        }, |_, _| None).unwrap();
        assert_eq!(result.report.verified, paired);
        if paired {
            assert!(result.report.escalated.is_empty());
        } else {
            assert!(result.report.escalated.starts_with(&notes));
            assert_eq!(result.report.escalated[2], if retained {
                "X.TPU: missing named-unit comparison after retry"
            } else {
                "X.PAS: lost TPU symbols from X.TPU at 0001h"
            });
        }
    }
}
