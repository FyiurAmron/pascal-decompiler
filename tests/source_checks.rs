//! Checks of the reconstructed sources, read from `tests/data` at run time.
//!
//! `source-checks.schema.json` describes the format. A changed expectation
//! needs an edit of the data only, and no build.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

use regex::Regex;
use serde::Deserialize;
use tpdecomp_rs::bundle_render::BundleFiles;
use tpdecomp_rs::exe_bundle::{
    reconstruct_exe_bundle, reconstruct_exe_bundle_with_policy, reconstruct_exe_bundle_without_ledger,
};
use tpdecomp_rs::reindent::code_ratio;
use tpdecomp_rs::toolchain::system_symbols_at;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[serde(rename = "$schema")]
    _schema: String,
    #[serde(default)]
    programs: Vec<String>,
    checks: Vec<Check>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
#[derive(Default)]
struct Check {
    name: String,
    #[serde(rename = "note")]
    _note: String,
    programs: Vec<String>,
    route: Route,
    source: Option<String>,
    within: Vec<Cut>,
    contains: Vec<String>,
    absent: Vec<String>,
    counts: BTreeMap<String, usize>,
    lines: Vec<String>,
    absent_lines: Vec<String>,
    line_counts: BTreeMap<String, usize>,
    lines_in_order: Vec<String>,
    patterns: Vec<String>,
    absent_patterns: Vec<String>,
    pattern_counts: BTreeMap<String, usize>,
    starts_with: Vec<String>,
    ends_with: Vec<String>,
    files: Vec<String>,
    absent_files: Vec<String>,
    spans: BTreeMap<String, usize>,
    gotos: Option<BTreeMap<String, usize>>,
    assembly: Option<BTreeMap<String, usize>>,
}

#[derive(Clone, Copy, Default, Deserialize, Eq, Hash, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Route {
    /// The project before any link, with the TPU files beside the program.
    #[default]
    Unlinked,
    /// The same without the TPU files.
    WithoutSiblings,
    /// The attempt that shares the constants in front of the variables.
    PrefixTrial,
    /// An explicit default policy.
    DefaultPolicy,
    /// The project of the command line, with its link record.
    Ledger,
}

/// One step that narrows a source. The marker itself is left out.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Cut {
    After(String),
    Before(String),
    AfterLast(String),
    BeforeLast(String),
}

fn cut<'a>(text: &'a str, step: &Cut) -> Option<&'a str> {
    match step {
        Cut::After(at) => text.split_once(at.as_str()).map(|(_, rest)| rest),
        Cut::Before(at) => text.split_once(at.as_str()).map(|(rest, _)| rest),
        Cut::AfterLast(at) => text.rsplit_once(at.as_str()).map(|(_, rest)| rest),
        Cut::BeforeLast(at) => text.rsplit_once(at.as_str()).map(|(rest, _)| rest),
    }
}

fn reconstruct(program: &str, route: Route) -> Result<BundleFiles, String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = root.join(program);
    let raw = fs::read(&path).map_err(|error| error.to_string())?;
    let symbols = system_symbols_at(root);
    let symbols = symbols.as_ref();
    match route {
        Route::Unlinked | Route::PrefixTrial => reconstruct_exe_bundle_without_ledger(&raw, &path, root, symbols),
        Route::WithoutSiblings => {
            reconstruct_exe_bundle_without_ledger(&raw, Path::new(path.file_name().unwrap()), root, symbols)
        }
        Route::DefaultPolicy => reconstruct_exe_bundle_with_policy(
            &raw, &path, root, symbols, Some(&Default::default()), &Default::default(),
        ),
        Route::Ledger => reconstruct_exe_bundle(&raw, &path, root, symbols),
    }
}

/// The values of all sources that are not zero.
fn nonzero(files: &BundleFiles, value: impl Fn(&str) -> usize) -> BTreeMap<String, usize> {
    files.sources.iter().map(|(name, text)| (name.clone(), value(text))).filter(|(_, count)| *count != 0).collect()
}

impl Check {
    fn run(&self, files: &BundleFiles, fail: &mut dyn FnMut(String)) {
        let exists = |name: &String| files.sources.contains_key(name) || files.binaries.contains_key(name);
        self.files.iter().filter(|name| !exists(name)).for_each(|name| fail(format!("no file {name}")));
        self.absent_files.iter().filter(|name| exists(name)).for_each(|name| fail(format!("unexpected file {name}")));
        for (name, &total) in &self.spans {
            match files.span_counts.get(name) {
                Some(count) if (count.converted, count.total, count.blocked) == (total as _, total as _, false) => {}
                count => fail(format!("{name}: {count:?}, expected {total} converted procedures")),
            }
        }
        if let Some(expected) = &self.gotos {
            let goto = Regex::new(r"\bgoto Lbl[0-9A-F]{4}\b").unwrap();
            let actual = nonzero(files, |text| goto.find_iter(text).count());
            if actual != *expected { fail(format!("gotos {actual:?}, expected {expected:?}")); }
        }
        if let Some(expected) = &self.assembly {
            let actual = nonzero(files, |text| code_ratio(text).1);
            if actual != *expected { fail(format!("assembly lines {actual:?}, expected {expected:?}")); }
        }
        let Some(source) = &self.source else { return };
        if source == "*" {
            for (name, text) in &files.sources { self.text(name, text, fail); }
        } else if let Some(text) = files.sources.get(source) {
            self.text(source, text, fail);
        } else {
            fail(format!("no source {source}"));
        }
    }

    fn text(&self, file: &str, mut text: &str, fail: &mut dyn FnMut(String)) {
        for step in &self.within {
            let Some(rest) = cut(text, step) else {
                let (Cut::After(at) | Cut::Before(at) | Cut::AfterLast(at) | Cut::BeforeLast(at)) = step;
                return fail(format!("{file}: no {at:?} to cut at"));
            };
            text = rest;
        }
        let regex = |pattern: &String| Regex::new(pattern).unwrap();
        let count = |line: &str| text.lines().filter(|text| text.trim() == line).count();
        let mut expect = |ok: bool, kind: &str, item: &str| {
            if !ok { fail(format!("{file}: {kind} {item:?}")); }
        };
        for item in &self.contains { expect(text.contains(item), "missing", item); }
        for item in &self.absent { expect(!text.contains(item), "unexpected", item); }
        for item in &self.lines { expect(count(item) != 0, "missing line", item); }
        for item in &self.absent_lines { expect(count(item) == 0, "unexpected line", item); }
        for item in &self.patterns { expect(regex(item).is_match(text), "no match of", item); }
        for item in &self.absent_patterns { expect(!regex(item).is_match(text), "unexpected match of", item); }
        for item in &self.starts_with { expect(text.starts_with(item), "does not start with", item); }
        for item in &self.ends_with { expect(text.trim_end().ends_with(item.trim_end()), "does not end with", item); }
        let mut lines = text.lines().map(str::trim);
        for item in &self.lines_in_order { expect(lines.any(|line| line == item), "missing line in order", item); }
        let mut number = |actual: usize, expected: usize, item: &str| {
            expect(actual == expected, &format!("{actual} instead of {expected} times"), item);
        };
        for (item, &expected) in &self.counts { number(text.matches(item).count(), expected, item); }
        for (item, &expected) in &self.line_counts { number(count(item), expected, item); }
        for (item, &expected) in &self.pattern_counts { number(regex(item).find_iter(text).count(), expected, item); }
    }
}

fn run(name: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data").join(name);
    let document: Document = serde_json::from_slice(&fs::read(&path).unwrap())
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let mut projects = HashMap::new();
    let mut failures = Vec::new();
    for check in &document.checks {
        let programs = if check.programs.is_empty() { &document.programs } else { &check.programs };
        assert!(!programs.is_empty(), "{}: no program", check.name);
        for program in programs {
            let mut fail = |text: String| failures.push(format!("{} ({program}): {text}", check.name));
            // Both routes read one reconstruction.
            let route = if check.route == Route::PrefixTrial { Route::Unlinked } else { check.route };
            match projects.entry((program, route)).or_insert_with(|| reconstruct(program, route)) {
                Err(error) => fail(error.clone()),
                Ok(files) if check.route == Route::PrefixTrial => match &files.low_prefix_trial {
                    Some(trial) => check.run(trial, &mut fail),
                    None => fail("no prefix trial".into()),
                },
                Ok(files) => check.run(files, &mut fail),
            }
        }
    }
    assert!(failures.is_empty(), "{name}: {} failed:\n{}", failures.len(), failures.join("\n"));
}

macro_rules! documents {
    ($($name:ident)*) => {
        $(#[test] fn $name() { run(concat!(stringify!($name), ".json")); })*
        const DOCUMENTS: &[&str] = &[$(concat!(stringify!($name), ".json")),*];
    };
}

documents! { digiwarr otchlan_cracked synthetic }

const SCHEMA: &str = "source-checks.schema.json";

#[test]
fn every_document_runs_and_follows_the_schema() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
    let read = |name: &str| -> serde_json::Value {
        serde_json::from_slice(&fs::read(folder.join(name)).unwrap()).unwrap()
    };
    let fields = &read(SCHEMA)["$defs"]["check"]["properties"];
    for entry in fs::read_dir(&folder).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if name == SCHEMA || read(&name)["$schema"] != SCHEMA { continue; }
        assert!(DOCUMENTS.contains(&name.as_str()), "{name} is not in `documents!`");
        for check in read(&name)["checks"].as_array().unwrap() {
            for field in check.as_object().unwrap().keys() {
                assert!(fields.get(field).is_some(), "{name}: the schema lacks {field}");
            }
        }
    }
}

/// Each kind of expectation has to be able to fail.
#[test]
fn a_wrong_expectation_is_reported() {
    let mut files = BundleFiles::default();
    files.sources.insert("A.PAS".into(), "begin\n  B := 1;\n  C := 2;\n  goto Lbl0001;\nend.\n".into());
    let failures = |fields: &str| {
        let check: Check = serde_json::from_str(&format!(r#"{{"name": "x", "source": "A.PAS", {fields}}}"#)).unwrap();
        let mut failures = 0;
        check.run(&files, &mut |_| failures += 1);
        failures
    };
    for (right, wrong) in [
        (r#""contains": ["B := 1"]"#, r#""contains": ["B := 2"]"#),
        (r#""absent": ["B := 2"]"#, r#""absent": ["B := 1"]"#),
        (r#""counts": {":=": 2}"#, r#""counts": {":=": 1}"#),
        (r#""lines": ["B := 1;"]"#, r#""lines": ["B := 1"]"#),
        (r#""absent_lines": ["B := 1"]"#, r#""absent_lines": ["B := 1;"]"#),
        (r#""line_counts": {"C := 2;": 1}"#, r#""line_counts": {"C := 2;": 2}"#),
        (r#""lines_in_order": ["B := 1;", "C := 2;"]"#, r#""lines_in_order": ["C := 2;", "B := 1;"]"#),
        (r#""patterns": [": \\w|\\d;"]"#, r#""patterns": ["^C"]"#),
        (r#""absent_patterns": ["^C"]"#, r#""absent_patterns": ["\\d;"]"#),
        (r#""pattern_counts": {"\\d;": 3}"#, r#""pattern_counts": {"\\d;": 2}"#),
        (r#""starts_with": ["begin"]"#, r#""starts_with": ["end"]"#),
        (r#""ends_with": ["end."]"#, r#""ends_with": ["end"]"#),
        (r#""files": ["A.PAS"]"#, r#""files": ["B.PAS"]"#),
        (r#""absent_files": ["B.PAS"]"#, r#""absent_files": ["A.PAS"]"#),
        (r#""gotos": {"A.PAS": 1}"#, r#""gotos": {}"#),
        (r#""assembly": {}"#, r#""assembly": {"A.PAS": 1}"#),
        (r#""within": [{"after": "B"}], "absent": ["B"]"#, r#""within": [{"after": "Z"}]"#),
        (r#""within": [{"before": "C"}], "absent": ["C"]"#, r#""spans": {"A.PAS": 1}"#),
    ] {
        assert_eq!(failures(right), 0, "{right}");
        assert_eq!(failures(wrong), 1, "{wrong}");
    }
}
