//! Terminal reports shared by standalone reconstruction and its tests.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

use indexmap::IndexMap;
use regex::Regex;
use sha2::{Digest, Sha256};

use crate::ledger::{
    doc_only_name, patch_tag_name, shadowed, stdlib_shim, system_layout_marker,
    tpu_source, tpu_symbols_source, unit_stock_marker, LedgerFile, LedgerRow,
};
use crate::reindent::{code_counts, CodeCounts};

const RESET: &str = "\x1b[0m";
const WHITE: &str = "\x1b[97m";
const DIM: &str = "\x1b[90m";
const RED: &str = "\x1b[38;2;255;0;0m";
const YELLOW: &str = "\x1b[38;2;255;255;0m";
const GREEN: &str = "\x1b[38;2;0;255;0m";
const CYAN: &str = "\x1b[38;2;0;255;255m";

fn paint(text: &str, color: &str) -> String {
    format!("{color}{text}{RESET}")
}

fn hue(degrees: f64) -> String {
    // Use the same HLS component calculation and ties-to-even rounding
    // as colorsys.hls_to_rgb with lightness 1/2 and saturation 1.
    let h = degrees.rem_euclid(360.0) / 360.0;
    let channel = |value: f64| {
        let value = value.rem_euclid(1.0);
        let level = if value < 1.0 / 6.0 {
            value * 6.0
        } else if value < 0.5 {
            1.0
        } else if value < 2.0 / 3.0 {
            (2.0 / 3.0 - value) * 6.0
        } else {
            0.0
        };
        (level * 255.0).round_ties_even() as u8
    };
    format!("\x1b[38;2;{};{};{}m", channel(h + 1.0 / 3.0), channel(h), channel(h - 1.0 / 3.0))
}

pub fn progress_dot(index: usize) -> String {
    paint(".", &hue((index % 12) as f64 * 30.0))
}

pub fn banner(filename: &str, color: bool) -> String {
    const BRAND: &str = "tpdecomp";
    if !color {
        return format!("{BRAND}: {filename}");
    }
    let mut brand = String::new();
    for (index, ch) in BRAND.char_indices() {
        brand.push_str(&paint(&ch.to_string(), &hue(360.0 * index as f64 / BRAND.len() as f64)));
    }
    format!("{brand}: {}", paint(filename, WHITE))
}

pub fn color_verbose(line: &str) -> String {
    static STAMP: OnceLock<Regex> = OnceLock::new();
    static NUMBER: OnceLock<Regex> = OnceLock::new();
    let pattern = STAMP.get_or_init(|| Regex::new(r"^(\[[^\]]*\])(.*)\z").unwrap());
    let probe = line.strip_suffix('\n').unwrap_or(line);
    let Some(parts) = pattern.captures(probe) else { return line.to_owned() };
    let mut output = paint(&parts[1], DIM);
    let rest = &parts[2];
    let mut detail = rest.trim_start_matches(' ');
    output.push_str(&rest[..rest.len() - detail.len()]);
    if let Some((subject, rest)) = detail.split_once(':') {
        output.push_str(&paint(&format!("{subject}:"), CYAN));
        detail = rest;
    }
    let numbers = NUMBER.get_or_init(|| Regex::new(r"\d+(?:\.\d+)?").unwrap());
    static WORD: OnceLock<Regex> = OnceLock::new();
    let word = WORD.get_or_init(|| Regex::new(r"^[\p{L}\p{N}_.]$").unwrap());
    let borders_word = |ch: char| word.is_match(ch.encode_utf8(&mut [0; 4]));
    let mut end = 0;
    for number in numbers.find_iter(detail) {
        if detail[..number.start()].chars().next_back().is_some_and(borders_word)
            || detail[number.end()..].chars().next().is_some_and(borders_word)
        {
            continue;
        }
        output.push_str(&detail[end..number.start()]);
        output.push_str(&paint(number.as_str(), YELLOW));
        end = number.end();
    }
    output.push_str(&detail[end..]);
    output
}

fn ratio(pascal: usize, asm: usize) -> String {
    let total = pascal + asm;
    let share = if total == 0 { 0.0 } else { 100.0 * pascal as f64 / total as f64 };
    // Reserve 100.0 for source with no assembly, even after rounding.
    let displayed = if asm == 0 { share } else { share.min(99.9) };
    format!("{displayed:.1}")
}

fn instruction_summary(provable: usize, likely: usize, unknown: usize) -> String {
    let total = provable + likely + unknown;
    if total == 0 { return String::new() }
    format!("  Assembly instructions: {total} ({provable} provable, {likely} likely, {unknown} unknown)")
}

pub fn unit_ratio(filename: &str, source: &str, has_object: bool, color: bool) -> String {
    let CodeCounts { pascal, asm, provable, likely, unknown } = code_counts(source);
    let instructions = instruction_summary(provable, likely, unknown);
    let share = ratio(pascal, asm);
    let marker = if has_object {
        doc_only_name(source).map_or_else(
            || " [PAS+OBJ]".to_owned(),
            |name| format!(" [PAS+OBJ == {name} equiv]"),
        )
    } else {
        String::new()
    };
    let (pascal, asm) = (pascal.to_string(), asm.to_string());
    let (filename, pascal, asm, share) = if color {
        (paint(filename, WHITE), paint(&pascal, YELLOW), paint(&asm, YELLOW), paint(&share, YELLOW))
    } else {
        (filename.to_owned(), pascal, asm, share)
    };
    format!("  {filename}: {pascal} pascal, {asm} asm ({share}% pas){marker}{instructions}\n")
}

pub fn byte_perfect(
    original: &[u8], rebuilt: &[u8], directory: Option<&Path>, color: bool, kind: &str,
) -> std::io::Result<String> {
    if let Some(directory) = directory {
        let source = Sha256::digest(original);
        let decomp = Sha256::digest(rebuilt);
        std::fs::write(directory.join("byte-perfect.txt"),
            format!("SHA256 {kind} source: {source:x}\nSHA256 {kind} decomp: {decomp:x}\n"))?;
    }
    let message = "Decompiled byte-perfect.";
    Ok(if color { paint(message, GREEN) + "\n" } else { format!("{message}\n") })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpanCount {
    pub converted: usize,
    pub total: usize,
    pub blocked: bool,
}

const HEADERS: [&str; 9] = [
    "file", "pas", "asm", "%pas", "size orig/link", "para", "diffs", "relocs", "spans",
];

struct TableRow {
    cells: [String; 9],
    marker: String,
    white: bool,
    cyan: bool,
    full: bool,
    grades: [Option<&'static str>; 9],
}

fn marker(files: &IndexMap<String, LedgerFile>, name: &str, source: Option<&str>) -> String {
    if let Some(stem) = name.strip_suffix(".TPU").filter(|_| matches!(files.get(name), Some(LedgerFile::Binary))) {
        let side = tpu_source(files, stem);
        if name == "SYSTEM.TPU"
            && side.contains("{ Symbol-only link to the recovered SYSTEM.TPU layout }")
        {
            return system_layout_marker(side);
        }
        if let Some(tag) = patch_tag_name(side) {
            return format!("[TPU == {tag} patch]");
        }
        return if side.contains("tpdecomp init-entry:") { "[TPU: init]" } else { "[TPU]" }.into();
    }
    if let Some((stem, source)) = name.strip_suffix(".PAS").zip(source) {
        if files.contains_key(&format!("{stem}.OBJ")) {
            return doc_only_name(source).map_or_else(
                || unit_stock_marker(source),
                |name| format!("[PAS+OBJ == {name} equiv]"),
            );
        }
        if tpu_symbols_source(source).is_some() {
            return "[symbol names from TPU]".into();
        }
    }
    String::new()
}

fn value(cell: Option<i64>) -> String {
    cell.map_or_else(|| "-".into(), |number| number.to_string())
}

fn pair(left: &str, right: &str, widths: [usize; 2]) -> String {
    format!("{left:>a$} / {right:>b$}", a = widths[0], b = widths[1])
}

fn grade(matches: bool) -> &'static str {
    if matches { GREEN } else { RED }
}

impl TableRow {
    fn new(
        files: &IndexMap<String, LedgerFile>, name: &str, row: Option<&LedgerRow>,
        spans: Option<&SpanCount>, pair_widths: [[usize; 2]; 3], totals: &mut CodeCounts,
    ) -> Self {
        let source = files.get(name).and_then(LedgerFile::source);
        let marker = marker(files, name, source);
        let shim = source.and_then(stdlib_shim);
        let white = shim.as_ref().is_some_and(|(_, demoted)| *demoted)
            || (name.eq_ignore_ascii_case("system") && row.is_some_and(|r| r.orig_size.is_none()));
        let cyan = name.ends_with(".TPU");
        let mut cells = std::array::from_fn(|_| "-".to_owned());
        let mut grades = [None; 9];
        cells[0] = name.to_owned();
        let object = marker.starts_with("[PAS+OBJ");
        let mut full = false;
        if let Some(source) = source.filter(|_| object) {
            // A wrapper only declares its OBJ, so a linked one has lifted
            // nothing. A documentary one adds no code to the link.
            if doc_only_name(source).is_none() {
                cells[1..4].clone_from_slice(&["0".into(), "0".into(), "0.0".into()]);
                grades[3] = Some(RED);
            }
        } else if let Some(source) = source {
            let CodeCounts { pascal, asm, provable, likely, unknown } = code_counts(source);
            totals.pascal += pascal;
            totals.asm += asm;
            totals.provable += provable;
            totals.likely += likely;
            totals.unknown += unknown;
            cells[1] = pascal.to_string();
            cells[2] = asm.to_string();
            cells[3] = ratio(pascal, asm);
            full = pascal > 0 && asm == 0;
            grades[3] = Some(if full {
                GREEN
            } else if pascal > 0 && unknown == 0 {
                YELLOW
            } else {
                RED
            });
            if full {
                grades[1..3].fill(Some(GREEN));
            }
        }
        if let Some(r) = row {
            cells[4] = pair(&value(r.orig_size), &value(r.linked_size), pair_widths[0]);
            cells[5] = r.linked_para.map_or_else(|| "-".into(), |para| format!("{para:04X}"));
            cells[6] = value(r.content_diffs);
            if r.orig_relocs.is_some() || r.new_relocs.is_some() {
                cells[7] = pair(&value(r.orig_relocs), &value(r.new_relocs), pair_widths[1]);
                grades[7] = Some(grade(r.orig_relocs == r.new_relocs));
            } else {
                cells[7] = format!("{:>width$}", "-", width = pair_widths[1].iter().sum::<usize>() + 3);
            }
            if let Some(size) = r.orig_size {
                grades[4] = Some(grade(Some(size) == r.linked_size));
            }
            grades[6] = r.content_diffs.map(|diffs| grade(diffs == 0));
            if shim.as_ref().is_some_and(|(name, _)| name == "System") {
                grades[7] = Some(grade(r.new_relocs == Some(0)));
            }
        }
        if let Some(hit) = spans {
            cells[8] = pair(&hit.converted.to_string(), &hit.total.to_string(), pair_widths[2]);
            grades[8] = if hit.blocked { Some(RED) } else if hit.converted == hit.total { Some(GREEN) } else { None };
        }
        Self { cells, marker, white, cyan, full, grades }
    }

    fn colors(&self, color: bool) -> ([Option<&'static str>; 9], Option<&'static str>) {
        if !color { return ([None; 9], None) }
        if self.white { return ([Some(WHITE); 9], Some(WHITE)) }
        if self.cyan { return ([Some(CYAN); 9], Some(CYAN)) }
        let mut colors = self.grades.map(|cell| cell.or(Some(YELLOW)));
        colors[0] = if self.grades[4..8].contains(&Some(RED)) {
            Some(RED)
        } else if self.full {
            Some(GREEN)
        } else {
            Some(YELLOW)
        };
        (colors, None)
    }
}

fn line(cells: [&str; 9], widths: [usize; 9], colors: [Option<&str>; 9]) -> String {
    let mut output = String::new();
    for (i, cell) in cells.into_iter().enumerate() {
        output.push_str("  ");
        let width = widths[i];
        let padded = if i == 0 { format!("{cell:<width$}") } else { format!("{cell:>width$}") };
        match colors[i] {
            Some(color) => output.push_str(&paint(&padded, color)),
            None => output.push_str(&padded),
        }
    }
    output
}

pub fn bundle_table(
    files: &IndexMap<String, LedgerFile>, rows: &[LedgerRow],
    census: &BTreeMap<String, SpanCount>, color: bool,
) -> String {
    let by_name: BTreeMap<_, _> = rows.iter().map(|row| (row.filename.as_str(), row)).collect();
    let mut names: Vec<_> = files.keys().map(String::as_str).filter(|name| {
        (name.ends_with(".PAS") && !shadowed(name, files))
            || (name.ends_with(".TPU") && !name.starts_with('_')
                && matches!(files.get(*name), Some(LedgerFile::Binary)))
    }).chain(rows.iter().map(|row| row.filename.as_str()).filter(|name| !files.contains_key(*name))).collect();
    names.sort_by_key(|&name| {
        let para = by_name.get(name).and_then(|row| row.linked_para);
        (para.is_none(), para, name)
    });
    let entries: Vec<_> = names.into_iter().map(|name| {
        let spans = census.get(name).or_else(|| name.strip_suffix(".TPU")
            .and_then(|stem| census.get(&format!("{stem}.PAS"))));
        (name, by_name.get(name).copied(), spans)
    }).collect();
    let mut pair_widths = [[0; 2]; 3];
    let mut total = LedgerRow {
        filename: "Total".into(), orig_size: None, linked_size: None, linked_para: None,
        content_diffs: None, orig_relocs: None, new_relocs: None,
    };
    let mut span_sum = None;
    for &(_, row, spans) in &entries {
        if let Some(r) = row {
            for (sum, n) in [
                (&mut total.orig_size, r.orig_size), (&mut total.linked_size, r.linked_size),
                (&mut total.content_diffs, r.content_diffs), (&mut total.orig_relocs, r.orig_relocs),
                (&mut total.new_relocs, r.new_relocs),
            ] {
                if let Some(n) = n { *sum.get_or_insert(0) += n; }
            }
        }
        if let Some(hit) = spans {
            let sum = span_sum.get_or_insert(SpanCount { converted: 0, total: 0, blocked: false });
            sum.converted += hit.converted;
            sum.total += hit.total;
            sum.blocked |= hit.blocked;
        }
    }
    // Sizes and counts are nonnegative, so the sums set the widths of
    // both sides of each slash, including when a sum gains a digit.
    pair_widths[0] = [total.orig_size, total.linked_size].map(|n| value(n).len());
    pair_widths[1] = [total.orig_relocs, total.new_relocs].map(|n| value(n).len());
    if let Some(hit) = span_sum {
        pair_widths[2] = [hit.converted, hit.total].map(|n| n.to_string().len());
    }
    let mut totals = CodeCounts::default();
    let mut rows: Vec<_> = entries.into_iter().map(|(name, row, spans)| {
        TableRow::new(files, name, row, spans, pair_widths, &mut totals)
    }).collect();
    if !rows.is_empty() {
        let link = total.orig_size.is_some() || total.linked_size.is_some()
            || total.orig_relocs.is_some() || total.new_relocs.is_some() || total.content_diffs.is_some();
        let mut sum = TableRow::new(files, "Total", link.then_some(&total), span_sum.as_ref(),
            pair_widths, &mut CodeCounts::default());
        sum.cells[1] = totals.pascal.to_string();
        sum.cells[2] = totals.asm.to_string();
        sum.cells[3] = ratio(totals.pascal, totals.asm);
        sum.full = totals.pascal > 0 && totals.asm == 0;
        if sum.full { sum.grades[1..4].fill(Some(GREEN)); }
        else if totals.unknown != 0 || totals.pascal == 0 { sum.grades[3] = Some(RED); }
        // Opposite size or relocation differences can cancel numerically.
        for i in [4, 6, 7, 8] {
            if rows.iter().any(|r| r.grades[i] == Some(RED)) { sum.grades[i] = Some(RED); }
        }
        rows.push(sum);
    }
    let mut widths = HEADERS.map(str::len);
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(&row.cells) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let mut output = line(HEADERS, widths, [None; 9]) + "\n";
    for (i, row) in rows.iter().enumerate() {
        if i + 1 == rows.len() { output.push('\n'); }
        let (colors, marker_color) = row.colors(color);
        output.push_str(&line(std::array::from_fn(|i| row.cells[i].as_str()), widths, colors));
        if !row.marker.is_empty() {
            output.push_str("  ");
            match marker_color {
                Some(color) => output.push_str(&paint(&row.marker, color)),
                None => output.push_str(&row.marker),
            }
        }
        output.push('\n');
    }
    if totals.provable + totals.likely + totals.unknown > 0 {
        output.push_str(&instruction_summary(totals.provable, totals.likely, totals.unknown));
        output.push('\n');
    }
    output
}

#[cfg(test)]
mod native_ledger_reporting {
    use super::*;
    use crate::ledger::build_ledger;
    use crate::mz::parse_mz_bytes;

    #[test]
    fn ledger_uses_tpu_row() {
        let raw = include_bytes!("../../corpus/OTCHLAN.EXE");
        let image = parse_mz_bytes(raw).unwrap();
        let side = concat!(
            "unit _Crt1;\n{ patch Crt.1 }\n{ original paragraph 1B4Ch }\ninterface\n",
            "procedure ClrScr; far;\n{$L _Crt1.OBJ}\nimplementation\n",
            "procedure ClrScr; external;\nbegin\n  P000D;\nend.\n",
        );
        let files = [
            ("OTCHLAN.PAS".into(), LedgerFile::Source("program Otchlan;\nuses Crt1;\nbegin\nend.\n".into())),
            ("_Crt1.PAS".into(), LedgerFile::Source(side.into())),
            ("_Crt1.OBJ".into(), LedgerFile::Binary),
            ("Crt1.TPU".into(), LedgerFile::Binary),
        ].into_iter().collect();
        assert!(shadowed("_Crt1.PAS", &files));
        let segments = [(image.cs, "Otchlan".into()), (0x1b4c, "Crt1".into())];
        let rows = build_ledger(&image, &image, &files, segments, []).unwrap();
        let by_name: BTreeMap<_, _> = rows.iter().map(|row| (row.filename.as_str(), row)).collect();
        assert_eq!(by_name.keys().copied().collect::<Vec<_>>(), ["Crt1.TPU", "OTCHLAN.PAS"]);
        let tpu = by_name["Crt1.TPU"];
        assert_eq!(tpu.linked_para, Some(0x1b4c));
        assert_eq!((tpu.orig_size, tpu.linked_size), (Some(1568), Some(1568)));
        assert_eq!(tpu.content_diffs, Some(0));
        assert_eq!(marker(&files, "Crt1.TPU", None), "[TPU == Crt.1 patch]");
        assert_eq!(marker(&files, "OTCHLAN.PAS", files["OTCHLAN.PAS"].source()), "");
        let table = bundle_table(&files, &rows, &Default::default(), false);
        assert!(table.lines().any(|line| line.trim_start().starts_with("Crt1.TPU")
            && line.ends_with("[TPU == Crt.1 patch]")));
        assert!(!table.contains("_Crt1.PAS"));
    }

    #[test]
    fn wrapper_stub_follows_its_wrapper() {
        let stub = "unit _TPDSYS;\ninterface\nprocedure TPDR1BAE;\n{$L _TPDSYS.OBJ}\nimplementation\n\
            procedure TPDR1BAE; external;\nend.\n";
        let wrapper = "unit _Crt;\n{ patch Crt.1 }\ninterface\n{$L _Crt.OBJ}\nimplementation\nuses _TPDSYS;\nend.\n";
        let mut files: IndexMap<_, _> = [
            ("_Crt.PAS".to_owned(), LedgerFile::Source(wrapper.into())),
            ("_TPDSYS.PAS".to_owned(), LedgerFile::Source(stub.into())),
            ("Crt.TPU".to_owned(), LedgerFile::Binary),
        ].into_iter().collect();
        assert!(shadowed("_TPDSYS.PAS", &files));
        files.insert("_TPD1B44.PAS".into(), LedgerFile::Source("unit _TPD1B44;\nuses _TPDSYS;\nend.\n".into()));
        assert!(!shadowed("_TPDSYS.PAS", &files));
        files.shift_remove("_TPD1B44.PAS");
        files.shift_remove("Crt.TPU");
        assert!(!shadowed("_TPDSYS.PAS", &files));
    }
}
