use std::collections::HashSet;
use std::path::Path;

use sha2::{Digest, Sha256};
use tpdecomp_rs::ledger::{LedgerFile, LedgerRow};
use tpdecomp_rs::report::{self, SpanCount};

#[path = "support/fixture_value.rs"]
#[allow(dead_code)]
mod fixture_value;
use fixture_value as fv;
use tpdecomp_rs::span::Val;

fn table_case(name: &str) {
    let fixtures = include_str!("fixtures/report-tables.txt");
    let mut count = 0;
    for line in fixtures.lines().filter_map(|line| line.strip_prefix(name)?.strip_prefix('\t')) {
        let record: Vec<u8> = fv::from(fv::parse(line));
        let (files, rows, color, census, expected): (Val, Val, bool, Val, String) =
            fv::from(fv::parse(std::str::from_utf8(&record).unwrap()));
        let files = fv::from::<Vec<(String, Val)>>(files).into_iter().map(|(name, file)| {
            let file = match file {
                Val::Str(source) => LedgerFile::Source(source),
                Val::Bytes(_) => LedgerFile::Binary,
                file => panic!("unexpected bundle input: {file:?}"),
            };
            (name, file)
        }).collect();
        let rows: Vec<LedgerRow> = fv::from::<Vec<Val>>(rows).into_iter().map(|row| {
            let (filename, orig_size, linked_size, linked_para, content_diffs, orig_relocs, new_relocs) =
                fv::from::<(String, Option<i64>, Option<i64>, Option<i64>, Option<i64>, Option<i64>, Option<i64>)>(row);
            LedgerRow { filename, orig_size, linked_size, linked_para, content_diffs, orig_relocs, new_relocs }
        }).collect();
        let census = fv::from::<Vec<(String, i64, i64, bool)>>(census).into_iter()
            .map(|(name, converted, total, blocked)| {
                (name, SpanCount {
                    converted: usize::try_from(converted).unwrap(),
                    total: usize::try_from(total).unwrap(),
                    blocked,
                })
            }).collect();
        let table = report::bundle_table(&files, &rows, &census, color);
        assert_eq!(table, expected, "{name} input {count}");
        count += 1;
    }
    assert_eq!(count, match name {
        "bundle_table_cells_and_markers" | "bundle_table_blocked_spans_show_red" => 2,
        _ => 1,
    });
}

#[test]
fn weighted_total_preserves_cancelled_mismatches() {
    let files = [
        ("A.PAS".into(), LedgerFile::Source("begin\nend.".into())),
        ("B.PAS".into(), LedgerFile::Source("begin\nasm\nnop\nend;\nend.".into())),
    ].into_iter().collect();
    let rows = [("A.PAS", 10, 12), ("B.PAS", 12, 10)].map(|(name, a, b)| LedgerRow {
        filename: name.into(), orig_size: Some(a), linked_size: Some(b), linked_para: None,
        content_diffs: Some(1), orig_relocs: Some(2), new_relocs: Some(2),
    });
    let census = ["A.PAS", "B.PAS"].map(|name| (name.into(),
        SpanCount { converted: 3, total: 4, blocked: false })).into_iter().collect();
    let table = report::bundle_table(&files, &rows, &census, false);
    let total = table.split_once("\n\n").unwrap().1.lines().next().unwrap();
    assert_eq!(total.split_whitespace().collect::<Vec<_>>(),
        ["Total", "4", "3", "57.1", "22", "/", "22", "-", "2", "4", "/", "4", "6", "/", "8"]);
    let color = report::bundle_table(&files, &rows, &census, true);
    assert!(color.contains("\x1b[38;2;255;0;0m       22 / 22\x1b[0m"));
}

#[test]
fn bundle_table_filename_grades_cells_and_source() {
    table_case("bundle_table_filename_grades_cells_and_source");
}

#[test]
fn bundle_table_paints_tpu_rows_cyan() {
    table_case("bundle_table_paints_tpu_rows_cyan");
}

#[test]
fn bundle_table_grades_stdlib_shims() {
    table_case("bundle_table_grades_stdlib_shims");
}

#[test]
fn bundle_table_marks_classified_mixed_pas_yellow() {
    table_case("bundle_table_marks_classified_mixed_pas_yellow");
}

#[test]
fn classified_mixed_percentage_is_yellow_per_file() {
    let files = [
        ("A.PAS".into(), LedgerFile::Source("begin\nasm\nnop { no known lifting exists }\nend;\nend.".into())),
        ("B.PAS".into(), LedgerFile::Source("begin\nasm\nmov ax, bx\nend;\nend.".into())),
        ("C.PAS".into(), LedgerFile::Source("begin\nend.".into())),
        ("D.PAS".into(), LedgerFile::Source("X := 1;\n".repeat(7000)
            + "asm\nin al, dx { likely machine code: repeated port read for delay }\nend;\n")),
    ].into_iter().collect();
    let table = report::bundle_table(&files, &[], &Default::default(), true);
    for (name, rgb, share) in [
        ("A.PAS", "255;255;0", " 40.0"), ("B.PAS", "255;0;0", " 40.0"),
        ("C.PAS", "0;255;0", "100.0"), ("D.PAS", "255;255;0", " 99.9"),
    ] {
        let row = table.lines().find(|line| line.contains(name)).unwrap();
        assert!(row.contains(&format!("\x1b[38;2;{rgb}m{share}\x1b[0m")), "{row:?}");
    }
    assert!(table.contains("1 provable, 1 likely, 1 unknown"));
    let LedgerFile::Source(mixed) = &files["D.PAS"] else { unreachable!() };
    assert!(report::unit_ratio("D.PAS", mixed, false, false).contains("(99.9% pas)"));
}

#[test]
fn bundle_table_cells_and_markers() {
    table_case("bundle_table_cells_and_markers");
}

#[test]
fn bundle_table_blocked_spans_show_red() {
    table_case("bundle_table_blocked_spans_show_red");
}

#[test]
fn bundle_table_link_colors() {
    table_case("bundle_table_link_colors");
}

#[test]
fn bundle_table_full_pas_goes_green() {
    table_case("bundle_table_full_pas_goes_green");
}

#[test]
fn bundle_table_zero_asm_paints_counts_green() {
    table_case("bundle_table_zero_asm_paints_counts_green");
}

#[test]
fn bundle_table_orders_rows_by_linked_paragraph() {
    table_case("bundle_table_orders_rows_by_linked_paragraph");
}

#[test]
fn dots_shift_hue_thirty_degrees() {
    for (index, rgb) in [(0, "255;0;0"), (4, "0;255;0"), (8, "0;0;255"), (2, "255;255;0")] {
        assert_eq!(report::progress_dot(index), format!("\x1b[38;2;{rgb}m.\x1b[0m"));
    }
    let dots: Vec<_> = (0..13).map(report::progress_dot).collect();
    assert_eq!(dots[..12].iter().collect::<HashSet<_>>().len(), 12);
    assert_eq!(dots[12], dots[0]);
}

#[test]
fn color_verbose_paints_whole_subject() {
    let cyan = |text: &str| format!("\x1b[38;2;0;255;255m{text}\x1b[0m");
    let line = report::color_verbose("[   5.4s] var carve: main block");
    assert!(line.contains(&cyan("var carve:")));
    assert!(!line.replace(&cyan("var carve:"), "").contains("var carve:"));
    let sub = report::color_verbose("[   0.9s]   var model: sweeping layouts");
    assert!(sub.contains(&cyan("var model:")));
    assert!(sub.contains("]\x1b[0m   \x1b["));
    assert!(report::color_verbose("[   5.7s] groups:").contains(&cyan("groups:")));
}

#[test]
fn banner_rainbows_brand_and_whitens_filename() {
    let banner = report::banner("BOMBKI.EXE", true);
    let (brand, filename) = banner.split_once(": ").unwrap();
    assert!(brand.starts_with("\x1b[38;2;255;0;0mt\x1b[0m"));
    assert_eq!(brand.matches("\x1b[38;2;").count(), 8);
    assert!(brand.ends_with("p\x1b[0m"));
    assert_eq!(filename, "\x1b[97mBOMBKI.EXE\x1b[0m");
}

#[test]
fn verbose_line_paints_time_step_numbers() {
    let line = report::color_verbose("[   0.4s] analyse: 45263 pre-entry bytes");
    assert!(line.starts_with("\x1b[90m[   0.4s]\x1b[0m"));
    assert!(line.contains("\x1b[38;2;0;255;255manalyse:\x1b[0m"));
    assert!(line.contains("\x1b[38;2;255;255;0m45263\x1b[0m"));
    assert_eq!(report::color_verbose("[   0.0s] x: 0x1A and v1.2"),
        "\x1b[90m[   0.0s]\x1b[0m \x1b[38;2;0;255;255mx:\x1b[0m 0x1A and v1.2");
}

#[test]
fn report_ratio_paints_file_and_numbers() {
    let report = report::unit_ratio("U.PAS", "unit U;\ninterface\nbegin\n  asm\n  end;\nend.\n", false, true);
    assert!(report.contains("\x1b[97mU.PAS\x1b[0m"));
    assert_eq!(report.matches("\x1b[38;2;255;255;0m").count(), 3);
    assert!(!report::unit_ratio("U.PAS", "unit U;\nbegin\nend.\n", false, false).contains("\x1b["));
}

#[test]
fn byte_perfect_report_green_message() {
    let tmp = Path::new(env!("CARGO_MANIFEST_DIR")).join("build/tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let dir = tmp.join(format!("native-report-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let data: Vec<_> = b"MZ".iter().copied().chain(0..64).collect();
    let green = report::byte_perfect(&data, &data, Some(&dir), true, "EXE").unwrap();
    let record = std::fs::read_to_string(dir.join("byte-perfect.txt")).unwrap();
    let plain = report::byte_perfect(&data, &data, Some(&dir), false, "EXE").unwrap();
    std::fs::remove_file(dir.join("byte-perfect.txt")).unwrap();
    std::fs::remove_dir(dir).unwrap();
    assert_eq!(green, "\x1b[38;2;0;255;0mDecompiled byte-perfect.\x1b[0m\n");
    assert!(!green.contains("SHA256"));
    let digest = Sha256::digest(&data);
    assert_eq!(record, format!("SHA256 EXE source: {digest:x}\nSHA256 EXE decomp: {digest:x}\n"));
    assert_eq!(plain, "Decompiled byte-perfect.\n");
}
