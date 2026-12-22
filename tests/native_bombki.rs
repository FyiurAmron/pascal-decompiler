#![cfg(not(feature = "python"))]

fn bombki_tpu_line_tables(raw: &[u8]) -> (i64, Vec<tpdecomp_rs::tpulines::ProcLines>) {
    use tpdecomp_rs::tpu_layout::{read_tpu, TpuVersion};
    let unit = read_tpu(raw, TpuVersion::Tp70).unwrap();
    tpdecomp_rs::tpulines::decode_tpu_tables(&unit, raw).unwrap()
}

#[test]
fn decode_monstra_table_exact() {
    let (total, records) = bombki_tpu_line_tables(include_bytes!("../corpus/BOMBKI/MONSTRA.TPU"));
    assert_eq!(total, 53);
    assert_eq!(records.len(), 1);
    let r = &records[0];
    assert_eq!((r.a, r.c, r.eoff, r.begin, r.nlines, r.prologue), (726, 9, 555, 10, 42, 10));
    let entries = [&[5, 6][..], &[28; 14], &[0], &[9; 20], &[28, 12, 5]].concat();
    assert_eq!(r.entries, entries);
}

#[test]
fn decode_przedm_two_byte_sizes() {
    let (total, records) = bombki_tpu_line_tables(include_bytes!("../corpus/BOMBKI/PRZEDM.TPU"));
    assert_eq!(total, 1575);
    assert_eq!(records.len(), 34);
    let por = records.iter().find(|r| r.c == 384).unwrap();
    assert_eq!((por.begin, por.nlines), (385, 88));
    assert_eq!(por.entries.len(), 86);
    assert_eq!(por.entries[16], 176);
    assert_eq!(por.entries[23], 259);
    assert_eq!(por.entries[47], 236);
    assert_eq!(por.entries[54], 139);
    assert_eq!(por.entries.iter().max(), Some(&259));
}

#[test]
fn decode_covers_begin_plus_one_to_end_minus_one() {
    for (name, raw) in [
        ("MONSTRA", include_bytes!("../corpus/BOMBKI/MONSTRA.TPU").as_slice()),
        ("PRZEDM", include_bytes!("../corpus/BOMBKI/PRZEDM.TPU").as_slice()),
        ("SWIAT", include_bytes!("../corpus/BOMBKI/SWIAT.TPU").as_slice()),
    ] {
        let (_, records) = bombki_tpu_line_tables(raw);
        assert!(!records.is_empty(), "{name}");
        for r in records {
            assert_eq!(r.entries.len() as i64, r.nlines - 2, "{name}:{}", r.c);
        }
    }
}

#[test]
fn chain_smierc_island() {
    use tpdecomp_rs::s1a::{long_expr_chain, LongDst, LongNode};
    use tpdecomp_rs::s6::disassemble_rs;

    let hex = "a0de00988bf0d1e0d1e001f0995250b83200509a4751510931d28bc88bdaa156002dfa009903c113d3595b2bc11bd3a35600";
    let raw: Vec<_> = (0..hex.len()).step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
    let insns = disassemble_rs(&raw, 0xB89, &Default::default());
    let (dst, tree, size) = long_expr_chain(
        &insns, 0, &[(0x5147, "random_limit".into())].into(), None,
    ).unwrap();
    assert!(matches!(dst, LongDst::Global(0x56)));
    assert_eq!(size as usize, raw.len());
    let LongNode::Bin(op, left, right) = tree else { panic!("expected subtraction") };
    assert_eq!(op, "-");
    let LongNode::Bin(op, mem, random) = *left else { panic!("expected addition") };
    assert_eq!(op, "+");
    assert!(matches!(*mem, LongNode::Mem(0x56, ref op, 250, ref width) if op == "-" && width == "cwd"));
    assert!(matches!(*random, LongNode::Random(ref kind, 50, 0, 0, 0) if kind == "imm"));
    assert!(matches!(*right, LongNode::ByteProd(0xDE, 5, true)));
}

const RAW: &[u8] = include_bytes!("../corpus/BOMBKI/BOMBKI.EXE");
const SWIAT: &[u8] = include_bytes!("../corpus/BOMBKI/SWIAT.TPU");
const MONSTRA: &[u8] = include_bytes!("../corpus/BOMBKI/MONSTRA.TPU");
const PRZEDM: &[u8] = include_bytes!("../corpus/BOMBKI/PRZEDM.TPU");

#[test]
fn object_census_keeps_conversions_after_declined_shells() {
    use std::path::Path;
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_without_ledger;
    use tpdecomp_rs::report::SpanCount;

    // Change the first and third epilogues to LEAVE. The other ten
    // procedures still vote for {$G-}. The Python census records both
    // declines, and keeps the intervening and later procedures in Pascal.
    let mut raw = RAW.to_vec();
    let header = usize::from(u16::from_le_bytes([raw[8], raw[9]]));
    for end in [0x435, 0xC95] {
        let at = (header + 0x0F5D) * 16 + end - 2;
        assert_eq!(&raw[at..at + 2], b"\x5d\xcb");
        raw[at] = 0xc9;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let files = reconstruct_exe_bundle_without_ledger(&raw, Path::new("BOMBKI.EXE"), root, None).unwrap();
    assert_eq!(files.span_counts["TPD0F5D.PAS"], SpanCount { converted: 10, total: 12, blocked: true });
    assert!(files.binaries.contains_key("TPD0F5D.OBJ"));
    let (active, audit) = files.sources["TPD0F5D.PAS"].split_once("end.\n").unwrap();
    assert!(active.contains("{$L TPD0F5D.OBJ}"));
    assert!(!active.contains("WriteLn("));
    assert!(audit.starts_with("{ Partial reconstruction: 10/12 spans convert (first gate: g-mixed)"));
    assert!(audit.contains("WriteLn('TU ZACZYNA SIE GRE');"));
    assert!(audit.contains("if G01D6 <> 4 then Exit;"));
    assert_eq!(audit.matches('{').count(), 2);
    assert_eq!(audit.matches('}').count(), 2);
}

#[test]
fn bundle_progress_callback_reports_kinds() {
    use std::path::Path;
    use tpdecomp_rs::exe_bundle::{reconstruct_exe_bundle, reconstruct_exe_bundle_with_progress};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = Path::new("BOMBKI.EXE");
    let first = reconstruct_exe_bundle(RAW, path, root, None).unwrap();
    let mut seen = Vec::new();
    let second = reconstruct_exe_bundle_with_progress(RAW, path, root, None, &mut |line| {
        seen.push(line.to_owned());
    }).unwrap();
    assert_eq!(first.sources, second.sources);
    assert_eq!(first.binaries, second.binaries);
    let bundle = seen.iter().find(|line| line.starts_with("bundle: ")).unwrap();
    assert!(bundle.contains("unit"));
    let mut lead = None;
    for line in &seen {
        let (subject, _) = line.trim_start().split_once(':').unwrap();
        if line.starts_with(' ') {
            assert_eq!(Some(subject), lead);
        } else {
            lead = Some(subject);
        }
    }
    assert_eq!(seen.iter().filter(|line| *line == "analyse: disassembling main code segment").count(), 1);
}

#[test]
fn tpu_names_apply_to_bombki_bundle() {
    let plain = &bombki_default_bundle(false).sources;
    assert!(plain.contains_key("TPD129D.PAS"));
    let bundle = bombki_default_bundle(true);
    let named = &bundle.sources;
    assert!(named.contains_key("PRZEDM.PAS") && !named.contains_key("TPD129D.PAS"));
    assert!(named.contains_key("MONSTRA.PAS") && named.contains_key("SWIAT.PAS"));
    assert!(named["BOMBKI.PAS"].contains("uses Crt, MONSTRA, PRZEDM, SWIAT;"));
    assert!(named["BOMBKI.PAS"].contains("  if POZIOM = 10 then\n    WriteLn('JESTES NA DZIESIATYM LEVELU"));
    assert!(named.values().all(|source| source.lines().all(|line| line.chars().count() <= 127)));
    let census = &bundle.span_counts;
    assert!(census.contains_key("PRZEDM.PAS"));
    assert!(!census.contains_key("TPD129D.PAS"));
    for (name, paragraph) in [("PRZEDM", "129D"), ("MONSTRA", "1BC4"), ("SWIAT", "0F5D")] {
        let source = &named[&format!("{name}.PAS")];
        let origin = format!("{{ original paragraph {paragraph}h }}");
        assert!(source.lines().next().unwrap().starts_with(&format!("unit {name}; {origin}")));
        assert!(source.contains(&origin));
    }
    let przedm = &named["PRZEDM.PAS"];
    let monstra = &named["MONSTRA.PAS"];
    let main = &named["BOMBKI.PAS"];
    assert!(przedm.lines().next().unwrap().contains("{ TPU symbols from PRZEDM.TPU }"));
    assert!(!main.contains("TPU symbols"));
    let has_name = |source: &str, name: &str| {
        regex::Regex::new(&format!(r"\b{name}\b")).unwrap().is_match(source)
    };
    for (source, present, absent) in [
        (przedm, &["unit PRZEDM;", "procedure TRAIN;", "var MMIECZ, MIECHO2", "var wpisz: string;",
                   ", DUNQ: ShortInt;"][..],
            &["P07B5", "procedure SMIERC", "G0564", "F0364", "B0262"][..]),
        (monstra, &["unit MONSTRA;", "procedure WSTEP;", "var SILNY: Integer;"][..], &["G0664"][..]),
        (main, &["PRZEDM"][..], &["TPD129D", "G0664", "G067C"][..]),
    ] {
        for item in present {
            assert!(source.contains(item), "{item}");
        }
        for item in absent {
            assert!(!source.contains(item), "{item}");
        }
    }
    for name in ["PIESEK", "GRUBAS"] {
        assert!(has_name(monstra, name), "{name}");
        assert!(has_name(main, name), "{name}");
    }
    for name in ["JAKABRON", "JAKATAR"] {
        assert!(has_name(przedm, name), "{name}");
    }
}

#[test]
fn tpu_units_match_bombki_segments() {
    use std::path::Path;
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::tpu_match::match_tpu_units;

    let image = parse_mz_bytes(RAW).unwrap();
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus/BOMBKI");
    let units = [(0x0f5d, 13312), (0x129d, 37488), (0x1bc4, 1200)].into_iter()
        .map(|(paragraph, size)| (paragraph, (paragraph * 16, paragraph * 16 + size))).collect();
    let matches = match_tpu_units(&image.image, &image.reloc_linear(), &units, &directory);
    let monstra = &matches[&0x1bc4];
    let swiat = &matches[&0x0f5d];
    let przedm = &matches[&0x129d];
    assert_eq!(monstra.unit.code.name, "MONSTRA");
    assert_eq!(swiat.unit.code.name, "SWIAT");
    assert_eq!(przedm.unit.code.name, "PRZEDM");
    assert_eq!(monstra.coverage, 1.0);
    assert_eq!(swiat.coverage, 1.0);
    assert!(przedm.coverage > 0.98);
    assert!(!przedm.hits.contains_key(&3));
    assert_eq!(przedm.hits.len(), 33);
    assert_eq!(przedm.unit.data_symbols.variables.len(), 129);
    assert_eq!(monstra.unit.data_symbols.variables.len(), 21);
    assert!(swiat.unit.data_symbols.variables.is_empty());
    let variables = &przedm.unit.data_symbols.variables;
    let get = |name| variables.iter().find(|var| var.name == name).unwrap();
    assert_eq!((get("DUNQ").size, get("DUNQ").kind.as_str()), (1, "ShortInt"));
    assert_eq!((get("plik").size, get("plik").kind.as_str()), (256, "Text"));
    assert_eq!(get("JAKABRON").size, 256);
}

#[test]
fn monstram_monstra_is_bombki_monstra_bytes() {
    use std::path::Path;
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::tpu_match::match_tpu_units;

    let image = parse_mz_bytes(include_bytes!("../corpus/BOMBKI/MONSTRAM.EXE")).unwrap();
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus/BOMBKI");
    let units = [(3, (48, 48 + 1200))].into();
    let matches = match_tpu_units(&image.image, &image.reloc_linear(), &units, &directory);
    assert_eq!(matches[&3].unit.code.name, "MONSTRA");
    assert_eq!(matches[&3].coverage, 1.0);
}

#[test]
fn scan_stock_windows_empty_for_stock_crt() {
    use std::path::Path;
    use tpdecomp_rs::exe::{decode_main, qualify_segments, unit_init_entries, SegmentKind};
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::stock_catalog::StockCatalog;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let image = parse_mz_bytes(RAW).unwrap();
    let main = decode_main(&image);
    let libraries = tpdecomp_rs::toolchain::bundled_tpls_at(root).unwrap();
    let catalog = StockCatalog::discover(root);
    let segments = qualify_segments(&image, main.system_segment, &libraries);
    let inits = unit_init_entries(&main.instructions);
    let mut anchors = 0;
    for segment in segments.into_iter().filter(|segment| segment.kind == SegmentKind::Unit) {
        let start = segment.paragraph as usize * 16;
        let end = (start + segment.size as usize).min(image.image.len());
        let init = inits.get(&segment.paragraph).copied();
        let matched = catalog.match_segment(&image, segment.paragraph, segment.size, init).unwrap();
        anchors += matched.code.len() + matched.initializers.len();
        let relocs = image.relocs.iter().filter_map(|&(holder, offset)| {
            (holder == segment.paragraph).then_some(offset as usize)
        }).collect();
        let windows = catalog.match_windows(&image.image[start..end], &relocs, init.map(|offset| offset as usize),
            &matched, &["7.01", "7.0"], 24);
        assert!(windows.is_empty(), "{:04x}: {} windows", segment.paragraph, windows.len());
    }
    assert!(anchors > 0);
}

fn bombki_unnamed_bundle(splice: bool) -> &'static tpdecomp_rs::bundle_render::BundleFiles {
    use std::path::Path;
    use std::sync::LazyLock;
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_with_splice;
    use tpdecomp_rs::toolchain::system_symbols_at;

    fn build(splice: bool) -> tpdecomp_rs::bundle_render::BundleFiles {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let symbols = system_symbols_at(root);
        reconstruct_exe_bundle_with_splice(
            RAW, Path::new("BOMBKI.EXE"), root, symbols.as_ref(),
            Some(&Default::default()), &Default::default(), splice,
        ).unwrap()
    }
    static PLAIN: LazyLock<tpdecomp_rs::bundle_render::BundleFiles> = LazyLock::new(|| build(false));
    static SPLICED: LazyLock<tpdecomp_rs::bundle_render::BundleFiles> = LazyLock::new(|| build(true));
    if splice { &SPLICED } else { &PLAIN }
}

#[test]
fn large_executable_chunk_procedures_fit_metric_bombki() {
    let main = tpdecomp_rs::main_text::reconstruct_main_70(
        RAW, std::path::Path::new("BOMBKI.EXE"), true,
    ).unwrap();
    assert!(main.contains("procedure TPD_CODE_PREFIX_00;"));
    let costs = tpdecomp_rs::main_text::asm_group_metrics(RAW).unwrap();
    assert!(!costs.pre_entry.is_empty());
    for cost in costs.pre_entry.iter().chain(&costs.body) {
        assert!(*cost < 32700.0, "{cost}");
    }
    // Include the label on a prefix called only from the main body.
    assert!((costs.pre_entry[16] - 10961.26).abs() < 1e-6);
    // The reference retries without the trailing pool. Pin its resulting
    // body as well: omitting the trial altogether also fits the ceiling.
    assert_eq!(costs.body.len(), 1);
    assert!((costs.body[0] - 27746.70).abs() < 1e-6, "{:?}", costs.body);
}

#[test]
fn bundle_main_fits_inline_budget() {
    // The main-only entry returns the text; the unlinked plan exposes the metrics.
    let bundle = bombki_default_bundle(false);
    assert_eq!(bombki_main_only(), bundle.sources["BOMBKI.PAS"]);
    let costs = &bombki_grouped_bundle().main_group_metrics;
    assert!(!costs.pre_entry.is_empty());
    assert!(costs.pre_entry.iter().all(|cost| *cost < 32700.0), "{:?}", costs.pre_entry);
    // The calibrated inline-main cap is higher than a procedure's cap.
    assert_eq!(costs.body.len(), 1);
    assert!(costs.body[0] < 36800.0, "{:?}", costs.body);
}

#[test]
fn native_split_far_goto_budget_gate() {
    use tpdecomp_rs::s4::{split_main_source, MirrorLine, SplitOutcome};

    // The native renderer splits located procedures separately from the body;
    // it never runs the Python reference's throwaway combined split.
    let groups = &bombki_grouped_bundle().main_group_metrics;
    assert!(!groups.pre_entry.is_empty());
    assert_eq!(groups.body.len(), 1);

    // For the unspanned case, drive the real statement splitter rather than
    // injecting its result. The middle line forces a cut across the goto.
    let mut unspanned = vec![
        MirrorLine {
            text: "  if G0050 = 0 then goto LB390;".into(),
            stmt: true,
            refs: vec![0xB390],
            site: Some(0xB385),
            ..Default::default()
        },
        MirrorLine {
            text: "  Inc(G0050);".into(),
            stmt: true,
            ..Default::default()
        },
        MirrorLine {
            text: "  LB390:".into(),
            defs: vec![0xB390],
            plabel: true,
            ..Default::default()
        },
    ];
    let within_one_part = split_main_source(unspanned.clone(), false).unwrap();
    assert_eq!(within_one_part.len(), 1);
    assert_eq!(within_one_part[0][0].text, "  if G0050 = 0 then goto LB390;");
    unspanned[1].extra_cost = 36_790.0;
    assert!(matches!(
        split_main_source(unspanned, false),
        Err(SplitOutcome::FarBlocked(pins)) if pins == [0xB385]
    ));
}

fn bombki_default_bundle(named: bool) -> &'static tpdecomp_rs::bundle_render::BundleFiles {
    use std::path::Path;
    use std::sync::LazyLock;
    use tpdecomp_rs::bundle_render::BundleFiles;
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_without_ledger;
    use tpdecomp_rs::toolchain::system_symbols_at;

    fn build(path: &Path) -> BundleFiles {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let symbols = system_symbols_at(root);
        // The reference fixture reconstructs source without invoking a linker.
        reconstruct_exe_bundle_without_ledger(RAW, path, root, symbols.as_ref()).unwrap()
    }
    static UNNAMED: LazyLock<BundleFiles> = LazyLock::new(|| build(Path::new("BOMBKI.EXE")));
    static NAMED: LazyLock<BundleFiles> = LazyLock::new(|| {
        build(&Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus/BOMBKI/BOMBKI.EXE"))
    });
    if named { &NAMED } else { &UNNAMED }
}

/// The route that divides the code before the entry into measured groups.
fn bombki_grouped_bundle() -> &'static tpdecomp_rs::bundle_render::BundleFiles {
    use std::{path::Path, sync::LazyLock};
    use tpdecomp_rs::bundle_render::BundleFiles;
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_without_ledger;
    use tpdecomp_rs::main_text::{with_main_route, MainRoute};
    use tpdecomp_rs::toolchain::system_symbols_at;

    static GROUPED: LazyLock<BundleFiles> = LazyLock::new(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let symbols = system_symbols_at(root);
        with_main_route(MainRoute::Groups, || {
            reconstruct_exe_bundle_without_ledger(RAW, Path::new("BOMBKI.EXE"), root, symbols.as_ref())
        }).unwrap()
    });
    &GROUPED
}

fn bombki_main_only() -> &'static str {
    use std::{path::Path, sync::LazyLock};
    use tpdecomp_rs::{exe_bundle::reconstruct_exe_main, toolchain::system_symbols_at};

    static SOURCE: LazyLock<String> = LazyLock::new(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let symbols = system_symbols_at(root);
        reconstruct_exe_main(RAW, Path::new("BOMBKI.EXE"), root, symbols.as_ref(), &mut |_| {}).unwrap()
    });
    &SOURCE
}

#[test]
fn tpu_bundle_matches_tpu_layout() {
    let bundle = &bombki_default_bundle(true).sources;
    let split = |unit: &str| {
        bundle[unit].split_once("\ninterface\n").unwrap().1.split_once("\nimplementation\n").unwrap()
    };
    let (interface, implementation) = split("MONSTRA.PAS");
    assert_eq!(interface.lines().filter(|line| line.starts_with("var ")).count(), 3);
    assert!(interface.lines().any(|line| line == "uses crt;"));
    assert!(!implementation.lines().any(|line| line.starts_with("uses ")));

    let (interface, implementation) = split("PRZEDM.PAS");
    assert_eq!(interface.lines().filter(|line| line.starts_with("var ")).count(), 15);
    let procs: Vec<_> = interface.lines().filter_map(|line| {
        line.strip_prefix("procedure ").and_then(|name| name.strip_suffix(';'))
    }).collect();
    assert_eq!(&procs[..3], ["BRANIE", "UZYWANIE", "PIERDOLY"]);
    assert_eq!(procs.len(), 33);
    assert!(procs.contains(&"TARCZA") && procs.contains(&"KTO"));
    assert!(interface.lines().any(|line| line == "uses crt, monstra, dos;"));
    assert!(!implementation.lines().any(|line| line.starts_with("uses ")));

    let (interface, implementation) = split("SWIAT.PAS");
    let procs: Vec<_> = interface.lines().filter_map(|line| {
        line.strip_prefix("procedure ").and_then(|name| name.strip_suffix(';'))
    }).collect();
    assert_eq!(&procs[..2], ["POKOJ0", "POKOJ1"]);
    assert!(interface.lines().any(|line| line == "uses crt, monstra, przedm;"));
    assert!(!implementation.lines().any(|line| line.starts_with("uses ")));
}

#[test]
fn link_drops_unreferenced_var_section() {
    use std::path::Path;
    use tpdecomp_rs::tpu_source::reconstruct_tpu;

    let bundle = &bombki_default_bundle(true).sources;
    assert!(bundle["PRZEDM.PAS"].contains("var plik: Text;"));
    assert!(bundle["BOMBKI.PAS"].contains("  G007E: Text; { ds:007Eh }"));
    let solo = reconstruct_tpu(Path::new(env!("CARGO_MANIFEST_DIR")), PRZEDM,
        Path::new("PRZEDM.TPU"), &Default::default(), &Default::default()).unwrap();
    assert!(solo.contains("var plik: Text;"));
}

#[test]
fn tpu_line_tables_relay_bundle_bodies() {
    let source = &bombki_default_bundle(true).sources["PRZEDM.PAS"];
    assert!(source.contains(concat!("    if FUKS < 5 then begin SERCE := MIECHO; ",
        "WriteLn('WYCIAGASZ ZAKRWAWIONE SERCE Z CIALA PSA');")));
}

#[test]
fn linked_unit_reflows_multiline_until_with_restored_names() {
    let lines: Vec<_> = bombki_default_bundle(true).sources["PRZEDM.PAS"].lines().collect();
    // POTWORY's pre-folded conditions each carry a single byte count.
    // The sibling's spare lines let the restored names fold at column 127.
    for (line, last, continuation) in [
        (82, "(DZIK > 32)", "    and (LIS > 32)"),
        (102, "(WILK > 32) and", "    (BIZON > 32)"),
        (162, "(ROZA < 84) and", "    (OSET < 84)"),
    ] {
        assert!(lines[line - 1].ends_with(last), "PRZEDM:{line}");
        assert!(lines[line].starts_with(continuation), "PRZEDM:{}", line + 1);
    }
}

#[test]
fn linked_unit_procedures_keep_sibling_line_positions() {
    let sources = &bombki_default_bundle(true).sources;
    for (file, raw, count) in [
        ("PRZEDM.PAS", PRZEDM, 34), ("SWIAT.PAS", SWIAT, 12), ("MONSTRA.PAS", MONSTRA, 1),
    ] {
        let lines: Vec<_> = sources[file].lines().collect();
        let (total, records) = bombki_tpu_line_tables(raw);
        assert_eq!(lines.len() as i64, total, "{file}");
        let tables = tpdecomp_rs::tpulines::tables_by_name(raw, records);
        assert_eq!(tables.len(), count, "{file}");
        for (name, record) in tables {
            let header = record.c as usize - 1;
            let begin = record.begin as usize - 1;
            let end = begin + record.nlines as usize - 1;
            if name == "SMIERC" {
                // This block is absent from the linked unit, but its lines
                // still separate TRAIN from BLUSZCZ.
                assert!(lines[header..=end].iter().all(|line| line.is_empty()));
                continue;
            }
            assert_eq!(lines[header], format!("procedure {name};"), "{file}:{}", record.c);
            assert_eq!(lines[begin], "begin", "{file}:{name}");
            assert_eq!(lines[end], "end;", "{file}:{name}");
        }
    }
}

fn original_ledger(filler: bool) -> Vec<tpdecomp_rs::ledger::LedgerRow> {
    use tpdecomp_rs::ledger::build_ledger;
    use tpdecomp_rs::mz::parse_mz_bytes;

    let image = parse_mz_bytes(RAW).unwrap();
    let names: std::collections::HashMap<_, _> = [
        (0, "Bombki"), (0x0f5d, "TPD0F5D"), (0x129d, "TPD129D"), (0x1bc4, "TPD1BC4"),
        (0x1c0f, "Crt"), (0x1c71, "System"), (0x1d49, "Filler"),
    ].into();
    let segments = image.relocation_segment_ranges().into_iter().filter_map(|(paragraph, _)| {
        if !filler && paragraph == 0x1d49 {
            return None;
        }
        Some((paragraph, names.get(&paragraph)?.to_string()))
    });
    build_ledger(&image, &image, &bombki_unnamed_bundle(!filler).ledger_files(), segments, []).unwrap()
}

#[test]
fn ledger_marks_link_only_segments() {
    let rows = original_ledger(true);
    let extra = rows.iter().find(|row| row.filename == "Filler").unwrap();
    assert_eq!((extra.orig_size, extra.linked_size, extra.linked_para), (None, Some(96), Some(0x1d49)));
    assert_eq!((extra.orig_relocs, extra.new_relocs), (None, None));
    let system = rows.iter().find(|row| row.filename == "System").unwrap();
    assert_eq!((system.orig_size, system.linked_size, system.linked_para), (None, Some(3456), Some(0x1c71)));
    assert_eq!(system.new_relocs, None);
}

#[test]
fn ledger_pairs_bundle_files_to_segments() {
    let rows = original_ledger(false);
    let by_file: std::collections::HashMap<_, _> = rows.iter().map(|row| (row.filename.as_str(), row)).collect();
    for (file, size) in [
        ("BOMBKI.PAS", 62928), ("TPD0F5D.PAS", 13312), ("TPD129D.PAS", 37488),
        ("TPD1BC4.PAS", 1200), ("_TPD1C71.PAS", 3456), ("_TPD1C0F.PAS", 1568),
    ] {
        assert_eq!(by_file[file].orig_size, Some(size), "{file}");
    }
    assert_eq!(by_file["BOMBKI.PAS"].linked_para, Some(0));
    assert_eq!(by_file["_TPD1C71.PAS"].linked_size, None);
    assert_eq!(by_file["_TPD1C71.PAS"].new_relocs, Some(0));
    let system = by_file["System"];
    assert_eq!((system.orig_size, system.linked_size, system.linked_para), (None, Some(3456), Some(0x1c71)));
    assert_eq!((system.orig_relocs, system.new_relocs), (None, None));
    assert_eq!(by_file["_TPD1C0F.PAS"].linked_para, Some(0x1c0f));
    assert!(rows.iter().all(|row| row.content_diffs.is_none_or(|diffs| diffs == 0)));
    assert!(rows.iter().all(|row| row.linked_size.zip(row.orig_size).is_none_or(|(linked, orig)| linked == orig)));
    assert!(!rows.iter().any(|row| row.filename.contains("1D49")));
}

#[test]
fn bombki_main_uses_follows_evidence_order() {
    assert!(bombki_default_bundle(false).sources["BOMBKI.PAS"].contains("uses Crt, TPD1BC4, TPD129D, TPD0F5D;"));
}

#[test]
fn bombki_has_no_gotos() {
    let bundle = bombki_default_bundle(false);
    let goto = regex::Regex::new(r"\bgoto L[0-9A-F]{4};").unwrap();
    for (name, source) in &bundle.sources {
        assert!(!goto.is_match(source), "{name}: {:?}", goto.find(source));
    }
    let main = bombki_main_only();
    assert!(!goto.is_match(main), "main-only: {:?}", goto.find(main));
}

#[test]
fn bombki_decompiles_to_pure_pascal() {
    use tpdecomp_rs::reindent::code_ratio;

    let bundle = bombki_default_bundle(false);
    for name in ["BOMBKI.PAS", "TPD0F5D.PAS", "TPD129D.PAS", "TPD1BC4.PAS"] {
        let (pascal, asm) = code_ratio(&bundle.sources[name]);
        assert!(pascal > 0, "{name}");
        assert_eq!(asm, 0, "{name}");
    }
    for (name, text) in &bundle.sources {
        assert_eq!(code_ratio(text).1, 0, "{name}");
    }
    let objects: Vec<_> = bundle.binaries.keys().filter(|name| name.ends_with(".OBJ")).collect();
    assert!(objects.iter().all(|name| matches!(name.as_str(), "_TPD1C0F.OBJ" | "_TPD1C71.OBJ")), "{objects:?}");
    // Both audit objects are extracted. Crt's two EXTDEFs still name the
    // System code base and its merged data head in the original order.
    let names = b"\x08TPDR1C71\0\x08TPDR1D49\0";
    assert!(bundle.binaries["_TPD1C0F.OBJ"].windows(names.len()).any(|bytes| bytes == names));
    assert!(bundle.sources["_TPD1C71.PAS"].contains("procedure TPDR1D49; external;"));
}

#[test]
fn no_comments_render_is_code_identical() {
    const CHILD: &str = "TPDECOMP_TEST_BOMBKI_COMMENTS";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "no_comments_render_is_code_identical"])
            .env(CHILD, "1")
            .env_remove("TPDECOMP_MAIN_PROCS_AS_UNITS")
            .output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        return;
    }

    fn code(source: &str) -> Vec<String> {
        let mut in_comment = false;
        source.lines().filter_map(|line| {
            let text: String = line.chars().filter(|&ch| {
                if in_comment {
                    in_comment = ch != '}';
                    false
                } else if ch == '{' {
                    in_comment = true;
                    false
                } else {
                    true
                }
            }).collect();
            (!text.trim().is_empty()).then(|| text.trim_end().to_owned())
        }).collect()
    }

    let bundle = bombki_default_bundle(false);
    tpdecomp_rs::config::install_cli_config(tpdecomp_rs::config::Config {
        comments: false,
        ..Default::default()
    });
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(root);
    let plain = tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_without_ledger(
        RAW, std::path::Path::new("BOMBKI.EXE"), root, symbols.as_ref(),
    ).unwrap();
    assert_eq!(plain.sources.len(), bundle.sources.len());
    for (name, default) in &bundle.sources {
        assert_eq!(code(&plain.sources[name]), code(default), "{name}");
    }
    assert!(!plain.sources["TPD129D.PAS"].contains("{ ds:"));
    assert!(plain.sources["_TPD1C71.PAS"].contains("{$L _TPD1C71.OBJ}"));
    assert!(!plain.sources["BOMBKI.PAS"].contains("{$S-}"));
}

fn reconstruct_with_bombki_siblings(raw: &[u8]) -> String {
    use std::path::Path;
    use tpdecomp_rs::tpu_source::{reconstruct_tpu, sibling_units};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = root.join("corpus/BOMBKI/PRZEDM.TPU");
    let (siblings, skipped) = sibling_units(&path);
    assert!(skipped.is_empty(), "{skipped:?}");
    reconstruct_tpu(root, raw, &path, &siblings, &Default::default()).unwrap()
}

#[test]
fn monstra_body_lifts_wstep() {
    use std::path::Path;
    use tpdecomp_rs::tpu_source::reconstruct_tpu;

    let text = reconstruct_tpu(
        Path::new(env!("CARGO_MANIFEST_DIR")), MONSTRA, Path::new("MONSTRA.TPU"),
        &Default::default(), &Default::default(),
    ).unwrap();
    assert!(text.contains("procedure WSTEP;"));
    assert!(text.contains("ClrScr;"));
    assert!(text.contains("G0052 := 50;") || text.contains("MAXE := 50;"));
    assert!(text.contains("until KeyPressed;"));
    assert!(text.contains("NoSound;"));
}

#[test]
fn przedm_lifts_with_siblings() {
    let text = reconstruct_with_bombki_siblings(PRZEDM);
    assert!(!text.lines().any(|line| {
        line.trim_start().split(|character: char| !character.is_ascii_alphanumeric())
            .next().is_some_and(|word| word.eq_ignore_ascii_case("asm"))
    }));
    assert!(text.contains("  until (JAMNIK > 19) and (OWCZAREK > 19) and (PIESEK > 19) and (SPANIEL > 19) and (PUDEL > 19);"));
    assert!(!text.split("implementation").nth(1).unwrap().contains("MONSTRA."));
    assert!(!text.contains("_PAD"));
    assert!(text.contains(concat!("var REPORTER, PIGULKA, POTRAWKI, BIGOS, NOZYCE, LISTEK, ",
        "POZIOM, POR, FIREBALL, POISON, ILEPOI, DUNCAN, DUNQ: ShortInt;")));
    assert!(text.contains("    REPORTER := Random(7) + 60;"));
    assert!(text.contains("  KUNSZT := KUNSZT - 250 + Random(50) - 5 * POZIOM;"));
    assert!(text.contains("  save;"));
    assert!(text.contains("  ReadLn;"));
    assert_eq!(text.matches("procedure ").count(), 67);
}

#[test]
fn partitions_bombki_bundle_data_from_unit_references() {
    use sha2::{Digest, Sha256};
    use tpdecomp_rs::bundle_data::{classify_data_ownership, data_references, plan_bundle_variables,
        system_data_range, variable_evidence, ForeignData};
    use tpdecomp_rs::data_layout::GlobalLayouts;
    use tpdecomp_rs::exe::decode_main;
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::s5::LayoutFlags;

    let image = parse_mz_bytes(RAW).unwrap();
    for (unit, count) in [(0x1BC4, 2), (0x129D, 149), (0x0F5D, 30)] {
        let instructions = variable_evidence(&image, unit).unwrap();
        assert_eq!(data_references(&instructions).len(), count);
    }
    let main = decode_main(&image);
    let data = image.reloc_targets().into_iter().max().unwrap();
    let plan = plan_bundle_variables(&image, &main, data, &[0x0F5D, 0x129D, 0x1BC4],
        &Default::default(), &Default::default(), &Default::default(),
        &LayoutFlags { conservative_bytes: false, scalar_bytes: true, scalar_run_max: 32, runtime_evidence: false },
    ).unwrap().unwrap();
    let text: String = plan.items.iter().map(|(kind, offset, size)| format!("{kind}:{offset}:{size}\n")).collect();
    assert_eq!(format!("{:x}", Sha256::digest(text)),
        "bbded2aeef3142b3b61dcf2d7dd03cee799308a272deebe80128e10d6ccb6279");
    assert_eq!(plan.partition.as_ref().unwrap().segments, [(382, 1636, 0x129D), (1636, 2210, 0x1BC4)]);
    let system = main.system_segment.unwrap();
    let end = image.relocation_segment_ranges().into_iter().find_map(|(start, end)| (start == system).then_some(end)).unwrap();
    let helpers = tpdecomp_rs::helpers::shape_offsets(&image.image[system as usize * 16..end as usize * 16])
        .into_iter().map(|(offset, shape)| (offset, shape.name)).collect();
    let range = system_data_range(&image, data);
    assert_eq!(range, Some(2..80));
    let ownership = classify_data_ownership(&image, &main, &plan.items, &[0x0F5D, 0x129D, 0x1BC4], &[
        ForeignData { paragraph: 7183, range: None, demoted: true },
        ForeignData { paragraph: system, range, demoted: false },
    ], &helpers);
    assert_eq!(ownership.standard_files, [1698, 1954].into());
    assert!(ownership.unblocked.is_empty());
    let mut skip: Vec<_> = ownership.skip.iter().copied().collect();
    skip.sort_unstable();
    let text = skip.into_iter().map(|offset| offset.to_string()).collect::<Vec<_>>().join(",");
    assert_eq!(format!("{:x}", Sha256::digest(text)),
        "a28204231b57a803febbd340bcf4bdfee1981ae921e0755c7bb28a8e14bd42d1");
    let declarations = plan.declarations(&ownership.skip, GlobalLayouts {
        pointers: &Default::default(), tables: &Default::default(), records: &Default::default(),
        record_bases: &Default::default(), overlays: &Default::default(),
    }, false).unwrap();
    assert_eq!(declarations.main.unwrap().size, 382 - 82);
    assert_eq!(declarations.units[&0x129D].size, 1636 - 382);
    assert_eq!(declarations.units[&0x1BC4].size, 2210 - 1636);
    assert!(!declarations.units[&0x1BC4].fields.iter().any(|line| line.contains("Text")));
}

#[test]
fn classifies_bombki_pre_entry_regions() {
    use tpdecomp_rs::exe::{decode_main, pre_entry_layout, PreEntryKind};
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::pre_entry_text::pre_entry_asm_items;
    use tpdecomp_rs::span_text::AssemblyContext;

    assert_eq!(tpdecomp_rs::artifact::detect_exe_build(RAW), Some("7.01"));
    let exe = parse_mz_bytes(RAW).unwrap();
    let main = decode_main(&exe);
    let layout = pre_entry_layout(&main.pre_entry, &main.pre_entry_relocs);
    assert_eq!(layout.spans.len(), 19);
    assert_eq!(layout.regions.iter().filter(|region| matches!(region.kind, PreEntryKind::Literal(_))).count(), 640);
    assert_eq!(layout.verified_instructions().count(), 9402);
    let first_entry = layout.spans[0].0;
    assert!(layout.label_placeable(first_entry));
    let items = pre_entry_asm_items(&main.pre_entry, &layout, &Default::default(), &Default::default(),
        AssemblyContext {
            far_names: None,
            code_units: &Default::default(), entries: &Default::default(),
            system: main.system_segment, labels: &Default::default(),
            procedure_starts: &Default::default(), paragraph: Some(exe.cs),
            data_symbols: &Default::default(), data_names: &Default::default(), comments: true,
        });
    let mut position = 0;
    for line in items.iter().filter(|line| line.nbytes > 0) {
        assert_eq!(line.span, Some((position, position + line.nbytes)));
        position += line.nbytes;
    }
    assert_eq!(position, main.pre_entry.len() as i64);
    assert!(items.iter().any(|line| !line.defs.is_empty()));
    let pieces = layout.piece_bounds(&main.pre_entry, &Default::default(), &Default::default());
    assert_eq!(pieces.first().unwrap().0, 0);
    assert_eq!(pieces.last().unwrap().1, main.pre_entry.len() as i64);
    assert!(pieces.len() > 1);
    for pair in pieces.windows(2) {
        assert_eq!(pair[0].1, pair[1].0);
        assert_eq!(main.pre_entry[pair[0].1 as usize - 1], 0xC3);
    }
}

#[test]
fn reads_swiat_debug_line_table() {
    use tpdecomp_rs::tpu_layout::{read_file_records, read_header, read_tpu, TpuVersion};
    use tpdecomp_rs::tpulines::{decode_section, decode_tpu_tables, tables_by_name};

    let version = TpuVersion::Tp70;
    let header = read_header(SWIAT, version).unwrap();
    let files = &SWIAT[header["src_name"] as usize..header["line_count"] as usize];
    let records = read_file_records(files).unwrap();
    assert_eq!(records[0].name, "SWIAT.PAS");
    let stamp = records[0].modified.unwrap();
    assert_eq!((stamp.year, stamp.month, stamp.day), (1999, 6, 12));
    let section = &SWIAT[header["line_count"] as usize..header["sym_size"] as usize];
    let (line_count, procedures) = decode_section(section, 12, false).unwrap();
    assert_eq!(line_count, 445);
    assert_eq!(procedures.len(), 12);

    let unit = read_tpu(SWIAT, version).unwrap();
    let (total, records) = decode_tpu_tables(&unit, SWIAT).unwrap();
    assert_eq!(total, 445);
    let tables = tables_by_name(SWIAT, records);
    assert_eq!(tables.first().map(|(name, _)| name.as_str()), Some("POKOJ5"));
}

#[test]
fn reads_bombki_tpu_block_layouts() {
    use tpdecomp_rs::tpu_layout::{read_code_symbols, read_data_blocks, read_layout,
        read_relocations, read_symbol_tables, read_units, unit_name, TpuVersion};

    let version = TpuVersion::Tp70;
    let layout = read_layout(SWIAT, version).unwrap();
    assert_eq!(unit_name(SWIAT, &layout), "SWIAT");
    assert_eq!(read_units(SWIAT, &layout, version).unwrap()[&10], "System");
    let symbols = read_symbol_tables(SWIAT, &layout, version, "SWIAT").unwrap();
    assert!(symbols.system_link.is_some());
    let debug = layout.header["line_lengths"] != layout.header["sym_size"];
    let code = read_code_symbols(SWIAT, version, debug, "SWIAT", &symbols, &Default::default()).unwrap();
    assert!(code.procs.iter().any(|proc| proc.in_interface));
    assert!(code.procs.windows(2).all(|pair| pair[0].entry <= pair[1].entry));
    let mut start = layout.reloc_start as usize;
    for block in &layout.blocks {
        let size = block.reloc_bytes as usize;
        assert_eq!(read_relocations(SWIAT, start, size).unwrap().len(), size / 8);
        start += size;
    }

    let variable_layout = read_layout(MONSTRA, version).unwrap();
    let tables = read_data_blocks(MONSTRA, &variable_layout).unwrap();
    assert_eq!(tables.variables.len(), 3);
    assert!(tables.variables.iter().all(|block| block.bytes.is_empty()));
}

#[test]
fn renders_bombki_forged_unit_implementations() {
    use sha2::{Digest, Sha256};
    use std::path::Path;
    use tpdecomp_rs::tpu_layout::{read_tpu, TpuVersion};
    use tpdecomp_rs::tpu_source::{forged_implementation, reconstruct_forged_tpu};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let siblings: indexmap::IndexMap<_, _> = [MONSTRA, PRZEDM, SWIAT].into_iter().map(|bytes| {
        let unit = read_tpu(bytes, TpuVersion::Tp70).unwrap();
        (unit.code.name.clone(), unit)
    }).collect();
    let implementation =
        forged_implementation(root, &siblings["MONSTRA"], &siblings, &Default::default()).unwrap();
    assert_eq!(implementation.source.first().map(String::as_str), Some("procedure WSTEP;"));
    assert!(implementation.source.iter().any(|line| line.trim() == "MAXE := 50;"));
    assert!(implementation.source.iter().any(|line| line.trim() == "until KeyPressed;"));
    let text = reconstruct_forged_tpu(root, MONSTRA, &siblings, &Default::default()).unwrap();
    assert_eq!(format!("{:x}", Sha256::digest(text.as_bytes())),
        "17906a4aec5dec44cb9355fc872490ad53474f77b50376d18b798b02db619a7d");
    let text = reconstruct_forged_tpu(root, PRZEDM, &siblings, &Default::default()).unwrap();
    assert_eq!(format!("{:x}", Sha256::digest(text.as_bytes())),
        "34d5d89ded3fe45364df89a2f9d433ee6239356828dbb38f712c84b1b3bfc855");
}

#[test]
#[ignore = "requires the installed stock Turbo Pascal libraries"]
fn binds_bombki_stock_crt() {
    use std::path::Path;
    use tpdecomp_rs::exe::{bundle_layout, decode_main, qualify_segments, unit_init_entries};
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::stock_catalog::StockCatalog;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let catalog = StockCatalog::discover(root);
    let image = parse_mz_bytes(RAW).unwrap();
    let main = decode_main(&image);
    let kinds: std::collections::HashMap<_, _> = qualify_segments(&image, main.system_segment, &Default::default())
        .into_iter().map(|segment| (segment.paragraph, segment.kind)).collect();
    let mut layout = bundle_layout(&image, |paragraph| kinds.get(&paragraph).copied());
    let bound = catalog.bind_units(&image, &mut layout, &kinds, &unit_init_entries(&main.instructions));
    assert_eq!(bound.demoted.get(&7183).map(String::as_str), Some("Crt"));
}

#[test]
fn traces_bombki_crt_startup() {
    use tpdecomp_rs::exe::{analyse_linked_unit, plan_linked_unit};
    use tpdecomp_rs::mz::parse_mz_bytes;

    let exe = parse_mz_bytes(RAW).unwrap();
    let analysis = analyse_linked_unit(&exe, 7183).unwrap();
    assert_eq!(analysis.init, Some(13));
    assert!(analysis.code.size > 0);
    let plan = plan_linked_unit(&exe, 7183, Default::default(), Default::default()).unwrap();
    assert_eq!(plan.init, analysis.init);
    assert_eq!(plan.run_ranges.len(), plan.starts.len());
    assert!(!plan.helpers.is_empty());
}

#[test]
fn ledger_gives_data_only_unit_zero_size_row() {
    use tpdecomp_rs::ledger::{build_ledger, LedgerFile};
    use tpdecomp_rs::mz::parse_mz_bytes;

    let image = parse_mz_bytes(RAW).unwrap();
    let files = [("TPDLOW.PAS".into(), LedgerFile::Source("unit TPDLOW;\ninterface\n".into()))]
        .into_iter().collect();
    let rows = build_ledger(&image, &image, &files, [], [("tpdlow".into(), 0x1CDD)]).unwrap();
    let rows = rows.iter().filter(|row| row.filename == "TPDLOW.PAS").collect::<Vec<_>>();
    let [row] = rows.as_slice() else { panic!("expected a single TPDLOW.PAS row") };
    assert_eq!((row.orig_size, row.linked_size), (None, Some(0)));
    assert_eq!(row.linked_para, Some(0x1CDD));
    assert_eq!(row.content_diffs, None);
    assert_eq!((row.orig_relocs, row.new_relocs), (None, None));
}

#[test]
fn ledger_emits_shared_paragraph_once() {
    use tpdecomp_rs::ledger::{build_ledger, LedgerFile};
    use tpdecomp_rs::mz::parse_mz_bytes;

    let image = parse_mz_bytes(RAW).unwrap();
    let files = [("TPDLOW.PAS".into(), LedgerFile::Source("unit TPDLOW;\ninterface\n".into()))]
        .into_iter().collect();
    let rows = build_ledger(&image, &image, &files,
        [(0x1C71, "System".into())], [("tpdlow".into(), 0x1C71)]).unwrap();
    assert_eq!(rows.iter().filter(|row| row.filename == "System").count(), 1);
    let low = rows.iter().find(|row| row.filename == "TPDLOW.PAS").unwrap();
    assert_eq!((low.linked_size, low.linked_para), (Some(0), Some(0x1C71)));
}
