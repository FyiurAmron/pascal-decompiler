// Labels and block delimiters can move without lifting an instruction.
// Count the instructions in the final, byte-verified application sources.
fn assembly_instructions(source: &str) -> usize {
    let mut in_asm = false;
    let mut count = 0;
    for line in source.lines().map(str::trim) {
        let Some(token) = line.split([' ', '\t', '(']).next().filter(|s| !s.is_empty()) else { continue };
        match token.to_ascii_lowercase().as_str() {
            "asm" => in_asm = true,
            "end" | "end;" => in_asm = false,
            "inline" | "db" | "dw" | "dd" => panic!("raw data in application code: {line}"),
            _ if in_asm && !token.ends_with(':') && !token.starts_with('{') => count += 1,
            _ => {}
        }
    }
    count
}

#[test]
#[ignore = "requires the installed Turbo Pascal 7.0 compiler and a DOS emulator"]
fn rebuilds_raw_digiwarr_byte_for_byte() {
    use std::path::Path;
    use tpdecomp_rs::bundle_link::{verify_reconstruction, BundleToolchain};
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_for_link;
    use tpdecomp_rs::emu::{compiler_units_at, verified_compiler_at};
    use tpdecomp_rs::toolchain::system_symbols_at;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = verified_compiler_at(root, "7.0").unwrap();
    let units = compiler_units_at(&compiler);
    let symbols = system_symbols_at(root);
    let toolchain = BundleToolchain {
        compiler: &compiler, units: units.as_deref(), work_root: &root.join("build/tmp"), timeout: Some(30),
    };
    let raw = include_bytes!("../corpus/DIGIWARR.EXE");
    let rebuilt = verify_reconstruction(raw, "DIGIWARR.PAS", &toolchain, 3, |unsafe_units, rejected, _| {
        reconstruct_exe_bundle_for_link(
            raw, Path::new("DIGIWARR.EXE"), root, symbols.as_ref(), rejected, unsafe_units,
        )
    }).unwrap();
    assert!(rebuilt.report.verified);
    let splice = std::env::var_os("TPDECOMP_MAIN_PROCS_AS_UNITS").as_deref() != Some(std::ffi::OsStr::new("0"));
    if splice {
        assert_eq!(rebuilt.report.rounds, 1);
        assert!(rebuilt.report.rtl_unsafe.is_empty());
        let stock = rebuilt.report.stock_system.as_ref().unwrap();
        assert_eq!((stock.kept, stock.required), (26, 26));
        assert_eq!(stock.calls_to_missing, 0);
        assert!(stock.byte_perfect);
    }
    let linked = rebuilt.outcome.unwrap_or_else(|failure| panic!("{}", failure.error));
    assert!(linked.verification.byte_exact);
    assert_eq!(linked.link.executable.as_slice(), raw);
    if splice {
        assert!(!linked.files.binaries.contains_key("SYSTEM.TPU"));
        assert!(!linked.files.binaries.contains_key("SYSLINK.OBJ"));
        assert!(!linked.files.sources.contains_key("SYSLINK.PAS"));
        assert!(linked.files.sources.values().all(|text| !text.contains("call TPDR1A34")));
        for (file, limit) in [
            ("DIGIWARR.PAS", 0), ("TPD0176.PAS", 169), ("TPD0BB0.PAS", 30),
            ("TPD0C6B.PAS", 270), ("TPD174C.PAS", 163), ("TPD19FF.PAS", 0),
            ("TPD1A2A.PAS", 3),
        ] {
            let actual = assembly_instructions(&linked.files.sources[file]);
            assert!(actual <= limit, "{file}: {actual} assembly instructions, limit {limit}");
            let counts = tpdecomp_rs::reindent::code_counts(&linked.files.sources[file]);
            assert_eq!(counts.provable + counts.likely + counts.unknown, actual, "{file}");
            assert_eq!(counts.unknown, 0, "{file}");
        }
    }
    assert!(!linked.files.sources.contains_key("TPD1A34.PAS"));
    assert!(!linked.verification.rows.iter().any(|row| row.filename == "SYSLINK.PAS"));

    // A TPU or an object wrapper could reproduce the bytes while losing
    // the recovered Pascal bodies.
    for expected in [
        "DIGIWARR.PAS", "TPD0176.PAS", "TPD0BB0.PAS", "TPD0C6B.PAS", "TPD174C.PAS",
        "TPD19FF.PAS", "TPD1A2A.PAS", "_TPD1A11.PAS",
    ] {
        let row = linked.verification.rows.iter().find(|row| row.filename == expected)
            .unwrap_or_else(|| panic!("missing ledger row {expected}"));
        assert_eq!(row.linked_size.unwrap(), row.orig_size.unwrap(), "{expected}");
        assert_eq!(row.content_diffs, Some(0), "{expected}");
        if expected.starts_with("TPD") {
            assert!(!linked.files.sources[expected].contains("{$L "), "{expected}");
            assert!(!linked.files.span_counts[expected].blocked, "{expected}");
        }
    }
}
