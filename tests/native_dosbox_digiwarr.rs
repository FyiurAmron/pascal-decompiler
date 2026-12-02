#![cfg(not(feature = "python"))]

#[test]
#[ignore = "requires the installed Turbo Pascal 7.0 compiler and a DOS emulator"]
fn rebuilds_raw_digiwarr_byte_for_byte() {
    use std::path::Path;
    use tpdecomp_rs::bundle_link::{verify_reconstruction, BundleToolchain};
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_with_policy;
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
    let rebuilt = verify_reconstruction(raw, "DIGIWARR.PAS", &toolchain, 3, |forced, rejected, _| {
        reconstruct_exe_bundle_with_policy(
            raw, Path::new("DIGIWARR.EXE"), root, symbols.as_ref(), Some(rejected), forced,
        )
    }).unwrap();
    assert!(rebuilt.report.verified);
    let splice = std::env::var_os("TPDECOMP_MAIN_PROCS_AS_UNITS").as_deref() != Some(std::ffi::OsStr::new("0"));
    if splice {
        assert_eq!(rebuilt.report.rounds, 1);
        assert!(rebuilt.report.rtl_unsafe.is_empty());
        let stock = rebuilt.report.stock_system.as_ref().unwrap();
        assert_eq!((stock.kept, stock.required), (11, 26));
        assert_eq!((stock.calls_to_missing, stock.calls), (166, 1027));
    }
    let linked = rebuilt.outcome.unwrap_or_else(|failure| panic!("{}", failure.error));
    assert!(linked.verification.byte_exact);
    assert_eq!(linked.link.executable.as_slice(), raw);
    assert!(linked.files.binaries.contains_key("SYSTEM.TPU"));
    assert!(linked.files.sources.contains_key("SYSLINK.PAS"));
    if splice {
        assert_eq!(
            tpdecomp_rs::ledger::system_layout_marker(&linked.files.sources["SYSLINK.PAS"]),
            "[TPU req due to 11/26 blocks used]",
        );
        let table = tpdecomp_rs::report::bundle_table(
            &linked.files.ledger_files(), &linked.verification.rows, &Default::default(), true,
        );
        let system_row = table.lines().find(|line| line.contains("SYSTEM.TPU")).unwrap();
        assert!(system_row.contains("\x1b[38;2;0;255;255m[TPU req due to 11/26 blocks used]\x1b[0m"));
        assert!(!table.contains("SYSLINK.PAS"));
    }
    assert!(!linked.files.sources.contains_key("TPD1A34.PAS"));
    assert!(!linked.verification.rows.iter().any(|row| row.filename == "SYSLINK.PAS"));

    // The native verifier can materialize a unit as a TPU. Verify its
    // linked segment regardless of which artifact owns the ledger row.
    for expected in [
        "DIGIWARR.PAS", "TPD0176.PAS", "TPD0BB0.PAS", "TPD0C6B.PAS", "TPD174C.PAS",
        "TPD19FF.PAS", "TPD1A2A.PAS", "SYSTEM.TPU", "_TPD1A11.PAS",
    ] {
        let alternate = expected.strip_suffix(".PAS")
            .filter(|stem| stem.starts_with("TPD")).map(|stem| format!("{stem}.TPU"));
        let row = linked.verification.rows.iter().find(|row| {
            row.filename == expected || Some(row.filename.as_str()) == alternate.as_deref()
        })
            .unwrap_or_else(|| panic!("missing ledger row {expected}"));
        assert_eq!(row.linked_size.unwrap(), row.orig_size.unwrap(), "{expected}");
        assert_eq!(row.content_diffs.unwrap_or(0), 0, "{expected}");
        if expected == "SYSTEM.TPU" {
            assert_eq!((row.orig_relocs, row.new_relocs), (Some(7), Some(7)));
        }
    }
}
