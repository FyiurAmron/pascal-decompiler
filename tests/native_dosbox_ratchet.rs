#![cfg(not(feature = "python"))]

use std::collections::HashSet;
use std::path::Path;
use std::process::Command;

use tpdecomp_rs::bundle_link::{verify_reconstruction, BundleToolchain};
use tpdecomp_rs::emu::{compiler_units_at, exe_compiler_at};
use tpdecomp_rs::exe_bundle::{main_program_file, reconstruct_exe_bundle_for_link};
use tpdecomp_rs::report::bundle_table;
use tpdecomp_rs::toolchain::system_symbols_at;

// Mirrors _LINK_RATCHET in tests/test_dosbox_common.py. Every size and
// masked-difference cap is zero.
const LINK_RATCHET: &[(&str, &str)] = &[
    ("OTCHLAN.EXE", "Crt.TPU"),
    ("OTCHLAN.EXE", "OTCHLAN.PAS"),
    ("OTCHLAN.EXE", "TPD0CFB.PAS"),
    ("OTCHLAN.EXE", "TPD0D57.PAS"),
    ("OTCHLAN.EXE", "TPD13ED.PAS"),
    ("OTCHLAN.EXE", "TPD17C6.PAS"),
    ("OTCHLAN.EXE", "_TPD1B44.PAS"),
    ("BOMBKI.EXE", "BOMBKI.PAS"),
    ("BOMBKI.EXE", "TPD0F5D.PAS"),
    ("BOMBKI.EXE", "TPD129D.PAS"),
    ("BOMBKI.EXE", "TPD1BC4.PAS"),
    ("BOMBKI.EXE", "_TPD1C0F.PAS"),
    ("DIGIWARR.EXE", "DIGIWARR.PAS"),
    ("DIGIWARR.EXE", "TPD0176.PAS"),
    ("DIGIWARR.EXE", "TPD0BB0.PAS"),
    ("DIGIWARR.EXE", "TPD0C6B.PAS"),
    ("DIGIWARR.EXE", "TPD174C.PAS"),
    ("DIGIWARR.EXE", "TPD19FF.PAS"),
    ("DIGIWARR.EXE", "TPD1A2A.PAS"),
    ("DIGIWARR.EXE", "SYSTEM.TPU"),
    ("DIGIWARR.EXE", "_TPD1A11.PAS"),
];

#[test]
#[ignore = "requires Turbo Pascal 7.0 and 7.01 and a DOS emulator"]
fn link_ratchet_only_improves() {
    // Exercise defaults even if the caller runs opt-in splice experiments.
    if std::env::var_os("TPDECOMP_MAIN_PROCS_AS_UNITS").is_some() {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "link_ratchet_only_improves"])
            .env_remove("TPDECOMP_MAIN_PROCS_AS_UNITS")
            .output().unwrap();
        assert!(child.status.success(), "{}\n{}",
            String::from_utf8_lossy(&child.stdout), String::from_utf8_lossy(&child.stderr));
        return;
    }

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let work_root = root.join("build/tmp");
    std::fs::create_dir_all(&work_root).unwrap();
    let symbols = system_symbols_at(root);
    let mut seen = HashSet::new();
    let inputs: [(&str, &[u8], &str); 3] = [
        ("OTCHLAN.EXE", include_bytes!("../corpus/OTCHLAN.EXE"), "7.01"),
        ("BOMBKI.EXE", include_bytes!("../corpus/BOMBKI/BOMBKI.EXE"), "7.01"),
        ("DIGIWARR.EXE", include_bytes!("../corpus/DIGIWARR.EXE"), "7.0"),
    ];
    for (filename, raw, expected_version) in inputs {
        let path = Path::new(filename);
        let (version, compiler) = exe_compiler_at(root, raw).unwrap();
        assert_eq!(version, expected_version, "{filename}");
        let units = compiler_units_at(&compiler);
        let toolchain = BundleToolchain {
            compiler: &compiler, units: units.as_deref(), work_root: &work_root, timeout: Some(30),
        };
        let rebuilt = verify_reconstruction(raw, &main_program_file(path), &toolchain, 8, |unsafe_units, rejected, _| {
            reconstruct_exe_bundle_for_link(raw, path, root, symbols.as_ref(), rejected, unsafe_units)
        }).unwrap();
        let linked = rebuilt.outcome.unwrap_or_else(|failure| panic!("{filename}: {}", failure.error));
        let report = rebuilt.report;
        assert!(report.verified, "{filename}: {:?}", report.escalated);
        if filename == "DIGIWARR.EXE" {
            assert_eq!(linked.link.executable.as_slice(), raw);
            assert_eq!(report.rounds, 1);
            assert!(report.rtl_unsafe.is_empty());
            let stock = report.stock_system.unwrap();
            assert_eq!((stock.kept, stock.required), (11, 26));
            assert_eq!(stock.missing, [1, 11, 14, 16, 19, 21, 25, 27, 28, 31, 33, 34, 35, 42, 44]);
            assert_eq!((stock.calls_to_missing, stock.calls), (166, 1027));
            assert!(!stock.byte_perfect);
            assert!(linked.files.sources.contains_key("SYSLINK.PAS"));
            assert!(!linked.files.sources.contains_key("TPD1A34.PAS"));
            let rows = &linked.verification.rows;
            assert!(!rows.iter().any(|row| row.filename == "SYSLINK.PAS"));
            let system = rows.iter().find(|row| row.filename == "SYSTEM.TPU").unwrap();
            assert_eq!((system.orig_relocs, system.new_relocs), (Some(7), Some(7)));
            let table = bundle_table(&linked.files.ledger_files(), rows, &linked.files.span_counts, true);
            assert!(!table.contains("SYSLINK.PAS"), "{table}");
            let system_line = table.lines().find(|line| line.contains("SYSTEM.TPU")).unwrap();
            assert!(system_line.contains("\x1b[38;2;0;255;255m[TPU req due to 11/26 blocks used]\x1b[0m"),
                "{system_line}");
        }

        for &(game, expected) in LINK_RATCHET.iter().filter(|&&(game, _)| game == filename) {
            let row = linked.verification.rows.iter().find(|row| row.filename == expected)
                .unwrap_or_else(|| panic!("{filename}: missing ledger row {expected}"));
            assert_eq!(row.orig_size.unwrap(), row.linked_size.unwrap(), "{filename}: {expected}");
            assert_eq!(row.content_diffs, Some(0), "{filename}: {expected}");
            if expected.starts_with("TPD") && expected.ends_with(".PAS") {
                let source = &linked.files.sources[expected];
                assert!(!source.contains("{$L "), "{filename}: {expected} became an object wrapper");
                assert!(!linked.files.span_counts[expected].blocked, "{filename}: {expected}");
            }
            seen.insert((game, expected));
        }
    }
    assert_eq!(seen, LINK_RATCHET.iter().copied().collect());
}
