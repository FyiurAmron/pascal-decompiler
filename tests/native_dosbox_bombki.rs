#![cfg(not(feature = "python"))]

fn linked_named_bombki() -> &'static tpdecomp_rs::bundle_link::VerifiedBundleLink {
    use std::path::Path;
    use std::sync::LazyLock;
    use tpdecomp_rs::bundle_link::{verify_reconstruction, BundleToolchain, VerifiedBundleLink};
    use tpdecomp_rs::emu::{compiler_units_at, verified_compiler_at};
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_with_policy;

    static LINK: LazyLock<VerifiedBundleLink> = LazyLock::new(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let path = root.join("corpus/BOMBKI/BOMBKI.EXE");
        let raw = include_bytes!("../corpus/BOMBKI/BOMBKI.EXE");
        let compiler = verified_compiler_at(root, "7.01").unwrap();
        let units = compiler_units_at(&compiler);
        let symbols = tpdecomp_rs::toolchain::system_symbols_at(root);
        let work_root = root.join("build/tmp");
        std::fs::create_dir_all(&work_root).unwrap();
        let toolchain = BundleToolchain {
            compiler: &compiler, units: units.as_deref(), work_root: &work_root, timeout: Some(30),
        };
        let rebuilt = verify_reconstruction(raw, "BOMBKI.PAS", &toolchain, 8, |forced, rejected, _| {
            reconstruct_exe_bundle_with_policy(raw, &path, root, symbols.as_ref(), Some(rejected), forced)
        }).unwrap();
        let linked = rebuilt.outcome.unwrap_or_else(|failure| panic!("{}", failure.error));
        assert!(rebuilt.report.verified, "{:?}", rebuilt.report.escalated);
        linked
    });
    &LINK
}

#[test]
#[ignore = "requires the installed Turbo Pascal 7.01 compiler and a DOS emulator"]
fn bombki_tpu_names_stay_byte_perfect() {
    let linked = linked_named_bombki();
    assert!(linked.verification.byte_exact);
    assert_eq!(linked.link.executable.as_slice(), include_bytes!("../corpus/BOMBKI/BOMBKI.EXE"));
}

#[cfg(unix)]
#[test]
#[ignore = "requires the installed Turbo Pascal compiler and a DOS emulator"]
fn cli_force_extract_signatures() {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::Path;
    use std::process::Command;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let directory = root.join(format!("build/tmp/native-force-signatures-{}", std::process::id()));
    fs::create_dir_all(directory.parent().unwrap()).unwrap();
    fs::create_dir(&directory).unwrap();
    symlink(root.join("tools"), directory.join("tools")).unwrap();
    // The CLI locates its installation from the executable, before the cwd.
    // Give it a private installation so a warm checkout cache cannot help.
    let binary = directory.join("tpdecomp");
    fs::copy(env!("CARGO_BIN_EXE_tpdecomp"), &binary).unwrap();
    fs::copy(root.join("tpdecomp.ini"), directory.join("tpdecomp.ini")).unwrap();
    let cache = tpdecomp_rs::tpu_signatures::signature_cache_path(&directory);
    assert!(!cache.exists());
    let output = Command::new(binary).current_dir(&directory)
        .arg(root.join("corpus/BOMBKI/BOMBKI.EXE"))
        .args(["--project-dir", "bundle", "--force-extract-signatures"])
        .output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(cache.is_file());
    assert!(directory.join("bundle/BOMBKI.PAS").is_file());
    fs::remove_dir_all(directory).unwrap();
}

#[test]
#[ignore = "requires the installed Turbo Pascal 7.01 compiler and a DOS emulator"]
fn bombki_tpu_units_list_segment_rows() {
    use tpdecomp_rs::ledger::LedgerRow;

    let rows = &linked_named_bombki().verification.rows;
    let by_name: std::collections::HashMap<_, _> = rows.iter()
        .map(|row| (row.filename.as_str(), row)).collect();
    let fields = |row: &LedgerRow| (
        row.orig_size, row.linked_size, row.linked_para, row.content_diffs, row.orig_relocs, row.new_relocs,
    );
    for stem in ["PRZEDM", "MONSTRA", "SWIAT"] {
        let source = by_name[format!("{stem}.PAS").as_str()];
        let tpu = by_name[format!("{stem}.TPU").as_str()];
        assert!(source.orig_size.is_some(), "{stem}");
        assert_eq!(source.content_diffs, Some(0), "{stem}");
        assert_eq!(fields(tpu), fields(source), "{stem}");
    }
}

#[test]
#[ignore = "requires the installed Turbo Pascal 7.01 compiler and a DOS emulator"]
fn rebuilds_raw_bombki_byte_for_byte() {
    use std::path::Path;
    use tpdecomp_rs::bundle_link::{verify_reconstruction, BundleToolchain};
    use tpdecomp_rs::emu::{compiler_units_at, verified_compiler_at};
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_with_policy;
    use tpdecomp_rs::toolchain::system_symbols_at;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = verified_compiler_at(root, "7.01").unwrap();
    let units = compiler_units_at(&compiler);
    let symbols = system_symbols_at(root);
    let toolchain = BundleToolchain {
        compiler: &compiler, units: units.as_deref(), work_root: &root.join("build/tmp"), timeout: Some(30),
    };
    let raw = include_bytes!("../corpus/BOMBKI/BOMBKI.EXE");
    let rebuilt = verify_reconstruction(raw, "BOMBKI.PAS", &toolchain, 3, |forced, rejected, _| {
        reconstruct_exe_bundle_with_policy(
            raw, Path::new("BOMBKI.EXE"), root, symbols.as_ref(), Some(rejected), forced,
        )
    }).unwrap();
    assert!(rebuilt.report.verified);
    let linked = rebuilt.outcome.unwrap_or_else(|failure| panic!("{}", failure.error));
    assert!(linked.verification.byte_exact);
    assert_eq!(linked.link.executable.as_slice(), raw);
    for expected in ["BOMBKI.PAS", "TPD0F5D.PAS", "TPD129D.PAS", "TPD1BC4.PAS", "_TPD1C0F.PAS"] {
        let row = linked.verification.rows.iter().find(|row| row.filename == expected)
            .unwrap_or_else(|| panic!("missing ledger row {expected}"));
        assert_eq!(row.linked_size.unwrap(), row.orig_size.unwrap(), "{expected}");
        assert_eq!(row.content_diffs.unwrap_or(0), 0, "{expected}");
    }
}
