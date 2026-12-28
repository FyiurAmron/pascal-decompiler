#![cfg(not(feature = "python"))]

//! TP 5.x executables through the pipeline that TPC 7.0 programs use.

use std::path::Path;
use tpdecomp_rs::compiler_profile::{CompilerProfile, CompilerVersion};
use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_without_ledger;
use tpdecomp_rs::reindent::code_ratio;

const BUBBLE: &[u8] = include_bytes!("../corpus/BUBBLE.EXE");
const DIGIWARR: &[u8] = include_bytes!("../corpus/DIGIWARR.EXE");

/// Assembly lines left per source. Lower a value when a matcher improves.
const ASSEMBLY: [(&str, usize); 2] = [("BUBBLE.PAS", 0), ("TPD0449.PAS", 0)];

#[test]
fn executables_select_their_profile() {
    assert_eq!(CompilerProfile::detect(BUBBLE).version, CompilerVersion::Tp50);
    assert_eq!(CompilerProfile::detect(DIGIWARR), CompilerProfile::TP70);
    assert_eq!(CompilerProfile::detect(b"MZ"), CompilerProfile::TP70);
}

#[test]
fn bubble_assembly_does_not_grow() {
    let files = reconstruct_exe_bundle_without_ledger(BUBBLE, Path::new("BUBBLE.EXE"), Path::new("."), None).unwrap();
    for (name, expected) in ASSEMBLY {
        assert_eq!(code_ratio(&files.sources[name]).1, expected, "{name}");
    }
}

#[test]
#[ignore = "requires TPC 5.5"]
fn lifted_expressions_recompile_to_the_same_image() {
    use tpdecomp_rs::emu::{compile_make, verified_compiler_at, CompilerBuild};
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = verified_compiler_at(root, "5.5").unwrap();
    let build = |source: String| {
        let sources = [("EXPRS".into(), source)].into();
        compile_make(&CompilerBuild {
            compiler: &compiler, units: None, sources: &sources,
            work_root: &root.join("build/tmp"), timeout: Some(30),
            objects: Some(&Default::default()), mtimes: &Default::default(),
        }, "EXPRS").unwrap()["EXPRS.EXE"].clone()
    };
    let control = build(include_str!("fixtures/tp55/EXPRS.PAS").into());
    let files = reconstruct_exe_bundle_without_ledger(&control, Path::new("EXPRS.EXE"), root, None).unwrap();
    let lifted = &files.sources["EXPRS.PAS"];
    assert_eq!(code_ratio(lifted).1, 0, "{lifted}");
    let image = |exe: &[u8]| tpdecomp_rs::mz::parse_mz_bytes(exe).unwrap().image;
    assert_eq!(image(&build(lifted.clone())), image(&control));
}

#[test]
#[ignore = "requires TPC 5.0"]
fn bubble_rebuilds_the_input() {
    use tpdecomp_rs::bundle_link::{verify_prepared_bundle, BundleToolchain};
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = tpdecomp_rs::emu::verified_compiler_at(root, "5.0").unwrap();
    let files = reconstruct_exe_bundle_without_ledger(BUBBLE, Path::new("BUBBLE.EXE"), root, None).unwrap();
    let toolchain = BundleToolchain {
        compiler: &compiler, units: None, work_root: &root.join("build/tmp"), timeout: Some(60),
    };
    let linked = verify_prepared_bundle(BUBBLE, &files, &toolchain).map_err(|error| error.to_string()).unwrap();
    assert!(linked.verification.byte_exact, "{:?}", linked.verification.differences);
    assert!(linked.link.executable == BUBBLE);
}

/// Each body takes the order of matchers that leaves less assembly, not the
/// one that suits most programs of its compiler.
#[test]
fn either_order_of_matchers_serves_every_version() {
    for (raw, name, assembly) in [
        (&include_bytes!("../corpus/synthetic/probes/5.5/P303.EXE")[..], "P303", 16),
        (include_bytes!("../corpus/synthetic/probes/7.01/P029.EXE"), "P029", 0),
    ] {
        let path = format!("{name}.EXE");
        let files = reconstruct_exe_bundle_without_ledger(raw, Path::new(&path), Path::new("."), None).unwrap();
        let source = &files.sources[&format!("{name}.PAS")];
        assert_eq!(code_ratio(source).1, assembly, "{source}");
    }
}
