#![cfg(not(feature = "python"))]

//! TP 5.x executables through the pipeline that TPC 7.0 programs use.

use std::path::Path;
use tpdecomp_rs::compiler_profile::{CompilerProfile, CompilerVersion};
use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_5x;
use tpdecomp_rs::reindent::code_ratio;

const BUBBLE: &[u8] = include_bytes!("../corpus/BUBBLE.EXE");
const DIGIWARR: &[u8] = include_bytes!("../corpus/DIGIWARR.EXE");

/// Assembly lines left per source. Lower a value when a matcher improves.
const ASSEMBLY: [(&str, usize); 2] = [("BUBBLE.PAS", 994), ("TPD0449.PAS", 211)];

#[test]
fn executables_select_their_profile() {
    assert_eq!(CompilerProfile::detect(BUBBLE).version, CompilerVersion::Tp50);
    assert_eq!(CompilerProfile::detect(DIGIWARR), CompilerProfile::TP70);
    assert_eq!(CompilerProfile::detect(b"MZ"), CompilerProfile::TP70);
    assert!(reconstruct_exe_bundle_5x(DIGIWARR, Path::new("DIGIWARR.EXE"), Path::new(".")).is_err());
}

#[test]
fn bubble_assembly_does_not_grow() {
    let files = reconstruct_exe_bundle_5x(BUBBLE, Path::new("BUBBLE.EXE"), Path::new(".")).unwrap();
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
    let files = reconstruct_exe_bundle_5x(&control, Path::new("EXPRS.EXE"), root).unwrap();
    let lifted = &files.sources["EXPRS.PAS"];
    assert_eq!(code_ratio(lifted).1, 0, "{lifted}");
    // The bundle names the System segment as a unit, which TPC links itself.
    let source = lifted.lines().filter(|line| !line.starts_with("uses ")).collect::<Vec<_>>().join("\n");
    let image = |exe: &[u8]| tpdecomp_rs::mz::parse_mz_bytes(exe).unwrap().image;
    assert_eq!(image(&build(source + "\n")), image(&control));
}
