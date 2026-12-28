#![cfg(not(feature = "python"))]

//! TP 5.x executables through the pipeline that TPC 7.0 programs use.

use std::path::Path;
use tpdecomp_rs::compiler_profile::{CompilerProfile, CompilerVersion};
use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_5x;
use tpdecomp_rs::reindent::code_ratio;

const BUBBLE: &[u8] = include_bytes!("../corpus/BUBBLE.EXE");
const DIGIWARR: &[u8] = include_bytes!("../corpus/DIGIWARR.EXE");

/// Assembly lines left per source. Lower a value when a matcher improves.
const ASSEMBLY: [(&str, usize); 2] = [("BUBBLE.PAS", 4724), ("TPD0449.PAS", 235)];

#[test]
fn executables_select_their_profile() {
    assert_ne!(CompilerProfile::detect(BUBBLE).version, CompilerVersion::Tp70);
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
