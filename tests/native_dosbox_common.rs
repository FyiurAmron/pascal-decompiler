#![cfg(not(feature = "python"))]

use std::path::Path;

use tpdecomp_rs::bundle_link::{verify_prepared_bundle, BundleToolchain};
use tpdecomp_rs::emu::{compile_make, compiler_units_at, verified_compiler_at, CompilerBuild};
use tpdecomp_rs::exe::{decode_main, qualify_segments, SegmentKind};
use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle;
use tpdecomp_rs::mz::parse_mz_bytes;
use tpdecomp_rs::toolchain::bundled_tpls_at;

#[test]
#[ignore = "requires Turbo Pascal 7.01 and a DOS emulator"]
fn dos_unit_bundle_annotates_code_match() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = verified_compiler_at(root, "7.01").unwrap();
    let units = compiler_units_at(&compiler);
    let work_root = root.join("build/tmp");
    let toolchain = BundleToolchain {
        compiler: &compiler, units: units.as_deref(), work_root: &work_root, timeout: Some(30),
    };
    let sources = [("DU".into(), concat!(
        "program DU;\nuses Dos;\nvar H, M, S, C: Word;\n",
        "begin\n  GetTime(H, M, S, C);\nend.\n",
    ).into())].into();
    let output = compile_make(&CompilerBuild {
        compiler: &compiler, units: units.as_deref(), work_root: &work_root,
        sources: &sources, timeout: Some(30), objects: None, mtimes: &Default::default(),
    }, "DU").unwrap();
    let raw = output.get("DU.EXE").unwrap_or_else(|| panic!("{:?}", output.get("DU.LOG")));
    let bundle = reconstruct_exe_bundle(raw, Path::new("DU.EXE"), root, None).unwrap();
    let stubs: Vec<_> = bundle.sources.iter().filter(|(name, text)| {
        name.starts_with("_TPD") && name.ends_with(".PAS") && text.contains("{ stock code match: Dos (")
    }).collect();
    let [(name, stub)] = stubs.as_slice() else { panic!("expected one Dos stub: {stubs:?}") };
    assert!(stub.contains("procedure GetTime;") || stub.contains("procedure GetTime(var"));
    assert!(!stub.contains("procedure P0036"));
    let object = name.trim_start_matches('_').replace(".PAS", ".OBJ");
    assert!(!bundle.binaries.contains_key(&object));
    let mains: Vec<_> = bundle.sources.iter().filter(|(name, _)| {
        name.ends_with(".PAS") && !name.starts_with("TPD") && !name.starts_with("_TPD")
    }).collect();
    let [(_, main)] = mains.as_slice() else { panic!("expected one main: {mains:?}") };
    assert!(main.contains("GetTime"));
    assert!(main.contains(", Dos;") || main.contains("uses Dos;"));

    let rebuilt = verify_prepared_bundle(raw, &bundle, &toolchain).unwrap();
    let original = parse_mz_bytes(raw).unwrap();
    let new = parse_mz_bytes(&rebuilt.link.executable).unwrap();
    let libraries = bundled_tpls_at(root).unwrap();
    let segments = qualify_segments(&original, decode_main(&original).system_segment, &libraries);
    let paragraphs: Vec<_> = segments.iter().filter(|segment| segment.kind == SegmentKind::Unit)
        .map(|segment| segment.paragraph as usize).collect();
    let [paragraph] = paragraphs.as_slice() else { panic!("unexpected original units: {paragraphs:?}") };
    let map = tpdecomp_rs::mapfile::parse_map_text(&String::from_utf8_lossy(&rebuilt.link.map)).unwrap();
    let linked = *map.segments.iter().find(|(_, name)| *name == "Dos").unwrap().0 as usize;
    assert_eq!(original.image[paragraph * 16..paragraph * 16 + 128], new.image[linked * 16..linked * 16 + 128]);
}

#[test]
#[ignore = "requires Turbo Pascal 7.01 and a DOS emulator"]
fn cyclic_pair_roundtrip() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = verified_compiler_at(root, "7.01").unwrap();
    let units = compiler_units_at(&compiler);
    let work_root = root.join("build/tmp");
    let toolchain = BundleToolchain {
        compiler: &compiler, units: units.as_deref(), work_root: &work_root, timeout: Some(30),
    };
    let sources = [
        ("UA".into(), concat!(
            "unit UA;\ninterface\nprocedure PA(n: integer);\nimplementation\nuses UB;\n",
            "procedure PA(n: integer);\nbegin\n  if n > 0 then PB(n - 1);\nend;\nend.\n",
        ).into()),
        ("UB".into(), concat!(
            "unit UB;\ninterface\nuses UA;\nprocedure PB(n: integer);\nimplementation\n",
            "procedure PB(n: integer);\nbegin\n  if n > 0 then PA(n - 1);\nend;\nend.\n",
        ).into()),
        ("MAINP".into(), "program MainP;\nuses UA, UB;\nbegin\n  PA(3);\nend.\n".into()),
    ].into();
    let output = compile_make(&CompilerBuild {
        compiler: &compiler, units: units.as_deref(), work_root: &work_root,
        sources: &sources, timeout: Some(30), objects: None, mtimes: &Default::default(),
    }, "MAINP").unwrap();
    let raw = output.get("MAINP.EXE").unwrap_or_else(|| panic!("{:?}", output.get("MAINP.LOG")));
    let bundle = reconstruct_exe_bundle(raw, Path::new("MAINP.EXE"), root, None).unwrap();
    assert!(bundle.sources.contains_key("TPD0002.PAS"));
    assert!(bundle.sources.contains_key("TPD0004.PAS"));
    let rebuilt = verify_prepared_bundle(raw, &bundle, &toolchain).unwrap();
    let original = parse_mz_bytes(raw).unwrap();
    let new = parse_mz_bytes(&rebuilt.link.executable).unwrap();
    let old_ranges = original.relocation_segment_ranges();
    let new_ranges = new.relocation_segment_ranges();
    let sizes = |ranges: &[(i64, i64)]| ranges[1..3].iter().map(|&(lo, hi)| hi - lo).collect::<Vec<_>>();
    assert_eq!(sizes(&old_ranges), sizes(&new_ranges));
    for (&(lo, hi), &(new_lo, new_hi)) in old_ranges[1..3].iter().zip(&new_ranges[1..3]) {
        assert_eq!(original.image[(lo * 16) as usize..(hi * 16) as usize],
            new.image[(new_lo * 16) as usize..(new_hi * 16) as usize]);
    }
}
