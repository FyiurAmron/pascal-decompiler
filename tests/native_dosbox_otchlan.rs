#![cfg(not(feature = "python"))]

fn verify_otchlan(raw: &[u8], filename: &str, main_file: &str) -> tpdecomp_rs::bundle_link::VerifiedReconstruction {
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
    verify_reconstruction(raw, main_file, &toolchain, 3, |forced, rejected, _| {
        reconstruct_exe_bundle_with_policy(
            raw, Path::new(filename), root, symbols.as_ref(), Some(rejected), forced,
        )
    }).unwrap()
}

#[test]
#[ignore = "requires the installed Turbo Pascal 7.01 compiler and a DOS emulator"]
fn otchlan_cracked_bundle_is_byte_perfect() {
    let raw = include_bytes!("../corpus/OTCHLAN.CRACKED.EXE");
    let rebuilt = verify_otchlan(raw, "OTCHLAN.CRACKED.EXE", "OTCHLAN_.PAS");
    assert!(rebuilt.report.verified);
    let linked = rebuilt.outcome.unwrap_or_else(|failure| panic!("{}", failure.error));
    assert_eq!(linked.link.executable.as_slice(), raw);
}

#[test]
#[ignore = "requires the installed Turbo Pascal 7.01 compiler and a DOS emulator"]
fn compiles_raw_otchlan_bundle() {
    let raw = include_bytes!("../corpus/OTCHLAN.EXE");
    let rebuilt = verify_otchlan(raw, "OTCHLAN.EXE", "OTCHLAN.PAS");
    let linked = rebuilt.outcome.unwrap_or_else(|failure| panic!("{}", failure.error));
    assert!(linked.verification.byte_exact);
    assert_eq!(linked.link.executable.as_slice(), raw);
    let original = tpdecomp_rs::mz::parse_mz_bytes(raw).unwrap();
    let rebuilt = tpdecomp_rs::mz::parse_mz_bytes(&linked.link.executable).unwrap();
    let original_ds = original.reloc_targets().into_iter().max().unwrap() as usize * 16;
    let rebuilt_ds = rebuilt.reloc_targets().into_iter().max().unwrap() as usize * 16;
    assert_eq!(&original.image[original_ds..], &rebuilt.image[rebuilt_ds..]);
    // The first pre-entry load of G58AC must use its original DS offset.
    assert_eq!(&rebuilt.image[0x04BE..0x04C1], &original.image[0x04BE..0x04C1]);
    // The following owner's leading filler must remain in its declaration.
    assert_eq!(&rebuilt.image[0x4CD5..0x4CD8], &original.image[0x4CD5..0x4CD8]);
    // The recursive call enters the regenerated frame, not the BASM body.
    assert_eq!(&rebuilt.image[0xAA64..0xAA67], &original.image[0xAA64..0xAA67]);
    let source = &linked.files.sources["OTCHLAN.PAS"];
    assert!(source.contains("procedure TPD_CODE_PREFIX_14(A0: Integer; A1: Integer; var A2: string);"));
    assert!(source.contains("procedure TPD_CODE_PREFIX_15(var A0: Word);"));
    if std::env::var("TPDECOMP_MAIN_PROCS_AS_UNITS").as_deref() == Ok("1") {
        assert!(source.contains("for L2843 := 1 to Length(G0346[L2824].F000B) do begin"));
        assert!(source.contains("L1536 := L1536 + L1280;"));
        assert!(linked.files.sources.values().any(|unit| {
            unit.contains("G0346: array[1..20] of T0346;")
        }));
        assert!(source.contains("procedure TPD_CODE_PREFIX_16(A0: string);"));
    } else {
        assert!(source.contains("procedure TPD_CODE_PREFIX_16(const A0: string);"));
    }
    assert!(source.contains("procedure TPD_CODE_PREFIX_17(A0: Byte);"));
}
