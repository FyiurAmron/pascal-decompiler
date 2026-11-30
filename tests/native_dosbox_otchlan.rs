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

mod crt {
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;

    use indexmap::IndexMap;
    use tpdecomp_rs::bundle_link::{verify_prepared_bundle, BundleToolchain};
    use tpdecomp_rs::bundle_render::BundleFiles;
    use tpdecomp_rs::emu::{compile_make, compiler_units_at, verified_compiler_at, CompilerBuild};
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_with_splice;
    use tpdecomp_rs::mz::{parse_mz_bytes, Mz};
    use tpdecomp_rs::toolchain::system_symbols_at;
    use tpdecomp_rs::tpu_layout::{read_tpu, TpuVersion};

    const RAW: &[u8] = include_bytes!("../corpus/OTCHLAN.EXE");

    struct Build {
        compiler: PathBuf,
        units: Option<PathBuf>,
        work_root: PathBuf,
        bundle: BundleFiles,
        sources: IndexMap<String, String>,
        objects: IndexMap<String, Vec<u8>>,
        direct: IndexMap<String, Vec<u8>>,
    }

    impl Build {
        fn compile(&self, sources: &IndexMap<String, String>, objects: &IndexMap<String, Vec<u8>>)
            -> IndexMap<String, Vec<u8>>
        {
            let output = compile_make(&CompilerBuild {
                compiler: &self.compiler, units: self.units.as_deref(), work_root: &self.work_root,
                sources, timeout: Some(30), objects: Some(objects), mtimes: &Default::default(),
            }, "OTCHLAN").unwrap();
            assert!(output.contains_key("OTCHLAN.EXE"), "{:?}",
                output.get("OTCHLAN.LOG").map(|log| String::from_utf8_lossy(log)));
            output
        }
    }

    fn build() -> &'static Build {
        static BUILD: OnceLock<Build> = OnceLock::new();
        BUILD.get_or_init(|| {
            let root = Path::new(env!("CARGO_MANIFEST_DIR"));
            let compiler = verified_compiler_at(root, "7.01").unwrap();
            let units = compiler_units_at(&compiler);
            let symbols = system_symbols_at(root);
            let bundle = reconstruct_exe_bundle_with_splice(RAW, Path::new("OTCHLAN.EXE"), root,
                symbols.as_ref(), Some(&Default::default()), &Default::default(), true).unwrap();
            let sources = bundle.sources.iter()
                .map(|(name, text)| (name.strip_suffix(".PAS").unwrap().into(), text.clone())).collect();
            let mut objects: IndexMap<_, _> = bundle.binaries.iter()
                .filter(|(name, _)| !name.starts_with('_') && name.as_str() != "Crt.OBJ")
                .map(|(name, bytes)| {
                    let filename = if name.ends_with(".TPU") { name.to_uppercase() } else { name.clone() };
                    (filename, bytes.clone())
                }).collect();
            // TPC resolves Crt from TURBO.TPL before considering a loose TPU.
            let stock = std::fs::read(compiler.join("TURBO.TPL")).unwrap();
            let patched = tpdecomp_rs::tpu_layout::splice_library_unit(&stock, &objects["CRT.TPU"]).unwrap();
            objects.insert("TURBO.TPL".into(), patched);
            let mut build = Build {
                compiler, units, work_root: root.join("build/tmp"), bundle, sources, objects,
                direct: IndexMap::new(),
            };
            build.direct = build.compile(&build.sources, &build.objects);
            build
        })
    }

    #[test]
    #[ignore = "requires Turbo Pascal 7.01 and a DOS emulator"]
    fn linked_crt_carries_the_patched_code() {
        use tpdecomp_rs::{ledger::origin_paragraph, mapfile::parse_map_text, stock_patch::parse_stock_patch};

        let build = build();
        let baked = read_tpu(&build.bundle.binaries["Crt.TPU"], TpuVersion::Tp70).unwrap();
        let block = &baked.code.blocks[2];
        let original = parse_mz_bytes(RAW).unwrap();
        let linked = parse_mz_bytes(&build.direct["OTCHLAN.EXE"]).unwrap();
        let map = parse_map_text(&String::from_utf8_lossy(&build.direct["OTCHLAN.MAP"])).unwrap();
        let linked_para = *map.segments.iter().find(|(_, name)| *name == "Crt").unwrap().0;
        let wrapper = build.bundle.sources.get("_Crt.PAS")
            .unwrap_or_else(|| &build.bundle.sources["Crt.PAS"]);
        let original_para = origin_paragraph(wrapper).unwrap();
        fn code_at<'a>(mz: &'a Mz, para: i64, baked: &[u8]) -> &'a [u8] {
            let start = (para * 16) as usize;
            let segment = &mz.image[start..(start + 4096).min(mz.image.len())];
            let pos = segment.windows(32).position(|window| window == &baked[..32])
                .expect("Crt code block not found in the segment");
            &segment[pos..pos + baked.len()]
        }
        let linked_code = code_at(&linked, linked_para, &block.code);
        let original_code = code_at(&original, original_para, &block.code);
        let rebased: std::collections::HashSet<_> = block.relocs.iter()
            .flat_map(|reloc| [reloc.offset as usize, reloc.offset as usize + 1]).collect();
        for (offset, (&fresh, &baked)) in linked_code.iter().zip(&block.code).enumerate() {
            if !rebased.contains(&offset) {
                assert_eq!(fresh, baked, "code block offset {offset:04X}");
            }
        }
        let patch = parse_stock_patch(include_str!("../tools/tp701.patches/crt.tpu.patch.1")).unwrap();
        for span in patch.spans {
            for (index, byte) in span.patched.iter().enumerate() {
                let offset = span.offset + index;
                if !rebased.contains(&offset) {
                    assert_eq!(linked_code[offset], *byte, "linked patch offset {offset:04X}");
                    assert_eq!(original_code[offset], *byte, "original patch offset {offset:04X}");
                }
            }
            assert_ne!(span.original, span.patched);
        }
        let game_relocs: std::collections::HashSet<_> = original.relocs.iter()
            .filter(|(para, _)| *para == original_para)
            .flat_map(|&(_, offset)| [offset as usize, offset as usize + 1]).collect();
        let orig_start = (original_para * 16) as usize;
        let link_start = (linked_para * 16) as usize;
        for offset in 0..1568 {
            if !game_relocs.contains(&offset) {
                assert_eq!(original.image[orig_start + offset], linked.image[link_start + offset],
                    "segment offset {offset:04X}");
            }
        }
    }

    #[test]
    #[ignore = "requires Turbo Pascal 7.01 and a DOS emulator"]
    fn otchlan_minted_tpu_links_standalone() {
        let build = build();
        let tpu = &build.direct["Crt.TPU"];
        assert_eq!(read_tpu(tpu, TpuVersion::Tp70).unwrap().code.name, "Crt");
        let mut sources = build.sources.clone();
        let mut objects = build.objects.clone();
        assert!(sources.shift_remove("Crt").is_some());
        objects.shift_remove("Crt.OBJ");
        objects.insert("CRT.TPU".into(), tpu.clone());
        let again = build.compile(&sources, &objects);
        assert_eq!(again["OTCHLAN.EXE"], build.direct["OTCHLAN.EXE"]);
    }

    #[test]
    #[ignore = "requires Turbo Pascal 7.01 and a DOS emulator"]
    fn otchlan_link_ledger_applies_tpu_bundle() {
        let build = build();
        let verified = verify_prepared_bundle(RAW, &build.bundle, &BundleToolchain {
            compiler: &build.compiler, units: build.units.as_deref(), work_root: &build.work_root,
            timeout: Some(30),
        }).unwrap();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        assert_eq!(tpdecomp_rs::emu::exe_compiler_at(root, RAW).unwrap().0, "7.01");
        let files = &verified.files;
        assert!(files.binaries.contains_key("Crt.TPU"));
        assert!(!files.sources.contains_key("Crt.PAS"));
        assert!(!files.binaries.contains_key("Crt.OBJ"));
        let audit = &files.sources["_Crt.PAS"];
        assert!(audit.starts_with("unit _Crt;\n"));
        assert!(audit.contains("{$L _Crt.OBJ}"));
        assert!(audit.contains("{ patch Crt.1 }"));
        let rows = &verified.verification.rows;
        assert!(!rows.iter().any(|row| matches!(row.filename.as_str(), "Crt.PAS" | "_Crt.PAS")));
        let matches: Vec<_> = rows.iter().filter(|row| row.filename == "Crt.TPU").collect();
        let [row] = matches.as_slice() else { panic!("expected one Crt.TPU row") };
        assert_eq!(row.linked_para, Some(0x1b4c));
        assert_eq!((row.orig_size, row.linked_size), (Some(1568), Some(1568)));
        let mut sources = build.sources.clone();
        sources.shift_remove("Crt");
        assert!(!sources.contains_key("Crt1") && !sources.contains_key("_Crt1"));
        let mut objects = build.objects.clone();
        objects.shift_remove("Crt.OBJ");
        objects.insert("CRT.TPU".into(), files.binaries["Crt.TPU"].clone());
        let again = build.compile(&sources, &objects);
        assert_eq!(again["OTCHLAN.EXE"], build.direct["OTCHLAN.EXE"]);
    }
}
