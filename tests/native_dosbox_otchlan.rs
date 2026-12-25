#![cfg(not(feature = "python"))]

fn verify_otchlan(raw: &[u8], filename: &str, main_file: &str) -> tpdecomp_rs::bundle_link::VerifiedReconstruction {
    use std::path::Path;
    use tpdecomp_rs::bundle_link::{verify_reconstruction, BundleToolchain};
    use tpdecomp_rs::emu::{compiler_units_at, verified_compiler_at};
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_for_link;
    use tpdecomp_rs::toolchain::system_symbols_at;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = verified_compiler_at(root, "7.01").unwrap();
    let units = compiler_units_at(&compiler);
    let symbols = system_symbols_at(root);
    let toolchain = BundleToolchain {
        compiler: &compiler, units: units.as_deref(), work_root: &root.join("build/tmp"), timeout: Some(30),
    };
    verify_reconstruction(raw, main_file, &toolchain, 3, |unsafe_units, rejected, _| {
        reconstruct_exe_bundle_for_link(
            raw, Path::new(filename), root, symbols.as_ref(), rejected, unsafe_units,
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
    if std::env::var_os("TPDECOMP_MAIN_PROCS_AS_UNITS").as_deref() != Some(std::ffi::OsStr::new("0")) {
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
    use tpdecomp_rs::bundle_link::{link_bundle, verify_prepared_bundle, BundleToolchain, VerifiedBundleLink};
    use tpdecomp_rs::bundle_render::BundleFiles;
    use tpdecomp_rs::emu::{compile_make, compiler_units_at, verified_compiler_at, CompilerBuild};
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_without_ledger;
    use tpdecomp_rs::mz::{parse_mz_bytes, Mz};
    use tpdecomp_rs::toolchain::system_symbols_at;
    use tpdecomp_rs::tpu_layout::{read_tpu, split_library, TpuVersion};

    const RAW: &[u8] = include_bytes!("../corpus/OTCHLAN.EXE");

    struct Build {
        compiler: PathBuf,
        units: Option<PathBuf>,
        work_root: PathBuf,
        bundle: BundleFiles,
    }

    impl Build {
        fn compile(&self, sources: &IndexMap<String, String>, objects: &IndexMap<String, Vec<u8>>,
            units: Option<&Path>)
            -> IndexMap<String, Vec<u8>>
        {
            let output = compile_make(&CompilerBuild {
                compiler: &self.compiler, units, work_root: &self.work_root,
                sources, timeout: Some(30), objects: Some(objects), mtimes: &Default::default(),
            }, "OTCHLAN").unwrap();
            assert!(output.contains_key("OTCHLAN.EXE"), "{:?}",
                output.get("OTCHLAN.LOG").map(|log| String::from_utf8_lossy(log)));
            output
        }

        fn sources(&self) -> IndexMap<String, String> {
            self.bundle.sources.iter()
                .map(|(name, text)| (name.strip_suffix(".PAS").unwrap().into(), text.clone())).collect()
        }
    }

    fn build() -> &'static Build {
        static BUILD: OnceLock<Build> = OnceLock::new();
        BUILD.get_or_init(|| {
            let root = Path::new(env!("CARGO_MANIFEST_DIR"));
            let compiler = verified_compiler_at(root, "7.01").unwrap();
            let units = compiler_units_at(&compiler);
            let symbols = system_symbols_at(root);
            let bundle = reconstruct_exe_bundle_without_ledger(
                RAW, &root.join("corpus/OTCHLAN.EXE"), root, symbols.as_ref(),
            ).unwrap();
            let work_root = root.join("build/tmp");
            std::fs::create_dir_all(&work_root).unwrap();
            Build { compiler, units, work_root, bundle }
        })
    }

    struct DirectBuild {
        sources: IndexMap<String, String>,
        objects: IndexMap<String, Vec<u8>>,
        output: IndexMap<String, Vec<u8>>,
    }

    fn provided_build() -> &'static DirectBuild {
        static PROVIDED: OnceLock<DirectBuild> = OnceLock::new();
        PROVIDED.get_or_init(|| {
            // Match Python's workdir_files + compile_make: the provided Crt
            // replaces stock Crt in the library and shadows its audit OBJ.
            let build = build();
            let sources = build.sources();
            let backed: std::collections::HashSet<_> = build.bundle.binaries.keys()
                .filter_map(|name| name.strip_suffix(".TPU").map(str::to_ascii_uppercase)).collect();
            let mut objects = IndexMap::new();
            let stock = std::fs::read(build.compiler.join("TURBO.TPL")).unwrap();
            let mut library = stock.clone();
            let mut binaries: Vec<_> = build.bundle.binaries.iter().collect();
            binaries.sort_unstable_by_key(|(name, _)| *name);
            for (name, bytes) in binaries {
                if name.starts_with('_') {
                    continue;
                }
                if name.ends_with(".TPU") {
                    objects.insert(name.to_ascii_uppercase(), bytes.clone());
                    if let Some(patched) = tpdecomp_rs::tpu_layout::splice_library_unit(&library, bytes) {
                        library = patched;
                    }
                } else if name.strip_suffix(".OBJ").is_some_and(|stem| !backed.contains(&stem.to_ascii_uppercase())) {
                    objects.insert(name.clone(), bytes.clone());
                }
            }
            let crt_in_library = |library: &[u8]| {
                split_library(library).unwrap().into_iter()
                    .find(|unit| unit.name.eq_ignore_ascii_case("Crt")).unwrap().bytes.to_vec()
            };
            assert_ne!(crt_in_library(&stock), crt_in_library(&library));
            assert_eq!(crt_in_library(&library), build.bundle.binaries["Crt.TPU"]);
            assert!(!objects.contains_key("Crt.OBJ"));
            objects.insert("TURBO.TPL".into(), library);
            let output = build.compile(&sources, &objects, build.units.as_deref());
            assert_eq!(output["Crt.TPU"], build.bundle.binaries["Crt.TPU"]);
            DirectBuild { sources, objects, output }
        })
    }

    fn pas_obj_build() -> &'static DirectBuild {
        static DIRECT: OnceLock<DirectBuild> = OnceLock::new();
        DIRECT.get_or_init(|| {
            let build = build();
            let bundle = &build.bundle;
            let sources = build.sources();
            let mut objects: IndexMap<_, _> = bundle.binaries.iter()
                .filter(|(name, _)| !name.starts_with('_') && !name.eq_ignore_ascii_case("Crt.TPU"))
                .map(|(name, bytes)| {
                    let filename = if name.ends_with(".TPU") { name.to_uppercase() } else { name.clone() };
                    (filename, bytes.clone())
                }).collect();
            // TPC searches the TPL first. Remove stock Crt from this private
            // library so the reference has to mint it from the emitted PAS+OBJ.
            assert!(!std::fs::read_dir(&build.compiler).unwrap().any(|entry| {
                entry.unwrap().file_name().to_string_lossy().eq_ignore_ascii_case("CRT.TPU")
            }), "reference compiler directory already contains a loose Crt.TPU");
            let mut without_crt = std::fs::read(build.compiler.join("TURBO.TPL")).unwrap();
            let stock_crt = split_library(&without_crt).unwrap().into_iter()
                .find(|unit| unit.name.eq_ignore_ascii_case("Crt")).unwrap();
            let stock_crt_range = stock_crt.offset..stock_crt.offset + stock_crt.bytes.len();
            without_crt.drain(stock_crt_range);
            assert!(split_library(&without_crt).unwrap().iter().all(|unit| !unit.name.eq_ignore_ascii_case("Crt")));
            objects.insert("TURBO.TPL".into(), without_crt);
            assert!(bundle.sources["Crt.PAS"].contains("{$L Crt.OBJ}"));
            assert!(objects.contains_key("Crt.OBJ"));
            // The audit-only stub supplies the System segment public.
            assert!(sources["Crt"].contains("uses _TPDSYS;"));
            objects.insert("_TPDSYS.OBJ".into(), bundle.binaries["_TPDSYS.OBJ"].clone());
            assert!(!objects.contains_key("_TPD1BAE.OBJ"));
            assert!(!objects.keys().any(|name| name.eq_ignore_ascii_case("Crt.TPU")));
            // Use the native OBJ linker to place the initializer on its
            // actual entry, rather than adding the wrapper's frame to Crt.
            let link = link_bundle(&CompilerBuild {
                compiler: &build.compiler, units: None, work_root: &build.work_root,
                sources: &sources, timeout: Some(30), objects: Some(&objects), mtimes: &Default::default(),
            }, "OTCHLAN", &["Crt".into()].into(), &IndexMap::new()).unwrap();
            let mut output = link.minted_tpus;
            let minted = read_tpu(&output["Crt.TPU"], TpuVersion::Tp70).unwrap();
            assert_eq!(minted.code.entries[0].offset, 0x0d);
            assert_eq!(minted.data_symbols.var_blocks.iter().map(|block| block.size).sum::<i64>(), 20);
            assert_ne!(output["Crt.TPU"], bundle.binaries["Crt.TPU"]);
            assert_eq!(link.executable.as_slice(), RAW);
            output.insert("OTCHLAN.EXE".into(), link.executable);
            DirectBuild { sources, objects, output }
        })
    }

    fn verified_link() -> &'static VerifiedBundleLink {
        static LINK: OnceLock<VerifiedBundleLink> = OnceLock::new();
        LINK.get_or_init(|| {
            let build = build();
            verify_prepared_bundle(RAW, &build.bundle, &BundleToolchain {
                compiler: &build.compiler, units: build.units.as_deref(), work_root: &build.work_root,
                timeout: Some(30),
            }).unwrap()
        })
    }

    fn data_segment(image: &Mz) -> Vec<u8> {
        let target = image.reloc_targets().into_iter().max().unwrap();
        let base = (target * 16) as usize;
        let size = ((image.ss - target) * 16) as usize;
        let mut data = image.image[base..(base + size).min(image.image.len())].to_vec();
        data.resize(size, 0);
        data
    }

    #[test]
    #[ignore = "requires Turbo Pascal 7.01 and a DOS emulator"]
    fn otchlan_bundle_links_split_units() {
        use tpdecomp_rs::exe::{analyse_linked_unit, frame_of};
        use tpdecomp_rs::ledger::build_ledger;
        use tpdecomp_rs::mapfile::parse_map_text;
        use tpdecomp_rs::s6::disassemble_rs;

        let build = build();
        let direct = provided_build();
        let rebuilt = &direct.output;
        let original = parse_mz_bytes(RAW).unwrap();
        let linked = parse_mz_bytes(&rebuilt["OTCHLAN.EXE"]).unwrap();
        for filename in ["TPD0D57.TPU", "TPD13ED.TPU", "Crt.TPU"] {
            assert!(rebuilt.contains_key(filename), "missing {filename}");
        }
        let map = parse_map_text(&String::from_utf8_lossy(&rebuilt["OTCHLAN.MAP"])).unwrap();
        let rows = build_ledger(&original, &linked, &build.bundle.ledger_files(),
            map.segments.clone(), map.empty.clone()).unwrap();
        let main_row = rows.iter().find(|row| row.filename == "OTCHLAN.PAS").unwrap();
        assert_eq!(main_row.content_diffs, Some(0));

        let main = &direct.sources["OTCHLAN"];
        assert!(direct.sources["TPD0D57"].contains("function P66A7(A0: Word): Word;"));
        assert_eq!(main.lines().filter(|line| line.contains("P66A7(") && line.contains(":=")).count(), 11);
        assert!(main.contains("G5888 := TPD0D57.P66A7(2) + 16;"));
        assert!(main.contains("G58A8 := G58A8 - P66A7(100);"));
        assert_eq!(main.matches("G58A8 := 1000;").count(), 2);

        let mut segments: Vec<_> = map.segments.iter().collect();
        segments.sort_unstable_by_key(|(&paragraph, _)| paragraph);
        let order: Vec<_> = segments.iter().map(|(_, name)| name.as_str()).collect();
        assert_eq!(order, ["Otchlan", "TPD0CFB", "TPD0D57", "TPD13ED", "TPD17C6", "Dos", "Crt", "System"]);

        let mut checked = 0;
        for (stem, paragraph) in [("TPD0D57", 0x0d57), ("TPD13ED", 0x13ed),
            ("TPD17C6", 0x17c6), ("TPD0CFB", 0x0cfb)] {
            let analysis = analyse_linked_unit(&original, paragraph).unwrap();
            let base = (paragraph * 16) as usize;
            let expected: IndexMap<_, _> = analysis.code.spans.into_iter().map(|(start, end)| {
                let raw = &original.image[base + start as usize..base + end as usize];
                let frame = frame_of(&disassemble_rs(raw, start, &Default::default()));
                (format!("P{start:04X}"), frame.size)
            }).collect();
            let tpu = read_tpu(&rebuilt[&format!("{stem}.TPU")], TpuVersion::Tp70).unwrap();
            for proc in &tpu.code_symbols.procs {
                let Some(size) = expected.get(&proc.name) else { continue };
                let entry = &tpu.code.entries[proc.entry as usize];
                let block = &tpu.code.blocks[entry.block.unwrap() as usize];
                // The TPU may prefix the prologue. As in the reference,
                // decode only the last byte when there is no prologue.
                let start = block.code.windows(3).position(|bytes| bytes == b"\x55\x89\xe5")
                    .unwrap_or_else(|| block.code.len().saturating_sub(1));
                let frame = frame_of(&disassemble_rs(&block.code[start..], 0, &Default::default()));
                assert_eq!(frame.size, *size, "{stem}:{}", proc.name);
                checked += 1;
            }
        }
        assert_eq!(checked, 74);

        let start = (linked.cs * 16 + linked.ip) as usize;
        let head = disassemble_rs(&linked.image[start..start + 32], linked.ip, &Default::default());
        assert!(head.len() >= 2);
        assert_eq!(head[0].mnemonic, "lcall");
        assert_eq!(head[0].far_call.unwrap().1, 0);
        assert_eq!(head[1].mnemonic, "lcall");
        let paragraph = |name| *map.segments.iter().find(|(_, unit)| unit.as_str() == name).unwrap().0;
        assert_eq!(head[1].far_call.unwrap(), (paragraph("Crt"), 0x0d));
        assert_eq!(map.resolve(paragraph("Dos"), 0x36), Some(("Dos".into(), "GetTime".into())));
        let original_host = analyse_linked_unit(&original, 0x0d57).unwrap().code;
        let linked_host = analyse_linked_unit(&linked, paragraph("TPD0D57")).unwrap().code;
        assert_eq!((original_host.spans.len(), linked_host.spans.len()), (49, 49));
        assert_eq!((original_host.size, linked_host.size), (26976, 26976));

        assert!(data_segment(&linked).starts_with(&data_segment(&original)));
    }

    #[test]
    #[ignore = "requires Turbo Pascal 7.01 and a DOS emulator"]
    fn otchlan_per_owner_13ed_links() {
        let sources = &build().bundle.sources;
        assert!(!sources.contains_key("TPDLOW.PAS"));
        let guest = &sources["TPD13ED.PAS"];
        assert!(!guest.contains("Full reconstruction parked"));
        assert!(guest.contains("procedure TPDR13ED(A0: Boolean; A1: string);"));
        assert!(!guest.contains("P3A1E"));
        assert!(!guest.lines().any(|line| line == "G5A02: Text;"));
        assert!(guest.contains("WriteLn('"));

        let host = &sources["TPD0D57.PAS"];
        assert!(!host.contains("Full reconstruction parked"));
        assert!(host.contains("function P6877(A0: string; A1: string): Word;"));
        assert!(host.contains("G16E2: array[1..30] of T16E2; { ds:16E2h }"));
        assert!(!host.contains("G174A: string[100]; { ds:174Ah }"));
        assert!(host.contains("G5870: Integer; { ds:5870h }"));
        assert!(host.contains("G586E: Word; { ds:586Eh }"));
        assert!(host.contains("G00C4: array[0..1] of Integer absolute System.RandSeed;"));

        let guest = &sources["TPD17C6.PAS"];
        assert!(!guest.contains("Full reconstruction parked"));
        assert!(!guest.contains("absolute $"));
        assert!(!guest.contains("{$L TPD17C6.OBJ}"));
        assert!(guest.contains("K005E[G5870]"));

        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        assert_eq!(tpdecomp_rs::emu::exe_compiler_at(root, RAW).unwrap().0, "7.01");
        let verified = verified_link();
        let rows = &verified.verification.rows;
        let row = |name| rows.iter().find(|row| row.filename == name).unwrap();
        for name in ["TPD0D57.PAS", "TPD13ED.PAS", "TPD17C6.PAS"] {
            assert!(row(name).content_diffs.is_some(), "{name}");
        }
        assert!(row("TPD17C6.PAS").linked_size.unwrap() > 0);

        let original = parse_mz_bytes(RAW).unwrap();
        let linked = parse_mz_bytes(&verified.link.executable).unwrap();
        assert!(data_segment(&linked).starts_with(&data_segment(&original)));
    }

    #[test]
    #[ignore = "requires Turbo Pascal 7.01 and a DOS emulator"]
    fn linked_crt_carries_the_patched_code() {
        use tpdecomp_rs::{ledger::origin_paragraph, mapfile::parse_map_text, stock_patch::parse_stock_patch};

        let build = build();
        let direct = &provided_build().output;
        let baked = read_tpu(&build.bundle.binaries["Crt.TPU"], TpuVersion::Tp70).unwrap();
        let block = &baked.code.blocks[2];
        let original = parse_mz_bytes(RAW).unwrap();
        let linked = parse_mz_bytes(&direct["OTCHLAN.EXE"]).unwrap();
        let map = parse_map_text(&String::from_utf8_lossy(&direct["OTCHLAN.MAP"])).unwrap();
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
        // The Python reference builds with workdir_files, which already
        // supplies Crt.TPU and replaces the Crt image in TURBO.TPL.
        let direct = provided_build();
        let tpu = &direct.output["Crt.TPU"];
        assert_eq!(read_tpu(tpu, TpuVersion::Tp70).unwrap().code.name, "Crt");
        let mut sources = direct.sources.clone();
        let mut objects = direct.objects.clone();
        assert!(sources.shift_remove("Crt").is_some());
        assert!(!objects.contains_key("Crt.OBJ"));
        objects.insert("CRT.TPU".into(), tpu.clone());
        let build = build();
        let again = build.compile(&sources, &objects, build.units.as_deref());
        assert_eq!(again["OTCHLAN.EXE"], direct.output["OTCHLAN.EXE"]);
    }

    #[test]
    #[ignore = "requires Turbo Pascal 7.01 and a DOS emulator"]
    fn otchlan_crt_pas_obj_mints_standalone_tpu() {
        let direct = pas_obj_build();
        // Check the direct TPC output as well as the native link with the
        // original init entry. Each TPU must reproduce its own compiler EXE.
        let compiled = build().compile(&direct.sources, &direct.objects, None);
        let mut sources = direct.sources.clone();
        let mut objects = direct.objects.clone();
        assert!(sources.shift_remove("Crt").is_some());
        assert!(objects.shift_remove("Crt.OBJ").is_some());
        for output in [&compiled, &direct.output] {
            let tpu = &output["Crt.TPU"];
            assert_eq!(read_tpu(tpu, TpuVersion::Tp70).unwrap().code.name, "Crt");
            objects.insert("CRT.TPU".into(), tpu.clone());
            let again = build().compile(&sources, &objects, None);
            assert_eq!(again["OTCHLAN.EXE"], output["OTCHLAN.EXE"]);
        }
    }

    fn check_ledger_relink(reference: &[u8]) {
        let build = build();
        let verified = verified_link();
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
        assert!(!files.sources.contains_key("Crt1.PAS") && !files.sources.contains_key("_Crt1.PAS"));
        let again = verify_prepared_bundle(RAW, files, &BundleToolchain {
            compiler: &build.compiler, units: build.units.as_deref(), work_root: &build.work_root,
            timeout: Some(30),
        }).unwrap();
        assert_eq!(verified.link.executable.as_slice(), reference);
        assert_eq!(again.link.executable.as_slice(), reference);
    }

    #[test]
    #[ignore = "requires Turbo Pascal 7.01 and a DOS emulator"]
    fn otchlan_link_ledger_applies_tpu_bundle() {
        check_ledger_relink(&provided_build().output["OTCHLAN.EXE"]);
    }

    #[test]
    #[ignore = "requires Turbo Pascal 7.01 and a DOS emulator"]
    fn otchlan_link_ledger_matches_crt_pas_obj_build() {
        check_ledger_relink(&pas_obj_build().output["OTCHLAN.EXE"]);
    }
}
