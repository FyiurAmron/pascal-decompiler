#![cfg(not(feature = "python"))]

mod splice_source {
    use std::path::Path;
    use std::sync::OnceLock;

    use regex::Regex;
    use tpdecomp_rs::bundle_render::BundleFiles;
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_with_splice;
    use tpdecomp_rs::toolchain::system_symbols_at;

    fn plan() -> &'static BundleFiles {
        static BUNDLE: OnceLock<BundleFiles> = OnceLock::new();
        BUNDLE.get_or_init(|| {
            let root = Path::new(env!("CARGO_MANIFEST_DIR"));
            reconstruct_exe_bundle_with_splice(
                include_bytes!("../corpus/OTCHLAN.EXE"), Path::new("OTCHLAN.EXE"), root,
                system_symbols_at(root).as_ref(), Some(&Default::default()), &Default::default(), true,
            ).unwrap()
        })
    }

    fn main_source() -> &'static str {
        &plan().sources["OTCHLAN.PAS"]
    }

    fn host() -> &'static str {
        &plan().sources["TPD0D57.PAS"]
    }

    #[test]
    fn word_refinement_declares_index() {
        use tpdecomp_rs::{bundle_data, data_layout, exe, helpers, mz, s5};

        let image = mz::parse_mz_bytes(include_bytes!("../corpus/OTCHLAN.EXE")).unwrap();
        let main = exe::decode_main(&image);
        let system = main.system_segment.unwrap();
        let (_, end) = image.relocation_segment_ranges().into_iter().find(|&(start, _)| start == system).unwrap();
        let names = helpers::shape_offsets(&image.image[(system * 16) as usize..(end * 16) as usize])
            .into_iter().map(|(offset, shape)| (offset, shape.name)).collect();
        let prefix = exe::pre_entry_layout(&main.pre_entry, &main.pre_entry_relocs);
        let split = exe::split_main(&main.instructions, true).unwrap();
        let code: Vec<_> = prefix.verified_instructions().chain(&main.instructions[split.body]).cloned().collect();
        let data = image.reloc_targets().into_iter().max().unwrap();
        let flags = s5::LayoutFlags { conservative_bytes: false, scalar_bytes: true, scalar_run_max: 32 };
        let items = s5::var_core(&code, &[], (image.ss - data) * 16, &names, &flags).unwrap();
        let mut merged = indexmap::IndexMap::new();
        for paragraph in [0x0d57, 0x13ed, 0x17c6] {
            for (offset, kind) in bundle_data::unit_var_evidence(&image, paragraph, &names).unwrap_or_default() {
                if kind == "integer" {
                    merged.insert(offset, kind);
                } else {
                    merged.entry(offset).or_insert(kind);
                }
            }
        }
        for address in [0x31e4, 0x1747, 0x586e] {
            assert_eq!(merged.get(&address), Some(&"word"), "{address:04X}h");
        }
        let clean = data_layout::scrub_var_evidence(&items, &merged, &Default::default());
        assert_eq!(clean.get(&0x31e4), Some(&"word"));
        assert_eq!(clean.get(&0x586e), Some(&"word"));
        assert!(!clean.contains_key(&0x1747));
        let refined = data_layout::refine_global_items(&items, &clean, None).unwrap();
        for address in [0x31e4, 0x586a, 0x586e] {
            assert!(refined.contains(&("word".into(), address, 2)), "{address:04X}h");
        }
    }

    #[test]
    fn word_refinement_declares_shared() {
        for declaration in ["  G31E4: Integer;", "  G586A: Integer;", "  G586C: Integer;"] {
            assert!(host().contains(declaration), "{declaration}");
        }
    }

    #[test]
    fn val_rows_convert_unit_sites() {
        let main = main_source();
        let host = host();
        let middle = &plan().sources["TPD13ED.PAS"];
        let last = &plan().sources["TPD17C6.PAS"];
        for (source, count) in [(host, 26), (middle, 4), (last, 4), (main, 11)] {
            assert_eq!(source.matches("Val(").count(), count);
        }
        assert!(!host.contains("1299h"));
        assert!(!middle.contains("1299h"));
        for line in [
            "G2D38: Integer; { ds:2D38h }", "G3740: Integer; { ds:3740h }",
            "G4578: Integer; { ds:4578h }", "G02F8: Integer; { ds:02F8h }",
            "  Val(A0, L1038, G2D38);",
        ] {
            assert!(host.contains(line), "{line}");
        }
        for line in ["  Val(L74, L2, G02F8);", "  Val(A2, A5, L772);", "    Val(L560, L562, G02F8);"] {
            assert!(main.contains(line), "{line}");
        }
        assert!(middle.contains("  Val(A1, L774, G3740);"));
        assert!(last.contains("  Val(L1282, L1540, G4578);"));
    }

    #[test]
    fn unit_0d57_val_char_source_materializes() {
        assert!(host().contains("Val(A0[L278], L280, G2D38);"));
        assert_eq!(host().matches("call TPDR1BAE + 1299h").count(), 0);
    }

    #[test]
    fn randomize_statement_rows() {
        for (name, statement, count) in [
            ("OTCHLAN.PAS", "  Randomize;", 9), ("TPD13ED.PAS", "  Randomize;", 7),
            ("TPD17C6.PAS", "  Randomize;", 1), ("TPD0CFB.PAS", "        Randomize;", 1),
        ] {
            assert_eq!(plan().sources[name].matches(statement).count(), count, "{name}");
        }
    }

    #[test]
    fn word_zero_local_spells_zero() {
        assert!(main_source().contains("  L90 := 0;\n  L20 := Copy(G01B0, 1, 1);\n"));
        assert!(host().contains("  L1038 := 0;\n  Val(A0, L1038, G2D38);\n"));
    }

    #[test]
    fn standard_pair_drops_even_when_the_crt_opens_it() {
        use tpdecomp_rs::bundle_data::{classify_data_ownership, plan_bundle_variables,
            system_data_range, ForeignData};
        use tpdecomp_rs::{exe, helpers, mz, s5};

        let image = mz::parse_mz_bytes(include_bytes!("../corpus/OTCHLAN.EXE")).unwrap();
        let main = exe::decode_main(&image);
        let system = main.system_segment.unwrap();
        let bounds: std::collections::HashMap<_, _> = image.relocation_segment_ranges().into_iter().collect();
        let names = helpers::shape_offsets(&image.image[(system * 16) as usize..(bounds[&system] * 16) as usize])
            .into_iter().map(|(offset, shape)| (offset, shape.name)).collect();
        let data = image.reloc_targets().into_iter().max().unwrap();
        let units = [0x0cfb, 0x0d57, 0x13ed, 0x17c6];
        let flags = s5::LayoutFlags { conservative_bytes: false, scalar_bytes: true, scalar_run_max: 32 };
        let model = plan_bundle_variables(&image, &main, data, &units,
            &Default::default(), &Default::default(), &Default::default(), &flags,
        ).unwrap().unwrap();
        let foreign = [
            ForeignData { paragraph: system, range: system_data_range(&image, data), demoted: false },
            ForeignData { paragraph: 0x1b44, range: None, demoted: true },
        ];
        let ownership = classify_data_ownership(&image, &main, &model.items, &units, &foreign, &names);
        assert_eq!(ownership.standard_files, [0x5902, 0x5a02].into());
        let source = &plan().sources["TPD13ED.PAS"];
        assert!(!source.lines().any(|line| line == "  G5902: Text;"));
        assert!(!source.lines().any(|line| line == "  G5A02: Text;"));
        assert!(!source.contains("WriteLn(G5A02"));
        assert!(source.contains("WriteLn('Nie starcza ci many.');"));
    }

    #[test]
    fn span_pieces_cut_recovered_ret_n() {
        use tpdecomp_rs::pre_entry_text::{pre_entry_asm_items, recover_pre_entry_params, split_pre_entry_pieces};
        use tpdecomp_rs::span_text::AssemblyContext;
        use tpdecomp_rs::{bundle_data, exe, helpers, mz, s5};

        let image = mz::parse_mz_bytes(include_bytes!("../corpus/OTCHLAN.EXE")).unwrap();
        let main = exe::decode_main(&image);
        let system = main.system_segment.unwrap();
        let layout = exe::pre_entry_layout(&main.pre_entry, &main.pre_entry_relocs);
        let items = pre_entry_asm_items(&main.pre_entry, &layout, &Default::default(), &Default::default(),
            AssemblyContext {
                code_units: &Default::default(), entries: &Default::default(), system: Some(system),
                far_names: None, labels: &Default::default(), procedure_starts: &Default::default(),
                paragraph: None, data_symbols: &Default::default(), data_names: &Default::default(), comments: true,
            });
        assert_eq!(split_pre_entry_pieces(&main.pre_entry, &layout, items.clone(), &Default::default()).unwrap().len(), 19);
        let bounds: std::collections::HashMap<_, _> = image.relocation_segment_ranges().into_iter().collect();
        let helpers = helpers::shape_offsets(&image.image[(system * 16) as usize..(bounds[&system] * 16) as usize])
            .into_iter().map(|(offset, shape)| (offset, shape.name)).collect();
        let body = &main.instructions[exe::split_main(&main.instructions, true).unwrap().body];
        let code: Vec<_> = layout.verified_instructions().chain(body).cloned().collect();
        let data = image.reloc_targets().into_iter().max().unwrap();
        let flags = s5::LayoutFlags { conservative_bytes: false, scalar_bytes: true, scalar_run_max: 32 };
        let globals = s5::var_core(&code, &[], (image.ss - data) * 16, &helpers, &flags).unwrap();
        let variables = bundle_data::variable_symbols(&globals, |_, _| String::new());
        let recovered = recover_pre_entry_params(
            &main.pre_entry, &layout, &main.pre_entry_relocs, &helpers, &variables.names, body,
        );
        assert_eq!(recovered.len(), 21);
        let mut previous_end = 0;
        let ends: std::collections::HashSet<_> = layout.spans.iter().filter_map(|&(start, end)| {
            if start < previous_end {
                return None;
            }
            previous_end = end;
            recovered.contains_key(&start).then_some(end)
        }).collect();
        assert_eq!(ends.len(), 21);
        assert_eq!(split_pre_entry_pieces(&main.pre_entry, &layout, items, &ends).unwrap().len(), 40);
    }

    #[test]
    fn cracked_bundle_stays_dos_83_linkable() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let files = reconstruct_exe_bundle_with_splice(
            include_bytes!("../corpus/OTCHLAN.CRACKED.EXE"), Path::new("OTCHLAN.CRACKED.EXE"), root,
            system_symbols_at(root).as_ref(), Some(&Default::default()), &Default::default(), true,
        ).unwrap();
        assert!(files.sources.contains_key("OTCHLAN_.PAS"));
        assert!(files.sources["OTCHLAN_.PAS"].contains("program Otchlan_;"));
        let stem = Regex::new(r"^[A-Za-z0-9_]+$").unwrap();
        for filename in files.sources.keys().chain(files.binaries.keys()) {
            if [".PAS", ".OBJ", ".TPU"].iter().any(|ext| filename.ends_with(ext)) {
                let (name, _) = filename.split_once('.').unwrap();
                assert!(name.len() <= 8 && stem.is_match(name), "{filename}");
            }
        }
    }

    #[test]
    fn long_const_carve_join() {
        use tpdecomp_rs::{exe, helpers, mz, s1a, s5, s6};

        for (raw, expected) in [
            (b"\xc7\x06\xa8\x58\xe8\x03\xc7\x06\xaa\x58\x00\x00".as_slice(), Some((0x58a8, 1000, 12))),
            (b"\xc7\x06\x54\x00\xff\xff\xc7\x06\x56\x00\xff\xff".as_slice(), Some((0x54, -1, 12))),
            (b"\xc7\x06\x58\x00\xa0\x86\xc7\x06\x5a\x00\x01\x00".as_slice(), Some((0x58, 100000, 12))),
            (b"\xc7\x06\x82\x58\x0f\x00\xc7\x06\x84\x58\x14\x00".as_slice(), Some((0x5882, 1310735, 12))),
            (b"\xc7\x06\xa8\x58\xe8\x03\x90\xc7\x06\xaa\x58\x00\x00".as_slice(), None),
        ] {
            let code = s6::disassemble_rs(raw, 0, &Default::default());
            assert_eq!(s1a::long_const_assign(&code, 0), expected, "{raw:02x?}");
            if raw[2..4] == [0xa8, 0x58] && expected.is_some() {
                let mut relocated = code;
                relocated[1].reloc = true;
                assert_eq!(s1a::long_const_assign(&relocated, 0), None);
            }
        }

        let image = mz::parse_mz_bytes(include_bytes!("../corpus/OTCHLAN.EXE")).unwrap();
        let main = exe::decode_main(&image);
        let split = exe::split_main(&main.instructions, true).unwrap();
        let prefix = exe::pre_entry_layout(&main.pre_entry, &main.pre_entry_relocs);
        let verified: Vec<_> = prefix.verified_instructions().chain(&main.instructions[split.body]).cloned().collect();
        let system = main.system_segment.unwrap();
        let (_, end) = image.relocation_segment_ranges().into_iter().find(|&(start, _)| start == system).unwrap();
        let names = helpers::shape_offsets(&image.image[system as usize * 16..end as usize * 16])
            .into_iter().map(|(offset, shape)| (offset, shape.name)).collect();
        let data_paragraph = image.reloc_targets().into_iter().max().unwrap();
        let flags = s5::LayoutFlags { conservative_bytes: false, scalar_bytes: true, scalar_run_max: 32 };
        let items = s5::var_core(&verified, &[], (image.ss - data_paragraph) * 16, &names, &flags).unwrap();
        let kinds: std::collections::HashMap<_, _> = items.iter().map(|(kind, offset, _)| (*offset, kind.as_str())).collect();
        assert_eq!(kinds[&0x58a8], "longint");
        assert!(!kinds.contains_key(&0x58aa));
        for offset in [0x58ac, 0x5884, 0x5886] {
            assert_eq!(kinds[&offset], "integer", "{offset:04x}");
        }

        let source = main_source();
        assert_eq!(source.matches("G58A8 := 1000;").count(), 2);
        for line in ["G58A8 := G58A8 - P66A7(100);", "G1256 := 90;", "G1262 := 1450;"] {
            assert!(source.contains(line), "{line}");
        }
        for text in ["G58AA :=", "G1258 :=", "1310740"] {
            assert!(!source.contains(text), "{text}");
        }
    }

    fn procedure_holding<'a>(source: &'a str, marker: &str) -> &'a str {
        let at = source.find(marker).unwrap();
        let start = source[..at].rfind("\nprocedure ").map_or(0, |index| index + 1);
        let end = at + source[at..].find("\nend;\n").unwrap() + "\nend;\n".len();
        &source[start..end]
    }

    #[test]
    fn str_num_renders_param_values() {
        assert!(main_source().contains("  Str(A0, L1838);"));
        assert!(host().contains("  Str(A0, L258);"));
        assert!(host().contains("  Str(A1, L256);"));
    }

    #[test]
    fn str_shortint_byte_renders_cast() {
        assert!(main_source().contains("Str(ShortInt(L2), L22);"));
    }

    #[test]
    fn otchlan_long_range_ifs_render() {
        let range = Regex::new(r"G1262 > \d+\) and \(G1262 < \d+\)").unwrap();
        assert_eq!(main_source().lines().filter(|line| range.is_match(line)).count(), 8);
    }

    #[test]
    fn far_param_string_assign_rows() {
        assert!(main_source().contains("  A0 := A1;"));
        assert!(main_source().contains("  A1 := A0;"));
        assert!(host().contains("  A2 := A1;"));
    }

    #[test]
    fn str_chain_arg_call_rows() {
        let main = main_source();
        assert!(main.contains("  TPD0D57.P4E87(Copy(L282, 1, 4), Copy(L282, 5, 9));"));
        assert!(main.contains("procedure TPD_CODE_PREFIX_02(A0: string);\nvar\n  Pad1: Byte;\n  L282: string[24];"));
    }

    #[test]
    fn str_mixed_arg_call_rows() {
        let main = main_source();
        assert!(main.contains("{$V-}"));
        assert!(main.contains("  TPD0D57.P5EBF('zarcie:' + G01B0, 'zarcie::' + G01B0, G0142, G0142, L3);"));
        assert!(main.contains("  L74 := 'txkarcz' + L74;"));
    }

    #[test]
    fn prefix_24_boolean_param_gotos() {
        assert!(main_source().contains("  if not A1 then goto L98AD;"));
        assert!(main_source().contains("  if not A2 then goto L9A8D;"));
    }

    #[test]
    fn real_trunc_write_rows() {
        let main = main_source();
        assert_eq!(main.matches("Trunc(G1262 / 180.0)").count(), 2);
        assert!(main.contains(concat!("  WriteLn('Jest w okolicach godziny ', ",
            "Trunc(G1262 / 180.0), ' i jest to ', G031A, ' dzien twojej krucjaty');")));
        assert!(main.contains(concat!("    WriteLn('Jest w okolicach godziny ', ",
            "Trunc(G1262 / 180.0), ' i jest to ', G031A, ' dzien twojej krucjaty.');")));
    }

    #[test]
    fn otchlan_host_declares_the_unowned_gap() {
        let host = host();
        assert!(host.contains("  F031C: array[0..41] of Byte;"));
        assert!(host.contains("  G0346: array[1..20] of T0346; { ds:0346h }"));
        assert!(host.contains("  B0C06: ShortInt;"));
    }

    #[test]
    fn strfar_inversion_renders() {
        let main = main_source();
        assert!(main.lines().any(|line| line == "    if G01B0 = 'le322;' then begin"));
        assert!(!main.contains("db $E9, $7D, $00"));
    }

    #[test]
    fn sized_begin_piece_drops_its_raw_frame() {
        let procedure = procedure_holding(main_source(), "{ code at 095Bh..0A23h }");
        for raw in ["push bp", "mov bp, sp", "pop bp", "sub sp"] {
            assert!(!procedure.contains(raw), "{raw}");
        }
        let locals: Vec<_> = procedure.lines().skip(1).take(3).collect();
        assert_eq!(locals, ["var", "  L1: Byte;", "  Pad1: Byte;"]);
    }

    #[test]
    fn begin_piece_pools_its_leading_records_through_dead_statements() {
        let procedure = procedure_holding(main_source(), "{ code at 7A33h..7D4Fh }");
        assert!(procedure.contains("L22 := 'txrest' + L22;"));
        assert!(!procedure.split("repeat").next().unwrap().contains("db "));
        assert!(!procedure.contains("push bp"));
        assert!(!procedure.contains("pop bp"));
    }

    #[test]
    fn every_recovered_ret_n_span_owns_its_header() {
        let procedures = Regex::new(r"(?m)^procedure TPD_CODE_PREFIX_[0-9A-F]{2}\(").unwrap();
        let functions = Regex::new(r"(?m)^function TPD_CODE_PREFIX_[0-9A-F]{2}\(").unwrap();
        assert_eq!(procedures.find_iter(main_source()).count(), 20);
        assert_eq!(functions.find_iter(main_source()).count(), 1);
    }

    #[test]
    fn string_or_chains_render_as_one_if() {
        let main = main_source();
        assert!(main.contains(concat!("if (G0216 = 'kopalnia.are') or (G0216 = 'podzamk.are') ",
            "or (G0216 = 'podzskul.are') then begin")));
        assert!(main.contains("if (G0216 = 'ogrj.are') or (G0216 = 'miasto.are') then begin"));
    }

    #[test]
    fn readln_char_local() {
        let main = main_source();
        assert!(main.contains("  L1: Char;"));
        assert!(main.contains("    ReadLn(L1);"));
        assert!(main.contains("  until (L1 = 't') or (L1 = 'n');"));
    }

    #[test]
    fn main_looptop_copy_chain() {
        assert!(main_source().contains("    L512 := Copy(A0, Length(A0), 1);"));
    }

    #[test]
    fn main_byte_for_loop_over_param_length_borrows_temp() {
        let main = main_source();
        assert!(main.contains("  for L513 := 1 to Length(A1) do begin"));
        assert!(!main.contains("  L515: Byte;"));
        assert!(!main.contains("  goto L8A70;"));
    }

    #[test]
    fn halt_rows() {
        use tpdecomp_rs::exe::decode_main;
        use tpdecomp_rs::helpers::shape_offsets;
        use tpdecomp_rs::mz::parse_mz_bytes;

        let mz = parse_mz_bytes(include_bytes!("../corpus/OTCHLAN.EXE")).unwrap();
        let system = decode_main(&mz).system_segment.unwrap();
        let end = mz.relocation_segment_ranges().into_iter()
            .find_map(|(start, end)| (start == system).then_some(end)).unwrap();
        let found = shape_offsets(&mz.image[system as usize * 16..end as usize * 16]);
        assert_eq!(found[&0x116].name, "halt");
        for source in [main_source(), host()] {
            assert_eq!(source.matches("Halt;").count(), 2);
            assert!(!source.contains("TPDR1BAE + 0116h"));
        }
    }

    #[test]
    fn main_strempty_or_fuses_field_rungs() {
        let main = main_source();
        assert!(main.contains(concat!("    if (G0346[L2824].F0000 = '') or ",
            "(G0346[L2824].F0000 = L2900) then begin")));
        assert!(main.contains("      cmp word ptr [bp - 0B08h], 14h"));
    }

    #[test]
    fn main_strpair_or_until_fuses_rungs() {
        let main = main_source();
        assert_eq!(main.matches("  until (L1290 = L778) or (L1290 = L1034);").count(), 2);
        assert!(!main.contains("L9793"));
        assert!(!main.contains("L9D45"));
    }

    #[test]
    fn bundle_resolves_p_calls() {
        let main = main_source();
        assert!(!main.contains("P30E2("));
        let raw = Regex::new(r"call TPD_CODE_PREFIX_[0-9A-F]{2} \+ 31h").unwrap();
        assert!(!raw.is_match(main));
        assert!(main.contains("procedure TPD_CODE_PREFIX_0D(A0: Boolean);"));
        assert!(main.matches("TPD_CODE_PREFIX_0D(").count() >= 6);
    }
}

fn source_plan() -> &'static tpdecomp_rs::bundle_render::BundleFiles {
    use std::path::Path;
    use std::sync::OnceLock;
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_with_policy;
    use tpdecomp_rs::toolchain::system_symbols_at;

    static BUNDLE: OnceLock<tpdecomp_rs::bundle_render::BundleFiles> = OnceLock::new();
    BUNDLE.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let symbols = system_symbols_at(root);
        reconstruct_exe_bundle_with_policy(
            include_bytes!("../corpus/OTCHLAN.EXE"), Path::new("OTCHLAN.EXE"), root,
            symbols.as_ref(), Some(&Default::default()), &Default::default(),
        ).unwrap()
    })
}

#[test]
fn data_base_pad_covers_hidden_file_io() {
    let text = &source_plan().sources["OTCHLAN.PAS"];
    assert!(!text.contains("P0050"));
    assert!(text.contains("WriteLn('"));
    assert!(!text.contains("WriteLn(G5A02"));
}

#[test]
fn otchlan_wrapper_init_section_regenerates_startup_call() {
    let files = &source_plan().sources;
    let init = &files["Crt.PAS"];
    for needle in ["procedure P000D; far;", "begin\n  P000D;\nend.",
        "{ patch Crt.1 }", "{ original paragraph 1B4Ch }"] {
        assert!(init.contains(needle), "{needle}");
    }
    assert!(files["TPD0D57.PAS"].trim_end().ends_with("end."));
    assert!(files["TPD0CFB.PAS"].trim_end().ends_with("end."));
}

#[test]
fn otchlan_patched_crt_declares_signature_params() {
    let unit = &source_plan().sources["Crt.PAS"];
    for needle in [
        "procedure TextColor(A: Byte); far;", "procedure TextColor(A: Byte); external;",
        "procedure Delay(A: Word); far;", "procedure Delay(A: Word); external;",
        "procedure P000D; far;", "procedure TPDR1B4C;",
    ] {
        assert!(unit.contains(needle), "{needle}");
    }
}

#[test]
fn otchlan_host_aliases_the_system_randseed_cells() {
    let host = &source_plan().sources["TPD0D57.PAS"];
    assert!(host.contains("  G00C4: array[0..1] of Integer absolute System.RandSeed;"));
    assert!(!host.contains("  G00C4: Integer;"));
    assert!(host.contains("  B00D8: Byte; { ds:00D8h }"));
}

#[test]
fn unfused_numeric_twins_stay_asm() {
    let text = &source_plan().sources["OTCHLAN.PAS"];
    for needle in [
        "if B37AE <> 0 then goto LAE4F;", "jne LAE4F", "if B030F = 0 then goto LBABA;",
    ] {
        assert!(!text.contains(needle), "{needle}");
    }
}

#[test]
fn unshaped_far_calls_name_their_unit_entry() {
    assert!(!source_plan().sources["OTCHLAN.PAS"].contains("call TPDR0D57 + "));
}

#[test]
fn unit_copy_adjusted_length_index() {
    let text = &source_plan().sources["TPD17C6.PAS"];
    assert!(text.contains("  L514 := Copy(A0, Length(L770) + 2, Length(A0));"));
}

#[test]
fn copy_length_index_compare_breaks() {
    let text = &source_plan().sources["TPD17C6.PAS"];
    assert!(text.contains("    if L770[Length(Copy(A0, 1, L257))] = ';' then goto L00BB;"));
    assert!(!text.contains("L00B1:"));
}

#[test]
fn random_call_arg_and_seed_rows() {
    let text = &source_plan().sources["TPD0D57.PAS"];
    for needle in [
        "  Delay(Random(9));", "LongInt(G00C4) := Random(5235);",
        "LongInt(G00C4) := Random(52539);", "  P66A7 := Random(A0);",
    ] {
        assert!(text.contains(needle), "{needle}");
    }
    assert_eq!(text.matches("LongInt(G00C4) := Random(").count(), 2);
}

#[test]
fn chain_combine_rows() {
    let text = &source_plan().sources["TPD13ED.PAS"];
    for needle in [
        "  A18 := Integer(A6) - (Random(20) + 20);",
        "  A18 := Integer(A6) - (Random(10) + 10);",
        "  A18 := Integer(A6 - 40) - Random(10);",
        "  A18 := Integer(A6) - (Random(10) + 15);",
    ] {
        assert!(text.contains(needle), "{needle}");
    }
}

#[test]
fn random_pushed_trunc_rows() {
    let text = &source_plan().sources["TPD13ED.PAS"];
    assert!(text.contains(concat!(
        "  A6 := Integer(A2) + Trunc(Integer(A2) * 0.4) + ",
        "Random(Trunc(Integer(A2) * 0.2));",
    )));
    assert_eq!(text.matches("Random(Trunc(").count(), 4);
}

#[test]
fn unit_0d57_random_self_ops_convert() {
    let text = &source_plan().sources["TPD0D57.PAS"];
    for cell in ["L258", "L1284"] {
        for op in ["+", "-"] {
            let needle = format!("{cell} := {cell} {op} Random(15);");
            assert!(text.contains(&needle), "{needle}");
        }
    }
    assert_eq!(text.matches("call TPDR1BAE + 10C9h").count(), 0);
}

#[test]
fn scalar_unit_functions_leave_their_result_reload_to_tpc() {
    let text = &source_plan().sources["TPD0D57.PAS"];
    let implementation = text.split_once("implementation").unwrap().1;
    let function = implementation.find("function P66A7(A0: Word): Word;").unwrap();
    let (body, _) = implementation[function..].split_once("\nend;\n").unwrap();
    assert!(body.ends_with("  P66A7 := Random(A0);"));
}

#[test]
fn randseed_constant_pair_is_one_longint_store() {
    let text = &source_plan().sources["TPD0D57.PAS"];
    assert_eq!(text.matches("LongInt(G00C4) := 52539;").count(), 2);
    assert!(!text.contains("G00C4[1] := 0;"));
}

#[test]
fn deeper_call_temps_spell_concat() {
    let text = &source_plan().sources["TPD0D57.PAS"];
    assert!(text.contains("G15DA := Concat(G15DA, P6912(L1558), ';');"));
    assert!(!text.contains("G14DA := G14DA + P6912("));
}

#[test]
fn unit_local_for_loops_keep_their_limit_temp() {
    let text = &source_plan().sources["TPD0D57.PAS"];
    for needle in ["  for L532 := 1 to Length(A1) do", "  L532: Integer;",
        "    for L772 := 1 to Length(G14DA) do"] {
        assert!(text.contains(needle), "{needle}");
    }
}

#[test]
fn unit_byte_for_loops_keep_their_limit_temp() {
    let text = &source_plan().sources["TPD0D57.PAS"];
    for needle in ["  for L516 := 1 to Length(A1) do begin", "  L516: Byte;",
        "    L772 := Copy(A1, L516, Length(A0));"] {
        assert!(text.contains(needle), "{needle}");
    }
}

#[test]
fn random_frame_rows() {
    let text = &source_plan().sources["TPD13ED.PAS"];
    for (slot, limit) in [(1028, 100), (1028, 60), (257, 100), (258, 5), (259, 70), (261, 70)] {
        let needle = format!("  L{slot} := Random({limit});");
        assert!(text.contains(&needle), "{needle}");
    }
}

#[test]
#[ignore = "requires the installed stock Turbo Pascal libraries"]
fn matches_otchlan_patched_crt() {
    use std::path::Path;
    use tpdecomp_rs::exe::{bundle_layout, decode_main, qualify_segments, unit_init_entries};
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::stock_catalog::StockCatalog;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let catalog = StockCatalog::discover(root);
    let image = parse_mz_bytes(include_bytes!("../corpus/OTCHLAN.EXE")).unwrap();
    let paragraph = 6988;
    let main = decode_main(&image);
    let init = unit_init_entries(&main.instructions)[&paragraph];
    let end = image.relocation_segment_ranges().into_iter()
        .find_map(|(start, end)| (start == paragraph).then_some(end)).unwrap();
    let matches = catalog.match_segment(&image, paragraph, (end - paragraph) * 16, Some(init)).unwrap();
    let code = &image.image[paragraph as usize * 16..end as usize * 16];
    let relocs = image.relocs.iter().filter_map(|&(holder, offset)| {
        (holder == paragraph).then_some(offset as usize)
    }).collect();
    let windows = catalog.match_windows(code, &relocs, Some(init as usize), &matches, &["7.01", "7.0"], 24);
    assert_eq!(windows.len(), 1);
    assert_eq!((windows[0].block.unit.as_str(), windows[0].block.index, windows[0].offset), ("Crt", 2, 59));
    assert_eq!(windows[0].builds, ["7.01", "7.0"]);
    let expected = std::collections::BTreeMap::from([
        (0x177, "TextMode"), (0x18C, "Window"), (0x1CC, "ClrScr"), (0x1E6, "ClrEol"),
        (0x1FA, "InsLine"), (0x1FF, "DelLine"), (0x21F, "GotoXY"), (0x24B, "WhereX"),
        (0x257, "WhereY"), (0x263, "TextColor"), (0x27D, "TextBackground"),
        (0x295, "LowVideo"), (0x29B, "HighVideo"), (0x2A1, "NormVideo"), (0x2A8, "Delay"),
        (0x2D4, "Sound"), (0x301, "NoSound"), (0x308, "KeyPressed"), (0x31A, "ReadKey"),
        (0x33C, "AssignCrt"),
    ]);
    for build in ["7.01", "7.0"] {
        let names: std::collections::BTreeMap<_, _> = windows[0].names.iter()
            .filter(|(_, _, provider)| *provider == build)
            .map(|(offset, name, _)| (*offset, name.as_str())).collect();
        assert_eq!(names, expected, "{build}");
    }
    assert_eq!(windows[0].differences.iter().map(|diff| (diff.offset, diff.patched.len())).collect::<Vec<_>>(),
        [(41, 1), (44, 1), (47, 1), (50, 2), (54, 2), (58, 28)]);

    let kinds: std::collections::HashMap<_, _> = qualify_segments(&image, main.system_segment, &Default::default())
        .into_iter().map(|segment| (segment.paragraph, segment.kind)).collect();
    let mut layout = bundle_layout(&image, |paragraph| kinds.get(&paragraph).copied());
    let bound = catalog.bind_units(&image, &mut layout, &kinds, &unit_init_entries(&main.instructions));
    assert!(bound.patched_paragraphs.contains(&paragraph));
    assert!(!bound.demoted.contains_key(&paragraph));
}
