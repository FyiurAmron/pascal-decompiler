#![cfg(not(feature = "python"))]

mod layout_evidence {
    use std::collections::HashMap;
    use std::sync::LazyLock;

    use tpdecomp_rs::{bundle_layout_evidence::LayoutEvidence, data_layout, exe, helpers, mz, s5};

    #[test]
    fn low_data_unit_source_variant_views() {
        use tpdecomp_rs::low_data::low_data_unit_source;

        let raw: Vec<u8> = (0..194).collect();
        let source = low_data_unit_source(
            &raw, &[(0, (98, 2)), (0x2e, (75, 2)), (0x5b, (35, 3))].into(), "TPDLOW",
        ).unwrap();
        for line in [
            "unit TPDLOW;", "0: (Bytes: array[0..193] of Byte);",
            "1: (K0002: array[1..97] of string[1]);",
            "2: (Pad002E: array[0..45] of Byte; K0030: array[1..74] of string[1]);",
            "3: (Pad005C: array[0..91] of Byte; K005E: array[1..34] of string[2]);",
            "const Low: TLow = (Bytes: (", "0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
        ] {
            assert!(source.contains(line), "{line}");
        }
        assert!(low_data_unit_source(&[0; 10], &[(0, (100, 2))].into(), "X").is_none());
        assert!(low_data_unit_source(&[0; 10], &[(0, (1, 2))].into(), "X").is_none());
    }

    pub(super) static IMAGE: LazyLock<mz::Mz> =
        LazyLock::new(|| mz::parse_mz_bytes(include_bytes!("../corpus/OTCHLAN.EXE")).unwrap());
    pub(super) static MAIN: LazyLock<exe::MainCode> = LazyLock::new(|| exe::decode_main(&IMAGE));
    pub(super) static HELPERS: LazyLock<HashMap<i64, String>> = LazyLock::new(|| {
        let system = MAIN.system_segment.unwrap();
        let (_, end) = IMAGE.relocation_segment_ranges().into_iter()
            .find(|&(start, _)| start == system).unwrap();
        helpers::shape_offsets(&IMAGE.image[(system * 16) as usize..(end * 16) as usize])
            .into_iter().map(|(offset, shape)| (offset, shape.name)).collect()
    });

    #[test]
    fn pointer_layouts_and_string_caps_0d57() {
        let evidence = LayoutEvidence::new(&IMAGE, &MAIN, &[0x0d57], false);
        let layouts = evidence.pointer_fields(&HELPERS);
        let expected = [(0, ("string".into(), Some(8))), (9, ("string".into(), Some(28)))].into();
        assert_eq!(layouts[&0x304c], expected);
        assert_eq!(layouts[&0x3050], expected);
        let capacities = evidence.string_capacities(&HELPERS);
        assert_eq!(capacities[&0x16e2], 100);
        assert_eq!(capacities[&0x174a], 100);
    }

    #[test]
    fn str_eq_local_names_frame_string() {
        use tpdecomp_rs::frame_layout::{partition_locals, FrameEvidence};
        use tpdecomp_rs::model::HelperMirror;
        use tpdecomp_rs::s1b::{Engine, SpanCtx};
        use tpdecomp_rs::s6::disassemble_rs;

        let unit = 0x17c6;
        let start = 4;
        let system = MAIN.system_segment.unwrap();
        let analysis = exe::analyse_linked_code(&IMAGE, unit).unwrap();
        let &(_, end) = analysis.spans.iter().find(|&&(entry, _)| entry == start).unwrap();
        let base = (unit * 16) as usize;
        let relocations = IMAGE.relocs.iter().filter_map(|&(holder, offset)| {
            (holder == unit && (start..end).contains(&offset)).then_some(offset)
        }).collect();
        let full = disassemble_rs(&IMAGE.image[base + start as usize..base + end as usize],
            start, &relocations);
        let shell = exe::split_span_shell(&full, start, end, Some(system)).unwrap();
        let middle: Vec<_> = full.into_iter().filter(|insn| {
            (shell.local_end..shell.epilogue).contains(&insn.addr)
        }).collect();
        let (_, frame_locals) = partition_locals(&middle, shell.local_bytes, 256,
            &FrameEvidence::default()).unwrap();
        let (_, records) = exe::linked_strings(&IMAGE, unit).unwrap();
        let mut previous = 0;
        let ranges = analysis.spans.iter().map(|&(start, end)| {
            let run = (previous, start);
            previous = end;
            run
        }).collect();
        let record_text: indexmap::IndexMap<_, _> = records.into_iter()
            .filter(|record| record.offset < start).map(|record| (record.offset, record.bytes)).collect();
        let run_order: Vec<_> = record_text.keys().copied().collect();
        assert_eq!(run_order, [0, 2]);
        let (_, end) = IMAGE.relocation_segment_ranges().into_iter()
            .find(|&(paragraph, _)| paragraph == system).unwrap();
        let helpers = helpers::shape_offsets(&IMAGE.image[(system * 16) as usize..(end * 16) as usize])
            .into_iter().map(|(offset, shape)| (offset, HelperMirror {
                name: shape.name, pops: shape.pops, framed: shape.framed, note: shape.note,
            })).collect();
        let context = SpanCtx {
            helpers, record_text, run_order, run_ranges: ranges,
            spans: analysis.spans.iter().map(|&(start, _)| start).collect(),
            system_seg: Some(system), paragraph: unit, body_start: shell.local_end,
            body_end: shell.epilogue, frame_locals, rtl_safe: true, ..SpanCtx::default()
        };
        let mut engine = Engine::new(middle, context, false);
        assert!(tpdecomp_rs::s1b_drive::shapes(&mut engine, false));
        assert!(engine.found.conds.is_empty());
        assert_eq!(engine.found.ors.keys().copied().collect::<Vec<_>>(), [0x187]);
        let (body, join, header) = &engine.found.ors[&0x187];
        assert_eq!((*body, *join), (0x1ae, 0x235));
        assert_eq!(header, &["  if (L1282 = '+') or (L1282 = '-') then"]);
        assert_eq!(engine.found.order, [0, 2]);
    }

    #[test]
    fn packed_pushes_withdraw_instead_of_failing_model() {
        let pre = exe::pre_entry_layout(&MAIN.pre_entry, &MAIN.pre_entry_relocs);
        let split = exe::split_main(&MAIN.instructions, true).unwrap();
        let code: Vec<_> = pre.verified_instructions().chain(&MAIN.instructions[split.body])
            .cloned().collect();
        let data = IMAGE.reloc_targets().into_iter().max().unwrap();
        let flags = s5::LayoutFlags { conservative_bytes: false, scalar_bytes: true, scalar_run_max: 32, runtime_evidence: false };
        let model = s5::var_core(&code, &[], (IMAGE.ss - data) * 16, &HELPERS, &flags).unwrap();
        assert_eq!(model.len(), 180);
        let named: HashMap<_, _> = model.into_iter().map(|(kind, offset, _)| (offset, kind)).collect();
        for (offset, kind) in [
            (0x00dc, "string"), (0x0142, "string"), (0x0c38, "string"),
            (0x0d38, "string"), (0x5a02, "text"), (0x0216, "string"),
            (0x01b0, "string"), (0x01ae, "word"), (0x1256, "longint"),
            (0x58a8, "longint"), (0x5884, "integer"), (0x5886, "integer"),
        ] {
            assert_eq!(named[&offset], kind, "DS:{offset:04X}");
        }
        assert!(!named.contains_key(&0x58aa));
    }

    #[test]
    fn trivial_pre_sites_name_otchlan_textcolor() {
        check_trivial_pre_sites_otchlan_textcolor(false);
    }

    #[test]
    #[ignore = "requires the installed stock Turbo Pascal libraries"]
    fn trivial_pre_sites_use_stock_crt_signatures() {
        check_trivial_pre_sites_otchlan_textcolor(true);
    }

    fn check_trivial_pre_sites_otchlan_textcolor(use_stock_signatures: bool) {
        use std::collections::HashSet;
        use std::path::Path;
        use tpdecomp_rs::s1a::{trivial_arg_text, trivial_call};
        use tpdecomp_rs::{s1b::{Engine, RowVerdict}, s1b_drive::tail};
        use tpdecomp_rs::tpu_signatures::stock_signatures_at;
        use tpdecomp_rs::x86_ids::X86_INS_PUSH;

        let layout = exe::pre_entry_layout(&MAIN.pre_entry, &MAIN.pre_entry_relocs);
        let groups: Vec<_> = layout.regions.iter().filter_map(|region| match &region.kind {
            exe::PreEntryKind::Code(code) => Some(code.as_slice()),
            _ => None,
        }).collect();
        let names: HashMap<i64, HashMap<i64, String>> = HashMap::from([(0x1b4c, [
            (0x0d, "P000D"), (0x1cc, "ClrScr"), (0x263, "TextColor"),
            (0x27d, "TextBackground"), (0x2a8, "Delay"), (0x308, "KeyPressed"), (0x31a, "ReadKey"),
        ].into_iter().map(|(entry, name)| (entry, name.to_owned())).collect())]);
        // Stock Crt declarations give these arities and stack sizes at the relocated entries.
        let expected_sigs: HashMap<_, _> = [
            (0x1cc, (0, Some(0))), (0x263, (1, Some(2))), (0x27d, (1, Some(2))),
            (0x2a8, (1, Some(2))), (0x308, (0, Some(0))), (0x31a, (0, Some(0))),
        ].into();
        let signatures = if use_stock_signatures {
            let root = Path::new(env!("CARGO_MANIFEST_DIR"));
            let stock = stock_signatures_at(root, &["Crt".into()].into());
            let signatures: HashMap<_, _> = names[&0x1b4c].iter().filter_map(|(&offset, name)| {
                let signature = stock.get(&("Crt".into(), name.clone()))?;
                Some((offset, (signature.nargs, signature.arg_bytes)))
            }).collect();
            assert_eq!(signatures, expected_sigs);
            signatures
        } else {
            expected_sigs
        };
        let sigs = [(0x1b4c, signatures)].into();
        let sites = |names, sigs| {
            let mut hits = HashMap::new();
            for group in &groups {
                for (index, insn) in group.iter().enumerate() {
                    let Some((name, args, length)) = trivial_call(group, index as i64, names, sigs, false)
                    else { continue };
                    if index > 0 && group[index - 1].id == X86_INS_PUSH {
                        continue;
                    }
                    if let Some(arg) = trivial_arg_text(&args, &Default::default()) {
                        hits.insert(insn.addr, (name, arg, length));
                    }
                }
            }
            hits
        };
        let actual = sites(&names, &sigs);
        let mut tally = HashMap::new();
        let mut colors = HashMap::new();
        let mut widths = HashSet::new();
        for (name, arg, width) in actual.values() {
            *tally.entry(name.as_str()).or_insert(0) += 1;
            if name == "TextColor" {
                *colors.entry(arg.as_str()).or_insert(0) += 1;
            }
            widths.insert(*width);
        }
        assert_eq!(tally, [
            ("TextColor", 44), ("Delay", 12), ("ClrScr", 4), ("KeyPressed", 2), ("ReadKey", 2),
        ].into());
        assert_eq!(colors, [
            ("7", 18), ("15", 14), ("8", 4), ("3", 2), ("6", 2), ("132", 1), ("10", 1), ("11", 1), ("4", 1),
        ].into());
        assert_eq!(widths, [5, 8, 9].into());

        let body = exe::split_main(&MAIN.instructions, true).unwrap().body;
        let instructions = groups.iter().flat_map(|group| group.iter())
            .chain(&MAIN.instructions[body]).cloned().collect();
        let mut engine = Engine::new(instructions, Default::default(), false);
        engine.entries_hm = names.clone();
        engine.sigs_hm = sigs.clone();
        for (&addr, (_, _, width)) in &actual {
            let end = addr + width;
            if layout.spans.iter().any(|&(start, stop)| start <= addr && end <= stop) {
                let position = engine.by_addr[&addr];
                assert!(matches!(engine.attempt_trivial(position), RowVerdict::Commit(_)), "{addr:04X}h");
                assert_eq!(engine.found.flats[&addr].0, end, "{addr:04X}h");
            }
        }
        assert_eq!(tail(&mut engine), Some(false));
        assert_eq!(engine.found.flats.len(), 64);
        let empty_names = HashMap::new();
        let empty_sigs = HashMap::new();
        assert!(sites(&empty_names, &empty_sigs).is_empty());
    }

    #[test]
    fn unit_reachability_marks_otchlan_frameless_code_candidates() {
        use tpdecomp_rs::reachability::{unit_reachability, unit_routines};

        let paragraph = 0x1b4c;
        let result = unit_reachability(&IMAGE, paragraph).unwrap();
        assert_eq!(result.roots, [0, 0x000d, 0x01cc, 0x0263, 0x02a8, 0x0308, 0x031a]);
        assert_eq!(result.instructions.len(), 296);
        assert_eq!(result.code_offsets.len(), 698);
        assert_eq!(result.unknown_offsets.len(), 870);
        assert!(result.ambiguous_offsets.is_empty());
        assert!(result.unresolved.is_empty());
        let (_, records) = exe::linked_strings_with_reachability(&IMAGE, paragraph, Some(&result)).unwrap();
        assert_eq!(records.len(), 27);
        let overlapping: Vec<_> = records.iter().filter(|record| record.code_overlap)
            .map(|record| record.offset).collect();
        assert_eq!(overlapping, [
            0x0097, 0x0119, 0x016b, 0x016f, 0x01d4, 0x0250, 0x029c,
            0x0322, 0x032d, 0x0353, 0x0493, 0x049b, 0x04bf, 0x04e9,
        ]);
        assert_eq!(records.iter().filter(|record| !record.code_overlap).count(), 13);
        let routines = unit_routines(&result);
        assert_eq!(routines.routines.len(), 19);
        assert!(routines.unowned_code_offsets.is_empty());
        assert_eq!(routines.shared_offsets, (0x0489..0x04e2).collect());
    }

    #[test]
    fn data_tables_declare_exact_arrays() {
        let tables = LayoutEvidence::new(&IMAGE, &MAIN, &[0x17c6], false).data_tables(&HELPERS);
        assert_eq!(tables[&0x457b], (11, 31, "string".into(), Some(30)));
        let prefix = exe::pre_entry_layout(&MAIN.pre_entry, &MAIN.pre_entry_relocs);
        let split = exe::split_main(&MAIN.instructions, true).unwrap();
        let code: Vec<_> = prefix.verified_instructions().chain(&MAIN.instructions[split.body]).cloned().collect();
        let data = IMAGE.reloc_targets().into_iter().max().unwrap();
        let flags = s5::LayoutFlags { conservative_bytes: false, scalar_bytes: true, scalar_run_max: 32, runtime_evidence: false };
        let items = s5::var_core(&code, &[], (IMAGE.ss - data) * 16, &HELPERS, &flags).unwrap();
        let carved = data_layout::carve_table_cells(items, &tables, &Default::default());
        assert!(carved.contains(&("table".into(), 0x457b, 341)));
        let layouts = data_layout::GlobalLayouts {
            tables: &tables, pointers: &Default::default(), records: &Default::default(),
            record_bases: &Default::default(), overlays: &Default::default(),
        };
        let record = data_layout::global_record(&carved, carved[0].1, &Default::default(),
            layouts, false).unwrap();
        assert_eq!(record.names[&0x457b], ("G457B".into(), "table".into()));
        assert!(record.fields.iter().any(|line| line == "  F457B: ShortInt;"));
        assert!(record.fields.iter().any(|line| line == "  F457C: array[0..339] of Byte;"));
        assert!(record.fields.iter().any(|line| line == "  G457B: array[0..10] of string[30] absolute F457B;"));
        assert!(data_layout::global_record(&[("table".into(), 0x300, 341)], 0x300,
            &Default::default(), data_layout::GlobalLayouts { tables: &Default::default(), ..layouts },
            false).is_none());
    }

    #[test]
    fn record_tables_fold_to_actual_base() {
        let mut tables = LayoutEvidence::new(&IMAGE, &MAIN, &[0x17c6], false).data_tables(&HELPERS);
        assert_eq!(tables[&0x457b], (11, 31, "string".into(), Some(30)));
        assert_eq!(tables[&0x1229], (6, 71, "string".into(), Some(70)));
        let records = LayoutEvidence::new(&IMAGE, &MAIN, &[0x17c6], true)
            .record_tables(&HELPERS, &mut tables);
        assert!(!records.contains_key(&0x46c1));
        let actual: HashMap<_, _> = records.into_iter()
            .map(|(base, record)| (base, (record.count, record.stride, record.fields))).collect();
        assert_eq!(actual, HashMap::from([
            (0x58ca, (9, 4, vec![(0, "integer".into(), None), (2, "integer".into(), None)])),
            (0x46d0, (210, 15, vec![(0, "integer".into(), None), (2, "integer".into(), None),
                (4, "integer".into(), None), (6, "string".into(), Some(8))])),
            (0x1270, (5, 71, vec![(0, "string".into(), Some(70))])),
            (0x02d6, (21, 112, vec![(0, "string".into(), Some(10)), (11, "string".into(), Some(100))])),
        ]));
    }
}

mod splice_source {
    use std::path::Path;
    use std::sync::OnceLock;

    use regex::Regex;
    use tpdecomp_rs::bundle_render::BundleFiles;
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_without_ledger;
    use tpdecomp_rs::toolchain::system_symbols_at;

    fn plan() -> &'static BundleFiles {
        static BUNDLE: OnceLock<BundleFiles> = OnceLock::new();
        BUNDLE.get_or_init(|| {
            let root = Path::new(env!("CARGO_MANIFEST_DIR"));
            // Same unlinked route as the default project bundle. In particular,
            // no verifier rejection set is passed to the source planner.
            reconstruct_exe_bundle_without_ledger(
                include_bytes!("../corpus/OTCHLAN.EXE"), Path::new("OTCHLAN.EXE"), root,
                system_symbols_at(root).as_ref(),
            ).unwrap()
        })
    }

    fn main_source() -> &'static str {
        &plan().sources["OTCHLAN.PAS"]
    }

    fn host() -> &'static str {
        &plan().sources["TPD0D57.PAS"]
    }

    mod adjacent_word_clears {
        #[test]
        fn gap_tail_and_table_head_keep_distinct_owners() {
            let unit = super::host();
            assert!(unit.contains("W3BC6: array[0..477] of Word absolute F3BC6;"));
            assert!(unit.contains("  W3BC6[476] := 0;\n  W3BC6[477] := 0;\n  G3F82[0] := 0;"));
        }
    }

    mod integer_plus_word_call {
        #[test]
        fn reloads_signed_operand_after_call() {
            let main = super::main_source();
            assert!(main.contains("A0 := G589E + TPD0D57.P66A7(G589E);"));
            assert!(main.contains("G1046 := L1554 + TPD0D57.P66A7(L1554);"));
        }
    }

    #[test]
    fn application_sources_are_pascal() {
        for file in ["OTCHLAN.PAS", "TPD0CFB.PAS", "TPD0D57.PAS", "TPD13ED.PAS", "TPD17C6.PAS"] {
            let source = &plan().sources[file];
            let (pascal, asm) = tpdecomp_rs::reindent::code_ratio(source);
            assert!(pascal > 0, "{file}");
            assert_eq!(asm, 0, "{file}");
            assert!(!source.contains("{$L ") && !source.contains(" external;"), "{file}");
        }
    }

    #[test]
    fn main_transfer_counts() {
        let goto = Regex::new(r"\bgoto L[0-9A-F]{4};").unwrap();
        // Include conditional transfers as well as standalone jumps.
        assert_eq!(goto.find_iter(main_source()).count(), 145);
        let bare = Regex::new(r"(?m)^\s*goto L[0-9A-F]{4};").unwrap();
        assert_eq!(bare.find_iter(main_source()).count(), 88);
    }

    #[test]
    fn otchlan_counted_loops_render_as_for() {
        let main = main_source();
        for line in [
            "  for G104E := 1 to 210 do ReadLn(L512, G46D0[G104E].F0006);",
            "  for G104E := 1 to 210 do ReadLn(L512, G46D0[G104E].F0000);",
            "  for G104E := 200 to 210 do ReadLn(L512, G46D0[G104E].F0002);",
            "  for G104E := 1 to 5 do ReadLn(L512, G1270[G104E].F0000);",
        ] {
            assert!(main.contains(line), "{line}");
        }
        let multi = Regex::new(r"(?m)^\s*for G[0-9A-F]{4} := \d+ (?:to|downto) \d+ do begin$").unwrap();
        // The pre-entry fill now fits on one line.
        assert!(main.contains("for G01AE := 1 to 2000 do G37AD[G01AE] := 0;"));
        assert!(main.contains("for G01AE := 1 to 10 do G457B[G01AE] := '';"));
        assert!(main.contains("for G01AE := 1 to 2000 do G37AD[B00DA] := 0;"));
        assert_eq!(multi.find_iter(main).count(), 1);
    }

    #[test]
    fn no_multi_test_until_in_main() {
        let multi = Regex::new(r"^until \(.*\) and ").unwrap();
        let local = Regex::new(r"^until L\d+ ").unwrap();
        let lines = || main_source().lines().map(str::trim);
        assert!(!lines().any(|line| multi.is_match(line)));
        let untils: Vec<_> = lines()
            .filter(|line| line.starts_with("until ") && !local.is_match(line))
            .collect();
        assert_eq!(untils, [
            "until (G0C36 = 'm') or (G0C36 = 'k');",
            "until (L1 = 't') or (L1 = 'n');",
            "until KeyPressed;",
            "until KeyPressed;",
            "until A1[1] <> ' ';",
            "until (L1290 = L778) or (L1290 = L1034);",
            "until (L1290 = L778) or (L1290 = L1034);",
            "until G02FA = 5;",
        ]);
    }

    #[test]
    fn otchlan_main_var_section() {
        let main = main_source();
        assert!(main.contains("\nvar\n"));
        assert!(main.contains("  F0052: array[0..53] of Byte;"));
        assert!(main.contains("  F0088: array[0..79] of Byte;"));
        assert!(main.contains("  G5888 := TPD0D57.P66A7(2) + 16;"));
    }

    #[test]
    fn string_or_of_ands_render_as_one_if() {
        let source = main_source();
        assert!(source.contains("if (G0D38 = 'WAR') and (G01B0 = 'kr342;')"));
        assert!(source.contains(concat!(
            "if ((G01B0 = 'kr332;') and (G0D38 = 'WAR')) or ",
            "((G01B0 = 'ku334;') and (G0D38 = 'MAG')) then TPD0D57.P1A17('lekcja20');",
        )));
    }

    #[test]
    fn one_sided_boolean_result_declares_function() {
        assert!(host().contains("function TPDR0D57(A0: string): Boolean;"));
    }

    #[test]
fn one_sided_boolean_result_on_both_native_routes() {
        assert!(
            ["P6710", "TPDR0D57"].iter().any(|name| {
                host().contains(&format!("function {name}(A0: string): Boolean;"))
            }),
            "default source lost the Boolean result type",
        );
        let selected = &super::source_plan().sources["TPD0D57.PAS"];
        assert!(selected.contains("function TPDR0D57(A0: string): Boolean;"));
    }

    #[test]
    fn otchlan_bundle_splits_cyclic_units() {
        use std::collections::HashSet;
        use tpdecomp_rs::ledger::is_program;

        let bundle = plan();
        for unit in ["TPD0D57", "TPD13ED", "TPD17C6"] {
            assert!(bundle.sources.contains_key(&format!("{unit}.PAS")));
            assert!(!bundle.binaries.contains_key(&format!("{unit}.OBJ")));
        }
        let (interface, implementation) = host().split_once("\nimplementation\n").unwrap();
        assert!(implementation.contains("uses TPD13ED;"));
        assert!(!interface.contains("uses TPD13ED"));

        let (interface, implementation) = bundle.sources["TPD13ED.PAS"]
            .split_once("\nimplementation\n").unwrap();
        assert!(!interface.contains("uses"));
        let uses = implementation.lines().find_map(|line| line.strip_prefix("uses ")).unwrap();
        assert!(uses.trim_end_matches(';').split(", ").any(|unit| unit == "TPD0D57"));
        assert!(bundle.sources["TPD17C6.PAS"].contains("uses TPD0D57, TPD13ED, Crt;"));

        let uses = Regex::new(r"^\s*uses\s+(.*?);\s*$").unwrap();
        for (filename, source) in &bundle.sources {
            for line in source.lines() {
                if let Some(clause) = uses.captures(line) {
                    let names: Vec<_> = clause[1].split(',').map(str::trim).collect();
                    assert_eq!(names.len(), names.iter().collect::<HashSet<_>>().len(), "{filename}: {line}");
                }
            }
        }
        let mains: Vec<_> = bundle.sources.iter().filter_map(|(name, source)| {
            is_program(source).then_some(name.as_str())
        }).collect();
        assert_eq!(mains, ["OTCHLAN.PAS"]);
        assert!(main_source().contains("TPD0D57"));
    }

    #[test]
    fn parked_wrappers_carry_audit_reconstruction() {
        use tpdecomp_rs::report::SpanCount;

        let bundle = plan();
        for (filename, total) in [("TPD0D57.PAS", 49), ("TPD13ED.PAS", 15), ("TPD17C6.PAS", 11)] {
            let source = &bundle.sources[filename];
            assert!(!source.contains("Full reconstruction parked"));
            assert!(!source.contains("Partial reconstruction"));
            assert_eq!(bundle.span_counts[filename], SpanCount { converted: total, total, blocked: false });
        }
        let source = &bundle.sources["TPD13ED.PAS"];
        assert!(source.contains("procedure P16CF(A0: Byte;"));
        let header = source.split_once("procedure P16CF(").unwrap().1.split_once(");").unwrap().0;
        assert!(header.contains("var A20: LongInt; A21: Pointer;"));
        assert!(header.contains("A28: Pointer; var A29: string"));
        assert!(source.contains("TPD0D57.P0573(L1044, A13, A29);"));
        let uses_host = |line: &str| {
            line.trim().to_ascii_lowercase().starts_with("uses") && line.contains("TPD0D57")
        };
        assert!(source.lines().any(uses_host));
        let (interface, _) = source.split_once("\nimplementation").unwrap();
        assert!(!interface.lines().any(uses_host));
        assert!(!bundle.sources["TPD0CFB.PAS"].contains("Partial reconstruction"));
        for filename in ["TPD0D57.PAS", "TPD17C6.PAS"] {
            assert!(!bundle.sources[filename].contains("absolute $0000:"));
        }
    }

    #[test]
    fn otchlan_pocket_literal_assigns_convert() {
        let main = main_source();
        assert!(host().contains("B00DA: Byte;"));
        for statement in [
            "for B00DA := 1 to 5 do G1270[B00DA].F0000 := '****';",
            "for B00DA := 1 to 40 do G031D[B00DA] := 1;",
            "for B00DA := 1 to 40 do G37AD[B00DA] := 0;",
            "for B00DA := 1 to 8 do G58CA[B00DA].F0000 := 0;",
            "for B00DA := 1 to 8 do G58CA[B00DA].F0002 := 0;",
            "for B00DA := 1 to 16 do G031D[B00DA] := 0;",
            "for B00DA := 1 to 16 do G031D[B00DA] := 1;",
        ] {
            assert!(main.lines().any(|line| line.trim() == statement), "{statement}");
        }
        assert!(main.contains("G1270[1].F0000 := '0001;1';"));
        assert_eq!(main.matches("G0216 := 'miasto.are';").count(), 11);
        assert!(!main.contains("call TPDR1BAE + 0A84h"));
    }

    #[test]
    fn otchlan_system_demotes_without_demand() {
        let bundle = plan();
        assert!(!bundle.sources.contains_key("TPD1BAE.PAS"));
        assert!(!bundle.binaries.contains_key("TPD1BAE.OBJ"));
        assert!(bundle.sources["_TPD1BAE.PAS"]
            .contains("{ documentation only: System unit equivalent, never linked }"));
        assert!(main_source().contains("uses Crt, Dos, TPD0D57, TPD13ED, TPD17C6, TPD0CFB;"));
        let name = Regex::new(r"\bTPD1BAE\b").unwrap();
        for (filename, source) in &bundle.sources {
            if filename == "_TPD1BAE.PAS" {
                continue;
            }
            for line in source.lines().filter(|line| line.starts_with("uses ")) {
                assert!(!name.is_match(line), "{filename}: {line}");
            }
        }
    }

    #[test]
    fn linked_obj_data_segment_words_relocate_through_input() {
        let bundle = plan();
        assert!(!bundle.sources["_TPD1BAE.PAS"].contains("uses "));
        assert!(bundle.binaries["_TPD1BAE.OBJ"].windows(6).any(|word| word == b"\x05INPUT"));
    }

    #[test]
    fn readln_farparam_dest_0d57() {
        let source = host();
        assert!(source.contains("ReadLn(G2B32, A3);"));
        assert!(source.contains("ReadLn(L514, G3048[L257]^.F0009);"));
        assert!(source.contains("ReadLn(L514, G3048[L257]^.F0000);"));
        assert_eq!(source.matches("call TPDR1BAE + 0929h").count(), 0);
    }

    #[test]
    fn folded_record_table_game_site() {
        let follower = &plan().sources["TPD17C6.PAS"];
        assert!(!follower.contains("Partial reconstruction"));
        for statement in [
            "G46D0[L1].F0006 := 'ks332;';",
            "G46D0[1].F0002 := 4;",
            "G46D0[1].F0006 := 'ky348;';",
            "G46D0[67].F0004 := 70;",
        ] {
            assert!(follower.contains(statement), "{statement}");
        }
        assert!(host().contains("G46D0: array[1..210] of T46D0;"));
        assert!(host().contains("F0006: string[8];"));
        assert!(!host().contains("G4966: Integer;"));
        assert!(main_source().contains("G46D0[45].F0002 := G58AC + 1;"));
        for statement in [
            "G58CA[1].F0002 := 0;",
            "G58CA[2].F0000 := 0;",
            "G46D0[45].F0004 := 0;",
        ] {
            assert!(main_source().contains(statement), "{statement}");
        }
    }

    #[test]
    fn byte_widen_spells_widen() {
        assert!(main_source().contains("  L7 := 0;\n  G58CA[1].F0000 := A0;\n"));
        assert!(plan().sources["TPD17C6.PAS"].contains(concat!(
            "        WriteLn(L2596, ' rzuca sie na Ciebie!!!');\n",
            "        G587C := L1281;\n",
        )));
    }

    #[test]
    fn char_arg_call_with_kind_votes() {
        let main = main_source();
        let call = "TPD0D57.P55CA(G00DC[1], B0C08, G0C12);";
        assert!(main.contains(call));
        assert!(main.contains(&format!("if G0302 = 0 then {call}")));
        assert!(host().contains("procedure P55CA(A0: string; var A1: Byte; var A2: Integer);"));
        assert!(host().contains("B0C08: Byte; { ds:0C08h }"));
        assert!(host().contains("G0C12: Integer; { ds:0C12h }"));
    }

    #[test]
    fn p66a7_declares_word_function() {
        assert!(host().contains("function P66A7(A0: Word): Word;"));
        assert!(host().contains("G31DC := P66A7(7) + 80;"));
    }

    #[test]
    fn bare_piece_calls_render_pascal() {
        let text = main_source();
        for (suffix, count) in [("04", 3), ("05", 2), ("10", 2), ("13", 2), ("1E", 6), ("22", 1)] {
            let call = format!("TPD_CODE_PREFIX_{suffix};");
            assert_eq!(text.lines().filter(|line| line.trim() == call).count(), count, "{call}");
            assert!(!text.contains(&format!("call TPD_CODE_PREFIX_{suffix}")), "{call}");
        }
        assert!(!text.contains("call near ptr TPD_CODE_PREFIX_14"));
    }

    #[test]
    fn large_executable_pre_entry_data_is_compiled_and_wrapped() {
        let text = main_source();
        // A procedure lists its strings only if assembly still names one.
        assert!(text.contains("begin\n{ code at 0005h..00ACh }") && text.contains("begin\n{ code at 00B1h..0132h }"));
        assert!(text.contains("{ code-referenced Pascal short string at 676Ch }"));
        assert!(!text.contains("Pascal short string at 0921h"));
        assert_eq!(text.matches("Pascal short string at ").count(), 73);
        assert!(text.contains("for B00DA := 1 to 5 do G1270[B00DA].F0000 := '****';"));
        assert!(text.contains("for G01AE := 1 to 2000 do G37AD[B00DA] := 0;"));
        assert!(!text.contains("db 8Bh, 0F8h"));
        for line in text.lines() {
            assert!(line.chars().count() <= 127, "{line}");
        }
    }

    #[test]
    fn main_block_names_its_trailing_records_in_order() {
        // The unit calls name the records in their order, so no pool is needed.
        let text = main_source();
        let (_, main) = text.rsplit_once("\nbegin\n").unwrap();
        assert!(!main.contains("pool the main block's string records"));
        assert!(main.find("TPD0D57.P1A17('lekcja1');").unwrap()
            < main.find("TPD0D57.P1A17('lekcja22');").unwrap());
        assert!(text.contains("  WriteLn('');"));
        assert!(!text.contains("if False then G01B0 := '';"));
    }

    #[test]
    fn cbw_far_ifelse_renders() {
        let text = main_source();
        assert!(text.lines().any(|line| line == "  if (G1262 >= 1260) and (G1262 <= 3600) then begin"));
        assert!(!text.contains("goto LCBA6"));
    }

    #[test]
    fn piece_call_args_render() {
        let text = main_source();
        for (call, count) in [
            ("TPD_CODE_PREFIX_17(Byte(G587C));", 2),
            ("TPD_CODE_PREFIX_17(Byte(L2906));", 1),
            ("TPD_CODE_PREFIX_26(L1536);", 1),
            ("TPD_CODE_PREFIX_26(G027C);", 2),
            ("TPD_CODE_PREFIX_1F(A0, A0);", 2),
            ("TPD_CODE_PREFIX_14(L1568, 20 * G46D0[G58CA[L1566].F0002].F0002, G1050);", 1),
            ("TPD_CODE_PREFIX_14(L1556, 20 * G46D0[G58CA[L1566].F0002].F0002, G1150);", 1),
        ] {
            assert_eq!(text.matches(call).count(), count, "{call}");
        }
        for suffix in ["17", "26", "1F"] {
            assert!(!text.contains(&format!("call TPD_CODE_PREFIX_{suffix}")));
        }
        for call in [
            "TPD0D57.P22FD(L2817, G0142, G01B0, G0216);",
            "TPD0D57.P4FA1(A0, False);",
            "TPD13ED.P3082(A0, False);",
            "TPD0D57.P5EBF('wsp:', 'wsp::', A0, A0, L257);",
            "TPD13ED.P3466(A0, B030D, B030C);",
        ] {
            assert!(text.contains(call), "{call}");
        }
    }

    #[test]
    fn unit_span_census_reports_progress() {
        use std::path::Path;
        use tpdecomp_rs::report::SpanCount;

        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let symbols = tpdecomp_rs::toolchain::system_symbols_at(root);
        let bombki = reconstruct_exe_bundle_without_ledger(
            include_bytes!("../corpus/BOMBKI/BOMBKI.EXE"), Path::new("BOMBKI.EXE"),
            root, symbols.as_ref(),
        ).unwrap();
        for unit in ["TPD0F5D.PAS", "TPD129D.PAS"] {
            let count = bombki.span_counts[unit];
            assert_eq!(count.converted, count.total, "{unit}");
            assert!(!count.blocked, "{unit}");
        }

        let bundle = plan();
        for (unit, total) in [("TPD0CFB.PAS", 1), ("TPD0D57.PAS", 49), ("TPD13ED.PAS", 15), ("TPD17C6.PAS", 11)] {
            assert_eq!(bundle.span_counts[unit], SpanCount { converted: total, total, blocked: false }, "{unit}");
        }
    }

    fn assert_pre_entry_scan(entries: usize, candidates: &[i64], rejected: &[(i64, String)]) {
        let converted = [
            0x0005, 0x00b1, 0x013a, 0x0399, 0x04e2, 0x095b, 0x0a41, 0x130d, 0x13e0, 0x14de,
            0x1ad5, 0x2440, 0x288c, 0x30e2, 0x3255, 0x35d2, 0x389d, 0x396e, 0x3d40, 0x3eed,
            0x40b0, 0x486f, 0x4919, 0x4cbd, 0x6b23, 0x76d7, 0x7a33, 0x7d85, 0x7e85, 0x7f44,
            0x8172, 0x899e, 0x8bba, 0x8de0, 0x9029, 0x92ba, 0x9537, 0x9b08, 0xa803,
        ];
        assert_eq!(entries, 39);
        assert_eq!(candidates, converted);
        assert!(rejected.is_empty(), "{rejected:?}");
        assert_eq!(rejected.len(), 39 - converted.len());
    }

    #[test]
    fn pre_entry_unit_scan_pins() {
        use super::layout_evidence::{HELPERS, IMAGE, MAIN};
        use tpdecomp_rs::{bundle_data, exe, helpers, model::HelperMirror, pre_entry_text, s1b::SpanCtx, s5};

        let system = MAIN.system_segment.unwrap();
        let ranges = IMAGE.relocation_segment_ranges();
        let system_end = ranges.iter().find(|&&(start, _)| start == system).unwrap().1;
        let helper_shapes = helpers::shape_offsets(&IMAGE.image[(system * 16) as usize..(system_end * 16) as usize]);
        let helpers = helper_shapes.into_iter().map(|(offset, shape)| (offset, HelperMirror {
            name: shape.name,
            pops: shape.pops,
            framed: shape.framed,
            note: shape.note,
        })).collect();

        let referenced: std::collections::HashSet<_> = IMAGE.relocs.iter().filter_map(|&(segment, offset)| {
            let site = (segment * 16 + offset) as usize;
            let word = IMAGE.image.get(site..site + 2)?;
            let target = i64::from(u16::from_le_bytes(word.try_into().unwrap()));
            (target > IMAGE.cs || site.checked_sub(3).is_some_and(|opcode| IMAGE.image[opcode] == 0x9a))
                .then_some(target)
        }).collect();
        let code_units: indexmap::IndexMap<_, _> = ranges.into_iter()
            .filter(|&(start, _)| start != IMAGE.cs && referenced.contains(&start))
            .map(|(start, _)| (start, (format!("TPD{start:04X}"), format!("TPDR{start:04X}"))))
            .collect();
        let entries = code_units.keys().map(|&start| (start, Default::default())).collect();

        let layout = exe::pre_entry_layout(&MAIN.pre_entry, &MAIN.pre_entry_relocs);
        let split = exe::split_main(&MAIN.instructions, true).unwrap();
        let body = &MAIN.instructions[split.body];
        let code: Vec<_> = layout.verified_instructions().chain(body).cloned().collect();
        let data = IMAGE.reloc_targets().into_iter().max().unwrap();
        let flags = s5::LayoutFlags { conservative_bytes: false, scalar_bytes: true, scalar_run_max: 32, runtime_evidence: false };
        let items = s5::var_core(&code, &[], (IMAGE.ss - data) * 16, &HELPERS, &flags).unwrap();
        let symbols = bundle_data::variable_symbols(&items, |_, _| String::new());
        let context = SpanCtx {
            helpers,
            variables: symbols.names,
            arrays: symbols.arrays,
            system_seg: Some(system),
            entries,
            code_units,
            g_plus: split.g_plus,
            rtl_safe: true,
            ..Default::default()
        };
        let (direct, _) = exe::string_references(body);
        let scan = pre_entry_text::scan_pre_entry_spans(
            &MAIN.pre_entry, &layout, &MAIN.pre_entry_relocs, body, context, &direct, true,
        );
        let candidates: Vec<_> = scan.candidates.iter().map(|span| span.start).collect();
        assert_pre_entry_scan(scan.entries.len(), &candidates, &scan.rejected);
    }

    #[test]
    fn unit_1ad0_expression_chain_game_site() {
        use tpdecomp_rs::report::SpanCount;

        let bundle = plan();
        assert_eq!(bundle.span_counts["TPD17C6.PAS"], SpanCount { converted: 11, total: 11, blocked: false });
        let unit = &bundle.sources["TPD17C6.PAS"];
        for line in ["Full reconstruction parked", "absolute $0000:", "W5870"] {
            assert!(!unit.contains(line), "{line}");
        }
        for line in [
            "G5870 := G5870 + 1;",
            concat!("G46D0[L1281].F0006 := ",
                "K0002[G586A] + K0030[G586C] + ",
                "L1024 + K005E[G5870] + ';';"),
            "if G46D0[L1281].F0006 = 'le345;' then begin",
            "G46D0[L1281].F0006 := 'ld345;';",
        ] {
            assert!(unit.contains(line), "{line}");
        }
    }

    #[test]
    fn unit_string_chain_game_sites() {
        let unit = host();
        for line in [
            "function P6912(A1: Word): string;",
            "G15DA := Concat(G15DA, P6912(L1026), ';');",
            "G457B[L1038 - 200]",
            "L824 := P6912(",
            "G14DA := Concat(G14DA, P6912(L776), ';');",
            "TPD13ED.P3466('targowanie', L1572, L1573);",
            "function P6779(A0: Word; A1: Byte): Word;",
            "WriteLn('[', P6779(L260, 1)",
            "  L266 := Concat(L266, A0[L278]);",
            "G31EA: array[1..39] of T31EA;",
        ] {
            assert!(unit.contains(line), "{line}");
        }
        assert!(plan().sources["TPD17C6.PAS"].contains("  G457B[L257] := L770;"));
        let unit = &plan().sources["TPD13ED.PAS"];
        for line in [
            "procedure P3466(A0: string; var A1: Byte; var A2: Byte);",
            "G31EA[L257].F0002", "G31EA[L259].F0002", "G31EA[1].F0002 := 'miecze';",
            "G31EA[L1].F0001",
        ] {
            assert!(unit.contains(line), "{line}");
        }
    }

    #[test]
    fn unit_55ca_pointer_table_and_far_params() {
        use super::layout_evidence::{HELPERS, IMAGE};
        use tpdecomp_rs::{bundle_layout_evidence::LayoutEvidence, exe::MainCode};

        for line in [
            "G3048: array[0..100] of ^T304C;", "T304C = record",
            "procedure P55CA(A0: string; var A1: Byte; var A2: Integer);",
            "G3048[G31E4]^.F0000 := L802;",
            "G3048[G31E4]^.F0009 := Concat(G3048[G31E4]^.F0009, P6912(G31DC), ';');",
            "P1A17('wstep' + L286);", "P1F34(P6912(G31DC), 1, 1, L1058);",
            "A1 := P66A7(30) + 50;", "A2 := P66A7(20) + 20;", "A1 := '';",
            "A3 := '';", "WriteLn('Zdobywasz ', A1, ' punkty doswiadczenia');",
        ] {
            assert!(host().contains(line), "{line}");
        }
        let empty = MainCode {
            instructions: vec![], pre_entry: vec![], pre_entry_relocs: Default::default(),
            system_segment: Some(0x1bae),
        };
        let tables = LayoutEvidence::new(&IMAGE, &empty, &[0xd57], false).data_tables(&HELPERS);
        assert_eq!(tables[&0x3048], (101, 4, "pointer".into(), None));
    }

    #[test]
    fn delete_statement_rows() {
        for line in ["  Delete(L332, 1, 1);", "  Delete(L332, 1, L3);", "    Delete(A0, L513, 1);",
            "if L512 = ' ' then Delete(A0, Length(A0), 1);", "if A1[1] = ' ' then Delete(A1, 1, 1);"] {
            assert!(main_source().contains(line), "{line}");
        }
        for line in ["  Delete(A0, 1, L262);", "  Delete(A1, 1, L516);", "  Delete(L514, 1, L541);",
            "  Delete(L272, Length(L272), 1);", "Delete(A1, L532 - Length(L524) + 1, Length(L524));"] {
            assert!(host().contains(line), "{line}");
        }
        assert!(!main_source().contains("lea di, [bp - 14Ch]"));
        assert!(!main_source().contains("TPDR1BAE + 0C12h"));
        assert!(!host().contains("TPDR1BAE + 0C12h"));
        assert!(plan().sources["TPD13ED.PAS"].contains("    Delete(L768, 1, 1);"));
        let unit = &plan().sources["TPD17C6.PAS"];
        assert!(unit.contains("Delete(L1282, 1, 1);"));
        assert!(unit.contains("  Delete(L770, Length(L770), 1);"));
    }

    #[test]
    fn str_pair_rows() {
        for line in ["  if L514 = A0 then G1270[L257].F0000 := '****';", "  until L86 = G1270[L1].F0000;",
            "  for G104E := 1 to 5 do ReadLn(L512, G1270[G104E].F0000);",
            "  until (L1290 = L778) or (L1290 = L1034);", "  if (B16DA <> 0) and (L2560 <> G01B0) then begin"] {
            assert!(main_source().contains(line), "{line}");
        }
        for line in ["  if L524 = A0 then begin", "  if (G46D0[L264].F0006 = A0) and ", "  until L512 = A0;",
            "  if G3048[L514]^.F0000 = A1 then begin", "  if A0 = L772 then begin", "  until G2E3A = L516;",
            "  if (L272 = ';') and (L282 = L794) then begin", "  P6912 := L256;"] {
            assert!(host().contains(line), "{line}");
        }
        let unit = &plan().sources["TPD13ED.PAS"];
        assert!(unit.contains("  until L514 = L770;"));
        assert!(unit.contains("  until L768 = A1;"));
        let unit = &plan().sources["TPD17C6.PAS"];
        for line in ["  if (G46D0[L1281].F0006 <> L2328) and (G46D0[L1281].F0006 = A0) then begin",
            "  if (L513 = L526) or (L1038 = L2318) then begin", "  if (L2328 = A0) and (G46D0[L1281].F0006 <> A0) then begin"] {
            assert!(unit.contains(line), "{line}");
        }
    }

    #[test]
    fn folded_string_table_rows() {
        assert!(host().contains("  G1270: array[1..5] of T1270;"));
        assert!(host().contains("  T1270 = record\n    F0000: string[70];\n  end;"));
        for line in ["  if L514 = A0 then G1270[L257].F0000 := '****';",
            "  if G1270[L1].F0000 = '****' then goto L090D;", "  WriteLn(L256, G1270[L292].F0000);",
            "L514 := Copy(G1270[L257].F0000, 1, 4);", "  for G104E := 1 to 5 do ReadLn(L512, G1270[G104E].F0000);"] {
            assert!(main_source().contains(line), "{line}");
        }
    }

    #[test]
    fn recovered_ret_n_spans_cut_their_own_headered_pieces() {
        let text = main_source();
        let header = text.find("(A0: string; A1: string; A2: string; var A3: Word; var A4: Word; var A5: Word);").unwrap();
        let start = text[..header].rfind("\nprocedure ").map_or(0, |start| start + 1);
        let end = header + text[header..].find("\nend;\n").unwrap() + 6;
        let block = &text[start..end];
        assert_eq!(block.lines().nth(1), Some("var"));
        for line in ["push bp", "pop bp", "mov ax, 304h"] {
            assert!(!block.contains(line), "{line}");
        }
        let thirteen = procedure_holding(text, "{ code at 13E0h..148Eh }");
        assert_eq!(thirteen.lines().next(), Some("procedure TPD_CODE_PREFIX_08(A0: string; var A1: Word);"));
        for (value, literal) in ["dd;", "d;", ";", "u;", "uu;"].into_iter().enumerate() {
            let line = format!("  if A0 = '{literal}' then A1 := {};", value + 1);
            assert!(thirteen.contains(&line), "{line}");
        }
        assert!(!thirteen.contains("if False then"));
        assert!(!thirteen.contains("call TPDR1BAE + 0B5Bh"));
    }

    #[test]
    fn case_dispatches_render() {
        let unit = &plan().sources["TPD17C6.PAS"];
        assert!(unit.contains("case Trunc(10 * G46D0[L513].F0000 / (20 * G46D0[L513].F0002)) of"));
        assert!(unit.contains("10: begin"));
        for line in ["case G0302 of", "else WriteLn('kicha');", "'t': B37B0 := 1;"] {
            assert!(main_source().contains(line), "{line}");
        }
    }

    #[test]
    fn upcase_helper_and_sites() {
        let body = b"\x8b\xdc\x36\x8a\x47\x04\x3c\x61\x72\x06\x3c\x7a\x77\x02\x2c\x20";
        assert_eq!(tpdecomp_rs::helpers::helper_shape(body, 0).unwrap().name, "upcase");
        for line in ["G0D38[1] := UpCase(G0D38[1]);", "  L264[1] := UpCase(L264[1]);", "  A0[1] := UpCase(A0[1]);",
            "for L3 := 1 to Length(G0C2A) do G0C2A[L3] := UpCase(G0C2A[L3]);", "G0C38[1] := UpCase(G0C38[1]);"] {
            assert!(main_source().contains(line), "{line}");
        }
        assert!(host().contains("    L804[1] := UpCase(L804[1]);"));
        assert!(plan().sources["TPD17C6.PAS"].contains("  L2596[1] := UpCase(L2596[1]);"));
        assert!(!main_source().contains("TPDR1BAE + 12CAh"));
    }

    #[test]
    fn string_element_accesses_keep_their_string() {
        assert!(host().contains("G00DC: string[100]; { ds:00DCh }"));
        assert!(host().contains("G0D38: string; { ds:0D38h }"));
        assert!(main_source().contains("if Length(G0142) > 0 then B030F := 1;"));
    }

    #[test]
    fn word_self_arith_spells_self_add() {
        assert!(main_source().contains("    L78 := L78 + 1;\n    L90 := L90 + 1;\n"));
        assert!(main_source().contains("  if A0 = 'e' then L260 := L260 + 1;"));
        assert!(host().contains("    A0 := '*' + A0;\n    A1 := A1 + 1;"));
        assert!(host().contains(concat!("if (A2 = 2) and ((G2D38 <> 0) or ((L1038 >= 200) and (L1038 <= 210)))",
            " and (G2D38 <> 0) and (A0[1] <> '*') then begin")));
    }

    #[test]
    fn ifield_word_if_spells_if() {
        assert!(main_source().contains(
            "  if G46D0[A0].F0004 <> 0 then begin\n    L520 := '';\n    Str(G46D0[A0].F0004, L2094);\n  end;\n",
        ));
        assert!(main_source().contains("  if G46D0[A0].F0004 <> 0 then TPD0D57.P595B(L264, G01B0);\n"));
        assert!(plan().sources["TPD17C6.PAS"].contains("  goto L36FC;\n"));
    }

    #[test]
    fn lone_inc_spells_inc_call() {
        assert!(plan().sources["TPD13ED.PAS"].contains("    Inc(L257);\n    L0499:\n    G3732[L257] := 0;"));
        assert!(host().contains("Inc(G31E4);"));
    }

    #[test]
    fn unit_0d57_breakout_callconds_convert() {
        for (index, arg, buffer) in [(264, 0, 288), (1576, 3, 1554)] {
            assert!(host().contains(&format!(
                "if (G46D0[L{index}].F0006 = A{arg}) and (G37AD[L{index} + 1000] <> 0) and (TPD13ED.P3645('s', L{buffer})) then begin"
            )));
        }
        assert_eq!(host().matches("or al, al").count(), 0);
    }

    #[test]
    fn boolean_call_condition_game_sites() {
        let text = &plan().sources["TPD17C6.PAS"];
        assert!(!text.contains("Partial reconstruction"));
        assert!(text.contains("if TPD13ED.P3645('a', G457B[L514 - 200]) then begin"));
        assert!(text.contains(concat!("if (G37AD[L770 + 1000] <> 0) and ",
            "(not TPD13ED.P3645('w', L768)) then begin")));
    }

    #[test]
    fn byte_table_adjust_spells_adjust() {
        let unit = &plan().sources["TPD17C6.PAS"];
        assert!(unit.contains("    G37AD[L1 + 1000] := 0;\n"));
        assert!(unit.contains("    G37AD[L1 + 1000] := 1;\n"));
        assert_eq!(unit.matches(concat!("    if (G37AD[L770 + 1000] <> 0) and ",
            "(not TPD13ED.P3645('w', L768)) then begin\n")).count(), 3);
        assert!(unit.contains("  if (G46D0[L513].F0006 = A1) and (G37AD[L513 + 1000] <> 0) then begin\n"));
        assert!(host().contains(concat!("  if (G46D0[L1546].F0006 = A3) and ",
            "(G37AD[L1546 + 1000] <> 0) and (TPD13ED.P3645('s', L1536)) then begin\n")));
    }

    #[test]
    fn fit_string_writeln() {
        let unit = &plan().sources["TPD17C6.PAS"];
        assert!(unit.contains("  L1638: string[90];"));
        assert!(unit.contains("TPD0D57.P1F34(G457B[L514 - 200], 8, 2, L1638);"));
        assert!(unit.contains("    WriteLn(L1638);"));
    }

    #[test]
    fn word_copy_frame_spells_copy() {
        let main = main_source();
        assert_eq!(main.matches(concat!("  L258 := G02FA;\n  L260 := G02FC;\n",
            "  L262 := G02FE;\n  L264 := G0300;\n")).count(), 2);
        assert!(main.contains(concat!("    G02FA := L2828;\n    G02FC := L2830;\n",
            "    G02FE := L2832;\n    G0300 := L2834;\n")));
        let unit = &plan().sources["TPD17C6.PAS"];
        assert!(unit.contains("  for Integer(L514) := L516 to L518 do begin\n"));
        assert!(!unit.contains("L1640: Word;"));
        assert_eq!(unit.matches("      G587C := L514;\n").count(), 2);
        assert!(unit.contains("  goto L290B;\n"));
    }

    #[test]
    fn low_constants_live_with_the_room_variables() {
        // TPD0D57 declares every variable used beside the tables.
        let bundle = plan();
        assert!(!bundle.sources.contains_key("TPDLOW.PAS"));
        assert!(!bundle.sources.values().any(|source| source.contains("TPDLOW")));
        let (interface, _) = host().split_once("\nimplementation\n").unwrap();
        for line in [
            "uses Dos, Crt;\nconst\n  K0002: array[1..23] of string[1] = ('a', 'b', ",
            "\n  K0030: array[1..23] of string[1] = ('a', 'b', ",
            "\n  K005E: array[1..5] of string[2] = ('dd', 'd', '', 'u', 'uu');\n",
            "\n  K006E: array[0..25] of Byte = (1, 2, ",
        ] {
            assert!(interface.contains(line), "{line}");
        }
        assert!(main_source().contains("  G02E2 := K0002[G02FA];"));
        assert!(main_source().contains("  G02F2 := K005E[G0300];"));
    }

    #[test]
    fn main_strtable_append_chain() {
        let main = main_source();
        assert!(main.contains("  Str(Integer(G3F82[L80]), L10);"));
        assert!(main.contains(concat!("  L60 := K0002[L76] + ",
            "K0030[L78] + L10 + K005E[L82] + ';';")));
        assert!(host().contains("G3F82: array[0..700] of Word;"));
    }

    #[test]
    fn main_prefix07_streq_demotes_via_kview() {
        let main = main_source();
        assert!(main.contains("procedure TPD_CODE_PREFIX_07(A0: string; A1: string;"));
        // The stores go through var parameters.
        assert!(main.contains("    if A0 = K0002[L769] then A3 := L769;"));
        assert!(main.contains("    if A1 = K0002[L769] then A4 := L769;"));
        assert!(!main.contains("G0000"));
    }

    #[test]
    fn unit_0d57_varvar_streq_claims_operand() {
        assert!(host().contains("G2F3A: string;"));
        assert_eq!(host().matches("  until G2E3A = G2F3A;").count(), 2);
        assert_eq!(host().matches("call TPDR1BAE + 0B5Bh").count(), 0);
    }

    #[test]
    fn unit_0d57_callres_streq_threads_result() {
        assert_eq!(host().matches("if (L92 = ';') and (L84 = P6912(A2)) then begin").count(), 2);
        assert_eq!(host().matches("call TPDR1BAE + 0B5Bh").count(), 0);
    }

    #[test]
    fn unit_0d57_charelem_streq_threads_char() {
        assert!(host().contains("if A1[L516] = A0 then begin"));
        assert!(host().contains("for L516 := 1 to Length(A1) do begin"));
        assert_eq!(host().matches("call TPDR1BAE + 0B5Bh").count(), 0);
    }

    #[test]
    fn unit_0d57_p22fd_streq_demotes_via_param_goto() {
        for line in ["  if G3048[L782]^.F0000 = A2 then goto L2393;",
            "  if A0 <> 1 then goto L261D;", "  if A0 <> 2 then goto L2B7E;",
            "  if A0 <> 3 then goto L2D22;", "  if A0 <> 4 then goto L2F86;"] {
            assert!(host().contains(line), "{line}");
        }
        assert_eq!(host().matches("call TPDR1BAE + 0B5Bh").count(), 0);
    }

    #[test]
    fn main_framepair_streq_converts_loop() {
        let main = main_source();
        for line in ["  L146: string[71];", "  TPD0D57.P47F5(True, G01B0 + 'zarcie', L146);",
            "  until L74 = L146;"] {
            assert!(main.contains(line), "{line}");
        }
        assert_eq!(main.matches("call TPDR1BAE + 0B5Bh").count(), 0);
    }

    #[test]
    fn file_call_rows() {
        for line in [
            "  Assign(G2D3A, L512);", "  Assign(L256, L272);", "  Rewrite(L256);",
            "  Close(L256);", "  Assign(L1942, 'book.dat');", "  Reset(L1942);",
            "  Assign(G2D3A, 'book.dat');",
        ] {
            assert!(main_source().contains(line), "{line}");
        }
        for line in ["  Assign(L768, A1);", "  Assign(G2D3A, A2);", "  Reset(G2D3A);", "  Close(G2D3A);"] {
            assert!(host().contains(line), "{line}");
        }
    }

    #[test]
    fn ptr_table_copy_source_rows() {
        assert!(host().contains("  L832 := Copy(G3048[L782]^.F0009, L774, 1);"));
    }

    #[test]
    fn frame_array_read_rows() {
        let main = main_source();
        for line in ["  ReadLn(L1942, L65E[L2]);", "  L65E: array[1..14] of string[80];",
            "  L692: array[1..4] of string[8];"] {
            assert!(main.contains(line), "{line}");
        }
        assert!(!main.contains("lea di, [bp - 796h]"));
    }

    #[test]
    fn frame_array_elements_as_call_args() {
        let main = main_source();
        assert!(main.contains("ArrL1636: array[1..5] of Byte absolute L1636;"));
        assert!(main.contains("ArrL1636[L2] := Ord(TPD_CODE_PREFIX_03(L65E[L2]));"));
        let dispatch = main.split_once("\n  case L65E[L2][1] of\n").unwrap().1
            .split_once("\n  end;").unwrap().0;
        assert!(dispatch.starts_with("    '~': TPD_CODE_PREFIX_02(L65E[L2]);\n"));
        assert!(dispatch.ends_with("\n  else TPD0D57.P65FA(L65E[L2]);"));
        assert!(!main.contains("bp + di - 665h"));
    }

    #[test]
    fn chunk_funcall_shapes() {
        use super::layout_evidence::{HELPERS, MAIN};
        use tpdecomp_rs::{exe, s1a, s6::disassemble_rs};

        let helper = disassemble_rs(
            b"\xb8\x02\x00\x50\x9a\xa7\x66\x57\x0d\x05\x10\x00\xa3\x88\x58",
            0, &Default::default(),
        );
        assert!(s1a::random_call(&helper, 0, &HELPERS).is_some());
        let shape = disassemble_rs(
            b"\xb8\x64\x00\x50\x9a\xa7\x66\x57\x0d\x31\xd2\x8b\xc8\x8b\xda\xa1\xa8\x58\x8b\x16\xaa\x58\x2b\xc1\x1b\xd3\xa3\xa8\x58\x89\x16\xaa\x58",
            0, &Default::default(),
        );
        assert!(matches!(s1a::long_sub_call_assign(&shape, 0, &HELPERS),
            Some((0x58a8, "imm", 100, s1a::RandomCallee::Far(0x0d57, 0x66a7), 33))));
        assert!(s1a::long_sub_call_assign(&shape, 2, &HELPERS).is_none());
        let (start, end) = exe::procedure_spans(&MAIN.pre_entry, 0x10000).into_iter()
            .find(|&(start, _)| start == 0x30e2).unwrap();
        let code = disassemble_rs(&MAIN.pre_entry[start as usize..end as usize], start, &MAIN.pre_entry_relocs);
        let at = code.iter().position(|insn| insn.addr == 0x3181).unwrap();
        assert_eq!(s1a::long_sub_call_assign(&code, at as i64, &HELPERS).unwrap().0, 0x58a8);
        let main = main_source();
        for line in ["G5888 := TPD0D57.P66A7(2) + 16;", "G1048 := TPD0D57.P66A7(100);",
            "G0302 := TPD0D57.P66A7(2);", "G0C12 := TPD0D57.P66A7(35) + 70;",
            "G58A8 := G58A8 - P66A7(100);",
            concat!("L1568 := Trunc(G46D0[G58CA[L1566].F0000].F0002 / 2.0) + ",
                "TPD0D57.P66A7(Trunc(G46D0[G58CA[L1566].F0000].F0002 / 2.0));")] {
            assert!(main.contains(line), "{line}");
        }
        assert!(main.contains("if TPD13ED.P3645('p', L1838) then L1552 := TPD0D57.P66A7(10) + 12;"));
        assert!(main.contains("A0 := G589E + TPD0D57.P66A7(G589E);"));
        assert_eq!(main.lines().filter(|line| line.contains("P66A7(") && line.contains(":=")).count(), 22);
    }

    #[test]
    fn folded_record_table_declares_one_based_array() {
        let user = &plan().sources["TPD13ED.PAS"];
        assert!(Regex::new(r"G31EA: array\[1\.\.\d+\] of T31EA").unwrap().is_match(host()));
        assert!(!Regex::new(r"G31EA\[[^\]]* - 1\]").unwrap().is_match(user));
        assert!(user.contains("G31EA[1].F0000 :="));
    }

    #[test]
    fn main_threaded_copy_chain() {
        let main = main_source();
        let dispatch = main.split_once("\n  case L65E[L2][1] of\n").unwrap().1
            .split_once("\n  end;").unwrap().0;
        let caret = dispatch.split_once("\n    '^': begin\n").unwrap().1
            .split_once("\n    end;").unwrap().0;
        assert!(caret.lines().any(|line| line == "      if L692[L3][1] = L1684[1] then G1270[L1].F0000 := Concat(G1270[L1].F0000, Copy(L692[L3], 3, Length(L692[L3])));"));
        assert!(dispatch.lines().any(|line| line == "    '+': G1270[L1].F0000 := Concat(G1270[L1].F0000, Copy(L65E[L2], 2, Length(L65E[L2])));"));
    }

    #[test]
    fn main_farray_tail_copy_chain() {
        assert!(main_source().contains("  L692[L4] := Copy(L332, 1, L3 - 1);"));
        assert!(!main_source().contains("lea di, [bp - 898h]"));
    }

    #[test]
    fn frame_array_copy_source_renders_element() {
        assert!(main_source().contains("  L332 := L65E[L2];"));
        assert!(!main_source().contains("lea di, [bp - 14Ch]"));
    }

    #[test]
    fn stride104_record_declares_and_converts() {
        for line in ["  T16E2 = record\n    F0000: string[100];\n",
            "  G16E2: array[1..30] of T16E2; { ds:16E2h }",
            "  L548 := G16E2[L262].F0000;", "  L1042 := G16E2[L1578].F0000;"] {
            assert!(host().contains(line), "{line}");
        }
    }

    #[test]
    fn word_const_frame_spells_const() {
        assert!(main_source().contains("  L292 := 200;\n  goto L0FA3;\n"));
    }

    #[test]
    fn ifield_zero_store_spells_zero() {
        let main = main_source();
        assert!(main.contains(concat!("    G58CA[L1567].F0002 := 0;\n", "    G58CA[L1566].F0000 := 0;\n",
            "    G58CA[L1567].F0000 := 0;\n", "    G58CA[L1566].F0002 := 0;\n")));
        assert_eq!(main.matches("G58CA[L1566].F0000 := 0;").count(), 5);
        assert_eq!(main.matches("G58CA[L1566].F0002 := 0;").count(), 4);
        let unit = &plan().sources["TPD17C6.PAS"];
        for line in ["  G46D0[L257 + 200].F0002 := 0;\n", "  G46D0[L257 + 200].F0000 := 0;\n",
            "    G46D0[L1].F0004 := 0;\n", "  G58CA[L1].F0002 := 0;\n"] {
            assert!(unit.contains(line), "{line}");
        }
    }

    #[test]
    fn ifield_word_stores() {
        let unit = &plan().sources["TPD17C6.PAS"];
        for line in [
            "G46D0[L1].F0002 := 2;",
            "G46D0[L1].F0000 := 40;",
            "G46D0[L257 + 200].F0002 := L1540;",
            "G46D0[L257 + 200].F0000 := 20 * L1540;",
        ] {
            assert!(unit.contains(line), "{line}");
        }
    }

    #[test]
    fn ifield_word_read_spells_read() {
        assert!(main_source().contains("  L1554 := G46D0[A0].F0002;\n"));
        assert!(main_source().contains("  L1564 := G46D0[A0].F0000;\n"));
    }

    #[test]
    fn ifield_byte_field_spells_byte() {
        let unit = &plan().sources["TPD13ED.PAS"];
        for line in ["    if G31EA[L259].F0001 > 100 then begin\n",
            "    if (G31EA[L259].F0001 < 100) and (L261 = 1) then begin\n",
            "    if G31EA[L516].F0001 >= 75 then goto L33F0;\n",
            "    G31EA[L257].F0001 := 1;\n", "    G31EA[L1].F0021 := 0;\n"] {
            assert!(unit.contains(line), "{line}");
        }
    }

    #[test]
    fn unit_13ed_readln_tablecell_byte() {
        let user = &plan().sources["TPD13ED.PAS"];
        assert!(user.contains("ReadLn(L514, G31EA[L257].F0001);"));
        assert_eq!(user.matches("call TPDR1BAE + 0990h").count(), 0);
    }

    #[test]
    fn unit_13ed_indexed_file_io_demotes_via_overlay() {
        let user = &plan().sources["TPD13ED.PAS"];
        assert!(host().contains("G31EA: array[1..39] of T31EA; { ds:31EAh }"));
        assert!(host().contains("G3732: array[0..60] of Integer absolute F3732;"));
        assert!(user.contains("      WriteLn(L514, G3732[L257]);"));
        assert!(user.contains("      ReadLn(L514, G3732[L257]);"));
        for helper in ["09EC", "0840", "0800", "0990", "04F4"] {
            assert_eq!(user.matches(&format!("call TPDR1BAE + {helper}h")).count(), 0, "{helper}");
        }
    }

    #[test]
    fn nested_length_loops_share_the_declared_frame() {
        let body = host().split("procedure P22FD(").last().unwrap().split("procedure P3234(").next().unwrap();
        assert!(body.contains("for L774 := 1 to Length(G15DA) do"));
        assert!(body.contains("for L772 := 1 to Length(G14DA) do"));
        assert!(!body.contains("L2394:") && !body.contains("L2396:"));
    }

    #[test]
    fn word_table_shapes_convert() {
        let unit = &plan().sources["TPD13ED.PAS"];
        for line in ["G3732[L257] := 0;", "G3732[L1538] := L1540;", "L4 := G3732[L2];",
            "G3732[L2] := G3732[L2] - A0;", "G3732[L2] := 0;", "if G3732[L2] = 0 then Continue;"] {
            assert_eq!(unit.matches(line).count(), 1, "{line}");
        }
        assert_eq!(main_source().matches("G3F82[L2] := L2;").count(), 1);
    }

    #[test]
    fn byte_table_shapes_convert() {
        let unit = &plan().sources["TPD13ED.PAS"];
        for line in ["G37AD[L1538] := 1;", "G37AD[L1544] := 0;", "G37AD[L1538] := 0;",
            "if (L768[1] <> '-') and (A0) and (G37AD[L1538] = 0) then begin", "if G37AD[L1544] <> 0 then begin",
            "if (not A0) and (G37AD[L1538] <> 0) then begin",
            "if (G3732[L2] < 0) and (G37AD[L2] <> 0) then begin",
            "if G37AD[L1] = 0 then goto L3A08;", "  L3A08:\n  if L1 <> 60 then goto L391B;"] {
            assert_eq!(unit.matches(line).count(), 1, "{line}");
        }
        assert!(!unit.contains("cmp byte ptr [di + 37ADh], 0"));
        // The fill reaches 3F7Dh, four bytes before G3F82.
        assert_eq!(main_source().matches("for G01AE := 1 to 2000 do G37AD[G01AE] := 0;").count(), 1);
        assert_eq!(host().matches("G37AD: array[0..2000] of Byte absolute F37AD;").count(), 1);
        assert!(host().contains(concat!(
            "  F37AD: ShortInt; { unreferenced gap at ds:37ADh }\n",
            "  B37AE: ShortInt; { ds:37AEh }")));
        assert!(host().contains(concat!(
            "  F3BC6: array[0..955] of Byte; { unreferenced gap at ds:3BC6h }\n",
            "  G3F82: array[0..700] of Word; { ds:3F82h }")));
        assert_eq!(host().matches("B37AE: ShortInt;").count(), 1);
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
        let flags = s5::LayoutFlags { conservative_bytes: false, scalar_bytes: true, scalar_run_max: 32, runtime_evidence: false };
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
    fn standard_pair_ownership_model() {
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
        let flags = s5::LayoutFlags { conservative_bytes: false, scalar_bytes: true, scalar_run_max: 32, runtime_evidence: false };
        let model = plan_bundle_variables(&image, &main, data, &units,
            &Default::default(), &Default::default(), &Default::default(), &flags,
        ).unwrap().unwrap();
        let foreign = [
            ForeignData { paragraph: system, range: system_data_range(&image, data), demoted: false },
            ForeignData { paragraph: 0x1b44, range: None, demoted: true },
        ];
        // The bundle exposes rendered source, but not its internal ownership
        // set. Pin the native ownership result separately from the source gate.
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
        let flags = s5::LayoutFlags { conservative_bytes: false, scalar_bytes: true, scalar_run_max: 32, runtime_evidence: false };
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
        let files = reconstruct_exe_bundle_without_ledger(
            include_bytes!("../corpus/OTCHLAN.CRACKED.EXE"), Path::new("OTCHLAN.CRACKED.EXE"), root,
            system_symbols_at(root).as_ref(),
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
        let flags = s5::LayoutFlags { conservative_bytes: false, scalar_bytes: true, scalar_run_max: 32, runtime_evidence: false };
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
        let dispatch = main.split_once("\n    case A0[6] of\n").unwrap().1
            .split_once("\n    end;").unwrap().0;
        assert!(dispatch.lines().any(|line| line == "      '{': TPD0D57.P4E87(Copy(L282, 1, 4), Copy(L282, 5, 9));"));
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
        assert!(host.contains(concat!(
            "  G031A: Integer; { ds:031Ah }\n",
            "  F031C: ShortInt; { unreferenced gap at ds:031Ch }\n",
            "  F031D: ShortInt; { unreferenced gap at ds:031Dh }\n",
            "  F031E: array[0..39] of Byte; { unreferenced gap at ds:031Eh }\n",
            "  G0346: array[1..20] of T0346; { ds:0346h }\n",
            "  B0C06: ShortInt; { ds:0C06h }")));
        assert_eq!(host.matches("G031D: array[0..40] of Byte absolute F031D;").count(), 1);
        let main = main_source();
        assert_eq!(main.matches("for B00DA := 1 to 40 do G031D[B00DA] := 1;").count(), 1);
        assert_eq!(main.matches("G031D[L4] := 0;").count(), 1);
        assert_eq!(main.matches("G031D[L4] := 1;").count(), 1);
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
        assert!(main.contains(concat!("if (G1262 <= 1080) or (G1262 >= 3600) or ",
            "(G0216 = 'kopalnia.are') or (G0216 = 'podzamk.are') ",
            "or (G0216 = 'podzskul.are') then\n  begin")));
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
        assert!(main.contains(concat!("    for L2824 := 1 to 20 do begin\n",
            "      if (G0346[L2824].F0000 = '') or ",
            "(G0346[L2824].F0000 = L2900) then begin")));
        assert!(!main.contains("cmp word ptr [bp - 0B08h], 14h"));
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
fn raw_string_wrapper_retains_both_main_arguments() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_tpdecomp"))
        .args(["corpus/OTCHLAN.EXE", "--only-main", "-v"])
        .env("TPDECOMP_MAIN_PROCS_AS_UNITS", "0").output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let source = String::from_utf8_lossy(&output.stdout);
    assert!(source.contains("procedure TPD_CODE_PREFIX_26(const A0: string);"));
    // Both CC52h and CF8Ch target the entry at A803h.
    assert_eq!(source.matches("TPD_CODE_PREFIX_26(G027C);").count(), 2);
}

#[test]
fn selected_bundle_chunk_procedures_fit_metric_otchlan() {
    let bundle = source_plan();
    let parameter = if std::env::var_os("TPDECOMP_MAIN_PROCS_AS_UNITS").as_deref() == Some(std::ffi::OsStr::new("0")) {
        "const A0"
    } else {
        "A0"
    };
    assert!(bundle.sources["OTCHLAN.PAS"].contains(&format!("procedure TPD_CODE_PREFIX_00({parameter}: string);")));
    let costs = &bundle.main_group_metrics;
    for cost in costs.pre_entry.iter().chain(&costs.body) {
        assert!(*cost < 32700.0, "{cost}");
    }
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
    let (public, private) = host.split_once("\nimplementation\n").unwrap();
    assert!(!public.contains("System.RandSeed"));
    assert!(private.contains("  G00C4: array[0..1] of Integer absolute System.RandSeed;"));
    assert!(!host.contains("  G00C4: Integer;"));
    assert!(!public.contains("  F00C8:"));
    assert!(host.contains("  B00D8: Byte; { ds:00D8h }"));
    if std::env::var_os("TPDECOMP_PER_OWNER_LINK").as_deref() == Some("1".as_ref()) {
        assert!(source_plan().sources["TPD13ED.PAS"].contains("  F58EE: array[0..19] of Byte;"));
    }
}

#[test]
fn voted_guest_byte_uses_the_final_declared_kind() {
    let files = &source_plan().sources;
    let guest = &files["TPD0CFB.PAS"];
    assert!(files["TPD0D57.PAS"].contains("B14D4: Byte;"));
    assert!(guest.contains("A2: LongInt; A3: Integer;"));
    assert!(guest.contains("A11: string; A12: Pointer;"));
    assert!(guest.contains("TPD13ED.P3466(A11, TPD0D57.B14D4, TPD0D57.B14D5);"));
    assert!(guest.contains("if TPD0D57.B14D4 <> 0 then begin"));
}

#[test]
fn main_loop_entries_use_byte_counters() {
    let main = &source_plan().sources["OTCHLAN.PAS"];
    assert!(!main.contains("jmp 0xc972"));
    for body in [
        "5 do G1270[B00DA].F0000 := '****';",
        "40 do G031D[B00DA] := 1;",
        "40 do G37AD[B00DA] := 0;",
        "8 do G58CA[B00DA].F0000 := 0;",
        "8 do G58CA[B00DA].F0002 := 0;",
        "16 do G031D[B00DA] := 0;",
        "16 do G031D[B00DA] := 1;",
    ] {
        assert!(main.contains(&format!("for B00DA := 1 to {body}")), "{body}");
    }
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
    let procedure = text.rsplit_once("procedure P16CF(").unwrap().1;
    let (header, body) = procedure.split_once(");").unwrap();
    assert!(header.contains("A3: LongInt; A4: Integer; A5: Word;"));
    assert!(header.contains("var A17: Word;"));
    let body = body.split_once("\nend;").unwrap().0;
    for needle in [
        "  A17 := Integer(A5) - (Random(20) + 20);",
        "  A17 := Integer(A5) - (Random(10) + 10);",
        "  A17 := Integer(A5 - 40) - Random(10);",
        "  A17 := Integer(A5) - (Random(10) + 15);",
    ] {
        assert!(body.contains(needle), "{needle}");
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

mod local_byte_bounds {
    #[test]
    fn saved_bound_is_compiler_owned() {
        let text = &super::source_plan().sources["TPD17C6.PAS"];
        let body = text.rsplit_once("procedure P1AD0(").unwrap().1
            .split_once("procedure P273F(").unwrap().0;
        assert!(body.contains("for L1281 := L1282 to L1283 do begin"));
        assert!(!body.contains("L2853: Byte;"));
        assert!(!body.contains("Inc(L1281);"));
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

#[test]
fn far_names_name_system_calls() {
    use std::path::Path;
    use tpdecomp_rs::main_text::{reconstruct_main_70, reconstruct_main_70_with_symbols};
    use tpdecomp_rs::toolchain::SystemSymbols;

    let input = include_bytes!("../corpus/OTCHLAN.EXE");
    let path = Path::new("OTCHLAN.EXE");
    let plain = reconstruct_main_70(input, path, true).unwrap();
    assert!(!plain.contains("-- far transfer to System."));

    let symbols = SystemSymbols {
        offsets: [(0xa84, "SomeHelper".into())].into(),
        filename: String::new(),
        sha256: String::new(),
    };
    let named = reconstruct_main_70_with_symbols(input, path, true, Some(&symbols)).unwrap();
    assert!(named.contains("{ lcall 0x1bae, 0xa84 -- far transfer to System.SomeHelper"));
    assert!(!named.contains("sha256"));

    let proven = SystemSymbols {
        filename: "/x/TURBO.TPL".into(),
        sha256: "ab".repeat(32),
        ..symbols
    };
    let proven = reconstruct_main_70_with_symbols(input, path, true, Some(&proven)).unwrap();
    assert!(proven.contains("{ System routine names from TURBO.TPL sha256:"));

    let strip = |text: &str| text.lines().map(|line| line.split('{').next().unwrap())
        .collect::<Vec<_>>().join("\n");
    assert_eq!(strip(&named), strip(&plain));
}
