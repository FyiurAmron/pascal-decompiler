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
            helpers, record_text: record_text.into(), run_order, run_ranges: ranges,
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
        engine.entries_hm = names.clone().into();
        engine.sigs_hm = sigs.clone().into();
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

    use regex::Regex;
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_without_ledger;
    use tpdecomp_rs::toolchain::system_symbols_at;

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
            variables: symbols.names.into(),
            arrays: symbols.arrays.into(),
            system_seg: Some(system),
            entries,
            code_units: code_units.into(),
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
    fn unit_55ca_pointer_table_and_far_params() {
        use super::layout_evidence::{HELPERS, IMAGE};
        use tpdecomp_rs::{bundle_layout_evidence::LayoutEvidence, exe::MainCode};

        let empty = MainCode {
            instructions: vec![], pre_entry: vec![], pre_entry_relocs: Default::default(),
            system_segment: Some(0x1bae),
        };
        let tables = LayoutEvidence::new(&IMAGE, &empty, &[0xd57], false).data_tables(&HELPERS);
        assert_eq!(tables[&0x3048], (101, 4, "pointer".into(), None));
    }

    #[test]
    fn upcase_helper_and_sites() {
        let body = b"\x8b\xdc\x36\x8a\x47\x04\x3c\x61\x72\x06\x3c\x7a\x77\x02\x2c\x20";
        assert_eq!(tpdecomp_rs::helpers::helper_shape(body, 0).unwrap().name, "upcase");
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
                paragraph: None, data_symbols: &Default::default(), data_names: &Default::default(), comments: true, assembler: true,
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
    let costs = &bundle.main_group_metrics;
    for cost in costs.pre_entry.iter().chain(&costs.body) {
        assert!(*cost < 32700.0, "{cost}");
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
