#![cfg(not(feature = "python"))]

#[test]
fn reads_exe_and_map_without_python() {
    use tpdecomp_rs::{exe, mapfile, mz, s6};

    let data = include_bytes!("../corpus/DIGIWARR.EXE");
    let exe = mz::parse_mz_bytes(data).unwrap();
    let (start, end) = mz::main_segment(&exe);
    assert!(0 <= start && start < end && end <= exe.image.len() as i64 + 15);
    let main = exe::decode_main(&exe);
    let split = exe::split_main(&main.instructions, true).unwrap();
    assert_eq!(split.body, 9..52);
    assert_eq!(main.instructions.len(), 55);
    assert_eq!(main.pre_entry.len(), 5791);
    assert_eq!(main.pre_entry_relocs.len(), 214);
    assert_eq!(main.system_segment, Some(6708));
    assert_eq!(
        tpdecomp_rs::bundle_plan::startup_init_order(&main.instructions[..split.body.start], 6708),
        Some(vec![6698, 6655, 5964, 3179, 2992, 374]),
    );
    assert!(split.g_plus);
    assert!(!split.stack_check);
    let segments = exe::qualify_segments(&exe, main.system_segment, &Default::default());
    assert_eq!(segments.len(), 10);
    assert_eq!(segments[0].kind, exe::SegmentKind::Main);
    let system = segments.iter().find(|s| s.kind == exe::SegmentKind::System).unwrap();
    assert_eq!(system.paragraph, 6708);
    let layout = exe::bundle_layout(&exe, |paragraph| {
        segments.iter().find(|s| s.paragraph == paragraph).map(|s| s.kind)
    });
    assert_eq!(layout.units[&system.paragraph].0, "TPD1A34");
    assert!(!layout.units.contains_key(&segments.last().unwrap().paragraph));
    assert_eq!(Some(layout.data_paragraph), exe.reloc_targets().into_iter().max());
    let code = s6::disassemble_rs(&[0xe8, 0x01, 0x00, 0x90, 0xc3], 0, &Default::default());
    assert_eq!(code[0].branch_target, Some(4));
    assert_eq!(code[2].text(), "ret");
    assert!(matches!(
        mz::parse_mz_bytes(b"MZ"),
        Err(mz::MzError::Truncated { .. })
    ));

    let map = mapfile::parse_map_text(
        "00000H 0000FH 00010H Main CODE\r\nPublics by Value\r\n0000:0003 Entry\r\n",
    )
    .unwrap();
    assert_eq!(map.resolve(0, 3), Some(("Main".into(), "Entry".into())));
}

#[test]
fn finds_main_uses_order_from_native_startup_calls() {
    use tpdecomp_rs::bundle_plan::{entry_renames, startup_uses_order};

    let units = [(1, ("First".into(), "FirstEntry".into())),
        (2, ("Second".into(), "SecondEntry".into()))].into_iter().collect();
    let dependencies = [(1, [2].into())].into_iter().collect();
    assert_eq!(startup_uses_order(&[2, 1], &units, &Default::default(), &dependencies,
        &Default::default()), Some(vec![2, 1]));
    assert_eq!(startup_uses_order(&[1, 2], &units, &Default::default(), &dependencies,
        &Default::default()), None);
    let entries = [(1, [(0, "P0000".into())].into_iter().collect()),
        (2, [(0, "P0000".into())].into_iter().collect())].into_iter().collect();
    let renames = entry_renames(&[2, 1], &entries, &Default::default());
    assert_eq!(renames.len(), 1);
    assert_eq!(renames[&(2, "P0000".into())], "P0000_U0002");
}

#[test]
fn partitions_bundle_data_from_native_unit_references() {
    use sha2::{Digest, Sha256};
    use tpdecomp_rs::bundle_data::{classify_data_ownership, data_references, partition_variables,
        plan_bundle_variables, system_data_range, variable_evidence, variable_symbols, ForeignData};
    use tpdecomp_rs::data_layout::GlobalLayouts;
    use tpdecomp_rs::exe::decode_main;
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::s5::LayoutFlags;

    let image = parse_mz_bytes(include_bytes!("../corpus/BOMBKI/BOMBKI.EXE")).unwrap();
    for (unit, count) in [(0x1BC4, 2), (0x129D, 149), (0x0F5D, 30)] {
        let instructions = variable_evidence(&image, unit).unwrap();
        assert_eq!(data_references(&instructions).len(), count);
    }
    let main = decode_main(&image);
    let data = image.reloc_targets().into_iter().max().unwrap();
    let plan = plan_bundle_variables(&image, &main, data, &[0x0F5D, 0x129D, 0x1BC4],
        &Default::default(), &Default::default(),
        &LayoutFlags { conservative_bytes: false, scalar_bytes: true, scalar_run_max: 32 },
    ).unwrap().unwrap();
    let text: String = plan.items.iter().map(|(kind, offset, size)| format!("{kind}:{offset}:{size}\n")).collect();
    assert_eq!(format!("{:x}", Sha256::digest(text)),
        "bbded2aeef3142b3b61dcf2d7dd03cee799308a272deebe80128e10d6ccb6279");
    assert_eq!(plan.partition.as_ref().unwrap().segments, [(382, 1636, 0x129D), (1636, 2210, 0x1BC4)]);
    let system = main.system_segment.unwrap();
    let end = image.relocation_segment_ranges().into_iter().find_map(|(start, end)| (start == system).then_some(end)).unwrap();
    let helpers = tpdecomp_rs::helpers::shape_offsets(&image.image[system as usize * 16..end as usize * 16])
        .into_iter().map(|(offset, shape)| (offset, shape.name)).collect();
    let range = system_data_range(&image, data);
    assert_eq!(range, Some(2..80));
    let ownership = classify_data_ownership(&image, &main, &plan.items, &[0x0F5D, 0x129D, 0x1BC4], &[
        ForeignData { paragraph: 7183, range: None, demoted: true },
        ForeignData { paragraph: system, range, demoted: false },
    ], &helpers);
    assert_eq!(ownership.standard_files, [1698, 1954].into());
    assert!(ownership.unblocked.is_empty());
    let mut skip: Vec<_> = ownership.skip.iter().copied().collect();
    skip.sort_unstable();
    let text = skip.into_iter().map(|offset| offset.to_string()).collect::<Vec<_>>().join(",");
    assert_eq!(format!("{:x}", Sha256::digest(text)),
        "a28204231b57a803febbd340bcf4bdfee1981ae921e0755c7bb28a8e14bd42d1");
    let declarations = plan.declarations(&ownership.skip, GlobalLayouts {
        pointers: &Default::default(), tables: &Default::default(), records: &Default::default(),
        record_bases: &Default::default(), overlays: &Default::default(),
    }, false).unwrap();
    assert_eq!(declarations.main.unwrap().size, 382 - 82);
    assert_eq!(declarations.units[&0x129D].size, 1636 - 382);
    assert_eq!(declarations.units[&0x1BC4].size, 2210 - 1636);
    assert!(!declarations.units[&0x1BC4].fields.iter().any(|line| line.contains("Text")));

    let items = [("word".into(), 0x50, 2), ("word".into(), 0x52, 2), ("word".into(), 0x54, 2)];
    let refs = [(1, [0x52, 0x54].into()), (2, [0x54].into())].into_iter().collect();
    let carve = partition_variables(&items, &refs, &[1, 2], &Default::default(), &Default::default())
        .unwrap().unwrap();
    assert!(!carve.legacy);
    assert_eq!(carve.segments, [(0x52, 0x54, 1), (0x54, 0x56, 2)]);
    assert_eq!(carve.edges, [(1, 2)]);
    let units = [(1, ("U1".into(), "P1".into())), (2, ("U2".into(), "P2".into()))]
        .into_iter().collect();
    let visible = ["U2".into()].into();
    let symbols = variable_symbols(&[("bytes".into(), 0x54, 2)], |offset, kind| {
        carve.qualifier(offset, kind, Some(1), &units, &visible)
    });
    assert_eq!(symbols.arrays[&0x54].0, "U2.B0054");
    assert_eq!(symbols.names[&0x55].0, "U2.B0054[1]");
    assert!(carve.qualifier(0x54, "word", Some(1), &units, &visible).is_empty());
}

#[test]
fn reconstructs_hello_exes_without_python() {
    use sha2::{Digest, Sha256};
    use std::path::Path;
    use tpdecomp_rs::bundle_data::{plan_bundle_variables, variable_symbols};
    use tpdecomp_rs::data_layout::GlobalLayouts;
    use tpdecomp_rs::exe::decode_main;
    use tpdecomp_rs::main_text::{reconstruct_main_55, reconstruct_main_70, reconstruct_main_70_with_bundle,
        MainBundleGlobals, MainBundleSymbols};
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::s5::LayoutFlags;

    let name = Path::new("HELLO.EXE");
    let tp55 = reconstruct_main_55(include_bytes!("fixtures/tp55/HELLO.EXE"), name, true).unwrap();
    let raw = include_bytes!("fixtures/tp70/HELLO.EXE");
    let tp70 = reconstruct_main_70(raw, name, true).unwrap();
    assert_eq!(format!("{:x}", Sha256::digest(tp55.as_bytes())),
        "e22ebf9c55826aae866b998eba201b2e8582deebe55d66a796757f2882fc7f9d");
    assert_eq!(format!("{:x}", Sha256::digest(tp70.as_bytes())),
        "3a69b680b912193725a12232e94e0f629d4103292b287887e9ea469c784eaedf");
    let image = parse_mz_bytes(raw).unwrap();
    let main = decode_main(&image);
    let data = image.reloc_targets().into_iter().max().unwrap();
    let plan = plan_bundle_variables(&image, &main, data, &[], &Default::default(),
        &Default::default(), &LayoutFlags { conservative_bytes: false, scalar_bytes: true, scalar_run_max: 32 },
    ).unwrap().unwrap();
    let declarations = plan.declarations(&Default::default(), GlobalLayouts {
        pointers: &Default::default(), tables: &Default::default(), records: &Default::default(),
        record_bases: &Default::default(), overlays: &Default::default(),
    }, true).unwrap();
    let prepared = MainBundleSymbols {
        globals: Some(MainBundleGlobals {
            variables: variable_symbols(&plan.items, |_, _| String::new()),
            types: Vec::new(),
            fields: declarations.main.unwrap().fields,
            standard_files: Default::default(),
        }),
        ..Default::default()
    };
    assert_eq!(reconstruct_main_70_with_bundle(raw, name, true, None, &prepared).unwrap(), tp70);
}

#[test]
fn partitions_native_main_source_at_the_statement_budget() {
    use tpdecomp_rs::s4::{split_main_source, MirrorLine};

    let items = (0..16000).map(|offset| MirrorLine {
        text: "    db 90h".into(),
        nbytes: 1,
        span: Some((offset, offset + 1)),
        ..MirrorLine::default()
    }).collect();
    let groups = split_main_source(items, false).unwrap();
    assert_eq!(groups.len(), 2);
    assert!(groups.iter().all(|group| !group.is_empty()));
    for (offset, line) in groups.iter().flatten().enumerate() {
        assert_eq!(line.span, Some((offset as i64, offset as i64 + 1)));
        assert_eq!(line.text, "    db 90h");
    }
    assert_eq!(groups.iter().map(Vec::len).sum::<usize>(), 16000);
}

#[test]
fn keeps_branch_bytes_when_a_native_asm_label_cannot_be_promoted() {
    use tpdecomp_rs::s4::{split_main_source, MirrorLine};
    use tpdecomp_rs::s6::disassemble_rs;

    let mut instructions = disassemble_rs(&[0x74, 0x02], 0x1C, &Default::default());
    let items = vec![
        MirrorLine {
            text: "    je @L0020".into(), nbytes: 2, refs: vec![0x20],
            insn: instructions.pop(), span: Some((0x1C, 0x1E)),
            ..MirrorLine::default()
        },
        MirrorLine { text: "  G := 1;".into(), stmt: true, ..MirrorLine::default() },
        MirrorLine { text: "    @L0020:".into(), defs: vec![0x20], ..MirrorLine::default() },
    ];
    let groups = split_main_source(items, false).unwrap();
    let branch = &groups[0][0];
    assert_eq!(branch.text, "    db 74h, 02h");
    assert_eq!(branch.span, Some((0x1C, 0x1E)));
    assert!(branch.refs.is_empty());
}

#[test]
fn classifies_bombki_pre_entry_regions_without_python() {
    use tpdecomp_rs::exe::{decode_main, pre_entry_layout, pre_entry_return_width, PreEntryKind};
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::pre_entry_text::pre_entry_asm_items;
    use tpdecomp_rs::span_text::AssemblyContext;

    let raw = include_bytes!("../corpus/BOMBKI/BOMBKI.EXE");
    assert_eq!(tpdecomp_rs::artifact::detect_exe_build(raw), Some("7.01"));
    let exe = parse_mz_bytes(raw).unwrap();
    let main = decode_main(&exe);
    let layout = pre_entry_layout(&main.pre_entry, &main.pre_entry_relocs);
    assert_eq!(layout.spans.len(), 19);
    assert_eq!(layout.regions.iter().filter(|region| matches!(region.kind, PreEntryKind::Literal(_))).count(), 640);
    assert_eq!(layout.verified_instructions().count(), 9402);
    let first_entry = layout.spans[0].0;
    assert!(layout.label_placeable(first_entry));
    let items = pre_entry_asm_items(&main.pre_entry, &layout, &Default::default(), &Default::default(),
        AssemblyContext {
            far_names: None,
            code_units: &Default::default(), entries: &Default::default(),
            system: main.system_segment, labels: &Default::default(),
            procedure_starts: &Default::default(), paragraph: Some(exe.cs),
            data_symbols: &Default::default(), data_names: &Default::default(), comments: true,
        });
    let mut position = 0;
    for line in items.iter().filter(|line| line.nbytes > 0) {
        assert_eq!(line.span, Some((position, position + line.nbytes)));
        position += line.nbytes;
    }
    assert_eq!(position, main.pre_entry.len() as i64);
    assert!(items.iter().any(|line| !line.defs.is_empty()));
    let pieces = layout.piece_bounds(&main.pre_entry, &Default::default(), &Default::default());
    assert_eq!(pieces.first().unwrap().0, 0);
    assert_eq!(pieces.last().unwrap().1, main.pre_entry.len() as i64);
    assert!(pieces.len() > 1);
    for pair in pieces.windows(2) {
        assert_eq!(pair[0].1, pair[1].0);
        assert_eq!(main.pre_entry[pair[0].1 as usize - 1], 0xC3);
    }
    let ret = [0xC2, 4, 0];
    assert_eq!(pre_entry_return_width(&ret, 3, &Default::default(), &[3].into()), 3);
    assert_eq!(pre_entry_return_width(&ret, 3, &[2].into(), &[3].into()), 0);
}

#[test]
fn cuts_native_pre_entry_data_at_regenerated_returns() {
    use tpdecomp_rs::exe::PreEntryLayout;
    use tpdecomp_rs::pre_entry_text::split_pre_entry_pieces;
    use tpdecomp_rs::s4::MirrorLine;

    let data = [b'A', 0xC3, b'\'', 0xC2, 4, 0, 0x90, 0xC3];
    let layout = PreEntryLayout { spans: vec![(0, 2), (2, 6), (6, 8)], regions: Vec::new() };
    let items = vec![MirrorLine {
        text: "    db ...".into(), nbytes: 8, span: Some((0, 8)),
        ..MirrorLine::default()
    }];
    let pieces = split_pre_entry_pieces(&data, &layout, items, &[6].into()).unwrap();
    assert_eq!(pieces.len(), 3);
    let actual: Vec<_> = pieces.iter().flatten().map(|line| (line.text.as_str(), line.span)).collect();
    assert_eq!(actual, [
        ("    db 'A'", Some((0, 1))),
        ("    db ''''", Some((2, 3))),
        ("    db 90h", Some((6, 7))),
    ]);
}

#[test]
fn binds_native_near_calls_to_pre_entry_wrappers() {
    use tpdecomp_rs::pre_entry_text::bind_pre_entry_calls;
    use tpdecomp_rs::s4::MirrorLine;
    use tpdecomp_rs::s6::disassemble_rs;

    let mut pieces = [vec![
        MirrorLine { span: Some((0, 2)), ..MirrorLine::default() },
        MirrorLine { span: Some((2, 3)), ..MirrorLine::default() },
    ]];
    let mut calls = disassemble_rs(&[0xE8, 0xEF, 0xFF], 0x10, &Default::default());
    let mut body = vec![MirrorLine {
        text: "    call near ptr P0002".into(), insn: calls.pop(), nbytes: 3,
        span: Some((0x10, 0x13)), refs: vec![2], ..MirrorLine::default()
    }];
    assert_eq!(bind_pre_entry_calls(&mut pieces, &mut body, false), [0].into());
    assert_eq!(body[0].text, "    call TPD_CODE_PREFIX_00 + 2h");
    assert!(body[0].refs.is_empty());
    assert_eq!(body[0].nbytes, 3);
}

#[test]
fn detects_artifacts_from_the_standalone_cli() {
    use std::path::Path;
    use std::process::Command;

    let input = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus/BOMBKI/SWIAT.TPU");
    let result = Command::new(env!("CARGO_BIN_EXE_tpdecomp"))
        .arg(input)
        .arg("-d")
        .output()
        .unwrap();
    assert!(result.status.success());
    assert_eq!(result.stdout, b"tpu version=7.0 verified=True (magic TPUQ)\n");
    assert!(result.stderr.is_empty());
}

#[test]
fn splits_a_library_without_python() {
    use tpdecomp_rs::tpu_layout::split_library;

    let first = include_bytes!("../corpus/BOMBKI/SWIAT.TPU");
    let second = include_bytes!("../corpus/BOMBKI/PRZEDM.TPU");
    let library = [first.as_slice(), second.as_slice()].concat();
    let units = split_library(&library).unwrap();
    assert_eq!(units.len(), 2);
    assert_eq!((units[0].offset, units[0].bytes), (0, first.as_slice()));
    assert_eq!((units[1].offset, units[1].bytes), (first.len(), second.as_slice()));
    assert!(split_library(b"TPUQ").is_err());
}

#[test]
fn renders_tp55_and_tp70_unit_declarations_without_python() {
    use sha2::{Digest, Sha256};
    use std::path::Path;
    use tpdecomp_rs::tpu_layout::{read_tpu, TpuVersion};
    use tpdecomp_rs::tpu_source::{reconstruct_tpu, tpu_declarations};

    for (data, version, compact, expected, sha) in [
        (include_bytes!("fixtures/tp55/UNIT3.TPU").as_slice(), TpuVersion::Tp55, true,
            vec!["unit UNIT3;", "interface", "var GV: array[0..1] of Byte;", "procedure NOP;",
                 "{ 2 symbol record(s) unrecovered }"],
            "e61558aa0f05afa6f40562e1106f28be301162ed54cee7fd23b6d4b88c031739"),
        (include_bytes!("fixtures/tp70/UNIT3.TPU").as_slice(), TpuVersion::Tp70, false,
            vec!["unit Unit3;", "interface", "var", "  GV: Word;", "procedure Nop;"],
            "6f2bb97e6489d526bcfb24e9478682dedf1fac7366a3cd68384a655f5514b6d9"),
    ] {
        let unit = read_tpu(data, version).unwrap();
        let declarations =
            tpu_declarations(data, &unit, version, &unit.code.name, compact, &Default::default()).unwrap();
        assert_eq!(declarations.interface, expected);
        assert_eq!(declarations.implementation_data,
            ["const", "  TC: array[0..3] of byte = (1,2,3,4);"]);
        let source = reconstruct_tpu(
            Path::new(env!("CARGO_MANIFEST_DIR")), data, Path::new("UNIT3.TPU"),
            &Default::default(), &Default::default(),
        ).unwrap();
        assert_eq!(format!("{:x}", Sha256::digest(source.as_bytes())), sha);
    }
}

#[test]
fn finds_named_tpu_debug_line_records_without_python() {
    use tpdecomp_rs::tpu_layout::{read_tpu, TpuVersion};
    use tpdecomp_rs::tpulines::{decode_tpu_tables, tables_by_name};

    let data = include_bytes!("../corpus/BOMBKI/SWIAT.TPU");
    let unit = read_tpu(data, TpuVersion::Tp70).unwrap();
    let (total, records) = decode_tpu_tables(&unit, data).unwrap();
    assert_eq!(total, 445);
    let tables = tables_by_name(data, records);
    assert_eq!(tables.first().map(|(name, _)| name.as_str()), Some("POKOJ5"));
}

#[test]
fn converts_an_increment_to_pascal_without_python() {
    use tpdecomp_rs::{s1b, s1b_drive, s6};

    let instructions = s6::disassemble_rs(&[0xfe, 0x06, 0x34, 0x12], 0, &Default::default());
    let mut context = s1b::SpanCtx {
        body_end: 4,
        ..Default::default()
    };
    context.variables.insert(0x1234, ("Counter".into(), "byte".into()));
    let mut engine = s1b::Engine::new(instructions, context, false);
    assert!(s1b_drive::shapes(&mut engine, false));
    assert_eq!(engine.found.flats[&0].1, ["  Inc(Counter);"]);
}

#[test]
fn reads_tpu_block_layout_without_python() {
    use tpdecomp_rs::tpu_layout::{
        read_code_symbols, read_data_blocks, read_entries, read_layout, read_relocations,
        read_symbol_tables, read_units, read_variable_record, unit_name, unpack_offset,
        LayoutError, TpuVersion,
    };

    let data = include_bytes!("../corpus/BOMBKI/SWIAT.TPU");
    let version = TpuVersion::from_magic(data).unwrap();
    assert_eq!(version, TpuVersion::Tp70);
    let layout = read_layout(data, version).unwrap();
    assert_eq!(unit_name(data, &layout), "SWIAT");
    assert_eq!(read_units(data, &layout, version).unwrap()[&10], "System");
    assert_eq!(layout.blocks.iter().map(|block| block.size).sum::<i64>(),
               layout.header["code_size"]);
    assert_eq!(layout.code_start % 16, 0);
    assert!(layout.code_start < layout.const_start && layout.const_start <= layout.reloc_start);
    let data_with_vars = include_bytes!("../corpus/BOMBKI/MONSTRA.TPU");
    let variable_layout = read_layout(data_with_vars, version).unwrap();
    let tables = read_data_blocks(data_with_vars, &variable_layout).unwrap();
    assert_eq!(tables.variables.len(), 3);
    assert!(tables.variables.iter().all(|block| block.bytes.is_empty()));
    let data_with_consts = include_bytes!("fixtures/tp70/UNIT3.TPU");
    let constant_layout = read_layout(data_with_consts, version).unwrap();
    let tables = read_data_blocks(data_with_consts, &constant_layout).unwrap();
    assert_eq!(tables.constants.len(), 1);
    let constant = &tables.constants[0];
    let start = constant_layout.const_start as usize;
    assert_eq!(constant.bytes, &data_with_consts[start..start + constant.size as usize]);
    assert!(matches!(read_layout(&data[..5], version), Err(LayoutError::Truncated { offset: 4, .. })));
    assert!(!read_entries(data, &layout, version).unwrap().is_empty());
    let symbols = read_symbol_tables(data, &layout, version, "SWIAT").unwrap();
    assert!(symbols.system_link.is_some());
    let debug = layout.header["line_lengths"] != layout.header["sym_size"];
    let code = read_code_symbols(data, version, debug, "SWIAT", &symbols, &Default::default())
        .unwrap();
    assert!(code.procs.iter().any(|proc| proc.in_interface));
    assert!(code.procs.windows(2).all(|pair| pair[0].entry <= pair[1].entry));
    let symbols = read_symbol_tables(data_with_consts, &constant_layout, version, "Unit3").unwrap();
    assert!(symbols.symbols.iter().any(|(_, kind, _, info)| {
        read_variable_record(data_with_consts, version, *kind, *info)
            .unwrap().is_some_and(|record| record.constant && record.block == 0)
    }));
    assert_eq!(unpack_offset(data.len(), -2, 2).unwrap(), data.len() - 2);
    assert!(matches!(unpack_offset(data.len(), -1, 2), Err(LayoutError::TruncatedFromEnd { .. })));
    let mut start = layout.reloc_start as usize;
    for block in &layout.blocks {
        let size = block.reloc_bytes as usize;
        assert_eq!(read_relocations(data, start, size).unwrap().len(), size / 8);
        start += size;
    }
}

#[test]
fn lays_out_variable_members_without_python() {
    use tpdecomp_rs::tpu_layout::{layout_variables, VariableMember};

    let members = || vec![
        VariableMember {
            offset: 2, name: "Tail".into(), in_interface: false, tag: None, resolved: None,
        },
        VariableMember {
            offset: 0, name: "Head".into(), in_interface: true, tag: None,
            resolved: Some(("Integer".into(), 2)),
        },
    ];
    let vars = layout_variables(1, 5, members()).unwrap();
    assert_eq!((&*vars[0].kind, vars[0].size, vars[1].size), ("Integer", 2, 3));
    assert!(layout_variables(1, 2, members()).is_none());
}

#[test]
fn reads_integer_constants_without_python() {
    use tpdecomp_rs::tpu_layout::read_integer_constant;

    let record = b"\x52\x01\xfc\x00\xfe\xff\xff\xff";
    assert_eq!(read_integer_constant(record, 0, None).unwrap(), Some(-2));
    assert_eq!(read_integer_constant(record, 0, Some(1)).unwrap(), None);
    assert_eq!(read_integer_constant(&record[..7], 0, None).unwrap(), None);
}

#[test]
fn decodes_typed_constants_without_python() {
    use tpdecomp_rs::tpu_layout::{infer_constants, read_declared_constants, retain_tiled_constants};

    let bytes = b"\xff\xff\x01\x00";
    let member = (0, 0, "Limit".into(), true, 7, Some(("Integer".into(), 2)));
    let constants = read_declared_constants(&[bytes], &[member]).unwrap();
    assert_eq!((constants[0].value, constants[0].inferred), (-1, false));

    let relocs = [(1, "ds_const".into(), 0, 2, 0)];
    let blocks = [(b"\0\0".as_slice(), relocs.as_slice())];
    let constants = infer_constants(
        &Default::default(), &[(bytes, 4, false)], &blocks, Some(1),
        |_| Ok::<_, std::convert::Infallible>(false),
    ).unwrap();
    assert_eq!(constants.iter().map(|symbol| symbol.value).collect::<Vec<_>>(), [65535, 1]);
    assert!(constants.iter().all(|symbol| symbol.inferred));
    assert!(retain_tiled_constants(constants.clone(), &[3]).is_empty());
    assert_eq!(retain_tiled_constants(constants.clone(), &[4]), constants);
}

#[test]
fn parses_both_tpu_versions_without_python() {
    use tpdecomp_rs::tpu_layout::{read_tpu, TpuVersion};

    let fixtures = [
        (TpuVersion::Tp55, include_bytes!("fixtures/tp55/UNIT3.TPU").as_slice()),
        (TpuVersion::Tp70, include_bytes!("fixtures/tp70/UNIT3.TPU").as_slice()),
    ];
    for (version, bytes) in fixtures {
        let unit = read_tpu(bytes, version).unwrap();
        assert_eq!(unit.code.name.to_ascii_uppercase(), "UNIT3");
        assert!(!unit.code_symbols.procs.is_empty());
        assert_eq!(unit.data_symbols.var_blocks.len(), 1);
        assert_eq!(unit.data_symbols.const_blocks.len(), 1);
    }
}

#[test]
fn validates_variant_record_layout_without_python() {
    use tpdecomp_rs::tpu_layout::{read_field_record, record_variants, FieldSym};

    let bytes = b"\x51\x01X\x08\x02\x00\x10\x00\x00\x00\xfc\x00\x20\x00";
    let member = read_field_record(bytes, 0, bytes.len() as i64).unwrap().unwrap();
    assert_eq!((member.name.as_str(), member.offset, member.owner), ("X", 2, 0x10));
    assert_eq!((member.next, member.tag, member.scope), (None, 0xFC, 0x20));
    assert!(read_field_record(bytes, 0, 13).unwrap().is_none());
    let field = |name: &str, offset, size| FieldSym {
        name: name.to_owned(), offset, spell: "Byte".to_owned(), size,
    };
    let fields = [field("Tag", 0, 1), field("First", 1, 1), field("Second", 1, 1)];
    let (fixed, arms) = record_variants(&fields, 2).unwrap();
    assert_eq!(fixed, fields[..1]);
    assert_eq!(arms, [vec![fields[1].clone()], vec![fields[2].clone()]]);
    assert!(record_variants(&fields, 1).is_none());
}

#[test]
fn decodes_named_interface_types_without_python() {
    use tpdecomp_rs::tpu_layout::parse_interface_types;

    let mut pointer = [0; 40];
    for (offset, value) in [(0, 0x30u16), (2, 0x20), (4, 0x0D08), (6, 4), (12, 0x2A), (14, 0x10)] {
        pointer[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    let symbols = [(0, 0x50, "PInteger".into(), 0)];
    let (types, names) = parse_interface_types(&pointer, &symbols, Some(0x10), Some(0x20)).unwrap();
    assert_eq!(names[&0x30], "PInteger");
    assert_eq!((types[0].kind.as_str(), types[0].target.as_str(), types[0].size), ("pointer", "Integer", 4));
}

#[test]
fn reads_tpu_signature_without_python() {
    use tpdecomp_rs::tpu_layout::read_proc_signature;

    let mut record = [0; 29];
    record[18..22].copy_from_slice(&[0x72, 1, 0xfc, 0]);
    record[24..29].copy_from_slice(&[0x2a, 1, 0xfc, 0, 2]);
    let signature = read_proc_signature(&record, 0, 1, false, None, None, None)
        .unwrap()
        .unwrap();
    assert_eq!(signature.result_kind, "Boolean");
    assert_eq!(signature.params[0].kind, "Integer");
    assert_eq!(signature.params[0].passing, "value");
}

#[test]
fn reads_tpu_debug_line_table_without_python() {
    use tpdecomp_rs::tpu_layout::{read_file_records, read_header, TpuVersion};
    use tpdecomp_rs::tpulines::decode_section;

    let data = include_bytes!("../corpus/BOMBKI/SWIAT.TPU");
    let header = read_header(data, TpuVersion::Tp70).unwrap();
    let files = &data[header["src_name"] as usize..header["line_count"] as usize];
    let records = read_file_records(files).unwrap();
    assert_eq!(records[0].name, "SWIAT.PAS");
    let stamp = records[0].modified.unwrap();
    assert_eq!((stamp.year, stamp.month, stamp.day), (1999, 6, 12));
    let section = &data[header["line_count"] as usize..header["sym_size"] as usize];
    let (line_count, procedures) = decode_section(section, 12, false).unwrap();
    assert_eq!(line_count, 445);
    assert_eq!(procedures.len(), 12);
}

#[test]
fn writes_forged_tpu_exe_without_python() {
    use tpdecomp_rs::exe::{finish_forged_exe, prepare_forged_image, ForgeAddresses};
    use tpdecomp_rs::mz::parse_mz_bytes;

    let imports = [("z".into(), vec![0xc3]), ("a".into(), Vec::new())].into_iter().collect();
    let layout = prepare_forged_image(false, &[0x90; 17], b"", &imports, 5, b"sig").unwrap();
    assert_eq!((layout.unit_paragraph, layout.system_paragraph, layout.data_paragraph), (2, 4, 7));
    assert_eq!(layout.import_paragraphs.into_iter().collect::<Vec<_>>(),
               [("a".into(), 5), ("z".into(), 6)]);
    assert_eq!(&layout.image[117..122], b"\x07\x00sig");

    let entrypoints = ForgeAddresses {
        unit_paragraph: 2,
        system_paragraph: 3,
        data_paragraph: 4,
        variable_size: 2,
        data_size: 16,
        unit_init: None,
        unit_proc: Some(4),
        system_init: 1,
        system_check: 2,
        system_halt: 3,
    };
    let image = finish_forged_exe(vec![0; 128], vec![(2, 4)], entrypoints).unwrap();
    let head = parse_mz_bytes(&image).unwrap();
    assert_eq!(&image[28..32], &[4, 0, 2, 0]);
    assert_eq!(head.relocs, [(0, 3), (0, 13), (0, 18), (0, 28), (4, 2), (0, 0)]);
    assert_eq!((head.cs, head.ip, head.ss, head.sp), (0, 0, 0x105, 0x4000));
    assert_eq!(&head.image[..5], b"\x9a\x01\x00\x03\x00");
}

#[test]
fn patches_forged_tpu_code_without_python() {
    use tpdecomp_rs::tpu_layout::{Block, Entry, Reloc};
    use tpdecomp_rs::tpu_link::{patch_fixups, CodeTarget, FixupOwner};

    let blocks = [Block {
        index: 0,
        size: 12,
        code: vec![0; 12],
        relocs: vec![
            Reloc { unit_num: 1, rtype: 0x30, rblock: 16, roffset: 1, offset: 0 },
            Reloc { unit_num: 0, rtype: 0x90, rblock: 0, roffset: 2, offset: 4 },
            Reloc { unit_num: 0, rtype: 0, rblock: 8, roffset: 0, offset: 8 },
        ],
        owner: 0,
    }];
    let owner = FixupOwner {
        name: "U",
        paragraph: 2,
        blocks: &blocks,
        entries: &[Entry { index: 1, block: Some(0), offset: 11 }],
        units: &[(0, "U".into()), (1, "System".into())].into_iter().collect(),
        packed: &[(0, 0)].into_iter().collect(),
        var_sizes: &[16],
        var_bases: &[0x10],
    };
    let system = CodeTarget {
        paragraph: 5,
        entries: [(2, 0x1234)].into_iter().collect(),
        direct_offsets: false,
    };
    let mut code = blocks[0].code.clone();
    let result = patch_fixups(owner, &mut code, &[("system".into(), system)].into_iter().collect(), None)
        .unwrap();
    assert_eq!(&code[..10], b"\x35\x12\x05\0\x12\0\0\0\x01\0");
    assert_eq!(result.exe_relocs, [(2, 2)]);
    assert_eq!(result.data_symbols[&4], 0x12);
    assert!(result.declined_calls.is_empty());
}

#[test]
fn models_forged_tpu_variables_without_python() {
    use tpdecomp_rs::tpu_layout::VarSym;
    use tpdecomp_rs::tpu_link::model_variables;

    let variable = VarSym {
        name: "Title".into(), block: 0, offset: 2, size: 12,
        in_interface: false, kind: String::new(), tag: 0,
    };
    let key = ("system".into(), 0);
    let fakes = [(key.clone(), 0xF000)].into_iter().collect();
    let references = [(key, [0, 256].into_iter().collect())].into_iter().collect();
    let model = model_variables(
        &[variable], &[0], &Default::default(), fakes, &references, &Default::default(),
    );
    assert_eq!(model.caps[&2], 11);
    assert_eq!(model.names[&2], "Title");
    assert_eq!(model.names[&0xF000], "Input");
    assert_eq!(model.names[&0xF100], "Output");
    assert_eq!(model.skip, model.standards);
}

#[test]
fn prepares_forge_entry_points_without_python() {
    use tpdecomp_rs::tpu_layout::{read_tpu, TpuVersion};
    use tpdecomp_rs::tpu_link::{prepare_entry_points, ForgeUnit};

    let bytes = include_bytes!("../corpus/BOMBKI/MONSTRA.TPU");
    let unit = read_tpu(bytes, TpuVersion::Tp70).unwrap();
    let packed = prepare_entry_points(&ForgeUnit::from(&unit)).unwrap().unwrap();
    assert_eq!(packed.code.bytes.len(), unit.layout.header["code_size"] as usize);
    assert_eq!(packed.names.len(), unit.code_symbols.procs.len());
    assert_eq!(packed.first, packed.names.keys().min().copied());
}

#[test]
fn forges_a_compiled_unit_without_python() {
    use std::path::Path;
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::tpu_layout::{read_tpu, TpuVersion};
    use tpdecomp_rs::tpu_link::{forge_unit, ForgeUnit};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let bytes = include_bytes!("../corpus/BOMBKI/MONSTRA.TPU");
    let unit = read_tpu(bytes, TpuVersion::Tp70).unwrap();
    let forged = forge_unit(
        root, &ForgeUnit::from(&unit), &Default::default(),
        b"Portions Copyright (c) 1983,92 Borland", 0xF000, &Default::default(),
    ).unwrap().unwrap();
    let exe = parse_mz_bytes(&forged.image).unwrap();
    assert_eq!(forged.segment_names[&forged.unit_paragraph], unit.code.name);
    assert_eq!(forged.segment_names[&forged.system_paragraph], "System");
    assert!(!forged.entries.is_empty());
    assert_eq!(exe.image[0], 0x9A);
}

#[test]
fn renders_monstras_forged_implementation_without_python() {
    use sha2::{Digest, Sha256};
    use std::path::Path;
    use tpdecomp_rs::tpu_layout::{read_tpu, TpuVersion};
    use tpdecomp_rs::tpu_source::{forged_implementation, reconstruct_forged_tpu};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let siblings: indexmap::IndexMap<_, _> = [
        include_bytes!("../corpus/BOMBKI/MONSTRA.TPU").as_slice(),
        include_bytes!("../corpus/BOMBKI/PRZEDM.TPU").as_slice(),
        include_bytes!("../corpus/BOMBKI/SWIAT.TPU").as_slice(),
    ].into_iter().map(|bytes| {
        let unit = read_tpu(bytes, TpuVersion::Tp70).unwrap();
        (unit.code.name.clone(), unit)
    }).collect();
    let implementation =
        forged_implementation(root, &siblings["MONSTRA"], &siblings, &Default::default()).unwrap();
    assert_eq!(implementation.source.first().map(String::as_str), Some("procedure WSTEP;"));
    assert!(implementation.source.iter().any(|line| line.trim() == "MAXE := 50;"));
    assert!(implementation.source.iter().any(|line| line.trim() == "until KeyPressed;"));
    let raw = include_bytes!("../corpus/BOMBKI/MONSTRA.TPU");
    let text = reconstruct_forged_tpu(root, raw, &siblings, &Default::default()).unwrap();
    assert_eq!(format!("{:x}", Sha256::digest(text.as_bytes())),
        "17906a4aec5dec44cb9355fc872490ad53474f77b50376d18b798b02db619a7d");
    let raw = include_bytes!("../corpus/BOMBKI/PRZEDM.TPU");
    let text = reconstruct_forged_tpu(root, raw, &siblings, &Default::default()).unwrap();
    assert_eq!(format!("{:x}", Sha256::digest(text.as_bytes())),
        "34d5d89ded3fe45364df89a2f9d433ee6239356828dbb38f712c84b1b3bfc855");
}

#[test]
fn checks_linked_unit_spans_without_python() {
    use tpdecomp_rs::exe::{linked_entries, tiled_literal_ranges, EntryGate};

    let spans = [(4, 8), (10, 14)];
    let extra = [(4, "Named".to_owned()), (10, "Named".to_owned())]
        .into_iter().collect();
    let (starts, entries) = linked_entries(&spans, None, Default::default(), extra).unwrap();
    assert_eq!(starts, [4, 10]);
    assert_eq!(entries.into_iter().collect::<Vec<_>>(), [(4, "Named".into())]);
    assert!(matches!(
        linked_entries(&[(10, 14), (4, 8)], None, Default::default(), Default::default()),
        Err(EntryGate::Unsorted)
    ));
    assert_eq!(tiled_literal_ranges(&spans, &[(0, 3), (8, 1)]), Some(vec![(0, 4), (8, 10)]));
    assert!(tiled_literal_ranges(&spans, &[(0, 3), (9, 0)]).is_none());
}

#[test]
fn locates_framed_procedures_and_chunks_without_python() {
    use tpdecomp_rs::exe::{chunk_bounds, procedure_spans};

    let bytes = b"\x90\x55\x89\xe5\x90\x5d\xc3\xc8\x00\x00\x00\xc9\xcb";
    assert_eq!(procedure_spans(bytes, 0x10000), [(1, 7), (7, 13)]);
    assert!(procedure_spans(bytes, 4).is_empty());
    let mut gap = vec![0; 30_000];
    gap[11_999] = 0xC3;
    assert_eq!(chunk_bounds(&gap, &[], 0, 30_000), [(0, 12_000), (12_000, 30_000)]);
}

#[test]
fn splits_linked_procedure_shells_without_python() {
    use tpdecomp_rs::exe::{frame_of, span_middle, span_uses_gplus, split_span_shell};
    use tpdecomp_rs::s6::disassemble_rs;

    let code = b"\xc8\x06\x00\x00\x90\xc9\xca\x04\x00";
    let instructions = disassemble_rs(code, 0x20, &Default::default());
    let shell = split_span_shell(&instructions, 0x20, 0x29, None).unwrap();
    assert!(span_uses_gplus(&instructions));
    assert!(shell.far);
    assert_eq!((shell.local_end, shell.epilogue), (0x24, 0x25));
    assert_eq!((shell.local_bytes, shell.return_bytes), (6, 4));
    assert!(split_span_shell(&instructions, 0x20, 0x28, None).is_none());
    let middle = span_middle(&instructions, 0x20, &shell, false).unwrap();
    assert_eq!(middle.indices, [1]);
    assert!(middle.needs_recovery);
    let code = b"\x8b\x46\x04\x89\x46\xfe\xc2\x04\x00";
    let frame = frame_of(&disassemble_rs(code, 0, &Default::default()));
    assert_eq!(frame.params, [(4, 2)]);
    assert_eq!(frame.locals, [(-2, 2)]);
    assert_eq!(frame.param_bytes, 4);
}

#[test]
fn reads_callee_cleanup_bytes_without_python() {
    use tpdecomp_rs::exe::pre_entry_return_map;

    let code = b"\x55\x89\xe5\x5d\xc2\x04\x00\x55\x89\xe5\x5d\xcb";
    assert_eq!(pre_entry_return_map(code).into_iter().collect::<Vec<_>>(), [(0, 4), (7, 0)]);
}

#[test]
fn identifies_linked_unit_forwards_without_python() {
    use tpdecomp_rs::exe::linked_public_entries;

    let calls = [(0, vec![6, 12, 20]), (12, vec![0])].into_iter().collect();
    let (publics, forwards) = linked_public_entries(
        &[0, 6, 12], &[0].into_iter().collect(), &calls, Some(12),
        &Default::default(), &[6, 12].into_iter().collect(),
    );
    assert_eq!(publics, [0, 6].into_iter().collect());
    assert_eq!(forwards, [6].into_iter().collect());
}

#[test]
fn recovers_parameter_evidence_without_python() {
    use tpdecomp_rs::param_recovery::{access_inventory, hole_cover, is_long_pair, is_real_slot, scalar_kind};
    use tpdecomp_rs::s6::disassemble_rs;

    let code = b"\x80\x7e\x04\x01\x75\x00";
    let instructions = disassemble_rs(code, 0, &Default::default());
    let inventory = access_inventory(&instructions);
    let (width, positions) = &inventory[&4];
    assert_eq!((*width, positions.as_slice()), (1, &[0][..]));
    assert_eq!(scalar_kind(&instructions, 4, *width, positions), "Boolean");
    let shapes = [vec![("word".into(), 1), ("far".into(), 2)]];
    assert_eq!(hole_cover(&shapes, 4, 10, 4, 8), [(4, "Pointer")]);
    assert!(hole_cover(&shapes, 4, 10, 6, 8).is_empty());
    let words = disassemble_rs(b"\xff\x76\x04\xff\x76\x06", 0, &Default::default());
    assert!(is_long_pair(&words, 4, &Default::default()));
    assert!(!is_real_slot(&words, 4, &Default::default()));
    let fpu = disassemble_rs(b"\xd9\x46\x04", 0, &Default::default());
    assert!(is_real_slot(&fpu, 4, &Default::default()));
}

#[test]
fn recovers_far_parameters_and_hidden_results_without_python() {
    use tpdecomp_rs::param_recovery::recover_parameters;
    use tpdecomp_rs::s6::disassemble_rs;

    let decode = |code: &[u8]| disassemble_rs(code, 0, &Default::default());
    let helpers = Default::default();
    let globals = Default::default();
    let input = decode(b"\xc5\x76\x04\xac\x3c\x05\xf3\xa4");
    let (slots, reason) = recover_parameters(&input, 4, false, &[4], &globals, &helpers, &[]).unwrap();
    assert_eq!(reason, "string@4[5]");
    assert_eq!((slots[0].size, slots[0].capacity, slots[0].is_var), (4, Some(5), false));
    let output = decode(b"\xc4\x7e\x06\xa4");
    let (slots, reason) = recover_parameters(&output, 2, false, &[6], &globals, &helpers, &[]).unwrap();
    assert_eq!(reason, "unused@4; result@6");
    assert!(slots[0].is_result);
}

#[test]
fn plans_function_frame_and_relocations_without_python() {
    use tpdecomp_rs::exe::{prepare_span_frame, span_relocation_gate};
    use tpdecomp_rs::s6::disassemble_rs;

    let bytes = b"\x89\x46\xfe\x8b\x46\xfe";
    let instructions = disassemble_rs(bytes, 0, &Default::default());
    let frame = prepare_span_frame(&instructions, &[], 4, 0, 6).unwrap();
    assert_eq!((frame.result, frame.instructions, frame.end), (Some("Word"), 1, 3));
    assert_eq!((frame.temps, frame.locals), (2, 2));
    assert_eq!(span_relocation_gate(&instructions, &Default::default(), 3), None);
    let call = disassemble_rs(b"\x9a\x21\x00\x03\x00", 0, &[3].into_iter().collect());
    assert_eq!(span_relocation_gate(&call, &[3].into_iter().collect(), 3), Some("far-call"));
}

#[test]
fn partitions_local_frame_without_python() {
    use tpdecomp_rs::frame_layout::{partition_locals, FrameEvidence};

    let evidence = FrameEvidence {
        caps: [(10, 7)].into_iter().collect(),
        words: [2].into_iter().collect(),
        pointers: [14].into_iter().collect(),
        buffers: [(20, 6)].into_iter().collect(),
        ..FrameEvidence::default()
    };
    let (declarations, names) = partition_locals(&[], 20, 0, &evidence).unwrap();
    assert_eq!(declarations, [
        ("L2".into(), "Word".into(), 2), ("L10".into(), "string[7]".into(), 8),
        ("L14".into(), "Pointer".into(), 4), ("L20".into(), "array[0..5] of Byte".into(), 6),
    ]);
    assert_eq!(names[&20], ("L20".into(), "buf".into()));
}

#[test]
fn prepares_linked_frame_evidence_and_declarations_without_python() {
    use tpdecomp_rs::frame_layout::{linked_frame_evidence, prepare_local_declarations};
    use tpdecomp_rs::s6::disassemble_rs;

    let body = disassemble_rs(b"\x8b\x46\xfe\x99", 0, &Default::default());
    let evidence = &mut linked_frame_evidence(
        &body, &Default::default(), &Default::default(), &Default::default(), 0, None,
    );
    let (declarations, names, partitioned) = prepare_local_declarations(&body, 8, 0, evidence);
    assert!(partitioned);
    assert_eq!(declarations[0], ("L2".into(), "Integer".into(), 2));
    assert_eq!(names[&2], ("L2".into(), "integer".into()));
}

#[test]
fn structures_pascal_and_assembler_in_one_span_without_python() {
    use tpdecomp_rs::s1b::Found;
    use tpdecomp_rs::s6::disassemble_rs;
    use tpdecomp_rs::span_text::{structure_span, SpanOp};

    let insns = disassemble_rs(b"\x90\x90\x90", 0, &Default::default());
    let mut found = Found::default();
    found.conds.insert(0, (3, "  if Ready then".into(), 1));
    found.flats.insert(1, (2, vec!["  Inc(Counter);".into()]));
    let span = structure_span(&insns, &found, 0, 3).unwrap();
    let text: Vec<_> = span.operations.iter().filter_map(|op| match op {
        SpanOp::Line(line) => Some(line.text.as_str()),
        SpanOp::Assembler(_) => None,
    }).collect();
    assert_eq!(text, ["  if Ready then", "  begin", "  Inc(Counter);", "  end;"]);
    assert!(matches!(&span.operations[3], SpanOp::Assembler(indices) if indices == &[2]));
}

#[test]
fn preserves_folded_span_line_bytes_for_debug_relay() {
    use tpdecomp_rs::s1b::Found;
    use tpdecomp_rs::s6::disassemble_rs;
    use tpdecomp_rs::span_text::{render_span_lines, structure_span, AssemblyContext};

    let insns = disassemble_rs(b"\x90\x90\x90", 0, &Default::default());
    let mut shapes = Found::default();
    shapes.conds.insert(0, (3, "  if Ready then".into(), 1));
    shapes.conds.insert(1, (3, "  if Set then".into(), 2));
    shapes.flats.insert(2, (3, vec!["  Inc(Counter);".into()]));
    let span = structure_span(&insns, &shapes, 0, 3).unwrap();
    let lines = render_span_lines(&insns, span, &shapes, AssemblyContext {
        far_names: None,
        code_units: &Default::default(), entries: &Default::default(), system: None,
        labels: &Default::default(), procedure_starts: &Default::default(), paragraph: None,
        data_symbols: &Default::default(), data_names: &Default::default(), comments: false,
    }).unwrap();
    assert_eq!(lines[0].text, "  if (Ready) and (Set) then begin");
    assert_eq!(lines[0].nbytes, 2);
    assert_eq!(lines[0].and_parts, ["Ready", "Set"]);
}

#[test]
fn recovers_prepared_span_text_without_python() {
    use tpdecomp_rs::s1b::SpanCtx;
    use tpdecomp_rs::s6::disassemble_rs;
    use tpdecomp_rs::span_text::{recover_span_text, render_span_text, AssemblyContext, SpanOp};

    let insns = disassemble_rs(b"\x90", 0, &Default::default());
    let context = SpanCtx { body_end: 1, ..SpanCtx::default() };
    let (engine, text) = recover_span_text(insns, context);
    assert_eq!(engine.ctx.frame_ws, [0]);
    let text = text.unwrap();
    assert!(matches!(text.operations.as_slice(), [SpanOp::Assembler(indices)] if indices == &[0]));
    let lines = render_span_text(&engine.insns, text, &engine.found, AssemblyContext {
        far_names: None,
        code_units: &Default::default(), entries: &Default::default(), system: None,
        labels: &Default::default(), procedure_starts: &Default::default(), paragraph: None,
        data_symbols: &Default::default(), data_names: &Default::default(), comments: false,
    }).unwrap();
    assert_eq!(lines, ["  asm", "    nop { no known lifting exists }", "  end;"]);
}

#[test]
fn converts_linked_span_with_scalar_result_without_python() {
    use tpdecomp_rs::s1b::SpanCtx;
    use tpdecomp_rs::s6::disassemble_rs;
    use tpdecomp_rs::span_text::convert_linked_span;

    let insns = disassemble_rs(b"\x89\x46\xfe\x8b\x46\xfe", 0, &Default::default());
    let context = SpanCtx { body_end: 6, sub_sp: 2, ..SpanCtx::default() };
    let span = convert_linked_span(insns, context, &Default::default(), vec![], false).unwrap();
    assert_eq!(span.function_type, Some("Word"));
    assert_eq!(span.engine.ctx.body_end, 3);
    assert!(span.declarations.is_empty());
    assert!(!span.lines.is_empty());
}

#[test]
fn spells_linked_parameter_declarations_without_python() {
    use tpdecomp_rs::model::ParamSlotMirror;
    use tpdecomp_rs::unit_text::parameter_declarations;

    let string = ParamSlotMirror {
        offset: 6, size: 4, is_var: false, typename: "string".into(),
        capacity: Some(8), is_link: false, is_result: false,
    };
    let mut result = string.clone();
    result.is_result = true;
    let slots = [result, string];
    assert_eq!(parameter_declarations(
        &slots, true, &[(8, "TSTR8".into())].into_iter().collect(),
    ), "(const A1: TSTR8)");
}

#[test]
#[ignore = "requires the installed Turbo Pascal compiler and a DOS emulator"]
fn compiles_pascal_without_python() {
    use std::path::Path;
    use tpdecomp_rs::emu::{compile_all, compile_make, compiler_units_at, verified_compiler_at, CompilerBuild};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = verified_compiler_at(root, "7.0").unwrap();
    let units = compiler_units_at(&compiler);
    let work_root = root.join("build/tmp");
    std::fs::create_dir_all(&work_root).unwrap();
    let sources = [("NATIVE".into(), "program Native;\nbegin\nend.\n".into())]
        .into_iter().collect();
    let build = CompilerBuild {
        compiler: &compiler, units: units.as_deref(), work_root: &work_root,
        sources: &sources, timeout: Some(30), objects: None, mtimes: &Default::default(),
    };
    let all = compile_all(&build, &Default::default()).unwrap();
    let made = compile_make(&build, "NATIVE").unwrap();
    assert!(all["NATIVE.EXE"].starts_with(b"MZ"));
    assert_eq!(all["NATIVE.EXE"], made["NATIVE.EXE"]);
}

#[test]
#[ignore = "requires the installed Turbo Pascal compiler and a DOS emulator"]
fn recompiles_native_pre_entry_wrappers_without_python() {
    use std::path::Path;
    use tpdecomp_rs::emu::{compile_make, compiler_units_at, verified_compiler_at, CompilerBuild};
    use tpdecomp_rs::exe::decode_main;
    use tpdecomp_rs::main_text::{reconstruct_main_70, reconstruct_main_70_with_bundle, MainBundleSymbols};
    use tpdecomp_rs::mz::parse_mz_bytes;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = verified_compiler_at(root, "7.0").unwrap();
    let units = compiler_units_at(&compiler);
    let work_root = root.join("build/tmp");
    let sources = [("NATIVE".into(), concat!(
        "program Native;\n{$S-}\nprocedure Bump;\nbegin\n",
        "  asm inc ax end;\nend;\nbegin\n  Bump;\nend.\n",
    ).into())].into_iter().collect();
    let build = CompilerBuild {
        compiler: &compiler, units: units.as_deref(), work_root: &work_root,
        sources: &sources, timeout: Some(30), objects: None, mtimes: &Default::default(),
    };
    let original = compile_make(&build, "NATIVE").unwrap();
    let source = reconstruct_main_70(&original["NATIVE.EXE"], Path::new("NATIVE.EXE"), true).unwrap();
    assert!(source.contains("procedure TPD_CODE_PREFIX_00;"));
    let sources = [("NATIVE".into(), source)].into_iter().collect();
    let rebuilt = compile_make(&CompilerBuild { sources: &sources, ..build }, "NATIVE").unwrap();
    let first = parse_mz_bytes(&original["NATIVE.EXE"]).unwrap();
    let second = parse_mz_bytes(&rebuilt["NATIVE.EXE"]).unwrap();
    assert_eq!((first.ip, first.image, first.relocs), (second.ip, second.image, second.relocs));

    for (directive, opening, closing) in [
        ("{$G-}", "assembler;\n", ""),
        ("{$G+}", "assembler;\n", ""),
        ("{$G-}", "begin\n  if False then Write('pool');\n", "end;\n"),
        ("{$G+}", "begin\n  if False then Write('pool');\n", "end;\n"),
    ] {
        let parameterized = [("NATIVE".into(), format!(concat!(
            "program Native;\n{}\n{{$S-}}\nprocedure Bump(Value: Word);\n{}asm\n",
            "  mov ax, Value\nend;\n{}begin\n  Bump(42);\nend.\n",
        ), directive, opening, closing))].into_iter().collect();
        let original = compile_make(&CompilerBuild { sources: &parameterized, ..build }, "NATIVE").unwrap();
        let source = reconstruct_main_70(&original["NATIVE.EXE"], Path::new("NATIVE.EXE"), false).unwrap();
        assert!(source.contains("procedure TPD_CODE_PREFIX_00(A0: Word);"));
        let sources = [("NATIVE".into(), source)].into_iter().collect();
        let rebuilt = compile_make(&CompilerBuild { sources: &sources, ..build }, "NATIVE").unwrap();
        assert_eq!(original["NATIVE.EXE"], rebuilt["NATIVE.EXE"]);
    }

    let checked = [("NATIVE".into(), concat!(
        "program Native;\nprocedure Bump;\nbegin\n",
        "  asm inc ax end;\nend;\nbegin\n  Bump;\nend.\n",
    ).into())].into_iter().collect();
    let checked = compile_make(&CompilerBuild { sources: &checked, ..build }, "NATIVE").unwrap();
    let raw = &checked["NATIVE.EXE"];
    let image = parse_mz_bytes(raw).unwrap();
    let main = decode_main(&image);
    assert!(!main.pre_entry_relocs.is_empty());
    let system = main.system_segment.unwrap();
    let scope = MainBundleSymbols {
        uses: vec!["SystemAlias".into()],
        code_units: [(system, ("SystemAlias".into(), "SystemBase".into()))].into_iter().collect(),
        ..Default::default()
    };
    let source = reconstruct_main_70_with_bundle(raw, Path::new("NATIVE.EXE"), false, None, &scope).unwrap();
    assert!(source.contains("call SystemBase + "));
}

#[test]
#[ignore = "requires the installed Turbo Pascal compiler and a DOS emulator"]
fn links_native_object_unit_without_python() {
    use std::path::Path;
    use tpdecomp_rs::bundle_link::{link_bundle, verify_prepared_bundle, verify_reconstruction, BundleToolchain};
    use tpdecomp_rs::bundle_object::{object_init, ObjectUnit};
    use tpdecomp_rs::bundle_plan::bundle_relocations;
    use tpdecomp_rs::bundle_render::{emit_bundle_unit, BundleUnit, SourceUnit};
    use tpdecomp_rs::emu::{compiler_units_at, verified_compiler_at, CompilerBuild};
    use tpdecomp_rs::exe::{decode_main, unit_init_entries, BundleLayout, SegmentKind};
    use tpdecomp_rs::exe_bundle::{reconstruct_exe_bundle, reconstruct_exe_bundle_with_policy};
    use tpdecomp_rs::main_text::{reconstruct_main_70_with_bundle, MainBundleSymbols};
    use tpdecomp_rs::mz::{parse_mz_bytes, Mz};
    use tpdecomp_rs::unit_text::{LinkedProcedureOptions, UnitDeclarations, UnitPreamble};

    let code = [0xB8, 0x34, 0x12, 0x40, 0x48, 0x90, 0x40, 0x48, 0x90, 0x40, 0x48, 0xCB];
    let mut bytes = vec![0; 16];
    bytes.extend(code);
    let image = Mz { image: bytes, relocs: Vec::new(), cs: 0, ip: 0, ss: 2, sp: 0 };
    let layout = BundleLayout {
        data_paragraph: 2,
        units: [(1, ("TPD0001".into(), "TPDR0001".into()))].into_iter().collect(),
        bounds: [(1, (16, 16 + code.len() as i64))].into_iter().collect(),
        extra_publics: [(1, [("Entry".into(), 0)].into_iter().collect())].into_iter().collect(),
        hosts: Default::default(),
        entries: [(1, [(0, "Entry".into())].into_iter().collect())].into_iter().collect(),
    };
    let relocations = bundle_relocations(&image, &layout, &Default::default());
    let inits = [(1, 0)].into_iter().collect();
    let kinds = [(1, SegmentKind::Unit)].into_iter().collect();
    let init = object_init(&[1], &layout, &inits, &kinds, &Default::default(), &Default::default());
    let source = SourceUnit {
        entries: Default::default(), extra_entries: Default::default(), context: Default::default(),
        options: LinkedProcedureOptions {
            data_paragraph: 2, slots: &Default::default(), string_aliases: &Default::default(),
            recorded_lines: &Default::default(), line_tables: &Default::default(),
            renames: &Default::default(), comments: false,
        },
        preamble: UnitPreamble {
            unit_name: "TPD0001", source: None, directives: (false, false, false),
            interface_uses: &[], aliases: &[], types: &[], fields: &[], declares_block: false,
            comments: false,
        },
        declarations: UnitDeclarations {
            procedures: &[], publics: &Default::default(), near_forwards: &Default::default(),
            special: &Default::default(), implementation_uses: &[], absolute_tables: &Default::default(),
            absolute_vars: &Default::default(), absolute_lines: &[], init_labels: &Default::default(),
        },
    };
    let result = emit_bundle_unit(&image, &layout, &relocations, Some(source), ObjectUnit {
        members: &[1], notes: &[], interface_uses: &[], implementation_uses: &[],
        data_declarations: &[], public_declarations: &Default::default(), init,
    }).unwrap();
    let BundleUnit::Object { unit, source_decline: Some(_) } = result else {
        panic!("expected the native OBJ fallback");
    };
    assert!(unit.source.contains("{ tpdecomp init-entry: Entry }"));
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = verified_compiler_at(root, "7.0").unwrap();
    let units = compiler_units_at(&compiler);
    let work_root = root.join("build/tmp");
    let sources = [
        ("NATIVE".into(), "program Native;\nuses TPD0001;\nbegin\n  Entry;\nend.\n".into()),
        (unit.name, unit.source),
    ].into_iter().collect();
    let build = CompilerBuild {
        compiler: &compiler, units: units.as_deref(), work_root: &work_root,
        sources: &sources, timeout: Some(30), objects: Some(&unit.objects), mtimes: &Default::default(),
    };
    let repoints = [("TPD0001".into(), "Entry".into())].into_iter().collect();
    let outputs = link_bundle(&build, "NATIVE", &Default::default(), &repoints).unwrap();
    let linked = parse_mz_bytes(&outputs.executable).unwrap();
    let main = decode_main(&linked);
    let (paragraph, offset) = unit_init_entries(&main.instructions).into_iter()
        .find(|(segment, _)| Some(*segment) != main.system_segment).unwrap();
    assert_eq!(offset, 0);
    let start = (paragraph * 16) as usize;
    assert_eq!(&linked.image[start..start + code.len()], &code);
    let body = reconstruct_main_70_with_bundle(
        &outputs.executable, Path::new("NATIVE.EXE"), false, None, &MainBundleSymbols {
            uses: vec!["TPD0001".into()],
            code_units: [(paragraph, ("TPD0001".into(), "TPDR0001".into()))].into_iter().collect(),
            entries: [(paragraph, [(offset, "Entry".into())].into_iter().collect())].into_iter().collect(),
            ..MainBundleSymbols::default()
        },
    ).unwrap();
    assert!(body.contains("uses TPD0001;"));
    assert!(body.contains("Entry"));
    let mut reconstructed = sources.clone();
    reconstructed.insert("NATIVE".into(), body);
    let rebuilt = link_bundle(&CompilerBuild { sources: &reconstructed, ..build },
        "NATIVE", &Default::default(), &repoints).unwrap();
    assert_eq!(rebuilt.executable, outputs.executable);
    let bundle = reconstruct_exe_bundle(&outputs.executable, Path::new("NATIVE.EXE"), root, None).unwrap();
    let toolchain = BundleToolchain {
        compiler: &compiler, units: units.as_deref(), work_root: &work_root, timeout: Some(30),
    };
    let verified = verify_prepared_bundle(&outputs.executable, &bundle, &toolchain).unwrap();
    assert!(verified.verification.byte_exact);

    let stock = [("NATIVE".into(), "program Native;\nuses Crt;\nbegin\n  ClrScr;\n  TextColor(4);\nend.\n".into())]
        .into_iter().collect();
    let stock = tpdecomp_rs::emu::compile_make(&CompilerBuild {
        sources: &stock, objects: None, ..build
    }, "NATIVE").unwrap();
    let original = &stock["NATIVE.EXE"];
    let bundle = reconstruct_exe_bundle(original, Path::new("NATIVE.EXE"), root, None).unwrap();
    assert!(bundle.sources["NATIVE.PAS"].contains("uses Crt;"));
    assert!(bundle.sources.values().any(|text| text.contains("stdlib Crt equivalent")));
    let verified = verify_prepared_bundle(original, &bundle, &toolchain).unwrap();
    assert!(verified.verification.byte_exact);

    let project: indexmap::IndexMap<String, String> = [
        ("NATIVE".into(), "program Native;\nuses NativeU;\nbegin\n  Bump;\nend.\n".into()),
        ("NATIVEU".into(), concat!(
            "unit NativeU;\n{$S-}\ninterface\nprocedure Bump;\nimplementation\n",
            "procedure Bump;\nbegin\n  asm\n",
            "    inc ax\n    dec ax\n    inc cx\n    dec cx\n    inc dx\n    dec dx\n",
            "  end;\nend;\nend.\n",
        ).into()),
    ].into_iter().collect();
    let mut checked = project.clone();
    checked["NATIVEU"] = checked["NATIVEU"].replace("{$S-}\n", "");
    let project = tpdecomp_rs::emu::compile_make(&CompilerBuild {
        sources: &project, objects: None, ..build
    }, "NATIVE").unwrap();
    let original = &project["NATIVE.EXE"];
    let bundle = reconstruct_exe_bundle(original, Path::new("NATIVE.EXE"), root, None).unwrap();
    assert!(bundle.sources.keys().any(|name| name.starts_with("TPD")));
    assert!(bundle.binaries.keys().all(|name| name.starts_with('_')));
    let verified = verify_prepared_bundle(original, &bundle, &toolchain).unwrap();
    assert!(verified.verification.byte_exact);
    let retried = verify_reconstruction(original, "NATIVE.PAS", &toolchain, 3, |unsafe_units, rejected, first| {
        let mut files = reconstruct_exe_bundle_with_policy(original, Path::new("NATIVE.EXE"), root, None,
            Some(rejected), unsafe_units)?;
        if first {
            let text = files.sources.iter_mut().find(|(name, _)| name.starts_with("TPD")).unwrap().1;
            let changed = text.replacen("inc ax", "inc bx", 1);
            assert_ne!(changed, *text);
            *text = changed;
        }
        Ok(files)
    }).unwrap();
    assert!(retried.report.verified);
    assert_eq!(retried.report.rounds, 2);
    assert_eq!(retried.report.rtl_unsafe.len(), 1);
    assert!(retried.outcome.unwrap_or_else(|failure| panic!("{}", failure.error)).verification.byte_exact);

    let shared = [
        ("NATIVE".into(), "program Native;\nuses NativeU;\nbegin\n  Value := 7;\n  Bump;\nend.\n".into()),
        ("NATIVEU".into(), concat!(
            "unit NativeU;\n{$S-}\ninterface\nvar Value: Word;\nprocedure Bump;\n",
            "implementation\nprocedure Bump;\nbegin\n  Value := 42;\nend;\nend.\n",
        ).into()),
    ].into_iter().collect();
    let shared = tpdecomp_rs::emu::compile_make(&CompilerBuild {
        sources: &shared, objects: None, ..build
    }, "NATIVE").unwrap();
    let original = &shared["NATIVE.EXE"];
    let bundle = reconstruct_exe_bundle(original, Path::new("NATIVE.EXE"), root, None).unwrap();
    let unit = bundle.sources.iter().find(|(name, _)| name.starts_with("TPD")).unwrap().1;
    assert!(unit.contains("  G0050: "));
    assert!(!bundle.sources["NATIVE.PAS"].contains("  G0050: "));
    let verified = verify_prepared_bundle(original, &bundle, &toolchain).unwrap();
    assert!(verified.verification.byte_exact);
    let forced = bundle.sources.keys().filter_map(|name| {
        let paragraph = name.strip_prefix("TPD")?.strip_suffix(".PAS")?;
        i64::from_str_radix(paragraph, 16).ok()
    }).collect();
    let bundle = reconstruct_exe_bundle_with_policy(
        original, Path::new("NATIVE.EXE"), root, None, None, &forced,
    ).unwrap();
    assert!(bundle.binaries.keys().any(|name| name.starts_with("TPD")));
    let verified = verify_prepared_bundle(original, &bundle, &toolchain).unwrap();
    assert!(verified.verification.byte_exact);

    let checked = tpdecomp_rs::emu::compile_make(&CompilerBuild {
        sources: &checked, objects: None, ..build
    }, "NATIVE").unwrap();
    let original = &checked["NATIVE.EXE"];
    let bundle = reconstruct_exe_bundle(original, Path::new("NATIVE.EXE"), root, None).unwrap();
    assert!(bundle.binaries.keys().all(|name| name.starts_with('_')));
    let verified = verify_prepared_bundle(original, &bundle, &toolchain).unwrap();
    assert!(verified.verification.byte_exact);
}

#[test]
#[ignore = "requires the installed Turbo Pascal 7.0 compiler"]
fn rebuilds_raw_digiwarr_byte_for_byte_without_python() {
    use std::path::Path;
    use tpdecomp_rs::bundle_link::{verify_reconstruction, BundleToolchain};
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_with_policy;
    use tpdecomp_rs::emu::{compiler_units_at, verified_compiler_at};
    use tpdecomp_rs::toolchain::system_symbols_at;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = verified_compiler_at(root, "7.0").unwrap();
    let units = compiler_units_at(&compiler);
    let symbols = system_symbols_at(root);
    let toolchain = BundleToolchain {
        compiler: &compiler, units: units.as_deref(), work_root: &root.join("build/tmp"), timeout: Some(30),
    };
    let raw = include_bytes!("../corpus/DIGIWARR.EXE");
    let rebuilt = verify_reconstruction(raw, "DIGIWARR.PAS", &toolchain, 3, |forced, rejected, _| {
        reconstruct_exe_bundle_with_policy(
            raw, Path::new("DIGIWARR.EXE"), root, symbols.as_ref(), Some(rejected), forced,
        )
    }).unwrap();
    let linked = rebuilt.outcome.unwrap_or_else(|failure| panic!("{}", failure.error));
    assert!(linked.verification.byte_exact);
    assert_eq!(linked.link.executable.as_slice(), raw);
    assert!(linked.files.binaries.contains_key("SYSTEM.TPU"));
}

#[test]
#[ignore = "requires the installed Turbo Pascal 7.01 compiler"]
fn compiles_raw_otchlan_bundle_without_python() {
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
    let raw = include_bytes!("../corpus/OTCHLAN.EXE");
    let rebuilt = verify_reconstruction(raw, "OTCHLAN.PAS", &toolchain, 3, |forced, rejected, _| {
        reconstruct_exe_bundle_with_policy(
            raw, Path::new("OTCHLAN.EXE"), root, symbols.as_ref(), Some(rejected), forced,
        )
    }).unwrap();
    let linked = rebuilt.outcome.unwrap_or_else(|failure| panic!("{}", failure.error));
    assert!(!linked.link.executable.is_empty());
}

#[test]
#[ignore = "requires the installed Turbo Pascal 7.0 runtime library"]
fn recovers_digiwarr_system_tpu_without_python() {
    use sha2::{Digest, Sha256};
    use std::path::Path;
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::system_recovery::{recover_system, stock_coverage};
    use tpdecomp_rs::toolchain::bundled_tpls_at;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let libraries = bundled_tpls_at(root).unwrap();
    let library = &libraries["7.0"];
    let image = parse_mz_bytes(include_bytes!("../corpus/DIGIWARR.EXE")).unwrap();
    let sys = 0x1A34;
    let recovered = recover_system(&image, sys, library).unwrap();
    assert!(recovered.data_prefix.len() > 2);
    assert_eq!(format!("{:x}", Sha256::digest(&recovered.tpu)),
        "0329a6a017dea4b16d8fd683260c2f4250e42f55b09ed7b1711bc5d9059e9556");
    let coverage = stock_coverage(&image, &image, sys, sys, library).unwrap();
    assert_eq!((coverage.kept, coverage.required), (26, 26));
    assert_eq!(coverage.calls_to_missing, 0);
}

#[test]
#[ignore = "requires the installed stock Turbo Pascal libraries"]
fn matches_stock_system_code_without_python() {
    use sha2::{Digest, Sha256};
    use std::path::Path;
    use tpdecomp_rs::exe::{bundle_layout, decode_main, qualify_segments, unit_init_entries};
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle;
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::stock_catalog::{stock_code_note, StockCatalog};
    use tpdecomp_rs::toolchain::system_symbols_at;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let catalog = StockCatalog::discover(root);
    let raw = include_bytes!("fixtures/tp70/ASM1.EXE");
    let image = parse_mz_bytes(raw).unwrap();
    let paragraph = decode_main(&image).system_segment.unwrap();
    let end = image.relocation_segment_ranges().into_iter()
        .find_map(|(start, end)| (start == paragraph).then_some(end)).unwrap();
    let code = &image.image[paragraph as usize * 16..end as usize * 16];
    let relocs = image.relocs.iter().filter_map(|&(holder, offset)| {
        (holder == paragraph).then_some(offset as usize)
    }).collect();
    let hits = catalog.find_code(code, &relocs, 24);
    let note = stock_code_note(&hits).unwrap();
    assert_eq!(note, "{ stock code match: System (7.0, 7.01, BPL70N16) }");
    let symbols = system_symbols_at(root).unwrap();
    let bundle = reconstruct_exe_bundle(raw, Path::new("ASM1.EXE"), root, Some(&symbols)).unwrap();
    assert_eq!(format!("{:x}", Sha256::digest(bundle.sources["ASM1.PAS"].as_bytes())),
        "7a3894c30027105354c667870b7afbc1394042199af96e0818283d6d7979f988");
    assert_eq!(format!("{:x}", Sha256::digest(&bundle.binaries["_TPD0002.OBJ"])),
        "8933c5f0e9bfffc831ad0e79e5ff3fb11eab8e64b167a010a8c2afcdf4a102d1");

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
    assert_eq!(windows[0].names.len(), 40);
    assert_eq!(windows[0].differences.iter().map(|diff| (diff.offset, diff.patched.len())).collect::<Vec<_>>(),
        [(41, 1), (44, 1), (47, 1), (50, 2), (54, 2), (58, 28)]);

    let kinds: std::collections::HashMap<_, _> = qualify_segments(&image, main.system_segment, &Default::default())
        .into_iter().map(|segment| (segment.paragraph, segment.kind)).collect();
    let mut layout = bundle_layout(&image, |paragraph| kinds.get(&paragraph).copied());
    let bound = catalog.bind_units(&image, &mut layout, &kinds, &unit_init_entries(&main.instructions));
    assert!(bound.patched_paragraphs.contains(&paragraph));
    assert!(!bound.demoted.contains_key(&paragraph));

    let image = parse_mz_bytes(include_bytes!("../corpus/BOMBKI/BOMBKI.EXE")).unwrap();
    let main = decode_main(&image);
    let kinds: std::collections::HashMap<_, _> = qualify_segments(&image, main.system_segment, &Default::default())
        .into_iter().map(|segment| (segment.paragraph, segment.kind)).collect();
    let mut layout = bundle_layout(&image, |paragraph| kinds.get(&paragraph).copied());
    let bound = catalog.bind_units(&image, &mut layout, &kinds, &unit_init_entries(&main.instructions));
    assert_eq!(bound.demoted.get(&7183).map(String::as_str), Some("Crt"));
}

#[test]
#[ignore = "requires the installed Turbo Pascal compiler and a DOS emulator"]
fn links_pascal_bundle_and_repoints_unit_init_without_python() {
    use std::path::Path;
    use tpdecomp_rs::bundle_link::link_bundle;
    use tpdecomp_rs::emu::{compiler_units_at, verified_compiler_at, CompilerBuild};
    use tpdecomp_rs::ledger::LedgerFile;
    use tpdecomp_rs::tpu_layout::{read_tpu, TpuVersion};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = verified_compiler_at(root, "7.0").unwrap();
    let units = compiler_units_at(&compiler);
    let work_root = root.join("build/tmp");
    std::fs::create_dir_all(&work_root).unwrap();
    let sources = [
        ("NATIVE".into(), "program Native;\nuses NUnit;\nbegin\nend.\n".into()),
        ("NUNIT".into(), concat!(
            "unit NUnit;\ninterface\nprocedure Startup;\n",
            "implementation\nprocedure Startup;\nbegin\n  Halt(0);\nend;\nend.\n",
        ).into()),
    ].into_iter().collect();
    let build = CompilerBuild {
        compiler: &compiler, units: units.as_deref(), work_root: &work_root,
        sources: &sources, timeout: Some(30), objects: None, mtimes: &Default::default(),
    };
    let linked = link_bundle(&build, "NATIVE", &Default::default(),
        &[("NUNIT".into(), "Startup".into())].into_iter().collect()).unwrap();
    assert!(linked.executable.starts_with(b"MZ"));
    assert!(!linked.map.is_empty());
    let patched = read_tpu(&linked.minted_tpus["NUNIT.TPU"], TpuVersion::Tp70).unwrap();
    let startup = patched.code_symbols.procs.iter().find(|proc| proc.name == "Startup").unwrap();
    let entry = &patched.code.entries[startup.entry as usize];
    assert!(entry.block.is_some());
    assert_eq!(patched.code.entries[0].block, entry.block);
    let manifest = [
        ("NATIVE.PAS".into(), LedgerFile::Source(sources["NATIVE"].clone())),
        ("NUNIT.TPU".into(), LedgerFile::Binary),
    ].into_iter().collect();
    let verification = linked.verify(&linked.executable, &manifest).unwrap();
    assert!(verification.byte_exact);
    assert!(verification.rows.iter().any(|row| {
        row.filename == "NATIVE.PAS" && row.content_diffs == Some(0)
    }));
}

#[test]
#[ignore = "requires the installed Turbo Pascal compiler and a DOS emulator"]
fn solves_and_verifies_overlay_tpu_without_python() {
    use std::{path::Path, time::Duration};
    use tpdecomp_rs::tpu_layout::split_library;
    use tpdecomp_rs::tpu_objects::unit_objects;
    use tpdecomp_rs::tpu_solve::reconstruct_solved;
    use tpdecomp_rs::tpu_verify::verify_unit_rebuild;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = tpdecomp_rs::emu::verified_compiler_at(root, "7.0").unwrap();
    let library = std::fs::read(compiler.join("TURBO.TPL")).unwrap();
    let image = split_library(&library).unwrap().into_iter()
        .find(|image| image.name.eq_ignore_ascii_case("overlay")).unwrap();
    let path = root.join("build/tmp/OVERLAY.TPU");
    let work = root.join("build/tmp");
    let source = reconstruct_solved(
        root, &work, image.bytes, &path, &Default::default(), Duration::from_secs(30),
    ).unwrap();
    let rebuilt = verify_unit_rebuild(root, &work, image.bytes, &path, &source, unit_objects(image.bytes)).unwrap();
    assert_eq!(rebuilt.fresh.as_deref(), Some(image.bytes));
}

#[test]
fn renders_assembler_labels_and_transfer_spans_without_python() {
    use tpdecomp_rs::s6::disassemble_rs;
    use tpdecomp_rs::span_text::{assembler_lines, AssemblyContext};

    let insns = disassemble_rs(b"\xeb\x00\x90", 0, &Default::default());
    let lines = assembler_lines(&insns, AssemblyContext {
        far_names: None,
        code_units: &Default::default(), entries: &Default::default(), system: None,
        labels: &Default::default(), procedure_starts: &Default::default(), paragraph: None,
        data_symbols: &Default::default(), data_names: &Default::default(), comments: false,
    });
    assert_eq!(lines[1].text, "    jmp @L0002");
    assert_eq!((lines[1].instruction, lines[1].reference, lines[1].bytes), (Some(0), Some(2), 2));
    assert_eq!(lines[2].text, "    @L0002:");
    assert_eq!(lines[3].text, "    nop { no known lifting exists }");
}

#[test]
fn traces_linked_unit_startup_without_python() {
    use tpdecomp_rs::exe::{analyse_linked_unit, plan_linked_unit};
    use tpdecomp_rs::mz::parse_mz_bytes;

    let exe = parse_mz_bytes(include_bytes!("../corpus/BOMBKI/BOMBKI.EXE")).unwrap();
    let analysis = analyse_linked_unit(&exe, 7183).unwrap();
    assert_eq!(analysis.init, Some(13));
    assert!(analysis.code.size > 0);
    let plan = plan_linked_unit(&exe, 7183, Default::default(), Default::default()).unwrap();
    assert_eq!(plan.init, analysis.init);
    assert_eq!(plan.run_ranges.len(), plan.starts.len());
    assert!(!plan.helpers.is_empty());
}

#[test]
fn plans_digiwarr_linked_procedure_bodies_without_python() {
    use tpdecomp_rs::bundle_render::prepare_unit_routines;
    use tpdecomp_rs::exe::{bundle_layout, decode_main, plan_linked_bodies, plan_linked_unit, qualify_segments};
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::s1b::SpanCtx;
    use tpdecomp_rs::unit_text::{render_linked_procedures, LinkedProcedureOptions, UnitDeclarations, UnitPreamble};

    let exe = parse_mz_bytes(include_bytes!("../corpus/DIGIWARR.EXE")).unwrap();
    let main = decode_main(&exe);
    let segments = qualify_segments(&exe, main.system_segment, &Default::default());
    let layout = bundle_layout(&exe, |paragraph| {
        segments.iter().find(|segment| segment.paragraph == paragraph).map(|segment| segment.kind)
    });
    let program_units = prepare_unit_routines(&exe, &main, &layout, &[6655], &Default::default()).unwrap();
    let routines = program_units[&6655].as_ref().unwrap();
    assert_eq!(routines.bodies.procedures.len(), 3);
    assert!(routines.slots.contains_key(&271));
    let plan = plan_linked_unit(&exe, 6655, Default::default(), Default::default()).unwrap();
    let base = 6655 * 16;
    let segment = &exe.image[base..base + plan.code.size as usize];
    let bodies = plan_linked_bodies(segment, &plan, exe.ss).unwrap();
    assert!(bodies.procedures.iter().any(|body| body.start == 271));
    let rendered = render_linked_procedures(&plan, bodies, SpanCtx {
        paragraph: 6655, rtl_safe: true, ..SpanCtx::default()
    }, LinkedProcedureOptions {
        data_paragraph: exe.ss, slots: &Default::default(), string_aliases: &Default::default(),
        recorded_lines: &Default::default(), line_tables: &Default::default(),
        renames: &Default::default(), comments: false,
    }).unwrap();
    assert_eq!(rendered.procedures.len(), 3);
    assert!(rendered.procedures[0].statements.iter().any(|line| line.trim() == "asm"));
    assert_eq!(rendered.procedures[2].start, 271);
    let source = rendered.render(UnitPreamble {
        unit_name: "Example", source: None, directives: (false, false, false),
        interface_uses: &[], aliases: &[], types: &[], fields: &[], declares_block: false,
        comments: false,
    }, UnitDeclarations {
        procedures: &[], publics: &Default::default(), near_forwards: &Default::default(),
        special: &Default::default(), implementation_uses: &[], absolute_tables: &Default::default(),
        absolute_vars: &Default::default(), absolute_lines: &[], init_labels: &Default::default(),
    });
    assert!(source.starts_with("unit Example;\n"));
    assert!(source.contains("function P0000: Boolean; far;"));
    assert!(source.ends_with("end.\n"));
}

#[test]
fn finds_linked_string_references_without_python() {
    use tpdecomp_rs::exe::{string_kind, string_references};
    use tpdecomp_rs::s6::disassemble_rs;

    // mov di,1234h; push cs; push di; mov ax,[2345h]
    let bytes = b"\xbf\x34\x12\x0e\x57\xa1\x45\x23";
    let instructions = disassemble_rs(bytes, 0, &Default::default());
    let (direct, anchored) = string_references(&instructions);
    assert!(direct.contains(&0x2345));
    assert_eq!(anchored.into_iter().collect::<Vec<_>>(), [0x1234]);
    assert_eq!(string_kind(0x1234, b"X", &direct), "code-referenced Pascal short string");
    assert_eq!(string_kind(0, b"X", &direct), "possible Pascal short string");
}

#[test]
fn selects_pascal_string_runs_without_python() {
    use tpdecomp_rs::exe::{pascal_string_runs, tile_referenced_strings};

    let bytes = b"\x03One\x03Two\0";
    let anchored = [8].into_iter().collect();
    let runs = pascal_string_runs(bytes, &Default::default(), &Default::default(), &anchored);
    assert_eq!(runs, [
        (0, vec![(0, b"One".to_vec()), (4, b"Two".to_vec())]),
        (8, vec![(8, Vec::new())]),
    ]);
    let references = [0, 4].into_iter().collect();
    assert_eq!(tile_referenced_strings(bytes, 0, 8, &Default::default(), &references).unwrap(), runs[0].1);
    let blocked = [1].into_iter().collect();
    assert!(tile_referenced_strings(bytes, 0, 8, &blocked, &references).unwrap().is_empty());
}

#[test]
fn carves_file_and_buffer_cells_without_python() {
    use tpdecomp_rs::data_layout::carve_io_cells;

    let items = vec![("filler".into(), 0, 512)];
    let result = carve_io_cells(
        items, &[0].into_iter().collect(), &[256, 258].into_iter().collect(),
        &[256].into_iter().collect(), &[(260, 10), (270, 3)].into_iter().collect(),
    );
    assert_eq!(result, [
        ("text".into(), 0, 256), ("pointer".into(), 256, 4),
        ("bytes".into(), 260, 10), ("filler".into(), 270, 242),
    ]);
}

#[test]
fn renders_linked_unit_type_declarations_without_python() {
    use tpdecomp_rs::data_layout::linked_type_declarations;

    let items = [("pointer".into(), 4, 4), ("record".into(), 8, 2)];
    let fields = [(0, ("string".into(), Some(12)))].into_iter().collect();
    let layouts = [(4, fields)].into_iter().collect();
    let records = [(8, (1, 2, vec![(0, "word".into(), None)]))].into_iter().collect();
    let declarations = linked_type_declarations(
        &items, &layouts, &Default::default(), &records, Some((4, 10)),
    ).unwrap();
    assert_eq!(declarations, [
        "  T0004 = string[12];", "  T0008 = record", "    F0000: Word;", "  end;",
    ]);
    assert!(linked_type_declarations(
        &items, &layouts, &Default::default(), &Default::default(), None,
    ).is_none());
}

#[test]
fn renders_odd_address_global_as_absolute_without_python() {
    use tpdecomp_rs::data_layout::{global_record, GlobalLayouts};

    let layouts = GlobalLayouts {
        pointers: &Default::default(),
        tables: &Default::default(),
        records: &Default::default(),
        record_bases: &Default::default(),
        overlays: &Default::default(),
    };
    let items = [("word".into(), 0x53, 2), ("integer".into(), 0x56, 2)];
    let record = global_record(&items, 0x53, &Default::default(), layouts, false).unwrap();
    assert_eq!(record.fields[2], "  G0053: Word absolute F0053;");
    assert_eq!(record.names[&0x56], ("G0056".into(), "integer".into()));
    assert_eq!(record.size, 5);
}

#[test]
fn preserves_footprint_of_library_owned_filler_without_declaring_it() {
    use tpdecomp_rs::data_layout::{global_record, GlobalLayouts};

    let items = [("filler".into(), 0x52, 8)];
    let record = global_record(&items, 0x52, &(0x52..0x5A).collect(), GlobalLayouts {
        pointers: &Default::default(),
        tables: &Default::default(),
        records: &Default::default(),
        record_bases: &Default::default(),
        overlays: &Default::default(),
    }, false).unwrap();
    assert!(record.fields.is_empty());
    assert_eq!(record.size, 8);
}

#[test]
fn emits_linked_unit_bodies_without_python() {
    use tpdecomp_rs::unit_text::{finish_unit, ProcedureText};

    let slots = vec![ProcedureText {
        start: 8, name: "Reset".into(), header: String::new(), result: None,
        locals: vec![("Counter".into(), "Integer".into(), 2)],
        statements: vec!["  Counter := 0;".into()], labels: Default::default(),
        stack_check: false, recorded_line: None,
    }];
    let source = finish_unit(
        vec!["unit Sample;".into(), "interface".into(), "implementation".into()],
        slots, None, &Default::default(), &Default::default(), &Default::default(),
        &[8].into_iter().collect(),
    );
    assert!(source.contains("{$S-}\nprocedure Reset;\nvar\n  Counter: Integer;"));
    assert!(source.ends_with("end;\nend.\n"));
}

#[test]
fn emits_linked_unit_interface_and_forwards_without_python() {
    use tpdecomp_rs::unit_text::{unit_declarations, unit_preamble, UnitDeclarations, UnitPreamble};

    let preamble = unit_preamble(UnitPreamble {
        unit_name: "Sample", source: None, directives: (true, false, false),
        interface_uses: &["Common".into()], aliases: &[], types: &[], fields: &[],
        declares_block: false, comments: false,
    });
    assert_eq!(preamble, ["unit Sample;", "{$G+}", "interface", "uses Common;"]);
    let declarations = unit_declarations(UnitDeclarations {
        procedures: &[(0, "Run".into(), String::new(), None),
                      (8, "Check".into(), "(N: Integer)".into(), Some("Boolean".into()))],
        publics: &[0, 8].into_iter().collect(),
        near_forwards: &[8].into_iter().collect(),
        special: &Default::default(), implementation_uses: &["Crt".into()],
        absolute_tables: &Default::default(), absolute_vars: &Default::default(),
        absolute_lines: &[], init_labels: &Default::default(),
    });
    assert_eq!(declarations, [
        "procedure Run;", "implementation", "uses Crt;",
        "function Check(N: Integer): Boolean; forward;",
    ]);
}
