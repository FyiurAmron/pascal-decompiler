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
        read_entries, read_layout, read_relocations, read_symbols, read_units, unit_name,
        unpack_offset, LayoutError, TpuVersion,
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
    assert!(matches!(read_layout(&data[..5], version), Err(LayoutError::Truncated { offset: 4, .. })));
    assert!(!read_entries(data, &layout, version).unwrap().is_empty());
    let symbols = read_symbols(data, layout.header["hashtable"]).unwrap();
    assert!(symbols.iter().any(|(_, kind, _, _)| *kind == 0x52));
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
