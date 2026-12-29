#![cfg(not(feature = "python"))]

#[test]
fn version_specific_glue_shapes() {
    use tpdecomp_rs::exe::{decode_main, split_main};
    use tpdecomp_rs::mz::parse_mz_bytes;

    let decode = |raw| decode_main(&parse_mz_bytes(raw).unwrap());
    let normal = decode(include_bytes!("fixtures/tp70/ASM1.EXE").as_slice());
    let split = split_main(&normal.instructions, true).unwrap();
    assert_eq!(split.body.start, 5);
    let epilogue = &normal.instructions[split.body.end..];
    let lines: Vec<_> = epilogue.iter().map(|insn| insn.text()).collect();
    assert_eq!(lines, ["pop bp".into(), "xor ax, ax".into(), epilogue[2].text()]);

    let no_check = decode(include_bytes!("fixtures/tp70/NOSC.EXE"));
    assert_eq!(split_main(&no_check.instructions, true).unwrap().body.start, 3);
    let older = decode(include_bytes!("fixtures/tp55/ASM1.EXE"));
    let split = split_main(&older.instructions, false).unwrap();
    assert_eq!(split.body.start, 3);
    let lines: Vec<_> = older.instructions[split.body.end..].iter().take(3).map(|insn| insn.text()).collect();
    assert_eq!(lines, ["mov sp, bp", "pop bp", "xor ax, ax"]);
}

/// The main program of a TP 5.x executable, as `--only-main` writes it.
fn main_5x(raw: &[u8], path: &std::path::Path, _comments: bool) -> Result<String, String> {
    tpdecomp_rs::exe_bundle::reconstruct_exe_main(raw, path, std::path::Path::new(env!("CARGO_MANIFEST_DIR")), None, &mut |_| {})
}

#[test]
fn dialects() {
    use std::path::Path;
    use tpdecomp_rs::main_text::reconstruct_main_70;

    let name = Path::new("ASM1.EXE");
    let newer = reconstruct_main_70(include_bytes!("fixtures/tp70/ASM1.EXE"), name, true).unwrap();
    assert!(newer.contains("  asm\n"));
    let older = main_5x(include_bytes!("fixtures/tp55/ASM1.EXE"), name, true).unwrap();
    assert!(older.contains("inline("));
    assert!(older.contains("$B8/$01/$00"));
    assert!(!older.replace("Asm1", "").contains("asm"));
}

#[test]
fn helper_shapes_survive_small_fixtures() {
    use tpdecomp_rs::helpers::shape_offsets;

    let shapes = shape_offsets(include_bytes!("fixtures/tp70/HELLO.EXE"));
    for helper in ["file_assign", "file_open_reset", "file_open_rewrite",
        "text_write_str", "text_writeln", "io_check"] {
        assert!(shapes.values().any(|shape| shape.name == helper), "{helper}");
    }
}

#[test]
fn tpu_repoint_init() {
    use tpdecomp_rs::tpu_layout::{read_tpu, repoint_init, TpuVersion};

    let raw = include_bytes!("fixtures/tp70/UNIT2.TPU");
    let parsed = read_tpu(raw, TpuVersion::Tp70).unwrap();
    assert!(parsed.code.entries[0].block.is_none());
    let target = parsed.code_symbols.procs.iter().find(|proc| proc.name == "B").unwrap();
    let patched = repoint_init(raw, "B").unwrap();
    assert_eq!(patched.len(), raw.len());
    let again = read_tpu(&patched, TpuVersion::Tp70).unwrap();
    assert_eq!(again.code.entries[0].block, again.code.entries[target.entry as usize].block);
    assert_eq!(again.code.entries[0].offset, again.code.entries[target.entry as usize].offset);
    assert!(repoint_init(raw, "Missing").is_none());
    assert!(repoint_init(&patched, "B").is_none());
    assert!(repoint_init(b"not a tpu", "B").is_none());
}

#[test]
fn word_const_assign_battery() {
    use tpdecomp_rs::s1a::word_const_assign;
    use tpdecomp_rs::s6::MInsn;
    use tpdecomp_rs::x86_ids::{X86_INS_ADD, X86_INS_MOV, X86_INS_XOR};

    let assert_case = |raw: Vec<u8>, mnemonic: &str, id, reloc, expected| {
        let insn = MInsn {
            addr: 0, raw, mnemonic: mnemonic.into(), op_str: String::new(),
            reloc, branch_target: None, far_call: None, id, original: None,
        };
        assert_eq!(word_const_assign(&insn), expected, "{insn:?}");
    };
    if let Some(path) = std::env::var_os("TPDECOMP_TEST_NATIVE_ORACLE") {
        type Case = (Vec<u8>, String, i64, bool, Option<(i64, i64)>);
        let cases: Vec<Case> = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(cases.len(), 12);
        for (raw, mnemonic, id, reloc, expected) in cases {
            assert_case(raw, &mnemonic, id, reloc, expected);
        }
        return;
    }

    for (raw, mnemonic, id, reloc, expected) in [
        (b"\xc7\x06\x50\x00\x05\x00".as_slice(), "mov", X86_INS_MOV, false, Some((0x50, 5))),
        (b"\xc7\x06\x00\x00\x00\x00", "mov", X86_INS_MOV, false, Some((0, 0))),
        (b"\xc7\x06\xff\xff\xff\xff", "mov", X86_INS_MOV, false, Some((0xffff, 0xffff))),
        (b"\xc7\x06\x50\x00\x05\x00", "mov", X86_INS_MOV, true, None),
        (b"\xc7\x06\x50\x00\x05\x00", "add", X86_INS_ADD, false, None),
        (b"", "mov", X86_INS_MOV, false, None),
        (b"\xc7", "mov", X86_INS_MOV, false, None),
        (b"\xc7\x06\x50", "mov", X86_INS_MOV, false, None),
        (b"\xc7\x06\x50\x00\x05\x00\x90", "mov", X86_INS_MOV, false, None),
        (b"\xc6\x06\x50\x00\x05", "mov", X86_INS_MOV, false, None),
        (b"\x89\x46\xfe", "mov", X86_INS_MOV, false, None),
        (b"\x31\xc0", "xor", X86_INS_XOR, false, None),
    ] {
        assert_case(raw.to_vec(), mnemonic, id, reloc, expected);
    }
}

#[test]
fn decodes_a_near_call_target() {
    use tpdecomp_rs::s6;

    let code = s6::disassemble_rs(&[0xe8, 0x01, 0x00, 0x90, 0xc3], 0, &Default::default());
    assert_eq!(code[0].branch_target, Some(4));
    assert_eq!(code[2].text(), "ret");
}

#[test]
fn s6_buffers_match() {
    use tpdecomp_rs::s6::disassemble_rs;

    #[path = "native_corpus/live_decode.rs"]
    mod live_decode;
    if live_decode::check(18, true) {
        return;
    }

    let fixture = include_str!("fixtures/s6-buffers.txt");
    let (_, cases) = fixture.split_once("\n@").unwrap();
    let cases = cases.split("\n@").collect::<Vec<_>>();
    assert_eq!(cases.len(), 18);
    for case in cases {
        let mut lines = case.lines();
        let header = lines.next().unwrap();
        let mut inputs = header.split_whitespace();
        let base = i64::from_str_radix(inputs.next().unwrap(), 16).unwrap();
        let code = inputs.next().unwrap();
        let bytes = if code == "-" { "" } else { code };
        assert_eq!(bytes.len() % 2, 0);
        let bytes = (0..bytes.len()).step_by(2)
            .map(|start| u8::from_str_radix(&bytes[start..start + 2], 16).unwrap())
            .collect::<Vec<_>>();
        let relocs = inputs.map(|offset| offset.parse().unwrap()).collect();
        let actual = disassemble_rs(&bytes, base, &relocs).iter().map(|insn| {
            let raw = insn.raw.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
            let branch = insn.branch_target.map_or_else(|| "-".into(), |target| target.to_string());
            let far = insn.far_call.map_or_else(|| "-".into(), |(seg, off)| format!("{seg},{off}"));
            format!("{}|{raw}|{}|{}|{}|{branch}|{far}|{}",
                insn.addr, insn.mnemonic, insn.op_str, u8::from(insn.reloc), insn.id)
        }).collect::<Vec<_>>();
        assert_eq!(actual, lines.collect::<Vec<_>>(), "{header}");
    }
}

#[test]
fn rejects_a_truncated_mz_header() {
    use tpdecomp_rs::mz;

    assert!(matches!(
        mz::parse_mz_bytes(b"MZ"),
        Err(mz::MzError::Truncated { .. })
    ));
}

#[test]
fn resolves_a_map_public() {
    use tpdecomp_rs::mapfile;

    let map = mapfile::parse_map_text(
        "00000H 0000FH 00010H Main CODE\r\nPublics by Value\r\n0000:0003 Entry\r\n",
    )
    .unwrap();
    assert_eq!(map.resolve(0, 3), Some(("Main".into(), "Entry".into())));
}

#[test]
fn ledger_pairs_duplicate_names_in_map_order() {
    use tpdecomp_rs::ledger::{build_ledger, LedgerFile};
    use tpdecomp_rs::mapfile::parse_map_text;
    use tpdecomp_rs::mz::parse_mz_bytes;

    let image = parse_mz_bytes(include_bytes!("fixtures/tp70/EMPTY.EXE")).unwrap();
    let bundle = [("P.PAS".into(), LedgerFile::Source("program P;\nbegin end.\n".into()))].into();
    let rows = ["00000H 0001FH 00020H P CODE\n", "00020H 005BFH 005A0H p CODE\n"];
    for (first, second) in [(0, 1), (1, 0)] {
        let map = parse_map_text(&format!("{}{}", rows[first], rows[second])).unwrap();
        let result = build_ledger(&image, &image, &bundle, map.segments, map.empty).unwrap();
        assert_eq!(result[0].linked_para, Some(first as i64 * 2));
        assert_eq!(result[0].content_diffs == Some(0), first == 0);
    }
}

#[test]
fn parse_map_keeps_zero_length_code_segments() {
    use tpdecomp_rs::mapfile::parse_map_text;

    let text = concat!(
        "\n Start  Stop   Length Name               Class\n\n",
        " 1BAE0H 1CDCFH 012F0H TPD1BAE            CODE\n",
        " 1CDD0H 1CDD0H 00000H TPDLOW             CODE\n",
        " 1CDD0H 1E0BEH 012EFH System             CODE\n",
        "\n  Address         Publics by Value\n\n",
        " 1CDD:0088       SelectorInc\n",
    );
    let map = parse_map_text(text).unwrap();
    assert_eq!(map.segments, [(0x1BAE, "TPD1BAE".to_owned()), (0x1CDD, "System".to_owned())].into());
    assert_eq!(map.empty, [("tpdlow".into(), 0x1CDD)].into());
    assert_eq!(map.publics, [((0x1CDD, 0x88), "SelectorInc".into())].into());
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
fn entry_renames_unique_link_wide() {
    use tpdecomp_rs::bundle_plan::entry_renames;

    let collisions = [
        (2, [(0, "P0000".into())].into_iter().collect()),
        (4, [(0, "P0000".into())].into_iter().collect()),
    ].into_iter().collect();
    let expected = indexmap::IndexMap::from([((4, "P0000".to_owned()), "P0000_U0004".to_owned())]);
    for order in [[2, 4], [4, 2]] {
        assert_eq!(entry_renames(&order, &collisions, &Default::default()), expected);
    }
    let distinct = [
        (2, [(0, "P0000".into())].into_iter().collect()),
        (4, [(1, "P0001".into())].into_iter().collect()),
    ].into_iter().collect();
    assert!(entry_renames(&[2, 4], &distinct, &Default::default()).is_empty());
}

#[test]
fn startup_uses_order_adopts_upward_chain() {
    use tpdecomp_rs::bundle_plan::startup_uses_order;

    let units = [0x300, 0x200, 0x100].into_iter().map(|paragraph| {
        (paragraph, (format!("TPD{paragraph:04X}"), format!("TPDR{paragraph:04X}")))
    }).collect();
    let dependencies = [(0x300, [].into()), (0x200, [0x300].into()), (0x100, [0x200].into())]
        .into_iter().collect();
    assert_eq!(startup_uses_order(&[0x200], &units, &Default::default(),
        &dependencies, &Default::default()), Some(vec![0x300, 0x200, 0x100]));
}

#[test]
fn startup_uses_order_adopts_independent_units() {
    use tpdecomp_rs::bundle_plan::startup_uses_order;

    let units = [
        (0xB0, ("TPD00B0".into(), "TPDR00B0".into())),
        (0x4E, ("Crt".into(), "TPDR004E".into())),
        (0x03, ("TPD0003".into(), "TPDR0003".into())),
    ].into_iter().collect();
    let dependencies = [(0xB0, [].into()), (0x4E, [].into()), (0x03, [].into())].into_iter().collect();
    assert_eq!(startup_uses_order(&[0x4E], &units, &Default::default(),
        &dependencies, &Default::default()), Some(vec![0xB0, 0x4E, 0x03]));
}

#[test]
fn startup_uses_order_declines_spurious_placed_edge() {
    use tpdecomp_rs::bundle_plan::startup_uses_order;

    let units = [0x300, 0x200, 0x100].into_iter().map(|paragraph| {
        (paragraph, (format!("TPD{paragraph:04X}"), format!("TPDR{paragraph:04X}")))
    }).collect();
    let dependencies = [(0x300, [0x100].into()), (0x200, [].into()), (0x100, [].into())]
        .into_iter().collect();
    assert!(startup_uses_order(&[0x300, 0x100], &units, &Default::default(),
        &dependencies, &Default::default()).is_none());
}

#[test]
fn startup_uses_order_declines_impl_cycle() {
    use tpdecomp_rs::bundle_plan::startup_uses_order;

    let units = [0x200, 0x100].into_iter().map(|paragraph| {
        (paragraph, (format!("TPD{paragraph:04X}"), format!("TPDR{paragraph:04X}")))
    }).collect();
    let dependencies = [(0x200, [0x100].into()), (0x100, [0x200].into())].into_iter().collect();
    let implementation = [(0x200, [0x100].into())].into_iter().collect();
    assert!(startup_uses_order(&[], &units, &Default::default(),
        &dependencies, &implementation).is_none());
}

#[test]
fn startup_uses_order_declines_unmapped_init() {
    use tpdecomp_rs::bundle_plan::{startup_init_order, startup_uses_order};
    use tpdecomp_rs::s6::disassemble_rs;

    let units = [0x200, 0x100].into_iter().map(|paragraph| {
        (paragraph, (format!("TPD{paragraph:04X}"), format!("TPDR{paragraph:04X}")))
    }).collect();
    let dependencies = [(0x200, [].into()), (0x100, [].into())].into_iter().collect();
    let code = b"\x9a\x0d\x00\x00\x04\x9a\x0d\x00\x00\x03\x55\x89\xe5";
    let prologue = disassemble_rs(code, 0x100, &[0x103, 0x108].into());
    let inits = startup_init_order(&prologue, 0x400).unwrap();
    assert_eq!(inits, [0x300]);
    assert!(startup_uses_order(&inits, &units, &Default::default(),
        &dependencies, &Default::default()).is_none());
}

#[test]
fn unit_base_alias_renames_unreferenced_entry() {
    use tpdecomp_rs::bundle_plan::alias_unit_base_publics;

    let src = concat!("unit U1;\ninterface\nprocedure P0001;\nprocedure P0002;\n",
        "implementation\nprocedure P0001;\nbegin\nend;\n",
        "procedure P0002;\nbegin\nend;\nend.\n");
    let entries = [(0x100, [(1, "P0001".into()), (2, "P0002".into())].into())].into();
    let units = [(0x100, ("U1".into(), "TPDRU1".into()))].into();
    let targets = [(0x200, [(0, "TPDRU1".into())].into())].into();
    let run = |text: &str, additional: Option<&str>, rewrite| {
        let mut sources = indexmap::IndexMap::from([("U1.PAS".into(), src.into())]);
        if let Some(additional) = additional {
            sources.insert("U2.PAS".into(), additional.into());
        }
        let mut main = text.to_owned();
        let aliases = alias_unit_base_publics(&mut sources, &mut main, &[0x100].into(),
            &entries, &units, &targets, rewrite);
        (aliases, main, sources)
    };

    let main = "program M;\nuses U1;\nbegin\n{ P0001 is free }\nP0002;\nend.\n";
    let (aliases, output, sources) = run(main, None, false);
    assert_eq!(aliases, [(0x100, "P0001".into(), "TPDRU1".into())]);
    assert!(sources["U1.PAS"].contains("procedure TPDRU1;"));
    assert!(!sources["U1.PAS"].contains("P0001"));
    assert_eq!(output, main);

    let (aliases, _, sources) = run("program M;\nuses U1;\nbegin\nP0001;\nP0002;\nend.\n", None, false);
    assert!(aliases.is_empty());
    assert_eq!(sources["U1.PAS"], src);

    let guest = "unit U2;\ninterface\nuses U1;\nimplementation\nprocedure Q;\nbegin\nU1.P0002;\nend;\nend.\n";
    let (aliases, _, sources) = run("program M;\nuses U1;\nbegin\nP0001;\nend.\n", Some(guest), true);
    assert_eq!(aliases, [(0x100, "P0002".into(), "TPDRU1".into())]);
    assert!(sources["U2.PAS"].contains("U1.TPDRU1;"));
}

#[test]
fn partitions_bundle_data_from_native_unit_references() {
    use tpdecomp_rs::bundle_data::{partition_variables, variable_symbols};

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
    use std::path::Path;
    use tpdecomp_rs::bundle_data::{plan_bundle_variables, variable_symbols};
    use tpdecomp_rs::data_layout::GlobalLayouts;
    use tpdecomp_rs::exe::decode_main;
    use tpdecomp_rs::main_text::{reconstruct_main_70, reconstruct_main_70_with_bundle,
        MainBundleGlobals, MainBundleSymbols};
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::s5::LayoutFlags;

    let name = Path::new("HELLO.EXE");
    let tp55 = main_5x(include_bytes!("fixtures/tp55/HELLO.EXE"), name, true).unwrap();
    let raw = include_bytes!("fixtures/tp70/HELLO.EXE");
    let tp70 = reconstruct_main_70(raw, name, true).unwrap();
    assert!(tp55.contains("program Hello;"));
    assert!(tp55.contains("  WriteLn('Hi');"));
    assert!(tp70.contains("program Hello;"));
    assert!(tp70.lines().any(|line| line.contains("WriteLn(") && line.contains("'Hi'")));
    let image = parse_mz_bytes(raw).unwrap();
    let main = decode_main(&image);
    let data = image.reloc_targets().into_iter().max().unwrap();
    let plan = plan_bundle_variables(&image, &main, data, &[], &Default::default(),
        &Default::default(), &Default::default(),
        &LayoutFlags { conservative_bytes: false, scalar_bytes: true, scalar_run_max: 32, runtime_evidence: true },
    ).unwrap().unwrap();
    let files: std::collections::HashSet<_> = plan.system_files.map(|(input, output)| [input, output]).unwrap().into();
    let declarations = plan.declarations(&files, GlobalLayouts {
        pointers: &Default::default(), tables: &Default::default(), records: &Default::default(),
        record_bases: &Default::default(), overlays: &Default::default(),
    }, true).unwrap();
    let prepared = MainBundleSymbols {
        globals: Some(MainBundleGlobals {
            variables: variable_symbols(&plan.items, |_, _| String::new()),
            types: Vec::new(),
            fields: declarations.main.unwrap().fields,
            standard_files: files,
        }),
        ..Default::default()
    };
    assert_eq!(reconstruct_main_70_with_bundle(raw, name, true, None, &prepared).unwrap(), tp70);
}

#[test]
fn hello_keeps_only_user_visible_code_tp55() {
    check_hello_keeps_only_user_visible_code(include_bytes!("fixtures/tp55/HELLO.EXE"), false);
}

#[test]
fn hello_keeps_only_user_visible_code_tp70() {
    check_hello_keeps_only_user_visible_code(include_bytes!("fixtures/tp70/HELLO.EXE"), true);
}

fn check_hello_keeps_only_user_visible_code(data: &[u8], tp70: bool) {
    use std::path::Path;
    use tpdecomp_rs::exe::{decode_main, split_main};
    use tpdecomp_rs::main_text::reconstruct_main_70;
    use tpdecomp_rs::mz::parse_mz_bytes;

    let main = decode_main(&parse_mz_bytes(data).unwrap());
    let split = split_main(&main.instructions, tp70).unwrap();
    let body = &main.instructions[split.body];
    assert_eq!(body.iter().filter(|insn| insn.text().starts_with("lcall")).count(), 3);
    assert!(body.iter().all(|insn| !matches!(insn.text().as_str(), "push bp" | "pop bp")));
    let path = Path::new("HELLO.EXE");
    let source = if tp70 { reconstruct_main_70(data, path, true) } else { main_5x(data, path, true) };
    assert!(source.unwrap().contains("  WriteLn('Hi');"));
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
fn elide_begin_end_same_line_join() {
    use tpdecomp_rs::s4::{elide_begin_end, MirrorLine};

    let statement = |text: &str, nbytes| MirrorLine {
        text: text.into(), stmt: true, nbytes, ..MirrorLine::default()
    };
    let lines = elide_begin_end(vec![
        statement("  if A then begin", 7), statement("    B := 1;", 9), statement("  end;", 0),
    ], true);
    assert_eq!(lines.iter().map(|line| line.text.as_str()).collect::<Vec<_>>(), ["  if A then B := 1;"]);
    assert_eq!(lines[0].nbytes, 16);
    assert!(lines[0].extra_cost > 0.0);
    let long = format!("    WriteLn('{}');", "x".repeat(120));
    let lines = elide_begin_end(vec![
        statement("  if A then begin", 0), statement(&long, 0), statement("  end;", 0),
    ], true);
    assert_eq!(lines.iter().map(|line| line.text.as_str()).collect::<Vec<_>>(), ["  if A then", &long]);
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
fn keeps_a_parameterized_return_when_targeted() {
    use tpdecomp_rs::exe::pre_entry_return_width;

    let ret = [0xC2, 4, 0];
    assert_eq!(pre_entry_return_width(&ret, 3, &Default::default(), &[3].into()), 3);
    assert_eq!(pre_entry_return_width(&ret, 3, &[2].into(), &[3].into()), 0);
}

#[test]
fn recover_params_word_and_declines() {
    use tpdecomp_rs::param_recovery::recover_parameters;
    use tpdecomp_rs::s6::disassemble_rs;

    let recover = |body: &[_], ret_bytes, pushes: &[_]| {
        recover_parameters(body, ret_bytes, false, pushes,
            &Default::default(), &Default::default(), &[])
    };
    let word = disassemble_rs(b"\x8b\x46\x04", 0, &Default::default());
    let (slots, _) = recover(&word, 2, &[2]).unwrap();
    assert_eq!(slots.len(), 1);
    assert_eq!((slots[0].offset, slots[0].size, slots[0].typename.as_str()), (4, 2, "Word"));
    let (slots, reason) = recover(&[], 2, &[]).unwrap();
    assert_eq!(slots.iter().map(|slot| slot.typename.as_str()).collect::<Vec<_>>(), ["Word"]);
    assert_eq!(reason, "unused@4");
    assert_eq!(recover(&[], 4, &[]).unwrap_err(), "unaccessed slot at +4");
    let mut opaque = word.clone();
    opaque[0].op_str = "ax, dword ptr [bp + 4]".into();
    let reason = recover(&opaque, 4, &[4]).unwrap_err();
    assert!(reason.contains("opaque") || reason.contains("far slot"), "{reason}");
    assert!(recover(&word, 2, &[4]).unwrap_err().contains("pushes 4"));
}

#[test]
fn call_push_total_counts_across_computes() {
    use tpdecomp_rs::s3::call_push_total;
    use tpdecomp_rs::s6::disassemble_rs;

    let near = disassemble_rs(b"\xf7\x26\x00\x00\x50\xbf\x00\x00\x1e\x57\xe8\x00\x00", 0, &Default::default());
    assert_eq!(call_push_total(&near[..5], false), 6);
    let far = disassemble_rs(b"\xb8\x04\x00\x50\x0e\xe8\x00\x00", 0, &Default::default());
    assert_eq!(call_push_total(&far[..3], true), 2);
    assert_eq!(call_push_total(&far[..3], false), 4);
}

#[test]
fn call_push_total_stops_at_frame_head() {
    use tpdecomp_rs::s3::call_push_total;
    use tpdecomp_rs::s6::disassemble_rs;

    let code = disassemble_rs(b"\x55\x89\xe5\x6a\x00\x0e\x57\x55\xe8\x00\x00", 0, &Default::default());
    assert_eq!(call_push_total(&code[..6], false), 8);
}

#[test]
fn recovers_parameters_from_an_enter_framed_near_procedure() {
    use tpdecomp_rs::exe::pre_entry_layout;
    use tpdecomp_rs::pre_entry_text::{
        piece_entries, recover_pre_entry_params, scan_pre_entry_spans, splice_pre_entry_spans,
    };
    use tpdecomp_rs::s4::MirrorLine;
    use tpdecomp_rs::s6::disassemble_rs;

    // enter 0,0; mov ax,[bp+4]; leave; ret 2
    let near = [0xC8, 0, 0, 0, 0x8B, 0x46, 4, 0xC9, 0xC2, 2, 0];
    let relocs = Default::default();
    let layout = pre_entry_layout(&near, &relocs);
    // push ax; call 0
    let caller = disassemble_rs(&[0x50, 0xE8, 0xF1, 0xFF], 11, &relocs);
    let recovered = recover_pre_entry_params(
        &near, &layout, &relocs, &Default::default(), &Default::default(), &caller,
    );
    let (slots, popped) = &recovered[&0];
    assert_eq!(*popped, 2);
    assert_eq!(slots.len(), 1);
    assert_eq!((slots[0].offset, slots[0].size), (4, 2));
    assert_eq!(slots[0].typename, "Word");

    let scan = scan_pre_entry_spans(
        &near, &layout, &relocs, &caller, Default::default(), &Default::default(), false,
    );
    assert!(scan.rejected.is_empty(), "{:?}", scan.rejected);
    assert_eq!(scan.candidates.len(), 1);
    let candidate = &scan.candidates[0];
    assert_eq!((candidate.run_start, candidate.start, candidate.end), (0, 0, 11));
    assert!(candidate.shell.is_some());
    let mut groups = vec![disassemble_rs(&near, 0, &relocs).into_iter().map(|insn| MirrorLine {
        text: insn.text(), span: Some((insn.addr, insn.end())), nbytes: insn.raw.len() as i64,
        insn: Some(insn), ..MirrorLine::default()
    }).collect()];
    let (mut entries, mut starts) = piece_entries(&groups);
    let splice = splice_pre_entry_spans(
        &near, &mut groups, &mut entries, &scan.candidates, &[0].into(), &mut starts,
    );
    assert_eq!(splice.applied, [0].into());
    assert_eq!(splice.headers[&0].0, "(A0: Word)");
    assert_eq!(splice.bases[&0], 0);
    let body_spans: Vec<_> = groups[0].iter().filter_map(|line| line.span).collect();
    assert_eq!(body_spans, [(4, 7)]);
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
    use tpdecomp_rs::pre_entry_text::{bind_pre_entry_calls, piece_entries};
    use tpdecomp_rs::s4::MirrorLine;
    use tpdecomp_rs::s6::disassemble_rs;

    let mut pieces = [vec![
        MirrorLine { span: Some((0, 2)), ..MirrorLine::default() },
        MirrorLine { span: Some((2, 3)), stmt: true, ..MirrorLine::default() },
        MirrorLine { span: Some((3, 4)), stmt: true, ..MirrorLine::default() },
    ]];
    let (entries, starts) = piece_entries(&pieces);
    assert_eq!(entries, [(0, 0), (2, 0)].into());
    assert_eq!(starts, [(0, 0)].into());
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

    let input = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tp70/UNIT3.TPU");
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

    let first = include_bytes!("fixtures/tp70/UNIT1.TPU");
    let second = include_bytes!("fixtures/tp70/UNIT3.TPU");
    let library = [first.as_slice(), second.as_slice()].concat();
    let units = split_library(&library).unwrap();
    assert_eq!(units.len(), 2);
    assert_eq!((units[0].offset, units[0].bytes), (0, first.as_slice()));
    assert_eq!((units[1].offset, units[1].bytes), (first.len(), second.as_slice()));
    assert!(split_library(b"TPUQ").is_err());
}

#[test]
fn extract_tpl_units_splits_library() {
    use std::path::Path;
    use tpdecomp_rs::tpu_layout::{read_tpu, split_library, TpuVersion};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let data = match std::fs::read(root.join("tools/tp701/TURBO.TPL")) {
        Ok(data) => data,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => panic!("cannot read TP 7.01 TURBO.TPL: {error}"),
    };
    let units = split_library(&data).unwrap();
    assert_eq!(units.iter().map(|unit| (unit.name.as_str(), unit.offset)).collect::<Vec<_>>(),
        [("System", 0), ("Overlay", 0x82E0), ("Crt", 0x9210), ("Dos", 0xA2C0), ("Printer", 0xBB70)]);
    assert_eq!(units.iter().map(|unit| unit.bytes.len()).collect::<Vec<_>>(),
        [33504, 3888, 4272, 6320, 480]);
    for unit in units {
        assert_eq!(read_tpu(unit.bytes, TpuVersion::Tp70).unwrap().code.name, unit.name);
        let expected = root.join("corpus/TP701/TURBO.TPL").join(format!("{}.TPU", unit.name.to_ascii_uppercase()));
        assert_eq!(unit.bytes, std::fs::read(expected).unwrap(), "{}", unit.name);
    }
}

#[test]
fn extract_tpl_units_rejects_non_library() {
    use tpdecomp_rs::tpu_layout::split_library;

    let error = split_library(&b"not a library".repeat(100)).err().expect("expected a library error");
    assert!(error.contains("no unit image"), "{error}");
}

#[test]
fn extract_single_tpu_input() {
    use tpdecomp_rs::tpu_layout::split_library;

    let data = include_bytes!("fixtures/tp70/UNIT1.TPU");
    let units = split_library(data).unwrap();
    assert_eq!(units.len(), 1);
    assert_eq!((units[0].name.as_str(), units[0].offset, units[0].bytes), ("Unit1", 0, data.as_slice()));
}

#[test]
fn renders_tp55_and_tp70_unit_declarations_without_python() {
    use std::path::Path;
    use tpdecomp_rs::tpu_layout::{read_tpu, TpuVersion};
    use tpdecomp_rs::tpu_source::{reconstruct_tpu, tpu_declarations};

    for (data, version, compact, expected) in [
        (include_bytes!("fixtures/tp55/UNIT3.TPU").as_slice(), TpuVersion::Tp55, true,
            vec!["unit UNIT3;", "interface", "var GV: array[0..1] of Byte;", "procedure NOP;",
                 "{ 2 symbol record(s) unrecovered }"]),
        (include_bytes!("fixtures/tp70/UNIT3.TPU").as_slice(), TpuVersion::Tp70, false,
            vec!["unit Unit3;", "interface", "var", "  GV: Word;", "procedure Nop;"]),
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
        for declaration in declarations.interface.iter().chain(&declarations.implementation_data) {
            assert!(source.lines().any(|line| line.trim() == declaration.trim()));
        }
        assert_eq!(source.lines().last(), Some("end."));
    }
}

#[test]
fn unit_constants_extracted_tp55() {
    use tpdecomp_rs::tpu_layout::{read_tpu, TpuVersion};

    let unit = read_tpu(include_bytes!("fixtures/tp55/UNIT3.TPU"), TpuVersion::Tp55).unwrap();
    assert_eq!(unit.constants, [1, 2, 3, 4]);
}

#[test]
fn unit_constants_extracted_tp70() {
    use tpdecomp_rs::tpu_layout::{read_tpu, TpuVersion};

    let unit = read_tpu(include_bytes!("fixtures/tp70/UNIT3.TPU"), TpuVersion::Tp70).unwrap();
    assert_eq!(unit.constants, [1, 2, 3, 4]);
}

fn check_unit_data_declarations(data: &[u8], version: tpdecomp_rs::tpu_layout::TpuVersion, gv: &str) {
    use std::path::Path;
    use tpdecomp_rs::tpu_layout::read_tpu;
    use tpdecomp_rs::tpu_source::reconstruct_tpu;

    let unit = read_tpu(data, version).unwrap();
    let variables = unit.data_symbols.var_blocks.iter().map(|block| {
        (block.name.to_ascii_lowercase(), block.size, block.in_interface)
    }).collect::<Vec<_>>();
    assert_eq!(variables, [("gv".into(), 2, true)]);
    let constants = unit.data_symbols.const_blocks.iter().map(|block| {
        (block.name.to_ascii_lowercase(), block.data.as_slice())
    }).collect::<Vec<_>>();
    assert_eq!(constants, [("tc".into(), &[1, 2, 3, 4][..])]);
    let source = reconstruct_tpu(
        Path::new(env!("CARGO_MANIFEST_DIR")), data, Path::new("UNIT3.TPU"),
        &Default::default(), &Default::default(),
    ).unwrap().to_ascii_lowercase();
    assert!(source.contains(gv));
    assert!(source.contains("tc: array[0..3] of byte = (1,2,3,4);"));
}

#[test]
fn unit_data_declarations_tp55() {
    check_unit_data_declarations(include_bytes!("fixtures/tp55/UNIT3.TPU"),
        tpdecomp_rs::tpu_layout::TpuVersion::Tp55, "gv: array[0..1] of byte;");
}

#[test]
fn unit_data_declarations_tp70() {
    check_unit_data_declarations(include_bytes!("fixtures/tp70/UNIT3.TPU"),
        tpdecomp_rs::tpu_layout::TpuVersion::Tp70, "gv: word;");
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
fn trivial_call_rejects_extra_args() {
    use tpdecomp_rs::{s1b, s1b_drive, s6};

    let entries = [(0xD57, [(0x3E2F, "P3E2F".into())].into_iter().collect())]
        .into_iter().collect::<indexmap::IndexMap<_, _>>();
    for (body, relocation, expected) in [
        (b"\xb8\x1d\x00\x50\xb0\x00\x50\x9a\x2f\x3e\x57\x0d".as_slice(),
            10, &[][..]),
        (b"\xb0\x00\x50\x9a\x2f\x3e\x57\x0d", 6, &[vec!["  P3E2F(0);"]][..]),
    ] {
        let instructions = s6::disassemble_rs(body, 0, &[relocation].into());
        let context = s1b::SpanCtx {
            entries: entries.clone().into(),
            own_entries: entries.clone().into(),
            paragraph: 0xCFB,
            body_end: body.len() as i64,
            frame_ws: vec![0],
            ..Default::default()
        };
        let mut engine = s1b::Engine::new(instructions, context, false);
        assert!(s1b_drive::shapes(&mut engine, false));
        let statements = engine.found.flats.values().map(|(_, text)| {
            text.iter().map(String::as_str).collect::<Vec<_>>()
        }).collect::<Vec<_>>();
        assert_eq!(statements, expected);
    }
}

#[test]
fn linked_random_argument_publishes_only_the_committed_target() {
    use tpdecomp_rs::model::{HelperMirror, ParamSlotMirror};
    use tpdecomp_rs::{s1b, s1b_drive, s6};

    // mov ax,5; push ax; call System.Random; push ax; call Invoke
    let body = b"\xb8\x05\0\x50\x9a\x20\0\x10\0\x50\x9a\0\0\x0c\0";
    let target = (12, 0);
    for (words, shadowed) in [(0, false), (1, false), (1, true)] {
        let instructions = s6::disassemble_rs(body, 0, &[7, 13].into());
        let mut ctx = s1b::SpanCtx {
            paragraph: 6, body_end: body.len() as i64, system_seg: Some(16),
            frame_ws: vec![0], rtl_safe: true,
            far_arity: Some([(target, words)].into()),
            ..Default::default()
        };
        ctx.helpers.insert(0x20, HelperMirror {
            name: "random_limit".into(), pops: 2, framed: false, note: String::new(),
        });
        ctx.entries.insert(12, [(0, "Invoke".into())].into());
        ctx.code_units.insert(12, ("UnitA".into(), "BaseA".into()));
        if shadowed {
            ctx.spans.push(0x20);
            ctx.entries.insert(6, [(0x20, "INVOKE".into())].into());
        }
        ctx.own_entries = ctx.entries.clone();
        if words == 1 {
            ctx.cross_slots.insert(target, vec![ParamSlotMirror {
                offset: 6, size: 2, is_var: false, typename: "Word".into(),
                capacity: None, is_link: false, is_result: false,
            }]);
            ctx.cross_names.insert(target, "UnitA.Invoke".into());
        }
        let mut engine = s1b::Engine::new(instructions, ctx, false);
        assert!(s1b_drive::shapes(&mut engine, false));
        if words == 1 {
            let qualifier = if shadowed { "UnitA." } else { "" };
            assert_eq!(engine.found.flats[&0].1, [format!("  {qualifier}Invoke(Random(5));")]);
            assert_eq!(engine.found.crossed, [target].into());
        } else {
            assert!(!engine.found.flats.contains_key(&0));
            assert!(engine.found.crossed.is_empty());
        }
    }
}

#[test]
fn linked_expression_calls_keep_their_parked_formals() {
    use tpdecomp_rs::model::{HelperMirror, ParamSlotMirror};
    use tpdecomp_rs::{s1b, s1b_drive, s6};

    let target = (12, 0);
    let slot = |offset, size, kind: &str| ParamSlotMirror {
        offset, size, is_var: false, typename: kind.into(),
        capacity: None, is_link: false, is_result: false,
    };
    let word = slot(6, 2, "Word");
    // See test_s1b_rows.py's real_trunc_callarg and native_local_shapes.rs's
    // str_chain_arg_call_shapes. End each expression in a cross-unit call.
    let trunc = b"\xa1\0\x02\x99\x9a\x14\x01\x10\0\x9a\x18\x01\x10\0\x50";
    let chain = b"\x8d\xbe\0\xff\x16\x57\xbf\xb0\x01\x1e\x57\x9a\x6a\x0a\x10\0\
                  \xbf\x42\x01\x1e\x57\x9a\xe9\x0a\x10\0";
    let mixed = [chain.as_slice(), b"\xb8\x05\0\x50"].concat();
    for (expr, slots, expected) in [
        (trunc.as_slice(), vec![word.clone()], "  Invoke(Trunc(I));"),
        (chain.as_slice(), vec![slot(6, 4, "string")], "  Invoke(S + T);"),
        (mixed.as_slice(), vec![slot(8, 4, "string"), word], "  Invoke(S + T, 5);"),
    ] {
        let body = [expr, b"\x9a\0\0\x0c\0"].concat();
        let relocs = body.iter().enumerate().filter(|(_, byte)| **byte == 0x9a)
            .map(|(index, _)| index as i64 + 3).collect();
        let instructions = s6::disassemble_rs(&body, 0, &relocs);
        let mut ctx = s1b::SpanCtx {
            paragraph: 6, body_end: body.len() as i64, system_seg: Some(16),
            frame_ws: vec![0], rtl_safe: true, allow_temps: true, sub_sp: 256,
            ..Default::default()
        };
        ctx.entries.insert(12, [(0, "Invoke".into())].into());
        ctx.own_entries = ctx.entries.clone();
        ctx.variables.insert(0x200, ("I".into(), "integer".into()));
        ctx.variables.insert(0x1b0, ("S".into(), "string".into()));
        ctx.variables.insert(0x142, ("T".into(), "string".into()));
        for (off, name) in [(0x100, "real_mul"), (0xa6a, "str_copy"), (0xae9, "str_append")] {
            ctx.helpers.insert(off, HelperMirror {
                name: name.into(), pops: 0, framed: false, note: String::new(),
            });
        }
        ctx.cross_names.insert(target, "Invoke".into());
        ctx.cross_bytes.insert(12 << 16, slots.iter().map(|slot| slot.size).sum());
        ctx.cross_slots.insert(target, slots);
        let mut engine = s1b::Engine::new(instructions, ctx, false);
        assert!(s1b_drive::shapes(&mut engine, false));
        assert_eq!(engine.found.flats[&0].1, [expected]);
        assert_eq!(engine.found.crossed, [target].into(), "{expected}");
    }
}

#[test]
fn linked_mixed_write_checks_each_formatter_segment() {
    use tpdecomp_rs::model::{HelperMirror, ParamSlotMirror};
    use tpdecomp_rs::{s1b, s1b_drive, s6};

    // UnitA.Value(5) and a far var Word, each widened and printed at width 0.
    // Only the call to Value may be outside System, in either argument order.
    let word = b"\xb8\x05\0\x50\x9a\0\x02\x0c\0".as_slice();
    let var = b"\xc4\x7e\x06\x26\x8b\x05".as_slice();
    let mut false_lifts = Vec::new();
    for (args, expected) in [
        ([word, var], "  WriteLn(F, UnitA.Value(5), A0);"),
        ([var, word], "  WriteLn(F, A0, UnitA.Value(5));"),
    ] {
        for foreign in ["none", "first", "second", "newline", "check"] {
            let seg = |site| if foreign == site { 14 } else { 16 };
            let mut body = b"\xbf\x34\x01\x1e\x57".to_vec();
            for (arg, site) in args.into_iter().zip(["first", "second"]) {
                body.extend_from_slice(arg);
                body.extend_from_slice(b"\x31\xd2\x52\x50\x31\xc0\x50");
                body.extend([0x9a, 0, 2, seg(site), 0]);
            }
            body.extend([0x9a, 1, 2, seg("newline"), 0, 0x9a, 2, 2, seg("check"), 0]);
            let relocs = body.iter().enumerate().filter(|(_, byte)| **byte == 0x9a)
                .map(|(index, _)| index as i64 + 3).collect();
            let instructions = s6::disassemble_rs(&body, 0, &relocs);
            let mut ctx = s1b::SpanCtx {
                paragraph: 6, body_end: body.len() as i64, system_seg: Some(16),
                rtl_safe: true, ..Default::default()
            };
            ctx.variables.insert(0x134, ("F".into(), "text".into()));
            let word_slot = ParamSlotMirror {
                offset: 6, size: 2, is_var: false, typename: "Word".into(),
                capacity: None, is_link: false, is_result: false,
            };
            ctx.slots.push(ParamSlotMirror { size: 4, is_var: true, ..word_slot.clone() });
            let target = (12, 0x200);
            ctx.cross_bytes.insert((12 << 16) | 0x200, 2);
            ctx.cross_names.insert(target, "UnitA.Value".into());
            ctx.cross_results.insert(target, "Word".into());
            ctx.cross_slots.insert(target, vec![word_slot]);
            for (off, name) in [(0x200, "text_write_long"), (0x201, "text_writeln"), (0x202, "io_check")] {
                ctx.helpers.insert(off, HelperMirror {
                    name: name.into(), pops: 0, framed: false, note: String::new(),
                });
            }
            let mut engine = s1b::Engine::new(instructions, ctx, true);
            assert!(s1b_drive::shapes(&mut engine, true));
            if foreign == "none" {
                assert_eq!(engine.found.flats[&0].1, [expected]);
            } else if let Some((_, lines)) = engine.found.flats.get(&0) {
                false_lifts.push((foreign, lines.clone()));
            }
        }
    }
    assert!(false_lifts.is_empty(), "{false_lifts:?}");
}

fn main_with_helpers(body: &[u8], slots: &[tpdecomp_rs::model::ParamSlotMirror], kind: &str) -> String {
    use std::path::Path;
    use tpdecomp_rs::bundle_data::variable_symbols;
    use tpdecomp_rs::main_text::{reconstruct_main_70_with_bundle, MainBundleGlobals, MainBundleSymbols};
    use tpdecomp_rs::s6::disassemble_rs;

    // One-page MZ: main at 0, the linked entry at 000C:0000, System at 0010.
    // Supply the header independently so identical pushes see different declarations.
    let main = [
        b"\x9a\0\0\x10\0\x55\x89\xe5".as_slice(), body, b"\x5d\x31\xc0\x9a\x01\0\x10\0",
    ].concat();
    let mut raw = [0u8; 512];
    raw[..2].copy_from_slice(b"MZ");
    raw[4] = 1;   // pages
    raw[8] = 3;   // header paragraphs
    raw[24] = 28; // relocation table
    for insn in disassemble_rs(&main, 0, &Default::default()) {
        if insn.far_call.is_some() {
            let at = 28 + 4 * usize::from(raw[6]);
            raw[at..at + 2].copy_from_slice(&((insn.addr + 3) as u16).to_le_bytes());
            raw[6] += 1;
        }
    }
    raw[48..48 + main.len()].copy_from_slice(&main);
    // IOResult and Random(limit) share offsets with unrelated UnitA entries.
    let system = &mut raw[48 + 0x100..];
    system[0x10..0x17].copy_from_slice(b"\x33\xc0\x87\x06\x3c\0\xcb");
    system[0x20..0x33].copy_from_slice(
        b"\xe8\0\0\x8b\xdc\x8b\xca\x36\xf7\x67\x04\x8b\xc1\x8b\xca\x36\xf7\x67\x04",
    );
    let bundle = MainBundleSymbols {
        code_units: [(12, ("UnitA".into(), "BaseA".into())), (16, ("Sys".into(), "BaseS".into()))].into(),
        entries: [(12, [(0, "Invoke".into()), (16, "OtherIO".into()), (32, "OtherLimit".into())].into())].into(),
        procedure_interfaces: [((12, 0), (slots.to_vec(), slots.iter().any(|slot| slot.is_result)
            .then_some("string")))].into(),
        globals: Some(MainBundleGlobals {
            variables: variable_symbols(&[(kind.into(), 0x52, 2)], |_, _| String::new()),
            types: vec![], fields: vec![], standard_files: Default::default(),
        }),
        ..Default::default()
    };
    reconstruct_main_70_with_bundle(&raw, Path::new("MAIN.EXE"), false, None, &bundle).unwrap()
}

#[test]
fn main_helper_names_require_the_system_segment() {
    for jump in [0x74, 0x75] {
        let mut body = *b"\x9a\x10\0\x0c\0\x09\xc0\x74\x04\xff\x06\x52\0";
        body[7] = jump;
        let mut system = body;
        system[3] = 16;
        let text = main_with_helpers(&[body, system].concat(), &[], "word");
        assert!(text.contains("OtherIO") && text.matches("if IOResult").count() == 1, "{text}");
    }
    let custom = b"\xb8\x05\0\x50\x9a\x20\0\x0c\0\xa3\x52\0";
    let real = b"\xb8\x07\0\x50\x9a\x20\0\x10\0\xa3\x52\0";
    let text = main_with_helpers(&[*custom, *real].concat(), &[], "word");
    assert!(text.contains("OtherLimit") && text.contains("G0052 := Random(7);"), "{text}");
    assert!(!text.contains("Random(5)"), "{text}");
    for (tail, kind, expected) in [
        (b"\xa1\x52\0\x31\xd2\x03\xc1\x13\xd3\xa3\x52\0".as_slice(), "word", "G0052 + Random(5)"),
        (b"\xa1\x52\0\x8b\x16\x54\0\x2b\xc1\x1b\xd3\xa3\x52\0\x89\x16\x54\0", "longint", "G0052 - Random(5)"),
    ] {
        let mut body = [b"\xb8\x05\0\x50\x9a\x20\0\x0c\0\x31\xd2\x8b\xc8\x8b\xda".as_slice(), tail].concat();
        let foreign = main_with_helpers(&body, &[], kind);
        assert!(foreign.contains("OtherLimit") && !foreign.contains("Random(5)"), "{foreign}");
        body[7] = 16;
        let system = main_with_helpers(&body, &[], kind);
        assert!(system.contains(expected), "{system}");
    }
}

#[test]
fn helper_rows_check_both_the_worker_and_the_io_check_segment() {
    use tpdecomp_rs::model::HelperMirror;
    use tpdecomp_rs::{s1b, s1b_drive, s6};

    // The setup sequences are from tests/test_s1b_rows.py. Substitute an
    // unrelated unit at the worker or the final check, one call at a time.
    let arm = b"\xbf\x34\x01\x1e\x57".as_slice();
    let fill = [arm, b"\x68\x20\0\x6a\x09"].concat();
    let copy = [arm, arm, b"\x68\x20\0"].concat();
    for (helper, setup, tail, kind) in [
        ("file_close", arm, b"".as_slice(), "text"),
        ("file_open_reset", arm, b"", "text"),
        ("file_open_rewrite", arm, b"", "text"),
        ("text_readln", arm, b"", "text"),
        ("text_writeln", arm, b"", "text"),
        ("fill_char", &fill, b"", "array"),
        ("move", &copy, b"", "array"),
        ("upcase", b"\xa0\x34\x01\x50", b"\xa2\x34\x01", "byte"),
        ("halt", b"\x31\xc0", b"", ""),
        ("randomize", b"", b"", ""),
        ("str_delete", b"\x8d\x7e\xf8\x16\x57\xb8\x01\0\x50\xb8\x04\0\x50", b"", ""),
        ("long_div", b"\xa1\x34\x01\x99\x8b\xc8\x8b\xda\xa1\x44\x02\x8b\x16\x46\x02",
            b"\xa3\x44\x02\x89\x16\x46\x02", "integer"),
    ] {
        let checked = kind == "text";
        for (worker, check) in [(16, 16), (12, 16), (16, 12)] {
            if !checked && check != 16 {
                continue;
            }
            let mut body = setup.to_vec();
            body.extend([0x9a, 0, 2, worker, 0]);
            let mut relocs = std::collections::HashSet::from([setup.len() as i64 + 3]);
            if checked {
                relocs.insert(body.len() as i64 + 3);
                body.extend([0x9a, 1, 2, check, 0]);
            }
            body.extend(tail);
            let instructions = s6::disassemble_rs(&body, 0, &relocs);
            let mut ctx = s1b::SpanCtx {
                paragraph: 6, body_end: body.len() as i64, system_seg: Some(16),
                main_body: true, rtl_safe: true, g_plus: true,
                ..Default::default()
            };
            if kind == "array" {
                ctx.arrays.insert(0x134, ("A".into(), 64));
            } else if !kind.is_empty() {
                ctx.variables.insert(0x134, ("F".into(), kind.into()));
            }
            ctx.variables.insert(0x244, ("L".into(), "longint".into()));
            ctx.frame_locals.insert(8, ("S".into(), "string".into()));
            for (off, name) in [(0x200, helper), (0x201, "io_check")] {
                ctx.helpers.insert(off, HelperMirror {
                    name: name.into(), pops: 0, framed: false, note: String::new(),
                });
            }
            let mut engine = s1b::Engine::new(instructions, ctx, true);
            assert!(s1b_drive::shapes(&mut engine, true));
            assert_eq!(engine.found.flats.contains_key(&0), worker == 16 && check == 16,
                "{helper} {worker}:{check} {:?}", engine.found.flats);
        }
    }
}

#[test]
fn main_random_comparison_has_a_single_conditional() {
    let text = main_with_helpers(b"\xb8\x05\0\x50\x9a\x20\0\x10\0\x3d\x02\0\x75\x04\xff\x06\x52\0", &[], "word");
    assert!(text.contains("if Random(5) = 2 then Inc(G0052);"), "{text}");
    assert_eq!(text.matches("then").count(), 1, "{text}");
}

#[test]
fn main_random_store_preserves_interior_call_and_jump_landings() {
    for (prefix, transfer, label) in [
        (b"\x74\x03".as_slice(), "je @L000D", "@L000D:"),
        (b"\xe8\x03\0", "call @L000E", "@L000E:"),
    ] {
        let body = [prefix, b"\xb8\x05\0\x50\x9a\x20\0\x10\0\xa3\x52\0"].concat();
        let text = main_with_helpers(&body, &[], "word");
        assert!(text.contains(transfer) && text.contains(label) && text.contains("push ax"), "{text}");
        assert!(!text.contains("Random(5)"), "{text}");
    }
}

#[test]
fn main_crossing_ioresult_skips_keep_both_branches() {
    let mut body = *b"\x9a\x10\0\x10\0\x09\xc0\x74\x0a\x9a\x10\0\x10\0\x09\xc0\x74\x02\x90\x90";
    for (jump, mnemonic) in [(0x74, "je "), (0x75, "jne ")] {
        body[7] = jump;
        body[16] = jump;
        let text = main_with_helpers(&body, &[], "word");
        assert_eq!(text.matches(mnemonic).count(), 2, "{text}");
    }
}

#[test]
fn main_call_admission_uses_linked_headers_and_preserves_branch_targets() {
    use tpdecomp_rs::model::ParamSlotMirror;

    let render = |setup: &[u8], tail: &[u8], slots: &[ParamSlotMirror], kind: &str| {
        main_with_helpers(&[setup, b"\x9a\0\0\x0c\0", tail].concat(), slots, kind)
    };
    let word = ParamSlotMirror {
        offset: 6, size: 2, is_var: false, typename: "Word".into(), capacity: None, is_link: false, is_result: false,
    };
    let unary = std::slice::from_ref(&word);
    let long = [ParamSlotMirror { size: 4, typename: "LongInt".into(), ..word.clone() }];
    let wide = b"\xa1\x52\0\x99\x52\x50";
    assert!(render(wide, b"", &long, "integer").contains("Invoke(G0052);"));
    assert!(render(wide, b"", &long, "word").contains("Invoke(Integer(G0052));"));
    for slots in [
        vec![ParamSlotMirror { offset: 8, ..word.clone() }, word.clone()],
        vec![ParamSlotMirror { size: 4, is_var: true, ..word.clone() }],
        vec![ParamSlotMirror { size: 4, typename: "string".into(), ..word.clone() }],
    ] {
        let text = render(wide, b"", &slots, "integer");
        assert!(text.contains("push dx") && text.contains("call Invoke"), "{text}");
    }

    let save = render(b"\xb8\x03\0\x50", b"\x5b", &[], "integer");
    assert!(save.contains("push ax") && save.contains("Invoke;") && save.contains("pop bx"), "{save}");
    let result = [ParamSlotMirror { size: 4, typename: "string".into(), is_result: true, ..word.clone() }];
    let hidden = render(b"\x8d\xbe\0\xff\x16\x57", b"", &result, "integer");
    assert!(hidden.contains("push di") && hidden.contains("call Invoke"), "{hidden}");
    assert!(render(b"\xb8\x03\0\x50", b"", unary, "integer").contains("Invoke(3);"));
    assert!(render(b"\xb8\x03\0\x50\x90", b"", unary, "integer").contains("call Invoke"));
    let label = render(b"\xa1\x52\0\x74\x03\xb8\x03\0\x50", b"", unary, "integer");
    assert!(label.contains("je @L0010") && label.contains("@L0010:") && label.contains("call Invoke"), "{label}");
    let near = render(b"\xe8\x03\0\xb8\x03\0\x50", b"\x90", unary, "integer");
    assert!(near.contains("call @L000E") && near.contains("@L000E:") && near.contains("call Invoke"), "{near}");

    let io = b"\x9a\x10\0\x10\0\x09\xc0\x74\x07\x6a\x03";
    for (setup, expected) in [
        (io.as_slice(), "if IOResult <> 0 then Invoke(3);"),
        (b"\xb8\x05\0\x50\x9a\x20\0\x10\0\x50", "Invoke(Random(5));"),
    ] {
        let bare = render(setup, b"", &[], "integer");
        assert!(bare.contains("Invoke;") && !bare.contains("Invoke("), "{bare}");
        let accepted = render(setup, b"", unary, "integer");
        assert!(accepted.contains(expected), "{accepted}");
    }
    // Both the fused IOResult call and its shorter condition fallback span this label.
    let setup = [b"\x74\x05".as_slice(), io].concat();
    let labeled_io = render(&setup, b"", unary, "integer");
    assert!(labeled_io.contains("je @L000F") && labeled_io.contains("@L000F:"), "{labeled_io}");
    let mut longer = *io;
    longer[8] = 11;
    let guarded = render(&longer, b"\xff\x06\x52\0\x90", unary, "integer");
    let code = guarded.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(code.contains("if IOResult <> 0 then begin Invoke(3); Inc(G0052); end;"), "{guarded}");

    let short = render(b"\x90", b"\x08\xc0\x74\xf6", &[], "integer");
    assert!(short.contains("call Invoke") && short.contains("je @L0008"), "{short}");
    let far = render(&[0x90; 132], b"\x08\xc0\x75\x03\xe9\x70\xff", &[], "integer");
    assert!(far.contains("call Invoke") && far.contains("jmp @L0008"), "{far}");
}

#[test]
fn trivial_arg_text_renders_shared_forms() {
    use tpdecomp_rs::s1a::trivial_arg_text;

    assert_eq!(trivial_arg_text(&[], &Default::default()).as_deref(), Some(""));
    for (value, expected) in [(6, "6"), (0, "0")] {
        let args = [("imm".into(), value)];
        assert_eq!(trivial_arg_text(&args, &Default::default()).as_deref(), Some(expected));
    }
    let args = [("var".into(), 0x1234)];
    for kind in ["word", "integer"] {
        let names = [(0x1234, ("G1234".into(), kind.into()))].into();
        assert_eq!(trivial_arg_text(&args, &names).as_deref(), Some("G1234"));
    }
    let bytes = [(0x1234, ("G1234".into(), "byte".into()))].into();
    assert_eq!(trivial_arg_text(&args, &bytes), None);
    assert_eq!(trivial_arg_text(&args, &Default::default()), None);
}

#[test]
fn trivial_call_edges() {
    use std::collections::HashMap;
    use tpdecomp_rs::{s1a::trivial_call, s6::{disassemble_rs, MInsn}};

    if let Some(path) = std::env::var_os("TPDECOMP_TEST_NATIVE_ORACLE") {
        type Row = (i64, Vec<u8>, String, String, bool, Option<i64>, Option<(i64, i64)>, i64);
        type Expected = Option<(String, Vec<(String, i64)>, i64)>;

        #[derive(serde::Deserialize)]
        struct Case {
            rows: Vec<Row>,
            signatures: HashMap<i64, HashMap<i64, (i64, Option<i64>)>>,
            custom: bool,
            calls: Vec<(i64, Expected)>,
        }

        #[derive(serde::Deserialize)]
        struct Oracle {
            entries: HashMap<i64, HashMap<i64, String>>,
            cases: Vec<Case>,
        }

        let oracle: Oracle = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(oracle.cases.len(), 4);
        for case in oracle.cases {
            let insns: Vec<_> = case.rows.into_iter().map(
                |(addr, raw, mnemonic, op_str, reloc, branch_target, far_call, id)| MInsn {
                    addr, raw, mnemonic, op_str, reloc, branch_target, far_call, id, original: None,
                },
            ).collect();
            for (position, expected) in case.calls {
                assert_eq!(
                    trivial_call(&insns, position, &oracle.entries, &case.signatures, case.custom),
                    expected, "{position}, {:?}", case.signatures,
                );
            }
        }
        return;
    }

    // Use the native nested maps here; tests/test_s1a_lib.py covers Python
    // signature objects crossing the extension boundary.
    let entries = HashMap::from([(0x3000, HashMap::from([(0x200, "Halt".into())]))]);
    let sigs = HashMap::from([(0x3000, HashMap::from([(0x200, (1, Some(2)))]))]);
    let no_args = HashMap::from([(0x3000, HashMap::from([(0x200, (0, Some(0)))]))]);
    let mut imm = disassemble_rs(b"\xb8\x0a\x00\x50\x9a\x00\x20\x00\x30", 0, &Default::default());
    for instruction in &mut imm {
        instruction.addr = 0;
        instruction.op_str.clear();
    }
    // The Python fixture supplies this decoded target separately from the call bytes.
    imm[2].far_call = Some((0x3000, 0x200));
    let bare = &imm[2..];

    let bare_hit = Some(("Halt".into(), Vec::new(), 5));
    let imm_hit = Some(("Halt".into(), vec![("imm".into(), 10)], 9));
    let no_sigs = HashMap::new();
    assert_eq!(trivial_call(bare, 0, &entries, &no_sigs, false), None);
    assert_eq!(trivial_call(&imm, 0, &entries, &no_args, false), None);
    for (code, signatures, custom, expected) in [
        (bare, &no_sigs, true, vec![bare_hit.clone(), bare_hit, None]),
        (imm.as_slice(), &sigs, false, vec![None, imm_hit, None, None, None]),
    ] {
        let actual: Vec<_> = (-1..=code.len() as i64).map(|position| {
            trivial_call(code, position, &entries, signatures, custom)
        }).collect();
        assert_eq!(actual, expected);
    }
}

#[test]
fn reads_tpu_block_layout_without_python() {
    use tpdecomp_rs::tpu_layout::{
        read_data_blocks, read_entries, read_layout, read_relocations,
        read_symbol_tables, read_variable_record, unpack_offset,
        LayoutError, TpuVersion,
    };

    let data = include_bytes!("fixtures/tp70/UNIT3.TPU");
    let version = TpuVersion::from_magic(data).unwrap();
    assert_eq!(version, TpuVersion::Tp70);
    let layout = read_layout(data, version).unwrap();
    assert_eq!(layout.blocks.iter().map(|block| block.size).sum::<i64>(),
               layout.header["code_size"]);
    assert_eq!(layout.code_start % 16, 0);
    assert!(layout.code_start < layout.const_start && layout.const_start <= layout.reloc_start);
    let tables = read_data_blocks(data, &layout).unwrap();
    assert_eq!(tables.variables.len(), 1);
    assert!(tables.variables.iter().all(|block| block.bytes.is_empty()));
    assert_eq!(tables.constants.len(), 1);
    let constant = &tables.constants[0];
    let start = layout.const_start as usize;
    assert_eq!(constant.bytes, &data[start..start + constant.size as usize]);
    assert!(matches!(read_layout(&data[..5], version), Err(LayoutError::Truncated { offset: 4, .. })));
    assert!(!read_entries(data, &layout, version).unwrap().is_empty());
    let symbols = read_symbol_tables(data, &layout, version, "Unit3").unwrap();
    assert!(symbols.symbols.iter().any(|(_, kind, _, info)| {
        read_variable_record(data, version, *kind, *info)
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
fn dos_types_recover_from_records() {
    use std::collections::BTreeMap;
    use tpdecomp_rs::tpu_layout::{read_tpu, TpuVersion};

    let raw = include_bytes!("../corpus/TP70/TURBO.TPL/DOS.TPU");
    let unit = read_tpu(raw, TpuVersion::Tp70).unwrap();
    let types: BTreeMap<_, _> = unit.types.iter().map(|ty| (ty.name.as_str(), ty)).collect();
    assert_eq!(types.keys().copied().collect::<Vec<_>>(), [
        "ComStr", "DateTime", "DirStr", "ExtStr", "FileRec", "NameStr", "PathStr",
        "Registers", "SearchRec", "TextBuf", "TextRec",
    ]);
    assert_eq!(["ComStr", "PathStr", "TextBuf"].map(|name| {
        let ty = types[name];
        (ty.kind.as_str(), ty.size)
    }), [("string", 128), ("string", 80), ("array", 128)]);
    assert_eq!(types["PathStr"].maxlen, 79);
    let buffer = types["TextBuf"];
    assert_eq!((buffer.low, buffer.high, buffer.elem.as_str()), (0, 127, "Char"));
    let search = types["SearchRec"].fields.iter().map(|field| {
        (field.name.as_str(), field.offset, field.spell.as_str())
    }).collect::<Vec<_>>();
    assert_eq!(search, [
        ("Fill", 0, "array[1..21] of Byte"), ("Attr", 21, "Byte"), ("Time", 22, "LongInt"),
        ("Size", 26, "LongInt"), ("Name", 30, "string[12]"),
    ]);
    let date = types["DateTime"].fields.iter().map(|field| field.name.as_str()).collect::<Vec<_>>();
    assert_eq!(date, ["Year", "Month", "Day", "Hour", "Min", "Sec"]);
    let text = types["TextRec"].fields.iter().map(|field| {
        (field.name.as_str(), field.spell.as_str())
    }).collect::<Vec<_>>();
    assert_eq!(text, [
        ("Handle", "Word"), ("Mode", "Word"), ("BufSize", "Word"), ("Private", "Word"),
        ("BufPos", "Word"), ("BufEnd", "Word"), ("BufPtr", "^TextBuf"), ("OpenFunc", "Pointer"),
        ("InOutFunc", "Pointer"), ("FlushFunc", "Pointer"), ("CloseFunc", "Pointer"),
        ("UserData", "array[1..16] of Byte"), ("Name", "array[0..79] of Char"), ("Buffer", "TextBuf"),
    ]);
    let registers = types["Registers"];
    assert!(registers.fixed.is_empty());
    let arms = registers.arms.iter().map(|arm| {
        arm.iter().map(|field| field.name.as_str()).collect::<Vec<_>>()
    }).collect::<Vec<_>>();
    assert_eq!(arms, [
        &["AX", "BX", "CX", "DX", "BP", "SI", "DI", "DS", "ES", "Flags"][..],
        &["AL", "AH", "BL", "BH", "CL", "CH", "DL", "DH"][..],
    ]);
}

#[test]
fn dos_signatures_resolve_slots() {
    use std::collections::HashMap;
    use tpdecomp_rs::tpu_layout::{read_tpu, TpuVersion};

    let raw = include_bytes!("../corpus/TP70/TURBO.TPL/DOS.TPU");
    let unit = read_tpu(raw, TpuVersion::Tp70).unwrap();
    let signatures: HashMap<_, _> = unit.code_symbols.procs.iter().filter_map(|procedure| {
        Some((procedure.name.as_str(), procedure.sig.as_ref()?))
    }).collect();
    assert_eq!(signatures.len(), 33);
    let rules: &[(&str, &[(&str, &str)], &str)] = &[
        ("Intr", &[("Byte", "value"), ("Registers", "var")], ""),
        ("MsDos", &[("Registers", "var")], ""),
        ("FindFirst", &[("PathStr", "value"), ("Word", "value"), ("SearchRec", "var")], ""),
        ("GetFAttr", &[("", "var"), ("Word", "var")], ""),
        ("FSearch", &[("PathStr", "value"), ("string", "value")], "PathStr"),
        ("FSplit", &[("PathStr", "value"), ("DirStr", "var"), ("NameStr", "var"), ("ExtStr", "var")], ""),
        ("Exec", &[("PathStr", "value"), ("ComStr", "value")], ""),
        ("GetEnv", &[("string", "value")], "string"),
        ("PackTime", &[("DateTime", "var"), ("LongInt", "var")], ""),
    ];
    for &(name, params, result) in rules {
        let sig = signatures[name];
        let actual = sig.params.iter().map(|param| {
            (param.kind.as_str(), param.passing.as_str())
        }).collect::<Vec<_>>();
        assert_eq!(actual, params, "{name}");
        assert_eq!(sig.result_kind, result, "{name}");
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

    let bytes = include_bytes!("fixtures/tp70/UNIT4.TPU");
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
    let bytes = include_bytes!("fixtures/tp70/UNIT4.TPU");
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
    use tpdecomp_rs::model::HelperMirror;
    use tpdecomp_rs::s1b::SpanCtx;
    use tpdecomp_rs::s6::disassemble_rs;
    use tpdecomp_rs::span_text::convert_linked_span;

    let body = disassemble_rs(b"\x8b\x46\xfe\x99", 0, &Default::default());
    let evidence = &mut linked_frame_evidence(
        &body, &Default::default(), &Default::default(), &Default::default(), 0, None,
    );
    let (declarations, names, partitioned) = prepare_local_declarations(&body, 8, 0, evidence);
    assert!(partitioned);
    assert_eq!(declarations[0], ("L2".into(), "Integer".into(), 2));
    assert_eq!(names[&2], ("L2".into(), "integer".into()));

    // Integer source, width zero, local destination, and the two TPC
    // immediate encodings for a short string capacity under {$G+}.
    for (depth, push, capacity, kind) in [
        (24_i16, &[0x6a, 20][..], 20, "string[20]"),
        (258, &[0x68, 255, 0][..], 255, "string"),
    ] {
        let mut code = b"\x8b\x46\xfe\x99\x52\x50\x6a\x00\x8d\xbe".to_vec();
        code.extend_from_slice(&(-depth).to_le_bytes());
        code.extend_from_slice(b"\x16\x57");
        code.extend_from_slice(push);
        let relocation = code.len() as i64 + 3;
        code.extend_from_slice(b"\x9a\x34\x12\x05\x00");
        let body = disassemble_rs(&code, 0, &[relocation].into());
        let context = SpanCtx {
            body_end: code.len() as i64, sub_sp: i64::from(depth), g_plus: true,
            rtl_safe: true, system_seg: Some(5),
            helpers: [(0x1234, HelperMirror {
                name: "str_of_long".into(), pops: 12, framed: true, note: String::new(),
            })].into(),
            code_units: [(5, ("Sys".into(), "SysEntry".into()))].into(),
            ..SpanCtx::default()
        };
        let span = convert_linked_span(body, context, &Default::default(), vec![], false).unwrap();
        let name = format!("L{depth}");
        assert_eq!(span.engine.ctx.frame_caps[&i64::from(depth)], capacity);
        assert!(span.declarations.contains(&(name.clone(), kind.into(), capacity + 1)));
        assert_eq!(span.lines, [format!("  Str(L2, {name});")]);
    }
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
        data_symbols: &Default::default(), data_names: &Default::default(), comments: false, assembler: true,
    }).unwrap();
    assert_eq!(lines[0].text, "  if Ready and Set then begin");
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
        data_symbols: &Default::default(), data_names: &Default::default(), comments: false, assembler: true,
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
fn result_slot_declares_function() {
    use tpdecomp_rs::exe::result_type;
    use tpdecomp_rs::model::ParamSlotMirror;
    use tpdecomp_rs::s6::disassemble_rs;

    let word = ParamSlotMirror {
        offset: 6, size: 2, is_var: false, typename: "Word".into(),
        capacity: None, is_link: false, is_result: false,
    };
    let hidden = ParamSlotMirror {
        offset: 10, size: 4, typename: "string".into(), is_result: true, ..word.clone()
    };
    let slots = [hidden, word];
    assert_eq!(result_type(&[], &slots), Some("string"));
    assert_eq!(result_type(&[], &slots[1..]), None);
    for (code, expected) in [
        (b"\x89\x46\xfe\x8b\x46\xfe".as_slice(), Some("Word")),
        (b"\x89\x46\xfe\x90\x8b\x46\xfe", Some("Word")),
        (b"\x89\x46\xfe\xa3\x52\x00", None),
        (b"\x89\x46\xfe\x8b\x46\xfc", None),
        (b"\xc6\x46\xff\x01\xc6\x46\xff\x00\x8a\x46\xff", Some("Boolean")),
        (b"\xc6\x46\xff\x01\x8a\x46\xff", None),
    ] {
        let insns = disassemble_rs(code, 0, &Default::default());
        // With no hidden result, the declared kind also identifies the
        // result idiom recognized by the combined Rust entry point.
        assert_eq!(result_type(&insns, &slots[1..]), expected, "{code:02x?}");
    }
}

#[test]
fn bool_result_idiom_accepts_al_store() {
    use tpdecomp_rs::exe::result_type;
    use tpdecomp_rs::model::ParamSlotMirror;
    use tpdecomp_rs::s6::disassemble_rs;

    let slots = [ParamSlotMirror {
        offset: 6, size: 2, is_var: false, typename: "Word".into(),
        capacity: None, is_link: false, is_result: false,
    }];
    let kept = disassemble_rs(b"\xe8\x00\x00\x88\x46\xff\x8a\x46\xff", 0, &Default::default());
    assert_eq!(result_type(&kept, &slots), Some("Boolean"));
    let bare = disassemble_rs(b"\x90\x90\x8a\x46\xff", 0, &Default::default());
    assert_eq!(result_type(&bare, &slots), None);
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
fn param_header_helpers_name_and_declare() {
    use tpdecomp_rs::model::ParamSlotMirror;
    use tpdecomp_rs::s1a::param_slot_name;
    use tpdecomp_rs::unit_text::parameter_declarations;

    let word = ParamSlotMirror {
        offset: 6, size: 2, is_var: false, typename: "Word".into(),
        capacity: None, is_link: false, is_result: false,
    };
    let string = ParamSlotMirror {
        offset: 4, size: 4, is_var: true, typename: "string".into(),
        ..word.clone()
    };
    let capped = ParamSlotMirror { is_var: false, capacity: Some(20), ..string.clone() };
    let aliases = [(20, "TSTR20".into())].into();

    assert_eq!(param_slot_name(0), "A0");
    assert_eq!(parameter_declarations(&[word.clone(), string.clone()], false, &Default::default()),
        "(A0: Word; var A1: string)");
    assert_eq!(parameter_declarations(std::slice::from_ref(&capped), false, &Default::default()),
        "(A0: string[20])");
    assert_eq!(parameter_declarations(&[capped], false, &aliases), "(A0: TSTR20)");

    let link = ParamSlotMirror { is_link: true, ..word.clone() };
    let result = ParamSlotMirror { offset: 8, is_var: false, is_result: true, ..string };
    let hidden = [ParamSlotMirror { offset: 4, ..word }, link, result];
    assert_eq!(parameter_declarations(&hidden, false, &Default::default()), "(A0: Word)");
    assert_eq!(parameter_declarations(&[], false, &Default::default()), "");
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
    assert!(source.contains("procedure P0000;"));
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
        ("{$G-}", "begin\n  if False then Write('');\n", "end;\n"),
    ] {
        let parameterized = [("NATIVE".into(), format!(concat!(
            "program Native;\n{}\n{{$S-}}\nprocedure Bump(Value: Word);\n{}asm\n",
            "  mov ax, Value\nend;\n{}begin\n  Bump(42);\nend.\n",
        ), directive, opening, closing))].into_iter().collect();
        let original = compile_make(&CompilerBuild { sources: &parameterized, ..build }, "NATIVE").unwrap();
        let source = reconstruct_main_70(&original["NATIVE.EXE"], Path::new("NATIVE.EXE"), false).unwrap();
        // The literal lies before the procedure that names it.
        let start = if opening.contains("'pool'") { 5 } else { usize::from(opening.contains("''")) };
        assert!(source.contains(&format!("procedure P{start:04X}(A0: Word);")), "{source}");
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
    if std::env::var_os("TPDECOMP_MAIN_PROCS_AS_UNITS").as_deref() == Some(std::ffi::OsStr::new("0")) {
        assert!(source.contains("call SystemBase + "), "{source}");
        return;
    }

    // Whole procedures let TPC regenerate the stack check. Verify the
    // checked image directly, then exercise the raw symbolic wrapper too.
    assert!(source.contains("procedure P0000;\nbegin"), "{source}");
    let sources = [
        ("NATIVE".into(), source),
        ("SYSTEMAL".into(), "unit SystemAlias;\ninterface\nimplementation\nend.\n".into()),
    ].into_iter().collect();
    let rebuilt = compile_make(&CompilerBuild { sources: &sources, ..build }, "NATIVE").unwrap();
    assert!(rebuilt.contains_key("NATIVE.EXE"), "{}", String::from_utf8_lossy(&rebuilt["NATIVE.LOG"]));
    assert_eq!(rebuilt["NATIVE.EXE"], *raw);
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "recompiles_native_pre_entry_wrappers_without_python"])
        .env("TPDECOMP_MAIN_PROCS_AS_UNITS", "0").output().unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(result.status.success() && stdout.contains("1 passed"), "{stdout}");
}

#[test]
fn init_tail_marks_verbatim_wrapper() {
    use tpdecomp_rs::bundle_object::{emit_object_unit, object_init, ObjectUnit};
    use tpdecomp_rs::bundle_plan::bundle_relocations;
    use tpdecomp_rs::exe::{BundleLayout, SegmentKind};
    use tpdecomp_rs::mz::Mz;

    let paragraph = 0xC6B;
    let init_offset = 0xADFE;
    let start = paragraph * 16;
    let end = start + init_offset + 1;
    let mut bytes = vec![0; end as usize];
    bytes[(end - 1) as usize] = 0xCB; // retf at the synthetic init entry
    let image = Mz { image: bytes, relocs: Vec::new(), cs: 0, ip: 0, ss: 0, sp: 0, profile: Default::default() };
    let layout = BundleLayout {
        data_paragraph: 0,
        units: [(paragraph, ("TPD0C6B".into(), "TPDR0C6B".into()))].into_iter().collect(),
        bounds: [(paragraph, (start, end))].into_iter().collect(),
        extra_publics: [(paragraph, [("PADFE".into(), init_offset)].into())].into(),
        hosts: Default::default(),
        entries: [(paragraph, [(init_offset, "PADFE".into())].into())].into(),
    };
    let members = [paragraph];
    let inits = [(paragraph, init_offset)].into();
    let kinds = [(paragraph, SegmentKind::Unit)].into();
    let init = object_init(&members, &layout, &inits, &kinds, &Default::default(), &Default::default());
    let relocations = bundle_relocations(&image, &layout, &Default::default());
    let unit = emit_object_unit(&image, &layout, &relocations, ObjectUnit {
        members: &members, notes: &[], interface_uses: &[], implementation_uses: &[],
        data_declarations: &[], public_declarations: &Default::default(), init,
    }).unwrap();
    let (_, tail) = unit.source.rsplit_once("procedure PADFE; external;\n").unwrap();
    assert_eq!(tail, "{ tpdecomp init-entry: PADFE }\nend.\n");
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
    let image = Mz { image: bytes, relocs: Vec::new(), cs: 0, ip: 0, ss: 2, sp: 0, profile: Default::default() };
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
        options: LinkedProcedureOptions { assembly: &Default::default(),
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
        let mut files = tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_for_link(
            original, Path::new("NATIVE.EXE"), root, None, rejected, unsafe_units,
        )?;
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
    let restored = retried.outcome.unwrap_or_else(|failure| panic!("{}", failure.error));
    assert!(restored.verification.byte_exact);
    let paragraph = retried.report.rtl_unsafe.first().unwrap();
    let unit = &restored.files.sources[&format!("TPD{paragraph:04X}.PAS")];
    assert!(unit.contains("inc ax") && !unit.contains("{$L "));
    assert!(!restored.files.binaries.contains_key(&format!("TPD{paragraph:04X}.OBJ")));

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
#[ignore = "requires the installed stock Turbo Pascal libraries"]
fn matches_stock_system_code_without_python() {
    use std::path::Path;
    use tpdecomp_rs::exe::decode_main;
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
    assert!(note.starts_with("{ stock code match: System ("));
    let symbols = system_symbols_at(root).unwrap();
    let bundle = reconstruct_exe_bundle(raw, Path::new("ASM1.EXE"), root, Some(&symbols)).unwrap();
    let stub = format!("_TPD{paragraph:04X}");
    assert!(bundle.sources[&format!("{stub}.PAS")].contains(&note));
    assert!(!bundle.binaries[&format!("{stub}.OBJ")].is_empty());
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
        data_symbols: &Default::default(), data_names: &Default::default(), comments: false, assembler: true,
    });
    assert_eq!(lines[1].text, "    jmp @L0002");
    assert_eq!((lines[1].instruction, lines[1].reference, lines[1].bytes), (Some(0), Some(2), 2));
    assert_eq!(lines[2].text, "    @L0002:");
    assert_eq!(lines[3].text, "    nop { no known lifting exists }");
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

fn pre_entry_listing(data: &[u8]) -> Vec<String> {
    use tpdecomp_rs::exe::pre_entry_layout;
    use tpdecomp_rs::pre_entry_text::pre_entry_asm_items;
    use tpdecomp_rs::span_text::AssemblyContext;

    let layout = pre_entry_layout(data, &Default::default());
    pre_entry_asm_items(data, &layout, &Default::default(), &Default::default(), AssemblyContext {
        code_units: &Default::default(), entries: &Default::default(), system: None,
        far_names: None, labels: &Default::default(), procedure_starts: &Default::default(),
        paragraph: None, data_symbols: &Default::default(), data_names: &Default::default(),
        comments: true, assembler: true,
    }).into_iter().map(|line| line.text).collect()
}

#[test]
fn pre_entry_region_with_located_procedure_is_labeled_code() {
    use tpdecomp_rs::exe::pascal_string_runs;

    let data = [b"\x55\x89\xe5".as_slice(), &b"\xb8\x01\x00\x50\x58".repeat(8), b"\x89\xec\x5d\xc3"].concat();
    assert!(pascal_string_runs(&data, &Default::default(), &Default::default(), &Default::default()).is_empty());
    let lines = pre_entry_listing(&data);
    assert_eq!(lines[0], format!("{{ code at 0000h..{:04X}h }}", data.len()));
    for expected in ["    push bp", "    mov bp, sp", "    mov ax, 1", "    ret"] {
        assert!(lines.iter().any(|line| line == expected), "{lines:?}");
    }
    assert!(!lines.iter().any(|line| line.trim_start().starts_with("db")));
}

#[test]
fn pre_entry_code_jump_uses_label_for_in_range_target() {
    let lines = pre_entry_listing(b"\x55\x89\xe5\xeb\x01\x90\x5d\xc3");
    assert!(lines.iter().any(|line| line == "    jmp @L0006"));
    assert!(lines.iter().any(|line| line == "    @L0006:"));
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
fn carve_untyped_cells() {
    use tpdecomp_rs::data_layout::carve_io_cells;

    let untyped = |items, offsets: &[i64]| carve_io_cells(
        items, &Default::default(), &offsets.iter().copied().collect(),
        &Default::default(), &Default::default(),
    );
    let text = |items, offsets: &[i64]| carve_io_cells(
        items, &offsets.iter().copied().collect(), &Default::default(),
        &Default::default(), &Default::default(),
    );
    let items = vec![("filler".into(), 0x100, 0x200), ("bytes".into(), 0x400, 0x100)];
    let carved = untyped(items, &[0x100, 0x180, 0x181, 0x300]);
    assert!(carved.contains(&("file".into(), 0x100, 128)));
    assert!(carved.contains(&("file".into(), 0x180, 128)));
    assert!(carved.iter().all(|(_, offset, _)| !matches!(offset, 0x181 | 0x300)));
    let filler = vec![("filler".into(), 0x100, 0x200)];
    assert_eq!(untyped(filler.clone(), &[0x100, 0x140]), filler);
    let string = vec![("string".into(), 0x100, 9)];
    assert_eq!(untyped(string.clone(), &[0x100]), string);
    let gapped = untyped(vec![("filler".into(), 0x100, 0x300)], &[0x100, 0x200]);
    assert!(gapped.contains(&("file".into(), 0x100, 128)));
    assert!(gapped.contains(&("file".into(), 0x200, 128)));

    let filler = vec![("filler".into(), 0x100, 0x400)];
    assert_eq!(text(filler.clone(), &[0x100, 0x140]), filler);
    let gapped = text(vec![("filler".into(), 0x100, 0x500)], &[0x100, 0x300]);
    assert!(gapped.contains(&("text".into(), 0x100, 256)));
}

#[test]
fn carve_buf_arrays() {
    use tpdecomp_rs::data_layout::carve_io_cells;

    let buffers = |items, cuts: &[(i64, i64)]| carve_io_cells(
        items, &Default::default(), &Default::default(), &Default::default(),
        &cuts.iter().copied().collect(),
    );
    let pointers = |items, cuts: &[i64]| carve_io_cells(
        items, &Default::default(), &Default::default(),
        &cuts.iter().copied().collect(), &Default::default(),
    );
    let rejected = [0x4DB, 0x7300, 0x6A00, 0x6C00, 0x6E00];
    let carved = buffers(vec![("filler".into(), 0x400, 0x7000)], &[
        (0x4DA, 25600), (0x4DB, 100), (0x7300, 0x200),
        (0x6A00, 101), (0x6C00, 65522), (0x6E00, 1),
    ]);
    assert!(carved.contains(&("bytes".into(), 0x4DA, 25600)));
    assert!(carved.iter().all(|(_, offset, _)| !rejected.contains(offset)));
    let filler = vec![("filler".into(), 0x100, 0x200)];
    assert_eq!(buffers(filler.clone(), &[(0x100, 0x100), (0x140, 0x100)]), filler);
    let string = vec![("string".into(), 0x100, 9)];
    assert_eq!(buffers(string.clone(), &[(0x100, 8)]), string);

    let carved = pointers(vec![("filler".into(), 0xC000, 0x800)], &[0xC60A, 0xC60B]);
    assert!(carved.contains(&("pointer".into(), 0xC60A, 4)));
    let filler = vec![("filler".into(), 0x100, 0x10)];
    assert_eq!(pointers(filler.clone(), &[0x100, 0x102]), filler);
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
fn global_record_skipped_standard_text_block() {
    use tpdecomp_rs::data_layout::{global_record, GlobalLayouts};

    let layouts = GlobalLayouts {
        pointers: &Default::default(),
        tables: &Default::default(),
        records: &Default::default(),
        record_bases: &Default::default(),
        overlays: &Default::default(),
    };
    let base = 0xC92A;
    let next = base + 256;
    let text = ("text".into(), base, 256);
    let record = global_record(&[text.clone()], base, &[base].into(), layouts, false).unwrap();
    assert!(record.fields.is_empty());
    assert_eq!(record.names, [(base, ("GC92A".into(), "text".into()))].into());
    assert_eq!(record.size, 256);

    let filler = [("filler".into(), base, 256)];
    assert!(global_record(&filler, base, &(base..next).collect(), layouts, false).is_none());
    let mixed = [text, ("filler".into(), next, 2)];
    let skip = [base, next, next + 1].into();
    assert!(global_record(&mixed, base, &skip, layouts, false).is_none());
}

#[test]
fn global_record_pad_item() {
    use tpdecomp_rs::data_layout::{global_record, GlobalLayouts};

    let items = [("pad".into(), 0x50, 2), ("word".into(), 0x52, 2)];
    let record = global_record(&items, 0x50, &Default::default(), GlobalLayouts {
        pointers: &Default::default(), tables: &Default::default(), records: &Default::default(),
        record_bases: &Default::default(), overlays: &Default::default(),
    }, true).unwrap();
    assert!(record.fields[0].starts_with("  P0050: Word;"));
    assert!(!record.names.contains_key(&0x50));
    assert_eq!(record.names[&0x52], ("G0052".into(), "word".into()));
    assert_eq!(record.size, 4);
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
