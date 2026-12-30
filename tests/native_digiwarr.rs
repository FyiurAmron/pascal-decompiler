use tpdecomp_rs::bundle_render::BundleFiles;

const RAW: &[u8] = include_bytes!("../corpus/DIGIWARR.EXE");

#[test]
fn digiwarr_main_shell_procedures_keep_headers() {
    if std::env::var_os("TPDECOMP_MAIN_PROCS_AS_UNITS").is_some() {
        run_default_route_case("digiwarr_main_shell_procedures_keep_headers", None);
        return;
    }
    let bundle = digiwarr_source_plan();
    let headers: Vec<_> = bundle.sources["DIGIWARR.PAS"].lines().filter(|line| {
        line.starts_with("procedure ") || line.starts_with("function ")
    }).collect();
    assert_eq!(headers, [
        "procedure P000D;",
        "procedure P0133;",
        // P01A9 through P0601 are nested in P08A3 and take its frame as their link.
        "procedure P08A3;",
        "procedure P01A9(A0: Word; A1: Word; A2: Byte);",
        "procedure P0285(A0: Integer; A1: Integer; A2: string);",
        "function P02F2: Byte;",
        "procedure P0601;",
        "procedure P0F18;",
        "procedure P1128;",
        "procedure P1195;",
        "procedure P160B;",
        "procedure P128C(A0: Byte; A1: string);",
    ]);
    let main = &bundle.sources["DIGIWARR.PAS"];
    for line in ["while Length(L258) < 30 do L258 := 'd' + L258;",
        "if not (B0494 in [7..8]) then P0214(3);", "if P17BF then P0C3E;"] {
        assert!(main.lines().any(|actual| actual.trim() == line), "{line}");
    }
}

#[test]
fn linked_loops_keep_branch_targets_across_new_pascal_statements() {
    let files = &digiwarr_source_plan().sources;
    let text = &files["TPD0C6B.PAS"];
    let (_, body) = text.split_once("if Byte(A0_P8A7D) <> 0 then begin\n").unwrap();
    assert!(body.contains("P7D68(A0 + 6, A1, 'F' + L4, 254, 0);\n  end;\n  Str(A2:3, L4);"));
    assert!(!text.contains("L8A3C"));
    assert!(text.contains("if BC826 in [59..66] then P8A7D(0);"));
    assert!(files["TPD0176.PAS"].contains(concat!(
        "if L9131 <> 2 then begin\n",
        "      repeat until Byte(B85EF) <> B85DE;\n",
        "      B85DE := B85EF;\n",
        "    end;\n    P02E5(",
    )));
    // The back edges at 180D, 3711 and 63AB are now structured loops.
    for (unit, local, limit, pad, count) in [
        ("TPD0176.PAS", "L16", 8, ' ', 1),
        ("TPD0176.PAS", "L16", 14, ' ', 2),
        ("TPD0C6B.PAS", "L10", 8, 'd', 1),
        ("TPD0C6B.PAS", "A0", 30, ' ', 1),
    ] {
        let body = format!("while Length({local}) < {limit} do {local} := {local} + '{pad}';");
        let text = files[unit].lines().map(str::trim).collect::<Vec<_>>().join("\n");
        assert_eq!(text.matches(&body).count(), count, "{unit}: {body}");
    }
}

#[test]
fn bare_piece_call_across_label_declines() {
    if std::env::var_os("TPDECOMP_TEST_DIGIWARR_ROUTE").is_none() {
        // Each route reconstructs DIGIWARR in its own process; run both at once.
        let children: Vec<_> = ["0", "1"].into_iter()
            .map(|mode| spawn_default_route_case("bare_piece_call_across_label_declines", Some(mode))).collect();
        children.into_iter().for_each(check_default_route_case);
        return;
    }

    let mode = std::env::var("TPDECOMP_MAIN_PROCS_AS_UNITS").unwrap();
    let bundle = digiwarr_source_plan();
    let text = &bundle.sources["DIGIWARR.PAS"];
    if mode == "0" {
        assert!(text.contains("call TPD_CODE_PREFIX_01"));
        assert!(text.contains("call TPD_CODE_PREFIX_01 + 1Ch"));
        assert!(!text.lines().any(|line| line.trim() == "TPD_CODE_PREFIX_01;"));
    } else {
        assert_eq!(mode, "1");
        // The final case arm returns to the loop after the call.
        assert!(text.contains("      119: P0133;\n    end;\n  until False;\n"));
        assert!(!text.contains("call P0133"));
    }
}

fn run_default_route_case(test: &str, mode: Option<&str>) {
    check_default_route_case(spawn_default_route_case(test, mode));
}

fn spawn_default_route_case(test: &str, mode: Option<&str>) -> std::process::Child {
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command.args(["--exact", &format!("native_digiwarr::{test}")]).stdout(std::process::Stdio::piped());
    if let Some(mode) = mode {
        command.env("TPDECOMP_TEST_DIGIWARR_ROUTE", "1").env("TPDECOMP_MAIN_PROCS_AS_UNITS", mode);
    } else {
        command.env_remove("TPDECOMP_MAIN_PROCS_AS_UNITS");
    }
    command.spawn().unwrap()
}

fn check_default_route_case(child: std::process::Child) {
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
}

/// The default bundle, built once for the tests that read it.
fn digiwarr_bundle() -> &'static BundleFiles {
    use std::{path::Path, sync::LazyLock};
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle;
    use tpdecomp_rs::toolchain::system_symbols_at;

    static BUNDLE: LazyLock<BundleFiles> = LazyLock::new(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        reconstruct_exe_bundle(RAW, Path::new("DIGIWARR.EXE"), root, system_symbols_at(root).as_ref()).unwrap()
    });
    &BUNDLE
}

fn digiwarr_source_plan() -> &'static BundleFiles {
    use std::{path::Path, sync::LazyLock};
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_without_ledger;
    use tpdecomp_rs::toolchain::system_symbols_at;

    static SOURCE: LazyLock<BundleFiles> = LazyLock::new(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        reconstruct_exe_bundle_without_ledger(
            RAW, Path::new("DIGIWARR.EXE"), root, system_symbols_at(root).as_ref(),
        ).unwrap()
    });
    &SOURCE
}

#[test]
fn nested_buffer_pairs_pass_captured_fields_by_reference() {
    let unit = &digiwarr_source_plan().sources["TPD0176.PAS"];
    for name in ["P357A", "P6EF7"] {
        assert!(unit.contains(&format!("procedure {name}(var A0_{name}: Byte; var A1_{name}: Byte; A2: Byte);")));
        assert!(unit.contains(&format!("Integer((@PChar(@A1_{name})[752])^)")));
        let calls: Vec<_> = unit.lines().map(str::trim).filter(|s| s.starts_with(&format!("{name}("))).collect();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0], format!("{name}(Pad4[418], Pad6[0], 1);"));
        assert_eq!(calls[1], format!("{name}(Pad6[0], Pad4[418], 2);"));
    }
}

#[test]
fn decodes_digiwarr_startup_and_segments() {
    use tpdecomp_rs::{exe, mz};

    let exe = mz::parse_mz_bytes(RAW).unwrap();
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
}

#[test]
fn digiwarr_startup_glue_is_recognised() {
    use tpdecomp_rs::{exe, mz};

    let image = mz::parse_mz_bytes(RAW).unwrap();
    let main = exe::decode_main(&image);
    let split = exe::split_main(&main.instructions, true).unwrap();
    let (prologue, epilogue) = (
        &main.instructions[..split.body.start],
        &main.instructions[split.body.end..],
    );
    let calls = prologue[..7].iter().map(|insn| insn.far_call.unwrap()).collect::<Vec<_>>();
    assert_eq!(calls, [(0x1A34, 0), (0x1A2A, 0x2F), (0x19FF, 0x10F),
        (0x174C, 0x29B1), (0x0C6B, 0xADFE), (0x0BB0, 0xB8F), (0x176, 0xA398)]);
    assert_eq!(prologue[7..].iter().map(|insn| insn.text()).collect::<Vec<_>>(),
        ["push bp", "mov bp, sp"]);
    assert_eq!(epilogue[..2].iter().map(|insn| insn.text()).collect::<Vec<_>>(),
        ["leave", "xor ax, ax"]);
    assert_eq!(epilogue.last().unwrap().far_call, Some((0x1A34, 0x116)));
    assert!(split.g_plus && !split.stack_check);
    assert_eq!(split.body.len(), 43);
    assert_eq!(main.instructions[split.body.start].addr, 0x16C5);
}

#[test]
fn digiwarr_unit_inits_traced_at_any_offset() {
    use tpdecomp_rs::{exe, mz};

    let image = mz::parse_mz_bytes(RAW).unwrap();
    let main = exe::decode_main(&image);
    let expected = indexmap::IndexMap::from([
        (0x1A34, 0), (0x1A2A, 0x2F), (0x19FF, 0x10F), (0x174C, 0x29B1),
        (0x0C6B, 0xADFE), (0x0BB0, 0xB8F), (0x176, 0xA398),
    ]);
    assert_eq!(exe::unit_init_entries(&main.instructions), expected);
}

#[test]
fn digiwarr_unit_refs_survive_degenerate_span() {
    use tpdecomp_rs::bundle_data::{data_references, variable_evidence};
    use tpdecomp_rs::mz::parse_mz_bytes;

    let image = parse_mz_bytes(RAW).unwrap();
    let instructions = variable_evidence(&image, 0x19FF).expect("empty init tail is not a decode failure");
    assert!(data_references(&instructions).contains(&0xC826));
}

#[test]
fn digiwarr_obj_ds_fixup_uses_input_carrier() {
    let bundle = digiwarr_bundle();
    let object = &bundle.binaries["TPD1A34.OBJ"];
    let input_symbol = b"\x05INPUT";
    assert!(object.windows(input_symbol.len()).any(|bytes| bytes == input_symbol));
    assert!(!bundle.sources.contains_key("TPDLOW.PAS") && !bundle.binaries.contains_key("TPDLOW.PAS"));
}

#[test]
fn digiwarr_init_spans_become_init_sections() {
    let bundle = digiwarr_source_plan();
    let unit = &bundle.sources["TPD1A2A.PAS"];
    assert!(unit.starts_with("{ tpdecomp: reconstructed from DIGIWARR.EXE (Turbo Pascal 7.0) }\nunit TPD1A2A;"));
    assert!(!unit.contains("procedure P002F"));
    assert!(unit.rsplit_once("end.").is_some_and(|(_, tail)| tail.chars().count() <= 4));
    assert!(unit.contains("\nbegin\n"));
    let unit = &bundle.sources["TPD19FF.PAS"];
    assert!(!unit.contains("procedure P010F"));
    assert!(unit.trim_end().ends_with("begin\nend."));
    let unit = &bundle.sources["TPD0BB0.PAS"];
    assert!(!unit.contains("procedure P0B8F"));
    assert!(unit.contains("  P00DB;"));
    assert!(unit.contains("Word((@F03DC)^) := 2886;"));
}

#[test]
fn visible_text_io_supplies_the_data_base() {
    let bundle = digiwarr_bundle();
    let unit = &bundle.sources["TPD0C6B.PAS"];
    // A Pascal WriteLn makes TPC reserve the two bytes at DS:0050h.
    assert!(bundle.sources["TPD1A2A.PAS"].contains("WriteLn("));
    assert!(!unit.contains("  P0050:"));
    if bundle.binaries.contains_key("SYSTEM.TPU") {
        assert!(unit.contains("  LinkedDataPrefix: array[0..869] of Byte = ("));
        assert!(!unit.contains("  F0052:"));
    } else {
        assert!(unit.contains("  F0052: array[0..789] of Byte;"));
    }
    assert!(unit.contains("  G03B8: Integer;"));
}

#[test]
fn digiwarr_link_order_is_paragraph_order() {
    let bundle = digiwarr_bundle();
    let main_uses = bundle.sources["DIGIWARR.PAS"].lines().find(|line| line.starts_with("uses "));
    assert_eq!(main_uses, Some(concat!(
        "uses TPD1A34, TPD1A2A, Dos, TPD19FF, TPD0C6B, ",
        "TPD174C, TPD0BB0, TPD0176;",
    )));
    assert!(!bundle.sources["TPD19FF.PAS"].lines().any(|line| line.starts_with("uses ")));
}

#[test]
fn digiwarr_var_model_survives_odd_word_field() {
    use tpdecomp_rs::exe::{decode_main, pre_entry_layout, split_main};
    use tpdecomp_rs::helpers::shape_offsets;
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::s5::{var_core, LayoutFlags};

    let image = parse_mz_bytes(RAW).unwrap();
    let main = decode_main(&image);
    let split = split_main(&main.instructions, true).unwrap();
    let prefix = pre_entry_layout(&main.pre_entry, &main.pre_entry_relocs);
    let code: Vec<_> = prefix.verified_instructions().chain(&main.instructions[split.body])
        .cloned().collect();

    let system = main.system_segment.unwrap();
    let system_end = image.relocation_segment_ranges().into_iter()
        .find_map(|(start, end)| (start == system).then_some(end)).unwrap();
    let helpers = shape_offsets(&image.image[(system * 16) as usize..(system_end * 16) as usize])
        .into_iter().map(|(offset, shape)| (offset, shape.name)).collect();
    let data_paragraph = image.reloc_targets().into_iter().max().unwrap();
    let data_size = (image.ss - data_paragraph) * 16;
    let flags = LayoutFlags { conservative_bytes: false, scalar_bytes: true, scalar_run_max: 32, runtime_evidence: false };
    let items = var_core(&code, &[], data_size, &helpers, &flags).expect("variable model declined");

    assert!(!items.iter().any(|(kind, offset, _)| {
        *offset == 0x4A7 && matches!(kind.as_str(), "word" | "integer")
    }));
    for address in 0x4A6..=0x4A8 {
        assert!(items.iter().any(|(_, offset, size)| (*offset..*offset + size).contains(&address)),
            "no variable-model item covers DS:{address:04X}h");
    }
}

#[test]
fn length_loops_leave_the_saved_byte_to_the_compiler() {
    let files = &digiwarr_source_plan().sources;
    for file in ["DIGIWARR.PAS", "TPD0176.PAS", "TPD0BB0.PAS", "TPD0C6B.PAS"] {
        let text = &files[file];
        let mut count = 0;
        for (start, _) in text.match_indices("  for L257 := 1 to Length(A") {
            // A nested procedure can have its own var section before this loop.
            let (_, after_counter) = text[..start].rsplit_once("\n  L257: Byte;\n").unwrap();
            assert!(!after_counter.starts_with("  L258: Byte;"), "{file}");
            count += 1;
        }
        assert!(count > 0, "{file}");
    }
}

#[test]
fn frame_untyped_partition() {
    use std::collections::HashSet;
    use tpdecomp_rs::exe::analyse_linked_code;
    use tpdecomp_rs::frame_layout::{partition_locals, FrameEvidence};
    use tpdecomp_rs::helpers::shape_offsets;
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::s2::sweep_frame_untyped;
    use tpdecomp_rs::s6::disassemble_rs;

    let image = parse_mz_bytes(RAW).unwrap();
    let paragraph = 0xBB0;
    let code = analyse_linked_code(&image, paragraph).unwrap();
    let base = (paragraph * 16) as usize;
    let segment = &image.image[base..base + code.size as usize];
    let (start, body) = code.spans.into_iter().find_map(|(start, end)| {
        let body = disassemble_rs(&segment[start as usize..end as usize], start, &HashSet::new());
        body.iter().any(|insn| insn.addr == 0x389).then_some((start, body))
    }).expect("missing span with instruction at 0389h");
    assert_eq!(start, 0x346);

    let system = 0x1A34;
    let system_end = image.relocation_segment_ranges().into_iter()
        .find_map(|(start, end)| (start == system).then_some(end)).unwrap();
    let helpers = shape_offsets(&image.image[(system * 16) as usize..(system_end * 16) as usize])
        .into_iter().map(|(offset, shape)| (offset, shape.name)).collect();
    let files = sweep_frame_untyped(&body, &helpers);
    // The address at BP-1536 belongs to the call preceding Assign.
    assert_eq!(files, HashSet::from([1666]));

    let evidence = FrameEvidence { untyped: files.into_iter().collect(), ..Default::default() };
    let (decls, locals) = partition_locals(&body, 0x682, 0, &evidence).expect("frame partition declined");
    assert!(!decls.contains(&("L1536".into(), "file".into(), 128)));
    assert!(decls.contains(&("L1666".into(), "file".into(), 128)));
    assert!(!locals.contains_key(&1536));
    assert_eq!(locals[&1666], ("L1666".into(), "file".into()));
    assert_eq!(decls.iter().map(|(_, _, size)| size).sum::<i64>(), 0x682);
}

#[test]
fn frame_buf_partition() {
    use std::collections::HashSet;
    use tpdecomp_rs::exe::analyse_linked_code;
    use tpdecomp_rs::frame_layout::{partition_locals, FrameEvidence};
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::s6::disassemble_rs;

    let image = parse_mz_bytes(RAW).unwrap();
    let paragraph = 0xBB0;
    let code = analyse_linked_code(&image, paragraph).unwrap();
    let base = (paragraph * 16) as usize;
    let segment = &image.image[base..base + code.size as usize];
    let body_at = |start| {
        let end = code.spans.iter()
            .find_map(|&(lo, hi)| (lo == start).then_some(hi)).unwrap();
        disassemble_rs(&segment[start as usize..end as usize], start, &HashSet::new())
    };

    let evidence = FrameEvidence {
        untyped: [1536, 1666].into(),
        buffers: [(768, 768)].into(),
        ..Default::default()
    };
    let (decls, locals) = partition_locals(&body_at(0x346), 0x682, 0, &evidence).unwrap();
    assert!(decls.contains(&("L768".into(), "array[0..767] of Byte".into(), 768)));
    assert_eq!(locals[&768], ("L768".into(), "buf".into()));
    assert_eq!(decls.iter().map(|(_, _, size)| size).sum::<i64>(), 0x682);

    let body = body_at(0x771);
    let arguments_only = FrameEvidence {
        untyped: [896].into(),
        arguments: [1668].into(),
        ..Default::default()
    };
    let evidence = FrameEvidence {
        buffers: [(1668, 768)].into(),
        pointers: [900].into(),
        ..arguments_only.clone()
    };
    let (decls, locals) = partition_locals(&body, 2438, 0, &evidence).unwrap();
    assert!(decls.contains(&("L1668".into(), "array[0..767] of Byte".into(), 768)));
    assert_eq!(locals[&1668], ("L1668".into(), "buf".into()));
    assert!(decls.contains(&("L900".into(), "Pointer".into(), 4)));
    assert_eq!(locals[&900], ("L900".into(), "pointer".into()));
    assert!(!locals.contains_key(&898));
    assert_eq!(decls.iter().map(|(_, _, size)| size).sum::<i64>(), 2438);

    let (decls, locals) = partition_locals(&body, 2438, 0, &arguments_only).unwrap();
    assert!(decls.contains(&("L1668".into(), "string".into(), 256)));
    assert_eq!(locals[&900], ("L900".into(), "word".into()));
}

fn digiwarr_global_sweep_inputs() -> (
    i64,
    std::collections::HashMap<i64, String>,
    Vec<Vec<tpdecomp_rs::s6::MInsn>>,
) {
    use tpdecomp_rs::exe::{analyse_linked_code, decode_main, split_main};
    use tpdecomp_rs::helpers::shape_offsets;
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::s6::disassemble_rs;

    let image = parse_mz_bytes(RAW).unwrap();
    let main = decode_main(&image);
    let split = split_main(&main.instructions, true).unwrap();
    let system = main.system_segment.unwrap();
    let system_end = image.relocation_segment_ranges().into_iter()
        .find_map(|(start, end)| (start == system).then_some(end)).unwrap();
    let helpers = shape_offsets(&image.image[(system * 16) as usize..(system_end * 16) as usize])
        .into_iter().map(|(offset, shape)| (offset, shape.name)).collect();

    let mut bodies = vec![main.instructions[split.body].to_vec()];
    for paragraph in [0x176, 0xBB0, 0x174C] {
        let code = analyse_linked_code(&image, paragraph).unwrap();
        let base = paragraph * 16;
        let relocations = image.relocs.iter()
            .filter_map(|&(holder, offset)| (holder == paragraph).then_some(offset)).collect();
        for (start, end) in code.spans {
            let bytes = &image.image[(base + start) as usize..(base + end) as usize];
            bodies.push(disassemble_rs(bytes, start, &relocations));
        }
    }
    (system, helpers, bodies)
}

#[test]
fn sweep_untyped_offsets_globals() {
    use std::collections::HashSet;
    use tpdecomp_rs::s2::{sweep_file_offsets, sweep_untyped_offsets};

    let (system, helpers, bodies) = digiwarr_global_sweep_inputs();
    let bodies: Vec<_> = bodies.iter().map(Vec::as_slice).collect();
    let untyped = sweep_untyped_offsets(&bodies, system, &helpers);
    assert!(HashSet::from([0x4C4, 0x8600, 0xC612]).is_subset(&untyped));
    assert!(!untyped.contains(&0xC92A));
    let text = sweep_file_offsets(&bodies, &helpers);
    assert!(untyped.is_disjoint(&text));
}

#[test]
fn sweep_buf_offsets_globals() {
    use indexmap::IndexMap;
    use std::collections::HashSet;
    use tpdecomp_rs::s2::sweep_buf_offsets;

    let (_, helpers, bodies) = digiwarr_global_sweep_inputs();
    let (buffers, pointers) = sweep_buf_offsets(bodies.iter().map(Vec::as_slice), &helpers);
    assert_eq!(buffers, IndexMap::from([(0x4DA, 25600)]));
    assert_eq!(pointers, HashSet::from([0x3BC, 0xC60A]));
}

#[test]
fn untyped_text_spans_disjoint() {
    use std::collections::HashSet;
    use tpdecomp_rs::exe::analyse_linked_code;
    use tpdecomp_rs::helpers::shape_offsets;
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::s2::{sweep_frame_files, sweep_frame_untyped};
    use tpdecomp_rs::s6::disassemble_rs;

    let image = parse_mz_bytes(RAW).unwrap();
    let system = 0x1A34;
    let system_end = image.relocation_segment_ranges().into_iter()
        .find_map(|(start, end)| (start == system).then_some(end)).unwrap();
    let helpers = shape_offsets(&image.image[(system * 16) as usize..(system_end * 16) as usize])
        .into_iter().map(|(offset, shape)| (offset, shape.name)).collect();
    let relocations = HashSet::new();
    for paragraph in [0x176, 0xBB0, 0x174C] {
        let code = analyse_linked_code(&image, paragraph).unwrap();
        let base = paragraph * 16;
        for (start, end) in code.spans {
            let bytes = &image.image[(base + start) as usize..(base + end) as usize];
            let body = disassemble_rs(bytes, start, &relocations);
            let text = sweep_frame_files(&body, &helpers);
            let untyped = sweep_frame_untyped(&body, &helpers);
            assert!(text.is_disjoint(&untyped), "overlapping file depths at {paragraph:04X}h:{start:04X}h");
        }
    }
}

#[test]
#[ignore = "requires the installed Turbo Pascal 7.0 runtime library"]
fn recovers_digiwarr_system_tpu() {
    use sha2::{Digest, Sha256};
    use std::path::Path;
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::system_recovery::{recover_system, stock_coverage};
    use tpdecomp_rs::toolchain::bundled_tpls_at;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let libraries = bundled_tpls_at(root).unwrap();
    let library = &libraries["7.0"];
    let image = parse_mz_bytes(RAW).unwrap();
    let sys = 0x1A34;
    let recovered = recover_system(&image, sys, library).unwrap();
    assert!(recovered.data_prefix.len() > 2);
    assert_eq!(format!("{:x}", Sha256::digest(&recovered.tpu)),
        "0329a6a017dea4b16d8fd683260c2f4250e42f55b09ed7b1711bc5d9059e9556");
    let coverage = stock_coverage(RAW, RAW, sys, sys, library).unwrap();
    assert_eq!((coverage.kept, coverage.required), (26, 26));
    assert_eq!(coverage.calls_to_missing, 0);
    assert!(coverage.byte_perfect);
}

#[test]
fn plans_digiwarr_linked_procedure_bodies() {
    use tpdecomp_rs::bundle_render::prepare_unit_routines;
    use tpdecomp_rs::exe::{bundle_layout, decode_main, plan_linked_bodies, plan_linked_unit, qualify_segments};
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::s1b::SpanCtx;
    use tpdecomp_rs::unit_text::{render_linked_procedures, LinkedProcedureOptions, UnitDeclarations, UnitPreamble};

    let exe = parse_mz_bytes(RAW).unwrap();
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
    }, LinkedProcedureOptions { assembly: &Default::default(),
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
