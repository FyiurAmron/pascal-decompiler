#![cfg(not(feature = "python"))]

use tpdecomp_rs::bundle_render::BundleFiles;

#[path = "native_helpers/gotos.rs"]
mod gotos;

const RAW: &[u8] = include_bytes!("../corpus/DIGIWARR.EXE");

#[test]
fn digiwarr_main_shell_procedures_keep_headers() {
    if std::env::var_os("TPDECOMP_MAIN_PROCS_AS_UNITS").is_some() {
        run_default_route_case("digiwarr_main_shell_procedures_keep_headers", None);
        return;
    }
    let bundle = digiwarr_source_plan();
    let headers: Vec<_> = bundle.sources["DIGIWARR.PAS"].lines().filter(|line| {
        line.starts_with("procedure TPD_CODE_PREFIX") || line.starts_with("function TPD_CODE_PREFIX")
    }).collect();
    assert_eq!(headers, [
        "procedure TPD_CODE_PREFIX_00;",
        "procedure TPD_CODE_PREFIX_01;",
        // 02 through 05 are nested in 06 and take its frame as their link.
        "procedure TPD_CODE_PREFIX_06;",
        "procedure TPD_CODE_PREFIX_02(A0: Word; A1: Word; A2: Byte);",
        "procedure TPD_CODE_PREFIX_03(A0: Word; A1: Word; A2: string);",
        "function TPD_CODE_PREFIX_04: Byte;",
        "procedure TPD_CODE_PREFIX_05;",
        "procedure TPD_CODE_PREFIX_07;",
        "procedure TPD_CODE_PREFIX_08;",
        "procedure TPD_CODE_PREFIX_09;",
        "procedure TPD_CODE_PREFIX_0B;",
        "procedure TPD_CODE_PREFIX_0A(A0: Byte; A1: string);",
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
    assert!(text.contains("if Byte(BC826) in [59..66] then P8A7D(0);"));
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
fn dos_vectors_keep_the_saved_pointer_and_interrupt_entry() {
    let unit = &digiwarr_source_plan().sources["TPD174C.PAS"];
    for stmt in [
        "Dos.SetIntVec(28, Pointer(F85E0));",
        "procedure P27F9; interrupt;",
        "Dos.GetIntVec(28, Pointer(F85E0));",
        "Dos.SetIntVec(28, @P27F9);",
        "Port[904] := A0;",
        "Port[64] := Lo(GC822 div 1);",
    ] {
        assert_eq!(unit.matches(stmt).count(), 1, "{stmt}");
    }
}

#[test]
fn filename_workspace_is_reused_by_nested_byte_bounds() {
    let unit = &digiwarr_source_plan().sources["TPD0C6B.PAS"];
    let body = unit.split_once("procedure P5CCE;").unwrap().1
        .split_once("\nend;\nprocedure ").unwrap().0;
    assert!(body.contains("Assign(L138, L4188 + '.fld');"));
    assert!(!body.contains("L141: Byte;") && !body.contains("L142: Byte;"));
    let write = body.split_once("for L140 := 0 to ").unwrap().1
        .split_once("for L139 := 0 to ").unwrap().1;
    assert!(write.contains("Write(Typed138, Cells4172C50[L139, L140]);"));
}

#[test]
fn digiwarr_goto_ratchet() {
    let plan = digiwarr_source_plan();
    gotos::assert_gotos(plan, &[]);
    let unit = &plan.sources["TPD0C6B.PAS"];
    assert!(unit.contains(concat!(
        "if (Rows762[L764, 0] in [13..14]) and (L262 = 'OFF') then begin\n",
        "            Rows762[L764, 1] := 0;\n",
        "          end else P1B03;",
    )));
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
        assert!(text.contains("      119: TPD_CODE_PREFIX_01;\n    end;\n  until False;\n"));
        assert!(!text.contains("call TPD_CODE_PREFIX_01"));
    }
}

fn run_default_route_case(test: &str, mode: Option<&str>) {
    check_default_route_case(spawn_default_route_case(test, mode));
}

fn spawn_default_route_case(test: &str, mode: Option<&str>) -> std::process::Child {
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command.args(["--exact", test]).stdout(std::process::Stdio::piped());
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
fn linked_prefix_main_is_pascal() {
    let trial = digiwarr_source_plan().low_prefix_trial.as_ref().unwrap();
    let main = &trial.sources["DIGIWARR.PAS"];
    assert!(main.contains("LinkedDataPrefix[0] := Byte(L2);"));
    assert!(main.contains("until TPD19FF.P0000_U19FF or ((G85EC and 1) = 1) or (L261 = LinkedDataPrefix[0]);"));
    assert!(!main.lines().any(|line| line.trim().eq_ignore_ascii_case("asm")));
}

#[test]
fn ordinary_real_tables_use_the_declared_gap() {
    let plan = digiwarr_source_plan();
    let unit = &plan.sources["TPD174C.PAS"];
    assert!(unit.contains("implementation\nuses TPD0C6B, "));
    assert!(unit.contains(concat!(
        "R02C0: packed record P: array[1..622] of Byte;\n",
        "    A: array[0..27] of Real\n  end absolute F0052;",
    )));
    assert_eq!(unit.matches(concat!(
        "R0332: packed record P: array[1..4] of Byte;\n",
        "    A: array[-122..8] of Real\n  end absolute F0052;",
    )).count(), 2);
    assert!(unit.contains("R02C0.A[Ord(Fields18[0]) mod 16]"));
    assert_eq!(unit.matches("R0332.A[").count(), 3);
    let linked = &plan.low_prefix_trial.as_ref().unwrap().sources;
    assert!(linked["DIGIWARR.PAS"].contains("TPD19FF, TPD174C, TPD0C6B, TPD0BB0"));
    assert!(!linked["TPD174C.PAS"].contains("absolute F0052;"));
}

#[test]
fn shared_prefix_and_descending_table_use_the_same_owner() {
    let trial = digiwarr_source_plan().low_prefix_trial.as_ref().unwrap();
    assert!(trial.sources["TPD174C.PAS"].contains("LinkedDataPrefix: array[0..869]"));
    let unit = &trial.sources["TPD0176.PAS"];
    assert!(unit.contains("W002E: array[-22..127] of Word absolute LinkedDataPrefix;"));
    assert!(unit.contains(".F0 := W002E[0];"));
    assert!(unit.contains("Lookup001EC1.A[8 - ShortInt(L2)]"));
    assert!(trial.sources["TPD0C6B.PAS"].contains("P26DD := L763 shl 7 + 6;"));
    let indexed = &trial.sources["TPD174C.PAS"];
    assert_eq!(indexed.matches("case Ord(Fields18[3]) of").count(), 2);
    assert!(indexed.contains("GC80E := Regs8612.CX shr 1;"));
    assert!(!indexed.contains("call near ptr P006F"));
    assert!(unit.contains("procedure P112A(A0: TP112AData; A1: Boolean);"));
}

#[test]
fn digiwarr_byte_copies_render() {
    let files = &digiwarr_source_plan().sources;
    for counter in ["L1538", "L1666"] {
        assert!(files["TPD0BB0.PAS"].contains(&format!(
            "for {counter} := 0 to 767 do Pad1[{counter}] := 0;"
        )));
    }
    assert!(files["TPD0BB0.PAS"].contains("P044B(TP044BBytes(Pad1));"));
    assert!(files["TPD0176.PAS"].contains("P0464(TP0464Bytes(L904));"));
    assert!(files["TPD0176.PAS"].contains("TPD0BB0.TPDR0BB0(TTPDR0BB0Bytes(L904), TTPDR0BB0Bytes(Pad1), True);"));
    assert!(files["TPD0BB0.PAS"].contains("procedure TPDR0BB0(L768: TTPDR0BB0Bytes; L1536: TTPDR0BB0Bytes; A2: Boolean);"));
    assert!(files["TPD0C6B.PAS"].contains("P04E8(TP04E8Bytes(L1504), TP04E8Bytes(Pad4), False, False);"));
    assert!(files["TPD0C6B.PAS"].contains("P05AD(TP05ADBytes(Pad2), True);"));
    let main = &files["DIGIWARR.PAS"];
    assert!(main.lines().any(|line| line == "  B85FA := B04A6;"));
    assert!(!main.contains("mov byte ptr [85FAh], al"));
    let unit = &files["TPD174C.PAS"];
    assert!(unit.lines().any(|line| line == "  BA7A6 := B8657;"));
    assert!(unit.lines().any(|line| line == "  BC816 := B8656;"));
}

#[test]
fn nested_calls_keep_their_result_and_string_arguments() {
    let files = &digiwarr_source_plan().sources;
    assert!(files["TPD0176.PAS"].contains("if P0422(L2) <> P0422(L4) then"));
    for line in ["if P5BCD then Exit;", "P5AD9(L10);", "if L10 = '' then Exit;"] {
        assert!(files["TPD0C6B.PAS"].lines().any(|s| s.trim() == line), "{line}");
    }
}

#[test]
fn shifted_dispatch_follows_the_guarded_calls_and_keeps_child_arguments() {
    let files = &digiwarr_source_plan().sources;
    let unit = &files["TPD0176.PAS"];
    assert!(unit.contains(concat!(
        "if L9131 = 0 then begin\n      P173A(A0_P357A, A2);\n      P1291;\n",
        "    end;\n    case TriplesA0Left[A0_P357A * 3] of",
    )));
    assert!(unit.contains("P0422(ShortInt(P1EF5(RowsA0_P357A[A0_P357A, 1])))"));
    assert!(files["TPD0C6B.PAS"].contains("P5A0B := Boolean(P007B);"));
    assert!(files["TPD0C6B.PAS"].contains("in [13, 84, 116]) then Exit;"));
    for callee in ["P284A", "P289A"] {
        assert!(unit.contains(&format!("{callee}(RowsA0[A0_P357A, 0], True);")));
    }
    assert!(files["TPD0C6B.PAS"].contains("G04BB := L20;\n  G04C4 := L30;"));
}

#[test]
fn packed_byte_copy_preserves_the_row() {
    let unit = &digiwarr_source_plan().sources["TPD0176.PAS"];
    assert!(unit.contains("Rows[ShortInt(L1)].F8 := Grid9130R413C0D9443.Rows[ShortInt(L1)].F7;"));
}

#[test]
fn captured_flag_guards_signed_dispatch() {
    let unit = &digiwarr_source_plan().sources["TPD0176.PAS"];
    assert!(unit.contains("if L4 <> 0 then Exit;\n  case ShortInt(L2) of"));
}

#[test]
fn signed_row_values_feed_word_cells() {
    let unit = &digiwarr_source_plan().sources["TPD0176.PAS"];
    assert!(unit.contains("Cells[ShortInt(Grid9130R413C0D9443.Rows[ShortInt(L1)].F9)].F19 := 1;"));
    assert!(unit.contains("Cells[ShortInt(Grid9130R413C0D9443.Rows[ShortInt(L1)].F9)].F14 :="));
    assert!(unit.contains("ShortInt(Grid9130R413C0D9443.Rows[ShortInt(L1)].F3) * 20 - ShortInt(L2) * 3 - 3;"));
    assert!(unit.contains("ShortInt(Grid9130R413C0D9443.Rows[ShortInt(L1)].F2) * 20 + ShortInt(L2) * 3 + 3;"));
}

#[test]
fn guarded_string_edits_keep_their_length_tests() {
    let files = &digiwarr_source_plan().sources;
    let unit = &files["TPD0C6B.PAS"];
    assert_eq!(unit.matches("Delete(A0, Length(A0), 1);").count(), 2);
    assert!(unit.contains("while Length(L8C4[ShortInt(L2)]) + 1 < ShortInt(L1) do"));
    assert!(unit.contains("L8C4[ShortInt(L2)] := L8C4[ShortInt(L2)] + ' ';"));
}

#[test]
fn captured_row_copy_uses_the_reloaded_var_parameter() {
    let unit = &digiwarr_source_plan().sources["TPD0C6B.PAS"];
    let body = unit.split_once("function P26DD(var A0: Byte; A1: TSTR8): Word; far;").unwrap().1
        .split_once("procedure P1941;").unwrap().1.split_once("\nend;").unwrap().0;
    assert!(body.contains("RowsA026: array[1..255] of string[26] absolute A0;"));
    assert!(body.contains("while (L4 <= 26) and (RowsA026[L763][L4] in [#32,#44]) do Inc(L4);"));
    assert!(body.contains("while (L5 <= 26) and not (RowsA026[L763][L5] in [#32,#44]) do Inc(L5);"));
    assert!(body.contains("L262 := Copy(RowsA026[L763], L4, L5 - L4);"));
}

#[test]
fn nested_matrix_dispatch_is_pascal() {
    let files = &digiwarr_source_plan().sources;
    let body = files["TPD0C6B.PAS"].split_once("procedure P729E;\n").unwrap().1
        .split_once("\nend;\n").unwrap().0;
    assert!(!body.lines().any(|line| line.trim() == "asm"));
    assert_eq!(body.matches("case L4177 of").count(), 4);
    assert!(body.contains("case ShortInt(Cells4172C50[L4173 + L4175, L4174 + L4176]) of"));
    assert!(files["TPD0176.PAS"].contains("OuterGrid2x4182x50.Rows[Grid9130R413C20D9430."));
}

#[test]
fn nested_calls_keep_hidden_links_out_of_argument_lists() {
    let unit = &digiwarr_source_plan().sources["TPD0C6B.PAS"];
    for line in [
        "procedure P7C73(A0: Word; A1: Word; A2: string);",
        "P7C73(A0, A1 + 1, #198#199);",
        "P7D68(A0 + 6, A1, 'F' + L4, 254, 0);",
        "P9B98(L1 * 10, 0, 147);",
        "Cells4172C50[L4173 + L4175, L4174 + L4176] := 12;",
    ] {
        assert!(unit.contains(line), "{line}");
    }
}

#[test]
fn saved_record_encloses_typed_reads_and_coordinate_retries() {
    let files = &digiwarr_source_plan().sources;
    let unit = &files["TPD0176.PAS"];
    let body = unit.split_once("with RecordView do begin").unwrap().1.split_once("procedure P112A").unwrap().0;
    for line in [
        "Read(Typed138, Rows[Cells[1]]);",
        "if (A1_P9FE5 = 255) or (A2_P9FE5 = 255) then",
        "until (Cells[752] in [0..B04CD]) and (Cells[754] in [0..B04CD]) and",
        "in [0, 5..7, 14, 18, 22, 26]);",
    ] {
        assert!(body.contains(line), "{line}");
    }
    assert!(!body.contains("asm") && !body.contains("goto "));
    assert_eq!(body.matches("P0AA7('USTAW ' + A0);").count(), 2);
}

#[test]
fn linked_byte_and_string_results_preserve_the_callers() {
    let unit = &digiwarr_source_plan().sources["TPD0C6B.PAS"];
    for line in [
        "L3 := Ord(UpCase(Char(P5A81)));",
        "L10 := P6914('fld', False);",
        "L4198 := P6914('scn', Boolean(A2));",
        "P9560(6, 9, L2528, (33 - Length(L2528)) * 3 + (-5), 254);",
        "R3518_11.R[L765].S := L262;",
        "P9ED9('Pole walki: ', L2276);",
        "if not P088C(@L260, 1, False, False, True) then begin",
    ] {
        assert!(unit.contains(line), "{line}");
    }
}

#[test]
fn kept_system_refs_ratchet() {
    let files = &digiwarr_source_plan().sources;
    for file in [
        "DIGIWARR.PAS", "TPD0176.PAS", "TPD0BB0.PAS", "TPD0C6B.PAS",
        "TPD174C.PAS", "TPD19FF.PAS", "TPD1A2A.PAS",
    ] {
        assert!(!files[file].contains("call TPDR1A34"), "{file}");
    }
}

#[test]
fn nested_character_call_and_command_line_indices() {
    let main = &digiwarr_source_plan().sources["DIGIWARR.PAS"];
    assert_eq!(main.matches("  TPD_CODE_PREFIX_0A(").count(), 13);
    assert!(main.contains("G04B2 := P4C9F(False, False);"));
    assert!(main.contains("G04BB := P4C9F(False, False);"));
    assert!(main.contains("L1666: array[0..767] of Byte;"));
    assert!(main.contains("for L1668 := 0 to 767 do L1666[L1668] := 0;"));
    assert!(main.contains("for L2 := 1 to 10 do begin"));
    for local in ["L1672", "L1676"] {
        assert!(main.contains(&format!("{local}: Pointer;")));
    }
    assert!(main.contains("P9FE5(L6419, L6420, L6421, L6422, L6423, L6424, L6425);"));
    assert!(main.contains("P9FE5(255, 255, 255, 255, 255, 255, 255);"));
    assert!(main.contains("TPD_CODE_PREFIX_02(A0, A1, Ord(A2[L257]));"));
    assert_eq!(main.matches("Val(ParamStr(1), L2, L4);").count(), 2);
    assert_eq!(main.matches("if ParamCount > ").count(), 4);
}

#[test]
fn heap_views_preserve_pointer_arguments_and_factor_order() {
    let main = &digiwarr_source_plan().sources["DIGIWARR.PAS"];
    assert!(main.contains("BlockRead(L128, HeapG03B8^, 32114);"));
    assert!(main.contains("THeapBytes(HeapG03B8^)[L130] * B04CF div 100;"));
    assert!(main.contains("Seg(HeapG03B8^), Ofs(HeapG03B8^), 32114"));
}

#[test]
fn guarded_byte_steps_compare_the_correct_half() {
    let files = &digiwarr_source_plan().sources;
    let unit = &files["TPD0BB0.PAS"];
    assert!(unit.contains("if Pad1[L772] < 63 then Inc(Pad1[L772]);"));
    assert!(unit.contains("if L1536[L1540] > L768[L1540] then Dec(L1536[L1540]);"));
    assert!(files["TPD0C6B.PAS"].contains("if L1536[L1540] < L768[L1540] then Inc(L1536[L1540]);"));
}

#[test]
fn indexed_payload_limit_includes_header() {
    let unit = &digiwarr_source_plan().sources["TPD0BB0.PAS"];
    assert!(unit.contains("L132 := Limits03BE[L129].N;"));
    assert!(unit.contains("if Integer(L132) - 50 > 4092 then L132 := 4142;"));
}

#[test]
fn nested_character_position_uses_the_same_string() {
    let unit = &digiwarr_source_plan().sources["TPD0BB0.PAS"];
    assert!(unit.contains("P05B9(140 - Length(A1) * 10 + L257 * 20, A0, Ord(A1[L257]));"));
}

#[test]
fn weighted_buffer_bytes_use_one_based_indices() {
    let unit = &digiwarr_source_plan().sources["TPD0BB0.PAS"];
    let body = unit.split("procedure P0015(").nth(2).unwrap().split("procedure P00DB;").next().unwrap();
    assert!(!body.lines().any(|line| line.trim() == "asm"));
    assert!(body.starts_with("A0: ShortInt; A1: Word);"));
    assert!(body.contains("while (Limits03BE[A0].N >= Integer(L2)) and (Integer(L6) < 4092) do"));
    assert_eq!(unit.matches("L6 := L2 + A1;").count(), 2);
    assert!(body.contains("PByteBlock(Buffers03B6[A0].Buf)^[L2] - 256)"));
    assert!(unit.contains("PByteBlock(G03BC)^[L6] := L4 + 128;"));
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
fn keyboard_buffer_unit_is_pascal() {
    let unit = &digiwarr_source_plan().sources["TPD19FF.PAS"];
    assert!(unit.contains("if Abs(Integer(L6 - L4)) > 2 then begin"));
    assert!(unit.contains("repeat until P0000_U19FF;"));
    assert!(unit.contains("if Mem[$0000:MemW[$0000:1050] + 1024] in [0, 224] then begin"));
    assert!(!unit.lines().any(|line| line.trim().eq_ignore_ascii_case("asm")));
}

#[test]
fn harvested_params_win_over_unanimous() {
    // The reference checks the ordinary bundle, before link verification
    // can alias a unit's public entry points.
    let files = digiwarr_source_plan();
    let text = &files.sources["TPD0C6B.PAS"];
    for needle in [
        "procedure P0214(A0: Byte);", "procedure P0313(A0: Byte);",
        "procedure P0000_U0C6B(A0: Byte);",
        "function P03A0(A0: Word; A1: Word; A2: Integer; A3: Integer): Boolean;",
        "function P0422(A0: Integer): Byte;", "procedure P044B(Pad1: TP044BBytes);",
        "if A0 < 0 then P0422 := 255;", "if B04D8 or A3 then begin",
        "procedure P0104;", "procedure P04CB;",
    ] {
        assert!(text.contains(needle), "{needle}");
    }
}

#[test]
fn graphics_backedges_use_procedure_labels_across_conditionals() {
    let unit = &digiwarr_source_plan().sources["TPD0176.PAS"];
    assert!(unit.contains("    mov ch, 14h\n    L0450:\n    mov cl, 14h\n    L0452:\n"));
    for label in ["L0452", "L0450", "L0590", "L058E"] {
        assert_eq!(unit.matches(&format!("jne {label}\n")).count(), 1);
        assert_eq!(unit.matches(&format!("{label}:\n")).count(), 1);
    }
}

#[test]
fn c7_zero_word_store_stays_basm() {
    let text = &digiwarr_source_plan().sources["TPD0176.PAS"];
    for depth in ["6", "8", "0Ah", "0Ch"] {
        assert!(text.contains(&format!("    mov word ptr [bp - {depth}], 0\n")), "{depth}");
    }
}

#[test]
fn ioresult_check_converts() {
    let files = &digiwarr_source_plan().sources;
    let unit = &files["TPD0BB0.PAS"];
    assert!(unit.contains("  if IOResult <> 0 then P0214(1);"));
    assert!(!unit.contains("call TPDR1A34 + 04EDh"));
    let unit = &files["TPD0176.PAS"];
    assert_eq!(unit.matches("if IOResult <> 0 then P0214(").count(), 11);
    assert!(unit.contains("  if IOResult <> 0 then begin"));
    assert!(!unit.contains("call TPDR1A34 + 04EDh"));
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
fn digiwarr_trivial_cross_call_renders_qualified() {
    // The default policy: no rejected aliases and no forced objects.
    let bundle = digiwarr_bundle();
    let text = &bundle.sources["TPD0176.PAS"];
    assert!(text.contains("  TPD0BB0.P0000;"));
    assert!(!text.lines().any(|line| line == "  P0000;"));
}

#[test]
fn trivial_push_imm_args() {
    let bundle = digiwarr_source_plan();
    let main = &bundle.sources["DIGIWARR.PAS"];
    assert!(main.contains("P0214(3)"));
    assert!(!main.lines().any(|line| line == "  P0214;"));
    assert!(!main.lines().any(|line| line == "  P0313;"));
    assert_eq!(bundle.sources["TPD0BB0.PAS"].matches("P0313(").count(), 5);
}

#[test]
fn digiwarr_decompiles_with_pieces() {
    let bundle = digiwarr_bundle();
    let text = &bundle.sources["DIGIWARR.PAS"];
    assert!(!text.contains("WARNING: compiler glue"));
    assert!(!text.contains("unclassified"));
    assert!(text.contains("{$G+}") && text.contains("{$S-}"));
    assert!(text.contains("procedure TPD_CODE_PREFIX_00;"));
    assert!(!text.contains("possible Pascal short string"));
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
fn digiwarr_tiled_shape_needs_no_retry() {
    let sources = &digiwarr_source_plan().sources;
    let unit = &sources["TPD1A2A.PAS"];
    assert!(unit.contains("if MaxAvail < 350000 then begin"));
    assert!(unit.contains("WriteLn('Potrzebujesz o ', 350000 - MaxAvail,"));
    assert!(!unit.contains("0C92Ah"));
    assert!(!unit.lines().any(|line| line == "var"));
    let host = &sources["TPD0C6B.PAS"];
    assert!(!host.contains("  P0050:"));
    assert!(host.contains("  F0052: array[0..789] of Byte;"));
}

#[test]
fn digiwarr_decoded_units_carry_init_sections() {
    let bundle = digiwarr_source_plan();
    for name in ["TPD0C6B.PAS", "TPD174C.PAS", "TPD0176.PAS"] {
        let unit = &bundle.sources[name];
        assert!(!unit.contains("{ tpdecomp init-entry:"), "{name}: has an init-entry marker");
        assert!(unit.contains("\nbegin\n") && unit.trim_end().ends_with("end."),
            "{name}: missing begin or final end.");
    }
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
fn untyped_file_rows_convert() {
    let bundle = digiwarr_source_plan();
    let text = &bundle.sources["TPD0176.PAS"];
    assert!(text.contains("  Assign(L128, 'digiwarr.dat');"));
    assert!(text.contains("  Reset(L128, 1);"));
    assert!(text.contains("  Close(L128);"));
    assert!(text.contains("  Seek(L128, 0);"));
    assert!(text.contains("{$I-}\ninterface"));
    assert!(!text.contains("{$I+}"));
    let other = &bundle.sources["TPD0BB0.PAS"];
    assert!(other.contains("  Close(L1666);"));
    assert!(other.contains("  Seek(L1666, 518144);"));
    assert!(other.contains("{$I-}"));
    let global = &bundle.sources["TPD174C.PAS"];
    assert!(global.contains("{$I-}"));
    assert!(global.contains("  Seek(GC612, 1165824);"));
}

#[test]
fn block_file_rows_convert() {
    let bundle = digiwarr_source_plan();
    let text = &bundle.sources["TPD0176.PAS"];
    assert!(text.contains("  BlockRead(L128, L132^, 64000);"));
    assert!(text.contains("  BlockRead(L128, B04DA, 9600);"));
    assert!(text.contains("  BlockRead(L128, L904, 768);"));
    let other = &bundle.sources["TPD0BB0.PAS"];
    assert!(other.contains("  BlockRead(L1666, Ptr($A000, 0)^, 64000);"));
    assert!(other.contains("  BlockRead(L1666, L768, 768);"));
    assert!(other.contains("  BlockRead(L896, L900^, 64000);"));
    assert!(other.contains("  BlockRead(L896, L1668, 768);"));
    assert!(other.contains("  BlockRead(L896, B04DA, 25600);"));
    assert!(other.contains("  BlockRead(L1664, Ptr($A000, 0)^, 64000);"));
    assert!(other.contains("  BlockRead(L1664, L768, 768);"));
    assert!(bundle.sources["TPD174C.PAS"].contains("  BlockRead(L140, GC60A^, 40000, L2);"));
}

#[test]
fn move_fillchar_rows_convert() {
    let unit = &digiwarr_source_plan().sources["TPD0BB0.PAS"];
    assert!(unit.contains("  Move(L900^, Ptr($A000, 0)^, 64000);"));
    assert!(unit.contains("  FillChar(G03BC^, 4092, 128);"));
    assert!(unit.contains("  FillChar(Ptr($A000, 0)^, 64000, 0);"));
}

#[test]
fn ioresult_near_zero_rows_convert() {
    let sources = &digiwarr_source_plan().sources;
    let error_unit = &sources["TPD174C.PAS"];
    assert_eq!(error_unit.matches("  if IOResult <> 0 then P064B(True);").count(), 3);
    assert_eq!(error_unit.matches("  if IOResult <> 0 then P064B(False);").count(), 3);
    let retry_unit = &sources["TPD0176.PAS"];
    assert!(retry_unit.contains("  if IOResult = 0 then begin"));
    assert!(retry_unit.contains("procedure P08B4;"));
    assert!(retry_unit.contains("  if IOResult <> 0 then begin\n    P08B4;\n    Exit;\n  end;"));
    assert!(!retry_unit.contains("call near ptr P08B4"));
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
