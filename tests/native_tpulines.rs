#![cfg(not(feature = "python"))]

use tpdecomp_rs::tpulines::{decode_section, reflow_body, LineView};

use tpdecomp_rs::tpu_layout::VarSym;
use tpdecomp_rs::tpulines::{fit_interface_budget, pad_to_total, trail_banners};

const SHORT_UNIT: &str = "unit U;\ninterface\nprocedure P;\nimplementation\nprocedure P;\nbegin\nend.\n";
const UNIT_TAIL: &str = "procedure P;\nimplementation\nprocedure P;\nbegin\nend.\n";

fn integer(name: &str, offset: i64) -> VarSym {
    VarSym {
        name: name.into(), block: 0, offset, size: 2, in_interface: true,
        kind: "integer".into(), tag: 0,
    }
}

#[test]
fn fit_joins_block_drops_comments() {
    let source = concat!(
        "{ TPU symbols from U.TPU }\n{ original paragraph 1BC4h }\nunit U;\ninterface\nuses crt;\nvar\n",
        "  { Synthetic globals reproduce x;\n    more words. }\n",
        "  A: Integer; { ds:0100h }\n  B: Integer; { ds:0102h }\n",
        "procedure P;\nimplementation\nprocedure P;\nbegin\nend.\n",
    );
    let vars = [integer("A", 0), integer("B", 2)];
    let output = fit_interface_budget(source, &vars, &[(0, 0x100)].into(), 7).unwrap();
    assert_eq!(output.lines().take(8).collect::<Vec<_>>(), [
        "unit U; { original paragraph 1BC4h } { TPU symbols from U.TPU }",
        "interface", "uses crt;", "var A, B: Integer;", "procedure P;",
        "implementation", "procedure P;", "begin",
    ]);
}

#[test]
fn fit_unit_line_drops_lowest_priority() {
    let unit = format!("unit {};", "U".repeat(60));
    let notes = [
        "{ original paragraph 1BC4h }", "{ TPU symbols from U.TPU }",
        "{ tpdecomp: reconstructed from X.EXE (Turbo Pascal 7.0) }",
    ];
    let output = trail_banners(&unit, &notes).unwrap();
    assert!(output.contains(notes[0]));
    assert!(output.contains(notes[1]));
    assert!(!output.contains("reconstructed from"));
    assert!(output.chars().count() <= 127);
}

#[test]
fn fit_pads_short_interface() {
    let output = fit_interface_budget(SHORT_UNIT, &[], &Default::default(), 8).unwrap();
    assert_eq!(output.lines().take(8).collect::<Vec<_>>(),
        ["unit U;", "interface", "procedure P;", "", "", "", "implementation", "procedure P;"]);
}

#[test]
fn fit_aborts_over_budget() {
    assert!(fit_interface_budget(SHORT_UNIT, &[], &Default::default(), 2).is_none());
}

#[test]
fn fit_keeps_unmapped_verbatim() {
    let source = format!("unit U;\ninterface\nvar\n  F00: array[0..3] of Byte;\n{UNIT_TAIL}");
    let output = fit_interface_budget(&source, &[], &Default::default(), 8).unwrap();
    assert!(output.lines().any(|line| line == "var F00: array[0..3] of Byte;"));
}

#[test]
fn fit_declines_long_join() {
    let names: Vec<_> = (0..30).map(|i| format!("V{i:04}")).collect();
    assert!(format!("var {}: Integer;", names.join(", ")).chars().count() > 127);
    let mut body = String::from("unit U;\ninterface\nvar\n");
    let vars: Vec<_> = names.iter().enumerate().map(|(i, name)| {
        let offset = i as i64 * 2;
        body.push_str(&format!("  {name}: Integer; {{ ds:{offset:04X}h }}\n"));
        integer(name, offset)
    }).collect();
    body.push_str(UNIT_TAIL);
    assert!(fit_interface_budget(&body, &vars, &[(0, 0)].into(), 9).is_none());
}

#[test]
fn pad_to_total_pads_pre_end() {
    assert_eq!(pad_to_total("a\nend.\n", 4), "a\n\n\nend.\n");
    assert_eq!(pad_to_total("a\nend.\n", 2), "a\nend.\n");
    assert_eq!(pad_to_total("a\nend.\n", 1), "a\nend.\n");
    assert_eq!(pad_to_total("a\nend;", 4), "a\nend;");
}

fn stmt(text: &str, nbytes: i64) -> LineView {
    LineView {
        text: text.into(), nbytes, is_comment: false, has_insn: false,
        plabel: false, cont: false, and_parts: Vec::new(),
    }
}

fn structural(text: &str) -> LineView {
    stmt(text, 0)
}

fn reflow(lines: &[LineView], entries: &[i64]) -> Option<Vec<String>> {
    reflow_body(lines, entries, 8)
}

#[test]
fn decode_declines_framed_record() {
    let section = b"\x00\x00\x00\x00\x0d\x00\
        \x35\x01\x00\x00\x06\x00\x00\x00\x08\x00\x04\x00\
        \x0e\x05\x06\x04\x00\x00\x00\x00\x01\x00\x00\x00\
        \x0c\x00\x02\x00\x0a\x02";
    assert!(decode_section(section, 1, true).is_err());
}

#[test]
fn decode_single_line_bodies_are_bare_headers() {
    let section = b"\x00\x00\x00\x00\x08\x00\
        \xaa\x01\x00\x00\x06\x00\x00\x00\x06\x00\x01\x00\x06\
        \x07\x01\x00\x00\x07\x00\x00\x00\x07\x00\x01\x00\x08\
        \x00\x00\x00\x00\x01\x00\x00\x00\x08\x00\x01\x00\x06";
    let (total, records) = decode_section(section, 2, true).unwrap();
    assert_eq!(total, 8);
    let fields: Vec<_> = records.iter().map(|r| {
        (r.a, r.c, r.eoff, r.begin, r.nlines, r.prologue, r.entries.as_slice())
    }).collect();
    assert_eq!(fields, [(426, 6, 0, 6, 1, 6, &[][..]), (263, 7, 0, 7, 1, 8, &[]), (0, 1, 0, 8, 1, 6, &[])]);
}

#[test]
fn decode_two_line_body_terminates_empty() {
    let section = b"\x00\x00\x00\x00\x08\x00\x03\x01\x00\x00\x05\x00\x00\x00\x06\x00\x02\x00\x0a\x02";
    let (total, records) = decode_section(section, 1, false).unwrap();
    assert_eq!(total, 8);
    let fields: Vec<_> = records.iter().map(|r| (r.a, r.c, r.begin, r.nlines, r.entries.as_slice())).collect();
    assert_eq!(fields, [(259, 5, 6, 2, &[][..])]);
}

#[test]
fn reflow_identity() {
    let lines = [stmt("  A := 1;", 6), stmt("  B := 2;", 6)];
    assert_eq!(reflow(&lines, &[6, 6]).unwrap(), ["  A := 1;", "  B := 2;"]);
}

#[test]
fn reflow_inserts_blanks_for_zero_runs() {
    let lines = [stmt("  A := 1;", 6), stmt("  B := 2;", 6)];
    assert_eq!(reflow(&lines, &[6, 0, 0, 6]).unwrap(), ["  A := 1;", "", "", "  B := 2;"]);
}

#[test]
fn reflow_structural_lines_take_zeros() {
    let lines = [stmt("  if C then Exit;", 10), structural("  begin"),
        stmt("    A := 1;", 6), structural("  end;")];
    assert_eq!(reflow(&lines, &[10, 0, 6, 0]).unwrap(),
        ["  if C then Exit;", "  begin", "    A := 1;", "  end;"]);
}

#[test]
fn reflow_merges_structural_onto_previous() {
    let lines = [stmt("  if C then", 10), structural("  begin"),
        stmt("    A := 1;", 6), structural("  end;")];
    assert_eq!(reflow(&lines, &[10, 6, 0]).unwrap(), ["  if C then begin", "    A := 1;", "  end;"]);
}

#[test]
fn reflow_packs_statement_onto_leading_structural() {
    let lines = [structural("  repeat"), stmt("    A := 1;", 5)];
    assert_eq!(reflow(&lines, &[5, 0]).unwrap(), ["  repeat A := 1;", ""]);
}

#[test]
fn reflow_packs_statements_to_a_sum() {
    let lines = [stmt("  A := 1;", 6), stmt("  B := 2;", 6)];
    assert_eq!(reflow(&lines, &[12]).unwrap(), ["  A := 1; B := 2;"]);
}

#[test]
fn reflow_folds_long_statements() {
    let long = "  if (AAAA = 1) or (BBBB = 2) or (CCCC = 3) or (DDDD = 4) or \
        (EEEE = 5) or (FFFF = 6) or (GGGG = 7) or (HHHH = 8) or (IIII = 9) then X := 1;";
    assert!(long.len() > 127);
    let out = reflow(&[stmt(long, 90)], &[90, 0, 0]).unwrap();
    assert_eq!(out.len(), 3);
    assert!(out.iter().all(|line| line.len() <= 127));
    assert!(out[0].starts_with("  if (AAAA"));
    assert_eq!([out[0].trim(), out[1].trim()].join(" "), long.trim());
}

#[test]
fn reflow_declines_over_budget() {
    let lines = [stmt("  A := 1;", 6), stmt("  B := 2;", 6)];
    assert!(reflow(&lines, &[6]).is_none());
}

#[test]
fn reflow_declines_size_mismatch() {
    assert!(reflow(&[stmt("  A := 1;", 99)], &[6]).is_none());
}

#[test]
fn reflow_retro_packs_trailing_structural() {
    let lines = [structural("  begin"), stmt("    A := 1;", 6), structural("  end;"), structural("  end;")];
    assert_eq!(reflow(&lines, &[0, 6, 0]).unwrap(), ["  begin", "    A := 1;", "  end; end;"]);
}

#[test]
fn reflow_keeps_asm_blocks_verbatim() {
    let nop = LineView { has_insn: true, ..stmt("    nop", 1) };
    let asm = [structural("  asm"), nop.clone(), nop, structural("  end;")];
    assert_eq!(reflow(&asm, &[2, 0, 0, 0]).unwrap(), ["  asm", "    nop", "    nop", "  end;"]);
    assert!(reflow(&asm, &[2, 0, 5, 0]).is_none());
}

#[test]
fn reflow_tolerates_boundary_bytes() {
    assert_eq!(reflow(&[stmt("  A := 1;", 24)], &[28]).unwrap(), ["  A := 1;"]);
    assert!(reflow(&[stmt("  A := 1;", 10)], &[28]).is_none());
}

fn fused_header(nbytes: i64) -> LineView {
    LineView {
        and_parts: vec!["A = 1".into(), "B = 2".into()],
        ..stmt("  if (A = 1) and (B = 2) then begin", nbytes)
    }
}

#[test]
fn reflow_keeps_fused_header_on_single_entry() {
    let lines = [fused_header(33), stmt("    X := 1;", 6), structural("  end;")];
    assert_eq!(reflow(&lines, &[33, 6, 0]).unwrap(),
        ["  if (A = 1) and (B = 2) then begin", "    X := 1;", "  end;"]);
}

#[test]
fn reflow_splits_fused_header_on_two_entries() {
    let lines = [fused_header(30), stmt("    X := 1;", 6), structural("  end;")];
    assert_eq!(reflow(&lines, &[12, 18, 6, 0]).unwrap(),
        ["  if (A = 1) then begin", "    if (B = 2) then begin", "    X := 1;", "    end; end;"]);
}

#[test]
fn reflow_unbraces_single_if_to_pack() {
    let tail = format!("X := '{}';", "p".repeat(104));
    assert!(format!("if C then begin {tail}").len() > 127);
    let expected = format!("  if C then {tail}");
    assert!(expected.len() <= 127);
    let lines = [stmt("  if C then begin", 26), stmt(&format!("    {tail}"), 28), structural("  end;")];
    assert_eq!(reflow(&lines, &[54]).unwrap(), [expected]);
}

#[test]
fn reflow_unbraces_separate_begin_end() {
    let lines = [stmt("  if C then", 20), structural("  begin"),
        stmt("    X := 1;", 28), structural("  end;")];
    assert_eq!(reflow(&lines, &[48]).unwrap(), ["  if C then X := 1;"]);
}

#[test]
fn reflow_declines_unbalanced_unbrace() {
    let lines = [stmt("  X := 1;", 6), structural("  end;"), stmt("  Y := 2;", 6)];
    assert!(reflow(&lines, &[12]).is_none());
}

#[test]
fn reflow_packs_at_column_zero_to_fit() {
    let text = "if (wpisz = 'ZACHOD') and (PRZEPUSTKA = 0) then \
        WriteLn('QUEST-MASTER MOWI CI : BARDZO MI PRZYKRO ALE MUSISZ MIEC PRZEPUSTKE');";
    assert_eq!(text.len(), 127);
    let (head, tail) = text.split_once(" then ").unwrap();
    let lines = [stmt(&format!("  {head} then begin"), 26),
        stmt(&format!("    {tail}"), 28), structural("  end;")];
    assert_eq!(reflow(&lines, &[54]).unwrap(), [text]);
}

#[test]
fn reflow_end_else_begin_carries_jump_bytes() {
    let lines = [stmt("  if A > 1 then", 7), structural("  begin"),
        stmt("    A := 2;", 6), stmt("  end else begin", 2),
        stmt("    B := 3;", 6), structural("  end;")];
    assert_eq!(reflow(&lines, &[7, 0, 6, 2, 6, 0]).unwrap(),
        ["  if A > 1 then", "  begin", "    A := 2;", "  end else begin", "    B := 3;", "  end;"]);
}
