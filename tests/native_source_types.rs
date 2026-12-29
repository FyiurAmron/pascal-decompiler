#![cfg(not(feature = "python"))]

//! Declarations that the finished sources prove more precisely.

use indexmap::IndexMap;
use tpdecomp_rs::bundle_data::name_random_seed;
use tpdecomp_rs::source_layout::refine;

fn files(sources: &[(&str, &str)]) -> IndexMap<String, String> {
    sources.iter().map(|&(name, text)| (name.into(), text.into())).collect()
}

const VIEW: &str = "  G00C4: array[0..1] of Integer absolute System.RandSeed;\n";

#[test]
fn whole_seed_accesses_name_the_system_variable() {
    let mut sources = files(&[
        ("A.PAS", &format!("var\n{VIEW}  L1: Byte;\nbegin\n  LongInt(G00C4) := 5;\nend.\n")),
        ("B.PAS", "begin\n  LongInt(G00C4) := Random(7);\nend.\n"),
    ]);
    name_random_seed(&mut sources);
    assert_eq!(sources["A.PAS"], "var\n  L1: Byte;\nbegin\n  RandSeed := 5;\nend.\n");
    assert_eq!(sources["B.PAS"], "begin\n  RandSeed := Random(7);\nend.\n");
}

#[test]
fn one_word_access_keeps_the_seed_view_everywhere() {
    let original = files(&[
        ("A.PAS", &format!("var\n{VIEW}begin\n  LongInt(G00C4) := 5;\nend.\n")),
        ("B.PAS", "begin\n  G00C4[1] := 0;\nend.\n"),
    ]);
    let mut sources = original.clone();
    name_random_seed(&mut sources);
    assert_eq!(sources, original);
}

/// One procedure of a unit with the given globals, locals and statements.
fn unit(globals: &str, parameters: &str, locals: &str, body: &str) -> String {
    let header = format!("procedure P0000{parameters};\n");
    let locals = if locals.is_empty() { String::new() } else { format!("var\n{locals}") };
    format!("unit TPD0001;\ninterface\nvar\n{globals}{header}implementation\n{header}{locals}begin\n{body}end;\nend.\n")
}

fn refined(source: String, main: &str) -> (String, String) {
    let mut sources = files(&[("TPD0001.PAS", &source), ("M.PAS", main)]);
    refine(&mut sources, Default::default());
    let main = sources.swap_remove("M.PAS").unwrap();
    (sources.swap_remove("TPD0001.PAS").unwrap(), main)
}

#[test]
fn byte_with_only_zero_and_one_is_boolean() {
    let source = unit("  B0100: Byte; { ds:0100h }\n", "", "",
        "  B0100 := 1;\n  if (B0100 <> 0) and (G0102 = 3) then B0100 := 0;\n");
    let (unit, main) = refined(source, "begin\n  while TPD0001.B0100 = 0 do Inc(G0102);\nend.\n");
    assert!(unit.contains("  B0100: Boolean; { ds:0100h }\n"), "{unit}");
    assert!(unit.contains("  B0100 := True;\n  if B0100 and (G0102 = 3) then B0100 := False;\n"), "{unit}");
    assert_eq!(main, "begin\n  while not B0100 do Inc(G0102);\nend.\n");
}

#[test]
fn other_uses_keep_the_byte() {
    // `B = 1` compares with 1, `B` with 0.
    for (body, main) in [
        ("  B0100 := 1;\n  if B0100 = 1 then Exit;\n", ""),
        ("  B0100 := 1;\n  if B0100 <> 0 then Exit;\n", "  B0100 := 2;\n"),
        ("  B0100 := 1;\n  if B0100 <> 0 then Exit;\n", "  ReadLn(B0100);\n"),
        // Nothing sets it, or nothing tests it.
        ("  B0100 := 0;\n  if B0100 <> 0 then Exit;\n", ""),
        ("  B0100 := 1;\n", ""),
    ] {
        let source = unit("  B0100: Byte;\n", "", "", body);
        let main = format!("begin\n{main}end.\n");
        assert_eq!(refined(source.clone(), &main), (source, main));
    }
}

#[test]
fn unread_bytes_are_flags_beside_a_flag_or_with_both_values() {
    let stores = "  B0100 := 0;\n  B0101 := 1;\n  B0103 := 1;\n  B0104 := 1;\n";
    let globals = "  B0100: Byte;\n  B0101: Byte;\n  F0102: Byte;\n  B0103: Byte;\n  B0104: Byte;\n";
    let (text, _) = refined(unit(globals, "", "", stores), "begin\nend.\n");
    assert!(text.contains("  B0100 := False;\n  B0101 := True;\n  B0103 := 1;\n  B0104 := 1;\n"), "{text}");
    // A Boolean at the next address.
    let known = globals.replace("F0102: Byte", "B0102: Boolean");
    let (text, _) = refined(unit(&known, "", "", stores), "begin\nend.\n");
    assert!(text.contains("  B0103 := True;\n  B0104 := True;\n"), "{text}");
}

#[test]
fn range_checks_keep_every_declared_type() {
    let source = unit("  B0100: Byte;\n", "", "", "  B0100 := 1;\n  {$R+} if B0100 <> 0 then Exit; {$R-}\n");
    assert_eq!(refined(source.clone(), "").0, source);
}

#[test]
fn parameter_takes_the_type_of_every_cast() {
    let source = unit("", "(A0: Word)", "", "  if Integer(A0) < 3 then Exit;\n");
    let (unit, _) = refined(source.clone(), "begin\n  P0000(7);\nend.\n");
    assert_eq!(unit.matches("procedure P0000(A0: Integer);").count(), 2);
    assert!(unit.contains("  if A0 < 3 then Exit;"));
    // The constant would not compile, and a mixed use needs its cast.
    assert_eq!(refined(source.clone(), "begin\n  P0000(40000);\nend.\n").0, source);
    let mixed = source.replace("then Exit", "then G0102 := A0");
    assert_eq!(refined(mixed.clone(), "begin\n  P0000(7);\nend.\n").0, mixed);
}

#[test]
fn unread_pointer_is_a_var_parameter() {
    let source = unit("  G0102: Word;\n  B0104: Byte;\n", "(A0: Pointer)", "", "  Exit;\n");
    let (unit, main) = refined(source.clone(), "begin\n  P0000(@G0102);\nend.\n");
    assert_eq!(unit.matches("procedure P0000(var A0: Word);").count(), 2);
    assert_eq!(main, "begin\n  P0000(G0102);\nend.\n");
    // Callers that disagree leave it untyped.
    assert_eq!(refined(source.clone(), "begin\n  P0000(@G0102);\n  P0000(@B0104);\nend.\n").0, source);
}

#[test]
fn character_argument_names_the_case_labels() {
    let source = unit("  C0100: Char;\n", "(A0: Byte)", "",
        "  case A0 of\n    39, 107: Exit;\n    13: case G0102 of\n        65: Exit;\n      end;\n  end;\n");
    let (unit, main) = refined(source, "begin\n  P0000(Ord(C0100));\nend.\n");
    assert!(unit.contains("  case A0 of\n    '''', 'k': Exit;\n    #13: case G0102 of\n        65: Exit;\n"), "{unit}");
    assert_eq!(main, "begin\n  P0000(C0100);\nend.\n");
}

#[test]
fn overlay_becomes_the_array_and_the_bytes_beside_it() {
    // Element 0 is no string. Its bytes are variables before the array.
    let source = unit(concat!("  G0100: Word; { ds:0100h }\n", "  F0102: ShortInt; { unreferenced gap at ds:0102h }\n",
        "  F0103: array[0..32] of Byte; { unreferenced gap at ds:0103h }\n",
        "  G0103: array[0..2] of string[10] absolute F0103;\n", "  G0124: Word; { ds:0124h }\n"), "", "",
        "  G0103[G0100] := '';\n  if Byte(G0103[0][4]) <> 7 then Exit;\n");
    let (unit, _) = refined(source, "");
    assert!(unit.contains(concat!("  G0100: Word; { ds:0100h }\n", "  F0102: ShortInt; { unreferenced gap at ds:0102h }\n",
        "  F0103: ShortInt; { unreferenced gap at ds:0103h }\n", "  F0104: array[0..2] of Byte; { unreferenced gap at ds:0104h }\n",
        "  B0107: Byte; { ds:0107h }\n", "  F0108: array[0..5] of Byte; { unreferenced gap at ds:0108h }\n",
        "  G010E: array[1..2] of string[10]; { ds:010Eh }\n", "  G0124: Word; { ds:0124h }\n")), "{unit}");
    assert!(unit.contains("  G010E[G0100] := '';\n  if B0107 <> 7 then Exit;\n"), "{unit}");
}

#[test]
fn overlay_skips_variables_of_another_type() {
    let source = unit(concat!("  F0100: array[0..3] of Byte; { unreferenced gap at ds:0100h }\n",
        "  B0104: Byte; { ds:0104h }\n", "  F0105: ShortInt; { unreferenced gap at ds:0105h }\n",
        "  F0106: array[0..7] of Byte; { unreferenced gap at ds:0106h }\n", "  G010E: Word; { ds:010Eh }\n",
        "  G0100: array[0..6] of Integer absolute F0100;\n"), "", "", "  G0100[G010E] := B0104;\n");
    let (unit, _) = refined(source, "");
    assert!(unit.contains("  G0106: array[3..6] of Integer; { ds:0106h }\n"), "{unit}");
    assert!(unit.contains("  G0106[G010E] := B0104;\n"), "{unit}");
}

#[test]
fn whole_elements_of_a_gap_belong_to_the_array() {
    for (gap, high) in [(23, 4), (22, 2)] {
        let source = unit(&format!(concat!("  G0100: array[1..2] of string[11]; {{ ds:0100h }}\n",
            "  F0118: array[0..{}] of Byte; {{ unreferenced gap at ds:0118h }}\n", "  G{:04X}: Word; {{ ds:0 }}\n"),
            gap, 0x119 + gap), "", "", "  Exit;\n");
        let (unit, _) = refined(source, "");
        assert!(unit.contains(&format!("  G0100: array[1..{high}] of string[11];")), "{unit}");
        assert_eq!(unit.contains("F0118"), high == 2);
    }
}

fn refined_locals(lines: &str, body: &str) -> String {
    let (unit, _) = refined(unit("", "", lines, body), "");
    unit.split_once("implementation\n").unwrap().1.lines()
        .filter(|line| line.starts_with("  ") && (line.contains(": ") || line.contains(":= ''")))
        .map(|line| line.trim().to_owned()).collect::<Vec<_>>().join(" ")
}

#[test]
fn alignment_recreates_only_some_fillers() {
    let locals = |lines: &str| refined_locals(lines, "  Exit;\n");
    // A word starts at an even offset, a byte takes the next one.
    assert_eq!(locals("  L1: Byte;\n  Pad1: Byte;\n  L4: Word;\n"), "L1: Byte; L4: Word;");
    assert_eq!(locals("  L1: Byte;\n  Pad1: Byte;\n  L3: Byte;\n"), "L1: Byte; Pad1: Byte; L3: Byte;");
    assert_eq!(locals("  L2: Word;\n  Pad1: array[0..1] of Byte;\n  L6: Word;\n"),
        "L2: Word; Pad1: Integer; L6: Word;");
    // The frame ends at an even offset.
    assert_eq!(locals("  L1: Byte;\n  Pad1: Byte;\n"), "L1: Byte;");
    assert_eq!(locals("  L2: Word;\n  Pad1: Byte;\n"), "L2: Word; Pad1: Byte;");
}

#[test]
fn unused_fillers_take_the_type_of_their_size() {
    let locals = |lines: &str, body: &str| refined_locals(lines, body);
    let lines = "  L2: Word;\n  Pad1: array[0..255] of Byte;\n  L260: Word;\n  Pad2: array[0..3] of Byte;\n  L266: Word;\n  Pad3: array[0..1] of Byte;\n";
    assert_eq!(locals(lines, "  Exit;\n"),
        "L2: Word; Pad1: string; L260: Word; Pad2: Integer; Pad3: Integer; L266: Word; Pad4: Integer;");
    for (lines, expected) in [
        // An odd size begins with the byte that aligns the string.
        ("  L1: Byte;\n  Pad1: array[0..256] of Byte;\n", "L1: Byte; Pad1: string;"),
        ("  L1: Byte;\n  Pad1: array[0..4608] of Byte;\n", "L1: Byte; Pad1: array[1..18] of string;"),
        // Short strings like the one beside the filler, then words.
        ("  L10: string[8];\n  Pad1: array[0..13] of Byte;\n  L26: Integer;\n",
         "L10: string[8]; Pad1: string[8]; Pad2: Integer; Pad3: Integer; L26: Integer;"),
        ("  Pad1: array[0..7] of Byte;\n  L14: string[4];\n", "Pad1: string[4]; Pad2: Integer; L14: string[4];"),
        ("  L256: string;\n  Pad1: array[0..41] of Byte;\n", "L256: string; Pad1: string[41];"),
        // Alignment gives the last byte before a word.
        ("  L1: Byte;\n  Pad1: array[0..2] of Byte;\n  L6: Word;\n", "L1: Byte; Pad1: Integer; L6: Word;"),
        ("  L2: Word;\n  Pad1: array[0..2] of Byte;\n  L6: Byte;\n", "L2: Word; Pad1: Integer; Pad2: Byte; L6: Byte;"),
        // No strings and words explain this size.
        ("  L2: Word;\n  Pad1: array[0..749] of Byte;\n", "L2: Word; Pad1: array[0..749] of Byte;"),
    ] {
        assert_eq!(locals(lines, "  Exit;\n"), expected);
    }
    // A filler that the code names keeps its bytes.
    assert!(locals(lines, "  Pad3[0] := 1;\n").contains("Pad3: array[0..1] of Byte;"));
}

#[test]
fn a_cleared_byte_behind_a_filler_is_a_string() {
    let clear = |lines: &str| refined_locals(lines, "  L10 := 0;\n  L770 := 0;\n");
    // TPC 5.0, 5.5, 7.0 and 7.01 emit the same bytes for both spellings.
    assert_eq!(clear("  L2: Word;\n  Pad1: array[0..765] of Byte;\n  Pad2: Byte;\n  L770: Byte;\n"),
        "L2: Word; Pad1: string; Pad2: string; L770: string; L770 := '';");
    // A string beside it gives the length.
    assert_eq!(clear("  L4: string[2];\n  Pad1: Byte;\n  Pad2: array[0..3] of Byte;\n  L10: Byte;\n  L16: string[4];\n"),
        "L4: string[2]; L10: string[4]; L16: string[4]; L10 := '';");
    assert_eq!(clear("  L4: Word;\n  Pad1: Byte;\n  Pad2: array[0..3] of Byte;\n  L10: Byte;\n"),
        "L4: Word; L10: string[5]; L10 := '';");
    // Behind an odd offset, alignment gives only one byte.
    assert_eq!(clear("  L3: Byte;\n  Pad1: array[0..5] of Byte;\n  L10: Byte;\n  L16: string[4];\n"),
        "L3: Byte; Pad1: Byte; L10: string[4]; L16: string[4]; L10 := '';");
    // Any other use, or an odd offset, keeps the byte.
    let kept = "L4: Word; Pad1: Integer; Pad2: Integer; Pad3: Byte; L10: Byte;";
    assert_eq!(refined_locals("  L4: Word;\n  Pad1: array[0..4] of Byte;\n  L10: Byte;\n", "  L10 := 0;\n  Inc(L10);\n"), kept);
    let odd = "  L4: Word;\n  Pad1: array[0..5] of Byte;\n  L11: Byte;\n";
    assert_eq!(refined_locals(odd, "  L11 := 0;\n"), "L4: Word; Pad1: Integer; Pad2: Integer; Pad3: Integer; L11: Byte;");
}

#[test]
fn whole_elements_of_a_local_gap_belong_to_the_array() {
    let lines = "  L6: Byte;\n  Pad1: array[0..9] of Byte;\n  L52: array[1..4] of string[8];\n";
    let body = "  L52[L6] := 'x';\n";
    assert_eq!(refined_locals(lines, body), "L6: Byte; L52: array[1..5] of string[8];");
    // One byte too many, and a use of the whole array.
    let long = "  L5: Byte;\n  Pad1: array[0..11] of Byte;\n  L54: array[1..4] of string[8];\n";
    assert!(refined_locals(long, "  L54[L5] := 'x';\n").contains("array[1..4]"));
    assert!(refined_locals(lines, "  FillChar(L52, 36, 0);\n").contains("array[1..4]"));
}

#[test]
fn flags_flow_through_var_parameters_and_copies() {
    let source = unit("  B0100: Byte;\n  B0101: Byte;\n", "(var A0: Byte)", "", "  if G0102 = 3 then A0 := 1 else A0 := 0;\n");
    let main = "begin\n  P0000(B0100);\n  B0101 := B0100;\n  if B0101 <> 0 then Exit;\nend.\n";
    let (unit, main) = refined(source.clone(), main);
    assert_eq!(unit.matches("procedure P0000(var A0: Boolean);").count(), 2, "{unit}");
    assert!(unit.contains("  B0100: Boolean;\n  B0101: Boolean;\n"), "{unit}");
    assert!(unit.contains("then A0 := True else A0 := False;"), "{unit}");
    assert_eq!(main, "begin\n  P0000(B0100);\n  B0101 := B0100;\n  if B0101 then Exit;\nend.\n");
    // One use as a number keeps all connected variables.
    let number = "begin\n  P0000(B0100);\n  B0101 := B0100;\n  if B0101 <> 0 then WriteLn(B0101);\nend.\n";
    assert_eq!(refined(source.clone(), number), (source, number.into()));
}

#[test]
fn sign_follows_the_evidence_of_all_uses() {
    let kind = |declared: &str, body: &str| {
        let (unit, _) = refined(unit(&format!("  B0100: {declared};\n"), "", "", body), "");
        let line = unit.lines().find(|line| line.starts_with("  B0100: ")).unwrap();
        (line[9..line.len() - 1].to_owned(), unit.contains(&format!("{}(B0100)", if declared == "Byte" { "ShortInt" } else { "Byte" })))
    };
    // Nothing tells the sign.
    assert_eq!(kind("ShortInt", "  B0100 := 5;\n  if B0100 = 20 then Exit;\n").0, "Byte");
    assert_eq!(kind("Byte", "  B0100 := 5;\n").0, "Byte");
    // Every telling use says the same.
    assert_eq!(kind("Byte", "  B0100 := G0102;\n  if ShortInt(B0100) < 3 then Exit;\n"), ("ShortInt".into(), false));
    assert_eq!(kind("ShortInt", "  B0100 := 5;\n  G0102 := Byte(B0100) + 1;\n"), ("Byte".into(), false));
    // Uses that extend or order the value as declared.
    for body in ["  if B0100 < 5 then Exit;\n", "  G0102 := B0100 + 1;\n", "  if G0102 + B0100 = 3 then Exit;\n",
        "  for B0100 := 1 to 3 do Exit;\n", "  B0100 := -1;\n"] {
        assert_eq!(kind("ShortInt", body).0, "ShortInt", "{body}");
    }
    // Both signs, and a constant that only a Byte holds.
    assert_eq!(kind("Byte", "  if B0100 > 5 then Exit;\n  if ShortInt(B0100) < 3 then Exit;\n"), ("Byte".into(), true));
    assert_eq!(kind("Byte", "  B0100 := 200;\n  if ShortInt(B0100) < 3 then Exit;\n"), ("Byte".into(), true));
}

const STRING_PROGRAM: &str = "program P;\nvar\n  G0050: KIND;\nprocedure TPD_CODE_PREFIX_00(var A0: string);\n\
begin\n  A0 := 'x';\nend;\nbegin\n  TPD_CODE_PREFIX_00(G0050);\nEXTRAend.\n";

fn string_program(kind: &str, extra: &str) -> String {
    let mut sources = files(&[("P.PAS", &STRING_PROGRAM.replace("KIND", kind).replace("EXTRA", extra))]);
    refine(&mut sources, Default::default());
    sources.swap_remove("P.PAS").unwrap()
}

#[test]
fn a_file_that_is_only_a_string_argument_is_a_string() {
    assert_eq!(string_program("Text", ""), STRING_PROGRAM.replace("KIND", "string").replace("EXTRA", ""));
    assert!(string_program("Text", "  Close(G0050);\n").contains("G0050: Text;"));
}

#[test]
fn a_sized_string_reference_relaxes_var_strings() {
    assert!(string_program("string[80]", "").starts_with("program P;\n{$V-}\nvar\n"));
    assert!(!string_program("string", "").contains("{$V-}"));
}

#[test]
fn byte_constants_take_the_type_that_receives_them() {
    let mut sources = files(&[("P.PAS", "program P;\nvar\n  B0050: ShortInt;\n\
procedure TPD_CODE_PREFIX_00(A0: Char);\nbegin\n  if A0 = 'a' then Halt;\nend;\n\
begin\n  B0050 := 249;\n  TPD_CODE_PREFIX_00(122);\nend.\n")]);
    refine(&mut sources, Default::default());
    assert!(sources["P.PAS"].ends_with("begin\n  B0050 := -7;\n  TPD_CODE_PREFIX_00('z');\nend.\n"), "{}", sources["P.PAS"]);
}
