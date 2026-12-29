#![cfg(not(feature = "python"))]

//! Word and Integer for variables whose code fits both types.

use tpdecomp_rs::source_layout::{refine, WordRules};

const INTEGERS: WordRules = WordRules { preferred: Some("Integer"), signed_products: false };

fn program(kind: &str, body: &str) -> String {
    format!("program P;\nvar\n  G0050: {kind};\n  G0052: {kind};\n  G0054: LongInt;\n  B0056: Byte;\n\
begin\n{body}end.\n")
}

/// Whether both words of a program change to the preferred type.
fn changes(from: &str, body: &str, rules: WordRules) -> bool {
    let mut sources = [("P.PAS".to_owned(), program(from, body))].into();
    refine(&mut sources, rules);
    let changed = sources["P.PAS"] == program(rules.preferred.unwrap(), body);
    assert!(changed || sources["P.PAS"] == program(from, body), "{}", sources["P.PAS"]);
    changed
}

/// Statements with the same code for both types.
const SAME: &[&str] = &[
    "G0050 := G0052 + 1;", "G0050 := G0052 * 7;", "G0050 := G0052 shr 3;", "G0050 := (G0052 + 1) * 2;",
    "if G0050 = G0052 then B0056 := 1;", "B0056 := G0050 + G0052;", "Inc(G0050, G0052);",
    "for G0050 := 1 to 9 do G0052 := 1;", "if (G0050 and 7) = 0 then G0052 := 1;",
];

/// Statements whose code depends on the sign.
const DIFFERENT: &[&str] = &[
    "G0050 := G0052 div 4;", "G0050 := G0052 mod 4;", "G0050 := -G0052;", "if G0050 > G0052 then B0056 := 1;",
    "for G0050 := 1 to G0052 do B0056 := 1;", "G0054 := G0050 + G0052;",
];

#[test]
fn words_without_a_sign_take_the_preferred_type() {
    for statement in SAME {
        let body = format!("  {statement}\n");
        assert!(changes("Word", &body, INTEGERS), "{statement}");
        assert!(changes("Integer", &body, WordRules { preferred: Some("Word"), ..INTEGERS }), "{statement}");
    }
}

#[test]
fn a_use_of_the_sign_keeps_the_type_of_its_group() {
    for statement in DIFFERENT {
        // The sum ties both words together.
        let body = format!("  {statement}\n  B0056 := G0050 + G0052;\n");
        assert!(!changes("Word", &body, INTEGERS), "{statement}");
    }
}

#[test]
fn products_count_where_the_compiler_signs_them() {
    let body = "  G0050 := G0052 * 7;\n";
    assert!(changes("Word", body, INTEGERS));
    let mut sources = [("P.PAS".to_owned(), program("Word", body))].into();
    refine(&mut sources, WordRules { signed_products: true, ..INTEGERS });
    assert!(sources["P.PAS"].contains("G0052: Word;"), "{}", sources["P.PAS"]);
}

#[test]
fn no_preference_changes_nothing() {
    let mut sources = [("P.PAS".to_owned(), program("Word", "  G0050 := G0052 + 1;\n"))].into();
    refine(&mut sources, WordRules::default());
    assert_eq!(sources["P.PAS"], program("Word", "  G0050 := G0052 + 1;\n"));
}

fn refined(source: &str) -> String {
    let mut sources = [("P.PAS".to_owned(), source.to_owned())].into();
    refine(&mut sources, INTEGERS);
    sources.swap_remove("P.PAS").unwrap()
}

/// Sources with casts, and the same code without them.
const CASTS: &[(&str, &str)] = &[
    ("G0050 := 65535;", "G0050 := -1;"),
    ("G0050 := Integer(G0052 + 180);", "G0050 := G0052 + 180;"),
    ("G0050 := Integer(G0052 * G0050) + G0052;", "G0050 := G0052 * G0050 + G0052;"),
    ("G0050 := Integer(G0052 - 40) - Random(10);", "G0050 := G0052 - 40 - Random(10);"),
    ("G0050 := G0052 - Integer(G0050 + 1);", "G0050 := G0052 - (G0050 + 1);"),
    ("G0050 := Integer(G0052 + 1) * 3;", "G0050 := (G0052 + 1) * 3;"),
];

#[test]
fn casts_go_with_the_type_that_needed_them() {
    for (before, after) in CASTS {
        let body = |statement| format!("  {statement}\n");
        assert_eq!(refined(&program("Word", &body(before))), program("Integer", &body(after)));
    }
    // A cast that changes the type of the operation stays.
    let mixed = program("Integer", "  G0054 := Word(G0050) + G0052;\n  if G0050 < 3 then B0056 := 1;\n");
    assert_eq!(refined(&mixed), mixed);
}

#[test]
fn a_var_parameter_follows_its_arguments() {
    let source = |kind: &str, argument: &str, test: &str| format!(
        "program P;\nvar\n  G0050: Integer;\nprocedure TPD_CODE_PREFIX_00(var A0: {kind});\nbegin\n  if {test} < 0 then A0 := 0;\nend;\n\
begin\n  if G0050 < 3 then Halt;\n  TPD_CODE_PREFIX_00({argument});\nend.\n");
    assert_eq!(refined(&source("Word", "Word(G0050)", "Integer(A0)")), source("Integer", "G0050", "A0"));
    // The unsigned comparison needs the Word.
    let unsigned = source("Word", "Word(G0050)", "A0").replace("A0 < 0", "A0 < 9");
    assert_eq!(refined(&unsigned), unsigned);
}

const WORDS: WordRules = WordRules { preferred: Some("Word"), ..INTEGERS };

fn indexed(kind: &str, body: &str) -> String {
    format!("program P;\ntype\n  T1 = record\n    F0000: {kind};\n  end;\nvar\n  G0050: array[0..3] of T1;\n  G0058: array[0..3] of {kind};\n  G0060: {kind};\n  B0062: Byte;\n  S: string;\nbegin\n  {body}\nend.\n")
}

const SUM: &str = "B0062 := G0050[B0062].F0000 + G0058[1] + G0060;";
const SIGNED: &[&str] = &[
    "if G0050[1].F0000 < 5 then Halt;", "Str(G0058[2], S);", "G0060 := G0058[1] div 3;",
];

#[test]
fn indexed_operands_share_the_type_of_the_expression() {
    for (from, rules) in [("Word", INTEGERS), ("Integer", WORDS)] {
        let mut sources = [("P.PAS".to_owned(), indexed(from, SUM))].into();
        refine(&mut sources, rules);
        assert_eq!(sources["P.PAS"], indexed(rules.preferred.unwrap(), SUM));
        for statement in SIGNED {
            let original = indexed(from, &format!("{SUM}\n  {statement}"));
            sources.insert("P.PAS".into(), original.clone());
            refine(&mut sources, rules);
            assert_eq!(sources["P.PAS"], original);
        }
    }
}

fn by_ref(parameter: &str, argument: &str) -> String {
    format!("program P;\ntype\n  T1 = record\n    F0000: Integer;\n  end;\nvar\n  G0050: array[0..3] of T1;\n  B0058: Byte;\nprocedure P0001(var A0: {parameter});\nbegin\n  A0 := 1;\nend;\nbegin\n  P0001({argument});\n  if G0050[1].F0000 < 0 then Halt;\nend.\n")
}

#[test]
fn an_indexed_field_can_type_a_var_parameter() {
    assert_eq!(refined(&by_ref("Word", "Word(G0050[B0058].F0000)")), by_ref("Integer", "G0050[B0058].F0000"));
}

#[test]
fn all_uses_in_other_units_count() {
    let unit = "unit U1;\ninterface\ntype\n  T1 = record\n    F0000: Word;\n  end;\nvar\n  G0050: array[0..3] of T1;\n  G0058: array[0..3] of Word;\nimplementation\nbegin\n  G0058[0] := 0;\nend.\n";
    for extra in ["", "  if G0050[2].F0000 < 3 then Halt;\n  WriteLn(G0058[3]);\n"] {
        let main = format!("program P;\nuses U1;\nvar\n  S: string;\nbegin\n  Str(Integer(G0050[1].F0000), S);\n  Str(Integer(G0058[1]), S);\n{extra}end.\n");
        let mut sources = [("U1.PAS".to_owned(), unit.to_owned()), ("P.PAS".to_owned(), main.clone())].into();
        refine(&mut sources, INTEGERS);
        if extra.is_empty() {
            assert_eq!(sources["U1.PAS"], unit.replace("Word", "Integer"));
            assert_eq!(sources["P.PAS"], main.replace("Integer(", "").replace("), S", ", S"));
        } else {
            assert_eq!(sources["U1.PAS"], unit);
            assert_eq!(sources["P.PAS"], main);
        }
    }
}

#[test]
fn a_whole_array_or_an_unresolved_field_keeps_its_type() {
    let source = indexed("Word", "FillChar(G0058, 8, 0);\n  G0050[1].F0000 := 0;\n  WriteLn(Unknown.F0000);");
    assert_eq!(refined(&source), source.replace("G0060: Word", "G0060: Integer"));
}

fn linked_arguments() -> String {
    by_ref("Word", "G0050[B0058].F0000").replace("F0000: Integer", "F0000: Word")
        .replace("  B0058: Byte;", "  B0058: Byte;\n  G0060: array[0..3] of Word;")
        .replace("  if G0050[1].F0000 < 0 then Halt;", "  P0001(G0060[1]);")
}

#[test]
fn var_arguments_link_array_elements_and_fields() {
    let source = linked_arguments();
    assert_eq!(refined(&source), source.replace("Word", "Integer"));
    let signed = source.replace("  A0 := 1;", "  if A0 > 7 then A0 := 1;");
    assert_eq!(refined(&signed), signed);
}

/// Each cast, and whether TPC converts the value in its place anyway.
const IMPLICIT: &[(&str, &str, bool)] = &[
    ("G0050 := Integer(G0052 + G0054);", "G0050 := G0052 + G0054;", true),
    ("B0056 := Word(G0054);", "B0056 := G0054;", true),
    ("case Word(G0054) of\n    1: B0056 := 1;\n    700: B0056 := 2;\n  end;", "case G0054 of\n    1: B0056 := 1;\n    700: B0056 := 2;\n  end;", true),
    ("case Word(G0054) of\n    1..5: B0056 := 1;\n    700: B0056 := 2;\n  end;", "case G0054 of\n    1..5: B0056 := 1;\n    700: B0056 := 2;\n  end;", false),
    ("G0050 := Integer(G0054) + 1;", "G0050 := G0054 + 1;", false),
    ("if Integer(G0054) = 5 then B0056 := 1;", "if G0054 = 5 then B0056 := 1;", false),
];

#[test]
fn a_cast_that_the_place_implies_goes_away() {
    for &(cast, plain, implied) in IMPLICIT {
        let source = |statement: &str| program("Integer", &format!("  {statement}\n"));
        assert_eq!(refined(&source(cast)), source(if implied { plain } else { cast }));
    }
    let call = |argument: &str| format!("program P;\nvar\n  G0050: LongInt;\n  G0054: Char;\nprocedure P0001(A0: Integer; var A1: LongInt);\nbegin\n  \
        A1 := A0 div 3;\nend;\nbegin\n  P0001({argument}, G0050);\nend.\n");
    assert_eq!(refined(&call("Word(G0050)")), call("G0050"));
    // Only a cast makes a number of a Char.
    assert_eq!(refined(&call("Word(G0054)")), call("Word(G0054)"));
}

#[test]
fn a_cast_for_a_var_parameter_can_type_the_variable() {
    let source = |kind: &str, argument: &str, more: &str| format!("program P;\nvar\n  G0050: {kind};\nprocedure P0001(var A0: Word);\nbegin\n  \
        WriteLn(A0);\nend;\nbegin\n  P0001({argument});\n  G0050 := G0050 + 1;\n{more}end.\n");
    assert_eq!(refined(&source("Integer", "Word(G0050)", "")), source("Word", "G0050", ""));
    let signed = source("Integer", "Word(G0050)", "  WriteLn(G0050);\n");
    assert_eq!(refined(&signed), signed);
}

/// The compiler evidence behind the rules above.
#[test]
#[ignore = "requires TPC 7.01 and 5.5"]
fn compilers_emit_the_code_that_the_rules_assume() {
    use tpdecomp_rs::emu::{compile_make, verified_compiler_at, CompilerBuild};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for version in ["7.01", "5.5"] {
        let compiler = verified_compiler_at(root, version).unwrap();
        let compile = |source: String| {
            let sources = [("P".into(), source)].into();
            let built = compile_make(&CompilerBuild {
                compiler: &compiler, units: None, sources: &sources,
                work_root: &root.join("build/tmp"), timeout: Some(30),
                objects: Some(&Default::default()), mtimes: &Default::default(),
            }, "P").unwrap();
            tpdecomp_rs::mz::parse_mz_bytes(&built["P.EXE"]).unwrap().image
        };
        let image = |kind: &str, statement: &str| compile(program(kind, &format!("  {statement}\n")));
        assert!(compile(indexed("Word", SUM)) == compile(indexed("Integer", SUM)), "{version}: {SUM}");
        for statement in SIGNED {
            assert!(compile(indexed("Word", statement)) != compile(indexed("Integer", statement)), "{version}: {statement}");
        }
        for &(cast, plain, implied) in IMPLICIT {
            assert_eq!(image("Integer", cast) == image("Integer", plain), implied, "{version}: {cast}");
        }
        for item in ["G0050[B0062].F0000", "G0058[B0062]"] {
            let before = indexed("Word", &format!("Str(Integer({item}), S);"));
            let after = indexed("Integer", &format!("Str({item}, S);"));
            assert!(compile(before) == compile(after), "{version}: {item}");
        }
        assert!(compile(by_ref("Word", "Word(G0050[B0058].F0000)")) ==
            compile(by_ref("Integer", "G0050[B0058].F0000")), "{version}: var field");
        let linked = linked_arguments();
        assert!(compile(linked.clone()) == compile(linked.replace("Word", "Integer")), "{version}: linked arguments");
        for statement in SAME {
            let same = version != "5.5" || !statement.contains('*');
            // TPC 5.x shifts for a power of two, so only `* 7` shows the sign.
            if same || statement.contains("* 7") {
                assert_eq!(image("Word", statement) == image("Integer", statement), same, "{version}: {statement}");
            }
        }
        for (before, after) in CASTS {
            let word = if before.contains("65535") { "Word" } else { "Integer" };
            assert!(image(word, before) == image("Integer", after), "{version}: {before}");
        }
        for statement in DIFFERENT {
            assert!(image("Word", statement) != image("Integer", statement), "{version}: {statement}");
        }
    }
}
