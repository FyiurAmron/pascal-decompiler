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

/// The compiler evidence behind the rules above.
#[test]
#[ignore = "requires TPC 7.01 and 5.5"]
fn compilers_emit_the_code_that_the_rules_assume() {
    use tpdecomp_rs::emu::{compile_make, verified_compiler_at, CompilerBuild};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for version in ["7.01", "5.5"] {
        let compiler = verified_compiler_at(root, version).unwrap();
        let image = |kind: &str, statement: &str| {
            let sources = [("P".into(), program(kind, &format!("  {statement}\n")))].into();
            let built = compile_make(&CompilerBuild {
                compiler: &compiler, units: None, sources: &sources,
                work_root: &root.join("build/tmp"), timeout: Some(30),
                objects: Some(&Default::default()), mtimes: &Default::default(),
            }, "P").unwrap();
            tpdecomp_rs::mz::parse_mz_bytes(&built["P.EXE"]).unwrap().image
        };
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
