#![cfg(not(feature = "python"))]
//! Reconstruct every program in `corpus/synthetic` without a compiler.
//! Pure Python handles all of them, so a declined input is a regression.

use std::fs;
use std::path::{Path, PathBuf};

use tpdecomp_rs::exe_bundle::{reconstruct_exe_bundle_without_ledger, reconstruct_exe_main};

fn programs() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus/synthetic");
    let mut pending = vec![root];
    let mut found = Vec::new();
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.ends_with("probes/5.0") || path.ends_with("probes/5.5") {
                // `synthetic.py --tp5` tracks the open gaps of these programs.
                continue;
            }
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|extension| extension == "EXE") {
                found.push(path);
            }
        }
    }
    found.sort();
    assert_eq!(found.len(), 438);
    found
}

/// Known gaps of `corpus/synthetic/probes`. Remove a name once it passes.
const OPEN_PROJECTS: [&str; 3] = ["P064", "P220", "P225"];

fn check(open: &[&str], reconstruct: impl Fn(&[u8], &Path) -> Result<(), String>) {
    let failures: Vec<_> = programs().iter().filter_map(|path| {
        let error = reconstruct(&fs::read(path).unwrap(), path).err()?;
        Some(format!("{}: {error}", path.display()))
    }).collect();
    let (known, failures): (Vec<_>, Vec<_>) = failures.into_iter()
        .partition(|line| open.iter().any(|name| line.contains(&format!("/{name}.EXE: "))));
    assert_eq!(known.len(), open.len(), "a known gap passes now: {known:?}");
    assert!(failures.is_empty(), "{} failed:\n{}", failures.len(), failures.join("\n"));
}

#[test]
fn synthetic_projects_reconstruct() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(root);
    check(&OPEN_PROJECTS, |raw, path| {
        let bundle = reconstruct_exe_bundle_without_ledger(raw, path, root, symbols.as_ref())?;
        // Every program has its procedures as source.
        if bundle.binaries.contains_key("TPDPFX.OBJ") {
            return Err("project hides its procedures in TPDPFX.OBJ".into());
        }
        Ok(())
    });
}

#[test]
fn synthetic_main_programs_reconstruct() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(root);
    check(&[], |raw, path| {
        let source = reconstruct_exe_main(raw, path, root, symbols.as_ref(), &mut |_| {})?;
        // A lone source file cannot refer to an object it does not carry.
        if source.contains("TPDPFX") {
            return Err("main program needs TPDPFX.OBJ".into());
        }
        Ok(())
    });
}

/// The program's routines in address order. A build option moves them.
fn routines(main: &str) -> Vec<String> {
    let header = regex::Regex::new(r"(?m)^(?:procedure|function) (P[0-9A-F]{4})\b").unwrap();
    let mut names: Vec<_> = header.captures_iter(main).map(|found| found[1].to_owned()).collect();
    names.sort();
    names.dedup();
    names
}

fn body(name: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = root.join("corpus/synthetic/small").join(name).with_extension("EXE");
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(root);
    let bundle = reconstruct_exe_bundle_without_ledger(&fs::read(&path).unwrap(), &path, root, symbols.as_ref()).unwrap();
    let source = &bundle.sources[&format!("{name}.PAS")];
    source[source.find("\nprogram ").unwrap()..].to_owned()
}

#[test]
fn indexed_strings_and_initialized_buffers() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(root);
    for version in ["7.0", "7.01"] {
        for mode in ["d", "g", "r", "s"] {
            let path = root.join(format!("corpus/synthetic/large/{version}{mode}/A6.EXE"));
            let raw = fs::read(&path).unwrap();
            let project = reconstruct_exe_bundle_without_ledger(&raw, &path, root, symbols.as_ref()).unwrap();
            let source = &project.sources["A6.PAS"];
            assert!(!source.contains("F0052:"), "typed constants already shift the globals");
            let names = routines(source);
            for line in [
                "A1[L258] := UpCase(A1[L258]);",
                &format!("{} := A1;", names[2]),
                "B0070: array[97..122] of Byte;",
                "for B008E := 97 to 122 do",
                "B0070[B008E] := B008E - 97;",
                &format!("{}(G0090, 120);", names[1]),
                "C000A: string[5] = 'abc';",
                "C0010: Word = 7;",
                &format!("G0090 := {}(G0090) + C000A;", names[2]),
                "Inc(C0010);",
                "Move(B0070, C0002, 8);",
                "FillChar(B0070, 26, 0);",
                "if G0090 < C000A then G0090 := '';",
            ] {
                assert!(source.contains(line), "{version}{mode}: missing {line}\n{source}");
            }
            assert_eq!(source.contains("{$R+} A1[L258]"), mode == "r");
            assert_eq!(source.contains("{$R+,Q+} B0070["), mode == "r");
        }
    }
}

#[test]
fn indexed_stores_require_matching_operands_and_bounds() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(root);
    for (mode, bytes, statement) in [
        ("d", &[0x88, 0x83, 0, 0xff][..], "UpCase(A1[L258])"),
        ("r", &[97, 0, 0, 0, 122, 0, 0, 0][..], "B0070[B008E] :="),
    ] {
        let path = root.join(format!("corpus/synthetic/large/7.0{mode}/A6.EXE"));
        let mut raw = fs::read(&path).unwrap();
        let at = raw.windows(bytes.len()).position(|window| window == bytes).unwrap();
        // Change just the store displacement or the upper index bound.
        raw[at + bytes.len() / 2] ^= 1;
        let source = reconstruct_exe_main(&raw, &path, root, symbols.as_ref(), &mut |_| {}).unwrap();
        assert!(!source.contains(statement), "{source}");
    }
}

#[test]
fn zero_based_loop_writes_initialized_integers() {
    let main = body("M39");
    for line in ["C0002: array[0..2] of Integer = (1, 2, 3);",
        "for G0058 := 0 to 2 do WriteLn(C0002[G0058]);"] {
        assert!(main.lines().any(|text| text.trim() == line), "{line}\n{main}");
    }
    assert!(!main.contains("F0052") && !main.contains("P0050"), "{main}");
}

#[test]
fn synthetic_statements_match_their_sources() {
    for (name, statements) in [
        ("M01", &["G0050 := Copy(G0150, 1, 3);"][..]),
        ("N15", &["procedure P0008(var A0: Integer; A1: Word);",
            "{$R+} A0 := A0 + A1; {$R-}", "P0008(Integer(F0050), 3);"]),
        ("N16", &["L256[A0] := 'a';"]),
        ("M19", &["ArrF0050: array[1..5] of Integer absolute F0050;", "{$R+} ArrF0050[G005A] := 1; {$R-}"]),
        ("M20", &["ArrL10: array[1..5] of Integer absolute L10;", "{$R+} ArrL10[A0] := 1; {$R-}"]),
        ("M31", &["G0050 := G0052 * Integer(G0050);", "Inc(G0050, 2);"]),
        ("M02", &["G0050 := G0050 + G0150;"]),
        // A string argument and a sum of a variable and a literal.
        ("N03", &["WriteLn(G0052 + G0152);"]),
        ("N04", &["procedure P0000(A0: string);", "WriteLn(A0);", "P0000(G0052 + 'a');"]),
        // A procedure calls a later one.
        ("M29", &["procedure P000F; forward;", "P000F;", "WriteLn('a');", "P0000;"]),
        // An assembler procedure has no frame.
        ("M40", &["procedure P0000; assembler;", "P0000;"]),
        // A Crt procedure takes Byte arguments in `al`.
        ("M22", &["GotoXY(1, 2);", "ClrScr;", "P0000;"]),
        ("N32", &["ReadLn(L256);", "WriteLn(L256);"]),
        // A value parameter is changed and tested like a local.
        ("M44", &["repeat", "Dec(A0);", "until A0 = 0;"]),
        // Halt finds ExitCode at the program's own offset.
        ("M04", &["if G0050 = 1 then Halt;"]),
        // Real globals, parameters, results, literals and Write formats.
        ("M05", &["G0050: Real; { ds:0050h }", "if G0050 > 1.5 then Halt;"]),
        ("M06", &["G0050 := G0050 * 2.0;"]),
        ("M18", &["function P0000(A0: Real): Real;", "P0000 := A0 / 2.0;",
            "WriteLn(P0000(1.0):4:1);"]),
        ("N07", &["P0000 := A0 / 2.0 + 1.0;", "if P0000(2.0) > 1.5 then Halt;"]),
        ("N13", &["G0054: Real; { ds:0054h }", "if G0054 > 1.5 then Halt;"]),
        ("N30", &["procedure P0000(A0: Real);", "WriteLn(A0);", "P0000(1.5);"]),
        // Value parameters are written and passed in an expression.
        ("M07", &["WriteLn(A0);"]),
        ("N20", &["WriteLn(A0, A1);"]),
        ("N31", &["if A0 > 0 then begin", "WriteLn(A0);", "P0000(A0 - 1);"]),
        // A while loop tests a local against a parameter.
        ("M28", &["L2 := A0;", "while L2 < A1 do Inc(L2);", "WriteLn(L2);"]),
        // A var parameter is read and written through es:[di].
        ("M08", &["procedure P0000(var A0: Word);", "A0 := A0 + 1;",
                  "P0000(Word(F0050));"]),
        // A var Byte read only for its length, passed a literal, is a const string.
        ("M30", &["procedure P0000(const A0: string; var A1: Word);", "A1 := Length(A0);",
                  "P0000('ab', G0052);", "WriteLn(G0052);"]),
        // A value open array is one parameter; TPC copies it again.
        ("N23", &["TA3Word = array[0..2] of Word;", "procedure P0000(A0: array of Word);",
                  "WriteLn(High(A0));", "P0000(TA3Word(F0052));"]),
        // A value record is declared, and TPC copies it again.
        ("N22", &["TREC11 = record", "F0000: Integer;", "F0002: array[0..8] of Byte;",
                  "procedure P0000(A0: TREC11);", "WriteLn(A0.F0000);",
                  "P0000(V0052_TREC11);"]),
        // A record passed by address ends before Input, so it is no Text.
        // A var or record argument of another type is a typecast of the
        // same size or an absolute alias.
        ("M34", &["V0052_LongInt: LongInt absolute G0052;", "A0 := 131073;",
                  "P0000(V0052_LongInt);", "WriteLn(G0052);"]),
        ("N24", &["M0000 := A0;", "G0052.P0000(2);", "WriteLn(G0052.M0000);"]),
        // A function result tests a Byte parameter against a range.
        ("M15", &["P0000 := A0 in [97..102];"]),
        ("M27", &["PHeapWord = ^Word;", "V0050_PHeapWord: PHeapWord absolute G0050;",
                  "New(V0050_PHeapWord);", "V0050_PHeapWord^ := 5;", "Dispose(V0050_PHeapWord);"]),
        ("N35", &["TBits8 = set of 0..7;", "V0053_TBits8 := [0, 2];",
                  "if B0052 in V0053_TBits8 then WriteLn(B0052);"]),
        // A nested procedure goes inside its owner and reads its local.
        ("M14", &["procedure P0015;", "L2: Integer;", "procedure P0000;", "Inc(L2);",
                  "L2 := 0;", "P0000;", "WriteLn(L2);"]),
        // A Byte parameter selects a case.
        ("M16", &["case A0 of", "1: Write('a');", "2: Write('b');", "else Write('c');"]),
        // String expressions of the main block, also in a comparison.
        ("M03", &["if G0052 + G0152 = 'a' then WriteLn;"]),
        ("N02", &["if Copy(G0052, 1, 2) = 'a' then WriteLn;"]),
        // Pos is an Integer function of two strings. Without Text I/O the
        // variables start at 0050h, as System's initialized data shows.
        ("N06", &["G0150 := Pos('b', G0050 + 'c');"]),
        ("M43", &["ReadLn(G0052);", "Str(G0152:3, G0052);", "WriteLn(Pos('a', G0052));"]),
        // A while loop tests at the top and jumps back from the end of its body.
        ("M42", &["while not Eof(G0052) do begin", "ReadLn(G0052, G0152);", "WriteLn(G0152);", "Close(G0052);"]),
        ("N13", &["while G0052 > 0 do Dec(G0052);"]),
        // The main block passes its own variables to Dos procedures by
        // reference, with the record types of the interface of Dos.
        ("M24", &["G0052: Word; { ds:0052h }", "GetDate(G0052, G0054, G0056, G0058);", "WriteLn(G0052);"]),
        ("N11", &["GetDate(G0052, G0054, G0056, G0058);", "if G0052 > 1990 then WriteLn(G0054);"]),
        ("M25", &["G0050: SearchRec; { ds:0050h }", "FindFirst('*.*', 0, G0050);", "while DosError = 0 do FindNext(G0050);"]),
        ("N08", &["G0052: SearchRec; { ds:0052h }", "WriteLn(G0052.Name);", "FindNext(G0052);", "if G0052.Size > 5 then Halt;"]),
        ("N12", &["G0050: Registers; { ds:0050h }", "G0050.AH := 9;", "Intr(33, G0050);"]),
        // A global passed to a `var S: string` parameter is a string.
        ("N36", &["G0050: string; { ds:0050h }", "P0002(G0050);"]),
        // A Crt function result is a condition and a Write argument.
        ("M23", &["ClrScr;", "WriteLn('a');", "if KeyPressed then WriteLn(ReadKey);"]),
        // A function result is assigned by name: Boolean, Byte and LongInt.
        ("M37", &["function P0000: Boolean;", "P0000 := True;"]),
        ("M38", &["function P0000: Byte;", "P0000 := 99;"]),
        ("N14", &["function P0000(A0: Integer): LongInt;", "P0000 := 1;",
            "end else P0000 := A0 * P0000(A0 - 1);"]),
        // A LongInt value parameter is one slot. N30 above keeps its Real.
        ("N29", &["function P0000(A0: LongInt): LongInt;", "P0000 := A0 * 2;",
            "WriteLn(P0000(3));"]),
        ("M17", &["procedure P0000(A0: LongInt);", "if A0 > 5 then WriteLn(A0);",
            "P0000(70000);"]),
        // LongInt products, compares and differences in dx:ax.
        ("N34", &["G0056 := G0052 * 3;", "if G0052 > G0056 then WriteLn(G0052 - G0056);"]),
        ("N18", &["P0000 := 1;", "end else P0000 := P0000(A0 - 1);", "Delay(1);"]),
        // A product of a parameter, and a loop on a Boolean function.
        ("M09", &["P0000 := A0 * 2;"]),
        // A caller widens the result with `cwd`, so it is an Integer.
        ("M10", &["function P0000(A0: Integer): Integer;", "if A0 < 2 then begin",
            "P0000 := 1;", "end else P0000 := P0000(A0 - 1) * A0;"]),
        ("M37", &["Lbl0028:", "if not P0000 then goto Lbl0028;"]),
        // Results other than Word are read in the main block.
        ("M38", &["B0052 := P0000;"]),
        ("N14", &["WriteLn(P0000(5));"]),
        ("N26", &["P0000 := Length(A0);", "WriteLn(P0000('ab'));"]),
        // An overflow check keeps the sum, under its own `{$Q+}`.
        ("M21", &["{$Q+} A0 := A0 + 1; {$Q-}", "WriteLn(A0);"]),
    ] {
        let text = body(name);
        let mut lines = text.lines().map(str::trim);
        for statement in statements {
            assert!(lines.any(|line| line == *statement), "{name}: {statement}\n{text}");
        }
        // Input and Output belong to System. M42 declares a file of its own.
        assert!(!text.contains("Input") && (name == "M42" || !text.contains(": Text;")), "{name}: {text}");
    }
}

fn large(build: &str, name: &str) -> tpdecomp_rs::bundle_render::BundleFiles {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = root.join("corpus/synthetic/large").join(build).join(name).with_extension("EXE");
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(root);
    reconstruct_exe_bundle_without_ledger(&fs::read(&path).unwrap(), &path, root, symbols.as_ref()).unwrap()
}

#[test]
fn ordinal_expressions_and_nested_loops_are_pascal() {
    for build in ["7.0d", "7.01r"] {
        let bundle = large(build, "A5");
        let text = &bundle.sources["A5.PAS"];
        assert!(!text.lines().any(|line| line.trim() == "asm"), "{build}: {text}");
        for statement in [
            "G005E := G005E shl 4;",
            "G005E := Sqr(LongInt(G0050));",
            // A range check depends on the declared type, so {$R+} keeps it.
            if build.ends_with('r') { "Boolean(B0062) := (G0050 = 1) or (G0052 <> 2) and Boolean(B0063);" }
                else { "B0062 := (G0050 = 1) or (G0052 <> 2) and B0063;" },
            "for G0052 := G0050 downto 0 do begin",
            "then Continue;", "then Break;",
            "while (G0050 > 0) and (G0052 > 0) do begin",
        ] {
            assert!(text.contains(statement), "{build}: {statement}\n{text}");
        }
        if build.ends_with('r') {
            assert!(text.contains("{$Q+} {$R+} Byte(B005A) := B005B + 1; {$R-} {$Q-}"));
            assert!(text.contains("{$R+} G0050 := G005E; {$R-}"));
        }
    }
}

#[test]
fn main_calls_unit_procedures_by_their_headers() {
    // `IOp('x'); A := Cnt('y'); Swp(A, B)` in the main block of A8.
    let bundle = large("7.0d", "A8");
    let main = &bundle.sources["A8.PAS"];
    for statement in ["P0000('x');", "G0052 := P0053('y');", "P00B3(G0052, G0054);"] {
        assert!(main.lines().any(|line| line.trim() == statement), "{statement}\n{main}");
    }
}

#[test]
fn a_unit_text_that_is_only_opened_and_closed_is_declared() {
    // `Assign(T, N); Reset(T); if IOResult <> 0 then Exit; Close(T)` in unit CU.
    let bundle = large("7.0d", "A8");
    let unit = &bundle.sources["TPD002A.PAS"];
    for line in ["G00A2: Text; { ds:00A2h }", "Assign(G00A2, A0);", "Reset(G00A2);", "if IOResult <> 0 then Exit;", "Close(G00A2);"] {
        assert!(unit.lines().any(|text| text.trim() == line), "{line}\n{unit}");
    }
}

#[test]
fn unit_words_move_through_var_parameters_and_results() {
    // `Cnt := FileSize(F)` and `T := A; A := B; B := T` in unit CU. Under
    // {$R+} the FileSize result is range checked and stays in assembly.
    for build in ["7.0d", "7.0r", "7.01g"] {
        let bundle = large(build, "A8");
        let (_, unit) = bundle.sources.iter().find(|(name, source)| name.starts_with("TPD00") && source.contains("G00A2"))
            .unwrap_or_else(|| panic!("{build}"));
        let size = (build != "7.0r").then_some(" := FileSize(L386);");
        for line in size.into_iter().chain(["L2 := A0;", "A0 := A1;", "A1 := L2;"]) {
            assert!(unit.lines().any(|text| text.trim().ends_with(line.trim_start())), "{build}: {line}\n{unit}");
        }
    }
}

#[test]
fn unit_function_compares_two_integer_parameters() {
    // `if A > B then Mx := A else Mx := B` in unit CU.
    let bundle = large("7.0d", "A8");
    let unit = &bundle.sources["TPD002A.PAS"];
    for line in ["function P00DD(A0: Integer; A1: Integer): Word;", "if A0 > A1 then begin", "P00DD := A0;",
        "end else P00DD := A1;"] {
        assert!(unit.lines().any(|text| text.trim() == line), "{line}\n{unit}");
    }
}

#[test]
fn signed_unit_parameters_type_their_arguments() {
    // `var A, B: Integer` are passed to `Mx(A, B: Integer)`, which compares
    // them with a signed jump, and by reference to `Swp(var A, B: Integer)`.
    for build in ["7.0d", "7.0g", "7.01r"] {
        let bundle = large(build, "A8");
        let main = &bundle.sources["A8.PAS"];
        for line in ["G0052: Integer; { ds:0052h }", "G0054: Integer; { ds:0054h }"] {
            assert!(main.lines().any(|text| text.trim() == line), "{build}: {line}\n{main}");
        }
        assert!(bundle.sources.values().any(|source| source.contains("(var A0: Integer; var A1: Integer);")), "{build}");
    }
}

#[test]
fn main_sums_two_unit_function_results() {
    // `A := Cnt('y'); X1 := Mx(A, B) + Mx(B, 3)`: TPC calls the right operand first.
    let bundle = large("7.0d", "A8");
    let main = &bundle.sources["A8.PAS"];
    for line in ["G0052 := P0053('y');", "G00A0 := P00DD(G0052, G0054) + P00DD(G0054, 3);"] {
        assert!(main.lines().any(|text| text.trim() == line), "{line}\n{main}");
    }
}

#[test]
fn main_uses_typed_and_untyped_files_without_io_checks() {
    // A2 is compiled with `{$I-}`: no statement checks InOutRes, so the
    // main block takes the directive once. Its typed file has the size of
    // the component that Read and Write pass.
    // `{$G+}` pushes the constants with `push imm8`.
    for build in ["7.0d", "7.0g"] {
        let bundle = large(build, "A2");
        let main = &bundle.sources["A2.PAS"];
        assert!(!main.contains("asm"), "{build}: {main}");
        for line in ["G0152: file of Integer; { ds:0152h }", "G01D2: file; { ds:01D2h }", "G0354: Word; { ds:0354h }",
            "{$I-}", "WriteLn(G0052, 'hi', 3);", "while not Eof(G0052) do begin", "ReadLn(G0052, G0252);",
            "Rewrite(G0152);", "for G0352 := 1 to 5 do Write(G0152, G0352);", "Seek(G0152, 2);", "Read(G0152, G0352);",
            "BlockRead(G01D2, B0356, 128, G0354);", "if G0354 = 128 then BlockWrite(G01D2, B0356, G0354);",
            "Erase(G01D2);", "if IOResult = 2 then Halt(1);"] {
            assert!(main.lines().any(|text| text.trim() == line), "{build}: {line}\n{main}");
        }
    }
}

#[test]
fn byte_for_loops_run_between_value_parameters() {
    // `for I := X1 to X2 do` with Byte value parameters for both bounds.
    for build in ["7.0d", "7.0g", "7.0r"] {
        let bundle = large(build, "A4");
        let main = &bundle.sources["A4.PAS"];
        for line in ["for L1 := A0 to A2 do begin", "for L1 := A1 to A3 do begin"] {
            assert!(main.lines().any(|text| text.trim() == line), "{build}: {line}\n{main}");
        }
    }
}

#[test]
fn byte_function_reads_keys_into_a_char_local() {
    // `Menu: Byte` returns a counted local; `C := ReadKey` makes C a Char.
    for build in ["7.0d", "7.0g", "7.0r"] {
        let bundle = large(build, "A4");
        let main = &bundle.sources["A4.PAS"];
        let menu = &routines(main)[1];
        for line in [&format!("function {menu}(A0: string; A1: Byte): Byte;"), "L259: Char;",
            "L259 := ReadKey;", "if L260 < A1 then Inc(L260);", &format!("{menu} := L260;"),
            &format!("if {menu}('ab', 4) = 2 then Sound(440);")] {
            assert!(main.lines().any(|text| text.trim() == line), "{build}: {line}\n{main}");
        }
    }
}

#[test]
fn g_plus_main_reads_constants_pushed_as_bytes() {
    // `{$G+}` pushes a string capacity, a Random limit and Byte arguments
    // with `push imm8`.
    let bundle = large("7.0g", "A4");
    let main = &bundle.sources["A4.PAS"];
    for line in ["G0056: string[40]; { ds:0056h }", "P0000(1, 1, 40, 10);",
        "G0084 := Random(100) + 1;", "ReadLn(G0056);", "ReadLn(G0084);"] {
        assert!(main.lines().any(|text| text.trim() == line), "{line}\n{main}");
    }
}

#[test]
fn find_first_uses_a_local_search_record() {
    let text = body("N19");
    for line in ["L300: SearchRec;", "FindFirst(A0, 0, L300);", "WriteLn(A0);"] {
        assert!(text.lines().any(|text| text.trim() == line), "{line}\n{text}");
    }
}

#[test]
fn main_calls_dos_with_var_and_record_arguments() {
    // `R.AH := 9; Intr($21, R); GetDate(Y, M, D, Q); FindFirst('*.*', AnyFile, S)`
    // with `R: Registers` and `S: SearchRec` from the interface of Dos.
    let bundle = large("7.0d", "A8");
    let main = &bundle.sources["A8.PAS"];
    for line in ["G0056: Registers; { ds:0056h }", "G0072: SearchRec; { ds:0072h }", "G0056.AH := 9;",
        "Intr(33, G0056);", "GetDate(G006A, G006C, G006E, G0070);", "FindFirst('*.*', 63, G0072);",
        "WriteLn(G0072.Name);", "FindNext(G0072);"] {
        assert!(main.lines().any(|text| text.trim() == line), "{line}\n{main}");
    }
}

#[test]
fn a_unit_declares_object_types_from_its_method_tables() {
    // TO1 = object X: Integer; constructor Init(A: Integer); procedure Show; virtual;
    // destructor Done; virtual end; TO2 = object(TO1) procedure Show; virtual end.
    for build in ["7.0d", "7.0g", "7.01r"] {
        let bundle = large(build, "A7");
        let (_, unit) = bundle.sources.iter().find(|(name, source)| name.starts_with("TPD00") && source.contains("= object"))
            .unwrap_or_else(|| panic!("{build}: {:?}", bundle.sources.keys()));
        let lines: Vec<_> = unit.lines().map(str::trim).collect();
        let at = |line: &str| lines.iter().position(|text| *text == line).unwrap_or_else(|| panic!("{build}: {line}\n{unit}"));
        let root = at("O0002 = object");
        let child = at("O0012 = object(O0002)");
        assert!(root < at("M0000: Integer;") && at("M0000: Integer;") < child, "{build}\n{unit}");
        for line in ["constructor O0002.P0000(A0: Word);", "M0000 := A0;"] {
            at(line);
        }
        // The method tables of the link name the methods by their type.
        assert!(unit.contains(": O0012.P00") && unit.contains("{ tpdecomp method "), "{build}\n{unit}");
        assert!(!unit.contains("{$L "), "{build}\n{unit}");
    }
}

#[test]
fn main_constructs_and_dispatches_unit_objects() {
    for build in ["7.0d", "7.0g", "7.01r"] {
        let bundle = large(build, "A7");
        let main = &bundle.sources["A7.PAS"];
        for text in ["G007C: O0012;", "G0080: ^O0002;", "G007C.P0000(4);", "G007C.P0026;",
                     "New(G0080, P0000(2));", "G0080^.P0026;", "Dispose(G0080, P00"] {
            assert!(main.contains(text), "{build}: {text}\n{main}");
        }
        assert_eq!(main.contains("{$R+} G007C."), build.ends_with('r'));
        let unit = bundle.sources.values().find(|text| text.contains("= object")).unwrap();
        for text in ["inherited P0026;", "WriteLn(M0000);", "WriteLn('o2', M0000);"] {
            assert!(unit.contains(text), "{build}: {text}\n{unit}");
        }
    }
}

#[test]
fn program_methods_use_their_implicit_receiver() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(root);
    for name in ["N24", "N25"] {
        let path = root.join("corpus/synthetic/small").join(name).with_extension("EXE");
        let bundle = reconstruct_exe_bundle_without_ledger(&fs::read(&path).unwrap(), &path, root, symbols.as_ref()).unwrap();
        let main = &bundle.sources[&format!("{name}.PAS")];
        assert!(main.contains("= object") && !main.contains("  asm"), "{main}");
        let statements = if name == "N24" {
            // METHOD and GLOBAL are byte-identical.
            ["M0000 := A0;", "G0052.P0000(2);", "WriteLn(G0052.M0000);"]
        } else {
            ["constructor O0002.", "G005E.P0025;", "WriteLn(M0000);"]
        };
        for text in statements { assert!(main.contains(text), "{text}\n{main}"); }
    }
}

#[test]
fn a_setter_without_a_matching_field_read_stays_a_procedure() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = root.join("corpus/synthetic/small/N24.EXE");
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(root);
    let mut raw = fs::read(&path).unwrap();
    // Keep the setter and its caller intact, but read a different word.
    let read = raw.windows(6).position(|bytes| bytes == [0xa1, 0x52, 0, 0x99, 0x52, 0x50]).unwrap();
    raw[read + 1] += 2;
    let bundle = reconstruct_exe_bundle_without_ledger(&raw, &path, root, symbols.as_ref()).unwrap();
    let main = &bundle.sources["N24.PAS"];
    assert!(!main.contains("= object") && main.contains("procedure P0000"), "{main}");
}

#[test]
fn a_unit_with_an_empty_destructor_is_source() {
    // `destructor TO1.Done; virtual; begin end;` only calls the System helper.
    for build in ["7.0d", "7.0g", "7.01s"] {
        let bundle = large(build, "A7");
        let unit = bundle.sources.iter().find(|(name, source)| name.starts_with("TPD00") && source.contains("= object"));
        let (file, unit) = unit.unwrap_or_else(|| panic!("{build}: {:?}", bundle.sources.keys()));
        // It is the virtual destructor of the object type, without parameters.
        assert!(unit.lines().any(|line| line.trim().starts_with("destructor P00") && line.trim().ends_with("; virtual;")),
            "{build}: {unit}");
        assert!(!unit.contains("{$L "), "{build}: {unit}");
        let object = file.replace(".PAS", ".OBJ");
        assert!(!bundle.binaries.contains_key(&object) && !bundle.binaries.contains_key(&format!("_{object}")),
            "{build}: {:?}", bundle.binaries.keys());
    }
}

#[test]
fn synthetic_node_and_set_operations() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(root);
    for (name, statements) in [
        ("A3", &["L4: PNode;", "New(L4);", "L4^.V := A0;", "L4^.Nx := V0052_PNode;",
                 "V0052_PNode := L4;", "V0052_PNode := nil;", "Dispose(V0052_PNode);"][..]),
        ("A1", &["case G0052 of", "2..5:", "7, 9:", "V021C_TSET := [48,97..122];",
                 "B023C := 113 in V021C_TSET;"]),
    ] {
        let path = root.join("corpus/synthetic/large/7.0d").join(name).with_extension("EXE");
        let bundle = reconstruct_exe_bundle_without_ledger(&fs::read(&path).unwrap(), &path, root, symbols.as_ref()).unwrap();
        let text = &bundle.sources[&format!("{name}.PAS")];
        let mut lines = text.lines().map(str::trim);
        for statement in statements {
            assert!(lines.any(|line| line.starts_with(statement)), "{name}: {statement}\n{text}");
        }
    }
}

#[test]
fn copy_assigns_to_a_one_based_string_array() {
    let text = body("N05");
    assert!(text.contains("G0050: array[1..5] of string[20];"), "{text}");
    assert!(text.contains("G0050[G00BA] := Copy(G0050[2], 1, 3);"), "{text}");
    assert!(!text.contains("if False") && !text.contains("  asm"), "{text}");
}

#[test]
fn dead_statements_keep_the_frame_and_constants_of_assembly() {
    // A string literal that only assembly uses keeps its store too, as in A3.
    let bundle = large("7.0d", "A3");
    let main = bundle.sources["A3.PAS"].rsplit_once("\nbegin\n").unwrap().1;
    let lines: Vec<_> = main.lines().map(str::trim).take(4).collect();
    assert!(lines[0].starts_with("{ 3 dead statements: they only make TPC keep the constants and the frame"), "{main}");
    assert!(lines.contains(&"if False then G00F2 := 'b';"), "{main}");
    assert!(lines.contains(&"if False then Write(string(Ptr(0, 0)^) + (string(Ptr(0, 0)^)));"), "{main}");
    assert!(main.contains("lea di, [bp - 100h]") && !main.contains("sub sp"), "{main}");
}

fn probe(name: &str) -> tpdecomp_rs::bundle_render::BundleFiles {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = root.join("corpus/synthetic/probes").join(name).with_extension("EXE");
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(root);
    reconstruct_exe_bundle_without_ledger(&fs::read(&path).unwrap(), &path, root, symbols.as_ref()).unwrap()
}

#[test]
fn unit_variables_start_after_the_alignment_byte() {
    // The program ends its variables at ds:0052h. TPC starts those of the
    // unit at an even address, so a declared gap at ds:0053h moves them.
    let bundle = probe("7.01/P244");
    let unit = &bundle.sources["TPD0003.PAS"];
    assert!(!unit.contains("F0053") && unit.contains("  G0054: "), "{unit}");
}

#[test]
fn variables_that_no_unit_addresses_stay_in_the_program() {
    // Only the program addresses `V0: Byte; V1: Word`. A block without a
    // symbolic reference is not linked.
    let bundle = probe("7.0/P168");
    let main = &bundle.sources["P168.PAS"];
    assert!(main.contains("  F0050: ") && main.contains("  P0000(V0050_Byte, Word(F0052));\n"), "{main}");
    assert!(!bundle.sources["TPD0003.PAS"].contains("\nvar\n"));
}

#[test]
fn a_program_without_variables_leaves_system_files_at_the_base() {
    // System's Input starts at the first variable address, so the operand
    // 100h lies inside it. A declared variable would move the file.
    let bundle = probe("7.0/P166");
    let main = &bundle.sources["P166.PAS"];
    assert!(!main.contains("\nvar\n") && main.contains("    mov ax, word ptr [100h]\n"), "{main}");
}

#[test]
fn a_segment_load_names_a_routine_of_its_unit() {
    // Data bytes in place of `mov dx, seg P0021` lose the relocation.
    let bundle = probe("7.01/P106");
    let main = &bundle.sources["P106.PAS"];
    assert_eq!(main.matches("    mov dx, seg P0021\n").count(), 2, "{main}");
}

#[test]
fn unit_functions_with_a_string_copy_return_longint() {
    // The copy of the value parameter lies below the four result bytes.
    let bundle = probe("7.01/P087");
    let unit = &bundle.sources["TPD000A.PAS"];
    assert!(unit.contains("function P007E(A0: string): LongInt;"), "{unit}");
}

#[test]
fn a_far_call_in_its_own_unit_stays_in_assembly() {
    // TPC writes the Pascal call `P0000;` as `push cs` and a near call.
    let bundle = probe("7.01/P267");
    let unit = &bundle.sources["TPD0003.PAS"];
    assert!(unit.contains("    call P0000\n") && !unit.contains("  P0000;\n"), "{unit}");
}

#[test]
fn emulator_interrupts_become_coprocessor_instructions() {
    let bundle = probe("7.0/P165");
    let main = &bundle.sources["P165.PAS"];
    assert!(main.contains("program P165;\n{$N+}\n") && main.contains("    fadd qword ptr [bx + si]\n"), "{main}");
}

#[test]
fn variables_of_linked_objects_stay_declared() {
    // Only the object addresses the variables of these programs. A fixup
    // that names one keeps TPC from leaving out the block.
    for (name, file, object) in [("7.01/P225", "P225.PAS", "TPDPFX.OBJ"), ("7.01/P268", "TPD0003.PAS", "TPD0003.OBJ")] {
        let bundle = probe(name);
        let source = &bundle.sources[file];
        let field = source.lines().skip_while(|line| *line != "var").find_map(|line| {
            line.strip_prefix("  ")?.split_once(": ").map(|(name, _)| name).filter(|name| name.len() == 5)
        }).unwrap_or_else(|| panic!("{source}"));
        let object = &bundle.binaries[object];
        assert!(object.windows(5).any(|bytes| bytes == field.as_bytes()), "{name}: {field}");
    }
}

#[test]
fn a_string_result_can_be_the_argument_of_the_next_call() {
    // The pointer to the result stays on the stack for the outer call.
    let bundle = probe("7.0/P043");
    let main = &bundle.sources["P043.PAS"];
    assert!(main.contains("  L2 := P0023(P0002(1));\n"), "{main}");
}

#[test]
fn a_short_unit_with_padding_is_not_a_filler() {
    // The second unit has 17 bytes of code in two paragraphs.
    let bundle = probe("7.01/P094");
    let main = &bundle.sources["P094.PAS"];
    assert!(main.contains("uses TPD0006, TPD0004, TPD0003;\n"), "{main}");
}

#[test]
fn unread_bytes_are_typed_by_their_callers() {
    // Every caller loads AL alone, also with calls in the later arguments.
    let bundle = probe("7.01/P042");
    assert!(bundle.sources["P042.PAS"].contains("(A0: Byte; A1: string; A2: string); far;"));
    let bundle = probe("7.01/P235");
    assert!(bundle.sources["TPD000E.PAS"].contains("procedure P0000(A0: Byte; "));
}

#[test]
fn a_concatenated_operand_keeps_its_parentheses() {
    let bundle = probe("7.0/P243");
    let main = &bundle.sources["P243.PAS"];
    assert!(main.contains("  G0050 := G0050 + (P0002(1) + ';');\n"), "{main}");
}

#[test]
fn a_byte_loop_bound_follows_an_unused_local() {
    // The bound is at [bp-203h], two bytes below the counter.
    let bundle = probe("7.01/P132");
    let main = &bundle.sources["P132.PAS"];
    assert!(main.contains("  L513: Byte;\n  Pad1: Byte;\nbegin\n"), "{main}");
}

#[test]
fn records_and_strings_are_copied_in_declaration_order() {
    let bundle = probe("7.0/P205");
    let main = &bundle.sources["P205.PAS"];
    assert!(main.contains("(A0: TREC11; A1: string);") && main.contains("  WriteLn(A0.F0000, A1);\n"), "{main}");
}

#[test]
fn a_unit_owns_the_variables_that_the_program_does_not_name() {
    // The Text before the two Integers is declared but never used.
    let bundle = probe("7.01/P077");
    assert!(!bundle.sources["P077.PAS"].contains("\nvar\n"));
    assert!(bundle.sources["TPD0003.PAS"].contains("  F0052: array[0..255] of Byte;"));
    // The array starts at 1, two bytes above the address in the code.
    let bundle = probe("7.01/P002");
    let unit = &bundle.sources["TPD0003.PAS"];
    assert!(unit.contains("    mov ax, word ptr F0052[di - 2]\n"), "{unit}");
}
