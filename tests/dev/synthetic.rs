//! Reconstruct every program in `corpus/synthetic` without a compiler.
//! A declined input is a regression.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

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
    assert_eq!(found.len(), GAPS.programs);
    found
}

/// The number of programs, and the known gaps of `probes`. Remove a name
/// from the file once it passes.
#[derive(serde::Deserialize)]
struct Gaps { programs: usize, open: Vec<String> }

static GAPS: LazyLock<Gaps> = LazyLock::new(|| {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/synthetic-gaps.json");
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
});

fn check(open: &[String], reconstruct: impl Fn(&[u8], &Path) -> Result<(), String>) {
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
    check(&GAPS.open, |raw, path| {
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

fn large(build: &str, name: &str) -> tpdecomp_rs::bundle_render::BundleFiles {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = root.join("corpus/synthetic/large").join(build).join(name).with_extension("EXE");
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(root);
    reconstruct_exe_bundle_without_ledger(&fs::read(&path).unwrap(), &path, root, symbols.as_ref()).unwrap()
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
