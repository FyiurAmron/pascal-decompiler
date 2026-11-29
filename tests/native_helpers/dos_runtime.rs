use std::path::Path;
use std::sync::OnceLock;

use indexmap::IndexMap;

use super::{
    compile_all, compiler_units_at, find_file, run_dosbox, verified_compiler_at,
    CompilerBuild, TempWork,
};

const IO: &str = "\
program IOTEST;
var S: string;
begin
  WriteLn('hello-title');
  WriteLn('num=', 42);
  ReadLn(S);
  WriteLn('got:', S);
end.
";

const INT: &str = "\
program INTTEST;
var I: Integer;
begin
  ReadLn(I);
  WriteLn(I + 1);
end.
";

const ARITHMETIC: &str = "\
program ARTRUN;
var W, A, B: Word;
var L: LongInt;
begin
  W := 0;
  A := 20;
  B := 6;
  W := A + 1;
  WriteLn(W);
  W := A - 2;
  WriteLn(W);
  W := A + 10;
  WriteLn(W);
  W := A - B;
  WriteLn(W);
  W := A + B;
  WriteLn(W);
  L := 0;
  L := L + 5000;
  WriteLn(L);
  L := L - 100;
  WriteLn(L);
  L := L + A;
  WriteLn(L);
end.
";

fn numeric_ifs() -> String {
    use std::fmt::Write;

    let mut source = String::from("\
program CONDRUN;
var W: Word;
var I: Integer;
begin
  W := 14;
  if W = 14 then WriteLn('eq');
  if W <> 15 then WriteLn('ne');
  if W > 10 then WriteLn('gt');
  if W >= 14 then WriteLn('ge');
  if W < 20 then WriteLn('lt');
  if W <= 14 then WriteLn('le');
  I := -5;
  if I < 0 then WriteLn('neg');
  if I > -10 then WriteLn('sgt');
  if W = W then WriteLn('vv');
");
    for index in 0..60 {
        let next = index + 1;
        writeln!(source, "  if W = {index} then\n  begin\n    W := {next};\n  end;").unwrap();
    }
    source.push_str("  if W = 60 then\n  begin\n");
    source.push_str(&"    W := 61;\n".repeat(40));
    source.push_str("  end;\n  WriteLn(W);\nend.\n");
    source
}

fn repeat_loops() -> String {
    let mut source = String::from("\
program REPRUN;
var W: Word;
var I: Integer;
begin
  W := 0;
  repeat
    W := W + 1;
  until W = 10;
  WriteLn(W);
  repeat
    W := W + 1;
  until W <> 12;
  WriteLn(W);
  I := 0;
  repeat
    I := I + 1;
    if I = 3 then WriteLn('three');
  until I = 5;
  WriteLn(I);
  repeat
");
    source.push_str(&"    W := W + 1;\n".repeat(29));
    source.push_str("  until W = 40;\n  WriteLn(W);\nend.\n");
    source
}

fn string_ifs() -> String {
    let mut source = String::from("\
program STRIF;
var S: string;
var W: Word;
begin
  S := 'akwa';
  if S = 'akwa' then WriteLn('eq');
  if S <> 'zzz' then WriteLn('ne');
  if S = 'akwa' then
  begin
    if W = 0 then WriteLn('nested');
  end;
  if S = 'akwa' then
  begin
");
    source.push_str(&"    W := W + 1;\n".repeat(40));
    source.push_str("  end;\n  WriteLn(W);\nend.\n");
    source
}

fn work_root() -> std::path::PathBuf {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("build/tmp");
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn compiler_output() -> &'static IndexMap<String, Vec<u8>> {
    static OUTPUT: OnceLock<IndexMap<String, Vec<u8>>> = OnceLock::new();
    OUTPUT.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let compiler = verified_compiler_at(root, "7.01").unwrap();
        let units = compiler_units_at(&compiler);
        let sources = [
            ("IOTEST".into(), IO.into()), ("INTTEST".into(), INT.into()),
            ("ARTRUN".into(), ARITHMETIC.into()), ("CONDRUN".into(), numeric_ifs()),
            ("REPRUN".into(), repeat_loops()), ("STRIF".into(), string_ifs()),
        ].into_iter().collect();
        compile_all(&CompilerBuild {
            compiler: &compiler, units: units.as_deref(), work_root: &work_root(),
            sources: &sources, timeout: Some(90), objects: None, mtimes: &Default::default(),
        }, &Default::default()).unwrap()
    })
}

fn check(name: &str, input: &[u8], expected: &[u8]) {
    let output = compiler_output();
    let exe = format!("{name}.EXE");
    let bytes = output.get(&exe).unwrap_or_else(|| {
        let log = output.get(&format!("{name}.LOG")).map_or(&[][..], Vec::as_slice);
        panic!("failed to compile {exe}: {}", String::from_utf8_lossy(log));
    });
    let work = TempWork::create(&work_root()).unwrap();
    std::fs::write(work.path.join(&exe), bytes).unwrap();
    std::fs::write(work.path.join("IN.TXT"), input).unwrap();
    let command = format!("{exe} < IN.TXT > OUT.TXT");
    run_dosbox(&mut || Ok(()), &work.path, &[command], true, Some(90)).unwrap();
    let output = find_file(&work.path, "OUT", ".TXT").unwrap().expect("no captured stdout");
    assert_eq!(std::fs::read(output).unwrap(), expected, "{exe} stdout");
}

#[test]
#[ignore = "requires Turbo Pascal 7.01 and DOSBox-X"]
fn implicit_file_io_runs_clean() {
    check("IOTEST", b"abc\r\n", b"hello-title\r\nnum=42\r\ngot:abc\r\n");
}

#[test]
#[ignore = "requires Turbo Pascal 7.01 and DOSBox-X"]
fn implicit_integer_read_runs_clean() {
    check("INTTEST", b"41\r\n", b"42\r\n");
}

#[test]
#[ignore = "requires Turbo Pascal 7.01 and DOSBox-X"]
fn arithmetic_statements_run_clean() {
    check("ARTRUN", b"", b"21\r\n18\r\n30\r\n14\r\n26\r\n5000\r\n4900\r\n4920\r\n");
}

#[test]
#[ignore = "requires Turbo Pascal 7.01 and DOSBox-X"]
fn numeric_ifs_run_clean() {
    check("CONDRUN", b"", b"eq\r\nne\r\ngt\r\nge\r\nlt\r\nle\r\nneg\r\nsgt\r\nvv\r\n61\r\n");
}

#[test]
#[ignore = "requires Turbo Pascal 7.01 and DOSBox-X"]
fn repeat_loops_run_clean() {
    check("REPRUN", b"", b"10\r\n11\r\nthree\r\n5\r\n40\r\n");
}

#[test]
#[ignore = "requires Turbo Pascal 7.01 and DOSBox-X"]
fn string_ifs_run_clean() {
    check("STRIF", b"", b"eq\r\nne\r\nnested\r\n40\r\n");
}
