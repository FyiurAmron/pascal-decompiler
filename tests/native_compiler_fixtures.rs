#![cfg(not(feature = "python"))]

use std::path::Path;

use tpdecomp_rs::artifact::{detect_default, detect_exe_build};
use tpdecomp_rs::exe::{decode_main, split_main, MainCode};
use tpdecomp_rs::main_text::reconstruct_main_70;
use tpdecomp_rs::mz::parse_mz_bytes;
use tpdecomp_rs::tpu_body::TpuBodyModel;
use tpdecomp_rs::tpu_layout::{read_tpu, TpuVersion};
use tpdecomp_rs::tpu_source::reconstruct_tpu;

macro_rules! fixture {
    ($directory:literal, $name:literal) => {
        include_bytes!(concat!("fixtures/", $directory, "/", $name)).as_slice()
    };
}

fn instructions(raw: &[u8]) -> MainCode {
    decode_main(&parse_mz_bytes(raw).unwrap())
}

#[test]
fn analyse_progress_is_opt_in() {
    use tpdecomp_rs::exe::analyse_main;

    let raw = fixture!("tp70", "HELLO.EXE");
    const CHILD: &str = "TPDECOMP_TEST_ANALYSE_WITHOUT_CALLBACK";
    if std::env::var_os(CHILD).is_some() {
        analyse_main(raw, None).unwrap();
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "analyse_progress_is_opt_in", "--nocapture"])
        .env(CHILD, "1")
        .output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
    assert!(output.stderr.is_empty(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));

    let mut phases = Vec::new();
    analyse_main(raw, Some(&mut |line| phases.push(line.to_owned()))).unwrap();
    assert_eq!(phases, ["analyse: disassembling main code segment"]);
}

#[test]
fn qualify_segments_rejects_non_70() {
    assert!(tpdecomp_rs::exe::qualify_executable_segments(
        fixture!("tp55", "EMPTY.EXE"), &Default::default(),
    ).is_err());
}

#[test]
fn reconstruct_progress_lists_phases() {
    use tpdecomp_rs::main_text::reconstruct_main_70_with_progress;

    let raw = fixture!("tp70", "HELLO.EXE");
    let path = Path::new("HELLO.EXE");
    let plain = reconstruct_main_70(raw, path, true).unwrap();
    let mut phases = Vec::new();
    let reported = reconstruct_main_70_with_progress(raw, path, true, None,
        &mut |line| phases.push(line.to_owned())).unwrap();
    assert_eq!(plain, reported);
    let mut leads = Vec::new();
    for phase in &phases {
        let (subject, _) = phase.trim_start().split_once(':').unwrap();
        if phase.starts_with(' ') {
            assert_eq!(Some(&subject), leads.last());
        } else {
            leads.push(subject);
        }
    }
    assert_eq!(leads, ["analyse", "groups", "var", "emit"]);
    assert_eq!(phases[0], "analyse: disassembling main code segment");
    assert_eq!(phases.iter().filter(|line| *line == &phases[0]).count(), 1);
    assert!(phases.iter().any(|line| line.starts_with("  analyse: ") && line.contains("pre-entry bytes")));
    assert!(phases.iter().any(|line| line == "groups:"));
    assert!(phases.iter().any(|line| line.starts_with("  groups: ") && line.contains("statements")));
}

/// The main program of a TP 5.x executable, as `--only-main` writes it.
fn main_5x(raw: &[u8], path: &Path, _comments: bool) -> Result<String, String> {
    tpdecomp_rs::exe_bundle::reconstruct_exe_main(raw, path, Path::new(env!("CARGO_MANIFEST_DIR")), None, &mut |_| {})
}

fn main_source(raw: &[u8], name: &str, tp70: bool) -> String {
    let render = if tp70 { reconstruct_main_70 } else { main_5x };
    render(raw, Path::new(name), true).unwrap()
}

fn unit_source(raw: &[u8], name: &str) -> String {
    reconstruct_tpu(
        Path::new(env!("CARGO_MANIFEST_DIR")), raw, Path::new(name),
        &Default::default(), &Default::default(),
    ).unwrap()
}

fn check_detection(exe: &[u8], tpu: &[u8], version: &str) {
    for (raw, kind) in [(exe, "exe"), (tpu, "tpu")] {
        let artifact = detect_default(raw).unwrap();
        assert_eq!((artifact.kind.as_str(), artifact.version.as_deref(), artifact.verified),
            (kind, Some(version), true));
    }
}

fn check_glue(raw: &[u8], tp70: bool, name: &str) {
    let code = instructions(raw);
    let split = split_main(&code.instructions, tp70).unwrap_or_else(|| panic!("{name}"));
    let epilogue = &code.instructions[split.body.end..];
    assert!(epilogue.last().unwrap().far_call.is_some(), "{name}");
}

fn check_unit_symbols(raw: &[u8], version: TpuVersion) {
    let unit = read_tpu(raw, version).unwrap();
    assert_eq!(unit.code.name.to_ascii_lowercase(), "unit4");
    let names: Vec<_> = unit.code_symbols.procs.iter()
        .map(|proc| (proc.name.to_ascii_lowercase(), proc.in_interface)).collect();
    assert_eq!(names, [("outer".into(), true), ("inner".into(), false)]);
    let names: Vec<_> = unit.code.units.values().map(|name| name.to_ascii_lowercase()).collect();
    assert_eq!(names, ["unit4"]);
    assert!(TpuBodyModel::new(&unit, version).init_slice().is_some());
    assert_eq!(unit.code.blocks.len(), 3);
}

fn check_unit_reconstruction(raw: &[u8], tp70: bool) {
    let text = unit_source(raw, "UNIT4.TPU");
    let lower = text.to_ascii_lowercase();
    assert!(lower.contains("unit unit4;"));
    assert!(lower.contains("procedure outer;"));
    assert_eq!(lower.contains("procedure inner; forward;"), !tp70);
    assert_eq!(lower.contains("call inner"), tp70);
    assert_eq!(lower.contains("  inner;\n"), !tp70);
    assert!(text.contains("{$S-}"));
    assert!(text.trim_end().ends_with("end."));
}

fn check_unit_args(raw: &[u8], version: TpuVersion) {
    let unit = read_tpu(raw, version).unwrap();
    let signatures: Vec<_> = unit.code_symbols.procs.iter()
        .map(|proc| (proc.name.to_ascii_lowercase(), proc.num_args)).collect();
    assert_eq!(signatures, [("f".into(), 1), ("g".into(), 0)]);
    assert!(unit_source(raw, "UNIT5.TPU").contains("1 argument(s) NOT recovered"));
}

macro_rules! compiler_cases {
    ($dir:literal, $version:literal, $tpu:expr, $tp70:expr;
        $detection:ident, $empty:ident, $glue:ident, $symbols:ident,
        $reconstruction:ident, $arguments:ident, $deterministic:ident
    ) => {
        #[test]
        fn $detection() {
            check_detection(fixture!($dir, "EMPTY.EXE"), fixture!($dir, "UNIT1.TPU"), $version);
        }

        #[test]
        fn $empty() {
            let source = main_source(fixture!($dir, "EMPTY.EXE"), "EMPTY.EXE", $tp70);
            // TPC 5.x has no stack check in main, so its source turns it off.
            assert!(source.replace("{$S-}\n", "").contains("program Empty;\nbegin\nend.\n"));
            assert!(!source.contains("WARNING"));
        }

        #[test]
        fn $glue() {
            for (name, raw) in [
                ("EMPTY", fixture!($dir, "EMPTY.EXE")), ("ASM1", fixture!($dir, "ASM1.EXE")),
                ("ASM2", fixture!($dir, "ASM2.EXE")), ("NOSC", fixture!($dir, "NOSC.EXE")),
                ("HELLO", fixture!($dir, "HELLO.EXE")),
            ] {
                check_glue(raw, $tp70, name);
            }
        }

        #[test]
        fn $symbols() {
            check_unit_symbols(fixture!($dir, "UNIT4.TPU"), $tpu);
        }

        #[test]
        fn $reconstruction() {
            check_unit_reconstruction(fixture!($dir, "UNIT4.TPU"), $tp70);
        }

        #[test]
        fn $arguments() {
            check_unit_args(fixture!($dir, "UNIT5.TPU"), $tpu);
        }

        #[test]
        fn $deterministic() {
            let exe = fixture!($dir, "HELLO.EXE");
            let tpu = fixture!($dir, "UNIT2.TPU");
            assert_eq!(main_source(exe, "HELLO.EXE", $tp70), main_source(exe, "HELLO.EXE", $tp70));
            assert_eq!(unit_source(tpu, "UNIT2.TPU"), unit_source(tpu, "UNIT2.TPU"));
        }
    };
}

compiler_cases!("tp55", "5.5", TpuVersion::Tp55, false;
    detect_versions_tp55, empty_program_reduces_to_empty_main_tp55,
    glue_recognised_for_every_program_tp55, unit_symbols_tp55,
    unit_reconstruction_shape_tp55, unit_args_flagged_tp55, output_is_deterministic_tp55
);
compiler_cases!("tp70", "7.0", TpuVersion::Tp70, true;
    detect_versions_tp70, empty_program_reduces_to_empty_main_tp70,
    glue_recognised_for_every_program_tp70, unit_symbols_tp70,
    unit_reconstruction_shape_tp70, unit_args_flagged_tp70, output_is_deterministic_tp70
);

macro_rules! program_bodies {
    ($($test:ident, $dir:literal, $name:literal, $tp70:expr => [$($line:literal),*]),+ $(,)?) => {
        $(
            #[test]
            fn $test() {
                let code = instructions(fixture!($dir, $name));
                let split = split_main(&code.instructions, $tp70).unwrap();
                let text: Vec<_> = code.instructions[split.body].iter().map(|insn| insn.text()).collect();
                let expected: &[&str] = &[$($line),*];
                assert_eq!(text, expected);
            }
        )+
    };
}

program_bodies!(
    program_bodies_match_source_empty_tp55, "tp55", "EMPTY.EXE", false => [],
    program_bodies_match_source_empty_tp70, "tp70", "EMPTY.EXE", true => [],
    program_bodies_match_source_asm1_tp55, "tp55", "ASM1.EXE", false => ["mov ax, 1", "add ax, 2", "nop"],
    program_bodies_match_source_asm1_tp70, "tp70", "ASM1.EXE", true => ["mov ax, 1", "add ax, 2", "nop"],
    program_bodies_match_source_nosc_tp55, "tp55", "NOSC.EXE", false => ["inc ax", "dec bx"],
    program_bodies_match_source_nosc_tp70, "tp70", "NOSC.EXE", true => ["inc ax", "dec bx"],
);

#[test]
fn tpu_magics_differ() {
    assert_eq!(&fixture!("tp70", "UNIT1.TPU")[..4], b"TPUQ");
    assert_eq!(&fixture!("tp55", "UNIT1.TPU")[..4], b"TPU6");
}

#[test]
fn detect_rejects_garbage_and_flags_unknown() {
    assert!(detect_default(b"hello world").is_none());
    assert_eq!(detect_default(&[b"TPU9".as_slice(), &[0; 60]].concat()).unwrap().version, None);
    assert_eq!(detect_default(&[b"MZ".as_slice(), &[0; 60]].concat()).unwrap().version, None);
}

#[test]
fn detect_build_rejects_non_exe() {
    assert_eq!(detect_exe_build(fixture!("tp70", "UNIT1.TPU")), None);
}

#[test]
fn asm2_labels_generated() {
    let source = main_source(fixture!("tp70", "ASM2.EXE"), "ASM2.EXE", true);
    assert!(source.contains("loop @L"));
    assert!(source.matches("@L").count() >= 4);
    assert!(source.contains("jmp @L"));
}
