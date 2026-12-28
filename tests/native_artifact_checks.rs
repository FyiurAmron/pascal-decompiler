#![cfg(not(feature = "python"))]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use tpdecomp_rs::toolchain::{expected_hashes_at, verify_file_at};
use tpdecomp_rs::tpu_checksum::{interface_checksum, ChecksumScorer};
use tpdecomp_rs::tpu_layout::{read_tpu, TpuVersion};
use tpdecomp_rs::tpu_source::{reconstruct_tpu, sibling_units};

const UNIT1: &[u8] = include_bytes!("fixtures/tp70/UNIT1.TPU");
const DOS: &[u8] = include_bytes!("../corpus/TP70/TURBO.TPL/DOS.TPU");
const CRT: &[u8] = include_bytes!("../corpus/TP70/TURBO.TPL/CRT.TPU");
const OVERLAY: &[u8] = include_bytes!("../corpus/TP70/TURBO.TPL/OVERLAY.TPU");
const PRINTER: &[u8] = include_bytes!("../corpus/TP701/TURBO.TPL/PRINTER.TPU");
const MONSTRA: &[u8] = include_bytes!("../corpus/BOMBKI/MONSTRA.TPU");
const PRZEDM: &[u8] = include_bytes!("../corpus/BOMBKI/PRZEDM.TPU");
const SYSTEM: &[u8] = include_bytes!("../corpus/TP70/TURBO.TPL/SYSTEM.TPU");
const SYSTEM_NOTE: &str = concat!(
    "{ NOTE: exceptional case - TPC cannot compile a unit named System }\n",
    "{ (reserved name); rebuild checks run against unit Systex instead. }",
);

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = root().join("build/tmp");
        fs::create_dir_all(&base).unwrap();
        let pid = std::process::id();
        let path = loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("native-artifact-{pid}-{id}"));
            match fs::create_dir(&path) {
                Ok(()) => break path,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("{}: {error}", path.display()),
            }
        };
        Self(path)
    }

    fn write(&self, name: &str, contents: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, contents).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn extract(src: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tpdecomp"))
        .arg(src).arg("-e").args(args).output().unwrap()
}

#[test]
#[ignore = "requires Turbo Pascal 7.0 and a DOS emulator"]
fn shared_prefix_trial_requires_exact_link() {
    use tpdecomp_rs::bundle_link::{verify_prepared_bundle, BundleToolchain};
    use tpdecomp_rs::bundle_render::BundleFiles;
    use tpdecomp_rs::emu::{compile_make, verified_compiler_at, CompilerBuild};

    let scratch = Scratch::new();
    let compiler = verified_compiler_at(root(), "7.0").unwrap();
    let main = "program TPDTEST;\nuses TPDLOW;\nbegin\n  if Low[0] = 3 then Halt(1);\nend.\n";
    let source = |byte| format!("unit TPDLOW;\ninterface\nconst Low: array[0..1] of Byte = ({byte}, 7);\nimplementation\nend.\n");
    let exact = source(3);
    let other = source(5);
    let files = |unit: &str| BundleFiles {
        sources: [("TPDTEST.PAS".into(), main.into()), ("TPDLOW.PAS".into(), unit.into())].into(),
        ..Default::default()
    };
    let sources = [("TPDTEST".into(), main.into()), ("TPDLOW".into(), exact.clone())].into();
    let compiled = compile_make(&CompilerBuild {
        compiler: &compiler, units: None, work_root: &scratch.0, sources: &sources,
        timeout: Some(25), objects: Some(&Default::default()), mtimes: &Default::default(),
    }, "TPDTEST").unwrap();
    let original = &compiled["TPDTEST.EXE"];
    let toolchain = BundleToolchain { compiler: &compiler, units: None, work_root: &scratch.0, timeout: Some(25) };
    let mut baseline = files(&other);
    baseline.low_prefix_trial = Some(Box::new(files(&source(9))));
    let rejected = verify_prepared_bundle(original, &baseline, &toolchain).unwrap();
    assert!(!rejected.verification.byte_exact);
    assert_eq!(rejected.files.sources["TPDLOW.PAS"], other);

    baseline.low_prefix_trial = Some(Box::new(files(&exact)));
    let accepted = verify_prepared_bundle(original, &baseline, &toolchain).unwrap();
    assert!(accepted.verification.byte_exact);
    assert_eq!(accepted.files.sources["TPDLOW.PAS"], exact);
    assert!(accepted.files.low_prefix_trial.is_none());
}

#[test]
fn detect_checks_configuration_before_reading_input() {
    let scratch = Scratch::new();
    let input = scratch.write("UNIT1.TPU", UNIT1);
    for (argument, diagnostic) in [
        (scratch.0.join("missing.ini"), "config not found"),
        (PathBuf::from("--verbose"), "--config: expected a path"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_tpdecomp"))
            .arg("--detect").arg("--config").arg(argument).arg(&input).output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains(diagnostic));
    }
}

#[cfg(unix)]
#[test]
fn exe_selection_does_not_fall_through_a_mismatched_pin() {
    let scratch = Scratch::new();
    let compiler = scratch.0.join("tools/tp701");
    let fallback = scratch.0.join("tools/tp70");
    for directory in [&compiler, &fallback] {
        fs::create_dir_all(directory).unwrap();
        fs::write(directory.join("TPC.EXE"), b"fixture").unwrap();
    }
    fs::write(scratch.0.join("tools/test.sha256"),
        format!("{} tools/tp701/TPC.EXE\n", "0".repeat(64))).unwrap();
    let binary = scratch.0.join("tpdecomp");
    fs::copy(env!("CARGO_BIN_EXE_tpdecomp"), &binary).unwrap();
    scratch.write("tpdecomp.ini", b"");
    let elsewhere = Scratch::new();
    fs::create_dir(elsewhere.0.join("tools")).unwrap();
    elsewhere.write("tpdecomp.ini", b"invalid configuration in cwd");
    let input = scratch.write("BOMBKI.EXE", include_bytes!("../corpus/BOMBKI/BOMBKI.EXE"));
    let project = scratch.0.join("project");
    let output = Command::new(binary).current_dir(&elsewhere.0)
        .env_remove("TP701_DIR").env_remove("TP70_DIR")
        .arg("--no").arg(&input).arg("-p").arg(&project).output().unwrap();
    assert!(!output.status.success());
    assert!(!project.exists());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("recorded SHA") && stderr.contains("tp701"), "{stderr}");
}

#[test]
#[ignore = "requires the DOSBox-X toolchain environment"]
fn toolchain_mismatch_fails_compile() {
    use tpdecomp_rs::emu::{dosbox_cmd, CompileError};
    use tpdecomp_rs::tpu_verify::verify_unit_rebuild;

    assert!(dosbox_cmd().is_some());
    let scratch = Scratch::new();
    let compiler = scratch.0.join("tools/tp70");
    fs::create_dir_all(&compiler).unwrap();
    fs::write(compiler.join("TPC.EXE"), b"tampered").unwrap();
    fs::write(scratch.0.join("tools/test.sha256"), format!("{} tools/tp70/TPC.EXE\n", "0".repeat(64))).unwrap();
    let error = verify_unit_rebuild(&scratch.0, &scratch.0, UNIT1, Path::new("UNIT1.TPU"),
        "unit Unit1;\ninterface\nimplementation\nend.\n", Default::default())
        .err().expect("build must reject an unverified compiler");
    assert!(matches!(error, CompileError::HashMismatch(_)));
    assert!(error.to_string().contains("recorded SHA"));
}

fn tpu_cli(scratch: &Scratch, input: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tpdecomp"));
    command.arg(input).arg("-p").arg(scratch.0.join("project"));
    command
}

fn assert_timed_summary(stderr: &str, prefix: &str) {
    let seconds = stderr.lines().find_map(|line| line.strip_prefix(prefix))
        .and_then(|line| line.strip_suffix('s'))
        .and_then(|value| value.parse::<f64>().ok());
    assert!(seconds.is_some_and(|time| time >= 0.0), "missing summary {prefix:?} in:\n{stderr}");
}

#[test]
fn tpu_failed_publication_cannot_leave_an_exact_record() {
    let scratch = Scratch::new();
    let input = scratch.write("UNIT1.TPU", UNIT1);
    let output_path = scratch.0.join("UNIT1.PAS");
    fs::create_dir(&output_path).unwrap();
    let record = scratch.write("byte-perfect.txt", b"earlier build");
    let output = Command::new(env!("CARGO_BIN_EXE_tpdecomp"))
        .env("TP70_DIR", scratch.0.join("absent-70"))
        .env("TP701_DIR", scratch.0.join("absent-701"))
        .arg("--no-solve").arg(&input).arg("-o").arg(&output_path).output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("UNIT1.PAS"));
    assert!(!record.exists());
}

#[test]
#[ignore = "requires a local Turbo Pascal compiler and emulator"]
fn cli_tpu_reports_byte_perfect() {
    use sha2::{Digest, Sha256};
    let scratch = Scratch::new();
    let input = scratch.write("MONSTRA.TPU", MONSTRA);
    let output = tpu_cli(&scratch, &input).output().unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.contains("Decompiled byte-perfect."), "{stderr}");
    let digest = format!("{:x}", Sha256::digest(MONSTRA));
    let record = fs::read_to_string(scratch.0.join("project/byte-perfect.txt")).unwrap();
    assert_eq!(record.matches(&digest).count(), 2);
}

#[test]
#[ignore = "requires a local Turbo Pascal compiler and emulator"]
fn cli_tpu_stays_silent_unless_exact() {
    let scratch = Scratch::new();
    let input = scratch.write("UNIT4.TPU", include_bytes!("fixtures/tp70/UNIT4.TPU"));
    let output = tpu_cli(&scratch, &input).output().unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{stderr}");
    assert!(!stderr.to_ascii_lowercase().contains("byte-perfect"), "{stderr}");
    assert!(!stderr.contains("rebuilt TPU differs"), "{stderr}");
    assert!(!scratch.0.join("project/byte-perfect.txt").exists());
}

#[test]
#[ignore = "requires a local Turbo Pascal compiler and emulator"]
fn cli_tpu_defaults_to_byte_perfect() {
    let scratch = Scratch::new();
    let input = scratch.write("OVERLAY.TPU", OVERLAY);
    let source = scratch.0.join("OVERLAY.PAS");
    let record = scratch.0.join("byte-perfect.txt");
    let command = |extra: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_tpdecomp"))
            .arg(&input).arg("--only-main").arg("-o").arg(&source).args(extra).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    };
    command(&[]);
    assert!(record.exists());
    fs::remove_file(&record).unwrap();
    command(&["--config", root().join("tpdecomp.ini").to_str().unwrap()]);
    assert!(record.exists());
    fs::remove_file(&record).unwrap();
    command(&["--no-solve"]);
    assert!(!record.exists());
}

#[cfg(unix)]
#[test]
fn native_tpc_dispatch_checks_each_compiler_image() {
    use std::os::unix::fs::PermissionsExt;
    use tpdecomp_rs::emu::{backend_available, compile_all, compile_make, CompilerBuild};

    const CHILD: &str = "TPDECOMP_TEST_NATIVE_TPC";
    if let Some(case) = std::env::var_os(CHILD) {
        let work = std::env::current_dir().unwrap();
        let compiler = work.join("compiler");
        let available = backend_available(&compiler);
        if case == "forced mismatch" {
            assert!(available.unwrap_err().to_string().contains("no static runner matches"));
            return;
        }
        if case == "no backend" {
            assert!(!available.unwrap());
            return;
        }
        assert!(available.unwrap());
        let build = CompilerBuild {
            compiler: &compiler, units: None, work_root: &work, timeout: Some(5),
            sources: &[("HELLO".into(), "program Hello; begin end.".into())].into(),
            objects: None, mtimes: &Default::default(),
        };
        let result = compile_all(&build, &Default::default());
        if case == "runtime failure" {
            assert!(result.unwrap_err().to_string().contains("static TPC failed"));
        } else if case == "native" {
            assert_eq!(result.unwrap()["HELLO.EXE"], b"HELLO.PAS");
            let make = CompilerBuild { objects: Some(&Default::default()), ..build };
            assert_eq!(compile_make(&make, "HELLO").unwrap()["HELLO.EXE"], b"/M /GD HELLO.PAS");
        } else {
            assert_eq!(result.unwrap()["HELLO.EXE"], b"TPC.EXE HELLO.PAS");
        }
        return;
    }

    let scratch = Scratch::new();
    fs::create_dir(scratch.0.join("compiler")).unwrap();
    let image = scratch.write("compiler/TPC.EXE", b"compiler A");
    let digest = tpdecomp_rs::toolchain::file_sha_at(&image).unwrap();
    let executable = |name: &str, script: &[u8]| {
        let path = scratch.write(name, script);
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    };
    executable("emu2", b"#!/bin/sh\nprintf %s \"$*\" > HELLO.EXE\n");
    let run = |case: &str, force: &str| {
        let out = Command::new(std::env::current_exe().unwrap()).current_dir(&scratch.0)
            .args(["--exact", "native_tpc_dispatch_checks_each_compiler_image"])
            .env(CHILD, case).env("TPDECOMP_STATIC_DIR", &scratch.0).env("TPDECOMP_EMU", force)
            .env("EMU2_DIR", if case == "no backend" { scratch.0.join("missing") } else { scratch.0.clone() })
            .env("PATH", &scratch.0).output().unwrap();
        assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
            "{case}: {}", String::from_utf8_lossy(&out.stdout));
        if case == "runtime failure" {
            assert!(String::from_utf8_lossy(&out.stderr).contains("native fault"));
        }
    };
    for version in ["55", "70", "701"] {
        fs::create_dir(scratch.0.join(version)).unwrap();
        executable(&format!("{version}/tpc"),
            b"#!/bin/sh\n[ \"$TPC_DIR\" = \"$PWD\" ] || exit 125\nprintf %s \"$*\" > HELLO.EXE\n");
        let record = scratch.write(&format!("{version}/tpc.sha256"), digest.as_bytes());
        run("native", "");
        run("override", "emu2");
        fs::write(record, "mismatch").unwrap();
        run("fallback", "");
        run("no backend", "");
        run("forced mismatch", "static");
    }
    scratch.write("701/tpc.sha256", digest.as_bytes());
    executable("701/tpc", b"#!/bin/sh\necho 'native fault' >&2\nexit 125\n");
    run("runtime failure", "");
}

#[test]
fn cli_tpu_skips_verify_without_toolchain() {
    const COMPILER: &str = "TPDECOMP_TEST_DISCOVERABLE_COMPILER";
    if let Some(compiler) = std::env::var_os(COMPILER) {
        let path = tpdecomp_rs::emu::verified_compiler_at(root(), "7.0").unwrap();
        assert_eq!(path, PathBuf::from(compiler));
        assert!(!tpdecomp_rs::emu::backend_available(&path).unwrap());
        return;
    }

    let scratch = Scratch::new();
    let input = scratch.write("u.tpu", UNIT1);
    let compiler = scratch.0.join("tools/tp70");
    fs::create_dir_all(&compiler).unwrap();
    fs::write(compiler.join("TPC.EXE"), b"discovery-only compiler fixture").unwrap();
    let isolate = |command: &mut Command| {
        command.env("TP70_DIR", &compiler).env("EMU2_DIR", &scratch.0).env("PATH", &scratch.0);
    };
    let mut discovery = Command::new(std::env::current_exe().unwrap());
    discovery.args(["--exact", "cli_tpu_skips_verify_without_toolchain"]).env(COMPILER, &compiler);
    isolate(&mut discovery);
    let discovery = discovery.output().unwrap();
    assert!(discovery.status.success(), "{}", String::from_utf8_lossy(&discovery.stdout));
    assert!(String::from_utf8_lossy(&discovery.stdout).contains("1 passed"));

    let mut command = tpu_cli(&scratch, &input);
    isolate(&mut command);
    let output = command.output().unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{stderr}");
    assert!(output.stdout.is_empty());
    let source = scratch.0.join("project/Unit1.PAS");
    let lines = fs::read_to_string(&source).unwrap().lines().count();
    assert_timed_summary(&stderr, &format!("u.tpu: {lines} PAS lines in {} in ", source.display()));
    assert!(!stderr.contains("byte-perfect"), "{stderr}");
    assert!(stderr.contains("verify skipped"), "{stderr}");
    assert!(stderr.contains("solver skipped (no compiler or backend)"), "{stderr}");
    assert!(!stderr.contains("recovering TPU checksums"), "{stderr}");
    assert!(!scratch.0.join("project/byte-perfect.txt").exists());

    // Supply the missing backend with controlled rebuilds, including unequal tails.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let backend = scratch.write("dosbox-x", br#"#!/bin/sh
/bin/cp "$TEST_REBUILT" "${2%/*}/Unit1.TPU"
"#);
        fs::set_permissions(backend, fs::Permissions::from_mode(0o700)).unwrap();
        command.env("TPDECOMP_EMU", "dosbox").args(["--no-solve", "-v"]);
        let mut fresh = UNIT1.to_vec();
        fresh[4] ^= 1;
        fresh[5] ^= 1;
        for (size, differences) in [(UNIT1.len(), 2), (UNIT1.len() + 3, 5), (UNIT1.len() - 1, 3)] {
            fresh.resize(size, 0);
            let output = command.env("TEST_REBUILT", scratch.write("rebuilt", &fresh)).output().unwrap();
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(output.status.success(), "{stderr}");
            assert!(output.stdout.is_empty());
            assert!(stderr.contains("s] verify:"), "{stderr}");
            let verdict = format!("verify: rebuilt TPU differs in {differences} bytes (TPC 7.0)");
            assert!(stderr.lines().last().unwrap().ends_with(&verdict), "{stderr}");
            assert!(!scratch.0.join("project/byte-perfect.txt").exists());
        }
    }
}

#[cfg(unix)]
fn assert_ledger_compiler(name: &str, toolchains: Option<&str>, expected: &str, mismatch: Option<i64>) {
    use std::os::unix::fs::PermissionsExt;
    use tpdecomp_rs::mz::parse_mz_bytes;

    let scratch = Scratch::new();
    let original = fs::read(root().join("corpus").join(name)).unwrap();
    let main = Path::new(name).file_stem().unwrap().to_str().unwrap();
    let input = scratch.write(&format!("{main}.EXE"), &original);
    let map: String = parse_mz_bytes(&original).unwrap().relocation_segment_ranges()
        .into_iter().map(|(start, end)| {
            let prefix = if Some(start) == mismatch { "TPD" } else { "SEG" };
            format!("{:05X}H {:05X}H {:05X}H {prefix}{start:04X} CODE\n",
                start * 16, end * 16 - 1, (end - start) * 16)
        }).collect();
    let map = scratch.write("fixture.map", map.as_bytes());
    // A persistent mismatch exercises the retry and the final escalation.
    let linked = if let Some(paragraph) = mismatch {
        let mut bytes = original;
        let header = usize::from(u16::from_le_bytes([bytes[8], bytes[9]]));
        bytes[(header + paragraph as usize) * 16] ^= 1;
        scratch.write("rebuilt.exe", &bytes)
    } else {
        input.clone()
    };
    let backend = scratch.write("dosbox-x", br#"#!/bin/sh
set -eu
while IFS= read -r line; do
    case "$line" in
        "mount c "*) work=${line#mount c }; break ;;
    esac
done < "$2"
IFS= read -r version < "$work/TPC.EXE"
printf '%s\n' "$version" >> "$TEST_COMPILER_LOG"
/bin/cp "$TEST_INPUT_EXE" "$work/$TEST_MAIN.EXE"
/bin/cp "$TEST_INPUT_MAP" "$work/$TEST_MAIN.MAP"
"#);
    fs::set_permissions(backend, fs::Permissions::from_mode(0o700)).unwrap();
    let log = scratch.0.join("compiler.log");
    let mut command = Command::new(env!("CARGO_BIN_EXE_tpdecomp"));
    for (variable, version) in [("TP50_DIR", "5.0"), ("TP55_DIR", "5.5"), ("TP70_DIR", "7.0"), ("TP701_DIR", "7.01")] {
        let compiler = scratch.0.join(version);
        fs::create_dir(&compiler).unwrap();
        // Expecting 5.5 for a 5.0 input tests the fallback.
        if expected != "5.5" || version != "5.0" {
            fs::write(compiler.join("TPC.EXE"), format!("{version}\n")).unwrap();
        }
        command.env(variable, compiler);
    }
    if let Some(toolchains) = toolchains {
        let config = scratch.write("toolchains.ini", format!("[compiler]\ntoolchains = {toolchains}\n").as_bytes());
        command.arg("--config").arg(config);
    }
    let output = command
        .env("TPDECOMP_EMU", "dosbox")
        .env_remove("TPDECOMP_MAIN_PROCS_AS_UNITS")
        .env("PATH", &scratch.0)
        .env("TEST_INPUT_EXE", linked)
        .env("TEST_INPUT_MAP", map)
        .env("TEST_MAIN", main)
        .env("TEST_COMPILER_LOG", &log)
        .arg(&input).arg("--project-dir").arg(scratch.0.join("project")).arg("-v")
        .output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(output.stdout.is_empty());
    if !expected.starts_with("5.") {
        assert!(stderr.contains("s] analyse: disassembling main code segment"), "{stderr}");
    }
    assert!(stderr.contains(&format!("s] ledger: verifying bundle (TPC {expected})")), "{stderr}");
    let (_, summary) = stderr.split_once(" bundle files in ").expect("project summary");
    let note = if expected == "5.5" { "; the input is from TPC 5.0, which is not installed" } else { "" };
    assert!(summary.contains(&format!("ledger (linked with {expected}{note})")), "{stderr}");
    if let Some(paragraph) = mismatch {
        let detail = format!("verify: 2 rounds, demoted ['{paragraph:04X}']; escalated: TPD{paragraph:04X}.PAS:");
        assert!(summary.contains(&detail), "{stderr}");
    }
    let seen = fs::read_to_string(log).unwrap();
    assert!(!seen.is_empty());
    assert!(seen.lines().all(|version| version == expected), "{seen}");
}

#[cfg(unix)]
#[test]
fn cli_ledger_prefers_detected_toolchain() {
    assert_ledger_compiler("DIGIWARR.EXE", None, "7.0", None);
    assert_ledger_compiler("BOMBKI/BOMBKI.EXE", None, "7.01", None);
}

#[cfg(unix)]
#[test]
fn cli_ledger_falls_back_without_detected_toolchain() {
    assert_ledger_compiler("OTCHLAN.EXE", None, "7.01", None);
    assert_ledger_compiler("OTCHLAN.EXE", None, "7.01", Some(0x0CFB));
}

#[cfg(unix)]
#[test]
fn cli_ledger_explicit_toolchains_win() {
    assert_ledger_compiler("DIGIWARR.EXE", Some("7.01"), "7.01", None);
}

#[cfg(unix)]
#[test]
fn cli_ledger_keeps_major_versions_apart() {
    assert_ledger_compiler("BUBBLE.EXE", None, "5.0", None);
    assert_ledger_compiler("BUBBLE.EXE", None, "5.5", None);
    assert_ledger_compiler("BUBBLE.EXE", Some("7.01, 7.0"), "5.0", None);
    assert_ledger_compiler("DIGIWARR.EXE", Some("5.5, 7.0"), "7.0", None);
}

#[test]
fn project_55_without_its_compiler_skips_the_ledger() {
    let scratch = Scratch::new();
    let empty = scratch.0.join("empty");
    fs::create_dir(&empty).unwrap();
    let project = scratch.0.join("project");
    // An installed 7.x compiler must not stand in for the missing one.
    let other = scratch.0.join("tp70");
    fs::create_dir(&other).unwrap();
    fs::write(other.join("TPC.EXE"), b"fixture").unwrap();
    let run = |extra: &[&str]| {
        let result = Command::new(env!("CARGO_BIN_EXE_tpdecomp"))
            .env("NO_COLOR", "1").env("TP50_DIR", &empty).env("TP55_DIR", &empty).env("TP70_DIR", &other).env("TP701_DIR", &other)
            .arg(root().join("corpus/BUBBLE.EXE")).arg("-p").arg(&project).args(extra).output().unwrap();
        let stderr = String::from_utf8(result.stderr).unwrap();
        assert!(result.status.success(), "{stderr}");
        for name in ["BUBBLE.PAS", "U0449.PAS", "segments.txt"] {
            assert!(project.join(name).is_file(), "{name}");
        }
        assert!(stderr.contains("BUBBLE.EXE: 3 bundle files in "), "{stderr}");
        assert!(!stderr.contains("linked with") && !stderr.contains("byte-perfect"), "{stderr}");
        assert!(!project.join("byte-perfect.txt").exists());
        stderr
    };
    assert!(run(&[]).contains("ledger skipped: no Turbo Pascal toolchain or compiler backend"));
    assert!(!run(&["--no-ledger"]).contains("ledger skipped"));
}

#[test]
#[ignore = "requires TPC 5.0 and 5.5 with GRAPH.TPU and a compiler backend"]
fn project_5x_ledger_compares_program_and_library_segments() {
    let scratch = Scratch::new();
    let project = scratch.0.join("project");
    let empty = scratch.0.join("empty");
    fs::create_dir(&empty).unwrap();
    let run = |fallback: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tpdecomp"));
        command.env("NO_COLOR", "1");
        if fallback {
            command.env("TP50_DIR", &empty);
        }
        let result = command.arg(root().join("corpus/BUBBLE.EXE")).arg("-p").arg(&project).output().unwrap();
        let stderr = String::from_utf8(result.stderr).unwrap();
        assert!(result.status.success(), "{stderr}");
        stderr
    };
    let row = |report: &str, name: &str| report.lines()
        .find(|line| line.split_whitespace().next() == Some(name)).unwrap_or_else(|| panic!("{name}: {report}"))
        .split_whitespace().map(str::to_owned).collect::<Vec<_>>();
    let report = run(false);
    assert!(report.contains("ledger (linked with 5.0):"), "{report}");
    for name in ["BUBBLE.PAS", "U0449.PAS", "Graph", "Crt", "System"] {
        let cells = row(&report, name);
        assert_eq!((&cells[4], cells[8].as_str(), &cells[9]), (&cells[6], "0", &cells[11]), "{report}");
        assert_eq!(cells.join(" ").ends_with("[library: stock]"), !name.ends_with(".PAS"), "{report}");
    }
    assert!(!report.contains("differing"), "{report}");
    assert!(report.ends_with("Decompiled byte-perfect.\n"), "{report}");
    assert!(project.join("byte-perfect.txt").exists());

    // The other compiler's link must replace the exact verdict.
    let report = run(true);
    assert!(report.contains("ledger (linked with 5.5; the input is from TPC 5.0, which is not installed):"), "{report}");
    for name in ["Graph", "System"] {
        let cells = row(&report, name);
        assert_ne!(cells[4], cells[6], "{report}");
        assert!(cells.join(" ").ends_with("[library: differs]"), "{report}");
    }
    // The native_bubble control checks these data references individually.
    assert!(report.lines().any(|line| line.starts_with("  differing BUBBLE.PAS: ")
        && line.ends_with(" far-call offsets, 364 words by +2")), "{report}");
    assert!(!report.contains("byte-perfect"), "{report}");
    assert!(!project.join("byte-perfect.txt").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn dots_color_only_on_live_terminal() {
    use std::io::Read;
    use std::os::fd::FromRawFd;
    use std::process::Stdio;

    let scratch = Scratch::new();
    let input = scratch.write("x.exe", include_bytes!("fixtures/tp70/HELLO.EXE"));
    let command = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tpdecomp"));
        command.arg(&input).arg("--only-main").arg("-o").arg(scratch.0.join("x.pas"));
        command.env_remove("NO_COLOR").env("TERM", "xterm");
        command
    };
    let piped = command().output().unwrap();
    assert!(piped.status.success());
    assert!(!piped.stderr.windows(2).any(|bytes| bytes == b"\x1b["));

    let terminal = |term, no_color| {
        let (mut master, mut slave) = (-1, -1);
        // openpty returns two newly owned descriptors on success.
        assert_eq!(unsafe {
            libc::openpty(&mut master, &mut slave, std::ptr::null_mut(),
                std::ptr::null(), std::ptr::null())
        }, 0);
        let mut master = unsafe { fs::File::from_raw_fd(master) };
        let slave = unsafe { fs::File::from_raw_fd(slave) };
        let mut command = command();
        command.env("TERM", term).stderr(Stdio::from(slave));
        if no_color {
            command.env("NO_COLOR", "1");
        }
        let mut child = command.spawn().unwrap();
        drop(command);
        let mut output = Vec::new();
        let result = master.read_to_end(&mut output);
        // Linux reports EIO once every handle to the slave has closed.
        if let Err(error) = result {
            assert_eq!(error.raw_os_error(), Some(libc::EIO));
        }
        assert!(child.wait().unwrap().success());
        String::from_utf8(output).unwrap()
    };
    let plain = terminal("xterm", true);
    assert!(!plain.contains("\x1b["));
    assert!(plain.matches('.').count() >= 3);
    let color = terminal("xterm", false);
    assert!(color.matches("\x1b[38;2;").count() >= 3);
    assert!(color.matches("\x1b[0m").count() >= 3);
    assert!(color.contains("\x1b[38;2;255;0;0mt\x1b[0m"));
    assert!(color.contains("\x1b[97mx.exe\x1b[0m"));
    assert!(!terminal("dumb", false).contains("\x1b["));
}

#[test]
fn cli_clusters_and_prefixes_keep_the_single_file_encoding() {
    let scratch = Scratch::new();
    let mut unit = [0u8; 96];
    unit[..4].copy_from_slice(b"TPUQ");
    unit[8] = 64;
    for offset in (12..32).step_by(2) {
        unit[offset] = 96;
    }
    unit[67..74].copy_from_slice(b"\x06\xc9toile");
    let input = scratch.write("symbol.TPU", &unit);
    let run = |options: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_tpdecomp")).env("EMU2_DIR", &scratch.0).env("PATH", &scratch.0)
            .arg(&input).args(options).output().unwrap()
    };
    assert_eq!(run(&["--det"]).stdout, run(&["-d"]).stdout);
    assert_eq!(run(&["--no-"]).status.code(), Some(2));
    let result = run(&["-mv", "--no-s"]);
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    assert_eq!(result.stdout, b"{$D-}\nunit \xc9toile;\ninterface\nimplementation\n\nend.\n");
    let directory = scratch.0.join("project");
    let project = run(&["-vn", &format!("-p{}", directory.display()), "--no-solve"]);
    assert!(project.status.success(), "{}", String::from_utf8_lossy(&project.stderr));
    assert_eq!(fs::read(directory.join("\u{c9}toile.PAS")).unwrap(), result.stdout);
}

#[test]
fn exe_project_preserves_unicode_provenance_without_a_backend() {
    let scratch = Scratch::new();
    let input = scratch.write("\u{17b}aba.EXE", include_bytes!("fixtures/tp70/EMPTY.EXE"));
    let directory = scratch.0.join("project");
    let result = Command::new(env!("CARGO_BIN_EXE_tpdecomp"))
        .env("EMU2_DIR", &scratch.0).env("PATH", &scratch.0).arg(&input).args(["-vn", "-p"]).arg(&directory).output().unwrap();
    let log = String::from_utf8_lossy(&result.stderr);
    assert!(result.status.success(), "{log}");
    assert!(log.contains("ledger skipped: no Turbo Pascal toolchain or compiler backend"), "{log}");
    let main = fs::read_to_string(directory.join("_ABA.PAS")).unwrap();
    assert!(main.contains("reconstructed from \u{17b}aba.EXE"), "{main}");
    assert!(!directory.join("byte-perfect.txt").exists());
}

#[test]
fn unlinked_wrappers_keep_leading_filler_and_merged_system_publics() {
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_without_ledger;

    // Main calls System, then the unit in paragraph 2. Removing the
    // last relocation leaves the System range in the preceding object.
    let mut raw = [0u8; 192];
    raw[..2].copy_from_slice(b"MZ");
    for (offset, value) in [(2, 192), (4, 1), (6, 4), (8, 3), (12, 0xffff),
        (14, 9), (16, 1024), (24, 32), (32, 3), (36, 8), (40, 19), (44, 14), (46, 6), (158, 7)]
    {
        raw[offset..offset + 2].copy_from_slice(&u16::to_le_bytes(value));
    }
    raw[48..69].copy_from_slice(b"\x9a\0\0\x04\0\x9a\0\0\x02\0\x55\x89\xe5\x5d\x31\xc0\x9a\0\0\x04\0");
    raw[80..85].copy_from_slice(b"\x55\x89\xe5\x5d\xcb");
    let banner = b"Portions Copyright (c) 1983,92 Borland";
    raw[112..112 + banner.len()].copy_from_slice(banner);
    let bundle = |data: &[u8]| {
        reconstruct_exe_bundle_without_ledger(data, Path::new("Small.EXE"), root(), None).unwrap()
    };
    let leading = bundle(&raw);
    assert!(leading.binaries.contains_key("TPD0002.OBJ"));
    assert!(leading.sources["SMALL.PAS"].contains("uses TPD0004, TPD0002;"));
    raw[6] = 3;
    raw[83..112].fill(0x90);
    raw[94..96].copy_from_slice(b"\x5d\xcb");
    let merged = bundle(&raw);
    assert!(merged.sources["SMALL.PAS"].contains("uses TPD0002;"));
    assert!(merged.sources["TPD0002.PAS"].contains("procedure TPDR0004; external;"));
    assert!(!merged.sources.contains_key("TPD0004.PAS"));
}

#[test]
fn cli_progress_reports_phases() {
    let scratch = Scratch::new();
    let input = scratch.write("x.exe", include_bytes!("fixtures/tp70/HELLO.EXE"));
    let run = |input: &Path, args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_tpdecomp"))
            .arg(input).arg("--only-main").args(args).output().unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{stderr}");
        (String::from_utf8(output.stdout).unwrap(), stderr)
    };
    let (source, stderr) = run(&input, &[]);
    assert!(source.contains("program X;"));
    assert!(!stderr.contains("analyse:"));
    assert!(stderr.contains("tpdecomp: x.exe"));
    assert!(stderr.contains("PAS lines on stdout"));
    assert!(stderr.matches('.').count() >= 3);
    let (verbose_source, verbose_stderr) = run(&input, &["-v"]);
    assert!(verbose_stderr.contains("s] analyse:"));
    assert_eq!(source, verbose_source);

    let older = scratch.write("old.exe", include_bytes!("fixtures/tp55/HELLO.EXE"));
    let (source, stderr) = run(&older, &["-v"]);
    assert!(source.contains("program Old;"));
    assert_timed_summary(&stderr, &format!("old.exe: {} PAS lines on stdout in ", source.lines().count()));
}

#[test]
#[ignore = "requires the local Turbo Pascal compiler and DOS emulator"]
fn cli_ratio_marks_binary_objects() {
    use sha2::{Digest, Sha256};

    let scratch = Scratch::new();
    let input = root().join("corpus/BOMBKI/BOMBKI.EXE");
    let project = scratch.0.join("bundle");
    let output = Command::new(env!("CARGO_BIN_EXE_tpdecomp"))
        .current_dir(root())
        .env("NO_COLOR", "1")
        .env_remove("TPDECOMP_MAIN_PROCS_AS_UNITS")
        .arg(&input).arg("--project-dir").arg(&project)
        .output().unwrap();
    let report = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{report}");
    let rows: std::collections::HashMap<_, _> = report.lines().filter_map(|line| {
        let mut cells = line.split_whitespace();
        let name = cells.next()?;
        (name.ends_with(".PAS") || name == "System").then(|| (name, cells.collect::<Vec<_>>()))
    }).collect();

    let przedm = &rows["PRZEDM.PAS"];
    assert_eq!(&przedm[..3], ["1529", "0", "100.0"]);
    assert_eq!(&przedm[3..6], ["37488", "/", "37488"]);
    assert_eq!(przedm[6], "129D");
    assert_eq!(przedm[7], "0");
    assert_eq!(&przedm[8..11], ["1288", "/", "1288"]);
    assert_eq!(&przedm[11..14], ["33", "/", "33"]);
    assert_eq!(&rows["SWIAT.PAS"][..3], ["434", "0", "100.0"]);
    assert_eq!(&rows["MONSTRA.PAS"][..3], ["52", "0", "100.0"]);
    let crt = &rows["_TPD1C0F.PAS"];
    // Documentary wrappers add no code to the link: dashed shares.
    assert_eq!(&crt[..3], ["-", "-", "-"]);
    assert_eq!(&crt[12..], ["[PAS+OBJ", "==", "Crt", "equiv]"]);
    let shim = &rows["_TPD1C71.PAS"];
    assert_eq!(&shim[..3], ["-", "-", "-"]);
    assert_eq!(&shim[3..6], ["3456", "/", "-"]);
    assert_eq!(shim[8], "7");
    assert_eq!(shim[10], "0");
    assert_eq!(&shim[12..], ["[PAS+OBJ", "==", "System", "equiv]"]);
    assert_eq!(&rows["BOMBKI.PAS"][..3], ["2269", "0", "100.0"]);
    assert_eq!(rows["BOMBKI.PAS"].len(), 12);
    let system = &rows["System"];
    assert_eq!(&system[..3], ["-", "-", "-"]);
    assert_eq!(&system[3..6], ["-", "/", "3456"]);
    assert_eq!(system[6], "1C71");
    assert_eq!(system[8], "-");

    let digest = format!("{:x}", Sha256::digest(fs::read(input).unwrap()));
    assert!(report.contains("Decompiled byte-perfect."));
    assert!(!report.contains("SHA256"));
    assert_eq!(fs::read_to_string(project.join("byte-perfect.txt")).unwrap(),
        format!("SHA256 EXE source: {digest}\nSHA256 EXE decomp: {digest}\n"));
    let widths: std::collections::HashSet<_> = report.lines().filter_map(|line| {
        let name = line.split_whitespace().next()?;
        rows.contains_key(name).then(|| line.split("  [").next().unwrap().trim_end().chars().count())
    }).collect();
    assert_eq!(widths.len(), 1, "{report}");
}

#[test]
fn cli_table_without_link_has_dashes() {
    let scratch = Scratch::new();
    let stale = scratch.write("byte-perfect.txt", b"SHA256 EXE source: old\n");
    let output = Command::new(env!("CARGO_BIN_EXE_tpdecomp"))
        .current_dir(root())
        .env("NO_COLOR", "1")
        .arg(root().join("corpus/BOMBKI/BOMBKI.EXE"))
        .arg("--project-dir").arg(&scratch.0)
        .arg("--no-ledger")
        .output().unwrap();
    let report = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{report}");
    assert!(!stale.exists());
    assert!(output.stdout.is_empty());
    assert!(report.starts_with("tpdecomp: BOMBKI.EXE\n"), "{report}");
    assert!(report.lines().any(|line| line.starts_with("..") && line.bytes().all(|b| b == b'.')), "{report}");
    assert!(!report.contains("s] bundle:"), "{report}");
    assert!(!report.contains("linked with"));
    let rows: std::collections::HashMap<_, _> = report.lines().filter_map(|line| {
        let mut cells = line.split_whitespace();
        let name = cells.next()?;
        name.ends_with(".PAS").then(|| (name, cells.collect::<Vec<_>>()))
    }).collect();
    assert_eq!(rows["PRZEDM.PAS"], [
        "1529", "0", "100.0", "-", "-", "-", "-", "33", "/", "33",
        "[symbol", "names", "from", "TPU]",
    ]);
    assert_eq!(rows["_TPD1C0F.PAS"][8..], ["[PAS+OBJ", "==", "Crt", "equiv]"]);
    assert!(!rows.contains_key("System"));
}

#[test]
fn cli_extract_tpl_writes_units() {
    let scratch = Scratch::new();
    let src = scratch.write("lib.tpl", UNIT1);
    let out = scratch.0.join("units");
    let result = extract(&src, &["-p", out.to_str().unwrap()]);
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    assert_eq!(fs::read(out.join("UNIT1.TPU")).unwrap(), fs::read(src).unwrap());
    assert!(String::from_utf8(result.stdout).unwrap().contains("UNIT1.TPU"));
}

#[test]
fn cli_extract_tpl_requires_project_dir() {
    let scratch = Scratch::new();
    let src = scratch.write("lib.tpl", UNIT1);
    assert_eq!(extract(&src, &[]).status.code(), Some(2));
}

#[test]
fn cli_extract_tpl_rejects_duplicates() {
    let scratch = Scratch::new();
    let src = scratch.write("dup.tpl", &[UNIT1, UNIT1].concat());
    let out = scratch.0.join("u");
    assert_eq!(extract(&src, &["-p", out.to_str().unwrap()]).status.code(), Some(2));
}

#[test]
fn cli_extract_tpl_rejects_combo() {
    let scratch = Scratch::new();
    let src = scratch.write("lib.tpl", UNIT1);
    let units = scratch.0.join("u");
    let pas = scratch.0.join("x.pas");
    let result = extract(&src, &["-p", units.to_str().unwrap(), "-o", pas.to_str().unwrap()]);
    assert_eq!(result.status.code(), Some(2));
}

#[test]
#[ignore = "the TPU CLI attempts verification when a compiler is installed"]
fn cli_requires_project_dir_or_only_main() {
    let scratch = Scratch::new();
    let exe = scratch.write("x.exe", include_bytes!("fixtures/tp70/HELLO.EXE"));
    let bundle = scratch.0.join("bundle");
    let pas = scratch.0.join("x.pas");
    let invoke = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_tpdecomp"))
            .arg(&exe).args(args).output().unwrap()
    };
    let output = pas.to_str().unwrap();
    let project = bundle.to_str().unwrap();
    for args in [&[][..], &["--only-main", "--project-dir", project], &["-o", output, "--project-dir", project]] {
        assert_eq!(invoke(args).status.code(), Some(2));
    }
    assert!(invoke(&["-o", output]).status.success());
    assert!(fs::read_to_string(pas).unwrap().starts_with("{ tpdecomp:"));

    let tpu = scratch.write("u.tpu", UNIT1);
    let result = Command::new(env!("CARGO_BIN_EXE_tpdecomp")).arg(tpu).output().unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    assert!(String::from_utf8(result.stdout).unwrap().starts_with("unit Unit1;"));
}

#[test]
#[ignore = "the TPU CLI attempts verification when a compiler is installed"]
fn cli_project_dir_is_shorthand_for_tpu() {
    let scratch = Scratch::new();
    let tpu = scratch.write("u.tpu", UNIT1);
    for (name, optional) in [("proj", &[][..]), ("proj2", &["-m"][..])] {
        let dir = scratch.0.join(name);
        let result = Command::new(env!("CARGO_BIN_EXE_tpdecomp"))
            .arg(&tpu).args(optional).arg("-p").arg(&dir).output().unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        let sources: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|ext| ext == "PAS")).collect();
        assert_eq!(sources.len(), 1);
        if optional.is_empty() {
            assert!(fs::read_to_string(&sources[0]).unwrap().starts_with("unit Unit1;"));
        }
    }

    // Empty TP 7 unit: own symbol at 64, all table boundaries at EOF.
    let mut unit = [0u8; 96];
    unit[..4].copy_from_slice(b"TPUQ");
    unit[8] = 64;
    for offset in (12..32).step_by(2) {
        unit[offset] = 96;
    }
    let project = |input: &Path| {
        tpu_cli(&scratch, input).env("EMU2_DIR", &scratch.0).env("PATH", &scratch.0).args(["-m", "--no-solve"]).output().unwrap()
    };
    for (filename, name) in [("1-test-long.TPU", "U1_test_"), ("123456789.TPU", "U1234567")] {
        let result = project(&scratch.write(filename, &unit));
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        let source = fs::read_to_string(scratch.0.join(format!("project/{name}.PAS"))).unwrap();
        assert!(source.contains(&format!("unit {name};")), "{source}");
    }
    unit[67..72].copy_from_slice(b"\x04../x");
    let result = project(&scratch.write("unsafe.TPU", &unit));
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("invalid unit name"));
    assert!(!scratch.0.join("x.PAS").exists());
}

#[test]
fn offline_project_keeps_stock_calls_and_source_dependencies() {
    let scratch = Scratch::new();
    let exe = scratch.0.join("tpdecomp");
    fs::copy(env!("CARGO_BIN_EXE_tpdecomp"), &exe).unwrap();
    fs::create_dir(scratch.0.join("tools")).unwrap();
    scratch.write("tpdecomp.ini", include_bytes!("../tpdecomp.ini"));
    let input = scratch.write("BOMBKI.EXE", include_bytes!("../corpus/BOMBKI/BOMBKI.EXE"));
    let command = || {
        let mut cli = Command::new(&exe);
        cli.current_dir(&scratch.0)
            .env_remove("TP70_DIR").env_remove("TP701_DIR").env_remove("TP55_DIR").env_remove("TP50_DIR")
            .env_remove("TPDECOMP_EMU").env("PATH", &scratch.0).env("EMU2_DIR", &scratch.0)
            .arg(&input);
        cli
    };
    let run = |project: &str, extra: &[&str]| {
        let out = command().args(["-vn", "-p", project]).args(extra).output().unwrap();
        let log = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{log}");
        let dir = scratch.0.join(project);
        assert!(!dir.join("byte-perfect.txt").exists());
        assert!(!dir.join("TPD129D.OBJ").exists(), "{log}");
        assert!(log.contains("units: decoded 3 of 3"), "{log}");
        assert!(!log.contains("retrying with a single data owner"), "{log}");
        let source = fs::read_to_string(dir.join("BOMBKI.PAS")).unwrap();
        assert!(source.contains("until KeyPressed;"));
        assert!(source.contains("System routine names from SYSTEM.TPU"));
        for name in ["BOMBKI.PAS", "TPD129D.PAS", "TPD1BC4.PAS", "TPD0F5D.PAS"] {
            let row = log.lines().find(|line| line.split_whitespace().next() == Some(name)).unwrap();
            assert_eq!(row.split_whitespace().nth(3), Some("100.0"), "{row}");
        }
        fs::read_dir(dir).unwrap().map(|item| {
            let file = item.unwrap();
            (file.file_name(), fs::read(file.path()).unwrap())
        }).collect::<std::collections::BTreeMap<_, _>>()
    };
    assert_eq!(run("automatic", &[]), run("unlinked", &["--no-ledger"]));
    let main = command().arg("--only-main").output().unwrap();
    assert!(main.status.success());
    assert!(String::from_utf8_lossy(&main.stdout).contains("until KeyPressed;"));
    assert!(String::from_utf8_lossy(&main.stderr).contains("0 asm (100.0% pas)"));
}

#[test]
fn cli_project_dir_writes_bundle() {
    use std::collections::BTreeMap;

    let scratch = Scratch::new();
    let path = root().join("corpus/BOMBKI/BOMBKI.EXE");
    let raw = fs::read(&path).unwrap();
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(root()).unwrap();
    let plan = tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_without_ledger(
        &raw, &path, root(), Some(&symbols),
    ).unwrap();
    let project = scratch.0.join("bundle");
    let run = Command::new(env!("CARGO_BIN_EXE_tpdecomp"))
        .arg(&path).arg("--project-dir").arg(&project).args(["--no-ledger", "-v"])
        .output().unwrap();
    let stderr = String::from_utf8(run.stderr).unwrap();
    assert!(run.status.success(), "{stderr}");
    assert!(run.stdout.is_empty());
    assert!(stderr.starts_with("tpdecomp: BOMBKI.EXE\n"), "{stderr}");
    assert!(stderr.contains("s]   bundle: scanning for patched units"), "{stderr}");
    assert!(stderr.contains("s] bundle: reconstructing project"), "{stderr}");
    for phase in ["segments:", "entries:", "var model:", "units:", "  units: decoded 3 of 3", "groups:"] {
        assert!(stderr.contains(&format!("s] {phase}")), "{phase}: {stderr}");
    }
    assert!(!stderr.contains("ledger skipped") && !stderr.contains("linked with"), "{stderr}");
    let count = plan.sources.len() + plan.binaries.len();
    assert_timed_summary(&stderr, &format!("BOMBKI.EXE: {count} bundle files in {} in ", project.display()));
    let actual: BTreeMap<_, _> = fs::read_dir(project).unwrap().map(|entry| {
        let entry = entry.unwrap();
        (entry.file_name().into_string().unwrap(), fs::read(entry.path()).unwrap())
    }).collect();
    let expected: BTreeMap<_, _> = plan.sources.into_iter()
        .map(|(name, text)| (name, text.replace("\r\n", "\n").into_bytes()))
        .chain(plan.binaries).collect();
    assert_eq!(actual.keys().collect::<Vec<_>>(), expected.keys().collect::<Vec<_>>());
    for (name, content) in expected {
        assert!(actual[&name] == content, "{name}");
    }
}

fn invoke_cli(args: &[&std::ffi::OsStr]) -> Output {
    let result = Command::new(env!("CARGO_BIN_EXE_tpdecomp")).args(args).output().unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    result
}

#[test]
fn project_55_writes_source_and_near_procedures() {
    let scratch = Scratch::new();
    let input = root().join("corpus/BUBBLE.EXE");
    let dir = scratch.0.join("project");
    fs::create_dir(&dir).unwrap();
    let record = dir.join("byte-perfect.txt");
    fs::write(&record, "stale").unwrap();
    let result = invoke_cli(&[input.as_os_str(), "-p".as_ref(), dir.as_os_str(), "--no-ledger".as_ref()]);
    let report = String::from_utf8_lossy(&result.stderr);
    assert!(report.lines().any(|line| line.trim_start().starts_with("U0449.PAS")), "{report}");
    assert!(!record.exists());
    let source = fs::read_to_string(dir.join("BUBBLE.PAS")).unwrap();
    assert!(source.contains("function P0DFC: Boolean;"));
    assert!(source.contains("for L0002 := 1 to 6 do begin"));
    assert!(source.contains("procedure P2365;\nbegin\n  P19B9(1);\n  P1B35(1);\nend;"));
    assert!(source.contains(r"U0449.P0040('sprites\bubint');"));
    assert!(source.contains("Crt.Delay(30);"));
    assert!(source.contains("U0449.P021E(200, 150, 2, 10, '   DYNAMIC ARTWORK PRESENTS');"));
    assert!(source.contains("until not P0DFC;"));
    assert!(source.contains("Graph.CloseGraph;"));
    assert!(source.contains("uses Crt, Graph, U0449;"));
    assert!(!source.to_ascii_lowercase().contains("inline("));
    assert!(source.contains("R0606.F0000[L0006] := 'Computer';"));
    assert!(source.contains("while Abs(L0006) < 32 do begin"));
    assert!(source.contains("F0682: file of T0606;"));
    assert!(source.contains("Read(F0682, R0606);"));
    assert!(source.contains("if IOResult = 0 then\n      Write(F0682, R0606);"));
    assert!(source.contains("while (L0007 = 1) and (L0002 < 9) do begin"));
    assert!(source.contains("U0449.P031C(G02A2 div 50 + 187, 4, 286, 10);"));
    assert!(source.contains("W03AA[L0002] := 100 - (L0002 * 16);"));
    assert!(source.contains("RA03C4[L0002] := 0.4;"));
    assert!(source.contains("W03AA[L0002] := W03AA[L0002] + Trunc(RA03C4[L0002]);"));
    assert!(source.contains("until (G0292 = 6) or Crt.KeyPressed;"));
    assert!(source.contains("case Crt.ReadKey of"));
    assert!(source.contains("P0DFC := True;"));
    assert!(source.contains("until G028E > 0;"));
    assert!(source.contains("case L0008 of"));
    let flat = source.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(flat.contains("L0008 := P13BE(P13FD(L0004, L0006) + P13FD(L0004, L0006 + 1) + P13FD(L0004, L0006 + 2), 3);"));
    assert!(source.lines().all(|l| l.len() <= 126));
    assert!(source.contains("until L0007 = 1;"));
    assert!(source.contains("Grid03DC[A0008,L0014 - 1] := Grid03DC[A0008,L0014];"));
    let unit = fs::read_to_string(dir.join("U0449.PAS")).unwrap();
    assert!(unit.contains("unit U0449;"));
    assert!(unit.contains("procedure P0040(A0006: String);"));
    assert!(unit.contains("Graph.Line(A000C, A000A div G0706, A0008, A0006 div G0706);"));
    assert!(unit.contains("FreeMem(G0888, 518);"));
    assert!(unit.contains("Graph.PutImage(A0008, A0006 div G0706, Ptr0804[A000A]^, 0);"));
    assert!(unit.contains("Graph.OutTextXY(A0010 + 1, A000E + 1, A0006);"));
    assert!(unit.contains("Ptr0804: array[1..32] of PBlock0804;"));
    assert!(unit.contains("L0180: file of T0804;"));
    assert!(!unit.contains("inline("));
    assert!(source.contains("case Random(21) of"));
    assert!(source.contains("case Char(B067F) of"));
    assert!(source.contains("Graph.SetViewPort(0, 0, Graph.GetMaxX, Graph.GetMaxY, True);"));
    let map = fs::read_to_string(dir.join("segments.txt")).unwrap();
    assert_eq!(map.matches("body instructions=").count(), 35);
    let lifted: usize = map.lines().filter_map(|line| line.split_once(" lifted instructions="))
        .map(|(_,n)| n.parse::<usize>().unwrap()).sum();
    assert_eq!(lifted, 5914);
    let mut matched = 0;
    let mut implicit = 0;
    for row in map.lines().filter(|s| s.starts_with("U0449.P")) {
        let fields = row.split_whitespace().skip(1).map(|field| {
            field.split_once('=').unwrap().1.parse::<usize>().unwrap()
        }).collect::<Vec<_>>();
        assert_eq!(fields[0] + fields[2], fields[1]);
        matched += fields[0];
        implicit += fields[2];
    }
    assert_eq!((matched, implicit), (251, 27));
    assert_eq!(map.matches("U0449.P").count(), 10);
    assert!(map.contains("System.ioresult"));
    assert!(map.contains("Hs.dat"));
}

#[test]
fn cli() {
    let scratch = Scratch::new();
    let hello = scratch.write("x.exe", include_bytes!("fixtures/tp70/HELLO.EXE"));
    let result = invoke_cli(&["--detect".as_ref(), hello.as_os_str()]);
    assert!(String::from_utf8(result.stdout).unwrap().contains("version=7.0"));
    let result = invoke_cli(&[hello.as_os_str(), "--only-main".as_ref()]);
    assert!(String::from_utf8(result.stdout).unwrap().contains("program X;"));

    let bombki = root().join("corpus/BOMBKI/BOMBKI.EXE");
    let out = scratch.0.join("bombki.pas");
    invoke_cli(&[bombki.as_os_str(), "--only-main".as_ref(), "-o".as_ref(), out.as_os_str()]);
    let text = fs::read(out).unwrap();
    assert!(text.starts_with(b"{ tpdecomp: reconstructed from"));
    assert!(text.windows(b"program Bombki;".len()).any(|bytes| bytes == b"program Bombki;"));
    let uses = text.split(|&byte| byte == b'\n').find(|line| line.starts_with(b"uses ")).unwrap();
    assert_eq!(uses, b"uses Crt, TPD1BC4, TPD129D, TPD0F5D;");

    let tpu = scratch.write("u.tpu", include_bytes!("fixtures/tp55/UNIT1.TPU"));
    let result = invoke_cli(&[tpu.as_os_str(), "--only-main".as_ref()]);
    assert!(String::from_utf8(result.stdout).unwrap().to_ascii_lowercase().contains("unit u"));
}

#[test]
#[ignore = "the project CLI links when a compiler is installed"]
fn cli_short_flags_match_long_ones() {
    let scratch = Scratch::new();
    let hello = scratch.write("x.exe", include_bytes!("fixtures/tp70/HELLO.EXE"));
    let result = invoke_cli(&["-d".as_ref(), hello.as_os_str()]);
    assert!(String::from_utf8(result.stdout).unwrap().contains("version=7.0"));
    let bundle = scratch.0.join("bundle");
    invoke_cli(&[hello.as_os_str(), "-p".as_ref(), bundle.as_os_str()]);
    assert!(bundle.join("X.PAS").is_file() || fs::read_dir(bundle).unwrap().next().is_some());
    let out = scratch.0.join("m.pas");
    invoke_cli(&[hello.as_os_str(), "-m".as_ref(), "-o".as_ref(), out.as_os_str()]);
    assert!(fs::read_to_string(out).unwrap().starts_with("{ tpdecomp:"));
}

#[test]
#[ignore = "requires installed Turbo Pascal 7.0 and a DOS emulator"]
fn cli_system_reports_alias_note() {
    let scratch = Scratch::new();
    let tpu = scratch.write("SYSTEM.TPU", SYSTEM);
    let out = scratch.0.join("SYSTEM.PAS");
    let result = invoke_cli(&[tpu.as_os_str(), "--only-main".as_ref(), "-o".as_ref(), out.as_os_str()]);
    let text = fs::read_to_string(out).unwrap();
    assert!(text.contains("unit System;"));
    assert!(text.contains(SYSTEM_NOTE));
    assert!(!scratch.0.join("byte-perfect.txt").exists());
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(
        stderr.lines().any(|line| line == "System is a reserved unit name (compile-checked as Systex, no byte-compare)"),
        "missing Systex diagnostic in stderr:\n{stderr}",
    );
}

#[test]
#[ignore = "requires installed Turbo Pascal 7.0 and a DOS emulator"]
fn system_unit_verifies_through_alias() {
    let text = tpdecomp_rs::tpu_solve::reconstruct_solved(
        root(), &root().join("build/tmp"), SYSTEM, Path::new("SYSTEM.TPU"),
        &Default::default(), std::time::Duration::from_secs(45),
    ).unwrap();
    assert!(text.contains("unit System;"));
    assert!(!text.contains("unit Systex;"));
    assert!(text.contains(SYSTEM_NOTE));
    assert!(unit_source("SYSTEM.TPU", SYSTEM).contains(SYSTEM_NOTE));
}

#[test]
#[ignore = "requires installed TP 7.0 system symbols"]
fn system_symbols_load_from_bundled_toolchain() {
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(root()).unwrap();
    assert_eq!(symbols.offsets[&0x59d], "ParamCount");
    assert_eq!(symbols.sha256.len(), 64);
    assert!(symbols.filename.ends_with(".TPL") || symbols.filename.ends_with(".TPU"));
}

#[test]
fn sibling_tpus_skips_self_and_garbage() {
    let scratch = Scratch::new();
    let target = scratch.write("PRZEDM.TPU", PRZEDM);
    scratch.write("MONSTRA.TPU", MONSTRA);
    scratch.write("junk.TPU", b"not a tpu at all");
    let (siblings, skipped) = sibling_units(&target);
    assert_eq!(siblings.keys().map(String::as_str).collect::<Vec<_>>(), ["monstra"]);
    assert_eq!(skipped.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(), ["junk.TPU"]);
}

#[test]
fn toolchain_verify_file() {
    use sha2::{Digest, Sha256};

    let scratch = Scratch::new();
    let bytes = b"fake-toolchain";
    let path = scratch.write("TPC.EXE", bytes);
    let key = path.to_str().unwrap().to_owned();
    for (digest, expected) in [(format!("{:x}", Sha256::digest(bytes)), true), ("0".repeat(64), false)] {
        assert_eq!(verify_file_at(root(), &path, &[(key.clone(), digest)].into()), Some(expected));
    }
    assert_eq!(verify_file_at(root(), &path, &Default::default()), None);
}

#[test]
#[ignore = "requires installed Turbo Pascal toolchain files"]
fn toolchain_live_pins() {
    let pins = expected_hashes_at(root());
    let files: Vec<_> = pins.keys().map(|path| root().join(path)).filter(|path| path.exists()).collect();
    assert!(!files.is_empty());
    for file in files {
        assert_eq!(verify_file_at(root(), &file, &pins), Some(true), "{}", file.display());
    }
}

fn unit_source(name: &str, raw: &[u8]) -> String {
    reconstruct_tpu(root(), raw, Path::new(name), &Default::default(), &Default::default()).unwrap()
}

#[test]
fn printer_init_lifts_file_intrinsics() {
    let text = unit_source("PRINTER.TPU", PRINTER);
    for required in [
        "  Lst: Text;", "  Assign(Lst, 'LPT1');", "  Rewrite(Lst);",
        "    mov bx, word ptr [Lst]", "{$I-}", "{$D-}",
    ] {
        assert!(text.contains(required), "{required}\n{text}");
    }
    assert!(!text.contains("TPDR"));
    assert_eq!(text.matches("int 21h { interrupt retained in assembly }").count(), 2);
    assert!(text.find("{$D-}").unwrap() < text.find("{$I-}").unwrap());
    assert!(text.find("{$I-}").unwrap() < text.find("unit Printer;").unwrap());
}

#[test]
fn printer_output_lands_end_on_recorded_line() {
    let text = unit_source("PRINTER.TPU", PRINTER);
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 36);
    assert_eq!(lines[35], "end.");
}

#[test]
fn monstra_ignores_siblings() {
    let path = root().join("corpus/BOMBKI/MONSTRA.TPU");
    let (siblings, skipped) = sibling_units(&path);
    assert!(skipped.is_empty());
    let with_siblings = reconstruct_tpu(root(), MONSTRA, &path, &siblings, &Default::default()).unwrap();
    assert_eq!(with_siblings, unit_source("MONSTRA.TPU", MONSTRA));
}

fn checksum(raw: &[u8]) -> Option<u16> {
    let unit = read_tpu(raw, TpuVersion::Tp70).ok()?;
    interface_checksum(raw, &unit, TpuVersion::Tp70)
}

#[test]
fn try_read_checksum_tolerates_corrupt() {
    assert_eq!(checksum(OVERLAY), Some(21818));
    assert_eq!(checksum(&OVERLAY[..1024]), None);
    assert_eq!(checksum(&[0; 100]), None);
}

fn score(raw: &[u8], params: &[(&str, usize)]) -> Option<u16> {
    let unit = read_tpu(raw, TpuVersion::Tp70).ok()?;
    let names: Vec<_> = params.iter().map(|(name, _)| (*name).to_owned()).collect();
    let lengths: Vec<_> = params.iter().map(|(_, length)| *length).collect();
    ChecksumScorer::new(raw, &unit, &names)?.score(&lengths)
}

const DOS_MINS: &[(&str, usize)] = &[
    ("intr", 2), ("msdos", 1), ("getdate", 4), ("setdate", 3), ("gettime", 4), ("settime", 4),
    ("getcbreak", 1), ("setcbreak", 1), ("getverify", 1), ("setverify", 1), ("diskfree", 1),
    ("disksize", 1), ("getfattr", 2), ("setfattr", 2), ("getftime", 2), ("setftime", 2),
    ("findfirst", 3), ("findnext", 1), ("unpacktime", 2), ("packtime", 2), ("getintvec", 2),
    ("setintvec", 2), ("fsearch", 2), ("fexpand", 1), ("fsplit", 4), ("envstr", 1),
    ("getenv", 1), ("keep", 1), ("exec", 2),
];

#[test]
fn predict_mins_pins() {
    let crt = [
        ("assigncrt", 1), ("textmode", 1), ("window", 4), ("gotoxy", 2),
        ("textcolor", 1), ("textbackground", 1), ("delay", 1), ("sound", 1),
    ];
    let overlay = [("ovrinit", 1), ("ovrsetbuf", 1), ("ovrsetretry", 1)];
    for (raw, minimums, expected) in [(DOS, DOS_MINS, 0xaf17), (CRT, &crt, 0x8195), (OVERLAY, &overlay, 0x064a)] {
        assert_eq!(score(raw, minimums), Some(expected));
    }
}

#[test]
fn scorer_matches_scalar() {
    let unit = read_tpu(DOS, TpuVersion::Tp70).unwrap();
    let names: Vec<_> = DOS_MINS.iter().map(|(name, _)| (*name).to_owned()).collect();
    let scorer = ChecksumScorer::new(DOS, &unit, &names).unwrap();
    let mut checked = 0;
    let mut vectors = Vec::new();
    let mut expected_batch = Vec::new();
    for row in include_str!("fixtures/dos-checksum-vectors.txt").lines().filter(|row| !row.starts_with('#')) {
        let (lengths, expected) = row.split_once('\t').unwrap();
        let lengths: Vec<_> = lengths.split_whitespace().map(|value| value.parse().unwrap()).collect();
        assert_eq!(lengths.len(), DOS_MINS.len());
        let input: Vec<_> = names.iter().map(String::as_str).zip(lengths.iter().copied()).collect();
        let expected = Some(u16::from_str_radix(expected, 16).unwrap());
        assert_eq!(scorer.score(&lengths), expected, "vector {checked}");
        assert_eq!(score(DOS, &input), expected, "scalar vector {checked}");
        vectors.push(lengths);
        expected_batch.push(expected);
        checked += 1;
    }
    assert_eq!(checked, 64);
    assert_eq!(scorer.score_batch(&vectors), expected_batch);

    let mut random = 17u32;
    for vector in 0..64 {
        let lengths: Vec<_> = DOS_MINS.iter().map(|&(_, minimum)| {
            random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            minimum + random as usize % (7 * minimum + 1)
        }).collect();
        let input: Vec<_> = names.iter().map(String::as_str).zip(lengths.iter().copied()).collect();
        let scalar = score(DOS, &input).expect("valid DOS lengths must score");
        assert_eq!(scorer.score(&lengths), Some(scalar), "fresh vector {vector}");
    }
}

#[test]
fn predict_declines() {
    assert_eq!(score(DOS, &[]), None);
    let mut altered = DOS.to_vec();
    altered[44..46].copy_from_slice(&1000u16.to_le_bytes());
    assert_eq!(score(&altered, &[]), None);
    let corrupt = [b"junk".as_slice(), &[0; 200]].concat();
    assert_eq!(score(&corrupt, &[]), None);
}
