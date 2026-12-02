#![cfg(not(feature = "python"))]

use std::path::{Path, PathBuf};
use std::process::Command;

use tpdecomp_rs::config::Config;

const ROOT: &str = env!("CARGO_MANIFEST_DIR");

fn scratch(name: &str) -> PathBuf {
    let path = Path::new(ROOT).join("build/tmp")
        .join(format!("native-config-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&path).unwrap();
    path
}

#[test]
fn config_default_file_matches_builtin_defaults() {
    let root = Path::new(ROOT);
    let default = root.join("tpdecomp.ini");
    assert!(default.is_file());
    assert_eq!(Config::load(root, None).unwrap(), Config::default());
    assert_eq!(Config::load(root, Some(&default)).unwrap(), Config::default());
}

#[test]
fn config_override_file_replaces_the_default() {
    let path = scratch("override").join("custom.ini");
    std::fs::write(&path, concat!(
        "[output]\ncomments = no\nsystem_names = yes\n",
        "unused_byte_type = byte\ndrop_padding = no\n[compiler]\ntoolchains = 7.0, 5.5\n",
    )).unwrap();
    let expected = Config {
        comments: false, system_names: true, unused_byte_type: "byte",
        drop_padding: false, toolchains: vec!["7.0", "5.5"], ..Config::default()
    };
    assert_eq!(Config::load(Path::new(ROOT), Some(&path)).unwrap(), expected);
}

#[test]
fn cli_accepts_multiline_toolchains() {
    let root = Path::new(ROOT);
    let path = scratch("multiline").join("custom.ini");
    std::fs::write(&path, concat!(
        "[compiler]\n  toolchains = 7.01,\n\n# fallback\n    7.0,\n    5.5\n",
        "[output]\n  unused_byte_type =\n    byte\n  drop_padding = no\n",
    )).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_tpdecomp"))
        .args(["--detect", "--config"]).arg(&path).arg(root.join("corpus/BOMBKI/BOMBKI.EXE"))
        .output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let settings = Config::load(root, Some(&path)).unwrap();
    assert_eq!(settings.toolchains, ["7.01", "7.0", "5.5"]);
    assert_eq!(settings.unused_byte_type, "byte");
    assert!(!settings.drop_padding);
}

#[test]
fn config_rejects_typos_and_bad_values() {
    let root = scratch("errors");
    let path = root.join("bad.ini");
    for (text, want) in [
        ("[output]\nnope = yes\n", "unknown key [output] nope"),
        ("[bogus]\nx = 1\n", "unknown section [bogus]"),
        ("[output]\ncomments = maybe\n", "must be a boolean"),
        ("[output]\ncomments =\n    no\n", "must be a boolean"),
        ("[output]\nelide_begin_end = yes\n", "must be one of"),
        ("[output]\nunused_byte_type = signed\n", "must be one of"),
        ("[compiler]\ntoolchains = 7.05\n", "unknown toolchain '7.05'"),
        ("[compiler]\ntoolchains = 7.01\n    7.0\n", "unknown toolchain"),
        ("[compiler]\ntoolchains =\n", "toolchains is empty"),
    ] {
        std::fs::write(&path, text).unwrap();
        let error = Config::load(Path::new(ROOT), Some(&path)).unwrap_err();
        assert!(error.contains(want), "{error}");
        assert!(error.contains(path.to_str().unwrap()), "{error}");
    }
    let error = Config::load(Path::new(ROOT), Some(&root.join("absent.ini"))).unwrap_err();
    assert!(error.contains("config not found"), "{error}");
}

#[test]
fn config_toolchains_reach_the_ledger() {
    // The compiler locators read the environment, and CLI config installs once.
    if std::env::var_os("TPDECOMP_TEST_LEDGER_CONFIG").is_none() {
        let result = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "config_toolchains_reach_the_ledger"])
            .env("TPDECOMP_TEST_LEDGER_CONFIG", "1")
            .env_remove("TP70_DIR")
            .env_remove("TP701_DIR")
            .output().unwrap();
        assert!(result.status.success(), "{}\n{}",
            String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
        return;
    }

    let root = scratch("ledger");
    let path = root.join("custom.ini");
    std::fs::write(&path, "[compiler]\ntoolchains = 7.0\n").unwrap();
    let settings = Config::load(Path::new(ROOT), Some(&path)).unwrap();
    let tp70 = root.join("tools/tp70");
    let tp701 = root.join("tools/tp701");
    for compiler in [&tp70, &tp701] {
        std::fs::create_dir_all(compiler).unwrap();
        std::fs::write(compiler.join("TPC.EXE"), []).unwrap();
    }
    let data = include_bytes!("../corpus/BOMBKI/BOMBKI.EXE");
    assert_eq!(tpdecomp_rs::emu::exe_compiler_at(&root, data), Some(("7.01", tp701)));
    tpdecomp_rs::config::install_cli_config(settings);
    assert_eq!(tpdecomp_rs::emu::exe_compiler_at(&root, data), Some(("7.0", tp70)));
}

#[test]
#[ignore = "requires a local Turbo Pascal compiler and emulator"]
fn config_solve_checksums_reaches_reconstruct() {
    use std::time::Duration;
    use tpdecomp_rs::{tpu_objects::unit_objects, tpu_source::reconstruct_tpu_with_config,
        tpu_verify::verify_unit_rebuild};

    let root = Path::new(ROOT);
    let work = scratch("solve");
    let config = work.join("custom.ini");
    std::fs::write(&config, "[output]\nsolve_checksums = yes\n").unwrap();
    let default = Config::load(root, None).unwrap();
    let enabled = Config::load(root, Some(&config)).unwrap();
    assert!(!default.solve_checksums);
    assert!(enabled.solve_checksums);

    let path = Path::new("OVERLAY.TPU");
    let raw = include_bytes!("../corpus/TP70/TURBO.TPL/OVERLAY.TPU");
    let render = |settings| {
        reconstruct_tpu_with_config(root, &work, raw, path, &Default::default(),
            settings, Duration::from_secs(30)).unwrap()
    };
    let plain = render(&default);
    let solved = render(&enabled);
    assert_ne!(plain, solved);
    for (source, expect_exact) in [(&plain, false), (&solved, true)] {
        let rebuilt = verify_unit_rebuild(root, &work, raw, path, source, unit_objects(raw)).unwrap();
        let fresh = rebuilt.fresh.unwrap_or_else(|| panic!("{:?}", rebuilt.note));
        assert_eq!(fresh == raw, expect_exact);
    }
}

#[test]
fn cli_config_override_drives_the_render() {
    let root = scratch("cli");
    let input = root.join("x.exe");
    let config = root.join("custom.ini");
    let output = root.join("m.pas");
    std::fs::write(&input, include_bytes!("fixtures/tp70/HELLO.EXE")).unwrap();
    std::fs::write(&config, "[output]\ncomments = no\n").unwrap();
    for override_config in [true, false] {
        let mut cli = Command::new(env!("CARGO_BIN_EXE_tpdecomp"));
        cli.arg(&input).arg("-m").arg("-o").arg(&output);
        if override_config {
            cli.arg("--config").arg(&config);
        }
        let result = cli.output().unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        let text = std::fs::read(&output).unwrap();
        assert_eq!(text.starts_with(b"{ tpdecomp:"), !override_config);
    }
    for flag in ["--no-comments", "--conservative-bytes", "--byte-arrays", "-s", "--system-names"] {
        let result = Command::new(env!("CARGO_BIN_EXE_tpdecomp")).arg(flag).arg(&input).output().unwrap();
        assert_eq!(result.status.code(), Some(2), "{flag}");
    }
}

fn assert_alignment_filler_drop(version: &str) {
    use tpdecomp_rs::emu::{compile_all, compiler_units_at, verified_compiler_at, CompilerBuild};

    let compiler = verified_compiler_at(Path::new(ROOT), version).unwrap();
    let units = compiler_units_at(&compiler);
    let root = scratch(version);
    let compile = |source: String| {
        let sources = [("PADW1".into(), source)].into();
        compile_all(&CompilerBuild {
            compiler: &compiler, units: units.as_deref(), work_root: &root,
            sources: &sources, timeout: Some(30), objects: None, mtimes: &Default::default(),
        }, &Default::default()).unwrap()
    };
    let original = compile(concat!(
        "program PADW1;\nvar\n  B: Byte;\n  F: ShortInt;\n",
        "  W: Word;\nbegin\n  B := 1;\n  W := 2;\nend.\n",
    ).into());
    assert!(original.contains_key("PADW1.EXE"), "{:?}", original.get("PADW1.LOG"));
    let input = root.join("PADW1.EXE");
    let config = root.join("keep.ini");
    let output = root.join("PADW1.PAS");
    std::fs::write(&input, &original["PADW1.EXE"]).unwrap();
    std::fs::write(&config, "[output]\ndrop_padding = no\n").unwrap();
    for keep in [false, true] {
        let mut cli = Command::new(env!("CARGO_BIN_EXE_tpdecomp"));
        cli.arg(&input).arg("-m").arg("-o").arg(&output);
        if keep {
            cli.arg("--config").arg(&config);
        }
        let result = cli.output().unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        let source = std::fs::read_to_string(&output).unwrap();
        if keep {
            assert!(source.contains("  F0051: ShortInt; { unreferenced gap at ds:0051h; possibly padding }"), "{source}");
        } else {
            assert!(!source.contains("F0051"));
            assert_eq!(tpdecomp_rs::reindent::code_ratio(&source).1, 0);
        }
        let rebuilt = compile(source);
        assert_eq!(rebuilt["PADW1.EXE"], original["PADW1.EXE"]);
    }
}

#[test]
#[ignore = "requires Turbo Pascal 7.0 and a DOS emulator"]
fn alignment_filler_drop_end_to_end_tp70() {
    assert_alignment_filler_drop("7.0");
}

#[test]
#[ignore = "requires Turbo Pascal 7.01 and a DOS emulator"]
fn alignment_filler_drop_end_to_end_tp701() {
    assert_alignment_filler_drop("7.01");
}
