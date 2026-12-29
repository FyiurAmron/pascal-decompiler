//! Compile PAS sources with a real Turbo Pascal compiler running headless.
//!
//! A matching native TPC runner takes priority over emu2 (one short process per
//! compiler run, see `tools/fetch_emu2.sh`), then DOSBox-X, then
//! DOSEMU2 (JIT, no KVM needed).
//! `TPDECOMP_EMU=static|emu2|dosbox|dosemu` forces one.

use std::collections::HashMap;
use std::path::PathBuf;

use indexmap::IndexMap;
#[cfg(feature = "python")]
use pyo3::prelude::*;
#[cfg(feature = "python")]
use pyo3::types::PyList;

#[cfg(feature = "python")]
fn to_path<'a>(py: Python<'a>, s: &str) -> PyResult<Bound<'a, PyAny>> {
    py.import("pathlib")?.getattr("Path")?.call1((s,))
}

#[cfg(feature = "python")]
fn timeout_expired(py: Python<'_>, cmd: &[String], timeout: i64) -> PyErr {
    let items: Vec<&str> = cmd.iter().map(|s| s.as_str()).collect();
    let list = PyList::new(py, items).unwrap();
    PyErr::from_value(
        py.import("subprocess")
            .and_then(|m| m.getattr("TimeoutExpired"))
            .and_then(|e| e.call1((list, timeout)))
            .unwrap(),
    )
}

pub fn compiler_dir_at(root: &std::path::Path, version: &str) -> Option<PathBuf> {
    let (env_name, sub) = match version {
        "7.0" => ("TP70_DIR", "tp70"),
        "7.01" => ("TP701_DIR", "tp701"),
        "5.5" => ("TP55_DIR", "tp55"),
        "5.0" => ("TP50_DIR", "tp50"),
        _ => return None,
    };
    let path = std::env::var_os(env_name).filter(|dir| !dir.is_empty())
        .map(PathBuf::from).unwrap_or_else(|| root.join("tools").join(sub));
    path.join("TPC.EXE").exists().then_some(path)
}

/// Locate a compiler and enforce any recorded compiler and library hashes.
pub fn verified_compiler_at(
    root: &std::path::Path, version: &str,
) -> Result<PathBuf, CompileError> {
    let compiler = compiler_dir_at(root, version)
        .ok_or_else(|| missing("the Turbo Pascal compiler is not available"))?;
    for name in ["TPC.EXE", "TURBO.TPL", "GRAPH.TPU"] {
        let path = compiler.join(name);
        if path.exists() {
            check_recorded_at(root, &path)?;
        }
    }
    Ok(compiler)
}

/// Reject a toolchain file that contradicts its recorded hash.
pub fn check_recorded_at(root: &std::path::Path, path: &std::path::Path) -> Result<(), CompileError> {
    let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let expected = crate::toolchain::expected_hashes_at(&root);
    if crate::toolchain::verify_file_at(&root, path, &expected) == Some(false) {
        return Err(CompileError::HashMismatch(path.to_path_buf()));
    }
    Ok(())
}

/// Never link an input with a compiler of another major version. The
/// configured list selects among the 7.x builds. A TP 5.0 input falls back
/// to the closely related 5.5, which the caller has to report.
fn eligible_toolchains(data: &[u8], configured: &[&'static str]) -> Vec<&'static str> {
    match crate::artifact::detect_default(data).and_then(|info| info.version).as_deref() {
        Some("5.0") => vec!["5.0", "5.5"],
        Some("5.5") => vec!["5.5"],
        _ => configured.iter().copied().filter(|version| !matches!(*version, "5.0" | "5.5")).collect(),
    }
}

/// Prefer the input's compiler build, then the default verification toolchains.
pub fn exe_compiler_at(
    root: &std::path::Path, data: &[u8],
) -> Option<(&'static str, PathBuf)> {
    verified_exe_compiler_at(root, data).ok().flatten()
}

/// Verify the selected installed compiler without hiding integrity failures.
pub fn verified_exe_compiler_at(
    root: &std::path::Path, data: &[u8],
) -> Result<Option<(&'static str, PathBuf)>, CompileError> {
    let toolchains = &eligible_toolchains(data, &crate::config::active().toolchains);
    let locate = |version: &str| compiler_dir_at(root, version);
    // Without a detected build, prefer the library that System came from.
    let matching = || {
        let image = crate::mz::parse_mz_bytes(data).ok()?;
        let system = crate::exe::decode_main(&image).system_segment?;
        toolchains.iter().copied().find_map(|version| {
            let path = locate(version)?;
            let library = std::fs::read(path.join("TURBO.TPL")).ok()?;
            crate::system_recovery::recover_system(&image, system, &library).map(|_| (version, path))
        })
    };
    // The build "7.0/7.01" names no single library either.
    let detected = toolchains == &crate::config::DEFAULT_TOOLCHAINS
        && crate::artifact::detect_exe_build(data).is_some_and(|build| toolchains.contains(&build));
    (if detected { None } else { matching() })
        .or_else(|| select_exe_compiler(data, toolchains, locate))
        .map(|(version, _)| verified_compiler_at(root, version).map(|path| (version, path)))
        .transpose()
}

fn select_exe_compiler<T>(
    data: &[u8], toolchains: &[&'static str], mut locate: impl FnMut(&str) -> Option<T>,
) -> Option<(&'static str, T)> {
    let detected = if toolchains == crate::config::DEFAULT_TOOLCHAINS {
        crate::artifact::detect_exe_build(data)
    } else {
        None
    };
    detected.into_iter().chain(toolchains.iter().copied())
        .find_map(|version| locate(version).map(|path| (version, path)))
}

#[cfg(all(test, not(feature = "python")))]
mod native_ledger_compiler_choice {
    // The CLI ledger cases in native_artifact_checks cover compiler staging
    // and version reporting with a recording backend.
    use super::select_exe_compiler;
    use crate::config::DEFAULT_TOOLCHAINS;

    const DIGIWARR: &[u8] = include_bytes!("../../corpus/DIGIWARR.EXE");
    const BOMBKI: &[u8] = include_bytes!("../../corpus/BOMBKI/BOMBKI.EXE");
    const OTCHLAN: &[u8] = include_bytes!("../../corpus/OTCHLAN.EXE");

    fn installed(version: &str) -> Option<()> {
        matches!(version, "7.0" | "7.01").then_some(())
    }

    #[test]
    fn ledger_prefers_detected_toolchain() {
        assert_eq!(select_exe_compiler(DIGIWARR, &DEFAULT_TOOLCHAINS, installed), Some(("7.0", ())));
        assert_eq!(select_exe_compiler(BOMBKI, &DEFAULT_TOOLCHAINS, installed), Some(("7.01", ())));
    }

    #[test]
    fn ledger_falls_back_without_detected_toolchain() {
        assert!(!matches!(crate::artifact::detect_exe_build(OTCHLAN), Some("7.0" | "7.01")));
        assert_eq!(select_exe_compiler(OTCHLAN, &DEFAULT_TOOLCHAINS, installed), Some(("7.01", ())));
    }

    #[test]
    fn ledger_explicit_toolchains_win() {
        assert_eq!(select_exe_compiler(DIGIWARR, &["7.01"], installed), Some(("7.01", ())));
    }

    #[test]
    fn ledger_never_mixes_major_versions() {
        use super::eligible_toolchains;
        const BUBBLE: &[u8] = include_bytes!("../../corpus/BUBBLE.EXE");
        const HELLO: &[u8] = include_bytes!("../../tests/fixtures/tp55/HELLO.EXE");
        for configured in [&DEFAULT_TOOLCHAINS[..], &["7.0"], &["5.5", "7.0"]] {
            assert_eq!(eligible_toolchains(BUBBLE, configured), ["5.0", "5.5"]);
            assert_eq!(eligible_toolchains(HELLO, configured), ["5.5"]);
        }
        assert_eq!(select_exe_compiler(BUBBLE, &eligible_toolchains(BUBBLE, &DEFAULT_TOOLCHAINS), installed), None);
        assert_eq!(eligible_toolchains(DIGIWARR, &DEFAULT_TOOLCHAINS), DEFAULT_TOOLCHAINS);
        assert_eq!(eligible_toolchains(DIGIWARR, &["5.5", "5.0", "7.0"]), ["7.0"]);
        assert!(eligible_toolchains(OTCHLAN, &["5.5"]).is_empty());
    }
}

/// Installed compiler directory for a toolchain version, if present.
#[cfg(feature = "python")]
pub fn compiler_dir<'a>(py: Python<'a>, version: &str) -> PyResult<Option<Bound<'a, PyAny>>> {
    compiler_dir_at(&crate::toolchain::repo_root(py)?, version)
        .map(|path| to_path(py, &path.to_string_lossy())).transpose()
}

/// Installed unit TPUs beside the compiler, if the split units exist.
pub fn compiler_units_at(compiler: &std::path::Path) -> Option<PathBuf> {
    let mut candidates = vec![compiler.join("units"), compiler.join("UNITS")];
    candidates.extend(compiler.parent().map(|parent| parent.join("UNITS")));
    candidates.into_iter().find(|path| path.is_dir())
}

#[cfg(feature = "python")]
pub fn compiler_units_dir<'a>(
    py: Python<'a>,
    version: &str,
) -> PyResult<Option<Bound<'a, PyAny>>> {
    compiler_dir_at(&crate::toolchain::repo_root(py)?, version)
        .and_then(|path| compiler_units_at(&path))
        .map(|path| to_path(py, &path.to_string_lossy())).transpose()
}

#[cfg(unix)]
fn is_executable(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_meta: &std::fs::Metadata) -> bool {
    true
}

fn which(name: &str) -> Option<String> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let cand = dir.join(name);
        if let Ok(meta) = std::fs::metadata(&cand) {
            if meta.is_file() && is_executable(&meta) {
                return Some(cand.to_string_lossy().to_string());
            }
        }
    }
    None
}

pub fn dosbox_cmd() -> Option<Vec<String>> {
    let exe = which("dosbox-x")?;
    let display = std::env::var("DISPLAY").ok().filter(|s| !s.is_empty());
    if display.is_none() {
        if which("xvfb-run").is_some() {
            return Some(vec!["xvfb-run".to_string(), "-a".to_string(), exe]);
        }
    }
    Some(vec![exe])
}

pub fn dosemu_cmd() -> Option<Vec<String>> {
    which("dosemu").map(|exe| vec![exe])
}

/// The emu2 command: `EMU2_DIR`, else `tools/emu2` of the project, else PATH.
pub fn emu2_cmd() -> Option<Vec<String>> {
    let usable = |directory: PathBuf| {
        let path = directory.join("emu2");
        std::fs::metadata(&path).is_ok_and(|meta| meta.is_file() && is_executable(&meta))
            .then(|| vec![path.to_string_lossy().into_owned()])
    };
    if let Some(directory) = std::env::var_os("EMU2_DIR").filter(|directory| !directory.is_empty()) {
        return usable(directory.into());
    }
    if crate::toolchain::installed_config().is_some() {
        return which("emu2").map(|exe| vec![exe]);
    }
    let executable = std::env::current_exe().ok();
    let local = executable.as_deref().into_iter().flat_map(std::path::Path::ancestors).skip(1)
        .chain([std::path::Path::new(env!("CARGO_MANIFEST_DIR"))])
        .find_map(|root| usable(root.join("tools/emu2")));
    local.or_else(|| which("emu2").map(|exe| vec![exe]))
}

enum Backend {
    Static(PathBuf),
    Emu2,
    Dosbox,
    Dosemu,
}

/// Only look in a runner directory explicitly trusted by the user. The
/// sidecar identifies the input compiler, not the native executable.
fn static_runner(compiler: &std::path::Path) -> Option<PathBuf> {
    let root = PathBuf::from(std::env::var_os("TPDECOMP_STATIC_DIR").filter(|s| !s.is_empty())?);
    let digest = crate::toolchain::file_sha_at(&compiler.join("TPC.EXE")).ok()?;
    for version in ["50", "55", "70", "701"] {
        let path = root.join(version).join("tpc");
        let Ok(record) = std::fs::read_to_string(path.with_extension("sha256")) else { continue };
        if record.trim().eq_ignore_ascii_case(&digest)
            && path.metadata().is_ok_and(|m| m.is_file() && is_executable(&m))
        {
            return path.canonicalize().ok();
        }
    }
    None
}

/// Check the selected image before offering verification. Recheck the
/// staged copy at dispatch so a changed image cannot use a stale runner.
pub fn backend_available(compiler: &std::path::Path) -> Result<bool, CompileError> {
    Ok(backend(compiler)?.is_some())
}

fn backend(compiler: &std::path::Path) -> Result<Option<Backend>, CompileError> {
    let force = std::env::var("TPDECOMP_EMU")
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    let emu2 = || emu2_cmd().map(|_| Backend::Emu2);
    let dosbox = || dosbox_cmd().map(|_| Backend::Dosbox);
    let dosemu = || dosemu_cmd().map(|_| Backend::Dosemu);
    Ok(match force.as_str() {
        "" => static_runner(compiler).map(Backend::Static).or_else(emu2).or_else(dosbox).or_else(dosemu),
        "static" => Some(Backend::Static(static_runner(compiler)
            .ok_or_else(|| missing("no static runner matches TPC.EXE in TPDECOMP_STATIC_DIR"))?)),
        "emu2" => emu2(),
        "dosbox" => dosbox(),
        "dosemu" => dosemu(),
        _ => return Err(CompileError::Backend(force)),
    })
}

#[derive(Debug)]
pub enum CompileError {
    Io(std::io::Error),
    Backend(String),
    Encoding { text: String, index: usize },
    Timestamp,
    HashMismatch(PathBuf),
    Timeout { command: Vec<String>, seconds: i64 },
    #[cfg(feature = "python")]
    Interrupted(PyErr),
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::Backend(name) => write!(f, "TPDECOMP_EMU must be static, emu2, dosbox or dosemu, got {name:?}"),
            Self::Encoding { index, .. } => write!(f, "character at position {index} is outside Latin-1"),
            Self::Timestamp => f.write_str("timestamp out of range for platform time_t"),
            Self::HashMismatch(path) => write!(f, "toolchain file {} does not match its recorded SHA", path.display()),
            Self::Timeout { command, seconds } => write!(f, "{command:?} timed out after {seconds} seconds"),
            #[cfg(feature = "python")]
            Self::Interrupted(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for CompileError {}

impl From<std::io::Error> for CompileError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

#[cfg(feature = "python")]
impl From<CompileError> for PyErr {
    fn from(error: CompileError) -> Self {
        match error {
            CompileError::Io(error) => crate::toolchain::io_error(error),
            CompileError::Backend(name) => Python::attach(|py| {
                let name = name.into_pyobject(py)?.repr()?.to_string();
                Ok::<_, PyErr>(pyo3::exceptions::PyValueError::new_err(
                    format!("TPDECOMP_EMU must be emu2, dosbox or dosemu, got {name}")
                ))
            }).unwrap_or_else(|error| error),
            CompileError::Encoding { text, index } =>
                pyo3::exceptions::PyUnicodeEncodeError::new_err((
                    "latin-1", text, index, index + 1, "ordinal not in range(256)",
                )),
            CompileError::Timestamp =>
                pyo3::exceptions::PyOverflowError::new_err(error.to_string()),
            CompileError::HashMismatch(_) =>
                pyo3::exceptions::PyValueError::new_err(error.to_string()),
            CompileError::Timeout { command, seconds } =>
                Python::attach(|py| timeout_expired(py, &command, seconds)),
            CompileError::Interrupted(error) => error,
        }
    }
}

type CheckSignals = dyn FnMut() -> Result<(), CompileError>;

#[cfg(all(test, not(feature = "python")))]
#[path = "../../tests/native_helpers/dos_runtime.rs"]
mod native_dos_runtime;

/// Run a command headless with a timeout, killing on expiry.
fn run_timed(
    check_signals: &mut CheckSignals,
    cmd: &[String],
    env_extra: &[(&str, &str)],
    stdin_null: bool,
    timeout: Option<i64>,
) -> Result<(), CompileError> {
    use std::process::Stdio;
    let mut command = std::process::Command::new(&cmd[0]);
    command.args(&cmd[1..]).stdout(Stdio::null()).stderr(Stdio::null());
    if stdin_null {
        command.stdin(Stdio::null());
    }
    for (k, v) in env_extra {
        command.env(k, v);
    }
    let limit = timeout.map(|seconds| std::time::Duration::from_secs(seconds.max(0) as u64));
    run_command(check_signals, command, cmd, limit, timeout.unwrap_or_default()).map(|_| ())
}

/// Wait for a prepared command. `seconds` is the limit to report.
fn run_command(
    check_signals: &mut CheckSignals, mut command: std::process::Command,
    cmd: &[String], wait: Option<std::time::Duration>, seconds: i64,
) -> Result<std::process::ExitStatus, CompileError> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command.spawn()?;
    let start = std::time::Instant::now();
    // A small compile takes a few milliseconds under emu2.
    let mut pause = std::time::Duration::from_micros(500);
    let result = (|| {
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            if wait.is_some_and(|duration| start.elapsed() >= duration) {
                return Err(CompileError::Timeout {
                    command: cmd.to_vec(), seconds,
                });
            }
            check_signals()?;
            std::thread::sleep(pause);
            pause = (pause * 2).min(std::time::Duration::from_millis(5));
        }
    })();
    if result.is_err() {
        #[cfg(unix)]
        if let Ok(group) = i32::try_from(child.id()) {
            // The group is specific to this invocation, including the
            // emulator process started by xvfb-run.
            unsafe { libc::kill(-group, libc::SIGKILL) };
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn run_dosbox(
    check_signals: &mut CheckSignals,
    work: &std::path::Path,
    lines: &[String],
    stdin_null: bool,
    timeout: Option<i64>,
) -> Result<(), CompileError> {
    let conf = format!(
        "[sdl]\noutput=surface\n[cpu]\ncycles=max\n[autoexec]\nmount c {}\nc:\n{}\nexit\n",
        work.to_string_lossy(),
        lines.join("\n")
    );
    std::fs::write(work.join("run.conf"), conf)?;
    let cmd = dosbox_cmd().ok_or_else(|| missing("dosbox backend selected but dosbox-x is not installed"))?;
    let full = [
        cmd,
        vec![
            "-conf".to_string(),
            work.join("run.conf").to_string_lossy().to_string(),
            "-nogui".to_string(),
            "-silent".to_string(),
            "-exit".to_string(),
        ],
    ]
    .concat();
    run_timed(check_signals, &full, &[("SDL_VIDEODRIVER", "dummy")], stdin_null, timeout)
}

pub(crate) fn latin1(text: &str) -> Result<Vec<u8>, CompileError> {
    let mut out = Vec::with_capacity(text.len());
    for (i, c) in text.chars().enumerate() {
        let v = c as u32;
        if v > 255 {
            return Err(CompileError::Encoding { text: text.to_owned(), index: i });
        }
        out.push(v as u8);
    }
    Ok(out)
}

fn missing(message: &'static str) -> CompileError {
    std::io::Error::new(std::io::ErrorKind::NotFound, message).into()
}

fn run_dosemu(
    check_signals: &mut CheckSignals,
    work: &std::path::Path,
    lines: &[String],
    timeout: Option<i64>,
) -> Result<(), CompileError> {
    std::fs::create_dir_all(work.join("local"))?;
    let mut bat: Vec<String> = lines.to_vec();
    bat.push("exitemu".to_string());
    let text = bat.join("\r\n") + "\r\n";
    std::fs::write(work.join("BUILD.BAT"), latin1(&text)?)?;
    let cmd = dosemu_cmd().ok_or_else(|| {
        let forced = !std::env::var("TPDECOMP_EMU").unwrap_or_default().trim().is_empty();
        missing(if forced { "dosemu backend selected but dosemu is not installed" }
                else { "no DOS emulator available (need emu2, dosbox-x or dosemu)" })
    })?;
    let full = [
        cmd,
        vec![
            "-o".to_string(),
            work.join("dosemu.log").to_string_lossy().to_string(),
            "--Flocal_dir".to_string(),
            work.join("local").to_string_lossy().to_string(),
            "-t".to_string(),
            "-K".to_string(),
            work.to_string_lossy().to_string(),
            "-E".to_string(),
            "BUILD.BAT".to_string(),
            "-I".to_string(),
            "$_cpu_vm=\"jit\"".to_string(),
        ],
    ]
    .concat();
    run_timed(check_signals, &full, &[("TERM", "dumb")], true, timeout)
}

/// Split a batch line `program arguments > LOG` for a run without a shell.
fn emu2_line(line: &str) -> Option<(Vec<&str>, Option<&str>)> {
    let (command, log) = match line.split_once('>') {
        Some((command, log)) => (command, Some(log.trim())),
        None => (line, None),
    };
    let words: Vec<_> = command.split_whitespace().collect();
    let plain = |text: &str| !text.is_empty() && !text.contains(['<', '>', '|', '%', ' ']);
    (!words.is_empty() && words.iter().all(|word| plain(word)) && log.is_none_or(plain)).then_some((words, log))
}

/// Direct backends start a process per compiler command under one deadline.
fn run_direct(
    check_signals: &mut CheckSignals, work: &std::path::Path, lines: &[String], timeout: Option<i64>,
    runner: Option<PathBuf>,
) -> Result<(), CompileError> {
    use std::process::Stdio;
    let cmd = match &runner {
        Some(path) => vec![path.to_string_lossy().into_owned()],
        None => emu2_cmd().ok_or_else(|| missing("emu2 backend selected but emu2 is not installed"))?,
    };
    let start = std::time::Instant::now();
    let limit = timeout.map(|seconds| std::time::Duration::from_secs(seconds.max(0) as u64));
    for line in lines {
        let (words, log) = emu2_line(line).ok_or_else(|| missing("cannot run this batch line directly"))?;
        let mut program = None;
        for extension in ["", ".COM", ".EXE"] {
            program = program.or(find_file(work, words[0], extension)?);
        }
        let program = program.ok_or_else(|| missing("the DOS program is not in the work directory"))?;
        let mut full = cmd.clone();
        // The name must not start with a dash or keep a host directory.
        if runner.is_none() {
            full.push(program.file_name().unwrap_or_default().to_string_lossy().into_owned());
        } else if program.file_name() != Some(std::ffi::OsStr::new("TPC.EXE")) {
            return Err(missing("static TPC can only run TPC.EXE"));
        }
        full.extend(words[1..].iter().map(|word| (*word).to_owned()));
        let mut command = std::process::Command::new(&full[0]);
        if runner.is_some() {
            // Native runtime faults go to stderr; keep the diagnostic
            // visible even when the per-source compiler log is discarded.
            command.env("TPC_DIR", work.canonicalize()?);
        } else {
            command.stderr(Stdio::null());
        }
        command.args(&full[1..]).current_dir(work).stdin(Stdio::null());
        command.stdout(match log {
            Some(log) => std::fs::File::create(work.join(log))?.into(),
            None => Stdio::null(),
        });
        // Drive mappings and code pages of the user do not apply here.
        for (name, _) in std::env::vars_os().filter(|(name, _)| name.to_string_lossy().starts_with("EMU2_")) {
            command.env_remove(name);
        }
        let left = limit.map(|limit| limit.saturating_sub(start.elapsed()));
        let status = run_command(check_signals, command, &full, left, timeout.unwrap_or_default())?;
        // TPC reports source errors in its log. The native runtime reserves
        // 125 for its own failures; never retry a failed runner silently.
        if runner.is_some() && matches!(status.code(), None | Some(125)) {
            return Err(std::io::Error::other(format!("static TPC failed: {status}")).into());
        }
    }
    Ok(())
}

fn run_session(
    check_signals: &mut CheckSignals,
    work: &std::path::Path,
    lines: &[String],
    timeout: Option<i64>,
) -> Result<(), CompileError> {
    match backend(work)? {
        Some(Backend::Static(path)) => run_direct(check_signals, work, lines, timeout, Some(path)),
        Some(Backend::Emu2) => run_direct(check_signals, work, lines, timeout, None),
        Some(Backend::Dosemu) => run_dosemu(check_signals, work, lines, timeout),
        Some(Backend::Dosbox) => run_dosbox(check_signals, work, lines, false, timeout),
        None => Err(missing("no compiler backend available")),
    }
}

fn find_file(work: &std::path::Path, name: &str, ext: &str) -> std::io::Result<Option<PathBuf>> {
    let want = format!("{}{}", name, ext).to_uppercase();
    let entries = std::fs::read_dir(work)?;
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() {
            if let Some(fname) = path.file_name() {
                if fname.to_string_lossy().to_uppercase() == want {
                    return Ok(Some(path));
                }
            }
        }
    }
    Ok(None)
}

struct TempWork {
    path: PathBuf,
}

impl TempWork {
    fn create(base: &std::path::Path) -> std::io::Result<TempWork> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        for _ in 0..100 {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let name = format!(
                "tpdecomp-emu-{}-{}-{}",
                std::process::id(),
                n,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.subsec_nanos())
                    .unwrap_or(0)
            );
            let path = base.join(name);
            #[cfg(unix)]
            let made = {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new().mode(0o700).create(&path)
            };
            #[cfg(not(unix))]
            let made = std::fs::create_dir(&path);
            match made {
                Ok(()) => return Ok(TempWork { path }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::other("could not create temporary directory"))
    }
}

impl Drop for TempWork {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn stage_inputs(
    work: &std::path::Path,
    tp: &std::path::Path,
    units: Option<&std::path::Path>,
    sources: &indexmap::IndexMap<String, String>,
    objects: &indexmap::IndexMap<String, Vec<u8>>,
    extra_units: &indexmap::IndexMap<String, Vec<u8>>,
    mtimes: &HashMap<String, f64>,
) -> Result<(), CompileError> {
    for entry in std::fs::read_dir(tp)? {
        let from = entry?.path();
        if from.is_file() {
            if let Some(name) = from.file_name() {
                std::fs::copy(&from, work.join(name))?;
            }
        }
    }
    for (filename, contents) in objects.iter() {
        std::fs::write(work.join(filename), contents)?;
    }
    for (filename, blob) in extra_units.iter() {
        std::fs::write(work.join(filename), blob)?;
    }
    if let Some(units) = units {
        // Path.glob swallows scan errors; mirror that here.
        if let Ok(rd) = std::fs::read_dir(units) {
            for entry in rd.flatten() {
                let from = entry.path();
                if let Some(name) = from.file_name() {
                    if name.to_string_lossy().ends_with(".TPU") {
                        std::fs::copy(&from, work.join(name))?;
                    }
                }
            }
        }
    }
    for (name, src) in sources.iter() {
        let pas = format!("{}.PAS", name);
        std::fs::write(work.join(&pas), latin1(&src.replace("\n", "\r\n"))?)?;
        if let Some(ts) = mtimes.get(name) {
            let delta = std::time::Duration::try_from_secs_f64(ts.abs())
                .map_err(|_| CompileError::Timestamp)?;
            // Python also stamps atime; the work dir is deleted afterwards,
            // so only mtime is observable.
            let mtime = if *ts >= 0.0 {
                std::time::UNIX_EPOCH.checked_add(delta)
            } else {
                std::time::UNIX_EPOCH.checked_sub(delta)
            }.ok_or(CompileError::Timestamp)?;
            let f = std::fs::File::options()
                .write(true)
                .open(work.join(&pas))?;
            f.set_modified(mtime)?;
        }
    }
    Ok(())
}

fn log_suffix(name: &str) -> bool {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => {
            format!(".{}", ext).to_uppercase() == ".LOG"
        }
        _ => false,
    }
}

#[derive(Clone, Copy)]
pub struct CompilerBuild<'a> {
    pub compiler: &'a std::path::Path,
    pub units: Option<&'a std::path::Path>,
    pub work_root: &'a std::path::Path,
    pub sources: &'a IndexMap<String, String>,
    pub timeout: Option<i64>,
    pub objects: Option<&'a IndexMap<String, Vec<u8>>>,
    pub mtimes: &'a HashMap<String, f64>,
}

/// Compile each Pascal source in one emulator session.
pub fn compile_all(
    build: &CompilerBuild<'_>, extra_units: &IndexMap<String, Vec<u8>>,
) -> Result<IndexMap<String, Vec<u8>>, CompileError> {
    compile_all_checked(build, extra_units, &mut || Ok(()))
}

fn compile_all_checked(
    build: &CompilerBuild<'_>,
    extra_units: &IndexMap<String, Vec<u8>>,
    check_signals: &mut CheckSignals,
) -> Result<IndexMap<String, Vec<u8>>, CompileError> {
    compile_all_using(build, extra_units, |work, commands, timeout| {
        run_session(check_signals, work, commands, timeout)
    })
}

fn compile_all_using(
    build: &CompilerBuild<'_>,
    extra_units: &IndexMap<String, Vec<u8>>,
    run: impl FnOnce(&std::path::Path, &[String], Option<i64>) -> Result<(), CompileError>,
) -> Result<IndexMap<String, Vec<u8>>, CompileError> {
    let tmp = TempWork::create(build.work_root)?;
    let work = &tmp.path;
    let empty = IndexMap::new();
    let objects_map = build.objects.unwrap_or(&empty);
    stage_inputs(work, build.compiler, build.units, build.sources, objects_map, extra_units, build.mtimes)?;
    let gd = if build.objects.is_some() { " /GD" } else { "" };
    let lines: Vec<String> = build.sources
        .keys()
        .map(|name| format!("tpc{} {}.PAS > {}.LOG", gd, name, name))
        .collect();
    run(work, &lines, build.timeout)?;
    let mut out = IndexMap::new();
    for name in build.sources.keys() {
        let mut produced = false;
        for ext in [".EXE", ".TPU", ".MAP"] {
            if let Some(p) = find_file(work, name, ext)? {
                out.insert(format!("{}{}", name, ext), std::fs::read(&p)?);
                produced = true;
            }
        }
        if !produced {
            if let Some(log) = find_file(work, name, ".LOG")? {
                out.insert(format!("{}.LOG", name), std::fs::read(&log)?);
            }
        }
    }
    Ok(out)
}

#[cfg(all(unix, test, not(feature = "python")))]
mod emu2_tests {
    use super::*;

    #[test]
    fn batch_lines_split_without_a_shell() {
        assert_eq!(emu2_line("tpc /M /GD A.PAS > A.LOG"), Some((vec!["tpc", "/M", "/GD", "A.PAS"], Some("A.LOG"))));
        assert_eq!(emu2_line("A.EXE"), Some((vec!["A.EXE"], None)));
        for line in ["", "> A.LOG", "A >", "A > B C", "A > B > C", "A < B > C", "A | B", "echo %PATH%"] {
            assert_eq!(emu2_line(line), None, "{line}");
        }
    }

    #[test]
    fn the_time_limit_covers_all_lines() {
        use std::os::unix::fs::PermissionsExt;
        const WORK: &str = "TPDECOMP_TEST_EMU2_WORK";
        let Some(work) = std::env::var_os(WORK) else {
            let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("build/tmp");
            std::fs::create_dir_all(&root).unwrap();
            let scratch = TempWork::create(&root).unwrap();
            let emulator = scratch.path.join("emu2");
            // The user's EMU2_ settings must not reach the emulator.
            std::fs::write(&emulator, "#!/bin/sh\necho \"$EMU2_CWD$*\"\nexec sleep 0.6\n").unwrap();
            std::fs::set_permissions(&emulator, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::write(scratch.path.join("TPC.EXE"), b"").unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "emu::emu2_tests::the_time_limit_covers_all_lines"])
                .env(WORK, &scratch.path).env("EMU2_DIR", &scratch.path).env("EMU2_CWD", "C:")
                .status().unwrap();
            assert!(status.success());
            return;
        };
        let work = std::path::Path::new(&work);
        let lines = ["tpc A.PAS > A.LOG", "tpc B.PAS > B.LOG"].map(String::from);
        let error = run_direct(&mut || Ok(()), work, &lines, Some(1), None).unwrap_err();
        assert!(matches!(error, CompileError::Timeout { seconds: 1, .. }), "{error}");
        assert_eq!(std::fs::read(work.join("A.LOG")).unwrap(), b"TPC.EXE A.PAS\n");
        assert_eq!(std::fs::read(work.join("B.LOG")).unwrap(), b"TPC.EXE B.PAS\n");
        let error = run_direct(&mut || Ok(()), work, &["none".into()], Some(1), None).unwrap_err();
        assert!(error.to_string().contains("not in the work directory"));
    }
}

#[cfg(all(unix, test, not(feature = "python")))]
mod native_emulator_parity {
    use super::*;
    use std::path::Path;

    #[test]
    #[ignore = "requires emu2, DOSBox-X, DOSEMU2 and the Turbo Pascal 7.0 compiler"]
    fn emulators_match_dosbox() {
        assert!(emu2_cmd().is_some() && dosemu_cmd().is_some() && dosbox_cmd().is_some());
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let work = root.join("build/tmp");
        std::fs::create_dir_all(&work).unwrap();
        let Some(output) = std::env::var_os("TPDECOMP_TEST_EMULATOR_OUTPUT") else {
            let scratch = TempWork::create(&work).unwrap();
            let outputs = ["emu2", "dosemu", "dosbox"].map(|backend| {
                let directory = scratch.path.join(backend);
                std::fs::create_dir(&directory).unwrap();
                let status = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--ignored", "--exact", "emu::native_emulator_parity::emulators_match_dosbox"])
                    .env("TPDECOMP_EMU", backend)
                    .env("TPDECOMP_TEST_EMULATOR_OUTPUT", &directory)
                    .status().unwrap();
                assert!(status.success(), "{backend}");
                let outputs: std::collections::BTreeMap<_, _> = std::fs::read_dir(directory).unwrap()
                    .map(|entry| {
                        let entry = entry.unwrap();
                        (entry.file_name().into_string().unwrap(), std::fs::read(entry.path()).unwrap())
                    }).collect();
                assert_eq!(outputs.keys().map(String::as_str).collect::<Vec<_>>(), ["P1.EXE", "U1.TPU", "U2.LOG"]);
                outputs
            });
            assert_eq!(outputs[0], outputs[2]);
            assert_eq!(outputs[1], outputs[2]);
            return;
        };
        let compiler = verified_compiler_at(root, "7.0").unwrap();
        let units = compiler_units_at(&compiler);
        let mut time: libc::tm = unsafe { std::mem::zeroed() };
        time.tm_year = 92;
        time.tm_mday = 1;
        time.tm_hour = 12;
        time.tm_isdst = -1;
        let stamp = unsafe { libc::mktime(&mut time) };
        assert_ne!(stamp, -1);
        let build = CompilerBuild {
            compiler: &compiler, units: units.as_deref(), work_root: &work,
            sources: &[
                ("U1".into(), "unit U1;\ninterface\nvar A: Integer;\nimplementation\nend.\n".into()),
                ("P1".into(), "program P1;\nbegin\nend.\n".into()),
                ("U2".into(), "unit U2 BROKEN {;\n".into()),
            ].into(),
            timeout: Some(30), objects: None,
            mtimes: &["U1", "P1", "U2"].into_iter().map(|name| (name.into(), stamp as f64)).collect(),
        };
        for (name, bytes) in compile_all(&build, &Default::default()).unwrap() {
            std::fs::write(Path::new(&output).join(name), bytes).unwrap();
        }
    }
}

/// Build a Pascal program and its dependencies in the compiler's make mode.
pub fn compile_make(
    build: &CompilerBuild<'_>, main: &str,
) -> Result<IndexMap<String, Vec<u8>>, CompileError> {
    compile_make_checked(build, main, &mut || Ok(()))
}

fn compile_make_checked(
    build: &CompilerBuild<'_>, main: &str, check_signals: &mut CheckSignals,
) -> Result<IndexMap<String, Vec<u8>>, CompileError> {
    let tmp = TempWork::create(build.work_root)?;
    let work = &tmp.path;
    let empty = IndexMap::new();
    let objects_map = build.objects.unwrap_or(&empty);
    stage_inputs(work, build.compiler, build.units, build.sources, objects_map, &empty, build.mtimes)?;
    let gd = if build.objects.is_some() { " /GD" } else { "" };
    run_session(
        check_signals,
        work,
        &[format!("tpc /M{} {}.PAS > {}.LOG", gd, main, main)],
        build.timeout,
    )?;
    let mut out = IndexMap::new();
    for name in build.sources.keys() {
        if let Some(p) = find_file(work, name, ".TPU")? {
            out.insert(format!("{}.TPU", name), std::fs::read(&p)?);
        }
    }
    for ext in [".EXE", ".MAP"] {
        if let Some(p) = find_file(work, main, ext)? {
            out.insert(format!("{}{}", main, ext), std::fs::read(&p)?);
        }
    }
    if !out.keys().any(|name| name.ends_with(".EXE")) {
        for entry in std::fs::read_dir(work)? {
            let p = entry?.path();
            if let Some(fname) = p.file_name() {
                let fname = fname.to_string_lossy().to_string();
                if log_suffix(&fname) {
                    out.insert(fname, std::fs::read(&p)?);
                }
            }
        }
    }
    Ok(out)
}

#[cfg(feature = "python")]
pub mod bridge {
    use super::{CompilerBuild, CompileError};
    use pyo3::prelude::*;
    use std::path::Path;

    fn check_signals() -> Result<(), CompileError> {
        Python::attach(|py| py.check_signals()).map_err(CompileError::Interrupted)
    }

    #[pyfunction]
    fn compile_all(
        py: Python<'_>,
        tp: &str,
        units: Option<&str>,
        sources: indexmap::IndexMap<String, String>,
        timeout: Option<i64>,
        objects: Option<indexmap::IndexMap<String, Vec<u8>>>,
        mtimes: std::collections::HashMap<String, f64>,
        extra_units: indexmap::IndexMap<String, Vec<u8>>,
    ) -> PyResult<indexmap::IndexMap<String, Vec<u8>>> {
        let work_root = std::env::temp_dir();
        let build = CompilerBuild {
            compiler: Path::new(tp), units: units.map(Path::new), work_root: &work_root,
            sources: &sources, timeout, objects: objects.as_ref(), mtimes: &mtimes,
        };
        Ok(py.detach(|| super::compile_all_checked(&build, &extra_units, &mut check_signals))?)
    }

    #[pyfunction]
    fn compile_make(
        py: Python<'_>,
        tp: &str,
        units: Option<&str>,
        sources: indexmap::IndexMap<String, String>,
        main: &str,
        timeout: Option<i64>,
        objects: Option<indexmap::IndexMap<String, Vec<u8>>>,
        mtimes: std::collections::HashMap<String, f64>,
    ) -> PyResult<indexmap::IndexMap<String, Vec<u8>>> {
        let work_root = std::env::temp_dir();
        let build = CompilerBuild {
            compiler: Path::new(tp), units: units.map(Path::new), work_root: &work_root,
            sources: &sources, timeout, objects: objects.as_ref(), mtimes: &mtimes,
        };
        Ok(py.detach(|| super::compile_make_checked(&build, main, &mut check_signals))?)
    }

    #[pyfunction]
    fn emu_compiler_dir<'a>(
        py: Python<'a>,
        version: &str,
    ) -> PyResult<Option<Bound<'a, PyAny>>> {
        super::compiler_dir(py, version)
    }

    #[pyfunction]
    fn emu_compiler_units_dir<'a>(
        py: Python<'a>,
        version: &str,
    ) -> PyResult<Option<Bound<'a, PyAny>>> {
        super::compiler_units_dir(py, version)
    }

    #[pyfunction]
    fn emu_dosbox_cmd() -> Option<Vec<String>> {
        super::dosbox_cmd()
    }

    #[pyfunction]
    fn emu_dosemu_cmd() -> Option<Vec<String>> {
        super::dosemu_cmd()
    }

    /// `emu.dosbox_cmd` twin: DOSBox-X command, xvfb-wrapped headless.
    #[pyfunction(name = "dosbox_cmd")]
    fn dosbox_cmd_twin(py: Python<'_>) -> PyResult<Option<Vec<Py<PyAny>>>> {
        let emu = py.import("tpdecomp.emu")?;
        let shutil = emu.getattr("shutil")?;
        let exe = shutil.call_method1("which", ("dosbox-x",))?;
        if exe.is_none() {
            return Ok(None);
        }
        let os = emu.getattr("os")?;
        let display = os.getattr("environ")?.call_method1("get", ("DISPLAY",))?;
        if !display.is_truthy()? {
            let xvfb = shutil.call_method1("which", ("xvfb-run",))?;
            if xvfb.is_truthy()? {
                return Ok(Some(vec![
                    "xvfb-run".into_pyobject(py)?.into_any().unbind(),
                    "-a".into_pyobject(py)?.into_any().unbind(),
                    exe.unbind(),
                ]));
            }
        }
        Ok(Some(vec![exe.unbind()]))
    }

    /// `emu.dosemu_cmd` twin: DOSEMU command or None.
    #[pyfunction(name = "dosemu_cmd")]
    fn dosemu_cmd_twin(py: Python<'_>) -> PyResult<Option<Vec<Py<PyAny>>>> {
        let emu = py.import("tpdecomp.emu")?;
        let exe = emu
            .getattr("shutil")?
            .call_method1("which", ("dosemu",))?;
        if exe.is_truthy()? {
            return Ok(Some(vec![exe.unbind()]));
        }
        Ok(None)
    }

    /// `emu._find` twin: case-insensitive product lookup in a dir.
    #[pyfunction]
    fn find(
        py: Python<'_>,
        work: &Bound<PyAny>,
        name: &Bound<PyAny>,
        ext: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let builtins = py.import("builtins")?;
        let want = builtins
            .call_method1("format", (name, ""))?
            .add(&builtins.call_method1("format", (ext, ""))?)?
            .call_method0("upper")?;
        for p in work.call_method0("iterdir")?.try_iter()? {
            let p = p?;
            if p.call_method0("is_file")?.is_truthy()?
                && p
                    .getattr("name")?
                    .call_method0("upper")?
                    .eq(&want)?
            {
                return Ok(p.unbind());
            }
        }
        Ok(py.None())
    }

    /// `emu.compiler_dir` twin: installed compiler dir, if present.
    #[pyfunction(name = "compiler_dir")]
    fn compiler_dir_twin(
        py: Python<'_>,
        version: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let emu = py.import("tpdecomp.emu")?;
        let op = py.import("operator")?;
        let os = emu.getattr("os")?;
        let cand = if version.eq("7.0")? {
            let env = os
                .getattr("environ")?
                .call_method1("get", ("TP70_DIR",))?;
            if env.is_truthy()? {
                emu.getattr("Path")?.call1((env,))?
            } else {
                let tools = op.call_method1(
                    "truediv",
                    (emu.getattr("ROOT")?, "tools"),
                )?;
                op.call_method1("truediv", (tools, "tp70"))?
            }
        } else if version.eq("7.01")? {
            let env = os
                .getattr("environ")?
                .call_method1("get", ("TP701_DIR",))?;
            if env.is_truthy()? {
                emu.getattr("Path")?.call1((env,))?
            } else {
                let tools = op.call_method1(
                    "truediv",
                    (emu.getattr("ROOT")?, "tools"),
                )?;
                op.call_method1("truediv", (tools, "tp701"))?
            }
        } else if version.eq("5.5")? {
            let env = os
                .getattr("environ")?
                .call_method1("get", ("TP55_DIR",))?;
            if env.is_truthy()? {
                emu.getattr("Path")?.call1((env,))?
            } else {
                let tools = op.call_method1(
                    "truediv",
                    (emu.getattr("ROOT")?, "tools"),
                )?;
                op.call_method1("truediv", (tools, "tp55"))?
            }
        } else {
            return Ok(py.None());
        };
        let tpc = op.call_method1("truediv", (&cand, "TPC.EXE"))?;
        if tpc.call_method0("exists")?.is_truthy()? {
            return Ok(cand.unbind());
        }
        Ok(py.None())
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(compile_all, m)?)?;
        m.add_function(wrap_pyfunction!(compile_make, m)?)?;
        m.add_function(wrap_pyfunction!(emu_compiler_dir, m)?)?;
        m.add_function(wrap_pyfunction!(emu_compiler_units_dir, m)?)?;
        m.add_function(wrap_pyfunction!(emu_dosbox_cmd, m)?)?;
        m.add_function(wrap_pyfunction!(emu_dosemu_cmd, m)?)?;
        m.add_function(wrap_pyfunction!(dosbox_cmd_twin, m)?)?;
        m.add_function(wrap_pyfunction!(dosemu_cmd_twin, m)?)?;
        m.add_function(wrap_pyfunction!(find, m)?)?;
        m.add_function(wrap_pyfunction!(compiler_dir_twin, m)?)?;
        m.add_function(wrap_pyfunction!(run_dosbox, m)?)?;
        m.add_function(wrap_pyfunction!(emu_flavor, m)?)?;
        m.add_function(wrap_pyfunction!(run_dosemu, m)?)?;
        m.add_function(wrap_pyfunction!(run_session, m)?)?;
        Ok(())
    }

    /// `emu._run_session` twin: drive one emulator batch.
    #[pyfunction]
    fn run_session(
        py: Python<'_>,
        work: &Bound<PyAny>,
        lines: &Bound<PyAny>,
        timeout: &Bound<PyAny>,
    ) -> PyResult<()> {
        let emu = py.import("tpdecomp.emu")?;
        let flavor =
            emu.getattr("_emu_flavor")?.call0()?;
        if flavor.eq("emu2")? {
            emu.getattr("_run_emu2")?.call1((work, lines, timeout))?;
        } else if flavor.eq("dosemu")? {
            if emu.getattr("dosemu_cmd")?.call0()?.is_none() {
                if emu
                    .getattr("os")?
                    .getattr("environ")?
                    .call_method1("get", ("TPDECOMP_EMU", ""))?
                    .call_method0("strip")?
                    .is_truthy()?
                {
                    return Err(
                        pyo3::exceptions::PyFileNotFoundError::new_err(
                            "dosemu backend selected but dosemu is not installed",
                        ),
                    );
                }
                return Err(
                    pyo3::exceptions::PyFileNotFoundError::new_err(
                        "no DOS emulator available (need emu2, dosbox-x or dosemu)",
                    ),
                );
            }
            emu.getattr("_run_dosemu")?.call1((work, lines, timeout))?;
        } else {
            if emu.getattr("dosbox_cmd")?.call0()?.is_none() {
                return Err(
                    pyo3::exceptions::PyFileNotFoundError::new_err(
                        "dosbox backend selected but dosbox-x is not installed",
                    ),
                );
            }
            emu.getattr("_run_dosbox")?.call1((work, lines, timeout))?;
        }
        Ok(())
    }

    /// `emu._run_dosbox` twin: drive one DOSBox-X batch.
    #[pyfunction]
    fn run_dosbox(
        py: Python<'_>,
        work: &Bound<PyAny>,
        lines: &Bound<PyAny>,
        timeout: &Bound<PyAny>,
    ) -> PyResult<()> {
        let emu = py.import("tpdecomp.emu")?;
        let builtins = py.import("builtins")?;
        let op = py.import("operator")?;
        let fw = builtins.call_method1("format", (work, ""))?;
        let conf = "[sdl]\noutput=surface\n[cpu]\ncycles=max\n[autoexec]\n"
            .into_pyobject(py)?
            .into_any()
            .add(
                "mount c "
                    .into_pyobject(py)?
                    .into_any()
                    .add(&fw)?
                    .add("\nc:\n".into_pyobject(py)?.into_any())?,
            )?
            .add(
                "\n".into_pyobject(py)?
                    .call_method1("join", (lines,))?,
            )?
            .add("\nexit\n".into_pyobject(py)?.into_any())?;
        op.call_method1("truediv", (work, "run.conf"))?
            .call_method1("write_text", (conf,))?;
        let kwargs = pyo3::types::PyDict::new(py);
        kwargs.set_item("SDL_VIDEODRIVER", "dummy")?;
        let env = builtins.call_method(
            "dict",
            (emu.getattr("os")?.getattr("environ")?,),
            Some(&kwargs),
        )?;
        let cmd = emu.getattr("dosbox_cmd")?.call0()?;
        if cmd.is_none() {
            return Err(pyo3::exceptions::PyAssertionError::new_err(
                (),
            ));
        }
        let subprocess = emu.getattr("subprocess")?;
        let argv = op.call_method1(
            "add",
            (
                &cmd,
                pyo3::types::PyList::new(
                    py,
                    [
                        "-conf".into_pyobject(py)?.into_any(),
                        builtins.call_method1(
                            "str",
                            (op.call_method1(
                                "truediv",
                                (work, "run.conf"),
                            )?,),
                        )?,
                        "-nogui".into_pyobject(py)?.into_any(),
                        "-silent".into_pyobject(py)?.into_any(),
                        "-exit".into_pyobject(py)?.into_any(),
                    ],
                )?,
            ),
        )?;
        let run_kw = pyo3::types::PyDict::new(py);
        run_kw.set_item("env", &env)?;
        run_kw.set_item("timeout", timeout)?;
        run_kw.set_item(
            "stdout",
            subprocess.getattr("DEVNULL")?,
        )?;
        run_kw.set_item(
            "stderr",
            subprocess.getattr("DEVNULL")?,
        )?;
        subprocess.call_method("run", (argv,), Some(&run_kw))?;
        Ok(())
    }

    /// `emu._emu_flavor` twin: dosbox-or-dosemu backend pick.
    #[pyfunction]
    fn emu_flavor(py: Python<'_>) -> PyResult<Py<PyAny>> {
        let emu = py.import("tpdecomp.emu")?;
        let op = py.import("operator")?;
        let force = emu
            .getattr("os")?
            .getattr("environ")?
            .call_method1("get", ("TPDECOMP_EMU", ""))?
            .call_method0("strip")?
            .call_method0("lower")?;
        if force.eq("emu2")? || force.eq("dosemu")? || force.eq("dosbox")? {
            return Ok(force.unbind());
        }
        if force.is_truthy()? {
            let msg: String = op
                .call_method1(
                    "mod",
                    (
                        "TPDECOMP_EMU must be emu2, dosbox or dosemu, got %r",
                        &force,
                    ),
                )?
                .extract()?;
            return Err(pyo3::exceptions::PyValueError::new_err(msg));
        }
        if !emu.getattr("emu2_cmd")?.call0()?.is_none() {
            return Ok("emu2".into_pyobject(py)?.into_any().unbind());
        }
        if !emu.getattr("dosbox_cmd")?.call0()?.is_none() {
            return Ok("dosbox".into_pyobject(py)?.into_any().unbind());
        }
        Ok("dosemu".into_pyobject(py)?.into_any().unbind())
    }

    /// `emu._run_dosemu` twin: drive one DOSEMU2 batch.
    #[pyfunction]
    fn run_dosemu(
        py: Python<'_>,
        work: &Bound<PyAny>,
        lines: &Bound<PyAny>,
        timeout: &Bound<PyAny>,
    ) -> PyResult<()> {
        let emu = py.import("tpdecomp.emu")?;
        let builtins = py.import("builtins")?;
        let op = py.import("operator")?;
        let mkdir_kw = pyo3::types::PyDict::new(py);
        mkdir_kw.set_item("exist_ok", true)?;
        op.call_method1("truediv", (work, "local"))?.call_method(
            "mkdir",
            (),
            Some(&mkdir_kw),
        )?;
        let body = "\r\n"
            .into_pyobject(py)?
            .call_method1(
                "join",
                (op.call_method1(
                    "add",
                    (
                        lines,
                        pyo3::types::PyList::new(
                            py,
                            ["exitemu".into_pyobject(py)?],
                        )?,
                    ),
                )?,),
            )?
            .add("\r\n".into_pyobject(py)?.into_any())?
            .call_method1("encode", ("latin1",))?;
        op.call_method1("truediv", (work, "BUILD.BAT"))?
            .call_method1("write_bytes", (body,))?;
        let env_kw = pyo3::types::PyDict::new(py);
        env_kw.set_item("TERM", "dumb")?;
        let env = builtins.call_method(
            "dict",
            (emu.getattr("os")?.getattr("environ")?,),
            Some(&env_kw),
        )?;
        let cmd = emu.getattr("dosemu_cmd")?.call0()?;
        if cmd.is_none() {
            return Err(
                pyo3::exceptions::PyFileNotFoundError::new_err(
                    "dosemu backend selected but dosemu is not installed",
                ),
            );
        }
        let subprocess = emu.getattr("subprocess")?;
        let argv = op.call_method1(
            "add",
            (
                &cmd,
                pyo3::types::PyList::new(
                    py,
                    [
                        "-o".into_pyobject(py)?.into_any(),
                        builtins.call_method1(
                            "str",
                            (op.call_method1(
                                "truediv",
                                (work, "dosemu.log"),
                            )?,),
                        )?,
                        "--Flocal_dir"
                            .into_pyobject(py)?
                            .into_any(),
                        builtins.call_method1(
                            "str",
                            (op.call_method1(
                                "truediv",
                                (work, "local"),
                            )?,),
                        )?,
                        "-t".into_pyobject(py)?.into_any(),
                        "-K".into_pyobject(py)?.into_any(),
                        builtins.call_method1("str", (work,))?,
                        "-E".into_pyobject(py)?.into_any(),
                        "BUILD.BAT".into_pyobject(py)?.into_any(),
                        "-I".into_pyobject(py)?.into_any(),
                        "$_cpu_vm=\"jit\""
                            .into_pyobject(py)?
                            .into_any(),
                    ],
                )?,
            ),
        )?;
        let run_kw = pyo3::types::PyDict::new(py);
        run_kw.set_item("env", &env)?;
        run_kw.set_item("timeout", timeout)?;
        run_kw.set_item(
            "stdin",
            subprocess.getattr("DEVNULL")?,
        )?;
        run_kw.set_item(
            "stdout",
            subprocess.getattr("DEVNULL")?,
        )?;
        run_kw.set_item(
            "stderr",
            subprocess.getattr("DEVNULL")?,
        )?;
        subprocess.call_method("run", (argv,), Some(&run_kw))?;
        Ok(())
    }
}
