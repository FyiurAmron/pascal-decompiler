//! Compile PAS sources with a real Turbo Pascal compiler running headless.
//!
//! A matching native TPC runner takes priority over emu2 (one short process per
//! compiler run, see `tools/fetch_emu2.sh`), then DOSBox-X, then
//! DOSEMU2 (JIT, no KVM needed).
//! `TPDECOMP_EMU=static|emu2|dosbox|dosemu` forces one.

use std::collections::HashMap;
use std::path::PathBuf;

use indexmap::IndexMap;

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

#[cfg(test)]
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

/// Installed unit TPUs beside the compiler, if the split units exist.
pub fn compiler_units_at(compiler: &std::path::Path) -> Option<PathBuf> {
    let mut candidates = vec![compiler.join("units"), compiler.join("UNITS")];
    candidates.extend(compiler.parent().map(|parent| parent.join("UNITS")));
    candidates.into_iter().find(|path| path.is_dir())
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

/// Files of a native TPC runner beside its `TPC.EXE`. The record holds the
/// SHA-256 of the compiler image that the runner was generated from.
const RUNNER: &str = "tpc";
const RUNNER_RECORD: &str = "tpc.sha256";

/// Find the native runner of a compiler image. It lies in the compiler
/// directory, or in a version directory of `TPDECOMP_STATIC_DIR` if set.
fn static_runner(compiler: &std::path::Path, image: &std::path::Path) -> Option<PathBuf> {
    let directories = match std::env::var_os("TPDECOMP_STATIC_DIR").filter(|dir| !dir.is_empty()) {
        Some(root) => ["50", "55", "70", "701"].iter().map(|version| PathBuf::from(&root).join(version)).collect(),
        None => vec![compiler.to_path_buf()],
    };
    let digest = crate::toolchain::file_sha_at(image).ok()?;
    directories.into_iter().find_map(|directory| {
        let record = std::fs::read_to_string(directory.join(RUNNER_RECORD)).ok()?;
        let path = directory.join(RUNNER);
        let usable = record.trim().eq_ignore_ascii_case(&digest)
            && path.metadata().is_ok_and(|m| m.is_file() && is_executable(&m));
        if usable { path.canonicalize().ok() } else { None }
    })
}

/// Check the selected image before offering verification. Recheck the
/// staged copy at dispatch so a changed image cannot use a stale runner.
pub fn backend_available(compiler: &std::path::Path) -> Result<bool, CompileError> {
    Ok(backend(compiler, &compiler.join("TPC.EXE"))?.is_some())
}

fn backend(compiler: &std::path::Path, image: &std::path::Path) -> Result<Option<Backend>, CompileError> {
    let force = std::env::var("TPDECOMP_EMU")
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    let emu2 = || emu2_cmd().map(|_| Backend::Emu2);
    let dosbox = || dosbox_cmd().map(|_| Backend::Dosbox);
    let dosemu = || dosemu_cmd().map(|_| Backend::Dosemu);
    Ok(match force.as_str() {
        "" => static_runner(compiler, image).map(Backend::Static).or_else(emu2).or_else(dosbox).or_else(dosemu),
        "static" => Some(Backend::Static(static_runner(compiler, image)
            .ok_or_else(|| missing("no static runner matches TPC.EXE"))?)),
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
        }
    }
}

impl std::error::Error for CompileError {}

impl From<std::io::Error> for CompileError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

type CheckSignals = dyn FnMut() -> Result<(), CompileError>;

#[cfg(test)]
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
    let mount = work.to_string_lossy();
    let conf = format!(
        "[sdl]\noutput=surface\n[cpu]\ncycles=max\n[autoexec]\nmount c {}\nc:\n{}\nexit\n",
        if mount.contains(' ') { format!("\"{mount}\"") } else { mount.into_owned() },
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
    compiler: &std::path::Path,
    work: &std::path::Path,
    lines: &[String],
    timeout: Option<i64>,
) -> Result<(), CompileError> {
    match backend(compiler, &work.join("TPC.EXE"))? {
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
            // The batch lines call `tpc`, which must stay the DOS program.
            if let Some(name) = from.file_name().filter(|name| *name != RUNNER && *name != RUNNER_RECORD) {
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

/// BPC itself uses DPMI. Neither the real-mode static runner nor emu2
/// provides that service. Never run the resulting application here.
pub fn compile_protected(
    root: &std::path::Path, version: &str, main: &str, sources: &IndexMap<String, String>,
) -> Result<Vec<u8>, CompileError> {
    let dir = match version {
        "7.0" => "bp70", "7.01" => "bp701", _ => return Err(missing("unsupported BPC version")),
    };
    let compiler = root.join("tools").join(dir);
    for file in ["BPC.EXE", "TPP.TPL", "RTM.EXE", "DPMI16BI.OVL"] {
        let path = compiler.join(file);
        if !path.is_file() { return Err(missing("missing BPC toolchain; run tools/extract_bp.sh")); }
        check_recorded_at(root, &path)?;
    }
    let valid = |s: &str| (1..=8).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !valid(main) || !sources.contains_key(main) || sources.keys().any(|name| !valid(name)) {
        return Err(missing("invalid BPC source name"));
    }
    let base = root.join("build/tmp");
    std::fs::create_dir_all(&base)?;
    let temp = TempWork::create(&base)?;
    let work = &temp.path;
    // Keep compiler executables out of the output directory: a program
    // named BPC or RTM must not pick up a stale EXE on a failed build.
    let bin = work.join("BIN");
    std::fs::create_dir(&bin)?;
    for entry in std::fs::read_dir(&compiler)? {
        let path = entry?.path();
        if path.is_file() && matches!(path.extension().and_then(|e| e.to_str()), Some("EXE" | "OVL" | "TPL" | "TPP")) {
            check_recorded_at(root, &path)?;
            std::fs::copy(&path, bin.join(path.file_name().unwrap()))?;
        }
    }
    for (name, source) in sources {
        std::fs::write(work.join(format!("{name}.PAS")), latin1(&source.replace('\n', "\r\n"))?)?;
    }
    // DOSEMU's -K directory need not be the root of drive C.
    let lines = ["set path=bin;%PATH%".into(), format!("bin\\bpc /cp /m /ubin {main}.pas > BPC.LOG")];
    match std::env::var("TPDECOMP_EMU").unwrap_or_default().trim() {
        "dosemu" => run_dosemu(&mut || Ok(()), work, &lines, Some(60))?,
        "" if dosbox_cmd().is_none() => run_dosemu(&mut || Ok(()), work, &lines, Some(60))?,
        "" | "dosbox" => run_dosbox(&mut || Ok(()), work, &lines, true, Some(60))?,
        _ => return Err(missing("BPC requires DOSBox-X or DOSEMU2")),
    }
    let Some(exe) = find_file(work, main, ".EXE")? else {
        let log = std::fs::read(work.join("BPC.LOG")).unwrap_or_default();
        let text = String::from_utf8_lossy(&log);
        let detail = text.split(['\r', '\n']).find(|l| l.contains("Error ")).unwrap_or("no output EXE");
        return Err(std::io::Error::other(format!("BPC: {detail}")).into());
    };
    Ok(std::fs::read(exe)?)
}

/// Assemble only the generated sources, in isolation from any previous
/// output directory or stale EXE. The flat image has no external linker.
pub(crate) fn assemble_ne(
    root: &std::path::Path, files: &IndexMap<String, Vec<u8>>,
) -> Result<Vec<u8>, CompileError> {
    let local = root.join("tools/nasm/nasm");
    let nasm = if local.is_file() { local.canonicalize()? } else { PathBuf::from("nasm") };
    let base = root.join("build/tmp");
    std::fs::create_dir_all(&base)?;
    let temp = TempWork::create(&base)?;
    for (name, bytes) in files {
        std::fs::write(temp.path.join(name), bytes)?;
    }
    let mut cmd = std::process::Command::new(nasm);
    cmd.current_dir(&temp.path).env_remove("NASMENV")
        .args(["-f", "bin", "REBUILD.ASM", "-o", "RESULT.EXE"])
        .stderr(std::fs::File::create(temp.path.join("errors"))?);
    let status = run_command(&mut || Ok(()), cmd, &["nasm".into()], Some(std::time::Duration::from_secs(60)), 60)?;
    if !status.success() {
        let log = std::fs::read_to_string(temp.path.join("errors"))?;
        return Err(std::io::Error::other(log.lines().take(6).collect::<Vec<_>>().join("\n")).into());
    }
    Ok(std::fs::read(temp.path.join("RESULT.EXE"))?)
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
        run_session(check_signals, build.compiler, work, commands, timeout)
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

#[cfg(all(unix, test))]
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

#[cfg(all(unix, test))]
mod native_emulator {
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
                    .args(["--ignored", "--exact", "emu::native_emulator::emulators_match_dosbox"])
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
        build.compiler,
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
