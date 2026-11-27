//! Compile PAS sources with a real Turbo Pascal compiler running headless.
//!
//! Twin of `emu.py` (that file keeps the API and routes here).
//! Two DOS backends: DOSBox-X preferred
//! (fastest here), DOSEMU2 as fallback (JIT, no KVM
//! needed). `TPDECOMP_EMU=dosemu|dosbox` forces one.

use std::collections::HashMap;
use std::path::PathBuf;

use indexmap::IndexMap;
use pyo3::prelude::*;
use pyo3::types::PyList;

fn to_path<'a>(py: Python<'a>, s: &str) -> PyResult<Bound<'a, PyAny>> {
    py.import("pathlib")?.getattr("Path")?.call1((s,))
}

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

fn compiler_cand(
    py: Python<'_>,
    version: &str,
) -> PyResult<Option<PathBuf>> {
    let (env_name, sub) = match version {
        "7.0" => ("TP70_DIR", "tp70"),
        "7.01" => ("TP701_DIR", "tp701"),
        "5.5" => ("TP55_DIR", "tp55"),
        _ => return Ok(None),
    };
    match std::env::var(env_name).ok().filter(|s| !s.is_empty()) {
        Some(dir) => Ok(Some(PathBuf::from(dir))),
        None => Ok(Some(
            crate::toolchain::repo_root(py)?.join("tools").join(sub),
        )),
    }
}

/// Installed compiler directory for a toolchain version, if present.
pub fn compiler_dir<'a>(py: Python<'a>, version: &str) -> PyResult<Option<Bound<'a, PyAny>>> {
    match compiler_cand(py, version)? {
        Some(cand) if cand.join("TPC.EXE").exists() => {
            Ok(Some(to_path(py, &cand.to_string_lossy())?))
        }
        _ => Ok(None),
    }
}

/// Installed unit TPUs beside the compiler, if the split units exist.
pub fn compiler_units_dir<'a>(
    py: Python<'a>,
    version: &str,
) -> PyResult<Option<Bound<'a, PyAny>>> {
    let cand = match compiler_cand(py, version)? {
        Some(c) => c,
        None => return Ok(None),
    };
    if !cand.join("TPC.EXE").exists() {
        return Ok(None);
    }
    let mut cands = vec![cand.join("units"), cand.join("UNITS")];
    if let Some(parent) = cand.parent() {
        cands.push(parent.join("UNITS"));
    }
    for path in cands {
        if path.is_dir() {
            return Ok(Some(to_path(py, &path.to_string_lossy())?));
        }
    }
    Ok(None)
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

/// Backend to use: env override, else dosbox when present, else dosemu.
fn emu_flavor(py: Python<'_>) -> PyResult<String> {
    let force = std::env::var("TPDECOMP_EMU")
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    if force == "dosemu" || force == "dosbox" {
        return Ok(force);
    }
    if !force.is_empty() {
        let r = force.into_pyobject(py)?.repr()?.to_string();
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "TPDECOMP_EMU must be dosemu or dosbox, got {}",
            r
        )));
    }
    if dosbox_cmd().is_some() {
        return Ok("dosbox".to_string());
    }
    Ok("dosemu".to_string())
}

/// Run a command headless with a timeout, killing on expiry.
fn run_timed(
    py: Python<'_>,
    cmd: &[String],
    env_extra: &[(&str, &str)],
    stdin_null: bool,
    timeout: Option<i64>,
) -> PyResult<()> {
    use std::process::Stdio;
    let mut command = std::process::Command::new(&cmd[0]);
    command.args(&cmd[1..]).stdout(Stdio::null()).stderr(Stdio::null());
    if stdin_null {
        command.stdin(Stdio::null());
    }
    for (k, v) in env_extra {
        command.env(k, v);
    }
    let mut child = command.spawn().map_err(os_err)?;
    let wait = timeout.map(|t| std::time::Duration::from_secs(t.max(0) as u64));
    let start = std::time::Instant::now();
    loop {
        py.check_signals()?;
        // 0 = still running, 1 = exited, 2 = timed out and killed.
        let step = py
            .detach(|| -> std::io::Result<u8> {
                let slice_end = std::time::Instant::now() + std::time::Duration::from_millis(100);
                loop {
                    match child.try_wait()? {
                        Some(_) => return Ok(1),
                        None => {
                            if wait.is_some_and(|w| start.elapsed() >= w) {
                                child.kill().ok();
                                let _ = child.wait();
                                return Ok(2);
                            }
                            if std::time::Instant::now() >= slice_end {
                                return Ok(0);
                            }
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                    }
                }
            })
            .map_err(os_err)?;
        match step {
            1 => return Ok(()),
            2 => return Err(timeout_expired(py, cmd, timeout.unwrap_or(0))),
            _ => continue,
        }
    }
}

fn run_dosbox(
    py: Python<'_>,
    work: &std::path::Path,
    lines: &[String],
    timeout: Option<i64>,
) -> PyResult<()> {
    let conf = format!(
        "[sdl]\noutput=surface\n[cpu]\ncycles=max\n[autoexec]\nmount c {}\nc:\n{}\nexit\n",
        work.to_string_lossy(),
        lines.join("\n")
    );
    std::fs::write(work.join("run.conf"), conf).map_err(os_err)?;
    let cmd = match dosbox_cmd() {
        Some(c) => c,
        None => {
            return Err(pyo3::exceptions::PyAssertionError::new_err(()));
        }
    };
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
    run_timed(py, &full, &[("SDL_VIDEODRIVER", "dummy")], false, timeout)
}

fn latin1(text: &str) -> PyResult<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    for (i, c) in text.chars().enumerate() {
        let v = c as u32;
        if v > 255 {
            return Err(pyo3::exceptions::PyUnicodeEncodeError::new_err((
                "latin-1",
                text.to_owned(),
                i,
                i + 1,
                "ordinal not in range(256)",
            )));
        }
        out.push(v as u8);
    }
    Ok(out)
}

fn os_err(e: std::io::Error) -> pyo3::PyErr {
    if e.kind() == std::io::ErrorKind::NotFound {
        pyo3::exceptions::PyFileNotFoundError::new_err(e.to_string())
    } else {
        pyo3::exceptions::PyOSError::new_err(e.to_string())
    }
}

fn run_dosemu(
    py: Python<'_>,
    work: &std::path::Path,
    lines: &[String],
    timeout: Option<i64>,
) -> PyResult<()> {
    std::fs::create_dir_all(work.join("local")).map_err(os_err)?;
    let mut bat: Vec<String> = lines.to_vec();
    bat.push("exitemu".to_string());
    let text = bat.join("\r\n") + "\r\n";
    std::fs::write(work.join("BUILD.BAT"), latin1(&text)?).map_err(os_err)?;
    let cmd = match dosemu_cmd() {
        Some(c) => c,
        None => {
            return Err(pyo3::exceptions::PyFileNotFoundError::new_err(
                "dosemu backend selected but dosemu is not installed",
            ));
        }
    };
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
    run_timed(py, &full, &[("TERM", "dumb")], true, timeout)
}

fn run_session(
    py: Python<'_>,
    work: &std::path::Path,
    lines: &[String],
    timeout: Option<i64>,
) -> PyResult<()> {
    let flavor = emu_flavor(py)?;
    if flavor == "dosemu" {
        if dosemu_cmd().is_none() {
            if !std::env::var("TPDECOMP_EMU").unwrap_or_default().trim().is_empty() {
                return Err(pyo3::exceptions::PyFileNotFoundError::new_err(
                    "dosemu backend selected but dosemu is not installed",
                ));
            }
            return Err(pyo3::exceptions::PyFileNotFoundError::new_err(
                "no DOS emulator available (need dosbox-x or dosemu)",
            ));
        }
        run_dosemu(py, work, lines, timeout)
    } else {
        if dosbox_cmd().is_none() {
            return Err(pyo3::exceptions::PyFileNotFoundError::new_err(
                "dosbox backend selected but dosbox-x is not installed",
            ));
        }
        run_dosbox(py, work, lines, timeout)
    }
}

fn find_file(work: &std::path::Path, name: &str, ext: &str) -> PyResult<Option<PathBuf>> {
    let want = format!("{}{}", name, ext).to_uppercase();
    let entries = std::fs::read_dir(work).map_err(os_err)?;
    for entry in entries {
        let entry = entry.map_err(os_err)?;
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
    fn create() -> PyResult<TempWork> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir();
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
                Err(e) => return Err(os_err(e)),
            }
        }
        Err(pyo3::exceptions::PyOSError::new_err(
            "could not create temporary directory",
        ))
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
) -> PyResult<()> {
    for entry in std::fs::read_dir(tp).map_err(os_err)? {
        let from = entry.map_err(os_err)?.path();
        if from.is_file() {
            if let Some(name) = from.file_name() {
                std::fs::copy(&from, work.join(name)).map_err(os_err)?;
            }
        }
    }
    for (filename, contents) in objects.iter() {
        std::fs::write(work.join(filename), contents).map_err(os_err)?;
    }
    for (filename, blob) in extra_units.iter() {
        std::fs::write(work.join(filename), blob).map_err(os_err)?;
    }
    if let Some(units) = units {
        // Path.glob swallows scan errors; mirror that here.
        if let Ok(rd) = std::fs::read_dir(units) {
            for entry in rd.flatten() {
                let from = entry.path();
                if let Some(name) = from.file_name() {
                    if name.to_string_lossy().ends_with(".TPU") {
                        std::fs::copy(&from, work.join(name)).map_err(os_err)?;
                    }
                }
            }
        }
    }
    for (name, src) in sources.iter() {
        let pas = format!("{}.PAS", name);
        std::fs::write(work.join(&pas), latin1(&src.replace("\n", "\r\n"))?).map_err(os_err)?;
        if let Some(ts) = mtimes.get(name) {
            if !ts.is_finite() {
                return Err(pyo3::exceptions::PyOverflowError::new_err(
                    "timestamp out of range for platform time_t",
                ));
            }
            // Python also stamps atime; the work dir is deleted afterwards,
            // so only mtime is observable.
            let mtime = if *ts >= 0.0 {
                std::time::UNIX_EPOCH + std::time::Duration::from_secs_f64(*ts)
            } else {
                std::time::UNIX_EPOCH - std::time::Duration::from_secs_f64(-ts)
            };
            let f = std::fs::File::options()
                .write(true)
                .open(work.join(&pas))
                .map_err(os_err)?;
            f.set_modified(mtime).map_err(os_err)?;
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

pub fn compile_all_rs(
    py: Python<'_>,
    tp: &std::path::Path,
    units: Option<&std::path::Path>,
    sources: &IndexMap<String, String>,
    timeout: Option<i64>,
    objects: &Option<IndexMap<String, Vec<u8>>>,
    mtimes: &HashMap<String, f64>,
    extra_units: &IndexMap<String, Vec<u8>>,
) -> PyResult<IndexMap<String, Vec<u8>>> {
    let tmp = TempWork::create()?;
    let work = &tmp.path;
    let empty = IndexMap::new();
    let objects_map = objects.as_ref().unwrap_or(&empty);
    stage_inputs(work, tp, units, sources, objects_map, extra_units, mtimes)?;
    let gd = if objects.is_some() { " /GD" } else { "" };
    let lines: Vec<String> = sources
        .keys()
        .map(|name| format!("tpc{} {}.PAS > {}.LOG", gd, name, name))
        .collect();
    run_session(py, work, &lines, timeout)?;
    let mut out = IndexMap::new();
    for name in sources.keys() {
        let mut produced = false;
        for ext in [".EXE", ".TPU", ".MAP"] {
            if let Some(p) = find_file(work, name, ext)? {
                out.insert(format!("{}{}", name, ext), std::fs::read(&p).map_err(os_err)?);
                produced = true;
            }
        }
        if !produced {
            if let Some(log) = find_file(work, name, ".LOG")? {
                out.insert(format!("{}.LOG", name), std::fs::read(&log).map_err(os_err)?);
            }
        }
    }
    Ok(out)
}

pub fn compile_make_rs(
    py: Python<'_>,
    tp: &std::path::Path,
    units: Option<&std::path::Path>,
    sources: &IndexMap<String, String>,
    main: &str,
    timeout: Option<i64>,
    objects: &Option<IndexMap<String, Vec<u8>>>,
    mtimes: &HashMap<String, f64>,
) -> PyResult<IndexMap<String, Vec<u8>>> {
    let tmp = TempWork::create()?;
    let work = &tmp.path;
    let empty = IndexMap::new();
    let objects_map = objects.as_ref().unwrap_or(&empty);
    stage_inputs(work, tp, units, sources, objects_map, &empty, mtimes)?;
    let gd = if objects.is_some() { " /GD" } else { "" };
    run_session(
        py,
        work,
        &[format!("tpc /M{} {}.PAS > {}.LOG", gd, main, main)],
        timeout,
    )?;
    let mut out = IndexMap::new();
    for name in sources.keys() {
        if let Some(p) = find_file(work, name, ".TPU")? {
            out.insert(format!("{}.TPU", name), std::fs::read(&p).map_err(os_err)?);
        }
    }
    for ext in [".EXE", ".MAP"] {
        if let Some(p) = find_file(work, main, ext)? {
            out.insert(format!("{}{}", main, ext), std::fs::read(&p).map_err(os_err)?);
        }
    }
    if !out.keys().any(|name| name.ends_with(".EXE")) {
        for entry in std::fs::read_dir(work).map_err(os_err)? {
            let p = entry.map_err(os_err)?.path();
            if let Some(fname) = p.file_name() {
                let fname = fname.to_string_lossy().to_string();
                if log_suffix(&fname) {
                    out.insert(fname.clone(), std::fs::read(&p).map_err(os_err)?);
                }
            }
        }
    }
    Ok(out)
}

pub mod bridge {
    use pyo3::prelude::*;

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
        let tp = std::path::Path::new(tp);
        let units_path;
        let units_ref = match units {
            Some(u) => {
                units_path = std::path::PathBuf::from(u);
                Some(units_path.as_path())
            }
            None => None,
        };
        super::compile_all_rs(py, tp, units_ref, &sources, timeout, &objects, &mtimes, &extra_units)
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
        let tp = std::path::Path::new(tp);
        let units_path;
        let units_ref = match units {
            Some(u) => {
                units_path = std::path::PathBuf::from(u);
                Some(units_path.as_path())
            }
            None => None,
        };
        super::compile_make_rs(
            py, tp, units_ref, &sources, main, timeout, &objects, &mtimes,
        )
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
        if flavor.eq("dosemu")? {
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
                        "no DOS emulator available (need dosbox-x or dosemu)",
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
        if force.eq("dosemu")? || force.eq("dosbox")? {
            return Ok(force.unbind());
        }
        if force.is_truthy()? {
            let msg: String = op
                .call_method1(
                    "mod",
                    (
                        "TPDECOMP_EMU must be dosemu or dosbox, got %r",
                        &force,
                    ),
                )?
                .extract()?;
            return Err(pyo3::exceptions::PyValueError::new_err(msg));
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
