//! Pinned toolchain identities (SHA-256 of extracted compiler files).
//!
//! Twin of `toolchain.py` (that file is deleted; this is the
//! only copy).

#[cfg(feature = "python")]
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use indexmap::IndexMap;
#[cfg(feature = "python")]
use pyo3::prelude::*;
use sha2::{Digest, Sha256};

/// Detect the installed layout relative to the binary, independent of cwd.
pub fn installed_config() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let bin = exe.parent()?;
    if !bin.ends_with("bin") {
        return None;
    }
    let config = bin.parent()?.join("share/tpdecomp/tpdecomp.ini");
    config.is_file().then_some(config)
}

/// Repo root: parent of the directory holding this extension.
///
/// The Python original resolves its own file; the extension
/// shared object ships beside it in every layout, so its
/// `__file__` anchors the same root.
#[cfg(feature = "python")]
pub fn repo_root(py: Python<'_>) -> PyResult<PathBuf> {
    let file: String = py
        .import("tpdecomp.tpdecomp_rs")?
        .getattr("__file__")?
        .extract()?;
    let resolved = PathBuf::from(&file)
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from(file));
    resolved
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.to_path_buf())
        .ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err("extension has no package root")
        })
}

/// Python `int(s, 16)` acceptance (sign, single inner underscores).
fn valid_int_hex(s: &str) -> bool {
    let s = s.strip_prefix(['+', '-']).unwrap_or(s);
    if s.is_empty() {
        return false;
    }
    let mut prev_underscore = true;
    let mut digits = 0;
    for c in s.chars() {
        if c == '_' {
            if prev_underscore {
                return false;
            }
            prev_underscore = true;
        } else if c.is_ascii_hexdigit() {
            prev_underscore = false;
            digits += 1;
        } else {
            return false;
        }
    }
    digits > 0 && !prev_underscore
}

/// Repo-relative path -> SHA-256 hex, from tools/*.sha256.
#[cfg(feature = "python")]
pub fn expected_hashes(py: Python<'_>) -> PyResult<IndexMap<String, String>> {
    Ok(expected_hashes_at(&repo_root(py)?))
}

pub fn expected_hashes_at(root: &Path) -> IndexMap<String, String> {
    let mut expected = IndexMap::new();
    let tools = root.join("tools");
    let entries: Vec<_> = match std::fs::read_dir(&tools) {
        Ok(rd) => rd.filter_map(|e| e.ok().map(|e| e.path())).collect(),
        Err(_) => return expected,
    };
    let mut records: Vec<_> = entries
        .into_iter()
        .filter(|p| p.extension().map(|e| e == "sha256").unwrap_or(false))
        .collect();
    records.sort();
    for record in records {
        let bytes = match std::fs::read(&record) {
            Ok(b) => b,
            Err(_) => continue,
        };
        if !bytes.is_ascii() {
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        for line in text.split(['\n', '\r']) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() != 2 || parts[0].len() != 64 {
                continue;
            }
            if !valid_int_hex(parts[0]) {
                continue;
            }
            expected.insert(parts[1].to_string(), parts[0].to_ascii_lowercase());
        }
    }
    expected
}

#[cfg(feature = "python")]
pub(crate) fn io_error(e: std::io::Error) -> PyErr {
    use std::io::ErrorKind;
    let msg = e.to_string();
    match e.kind() {
        ErrorKind::NotFound => {
            pyo3::exceptions::PyFileNotFoundError::new_err(msg)
        }
        _ => pyo3::exceptions::PyOSError::new_err(msg),
    }
}

/// Installed TP 7.x runtime libraries in stock preference order.
pub fn bundled_tpls_at(root: &Path) -> std::io::Result<IndexMap<String, Vec<u8>>> {
    let mut libraries = IndexMap::new();
    for (version, filename) in [("7.0", "tools/tp70/TURBO.TPL"), ("7.01", "tools/tp701/TURBO.TPL")] {
        let path = root.join(filename);
        if path.is_file() {
            libraries.insert(version.to_owned(), std::fs::read(path)?);
        }
    }
    Ok(libraries)
}

pub struct SystemSymbols {
    pub offsets: std::collections::HashMap<i64, String>,
    pub filename: String,
    pub sha256: String,
}

/// Locate the TP 7.0 System symbol provider in the CLI's reference order.
pub fn system_symbols_at(root: &Path) -> Option<SystemSymbols> {
    use sha2::{Digest, Sha256};
    use crate::tpu_layout::{read_tpu, TpuVersion};

    let override_root = std::env::var_os("TP70_DIR").filter(|path| !path.is_empty()).map(PathBuf::from);
    for directory in override_root.into_iter().chain([root.join("tools/tp70")]) {
        let parent = directory.parent().unwrap_or(Path::new("."));
        let mut candidates = Vec::new();
        for units in [directory.join("units"), directory.join("UNITS"), parent.join("UNITS")] {
            if let Ok(entries) = std::fs::read_dir(units) {
                let found = entries.flatten().find(|entry| entry.file_name().eq_ignore_ascii_case("SYSTEM.TPU"));
                candidates.extend(found.map(|entry| entry.path()));
            }
        }
        candidates.extend([directory.join("TURBO.TPL"), parent.join("TURBO.TPL")]);
        for path in candidates {
            let Ok(bytes) = std::fs::read(&path) else { continue };
            if TpuVersion::from_magic(&bytes) != Some(TpuVersion::Tp70) {
                continue;
            }
            let Ok(unit) = read_tpu(&bytes, TpuVersion::Tp70) else { continue };
            if unit.code.name.eq_ignore_ascii_case("System") {
                return Some(SystemSymbols {
                    offsets: unit.code_symbols.public_offsets.into_iter().collect(),
                    filename: path.file_name()?.to_string_lossy().into_owned(),
                    sha256: format!("{:x}", Sha256::digest(&bytes)),
                });
            }
        }
    }
    crate::stock_catalog::system_symbols()
}

/// Runtime libraries and standalone units scanned in provider order.
pub const STOCK_FILENAMES: [&str; 4] = ["TURBO.TPL", "TPP.TPL", "TPW.TPL", "MATH.TPU"];

/// Stock-unit providers in lookup order, including the alternate RTL.
pub fn stock_roots_at(root: &Path) -> Vec<(PathBuf, &'static str)> {
    let mut roots: Vec<_> = [
        ("TP70_DIR", "tp70", "7.0"),
        ("TP701_DIR", "tp701", "7.01"),
        ("TP55_DIR", "tp55", "5.5"),
    ].into_iter().map(|(variable, directory, version)| {
        let path = std::env::var_os(variable).filter(|entry| !entry.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| root.join("tools").join(directory));
        (path, version)
    }).collect();
    roots.push((root.join("tools/bpo701.all/Addons/BPL70N16"), "BPL70N16"));
    roots
}

/// Load the first successfully decoded stock unit in provider order.
pub fn find_stock_tpu_at(
    root: &Path, name: &str,
) -> Option<(crate::tpu_layout::TpuVersion, crate::tpu_layout::ParsedTpu)> {
    use crate::tpu_layout::{read_tpu, unit_offsets, TpuVersion};

    let wanted = name.to_lowercase();
    for (provider, _) in stock_roots_at(root) {
        for filename in STOCK_FILENAMES {
            let Ok(data) = std::fs::read(provider.join(filename)) else {
                continue;
            };
            for offset in unit_offsets(&data) {
                let bytes = &data[offset..];
                let Some(version) = TpuVersion::from_magic(bytes) else {
                    continue;
                };
                if let Ok(unit) = read_tpu(bytes, version) {
                    if unit.code.name.to_lowercase() == wanted {
                        return Some((version, unit));
                    }
                }
            }
        }
    }
    None
}

/// SHA-256 hex of a file's bytes.
#[cfg(feature = "python")]
pub fn file_sha(path: &str) -> PyResult<String> {
    file_sha_at(Path::new(path)).map_err(io_error)
}

pub fn file_sha_at(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut digest = Sha256::new();
    let mut buf = [0u8; 65536];
    use std::io::Read;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        digest.update(&buf[..n]);
    }
    Ok(format!("{:x}", digest.finalize()))
}

fn path_key(root: &Path, path: &Path) -> String {
    let absolute = path.to_path_buf();
    let resolved = absolute.canonicalize().unwrap_or(absolute);
    resolved.strip_prefix(root)
        .map(|rel| rel.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| path.to_string_lossy().into_owned())
}

/// True on match, false on mismatch, and None for an unrecorded file.
pub fn verify_file_at(
    root: &Path, path: &Path, expected: &IndexMap<String, String>,
) -> Option<bool> {
    let key = path_key(root, path);
    let want = expected.get(&key).or_else(|| expected.get(path.to_string_lossy().as_ref()))?;
    Some(file_sha_at(path).is_ok_and(|digest| digest == *want))
}

/// True on match, False on mismatch, None when not recorded.
#[cfg(feature = "python")]
pub fn verify_file(
    py: Python<'_>,
    path: &str,
    expected: HashMap<String, String>,
) -> Option<bool> {
    let key = repo_root(py).map(|root| path_key(&root, Path::new(path)))
        .unwrap_or_else(|_| path.to_owned());
    let want = expected.get(&key).or_else(|| expected.get(path))?;
    match file_sha_at(Path::new(path)) {
        Ok(digest) => Some(digest == *want),
        Err(_) => Some(false),
    }
}

/// Raise ValueError when a recorded toolchain file mismatches.
#[cfg(feature = "python")]
pub fn check_recorded(py: Python<'_>, path: &str) -> PyResult<()> {
    if verify_file(py, path, expected_hashes(py)?.into_iter().collect()) == Some(false) {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "toolchain file {} does not match its recorded SHA (re-run the extractor in tools/ or update tools/*.sha256)",
            path
        )));
    }
    Ok(())
}

#[cfg(feature = "python")]
pub mod bridge {
    use pyo3::prelude::*;

    /// `toolchain.repo_root` twin.
    ///
    /// Repository root above the package.
    #[pyfunction(name = "repo_root")]
    fn repo_root_twin(py: Python<'_>) -> PyResult<Py<PyAny>> {
        let path_cls =
            py.import("pathlib")?.getattr("Path")?;
        let here = py
            .import("tpdecomp.toolchain")?
            .getattr("__file__")?;
        Ok(path_cls
            .call1((here,))?
            .call_method0("resolve")?
            .getattr("parent")?
            .getattr("parent")?
            .unbind())
    }


    fn path_str(path: &Bound<PyAny>) -> PyResult<String> {
        path.str()?.to_str().map(|s| s.to_string())
    }

    #[pyfunction]
    fn expected_hashes(py: Python<'_>) -> PyResult<indexmap::IndexMap<String, String>> {
        super::expected_hashes(py)
    }

    #[pyfunction]
    fn file_sha(path: &Bound<PyAny>) -> PyResult<String> {
        super::file_sha(&path_str(path)?)
    }

    #[pyfunction]
    fn verify_file(
        py: Python<'_>,
        path: &Bound<PyAny>,
        expected: std::collections::HashMap<String, String>,
    ) -> PyResult<Option<bool>> {
        Ok(super::verify_file(py, &path_str(path)?, expected))
    }

    #[pyfunction]
    fn check_recorded(py: Python<'_>, path: &Bound<PyAny>) -> PyResult<()> {
        super::check_recorded(py, &path_str(path)?)
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(expected_hashes, m)?)?;
        m.add_function(wrap_pyfunction!(file_sha, m)?)?;
        m.add_function(wrap_pyfunction!(verify_file, m)?)?;
        m.add_function(wrap_pyfunction!(check_recorded, m)?)?;
        m.add_function(wrap_pyfunction!(repo_root_twin, m)?)?;
        Ok(())
    }
}
