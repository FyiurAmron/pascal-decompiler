//! Pinned toolchain identities (SHA-256 of extracted compiler files).
//!
//! Twin of `toolchain.py` (that file is deleted; this is the
//! only copy).

use std::collections::HashMap;
use std::path::PathBuf;

use indexmap::IndexMap;
use pyo3::prelude::*;
use sha2::{Digest, Sha256};

/// Repo root: parent of the directory holding this extension.
///
/// The Python original resolves its own file; the extension
/// shared object ships beside it in every layout, so its
/// `__file__` anchors the same root.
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
pub fn expected_hashes(py: Python<'_>) -> PyResult<IndexMap<String, String>> {
    let mut expected = IndexMap::new();
    let tools = repo_root(py)?.join("tools");
    let entries: Vec<PathBuf> = match std::fs::read_dir(&tools) {
        Ok(rd) => rd.filter_map(|e| e.ok().map(|e| e.path())).collect(),
        Err(_) => return Ok(expected),
    };
    let mut records: Vec<PathBuf> = entries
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
    Ok(expected)
}

fn io_error(e: std::io::Error) -> PyErr {
    use std::io::ErrorKind;
    let msg = e.to_string();
    match e.kind() {
        ErrorKind::NotFound => {
            pyo3::exceptions::PyFileNotFoundError::new_err(msg)
        }
        _ => pyo3::exceptions::PyOSError::new_err(msg),
    }
}

/// SHA-256 hex of a file's bytes.
pub fn file_sha(path: &str) -> PyResult<String> {
    let mut file = std::fs::File::open(path).map_err(io_error)?;
    let mut digest = Sha256::new();
    let mut buf = [0u8; 65536];
    use std::io::Read;
    loop {
        let n = file.read(&mut buf).map_err(io_error)?;
        if n == 0 {
            break;
        }
        digest.update(&buf[..n]);
    }
    Ok(format!("{:x}", digest.finalize()))
}

fn path_key(py: Python<'_>, path: &str) -> String {
    let absolute = PathBuf::from(path);
    let resolved = absolute.canonicalize().unwrap_or(absolute);
    match repo_root(py) {
        Ok(root) => match resolved.strip_prefix(&root) {
            Ok(rel) => rel.to_string_lossy().replace('\\', "/"),
            Err(_) => path.to_string(),
        },
        Err(_) => path.to_string(),
    }
}

/// True on match, False on mismatch, None when not recorded.
pub fn verify_file(
    py: Python<'_>,
    path: &str,
    expected: HashMap<String, String>,
) -> Option<bool> {
    let key = path_key(py, path);
    let want = expected.get(&key).or_else(|| expected.get(path))?;
    match file_sha(path) {
        Ok(digest) => Some(digest == *want),
        Err(_) => Some(false),
    }
}

/// Raise ValueError when a recorded toolchain file mismatches.
pub fn check_recorded(py: Python<'_>, path: &str) -> PyResult<()> {
    if verify_file(py, path, expected_hashes(py)?.into_iter().collect()) == Some(false) {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "toolchain file {} does not match its recorded SHA (re-run the extractor in tools/ or update tools/*.sha256)",
            path
        )));
    }
    Ok(())
}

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
