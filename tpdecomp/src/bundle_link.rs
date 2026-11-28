//! Link prepared Pascal sources and retain the compiler's EXE, MAP, and TPU outputs.

use std::collections::HashSet;

use indexmap::IndexMap;

use crate::emu::{compile_all, compile_make, CompileError, CompilerBuild};
use crate::ledger::{build_ledger, LedgerFile, LedgerRow};

pub struct LinkedBundle {
    pub executable: Vec<u8>,
    pub map: Vec<u8>,
    pub minted_tpus: IndexMap<String, Vec<u8>>,
}

pub struct BundleVerification {
    pub byte_exact: bool,
    pub rows: Vec<LedgerRow>,
}

impl LinkedBundle {
    /// Compare the complete image and report relocation-aware per-segment differences.
    pub fn verify(
        &self, original: &[u8], bundle: &IndexMap<String, LedgerFile>,
    ) -> Result<BundleVerification, String> {
        let original_mz = crate::mz::parse_mz_bytes(original)
            .map_err(|error| format!("invalid original EXE: {error:?}"))?;
        let linked_mz = crate::mz::parse_mz_bytes(&self.executable)
            .map_err(|error| format!("invalid linked EXE: {error:?}"))?;
        let map_text: String = self.map.iter().copied().map(char::from).collect();
        let map = crate::mapfile::parse_map_text(&map_text)
            .map_err(|error| format!("invalid linker MAP: {error}"))?;
        let rows = build_ledger(&original_mz, &linked_mz, bundle, map.segments, map.empty)
            .map_err(|paragraph| format!("MAP has no name for paragraph ${paragraph:04X}"))?;
        Ok(BundleVerification { byte_exact: original == self.executable, rows })
    }
}

#[derive(Debug)]
pub enum LinkError {
    Compiler(CompileError),
    NoExecutable(String),
    NoMap,
}

impl std::fmt::Display for LinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Compiler(error) => error.fmt(f),
            Self::NoExecutable(log) if !log.is_empty() => f.write_str(log),
            Self::NoExecutable(_) => f.write_str("link produced no EXE"),
            Self::NoMap => f.write_str("link produced no MAP"),
        }
    }
}

impl std::error::Error for LinkError {}

impl From<CompileError> for LinkError {
    fn from(error: CompileError) -> Self {
        Self::Compiler(error)
    }
}

/// Link one prepared project. TPU metadata uses source stems, without extensions.
pub fn link_bundle(
    build: &CompilerBuild<'_>,
    main: &str,
    patch_units: &HashSet<String>,
    init_entries: &IndexMap<String, String>,
) -> Result<LinkedBundle, LinkError> {
    let empty = IndexMap::new();
    let objects = build.objects.unwrap_or(&empty);
    let build = CompilerBuild { objects: Some(objects), ..*build };
    let mut outputs = compile_make(&build, main)?;
    let exe_name = format!("{main}.EXE");
    let map_name = format!("{main}.MAP");
    let mut executable = outputs.shift_remove(&exe_name).ok_or_else(|| {
        let log = outputs.iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(&format!("{main}.LOG")))
            .map(|(_, bytes)| bytes.iter().copied().map(char::from).collect::<String>())
            .unwrap_or_default();
        let errors = log.lines().map(str::trim)
            .filter(|line| line.contains("Error") || line.contains("Fatal"))
            .take(3).collect::<Vec<_>>().join("; ");
        LinkError::NoExecutable(errors)
    })?;
    let mut map = outputs.shift_remove(&map_name).ok_or(LinkError::NoMap)?;
    let repointed: IndexMap<_, _> = init_entries.iter().filter_map(|(stem, procedure)| {
        let name = format!("{stem}.TPU");
        let original = outputs.get(&name)?;
        let patched = crate::tpu_layout::repoint_init(original, procedure)?;
        (patched != *original).then_some((name, patched))
    }).collect();
    let mut minted_tpus: IndexMap<_, _> = outputs.iter().filter_map(|(filename, bytes)| {
        let stem = filename.strip_suffix(".TPU")?;
        patch_units.contains(stem).then(|| (filename.clone(), bytes.clone()))
    }).collect();
    if !repointed.is_empty() {
        let mut relink_objects = objects.clone();
        relink_objects.extend(outputs.into_iter()
            .filter(|(name, _)| name.ends_with(".TPU"))
            .map(|(name, contents)| (name.to_uppercase(), contents)));
        relink_objects.extend(repointed.iter().map(|(name, contents)| (name.to_uppercase(), contents.clone())));
        let text = build.sources.get(main).ok_or_else(|| LinkError::NoExecutable(String::new()))?;
        let sources = [(main.to_owned(), text.clone())].into_iter().collect();
        let relink = CompilerBuild { objects: Some(&relink_objects), sources: &sources, ..build };
        let second = compile_all(&relink, &empty);
        match second {
            Ok(mut files) => {
                if let (Some(new_exe), Some(new_map)) = (
                    files.shift_remove(&exe_name), files.shift_remove(&map_name),
                ) {
                    executable = new_exe;
                    map = new_map;
                    minted_tpus.extend(repointed);
                }
            }
            Err(CompileError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(LinkedBundle { executable, map, minted_tpus })
}
