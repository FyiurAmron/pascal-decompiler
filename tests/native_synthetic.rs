#![cfg(not(feature = "python"))]
//! Reconstruct every program in `corpus/synthetic` without a compiler.
//! Pure Python handles all of them, so a declined input is a regression.

use std::fs;
use std::path::{Path, PathBuf};

use tpdecomp_rs::exe_bundle::{reconstruct_exe_bundle_without_ledger, reconstruct_exe_main};

fn programs() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus/synthetic");
    let mut pending = vec![root];
    let mut found = Vec::new();
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|extension| extension == "EXE") {
                found.push(path);
            }
        }
    }
    found.sort();
    assert_eq!(found.len(), 143);
    found
}

fn check(reconstruct: impl Fn(&[u8], &Path) -> Result<(), String>) {
    let failures: Vec<_> = programs().iter().filter_map(|path| {
        let error = reconstruct(&fs::read(path).unwrap(), path).err()?;
        Some(format!("{}: {error}", path.display()))
    }).collect();
    assert!(failures.is_empty(), "{} failed:\n{}", failures.len(), failures.join("\n"));
}

#[test]
fn synthetic_projects_reconstruct() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(root);
    check(|raw, path| {
        let bundle = reconstruct_exe_bundle_without_ledger(raw, path, root, symbols.as_ref())?;
        let Some(object) = bundle.binaries.get("TPDPFX.OBJ") else { return Ok(()) };
        // Library units are only documented by an unlinked `_` file. TPC
        // reports Error 46 if the object names a base public from one.
        for (file, source) in &bundle.sources {
            let Some(paragraph) = file.strip_prefix("_TPD").and_then(|name| name.strip_suffix(".PAS")) else { continue };
            let public = format!("TPDR{paragraph}");
            let linked = bundle.sources.iter().any(|(other, source)| {
                !other.starts_with('_') && source.contains(&format!("procedure {public};"))
            });
            if source.contains(&public) && !linked && object.windows(public.len()).any(|name| name == public.as_bytes()) {
                return Err(format!("TPDPFX.OBJ needs {public}, which no linked unit declares"));
            }
        }
        Ok(())
    });
}

#[test]
fn synthetic_main_programs_reconstruct() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(root);
    check(|raw, path| {
        let source = reconstruct_exe_main(raw, path, root, symbols.as_ref(), &mut |_| {})?;
        // A lone source file cannot refer to an object it does not carry.
        if source.contains("TPDPFX") {
            return Err("main program needs TPDPFX.OBJ".into());
        }
        Ok(())
    });
}
