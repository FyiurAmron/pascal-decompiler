use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::ExitCode;

use tpdecomp_rs::artifact;
use tpdecomp_rs::tpu_layout::split_library;

const USAGE: &str = "usage: tpdecomp --detect INPUT\n       tpdecomp --extract-tpl INPUT --project-dir DIR [-v]";

fn extract(args: &[OsString]) -> Result<(), String> {
    let mut input = None;
    let mut directory = None;
    let mut verbose = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-e" | "--extract-tpl") => {}
            Some("-v" | "--verbose") => verbose = true,
            Some("-p" | "--project-dir") if directory.is_none() => {
                directory = Some(args.next().ok_or(USAGE)?);
            }
            _ if input.is_none() && !arg.as_encoded_bytes().starts_with(b"-") => {
                input = Some(arg);
            }
            _ => return Err(USAGE.into()),
        }
    }
    let input = Path::new(input.ok_or(USAGE)?);
    let directory = Path::new(directory.ok_or("--extract-tpl requires --project-dir DIR")?);
    let data = std::fs::read(input).map_err(|err| format!("{}: {err}", input.display()))?;
    let units = split_library(&data)?;
    std::fs::create_dir_all(directory)
        .map_err(|err| format!("{}: {err}", directory.display()))?;
    let mut seen = HashSet::new();
    for unit in units {
        let filename = format!("{}.TPU", unit.name.to_uppercase());
        if !seen.insert(filename.clone()) {
            return Err(format!("duplicate unit {} in library", unit.name));
        }
        let path = directory.join(&filename);
        std::fs::write(&path, unit.bytes).map_err(|err| format!("{}: {err}", path.display()))?;
        print!("{filename}: offset {:#x}, {} bytes", unit.offset, unit.bytes.len());
        if verbose {
            print!(", {} entries, {} code blocks", unit.entries, unit.blocks);
        }
        println!();
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.iter().any(|arg| arg == "-e" || arg == "--extract-tpl") {
        return extract(&args);
    }
    let input = match args.as_slice() {
        [flag, input] | [input, flag]
            if flag == OsStr::new("--detect") || flag == OsStr::new("-d") => input,
        [flag] if flag == OsStr::new("--help") || flag == OsStr::new("-h") => {
            println!("{USAGE}");
            return Ok(());
        }
        _ => return Err(USAGE.into()),
    };
    let data = std::fs::read(input)
        .map_err(|err| format!("{}: {err}", input.to_string_lossy()))?;
    let artifact = artifact::detect(
        &data,
        &[(b"Portions Copyright (c) 1983,92 Borland".to_vec(), "7.0".into())],
        b"Runtime error ",
        &[(b'Q', "7.0".into(), true), (b'6', "5.5".into(), true)],
    )
    .ok_or("neither an MZ executable nor a TPU file")?;
    println!(
        "{} version={} verified={} ({})",
        artifact.kind,
        artifact.version.as_deref().unwrap_or("None"),
        if artifact.verified { "True" } else { "False" },
        artifact.detail,
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("tpdecomp: {err}");
            ExitCode::from(2)
        }
    }
}
