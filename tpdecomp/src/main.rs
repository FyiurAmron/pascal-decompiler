use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use tpdecomp_rs::artifact;
use tpdecomp_rs::tpu_layout::{read_tpu, split_library, TpuVersion};
use tpdecomp_rs::tpu_source::{reconstruct_tpu as reconstruct_unit, sibling_units};

const USAGE: &str = "usage: tpdecomp --detect INPUT\n       tpdecomp --extract-tpl INPUT --project-dir DIR [-v]\n       tpdecomp INPUT.TPU [--no-solve] [-o OUTPUT | -p DIR]\n       tpdecomp INPUT.EXE --only-main [-o OUTPUT]\n       tpdecomp INPUT.EXE --project-dir DIR [--no-ledger]";

fn write_source(source: &str, output: Option<&Path>) -> Result<(), String> {
    if let Some(path) = output {
        let bytes = source.chars().map(|character| {
            u8::try_from(u32::from(character)).map_err(|_| "source contains a non-Latin-1 character")
        }).collect::<Result<Vec<_>, _>>()?;
        std::fs::write(path, bytes).map_err(|error| format!("{}: {error}", path.display()))?;
    } else {
        print!("{source}");
    }
    Ok(())
}

fn project_root() -> Result<PathBuf, String> {
    let current = std::env::current_dir().map_err(|error| error.to_string())?;
    let executable = std::env::current_exe().ok();
    Ok(current.ancestors().chain(executable.as_deref().into_iter().flat_map(Path::ancestors))
        .find(|directory| directory.join("tools").is_dir()).unwrap_or(&current).to_path_buf())
}

fn write_exe_bundle(data: &[u8], path: &Path, directory: &Path, no_ledger: bool) -> Result<(), String> {
    use std::io::IsTerminal;

    use sha2::{Digest, Sha256};
    use tpdecomp_rs::bundle_link::{verify_reconstruction, BundleToolchain};
    use tpdecomp_rs::emu::{compiler_units_at, verified_compiler_at};
    use tpdecomp_rs::exe_bundle::{main_program_file, reconstruct_exe_bundle, reconstruct_exe_bundle_with_policy};

    let root = project_root()?;
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(&root);
    let compiler = if no_ledger {
        None
    } else {
        artifact::detect_exe_build(data).into_iter()
            .chain(["7.01", "7.0"]).find_map(|version| {
                verified_compiler_at(&root, version).ok().map(|compiler| (version, compiler))
            })
    };
    let (files, exact) = if let Some((version, compiler)) = compiler {
        let units = compiler_units_at(&compiler);
        let work_root = root.join("build/tmp");
        std::fs::create_dir_all(&work_root).map_err(|error| format!("{}: {error}", work_root.display()))?;
        let toolchain = BundleToolchain {
            compiler: &compiler, units: units.as_deref(), work_root: &work_root, timeout: Some(600),
        };
        let result = verify_reconstruction(data, &main_program_file(path), &toolchain, 8,
            |unsafe_units, rejected, _| {
                reconstruct_exe_bundle_with_policy(data, path, &root, symbols.as_ref(), Some(rejected), unsafe_units)
            },
        )?;
        if result.report.rounds > 1 || !result.report.verified {
            eprintln!("verify: {} rounds; {}", result.report.rounds, result.report.escalated.join(", "));
        }
        match result.outcome {
            Ok(verified) => {
                let diffs: i64 = verified.verification.rows.iter().filter_map(|row| row.content_diffs).sum();
                eprintln!("ledger (linked with {version}): {} files, {diffs} diffs", verified.verification.rows.len());
                (verified.files, verified.verification.byte_exact)
            }
            Err(failure) => {
                eprintln!("ledger skipped: {}", failure.error);
                (failure.files, false)
            }
        }
    } else {
        if !no_ledger {
            eprintln!("ledger skipped: no Turbo Pascal toolchain or DOSBox-X");
        }
        (reconstruct_exe_bundle(data, path, &root, symbols.as_ref())?, false)
    };
    std::fs::create_dir_all(directory).map_err(|error| format!("{}: {error}", directory.display()))?;
    for (name, bytes) in files.sources.iter().map(|(name, contents)| (name, contents.as_bytes()))
        .chain(files.binaries.iter().map(|(name, contents)| (name, contents.as_slice())))
    {
        let output = directory.join(name);
        std::fs::write(&output, bytes).map_err(|error| format!("{}: {error}", output.display()))?;
    }
    if let Some(source) = files.sources.get(tpdecomp_rs::system_recovery::SYSTEM_LINK_FILE)
        .filter(|_| files.binaries.contains_key("SYSTEM.TPU"))
    {
        let marker = tpdecomp_rs::ledger::system_layout_marker(source);
        if std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none()
            && std::env::var_os("TERM").is_none_or(|term| term != "dumb")
        {
            eprintln!("\x1b[38;2;0;255;255mSYSTEM.TPU {marker}\x1b[0m");
        } else {
            eprintln!("SYSTEM.TPU {marker}");
        }
    }
    let record = directory.join("byte-perfect.txt");
    if exact {
        let sha = format!("{:x}", Sha256::digest(data));
        std::fs::write(&record, format!("SHA256 EXE source: {sha}\nSHA256 EXE decomp: {sha}\n"))
            .map_err(|error| format!("{}: {error}", record.display()))?;
        eprintln!("Decompiled byte-perfect.");
    } else if std::fs::read_to_string(&record).is_ok_and(|text| {
        text.starts_with("SHA256 EXE source: ") && text.contains("\nSHA256 EXE decomp: ")
    }) {
        std::fs::remove_file(&record).map_err(|error| format!("{}: {error}", record.display()))?;
    }
    Ok(())
}

fn reconstruct_input(args: &[OsString]) -> Result<(), String> {
    let (mut input, mut output, mut project) = (None, None, None);
    let mut no_solve = false;
    let mut no_ledger = false;
    let mut verbose = false;
    let mut only_main = false;
    let (mut yes, mut no) = (false, false);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-m" | "--only-main") => only_main = true,
            Some("--no-solve") => no_solve = true,
            Some("--no-ledger") => no_ledger = true,
            Some("-y" | "--yes") => yes = true,
            Some("-n" | "--no") => no = true,
            Some("-v" | "--verbose") => verbose = true,
            Some("-o" | "--output") if output.is_none() =>
                output = Some(Path::new(args.next().ok_or(USAGE)?).to_path_buf()),
            Some("-p" | "--project-dir") if project.is_none() =>
                project = Some(Path::new(args.next().ok_or(USAGE)?)),
            _ if input.is_none() && !arg.as_encoded_bytes().starts_with(b"-") => input = Some(arg),
            _ => return Err(USAGE.into()),
        }
    }
    if output.is_some() && project.is_some() {
        return Err("--output and --project-dir cannot be combined".into());
    }
    if yes && no {
        return Err("--yes and --no cannot be combined".into());
    }
    let path = Path::new(input.ok_or(USAGE)?);
    let data = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if let Some(info) = artifact::detect_default(&data).filter(|info| info.kind == "exe") {
        if let Some(directory) = project {
            if only_main {
                return Err("--only-main and --project-dir cannot be combined".into());
            }
            if info.version.as_deref() != Some("7.0") {
                return Err("multi-segment project bundles currently require TP 7.0".into());
            }
            return write_exe_bundle(&data, path, directory, no_ledger);
        }
        if !(only_main || output.is_some()) {
            return Err("EXE input requires --project-dir or --only-main".into());
        }
        let source = match info.version.as_deref() {
            Some("5.5") => tpdecomp_rs::main_text::reconstruct_main_55(&data, path, true),
            Some("7.0") => {
                let root = project_root()?;
                let symbols = tpdecomp_rs::toolchain::system_symbols_at(&root);
                tpdecomp_rs::main_text::reconstruct_main_70_with_symbols(&data, path, true, symbols.as_ref())
                    .or_else(|_| {
                        let mut bundle = tpdecomp_rs::exe_bundle::reconstruct_exe_bundle(&data, path, &root, symbols.as_ref())?;
                        bundle.sources.shift_remove(&tpdecomp_rs::exe_bundle::main_program_file(path))
                            .ok_or_else(|| "bundle has no main program source".into())
                    })
            }
            _ => Err(format!("unsupported/unknown Turbo Pascal version: {}", info.detail)),
        }?;
        return write_source(&source, output.as_deref());
    }
    let version = TpuVersion::from_magic(&data).ok_or("not a supported TPU input")?;
    if let Some(directory) = project {
        let unit = read_tpu(&data, version).map_err(|error| error.to_string())?;
        let name = if unit.code.name.is_empty() {
            path.file_stem().unwrap_or_default().to_string_lossy().into_owned()
        } else {
            unit.code.name
        };
        if !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_') {
            return Err("invalid unit name".into());
        }
        std::fs::create_dir_all(directory).map_err(|error| format!("{}: {error}", directory.display()))?;
        output = Some(directory.join(format!("{name}.PAS")));
    }
    let (siblings, skipped) = sibling_units(path);
    for (name, reason) in skipped {
        eprintln!("tpdecomp: skipping sibling {name}: {reason}");
    }
    let root = project_root()?;
    let work = root.join("build/tmp");
    let plain = || reconstruct_unit(&root, &data, path, &siblings, &Default::default());
    let source = if no_solve || version == TpuVersion::Tp55 {
        plain()?
    } else {
        if verbose {
            eprintln!("reconstruct: recovering TPU checksums");
        }
        match tpdecomp_rs::tpu_solve::reconstruct_solved(
            &root, &work, &data, path, &siblings, Duration::from_secs(120),
        ) {
            Ok(source) => source,
            Err(tpdecomp_rs::tpu_solve::SolveError::Budget) => plain()?,
            Err(error) => return Err(error.to_string()),
        }
    };
    let objects = tpdecomp_rs::tpu_objects::unit_objects(&data);
    if let Some(output) = output.as_deref() {
        let directory = output.parent().unwrap_or(Path::new("."));
        for name in objects.keys() {
            if name.contains(['/', '\\']) || Path::new(name).file_name().is_none_or(|file| file != OsStr::new(name)) {
                return Err(format!("invalid object filename: {name}"));
            }
        }
        write_source(&source, Some(output))?;
        for (name, bytes) in &objects {
            let sidecar = directory.join(name);
            std::fs::write(&sidecar, bytes).map_err(|error| format!("{}: {error}", sidecar.display()))?;
        }
    } else {
        write_source(&source, None)?;
    }
    let rebuilt = tpdecomp_rs::tpu_verify::verify_unit_rebuild(&root, &work, &data, path, &source, objects)
        .map_err(|error| error.to_string())?;
    match rebuilt.fresh {
        Some(bytes) if bytes == data => eprintln!("TPU verification: byte-perfect (TPC {})", rebuilt.version.unwrap_or("?")),
        Some(_) => eprintln!("TPU verification: rebuilt TPU differs (TPC {})", rebuilt.version.unwrap_or("?")),
        None => eprintln!("TPU verification skipped: {}", rebuilt.note.unwrap_or_default()),
    }
    Ok(())
}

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
        _ => return reconstruct_input(&args),
    };
    let data = std::fs::read(input)
        .map_err(|err| format!("{}: {err}", input.to_string_lossy()))?;
    let artifact = artifact::detect_default(&data)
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
