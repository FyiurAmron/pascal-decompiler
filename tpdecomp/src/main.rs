use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use tpdecomp_rs::artifact;
use tpdecomp_rs::tpu_layout::{read_tpu, split_library, TpuVersion};
use tpdecomp_rs::tpu_source::{reconstruct_tpu as reconstruct_unit, sibling_units};

const USAGE: &str = "usage: tpdecomp --detect INPUT\n       tpdecomp --extract-tpl INPUT --project-dir DIR [-v]\n       tpdecomp INPUT.TPU [--no-solve] [-o OUTPUT | -p DIR]";

fn reconstruct_tpu(args: &[OsString]) -> Result<(), String> {
    let (mut input, mut output, mut project) = (None, None, None);
    let mut no_solve = false;
    let mut verbose = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--only-main") => {}
            Some("--no-solve") => no_solve = true,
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
    let path = Path::new(input.ok_or(USAGE)?);
    let data = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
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
    let current = std::env::current_dir().map_err(|error| error.to_string())?;
    let executable = std::env::current_exe().ok();
    let root = current.ancestors().chain(executable.as_deref().into_iter().flat_map(Path::ancestors))
        .find(|directory| directory.join("tools").is_dir()).unwrap_or(&current);
    let work = root.join("build/tmp");
    let plain = || reconstruct_unit(root, &data, path, &siblings, &Default::default());
    let source = if no_solve || version == TpuVersion::Tp55 {
        plain()?
    } else {
        if verbose {
            eprintln!("reconstruct: recovering TPU checksums");
        }
        match tpdecomp_rs::tpu_solve::reconstruct_solved(
            root, &work, &data, path, &siblings, Duration::from_secs(120),
        ) {
            Ok(source) => source,
            Err(tpdecomp_rs::tpu_solve::SolveError::Budget) => plain()?,
            Err(error) => return Err(error.to_string()),
        }
    };
    let objects = tpdecomp_rs::tpu_objects::unit_objects(&data);
    if let Some(output) = output {
        let directory = output.parent().unwrap_or(Path::new("."));
        for name in objects.keys() {
            if name.contains(['/', '\\']) || Path::new(name).file_name().is_none_or(|file| file != OsStr::new(name)) {
                return Err(format!("invalid object filename: {name}"));
            }
        }
        let bytes = source.chars().map(|character| {
            u8::try_from(u32::from(character)).map_err(|_| "source contains a non-Latin-1 character")
        }).collect::<Result<Vec<_>, _>>()?;
        std::fs::write(&output, bytes).map_err(|error| format!("{}: {error}", output.display()))?;
        for (name, bytes) in &objects {
            let sidecar = directory.join(name);
            std::fs::write(&sidecar, bytes).map_err(|error| format!("{}: {error}", sidecar.display()))?;
        }
    } else {
        print!("{source}");
    }
    let rebuilt = tpdecomp_rs::tpu_verify::verify_unit_rebuild(root, &work, &data, path, &source, objects)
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
        _ => return reconstruct_tpu(&args),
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
