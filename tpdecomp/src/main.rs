use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use tpdecomp_rs::{artifact, config, report};
use tpdecomp_rs::tpu_layout::{read_tpu, split_library, TpuVersion};
use tpdecomp_rs::tpu_source::{reconstruct_tpu_with_config, sibling_units};

const USAGE: &str = "usage: tpdecomp --detect INPUT\n       tpdecomp --extract-tpl INPUT --project-dir DIR [-v]\n       tpdecomp INPUT.TPU [--no-solve] [-o OUTPUT | -p DIR]\n       tpdecomp INPUT.EXE --only-main [-o OUTPUT]\n       tpdecomp INPUT.EXE --project-dir DIR [--no-ledger]";

fn source_bytes(source: &str) -> Result<Vec<u8>, String> {
    source.chars().map(|character| {
        u8::try_from(u32::from(character)).map_err(|_| "source contains a non-Latin-1 character".to_owned())
    }).collect()
}

fn write_source(source: &str, output: Option<&Path>) -> Result<(), String> {
    if let Some(path) = output {
        let bytes = source_bytes(source)?;
        std::fs::write(path, bytes).map_err(|error| format!("{}: {error}", path.display()))?;
    } else {
        print!("{source}");
    }
    Ok(())
}

fn project_root() -> Result<PathBuf, String> {
    let current = std::env::current_dir().map_err(|error| error.to_string())?;
    let executable = std::env::current_exe().ok();
    let built_in = Path::new(env!("CARGO_MANIFEST_DIR"));
    Ok(executable.as_deref().into_iter().flat_map(Path::ancestors)
        .chain(std::iter::once(built_in)).chain(current.ancestors())
        .find(|directory| directory.join("tools").is_dir() &&
            (directory.join("tpdecomp.ini").is_file() || directory.join("tpdecomp/src/lib.rs").is_file()))
        .unwrap_or(&current).to_path_buf())
}

fn terminal_color() -> bool {
    std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none()
        && std::env::var_os("TERM").is_none_or(|term| term != "dumb")
}

fn start_report(path: &Path) -> Instant {
    let filename = path.file_name().unwrap_or(path.as_os_str()).to_string_lossy();
    eprintln!("{}", report::banner(&filename, terminal_color()));
    Instant::now()
}

fn source_report(source: &str, output: Option<&Path>, start: Instant, verbose: bool) {
    let color = terminal_color();
    if verbose {
        let step = format!("[{:>6.1}s] emit: {} PAS lines", start.elapsed().as_secs_f64(), source.lines().count());
        eprintln!("{}", if color { report::color_verbose(&step) } else { step });
    } else {
        eprintln!("{}", if color { report::progress_dot(0) } else { ".".into() });
    }
    let filename = output.map_or_else(|| "<stdout>".into(), Path::to_string_lossy);
    eprint!("{}", report::unit_ratio(&filename, source, false, color));
}

fn remove_exact_record(directory: &Path) -> Result<(), String> {
    let record = directory.join("byte-perfect.txt");
    match std::fs::remove_file(&record) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("{}: {error}", record.display())),
    }
}

fn offer_stock_patches(data: &[u8], root: &Path, accept: Option<bool>) {
    use tpdecomp_rs::stock_catalog::StockCatalog;
    use tpdecomp_rs::stock_patch::{stock_image_at, StockPatch};

    let Ok(image) = tpdecomp_rs::mz::parse_mz_bytes(data) else { return };
    let libraries = tpdecomp_rs::toolchain::bundled_tpls_at(root).unwrap_or_default();
    let catalog = StockCatalog::discover(root);
    let stdin = std::io::stdin();
    let terminal = stdin.is_terminal();
    let mut input = stdin.lock();
    let mut diagnostics = std::io::stderr().lock();
    let start = Instant::now();
    for (paragraph, window) in catalog.scan_patch_windows(&image, &libraries) {
        let build = window.builds[0];
        let unit = &window.block.unit;
        let tag: String = build.chars().filter(char::is_ascii_digit).collect();
        let directory = root.join(format!("tools/tp{tag}.patches"));
        let result = (|| {
            let stock = stock_image_at(root, unit, build).ok_or("stock TPU provider is absent")?;
            StockPatch::from_window(&window, &stock)?.offer(
                &directory, &stock.bytes, paragraph, accept, terminal, &mut input, &mut diagnostics,
                || start.elapsed(),
            )
        })();
        if let Err(error) = result {
            use std::io::Write;
            let _ = writeln!(diagnostics, "  patch skipped ({unit}: {error})");
        }
    }
}

fn write_exe_bundle(data: &[u8], path: &Path, root: &Path, directory: &Path, no_ledger: bool, system_names: bool) -> Result<(), String> {
    use tpdecomp_rs::bundle_link::{verify_reconstruction, BundleToolchain};
    use tpdecomp_rs::emu::{compiler_units_at, verified_exe_compiler_at};
    use tpdecomp_rs::exe_bundle::{main_program_file, reconstruct_exe_bundle, reconstruct_exe_bundle_with_policy,
        reconstruct_exe_bundle_without_ledger};

    let symbols = system_names.then(|| tpdecomp_rs::toolchain::system_symbols_at(root)).flatten();
    let compiler = if no_ledger {
        None
    } else {
        verified_exe_compiler_at(root, data).map_err(|error| error.to_string())?
    };
    let (files, rows, exact) = if let Some((version, compiler)) = compiler {
        let units = compiler_units_at(&compiler);
        let work_root = root.join("build/tmp");
        std::fs::create_dir_all(&work_root).map_err(|error| format!("{}: {error}", work_root.display()))?;
        let toolchain = BundleToolchain {
            compiler: &compiler, units: units.as_deref(), work_root: &work_root, timeout: Some(600),
        };
        let result = verify_reconstruction(data, &main_program_file(path), &toolchain, 8,
            |unsafe_units, rejected, _| {
                reconstruct_exe_bundle_with_policy(data, path, root, symbols.as_ref(), Some(rejected), unsafe_units)
            },
        )?;
        if result.report.rounds > 1 || !result.report.verified {
            eprintln!("verify: {} rounds; {}", result.report.rounds, result.report.escalated.join(", "));
        }
        match result.outcome {
            Ok(verified) => {
                let diffs: i64 = verified.verification.rows.iter().filter_map(|row| row.content_diffs).sum();
                eprintln!("ledger (linked with {version}): {} files, {diffs} diffs", verified.verification.rows.len());
                (verified.files, verified.verification.rows, verified.verification.byte_exact)
            }
            Err(failure) => {
                eprintln!("ledger skipped: {}", failure.error);
                (failure.files, Vec::new(), false)
            }
        }
    } else if no_ledger {
        (reconstruct_exe_bundle_without_ledger(data, path, root, symbols.as_ref())?, Vec::new(), false)
    } else {
        eprintln!("ledger skipped: no Turbo Pascal toolchain or DOSBox-X");
        (reconstruct_exe_bundle(data, path, root, symbols.as_ref())?, Vec::new(), false)
    };
    let encoded = files.sources.iter().map(|(name, source)| {
        source_bytes(source).map(|bytes| (name, bytes)).map_err(|error| format!("{name}: {error}"))
    }).collect::<Result<Vec<_>, _>>()?;
    std::fs::create_dir_all(directory).map_err(|error| format!("{}: {error}", directory.display()))?;
    remove_exact_record(directory)?;
    for (name, bytes) in encoded.iter().map(|(name, bytes)| (*name, bytes.as_slice()))
        .chain(files.binaries.iter().map(|(name, contents)| (name, contents.as_slice())))
    {
        let output = directory.join(name);
        std::fs::write(&output, bytes).map_err(|error| format!("{}: {error}", output.display()))?;
    }
    let color = terminal_color();
    eprint!("{}", report::bundle_table(&files.ledger_files(), &rows, &files.span_counts, color));
    if exact {
        let message = report::byte_perfect(data, data, Some(directory), color, "EXE")
            .map_err(|error| format!("{}: {error}", directory.join("byte-perfect.txt").display()))?;
        eprint!("{message}");
    }
    Ok(())
}

fn run_args(args: &[OsString]) -> Result<(), String> {
    let (mut input, mut output, mut project) = (None, None, None);
    let (mut detect, mut extract_tpl, mut positional) = (false, false, false);
    let mut no_solve = false;
    let mut force_signatures = false;
    let mut config_path = None;
    let mut no_ledger = false;
    let mut verbose = false;
    let mut only_main = false;
    let (mut yes, mut no) = (false, false);
    let mut args = args.iter();
    let value = |args: &mut std::slice::Iter<'_, OsString>, name| {
        args.next().filter(|arg| arg.as_os_str() == "-" || !arg.as_encoded_bytes().starts_with(b"-"))
            .cloned().ok_or_else(|| format!("{name}: expected a path"))
    };
    while let Some(arg) = args.next() {
        if positional {
            if input.replace(arg).is_some() {
                return Err(USAGE.into());
            }
            continue;
        }
        match arg.to_str() {
            Some("-h" | "--help") => {
                println!("{USAGE}");
                return Ok(());
            }
            Some("--") => positional = true,
            Some("-d" | "--detect") => detect = true,
            Some("-e" | "--extract-tpl") => extract_tpl = true,
            Some("-m" | "--only-main") => only_main = true,
            Some("--config") => config_path = Some(PathBuf::from(value(&mut args, "--config")?)),
            Some(arg) if arg.starts_with("--config=") =>
                config_path = Some(PathBuf::from(&arg["--config=".len()..])),
            Some("--no-solve") => no_solve = true,
            Some("--force-extract-signatures") => force_signatures = true,
            Some("--no-ledger") => no_ledger = true,
            Some("-y" | "--yes") => yes = true,
            Some("-n" | "--no") => no = true,
            Some("-v" | "--verbose") => verbose = true,
            Some("-o" | "--output") =>
                output = Some(PathBuf::from(value(&mut args, "--output")?)),
            Some("-p" | "--project-dir") =>
                project = Some(PathBuf::from(value(&mut args, "--project-dir")?)),
            Some(arg) if arg.starts_with("--output=") =>
                output = Some(PathBuf::from(&arg["--output=".len()..])),
            Some(arg) if arg.starts_with("--project-dir=") =>
                project = Some(PathBuf::from(&arg["--project-dir=".len()..])),
            _ if input.is_none() && !arg.as_encoded_bytes().starts_with(b"-") => input = Some(arg),
            _ => return Err(USAGE.into()),
        }
    }
    let path = Path::new(input.ok_or(USAGE)?);
    let root = project_root()?;
    let mut settings = config::Config::load(&root, config_path.as_deref())?;
    let comments = settings.comments;
    let system_names = settings.system_names;
    settings.solve_checksums = !no_solve && (config_path.is_none() || settings.solve_checksums);
    config::install_cli_config(settings.clone());
    let data = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if detect {
        return print_detection(&data);
    }
    if extract_tpl {
        if output.is_some() || only_main {
            return Err("--extract-tpl cannot be combined with --output or --only-main".into());
        }
        return extract(&data, project.as_deref().ok_or("--extract-tpl requires --project-dir DIR")?, verbose);
    }
    if output.is_some() && project.is_some() {
        return Err("--output and --project-dir cannot be combined".into());
    }
    if yes && no {
        return Err("--yes and --no cannot be combined".into());
    }
    if force_signatures {
        tpdecomp_rs::tpu_signatures::refresh_signature_cache(&root);
    }
    if let Some(info) = artifact::detect_default(&data).filter(|info| info.kind == "exe") {
        if let Some(directory) = project.as_deref() {
            if only_main {
                return Err("--only-main and --project-dir cannot be combined".into());
            }
            if info.version.as_deref() != Some("7.0") {
                return Err("multi-segment project bundles currently require TP 7.0".into());
            }
            offer_stock_patches(&data, &root, (yes || no).then_some(yes));
            return write_exe_bundle(&data, path, &root, directory, no_ledger, system_names);
        }
        if !(only_main || output.is_some()) {
            return Err("EXE input requires --project-dir or --only-main".into());
        }
        let start = start_report(path);
        let color = terminal_color();
        let mut phase = 0;
        let mut progress = |message: &str| {
            if verbose {
                let step = format!("[{:>6.1}s] {message}", start.elapsed().as_secs_f64());
                eprintln!("{}", if color { report::color_verbose(&step) } else { step });
            } else if !message.starts_with(' ') {
                eprint!("{}", if color { report::progress_dot(phase) } else { ".".into() });
                phase += 1;
            }
        };
        let source = match info.version.as_deref() {
            Some("5.5") => tpdecomp_rs::main_text::reconstruct_main_55(&data, path, comments),
            Some("7.0") => {
                let symbols = system_names.then(|| tpdecomp_rs::toolchain::system_symbols_at(&root)).flatten();
                tpdecomp_rs::exe_bundle::reconstruct_exe_main(
                    &data, path, &root, symbols.as_ref(), &mut progress,
                )
            }
            _ => Err(format!("unsupported/unknown Turbo Pascal version: {}", info.detail)),
        }?;
        write_source(&source, output.as_deref())?;
        if info.version.as_deref() == Some("7.0") {
            if !verbose && phase > 0 {
                eprintln!();
            }
            let target = output.as_deref().map_or_else(|| "on stdout".into(), |path| {
                format!("in {}", path.display())
            });
            eprintln!("{}: {} PAS lines {target} in {:.1}s",
                path.file_name().unwrap_or(path.as_os_str()).to_string_lossy(),
                source.lines().count(), start.elapsed().as_secs_f64());
            let filename = output.as_deref().map_or_else(|| "<stdout>".into(), Path::to_string_lossy);
            eprint!("{}", report::unit_ratio(&filename, &source, false, color));
        } else {
            source_report(&source, output.as_deref(), start, verbose);
        }
        return Ok(());
    }
    let version = TpuVersion::from_magic(&data).ok_or("not a supported TPU input")?;
    if let Some(directory) = project.as_deref() {
        let unit = read_tpu(&data, version).map_err(|error| error.to_string())?;
        let name = if unit.code.name.is_empty() {
            path.file_stem().unwrap_or_default().to_string_lossy().into_owned()
        } else {
            unit.code.name
        };
        if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_') {
            return Err("invalid unit name".into());
        }
        std::fs::create_dir_all(directory).map_err(|error| format!("{}: {error}", directory.display()))?;
        output = Some(directory.join(format!("{name}.PAS")));
    }
    let (siblings, skipped) = sibling_units(path);
    for (name, reason) in skipped {
        eprintln!("tpdecomp: skipping sibling {name}: {reason}");
    }
    let work = root.join("build/tmp");
    let start = start_report(path);
    if settings.solve_checksums && version == TpuVersion::Tp70 && verbose {
        eprintln!("reconstruct: recovering TPU checksums");
    }
    let source = reconstruct_tpu_with_config(&root, &work, &data, path, &siblings, &settings, Duration::from_secs(120))?;
    let objects = tpdecomp_rs::tpu_objects::unit_objects(&data);
    if output.is_some() {
        for name in objects.keys() {
            if name.contains(['/', '\\']) || Path::new(name).file_name().is_none_or(|file| file != OsStr::new(name)) {
                return Err(format!("invalid object filename: {name}"));
            }
        }
    }
    let rebuilt = tpdecomp_rs::tpu_verify::verify_unit_rebuild(&root, &work, &data, path, &source, objects.clone())
        .map_err(|error| error.to_string())?;
    let directory = output.as_deref().map(|path| {
        path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."))
    });
    if let Some(output) = output.as_deref() {
        let directory = directory.unwrap();
        let bytes = source_bytes(&source)?;
        remove_exact_record(directory)?;
        std::fs::write(output, bytes).map_err(|error| format!("{}: {error}", output.display()))?;
        for (name, bytes) in &objects {
            let sidecar = directory.join(name);
            std::fs::write(&sidecar, bytes).map_err(|error| format!("{}: {error}", sidecar.display()))?;
        }
    } else {
        write_source(&source, None)?;
    }
    source_report(&source, output.as_deref(), start, verbose);
    if let Some(bytes) = rebuilt.fresh.filter(|bytes| *bytes == data) {
        let message = report::byte_perfect(&data, &bytes, directory, terminal_color(), "TPU")
            .map_err(|error| format!("byte-perfect.txt: {error}"))?;
        eprint!("{message}");
    } else {
        if rebuilt.version.is_none() {
            eprintln!("TPU verify skipped: {}", rebuilt.note.unwrap_or_default());
        } else if read_tpu(&data, version).is_ok_and(|unit| unit.code.name.eq_ignore_ascii_case("system")) {
            if let Some(note) = rebuilt.note {
                eprintln!("{note}");
            }
        } else if verbose {
            eprintln!("TPU verification: {} (TPC {})",
                rebuilt.note.as_deref().unwrap_or("rebuilt TPU differs"), rebuilt.version.unwrap());
        }
    }
    Ok(())
}

fn extract(data: &[u8], directory: &Path, verbose: bool) -> Result<(), String> {
    let units = split_library(data)?;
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

fn print_detection(data: &[u8]) -> Result<(), String> {
    let artifact = artifact::detect_default(data)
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
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match run_args(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("tpdecomp: {err}");
            ExitCode::from(2)
        }
    }
}
