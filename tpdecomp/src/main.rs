use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use tpdecomp_rs::{artifact, config, report};
use tpdecomp_rs::tpu_layout::{read_tpu, split_library, TpuVersion};
use tpdecomp_rs::tpu_source::{reconstruct_tpu_with_progress, sibling_units};

const USAGE: &str = "usage: tpdecomp [options] INPUT
  -d, --detect                 show the file kind and compiler version
  -e, --extract-tpl            extract library units into the project directory
  -m, --only-main              emit the main program without a ledger
  -o, --output FILE            write single-file Pascal output (implies -m)
  -p, --project-dir DIR        write an EXE or TPU project
      --config FILE            read settings instead of tpdecomp.ini
      --force-extract-signatures  refresh cached library signatures
      --no-ledger              skip project linking and comparison
      --no-solve               skip TPU checksum solving
  -y, --yes                    record detected stock unit patches
  -n, --no                     decline detected stock unit patches
  -v, --verbose                report phase timings
  -h, --help                   show this help";

fn source_bytes(source: &str) -> Result<Vec<u8>, String> {
    source.chars().map(|character| {
        u8::try_from(u32::from(character)).map_err(|_| "source contains a non-Latin-1 character".to_owned())
    }).collect()
}

fn write_source(source: &str, output: Option<&Path>) -> Result<(), String> {
    let bytes = source_bytes(source)?;
    if let Some(path) = output {
        std::fs::write(path, bytes).map_err(|error| format!("{}: {error}", path.display()))?;
    } else {
        std::io::stdout().lock().write_all(&bytes).map_err(|error| error.to_string())?;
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

struct Progress {
    name: String,
    start: Instant,
    verbose: bool,
    color: bool,
    dots: usize,
}

impl Progress {
    fn new(path: &Path, verbose: bool) -> Self {
        let name = path.file_name().unwrap_or(path.as_os_str()).to_string_lossy().into_owned();
        let color = terminal_color();
        eprintln!("{}", report::banner(&name, color));
        Self { name, start: Instant::now(), verbose, color, dots: 0 }
    }

    fn log(&mut self, message: &str) {
        if self.verbose {
            let step = format!("[{:>6.1}s] {message}", self.start.elapsed().as_secs_f64());
            eprintln!("{}", if self.color { report::color_verbose(&step) } else { step });
        } else if !message.starts_with(' ') {
            eprint!("{}", if self.color { report::progress_dot(self.dots) } else { ".".into() });
            self.dots += 1;
        }
    }

    fn end_dots(&mut self) {
        if self.dots > 0 {
            eprintln!();
            self.dots = 0;
        }
    }

    fn summary(&mut self, count: usize, kind: &str, output: Option<&Path>) {
        self.end_dots();
        let elapsed = format!("{:.1}", self.start.elapsed().as_secs_f64());
        let paint = |text: &str, color: &str| if self.color { format!("{color}{text}\x1b[0m") } else { text.to_owned() };
        let (white, yellow) = ("\x1b[97m", "\x1b[38;2;255;255;0m");
        let target = output.map_or_else(|| "on stdout".into(), |path| format!("in {}", paint(&path.display().to_string(), white)));
        eprintln!("{}: {} {kind} {target} in {}s", paint(&self.name, white), paint(&count.to_string(), yellow),
            paint(&elapsed, yellow));
    }

    fn source_report(&mut self, source: &str, output: Option<&Path>) {
        self.summary(source.lines().count(), "PAS lines", output);
        let filename = output.map_or_else(|| "<stdout>".into(), Path::to_string_lossy);
        eprint!("{}", report::unit_ratio(&filename, source, false, self.color));
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        // Keep errors on their own line if a phase failed before the summary.
        self.end_dots();
    }
}

fn remove_exact_record(directory: &Path) -> Result<(), String> {
    let record = directory.join("byte-perfect.txt");
    match std::fs::remove_file(&record) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("{}: {error}", record.display())),
    }
}

fn offer_stock_patches(data: &[u8], root: &Path, accept: Option<bool>) -> Duration {
    use tpdecomp_rs::stock_catalog::StockCatalog;
    use tpdecomp_rs::stock_patch::{stock_image_at, StockPatch};

    let Ok(image) = tpdecomp_rs::mz::parse_mz_bytes(data) else { return Duration::ZERO };
    let libraries = tpdecomp_rs::toolchain::bundled_tpls_at(root).unwrap_or_default();
    let catalog = StockCatalog::discover(root);
    let stdin = std::io::stdin();
    let terminal = stdin.is_terminal();
    let mut input = stdin.lock();
    let mut diagnostics = std::io::stderr().lock();
    let start = Instant::now();
    let mut waited = Duration::ZERO;
    for (paragraph, window) in catalog.scan_patch_windows(&image, &libraries) {
        let build = window.builds[0];
        let unit = &window.block.unit;
        let tag: String = build.chars().filter(char::is_ascii_digit).collect();
        let directory = root.join(format!("tools/tp{tag}.patches"));
        let result = (|| {
            let stock = stock_image_at(root, unit, build).ok_or("stock TPU provider is absent")?;
            // A mislabeled library would record the patch under the wrong build.
            tpdecomp_rs::emu::check_recorded_at(root, &root.join(&stock.source))
                .map_err(|error| error.to_string())?;
            StockPatch::from_window(&window, &stock)?.offer(
                &directory, &stock.bytes, paragraph, accept, terminal, &mut input, &mut diagnostics,
                || start.elapsed(),
            )
        })();
        match result {
            Ok(duration) => waited += duration,
            Err(error) => {
                use std::io::Write;
                let _ = writeln!(diagnostics, "  patch skipped ({unit}: {error})");
            }
        }
    }
    waited
}

fn verification_summary(report: &tpdecomp_rs::bundle_link::VerificationReport) -> Option<String> {
    if report.rounds <= 1 && report.verified {
        return None;
    }
    let demotions = if report.rtl_unsafe.is_empty() {
        "no demote".to_owned()
    } else {
        let names = report.rtl_unsafe.iter().map(|&paragraph| {
            if paragraph < 0 { "'main'".into() } else { format!("'{paragraph:04X}'") }
        }).collect::<Vec<_>>();
        format!("demoted [{}]", names.join(", "))
    };
    let mut message = format!("verify: {} rounds, {demotions}", report.rounds);
    if !report.escalated.is_empty() {
        message.push_str("; escalated: ");
        message.push_str(&report.escalated.join(", "));
    }
    Some(message)
}

type Reconstruct<'a> = dyn FnMut(
    tpdecomp_rs::exe_bundle::ProjectMode<'_>, &mut Progress,
) -> Result<tpdecomp_rs::bundle_render::BundleFiles, String> + 'a;

fn write_exe_bundle(
    data: &[u8], path: &Path, root: &Path, directory: &Path, no_ledger: bool,
    reconstruct: &mut Reconstruct<'_>, progress: &mut Progress,
) -> Result<(), String> {
    use tpdecomp_rs::bundle_link::{verify_reconstruction, BundleToolchain};
    use tpdecomp_rs::emu::{compiler_units_at, verified_exe_compiler_at};
    use tpdecomp_rs::exe_bundle::{main_program_file, ProjectMode};

    let compiler = if no_ledger {
        None
    } else {
        verified_exe_compiler_at(root, data).and_then(|selected| match selected {
            Some((version, path)) => Ok(tpdecomp_rs::emu::backend_available(&path)?.then_some((version, path))),
            None => Ok(None),
        }).map_err(|error| error.to_string())?
    };
    let mut ledger = None;
    let mut verification = None;
    let mut differences = Vec::new();
    let mut image_exact = false;
    progress.log("bundle: reconstructing project");
    let version = compiler.as_ref().map(|(v, _)| v.to_string())
        .or_else(|| tpdecomp_rs::artifact::detect_default(data)?.version).unwrap_or_default();
    let (mut files, rows, rebuilt) = if let Some((version, ref compiler)) = compiler {
        let units = compiler_units_at(compiler);
        let work_root = root.join("build/tmp");
        std::fs::create_dir_all(&work_root).map_err(|error| format!("{}: {error}", work_root.display()))?;
        let toolchain = BundleToolchain {
            compiler, units: units.as_deref(), work_root: &work_root, timeout: Some(600),
        };
        let result = verify_reconstruction(data, &main_program_file(path), &toolchain, 8,
            |unsafe_units, rejected, first| {
                if !first {
                    progress.log("verify: rebuilding project");
                }
                let files = reconstruct(
                    ProjectMode::Verify { rejected_aliases: rejected, rtl_unsafe: unsafe_units }, progress,
                )?;
                if first {
                    progress.log(&format!("ledger: verifying bundle (TPC {version})"));
                }
                Ok(files)
            },
        )?;
        verification = verification_summary(&result.report);
        match result.outcome {
            Ok(verified) => {
                let diffs: i64 = verified.verification.rows.iter().filter_map(|row| row.content_diffs).sum();
                progress.log(&format!("  ledger: {} files, {diffs} diffs", verified.verification.rows.len()));
                let detected = tpdecomp_rs::artifact::detect_default(data).and_then(|info| info.version);
                ledger = Some(if detected.as_deref() == Some("5.0") && version != "5.0" {
                    format!("ledger (linked with {version}; the input is from TPC 5.0, which is not installed):")
                } else {
                    format!("ledger (linked with {version}):")
                });
                differences = verified.verification.differences;
                image_exact = verified.verification.image_exact && !verified.verification.byte_exact;
                (verified.files, verified.verification.rows, Some(verified.link.executable))
            }
            Err(failure) => {
                ledger = Some(format!("ledger skipped: {}", failure.error));
                (failure.files, Vec::new(), None)
            }
        }
    } else {
        if !no_ledger {
            ledger = Some("ledger skipped: no Turbo Pascal toolchain or compiler backend".into());
        }
        (reconstruct(ProjectMode::Unlinked, progress)?, Vec::new(), None)
    };
    if let Some((_, path)) = compiler {
        if let Some(library) = tpdecomp_rs::bundle_link::project_library(&files, &path) {
            files.binaries.insert("TURBO.TPL".into(), library);
        }
    }
    let main = main_program_file(path);
    let mut batch = tpc_batch(&version, &main, true);
    if let Some(placement) = tpdecomp_rs::bundle_link::prefix_arguments(&files.sources[&main])? {
        let helper = ["TPDMOVE", "TPDMOV2"].into_iter()
            .find(|stem| !files.sources.keys().any(|name| name.eq_ignore_ascii_case(&format!("{stem}.PAS"))))
            .ok_or("prefix helper filename conflict")?;
        files.sources.insert(format!("{helper}.PAS"), include_str!("tpdmove.pas").into());
        let stem = main.trim_end_matches(".PAS");
        batch.extend_from_slice(format!(
            "if errorlevel 1 goto done\r\ntpc {helper}.PAS\r\nif errorlevel 1 goto done\r\n\
             {helper} {stem} {placement}\r\nif errorlevel 1 echo Prefix placement failed\r\n:done\r\n"
        ).as_bytes());
    }
    files.binaries.insert("BUILD.BAT".into(), batch);
    write_bundle_files(directory, &files, progress)?;
    for message in [ledger, verification].into_iter().flatten() {
        eprintln!("  {message}");
    }
    let color = progress.color;
    eprint!("{}", report::bundle_table(&files.ledger_files(), &rows, &files.span_counts, color));
    for line in differences {
        eprintln!("  differing {line}");
    }
    if image_exact {
        eprintln!("Load image and relocation sites identical; the EXE files differ.");
    }
    if let Some(bytes) = rebuilt.as_deref().filter(|bytes| *bytes == data) {
        let message = report::byte_perfect(data, bytes, Some(directory), color, "EXE")
            .map_err(|error| format!("{}: {error}", directory.join("byte-perfect.txt").display()))?;
        eprint!("{message}");
    }
    Ok(())
}

fn tpc_batch(version: &str, filename: &str, program: bool) -> Vec<u8> {
    let flags = if program { " /M /GD" } else { "" };
    format!("@echo off\r\nrem Turbo Pascal {version}\r\ntpc{flags} %1 {filename}\r\nif errorlevel 1 echo Build failed\r\n").into_bytes()
}

fn write_bundle_files(
    directory: &Path, files: &tpdecomp_rs::bundle_render::BundleFiles, progress: &mut Progress,
) -> Result<(), String> {
    progress.log(&format!("emit: {} sources, {} binaries", files.sources.len(), files.binaries.len()));
    std::fs::create_dir_all(directory).map_err(|error| format!("{}: {error}", directory.display()))?;
    remove_exact_record(directory)?;
    for (name, bytes) in files.sources.iter().map(|(n, s)| (n, s.as_bytes()))
        .chain(files.binaries.iter().map(|(n, b)| (n, b.as_slice())))
    {
        let output = directory.join(name);
        std::fs::write(&output, bytes).map_err(|error| format!("{}: {error}", output.display()))?;
    }
    progress.summary(files.sources.len() + files.binaries.len(), "bundle files", Some(directory));
    Ok(())
}

/// Expand argparse's short option clusters and unique long prefixes. Keep
/// separate path arguments as OS strings and stop interpreting options at --.
fn expand_options(args: &[OsString]) -> Result<Vec<OsString>, String> {
    const LONG: &[&str] = &[
        "--help", "--output", "--project-dir", "--only-main", "--config", "--detect",
        "--extract-tpl", "--verbose", "--force-extract-signatures", "--no-ledger",
        "--yes", "--no", "--no-solve",
    ];
    let mut expanded = Vec::new();
    for (index, arg) in args.iter().enumerate() {
        let Some(text) = arg.to_str().filter(|s| s.starts_with('-') && *s != "-") else {
            expanded.push(arg.clone());
            continue;
        };
        if text == "--" {
            expanded.extend_from_slice(&args[index..]);
            break;
        }
        if text.starts_with("--") {
            let name = text.split_once('=').map_or(text, |(name, _)| name);
            if LONG.contains(&name) {
                expanded.push(arg.clone());
            } else {
                let mut options = LONG.iter().filter(|candidate| candidate.starts_with(name));
                let Some(option) = options.next() else {
                    return Err(format!("unrecognized argument: {text}"));
                };
                if options.next().is_some() {
                    return Err(format!("ambiguous option: {name}"));
                }
                expanded.push(format!("{option}{}", &text[name.len()..]).into());
            }
            continue;
        }
        for (at, flag) in text.char_indices().skip(1) {
            if matches!(flag, 'o' | 'p') && at + 1 < text.len() {
                let value = &text[at + 1..];
                let option = if flag == 'p' { "--project-dir" } else { "--output" };
                expanded.push(format!("{option}={}", value.strip_prefix('=').unwrap_or(value)).into());
                break;
            }
            expanded.push(format!("-{flag}").into());
        }
    }
    Ok(expanded)
}

fn run_args(args: &[OsString]) -> Result<(), String> {
    let args = expand_options(args)?;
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
            _ => return Err(format!("unrecognized argument: {}", arg.to_string_lossy())),
        }
    }
    let path = Path::new(input.ok_or(USAGE)?);
    // Keep compiler work, caches and recorded patches out of the installation.
    let installed = tpdecomp_rs::toolchain::installed_config();
    let root = if installed.is_some() {
        let absolute = |name| std::env::var_os(name).map(PathBuf::from).filter(|p| p.is_absolute());
        absolute("XDG_STATE_HOME").or_else(|| absolute("HOME").map(|home| home.join(".local/state")))
            .ok_or("set HOME or XDG_STATE_HOME for tpdecomp data")?.join("tpdecomp")
    } else {
        project_root()?
    };
    let mut settings = config::Config::load(&root, config_path.as_deref().or(installed.as_deref()))?;
    let system_names = settings.system_names;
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
        if only_main && project.is_some() {
            return Err("--only-main and --project-dir cannot be combined".into());
        }
        if !only_main && output.is_none() && project.is_none() {
            return Err("EXE input requires --project-dir or --only-main".into());
        }
        let mut progress = Progress::new(path, verbose);
        if tpdecomp_rs::ne::is_protected(&data) {
            if let Some(directory) = project {
                let (mut files, coverage) = tpdecomp_rs::ne::reconstruct_project(&data, path,
                    &mut |message| progress.log(message))?;
                let result = tpdecomp_rs::ne::rebuild(&root, &data, &mut files, !no_ledger,
                    &mut |message| progress.log(message));
                write_bundle_files(&directory, &files, &mut progress)?;
                if !files.sources.is_empty() {
                    eprint!("{}", report::bundle_table(&files.ledger_files(), &[], &files.span_counts, progress.color));
                }
                eprintln!("{coverage}");
                match result {
                    Ok(Some(bytes)) if bytes == data => {
                        eprintln!("  Verified BPC /CP rebuild{}.", if files.binaries.contains_key("PMBIND.TXT") {
                            " with packed Pascal units"
                        } else { "" });
                        eprint!("{}", report::byte_perfect(&data, &bytes, Some(&directory), progress.color, "EXE")
                            .map_err(|e| e.to_string())?);
                    }
                    Ok(Some(bytes)) => {
                        let at = bytes.iter().zip(&data).position(|(a, b)| a != b).unwrap_or(bytes.len().min(data.len()));
                        return Err(format!("NE rebuild differs at 0x{at:X} ({} vs {} bytes)", bytes.len(), data.len()));
                    }
                    Err(error) => return Err(error),
                    Ok(None) if !no_ledger => eprintln!("  NE verification skipped: BPC /CP unavailable"),
                    Ok(None) => {}
                }
                return Ok(());
            }
            let source = tpdecomp_rs::ne::reconstruct_main(&data, path)?;
            write_source(&source, output.as_deref())?;
            progress.summary(source.lines().count(), "PAS lines", output.as_deref());
            eprintln!("tpdecomp: partial protected-mode NE main only; no rebuild");
            return Ok(());
        }
        if let Some(directory) = project.as_deref() {
            let Some(known @ ("5.0" | "5.5" | "7.0")) = info.version.as_deref() else {
                return Err(format!("unsupported/unknown Turbo Pascal version: {}", info.detail));
            };
            progress.log("  bundle: scanning for patched units");
            progress.start += offer_stock_patches(&data, &root, (yes || no).then_some(yes));
            // The installed symbols describe the System unit of TP 7.0.
            let symbols = (system_names && known == "7.0").then(|| tpdecomp_rs::toolchain::system_symbols_at(&root)).flatten();
            // Projects are UTF-8 text files, including the original host
            // filename in provenance comments. The TPC inputs use Latin-1.
            return write_exe_bundle(&data, path, &root, directory, no_ledger,
                &mut |mode, progress| tpdecomp_rs::exe_bundle::reconstruct_exe_project(
                    &data, path, &root, symbols.as_ref(), mode, Some(&mut |message| progress.log(message)),
                ), &mut progress);
        }
        let source = match info.version.as_deref() {
            Some(known @ ("5.0" | "5.5" | "7.0")) => {
                let symbols = (system_names && known == "7.0").then(|| tpdecomp_rs::toolchain::system_symbols_at(&root)).flatten();
                tpdecomp_rs::exe_bundle::reconstruct_exe_main(
                    &data, path, &root, symbols.as_ref(), &mut |message| progress.log(message),
                )
            }
            _ => Err(format!("unsupported/unknown Turbo Pascal version: {}", info.detail)),
        }?;
        write_source(&source, output.as_deref())?;
        progress.source_report(&source, output.as_deref());
        return Ok(());
    }
    let version = TpuVersion::from_magic(&data).ok_or_else(|| {
        artifact::detect_default(&data).map_or_else(
            || "neither an MZ executable nor a TPU file".to_owned(),
            |info| format!("unsupported TPU ({})", info.detail),
        )
    })?;
    // CLI solving is on by default for TP 7, independently of the library
    // setting. Only verification can fall back to a 7.01-only installation.
    let requested = !no_solve && version == TpuVersion::Tp70 && read_tpu(&data, version).is_ok();
    settings.solve_checksums = requested && tpdecomp_rs::emu::compiler_dir_at(&root, "7.0")
        .map(|path| tpdecomp_rs::emu::backend_available(&path)).transpose()
        .map_err(|error| error.to_string())?.unwrap_or(false);
    if requested && !settings.solve_checksums {
        eprintln!("tpdecomp: solver skipped (no compiler or backend)");
    }
    let mut source_time = None;
    if let Some(directory) = project.as_deref() {
        let unit = read_tpu(&data, version).map_err(|error| error.to_string())?;
        source_time = unit.build_time.and_then(tpdecomp_rs::tpu_verify::project_source_time);
        let name = if unit.code.name.is_empty() {
            artifact::pascal_identifier(path, 'U', "Unit1")
        } else {
            unit.code.name
        };
        if name.is_empty() || !name.chars().all(|ch| ch.is_alphanumeric() || ch == '_') {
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
    let mut progress = Progress::new(path, verbose);
    if settings.solve_checksums && version == TpuVersion::Tp70 && verbose {
        progress.log("reconstruct: recovering TPU checksums");
    }
    let source = reconstruct_tpu_with_progress(
        &root, &work, &data, path, &siblings, &settings, Duration::from_secs(120), &mut |line| progress.log(line),
    )?;
    progress.log(&format!("emit: {} PAS lines", source.lines().count()));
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
    if let Some(tpc) = rebuilt.version {
        progress.log(&format!("verify: checked TPU rebuild (TPC {tpc})"));
    }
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
        if project.is_some() {
            let compiler = rebuilt.version.unwrap_or(if version == TpuVersion::Tp70 { "7.0" } else { "5.5" });
            let mut name = output.file_name().unwrap().to_string_lossy();
            if name.eq_ignore_ascii_case("SYSTEM.PAS") {
                let alias = tpdecomp_rs::tpu_verify::alias_system_header(&source).map_err(|e| e.to_string())?;
                name = "SYSTEX.PAS".into();
                write_source(&alias, Some(&directory.join(name.as_ref())))?;
            }
            if let Some(time) = source_time {
                let path = directory.join(name.as_ref());
                std::fs::OpenOptions::new().write(true).open(&path).and_then(|f| f.set_modified(time))
                    .map_err(|e| format!("{}: {e}", path.display()))?;
            }
            let batch = directory.join("BUILD.BAT");
            std::fs::write(&batch, tpc_batch(compiler, &name, false))
                .map_err(|error| format!("{}: {error}", batch.display()))?;
        }
    } else {
        write_source(&source, None)?;
    }
    progress.source_report(&source, output.as_deref());
    match (rebuilt.fresh, rebuilt.version) {
        (Some(bytes), _) if bytes == data => {
            let message = report::byte_perfect(&data, &bytes, directory, progress.color, "TPU")
                .map_err(|error| format!("byte-perfect.txt: {error}"))?;
            eprint!("{message}");
        }
        (_, None) => eprintln!("TPU verify skipped: {}", rebuilt.note.unwrap_or_default()),
        (None, Some(_)) if read_tpu(&data, version).is_ok_and(|unit| unit.code.name.eq_ignore_ascii_case("system")) => {
            if let Some(note) = rebuilt.note {
                eprintln!("{note}");
            }
        }
        (fresh, Some(tpc)) if verbose => {
            let note = if let Some(bytes) = fresh {
                // Compare the entire TPU, including any unmatched tail, with no relocation masks.
                let diffs = tpdecomp_rs::ledger::masked_diffs(&data, &[], &bytes, &[]);
                format!("rebuilt TPU differs in {diffs} bytes")
            } else {
                rebuilt.note.unwrap_or_default()
            };
            progress.log(&format!("  verify: {note} (TPC {tpc})"));
        }
        _ => {}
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
