//! Programs marked as complete in `tests/data/complete.json`.
//!
//! Such a program has zero unknown assembly instructions.
//! No text of its sources is pinned. The rebuilt executable has to match
//! its digest, gotos and assembly may only shrink, and a new digest of the
//! sources is reported without a failure.
//!
//! `TPDECOMP_RECORD=1` stores new source digests and lower counts. To mark a
//! program, add it with `{}` and record once.

use std::fs;
use std::io::Write;
use std::path::Path;

use indexmap::IndexMap;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tpdecomp_rs::bundle_link::{verify_reconstruction, BundleToolchain};
use tpdecomp_rs::bundle_render::BundleFiles;
use tpdecomp_rs::emu::{compiler_units_at, verified_exe_compiler_at};
use tpdecomp_rs::exe_bundle::{
    main_program_file, reconstruct_exe_bundle_for_link, reconstruct_exe_bundle_without_ledger,
};
use tpdecomp_rs::reindent::code_counts;
use tpdecomp_rs::toolchain::system_symbols_at;

const DATA: &str = "tests/data/complete.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[serde(rename = "$schema")]
    schema: String,
    programs: IndexMap<String, Program>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
struct Program {
    /// SHA-256 of the input, and so of the rebuilt executable.
    executable: String,
    /// SHA-256 of the sources that the project compiles.
    sources: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    gotos: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    assembly: Option<usize>,
}

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn document() -> Document {
    serde_json::from_slice(&fs::read(root().join(DATA)).unwrap()).unwrap_or_else(|error| panic!("{DATA}: {error}"))
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// The sources without the audit files, which no project compiles.
fn measure(files: &BundleFiles) -> (String, usize, usize, usize) {
    let goto = Regex::new(r"\bgoto \w+").unwrap();
    let mut sources: Vec<_> = files.sources.iter().filter(|(name, _)| !name.starts_with('_')).collect();
    sources.sort();
    let mut text = String::new();
    let (mut gotos, mut assembly, mut unknown) = (0, 0, 0);
    for (name, source) in sources {
        text.extend([name, "\n", source, "\n"]);
        gotos += goto.find_iter(source).count();
        let counts = code_counts(source);
        assembly += counts.asm;
        unknown += counts.unknown;
    }
    (digest(text.as_bytes()), gotos, assembly, unknown)
}

/// Compare a ratchet. The count may shrink only together with its record.
fn ratchet(kind: &str, count: usize, known: Option<usize>, fail: &mut dyn FnMut(String)) {
    match known {
        Some(known) if count > known => fail(format!("{count} {kind}, at most {known} are allowed")),
        Some(known) if count < known => fail(format!("only {count} {kind} left of {known}: record the progress")),
        _ => {}
    }
}

fn check(name: &str, known: &Program, record: bool) -> (Program, Vec<String>) {
    let path = root().join(name);
    let raw = fs::read(&path).unwrap();
    let mut failures = Vec::new();
    let mut fail = |text: String| failures.push(format!("{name}: {text}"));
    let files = match reconstruct_exe_bundle_without_ledger(&raw, &path, root(), system_symbols_at(root()).as_ref()) {
        Ok(files) => files,
        Err(error) => {
            fail(error);
            return (known.clone(), failures);
        }
    };
    // The verifier can select the alternate data-prefix layout. Without
    // TPC, require a qualifying plan; the compiler test checks its actual
    // selection independently.
    let mut metrics = measure(&files);
    if metrics.3 != 0 {
        if let Some(trial) = files.low_prefix_trial.as_deref() {
            metrics = measure(trial);
        }
    }
    let (sources, gotos, assembly, unknown) = metrics;
    if unknown != 0 {
        fail(format!("{unknown} unknown assembly instructions"));
        return (known.clone(), failures);
    }
    let mut new = known.clone();
    if record {
        if new.executable.is_empty() {
            new.executable = digest(&raw);
            new.assembly = Some(assembly);
        }
        new.sources = sources;
        new.gotos = Some(known.gotos.unwrap_or(gotos).min(gotos));
        new.assembly = new.assembly.map(|known| known.min(assembly)).filter(|&count| count != 0);
    } else if known.sources != sources {
        // Unlike `eprintln!`, this shows for a test that passes.
        let _ = writeln!(std::io::stderr(), "note: the sources of {name} changed ({DATA})");
    }
    if new.executable != digest(&raw) { fail("the input is another file".into()); }
    ratchet("gotos", gotos, new.gotos, &mut fail);
    ratchet("assembly lines", assembly, Some(new.assembly.unwrap_or(0)), &mut fail);
    if new.gotos.is_none() { fail("not recorded yet".into()); }
    (new, failures)
}

/// Apply `run` to all programs with several threads, and keep their order.
fn each<T: Send>(programs: &IndexMap<String, Program>, run: impl Fn(&str, &Program) -> T + Sync) -> Vec<T> {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let worker = || {
        let mut results = Vec::new();
        while let Some((name, program)) = programs.get_index(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
            results.push((programs.get_index_of(name), run(name, program)));
        }
        results
    };
    let mut results: Vec<_> = std::thread::scope(|scope| {
        let count = std::thread::available_parallelism().map_or(1, |count| count.get().min(8));
        let threads: Vec<_> = (0..count).map(|_| scope.spawn(worker)).collect();
        threads.into_iter().flat_map(|thread| thread.join().unwrap()).collect()
    });
    results.sort_by_key(|(index, _)| *index);
    results.into_iter().map(|(_, result)| result).collect()
}

#[test]
fn complete_programs_keep_their_quality() {
    let document = document();
    let record = std::env::var_os("TPDECOMP_RECORD").is_some_and(|value| value == "1");
    let (programs, failures): (Vec<_>, Vec<_>) =
        each(&document.programs, |name, known| check(name, known, record)).into_iter().unzip();
    if record {
        let lines: Vec<_> = document.programs.keys().zip(&programs).map(|(name, program)| {
            format!("    {}: {}", serde_json::to_string(name).unwrap(), serde_json::to_string(program).unwrap())
        }).collect();
        fs::write(root().join(DATA), format!("{{\n  \"$schema\": {:?},\n  \"programs\": {{\n{}\n  }}\n}}\n",
            document.schema, lines.join(",\n"))).unwrap();
    }
    let failures = failures.concat();
    assert!(failures.is_empty(), "{} failed:\n{}", failures.len(), failures.join("\n"));
}

fn rebuild(name: &str, known: &Program) -> Result<(), String> {
    let path = root().join(name);
    let raw = fs::read(&path).unwrap();
    let (_, compiler) = verified_exe_compiler_at(root(), &raw).map_err(|error| error.to_string())?.ok_or("no compiler")?;
    let units = compiler_units_at(&compiler);
    let symbols = system_symbols_at(root());
    let work_root = root().join("build/tmp");
    fs::create_dir_all(&work_root).unwrap();
    let toolchain = BundleToolchain {
        compiler: &compiler, units: units.as_deref(), work_root: &work_root, timeout: Some(60),
    };
    let rebuilt = verify_reconstruction(&raw, &main_program_file(&path), &toolchain, 8, |unsafe_units, rejected, _| {
        reconstruct_exe_bundle_for_link(&raw, &path, root(), symbols.as_ref(), rejected, unsafe_units)
    }).map_err(|error| error.to_string())?;
    let linked = rebuilt.outcome.map_err(|failure| failure.error.to_string())?;
    let actual = digest(&linked.link.executable);
    if actual != known.executable { return Err(format!("the rebuilt executable has the digest {actual}")); }
    // The link must not fall back to other sources than those measured above.
    let (_, gotos, assembly, unknown) = measure(&linked.files);
    if unknown != 0 { return Err(format!("the linked sources have {unknown} unknown assembly instructions")); }
    if gotos > known.gotos.unwrap_or(0) || assembly > known.assembly.unwrap_or(0) {
        return Err(format!("the linked sources have {gotos} gotos and {assembly} assembly lines"));
    }
    Ok(())
}

#[test]
#[ignore = "requires the corpus Turbo Pascal compilers and a runner"]
fn complete_programs_stay_byte_perfect() {
    let failures: Vec<_> = each(&document().programs, |name, known| {
        rebuild(name, known).err().map(|error| format!("{name}: {error}"))
    }).into_iter().flatten().collect();
    assert!(failures.is_empty(), "{} failed:\n{}", failures.len(), failures.join("\n"));
}

/// A synthetic program is either complete or has an open entry in the
/// corresponding baseline of `synthetic.py`.
#[test]
fn every_synthetic_program_is_complete_or_open() {
    let programs = document().programs;
    let open: IndexMap<String, serde_json::Value> = serde_json::from_slice(
        &fs::read(root().join("tests/native_corpus/synthetic_link.json")).unwrap()).unwrap();
    let tp5: IndexMap<String, serde_json::Value> = serde_json::from_slice(
        &fs::read(root().join("tests/native_corpus/synthetic_tp5.json")).unwrap()).unwrap();
    let mut pending = vec![root().join("corpus/synthetic")];
    let mut wrong = Vec::new();
    while let Some(folder) = pending.pop() {
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            let name = path.strip_prefix(root()).unwrap().to_str().unwrap().replace('\\', "/");
            let key = name.strip_prefix("corpus/synthetic/").unwrap();
            if path.is_dir() {
                pending.push(path);
            } else if key.ends_with(".EXE") {
                let baseline = if key.starts_with("probes/5.") { &tp5 } else { &open };
                if programs.contains_key(&name) == baseline.contains_key(key) { wrong.push(name); }
            }
        }
    }
    assert!(wrong.is_empty(), "complete and open, or neither: {wrong:?}");
}

/// Text pins are only for programs with work left.
#[test]
fn complete_programs_have_no_text_pins() {
    let programs = document().programs;
    for entry in fs::read_dir(root().join("tests/data")).unwrap() {
        let path = entry.unwrap().path();
        let data: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let Some(checks) = data["checks"].as_array() else { continue };
        for list in checks.iter().chain([&data]).filter_map(|item| item["programs"].as_array()) {
            for name in list {
                assert!(!programs.contains_key(name.as_str().unwrap()), "{}: {name} is complete", path.display());
            }
        }
    }
}
