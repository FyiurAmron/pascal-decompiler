//! Link prepared Pascal sources and retain the compiler's EXE, MAP, and TPU outputs.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::bundle_render::BundleFiles;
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
    /// The load image and relocation sites match, whatever the file bytes.
    pub image_exact: bool,
    /// Kinds of difference left in rows of unchanged size.
    pub differences: Vec<String>,
}

pub struct BundleToolchain<'a> {
    pub compiler: &'a Path,
    pub units: Option<&'a Path>,
    pub work_root: &'a Path,
    pub timeout: Option<i64>,
}

pub struct VerifiedBundleLink {
    pub files: BundleFiles,
    pub link: LinkedBundle,
    pub verification: BundleVerification,
}

#[derive(Default)]
pub struct VerificationReport {
    pub verified: bool,
    pub rounds: usize,
    pub rtl_unsafe: BTreeSet<i64>,
    /// Unresolved ledger differences and compiler rejections, including recovered ones.
    pub escalated: Vec<String>,
    pub aliases: BTreeSet<String>,
    pub alias_reverted: BTreeSet<String>,
    pub stock_system: Option<crate::system_recovery::StockCoverage>,
}

pub struct FailedBundleLink {
    pub files: BundleFiles,
    pub error: String,
}

pub struct VerifiedReconstruction {
    pub outcome: Result<VerifiedBundleLink, FailedBundleLink>,
    pub report: VerificationReport,
}

fn kept_aliases(files: &BundleFiles) -> BTreeSet<String> {
    files.sources.iter().filter_map(|(name, source)| {
        name.strip_suffix(".PAS")
            .filter(|_| source.contains(crate::system_recovery::ALIAS_NOTE))
            .map(str::to_owned)
    }).collect()
}

fn red_aliases(link: &VerifiedBundleLink) -> Vec<String> {
    let rows: HashMap<_, _> = link.verification.rows.iter().map(|row| (row.filename.as_str(), row)).collect();
    kept_aliases(&link.files).into_iter().filter(|name| {
        rows.get(format!("{name}.PAS").as_str()).is_none_or(|row| {
            row.content_diffs.unwrap_or(0) != 0 || row.orig_size != row.linked_size
        })
    }).collect()
}

#[cfg(test)]
#[path = "../../tests/native_helpers/demotion.rs"]
mod native_demotion;

// A ledger row can also describe a documentary copy, an OBJ wrapper or a
// source shadowed by a supplied TPU. None owns a Pascal body we can retry.
fn active_unit<'a>(filename: &str, files: &'a BundleFiles) -> Option<&'a str> {
    static HEADER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\A\s*(?:\{[^}]*\}\s*)*unit\s+([a-z_][a-z0-9_]*)\s*;").unwrap()
    });
    // A literal such as WriteLn('{$L TPD}') does not link an object.
    // Consume complete quoted strings and comments before trying another
    // directive opener, including the alternate (*$L ... *) spelling.
    static TOKENS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)'(?:''|[^'])*'|//[^\r\n]*|((?:\{|\(\*)\$L\s+)|\{[^}]*\}|\(\*.*?\*\)").unwrap()
    });
    let stem = filename.strip_suffix(".PAS")?;
    let source = files.sources.get(filename)?;
    if !HEADER.captures(source)?[1].eq_ignore_ascii_case(stem)
        || files.sources.keys().any(|name| name != filename && name.eq_ignore_ascii_case(filename))
        || crate::ledger::doc_only_name(source).is_some()
        || source.contains(crate::system_recovery::ALIAS_NOTE)
        || source.contains(crate::system_recovery::LINKED_NOTE)
        || TOKENS.captures_iter(source).any(|token| token.get(1).is_some())
        || files.binaries.keys().any(|name| name.rsplit_once('.').is_some_and(|(base, ext)| {
            base.eq_ignore_ascii_case(stem) && (ext.eq_ignore_ascii_case("OBJ") || ext.eq_ignore_ascii_case("TPU"))
        }))
    {
        return None;
    }
    Some(source)
}

fn source_paragraph(filename: &str, files: &BundleFiles) -> Option<i64> {
    static UNIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\ATPD([0-9A-F]{4})\.PAS\z").unwrap());
    let paragraph = i64::from_str_radix(&UNIT.captures(filename)?[1], 16).ok()?;
    let source = active_unit(filename, files)?;
    // A sibling-named unit loses its name and its paired TPU row on OBJ
    // fallback. Its provenance is evidence for comparison, not for demotion.
    if crate::ledger::tpu_symbols_source(source).is_some()
        || crate::ledger::origin_paragraph(source).is_some_and(|origin| origin != paragraph)
    {
        return None;
    }
    Some(paragraph)
}

fn demotion_plan(
    rows: &[LedgerRow], unsafe_units: &BTreeSet<i64>, main_file: &str, files: &BundleFiles,
) -> (BTreeSet<i64>, Vec<String>) {
    let mut demote = BTreeSet::new();
    let mut escalated = Vec::new();
    for row in rows {
        let diffs = row.content_diffs.unwrap_or(0);
        if diffs == 0 {
            continue;
        }
        let filename = &row.filename;
        if filename.eq_ignore_ascii_case(main_file) {
            escalated.push(format!("{filename}: {diffs} main diffs"));
        } else if row.orig_size != row.linked_size {
            let size = |value: Option<i64>| value.map_or_else(|| "None".to_owned(), |size| size.to_string());
            escalated.push(format!("{filename}: size {}/{}", size(row.orig_size), size(row.linked_size)));
        } else if let Some(paragraph) = source_paragraph(filename, files) {
            if unsafe_units.contains(&paragraph) {
                escalated.push(format!("{filename}: {diffs} diffs while demoted"));
            } else {
                demote.insert(paragraph);
            }
        } else {
            escalated.push(format!("{filename}: {diffs} diffs (no row demote)"));
        }
    }
    (demote, escalated)
}

fn rejected_source_unit(error: &str, files: &BundleFiles, main_file: &str) -> Option<i64> {
    // TPC rejects a recovered call missing its argument list with Error 88.
    // Only that complete, single-unit diagnostic warrants a source retry.
    static UNIT_ERROR: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i-u)\A(?:C:\\)?(TPD[0-9A-F]{4}\.PAS)\([1-9][0-9]*\): Error 88: "\(" expected\.?\z"#).unwrap()
    });
    let name = UNIT_ERROR.captures(error)?[1].to_ascii_uppercase();
    if name.eq_ignore_ascii_case(main_file) {
        return None;
    }
    source_paragraph(&name, files)
}

fn named_units(files: &BundleFiles) -> BTreeSet<(String, String, i64)> {
    files.sources.iter().filter_map(|(name, source)| {
        let symbols = crate::ledger::tpu_symbols_source(source)?;
        let paragraph = crate::ledger::origin_paragraph(source)?;
        active_unit(name, files)?;
        Some((name.clone(), symbols, paragraph))
    }).collect()
}

// A retry of another paragraph can indirectly park a named source. A clean
// OBJ ledger does not settle the earlier PAS and TPU comparisons.
fn check_named_units(
    named: &BTreeSet<(String, String, i64)>, files: &BundleFiles, rows: Option<&[LedgerRow]>,
) -> Vec<String> {
    let mut notes = Vec::new();
    if named.is_empty() {
        return notes;
    }
    let retained = named_units(files);
    for (file, symbols, paragraph) in named.difference(&retained) {
        notes.push(format!("{file}: lost TPU symbols from {symbols} at {paragraph:04X}h"));
    }
    let Some(rows) = rows else { return notes };
    for (file, _, _) in named.intersection(&retained) {
        let tpu = format!("{}.TPU", file.trim_end_matches(".PAS"));
        for name in [file, &tpu] {
            if !rows.iter().any(|row| row.filename == *name && row.content_diffs.is_some()) {
                notes.push(format!("{name}: missing named-unit comparison after retry"));
            }
        }
    }
    notes
}

fn retry_artifact(paragraph: i64, files: &BundleFiles) -> String {
    let stem = format!("TPD{paragraph:04X}");
    for extension in ["TPU", "OBJ"] {
        let filename = format!("{stem}.{extension}");
        if files.binaries.keys().any(|name| name.eq_ignore_ascii_case(&filename)) {
            return filename;
        }
    }
    let filename = format!("{stem}.PAS");
    if active_unit(&filename, files).is_some() { filename } else { format!("no active {filename}") }
}

fn reconstruction_error(retries: &[(i64, String)], error: String) -> String {
    if retries.is_empty() {
        return error;
    }
    let diagnostics = retries.iter().map(|(_, message)| message.as_str()).collect::<Vec<_>>().join("; ");
    format!("{diagnostics}; retry failed: {error}")
}

type RecoveredSystem = (VerifiedBundleLink, Option<crate::system_recovery::StockCoverage>);

fn verify_recovered_system(
    original: &[u8], files: &BundleFiles, main_file: &str, alias: &str, toolchain: &BundleToolchain<'_>,
) -> Option<RecoveredSystem> {
    use crate::system_recovery::{recovered_bundle, stock_coverage};

    let library = std::fs::read(toolchain.compiler.join("TURBO.TPL")).ok()?;
    let image = crate::mz::parse_mz_bytes(original).ok()?;
    // The variables start at either base, after the initialized data.
    let has_pointers = image.reloc_targets().into_iter().max()
        .is_some_and(|data| !crate::system_recovery::data_pointers(&image, data).is_empty());
    // A linked-prefix view trial has the same initialized bytes as the
    // original plan. Prefer the additional Pascal only on an exact link.
    let trial = files.low_prefix_trial.as_deref();
    let views = trial.is_some_and(|trial| trial.placed_prefix.is_some()
        && trial.sources.values().any(|source| crate::low_data::uses_prefix_view(source)));
    let plans = if views { [trial, Some(files)] } else { [Some(files), trial] };
    let (mut candidate, mut result) = plans.into_iter().flatten()
        .flat_map(|files| std::iter::once(files.clone()).chain(crate::runtime_operands::without_pad(files)))
        .flat_map(|files| [(files.clone(), 0x52), (files, 0x50)])
        .filter(|&(_, base)| base == 0x52 || has_pointers)
        .find_map(|(files, base)| {
            let candidate = recovered_bundle(&image, &files, main_file, alias, &library, base)?;
            let result = link_prepared_bundle(original, &candidate, toolchain).ok()?;
            result.verification.byte_exact.then_some((candidate, result))
        })?;
    candidate.binaries.shift_remove("SYSTEM.TPU");
    // Once the last raw helper call is gone, try the implicit stock
    // System alone. Keep the recovered project intact on any difference.
    let mut stock = candidate.clone();
    stock.sources.shift_remove(crate::system_recovery::SYSTEM_LINK_FILE);
    stock.binaries.shift_remove("SYSLINK.OBJ");
    for source in stock.sources.values_mut() {
        crate::system_recovery::SystemPlacement::Documentary.update_uses(source, "SYSLINK");
    }
    if let Ok(link) = link_prepared_bundle(original, &stock, toolchain) {
        if link.verification.byte_exact {
            let coverage = i64::from_str_radix(alias.strip_prefix("TPD")?, 16).ok()
                .and_then(|seg| stock_coverage(original, &link.link.executable, seg, seg, &library));
            return Some((link, coverage));
        }
    }
    let coverage = (|| {
        let control = link_prepared_bundle(original, &candidate, toolchain).ok()?;
        let executable = &control.link.executable;
        let control = crate::mz::parse_mz_bytes(executable).ok()?;
        let original_system = i64::from_str_radix(alias.strip_prefix("TPD")?, 16).ok()?;
        let linked_system = crate::exe::decode_main(&control).system_segment?;
        stock_coverage(original, executable, original_system, linked_system, &library)
    })();
    if let Some(coverage) = &coverage {
        coverage.annotate_bundle(&mut result.files);
    }
    Some((result, coverage))
}

/// Rebuild until the compiler ledger stops identifying changes to the source plan.
pub fn verify_reconstruction(
    original: &[u8], main_file: &str, toolchain: &BundleToolchain<'_>, max_rounds: usize,
    mut reconstruct: impl FnMut(&BTreeSet<i64>, &BTreeSet<String>, bool) -> Result<BundleFiles, String>,
) -> Result<VerifiedReconstruction, String> {
    verify_rounds(main_file, max_rounds, &mut reconstruct,
        |files| verify_with_constants(original, files, main_file, toolchain),
        |files, alias| verify_recovered_system(original, files, main_file, alias, toolchain))
}

/// Link the bundle. If the result differs and System is implicit, try again
/// with the initialized data of the program declared.
fn verify_with_constants(
    original: &[u8], files: &BundleFiles, main_file: &str, toolchain: &BundleToolchain<'_>,
) -> Result<VerifiedBundleLink, String> {
    let link = verify_prepared_bundle(original, files, toolchain)?;
    if link.verification.byte_exact || !kept_aliases(files).is_empty() {
        return Ok(link);
    }
    let candidates = std::fs::read(toolchain.compiler.join("TURBO.TPL")).ok()
        .zip(crate::mz::parse_mz_bytes(original).ok())
        .map(|(library, image)| crate::initialized_data::candidates(&image, files, main_file, &library));
    Ok(candidates.into_iter().flatten().find_map(|files| {
        verify_prepared_bundle(original, &files, toolchain).ok().filter(|link| link.verification.byte_exact)
    }).unwrap_or(link))
}

fn verify_rounds(
    main_file: &str, max_rounds: usize,
    mut reconstruct: impl FnMut(&BTreeSet<i64>, &BTreeSet<String>, bool) -> Result<BundleFiles, String>,
    mut verify: impl FnMut(&BundleFiles) -> Result<VerifiedBundleLink, String>,
    mut recover: impl FnMut(&BundleFiles, &str) -> Option<RecoveredSystem>,
) -> Result<VerifiedReconstruction, String> {
    if max_rounds == 0 {
        return Err("verification requires at least one round".into());
    }
    let mut report = VerificationReport::default();
    // Ledger discrepancies can be resolved by a later link. A compiler
    // rejection that changed the artifact must remain visible even then.
    let mut ledger_notes = Vec::new();
    let mut named = BTreeSet::new();
    let mut retries = Vec::new();
    let outcome = 'rounds: loop {
        report.rounds += 1;
        let round = report.rounds;
        let first = round == 1;
        let mut files = reconstruct(&report.rtl_unsafe, &report.alias_reverted, first)
            .map_err(|error| reconstruction_error(&retries, error))?;
        named.extend(named_units(&files));
        // An alias can fail against stock System before a source demotion fixes
        // the rest of the image. Give recovered System the updated plan.
        let retried_alias = (!first && report.alias_reverted.len() == 1)
            .then(|| reconstruct(&report.rtl_unsafe, &BTreeSet::new(), false).ok()).flatten();
        let recovery_files = retried_alias.as_ref().unwrap_or(&files);
        let aliases = kept_aliases(recovery_files);
        if let Some(alias) = aliases.first().filter(|_| aliases.len() == 1) {
            if let Some((result, coverage)) = recover(recovery_files, alias) {
                report.verified = true;
                if result.files.sources.contains_key(crate::system_recovery::SYSTEM_LINK_FILE) {
                    report.aliases.insert("SYSLINK".into());
                }
                report.stock_system = coverage;
                break 'rounds Ok(result);
            }
        }
        let mut red_round = 0;
        let link = loop {
            let link = match verify(&files) {
                Ok(link) => link,
                Err(error) => {
                    if let Some(paragraph) = rejected_source_unit(&error, &files, main_file)
                        .filter(|p| round < max_rounds && !report.rtl_unsafe.contains(p))
                    {
                        report.rtl_unsafe.insert(paragraph);
                        retries.push((paragraph, error));
                        continue 'rounds;
                    }
                    break 'rounds Err(FailedBundleLink { files, error });
                }
            };
            if red_round == 3 {
                break link;
            }
            let red = red_aliases(&link);
            if red.is_empty() {
                break link;
            }
            report.alias_reverted.extend(red);
            files = reconstruct(&report.rtl_unsafe, &report.alias_reverted, false)
                .map_err(|error| reconstruction_error(&retries, error))?;
            named.extend(named_units(&files));
            red_round += 1;
        };
        let (new, notes) = demotion_plan(&link.verification.rows, &report.rtl_unsafe, main_file, &link.files);
        for note in &notes {
            if !ledger_notes.contains(note) {
                ledger_notes.push(note.clone());
            }
        }
        if new.is_empty() || round == max_rounds {
            report.aliases = kept_aliases(&link.files);
            if new.is_empty() {
                report.verified = notes.is_empty();
            } else {
                report.rtl_unsafe.extend(new);
                ledger_notes.push("max rounds reached".into());
            }
            break 'rounds Ok(link);
        }
        report.rtl_unsafe.extend(new);
    };
    let files = match &outcome {
        Ok(link) => &link.files,
        Err(failure) => &failure.files,
    };
    for (paragraph, error) in retries {
        report.escalated.push(format!("{error} (retry: {})", retry_artifact(paragraph, files)));
    }
    if let Err(failure) = &outcome {
        report.escalated.push(failure.error.clone());
    }
    let retry_rows = outcome.as_ref().ok().filter(|_| report.rounds > 1 || !report.alias_reverted.is_empty())
        .map(|link| link.verification.rows.as_slice());
    let lost = check_named_units(&named, files, retry_rows);
    report.verified &= lost.is_empty();
    if !report.verified {
        report.escalated.extend(ledger_notes);
        report.escalated.extend(lost);
    }
    Ok(VerifiedReconstruction { outcome, report })
}

/// The DOS post-link helper takes the same three fields as the native linker.
pub fn prefix_arguments(source: &str) -> Result<Option<String>, String> {
    Ok(crate::main_prefix::PrefixPlacement::from_source(source)?.map(|p| {
        let word = p.shadow.map_or_else(|| "-".into(), |w| format!("{w:04X}"));
        format!("{:04X} {:04X} {word}", p.size, p.anchor)
    }))
}

/// Carry the same stock unit replacements into an independent DOS build.
pub fn project_library(files: &BundleFiles, compiler: &Path) -> Option<Vec<u8>> {
    let mut provided: Vec<_> = files.binaries.iter().filter(|(name, _)| name.ends_with(".TPU")).collect();
    if provided.is_empty() { return None; }
    let mut library = std::fs::read(compiler.join("TURBO.TPL")).ok()?;
    provided.sort_unstable_by_key(|(name, _)| *name);
    let mut changed = false;
    for (_, bytes) in provided {
        if let Some(patched) = crate::tpu_layout::splice_library_unit(&library, bytes) {
            library = patched;
            changed = true;
        }
    }
    changed.then_some(library)
}

fn prepared_objects(files: &BundleFiles, compiler: &Path, backed: &HashSet<String>) -> IndexMap<String, Vec<u8>> {
    let mut objects = IndexMap::new();
    for (filename, bytes) in &files.binaries {
        if filename.starts_with('_') {
            continue;
        }
        if filename.ends_with(".TPU") {
            objects.insert(filename.to_uppercase(), bytes.clone());
        } else if filename.strip_suffix(".OBJ").is_some_and(|stem| !backed.contains(&stem.to_lowercase())) {
            objects.insert(filename.clone(), bytes.clone());
        }
    }
    if let Some(library) = project_library(files, compiler) {
        objects.insert("TURBO.TPL".into(), library);
    }
    objects
}

fn prepared_sources(files: &BundleFiles, backed: &HashSet<String>) -> IndexMap<String, String> {
    files.sources.iter().filter_map(|(filename, source)| {
        let stem = filename.strip_suffix(".PAS")?;
        (!backed.contains(stem.trim_start_matches('_').to_lowercase().as_str()))
            .then(|| (stem.to_owned(), source.clone()))
    }).collect()
}

fn apply_tpu_images<'a>(
    files: &mut BundleFiles, images: impl IntoIterator<Item = (&'a String, &'a Vec<u8>)>,
) {
    for (name, bytes) in images {
        let Some(stem) = name.strip_suffix(".TPU") else { continue };
        let pas = format!("{stem}.PAS");
        let object = format!("{stem}.OBJ");
        if let Some(source) = files.sources.shift_remove(&pas) {
            let audit = source.replacen(&format!("unit {stem};"), &format!("unit _{stem};"), 1)
                .replace(&format!("{{$L {object}}}"), &format!("{{$L _{object}}}"));
            files.sources.insert(format!("_{pas}"), audit);
            if let Some(bytes) = files.binaries.shift_remove(&object) {
                files.binaries.insert(format!("_{object}"), bytes);
            }
        }
        files.binaries.insert(name.clone(), bytes.clone());
    }
}

#[cfg(test)]
#[path = "../../tests/native_helpers/system_placement.rs"]
mod system_placement_tests;

#[cfg(test)]
mod image_comparison_tests {
    use super::*;

    #[test]
    fn respelled_relocations_keep_the_image_but_not_the_file() {
        let original = include_bytes!("../../corpus/BUBBLE.EXE");
        let mut linked = LinkedBundle { executable: original.to_vec(), map: Vec::new(), minted_tpus: IndexMap::new() };
        let check = |linked: &LinkedBundle| {
            let result = linked.verify(original, &IndexMap::new()).unwrap();
            (result.byte_exact, result.image_exact)
        };
        assert_eq!(check(&linked), (true, true));
        // Move the first entry one paragraph without changing its site.
        let table = usize::from(u16::from_le_bytes([original[24], original[25]]));
        let word = |at: usize| u16::from_le_bytes([original[at], original[at + 1]]);
        let (offset, segment) = (word(table), word(table + 2));
        let (offset, segment) = if offset >= 16 { (offset - 16, segment + 1) } else { (offset + 16, segment - 1) };
        linked.executable[table..table + 2].copy_from_slice(&offset.to_le_bytes());
        linked.executable[table + 2..table + 4].copy_from_slice(&segment.to_le_bytes());
        assert_eq!(check(&linked), (false, true));
        linked.executable[table] ^= 1;
        assert_eq!(check(&linked), (false, false));
    }
}

#[cfg(test)]
mod tpu_exclusion_tests {
    use super::*;
    use crate::ledger::{patch_tag_name, shadowed, tpu_source};

    #[test]
    fn bundle_tpu_wins_by_exclusion() {
        let mut files = BundleFiles {
            sources: [
                ("OTCHLAN.PAS", "program Otchlan;\nuses Crt1;\nbegin\nend.\n"),
                ("Crt1.PAS", concat!("unit Crt1;\n{ patch Crt.1 }\n{ original paragraph 1B4Ch }\n",
                    "interface\nprocedure ClrScr; far;\n{$L Crt1.OBJ}\nimplementation\n",
                    "procedure ClrScr; external;\nbegin\n  P000D;\nend.\n")),
                ("TPD0CFB.PAS", concat!("unit TPD0CFB;\ninterface\nprocedure TPDR0CFB;\n",
                    "{$L TPD0CFB.OBJ}\nimplementation\nprocedure TPDR0CFB; external;\nend.\n")),
                ("_TPD1B44.PAS", concat!("unit _TPD1B44;\n",
                    "{ documentation only: stdlib Dos equivalent, never linked }\ninterface\nend.\n")),
            ].into_iter().map(|(name, text)| (name.into(), text.into())).collect(),
            binaries: ["Crt1.OBJ", "TPD0CFB.OBJ", "_TPD1B44.OBJ"].into_iter()
                .map(|name| (name.into(), b"obj".to_vec())).collect(),
            ..BundleFiles::default()
        };
        let filename = "Crt1.TPU".to_owned();
        apply_tpu_images(&mut files, [(&filename, &b"tpu".to_vec())]);
        assert_eq!(files.binaries[&filename], b"tpu");
        assert!(!files.sources.contains_key("Crt1.PAS"));
        assert!(!files.binaries.contains_key("Crt1.OBJ"));
        let side = files.sources["_Crt1.PAS"].clone();
        assert!(side.starts_with("unit _Crt1;\n"));
        assert!(side.contains("{$L _Crt1.OBJ}"));
        assert!(side.contains("{ patch Crt.1 }"));
        assert!(side.contains("{ original paragraph 1B4Ch }"));
        assert_eq!(files.binaries["_Crt1.OBJ"], b"obj");
        let ledger = files.ledger_files();
        assert!(shadowed("_Crt1.PAS", &ledger));
        assert!(!shadowed("_TPD1B44.PAS", &ledger));
        assert!(!shadowed("TPD0CFB.PAS", &ledger));
        assert_eq!(tpu_source(&ledger, "Crt1"), side);
        assert_eq!(patch_tag_name(&side).as_deref(), Some("Crt.1"));
        assert_eq!(patch_tag_name("unit X;\n"), None);
        let backed = ["crt1".into()].into();
        assert_eq!(prepared_objects(&files, Path::new(""), &backed), [
            ("CRT1.TPU".into(), b"tpu".to_vec()), ("TPD0CFB.OBJ".into(), b"obj".to_vec()),
        ].into());
        let sources = prepared_sources(&files, &backed);
        assert_eq!(sources.keys().map(String::as_str).collect::<HashSet<_>>(),
            HashSet::from(["OTCHLAN", "TPD0CFB", "_TPD1B44"]));
        assert!(!sources.contains_key("Crt1") && !sources.contains_key("_Crt1"));
        apply_tpu_images(&mut files, [(&filename, &b"tpu2".to_vec())]);
        assert_eq!(files.sources["_Crt1.PAS"], side);
    }
}

#[cfg(test)]
mod native_otchlan_objects {
    use super::*;
    use std::sync::OnceLock;

    fn bundle() -> &'static BundleFiles {
        static FILES: OnceLock<BundleFiles> = OnceLock::new();
        FILES.get_or_init(|| {
            let root = Path::new(env!("CARGO_MANIFEST_DIR"));
            crate::exe_bundle::reconstruct_exe_bundle_with_splice(
                include_bytes!("../../corpus/OTCHLAN.EXE"), Path::new("OTCHLAN.EXE"), root,
                crate::toolchain::system_symbols_at(root).as_ref(), Some(&Default::default()),
                &Default::default(), false,
            ).unwrap()
        })
    }

    #[test]
    fn otchlan_demotes_stock_dos_unit() {
        let files = bundle();
        assert!(!files.sources.contains_key("TPD1B44.PAS"));
        assert!(files.sources.contains_key("_TPD1B44.PAS"));
        assert!(!files.binaries.contains_key("TPD1B44.OBJ"));
        assert!(files.binaries.contains_key("_TPD1B44.OBJ"));
        assert!(!prepared_objects(files, Path::new(""), &["crt".into()].into()).contains_key("_TPD1B44.OBJ"));
        assert!(!files.sources.contains_key("TPD1B4C.PAS"));
        assert!(files.binaries.contains_key("Crt.TPU"));
        assert!(files.sources.contains_key("Crt.PAS"));
        assert!(files.binaries.contains_key("Crt.OBJ"));
        for filename in ["OTCHLAN.PAS", "TPD0D57.PAS"] {
            assert!(files.sources[filename].lines().filter_map(|line| {
                line.strip_prefix("uses ")?.strip_suffix(';')
            }).flat_map(|line| line.split(',')).any(|unit| unit.trim() == "Dos"), "{filename}");
        }
    }

    #[test]
    #[ignore = "requires the installed Turbo Pascal 7.01 compiler library"]
    fn library_carries_the_provided_crt_unit() {
        use crate::tpu_layout::split_library;

        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let compiler = crate::emu::verified_compiler_at(root, "7.01").unwrap();
        let stock = std::fs::read(compiler.join("TURBO.TPL")).unwrap();
        let files = bundle();
        let objects = prepared_objects(files, &compiler, &["crt".into()].into());
        assert!(objects.contains_key("TURBO.TPL"));
        let patched = split_library(&objects["TURBO.TPL"]).unwrap();
        let stock = split_library(&stock).unwrap();
        assert_eq!(patched.iter().map(|image| &image.name).collect::<Vec<_>>(),
            stock.iter().map(|image| &image.name).collect::<Vec<_>>());
        for (new, original) in patched.iter().zip(stock.iter()) {
            if new.name == "Crt" {
                assert_eq!(new.bytes, files.binaries["Crt.TPU"]);
                assert_ne!(original.bytes, files.binaries["Crt.TPU"]);
            } else {
                assert_eq!(new.bytes, original.bytes, "{}", new.name);
            }
        }
    }
}

/// Link a prepared bundle with provided TPUs and its original init entries.
pub fn verify_prepared_bundle(
    original: &[u8], files: &BundleFiles, toolchain: &BundleToolchain<'_>,
) -> Result<VerifiedBundleLink, String> {
    let baseline = link_prepared_bundle(original, files, toolchain);
    if baseline.as_ref().is_ok_and(|link| link.verification.byte_exact) {
        return baseline;
    }
    if let Some(trial) = files.low_prefix_trial.as_deref() {
        if let Ok(link) = link_prepared_bundle(original, trial, toolchain) {
            if link.verification.byte_exact {
                return Ok(link);
            }
        }
    }
    baseline
}

fn link_prepared_bundle(
    original: &[u8], files: &BundleFiles, toolchain: &BundleToolchain<'_>,
) -> Result<VerifiedBundleLink, String> {
    static PATCH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{\s*patch\s+([A-Za-z_]\w*)\.(\d+)\s*\}").unwrap());
    static INIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{\s*tpdecomp init-entry:\s*([A-Za-z_]\w*)\s*\}").unwrap());
    let backed: HashSet<_> = files.binaries.keys().filter_map(|name| {
        name.strip_suffix(".TPU").map(str::to_lowercase)
    }).collect();
    let main = files.sources.iter().find_map(|(filename, source)| {
        filename.strip_suffix(".PAS").filter(|_| crate::ledger::is_program(source))
    }).ok_or("link produced no EXE")?;
    let sources = prepared_sources(files, &backed);
    let mut init_entries = IndexMap::new();
    let mut patch_units = HashSet::new();
    for (filename, source) in &files.sources {
        let Some(stem) = filename.strip_suffix(".PAS") else { continue };
        if let Some(capture) = INIT.captures(source) {
            init_entries.insert(stem.to_owned(), capture[1].to_owned());
        }
        if PATCH.is_match(source) {
            patch_units.insert(stem.to_owned());
        }
    }
    let objects = prepared_objects(files, toolchain.compiler, &backed);
    let build = CompilerBuild {
        compiler: toolchain.compiler, units: toolchain.units, work_root: toolchain.work_root,
        sources: &sources, timeout: toolchain.timeout, objects: Some(&objects), mtimes: &HashMap::new(),
    };
    let link = link_bundle(&build, main, &patch_units, &init_entries).map_err(|error| error.to_string())?;
    let mut applied = files.clone();
    applied.low_prefix_trial = None;
    let mut provided: Vec<_> = files.binaries.iter().filter(|(name, _)| name.ends_with(".TPU")).collect();
    provided.sort_unstable_by_key(|(name, _)| *name);
    apply_tpu_images(&mut applied, link.minted_tpus.iter().chain(provided.into_iter()
        .filter(|(name, _)| !link.minted_tpus.contains_key(*name))));
    let verification = link.verify(original, &applied.ledger_files())?;
    Ok(VerifiedBundleLink { files: applied, link, verification })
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
        let differences = rows.iter().filter_map(|row| {
            let found = crate::ledger::row_differences(&original_mz, &linked_mz, bundle, row)?;
            Some(format!("{}: {}", row.filename, found.describe()))
        }).collect();
        // An entry can name the same site through a different segment.
        let entry = |mz: &crate::mz::Mz| (mz.cs, mz.ip);
        let image_exact = original_mz.image == linked_mz.image && entry(&original_mz) == entry(&linked_mz)
            && original_mz.relocs.len() == linked_mz.relocs.len()
            && original_mz.reloc_linear() == linked_mz.reloc_linear();
        Ok(BundleVerification { byte_exact: original == self.executable, image_exact, rows, differences })
    }
}

#[derive(Debug)]
pub enum LinkError {
    Compiler(CompileError),
    NoExecutable(String),
    NoMap,
    PrefixPlacement(String),
}

impl std::fmt::Display for LinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Compiler(error) => error.fmt(f),
            Self::NoExecutable(log) if !log.is_empty() => f.write_str(log),
            Self::NoExecutable(_) => f.write_str("link produced no EXE"),
            Self::NoMap => f.write_str("link produced no MAP"),
            Self::PrefixPlacement(error) => f.write_str(error),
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
    let repointed: IndexMap<_, _> = outputs.iter().filter_map(|(name, original)| {
        let stem = name.strip_suffix(".TPU")?;
        let patched = if let Some(procedure) = init_entries.get(stem) {
            crate::tpu_layout::repoint_init(original, procedure)?
        } else if patch_units.contains(stem) && !objects.keys().any(|key| key.eq_ignore_ascii_case(name)) {
            crate::tpu_layout::repoint_object_init(original)?
        } else {
            return None;
        };
        (patched != *original).then_some((name.clone(), patched))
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
    if let Some(text) = build.sources.get(main) {
        if let Some(placement) = crate::main_prefix::PrefixPlacement::from_source(text)
            .map_err(LinkError::PrefixPlacement)?
        {
            crate::main_prefix::place(&mut executable, &mut map, placement)
                .map_err(LinkError::PrefixPlacement)?;
        }
    }
    Ok(LinkedBundle { executable, map, minted_tpus })
}
