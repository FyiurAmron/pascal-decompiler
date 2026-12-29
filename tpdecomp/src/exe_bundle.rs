//! Prepare native TP 7.0 project bundles from linked code and System evidence.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

use indexmap::IndexMap;

use crate::artifact::pascal_identifier;
use crate::bundle_data::{ownership_evidence, plan_bundle_variables, system_data_range,
    variable_evidence, variable_symbols, ForeignData};
use crate::bundle_layout_evidence::LayoutEvidence;
use crate::bundle_object::{emit_object_unit, object_init, ObjectInit, ObjectPublic, ObjectUnit};
use crate::bundle_plan::{bundle_relocations, group_units, resolve_entry_collisions,
    startup_init_order, startup_uses_order};
use crate::bundle_render::{prepare_unit_candidates, BundleFiles, PreparedUnitRoutines};
use crate::data_layout::{DataItem, GlobalLayouts, GlobalRecord, KindChanges, TableLayout};
use crate::exe::{bundle_layout, qualify_segments, split_main, unit_init_entries, SegmentKind};
use crate::main_text::{reconstruct_main_70_with_splice, pre_entry_unit_splice_enabled, MainBundleGlobals, MainBundleSymbols, MainEmission};
use crate::low_data::{self, LowDataPlan};
use crate::mz::Mz;
use crate::stock_catalog::StockCatalog;
use crate::span_cache::UnitCache;
use crate::toolchain::{bundled_tpls_at, SystemSymbols};
use crate::unit_text::{render_linked_procedures_with_relay, LinkedProcedureOptions, RelayNames, UnitDeclarations, UnitPreamble};

pub fn main_program_file(path: &Path) -> String {
    format!("{}.PAS", pascal_identifier(path, 'P', "Prog").to_ascii_uppercase())
}

fn sibling_directory(path: &Path) -> &Path {
    path.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."))
}

pub fn reconstruct_exe_bundle(
    raw: &[u8], path: &Path, root: &Path, symbols: Option<&SystemSymbols>,
) -> Result<BundleFiles, String> {
    reconstruct_exe_bundle_with_policy(raw, path, root, symbols, None, &BTreeSet::new())
}

/// Plan an explicitly unlinked project, allowing dependencies between source units.
pub fn reconstruct_exe_bundle_without_ledger(
    raw: &[u8], path: &Path, root: &Path, symbols: Option<&SystemSymbols>,
) -> Result<BundleFiles, String> {
    reconstruct_exe_project(raw, path, root, symbols, ProjectMode::Unlinked, None)
}

/// Announce the analysis and segment classification for the initial plan.
pub fn reconstruct_exe_bundle_with_progress(
    raw: &[u8], path: &Path, root: &Path, symbols: Option<&SystemSymbols>, progress: &mut dyn FnMut(&str),
) -> Result<BundleFiles, String> {
    reconstruct_exe_project(raw, path, root, symbols, ProjectMode::Unlinked, Some(progress))
}

/// Write a source in the language of the compiler. Without `asm` statements
/// there is no `far` directive either.
fn compiler_source(source: String, profile: crate::compiler_profile::CompilerProfile) -> String {
    if profile.assembler {
        return source;
    }
    let source = crate::inline_text::far_headers(&crate::inline_text::inline_assembly(&source));
    crate::s1b_compose::data_scan::typed_files(&source).replace(crate::main_text::DATA_BASE_NOTE, "\n")
}

/// Build the bundle and emit only its main file, without sibling TPU names.
pub fn reconstruct_exe_main(
    raw: &[u8], path: &Path, root: &Path, symbols: Option<&SystemSymbols>,
    progress: &mut dyn FnMut(&str),
) -> Result<String, String> {
    let plan = reconstruct_bundle_plan(
        raw, path, root, symbols, None, UnitPolicy::MainOnly,
        pre_entry_unit_splice_enabled(), None, Some(&mut *progress),
    );
    let source = match plan.and_then(|mut bundle| {
        bundle.sources.shift_remove(&main_program_file(path)).ok_or_else(|| "bundle has no main program source".into())
    }) {
        Ok(source) => source,
        Err(bundle_error) => {
            progress(&format!("  bundle unavailable: {bundle_error}; reconstructing main independently"));
            let source = crate::main_text::reconstruct_main_70_with_symbols(raw, path, crate::config::active().comments, symbols)
                .map_err(|error| format!("{error} (bundle: {bundle_error})"))?;
            compiler_source(source, crate::compiler_profile::CompilerProfile::detect(raw))
        }
    };
    progress(&format!("emit: {} lines", source.lines().count()));
    Ok(source)
}

/// Keep System aliases only when the verifier can confirm or revert them.
pub fn reconstruct_exe_bundle_with_policy(
    raw: &[u8], path: &Path, root: &Path, symbols: Option<&SystemSymbols>,
    rejected_aliases: Option<&BTreeSet<String>>, force_objects: &BTreeSet<i64>,
) -> Result<BundleFiles, String> {
    reconstruct_exe_bundle_with_splice(raw, path, root, symbols, rejected_aliases, force_objects,
        pre_entry_unit_splice_enabled())
}

/// Build the plan with an explicit whole-shell splice choice.
pub fn reconstruct_exe_bundle_with_splice(
    raw: &[u8], path: &Path, root: &Path, symbols: Option<&SystemSymbols>,
    rejected_aliases: Option<&BTreeSet<String>>, force_objects: &BTreeSet<i64>, splice_main: bool,
) -> Result<BundleFiles, String> {
    reconstruct_bundle_plan(raw, path, root, symbols, rejected_aliases, UnitPolicy::Objects(force_objects), splice_main,
        Some(sibling_directory(path)), None)
}

/// Retry equal-size code discrepancies with runtime helper lifts disabled.
/// A retry is still eligible for Pascal source and for ledger comparison.
pub fn reconstruct_exe_bundle_for_link(
    raw: &[u8], path: &Path, root: &Path, symbols: Option<&SystemSymbols>,
    rejected_aliases: &BTreeSet<String>, rtl_unsafe: &BTreeSet<i64>,
) -> Result<BundleFiles, String> {
    let mode = ProjectMode::Verify { rejected_aliases, rtl_unsafe };
    reconstruct_exe_project(raw, path, root, symbols, mode, None)
}

/// Only verifier feedback can reject a candidate. Tool availability does
/// not change which source dependencies are considered in the first plan.
pub enum ProjectMode<'a> {
    Unlinked,
    Verify { rejected_aliases: &'a BTreeSet<String>, rtl_unsafe: &'a BTreeSet<i64> },
}

pub fn reconstruct_exe_project(
    raw: &[u8], path: &Path, root: &Path, symbols: Option<&SystemSymbols>,
    mode: ProjectMode<'_>, progress: Option<&mut dyn FnMut(&str)>,
) -> Result<BundleFiles, String> {
    let (rejected, policy) = match mode {
        ProjectMode::Unlinked => (None, UnitPolicy::Normal),
        ProjectMode::Verify { rejected_aliases, rtl_unsafe } =>
            (Some(rejected_aliases), UnitPolicy::NoHelpers(rtl_unsafe)),
    };
    reconstruct_bundle_plan(raw, path, root, symbols, rejected, policy,
        pre_entry_unit_splice_enabled(), Some(sibling_directory(path)), progress)
}

#[derive(Clone, Copy)]
enum UnitPolicy<'a> {
    Normal,
    /// Only the main source is kept, so it cannot depend on a prefix object.
    MainOnly,
    Objects(&'a BTreeSet<i64>),
    NoHelpers(&'a BTreeSet<i64>),
}

fn reconstruct_bundle_plan(
    raw: &[u8], path: &Path, root: &Path, symbols: Option<&SystemSymbols>,
    rejected_aliases: Option<&BTreeSet<String>>, policy: UnitPolicy<'_>, splice_main: bool,
    tpu_dir: Option<&Path>, progress: Option<&mut dyn FnMut(&str)>,
) -> Result<BundleFiles, String> {
    let mut caches = HashMap::new();
    let (mut files, changes, mut names, mut can_trial) = reconstruct_bundle_attempt(
        raw, path, root, symbols, rejected_aliases, policy, splice_main,
        tpu_dir, None, None, false, None, &mut caches, progress,
    )?;
    let mut applied_changes = None;
    if let Some(changes) = changes.as_ref() {
        if let Ok((refined, _, refined_names, trial)) = reconstruct_bundle_attempt(
            raw, path, root, symbols, rejected_aliases, policy, splice_main,
            tpu_dir, Some(changes), None, false, None, &mut caches, None,
        ) {
            files = refined;
            names = refined_names;
            applied_changes = Some(changes);
            can_trial = trial;
        }
    }
    let mut applied_relay = None;
    if !names.is_empty() {
        let relay = RelayNames {
            placeholders: names.iter().map(|(old, new)| (new.clone(), old.clone())).collect(),
            restored: names,
        };
        if let Ok((relaid, _, relaid_names, trial)) = reconstruct_bundle_attempt(
            raw, path, root, symbols, rejected_aliases, policy, splice_main,
            tpu_dir, applied_changes, Some(&relay), false, None, &mut caches, None,
        ) {
            if relaid_names == relay.restored {
                files = relaid;
                can_trial = trial;
                applied_relay = Some(relay);
            }
        }
    }
    if can_trial && tpu_dir.is_some() {
        if let Ok((candidate, _, _, _)) = reconstruct_bundle_attempt(
            raw, path, root, symbols, rejected_aliases, policy, splice_main,
            tpu_dir, applied_changes, applied_relay.as_ref(), true, None, &mut caches, None,
        ) {
            files.low_prefix_trial = Some(Box::new(candidate));
        }
    }
    let rules = crate::mz::parse_mz_bytes(raw).map(|mut image| {
        image.profile = crate::compiler_profile::CompilerProfile::detect(raw);
        crate::word_signs::rules(&image)
    }).unwrap_or_default();
    let mut files = present_bundle(files, rules);
    let profile = crate::compiler_profile::CompilerProfile::detect(raw);
    for source in files.sources.values_mut() {
        *source = compiler_source(std::mem::take(source), profile);
    }
    Ok(files)
}

fn present_bundle(mut files: BundleFiles, rules: crate::source_types::WordRules) -> BundleFiles {
    crate::bundle_data::name_random_seed(&mut files.sources);
    crate::source_layout::refine(&mut files.sources, rules);
    if let Some(trial) = &mut files.low_prefix_trial {
        crate::bundle_data::name_random_seed(&mut trial.sources);
        crate::source_layout::refine(&mut trial.sources, rules);
    }
    if crate::config::active().comments {
        files
    } else {
        files.without_notes()
    }
}

type BundleAttempt = (BundleFiles, Option<KindChanges>, HashMap<String, String>, bool);

struct OwnerRetry<'a> {
    host: Option<i64>,
    decoded: &'a [i64],
    audits: &'a IndexMap<String, String>,
}

fn reconstruct_bundle_attempt(
    raw: &[u8], path: &Path, root: &Path, symbols: Option<&SystemSymbols>,
    rejected_aliases: Option<&BTreeSet<String>>, policy: UnitPolicy<'_>, splice_main: bool,
    tpu_dir: Option<&Path>,
    kind_changes: Option<&KindChanges>, relay_names: Option<&RelayNames>,
    trial_low_prefix: bool,
    retry: Option<OwnerRetry<'_>>,
    caches: &mut HashMap<i64, UnitCache>,
    mut progress: Option<&mut dyn FnMut(&str)>,
) -> Result<BundleAttempt, String> {
    let announcement = progress.as_mut().map(|callback| &mut **callback as &mut dyn FnMut(&str));
    let (image, main) = crate::exe::analyse_main(raw, announcement)?;
    let system = main.system_segment.ok_or("main block has no System segment")?;
    if let Some(log) = &mut progress {
        log("segments: scanning stock windows");
    }
    let libraries = bundled_tpls_at(root).map_err(|error| error.to_string())?;
    let segments = qualify_segments(&image, Some(system), &libraries);
    if let Some(callback) = progress.as_mut() {
        let units = segments.iter().filter(|segment| segment.kind == SegmentKind::Unit).count();
        let systems = segments.iter().filter(|segment| segment.kind == SegmentKind::System).count();
        callback(&format!("bundle: {units} unit segments, {systems} System segments"));
    }
    let kinds: HashMap<_, _> = segments.iter().map(|segment| (segment.paragraph, segment.kind)).collect();
    if let Some(log) = &mut progress {
        log("entries: deriving unit entries");
    }
    let mut layout = bundle_layout(&image, |paragraph| kinds.get(&paragraph).copied());
    let inits = unit_init_entries(&main.instructions);
    let catalog = StockCatalog::for_image(root, &image);
    let patches = crate::stock_catalog::PatchedUnit::discover(root);
    let (stock, matched_patches) = catalog.bind_with_patches(&image, &mut layout, &kinds, &inits, &patches);
    if let Some(log) = &mut progress {
        let count: usize = layout.entries.values().map(IndexMap::len).sum();
        log(&format!("  entries: {count} unit entries"));
    }
    let mut provided_tpus = IndexMap::new();
    let mut repoints = stock.repoints;
    for segment in &segments {
        let paragraph = segment.paragraph;
        let Some(&patch) = matched_patches.get(&paragraph) else { continue };
        if layout.entries.get(&paragraph).is_some_and(|entries| entries.iter().any(|(&offset, name)| {
            inits.get(&paragraph) != Some(&offset) && *name == format!("P{offset:04X}")
        }))
        {
            continue;
        }
        let Some(fixups) = crate::stock_catalog::demotion_repoints(
            &image, &layout, &kinds, paragraph, &stock.demoted,
        ) else { continue };
        repoints.extend(fixups);
        layout.units[&paragraph].0.clone_from(&patch.name);
        provided_tpus.insert(paragraph, patch);
    }
    let patched: HashSet<_> = provided_tpus.keys().copied().collect();
    let units = stock.providers.values().cloned().collect();
    let (signatures, types) = catalog.interfaces(root, &units);
    let stock_procedures = if crate::config::active().layout_flags().runtime_evidence {
        crate::stock_calls::stock_procedures(&stock.providers, &layout.entries, &signatures, &types)
    } else {
        Default::default()
    };
    let demoted: HashMap<_, _> = stock.demoted.into_iter().collect();
    let demoted_paragraphs: HashSet<_> = demoted.keys().copied().collect();
    if crate::config::active().layout_flags().runtime_evidence {
        // The method tables of a unit name procedures without a far call.
        for (_, paragraph, offset) in crate::system_recovery::data_pointers(&image, layout.data_paragraph) {
            if layout.units.contains_key(&paragraph) && !demoted_paragraphs.contains(&paragraph)
                && !patched.contains(&paragraph) && paragraph != system
                && layout.bounds.get(&paragraph).is_some_and(|&(start, end)| offset < end as i64 - start as i64)
            {
                let entries = layout.entries.entry(paragraph).or_default();
                let name = entries.entry(offset).or_insert_with(|| format!("P{offset:04X}")).clone();
                entries.sort_unstable_keys();
                layout.extra_publics.entry(paragraph).or_default().entry(name).or_insert(offset);
            }
        }
    }
    // A relocation-free, mostly empty System range may already be part
    // of the preceding object. Its base public belongs to that host.
    let system_host = layout.hosts.get(&system).copied();
    let system_symbols = layout.units.shift_remove(&system).or_else(|| {
        let host = layout.units.get(&system_host?)?;
        Some((host.0.clone(), format!("TPDR{system:04X}")))
    }).ok_or("missing System segment")?;
    let size = segments.iter().find(|segment| segment.paragraph == system)
        .ok_or("missing System code segment")?.size;
    let init = inits.get(&system).copied();
    let matches = catalog.match_segment(&image, system, size, init).ok_or("invalid System bounds")?;
    let stock_system = matches.code.iter().any(|hit| hit.block.unit.eq_ignore_ascii_case("System"));
    let stock_note = matches.note();
    let mut sources = IndexMap::new();
    let mut array_copies = Vec::new();
    let mut binaries = IndexMap::new();
    let mut span_counts = std::collections::BTreeMap::new();
    let mut decoded = HashSet::new();
    let mut audits = IndexMap::<String, String>::new();
    let mut main_symbols = MainBundleSymbols::default();
    if !stock_procedures.0.is_empty() {
        main_symbols.stock_procedures = Some(std::sync::Arc::new(stock_procedures.0.clone()));
        main_symbols.stock_records = Some(std::sync::Arc::new(stock_procedures.1.clone()));
    }
    let mut low_data_plan = None;
    let mut can_trial_low_prefix = false;
    let mut main_prefix_fields = Vec::new();
    // Unknown System bytes must stay in the extracted object. Without a
    // stock match we have no basis for substituting the compiler's library.
    let system_pinned = !stock_system;
    // A linked object can call System through the alias as well.
    let mut object_calls = false;
    let mut pad_owner = None;
    let mut split_storage = None;
    let mut padding = HashSet::new();
    let mut vote_layout = None;
    let mut votes = Vec::new();
    let mut unit_relocation_targets = IndexMap::new();
    let mut object_entry_names = HashSet::new();
    let system_range = system_data_range(&image, layout.data_paragraph);
    let mut prefix_readers = Vec::new();
    let mut filler_readers = Vec::new();
    let prefix_system = system_range.as_ref().filter(|range| range.start >= 8 && tpu_dir.is_some()
        && !trial_low_prefix).and_then(|range| {
        libraries.values().find_map(|library| {
            crate::system_recovery::recover_system(&image, system, library).filter(|provider| {
                provider.data_paragraph == layout.data_paragraph
                    && provider.pointers.is_empty() && provider.data_prefix.starts_with(&[0, 0])
                    && provider.data_prefix.len() as i64 == range.start
            })
        })
    });
    // Both the debug budget and final renames must use the same assignment
    // of sibling TPUs, including any filler absorbed into a unit's extent.
    let siblings = tpu_dir.filter(|_| !layout.units.is_empty()).map(|directory| {
        let bounds = layout.units.keys().map(|&para| (para, layout.bounds[&para])).collect();
        crate::tpu_match::match_tpu_units(&image.image, &image.reloc_linear(), &bounds, directory)
    }).unwrap_or_default();
    if !layout.units.is_empty() {
        let requirements = unit_requirements(&image, &layout, system, &kinds, &demoted_paragraphs)?;
        resolve_entry_collisions(&mut layout, &patched);
        if system_host.is_none() {
            layout.units.insert(system, system_symbols.clone());
        }
        let mut relocations = bundle_relocations(&image, &layout, &repoints);
        layout.units.shift_remove(&system);
        relocations.dependencies.shift_remove(&system);
        for targets in relocations.dependencies.values_mut() {
            targets.remove(&system);
        }
        for &paragraph in layout.units.keys() {
            // A documentary library object never links. Keep its original
            // reference to the data head exported by the companion object.
            if demoted_paragraphs.contains(&paragraph) && layout.hosts.contains_key(&layout.data_paragraph) {
                continue;
            }
            relocations.set_data_carrier(&image, &layout, paragraph, "Input");
        }
        let per_owner = std::env::var_os("TPDECOMP_PER_OWNER_LINK").as_deref() == Some("1".as_ref());
        let whole_host = retry.as_ref().and_then(|retry| retry.host);
        let mut main_owner = false;
        let mut needs_single_host = false;
        let mut audit_record = None;
        let mut stock_data = Vec::new();
        let data_plan = 'data: {
            let units: Vec<_> = layout.units.keys().copied()
                .filter(|paragraph| !demoted_paragraphs.contains(paragraph)).collect();
            if units.is_empty() {
                break 'data None;
            }
            let flags = crate::config::active().layout_flags();
            if let Some(log) = &mut progress {
                log("var model: sweeping data segment");
            }
            let Some(mut model) = plan_bundle_variables(&image, &main, layout.data_paragraph, &units,
                &relocations.dependencies, &HashSet::new(), &patched, &flags)? else {
                break 'data None;
            };
            if let Some((input, _)) = model.system_files {
                stock_data.extend(demoted.iter().filter_map(|(paragraph, name)| {
                    let (start, end) = layout.bounds[paragraph];
                    let code = image.image.get(start as usize..(end as usize).min(image.image.len()))?;
                    crate::runtime_operands::StockData::locate(name, code, input)
                }));
            }
            for block in &stock_data {
                crate::runtime_operands::place_block(&mut model.items, &block.cells);
            }
            // The data of the program comes first, so a cell after a stock
            // block belongs to the next unit with data.
            let first_stock = stock_data.iter().map(|block| &block.cells).min_by_key(|cells| cells.start);
            if let (Some(cells), Some(partition)) = (first_stock, &mut model.partition) {
                if let Some((low, _, _)) = partition.segments.first_mut()
                    .filter(|(low, _, _)| *low == partition.cut && cells.end < *low)
                {
                    *low = cells.end;
                    partition.cut = cells.start;
                }
            }
            let stock_cells: HashSet<_> = stock_data.iter().flat_map(|block| block.cells.clone()).collect();
            // Refine the entire record before choosing a single host. A
            // failed owner must not constrain the retry to its old slice.
            if model.partition.is_none() || retry.is_some() {
                model.use_main();
                main_owner = whole_host.is_none();
            }
            // References outside a successful carve (e.g. a pushed file
            // address) have no symbolic binding and stay numeric in BASM.
            // Provided TPUs allocate their own globals, just like stock units.
            let foreign: Vec<_> = demoted.keys().chain(patched.iter()).map(|&paragraph| ForeignData {
                paragraph, range: None, demoted: demoted_paragraphs.contains(&paragraph),
            }).chain([ForeignData {
                paragraph: system, range: system_range.clone(), demoted: false,
            }]).collect();
            let start = system as usize * 16;
            let end = (start + size as usize).min(image.image.len());
            let helpers = crate::helpers::runtime_shape_offsets(&image.image[start..end]).into_iter()
                .map(|(offset, shape)| (offset, shape.name)).collect();
            let app_units: Vec<_> = units.iter().copied().filter(|paragraph| !patched.contains(paragraph)).collect();
            let references = ownership_evidence(&image, &main, &app_units, &foreign, &helpers);
            let mut ownership = references.classify(&model.items, model.system_files);
            ownership.skip.extend(&stock_cells);
            model.items = ownership.items;
            let partition = model.partition.as_mut().unwrap();
            if main_owner {
                // With no decoded host, the whole refined record belongs to
                // main. Unit-only pushes no longer establish standard files.
                let prefix = crate::exe::pre_entry_layout(&main.pre_entry, &main.pre_entry_relocs);
                let code: Vec<_> = prefix.verified_instructions().chain(&main.instructions).cloned().collect();
                ownership.standard_files = model.system_files.map_or_else(
                    || crate::main_text::standard_files(&code, &helpers, &model.items), |(input, output)| [input, output].into(),
                );
                ownership.skip.clone_from(&ownership.standard_files);
            }
            if partition.legacy {
                if let Some(range) = &system_range {
                    if let Some((_, first_unit, _)) = model.items.iter().find(|(_, offset, _)| *offset >= range.end) {
                        // Only clip storage known to be supplied elsewhere.
                        // A low filler with no provider stays in the host.
                        let prefix_supplied = model.items.iter()
                            .filter(|(_, offset, size)| *offset + *size > partition.cut && *offset < *first_unit)
                            .all(|(kind, offset, size)| *offset + *size <= *first_unit
                                && (kind == "text" && ownership.skip.contains(offset)
                                    || (*offset..*offset + *size).all(|address| ownership.skip.contains(&address))));
                        if prefix_supplied {
                            partition.clip_prefix(*first_unit);
                        }
                    }
                }
            }
            // A raw prefix still supplies evidence for the unit declarations.
            if let Some(log) = &mut progress {
                log(&format!("  var model: {} items; sweeping layouts", model.items.len()));
            }
            let evidence = LayoutEvidence::new(&image, &main, &app_units, true);
            let prefix_end = system_range.as_ref().map_or(0, |range| range.start);
            let owned = |base: i64, width: i64| {
                let end = base + width;
                width > 0 && base >= prefix_end && end <= partition.model_end
                    && (end <= partition.cut || partition.segments.iter().any(|&(low, high, _)| {
                        low <= base && end <= high
                    }))
                    // A foreign read can suppress an unused gap but cannot
                    // veto a recovered typed extent. Preserve measured
                    // System storage, standard files and demoted writes.
                    && !(base..end).any(|offset| ownership.standard_files.contains(&offset)
                        || ownership.unblocked.contains(&offset)
                        || system_range.as_ref().is_some_and(|range| range.contains(&offset)))
            };
            main_symbols.pointer_layouts = evidence.pointer_fields(&helpers);
            main_symbols.pointer_layouts.retain(|base, fields| {
                owned(*base, 4) && crate::data_layout::pointer_type_decl(*base, fields).is_some()
            });
            main_symbols.table_layouts = evidence.data_tables(&helpers);
            main_symbols.record_layouts = evidence.record_tables(&helpers, &mut main_symbols.table_layouts);
            crate::record_tables::fold_straddled_records(&mut main_symbols.record_layouts, &model.items);
            let counted = crate::record_tables::counted_loop_records(
                &main.pre_entry, &main.pre_entry_relocs, &helpers, &model.items, &ownership.skip,
            );
            for (base, layout) in counted {
                main_symbols.record_layouts.entry(base).or_insert(layout);
            }
            main_symbols.table_layouts.retain(|base, (count, stride, kind, cap)| {
                owned(*base, *count * *stride) && match (kind.as_str(), *stride) {
                    ("byte", 1) | ("word", 2) | ("pointer", 4) => true,
                    ("string", stride) => cap.is_some_and(|cap| (0..=255).contains(&cap) && cap + 1 == stride),
                    _ => false,
                }
            });
            main_symbols.record_layouts.retain(|base, record| owned(*base, record.count * record.stride));
            let mut capacities = evidence.string_capacities(&helpers);
            capacities.retain(|base, cap| owned(*base, *cap + 1));
            let (file_overlays, mut byte_overlays) = evidence.overlay_tables(&helpers);
            byte_overlays.retain(|base, (count, _, _, _)| owned(*base, *count)
                && !overlaps_table(*base, *count, &main_symbols.table_layouts)
                && !main_symbols.record_layouts.iter().any(|(&start, record)| {
                    start < *base + *count && *base < start + record.count * record.stride
                })
            );
            let mut overlays = apply_file_overlays(&mut model.items, &mut main_symbols, file_overlays, &owned);
            // The absolute array aliases existing bytes. Reserve its anchor,
            // leaving the remaining scalar storage available to refinement.
            let mut reserved = ownership.skip.clone();
            reserved.extend(overlays.keys().copied());
            let records: IndexMap<_, _> = main_symbols.record_layouts.iter().map(|(&base, record)| {
                (base, (record.count, record.stride, record.fields.clone()))
            }).collect();
            let record_bases = main_symbols.record_layouts.iter().map(|(&base, record)| (base, record.lo)).collect();
            let pointers: Vec<_> = main_symbols.pointer_layouts.keys().copied().collect();
            model.items = crate::data_layout::carve_pointer_cells(model.items, &pointers);
            model.items = crate::data_layout::carve_table_cells(model.items, &main_symbols.table_layouts, &records);
            model.items = crate::data_layout::carve_string_cells(model.items, &capacities);
            model.items = crate::bundle_data::carve_bundle_io_cells(
                model.items, &image, &main, &app_units, system, &helpers,
            );
            let kind_evidence = crate::bundle_data::refine_bundle_cells(
                &mut model.items, &image, &main, &app_units, &helpers, &reserved,
                prefix_end, kind_changes.is_none(),
            );
            if flags.runtime_evidence && !stock_procedures.0.is_empty() {
                // The variables of the program that it passes by reference
                // to a stock procedure have that parameter's type.
                if let Some(split) = crate::exe::split_main(&main.instructions, true) {
                    let body = &main.instructions[split.body];
                    let cut = partition.cut;
                    crate::stock_calls::declare_reference_cells(
                        &mut model.items, body, &stock_procedures.0, &stock_procedures.1,
                        |offset, size| offset >= prefix_end && offset + size <= cut
                            && !(offset..offset + size).any(|at| reserved.contains(&at)),
                    );
                }
            }
            if let Some((globals, _)) = kind_changes {
                for (kind, offset, _) in &mut model.items {
                    if let Some(new_kind) = globals.get(offset) {
                        kind.clone_from(new_kind);
                    }
                }
            } else {
                vote_layout = Some((model.items.clone(), kind_evidence));
            }
            // A unit can turn leading filler into a named cell. Only the
            // refined boundary can bound an unmarked initialized prefix.
            let low_limit = system_range.as_ref().map_or_else(|| {
                model.items.iter().find(|(kind, _, _)| !matches!(kind.as_str(), "filler" | "bytes" | "shbytes"))
                    .map_or(0x52, |item| item.1)
            }, |range| range.start);
            if low_limit > 2 && main_program_file(path) != "TPDLOW.PAS"
                && !layout.units.values().any(|(name, _)| name.eq_ignore_ascii_case(low_data::UNIT))
            {
                low_data_plan = LowDataPlan::collect(&image, &app_units, layout.data_paragraph, low_limit);
            }
            let declared = |kind: &str, base| model.items.iter().any(|item| item.0 == kind && item.1 == base);
            main_symbols.table_layouts.retain(|base, _| declared("table", *base));
            main_symbols.record_layouts.retain(|base, _| declared("record", *base));
            main_symbols.pointer_layouts.retain(|base, _| {
                declared("pointer", *base) || main_symbols.table_layouts.iter().any(|(&start, (count, stride, kind, _))| {
                    kind == "pointer" && (start..start + count * stride).contains(base) && (*base - start) % stride == 0
                })
            });
            overlays.retain(|base, _| declared("filler", *base));
            overlays.extend(byte_overlays.into_iter().filter(|(base, _)| {
                crate::data_layout::subdivide_filler(&mut model.items, *base, 1)
            }));
            if !main_owner {
                // A byte overlay splits out its own anchor. A foreign read
                // elsewhere in the old gap no longer suppresses that cell.
                ownership = references.classify(&model.items, model.system_files);
                ownership.skip.extend(&stock_cells);
                model.items = ownership.items;
            }
            let mut overlay_bases: HashSet<_> = overlays.keys().copied().collect();
            main_symbols.table_layouts.extend(overlays);
            if let Some(range) = &system_range {
                // Keep the low-data and System placeholders separately addressable.
                if let Some(index) = model.items.iter().position(|(kind, offset, width)| {
                    kind == "filler" && *offset < range.start && range.start < offset + width
                }) {
                    let (kind, offset, width) = &model.items[index];
                    let left = range.start - offset;
                    model.items.splice(index..=index, [
                        (kind.clone(), *offset, left),
                        (kind.clone(), range.start, width - left),
                    ]);
                }
            }
            if let Some(range) = &system_range {
                if let Some((cut, prefix)) = low_prefix_clip(&model, &ownership.skip, range) {
                    can_trial_low_prefix = true;
                    if trial_low_prefix {
                        model.partition.as_mut().unwrap().clip_prefix(cut);
                        ownership.skip.extend(prefix);
                    }
                }
            }
            // Preserve offsets for the declaration tiler, but allocate no
            // application storage for the two words owned by System.
            let seed = crate::bundle_data::system_seed_offset(&model.items, system_range.clone())
                .filter(|&seed| [seed, seed + 2].iter().all(|&address| {
                    model.items.iter().any(|item| item.1 == address && item.2 == 2)
                }));
            let mut system_items = Vec::new();
            if let Some(seed) = seed {
                for item in &mut model.items {
                    if item.1 == seed || item.1 == seed + 2 {
                        system_items.push(item.clone());
                        item.0 = "filler".into();
                    }
                }
                ownership.skip.extend(seed..seed + 4);
            }
            let layouts = GlobalLayouts {
                pointers: &main_symbols.pointer_layouts, tables: &main_symbols.table_layouts, records: &records,
                record_bases: &record_bases, overlays: &overlay_bases,
            };
            // In a per-owner link, only the library's own storage can
            // replace a gap. A foreign read alone cannot supply its bytes.
            let mut unit_skip = ownership.skip.clone();
            let partition = model.partition.as_ref().unwrap();
            if per_owner && !main_owner && whole_host.is_none() && !partition.legacy {
                if let Some(range) = &system_range {
                    // A carve can be clipped forward, never extended backward
                    // over a main-owned cell. Probe decoded hosts before moving
                    // the whole record, just as for a declined block owner.
                    needs_single_host = model.can_host_record() && model.items.iter()
                        .find(|(_, at, _)| *at >= range.end)
                        .is_some_and(|(_, at, _)| *at < partition.cut);
                }
                for (i, (kind, start, size)) in model.items.iter().enumerate() {
                    if kind == "filler" {
                        // Restore foreign-only gaps, but not the tail of
                        // System and its alignment before the first field.
                        // Keep the original skip evidence for that interval.
                        if system_range.as_ref().is_some_and(|range| {
                            let end = (range.end + 3) & !3;
                            range.contains(&partition.cut) && range.contains(start)
                                && *start + size == end && model.items.get(i + 1)
                                    .is_some_and(|(kind, at, _)| *at == end && kind != "filler")
                        }) {
                            continue;
                        }
                        for offset in *start..start + size {
                            unit_skip.remove(&offset);
                        }
                    }
                }
                unit_skip.extend(ownership.unblocked);
                if let Some(seed) = seed {
                    unit_skip.extend(seed..seed + 4);
                }
            }
            // Foreign reads suppress unused unit filler, not the program's
            // prefix. Keep the provider skips for System and low-data trials.
            let mut main_skip = ownership.standard_files.clone();
            main_skip.extend(&stock_cells);
            if let Some(range) = &system_range {
                let end = (range.end + 3) & !3;
                main_skip.extend(ownership.skip.iter().copied().filter(|&address| address < end));
            }
            if main_owner && retry.is_none() && model.can_host_record() {
                // A failed prospective host still documents its original
                // record. It must not publish that copy in the live wrapper.
                audit_record = crate::data_layout::global_record(&model.items, 0x52, &unit_skip, layouts, true);
            }
            let mut declarations = if let Some(OwnerRetry { host: Some(host), decoded, .. }) = &retry {
                if !model.can_host_record() || !model.use_legacy_host(&[*host], &relocations.dependencies, decoded)? {
                    return Err("no usable single data host".into());
                }
                let base = model.partition.as_ref().unwrap().cut;
                crate::data_layout::global_record(&model.items, base, &unit_skip, layouts, true)
                    .map(|block| crate::bundle_data::BundleDeclarations {
                        main: None, units: [(*host, block)].into(),
                    })
            } else {
                model.declarations_with_unit_skip(&main_skip, &unit_skip, layouts, true)
            };
            if declarations.is_none() && !main_owner && retry.is_none() && !model.partition.as_ref().unwrap().legacy
                && model.use_legacy_host(&app_units, &relocations.dependencies, &app_units)?
            {
                unit_skip.clone_from(&ownership.skip);
                declarations = model.declarations_with_unit_skip(&main_skip, &unit_skip, layouts, true);
            }
            let declarations = declarations.ok_or("shared data declarations decline")?;
            let partition = model.partition.as_ref().unwrap();
            if system_range.is_none() && low_data_plan.is_none() {
                let stock_starts: Vec<_> = demoted_paragraphs.iter().filter_map(|paragraph| {
                    let (start, end) = layout.bounds[paragraph];
                    catalog.data_start(&image, *paragraph, end - start)
                }).collect();
                split_storage = SplitStorage::plan(
                    &model.items, &partition.segments, &references, &stock_starts,
                );
            }
            if crate::config::active().drop_padding {
                let ranges = std::iter::once((i64::MIN, partition.cut))
                    .chain(partition.segments.iter().map(|&(low, high, _)| (low, high)));
                for (low, high) in ranges {
                    let items = model.items.iter().filter(|(_, offset, size)| low <= *offset && *offset + *size <= high)
                        .cloned().collect();
                    let skip = if low == i64::MIN { &main_skip } else { &unit_skip };
                    padding.extend(crate::data_layout::padding_filler_offsets(items, skip.clone()));
                }
                padding.retain(|offset| !overlay_bases.contains(offset));
            }
            if !trial_low_prefix && low_data_plan.is_some()
                && declarations.main.as_ref().is_some_and(|block| block.fields.is_empty())
            {
                main_prefix_fields = system_range.as_ref().and_then(|range| {
                    main_prefix_gaps(&model.items, &ownership.skip, range, seed, layouts)
                }).unwrap_or_default();
            }
            // A library-owned anchor may still be skipped. Bind only the
            // views that survived the final choice of declaration owner.
            overlay_bases.retain(|base| {
                let emitted = declarations.main.iter().chain(declarations.units.values())
                    .any(|block| block.names.contains_key(base));
                if !emitted {
                    main_symbols.table_layouts.shift_remove(base);
                }
                emitted
            });
            Some((model, declarations, ownership.standard_files, system_items, overlay_bases))
        };
        // A data uses edge affects scope, but is not a code relocation
        // that an object caller must repoint to a public procedure.
        let mut dependencies = relocations.dependencies.clone();
        if let Some((model, ..)) = &data_plan {
            for &(source, target) in &model.partition.as_ref().unwrap().edges {
                dependencies.entry(source).or_default().insert(target);
            }
        }
        let groups = group_units(&mut layout, &dependencies, &kinds, &demoted_paragraphs)?;
        let uses = split_main(&main.instructions, true)
            .and_then(|split| startup_init_order(&main.instructions[..split.body.start], system))
            .and_then(|order| startup_uses_order(&order, &layout.units, &demoted,
                &groups.dependencies, &groups.implementation_uses))
            .unwrap_or_else(|| {
                let mut paragraphs: Vec<_> = layout.units.keys().copied().collect();
                paragraphs.sort_unstable_by(|a, b| b.cmp(a));
                paragraphs
            });
        let mut seen = HashSet::new();
        main_symbols.uses = uses.iter().filter_map(|paragraph| {
            let name = demoted.get(paragraph).unwrap_or(&layout.units[paragraph].0);
            seen.insert(name.clone()).then(|| name.clone())
        }).collect();
        if let Some(plan) = &low_data_plan {
            main_symbols.low_tables.clone_from(&plan.tables);
        }
        main_symbols.code_units = layout.units.clone();
        main_symbols.code_units.insert(system, system_symbols.clone());
        for (&paragraph, name) in &demoted {
            main_symbols.code_units[&paragraph].0.clone_from(name);
        }
        main_symbols.entries = layout.entries.clone();
        main_symbols.library_units.clone_from(&demoted_paragraphs);
        let mut starts_at_52 = false;
        if let Some((model, declarations, standard_files, system_items, overlays)) = &data_plan {
            let partition = model.partition.as_ref().unwrap();
            // A whole-record retry can trim an unused 0050h prefix. Only
            // a named cell at the new base gives positive pad evidence.
            let trimmed = whole_host.is_some() && partition.cut == 0x52 && model.items[0].1 < 0x52;
            starts_at_52 = model.items[0].1 == 0x52 || trimmed
                && model.items.iter().any(|(kind, at, _)| *at == 0x52 && kind != "filler");
            // Filler at the cut alone does not establish a pad. Preserve
            // the numeric operands rather than binding at a shifted base.
            if trimmed && !starts_at_52 {
                main_symbols.numeric_accumulators.extend(model.items.iter()
                    .filter(|(kind, at, _)| *at >= partition.cut && kind != "filler")
                    .map(|(_, at, _)| *at));
            }
            let visible = main_symbols.uses.iter().cloned().collect();
            // Pre-entry procedures also index declared byte aliases.
            let main_overlays = overlays.iter().copied();
            let mut variables = bundle_variable_symbols(&model.items, main_overlays, |address, kind| {
                partition.qualifier(address, kind, None, &layout.units, &visible)
            });
            crate::bundle_data::name_stock_fields(&mut variables, &model.items, &stock_procedures.1);
            variables.names.extend(stock_data.iter().flat_map(|block| block.names()));
            let mut fields = declarations.main.as_ref().map(|block| block.fields.clone()).unwrap_or_default();
            if !system_items.is_empty() {
                let prefix = crate::exe::pre_entry_layout(&main.pre_entry, &main.pre_entry_relocs);
                let code: Vec<_> = prefix.verified_instructions().chain(&main.instructions).cloned().collect();
                let (cells, lines) = crate::bundle_data::system_aliases(
                    system_items, system_range.clone(), &crate::bundle_data::data_references(&code),
                );
                variables.names.extend(cells);
                fields.extend(lines.iter().cloned());
                if !main_prefix_fields.is_empty() {
                    main_prefix_fields.extend(lines);
                }
            }
            main_symbols.globals = Some(MainBundleGlobals {
                variables,
                types: data_types_for(declarations.main.as_ref(), &main_symbols),
                fields,
                standard_files: standard_files.clone(),
            });
        }
        let mut declarations = HashMap::new();
        for (&paragraph, entries) in &layout.entries {
            let Some(stock) = stock.providers.get(&paragraph) else { continue };
            for (&offset, name) in entries {
                if let Some(signature) = signatures.get(&(stock.clone(), name.clone())) {
                    main_symbols.signatures.entry(paragraph).or_default().insert(offset, signature.clone());
                    let parameters = if signature.nargs == 0 { Some(String::new()) } else {
                        crate::tpu_signatures::signature_text(signature)
                    };
                    if let Some(parameters) = parameters {
                        let declaration = match signature.result_tag {
                            None => format!("procedure {name}{parameters}"),
                            Some(tag) => {
                                let Some(result) = crate::tpu_signatures::scalar_type(tag) else { continue };
                                format!("function {name}{parameters}: {result}")
                            }
                        };
                        declarations.insert((paragraph, name.clone()), ObjectPublic {
                            declaration, far: true,
                        });
                    }
                }
            }
        }
        for (&paragraph, unit) in &stock.providers {
            for (&offset, name) in layout.entries.get(&paragraph).into_iter().flatten() {
                if let Some(interface) = crate::stock_catalog::headers::interface(unit, name) {
                    main_symbols.procedure_interfaces.insert((paragraph, offset), interface.clone());
                }
            }
        }
        let candidates: Vec<_> = layout.units.keys().copied().filter(|paragraph| {
            kinds.get(paragraph) == Some(&SegmentKind::Unit) && Some(*paragraph) != system_host
                && !demoted_paragraphs.contains(paragraph) && !patched.contains(paragraph)
        }).collect();
        let line_tables = tpu_dir.map(|directory| {
            crate::tpu_match::sibling_line_tables(&layout, &siblings, directory)
        }).unwrap_or_default();
        let no_tables = std::collections::BTreeMap::new();
        let mut census = std::collections::BTreeMap::new();
        if let Some(log) = &mut progress {
            log("units: harvesting interfaces");
        }
        let mut routines = if candidates.is_empty() {
            IndexMap::new()
        } else {
            let empty = IndexMap::new();
            let variables = main_symbols.globals.as_ref().map(|globals| &globals.variables.names).unwrap_or(&empty);
            prepare_unit_candidates(&image, &main, &layout, &candidates, variables, Some(&mut census))?
        };
        if let Some((_, changes)) = kind_changes {
            for (&(paragraph, target, offset), kind) in changes {
                let Some(Ok(unit)) = routines.get_mut(&paragraph) else { continue };
                let Some(body) = unit.bodies.procedures.iter().find(|body| body.start == target) else { continue };
                let slot = unit.slots.get_mut(&target).and_then(|slots| slots.iter_mut().find(|slot| {
                    slot.offset == offset && slot.is_var && !slot.is_link && !slot.is_result
                        && slot.size == 4 && slot.typename == "Word"
                }));
                if let Some(slot) = slot {
                    if !crate::param_recovery::var_word_slot_unsigned(&body.instructions, offset) {
                        slot.typename.clone_from(kind);
                    }
                }
            }
        }
        let mut unit_aliases = HashMap::new();
        let mut recovered_procedures = Vec::new();
        for (&paragraph, candidate) in &routines {
            let Ok(unit) = candidate else { continue };
            // A rejected shell is absent from procedures. Keep the recovered
            // interfaces of its siblings even when their unit needs an OBJ.
            let aliases = unit.slots.values().flatten().filter_map(|slot| {
                slot.capacity.filter(|_| slot.typename == "string")
            }).map(|size| (size, format!("TSTR{size}"))).collect();
            for body in &unit.bodies.procedures {
                let Some(name) = layout.entries.get(&paragraph).and_then(|entries| entries.get(&body.start)) else {
                    // Private near procedures have no exported entry. Use
                    // the same local name as the unit renderer.
                    if !body.far && unit.objects.is_none() {
                        let Some(slots) = unit.slots.get(&body.start) else { continue };
                        if let Some(copy) = crate::source_types::array_copy::candidate(
                            paragraph, &format!("P{:04X}", body.start), &body.instructions, slots,
                        ) {
                            array_copies.push(copy);
                        }
                    }
                    continue;
                };
                let slots = unit.slots.get(&body.start);
                if body.needs_recovery && slots.is_none() {
                    continue;
                }
                let slots = slots.map(Vec::as_slice).unwrap_or_default();
                let parameters = crate::unit_text::parameter_declarations(slots, false, &aliases);
                let result = crate::exe::unit_result_type(&body.instructions, slots);
                // A caller passes a method its hidden parameters, which no
                // Pascal call spells.
                let method = unit.objects.as_ref().is_some_and(|plan| plan.methods.contains_key(&body.start));
                if method {
                    main_symbols.methods.insert((paragraph, body.start));
                }
                if body.far && !method && result.is_none() {
                    if let Some(copy) = crate::source_types::array_copy::candidate(paragraph, name, &body.instructions, slots) {
                        array_copies.push(copy);
                    }
                }
                if body.far && !method && !declarations.contains_key(&(paragraph, name.clone())) {
                    main_symbols.procedure_interfaces.insert((paragraph, body.start), (slots.to_vec(), result));
                    if result.is_none() && !parameters.is_empty() {
                        recovered_procedures.push((paragraph, body.start));
                    }
                }
                let declaration = match result {
                    Some(kind) => format!("function {name}{parameters}: {kind}"),
                    None => format!("procedure {name}{parameters}"),
                };
                declarations.entry((paragraph, name.clone()))
                    .or_insert(ObjectPublic { declaration, far: body.far });
            }
            unit_aliases.insert(paragraph, aliases);
        }
        crate::bundle_plan::publish_unary_externals(
            &image, &layout, &groups, &demoted_paragraphs, &patched, &routines,
            &mut declarations, &mut main_symbols,
        );
        let arities = crate::main_text::simple_call_arities(&main_symbols, Some(system));

        let mut source_candidates = HashMap::new();
        let mut unit_plans = Vec::new();
        for group in groups.compilation_order()? {
            let mut interface = Vec::new();
            let mut implementation = Vec::new();
            let mut references = HashSet::new();
            for paragraph in &group {
                let mut targets: Vec<_> = groups.dependencies[paragraph].iter().copied().collect();
                targets.sort_unstable();
                for target in targets {
                    let name = demoted.get(&target).unwrap_or(&layout.units[&target].0);
                    if !references.insert(name) {
                        continue;
                    }
                    if groups.cycle_members.contains(paragraph) {
                        if groups.implementation_uses.get(paragraph).is_some_and(|targets| targets.contains(&target)) {
                            implementation.push(name.clone());
                        } else {
                            interface.push(name.clone());
                        }
                    } else {
                        implementation.push(name.clone());
                    }
                }
            }
            unit_plans.push((group, interface, implementation));
        }
        let mut jobs = Vec::new();
        let filename = path.file_name().unwrap_or_default().to_string_lossy();
        let prefer_integers = crate::word_signs::decide_early(&image);
        let origin = filename.as_ref();
        for (group, interface, implementation) in &unit_plans {
            for paragraph in group {
                let Some(candidate) = routines.shift_remove(paragraph) else { continue };
                let name = &layout.units[paragraph].0;
                let file = format!("{name}.PAS");
                let count = span_counts.entry(file.clone()).or_insert(crate::report::SpanCount {
                    converted: 0, total: 0, blocked: false,
                });
                if let Ok(unit) = candidate {
                    count.total += unit.layout.starts.len();
                    let mut audit = census.remove(paragraph).unwrap();
                    let mut context = crate::s1b::SpanCtx {
                        profile: image.profile, prefer_integers,
                        paragraph: *paragraph, code_units: main_symbols.code_units.clone().into(),
                        rtl_safe: !matches!(policy, UnitPolicy::NoHelpers(units) if units.contains(paragraph)),
                        entries: main_symbols.entries.clone().into(), own_entries: main_symbols.entries.clone().into(),
                        sigs: main_symbols.signatures.clone().into(),
                        intr_target: main_symbols.intr_target(interface.iter().chain(implementation)),
                        interrupt_refs: MainBundleSymbols::interrupt_refs(&unit.layout, &unit.bodies, *paragraph),
                        dos_error: main_symbols.search_error_cell(interface.iter().chain(implementation), &stock_data),
                        far_arity: Some(arities.clone()),
                        pointer_layouts: main_symbols.pointer_layouts.clone(),
                        table_layouts: main_symbols.table_layouts.clone().into(),
                        record_layouts: main_symbols.record_layouts.clone().into(),
                        pointer_pool: crate::config::active().layout_flags().runtime_evidence,
                        bundle_rows: crate::config::active().layout_flags().runtime_evidence,
                        ..Default::default()
                    };
                    for (&(segment, offset), (slots, result)) in &main_symbols.procedure_interfaces {
                        if segment == *paragraph {
                            continue;
                        }
                        let Some((unit, _)) = main_symbols.code_units.get(&segment) else { continue };
                        if !interface.contains(unit) && !implementation.contains(unit) {
                            continue;
                        }
                        if let Some(name) = main_symbols.entries.get(&segment).and_then(|entries| entries.get(&offset)) {
                            crate::main_text::bind_cross_call(&mut context, (segment, offset), unit, name, slots, *result);
                        }
                    }
                    let mut block = None;
                    let mut absolute_lines = Vec::new();
                    if let Some((model, declarations, standard_files, system_items, overlays)) = &data_plan {
                        let partition = model.partition.as_ref().unwrap();
                        let visible = interface.iter().chain(implementation).cloned().collect();
                        let mut vars = bundle_variable_symbols(&model.items, overlays.iter().copied(), |offset, kind| {
                            partition.qualifier(offset, kind, Some(*paragraph), &layout.units, &visible)
                        });
                        if crate::config::active().layout_flags().runtime_evidence && !partition.legacy && !main_owner {
                            // A unit cannot name a variable of the program.
                            vars.names.retain(|&offset, _| offset >= partition.cut
                                || partition.segments.iter().any(|&(low, high, _)| (low..high).contains(&offset)));
                        }
                        context.variables = vars.names.into();
                        if let Some(code) = model.unit_streams.get(paragraph).filter(|_| !system_items.is_empty()) {
                            let (cells, lines) = crate::bundle_data::system_aliases(
                                system_items, system_range.clone(), &crate::bundle_data::data_references(code),
                            );
                            context.variables.extend(cells);
                            absolute_lines = lines;
                        }
                        context.arrays = vars.arrays.into();
                        context.string_caps = vars.string_caps;
                        context.standard_files = Some(standard_files.clone());
                        block = declarations.units.get(paragraph);
                        for (owner, record) in &declarations.units {
                            if owner == paragraph || layout.units.get(owner).is_some_and(|(name, _)| visible.contains(name)) {
                                for &(at, size) in &record.array_gaps {
                                    if size == 2 {
                                        context.word_array_gaps.insert(at);
                                    } else {
                                        context.program_gaps.insert(at, size);
                                    }
                                }
                                context.real_gaps.extend(record.real_gaps.iter().copied());
                            }
                        }
                        if let Some(record) = block {
                            context.program_gaps.extend(record.integer_gaps.iter().map(|&at| (at, 2)));
                            context.long_gaps.extend(record.long_gaps.iter().copied());
                        }
                        if let (Some(owner), Some(code)) = (block, model.unit_streams.get(paragraph)) {
                            bind_zeroed_gap_words(&mut context, owner, &vars.gaps, code, &mut absolute_lines);
                        }
                    }
                    if let Some(plan) = &low_data_plan {
                        plan.bind_unit(&mut context, *paragraph);
                    }
                    let numeric_low = system_range.is_none() && low_data_plan.as_ref()
                        .is_some_and(|plan| plan.has_user(*paragraph));
                    // Apply the cycle's interface/implementation split only to
                    // source units with a designated implementation partner.
                    // The other source units use their imports in implementation.
                    let (source_interface, source_implementation) = if implementation.is_empty() {
                        (&[][..], interface.as_slice())
                    } else {
                        (interface.as_slice(), implementation.as_slice())
                    };
                    let audit_only = block.is_none() && audit_record.is_some();
                    let block = block.or(audit_record.as_ref());
                    let mut types = data_types_for(block, &main_symbols);
                    for line in unit.layout.constants.values().flat_map(|constant| constant.types()) {
                        if !types.contains(&line) {
                            types.push(line);
                        }
                    }
                    let system = (system_symbols.0.as_str(), system_symbols.1.as_str());
                    let aliases = &unit_aliases[paragraph];
                    let tables = line_tables.get(paragraph).unwrap_or(&no_tables);
                    let data_paragraph = layout.data_paragraph;
                    let mut cache = caches.remove(paragraph).unwrap_or_default();
                    let prefix_end = prefix_system.as_ref().map(|provider| provider.data_prefix.len() as i64)
                        .filter(|&end| !audit_only && unit.objects.is_none()
                            && low_data::reads_prefix_data(&unit.bodies, end));
                    let filler = prefix_end.and_then(|end| {
                        let (_, declarations, ..) = data_plan.as_ref()?;
                        let (owner, start, size) = low_data::real_filler(&unit.bodies, declarations, *paragraph, end)?;
                        (!context.program_gaps.contains_key(&start)).then_some((owner, start, size))
                    });
                    jobs.push(move || {
                        let total = unit.layout.starts.len();
                        let render = |ctx, report: &mut crate::bundle_render::UnitAudit, memo: &mut UnitCache| emit_independent_unit(
                            &unit, data_paragraph, name, origin, image.profile.version.name(), ctx, block, audit_only, &types, source_interface,
                            source_implementation, system, aliases, tables, relay_names,
                            report, &absolute_lines, numeric_low, memo,
                        );
                        let rerender = |trial| {
                            let mut report = crate::bundle_render::UnitAudit::default();
                            let result = render(trial, &mut report, &mut UnitCache::default())?;
                            (report.declined.is_empty() && report.park_reason.is_none()).then_some(result.source)
                        };
                        let alternate = prefix_end.and_then(|end| {
                            let mut trial = context.clone();
                            trial.linked_prefix_end = Some(end);
                            rerender(trial).filter(|text| low_data::uses_prefix_view(text))
                        });
                        let ordinary = filler.and_then(|gap @ (_, start, size)| {
                            alternate.as_ref()?;
                            let mut trial = context.clone();
                            trial.program_gaps.insert(start, size);
                            Some((gap, rerender(trial)?))
                        });
                        let source = render(context, &mut audit, &mut cache);
                        (paragraph, group.len(), file, total, source, audit, cache, alternate, ordinary)
                    });
                } else {
                    count.blocked = true;
                    count.total += crate::exe::analyse_linked_code(&image, *paragraph)
                        .map_or(0, |code| code.spans.len());
                }
            }
        }
        // Only the independent renderer runs on workers. Merge census,
        // diagnostics and source candidates in the original compilation order.
        if let Some(log) = &mut progress {
            log("  units: decoding");
        }
        let probe = data_plan.as_ref().filter(|_| main_owner).map(|(model, ..)| model);
        let no_record = probe.is_some_and(|model| !model.can_host_record());
        let mut complete_objects = Vec::new();
        for (paragraph, members, file, total, source, audit, cache, alternate, ordinary)
            in crate::parallel::ordered(jobs, 4, |job| job())
        {
            caches.insert(*paragraph, cache);
            let count = span_counts.get_mut(&file).unwrap();
            let Some(source) = source else {
                count.blocked = true;
                continue;
            };
            let converted = total - audit.declined.len();
            count.converted += converted;
            let park_reason = if audit.park_reason.is_some() {
                audit.park_reason
            } else if members > 1 {
                Some("merged segments")
            } else if no_record || main_owner && retry.is_some() {
                Some("no usable shared record")
            } else if requirements.data_users.contains(paragraph)
                && (data_plan.is_none() || probe.is_some_and(|model| !model.only_uncovered_refs(*paragraph))
                    || retry.as_ref().is_some_and(|retry| !retry.decoded.contains(paragraph)))
            {
                Some("no shared data owner")
            } else if matches!(policy, UnitPolicy::Objects(units) if units.contains(paragraph)) {
                Some("forced object")
            } else {
                None
            };
            if let Some((_, (gate, _))) = audit.declined.first_key_value() {
                count.blocked = true;
                if converted != 0 {
                    audits.entry(file).or_default().push_str(&crate::bundle_object::audit_comment(
                        &source.source, converted as i64, total as i64, Some(gate), false, "",
                    ));
                }
            } else if let Some(reason) = park_reason {
                if members == 1 && (no_record || audit.park_reason.is_some()) {
                    complete_objects.push(*paragraph);
                }
                audits.entry(file).or_default().push_str(&source.parked(total, reason));
            } else {
                if let Some((gap, ordinary)) = ordinary {
                    filler_readers.push((*paragraph, gap, crate::unit_text::fold_long_headers(&source.source),
                        crate::unit_text::fold_long_headers(&ordinary)));
                }
                if let Some(alternate) = alternate {
                    prefix_readers.push((file, crate::unit_text::fold_long_headers(&source.source),
                        crate::unit_text::fold_long_headers(&alternate)));
                }
                source_candidates.insert(*paragraph, source);
            }
        }

        let source_publics = source_candidates.iter().map(|(&paragraph, candidate)| {
            (paragraph, &candidate.publics)
        }).collect();
        let kept = relocations.repoint_source_entries(
            &image, &layout, &source_publics, &demoted_paragraphs, &patched,
        );
        source_candidates.retain(|paragraph, candidate| {
            if kept.contains(paragraph) {
                return true;
            }
            let file = format!("{}.PAS", layout.units[paragraph].0);
            let count = span_counts[&file];
            audits.insert(file, candidate.parked(count.total, "unresolved object reference"));
            false
        });
        if let Some(log) = &mut progress {
            log(&format!("  units: decoded {} of {}", source_candidates.len(), candidates.len()));
        }
        if let Some(retry) = retry {
            if retry.host.map_or(!source_candidates.is_empty(), |host| !source_candidates.contains_key(&host)) {
                return Err("single data host did not decode".into());
            }
            for (file, audit) in &mut audits {
                if let Some(original) = retry.audits.get(file) {
                    audit.clone_from(original);
                }
            }
        } else {
            let missing = data_plan.as_ref().is_some_and(|(model, blocks, ..)| {
                let partition = model.partition.as_ref().unwrap();
                partition.segments.iter().any(|&(_, _, owner)| {
                    let file = format!("{}.PAS", layout.units[&owner].0);
                    let partial_interface = per_owner && !partition.legacy && audits.contains_key(&file)
                        && blocks.units.get(&owner).is_some_and(|block| !block.fields.is_empty());
                    !source_candidates.contains_key(&owner) && !partial_interface
                        && !matches!(policy, UnitPolicy::Objects(forced) if forced.contains(&owner))
                })
            });
            // Variables that no unit addresses stay in the program, which
            // can name them and so keep their block in the link.
            let program_only = main_owner && data_plan.as_ref().is_some_and(|(model, ..)| {
                source_candidates.keys().all(|paragraph| model.unit_streams.get(paragraph)
                    .is_some_and(|code| crate::bundle_data::data_references(code).is_empty()))
            });
            if missing || (main_owner && !program_only || needs_single_host) && !source_candidates.is_empty() {
                if let Some(callback) = progress.as_mut().filter(|_| missing) {
                    callback("var carve: block owner did not decode; retrying with a single data owner");
                }
                // Recompute qualifications and dependencies, never just move
                // declaration text between already rendered source units.
                let mut ordered: Vec<_> = source_candidates.keys().copied().collect();
                ordered.sort_unstable();
                let hosts = ordered.iter().copied().map(Some).chain(missing.then_some(None));
                for host in hosts {
                    if let Ok(result) = reconstruct_bundle_attempt(
                        raw, path, root, symbols, rejected_aliases, policy, splice_main,
                        tpu_dir, kind_changes, relay_names,
                        trial_low_prefix, Some(OwnerRetry { host, decoded: &ordered, audits: &audits }), caches, None,
                    ) {
                        return Ok(result);
                    }
                }
            }
        }
        if let Some((model, ..)) = &data_plan {
            let partition = model.partition.as_ref().unwrap();
            if starts_at_52 && image.profile.data_base.is_none() {
                if main_owner {
                    pad_owner = Some((main_program_file(path), true));
                } else if let Some(&(0x52, _, owner)) = partition.segments.first() {
                    let file = format!("{}.PAS", layout.units[&owner].0);
                    if source_candidates.contains_key(&owner) {
                        pad_owner = Some((file, false));
                    }
                }
            }
        }
        // Only a compiled caller can require a recovered procedure header
        // on an OBJ. Audit-only calls must not sharpen a bare external or
        // consume an unrelated push in main. Stock, functions and unanimous
        // one-word publications have independent evidence.
        let mut hot: HashSet<_> = source_candidates.values()
            .flat_map(|source| source.crossed.iter().copied()).collect();
        if !complete_objects.is_empty() {
            // A complete unit can need an object solely for data placement
            // or startup. Keep unary headers only with independent cleanup
            // and caller evidence, never from a partial audit alone.
            let cleanup = crate::exe::unit_return_map(&image, &complete_objects);
            let unary = recovered_procedures.iter().copied().filter(|key| {
                cleanup.get(key) == Some(&2)
                    && matches!(main_symbols.procedure_interfaces[key].0.as_slice(), [slot]
                        if slot.typename == "Word" && slot.size == 2 && !slot.is_var
                            && !slot.is_link && !slot.is_result)
            });
            hot.extend(crate::bundle_plan::unanimous_word_calls(
                &image, &layout, &demoted_paragraphs, &patched, unary,
            ));
        }
        for key @ (paragraph, offset) in recovered_procedures {
            if source_candidates.contains_key(&paragraph) || hot.contains(&key) {
                continue;
            }
            let name = &layout.entries[&paragraph][&offset];
            declarations.remove(&(paragraph, name.clone()));
            main_symbols.procedure_interfaces[&key].0.clear();
        }
        object_entry_names.extend(relocations.offset_targets.values().flat_map(IndexMap::values).cloned());

        for (group, interface, mut implementation) in unit_plans {
            let mut notes = Vec::new();
            if let [paragraph] = group.as_slice() {
                if let Some(candidate) = source_candidates.remove(paragraph) {
                    votes.extend(candidate.votes);
                    if let Some(objects) = candidate.objects {
                        main_symbols.objects.insert(*paragraph, objects);
                    }
                    for (offset, (_, qualified)) in &candidate.methods {
                        if let Some(name) = main_symbols.entries.get_mut(paragraph).and_then(|names| names.get_mut(offset)) {
                            name.clone_from(qualified);
                        }
                    }
                    let file = format!("{}.PAS", layout.units[paragraph].0);
                    decoded.insert(*paragraph);
                    sources.insert(file, candidate.source);
                    continue;
                }
                if let Some(patch) = provided_tpus.get(paragraph) {
                    notes.push(format!("{{ patch {}.{} }}", patch.name, patch.index));
                    notes.push(format!("{{ original paragraph {paragraph:04X}h }}"));
                }
                if let Some(name) = demoted.get(paragraph) {
                    notes.push(format!("{{ documentation only: stdlib {name} equivalent, never linked }}"));
                }
                if let Some(segment) = segments.iter().find(|segment| segment.paragraph == *paragraph) {
                    let stock = catalog.match_segment(&image, *paragraph, segment.size, inits.get(paragraph).copied());
                    notes.extend(stock.and_then(|matches| matches.note()));
                }
            }
            let init = object_init(&group, &layout, &inits, &kinds, &demoted_paragraphs, &patched);
            let mut data_declarations = Vec::new();
            let aliases: std::collections::BTreeMap<_, _> = group.iter()
                .filter_map(|paragraph| unit_aliases.get(paragraph))
                .flat_map(|aliases| aliases.iter().map(|(&size, name)| (size, name.clone())))
                .collect();
            let blocks: Vec<_> = data_plan.iter().flat_map(|(_, declarations, _, _, _)| {
                group.iter().filter_map(|paragraph| declarations.units.get(paragraph))
            }).collect();
            let types: Vec<_> = string_alias_lines(&aliases).into_iter()
                .chain(blocks.iter().flat_map(|&block| data_types_for(Some(block), &main_symbols))).collect();
            if !types.is_empty() {
                data_declarations.push("type".into());
                data_declarations.extend(types);
            }
            let fields: Vec<_> = blocks.into_iter().flat_map(|block| block.fields.iter().cloned()).collect();
            if !fields.is_empty() {
                data_declarations.push("var".into());
                data_declarations.extend(crate::main_text::GLOBAL_NOTES.map(str::to_owned));
                data_declarations.extend(fields);
            }
            if system_host.is_none() && group.iter().any(|paragraph| requirements.system_users.contains(paragraph)) {
                implementation.push(system_symbols.0.clone());
            }
            object_calls |= system_host.is_none() && group.iter().filter(|paragraph| {
                !patched.contains(paragraph) && !demoted_paragraphs.contains(paragraph)
            }).any(|paragraph| relocations.targets.get(paragraph).into_iter().flat_map(IndexMap::values)
                .any(|target| target == &system_symbols.1 || layout.extra_publics[&system].contains_key(target)));
            // The supplied TPU owns its globals in the normal link. Its
            // independent PAS+OBJ counterpart needs the same DATA footprint.
            let data = match group.as_slice() {
                [paragraph] => provided_tpus.get(paragraph).and_then(|patch| {
                    let (start, end) = layout.bounds[paragraph];
                    patch.object_data(&image, *paragraph, end - start)
                }),
                _ => None,
            };
            let unit = crate::bundle_object::emit_object_unit_with_data(&image, &layout, &relocations, ObjectUnit {
                members: &group, notes: &notes, interface_uses: &interface, implementation_uses: &implementation,
                data_declarations: &data_declarations, public_declarations: &declarations, init,
            }, data)?;
            sources.insert(format!("{}.PAS", unit.name), unit.source);
            binaries.extend(unit.objects);
        }
        unit_relocation_targets = relocations.targets;
    }
    if !main_prefix_fields.is_empty() && sources.values().any(|source| low_data::uses_table_views(source)) {
        if let Some(globals) = &mut main_symbols.globals {
            globals.fields = main_prefix_fields;
        }
    }
    main_symbols.code_units.insert(system, system_symbols.clone());
    let comments = true;
    if let Some(log) = &mut progress {
        log("groups: reconstructing main program");
    }
    // No paragraph of a unit is negative.
    let main_cache = caches.entry(-1).or_default();
    let allow_prefix_object = !matches!(policy, UnitPolicy::MainOnly);
    let MainEmission { mut source, mut prefix_object, votes: mut main_votes, mut pre_entry_scan, group_metrics: mut main_group_metrics } =
        reconstruct_main_70_with_splice(raw, path, comments, symbols, &main_symbols, splice_main, allow_prefix_object, main_cache)?;
    if source.contains("far reloc: not assemblable as-is") {
        return Err("main block requires a linked System symbol".into());
    }

    use crate::system_recovery::{place_system_unit, SystemPlacement, LINKED_NOTE};
    let no_extras = IndexMap::new();
    let extras = layout.extra_publics.get(&system).unwrap_or(&no_extras);
    let data_symbol = format!("TPDR{:04X}", layout.data_paragraph);
    // A zero-filled initialized data head can be merged into the System
    // object's range. A recovered System owns its DS references, and any
    // stock units are relinked by TPC rather than using that extra public.
    let runtime_data_head = extras.len() == 1 && extras.contains_key(&data_symbol)
        && layout.hosts.get(&layout.data_paragraph) == Some(&system)
        && image.relocs.iter().all(|&(holder, offset)| {
            let site = (holder * 16 + offset) as usize;
            holder == system || demoted_paragraphs.contains(&holder)
                || image.image.get(site..site + 2).is_some_and(|word| {
                    i64::from(u16::from_le_bytes([word[0], word[1]])) != layout.data_paragraph
                })
        });
    let alias_evidence = system_alias_evidence(stock_note.as_deref(), &system_symbols.0, rejected_aliases);
    let provided_sources: HashSet<_> = provided_tpus.values().map(|patch| format!("{}.PAS", patch.name)).collect();
    // So can the object of the code before the entry point.
    let object_calls = object_calls || prefix_object.is_some() && main.pre_entry_relocs.iter().any(|&offset| {
        let at = offset as usize;
        main.pre_entry.get(at..at + 2).is_some_and(|word| {
            i64::from(u16::from_le_bytes([word[0], word[1]])) == system
        })
    });
    let pins_system = object_calls && !crate::config::active().layout_flags().runtime_evidence;
    let mut placement = place_system_unit(&system_symbols.0, &system_symbols.1, extras,
        std::iter::once(source.as_str()).chain(sources.iter().filter_map(|(file, source)| {
            (!file.starts_with('_') && !provided_sources.contains(file)).then_some(source.as_str())
        })),
        system_pinned || pins_system, alias_evidence.as_deref(), runtime_data_head);
    if !image.profile.names_system {
        // TPC 5.x sources cannot name the System segment. TPC links its own.
        placement = SystemPlacement::Documentary;
    } else if object_calls && placement == SystemPlacement::Documentary {
        let base_only = extras.is_empty() || runtime_data_head;
        placement = if base_only && alias_evidence.is_some() { SystemPlacement::Alias } else { SystemPlacement::Linked };
    }
    if system_host.is_none() && placement != SystemPlacement::Documentary {
        main_symbols.uses.insert(0, system_symbols.0.clone());
        MainEmission { source, prefix_object, votes: main_votes, pre_entry_scan, group_metrics: main_group_metrics } =
            reconstruct_main_70_with_splice(raw, path, comments, symbols, &main_symbols, splice_main, allow_prefix_object, main_cache)?;
    }
    // Keep references to the initialized prefix confined to the alternate
    // project. Its owner is known only after the unit trial succeeds.
    let prefix_main = prefix_system.as_ref().filter(|_| !prefix_readers.is_empty() && prefix_object.is_none())
        .and_then(|provider| {
            main_symbols.linked_prefix_end = Some(provider.data_prefix.len() as i64);
            let alternate = reconstruct_main_70_with_splice(raw, path, comments, symbols,
                &main_symbols, splice_main, allow_prefix_object, main_cache).ok()?;
            if alternate.prefix_object.is_some() || !alternate.source.contains("LinkedDataPrefix[") {
                return None;
            }
            Some(crate::low_data::main_prefix_changes(&source, &alternate.source))
        }).unwrap_or_default();
    // Without a measured System provider, a decoded numeric table arm
    // still needs its initialized bytes even if the statement stayed BASM.
    let low_data_plan = low_data_plan.filter(|plan| {
        std::iter::once(&source).chain(sources.values()).any(|source| low_data::uses_table_views(source))
            || system_range.is_none() && decoded.iter().any(|&paragraph| plan.has_user(paragraph))
    });
    if system_host.is_none() {
        if placement == SystemPlacement::Alias {
            let bounds = &mut layout.bounds[&system];
            bounds.1 = bounds.0;
            if runtime_data_head {
                layout.extra_publics[&system].clear();
                layout.hosts.shift_remove(&layout.data_paragraph);
            }
        }
        let mut notes = vec![LINKED_NOTE.into()];
        notes.extend(stock_note);
        layout.units.insert(system, system_symbols.clone());
        let mut relocations = bundle_relocations(&image, &layout, &Default::default());
        relocations.set_data_carrier(&image, &layout, system, "Input");
        let documentary = emit_object_unit(&image, &layout, &relocations, ObjectUnit {
            members: &[system], notes: &notes, interface_uses: &[], implementation_uses: &[],
            data_declarations: &[], public_declarations: &Default::default(),
            init: if stock_system { ObjectInit::Empty } else {
                init.and_then(|offset| layout.entries.get(&system)?.get(&offset))
                    .filter(|name| layout.extra_publics[&system].contains_key(*name))
                    .map_or(ObjectInit::Empty, |name| ObjectInit::Repoint(name))
            },
        })?;
        sources.insert(format!("{}.PAS", documentary.name), documentary.source);
        binaries.extend(documentary.objects);
        placement.apply(&system_symbols.0, &system_symbols.1, &mut sources, &mut binaries)?;
        placement.update_uses(&mut source, &system_symbols.0);
        if placement == SystemPlacement::Documentary {
            layout.units[&system].0.insert(0, '_');
        }
    }
    // The exported base publics are part of the bundle, even if it is
    // emitted without a verification link.
    unit_relocation_targets.insert(
        image.cs, crate::bundle_plan::main_base_references(&source, &layout.units),
    );
    let aliases = crate::bundle_plan::alias_unit_base_publics(
        &mut sources, &mut source, &decoded, &layout.entries, &layout.units,
        &unit_relocation_targets, true,
    );
    for (paragraph, old, public) in aliases {
        if let Some(copy) = array_copies.iter_mut().find(|c| c.paragraph == paragraph && c.name == old) {
            copy.name = public;
        }
    }
    crate::bundle_plan::fix_link_order(&mut sources, &mut source, &main_symbols.code_units, &demoted);
    sources.insert(main_program_file(path), source);
    if let Some(object) = prefix_object {
        binaries.insert(crate::main_prefix::OBJECT.into(), object);
    }
    let has_low_provider = if let Some(plan) = &low_data_plan {
        let main = &mut sources[&main_program_file(path)];
        let uses_end = main_uses_end(main).ok_or("low-data views require a linked unit list")?;
        main.insert_str(uses_end, ", TPDLOW");
        sources.insert("TPDLOW.PAS".into(), plan.source.clone());
        true
    } else if let Some(range) = system_range {
        let base = (layout.data_paragraph * 16) as usize;
        let has_low_tables = layout.units.keys().filter_map(|&paragraph| variable_evidence(&image, paragraph))
            .any(|code| (0..code.len() as i64).any(|index| {
                crate::m1::str_table_arm(&code, index)
                    .is_some_and(|((_, _, _, stride, base), _)| stride >= 2 && base < range.start)
            }));
        image.image.get(base + 2..base + range.start as usize).filter(|_| has_low_tables)
            .is_some_and(|prefix| retain_initialized_prefix(&mut sources, &main_program_file(path), prefix))
    } else {
        false
    };
    can_trial_low_prefix &= has_low_provider;
    if trial_low_prefix && !can_trial_low_prefix {
        return Err("clipped prefix needs an initialized TPDLOW provider".into());
    }
    if crate::config::active().layout_flags().runtime_evidence {
        crate::runtime_operands::anchor_data_blocks(&mut sources);
        // Otherwise the block can stand for initialized data before System.
        if crate::bundle_data::system_data_range(&image, layout.data_paragraph).is_some_and(|range| range.start == 2) {
            crate::runtime_operands::move_unnamed_block(&mut sources, &main_program_file(path));
        }
    }
    if let Some((owner, main_only)) = pad_owner {
        pad_bundle_data_base(&mut sources, &owner, main_only);
    }
    if crate::config::active().layout_flags().runtime_evidence && image.profile.assembler {
        let end = image.image.get(system as usize * 16..(system * 16 + size) as usize)
            .and_then(crate::runtime_operands::system_files).map_or(0, |(input, _)| input);
        crate::object_data::anchor(&mut sources, &mut binaries, &main_program_file(path), end, |object| {
            if object == crate::main_prefix::OBJECT {
                return crate::exe::pre_entry_layout(&main.pre_entry, &main.pre_entry_relocs)
                    .verified_instructions().cloned().collect();
            }
            let Some((&paragraph, _)) = layout.units.iter().find(|(&paragraph, (name, _))| {
                paragraph != system && object.strip_suffix(".OBJ") == Some(name.as_str())
            }) else { return Vec::new() };
            let bodies = crate::bundle_data::unit_span_bodies(&image, paragraph, 0, 0).unwrap_or_default();
            if !bodies.is_empty() {
                return bodies.into_iter().flatten().collect();
            }
            // Constants ahead of the code can hide its procedures.
            let (start, end) = layout.bounds[&paragraph];
            layout.entries.get(&paragraph).into_iter().flat_map(|entries| entries.keys()).filter_map(|&entry| {
                let code = image.image.get((start + entry) as usize..end as usize)?;
                Some(crate::exe::routine_from(&image.decode(code, entry, &Default::default())).to_vec())
            }).flatten().collect()
        });
    }
    if let Some(split) = split_storage.filter(|s| decoded.contains(&s.owner)) {
        let host = format!("{}.PAS", layout.units[&split.owner].0);
        split.apply(&mut sources, &main_program_file(path), &host);
    }
    if image.profile.assembler {
        crate::coprocessor::declare(&mut sources, &main_program_file(path), image.coprocessor());
    }
    for text in sources.values_mut() {
        *text = crate::unit_text::fold_long_headers(text);
    }
    for patch in provided_tpus.into_values() {
        binaries.insert(format!("{}.TPU", patch.name), patch.bytes.clone());
    }
    let partial = span_counts.values().any(|count| count.blocked);
    crate::data_layout::drop_padding_from_sources(&mut sources, &padding, crate::config::active().drop_padding && !partial);
    let placed_prefix = low_data_plan.filter(|plan| {
        let mut order: Vec<_> = layout.units.iter().filter(|(&paragraph, _)| paragraph != system).collect();
        order.sort_unstable_by_key(|(&paragraph, _)| paragraph);
        let order: Vec<_> = order.into_iter().map(|(_, (name, _))| name.clone()).collect();
        crate::low_constants::place(
            &mut sources, &mut audits, &main_program_file(path), &order, &plan.prefix, &plan.tables,
        )
    }).map(|plan| plan.prefix);
    // Keep documentary text out of dependency, data and alias decisions.
    for (file, audit) in audits {
        sources[&file].push_str(&audit);
    }
    crate::source_types::array_copy::refine(&mut sources, &array_copies);
    let (renamed_files, names) = tpu_dir.map(|directory| {
        crate::tpu_match::name_linked_sources(&image, &layout, &siblings, directory, &mut sources, &object_entry_names)
    }).unwrap_or_default();
    for (original, renamed) in renamed_files {
        if let Some(count) = span_counts.remove(&original) {
            span_counts.insert(renamed, count);
        }
    }
    votes.extend(main_votes);
    let changes = vote_layout.filter(|_| !votes.is_empty()).map(|(items, evidence)| evidence.select(&votes, &items))
        .filter(|(globals, slots)| !globals.is_empty() || !slots.is_empty());
    let mut files = BundleFiles {
        sources, binaries, span_counts, pre_entry_scan, main_group_metrics, low_prefix_trial: None, placed_prefix,
        #[cfg(all(test, not(feature = "python")))]
        standard_files: main_symbols.globals.as_ref().map(|globals| globals.standard_files.clone()),
    };
    if let Some(provider) = prefix_system.filter(|_| !can_trial_low_prefix) {
        let readers: Vec<_> = prefix_readers.iter().filter_map(|(file, original, alternate)| {
            let replacement = low_data::prefix_implementation(files.sources.get(file)?, original, alternate)?;
            Some((file.as_str(), replacement))
        }).collect();
        let main = main_program_file(path);
        let trials = readers.iter().filter_map(|(file, replacement)| {
            let trial = crate::system_recovery::prefix_view_trial(&files, &main, file, replacement, &provider)?;
            let owner = trial.sources.iter().find(|(_, text)|
                text.contains("\nconst\n  LinkedDataPrefix: array[0.."))?.0.strip_suffix(".PAS")?;
            // Restore the prefix once with all visible readers present, so
            // their provisional filler aliases are rebased together.
            let others: Vec<_> = readers.iter().filter_map(|(name, body)| {
                if name == file { return None; }
                let (interface, implementation, _) = crate::bundle_plan::unit_uses(&trial.sources[*name]);
                (name.strip_suffix(".PAS")? == owner || interface.iter().chain(&implementation)
                    .any(|used| used.eq_ignore_ascii_case(owner))).then_some((*name, body.as_str()))
            }).collect();
            if !others.is_empty() {
                if let Some(combined) = crate::system_recovery::prefix_readers_trial(
                    &files, &main, file, replacement, &provider, &others,
                ) {
                    return Some((others.len(), combined));
                }
            }
            Some((0, trial))
        });
        if let Some((_, mut trial)) = trials.max_by_key(|(count, _)| *count) {
            for (before, after) in &prefix_main {
                let Some(source) = trial.sources.get_mut(&main) else { break };
                if source.matches(before).count() == 1 {
                    *source = source.replacen(before, after, 1);
                }
            }
            files.low_prefix_trial = Some(Box::new(trial));
            // The initialized trial already has its own owner and uses graph.
            // Only the ordinary plan needs to import provisional storage.
            for (reader, (owner, start, size), original, alternate) in filler_readers {
                if decoded.contains(&reader) && decoded.contains(&owner)
                    && low_data::import_real_filler(
                        &mut files.sources, &main, &main_symbols.code_units, &demoted,
                        reader, owner, start, size, &original, &alternate,
                    ).is_some()
                {
                    break;
                }
            }
        }
    }
    Ok((files, changes, names, can_trial_low_prefix))
}

/// Move only filler in the two provider ranges. Never hide a named cell.
fn low_prefix_clip(
    model: &crate::bundle_data::BundleVariables, skip: &HashSet<i64>, system: &std::ops::Range<i64>,
) -> Option<(i64, std::ops::Range<i64>)> {
    let partition = model.partition.as_ref().filter(|partition| partition.legacy)?;
    let cut = model.items.iter().find(|(_, offset, _)| *offset >= system.end)?.1;
    if partition.cut >= cut || cut >= partition.model_end {
        return None;
    }
    let prefix = 2..system.end;
    let mut needs_low = false;
    for (kind, offset, width) in &model.items {
        let end = offset + width;
        if *offset >= cut || end <= partition.cut {
            continue;
        }
        if end > cut {
            return None;
        }
        match kind.as_str() {
            "text" if skip.contains(offset) => {}
            "filler" if (*offset..end).all(|address| skip.contains(&address)) => {}
            "filler" if prefix.start <= *offset && end <= prefix.end => needs_low |= *offset < system.start,
            _ => return None,
        }
    }
    needs_low.then_some((cut, prefix))
}

#[cfg(all(test, not(feature = "python")))]
#[test]
fn tpd_low_trial_moves_filler_but_never_a_named_cell() {
    use crate::bundle_data::{BundleVariables, VarPartition};

    let mut model = BundleVariables {
        items: vec![
            ("filler".into(), 0x52, 0x80 - 0x52),
            ("filler".into(), 0x80, 0xD0 - 0x80),
            ("integer".into(), 0xD0, 2),
        ],
        partition: Some(VarPartition {
            cut: 0x52, model_end: 0xD2, segments: vec![(0x52, 0xD2, 0x40)],
            legacy: true, edges: vec![],
        }),
        system_files: None,
        unit_streams: Default::default(),
    };
    let system = 0x80..0xD0;
    assert_eq!(low_prefix_clip(&model, &HashSet::new(), &system), Some((0xD0, 2..0xD0)));
    model.items[0].0 = "bytes".into();
    assert_eq!(low_prefix_clip(&model, &HashSet::new(), &system), None);
}

pub(crate) fn system_alias_evidence<'a>(
    stock_note: Option<&'a str>, unit: &str, rejected_aliases: Option<&BTreeSet<String>>,
) -> Option<&'a str> {
    stock_note.filter(|_| rejected_aliases.is_some_and(|names| !names.contains(unit)))
}

#[cfg(all(test, not(feature = "python")))]
mod otchlan_ownership {
    use super::*;

    #[test]
    fn standard_pair_drops_even_when_the_crt_opens_it() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let symbols = crate::toolchain::system_symbols_at(root);
        let bundle = reconstruct_exe_bundle_without_ledger(
            include_bytes!("../../corpus/OTCHLAN.EXE"), Path::new("OTCHLAN.EXE"),
            root, symbols.as_ref(),
        ).unwrap();
        assert_eq!(bundle.standard_files, Some([0x5902, 0x5a02].into()));
        let source = &bundle.sources["TPD13ED.PAS"];
        assert!(!source.lines().any(|line| line == "  G5902: Text;"));
        assert!(!source.lines().any(|line| line == "  G5A02: Text;"));
        assert!(!source.contains("WriteLn(G5A02"));
        assert!(source.contains("WriteLn('Nie starcza ci many.');"));
    }
}

/// Keep the unused main declarations for bytes supplied by the low-data
/// unit and System. TPC discards these unreferenced program variables.
fn main_prefix_gaps(
    items: &[DataItem], skip: &HashSet<i64>, system: &std::ops::Range<i64>,
    seed: Option<i64>, layouts: GlobalLayouts<'_>,
) -> Option<Vec<String>> {
    let (kind, base, size) = items.first()?;
    let end = (system.end + 3) & !3;
    let prefix_end = items.partition_point(|(_, offset, _)| *offset < end);
    if kind != "filler" || base + size != system.start
        || items.get(prefix_end).is_none_or(|(_, offset, _)| *offset != end)
        || items[..prefix_end].iter().any(|(kind, offset, size)| {
            let skipped = kind == "filler" && offset + size <= end
                && (*offset..offset + size).all(|byte| skip.contains(&byte));
            let seed_alias = *size == 2 && seed.is_some_and(|seed| *offset == seed || *offset == seed + 2);
            !skipped && !seed_alias
        })
    {
        return None;
    }
    let gaps = [items[0].clone(), ("filler".into(), system.start, end - system.start)];
    let layouts = GlobalLayouts { overlays: &HashSet::new(), ..layouts };
    crate::data_layout::global_record(&gaps, *base, &HashSet::new(), layouts, true).map(|block| block.fields)
}

/// A run of independent word clears can start in the tail of a byte
/// gap and finish at the first element of a word table. Keep the table
/// bounds and expose only the cleared gap cells through a private view.
fn bind_zeroed_gap_words(
    ctx: &mut crate::s1b::SpanCtx, owner: &GlobalRecord, gaps: &IndexMap<i64, i64>,
    code: &[crate::span::MInsn], declarations: &mut Vec<String>,
) {
    for (pos, row) in code.windows(6).enumerate() {
        let Some((at, _)) = crate::s1a::word_zero_assign(row, 4) else { continue };
        if !ctx.table_layouts.get(&at).is_some_and(|(count, stride, kind, _)| {
            *count > 0 && *stride == 2 && matches!(kind.as_str(), "integer" | "word")
        }) || !owner.names.get(&at).is_some_and(|entry| entry.1 == "table") {
            continue;
        }
        let Some((&base, &size)) = gaps.iter().find(|&(&base, &size)| {
            base + size == at && size >= 4 && size % 2 == 0 && base % 2 == 0
        }) else { continue };
        let anchor = format!("  F{base:04X}: array[0..{}] of Byte;", size - 1);
        if !owner.fields.iter().any(|line| line.starts_with(&anchor)) {
            continue;
        }
        let mut start = at;
        let mut cursor = pos + 4;
        while cursor >= 2 && start > base && code[cursor - 1].end() == code[cursor].addr
            && crate::s1a::word_zero_assign(code, cursor as i64 - 2) == Some((start - 2, 5))
            && !ctx.variables.contains_key(&(start - 2))
        {
            cursor -= 2;
            start -= 2;
        }
        if at - start < 4 {
            continue;
        }
        declarations.push(format!("  W{base:04X}: array[0..{}] of Word absolute F{base:04X};", size / 2 - 1));
        for offset in (start..at).step_by(2) {
            ctx.variables.insert(offset, (format!("W{base:04X}[{}]", (offset - base) / 2), "word".into()));
            ctx.local_names.insert(offset);
        }
    }
}

fn bundle_variable_symbols(
    items: &[DataItem], overlays: impl IntoIterator<Item = i64>,
    qualifier: impl Fn(i64, &str) -> String,
) -> crate::bundle_data::VariableSymbols {
    let mut symbols = variable_symbols(items, &qualifier);
    let mut overlays: Vec<_> = overlays.into_iter().collect();
    overlays.sort_unstable();
    for offset in overlays {
        let prefix = qualifier(offset, "table");
        symbols.names.insert(offset, (format!("{prefix}G{offset:04X}"), "table".into()));
    }
    symbols
}

fn overlaps_table(base: i64, width: i64, tables: &IndexMap<i64, TableLayout>) -> bool {
    tables.iter().any(|(&start, (count, stride, _, _))| {
        start < base + width && base < start + count * stride
    })
}

fn apply_file_overlays(
    items: &mut Vec<DataItem>, symbols: &mut MainBundleSymbols, overlays: IndexMap<i64, TableLayout>,
    owned: impl Fn(i64, i64) -> bool,
) -> IndexMap<i64, TableLayout> {
    let mut kept = IndexMap::new();
    let mut claimed = HashSet::new();
    for (base, layout) in overlays {
        let width = layout.0 * layout.1;
        if !owned(base, width) || overlaps_table(base, width, &symbols.table_layouts) {
            continue;
        }
        let Some((&host, record)) = symbols.record_layouts.iter().find(|(&start, record)| {
            !claimed.contains(&start) && start < base && base < start + record.count * record.stride
        }) else { continue };
        let count = (base - host) / record.stride;
        if count < 1 || symbols.record_layouts.iter().any(|(&start, other)| {
            start != host && start < base + width && base < start + other.count * other.stride
        }) {
            continue;
        }
        let split = host + count * record.stride;
        let tail_end = host + record.count * record.stride;
        // Commit the record shortening and both filler cuts together.
        let mut trial = items.clone();
        if (split == base || crate::data_layout::subdivide_filler(&mut trial, split, base - split))
            && crate::data_layout::subdivide_filler(&mut trial, base, tail_end - base)
        {
            *items = trial;
            symbols.record_layouts[&host].count = count;
            claimed.insert(host);
            kept.insert(base, layout);
        }
    }
    kept
}

#[cfg(all(test, not(feature = "python")))]
#[test]
fn file_overlay_retries_after_an_unusable_anchor() {
    let mut items = vec![
        ("filler".into(), 100, 8),
        ("word".into(), 108, 2),
        ("filler".into(), 110, 10),
    ];
    let mut symbols = MainBundleSymbols::default();
    symbols.record_layouts.insert(100, crate::model::RecordLayoutMirror {
        count: 4, stride: 4, fields: vec![], lo: 0,
    });
    let overlays = [(106, (2, 2, "word".into(), None)), (112, (2, 2, "word".into(), None))].into();
    let kept = apply_file_overlays(&mut items, &mut symbols, overlays, |_, _| true);
    assert_eq!(kept.keys().copied().collect::<Vec<_>>(), [112]);
    assert_eq!(symbols.record_layouts[&100].count, 3);
    assert_eq!(items, [
        ("filler".into(), 100, 8), ("word".into(), 108, 2),
        ("filler".into(), 110, 2), ("filler".into(), 112, 4), ("filler".into(), 116, 4),
    ]);
}

fn main_uses_end(main: &str) -> Option<usize> {
    static USES: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?m)^uses [^;\n]+;").unwrap()
    });
    USES.find(main).map(|line| line.end() - 1)
}

fn retain_initialized_prefix(sources: &mut IndexMap<String, String>, main_file: &str, prefix: &[u8]) -> bool {
    if prefix.is_empty() || sources.keys().any(|name| name.eq_ignore_ascii_case("TPDLOW.PAS")) {
        return false;
    }
    let main = &mut sources[main_file];
    let Some(uses_end) = main_uses_end(main) else { return false };
    if !retain_prefix_operand(main, prefix.len()) {
        return false;
    }
    main.insert_str(uses_end, ", TPDLOW");
    sources.insert("TPDLOW.PAS".into(), crate::system_recovery::initialized_prefix_source(prefix));
    true
}

fn retain_prefix_operand(main: &mut String, size: usize) -> bool {
    static IMMEDIATE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?m)^    mov (?:ax|bx|cx|dx|si|di), ([0-9A-F]+)h(?:\s*\{[^\n]*\})?$").unwrap()
    });
    let Some((operand, offset)) = IMMEDIATE.captures_iter(main).find_map(|captures| {
        let operand = captures.get(1)?;
        let offset = usize::from_str_radix(operand.as_str(), 16).ok()?.checked_sub(2)?;
        (offset < size).then_some((operand.start()..operand.end() + 1, offset))
    }) else { return false };
    // A live offset operand retains the typed constant without changing the
    // MOV instruction or adding a relocation to the linked program.
    main.replace_range(operand, &format!("offset LinkedLowBytes + 0{offset:X}h"));
    true
}

// TPC links whole VAR sections. A raw main can leave a single live
// scalar in the unit before a gap written by a stock library.
struct SplitStorage {
    owner: i64,
    cut: i64,
    library: i64,
    tail: i64,
}

impl SplitStorage {
    fn plan(
        items: &[crate::data_layout::DataItem], segments: &[(i64, i64, i64)],
        references: &crate::bundle_data::OwnershipEvidence, stock_starts: &[i64],
    ) -> Option<Self> {
        let &[(cut, _, owner)] = segments else { return None };
        // One main word, then the live unit word, then a word beyond
        // library storage. Do not extrapolate to a multi-owner carve.
        if items.first()?.1 != 0x52 { return None; }
        let mut cells = items.iter().filter(|(kind, ..)| kind != "filler");
        let [(first, 0x52, 2), (second, at, 2), (last, tail, 2)] =
            [cells.next()?, cells.next()?, cells.next()?] else { return None };
        if cells.next().is_some() || *at != cut || cut != 0x52 + 2
            || ![first, second, last].iter().all(|kind| matches!(kind.as_str(), "integer" | "word"))
        {
            return None;
        }
        // Prefer the linked position of the stock unit's VAR blocks. Its
        // writes locate the block only if they include the first field.
        let gap = cut + 2..*tail;
        let library = stock_starts.iter().copied().filter(|start| gap.contains(start)).min()
            .or_else(|| references.written_gap_start(gap))?;
        (library > cut + 2 && library % 2 == 0)
            .then_some(Self { owner, cut, library, tail: *tail })
    }

    fn apply(&self, sources: &mut IndexMap<String, String>, main: &str, host: &str) {
        let head = format!("G{:04X}", self.cut);
        let tail = format!("G{:04X}", self.tail);
        let Some(unit) = sources.get(host) else { return };
        let Some(start) = unit.find(&format!("\n  {head}:")) else { return };
        let Some(end) = unit[start + 1..].find('\n').map(|i| start + 1 + i) else { return };
        let mut dormant = HashSet::new();
        for line in unit[end..].lines().filter(|line| !line.trim().is_empty()) {
            if !line.starts_with("  ") { break; }
            let Some((name, _)) = line.trim().split_once(':') else { return };
            if !name.starts_with(['F', 'G', 'B']) { return; }
            dormant.insert(name);
        }
        if !dormant.contains(tail.as_str()) { return; }
        dormant.insert("G0052");
        // Only direct accumulator MOVs can become numeric. Any other
        // consumer would retain a supposedly dead section.
        let mut live = false;
        let mut converted = HashSet::new();
        let mut program = Vec::new();
        for (file, source) in sources.iter().filter(|(file, _)| file.as_str() == main || !file.starts_with('_')) {
            if crate::main_text::source_has_visible_io(source) { return; }
            let lines: Vec<_> = source.lines().map(str::to_owned).collect();
            let code = crate::reindent::blank_lines(&lines);
            for (mut line, code) in lines.into_iter().zip(code) {
                let text = code.trim();
                let upper = text.to_ascii_uppercase();
                let declaration = upper.split_once(": ").is_some_and(|(name, _)|
                    name == head || dormant.contains(name));
                if !declaration {
                    for token in upper.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                        if matches!(token, "TPDGAP" | "P0050") { return; }
                        if token == head && file == host { live = true; }
                        if !dormant.contains(token) { continue; }
                        if file != main || (token != "G0052" && token != tail) { return; }
                        if text != format!("mov ax, word ptr [{token}]")
                            && text != format!("mov word ptr [{token}], ax") { return; }
                        let at = if token == "G0052" { 0x52 } else { self.tail };
                        let hex = format!("{at:X}");
                        let prefix = if hex.starts_with(['A', 'B', 'C', 'D', 'E', 'F']) { "0" } else { "" };
                        line = line.replacen(&format!("[{token}]"), &format!("[{prefix}{hex}h]"), 1);
                        converted.insert(at);
                    }
                }
                if file == main { program.push(line); }
            }
        }
        if !live || converted.len() != 2 { return; }
        let mut padded = unit.clone();
        padded.insert_str(end, &format!("\n  TPDGap: array[0..{}] of Byte;\nvar", self.library - self.cut - 3));
        padded.insert_str(start, &format!("\n  P0050: array[0..{}] of Byte;", self.cut - 0x50 - 1));
        sources[host] = padded;
        sources[main] = program.join("\n") + "\n";
    }
}

#[cfg(all(test, not(feature = "python")))]
#[test]
fn split_storage_prefers_the_linked_stock_block() {
    let items = [
        ("integer".into(), 0x52, 2), ("integer".into(), 0x54, 2),
        ("filler".into(), 0x56, 0x122), ("integer".into(), 0x178, 2),
    ];
    let plan = |starts: &[i64]| SplitStorage::plan(&items, &[(0x54, 0x17a, 3)], &Default::default(), starts)
        .map(|split| split.library);
    // No library write locates the block in this evidence.
    assert_eq!(plan(&[]), None);
    assert_eq!(plan(&[0x78, 0x64]), Some(0x64));
    // Blocks outside the gap and odd positions do not qualify.
    assert_eq!(plan(&[0x40, 0x178]), None);
    assert_eq!(plan(&[0x65]), None);
}

fn pad_bundle_data_base(sources: &mut IndexMap<String, String>, owner: &str, main_only: bool) {
    if sources.iter().any(|(name, source)| (!main_only || name == owner)
        && !name.starts_with('_') && crate::main_text::source_has_visible_io(source))
    {
        return;
    }
    let Some(source) = sources.get_mut(owner) else { return };
    let mut bases = source.match_indices("\n  ").filter_map(|(index, line)| {
        let field = source.as_bytes().get(index + line.len()..)?;
        match field {
            [b'B' | b'F' | b'G', b'0', b'0', b'5', b'2', b':', ..] => Some(index + 1),
            _ => None,
        }
    });
    let Some(offset) = bases.next() else { return };
    if bases.next().is_none() {
        source.insert_str(offset,
            "  P0050: Word; { pads TPC's ds:0050h base to ds:0052h when no transfer is visible }\n");
    }
}

struct SourceCandidate {
    objects: Option<(crate::objects::ObjectPlan, IndexMap<i64, Vec<crate::model::ParamSlotMirror>>)>,
    source: String,
    votes: Vec<crate::s1b::VsinkVote>,
    crossed: HashSet<(i64, i64)>,
    publics: HashMap<i64, String>,
    /// Methods: their procedure name and qualified name.
    methods: IndexMap<i64, (String, String)>,
}

impl SourceCandidate {
    fn parked(&self, total: usize, reason: &str) -> String {
        crate::bundle_object::audit_comment(&self.source, total as i64, total as i64, None, true, reason)
    }
}

fn emit_independent_unit(
    unit: &PreparedUnitRoutines, data_paragraph: i64, name: &str, origin: &str, version: &str,
    context: crate::s1b::SpanCtx, block: Option<&GlobalRecord>, audit_only: bool, types: &[String],
    interface: &[String], implementation: &[String],
    system: (&str, &str),
    aliases: &std::collections::BTreeMap<i64, String>,
    line_tables: &std::collections::BTreeMap<String, crate::tpulines::ProcLines>,
    relay_names: Option<&RelayNames>,
    audit: &mut crate::bundle_render::UnitAudit,
    absolute_lines: &[String], numeric_low: bool,
    cache: &mut UnitCache,
) -> Option<SourceCandidate> {
    let comments = true;
    let objects = unit.objects.as_ref();
    let mut assembly = HashSet::new();
    let (mut rendered, headings) = loop {
        let mut rendered = render_linked_procedures_with_relay(&unit.layout, unit.bodies.clone(), context.clone(),
            LinkedProcedureOptions {
                data_paragraph, slots: &unit.slots, string_aliases: aliases,
                recorded_lines: &Default::default(), line_tables,
                renames: &Default::default(), comments, assembly: &assembly,
            }, crate::span_text::SpanOrigin::LinkedUnit, relay_names, Some(&mut *audit), Some(&mut *cache)).ok()?;
        let Some(plan) = objects else { break (rendered, None) };
        match crate::objects::finish(plan, &mut rendered, &unit.slots, &assembly, aliases) {
            Ok((retry, headings)) if retry.is_subset(&assembly) => break (rendered, Some(headings)),
            Ok((retry, _)) => assembly.extend(retry),
            // The prepared bodies omit the implicit constructor/destructor
            // instructions. They cannot be rendered as ordinary procedures.
            Err(()) => return None,
        }
    };
    let mut uses = implementation.to_vec();
    if numeric_low || rendered.procedures.iter().flat_map(|body| &body.statements)
        .any(|line| low_data::uses_table_views(line))
    {
        uses.push(low_data::UNIT.into());
    }
    let qualified = format!("{}.", system.0);
    let uses_system = rendered.procedures.iter().flat_map(|body| &body.statements)
        .any(|line| line.contains(system.1) || line.contains(&qualified));
    if uses_system {
        uses.push(system.0.to_owned());
    }
    let fields = block.filter(|_| !audit_only || !audit.declined.is_empty() || audit.park_reason.is_some())
        .map_or(&[][..], |block| block.fields.as_slice());
    let votes = std::mem::take(&mut rendered.votes);
    let publics = rendered.procedures.iter().filter(|body| {
        rendered.publics.contains(&body.start) && !rendered.near_forwards.contains(&body.start)
    }).map(|body| (body.start, body.name.clone())).collect();
    let mut source = rendered.render_with_relay(UnitPreamble {
        unit_name: name, source: Some((origin, version)), directives: (false, false, false),
        interface_uses: interface, aliases: &string_alias_lines(aliases), types, fields,
        declares_block: !fields.is_empty(), comments,
    }, UnitDeclarations {
        procedures: &[], publics: &HashSet::new(), near_forwards: &HashSet::new(),
        special: &Default::default(), implementation_uses: &uses,
        absolute_tables: &Default::default(), absolute_vars: &Default::default(),
        absolute_lines, init_labels: &Default::default(),
    }, relay_names);
    let mut methods = IndexMap::new();
    if let (Some(plan), Some(headings)) = (objects, headings) {
        let names = &unit.layout.entries;
        source = crate::objects::method_keywords(plan, &source, names);
        methods = plan.renames(names);
        source = crate::objects::qualify_methods(plan, &source, names);
        let mut declaration = plan.declarations(&headings);
        declaration.extend(plan.notes(names));
        source = insert_interface_lines(&source, &declaration)?;
    }
    let objects = objects.map(|plan| (plan.clone(), unit.slots.clone()));
    Some(SourceCandidate { source, votes, publics, crossed: std::mem::take(&mut audit.crossed), methods, objects })
}

/// Insert `lines` after the interface heading and its `uses` clause.
fn insert_interface_lines(source: &str, lines: &[String]) -> Option<String> {
    let mut at = source.find("\ninterface\n")? + "\ninterface\n".len();
    if source[at..].starts_with("uses ") {
        at += source[at..].find('\n')? + 1;
    }
    let mut text = source[..at].to_owned();
    for line in lines {
        text.push_str(line);
        text.push('\n');
    }
    text.push_str(&source[at..]);
    Some(text)
}

fn string_alias_lines(aliases: &std::collections::BTreeMap<i64, String>) -> Vec<String> {
    aliases.iter().map(|(size, name)| format!("  {name} = string[{size}];")).collect()
}

fn data_types_for(block: Option<&GlobalRecord>, symbols: &MainBundleSymbols) -> Vec<String> {
    let Some(block) = block else { return Vec::new() };
    let tables = symbols.table_layouts.iter().filter(|(base, _)| block.names.contains_key(*base))
        .map(|(&base, layout)| (base, layout.clone())).collect();
    let records = symbols.record_layouts.iter().filter(|(base, _)| block.names.contains_key(*base))
        .map(|(&base, record)| (base, (record.count, record.stride, record.fields.clone()))).collect();
    let items: Vec<_> = block.names.iter()
        .map(|(&base, (_, kind))| (kind.clone(), base, 0)).collect();
    crate::data_layout::linked_type_declarations(&items, &symbols.pointer_layouts, &tables, &records, None)
        .unwrap_or_default()
}

#[derive(Default)]
struct UnitRequirements {
    data_users: HashSet<i64>,
    system_users: HashSet<i64>,
}

fn unit_requirements(
    image: &Mz, layout: &crate::exe::BundleLayout, system: i64, kinds: &HashMap<i64, SegmentKind>,
    demoted: &HashSet<i64>,
) -> Result<UnitRequirements, String> {
    let mut requirements = UnitRequirements::default();
    for paragraph in layout.units.keys() {
        if demoted.contains(paragraph) || kinds.get(paragraph) == Some(&SegmentKind::Filler) {
            continue;
        }
        if kinds.get(paragraph) != Some(&SegmentKind::Unit) {
            return Err("bundle requires preparation for a non-unit code segment".into());
        }
        let (start, end) = layout.bounds[paragraph];
        let fixes: HashSet<_> = image.reloc_linear().into_iter().filter(|site| (start..end).contains(site))
            .map(|site| site - start).collect();
        for &at in &fixes {
            let site = (start + at) as usize;
            let bytes = image.image.get(site..site + 2).ok_or("invalid unit relocation")?;
            let target = i64::from(u16::from_le_bytes([bytes[0], bytes[1]]));
            let owner = layout.hosts.get(&target).copied().unwrap_or(target);
            if target == system {
                requirements.system_users.insert(*paragraph);
            } else if target != layout.data_paragraph && !layout.units.contains_key(&owner) {
                return Err("bundle requires shared code symbols".into());
            }
        }
        let raw = image.image.get(start as usize..end as usize).ok_or("invalid unit bounds")?;
        let instructions = variable_evidence(image, *paragraph).filter(|code| !code.is_empty())
            .unwrap_or_else(|| crate::s6::disassemble_rs(raw, 0, &fixes));
        if !crate::bundle_data::data_references(&instructions).is_empty() {
            requirements.data_users.insert(*paragraph);
        }
    }
    Ok(requirements)
}
