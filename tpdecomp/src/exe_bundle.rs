//! Prepare native TP 7.0 project bundles from linked code and System evidence.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

use indexmap::IndexMap;

use crate::artifact::pascal_identifier;
use crate::bundle_data::{classify_data_ownership, plan_bundle_variables, system_data_range,
    variable_evidence, variable_symbols, ForeignData};
use crate::bundle_layout_evidence::LayoutEvidence;
use crate::bundle_object::{emit_object_unit, object_init, ObjectInit, ObjectPublic, ObjectUnit};
use crate::bundle_plan::{bundle_relocations, group_units, resolve_entry_collisions,
    startup_init_order, startup_uses_order};
use crate::bundle_render::{prepare_unit_routines, BundleFiles, PreparedUnitRoutines};
use crate::data_layout::{DataItem, GlobalLayouts, GlobalRecord, KindChanges, TableLayout};
use crate::exe::{bundle_layout, qualify_segments, split_main, unit_init_entries, SegmentKind};
use crate::main_text::{reconstruct_main_70_with_splice, pre_entry_unit_splice_enabled, MainBundleGlobals, MainBundleSymbols, MainEmission};
use crate::low_data::{self, LowDataPlan};
use crate::mz::Mz;
use crate::stock_catalog::StockCatalog;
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
    reconstruct_bundle_plan(raw, path, root, symbols, None, &BTreeSet::new(),
        pre_entry_unit_splice_enabled(), true, Some(sibling_directory(path)), None)
}

/// Announce the analysis and segment classification for the initial plan.
pub fn reconstruct_exe_bundle_with_progress(
    raw: &[u8], path: &Path, root: &Path, symbols: Option<&SystemSymbols>, progress: &mut dyn FnMut(&str),
) -> Result<BundleFiles, String> {
    reconstruct_bundle_plan(raw, path, root, symbols, None, &BTreeSet::new(),
        pre_entry_unit_splice_enabled(), false, Some(sibling_directory(path)), Some(progress))
}

/// Build the bundle and emit only its main file, without sibling TPU names.
pub fn reconstruct_exe_main(
    raw: &[u8], path: &Path, root: &Path, symbols: Option<&SystemSymbols>,
    progress: &mut dyn FnMut(&str),
) -> Result<String, String> {
    let plan = reconstruct_bundle_plan(
        raw, path, root, symbols, None, &BTreeSet::new(),
        pre_entry_unit_splice_enabled(), true, None, Some(&mut *progress),
    );
    let source = match plan.and_then(|mut bundle| {
        if bundle.binaries.contains_key(crate::main_prefix::OBJECT) {
            return Err("pre-entry object requires project output".into());
        }
        bundle.sources.shift_remove(&main_program_file(path)).ok_or_else(|| "bundle has no main program source".into())
    }) {
        Ok(source) => source,
        Err(bundle_error) => {
            progress(&format!("  bundle unavailable: {bundle_error}; reconstructing main independently"));
            crate::main_text::reconstruct_main_70_with_symbols(raw, path, crate::config::active().comments, symbols)
                .map_err(|error| format!("{error} (bundle: {bundle_error})"))?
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
    reconstruct_bundle_plan(raw, path, root, symbols, rejected_aliases, force_objects, splice_main,
        rejected_aliases.is_some(), Some(sibling_directory(path)), None)
}

fn reconstruct_bundle_plan(
    raw: &[u8], path: &Path, root: &Path, symbols: Option<&SystemSymbols>,
    rejected_aliases: Option<&BTreeSet<String>>, force_objects: &BTreeSet<i64>, splice_main: bool,
    allow_source_dependencies: bool, tpu_dir: Option<&Path>, progress: Option<&mut dyn FnMut(&str)>,
) -> Result<BundleFiles, String> {
    let (mut files, changes, mut names, mut can_trial) = reconstruct_bundle_attempt(
        raw, path, root, symbols, rejected_aliases, force_objects, splice_main,
        allow_source_dependencies, tpu_dir, None, None, false, progress,
    )?;
    let mut applied_changes = None;
    if let Some(changes) = changes.as_ref() {
        if let Ok((refined, _, refined_names, trial)) = reconstruct_bundle_attempt(
            raw, path, root, symbols, rejected_aliases, force_objects, splice_main,
            allow_source_dependencies, tpu_dir, Some(changes), None, false, None,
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
            raw, path, root, symbols, rejected_aliases, force_objects, splice_main,
            allow_source_dependencies, tpu_dir, applied_changes, Some(&relay), false, None,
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
            raw, path, root, symbols, rejected_aliases, force_objects, splice_main,
            allow_source_dependencies, tpu_dir, applied_changes, applied_relay.as_ref(), true, None,
        ) {
            files.low_prefix_trial = Some(Box::new(candidate));
        }
    }
    Ok(present_bundle(files))
}

fn present_bundle(files: BundleFiles) -> BundleFiles {
    if crate::config::active().comments {
        files
    } else {
        files.without_notes()
    }
}

type BundleAttempt = (BundleFiles, Option<KindChanges>, HashMap<String, String>, bool);

fn reconstruct_bundle_attempt(
    raw: &[u8], path: &Path, root: &Path, symbols: Option<&SystemSymbols>,
    rejected_aliases: Option<&BTreeSet<String>>, force_objects: &BTreeSet<i64>, splice_main: bool,
    allow_source_dependencies: bool, tpu_dir: Option<&Path>,
    kind_changes: Option<&KindChanges>, relay_names: Option<&RelayNames>,
    trial_low_prefix: bool,
    mut progress: Option<&mut dyn FnMut(&str)>,
) -> Result<BundleAttempt, String> {
    let announcement = progress.as_mut().map(|callback| &mut **callback as &mut dyn FnMut(&str));
    let (image, main) = crate::exe::analyse_main(raw, announcement)?;
    let system = main.system_segment.ok_or("main block has no System segment")?;
    let libraries = bundled_tpls_at(root).map_err(|error| error.to_string())?;
    let segments = qualify_segments(&image, Some(system), &libraries);
    if let Some(callback) = progress {
        let units = segments.iter().filter(|segment| segment.kind == SegmentKind::Unit).count();
        let systems = segments.iter().filter(|segment| segment.kind == SegmentKind::System).count();
        callback(&format!("bundle: {units} unit segments, {systems} System segments"));
    }
    let kinds: HashMap<_, _> = segments.iter().map(|segment| (segment.paragraph, segment.kind)).collect();
    let mut layout = bundle_layout(&image, |paragraph| kinds.get(&paragraph).copied());
    let inits = unit_init_entries(&main.instructions);
    let catalog = StockCatalog::discover(root);
    let stock = catalog.bind_units(&image, &mut layout, &kinds, &inits);
    let patches = crate::stock_catalog::PatchedUnit::discover(root);
    let mut provided_tpus = IndexMap::new();
    let mut repoints = stock.repoints;
    for segment in &segments {
        let paragraph = segment.paragraph;
        if !stock.patched_paragraphs.contains(&paragraph)
            || layout.entries.get(&paragraph).is_some_and(|entries| entries.iter().any(|(&offset, name)| {
                inits.get(&paragraph) != Some(&offset) && *name == format!("P{offset:04X}")
            }))
        {
            continue;
        }
        let Some(patch) = patches.iter().find(|patch| stock.providers.get(&paragraph).is_some_and(|provider| {
            provider.eq_ignore_ascii_case(&patch.name) && patch.matches(&image, paragraph, segment.size)
        })) else { continue };
        let Some(fixups) = crate::stock_catalog::demotion_repoints(
            &image, &layout, &kinds, paragraph, &stock.demoted,
        ) else { continue };
        repoints.extend(fixups);
        layout.units[&paragraph].0.clone_from(&patch.name);
        provided_tpus.insert(paragraph, patch);
    }
    let patched: HashSet<_> = provided_tpus.keys().copied().collect();
    let demoted: HashMap<_, _> = stock.demoted.into_iter().collect();
    let demoted_paragraphs: HashSet<_> = demoted.keys().copied().collect();
    let system_symbols = layout.units.shift_remove(&system).ok_or("missing System segment")?;
    let size = segments.iter().find(|segment| segment.paragraph == system)
        .ok_or("missing System code segment")?.size;
    let init = inits.get(&system).copied();
    let matches = catalog.match_segment(&image, system, size, init).ok_or("invalid System bounds")?;
    let stock_system = matches.code.iter().any(|hit| hit.block.unit.eq_ignore_ascii_case("System"));
    let stock_note = matches.note();
    let mut sources = IndexMap::new();
    let mut binaries = IndexMap::new();
    let mut span_counts = std::collections::BTreeMap::new();
    let mut main_symbols = MainBundleSymbols::default();
    let mut low_data_plan = None;
    let mut can_trial_low_prefix = false;
    let mut main_prefix_fields = Vec::new();
    // Unknown System bytes must stay in the extracted object. Without a
    // stock match we have no basis for substituting the compiler's library.
    let mut system_pinned = !stock_system;
    let mut check_data_base = false;
    let mut padding = HashSet::new();
    let mut vote_layout = None;
    let mut votes = Vec::new();
    let mut original_kinds = HashMap::new();
    let mut unit_relocation_targets = IndexMap::new();
    let mut object_entry_names = HashSet::new();
    let system_range = system_data_range(&image, layout.data_paragraph);
    if !layout.units.is_empty() {
        let requirements = unit_requirements(&image, &layout, system, &kinds, &demoted_paragraphs)?;
        resolve_entry_collisions(&mut layout, &patched);
        layout.units.insert(system, system_symbols.clone());
        let mut relocations = bundle_relocations(&image, &layout, &repoints);
        layout.units.shift_remove(&system);
        relocations.dependencies.shift_remove(&system);
        for targets in relocations.dependencies.values_mut() {
            targets.remove(&system);
        }
        // Keep the conservative plan unless the caller allows candidate
        // dependencies. The object fallback below still checks actual holders.
        let unverified_object_targets: HashSet<_> = relocations.dependencies.iter()
            .filter(|(holder, _)| !allow_source_dependencies
                && !demoted_paragraphs.contains(holder) && !patched.contains(holder))
            .flat_map(|(_, targets)| targets).copied().collect();
        for &paragraph in layout.units.keys() {
            relocations.set_data_carrier(&image, &layout, paragraph, "Input");
        }
        let data_plan = if requirements.data.is_empty() {
            None
        } else {
            let units: Vec<_> = layout.units.keys().copied()
                .filter(|paragraph| !demoted_paragraphs.contains(paragraph)).collect();
            let flags = crate::config::active().layout_flags();
            let mut model = plan_bundle_variables(&image, &main, layout.data_paragraph, &units,
                &relocations.dependencies, &HashSet::new(), &patched, &flags)?
                .ok_or("bundle requires a shared data model")?;
            if model.partition.is_none() {
                return Err("shared data ownership declines".into());
            }
            let first_declared = model.items.first().map(|(_, offset, _)| *offset);
            if let Some(&address) = requirements.data.iter().filter(|&&address| {
                // References before the application block can remain numeric DS operands.
                first_declared.is_none_or(|start| address >= start)
                    && !model.items.iter().any(|(_, offset, size)| (*offset..*offset + *size).contains(&address))
            }).min() {
                return Err(format!("unit DS offset {address:04X}h is outside the shared data model"));
            }
            // Provided TPUs allocate their own globals, just like stock units.
            let foreign: Vec<_> = demoted.keys().chain(patched.iter()).map(|&paragraph| ForeignData {
                paragraph, range: None, demoted: demoted_paragraphs.contains(&paragraph),
            }).chain([ForeignData {
                paragraph: system, range: system_range.clone(), demoted: false,
            }]).collect();
            let start = system as usize * 16;
            let end = (start + size as usize).min(image.image.len());
            let helpers = crate::helpers::shape_offsets(&image.image[start..end]).into_iter()
                .map(|(offset, shape)| (offset, shape.name)).collect();
            let app_units: Vec<_> = units.iter().copied().filter(|paragraph| !patched.contains(paragraph)).collect();
            let mut ownership = classify_data_ownership(&image, &main, &model.items, &app_units, &foreign, &helpers);
            model.items = ownership.items;
            let partition = model.partition.as_mut().unwrap();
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
            let evidence = LayoutEvidence::new(&image, &main, &app_units, splice_main);
            let prefix_end = system_range.as_ref().map_or(0, |range| range.start);
            if prefix_end > 2 && main_program_file(path) != "TPDLOW.PAS"
                && !layout.units.values().any(|(name, _)| name.eq_ignore_ascii_case(low_data::UNIT))
            {
                low_data_plan = LowDataPlan::collect(&image, &app_units, layout.data_paragraph, prefix_end);
            }
            let owned = |base: i64, width: i64| {
                let end = base + width;
                width > 0 && base >= prefix_end && end <= partition.model_end
                    && (end <= partition.cut || partition.segments.iter().any(|&(low, high, _)| {
                        low <= base && end <= high
                    }))
                    && !(base..end).any(|offset| ownership.skip.contains(&offset))
            };
            main_symbols.pointer_layouts = evidence.pointer_fields(&helpers);
            main_symbols.pointer_layouts.retain(|base, fields| {
                owned(*base, 4) && crate::data_layout::pointer_type_decl(*base, fields).is_some()
            });
            main_symbols.table_layouts = evidence.data_tables(&helpers);
            main_symbols.record_layouts = evidence.record_tables(&helpers, &mut main_symbols.table_layouts);
            crate::record_tables::fold_straddled_records(&mut main_symbols.record_layouts, &model.items);
            if splice_main {
                let counted = crate::record_tables::counted_loop_records(
                    &main.pre_entry, &main.pre_entry_relocs, &helpers, &model.items, &ownership.skip,
                );
                for (base, layout) in counted {
                    main_symbols.record_layouts.entry(base).or_insert(layout);
                }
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
            if let Some((globals, _)) = kind_changes {
                for (kind, offset, _) in &mut model.items {
                    if let Some(new_kind) = globals.get(offset) {
                        original_kinds.insert(*offset, kind.clone());
                        kind.clone_from(new_kind);
                    }
                }
            } else {
                vote_layout = Some((model.items.clone(), kind_evidence));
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
            let overlay_bases: HashSet<_> = overlays.keys().copied().collect();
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
            let layouts = GlobalLayouts {
                pointers: &main_symbols.pointer_layouts, tables: &main_symbols.table_layouts, records: &records,
                record_bases: &record_bases, overlays: &overlay_bases,
            };
            let mut declarations = model.declarations(&ownership.skip, layouts, true);
            if declarations.is_none() && model.use_legacy_host(&app_units, &relocations.dependencies, &patched)? {
                declarations = model.declarations(&ownership.skip, layouts, true);
            }
            let mut declarations = declarations.ok_or("shared data declarations decline")?;
            let partition = model.partition.as_ref().unwrap();
            for &(source, target) in &partition.edges {
                relocations.dependencies.entry(source).or_default().insert(target);
            }
            if crate::config::active().drop_padding {
                let ranges = std::iter::once((i64::MIN, partition.cut))
                    .chain(partition.segments.iter().map(|&(low, high, _)| (low, high)));
                for (low, high) in ranges {
                    let items = model.items.iter().filter(|(_, offset, size)| low <= *offset && *offset + *size <= high)
                        .cloned().collect();
                    padding.extend(crate::data_layout::padding_filler_offsets(items, ownership.skip.clone()));
                }
                padding.retain(|offset| !overlay_bases.contains(offset));
            }
            let seed = system_range.as_ref()
                .filter(|range| range.start > 2).map(|range| range.start + 0x3C)
                .filter(|&seed| {
                    for block in declarations.units.values_mut().chain(declarations.main.iter_mut()) {
                        let low = format!("  G{seed:04X}: Integer;");
                        let high = format!("  G{:04X}: Integer;", seed + 2);
                        if let Some(index) = block.fields.windows(2).position(|pair| {
                            pair[0].starts_with(&low) && pair[1].starts_with(&high)
                        }) {
                            block.fields.splice(index..index + 2, [
                                format!("  G{seed:04X}: array[0..1] of Integer absolute System.RandSeed;"),
                            ]);
                            return true;
                        }
                    }
                    false
                });
            if !trial_low_prefix && low_data_plan.is_some()
                && declarations.main.as_ref().is_some_and(|block| block.fields.is_empty())
            {
                main_prefix_fields = system_range.as_ref().and_then(|range| {
                    main_prefix_gaps(&model.items, &ownership.skip, range, seed, layouts)
                }).unwrap_or_default();
            }
            Some((model, declarations, ownership.standard_files, seed, overlay_bases))
        };
        let groups = group_units(&mut layout, &relocations.dependencies, &kinds, &demoted_paragraphs)?;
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
        if let Some((model, declarations, standard_files, seed, overlays)) = &data_plan {
            check_data_base = model.items.first().is_some_and(|(_, offset, _)| *offset == 0x52);
            let partition = model.partition.as_ref().unwrap();
            let visible = main_symbols.uses.iter().cloned().collect();
            // The main variable map names declared cells. Unit renderers
            // also bind the byte-table aliases over scalar storage.
            let main_overlays = overlays.iter().copied().filter(|offset| {
                main_symbols.table_layouts[offset].2 != "byte"
            });
            main_symbols.globals = Some(MainBundleGlobals {
                variables: bundle_variable_symbols(&model.items, *seed, main_overlays, |address, kind| {
                    let original = original_kinds.get(&address).map_or(kind, String::as_str);
                    partition.qualifier(address, original, None, &layout.units, &visible)
                }),
                types: data_types_for(declarations.main.as_ref(), &main_symbols),
                fields: declarations.main.as_ref().map(|block| block.fields.clone()).unwrap_or_default(),
                standard_files: standard_files.clone(),
            });
        }
        let signatures = if stock.providers.is_empty() {
            HashMap::new()
        } else {
            crate::tpu_signatures::stock_signatures_at(root, &stock.providers.values().cloned().collect())
        };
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
        let candidates: Vec<_> = layout.units.keys().copied().filter(|paragraph| {
            !demoted_paragraphs.contains(paragraph) && !patched.contains(paragraph)
        }).collect();
        let line_tables = tpu_dir.map(|directory| {
            crate::tpu_match::sibling_line_tables(&image, &layout, &candidates, directory)
        }).unwrap_or_default();
        let no_tables = std::collections::BTreeMap::new();
        let mut routines = if candidates.is_empty() {
            IndexMap::new()
        } else {
            let empty = IndexMap::new();
            let variables = main_symbols.globals.as_ref().map(|globals| &globals.variables.names).unwrap_or(&empty);
            prepare_unit_routines(&image, &main, &layout, &candidates, variables)?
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
        for (&paragraph, candidate) in &routines {
            let Ok(unit) = candidate else { continue };
            let aliases = unit.slots.values().flatten().filter_map(|slot| {
                slot.capacity.filter(|&size| size > 0 && slot.typename == "string")
            }).map(|size| (size, format!("TSTR{size}"))).collect();
            for body in &unit.bodies.procedures {
                let Some(name) = layout.entries.get(&paragraph).and_then(|entries| entries.get(&body.start)) else {
                    continue;
                };
                let slots = unit.slots.get(&body.start);
                if body.needs_recovery && slots.is_none() {
                    continue;
                }
                let slots = slots.map(Vec::as_slice).unwrap_or_default();
                let parameters = crate::unit_text::parameter_declarations(slots, false, &aliases);
                let result = crate::exe::result_type(&body.instructions, slots);
                if body.far && !declarations.contains_key(&(paragraph, name.clone())) {
                    main_symbols.procedure_interfaces.insert((paragraph, body.start), (slots.to_vec(), result));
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
            if let [paragraph] = group.as_slice() {
                let candidate = routines.shift_remove(paragraph).filter(|_| {
                    !force_objects.contains(paragraph) && !unverified_object_targets.contains(paragraph)
                });
                if let Some(Ok(unit)) = candidate {
                    let name = &layout.units[paragraph].0;
                    let mut context = crate::s1b::SpanCtx {
                        paragraph: *paragraph, rtl_safe: true, code_units: main_symbols.code_units.clone(),
                        entries: main_symbols.entries.clone(), own_entries: main_symbols.entries.clone(),
                        sigs: main_symbols.signatures.clone(),
                        pointer_layouts: main_symbols.pointer_layouts.clone(),
                        table_layouts: main_symbols.table_layouts.clone(),
                        record_layouts: main_symbols.record_layouts.clone(),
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
                    if let Some((model, declarations, standard_files, seed, overlays)) = &data_plan {
                        let partition = model.partition.as_ref().unwrap();
                        let visible = interface.iter().chain(&implementation).cloned().collect();
                        let vars = bundle_variable_symbols(&model.items, *seed, overlays.iter().copied(), |offset, kind| {
                            let original = original_kinds.get(&offset).map_or(kind, String::as_str);
                            partition.qualifier(offset, original, Some(*paragraph), &layout.units, &visible)
                        });
                        context.variables = vars.names;
                        context.arrays = vars.arrays;
                        context.string_caps = vars.string_caps;
                        context.standard_files = Some(standard_files.clone());
                        block = declarations.units.get(paragraph);
                    }
                    if let Some(plan) = &low_data_plan {
                        plan.bind_unit(&mut context, *paragraph);
                    }
                    // Apply the cycle's interface/implementation split only to
                    // source units with a designated implementation partner.
                    // The other source units use their imports in implementation.
                    let (source_interface, source_implementation) = if implementation.is_empty() {
                        (&[][..], interface.as_slice())
                    } else {
                        (interface.as_slice(), implementation.as_slice())
                    };
                    if let Some(source) = emit_independent_unit(
                        unit, layout.data_paragraph, name, context, block,
                        &data_types_for(block, &main_symbols), source_interface, source_implementation,
                        (&system_symbols.0, &system_symbols.1), &unit_aliases[paragraph],
                        line_tables.get(paragraph).unwrap_or(&no_tables),
                        relay_names,
                    ) {
                        source_candidates.insert(*paragraph, source);
                    }
                }
            }
            unit_plans.push((group, interface, implementation));
        }

        let source_publics = source_candidates.iter().map(|(&paragraph, candidate)| {
            (paragraph, &candidate.publics)
        }).collect();
        let kept = relocations.repoint_source_entries(
            &image, &layout, &source_publics, &demoted_paragraphs, &patched,
        );
        source_candidates.retain(|paragraph, _| kept.contains(paragraph));
        object_entry_names.extend(relocations.offset_targets.values().flat_map(IndexMap::values).cloned());

        for (group, mut interface, implementation) in unit_plans {
            let mut notes = Vec::new();
            if let [paragraph] = group.as_slice() {
                if let Some(candidate) = source_candidates.remove(paragraph) {
                    votes.extend(candidate.votes);
                    let file = format!("{}.PAS", layout.units[paragraph].0);
                    span_counts.insert(file.clone(), candidate.count);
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
                data_declarations.extend(fields);
            }
            if group.iter().any(|paragraph| requirements.system_users.contains(paragraph)) {
                interface.push(system_symbols.0.clone());
            }
            system_pinned |= group.iter().filter(|paragraph| {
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
    let MainEmission { mut source, mut prefix_object, votes: mut main_votes, mut pre_entry_scan, group_metrics: mut main_group_metrics } =
        reconstruct_main_70_with_splice(raw, path, comments, symbols, &main_symbols, splice_main)?;
    if source.contains("far reloc: not assemblable as-is") {
        return Err("main block requires a linked System symbol".into());
    }

    use crate::system_recovery::{place_system_unit, SystemPlacement, LINKED_NOTE};
    let extras = &layout.extra_publics[&system];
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
    let placement = place_system_unit(&system_symbols.0, &system_symbols.1, extras,
        std::iter::once(source.as_str()).chain(sources.iter().filter_map(|(file, source)| {
            (!file.starts_with('_') && !provided_sources.contains(file)).then_some(source.as_str())
        })),
        system_pinned || prefix_object.is_some() && main.pre_entry_relocs.iter().any(|&offset| {
            let at = offset as usize;
            main.pre_entry.get(at..at + 2).is_some_and(|word| {
                i64::from(u16::from_le_bytes([word[0], word[1]])) == system
            })
        }), alias_evidence, runtime_data_head);
    if placement != SystemPlacement::Documentary {
        main_symbols.uses.insert(0, system_symbols.0.clone());
        MainEmission { source, prefix_object, votes: main_votes, pre_entry_scan, group_metrics: main_group_metrics } =
            reconstruct_main_70_with_splice(raw, path, comments, symbols, &main_symbols, splice_main)?;
    }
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
    let low_data_plan = low_data_plan.filter(|_| std::iter::once(&source).chain(sources.values())
        .any(|source| low_data::uses_table_views(source)));
    let documentary_low_data = placement == SystemPlacement::Documentary && low_data_plan.is_some();
    let mut relocations = bundle_relocations(&image, &layout, &Default::default());
    let data_carrier = if documentary_low_data { "Low" } else { "Input" };
    let has_data_fixups = relocations.set_data_carrier(&image, &layout, system, data_carrier);
    let interface: Vec<_> = (documentary_low_data && has_data_fixups).then(|| low_data::UNIT.to_owned())
        .into_iter().collect();
    let documentary = emit_object_unit(&image, &layout, &relocations, ObjectUnit {
        members: &[system], notes: &notes, interface_uses: &interface, implementation_uses: &[],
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
    // The exported base publics are part of the bundle, even if it is
    // emitted without a verification link.
    unit_relocation_targets.insert(
        image.cs, crate::bundle_plan::main_base_references(&source, &layout.units),
    );
    let decoded = layout.units.iter().filter_map(|(&paragraph, (unit, _))| {
        span_counts.contains_key(&format!("{unit}.PAS")).then_some(paragraph)
    }).collect();
    crate::bundle_plan::alias_unit_base_publics(
        &mut sources, &mut source, &decoded, &layout.entries, &layout.units,
        &unit_relocation_targets, true,
    );
    crate::bundle_plan::fix_link_order(&mut sources, &mut source, &main_symbols.code_units, &demoted);
    sources.insert(main_program_file(path), source);
    if let Some(object) = prefix_object {
        binaries.insert(crate::main_prefix::OBJECT.into(), object);
    }
    let has_low_provider = if let Some(plan) = low_data_plan {
        let main = &mut sources[&main_program_file(path)];
        let uses_end = main_uses_end(main).ok_or("low-data views require a linked unit list")?;
        main.insert_str(uses_end, ", TPDLOW");
        sources.insert("TPDLOW.PAS".into(), plan.source);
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
    if check_data_base {
        pad_bundle_data_base(&mut sources);
    }
    for text in sources.values_mut() {
        *text = crate::unit_text::fold_long_headers(text);
    }
    for patch in provided_tpus.into_values() {
        binaries.insert(format!("{}.TPU", patch.name), patch.bytes.clone());
    }
    crate::data_layout::drop_padding_from_sources(&mut sources, &padding, crate::config::active().drop_padding);
    let (renamed_files, names) = tpu_dir.map(|directory| {
        crate::tpu_match::name_linked_sources(&image, &layout.units, directory, &mut sources, &object_entry_names)
    }).unwrap_or_default();
    for (original, renamed) in renamed_files {
        if let Some(count) = span_counts.remove(&original) {
            span_counts.insert(renamed, count);
        }
    }
    votes.extend(main_votes);
    let changes = vote_layout.filter(|_| !votes.is_empty()).map(|(items, evidence)| evidence.select(&votes, &items))
        .filter(|(globals, slots)| !globals.is_empty() || !slots.is_empty());
    Ok((BundleFiles {
        sources, binaries, span_counts, pre_entry_scan, main_group_metrics, low_prefix_trial: None,
        #[cfg(all(test, not(feature = "python")))]
        standard_files: main_symbols.globals.as_ref().map(|globals| globals.standard_files.clone()),
    }, changes, names, can_trial_low_prefix))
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

fn bundle_variable_symbols(
    items: &[DataItem], seed: Option<i64>, overlays: impl IntoIterator<Item = i64>,
    qualifier: impl Fn(i64, &str) -> String,
) -> crate::bundle_data::VariableSymbols {
    let mut symbols = variable_symbols(items, &qualifier);
    let mut overlays: Vec<_> = overlays.into_iter().collect();
    overlays.sort_unstable();
    for offset in overlays {
        let prefix = qualifier(offset, "table");
        symbols.names.insert(offset, (format!("{prefix}G{offset:04X}"), "table".into()));
    }
    if let Some(seed) = seed {
        let prefix = qualifier(seed, "integer");
        for index in 0..2 {
            symbols.names.insert(seed + index * 2, (format!("{prefix}G{seed:04X}[{index}]"), "integer".into()));
        }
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

fn pad_bundle_data_base(sources: &mut IndexMap<String, String>) {
    let linked = || sources.iter().filter(|(name, _)| !name.starts_with('_'));
    if linked().any(|(_, source)| crate::main_text::source_has_visible_io(source)) {
        return;
    }
    let mut bases = linked().flat_map(|(name, source)| source.match_indices("\n  ").filter_map(move |(index, line)| {
        let field = source.as_bytes().get(index + line.len()..)?;
        match field {
            [b'A'..=b'Z', b'0', b'0', b'5', b'2', b':', ..] => Some((name.clone(), index + 1)),
            _ => None,
        }
    }));
    let Some((name, offset)) = bases.next() else { return };
    if bases.next().is_none() {
        sources[&name].insert_str(offset,
            "  P0050: Word; { pads TPC's ds:0050h base to ds:0052h when no transfer is visible }\n");
    }
}

struct SourceCandidate {
    source: String,
    votes: Vec<crate::s1b::VsinkVote>,
    count: crate::report::SpanCount,
    publics: HashMap<i64, String>,
}

fn emit_independent_unit(
    unit: PreparedUnitRoutines, data_paragraph: i64, name: &str,
    context: crate::s1b::SpanCtx, block: Option<&GlobalRecord>, types: &[String],
    interface: &[String], implementation: &[String],
    system: (&str, &str),
    aliases: &std::collections::BTreeMap<i64, String>,
    line_tables: &std::collections::BTreeMap<String, crate::tpulines::ProcLines>,
    relay_names: Option<&RelayNames>,
) -> Option<SourceCandidate> {
    let comments = true;
    let total = unit.bodies.procedures.len();
    let mut rendered = render_linked_procedures_with_relay(&unit.layout, unit.bodies, context, LinkedProcedureOptions {
        data_paragraph, slots: &unit.slots, string_aliases: aliases,
        recorded_lines: &Default::default(), line_tables,
        renames: &Default::default(), comments,
    }, relay_names).ok()?;
    let mut uses = implementation.to_vec();
    if rendered.procedures.iter().flat_map(|body| &body.statements)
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
    let fields = block.map_or(&[][..], |block| block.fields.as_slice());
    let votes = std::mem::take(&mut rendered.votes);
    let count = crate::report::SpanCount { converted: rendered.procedures.len(), total, blocked: false };
    let publics = rendered.procedures.iter().filter(|body| {
        rendered.publics.contains(&body.start) && !rendered.near_forwards.contains(&body.start)
    }).map(|body| (body.start, body.name.clone())).collect();
    let source = rendered.render_with_relay(UnitPreamble {
        unit_name: name, source: None, directives: (false, false, false),
        interface_uses: interface, aliases: &string_alias_lines(aliases), types, fields,
        declares_block: !fields.is_empty(), comments,
    }, UnitDeclarations {
        procedures: &[], publics: &HashSet::new(), near_forwards: &HashSet::new(),
        special: &Default::default(), implementation_uses: &uses,
        absolute_tables: &Default::default(), absolute_vars: &Default::default(),
        absolute_lines: &[], init_labels: &Default::default(),
    }, relay_names);
    Some(SourceCandidate { source, votes, count, publics })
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
    data: HashSet<i64>,
    system_users: HashSet<i64>,
}

fn unit_requirements(
    image: &Mz, layout: &crate::exe::BundleLayout, system: i64, kinds: &HashMap<i64, SegmentKind>,
    demoted: &HashSet<i64>,
) -> Result<UnitRequirements, String> {
    let mut requirements = UnitRequirements::default();
    for paragraph in layout.units.keys() {
        if demoted.contains(paragraph) {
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
        requirements.data.extend(crate::bundle_data::data_references(&instructions));
    }
    Ok(requirements)
}
