//! Prepare native TP 7.0 project bundles from linked code and System evidence.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

use indexmap::IndexMap;

use crate::artifact::pascal_identifier;
use crate::bundle_data::{classify_data_ownership, plan_bundle_variables, system_data_range,
    variable_evidence, variable_symbols, ForeignData};
use crate::bundle_object::{emit_object_unit, object_init, ObjectInit, ObjectPublic, ObjectUnit};
use crate::bundle_plan::{bundle_relocations, group_units, resolve_entry_collisions,
    startup_init_order, startup_uses_order};
use crate::bundle_render::{prepare_unit_routines, BundleFiles, PreparedUnitRoutines};
use crate::data_layout::GlobalLayouts;
use crate::exe::{bundle_layout, decode_main, qualify_segments, split_main, unit_init_entries, SegmentKind};
use crate::main_text::{reconstruct_main_70_with_bundle, MainBundleGlobals, MainBundleSymbols};
use crate::mz::{parse_mz_bytes, Mz};
use crate::stock_catalog::StockCatalog;
use crate::toolchain::{bundled_tpls_at, SystemSymbols};
use crate::unit_text::{render_linked_procedures, LinkedProcedureOptions, UnitDeclarations, UnitPreamble};

pub fn main_program_file(path: &Path) -> String {
    format!("{}.PAS", pascal_identifier(path, 'P', "Prog").to_ascii_uppercase())
}

pub fn reconstruct_exe_bundle(
    raw: &[u8], path: &Path, root: &Path, symbols: Option<&SystemSymbols>,
) -> Result<BundleFiles, String> {
    reconstruct_exe_bundle_with_policy(raw, path, root, symbols, None, &BTreeSet::new())
}

/// Keep System aliases only when the verifier can confirm or revert them.
pub fn reconstruct_exe_bundle_with_policy(
    raw: &[u8], path: &Path, root: &Path, symbols: Option<&SystemSymbols>,
    rejected_aliases: Option<&BTreeSet<String>>, force_objects: &BTreeSet<i64>,
) -> Result<BundleFiles, String> {
    let image = parse_mz_bytes(raw).map_err(|error| format!("invalid MZ executable: {error:?}"))?;
    let main = decode_main(&image);
    let system = main.system_segment.ok_or("main block has no System segment")?;
    let libraries = bundled_tpls_at(root).map_err(|error| error.to_string())?;
    let segments = qualify_segments(&image, Some(system), &libraries);
    let kinds: HashMap<_, _> = segments.iter().map(|segment| (segment.paragraph, segment.kind)).collect();
    let mut layout = bundle_layout(&image, |paragraph| kinds.get(&paragraph).copied());
    let inits = unit_init_entries(&main.instructions);
    let catalog = StockCatalog::discover(root);
    let stock = catalog.bind_units(&image, &mut layout, &kinds, &inits);
    let demoted: HashMap<_, _> = stock.demoted.into_iter().collect();
    let demoted_paragraphs: HashSet<_> = demoted.keys().copied().collect();
    let mut system_symbols = layout.units.shift_remove(&system).ok_or("missing System segment")?;
    let size = segments.iter().find(|segment| segment.paragraph == system)
        .ok_or("missing System code segment")?.size;
    let init = inits.get(&system).copied();
    let matches = catalog.match_segment(&image, system, size, init).ok_or("invalid System bounds")?;
    if !matches.code.iter().any(|hit| hit.block.unit.eq_ignore_ascii_case("System")) {
        return Err("cannot identify the linked stock System code".into());
    }
    let system_only = if matches.initializers.is_empty() {
        matches.code.iter().all(|hit| hit.block.unit.eq_ignore_ascii_case("System"))
    } else {
        matches.initializers.iter().all(|block| block.unit.eq_ignore_ascii_case("System"))
    };
    let mut sources = IndexMap::new();
    let mut binaries = IndexMap::new();
    let mut main_symbols = MainBundleSymbols::default();
    let mut unit_uses_system = false;
    let mut check_data_base = false;
    if !layout.units.is_empty() {
        let requirements = unit_requirements(&image, &layout, system, &kinds, &demoted_paragraphs)?;
        resolve_entry_collisions(&mut layout, &HashSet::new());
        layout.units.insert(system, system_symbols.clone());
        let mut relocations = bundle_relocations(&image, &layout, &stock.repoints);
        layout.units.shift_remove(&system);
        relocations.dependencies.shift_remove(&system);
        for targets in relocations.dependencies.values_mut() {
            targets.remove(&system);
        }
        let observed_object_targets: HashSet<_> = relocations.dependencies.iter()
            .filter(|(holder, _)| !demoted_paragraphs.contains(holder))
            .flat_map(|(_, targets)| targets.iter().copied()).collect();
        for &paragraph in layout.units.keys() {
            relocations.set_data_carrier(&image, &layout, paragraph, "Input");
        }
        let data_plan = if requirements.data.is_empty() {
            None
        } else {
            let units: Vec<_> = layout.units.keys().copied()
                .filter(|paragraph| !demoted_paragraphs.contains(paragraph)).collect();
            let flags = crate::s5::LayoutFlags {
                conservative_bytes: false, scalar_bytes: true, scalar_run_max: 32,
            };
            let mut model = plan_bundle_variables(&image, &main, layout.data_paragraph, &units,
                &relocations.dependencies, &HashSet::new(), &flags)?
                .ok_or("bundle requires a shared data model")?;
            let partition = model.partition.as_ref().ok_or("shared data ownership declines")?;
            if partition.legacy {
                return Err("bundle requires the legacy shared data host".into());
            }
            let first_declared = model.items.first().map(|(_, offset, _)| *offset);
            if let Some(&address) = requirements.data.iter().filter(|&&address| {
                // References before the application block can remain numeric DS operands.
                first_declared.is_none_or(|start| address >= start)
                    && !model.items.iter().any(|(_, offset, size)| (*offset..*offset + *size).contains(&address))
            }).min() {
                return Err(format!("unit DS offset {address:04X}h is outside the shared data model"));
            }
            for &(source, target) in &partition.edges {
                relocations.dependencies.entry(source).or_default().insert(target);
            }
            let foreign: Vec<_> = demoted.keys().map(|&paragraph| ForeignData {
                paragraph, range: None, demoted: true,
            }).chain([ForeignData {
                paragraph: system, range: system_data_range(&image, layout.data_paragraph), demoted: false,
            }]).collect();
            let start = system as usize * 16;
            let end = (start + size as usize).min(image.image.len());
            let helpers = crate::helpers::shape_offsets(&image.image[start..end]).into_iter()
                .map(|(offset, shape)| (offset, shape.name)).collect();
            let ownership = classify_data_ownership(&image, &main, &model.items, &units, &foreign, &helpers);
            model.items = ownership.items;
            let declarations = model.declarations(&ownership.skip, GlobalLayouts {
                pointers: &Default::default(), tables: &Default::default(), records: &Default::default(),
                record_bases: &Default::default(), overlays: &Default::default(),
            }, true).ok_or("shared data declarations decline")?;
            Some((model, declarations, ownership.standard_files))
        };
        let groups = group_units(&mut layout, &relocations.dependencies, &kinds, &demoted_paragraphs)?;
        let split = split_main(&main.instructions, true).ok_or("unrecognized Turbo Pascal main frame")?;
        let uses = startup_init_order(&main.instructions[..split.body.start], system)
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
        main_symbols.code_units = layout.units.clone();
        main_symbols.code_units.insert(system, system_symbols.clone());
        for (&paragraph, name) in &demoted {
            main_symbols.code_units[&paragraph].0.clone_from(name);
        }
        main_symbols.entries = layout.entries.clone();
        if let Some((model, declarations, standard_files)) = &data_plan {
            check_data_base = model.items.first().is_some_and(|(_, offset, _)| *offset == 0x52);
            let partition = model.partition.as_ref().unwrap();
            let visible = main_symbols.uses.iter().cloned().collect();
            main_symbols.globals = Some(MainBundleGlobals {
                variables: variable_symbols(&model.items, |address, kind| {
                    partition.qualifier(address, kind, None, &layout.units, &visible)
                }),
                types: Vec::new(),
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
            !demoted_paragraphs.contains(paragraph)
        }).collect();
        let mut routines = if candidates.is_empty() {
            IndexMap::new()
        } else {
            let empty = IndexMap::new();
            let variables = main_symbols.globals.as_ref().map(|globals| &globals.variables.names).unwrap_or(&empty);
            prepare_unit_routines(&image, &main, &layout, &candidates, variables)?
        };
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
                let declaration = match result {
                    Some(kind) => format!("function {name}{parameters}: {kind}"),
                    None => format!("procedure {name}{parameters}"),
                };
                declarations.entry((paragraph, name.clone()))
                    .or_insert(ObjectPublic { declaration, far: body.far });
            }
            unit_aliases.insert(paragraph, aliases);
        }

        let mut members = groups.groups;
        for &paragraph in layout.units.keys() {
            if !members.iter().any(|group| group.contains(&paragraph)) {
                members.push(vec![paragraph]);
            }
        }
        members.sort_unstable_by_key(|group| group[0]);
        for group in members {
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
            let mut notes = Vec::new();
            if let [paragraph] = group.as_slice() {
                if let Some(name) = demoted.get(paragraph) {
                    notes.push(format!("{{ documentation only: stdlib {name} equivalent, never linked }}"));
                }
                if let Some(segment) = segments.iter().find(|segment| segment.paragraph == *paragraph) {
                    let stock = catalog.match_segment(&image, *paragraph, segment.size, inits.get(paragraph).copied());
                    notes.extend(stock.and_then(|matches| matches.note()));
                }
            }
            let init = object_init(&group, &layout, &inits, &kinds, &demoted_paragraphs, &HashSet::new());
            if let [paragraph] = group.as_slice() {
                let candidate = routines.shift_remove(paragraph).filter(|_| {
                    !force_objects.contains(paragraph) && !observed_object_targets.contains(paragraph)
                });
                if let Some(Ok(unit)) = candidate {
                    let name = &layout.units[paragraph].0;
                    let mut context = crate::s1b::SpanCtx {
                        paragraph: *paragraph, rtl_safe: true, code_units: main_symbols.code_units.clone(),
                        entries: main_symbols.entries.clone(), own_entries: main_symbols.entries.clone(),
                        sigs: main_symbols.signatures.clone(), ..Default::default()
                    };
                    let mut fields = &[][..];
                    if let Some((model, declarations, standard_files)) = &data_plan {
                        let partition = model.partition.as_ref().unwrap();
                        let visible = interface.iter().chain(&implementation).cloned().collect();
                        let vars = variable_symbols(&model.items, |offset, kind| {
                            partition.qualifier(offset, kind, Some(*paragraph), &layout.units, &visible)
                        });
                        context.variables = vars.names;
                        context.arrays = vars.arrays;
                        context.standard_files = Some(standard_files.clone());
                        if let Some(block) = declarations.units.get(paragraph) {
                            fields = &block.fields;
                        }
                    }
                    if let Some((source, uses_system)) = emit_independent_unit(
                        unit, layout.data_paragraph, name, context, fields, &interface, &implementation,
                        (&system_symbols.0, &system_symbols.1), &unit_aliases[paragraph],
                    ) {
                        unit_uses_system |= uses_system;
                        sources.insert(format!("{name}.PAS"), source);
                        continue;
                    }
                }
            }
            let mut data_declarations = Vec::new();
            let aliases: std::collections::BTreeMap<_, _> = group.iter()
                .filter_map(|paragraph| unit_aliases.get(paragraph))
                .flat_map(|aliases| aliases.iter().map(|(&size, name)| (size, name.clone())))
                .collect();
            if !aliases.is_empty() {
                data_declarations.push("type".into());
                data_declarations.extend(string_alias_lines(&aliases));
            }
            if let Some((_, declarations, _)) = &data_plan {
                let fields = group.iter().filter_map(|paragraph| declarations.units.get(paragraph))
                    .flat_map(|block| block.fields.iter().cloned()).collect::<Vec<_>>();
                if !fields.is_empty() {
                    data_declarations.push("var".into());
                    data_declarations.extend(fields);
                }
            }
            if group.iter().any(|paragraph| requirements.system_users.contains(paragraph)) {
                interface.push(system_symbols.0.clone());
                unit_uses_system = true;
            }
            let unit = emit_object_unit(&image, &layout, &relocations, ObjectUnit {
                members: &group, notes: &notes, interface_uses: &interface, implementation_uses: &implementation,
                data_declarations: &data_declarations, public_declarations: &declarations, init,
            })?;
            sources.insert(format!("{}.PAS", unit.name), unit.source);
            binaries.extend(unit.objects);
        }
    }
    main_symbols.code_units.insert(system, system_symbols.clone());
    let mut source = reconstruct_main_70_with_bundle(raw, path, true, symbols, &main_symbols)?;
    if source.contains("far reloc: not assemblable as-is") {
        return Err("main block requires a linked System symbol".into());
    }

    let qualified = format!("{}.", system_symbols.0);
    let extras = &layout.extra_publics[&system];
    let used = source.contains(&system_symbols.1) || source.contains(&qualified)
        || unit_uses_system
        || extras.keys().any(|symbol| source.contains(symbol));
    let alias = used && system_only && extras.is_empty() && !source.contains(&qualified)
        && rejected_aliases.is_some_and(|names| !names.contains(&system_symbols.0));
    let marker = if used {
        main_symbols.uses.insert(0, system_symbols.0.clone());
        source = reconstruct_main_70_with_bundle(raw, path, true, symbols, &main_symbols)?;
        if alias {
            let (start, _) = layout.bounds[&system];
            layout.bounds.insert(system, (start, start));
            crate::system_recovery::ALIAS_NOTE
        } else {
            "{ System unit segment: binary object kept for linking, never decoded }"
        }
    } else {
        system_symbols.0.insert(0, '_');
        "{ documentation only: System unit equivalent, never linked }"
    };
    let mut notes = vec![marker.into()];
    notes.extend(matches.note());
    layout.units.insert(system, system_symbols);
    let mut relocations = bundle_relocations(&image, &layout, &Default::default());
    relocations.set_data_carrier(&image, &layout, system, "Input");
    let documentary = emit_object_unit(&image, &layout, &relocations, ObjectUnit {
        members: &[system], notes: &notes, interface_uses: &[], implementation_uses: &[],
        data_declarations: &[], public_declarations: &Default::default(), init: ObjectInit::Empty,
    })?;
    sources.insert(format!("{}.PAS", documentary.name), documentary.source);
    sources.insert(main_program_file(path), source);
    if check_data_base {
        pad_bundle_data_base(&mut sources);
    }
    for text in sources.values_mut() {
        *text = crate::unit_text::fold_long_headers(text);
    }
    binaries.extend(documentary.objects);
    Ok(BundleFiles { sources, binaries })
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

fn emit_independent_unit(
    unit: PreparedUnitRoutines, data_paragraph: i64, name: &str,
    context: crate::s1b::SpanCtx, fields: &[String], interface: &[String], implementation: &[String],
    system: (&str, &str),
    aliases: &std::collections::BTreeMap<i64, String>,
) -> Option<(String, bool)> {
    let rendered = render_linked_procedures(&unit.layout, unit.bodies, context, LinkedProcedureOptions {
        data_paragraph, slots: &unit.slots, string_aliases: aliases,
        recorded_lines: &Default::default(), line_tables: &Default::default(),
        renames: &Default::default(), comments: true,
    }).ok()?;
    let mut uses = implementation.to_vec();
    let qualified = format!("{}.", system.0);
    let uses_system = rendered.procedures.iter().flat_map(|body| &body.statements)
        .any(|line| line.contains(system.1) || line.contains(&qualified));
    if uses_system {
        uses.push(system.0.to_owned());
    }
    let source = rendered.render(UnitPreamble {
        unit_name: name, source: None, directives: (false, false, false),
        interface_uses: interface, aliases: &string_alias_lines(aliases), types: &[], fields,
        declares_block: !fields.is_empty(), comments: true,
    }, UnitDeclarations {
        procedures: &[], publics: &HashSet::new(), near_forwards: &HashSet::new(),
        special: &Default::default(), implementation_uses: &uses,
        absolute_tables: &Default::default(), absolute_vars: &Default::default(),
        absolute_lines: &[], init_labels: &Default::default(),
    });
    Some((source, uses_system))
}

fn string_alias_lines(aliases: &std::collections::BTreeMap<i64, String>) -> Vec<String> {
    aliases.iter().map(|(size, name)| format!("  {name} = string[{size}];")).collect()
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
