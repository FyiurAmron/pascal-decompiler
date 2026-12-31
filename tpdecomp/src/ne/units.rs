//! Adapt NE procedure boundaries to the linked-unit lifter. A segment is
//! a listing container; it may hold several original Pascal units.
use std::collections::{BTreeMap, HashSet};

use indexmap::IndexMap;

use super::{image::Segment, procedure, routines, Image, Main};
use crate::bundle_render::{BundleFiles, PreparedUnitRoutines, UnitAudit};
use crate::data_layout::{GlobalLayouts, GlobalRecord};
use crate::exe::{LinkedCode, LinkedString, LinkedUnitBodies, LinkedUnitPlan};
use crate::main_text::MainBundleSymbols;
use crate::pool_constants::{Pool, PoolReferences};
use crate::s1b::SpanCtx;
use crate::unit_text::{LinkedProcedureOptions, UnitDeclarations, UnitPreamble};

#[derive(Default)]
struct Coverage {
    bytes: i64,
    headers: i64,
    routines: i64,
    bodies: i64,
    lifted: i64,
    pools: i64,
    pure: usize,
    mixed: usize,
    assembly: usize,
    empty: usize,
    pascal_lines: usize,
    asm_lines: usize,
    gaps: BTreeMap<i64, Vec<(i64, i64)>>,
}

impl Coverage {
    fn observe(&mut self, statements: &[String]) {
        let counts = crate::reindent::code_counts(&statements.join("\n"));
        self.pascal_lines += counts.pascal;
        self.asm_lines += counts.asm;
        match (counts.pascal > 0, counts.asm > 0) {
            (true, false) => self.pure += 1,
            (true, true) => self.mixed += 1,
            (false, true) => self.assembly += 1,
            (false, false) => self.empty += 1,
        }
    }
}

fn prepare(
    id: i64, segment: &Segment, main: &Main, image: &Image, helpers: &IndexMap<i64, crate::helpers::HelperShape>,
    coverage: &mut Coverage,
) -> PreparedUnitRoutines {
    let skip = if id == image.cs { main.range.clone() } else { 0..0 };
    let routines = routines::discover(&segment.code, &segment.targets, &segment.relocs, skip.clone(), image.ds);
    coverage.bytes += segment.code.len() as i64;
    let mut plan = LinkedUnitPlan {
        code: LinkedCode { size: segment.code.len() as i64, spans: vec![], chunks: vec![] },
        init: None, startup: None, starts: vec![], entries: IndexMap::new(),
        records: vec![], constants: BTreeMap::new(), run_ranges: vec![],
        system: main.system, helpers: helpers.clone(), relocations: segment.relocs.clone(),
        bare: HashSet::new(), profile: Default::default(), coprocessor: false,
    };
    let mut bodies = LinkedUnitBodies { gplus: false, procedures: vec![] };
    // Borland prefixes code with its one-based logical segment number.
    let mut low = 0;
    if (skip.is_empty() || skip.start >= 2) && routines.first().is_none_or(|r| r.start >= 2)
        && segment.code.starts_with(&(id as u16).to_le_bytes())
    {
        low = 2;
        coverage.headers += 2;
    }
    let gaps = coverage.gaps.entry(id).or_default();
    for r in routines {
        if low < skip.end && skip.end <= r.start {
            if low < skip.start { gaps.push((low, skip.start)); }
            low = skip.end;
        }
        coverage.routines += r.end - r.start;
        coverage.bodies += r.body_end - r.body_start;
        // Tile each gap independently. One unrecognized region should not
        // disqualify the literal pools of the rest of the segment.
        let mut refs = PoolReferences::default();
        refs.collect(&r.instructions, main.system);
        // A table may precede the first referenced literal. Accept only
        // a suffix that tiles exactly up to the next procedure.
        let first = refs.pointers.iter().chain(&refs.bounds).copied()
            .filter(|at| (low..r.start).contains(at)).min();
        let tile = |at| Pool::tile(&segment.code, at, r.start, &segment.relocs, &refs).map(|p| (at, p));
        if let Some((start, pool)) = first.and_then(|at| tile(low).or_else(|| tile(at))) {
            if low < start { gaps.push((low, start)); }
            low = start;
            coverage.pools += r.start - low;
            plan.records.extend(pool.strings.into_iter().map(|(offset, bytes)| LinkedString {
                offset, bytes, kind: "code-referenced Pascal short string", run: low,
                code_overlap: false, ambiguous_overlap: false,
            }));
            plan.constants.extend(pool.constants);
        } else if low < r.start {
            gaps.push((low, r.start));
        }
        plan.run_ranges.push((low, r.start));
        low = r.end;
        plan.starts.push(r.start);
        plan.code.spans.push((r.start, r.end));
        if segment.targets.contains(&r.start) {
            plan.entries.insert(r.start, procedure(id, r.start));
        }
        bodies.gplus |= segment.code.get(r.body_end as usize) == Some(&0xc9);
        bodies.procedures.push(r);
    }
    if low < skip.end {
        if low < skip.start { gaps.push((low, skip.start)); }
        low = skip.end;
    }
    if low < plan.code.size { gaps.push((low, plan.code.size)); }
    PreparedUnitRoutines { layout: plan, bodies, slots: IndexMap::new(), objects: None }
}

fn globals(
    data: &Segment, system: &[u8], code: &[crate::s6::MInsn],
    helpers: &IndexMap<i64, crate::helpers::HelperShape>, ctx: &mut SpanCtx,
) -> Option<GlobalRecord> {
    let names = helpers.iter().map(|(&at, shape)| (at, shape.name.clone())).collect();
    let flags = crate::config::active().layout_flags();
    let mut items = crate::s5::var_core_at(code, &[], data.mem, &names, &flags, Some(0))?;
    if let Some(files) = crate::runtime_operands::system_files(system) {
        if crate::runtime_operands::place_system_files(&mut items, files) {
            ctx.standard_files = Some([files.0, files.1].into());
        }
    }
    let block = crate::data_layout::global_record(&items, 0, &HashSet::new(), GlobalLayouts {
        pointers: &Default::default(), tables: &Default::default(), records: &Default::default(),
        record_bases: &Default::default(), overlays: &Default::default(),
    }, false)?;
    let vars = crate::bundle_data::variable_symbols(&items, |_, _| String::new());
    ctx.variables = vars.names.into();
    ctx.arrays = vars.arrays.into();
    ctx.string_caps = vars.string_caps;
    ctx.program_gaps.extend(block.array_gaps.iter().copied());
    ctx.program_gaps.extend(block.integer_gaps.iter().map(|&at| (at, 2)));
    ctx.long_gaps.extend(block.long_gaps.iter().copied());
    ctx.real_gaps.extend(block.real_gaps.iter().copied());
    Some(block)
}

fn interfaces(
    units: &mut BTreeMap<i64, PreparedUnitRoutines>, image: &Image, main: &Main, ctx: &mut SpanCtx,
) -> MainBundleSymbols {
    let mut symbols = MainBundleSymbols::default();
    let mut maps = crate::s3::PopsMaps {
        paragraph: image.cs, system_seg: main.system, pre_rets: Default::default(),
        unit_rets: Default::default(), helper_pops: Default::default(),
    };
    for (&id, unit) in units.iter() {
        for body in &unit.bodies.procedures {
            maps.unit_rets.insert((id, body.start), body.return_bytes);
        }
        symbols.code_units.insert(id, (format!("TPD{id:04X}"), format!("Seg{id:04X}")));
        symbols.entries.insert(id, unit.layout.entries.clone());
    }
    symbols.code_units.insert(main.system, ("System".into(), "SysEntry".into()));
    for (&(seg, off), name) in &image.imports {
        symbols.code_units.entry(seg).or_insert_with(|| (format!("Import{seg:04X}"), name.clone()));
        symbols.entries.entry(seg).or_default().insert(off, name.clone());
    }
    for id in units.keys().copied().collect::<Vec<_>>() {
        // Near calls in another segment do not refer to this segment's
        // offsets. Supply only external streams containing a call here.
        let mut callers = vec![("main".into(), main.body.clone())];
        for (_, other) in units.iter().filter(|&(&seg, _)| seg != id) {
            for body in &other.bodies.procedures {
                if body.instructions.iter().any(|i| i.far_call.is_some_and(|t| t.0 == id)) {
                    callers.push(("external".into(), body.instructions.clone()));
                }
            }
        }
        let unit = units.get_mut(&id).unwrap();
        maps.paragraph = id;
        maps.helper_pops = unit.layout.helpers.iter().map(|(&off, h)| (off, h.pops)).collect();
        unit.slots = crate::exe::recover_linked_body_parameters(
            &unit.layout, &unit.bodies, &maps, &callers, &ctx.variables);
        super::parameters::recover(unit, &maps, &callers);
        let mut literals = std::collections::BTreeSet::new();
        for w in unit.bodies.procedures.iter().flat_map(|b| b.instructions.windows(4)) {
            if w[3].raw.first() != Some(&0xe8) { continue; }
            let Some(target) = w[3].branch_target else { continue };
            if crate::const_strings::literal_at(w, 0)
                .is_some_and(|at| unit.layout.records.iter().any(|r| r.offset == at))
            {
                literals.insert(target);
            }
        }
        for b in &unit.bodies.procedures {
            if !literals.contains(&b.start) || unit.layout.entries.contains_key(&b.start) { continue; }
            let Some(slot) = unit.slots.get_mut(&b.start).and_then(|s| s.last_mut()) else { continue };
            if slot.offset == 4 && slot.is_var && slot.size == 4 && slot.typename == "Byte"
                && crate::const_strings::indexed_string(&b.instructions, slot.offset)
            {
                slot.is_var = false;
                slot.typename = crate::const_strings::CONST_STRING.into();
            }
        }
        crate::exe::sign_compared_parameters(&unit.bodies, &mut unit.slots);
        for body in &mut unit.bodies.procedures {
            let key = (id, body.start);
            if !unit.layout.entries.contains_key(&body.start) { continue; }
            let Some(slots) = unit.slots.get(&body.start) else { continue };
            let result = if slots.iter().all(|s| !s.is_result && !s.is_link)
                && super::parameters::boolean_result(body, id, &callers)
            {
                body.special = Some("assembler");
                Some("Boolean")
            } else if super::parameters::product_result(body,id,&callers) {
                body.special = Some("assembler");
                Some("Integer")
            } else {
                crate::exe::unit_result_type(&body.instructions, slots)
            };
            symbols.procedure_interfaces.insert(key, (slots.clone(), result));
        }
    }
    ctx.code_units = symbols.code_units.clone().into();
    ctx.entries = symbols.entries.clone().into();
    ctx.own_entries = ctx.entries.clone();
    let mut arities = crate::main_text::simple_call_arities(&symbols, Some(main.system));
    arities.retain(|key, _| symbols.procedure_interfaces.contains_key(key));
    ctx.far_arity = Some(arities);
    symbols
}

pub(super) fn recover(
    image: &Image, main: &Main, progress: &mut dyn FnMut(&str),
) -> Result<(BundleFiles, String), String> {
    let system = &image.segments.get(&main.system).filter(|s| !s.data && main.system != image.cs)
        .ok_or("missing separate NE System code segment")?.code;
    let helpers = crate::helpers::runtime_shape_offsets(system);
    let mut coverage = Coverage::default();
    let mut units = BTreeMap::new();
    for (&id, segment) in &image.segments {
        if segment.data || id == main.system { continue; }
        let unit = prepare(id, segment, main, image, &helpers, &mut coverage);
        progress(&format!("NE segment {id:04X}: {} routines, {} of {} targets identified",
            unit.layout.starts.len(), unit.layout.entries.len(), segment.targets.len()));
        units.insert(id, unit);
    }
    let flags = crate::config::active().layout_flags();
    let mut ctx = SpanCtx {
        protected_mode: true,
        rtl_safe: true, bundle_rows: flags.runtime_evidence, pointer_pool: flags.runtime_evidence,
        far_names: std::sync::Arc::new(helpers.iter().map(|(&at, h)| (at, h.name.clone())).collect()),
        standard_files: Some(HashSet::new()), ..Default::default()
    };
    let code: Vec<_> = units.values().flat_map(|u| &u.bodies.procedures)
        .flat_map(|body| body.instructions.iter().cloned()).collect();
    let data = image.segments.get(&image.ds).filter(|s| s.data)
        .and_then(|s| globals(s, system, &code, &helpers, &mut ctx));
    drop(code);
    progress(&format!("NE: {} System helper matches, {} variable names", helpers.len(), ctx.variables.len()));
    let symbols = interfaces(&mut units, image, main, &mut ctx);
    super::selectors::resolve(image, &mut units, &ctx);
    let mut files = BundleFiles::default();
    let mut declined = 0;
    let mut measurements = String::from("segment\tentry\tbody_bytes\tpascal_bytes\tasm_bytes\tpascal_lines\tasm_lines\n");
    for (id, unit) in units {
        let name = &symbols.code_units[&id].0;
        let filename = format!("{name}.PAS");
        let mut context = ctx.clone();
        context.paragraph = id;
        let mut uses = vec![];
        if data.is_some() { uses.push(format!("TPD{:04X}", image.ds)); }
        for (&(seg, off), (slots, result)) in &symbols.procedure_interfaces {
            if seg == id {
                if let Some(kind) = result {
                    context.results.insert(off, (*kind).into());
                }
                continue;
            }
            let other = &symbols.code_units[&seg].0;
            crate::main_text::bind_cross_call(&mut context, (seg, off), other,
                &symbols.entries[&seg][&off], slots, *result);
        }
        for (&seg, (other, _)) in &symbols.code_units {
            if seg != id && seg != main.system && seg < 0x8000 && unit.bodies.procedures.iter().flat_map(|b| &b.instructions)
                .any(|i| i.far_call.is_some_and(|t| t.0 == seg))
            {
                uses.push(other.clone());
            }
        }
        let mut audit = UnitAudit { body_bytes: Some(unit.bodies.procedures.iter().map(|b| {
            let size = b.body_end-b.body_start;
            (b.start,(size,size))
        }).collect()), ..Default::default() };
        let aliases: BTreeMap<_, _> = unit.slots.values().flatten()
            .filter_map(|s| s.capacity).map(|size| (size, format!("TStr{size}"))).collect();
        let declarations: Vec<_> = aliases.iter().map(|(size, name)| format!("  {name} = string[{size}];")).collect();
        let rendered = crate::unit_text::render_linked_procedures_with_relay(
            &unit.layout, unit.bodies, context, LinkedProcedureOptions {
                data_paragraph: image.ds, slots: &unit.slots, string_aliases: &aliases,
                recorded_lines: &Default::default(), line_tables: &Default::default(),
                renames: &Default::default(), comments: crate::config::active().comments,
                assembly: &Default::default(),
            }, crate::span_text::SpanOrigin::LinkedUnit, None, Some(&mut audit), None,
        ).map_err(|(at, why)| format!("NE {id:04X}:{at:04X}: {why}"))?;
        let total = unit.layout.starts.len();
        if !rendered.procedures.iter().map(|p| p.start).eq(unit.layout.starts.iter().copied()) {
            return Err(format!("NE {id:04X}: rendered procedures disagree with detected spans"));
        }
        let converted = total - audit.declined.len();
        declined += audit.declined.len();
        coverage.lifted += audit.lifted_bytes;
        files.span_counts.insert(filename.clone(), crate::report::SpanCount { converted, total, blocked: false });
        for proc in &rendered.procedures {
            coverage.observe(&proc.statements);
            let (body, asm) = audit.body_bytes.as_ref().unwrap()[&proc.start];
            let counts = crate::reindent::code_counts(&proc.statements.join("\n"));
            measurements.push_str(&format!("{id:04X}\t{:04X}\t{body}\t{}\t{asm}\t{}\t{}\n",
                proc.start, body-asm, counts.pascal, counts.asm));
        }
        let mut source = rendered.render(UnitPreamble {
            unit_name: name, source: None, directives: Default::default(), interface_uses: &[],
            aliases: &declarations, types: &[], fields: &[], declares_block: false, comments: false,
        }, UnitDeclarations {
            procedures: &[], publics: &Default::default(), near_forwards: &Default::default(),
            special: &Default::default(), implementation_uses: &uses, absolute_tables: &Default::default(),
            absolute_vars: &Default::default(), absolute_lines: &[], init_labels: &Default::default(),
        });
        let mut notes = format!("{{ NE segment {id:04X}; partial listing. }}\n");
        for &(lo, hi) in &coverage.gaps[&id] {
            notes.push_str(&format!("{{ Unassigned {lo:04X}..{:04X} ({} bytes) }}\n", hi - 1, hi - lo));
        }
        for (&at, (reason, _)) in &audit.declined {
            notes.push_str(&format!("{{ {at:04X}: assembly fallback ({reason}) }}\n"));
        }
        source.insert_str(0, &notes);
        files.sources.insert(filename, source);
    }
    if let Some(block) = data {
        let name = format!("TPD{:04X}", image.ds);
        let fields = block.fields.join("\n");
        files.sources.insert(format!("{name}.PAS"),
            format!("unit {name};\ninterface\nvar\n{fields}\nimplementation\nend.\n"));
    }
    let c = coverage;
    files.binaries.insert("LIFT.TSV".into(), measurements.into_bytes());
    let entry = main.range.end - main.range.start;
    let remaining: i64 = c.gaps.values().flatten().map(|&(lo, hi)| hi - lo).sum();
    debug_assert_eq!(c.bytes, c.routines + c.pools + entry + c.headers + remaining);
    let percent = 100.0 * c.lifted as f64 / c.bodies.max(1) as f64;
    let report = format!(
        "  NE code segments excluding System: {} bytes ({} headers, {} main, {} routines, {} pools, {} unassigned)\n  \
         Routine bodies: {} Pascal, {} mixed, {} assembly, {} empty; {} declined by lifter\n  \
         Body bytes outside assembly: {} / {} ({percent:.1}%, excluding frames)\n  \
         Body lines: {} Pascal, {} assembly.",
        c.bytes, c.headers, entry, c.routines, c.pools, remaining, c.pure, c.mixed, c.assembly, c.empty,
        declined, c.lifted, c.bodies, c.pascal_lines, c.asm_lines);
    Ok((files, report))
}
