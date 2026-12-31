//! Emit Pascal unit bodies from resolved declarations and procedure statements.

use std::collections::{BTreeMap, HashMap, HashSet};

use indexmap::IndexMap;

#[path = "forwarded_slots.rs"]
mod forwarded_slots;
#[path = "interrupt_counter.rs"]
mod interrupt_counter;

pub struct UnitPreamble<'a> {
    pub unit_name: &'a str,
    pub source: Option<(&'a str, &'a str)>,
    pub directives: (bool, bool, bool),
    pub interface_uses: &'a [String],
    pub aliases: &'a [String],
    pub types: &'a [String],
    pub fields: &'a [String],
    pub declares_block: bool,
    pub comments: bool,
}

/// Emit the unit header and its interface declarations.
pub fn unit_preamble(unit: UnitPreamble<'_>) -> Vec<String> {
    let mut lines = Vec::new();
    if unit.comments {
        if let Some((name, version)) = unit.source.filter(|(name, _)| !name.is_empty()) {
            lines.push(format!("{{ tpdecomp: reconstructed from {name} (Turbo Pascal {version}) }}"));
        }
    }
    lines.push(format!("unit {};", unit.unit_name));
    for (enabled, directive) in [
        (unit.directives.0, "{$G+}"), (unit.directives.1, "{$I-}"), (unit.directives.2, "{$V-}"),
    ] {
        if enabled {
            lines.push(directive.into());
        }
    }
    lines.push("interface".into());
    if !unit.interface_uses.is_empty() {
        lines.push(format!("uses {};", unit.interface_uses.join(", ")));
    }
    for types in [unit.aliases, if unit.declares_block { unit.types } else { &[] }] {
        if !types.is_empty() {
            lines.push("type".into());
            lines.extend_from_slice(types);
        }
    }
    if unit.declares_block && !unit.fields.is_empty() {
        lines.push("var".into());
        if unit.comments {
            lines.extend(crate::main_text::GLOBAL_NOTES.map(str::to_owned));
        }
        lines.extend_from_slice(unit.fields);
    }
    lines
}

pub struct ProcedureText {
    pub start: i64,
    pub name: String,
    pub header: String,
    pub result: Option<String>,
    pub locals: Vec<(String, String, i64)>,
    pub statements: Vec<String>,
    pub labels: BTreeMap<i64, String>,
    pub stack_check: bool,
    pub recorded_line: Option<i64>,
}

pub struct LinkedProcedureOptions<'a> {
    pub data_paragraph: i64,
    pub slots: &'a IndexMap<i64, Vec<crate::model::ParamSlotMirror>>,
    pub string_aliases: &'a BTreeMap<i64, String>,
    pub recorded_lines: &'a BTreeMap<i64, i64>,
    pub line_tables: &'a BTreeMap<String, crate::tpulines::ProcLines>,
    pub renames: &'a IndexMap<String, String>,
    pub comments: bool,
    /// Procedures whose body stays in assembly inside its regenerated frame.
    pub assembly: &'a HashSet<i64>,
}

pub(crate) struct RelayNames {
    pub restored: HashMap<String, String>,
    pub placeholders: HashMap<String, String>,
}

pub struct LinkedProcedureText {
    pub procedures: Vec<ProcedureText>,
    pub unit_owners: HashMap<i64, i64>,
    pub init: Option<i64>,
    /// Procedure that the linker step installs as the startup entry.
    pub startup: Option<String>,
    pub special: BTreeMap<i64, String>,
    pub publics: HashSet<i64>,
    pub near: HashSet<i64>,
    pub near_forwards: HashSet<i64>,
    pub io_checked: bool,
    pub io_minus: bool,
    pub var_relaxed: bool,
    pub gplus: bool,
    pub votes: Vec<crate::s1b::VsinkVote>,
}

impl LinkedProcedureText {
    /// Assemble the unit interface and implementation from the prepared declarations.
    pub fn render(self, preamble: UnitPreamble<'_>, declarations: UnitDeclarations<'_>) -> String {
        self.render_with_relay(preamble, declarations, None)
    }

    pub(crate) fn render_with_relay(
        self, mut preamble: UnitPreamble<'_>, declarations: UnitDeclarations<'_>,
        relay_names: Option<&RelayNames>,
    ) -> String {
        preamble.directives = (self.gplus, self.io_minus && !self.io_checked, self.var_relaxed);
        let mut lines = unit_preamble(preamble);
        let headings: Vec<_> = self.procedures.iter().map(|procedure| (
            procedure.start, procedure.name.clone(), procedure.header.clone(), procedure.result.clone(),
        )).collect();
        let init_labels = self.init.and_then(|init| self.procedures.iter()
            .find(|procedure| procedure.start == init)).map(|procedure| &procedure.labels);
        lines.extend(unit_declarations(UnitDeclarations {
            procedures: &headings, publics: &self.publics, near_forwards: &self.near_forwards,
            special: &self.special, init_labels: init_labels.unwrap_or(declarations.init_labels),
            ..declarations
        }));
        let mut source = assemble_scopes(
            lines, self.procedures, self.init,
            &self.special, &self.near_forwards, &self.publics, &self.near,
            &self.unit_owners,
        );
        if let Some(name) = self.startup {
            let name = relay_names.and_then(|names| names.restored.get(&name)).unwrap_or(&name);
            source.truncate(source.len() - "end.\n".len());
            source.push_str(&format!("{{ tpdecomp init-entry: {name} }}\nend.\n"));
        }
        let Some(names) = relay_names else {
            return crate::reindent::plan(&source, 127).0;
        };
        let restored = crate::tpu_match::rename_source(&source, &names.restored);
        let indented = crate::reindent::plan(&restored, 127).0;
        crate::tpu_match::rename_source(&indented, &names.placeholders)
    }
}

/// Render every prepared body with unit-wide names, types, and aliases.
pub fn render_linked_procedures(
    plan: &crate::exe::LinkedUnitPlan,
    bodies: crate::exe::LinkedUnitBodies,
    context: crate::s1b::SpanCtx,
    options: LinkedProcedureOptions<'_>,
) -> Result<LinkedProcedureText, (i64, &'static str)> {
    render_linked_procedures_with_relay(
        plan, bodies, context, options, crate::span_text::SpanOrigin::LinkedUnit, None, None, None,
    )
}

pub(crate) fn render_linked_procedures_with_relay(
    plan: &crate::exe::LinkedUnitPlan,
    bodies: crate::exe::LinkedUnitBodies,
    mut context: crate::s1b::SpanCtx,
    options: LinkedProcedureOptions<'_>,
    origin: crate::span_text::SpanOrigin,
    relay_names: Option<&RelayNames>,
    mut audit: Option<&mut crate::bundle_render::UnitAudit>,
    mut cache: Option<&mut crate::span_cache::UnitCache>,
) -> Result<LinkedProcedureText, (i64, &'static str)> {
    use crate::exe::{linked_public_entries, near_call_targets, rewrite_link_constants, SpanLinkSymbols};
    use crate::span_text::{chain_temps_land, convert_span, render_special_body, SpanOrigin};
    use crate::span_cache::{Inputs, UnitSpan};

    // A partial audit renders the init as an ordinary routine. In particular
    // the init's own shell can be one of the declines, leaving valid siblings.
    let mut init = plan.init.filter(|_| audit.as_ref().is_none_or(|a| a.declined.is_empty()));
    if let Some(entry) = init {
        let eligible = bodies.procedures.last().is_some_and(|body| {
            body.start == entry && body.special.is_none() && body.far && body.return_bytes == 0
                && body.sub_sp == 0 && options.slots.get(&entry).is_none_or(Vec::is_empty)
        });
        if !eligible || bodies.procedures.iter().flat_map(|body| &body.instructions)
            .any(|insn| insn.branch_target == Some(entry))
        {
            init = None;
        }
    }
    // TPC gives a section its own shell and no name. Any other far entry
    // without parameters stays a procedure. The link step points the TPU's
    // startup entry at it, which also keeps TPC from dropping the code.
    let mut startup = None;
    if let Some(entry) = plan.startup.filter(|_| init.is_none()) {
        if audit.as_ref().is_some_and(|audit| !audit.declined.is_empty()) {
            // The audit describes the unit. Its OBJ keeps the startup entry.
        } else if bodies.procedures.iter().any(|body| {
            body.start == entry && body.special.is_none() && body.far && body.return_bytes == 0
                && options.slots.get(&entry).is_none_or(Vec::is_empty)
        }) {
            startup = Some(plan.entries.get(&entry).cloned().unwrap_or_else(|| format!("P{entry:04X}")));
        } else {
            let Some(audit) = audit.as_deref_mut() else { return Err((entry, "init-shell")) };
            audit.park_reason = Some("ineligible initialization section");
        }
    }
    context.system_seg = Some(plan.system);
    context.g_plus = bodies.gplus;
    context.helpers = plan.helpers.iter().map(|(&offset, shape)| {
        (offset, crate::model::HelperMirror {
            name: shape.name.clone(), pops: shape.pops, framed: shape.framed, note: shape.note.clone(),
        })
    }).collect();
    context.spans.clone_from(&plan.starts);
    context.run_ranges.clone_from(&plan.run_ranges);
    context.params = options.slots.clone().into();
    let compose = context.compose;
    let result_type = |body: &[crate::s6::MInsn], slots: &[crate::model::ParamSlotMirror]| {
        if compose {
            crate::exe::word_result_type(body, slots)
        } else if origin == SpanOrigin::LinkedUnit {
            crate::exe::unit_result_type(body, slots)
        } else {
            crate::exe::result_type(body, slots)
        }
    };
    // The procedures of a program may already know that a word is signed.
    let signed = std::mem::take(&mut context.results);
    context.results = bodies.procedures.iter().filter(|body| !options.assembly.contains(&body.start)).filter_map(|body| {
        if body.special == Some("assembler") && signed.contains_key(&body.start) {
            return Some((body.start, signed.get(&body.start)?.clone()));
        }
        let slots = options.slots.get(&body.start).map(Vec::as_slice).unwrap_or_default();
        let kind = result_type(&body.instructions, slots)?;
        let integer = kind == "Word" && signed.get(&body.start).is_some_and(|kind| kind == "Integer");
        Some((body.start, if integer { "Integer" } else { kind }.into()))
    }).collect();
    if bodies.gplus && origin == SpanOrigin::LinkedUnit && !context.compose
        && options.line_tables.is_empty() && options.recorded_lines.is_empty()
        && bodies.procedures.len() == plan.starts.len()
    {
        let excluded = plan.entries.keys().chain(options.assembly).copied().chain(init).collect();
        crate::nested::unit::recover(&bodies.procedures, &mut context, &excluded, init);
        crate::nested::literal_links::propagate(&bodies.procedures, &mut context, &excluded, init, &plan.records);
        crate::s1b::Engine::refine_row_parameters(&bodies.procedures, &mut context);
        crate::s1b::Engine::refine_coordinate_parameters(&bodies.procedures, &mut context);
        crate::s1b::Engine::refine_copy_parameters(&bodies.procedures, &mut context, &excluded);
        crate::nested::parameters::prepare_names(&mut context);
    }
    let io_checked = bodies.procedures.iter().flat_map(|body| &body.instructions).any(|insn| {
        insn.far_call.is_some_and(|(segment, offset)| {
            segment == plan.system && plan.helpers.get(&offset).is_some_and(|shape| shape.name == "io_check")
        })
    });
    context.io_bare = !io_checked;
    let returns: HashMap<_, _> = bodies.procedures.iter().filter_map(|body| {
        if let Some(slots) = options.slots.get(&body.start) {
            return Some((body.start, slots.iter().filter(|slot| !slot.is_result).map(|slot| slot.size).sum()));
        }
        (!body.needs_recovery).then_some((body.start, 0))
    }).collect();
    let mut arrays = crate::nested::unit_arrays::Layout::observe(&bodies.procedures, &context);
    arrays.result_capacities(&bodies.procedures, &mut context, options.string_aliases);
    if let Some(cache) = cache.as_deref_mut() {
        cache.begin(&context, &returns);
    }
    let calls = bodies.procedures.iter().map(|body| {
        (body.start, near_call_targets(&body.instructions))
    }).collect();
    let code_names: IndexMap<_, _> = plan.starts.iter().copied().filter(|&start| Some(start) != init)
        .map(|start| (start, plan.entries.get(&start).cloned().unwrap_or_else(|| format!("P{start:04X}"))))
        .collect();
    let first_public = plan.entries.iter().min_by_key(|&(&address, _)| address)
        .map(|(_, name)| name.as_str());
    let procedure_info = |start: i64| {
        let name = plan.entries.get(&start).cloned().unwrap_or_else(|| format!("P{start:04X}"));
        let table = options.line_tables.get(&name).or_else(|| options.line_tables.get(&name.to_lowercase()));
        // Sibling tables are keyed by emitted name. Their C lines anchor
        // the gaps between linked bodies even when body reflow declines.
        let recorded_line = match (origin, options.recorded_lines.get(&start)) {
            (SpanOrigin::LinkedUnit, None) => table.map(|record| record.c),
            (_, line) => line.copied(),
        };
        (name, table, recorded_line)
    };
    let mut procedures: Vec<ProcedureText> = Vec::with_capacity(bodies.procedures.len());
    let mut special = BTreeMap::new();
    let mut near = HashSet::new();
    let mut io_minus = context.protected_mode && context.io_bare;
    let mut var_relaxed = false;
    let mut votes = Vec::new();
    // Unit children precede their owners. Convert owners first so the same
    // declared frame metadata used by program procedures is available here.
    let owners_first = !context.compose && !context.nested_owners.is_empty();
    let forwarded = if owners_first && origin == SpanOrigin::LinkedUnit && bodies.gplus {
        forwarded_slots::collect(&bodies.procedures, &context, &plan.entries, options.assembly)
    } else {
        Default::default()
    };
    let mut ordered = bodies.procedures;
    if owners_first {
        ordered.reverse();
    }
    let mut ranges = plan.starts.iter().zip(&plan.run_ranges);
    for body in ordered {
        let start = body.start;
        // Failed shells leave holes in the body list, not in the literal map.
        let range = if owners_first {
            ranges.rfind(|&(&at, _)| at == start)
        } else {
            ranges.find(|&(&at, _)| at == start)
        };
        let (_, &(run_start, run_end)) = range.ok_or((start, "tiling"))?;
        let (name, table, recorded_line) = procedure_info(start);
        let code_symbol = if init == Some(start) { first_public.unwrap_or(&name) } else { &name };
        let mut ctx = context.clone();
        if owners_first {
            arrays.attach(start, &mut ctx);
            crate::span_text::visible_outer_buffers(&mut ctx, start, |owner| {
                procedures.iter().find(|p| p.start == owner).map(|p| &p.locals)
            });
        }
        ctx.body_start = body.body_start;
        ctx.body_end = body.body_end;
        ctx.sub_sp = body.sub_sp;
        ctx.allow_for = true;
        ctx.allow_temps = true;
        ctx.record_text = plan.records.iter()
            .filter(|record| (run_start..run_end).contains(&record.offset))
            .map(|record| (record.offset, record.bytes.clone())).collect();
        ctx.constants = plan.constants.range(run_start..run_end)
            .map(|(&offset, constant)| (offset, constant.clone())).collect();
        ctx.run_order = ctx.record_text.keys().chain(ctx.constants.keys()).copied().collect();
        ctx.run_order.sort_unstable();
        let data_symbol = ctx.variables.iter().filter(|(_, (name, _))| {
            name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        }).min_by_key(|&(&offset, _)| offset).map(|(_, (name, _))| name.as_str());
        let instructions = rewrite_link_constants(&body.instructions, SpanLinkSymbols {
            paragraph: ctx.paragraph, data_paragraph: options.data_paragraph, data_symbol,
            code_symbol, code_names: &code_names,
        }).unwrap_or(body.instructions);
        // An interrupt with a local frame needs ordinary local recovery
        // and call resolution. Retain the interrupt calling convention.
        let framed_interrupt = body.special == Some("interrupt") && body.sub_sp != 0;
        if framed_interrupt {
            special.insert(start, "interrupt".to_owned());
        } else if let Some(kind) = body.special {
            let mut statements = match render_special_body(&instructions, &ctx, options.comments) {
                Ok(lines) => lines,
                Err(reason) => {
                    let Some(audit) = audit.as_deref_mut() else { return Err((start, reason)) };
                    audit.declined.insert(start, (reason, instructions));
                    continue;
                }
            };
            let mut locals = Vec::new();
            if kind == "interrupt" && origin == SpanOrigin::LinkedUnit && ctx.g_plus
                && ctx.run_order.is_empty() && table.is_none() && recorded_line.is_none()
            {
                if let Some((lines, views)) = interrupt_counter::lift(&instructions, &ctx, &returns) {
                    statements = lines;
                    locals = views;
                }
            }
            let (header, result) = if kind == "assembler" && signed.contains_key(&start) {
                let slots = ctx.params.get(&start).map(Vec::as_slice).unwrap_or_default();
                (parameter_declarations(slots, false, options.string_aliases), context.results.get(&start).cloned())
            } else { (String::new(), None) };
            procedures.push(ProcedureText {
                start, name, header, result, locals,
                statements, labels: BTreeMap::new(), stack_check: false, recorded_line,
            });
            special.insert(start, kind.to_owned());
            continue;
        }
        if options.assembly.contains(&start) {
            let mut statements = crate::span_text::unit_assembler_body(&instructions, &ctx, options.comments);
            if !ctx.run_order.is_empty() {
                statements.splice(..0, crate::s1b_help::run_pool_lines(&ctx).ok_or((start, "pool"))?);
            }
            procedures.push(ProcedureText {
                start, name, recorded_line, statements,
                header: frame_parameters(body.return_bytes), result: None,
                locals: (body.sub_sp != 0).then(|| {
                    ("Frame".to_owned(), format!("array[0..{}] of Byte", body.sub_sp - 1), 0)
                }).into_iter().collect(),
                labels: BTreeMap::new(), stack_check: body.stack_check,
            });
            if !body.far {
                near.insert(start);
            }
            continue;
        }
        let slots = context.params.get(&start).cloned();
        if body.needs_recovery && slots.is_none() {
            let Some(audit) = audit.as_deref_mut() else { return Err((start, "params")) };
            audit.declined.insert(start, ("recover", instructions));
            continue;
        }
        let slots = slots.unwrap_or_default();
        let cached = cache.as_deref_mut()
            .map(|cache| (cache, Inputs::snapshot(&instructions, &ctx, &slots)));
        let convert = || {
            let attempt = |ctx| convert_span(
                instructions.clone(), ctx, &returns, slots.clone(), options.comments, origin,
            );
            let span = match attempt(ctx.clone()) {
                Err("trimmed array anchor") if ctx.protected_mode => {
                    ctx.allow_temps = false;
                    attempt(ctx.clone())?
                }
                // A saved loop limit can overlap a live local. Retry with
                // explicit loop bookkeeping, keeping the complete frame.
                Err("for-books") if origin == SpanOrigin::LinkedUnit => {
                    ctx.allow_for = false;
                    ctx.explicit_saved_bounds = true;
                    attempt(ctx.clone())?
                }
                result => result?,
            };
            if chain_temps_land(&span.engine.ctx) {
                return Ok(UnitSpan::from(span));
            }
            ctx.allow_temps = false;
            attempt(ctx).map(UnitSpan::from)
        };
        let conversion = match cached {
            Some((cache, inputs)) => cache.convert(start, inputs, convert),
            None => convert(),
        };
        let mut span = match conversion {
            Ok(span) => span,
            Err(reason) => {
                let Some(audit) = audit.as_deref_mut() else { return Err((start, reason)) };
                audit.declined.insert(start, (reason, instructions));
                continue;
            }
        };
        io_minus |= span.io_minus;
        arrays.used.extend(span.array_refs.drain());
        var_relaxed |= span.var_relaxed;
        if owners_first {
            span.votes.reverse();
        }
        votes.append(&mut span.votes);
        if let Some(audit) = audit.as_deref_mut() {
            audit.lifted_bytes += body.body_end - body.body_start - span.assembly_bytes;
            if let Some(counts) = &mut audit.body_bytes {
                counts.insert(start, (body.body_end - body.body_start, span.assembly_bytes));
            }
            audit.crossed.extend(span.crossed.drain());
        }
        if !options.renames.is_empty() {
            for line in &mut span.line_identities {
                for (placeholder, name) in options.renames {
                    line.text = line.text.replace(placeholder, name);
                    for part in &mut line.and_parts {
                        *part = part.replace(placeholder, name);
                    }
                }
            }
            span.lines = span.line_identities.iter().map(|line| line.text.clone()).collect();
        }
        if !body.far {
            near.insert(start);
        }
        let table = if let (Some(table), Some(names)) = (table, relay_names) {
            // A folded condition can contain newlines within one byte-bearing
            // row. Rename each row intact so reflow can choose the breaks
            // from the recorded sizes and the final identifier widths.
            let rename = crate::tpu_match::rename_source;
            for row in &mut span.line_identities {
                row.text = rename(&row.text, &names.restored);
                for part in &mut row.and_parts {
                    *part = rename(part, &names.restored);
                }
            }
            if let Some(lines) = crate::tpulines::reflow_body(&span.line_identities, &table.entries, 8) {
                // The bundle pass renames declarations and callers together.
                span.lines = lines.iter().map(|line| rename(line, &names.placeholders)).collect();
            }
            None
        } else {
            table
        };
        let string_copies = std::mem::take(&mut span.string_copies);
        let mut text = procedure_text(start, name, body.stack_check, recorded_line, span, options.string_aliases, table);
        arrays.declare(&mut text, body.sub_sp);
        if text.result.as_deref() == Some("Word") && context.results.get(&start).is_some_and(|kind| kind == "Integer") {
            text.result = Some("Integer".into());
        }
        if owners_first {
            crate::nested::capture_pointer_views(&mut context, start, &text.locals);
            if let Some(changes) = forwarded.get(&start) {
                forwarded_slots::apply(changes, &text.locals, &mut context);
            }
            for (&child, &owner) in &context.nested_owners {
                if owner == start {
                    let mut frame = crate::nested::frame_of(&text.locals);
                    // Value-string copies precede the declared locals. Keep
                    // their proven BP depths for Length in nested arguments.
                    for (&depth, name) in &string_copies {
                        frame.entry(depth).or_insert_with(|| (name.clone(), "string_copy".into()));
                    }
                    context.outer_frames.insert(child, frame);
                    context.outer_buffers.insert(child, crate::ancestor_arrays::byte_buffers(&text.locals));
                }
            }
        }
        procedures.push(text);
    }
    if owners_first {
        arrays.finish(&mut procedures);
        procedures.reverse();
        votes.reverse();
    }
    // A partial unit is documentary. Retain the failed bodies as BASM
    // alongside the recovered procedures, never as a link candidate.
    if let Some(failed) = audit.map(|a| &a.declined).filter(|failed| !failed.is_empty()) {
        init = None;
        startup = None;
        for (&start, (_, instructions)) in failed.iter() {
            let slots = context.params.get(&start).map(Vec::as_slice).unwrap_or_default();
            let (name, _, recorded_line) = procedure_info(start);
            procedures.push(ProcedureText {
                start, name, recorded_line,
                header: parameter_declarations(slots, false, options.string_aliases),
                result: context.results.get(&start).cloned(),
                locals: Vec::new(), labels: BTreeMap::new(), stack_check: false,
                statements: crate::span_text::unit_assembler_body(instructions, &context, options.comments),
            });
        }
        procedures.sort_by_key(|body| body.start);
    }
    if owners_first {
        crate::nested::parameters::apply_names(&context, &mut procedures);
    }
    let (publics, near_forwards) = linked_public_entries(
        &plan.starts, &plan.entries.keys().copied().collect(), &calls,
        init, &special.keys().copied().collect(), &near,
    );
    Ok(LinkedProcedureText {
        unit_owners: if context.compose { HashMap::new() } else { context.nested_owners },
        procedures, init, startup, special, publics, near, near_forwards,
        io_checked, io_minus, var_relaxed, gplus: bodies.gplus, votes,
    })
}

/// Value parameters that only reserve the bytes that the procedure pops.
/// Strings and arrays would make TPC add their copy to the frame.
pub(crate) fn frame_parameters(bytes: i64) -> String {
    let words: Vec<_> = (0..bytes / 2).map(|index| format!("A{index}: Word")).collect();
    if words.is_empty() { String::new() } else { format!("({})", words.join("; ")) }
}

fn procedure_text(
    start: i64, name: String, stack_check: bool, recorded_line: Option<i64>,
    span: crate::span_cache::UnitSpan, aliases: &BTreeMap<i64, String>,
    table: Option<&crate::tpulines::ProcLines>,
) -> ProcedureText {
    let statements = table.and_then(|table| {
        crate::tpulines::reflow_body(&span.line_identities, &table.entries, 8)
    }).unwrap_or(span.lines);
    ProcedureText {
        start, name, stack_check, recorded_line,
        header: parameter_declarations(&span.slots, false, aliases),
        result: span.function_type.map(|kind| {
            span.slots.iter().find(|s| s.is_result && kind == "string")
                .and_then(|s| aliases.get(&s.capacity?)).cloned().unwrap_or_else(|| kind.to_owned())
        }),
        locals: span.declarations,
        statements,
        labels: span.labels.into_iter().collect(),
    }
}

pub type ProcedureHeading = (i64, String, String, Option<String>);

/// Wrap a declaration at parameter separators for the compiler's line limit.
pub(crate) fn fold_long_headers(source: &str) -> String {
    static HEADER: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"^(\s*(?:procedure|function) \w+\()(.*)(\)(?:\s*:\s*\w+)?\s*;\s*(?:(?:external|far|forward)\s*;)?\s*)$",
        ).unwrap()
    });
    let mut out = Vec::new();
    for line in source.split('\n') {
        let Some(captures) = (line.chars().count() > 127).then(|| HEADER.captures(line)).flatten() else {
            out.push(line.to_owned());
            continue;
        };
        let (head, params, tail) = (&captures[1], &captures[2], &captures[3]);
        let mut chunk = head.to_owned();
        let mut params = params.split_inclusive(';').peekable();
        while let Some(parameter) = params.next() {
            let parameter = parameter.trim();
            let separator = if chunk == head { "" } else { " " };
            let closing = if params.peek().is_none() { tail.chars().count() } else { 0 };
            if chunk.chars().count() + separator.len() + parameter.chars().count() + closing > 127 {
                out.push(chunk);
                chunk = format!("  {parameter}");
            } else {
                chunk.push_str(separator);
                chunk.push_str(parameter);
            }
        }
        out.push(chunk + tail);
    }
    out.join("\n")
}

/// Spell explicit parameters in declaration order, retaining slot numbering.
pub fn parameter_declarations(
    slots: &[crate::model::ParamSlotMirror],
    const_strings: bool,
    string_aliases: &BTreeMap<i64, String>,
) -> String {
    let mut declarations = Vec::new();
    for (index, slot) in slots.iter().enumerate() {
        if slot.is_link || slot.is_result {
            continue;
        }
        if slot.is_var && slot.typename.is_empty() {
            declarations.push(format!("var {}", crate::s1b_help::param_slot_name(index as i64)));
            continue;
        }
        if slot.typename == crate::const_strings::CONST_STRING {
            declarations.push(format!("const {}: string", crate::s1b_help::param_slot_name(index as i64)));
            continue;
        }
        let string = slot.typename == "string";
        let mode = if slot.is_var { "var " } else if const_strings && string { "const " } else { "" };
        let alias = slot.capacity.filter(|_| string).and_then(|cap| string_aliases.get(&cap));
        let typename = match (alias, slot.capacity) {
            (Some(alias), _) => alias.clone(),
            (None, Some(capacity)) if capacity != 0 => format!("{}[{capacity}]", slot.typename),
            _ => slot.typename.clone(),
        };
        let name = crate::s1b_help::param_slot_name(index as i64);
        declarations.push(format!("{mode}{name}: {typename}"));
    }
    if declarations.is_empty() {
        String::new()
    } else {
        format!("({})", declarations.join("; "))
    }
}

pub struct UnitDeclarations<'a> {
    pub procedures: &'a [ProcedureHeading],
    pub publics: &'a HashSet<i64>,
    pub near_forwards: &'a HashSet<i64>,
    pub special: &'a BTreeMap<i64, String>,
    pub implementation_uses: &'a [String],
    pub absolute_tables: &'a BTreeMap<i64, (i64, i64)>,
    pub absolute_vars: &'a BTreeMap<i64, (String, String, String)>,
    pub absolute_lines: &'a [String],
    pub init_labels: &'a BTreeMap<i64, String>,
}

pub(crate) fn procedure_heading(name: &str, header: &str, result: Option<&str>) -> String {
    if let Some(kind) = result {
        format!("function {name}{header}: {kind}")
    } else {
        format!("procedure {name}{header}")
    }
}

/// Emit public signatures and the implementation declarations ahead of the bodies.
pub fn unit_declarations(unit: UnitDeclarations<'_>) -> Vec<String> {
    let mut lines = Vec::new();
    for (start, name, header, result) in unit.procedures {
        if !unit.publics.contains(start) || unit.near_forwards.contains(start) {
            continue;
        }
        if let Some(kind) = unit.special.get(start).filter(|_| result.is_none()) {
            lines.push(format!("procedure {name}; {kind};"));
        } else {
            lines.push(format!("{};", procedure_heading(name, header, result.as_deref())));
        }
    }
    lines.push("implementation".into());
    if !unit.implementation_uses.is_empty() {
        lines.push(format!("uses {};", unit.implementation_uses.join(", ")));
    }
    if !unit.absolute_tables.is_empty() || !unit.absolute_vars.is_empty() || !unit.absolute_lines.is_empty() {
        lines.push("var".into());
        for (&base, &(count, factor)) in unit.absolute_tables {
            lines.push(format!(
                "  K{base:04X}: array[0..{}] of string[{}] absolute $0000:${base:04X};",
                count - 1, factor - 1,
            ));
        }
        for (&offset, (name, _, spelling)) in unit.absolute_vars {
            lines.push(format!("  {name}: {spelling} absolute $0000:${offset:04X};"));
        }
        lines.extend_from_slice(unit.absolute_lines);
    }
    if !unit.init_labels.is_empty() {
        lines.extend(label_declaration(unit.init_labels));
    }
    for (start, name, header, result) in unit.procedures {
        if unit.near_forwards.contains(start) {
            lines.push(format!("{}; forward;", procedure_heading(name, header, result.as_deref())));
        }
    }
    lines
}

fn label_declaration(labels: &BTreeMap<i64, String>) -> Vec<String> {
    let mut lines = vec!["label".to_owned()];
    for (index, name) in labels.values().enumerate() {
        let punctuation = if index + 1 == labels.len() { ';' } else { ',' };
        let line = lines.last_mut().unwrap();
        if line.chars().count() + 2 + name.chars().count() > 100 {
            lines.push(format!("  {name}{punctuation}"));
        } else {
            line.push(' ');
            line.push_str(name);
            line.push(punctuation);
        }
    }
    lines
}

/// Append bodies, stack-check transitions and recorded source gaps, then indent.
pub fn finish_unit(
    lines: Vec<String>,
    procedures: Vec<ProcedureText>,
    init: Option<i64>,
    special: &BTreeMap<i64, String>,
    near_forwards: &HashSet<i64>,
    publics: &HashSet<i64>,
    near: &HashSet<i64>,
) -> String {
    let source = assemble_unit(lines, procedures, init, special, near_forwards, publics, near);
    crate::reindent::plan(&source, 127).0
}

pub(crate) fn assemble_unit(
    lines: Vec<String>,
    procedures: Vec<ProcedureText>,
    init: Option<i64>,
    special: &BTreeMap<i64, String>,
    near_forwards: &HashSet<i64>,
    publics: &HashSet<i64>,
    near: &HashSet<i64>,
) -> String {
    assemble_scopes(lines, procedures, init, special, near_forwards, publics, near, &HashMap::new())
}

/// Named array types for pointer casts and typed files precede their
/// variables. Like absolute views, these consume no frame bytes.
pub(crate) fn emit_locals(lines: &mut Vec<String>, locals: &[(String, String, i64)]) {
    let mut types = locals.iter().filter_map(|(name, kind, size)| {
        if *size != 0 { return None }
        Some((name, kind.strip_prefix("type:")?))
    }).peekable();
    if types.peek().is_some() {
        lines.push("type".into());
        lines.extend(types.map(|(name, ty)| format!("  {name} = {ty};")));
    }
    let mut variables = locals.iter()
        .filter(|(_, ty, size)| *size != 0 || !ty.starts_with("type:")).peekable();
    if variables.peek().is_some() {
        lines.push("var".into());
        lines.extend(variables.map(|(name, kind, _)| format!("  {name}: {kind};")));
    }
}

/// Drop the block around single statements. Lines of a `$D+` body are placed.
fn elide_blocks(statements: Vec<String>) -> Vec<String> {
    let same_line = match crate::config::active().elide_begin_end {
        crate::config::Elide::None => return statements,
        crate::config::Elide::NextLine => false,
        crate::config::Elide::SameLine => true,
    };
    let code = crate::reindent::blank_lines(&statements);
    let mut asm = false;
    let tape = statements.into_iter().zip(&code).map(|(text, code)| {
        let word = code.trim();
        let opens = word == "asm";
        // Inside a block, only a complete one-line statement can lose it.
        let stmt = !asm && !opens && !word.is_empty() && !(text.contains('{') && word.is_empty())
            && !word.ends_with(':');
        if opens { asm = true } else if asm && word == "end;" { asm = false }
        crate::s4::MirrorLine { text, stmt, ..Default::default() }
    }).collect();
    crate::s4::elide_begin_end(tape, same_line).into_iter().map(|line| line.text).collect()
}

fn assemble_scopes(
    mut lines: Vec<String>,
    mut procedures: Vec<ProcedureText>,
    init: Option<i64>,
    special: &BTreeMap<i64, String>,
    near_forwards: &HashSet<i64>,
    publics: &HashSet<i64>,
    near: &HashSet<i64>,
    owners: &HashMap<i64, i64>,
) -> String {
    if procedures.iter().all(|procedure| procedure.recorded_line.is_none()) {
        for procedure in &mut procedures {
            procedure.statements = elide_blocks(std::mem::take(&mut procedure.statements));
        }
    }
    let mut children = crate::nested::unit::scope_forwards(&mut lines, &procedures, near_forwards, owners);
    let mut checking = true;
    for (index, procedure) in procedures.iter().enumerate() {
        let top = lines.len();
        let start = procedure.start;
        let name = &procedure.name;
        if procedure.stack_check != checking {
            checking = procedure.stack_check;
            lines.push(if checking { "{$S+}" } else { "{$S-}" }.to_owned());
        }
        let declaration = lines.len();
        if init == Some(start) {
            // Initialization has no procedure frame. Only absolute aliases
            // belong here; allocating frame locals would change DS layout.
            let mut views = procedure.locals.iter().filter(|(_, _, bytes)| *bytes == 0).peekable();
            if views.peek().is_some() {
                lines.push("var".into());
                lines.extend(views.map(|(name, kind, _)| format!("  {name}: {kind};")));
            }
            lines.push("begin".into());
            lines.extend(procedure.statements.iter().cloned());
            lines.push("end.".into());
            continue;
        }
        if let Some(kind) = special.get(&start) {
            let head = procedure_heading(name, &procedure.header, procedure.result.as_deref());
            lines.push(format!("{head}; {kind};"));
            if kind == "interrupt" {
                emit_locals(&mut lines, &procedure.locals);
                if !procedure.labels.is_empty() {
                    lines.extend(label_declaration(&procedure.labels));
                }
                lines.push("begin".into());
            }
            lines.extend(procedure.statements.iter().cloned());
            if kind == "interrupt" {
                lines.push("end;".into());
            }
        } else {
            let header = &procedure.header;
            let head = if near_forwards.contains(&start) {
                if procedure.result.is_some() { format!("function {name}") }
                else { format!("procedure {name}") }
            } else {
                procedure_heading(name, header, procedure.result.as_deref())
            };
            let model = if publics.contains(&start) || near.contains(&start) { "" } else { " far;" };
            lines.push(format!("{head};{model}"));
            emit_locals(&mut lines, &procedure.locals);
            if !procedure.labels.is_empty() {
                lines.extend(label_declaration(&procedure.labels));
            }
            if let Some(nested) = children.remove(&start) {
                lines.extend(nested);
            }
            lines.push("begin".into());
            lines.extend(procedure.statements.iter().cloned());
            lines.push("end;".into());
        }
        if let Some((here, next, there)) = procedure.recorded_line.and_then(|here| {
            let next = procedures.get(index + 1)?;
            Some((here, next, next.recorded_line?))
        }) {
            let taken = lines.len() - top + usize::from(next.stack_check != checking);
            let blanks = there.saturating_sub(here).saturating_sub(taken as i64).max(0) as usize;
            lines.extend(std::iter::repeat_n(String::new(), blanks));
        }
        if let Some(&owner) = owners.get(&start) {
            children.entry(owner).or_default().extend(lines.drain(declaration..));
        }
    }
    if init.is_none() {
        lines.push("end.".into());
    }
    lines.join("\n") + "\n"
}
