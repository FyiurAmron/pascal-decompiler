//! Recover the procedures of a main program with the linked-unit decoder.
//!
//! TPC compiles the procedures of a program like those of a unit: each
//! literal pool precedes its procedure, and calls inside the segment are
//! near. The literals of the main body follow the last procedure.

use std::collections::{BTreeMap, HashSet};

use indexmap::IndexMap;

use crate::exe::{LinkedCode, LinkedString, LinkedUnitPlan, MainCode};
use crate::model::ParamSlotMirror;
use crate::mz::Mz;
use crate::s6::disassemble_rs;
use crate::pool_constants::{Pool, PoolConstant, PoolReferences};
use crate::s1b::{SpanCtx, VsinkVote};
use crate::s6::MInsn;

#[cfg(all(test, not(feature = "python")))]
#[path = "../../tests/native_helpers/string_siblings.rs"]
mod string_siblings;

pub(crate) struct MainProcedures {
    pub objects: Option<(Vec<String>, crate::object_calls::Calls)>,
    /// Declarations between the variables and the main block.
    pub lines: Vec<String>,
    pub names: IndexMap<i64, String>,
    pub slots: IndexMap<i64, Vec<ParamSlotMirror>>,
    pub results: IndexMap<i64, String>,
    pub aliases: BTreeMap<i64, String>,
    pub constants: Vec<PoolConstant>,
    pub votes: Vec<VsinkVote>,
    pub var_relaxed: bool,
    /// The `$S` state at the end of the declarations.
    pub checked: bool,
    /// Record types of value parameters.
    pub records: IndexMap<String, crate::value_records::ValueRecord>,
    /// Procedures that start like a constructor.
    pub constructors: HashSet<i64>,
}

/// Locate the procedures. A called address outside the framed ones is an
/// assembler procedure if it runs straight into a near return.
pub(crate) fn program_spans(main: &MainCode, body: &[MInsn]) -> (Vec<(i64, i64)>, HashSet<i64>) {
    let mut spans: Vec<(i64, i64)> = Vec::new();
    for (start, end) in crate::exe::procedure_spans(&main.pre_entry, 0x10000) {
        if spans.last().is_none_or(|&(_, previous)| start >= previous) {
            spans.push((start, end));
        }
    }
    let decode = |start: i64, end: i64| {
        disassemble_rs(&main.pre_entry[start as usize..end as usize], start, &main.pre_entry_relocs)
    };
    let mut targets = crate::exe::near_call_targets(body);
    targets.extend(spans.iter().flat_map(|&(start, end)| crate::exe::near_call_targets(&decode(start, end))));
    let mut bare = HashSet::new();
    let size = main.pre_entry.len() as i64;
    while let Some(target) = targets.pop() {
        if !(0..size).contains(&target) || spans.iter().any(|&(start, end)| (start..end).contains(&target)) {
            continue;
        }
        let limit = spans.iter().map(|span| span.0).filter(|&start| start > target).min().unwrap_or(size);
        let code = decode(target, limit);
        let Some(count) = code.iter().position(|insn| insn.raw == [0xc3]).filter(|&count| count != 0) else { continue };
        let end = code[count].end();
        if code[..count].iter().any(|insn| insn.id == 0) {
            continue;
        }
        targets.extend(crate::exe::near_call_targets(&code[..count]));
        spans.push((target, end));
        spans.sort_unstable();
        bare.insert(target);
    }
    (spans, bare)
}

type TiledGaps = (Vec<LinkedString>, BTreeMap<i64, crate::pool_constants::PoolConstant>, Vec<(i64, i64)>);

/// Assign the bytes before every procedure to the constants it uses.
pub(crate) fn tile_gaps(
    segment: &[u8], spans: &[(i64, i64)], relocations: &HashSet<i64>, system: i64,
) -> Result<TiledGaps, i64> {
    let mut records = Vec::new();
    let mut constants = BTreeMap::new();
    let mut run_ranges = Vec::new();
    let mut low = 0;
    for &(start, end) in spans {
        let mut references = PoolReferences::default();
        references.collect(&disassemble_rs(&segment[start as usize..end as usize], start, relocations), system);
        let pool = Pool::tile(segment, low, start, relocations, &references).ok_or(start)?;
        records.extend(pool.strings.into_iter().map(|(offset, bytes)| LinkedString {
            offset, bytes, kind: "code-referenced Pascal short string",
            run: low, code_overlap: false, ambiguous_overlap: false,
        }));
        constants.extend(pool.constants);
        run_ranges.push((low, start));
        low = end;
    }
    Ok((records, constants, run_ranges))
}

/// `context` carries the data, unit and signature facts of the program.
/// The segment ends with the last procedure, before the main literals.
pub(crate) fn recover(
    exe: &Mz, main: &MainCode, body: &[MInsn], g_plus: bool, context: SpanCtx, data_paragraph: i64, comments: bool,
    mut cache: Option<&mut crate::span_cache::UnitCache>,
) -> Result<MainProcedures, (i64, &'static str)> {
    let (spans, bare) = program_spans(main, body);
    let Some(&(_, size)) = spans.last() else {
        return Ok(MainProcedures {
            objects: None,
            lines: Vec::new(), names: IndexMap::new(), slots: IndexMap::new(), results: IndexMap::new(),
            aliases: BTreeMap::new(), constants: Vec::new(), votes: Vec::new(), var_relaxed: false, checked: true,
            records: IndexMap::new(), constructors: HashSet::new(),
        });
    };
    let outside = |target: &i64| (0..main.pre_entry.len() as i64).contains(target)
        && !spans.iter().any(|&(start, end)| (start..end).contains(target));
    if let Some(target) = crate::exe::near_call_targets(body).into_iter().find(outside) {
        return Err((target, "call into data"));
    }
    let segment = &main.pre_entry[..size as usize];
    let relocations: HashSet<_> = main.pre_entry_relocs.iter().copied().filter(|&offset| offset < size).collect();
    let system = context.system_seg.ok_or((0, "version"))?;
    let system_end = exe.relocation_segment_ranges().into_iter()
        .find_map(|(start, end)| (start == system).then_some(end)).ok_or((0, "bounds"))?;
    let system_code = exe.image.get(system as usize * 16..(system_end as usize * 16).min(exe.image.len()))
        .ok_or((0, "bounds"))?;
    let helpers = crate::helpers::runtime_shape_offsets(system_code);
    let helper_names: std::collections::HashMap<_, _> =
        helpers.iter().map(|(&offset, shape)| (offset, shape.name.clone())).collect();
    let (records, constants, run_ranges) = tile_gaps(segment, &spans, &relocations, system)
        .map_err(|start| (start, "tiling"))?;
    let starts: Vec<_> = spans.iter().map(|span| span.0).collect();
    let names: IndexMap<_, _> = starts.iter()
        .map(|&start| (start, crate::source_names::planned_routine(start))).collect();
    let mut plan = LinkedUnitPlan {
        code: LinkedCode { size, spans, chunks: Vec::new() },
        init: None, startup: None, starts: starts.clone(), entries: names.clone(), records, constants, run_ranges,
        system, helpers, relocations, bare, profile: exe.profile, coprocessor: exe.coprocessor(),
    };
    // `$G` is global. A frame that differs from the main one, or that TPC
    // does not write, is part of an assembler procedure.
    // TPC rounds the locals up to a word, so an odd frame is not its own.
    let mut odd = HashSet::new();
    for &(start, end) in &plan.code.spans {
        let insns = disassemble_rs(&segment[start as usize..end as usize], start, &plan.relocations);
        let shell = crate::exe::split_span_shell_for(&insns, start, end, Some(system), exe.profile);
        let near = insns.last().is_some_and(|insn| insn.raw == [0xC3]);
        if near && shell.as_ref().is_some_and(|shell| shell.local_bytes % 2 != 0) {
            odd.insert(start);
        }
        let framed = shell.is_some()
            && crate::exe::span_uses_gplus(&insns) == g_plus
            || crate::exe::special_span_shell(&insns, start, end, data_paragraph).is_some();
        if framed {
            continue;
        }
        if !near {
            return Err((start, "frame"));
        }
        plan.bare.insert(start);
    }
    let bodies = |plan: &LinkedUnitPlan| crate::exe::plan_linked_bodies(segment, plan, data_paragraph).map(|mut bodies| {
        bodies.gplus = g_plus;
        bodies
    });
    let paragraphs: Vec<_> = context.code_units.keys().copied().collect();
    let returns = crate::exe::pre_entry_return_map(segment);
    let mut pops = crate::s3::PopsMaps {
        paragraph: exe.cs, system_seg: system,
        // Procedures call each other near.
        unit_rets: crate::exe::unit_return_map(exe, &paragraphs).into_iter()
            .chain(returns.iter().map(|(&start, &bytes)| ((exe.cs, start), bytes))).collect(),
        pre_rets: returns.into_iter().collect(),
        helper_pops: plan.helpers.iter().map(|(&offset, shape)| (offset, shape.pops)).collect(),
    };
    let streams = [("main".to_owned(), body.to_vec())];
    let ends: IndexMap<_, _> = plan.code.spans.iter().copied().collect();
    let prefer_integers = context.prefer_integers;
    let mut signed = signed_results(body, &bodies(&plan)?, &plan.starts);
    if prefer_integers {
        signed.extend(plan.starts.iter().copied());
    }
    // One procedure that does not convert keeps its body in assembly.
    let mut assembly = HashSet::new();
    let mut records = IndexMap::new();
    let mut constructors: HashSet<i64>;
    // Nested procedures by start, with their owners, and the frames of the
    // owners once a first pass has declared them.
    let mut owners: IndexMap<i64, i64>;
    let mut outer_frames = IndexMap::new();
    let mut outer_buffers = IndexMap::new();
    let (mut rendered, slots, results, aliases, objects) = loop {
        let mut bodies = bodies(&plan)?;
        let mut slots = crate::exe::recover_linked_body_parameters(&plan, &bodies, &pops, &streams, &context.variables);
        // Three words that go to a Real routine together are one Real.
        for body in &bodies.procedures {
            let Some(found) = slots.get_mut(&body.start) else { continue };
            if prefer_integers {
                crate::param_recovery::prefer_integers(&body.instructions, found);
            }
            let cells = crate::param_recovery::real_parameter_cells(&body.instructions, |insn| {
                insn.far_call.is_some_and(|(segment, offset)| {
                    segment == system && crate::helpers::takes_real(&helper_names, offset)
                })
            });
            *found = crate::param_recovery::join_real_slots(std::mem::take(found), &cells);
            crate::param_recovery::join_long_values(&body.instructions, found);
            // LES DI,slot; MOV AX,ES:[DI]; CWD reads a signed var.
            for slot in found.iter_mut().filter(|s| s.is_var && s.typename == "Word") {
                if body.instructions.windows(3).any(|w| {
                    matches!(w[0].raw.as_slice(), &[0xc4, 0x7e, d] if i64::from(d as i8) == slot.offset)
                        && w[1].raw == [0x26, 0x8b, 5] && w[2].raw == [0x99]
                }) && !crate::param_recovery::var_word_slot_unsigned(&body.instructions, slot.offset) {
                    slot.typename = "Integer".into();
                }
            }
        }
        // A static link has no name in a declaration outside the owner.
        assembly.extend(slots.iter().filter(|(_, slots)| slots.iter().any(|slot| slot.is_link)).map(|(&start, _)| start));
        slots.retain(|start, slots| slots.is_empty() || !assembly.contains(start));
        let objects = crate::config::active().layout_flags().runtime_evidence.then(|| {
            let (objects, calls) = if let Some(objects) = crate::objects::unit_plan(exe, data_paragraph, exe.cs, &plan, &bodies, &slots) {
                let calls = objects.calls(body, exe.cs, exe, system, &slots)?;
                (objects, calls)
            } else {
                crate::objects::ObjectPlan::setter(exe, &plan, data_paragraph, &bodies, &slots, body)?
            };
            objects.prepare(&mut bodies, &mut slots);
            Some((objects, calls))
        }).flatten();
        owners = crate::nested::owners(&bodies.procedures, body);
        if g_plus && !owners.is_empty() {
            extend_string_siblings(&bodies.procedures, body, &slots, &assembly, &mut owners);
        }
        if g_plus {
            for (i, pair) in bodies.procedures.windows(2).enumerate() {
                let (callee, owner) = (&pair[0], &pair[1]);
                if owners.contains_key(&callee.start) || owners.contains_key(&owner.start)
                    || owners.values().any(|&v| v == callee.start)
                    || assembly.contains(&callee.start) || assembly.contains(&owner.start)
                    || body.iter().any(|ins| ins.branch_target == Some(callee.start))
                {
                    continue;
                }
                if let (Some(params), Some(&range)) = (slots.get(&callee.start), plan.run_ranges.get(i + 1)) {
                    if literal_sequence(&bodies.procedures, i, params, range, &plan.records).is_some() {
                        owners.insert(callee.start, owner.start);
                    }
                }
            }
            owners.sort_keys();
        }
        owners.retain(|nested, _| slots.get_mut(nested).is_some_and(|slots| crate::nested::mark_link(slots)));
        let own: Vec<_> = bodies.procedures.iter().map(|body| (body.start, body.instructions.as_slice())).collect();
        let callers: Vec<_> = std::iter::once(body).chain(own.iter().map(|&(_, code)| code)).collect();
        crate::const_strings::retype(&own, &callers, &mut slots);
        let callers: Vec<_> = callers.into_iter().map(|code| (exe.cs, "main", code)).collect();
        crate::param_recovery::unused_bytes(exe.cs, &own, &callers, &mut pops, &mut slots);
        records.clear();
        constructors = bodies.procedures.iter().filter(|body| crate::value_records::is_constructor(&body.instructions, system))
            .map(|body| body.start).collect();
        for body in bodies.procedures.iter().filter(|body| !assembly.contains(&body.start)) {
            if let Some(slots) = slots.get_mut(&body.start) {
                crate::value_records::retype(&body.instructions, slots, &mut records);
                crate::open_arrays::retype(&body.instructions, slots);
            }
        }
        let results: IndexMap<_, _> = bodies.procedures.iter().filter(|body| !assembly.contains(&body.start)).filter_map(|body| {
            let slots = slots.get(&body.start).map(Vec::as_slice).unwrap_or_default();
            let kind = crate::exe::word_result_type(&body.instructions, slots)?;
            Some((body.start, if kind == "Word" && signed.contains(&body.start) { "Integer" } else { kind }.to_owned()))
        }).collect();
        let aliases: BTreeMap<_, _> = slots.values().flatten().filter(|slot| slot.typename == "string")
            .filter_map(|slot| slot.capacity.filter(|&capacity| capacity != 0))
            .map(|size| (size, format!("TSTR{size}"))).collect();
        let mut own = own_segment(context.clone(), exe.cs, &names);
        own.results = results.iter().filter(|(_, kind)| *kind == "Integer").map(|(&start, kind)| (start, kind.clone())).collect();
        own.constructors.clone_from(&constructors);
        own.outer_frames.clone_from(&outer_frames);
        // Assembly headers substitute Word for the original parameter types.
        own.nested_owners = owners.iter().filter_map(|(&child, &owner)| {
            (!assembly.contains(&child) && !assembly.contains(&owner)).then_some((child, owner))
        }).collect();
        for body in &bodies.procedures {
            let Some(owner) = own.nested_owners.get(&body.start) else { continue };
            if let (Some(frame), Some(params), Some(inner)) = (
                own.outer_frames.get_mut(&body.start), slots.get(owner), slots.get(&body.start),
            ) {
                crate::s1b_rows::field_remainder::declare(&body.instructions, params, inner, frame, &mut records);
            }
        }
        own.value_records.clone_from(&records);
        own.outer_buffers.clone_from(&outer_buffers);
        let rendered = crate::unit_text::render_linked_procedures_with_relay(&plan, bodies, own, crate::unit_text::LinkedProcedureOptions {
            data_paragraph, slots: &slots, string_aliases: &aliases,
            recorded_lines: &Default::default(), line_tables: &Default::default(),
            renames: &Default::default(), comments, assembly: &assembly,
        }, crate::span_text::SpanOrigin::LinkedUnit, None, None, cache.as_deref_mut());
        match rendered {
            Ok(mut rendered) => {
                // A nested body needs its owner's declarations from a first pass.
                if !owners.is_empty() && outer_frames.is_empty() {
                    outer_frames = owners.iter().filter_map(|(&nested, owner)| {
                        let owner = rendered.procedures.iter().find(|procedure| procedure.start == *owner)?;
                        if g_plus {
                            outer_buffers.insert(nested, crate::ancestor_arrays::byte_buffers(&owner.locals));
                        }
                        Some((nested, crate::nested::frame_of(&owner.locals)))
                    }).collect();
                    if !outer_frames.is_empty() {
                        continue;
                    }
                }
                let objects = if let Some((objects, calls)) = objects {
                    let (retry, headings) = crate::objects::finish(&objects, &mut rendered, &slots, &assembly, &aliases)
                        .map_err(|_| (0, "method headings"))?;
                    if !retry.is_empty() { return Err((0, "method parameters")); }
                    let types = objects.declarations(&headings);
                    Some((objects, types, calls))
                } else { None };
                break (rendered, slots, results, aliases, objects)
            }
            Err((start, _)) if odd.remove(&start) => {
                plan.bare.insert(start);
            }
            Err((start, reason)) if !assembly.insert(start) => return Err((start, reason)),
            Err(_) => {}
        }
    };
    if comments {
        for procedure in &mut rendered.procedures {
            if let Some(end) = ends.get(&procedure.start) {
                let mut notes = vec![format!("{{ code at {:04X}h..{end:04X}h }}", procedure.start)];
                // Assembly names a string by the offset that TPC gives it.
                if procedure.statements.iter().any(|line| line.trim_start().starts_with("if False then ")) {
                    let run = plan.starts.iter().zip(&plan.run_ranges)
                        .find(|&(&start, _)| start == procedure.start).map_or(0..0, |(_, &(low, high))| low..high);
                    notes.splice(..0, plan.records.iter().filter(|record| run.contains(&record.offset))
                        .map(|record| format!("{{ {} at {:04X}h }}", record.kind, record.offset)));
                }
                procedure.statements.splice(..0, notes);
            }
        }
    }
    let checked = rendered.procedures.last().is_none_or(|procedure| procedure.stack_check);
    let io_unchecked = rendered.io_minus && !rendered.io_checked;
    let mut forwards = forward_calls(&rendered.procedures, &names);
    // Nested procedures go inside their owners.
    let mut inner = IndexMap::<String, Vec<String>>::new();
    for (&nested, &owner) in &owners {
        let Some(index) = rendered.procedures.iter().position(|procedure| procedure.start == nested) else { continue };
        let mut procedure = rendered.procedures.remove(index);
        if assembly.contains(&nested) {
            // The assembly body declares its frame words; the link has none.
            procedure.header = crate::nested::frame_words(ends_bytes(&slots, nested));
        }
        forwards.remove(&nested);
        let text = crate::unit_text::assemble_unit(
            Vec::new(), vec![procedure], None, &rendered.special, &HashSet::new(), &HashSet::new(), &rendered.near,
        );
        let mut text: Vec<_> = text.lines().map(str::to_owned).collect();
        text.pop(); // the unit's final `end.`
        let owner = names.get(&owner).cloned().unwrap_or_default();
        inner.entry(owner).or_default().extend(text);
    }
    let mut lines = Vec::new();
    if io_unchecked {
        lines.push("{$I-}".to_owned());
    }
    for procedure in rendered.procedures.iter().filter(|procedure| forwards.contains(&procedure.start)) {
        lines.push(format!("{}; {}forward;",
            crate::unit_text::procedure_heading(&procedure.name, &procedure.header, procedure.result.as_deref()),
            if rendered.near.contains(&procedure.start) { "" } else { "far; " }));
    }
    let mut source = crate::unit_text::assemble_unit(
        lines, rendered.procedures, None, &rendered.special, &forwards, &HashSet::new(), &rendered.near,
    );
    let objects = objects.map(|(objects, types, calls)| {
        source = crate::objects::method_keywords(&objects, &source, &names);
        source = crate::objects::qualify_methods(&objects, &source, &names);
        (types, calls)
    });
    let mut lines: Vec<_> = source.lines().map(str::to_owned).collect();
    lines.pop(); // the unit's final `end.`
    if !crate::nested::splice(&mut lines, &inner) {
        return Err((owners.keys().next().copied().unwrap_or(0), "nested"));
    }
    if io_unchecked {
        lines.push("{$I+}".into());
    }
    Ok(MainProcedures {
        objects,
        lines, names, slots, results, aliases, constants: plan.constants.into_values().collect(), votes: rendered.votes, var_relaxed: rendered.var_relaxed, checked,
        records, constructors,
    })
}

// A caller made entirely of immediate, string, PUSH BP, CALL groups
// supplies a frame even when its child never dereferences the link.
fn literal_sequence(
    bodies: &[crate::exe::LinkedProcedureBody], index: usize, params: &[ParamSlotMirror],
    (lo, hi): (i64, i64), records: &[crate::exe::LinkedString],
) -> Option<()> {
    let child = bodies.get(index)?;
    let owner = bodies.get(index + 1)?;
    let ([scalar], string) = crate::nested::literal_links::signature(params, child.return_bytes, false)?
        else { return None };
    if child.far || owner.special.is_some() || child.special.is_some() || owner.body_start == owner.start
        || child.stack_check != owner.stack_check || owner.instructions.len() % 6 != 0
        || child.instructions.iter().any(|i| crate::param_recovery::parameter_operands(i).iter()
            .any(|&(offset, width)| offset < 6 && offset + width > 4))
    {
        return None;
    }
    for group in owner.instructions.chunks_exact(6) {
        let n = crate::s1b_help::push_immediate(&group[0])?;
        crate::s1b_help::immediate_argument(n, scalar)?;
        if group[5].branch_target != Some(child.start) || group[2].raw != [0x0e] { return None; }
    }
    crate::nested::literal_links::repeated_calls(bodies, owner.start, child.start, |offset| {
        (lo..hi).contains(&offset) && records.iter().any(|r| r.offset == offset
            && !r.code_overlap && !r.ambiguous_overlap && r.bytes.len() as i64 <= string.capacity.unwrap_or(255)
            && offset + 1 + r.bytes.len() as i64 <= hi)
    })
}

// A string iterator and the procedure receiving each character can both
// precede the siblings called directly by the owner. Reuse the unit link
// proof, but keep the program emitter's single-level, declaration-order
// constraint: it cannot move a forward heading inside a procedure.
fn extend_string_siblings(
    bodies: &[crate::exe::LinkedProcedureBody], main: &[MInsn],
    slots: &IndexMap<i64, Vec<ParamSlotMirror>>, assembly: &HashSet<i64>,
    owners: &mut IndexMap<i64, i64>,
) {
    let mut excluded = assembly.clone();
    excluded.extend(main.iter().filter_map(|i| i.branch_target));
    let mut ctx = SpanCtx { g_plus: true, params: slots.clone().into(), ..Default::default() };
    crate::nested::unit::recover(bodies, &mut ctx, &excluded, None);
    let roots: HashSet<_> = owners.values().copied().collect();
    for root in roots {
        if assembly.contains(&root) || owners.contains_key(&root) {
            continue;
        }
        let Some(first) = bodies.iter().position(|b| ctx.nested_owners.get(&b.start) == Some(&root)) else {
            continue;
        };
        let Some(end) = bodies.iter().position(|b| b.start == root) else { continue };
        let Some(group) = bodies.get(first..end) else { continue };
        if !group.iter().any(|b| !owners.contains_key(&b.start) && slots.get(&b.start)
            .is_some_and(|args| args.iter().any(|s| s.typename == "string" && !s.is_var && !s.is_result)))
            || group.iter().any(|b| ctx.nested_owners.get(&b.start) != Some(&root)
                || owners.get(&b.start).is_some_and(|owner| *owner != root)
                || b.instructions.iter().any(|i| i.raw.first() == Some(&0xe8)
                    && i.branch_target.is_some_and(|target| target > b.start && target <= root)))
        {
            continue;
        }
        for b in group {
            owners.insert(b.start, root);
        }
    }
    owners.sort_keys();
}

/// Functions whose word result a caller sign-extends with `cwd`. TPC
/// widens an Integer that way and a Word with `xor dx, dx`.
fn signed_results(body: &[MInsn], bodies: &crate::exe::LinkedUnitBodies, starts: &[i64]) -> HashSet<i64> {
    std::iter::once(body).chain(bodies.procedures.iter().map(|body| body.instructions.as_slice()))
        .flat_map(|insns| insns.windows(2).filter_map(|pair| {
            let target = pair[0].branch_target.filter(|_| pair[0].raw.len() == 3 && pair[0].raw[0] == 0xe8)?;
            (pair[1].raw == [0x99] && starts.contains(&target)).then_some(target)
        })).collect()
}

/// The parameter bytes of a procedure, without its link.
fn ends_bytes(slots: &IndexMap<i64, Vec<ParamSlotMirror>>, start: i64) -> i64 {
    slots.get(&start).map_or(0, |slots| {
        slots.iter().filter(|slot| !slot.is_link && !slot.is_result).map(|slot| slot.size).sum()
    })
}

/// Name the program's own near calls.
fn own_segment(mut context: SpanCtx, paragraph: i64, names: &IndexMap<i64, String>) -> SpanCtx {
    context.paragraph = paragraph;
    context.compose = true;
    context.entries.insert(paragraph, names.clone());
    context.own_entries.insert(paragraph, names.clone());
    context
}

impl MainProcedures {
    /// Let the main body call the recovered procedures by name.
    pub(crate) fn bind(&self, context: SpanCtx, paragraph: i64) -> SpanCtx {
        let mut context = own_segment(context, paragraph, &self.names);
        context.spans = self.names.keys().copied().collect();
        context.params = self.slots.clone().into();
        context.results = self.results.clone().into();
        context.value_records.clone_from(&self.records);
        context.constructors.clone_from(&self.constructors);
        // Only a live assignment of the node local establishes the head.
        // Other four-byte globals, including LongInts, retain their type.
        context.node_heads = self.lines.iter().filter_map(|line| {
            let (digits, depth) = line.trim().strip_prefix('V')?.split_once("_PNode := L")?;
            depth.strip_suffix(';')?.parse::<u16>().ok()?;
            let base = i64::from_str_radix(digits, 16).ok()?;
            (context.data_bases.get(&base)?.1 == Some(4)).then_some(base)
        }).collect();
        context
    }
}

/// List the procedures that nothing names. TPC drops those from the EXE.
pub(crate) fn unreferenced<'a>(lines: &'a [String], main: impl Iterator<Item = &'a str>) -> Vec<String> {
    let declared = |line: &str| {
        let name = line.strip_prefix("procedure ").or_else(|| line.strip_prefix("function "))?;
        let name = name.split(['(', ';', ':']).next().unwrap_or(name);
        (!name.contains('.')).then(|| name.to_owned())
    };
    let mut named = HashSet::new();
    let uses = lines.iter().map(String::as_str).filter(|line| declared(line).is_none()).chain(main);
    for line in uses {
        let is_name = |byte: char| byte.is_ascii_alphanumeric() || byte == '_';
        named.extend(line.match_indices("TPD_CODE_PREFIX_").filter_map(|(at, _)| {
            let rest = &line[at..];
            let (name, rest) = rest.split_at(rest.find(|byte| !is_name(byte)).unwrap_or(rest.len()));
            // An assignment sets the result of a function and does not call it.
            (!line[..at].ends_with(is_name) && !rest.starts_with(" := ")).then_some(name)
        }));
    }
    let mut out: Vec<String> = lines.iter().filter_map(|line| declared(line)).collect();
    out.dedup();
    out.retain(|name| !named.contains(name.as_str()));
    out.sort();
    out.dedup();
    out
}

/// Procedures that an earlier body names need a forward declaration.
fn forward_calls(procedures: &[crate::unit_text::ProcedureText], names: &IndexMap<i64, String>) -> HashSet<i64> {
    names.iter().enumerate().filter_map(|(index, (&start, name))| {
        procedures[..index.min(procedures.len())].iter()
            .any(|procedure| procedure.statements.iter().any(|line| line.contains(name.as_str())))
            .then_some(start)
    }).collect()
}

/// Remove `begin` and `end` around the only statement of a branch.
/// TPC limits the size of a statement part, and each `begin` counts. Only
/// many branches around assembly need theirs removed as well.
pub(crate) fn unwrap_single_statements(source: &str) -> String {
    let lines: Vec<_> = source.split('\n').collect();
    let dense = lines.windows(2).filter(|pair| pair[0].ends_with(" then begin") && pair[1].trim() == "asm").count() >= 500;
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut index = 0;
    while index < lines.len() {
        let text = lines[index].trim_start();
        let indent = &lines[index][..lines[index].len() - text.len()];
        let head = text.strip_suffix(" begin").filter(|head| {
            head.starts_with("if ") && head.ends_with(" then") || *head == "end else"
                || (head.starts_with("for ") || head.starts_with("while ")) && head.ends_with(" do")
                || head.ends_with(':') || *head == "else"
        });
        if let (Some(head), Some(body), Some(end)) = (head, lines.get(index + 1), lines.get(index + 2)) {
            let body = body.trim();
            let opens = ["if ", "for ", "while ", "with ", "case ", "asm", "begin", "repeat", "end", "{"]
                .iter().any(|word| body.starts_with(word));
            if body == "asm" && dense {
                // A block of assembly is one statement as well.
                let inner = format!("{indent}  end;");
                let close = lines[index + 2..].iter().position(|line| *line == inner).map(|at| index + 2 + at);
                if let Some(close) = close.filter(|&close| lines.get(close + 1).and_then(|line| line.strip_prefix(indent)) == Some("end;")) {
                    out.push(format!("{indent}{head}"));
                    out.extend(lines[index + 1..=close].iter().map(|&line| line.to_owned()));
                    index = close + 2;
                    continue;
                }
            }
            // A label ends with a colon, so it does not match.
            if body.ends_with(';') && !opens
                && (end.strip_prefix(indent) == Some("end;") || head == "else" && end.trim() == "end;")
             {
                let line = format!("{indent}{head} {body}");
                if line.chars().count() <= 127 {
                    out.push(line);
                } else {
                    out.push(format!("{indent}{head}"));
                    out.push(format!("{indent}  {body}"));
                }
                index += 3;
                continue;
            }
        }
        out.push(lines[index].to_owned());
        index += 1;
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::{unreferenced, unwrap_single_statements};

    #[test]
    fn a_function_result_is_no_reference() {
        let lines = ["function TPD_CODE_PREFIX_00: Word;", "begin", "  TPD_CODE_PREFIX_00 := 1;", "end;",
            "function TPD_CODE_PREFIX_01: Word;", "begin", "  TPD_CODE_PREFIX_01 := TPD_CODE_PREFIX_02 + 1;", "end;",
            "function TPD_CODE_PREFIX_02: Word;", "begin", "end;"].map(str::to_owned);
        assert_eq!(unreferenced(&lines, ["  G := TPD_CODE_PREFIX_01;"].into_iter()), ["TPD_CODE_PREFIX_00"]);
    }

    #[test]
    fn unwraps_only_one_complete_statement() {
        let unwrap = |text: &str| unwrap_single_statements(text);
        assert_eq!(unwrap("  if A = 1 then begin\n    B := 2;\n  end;"), "  if A = 1 then B := 2;");
        assert_eq!(unwrap("  if A then begin\n    B;\n  end else begin\n    C;\n  end;"),
            "  if A then begin\n    B;\n  end else C;");
        assert_eq!(unwrap("  for I := 1 to 9 do begin\n    B;\n  end;"), "  for I := 1 to 9 do B;");
        assert_eq!(unwrap("  case C of 't': begin\n    B;\n  end;"), "  case C of 't': B;");
        for kept in [
            "  if A then begin\n    if B then C;\n  end;",
            "  if A then begin\n    B;\n    C;\n  end;",
            "  if A then begin\n    WriteLn('x',\n      B);\n  end;",
            "  repeat\n    B;\n  until A;",
        ] {
            assert_eq!(unwrap(kept), kept);
        }
        let one = "  if A then begin\n    asm\n      nop\n    end;\n  end;\n";
        assert_eq!(unwrap(one), one);
        assert_eq!(unwrap(&one.repeat(500)), "  if A then\n    asm\n      nop\n    end;\n".repeat(500));
        assert_eq!(unwrap("  else begin\n      B;\n    end;"), "  else B;");
        let two = "  if A then begin\n    asm\n      nop\n    end;\n    B;\n  end;";
        assert_eq!(unwrap(two), two);
        let long = format!("WriteLn('{}');", "x".repeat(100));
        assert_eq!(unwrap(&format!("  if Condition = 1 then begin\n    {long}\n  end;")),
            format!("  if Condition = 1 then\n    {long}"));
    }
}
