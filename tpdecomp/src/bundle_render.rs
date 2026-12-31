//! Render an EXE bundle unit from prepared program-wide declarations.

use std::collections::BTreeMap;

use indexmap::IndexMap;

use crate::bundle_object::{emit_object_unit, EmittedObjectUnit, ObjectUnit};
use crate::bundle_plan::BundleRelocations;
use crate::exe::{plan_linked_bodies, plan_linked_unit, BundleLayout, LinkedUnitBodies, LinkedUnitPlan, MainCode};
use crate::model::ParamSlotMirror;
use crate::mz::Mz;
use crate::s1b::SpanCtx;
use crate::unit_text::{render_linked_procedures, LinkedProcedureOptions, UnitDeclarations, UnitPreamble};

#[derive(Clone, Default)]
pub struct BundleFiles {
    pub sources: IndexMap<String, String>,
    pub binaries: IndexMap<String, Vec<u8>>,
    pub span_counts: BTreeMap<String, crate::report::SpanCount>,
    pub pre_entry_scan: Option<crate::pre_entry_text::PreEntryScanSummary>,
    pub main_group_metrics: crate::main_text::MainGroupMetrics,
    #[doc(hidden)]
    pub low_prefix_trial: Option<Box<BundleFiles>>,
    /// The bytes from DS:0002h that typed constants of a source declare.
    #[doc(hidden)]
    pub placed_prefix: Option<Vec<u8>>,
    #[cfg(test)]
    pub(crate) standard_files: Option<std::collections::HashSet<i64>>,
}

impl BundleFiles {
    /// Drop explanatory notes after source planning and sibling naming.
    pub fn without_notes(mut self) -> Self {
        for source in self.sources.values_mut() {
            *source = crate::bundle_object::without_notes(source);
        }
        if let Some(trial) = self.low_prefix_trial.take() {
            self.low_prefix_trial = Some(Box::new(trial.without_notes()));
        }
        self
    }

    pub fn ledger_files(&self) -> IndexMap<String, crate::ledger::LedgerFile> {
        use crate::ledger::LedgerFile;
        self.sources.iter().map(|(name, source)| (name.clone(), LedgerFile::Source(source.clone())))
            .chain(self.binaries.keys().map(|name| (name.clone(), LedgerFile::Binary))).collect()
    }
}

pub struct SourceUnit<'a> {
    pub entries: IndexMap<i64, String>,
    pub extra_entries: BTreeMap<i64, String>,
    pub context: SpanCtx,
    pub options: LinkedProcedureOptions<'a>,
    pub preamble: UnitPreamble<'a>,
    pub declarations: UnitDeclarations<'a>,
}

pub enum BundleUnit {
    Pascal { name: String, source: String },
    Object { unit: EmittedObjectUnit, source_decline: Option<(i64, &'static str)> },
}

pub struct PreparedUnitRoutines {
    pub layout: LinkedUnitPlan,
    pub bodies: LinkedUnitBodies,
    pub slots: IndexMap<i64, Vec<ParamSlotMirror>>,
    /// Object types whose method tables point into this unit.
    pub objects: Option<crate::objects::ObjectPlan>,
}

/// Recover each source candidate with the whole program's known call cleanup.
pub fn prepare_unit_routines(
    image: &Mz, main: &MainCode, layout: &BundleLayout, candidates: &[i64],
    variables: &IndexMap<i64, (String, String)>,
) -> Result<IndexMap<i64, Result<PreparedUnitRoutines, (i64, &'static str)>>, &'static str> {
    prepare_unit_candidates(image, main, layout, candidates, variables, None)
}

#[derive(Default)]
pub(crate) struct UnitAudit {
    /// Bytes outside assembly in converted bodies, excluding frame shells.
    pub lifted_bytes: i64,
    /// Optional per-procedure byte counts for the protected-mode report.
    pub body_bytes: Option<BTreeMap<i64, (i64, i64)>>,
    pub declined: crate::exe::DeclinedSpans,
    pub park_reason: Option<&'static str>,
    pub crossed: std::collections::HashSet<(i64, i64)>,
}

pub(crate) fn prepare_unit_candidates(
    image: &Mz, main: &MainCode, layout: &BundleLayout, candidates: &[i64],
    variables: &IndexMap<i64, (String, String)>,
    mut census: Option<&mut BTreeMap<i64, UnitAudit>>,
) -> Result<IndexMap<i64, Result<PreparedUnitRoutines, (i64, &'static str)>>, &'static str> {
    use crate::exe::{pre_entry_layout, pre_entry_return_map, recover_linked_body_parameters, split_main, unit_return_map};

    let body = split_main(&main.instructions, true)
        .map_or(main.instructions.as_slice(), |split| &main.instructions[split.body]);
    let prefix = pre_entry_layout(&main.pre_entry, &main.pre_entry_relocs);
    let program = prefix.verified_instructions().chain(body).cloned().collect();
    let streams = [("main".into(), program)];
    let paragraphs: Vec<_> = layout.units.keys().copied().collect();
    let mut pops = crate::s3::PopsMaps {
        paragraph: 0,
        system_seg: main.system_segment.ok_or("System segment")?,
        unit_rets: unit_return_map(image, &paragraphs).into_iter().collect(),
        pre_rets: pre_entry_return_map(&main.pre_entry).into_iter().collect(),
        helper_pops: Default::default(),
    };
    let prefer_integers = crate::word_signs::decide_early(image);
    let mut prepared = IndexMap::new();
    for &paragraph in candidates {
        let result = (|| {
            let entries = layout.entries.get(&paragraph).cloned().unwrap_or_default();
            let extra = layout.extra_publics.get(&paragraph).into_iter().flatten()
                .map(|(name, &offset)| (offset, name.clone())).collect();
            let (plan, referenced_init) = crate::exe::plan_linked_candidate(image, paragraph, entries, extra)
                .map_err(|reason| (0, reason))?;
            let start = paragraph * 16;
            let end = (start + plan.code.size).min(image.image.len() as i64);
            let bytes = image.image.get(start as usize..end as usize).ok_or((0, "bounds"))?;
            let bodies = if let Some(census) = census.as_deref_mut() {
                let audit = census.entry(paragraph).or_default();
                crate::exe::plan_unit_spans(bytes, &plan, layout.data_paragraph, &mut audit.declined)?
            } else {
                if referenced_init {
                    return Err((0, "init-call"));
                }
                plan_linked_bodies(bytes, &plan, layout.data_paragraph)?
            };
            pops.paragraph = paragraph;
            if pops.helper_pops.is_empty() {
                pops.helper_pops = plan.helpers.iter().map(|(&offset, shape)| (offset, shape.pops)).collect();
            }
            let mut slots = recover_linked_body_parameters(&plan, &bodies, &pops, &streams, variables);
            if prefer_integers {
                for body in &bodies.procedures {
                    if let Some(slots) = slots.get_mut(&body.start) {
                        crate::param_recovery::prefer_integers(&body.instructions, slots);
                    }
                }
            }
            let mut bodies = bodies;
            let mut objects = None;
            if crate::config::active().layout_flags().runtime_evidence {
                crate::exe::sign_compared_parameters(&bodies, &mut slots);
                objects = crate::objects::unit_plan(image, layout.data_paragraph, paragraph, &plan, &bodies, &slots);
                if let Some(objects) = &objects {
                    objects.prepare(&mut bodies, &mut slots);
                }
                if objects.is_none() && bodies.gplus {
                    crate::s1b_rows::buffer_flags::recover_selectors(&bodies, &mut slots);
                    crate::s1b_units::literal_call::recover(&plan, &bodies, &mut slots);
                    crate::s1b_units::string_call::recover(
                        paragraph, &plan, &bodies, &streams[0].1, variables, &mut slots,
                    );
                }
            }
            Ok(PreparedUnitRoutines { layout: plan, bodies, slots, objects })
        })();
        prepared.insert(paragraph, result);
    }
    if crate::config::active().layout_flags().runtime_evidence {
        let bodies: IndexMap<i64, Vec<_>> = prepared.iter().filter_map(|(&paragraph, unit)| {
            let unit = unit.as_ref().ok()?;
            Some((paragraph, unit.bodies.procedures.iter().map(|body| (body.start, body.instructions.clone())).collect()))
        }).collect();
        let callers: Vec<_> = std::iter::once((image.cs, "main", streams[0].1.as_slice()))
            .chain(bodies.iter().flat_map(|(&paragraph, bodies)| {
                bodies.iter().map(move |(_, code)| (paragraph, "unit", code.as_slice()))
            })).collect();
        for (&paragraph, own) in &bodies {
            let Some(Ok(unit)) = prepared.get_mut(&paragraph) else { continue };
            let own: Vec<_> = own.iter().map(|(start, code)| (*start, code.as_slice())).collect();
            crate::param_recovery::unused_bytes(paragraph, &own, &callers, &mut pops, &mut unit.slots);
        }
    }
    // A forwarded address has no local dereference to tell far_slot its type.
    // Use the recovered callee contract before publishing caller interfaces.
    let mut string_outputs = std::collections::HashSet::new();
    for (&paragraph, unit) in &prepared {
        let Ok(unit) = unit else { continue };
        for (&entry, slots) in &unit.slots {
            if slots.len() == 3 && slots.iter().enumerate().all(|(i, s)| {
                s.size == 4 && !s.is_link && !s.is_result && s.typename == "string"
                    && s.is_var == (i == 2) && s.capacity.is_none()
            }) {
                string_outputs.insert((paragraph, entry));
            }
        }
    }
    if !string_outputs.is_empty() {
        for unit in prepared.values_mut().filter_map(|unit| unit.as_mut().ok()) {
            for body in &unit.bodies.procedures {
                if let Some(slots) = unit.slots.get_mut(&body.start) {
                    crate::param_recovery::forwarded_string_output(
                        &body.instructions, slots, &string_outputs,
                    );
                }
            }
        }
    }
    Ok(prepared)
}

fn emit_source_unit(
    image: &Mz, layout: &BundleLayout, paragraph: i64, mut input: SourceUnit<'_>,
) -> Result<BundleUnit, (i64, &'static str)> {
    let (name, _) = layout.units.get(&paragraph).ok_or((0, "unit name"))?;
    input.context.paragraph = paragraph;
    if input.context.code_units.is_empty() {
        input.context.code_units = layout.units.clone().into();
    }
    if input.context.entries.is_empty() {
        input.context.entries = layout.entries.clone().into();
    }
    if input.context.own_entries.is_empty() {
        input.context.own_entries.clone_from(&input.context.entries);
    }
    input.options.data_paragraph = layout.data_paragraph;
    let plan = plan_linked_unit(image, paragraph, input.entries, input.extra_entries)
        .map_err(|reason| (0, reason))?;
    let start = paragraph * 16;
    let end = (start + plan.code.size).min(image.image.len() as i64);
    let bytes = image.image.get(start as usize..end as usize).ok_or((0, "bounds"))?;
    let bodies = plan_linked_bodies(bytes, &plan, layout.data_paragraph)?;
    let rendered = render_linked_procedures(&plan, bodies, input.context, input.options)?;
    Ok(BundleUnit::Pascal {
        name: name.clone(),
        source: rendered.render(UnitPreamble { unit_name: name, ..input.preamble }, input.declarations),
    })
}

/// Try a source unit when its declarations are ready, falling back as one
/// operation to the existing code ranges, publics, and relocation targets.
pub fn emit_bundle_unit(
    image: &Mz, layout: &BundleLayout, relocations: &BundleRelocations,
    source: Option<SourceUnit<'_>>, object: ObjectUnit<'_>,
) -> Result<BundleUnit, String> {
    let mut source_decline = None;
    if let (Some(source), [paragraph]) = (source, object.members) {
        match emit_source_unit(image, layout, *paragraph, source) {
            Ok(unit) => return Ok(unit),
            Err(reason) => source_decline = Some(reason),
        }
    }
    let unit = emit_object_unit(image, layout, relocations, object)?;
    Ok(BundleUnit::Object { unit, source_decline })
}
