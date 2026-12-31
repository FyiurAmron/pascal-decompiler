//! Plan-local linked-unit conversions. A worker owns one paragraph's cache
//! until its result is merged; no process-global entries survive a new image.

use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;

use crate::model::ParamSlotMirror;
use crate::s1b::{SpanCtx, VsinkVote};
use crate::s6::MInsn;
use crate::span_text::ConvertedSpan;

#[cfg(test)]
#[path = "unit_nesting.rs"]
mod unit_nesting;

/// Keep only what the unit renderer consumes, before sibling relaying or
/// renaming. In particular, do not retain a copy of the engine per body.
#[derive(Clone)]
pub(crate) struct UnitSpan {
    pub assembly_bytes: i64,
    pub string_copies: IndexMap<i64, String>,
    pub array_refs: HashSet<(i64, String)>,
    pub slots: Vec<ParamSlotMirror>,
    pub function_type: Option<&'static str>,
    pub declarations: crate::frame_layout::LocalDeclarations,
    pub labels: IndexMap<i64, String>,
    pub lines: Vec<String>,
    pub line_identities: Vec<crate::tpulines::LineView>,
    pub io_minus: bool,
    pub var_relaxed: bool,
    pub votes: Vec<VsinkVote>,
    pub crossed: HashSet<(i64, i64)>,
}

impl From<ConvertedSpan> for UnitSpan {
    fn from(span: ConvertedSpan) -> Self {
        let ctx = span.engine.ctx;
        Self {
            assembly_bytes: span.assembly_bytes,
            string_copies: ctx.param_temps,
            array_refs: span.engine.found.array_refs,
            slots: ctx.slots, function_type: span.function_type,
            declarations: span.declarations, labels: span.labels,
            lines: span.lines, line_identities: span.line_identities,
            io_minus: !ctx.i_minus.is_empty(), var_relaxed: !ctx.vrelax.is_empty(),
            votes: ctx.vsink, crossed: span.engine.found.crossed,
        }
    }
}

type Outcome = Result<UnitSpan, &'static str>;

#[derive(Default)]
pub(crate) struct UnitCache {
    common: Option<SpanCtx>,
    returns: HashMap<i64, i64>,
    spans: HashMap<i64, (Inputs, Outcome)>,
}

#[derive(PartialEq, Eq)]
pub(crate) struct Inputs {
    instructions: Vec<MInsn>,
    bounds: (i64, i64, i64),
    literals: Vec<(i64, Vec<u8>)>,
    constants: std::collections::BTreeMap<i64, crate::pool_constants::PoolConstant>,
    slots: Vec<ParamSlotMirror>,
    // The owner is rendered after begin(), before the child's snapshot.
    outer_frames: IndexMap<i64, crate::nested::OuterFrame>,
    outer_pointer_views: IndexMap<(i64, i64), String>,
    captured_local_views: bool,
    outer_buffers: IndexMap<i64, IndexMap<i64, (String, i64)>>,
    unit_arrays: IndexMap<i64, crate::ancestor_arrays::Arrays>,
    owner_rows: Option<Box<crate::nested::unit_arrays::OwnerRows>>,
    cells: Vec<(i64, String)>,
    near: Vec<(i64, Vec<ParamSlotMirror>)>,
    far: Vec<((i64, i64), Vec<ParamSlotMirror>)>,
}

impl UnitCache {
    /// Only scalar signedness and argument votes can change independently
    /// between spans. Keep whole-map string lookups, order-sensitive layouts,
    /// and all other context fields in the unit-wide guard.
    pub fn begin(&mut self, context: &SpanCtx, returns: &HashMap<i64, i64>) {
        let mut common = context.clone();
        for (_, kind) in common.variables.values_mut() {
            match kind.as_str() {
                "shortint" => *kind = "byte".into(),
                "integer" => *kind = "word".into(),
                _ => {}
            }
        }
        for slots in common.params.values_mut().chain(common.cross_slots.values_mut()) {
            for slot in slots {
                if slot.is_var && slot.typename == "Integer" {
                    slot.typename = "Word".into();
                }
            }
        }
        if self.returns != *returns || self.common.as_ref().is_none_or(|old| {
            old != &common || !old.variables.keys().eq(common.variables.keys())
                || !old.table_layouts.keys().eq(common.table_layouts.keys())
                || !old.record_layouts.keys().eq(common.record_layouts.keys())
        }) {
            self.spans.clear();
            self.returns.clone_from(returns);
        }
        self.common = Some(common);
    }

    pub fn convert(
        &mut self, start: i64, inputs: Inputs, convert: impl FnOnce() -> Outcome,
    ) -> Outcome {
        if let Some((previous, outcome)) = self.spans.get(&start) {
            if previous == &inputs {
                return outcome.clone();
            }
        }
        let outcome = convert();
        self.spans.insert(start, (inputs, outcome.clone()));
        outcome
    }
}

impl Inputs {
    pub fn snapshot(code: &[MInsn], ctx: &SpanCtx, slots: &[ParamSlotMirror]) -> Self {
        // As in _span_cache_snapshot, every immediate/displacement and
        // the adjacent high word can select a DS cell. Include raw words
        // too: symbol rewriting can replace an operand's numeric spelling.
        let mut refs = HashSet::new();
        let mut near = Vec::new();
        let mut far = Vec::new();
        // A nested body can read an ancestor's var parameter without
        // calling it. begin() normalizes Word/Integer on these slots.
        if !ctx.nested_owners.is_empty() {
            if let Some(start) = ctx.spans.iter().copied().filter(|&s| s <= ctx.body_start).max() {
                for owner in crate::nested::parameters::owners(ctx, start) {
                    if let Some(params) = ctx.params.get(&owner) {
                        near.push((owner, params.clone()));
                    }
                }
            }
        }
        for insn in code {
            for bytes in insn.raw.windows(2) {
                let at = i64::from(u16::from_le_bytes([bytes[0], bytes[1]]));
                refs.extend([at, at + 2]);
            }
            for token in insn.op_str.split(|c: char| !c.is_ascii_alphanumeric()) {
                let value = match token.strip_prefix("0x").or_else(|| token.strip_prefix("0X")) {
                    Some(hex) => i64::from_str_radix(hex, 16),
                    None => token.parse::<i64>(),
                };
                if let Ok(at) = value {
                    refs.extend([at, at.saturating_add(2)]);
                }
            }
            if let Some(target) = insn.far_call {
                if let Some(params) = ctx.cross_slots.get(&target) {
                    far.push((target, params.clone()));
                }
            }
            let local = insn.far_call.filter(|&(seg, _)| seg == ctx.paragraph).map(|(_, at)| at);
            if let Some(target) = local.or(insn.branch_target) {
                if let Some(params) = ctx.params.get(&target) {
                    near.push((target, params.clone()));
                }
            }
        }
        Self {
            instructions: code.to_vec(),
            bounds: (ctx.body_start, ctx.body_end, ctx.sub_sp),
            literals: ctx.record_text.iter().map(|(&at, bytes)| (at, bytes.clone())).collect(),
            constants: ctx.constants.clone(),
            slots: slots.to_vec(),
            outer_frames: ctx.outer_frames.clone(),
            outer_pointer_views: ctx.outer_pointer_views.clone(),
            captured_local_views: ctx.captured_local_views,
            outer_buffers: ctx.outer_buffers.clone(),
            unit_arrays: ctx.unit_arrays.clone(),
            owner_rows: ctx.owner_rows.clone(),
            cells: ctx.variables.iter().filter(|(at, _)| refs.contains(*at))
                .map(|(&at, (_, kind))| (at, kind.clone())).collect(),
            near, far,
        }
    }
}

#[cfg(test)]
#[test]
fn retry_reuses_only_independent_conversions() {
    let mut ctx = SpanCtx::default();
    for at in [0x52, 0x54, 0x78] {
        ctx.variables.insert(at, (format!("G{at:04X}"), "word".into()));
    }
    let slot = ParamSlotMirror {
        offset: 6, size: 4, is_var: true, typename: "Word".into(), capacity: None, is_link: false, is_result: false,
    };
    ctx.params.insert(0x10, vec![slot.clone()]);
    ctx.cross_slots.insert((2, 0x32), vec![slot]);
    let mut code = crate::s6::disassemble_rs(
        b"\xa1\x52\x00\xe8\x0a\x00\x9a\x32\x00\x02\x00", 0, &[9].into(),
    );
    assert_eq!(code[1].branch_target, Some(0x10));
    assert_eq!(code[2].far_call, Some((2, 0x32)));
    let mut cache = UnitCache::default();
    let mut attempt = |ctx: &SpanCtx, code: &[MInsn], gate| {
        cache.begin(ctx, &Default::default());
        cache.convert(0, Inputs::snapshot(code, ctx, &[]), || Err(gate)).err().unwrap()
    };
    assert_eq!(attempt(&ctx, &code, "first"), "first");
    ctx.variables[&0x78].1 = "integer".into();
    assert_eq!(attempt(&ctx, &code, "unrelated"), "first");
    ctx.variables[&0x54].1 = "integer".into();
    assert_eq!(attempt(&ctx, &code, "high word"), "high word");
    ctx.params[&0x10][0].typename = "Integer".into();
    assert_eq!(attempt(&ctx, &code, "local"), "local");
    ctx.cross_slots[&(2, 0x32)][0].typename = "Integer".into();
    assert_eq!(attempt(&ctx, &code, "cross"), "cross");
    ctx.rtl_safe = true;
    assert_eq!(attempt(&ctx, &code, "helper"), "helper");
    code[0].op_str = "ax, word ptr [Other]".into();
    assert_eq!(attempt(&ctx, &code, "rewritten"), "rewritten");
    assert_eq!(attempt(&ctx, &code, "same"), "rewritten");
}
