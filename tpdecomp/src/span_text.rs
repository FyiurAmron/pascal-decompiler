//! Structure recovered span statements and assembler runs for Pascal emission.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::frame_layout::{self, LocalDeclarations};
use crate::matcher_order::{self, Cost};
use crate::model::ParamSlotMirror;
use crate::s4::MirrorLine;
use crate::s1b::{Engine, Found, SpanCtx};
use crate::s6::MInsn;
use crate::span::has_pfx;
use crate::tpulines::LineView;
use crate::x86_ids::{X86_INS_CALL, X86_INS_INT, X86_INS_INT3, X86_INS_LCALL};

/// Filter the child's snapshot before caching. Even a single byte Pad in
/// an intermediate scope hides an array with that name further out.
pub(crate) fn visible_outer_buffers<'a>(
    ctx: &mut SpanCtx, mut child: i64, locals: impl Fn(i64) -> Option<&'a LocalDeclarations>,
) {
    let mut hidden = HashSet::new();
    for _ in 0..ctx.nested_owners.len() {
        let Some(&owner) = ctx.nested_owners.get(&child) else { break };
        let Some(buffers) = ctx.outer_buffers.get_mut(&child) else { break };
        let Some(declarations) = locals(owner) else {
            ctx.outer_buffers.shift_remove(&child);
            break;
        };
        buffers.retain(|_, (anchor, _)| !hidden.contains(&anchor.to_ascii_lowercase()));
        hidden.extend(declarations.iter().map(|(name, _, _)| name.to_ascii_lowercase()));
        child = owner;
    }
}

/// Match a final var string reused as a value string by the next
/// cross-unit call. All consumer arguments must be frame addresses.
fn shared_string_args(body: &[MInsn], ctx: &SpanCtx) -> HashSet<i64> {
    let mut depths = HashSet::new();
    for (pos, ins) in body.iter().enumerate().skip(3) {
        let Some(last) = ins.far_call.and_then(|key| ctx.cross_slots.get(&key))
            .and_then(|slots| slots.last()) else { continue };
        if !last.is_var || last.typename != "string" {
            continue;
        }
        let Some((out, _)) = crate::m1::lea_str_arm(body, pos as i64 - 3) else { continue };
        let mut at = pos + 1;
        let mut args = Vec::new();
        while let Some((depth, _)) = crate::m1::lea_str_arm(body, at as i64) {
            args.push(depth);
            at += 3;
        }
        let Some(slots) = body.get(at).and_then(|call| call.far_call)
            .and_then(|key| ctx.cross_slots.get(&key)) else { continue };
        if slots.len() == args.len() && slots.iter().all(|s| s.size == 4)
            && args.iter().zip(slots).any(|(&depth, s)| {
                depth == out && s.typename == "string" && !s.is_var
            })
        {
            depths.insert(out);
        }
    }
    depths
}

#[derive(Default)]
pub struct SpanLine {
    pub text: String,
    pub span: Option<(i64, i64)>,
    pub defines: Option<i64>,
    pub references: Option<i64>,
    pub continuation: bool,
    pub conditional_start: Option<i64>,
    pub conditional_end: Option<i64>,
    pub extra_cost: f64,
}

pub enum SpanOp {
    Line(SpanLine),
    Assembler(Vec<usize>),
}

pub struct SpanText {
    pub operations: Vec<SpanOp>,
    pub labels: IndexMap<i64, String>,
    pub live: IndexMap<i64, String>,
    pub dead: HashSet<String>,
}

impl SpanText {
    /// Insert statements without code after the first `at` operations.
    pub(crate) fn prepend_statements(&mut self, at: usize, lines: &[String]) {
        self.operations.splice(at..at, lines.iter().map(|line| {
            SpanOp::Line(SpanLine { text: line.clone(), ..SpanLine::default() })
        }));
    }
}

pub struct ConvertedSpan {
    /// Input bytes retained as assembly, including instructions emitted as DB.
    pub(crate) assembly_bytes: i64,
    pub function_type: Option<&'static str>,
    pub declarations: LocalDeclarations,
    pub lines: Vec<String>,
    pub line_identities: Vec<LineView>,
    pub(crate) source_ids: Vec<MirrorLine>,
    pub labels: IndexMap<i64, String>,
    pub engine: Engine,
}

#[cfg(test)]
mod native_guard_rendering {
    use super::*;
    use crate::s6::disassemble_rs;

    #[test]
    fn string_alignment_keeps_the_parent_buffer_visible_after_trimming() {
        let body = disassemble_rs(b"\x8a\x46\xff", 0, &HashSet::new());
        let mut evidence = frame_layout::FrameEvidence::default();
        evidence.caps.insert(6, 3);
        let (mut locals, names, partitioned) =
            frame_layout::prepare_local_declarations(&body, 262, 0, &mut evidence);
        let mut ctx = SpanCtx {
            g_plus: true, sub_sp: 262, frame_ws: vec![1], frame_locals: names,
            ..Default::default()
        };
        ctx.outer_buffers.insert(0, [(300, ("Pad1".into(), 280))].into());
        assert_eq!(locals[1].0, "Pad1");
        let mut renamed = Vec::new();
        unshadow_string_padding(&mut locals, &ctx, &mut renamed);
        assert_eq!(renamed, ["Pad1"]);
        assert_eq!(locals[1].0, "Pad1Local");
        frame_layout::trim_local_declarations(
            &body, &ctx, &Found::default(), &[], 0, &mut locals, partitioned, &evidence,
        ).unwrap();
        assert_eq!(locals.len(), 3);
        let original = locals.clone();
        ctx.frame_locals.insert(2, ("Pad1".into(), "byte".into()));
        unshadow_string_padding(&mut locals, &ctx, &mut renamed);
        assert_eq!(locals, original);
        ctx.frame_locals.shift_remove(&2);
        unshadow_string_padding(&mut locals, &ctx, &mut renamed);
        assert_eq!(locals[1].0, "Pad1Local");
        assert_eq!(locals[2].1, "string[3]");
    }

    #[test]
    fn assembly_backedge_can_span_a_whole_conditional() {
        let render = |delta, join_runs| {
            let insns = disassemble_rs(&[0x90, 0x90, 0x74, 2, 0x90, 0x40, 0x75, delta], 0, &HashSet::new());
            let mut shapes = Found::default();
            shapes.conds.insert(2, (6, "  if Flag then".into(), 4));
            shapes.flats.insert(5, (6, vec!["  Inc(Value);".into()]));
            let span = structure_span_for_source(&insns, &shapes, 0, 8, true).unwrap();
            render_span_source(&insns, span, &shapes, AssemblyContext {
                code_units: &Default::default(), entries: &Default::default(), system: None,
                far_names: None, labels: &Default::default(), procedure_starts: &Default::default(),
                paragraph: None, data_symbols: &Default::default(), data_names: &Default::default(),
                comments: false, assembler: true,
            }, join_runs).unwrap().into_iter().map(|line| line.identity.text).collect::<Vec<_>>().join("\n")
        };
        let text = render(0xf9, true);
        let first = text.split_once("  end;").unwrap().0;
        assert!(first.contains("\n    L0001:\n    nop"), "{text}");
        assert_eq!(first.matches("    nop").count(), 2);
        assert!(text.contains("jne L0001"));
        assert!(render(0xf9, false).contains("  end;\n  L0001:\n  asm"));
        assert!(!render(0xfc, true).contains("L0004:"));
    }

    #[test]
    fn main_tape_pins_a_conditional_through_its_closing_line() {
        let insns = disassemble_rs(b"\x74\x01\x90\x90", 0x100, &HashSet::new());
        let mut shapes = Found::default();
        shapes.conds.insert(0x100, (0x103, "  if Flag then".into(), 0x102));
        shapes.flats.insert(0x102, (0x103, vec!["  Inc(Value);".into()]));
        let span = structure_span(&insns, &shapes, 0x100, 0x104).unwrap();
        let mut tape = span_budget_items(&insns, span, AssemblyContext {
            code_units: &Default::default(), entries: &Default::default(), system: None,
            far_names: None, labels: &Default::default(), procedure_starts: &Default::default(),
            paragraph: None, data_symbols: &Default::default(), data_names: &Default::default(),
            comments: false, assembler: true,
        }).unwrap();
        tape.iter_mut().find(|line| line.text.contains("Inc")).unwrap().extra_cost = 36_790.0;
        assert!(matches!(crate::s4::split_main_source(tape, false),
            Err(crate::s4::SplitOutcome::FarBlocked(sites)) if sites == [0x100]));
    }

    #[test]
    fn long_cond_goto_twin() {
        let (start, join, length, transfer) = (0x100, 0x200, 16, 0x300);
        let row = ("long".into(), 0x50, 480, true, 2, "ge".into(), join, length);
        let variables = [(0x50, ("L0050".into(), "longint".into()))].into();
        let sites = [(start, row.clone())].into();
        let qualify = |jumps| crate::pre_entry_text::qualify_chunk_num_conds(
            &sites, &variables, &HashSet::new(), &[(0, 0x1000)], jumps,
        );
        let jumps = [(start + length, transfer)].into();
        assert_eq!(qualify(Some(&jumps))[&start], (
            "  if L0050 >= 480 then".into(),
            Some("  if L0050 >= 480 then goto L0300;".into()),
            length, join, transfer,
        ));
        let empty = HashMap::new();
        for jumps in [Some(&empty), None] {
            assert_eq!(qualify(jumps)[&start], (
                "  if L0050 >= 480 then".into(), None, length, join, join,
            ));
        }
        let condition = crate::s1a::if_cond_text(row, &variables, "").unwrap();
        let header = format!("  if {condition} then");
        assert_eq!(header, "  if L0050 >= 480 then");

        let render = |body: &[u8], bind_transfer: bool| {
            let mut shapes = Found::default();
            shapes.conds.insert(start, (join, header.clone(), start + length));
            if bind_transfer {
                shapes.flats.insert(transfer, (transfer + 1, vec!["  L0050 := 0;".into()]));
            }
            // The guard is already recognized. Only its start and the
            // emitted body and join need instruction identities here.
            let nop = [0x90];
            let insns: Vec<_> = [(start, nop.as_slice()), (start + length, body),
                (join, &nop), (transfer, &nop)].into_iter()
                .flat_map(|(address, bytes)| disassemble_rs(bytes, address, &HashSet::new()))
                .collect();
            let span = structure_span(&insns, &shapes, start, transfer + 1).unwrap();
            let SpanOp::Line(guard) = &span.operations[0] else { panic!("missing structured guard") };
            assert_eq!(guard.text, header);
            assert_eq!(guard.span, Some((start, start + length)));
            assert!(matches!(&span.operations[4], SpanOp::Assembler(indices)
                if insns[indices[0]].addr == join));
            let context = AssemblyContext {
                code_units: &HashMap::new(), entries: &HashMap::new(), system: None,
                far_names: None, labels: &HashMap::new(), procedure_starts: &HashSet::new(),
                paragraph: None, data_symbols: &HashMap::new(), data_names: &HashMap::new(),
                comments: false, assembler: true,
            };
            render_span_source(&insns, span, &shapes, context, true).unwrap()
        };

        let jump = [0xe9, 0xed, 0x01]; // 0110h -> 0300h
        let lines = render(&jump, true);
        let goto = &lines[0].identity;
        assert_eq!(goto.text, "  if L0050 >= 480 then goto L0300;");
        assert_eq!(goto.refs, [0x300]);
        assert_eq!(goto.span, Some((0x100, 0x113)));
        assert_eq!(goto.nbytes, length + 3);
        for (body, bound) in [([0x90].as_slice(), true), (jump.as_slice(), false)] {
            let lines = render(body, bound);
            assert_eq!(lines[0].identity.text, "  if L0050 >= 480 then begin");
            assert!(lines.iter().all(|line| !line.identity.text.contains("goto ")));
        }
    }
}

/// Convert a linked body once its unit-wide symbol context is available.
pub fn convert_linked_span(
    insns: Vec<MInsn>,
    context: SpanCtx,
    returns: &HashMap<i64, i64>,
    slots: Vec<ParamSlotMirror>,
    comments: bool,
) -> Result<ConvertedSpan, &'static str> {
    convert_span(insns, context, returns, slots, comments, SpanOrigin::PreEntry)
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum SpanOrigin {
    PreEntry,
    LinkedUnit,
    ForgedTpu,
}

/// The locals that receive the result of a stock `Char` function, such as
/// `C := ReadKey`.
fn stock_char_results(insns: &[MInsn], context: &SpanCtx) -> Vec<i64> {
    insns.windows(2).filter_map(|pair| {
        let [call, store] = pair else { return None };
        let (segment, offset) = call.far_call?;
        let signature = context.sigs.get(&segment)?.get(&offset)?;
        if signature.result_tag != Some(0x01CE) || store.reloc {
            return None;
        }
        match store.raw.as_slice() {
            &[0x88, 0x46, low] => Some(-i64::from(low as i8)),
            &[0x88, 0x86, low, high] => Some(-i64::from(i16::from_le_bytes([low, high]))),
            _ => None,
        }.filter(|&depth| depth > 0)
    }).collect()
}

// A byte followed by an even-sized short string can leave a one-byte
// alignment gap. Its generated name must not hide a captured array.
// Trimming a string workspace partitions the frame again, so apply the
// same rule to the final declarations. Keep the Pad prefix for cleanup.
fn unshadow_string_padding(locals: &mut LocalDeclarations, ctx: &SpanCtx, renamed: &mut Vec<String>) {
    if !ctx.g_plus || ctx.outer_buffers.is_empty() { return; }
    for i in 1..locals.len() {
        let (before, after) = locals.split_at_mut(i);
        let (name, ty, size) = &mut before[i - 1];
        let (next, kind, width) = &after[0];
        if *size == 1 && ty == "Byte" && name.starts_with("Pad")
            && kind.starts_with("string[") && width % 2 == 0
            && frame_layout::declared_depth(next).is_some_and(|depth| depth % 2 == 0)
            && !ctx.frame_locals.values().any(|(id, _)| id == name)
            && ctx.outer_buffers.values().any(|buffers| buffers.values().any(|(id, _)| id == name))
        {
            renamed.push(name.clone());
            name.push_str("Local");
        }
    }
}

// A byte counter may leave one anonymous alignment byte at the end of
// the child frame. Avoid hiding the parent's array when the folded row
// address and the bounded copy agree on its anchor and stride.
fn captured_row_store(body: &[MInsn], ctx: &SpanCtx, anchor: &str) -> bool {
    use crate::s1b_help::{imul_immediate, push_immediate, ImulSource};
    let Some(start) = ctx.spans.iter().filter(|&&s| s <= ctx.body_start).max() else { return false };
    let Some(buffers) = ctx.outer_buffers.get(start) else { return false };
    body.windows(8).any(|w| {
        let [mul, link, add, bias, ss, di, cap, call] = w else { return false };
        let Some((0, ImulSource::Register(0), stride @ 3..=256)) = imul_immediate(mul) else { return false };
        let &[0x81, 0xc7, lo, hi] = bias.raw.as_slice() else { return false };
        let depth = -i64::from(i16::from_le_bytes([lo, hi])) - stride;
        link.raw == [0x8b, 0x7e, 4] && add.raw == [3, 0xf8] && ss.raw == [0x16] && di.raw == [0x57]
            && push_immediate(cap) == Some(stride - 1) && ctx.system_call(call, "str_insert")
            && buffers.get(&depth).is_some_and(|(name, size)| name == anchor && *size >= 2 * stride)
    })
}

/// Convert one body in the better order of matchers.
pub(crate) fn convert_span(
    insns: Vec<MInsn>,
    context: SpanCtx,
    returns: &HashMap<i64, i64>,
    slots: Vec<ParamSlotMirror>,
    comments: bool,
    origin: SpanOrigin,
) -> Result<ConvertedSpan, &'static str> {
    // A forged TPU has to keep its recorded lines.
    if origin == SpanOrigin::ForgedTpu {
        return convert_span_once(insns, context, returns, slots, comments, origin);
    }
    let run = |insns, context| convert_span_once(insns, context, returns, slots.clone(), comments, origin);
    matcher_order::choose(insns, context, run, |result| {
        let span = result.as_ref().ok()?;
        let mut cost = Cost::default();
        for line in &span.source_ids {
            cost[0] += usize::from(line.insn.is_some());
            matcher_order::add_line(&mut cost, &line.text);
        }
        Some((chain_temps_land(&span.engine.ctx), cost))
    })
}

fn convert_span_once(
    mut insns: Vec<MInsn>,
    mut context: SpanCtx,
    returns: &HashMap<i64, i64>,
    slots: Vec<ParamSlotMirror>,
    comments: bool,
    origin: SpanOrigin,
) -> Result<ConvertedSpan, &'static str> {
    let result = if context.compose {
        crate::exe::word_result_type(&insns, &slots)
    } else if origin == SpanOrigin::LinkedUnit && slots.last().is_some_and(|link| link.is_link)
        && context.spans.iter().copied().filter(|&s| s <= context.body_start).max().is_some_and(|start| {
            context.nested_owners.contains_key(&start) && context.results.get(&start).is_some_and(|r| r == "Byte")
        })
    {
        // Static-link recovery checked the caller's use of AL.
        Some("Byte")
    } else if origin == SpanOrigin::LinkedUnit {
        crate::exe::unit_result_type(&insns, &slots)
    } else {
        crate::exe::result_type(&insns, &slots)
    };
    let frame = crate::exe::prepare_span_frame_with(
        &insns, &slots, context.sub_sp, context.body_start, context.body_end, result,
    )?;
    insns.truncate(frame.instructions);
    let helpers = context.helpers.iter()
        .map(|(&offset, helper)| (offset, helper.name.clone())).collect();
    let starts = context.spans.iter().copied().collect();
    // Linked units restrict cross-unit frame evidence to typed string
    // buffers shared by consecutive calls.
    let own_procedure = origin == SpanOrigin::PreEntry || context.compose;
    let cross_bytes = (own_procedure && !context.cross_bytes.is_empty()).then(|| {
        context.cross_bytes.iter().map(|(&site, &bytes)| (site, bytes)).collect()
    });
    let mut evidence = frame_layout::linked_frame_evidence_for_dialect(
        &insns, &helpers, &starts, returns, context.paragraph, cross_bytes.as_ref(), context.g_plus,
    );
    crate::s1b_rows::frame_readln::collect(&insns, &context, &mut evidence);
    evidence.signed_words |= context.prefer_integers;
    evidence.collect_indexed(&insns);
    if !own_procedure {
        evidence.arguments.extend(shared_string_args(&insns, &context));
    }
    for window in insns.windows(22) {
        if let Some((_, _, _, [_, _, word])) = crate::s1b_rows::nested_output_call(window, &context) {
            evidence.words.insert(word);
        }
    }
    if context.compose && crate::config::active().layout_flags().runtime_evidence {
        evidence.chars.extend(stock_char_results(&insns, &context));
    }
    // Records and strings are copied in declaration order.
    let (copied, fields) = if context.compose && !context.value_records.is_empty() {
        crate::value_records::frame(&insns, &slots, &context.value_records, frame.temps).ok_or("records")?
    } else {
        Default::default()
    };
    let temps = frame.temps + copied;
    if temps > context.sub_sp {
        return Err("records");
    }
    let mut records = context.stock_procedures.as_deref().zip(context.stock_records.as_deref())
        .filter(|(_, types)| context.compose && !types.is_empty())
        .map(|(procedures, types)| crate::stock_calls::reference_locations(&insns, procedures, types, true))
        .unwrap_or_default();
    for (depth, _, size) in &mut records {
        // The TPU gives the packed record size; TPC rounds the stack
        // slot up to a word (SearchRec occupies 43 bytes in 44).
        *size = (*size + 1) & !1;
        evidence.buffers.entry(*depth).or_insert(*size);
    }
    let (mut declarations, mut locals, partitioned) =
        frame_layout::prepare_local_declarations(&insns, context.sub_sp, temps, &mut evidence);
    crate::nested::string_output::recover(
        &insns, &context, frame.start, &mut declarations, &mut locals, &mut evidence,
    );
    if partitioned && context.g_plus && (!evidence.files.is_empty() || !context.result_rows.is_empty()) {
        crate::s1b_rows::frame_readln::declare_rows(&insns, &context, &mut declarations, &mut locals);
    }
    for (depth, kind, size) in &records {
        if let Some((_, tag)) = locals.get_mut(depth) {
            if tag == "buf" && evidence.buffers.get(depth) == Some(size) {
                tag.clone_from(kind);
            }
        }
    }
    locals.extend(fields);
    context.body_start = frame.start;
    context.body_end = frame.end;
    context.funct = frame.result.map(str::to_owned);
    context.slots = slots;
    context.frame_locals = locals;
    // An anonymous trailing pad can hide the anchor of a captured array.
    // Rename only unused padding, before deriving any local buffer views.
    let mut renamed_pads = Vec::new();
    if context.g_plus {
        unshadow_string_padding(&mut declarations, &context, &mut renamed_pads);
        if let Some((name, _, size)) = declarations.last_mut() {
            if name.starts_with("Pad")
                && !context.frame_locals.values().any(|(id, _)| id == name)
                && context.outer_buffers.values().any(|buffers| buffers.values().any(|(anchor, bytes)| {
                    anchor == name && (*size == 256 || *bytes > *size)
                }))
            {
                let keep_prefix = *size == 1 && captured_row_store(&insns, &context, name);
                let rename = match *size {
                    1 | 2 => insns.windows(3).any(|w| w[0].raw == [3, 0xf8] && w[1].raw == [3, 0xfa]
                        && w[2].raw.starts_with(&[0x36, 0x8a])),
                    // A Char converted to a local short string reserves a
                    // workspace until the statement scan can trim it. Keep
                    // the outer anchor visible for subsequent row edits.
                    256 => context.allow_temps && (insns.iter().any(|i| context.system_call(i, "set_mask"))
                        || insns.windows(12).any(|w| {
                        w[3].raw == [0x8b, 0x7e, 4] && w[5].raw == [0x50]
                            && context.system_call(&w[6], "str_of_char")
                            && context.system_call(&w[11], "str_insert")
                            && crate::m1::lea_str_arm(w, 0).is_some_and(|(d, _)| d == context.sub_sp)
                            && crate::m1::lea_str_arm(w, 7).is_some()
                    })),
                    _ => false,
                };
                if keep_prefix {
                    renamed_pads.push(name.clone());
                    // Keep the Pad prefix for the alignment cleanup pass.
                    name.push_str("Local");
                } else if rename {
                    renamed_pads.push(name.clone());
                    name.insert_str(0, "Local");
                }
            }
        }
        context.frame_buffers = crate::ancestor_arrays::byte_buffers(&declarations);
        if let Some(rows) = context.owner_rows.as_mut() {
            rows.prepare(&declarations);
        }
        // A complete fill proves the pad is an addressable byte buffer.
        // Keep the existing declaration so later pads retain their names.
        for code in insns.windows(8) {
            let Some((depth, _, bound, _)) = frame_layout::indexed_fill(code) else { continue };
            if let Some((name, size)) = context.frame_buffers.get(&depth) {
                if *size == bound + 1 && name.starts_with("Pad") {
                    context.frame_locals.entry(depth).or_insert_with(|| (name.clone(), "buf".into()));
                }
            }
        }
        for buffers in context.outer_buffers.values_mut() {
            buffers.retain(|_, (anchor, _)| !declarations.iter().any(|(name, _, _)| name.eq_ignore_ascii_case(anchor)));
        }
    }
    context.frame_caps = evidence.caps.iter().map(|(&depth, &cap)| (depth, cap)).collect();
    let result_slot = context.compose.then(|| result_local(&insns, &context, frame.result)).flatten();
    if let Some((depth, entry)) = &result_slot {
        context.frame_locals.insert(*depth, entry.clone());
    }
    let standard = context.standard_files.clone().unwrap_or_else(|| [0x06A2, 0x07A2].into_iter().collect());
    let (mut engine, ok) = crate::s1b_drive::linked_shapes(insns, context, standard);
    if !ok {
        return Err("shapes");
    }
    if let Some((depth, _)) = result_slot {
        engine.ctx.frame_locals.shift_remove(&depth);
    }
    let saved_record = (origin != SpanOrigin::ForgedTpu).then(|| engine.record_retry()).flatten();
    // Statements of a forged TPU must keep its recorded line budget.
    if origin != SpanOrigin::ForgedTpu {
        engine.intr_fields();
        crate::s1b_structure::structure(&mut engine);
    }
    let saved_record = saved_record.or_else(|| (origin != SpanOrigin::ForgedTpu)
        .then(|| engine.indexed_with()).flatten());
    let ctx = &engine.ctx;
    // The declaration makes TPC copy a value string. A copy that stays in
    // the body would run twice.
    let copied = ctx.slots.iter().enumerate().filter(|(_, slot)| {
        !slot.is_var && !slot.is_link && !slot.is_result && slot.typename == "string"
    }).all(|(index, _)| {
        let name = crate::s1b_help::param_slot_name(index as i64);
        ctx.param_temps.values().any(|copy| *copy == name)
    });
    if ctx.compose && !copied {
        return Err("temps");
    }
    let segments = ctx.code_units.keys().copied().collect();
    // Without a project there is no unit to name. The calls that stay in
    // assembly are data then.
    let unnamed = ctx.compose && ctx.code_units.is_empty();
    // A far call to a named routine of the same unit keeps its segment.
    let own_calls = engine.insns.iter().filter_map(|insn| insn.far_call).filter(|call| call.0 == ctx.paragraph)
        .all(|(_, offset)| ctx.own_entries.get(&ctx.paragraph).is_some_and(|names| names.contains_key(&offset)));
    let own = if own_calls && origin == SpanOrigin::LinkedUnit { -1 } else { ctx.paragraph };
    if let Some(reason) = crate::exe::span_relocation_gate(&engine.insns, &segments, own).filter(|_| !unnamed) {
        return Err(reason);
    }
    // Additional label lines change a forged TPU's recorded line budget.
    let span = structure_span_for_source(
        &engine.insns, &engine.found, frame.start, frame.end, origin != SpanOrigin::ForgedTpu,
    ).ok_or("emit")?;
    let labels = span.live.clone();
    // Only assembly names these, and copying them takes longer than most bodies.
    let assembly_bytes = span.operations.iter().map(|op| match op {
        SpanOp::Assembler(run) => run.iter().filter_map(|&i| engine.insns.get(i))
            .map(|insn| insn.encoded().len() as i64).sum(),
        SpanOp::Line(_) => 0,
    }).sum::<i64>();
    let (mut code_units, mut entries) = (HashMap::new(), HashMap::new());
    let (mut data_symbols, mut data_names) = (HashMap::new(), HashMap::new());
    if assembly_bytes != 0 {
        code_units.extend(ctx.code_units.iter().map(|(&segment, names)| (segment, names.clone())));
        entries.extend(ctx.own_entries.iter()
            .map(|(&offset, names)| (offset, names.clone().into_iter().collect())));
        data_symbols.extend(ctx.data_syms.iter().map(|(&offset, &segment)| (offset, segment)));
        data_names.extend(ctx.variables.iter()
            .map(|(&offset, (name, _))| (offset, format!("{}{name}", ctx.prefix))));
    }
    let rendered = render_span_source(&engine.insns, span, &engine.found, AssemblyContext {
        code_units: &code_units, entries: &entries, system: ctx.system_seg,
        far_names: Some(&ctx.far_names),
        labels: &Default::default(), procedure_starts: &starts, paragraph: Some(ctx.paragraph),
        data_symbols: &data_symbols, data_names: &data_names, comments,
        assembler: ctx.profile.assembler,
    }, origin != SpanOrigin::ForgedTpu).ok_or("emit")?;
    let mut rendered = rendered;
    if let Some(accumulators) = &ctx.accumulators {
        for line in &mut rendered {
            crate::main_text::bind_accumulator_global(&mut line.identity, &accumulators.0, &accumulators.1);
        }
    }
    let line_identities: Vec<_> = rendered.iter().map(SpanSourceLine::view).collect();
    let lines = line_identities.iter().map(|line| line.text.clone()).collect::<Vec<_>>();
    frame_layout::trim_local_declarations(
        &engine.insns, ctx, &engine.found, &lines, temps,
        &mut declarations, partitioned, &evidence,
    )?;
    if let Some(depth) = saved_record {
        for offset in [depth, depth - 2] {
            let (id, _, size) = declarations.pop().ok_or("WITH frame")?;
            if size != 2 || ctx.frame_locals.get(&offset).map(|p| &p.0) != Some(&id) {
                return Err("WITH frame");
            }
        }
    }
    unshadow_string_padding(&mut declarations, ctx, &mut renamed_pads);
    for old in renamed_pads {
        if declarations.iter().any(|(id, _, _)| id == &old)
            && ctx.index_views.values().any(|ty| ty.ends_with(&format!(" absolute {old}")))
        {
            return Err("shadowed array anchor");
        }
    }
    if let Some(depth) = engine.found.node_local {
        let name = format!("L{depth}");
        let high = format!("L{}", depth - 2);
        let at = declarations.windows(2).position(|pair| {
            pair[0].0 == high && pair[1].0 == name && pair.iter().all(|cell| cell.2 == 2)
        }).ok_or("node frame")?;
        declarations.splice(at..at + 2, [(name, "PNode".into(), 4)]);
    }
    for (depth, kind, size) in records {
        let Some((name, tag)) = ctx.frame_locals.get(&depth) else { continue };
        if tag != &kind { continue; }
        let (_, ty, _) = declarations.iter_mut().find(|(id, _, bytes)| id == name && *bytes == size)
            .ok_or("record frame")?;
        *ty = kind.strip_prefix("type:").ok_or("record type")?.to_owned();
    }
    let source_ids = rendered.into_iter().map(|line| line.identity).collect();
    if !ctx.index_views.is_empty() && !ctx.frame_buffers.is_empty() {
        let buffers = crate::ancestor_arrays::byte_buffers(&declarations);
        for (depth, entry) in &ctx.frame_buffers {
            if buffers.get(depth) != Some(entry)
                && ctx.index_views.values().any(|view| view.ends_with(&format!(" absolute {}", entry.0)))
            {
                return Err("trimmed array anchor");
            }
        }
    }
    for (name, view) in &engine.ctx.index_views {
        declarations.push((name.clone(), view.clone(), 0));
    }
    Ok(ConvertedSpan { assembly_bytes, function_type: frame.result, declarations, lines, line_identities, source_ids, labels, engine })
}

/// Name the result of a function of the program as a local, so that a store
/// to it reads `F := ...`. The body may only store to it: a Pascal read of
/// `F` would call the function.
fn result_local(
    insns: &[MInsn], context: &SpanCtx, result: Option<&'static str>,
) -> Option<(i64, (String, String))> {
    let (depth, width, kind) = match result? {
        "Word" => (2, 2, "word"),
        "Byte" => (1, 1, "byte"),
        "Boolean" => (1, 1, "boolean"),
        _ => return None,
    };
    let own = context.spans.iter().copied().filter(|&start| start <= context.body_start).max()?;
    let name = context.own_entries.get(&context.paragraph)?.get(&own)?.clone();
    let kind = if context.results.get(&own).is_some_and(|kind| kind == "Integer") { "integer" } else { kind };
    let free = context.frame_locals.keys().all(|&other| other < depth - width + 1 || other > depth);
    // A Boolean result is named only where it takes constants: a byte that
    // `al` stores there may come from an expression of another type.
    let constants = kind != "boolean" || !insns.iter().any(|insn| insn.raw == [0x88, 0x46, 0xFF]);
    (free && constants && frame_slot_written_only(insns, depth, width)).then(|| (depth, (name, kind.to_owned())))
}

/// Whether the body only stores to the bytes `[bp-depth, bp-depth+width)`.
pub(crate) fn frame_slot_written_only(insns: &[MInsn], depth: i64, width: i64) -> bool {
    insns.iter().all(|insn| {
        let touched = crate::param_recovery::parameter_operands(insn).into_iter()
            .any(|(offset, size)| offset < -depth + width && -depth < offset + size.max(1));
        !touched || insn.id == crate::x86_ids::X86_INS_MOV && !insn.reloc
            && matches!(insn.raw.as_slice(), [0x89 | 0x88 | 0xC7 | 0xC6, modrm, ..] if modrm >> 6 != 3)
    })
}

/// Whether Turbo Pascal can recreate the inferred string-chain workspace.
pub fn chain_temps_land(context: &SpanCtx) -> bool {
    let workspace = i128::from(context.frame_ws.first().copied().unwrap_or_default());
    if workspace == 0 {
        return true;
    }
    let minimum = i128::from(context.sub_sp) - 256 * (workspace - 1) - 2;
    context.chain_temps.iter().all(|&(depth, _)| i128::from(depth) >= minimum)
}

/// Recover and structure a prepared linked body.
/// Return the engine even on decline so callers retain its context updates.
///
/// Like `convert_span`, take the better order of matchers.
pub fn recover_span_text(
    insns: Vec<MInsn>, context: SpanCtx,
) -> (Engine, Option<SpanText>) {
    matcher_order::choose(insns, context, recover_span_text_once, |(engine, text)| {
        let mut cost = Cost::default();
        for operation in &text.as_ref()?.operations {
            match operation {
                SpanOp::Assembler(indices) => cost[0] += indices.len(),
                SpanOp::Line(line) => matcher_order::add_line(&mut cost, &line.text),
            }
        }
        Some((chain_temps_land(&engine.ctx), cost))
    })
}

fn recover_span_text_once(insns: Vec<MInsn>, context: SpanCtx) -> (Engine, Option<SpanText>) {
    let standard = context.standard_files.clone().unwrap_or_else(|| [0x06A2, 0x07A2].into_iter().collect());
    let (mut engine, ok) = crate::s1b_drive::linked_shapes(insns, context, standard);
    let text = if ok {
        engine.intr_fields();
        crate::s1b_structure::structure(&mut engine);
        structure_span_for_source(
            &engine.insns, &engine.found, engine.ctx.body_start, engine.ctx.body_end, engine.ctx.main_body,
        )
    } else {
        None
    };
    (engine, text)
}

pub struct AssemblyContext<'a> {
    pub code_units: &'a HashMap<i64, (String, String)>,
    pub entries: &'a HashMap<i64, HashMap<i64, String>>,
    pub system: Option<i64>,
    pub far_names: Option<&'a HashMap<i64, String>>,
    pub labels: &'a HashMap<i64, String>,
    pub procedure_starts: &'a HashSet<i64>,
    pub paragraph: Option<i64>,
    pub data_symbols: &'a HashMap<i64, i64>,
    pub data_names: &'a HashMap<i64, String>,
    pub comments: bool,
    /// The compiler has `asm` blocks. Otherwise every instruction is `db`
    /// data that `inline_text` turns into `inline`.
    pub assembler: bool,
}

/// Render a structured body as Pascal source using its resolved labels.
pub fn render_span_text(
    insns: &[MInsn], span: SpanText, shapes: &Found, assembly: AssemblyContext<'_>,
) -> Option<Vec<String>> {
    Some(render_span_lines(insns, span, shapes, assembly)?
        .into_iter().map(|line| line.text).collect())
}

/// Render source and retain the byte identities used by TPU debug-line relaying.
pub fn render_span_lines(
    insns: &[MInsn], span: SpanText, shapes: &Found, assembly: AssemblyContext<'_>,
) -> Option<Vec<LineView>> {
    Some(render_span_source(insns, span, shapes, assembly, true)?.iter().map(SpanSourceLine::view).collect())
}

struct SpanSourceLine {
    identity: MirrorLine,
    and_parts: Vec<String>,
}

impl SpanSourceLine {
    fn view(&self) -> LineView {
        let line = &self.identity;
        LineView {
            text: line.text.clone(), nbytes: line.nbytes, is_comment: line.is_comment,
            has_insn: line.insn.is_some(), plabel: line.plabel, cont: line.cont,
            and_parts: self.and_parts.clone(),
        }
    }
}

fn render_span_source(
    insns: &[MInsn], span: SpanText, shapes: &Found, assembly: AssemblyContext<'_>,
    join_runs: bool,
) -> Option<Vec<SpanSourceLine>> {
    let saves = span_saves(insns, &span);
    let labels = span.labels.into_iter().collect();
    let mut lines = Vec::new();
    let mut previous_run = None;
    for (op, operation) in span.operations.into_iter().enumerate() {
        match operation {
            SpanOp::Line(line) => lines.push(SpanSourceLine {
                identity: MirrorLine {
                    text: line.text, nbytes: line.span.map_or(0, |(start, end)| end - start),
                    defs: line.defines.into_iter().collect(), refs: line.references.into_iter().collect(),
                    span: line.span, stmt: line.defines.is_none(), plabel: line.defines.is_some(),
                    cont: line.continuation, ..Default::default()
                },
                and_parts: Vec::new(),
            }),
            SpanOp::Assembler(indices) => {
                let run: Vec<_> = indices.into_iter()
                    .map(|index| insns.get(index).cloned()).collect::<Option<_>>()?;
                // TPC accepts a declared procedure label inside BASM.
                // Keep contiguous instructions together when a label
                // alone separates two runs, preserving its definition.
                let join = join_runs && previous_run.is_some_and(|prev| prev + 2 == op)
                    && lines.last().is_some_and(|line| line.identity.plabel
                        && !span.dead.contains(&line.identity.text));
                previous_run = Some(op);
                if join {
                    lines.remove(lines.len() - 2); // preceding assembler end
                    lines.last_mut()?.identity.text.insert_str(0, "  ");
                }
                lines.extend(marked_lines(&run, AssemblyContext {
                    labels: &labels,
                    ..assembly
                }, &saves).into_iter().skip(usize::from(join)).map(|line| SpanSourceLine {
                    identity: MirrorLine {
                        text: line.text, nbytes: line.bytes as i64, stmt: true,
                        span: line.span.filter(|_| line.instruction.is_some()),
                        insn: line.instruction.map(|index| run[index].clone()),
                        refs: line.reference.into_iter().collect(), jump_target: line.jump_target,
                        ..Default::default()
                    },
                    and_parts: Vec::new(),
                }));
            }
        }
    }
    let excluded = shapes.ors.values()
        .flat_map(|(_, _, header)| header.iter().cloned()).collect();
    lines.retain(|line| !span.dead.contains(&line.identity.text));
    let text = lines.iter().map(|line| line.identity.text.clone()).collect();
    for edit in fold_linked_lines(text, &excluded) {
        match edit {
            LineRewrite::Goto { index, jump, count, text } => {
                let transfer = &lines[jump].identity;
                lines[index] = merge_source_line(text, &lines[index].identity, transfer, &transfer.refs, Vec::new());
                lines.drain(index + 1..index + count);
            }
            LineRewrite::And { index, inner_end, text, parts } => {
                let outer = &lines[index].identity;
                lines[index] = merge_source_line(text, outer, &lines[index + 2].identity, &outer.refs, parts);
                for drop in [inner_end, index + 3, index + 2] {
                    lines.remove(drop);
                }
            }
            LineRewrite::Begin { index, text } => {
                lines[index].identity.text = text;
                lines.remove(index + 1);
            }
        }
    }
    lines.retain(|line| !span.dead.contains(&line.identity.text));
    Some(lines)
}

fn merge_source_line(
    text: String, head: &MirrorLine, tail: &MirrorLine, refs: &[i64], and_parts: Vec<String>,
) -> SpanSourceLine {
    SpanSourceLine {
        identity: MirrorLine {
            text, nbytes: head.nbytes + tail.nbytes,
            span: head.span.zip(tail.span).map(|((start, _), (_, end))| (start, end)),
            refs: refs.to_vec(), defs: head.defs.clone(), stmt: true, ..Default::default()
        },
        and_parts,
    }
}

pub struct AssemblyLine {
    pub text: String,
    pub bytes: usize,
    pub instruction: Option<usize>,
    pub reference: Option<i64>,
    pub definition: Option<i64>,
    pub span: Option<(i64, i64)>,
    pub jump_target: Option<i64>,
}

impl AssemblyLine {
    pub(crate) fn into_budget_line(self, insns: &[MInsn]) -> crate::s4::MirrorLine {
        crate::s4::MirrorLine {
            text: self.text,
            nbytes: self.bytes as i64,
            defs: self.definition.into_iter().collect(),
            refs: self.reference.into_iter().collect(),
            insn: self.instruction.map(|index| insns[index].clone()),
            span: self.span,
            jump_target: self.jump_target,
            ..Default::default()
        }
    }
}

pub fn render_special_body(
    insns: &[MInsn], context: &SpanCtx, comments: bool,
) -> Result<Vec<String>, &'static str> {
    if insns.iter().any(|insn| insn.far_call.is_some()) {
        return Err("far-call");
    }
    if insns.iter().any(|insn| insn.reloc) {
        return Err("reloc");
    }
    Ok(unit_assembler_body(insns, context, comments))
}

pub(crate) fn unit_assembler_body(insns: &[MInsn], context: &SpanCtx, comments: bool) -> Vec<String> {
    let code_units = context.code_units.iter().map(|(&segment, names)| (segment, names.clone())).collect();
    let entries = context.own_entries.iter()
        .map(|(&segment, names)| (segment, names.clone().into_iter().collect())).collect();
    let starts = context.spans.iter().copied().collect();
    assembler_lines(insns, AssemblyContext {
        code_units: &code_units, entries: &entries, system: context.system_seg,
        far_names: Some(&context.far_names),
        labels: &Default::default(), procedure_starts: &starts, paragraph: Some(context.paragraph),
        data_symbols: &Default::default(), data_names: &Default::default(), comments,
        assembler: context.profile.assembler,
    }).into_iter().map(|line| line.text).collect()
}

fn asm_text(text: impl Into<String>) -> AssemblyLine {
    AssemblyLine {
        text: text.into(), bytes: 0, instruction: None, reference: None,
        definition: None, span: None, jump_target: None,
    }
}

fn raw_assembler(insn: &MInsn, note: Option<&str>, program_listing: bool) -> AssemblyLine {
    let bytes = insn.encoded().iter().map(|&byte| {
        if program_listing { crate::s4::data_byte_text(byte) } else { format!("${byte:02X}") }
    }).collect::<Vec<_>>().join(", ");
    let mut text = format!("    db {bytes}");
    if let Some(annotated) = note.and_then(|note| crate::s4::trailing_note(&text, &insn.text(), note, 120)) {
        text = annotated;
    }
    crate::s1a::mark_loop(insn, &mut text);
    AssemblyLine {
        text, bytes: insn.raw.len(), span: Some((insn.addr, insn.end())),
        jump_target: insn.branch_target, ..asm_text("")
    }
}

/// Format a run as BASM, preserving relocation-bearing instructions and line identities.
pub fn assembler_lines(insns: &[MInsn], context: AssemblyContext<'_>) -> Vec<AssemblyLine> {
    marked_lines(insns, context, &saved_registers(insns, |_| true))
}

fn marked_lines(insns: &[MInsn], context: AssemblyContext<'_>, saves: &Evidence) -> Vec<AssemblyLine> {
    let mut lines = marked_items(insns, context, true, false, saves);
    if !lines.is_empty() {
        lines.insert(0, asm_text("  asm"));
        lines.push(asm_text("  end;"));
    }
    lines
}

pub(crate) fn assembler_items(
    insns: &[MInsn], context: AssemblyContext<'_>, local_labels: bool, program_listing: bool,
) -> Vec<AssemblyLine> {
    marked_items(insns, context, local_labels, program_listing, &saved_registers(insns, |_| true))
}

#[derive(Clone, Copy)]
enum MachineCode {
    Explicit(&'static str),
    Likely(&'static str),
}

type Evidence = HashMap<i64, MachineCode>;

pub(crate) const LIKELY: &str = "likely machine code:";

fn span_saves(insns: &[MInsn], span: &SpanText) -> Evidence {
    let mut asm = vec![false; insns.len()];
    for op in &span.operations {
        if let SpanOp::Assembler(run) = op {
            for &i in run {
                if let Some(slot) = asm.get_mut(i) { *slot = true }
            }
        }
    }
    saved_registers(insns, |i| asm[i])
}

// Inspect surviving instructions across runs. A push inside an expression
// can be a temporary; require evidence for the entire outer save sequence.
fn saved_registers(insns: &[MInsn], asm: impl Fn(usize) -> bool) -> Evidence {
    let mut marked = Evidence::new();
    let mut stack = Vec::new();
    let mut last_port = None;
    for (i, ins) in insns.iter().enumerate() {
        if i > 0 && ins.addr != insns[i - 1].end()
            || matches!(ins.mnemonic.as_str(), "ret" | "retf" | "iret" | "leave" | "enter")
        {
            stack.clear();
        }
        if !asm(i) {
            if ins.mnemonic == "out" { last_port = Some(i) }
            continue;
        }
        match ins.mnemonic.as_str() {
            "push" | "pushf" => stack.push(i),
            "pop" | "popf" => {
                let Some(start) = stack.pop() else { continue };
                let count = match (insns[start].encoded(), ins.encoded()) {
                    ([0x9c], [0x9d]) => 1 + (start + 1..i).take_while(|&j| asm(j)
                        && matches!(insns[j].encoded(), [0x50..=0x53 | 0x56 | 0x57 | 0x1e | 0x06])).count(),
                    // Interrupt entry saves CX before DX and builds a BP frame.
                    ([0x50], [0x58]) if i - start >= 7 && insns[start + 1..start + 4].iter()
                        .zip([0x53, 0x52, 0x1e]).all(|(ins, op)| ins.encoded() == [op]) => 4,
                    // Require a lifted port write and a final OUT using AL.
                    ([0x50], [0x58]) if last_port.is_some_and(|j| j > start) && asm(i - 1)
                        && matches!(insns[i - 1].encoded(), [0xe6, _] | [0xee]) => 1,
                    _ => continue,
                };
                if 2 * count <= i + 1 - start && (0..count).all(|k| {
                    let op = insns[start + k].encoded()[0];
                    let pop = if (0x50..=0x57).contains(&op) { op + 8 } else { op + 1 };
                    asm(start + k) && asm(i - k) && insns[i - k].encoded() == [pop]
                }) {
                    for j in start + count..=i - count {
                        if asm(j) && insns[j].id != crate::x86_ids::X86_INS_NOP {
                            marked.entry(insns[j].addr).or_insert(MachineCode::Likely("between saves and restores"));
                        }
                    }
                    for k in 0..count {
                        marked.insert(insns[start + k].addr, MachineCode::Explicit("matched save"));
                        marked.insert(insns[i - k].addr, MachineCode::Explicit("matched restore"));
                    }
                }
            }
            _ => {}
        }
    }
    marked
}

// A count loaded into CX followed by IN AL,DX / LOOP back to that IN.
// The count can be an immediate or a memory operand. A second entry into
// the loop could bypass the count or the read, so decline that inference.
fn port_delays(insns: &[MInsn], labels: &HashMap<i64, String>, notes: &mut Evidence) {
    use crate::x86_ids::X86_INS_LOOP;
    if !insns.iter().any(|ins| ins.id == X86_INS_LOOP) { return }
    let mut incoming = HashMap::new();
    for target in insns.iter().filter_map(|ins| ins.branch_target) {
        *incoming.entry(target).or_insert(0usize) += 1;
    }
    let mut previous_end = None;
    for (i, window) in insns.windows(3).enumerate() {
        let [count, read, branch] = window else { unreachable!() };
        if branch.id != X86_INS_LOOP || branch.encoded() != [0xe2, 0xfd] || branch.branch_target != Some(read.addr)
            || read.encoded() != [0xec] || count.end() != read.addr || read.end() != branch.addr
            || window.iter().any(|ins| ins.reloc) || incoming.get(&read.addr) != Some(&1)
            || labels.contains_key(&read.addr) || labels.contains_key(&branch.addr)
            || incoming.contains_key(&branch.addr)
        {
            continue;
        }
        match count.encoded() {
            [0xb9, _, _] => {}
            [0x8b, m, ..] if *m < 0xc0 && m & 0x38 == 0x08 => {}
            _ => continue,
        }
        notes.insert(count.addr, MachineCode::Likely("load CX for port delay"));
        notes.insert(read.addr, MachineCode::Likely("repeated port read for delay"));

        // The first delay leaves DX live. Only infer the intervening
        // write when it selects the adjacent port and the next delay
        // reads that same port without a reload or another entry.
        if let Some(start) = previous_end.filter(|&start| start + 3 == i) {
            if let [load, next, write] = &insns[start..i] {
                let loads_al = match load.encoded() {
                    [0xb0, _] | [0xa0, _, _] => true,
                    [0x8a, m, ..] => *m < 0xc0 && m & 0x38 == 0,
                    _ => false,
                };
                if loads_al && next.encoded() == [0x42] && write.encoded() == [0xee]
                    && (start..=i).all(|j| insns[j - 1].end() == insns[j].addr && !insns[j].reloc
                        && !labels.contains_key(&insns[j].addr) && !incoming.contains_key(&insns[j].addr))
                {
                    notes.insert(load.addr, MachineCode::Likely("load AL for port write"));
                    notes.insert(next.addr, MachineCode::Likely("advance DX to next port"));
                    notes.insert(write.addr, MachineCode::Likely("write between port delays"));
                }
            }
        }
        previous_end = Some(i + 3);
    }
}

fn marked_items(
    insns: &[MInsn], context: AssemblyContext<'_>, local_labels: bool, program_listing: bool,
    saves: &Evidence,
) -> Vec<AssemblyLine> {
    let Some(last) = insns.last() else { return Vec::new() };
    let end = last.end();
    let starts: HashSet<_> = insns.iter().map(|insn| insn.addr).collect();
    let labels: HashMap<_, _> = insns.iter().filter_map(|insn| {
        let target = insn.branch_target?;
        (local_labels && (target == end || starts.contains(&target)) && !context.labels.contains_key(&target))
            .then(|| (target, format!("@L{target:04X}")))
    }).collect();
    let mut rendered = labels.clone();
    rendered.extend(context.labels.iter().map(|(&offset, name)| (offset, name.clone())));
    // SetCBreak(False) emits a far call in TPC 7.0 and 7.01. Require the
    // complete direct DOS sequence before explaining the two arguments.
    let mut notes = Evidence::new();
    for window in insns.windows(3) {
        let [ax, dl, int] = window else { unreachable!() };
        if ax.encoded() == [0xb8, 1, 0x33] && dl.encoded() == [0xb2, 0] && int.encoded() == [0xcd, 0x21]
            && ax.end() == dl.addr && dl.end() == int.addr && !ax.reloc && !dl.reloc
            && !rendered.contains_key(&dl.addr) && !rendered.contains_key(&int.addr)
        {
            notes.insert(ax.addr, MachineCode::Likely("select DOS break control"));
            notes.insert(dl.addr, MachineCode::Likely("disable extended break checking"));
            notes.insert(int.addr, MachineCode::Explicit("SetCBreak(False) emits a far call"));
        }
    }
    port_delays(insns, context.labels, &mut notes);
    let mut lines = Vec::new();
    for (index, insn) in insns.iter().enumerate() {
        if let Some(label) = labels.get(&insn.addr) {
            lines.push(AssemblyLine { definition: Some(insn.addr), ..asm_text(format!("    {label}:")) });
        }
        let target = insn.branch_target;
        let resolved = target.filter(|target| rendered.contains_key(target));
        if !context.assembler {
            let mut note = crate::s1a::basm(
                insn, &rendered, context.system, Some(context.code_units), None,
                Some(context.entries), Some(context.data_symbols), Some(context.data_names),
            );
            annotate(&mut note, insn, saves, &notes);
            let note = note.replace(['{', '}'], "");
            if insn.reloc {
                let fill = vec!["$90"; insn.raw.len()].join(", ");
                let note = note.split("  ").next().unwrap_or_default().trim();
                lines.push(AssemblyLine {
                    text: format!("    db {fill} {{ {note} {} }}", crate::inline_text::DROPPED),
                    bytes: insn.raw.len(), instruction: Some(index), span: Some((insn.addr, insn.end())), ..asm_text("")
                });
                continue;
            }
            let bytes = insn.encoded().iter().map(|byte| format!("${byte:02X}")).collect::<Vec<_>>().join(", ");
            lines.push(AssemblyLine {
                text: if context.comments { format!("    db {bytes} {{ {} }}", note.trim()) } else { format!("    db {bytes}") },
                bytes: insn.raw.len(), instruction: Some(index),
                reference: resolved, span: Some((insn.addr, insn.end())), ..asm_text("")
            });
            continue;
        }
        if insn.id == X86_INS_CALL && !has_pfx(&insn.raw, b"\xf2")
            && insn.raw.len() == 3 && !insn.reloc && resolved.is_none()
        {
            if let Some(target) = target.filter(|target| context.procedure_starts.contains(target)) {
                let name = context.paragraph.and_then(|paragraph| context.entries.get(&paragraph))
                    .and_then(|entries| entries.get(&target)).cloned()
                    .unwrap_or_else(|| format!("P{target:04X}"));
                lines.push(AssemblyLine {
                    text: format!("    call near ptr {name}"), bytes: insn.raw.len(),
                    instruction: Some(index), span: Some((insn.addr, insn.end())), ..asm_text("")
                });
                continue;
            }
        }
        if insn.id == 0 || target.is_some() && resolved.is_none() {
            let note = if insn.id != 0 && context.comments {
                crate::s1a::db_note(insn, &rendered, context.system, context.far_names)
            } else {
                None
            };
            lines.push(raw_assembler(insn, note.as_deref(), program_listing));
            continue;
        }
        // Unit bodies use the actual displacement. A program listing keeps
        // shortenable_jump's extra margin for chunk and wrapper boundaries.
        let unshortenable = !program_listing && resolved.is_some_and(|target| {
            crate::s1a::shortenable_jump(insn)
                && i64::from((target - insn.end()) as i16).abs() > 127
        });
        let unbound_far = insn.far_call.is_some_and(|(target, _)| {
            !context.code_units.contains_key(&target)
        });
        if let Some(text) = segment_load(insn, &context) {
            lines.push(AssemblyLine {
                text, bytes: insn.raw.len(), instruction: Some(index),
                span: Some((insn.addr, insn.end())), ..asm_text("")
            });
            continue;
        }
        if unbound_far || !unshortenable && insn.far_call.is_none() {
            if let Some(note) = crate::s1a::db_note(insn, &rendered, context.system, context.far_names) {
                lines.push(raw_assembler(insn, context.comments.then_some(note.as_str()), program_listing));
                continue;
            }
        }
        let mut text = format!("    {}", crate::s1a::basm(
            insn, &rendered, context.system, Some(context.code_units),
            context.far_names.filter(|_| context.comments),
            Some(context.entries), Some(context.data_symbols), Some(context.data_names),
        ));
        annotate(&mut text, insn, saves, &notes);
        if !unshortenable && matches!(insn.id, X86_INS_INT | X86_INS_INT3) && context.comments
            && insn.encoded() != [0xcd, 0x21] && !saves.contains_key(&insn.addr) {
            let verdict = " { interrupt retained in assembly }";
            if text.chars().count() + verdict.len() <= 120 {
                text.push_str(verdict);
            }
        }
        lines.push(AssemblyLine {
            text, bytes: insn.raw.len(), instruction: Some(index), reference: resolved,
            span: Some((insn.addr, insn.end())), definition: None, jump_target: None,
        });
    }
    if let Some(label) = labels.get(&end) {
        lines.push(AssemblyLine { definition: Some(end), ..asm_text(format!("    {label}:")) });
    }
    lines
}

fn annotate(text: &mut String, insn: &MInsn, saves: &Evidence, notes: &Evidence) {
    if insn.id == crate::x86_ids::X86_INS_LOOP { return }
    let direct = (insn.encoded() == [0xcd, 0x21]).then_some(MachineCode::Explicit("direct DOS interrupt"));
    match notes.get(&insn.addr).copied().or(direct).or_else(|| saves.get(&insn.addr).copied()) {
        Some(MachineCode::Explicit(why)) => text.push_str(&format!(" {{ {why}; {} }}", crate::s1a::NO_LIFT)),
        Some(MachineCode::Likely(why)) => text.push_str(&format!(" {{ {LIKELY} {why} }}")),
        None => {}
    }
}

/// Load the segment of a unit through one of its routines. Data bytes would
/// lose the relocation.
fn segment_load(insn: &MInsn, context: &AssemblyContext<'_>) -> Option<String> {
    let (&[0xB8..=0xBF, low, high], true) = (insn.raw.as_slice(), insn.reloc) else { return None };
    let segment = i64::from(u16::from_le_bytes([low, high]));
    let (_, name) = context.entries.get(&segment)?.iter().filter(|(_, name)| !name.is_empty()).min()?;
    Some(format!("    mov {}, seg {name}", insn.op_str.split_once(',')?.0))
}

/// Build the pre-split tape, before adding delimiters around assembler runs.
pub fn span_budget_items(
    insns: &[MInsn], span: SpanText, assembly: AssemblyContext<'_>,
) -> Option<Vec<crate::s4::MirrorLine>> {
    use crate::s4::MirrorLine;

    let saves = span_saves(insns, &span);
    let labels = span.labels.into_iter().collect();
    let targets: HashSet<_> = insns.iter().filter_map(|insn| insn.branch_target).collect();
    let mut items = Vec::new();
    for operation in span.operations {
        match operation {
            SpanOp::Line(line) => {
                if span.dead.contains(&line.text) {
                    continue;
                }
                items.push(MirrorLine {
                    text: line.text,
                    nbytes: line.span.map_or(0, |(start, end)| end - start),
                    defs: line.defines.into_iter().chain(line.conditional_end.map(|addr| !addr)).collect(),
                    refs: line.references.into_iter().chain(line.conditional_start.map(|addr| !addr)).collect(),
                    span: line.span,
                    site: line.conditional_start.or_else(|| line.references.and(line.span.map(|span| span.0))),
                    extra_cost: line.extra_cost,
                    stmt: line.defines.is_none() && !line.continuation,
                    plabel: line.defines.is_some(),
                    cont: line.continuation,
                    // Keep the label boundary for layout even when the
                    // original jump is now a Pascal statement.
                    main_branch_target: line.span.is_some_and(|(start, _)| targets.contains(&start)),
                    ..MirrorLine::default()
                });
            }
            SpanOp::Assembler(indices) => {
                let run: Vec<_> = indices.into_iter()
                    .map(|index| insns.get(index).cloned()).collect::<Option<_>>()?;
                items.extend(marked_items(&run, AssemblyContext { labels: &labels, ..assembly }, true, true, &saves)
                    .into_iter().map(|line| line.into_budget_line(&run)));
            }
        }
    }
    Some(items)
}

fn is_call(insn: &MInsn) -> bool {
    insn.id == X86_INS_LCALL || insn.id == X86_INS_CALL && !has_pfx(&insn.raw, b"\xf2")
}

struct Emitter<'a> {
    insns: &'a [MInsn],
    shapes: &'a Found,
    by_addr: HashMap<i64, usize>,
    converted: HashSet<i64>,
    labels: IndexMap<i64, String>,
    used: HashSet<i64>,
    repeats_at: HashMap<i64, i64>,
    operations: Vec<SpanOp>,
    pending: Vec<usize>,
    end: i64,
}

impl Emitter<'_> {
    // A flat Pascal lift can split a previously local loop across two
    // assembler statements. A Pascal label can prefix the target run,
    // but must not sever another local edge.
    fn cross_run_labels(&self) -> Vec<i64> {
        let mut runs = HashMap::new();
        let mut region = 0;
        let mut enclosing = Vec::new();
        for (index, op) in self.operations.iter().enumerate() {
            match op {
                SpanOp::Assembler(run) => {
                    for &i in run {
                        runs.insert(self.insns[i].addr, (region, index));
                    }
                }
                // A branch can span a complete Pascal conditional. Keep
                // each arm separate and restore the outer scope at its end.
                SpanOp::Line(line) if line.conditional_start.is_some() => {
                    enclosing.push(region);
                    region = index + 1;
                }
                SpanOp::Line(line) if line.conditional_end.is_some() => {
                    region = enclosing.pop().unwrap_or(index + 1);
                }
                SpanOp::Line(line) if line.defines.is_some() || line.continuation
                    || line.span.is_some_and(|(addr, _)| self.shapes.flats.contains_key(&addr)) => {}
                SpanOp::Line(_) => region = index + 1,
            }
        }
        let mut targets = Vec::new();
        for insn in self.insns {
            let Some(target) = insn.branch_target else { continue };
            if !matches!(insn.raw.as_slice(), [0x70..=0x7f | 0xeb, _] | [0xe9, _, _])
                || insn.reloc || crate::s1a::shortenable_jump(insn) || self.labels.contains_key(&target)
            {
                continue;
            }
            let Some(&(scope, source)) = runs.get(&insn.addr) else { continue };
            // No instruction starts at the end of the body. A label before
            // `end` stands for it, unless the run reaches it.
            if target == self.end {
                let SpanOp::Assembler(run) = &self.operations[source] else { unreachable!() };
                if self.insns[*run.last().unwrap()].end() != target && matches!(insn.raw.as_slice(), [0x70..=0x7f, _]) {
                    targets.push(target);
                }
                continue;
            }
            let Some(&(other, dest)) = runs.get(&target) else { continue };
            if scope != other || source == dest {
                continue;
            }
            let SpanOp::Assembler(run) = &self.operations[dest] else { unreachable!() };
            let start = self.insns[run[0]].addr;
            let end = self.insns[*run.last().unwrap()].end();
            if run.iter().any(|&i| {
                let local = &self.insns[i];
                local.branch_target.is_some_and(|to| (start..=end).contains(&to)
                    && (to == target && is_call(local) || to != target && (local.addr < target) != (to < target)))
            }) {
                continue;
            }
            targets.push(target);
        }
        targets
    }

    fn statement(&mut self, text: &str, span: Option<(i64, i64)>) {
        self.operations.push(SpanOp::Line(SpanLine { text: text.to_owned(), span, ..SpanLine::default() }));
    }

    fn last_line(&mut self) -> &mut SpanLine {
        let Some(SpanOp::Line(line)) = self.operations.last_mut() else { unreachable!() };
        line
    }

    fn label(&mut self, offset: i64) {
        if let Some(name) = self.labels.get(&offset) {
            self.operations.push(SpanOp::Line(SpanLine {
                text: format!("  {name}:"), defines: Some(offset), ..SpanLine::default()
            }));
        }
    }

    fn continuation(&mut self, text: &str) {
        self.operations.push(SpanOp::Line(SpanLine {
            text: text.to_owned(), continuation: true, ..SpanLine::default()
        }));
    }

    fn flush(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        for &index in &self.pending {
            let insn = &self.insns[index];
            if !is_call(insn) {
                if let Some(target) = insn.branch_target.filter(|target| self.labels.contains_key(target)) {
                    self.used.insert(target);
                }
            }
        }
        self.operations.push(SpanOp::Assembler(std::mem::take(&mut self.pending)));
    }

    fn emit_arms(&mut self, addr: i64, body: i64, end: i64, level: usize) -> Option<()> {
        if let Some(&(otherwise, join, tail)) = self.shapes.elses.get(&addr) {
            if end != join {
                return None;
            }
            self.emit_range(body, tail, level + 1)?;
            // A nested block can leave through the jump over the else arm.
            self.label(tail);
            self.statement("  end else begin", Some((tail, otherwise)));
            self.emit_range(otherwise, join, level + 1)
        } else {
            self.emit_range(body, end, level + 1)
        }
    }

    fn emit_range(&mut self, lo: i64, hi: i64, level: usize) -> Option<()> {
        if level > 256 {
            return None;
        }
        let Some(&start) = self.by_addr.get(&lo) else {
            self.flush();
            return Some(());
        };
        let mut position = start;
        while let Some(insn) = self.insns.get(position).filter(|insn| insn.addr < hi) {
            let addr = insn.addr;
            if self.labels.contains_key(&addr) && !self.converted.contains(&addr) {
                self.flush();
                self.label(addr);
            }
            if let Some(&end) = self.repeats_at.get(&addr) {
                if end > hi {
                    return None;
                }
                self.flush();
                self.statement("  repeat", None);
            }
            let stop = if let Some((body, tail, end, header, ..)) = self.shapes.fors.get(&addr) {
                if *end > hi {
                    return None;
                }
                self.flush();
                self.label(addr);
                self.statement(header, Some((addr, *body)));
                self.statement("  begin", None);
                self.emit_range(*body, *tail, level + 1)?;
                self.label(*tail);
                self.statement("  end;", Some((*tail, *end)));
                *end
            } else if let Some((first_test, end, header, arms, otherwise)) = self.shapes.cases.get(&addr) {
                if *end > hi {
                    return None;
                }
                self.flush();
                self.label(addr);
                self.statement(header, Some((addr, *first_test)));
                for (index, (test, body, body_end, exit, label)) in arms.iter().enumerate() {
                    self.statement(&format!("  {label}: begin"), Some((*test, *body)));
                    self.emit_range(*body, *body_end, level + 1)?;
                    if let Some(target) = exit {
                        self.label(*target);
                    }
                    let exit_bytes = exit.map(|exit| {
                        (exit, arms.get(index + 1).map(|arm| arm.0).or(*otherwise).unwrap_or(*end))
                    });
                    self.statement("  end;", exit_bytes);
                }
                if let Some(otherwise) = otherwise {
                    self.statement("  else begin", None);
                    self.emit_range(*otherwise, *end, level + 1)?;
                    self.statement("  end;", None);
                }
                self.statement("  end;", None);
                *end
            } else if let Some((end, lines)) = self.shapes.flats.get(&addr) {
                if *end > hi {
                    return None;
                }
                self.flush();
                self.label(addr);
                let (first, rest) = lines.split_first()?;
                self.statement(first, Some((addr, *end)));
                self.last_line().extra_cost = self.shapes.write_costs.get(&addr).copied().unwrap_or_default();
                for line in rest {
                    self.continuation(line);
                }
                *end
            } else if let Some((end, statement, header_end)) = self.shapes.conds.get(&addr) {
                if *end > hi {
                    return None;
                }
                self.flush();
                self.label(addr);
                // The raw Random comparison row supplies a complete `if`
                // to commit_cond, which wraps it again. A single conditional
                // node emits one header. Nested nodes render recursively.
                let statement = statement.strip_prefix("  if ")
                    .and_then(|s| s.strip_suffix(" then"))
                    .filter(|s| s.starts_with("  if ") && s.ends_with(" then"))
                    .unwrap_or(statement);
                self.statement(statement, Some((addr, *header_end)));
                self.last_line().conditional_start = Some(addr);
                self.statement("  begin", None);
                self.emit_arms(addr, *header_end, *end, level)?;
                self.statement("  end;", None);
                self.last_line().conditional_end = Some(addr);
                *end
            } else if let Some((head, end, header)) = self.shapes.ors.get(&addr) {
                if *end > hi {
                    return None;
                }
                self.flush();
                self.label(addr);
                let (first, rest) = header.split_first()?;
                self.statement(first, Some((addr, *head)));
                self.last_line().conditional_start = Some(addr);
                for line in rest {
                    self.continuation(line);
                }
                self.statement("  begin", None);
                self.emit_arms(addr, *head, *end, level)?;
                self.statement("  end;", None);
                self.last_line().conditional_end = Some(addr);
                *end
            } else if let Some((target, statement, end)) = self.shapes.gotos.get(&addr) {
                if *end > hi {
                    return None;
                }
                self.flush();
                self.label(addr);
                let transfer = statement.ends_with("Continue;") || statement.ends_with("Break;");
                self.operations.push(SpanOp::Line(SpanLine {
                    text: statement.clone(), span: Some((addr, *end)),
                    references: Some(*target).filter(|_| !transfer), ..SpanLine::default()
                }));
                if *target < self.end && !transfer {
                    self.used.insert(*target);
                }
                *end
            } else if let Some((top, end, statement)) = self.shapes.repeats.get(&addr) {
                if *top < lo || *end > hi {
                    return None;
                }
                self.flush();
                self.label(addr);
                self.statement(statement, Some((addr, *end)));
                *end
            } else {
                if !self.shapes.dropped.contains(&(position as i64)) {
                    self.pending.push(position);
                }
                position += 1;
                continue;
            };
            position = self.by_addr.get(&stop).copied().unwrap_or(self.insns.len());
            if stop <= addr {
                return None;
            }
        }
        self.flush();
        Some(())
    }
}

/// Lay out Pascal statements and retain unconverted instructions as assembler runs.
pub fn structure_span(insns: &[MInsn], shapes: &Found, start: i64, end: i64) -> Option<SpanText> {
    structure_span_for_source(insns, shapes, start, end, false)
}

fn structure_span_for_source(
    insns: &[MInsn], shapes: &Found, start: i64, end: i64, promote_labels: bool,
) -> Option<SpanText> {
    let converted: HashSet<_> = shapes.flats.keys().chain(shapes.conds.keys())
        .chain(shapes.ors.keys()).chain(shapes.gotos.keys()).chain(shapes.fors.keys())
        .chain(shapes.cases.keys()).copied().chain(shapes.fors.values().map(|shape| shape.1))
        .chain(shapes.cases.values().flat_map(|case| case.3.iter().filter_map(|arm| arm.3)))
        .collect();
    let mut labels = IndexMap::new();
    for insn in insns {
        if let Some(target) = insn.branch_target {
            if !is_call(insn) && converted.contains(&target) && !crate::s1a::shortenable_jump(insn) {
                labels.entry(target).or_insert_with(|| format!("L{target:04X}"));
            }
        }
    }
    for &(target, _, _) in shapes.gotos.values() {
        labels.entry(target).or_insert_with(|| format!("L{target:04X}"));
    }
    let mut emitter = Emitter {
        insns, shapes, labels, converted, end,
        by_addr: insns.iter().enumerate().map(|(index, insn)| (insn.addr, index)).collect(),
        used: HashSet::new(),
        repeats_at: shapes.repeats.values().map(|&(top, stop, _)| (top, stop)).collect(),
        operations: Vec::new(), pending: Vec::new(),
    };
    let emit = |emitter: &mut Emitter<'_>| {
        for line in &shapes.pool {
            emitter.statement(line, None);
        }
        emitter.emit_range(start, end, 0)
    };
    emit(&mut emitter)?;
    if promote_labels && !shapes.flats.is_empty() {
        let added = emitter.cross_run_labels();
        if !added.is_empty() {
            for target in added {
                emitter.labels.insert(target, format!("L{target:04X}"));
            }
            emitter.operations.clear();
            emitter.used.clear();
            emit(&mut emitter)?;
        }
    }
    let mut trailing: Vec<_> = emitter.used.iter().copied().filter(|&target| target >= end).collect();
    trailing.sort_unstable();
    for target in trailing {
        emitter.label(target);
    }
    let live = emitter.labels.iter().filter(|&(&address, _)| emitter.used.contains(&address))
        .map(|(&address, name)| (address, name.clone())).collect();
    let dead = emitter.labels.iter().filter(|&(&address, _)| !emitter.used.contains(&address))
        .map(|(_, name)| format!("  {name}:")).collect();
    Some(SpanText { operations: emitter.operations, labels: emitter.labels, live, dead })
}

pub enum LineRewrite {
    Goto { index: usize, jump: usize, count: usize, text: String },
    And { index: usize, inner_end: usize, text: String, parts: Vec<String> },
    Begin { index: usize, text: String },
}

fn indentation(text: &str) -> &str {
    &text[..text.len() - text.trim_start_matches(crate::span::py_space).len()]
}

fn trimmed(text: &str) -> &str { text.trim_matches(crate::span::py_space) }

fn goto_rewrite(lines: &[String], excluded: &HashSet<String>, index: usize) -> Option<(usize, String)> {
    static LABEL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^jmp (L[0-9A-F]{4})$").unwrap());
    let head = &lines[index];
    if excluded.contains(head) || head.contains(") or (") {
        return None;
    }
    let stripped = trimmed(head);
    let (condition, tail, count) = if let Some(condition) = stripped.strip_suffix(" then begin") {
        (condition, index + 1, 5)
    } else if let Some(condition) = stripped.strip_suffix(" then") {
        if trimmed(lines.get(index + 1)?) != "begin" {
            return None;
        }
        (condition, index + 2, 6)
    } else {
        return None;
    };
    let condition = condition.strip_prefix("if ")?;
    let tail = lines.get(tail..tail + 4)?;
    if trimmed(&tail[0]) != "asm" || trimmed(&tail[2]) != "end;" || trimmed(&tail[3]) != "end;" {
        return None;
    }
    let label = LABEL.captures(trimmed(&tail[1]))?.get(1)?.as_str();
    let text = format!("{}if {condition} then goto {label};", indentation(head));
    (text.chars().count() <= 127).then_some((count, text))
}

fn inner_if_end(lines: &[String], start: usize) -> Option<usize> {
    static CASE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:case .+ of|else begin|(?:'[^']*'|#\d+|-?\d+): begin)$").unwrap()
    });
    let mut depth = 1;
    let mut asm = false;
    for (index, line) in lines.iter().enumerate().skip(start) {
        let text = trimmed(line);
        if text.starts_with('{') {
            continue;
        }
        if text == "asm" {
            asm = true;
        } else if text == "end;" && asm {
            asm = false;
        } else if !asm && (text == "begin" || CASE.is_match(text)) {
            depth += 1;
        } else if !asm && text == "end;" {
            depth -= 1;
            if depth == 0 {
                return Some(index);
            }
        } else if !asm && depth == 1 && text.starts_with("end else") {
            return None;
        }
    }
    None
}

fn and_rewrite(
    lines: &[String], parts: &[Option<Vec<String>>], index: usize,
) -> Option<(usize, String, Vec<String>)> {
    let outer = parts.get(index)?.as_ref()?;
    let inner = parts.get(index + 2)?.as_ref()?;
    if trimmed(lines.get(index + 1)?) != "begin" || trimmed(lines.get(index + 3)?) != "begin" {
        return None;
    }
    let end = inner_if_end(lines, index + 4)?;
    if trimmed(lines.get(end + 1)?) != "end;" {
        return None;
    }
    let parts: Vec<_> = outer.iter().chain(inner).cloned().collect();
    let conditions = parts.iter().map(|part| {
        crate::source_conditions::operand(part).unwrap_or_else(|| format!("({part})"))
    }).collect::<Vec<_>>().join(" and ");
    let text = format!("{}if {conditions} then", indentation(&lines[index]));
    (text.chars().count() <= 127).then_some((end, text, parts))
}

/// Produce source edits in application order, with the indices needed to retain line identities.
pub fn fold_linked_lines(mut lines: Vec<String>, excluded: &HashSet<String>) -> Vec<LineRewrite> {
    fold_linked_lines_in_place(&mut lines, excluded)
}

pub(crate) fn fold_linked_lines_in_place(lines: &mut Vec<String>, excluded: &HashSet<String>) -> Vec<LineRewrite> {
    let mut operations = Vec::new();
    let mut index = 0;
    while index + 4 < lines.len() {
        if let Some((count, text)) = goto_rewrite(&lines, excluded, index) {
            lines[index].clone_from(&text);
            lines.drain(index + 1..index + count);
            operations.push(LineRewrite::Goto { index, jump: index + count - 3, count, text });
        }
        index += 1;
    }
    let mut parts: Vec<_> = lines.iter().map(|line| {
        if excluded.contains(line) {
            return None;
        }
        let condition = trimmed(line).strip_prefix("if ")?.strip_suffix(" then")?;
        Some(vec![condition.to_owned()])
    }).collect();
    loop {
        let mut changed = false;
        for index in (0..lines.len()).rev() {
            if let Some((inner_end, text, joint)) = and_rewrite(&lines, &parts, index) {
                lines[index].clone_from(&text);
                parts[index] = Some(joint.clone());
                for position in [inner_end, index + 3, index + 2] {
                    lines.remove(position);
                    parts.remove(position);
                }
                operations.push(LineRewrite::And { index, inner_end, text, parts: joint });
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut index = 1;
    while index < lines.len() {
        let previous = &lines[index - 1];
        let tail = previous.trim_end_matches(crate::span::py_space);
        if !trimmed(previous).starts_with('{') && trimmed(&lines[index]) == "begin"
            && (tail.ends_with(" then") || ["for ", "while "].iter().any(|head| trimmed(previous).starts_with(head))
                && tail.ends_with(" do"))
            && previous.chars().count() + 6 <= 127
        {
            let text = format!("{previous} begin");
            lines[index - 1].clone_from(&text);
            lines.remove(index);
            operations.push(LineRewrite::Begin { index: index - 1, text });
        } else {
            index += 1;
        }
    }
    operations
}
