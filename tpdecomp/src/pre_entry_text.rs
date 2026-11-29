//! Preserve byte ownership when pre-entry source moves into procedure pieces.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::exe::{PreEntryKind, PreEntryLayout, pre_entry_return_width};
use crate::frame_layout::LocalDeclarations;
use crate::model::ParamSlotMirror;
use crate::s1b::{SpanCtx, VsinkVote};
use crate::s4::{MirrorLine, STATEMENT_TARGET, data_byte_text, group_metric, instruction_as_data};
use crate::s6::{MInsn, disassemble_rs};
use crate::span_text::{AssemblyContext, ConvertedSpan, assembler_items, chain_temps_land, convert_linked_span};

fn data_lines(
    data: &[u8], start: i64, end: i64, indent: &str, strings_from: i64,
) -> Vec<MirrorLine> {
    let bytes = &data[start as usize..end as usize];
    let prefix = format!("{indent}db");
    let mut text = prefix.clone();
    let mut lines = Vec::new();
    let mut offset = 0;
    let mut line_start = start;
    while offset < bytes.len() {
        let item_offset = offset;
        let byte = bytes[offset];
        let item = if start + offset as i64 >= strings_from && (0x20..=0x7E).contains(&byte) {
            let mut literal = String::from("'");
            while let Some(&byte) = bytes.get(offset).filter(|&&byte| (0x20..=0x7E).contains(&byte)) {
                let quote = byte == b'\'';
                if literal.len() + usize::from(quote) + 2 > 64 {
                    break;
                }
                literal.push(char::from(byte));
                if quote {
                    literal.push('\'');
                }
                offset += 1;
            }
            literal.push('\'');
            literal
        } else {
            offset += 1;
            data_byte_text(byte)
        };
        let item_start = start + item_offset as i64;
        if line_start < item_start && text.len() + 2 + item.len() > 120 {
            lines.push(MirrorLine {
                text, nbytes: item_start - line_start, span: Some((line_start, item_start)),
                ..MirrorLine::default()
            });
            text = prefix.clone();
            line_start = item_start;
        }
        text.push_str(if line_start == item_start { " " } else { ", " });
        text.push_str(&item);
    }
    if line_start < end {
        lines.push(MirrorLine {
            text, nbytes: end - line_start, span: Some((line_start, end)),
            ..MirrorLine::default()
        });
    }
    lines
}

/// Emit raw pre-entry regions with exact byte spans and placeable branch labels.
pub fn pre_entry_asm_items(
    data: &[u8], layout: &PreEntryLayout, references: &HashSet<i64>,
    hoisted: &HashSet<i64>, context: AssemblyContext<'_>,
) -> Vec<MirrorLine> {
    let mut labels: HashMap<_, _> = context.labels.iter()
        .filter(|&(&offset, _)| layout.label_placeable(offset))
        .map(|(&offset, name)| (offset, name.clone())).collect();
    let mut referenced = references.clone();
    for region in &layout.regions {
        if let PreEntryKind::Code(code) = &region.kind {
            referenced.extend(crate::exe::string_references(code).0);
            for target in code.iter().filter_map(|insn| insn.branch_target) {
                if layout.label_placeable(target) {
                    labels.entry(target).or_insert_with(|| format!("@L{target:04X}"));
                }
            }
        }
    }
    let mut sorted: Vec<_> = labels.keys().copied().collect();
    sorted.sort_unstable();
    let mut lines = Vec::new();
    let define = |lines: &mut Vec<MirrorLine>, offset| {
        if let Some(label) = labels.get(&offset) {
            lines.push(MirrorLine {
                text: format!("    {label}:"), defs: vec![offset],
                ..MirrorLine::default()
            });
        }
    };
    for region in &layout.regions {
        let (start, end) = (region.start, region.end);
        let mut strings_from = i64::MAX;
        let note = match &region.kind {
            PreEntryKind::Literal(bytes) => {
                if hoisted.contains(&start) {
                    continue;
                }
                strings_from = start + 1;
                let label = crate::exe::string_kind(start, bytes, &referenced);
                format!("{{ {label} at {start:04X}h }}")
            }
            kind => {
                let label = match kind {
                    PreEntryKind::Code(_) => "code",
                    PreEntryKind::Relocations => "relocation fixups",
                    _ => "unclassified",
                };
                format!("{{ {label} at {start:04X}h..{end:04X}h }}")
            }
        };
        if context.comments {
            lines.push(MirrorLine { text: note, is_comment: true, ..MirrorLine::default() });
        }
        if let PreEntryKind::Code(code) = &region.kind {
            for line in assembler_items(code, AssemblyContext { labels: &labels, ..context }, false) {
                if let Some((offset, _)) = line.span {
                    define(&mut lines, offset);
                }
                lines.push(line.into_budget_line(code));
            }
            continue;
        }
        let first = sorted.partition_point(|&offset| offset <= start);
        let last = sorted.partition_point(|&offset| offset < end);
        let mut offset = start;
        for cut in sorted[first..last].iter().copied().chain([end]) {
            define(&mut lines, offset);
            lines.extend(data_lines(data, offset, cut, "    ", strings_from));
            offset = cut;
        }
    }
    lines
}

/// Group source lines with the procedure whose address range owns them.
/// Returns replaced by the compiler are removed from the source tape.
pub fn split_pre_entry_pieces(
    data: &[u8], layout: &PreEntryLayout, items: Vec<MirrorLine>, parameter_ends: &HashSet<i64>,
) -> Result<Vec<Vec<MirrorLine>>, &'static str> {
    let references = items.iter().flat_map(|line| line.refs.iter().copied()).collect();
    let bounds = layout.piece_bounds(data, &references, parameter_ends);
    let mut pieces = split_chunks(data, items, &bounds)?;
    for (piece, &(_, end)) in pieces.iter_mut().zip(&bounds) {
        let width = pre_entry_return_width(data, end, &references, parameter_ends);
        if width == 0 {
            continue;
        }
        let start = end - width;
        while piece.last().is_some_and(|line| line.span == Some((start, end))) {
            piece.pop();
        }
        if let Some(line) = piece.last().filter(|line| line.insn.is_none() && !line.stmt) {
            if let Some((low, high)) = line.span.filter(|&(_, high)| high == end) {
                if low < start && start < high {
                    piece.pop();
                    piece.extend(data_lines(data, low, start, "    ", low));
                }
            }
        }
    }
    pieces.retain(|piece| !piece.is_empty());
    Ok(pieces)
}

fn split_chunks(
    data: &[u8], items: Vec<MirrorLine>, bounds: &[(i64, i64)],
) -> Result<Vec<Vec<MirrorLine>>, &'static str> {
    let mut pieces: Vec<_> = bounds.iter().map(|_| Vec::new()).collect();
    let mut pending = Vec::new();
    for line in items {
        let Some((start, end)) = line.span else {
            pending.push(line);
            continue;
        };
        if start < 0 || start > end || end > data.len() as i64 {
            return Err("pre-entry span outside code segment");
        }
        let index = bounds.partition_point(|&(_, high)| high <= start)
            .min(bounds.len() - 1);
        pieces[index].append(&mut pending);
        if end <= bounds[index].1 {
            pieces[index].push(line);
            continue;
        }
        if line.insn.is_some() || line.stmt || !line.defs.is_empty() || !line.refs.is_empty() {
            return Err("procedure boundary crosses an instruction or statement");
        }
        let indent = &line.text[..line.text.len() - line.text.trim_start().len()];
        for (piece, &(low, high)) in pieces[index..].iter_mut().zip(&bounds[index..]) {
            let from = start.max(low);
            let to = end.min(high);
            if from >= to {
                break;
            }
            piece.extend(data_lines(data, from, to, indent, from));
        }
    }
    pieces.last_mut().unwrap().append(&mut pending);
    Ok(pieces)
}

#[cfg(all(test, not(feature = "python")))]
mod native_chunk_grouping {
    use super::*;

    #[test]
    fn split_chunks_flushes_notes_with_content() {
        let items = vec![
            MirrorLine { text: "{ rec }".into(), is_comment: true, ..Default::default() },
            MirrorLine { text: "    db 01h".into(), nbytes: 1, span: Some((0, 1)), ..Default::default() },
            MirrorLine { text: "  @L0001:".into(), defs: vec![1], ..Default::default() },
            MirrorLine { text: "    ret".into(), nbytes: 1, span: Some((1, 2)), ..Default::default() },
        ];
        let parts = split_chunks(b"\x01\xc3", items, &[(0, 1), (1, 2)]).unwrap();
        let text: Vec<Vec<_>> = parts.iter().map(|part| part.iter().map(|line| line.text.as_str()).collect()).collect();
        assert_eq!(text, [["{ rec }", "    db 01h"], ["  @L0001:", "    ret"]]);
    }
}

pub(crate) struct ParameterHeader {
    pub start: i64,
    pub records: Vec<i64>,
    pub declaration: String,
    pub pool: Vec<String>,
}

/// Check that a shell owns all bytes in its preceding literal run.
pub(crate) fn run_records_tile(data: &[u8], run_start: i64, start: i64, records: &[i64]) -> bool {
    let mut records = records.to_vec();
    records.sort_unstable();
    let mut cursor = run_start;
    for record in records {
        if record != cursor || cursor >= start {
            return false;
        }
        let Some(&length) = usize::try_from(record).ok().and_then(|offset| data.get(offset)) else {
            return false;
        };
        cursor += i64::from(length) + 1;
    }
    cursor == start
}

fn pool_gap(
    data: &[u8], low: i64, high: i64, references: &HashSet<i64>,
    relocations: &HashSet<i64>, string_var: Option<&str>,
) -> Option<(Vec<i64>, Vec<String>)> {
    let mut at = low;
    let mut seen = HashSet::new();
    let mut pool = Vec::new();
    let mut records = Vec::new();
    while at < high {
        let len = i64::from(*data.get(at as usize)?);
        let end = at + len + 1;
        if end > high || (at..end).any(|byte| references.contains(&byte) || relocations.contains(&byte)) {
            return None;
        }
        let text = data.get(at as usize + 1..end as usize)?;
        if !seen.insert(text) {
            return None;
        }
        let mut statements = crate::s1b_help::pool_statement_lines(text, string_var)?;
        // _record_gap accepts only the single-line _pool_statement form.
        if statements.len() != 1 {
            return None;
        }
        pool.append(&mut statements);
        records.push(at);
        at = end;
    }
    Some((records, pool))
}

/// Disassemble located top-level spans in reference scan order.
fn located_spans(data: &[u8], spans: &[(i64, i64)], relocations: &HashSet<i64>) -> IndexMap<i64, Vec<MInsn>> {
    let mut located = IndexMap::new();
    let mut previous_end = 0;
    for &(start, end) in spans {
        if start < previous_end {
            continue;
        }
        let Some(bytes) = data.get(start as usize..end as usize) else { continue };
        located.insert(start, disassemble_rs(bytes, start, relocations));
        previous_end = end;
    }
    located
}

/// Recover caller-backed slots for every near `ret N` pre-entry frame.
///
/// The piece-cut rules are applied after this pass. A frame with no legal
/// piece cut still provides parameter evidence to the whole-shell scan.
pub fn recover_pre_entry_params(
    data: &[u8], layout: &PreEntryLayout, relocations: &HashSet<i64>,
    helpers: &HashMap<i64, String>, variables: &IndexMap<i64, (String, String)>, main: &[MInsn],
) -> IndexMap<i64, (Vec<ParamSlotMirror>, i64)> {
    use crate::span::has_pfx;
    use crate::x86_ids::{X86_INS_CALL, X86_INS_ENTER};

    let bodies = located_spans(data, &layout.spans, relocations);
    let mut caller_pushes = HashMap::<i64, Vec<i64>>::new();
    for stream in std::iter::once(main).chain(bodies.values().map(Vec::as_slice)) {
        for (index, insn) in stream.iter().enumerate() {
            if insn.id != X86_INS_CALL || has_pfx(&insn.raw, b"\xf2") {
                continue;
            }
            let Some((target, callee)) = insn.branch_target.and_then(|target| bodies.get_key_value(&target)) else {
                continue;
            };
            let far = callee.last().is_some_and(|tail| matches!(tail.raw.as_slice(), [0xCA, _, _]));
            let pushes = crate::s3::call_push_total(&stream[..index], far);
            caller_pushes.entry(*target).or_default().push(pushes);
        }
    }
    let long_globals = variables.iter().filter_map(|(&offset, (_, kind))| {
        (kind == "longint").then_some(offset)
    }).collect();
    let mut recovered = IndexMap::new();
    for (start, full) in bodies {
        if full.len() < 4 || !matches!(full[full.len() - 2].raw.as_slice(), [0x5D] | [0xC9]) {
            continue;
        }
        let head = if full[0].id == X86_INS_ENTER && matches!(full[0].raw.as_slice(), [_, _, _, 0]) {
            1
        } else if full[0].raw == [0x55] && full[1].raw == [0x89, 0xE5] {
            2
        } else {
            continue;
        };
        let [0xC2, lo, hi] = full.last().unwrap().raw.as_slice() else { continue };
        let popped = i64::from(u16::from_le_bytes([*lo, *hi]));
        let pushes = caller_pushes.get(&start).map(Vec::as_slice).unwrap_or_default();
        if let Ok((slots, _)) = crate::param_recovery::recover_parameters(
            &full[head..full.len() - 2], popped, false, pushes, &long_globals, helpers, &[],
        ) {
            recovered.insert(start, (slots, popped));
        }
    }
    recovered
}

#[derive(Clone)]
pub struct PreEntryShell {
    pub checked: bool,
    pub locals: LocalDeclarations,
    pub result: Option<&'static str>,
}

pub struct PreEntryCandidate {
    pub start: i64,
    pub end: i64,
    pub run_start: i64,
    pub records: Vec<i64>,
    pub lines: Vec<MirrorLine>,
    pub labels: IndexMap<i64, String>,
    pub slots: Vec<ParamSlotMirror>,
    pub shell: Option<PreEntryShell>,
    pub sized_frame: bool,
    pub has_params: bool,
    pub needs_vrelax: bool,
    pub votes: Vec<VsinkVote>,
}

pub struct PreEntryScan {
    pub entries: BTreeSet<i64>,
    pub candidates: Vec<PreEntryCandidate>,
    pub rejected: Vec<(i64, String)>,
}

/// Convert called near spans, using the same frame and statement backend as units.
///
/// `context` supplies the array, cross-call, and data-layout facts harvested
/// by the bundle. Local facts and literal runs are derived here per span.
pub fn scan_pre_entry_spans(
    data: &[u8], layout: &PreEntryLayout, relocations: &HashSet<i64>, main: &[MInsn],
    mut context: SpanCtx, protected_literals: &HashSet<i64>, comments: bool,
) -> PreEntryScan {
    use crate::x86_ids::{X86_INS_CALL, X86_INS_ENTER, X86_INS_LCALL};

    let bodies = located_spans(data, &layout.spans, relocations);
    let mut entries = BTreeSet::new();
    for ins in main.iter().chain(bodies.values().flatten()) {
        if ins.id == X86_INS_CALL && ins.raw.first() == Some(&0xE8) && !ins.reloc {
            if let Some(target) = ins.branch_target.filter(|target| bodies.contains_key(target)) {
                entries.insert(target);
            }
        }
    }
    let helper_names = context.helpers.iter().map(|(&offset, helper)| (offset, helper.name.clone())).collect();
    let recovered = recover_pre_entry_params(data, layout, relocations, &helper_names, &context.variables, main);
    context.params = recovered.into_iter().map(|(start, (slots, _))| (start, slots)).collect();
    let returns = context.params.iter().map(|(&start, slots)| {
        (start, slots.iter().filter(|slot| !slot.is_result).map(|slot| slot.size).sum())
    }).collect();

    let records: IndexMap<_, _> = layout.regions.iter().filter_map(|region| match &region.kind {
        PreEntryKind::Literal(text) => Some((region.start, text)),
        _ => None,
    }).collect();
    let located: Vec<_> = layout.spans.iter().copied()
        .filter(|&(start, _)| bodies.contains_key(&start)).collect();
    context.run_ranges = located.iter().scan(0, |previous, &(start, end)| {
        Some((std::mem::replace(previous, end), start))
    }).collect();
    context.spans = bodies.keys().copied().collect();
    context.paragraph = -1;
    context.entries.insert(-1, entries.iter().map(|&start| (start, format!("P{start:04X}"))).collect());
    context.own_entries.clone_from(&context.entries);
    context.prefix.clear();
    context.far_arity.get_or_insert_with(IndexMap::new);
    context.allow_for = true;
    context.allow_temps = true;

    let shells: HashMap<_, _> = located.iter().filter_map(|&(start, end)| {
        let shell = crate::exe::split_span_shell(&bodies[&start], start, end, context.system_seg)?;
        (!shell.far).then_some((start, shell))
    }).collect();
    let check_offsets: HashSet<_> = shells.values().filter_map(|shell| shell.check_offset).collect();
    let check = (check_offsets.len() == 1).then(|| check_offsets.iter().copied().next()).flatten();
    let mut candidates = Vec::new();
    let mut rejected = Vec::new();
    let mut conversion_rejections = Vec::new();

    for (&(start, end), &(run_start, _)) in located.iter().zip(&context.run_ranges) {
        let full = &bodies[&start];
        if !entries.contains(&start) {
            rejected.push((start, "no-entry-hint".into()));
            continue;
        }
        let enter = full.first().is_some_and(|ins| ins.id == X86_INS_ENTER && ins.raw.len() == 4);
        let head = if enter { 1 } else { 2 };
        let framed = full.len() >= 4
            && (enter && full[0].raw[3] == 0 || !enter && full[0].raw == [0x55] && full[1].raw == [0x89, 0xE5])
            && matches!(full[full.len() - 2].raw.as_slice(), [0x5D] | [0xC9]);
        let slots = match full.last().map(|ins| ins.raw.as_slice()) {
            Some([0xC3]) if framed => &[][..],
            Some([0xC2, _, _]) if framed && context.params.contains_key(&start) => &context.params[&start],
            _ => {
                rejected.push((start, "not-plain-near-frame".into()));
                continue;
            }
        };
        let run: Vec<_> = records.keys().copied().filter(|offset| (run_start..start).contains(offset)).collect();
        if !run_records_tile(data, run_start, start, &run) {
            rejected.push((start, "literal-run-not-tiled".into()));
            continue;
        }
        let middle = &full[head..full.len() - 2];
        if middle.iter().any(|ins| {
            ins.far_call.map_or(ins.reloc, |(target, offset)| {
                !context.code_units.contains_key(&target) || target == -1 && !entries.contains(&offset)
            })
        }) {
            rejected.push((start, "far-target-unnamed".into()));
            continue;
        }

        let mut span_context = context.clone();
        span_context.record_text = run.iter().map(|&offset| (offset, records[&offset].clone())).collect();
        span_context.run_order = run.clone();
        span_context.body_start = middle.first().map_or_else(|| full[head - 1].end(), |ins| ins.addr);
        span_context.body_end = full[full.len() - 2].addr;
        let shell = shells.get(&start).filter(|shell| shell.check_offset.is_none() || shell.check_offset == check);
        let shell_conversion = shell.and_then(|shell| {
            let kept: Vec<_> = full.iter()
                .filter(|ins| (shell.local_end..shell.epilogue).contains(&ins.addr)).cloned().collect();
            let has_params = !crate::exe::frame_of(&kept).params.is_empty();
            let slots = if has_params || shell.return_bytes != 0 {
                context.params.get(&start)?.clone()
            } else {
                Vec::new()
            };
            let mut prepared = span_context.clone();
            prepared.body_start = kept.first()?.addr;
            prepared.body_end = kept.last()?.end();
            prepared.sub_sp = shell.local_bytes;
            let converted = convert_linked_span(kept, prepared, &returns, slots.clone(), comments).ok()?;
            if !matches!(converted.function_type, None | Some("Word" | "Boolean"))
                || !chain_temps_land(&converted.engine.ctx)
            {
                return None;
            }
            Some((converted, slots, has_params, shell.check_offset.is_some()))
        });
        let owned = run.iter().any(|offset| protected_literals.contains(offset));
        let candidate = if let Some((converted, slots, has_params, checked)) = shell_conversion {
            if owned && converted.engine.found.pool.is_empty()
                && !run.iter().all(|offset| converted.engine.found.order.contains(offset))
            {
                conversion_rejections.push((start, "literal-run-owned-elsewhere".into()));
                continue;
            }
            let shell = PreEntryShell { checked, locals: converted.declarations.clone(), result: converted.function_type };
            candidate_from_conversion(start, end, run_start, run, converted, slots, Some(shell), false, has_params)
        } else {
            if enter {
                conversion_rejections.push((start, "enter-needs-shell".into()));
                continue;
            }
            span_context.sub_sp = crate::s1a::frame_temp_bytes(slots);
            let converted = match convert_linked_span(middle.to_vec(), span_context, &returns, slots.to_vec(), comments) {
                Ok(converted) => converted,
                Err(reason) => {
                    let message = if reason == "shapes" { "unit-scan-declined".into() } else { format!("unit-{reason}") };
                    conversion_rejections.push((start, message));
                    continue;
                }
            };
            let shapes = &converted.engine.found;
            if shapes.flats.is_empty() && shapes.conds.is_empty() && shapes.ors.is_empty()
                && shapes.repeats.is_empty() && shapes.gotos.is_empty() && shapes.fors.is_empty() && shapes.cases.is_empty()
            {
                conversion_rejections.push((start, "no-native-shape".into()));
                continue;
            }
            if owned {
                conversion_rejections.push((start, "literal-run-owned-elsewhere".into()));
                continue;
            }
            let sized = if full.len() >= 5 && matches!(full[2].raw.as_slice(), [0xB8, _, _]) {
                let allocate = 3 + usize::from(full[3].id == X86_INS_LCALL);
                matches!(full[allocate].raw.as_slice(), [0x83, 0xEC, _] | [0x81, 0xEC, _, _])
            } else {
                false
            };
            let has_params = full.iter().any(|ins| {
                crate::s1a::bp_operands(ins.id, &ins.op_str).first().is_some_and(|&(offset, _)| offset > 0)
            });
            candidate_from_conversion(start, end, run_start, run, converted, slots.to_vec(), None, sized, has_params)
        };
        candidates.push(candidate);
    }
    rejected.extend(conversion_rejections);
    PreEntryScan { entries, candidates, rejected }
}

#[derive(Default)]
pub struct PreEntrySplice {
    pub applied: BTreeSet<i64>,
    pub headers: HashMap<i64, (String, Option<&'static str>)>,
    pub bases: HashMap<usize, i64>,
    pub frames: HashMap<i64, PreEntryShell>,
}

fn line_bounds(lines: &[MirrorLine]) -> Option<(i64, i64)> {
    let mut ranges = lines.iter().filter_map(|line| line.span);
    let first = ranges.next()?;
    Some(ranges.fold(first, |(lo, hi), (start, end)| (lo.min(start), hi.max(end))))
}

/// Preview a split; commit it only if the head's whole-shell splice succeeds.
fn split_fused_shell_piece(
    group: &[MirrorLine], located: &[(i64, i64)], end: i64,
) -> Option<(Vec<MirrorLine>, Vec<MirrorLine>)> {
    let (_, hi) = line_bounds(group)?;
    if hi <= end || !located.iter().any(|&(_, stop)| stop == end)
        || !located.iter().any(|&(start, _)| (end..hi).contains(&start))
        || group.iter().filter_map(|line| line.span).any(|(lo, hi)| lo < end && end < hi)
    {
        return None;
    }
    let (mut head, mut tail) = (Vec::new(), Vec::new());
    let mut seen_tail = false;
    for line in group {
        let in_tail = if let Some((start, _)) = line.span {
            seen_tail |= start >= end;
            start >= end
        } else if let Some(&definition) = line.defs.iter().min() {
            definition >= end
        } else {
            seen_tail
        };
        if in_tail {
            tail.push(line.clone());
        } else {
            head.push(line.clone());
        }
    }
    (line_bounds(&head).is_some() && line_bounds(&tail).is_some()).then_some((head, tail))
}

fn shift_pieces<T>(map: &mut HashMap<usize, T>, index: usize) {
    *map = std::mem::take(map).into_iter().map(|(i, value)| (i + usize::from(i > index), value)).collect();
}

fn piece_call(index: usize, offset: i64) -> String {
    if offset == 0 {
        return format!("    call TPD_CODE_PREFIX_{index:02X}");
    }
    let digits = format!("{offset:X}");
    let prefix = if digits.starts_with(['A', 'B', 'C', 'D', 'E', 'F']) { "0" } else { "" };
    format!("    call TPD_CODE_PREFIX_{index:02X} + {prefix}{digits}h")
}

fn resolve_p_line(
    data: &[u8], line: &MirrorLine, target: i64, index: usize, group: &[MirrorLine],
    applied: bool, records: &[i64],
) -> Option<Vec<MirrorLine>> {
    use crate::x86_ids::{X86_INS_CALL, X86_INS_LDS, X86_INS_LEA, X86_INS_LES, X86_INS_MOV, X86_INS_PUSH};

    static SETUP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^mov (di|si|bx), (0x[0-9a-f]+|\d+)$").unwrap());
    let (lo, hi) = line.span?;
    let bytes = data.get(usize::try_from(lo).ok()?..usize::try_from(hi).ok()?)?;
    let insns = disassemble_rs(bytes, lo, &HashSet::new());
    let (call, setup) = insns.split_last()?;
    if insns.first()?.addr != lo || call.end() != hi || !insns.windows(2).all(|pair| pair[0].end() == pair[1].addr)
        || call.id != X86_INS_CALL || !matches!(call.raw.as_slice(), [0xE8, _, _])
        || call.branch_target != Some(target) || call.far_call.is_some()
        || setup.iter().any(|ins| {
            !matches!(ins.id, X86_INS_MOV | X86_INS_PUSH | X86_INS_LEA | X86_INS_LES | X86_INS_LDS)
                || ins.branch_target.is_some() || ins.far_call.is_some()
        })
    {
        return None;
    }
    for (position, ins) in setup.iter().enumerate() {
        let text = ins.text();
        let Some(found) = SETUP.captures(&text) else { continue };
        let number = &found[2];
        let offset = number.strip_prefix("0x").map_or_else(|| number.parse::<i64>(), |hex| i64::from_str_radix(hex, 16));
        if !offset.is_ok_and(|value| records.contains(&value)) {
            continue;
        }
        let saved = format!("push {}", &found[1]);
        let mut rest = setup[position + 1..].iter();
        if rest.any(|next| next.text() == "push cs") && rest.any(|next| next.text() == saved) {
            return None;
        }
    }
    let base = if applied { target } else { line_bounds(group)?.0 };
    if base > target || group_metric(group) > STATEMENT_TARGET {
        return None;
    }
    Some(insns.into_iter().map(|ins| {
        let text = if ins.id == X86_INS_CALL {
            piece_call(index, target - base)
        } else {
            format!("    {}", crate::s1a::basm(&ins, &HashMap::new(), None, None, None, None, None, None))
        };
        MirrorLine {
            text, nbytes: ins.raw.len() as i64, span: Some((ins.addr, ins.end())),
            insn: Some(ins), ..Default::default()
        }
    }).collect())
}

/// Replace eligible raw groups and bind their Pascal calls to declared pieces.
pub fn splice_pre_entry_spans(
    data: &[u8], groups: &mut Vec<Vec<MirrorLine>>, entries: &mut HashMap<i64, usize>,
    candidates: &[PreEntryCandidate], cut_starts: &HashSet<i64>, starts: &mut HashMap<usize, i64>,
) -> PreEntrySplice {
    static P_CALL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*P([0-9A-F]{4})\b").unwrap());

    let mut located = Vec::new();
    for (start, end) in crate::exe::procedure_spans(data, 0x10000) {
        if located.last().is_none_or(|&(_, previous_end)| start >= previous_end) {
            located.push((start, end));
        }
    }
    let located_starts: HashSet<_> = located.iter().map(|&(start, _)| start).collect();
    let mut result = PreEntrySplice::default();
    let mut backup = HashMap::new();
    let mut ordered: Vec<_> = candidates.iter().collect();
    ordered.sort_by_key(|span| span.start);
    for candidate in ordered {
        let start = candidate.start;
        let end = candidate.end;
        if cut_starts.contains(&start) && candidate.shell.is_none() {
            continue;
        }
        let index = entries.get(&start).copied().or_else(|| {
            groups.iter().position(|group| line_bounds(group).is_some_and(|(lo, _)| (start..=start + 3).contains(&lo)))
        }).or_else(|| {
            candidate.shell.as_ref()?;
            groups.iter().position(|group| line_bounds(group).is_some_and(|(lo, hi)| (lo..hi).contains(&start)))
        });
        let Some(index) = index else { continue };
        entries.entry(start).or_insert(index);
        let Some(group) = groups.get(index) else { continue };
        let tiled = run_records_tile(data, candidate.run_start, start, &candidate.records);
        let split = if candidate.shell.is_some() && tiled {
            split_fused_shell_piece(group, &located, end)
        } else {
            None
        };
        let victim = split.as_ref().map_or(group.as_slice(), |(head, _)| head);
        let Some((lo, hi)) = line_bounds(victim) else { continue };
        if lo < candidate.run_start || located.iter().any(|&(low, high)| {
            low != start && victim.iter().filter_map(|line| line.span)
                .any(|(begin, end)| begin < high && end > low)
        }) || candidate.lines.iter().filter(|line| line.plabel).any(|line| {
            line.defs.first().is_none_or(|address| {
                candidate.labels.get(address).is_none_or(|name| *name != format!("L{address:04X}"))
            })
        }) {
            continue;
        }

        let declaration;
        let replacement;
        if candidate.shell.is_some() {
            if !tiled || hi > end || hi < end - 3 || candidate.lines.is_empty() {
                continue;
            }
            declaration = crate::unit_text::parameter_declarations(&candidate.slots, false, &Default::default());
            replacement = victim.iter().take_while(|line| line.span.is_none_or(|(low, _)| low < start))
                .filter(|line| line.is_comment && line.span.is_none()).chain(&candidate.lines).cloned().collect::<Vec<_>>();
            if group_metric(&replacement) > STATEMENT_TARGET {
                continue;
            }
        } else {
            if hi != end && hi != end - 1 && (candidate.slots.is_empty() || hi != end - 3) {
                continue;
            }
            declaration = if candidate.has_params {
                let text = crate::unit_text::parameter_declarations(&candidate.slots, true, &Default::default());
                if text.is_empty() || !candidate.sized_frame
                    && data.get((start + 3) as usize..(start + 6) as usize) != Some(&[0x31, 0xC0, 0x9A])
                {
                    continue;
                }
                text
            } else {
                String::new()
            };
            if candidate.sized_frame && victim.iter().any(|line| {
                line.span.is_some_and(|(low, _)| (start..start + 3).contains(&low))
                    && (line.stmt || line.call_to.is_some())
            }) {
                continue;
            }
            let head: Vec<_> = victim.iter()
                .take_while(|line| line.span.is_none_or(|(low, _)| low < start + 3))
                .filter(|line| line.span.is_none_or(|(low, _)| low >= start && !candidate.sized_frame)).collect();
            let whole = candidate.sized_frame || !candidate.slots.is_empty();
            let tail: Vec<_> = victim.iter().filter(|line| {
                !whole && line.span.is_some_and(|(low, _)| (end - 2..end - 1).contains(&low))
            }).collect();
            if head.is_empty() || !whole && tail.is_empty() {
                continue;
            }
            replacement = head.into_iter().chain(&candidate.lines).chain(tail).cloned().collect();
            if whole && group_metric(&replacement) > STATEMENT_TARGET {
                continue;
            }
        }
        let cost = |lines: &[MirrorLine]| {
            lines.iter().filter(|line| line.insn.is_some()).fold((0, 0), |(system, asm), line| {
                (system + usize::from(line.text.contains("TPDR")), asm + 1)
            })
        };
        let ((new_system, new_asm), (old_system, old_asm)) = (cost(&replacement), cost(victim));
        if new_system > old_system || new_asm > old_asm {
            continue;
        }
        if let Some((head, tail)) = split {
            let new_index = index + 1;
            shift_pieces(starts, index);
            shift_pieces(&mut result.bases, index);
            shift_pieces(&mut backup, index);
            starts.insert(index, line_bounds(&head).unwrap().0);
            starts.insert(new_index, line_bounds(&tail).unwrap().0);
            for (&address, owner) in entries.iter_mut() {
                if *owner > index || *owner == index && address >= end {
                    *owner += 1;
                }
            }
            groups[index] = head;
            groups.insert(new_index, tail);
        }
        let original = std::mem::replace(&mut groups[index], replacement);
        backup.entry(index).or_insert(original);
        result.applied.insert(start);
        if !declaration.is_empty() {
            result.headers.insert(start, (declaration, candidate.shell.as_ref().and_then(|shell| shell.result)));
        }
        result.bases.insert(index, start);
        if let Some(shell) = &candidate.shell {
            result.frames.insert(start, shell.clone());
        }
    }

    let by_start: HashMap<_, _> = candidates.iter().map(|candidate| (candidate.start, candidate)).collect();
    for start in result.applied.iter().copied().collect::<Vec<_>>() {
        let Some(&index) = entries.get(&start) else { continue };
        let records = &by_start[&start].records;
        let resolved = groups[index].iter().map(|line| {
            let target = P_CALL.captures(&line.text).and_then(|name| i64::from_str_radix(&name[1], 16).ok());
            let Some(target) = target.filter(|target| located_starts.contains(target)) else {
                return Some(vec![line.clone()]);
            };
            let callee = *entries.get(&target)?;
            let name = format!("P{target:04X}");
            if callee <= index && line.text.trim_start().starts_with(&format!("{name}("))
                && (result.headers.contains_key(&target) || cut_starts.contains(&target))
            {
                let mut line = line.clone();
                line.text = line.text.replacen(&name, &format!("TPD_CODE_PREFIX_{callee:02X}"), 1);
                Some(vec![line])
            } else {
                resolve_p_line(data, line, target, callee, groups.get(callee)?, result.applied.contains(&target), records)
            }
        }).collect::<Option<Vec<_>>>();
        if let Some(replacements) = resolved {
            groups[index] = replacements.into_iter().flatten().collect();
        } else {
            groups[index] = backup.remove(&index).unwrap();
            result.applied.remove(&start);
            result.headers.remove(&start);
            result.bases.remove(&index);
            result.frames.remove(&start);
        }
    }
    result
}

fn candidate_from_conversion(
    start: i64, end: i64, run_start: i64, records: Vec<i64>, converted: ConvertedSpan,
    slots: Vec<ParamSlotMirror>, shell: Option<PreEntryShell>, sized_frame: bool, has_params: bool,
) -> PreEntryCandidate {
    PreEntryCandidate {
        start, end, run_start, records, lines: converted.source_ids, labels: converted.labels,
        slots, shell, sized_frame, has_params,
        needs_vrelax: !converted.engine.ctx.vrelax.is_empty(), votes: converted.engine.ctx.vsink,
    }
}

/// Find near parameter wrappers with an empty or reproducible leading pool.
pub(crate) fn parameter_headers(
    data: &[u8], layout: &PreEntryLayout, references: &HashSet<i64>,
    relocations: &HashSet<i64>, main: &[MInsn], variables: &IndexMap<i64, (String, String)>,
    helpers: &HashMap<i64, String>, epilogue_opcode: u8,
) -> HashMap<i64, ParameterHeader> {
    let recovered = recover_pre_entry_params(data, layout, relocations, helpers, variables, main);
    let mut boundary = 0;
    let mut previous_end = 0;
    let mut headers = HashMap::new();
    let string_var = variables.iter().filter(|(_, (name, kind))| kind == "string" && !name.contains('['))
        .min_by_key(|&(offset, _)| *offset).map(|(_, (name, _))| name.as_str());
    for (start, end) in &layout.spans {
        if *start < previous_end {
            continue;
        }
        let previous = std::mem::replace(&mut previous_end, *end);
        if crate::exe::pre_entry_return_width(data, *end, references, &HashSet::new()) == 1 {
            boundary = *end;
            continue;
        }
        let Some((slots, _)) = recovered.get(start) else { continue };
        // A branch to POP BP may keep its label on the regenerated tail.
        if boundary != previous || *start < boundary
            || !data[*start as usize..*end as usize].starts_with(&[0x55, 0x89, 0xE5])
            || data[(end - 4) as usize] != epilogue_opcode
            || references.contains(&(start + 1)) || references.contains(&(start + 2))
        {
            continue;
        }
        if (end - 3..*end).any(|offset| references.contains(&offset)) {
            continue;
        }
        if slots.iter().any(|slot| {
            slot.is_link || slot.is_result || slot.capacity.is_some_and(|capacity| capacity != 0)
        }) {
            continue;
        }
        let Some((records, pool)) = pool_gap(data, boundary, *start, references, relocations, string_var) else {
            continue;
        };
        let declaration = crate::unit_text::parameter_declarations(slots, !pool.is_empty(), &Default::default());
        if !declaration.is_empty() {
            headers.insert(*end, ParameterHeader { start: *start, records, declaration, pool });
            boundary = *end;
        }
    }
    headers
}

/// Map the start of each piece and its first instruction or statement.
pub fn piece_entries(pieces: &[Vec<MirrorLine>]) -> (HashMap<i64, usize>, HashMap<usize, i64>) {
    let mut entries = HashMap::new();
    let mut starts = HashMap::new();
    for (index, piece) in pieces.iter().enumerate() {
        let Some(start) = piece.iter().filter_map(|line| line.span.map(|(low, _)| low)).min() else {
            continue;
        };
        entries.insert(start, index);
        starts.insert(index, start);
        if let Some(head) = piece.iter().filter(|line| line.insn.is_some() || line.stmt)
            .filter_map(|line| line.span.map(|(low, _)| low)).min()
        {
            entries.insert(head, index);
        }
    }
    (entries, starts)
}

/// Bind near calls to earlier declarations without exposing BASM-local labels
/// across procedures. Return the wrappers kept live by those calls.
pub fn bind_pre_entry_calls(
    pieces: &mut [Vec<MirrorLine>], body: &mut Vec<MirrorLine>, comments: bool,
) -> HashSet<usize> {
    let (entries, starts) = piece_entries(pieces);
    bind_pre_entry_calls_at(pieces, body, comments, &entries, &starts)
}

pub(crate) fn bind_pre_entry_calls_at(
    pieces: &mut [Vec<MirrorLine>], body: &mut Vec<MirrorLine>, comments: bool,
    entries: &HashMap<i64, usize>, starts: &HashMap<usize, i64>,
) -> HashSet<usize> {
    use crate::x86_ids::X86_INS_CALL;

    let mut owners = HashMap::new();
    // The body entry map is deliberately narrow. Cross-chunk BASM
    // fixups also recognize surviving line spans within each piece.
    let mut span_home = HashMap::new();
    for (index, piece) in pieces.iter().chain(std::iter::once(&*body)).enumerate() {
        if let Some(&start) = starts.get(&index) {
            span_home.entry(start).or_insert(index);
        }
        for line in piece {
            for &target in &line.defs {
                owners.entry(target).or_insert(index);
            }
            if let Some((start, _)) = line.span {
                span_home.entry(start).or_insert(index);
            }
        }
    }
    for (&address, &index) in entries {
        span_home.entry(address).or_insert(index);
    }
    let mut called = HashSet::new();
    let pieces_count = pieces.len();
    for (index, piece) in pieces.iter_mut().chain(std::iter::once(&mut *body)).enumerate() {
        let mut lines = Vec::with_capacity(piece.len());
        for mut line in std::mem::take(piece) {
            let Some(insn) = line.insn.as_ref() else {
                lines.push(line);
                continue;
            };
            let call = (insn.id == X86_INS_CALL && insn.raw.first() == Some(&0xE8))
                .then_some(insn.branch_target).flatten();
            let destination = call.and_then(|target| {
                let entry = if index == pieces_count { entries.get(&target) } else { None };
                entry.or_else(|| span_home.get(&target)).map(|&owner| (owner, target))
            });
            if let Some((owner, target)) = destination.filter(|&(owner, _)| owner < index) {
                if let Some(&base) = starts.get(&owner).filter(|&&base| base <= target) {
                    line.text = piece_call(owner, target - base);
                    line.refs.clear();
                    lines.push(line);
                    called.insert(owner);
                    continue;
                }
            }
            let leaves = line.refs.iter().any(|target| owners.get(target).is_some_and(|&owner| owner != index));
            let unresolved = call.is_some() && line.text.trim_start().starts_with("call near ptr P");
            if leaves || unresolved || destination.is_some_and(|(owner, _)| owner != index) {
                lines.extend(instruction_as_data(&line, Some(comments)));
            } else {
                lines.push(line);
            }
        }
        *piece = lines;
    }
    static PIECE_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"TPD_CODE_PREFIX_([0-9A-F]{2})").unwrap());
    for line in pieces.iter().chain(std::iter::once(&*body)).flatten() {
        called.extend(PIECE_NAME.captures_iter(&line.text)
            .filter_map(|name| usize::from_str_radix(&name[1], 16).ok()));
    }
    called
}
