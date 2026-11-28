//! Preserve byte ownership when pre-entry source moves into procedure pieces.

use std::collections::{HashMap, HashSet};

use crate::exe::{PreEntryKind, PreEntryLayout, pre_entry_return_width};
use crate::s4::{MirrorLine, data_byte_text, instruction_as_data};
use crate::span_text::{AssemblyContext, assembler_items};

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

pub(crate) struct ParameterHeader {
    pub start: i64,
    pub declaration: String,
    pub pool: Vec<String>,
}

fn pool_gap(
    data: &[u8], low: i64, high: i64, references: &HashSet<i64>,
    relocations: &HashSet<i64>, string_var: Option<&str>,
) -> Option<Vec<String>> {
    let mut at = low;
    let mut seen = HashSet::new();
    let mut pool = Vec::new();
    while at < high {
        let len = i64::from(*data.get(at as usize)?);
        let end = at + len + 1;
        if end > high || (at..end).any(|byte| references.contains(&byte) || relocations.contains(&byte)) {
            return None;
        }
        let text = data.get(at as usize + 1..end as usize)?;
        if text.is_empty() || text.contains(&0) || !seen.insert(text) {
            return None;
        }
        pool.extend(crate::s1b_help::pool_statement_lines(text, string_var)?);
        at = end;
    }
    Some(pool)
}

/// Recover near parameter wrappers with an empty or reproducible leading pool.
pub(crate) fn parameter_headers(
    data: &[u8], layout: &PreEntryLayout, references: &HashSet<i64>,
    relocations: &HashSet<i64>, main: &[crate::s6::MInsn],
    variables: &indexmap::IndexMap<i64, (String, String)>, helpers: &HashMap<i64, String>,
    epilogue_opcode: u8,
) -> HashMap<i64, ParameterHeader> {
    use crate::x86_ids::{X86_INS_CALL, X86_INS_PUSH};

    let spans: Vec<_> = layout.spans.iter().filter_map(|&(start, end)| {
        let bytes = data.get(start as usize..end as usize)?;
        Some((start, end, crate::s6::disassemble_rs(bytes, start, relocations)))
    }).collect();
    let mut boundary = 0;
    let mut previous_end = 0;
    let mut headers = HashMap::new();
    let long_globals = variables.iter().filter_map(|(&offset, (_, kind))| {
        (kind == "longint").then_some(offset)
    }).collect();
    let string_var = variables.iter().filter(|(_, (name, kind))| kind == "string" && !name.contains('['))
        .min_by_key(|&(offset, _)| *offset).map(|(_, (name, _))| name.as_str());
    for (start, end, body) in &spans {
        let previous = std::mem::replace(&mut previous_end, *end);
        if crate::exe::pre_entry_return_width(data, *end, references, &HashSet::new()) == 1 {
            boundary = *end;
            continue;
        }
        if boundary != previous || *start < boundary || body.len() < 4 || body[0].raw != [0x55]
            || body[1].raw != [0x89, 0xE5] || body[body.len() - 2].raw != [epilogue_opcode]
            || references.contains(&(end - 4)) || references.contains(&(start + 1))
        {
            continue;
        }
        let [0xC2, lo, hi] = body.last().unwrap().raw.as_slice() else { continue };
        if (end - 3..*end).any(|offset| references.contains(&offset)) {
            continue;
        }
        let popped = i64::from(u16::from_le_bytes([*lo, *hi]));
        let pushes: Vec<_> = std::iter::once(main).chain(spans.iter().map(|(_, _, body)| body.as_slice()))
            .flat_map(|stream| stream.iter().enumerate().filter_map(move |(index, insn)| {
                if insn.id != X86_INS_CALL || insn.raw.first() != Some(&0xE8)
                    || insn.branch_target != Some(*start) {
                    return None;
                }
                Some(2 * stream[..index].iter().rev().take(40).take_while(|prior| {
                    prior.raw != [0x89, 0xE5] && !crate::s3::is_flow_op(prior.id, &prior.raw)
                }).filter(|prior| prior.id == X86_INS_PUSH).count() as i64)
            })).collect();
        let Ok((slots, _)) = crate::param_recovery::recover_parameters(
            &body[2..body.len() - 2], popped, false, &pushes, &long_globals, helpers, &[],
        ) else { continue };
        if slots.iter().any(|slot| {
            slot.is_link || slot.is_result || slot.capacity.is_some_and(|capacity| capacity != 0)
        }) {
            continue;
        }
        let Some(pool) = pool_gap(data, boundary, *start, references, relocations, string_var) else { continue };
        let declaration = crate::unit_text::parameter_declarations(&slots, !pool.is_empty(), &Default::default());
        if !declaration.is_empty() {
            headers.insert(*end, ParameterHeader { start: *start, declaration, pool });
            boundary = *end;
        }
    }
    headers
}

/// Bind near calls to earlier declarations without exposing BASM-local labels
/// across procedures. Return the wrappers kept live by those calls.
pub fn bind_pre_entry_calls(
    pieces: &mut [Vec<MirrorLine>], body: &mut Vec<MirrorLine>, comments: bool,
) -> HashSet<usize> {
    use crate::x86_ids::X86_INS_CALL;

    let mut owners = HashMap::new();
    let mut entries = HashMap::new();
    let mut bases = Vec::new();
    for (index, piece) in pieces.iter().chain(std::iter::once(&*body)).enumerate() {
        let mut base = None;
        for line in piece {
            for &target in &line.defs {
                owners.entry(target).or_insert(index);
            }
            if let Some((start, _)) = line.span {
                base.get_or_insert(start);
                entries.entry(start).or_insert(index);
            }
        }
        bases.push(base);
    }
    let mut called = HashSet::new();
    for (index, piece) in pieces.iter_mut().chain(std::iter::once(body)).enumerate() {
        let mut lines = Vec::with_capacity(piece.len());
        for mut line in std::mem::take(piece) {
            let Some(insn) = line.insn.as_ref() else {
                lines.push(line);
                continue;
            };
            let call = (insn.id == X86_INS_CALL && insn.raw.first() == Some(&0xE8))
                .then_some(insn.branch_target).flatten();
            if let Some((owner, target)) = call.and_then(|target| {
                entries.get(&target).map(|&owner| (owner, target))
            }).filter(|&(owner, _)| owner < index) {
                if let Some(base) = bases[owner].filter(|&base| base <= target) {
                    let offset = target - base;
                    let mut name = format!("    call TPD_CODE_PREFIX_{owner:02X}");
                    if offset != 0 {
                        let digits = format!("{offset:X}");
                        let prefix = if digits.starts_with(['A', 'B', 'C', 'D', 'E', 'F']) { "0" } else { "" };
                        name.push_str(&format!(" + {prefix}{digits}h"));
                    }
                    line.text = name;
                    line.refs.clear();
                    lines.push(line);
                    called.insert(owner);
                    continue;
                }
            }
            let leaves = line.refs.iter().any(|target| owners.get(target).is_some_and(|&owner| owner != index));
            let unresolved = call.is_some() && line.text.trim_start().starts_with("call near ptr P");
            if leaves || unresolved {
                lines.extend(instruction_as_data(&line, Some(comments)));
            } else {
                lines.push(line);
            }
        }
        *piece = lines;
    }
    called
}
