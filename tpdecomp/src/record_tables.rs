//! Record-table evidence used by the native pre-entry counted-loop renderer.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::data_layout::DataItem;
use crate::model::RecordLayoutMirror;
use crate::s1a::{sweep_table_bounds, sweep_table_uses, table_enclosing_bound};
use crate::s1b_help::byte_for_table_bound;
use crate::s6::{MInsn, disassemble_rs};
use crate::x86_ids::{X86_INS_LCALL, X86_INS_LEA, X86_INS_LES};

type Field = (&'static str, Option<i64>);
type Counter = (i64, &'static str, i64);

#[derive(Default)]
struct Cell {
    elements: BTreeSet<Field>,
    immediate: Vec<(Counter, i64)>,
    fallback: Vec<(Counter, i64)>,
}

impl Cell {
    fn bound(&self) -> Option<i64> {
        self.immediate.iter().chain(self.fallback.iter().filter(|(counter, _)| {
            !self.immediate.iter().any(|(owner, _)| owner == counter)
        })).map(|(_, bound)| *bound).max()
    }
}

/// Sweep the pre-entry portion of the reference multi-field record evidence.
/// Activate only declarations used by scaled string-length loop bounds and
/// wholly covered by existing filler, so the owning data block cannot move.
pub(crate) fn counted_loop_records(
    data: &[u8], relocations: &HashSet<i64>, helpers: &HashMap<i64, String>,
    items: &[DataItem], skipped: &HashSet<i64>,
) -> IndexMap<i64, RecordLayoutMirror> {
    let mut fields: BTreeMap<i64, BTreeMap<i64, Cell>> = BTreeMap::new();
    let mut length_uses = HashSet::new();
    for (start, end) in crate::exe::procedure_spans(data, 0x10000) {
        let body = disassemble_rs(&data[start as usize..end as usize], start, relocations);
        let bounds = sweep_table_bounds(&body, None);
        for window in body.windows(6) {
            if let Some((_, _, stride, displacement)) = byte_for_table_bound(window) {
                let store = &window[4];
                let start = &window[5];
                if !store.reloc && !start.reloc
                    && matches!(store.raw.as_slice(), [0x88, 0x46, _] | [0x88, 0x86, _, _])
                    && matches!(start.raw.as_slice(), [0xb0, _])
                {
                    length_uses.insert((stride, displacement));
                }
            }
        }
        for ((_, space, offset), stride, base, end) in sweep_table_uses(&body, None) {
            if stride <= 0 {
                continue;
            }
            let end = end as usize;
            let anchors = record_anchors(base, stride, &body[end..], helpers);
            if anchors.is_empty() {
                continue;
            }
            let counter = (start, space, offset);
            let immediate = table_enclosing_bound(&body, end, space, offset, true);
            let fallback = bounds.get(&(None, space.to_owned(), offset)).copied();
            let cells = fields.entry(stride).or_default();
            for (displacement, element) in anchors {
                let cell = cells.entry(displacement).or_default();
                cell.elements.insert(element);
                if let Some(bound) = immediate {
                    cell.immediate.push((counter, bound));
                } else if let Some(bound) = fallback {
                    cell.fallback.push((counter, bound));
                }
            }
        }
    }

    let mut layouts = IndexMap::<i64, RecordLayoutMirror>::new();
    for (stride, cells) in fields.into_iter().rev() {
        let entries: Vec<_> = cells.into_iter().collect();
        // Match the reference's longest-first, stable clusters per stride.
        // Pre-entry-only bounds do not qualify a single-anchor cluster.
        let mut clusters = Vec::new();
        let mut start = 0;
        for end in 0..entries.len() {
            if entries[end].0 - entries[start].0 >= stride {
                start = end;
            } else if end > start {
                clusters.push(&entries[start..=end]);
            }
        }
        clusters.sort_by_key(|cluster| std::cmp::Reverse(cluster.len()));
        for cluster in clusters {
            let Some((mut base, mut layout)) = tile_cluster(cluster, stride) else { continue };
            // The reference moves a folded one-based layout out of the
            // scalar or string cell that straddles its encoded address.
            let straddled = |base| items.iter().any(|(kind, start, size)| {
                *start < base && base < *start + *size
                    && !matches!(kind.as_str(), "filler" | "bytes" | "shbytes")
            });
            if layout.count > 1 && straddled(base) {
                base += stride;
                if straddled(base) {
                    continue;
                }
                layout.count -= 1;
                layout.lo = 1;
            }
            let used = layout.fields.iter().any(|&(offset, ref kind, _)| {
                kind == "string" && (length_uses.contains(&(stride, base + offset - stride))
                    || layout.lo == 0 && length_uses.contains(&(stride, base + offset)))
            });
            let end = base + layout.count * stride;
            if used && items.iter().any(|(kind, start, size)| {
                kind == "filler" && *start <= base && end <= *start + *size
            }) && !(base..end).any(|byte| skipped.contains(&byte))
                && !layouts.iter().any(|(&other, layout)| base < other + layout.count * layout.stride && other < end)
            {
                layouts.insert(base, layout);
            }
        }
    }
    layouts
}

fn tile_cluster(cluster: &[(i64, Cell)], stride: i64) -> Option<(i64, RecordLayoutMirror)> {
    let base = cluster.first()?.0;
    let count = cluster.iter().map(|(_, cell)| cell.bound()).collect::<Option<Vec<_>>>()?
        .into_iter().max()? + 1;
    let mut fields = Vec::new();
    let mut cursor = 0;
    for (index, (anchor, cell)) in cluster.iter().enumerate() {
        if *anchor - base != cursor {
            return None;
        }
        let (kind, capacity) = field_kind(cell, cluster, index, stride)?;
        let capacity = if kind == "string" && capacity.is_none() {
            Some(cluster.get(index + 1)?.0 - anchor - 1)
        } else {
            capacity
        };
        let size = match kind {
            "byte" => 1,
            "word" | "integer" => 2,
            "pointer" => 4,
            "string" => capacity.filter(|capacity| (0..=255).contains(capacity))? + 1,
            _ => return None,
        };
        fields.push((cursor, kind.to_owned(), capacity));
        cursor += size;
    }
    (cursor == stride).then_some((base, RecordLayoutMirror { count, stride, fields, lo: 0 }))
}

fn field_kind(cell: &Cell, cluster: &[(i64, Cell)], index: usize, stride: i64) -> Option<Field> {
    let elements = &cell.elements;
    if elements.iter().all(|&(kind, capacity)| {
        matches!(kind, "word" | "integer" | "uword") && capacity.is_none()
    }) {
        let signed = elements.contains(&("integer", None)) && !elements.contains(&("uword", None));
        return Some((if signed { "integer" } else { "word" }, None));
    }
    if elements.len() == 1 {
        return elements.first().copied();
    }
    let mut capacities: BTreeSet<_> = elements.iter()
        .filter_map(|&(kind, capacity)| if kind == "string" { capacity } else { None })
        .collect();
    if capacities.len() > 1 || cluster.iter().enumerate().any(|(other, (_, cell))| {
        other != index && cell.elements.iter().any(|&(kind, capacity)| kind == "string" && capacity.is_some())
    }) {
        capacities.remove(&(stride - 1));
    }
    // A length-byte read or whole-element Write can share the measured
    // string anchor without overriding the actual insertion capacity.
    if capacities.len() == 1 && elements.iter().all(|&(kind, capacity)| {
        capacity.is_none() || matches!(kind, "string" | "byte")
    }) {
        return Some(("string", capacities.first().copied()));
    }
    None
}

fn record_anchors(
    base: Option<i64>, stride: i64, tail: &[MInsn], helpers: &HashMap<i64, String>,
) -> Vec<(i64, Field)> {
    let helper = |ins: &MInsn| {
        (ins.id == X86_INS_LCALL).then_some(ins.far_call).flatten()
            .and_then(|(_, offset)| helpers.get(&offset)).map(String::as_str)
    };
    if let Some(base) = base {
        if tail.len() < 5 || tail[0].raw != [0x1e] || tail[1].raw != [0x57] {
            return Vec::new();
        }
        let (mov, push, call) = (&tail[2], &tail[3], &tail[4]);
        if let [0xb8, lo, hi] = mov.raw.as_slice() {
            if !mov.reloc && push.raw == [0x50] && !push.reloc && helper(call) == Some("str_insert") {
                return vec![(base, ("string", Some(i64::from(u16::from_le_bytes([*lo, *hi])))))];
            }
        } else if mov.raw == [0x31, 0xc0] && push.raw == [0x50] && !push.reloc
            && helper(call) == Some("text_write_str")
        {
            return vec![(base, ("string", Some(stride - 1)))];
        } else if let Some([lea, ss, di, size, ax, copy]) = tail.get(2..8) {
            if lea.id == X86_INS_LEA && !lea.reloc && ss.raw == [0x16] && !ss.reloc
                && di.raw == [0x57] && !di.reloc && matches!(size.raw.as_slice(), [0xb8, _, _]) && !size.reloc
                && ax.raw == [0x50] && !ax.reloc && helper(copy) == Some("str_insert")
            {
                return vec![(base, ("string", None))];
            }
        }
        return Vec::new();
    }

    static DISPLACEMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[(?:di|si) \+ 0x([0-9a-f]+)\]").unwrap());
    let tail = &tail[..tail.len().min(6)];
    tail.iter().enumerate().filter(|(_, ins)| !ins.reloc)
        .take_while(|(_, ins)| !reassigns_index(ins))
        .filter_map(|(position, ins)| {
            let text = ins.text();
            let displacement = i64::from_str_radix(&DISPLACEMENT.captures(&text)?[1], 16).ok()?;
            let kind = if text.contains("byte ptr") {
                "byte"
            } else if text.contains("word ptr") {
                word_anchor_kind(tail, position)
            } else if ins.id == X86_INS_LES {
                "pointer"
            } else {
                return None;
            };
            Some((displacement, (kind, None)))
        }).collect()
}

fn reassigns_index(ins: &MInsn) -> bool {
    match ins.raw.as_slice() {
        [0x5e | 0x5f | 0xbe | 0xbf, ..] => true,
        [0x8b | 0x8d | 0xc4 | 0xc5, modrm, ..] => matches!((modrm >> 3) & 7, 6 | 7),
        [0x89, modrm, ..] => modrm >> 6 == 3 && matches!(modrm & 7, 6 | 7),
        _ => false,
    }
}

fn word_anchor_kind(tail: &[MInsn], position: usize) -> &'static str {
    if tail[position].raw.first() == Some(&0x8b) {
        if let Some(wide) = tail.get(position + 1).filter(|ins| !ins.reloc) {
            if wide.raw == [0x31, 0xd2] {
                return "uword";
            }
            if wide.raw == [0x99] && !tail.get(position + 2).is_some_and(|ins| {
                !ins.reloc && matches!(ins.raw.as_slice(), [0xf7, modrm, ..] if matches!((modrm >> 3) & 7, 6 | 7))
            }) {
                return "integer";
            }
        }
    }
    "word"
}
