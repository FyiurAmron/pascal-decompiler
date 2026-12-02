//! Record-table evidence used by the native pre-entry counted-loop renderer.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::data_layout::{DataItem, TableLayout};
use crate::model::RecordLayoutMirror;
use crate::s1a::{sweep_table_bounds, sweep_table_uses, table_enclosing_bound};
use crate::s1b_help::byte_for_table_bound;
use crate::s6::{MInsn, disassemble_rs};
use crate::x86_ids::{X86_INS_LCALL, X86_INS_LEA, X86_INS_LES};

type Field = (&'static str, Option<i64>);
type Counter = (i64, &'static str, i64);

#[cfg(all(test, not(feature = "python")))]
#[test]
fn singleton_folds_are_checked_against_original_tables() {
    let direct = b"\xbf\x68\x00\x1e\x57\xb8\x03\x00\x50\x9a\x10\x00\x01\x00\
                   \xbf\x56\x00\x1e\x57\xb8\x07\x00\x50\x9a\x10\x00\x01\x00";
    let indexed = b"\xa0\x40\x00\x30\xe4\xba\x04\x00\xf7\xe2\x8b\xf8\x81\xc7\x64\x00\
                    \x1e\x57\xb8\x03\x00\x50\x9a\x10\x00\x01\x00\x80\x3e\x40\x00\x02\x75\xfc\
                    \xa0\x42\x00\x30\xe4\xba\x08\x00\xf7\xe2\x8b\xf8\x81\xc7\x4e\x00\
                    \x1e\x57\xb8\x07\x00\x50\x9a\x10\x00\x01\x00\x80\x3e\x42\x00\x02\x75\xfc";
    let direct = disassemble_rs(direct, 0, &HashSet::new());
    let indexed = disassemble_rs(indexed, 0, &HashSet::new());
    let mut tables = [
        (100, (3, 4, "string".into(), Some(3))),
        (78, (3, 8, "string".into(), Some(7))),
    ].into();
    let records = sweep_records([(false, direct.as_slice()), (true, indexed.as_slice())].into_iter(),
        &[(0x10, "str_insert".into())].into(), &mut tables);
    assert_eq!(records.keys().copied().collect::<Vec<_>>(), [104]);
    assert_eq!(tables.keys().copied().collect::<Vec<_>>(), [78]);
}

#[derive(Default)]
struct Cell {
    elements: BTreeSet<Field>,
    immediate: Vec<(Counter, i64)>,
    fallback: Vec<(Counter, i64)>,
}

#[derive(Default)]
struct DirectFields {
    bytes: HashSet<i64>,
    words: HashSet<i64>,
    strings: HashMap<i64, i64>,
}

impl DirectFields {
    fn collect(&mut self, body: &[MInsn], helpers: &HashMap<i64, String>) {
        static DIRECT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[(0x[0-9a-f]+)\]").unwrap());
        for (pos, insn) in body.iter().enumerate().filter(|(_, insn)| !insn.reloc) {
            if let Some(found) = DIRECT.captures(&insn.op_str) {
                if let Ok(address) = i64::from_str_radix(&found[1][2..], 16) {
                    if insn.op_str.contains("byte ptr") {
                        self.bytes.insert(address);
                    } else if insn.op_str.contains("word ptr") {
                        self.words.insert(address);
                    }
                }
            }
            let Some([mov, ds, di, size, push, call]) = body.get(pos..pos + 6) else { continue };
            let ([0xbf, lo, hi], [0xb8, cap_lo, cap_hi]) = (mov.raw.as_slice(), size.raw.as_slice())
                else { continue };
            if ds.raw == [0x1e] && di.raw == [0x57] && !size.reloc && push.raw == [0x50]
                && call.id == X86_INS_LCALL
                && call.far_call.is_some_and(|(_, offset)| helpers.get(&offset).is_some_and(|name| name == "str_insert"))
            {
                self.strings.insert(i64::from(u16::from_le_bytes([*lo, *hi])),
                    i64::from(u16::from_le_bytes([*cap_lo, *cap_hi])));
            }
        }
    }
}

/// Sweep multi-field and folded one-based record layouts; remove superseded tables.
pub(crate) fn sweep_records<'a>(
    bodies: impl Iterator<Item = (bool, &'a [MInsn])>,
    helpers: &HashMap<i64, String>, tables: &mut IndexMap<i64, TableLayout>,
) -> IndexMap<i64, RecordLayoutMirror> {
    let mut fields = BTreeMap::<i64, BTreeMap<i64, Cell>>::new();
    let mut full_scopes = HashSet::new();
    let mut direct = DirectFields::default();
    for (scope, (pre_entry, body)) in bodies.enumerate() {
        if !pre_entry {
            full_scopes.insert(scope as i64);
            direct.collect(body, helpers);
        }
        let name = Some(if scope == 0 { "main".into() } else { scope.to_string() });
        let bounds = sweep_table_bounds(body, name.clone());
        for ((scope_name, space, offset), stride, base, end) in sweep_table_uses(body, name) {
            if stride <= 0 {
                continue;
            }
            let end = end as usize;
            let anchors = record_anchors(base, stride, &body[end..], helpers);
            if anchors.is_empty() {
                continue;
            }
            let counter = (scope as i64, space, offset);
            let immediate = table_enclosing_bound(body, end, space, offset, scope != 0);
            let fallback = bounds.get(&(scope_name, space.into(), offset)).copied();
            for (anchor, element) in anchors {
                let cell = fields.entry(stride).or_default().entry(anchor).or_default();
                cell.elements.insert(element);
                if let Some(bound) = immediate {
                    cell.immediate.push((counter, bound));
                } else if let Some(bound) = fallback {
                    cell.fallback.push((counter, bound));
                }
            }
        }
    }
    let fields: BTreeMap<_, Vec<_>> = fields.into_iter()
        .map(|(stride, cells)| (stride, cells.into_iter().collect())).collect();
    let mut spans: Vec<_> = tables.iter().map(|(&base, &(count, stride, _, _))| (base, base + count * stride)).collect();
    let original_spans = spans.clone();
    let mut layouts = IndexMap::new();
    for (&stride, cells) in &fields {
        for group in anchor_groups(cells, stride).filter(|group| group.len() == 1) {
            let (base, cell) = &group[0];
            if cell.elements == BTreeSet::from([("string", Some(stride - 1))])
                && direct.strings.get(&(base + stride)) == Some(&(stride - 1))
                && tables.get(base).is_some_and(|table| table.1 == stride && table.2 == "string")
            {
                if let Some(count) = cell.bound().filter(|&count| count > 0) {
                    // This pass tests each fold against the original table set:
                    // a previously folded prefix is not new ownership evidence.
                    let own = (*base, base + tables[base].0 * stride);
                    let actual = base + stride;
                    let end = actual + count * stride;
                    if original_spans.iter().any(|&(left, right)| {
                        (left, right) != own && left < end && actual < right
                    }) {
                        continue;
                    }
                    let layout = RecordLayoutMirror { count, stride, fields: vec![(0, "string".into(), Some(stride - 1))], lo: 1 };
                    place_record(actual, layout, &mut layouts, &mut spans, tables);
                }
            }
        }
    }
    for (&stride, cells) in fields.iter().rev() {
        let mut clusters: Vec<_> = anchor_groups(cells, stride).flat_map(|group| {
            (group.len().min(2)..=group.len()).map(|len| &group[..len])
        }).collect();
        clusters.sort_by_key(|cluster| std::cmp::Reverse(cluster.len()));
        for cluster in clusters {
            let (base, first) = &cluster[0];
            if cluster.len() == 1 && !first.effective_bounds().any(|((scope, _, _), _)| full_scopes.contains(scope)) {
                continue;
            }
            let Some(count) = cluster.iter().map(|(_, cell)| cell.bound()).try_fold(0, |max, value| {
                Some(max.max(value?))
            }) else { continue };
            let plain = tile_cluster(cluster, stride, None);
            if count > 0 {
                let actual = base + stride;
                let plain_blocked = plain.is_some() && spans.iter().any(|&(left, right)| {
                    left < base + (count + 1) * stride && *base < right
                });
                if let Some((_, layout)) = tile_cluster(cluster, stride, Some((&direct, !plain_blocked))) {
                    if place_record(actual, layout, &mut layouts, &mut spans, tables) {
                        continue;
                    }
                }
            }
            if let Some((base, layout)) = plain {
                place_record(base, layout, &mut layouts, &mut spans, tables);
            }
        }
    }
    layouts
}

fn anchor_groups(cells: &[(i64, Cell)], stride: i64) -> impl Iterator<Item = &[(i64, Cell)]> {
    let mut remaining = cells;
    std::iter::from_fn(move || {
        let base = remaining.first()?.0;
        let len = remaining.partition_point(|(anchor, _)| anchor - base < stride);
        let (group, rest) = remaining.split_at(len);
        remaining = rest;
        Some(group)
    })
}

fn place_record(
    base: i64, layout: RecordLayoutMirror, layouts: &mut IndexMap<i64, RecordLayoutMirror>,
    spans: &mut Vec<(i64, i64)>, tables: &mut IndexMap<i64, TableLayout>,
) -> bool {
    let end = base + layout.count * layout.stride;
    let folded: HashSet<_> = layout.fields.iter().filter_map(|&(offset, ref kind, _)| {
        if layout.lo != 1 || kind != "string" {
            return None;
        }
        let anchor = base + offset - layout.stride;
        let (count, stride, kind, _) = tables.get(&anchor)?;
        (*stride == layout.stride && kind == "string").then_some((anchor, anchor + count * stride))
    }).collect();
    if spans.iter().any(|span @ &(left, right)| left < end && base < right && !folded.contains(span)) {
        return false;
    }
    for &(anchor, _) in &folded {
        tables.shift_remove(&anchor);
    }
    spans.retain(|span| !folded.contains(span));
    spans.push((base, end));
    layouts.insert(base, layout);
    true
}

pub(crate) fn fold_straddled_records(records: &mut IndexMap<i64, RecordLayoutMirror>, items: &[DataItem]) {
    let straddled = |base| items.iter().any(|(kind, start, width)| {
        *start < base && base < *start + *width && !matches!(kind.as_str(), "filler" | "bytes" | "shbytes")
    });
    let original = std::mem::take(records);
    for (mut base, mut layout) in original {
        if layout.lo == 0 && layout.count > 1 && straddled(base) {
            base += layout.stride;
            if straddled(base) {
                continue;
            }
            layout.count -= 1;
            layout.lo = 1;
        }
        records.insert(base, layout);
    }
}

impl Cell {
    fn effective_bounds(&self) -> impl Iterator<Item = &(Counter, i64)> {
        self.immediate.iter().chain(self.fallback.iter().filter(|(counter, _)| {
            !self.immediate.iter().any(|(owner, _)| owner == counter)
        }))
    }

    fn bound(&self) -> Option<i64> {
        self.effective_bounds().map(|(_, bound)| *bound).max()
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
            let Some((mut base, mut layout)) = tile_cluster(cluster, stride, None) else { continue };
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

fn tile_cluster(
    cluster: &[(i64, Cell)], stride: i64, shifted: Option<(&DirectFields, bool)>,
) -> Option<(i64, RecordLayoutMirror)> {
    let base = cluster.first()?.0;
    let count = cluster.iter().map(|(_, cell)| cell.bound()).collect::<Option<Vec<_>>>()?
        .into_iter().max()?;
    let mut fields = Vec::new();
    let mut cursor = 0;
    let mut direct_hit = false;
    for (index, (anchor, cell)) in cluster.iter().enumerate() {
        if *anchor - base != cursor {
            return None;
        }
        let (kind, mut capacity) = field_kind(cell, cluster, index, stride, shifted.is_some())?;
        if let Some((direct, _)) = shifted {
            let address = anchor + stride;
            if kind == "string" {
                if let Some(&measured) = direct.strings.get(&address) {
                    capacity = Some(measured);
                    direct_hit = true;
                } else if capacity == Some(stride - 1) {
                    return None;
                }
            } else if kind == "byte" {
                direct_hit |= direct.bytes.contains(&address);
            } else {
                direct_hit |= direct.words.contains(&address);
            }
        } else if kind == "string" && capacity.is_none() {
            capacity = Some(cluster.get(index + 1)?.0 - anchor - 1);
        }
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
    (cursor == stride && !shifted.is_some_and(|(_, need_direct)| need_direct && !direct_hit)).then(|| {
        let lo = i64::from(shifted.is_some());
        (base + lo * stride, RecordLayoutMirror { count: count + 1 - lo, stride, fields, lo })
    })
}

fn field_kind(cell: &Cell, cluster: &[(i64, Cell)], index: usize, stride: i64, shifted: bool) -> Option<Field> {
    let string_only = shifted && cell.elements.iter().any(|&(kind, _)| kind == "string");
    let elements: BTreeSet<_> = cell.elements.iter().copied().filter(|&(kind, _)| !string_only || kind == "string").collect();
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
