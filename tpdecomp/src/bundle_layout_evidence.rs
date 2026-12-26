//! Recover shared declarations from independently scoped instruction streams.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::data_layout::{PointerLayout, TableLayout};
use crate::exe::MainCode;
use crate::m1::{self, AsgArm, TailDst};
use crate::mz::Mz;
use crate::s1a;
use crate::s6::{disassemble_rs, MInsn};
use crate::span::ProbeCtx;
use crate::x86_ids::{X86_INS_LES, X86_INS_MOV};

pub struct LayoutEvidence<'a> {
    main: &'a [MInsn],
    units: Vec<Vec<MInsn>>,
    pre_entry: Vec<Vec<MInsn>>,
}

impl<'a> LayoutEvidence<'a> {
    pub fn new(image: &Mz, main: &'a MainCode, units: &[i64], include_pre_entry: bool) -> Self {
        let body = crate::exe::split_main(&main.instructions, true)
            .map_or(main.instructions.as_slice(), |split| &main.instructions[split.body]);
        let units = units.iter().filter_map(|&paragraph| {
            crate::bundle_data::unit_span_bodies(image, paragraph, 0, 0)
        }).flatten().collect();
        let pre_entry = if include_pre_entry {
            crate::exe::procedure_spans(&main.pre_entry, 0x10000).into_iter().map(|(start, end)| {
                disassemble_rs(&main.pre_entry[start as usize..end as usize], start, &main.pre_entry_relocs)
            }).collect()
        } else {
            Vec::new()
        };
        Self { main: body, units, pre_entry }
    }

    pub fn pointer_fields(&self, helpers: &HashMap<i64, String>) -> IndexMap<i64, PointerLayout> {
        let mut layouts = IndexMap::<_, PointerLayout>::new();
        let mut rejected = HashSet::new();
        for body in std::iter::once(self.main).chain(self.units.iter().map(Vec::as_slice)) {
            for pos in 0..body.len() as i64 {
                let (base, field, kind, capacity, load_pos) =
                    if let Some((base, field, _, capacity, _)) = s1a::ptr_str_assign(body, pos, helpers) {
                        (base, field, "string", Some(capacity), pos + 3)
                    } else if let Some((base, _, _, _)) = s1a::ptr_str_source(body, pos, helpers) {
                        (base, 0, "string", None, pos)
                    } else if let Some((base, field, disp, _, _)) = s1a::ptr_byte_store(body, pos) {
                        (base, field + disp, "byte", None, pos)
                    } else {
                        continue;
                    };
                if rejected.contains(&base)
                    || !s1a::les_ptr_load(body, load_pos).is_some_and(|(_, _, indexed, _)| !indexed)
                {
                    continue;
                }
                let fields = layouts.entry(base).or_default();
                let known = fields.entry(field).or_insert_with(|| (kind.into(), capacity));
                if known.0 == kind && (known.1 == capacity
                    || kind == "string" && (known.1.is_none() || capacity.is_none()))
                {
                    known.1 = known.1.or(capacity);
                } else {
                    layouts.shift_remove(&base);
                    rejected.insert(base);
                }
            }
        }
        layouts
    }

    pub fn string_capacities(&self, helpers: &HashMap<i64, String>) -> IndexMap<i64, i64> {
        static WIDE_REF: LazyLock<Regex> = LazyLock::new(|| Regex::new(
            r"(?:word|dword) ptr \[(0x[0-9a-f]+)\]",
        ).unwrap());
        let ctx = ProbeCtx {
            helper_names: helpers.clone(), span_starts: HashSet::new(), ret_bytes: HashMap::new(),
            cross_bytes: None, helpers_id: 0, starts_id: 0, ret_id: 0, cross_id: None,
        };
        let mut capacities = IndexMap::new();
        let mut rejected = HashSet::new();
        let mut static_refs = BTreeSet::new();
        for body in std::iter::once(self.main).chain(self.pre_entry.iter().chain(&self.units).map(Vec::as_slice)) {
            for (pos, insn) in body.iter().enumerate() {
                for reference in WIDE_REF.captures_iter(&insn.op_str) {
                    if let Ok(offset) = i64::from_str_radix(&reference[1][2..], 16) {
                        static_refs.insert(offset);
                    }
                }
                let pos = pos as i64;
                let note = if let Some((offset, _, cap, _)) = s1a::str_const_assign(body, pos, helpers) {
                    Some((offset, cap))
                } else if let Some((_, dest, cap, _)) = m1::lea_str_assign(body, &ctx, pos) {
                    match dest { AsgArm::Mov(offset) => Some((offset, cap)), _ => None }
                } else if let Some((dest, cap, _)) = m1::str_expr_tail(body, &ctx, pos) {
                    match dest { TailDst::Chain("mov", offset) => Some((offset, cap)), _ => None }
                } else if let Some((_, (kind, offset), cap, _)) = m1::str_num_call(body, &ctx, pos) {
                    (kind == "mov").then_some((offset, cap))
                } else {
                    s1a::readln_call(body, pos, helpers).map(|(_, offset, cap, _)| (offset, cap))
                };
                if let Some((offset, cap)) = note {
                    if *capacities.entry(offset).or_insert(cap) != cap {
                        rejected.insert(offset);
                    }
                }
            }
        }
        capacities.retain(|offset, cap| {
            !rejected.contains(offset) && static_refs.range(*offset + 1..*offset + *cap + 1).next().is_none()
        });
        capacities
    }

    pub fn data_tables(&self, helpers: &HashMap<i64, String>) -> IndexMap<i64, TableLayout> {
        let mut raw = IndexMap::<_, TableEvidence>::new();
        for (scope, (pre_entry, body)) in self.scoped_bodies().enumerate() {
            let scope_name = Some(if scope == 0 { "main".into() } else { scope.to_string() });
            let bounds = s1a::sweep_table_bounds(body, scope_name.clone());
            let mut anchors = HashMap::<_, BTreeSet<_>>::new();
            let mut uses = Vec::new();
            for (counter, stride, explicit, end) in s1a::sweep_table_uses(body, scope_name) {
                let end = end as usize;
                let pointer = explicit.is_none().then(|| pointer_displacement(body.get(end)?)).flatten();
                let Some(base) = explicit.or(pointer).or_else(|| folded_store_base(body, end, stride)) else {
                    continue;
                };
                if stride <= 0 {
                    continue;
                }
                anchors.entry((counter.clone(), stride)).or_default().insert(base);
                uses.push((counter, stride, base, end, pointer.is_some()));
            }
            for (counter, stride, base, end, pointer) in uses {
                let element = if pointer { Some(("pointer", None)) } else { table_element(&body[end..], stride, helpers) };
                let Some(element) = element else { continue };
                let cell = raw.entry((base, stride)).or_default();
                cell.elements.insert(element);
                cell.full |= !pre_entry;
                let nearby = &anchors[&(counter.clone(), stride)];
                if nearby.iter().zip(nearby.iter().skip(1)).any(|(left, right)| right - left < stride) {
                    continue;
                }
                let (scope_name, space, offset) = counter;
                let bound = s1a::table_enclosing_bound(body, end, space, offset, scope != 0)
                    .or_else(|| bounds.get(&(scope_name, space.into(), offset)).copied());
                cell.bound = cell.bound.max(bound);
            }
        }
        let mut candidates: Vec<_> = raw.into_iter().filter_map(|((base, stride), cell)| {
            let count = cell.bound? + 1;
            if cell.elements.len() != 1 {
                return None;
            }
            let (kind, capacity) = cell.elements.into_iter().next()?;
            let end = count.checked_mul(stride)?.checked_add(base)?;
            Some((base, end, (count, stride, kind.into(), capacity), cell.full))
        }).collect();
        // Walk bases in address order without reordering evidence for
        // competing strides at the same base.
        candidates.sort_by_key(|candidate| candidate.0);
        let full_spans: Vec<_> = candidates.iter().filter(|candidate| candidate.3)
            .map(|&(base, end, _, _)| (base, end)).collect();
        let mut accepted = full_spans.clone();
        let mut layouts = IndexMap::new();
        for (base, end, layout, full) in candidates {
            let pool = if full { &full_spans } else { &accepted };
            if layout.2 != "pointer" && pool.iter().any(|&(other, stop)| other != base && other < end && base < stop) {
                continue;
            }
            if !full {
                accepted.push((base, end));
            }
            layouts.insert(base, layout);
        }
        layouts
    }

    pub fn record_tables(
        &self, helpers: &HashMap<i64, String>, tables: &mut IndexMap<i64, TableLayout>,
    ) -> IndexMap<i64, crate::model::RecordLayoutMirror> {
        crate::record_tables::sweep_records(self.scoped_bodies(), helpers, tables)
    }

    pub(crate) fn overlay_tables(
        &self, helpers: &HashMap<i64, String>,
    ) -> (IndexMap<i64, TableLayout>, IndexMap<i64, TableLayout>) {
        let mut words = BTreeMap::<_, TableEvidence>::new();
        let mut bytes = BTreeMap::<_, TableEvidence>::new();
        let mut biased = BTreeMap::<i64, i64>::new();
        let mut guarded_words = Vec::new();
        for body in &self.units {
            let bounds = s1a::sweep_table_bounds(body, None);
            let bound = |end, space: &str, offset| {
                s1a::table_enclosing_bound(body, end, space, offset, true)
                    .or_else(|| bounds.get(&(None, space.into(), offset)).copied())
            };
            for (pos, insn) in body.iter().enumerate() {
                if let Some((base, bound, _)) = s1a::word_table_continue(body, pos) {
                    guarded_words.push((base, bound));
                }
                if let Some((base, limit)) = biased_byte_use(body, pos) {
                    let old = biased.entry(base).or_default();
                    *old = (*old).max(limit);
                }
                let Some((_, (space, offset, _, 2, base), signed, _, _, len)) =
                    s1a::write_int_plaintable_call(body, pos as i64, helpers) else { continue };
                if space == "param" {
                    continue;
                }
                let tail = &body[pos..];
                let end = tail.partition_point(|row| row.addr < insn.addr + len);
                if end == 0 || tail[end - 1].end() != insn.addr + len {
                    continue;
                }
                if let Some(bound) = bound(pos + end, space, offset) {
                    let cell = words.entry(base).or_default();
                    cell.elements.insert((if signed { "integer" } else { "word" }, None));
                    cell.bound = cell.bound.max(Some(bound));
                }
            }
            for ((_, space, offset), base, end, kind) in s1a::sweep_byte_uses(body, None) {
                if let Some(bound) = bound(end as usize, space, offset) {
                    let cell = bytes.entry(base).or_default();
                    cell.elements.insert((kind, None));
                    cell.bound = cell.bound.max(Some(bound));
                }
            }
        }
        for code in self.main.windows(9) {
            if let Some(store) = crate::main_arrays::byte_store_loop(code) {
                let cell = bytes.entry(store.base).or_default();
                cell.elements.insert(("byte", None));
                cell.bound = cell.bound.max(Some(i64::from(store.high)));
            }
        }
        for body in &self.pre_entry {
            for (base, bound) in body.windows(7).filter_map(word_index_fill) {
                let cell = bytes.entry(base).or_default();
                cell.elements.insert(("byte", None));
                cell.bound = cell.bound.max(Some(bound));
            }
        }
        // A loop may index farther than the file I/O that typed the alias.
        for (base, bound) in guarded_words {
            if let Some(cell) = words.get_mut(&base) {
                cell.bound = cell.bound.max(Some(bound));
            }
        }
        for (base, bound) in biased {
            if let Some(cell) = bytes.get_mut(&base) {
                cell.bound = cell.bound.max(Some(bound));
            }
        }
        (unanimous_overlays(words, 2), unanimous_overlays(bytes, 1))
    }

    fn scoped_bodies(&self) -> impl Iterator<Item = (bool, &[MInsn])> {
        std::iter::once((false, self.main))
            .chain(self.units.iter().map(|body| (false, body.as_slice())))
            .chain(self.pre_entry.iter().map(|body| (true, body.as_slice())))
    }
}

/// Direct word-indexed fill loops (probes/py/word_index_byte.py).
fn word_index_fill(seq: &[MInsn]) -> Option<(i64, i64)> {
    let [init, skip, inc, load, store, cmp, jump] = seq else { return None };
    let [0xc6, 0x85, lo, hi, _] = store.raw.as_slice() else { return None };
    if s1a::index_di_load(load)?.0 == "param" || seq.iter().any(|i| i.reloc) {
        return None;
    }
    let mut increment = load.raw.clone();
    increment[0] = 0xff;
    increment[1] &= 0xc7;
    let mut initial = increment.clone();
    initial[0] = 0xc7;
    initial.extend([1, 0]);
    if init.raw != initial || inc.raw != increment
        || skip.raw.first() != Some(&0xeb) || skip.branch_target != Some(load.addr)
        || jump.raw.first() != Some(&0x75) || jump.branch_target != Some(inc.addr)
        || cmp.raw.get(1..load.raw.len())? != &load.raw[1..]
    {
        return None;
    }
    let bound = match (cmp.raw[0], &cmp.raw[load.raw.len()..]) {
        (0x83, [n]) => i64::from(*n as i8),
        (0x81, [a, b]) => i64::from(i16::from_le_bytes([*a, *b])),
        _ => return None,
    };
    let base = i64::from(u16::from_le_bytes([*lo, *hi]));
    (bound > 0 && base + bound < 65536).then_some((base, bound))
}

fn biased_byte_use(body: &[MInsn], pos: usize) -> Option<(i64, i64)> {
    if !matches!(body[pos].raw.as_slice(), [0x8b, 0x46 | 0x86, ..]) {
        return None;
    }
    let ((_, _, offset), _, adjust, load) = s1a::byte_counter_load_adjust(body, pos as i64, None)?;
    let cmp = body.get(load as usize)?;
    let &[0x80, 0xbd, x, y, _] = cmp.raw.as_slice() else { return None };
    if cmp.reloc || adjust == 0 { return None; }
    let base = i64::from(u16::from_le_bytes([x, y]));
    let limit = s1a::biased_byte_bound(body, pos, load as usize, offset, adjust)?;
    (base + limit < 65536).then_some((base, limit))
}

fn unanimous_overlays(raw: BTreeMap<i64, TableEvidence>, stride: i64) -> IndexMap<i64, TableLayout> {
    raw.into_iter().filter_map(|(base, cell)| {
        if cell.elements.len() != 1 {
            return None;
        }
        let (kind, _) = cell.elements.into_iter().next()?;
        (stride != 1 || kind == "byte").then_some((base, (cell.bound? + 1, stride, kind.into(), None)))
    }).collect()
}

#[derive(Default)]
struct TableEvidence {
    elements: HashSet<(&'static str, Option<i64>)>,
    bound: Option<i64>,
    full: bool,
}

fn pointer_displacement(insn: &MInsn) -> Option<i64> {
    if insn.id != X86_INS_LES || insn.reloc {
        return None;
    }
    match insn.raw.as_slice() {
        [0xc4, 0x3d | 0x7d | 0xbd, disp] => Some(i64::from(*disp)),
        [0xc4, 0x3d | 0x7d | 0xbd, lo, hi] => Some(i64::from(u16::from_le_bytes([*lo, *hi]))),
        _ => None,
    }
}

fn folded_store_base(body: &[MInsn], end: usize, stride: i64) -> Option<i64> {
    let store = body.get(end)?;
    let &[op @ (0x88 | 0x89), mode, lo, hi] = store.raw.as_slice() else { return None };
    if store.reloc || store.id != X86_INS_MOV || mode & 0xc7 != 0x85 {
        return None;
    }
    let shifts = body[..end].iter().rev().take_while(|insn| !insn.reloc && insn.raw == b"\xd1\xe7").count();
    if shifts == 0 || 1_i64.checked_shl(shifts.try_into().ok()?)? != stride {
        return None;
    }
    let [value, index] = body.get(end.checked_sub(shifts + 2)?..end - shifts)? else { return None };
    let &[0x8b, 0x7e, disp] = index.raw.as_slice() else { return None };
    if index.reloc || value.reloc || disp as i8 >= 0 {
        return None;
    }
    let (load, register, slot) = match value.raw.as_slice() {
        &[load, mode, disp] if mode & 0xc7 == 0x46 => (load, mode, i16::from(disp as i8)),
        &[load, mode, lo, hi] if mode & 0xc7 == 0x86 => (load, mode, i16::from_le_bytes([lo, hi])),
        _ => return None,
    };
    (load == op + 2 && (register ^ mode) & 0x38 == 0 && slot == i16::from(disp as i8))
        .then_some(i64::from(u16::from_le_bytes([lo, hi])))
}

fn table_element(tail: &[MInsn], stride: i64, helpers: &HashMap<i64, String>) -> Option<(&'static str, Option<i64>)> {
    let first = tail.first()?;
    if let [ds, di, value, push, call, ..] = tail {
        if ds.raw == b"\x1e" && di.raw == b"\x57" {
            let helper = |insn: &MInsn| helpers.get(&insn.far_call?.1).map(String::as_str);
            if helper(value) == Some("str_eq") {
                return Some(("string", Some(stride - 1)));
            }
            if push.raw != b"\x50" || push.reloc || value.reloc {
                return None;
            }
            return match (value.raw.as_slice(), helper(call)) {
                ([0xb8, lo, hi], Some("str_insert")) if i64::from(u16::from_le_bytes([*lo, *hi])) + 1 == stride
                    => Some(("string", Some(stride - 1))),
                ([0x31, 0xc0], Some("text_write_str")) => Some(("string", Some(stride - 1))),
                _ => None,
            };
        }
    }
    if first.id == X86_INS_MOV && first.op_str.contains("[di +") {
        if first.op_str.contains("byte ptr") {
            return Some(("byte", None));
        }
        if first.op_str.contains("word ptr") {
            return Some(("word", None));
        }
    }
    (first.id == X86_INS_LES).then_some(("pointer", None))
}
