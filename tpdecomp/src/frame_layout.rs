//! Evidence-based placement of local variables in a Turbo Pascal frame.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use indexmap::IndexMap;

use crate::param_recovery::parameter_operands;
use crate::s1b::Found;
use crate::s2;
use crate::s6::MInsn;
use crate::span::has_pfx;
use crate::x86_ids::*;

pub(crate) mod outer_strings;
mod packed_strings;

#[derive(Clone, Default)]
pub struct FrameEvidence {
    pub caps: BTreeMap<i64, i64>,
    pub operations: BTreeSet<i64>,
    pub files: BTreeSet<i64>,
    pub untyped: BTreeSet<i64>,
    pub arguments: BTreeSet<i64>,
    pub words: BTreeSet<i64>,
    pub arrays: IndexMap<(i64, i64), i64>,
    pub buffers: BTreeMap<i64, i64>,
    pub pointers: BTreeSet<i64>,
    pub chars: BTreeSet<i64>,
    /// Three words that move through AX, BX and DX together.
    pub reals: BTreeSet<i64>,
    /// A word is an Integer unless the code treats it as unsigned.
    pub signed_words: bool,
}

impl FrameEvidence {
    /// Reals that are moved as three words, and indexed words.
    pub(crate) fn collect_indexed(&mut self, body: &[MInsn]) {
        for code in body.windows(3) {
            for op in [0x8b, 0x89] {
                let fields = [&code[0], &code[1], &code[2]].map(|insn| direct_frame_field(insn, op, &[0, 2, 3], 0));
                let registers = [&code[0], &code[1], &code[2]].map(|insn| insn.raw.get(1).map_or(0, |modrm| modrm >> 3 & 7));
                if let ([Some(low), Some(middle), Some(high)], [0, 3, 2]) = (fields, registers) {
                    if low < -5 && middle == low + 2 && high == low + 4 {
                        self.reals.insert(-low);
                    }
                }
            }
        }
        // An indexed word shows where an array with the lower bound 1 is.
        for code in body.windows(2) {
            if let ([0xd1, 0xe7], [0x8b | 0x89 | 0x3b | 0xc7 | 0xff, modrm, displacement @ ..]) = (code[0].raw.as_slice(), code[1].raw.as_slice()) {
                let displacement = match (modrm & 0xc7, displacement) {
                    (0x43, [low, ..]) => i64::from(*low as i8),
                    (0x83, [low, high, ..]) => i64::from(i16::from_le_bytes([*low, *high])),
                    _ => continue,
                };
                if displacement < -3 {
                    self.words.insert(-displacement - 2);
                }
            }
        }
    }
}

pub type LocalDeclarations = Vec<(String, String, i64)>;
pub type LocalNames = IndexMap<i64, (String, String)>;

pub(crate) fn declared_depth(name: &str) -> Option<i64> {
    name.strip_prefix('L')?.parse().ok()
}

/// Collect the instruction evidence used to declare a linked body's locals.
pub fn linked_frame_evidence(
    body: &[MInsn],
    helpers: &HashMap<i64, String>,
    starts: &HashSet<i64>,
    returns: &HashMap<i64, i64>,
    paragraph: i64,
    cross_bytes: Option<&HashMap<i64, i64>>,
) -> FrameEvidence {
    linked_frame_evidence_for_dialect(body, helpers, starts, returns, paragraph, cross_bytes, false)
}

pub(crate) fn linked_frame_evidence_for_dialect(
    body: &[MInsn], helpers: &HashMap<i64, String>, starts: &HashSet<i64>,
    returns: &HashMap<i64, i64>, paragraph: i64, cross_bytes: Option<&HashMap<i64, i64>>,
    g_plus: bool,
) -> FrameEvidence {
    let s2::FrameSweeps {
        mut files, mut untyped, mut words, buffers: (buffers, pointers, block_results),
        caps, string_ops, arguments, mut arrays, chars,
    } = s2::sweep_bundle(body, helpers, starts, returns, Some(paragraph), false, cross_bytes, g_plus);
    if g_plus {
        crate::s1b_rows::frame_string_literal::collect_arrays(body, helpers, &mut arrays);
    }
    let clashes: Vec<_> = files.intersection(&untyped).copied().collect();
    for depth in clashes {
        files.remove(&depth);
        untyped.remove(&depth);
    }
    words.extend(block_results);
    let mut evidence = FrameEvidence {
        caps: caps.into_iter().collect(),
        operations: string_ops.into_iter().collect(),
        files: files.into_iter().collect(),
        untyped: untyped.into_iter().collect(),
        arguments: arguments.into_iter().collect(),
        words: words.into_iter().collect(),
        arrays,
        buffers: buffers.into_iter().collect(),
        pointers: pointers.into_iter().collect(),
        chars: chars.into_iter().collect(),
        ..Default::default()
    };
    if g_plus {
        // Two adjacent by-value copies can otherwise collapse into one
        // anonymous pad. Keep the two bases when the body indexes their
        // bytes and passes both addresses to other routines.
        if let Some((copies, first)) = crate::value_records::prologue(body) {
            if let [a, b] = copies.as_slice() {
                let indexed = |depth: i64| body[first..].iter().any(|i| {
                    matches!(i.raw.as_slice(), [0x8a | 0x3a, 0x83, lo, hi]
                        if !i.reloc && -i64::from(i16::from_le_bytes([*lo, *hi])) == depth)
                });
                if a.size == b.size && a.depth == a.size && b.depth == a.size + b.size
                    && a.size % 2 == 0 && a.param == b.param + 4
                    && copies.iter().all(|c| indexed(c.depth)
                        && !evidence.caps.contains_key(&c.depth)
                        && !evidence.operations.contains(&c.depth)
                        && evidence.buffers.get(&c.depth).is_none_or(|size| *size == c.size)
                        && body[first..].windows(3).any(|v| {
                            matches!(v[0].raw.as_slice(), [0x8d, 0xbe, lo, hi]
                                if -i64::from(i16::from_le_bytes([*lo, *hi])) == c.depth)
                                && v[1].raw == [0x16] && v[2].raw == [0x57]
                        }))
                {
                    evidence.buffers.extend(copies.iter().map(|c| (c.depth, c.size)));
                }
            }
        }
        for code in body.windows(8) {
            if let Some((depth, _, bound, _)) = indexed_fill(code) {
                // Keep anonymous storage anonymous. Renumbering subsequent
                // pads can hide an outer array behind a child's local pad.
                if evidence.arguments.contains(&depth) && !evidence.caps.contains_key(&depth)
                    && !evidence.operations.contains(&depth) {
                    evidence.buffers.entry(depth).or_insert(bound + 1);
                }
            }
        }
    }
    evidence
}

// A zero-based fill establishes the extent of an otherwise untyped
// buffer. Require the exact counter and both private loop edges.
pub(crate) fn indexed_fill(code: &[MInsn]) -> Option<(i64, i64, i64, u8)> {
    let [zero, init, skip, step, index, store, cmp, back] = code else { return None };
    let &[0x89, 0x86, a, b] = init.raw.as_slice() else { return None };
    let &[0xc6, 0x83, lo, hi, value] = store.raw.as_slice() else { return None };
    let &[0x81, 0xbe, c, d, l, h] = cmp.raw.as_slice() else { return None };
    let counter = -i64::from(i16::from_le_bytes([a,b]));
    let depth = -i64::from(i16::from_le_bytes([lo,hi]));
    let bound = i64::from(u16::from_le_bytes([l,h]));
    if zero.raw != [0x31, 0xc0] || skip.raw != [0xeb, 4] || skip.branch_target != Some(index.addr)
        || step.raw != [0xff, 0x86, a, b] || index.raw != [0x8b, 0xbe, a, b] || (a,b) != (c,d)
        || back.raw.first() != Some(&0x75) || back.branch_target != Some(step.addr)
        || counter < depth + 2 || depth % 2 != 0 || !(128..depth).contains(&bound) || bound % 2 == 0
        || code.iter().any(|i| i.reloc) || code.windows(2).any(|p| p[0].end() != p[1].addr)
    {
        return None;
    }
    Some((depth, counter, bound, value))
}

/// Declare locals and add any inferred exact-fit string capacities for matching.
pub fn prepare_local_declarations(
    body: &[MInsn], sub_sp: i64, temps: i64, evidence: &mut FrameEvidence,
) -> (LocalDeclarations, LocalNames, bool) {
    let partition = partition_locals(body, sub_sp, temps, evidence);
    let partitioned = partition.is_some();
    let (mut declarations, names) = partition.unwrap_or_default();
    if names.is_empty() {
        declarations.clear();
        if let Some(size) = sub_sp.checked_sub(temps).filter(|&size| size > 0) {
            declarations.push(("Frame".into(), format!("array[0..{}] of Byte", size - 1), size));
        }
    }
    let types: HashMap<_, _> = declarations.iter()
        .map(|(name, typ, _)| (name.as_str(), typ.as_str())).collect();
    for (&depth, (name, kind)) in &names {
        if kind == "string" && !evidence.caps.contains_key(&depth) {
            if let Some(capacity) = types.get(name.as_str())
                .and_then(|typ| typ.strip_prefix("string["))
                .and_then(|typ| typ.strip_suffix(']'))
                .and_then(|capacity| capacity.parse().ok())
            {
                evidence.caps.insert(depth, capacity);
            }
        }
    }
    (declarations, names, partitioned)
}

// `attempt_for_byte` records the byte's depth plus one for word-sized
// bookkeeping in both dialects. Only `attempt_for_local` records an
// unadjusted byte depth. Check the actual CMP AL,[BP-depth] at the latch.
pub(crate) fn saved_bound_span(body: &[MInsn], tail: i64, depth: i64) -> i64 {
    let cmp = body.binary_search_by_key(&tail, |ins| ins.addr).ok()
        .and_then(|pos| body.get(pos + 1));
    if depth > 0 && cmp.is_some_and(|ins| direct_frame_field(ins, 0x3a, &[0], 0) == Some(-depth)) {
        1
    } else {
        2
    }
}

// Successive loops can reuse a bound. Only walk out through enclosing
// loops whose slots are adjacent.
pub(crate) fn saved_bound_base(shapes: &Found, body: &[MInsn]) -> Option<i64> {
    let (&head, inner) = shapes.fors.iter().max_by_key(|(_, row)| row.6)?;
    let depth = inner.6?;
    let mut base = depth.checked_sub(saved_bound_span(body, inner.1, depth))?;
    let mut range = (head, inner.2);
    while let Some((&outer, row)) = shapes.fors.iter().find(|(_, row)| {
        row.6 == Some(base) && row.0 <= range.0 && range.1 <= row.1
    }) {
        base = base.checked_sub(saved_bound_span(body, row.1, base))?;
        range = (outer, row.2);
    }
    Some(base)
}

/// Drop compiler-owned temporaries from the declared frame after emission.
pub fn trim_local_declarations(
    body: &[MInsn],
    ctx: &crate::s1b::SpanCtx,
    shapes: &Found,
    source: &[String],
    temps: i64,
    declarations: &mut LocalDeclarations,
    partitioned: bool,
    evidence: &FrameEvidence,
) -> Result<(), &'static str> {
    let loops: Vec<_> = shapes.fors.values().filter_map(|row| {
        Some((row.4, row.5, row.6?))
    }).collect();
    let referenced = |name: &str| {
        if ctx.index_views.values().any(|ty| ty.ends_with(&format!(" absolute {name}"))) {
            return true;
        }
        // A constant array subscript ends in ']', not a word character.
        let name = name.split_once('[').map_or(name, |(base, _)| base);
        let pattern = format!(r"\b{}\b", regex::escape(name));
        regex::Regex::new(&pattern).is_ok_and(|pattern| source.iter().any(|line| pattern.is_match(line)))
    };
    // Repartitioning must preserve the spelling of a referenced element:
    // its depth alone could also identify a standalone string.
    let keeps_name = |names: &LocalNames, depth: i64, old: &str| {
        names.get(&depth).is_some_and(|(new, _)| {
            new == old || (!old.contains('[') && !new.contains('['))
        })
    };
    if shapes.with_frame {
        if temps != 0 || !loops.is_empty() || ctx.sub_sp != 4
            || declarations.iter().map(|d| d.2).sum::<i64>() != 4
            || declarations.iter().any(|d| referenced(&d.0))
        {
            return Err("with frame");
        }
        declarations.clear();
        return Ok(());
    }
    if let Some(end) = saved_bound_base(shapes, body) {
        if end < temps { return Err("for-books"); }
        let (mut trimmed, mut names) = partition_locals(body, end, temps, evidence).ok_or("for-books")?;
        crate::s1b_rows::frame_readln::declare_rows(body, ctx, &mut trimmed, &mut names);
        let lost = ctx.frame_locals.iter().any(|(&depth, (name, _))| {
            if depth <= end { !keeps_name(&names, depth, name) } else { referenced(name) }
        });
        if lost || loops.iter().any(|&(counter, _, _)| counter.is_some_and(|c| !names.contains_key(&c))) {
            return Err("for-books");
        }
        let signed: HashSet<_> = loops.iter().filter(|row| row.1)
            .filter_map(|&(counter, _, _)| counter.map(|c| &names[&c].0)).collect();
        for (name, typ, _) in &mut trimmed {
            if signed.contains(name) {
                *typ = (if typ == "Byte" { "ShortInt" } else { "Integer" }).into();
            }
        }
        *declarations = trimmed;
        return Ok(());
    }
    let workspace = ctx.frame_ws.first().copied().unwrap_or(0);
    let Some(bytes) = workspace.checked_mul(256).filter(|&bytes| bytes > 0) else {
        return Ok(());
    };
    // Expression workspaces become known only after scanning statements.
    // Keeping a named copy there would allocate the same bytes twice.
    if ctx.g_plus && body.windows(8).any(|copy| {
        let Some((_, depth, cap)) = crate::m1::immediate_local_copy(copy) else { return false };
        depth > ctx.sub_sp.saturating_sub(bytes) && evidence.caps.get(&depth) == Some(&cap)
            && ctx.frame_locals.get(&depth).is_some_and(|(name, kind)| kind == "string" && referenced(name))
    }) {
        return Err("temps");
    }
    let Some(end) = ctx.sub_sp.checked_sub(bytes).filter(|&end| end >= temps) else {
        return Ok(());
    };
    if partitioned && !ctx.frame_locals.is_empty() {
        let mut evidence = evidence.clone();
        evidence.arrays.clear();
        // A newly discovered string result workspace shortens the frame.
        // Preserve proven pointer locals below that workspace: splitting
        // them into words invalidates GetMem and captured dereferences.
        evidence.pointers.retain(|depth| *depth <= end
            && ctx.frame_locals.get(depth).is_some_and(|(_, kind)| kind == "pointer"));
        // Keep transfer extents when trimming: separately addressed
        // elements still belong to their buffer.
        if let Some((mut trimmed, mut names)) = partition_locals(body, end, temps, &evidence) {
            crate::s1b_rows::frame_readln::declare_rows(body, ctx, &mut trimmed, &mut names);
            if !ctx.frame_locals.iter().any(|(&depth, (name, _))| {
                !keeps_name(&names, depth, name) && referenced(name)
            }) {
                *declarations = trimmed;
            }
        }
    } else if declarations.first().is_some_and(|decl| decl.0 == "Frame") {
        declarations.clear();
        if end > temps {
            let size = end - temps;
            declarations.push(("Frame".into(), format!("array[0..{}] of Byte", size - 1), size));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Region {
    lo: i64,
    hi: i64,
    kind: &'static str,
}

impl Region {
    fn new(depth: i64, size: i64, kind: &'static str) -> Self {
        Self { lo: depth - size + 1, hi: depth, kind }
    }

    fn size(self) -> i64 { self.hi - self.lo + 1 }

    fn overlaps(self, other: Self) -> bool {
        self.lo <= other.hi && other.lo <= self.hi
    }

    fn contains(self, depth: i64) -> bool { (self.lo..=self.hi).contains(&depth) }
}

pub(crate) fn displacement(bytes: &[u8]) -> Option<i64> {
    match bytes {
        [byte] => Some(i64::from(*byte as i8)),
        [lo, hi] => Some(i64::from(i16::from_le_bytes([*lo, *hi]))),
        _ => None,
    }
}

fn direct_frame_field(insn: &MInsn, opcode: u8, allowed_regs: &[u8], suffix: usize) -> Option<i64> {
    let [op, modrm, rest @ ..] = insn.raw.as_slice() else { return None };
    if *op != opcode || !allowed_regs.contains(&((modrm >> 3) & 7)) {
        return None;
    }
    let width = match modrm & 0xC7 {
        0x46 => 1,
        0x86 => 2,
        _ => return None,
    };
    (rest.len() == width + suffix).then(|| displacement(&rest[..width])).flatten()
}

fn signed_local(compare: &MInsn, next: &MInsn) -> Option<i64> {
    if compare.reloc || next.reloc {
        return None;
    }
    if compare.id == X86_INS_CMP && next.branch_target.is_some() && next.raw.len() == 2
        && matches!(next.id, X86_INS_JL | X86_INS_JGE | X86_INS_JLE | X86_INS_JG)
        && !has_pfx(&next.raw, b"\xf2")
    {
        return match compare.raw.as_slice() {
            [0x83, 0x7E, byte, _] => displacement(&[*byte]),
            [0x81, 0xBE, lo, hi, _, _] => displacement(&[*lo, *hi]),
            _ => None,
        };
    }
    if compare.id == X86_INS_MOV && next.raw == [0x99] {
        return direct_frame_field(compare, 0x8B, &[0], 0);
    }
    None
}

fn pointer_push(body: &[MInsn], accesses: &[Vec<(i64, i64)>], position: usize, base: i64) -> bool {
    if accesses[position] == [(base + 2, 2)] {
        return body.get(position + 1).is_some_and(|insn| insn.id == X86_INS_PUSH)
            && accesses[position + 1] == [(base, 2)];
    }
    accesses[position] == [(base, 2)] && position > 0 && body[position - 1].id == X86_INS_PUSH
        && accesses[position - 1] == [(base + 2, 2)]
}

/// Partition the allocated frame without moving any recovered cell.
pub fn partition_locals(
    body: &[MInsn], sub_sp: i64, temps: i64, evidence: &FrameEvidence,
) -> Option<(LocalDeclarations, LocalNames)> {
    if !(0..=65535).contains(&sub_sp) || !(0..=65535).contains(&temps)
        || evidence.caps.iter().any(|(&depth, &cap)| !(-65535..=65535).contains(&depth) || !(0..=255).contains(&cap))
        || evidence.buffers.iter().any(|(&depth, &width)| !(-65535..=65535).contains(&depth) || !(-65535..=65535).contains(&width))
    {
        return None;
    }
    let total = sub_sp.checked_sub(temps)?;
    if total < 0 {
        return None;
    }
    if total == 0 {
        return Some((Vec::new(), LocalNames::new()));
    }
    let accesses: Vec<_> = body.iter().map(parameter_operands).collect();
    let mut stored = BTreeSet::new();
    let mut used = BTreeSet::new();
    let mut widths = BTreeMap::new();
    let mut word_depths = BTreeSet::new();
    for (insn, operands) in body.iter().zip(&accesses) {
        if insn.id == X86_INS_LEA {
            if let Some(displacement) = direct_frame_field(insn, 0x8D, &[3, 6, 7], 0).filter(|&off| off < 0) {
                used.insert(-displacement);
            }
            continue;
        }
        if insn.id == X86_INS_MOV {
            if let Some(displacement) = direct_frame_field(insn, 0xC6, &[0], 1).filter(|&off| off < 0) {
                stored.insert(-displacement);
            }
        }
        for &(offset, width) in operands {
            if offset >= 0 {
                continue;
            }
            let depth = -offset;
            if width >= 2 {
                word_depths.insert(depth);
            }
            if depth > temps {
                match width {
                    1 => { widths.entry(depth).or_insert(1); }
                    2 => { widths.insert(depth, 2); }
                    _ => {}
                }
            }
        }
    }
    for &depth in evidence.words.range((temps + 1)..) {
        widths.insert(depth, 2);
    }
    for &depth in evidence.chars.range((temps + 1)..) {
        if widths.get(&depth).copied().unwrap_or(1) == 1 {
            widths.insert(depth, 4);
        }
    }
    for pair in body.windows(2) {
        if let Some(displacement) = signed_local(&pair[0], &pair[1]).filter(|&off| off < 0) {
            if widths.get(&-displacement) == Some(&2) {
                widths.insert(-displacement, 3);
            }
        }
    }
    if evidence.signed_words {
        for (&depth, width) in &mut widths {
            if *width == 2 && !crate::param_recovery::unsigned_word(body, -depth) {
                *width = 3;
            }
        }
    }
    for &depth in &evidence.reals {
        widths.retain(|&at, _| at > depth || at <= depth - 6);
        widths.insert(depth, 6);
    }
    let in_frame = |region: Region| region.lo > temps && region.hi <= sub_sp;
    let clean = |region: Region| word_depths.range(region.lo..=region.hi).next().is_none();
    let overlaps = |region: Region, others: &[Region]| others.iter().any(|&other| region.overlaps(other));
    let mut scalars = Vec::new();
    for (depth, width) in widths {
        let (size, kind) = match width {
            1 => (1, "byte"), 4 => (1, "char"), 3 => (2, "integer"), 6 => (6, "real"), _ => (2, "word"),
        };
        let region = Region::new(depth, size, kind);
        if in_frame(region) && !overlaps(region, &scalars) {
            scalars.push(region);
        }
    }
    // A far argument can be a single byte. Its speculative 256-byte
    // slot must not hide a fixed literal copy with a confirmed bound.
    // A folded array may start at index zero or one; reserve the union
    // of both possible ranges before treating a copy as independent.
    let mut fixed = Vec::new();
    let mut elements = BTreeSet::new();
    if !evidence.caps.is_empty() {
        for copy in body.windows(8) {
            let Some((_, depth, cap)) = crate::m1::immediate_local_copy(copy) else { continue };
            if evidence.caps.get(&depth) != Some(&cap) {
                continue;
            }
            let region = Region::new(depth, cap + 1, "string");
            if !in_frame(region) || !clean(region)
                || scalars.iter().any(|&r| r.kind != "byte" && region.overlaps(r))
            {
                continue;
            }
            if evidence.arrays.iter().any(|(&(folded, stride), &bound)| {
                stride > 0 && bound > 0 && region.lo <= folded
                    && region.hi > folded.saturating_sub(stride.saturating_mul(bound))
            }) {
                if depth % 2 == 0 {
                    elements.insert(depth);
                }
            } else {
                fixed.push(region);
            }
        }
    }
    let packed = packed_strings::runs(&fixed, evidence, &scalars, &used);
    fixed.retain(|r| r.hi % 2 == 0);
    fixed.extend_from_slice(&packed);
    let mut string_signals = stored;
    string_signals.extend(evidence.caps.iter().filter_map(|(&depth, &cap)| (cap == 255).then_some(depth)));
    string_signals.extend(&evidence.operations);
    let candidates: BTreeSet<_> = string_signals.union(&evidence.arguments).copied()
        .filter(|depth| !elements.contains(depth))
        .filter(|depth| used.contains(depth) && (string_signals.contains(depth) || !evidence.buffers.contains_key(depth)))
        .filter(|depth| evidence.caps.get(depth).is_none_or(|&cap| cap == 255)).collect();
    let mut open = Vec::new();
    for &depth in &candidates {
        let region = Region::new(depth, 256, "string");
        if !string_signals.contains(&depth) && overlaps(region, &fixed) {
            continue;
        }
        if depth >= 256 && depth % 2 == 0 && in_frame(region) && clean(region) && !overlaps(region, &open) {
            open.push(region);
        }
    }
    let mut sized = Vec::new();
    for run in packed.into_iter().filter(|&r| !overlaps(r, &open)) {
        elements.extend(evidence.caps.range(run.lo..=run.hi).map(|(&depth, _)| depth));
        sized.push(run);
    }
    for (&depth, &cap) in evidence.caps.iter().filter(|&(_, &cap)| cap != 255) {
        if elements.contains(&depth) {
            continue;
        }
        let region = Region::new(depth, cap + 1, "string");
        if depth % 2 == 0 && in_frame(region) && !overlaps(region, &open) && clean(region)
            && !scalars.iter().any(|&other| other.kind != "byte" && region.overlaps(other))
        {
            sized.push(region);
        }
    }
    let shallow: BTreeSet<_> = evidence.operations.intersection(&used).copied()
        .filter(|depth| !evidence.caps.contains_key(depth)).collect();
    for &depth in &shallow {
        if depth % 2 != 0 || depth >= 256 || depth > sub_sp {
            continue;
        }
        let mut lo = depth;
        while lo - 1 > temps {
            let previous = lo - 1;
            if shallow.contains(&previous) || sized.iter().chain(&open).any(|r| r.contains(previous))
                || scalars.iter().any(|r| r.kind != "byte" && r.contains(previous))
            {
                break;
            }
            lo = previous;
        }
        let region = Region { lo, hi: depth, kind: "string" };
        if region.size() >= 2 && clean(region) {
            sized.push(region);
        }
    }
    for depth in candidates {
        if depth % 2 != 0 || depth > sub_sp {
            continue;
        }
        let mut lo = temps + 1;
        let mut inside = false;
        for obstacle in open.iter().chain(&scalars).chain(&sized) {
            if obstacle.contains(depth) {
                inside = true;
                break;
            }
            if obstacle.hi < depth {
                lo = lo.max(obstacle.hi + 1);
            }
        }
        let region = Region { lo, hi: depth, kind: "string" };
        // One separately passed byte bounded on both sides by byte locals.
        if !inside && region.size() == 1 && evidence.arguments.contains(&(depth - 1))
            && evidence.arguments.contains(&depth) && !string_signals.contains(&depth)
            && !evidence.caps.contains_key(&depth) && !evidence.buffers.contains_key(&depth)
            && [depth - 1, depth + 1].iter().all(|d| {
                scalars.iter().any(|r| r.hi == *d && r.kind == "byte")
            })
        {
            scalars.push(Region::new(depth, 1, "byte"));
            continue;
        }
        if !inside && (2..=255).contains(&region.size()) && clean(region) {
            // Separate byte addresses at the end of a var argument run
            // outweigh a gap-only string[1].
            if region.size() == 2 && evidence.arguments.contains(&(lo - 1))
                && scalars.iter().any(|r| r.hi == lo - 1 && r.kind == "byte")
                && [lo, depth].iter().all(|d| evidence.arguments.contains(d)
                    && used.contains(d) && !string_signals.contains(d)
                    && !evidence.caps.contains_key(d) && !evidence.buffers.contains_key(d))
            {
                scalars.extend([Region::new(lo, 1, "byte"), Region::new(depth, 1, "byte")]);
                continue;
            }
            sized.push(region);
        }
    }
    let mut buffers = Vec::new();
    for (&depth, &extent) in &evidence.buffers {
        let region = Region::new(depth, extent, "buf");
        if extent >= 2 && extent % 2 == 0 && depth % 2 == 0 && in_frame(region)
            && !overlaps(region, &open) && !overlaps(region, &sized) && clean(region)
            && !scalars.iter().any(|&other| other.kind != "byte" && region.overlaps(other))
        {
            buffers.push(region);
        }
    }
    let mut pointers = Vec::new();
    for &depth in &evidence.pointers {
        if !(4..=sub_sp).contains(&depth) || depth % 2 != 0 {
            continue;
        }
        let region = Region::new(depth, 4, "pointer");
        if !in_frame(region)
            || overlaps(region, &open) || overlaps(region, &sized)
            || scalars.iter().any(|&other| region.overlaps(other)
                && (other.kind == "byte" || other.lo < region.lo || other.hi > region.hi))
        {
            continue;
        }
        let base = -depth;
        if body.iter().zip(&accesses).enumerate().all(|(position, (insn, operands))| {
            operands.iter().all(|&(offset, width)| {
                insn.id == X86_INS_LEA || !(-region.hi..=-region.lo).contains(&offset)
                    || matches!(insn.id, X86_INS_LES | X86_INS_LDS) && offset == base && width == 4
                    || width == 2 && (insn.id == X86_INS_MOV && insn.op_str.split(',').next().is_some_and(|dst| dst.contains('['))
                        || insn.id == X86_INS_PUSH && pointer_push(body, &accesses, position, base))
            })
        }) {
            pointers.push(region);
        }
    }
    scalars.retain(|&region| {
        if region.kind == "byte" { !overlaps(region, &sized) && !overlaps(region, &buffers) }
        else { !overlaps(region, &pointers) }
    });
    let mut combined = open.clone();
    combined.extend(scalars.iter().copied().filter(|&region| !overlaps(region, &open)));
    combined.extend_from_slice(&sized);
    for (depths, size, kind) in [(&evidence.files, 256, "text"), (&evidence.untyped, 128, "file")] {
        for &depth in depths {
            if !(size..=sub_sp).contains(&depth) {
                continue;
            }
            let region = Region::new(depth, size, kind);
            if depth >= size && depth % 2 == 0 && in_frame(region) && clean(region)
                && !overlaps(region, &scalars) && !overlaps(region, &combined)
            {
                combined.push(region);
            }
        }
    }
    for region in pointers.into_iter().chain(buffers) {
        if !overlaps(region, &combined) {
            combined.push(region);
        }
    }
    let (mut declarations, mut names) =
        render_locals(combined, sub_sp, temps, total, evidence)?;
    merge_long_locals(body, &accesses, &mut declarations, &mut names);
    Some((declarations, names))
}

fn append_pad(
    declarations: &mut LocalDeclarations, pad_no: &mut usize, cursor: i64, end: i64,
) {
    if cursor > end {
        return;
    }
    let array_end = if end % 2 != 0 { end - 1 } else { end };
    if cursor <= array_end {
        *pad_no += 1;
        let width = array_end - cursor + 1;
        let text = if width == 1 { "Byte".into() } else { format!("array[0..{}] of Byte", width - 1) };
        declarations.push((format!("Pad{pad_no}"), text, width));
    }
    if array_end != end {
        *pad_no += 1;
        declarations.push((format!("Pad{pad_no}"), "Byte".into(), 1));
    }
}

fn render_locals(
    mut regions: Vec<Region>, sub_sp: i64, temps: i64, total: i64,
    evidence: &FrameEvidence,
) -> Option<(LocalDeclarations, LocalNames)> {
    regions.sort_unstable();
    let mut declarations = Vec::new();
    let mut names = LocalNames::new();
    let mut cursor = temps + 1;
    let mut pad_no = 0;
    for region in regions {
        append_pad(&mut declarations, &mut pad_no, cursor, region.lo - 1);
        let size = region.size();
        if region.kind == "rows" {
            let cap = evidence.caps[&region.hi];
            let count = size / (cap + 1);
            let name = format!("Rows{}", region.hi);
            for i in 0..count {
                names.insert(region.hi - i * (cap + 1), (format!("{name}[{}]", i + 1), "string".into()));
            }
            declarations.push((name, format!("array[1..{count}] of string[{cap}]"), size));
            cursor = region.hi + 1;
            continue;
        }
        let text = match region.kind {
            "string" if size == 256 => "string".to_owned(),
            "string" => format!("string[{}]", size - 1),
            "buf" => format!("array[0..{}] of Byte", size - 1),
            "text" => "Text".into(),
            "file" => "file".into(),
            "pointer" => "Pointer".into(),
            "byte" => "Byte".into(),
            "word" => "Word".into(),
            "integer" => "Integer".into(),
            "real" => "Real".into(),
            "char" => "Char".into(),
            _ => return None,
        };
        let name = format!("L{}", region.hi);
        names.insert(region.hi, (name.clone(), region.kind.to_owned()));
        declarations.push((name, text, size));
        cursor = region.hi + 1;
    }
    append_pad(&mut declarations, &mut pad_no, cursor, sub_sp);
    carve_frame_arrays(&mut declarations, &mut names, &evidence.arrays);
    (declarations.iter().map(|(_, _, size)| size).sum::<i64>() == total)
        .then_some((declarations, names))
}

fn merge_long_locals(
    body: &[MInsn], accesses: &[Vec<(i64, i64)>],
    declarations: &mut LocalDeclarations, names: &mut LocalNames,
) {
    // Exclusive zero-extended DX:AX store and signed-high/unsigned-low
    // compare identify a single LongInt local.
    for (p, ins) in body.iter().enumerate() {
        let [0x89, 0x86, a, b] = ins.raw.as_slice() else { continue };
        if p == 0 || body[p - 1].raw != [0x31, 0xd2] {
            continue;
        }
        let depth = -i64::from(i16::from_le_bytes([*a, *b]));
        if depth <= 130 || [depth, depth - 2].iter().any(|d| {
            names.get(d).is_none_or(|v| v.1 != "word")
        }) {
            continue;
        }
        let refs: Vec<_> = accesses.iter().enumerate().flat_map(|(n, ops)| {
            ops.iter().filter_map(move |&(off, width)| {
                (off < 4 - depth && off + width.max(1) > -depth).then_some(n)
            })
        }).collect();
        if refs.len() != 4 || refs[..2] != [p, p + 1] || refs[3] != refs[2] + 3 {
            continue;
        }
        let q = refs[2];
        let [c, d] = ((2 - depth) as i16).to_le_bytes();
        if q + 4 >= body.len() || body[p + 1].raw != [0x89, 0x96, c, d]
            || body[q].raw != [0x3b, 0x96, c, d] || body[q + 1].raw != [0x7f, 8]
            || body[q + 2].raw != [0x7c, 8] || body[q + 3].raw != [0x3b, 0x86, *a, *b]
            || body[q + 4].raw != [0x76, 2]
        {
            continue;
        }
        let name = names[&depth].0.clone();
        let pair = [(names[&(depth - 2)].0.clone(), "Word".into(), 2), (name.clone(), "Word".into(), 2)];
        if let Some(n) = declarations.windows(2).position(|w| w == pair) {
            declarations.splice(n..n + 2, [(name.clone(), "LongInt".into(), 4)]);
            names.shift_remove(&(depth - 2));
            names.insert(depth, (name, "longint".into()));
        }
    }
}

#[cfg(test)]
mod native_array_layout {
    use super::carve_frame_arrays;

    #[test]
    fn adjacent_saved_words_must_belong_to_nested_loops() {
        let mut shapes = super::Found::default();
        let row = |body, tail, depth| (body, tail, tail + 2, String::new(), None, false, Some(depth));
        shapes.fors.insert(0, row(2, 10, 30));
        shapes.fors.insert(20, row(22, 32, 32));
        assert_eq!(super::saved_bound_base(&shapes, &[]), Some(30));
        shapes.fors.insert(14, row(16, 34, 30));
        assert_eq!(super::saved_bound_base(&shapes, &[]), Some(28));
        shapes.fors.insert(12, row(14, 36, 26));
        assert_eq!(super::saved_bound_base(&shapes, &[]), Some(28));
    }

    #[test]
    fn array_keeps_a_distinct_name_from_a_shallower_local() {
        let mut decls = vec![("L24".into(), "Integer".into(), 24), ("Pad1".into(), "array[0..11] of Byte".into(), 12)];
        let mut names = [(24, ("L24".into(), "integer".into()))].into();
        carve_frame_arrays(&mut decls, &mut names, &[((36, 6), 2)].into());
        assert_eq!(names[&24].0, "L24");
        assert_eq!(names[&36].0, "L36");
        assert_eq!(super::declared_depth(&decls[1].0), Some(36));
    }

    #[test]
    fn carve_frame_arrays_splits_pad() {
        let mut decls = vec![
            ("L1".into(), "Byte".into(), 4), ("Pad1".into(), "array[0..1625] of Byte".into(), 1626),
        ];
        let mut names = [(1, ("L1".into(), "byte".into()))].into();
        carve_frame_arrays(&mut decls, &mut names, &[((0x6af, 0x51), 15)].into());
        assert_eq!(decls, [
            ("L1".into(), "Byte".into(), 4),
            ("Pad1".into(), "array[0..491] of Byte".into(), 492),
            ("L1630".into(), "array[1..14] of string[80]".into(), 1134),
        ]);
        assert_eq!(names[&1630], ("L1630".into(), "array:1711:81:1".into()));
    }
}

fn carve_frame_arrays(
    declarations: &mut LocalDeclarations, names: &mut LocalNames,
    arrays: &IndexMap<(i64, i64), i64>,
) {
    let mut arrays: Vec<_> = arrays.iter().collect();
    arrays.sort_by_key(|&(&(folded, _), _)| std::cmp::Reverse(folded));
    for (&(folded, stride), &bound) in arrays {
        let mut end = 0;
        for (index, (name, _, size)) in declarations.iter().enumerate() {
            end += size;
            if stride <= 0 || !name.starts_with("Pad") {
                continue;
            }
            let Some(delta) = folded.checked_sub(end) else { continue };
            if delta < 0 || delta % stride != 0 {
                continue;
            }
            let lo = delta / stride;
            let Some(count) = bound.checked_sub(lo) else { continue };
            if !matches!(lo, 0 | 1) || count < 1 {
                continue;
            }
            let Some(width) = count.checked_mul(stride) else { continue };
            if width > *size || width % 2 != 0 || end % 2 != 0 {
                continue;
            }
            let name = format!("L{end}");
            if names.contains_key(&end) || declarations.iter().any(|(id, _, _)| id.eq_ignore_ascii_case(&name)) {
                continue;
            }
            split_string_pad(declarations, index, end, lo, bound, stride);
            names.insert(end, (name.clone(), format!("array:{folded}:{stride}:{lo}")));
            break;
        }
    }
}

fn split_string_pad(
    declarations: &mut LocalDeclarations, index: usize, end: i64, lo: i64, bound: i64, stride: i64,
) {
    let (name, _, size) = &declarations[index];
    let width = (bound - lo) * stride;
    let prefix = size - width;
    let mut replacement = Vec::new();
    if prefix > 0 {
        let ty = if prefix == 1 { "Byte".into() } else { format!("array[0..{}] of Byte", prefix - 1) };
        replacement.push((name.clone(), ty, prefix));
    }
    replacement.push((format!("L{end}"), format!("array[{lo}..{}] of string[{}]", bound - 1, stride - 1), width));
    declarations.splice(index..index + 1, replacement);
}
