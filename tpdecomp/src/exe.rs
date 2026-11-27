//! Native preparation of the main segment for Pascal reconstruction.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::Range;

use capstone::arch::x86::X86Insn;
use indexmap::IndexMap;

use crate::mz::{main_segment, wrap_forged_mz, Mz, WordOutOfRange};
use crate::s6::{disassemble_rs, MInsn};

const TPL_WINDOW: i64 = 128;
const TPL_KEY_MIN: i64 = 24;

pub fn clean_runs(dirty: &HashSet<i64>, size: i64) -> Vec<(i64, i64)> {
    let mut runs = Vec::new();
    let mut start = None;
    for offset in 0..=size {
        if !dirty.contains(&offset) {
            start.get_or_insert(offset);
        } else if let Some(begin) = start.take() {
            runs.push((begin, offset));
        }
    }
    if let Some(begin) = start {
        runs.push((begin, size));
    }
    runs
}

/// Match one initialized code window against a library, masking DOS relocations.
pub fn tpl_matches(
    segment: &[u8],
    base: i64,
    relocs: &HashSet<i64>,
    tpl: &[u8],
    max_windows: i64,
) -> bool {
    let end = segment.len().saturating_sub(TPL_WINDOW as usize);
    let mut tried = 0;
    for offset in (0..end).step_by(512) {
        if tried >= max_windows {
            break;
        }
        let window = &segment[offset..offset + TPL_WINDOW as usize];
        if window.iter().filter(|byte| (0x20..0x7f).contains(*byte)).count()
            > (TPL_WINDOW / 2) as usize
        {
            continue;
        }
        tried += 1;
        let lo = base.saturating_add(offset as i64);
        let hi = lo.saturating_add(TPL_WINDOW);
        let dirty = relocs.iter().filter(|&&reloc| lo <= reloc && reloc < hi)
            .flat_map(|&reloc| [reloc - lo, reloc - lo + 1])
            .collect();
        let key_run = clean_runs(&dirty, TPL_WINDOW).into_iter()
            .filter(|(start, end)| end - start >= TPL_KEY_MIN)
            .max_by_key(|&(start, end)| (end - start, std::cmp::Reverse(start)));
        let Some((start, stop)) = key_run else { continue };
        let key = &window[start as usize..stop as usize];
        let finder = memchr::memmem::Finder::new(key);
        let mut search = 0;
        while let Some(found) = tpl.get(search..).and_then(|tail| finder.find(tail)) {
            let found = found + search;
            search = found + 1;
            let Some(start) = found.checked_sub(start as usize) else { continue };
            if let Some(candidate) = tpl.get(start..start + TPL_WINDOW as usize) {
                if candidate.iter().zip(window).enumerate()
                    .all(|(i, (actual, expected))| actual == expected || dirty.contains(&(i as i64)))
                {
                    return true;
                }
            }
        }
    }
    false
}

pub struct MainCode {
    pub instructions: Vec<MInsn>,
    pub pre_entry: Vec<u8>,
    pub pre_entry_relocs: HashSet<i64>,
    pub system_segment: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SegmentKind {
    Main,
    Filler,
    System,
    Unit,
}

pub struct BundleLayout {
    pub data_paragraph: i64,
    pub units: IndexMap<i64, (String, String)>,
    pub bounds: IndexMap<i64, (i64, i64)>,
    pub extra_publics: IndexMap<i64, IndexMap<String, i64>>,
    pub hosts: IndexMap<i64, i64>,
    pub entries: IndexMap<i64, IndexMap<i64, String>>,
}

#[derive(Debug)]
pub enum EntryGate {
    NoSpans,
    Unsorted,
    Entries,
}

/// Admit entries only at span boundaries, including unambiguous extra publics.
pub fn linked_entries(
    spans: &[(i64, i64)],
    init: Option<i64>,
    mut entries: IndexMap<i64, String>,
    extra: std::collections::BTreeMap<i64, String>,
) -> Result<(Vec<i64>, IndexMap<i64, String>), EntryGate> {
    let starts: Vec<_> = spans.iter().map(|&(start, _)| start).collect();
    if starts.is_empty() {
        return Err(EntryGate::NoSpans);
    }
    if starts.windows(2).any(|pair| pair[0] > pair[1]) {
        return Err(EntryGate::Unsorted);
    }
    let mut names: HashSet<_> = entries.values().cloned().collect();
    for (offset, name) in extra {
        if starts.binary_search(&offset).is_ok() && names.insert(name.clone()) {
            entries.insert(offset, name);
        }
    }
    if (entries.is_empty() && init.is_none())
        || entries.keys().any(|offset| starts.binary_search(offset).is_err())
    {
        return Err(EntryGate::Entries);
    }
    Ok((starts, entries))
}

/// Require the string records to tile each leading and inter-span gap.
pub fn tiled_literal_ranges(
    spans: &[(i64, i64)],
    records: &[(i64, i64)],
) -> Option<Vec<(i64, i64)>> {
    let mut ranges = Vec::with_capacity(spans.len());
    let mut lo = 0;
    for &(hi, end) in spans {
        let mut cursor = lo;
        for &(offset, size) in records {
            if (lo..hi).contains(&offset) {
                if offset != cursor {
                    return None;
                }
                cursor = cursor.checked_add(size)?.checked_add(1)?;
            }
        }
        if cursor != hi {
            return None;
        }
        ranges.push((lo, hi));
        lo = end;
    }
    Some(ranges)
}

/// Select linked code ranges, merge fillers, and name observed far entries.
pub fn bundle_layout(
    exe: &Mz,
    kind: impl Fn(i64) -> Option<SegmentKind>,
) -> BundleLayout {
    let mut referenced = HashSet::new();
    let mut incoming = HashMap::<i64, BTreeSet<i64>>::new();
    let mut data_paragraph = 0;
    for &(paragraph, offset) in &exe.relocs {
        let site = (paragraph * 16 + offset) as usize;
        let Some(word) = exe.image.get(site..site + 2) else { continue };
        let target = i64::from(u16::from_le_bytes([word[0], word[1]]));
        data_paragraph = data_paragraph.max(target);
        if site >= 3 && exe.image[site - 3] == 0x9A {
            let entry = i64::from(u16::from_le_bytes([exe.image[site - 2], exe.image[site - 1]]));
            incoming.entry(target).or_default().insert(entry);
            referenced.insert(target);
        } else if target > exe.cs {
            referenced.insert(target);
        }
    }
    let mut layout = BundleLayout {
        data_paragraph,
        units: IndexMap::new(),
        bounds: IndexMap::new(),
        extra_publics: IndexMap::new(),
        hosts: IndexMap::new(),
        entries: IndexMap::new(),
    };
    for (paragraph, stop) in exe.relocation_segment_ranges() {
        if paragraph == exe.cs || !referenced.contains(&paragraph) {
            continue;
        }
        let filler = kind(paragraph) == Some(SegmentKind::Filler);
        if paragraph >= data_paragraph && !filler {
            continue;
        }
        let start = paragraph * 16;
        let end = (stop * 16).min(exe.image.len() as i64);
        let symbol = format!("TPDR{paragraph:04X}");
        if filler {
            if let Some((&host, (host_start, host_end))) = layout.bounds.last_mut() {
                *host_end = end;
                layout.extra_publics[&host].insert(symbol, start - *host_start);
                layout.hosts.insert(paragraph, host);
                continue;
            }
        }
        layout.units.insert(paragraph, (format!("TPD{paragraph:04X}"), symbol));
        layout.bounds.insert(paragraph, (start, end));
        layout.extra_publics.insert(paragraph, IndexMap::new());
    }
    for (&paragraph, &(start, end)) in &layout.bounds {
        if kind(paragraph) != Some(SegmentKind::Unit) {
            continue;
        }
        let Some(offsets) = incoming.get(&paragraph) else { continue };
        let entries: IndexMap<_, _> = offsets.iter().copied()
            .filter(|&offset| offset < end - start)
            .map(|offset| (offset, format!("P{offset:04X}")))
            .collect();
        if !entries.is_empty() {
            layout.extra_publics[&paragraph].extend(
                entries.iter().map(|(&offset, name)| (name.clone(), offset)),
            );
            layout.entries.insert(paragraph, entries);
        }
    }
    layout
}

#[derive(Debug)]
pub struct Segment {
    pub paragraph: i64,
    pub size: i64,
    pub kind: SegmentKind,
    pub ascii_share: usize,
    pub far_calls: usize,
    pub tpl_hit: Option<String>,
}

pub fn qualify_segments(
    exe: &Mz,
    system_segment: Option<i64>,
    libraries: &IndexMap<String, Vec<u8>>,
) -> Vec<Segment> {
    let relocs = exe.reloc_linear();
    let no_relocs = HashSet::new();
    exe.relocation_segment_ranges().into_iter().map(|(start, end)| {
        let base = start * 16;
        let size = (end - start) * 16;
        let lo = (base as usize).min(exe.image.len());
        let hi = ((base + size) as usize).min(exe.image.len()).max(lo);
        let code = &exe.image[lo..hi];
        let ascii = code.iter().filter(|byte| (0x20..0x7f).contains(*byte)).count();
        let far_calls = disassemble_rs(code, 0, &no_relocs).into_iter()
            .filter(|insn| insn.far_call.is_some()).count();
        let mut tpl_hit = None;
        let kind = if start == exe.cs {
            SegmentKind::Main
        } else if !relocs.iter().any(|&offset| (base..base + size).contains(&offset))
            && code.iter().filter(|&&byte| byte == 0).count() * 2 >= code.len()
        {
            SegmentKind::Filler
        } else {
            tpl_hit = libraries.iter()
                .find(|(_, tpl)| tpl_matches(code, base, &relocs, tpl, 24))
                .map(|(version, _)| version.clone());
            if tpl_hit.is_some() || system_segment.is_some_and(|p| (start..end).contains(&p)) {
                SegmentKind::System
            } else {
                SegmentKind::Unit
            }
        };
        Segment {
            paragraph: start,
            size,
            kind,
            ascii_share: ascii * 100 / code.len().max(1),
            far_calls,
            tpl_hit,
        }
    }).collect()
}

pub fn decode_main(exe: &Mz) -> MainCode {
    let (lo, hi) = main_segment(exe);
    let start = (lo as usize).min(exe.image.len());
    let end = (hi as usize).min(exe.image.len()).max(start);
    let segment = &exe.image[start..end];
    let relocs: HashSet<_> = exe.reloc_linear().into_iter()
        .filter(|&offset| (lo..hi).contains(&offset))
        .map(|offset| offset - lo)
        .collect();
    let nonzero_end = segment.iter().rposition(|&byte| byte != 0).map_or(0, |i| i + 1);
    let reloc_end = relocs.iter().max().map_or(0, |&offset| offset as usize + 2);
    let entry = (exe.ip as usize).min(segment.len());
    let used = nonzero_end.max(reloc_end).min(segment.len()).max(entry);
    let instructions = disassemble_rs(&segment[entry..used], exe.ip, &relocs);
    let system_segment = instructions.first().and_then(|insn| insn.far_call)
        .map(|(segment, _)| segment);
    MainCode {
        instructions,
        pre_entry: segment[..entry].to_vec(),
        pre_entry_relocs: relocs.into_iter().filter(|&offset| offset < exe.ip).collect(),
        system_segment,
    }
}

pub struct MainSplit {
    pub body: Range<usize>,
    pub stack_check: bool,
    pub g_plus: bool,
}

fn far_reloc_call(insn: &MInsn) -> bool {
    insn.far_call.is_some() && insn.reloc && insn.id == X86Insn::X86_INS_LCALL as i64
}

/// Find the body between the compiler's startup and shutdown sequences.
/// A missing match leaves the complete instruction stream to the caller.
pub fn split_main(insns: &[MInsn], allow_stack_check: bool) -> Option<MainSplit> {
    let prologue = insns.iter().take_while(|insn| far_reloc_call(insn)).count();
    if prologue == 0 || insns.get(prologue)?.text() != "push bp"
        || insns.get(prologue + 1)?.text() != "mov bp, sp"
    {
        return None;
    }
    let mut start = prologue + 2;
    let stack_check = allow_stack_check
        && insns.get(start).is_some_and(|insn| insn.text() == "xor ax, ax")
        && insns.get(start + 1).is_some_and(far_reloc_call);
    if stack_check {
        start += 2;
    }
    let mut end = insns.len().checked_sub(3)?;
    if end < start || !far_reloc_call(insns.last()?) || insns[end + 1].text() != "xor ax, ax" {
        return None;
    }
    let g_plus = match insns[end].text().as_str() {
        "leave" => true,
        "pop bp" => {
            if end > start && insns[end - 1].text() == "mov sp, bp" {
                end -= 1;
            }
            false
        }
        _ => return None,
    };
    Some(MainSplit { body: start..end, stack_check, g_plus })
}

pub struct ForgeAddresses {
    pub unit_paragraph: i64,
    pub system_paragraph: i64,
    pub data_paragraph: i64,
    pub variable_size: i64,
    pub data_size: i64,
    pub unit_init: Option<i64>,
    pub unit_proc: Option<i64>,
    pub system_init: i64,
    pub system_check: i64,
    pub system_halt: i64,
}

pub struct ForgeImage {
    pub image: Vec<u8>,
    pub unit_paragraph: i64,
    pub system_paragraph: i64,
    pub import_paragraphs: IndexMap<String, i64>,
    pub data_paragraph: i64,
    pub data_size: i64,
}

/// Lay out the unit, System, imported units, and data at paragraph boundaries.
pub fn prepare_forged_image(
    has_init: bool,
    unit: &[u8],
    system: &[u8],
    imports: &IndexMap<String, Vec<u8>>,
    var_size: usize,
    signature: &[u8],
) -> Result<ForgeImage, ForgeError> {
    let unit_paragraph = if has_init { 3 } else { 2 };
    let mut image = vec![0; unit_paragraph * 16];
    image.extend_from_slice(unit);
    image.resize(image.len().next_multiple_of(16), 0);
    let system_paragraph = (image.len() / 16) as i64;
    let mut append_segment = |code: &[u8]| {
        let start = image.len();
        image.extend_from_slice(code);
        image.resize(image.len().next_multiple_of(16).max(start + 16), 0);
        (start / 16) as i64
    };
    append_segment(system);
    let mut ordered: Vec<_> = imports.iter().collect();
    ordered.sort_by(|left, right| left.0.cmp(right.0));
    let import_paragraphs = ordered.into_iter()
        .map(|(name, image)| (name.clone(), append_segment(image))).collect();
    let data_offset = image.len();
    let data_paragraph = u16::try_from(data_offset / 16)
        .map_err(|_| ForgeError::AddressOutOfRange)?;
    image.resize(data_offset + var_size, 0);
    image.extend_from_slice(&data_paragraph.to_le_bytes());
    image.extend_from_slice(signature);
    image.resize(image.len().next_multiple_of(16), 0);
    Ok(ForgeImage {
        data_size: (image.len() - data_offset) as i64,
        image,
        unit_paragraph: unit_paragraph as i64,
        system_paragraph,
        import_paragraphs,
        data_paragraph: i64::from(data_paragraph),
    })
}

#[derive(Debug)]
pub enum ForgeError {
    AddressOutOfRange,
    InvalidStub,
}

fn push_far_call(
    stub: &mut Vec<u8>,
    relocs: &mut Vec<(i64, i64)>,
    paragraph: i64,
    offset: i64,
) -> Result<(), ForgeError> {
    let paragraph = u16::try_from(paragraph).map_err(|_| ForgeError::AddressOutOfRange)?;
    let offset = u16::try_from(offset).map_err(|_| ForgeError::AddressOutOfRange)?;
    relocs.push((0, stub.len() as i64 + 3));
    stub.push(0x9A);
    stub.extend_from_slice(&offset.to_le_bytes());
    stub.extend_from_slice(&paragraph.to_le_bytes());
    Ok(())
}

/// Insert the main stub that drives a forged TPU image and wrap it as an EXE.
pub fn finish_forged_exe(
    mut image: Vec<u8>,
    mut relocs: Vec<(i64, i64)>,
    addresses: ForgeAddresses,
) -> Result<Vec<u8>, ForgeError> {
    let mut stub = Vec::with_capacity(35);
    push_far_call(
        &mut stub, &mut relocs, addresses.system_paragraph, addresses.system_init & 0xFFFF,
    )?;
    if let Some(init) = addresses.unit_init {
        push_far_call(&mut stub, &mut relocs, addresses.unit_paragraph, init & 0xFFFF)?;
    }
    stub.extend_from_slice(b"\x55\x8B\xEC\x33\xC0");
    push_far_call(
        &mut stub, &mut relocs, addresses.system_paragraph, addresses.system_check & 0xFFFF,
    )?;
    if let Some(entry) = addresses.unit_proc {
        push_far_call(&mut stub, &mut relocs, addresses.unit_paragraph, entry)?;
    }
    stub.extend_from_slice(b"\x8B\xE5\x5D\x33\xC0");
    push_far_call(
        &mut stub, &mut relocs, addresses.system_paragraph, addresses.system_halt & 0xFFFF,
    )?;
    if !matches!(stub.len(), 30 | 35) {
        return Err(ForgeError::InvalidStub);
    }
    image.resize(image.len().max(stub.len()), 0);
    image[..stub.len()].copy_from_slice(&stub);
    relocs.push((addresses.data_paragraph, addresses.variable_size));
    let stack = addresses.data_paragraph.checked_add(addresses.data_size.div_euclid(16))
        .and_then(|value| value.checked_add(0x100))
        .ok_or(ForgeError::AddressOutOfRange)?;
    wrap_forged_mz(&image, &relocs, 0, 0, stack, 0x4000)
        .map_err(|WordOutOfRange| ForgeError::AddressOutOfRange)
}
