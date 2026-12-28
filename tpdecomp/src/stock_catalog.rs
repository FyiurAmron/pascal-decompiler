//! Match linked code and startup entries against installed stock libraries.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::exe::{BundleLayout, SegmentKind};
use crate::mz::Mz;
use crate::toolchain::{stock_roots_at, STOCK_FILENAMES};
use crate::tpu_layout::{read_tpu, unit_offsets, Block, CodeUnit, TpuVersion};

mod offline;
pub(crate) use offline::system_symbols;
mod tp5;
pub use tp5::{linked_unit, program_data, LinkedUnit};
pub mod tp5_interfaces;

#[cfg(all(test, not(feature = "python")))]
#[path = "../../tests/native_helpers/stock_catalog_cases.rs"]
mod native_stock_catalog;

pub struct StockProvider {
    pub build: &'static str,
    pub path: PathBuf,
    pub sha256: String,
}

pub struct StockBlock {
    pub unit: String,
    pub provider: Arc<StockProvider>,
    pub index: i64,
    pub code: Vec<u8>,
    pub entries: Vec<(String, i64)>,
    /// Code offset, VAR block and field offset of the unit's own references.
    data: Vec<(usize, i64, i64)>,
    mask: Vec<bool>,
    key: Range<usize>,
}

pub struct StockCodeMatch<'a> {
    pub block: &'a StockBlock,
    pub offset: usize,
}

pub struct StockSegment<'a> {
    pub initializers: Vec<&'a StockBlock>,
    pub code: Vec<StockCodeMatch<'a>>,
}

pub struct StockDifference {
    pub offset: usize,
    pub original: Vec<u8>,
    pub patched: Vec<u8>,
}

pub struct StockWindow<'a> {
    pub block: &'a StockBlock,
    pub offset: usize,
    pub builds: Vec<&'static str>,
    pub names: Vec<(i64, String, &'static str)>,
    pub differences: Vec<StockDifference>,
    pub linked: &'a [u8],
    pub relocations: HashSet<usize>,
}

impl StockSegment<'_> {
    pub fn note(&self) -> Option<String> {
        if self.initializers.is_empty() {
            return stock_code_note(&self.code);
        }
        let names: BTreeSet<_> = self.initializers.iter().map(|block| block.unit.as_str()).collect();
        let builds: BTreeSet<_> = self.initializers.iter().map(|block| block.provider.build).collect();
        Some(format!("{{ stock init match: {} ({}) }}",
            names.into_iter().collect::<Vec<_>>().join(", "),
            builds.into_iter().collect::<Vec<_>>().join(", ")))
    }
}

#[derive(Default)]
pub struct StockCatalog {
    initializers: Vec<StockBlock>,
    blocks: Vec<StockBlock>,
    offline_units: HashSet<String>,
}

pub struct StockBindings {
    pub providers: indexmap::IndexMap<i64, String>,
    pub demoted: indexmap::IndexMap<i64, String>,
    pub patched_paragraphs: HashSet<i64>,
    pub repoints: HashMap<(i64, i64), String>,
}

pub(crate) struct PatchedUnit {
    pub name: String,
    pub index: i64,
    pub bytes: Vec<u8>,
    catalog: StockCatalog,
}

impl PatchedUnit {
    pub(crate) fn discover(root: &Path) -> Vec<Self> {
        fn children(path: &Path) -> Vec<PathBuf> {
            let mut paths: Vec<_> = std::fs::read_dir(path).into_iter().flatten()
                .filter_map(Result::ok).map(|entry| entry.path()).collect();
            paths.sort();
            paths
        }
        let mut result = Vec::new();
        for directory in children(&root.join("tools")).into_iter().filter(|path| {
            path.is_dir() && path.extension().is_some_and(|extension| extension == "patches")
        }) {
            for path in children(&directory) {
                let Some(filename) = path.file_name().and_then(|name| name.to_str()) else { continue };
                let Some((stem, suffix)) = filename.rsplit_once(".tpu.patch.") else { continue };
                let Ok(index) = suffix.parse::<i64>() else { continue };
                let Ok(record) = std::fs::read_to_string(&path) else { continue };
                let Ok(record) = crate::stock_patch::parse_stock_patch(&record) else { continue };
                if !record.builds.iter().any(|build| matches!(build.as_str(), "5.5" | "7.0" | "7.01")) {
                    continue;
                }
                let provider_path = directory.join(format!("{stem}.tpu.{index}"));
                let Ok(bytes) = std::fs::read(&provider_path) else { continue };
                let Some(version) = TpuVersion::from_magic(&bytes) else { continue };
                let Ok(unit) = read_tpu(&bytes, version) else { continue };
                if !unit.code.name.eq_ignore_ascii_case(&record.unit) {
                    continue;
                }
                let provider = Arc::new(StockProvider { build: "patch", path: provider_path, sha256: String::new() });
                let mut catalog = StockCatalog::default();
                for block in unit.code.blocks.iter().filter(|block| block.index as usize == record.block && !block.code.is_empty()) {
                    let mut entries: Vec<_> = unit.code_symbols.procs.iter()
                        .filter_map(|procedure| {
                            let entry = unit.code.entries.get(procedure.entry as usize)?;
                            (entry.block == Some(block.index)).then(|| (procedure.name.clone(), entry.offset))
                        }).collect();
                    entries.sort_unstable();
                    catalog.blocks.push(StockBlock::new(&unit.code, &provider, block, entries));
                }
                result.push(Self { name: unit.code.name, index, bytes, catalog });
            }
        }
        result
    }

    /// A complete recorded block is independent evidence even when a
    /// different block lost the anchor for the live stock-window scan.
    fn public_names(&self, code: &[u8], fixes: &HashSet<usize>) -> Option<indexmap::IndexMap<i64, String>> {
        let hits = self.catalog.find_code(code, fixes, 24);
        let [hit] = hits.as_slice() else { return None };
        // A second placement would make even this provider's offsets ambiguous.
        if (hit.offset + 1..=code.len().saturating_sub(hit.block.code.len()))
            .any(|base| hit.block.matches(code, base, fixes))
        {
            return None;
        }
        Some(entry_names(&hits, &["patch"]))
    }

    /// Recover the DATA contribution of a matched object when its unit's
    /// variable blocks are all present, consecutive and in declaration order.
    /// The linked words must independently agree on one DS base.
    pub(crate) fn object_data(&self, image: &Mz, paragraph: i64, size: i64) -> Option<ObjectData> {
        let matched = self.catalog.match_segment(image, paragraph, size, None)?;
        let [hit] = matched.code.as_slice() else { return None };
        let unit = read_tpu(&self.bytes, TpuVersion::Tp70).ok()?;
        let (&own, _) = unit.code.units.iter().find(|(_, name)| name.eq_ignore_ascii_case(&self.name))?;
        let block = unit.code.blocks.get(hit.block.index as usize)?;
        let vars = &unit.data_symbols.var_blocks;
        let mut starts = Vec::new();
        let mut length = 0;
        for var in vars {
            starts.push(length);
            length += var.size;
        }
        let mut base = None;
        let mut seen = HashSet::new();
        let mut offsets = Vec::new();
        for reloc in block.relocs.iter().filter(|r| r.unit_num == own && r.rtype == 0x90) {
            let index = usize::try_from(reloc.rblock).ok()? / 8;
            if reloc.rblock % 8 != 0 || !(0..vars.get(index)?.size).contains(&reloc.roffset) {
                return None;
            }
            let at = hit.offset as i64 + reloc.offset;
            if reloc.offset < 0 || reloc.offset + 2 > block.size || at + 2 > size {
                return None;
            }
            let site = usize::try_from(paragraph * 16 + at).ok()?;
            let linked = u16::from_le_bytes(image.image.get(site..site + 2)?.try_into().ok()?);
            let offset = starts[index] + reloc.roffset;
            let origin = i64::from(linked) - offset;
            if origin < 0 || base.replace(origin).is_some_and(|previous| previous != origin) {
                return None;
            }
            seen.insert(index);
            offsets.push((at, u16::try_from(offset).ok()?));
        }
        (seen.len() == vars.len() && length <= 0xffff && base? + length <= 0x10000)
            .then_some(ObjectData { length, offsets })
    }
}

pub(crate) struct ObjectData {
    pub length: i64,
    pub offsets: Vec<(i64, u16)>,
}

impl StockBlock {
    fn new(unit: &CodeUnit, provider: &Arc<StockProvider>, block: &Block, entries: Vec<(String, i64)>) -> Self {
        let own = |reloc: &&crate::tpu_layout::Reloc| reloc.rtype == 0x90 && reloc.rblock % 8 == 0
            && unit.units.get(&reloc.unit_num).is_some_and(|name| name.eq_ignore_ascii_case(&unit.name));
        let data = block.relocs.iter().filter(own).filter_map(|reloc| {
            Some((usize::try_from(reloc.offset).ok()?, reloc.rblock / 8, reloc.roffset))
        }).collect();
        let mut mask = vec![false; block.code.len()];
        for reloc in &block.relocs {
            let width = if (reloc.rtype >> 4) & 3 == 3 { 4 } else { 2 };
            for offset in reloc.offset..reloc.offset + width {
                if let Some(byte) = mask.get_mut(offset as usize) {
                    *byte = true;
                }
            }
        }
        let mut key = 0..0;
        let mut start = 0;
        for end in mask.iter().enumerate().filter_map(|(pos, &masked)| masked.then_some(pos))
            .chain([block.code.len()])
        {
            if end - start > key.len() {
                key = start..end;
            }
            start = end + 1;
        }
        Self {
            unit: unit.name.clone(), provider: Arc::clone(provider), index: block.index,
            code: block.code.clone(), entries, data, mask, key,
        }
    }

    fn matches(&self, linked: &[u8], base: usize, relocs: &HashSet<usize>) -> bool {
        let size = self.code.len();
        let Some(slice) = linked.get(base..base + size) else { return false };
        self.code.iter().zip(slice).enumerate().all(|(offset, (stock, linked))| {
            stock == linked || self.mask[offset]
                || offset + 1 < size && relocs.contains(&(base + offset))
                || offset > 0 && relocs.contains(&(base + offset - 1))
        })
    }
}

impl StockCatalog {
    /// Name stock publics and retain only demotions whose OBJ references can follow them.
    pub fn bind_units(
        &self, image: &Mz, layout: &mut BundleLayout, kinds: &HashMap<i64, SegmentKind>,
        inits: &indexmap::IndexMap<i64, i64>,
    ) -> StockBindings {
        self.bind_with_patches(image, layout, kinds, inits, &[]).0
    }

    pub(crate) fn bind_with_patches<'a>(
        &self, image: &Mz, layout: &mut BundleLayout, kinds: &HashMap<i64, SegmentKind>,
        inits: &indexmap::IndexMap<i64, i64>, patches: &'a [PatchedUnit],
    ) -> (StockBindings, HashMap<i64, &'a PatchedUnit>) {
        const BUILDS: &[&str] = &["7.01", "7.0"];
        let sizes: HashMap<_, _> = image.relocation_segment_ranges().into_iter()
            .map(|(start, end)| (start, (end - start) * 16)).collect();
        let mut patched_paragraphs = HashSet::new();
        let mut matched_patches = HashMap::new();
        let mut proposed = indexmap::IndexMap::new();
        let mut providers = indexmap::IndexMap::new();
        let mut candidates = indexmap::IndexMap::new();
        for &paragraph in layout.units.keys() {
            if kinds.get(&paragraph) != Some(&SegmentKind::Unit) {
                continue;
            }
            let Some(&size) = sizes.get(&paragraph) else { continue };
            if image.profile.version != crate::compiler_profile::CompilerVersion::Tp70 {
                // A 5.x library segment is recognized as a whole.
                let start = paragraph as usize * 16;
                let end = (start + size as usize).min(image.image.len());
                let Some(unit) = image.image.get(start..end).and_then(linked_unit) else { continue };
                providers.insert(paragraph, unit.name.to_owned());
                candidates.insert(paragraph, unit.name.to_owned());
                if let Some(entries) = layout.entries.get(&paragraph) {
                    proposed.insert(paragraph, unit.entries.into_iter()
                        .filter(|(offset, _)| entries.contains_key(offset))
                        .map(|(offset, name)| (offset, name.to_owned())).collect());
                }
                continue;
            }
            let init = inits.get(&paragraph).copied();
            let Some(matched) = self.match_segment(image, paragraph, size, init) else { continue };
            let start = paragraph as usize * 16;
            let end = (start + size as usize).min(image.image.len());
            let Some(code) = image.image.get(start..end) else { continue };
            let fixes = image.relocs.iter().filter_map(|&(holder, offset)| {
                (holder == paragraph).then_some(offset as usize)
            }).collect();
            let windows = self.match_windows(code, &fixes, init.map(|offset| offset as usize), &matched, BUILDS, 24);
            if windows.iter().any(|window| !window.differences.is_empty()) {
                patched_paragraphs.insert(paragraph);
            }
            let mut evidence = matched.code.iter().map(|hit| hit.block.unit.as_str())
                .chain(windows.iter().map(|window| window.block.unit.as_str()))
                .chain(matched.initializers.iter().map(|block| block.unit.as_str()));
            let first = evidence.next();
            let conflicting = first.is_some_and(|first| evidence.any(|name| !name.eq_ignore_ascii_case(first)));
            if let Some(first) = first.filter(|_| !conflicting) {
                providers.insert(paragraph, first.to_owned());
            }
            let mut names = entry_names(&matched.code, BUILDS);
            for window in windows {
                names.extend(agreed_names(window.names.iter().map(|(offset, name, build)| (*offset, name.as_str(), *build)), BUILDS));
            }
            let mut hits = patches.iter().filter_map(|patch| Some((patch, patch.public_names(code, &fixes)?)));
            if let Some((patch, extra)) = hits.next() {
                // Multiple installations can record the same patched unit.
                // A different TPU or different public names remain ambiguous.
                if !conflicting && hits.all(|(other, exports)| {
                    other.name == patch.name && other.bytes == patch.bytes && exports == extra
                })
                    && providers.get(&paragraph).is_none_or(|name| name.eq_ignore_ascii_case(&patch.name))
                    && extra.iter().all(|(off, name)| names.get(off).is_none_or(|live| name == live))
                {
                    patched_paragraphs.insert(paragraph);
                    matched_patches.insert(paragraph, patch);
                    providers.insert(paragraph, patch.name.clone());
                    names.extend(extra);
                }
            }
            if let Some(entries) = layout.entries.get(&paragraph) {
                names.retain(|offset, _| entries.contains_key(offset));
                proposed.insert(paragraph, names);
            }
            if let Some(first) = matched.code.first() {
                if matched.code.iter().all(|hit| hit.block.unit.eq_ignore_ascii_case(&first.block.unit)) {
                    let name = matched.code.iter().map(|hit| {
                        let rank = ["7.01", "7.0", "5.5"].iter()
                            .position(|&build| build == hit.block.provider.build).unwrap_or(99);
                        (rank, hit.block.unit.as_str())
                    }).min().unwrap().1;
                    candidates.insert(paragraph, name.to_owned());
                }
            }
        }
        let mut claims = HashMap::new();
        for name in proposed.values().flat_map(|names| names.values()) {
            *claims.entry(name.clone()).or_insert(0) += 1;
        }
        for (paragraph, names) in proposed {
            for (offset, name) in names {
                if claims[&name] != 1 {
                    continue;
                }
                let old = layout.entries[&paragraph].insert(offset, name.clone()).unwrap();
                layout.extra_publics[&paragraph].shift_remove(&old);
                layout.extra_publics[&paragraph].insert(name, offset);
            }
        }
        let whole = image.profile.version != crate::compiler_profile::CompilerVersion::Tp70;
        candidates.retain(|paragraph, _| whole || {
            !patched_paragraphs.contains(paragraph) && layout.entries.get(paragraph).into_iter().flatten()
                .all(|(&offset, name)| inits.get(paragraph) == Some(&offset) || *name != format!("P{offset:04X}"))
        });
        let mut demoted = candidates;
        let repoints = loop {
            let mut blocked = Vec::new();
            let mut repoints = HashMap::new();
            for &paragraph in demoted.keys() {
                if let Some(fixups) = demotion_repoints(image, layout, kinds, paragraph, &demoted) {
                    repoints.extend(fixups);
                } else {
                    blocked.push(paragraph);
                }
            }
            if blocked.is_empty() {
                break repoints;
            }
            for paragraph in blocked {
                demoted.shift_remove(&paragraph);
            }
        };
        for paragraph in demoted.keys() {
            layout.units[paragraph].0.insert(0, '_');
        }
        (StockBindings { providers, demoted, patched_paragraphs, repoints }, matched_patches)
    }

    /// Compare names within a partly changed block at evidenced placements.
    pub fn match_windows<'a>(
        &'a self, code: &'a [u8], relocations: &HashSet<usize>, init: Option<usize>,
        matched: &StockSegment<'a>, builds: &[&str], key_min: usize,
    ) -> Vec<StockWindow<'a>> {
        let mut anchors = BTreeSet::new();
        let mut evidenced = HashSet::new();
        if let Some(init) = init {
            for block in &matched.initializers {
                if builds.contains(&block.provider.build) {
                    anchors.insert(init + block.code.len());
                    evidenced.insert(block.unit.to_lowercase());
                }
            }
        }
        let mut whole = HashSet::new();
        for hit in &matched.code {
            let block = hit.block;
            let name = block.unit.to_lowercase();
            whole.insert((name.clone(), block.index));
            evidenced.insert(name);
            if let Some(first) = self.blocks.iter().find(|candidate| {
                candidate.unit == block.unit && candidate.index == block.index
                    && candidate.provider.build == block.provider.build
            }) {
                anchors.insert(hit.offset + first.code.len());
            }
        }
        let mut groups = BTreeMap::<_, Vec<_>>::new();
        for block in &self.blocks {
            let Some(rank) = builds.iter().position(|&build| build == block.provider.build) else { continue };
            let name = block.unit.to_lowercase();
            if evidenced.contains(&name) && !whole.contains(&(name.clone(), block.index)) {
                groups.entry((name, block.index)).or_default().push((rank, block));
            }
        }
        let mut windows = Vec::new();
        for candidates in groups.values_mut() {
            candidates.sort_by_key(|&(rank, _)| rank);
            let mut selected = None::<StockWindow<'_>>;
            for &(_, block) in candidates.iter() {
                let best = anchors.iter().filter_map(|&base| {
                    let linked = code.get(base..base + block.code.len())?;
                    let passing = block.code.iter().zip(linked).enumerate().filter(|&(offset, (a, b))| {
                        a == b && !block.mask[offset] && !relocations.contains(&(base + offset))
                            && (offset == 0 || !relocations.contains(&(base + offset - 1)))
                    }).count();
                    (passing >= key_min).then_some((std::cmp::Reverse(passing), base, linked))
                }).min_by_key(|&(passing, base, _)| (passing, base));
                let Some((_, base, linked)) = best else { continue };
                let (names, differences) = compare_windows(block, linked, base, relocations);
                let result = selected.get_or_insert_with(|| {
                    let relocations = relocations.iter().filter_map(|&at| {
                        (base..base + linked.len()).contains(&at).then(|| at - base)
                    }).collect();
                    StockWindow { block, offset: base, builds: Vec::new(), names: Vec::new(),
                        differences, linked, relocations }
                });
                result.builds.push(block.provider.build);
                result.names.extend(names);
            }
            windows.extend(selected);
        }
        windows
    }

    pub fn match_segment(
        &self, image: &crate::mz::Mz, paragraph: i64, size: i64, init: Option<i64>,
    ) -> Option<StockSegment<'_>> {
        let start = usize::try_from(paragraph.checked_mul(16)?).ok()?;
        let end = start.checked_add(usize::try_from(size).ok()?)?.min(image.image.len());
        let bytes = image.image.get(start..end)?;
        let relocs: HashSet<_> = image.relocs.iter().filter_map(|&(holder, offset)| {
            (holder == paragraph).then_some(offset as usize)
        }).collect();
        let initializers = init.and_then(|offset| usize::try_from(offset).ok()).and_then(|offset| {
            let suffix = bytes.get(offset..)?;
            let fixes = relocs.iter().filter_map(|&reloc| reloc.checked_sub(offset)).collect();
            Some(self.find_initializers(suffix, &fixes))
        }).unwrap_or_default();
        Some(StockSegment { initializers, code: self.find_code(bytes, &relocs, 24) })
    }

    /// Lowest DS address of the VAR blocks that a stock segment links.
    /// The relocations place each block even if its first fields are only
    /// read, or not used at all. Conflicting placements decline.
    pub(crate) fn data_start(&self, image: &Mz, paragraph: i64, size: i64) -> Option<i64> {
        let matched = self.match_segment(image, paragraph, size, None)?;
        let mut starts = HashMap::new();
        for hit in &matched.code {
            for &(offset, block, field) in &hit.block.data {
                let site = usize::try_from(paragraph * 16).ok()? + hit.offset + offset;
                let linked = u16::from_le_bytes(image.image.get(site..site + 2)?.try_into().ok()?);
                let start = i64::from(linked) - field;
                let key = (hit.block.unit.to_ascii_lowercase(), hit.block.provider.sha256.as_str(), block);
                if start < 0 || starts.insert(key, start).is_some_and(|previous| previous != start) {
                    return None;
                }
            }
        }
        let mut lows = HashMap::new();
        for ((unit, provider, _), start) in starts {
            lows.entry((unit, provider)).and_modify(|low: &mut i64| *low = start.min(*low)).or_insert(start);
        }
        let mut lows = lows.into_values();
        let low = lows.next()?;
        lows.all(|other| other == low).then_some(low)
    }

    /// Find anchored stock patches in linked application units.
    pub fn scan_patch_windows<'a>(
        &'a self, image: &'a crate::mz::Mz, libraries: &indexmap::IndexMap<String, Vec<u8>>,
    ) -> Vec<(i64, StockWindow<'a>)> {
        use crate::exe::{decode_main, qualify_segments, unit_init_entries, SegmentKind};

        let main = decode_main(image);
        let inits = unit_init_entries(&main.instructions);
        let ranges: BTreeMap<_, _> = image.relocation_segment_ranges().into_iter().collect();
        let mut scans = Vec::new();
        for segment in qualify_segments(image, main.system_segment, libraries) {
            if segment.kind != SegmentKind::Unit {
                continue;
            }
            let paragraph = segment.paragraph;
            let Some(&end) = ranges.get(&paragraph) else { continue };
            let end = (end as usize * 16).min(image.image.len());
            let Some(code) = image.image.get(paragraph as usize * 16..end) else { continue };
            let relocs = image.relocs.iter().filter_map(|&(holder, offset)| {
                (holder == paragraph).then_some(offset as usize)
            }).collect();
            let init = inits.get(&paragraph).copied();
            let Some(matched) = self.match_segment(image, paragraph, code.len() as i64, init) else {
                continue;
            };
            scans.extend(self.match_windows(code, &relocs, init.map(|at| at as usize),
                &matched, &["7.01", "7.0"], 24).into_iter()
                .filter(|window| !window.differences.is_empty()).map(|window| (paragraph, window)));
        }
        scans
    }

    /// Read the same providers used for unit imports and runtime fingerprints.
    pub fn discover(root: &Path) -> Self {
        let mut catalog = Self::default();
        for (directory, build) in stock_roots_at(root) {
            let mut block_keys = HashSet::new();
            let mut init_keys = HashSet::new();
            for filename in STOCK_FILENAMES {
                let path = directory.join(filename);
                let Ok(data) = std::fs::read(&path) else { continue };
                let provider = Arc::new(StockProvider {
                    build, path: path.strip_prefix(root).unwrap_or(&path).to_path_buf(),
                    sha256: format!("{:x}", Sha256::digest(&data)),
                });
                for offset in unit_offsets(&data) {
                    let image = &data[offset..];
                    let Some(version) = TpuVersion::from_magic(image) else { continue };
                    let Ok(unit) = read_tpu(image, version) else { continue };
                    let name = &unit.code.name;
                    let mut entries = vec![Vec::new(); unit.code.blocks.len()];
                    for procedure in &unit.code_symbols.procs {
                        if let Some(entry) = unit.code.entries.get(procedure.entry as usize) {
                            if let Some(publics) = entry.block.and_then(|block| entries.get_mut(block as usize)) {
                                publics.push((procedure.name.clone(), entry.offset));
                            }
                        }
                    }
                    if let Some(block) = unit.code.entries.first().and_then(|entry| entry.block)
                        .and_then(|index| unit.code.blocks.get(index as usize))
                    {
                        if init_keys.insert((name.clone(), block.code.clone())) {
                            catalog.initializers.push(StockBlock::new(&unit.code, &provider, block, Vec::new()));
                        }
                    }
                    for (block, mut publics) in unit.code.blocks.iter().zip(entries) {
                        if block.code.is_empty() || !block_keys.insert((name.clone(), block.index, block.code.clone())) {
                            continue;
                        }
                        publics.sort_unstable();
                        catalog.blocks.push(StockBlock::new(&unit.code, &provider, block, publics));
                    }
                }
            }
        }
        catalog
    }

    pub fn find_initializers(&self, code: &[u8], relocs: &HashSet<usize>) -> Vec<&StockBlock> {
        self.initializers.iter().filter(|block| block.matches(code, 0, relocs)).collect()
    }

    /// Find the first exact placement of each block outside the relocation words.
    pub fn find_code(&self, code: &[u8], relocs: &HashSet<usize>, min_key_size: usize) -> Vec<StockCodeMatch<'_>> {
        self.blocks.iter().filter_map(|block| {
            if block.code.len() <= min_key_size || block.code.len() > code.len() || block.key.is_empty()
                || block.key.len() < min_key_size
            {
                return None;
            }
            let finder = memchr::memmem::Finder::new(&block.code[block.key.clone()]);
            let mut from = block.key.start;
            while let Some(index) = finder.find(code.get(from..)?) {
                let at = from + index;
                let base = at - block.key.start;
                if block.matches(code, base, relocs) {
                    return Some(StockCodeMatch { block, offset: base });
                }
                from = at + 1;
            }
            None
        }).collect()
    }
}

fn compare_windows(
    block: &StockBlock, linked: &[u8], base: usize, relocations: &HashSet<usize>,
) -> (Vec<(i64, String, &'static str)>, Vec<StockDifference>) {
    let mut bounds = BTreeSet::from([0, linked.len()]);
    bounds.extend(block.entries.iter().filter_map(|(_, offset)| usize::try_from(*offset).ok())
        .filter(|&offset| offset <= linked.len()));
    let differs = |offset: usize| {
        let placed = base + offset;
        block.code[offset] != linked[offset] && !block.mask[offset]
            && !relocations.contains(&placed)
            && placed.checked_sub(1).is_none_or(|prior| !relocations.contains(&prior))
    };
    let mut names = Vec::new();
    let mut differences = Vec::new();
    let mut bounds = bounds.into_iter();
    let Some(mut start) = bounds.next() else { return (names, differences) };
    for end in bounds {
        if !(start..end).any(differs) {
            names.extend(block.entries.iter().filter(|(_, offset)| *offset == start as i64)
                .map(|(name, _)| ((base + start) as i64, name.clone(), block.provider.build)));
        } else {
            let mut offset = start;
            while let Some(first) = (offset..end).find(|&offset| differs(offset)) {
                offset = (first + 1..end).find(|&offset| !differs(offset)).unwrap_or(end);
                differences.push(StockDifference { offset: first,
                    original: block.code[first..offset].to_vec(), patched: linked[first..offset].to_vec() });
            }
        }
        start = end;
    }
    (names, differences)
}

/// Produce the stock code note used by documentation-only wrappers.
pub fn stock_code_note(hits: &[StockCodeMatch<'_>]) -> Option<String> {
    let mut units = indexmap::IndexMap::<String, (&str, BTreeSet<&str>)>::new();
    for hit in hits {
        let unit = hit.block.unit.as_str();
        units.entry(unit.to_lowercase()).or_insert_with(|| (unit, BTreeSet::new()))
            .1.insert(hit.block.provider.build);
    }
    let mut units: Vec<_> = units.into_values().collect();
    units.sort_unstable_by_key(|&(unit, _)| unit);
    let units: Vec<_> = units.into_iter().map(|(unit, builds)| {
        format!("{unit} ({})", builds.into_iter().collect::<Vec<_>>().join(", "))
    }).collect();
    (!units.is_empty()).then(|| format!("{{ stock code match: {} }}", units.join(", ")))
}

/// Publish a name only where the matching builds agree on the entry.
pub fn entry_names(hits: &[StockCodeMatch<'_>], builds: &[&str]) -> indexmap::IndexMap<i64, String> {
    agreed_names(hits.iter().flat_map(|hit| hit.block.entries.iter().map(|(name, offset)| {
        (hit.offset as i64 + offset, name.as_str(), hit.block.provider.build)
    })), builds)
}

fn agreed_names<'a>(
    names: impl Iterator<Item = (i64, &'a str, &'a str)>, builds: &[&str],
) -> indexmap::IndexMap<i64, String> {
    let mut claimed = indexmap::IndexMap::<i64, indexmap::IndexMap<&str, &str>>::new();
    for (offset, name, build) in names {
        if builds.contains(&build) {
            claimed.entry(offset).or_default().insert(build, name);
        }
    }
    claimed.into_iter().filter_map(|(offset, names)| {
        let (_, &first) = names.first()?;
        names.values().all(|&name| name == first).then(|| (offset, first.to_owned()))
    }).collect()
}

pub(crate) fn demotion_repoints(
    image: &Mz, layout: &BundleLayout, kinds: &HashMap<i64, SegmentKind>,
    candidate: i64, demoted: &indexmap::IndexMap<i64, String>,
) -> Option<HashMap<(i64, i64), String>> {
    let mut repoints = HashMap::new();
    for &(holder, offset) in &image.relocs {
        if holder == candidate || !layout.units.contains_key(&holder) || demoted.contains_key(&holder)
            || !matches!(kinds.get(&holder), Some(SegmentKind::Unit | SegmentKind::System))
        {
            continue;
        }
        let site = usize::try_from(holder * 16 + offset).ok()?;
        let Some(segment) = image.image.get(site..site + 2) else { continue };
        if i64::from(u16::from_le_bytes([segment[0], segment[1]])) != candidate {
            continue;
        }
        if offset < 3 || !matches!(image.image.get(site - 3), Some(0x9A | 0xEA)) {
            return None;
        }
        let entry = i64::from(u16::from_le_bytes([image.image[site - 2], image.image[site - 1]]));
        let name = layout.entries.get(&candidate)?.get(&entry)?;
        if *name == format!("P{entry:04X}") {
            return None;
        }
        repoints.insert((holder, site as i64), name.clone());
    }
    Some(repoints)
}
