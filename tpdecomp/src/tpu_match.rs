//! Identify sibling TPU units by matching their linked code blocks.

use std::collections::{HashSet, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use indexmap::IndexMap;
use memchr::memmem;

use crate::tpu_layout::{read_tpu, Block, ParsedTpu, TpuVersion};

const MIN_COVERAGE: f64 = 0.90;
const MIN_SEGMENT_SHARE: f64 = 0.50;
const MAX_ANCHOR_HITS: usize = 20_000;

pub struct TpuMatch {
    pub filename: String,
    pub unit: Arc<ParsedTpu>,
    pub hits: IndexMap<i64, usize>,
    pub coverage: f64,
}

fn block_hits(block: &Block, segment: &[u8], relocs: &HashSet<usize>) -> BTreeSet<usize> {
    let code = &block.code;
    let mut hits = BTreeSet::new();
    if code.is_empty() || code.len() > segment.len() {
        return hits;
    }
    let mut masked = vec![false; code.len()];
    for reloc in &block.relocs {
        let width = if (reloc.rtype >> 4) & 3 == 3 { 4 } else { 2 };
        let start = reloc.offset.max(0) as usize;
        let end = (reloc.offset + width).clamp(0, code.len() as i64) as usize;
        if let Some(bytes) = masked.get_mut(start..end) {
            bytes.fill(true);
        }
    }
    let matches = |start: usize| {
        segment.get(start..start + code.len()).is_some_and(|linked| {
            code.iter().zip(linked).zip(&masked).enumerate().all(|(offset, ((byte, linked), &ignored))| {
                let position = start + offset;
                ignored || byte == linked || relocs.contains(&position)
                    || position.checked_sub(1).is_some_and(|previous| relocs.contains(&previous))
            })
        })
    };

    let mut offset = 0;
    let mut anchors = 0;
    while offset + 4 <= code.len() && anchors < 8 {
        let end = offset + 4;
        if masked[offset..end].contains(&true) {
            offset += 1;
            continue;
        }
        let needle = &code[offset..end];
        let finder = memmem::Finder::new(needle);
        let mut next = 0;
        let mut occurrences = 0;
        while let Some(relative) = finder.find(&segment[next..]) {
            let at = next + relative;
            if occurrences == MAX_ANCHOR_HITS {
                return BTreeSet::new();
            }
            if let Some(start) = at.checked_sub(offset).filter(|&start| matches(start)) {
                hits.insert(start);
            }
            occurrences += 1;
            next = at + 1;
        }
        anchors += 1;
        offset = end;
    }
    if anchors == 0 && code.len() <= 1024 {
        for start in (0..=segment.len() - code.len()).filter(|&start| matches(start)).take(2) {
            hits.insert(start);
        }
    }
    hits
}

fn match_code(
    blocks: &[Block], segment: &[u8], relocs: &HashSet<usize>,
) -> Option<(IndexMap<i64, usize>, usize, f64)> {
    let mut hits = IndexMap::new();
    let mut previous_end = 0;
    let mut matched = 0;
    let total = blocks.iter().map(|block| block.code.len()).sum::<usize>();
    for block in blocks {
        let offsets = block_hits(block, segment, relocs);
        if offsets.len() != 1 {
            continue;
        }
        let &start = offsets.first()?;
        if start < previous_end {
            return None;
        }
        hits.insert(block.index, start);
        previous_end = start + block.code.len();
        matched += block.code.len();
    }
    let coverage = matched as f64 / total.max(1) as f64;
    (!hits.is_empty()).then_some((hits, matched, coverage))
}

/// Match nearby unit files to image-linear segment bounds without assuming load addresses.
pub fn match_tpu_units(
    image: &[u8], relocs: &HashSet<i64>, segments: &IndexMap<i64, (i64, i64)>, directory: &Path,
) -> IndexMap<i64, TpuMatch> {
    let mut paths: Vec<_> = std::fs::read_dir(directory).into_iter().flatten().filter_map(Result::ok)
        .map(|entry| entry.path()).filter(|path| {
            path.extension().is_some_and(|extension| extension.eq_ignore_ascii_case("TPU")) && path.is_file()
        }).collect();
    paths.sort();
    let segments: Vec<_> = segments.iter().filter_map(|(&paragraph, &(start, end))| {
        let segment = image.get(usize::try_from(start).ok()?..(end as usize).min(image.len()))?;
        let relocs = relocs.iter().filter(|&&offset| (start..end).contains(&offset))
            .map(|&offset| (offset - start) as usize).collect();
        Some((paragraph, segment, relocs))
    }).collect();
    let mut candidates = Vec::new();
    for path in paths {
        let Ok(bytes) = std::fs::read(&path) else { continue };
        let Some(version) = TpuVersion::from_magic(&bytes) else { continue };
        let Ok(unit) = read_tpu(&bytes, version) else { continue };
        if unit.code.name.is_empty() {
            continue;
        }
        let unit = Arc::new(unit);
        let filename = path.file_name().unwrap().to_string_lossy().into_owned();
        for (paragraph, segment, relocs) in &segments {
            let Some((hits, bytes, coverage)) = match_code(&unit.code.blocks, segment, relocs) else { continue };
            if coverage >= MIN_COVERAGE && bytes as f64 / segment.len().max(1) as f64 >= MIN_SEGMENT_SHARE {
                candidates.push((*paragraph, TpuMatch {
                    filename: filename.clone(), unit: Arc::clone(&unit), hits, coverage,
                }));
            }
        }
    }
    candidates.sort_by(|(_, left), (_, right)| right.coverage.total_cmp(&left.coverage));
    let mut matches = IndexMap::new();
    let mut used = HashSet::new();
    for (paragraph, candidate) in candidates {
        if !matches.contains_key(&paragraph) && used.insert(candidate.filename.clone()) {
            matches.insert(paragraph, candidate);
        }
    }
    matches
}
