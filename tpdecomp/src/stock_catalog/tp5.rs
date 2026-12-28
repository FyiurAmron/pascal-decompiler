//! Exact recognition of linked TP 5.0 and 5.5 library units.
//!
//! TPC 5.x links the used blocks of a unit in their TPU order without
//! padding, so a library segment is a sequence of stock blocks. The snapshot
//! contains digests and entry names, never code, and works without the
//! libraries. A block is identified by its whole code outside relocations.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

use super::offline::digest;

const RECORDS: &str = include_str!("tp5.jsonl");

#[derive(Serialize, Deserialize)]
struct Unit {
    name: String,
    builds: Vec<String>,
    blocks: Vec<Fingerprint>,
}

#[derive(Serialize, Deserialize)]
struct Fingerprint {
    size: usize,
    digest: String,
    masked: Vec<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    entries: Vec<(String, usize)>,
    /// Code offset, VAR block and field of references to the unit's data.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    data: Vec<(usize, i64, i64)>,
    /// Code offset, block and entry offset of near calls. Only recorded for
    /// blocks that have the same digest as another block of the unit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    calls: Vec<(usize, usize, usize)>,
}

static UNITS: LazyLock<Vec<Unit>> = LazyLock::new(|| {
    RECORDS.lines().map(|line| serde_json::from_str(line).expect("TP 5 stock metadata")).collect()
});

/// A segment that consists of blocks of one stock unit.
pub struct LinkedUnit {
    pub name: &'static str,
    /// The TP versions that ship the matched unit. Another version can have
    /// the same blocks; use `helpers::tp5_build` to tell the versions apart.
    pub builds: &'static [String],
    /// Public entries by segment offset.
    pub entries: BTreeMap<i64, &'static str>,
}

/// Identify a linked segment, up to its paragraph padding. If several
/// versions contain the blocks, the first match is the oldest version.
pub fn linked_unit(segment: &[u8]) -> Option<LinkedUnit> {
    UNITS.iter().find_map(|unit| {
        Some(LinkedUnit { name: &unit.name, builds: &unit.builds, entries: entries(unit, segment)? })
    })
}

fn word(code: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes([code[at], code[at + 1]]))
}

fn entries(unit: &'static Unit, segment: &[u8]) -> Option<BTreeMap<i64, &'static str>> {
    // The candidates at each position have the same size and digest.
    let mut placed: Vec<(usize, Vec<usize>)> = Vec::new();
    let (mut at, mut next) = (0, 0);
    while segment.len() - at >= 16 || segment[at..].iter().any(|&byte| byte != 0) {
        let matching: Vec<_> = (next..unit.blocks.len()).filter(|&index| {
            let block = &unit.blocks[index];
            segment.get(at..at + block.size).is_some_and(|code| digest(code, &block.masked) == block.digest)
        }).collect();
        let first = *matching.first()?;
        placed.push((at, matching));
        at += unit.blocks[first].size;
        next = first + 1;
    }
    if placed.is_empty() {
        return None;
    }
    // Blocks with one candidate fix the data addresses and call targets
    // that tell identical bodies apart.
    let mut starts = BTreeMap::new();
    let mut bases = BTreeMap::new();
    for (at, candidates) in &placed {
        let &[index] = candidates.as_slice() else { continue };
        starts.insert(index, *at);
        for &(offset, block, field) in &unit.blocks[index].data {
            let base = word(segment, at + offset) as i64 - field;
            if *bases.entry(block).or_insert(base) != base {
                return None;
            }
        }
    }
    let mut names = BTreeMap::new();
    for (at, mut candidates) in placed {
        if candidates.len() > 1 {
            candidates.retain(|&index| {
                let block = &unit.blocks[index];
                block.data.iter().all(|&(offset, var, field)| {
                    bases.get(&var) == Some(&(word(segment, at + offset) as i64 - field))
                }) && block.calls.iter().all(|&(offset, callee, entry)| {
                    let site = at + offset;
                    starts.get(&callee).is_some_and(|start| {
                        start + entry == (site + 2 + word(segment, site)) & 0xffff
                    })
                })
            });
        }
        let &[index] = candidates.as_slice() else { continue };
        names.extend(unit.blocks[index].entries.iter().map(|(name, entry)| ((at + entry) as i64, name.as_str())));
    }
    Some(names)
}

#[cfg(all(test, not(feature = "python")))]
#[path = "../../../tests/native_helpers/tp5_units.rs"]
mod tests;
