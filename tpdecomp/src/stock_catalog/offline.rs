//! The stock units of all supported libraries, so that they are recognized
//! when a library is absent. The snapshot contains digests and declarations,
//! never code.

use super::*;
use crate::model::SigMirror;
use crate::tpu_signatures::{stock_signatures_at, stock_types_at, StockType};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

const KEY: usize = 24;
const RECORDS: &str = include_str!("units.jsonl");

#[derive(Serialize, Deserialize)]
pub(super) struct LibraryUnit {
    pub(super) name: String,
    pub(super) builds: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    sha256: String,
    pub(super) blocks: Vec<Fingerprint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    signatures: Vec<SigMirror>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    types: Vec<(i64, StockType)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    publics: BTreeMap<i64, String>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Fingerprint {
    pub(super) index: i64,
    pub(super) size: usize,
    /// Start and hash of `KEY` unrelocated bytes, if the block has as many.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    anchor: Option<(usize, u64)>,
    pub(super) digest: String,
    pub(super) masked: Vec<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) entries: Vec<(String, i64)>,
    /// Code offset, VAR block and field of references to the unit's data.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) data: Vec<(usize, i64, i64)>,
    /// Code offset, block and entry offset of near calls. Only recorded for
    /// blocks that have the same digest as another block of the unit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) calls: Vec<(usize, i64, i64)>,
}

impl LibraryUnit {
    pub(super) fn ships_with(&self, builds: &[&str]) -> bool {
        self.builds.iter().any(|build| builds.contains(&build.as_str()))
    }
}

pub(super) static UNITS: LazyLock<Vec<LibraryUnit>> = LazyLock::new(|| {
    RECORDS.lines().map(|line| serde_json::from_str(line).expect("stock metadata")).collect()
});

/// Use the same TP 7.0 public offsets as the CLI's installed name provider.
/// These names annotate calls; they are not evidence for replacing System.
pub(crate) fn system_symbols() -> Option<crate::toolchain::SystemSymbols> {
    let unit = UNITS.iter().find(|u| u.name == "System" && u.ships_with(&["7.0"]))?;
    Some(crate::toolchain::SystemSymbols {
        offsets: unit.publics.iter().map(|(&at, name)| (at, name.clone())).collect(),
        filename: "SYSTEM.TPU".into(),
        sha256: unit.sha256.clone(),
    })
}

// Cheap candidate filter only. A hit always requires a full masked SHA-256.
fn anchor(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |sum, &byte| sum.wrapping_mul(257).wrapping_add(u64::from(byte)))
}

pub(super) fn digest(code: &[u8], masked: &[usize]) -> String {
    let mut bytes = code.to_vec();
    for &offset in masked {
        bytes[offset] = 0;
    }
    format!("{:x}", Sha256::digest(bytes))
}

impl StockCatalog {
    pub(crate) fn for_image(root: &Path, image: &Mz) -> Self {
        let mut catalog = Self::discover(root);
        catalog.add_fingerprints(&image.image, image.profile.stock_builds);
        catalog
    }

    fn add_fingerprints(&mut self, image: &[u8], builds: &[&str]) {
        let installed: HashSet<_> = self.blocks.iter()
            .map(|b| (b.unit.clone(), b.provider.build)).collect();
        let mut pending = HashMap::<_, Vec<_>>::new();
        for unit in UNITS.iter().filter(|u| u.ships_with(builds)
            && !u.builds.iter().any(|build| installed.contains(&(u.name.clone(), build.as_str()))))
        {
            for block in &unit.blocks {
                if let Some((key, anchor)) = block.anchor {
                    pending.entry(anchor).or_default().push((unit, block, key));
                }
            }
        }
        if pending.is_empty() {
            return;
        }
        // Recover the comparison bytes from this image only. This lets
        // find_code apply its usual segment boundaries and entry checks.
        for (at, window) in image.windows(KEY).enumerate() {
            let Some(candidates) = pending.get_mut(&anchor(window)) else { continue };
            candidates.retain(|&(unit, block, key)| {
                let Some(start) = at.checked_sub(key) else { return true };
                let Some(code) = image.get(start..start + block.size) else { return true };
                if digest(code, &block.masked) != block.digest {
                    return true;
                }
                let mut mask = vec![false; block.size];
                for &offset in &block.masked {
                    mask[offset] = true;
                }
                if !unit.signatures.is_empty() {
                    self.offline_units.insert(unit.name.clone());
                }
                self.blocks.push(StockBlock {
                    unit: unit.name.clone(), index: block.index, code: code.to_vec(),
                    provider: Arc::new(StockProvider {
                        build: &unit.builds[0], sha256: unit.sha256.clone(),
                        path: PathBuf::from(format!("{}.TPU", unit.name.to_ascii_uppercase())),
                    }),
                    entries: block.entries.clone(), data: block.data.clone(), mask,
                    key: key..key + KEY,
                });
                false
            });
        }
    }

    pub(crate) fn interfaces(&self, root: &Path, units: &HashSet<String>) -> (
        HashMap<(String, String), SigMirror>, HashMap<(String, i64), StockType>,
    ) {
        let installed: HashSet<_> = units.difference(&self.offline_units).cloned().collect();
        let mut signatures = stock_signatures_at(root, &installed);
        let mut types = if installed.is_empty() { HashMap::new() } else { stock_types_at(root, &installed) };
        for unit in UNITS.iter().filter(|u| units.contains(&u.name) && self.offline_units.contains(&u.name)) {
            for sig in &unit.signatures {
                signatures.insert((unit.name.clone(), sig.name.clone()), sig.clone());
            }
            for (tag, ty) in &unit.types {
                types.insert((unit.name.clone(), *tag), ty.clone());
            }
        }
        (signatures, types)
    }
}

#[cfg(all(test, not(feature = "python")))]
#[test]
fn offline_match_checks_the_entire_unrelocated_block() {
    let bytes = include_bytes!("../../../corpus/TP70/TURBO.TPL/CRT.TPU");
    let unit = read_tpu(bytes, TpuVersion::Tp70).unwrap();
    let fp = UNITS.iter().find(|u| u.name == "Crt" && u.ships_with(&["7.0"])).unwrap().blocks.iter().find(|b| b.anchor.is_some()).unwrap();
    let mut code = unit.code.blocks[fp.index as usize].code.clone();
    let key = fp.anchor.unwrap().0;
    let recognizes = |bytes: &[u8]| {
        let mut catalog = StockCatalog::default();
        catalog.add_fingerprints(bytes, &["7.0"]);
        catalog.offline_units.contains("Crt")
    };
    assert!(recognizes(&code));
    code[fp.masked[0]] ^= 1;
    assert!(recognizes(&code));
    let other = (0..code.len()).find(|i| !fp.masked.contains(i)
        && !(key..key + KEY).contains(i)).unwrap();
    code[other] ^= 1;
    assert!(!recognizes(&code));
}

#[cfg(all(test, not(feature = "python")))]
#[path = "../../../tests/native_helpers/stock_units.rs"]
mod stock_units;
