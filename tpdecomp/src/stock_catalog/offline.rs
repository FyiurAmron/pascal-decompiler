//! Exact stock block recognition when the corresponding TP 7.x library
//! is absent. The snapshot contains digests and declarations, never code.

use super::*;
use crate::model::SigMirror;
use crate::tpu_signatures::{stock_signatures_at, stock_types_at, StockType};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

const KEY: usize = 24;
const RECORDS: &str = include_str!("tp7.jsonl");

#[derive(Serialize, Deserialize)]
struct LibraryUnit {
    name: String,
    build: String,
    sha256: String,
    blocks: Vec<Fingerprint>,
    signatures: Vec<SigMirror>,
    types: Vec<(i64, StockType)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    publics: BTreeMap<i64, String>,
}

#[derive(Serialize, Deserialize)]
struct Fingerprint {
    index: i64,
    size: usize,
    key: usize,
    anchor: u64,
    digest: String,
    masked: Vec<usize>,
    entries: Vec<(String, i64)>,
    data: Vec<(usize, i64, i64)>,
}

static UNITS: LazyLock<Vec<LibraryUnit>> = LazyLock::new(|| {
    RECORDS.lines().map(|line| serde_json::from_str(line).expect("TP 7 stock metadata")).collect()
});

/// Use the same TP 7.0 public offsets as the CLI's installed name provider.
/// These names annotate calls; they are not evidence for replacing System.
pub(crate) fn system_symbols() -> Option<crate::toolchain::SystemSymbols> {
    let unit = UNITS.iter().find(|u| u.name == "System" && u.build == "7.0")?;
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
        catalog.add_fingerprints(&image.image);
        catalog
    }

    fn add_fingerprints(&mut self, image: &[u8]) {
        let installed: HashSet<_> = self.blocks.iter()
            .filter(|b| matches!(b.provider.build, "7.0" | "7.01"))
            .map(|b| b.unit.clone()).collect();
        let mut pending = HashMap::<_, Vec<_>>::new();
        for unit in UNITS.iter().filter(|u| !installed.contains(&u.name)) {
            for block in &unit.blocks {
                pending.entry(block.anchor).or_default().push((unit, block));
            }
        }
        if pending.is_empty() {
            return;
        }
        // Recover the comparison bytes from this image only. This lets
        // find_code apply its usual segment boundaries and entry checks.
        for (at, window) in image.windows(KEY).enumerate() {
            let Some(candidates) = pending.get_mut(&anchor(window)) else { continue };
            candidates.retain(|&(unit, block)| {
                let Some(start) = at.checked_sub(block.key) else { return true };
                let Some(code) = image.get(start..start + block.size) else { return true };
                if digest(code, &block.masked) != block.digest {
                    return true;
                }
                let mut mask = vec![false; block.size];
                for &offset in &block.masked {
                    mask[offset] = true;
                }
                self.offline_units.insert(unit.name.clone());
                self.blocks.push(StockBlock {
                    unit: unit.name.clone(), index: block.index, code: code.to_vec(),
                    provider: Arc::new(StockProvider {
                        build: &unit.build, sha256: unit.sha256.clone(),
                        path: PathBuf::from(format!("{}.TPU", unit.name.to_ascii_uppercase())),
                    }),
                    entries: block.entries.clone(), data: block.data.clone(), mask,
                    key: block.key..block.key + KEY,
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
fn stock_metadata_matches_extracted_units() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut records = String::new();
    let mut seen = HashSet::new();
    for (directory, build) in [("TP70", "7.0"), ("TP701", "7.01")] {
        for name in ["CRT", "DOS", "OVERLAY", "PRINTER", "SYSTEM"] {
            let file = format!("{name}.TPU");
            let bytes = std::fs::read(root.join("corpus").join(directory).join("TURBO.TPL").join(&file)).unwrap();
            let sha256 = format!("{:x}", Sha256::digest(&bytes));
            if !seen.insert(sha256.clone()) {
                continue;
            }
            let unit = read_tpu(&bytes, TpuVersion::Tp70).unwrap();
            let provider = Arc::new(StockProvider { build, path: file.clone().into(), sha256: sha256.clone() });
            let mut blocks = Vec::new();
            for block in &unit.code.blocks {
                let stock = StockBlock::new(&unit.code, &provider, block, Vec::new());
                if stock.key.len() < KEY || block.code.len() <= KEY {
                    continue;
                }
                let masked: Vec<_> = stock.mask.iter().enumerate().filter_map(|(i, &v)| v.then_some(i)).collect();
                let mut entries: Vec<_> = unit.code_symbols.procs.iter().filter_map(|proc| {
                    let entry = unit.code.entries.get(proc.entry as usize)?;
                    (entry.block == Some(block.index)).then(|| (proc.name.clone(), entry.offset))
                }).collect();
                entries.sort_unstable();
                let key = stock.key.start;
                blocks.push(Fingerprint {
                    index: block.index, size: block.code.len(), key,
                    anchor: anchor(&block.code[key..key + KEY]), digest: digest(&block.code, &masked),
                    masked, entries, data: stock.data,
                });
            }
            let mut record = LibraryUnit {
                name: unit.code.name.clone(), build: build.into(), sha256, blocks,
                signatures: Vec::new(), types: Vec::new(), publics: BTreeMap::new(),
            };
            if name != "SYSTEM" {
                record.signatures = crate::tpu_signatures::extract_signatures(
                    &bytes, &unit, TpuVersion::Tp70, build, &file);
                record.types = unit.types.iter().map(|ty| (ty.self_ptr, StockType::from(ty))).collect();
            } else if build == "7.0" {
                record.publics = unit.code_symbols.public_offsets.into_iter().collect();
            }
            records.push_str(&serde_json::to_string(&record).unwrap());
            records.push('\n');
        }
    }
    if records != RECORDS {
        let dir = root.join("build/tmp");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("tp7.jsonl"), records).unwrap();
        panic!("review build/tmp/tp7.jsonl and update the offline stock metadata");
    }
}

#[cfg(all(test, not(feature = "python")))]
#[test]
fn offline_match_checks_the_entire_unrelocated_block() {
    let bytes = include_bytes!("../../../corpus/TP70/TURBO.TPL/CRT.TPU");
    let unit = read_tpu(bytes, TpuVersion::Tp70).unwrap();
    let fp = &UNITS.iter().find(|u| u.name == "Crt").unwrap().blocks[0];
    let mut code = unit.code.blocks[fp.index as usize].code.clone();
    let recognizes = |bytes: &[u8]| {
        let mut catalog = StockCatalog::default();
        catalog.add_fingerprints(bytes);
        catalog.offline_units.contains("Crt")
    };
    assert!(recognizes(&code));
    code[fp.masked[0]] ^= 1;
    assert!(recognizes(&code));
    let other = (0..code.len()).find(|i| !fp.masked.contains(i)
        && !(fp.key..fp.key + KEY).contains(i)).unwrap();
    code[other] ^= 1;
    assert!(!recognizes(&code));
}
