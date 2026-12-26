//! Raw interface signatures and agreement across bundled TPU providers.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::model::SigMirror;
use crate::span::has_pfx;
use crate::tpu_layout::{read_symbol_tables, read_tpu, split_library, ParsedTpu, TpuVersion};
use crate::x86_ids::{X86_INS_JMP, X86_INS_RETF};

/// Spell a stock parameter list only when every descriptor has a known type.
pub fn signature_text(signature: &SigMirror) -> Option<String> {
    if !(1..=26).contains(&signature.params.len()) || signature.nargs != signature.params.len() as i64 {
        return None;
    }
    let mut params = Vec::new();
    for (index, &(tag, kind)) in signature.params.iter().enumerate() {
        let typename = scalar_type(tag)?;
        let name = char::from(b'A' + index as u8);
        let passing = if kind == 6 { "var " } else { "" };
        params.push(format!("{passing}{name}: {typename}"));
    }
    Some(format!("({})", params.join("; ")))
}

pub(crate) fn scalar_type(tag: i64) -> Option<&'static str> {
    Some(match tag {
        0x0116 => "Byte",
        0x013E => "Word",
        0x012A => "Integer",
        0x0172 => "Boolean",
        0x01CE => "Char",
        _ => return None,
    })
}

fn callee_cleanup(unit: &ParsedTpu, entry: i64) -> Option<i64> {
    let entry = unit.code.entries.get(entry as usize)?;
    let block = unit.code.blocks.get(entry.block? as usize)?;
    let start = entry.offset as usize;
    let code = block.code.get(start..start.saturating_add(256).min(block.code.len()))?;
    for insn in crate::s6::disassemble_rs(code, entry.offset, &HashSet::new()) {
        if has_pfx(&insn.raw, b"\xf2") {
            continue;
        }
        if insn.id == X86_INS_RETF {
            return match insn.raw.as_slice() {
                [_] => Some(0),
                [0xCA, lo, hi] => Some(i64::from(u16::from_le_bytes([*lo, *hi]))),
                _ => None,
            };
        }
        if insn.id == X86_INS_JMP {
            return None;
        }
    }
    None
}

fn argument_bytes(unit: &ParsedTpu, entry: i64, count: i64, params: &[(i64, i64)]) -> Option<i64> {
    if count == 0 {
        return Some(0);
    }
    if let Some(cleanup) = callee_cleanup(unit, entry) {
        return Some(cleanup);
    }
    if params.len() as i64 != count {
        return None;
    }
    if params.iter().all(|&(_, kind)| kind == 6) {
        return Some(4 * count);
    }
    if count == 1 && matches!(params[0].0, 0x0116 | 0x013E | 0x012A | 0x0172 | 0x01CE) {
        return Some(2);
    }
    None
}

/// Read signature descriptors without normalizing their original type and passing tags.
pub fn extract_signatures(
    data: &[u8], unit: &ParsedTpu, version: TpuVersion, build: &str, source: &str,
) -> Vec<SigMirror> {
    let make = |name: String, entry, nargs, params: Vec<_>, result_tag| {
        let arg_bytes = argument_bytes(unit, entry, nargs, &params);
        SigMirror {
            unit: unit.code.name.clone(), name, entry, nargs, params, result_tag, arg_bytes,
            returns_bool: result_tag == Some(0x0172), build: build.into(), source: source.into(),
        }
    };
    if version == TpuVersion::Tp55 {
        return unit.code_symbols.procs.iter().filter(|proc| proc.in_interface)
            .map(|proc| make(proc.name.clone(), proc.entry, proc.num_args, Vec::new(), None)).collect();
    }
    let Ok(tables) = read_symbol_tables(data, &unit.layout, version, &unit.code.name) else {
        return Vec::new();
    };
    let mut entries = HashMap::new();
    for proc in unit.code_symbols.procs.iter().filter(|proc| proc.in_interface) {
        entries.entry(proc.name.as_str()).or_insert(proc.entry);
    }
    tables.symbols.iter().filter_map(|(offset, kind, name, info)| {
        if *kind != 0x52 || !tables.interface.contains(offset) {
            return None;
        }
        let rec = data.get(*info as usize..)?;
        let word = |offset| {
            let bytes = rec.get(offset..offset + 2)?;
            Some(i64::from(u16::from_le_bytes([bytes[0], bytes[1]])))
        };
        let nargs = word(22)?;
        if nargs > 16 {
            return None;
        }
        let result = (rec.get(18..22)? != [0, 0, 0, 0]).then(|| word(18)).flatten();
        let params: Vec<_> = (0..nargs as usize).map(|index| {
            Some((word(24 + 5 * index)?, i64::from(*rec.get(28 + 5 * index)?)))
        }).collect::<Option<_>>()?;
        Some(make(name.clone(), entries.get(name.as_str()).copied().unwrap_or(-1), nargs, params, result))
    }).collect()
}

/// Keep only signatures whose available provider builds agree on the complete call shape.
pub fn stock_signatures_at(
    root: &Path, units: &HashSet<String>,
) -> HashMap<(String, String), SigMirror> {
    if units.is_empty() {
        return HashMap::new();
    }
    let providers = signature_providers(root);
    let signatures = if units.contains("System") {
        extract_provider_records(&providers, Some(units))
    } else {
        cached_signatures(&providers, &signature_cache_path(root), false, |providers| {
            extract_provider_records(providers, None)
        })
    };
    let mut candidates: HashMap<_, Option<SigMirror>> = HashMap::new();
    for sig in signatures.into_iter().filter(|sig| units.contains(&sig.unit)) {
        let key = (sig.unit.clone(), sig.name.clone());
        match candidates.entry(key).or_insert_with(|| Some(sig.clone())) {
            Some(first) if first.nargs == sig.nargs && first.params == sig.params
                && first.result_tag == sig.result_tag && first.arg_bytes == sig.arg_bytes => {}
            value => *value = None,
        }
    }
    candidates.into_iter().filter_map(|(key, value)| value.map(|value| (key, value))).collect()
}

/// An interface type of a stock unit: name, kind, size and fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StockType {
    pub name: String,
    pub kind: String,
    pub size: i64,
    pub fields: Vec<(String, i64, String)>,
}

impl From<&crate::tpu_layout::TypeSym> for StockType {
    fn from(symbol: &crate::tpu_layout::TypeSym) -> Self {
        Self {
            name: symbol.name.clone(), kind: symbol.kind.clone(), size: symbol.size,
            fields: symbol.fields.iter().map(|field| (field.name.clone(), field.offset, field.spell.clone())).collect(),
        }
    }
}

/// The interface types of the stock `units`, by unit and the offset of
/// their descriptor, which is the tag of a parameter of that type. A type
/// that two providers describe differently is left out.
pub fn stock_types_at(root: &Path, units: &HashSet<String>) -> HashMap<(String, i64), StockType> {
    static CACHE: std::sync::LazyLock<std::sync::Mutex<HashMap<PathBuf, HashMap<(String, i64), Option<StockType>>>>> =
        std::sync::LazyLock::new(Default::default);
    let mut cache = CACHE.lock().unwrap();
    let all = cache.entry(root.to_path_buf()).or_insert_with(|| {
        let mut found: HashMap<(String, i64), Option<StockType>> = HashMap::new();
        for SignatureProvider { bytes, .. } in signature_providers(root) {
            let Ok(images) = split_library(&bytes) else { continue };
            for image in images.into_iter().filter(|image| image.name != "System") {
                let Some(version) = TpuVersion::from_magic(image.bytes) else { continue };
                let Ok(unit) = read_tpu(image.bytes, version) else { continue };
                for symbol in &unit.types {
                    let described = StockType::from(symbol);
                    match found.entry((image.name.clone(), symbol.self_ptr)).or_insert_with(|| Some(described.clone())) {
                        Some(first) if *first == described => {}
                        other => *other = None,
                    }
                }
            }
        }
        found
    });
    all.iter().filter(|((unit, _), value)| units.contains(unit) && value.is_some())
        .map(|(key, value)| (key.clone(), value.clone().unwrap())).collect()
}

struct SignatureProvider {
    source: String,
    build: &'static str,
    bytes: Vec<u8>,
}

fn signature_providers(root: &Path) -> Vec<SignatureProvider> {
    let mut files = Vec::new();
    for (provider, build) in crate::toolchain::stock_roots_at(root) {
        files.extend(crate::toolchain::STOCK_FILENAMES.into_iter().filter_map(|name| {
            let path = provider.join(name);
            let source = path.strip_prefix(root).unwrap_or(&path).to_string_lossy().into_owned();
            Some(SignatureProvider { source, build, bytes: std::fs::read(path).ok()? })
        }));
    }
    files.sort_by(|left, right| left.source.cmp(&right.source));
    files
}

fn extract_provider_records(providers: &[SignatureProvider], units: Option<&HashSet<String>>) -> Vec<SigMirror> {
    let mut signatures = Vec::new();
    for SignatureProvider { source, build, bytes } in providers {
        let Ok(images) = split_library(bytes) else { continue };
        for image in images.into_iter().filter(|image| {
            units.map_or(image.name != "System", |names| names.contains(&image.name))
        }) {
            let Some(version) = TpuVersion::from_magic(image.bytes) else { continue };
            let Ok(unit) = read_tpu(image.bytes, version) else { continue };
            signatures.extend(extract_signatures(image.bytes, &unit, version, build, source));
        }
    }
    signatures.sort_by(|left, right| {
        (&left.source, &left.unit, &left.name, &left.build).cmp(&(&right.source, &right.unit, &right.name, &right.build))
    });
    signatures
}

#[derive(Deserialize, PartialEq, Serialize)]
struct ProviderDigest {
    path: String,
    build: String,
    sha256: String,
}

#[derive(Deserialize, Serialize)]
struct SignatureCache {
    version: u32,
    inputs: Vec<ProviderDigest>,
    signatures: Vec<SigMirror>,
}

pub fn signature_cache_path(root: &Path) -> PathBuf {
    root.join("build/signatures-rust.json")
}

pub fn refresh_signature_cache(root: &Path) {
    let providers = signature_providers(root);
    cached_signatures(&providers, &signature_cache_path(root), true, |providers| {
        extract_provider_records(providers, None)
    });
}

fn cached_signatures(
    providers: &[SignatureProvider], path: &Path, force: bool,
    extract: impl FnOnce(&[SignatureProvider]) -> Vec<SigMirror>,
) -> Vec<SigMirror> {
    const VERSION: u32 = 1;
    let inputs: Vec<_> = providers.iter().map(|provider| ProviderDigest {
        path: provider.source.clone(),
        build: provider.build.to_owned(),
        sha256: format!("{:x}", Sha256::digest(&provider.bytes)),
    }).collect();
    if !force {
        if let Ok(file) = std::fs::File::open(path) {
            if let Ok(cache) = serde_json::from_reader::<_, SignatureCache>(std::io::BufReader::new(file)) {
                if cache.version == VERSION && cache.inputs == inputs {
                    return cache.signatures;
                }
            }
        }
    }
    let cache = SignatureCache { version: VERSION, inputs, signatures: extract(providers) };
    let _ = save_signature_cache(path, &cache);
    cache.signatures
}

fn save_signature_cache(path: &Path, cache: &SignatureCache) -> std::io::Result<()> {
    use std::fs::{self, OpenOptions};
    use std::io::{BufWriter, Write};
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let parent = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let index = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(".signatures-{}-{index}.tmp", std::process::id()));
    let file = OpenOptions::new().write(true).create_new(true).open(&temp)?;
    let mut output = BufWriter::new(file);
    let result = serde_json::to_writer(&mut output, cache).map_err(std::io::Error::other)
        .and_then(|_| output.flush());
    drop(output);
    let result = result.and_then(|_| fs::rename(&temp, path));
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

#[cfg(all(test, not(feature = "python")))]
mod native_stock_signature_checks {
    use super::*;

    fn stock_signature_records(root: &Path, units: Option<&HashSet<String>>) -> Vec<SigMirror> {
        extract_provider_records(&signature_providers(root), units)
    }

    #[test]
    #[ignore = "requires the installed stock Turbo Pascal compiler libraries"]
    fn signature_cache_reuse() {
        use std::cell::Cell;
        use std::fs;

        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let providers = signature_providers(root);
        let directory = root.join(format!("build/tmp/signature-cache-{}", std::process::id()));
        fs::create_dir_all(directory.parent().unwrap()).unwrap();
        fs::create_dir(&directory).unwrap();
        let path = directory.join("signatures.json");
        let extracts = Cell::new(0);
        let run = |force| cached_signatures(&providers, &path, force, |providers| {
            extracts.set(extracts.get() + 1);
            extract_provider_records(providers, None)
        });
        let first = run(false);
        assert!(first.len() > 1000);
        assert_eq!(extracts.get(), 1);
        assert!(path.is_file());
        assert_eq!(run(false), first);
        assert_eq!(extracts.get(), 1);
        run(true);
        assert_eq!(extracts.get(), 2);
        let mut payload: SignatureCache = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        payload.inputs[0].sha256 = "0".repeat(64);
        fs::write(&path, serde_json::to_vec(&payload).unwrap()).unwrap();
        assert_eq!(run(false), first);
        assert_eq!(extracts.get(), 3);
        fs::write(&path, "{ not json").unwrap();
        assert_eq!(run(false), first);
        assert_eq!(extracts.get(), 4);
        fs::remove_file(path).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    #[ignore = "requires the installed stock Turbo Pascal compiler libraries"]
    fn extractor_signatures_deterministic() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let first = stock_signature_records(root, None);
        assert_eq!(stock_signature_records(root, None), first);
        assert!(first.len() > 1000, "got {} signatures", first.len());
        assert!(first.iter().all(|sig| !Path::new(&sig.source).is_absolute()));
        assert!(first.iter().any(|sig| sig.source.contains("tp701")));
        let signatures = stock_signatures_at(root, &["Crt".into(), "Dos".into(), "NoSuchUnit".into()].into());
        let at = |unit: &str, name: &str| signatures.get(&(unit.into(), name.into()));
        let delay = at("Crt", "Delay").unwrap();
        assert_eq!((delay.nargs, delay.arg_bytes), (1, Some(2)));
        assert_eq!(delay.params, [(0x013e, 2)]);
        assert_eq!(delay.result_tag, None);
        assert!(!delay.returns_bool);
        let key = at("Crt", "KeyPressed").unwrap();
        assert_eq!((key.nargs, key.arg_bytes), (0, Some(0)));
        assert!(key.params.is_empty());
        assert_eq!(key.result_tag, Some(0x0172));
        assert!(key.returns_bool);
        let read = at("Crt", "ReadKey").unwrap();
        assert!(!read.returns_bool);
        assert_eq!(read.result_tag, Some(0x01ce));
        assert_eq!(at("Crt", "TextColor").unwrap().params, [(0x0116, 2)]);
        let window = at("Crt", "Window").unwrap();
        assert_eq!((window.nargs, window.arg_bytes), (4, Some(8)));
        let time = at("Dos", "GetTime").unwrap();
        assert_eq!((time.nargs, time.arg_bytes), (4, Some(16)));
        assert!(time.params.iter().all(|&(_, kind)| kind == 6));
        assert!(at("Crt", "NoSuchRoutine").is_none());
        assert!(at("NoSuchUnit", "Delay").is_none());
    }

    #[test]
    #[ignore = "requires the installed stock Turbo Pascal compiler libraries"]
    fn anchor_type_ids_stable() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        assert_eq!(scalar_type(0x0172), Some("Boolean"));
        let probes = [("Delay", 0x013e), ("TextColor", 0x0116), ("TextMode", 0x012a), ("KeyPressed", 0x0172)];
        let mut checked = 0;
        for provider in signature_providers(root) {
            let Ok(images) = split_library(&provider.bytes) else { continue };
            let Some(image) = images.into_iter().find(|image| {
                image.name == "Crt" && TpuVersion::from_magic(image.bytes) == Some(TpuVersion::Tp70)
            }) else { continue };
            let unit = read_tpu(image.bytes, TpuVersion::Tp70).unwrap();
            let signatures = extract_signatures(image.bytes, &unit, TpuVersion::Tp70, provider.build, &provider.source);
            checked += 1;
            for (name, tag) in probes {
                let row = signatures.iter().find(|sig| sig.name == name);
                let actual = row.and_then(|sig| {
                    if name == "KeyPressed" { sig.result_tag } else { sig.params.first().map(|&(tag, _)| tag) }
                });
                assert_eq!(actual, Some(tag), "{}, {}, {name}", provider.build, provider.source);
            }
        }
        assert!(checked > 0);
    }
}
