//! Read and verify recorded changes to a compiled stock unit.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::tpu_layout::{read_tpu, unit_offsets, Reloc, TpuVersion};

#[derive(Debug, PartialEq, Eq)]
pub struct PatchSpan {
    pub offset: usize,
    pub original: Vec<u8>,
    pub patched: Vec<u8>,
}

#[derive(Debug, PartialEq)]
pub struct PatchRelocations {
    pub start: usize,
    pub end: usize,
    pub entries: Vec<(Reloc, u16)>,
    pub code: Vec<u8>,
}

#[derive(Debug, PartialEq)]
pub struct StockPatch {
    pub unit: String,
    pub builds: Vec<String>,
    pub source: PathBuf,
    pub source_sha256: String,
    pub tpu_offset: usize,
    pub block: usize,
    pub block_tpu_offset: usize,
    pub base: usize,
    pub spans: Vec<PatchSpan>,
    pub relocations: Option<PatchRelocations>,
}

fn hex(s: &str) -> Result<usize, String> {
    usize::from_str_radix(s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s), 16)
        .map_err(|_| format!("invalid hex offset: {s}"))
}

fn decimal(s: &str) -> Result<usize, String> {
    s.parse().map_err(|_| format!("invalid decimal number: {s}"))
}

fn bytes(s: &str) -> Result<Vec<u8>, String> {
    let mut result = Vec::new();
    for digits in s.split_ascii_whitespace() {
        if digits.len() % 2 != 0 || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("invalid hex bytes".into());
        }
        for pair in digits.as_bytes().chunks_exact(2) {
            let pair = std::str::from_utf8(pair).unwrap();
            result.push(u8::from_str_radix(pair, 16).map_err(|_| "invalid hex bytes")?);
        }
    }
    Ok(result)
}

type Entries<'a> = BTreeMap<String, &'a str>;

fn get<'a>(section: &Entries<'a>, key: &str) -> Result<&'a str, String> {
    section.get(key).copied().ok_or_else(|| format!("missing {key}"))
}

fn parse_entries(text: &str) -> Result<BTreeMap<&str, Entries<'_>>, String> {
    let mut sections = BTreeMap::<_, Entries<'_>>::new();
    let mut current = None;
    for (line_number, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|line| line.strip_suffix(']')) {
            if sections.insert(name, BTreeMap::new()).is_some() {
                return Err(format!("duplicate section [{name}]"));
            }
            current = Some(name);
        } else if let Some((section, (key, value))) = current.zip(line.split_once(['=', ':'])) {
            let key = key.trim().to_ascii_lowercase();
            if sections.get_mut(section).unwrap().insert(key.clone(), value.trim()).is_some() {
                return Err(format!("duplicate key [{section}] {key}"));
            }
        } else {
            return Err(format!("invalid patch record line {}", line_number + 1));
        }
    }
    Ok(sections)
}

fn parse_relocations(section: &Entries<'_>) -> Result<PatchRelocations, String> {
    let (lo, hi) = get(section, "window")?.split_once("..").ok_or("invalid relocation window")?;
    let (start, end) = (hex(lo)?, hex(hi)?);
    let code = bytes(get(section, "code")?)?;
    if end.checked_sub(start) != Some(code.len()) {
        return Err("relocs code does not fill its window".into());
    }
    let mut entries = Vec::new();
    for entry in section.get("entries").copied().unwrap_or("").split(',').map(str::trim) {
        if entry.is_empty() {
            continue;
        }
        let fields: Vec<_> = entry.split(':').map(str::trim).collect();
        let [off, unit, kind, block, target, word] = fields[..] else {
            return Err("invalid relocation entry".into());
        };
        let word = u16::try_from(hex(word)?).map_err(|_| "invalid relocation placeholder")?;
        let reloc = Reloc {
            offset: i64::try_from(hex(off)?).map_err(|_| "invalid relocation offset")?,
            unit_num: i64::try_from(decimal(unit)?).map_err(|_| "invalid relocation unit")?,
            rtype: i64::try_from(hex(kind)?).map_err(|_| "invalid relocation type")?,
            rblock: i64::try_from(decimal(block)?).map_err(|_| "invalid relocation block")?,
            roffset: i64::try_from(hex(target)?).map_err(|_| "invalid relocation target")?,
        };
        entries.push((reloc, word));
    }
    Ok(PatchRelocations { start, end, entries, code })
}

pub fn parse_stock_patch(text: &str) -> Result<StockPatch, String> {
    let sections = parse_entries(text)?;
    let header = sections.get("patch").ok_or("missing [patch] section")?;
    let mut spans = Vec::new();
    while let Some(section) = sections.get(format!("span.{}", spans.len() + 1).as_str()) {
        let original = bytes(get(section, "original")?)?;
        let patched = bytes(get(section, "patched")?)?;
        if original.len() != patched.len() || original == patched {
            return Err(format!("span.{} is not a minimal patch span", spans.len() + 1));
        }
        spans.push(PatchSpan { offset: hex(get(section, "offset")?)?, original, patched });
    }
    if spans.is_empty() {
        return Err("patch record holds no spans".into());
    }
    Ok(StockPatch {
        unit: get(header, "unit")?.into(),
        builds: get(header, "builds")?.split(',').map(|build| build.trim().to_owned()).collect(),
        source: get(header, "source")?.into(),
        source_sha256: get(header, "source_sha256")?.into(),
        tpu_offset: hex(get(header, "tpu_offset")?)?,
        block: decimal(get(header, "block")?)?,
        block_tpu_offset: hex(get(header, "block_tpu_offset")?)?,
        base: hex(get(header, "base")?)?,
        spans,
        relocations: sections.get("relocs").map(parse_relocations).transpose()?,
    })
}

/// Find the unit and preserve its complete provider slice, including padding.
pub fn stock_tpu_slice<'a>(provider: &'a [u8], name: &str) -> Option<(usize, &'a [u8])> {
    let offsets: Vec<_> = unit_offsets(provider).filter(|&offset| {
        let candidate = &provider[offset..];
        TpuVersion::from_magic(candidate).is_some_and(|version| read_tpu(candidate, version).is_ok())
    }).collect();
    for (index, &start) in offsets.iter().enumerate() {
        let end = offsets.get(index + 1).copied().unwrap_or(provider.len());
        let raw = &provider[start..end];
        let unit = read_tpu(raw, TpuVersion::from_magic(raw)?).ok();
        if unit.is_some_and(|unit| unit.code.name.eq_ignore_ascii_case(name)) {
            return Some((start, raw));
        }
    }
    None
}

pub struct StockImage {
    pub source: PathBuf,
    pub sha256: String,
    pub offset: usize,
    pub bytes: Vec<u8>,
}

/// Locate the first matching unit in the stock provider registry.
pub fn stock_image_at(root: &Path, name: &str, build: &str) -> Option<StockImage> {
    for (directory, version) in crate::toolchain::stock_roots_at(root) {
        if version != build {
            continue;
        }
        for filename in crate::toolchain::STOCK_FILENAMES {
            let file = directory.join(filename);
            let Ok(provider) = std::fs::read(&file) else { continue };
            if let Some((offset, bytes)) = stock_tpu_slice(&provider, name) {
                return Some(StockImage {
                    source: file.strip_prefix(root).unwrap_or(&file).to_path_buf(),
                    sha256: format!("{:x}", Sha256::digest(&provider)),
                    offset,
                    bytes: bytes.to_vec(),
                });
            }
        }
    }
    None
}

pub fn find_matching_record(directory: &Path, stem: &str, text: &str) -> Option<(String, String)> {
    let wanted = parse_stock_patch(text).ok()?;
    for index in 1.. {
        let filename = format!("{stem}.tpu.patch.{index}");
        let stored = std::fs::read_to_string(directory.join(&filename)).ok()?;
        if parse_stock_patch(&stored).is_ok_and(|record| record == wanted) {
            return Some((filename, format!("{stem}.tpu.{index}")));
        }
    }
    None
}

impl StockPatch {
    /// Recreate the unit from the stock library pinned by this record.
    pub fn recreate_from_provider(&self, root: &Path) -> Result<Vec<u8>, String> {
        let path = root.join(&self.source);
        let provider = std::fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        if format!("{:x}", Sha256::digest(&provider)) != self.source_sha256 {
            return Err(format!("{} does not match the recorded SHA-256", path.display()));
        }
        let (offset, raw) = stock_tpu_slice(&provider, &self.unit).ok_or("stock unit is absent")?;
        if offset != self.tpu_offset {
            return Err(format!("stock unit moved to {offset:#X}"));
        }
        self.recreate(raw)
    }

    pub fn recreate(&self, stock: &[u8]) -> Result<Vec<u8>, String> {
        let version = TpuVersion::from_magic(stock).ok_or("unsupported stock TPU")?;
        let mut out = stock.to_vec();
        for span in &self.spans {
            let start = self.block_tpu_offset.checked_add(span.offset).ok_or("invalid span offset")?;
            let destination = out.get_mut(start..).and_then(|data| data.get_mut(..span.original.len()))
                .ok_or("patch span exceeds stock TPU")?;
            if destination != span.original {
                return Err(format!("stock TPU drifted at block offset {:#X}", span.offset));
            }
            if span.patched.len() != destination.len() {
                return Err("patch span changes size".into());
            }
            destination.copy_from_slice(&span.patched);
        }
        if let Some(patch) = &self.relocations {
            if version != TpuVersion::Tp70 {
                return Err("relocation windows require a TP 7.x unit".into());
            }
            rewrite_relocations(&mut out, version, self.block, patch)?;
        }
        read_tpu(&out, version).map_err(|error| error.to_string())?;
        Ok(out)
    }
}

fn word(out: &mut [u8], at: usize, value: usize) -> Result<(), String> {
    let bytes = u16::try_from(value).map_err(|_| "patch word exceeds 16 bits")?.to_le_bytes();
    out.get_mut(at..).and_then(|data| data.get_mut(..bytes.len()))
        .ok_or("patch word exceeds stock TPU")?.copy_from_slice(&bytes);
    Ok(())
}

fn rewrite_relocations(
    out: &mut Vec<u8>, version: TpuVersion, block_index: usize, patch: &PatchRelocations,
) -> Result<(), String> {
    let unit = read_tpu(out, version).map_err(|error| error.to_string())?;
    let blocks = &unit.code.blocks;
    let block = blocks.get(block_index).ok_or("patch block does not exist")?;
    let mut relocs = block.relocs.clone();
    let start = unit.layout.code_start as usize + blocks[..block_index].iter().map(|b| b.size as usize).sum::<usize>();
    let code = out.get_mut(start..).and_then(|data| data.get_mut(..block.size as usize))
        .ok_or("patch block exceeds stock TPU")?;
    let window = code.get_mut(patch.start..patch.end).ok_or("reloc window exceeds patch block")?;
    if window.len() != patch.code.len() {
        return Err("relocs code does not fill its window".into());
    }
    window.copy_from_slice(&patch.code);
    relocs.retain(|reloc| !(patch.start..patch.end).contains(&(reloc.offset as usize)));
    for (reloc, placeholder) in &patch.entries {
        let at = reloc.offset as usize;
        if !(patch.start..patch.end).contains(&at) {
            return Err(format!("relocation {at:#X} outside its window"));
        }
        if code.get(at..at + 2) != Some(&placeholder.to_le_bytes()) {
            return Err(format!("relocation {at:#X} placeholder disagrees"));
        }
        relocs.push(reloc.clone());
    }
    relocs.sort_by_key(|reloc| reloc.offset);
    let mut area = Vec::new();
    for (idx, block) in blocks.iter().enumerate() {
        let entries = if idx == block_index { &relocs } else { &block.relocs };
        for reloc in entries {
            area.push(u8::try_from(reloc.unit_num).map_err(|_| "invalid relocation unit")?);
            area.push(u8::try_from(reloc.rtype).map_err(|_| "invalid relocation type")?);
            for part in [reloc.rblock, reloc.roffset, reloc.offset] {
                area.extend(u16::try_from(part).map_err(|_| "invalid relocation word")?.to_le_bytes());
            }
        }
        let count_offset = unit.layout.header["code_blocks"] as usize + 8 * idx + 4;
        word(out, count_offset, 8 * entries.len())?;
    }
    let size_field = version.fields().iter().position(|&name| name == "reloc_size").unwrap();
    word(out, 4 + 2 * size_field, area.len())?;
    area.resize(area.len().next_multiple_of(16), 0);
    let start = unit.layout.reloc_start as usize;
    let end = start + (unit.layout.header["reloc_size"] as usize).next_multiple_of(16);
    if end > out.len() {
        return Err("relocation area exceeds stock TPU".into());
    }
    out.splice(start..end, area);
    Ok(())
}
