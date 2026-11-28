//! Raw interface signatures and agreement across bundled TPU providers.

use std::collections::{HashMap, HashSet};
use std::path::Path;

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
    let mut files = Vec::new();
    for (provider, build) in crate::toolchain::stock_roots_at(root) {
        files.extend(crate::toolchain::STOCK_FILENAMES.into_iter().map(|name| {
            let path = provider.join(name);
            let source = path.strip_prefix(root).unwrap_or(&path).to_string_lossy().into_owned();
            (source, path, build)
        }));
    }
    files.sort_by(|left, right| left.0.cmp(&right.0));
    let mut candidates: HashMap<_, Option<SigMirror>> = HashMap::new();
    for (source, path, build) in files {
        let Ok(data) = std::fs::read(path) else { continue };
        let Ok(images) = split_library(&data) else { continue };
        for image in images.into_iter().filter(|image| units.contains(&image.name)) {
            let Some(version) = TpuVersion::from_magic(image.bytes) else { continue };
            let Ok(unit) = read_tpu(image.bytes, version) else { continue };
            for sig in extract_signatures(image.bytes, &unit, version, build, &source) {
                let key = (sig.unit.clone(), sig.name.clone());
                match candidates.entry(key).or_insert_with(|| Some(sig.clone())) {
                    Some(first) if first.nargs == sig.nargs && first.params == sig.params
                        && first.result_tag == sig.result_tag && first.arg_bytes == sig.arg_bytes => {}
                    value => *value = None,
                }
            }
        }
    }
    candidates.into_iter().filter_map(|(key, value)| value.map(|value| (key, value))).collect()
}
