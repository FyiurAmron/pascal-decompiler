//! Native stock System block placement, retention and coverage.
use indexmap::IndexMap;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyString};
use regex::Regex;
use std::sync::LazyLock;

use crate::mz::{parse_mz, Mz};
use crate::stockunits::mask_positions;
use crate::tpu::{parse_tpu, Block, Tpu};

fn aligned(size: usize) -> usize {
    (size + 15) & !15
}

fn placements(unit: &Tpu, segment: &[u8]) -> Option<IndexMap<i64, usize>> {
    let mut placed = IndexMap::new();
    let mut cursor = 0;
    for block in &unit.blocks {
        let size = usize::try_from(block.size).ok()?;
        let end = cursor + size;
        if size == 0 || end > segment.len() {
            continue;
        }
        let records: Vec<_> = block.relocs.iter().map(|r| (r.offset, r.rtype)).collect();
        let mask = mask_positions(&block.code, &records);
        if block.code.iter().zip(&segment[cursor..]).enumerate().all(
            |(pos, (value, reference))| value == reference || mask.contains(&(pos as i64)),
        ) {
            placed.insert(block.index, cursor);
            cursor = end;
        }
    }
    (placed.contains_key(&0) && aligned(cursor) == segment.len()
        && segment[cursor..].iter().all(|&byte| byte == 0)).then_some(placed)
}

#[pyfunction]
fn stock_placements(unit: PyRef<'_, Tpu>, segment: &[u8]) -> Option<IndexMap<i64, usize>> {
    placements(&unit, segment)
}

fn word(py: Python<'_>, value: i64) -> PyResult<[u8; 2]> {
    u16::try_from(value).map(u16::to_le_bytes).map_err(|_| {
        crate::tpu::struct_error(py, "ushort format requires 0 <= number <= 65535".into())
    })
}

fn write_words(py: Python<'_>, out: &mut [u8], at: i64, values: &[i64]) -> PyResult<()> {
    let bytes: Vec<_> = values.iter()
        .map(|&value| word(py, value))
        .collect::<PyResult<_>>()?;
    let start = crate::tpu::unpack_at(py, out, at, bytes.len() * 2)?;
    for (index, value) in bytes.iter().enumerate() {
        let at = start + index * 2;
        out[at..at + 2].copy_from_slice(value);
    }
    Ok(())
}

#[pyfunction]
fn coalesce_startup<'py>(
    py: Python<'py>,
    blob: &[u8],
    selected: &Bound<'_, PyAny>,
) -> PyResult<Bound<'py, PyBytes>> {
    let unit = parse_tpu(py, blob)?;
    if unit.version != "7.0" || !selected.contains(0)? {
        return Err(PyValueError::new_err(
            "System coalescing requires a TP 7.x startup block",
        ));
    }
    let mut kept: Vec<&Block> = Vec::new();
    let mut offsets = IndexMap::new();
    let mut size = 0;
    for block in &unit.blocks {
        if selected.contains(block.index)? {
            kept.push(block);
            offsets.insert(block.index, size);
            size += block.size;
        }
    }

    let hdr = &unit.hdr;
    let mut out = blob.to_vec();
    for entry in &unit.entries {
        if let Some(start) = entry.block.and_then(|index| offsets.get(&index)) {
            write_words(py, &mut out, hdr["entry_pts"] + 8 * entry.index + 4,
                        &[0, start + entry.offset])?;
        }
    }
    let mut code = Vec::new();
    let mut relocs = Vec::new();
    for block in &unit.blocks {
        let single = [block];
        let members: &[&Block] = if block.index == 0 {
            &kept
        } else if selected.contains(block.index)? {
            &[]
        } else {
            &single
        };
        let start = relocs.len();
        for member in members {
            code.extend_from_slice(&member.code);
            for reloc in &member.relocs {
                let (mut target, mut offset) = (reloc.rblock, reloc.roffset);
                if reloc.rtype == 0x50 && reloc.unit_num == 0 && target % 8 == 0 {
                    // A CS constant relocation addresses a code block, not an entry.
                    if let Some(base) = offsets.get(&(target / 8)) {
                        offset += base;
                        target = 0;
                    }
                }
                relocs.push(reloc.unit_num as u8);
                relocs.push(reloc.rtype as u8);
                for value in [target, offset,
                              reloc.offset + offsets.get(&member.index).copied().unwrap_or(0)] {
                    relocs.extend(word(py, value)?);
                }
            }
        }
        write_words(py, &mut out, hdr["code_blocks"] + block.index * 8 + 2,
                    &[members.iter().map(|b| b.size).sum(), (relocs.len() - start) as i64])?;
    }
    let start = aligned(hdr["sym_size"] as usize);
    let code_size = hdr["code_size"] as usize;
    let reloc_start = start + aligned(code_size) + aligned(hdr["const_size"] as usize);
    // Apply from the back so a shorter section doesn't shift an earlier offset.
    let reloc_lo = reloc_start.min(out.len());
    let reloc_hi = (reloc_start + hdr["reloc_size"] as usize).min(out.len());
    out.splice(reloc_lo..reloc_hi, relocs);
    let code_lo = start.min(out.len());
    let code_hi = (start + code_size).min(out.len());
    out.splice(code_lo..code_hi, code);
    Ok(PyBytes::new(py, &out))
}

fn segment(mz: &Mz, paragraph: i64) -> Option<&[u8]> {
    let (_, end) = mz.relocation_segment_ranges().into_iter()
        .find(|&(start, _)| start == paragraph)?;
    let start = usize::try_from(paragraph).ok()? * 16;
    let end = (end as usize * 16).min(mz.image.len());
    mz.image.get(start..end)
}

fn stock_system(py: Python<'_>, library: &[u8]) -> PyResult<Option<(Vec<u8>, Tpu)>> {
    let units = py.import("tpdecomp.system_layout")?.getattr("extract_tpl_units")?
        .call1((PyBytes::new(py, library),))?;
    for item in units.try_iter()? {
        let (name, _, blob): (String, i64, Bound<'_, PyBytes>) = item?.extract()?;
        if name.to_lowercase() == "system" {
            return Ok(Some((blob.as_bytes().to_vec(), parse_tpu(py, blob.as_bytes())?)));
        }
    }
    Ok(None)
}

#[pyfunction]
fn stock_coverage<'py>(
    py: Python<'py>,
    data: &[u8],
    stock_exe: &[u8],
    original_para: i64,
    stock_para: i64,
    library: &[u8],
) -> PyResult<Option<Bound<'py, PyDict>>> {
    let Some((_, unit)) = stock_system(py, library)? else { return Ok(None) };
    let original = parse_mz(py, data)?;
    let linked = parse_mz(py, stock_exe)?;
    let required = segment(&original, original_para).and_then(|bytes| placements(&unit, bytes));
    let kept = segment(&linked, stock_para).and_then(|bytes| placements(&unit, bytes));
    let (Some(required), Some(kept)) = (required, kept) else { return Ok(None) };
    let mut missing: Vec<_> = required.keys().copied()
        .filter(|index| !kept.contains_key(index)).collect();
    missing.sort_unstable();
    let mut calls = 0;
    let mut unavailable = 0;
    for site in original.reloc_linear() {
        if site < 3 || site >= original_para * 16
            || original.image[site as usize - 3] != 0x9a
            || i64::from(original.word(py, site)?) != original_para
        {
            continue;
        }
        let target = usize::from(original.word(py, site - 2)?);
        for (&index, &offset) in &required {
            if (offset..offset + unit.blocks[index as usize].size as usize).contains(&target) {
                calls += 1;
                unavailable += usize::from(missing.binary_search(&index).is_ok());
                break;
            }
        }
    }
    let result = PyDict::new(py);
    result.set_item("kept", required.len() - missing.len())?;
    result.set_item("required", required.len())?;
    result.set_item("missing", missing)?;
    result.set_item("calls", calls)?;
    result.set_item("calls_to_missing", unavailable)?;
    result.set_item("byte_perfect", stock_exe == data)?;
    Ok(Some(result))
}

static FILLER: LazyLock<Regex> = LazyLock::new(|| Regex::new(
    r"(?m)^  (?:F[0-9A-F]{4}: (?:Integer|Word|array\[0\.\.(\d+)\] of Byte); \{ unreferenced gap at ds:([0-9A-F]+)h \}|P0050: Word; \{ pads TPC's ds:0050h base to ds:0052h [^\n]*\})\n",
).unwrap());
static DS_BYTE: LazyLock<Regex> = LazyLock::new(|| Regex::new(
    r"(?m)^ +(?:mov|cmp) [^\n]*\bbyte ptr \[([0-9A-F]+)h\]",
).unwrap());
static EMPTY_VAR: LazyLock<Regex> = LazyLock::new(|| Regex::new(
    r"\nvar\n(?:  \{[^}]*\}\n)?(\{\$S-\})",
).unwrap());
static PROGRAM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^(program [^;\n]+;)$").unwrap());
static ALIAS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\ATPD[0-9A-F]{4}\z").unwrap());

#[pyfunction]
fn restore_prefix<'py>(
    files: &Bound<'py, PyDict>,
    main_file: &str,
    prefix: &[u8],
    stack: i64,
) -> PyResult<Option<Bound<'py, PyDict>>> {
    if prefix.len() <= 2 || prefix[..2] != [0, 0] {
        return Ok(None);
    }
    let result = files.copy()?;
    let mut covered = vec![false; prefix.len()];
    let mut owner = None;
    for (filename, content) in files.iter() {
        let name: String = filename.extract()?;
        let Ok(content) = content.cast::<PyString>() else { continue };
        if !name.ends_with(".PAS") {
            continue;
        }
        let mut text = content.to_str()?.to_owned();
        let remove: Vec<_> = FILLER.captures_iter(&text).filter_map(|capture| {
            let offset = capture.get(2).map_or(Some(0x50), |value| {
                usize::from_str_radix(value.as_str(), 16).ok()
            })?;
            let size = capture.get(1).map_or(Some(2), |value| {
                value.as_str().parse::<usize>().ok()?.checked_add(1)
            })?;
            let end = offset.checked_add(size)?;
            if (0x50..end).contains(&offset) && end <= prefix.len() + 0x50 {
                covered[offset - 0x50..end - 0x50].fill(true);
                return Some(capture[0].to_owned());
            }
            None
        }).collect();
        if remove.is_empty() {
            continue;
        }
        for line in remove {
            text = text.replacen(&line, "", 1);
        }
        if text.contains("\nvar\n") {
            for capture in DS_BYTE.captures_iter(&text) {
                let value = capture.get(1).unwrap();
                let offset = usize::from_str_radix(value.as_str(), 16).unwrap_or(usize::MAX);
                if (2..prefix.len()).contains(&offset) {
                    owner = Some((name.clone(), value.range(), offset));
                    break;
                }
            }
        }
        result.set_item(filename, text)?;
    }
    let Some((filename, at, offset)) = owner else { return Ok(None) };
    if !covered.iter().all(|&byte| byte) {
        return Ok(None);
    }
    let mut text: String = result.get_item(&filename)?.unwrap().extract()?;
    text.replace_range(at, &format!("LinkedDataPrefix + 0{:X}", offset - 2));
    let payload = &prefix[2..];
    let lines: Vec<_> = payload.chunks(16).map(|row| {
        let values: Vec<_> = row.iter().map(|value| format!("${value:02X}")).collect();
        format!("    {}", values.join(", "))
    }).collect();
    let declaration = format!("\nconst\n  LinkedDataPrefix: array[0..{}] of Byte = (\n{});\nvar\n",
                              payload.len() - 1, lines.join(",\n"));
    result.set_item(filename, text.replacen("\nvar\n", &declaration, 1))?;
    let main: String = result.get_item(main_file)?
        .ok_or_else(|| pyo3::exceptions::PyKeyError::new_err(main_file.to_owned()))?.extract()?;
    let main = EMPTY_VAR.replace(&main, "\n${1}");
    let main = if stack != 16384 && (1024..=65520).contains(&stack) {
        PROGRAM.replace(&main, format!("${{1}}\n{{$$M {stack},0,655360}}")).into_owned()
    } else {
        main.into_owned()
    };
    result.set_item(main_file, main)?;
    Ok(Some(result))
}

#[pyfunction]
fn recovered_bundle<'py>(
    py: Python<'py>,
    data: &[u8],
    files: &Bound<'py, PyDict>,
    main_file: &str,
    alias: &str,
    library: &[u8],
) -> PyResult<Option<Bound<'py, PyDict>>> {
    if !ALIAS.is_match(alias) || files.contains("SYSTEM.TPU")? {
        return Ok(None);
    }
    let paragraph = i64::from_str_radix(&alias[3..], 16).unwrap();
    let mz = parse_mz(py, data)?;
    let Some(code) = segment(&mz, paragraph) else { return Ok(None) };
    let Some((stock, unit)) = stock_system(py, library)? else { return Ok(None) };
    let Some(placed) = placements(&unit, code) else { return Ok(None) };
    let mut const_base = None;
    for (&index, &offset) in &placed {
        for reloc in &unit.blocks[index as usize].relocs {
            if reloc.rtype == 0xd0 && reloc.unit_num == 0 && reloc.rblock == 0 {
                let addr = crate::tpu::unpack_at(py, code, offset as i64 + reloc.offset, 2)?;
                let base = i64::from(u16::from_le_bytes([code[addr], code[addr + 1]])) - reloc.roffset;
                if const_base.replace(base).is_some_and(|previous| previous != base) {
                    return Ok(None);
                }
            }
        }
    }
    let Some(base) = const_base.filter(|&base| base > 2) else { return Ok(None) };
    let end = paragraph as usize * 16 + code.len();
    let data_segment = &mz.image[end..];
    let Some(block) = unit.const_blocks.first() else { return Ok(None) };
    let base = base as usize;
    if base >= data_segment.len() || !data_segment[base..].starts_with(&block.data)
        || mz.reloc_linear().iter().any(|&site| (end as i64..(end + base) as i64).contains(&site))
    {
        return Ok(None);
    }
    let Some(result) = restore_prefix(files, main_file, &data_segment[..base], mz.sp)?
        else { return Ok(None) };
    let ledger = py.import("tpdecomp.ledger")?;
    let link_file: String = ledger.getattr("SYSTEM_LINK_FILE")?.extract()?;
    let link_note: String = ledger.getattr("SYSTEM_LINK_NOTE")?.extract()?;
    let alias_note: String = ledger.getattr("_SYSTEM_ALIAS")?.extract()?;
    let stem = link_file.strip_suffix(".PAS").unwrap();
    for (name, _) in result.iter() {
        let name: String = name.extract()?;
        if name.split('.').next().unwrap().to_uppercase() == stem {
            return Ok(None);
        }
    }
    let wrapfile = format!("{alias}.PAS");
    let objfile = format!("{alias}.OBJ");
    let wrapper: String = result.get_item(&wrapfile)?
        .ok_or_else(|| pyo3::exceptions::PyKeyError::new_err(wrapfile.clone()))?.extract()?;
    let object = result.get_item(&objfile)?
        .ok_or_else(|| pyo3::exceptions::PyKeyError::new_err(objfile.clone()))?;
    result.del_item(wrapfile)?;
    result.del_item(objfile)?;
    result.set_item(format!("{stem}.OBJ"), object)?;
    result.set_item(&link_file, wrapper.replace(&format!("{{ {alias_note} }}"),
                    &format!("{link_note}\n{{ original paragraph {paragraph:04X}h }}")))?;
    let unit_name = Regex::new(&format!(r"\b{alias}\b")).unwrap();
    for (filename, text) in result.copy()?.iter() {
        let name: String = filename.extract()?;
        if name.ends_with(".PAS") {
            if let Ok(text) = text.cast::<PyString>() {
                result.set_item(filename, unit_name.replace_all(text.to_str()?, stem).as_ref())?;
            }
        }
    }
    let selected = PyDict::new(py);
    for index in placed.keys() {
        selected.set_item(index, ())?;
    }
    result.set_item("SYSTEM.TPU", coalesce_startup(py, &stock, selected.as_any())?)?;
    Ok(Some(result))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(stock_placements, m)?)?;
    m.add_function(wrap_pyfunction!(coalesce_startup, m)?)?;
    m.add_function(wrap_pyfunction!(stock_coverage, m)?)?;
    m.add_function(wrap_pyfunction!(restore_prefix, m)?)?;
    m.add_function(wrap_pyfunction!(recovered_bundle, m)?)?;
    Ok(())
}
