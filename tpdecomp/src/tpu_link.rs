//! Code packing, imported data layout, and TPU fixups for forged links.

use std::collections::{BTreeMap, BTreeSet};

use indexmap::IndexMap;

use crate::tpu_layout::{Block, Entry};

pub struct FixupOwner<'a> {
    pub name: &'a str,
    pub paragraph: i64,
    pub blocks: &'a [Block],
    pub entries: &'a [Entry],
    pub units: &'a IndexMap<i64, String>,
    pub packed: &'a IndexMap<i64, i64>,
    pub var_sizes: &'a [i64],
    pub var_bases: &'a [i64],
}

pub struct CodeTarget {
    pub paragraph: i64,
    pub entries: IndexMap<i64, i64>,
    pub direct_offsets: bool,
}

#[derive(Default)]
pub struct FixupResult {
    pub exe_relocs: Vec<(i64, i64)>,
    pub data_symbols: IndexMap<i64, i64>,
    pub declined_calls: IndexMap<i64, i64>,
}

#[derive(Debug)]
pub enum FixupError {
    MissingBlock(i64),
    WordOutOfRange,
}

#[derive(Default)]
pub struct PackedCode {
    pub bytes: Vec<u8>,
    pub blocks: IndexMap<i64, i64>,
    pub entries: IndexMap<i64, i64>,
}

fn packed_entries(
    blocks: &[Block], entries: &[Entry], packed: &IndexMap<i64, i64>,
) -> Result<IndexMap<i64, i64>, FixupError> {
    let mut result = IndexMap::new();
    for entry in entries {
        let Some(block) = entry.block else { continue };
        let Some(&base) = packed.get(&block) else { continue };
        let block = blocks.get(block as usize).ok_or(FixupError::MissingBlock(block))?;
        if entry.offset <= block.code.len() as i64 {
            result.insert(entry.index, base + entry.offset);
        }
    }
    Ok(result)
}

/// Pack code blocks and map each valid unit entry to its packed offset.
pub fn pack_code(blocks: &[Block], entries: &[Entry]) -> Result<PackedCode, FixupError> {
    let mut packed = PackedCode::default();
    for block in blocks {
        packed.blocks.insert(block.index, packed.bytes.len() as i64);
        packed.bytes.extend_from_slice(&block.code);
    }
    packed.entries = packed_entries(blocks, entries, &packed.blocks)?;
    Ok(packed)
}

/// Imported code segments named by far fixups, in first-reference order.
pub fn code_imports(
    owner: &str, blocks: &[Block], units: &IndexMap<i64, String>,
) -> IndexMap<String, String> {
    let owner = owner.to_lowercase();
    let mut imports = IndexMap::new();
    for reloc in blocks.iter().flat_map(|block| &block.relocs) {
        if (reloc.rtype >> 4) & 3 != 3 || reloc.rtype >> 6 != 0 {
            continue;
        }
        if let Some(unit) = units.get(&reloc.unit_num) {
            let key = unit.to_lowercase();
            if key != owner && key != "system" {
                imports.entry(key).or_insert_with(|| unit.clone());
            }
        }
    }
    imports
}

type ImportedBlock = (String, i64);

pub struct ImportedVars {
    pub bases: BTreeMap<ImportedBlock, i64>,
    pub offsets: BTreeMap<ImportedBlock, BTreeSet<i64>>,
}

/// Allocate one synthetic DS base for each referenced external variable block.
pub fn allocate_imported_vars(
    owner: &str,
    blocks: &[Block],
    units: &IndexMap<i64, String>,
    sizes: &IndexMap<String, Vec<i64>>,
    system_sizes: &[i64],
    start: i64,
) -> Option<ImportedVars> {
    let owner = owner.to_lowercase();
    let mut offsets = BTreeMap::<ImportedBlock, BTreeSet<i64>>::new();
    for reloc in blocks.iter().flat_map(|block| &block.relocs) {
        if (reloc.rtype >> 4) & 3 != 1 || !matches!(reloc.rtype >> 6, 2 | 3)
            || reloc.rblock % 8 != 0
        {
            continue;
        }
        if let Some(unit) = units.get(&reloc.unit_num) {
            let key = unit.to_lowercase();
            if key != owner {
                offsets.entry((key, reloc.rblock / 8)).or_default().insert(reloc.roffset);
            }
        }
    }
    let mut bases = BTreeMap::new();
    let mut cursor = start;
    for ((name, index), referenced) in &offsets {
        let block = *index as usize;
        let declared = sizes.get(name).and_then(|blocks| blocks.get(block))
            .or_else(|| if name == "system" { system_sizes.get(block) } else { None })
            .copied().unwrap_or(0);
        let needed = referenced.last()?.checked_add(1)?;
        let next = cursor.checked_add(declared.max(needed))?;
        if next > 0x10000 {
            return None;
        }
        bases.insert((name.clone(), *index), cursor);
        cursor = next;
    }
    Some(ImportedVars { bases, offsets })
}

fn put_word(code: &mut [u8], position: usize, value: i64) -> Result<(), FixupError> {
    let word = u16::try_from(value).map_err(|_| FixupError::WordOutOfRange)?;
    code[position..position + 2].copy_from_slice(&word.to_le_bytes());
    Ok(())
}

/// Apply TP 7.0 fixups, leaving unresolved references in their on-disk form.
pub fn patch_fixups(
    owner: FixupOwner<'_>,
    code: &mut [u8],
    targets: &IndexMap<String, CodeTarget>,
    imports: Option<&IndexMap<(String, i64), i64>>,
) -> Result<FixupResult, FixupError> {
    let name = owner.name.to_lowercase();
    let own_entries = packed_entries(owner.blocks, owner.entries, owner.packed)?;
    let mut result = FixupResult::default();
    for block in owner.blocks {
        let base = *owner.packed.get(&block.index).ok_or(FixupError::MissingBlock(block.index))?;
        for reloc in &block.relocs {
            let (reference, target) = ((reloc.rtype >> 4) & 3, reloc.rtype >> 6);
            if reloc.rblock % 8 != 0 {
                continue;
            }
            let site = base + reloc.offset;
            let width = if (reference, target) == (3, 0) { 4 } else { 2 };
            if site < 0 || site + width > code.len() as i64 {
                continue;
            }
            let position = site as usize;
            let index = reloc.rblock / 8;
            if (reference, target) == (1, 1) {
                if let Some(&base) = owner.packed.get(&index) {
                    let source = owner.blocks.get(index as usize)
                        .ok_or(FixupError::MissingBlock(index))?;
                    if reloc.roffset < source.code.len() as i64 {
                        put_word(code, position, (base + reloc.roffset) & 0xFFFF)?;
                    }
                }
                continue;
            }
            let Some(unit) = owner.units.get(&reloc.unit_num) else { continue };
            let unit = unit.to_lowercase();
            match (reference, target) {
                (3, 0) => {
                    let Some(target) = targets.get(&unit) else { continue };
                    let offset = target.entries.get(&index).copied()
                        .or_else(|| target.direct_offsets.then_some(index));
                    if let Some(offset) = offset {
                        put_word(code, position, (offset + reloc.roffset) & 0xFFFF)?;
                        put_word(code, position + 2, target.paragraph)?;
                        result.exe_relocs.push((owner.paragraph, site + 2));
                    }
                }
                (1, 2 | 3) => {
                    let address = if unit == name {
                        owner.var_bases.get(index as usize).copied()
                            .zip(owner.var_sizes.get(index as usize).copied())
                            .filter(|&(_, size)| reloc.roffset < size)
                            .map(|(base, _)| base + reloc.roffset)
                    } else {
                        imports.and_then(|bases| bases.get(&(unit, index)).copied())
                            .map(|base| base + reloc.roffset).filter(|&addr| addr <= 0xFFFF)
                    };
                    if let Some(address) = address {
                        put_word(code, position, address)?;
                        result.data_symbols.insert(site, address);
                    }
                }
                (0, 0) if unit == name => {
                    if let Some(&offset) = own_entries.get(&index) {
                        let target = offset + reloc.roffset;
                        let displacement = target - site - 2;
                        if let Ok(displacement) = i16::try_from(displacement) {
                            code[position..position + 2].copy_from_slice(&displacement.to_le_bytes());
                        } else {
                            result.declined_calls.insert(site - 1, target & 0xFFFF);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(result)
}
