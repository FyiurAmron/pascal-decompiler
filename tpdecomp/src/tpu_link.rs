//! Code packing, imported data layout, and TPU fixups for forged links.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

use indexmap::IndexMap;

use crate::tpu_layout::{Block, DataBlock, Entry, ParsedTpu, ProcSym, VarSym};

pub struct ForgedUnit {
    pub image: Vec<u8>,
    pub unit_paragraph: i64,
    pub system_paragraph: i64,
    pub data_paragraph: i64,
    pub entries: IndexMap<i64, String>,
    pub pseudo_entries: IndexMap<i64, IndexMap<i64, String>>,
    pub segment_names: IndexMap<i64, String>,
    pub variables: ForgedVariables,
    pub data_symbols: IndexMap<i64, i64>,
    pub declined_calls: IndexMap<i64, i64>,
}

/// Forge a TP 7.0 unit using the built-in declaration tags and address range.
pub fn forge_default(
    root: &Path, unit: &ParsedTpu, siblings: &IndexMap<String, ParsedTpu>,
) -> Result<Option<ForgedUnit>, FixupError> {
    let tags = [
        (0x02, "shortint"), (0x16, "byte"), (0x72, "byte"), (0xCE, "byte"),
        (0x2A, "integer"), (0x3E, "word"), (0x52, "longint"), (0xAE, "pointer"),
        (0x8A, "file"), (0x96, "text"),
    ].into_iter().map(|(tag, kind)| (tag, kind.to_owned())).collect();
    let views = siblings.iter().map(|(name, unit)| {
        (name.to_lowercase(), ForgeUnit::from(unit))
    }).collect();
    forge_unit(root, &ForgeUnit::from(unit), &views, crate::artifact::TP70_EXE_SIGNATURE, 0xF000, &tags)
}

/// Build the synthetic EXE and its reconstruction metadata for a TP 7.0 unit.
pub fn forge_unit(
    root: &Path, unit: &ForgeUnit<'_>, siblings: &IndexMap<String, ForgeUnit<'_>>,
    signature: &[u8], fake_start: i64, tags: &HashMap<i64, String>,
) -> Result<Option<ForgedUnit>, FixupError> {
    use crate::exe::{finish_forged_exe, prepare_forged_image, ForgeAddresses};

    let Some(ForgeEntryPoints { code: own, names: entries, init, first }) =
        prepare_entry_points(unit)?
    else {
        return Ok(None);
    };
    let load = |name: &str| -> Result<_, FixupError> {
        let parsed = crate::toolchain::find_stock_tpu_at(root, name).map(|(_, parsed)| parsed);
        let code = parsed.as_ref().map(|unit| ForgeUnit::from(unit).pack())
            .transpose()?.unwrap_or_default();
        Ok((parsed, code))
    };
    let mut wanted = code_imports(unit.data.name, unit.blocks, unit.dependencies);
    wanted.sort_keys();
    let mut stock = IndexMap::new();
    for (key, name) in &wanted {
        stock.insert(key.clone(), load(name)?);
    }
    let (system, system_code) = load("System")?;
    let system = system.as_ref().map(ForgeUnit::from);
    let stock_bytes = stock.iter()
        .map(|(name, (_, code))| (name.clone(), code.bytes.clone())).collect();
    let var_size: i64 = unit.variable_sizes().into_iter().sum();
    let word_error = |_| FixupError::WordOutOfRange;
    let mut layout = prepare_forged_image(
        init.is_some(), &own.bytes, &system_code.bytes, &stock_bytes,
        usize::try_from(var_size).map_err(word_error)?, signature,
    ).map_err(|_| FixupError::WordOutOfRange)?;
    let sibling_sizes = siblings.iter()
        .map(|(name, unit)| (name.clone(), unit.variable_sizes())).collect();
    let system_sizes = system.as_ref().map(ForgeUnit::variable_sizes).unwrap_or_default();
    let Some(imports) = allocate_imported_vars(
        unit.data.name, unit.blocks, unit.dependencies, &sibling_sizes, &system_sizes, fake_start,
    ) else {
        return Ok(None);
    };
    let fake_bases = imports.bases.iter().map(|(key, &base)| (key.clone(), base)).collect();
    let target = |paragraph, code: &PackedCode, direct_offsets| {
        CodeTarget { paragraph, entries: code.entries.clone(), direct_offsets }
    };
    let mut targets = IndexMap::new();
    targets.insert("system".to_owned(), target(
        layout.system_paragraph, &system_code, system_code.bytes.is_empty(),
    ));
    targets.insert(unit.data.name.to_lowercase(), target(layout.unit_paragraph, &own, false));
    for (key, (_, code)) in &stock {
        targets.insert(key.clone(), target(
            layout.import_paragraphs[key], code, code.bytes.is_empty(),
        ));
    }
    let system_target = &targets["system"];
    let sys_off = |entry| system_target.entries.get(&entry).copied()
        .or_else(|| system_target.direct_offsets.then_some(entry));
    let Some(check) = sys_off(2) else { return Ok(None) };
    let mut relocs = Vec::new();
    let mut patch = |unit: &ForgeUnit<'_>, name, code: &PackedCode, paragraph, imports| {
        let (mut fixed, bases) =
            unit.patch_segment(name, code, paragraph, &mut layout.image, &targets, imports)?;
        relocs.append(&mut fixed.exe_relocs);
        Ok::<_, FixupError>((fixed, bases))
    };
    let (fixed, bases) = patch(unit, unit.data.name, &own, layout.unit_paragraph, Some(&fake_bases))?;
    if let Some(system) = &system {
        if !system_code.bytes.is_empty() {
            patch(system, "System", &system_code, layout.system_paragraph, None)?;
        }
    }
    for (key, (parsed, code)) in &stock {
        if let Some(parsed) = parsed {
            if !code.bytes.is_empty() {
                patch(&ForgeUnit::from(parsed), &wanted[key], code, layout.import_paragraphs[key], None)?;
            }
        }
    }
    let image = finish_forged_exe(layout.image, relocs, ForgeAddresses {
        unit_paragraph: layout.unit_paragraph, system_paragraph: layout.system_paragraph,
        data_paragraph: layout.data_paragraph, variable_size: var_size, data_size: layout.data_size,
        unit_init: init, unit_proc: first, system_init: sys_off(0).unwrap_or(check),
        system_check: check, system_halt: sys_off(1).unwrap_or(check),
    }).map_err(|_| FixupError::WordOutOfRange)?;
    let public = system.as_ref().map(|unit| {
        unit.publics.iter().filter(|&(&offset, _)| offset < system_code.bytes.len() as i64)
            .map(|(&offset, name)| (offset, name.clone())).collect()
    }).unwrap_or_default();
    let mut pseudo_entries = IndexMap::from([(layout.system_paragraph, public)]);
    let mut segment_names = IndexMap::from([
        (layout.unit_paragraph, unit.data.name.to_owned()),
        (layout.system_paragraph, "System".to_owned()),
    ]);
    for (key, (parsed, code)) in stock {
        let paragraph = layout.import_paragraphs[&key];
        segment_names.insert(paragraph, wanted[&key].clone());
        let names = if let Some(parsed) = parsed {
            parsed.code_symbols.procs.into_iter().filter_map(|proc| {
                Some((*code.entries.get(&proc.entry)?, proc.name))
            }).collect()
        } else {
            siblings.get(&key).map(|unit| {
                unit.procedures.iter().map(|proc| (proc.entry, proc.name.clone())).collect()
            }).unwrap_or_default()
        };
        pseudo_entries.insert(paragraph, names);
    }
    let sibling_data = siblings.iter().map(|(name, unit)| (name.clone(), unit.data)).collect();
    let offsets = imports.offsets.into_iter()
        .map(|(key, offsets)| (key, offsets.into_iter().collect())).collect();
    let variables = model_variables(unit.data.symbols, &bases, &sibling_data, imports.bases, &offsets, tags);
    Ok(Some(ForgedUnit {
        image, unit_paragraph: layout.unit_paragraph, system_paragraph: layout.system_paragraph,
        data_paragraph: layout.data_paragraph,
        entries, pseudo_entries, segment_names, variables,
        data_symbols: fixed.data_symbols, declined_calls: fixed.declined_calls,
    }))
}

#[derive(Clone, Copy)]
pub struct VariableUnit<'a> {
    pub name: &'a str,
    pub blocks: &'a [DataBlock],
    pub symbols: &'a [VarSym],
}

pub struct ForgeUnit<'a> {
    pub data: VariableUnit<'a>,
    pub blocks: &'a [Block],
    pub entries: &'a [Entry],
    pub dependencies: &'a IndexMap<i64, String>,
    pub procedures: &'a [ProcSym],
    pub publics: &'a IndexMap<i64, String>,
}

impl<'a> From<&'a ParsedTpu> for ForgeUnit<'a> {
    fn from(unit: &'a ParsedTpu) -> Self {
        Self {
            data: VariableUnit {
                name: &unit.code.name,
                blocks: &unit.data_symbols.var_blocks,
                symbols: &unit.data_symbols.variables,
            },
            blocks: &unit.code.blocks,
            entries: &unit.code.entries,
            dependencies: &unit.code.units,
            procedures: &unit.code_symbols.procs,
            publics: &unit.code_symbols.public_offsets,
        }
    }
}

impl ForgeUnit<'_> {
    pub fn pack(&self) -> Result<PackedCode, FixupError> {
        pack_code(self.blocks, self.entries)
    }

    pub fn variable_sizes(&self) -> Vec<i64> {
        self.data.blocks.iter().map(|block| block.size).collect()
    }

    /// Apply a unit's fixups and return the DS bases used for its model.
    pub fn patch_segment(
        &self,
        name: &str,
        code: &PackedCode,
        paragraph: i64,
        image: &mut [u8],
        targets: &IndexMap<String, CodeTarget>,
        imports: Option<&IndexMap<(String, i64), i64>>,
    ) -> Result<(FixupResult, Vec<i64>), FixupError> {
        let sizes = self.variable_sizes();
        let bases: Vec<_> = sizes.iter().scan(0, |next, &size| {
            let base = *next;
            *next += size;
            Some(base)
        }).collect();
        let start = usize::try_from(paragraph).ok().and_then(|value| value.checked_mul(16))
            .ok_or(FixupError::WordOutOfRange)?;
        let end = start.checked_add(code.bytes.len()).ok_or(FixupError::WordOutOfRange)?;
        let bytes = image.get_mut(start..end).ok_or(FixupError::WordOutOfRange)?;
        let fixed = patch_fixups(FixupOwner {
            name, paragraph, blocks: self.blocks, entries: self.entries,
            units: self.dependencies, packed: &code.blocks, var_sizes: &sizes, var_bases: &bases,
        }, bytes, targets, imports)?;
        Ok((fixed, bases))
    }
}

pub struct ForgeEntryPoints {
    pub code: PackedCode,
    pub names: IndexMap<i64, String>,
    pub init: Option<i64>,
    pub first: Option<i64>,
}

/// Require each published procedure to have an entry in the packed unit.
pub fn prepare_entry_points(unit: &ForgeUnit<'_>) -> Result<Option<ForgeEntryPoints>, FixupError> {
    let name = unit.data.name.to_lowercase();
    if !unit.dependencies.values().any(|dependency| dependency.to_lowercase() == name) {
        return Ok(None);
    }
    let code = unit.pack()?;
    if code.bytes.is_empty() {
        return Ok(None);
    }
    let mut names = IndexMap::new();
    for proc in unit.procedures {
        let Some(&offset) = code.entries.get(&proc.entry) else {
            return Ok(None);
        };
        names.insert(offset, proc.name.clone());
    }
    let init = code.entries.get(&0).copied();
    let first = names.keys().min().copied();
    Ok((init.is_some() || first.is_some()).then_some(ForgeEntryPoints { code, names, init, first }))
}

#[derive(Default)]
pub struct ForgedVariables {
    pub items: Vec<(String, i64, i64)>,
    pub names: IndexMap<i64, String>,
    pub caps: IndexMap<i64, i64>,
    pub skip: HashSet<i64>,
    pub standards: HashSet<i64>,
}

pub fn item_kind(tag: i64, size: i64, tags: &HashMap<i64, String>) -> Option<String> {
    if let Some(kind) = tags.get(&tag) {
        return Some(kind.clone());
    }
    (tag != 0xFA && (3..=256).contains(&size)).then(|| "string".to_owned())
}

impl ForgedVariables {
    fn add(&mut self, var: &VarSym, address: i64, name: String, tags: &HashMap<i64, String>) -> bool {
        let Some(kind) = item_kind(var.tag, var.size, tags) else {
            return false;
        };
        if !tags.contains_key(&var.tag) {
            self.caps.insert(address, var.size - 1);
        }
        self.items.push((kind, address, var.size));
        self.names.insert(address, name);
        true
    }
}

/// Build the forged image's own and synthetic imported DS declarations.
pub fn model_variables(
    vars: &[VarSym], bases: &[i64], siblings: &IndexMap<String, VariableUnit<'_>>,
    fakes: BTreeMap<(String, i64), i64>,
    referenced: &HashMap<(String, i64), HashSet<i64>>,
    tags: &HashMap<i64, String>,
) -> ForgedVariables {
    let mut model = ForgedVariables::default();
    for var in vars {
        if let Some(base) = bases.get(var.block as usize) {
            model.add(var, base + var.offset, var.name.clone(), tags);
        }
    }
    for (key, base) in fakes {
        let Some(offsets) = referenced.get(&key) else { continue };
        let (owner, index) = key;
        if owner == "system" {
            if index == 0 {
                for (offset, name) in [(0, "Input"), (256, "Output")] {
                    if offsets.contains(&offset) {
                        let address = base + offset;
                        model.items.push(("text".to_owned(), address, 256));
                        model.names.insert(address, name.to_owned());
                        model.skip.insert(address);
                        model.standards.insert(address);
                    }
                }
            }
            continue;
        }
        let Some(sibling) = siblings.get(&owner) else { continue };
        let Some(block) = sibling.blocks.get(index as usize) else { continue };
        let mut done = HashSet::new();
        for var in sibling.symbols {
            let range = var.offset..var.offset + var.size;
            if var.block != index || done.contains(&var.offset) || var.size == 0
                || range.end > block.size || !offsets.iter().any(|offset| range.contains(offset))
            {
                continue;
            }
            let address = base + var.offset;
            if model.add(var, address, format!("{}.{}", sibling.name, var.name), tags) {
                model.skip.insert(address);
                done.insert(var.offset);
            }
        }
    }
    model.items.sort_by_key(|(_, offset, _)| *offset);
    model
}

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
