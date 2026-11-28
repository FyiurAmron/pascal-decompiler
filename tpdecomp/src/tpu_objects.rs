//! Recreate the binary objects referenced by a TPU's external procedures.

use std::collections::{BTreeSet, HashMap, HashSet};

use indexmap::IndexMap;

use crate::tpu_body::TpuBodyModel;
use crate::tpu_layout::{read_file_records, read_tpu, ParsedTpu, TpuVersion};

/// Synthesize every external object, or decline the entire set.
pub fn unit_objects(raw: &[u8]) -> IndexMap<String, Vec<u8>> {
    if TpuVersion::from_magic(raw) != Some(TpuVersion::Tp70) {
        return IndexMap::new();
    }
    let Ok(unit) = read_tpu(raw, TpuVersion::Tp70) else {
        return IndexMap::new();
    };
    let model = TpuBodyModel::new(&unit, TpuVersion::Tp70);
    plan_objects(raw, &unit, &model).unwrap_or_default()
}

pub(crate) fn plan_objects(
    raw: &[u8], unit: &ParsedTpu, model: &TpuBodyModel<'_>,
) -> Option<IndexMap<String, Vec<u8>>> {
    let external = model.external_entries().ok()?;
    if !unit.code_symbols.procs.iter().any(|proc| {
        proc.code_type & 8 != 0 && external.contains(&proc.entry)
    }) {
        return None;
    }
    let object_blocks: BTreeSet<_> = unit.code.entries.iter().filter_map(|entry| {
        external.contains(&entry.index).then_some(entry.block).flatten()
    }).collect();
    let header = &unit.layout.header;
    let files = read_file_records(raw.get(header["src_name"] as usize..header["line_count"] as usize)?)?;
    let object_names: Vec<_> = files.into_iter().filter_map(|file| (file.kind == 5).then_some(file.name)).collect();
    if object_names.len() != object_blocks.len() {
        return None;
    }
    let membered: HashSet<_> = unit.data_symbols.variables.iter().map(|member| member.block).collect();
    let data_blocks: Vec<_> = unit.data_symbols.var_blocks.iter().enumerate().filter_map(|(index, block)| {
        let index = index as i64;
        (!block.in_interface && !membered.contains(&index)).then_some(index)
    }).collect();
    let carrying: Vec<_> = object_blocks.iter().copied().filter(|&index| {
        unit.code.blocks.get(index as usize).is_some_and(|block| block.relocs.iter().any(|reloc| {
            Some(reloc.unit_num) == model.own_unit && reloc.rtype >> 6 == 2
                && data_blocks.contains(&(reloc.rblock / 8))
        }))
    }).collect();
    if carrying.len() != data_blocks.len() {
        return None;
    }
    let own_data: HashMap<_, _> = carrying.into_iter().zip(data_blocks).collect();
    let system_data = crate::sysentries::system_data().shift_remove("7.0")?;
    let mut objects = IndexMap::new();
    for (filename, index) in object_names.into_iter().zip(object_blocks) {
        let block = unit.code.blocks.get(index as usize)?;
        let mut publics: IndexMap<_, _> = unit.code.entries.iter().filter(|entry| entry.block == Some(index))
            .map(|entry| Some((model.names.get(&entry.index)?.clone(), entry.offset))).collect::<Option<_>>()?;
        let mut segment = IndexMap::new();
        let mut offset = IndexMap::new();
        let mut relative = IndexMap::new();
        let mut data_offsets = Vec::new();
        let mut data_segments = Vec::new();
        let data = own_data.get(&index).copied();
        let data_size = data.map_or(0, |index| unit.data_symbols.var_blocks[index as usize].size);
        for reloc in &block.relocs {
            let at = usize::try_from(reloc.offset).ok()?;
            let [lo, hi] = *block.code.get(at..at.checked_add(2)?)? else { return None };
            let disk = i64::from(u16::from_le_bytes([lo, hi]));
            let own = Some(reloc.unit_num) == model.own_unit;
            let system = Some(reloc.unit_num) == model.system_unit;
            let row = reloc.rblock / 8;
            let variable = || {
                let symbol = unit.data_symbols.variables.iter().find(|var| {
                    var.block == row && (var.offset..var.offset + var.size).contains(&reloc.roffset)
                })?;
                (disk == reloc.roffset - symbol.offset).then(|| symbol.name.clone())
            };
            let constant = || {
                let symbol = unit.typed_constants.iter().filter(|constant| {
                    constant.block == row && (constant.offset..constant.offset + constant.size).contains(&reloc.roffset)
                }).max_by_key(|constant| constant.offset)?;
                (disk == reloc.roffset - symbol.offset).then(|| symbol.name.clone())
            };
            let system_symbol = |space| {
                let (&(_, start), name) = system_data.iter().filter(|&(&(kind, start), _)| {
                    kind == space && start <= reloc.roffset
                }).max_by_key(|&(&(_, start), _)| start)?;
                (disk == reloc.roffset - start).then(|| name.clone())
            };
            let location = reloc.offset;
            match ((reloc.rtype >> 4) & 3, reloc.rtype >> 6) {
                (1, 2) if own && membered.contains(&row) => { offset.insert(location, Some(variable()?)); }
                (1, 2) if own && data == Some(row) && reloc.roffset < data_size && disk == reloc.roffset => {
                    data_offsets.push(location);
                }
                (1, 2) if system && reloc.rblock == 0 => { offset.insert(location, Some(system_symbol(0)?)); }
                (2, 2) if own && data == Some(row) && reloc.roffset == 0 && disk == 0 => {
                    data_segments.push(location);
                }
                (2, 2) if own && membered.contains(&row) => { segment.insert(location, Some(variable()?)); }
                (1, 1) if reloc.rblock == index * 8 && disk == reloc.roffset => { offset.insert(location, None); }
                (1, 3) if own => { offset.insert(location, Some(constant()?)); }
                (1, 3) if system && reloc.rblock == 0 => { offset.insert(location, Some(system_symbol(1)?)); }
                (2, 3) if own => { segment.insert(location, Some(constant()?)); }
                (0, 0) if own && reloc.roffset == 0 => {
                    relative.insert(location, Some(model.names.get(&row)?.clone()));
                }
                _ => return None,
            }
        }
        let (primary, address) = publics.iter().min_by_key(|(_, address)| *address)?;
        let (primary, address) = (primary.clone(), *address);
        publics.shift_remove(&primary);
        let order = block.relocs.iter().map(|reloc| reloc.offset).collect();
        let object = crate::omf::make_binary_object(
            &block.code, &primary, 0x400, address, segment, publics, "CODE", 0x28,
            offset, relative, data_size, data_offsets, data_segments, Some(order),
        ).ok()?;
        objects.insert(filename, object);
    }
    Some(objects)
}
