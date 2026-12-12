//! Physical layout of a Turbo Pascal compiled unit.

use indexmap::IndexMap;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TpuVersion {
    Tp55,
    Tp70,
}

impl TpuVersion {
    pub fn from_magic(data: &[u8]) -> Option<Self> {
        match data.get(..4) {
            Some(b"TPU6") => Some(Self::Tp55),
            Some(b"TPUQ") => Some(Self::Tp70),
            _ => None,
        }
    }

    pub(crate) fn fields(self) -> &'static [&'static str] {
        match self {
            Self::Tp55 => FIELDS_55,
            Self::Tp70 => FIELDS_70,
        }
    }
}

/// Candidate offsets in a TPL. Each candidate still needs TPU validation.
pub fn unit_offsets(data: &[u8]) -> impl Iterator<Item = usize> + '_ {
    memchr::memmem::find_iter(data, b"TPU")
        .filter(|&offset| matches!(data.get(offset + 3), Some(b'Q' | b'9' | b'6')))
}

const FIELDS_70: &[&str] = &[
    "i4", "i6", "this_unit", "hashtable", "entry_pts", "code_blocks",
    "const_blocks", "var_blocks", "dll_list", "unit_list", "src_name",
    "line_count", "line_lengths", "sym_size", "browser_size", "code_size",
    "const_size", "reloc_size", "const_reloc_size", "var_size", "full_hash",
];
const FIELDS_55: &[&str] = &[
    "i4", "i6", "this_unit", "hashtable", "entry_pts", "code_blocks",
    "const_blocks", "var_blocks", "unit_list", "src_name", "line_lengths",
    "sym_size", "code_size", "const_size", "reloc_size", "vmt_size",
    "var_size", "full_hash",
];

#[derive(Debug)]
pub enum LayoutError {
    Truncated { offset: u64, need: usize, len: usize },
    OffsetBeforeStart { offset: i64, len: usize },
    TruncatedFromEnd { offset: i64, need: usize },
    MissingByte,
    CodeSizeMismatch,
}

impl std::fmt::Display for LayoutError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated { offset, need, len } => write!(
                formatter,
                "unpack_from requires a buffer of at least {} bytes for unpacking {need} bytes at offset {offset} (actual buffer size is {len})",
                *offset as u128 + *need as u128
            ),
            Self::OffsetBeforeStart { offset, len } => {
                write!(formatter, "offset {offset} out of range for {len}-byte buffer")
            }
            Self::TruncatedFromEnd { offset, need } => {
                write!(formatter, "not enough data to unpack {need} bytes at offset {offset}")
            }
            Self::MissingByte => formatter.write_str("index out of range"),
            Self::CodeSizeMismatch => {
                formatter.write_str("TPU layout mismatch (code block sizes disagree with header)")
            }
        }
    }
}

impl std::error::Error for LayoutError {}

#[derive(Debug)]
pub struct CodeBlockLayout {
    pub size: i64,
    pub reloc_bytes: i64,
    pub owner: i64,
}

#[derive(Debug)]
pub struct TpuLayout {
    pub header: IndexMap<String, i64>,
    pub blocks: Vec<CodeBlockLayout>,
    pub code_start: i64,
    pub const_start: i64,
    pub reloc_start: i64,
}

#[cfg_attr(feature = "python", pyo3::pyclass(module = "tpdecomp.tpdecomp_rs", get_all))]
#[derive(Debug, Clone, PartialEq)]
pub struct Reloc {
    pub unit_num: i64,
    pub rtype: i64,
    pub rblock: i64,
    pub roffset: i64,
    pub offset: i64,
}

#[cfg_attr(feature = "python", pyo3::pyclass(module = "tpdecomp.tpdecomp_rs", get_all))]
#[derive(Debug, Clone, PartialEq)]
pub struct Block {
    pub index: i64,
    pub size: i64,
    pub code: Vec<u8>,
    pub relocs: Vec<Reloc>,
    pub owner: i64,
}

#[cfg_attr(feature = "python", pyo3::pyclass(module = "tpdecomp.tpdecomp_rs", get_all))]
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub index: i64,
    pub block: Option<i64>,
    pub offset: i64,
}

#[cfg_attr(feature = "python", pyo3::pyclass(module = "tpdecomp.tpdecomp_rs", get_all))]
#[derive(Debug, Clone, PartialEq)]
pub struct ProcParam {
    pub tag: i64,
    pub kind: String,
    pub passing: String,
}

#[cfg_attr(feature = "python", pyo3::pyclass(module = "tpdecomp.tpdecomp_rs", get_all))]
#[derive(Debug, Clone, PartialEq)]
pub struct ProcSig {
    pub result_tag: i64,
    pub result_kind: String,
    pub params: Vec<ProcParam>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DosDateTime {
    pub year: i32,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

#[derive(Debug)]
pub struct FileRecord {
    pub kind: i64,
    pub name: String,
    pub modified: Option<DosDateTime>,
}

fn at(data: &[u8], offset: usize, need: usize) -> Result<&[u8], LayoutError> {
    data.get(offset..offset.saturating_add(need))
        .ok_or(LayoutError::Truncated { offset: offset as u64, need, len: data.len() })
}

fn as_word(bytes: &[u8]) -> i64 {
    i64::from(u16::from_le_bytes([bytes[0], bytes[1]]))
}

/// Resolve a signed binary-record offset; negative offsets count from EOF.
pub fn unpack_offset(len: usize, offset: i64, need: usize) -> Result<usize, LayoutError> {
    if offset < 0 {
        let from_end = offset.unsigned_abs();
        if from_end > len as u64 {
            return Err(LayoutError::OffsetBeforeStart { offset, len });
        }
        if (from_end as usize) < need {
            return Err(LayoutError::TruncatedFromEnd { offset, need });
        }
        return Ok(len - from_end as usize);
    }
    if offset as u64 > len as u64 || need > len - offset as usize {
        return Err(LayoutError::Truncated { offset: offset as u64, need, len });
    }
    Ok(offset as usize)
}

fn word(data: &[u8], offset: usize) -> Result<i64, LayoutError> {
    let bytes = at(data, offset, 2)?;
    Ok(as_word(bytes))
}

pub(crate) fn clamp_range(len: i64, start: i64, end: i64) -> (usize, usize) {
    let clamp = |offset: i64| {
        if offset < 0 {
            (offset + len).max(0)
        } else {
            offset.min(len)
        }
    };
    let hi = clamp(end);
    (clamp(start).min(hi) as usize, hi as usize)
}

pub(crate) fn slice(data: &[u8], start: i64, end: i64) -> &[u8] {
    let (lo, hi) = clamp_range(data.len() as i64, start, end);
    &data[lo..hi]
}

pub(crate) fn byte_at(data: &[u8], index: i64) -> Result<u8, LayoutError> {
    let len = data.len() as i64;
    let index = if index < 0 { index + len } else { index };
    if index < 0 || index >= len {
        return Err(LayoutError::MissingByte);
    }
    Ok(data[index as usize])
}

pub(crate) fn signed_word(data: &[u8], offset: i64) -> Result<i64, LayoutError> {
    let start = unpack_offset(data.len(), offset, 2)?;
    Ok(as_word(&data[start..]))
}

pub fn read_header(data: &[u8], version: TpuVersion) -> Result<IndexMap<String, i64>, LayoutError> {
    version.fields().iter().enumerate()
        .map(|(index, &name)| Ok((name.to_owned(), word(data, 4 + index * 2)?)))
        .collect()
}

pub fn read_layout(data: &[u8], version: TpuVersion) -> Result<TpuLayout, LayoutError> {
    let header = read_header(data, version)?;
    let mut blocks = Vec::new();
    let mut code_size = 0;
    for offset in ((header["code_blocks"] as usize)..(header["const_blocks"] as usize)).step_by(8) {
        let size = word(data, offset + 2)?;
        blocks.push(CodeBlockLayout {
            size,
            reloc_bytes: word(data, offset + 4)?,
            owner: word(data, offset + 6)?,
        });
        code_size += size;
    }
    let up16 = |size: i64| (size + 15) & !15;
    let code_start = up16(header["sym_size"]);
    let const_start = code_start + up16(header["code_size"]);
    let reloc_start = const_start + up16(header["const_size"]);
    if reloc_start > data.len() as i64 + 16 || code_size != header["code_size"] {
        return Err(LayoutError::CodeSizeMismatch);
    }
    Ok(TpuLayout { header, blocks, code_start, const_start, reloc_start })
}

pub fn read_relocations(
    data: &[u8],
    start: usize,
    reloc_bytes: usize,
) -> Result<Vec<Reloc>, LayoutError> {
    (0..reloc_bytes / 8).map(|index| {
        let bytes = at(data, start.saturating_add(8 * index), 8)?;
        Ok(Reloc {
            unit_num: i64::from(bytes[0]),
            rtype: i64::from(bytes[1]),
            rblock: as_word(&bytes[2..]),
            roffset: as_word(&bytes[4..]),
            offset: as_word(&bytes[6..]),
        })
    }).collect()
}

pub fn read_code_blocks(data: &[u8], layout: &TpuLayout) -> Result<Vec<Block>, LayoutError> {
    let mut code = layout.code_start;
    let mut relocs = layout.reloc_start;
    layout.blocks.iter().enumerate().map(|(index, block)| {
        let records = read_relocations(data, relocs as usize, block.reloc_bytes as usize)?;
        let bytes = slice(data, code, code + block.size).to_vec();
        code += block.size;
        relocs += block.reloc_bytes;
        Ok(Block {
            index: index as i64,
            size: block.size,
            code: bytes,
            relocs: records,
            owner: block.owner,
        })
    }).collect()
}

pub struct DataBlockRecord<'a> {
    pub size: i64,
    pub owner: i64,
    pub bytes: &'a [u8],
}

pub struct DataBlockTables<'a> {
    pub constants: Vec<DataBlockRecord<'a>>,
    pub variables: Vec<DataBlockRecord<'a>>,
}

#[cfg_attr(feature = "python", pyo3::pyclass(module = "tpdecomp.tpdecomp_rs", get_all, set_all))]
#[derive(Debug, Clone, PartialEq)]
pub struct DataBlock {
    pub name: String,
    pub size: i64,
    pub data: Vec<u8>,
    pub in_interface: bool,
}

pub struct DataSymbols {
    pub const_blocks: Vec<DataBlock>,
    pub var_blocks: Vec<DataBlock>,
    pub variables: Vec<VarSym>,
    pub constants: Vec<ConstantMember>,
}

/// Name data blocks and resolve their declared members.
pub fn read_data_symbols(
    data: &[u8], layout: &TpuLayout, version: TpuVersion,
    symbols: &SymbolTables, types: &[TypeSym], type_names: &IndexMap<i64, String>,
) -> Result<DataSymbols, LayoutError> {
    let blocks = read_data_blocks(data, layout)?;
    let name_blocks = |records: Vec<DataBlockRecord<'_>>, prefix: &str| -> Vec<DataBlock> {
        records.into_iter().enumerate().map(|(index, record)| DataBlock {
            name: data_owner_name(data, record.owner).unwrap_or_else(|| format!("{prefix}{index}")),
            size: record.size,
            data: record.bytes.to_vec(),
            in_interface: symbols.interface.contains(&record.owner),
        }).collect()
    };
    let mut const_blocks = name_blocks(blocks.constants, "Const");
    let mut var_blocks = name_blocks(blocks.variables, "Var");
    let sizes = types.iter().map(|ty| (ty.name.clone(), ty.size)).collect();
    let mut constants = Vec::new();
    let mut grouped = BTreeMap::<i64, Vec<VariableMember>>::new();
    for &(symbol, kind, ref name, info) in &symbols.symbols {
        let Some(record) = read_variable_record(data, version, kind, info)? else {
            continue;
        };
        let blocks = if record.constant { &mut const_blocks } else { &mut var_blocks };
        let Some(block) = blocks.get_mut(record.block as usize) else {
            continue;
        };
        let public = symbols.interface.contains(&symbol);
        block.name.clone_from(name);
        block.in_interface = public;
        if record.constant && record.type_link.is_none() {
            continue;
        }
        let offset = signed_word(data, info + 1)?;
        let resolved = record.type_link.and_then(|(tag, scope)| {
            elem_spell(tag, scope, symbols.system_link?, symbols.unit_link, type_names, &sizes)
        });
        if record.constant {
            constants.push((record.block, offset, name.clone(), public, symbol, resolved));
        } else {
            grouped.entry(record.block).or_default().push(VariableMember {
                offset,
                name: name.clone(),
                in_interface: public,
                tag: record.type_link.map(|(tag, _)| tag & 0xFF),
                resolved,
            });
        }
    }
    let variables = grouped.into_iter().filter_map(|(block, members)| {
        layout_variables(block, var_blocks[block as usize].size, members)
    }).flatten().collect();
    Ok(DataSymbols { const_blocks, var_blocks, variables, constants })
}

#[cfg_attr(feature = "python", pyo3::pyclass(module = "tpdecomp.tpdecomp_rs", get_all))]
#[derive(Debug, Clone, PartialEq)]
pub struct VarSym {
    pub name: String,
    pub block: i64,
    pub offset: i64,
    pub size: i64,
    pub in_interface: bool,
    pub kind: String,
    pub tag: i64,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct VariableMember {
    pub offset: i64,
    pub name: String,
    pub in_interface: bool,
    pub tag: Option<i64>,
    pub resolved: Option<(String, i64)>,
}

pub struct VariableRecord {
    pub block: i64,
    pub constant: bool,
    pub type_link: Option<(i64, i64)>,
}

pub struct ProcedureRecord {
    pub entry: i64,
    pub code_type: i64,
    pub arguments: i64,
}

#[cfg_attr(feature = "python", pyo3::pyclass(module = "tpdecomp.tpdecomp_rs", get_all))]
#[derive(Debug, Clone, PartialEq)]
pub struct ProcSym {
    pub name: String,
    pub entry: i64,
    pub code_type: i64,
    pub num_args: i64,
    pub in_interface: bool,
    pub sig: Option<ProcSig>,
    pub rec_off: i64,
}

#[cfg_attr(feature = "python", pyo3::pyclass(module = "tpdecomp.tpdecomp_rs", get_all))]
#[derive(Debug, Clone, PartialEq)]
pub struct ConstSym {
    pub name: String,
    pub value: i64,
    pub in_interface: bool,
    pub rec_off: i64,
}

#[cfg_attr(feature = "python", pyo3::pyclass(module = "tpdecomp.tpdecomp_rs", get_all))]
#[derive(Debug, Clone, PartialEq)]
pub struct ConstVarSym {
    pub name: String,
    pub block: i64,
    pub offset: i64,
    pub size: i64,
    pub kind: String,
    pub value: i64,
    pub in_interface: bool,
    pub rec_off: i64,
    pub inferred: bool,
}

pub type ConstantMember = (i64, i64, String, bool, i64, Option<(String, i64)>);

pub(crate) fn sized_int(bytes: &[u8], signed: bool) -> i64 {
    let len = bytes.len().min(8);
    let mut word = [0; 8];
    if signed && bytes[..len].last().is_some_and(|byte| byte & 0x80 != 0) {
        word.fill(0xFF);
    }
    word[..len].copy_from_slice(&bytes[..len]);
    i64::from_le_bytes(word)
}

/// Decode declared scalar constants. An invalid member rejects its whole block.
/// Returns an error for an out-of-range negative block index.
pub fn read_declared_constants(
    blobs: &[&[u8]], members: &[ConstantMember],
) -> Result<Vec<ConstVarSym>, i64> {
    let mut grouped = BTreeMap::<i64, Vec<&ConstantMember>>::new();
    for member in members {
        grouped.entry(member.0).or_default().push(member);
    }
    let len = blobs.len() as i64;
    let mut constants = Vec::new();
    for (block, mut members) in grouped {
        if block >= len {
            continue;
        }
        let index = if block < 0 { block + len } else { block };
        let blob = blobs.get(index as usize).ok_or(block)?;
        members.sort_by(|a, b| (&a.1, &a.2, &a.3, &a.4).cmp(&(&b.1, &b.2, &b.3, &b.4)));
        let values: Option<Vec<_>> = members.into_iter().map(|(_, offset, name, public, record, ty)| {
            let (kind, size) = ty.as_ref()?;
            if !matches!(kind.as_str(), "Byte" | "ShortInt" | "Word" | "Integer" |
                "LongInt" | "Char" | "Boolean" | "Pointer")
            {
                return None;
            }
            let end = offset.checked_add(*size)?;
            if end > blob.len() as i64 {
                return None;
            }
            let signed = matches!(kind.as_str(), "ShortInt" | "Integer" | "LongInt");
            let value = sized_int(slice(blob, *offset, end), signed);
            if (kind == "Boolean" && !matches!(value, 0 | 1)) || (kind == "Pointer" && value != 0) {
                return None;
            }
            Some(ConstVarSym {
                name: name.clone(), block, offset: *offset, size: *size, kind: kind.clone(),
                value, in_interface: *public, rec_off: *record, inferred: false,
            })
        }).collect();
        if let Some(values) = values {
            constants.extend(values);
        }
    }
    Ok(constants)
}

/// Infer constants from a unit's DS-relative relocations.
pub fn infer_constants<E>(
    taken: &HashSet<String>,
    cblocks: &[(&[u8], i64, bool)],
    blocks: &[(&[u8], &[(i64, String, i64, i64, i64)])],
    self_unit: Option<i64>,
    mut has_symbol: impl FnMut(i64) -> Result<bool, E>,
) -> Result<Vec<ConstVarSym>, E> {
    let mut taken = taken.clone();
    let mut out = Vec::new();
    for (index, &(bytes, size, public)) in cblocks.iter().enumerate() {
        let block = index as i64;
        if has_symbol(block)? || public {
            continue;
        }
        let mut starts = vec![0];
        let mut valid = true;
        'scan: for (code, relocs) in blocks {
            for (unit, target, rblock, roffset, offset) in relocs.iter() {
                if self_unit != Some(*unit) || target != "ds_const" || *rblock / 8 != block {
                    continue;
                }
                let Some(end) = offset.checked_add(2).filter(|&end| end <= code.len() as i64) else {
                    valid = false;
                    break 'scan;
                };
                let disk = sized_int(slice(code, *offset, end), false);
                if disk > *roffset || *roffset >= size {
                    valid = false;
                    break 'scan;
                }
                starts.push(*roffset - disk);
            }
        }
        if !valid {
            continue;
        }
        starts.sort_unstable();
        starts.dedup();
        starts.push(size);
        let mut members = Vec::new();
        for (index, range) in starts.windows(2).enumerate() {
            let offset = range[0];
            let width = range[1] - offset;
            if width <= 0 {
                valid = false;
                break;
            }
            let base = format!("C{block}_{index}");
            let mut name = base.clone();
            let mut suffix = 2;
            while !taken.insert(name.to_lowercase()) {
                name = format!("{base}_{suffix}");
                suffix += 1;
            }
            let kind = match width {
                1 => "Byte".into(),
                2 => "Word".into(),
                4 => "LongInt".into(),
                _ => format!("array[1..{width}] of Byte"),
            };
            let value = if matches!(width, 1 | 2 | 4) {
                sized_int(slice(bytes, offset, range[1]), false)
            } else {
                0
            };
            members.push(ConstVarSym {
                name, block, offset, size: width, kind, value, in_interface: public,
                rec_off: 1_000_000_000 + out.len() as i64 + members.len() as i64,
                inferred: true,
            });
        }
        if valid {
            out.extend(members);
        }
    }
    Ok(out)
}

/// Retain constant declarations that cover a prefix of their data block.
pub fn retain_tiled_constants(
    mut constants: Vec<ConstVarSym>, block_sizes: &[i64],
) -> Vec<ConstVarSym> {
    let mut grouped = BTreeMap::<i64, Vec<ConstVarSym>>::new();
    constants.sort_by_key(|constant| (constant.rec_off, constant.block, constant.offset));
    for constant in constants {
        grouped.entry(constant.block).or_default().push(constant);
    }
    let mut kept = Vec::new();
    for (block, mut members) in grouped {
        let Some(&size) = block_sizes.get(block as usize) else {
            continue;
        };
        members.sort_by_key(|constant| constant.offset);
        let end = members.iter().try_fold(0, |end, constant| {
            if constant.offset != end {
                return None;
            }
            constant.offset.checked_add(constant.size)
        });
        if end.is_some_and(|end| end <= size) {
            kept.extend(members);
        }
    }
    kept.sort_by_key(|constant| (constant.rec_off, constant.block, constant.offset));
    kept
}

#[derive(Default)]
pub struct CodeSymbols {
    pub procs: Vec<ProcSym>,
    pub constants: Vec<ConstSym>,
    pub public_offsets: IndexMap<i64, String>,
}

pub fn read_code_symbols(
    data: &[u8], version: TpuVersion, debug: bool, unit_name: &str,
    tables: &SymbolTables, types: &IndexMap<i64, String>,
) -> Result<CodeSymbols, LayoutError> {
    let tp70 = version == TpuVersion::Tp70;
    let is_system = tp70 && unit_name.to_lowercase() == "system";
    let mut result = CodeSymbols::default();
    for &(offset, kind, ref name, info) in &tables.symbols {
        let in_interface = tables.interface.contains(&offset);
        if is_system && matches!(kind, 0x56 | 0x57) {
            let code_offset = signed_word(data, info + 2)?;
            if in_interface && code_offset != 0 {
                result.public_offsets.insert(code_offset, name.clone());
            }
        } else if tp70 && kind == 0x4F {
            if let Some(value) = read_integer_constant(data, info, tables.system_link)? {
                result.constants.push(ConstSym {
                    name: name.clone(), value, in_interface, rec_off: offset,
                });
            }
        } else if let Some(proc) = read_procedure_record(data, version, kind, info)? {
            let sig = if tp70 {
                read_proc_signature(
                    data, info, proc.arguments, debug, tables.system_link,
                    tables.unit_link, Some(types),
                )?
            } else {
                None
            };
            result.procs.push(ProcSym {
                name: name.clone(),
                entry: proc.entry,
                code_type: proc.code_type,
                num_args: proc.arguments,
                in_interface,
                sig,
                rec_off: offset,
            });
        }
    }
    result.procs.sort_by_key(|proc| proc.entry);
    result.constants.sort_by_key(|constant| constant.rec_off);
    Ok(result)
}

pub fn read_procedure_record(
    data: &[u8], version: TpuVersion, kind: i64, info: i64,
) -> Result<Option<ProcedureRecord>, LayoutError> {
    let (proc_kind, entry_offset, args_offset, entry_size) = match version {
        TpuVersion::Tp55 => (0x53, 1, 19, 4),
        TpuVersion::Tp70 => (0x52, 2, 22, 8),
    };
    if kind != proc_kind {
        return Ok(None);
    }
    let code_type = i64::from(byte_at(data, info)?);
    let entry = signed_word(data, info + entry_offset)? / entry_size;
    let arguments = signed_word(data, info + args_offset)?;
    Ok(Some(ProcedureRecord { entry, code_type, arguments }))
}

/// Read the untyped signed integer constant record used by TP 7.0.
pub fn read_integer_constant(
    data: &[u8], info: i64, system_link: Option<i64>,
) -> Result<Option<i64>, LayoutError> {
    if info.checked_add(8).is_none_or(|end| end > data.len() as i64)
        || slice(data, info, info + 2) != b"\x52\x01"
        || signed_word(data, info + 2)? != system_link.unwrap_or(0xFC)
    {
        return Ok(None);
    }
    let bytes = slice(data, info + 4, info + 8);
    Ok(bytes.try_into().ok().map(i32::from_le_bytes).map(i64::from))
}

#[cfg_attr(feature = "python", pyo3::pyclass(module = "tpdecomp.tpdecomp_rs", get_all))]
#[derive(Debug, Clone, PartialEq)]
pub struct FieldSym {
    pub name: String,
    pub offset: i64,
    pub spell: String,
    pub size: i64,
}

pub struct FieldRecord {
    pub name: String,
    pub offset: i64,
    pub owner: i64,
    pub next: Option<i64>,
    pub type_offset: i64,
    pub tag: i64,
    pub scope: i64,
}

/// Decode one field header within the enclosing TPU type record.
pub fn read_field_record(
    data: &[u8], position: i64, bound: i64,
) -> Result<Option<FieldRecord>, LayoutError> {
    if position >= bound || byte_at(data, position)? != 0x51 {
        return Ok(None);
    }
    let len = i64::from(byte_at(data, position + 1)?);
    if position.checked_add(13 + len).is_none_or(|end| end > bound)
        || byte_at(data, position + 2 + len)? != 0x08
    {
        return Ok(None);
    }
    let base = position + len;
    let name = slice(data, position + 2, base + 2).iter().copied().map(char::from).collect();
    let offset = signed_word(data, base + 3)?;
    let owner = signed_word(data, base + 5)?;
    let next = signed_word(data, base + 7)?;
    let type_offset = base + 9;
    let tag = signed_word(data, type_offset)?;
    let scope = signed_word(data, type_offset + 2)?;
    Ok(Some(FieldRecord {
        name, offset, owner, next: (next != 0).then_some(next + 2),
        type_offset, tag, scope,
    }))
}

/// Resolve a field's named or inline type descriptor.
pub fn field_type(
    data: &[u8], field: &FieldRecord, bound: i64, system: i64, own: i64,
    types: &IndexMap<i64, String>, sizes: &HashMap<String, i64>,
) -> Result<Option<(String, i64)>, LayoutError> {
    if field.scope == system && matches!(field.tag & 0xFF00, 0x0000 | 0x0100) {
        return Ok(elem_spell(field.tag, field.scope, system, Some(own), types, sizes));
    }
    if field.scope != own {
        return Ok(None);
    }
    if let Some((name, size)) = types.get(&field.tag)
        .and_then(|name| sizes.get(name).map(|&size| (name, size)))
    {
        return Ok(Some((name.clone(), size)));
    }
    let base = field.type_offset;
    let word = |offset| signed_word(data, base + offset);
    if word(0)? != field.tag || word(2)? != own {
        return Ok(None);
    }
    match word(4)? {
        0x020C => {
            let maxlen = word(16)?;
            Ok((word(26)? == maxlen + 1).then(|| (format!("string[{maxlen}]"), maxlen + 1)))
        }
        0x000C => Ok(read_array_descriptor(data, base, system, Some(own), types, sizes, Some(bound))?
            .map(|(low, high, elem, size)| (format!("array[{low}..{high}] of {elem}"), size))),
        0x0D08 => {
            if base.checked_add(16).is_none_or(|end| end > bound) || word(6)? != 4 {
                return Ok(None);
            }
            Ok(elem_spell(word(12)?, word(14)?, system, Some(own), types, sizes)
                .map(|(name, _)| (format!("^{name}"), 4)))
        }
        _ => Ok(None),
    }
}

fn field_run_fits(fields: &[FieldSym], start: i64, end: i64) -> bool {
    if fields.first().map(|field| field.offset) != Some(start) {
        return false;
    }
    let ends = fields.iter().skip(1).map(|field| field.offset).chain(std::iter::once(end));
    fields.iter().zip(ends).all(|(field, next)| next - field.offset >= field.size)
}

/// Separate the common fields and variant arms of an ordered record.
pub fn record_variants(
    fields: &[FieldSym], size: i64,
) -> Option<(Vec<FieldSym>, Vec<Vec<FieldSym>>)> {
    let mut runs = fields.chunk_by(|left, right| left.offset < right.offset);
    let first = runs.next()?;
    let Some(second) = runs.next() else {
        return field_run_fits(first, 0, size).then(|| (Vec::new(), Vec::new()));
    };
    let base = second[0].offset;
    let (fixed, first_arm) = first.split_at(first.partition_point(|field| field.offset < base));
    if !fixed.is_empty() && !field_run_fits(fixed, 0, base) {
        return None;
    }
    let arms = [first_arm, second].into_iter().chain(runs)
        .filter(|arm| !arm.is_empty());
    let mut variants = Vec::new();
    for arm in arms {
        if !field_run_fits(arm, base, size) {
            return None;
        }
        variants.push(arm.to_vec());
    }
    if fields.iter().any(|field| field.offset + field.size > size) {
        return None;
    }
    Some((fixed.to_vec(), variants))
}

pub fn read_record_type(
    data: &[u8], info: i64, self_pointer: i64, bound: i64, system: i64, own: i64,
    types: &IndexMap<i64, String>, sizes: &HashMap<String, i64>,
) -> Result<Option<TypeSym>, LayoutError> {
    let size = signed_word(data, info + 6)?;
    if self_pointer != info + 4 {
        return Ok(None);
    }
    let mut fields = Vec::new();
    let mut position = info + 28;
    while let Some(field) = read_field_record(data, position, bound)? {
        if field.owner != self_pointer {
            return Ok(None);
        }
        let Some((spell, size)) = field_type(data, &field, bound, system, own, types, sizes)?
        else {
            return Ok(None);
        };
        fields.push(FieldSym { name: field.name, offset: field.offset, spell, size });
        let Some(next) = field.next else { break };
        if next <= position {
            return Ok(None);
        }
        position = next;
    }
    let Some((fixed, arms)) = record_variants(&fields, size) else {
        return Ok(None);
    };
    Ok(Some(TypeSym {
        kind: "record".to_owned(), size, fields, fixed, arms, self_ptr: self_pointer,
        ..TypeSym::default()
    }))
}

#[cfg_attr(feature = "python", pyo3::pyclass(module = "tpdecomp.tpdecomp_rs", get_all))]
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TypeSym {
    pub name: String,
    pub kind: String,
    pub size: i64,
    pub maxlen: i64,
    pub low: i64,
    pub high: i64,
    pub elem: String,
    pub fields: Vec<FieldSym>,
    pub fixed: Vec<FieldSym>,
    pub arms: Vec<Vec<FieldSym>>,
    pub target: String,
    pub sig: Option<ProcSig>,
    pub rec_off: i64,
    pub self_ptr: i64,
}

/// Resolve supported interface types in symbol order, so earlier type names
/// are visible to later descriptors.
pub fn parse_interface_types(
    data: &[u8],
    symbols: &[(i64, i64, String, i64)],
    system_link: Option<i64>,
    unit_link: Option<i64>,
) -> Result<(Vec<TypeSym>, IndexMap<i64, String>), LayoutError> {
    let mut types = Vec::new();
    let mut names = IndexMap::new();
    let mut sizes = HashMap::new();
    let (Some(system), Some(own)) = (system_link, unit_link) else {
        return Ok((types, names));
    };
    let mut records: Vec<_> = symbols.iter().filter(|record| record.1 == 0x50).collect();
    records.sort_by_key(|record| record.0);
    let mut offsets: Vec<_> = symbols.iter().map(|record| record.0).collect();
    offsets.sort_unstable();
    let len = data.len() as i64;
    for &(offset, _, ref name, info) in records {
        if info.checked_add(40).is_none_or(|end| end > len) {
            continue;
        }
        let bound = offsets.get(offsets.partition_point(|&offset| offset <= info))
            .copied().unwrap_or(len);
        let word = |relative| signed_word(data, info + relative);
        let self_pointer = word(0)?;
        let scope = word(2)?;
        let kind = word(4)?;
        if scope != own || names.contains_key(&self_pointer) {
            continue;
        }
        let resolve = |tag, scope| elem_spell(tag, scope, system, Some(own), &names, &sizes);
        let mut symbol = match kind {
            0x020C => {
                let maxlen = word(16)?;
                let size = word(26)?;
                let element = resolve(word(32)?, word(34)?);
                if size != maxlen + 1 || self_pointer != info + 24
                    || signed_word(data, self_pointer)? != 0x09 || element.is_none()
                {
                    continue;
                }
                TypeSym { kind: "string".into(), size, maxlen, ..TypeSym::default() }
            }
            0x000C => {
                if self_pointer != info + 24 || signed_word(data, self_pointer)? != 0x01 {
                    continue;
                }
                let Some((low, high, elem, size)) =
                    read_array_descriptor(data, info, system, Some(own), &names, &sizes, Some(bound))?
                else {
                    continue;
                };
                TypeSym { kind: "array".into(), size, low, high, elem, ..TypeSym::default() }
            }
            0x0D08 => {
                let size = word(6)?;
                let target = resolve(word(12)?, word(14)?);
                let Some((target, _)) = target.filter(|_| size == 4) else {
                    continue;
                };
                TypeSym { kind: "pointer".into(), size, target, ..TypeSym::default() }
            }
            0x0D06 => {
                let size = word(6)?;
                let nargs = word(16)?;
                if size != 4 || word(8)? != offset
                    || info.checked_add(18 + 5 * nargs).is_none_or(|end| end > bound)
                {
                    continue;
                }
                let result_tag = word(12)?;
                let result_scope = word(14)?;
                let result_kind = if (result_tag, result_scope) == (0, 0) {
                    String::new()
                } else if let Some((kind, _)) = resolve(result_tag, result_scope) {
                    kind
                } else {
                    continue;
                };
                let mut params = Vec::new();
                for index in 0..nargs {
                    let base = 18 + 5 * index;
                    let tag = word(base)?;
                    let scope = word(base + 2)?;
                    let mode = passing(byte_at(data, info + base + 4)?);
                    let (Some((kind, _)), Some(mode)) = (resolve(tag, scope), mode) else {
                        break;
                    };
                    params.push(ProcParam { tag, kind, passing: mode.to_owned() });
                }
                if params.len() != nargs as usize {
                    continue;
                }
                TypeSym {
                    kind: "proc".into(), size,
                    sig: Some(ProcSig { result_tag, result_kind, params }),
                    ..TypeSym::default()
                }
            }
            0x0002 => {
                let Some(record) =
                    read_record_type(data, info, self_pointer, bound, system, own, &names, &sizes)?
                else {
                    continue;
                };
                record
            }
            _ => continue,
        };
        symbol.name = name.clone();
        symbol.rec_off = offset;
        symbol.self_ptr = self_pointer;
        names.insert(self_pointer, name.clone());
        sizes.insert(name.clone(), symbol.size);
        types.push(symbol);
    }
    Ok((types, names))
}

pub fn elem_spell(
    tag: i64, scope: i64, system: i64, own: Option<i64>,
    types: &IndexMap<i64, String>, sizes: &HashMap<String, i64>,
) -> Option<(String, i64)> {
    if scope == system && matches!(tag & 0xFF00, 0x0000 | 0x0100) {
        return tag_kind(tag & 0xFF).map(|(name, size)| (name.to_owned(), size));
    }
    if own != Some(scope) {
        return None;
    }
    let name = types.get(&tag)?;
    Some((name.clone(), *sizes.get(name)?))
}

pub fn read_array_descriptor(
    data: &[u8], base: i64, system: i64, own: Option<i64>,
    types: &IndexMap<i64, String>, sizes: &HashMap<String, i64>, bound: Option<i64>,
) -> Result<Option<(i64, i64, String, i64)>, LayoutError> {
    if base.checked_add(40).is_none_or(|end| end > bound.unwrap_or(data.len() as i64))
        || signed_word(data, base)? == 0
    {
        return Ok(None);
    }
    let low = signed_word(data, base + 12)?;
    let high = signed_word(data, base + 16)?;
    let size = signed_word(data, base + 26)?;
    let element = elem_spell(
        signed_word(data, base + 32)?, signed_word(data, base + 34)?,
        system, own, types, sizes,
    );
    Ok(element.and_then(|(name, width)| {
        (high >= low && (high - low + 1).checked_mul(width) == Some(size))
            .then_some((low, high, name, size))
    }))
}

pub fn read_variable_record(
    data: &[u8], version: TpuVersion, kind: i64, info: i64,
) -> Result<Option<VariableRecord>, LayoutError> {
    let var_kind = match version {
        TpuVersion::Tp55 => 0x52,
        TpuVersion::Tp70 => 0x51,
    };
    if kind != var_kind {
        return Ok(None);
    }
    let flags = byte_at(data, info)?;
    if flags & !1 != 0 {
        return Ok(None);
    }
    let block = signed_word(data, info + 3)? / 8;
    let type_link = if version == TpuVersion::Tp70 && info + 11 <= data.len() as i64 {
        Some((signed_word(data, info + 7)?, signed_word(data, info + 9)?))
    } else {
        None
    };
    Ok(Some(VariableRecord { block, constant: flags & 1 != 0, type_link }))
}

/// Resolve members of a variable block, declining inconsistent layouts.
pub fn layout_variables(
    block: i64, size: i64, mut members: Vec<VariableMember>,
) -> Option<Vec<VarSym>> {
    members.sort();
    if members.first()?.offset != 0 {
        return None;
    }
    let ends = members.iter().skip(1).map(|member| member.offset)
        .chain(std::iter::once(size));
    members.iter().zip(ends).map(|(member, end)| {
        let fixed = member.resolved.as_ref().map(|(kind, size)| (kind.as_str(), *size))
            .or_else(|| member.tag.and_then(tag_kind));
        let (kind, width) = match fixed {
            Some(fixed) => fixed,
            None => ("", end.checked_sub(member.offset)?),
        };
        if width <= 0 || member.offset.checked_add(width)? > end {
            return None;
        }
        Some(VarSym {
            name: member.name.clone(),
            block,
            offset: member.offset,
            size: width,
            in_interface: member.in_interface,
            kind: kind.to_owned(),
            tag: member.tag.unwrap_or(0),
        })
    }).collect()
}

/// A data directory owner points to a Pascal string in a symbol record.
pub fn data_owner_name(data: &[u8], owner: i64) -> Option<String> {
    if owner <= 0 {
        return None;
    }
    let start = usize::try_from(owner).ok()?.checked_add(4)?;
    let len = usize::from(*data.get(start - 1)?);
    if len == 0 {
        return None;
    }
    let bytes = data.get(start..start.checked_add(len)?)?;
    Some(bytes.iter().copied().map(char::from).collect())
}

/// Decode the constant and variable directories without resolving symbol names.
pub fn read_data_blocks<'a>(
    data: &'a [u8], layout: &TpuLayout,
) -> Result<DataBlockTables<'a>, LayoutError> {
    let header = &layout.header;
    let constants = slice(data, layout.const_start, layout.const_start + header["const_size"]);
    let var_start = header["var_blocks"];
    let var_end = header.get("dll_list").copied().filter(|&offset| offset != 0)
        .unwrap_or(header["unit_list"]);
    let read = |start, end, contents: &'a [u8]| {
        let mut position = 0;
        (start..end).step_by(8).map(|offset: i64| {
            let size = word(data, offset as usize + 2)?;
            let owner = word(data, offset as usize + 6)?;
            let bytes = slice(contents, position, position + size);
            position += size;
            Ok(DataBlockRecord { size, owner, bytes })
        }).collect::<Result<Vec<_>, LayoutError>>()
    };
    Ok(DataBlockTables {
        constants: read(header["const_blocks"], var_start, constants)?,
        variables: read(var_start, var_end, &[])?,
    })
}

pub fn read_entries(
    data: &[u8],
    layout: &TpuLayout,
    version: TpuVersion,
) -> Result<Vec<Entry>, LayoutError> {
    let entry_size = match version {
        TpuVersion::Tp55 => 4,
        TpuVersion::Tp70 => 8,
    };
    let start = layout.header["entry_pts"] as usize;
    let end = layout.header["code_blocks"] as usize;
    (start..end).step_by(entry_size).enumerate().map(|(index, offset)| {
        let bytes = at(data, offset + entry_size - 4, 4)?;
        let block = as_word(bytes);
        Ok(Entry {
            index: index as i64,
            block: (block != 0xFFFF).then_some(block / 8),
            offset: as_word(&bytes[2..]),
        })
    }).collect()
}

/// Read hash buckets in file order, visiting each object at most once.
pub fn read_symbols(
    data: &[u8],
    table: i64,
) -> Result<Vec<(i64, i64, String, i64)>, LayoutError> {
    if table == 0 {
        return Ok(Vec::new());
    }
    let read_word = |offset| {
        let start = unpack_offset(data.len(), offset, 2)?;
        Ok::<_, LayoutError>(as_word(&data[start..]))
    };
    let count = read_word(table)? / 2 + 1;
    let mut symbols = Vec::new();
    let mut seen = HashSet::new();
    for bucket in 0..count {
        let mut next = read_word(table + 2 + 2 * bucket)?;
        while next != 0 && next + 4 <= data.len() as i64 && seen.insert(next) {
            let start = next as usize;
            let name_start = start + 4;
            let name_end = name_start + usize::from(data[start + 3]);
            let name = data[name_start..name_end.min(data.len())].iter()
                .copied().map(char::from).collect();
            symbols.push((next, i64::from(data[start + 2]), name, name_end as i64));
            next = as_word(&data[start..]);
        }
    }
    Ok(symbols)
}

pub struct SymbolTables {
    pub interface: HashSet<i64>,
    pub symbols: Vec<(i64, i64, String, i64)>,
    pub system_link: Option<i64>,
    pub unit_link: Option<i64>,
}

pub fn read_symbol_tables(
    data: &[u8], layout: &TpuLayout, version: TpuVersion, name: &str,
) -> Result<SymbolTables, LayoutError> {
    let interface_offset = layout.header["hashtable"];
    let full_offset = layout.header["full_hash"];
    let public = read_symbols(data, interface_offset)?;
    let interface = public.iter().map(|record| record.0).collect();
    let symbols = if full_offset == 0 || full_offset == interface_offset {
        public
    } else {
        read_symbols(data, full_offset)?
    };
    let (mut system_link, mut unit_link) = (None, None);
    if version == TpuVersion::Tp70 {
        let own_name = name.to_lowercase();
        for (_, kind, name, info) in &symbols {
            if *kind != 0x53 {
                continue;
            }
            let name = name.to_lowercase();
            if name == "system" {
                system_link = Some(*info);
            } else if !own_name.is_empty() && name == own_name {
                unit_link = Some(*info);
            }
        }
    }
    Ok(SymbolTables { interface, symbols, system_link, unit_link })
}

/// Find the compiled unit's name in its own symbol record.
pub fn unit_name(data: &[u8], layout: &TpuLayout) -> String {
    let start = layout.header["this_unit"] as usize + 4;
    if start >= data.len() {
        return String::new();
    }
    let end = start + usize::from(data[start - 1]);
    data[start..end.min(data.len())].iter().copied().map(char::from).collect()
}

pub struct LibraryUnit<'a> {
    pub name: String,
    pub offset: usize,
    pub bytes: &'a [u8],
    pub entries: usize,
    pub blocks: usize,
}

/// Code and dependencies used when preparing a unit for linking.
pub struct CodeUnit {
    pub name: String,
    pub blocks: Vec<Block>,
    pub entries: Vec<Entry>,
    pub units: IndexMap<i64, String>,
}

pub struct ParsedTpu {
    pub layout: TpuLayout,
    pub code: CodeUnit,
    pub code_symbols: CodeSymbols,
    pub data_symbols: DataSymbols,
    pub types: Vec<TypeSym>,
    pub typed_constants: Vec<ConstVarSym>,
    pub constants: Vec<u8>,
    pub source_lines: Option<i64>,
    pub build_time: Option<DosDateTime>,
    pub debug: bool,
    pub overlay: bool,
}

impl ParsedTpu {
    /// Validate the code references needed for source reconstruction and
    /// identify object-backed entries without disassembling the unit.
    pub(crate) fn source_partition(&self, version: TpuVersion) -> Result<HashSet<i64>, String> {
        let mut offsets = vec![None; self.code.blocks.len()];
        let mut shared = HashSet::new();
        for entry in &self.code.entries {
            let Some(block) = entry.block else { continue };
            let Some(offset) = offsets.get_mut(block as usize) else {
                return Err(format!("unit {}: entry {} references missing block {block}",
                    self.code.name, entry.index));
            };
            if offset.replace(entry.offset).is_some_and(|previous| previous != entry.offset) {
                shared.insert(block);
            }
        }
        let mut objects = HashSet::new();
        for proc in &self.code_symbols.procs {
            let Some(entry) = self.code.entries.get(proc.entry as usize) else {
                return Err(format!("unit {}: {} references missing entry {}",
                    self.code.name, proc.name, proc.entry));
            };
            let Some(block) = entry.block else { continue };
            if version == TpuVersion::Tp55 {
                continue;
            }
            if proc.code_type & 8 != 0 {
                objects.insert(proc.entry);
            } else if shared.contains(&block) {
                return Err(format!("unit {}: entry {} ({}) is not external but shares a block",
                    self.code.name, proc.entry, proc.name));
            }
        }
        if version == TpuVersion::Tp70 {
            if self.code.entries.first().and_then(|entry| entry.block).is_some_and(|block| shared.contains(&block)) {
                return Err(format!("unit {}: init shares a block", self.code.name));
            }
            // After excluding init and non-external procedures, shared
            // blocks contain only externals and their unnamed stand-ins.
            objects.extend(self.code.entries.iter().filter_map(|entry| {
                shared.contains(&entry.block?).then_some(entry.index)
            }));
        }
        Ok(objects)
    }
}

/// Point an empty TP 7.x initialization entry at a named procedure.
pub fn repoint_init(data: &[u8], name: &str) -> Option<Vec<u8>> {
    if TpuVersion::from_magic(data)? != TpuVersion::Tp70 {
        return None;
    }
    let parsed = read_tpu(data, TpuVersion::Tp70).ok()?;
    if parsed.code.entries.first()?.block.is_some() {
        return None;
    }
    let name = name.to_lowercase();
    let procedure = parsed.code_symbols.procs.iter().find(|p| p.name.to_lowercase() == name)?;
    copy_init_target(data, &parsed, procedure.entry)
}

/// When minting a patched unit from PAS+OBJ, discard only the checked
/// forwarding frame generated for the wrapper's single external call.
pub(crate) fn repoint_object_init(data: &[u8]) -> Option<Vec<u8>> {
    if TpuVersion::from_magic(data)? != TpuVersion::Tp70 {
        return None;
    }
    let parsed = read_tpu(data, TpuVersion::Tp70).ok()?;
    let init = parsed.code.entries.first()?;
    let body = parsed.code.blocks.get(init.block? as usize)?;
    // TP 7 checked frame, stack check, PUSH CS; CALL near, POP BP; RETF.
    let [check, call] = body.relocs.as_slice() else { return None };
    let unit = |offset| parsed.code.units.get(&offset).map(String::as_str);
    if init.offset != 0 || body.code != b"\x55\x89\xe5\x31\xc0\x9a\0\0\0\0\x0e\xe8\0\0\x5d\xcb"
        || unit(check.unit_num) != Some("System")
        || (check.offset, check.rtype, check.rblock, check.roffset)
            != (6, 0x30, 8 * crate::sysentries::system_stackcheck()["7.0"], 0)
        || unit(call.unit_num) != Some(parsed.code.name.as_str())
        || (call.offset, call.rtype, call.roffset) != (12, 0, 0)
    {
        return None;
    }
    let target = parsed.code_symbols.procs.iter().find(|p| 8 * p.entry == call.rblock)?;
    if target.num_args != 0 || target.code_type & 8 == 0 {
        return None;
    }
    copy_init_target(data, &parsed, target.entry)
}

fn copy_init_target(data: &[u8], parsed: &ParsedTpu, entry: i64) -> Option<Vec<u8>> {
    let index = usize::try_from(entry).ok()?;
    let block = parsed.code.entries.get(index)?.block?;
    if parsed.code.entries.first()?.block == Some(block) {
        return None;
    }
    let entries = usize::try_from(parsed.layout.header["entry_pts"]).ok()?;
    let source = entries.checked_add(index.checked_mul(8)?)?;
    let mut output = data.to_vec();
    output.get_mut(entries + 4..entries + 8)?
        .copy_from_slice(data.get(source + 4..source + 8)?);
    Some(output)
}

/// Decode a compiled unit using its detected format version.
pub fn read_tpu(data: &[u8], version: TpuVersion) -> Result<ParsedTpu, LayoutError> {
    let layout = read_layout(data, version)?;
    let header = &layout.header;
    let code = read_code_unit(data, &layout, version)?;
    let tables = read_symbol_tables(data, &layout, version, &code.name)?;
    let tp70 = version == TpuVersion::Tp70;
    let debug = !tp70 || header["line_lengths"] != header["sym_size"];
    let (types, type_names) = if tp70 {
        parse_interface_types(data, &tables.symbols, tables.system_link, tables.unit_link)?
    } else {
        (Vec::new(), IndexMap::new())
    };
    let code_symbols = read_code_symbols(data, version, debug, &code.name, &tables, &type_names)?;
    let constants = slice(data, layout.const_start, layout.const_start + header["const_size"]).to_vec();
    let overlay = tp70 && data.len() >= 0x30 && signed_word(data, 0x2E)? & 2 != 0;
    let data_symbols = read_data_symbols(data, &layout, version, &tables, &types, &type_names)?;
    let mut typed_constants = Vec::new();
    let mut source_lines = None;
    let mut build_time = None;
    if tp70 {
        let blobs: Vec<_> = data_symbols.const_blocks.iter().map(|block| block.data.as_slice()).collect();
        let declared = &data_symbols.constants;
        typed_constants = read_declared_constants(&blobs, declared).map_err(|_| LayoutError::MissingByte)?;
        let taken = code_symbols.procs.iter().map(|symbol| &symbol.name)
            .chain(data_symbols.variables.iter().map(|symbol| &symbol.name))
            .chain(code_symbols.constants.iter().map(|symbol| &symbol.name))
            .chain(typed_constants.iter().map(|symbol| &symbol.name))
            .chain(types.iter().map(|symbol| &symbol.name))
            .map(|name| name.to_lowercase()).collect();
        let constant_blocks: Vec<_> = data_symbols.const_blocks.iter()
            .map(|block| (block.data.as_slice(), block.size, block.in_interface)).collect();
        let relocs: Vec<Vec<_>> = code.blocks.iter().map(|block| {
            block.relocs.iter().filter(|reloc| reloc.rtype >> 6 == 3).map(|reloc| {
                (reloc.unit_num, "ds_const".to_owned(), reloc.rblock, reloc.roffset, reloc.offset)
            }).collect()
        }).collect();
        let code_blocks: Vec<_> = code.blocks.iter().zip(&relocs)
            .map(|(block, relocs)| (block.code.as_slice(), relocs.as_slice())).collect();
        let own_name = code.name.to_lowercase();
        let own_unit = code.units.iter().find(|(_, name)| name.to_lowercase() == own_name)
            .map(|(&id, _)| id);
        let occupied: HashSet<_> = declared.iter().map(|constant| constant.0).collect();
        typed_constants.extend(infer_constants(&taken, &constant_blocks, &code_blocks, own_unit, |block| {
            Ok::<_, LayoutError>(occupied.contains(&block))
        })?);
        let sizes: Vec<_> = data_symbols.const_blocks.iter().map(|block| block.size).collect();
        typed_constants = retain_tiled_constants(typed_constants, &sizes);

        let line_start = header["line_count"];
        if header["line_lengths"] - line_start == 6 {
            let count = signed_word(data, line_start + 4)?;
            source_lines = (1..=30000).contains(&count).then_some(count);
        }
        if !code.name.is_empty() {
            let filename = format!("{}.PAS", code.name.to_uppercase());
            build_time = read_file_records(slice(data, header["src_name"], line_start))
                .and_then(|records| records.into_iter().find(|record| {
                    record.kind == 0x04 && record.name.to_uppercase() == filename
                })).and_then(|record| record.modified);
        }
    }
    Ok(ParsedTpu {
        layout, code, code_symbols, data_symbols, types, typed_constants, constants,
        source_lines, build_time, debug, overlay,
    })
}

pub fn read_code_unit(
    data: &[u8], layout: &TpuLayout, version: TpuVersion,
) -> Result<CodeUnit, LayoutError> {
    let blocks = read_code_blocks(data, layout)?;
    let entries = read_entries(data, layout, version)?;
    let units = read_units(data, layout, version)?;
    Ok(CodeUnit { name: unit_name(data, layout), blocks, entries, units })
}

fn library_header(data: &[u8]) -> Option<(String, usize, usize)> {
    let version = TpuVersion::from_magic(data)?;
    let CodeUnit { name, blocks, entries, .. } = read_tpu(data, version).ok()?.code;
    if name.is_empty() || name.contains(['/', '\\', ':', '\0']) {
        return None;
    }
    Some((name, entries.len(), blocks.len()))
}

/// Locate compiled units and validate their physical layout as standalone slices.
pub fn split_library(data: &[u8]) -> Result<Vec<LibraryUnit<'_>>, String> {
    let images: Vec<_> = unit_offsets(data).filter_map(|offset| {
        let (name, _, _) = library_header(&data[offset..])?;
        Some((offset, name))
    }).collect();
    if images.is_empty() {
        return Err("not a TPL library: no unit image found".into());
    }
    images.iter().enumerate().map(|(index, (offset, name))| {
        let end = images.get(index + 1).map_or(data.len(), |(offset, _)| *offset);
        let bytes = &data[*offset..end];
        let (parsed_name, entries, blocks) = library_header(bytes)
            .ok_or_else(|| format!("not a TPL library: {name} slice fails to re-parse"))?;
        if parsed_name.to_lowercase() != name.to_lowercase() {
            return Err(format!("not a TPL library: {name} slice re-parses as {parsed_name}"));
        }
        Ok(LibraryUnit { name: name.clone(), offset: *offset, bytes, entries, blocks })
    }).collect()
}

/// Replace the matching stock unit so the compiler finds it in the library.
pub fn splice_library_unit(library: &[u8], replacement: &[u8]) -> Option<Vec<u8>> {
    let (name, _, _) = library_header(replacement)?;
    let unit = split_library(library).ok()?.into_iter()
        .find(|unit| unit.name.eq_ignore_ascii_case(&name))?;
    let mut output = Vec::new();
    output.extend_from_slice(&library[..unit.offset]);
    output.extend_from_slice(replacement);
    output.extend_from_slice(&library[unit.offset + unit.bytes.len()..]);
    Some(output)
}

/// Direct dependencies keyed by the offsets used in relocation records.
pub fn read_units(
    data: &[u8],
    layout: &TpuLayout,
    version: TpuVersion,
) -> Result<IndexMap<i64, String>, LayoutError> {
    let prefix = match version {
        TpuVersion::Tp55 => 2,
        TpuVersion::Tp70 => 4,
    };
    let start = layout.header["unit_list"] as usize;
    let stop = layout.header["src_name"] as usize;
    let mut position = start;
    let mut units = IndexMap::new();
    while position < stop {
        let length = *data.get(position + prefix).ok_or(LayoutError::MissingByte)?;
        let lo = position + prefix + 1;
        let hi = lo + usize::from(length);
        let name = data[lo..hi.min(data.len())].iter().copied().map(char::from).collect();
        units.insert((position - start) as i64, name);
        position = hi;
    }
    Ok(units)
}

fn dos_date_time(time: u16, date: u16) -> Option<DosDateTime> {
    let year = i32::from(date >> 9) + 1980;
    let hour = (time >> 11) as u8;
    let minute = ((time >> 5) & 63) as u8;
    let second = ((time & 31) * 2) as u8;
    let month = ((date >> 5) & 15) as u8;
    let day = (date & 31) as u8;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + u8::from(leap),
        _ => return None,
    };
    if day == 0 || day > days || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some(DosDateTime { year, month, day, hour, minute, second })
}

/// Parse a source-file record section, declining the whole section on corruption.
pub fn read_file_records(mut section: &[u8]) -> Option<Vec<FileRecord>> {
    let mut records = Vec::new();
    while !section.is_empty() {
        let header = section.get(..8)?;
        let length = usize::from(header[7]);
        let name = section.get(8..8 + length)?;
        if !name.is_ascii() {
            return None;
        }
        let time = u16::from_le_bytes([header[3], header[4]]);
        let date = u16::from_le_bytes([header[5], header[6]]);
        let modified = if time == 0 && date == 0 {
            None
        } else {
            Some(dos_date_time(time, date)?)
        };
        records.push(FileRecord {
            kind: i64::from(header[0]),
            name: String::from_utf8_lossy(name).into_owned(),
            modified,
        });
        section = &section[8 + length..];
    }
    Some(records)
}

/// Predefined type tags (probe T1): (TPC name, bytes).
pub fn tag_kind(tag: i64) -> Option<(&'static str, i64)> {
    match tag {
        0x02 => Some(("ShortInt", 1)),
        0x16 => Some(("Byte", 1)),
        0x72 => Some(("Boolean", 1)),
        0xCE => Some(("Char", 1)),
        0x2A => Some(("Integer", 2)),
        0x3E => Some(("Word", 2)),
        0x52 => Some(("LongInt", 4)),
        0xAE => Some(("Pointer", 4)),
        0xFA => Some(("Real", 6)),
        0x8A => Some(("file", 128)),
        0x96 => Some(("Text", 256)),
        _ => None,
    }
}

pub(crate) fn passing(byte: u8) -> Option<&'static str> {
    match byte {
        0x02 => Some("value"),
        0x06 => Some("var"),
        0x42 => Some("const"),
        _ => None,
    }
}

pub(crate) fn signature_fits(len: usize, info: i64, nargs: i64) -> bool {
    nargs >= 0 && 5_i64.checked_mul(nargs)
        .and_then(|size| size.checked_add(info)?.checked_add(24))
        .is_some_and(|end| end <= len as i64)
}

pub fn read_proc_signature(
    data: &[u8],
    info: i64,
    nargs: i64,
    debug: bool,
    system: Option<i64>,
    own: Option<i64>,
    typemap: Option<&IndexMap<i64, String>>,
) -> Result<Option<ProcSig>, LayoutError> {
    if !signature_fits(data.len(), info, nargs) {
        return Ok(None);
    }
    let result = signed_word(data, info + 18)?;
    let mut params = Vec::new();
    let (result_tag, result_kind) = if let (Some(system), Some(own)) = (system, own) {
        let kind_of = |tag: i64, scope| {
            if scope == system {
                if !matches!(tag & 0xFF00, 0x0000 | 0x0100) {
                    return None;
                }
                let kind = match tag & 0xFF {
                    0x82 => "",
                    0xBA => "string",
                    predefined => tag_kind(predefined)?.0,
                };
                Some(kind.to_owned())
            } else if scope == own {
                typemap?.get(&tag).cloned()
            } else {
                None
            }
        };
        let scope = signed_word(data, info + 20)?;
        let result_kind = if result == 0 && scope == 0 {
            String::new()
        } else if result != 0 {
            let Some(kind) = kind_of(result, scope) else { return Ok(None) };
            kind
        } else {
            return Ok(None);
        };
        for index in 0..nargs {
            let start = info + 24 + 5 * index;
            let tag = signed_word(data, start)?;
            let scope = signed_word(data, start + 2)?;
            let Some(pass) = passing(byte_at(data, start + 4)?) else { return Ok(None) };
            let Some(kind) = kind_of(tag, scope) else { return Ok(None) };
            params.push(ProcParam { tag, kind, passing: pass.to_owned() });
        }
        (result, result_kind)
    } else {
        let scope = if debug { [0xFE, 0] } else { [0xFC, 0] };
        let flags = slice(data, info + 20, info + 22);
        let result_kind = if result == 0 && flags == [0, 0] {
            String::new()
        } else if result != 0 && result <= 0x1FF && flags == scope {
            let Some((kind, _)) = tag_kind(result & 0xFF) else { return Ok(None) };
            kind.to_owned()
        } else {
            return Ok(None);
        };
        for index in 0..nargs {
            let start = info + 24 + 5 * index;
            let tag = i64::from(byte_at(data, start)?);
            let high = byte_at(data, start + 1)?;
            let Some((kind, _)) = tag_kind(tag) else { return Ok(None) };
            let Some(pass) = passing(byte_at(data, start + 4)?) else { return Ok(None) };
            if slice(data, start + 2, start + 4) != scope || high > 1 {
                return Ok(None);
            }
            params.push(ProcParam { tag, kind: kind.to_owned(), passing: pass.to_owned() });
        }
        (result & 0xFF, result_kind)
    };
    Ok(Some(ProcSig { result_tag, result_kind, params }))
}
