//! Physical layout of a Turbo Pascal compiled unit.

use indexmap::IndexMap;
use std::collections::HashSet;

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

    fn fields(self) -> &'static [&'static str] {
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

fn signed_word(data: &[u8], offset: i64) -> Result<i64, LayoutError> {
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

fn library_header(data: &[u8]) -> Option<(String, usize, usize)> {
    let version = TpuVersion::from_magic(data)?;
    let layout = read_layout(data, version).ok()?;
    let name = unit_name(data, &layout);
    if name.is_empty() || name.contains(['/', '\\', ':', '\0']) {
        return None;
    }
    read_units(data, &layout, version).ok()?;
    read_code_blocks(data, &layout).ok()?;
    let entries = read_entries(data, &layout, version).ok()?;
    Some((name, entries.len(), layout.blocks.len()))
}

/// Locate compiled units and validate their physical layout as standalone slices.
pub fn split_library(data: &[u8]) -> Result<Vec<LibraryUnit<'_>>, String> {
    let images: Vec<_> = data.windows(4).enumerate().filter_map(|(offset, magic)| {
        TpuVersion::from_magic(magic)?;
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
