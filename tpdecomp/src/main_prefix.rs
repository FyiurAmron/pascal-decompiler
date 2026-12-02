//! Preserve a main code prefix larger than TPC's statement part.
//!
//! The program's OMF is linked at the end of its code segment. Move it
//! before entry after linking, retaining the segment-relative operands in
//! the raw main. See `probes/py/large_prefix_probe.py`.

use indexmap::IndexMap;

pub(crate) const OBJECT: &str = "TPDPFX.OBJ";
pub(crate) const PUBLIC: &str = "TPDPFX";
pub(crate) const NOTE: &str = "{ tpdecomp pre-entry object: ";

pub(crate) struct PrefixPlacement {
    pub size: usize,
    /// Offset in the stock compiler's program code, before moving the object.
    pub anchor: usize,
    /// Bytes shadowed by `dw offset TPDPFX`; None for an appended word.
    pub shadow: Option<u16>,
}

impl PrefixPlacement {
    pub(crate) fn note(&self) -> String {
        let word = self.shadow.map_or_else(|| "-".into(), |word| format!("{word:04X}"));
        format!("{NOTE}{:04X} {:04X} {word} }}", self.size, self.anchor)
    }

    pub(crate) fn from_source(source: &str) -> Result<Option<Self>, String> {
        let Some(line) = source.lines().find_map(|line| line.trim().strip_prefix(NOTE)) else {
            return Ok(None);
        };
        let parse = || {
            let mut fields = line.strip_suffix('}')?.split_whitespace();
            let size = usize::from_str_radix(fields.next()?, 16).ok()?;
            let anchor = usize::from_str_radix(fields.next()?, 16).ok()?;
            let shadow = match fields.next()? {
                "-" => None,
                value => Some(u16::from_str_radix(value, 16).ok()?),
            };
            (size != 0 && fields.next().is_none()).then_some(Self { size, anchor, shadow })
        };
        parse().map(Some).ok_or_else(|| "invalid main prefix placement note".into())
    }
}

pub(crate) fn object(
    bytes: &[u8], relocations: IndexMap<i64, Option<String>>,
) -> Result<Vec<u8>, String> {
    crate::omf::make_binary_object(
        bytes, PUBLIC, 0x400, 0, relocations, IndexMap::new(), "CODE", 0x28,
        IndexMap::new(), IndexMap::new(), 0, Vec::new(), Vec::new(), None,
    ).map_err(|error| error.to_string())
}

pub(crate) fn place(
    executable: &mut Vec<u8>, map: &mut Vec<u8>, placement: PrefixPlacement,
) -> Result<(), String> {
    let invalid = || "linked main prefix has an unexpected layout".to_owned();
    let mz = crate::mz::parse_mz_bytes(executable).map_err(|_| invalid())?;
    let text: String = map.iter().copied().map(char::from).collect();
    let parsed = crate::mapfile::parse_map_text(&text).map_err(|_| invalid())?;
    let mut objects = parsed.publics.iter().filter_map(|(&(cs, offset), name)| {
        (cs == mz.cs && name.eq_ignore_ascii_case(PUBLIC)).then_some(offset as usize)
    });
    let object_start = objects.next().ok_or_else(invalid)?;
    let (main_start, main_end) = crate::mz::main_segment(&mz);
    let main_start = main_start as usize;
    let main_end = main_end as usize;
    let object_end = object_start.checked_add(placement.size).ok_or_else(invalid)?;
    let anchor = placement.anchor;
    let code = mz.image.get(main_start..main_end).ok_or_else(invalid)?;
    if objects.next().is_some() || mz.ip != 0 || object_end.div_ceil(16) * 16 != code.len()
        || anchor.checked_add(2).is_none_or(|end| end > object_start)
        || code[anchor..anchor + 2] != (object_start as u16).to_le_bytes()
        || code[object_end..].iter().any(|&byte| byte != 0)
    {
        return Err(invalid());
    }

    let removed = usize::from(placement.shadow.is_none()) * 2;
    let new_main_end = main_start + (object_end - removed).div_ceil(16) * 16;
    let trimmed = main_end - new_main_end;
    let paragraphs = (trimmed / 16) as i64;
    let shift_segment = |segment: i64| {
        if segment >= (main_end / 16) as i64 { segment - paragraphs } else { segment }
    };
    let shift_offset = |offset: usize| {
        if offset >= object_start {
            offset - object_start
        } else {
            offset + placement.size - if offset >= anchor + 2 { removed } else { 0 }
        }
    };
    let mut image = Vec::with_capacity(mz.image.len() - trimmed);
    image.extend_from_slice(&mz.image[..main_start]);
    image.extend_from_slice(&code[object_start..object_end]);
    image.extend_from_slice(&code[..anchor]);
    if let Some(word) = placement.shadow {
        image.extend_from_slice(&word.to_le_bytes());
    }
    image.extend_from_slice(&code[anchor + 2..object_start]);
    image.resize(new_main_end, 0);
    image.extend_from_slice(&mz.image[main_end..]);

    let word = |data: &[u8], at: usize| -> u16 {
        u16::from_le_bytes([data[at], data[at + 1]])
    };
    let write = |data: &mut [u8], at: usize, value: u16| {
        data[at..at + 2].copy_from_slice(&value.to_le_bytes());
    };
    let header_size = usize::from(word(executable, 8)) * 16;
    let reloc_start = usize::from(word(executable, 24));
    if header_size > executable.len() || header_size < 28
        || reloc_start + mz.relocs.len() * 4 > header_size
    {
        return Err(invalid());
    }
    let mut header = executable[..header_size].to_vec();
    write(&mut header, 20, placement.size.try_into().map_err(|_| invalid())?);
    write(&mut header, 14, shift_segment(mz.ss) as u16);
    let filesize = header_size + image.len();
    write(&mut header, 2, (filesize % 512) as u16);
    write(&mut header, 4, filesize.div_ceil(512).try_into().map_err(|_| invalid())?);
    let mut relocations = Vec::with_capacity(mz.relocs.len());
    for (holder, offset) in mz.relocs {
        let offset = offset as usize;
        if holder == mz.cs && ((anchor.saturating_sub(1)..anchor + 2).contains(&offset)
            || offset == object_start - 1 || offset + 2 > object_end)
        {
            return Err(invalid());
        }
        let new_offset = if holder == mz.cs { shift_offset(offset) } else { offset };
        let new_holder = shift_segment(holder);
        let site = new_holder as usize * 16 + new_offset;
        let value = image.get(site..site + 2).ok_or_else(invalid)?;
        let target = shift_segment(i64::from(u16::from_le_bytes([value[0], value[1]])));
        write(&mut image, site, target as u16);
        relocations.push((new_holder as u16, u16::try_from(new_offset).map_err(|_| invalid())?));
    }
    // Rotation exchanges the two runs of main-segment relocation entries.
    relocations.sort_by_key(|&(holder, offset)| (holder, offset));
    for (index, (holder, offset)) in relocations.into_iter().enumerate() {
        write(&mut header, reloc_start + index * 4, offset);
        write(&mut header, reloc_start + index * 4 + 2, holder);
    }
    header.extend(image);
    *executable = header;
    *map = crate::mapfile::place_main_prefix(&text, main_start, main_end, trimmed, removed, placement.size, shift_offset)
        .chars().map(|ch| ch as u8).collect();
    Ok(())
}
