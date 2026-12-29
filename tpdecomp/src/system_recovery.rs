//! Recover the implicit System unit matching an EXE's linked block layout.

use std::collections::HashSet;
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::bundle_render::BundleFiles;
use crate::mz::Mz;
use crate::tpu_layout::{read_tpu, split_library, ParsedTpu, TpuVersion};

pub const ALIAS_NOTE: &str =
    "{ System unit segment: symbol-only alias, stock System provides the bytes }";
pub const LINKED_NOTE: &str = "{ System unit segment: binary object kept for linking, never decoded }";
const DOCUMENTARY_NOTE: &str = "{ documentation only: System unit equivalent, never linked }";
pub const SYSTEM_LINK_FILE: &str = "SYSLINK.PAS";
pub const SYSTEM_LINK_NOTE: &str = "{ Symbol-only link to the recovered SYSTEM.TPU layout }";
const SYSTEM_STUB: &str = "_TPDSYS";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemPlacement {
    Linked,
    Documentary,
    Alias,
}

fn base_object(public: &str) -> Result<Vec<u8>, String> {
    crate::omf::make_binary_object(
        &[], public, 0x400, 0, IndexMap::new(), IndexMap::new(), "CODE", 0x28,
        IndexMap::new(), IndexMap::new(), 0, Vec::new(), Vec::new(), None,
    ).map_err(|error| format!("OBJ {public}: {error}"))
}

/// Decide whether the extracted System is needed by source or linked OMF.
pub fn place_system_unit<'a>(
    unit: &str, public: &str, extras: &'a IndexMap<String, i64>,
    consumers: impl IntoIterator<Item = &'a str>, pinned: bool, alias_evidence: Option<&str>,
    runtime_data_head: bool,
) -> SystemPlacement {
    if pinned {
        return SystemPlacement::Linked;
    }
    let qualified = format!("{unit}.");
    let mut demanded = false;
    for source in consumers {
        if source.contains(&qualified) {
            return SystemPlacement::Linked;
        }
        demanded |= source.contains(public) || extras.keys().any(|name| source.contains(name));
    }
    if !demanded {
        SystemPlacement::Documentary
    } else if (extras.is_empty() || runtime_data_head) && alias_evidence.is_some_and(|note| {
        crate::ledger::stock_evidence_units(note) == ["System"]
    }) {
        SystemPlacement::Alias
    } else {
        SystemPlacement::Linked
    }
}

impl SystemPlacement {
    fn note(self) -> &'static str {
        match self {
            Self::Linked => LINKED_NOTE,
            Self::Documentary => DOCUMENTARY_NOTE,
            Self::Alias => ALIAS_NOTE,
        }
    }

    /// Update the extracted pair and all consumers for the chosen placement.
    pub fn apply(
        self, unit: &str, public: &str,
        sources: &mut IndexMap<String, String>, binaries: &mut IndexMap<String, Vec<u8>>,
    ) -> Result<(), String> {
        let pas = format!("{unit}.PAS");
        let obj = format!("{unit}.OBJ");
        match self {
            Self::Linked => {}
            Self::Documentary => {
                if let Some(mut source) = sources.shift_remove(&pas) {
                    source = source.replace(&format!("unit {unit};"), &format!("unit _{unit};"))
                        .replace(&format!("{{$L {obj}}}"), &format!("{{$L _{obj}}}"))
                        .replacen(LINKED_NOTE, self.note(), 1);
                    sources.insert(format!("_{pas}"), source);
                }
                if let Some(object) = binaries.shift_remove(&obj) {
                    binaries.insert(format!("_{obj}"), object);
                }
                // A patched TPU binds System internally. When its wrapper
                // is compiled from PAS+OBJ instead, the OBJ still needs the
                // segment public, without the documentary System bytes.
                // A program has one System, so the audit-only stub has a fixed name.
                let alias = SYSTEM_STUB;
                let mut needed = false;
                for (file, source) in sources.iter_mut() {
                    let wrapper = file.strip_suffix(".PAS").is_some_and(|stem| {
                        binaries.contains_key(&format!("{stem}.OBJ")) && crate::ledger::patch_tag_name(source).is_some()
                    });
                    if wrapper {
                        needed |= Self::rewrite_uses(source, unit, Some(alias));
                    } else {
                        self.update_uses(source, unit);
                    }
                }
                if needed {
                    if sources.keys().chain(binaries.keys()).any(|name| {
                        name.split('.').next().is_some_and(|stem| stem.eq_ignore_ascii_case(alias))
                    }) {
                        return Err(format!("System base alias conflicts with unit {alias}"));
                    }
                    let source = format!("unit {alias};\ninterface\nprocedure {public};\n{{$L {alias}.OBJ}}\n\
                        implementation\nprocedure {public}; external;\nend.\n");
                    sources.insert(format!("{alias}.PAS"), source);
                    binaries.insert(format!("{alias}.OBJ"), base_object(public)?);
                }
            }
            Self::Alias => {
                let empty = base_object(public)?;
                if let Some(source) = sources.get_mut(&pas) {
                    *source = source.replacen(LINKED_NOTE, self.note(), 1);
                }
                if let Some(object) = binaries.get_mut(&obj) {
                    *object = empty;
                }
            }
        }
        Ok(())
    }

    /// Remove a documentary unit from generated uses clauses.
    pub(crate) fn update_uses(self, source: &mut String, unit: &str) {
        if self == Self::Documentary {
            Self::rewrite_uses(source, unit, None);
        }
    }

    fn rewrite_uses(source: &mut String, unit: &str, replacement: Option<&str>) -> bool {
        static USES: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?m)^([ \t]*)uses[ \t]+([^;\r\n]+);[ \t]*(?:\r?\n|$)").unwrap()
        });
        let mut changed = false;
        let updated = USES.replace_all(source, |caps: &regex::Captures<'_>| {
            if !caps[2].split(',').any(|name| name.trim() == unit) {
                return caps[0].to_owned();
            }
            changed = true;
            let names: Vec<_> = caps[2].split(',').map(str::trim).filter(|name| !name.is_empty())
                .filter_map(|name| if name == unit { replacement } else { Some(name) }).collect();
            if names.is_empty() {
                String::new()
            } else {
                format!("{}uses {};\n", &caps[1], names.join(", "))
            }
        });
        if let std::borrow::Cow::Owned(updated) = updated {
            *source = updated;
        }
        changed
    }
}

fn system_unit(library: &[u8]) -> Option<(&[u8], ParsedTpu)> {
    let unit = split_library(library).ok()?.into_iter()
        .find(|unit| unit.name.eq_ignore_ascii_case("System"))?;
    let stock = read_tpu(unit.bytes, TpuVersion::Tp70).ok()?;
    Some((unit.bytes, stock))
}

fn segment(image: &Mz, paragraph: i64) -> Option<&[u8]> {
    let (_, end) = image.relocation_segment_ranges().into_iter()
        .find(|&(start, _)| start == paragraph)?;
    image.image.get((paragraph * 16) as usize..(end * 16).min(image.image.len() as i64) as usize)
}

fn aligned(size: usize) -> usize {
    (size + 15) & !15
}

fn placements(unit: &ParsedTpu, segment: &[u8]) -> Option<IndexMap<i64, usize>> {
    let mut placed = IndexMap::new();
    let mut cursor = 0;
    for block in &unit.code.blocks {
        let size = usize::try_from(block.size).ok()?;
        if size == 0 || block.code.len() != size {
            continue;
        }
        let Some(linked) = segment.get(cursor..cursor + size) else { continue };
        let mut masked = HashSet::new();
        for reloc in &block.relocs {
            let width = if (reloc.rtype >> 4) & 3 == 3 { 4 } else { 2 };
            masked.extend(reloc.offset..reloc.offset + width);
        }
        if block.code.iter().zip(linked).enumerate().all(|(offset, (stock, linked))| {
            stock == linked || masked.contains(&(offset as i64))
        }) {
            placed.insert(block.index, cursor);
            cursor += size;
        }
    }
    (placed.contains_key(&0) && aligned(cursor) == segment.len()
        && segment[cursor..].iter().all(|&byte| byte == 0)).then_some(placed)
}

fn word(data: &[u8], offset: usize) -> Option<i64> {
    let pair: [u8; 2] = data.get(offset..offset + 2)?.try_into().ok()?;
    Some(i64::from(u16::from_le_bytes(pair)))
}

fn words(out: &mut [u8], offset: i64, values: &[i64]) -> Option<()> {
    let mut offset = usize::try_from(offset).ok()?;
    for &value in values {
        out.get_mut(offset..offset + 2)?.copy_from_slice(&u16::try_from(value).ok()?.to_le_bytes());
        offset += 2;
    }
    Some(())
}

fn coalesce_startup(stock: &[u8], unit: &ParsedTpu, selected: &IndexMap<i64, usize>) -> Option<Vec<u8>> {
    let kept: Vec<_> = unit.code.blocks.iter().filter(|block| selected.contains_key(&block.index)).collect();
    let header = &unit.layout.header;
    let mut out = stock.to_vec();
    for entry in &unit.code.entries {
        if let Some(offset) = entry.block.and_then(|block| selected.get(&block)) {
            words(&mut out, header["entry_pts"] + 8 * entry.index + 4, &[0, *offset as i64 + entry.offset])?;
        }
    }
    let mut code = Vec::new();
    let mut relocs = Vec::new();
    for block in &unit.code.blocks {
        let single = [block];
        let members: &[_] = if block.index == 0 {
            &kept[..]
        } else if selected.contains_key(&block.index) {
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
                    if let Some(base) = selected.get(&(target / 8)) {
                        offset += *base as i64;
                        target = 0;
                    }
                }
                relocs.extend([reloc.unit_num as u8, reloc.rtype as u8]);
                let at = reloc.offset + selected.get(&member.index).copied().unwrap_or(0) as i64;
                for value in [target, offset, at] {
                    relocs.extend(u16::try_from(value).ok()?.to_le_bytes());
                }
            }
        }
        words(&mut out, header["code_blocks"] + block.index * 8 + 2,
            &[members.iter().map(|member| member.size).sum(), (relocs.len() - start) as i64])?;
    }
    let reloc_start = usize::try_from(unit.layout.reloc_start).ok()?;
    let reloc_end = reloc_start.checked_add(header["reloc_size"] as usize)?.min(out.len());
    out.splice(reloc_start.min(out.len())..reloc_end, relocs);
    let code_start = usize::try_from(unit.layout.code_start).ok()?;
    let code_end = code_start.checked_add(header["code_size"] as usize)?.min(out.len());
    out.splice(code_start.min(out.len())..code_end, code);
    Some(out)
}

/// Far pointers in the initialized data: offset, target segment and offset.
pub(crate) fn data_pointers(image: &Mz, data_paragraph: i64) -> Vec<(usize, i64, i64)> {
    let base = data_paragraph * 16;
    let mut pointers: Vec<_> = image.reloc_linear().into_iter().filter(|&site| site >= base + 2).filter_map(|site| {
        let at = usize::try_from(site - 2).ok()?;
        Some((at - base as usize, word(&image.image, at + 2)?, word(&image.image, at)?))
    }).collect();
    pointers.sort_unstable();
    pointers
}

pub struct RecoveredSystem<'a> {
    pub(crate) data_paragraph: i64,
    pub tpu: Vec<u8>,
    pub data_prefix: &'a [u8],
    /// Offsets in the prefix and targets of its far pointers.
    pub pointers: Vec<(usize, i64, i64)>,
    pub stack: i64,
}

/// Recover System's retained blocks and the linked data before its constants.
pub fn recover_system<'a>(image: &'a Mz, paragraph: i64, library: &[u8]) -> Option<RecoveredSystem<'a>> {
    let code = segment(image, paragraph)?;
    let (stock, unit) = system_unit(library)?;
    let placed = placements(&unit, code)?;
    let mut base = None;
    for (&index, &offset) in &placed {
        for reloc in &unit.code.blocks.get(index as usize)?.relocs {
            if reloc.rtype == 0xD0 && reloc.unit_num == 0 && reloc.rblock == 0 {
                let at = offset.checked_add(usize::try_from(reloc.offset).ok()?)?;
                let current = word(code, at)? - reloc.roffset;
                if base.replace(current).is_some_and(|prior| current != prior) {
                    return None;
                }
            }
        }
    }
    let base = usize::try_from(base.filter(|&base| base >= 2)?).ok()?;
    let end = (paragraph * 16) as usize + code.len();
    let data = image.image.get(end..)?;
    let const_block = unit.layout.header["const_blocks"];
    if const_block >= unit.layout.header["var_blocks"] {
        return None;
    }
    let const_size = usize::try_from(word(stock, const_block as usize + 2)?).ok()?;
    let constants = unit.constants.get(..const_size.min(unit.constants.len()))?;
    if base >= data.len() || !data[base..].starts_with(constants) {
        return None;
    }
    Some(RecoveredSystem {
        data_paragraph: end as i64 / 16,
        tpu: coalesce_startup(stock, &unit, &placed)?,
        data_prefix: &data[..base],
        pointers: data_pointers(image, end as i64 / 16).into_iter().filter(|&(at, _, _)| at < base).collect(),
        stack: image.sp,
    })
}

pub struct StockCoverage {
    pub kept: usize,
    pub required: usize,
    pub missing: Vec<i64>,
    pub calls: usize,
    pub calls_to_missing: usize,
    pub byte_perfect: bool,
}

impl StockCoverage {
    pub fn annotate_bundle(&self, bundle: &mut BundleFiles) {
        if let Some(text) = bundle.sources.get_mut(SYSTEM_LINK_FILE) {
            let marker = format!("{SYSTEM_LINK_NOTE}\n{{ Stock System coverage: {}/{} blocks }}",
                self.kept, self.required);
            *text = text.replacen(SYSTEM_LINK_NOTE, &marker, 1);
        }
    }
}

/// Count original blocks and call sites retained by a link using the stock library.
pub fn stock_coverage(
    original_exe: &[u8], linked_exe: &[u8], original_paragraph: i64, linked_paragraph: i64, library: &[u8],
) -> Option<StockCoverage> {
    let original = crate::mz::parse_mz_bytes(original_exe).ok()?;
    let linked = crate::mz::parse_mz_bytes(linked_exe).ok()?;
    let (_, unit) = system_unit(library)?;
    let required = placements(&unit, segment(&original, original_paragraph)?)?;
    let kept = placements(&unit, segment(&linked, linked_paragraph)?)?;
    let mut missing: Vec<_> = required.keys().copied().filter(|index| !kept.contains_key(index)).collect();
    missing.sort_unstable();
    let mut calls = 0;
    let mut calls_to_missing = 0;
    for site in original.reloc_linear() {
        if site < 3 || site >= original_paragraph * 16 {
            continue;
        }
        let site = site as usize;
        if original.image.get(site - 3) != Some(&0x9A) || word(&original.image, site)? != original_paragraph {
            continue;
        }
        let target = word(&original.image, site - 2)? as usize;
        for (&index, &start) in &required {
            let size = unit.code.blocks.get(index as usize)?.size as usize;
            if (start..start + size).contains(&target) {
                calls += 1;
                calls_to_missing += usize::from(missing.binary_search(&index).is_ok());
                break;
            }
        }
    }
    Some(StockCoverage { kept: required.len() - missing.len(), required: required.len(),
        missing, calls, calls_to_missing, byte_perfect: original_exe == linked_exe })
}

pub(crate) fn initialized_prefix_source(prefix: &[u8]) -> String {
    let mut source = format!("unit TPDLOW;\ninterface\nconst LinkedLowBytes: array[0..{}] of Byte = (\n", prefix.len() - 1);
    for (index, row) in prefix.chunks(16).enumerate() {
        if index != 0 {
            source.push_str(",\n");
        }
        source.push_str("  ");
        source.push_str(&row.iter().map(u8::to_string).collect::<Vec<_>>().join(","));
    }
    source.push_str("\n);\nimplementation\nend.\n");
    source
}

/// Remove the fields below `base` from the data block of the program.
pub(crate) fn trim_data_block(source: &str, base: i64) -> Option<String> {
    static FIELD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^  ([BFGP])([0-9A-F]{4}): ").unwrap());
    let lines: Vec<_> = source.split('\n').collect();
    let first = lines.iter().position(|line| *line == "var")?;
    let end = first + 1 + lines[first + 1..].iter().position(|line| !line.starts_with(' '))?;
    let fields: Vec<_> = (first + 1..end).filter_map(|index| {
        let found = FIELD.captures(lines[index])?;
        Some((index, found[1].to_owned(), i64::from_str_radix(&found[2], 16).ok()?))
    }).collect();
    let mut out: Vec<String> = lines[..first].iter().map(|line| (*line).to_owned()).collect();
    let mut kept = Vec::new();
    for (position, (index, prefix, offset)) in fields.iter().enumerate() {
        if *offset >= base {
            kept.extend(lines[*index..end].iter().map(|line| (*line).to_owned()));
            break;
        }
        if !matches!(prefix.as_str(), "F" | "P") {
            return None;
        }
        let next = fields.get(position + 1)?.2;
        if next > base {
            kept.push(format!("  F{base:04X}: array[0..{}] of Byte;", next - base - 1));
        }
    }
    if !kept.is_empty() {
        out.extend(lines[first..fields.first()?.0].iter().map(|line| (*line).to_owned()));
        out.extend(kept);
    }
    out.extend(lines[end..].iter().map(|line| (*line).to_owned()));
    Some(out.join("\n"))
}

/// Declare initialized data with far pointers, such as the method tables
/// of objects, as one typed constant.
pub(crate) fn restore_pointer_prefix(
    image: &Mz, sources: &mut IndexMap<String, String>, main_file: &str, system: &RecoveredSystem<'_>, base: i64,
) -> Option<()> {
    static MOV_IMMEDIATE: LazyLock<Regex> = LazyLock::new(|| Regex::new(
        r"(?m)^ +mov (?:ax|bx|cx|dx|si|di), (?:([0-9A-F]+)h|([0-9]))[ \t]*$",
    ).unwrap());
    let main = crate::exe::decode_main(image);
    let body = crate::exe::split_main(&main.instructions, true)
        .map_or(main.instructions.as_slice(), |split| &main.instructions[split.body]);
    let (own, _) = crate::main_procedures::program_spans(&main, body);
    // Live constructors make TPC emit their tables. Only omit the explicit
    // prefix when the tables cover it completely, including all relocations.
    let mut cursor = 2;
    let mut tables = Vec::new();
    for paragraph in system.pointers.iter().map(|p| p.1).collect::<std::collections::BTreeSet<_>>() {
        tables.extend(crate::objects::method_tables(image, system.data_paragraph, paragraph));
    }
    tables.sort_by_key(|table| table.at);
    for table in &tables {
        let name = format!("O{:04X}", table.at);
        if table.at != cursor || !sources[main_file].lines().any(|line| {
            line.trim_start().starts_with('G') && (line.ends_with(&format!(": {name};")) || line.ends_with(&format!(": ^{name};")))
        }) { break; }
        cursor += 8 + 4 * table.slots.len() as i64;
    }
    if cursor == system.data_prefix.len() as i64 {
        let text = sources.get_mut(main_file)?;
        *text = trim_data_block(text, base + cursor - 2)?;
        restore_stack(text, system.stack);
        return Some(());
    }
    let mut fields = Vec::new();
    let mut values = Vec::new();
    let bytes = |low: usize, high: usize, fields: &mut Vec<String>, values: &mut Vec<String>| {
        for start in (low..high).step_by(16) {
            let row = &system.data_prefix[start..high.min(start + 16)];
            fields.push(format!("    B{start:04X}: array[0..{}] of Byte;", row.len() - 1));
            values.push(format!("    B{start:04X}: ({})", row.iter().map(u8::to_string).collect::<Vec<_>>().join(", ")));
        }
    };
    let mut cursor = 2;
    // TPC writes the relocations of a constant with those of its unit.
    let owner = system.pointers.first().map(|pointer| pointer.1)
        .filter(|owner| *owner != image.cs && system.pointers.iter().all(|pointer| pointer.1 == *owner))
        .map(|owner| format!("TPD{owner:04X}"));
    for &(at, paragraph, offset) in &system.pointers {
        let target = if paragraph == image.cs {
            own.iter().find(|span| span.0 == offset)?;
            crate::source_names::declared_routine(&sources[main_file], offset)?
        } else {
            let unit = format!("TPD{paragraph:04X}");
            let name = format!("P{offset:04X}");
            let (interface, _) = sources.get(&format!("{unit}.PAS"))?.split_once("\nimplementation\n")
                .filter(|(interface, _)| interface.contains(&name))?;
            // A method of an object type is named by its type.
            let note = format!("{{ tpdecomp method {name}: ");
            let name = interface.find(&note).and_then(|at| {
                let rest = &interface[at + note.len()..];
                Some(rest[..rest.find(" }")?].to_owned())
            }).unwrap_or(name);
            if owner.is_some() { name } else { format!("{unit}.{name}") }
        };
        if at < cursor {
            return None;
        }
        bytes(cursor, at, &mut fields, &mut values);
        fields.push(format!("    P{at:04X}: Pointer;"));
        values.push(format!("    P{at:04X}: @{target}"));
        cursor = at + 4;
    }
    bytes(cursor, system.data_prefix.len(), &mut fields, &mut values);
    let text = sources.get_mut(main_file)?;
    if text.contains("\nvar\n") {
        *text = trim_data_block(text, base + system.data_prefix.len() as i64 - 2)?;
    }
    let begin = text.rfind("\nbegin\n")? + 1;
    let at = text[..begin].rfind("\nlabel ").map(|label| label + 1)
        .filter(|&label| !text[label..begin].contains("\nend;")).unwrap_or(begin);
    let (operand, offset) = MOV_IMMEDIATE.captures_iter(&text[begin..]).find_map(|capture| {
        let (operand, radix) = capture.get(1).map(|digits| (digits, 16)).or_else(|| Some((capture.get(2)?, 10)))?;
        let offset = usize::from_str_radix(operand.as_str(), radix).ok()?;
        let end = operand.end() + usize::from(radix == 16);
        (2..system.data_prefix.len()).contains(&offset).then_some((begin + operand.start()..begin + end, offset))
    })?;
    let prefix = owner.as_ref().map(|owner| format!("{owner}.")).unwrap_or_default();
    text.replace_range(operand, &format!("offset {prefix}LinkedDataPrefix + {}", offset - 2));
    let declaration = format!(
        "const\n  {{ Initialized data with far pointers, such as the method tables of objects. }}\n  \
         LinkedDataPrefix: record\n{}\n  end = (\n{});\n", fields.join("\n"), values.join(";\n"),
    );
    if let Some(owner) = owner {
        let unit = sources.get_mut(&format!("{owner}.PAS"))?;
        let end = unit.find("\n{$L ").or_else(|| unit.find("\nimplementation\n"))? + 1;
        unit.insert_str(end, &declaration);
    } else {
        text.insert_str(at, &declaration);
    }
    restore_stack(sources.get_mut(main_file)?, system.stack);
    Some(())
}

fn restore_data_prefix(
    sources: &mut IndexMap<String, String>, main_file: &str, prefix: &[u8], stack: i64,
    reader: Option<&str>,
) -> Option<()> {
    static FILLER: LazyLock<Regex> = LazyLock::new(|| Regex::new(
        r"(?m)^  (?:F[0-9A-F]{4}: (?:Integer|Word|(Real|LongInt|ShortInt)|array\[0\.\.(\d+)\] of Byte); \{ unreferenced gap at ds:([0-9A-F]+)h \}|P0050: Word; \{ pads TPC's ds:0050h base to ds:0052h [^\n]*\})\n",
    ).unwrap());
    static DS_BYTE: LazyLock<Regex> = LazyLock::new(|| Regex::new(
        r"(?m)^ +(?:mov|cmp) [^\n]*\bbyte ptr \[([0-9A-F]+)h\]",
    ).unwrap());
    static MOV_IMMEDIATE: LazyLock<Regex> = LazyLock::new(|| Regex::new(
        // Values below 10 have no suffix.
        r"(?mi)^ +mov (ax|bx|cx|dx|si|di), ([0-9a-f]+h|[0-9])[ \t]*\n( +push ds\n)?",
    ).unwrap());
    // A symbolic displacement keeps the word that a number would lose.
    static INDEXED: LazyLock<Regex> = LazyLock::new(|| Regex::new(
        r"(?m)^( +)db 8Bh, 85h, ([0-9A-F]{2})h, 00h \{ mov ax, [^}\n]*\}$",
    ).unwrap());
    static USES: LazyLock<Regex> = LazyLock::new(|| Regex::new(
        r"(?mi)^uses[ \t]+[^;]+;[ \t]*\n",
    ).unwrap());
    static EMPTY_VAR: LazyLock<Regex> = LazyLock::new(|| Regex::new(
        r"\nvar\n(?:  \{[^}]*\}\n)?(\{\$|procedure |function |label |begin\n)",
    ).unwrap());
    if prefix.len() <= 2 || prefix[..2] != [0, 0] {
        return None;
    }
    let mut covered = vec![false; prefix.len()];
    let mut owner = None;
    let mut lookup_gaps = Vec::new();
    for (filename, text) in &mut *sources {
        if !filename.ends_with(".PAS") {
            continue;
        }
        let removed: Vec<_> = FILLER.captures_iter(text).filter_map(|capture| {
            let offset = capture.get(3).map_or(Some(0x50), |value| usize::from_str_radix(value.as_str(), 16).ok())?;
            let size = match capture.get(1).map(|kind| kind.as_str()) {
                Some("Real") => 6,
                Some("LongInt") => 4,
                Some(_) => 1,
                None => capture.get(2).map_or(Some(2), |value| value.as_str().parse::<usize>().ok()?.checked_add(1))?,
            };
            let end = offset.checked_add(size)?;
            if !(0x50..end).contains(&offset) || end > prefix.len() + 0x50 {
                return None;
            }
            covered[offset - 0x50..end - 0x50].fill(true);
            if capture.get(2).is_some() && end <= prefix.len() {
                lookup_gaps.push((filename.clone(), offset, size));
            }
            Some(capture[0].to_owned())
        }).collect();
        if removed.is_empty() {
            continue;
        }
        for filler in removed {
            *text = text.replacen(&filler, "", 1);
        }
        if text.contains("\nvar\n") {
            for capture in DS_BYTE.captures_iter(text) {
                let value = capture.get(1).unwrap();
                let offset = usize::from_str_radix(value.as_str(), 16).unwrap_or(usize::MAX);
                if (2..prefix.len()).contains(&offset) {
                    owner = Some((filename.clone(), Some((value.range(), offset))));
                    break;
                }
            }
        }
    }
    // A visible transfer makes TPC start the variables at ds:0052h itself,
    // so the sources declare no pad for the first word.
    if sources.iter().any(|(filename, text)| filename.ends_with(".PAS") && crate::main_text::source_has_visible_io(text)) {
        covered[..2].fill(true);
    }
    if !covered.iter().all(|&byte| byte) {
        return None;
    }
    let payload = &prefix[2..];
    let lines: Vec<_> = payload.chunks(16).map(|row| {
        let bytes = row.iter().map(|byte| format!("${byte:02X}")).collect::<Vec<_>>().join(", ");
        format!("    {bytes}")
    }).collect();
    let declaration = format!("const\n  LinkedDataPrefix: array[0..{}] of Byte = (\n{});\n",
        payload.len() - 1, lines.join(",\n"));
    // A Pascal table access can replace the last numeric DS operand.
    // Its absolute view keeps the typed constant live in the reader.
    let owner = owner.or_else(|| {
        let name = reader?;
        let (interface, body) = sources.get(name)?.split_once("\nimplementation\n")?;
        (interface.contains("\nvar\n") && crate::low_data::uses_prefix_view(body))
            .then(|| (name.to_owned(), None))
    });
    if let Some((filename, operand)) = owner {
        let text = sources.get_mut(&filename)?;
        if let Some((at, offset)) = operand {
            text.replace_range(at, &format!("LinkedDataPrefix + 0{:X}", offset - 2));
        }
        *text = text.replacen("\nvar\n", &format!("\n{declaration}var\n"), 1);
        // A folded index may name the provisional gap that just became
        // this unit's initialized data. Keep its encoded address unchanged.
        for (_, start, size) in &lookup_gaps {
            let suffix = format!(" absolute F{start:04X};");
            for source in sources.values_mut().filter(|s| s.contains(&suffix)) {
                crate::nested::unit_arrays::rebase_lookups(source, *start as i64, *size as i64, prefix.len() as i64)?;
            }
        }
    } else {
        // An OBJ owner may have no source operand to keep the prefix live.
        // The typed constant lands at DS:0002h; anchor it with a word MOV
        // immediate that has the same value once the compiler links it.
        let main = sources.get_mut(main_file)?;
        let anchors = |pointer: bool| MOV_IMMEDIATE.captures_iter(main).find_map(|capture| {
            let operand = capture.get(2)?;
            let offset = usize::from_str_radix(operand.as_str().trim_end_matches(['h', 'H']), 16).ok()?;
            ((2..prefix.len()).contains(&offset) && (!pointer || capture.get(3).is_some()))
                .then(|| (operand.range(), format!("offset LinkedDataPrefix + 0{:X}", offset - 2)))
        });
        // A far pointer `ds:reg` names data. Another number may be a count.
        let anchor = anchors(true).or_else(|| anchors(false)).or_else(|| INDEXED.captures_iter(main).find_map(|capture| {
            let offset = usize::from_str_radix(&capture[2], 16).ok()?;
            (2..prefix.len()).contains(&offset).then(|| {
                (capture.get(0).unwrap().range(),
                    format!("{}mov ax, word ptr LinkedDataPrefix[di + {}]", &capture[1], offset - 2))
            })
        }));
        let (at, operand) = anchor?;
        let declaration_at = USES.find(main)?.end();
        main.replace_range(at, &operand);
        main.insert_str(declaration_at, &declaration);
    }
    let main = sources.get_mut(main_file)?;
    *main = EMPTY_VAR.replace(main, "\n${1}").into_owned();
    restore_stack(main, stack);
    Some(())
}

#[test]
fn restored_prefix_preserves_folded_lookup_displacements() {
    let mut sources = IndexMap::from([
        ("APP.PAS".into(), "program App;\nuses Data;\nbegin end.\n".into()),
        ("DATA.PAS".into(), concat!(
            "unit Data;\ninterface\nvar\n",
            "  P0050: Word; { pads TPC's ds:0050h base to ds:0052h for I/O }\n",
            "  F0052: array[0..789] of Byte; { unreferenced gap at ds:0052h }\n",
            "  F0368: array[0..79] of Byte; { unreferenced gap at ds:0368h }\n",
            "  V: Word;\nimplementation\nbegin\n  asm\n    cmp al, byte ptr [259h]\n  end;\nend.\n",
        ).into()),
        ("USER.PAS".into(), concat!(
            "unit User;\ninterface\nimplementation\nuses Data;\nprocedure P;\nvar\n",
            "  LookupFFFCC4: packed record P: array[1..2] of Byte; A: array[11..108,0..3] of Word end absolute F0052;\n",
            "  Lookup0014C1: packed record P: array[1..2] of Byte; A: array[32..127] of Word end absolute F0052;\n",
            "  W005C: array[-5..127] of Word absolute F0052;\n",
            "begin end;\nend.\n",
        ).into()),
    ]);
    restore_data_prefix(&mut sources, "APP.PAS", &[0; 872], 16384, None).unwrap();
    let text = &sources["USER.PAS"];
    assert!(text.contains("P: array[1..2] of Byte; A: array[1..108,0..3] of Word end absolute LinkedDataPrefix;"));
    assert!(text.contains("P: array[1..18] of Byte; A: array[0..127] of Word end absolute LinkedDataPrefix;"));
    assert!(text.contains("W005C: array[-45..127] of Word absolute LinkedDataPrefix;"));
}

/// Keep one initialized declaration and the existing import graph. A new
/// reverse implementation edge can exchange the linked order of two units.
pub(crate) fn prefix_view_trial(
    files: &BundleFiles, main: &str, reader: &str, replacement: &str, system: &RecoveredSystem<'_>,
) -> Option<BundleFiles> {
    prefix_readers_trial(files, main, reader, replacement, system, &[])
}

pub(crate) fn prefix_readers_trial(
    files: &BundleFiles, main: &str, reader: &str, replacement: &str, system: &RecoveredSystem<'_>,
    additional: &[(&str, &str)],
) -> Option<BundleFiles> {
    let prefix = system.data_prefix;
    if !system.pointers.is_empty() || files.placed_prefix.is_some() || files.sources.contains_key("TPDLOW.PAS")
        || !crate::low_data::uses_prefix_view(replacement)
        || files.sources.values().any(|text| text.to_ascii_lowercase().contains("linkeddataprefix"))
    {
        return None;
    }
    let mut trial = files.clone();
    let sources = &mut trial.sources;
    for (name, body) in std::iter::once((reader, replacement)).chain(additional.iter().copied()) {
        let text = sources.get_mut(name)?;
        let (interface, _) = text.split_once("\nimplementation\n")?;
        *text = format!("{interface}\nimplementation\n{body}");
    }
    restore_data_prefix(sources, main, prefix, system.stack, Some(reader))?;
    let head = "\nconst\n  LinkedDataPrefix: array[0..";
    let owner = sources.iter().find(|(_, text)| text.contains(head))?.0.clone();
    let unit = reader.strip_suffix(".PAS")?;
    let imports = |text: &str, name: &str| {
        let (interface, implementation, _) = crate::bundle_plan::unit_uses(text);
        interface.iter().chain(&implementation).any(|used| used.eq_ignore_ascii_case(name))
    };
    if owner == main || !sources[&owner].split_once("\nimplementation\n")?.0.contains(head) {
        return None;
    }
    if owner != reader && !imports(&sources[reader], owner.strip_suffix(".PAS")?) {
        // The original numeric reference that keeps the prefix live must
        // have access to the reader through an existing uses clause.
        let owner_text = sources.get_mut(&owner)?;
        if !imports(owner_text, unit) {
            return None;
        }
        let start = owner_text.find(head)? + 1;
        let end = start + owner_text[start..].find("\nvar\n")? + 1;
        let declaration = owner_text[start..end].to_owned();
        owner_text.replace_range(start..end, "");
        if owner_text.matches("LinkedDataPrefix + ").count() != 1 {
            return None;
        }
        *owner_text = owner_text.replace("LinkedDataPrefix + ", &format!("{unit}.LinkedDataPrefix + "));
        let reader_text = sources.get_mut(reader)?;
        let insert = reader_text.split_once("\nimplementation\n")?.0.find("\nvar\n")? + 1;
        reader_text.insert_str(insert, &declaration);
    }
    let owner = sources.iter().find(|(_, text)| text.contains(head))?.0.strip_suffix(".PAS")?;
    for &(file, _) in additional {
        if file.strip_suffix(".PAS")? != owner && !imports(&sources[file], owner) {
            return None;
        }
    }
    trial.placed_prefix = Some(prefix[2..].to_vec());
    Some(trial)
}

fn restore_stack(main: &mut String, stack: i64) {
    static PROGRAM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^(program [^;\n]+;)$").unwrap());
    if stack != 16384 && (1024..=65520).contains(&stack) {
        *main = PROGRAM.replace(main, format!("${{1}}\n{{$$M {stack},0,655360}}")).into_owned();
    }
}

/// Prepare a verification candidate carrying the original implicit System layout.
pub fn recovered_bundle(
    original: &Mz, files: &BundleFiles, main_file: &str, alias: &str, library: &[u8], pointer_base: i64,
) -> Option<BundleFiles> {
    let suffix = alias.strip_prefix("TPD")?;
    if suffix.len() != 4 || !suffix.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'A'..=b'F'))
        || files.binaries.contains_key("SYSTEM.TPU")
    {
        return None;
    }
    let paragraph = i64::from_str_radix(suffix, 16).ok()?;
    let system = recover_system(original, paragraph, library)?;
    let mut result = files.clone();
    let original_main = result.sources.get(main_file)?;
    let low_prefix = system.data_prefix.strip_prefix(&[0, 0]).filter(|prefix| !prefix.is_empty());
    let placed_prefix = low_prefix.is_some() && low_prefix == files.placed_prefix.as_deref();
    let retained_prefix = placed_prefix || low_prefix
        .zip(result.sources.get("TPDLOW.PAS")).is_some_and(|(prefix, source)| {
            if crate::low_data::initializes_prefix(source, prefix) {
                result.sources.values().any(|source| crate::low_data::uses_table_views(source))
            } else {
                *source == initialized_prefix_source(prefix) && original_main.contains("offset LinkedLowBytes + ")
            }
        });
    let main = result.sources.get_mut(main_file)?;
    if !system.pointers.is_empty() {
        restore_pointer_prefix(original, &mut result.sources, main_file, &system, pointer_base)?;
    } else if system.data_prefix == [0, 0] || retained_prefix || main.contains("\nconst\n  C0002: ") {
        // TPC owns the first word. An existing low-data unit or the
        // program's own typed constants already retain the prefix.
        restore_stack(main, system.stack);
    } else {
        let planned = result.sources.clone();
        if restore_data_prefix(&mut result.sources, main_file, system.data_prefix, system.stack, None).is_none() {
            result.sources = planned;
            crate::initialized_data::declare(&mut result.sources, main_file, system.data_prefix, 0x52)?;
            restore_stack(result.sources.get_mut(main_file)?, system.stack);
        }
    }
    let stem = "SYSLINK";
    if result.sources.keys().chain(result.binaries.keys()).any(|filename| {
        filename.split('.').next().is_some_and(|name| name.eq_ignore_ascii_case(stem))
    }) {
        return None;
    }
    let source = result.sources.shift_remove(&format!("{alias}.PAS"))?;
    let object = result.binaries.shift_remove(&format!("{alias}.OBJ"))?;
    result.sources.insert(SYSTEM_LINK_FILE.into(), source.replace(ALIAS_NOTE,
        &format!("{SYSTEM_LINK_NOTE}\n{{ original paragraph {paragraph:04X}h }}")));
    result.binaries.insert(format!("{stem}.OBJ"), object);
    let unit_name = Regex::new(&format!(r"\b{alias}\b")).ok()?;
    for (filename, source) in &mut result.sources {
        if filename.ends_with(".PAS") {
            *source = unit_name.replace_all(source, stem).into_owned();
        }
    }
    result.binaries.insert("SYSTEM.TPU".into(), system.tpu);
    Some(result)
}

#[cfg(test)]
mod data_block_tests {
    use super::{restore_data_prefix, trim_data_block};

    #[test]
    fn indexed_prefix_keeps_the_existing_dependency_direction() {
        let mut files = super::BundleFiles::default();
        files.sources.insert("MAIN.PAS".into(), "program Main;\nuses Reader, Owner;\nbegin end.\n".into());
        let owner = concat!(
            "unit Owner;\ninterface\nvar\n",
            "  P0050: Word; { pads TPC's ds:0050h base to ds:0052h when no transfer is visible }\n",
            "  F0052: array[0..9] of Byte; { unreferenced gap at ds:0052h }\n",
            "  G005C: Word;\nimplementation\nuses Reader;\nbegin\n  asm\n",
            "    cmp al, byte ptr [4h]\n  end;\nend.\n",
        );
        files.sources.insert("OWNER.PAS".into(), owner.into());
        let reader = "unit Reader;\ninterface\nvar\n  Keep: Word;\nimplementation\nprocedure PublicName;\nbegin\n  Old;\nend;\nend.\n";
        files.sources.insert("READER.PAS".into(), reader.into());
        let original = reader.replace("PublicName", "BeforeRename");
        let alternate = original.replace("begin\n  Old;", "var\n  R: array[0..0] of Real absolute LinkedDataPrefix;\nbegin\n  Keep := Trunc(R[0]);");
        let body = crate::low_data::prefix_implementation(reader, &original, &alternate).unwrap();
        assert!(body.contains("procedure PublicName;"));
        assert!(crate::low_data::prefix_implementation(&reader.replace("Old", "Changed"), &original, &alternate).is_none());
        let mut system = super::RecoveredSystem {
            data_paragraph: 1, data_prefix: b"\0\0abcdefghij", stack: 16384, tpu: vec![], pointers: vec![],
        };
        let trial = |files: &super::BundleFiles, system: &super::RecoveredSystem<'_>| {
            super::prefix_view_trial(files, "MAIN.PAS", "READER.PAS", &body, system)
        };
        let moved = trial(&files, &system).unwrap();
        assert!(moved.sources["READER.PAS"].contains("LinkedDataPrefix: array[0..9]"));
        assert!(moved.sources["READER.PAS"].contains("  Keep: Word;"));
        assert!(moved.sources["OWNER.PAS"].contains("[READER.LinkedDataPrefix + 02h]"));
        assert!(moved.sources["OWNER.PAS"].contains("  G005C: Word;"));
        assert_eq!(files.sources["OWNER.PAS"], owner);
        assert_eq!(files.sources["READER.PAS"], reader);
        let mut lifted = files.clone();
        lifted.sources["OWNER.PAS"] = owner.replace("    cmp al, byte ptr [4h]", "    nop");
        let live = trial(&lifted, &system).unwrap();
        assert!(live.sources["READER.PAS"].contains("LinkedDataPrefix: array[0..9]"));
        assert!(!live.sources["OWNER.PAS"].contains("F0052:"));
        let mut multiple = files.clone();
        multiple.sources.insert("OTHER.PAS".into(), "unit Other;\ninterface\nimplementation\nend.\n".into());
        let extra = "var\n  W: array[0..4] of Word absolute LinkedDataPrefix;\nend.\n";
        let combined = |other: &str| super::prefix_readers_trial(
            &multiple, "MAIN.PAS", "READER.PAS", &body, &system, &[("OTHER.PAS", other)],
        );
        assert!(combined(extra).is_none());
        assert!(combined(&format!("uses Owner;\n{extra}")).is_none());
        let visible = combined(&format!("uses Reader;\n{extra}")).unwrap();
        assert!(visible.sources["OTHER.PAS"].contains(extra));
        assert!(visible.sources["READER.PAS"].contains("LinkedDataPrefix: array[0..9]"));
        system.pointers.push((2, 0, 0));
        assert!(trial(&files, &system).is_none());
        system.pointers.clear();
        files.sources["OWNER.PAS"] = owner.replace("uses Reader;\n", "");
        assert!(trial(&files, &system).is_none());
        let kept = super::prefix_view_trial(&files, "MAIN.PAS", "READER.PAS", &format!("uses Owner;\n{body}"), &system).unwrap();
        assert!(kept.sources["OWNER.PAS"].contains("LinkedDataPrefix: array[0..9]"));
        assert!(!kept.sources["READER.PAS"].contains("LinkedDataPrefix: array"));
    }

    #[test]
    fn a_far_pointer_anchors_the_prefix() {
        // The count 2 comes first; the pointer `ds:2` names the prefix.
        let main = concat!(
            "program T;\nuses TPD0010;\nvar\n",
            "  P0050: Word; { pads TPC's ds:0050h base to ds:0052h when no transfer is visible }\n",
            "  F0052: LongInt; { unreferenced gap at ds:0052h }\n  G0056: string; { ds:0056h }\n",
            "begin\n  asm\n    mov ax, 2\n    push ax\n    mov di, 2\n    push ds\n    push di\n  end;\nend.\n",
        );
        let mut sources = [("T.PAS".to_owned(), main.to_owned())].into_iter().collect();
        restore_data_prefix(&mut sources, "T.PAS", b"\0\0abc\0", 16384, None).unwrap();
        let text = &sources["T.PAS"];
        assert!(text.contains("    mov ax, 2\n    push ax\n    mov di, offset LinkedDataPrefix + 00\n"), "{text}");
        assert!(text.contains("LinkedDataPrefix: array[0..3] of Byte = (\n    $61, $62, $63, $00);"), "{text}");
        assert!(!text.contains("F0052") && !text.contains("P0050"), "{text}");
    }

    #[test]
    fn trims_the_fields_that_the_constant_replaces() {
        let source = "var\n  { note }\n  F0052: array[0..13] of Byte;\n  G0060: Integer;\nbegin\nend.";
        assert_eq!(trim_data_block(source, 0x5a).unwrap(),
            "var\n  { note }\n  F005A: array[0..5] of Byte;\n  G0060: Integer;\nbegin\nend.");
        assert_eq!(trim_data_block(source, 0x60).unwrap(), "var\n  { note }\n  G0060: Integer;\nbegin\nend.");
        // A named cell cannot overlap the constant.
        assert!(trim_data_block(source, 0x62).is_none());
    }
}
