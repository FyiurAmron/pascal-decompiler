//! Identify sibling TPU units by matching their linked code blocks.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, LazyLock};

use indexmap::IndexMap;
use memchr::memmem;
use regex::Regex;

use crate::tpu_layout::{read_tpu, Block, ParsedTpu, TpuVersion};

static IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[A-Za-z_][A-Za-z0-9_]*\b").unwrap());
static PROCEDURE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^(?:procedure|function) (P[0-9A-F]{4})\b").unwrap());
static DATA: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^  ([GBF][0-9A-F]{4}): ([^;]+); \{ (?:unreferenced gap at )?ds:([0-9A-F]+)h \}$").unwrap()
});

const MIN_COVERAGE: f64 = 0.90;
const MIN_SEGMENT_SHARE: f64 = 0.50;
const MAX_ANCHOR_HITS: usize = 20_000;

pub struct TpuMatch {
    pub filename: String,
    pub unit: Arc<ParsedTpu>,
    pub hits: IndexMap<i64, usize>,
    pub coverage: f64,
}

fn block_hits(block: &Block, segment: &[u8], relocs: &HashSet<usize>) -> BTreeSet<usize> {
    let code = &block.code;
    let mut hits = BTreeSet::new();
    if code.is_empty() || code.len() > segment.len() {
        return hits;
    }
    let mut masked = vec![false; code.len()];
    for reloc in &block.relocs {
        let width = if (reloc.rtype >> 4) & 3 == 3 { 4 } else { 2 };
        let start = reloc.offset.max(0) as usize;
        let end = (reloc.offset + width).clamp(0, code.len() as i64) as usize;
        if let Some(bytes) = masked.get_mut(start..end) {
            bytes.fill(true);
        }
    }
    let matches = |start: usize| {
        segment.get(start..start + code.len()).is_some_and(|linked| {
            code.iter().zip(linked).zip(&masked).enumerate().all(|(offset, ((byte, linked), &ignored))| {
                let position = start + offset;
                ignored || byte == linked || relocs.contains(&position)
                    || position.checked_sub(1).is_some_and(|previous| relocs.contains(&previous))
            })
        })
    };

    let mut offset = 0;
    let mut anchors = 0;
    while offset + 4 <= code.len() && anchors < 8 {
        let end = offset + 4;
        if masked[offset..end].contains(&true) {
            offset += 1;
            continue;
        }
        let needle = &code[offset..end];
        let finder = memmem::Finder::new(needle);
        let mut next = 0;
        let mut occurrences = 0;
        while let Some(relative) = finder.find(&segment[next..]) {
            let at = next + relative;
            if occurrences == MAX_ANCHOR_HITS {
                return BTreeSet::new();
            }
            if let Some(start) = at.checked_sub(offset).filter(|&start| matches(start)) {
                hits.insert(start);
            }
            occurrences += 1;
            next = at + 1;
        }
        anchors += 1;
        offset = end;
    }
    if anchors == 0 && code.len() <= 1024 {
        for start in (0..=segment.len() - code.len()).filter(|&start| matches(start)).take(2) {
            hits.insert(start);
        }
    }
    hits
}

fn match_code(
    blocks: &[Block], segment: &[u8], relocs: &HashSet<usize>,
) -> Option<(IndexMap<i64, usize>, usize, f64)> {
    let mut hits = IndexMap::new();
    let mut previous_end = 0;
    let mut matched = 0;
    let total = blocks.iter().map(|block| block.code.len()).sum::<usize>();
    for block in blocks {
        let offsets = block_hits(block, segment, relocs);
        if offsets.len() != 1 {
            continue;
        }
        let &start = offsets.first()?;
        if start < previous_end {
            return None;
        }
        hits.insert(block.index, start);
        previous_end = start + block.code.len();
        matched += block.code.len();
    }
    let coverage = matched as f64 / total.max(1) as f64;
    (!hits.is_empty()).then_some((hits, matched, coverage))
}

/// Match nearby unit files to image-linear segment bounds without assuming load addresses.
pub fn match_tpu_units(
    image: &[u8], relocs: &HashSet<i64>, segments: &IndexMap<i64, (i64, i64)>, directory: &Path,
) -> IndexMap<i64, TpuMatch> {
    let mut paths: Vec<_> = std::fs::read_dir(directory).into_iter().flatten().filter_map(Result::ok)
        .map(|entry| entry.path()).filter(|path| {
            path.extension().is_some_and(|extension| extension.eq_ignore_ascii_case("TPU")) && path.is_file()
        }).collect();
    paths.sort();
    let segments: Vec<_> = segments.iter().filter_map(|(&paragraph, &(start, end))| {
        let segment = image.get(usize::try_from(start).ok()?..(end as usize).min(image.len()))?;
        let relocs = relocs.iter().filter(|&&offset| (start..end).contains(&offset))
            .map(|&offset| (offset - start) as usize).collect();
        Some((paragraph, segment, relocs))
    }).collect();
    let mut candidates = Vec::new();
    for path in paths {
        let Ok(bytes) = std::fs::read(&path) else { continue };
        let Some(version) = TpuVersion::from_magic(&bytes) else { continue };
        let Ok(unit) = read_tpu(&bytes, version) else { continue };
        if unit.code.name.is_empty() {
            continue;
        }
        let unit = Arc::new(unit);
        let filename = path.file_name().unwrap().to_string_lossy().into_owned();
        for (paragraph, segment, relocs) in &segments {
            let Some((hits, bytes, coverage)) = match_code(&unit.code.blocks, segment, relocs) else { continue };
            if coverage >= MIN_COVERAGE && bytes as f64 / segment.len().max(1) as f64 >= MIN_SEGMENT_SHARE {
                candidates.push((*paragraph, TpuMatch {
                    filename: filename.clone(), unit: Arc::clone(&unit), hits, coverage,
                }));
            }
        }
    }
    candidates.sort_by(|(_, left), (_, right)| right.coverage.total_cmp(&left.coverage));
    let mut matches = IndexMap::new();
    let mut used = HashSet::new();
    for (paragraph, candidate) in candidates {
        if !matches.contains_key(&paragraph) && used.insert(candidate.filename.clone()) {
            matches.insert(paragraph, candidate);
        }
    }
    matches
}

fn usable(name: &str) -> bool {
    name.len() <= 127 && IDENTIFIER.find(name).is_some_and(|hit| hit.as_str() == name)
        && !matches!(name.to_ascii_lowercase().as_str(),
            "and" | "array" | "asm" | "begin" | "case" | "const" | "constructor" | "destructor"
            | "div" | "do" | "downto" | "else" | "end" | "file" | "for" | "function" | "goto"
            | "if" | "implementation" | "in" | "inline" | "interface" | "label" | "library"
            | "mod" | "nil" | "not" | "object" | "of" | "or" | "packed" | "procedure" | "program"
            | "record" | "repeat" | "set" | "shl" | "shr" | "string" | "then" | "to" | "type"
            | "unit" | "until" | "uses" | "var" | "while" | "with" | "xor")
}

fn blank_source(source: &str) -> String {
    let lines: Vec<_> = source.split('\n').map(str::to_owned).collect();
    let blanked = crate::reindent::blank_lines(&lines).join("\n");
    source.chars().zip(blanked.chars()).flat_map(|(original, code)| {
        std::iter::once(code).chain(std::iter::repeat_n(' ', original.len_utf8() - code.len_utf8()))
    }).collect()
}

pub(crate) fn rename_source(source: &str, swaps: &HashMap<String, String>) -> String {
    let code = blank_source(source);
    let mut rewritten = String::new();
    let mut end = 0;
    for token in IDENTIFIER.find_iter(&code) {
        if let Some(name) = swaps.get(token.as_str()) {
            rewritten.push_str(&source[end..token.start()]);
            rewritten.push_str(name);
            end = token.end();
        }
    }
    rewritten.push_str(&source[end..]);
    rewritten
}

fn fold_renamed_controls(source: String) -> String {
    const MAX_WIDTH: usize = 127;
    static CONTROL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^ +(?:if\b.*?\bthen|(?:for|while)\b.*?\bdo|else)\b").unwrap()
    });
    if source.lines().all(|line| line.chars().count() <= MAX_WIDTH) {
        return source;
    }
    // A sibling's original names may no longer fit on an elided line.
    // Split after the control keyword, ignoring keywords inside literals.
    let code = blank_source(&source);
    let mut out = String::new();
    let mut in_asm = false;
    for (line, code) in source.split('\n').zip(code.split('\n')) {
        match code.trim() {
            "asm" => in_asm = true,
            "end;" if in_asm => in_asm = false,
            _ => {}
        }
        if line.chars().count() > MAX_WIDTH {
            if let Some(head) = CONTROL.find(code) {
                let (prefix, body) = line.split_at(head.end());
                let indent = line.len() - line.trim_start_matches(' ').len();
                if body.starts_with(' ') && prefix.chars().count() <= MAX_WIDTH
                    && indent + 2 + body.trim_start().chars().count() <= MAX_WIDTH
                {
                    out.push_str(prefix);
                    out.push('\n');
                    out.extend(std::iter::repeat_n(' ', indent + 2));
                    out.push_str(body.trim_start());
                    out.push('\n');
                    continue;
                }
            }
            if !in_asm {
                // Debug-line relaying can put several Pascal statements on
                // one line. A restored identifier may make that line too wide.
                let mut rest = line;
                let mut visible = code.as_bytes();
                let indent = line.len() - line.trim_start_matches(' ').len();
                let mut padding = 0;
                while padding + rest.chars().count() > MAX_WIDTH {
                    let cut = rest.char_indices().enumerate().take(MAX_WIDTH - padding + 1)
                        .filter_map(|(_, (at, ch))| {
                            (ch == ' ' && at > indent
                                && visible.get(at - 1).is_some_and(|byte| !byte.is_ascii_whitespace())
                                && visible.get(at + 1).is_some_and(|byte| !byte.is_ascii_whitespace())).then_some(at)
                        }).last();
                    let Some(cut) = cut else { break };
                    out.extend(std::iter::repeat_n(' ', padding));
                    out.push_str(&rest[..cut]);
                    out.push('\n');
                    rest = &rest[cut + 1..];
                    visible = &visible[cut + 1..];
                    padding = (indent + 2).min(MAX_WIDTH);
                }
                out.extend(std::iter::repeat_n(' ', padding));
                out.push_str(rest);
                out.push('\n');
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out.pop();
    out
}

/// Restore the TPU's simple interface procedure list without moving code.
fn restore_interface_procedures(lines: &mut Vec<String>, unit: &ParsedTpu) {
    static SIMPLE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^procedure ([A-Za-z_][A-Za-z0-9_]*);( far;)?$").unwrap()
    });
    let (Some(interface), Some(implementation)) = (
        lines.iter().position(|line| line == "interface"),
        lines.iter().position(|line| line == "implementation"),
    ) else { return };
    if implementation <= interface {
        return;
    }
    let mut want: Vec<_> = unit.code_symbols.procs.iter().filter(|proc| proc.in_interface).collect();
    want.sort_by_key(|proc| proc.entry);
    let want_names: HashSet<_> = want.iter().map(|proc| proc.name.to_ascii_lowercase()).collect();
    let Some(first) = lines[interface + 1..implementation].iter()
        .position(|line| line.starts_with("procedure ")).map(|index| interface + 1 + index)
    else { return };
    let end = first + lines[first..implementation].iter().take_while(|line| line.starts_with("procedure ")).count();
    if lines[end..implementation].iter().any(|line| !line.trim().is_empty()) {
        return;
    }
    let Some(have) = lines[first..end].iter().map(|line| {
        let found = SIMPLE.captures(line)?;
        (found.get(2).is_none()).then(|| (found[1].to_ascii_lowercase(), line.clone()))
    }).collect::<Option<HashMap<_, _>>>() else { return };
    if have.len() != end - first || want_names.len() != want.len()
        || !have.keys().all(|name| want_names.contains(name))
    {
        return;
    }
    if have.len() < want_names.len() {
        let bodies: HashSet<_> = lines[implementation + 1..].iter().filter_map(|line| {
            SIMPLE.captures(line).map(|found| found[1].to_ascii_lowercase())
        }).collect();
        if bodies != want_names {
            return;
        }
        for line in &mut lines[implementation + 1..] {
            if let Some(found) = SIMPLE.captures(line) {
                if found.get(2).is_some() && !have.contains_key(&found[1].to_ascii_lowercase()) {
                    line.truncate(line.len() - " far;".len());
                }
            }
        }
    }
    lines.splice(first..end, want.into_iter().map(|proc| {
        have.get(&proc.name.to_ascii_lowercase()).cloned()
            .unwrap_or_else(|| format!("procedure {};", proc.name))
    }));
}

/// Restore the compiler's two uses lists when every emitted dependency is covered.
fn restore_uses(lines: &mut Vec<String>, unit: &ParsedTpu, raw: &[u8]) {
    use crate::tpu_layout::read_symbol_tables;

    if TpuVersion::from_magic(raw) != Some(TpuVersion::Tp70) {
        return;
    }
    let Ok(symbols) = read_symbol_tables(raw, &unit.layout, TpuVersion::Tp70, &unit.code.name) else { return };
    let (Some(interface), Some(implementation)) = (
        lines.iter().position(|line| line == "interface"),
        lines.iter().position(|line| line == "implementation"),
    ) else { return };
    let mut units: Vec<_> = symbols.symbols.iter().filter(|(_, kind, name, _)| {
        *kind == 0x53 && !name.eq_ignore_ascii_case("System") && !name.eq_ignore_ascii_case(&unit.code.name)
    }).collect();
    units.sort_by_key(|(offset, ..)| *offset);
    let listed: HashSet<_> = units.iter().map(|(_, _, name, _)| name.to_ascii_lowercase()).collect();
    if listed.len() != units.len() || units.iter().any(|(_, _, name, _)| !usable(name)) {
        return;
    }
    let mut clauses = Vec::new();
    for (start, stop, in_interface) in [
        (interface, implementation, true), (implementation, lines.len(), false),
    ] {
        let mut have = (start + 1..stop).filter(|&index| lines[index].starts_with("uses "));
        let position = have.next();
        if have.next().is_some() || position.is_some_and(|index| {
            lines[index].strip_prefix("uses ").and_then(|rest| rest.strip_suffix(';'))
                .is_none_or(|names| names.split(',').any(|name| !listed.contains(&name.trim().to_ascii_lowercase())))
        }) {
            return;
        }
        let want: Vec<_> = units.iter().filter_map(|(offset, _, name, _)| {
            (symbols.interface.contains(offset) == in_interface).then_some(name.as_str())
        }).collect();
        let index = position.unwrap_or(start + 1);
        let replacement = (!want.is_empty()).then(|| format!("uses {};", want.join(", ")));
        clauses.push((index, position.is_some(), replacement));
    }
    for (index, replace, clause) in clauses.into_iter().rev() {
        lines.splice(index..index + usize::from(replace), clause);
    }
}

impl TpuMatch {
    fn linked_procedures(&self) -> BTreeMap<i64, &str> {
        let mut names = BTreeMap::new();
        let mut ambiguous = HashSet::new();
        for procedure in &self.unit.code_symbols.procs {
            let Some(entry) = self.unit.code.entries.get(procedure.entry as usize) else { continue };
            let Some(start) = entry.block.and_then(|block| self.hits.get(&block)) else { continue };
            let address = *start as i64 + entry.offset;
            if names.insert(address, procedure.name.as_str()).is_some_and(|old| old != procedure.name) {
                ambiguous.insert(address);
            }
        }
        names.retain(|address, _| !ambiguous.contains(address));
        names
    }

    fn linked_data_votes(&self, segment: &[u8], owner: &str, votes: &mut HashMap<i64, HashSet<i64>>) {
        let code = &self.unit.code;
        for (block, &start) in code.blocks.iter().filter_map(|block| {
            Some((block, self.hits.get(&block.index)?))
        }) {
            for reloc in &block.relocs {
                if reloc.rtype >> 6 != 2 || !matches!((reloc.rtype >> 4) & 3, 1 | 3)
                    || reloc.rblock % 8 != 0
                    || !code.units.get(&reloc.unit_num).is_some_and(|name| name.eq_ignore_ascii_case(owner))
                {
                    continue;
                }
                let index = reloc.rblock / 8;
                let site = start + reloc.offset as usize;
                let Some(bytes) = segment.get(site..site + 2) else { continue };
                let address = i64::from(u16::from_le_bytes([bytes[0], bytes[1]])) - reloc.roffset;
                votes.entry(index).or_default().insert(address);
            }
        }
    }
}

/// Match sibling debug tables to the linked routine names used during emission.
pub(crate) fn sibling_line_tables(
    image: &crate::mz::Mz, layout: &crate::exe::BundleLayout, candidates: &[i64], directory: &Path,
) -> HashMap<i64, BTreeMap<String, crate::tpulines::ProcLines>> {
    let segments = image.relocation_segment_ranges().into_iter()
        .filter(|(paragraph, _)| candidates.contains(paragraph))
        .map(|(start, end)| (start, (start * 16, end * 16))).collect();
    match_tpu_units(&image.image, &image.reloc_linear(), &segments, directory).into_iter().filter_map(|(paragraph, matched)| {
        let raw = std::fs::read(directory.join(&matched.filename)).ok()?;
        let (_, records) = crate::tpulines::decode_tpu_tables(&matched.unit, &raw).ok()?;
        let mut tables = crate::tpulines::tables_by_name(&raw, records);
        let mut emitted = BTreeMap::new();
        let mut ambiguous = HashSet::new();
        for (offset, name) in matched.linked_procedures() {
            let Some(table) = tables.shift_remove(name) else { continue };
            let key = layout.entries.get(&paragraph).and_then(|entries| entries.get(&offset))
                .cloned().unwrap_or_else(|| format!("P{offset:04X}"));
            if emitted.insert(key.clone(), table).is_some() {
                ambiguous.insert(key);
            }
        }
        emitted.retain(|name, _| !ambiguous.contains(name));
        (!emitted.is_empty()).then_some((paragraph, emitted))
    }).collect()
}

/// Name emitted source units and their callers using only unambiguous linked symbols.
pub(crate) fn name_linked_sources(
    image: &crate::mz::Mz, units: &IndexMap<i64, (String, String)>, directory: &Path,
    sources: &mut IndexMap<String, String>, object_entry_names: &HashSet<String>,
) -> (HashMap<String, String>, HashMap<String, String>) {
    let segments: IndexMap<_, _> = image.relocation_segment_ranges().into_iter()
        .filter(|(paragraph, _)| units.get(paragraph).is_some_and(|(name, _)| {
            sources.get(&format!("{name}.PAS")).is_some_and(|source| !source.contains("{$L "))
        }))
        .map(|(start, end)| (start, (start * 16, end * 16))).collect();
    if segments.is_empty() {
        return Default::default();
    }
    let matches = match_tpu_units(&image.image, &image.reloc_linear(), &segments, directory);
    if matches.is_empty() {
        return Default::default();
    }
    let data_size = image.reloc_targets().into_iter().max().map_or(0, |paragraph| (image.ss - paragraph) * 16);
    let code: IndexMap<_, _> = sources.iter().map(|(file, source)| (file.clone(), blank_source(source))).collect();
    let mut counts = HashMap::new();
    let mut procedures = HashMap::<&str, HashSet<&str>>::new();
    let mut data_declarations = HashMap::<String, usize>::new();
    for (file, text) in &code {
        for token in IDENTIFIER.find_iter(text) {
            *counts.entry(token.as_str().to_ascii_lowercase()).or_insert(0) += 1;
        }
        for declaration in PROCEDURE.captures_iter(text) {
            procedures.entry(declaration.get(1).unwrap().as_str()).or_default().insert(file);
        }
        for declaration in sources[file].lines().filter_map(|line| DATA.captures(line)) {
            *data_declarations.entry(declaration[1].to_owned()).or_default() += 1;
        }
    }
    let available = |name: &str, counts: &HashMap<String, usize>| {
        usable(name) && !counts.contains_key(&name.to_ascii_lowercase())
    };
    let mut named_sources = sources.clone();
    let mut files = HashMap::new();
    let mut swaps = HashMap::new();
    for (&paragraph, matched) in &matches {
        let name = &matched.unit.code.name;
        let old = &units[&paragraph].0;
        let file = format!("{old}.PAS");
        if !available(name, &counts) || name.len() > 8 {
            continue;
        }
        counts.insert(name.to_ascii_lowercase(), 1);
        swaps.insert(old.clone(), name.clone());
        for (address, name) in matched.linked_procedures() {
            let old = format!("P{address:04X}");
            // The linked objects already carry these names in their EXTDEFs.
            if !object_entry_names.contains(&old)
                && procedures.get(old.as_str()).is_some_and(|owners| owners.len() == 1 && owners.contains(file.as_str()))
                && available(name, &counts)
            {
                counts.insert(name.to_ascii_lowercase(), 1);
                swaps.insert(old, name.to_owned());
            }
        }
        let mut votes = HashMap::new();
        for (&holder, sibling) in &matches {
            let (start, end) = segments[&holder];
            let segment = &image.image[start as usize..(end as usize).min(image.image.len())];
            sibling.linked_data_votes(segment, name, &mut votes);
        }
        let fitted: HashMap<_, _> = votes.into_iter().filter_map(|(block, addresses)| {
            if addresses.len() != 1 {
                return None;
            }
            let address = addresses.into_iter().next()?;
            let size = matched.unit.data_symbols.var_blocks.get(block as usize)?.size;
            (address >= 0 && address + size <= data_size).then_some((block, address))
        }).collect();
        let source = &mut named_sources[&file];
        let mut lines: Vec<_> = source.lines().map(str::to_owned).collect();
        let string_tags: HashSet<_> = source.lines().filter_map(|line| {
            let declaration = DATA.captures(line)?;
            let kind = &declaration[2];
            kind.starts_with("string").then(|| {
                (i64::from_str_radix(&declaration[3], 16).unwrap(),
                    crate::tpu_line_budget::declaration_size(kind))
            })
        }).collect();
        let strings: HashSet<_> = matched.unit.data_symbols.variables.iter().filter_map(|var| {
            let address = fitted.get(&var.block)? + var.offset;
            (var.kind.is_empty() && string_tags.contains(&(address, Some(var.size)))).then_some(var.tag)
        }).collect();
        for line in &mut lines {
            let Some(decl) = DATA.captures(line) else { continue };
            let old = &decl[1];
            if data_declarations[old] != 1 {
                continue;
            }
            let kind = &decl[2];
            let Some(size) = crate::tpu_line_budget::declaration_size(kind) else { continue };
            let address = i64::from_str_radix(&decl[3], 16).unwrap();
            let mut vars: Vec<_> = matched.unit.data_symbols.variables.iter().filter_map(|var| {
                let start = fitted.get(&var.block)? + var.offset;
                let spelling = if var.kind.is_empty() && var.size == 256 && strings.contains(&var.tag) {
                    "string"
                } else {
                    var.kind.as_str()
                };
                (address <= start && start < address + size).then_some((start, var, spelling))
            }).collect();
            vars.sort_by_key(|&(start, _, _)| start);
            if counts.get(&old.to_ascii_lowercase()) == Some(&1) && old.starts_with('F') {
                let mut names = HashSet::new();
                let end = vars.iter().try_fold(address, |next, &(start, var, spelling)| {
                    (next == start && available(&var.name, &counts)
                        && names.insert(var.name.to_ascii_lowercase())
                        && crate::tpu_line_budget::declaration_size(spelling) == Some(var.size)
                        && (var.size == 1 || start % 2 == 0)).then_some(next + var.size)
                });
                if end == Some(address + size) {
                    *line = vars.iter().map(|&(start, var, spelling)| {
                        counts.insert(var.name.to_ascii_lowercase(), 1);
                        format!("  {}: {spelling}; {{ ds:{start:04X}h }}", var.name)
                    }).collect::<Vec<_>>().join("\n");
                }
            } else if let [(start, var, spelling)] = vars.as_slice() {
                if *start == address && var.size == size && kind.eq_ignore_ascii_case(spelling)
                    && !swaps.contains_key(old) && available(&var.name, &counts)
                {
                    counts.insert(var.name.to_ascii_lowercase(), 1);
                    swaps.insert(old.to_owned(), var.name.clone());
                }
            }
        }
        *source = format!("{{ TPU symbols from {} }}\n{{ original paragraph {paragraph:04X}h }}\n{}\n",
            matched.filename, lines.join("\n"));
        files.insert(file, (name, matched, fitted));
    }
    let renamed: IndexMap<_, _> = named_sources.into_iter().map(|(file, source)| {
        let rewritten = rename_source(&source, &swaps);
        let text = fold_renamed_controls(crate::unit_text::fold_long_headers(&rewritten));
        let Some((name, matched, fitted)) = files.get(&file) else { return (file, text) };
        let budgeted = std::fs::read(directory.join(&matched.filename)).ok().and_then(|raw| {
            let (total, records) = crate::tpulines::decode_tpu_tables(&matched.unit, &raw).ok()?;
            let first = records.iter().filter_map(|record| (record.c > 1).then_some(record.c)).min()?;
            let mut lines: Vec<_> = text.lines().map(str::to_owned).collect();
            restore_interface_procedures(&mut lines, &matched.unit);
            restore_uses(&mut lines, &matched.unit, &raw);
            let mut restored_fit = fitted.clone();
            crate::tpu_line_budget::insert_dropped_blocks(
                &mut lines, &matched.unit.data_symbols, &mut restored_fit, matched.coverage == 1.0,
                |name| available(name, &counts),
            );
            let restored = lines.join("\n") + "\n";
            let source = crate::tpu_line_budget::fit_interface_budget(
                &restored, &matched.unit.data_symbols.variables, &restored_fit, first,
            ).or_else(|| crate::tpu_line_budget::fit_interface_budget(
                &text, &matched.unit.data_symbols.variables, fitted, first,
            ))?;
            Some(crate::tpu_line_budget::pad_to_total(&source, total))
        });
        let source = budgeted.unwrap_or_else(|| {
            let mut lines = text.splitn(4, '\n');
            let symbols = lines.next().unwrap();
            let origin = lines.next().unwrap();
            let unit = lines.next().unwrap();
            let header = crate::tpu_line_budget::trail_banners(unit, &[origin, symbols]).unwrap();
            format!("{header}\n{}", lines.next().unwrap_or_default())
        });
        (format!("{name}.PAS"), source)
    }).collect();
    if renamed.values().all(|source| source.lines().all(|line| line.chars().count() <= 127)) {
        *sources = renamed;
        let filenames = files.into_iter()
            .map(|(source, (name, _, _))| (source, format!("{name}.PAS"))).collect();
        static RELAY_SYMBOL: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^[GBP][0-9A-F]{4}$").unwrap());
        swaps.retain(|name, _| RELAY_SYMBOL.is_match(name));
        return (filenames, swaps);
    }
    Default::default()
}
