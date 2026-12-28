//! Turn overlays on unnamed gaps into the variables that lie there.
//!
//! An indexed access only tells `base - low * size`. The reconstruction
//! declares the array at that base, over whatever gap is there. With every
//! use in view, the low bound and the variables beside it can be told apart.
//! The addresses of all declarations stay the same.

pub use crate::source_types::WordRules;
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::source_types::{apply, recovered, regex, Edit, Model, HEADER, LINE_CAP};

/// Arrays of smaller elements fill most gaps by chance.
const TELLING_SIZE: i64 = 8;

struct Declaration {
    name: String,
    address: i64,
    kind: String,
    line: std::ops::Range<usize>,
}

struct Cell {
    address: i64,
    size: i64,
    name: String,
    kind: String,
}

fn address(name: &str) -> Option<i64> {
    static NAME: LazyLock<Regex> = LazyLock::new(|| regex(r"^[FGBW]([0-9A-F]{4})$"));
    i64::from_str_radix(&NAME.captures(name)?[1], 16).ok()
}

fn element_size(kind: &str) -> Option<i64> {
    Some(match kind {
        "Byte" | "ShortInt" => 1,
        "Word" | "Integer" => 2,
        "LongInt" => 4,
        "string" => 256,
        _ => kind.strip_prefix("string[")?.strip_suffix(']')?.parse::<i64>().ok()? + 1,
    })
}

/// The run of plain declarations around one of them, in address order.
fn neighbours(text: &str, name: &str) -> Option<Vec<Declaration>> {
    static LINE: LazyLock<Regex> = LazyLock::new(|| regex(r"^  (\w+): ([^;{]+);(?: \{[^}]*\})?\n$"));
    let mut run: Vec<Declaration> = Vec::new();
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        // An overlay takes no storage.
        if line.starts_with("  ") && line.contains(" absolute ") && line.ends_with(";\n") {
            at += line.len();
            continue;
        }
        let row = LINE.captures(line).and_then(|row| Some((row[1].to_owned(), address(&row[1])?, row[2].to_owned())));
        match row {
            Some((name, address, kind)) if run.last().is_none_or(|last| last.address < address) => {
                run.push(Declaration { name, address, kind, line: at..at + line.len() });
            }
            _ if run.iter().any(|row| row.name == name) => break,
            Some((name, address, kind)) => run = vec![Declaration { name, address, kind, line: at..at + line.len() }],
            None => run.clear(),
        }
        at += line.len();
    }
    run.iter().any(|row| row.name == name).then_some(run)
}

/// Unnamed bytes. A larger filler must start at an even address.
fn filler(lines: &mut String, mut start: i64, end: i64, comments: bool) {
    while start < end {
        let size = if start % 2 != 0 { 1 } else { end - start };
        let kind = match size {
            1 => "ShortInt".into(),
            2 => "Integer".into(),
            4 => "LongInt".into(),
            _ => format!("array[0..{}] of Byte", size - 1),
        };
        lines.push_str(&format!("  F{start:04X}: {kind};"));
        if comments { lines.push_str(&format!(" {{ unreferenced gap at ds:{start:04X}h }}")) }
        lines.push('\n');
        start += size;
    }
}

/// Drop a declaration, and the `var` that it leaves empty.
pub(crate) fn without_declaration(text: &str, line: std::ops::Range<usize>) -> std::ops::Range<usize> {
    if text[..line.start].ends_with("\nvar\n") && !text[line.end..].starts_with("  ") {
        return line.start - 4..line.end;
    }
    line
}

/// Give the overlay in `file` its own storage. None leaves it alone.
fn place(sources: &IndexMap<String, String>, file: usize, row: &regex::Captures) -> Option<Vec<Edit>> {
    let model = Model::new(sources);
    let (name, base) = (&row[1], &row[5]);
    let start = address(name).filter(|start| address(base) == Some(*start))?;
    let (low, high): (i64, i64) = (row[2].parse().ok()?, row[3].parse().ok()?);
    let kind = &row[4];
    let size = element_size(kind)?;
    let host = model.globals.get(base)?;
    if !model.globals.contains_key(name) || model.uses(base, None).len() != 1 { return None }
    let text = model.texts[host.file];
    let run = neighbours(text, base)?;
    let end_of = |index: usize| run.get(index + 1).map(|next| next.address);

    // Sort the uses into elements and cells at a constant place.
    let mut cells: IndexMap<i64, Cell> = IndexMap::new();
    let mut edits = Vec::new();
    let mut elements = Vec::new();
    let mut lowest = high;
    let uses = model.uses(name, None);
    let index_of = |file: usize, at: usize| {
        let code = &model.blanks[file];
        let open = at + name.len();
        let end = crate::source_types::bracket_end(code, open)?;
        Some((code[open + 1..end - 1].to_owned(), end))
    };
    let all_constant = uses.iter().all(|&(file, at)| {
        index_of(file, at).is_some_and(|(index, _)| index.parse::<i64>().is_ok())
    });
    for &(file, at) in &uses {
        let (index, end) = index_of(file, at)?;
        let from = model.start(file, at);
        let Ok(value) = index.parse::<i64>() else {
            elements.push((file, from, at + name.len()));
            continue;
        };
        if all_constant {
            let address = start + value * size;
            let letter = if size == 1 { 'B' } else { 'G' };
            let cell = format!("{letter}{address:04X}");
            edits.push(Edit::new(file, from..end, cell.clone()));
            cells.insert(address, Cell { address, size, name: cell, kind: kind.into() });
        } else if value == 0 && kind.starts_with("string") {
            // A byte before the first string is a variable of its own.
            let code = &model.blanks[file];
            let close = crate::source_types::bracket_end(code, end)?;
            let offset: i64 = code[end + 1..close - 1].parse().ok()?;
            if !code[..from].ends_with("Byte(") || !code[close..].starts_with(')') || offset >= size { return None }
            let address = start + offset;
            let cell = format!("B{address:04X}");
            edits.push(Edit::new(file, from - 5..close + 1, cell.clone()));
            cells.insert(address, Cell { address, size: 1, name: cell, kind: "Byte".into() });
        } else {
            lowest = lowest.min(value);
            elements.push((file, from, at + name.len()));
        }
    }
    let mut taken = Vec::new();
    if !all_constant {
        if low != 0 { return None }
        let first = (lowest.min(1)..=lowest).find(|&first| {
            let range = start + first * size..start + (high + 1) * size;
            range.start % 2 == 0 && cells.values().all(|cell| cell.address + cell.size <= range.start)
                && run.iter().enumerate().all(|(index, row)| {
                    let Some(end) = end_of(index) else { return row.address >= range.end };
                    end <= range.start || row.address >= range.end || row.name.starts_with('F')
                        || size == 1 && end == row.address + 1 && matches!(row.kind.as_str(), "Byte" | "ShortInt")
                })
        })?;
        let range = start + first * size..start + (high + 1) * size;
        let array = format!("G{:04X}", range.start);
        if array != name && model.words.contains_key(&array) { return None }
        for (file, from, to) in elements { edits.push(Edit::new(file, from..to, array.clone())) }
        for row in run.iter().filter(|row| range.contains(&row.address) && !row.name.starts_with('F')) {
            static PLAIN: LazyLock<Regex> = LazyLock::new(|| regex(r"^ (?::=|=|<>) \d+\b"));
            let index = row.address - start;
            for (file, at) in model.uses(&row.name, None) {
                let end = at + row.name.len();
                if !PLAIN.is_match(&model.blanks[file][end..]) { return None }
                edits.push(Edit::new(file, model.start(file, at)..end, format!("{array}[{index}]")));
            }
            taken.push(row.address);
        }
        cells.insert(range.start, Cell { address: range.start, size: range.end - range.start, name: array,
            kind: format!("array[{first}..{high}] of {kind}") });
    }
    cells.sort_unstable_keys();

    // Rebuild the declarations from the first to the last one touched.
    let bounds = (cells.values().next()?.address, cells.values().map(|cell| cell.address + cell.size).max()?);
    let mut touched = Vec::new();
    for (index, row) in run.iter().enumerate() {
        let Some(end) = end_of(index) else {
            if row.address < bounds.1 { return None }
            continue;
        };
        if end <= bounds.0 || row.address >= bounds.1 { continue }
        if !row.name.starts_with('F') && !taken.contains(&row.address) { return None }
        // Only this overlay may refer to a gap that changes.
        if row.name.starts_with('F') && row.name != *base && !model.uses(&row.name, None).is_empty() { return None }
        touched.push((row, end));
    }
    let (first, last) = (touched.first()?, touched.last()?);
    if first.0.address > bounds.0 || last.1 < bounds.1 { return None }
    let comments = text.contains("; { ds:");
    let mut lines = String::new();
    let mut at = first.0.address;
    for cell in cells.values() {
        if cell.address < at || cell.size > 1 && cell.address % 2 != 0 { return None }
        filler(&mut lines, at, cell.address, comments);
        lines.push_str(&format!("  {}: {};", cell.name, cell.kind));
        if comments { lines.push_str(&format!(" {{ ds:{:04X}h }}", cell.address)) }
        lines.push('\n');
        at = cell.address + cell.size;
    }
    filler(&mut lines, at, last.1, comments);
    let whole = row.get(0).unwrap().range();
    let block = first.0.line.start..last.0.line.end;
    if file == host.file && whole.start < block.end && block.start < whole.end { return None }
    edits.push(Edit::new(host.file, block, lines));
    edits.push(Edit::new(file, without_declaration(model.texts[file], whole), String::new()));
    Some(edits)
}

fn place_overlays(sources: &mut IndexMap<String, String>) {
    static OVERLAY: LazyLock<Regex> = LazyLock::new(|| regex(concat!(r"(?m)^  ([GW][0-9A-F]{4}): array\[(\d+)\.\.(\d+)\] ",
        r"of (Byte|Word|Integer|LongInt|string(?:\[\d+\])?) absolute (F[0-9A-F]{4});\n")));
    loop {
        let found = sources.values().enumerate().find_map(|(file, text)| {
            OVERLAY.captures_iter(text).find_map(|row| place(sources, file, &row))
        });
        let Some(edits) = found else { return };
        if !apply(sources, vec![edits]) { return }
    }
}

/// Count the elements of a gap that follows an array and has their size.
fn extend_arrays(sources: &mut IndexMap<String, String>) {
    static ARRAY: LazyLock<Regex> =
        LazyLock::new(|| regex(r"(?m)^  (G[0-9A-F]{4}): array\[(\d+)\.\.(\d+)\] of [\w\[\]]+;"));
    let model = Model::new(sources);
    let mut groups = Vec::new();
    for (file, text) in model.texts.iter().enumerate() {
        for row in ARRAY.captures_iter(text) {
            let Some(run) = neighbours(text, &row[1]) else { continue };
            let Some(index) = run.iter().position(|item| item.name == row[1]) else { continue };
            let (Ok(low), Ok(high)) = (row[2].parse::<i64>(), row[3].parse::<i64>()) else { continue };
            let gaps = run[index + 1..].iter().take_while(|item| {
                item.name.starts_with('F') && model.globals.contains_key(&item.name)
                    && model.uses(&item.name, None).is_empty()
            }).count();
            let (Some(next), Some(end)) = (run.get(index + 1), run.get(index + 1 + gaps)) else { continue };
            let (own, count) = (next.address - run[index].address, high - low + 1);
            if gaps == 0 || count <= 0 || own % count != 0 { continue }
            let size = own / count;
            let gap = end.address - next.address;
            if size < TELLING_SIZE || gap % size != 0 { continue }
            let bound = row.get(3).unwrap().range();
            let mut edits = vec![Edit::new(file, bound, (high + gap / size).to_string())];
            edits.extend(run[index + 1..][..gaps].iter().map(|item| Edit::new(file, item.line.clone(), String::new())));
            groups.push(edits);
        }
    }
    apply(sources, groups);
}

/// The bytes of a local, for the types that the reconstruction declares.
pub(crate) fn local_size(kind: &str) -> Option<i64> {
    static ARRAY: LazyLock<Regex> = LazyLock::new(|| regex(r"^array\[(\d+)\.\.(\d+)\] of ([\w\[\]]+)$"));
    if let Some(row) = ARRAY.captures(kind) {
        return Some((row[2].parse::<i64>().ok()? - row[1].parse::<i64>().ok()? + 1) * local_size(&row[3])?);
    }
    match kind {
        "Boolean" | "Char" => Some(1),
        "Pointer" | "Single" => Some(4),
        "Real" => Some(6),
        "Text" => Some(256),
        _ => element_size(kind),
    }
}

/// Drop unused fillers that the compiler's own alignment recreates.
/// A local is named by its offset.
fn drop_local_padding(sources: &mut IndexMap<String, String>) {
    static LINE: LazyLock<Regex> = LazyLock::new(|| regex(r"^  (\w+): ([^;{]+);\n$"));
    if sources.values().any(|source| source.contains("{$A-") || source.contains(",A-")) { return }
    let model = Model::new(sources);
    let mut groups = Vec::new();
    for scope in &model.scopes {
        let mut at = scope.range.start;
        // The offset that the last named local reaches, and the fillers since.
        let mut reached: Option<i64> = None;
        let mut fillers: Vec<std::ops::Range<usize>> = Vec::new();
        let mut filled = Some(0);
        let mut one_byte = false;
        let removal = |fillers: &[std::ops::Range<usize>]| {
            let first = fillers.first()?.start;
            let last = fillers.last()?.end;
            // The last filler can also be the last declaration.
            let whole = without_declaration(model.texts[scope.file], first..last);
            Some(vec![Edit::new(scope.file, whole, String::new())])
        };
        for line in model.texts[scope.file][scope.range.clone()].split_inclusive('\n') {
            let span = at..at + line.len();
            at = span.end;
            if line == "begin\n" || line.starts_with("label ") {
                // The frame itself ends at an even offset.
                if filled == Some(1) && reached.is_some_and(|from| from % 2 != 0) { groups.extend(removal(&fillers)) }
                break;
            }
            if line.contains(" absolute ") && line.ends_with(";\n") { continue }
            let row = LINE.captures(line);
            let name = row.as_ref().map_or("", |row| row.get(1).unwrap().as_str());
            if name.starts_with("Pad") && scope.names.contains_key(name) && model.uses(name, Some(scope)).is_empty() {
                fillers.push(span);
                let size = row.as_ref().and_then(|row| local_size(&row[2]));
                one_byte = size == Some(1);
                filled = filled.zip(size).map(|(sum, size)| sum + size);
                continue;
            }
            let offset = name.strip_prefix('L').and_then(|digits| digits.parse::<i64>().ok());
            let size = row.as_ref().and_then(|row| local_size(&row[2]));
            if let (Some(offset), Some(size), Some(filled)) = (offset, size, filled) {
                // Named locals and fillers tile the frame.
                let from = reached.unwrap_or(offset - size - filled);
                let placed = |from: i64| if size > 1 { (from + size + 1) & !1 } else { from + size };
                if placed(from) == offset {
                    groups.extend(removal(&fillers));
                } else if one_byte && placed(offset - size - 1) == offset {
                    groups.extend(removal(&fillers[fillers.len() - 1..]));
                }
            }
            reached = offset;
            fillers.clear();
            filled = Some(0);
            one_byte = false;
        }
    }
    apply(sources, groups);
}

/// Drop the unit before a name that only one unit declares.
fn drop_qualifiers(sources: &mut IndexMap<String, String>) {
    static NAME: LazyLock<Regex> = LazyLock::new(|| regex(r"\b(TPD[0-9A-F]{4})\.([A-Z][0-9A-F]+)\b"));
    let model = Model::new(sources);
    let mut groups = Vec::new();
    for (file, code) in model.blanks.iter().enumerate() {
        for found in NAME.captures_iter(code) {
            let (whole, name) = (found.get(0).unwrap(), &found[2]);
            let routine = model.routines.iter().find(|routine| routine.name == *name);
            let owner = match (routine, model.globals.get(name)) {
                (Some(routine), None) if routine.headers.iter().all(|row| row.0 == routine.headers[0].0) =>
                    routine.headers[0].0,
                (None, Some(declared)) if recovered(name) => declared.file,
                _ => continue,
            };
            let unit = sources.get_index(owner).and_then(|(source, _)| source.strip_suffix(".PAS"));
            let local = model.scopes.iter().any(|scope| scope.file == file && scope.names.contains_key(name));
            if unit == Some(&found[1]) && !local {
                groups.push(vec![Edit::new(file, whole.range(), name.into())]);
            }
        }
    }
    apply(sources, groups);
}

/// Break headers that grew past the longest line that TPC reads.
fn wrap_headers(sources: &mut IndexMap<String, String>) {
    for source in sources.values_mut() {
        if source.lines().all(|line| line.len() <= LINE_CAP) { continue }
        let mut out = String::new();
        let mut at = 0;
        for found in HEADER.find_iter(source) {
            if found.as_str().lines().all(|line| line.len() <= LINE_CAP) { continue }
            out.push_str(&source[at..found.start()]);
            at = found.end();
            let mut width = 0;
            for (index, group) in found.as_str().split("; ").flat_map(|part| part.split(";\n")).enumerate() {
                let group = group.trim();
                if index > 0 {
                    // One more column for the semicolon that follows.
                    if width + group.len() + 3 > LINE_CAP {
                        out.push_str(";\n  ");
                        width = 2;
                    } else {
                        out.push_str("; ");
                        width += 2;
                    }
                }
                out.push_str(group);
                width += group.len();
            }
        }
        out.push_str(&source[at..]);
        *source = out;
    }
}

/// Refine the declarations of one program after all its sources are planned.
pub fn refine(sources: &mut IndexMap<String, String>, rules: WordRules) {
    place_overlays(sources);
    extend_arrays(sources);
    crate::source_types::refine_types(sources, rules);
    drop_local_padding(sources);
    drop_qualifiers(sources);
    wrap_headers(sources);
}
