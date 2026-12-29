//! Turn overlays on unnamed gaps into the variables that lie there.
//!
//! An indexed access only tells `base - low * size`. The reconstruction
//! declares the array at that base, over whatever gap is there. With every
//! use in view, the low bound and the variables beside it can be told apart.
//! The addresses of all declarations stay the same.

use std::collections::HashSet;
use std::ops::Range;
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::ledger::tpu_symbols_source;
pub use crate::source_types::WordRules;
use crate::source_types::{apply, recovered, regex, Edit, Model, Scope, HEADER, LINE_CAP};

/// Arrays of smaller elements fill most gaps by chance.
const TELLING_SIZE: i64 = 8;

struct Declaration {
    name: String,
    address: i64,
    kind: String,
    line: Range<usize>,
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
pub(crate) fn without_declaration(text: &str, line: Range<usize>) -> Range<usize> {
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

/// Whether a `for` over a one-byte variable saves its bound in the frame.
/// TPC places that byte right behind the last local.
fn saves_byte_bound(texts: &[&str], file: usize, scope: &std::ops::Range<usize>) -> bool {
    static LOOP: LazyLock<Regex> = LazyLock::new(|| regex(r"\bfor (\w+) := .*? (?:down)?to (.+?) do\b"));
    static CONSTANT: LazyLock<Regex> = LazyLock::new(|| regex(r"^(?:-?\d+|'.'|#\d+|True|False)$"));
    let own = &texts[file][scope.clone()];
    LOOP.captures_iter(own).filter(|row| !CONSTANT.is_match(&row[2])).any(|row| {
        let declared = regex(&format!(r"(?m)^\s*{}: (\w+);", &row[1]));
        std::iter::once(own).chain(texts.iter().copied()).find_map(|text| declared.captures(text))
            .is_some_and(|kind| local_size(&kind[1]) == Some(1))
    })
}

/// A named local, which its name places in the frame, and the unused fillers
/// before it. The last one of a routine has no name and holds the final fillers.
struct Local {
    name: String,
    kind: String,
    size: Option<i64>,
    line: Range<usize>,
    offset: Option<i64>,
    /// The offset that the locals before the fillers reach.
    from: Option<i64>,
    fillers: Vec<(Range<usize>, Option<i64>)>,
}

/// Where a local of `size` bytes behind the offset `from` ends.
fn placed(from: i64, size: i64) -> i64 {
    if size > 1 { (from + size + 1) & !1 } else { from + size }
}

fn locals(model: &Model, scope: &Scope) -> Vec<Local> {
    static LINE: LazyLock<Regex> = LazyLock::new(|| regex(r"^  (\w+): ([^;{]+);\n$"));
    let mut out: Vec<Local> = Vec::new();
    let mut at = scope.range.start;
    let mut fillers: Vec<(Range<usize>, Option<i64>)> = Vec::new();
    for line in model.texts[scope.file][scope.range.clone()].split_inclusive('\n') {
        let span = at..at + line.len();
        at = span.end;
        let last = line == "begin\n" || line.starts_with("label ");
        // An overlay takes no storage.
        if !last && line.contains(" absolute ") && line.ends_with(";\n") { continue }
        let row = LINE.captures(line).filter(|_| !last);
        let (name, kind) = row.map_or_else(Default::default, |row| (row[1].to_owned(), row[2].to_owned()));
        let size = local_size(&kind);
        if name.starts_with("Pad") && scope.names.contains_key(&name) && model.uses(&name, Some(scope)).is_empty() {
            fillers.push((span, size));
            continue;
        }
        let offset = crate::frame_layout::declared_depth(&name);
        // Named locals and fillers tile the frame, which starts at an even offset.
        // The byte that aligns a short string is not part of a filler. A byte
        // that is the result of a function takes the first place.
        let tiled = || fillers.iter().try_fold(offset? - size?, |from, filler| Some(from - filler.1?))
            .map(|from| if size.is_some_and(|size| size % 2 != 0) { from & !1 } else { from });
        let from = out.last().and_then(|before| before.offset).or_else(tiled);
        out.push(Local { name, kind, size, line: span, offset, from, fillers: std::mem::take(&mut fillers) });
        if last { break }
    }
    out
}

fn remove_fillers(model: &Model, scope: &Scope, fillers: &[(Range<usize>, Option<i64>)]) -> Option<Vec<Edit>> {
    // The last filler can also be the last declaration.
    let whole = without_declaration(model.texts[scope.file], fillers.first()?.0.start..fillers.last()?.0.end);
    Some(vec![Edit::new(scope.file, whole, String::new())])
}

/// Drop unused fillers that the compiler's own alignment recreates.
fn drop_local_padding(sources: &mut IndexMap<String, String>) {
    if unaligned(sources) { return }
    let model = Model::new(sources);
    let mut groups = Vec::new();
    for scope in &model.scopes {
        for local in locals(&model, scope) {
            let fillers = &local.fillers;
            if local.name.is_empty() {
                // The frame itself ends at an even offset.
                if matches!(fillers[..], [(_, Some(1))]) && local.from.is_some_and(|from| from % 2 != 0)
                    && !saves_byte_bound(&model.texts, scope.file, &scope.range)
                {
                    groups.extend(remove_fillers(&model, scope, fillers));
                }
                continue;
            }
            let (Some(offset), Some(size), Some(from)) = (local.offset, local.size, local.from) else { continue };
            // The last filler can be alignment even if the others are not.
            let Some(before) = fillers.iter().rev().skip(1).map(|filler| filler.1).sum::<Option<i64>>() else { continue };
            if placed(from, size) == offset {
                groups.extend(remove_fillers(&model, scope, fillers));
            } else if matches!(fillers.last(), Some((_, Some(1)))) && placed(from + before, size) == offset {
                groups.extend(remove_fillers(&model, scope, &fillers[fillers.len() - 1..]));
            }
        }
    }
    apply(sources, groups);
}

/// The types of unused variables that fill `size` bytes at an even offset.
/// Whole strings come first, then short strings like those beside the filler,
/// then up to four words. None if that does not explain the size.
fn pieces(size: i64, beside: [&str; 2], word: &str) -> Option<Vec<String>> {
    const WORDS: i64 = 8;
    let slot = |kind: &str| element_size(kind).filter(|_| kind.starts_with("string")).map(|size| (size + 1) & !1);
    let mut out = vec!["string".to_owned(); usize::try_from(size / 256).ok()?];
    let mut rest = size % 256;
    if let Some((kind, slot)) = beside.into_iter().filter_map(|kind| Some((kind, slot(kind)?)))
        .find(|&(_, slot)| slot > 2 && slot <= rest && rest % slot <= WORDS) {
        out.extend(std::iter::repeat_n(kind.to_owned(), (rest / slot) as usize));
        rest %= slot;
    } else if rest > WORDS && size < 256 && beside.contains(&"string") {
        out.push(format!("string[{}]", rest - 1));
        rest = 0;
    }
    if rest > WORDS { return None }
    let words = std::iter::repeat_n(word.to_owned(), (rest / 2) as usize);
    // Words stay together with the numbers beside the filler.
    if beside[0].is_empty() || beside[0].starts_with("string") { out.extend(words) } else { out.splice(0..0, words); }
    Some(out)
}

/// The types that take the place of the fillers before `local`.
fn filled(local: &Local, beside: [&str; 2], word: &str, bound: bool) -> Option<Vec<String>> {
    let from = local.from?;
    let total = local.fillers.iter().map(|filler| filler.1).sum::<Option<i64>>()?;
    let end = from + total;
    // TPC aligns the first word or string itself.
    let room = total - from % 2;
    let mut choices = Vec::new();
    if room >= 2 {
        let kinds = pieces(room - room % 2, beside, word)?;
        let mut longer = kinds.clone();
        longer.push("Byte".into());
        choices.extend([kinds, longer]);
    }
    if total <= 2 { choices.push(vec!["Byte".into(); total as usize]) }
    choices.into_iter().find(|kinds| {
        let Some(at) = kinds.iter().try_fold(from, |at, kind| Some(placed(at, local_size(kind)?))) else { return false };
        match (local.offset, local.size) {
            (Some(offset), Some(size)) => placed(at, size) == offset,
            // Only the even end of the frame counts, unless a bound follows.
            _ => local.name.is_empty() && (at == end || !bound && (at + 1) & !1 == (end + 1) & !1),
        }
    })
}

/// Declare unused fillers as the ordinary variables that their size suggests.
/// The author's types are unknown, so the names stay `Pad`.
fn type_fillers(sources: &mut IndexMap<String, String>, word: &str) {
    let aligned = !unaligned(sources);
    let model = Model::new(sources);
    let mut groups = Vec::new();
    for scope in &model.scopes {
        // Such a unit follows the symbols of its TPU.
        if tpu_symbols_source(model.texts[scope.file]).is_some() { continue }
        let rows = locals(&model, scope);
        let bound = saves_byte_bound(&model.texts, scope.file, &scope.range);
        let mut number = 0;
        let mut edits = Vec::new();
        for (index, local) in rows.iter().enumerate() {
            let (Some(first), Some(last)) = (local.fillers.first(), local.fillers.last()) else { continue };
            let before = index.checked_sub(1).map_or("", |index| &rows[index].kind);
            let kinds = Some(()).filter(|()| aligned).and_then(|()| filled(local, [before, &local.kind], word, bound));
            let kinds = kinds.unwrap_or_else(|| local.fillers.iter().map(|(line, size)| match size {
                Some(2) => word.to_owned(),
                Some(256) => "string".into(),
                _ => {
                    let text = model.texts[scope.file][line.clone()].trim_end();
                    text.split_once(": ").map_or(text, |row| row.1).trim_end_matches(';').to_owned()
                }
            }).collect());
            let mut lines = String::new();
            for group in kinds.chunk_by(|a, b| a == b) {
                // More of one kind read best as an array.
                let (count, kind) = if group.len() > 4 {
                    (1, format!("array[1..{}] of {}", group.len(), group[0]))
                } else {
                    (group.len(), group[0].clone())
                };
                for _ in 0..count {
                    number += 1;
                    while scope.names.get(&format!("Pad{number}")).is_some()
                        && !model.uses(&format!("Pad{number}"), Some(scope)).is_empty() { number += 1 }
                    lines.push_str(&format!("  Pad{number}: {kind};\n"));
                }
            }
            edits.push(Edit::new(scope.file, first.0.start..last.0.end, lines));
        }
        if !edits.is_empty() { groups.push(edits) }
    }
    apply(sources, groups);
}

fn unaligned(sources: &IndexMap<String, String>) -> bool {
    sources.values().any(|source| source.contains("{$A-") || source.contains(",A-"))
}

/// Give the unused bytes before a local to that local.
fn absorb_fillers(sources: &mut IndexMap<String, String>) {
    // A range check depends on the declared bounds.
    if unaligned(sources) || sources.values().any(|source| source.contains("{$R+}") || source.contains(",R+")) { return }
    let model = Model::new(sources);
    let mut groups = Vec::new();
    for scope in &model.scopes {
        let rows = locals(&model, scope);
        for (index, local) in rows.iter().enumerate() {
            let (Some(offset), Some(from), false) = (local.offset, local.from, local.fillers.is_empty()) else { continue };
            let next = rows.get(index + 1).map_or("", |row| &row.kind);
            let before = index.checked_sub(1).map_or("", |index| &rows[index].kind);
            groups.extend(longer_array(&model, scope, local, from, offset)
                .or_else(|| cleared_string(&model, scope, local, from, offset, [before, next])));
        }
    }
    apply(sources, groups);
}

/// A filler that holds whole elements of the array behind it. The first
/// element is the deepest one, so only the high bound changes.
fn longer_array(model: &Model, scope: &Scope, local: &Local, from: i64, offset: i64) -> Option<Vec<Edit>> {
    static ARRAY: LazyLock<Regex> = LazyLock::new(|| regex(r"^array\[(\d+)\.\.(\d+)\] of ([\w\[\]]+)$"));
    let row = ARRAY.captures(&local.kind)?;
    let (low, high): (i64, i64) = (row[1].parse().ok()?, row[2].parse().ok()?);
    let size = local_size(&row[3]).filter(|&size| size >= TELLING_SIZE)?;
    let count = (offset - from) / size;
    if count <= high - low + 1 || placed(from, count * size) != offset { return None }
    let code = &model.blanks[scope.file];
    if !model.uses(&local.name, Some(scope)).iter().all(|&(_, at)| code[at + local.name.len()..].starts_with('[')) {
        return None;
    }
    let mut edits = remove_fillers(model, scope, &local.fillers)?;
    let kind = format!("array[{low}..{}] of {}", low + count - 1, &row[3]);
    edits.push(Edit::new(scope.file, local.line.clone(), format!("  {}: {kind};\n", local.name)));
    Some(edits)
}

/// A byte that is only set to 0, at the far end of unused bytes. TPC clears a
/// string through its length byte.
fn cleared_string(
    model: &Model, scope: &Scope, local: &Local, from: i64, offset: i64, beside: [&str; 2],
) -> Option<Vec<Edit>> {
    static CLEAR: LazyLock<Regex> = LazyLock::new(|| regex(r"^ := (0)(?:;| else\b)"));
    let uses = model.uses(&local.name, Some(scope));
    if local.kind != "Byte" || offset % 2 != 0 || uses.is_empty() { return None }
    let mut edits = Vec::new();
    for (file, at) in uses {
        let end = at + local.name.len();
        let value = CLEAR.captures(&model.blanks[file][end..])?.get(1)?.range();
        edits.push(Edit::new(file, end + value.start..end + value.end, "''".into()));
    }
    // Strings lie at even offsets. Prefer the type of a string beside it.
    let start = from + from % 2;
    let room = offset - start;
    let slot = |kind: &str| element_size(kind).filter(|_| kind.starts_with("string")).map(|size| (size + 1) & !1);
    let kind = match beside.into_iter().find(|kind| slot(kind).is_some_and(|slot| room % slot == 0)) {
        Some(kind) => kind.to_owned(),
        None if room >= 256 => "string".into(),
        None if room >= 4 => format!("string[{}]", room - 1),
        None => return None,
    };
    // The rest keeps the names of the fillers.
    let mut names = local.fillers.iter().map(|(line, _)| {
        let line = &model.texts[scope.file][line.clone()];
        line.split(':').next().unwrap_or(line)
    });
    let mut lines = String::new();
    if start > from { lines.push_str(&format!("{}: Byte;\n", names.next()?)) }
    match room - slot(&kind)? {
        0 => {}
        rest => lines.push_str(&format!("{}: array[0..{}] of Byte;\n", names.next()?, rest - 1)),
    }
    lines.push_str(&format!("  {}: {kind};\n", local.name));
    edits.push(Edit::new(scope.file, local.fillers.first()?.0.start..local.line.end, lines));
    Some(edits)
}

/// Drop the unit before a name that only one unit declares.
fn drop_qualifiers(sources: &mut IndexMap<String, String>) {
    static NAME: LazyLock<Regex> = LazyLock::new(|| regex(r"\b(TPD[0-9A-F]{4})\.([A-Z][0-9A-F]+|TPDR[0-9A-F]{4})\b"));
    let model = Model::new(sources);
    let mut groups = Vec::new();
    for (file, code) in model.blanks.iter().enumerate() {
        for found in NAME.captures_iter(code) {
            let (whole, name) = (found.get(0).unwrap(), &found[2]);
            let routine = model.routines.iter().find(|routine| routine.name == *name);
            // A unit cannot see the routines of the program.
            let visible = |of: usize| of == file || !model.texts[of].contains("\nprogram ") && !model.texts[of].starts_with("program ");
            let homes: HashSet<usize> = routine.into_iter().flat_map(|routine| &routine.headers)
                .map(|row| row.0).filter(|&of| visible(of)).collect();
            let owner = match (routine, model.globals.get(name)) {
                (Some(_), None) if homes.len() == 1 => *homes.iter().next().unwrap(),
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
    let width = crate::config::active().line_width;
    crate::source_conditions::join(sources, width);
    absorb_fillers(sources);
    drop_local_padding(sources);
    type_fillers(sources, rules.preferred.unwrap_or("Integer"));
    crate::source_names::name_all_routines(sources);
    drop_qualifiers(sources);
    // The final names tell which lines fit.
    crate::source_conditions::drop_blocks(sources, width, crate::config::active().elide_begin_end);
    sources.values_mut().for_each(crate::source_names::name_labels);
    wrap_headers(sources);
    for source in sources.values_mut() {
        // Such a unit follows the line table of its TPU.
        if tpu_symbols_source(source).is_none() {
            // Lines that were too long to indent can be wrapped now.
            let indented = crate::source_wrap::wrap(&crate::reindent::plan(source, i64::MAX).0, width);
            let fits = indented.lines().all(|line| line.len() <= LINE_CAP);
            *source = if fits { indented } else { crate::source_wrap::wrap(source, width) };
        }
    }
}
