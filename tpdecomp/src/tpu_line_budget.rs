//! Fit named unit declarations to the line budget of a sibling TPU.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;

use crate::tpu_layout::{DataSymbols, VarSym};

const MAX_LINE: usize = 127;
const BANNER_ORDER: [&str; 3] = [
    "{ original paragraph ", "{ TPU symbols from ", "{ tpdecomp: reconstructed from ",
];
static DECL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^  ([A-Za-z_][A-Za-z0-9_]*): (.+?);").unwrap()
});

fn banner_rank(line: &str) -> Option<usize> {
    BANNER_ORDER.iter().position(|prefix| line.starts_with(prefix))
}

/// Keep provenance on the unit line, in ledger-then-source priority.
pub fn trail_banners(unit_line: &str, banners: &[&str]) -> Option<String> {
    let mut ordered = banners.iter().map(|&line| Some((banner_rank(line)?, line)))
        .collect::<Option<Vec<_>>>()?;
    ordered.sort_by_key(|(rank, _)| *rank);
    let mut line = unit_line.to_owned();
    for (_, note) in ordered {
        if line.chars().count() + 1 + note.chars().count() <= MAX_LINE {
            line.push(' ');
            line.push_str(note);
        }
    }
    Some(line)
}

pub(crate) fn declaration_size(kind: &str) -> Option<i64> {
    static EXTENT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:array\[0\.\.(\d+)\] of byte|string\[(\d+)\])$").unwrap()
    });
    let kind = kind.trim().to_ascii_lowercase();
    match kind.as_str() {
        "shortint" | "byte" | "boolean" | "char" => Some(1),
        "integer" | "word" => Some(2),
        "longint" | "pointer" => Some(4),
        "real" => Some(6),
        "file" => Some(128),
        "string" | "text" => Some(256),
        _ => {
            let parts = EXTENT.captures(&kind)?;
            parts.get(1).or_else(|| parts.get(2))?.as_str().parse::<i64>().ok()?.checked_add(1)
        }
    }
}

fn decl_block(line: &str, name: &str, kind: &str, by_address: &HashMap<i64, Vec<&VarSym>>) -> Option<i64> {
    static ADDRESS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\{ ds:([0-9a-f]+)h \}").unwrap());
    let address = i64::from_str_radix(&ADDRESS.captures(line)?[1], 16).ok()?;
    let size = declaration_size(kind)?;
    let matches = by_address.get(&address)?.iter().copied().filter(|var| var.size == size);
    let mut candidates = matches.clone();
    let first = candidates.next()?;
    if candidates.next().is_none() {
        return Some(first.block);
    }
    let mut named = matches.filter(|var| var.name == name);
    let selected = named.next()?;
    named.next().is_none().then_some(selected.block)
}

struct Declaration<'a> {
    original: &'a str,
    name: &'a str,
    kind: &'a str,
    block: Option<i64>,
}

fn regroup(declarations: &[Declaration<'_>]) -> Option<Vec<String>> {
    let mut lines = Vec::new();
    let mut previous_block = None;
    for group in declarations.chunk_by(|left, right| left.block == right.block && left.kind == right.kind) {
        let first = &group[0];
        if let Some(block) = first.block {
            let prefix = if lines.is_empty() || previous_block != Some(block) { "var " } else { "  " };
            let names = group.iter().map(|var| var.name).collect::<Vec<_>>().join(", ");
            lines.push(format!("{prefix}{names}: {};", first.kind));
            previous_block = Some(block);
        } else {
            for declaration in group {
                lines.push(if lines.is_empty() {
                    format!("var {}", declaration.original.trim_start())
                } else {
                    declaration.original.to_owned()
                });
            }
        }
    }
    lines.iter().all(|line| line.chars().count() <= MAX_LINE).then_some(lines)
}

/// Insert unreferenced TPU blocks only where the linked layout proves the drop.
pub(crate) fn insert_dropped_blocks(
    lines: &mut Vec<String>, symbols: &DataSymbols, fitted: &mut HashMap<i64, i64>,
    full_match: bool, available: impl Fn(&str) -> bool,
) {
    let mut relative = 0;
    let offsets: Vec<_> = symbols.var_blocks.iter().map(|block| {
        let start = relative;
        relative += block.size;
        start
    }).collect();
    let mut bases = HashMap::<_, usize>::new();
    let mut by_address = HashMap::<_, Vec<_>>::new();
    let mut kept = Vec::new();
    for (&block, &address) in fitted.iter() {
        let Some(&offset) = offsets.get(block as usize) else { continue };
        *bases.entry(address - offset).or_default() += 1;
        kept.push(address..address + symbols.var_blocks[block as usize].size);
    }
    for var in &symbols.variables {
        if let Some(&address) = fitted.get(&var.block) {
            by_address.entry(address + var.offset).or_default().push(var);
        }
    }
    let max_votes = bases.values().copied().max().unwrap_or(0);
    let mut best = bases.into_iter().filter(|&(_, votes)| votes == max_votes);
    let base = match best.next() {
        Some((base, votes)) if votes >= 2 && best.next().is_none() => base,
        _ if full_match => match fitted.get(&0) {
            Some(&base) => base,
            None => return,
        },
        _ => return,
    };
    let Some(end) = lines.iter().position(|line| line == "implementation") else { return };
    let Some(start) = lines[..end].iter().position(|line| line == "var") else { return };
    let end = (start + 1..end).find(|&index| {
        lines[index].starts_with("procedure ") || lines[index].starts_with("function ")
    }).unwrap_or(end);
    let Some(placed) = (start + 1..end).filter_map(|index| {
        let line = &lines[index];
        let parts = DECL.captures(line)?;
        Some(decl_block(line, &parts[1], &parts[2], &by_address).map(|block| (index, block)))
    }).collect::<Option<Vec<_>>>() else { return };
    if placed.is_empty() || !placed.windows(2).all(|pair| pair[0].1 <= pair[1].1) {
        return;
    }
    let mut inserted = Vec::new();
    for (index, block) in symbols.var_blocks.iter().enumerate() {
        let id = index as i64;
        let address = base + offsets[index];
        if !block.in_interface || fitted.contains_key(&id) || !kept.iter().any(|extent| extent.contains(&address)) {
            continue;
        }
        let Some(declarations) = symbols.variables.iter().filter(|var| var.block == id).map(|var| {
            (available(&var.name) && declaration_size(&var.kind) == Some(var.size)).then(|| {
                format!("  {}: {}; {{ ds:{:04X}h }}", var.name, var.kind, address + var.offset)
            })
        }).collect::<Option<Vec<_>>>() else { continue };
        if !declarations.is_empty() {
            let position = placed.iter().find_map(|&(index, block)| (block > id).then_some(index)).unwrap_or(end);
            inserted.push((position, declarations));
            fitted.insert(id, address);
        }
    }
    for (position, declarations) in inserted.into_iter().rev() {
        lines.splice(position..position, declarations);
    }
}

/// Reflow the interface so the first non-forward implementation routine
/// lands on `first_c`. A declaration without unique block evidence stays verbatim.
pub fn fit_interface_budget(
    text: &str, vars: &[VarSym], fitted: &HashMap<i64, i64>, first_c: i64,
) -> Option<String> {
    static VAR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^var\b").unwrap());

    let normalized = text.replace("\r\n", "\n");
    let lines: Vec<_> = source_lines(&normalized).collect();
    let banner_count = lines.iter().take_while(|line| banner_rank(line).is_some()).count();
    let (banners, lines) = lines.split_at(banner_count);
    let iface = lines.iter().position(|&line| line == "interface")?;
    let implementation = lines.iter().position(|&line| line == "implementation")?;
    if implementation <= iface {
        return None;
    }
    let mut head: Vec<_> = lines[..=iface].iter().filter(|line| !line.trim().is_empty()).map(|&line| line.to_owned()).collect();
    let unit_line = head.first().filter(|line| line.starts_with("unit "))?;
    head[0] = trail_banners(unit_line, banners)?;
    let preamble = lines[implementation..].iter().position(|line| {
        (line.starts_with("procedure ") || line.starts_with("function "))
            && !line.trim_end().ends_with("forward;")
    })?;
    let budget = usize::try_from(first_c.checked_sub(1 + preamble as i64)?).ok()?;

    let mut by_address: HashMap<_, Vec<_>> = HashMap::new();
    for var in vars {
        if let Some(address) = fitted.get(&var.block).and_then(|base| base.checked_add(var.offset)) {
            by_address.entry(address).or_default().push(var);
        }
    }
    let mut before = Vec::new();
    let mut after = Vec::new();
    let mut declarations = Vec::new();
    let mut seen_vars = false;
    let mut comment = false;
    for &line in &lines[iface + 1..implementation] {
        let trimmed = line.trim();
        if comment || trimmed.starts_with('{') && !trimmed.starts_with("{$") {
            comment = !line.contains('}');
        } else if VAR.is_match(line) {
            seen_vars = true;
        } else if let Some(parts) = DECL.captures(line.trim_end()) {
            if !seen_vars {
                return None;
            }
            let name = parts.get(1)?.as_str();
            let kind = parts.get(2)?.as_str();
            let block = decl_block(line, name, kind, &by_address);
            declarations.push(Declaration { original: line, name, kind, block });
        } else if !trimmed.is_empty() {
            if seen_vars {
                after.push(line.to_owned());
            } else {
                before.push(line.to_owned());
            }
        }
    }
    if comment {
        return None;
    }
    head.extend(before);
    head.extend(regroup(&declarations)?);
    head.extend(after);
    if head.len() > budget {
        return None;
    }
    head.resize(budget, String::new());
    head.extend(lines[implementation..].iter().map(|&line| line.to_owned()));
    Some(join_source(&head, text.ends_with('\n')))
}

fn source_lines(text: &str) -> impl Iterator<Item = &str> {
    text.split_terminator([
        '\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}', '\u{2029}',
    ])
}

fn join_source<T: AsRef<str>>(lines: &[T], trailing_newline: bool) -> String {
    let mut text = lines.iter().map(AsRef::as_ref).collect::<Vec<_>>().join("\n");
    if trailing_newline {
        text.push('\n');
    }
    text
}

/// Pad to the recorded total using blank lines ahead of the closing `end.`.
pub fn pad_to_total(text: &str, total: i64) -> String {
    let normalized = text.replace("\r\n", "\n");
    let mut lines: Vec<_> = source_lines(&normalized).collect();
    if lines.last() == Some(&"end.") && total > lines.len() as i64 {
        let end = lines.pop().unwrap();
        lines.resize(total as usize - 1, "");
        lines.push(end);
    }
    join_source(&lines, text.ends_with('\n'))
}
