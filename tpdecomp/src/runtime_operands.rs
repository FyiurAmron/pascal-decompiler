//! Type globals by the runtime calls that receive their addresses.
//!
//! The scan follows the pushes of straight-line code, so an operand is
//! found even if the arguments after it are computed or indexed.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::data_layout::DataItem;
use crate::s6::MInsn;

#[derive(Default)]
pub struct Operands {
    pub strings: HashSet<i64>,
    pub files: HashSet<i64>,
    pub longints: HashSet<i64>,
}

/// Word positions of the string pointers and of the file, from the top.
fn positions(name: &str) -> (&'static [usize], Option<usize>) {
    match name {
        "str_copy" | "str_append" => (&[0], None),
        "str_eq" | "str_pos" => (&[0, 2], None),
        "str_copy_fn" | "str_delete" => (&[2], None),
        "str_insert" => (&[1, 3], None),
        "str_insert_stmt" => (&[2, 4], None),
        "text_write_str" => (&[1], Some(3)),
        "text_write_char" => (&[], Some(2)),
        "text_write_long" => (&[], Some(3)),
        "text_write_real" => (&[], Some(5)),
        "text_writeln" | "text_write_close" | "text_readln" => (&[], Some(0)),
        "text_read_int" | "text_read_char" => (&[], Some(0)),
        "text_read_str" => (&[1], Some(3)),
        _ => (&[], None),
    }
}

/// Words that the callee removes. An unlisted name ends the expression.
fn popped(name: &str) -> Option<usize> {
    Some(match name {
        "str_copy" | "str_append" | "text_writeln" | "text_write_close" | "text_readln" => 2,
        "str_eq" | "str_pos" | "str_copy_fn" | "str_delete" => 4,
        "str_of_char" => 1,
        "str_insert" => 5,
        "str_insert_stmt" => 6,
        "text_write_char" => 2,
        "text_write_str" | "text_write_long" | "text_read_str" => 3,
        "text_write_real" => 5,
        "text_read_int" | "text_read_char" | "io_check" => 0,
        _ => return None,
    })
}

impl Operands {
    pub fn collect(&mut self, code: &[MInsn], names: &HashMap<i64, String>) {
        let targets: HashSet<_> = code.iter().filter_map(|insn| insn.branch_target).collect();
        // The low word of a pointer carries its address.
        let mut stack: Vec<Option<i64>> = Vec::new();
        let mut di = None;
        // Stack depths and offsets of the globals pushed last.
        let mut cells: Vec<(usize, i64)> = Vec::new();
        for (index, insn) in code.iter().enumerate() {
            if targets.contains(&insn.addr) {
                stack.clear();
            }
            match insn.raw.as_slice() {
                &[0xbf, low, high] if !insn.reloc => di = Some(i64::from(u16::from_le_bytes([low, high]))),
                [0x57] if index > 0 && code[index - 1].raw == [0x1e] => stack.push(di),
                [0x50..=0x57 | 0x06 | 0x0e | 0x16 | 0x1e] | [0x6a, _] | [0x68, _, _] => stack.push(None),
                &[0xff, 0x36, low, high] if !insn.reloc => {
                    let cell = i64::from(u16::from_le_bytes([low, high]));
                    // The high word of a global was pushed just before.
                    if cells.last() == Some(&(stack.len(), cell + 2)) {
                        cells.push((stack.len() + 1, cell));
                    } else {
                        cells = vec![(stack.len() + 1, cell)];
                    }
                    stack.push(None);
                }
                [0xff, modrm, ..] if modrm >> 3 & 7 == 6 => stack.push(None),
                _ => {
                    if let Some((_, offset)) = insn.far_call {
                        let Some(name) = names.get(&offset) else {
                            stack.clear();
                            continue;
                        };
                        let word = |position: usize| *stack.get(stack.len().checked_sub(position + 1)?)?;
                        if let (true, [_, (depth, cell)]) = (name == "text_write_long", cells.as_slice()) {
                            if depth + 1 == stack.len() {
                                self.longints.insert(*cell);
                            }
                        }
                        let (strings, file) = positions(name);
                        self.strings.extend(strings.iter().filter_map(|&position| word(position)));
                        self.files.extend(file.and_then(word));
                        let words = popped(name).unwrap_or(stack.len());
                        stack.truncate(stack.len().saturating_sub(words));
                    } else if insn.branch_target.is_some() || insn.mnemonic == "pop" || insn.mnemonic.starts_with("ret") {
                        stack.clear();
                    }
                }
            }
        }
    }
}

/// Offsets of Input and Output, which the startup code of System opens.
///
/// System is the last unit, so they also end the data of the program.
pub fn system_files(system: &[u8]) -> Option<(i64, i64)> {
    let pushed: HashSet<_> = system.windows(5).filter_map(|code| match *code {
        [0xbf, low, high, 0x1e, 0x57] | [0xba, low, high, 0x1e, 0x52] | [0xb8, low, high, 0x1e, 0x50] => {
            Some(i64::from(u16::from_le_bytes([low, high])))
        }
        _ => None,
    }).collect();
    let mut inputs = pushed.iter().filter(|&offset| pushed.contains(&(offset + 256)));
    let input = *inputs.next()?;
    inputs.next().is_none().then_some((input, input + 256))
}

/// The bytes before Input, which System places after the program's own
/// variables. A pushed address below it cannot be a 256-byte record that
/// runs into Input. None if the files are unknown or come first.
pub fn program_data_size(data_size: i64, files: Option<(i64, i64)>) -> Option<i64> {
    let (input, _) = files?;
    (input < data_size).then_some(input)
}

/// Give the last cells to System and end the program's data before them.
/// Return false if the program has cells after or inside them.
pub fn place_system_files(items: &mut Vec<DataItem>, (input, output): (i64, i64)) -> bool {
    if items.iter().any(|(kind, offset, _)| {
        *offset > input && *offset != output && kind != "filler"
    }) {
        return false;
    }
    items.retain(|(_, offset, _)| *offset < input);
    let end = if let Some((kind, offset, size)) = items.last_mut() {
        if *size > input - *offset {
            *kind = "filler".into();
            *size = input - *offset;
        }
        *offset + *size
    } else {
        input
    };
    if end < input {
        items.push(("filler".into(), end, input - end));
    }
    items.push(("text".into(), input, 256));
    items.push(("text".into(), output, 256));
    true
}

/// Limit the cells to the variables of the program, with a gap up to the end.
pub fn clip_items(items: &mut Vec<DataItem>, range: &std::ops::Range<i64>) {
    let mut kept = vec![("filler".to_owned(), range.start, 0)];
    for (kind, offset, size) in items.drain(..) {
        let (start, end) = (offset.max(range.start), (offset + size).min(range.end));
        if start < end {
            let kind = if end - start == size { kind } else { "filler".into() };
            let (_, at, size) = kept.last_mut().unwrap();
            if *at + *size < start {
                let gap = *at + *size;
                kept.push(("filler".into(), gap, start - gap));
            }
            kept.push((kind, start, end - start));
        }
    }
    let end = kept.last().map_or(range.start, |(_, at, size)| at + size);
    kept.push(("filler".into(), end, range.end - end));
    kept.retain(|item| item.2 > 0);
    *items = kept;
}

/// The data of a stock unit.
#[derive(Clone)]
pub struct StockData {
    pub cells: std::ops::Range<i64>,
    /// Offsets, names and kinds of the interface variables.
    pub variables: &'static [(i64, &'static str, &'static str)],
}

const CRT_VARIABLES: &[(i64, &str, &str)] = &[
    (0, "CheckBreak", "boolean"), (1, "CheckEOF", "boolean"), (2, "DirectVideo", "boolean"),
    (3, "CheckSnow", "boolean"), (4, "LastMode", "word"), (6, "TextAttr", "byte"),
    (8, "WindMin", "word"), (10, "WindMax", "word"),
];

impl StockData {
    /// Locate the data of Crt or Dos below `limit` by the cells that the
    /// code of the unit addresses.
    pub fn locate(name: &str, code: &[u8], limit: i64) -> Option<Self> {
        let (size, offsets, variables): (i64, &[i64], _) = match name {
            "Crt" => (20, &[1, 2, 3, 4, 6, 8, 9, 10, 11, 12, 14], CRT_VARIABLES),
            "Dos" => (2, &[], &[(0, "DosError", "integer")][..]),
            _ => return None,
        };
        // Dos keeps scratch cells in its code segment.
        let code: Vec<_> = crate::s6::disassemble_rs(code, 0, &HashSet::new()).into_iter()
            .filter(|insn| insn.raw.first() != Some(&0x2e)).collect();
        let refs = crate::bundle_data::data_references(&code);
        // The variables of System lie below those of the other units.
        let base = refs.iter().copied().filter(|base| {
            (0x50..=limit - size).contains(base) && offsets.iter().all(|offset| refs.contains(&(base + offset)))
        }).max()?;
        Some(Self { cells: base..base + size, variables })
    }

    pub fn names(&self) -> impl Iterator<Item = (i64, (String, String))> + '_ {
        self.variables.iter().map(|&(offset, name, kind)| {
            (self.cells.start + offset, (name.to_owned(), kind.to_owned()))
        })
    }
}

/// Reserve cells that another unit declares.
pub fn place_block(items: &mut Vec<DataItem>, block: &std::ops::Range<i64>) {
    let mut placed = Vec::new();
    for (kind, offset, size) in items.drain(..) {
        let end = offset + size;
        if end <= block.start || offset >= block.end {
            placed.push((kind, offset, size));
            continue;
        }
        if offset < block.start {
            placed.push(("filler".into(), offset, block.start - offset));
        }
        if end > block.end {
            placed.push(("filler".into(), block.end, end - block.end));
        }
    }
    placed.push(("filler".into(), block.start, block.end - block.start));
    placed.sort_by_key(|item| item.1);
    *items = placed;
}

/// Drop an unused pad of the data base. The recovered System keeps the
/// base of the original, whichever of its blocks the sources use.
pub fn without_pad(files: &crate::bundle_render::BundleFiles) -> Option<crate::bundle_render::BundleFiles> {
    let is_pad = |line: &str| line.starts_with("  P0050: Word;") || line.starts_with("  F0050: Integer;");
    let mut files = files.clone();
    let source = files.sources.values_mut().find(|source| source.lines().any(is_pad))?;
    let next = source.lines().skip_while(|line| !is_pad(line)).nth(1)?;
    if source.matches("P0050").count() + source.matches("F0050").count() != 1 || !next.starts_with("  ") {
        return None;
    }
    *source = source.split('\n').filter(|line| !is_pad(line)).collect::<Vec<_>>().join("\n");
    Some(files)
}

/// Name a cell of every data block that the sources use only by number.
///
/// TPC leaves out a `var` block without a symbolic reference, which would
/// move the data of the units after it.
pub fn anchor_data_blocks(sources: &mut IndexMap<String, String>) {
    static FIELD: OnceLock<Regex> = OnceLock::new();
    static NAME: OnceLock<Regex> = OnceLock::new();
    static CELL: OnceLock<Regex> = OnceLock::new();
    let field = FIELD.get_or_init(|| Regex::new(r"^  ([BFGP])([0-9A-F]{4}): ").expect("re"));
    let name = NAME.get_or_init(|| Regex::new(r"\b[BFG][0-9A-F]{4}\b").expect("re"));
    let cell = CELL.get_or_init(|| Regex::new(r"^(\s*)(?:(.*(?:byte|word) ptr )\[([0-9A-F]+)h\](.*)|mov di, ([0-9A-F]+)h)$").expect("re"));
    let mut used = HashSet::new();
    for source in sources.values() {
        for line in source.lines().filter(|line| !field.is_match(line) && !line.starts_with("  if False then ")) {
            // `seg X` only relocates the data segment.
            used.extend(name.find_iter(line).filter(|found| !line[..found.start()].ends_with(" seg "))
                .map(|found| found.as_str().to_owned()));
        }
    }
    for (_, source) in sources.iter_mut().filter(|(file, _)| !file.starts_with('_')) {
        let mut lines: Vec<_> = source.split('\n').map(str::to_owned).collect();
        let fields: Vec<_> = lines.iter().filter_map(|line| {
            let found = field.captures(line)?;
            Some((i64::from_str_radix(&found[2], 16).ok()?, format!("{}{}", &found[1], &found[2]), line.contains("array[")))
        }).collect();
        if fields.is_empty() || fields.iter().any(|(_, name, _)| used.contains(name)) {
            continue;
        }
        let symbol = |digits: &str| {
            let address = i64::from_str_radix(digits, 16).ok()?;
            let index = fields.partition_point(|field| field.0 <= address).checked_sub(1)?;
            let (offset, name, array) = &fields[index];
            match address - offset {
                0 => Some(name.clone()),
                delta if *array && index + 1 < fields.len() => Some(format!("{name} + {delta}")),
                _ => None,
            }
        };
        for index in 0..lines.len() {
            let Some(found) = cell.captures(&lines[index]) else { continue };
            let text = if let Some(digits) = found.get(5) {
                let pushed = lines.get(index + 1..index + 3)
                    .is_some_and(|next| next[0].trim() == "push ds" && next[1].trim() == "push di");
                symbol(digits.as_str()).filter(|_| pushed).map(|name| format!("{}mov di, offset {name}", &found[1]))
            } else {
                symbol(&found[3]).map(|name| format!("{}{}{name}{}", &found[1], &found[2], &found[4]))
            };
            if let Some(text) = text {
                lines[index] = text;
                *source = lines.join("\n");
                break;
            }
        }
        if fields.iter().all(|(_, name, _)| source.matches(name.as_str()).count() - source.matches(&format!(" seg {name}")).count() < 2) {
            let cells: Vec<_> = fields.iter().map(|(offset, name, _)| (*offset, name.as_str())).collect();
            for line in &mut lines {
                if let Some(text) = indexed_operand(line, &cells) {
                    *line = text;
                }
            }
            *source = lines.join("\n");
        }
    }
}

/// Give the variables of the program to a unit if no source names them.
///
/// TPC leaves out a `var` block without a symbolic reference. The block then
/// belongs to the unit whose variables follow it, or, if no unit declares
/// variables, to the unit that indexes from it.
pub(crate) fn move_unnamed_block(sources: &mut IndexMap<String, String>, main_file: &str) -> Option<()> {
    static FIELD: OnceLock<Regex> = OnceLock::new();
    let field = FIELD.get_or_init(|| Regex::new(r"^  ([BFGP])([0-9A-F]{4}): ([^;]+);").expect("re"));
    let fields = |lines: &[&str]| -> Vec<(i64, String, String)> {
        lines.iter().filter_map(|line| {
            let found = field.captures(line)?;
            Some((i64::from_str_radix(&found[2], 16).ok()?, format!("{}{}", &found[1], &found[2]), found[3].to_owned()))
        }).collect()
    };
    let main = sources.get(main_file)?;
    let lines: Vec<_> = main.split('\n').collect();
    let first = lines.iter().position(|line| *line == "var")?;
    let last = first + 1 + lines[first + 1..].iter().position(|line| !line.starts_with(' '))?;
    let own = fields(&lines[first..last]);
    let (at, _, kind) = own.last()?;
    if *at < 0x52 {
        // Only the word that TPC reserves without file variables.
        return None;
    }
    let end = at + crate::source_layout::local_size(kind).or_else(|| (kind == "string").then_some(256))?;
    if sources.values().any(|text| own.iter().any(|(_, name, _)| {
        text.match_indices(name.as_str()).count() > usize::from(text == main)
    })) {
        return None;
    }
    let units: Vec<_> = sources.iter().filter(|(file, _)| {
        file.as_str() != main_file && !file.starts_with('_') && file.ends_with(".PAS")
    }).map(|(file, text)| (file.clone(), text.split('\n').collect::<Vec<_>>())).collect();
    let starts: Vec<_> = units.iter().filter_map(|(file, lines)| {
        let head = lines.iter().position(|line| *line == "implementation")?;
        Some((fields(&lines[..head]).first()?.0, file))
    }).collect();
    let cells: Vec<_> = own.iter().filter(|(_, name, _)| !name.starts_with('P'))
        .map(|(offset, name, _)| (*offset, name.as_str())).collect();
    let indexes = |line: &str| operand_address(line).is_some_and(|address| (0..end).contains(&address));
    let (file, text) = if let Some((_, file)) = starts.iter().find(|(start, _)| *start == end) {
        let mut lines = units.iter().find(|(name, _)| name == *file)?.1.clone();
        let at = lines.iter().position(|line| field.is_match(line))?;
        let moved = main.split('\n').skip(first).take(last - first).filter(|line| field.is_match(line));
        lines.splice(at..at, moved);
        ((*file).clone(), lines.join("\n"))
    } else {
        let users: Vec<_> = units.iter().filter(|(_, lines)| lines.iter().any(|line| indexes(line))).collect();
        let [(file, unit)] = users.as_slice() else { return None };
        if !starts.is_empty() || cells.is_empty() || lines.iter().any(|line| indexes(line)) {
            return None;
        }
        let mut unit: Vec<_> = unit.iter().map(|line| {
            Some(*line).filter(|line| indexes(line)).and_then(|line| indexed_operand(line, &cells)).unwrap_or_else(|| (*line).to_owned())
        }).collect();
        let head = unit.iter().position(|line| line == "interface")? + 1;
        let at = if unit.get(head)?.starts_with("uses ") {
            head + unit[head..].iter().position(|line| line.ends_with(';'))? + 1
        } else {
            head
        };
        unit.splice(at..at, lines[first..last].iter().map(|line| (*line).to_owned()));
        (file.clone(), unit.join("\n"))
    };
    let rest = [&lines[..first], &lines[last..]].concat().join("\n");
    sources.insert(main_file.to_owned(), rest);
    sources.insert(file, text);
    Some(())
}

/// Declare the initialized bytes at `start` as a typed constant of the
/// program and name them in its assembler operands. TPC keeps a typed
/// constant only when a statement names it, so None without an operand.
pub(crate) fn declare_constants(source: &str, start: i64, bytes: &[u8]) -> Option<String> {
    static DIRECT: OnceLock<Regex> = OnceLock::new();
    static PUSHED: OnceLock<Regex> = OnceLock::new();
    let direct = DIRECT.get_or_init(|| Regex::new(r"^(\s*\S.* (?:byte|word) ptr )\[([0-9A-F]+h|[0-9])\](.*)$").expect("re"));
    let pushed = PUSHED.get_or_init(|| Regex::new(r"^(\s*mov di, )([0-9A-F]+h|[0-9])$").expect("re"));
    let end = start + bytes.len() as i64;
    let name = format!("C{start:04X}");
    let cells = [(start, name.as_str())];
    let inside = |digits: &str| {
        let address = i64::from_str_radix(digits.trim_end_matches('h'), 16).ok()?;
        (start..end).contains(&address).then(|| match address - start {
            0 => name.clone(),
            delta => format!("{name} + {delta}"),
        })
    };
    let mut lines: Vec<_> = source.split('\n').map(str::to_owned).collect();
    let mut named = false;
    for index in 0..lines.len() {
        let line = &lines[index];
        let text = if let Some(found) = direct.captures(line) {
            inside(&found[2]).map(|cell| format!("{}{cell}{}", &found[1], &found[3]))
        } else if let Some(found) = pushed.captures(line) {
            let pair = lines.get(index + 1..index + 3)
                .is_some_and(|next| next[0].trim() == "push ds" && next[1].trim() == "push di");
            inside(&found[2]).filter(|_| pair).map(|cell| format!("{}offset {cell}", &found[1]))
        } else {
            // An array that starts at 1 has its virtual base below the data.
            operand_address(line).filter(|&address| (0..end).contains(&address))
                .and_then(|_| indexed_operand(line, &cells))
        };
        if let Some(text) = text {
            lines[index] = text;
            named = true;
        }
    }
    if !named {
        return None;
    }
    let source = lines.join("\n");
    let values = bytes.iter().map(u8::to_string).collect::<Vec<_>>();
    let mut declaration = format!("const\n  {name}: array[0..{}] of Byte = (", bytes.len() - 1);
    for (index, row) in values.chunks(20).enumerate() {
        if index > 0 {
            declaration.push(',');
        }
        if values.len() > 20 {
            declaration.push_str("\n    ");
        }
        declaration.push_str(&row.join(", "));
    }
    declaration.push_str(if values.len() > 20 { "\n  );" } else { ");" });
    let variables = source.lines().position(|line| line == "var" || line == "begin" || line == "{$S-}"
        || ["procedure ", "function ", "constructor ", "destructor "].iter().any(|head| line.starts_with(head)))?;
    // The first gap stood for these bytes.
    let first = source.lines().filter_map(|line| line.strip_prefix("  F")?.split_once(": ")?.0.get(..4))
        .find_map(|digits| i64::from_str_radix(digits, 16).ok());
    // A variable among them is a typed constant of its own.
    let source = match first {
        Some(base) => crate::system_recovery::trim_data_block(&source, base + bytes.len() as i64)?,
        None => source,
    };
    let mut lines: Vec<_> = source.split('\n').map(str::to_owned).collect();
    lines.insert(variables, declaration);
    Some(lines.join("\n"))
}

/// The instruction of a data line with a reason that a symbol removes.
fn shortened_operand(line: &str) -> Option<(String, String)> {
    static DATA: OnceLock<Regex> = OnceLock::new();
    let data = DATA.get_or_init(|| Regex::new(r"^(\s*)db ((?:\$|0)?[0-9A-F]+h?(?:, (?:\$|0)?[0-9A-F]+h?)*) \{ .* -- (?:displacement|word immediate) TPC would shorten").expect("re"));
    let found = data.captures(line)?;
    let bytes: Vec<_> = found[2].split(", ")
        .map(|byte| u8::from_str_radix(byte.trim_start_matches('$').trim_end_matches('h'), 16))
        .collect::<Result<_, _>>().ok()?;
    let code = crate::s6::disassemble_rs(&bytes, 0, &HashSet::new());
    let [insn] = code.as_slice() else { return None };
    Some((found[1].to_owned(), insn.text()))
}

fn number(text: &str) -> Option<i64> {
    text.strip_prefix("0x").map_or_else(|| text.parse().ok(), |digits| i64::from_str_radix(digits, 16).ok())
}

fn indexed_address(text: &str) -> Option<i64> {
    static ADDRESS: OnceLock<Regex> = OnceLock::new();
    let address = ADDRESS.get_or_init(|| Regex::new(r"(?:\[(?:di|si|bx) ([+-]) |^add (?:di|si|bx), )(0x[0-9a-f]+|[0-9]+)").expect("re"));
    let found = address.captures(text)?;
    let value = number(&found[2])?;
    // The virtual base of an array can lie below the data segment.
    Some(i64::from(if found.get(1).is_some_and(|sign| sign.as_str() == "-") { -value } else { value } as i16))
}

fn operand_address(line: &str) -> Option<i64> {
    indexed_address(&shortened_operand(line)?.1)
}

/// Spell an operand that TPC accepts only with a symbol, or a far pointer
/// load, by the variable at or before its address.
fn indexed_operand(line: &str, cells: &[(i64, &str)]) -> Option<String> {
    static INDEXED: OnceLock<Regex> = OnceLock::new();
    static ADDED: OnceLock<Regex> = OnceLock::new();
    static LOADED: OnceLock<Regex> = OnceLock::new();
    let indexed = INDEXED.get_or_init(|| Regex::new(r"^(\w+ (?:\w+, )?)((?:byte |word )?ptr )\[(di|si|bx) [+-] \w+\](.*)$").expect("re"));
    let added = ADDED.get_or_init(|| Regex::new(r"^add (di|si|bx), \w+$").expect("re"));
    let loaded = LOADED.get_or_init(|| Regex::new(r"^(\s*l[ed]s \w+, )\[([0-9A-F]+)h\]$").expect("re"));
    let locate = |address: i64| {
        let (offset, name) = cells[cells.partition_point(|cell| cell.0 <= address).saturating_sub(1)];
        (name, match address - offset {
            0 => String::new(),
            delta if delta < 0 => format!(" - {}", -delta),
            delta => format!(" + {delta}"),
        })
    };
    if let Some(found) = loaded.captures(line) {
        let (name, delta) = locate(i64::from_str_radix(&found[2], 16).ok()?);
        return Some(format!("{}dword ptr {name}{delta}", &found[1]));
    }
    let (indent, text) = shortened_operand(line)?;
    let (name, delta) = locate(indexed_address(&text)?);
    if let Some(found) = added.captures(&text) {
        return Some(format!("{indent}add {}, offset {name}{delta}", &found[1]));
    }
    let found = indexed.captures(&text)?;
    let width = if &found[2] == "ptr " { "dword ptr " } else { &found[2] };
    Some(format!("{indent}{}{width}{name}[{}{delta}]{}", &found[1], &found[3], &found[4]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_that_nothing_names_moves_to_a_unit() {
        let main = "program T;\nuses U;\nvar\n  F0052: Real;\nbegin\n  P;\nend.\n";
        let unit = |head: &str, body: &str| format!("unit U;\ninterface\n{head}procedure P;\nimplementation\n{body}end.\n");
        let run = |text: String| {
            let mut sources = IndexMap::from([("T.PAS".to_owned(), main.to_owned()), ("U.PAS".to_owned(), text)]);
            move_unnamed_block(&mut sources, "T.PAS").map(|()| sources)
        };
        let moved = run(unit("var\n  G0058: Word;\n", "")).unwrap();
        assert_eq!(moved["T.PAS"], "program T;\nuses U;\nbegin\n  P;\nend.\n");
        assert_eq!(moved["U.PAS"], unit("var\n  F0052: Real;\n  G0058: Word;\n", ""));
        assert!(run(unit("var\n  G005A: Word;\n", "")).is_none(), "the data do not follow");
        assert!(run(unit("", "")).is_none(), "nothing uses the block");
        let pad = "program T;\nuses U;\nvar\n  F0050: Integer;\nbegin\n  P;\nend.\n".to_owned();
        let mut sources = IndexMap::from([("T.PAS".to_owned(), pad), ("U.PAS".to_owned(), unit("var\n  G0052: Word;\n", ""))]);
        assert!(move_unnamed_block(&mut sources, "T.PAS").is_none(), "TPC leaves out the pad");
        let code = "    db $8B, $85, $50, $00 { mov ax, word ptr [di + 0x50] -- displacement TPC would shorten, emitted as data }\n";
        let moved = run(unit("", code)).unwrap();
        assert_eq!(moved["U.PAS"], unit("var\n  F0052: Real;\n", "    mov ax, word ptr F0052[di - 2]\n"));
    }

    #[test]
    fn places_the_system_files_at_the_end() {
        let open = |offset: u16| [&[0xbf][..], &offset.to_le_bytes(), &[0x1e, 0x57]].concat();
        assert_eq!(system_files(&[open(0x1a2), open(0x60), open(0x2a2)].concat()), Some((0x1a2, 0x2a2)));
        assert_eq!(system_files(&open(0x1a2)), None);
        let mut items = vec![("integer".into(), 0x52, 2), ("filler".into(), 0x54, 0x24e), ("text".into(), 0x2a2, 256)];
        let mut later = items.clone();
        later.push(("word".into(), 0x3a2, 2));
        assert!(!place_system_files(&mut later, (0x1a2, 0x2a2)));
        assert!(place_system_files(&mut items, (0x1a2, 0x2a2)));
        assert_eq!(items, [
            ("integer".into(), 0x52, 2), ("filler".into(), 0x54, 0x14e), ("text".into(), 0x1a2, 256), ("text".into(), 0x2a2, 256),
        ]);
    }

    #[test]
    fn keeps_cells_that_the_program_uses_inside_the_files() {
        let mut items = vec![("integer".into(), 0x56, 2)];
        assert!(!place_system_files(&mut items, (0x52, 0x152)));
        assert_eq!(items, [("integer".into(), 0x56, 2)]);
    }

    #[test]
    fn reserves_a_stock_block() {
        let mut items = vec![("integer".into(), 0x52, 2), ("filler".into(), 0x54, 0x20), ("word".into(), 0x74, 2)];
        place_block(&mut items, &(0x60..0x74));
        assert_eq!(items, [
            ("integer".into(), 0x52, 2), ("filler".into(), 0x54, 12), ("filler".into(), 0x60, 20), ("word".into(), 0x74, 2),
        ]);
    }

    #[test]
    fn locates_the_data_of_stock_units() {
        let load = |offset: u8| [0xa1, offset, 0];
        // DosError, a scratch cell in the code segment and a System variable.
        let dos = [&load(0x70)[..], &[0x2e], &load(0x90), &load(0x3c)].concat();
        let data = StockData::locate("Dos", &dos, 0x100).unwrap();
        assert_eq!(data.cells, 0x70..0x72);
        assert_eq!(data.names().next(), Some((0x70, ("DosError".into(), "integer".into()))));
        assert!(StockData::locate("Dos", &load(0x3c), 0x100).is_none());
        let crt: Vec<_> = [0, 1, 2, 3, 4, 6, 8, 9, 10, 11, 12, 14].iter().flat_map(|at| load(0x64 + at)).collect();
        assert_eq!(StockData::locate("Crt", &crt, 0x100).unwrap().cells, 0x64..0x78);
        assert!(StockData::locate("Crt", &crt, 0x70).is_none());
        assert!(StockData::locate("Printer", &crt, 0x100).is_none());
    }

    #[test]
    fn types_operands_by_the_runtime_call() {
        let names = HashMap::from([(0x10, "str_copy".to_owned()), (0x20, "text_writeln".to_owned())]);
        // mov di, X; push ds; push di, twice, then the calls.
        let code = b"\xbf\x50\0\x1e\x57\xbf\x50\x01\x1e\x57\x9a\x20\0\x05\0\x9a\x10\0\x05\0";
        let code = crate::s6::disassemble_rs(code, 0, &HashSet::from([13, 18]));
        let mut operands = Operands::default();
        operands.collect(&code, &names);
        assert_eq!(operands.files, [0x150].into());
        assert_eq!(operands.strings, [0x50].into());
        assert!(operands.longints.is_empty());
    }

    #[test]
    fn names_one_cell_of_an_unused_block() {
        let fields = "var\n  F0054: array[0..3] of Byte;\n  G0058: Integer;\nbegin\n";
        let anchored = |statement: &str| {
            let mut sources = IndexMap::from([("A.PAS".to_owned(), format!("{fields}{statement}\nend."))]);
            anchor_data_blocks(&mut sources);
            sources["A.PAS"].strip_prefix(fields).unwrap().strip_suffix("\nend.").unwrap().to_owned()
        };
        assert_eq!(anchored("    mov ax, word ptr [58h]"), "    mov ax, word ptr G0058");
        assert_eq!(anchored("    inc byte ptr [56h]"), "    inc byte ptr F0054 + 2");
        assert_eq!(anchored("    mov di, 58h\n    push ds\n    push di"), "    mov di, offset G0058\n    push ds\n    push di");
        // The number may be a code offset, another block or not needed.
        for kept in ["    mov di, 58h\n    push cs\n    push di", "    mov ax, word ptr [50h]",
                     "  G0058 := 1;\n    mov ax, word ptr [58h]"] {
            assert_eq!(anchored(kept), kept);
        }
    }

    #[test]
    fn names_indexed_operands_by_a_symbol() {
        let cells = [(0x50, "F0050"), (0x60, "G0060")];
        for (line, expected) in [
            ("    db $C6, $85, $50, $00, $00 { mov byte ptr [di + 0x50], 0 -- displacement TPC would shorten, emitted as data }",
             "    mov byte ptr F0050[di], 0"),
            ("      db 8Bh, 85h, 4Ch, 00h { mov ax, word ptr [di + 0x4c] -- displacement TPC would shorten, emitted as data }",
             "      mov ax, word ptr F0050[di - 4]"),
            ("    db $81, $C7, $E8, $FF { add di, 0xffe8 -- word immediate TPC would shorten, emitted as data }",
             "    add di, offset F0050 - 104"),
            ("    db $C4, $BD, $64, $00 { les di, ptr [di + 0x64] -- displacement TPC would shorten, emitted as data }",
             "    les di, dword ptr G0060[di + 4]"),
            ("    les di, [60h]", "    les di, dword ptr G0060"),
        ] {
            assert_eq!(indexed_operand(line, &cells).as_deref(), Some(expected));
        }
        assert!(indexed_operand("    db $8B, $F8 { mov di, ax -- non-canonical direction, emitted as data }", &cells).is_none());
    }

    #[test]
    fn declares_constants_only_for_an_operand() {
        let program = |operand: &str| format!("program P;\nvar\n  F0050: LongInt;\n  B0054: Byte;\nbegin\n  asm\n    {operand}\n  end;\nend.\n");
        assert_eq!(declare_constants(&program("mov al, byte ptr [3]"), 2, &[9, 8, 7, 6]).unwrap(),
            "program P;\nconst\n  C0002: array[0..3] of Byte = (9, 8, 7, 6);\nvar\n  B0054: Byte;\nbegin\n  asm\n    mov al, byte ptr C0002 + 1\n  end;\nend.\n");
        for operand in ["mov al, byte ptr [6]", "mov di, 2", "mov ax, 2"] {
            assert!(declare_constants(&program(operand), 2, &[9, 8, 7, 6]).is_none());
        }
    }

    #[test]
    fn drops_only_an_unused_pad() {
        let without = |source: &str| {
            let files = crate::bundle_render::BundleFiles {
                sources: IndexMap::from([("A.PAS".to_owned(), source.to_owned())]), ..Default::default()
            };
            without_pad(&files).map(|files| files.sources["A.PAS"].clone())
        };
        let rest = "  G0052: Integer;\nbegin\nend.";
        assert_eq!(without(&format!("var\n  P0050: Word; {{ pad }}\n{rest}")).unwrap(), format!("var\n{rest}"));
        assert_eq!(without(&format!("var\n  F0050: Integer; {{ gap }}\n{rest}")).unwrap(), format!("var\n{rest}"));
        assert!(without(&format!("var\n{rest}")).is_none());
        // Without another field the section would be empty.
        assert!(without("var\n  F0050: Integer;\nbegin\nend.").is_none());
        assert!(without("var\n  F0050: Integer;\n  G0052: Integer;\nbegin\n  F0050 := 1;\nend.").is_none());
    }
}
