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
            used.extend(name.find_iter(line).map(|found| found.as_str().to_owned()));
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
