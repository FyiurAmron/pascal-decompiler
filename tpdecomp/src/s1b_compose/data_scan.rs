//! Strings, sets, pointers and typed files of the word statement scan.
//!
//! These values are addresses on the stack. System routines take them and
//! leave a word, the address of a string temporary, or nothing.

use super::word_scan::{Scan, Test, Value, SUM};
use super::{displacement, word, Address, Machine, Slot, Step};
use crate::pool_constants::PoolConstant;
use crate::s1b::Engine;
use crate::s1b_help;
use crate::s6::MInsn;

const PUSH_POINTER: [&[u8]; 2] = [&[0x06], &[0x57]];

/// The elements of a set constant as Char constants.
fn char_set(constant: &PoolConstant) -> Option<String> {
    let PoolConstant::Set(bits) = constant else { return None };
    let holds = |value: i64| (0..256).contains(&value) && bits[value as usize / 8] >> (value % 8) & 1 != 0;
    let mut items = Vec::new();
    let mut value = 0;
    while value < 256 {
        let start = value;
        while holds(value) {
            value += 1;
        }
        match value - start {
            0 => value += 1,
            1 => items.push(crate::s1a::char_literal(start)),
            _ => items.push(format!("{}..{}", crate::s1a::char_literal(start), crate::s1a::char_literal(value - 1))),
        }
    }
    Some(format!("[{}]", items.join(", ")))
}

impl Engine {
    /// `mov di, X; push seg` or `lea di, X; push ss` of a file variable.
    fn file_address(insn: &MInsn) -> Option<i64> {
        match insn.raw.as_slice() {
            &[0xbf, low, high] => Some(word(low, high)),
            &[0x8d, 0x7e, low] => Some(i64::from(low as i8)),
            &[0x8d, 0xbe, low, high] => Some(i64::from(i16::from_le_bytes([low, high]))),
            _ => None,
        }
    }

    /// The record size with which this routine opens the file.
    fn record_size(&self, file: i64) -> Option<i64> {
        self.insns.windows(6).find_map(|code| {
            let &[0xb8, low, high] = code[3].raw.as_slice() else { return None };
            (Self::file_address(&code[0]) == Some(file) && code[4].raw == [0x50] && code[5].far_call.is_some())
                .then(|| word(low, high)).filter(|&size| size > 0)
        })
    }

    /// Follow a form of several instructions at `at`. The result is like that
    /// of `real_step`.
    pub(super) fn data_step(&mut self, scan: &mut Scan, at: i64) -> Option<(i64, Option<String>)> {
        if self.ctx.protected_mode {
            if let Some(step) = self.file_step(scan, at) { return Some(step); }
        }
        let code: Vec<_> = self.insns.iter().skip(at as usize).take(3).cloned().collect();
        let insn = code.first()?;
        if insn.far_call.is_some() {
            return self.typed_transfer(scan, at);
        }
        if insn.reloc {
            return None;
        }
        let next = |step: usize| code.get(step).map(|insn| insn.raw.as_slice());
        let pushed = next(1) == Some(PUSH_POINTER[0]) && next(2) == Some(PUSH_POINTER[1]);
        match insn.raw.as_slice() {
            // The size of an array element.
            &[0xf7, modrm @ (0xe1 | 0xe2)] if !scan.low && next(1) == Some(&[0x8b, 0xf8]) => {
                let register = if modrm == 0xe1 { &scan.cx } else { &scan.dx };
                let size = register.as_ref()?.constant().filter(|size| (2..=256).contains(size))?;
                scan.ax.as_mut()?.scale *= size;
                (scan.cx, scan.dx) = (None, None);
                Some((1, None))
            }
            &[0x81, 0xc7, low, high] if next(1) == Some(&[0x1e]) && next(2) == Some(&[0x57]) => {
                let index = scan.di.take()?;
                let size = index.iter().map(|&(_, scale)| scale).min().filter(|&size| size > 2)?;
                let (text, view, _) = self.word_element(&index, word(low, high), &format!("string[{}]", size - 1))?;
                scan.views.push(view);
                scan.address = Some(Address::Element(text, size - 1));
                Some((1, None))
            }
            &[0xc4, 0x06, low, high] if next(1) == Some(&[0x8c, 0xc2]) => {
                scan.pointer = Some(self.compose_cell(word(low, high), &["pointer"])?.text);
                (scan.ax, scan.dx) = (None, None);
                Some((2, None))
            }
            &[0x89, 0x85, low, high] if scan.pointer.is_some() => {
                let displacement = word(low, high);
                let [c, d] = ((displacement + 2) as u16).to_le_bytes();
                if next(1) != Some(&[0x89, 0x95, c, d]) {
                    return None;
                }
                let index = scan.di.take()?;
                let (text, view, _) = self.word_element(&index, displacement, "pointer")?;
                scan.views.push(view);
                Some((2, Some(format!("  {text} := {};", scan.pointer.take()?))))
            }
            [0xc4, 0x7e | 0xbe, ..] if pushed && self.ctx.protected_mode => {
                let offset = displacement(&insn.raw, 2)?;
                s1b_help::far_string_param(&self.ctx, offset, false)?;
                scan.stack.push(Slot::Address(Address::Param(offset)));
                (scan.di, scan.address) = (None, None);
                Some((3, None))
            }
            &[0xc4, 0x3e, low, high] if pushed => {
                let pointer = self.compose_cell(word(low, high), &["pointer"])?;
                scan.stack.push(Slot::Pointer(pointer.text));
                (scan.di, scan.address) = (None, None);
                Some((3, None))
            }
            &[0xc4, 0xbd, low, high] if pushed => {
                let index = scan.di.take()?;
                let (text, view, _) = self.word_element(&index, word(low, high), "pointer")?;
                scan.views.push(view);
                scan.stack.push(Slot::Pointer(text));
                Some((3, None))
            }
            // The address of a temporary that holds a Char, for a comparison.
            [0x5f] if next(1) == Some(&[0x07]) && next(2) == Some(&[0x26, 0x80, 0x3d, 0]) => {
                let Some(Slot::Address(Address::Text(text))) = scan.stack.pop() else { return None };
                scan.ax = Some(Value::atom(text, "char"));
                (scan.low, scan.wide, scan.length) = (true, false, true);
                Some((2, None))
            }
            _ => None,
        }
    }

    /// `Read(F, V)` or `Write(F, V)` with a typed file. `typed_files` turns
    /// the declaration of the file into one with this component type.
    fn typed_transfer(&mut self, scan: &mut Scan, at: i64) -> Option<(i64, Option<String>)> {
        let name = match self.system_routine(&self.insns[at as usize])? {
            "file_read_typed" => "Read",
            "file_write_typed" => "Write",
            _ => return None,
        };
        // The file stays on the stack for further values.
        let [clean, check] = self.insns.get(at as usize + 1..at as usize + 3)? else { return None };
        if clean.raw != [0x83, 0xc4, 4] || self.system_routine(check) != Some("io_check") || scan.stack.len() != 2 {
            return None;
        }
        let buffer = scan.stack.pop()?;
        let file = match scan.stack.pop()? {
            Slot::Address(Address::Data(offset)) => offset,
            Slot::Address(Address::Frame(depth)) => -depth,
            _ => return None,
        };
        let size = self.record_size(file)?;
        let file = s1b_help::untyped_file_name(&self.ctx, file)?;
        let value = match buffer {
            Slot::Pointer(text) => format!("PBLK{size}({text})^"),
            Slot::Address(Address::Data(offset)) => {
                let anchor = s1b_help::var_text(&self.ctx, offset, self.ctx.variables.get(&offset)?);
                let view = format!("Blk{offset:04X}");
                scan.views.push((view.clone(), format!("TBLK{size} absolute {anchor}")));
                view
            }
            _ => return None,
        };
        scan.whole = true;
        Some((3, Some(format!("  {name}({file}, {value});"))))
    }

    /// Capacity supplied to a direct DS assignment in this procedure.
    fn assigned_capacity(&self, at: i64) -> Option<i64> {
        let [lo, hi] = (at as u16).to_le_bytes();
        self.insns.windows(5).find_map(|code| {
            if code[0].raw != [0xbf, lo, hi] || code[0].reloc
                || code[1].raw != [0x1e] || code[2].raw != [0x57]
                || self.system_routine(&code[4]) != Some("str_insert")
            {
                return None;
            }
            s1b_help::push_immediate(&code[3])
        })
    }

    /// The word scan can supply computed operands to the same string
    /// helpers as the stack composer. Keep the temporary depths until
    /// the enclosing assignment or call commits the entire expression.
    fn string_expression(&mut self, scan: &mut Scan, name: &str) -> Option<Option<String>> {
        if !self.ctx.allow_temps {
            return None;
        }
        // A length byte can sit at the end of one gap with the first
        // character named separately. Use the same view as its assignment.
        if matches!(name, "str_copy" | "str_append") {
            if let Some(Slot::Address(Address::Data(at))) = scan.stack.last().cloned() {
                if self.compose_text(&Address::Data(at)).is_none() {
                    let capacity = self.assigned_capacity(at)?;
                    let view = self.string_target(scan, &Address::Data(at), capacity)?;
                    *scan.stack.last_mut()? = Slot::Address(Address::Element(view, capacity));
                }
            }
        }
        let mut machine = Machine {
            stack: std::mem::take(&mut scan.stack),
            temps: std::mem::take(&mut scan.temps),
            ..Machine::default()
        };
        let step = if name == "param_str" {
            let Slot::Word(index) = machine.stack.pop()? else { return None };
            if !super::sum_kind(&index.kind) {
                return None;
            }
            self.compose_fill(&mut machine, format!("ParamStr({})", index.text))?
        } else {
            self.compose_runtime(&mut machine, name)?
        };
        let Step::More = step else { return None };
        if machine.temps.iter().any(|&depth| !(256..=self.ctx.sub_sp).contains(&depth)) {
            return None;
        }
        scan.stack = machine.stack;
        scan.temps = machine.temps;
        scan.whole = true;
        Some(None)
    }

    /// An assignment's clamp gives the capacity even when DS recovery
    /// left a byte array or a different string type at the destination.
    fn string_target(&mut self, scan: &mut Scan, target: &Address, capacity: i64) -> Option<String> {
        if let Some(text) = self.compose_target(target, capacity) {
            return Some(text);
        }
        let Address::Data(at) = target else { return None };
        if !self.ctx.protected_mode || !(1..=255).contains(&capacity) || *at + capacity >= 0x10000
            || *at < self.ctx.undeclared_end
        {
            return None;
        }
        let (anchor, pad) = if let Some((&start, _)) = self.ctx.program_gaps.iter()
            .find(|&(&start, &size)| (start..start + size).contains(at))
        {
            (format!("F{start:04X}"), *at - start)
        } else {
            let entry = self.ctx.variables.get(at)?;
            if entry.1 != "string" || entry.0.contains(['[', '(', '^']) {
                return None;
            }
            (s1b_help::var_text(&self.ctx, *at, entry), 0)
        };
        let view = format!("Str{capacity}At{at:04X}");
        if pad == 0 {
            scan.views.push((view.clone(), format!("string[{capacity}] absolute {anchor}")));
            Some(view)
        } else {
            let ty = format!("packed record P: array[1..{pad}] of Byte; V: string[{capacity}] end absolute {anchor}");
            scan.views.push((view.clone(), ty));
            Some(format!("{view}.V"))
        }
    }

    /// A System routine that takes strings, sets or pointers.
    pub(super) fn data_call(&mut self, scan: &mut Scan, name: &str) -> Option<Option<String>> {
        let number = |slot: Slot| match slot {
            Slot::Word(value) => value.text.parse::<i64>().ok(),
            _ => None,
        };
        match name {
            "heap_getmem_var" | "heap_freemem_var" => {
                let Slot::Word(size) = scan.stack.pop()? else { return None };
                let Slot::Address(Address::Data(offset)) = scan.stack.pop()? else { return None };
                let pointer = self.compose_cell(offset, &["pointer"])?.text;
                let routine = if name == "heap_getmem_var" { "GetMem" } else { "FreeMem" };
                Some(Some(format!("  {routine}({pointer}, {});", size.text)))
            }
            "str_copy" | "str_copy_fn" | "str_append" | "str_of_char" | "param_str" if self.ctx.protected_mode => {
                self.string_expression(scan, name)
            }
            "str_insert" => {
                let capacity = number(scan.stack.pop()?)?;
                let Slot::Address(target) = scan.stack.pop()? else { return None };
                let Slot::Address(source) = scan.stack.pop()? else { return None };
                let source = self.compose_text(&source)?;
                Some(Some(format!("  {} := {source};", self.string_target(scan, &target, capacity)?)))
            }
            "str_of_char" => {
                let Slot::Word(value) = scan.stack.pop()? else { return None };
                let Slot::Address(Address::Frame(depth)) = scan.stack.pop()? else { return None };
                if !matches!(value.kind.as_str(), "char") {
                    return None;
                }
                scan.temps.push(depth);
                scan.stack.push(Slot::Address(Address::Text(value.text)));
                Some(None)
            }
            "str_of_long" => {
                let capacity = number(scan.stack.pop()?)?;
                let Slot::Address(target) = scan.stack.pop()? else { return None };
                let width = number(scan.stack.pop()?)?;
                let Slot::Long(value) = scan.stack.pop()? else { return None };
                let width = if width == 0 { String::new() } else { format!(": {width}") };
                Some(Some(format!("  Str({}{width}, {});", value.text, self.compose_target(&target, capacity)?)))
            }
            _ => None,
        }
    }

    /// `C in [...]`; the routine returns the answer in the zero flag.
    pub(super) fn set_test(&mut self, scan: &mut Scan) -> Option<Test> {
        let Slot::Address(Address::Code(offset)) = scan.stack.pop()? else { return None };
        let Slot::Word(value) = scan.stack.pop()? else { return None };
        if value.kind != "char" {
            return None;
        }
        let set = char_set(self.ctx.constants.get(&offset)?)?;
        if !self.found.order.contains(&offset) {
            self.found.order.push(offset);
        }
        scan.whole = true;
        Some(Test::Holds(Value { level: SUM, ..Value::atom(format!("{} in {set}", value.text), "boolean") }))
    }
}

/// Give each untyped file that a typed `Read` or `Write` uses its component
/// type, which also supplies the record size of `Reset` and `Rewrite`.
pub fn typed_files(source: &str) -> String {
    let transfer = regex::Regex::new(r"\b(?:Read|Write)\((\w+), (?:PBLK\d+\(|Blk)").unwrap();
    let open = regex::Regex::new(r"\b(Reset|Rewrite)\((\w+), (\d+)\);").unwrap();
    let files: std::collections::HashSet<_> = transfer.captures_iter(source).map(|found| found[1].to_owned()).collect();
    if files.is_empty() {
        return source.to_owned();
    }
    let mut sizes = std::collections::BTreeMap::new();
    let text = open.replace_all(source, |found: &regex::Captures| {
        if !files.contains(&found[2]) {
            return found[0].to_owned();
        }
        sizes.insert(found[2].to_owned(), found[3].to_owned());
        format!("{}({});", &found[1], &found[2])
    }).into_owned();
    let mut lines: Vec<_> = text.split('\n').map(|line| {
        let name = line.trim_start().split_once(": file;").map(|(name, _)| name);
        match name.and_then(|name| sizes.get(name)) {
            Some(size) => line.replacen(": file;", &format!(": file of TBLK{size};"), 1),
            None => line.to_owned(),
        }
    }).collect();
    let types = sizes.values().collect::<std::collections::BTreeSet<_>>().into_iter().flat_map(|size| {
        [format!("  TBLK{size} = array[1..{size}] of Byte;"), format!("  PBLK{size} = ^TBLK{size};")]
    });
    // Before the first declaration behind the header and its `uses`.
    let first = lines.iter().position(|line| matches!(line.as_str(), "var" | "type") || line.starts_with("procedure "))
        .unwrap_or(0);
    let types: Vec<_> = std::iter::once("type".to_owned()).chain(types).collect();
    if lines[first] == "type" {
        lines.remove(first);
    }
    lines.splice(first..first, types);
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_typed_transfer_types_its_file() {
        let source = "program A;\nvar\n  F: file;\n  G: file;\nbegin\n  Reset(F, 12);\n  Reset(G, 1);\n  Read(F, Blk0100);\nend.\n";
        let typed = typed_files(source);
        assert!(typed.starts_with("program A;\ntype\n  TBLK12 = array[1..12] of Byte;\n  PBLK12 = ^TBLK12;\nvar\n  F: file of TBLK12;\n  G: file;\n"));
        assert!(typed.contains("  Reset(F);\n  Reset(G, 1);"));
        assert_eq!(typed_files("  Read(F, A);"), "  Read(F, A);");
    }

    #[test]
    fn sets_are_written_with_characters() {
        let mut bits = [0; 32];
        (bits[4], bits[5], bits[8]) = (0xff, 1, 2);
        assert_eq!(char_set(&PoolConstant::Set(bits)).as_deref(), Some("[' '..'(', 'A']"));
        assert_eq!(char_set(&PoolConstant::Bounds(0, 1)), None);
    }
}
