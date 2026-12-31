//! Untyped files and the high-word-first positions used by Seek.
use super::{s1b_help, Address, Engine, Scan, Scalar, Slot};
use crate::model::ParamSlotMirror;

fn long(text: String) -> Slot {
    Slot::Long(Scalar { text, kind: "longint".into() })
}

fn pop_word(scan: &mut Scan) -> Option<Scalar> {
    let Slot::Word(value) = scan.stack.pop()? else { return None };
    if scan.narrow.contains(&scan.stack.len())
        || !matches!(value.kind.as_str(), "number" | "integer" | "word" | "byte" | "shortint")
    {
        return None;
    }
    Some(value)
}

fn count(scan: &mut Scan) -> Option<String> {
    let value = pop_word(scan)?;
    if value.kind == "number" {
        Some((value.text.parse::<i64>().ok()? as u16).to_string())
    } else {
        Some(value.text)
    }
}

impl Engine {
    // Keep two pushes separate until the formal distinguishes a LongInt
    // from two independent words.
    pub(super) fn long_argument(&self, scan: &mut Scan, slot: &ParamSlotMirror) -> Option<Slot> {
        if self.ctx.protected_mode && slot.typename == "LongInt" && slot.size == 4 && !slot.is_var {
            self.pop_long(scan).map(long)
        } else {
            scan.stack.pop()
        }
    }

    fn pop_long(&self, scan: &mut Scan) -> Option<String> {
        if matches!(scan.stack.last(), Some(Slot::Long(_))) {
            let Slot::Long(value) = scan.stack.pop()? else { return None };
            return Some(value.text);
        }
        let low = pop_word(scan)?;
        let high = pop_word(scan)?;
        if low.kind == "number" && high.kind == "number" {
            let lo = low.text.parse::<i64>().ok()? as u16;
            let hi = high.text.parse::<i64>().ok()? as i32;
            return Some(((hi << 16) | i32::from(lo)).to_string());
        }
        // A Word pair split by other accesses still denotes one position.
        // Check the physical order before creating a view over the low word.
        let local = self.ctx.frame_locals.iter().find_map(|(&depth, (name, _))| {
            (name == &low.text && self.ctx.frame_locals.get(&(depth - 2))?.0 == high.text)
                .then_some(Address::Frame(depth))
        });
        let address = local.or_else(|| self.ctx.variables.iter().find_map(|(&at, entry)| {
            (s1b_help::var_text(&self.ctx, at, entry) == low.text
                && s1b_help::var_text(&self.ctx, at + 2, self.ctx.variables.get(&(at + 2))?) == high.text)
                .then_some(Address::Data(at))
        }))?;
        self.reference_view(scan, &address, "LongInt")
    }

    fn file_actual(&self, scan: &mut Scan, kind: &str) -> Option<String> {
        let address = match scan.stack.pop()? {
            Slot::Pointer(name) if kind.is_empty() => return Some(format!("{name}^")),
            Slot::Address(address) => address,
            _ => return None,
        };
        let accepts = |ty: &str| kind.is_empty() || kind.eq_ignore_ascii_case(ty);
        let direct = match &address {
            Address::Data(at) => self.ctx.variables.get(at).filter(|v| accepts(&v.1))
                .map(|v| s1b_help::var_text(&self.ctx, *at, v)),
            Address::Frame(depth) => self.ctx.frame_locals.get(depth).filter(|v| accepts(&v.1))
                .map(|v| v.0.clone()).or_else(|| {
                    if kind != "string" { return None; }
                    self.ctx.param_temps.get(depth).cloned()
                }),
            Address::Param(off) => self.ctx.slots.iter().position(|s| {
                s.offset == *off && s.size == 4 && s.is_var && accepts(&s.typename)
            }).map(|i| s1b_help::param_slot_name(i as i64)),
            Address::Text(text) if kind == "string" => Some(text.clone()),
            Address::Element(text, _) if kind.is_empty() || kind == "string" => Some(text.clone()),
            _ => None,
        };
        direct.or_else(|| self.reference_view(scan, &address, kind))
    }

    // Move and FillChar use the same untyped buffers as BlockRead.
    pub(super) fn buffer_call(&self, scan: &mut Scan, name: &str) -> Option<String> {
        let line = match name {
            "move" => {
                let size = count(scan)?;
                let dest = self.file_actual(scan, "")?;
                let source = self.file_actual(scan, "")?;
                format!("  Move({source}, {dest}, {size});")
            }
            "fill_char" => {
                let Slot::Word(value) = scan.stack.pop()? else { return None };
                let byte = match value.kind.as_str() {
                    "number" => (value.text.parse::<i64>().ok()? as u8).to_string(),
                    "byte" | "char" => value.text,
                    "word" | "integer" | "shortint" => format!("Byte({})", value.text),
                    _ => return None,
                };
                let size = count(scan)?;
                let dest = self.file_actual(scan, "")?;
                format!("  FillChar({dest}, {size}, {byte});")
            }
            _ => return None,
        };
        scan.stack.is_empty().then_some(line)
    }

    pub(super) fn file_call(&self, scan: &mut Scan, name: &str) -> Option<String> {
        if !self.ctx.protected_mode || !self.ctx.io_bare { return None; }
        let (routine, tail) = match name {
            "file_block_read" | "file_block_write" => {
                let result = if matches!(scan.stack.last(), Some(Slot::Word(_))) {
                    // The three-argument form passes a nil result pointer.
                    if count(scan)? != "0" || count(scan)? != "0" { return None; }
                    String::new()
                } else {
                    format!(", {}", self.file_actual(scan, "Word")?)
                };
                let size = count(scan)?;
                let buffer = self.file_actual(scan, "")?;
                let op = if name == "file_block_read" { "BlockRead" } else { "BlockWrite" };
                (op, format!(", {buffer}, {size}{result}"))
            }
            "file_seek" => ("Seek", format!(", {}", self.pop_long(scan)?)),
            "file_open_reset_untyped" => ("Reset", format!(", {}", count(scan)?)),
            "file_open_rewrite_untyped" => ("Rewrite", format!(", {}", count(scan)?)),
            "file_assign_untyped" => ("Assign", format!(", {}", self.file_actual(scan, "string")?)),
            "file_close_untyped" => ("Close", String::new()),
            "file_truncate" => ("Truncate", String::new()),
            _ => return None,
        };
        let file = self.file_actual(scan, "file")?;
        if !scan.stack.is_empty() { return None; }
        scan.whole = true;
        Some(format!("  {routine}({file}{tail});"))
    }

    // FileSize returns DX:AX. Recognize a constant subtraction only when
    // the borrow reaches DX and the consumer uses both words together.
    fn file_size_step(&self, scan: &mut Scan, at: i64) -> Option<(i64, Option<String>)> {
        let code = self.insns.get(at as usize + 1..)?;
        let [first, second, ..] = code else { return None };
        let (skip, suffix) = match (first.raw.as_slice(), second.raw.as_slice()) {
            ([0x83, 0xe8, n @ 1..=127], [0x83, 0xda, 0]) => (2, format!(" - {n}")),
            _ => (0, String::new()),
        };
        let [low, high] = code.get(skip..skip + 2)? else { return None };
        if code[..skip + 2].iter().any(|i| i.reloc) || !scan.used_up() { return None; }
        let target = match (low.raw.as_slice(), high.raw.as_slice()) {
            ([0x52], [0x50]) => None,
            ([0x89, 0x46 | 0x86, ..], [0x89, 0x56 | 0x96, ..]) => {
                let depth = -super::super::displacement(&low.raw, 2)?;
                if depth < 4 || super::super::displacement(&high.raw, 2)? != 2 - depth { return None; }
                Some(if depth == 4 && self.ctx.funct.as_deref() == Some("LongInt") {
                    self.unit_result_name(at, "LongInt")?
                } else {
                    self.compose_local(-depth, &["longint"]).map(|v| v.text)
                        .or_else(|| self.reference_view(scan, &Address::Frame(depth), "LongInt"))?
                })
            }
            _ => return None,
        };
        let file = self.file_actual(scan, "file")?;
        let text = format!("FileSize({file}){suffix}");
        scan.function = true;
        let line = if let Some(target) = target {
            Some(format!("  {target} := {text};"))
        } else {
            scan.stack.push(long(text));
            None
        };
        Some((skip as i64 + 3, line))
    }

    pub(in crate::s1b_compose) fn file_step(&self, scan: &mut Scan, at: i64) -> Option<(i64, Option<String>)> {
        let code = self.insns.get(at as usize..)?;
        let first = code.first()?;
        if self.ctx.io_bare && self.system_routine(first) == Some("file_size") {
            return self.file_size_step(scan, at);
        }
        if first.reloc { return None; }
        match first.raw.as_slice() {
            [0x52] if !scan.low && !scan.wide && scan.dx.as_ref()?.constant() == Some(0) => {
                let low = code.get(1)?;
                if low.reloc || low.raw != [0x50] { return None; }
                let value = scan.ax.take()?.plain();
                scan.dx = None;
                scan.stack.push(long(format!("LongInt(Word({}))", value.text)));
                Some((2, None))
            }
            [0x31 | 0x33, 0xc0] if scan.ax.is_none() => {
                let [_, hi, lo, call, ..] = code else { return None };
                if hi.reloc || lo.reloc || hi.raw != [0x50] || lo.raw != [0x50]
                    || !matches!(self.system_routine(call), Some("file_block_read" | "file_block_write"))
                {
                    return None;
                }
                for _ in 0..2 {
                    scan.narrow.remove(&scan.stack.len());
                    scan.stack.push(Slot::Word(Scalar { text: "0".into(), kind: "number".into() }));
                }
                Some((3, None))
            }
            [0xc4, 0x7e | 0xbe, ..] => {
                let [_, seg, off, ..] = code else { return None };
                if seg.reloc || off.reloc || seg.raw != [6] || off.raw != [0x57] { return None; }
                let base = self.far_base(at)?;
                if !base.is_var || base.end != at + 1 { return None; }
                scan.stack.push(Slot::Address(Address::Param(base.offset)));
                scan.far = None;
                Some((3, None))
            }
            [0xff, 0x76 | 0xb6, ..] => {
                let [hi, lo, ..] = code else { return None };
                if lo.reloc || !matches!(lo.raw.as_slice(), [0xff, 0x76 | 0xb6, ..]) { return None; }
                let offset = super::super::displacement(&lo.raw, 2)?;
                if super::super::displacement(&hi.raw, 2)? != offset + 2 { return None; }
                let value = self.compose_local(offset, &["longint"])?;
                scan.stack.push(Slot::Long(value));
                Some((2, None))
            }
            [0xff, 0x36, ..] => {
                let value = self.compose_cell(crate::s3::global_long_push(code, 0)?, &["longint"])?;
                scan.stack.push(Slot::Long(value));
                Some((2, None))
            }
            _ => None,
        }
    }
}
