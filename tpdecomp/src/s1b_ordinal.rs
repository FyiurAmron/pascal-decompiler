//! Standalone main-block ordinal expressions (probes/py/ordinal_probe.py).
//! TPC evaluates divisions before a product, saving the right terms in
//! BX then CX. Keep these word registers separate from LongInt pairs.

use crate::s1b::Engine;
use crate::s1b_help::var_text;

struct Scan<'a> {
    engine: &'a Engine,
    at: usize,
    checked: Option<bool>,
}

fn word(lo: u8, hi: u8) -> i64 {
    i64::from(u16::from_le_bytes([lo, hi]))
}

impl Scan<'_> {
    fn raw(&self) -> Option<&[u8]> {
        self.engine.insns.get(self.at).filter(|i| !i.reloc).map(|i| i.raw.as_slice())
    }

    fn take(&mut self, bytes: &[u8]) -> bool {
        if self.raw() != Some(bytes) {
            return false;
        }
        self.at += 1;
        true
    }

    fn helper(&mut self, name: &str) -> Option<()> {
        let (seg, off) = self.engine.insns.get(self.at)?.far_call?;
        let ctx = &self.engine.ctx;
        if Some(seg) != ctx.system_seg || ctx.helpers.get(&off)?.name != name {
            return None;
        }
        self.at += 1;
        Some(())
    }

    fn cell(&mut self, prefix: &[u8], kind: &str) -> Option<String> {
        let &[lo, hi] = self.raw()?.strip_prefix(prefix)? else { return None };
        let offset = word(lo, hi);
        let ctx = &self.engine.ctx;
        let entry = ctx.variables.get(&offset)?;
        let text = var_text(ctx, offset, entry);
        self.at += 1;
        let cast = match (entry.1.as_str(), kind) {
            (from, to) if from == to => return Some(text),
            ("integer", "word") => "Word",
            ("word", "integer") => "Integer",
            ("shortint", "byte") => "Byte",
            ("byte", "shortint") => "ShortInt",
            ("shortint" | "byte", "boolean") => "Boolean",
            _ => return None,
        };
        Some(format!("{cast}({text})"))
    }

    fn overflow(&mut self) -> Option<()> {
        let check = self.engine.overflow_check(self.at as i64);
        if self.checked.replace(check.is_some()).is_some_and(|prior| prior != check.is_some()) {
            return None;
        }
        if let Some(end) = check {
            self.at = end as usize;
        }
        Some(())
    }

    fn division(&mut self) -> Option<String> {
        let lhs = self.cell(&[0xa1], "integer")?;
        self.take(&[0x99]).then_some(())?;
        let &[0xb9, lo, hi] = self.raw()? else { return None };
        let divisor = word(lo, hi);
        self.at += 1;
        if !(2..=32767).contains(&divisor) || !self.take(&[0xf7, 0xf9]) {
            return None;
        }
        let op = if self.take(&[0x92]) { "mod" } else { "div" };
        Some(format!("{lhs} {op} {divisor}"))
    }

    fn sum(&mut self) -> Option<String> {
        let term = self.division()?;
        let (bx, cx) = if self.take(&[0x8b, 0xd8]) {
            (Some(term), self.division()?)
        } else {
            (None, term)
        };
        self.take(&[0x8b, 0xc8]).then_some(())?;
        let mut text = self.cell(&[0xa1], "integer")?;
        if matches!(self.raw()?, [0xf7, 0x26 | 0x2e, _, _]) {
            let op = self.raw()?[1];
            let rhs = self.cell(&[0xf7, op], "integer")?;
            self.checked = Some(op == 0x2e);
            self.overflow()?;
            text = format!("{text} * {rhs}");
        }
        for (reg, rhs) in [(0xc1, Some(cx)), (0xc3, bx)] {
            if let Some(rhs) = rhs {
                let op = if self.take(&[0x03, reg]) { "+" } else if self.take(&[0x2b, reg]) { "-" } else { return None };
                self.overflow()?;
                text = format!("{text} {op} {rhs}");
            }
        }
        Some(format!("{} := {text};", self.cell(&[0xa3], "integer")?))
    }

    fn unary(&mut self) -> Option<String> {
        let lhs = self.cell(&[0xa1], "integer")?;
        let rhs = if self.take(&[0xf7, 0xd8]) {
            format!("-{lhs}")
        } else if self.take(&[0x99]) && self.take(&[0x31, 0xd0]) && self.take(&[0x29, 0xd0]) {
            format!("Abs({lhs})")
        } else {
            let rhs = self.cell(&[0x2b, 0x06], "integer")?;
            self.checked = Some(true);
            format!("{lhs} - {rhs}")
        };
        self.overflow()?;
        Some(format!("{} := {rhs};", self.cell(&[0xa3], "integer")?))
    }

    // TPC can reuse eight bytes straddling two earlier pairs of bounds
    // (ordinal_probe QC). Read only bytes accounted for by the pool.
    fn range(&mut self, low: i32, high: i32) -> Option<bool> {
        let [0xbf, lo, hi] = *self.raw()? else { return Some(false) };
        let base = word(lo, hi);
        for (i, byte) in low.to_le_bytes().into_iter().chain(high.to_le_bytes()).enumerate() {
            let offset = base + i as i64;
            let (&start, constant) = self.engine.ctx.constants.range(..=offset).next_back()?;
            let crate::pool_constants::PoolConstant::Bounds(a, b) = constant else { return None };
            if a.to_le_bytes().into_iter().chain(b.to_le_bytes()).nth((offset - start) as usize)? != byte {
                return None;
            }
        }
        self.at += 1;
        self.helper("range_check")?;
        Some(true)
    }

    fn store(&mut self, rhs: String, kind: &str, range: bool) -> Option<String> {
        let op = if matches!(kind, "byte" | "shortint" | "boolean") { 0xa2 } else { 0xa3 };
        let lhs = self.cell(&[op], kind)?;
        let line = format!("{lhs} := {rhs};");
        Some(if range { format!("{{$R+}} {line} {{$R-}}") } else { line })
    }

    fn byte_sum(&mut self) -> Option<String> {
        let start = self.at;
        let kind = match self.engine.insns.get(start + 1)?.raw.as_slice() {
            [0x30, 0xe4] => "byte",
            [0x98] => "shortint",
            _ => return None,
        };
        let lhs = self.cell(&[0xa0], kind)?;
        self.at += 1;
        let (op, n, short) = match *self.raw()? {
            [0x40] => ("+", 1, true),
            [0x48] => ("-", 1, true),
            [op @ (0x05 | 0x2d), lo, hi] => (if op == 5 { "+" } else { "-" }, word(lo, hi), false),
            _ => return None,
        };
        self.at += 1;
        self.overflow()?;
        if !(1..=32767).contains(&n) || short != (n == 1 && self.checked == Some(false)) {
            return None;
        }
        let checked = self.take(&[0x99]);
        if checked && !if kind == "byte" { self.range(0, 255)? } else { self.range(-128, 127)? } {
            return None;
        }
        self.store(format!("{lhs} {op} {n}"), kind, checked)
    }

    fn bits(&mut self) -> Option<String> {
        let lhs = self.cell(&[0xa1], "word")?;
        if self.take(&[0x86, 0xc4]) {
            return self.store(format!("Swap({lhs})"), "word", false);
        }
        let count = match *self.raw()? {
            [0xc1, 0xe8, n] if self.engine.ctx.g_plus => i64::from(n),
            [0xb9, n, 0] if !self.engine.ctx.g_plus => {
                self.at += 1;
                (self.raw()? == [0xd3, 0xe8]).then_some(i64::from(n))?
            }
            _ => return None,
        };
        self.at += 1;
        let [0x0d, lo, hi] = *self.raw()? else { return None };
        self.at += 1;
        (2..=15).contains(&count).then_some(())?;
        self.store(format!("{lhs} shr {count} or ${:X}", word(lo, hi)), "word", false)
    }

    fn wide(&mut self) -> Option<String> {
        let rhs = self.cell(&[0xa1], "integer")?;
        self.take(&[0x99]).then_some(())?;
        if self.take(&[0x89, 0xc1]) && self.take(&[0x89, 0xd3]) {
            self.helper("long_mul")?;
            return self.long_store(format!("Sqr(LongInt({rhs}))"));
        }
        if !self.take(&[0x8b, 0xc8]) || !self.take(&[0x8b, 0xda]) {
            return None;
        }
        if self.engine.insns.get(self.at + 1)?.raw == [0x99] {
            let lhs = self.cell(&[0xa1], "integer")?;
            self.at += 1;
            self.helper("checked_long_mul")?;
            self.checked = Some(true);
            return self.long_store(format!("LongInt({lhs}) * {rhs}"));
        }
        let lhs = self.cell(&[0xa1], "word")?;
        self.take(&[0xf7, 0xd0]).then_some(())?;
        let [0x25, lo, hi] = *self.raw()? else { return None };
        self.at += 1;
        if !self.take(&[0x31, 0xd2]) || !self.take(&[0x33, 0xc1]) || !self.take(&[0x33, 0xd3]) {
            return None;
        }
        let range = self.range(0, 65535)?;
        self.store(format!("not {lhs} and ${:X} xor {rhs}", word(lo, hi)), "word", range)
    }

    fn long_store(&mut self, rhs: String) -> Option<String> {
        let [0xa3, lo, hi] = *self.raw()? else { return None };
        let lhs = self.cell(&[0xa3], "longint")?;
        let [l, h] = u16::from_le_bytes([lo, hi]).checked_add(2)?.to_le_bytes();
        self.take(&[0x89, 0x16, l, h]).then(|| format!("{lhs} := {rhs};"))
    }

    fn long_load(&mut self) -> Option<String> {
        let [0xa1, lo, hi] = *self.raw()? else { return None };
        let rhs = self.cell(&[0xa1], "longint")?;
        let [l, h] = u16::from_le_bytes([lo, hi]).checked_add(2)?.to_le_bytes();
        if !self.take(&[0x8b, 0x16, l, h]) {
            return self.store(rhs, "integer", false);
        }
        if self.range(-32768, 32767)? {
            return self.store(rhs, "integer", true);
        }
        let [0xb9, n @ 1..=31, 0] = *self.raw()? else { return None };
        self.at += 1;
        self.take(&[0x31, 0xdb]).then_some(())?;
        self.helper("long_shl")?;
        self.long_store(format!("{rhs} shl {n}"))
    }
}

impl Engine {
    pub(crate) fn ordinal_statement(&mut self, pos: i64) -> Option<i64> {
        let (stop, text) = self.ordinal_text(pos)?;
        self.consumed.extend(pos..stop);
        self.found.flats.insert(self.insns[pos as usize].addr, (self.insns[stop as usize - 1].end(), vec![format!("  {text}")]));
        Some(stop)
    }

    fn ordinal_text(&self, pos: i64) -> Option<(i64, String)> {
        let start = pos as usize;
        let first = &self.insns[start];
        if !matches!(first.raw.first(), Some(0xa0 | 0xa1)) {
            return None;
        }
        for parse in [Scan::sum, Scan::unary, Scan::byte_sum, Scan::bits, Scan::wide, Scan::long_load] {
            let mut scan = Scan { engine: self, at: start, checked: None };
            let Some(mut text) = parse(&mut scan) else { continue };
            let stop = scan.at as i64;
            if scan.checked == Some(true) {
                text = format!("{{$Q+}} {text} {{$Q-}}");
            }
            let end = self.insns[scan.at - 1].end();
            if text.len() + 2 > crate::s1b::STATEMENT_CAP || (pos..stop).any(|n| {
                let i = &self.insns[n as usize];
                self.consumed.contains(&n) || self.ctx.unlifted_sites.contains(&i.addr)
                    || n > pos && self.label_addrs.contains(&i.addr) && self.jumpers.get(&i.addr)
                        .is_none_or(|sources| sources.iter().any(|&a| a < first.addr || a >= end))
            }) {
                return None;
            }
            return Some((stop, text));
        }
        None
    }
}
