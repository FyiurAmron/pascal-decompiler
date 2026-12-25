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

pub(crate) struct Descending {
    header: String,
    body: usize,
    tail: usize,
    guards: Vec<(usize, String)>,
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
        if checked {
            let (low, high) = if kind == "byte" { (0, 255) } else { (-128, 127) };
            self.range(low, high)?.then_some(())?;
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

    fn jump(&mut self, opcode: u8) -> Option<i64> {
        let [op, _] = *self.raw()? else { return None };
        (op == opcode).then_some(())?;
        let target = self.engine.insns[self.at].branch_target?;
        self.at += 1;
        Some(target)
    }

    fn here(&self) -> i64 {
        self.engine.insns[self.at - 1].end()
    }

    fn boolean(&mut self) -> Option<String> {
        let (expr, skip) = if self.raw()?.first() == Some(&0xa1) {
            let lhs = self.cell(&[0xa1], "integer")?;
            let rhs = self.cell(&[0x3b, 6], "integer")?;
            let (op, skip) = match *self.engine.insns.get(self.at + 1)?.raw.as_slice() {
                [0x7d, _] => ("<", 0x7d),
                [0x7f, _] => ("<=", 0x7f),
                [0x7e, _] => (">", 0x7e),
                [0x7c, _] => (">=", 0x7c),
                [0x75, _] => ("=", 0x75),
                [0x74, _] => ("<>", 0x74),
                _ => return None,
            };
            (format!("{lhs} {op} {rhs}"), skip)
        } else {
            (format!("not {}", self.zero_test()?), 0x75)
        };
        self.take(&[0xb0, 0]).then_some(())?;
        let store = self.jump(skip)?;
        (self.take(&[0x40]) && self.here() == store).then_some(())?;
        self.store(expr, "boolean", false)
    }

    fn zero_test(&mut self) -> Option<String> {
        let [0x80, 0x3e, lo, hi, 0] = *self.raw()? else { return None };
        let offset = word(lo, hi);
        let ctx = &self.engine.ctx;
        let entry = ctx.variables.get(&offset)?;
        let name = var_text(ctx, offset, entry);
        self.at += 1;
        match entry.1.as_str() {
            "boolean" => Some(name),
            "shortint" | "byte" => Some(format!("Boolean({name})")),
            _ => None,
        }
    }

    fn compare_literal(&mut self) -> Option<(String, i8)> {
        let [0x83, 0x3e, lo, hi, n] = *self.raw()? else { return None };
        let offset = word(lo, hi);
        let ctx = &self.engine.ctx;
        let entry = ctx.variables.get(&offset).filter(|v| v.1 == "integer")?;
        self.at += 1;
        Some((var_text(ctx, offset, entry), n as i8))
    }

    /// Two paths to True, one to False; the final jump joins at the store.
    fn disjunction(&mut self) -> Option<String> {
        let (lhs, a) = self.compare_literal()?;
        let yes = self.jump(0x74)?;
        let (rhs, b) = self.compare_literal()?;
        let no = self.jump(0x74)?;
        let test = self.zero_test()?;
        if self.jump(0x75)? != yes || self.here() != no || !self.take(&[0xb0, 0]) {
            return None;
        }
        let store = self.jump(0xeb)?;
        if self.here() != yes || !self.take(&[0xb0, 1]) || self.here() != store {
            return None;
        }
        self.store(format!("({lhs} = {a}) or ({rhs} <> {b}) and {test}"), "boolean", false)
    }

    fn parts(&mut self) -> Option<String> {
        let test = self.cell(&[0xa0], "integer")?;
        self.take(&[0xd0, 0xe8]).then_some(())?;
        let otherwise = self.jump(0x73)?;
        let [0xa0, l, h] = *self.raw()? else { return None };
        self.at += 1;
        self.take(&[0x30, 0xe4]).then_some(())?;
        let lhs = self.cell(&[0xa3], "word")?;
        let join = self.jump(0xeb)?;
        let [0xa0, lo, hi] = *self.raw()? else { return None };
        if self.here() != otherwise || word(lo, hi) + 1 != word(l, h) {
            return None;
        }
        let rhs = self.cell(&[0xa0], "integer")?;
        if !self.take(&[0x30, 0xe4]) || self.cell(&[0xa3], "word")? != lhs || self.here() != join {
            return None;
        }
        Some(format!("if Odd({test}) then {lhs} := Hi({rhs}) else {lhs} := Lo({rhs});"))
    }
}

impl Engine {
    /// `for I := X downto 0`: TPC tests X before storing it, jumps over
    /// the first Dec(I), then tests I at the tail. A guarded Continue goes
    /// to that test; a Break goes past the back edge (ordinal_probe LOOP).
    pub(crate) fn descending_loop(&self, pos: i64) -> Option<Descending> {
        let start = pos as usize;
        let mut scan = Scan { engine: self, at: start, checked: None };
        let initial = scan.cell(&[0xa1], "integer")?;
        scan.take(&[0x09, 0xc0]).then_some(())?;
        let exit = scan.jump(0x7c)?;
        let [0xa3, lo, hi] = *scan.raw()? else { return None };
        let counter = scan.cell(&[0xa3], "integer")?;
        if counter.starts_with("Integer(") || !scan.take(&[0xeb, 4]) {
            return None;
        }
        let step = scan.here();
        scan.take(&[0xff, 0x0e, lo, hi]).then_some(())?;
        let body = scan.at;
        let tail = (*self.by_addr.get(&exit)? as usize).checked_sub(2)?;
        if tail <= body || self.insns[tail].raw != [0x83, 0x3e, lo, hi, 0]
            || self.insns[tail + 1].branch_target != Some(step) || !matches!(self.insns[tail + 1].raw.as_slice(), [0x75, _])
        {
            return None;
        }
        let top = self.insns[start].addr;
        let test = self.insns[tail].addr;
        let mut guards = Vec::new();
        while scan.at < tail && scan.raw()?.first() == Some(&0xa1) {
            let at = scan.at;
            let lhs = scan.cell(&[0xa1], "integer")?;
            let rhs = scan.cell(&[0x3b, 6], "integer")?;
            let next = scan.jump(0x75)?;
            let action = match scan.jump(0xeb)? {
                target if target == test => "Continue",
                target if target == exit => "Break",
                _ => return None,
            };
            if scan.here() != next {
                return None;
            }
            guards.push((at, format!("  if {lhs} = {rhs} then {action};")));
        }
        if guards.is_empty() || scan.at >= tail || self.jumpers.get(&step)?.as_slice() != [self.insns[tail + 1].addr] {
            return None;
        }
        for n in start..tail + 2 {
            let i = &self.insns[n];
            if i.reloc || self.consumed.contains(&(n as i64)) || self.ctx.unlifted_sites.contains(&i.addr)
                || n > start && self.jumpers.get(&i.addr).is_some_and(|sources| sources.iter().any(|&a| !(top..exit).contains(&a)))
                || (scan.at..tail).contains(&n) && i.branch_target.is_some()
                || n > start && n < body && i.addr != step && self.label_addrs.contains(&i.addr)
            {
                return None;
            }
        }
        let header = format!("  for {counter} := {initial} downto 0 do");
        Some(Descending { header, body, tail, guards })
    }

    pub(crate) fn commit_descending(&mut self, pos: i64) -> Option<i64> {
        let Descending { header, body, tail, guards } = self.descending_loop(pos)?;
        let start = self.insns[pos as usize].addr;
        self.found.fors.insert(start, (self.insns[body].addr, self.insns[tail].addr,
            self.insns[tail + 1].end(), header, None, true, None));
        self.consumed.extend(pos..body as i64);
        self.consumed.extend(tail as i64..tail as i64 + 2);
        for (at, text) in guards {
            self.found.flats.insert(self.insns[at].addr, (self.insns[at + 3].end(), vec![text]));
            self.consumed.extend(at as i64..at as i64 + 4);
        }
        Some(body as i64)
    }

    pub(crate) fn ordinal_statement(&mut self, pos: i64) -> Option<i64> {
        let (stop, text) = self.ordinal_text(pos)?;
        self.consumed.extend(pos..stop);
        self.found.flats.insert(self.insns[pos as usize].addr, (self.insns[stop as usize - 1].end(), vec![format!("  {text}")]));
        Some(stop)
    }

    fn ordinal_text(&self, pos: i64) -> Option<(i64, String)> {
        let start = pos as usize;
        let first = &self.insns[start];
        if !matches!(first.raw.first(), Some(0xa0 | 0xa1 | 0x80 | 0x83)) {
            return None;
        }
        for parse in [Scan::sum, Scan::unary, Scan::byte_sum, Scan::bits, Scan::wide, Scan::long_load,
            Scan::boolean, Scan::disjunction, Scan::parts] {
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
