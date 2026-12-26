//! G+ indexed Real stores. TPC saves the accumulator for both a binary
//! operand and a destination address. Only the latter restores AX:BX:DX.

use crate::s1a;
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::{self, ImulSource};
use indexmap::IndexMap;

struct Index {
    text: String,
    stride: i64,
    columns: i64,
    signed: bool,
}

struct Scan<'a> {
    engine: &'a Engine,
    at: i64,
    views: IndexMap<String, String>,
}

// These expressions contain numeric operands only. Break at whitespace,
// keeping the physical lines under TPC's limit even for deep products.
pub(crate) fn fold_indexed_real(statement: String) -> Option<String> {
    if statement.len() <= STATEMENT_CAP {
        return Some(statement);
    }
    if statement.contains('\'') {
        return None;
    }
    let items = statement.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
    let lines = s1a::fold_call("  ", &items, "", "", 100, STATEMENT_CAP as i64);
    lines.iter().all(|line| line.len() <= STATEMENT_CAP).then(|| lines.join("\n"))
}

impl Scan<'_> {
    fn raw(&self) -> Option<&[u8]> {
        let ins = self.engine.insns.get(self.at as usize)?;
        (!ins.reloc).then_some(ins.raw.as_slice())
    }

    fn take(&mut self, bytes: &[u8]) -> Option<()> {
        if self.raw()? != bytes {
            return None;
        }
        self.at += 1;
        Some(())
    }

    fn scale(&mut self, dest: u8) -> Option<i64> {
        let (reg, ImulSource::Register(0), stride) =
            s1b_help::imul_immediate(self.engine.insns.get(self.at as usize)?)?
        else { return None };
        if reg != dest || stride <= 0 {
            return None;
        }
        self.at += 1;
        Some(stride)
    }

    fn counter(&mut self, outer: bool) -> Option<String> {
        let (name, kind) = match *self.raw()? {
            [0x36, 0x8a, 0x45, d] if outer => self.engine.outer_local(i64::from(d as i8))?,
            [0x8a, 0x46, d] if !outer && d >= 128 =>
                self.engine.ctx.frame_locals.get(&-i64::from(d as i8))?.clone(),
            _ => return None,
        };
        self.at += 1;
        self.take(&[0x98])?;
        match kind.as_str() {
            "shortint" => Some(name),
            "byte" => Some(format!("ShortInt({name})")),
            _ => None,
        }
    }

    // The byte at a far pointer, reduced modulo a positive Integer
    // and scaled by six with two shifts and the saved double in SI.
    fn remainder_index(&mut self, disp: u8) -> Option<Index> {
        let depth = -i64::from(disp as i8);
        let ctx = &self.engine.ctx;
        if depth < 4 || depth > ctx.sub_sp {
            return None;
        }
        let (local, kind) = ctx.frame_locals.get(&depth)?;
        let pointer = match kind.as_str() {
            "pointer" => local.clone(),
            "word" if ctx.frame_locals.get(&(depth - 2))?.1 == "word" => {
                let name = format!("Ptr{local}");
                let view = format!("Pointer absolute {local}");
                if ctx.index_views.get(&name).is_some_and(|v| v != &view) {
                    return None;
                }
                self.views.insert(name.clone(), view);
                name
            }
            _ => return None,
        };
        self.at += 1;
        self.take(&[0x26, 0x8a, 5])?;
        self.take(&[0x30, 0xe4])?;
        self.take(&[0x99])?;
        let [0xb9, l, h] = *self.raw()? else { return None };
        let divisor = i16::from_le_bytes([l, h]);
        if divisor <= 1 {
            return None;
        }
        self.at += 1;
        self.take(&[0xf7, 0xf9])?;
        self.take(&[0x92])?;
        self.real_scale()?;
        Some(Index { text: format!("Byte({pointer}^) mod {divisor}"), stride: 6, columns: 1, signed: false })
    }

    fn real_scale(&mut self) -> Option<()> {
        self.take(&[0x8b, 0xf8])?;
        self.take(&[0xd1, 0xe7])?;
        self.take(&[0x8b, 0xf7])?;
        self.take(&[0xd1, 0xe7])?;
        self.take(&[0x01, 0xf7])
    }

    fn index(&mut self) -> Option<Index> {
        let outer = self.take(&[0x8b, 0x7e, 4]).is_some();
        if outer && !self.engine.has_link() {
            return None;
        }
        let column = self.counter(outer)?;
        if let Some(stride) = self.scale(7) {
            return Some(Index { text: column, stride, columns: 1, signed: true });
        }
        let stride = self.scale(0)?;
        self.take(&[0x8b, 0xd0])?;
        let mut row = self.counter(outer)?;
        if self.take(&[0x48]).is_some() {
            row.push_str(" - 1");
        }
        let pitch = self.scale(7)?;
        self.take(&[0x03, 0xfa])?;
        (pitch > stride && pitch % stride == 0).then(|| Index {
            text: format!("{row},{column}"), stride, columns: pitch / stride, signed: true,
        })
    }

    fn displacement(&mut self, opcode: u8, mode: u8) -> Option<i64> {
        let [op, m, l, h] = *self.raw()? else { return None };
        if op != opcode || m != mode {
            return None;
        }
        self.at += 1;
        Some(i64::from(u16::from_le_bytes([l, h])))
    }

    fn triple(&mut self, opcode: u8) -> Option<i64> {
        let base = self.displacement(opcode, 0x85)?;
        (self.displacement(opcode, 0x9d)? == base + 2
            && self.displacement(opcode, 0x95)? == base + 4).then_some(base)
    }

    // A view over a visible DS declaration, with padding to the field
    // and between successive elements. Bounds describe the view only.
    fn field(&mut self, index: Index, base: i64, real: bool) -> Option<String> {
        let ty = if real { "Real" } else { "ShortInt" };
        let (access, name, view) = self.engine.ds_index_view(
            base, index.stride, index.columns, &index.text, ty, index.signed,
        )?;
        if self.views.get(&name).is_some_and(|v| v != &view) {
            return None;
        }
        self.views.insert(name, view);
        Some(access)
    }

    fn leaf(&mut self, idx: Index) -> Option<(String, i64, bool)> {
        let idx = if let Some(base) = self.displacement(0x8a, 0x85) {
            self.take(&[0x98])?;
            let mut text = self.field(idx, base, false)?;
            if self.take(&[0x99]).is_some() {
                if self.helper()? != "int_to_real" {
                    return None;
                }
                return Some((text, 0, false));
            }
            // A signed table subscript, optionally the difference of two
            // fields. Only a single scale can leave the saved DX intact.
            if self.take(&[0x8b, 0xd0]).is_some() {
                let left = self.index()?;
                if left.columns != 1 {
                    return None;
                }
                let field = self.displacement(0x8a, 0x85)?;
                self.take(&[0x98])?;
                self.take(&[0x2b, 0xc2])?;
                text = format!("{} - {text}", self.field(left, field, false)?);
            }
            self.real_scale()?;
            Index { text, stride: 6, columns: 1, signed: true }
        } else {
            idx
        };
        let base = self.triple(0x8b)?;
        Some((self.field(idx, base, true)?, 0, true))
    }

    fn helper(&mut self) -> Option<String> {
        let call = self.engine.insns.get(self.at as usize)?;
        let name = s1b_help::real_helper(&self.engine.ctx, call)?;
        self.at += 1;
        Some(name)
    }

    // The static link stays in DI through the last word. An operand
    // overwrites DI with the high word; a store leaves the link live.
    fn outer_real(&mut self, store: bool) -> Option<String> {
        if !self.engine.has_link() {
            return None;
        }
        self.take(&[0x8b, 0x7e, 4])?;
        let [0x36, _, _, d] = *self.raw()? else { return None };
        let base = i64::from(d as i8);
        if base > -6 {
            return None;
        }
        let (op, modes) = if store { (0x89, [0x45, 0x5d, 0x55]) } else { (0x8b, [0x4d, 0x75, 0x7d]) };
        for (i, mode) in modes.into_iter().enumerate() {
            let disp = base + 2 * i as i64;
            self.take(&[0x36, op, mode, disp as u8])?;
            if self.engine.outer_local(disp)?.1 != "word" {
                return None;
            }
        }
        self.real_view(&self.engine.outer_local(base)?.0)
    }

    // A Real split into three frame words can also supply CX:SI:DI
    // directly from BP, without loading the enclosing frame into DI.
    fn local_real_arg(&mut self) -> Option<String> {
        let [0x8b, 0x4e, d] = *self.raw()? else { return None };
        let depth = -i64::from(d as i8);
        let ctx = &self.engine.ctx;
        if depth < 6 || depth > ctx.sub_sp {
            return None;
        }
        for (offset, mode) in [(0, 0x4e), (2, 0x76), (4, 0x7e)] {
            let slot = depth - offset;
            self.take(&[0x8b, mode, (-slot) as u8])?;
            if ctx.frame_locals.get(&slot)?.1 != "word" {
                return None;
            }
        }
        self.real_view(&ctx.frame_locals.get(&depth)?.0)
    }

    fn real_view(&mut self, anchor: &str) -> Option<String> {
        let name = format!("Real{anchor}");
        let view = format!("Real absolute {anchor}");
        if !self.engine.available_index_view(&name, &view) {
            return None;
        }
        self.views.insert(name.clone(), view);
        Some(name)
    }

    fn far_byte(&mut self) -> Option<String> {
        let (cell, len, (name, view)) = self.engine.far_pointer_cell(&self.engine.insns[self.at as usize..])?;
        self.at += len as i64;
        let [0x26, 0x8a, 0x45, offset @ 1..=127] = *self.raw()? else { return None };
        self.at += 1;
        self.take(&[0x30, 0xe4])?;
        self.take(&[0x31, 0xd2])?;
        if self.helper()? != "int_to_real" || !self.engine.available_index_view(&name, &view) {
            return None;
        }
        self.views.insert(name, view);
        // Adding offset to the subscript would emit ADD AX,imm before
        // saving CX. A second PChar dereference folds it into ES:[DI+d].
        Some(format!("Ord(PChar(@{cell})[{offset}])"))
    }

    fn operand(&mut self) -> Option<(String, i64, bool)> {
        let idx = match *self.raw()? {
            [0xc4, 0x7e, disp] => self.remainder_index(disp)?,
            _ => self.index()?,
        };
        self.leaf(idx)
    }

    fn assignment(&mut self) -> Option<String> {
        let code = &self.engine.insns;
        let mut saved = Vec::new();
        let mut acc = self.operand()?;
        loop {
            if s1a::push_acc(code, self.at) {
                self.at += 3;
                let start = self.at;
                let Some(idx) = self.index() else {
                    self.at = start;
                    saved.push(acc);
                    acc = (self.far_byte()?, 0, false);
                    continue;
                };
                if self.take(&[0x58]).is_some() {
                    self.take(&[0x5b])?;
                    self.take(&[0x5a])?;
                    let base = self.triple(0x89)?;
                    if !saved.is_empty() || !acc.2 || self.engine.ctx.linked_prefix_end.is_some_and(|end| base < end) {
                        return None;
                    }
                    let lhs = self.field(idx, base, true)?;
                    return Some(format!("  {lhs} := {};", acc.0));
                }
                saved.push(acc);
                acc = self.leaf(idx)?;
                continue;
            }
            let (rhs, prec, real) = if s1a::pop_arg(code, self.at) {
                self.at += 3;
                saved.pop()?
            } else if self.raw()? == [0x8b, 0x7e, 4] {
                if self.engine.insns.get(self.at as usize + 1)?.raw.starts_with(&[0x36, 0x89]) {
                    if !saved.is_empty() || !acc.2 {
                        return None;
                    }
                    return Some(format!("  {} := {};", self.outer_real(true)?, acc.0));
                }
                (self.outer_real(false)?, 0, true)
            } else if self.raw()?.starts_with(&[0x8b, 0x4e]) {
                (self.local_real_arg()?, 0, true)
            } else {
                let (literal, stop) = s1b_help::real_const(code, self.at, (1, 6, 7))?;
                self.at = stop;
                (literal, 0, true)
            };
            let op = s1b_help::real_binary(&self.helper()?)?;
            if !real && !acc.2 && op != "/" {
                return None;
            }
            let (text, prec) = s1a::real_prec(&acc.0, acc.1, op, &rhs, prec);
            acc = (text, prec, true);
        }
    }
}

impl Engine {
    /// Stage only complete indexed leaves. The comparison parser handles
    /// the arithmetic, accumulator saves and final branch.
    pub(crate) fn indexed_real_operand(
        &self, at: usize, views: &mut IndexMap<String, String>,
    ) -> Option<(String, usize)> {
        let mut scan = Scan { engine: self, at: at as i64, views: IndexMap::new() };
        let (text, _, _) = if scan.raw()?.starts_with(&[0x36, 0x8a, 0x45]) {
            // TPC reuses the static link immediately after storing an
            // outer Real. Require the actual committed assignment and
            // fallthrough as the only entry to this comparison.
            let addr = self.insns[at].addr;
            let (start, (end, _)) = self.found.flats.last()?;
            if *end != addr || self.jumpers.contains_key(&addr) || self.label_addrs.contains(&addr)
                || self.insns.get(at.checked_sub(1)?)?.end() != addr
            {
                return None;
            }
            scan.at = at.checked_sub(4)? as i64;
            let name = scan.outer_real(true)?;
            if self.insns[at - 4].addr <= *start || self.ctx.index_views.get(&name) != scan.views.get(&name) {
                return None;
            }
            let text = scan.counter(true)?;
            let stride = scan.scale(7)?;
            scan.leaf(Index { text, stride, columns: 1, signed: true })?
        } else {
            scan.operand()?
        };
        if scan.views.iter().any(|(name, view)| views.get(name).is_some_and(|prior| prior != view)) {
            return None;
        }
        views.extend(scan.views);
        Some((text, scan.at as usize))
    }

    pub(crate) fn indexed_real_assignment(&mut self, pos: i64) -> Option<(String, i64)> {
        let mut scan = Scan { engine: self, at: pos, views: IndexMap::new() };
        let line = fold_indexed_real(scan.assignment()?)?;
        let stop = scan.at;
        if (pos..stop).any(|i| {
            let ins = &self.insns[i as usize];
            self.consumed.contains(&i) || (ins.reloc && ins.far_call.is_none())
                || (i != pos && (self.label_addrs.contains(&ins.addr) || self.jumpers.contains_key(&ins.addr)))
        }) {
            return None;
        }
        let views = scan.views;
        self.ctx.index_views.extend(views);
        Some((line, stop))
    }
}
