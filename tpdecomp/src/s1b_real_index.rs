//! G+ Real stores with absolute views. TPC saves the accumulator for both a binary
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
            // TPC saves the right subscript in DX. The left operand can
            // be a literal or a single-scale field that leaves DX intact.
            if self.take(&[0x8b, 0xd0]).is_some() {
                let lhs = if let [0xb8, lo, hi] = *self.raw()? {
                    let value = i16::from_le_bytes([lo, hi]);
                    if value <= 0 { return None }
                    self.at += 1;
                    value.to_string()
                } else {
                    let left = self.index()?;
                    if left.columns != 1 {
                        return None;
                    }
                    let field = self.displacement(0x8a, 0x85)?;
                    self.take(&[0x98])?;
                    self.field(left, field, false)?
                };
                self.take(&[0x2b, 0xc2])?;
                text = format!("{lhs} - {text}");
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
        }
        let (name, kind) = self.engine.outer_storage(base)?;
        if kind.eq_ignore_ascii_case("real") {
            return Some(name);
        }
        if !(0..3).all(|i| self.engine.outer_local(base + 2 * i).is_some_and(|local| local.1 == "word")) {
            return None;
        }
        self.real_view(&name)
    }

    // Three frame words supply CX:SI:DI or receive AX:BX:DX.
    fn local_real(&mut self, store: bool) -> Option<String> {
        let [_, _, d] = *self.raw()? else { return None };
        let depth = -i64::from(d as i8);
        let ctx = &self.engine.ctx;
        if depth < 6 || depth > ctx.sub_sp {
            return None;
        }
        let (op, modes) = if store { (0x89, [0x46, 0x5e, 0x56]) } else { (0x8b, [0x4e, 0x76, 0x7e]) };
        for (i, mode) in modes.into_iter().enumerate() {
            let slot = depth - 2 * i as i64;
            self.take(&[op, mode, (-slot) as u8])?;
        }
        let locals = &self.engine.ctx.frame_locals;
        let (name, kind) = locals.get(&depth)?.clone();
        if kind.eq_ignore_ascii_case("real") {
            return Some(name);
        }
        if !(0..3).all(|i| locals.get(&(depth - 2 * i)).is_some_and(|local| local.1 == "word")) {
            return None;
        }
        self.real_view(&name)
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

    // A six-byte argument can survive as three Word parameters. Keep the
    // caller ABI and overlay the low slot only for a complete Real use.
    fn rounded_parameter(&mut self, base: i64) -> Option<String> {
        let ctx = &self.engine.ctx;
        let code = &self.engine.insns;
        let (anchor, first) = s1b_help::value_param(ctx, base)?;
        let real = first.typename == "Real" && first.size == 6;
        for (i, reg) in [0, 3, 2].into_iter().enumerate() {
            let disp = base + 2 * i as i64;
            if !real {
                let (_, slot) = s1b_help::value_param(ctx, disp)?;
                if slot.size != 2 || slot.typename != "Word" { return None }
            }
            if s1a::reg_load(code.get(self.at as usize)?)? != (reg, ("frame", disp)) {
                return None;
            }
            self.at += 1;
        }
        let (literal, stop) = s1b_help::real_const(code, self.at, (1, 6, 7))?;
        self.at = stop;
        let op = s1b_help::real_binary(&self.helper()?)?;
        if self.at >= code.len() as i64 || !self.engine.helper_named(self.at, "real_round") {
            return None;
        }
        self.at += 1;
        let ((tag, offset), width, length) = self.engine.real_store_at(self.at)?;
        let (dest, kind) = s1b_help::word_ref_entry(ctx, &tag, offset)?;
        if width != "word" || !matches!(kind.as_str(), "integer" | "word") {
            return None;
        }
        self.at += length;
        let operand = if real { anchor } else { self.real_view(&anchor)? };
        Some(format!("  {dest} := Round({operand} {op} {literal});"))
    }

    fn far_byte(&mut self) -> Option<String> {
        let (field, name, view) = if self.raw()?.first() == Some(&0xc4) {
            let base = self.engine.far_base(self.at)?;
            let leaf = self.engine.far_leaf_at(&base, base.end)?;
            let (name, view) = base.view?;
            if -base.offset > self.engine.ctx.sub_sp || leaf.index.is_some()
                || leaf.width != 1 || leaf.reg != 0 || !(0..32767).contains(&leaf.disp)
            {
                return None;
            }
            self.at = leaf.end;
            (format!("{name}[{}]", leaf.disp), name, view)
        } else {
            let (cell, len, (name, view)) = self.engine.far_pointer_cell(&self.engine.insns[self.at as usize..])?;
            self.at += len as i64;
            let [0x26, 0x8a, 0x45, offset @ 1..=127] = *self.raw()? else { return None };
            self.at += 1;
            // A second PChar dereference folds the offset into ES:[DI+d].
            (format!("PChar(@{cell})[{offset}]"), name, view)
        };
        self.take(&[0x30, 0xe4])?;
        self.take(&[0x31, 0xd2])?;
        if self.helper()? != "int_to_real" || !self.engine.available_index_view(&name, &view) {
            return None;
        }
        self.views.insert(name, view);
        Some(format!("Ord({field})"))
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
        if let Some((0, ("frame", base))) = s1a::reg_load(code.get(self.at as usize)?) {
            if base > 0 {
                return self.rounded_parameter(base);
            }
        }
        let mut saved = Vec::new();
        let mut acc = if code.get(self.at as usize + 2).is_some_and(|i| i.raw == [0x99]) {
            let local = self.counter(false)?;
            self.take(&[0x99])?;
            if self.helper()? != "int_to_real" { return None }
            (local, 0, false)
        } else {
            self.operand()?
        };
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
                (self.local_real(false)?, 0, true)
            } else if self.raw()?.starts_with(&[0x89, 0x46]) {
                if !saved.is_empty() || !acc.2 || self.views.is_empty() {
                    return None;
                }
                return Some(format!("  {} := {};", self.local_real(true)?, acc.0));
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
            self.consumed.contains(&i) || self.ctx.unlifted_sites.contains(&ins.addr)
                || (ins.reloc && ins.far_call.is_none())
                || (i != pos && (self.label_addrs.contains(&ins.addr) || self.jumpers.contains_key(&ins.addr)))
        }) {
            return None;
        }
        let views = scan.views;
        self.ctx.index_views.extend(views);
        Some((line, stop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s1b::SpanCtx;

    fn scan(code: &[u8]) -> Engine {
        let mut ctx = SpanCtx {
            g_plus: true, sub_sp: 12, body_end: code.len() as i64, ..Default::default()
        };
        ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        for depth in [4, 6, 8, 10, 12] {
            ctx.frame_locals.insert(depth, (format!("L{depth}"), "word".into()));
        }
        ctx.program_gaps.insert(80, 1024);
        let mut e = Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, false);
        e.ctx.system_seg = Some(9);
        e.ctx.helpers.insert(0x8a7, crate::model::HelperMirror {
            name: "real_mul".into(), pops: 0, framed: false, note: String::new(),
        });
        e
    }

    #[test]
    fn round_scaled_word_parameters_requires_a_complete_value() {
        let code = [
            0x8b, 0x46, 4, 0x8b, 0x5e, 6, 0x8b, 0x56, 8,
            0xb9, 0x82, 0, 0x31, 0xf6, 0x31, 0xff,
            0x9a, 0xa7, 8, 9, 0, 0x9a, 0xc7, 8, 9, 0, 0x89, 0x46, 0xfc,
        ];
        let mut e = scan(&code);
        e.ctx.bundle_rows = true;
        e.ctx.slots = [8, 6, 4].into_iter().map(|offset| crate::model::ParamSlotMirror {
            offset, size: 2, typename: "Word".into(), is_var: false,
            is_link: false, is_result: false, capacity: None,
        }).collect();
        e.ctx.helpers.insert(0x8c7, crate::model::HelperMirror {
            name: "real_round".into(), pops: 0, framed: false, note: String::new(),
        });
        e.ctx.slots[1].is_var = true;
        assert!(e.indexed_real_assignment(0).is_none());
        e.ctx.slots[1].is_var = false;
        e.label_addrs.insert(e.insns[6].addr);
        assert!(e.indexed_real_assignment(0).is_none());
        assert!(e.ctx.index_views.is_empty());
        e.label_addrs.clear();
        let mut merged = scan(&code);
        merged.ctx = e.ctx.clone();
        merged.ctx.slots.drain(..2);
        merged.ctx.slots[0].typename = "Real".into();
        merged.ctx.slots[0].size = 6;
        assert_eq!(merged.indexed_real_assignment(0).unwrap().0, "  L4 := Round(A0 * 2.0);");
        assert!(merged.ctx.index_views.is_empty());
        e.attempt_real_store(0);
        assert_eq!(e.found.flats[&0].1, ["  L4 := Round(RealA2 * 2.0);"]);
        assert_eq!(e.ctx.index_views["RealA2"], "Real absolute A2");
    }

    #[test]
    fn far_numerator_over_reverse_index_stores_three_words() {
        let code = [
            0x8a, 0x46, 0xff, 0x98, 0x6b, 0xf8, 7, 0x8a, 0x85, 0xb4, 0, 0x98,
            0x8b, 0xd0, 0xb8, 2, 0, 0x2b, 0xc2, 0x8b, 0xf8, 0xd1, 0xe7,
            0x8b, 0xf7, 0xd1, 0xe7, 1, 0xf7, 0x8b, 0x85, 0, 1, 0x8b, 0x9d, 2, 1,
            0x8b, 0x95, 4, 1, 0x52, 0x53, 0x50, 0xc4, 0x7e, 0xf4, 0x26, 0x8a, 0x45, 4,
            0x30, 0xe4, 0x31, 0xd2, 0x9a, 0xbb, 8, 9, 0, 0x59, 0x5e, 0x5f,
            0x9a, 0xad, 8, 9, 0, 0x89, 0x46, 0xf8, 0x89, 0x5e, 0xfa, 0x89, 0x56, 0xfc,
        ];
        let mut e = scan(&code);
        let text = "  RealL8 := Ord(Fields12[4]) / R0100.A[2 - S00B4.A[ShortInt(I)].V];";
        assert_eq!(e.indexed_real_assignment(0), Some((text.into(), e.insns.len() as i64)));
        assert_eq!(e.ctx.index_views["Fields12"], "PChar absolute L12");
        assert_eq!(e.ctx.index_views["RealL8"], "Real absolute L8");
        let mut broken = code;
        *broken.last_mut().unwrap() = 0xfe;
        let mut e = scan(&broken);
        assert!(e.indexed_real_assignment(0).is_none());
        assert!(e.ctx.index_views.is_empty());
    }

    #[test]
    fn signed_local_divided_by_frame_real_updates_indexed_field() {
        let index = [0x8a, 0x46, 0xff, 0x98, 0x6b, 0xf8, 7];
        let mut code = vec![
            0x8a, 0x46, 0xff, 0x98, 0x99, 0x9a, 0xbb, 8, 9, 0,
            0x8b, 0x4e, 0xf8, 0x8b, 0x76, 0xfa, 0x8b, 0x7e, 0xfc,
            0x9a, 0xad, 8, 9, 0, 0x52, 0x53, 0x50,
        ];
        code.extend(index);
        code.extend([0x8b, 0x85, 0xb4, 0, 0x8b, 0x9d, 0xb6, 0, 0x8b, 0x95, 0xb8, 0,
            0x59, 0x5e, 0x5f, 0x9a, 0x9b, 8, 9, 0, 0x52, 0x53, 0x50]);
        code.extend(index);
        code.extend([0x58, 0x5b, 0x5a, 0x89, 0x85, 0xb4, 0, 0x89, 0x9d, 0xb6, 0, 0x89, 0x95, 0xb8, 0]);
        let mut e = scan(&code);
        let text = "  R00B4.A[ShortInt(I)].V := R00B4.A[ShortInt(I)].V - ShortInt(I) / RealL8;";
        assert_eq!(e.indexed_real_assignment(0), Some((text.into(), e.insns.len() as i64)));
        // A local that is declared as Real needs no view.
        let mut e = scan(&code);
        e.ctx.frame_locals.retain(|&depth, _| !matches!(depth, 4 | 6));
        e.ctx.frame_locals.insert(8, ("L8".into(), "real".into()));
        let text = text.replace("RealL8", "L8");
        assert_eq!(e.indexed_real_assignment(0), Some((text, e.insns.len() as i64)));
        assert!(!e.ctx.index_views.contains_key("RealL8"));
        code[6] = 0xad;
        assert!(scan(&code).indexed_real_assignment(0).is_none());
    }
}
