//! A WITH pointer survives calls in a REPEAT body. Consecutive dynamic
//! sets in the UNTIL expression occupy separate 32-byte temporaries.

use super::{Engine, MInsn, near_escape};
use crate::far_record::disp;

fn field(ins: &MInsn, op: u8, reg: u8) -> Option<i64> {
    let [0x26, code, operand @ ..] = ins.raw.as_slice() else { return None };
    let offset = disp(operand)?;
    (*code == op && operand[0] & 56 == reg * 8 && (0..32766).contains(&offset)).then_some(offset)
}

fn outer_byte(ins: &MInsn) -> Option<i64> {
    let [0x36, 0x8a, operand @ ..] = ins.raw.as_slice() else { return None };
    let d = disp(operand)?;
    (operand[0] & 56 == 0 && d < 0).then_some(d)
}

impl Engine {
    // Replace the local pointer aliases only when the saved ES:DI pair
    // immediately precedes the expression workspace. TPC then allocates
    // the same pair on entry to WITH and reuses it after each call.
    pub(crate) fn record_retry(&mut self) -> Option<i64> {
        let ctx = &self.ctx;
        if ctx.compose || !ctx.g_plus || ctx.frame_ws.first() != Some(&1)
            || !ctx.index_views.contains_key("TByteFields") { return None }
        let depth = ctx.sub_sp.checked_sub(256)?;
        let code = &self.insns;
        let start = (0..code.len().checked_sub(4)?).find(|&at| {
            code[at].raw.first() == Some(&0xc4)
                && self.frame_disp(at as i64 + 1, 0x89, 7) == Some(depth)
                && self.frame_disp(at as i64 + 2, 0x8c, 0) == Some(depth - 2)
        })?;
        let base = self.far_base(start as i64)?;
        if !base.is_var || base.hops != 0 || base.typename != "Byte" || depth < 4
            || (start..start + 4).any(|i| self.consumed.contains(&(i as i64)))
        { return None }
        self.far_span(start as i64, start as i64 + 4)?;
        let [0x26, 0xc6, operand @ .., value] = code[start + 3].raw.as_slice() else { return None };
        let index = disp(operand)?;
        if operand[0] & 56 != 0 || !(0..32767).contains(&index) { return None }
        let pos = code.windows(3).position(|w| w[1].raw == [0xb4, 1] && w[2].raw == [0xba, 32, 0])?;
        let (top, next, line, grid, declaration) = self.coordinate_retry(pos, depth)?;
        let head = code[pos].addr;
        let exit = code[next].addr;
        let begin = code[start].addr;
        let end = code.last()?.end();
        if top <= code[start + 3].end() || !code.iter().any(|i| i.addr == top)
            || !self.found.flats.values().any(|(stop, _)| *stop == end)
            || !self.found.flats.values().any(|(stop, lines)| *stop == head
                && lines.first() == Some(&format!("  with Block{depth}^ do begin")))
            || ctx.index_views.contains_key(&grid) || ctx.index_views.contains_key("RecordView")
            || code.iter().any(|i| {
                ctx.unlifted_sites.contains(&i.addr) || i.branch_target.is_some_and(|target|
                    (head..exit).contains(&target) && !(head..exit).contains(&i.addr)
                    || (top..exit).contains(&target) && !(top..exit).contains(&i.addr))
            })
        { return None }
        // A later store to either half invalidates the saved address.
        for ins in &code[start + 4..] {
            if crate::param_recovery::parameter_operands(ins).into_iter().any(|(d, size)|
                d < 4 - depth && d + size.max(1) > -depth && !(d == -depth && ins.raw.first() == Some(&0xc4)))
            { return None }
        }
        let anchor = &ctx.frame_locals.get(&depth)?.0;
        let block = format!("Block{depth}");
        let fields = format!("Fields{depth}");
        let mut variants = vec!["0:(Cells: array[0..32766] of Byte)".to_owned(),
            format!("1:({fields}: array[0..32766] of Char)")];
        let mut arrays = Vec::new();
        for (name, ty) in &ctx.index_views {
            if !ty.ends_with(&format!(" absolute {anchor}")) || name == &block || name == &fields { continue }
            if !name.starts_with(&format!("Words{depth}_")) { return None }
            let ty = ty.strip_prefix('^')?.split_once(' ')?.0;
            if !ctx.index_views.get(ty)?.starts_with("type:array[") { return None }
            variants.push(format!("{}:({name}: {ty})", variants.len()));
            arrays.push(name.clone());
        }
        let mut flats = self.found.flats.clone();
        let open = format!("  with {block}^ do begin");
        for (&addr, (stop, lines)) in &mut flats {
            if addr < begin { continue }
            if lines.first() == Some(&open) {
                if lines.pop()?.trim() != "end;" || lines.len() < 2 { return None }
                lines.remove(0);
                for line in lines.iter_mut() { *line = line.strip_prefix("  ")?.to_owned(); }
            }
            for line in lines.iter_mut() {
                if line.contains(&block) { return None }
                for name in &arrays {
                    *line = line.replace(&format!("{name}^["), &format!("{name}["));
                }
            }
            if *stop == end { lines.push("  end;".into()); }
        }
        flats.insert(begin, (code[start + 3].end(), vec!["  with RecordView do begin".into(),
            format!("  Cells[{index}] := {value};")]));
        let views = &mut self.ctx.index_views;
        for name in arrays.into_iter().chain([block, fields, "TByteFields".into()]) {
            views.shift_remove(&name);
        }
        views.insert("TByteFields".into(), format!("type:record case Byte of\n    {} end", variants.join(";\n    ")));
        views.insert("RecordView".into(), format!("TByteFields absolute {}", base.name));
        views.insert(grid, declaration);
        self.found.flats = flats;
        self.found.conds.retain(|a, _| !(head..exit).contains(a));
        self.found.ors.retain(|a, _| !(head..exit).contains(a));
        self.found.repeats.insert(head, (top, exit, line));
        self.consumed.extend(start as i64..start as i64 + 4);
        self.consumed.extend(pos as i64..next as i64);
        for at in start + 4..pos {
            if self.insns[at].raw.first() == Some(&0x8d) && !self.consumed.contains(&(at as i64))
                && self.saved_record_transfer(at as i64, depth).is_some()
            {
                break;
            }
        }
        Some(depth)
    }

    fn dynamic_range(&self, pos: usize, depth: i64) -> Option<(i64, String, i64)> {
        let v = self.insns.get(pos..pos + 23)?;
        let index = field(&v[0], 0x8a, 0)?;
        let &[0xa0, lo, hi] = v[12].raw.as_slice() else { return None };
        let upper = i64::from(u16::from_le_bytes([lo, hi]));
        let kind = self.ctx.variables.get(&upper)?.1.as_str();
        if !matches!(kind, "byte" | "shortint") || v[12].reloc
            || !self.helper_named(pos as i64 + 3, "set_mask")
            || !self.helper_named(pos as i64 + 10, "set_init")
            || !self.helper_named(pos as i64 + 14, "set_range")
            || crate::m1::lea_str_arm(&self.insns, pos as i64 + 6)?.0 != depth
            || v[1].raw != [0xb4, 1] || v[2].raw != [0xba, 32, 0]
            || v[4].raw != [0x52] || v[5].raw != [0x50]
            || v[9].raw != [0x6a, 0] || v[11].raw != [0x6a, 0] || v[13].raw != [0x50]
            || v[15].raw != [0x5f] || v[16].raw != [7] || v[17].raw != [0x58]
            || v[18].raw != [0x5a] || v[19].raw != [3, 0xfa] || v[20].raw != [0x26, 0x84, 5]
            || v[21].raw != [0x75, 3] || !near_escape(&v[22])
        {
            return None;
        }
        let bound = crate::s1b_help::byte_target(&self.ctx, upper)?;
        let bound = if kind == "shortint" { format!("Byte({bound})") } else { bound };
        Some((index, format!("(Cells[{index}] in [0..{bound}])"), v[22].branch_target?))
    }

    fn coordinate_retry(&self, pos: usize, depth: i64) -> Option<(i64, usize, String, String, String)> {
        let (x, first, top) = self.dynamic_range(pos, depth + 32)?;
        let (y, second, retry) = self.dynamic_range(pos + 24, depth + 64)?;
        let v = self.insns.get(pos + 47..pos + 67)?;
        let reload = &self.insns[pos + 23].raw;
        if retry != top || top >= self.insns[pos].addr || !self.has_link()
            || self.far_base(pos as i64 + 23)?.offset != -depth
            || !near_escape(&v[12]) || v[12].branch_target? != top
            || v[13].raw != *reload || field(&v[14], 0x8b, 2)? != y
            || v[16].raw != [0x8b, 0x7e, 4] || v[17].raw != [3, 0xf8] || v[18].raw != [3, 0xfa]
        {
            return None;
        }
        let mut comparisons = Vec::new();
        let word = |n| format!("Word((@Cells[{n}])^)");
        for (i, n) in [(0, x), (6, y)] {
            let (name, kind) = self.outer_local(outer_byte(&v[i + 1])?)?;
            if kind != "byte" || v[i].raw != v[16].raw || v[i + 2].raw != [0x30, 0xe4]
                || v[i + 3].raw != *reload || field(&v[i + 4], 0x3b, 0)? != n
                || v[i + 5].raw.first()? != &0x75 || v[i + 5].branch_target? != v[13].addr
            {
                return None;
            }
            comparisons.push(format!("({} <> {name})", word(n)));
        }
        let [0x26, 0x6b, operand @ .., pitch @ 1..=127] = v[15].raw.as_slice() else { return None };
        if disp(operand)? != x || operand[0] & 56 != 0 { return None }
        let grid = self.byte_grid_view(1, -outer_byte(&v[19])?, i64::from(*pitch))?;
        let cell = format!("{}[{}, {}]", grid.expression, word(x), word(y));
        let test = self.set_comparisons(pos, cell, "byte".into(), pos + 66, false, false, None)?;
        if test.miss != top || test.hit != self.insns.get(test.next)?.addr { return None }
        let line = format!("  until {first} and {second} and\n    ({}) and\n    ({});",
            comparisons.join(" or "), test.text);
        if line.lines().any(|s| s.len() > 116) { return None }
        Some((top, test.next, line, grid.name, grid.declaration))
    }
}
