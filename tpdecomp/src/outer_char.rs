//! Indexed character assignments in local and enclosing frames.

use crate::frame_layout::displacement;
use crate::s1a::char_literal;
use crate::s1b::Engine;
use crate::s6::MInsn;

const LINK: [u8; 3] = [0x8b, 0x7e, 4];

impl Engine {
    // A one-based array folds the bias into [BP+DI+disp]. Keep the byte
    // buffer intact for file I/O and add the alias only on commit.
    pub(crate) fn frame_char_cell(&self, code: &[MInsn]) -> Option<(String, String, String)> {
        let [load, extend, di, read, ..] = code else { return None };
        if !self.ctx.g_plus || di.raw != [0x8b, 0xf8] {
            return None;
        }
        let [0x8a, 0x43 | 0x83, disp @ ..] = read.raw.as_slice() else { return None };
        let depth = -displacement(disp)? - 1;
        let (anchor, size) = self.ctx.frame_buffers.get(&depth)?;
        if !(1..=depth).contains(size) { return None }
        let name = format!("Chars{anchor}");
        let view = format!("array[1..{size}] of Char absolute {anchor}");
        if self.ctx.index_views.get(&name).is_some_and(|prior| prior != &view) {
            return None;
        }
        let index = self.char_subscript(load, extend)?;
        Some((format!("{name}[{index}]"), name, view))
    }

    pub(super) fn buffer_upcase(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?.get(..11)?;
        let (cell, name, view) = self.frame_char_cell(code)?;
        if code[4].raw != [0x50] || !self.is_helper(&code[5], "upcase")
            || code[6].raw != [0x8a, 0xd0]
            || !code[..3].iter().zip(&code[7..10]).all(|(a, b)| a.raw == b.raw)
            || code[10].raw.strip_prefix(&[0x88, code[3].raw[1] + 0x10]) != Some(&code[3].raw[2..])
            || code[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let stop = self.straight_group(pos, code.len())?;
        self.take_rtl(pos, code[10].end() - code[0].addr)?;
        self.ctx.index_views.insert(name, view);
        self.commit_flat(pos, stop, format!("  {cell} := UpCase({cell});"));
        Some(stop)
    }

    pub(super) fn outer_char_store(&mut self, pos: i64) -> Option<i64> {
        if !self.has_link() {
            return None;
        }
        let code = self.insns.get(pos as usize..)?;
        let mut views = Vec::new();
        let (count, line) = if code.first()?.raw == LINK {
            if !self.ctx.g_plus {
                return None;
            }
            if code.get(1)?.raw.starts_with(&[0x36, 0x80]) {
                return self.outer_char_scan(pos);
            }
            if code[1].raw.starts_with(&[0x36, 0xc6]) {
                return self.outer_row_edit(pos);
            }
            let (cell, value) = self.outer_row_char(code.get(1..16)?, false, &mut views)?;
            if !self.ctx.compose && views.is_empty() {
                return None;
            }
            (16, format!("  {cell} := {value};"))
        } else {
            (13, self.outer_upcase(code.get(..13)?)?)
        };
        let span = &code[..count];
        if span.iter().any(|i| i.reloc && i.far_call.is_none())
            || span[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let stop = self.take_rtl(pos, span.last()?.end() - span[0].addr)?;
        self.ctx.index_views.extend(views);
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    fn outer_upcase(&self, code: &[MInsn]) -> Option<String> {
        let [load, extend, link, add, read, push, call, save, _, _, _, _, store] = code else {
            return None;
        };
        let [0x36, 0x8a, 0x45 | 0x85, disp @ ..] = read.raw.as_slice() else { return None };
        if link.raw != LINK || add.raw != [3, 0xf8] || push.raw != [0x50]
            || !self.is_helper(call, "upcase") || save.raw != [0x8a, 0xd0]
            || !code[..4].iter().zip(&code[8..12]).all(|(a, b)| a.raw == b.raw)
            || store.raw.strip_prefix(&[0x36, 0x88, read.raw[2] + 0x10]) != Some(disp)
        {
            return None;
        }
        let (string, _) = self.outer_string_slot(displacement(disp)?)?;
        let subscript = self.char_subscript(load, extend)?;
        let cell = format!("{string}[{subscript}]");
        Some(format!("  {cell} := UpCase({cell});"))
    }

    fn char_subscript(&self, load: &MInsn, extend: &MInsn) -> Option<String> {
        let [0x8a, 0x46 | 0x86, local @ ..] = load.raw.as_slice() else { return None };
        let (index, kind) = self.ctx.frame_locals.get(&-displacement(local)?)?;
        Some(match (extend.raw.as_slice(), kind.as_str()) {
            ([0x98], "shortint") | ([0x30, 0xe4], "byte") => index.clone(),
            ([0x98], "byte") => format!("ShortInt({index})"),
            _ => return None,
        })
    }

    // The first comparison leaves DI pointing at the parent for the
    // subscript calculation. The loop body must reload it after indexing.
    fn outer_char_scan(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?.get(..22)?;
        let [0x36, 0x8a, mode @ (0x45 | 0x85), disp @ ..] = code[3].raw.as_slice() else {
            return None;
        };
        let end = code[21].end();
        if code[1].raw.strip_prefix(&[0x36, 0x80, *mode + 0x38])?.strip_suffix(&[1])? != disp
            || code[20].raw.strip_prefix(&[0x36, 0xfe, *mode + 8])? != disp
            || code[19].raw != LINK
            || code[2].raw.first()? != &0x76 || code[2].branch_target != Some(end)
            || code[18].raw.first()? != &0x75 || code[18].branch_target != Some(end)
            || code[21].raw.first()? != &0xeb || code[21].branch_target != Some(code[0].addr)
            || code.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || code.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
            || self.take(pos, end - code[0].addr)? != pos + 22
        {
            return None;
        }
        let mut views = Vec::new();
        let (cell, value) = self.outer_row_char(&code[3..18], true, &mut views)?;
        let col = self.row_index_byte(&code[3], &code[4])?;
        let line = format!("  while ({col} > 1) and ({cell} = {value}) do Dec({col});");
        if line.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        self.ctx.index_views.extend(views);
        self.commit_flat(pos, pos + 22, line);
        Some(pos + 22)
    }

    // The column expression is saved first, then the row sum is
    // multiplied by the declared short-string width (including length).
    fn outer_row_char(&self, code: &[MInsn], compare: bool, views: &mut Vec<(String, String)>) -> Option<(String, String)> {
        let [col, z1, dec_col, cx, right, z2, dx, left, z3, sum, dec_row, mul, row, column, store] = code else {
            return None;
        };
        if [z1, z2, z3].iter().any(|i| i.raw != [0x30, 0xe4])
            || dec_col.raw != [0x48] || cx.raw != [0x8b, 0xc8]
            || dx.raw != [0x8b, 0xd0] || sum.raw != [3, 0xc2] || dec_row.raw != [0x48]
            || row.raw != [3, 0xf8] || column.raw != [3, 0xf9]
        {
            return None;
        }
        let stride = super::outer_string::row_stride(mul)?;
        let (disp, value) = match (compare, store.raw.as_slice()) {
            (false, [0x36, 0xc6, 0x45 | 0x85, disp @ .., value])
            | (true, [0x36, 0x80, 0x7d | 0xbd, disp @ .., value]) => (disp, value),
            _ => return None,
        };
        let folded = -displacement(disp)?;
        let name = self.outer_string_view(folded, stride, views)?;
        Some((format!("{name}[{} + {} - 1][{} - 1]",
            self.row_index_byte(left, z3)?, self.row_index_byte(right, z2)?,
            self.row_index_byte(col, z1)?), char_literal(i64::from(*value))))
    }
}
