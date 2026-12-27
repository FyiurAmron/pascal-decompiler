//! Indexed character assignments in local and enclosing frames.

use crate::frame_layout::displacement;
use crate::s1a::char_literal;
use crate::s1b::Engine;
use crate::s6::MInsn;

const LINK: [u8; 3] = [0x8b, 0x7e, 4];

#[cfg(test)]
#[test]
fn bounded_scan_requires_shared_index_and_exit() {
    let mut bytes = vec![
        0x80, 0x7e, 0xfe, 12, 0x7e, 3, 0xe9, 149, 0,
        0x8a, 0x46, 0xfe, 0x98, 0x8b, 0xf8, 0x80, 0xbb, 0x7f, 0xff, 0,
        0x75, 3, 0xe9, 133, 0,
    ];
    bytes.resize(155, 0x90);
    bytes.extend([0xe9, 0x62, 0xff]);
    let mut ctx = crate::s1b::SpanCtx {
        g_plus: true, body_end: 158, ..Default::default()
    };
    ctx.frame_locals.insert(2, ("I".into(), "byte".into()));
    ctx.frame_buffers.insert(128, ("Buf".into(), 16));
    let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
    e.insns[0].raw[2] = 0xff;
    assert_eq!(e.bounded_char_scan(0), None);
    e.insns[0].raw[2] = 0xfe;
    e.insns[2].branch_target = Some(157);
    assert_eq!(e.bounded_char_scan(0), None);
    e.insns[8].branch_target = Some(159);
    e.insns[2].branch_target = Some(159);
    assert_eq!(e.bounded_char_scan(0), None);
    assert!(e.ctx.index_views.is_empty());
    e.insns[8].branch_target = Some(158);
    e.insns[2].branch_target = Some(158);
    assert_eq!(e.attempt_while(0), crate::s1b::RowVerdict::Commit(9));
    assert_eq!(e.found.conds[&0], (158,
        "  while (ShortInt(I) <= 12) and (CharsBuf[ShortInt(I)] <> #0) do".into(), 25));
    assert_eq!(e.ctx.index_views["CharsBuf"], "array[1..16] of Char absolute Buf");
}

#[cfg(test)]
#[test]
fn local_scan_needs_the_same_column_and_exit_and_a_matching_buffer() {
    let bytes = [
        0x80, 0xbe, 0xfe, 0xfe, 1, 0x76, 44,
        0x8a, 0x86, 0xfe, 0xfe, 0x30, 0xe4, 0x48, 0x8b, 0xc8,
        0x8a, 0x86, 0xfd, 0xfe, 0x30, 0xe4, 0x8b, 0xd0,
        0x8a, 0x86, 0xff, 0xfe, 0x30, 0xe4, 3, 0xc2, 0x48,
        0x6b, 0xf8, 9, 3, 0xf9, 0x80, 0xbb, 0xf7, 0xfe, 46,
        0x75, 6, 0xfe, 0x8e, 0xfe, 0xfe, 0xeb, 0xcd,
    ];
    let mut ctx = crate::s1b::SpanCtx {
        g_plus: true, bundle_rows: true, body_end: bytes.len() as i64, ..Default::default()
    };
    for (depth, name) in [(257, "Top"), (258, "Col"), (259, "Row")] {
        ctx.frame_locals.insert(depth, (name.into(), "byte".into()));
    }
    let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
    assert_eq!(e.outer_char_store(0), None);
    e.ctx.frame_buffers.insert(256, ("Pad".into(), 36));
    for (i, operand) in [(17, 2), (13, 2), (18, 0)] {
        e.insns[i].raw[operand] ^= 1;
        assert_eq!(e.outer_char_store(0), None);
        e.insns[i].raw[operand] ^= 1;
    }
    e.insns[16].branch_target = None;
    assert_eq!(e.outer_char_store(0), None);
    assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
    e.insns[16].branch_target = Some(bytes.len() as i64);
    assert!(matches!(e.attempt_upcase(0), crate::s1b::RowVerdict::Commit(19)));
    assert_eq!(e.ctx.index_views["LocalStrings256x9"], "array[1..4] of string[8] absolute Pad");
    assert_eq!(e.found.flats[&0].1, ["  while (Col > 1) and (LocalStrings256x9[Top + Row - 1][Col - 1] = '.') do Dec(Col);"]);
}

// CX saves the decremented column while AX computes the one-based row.
fn row_indices(code: &[MInsn]) -> Option<()> {
    let [_, z1, dec_col, cx, _, z2, dx, _, z3, sum, dec_row, ..] = code else { return None };
    ([z1, z2, z3].iter().all(|i| i.raw == [0x30, 0xe4])
        && dec_col.raw == [0x48] && cx.raw == [0x8b, 0xc8]
        && dx.raw == [0x8b, 0xd0] && sum.raw == [3, 0xc2] && dec_row.raw == [0x48]).then_some(())
}

impl Engine {
    pub(super) fn child_upcase(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..pos as usize + 5)?;
        if code[0].raw != [0x55] || code[2].raw != [0x50] || !self.is_helper(&code[3], "upcase")
            || !code[3].reloc || code[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
        { return None }
        let (target, _) = self.scalar_link_target(pos as usize)?;
        let [link] = self.ctx.params.get(&target)?.as_slice() else { return None };
        if !link.is_link || link.offset != 4 || link.size != 2 || self.ctx.results.get(&target)? != "Byte"
            || self.ret_of.get(&target) != Some(&2) || self.ctx.declined_calls.contains_key(&target)
        { return None }
        let depth = self.frame_disp(pos + 4, 0x88, 0)?;
        let dest = self.scalar_local_text(-depth, &["byte"])?;
        let name = crate::s1b_help::own_name(&self.ctx, target);
        let stop = self.straight_group(pos, 5)?;
        self.commit_line(pos, stop, format!("  {dest} := Ord(UpCase(Char({name})));"))
    }

    // A one-based array folds the bias into [BP+DI+disp]. Keep the byte
    // buffer intact for file I/O and add the alias only on commit.
    pub(crate) fn frame_char_cell(&self, code: &[MInsn]) -> Option<(String, String, String)> {
        let [load, extend, di, read, ..] = code else { return None };
        if !self.ctx.g_plus || di.raw != [0x8b, 0xf8] {
            return None;
        }
        let [0x8a, 0x43 | 0x83, disp @ ..] = read.raw.as_slice() else { return None };
        let index = self.char_subscript(load, extend)?;
        self.char_buffer_view(disp, &index)
    }

    fn char_buffer_view(&self, disp: &[u8], index: &str) -> Option<(String, String, String)> {
        let depth = -displacement(disp)? - 1;
        let (anchor, size) = self.ctx.frame_buffers.get(&depth)?;
        if !(1..=depth).contains(size) { return None }
        let name = format!("Chars{anchor}");
        let view = format!("array[1..{size}] of Char absolute {anchor}");
        if self.ctx.index_views.get(&name).is_some_and(|prior| prior != &view) {
            return None;
        }
        Some((format!("{name}[{index}]"), name, view))
    }

    // Both failed tests take near jumps to the same loop exit. CBW
    // makes the signed bound and the buffer index use the same cast.
    pub(crate) fn bounded_char_scan(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?.get(..9)?;
        let [bound, le, out, load, extend, di, cmp, ne, done] = code else { return None };
        let [0x80, mode @ (0x7e | 0xbe), local @ .., limit @ 1..=127] = bound.raw.as_slice() else {
            return None;
        };
        let [0x80, 0x7b | 0xbb, disp @ .., 0] = cmp.raw.as_slice() else { return None };
        let exit = done.branch_target?;
        if load.raw.strip_prefix(&[0x8a, *mode - 0x38])? != local
            || extend.raw != [0x98] || di.raw != [0x8b, 0xf8]
            || le.raw != [0x7e, 3] || le.branch_target != Some(load.addr)
            || ne.raw != [0x75, 3] || ne.branch_target != Some(done.end())
            || out.raw.first()? != &0xe9 || out.branch_target != Some(exit)
            || done.raw.first()? != &0xe9 || exit - done.end() <= 127
            || code.windows(2).any(|p| p[0].end() != p[1].addr)
            || code.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
        {
            return None;
        }
        let index = self.char_subscript(load, extend)?;
        let (cell, name, view) = self.char_buffer_view(disp, &index)?;
        let text = format!("({index} <= {limit}) and ({cell} <> #0)");
        let stop = self.commit_while_body(pos, &text, exit, done.end() - bound.addr)?;
        self.ctx.index_views.insert(name, view);
        Some(stop)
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
        if self.ctx.g_plus && self.insns.get(pos as usize)?.raw.first() == Some(&0x80) {
            return self.frame_char_scan(pos);
        }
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

    // Local rows need no static link: IMUL writes DI directly and the
    // final comparison folds the lower bound into [BP+DI+disp].
    fn frame_char_scan(&mut self, pos: i64) -> Option<i64> {
        use crate::s1b_help::{imul_immediate, ImulSource};
        let code = self.insns.get(pos as usize..)?.get(..19)?;
        let [0x8a, mode @ (0x46 | 0x86), disp @ ..] = code[2].raw.as_slice() else { return None };
        let [0x80, 0x7b | 0xbb, base @ .., value] = code[15].raw.as_slice() else { return None };
        let end = code[18].end();
        if code[0].raw.strip_prefix(&[0x80, *mode + 0x38])?.strip_suffix(&[1])? != disp
            || code[17].raw.strip_prefix(&[0xfe, *mode + 8])? != disp
            || code[1].raw.first()? != &0x76 || code[1].branch_target != Some(end)
            || code[14].raw != [3, 0xf9]
            || code[16].raw.first()? != &0x75 || code[16].branch_target != Some(end)
            || code[18].raw.first()? != &0xeb || code[18].branch_target != Some(code[0].addr)
            || code.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || code.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr)
                || self.jumpers.contains_key(&p[1].addr))
        {
            return None;
        }
        row_indices(&code[2..])?;
        let (7, ImulSource::Register(0), stride @ 3..=256) = imul_immediate(&code[13])? else { return None };
        let depth = -displacement(base)? - stride;
        let (anchor, size) = self.ctx.frame_buffers.get(&depth)?;
        if (stride as u64).is_power_of_two() || *size < 2 * stride || *size % stride > 1 {
            return None;
        }
        let name = format!("LocalStrings{depth}x{stride}");
        let ty = format!("array[1..{}] of string[{}]", size / stride, stride - 1);
        let view = crate::ancestor_arrays::absolute_view(&ty, anchor);
        if self.ctx.index_views.get(&name).is_some_and(|prior| prior != &view) {
            return None;
        }
        let col = self.char_subscript(&code[2], &code[3])?;
        let right = self.char_subscript(&code[6], &code[7])?;
        let left = self.char_subscript(&code[9], &code[10])?;
        let value = char_literal(i64::from(*value));
        let cell = format!("{name}[{left} + {right} - 1][{col} - 1]");
        let line = format!("  while ({col} > 1) and ({cell} = {value}) do Dec({col});");
        let stop = self.take(pos, end - code[0].addr)?;
        if stop != pos + 19 || line.len() > crate::s1b::STATEMENT_CAP { return None }
        self.ctx.index_views.insert(name, view);
        self.commit_flat(pos, stop, line);
        Some(stop)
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
        let [col, z1, _, _, right, z2, _, left, z3, _, _, mul, row, column, store] = code else {
            return None;
        };
        row_indices(code)?;
        if row.raw != [3, 0xf8] || column.raw != [3, 0xf9] {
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
