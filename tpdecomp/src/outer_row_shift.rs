//! Forward shift in a captured short-string array, followed by a literal fill.

use super::{Engine, STATEMENT_CAP, s1b_help};

impl Engine {
    // The initial store and the lower bound share DI. TPC folds the
    // constant final subscript into the displacement of the last store.
    pub(super) fn outer_row_shift(&mut self, pos: i64) -> Option<i64> {
        let v = self.insns.get(pos as usize..)?.get(..44)?;
        if !self.ctx.allow_for || v[0].raw != [0x8b, 0x7e, 4] { return None; }
        let [0x36, 0xc6, 0x45 | 0x85, disp @ .., value] = v[1].raw.as_slice() else { return None };
        let (flag, kind) = self.outer_local(crate::frame_layout::displacement(disp)?)?;
        let value = match (kind.as_str(), *value) {
            ("byte", n) => n.to_string(),
            ("boolean", 1) => "True".into(),
            ("boolean", 0) => "False".into(),
            _ => return None,
        };
        let &[0x3c, limit @ 1..=254] = v[9].raw.as_slice() else { return None };
        let &[0x88, 0x46, d @ 128..=255] = v[11].raw.as_slice() else { return None };
        let index = self.scalar_local_text(i64::from(d as i8), &["byte"])?;
        if v[3].raw != [0x30, 0xe4] || v[4].raw != [0x8b, 0xd0] || v[6].raw != v[3].raw
            || v[7].raw != [3, 0xc2] || v[8].raw != [0x48] || v[12].raw != [0xeb, 3]
            || v[13].raw != [0xfe, 0x46, d] || v[14].raw != [0x8a, 0x46, d]
            || v[15].raw != v[3].raw || v[16].raw != [0x40] || v[23].raw != v[14].raw
            || v[24].raw != v[3].raw || v[33].raw != [0x80, 0x7e, d, limit]
            || !self.is_helper(&v[32], "str_insert") || !self.is_helper(&v[43], "str_insert")
            || v.windows(2).any(|p| p[0].end() != p[1].addr)
        {
            return None;
        }
        for (from, to, op) in [(10usize, 35usize, 0x77), (12, 14, 0xeb), (34, 13, 0x75)] {
            if v[from].raw.first() != Some(&op) || v[from].branch_target != Some(v[to].addr)
                || self.jumpers.get(&v[to].addr)?.as_slice() != [v[from].addr]
            {
                return None;
            }
        }
        for (start, count) in [(0usize, 13usize), (13, 1), (14, 21), (35, 9)] {
            self.straight_group(pos + start as i64, count)?;
            if v[start + 1..start + count].iter().any(|i| self.label_addrs.contains(&i.addr)) {
                return None;
            }
        }
        let lhs = self.row_index_byte(&v[5], &v[6])?;
        let rhs = self.row_index_byte(&v[2], &v[3])?;
        let source = self.declared_row(pos + 14)?;
        let target = self.declared_row(pos + 23)?;
        let (rows, decl) = source.view.as_ref()?;
        let stride = source.capacity + 1;
        let last = i64::from(limit) + 1;
        let folded = -crate::frame_layout::displacement(v[20].raw.get(2..)?)?;
        let (_, size) = self.ctx.outer_buffers.get(&self.own_start()?)?.get(&(folded - stride))?;
        if source.next != pos + 23 || target.next != pos + 31 || target.view != source.view
            || s1b_help::push_immediate(&v[31])? != source.capacity || v[42].raw != v[31].raw
            || last * stride > *size || self.outer_address_disp(pos + 38)? != last * stride - folded
        {
            return None;
        }
        let (id, literal, _) = self.cs_literal_arg(pos + 35, Some(source.capacity))?;
        let lines = vec![
            format!("  {flag} := {value};"),
            format!("  for {index} := {lhs} + {rhs} - 1 to {limit} do"),
            format!("    {} := {};", target.text, source.text),
            format!("  {rows}[{last}] := {literal};"),
        ];
        let (start, end) = (v[0].addr, v[43].end());
        let stop = self.take_rtl(pos, end - start)?;
        if lines.iter().any(|s| s.len() > STATEMENT_CAP) || !self.note_literal(id) { return None; }
        self.ctx.index_views.insert(rows.clone(), decl.clone());
        self.consumed.extend(pos..stop);
        self.found.flats.insert(start, (end, lines));
        Some(stop)
    }
}
