//! A captured byte indexes words in the same var parameter. TPC folds
//! the negative lower bound into the displacement after ADD DI,AX.
use super::{anchor, Engine, Leaf, STATEMENT_CAP};
use crate::{far_record::disp, s1b_help::value_param};

impl Engine {
    fn captured_words(&self, index: &Leaf, store: bool) -> Option<(String, String, String)> {
        if index.index.is_some() || index.reg != 0 || index.width != 1
            || !(0..32767).contains(&index.disp)
        {
            return None;
        }
        let [clear, shift, add, access, ..] = self.insns.get(index.end as usize..)? else {
            return None;
        };
        let [0x26, op, operand @ ..] = access.raw.as_slice() else { return None };
        let bias = disp(operand)?;
        if clear.raw != [0x30, 0xe4] || shift.raw != [0xd1, 0xe0] || add.raw != [3, 0xf8]
            || (*op, operand[0] & 0x38) != if store { (0x89, 0x10) } else { (0x8b, 0) }
            || bias <= index.disp || bias % 2 != 0
        {
            return None;
        }
        let base = &index.base;
        let name = format!("Words{}", base.name);
        let ty = format!("array[-{}..255] of Word absolute {}", bias / 2, base.name);
        let cell = format!("{name}[Ord({}[{}])]", anchor(base)?, index.disp);
        self.available_index_view(&name, &ty).then_some((cell, name, ty))
    }

    pub(super) fn captured_word_store(&mut self, pos: i64) -> Option<i64> {
        let &[0x8b, 0x56, offset @ 6..=127] = self.insns.get(pos as usize)?.raw.as_slice() else {
            return None;
        };
        let d = i64::from(offset);
        let (src, slot) = value_param(&self.ctx, d)?;
        if d % 2 != 0 || slot.size != 2 || slot.typename != "Word"
            || self.ctx.frame_locals.values().any(|(name, _)| name.eq_ignore_ascii_case(&src))
            || self.ctx.slots.iter().filter(|s| s.offset < d + 2
                && s.offset.saturating_add(s.size) > d).count() != 1
        {
            return None;
        }
        let base = self.far_base(pos + 1)?;
        let index = self.far_leaf_at(&base, base.end)?;
        let (cell, name, ty) = self.captured_words(&index, true)?;
        let stop = index.end + 4;
        self.far_span(pos, stop)?;
        let line = format!("  {cell} := {src};");
        if line.len() > STATEMENT_CAP || self.straight_group(pos, (stop - pos) as usize)? != stop {
            return None;
        }
        self.ctx.index_views.insert(name, ty);
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    // The result reuses ES:DI from the remainder store. Commit both
    // statements together so no assembler boundary breaks that reuse.
    pub(super) fn captured_word_result(&mut self, first: &Leaf, at: i64, update: &str) -> Option<i64> {
        let index = self.far_leaf_at(&first.base, at)?;
        if index.disp != first.disp { return None }
        let (cell, name, ty) = self.captured_words(&index, false)?;
        let save = self.insns.get(index.end as usize + 4)?;
        if save.raw != [0x89, 0x46, 0xfe] { return None }
        let line = format!("  {} := {cell};", self.unit_result_name(at, "Word")?);
        let pos = first.base.start;
        let start = self.insns[pos as usize].addr;
        let stop = index.end + 5;
        self.far_span(pos, stop)?;
        if line.len() > STATEMENT_CAP || self.take(pos, save.end() - start)? != stop {
            return None;
        }
        self.found.flats.insert(start, (save.end(), vec![update.into(), line]));
        self.ctx.index_views.insert(name, ty);
        self.consumed.extend(pos..stop);
        Some(stop)
    }
}
