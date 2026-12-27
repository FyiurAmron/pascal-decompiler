//! TPC 7.0 G+: transfer a captured var Byte through a sibling's Word
//! argument or result. The static link is reloaded after the argument.
use super::{Engine, PARENT, STATEMENT_CAP};

impl Engine {
    pub(super) fn sibling_word(&mut self, pos: i64) -> Option<i64> {
        if !self.has_link() || pos > 0 && !self.consumed.contains(&(pos - 1))
            && self.insns[pos as usize - 1].id == crate::x86_ids::X86_INS_PUSH
        {
            return None;
        }
        let owner = *self.ctx.nested_owners.get(&self.own_start()?)?;
        let code = self.insns.get(pos as usize..)?;
        let result = code.get(1)?.raw == [0x57];
        let base = self.far_base(if result { pos + 6 } else { pos })?;
        if base.hops != 1 || !base.is_var || base.typename != "Byte" { return None; }
        if !result {
            let [load, clear, inc, push, parent, link, call, ..] = code.get(2..)? else { return None };
            if load.raw != [0x26, 0x8a, 5] || clear.raw != [0x30, 0xe4] || inc.raw != [0x40]
                || push.raw != [0x50] || parent.raw != PARENT || link.raw != [0x57]
            {
                return None;
            }
            let proc = self.row_target(call, owner, None, 1, Some("Word"))?;
            let stop = self.straight_group(pos, 9)?;
            self.far_span(pos, stop)?;
            return self.commit_line(pos, stop, format!("  {proc}({} + 1);", base.name));
        }

        // Both signed skips join immediately after the byte store. The
        // local gets all of AX; only its low byte is written through DI.
        let [call, save, lower, skip, _, _, bound, clear, cmp, exit, read, store, ..] = code.get(2..)? else {
            return None;
        };
        let &[0x89, 0x46, d @ 128..=254] = save.raw.as_slice() else { return None };
        let [0x26, 0x8a, operand @ ..] = bound.raw.as_slice() else { return None };
        let field = crate::far_record::disp(operand)?;
        if field <= 0 || operand[0] & 0x38 != 0 || clear.raw != [0x30, 0xe4]
            || lower.raw != [0x83, 0x7e, d, 1] || cmp.raw != [0x3b, 0x46, d]
            || [skip, exit].iter().any(|j| j.raw.first() != Some(&0x7c) || j.branch_target != Some(store.end()))
            || read.raw != [0x8a, 0x46, d] || store.raw != [0x26, 0x88, 5]
        {
            return None;
        }
        let func = self.row_target(call, owner, Some("Word"), 0, None)?;
        let local = self.scalar_local_text(i64::from(d as i8), &["integer"])?;
        let lines = vec![
            format!("  {local} := Integer({func});"),
            format!("  if {local} >= 1 then begin"),
            format!("    if Ord(PChar(@{})[{field}]) >= {local} then {} := Byte({local});", base.name, base.name),
            "  end;".into(),
        ];
        if lines.iter().any(|line| line.len() > STATEMENT_CAP) { return None; }
        let stop = self.straight_group(pos, 14)?;
        self.far_span(pos, stop)?;
        self.found.flats.insert(code[0].addr, (store.end(), lines));
        self.consumed.extend(pos..stop);
        Some(stop)
    }
}
