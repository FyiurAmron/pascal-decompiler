//! A captured byte sum adjusted by Ord(captured byte > DS byte).

use super::{matrix_call::ss, outer_string::row_stride};
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help;
use crate::s6::MInsn;

pub(super) struct OrdinalBound {
    pub store: String,
    pub save: i64,
    pub text: String,
    pub name: String,
    pub view: String,
}

impl Engine {
    // TPC saves the Boolean in CX before evaluating the two unsigned
    // summands. Only the Boolean's own JBE may enter the CBW join.
    fn outer_ordinal_sum(&self, code: &[MInsn], start: usize) -> Option<(String, String, String)> {
        let [test, cmp, zero, skip, inc, widen, cx, rhs, clear, dx, lhs, extend, add, tail @ ..] =
            code.get(start..)? else { return None };
        let &[0x3a, 6, lo, hi] = cmp.raw.as_slice() else { return None };
        if !self.ctx.g_plus || !self.has_link() || zero.raw != [0xb0, 0]
            || skip.raw != [0x76, 1] || skip.branch_target != Some(widen.addr)
            || inc.raw != [0x40] || widen.raw != [0x98] || cx.raw != [0x8b, 0xc8]
            || clear.raw != [0x30, 0xe4] || dx.raw != [0x8b, 0xd0] || extend.raw != clear.raw
            || add.raw != [3, 0xc2] || self.jumpers.get(&widen.addr)?.as_slice() != [skip.addr]
            || code.iter().any(|i| (i.reloc && i.far_call.is_none()) || self.ctx.unlifted_sites.contains(&i.addr))
            || code.windows(2).any(|p| p[0].end() != p[1].addr
                || (p[1].addr != widen.addr && self.label_addrs.contains(&p[1].addr)))
        {
            return None;
        }
        let adjust = match tail {
            [sum] if sum.raw == [3, 0xc1] => "",
            [dec, sum, ..] if dec.raw == [0x48] && sum.raw == [3, 0xc1] => " - 1",
            _ => return None,
        };
        let byte = |ins: &MInsn| {
            let (name, kind) = self.outer_local(ss(ins, 0x8a, 0x45)?)?;
            (kind == "byte").then_some(name)
        };
        let base = i64::from(u16::from_le_bytes([lo, hi]));
        let (limit, name, view) = self.byte_lookup_view(base, 1, "0")?;
        if self.ctx.index_views.get(&name).is_some_and(|old| old != &view) { return None; }
        let text = format!("{} + {}{adjust} + Ord({} > {limit})", byte(lhs)?, byte(rhs)?, byte(test)?);
        Some((text, name, view))
    }

    // The static link is shared with the preceding immediate store. Defer
    // both the store and the view until the ordinary loop checks succeed.
    pub(super) fn outer_ordinal_bound(&self, pos: i64) -> Option<OrdinalBound> {
        let at = usize::try_from(pos).ok()?;
        let code = self.insns.get(at..at + 16)?;
        if code[0].raw != [0x8b, 0x7e, 4] { return None; }
        let [0x36, 0xc6, 0x45 | 0x85, disp @ .., value] = code[1].raw.as_slice() else { return None };
        let (target, kind) = self.outer_local(crate::frame_layout::displacement(disp)?)?;
        let store = format!("  {target} := {value};");
        let save = pos + 16;
        if kind != "byte" || store.len() > STATEMENT_CAP
            || !matches!(self.insns.get(at + 19)?.raw.as_slice(), [0x72 | 0x77, _])
            || self.frame_disp(save, 0x88, 0)? != self.ctx.sub_sp
        {
            return None;
        }
        let (text, name, view) = self.outer_ordinal_sum(code, 2)?;
        Some(OrdinalBound { store, save, text, name, view })
    }

    pub(super) fn outer_ordinal_literal(&mut self, pos: i64) -> Option<i64> {
        let at = usize::try_from(pos).ok()?;
        let code = self.insns.get(at..at + 26)?;
        if code[0].raw.first() != Some(&0xbf) || code[3].raw != [0x8b, 0x7e, 4]
            || code[20].raw != [3, 0xf8] || code[22].raw != [0x16] || code[23].raw != [0x57]
            || !self.is_helper(&code[25], "str_insert")
        {
            return None;
        }
        let ("lit", id, _) = self.fixed_string_arm(pos)? else { return None };
        let literal = s1b_help::pas_string_literal(self.ctx.record_text.get(&id)?);
        let stride = row_stride(&code[19])?;
        if s1b_help::push_immediate(&code[24])? != stride - 1 { return None; }
        let &[0x81, 0xc7, lo, hi] = code[21].raw.as_slice() else { return None };
        let folded = -i64::from(i16::from_le_bytes([lo, hi]));
        if folded <= 128 { return None; }
        let (index, name, view) = self.outer_ordinal_sum(code, 4)?;
        let mut views = vec![(name, view)];
        let rows = self.outer_string_view(folded, stride, &mut views)?;
        let line = format!("  {rows}[{index}] := {literal};");
        let stop = self.take_rtl(pos, code[25].end() - code[0].addr)?;
        if line.len() > STATEMENT_CAP || !self.note_literal(id) { return None; }
        self.ctx.index_views.extend(views);
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}
