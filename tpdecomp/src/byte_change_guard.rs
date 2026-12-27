//! A captured flag enables a pair of local/global change tests.
//! TPC branches into the long then arm on either mismatch. The two
//! near jumps skip that arm, including the updates of the saved bytes.

use super::{Engine, Scan};
use crate::s1b::STATEMENT_CAP;

impl Engine {
    fn changed_byte(&self, test: usize, update: usize) -> Option<(String, String)> {
        let [load, cmp, ..] = self.insns.get(test..)? else { return None };
        let [reload, store, ..] = self.insns.get(update..)? else { return None };
        let &[0x3a, 6, lo, hi] = cmp.raw.as_slice() else { return None };
        if reload.raw != [0xa0, lo, hi] || !matches!(load.raw.as_slice(), [0x8a, 0x46 | 0x86, ..])
            || store.raw.strip_prefix(&[0x88]) != Some(&load.raw[1..])
        {
            return None;
        }
        let cell = |at| Scan { engine: self, at, link: false }.cell(0x8a);
        let (saved, local) = cell(test)?;
        let (current, global) = cell(update)?;
        let (left, right) = match (local.as_str(), global.as_str()) {
            ("byte", "shortint") => (format!("ShortInt({saved})"), format!("Byte({current})")),
            ("byte", "byte") | ("shortint", "shortint") => (saved.clone(), current.clone()),
            _ => return None,
        };
        Some((format!("({left} <> {current})"), format!("  {saved} := {right};")))
    }

    pub(super) fn byte_change_guard(&mut self, pos: i64) -> Option<i64> {
        let start = pos as usize;
        let header = self.insns.get(start..start + 11)?;
        let [link, cmp, enabled, off, first, _, a, _, _, b, equal] = header else { return None };
        let [0x36, 0x80, operand @ .., 0] = cmp.raw.as_slice() else { return None };
        let join = equal.branch_target?;
        if !self.has_link() || operand.first()? & 0x38 != 0x38
            || enabled.raw != [0x75, 3] || enabled.branch_target? != first.addr
            || off.raw.first() != Some(&0xe9) || off.branch_target? != join
            || equal.raw.first() != Some(&0xe9) || join - equal.end() <= 127
            || [a, b].iter().any(|j| j.raw.first() != Some(&0x75) || j.branch_target != Some(equal.end()))
            || header.windows(2).any(|p| p[0].end() != p[1].addr)
        {
            return None;
        }
        let (flag, kind) = self.outer_local(crate::far_record::disp(operand)?)?;
        // Flag inference runs on emitted source. Preserve the nonzero
        // test while the owner's slot still has its ordinal type.
        let flag = match kind.as_str() {
            "boolean" => flag,
            "byte" | "shortint" => format!("({flag} <> 0)"),
            _ => return None,
        };
        if self.jumpers.get(&first.addr)?.as_slice() != [enabled.addr] {
            return None;
        }
        self.straight_group(pos, 4)?;
        self.straight_group(pos + 4, 7)?;
        let end = *self.by_addr.get(&join)?;
        let tail = end.checked_sub(4)?;
        if tail <= pos + 11 || self.straight_group(tail, 4)? != end
            || self.label_addrs.contains(&self.insns[tail as usize].addr)
        {
            return None;
        }
        let (x, save_x) = self.changed_byte(start + 4, tail as usize)?;
        let (y, save_y) = self.changed_byte(start + 7, tail as usize + 2)?;
        if save_x.len().max(save_y.len()) > STATEMENT_CAP { return None; }
        let text = format!("{flag} and ({x} or {y})");
        let got = ("frame".into(), 0, 0, false, 1, "je".into(), join, equal.end() - link.addr);
        let stop = self.commit_cond(Some(got), pos, Some(&text))?;
        self.commit_flat(tail, tail + 2, save_x);
        self.commit_flat(tail + 2, end, save_y);
        Some(stop)
    }
}
