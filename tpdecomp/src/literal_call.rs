//! TPC {$G+} procedure calls with one immediate push per scalar formal.

use crate::model::ParamSlotMirror;
use crate::s1b::Engine;
use crate::s1b_help::push_immediate;
use crate::s6::MInsn;

impl Engine {
    pub(super) fn literal_call_args(
        &self,
        pos: i64,
    ) -> Option<(i64, Vec<(&'static str, i64, i64)>, i64)> {
        if !self.ctx.g_plus {
            return None;
        }
        let mut tail = pos;
        while push_immediate(self.insns.get(tail as usize)?).is_some() {
            tail += 1;
        }
        if tail == pos || !matches!(self.insns[tail as usize].raw.first(), Some(0x0e | 0xe8 | 0x9a)) {
            return None;
        }
        // Let the usual scanner check the return size and consume PUSH CS
        // only as part of a near call to a far procedure.
        let paragraph = self.ctx.paragraph;
        let (target, args, length) = crate::m1::call_with_args(
            &self.insns, &self.probe_ctx, tail, Some(paragraph), false, 2 * (tail - pos),
        )?;
        let stop = self.take(tail, length)?;
        if !args.is_empty() || (pos + 1..stop).any(|i| self.label_addrs.contains(&self.insns[i as usize].addr)) {
            return None;
        }
        let (key, slots) = if target >= 1 << 16 {
            let key = (target >> 16, target & 0xffff);
            (key, self.ctx.cross_slots.get(&key)?)
        } else {
            if self.ctx.results.contains_key(&target) {
                return None;
            }
            ((paragraph, target), self.ctx.params.get(&target)?)
        };
        if self.ctx.system_seg == Some(key.0)
            || self.ctx.cross_results.contains_key(&key)
            || self.ctx.far_funcs.contains_key(&key)
            || slots.len() != (tail - pos) as usize
            || slots.iter().any(|s| s.is_link || s.is_result || s.is_var || s.size != 2)
        {
            return None;
        }
        let args = (pos..tail).map(|i| ("immediate", 1, i)).collect();
        let prefix = self.insns[tail as usize].addr - self.insns[pos as usize].addr;
        Some((target, args, prefix + length))
    }
}

pub(super) fn argument(insn: &MInsn, slot: &ParamSlotMirror) -> Option<String> {
    crate::s1b_help::immediate_argument(push_immediate(insn)?, slot)
}
