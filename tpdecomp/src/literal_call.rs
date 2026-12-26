//! TPC {$G+} procedure calls with immediate or pointer component arguments.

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
        let mut args = Vec::new();
        loop {
            let ins = self.insns.get(tail as usize)?;
            if push_immediate(ins).is_some() {
                args.push(("immediate", 1, tail));
                tail += 1;
            } else if !ins.reloc && matches!(ins.raw.as_slice(), [0xc4, 0x3e, _, _]) {
                let push = self.insns.get(tail as usize + 1)?;
                let kind = match push.raw.as_slice() {
                    [0x06] if !push.reloc => "segment",
                    [0x57] if !push.reloc => "offset",
                    _ => return None,
                };
                args.push((kind, 1, tail));
                tail += 2;
            } else {
                break;
            }
        }
        if tail == pos || !matches!(self.insns[tail as usize].raw.first(), Some(0x0e | 0xe8 | 0x9a)) {
            return None;
        }
        // Let the usual scanner check the return size and consume PUSH CS
        // only as part of a near call to a far procedure.
        let paragraph = self.ctx.paragraph;
        let (target, rest, length) = crate::m1::call_with_args(
            &self.insns, &self.probe_ctx, tail, Some(paragraph), false, 2 * args.len() as i64,
        )?;
        let stop = self.take(tail, length)?;
        if !rest.is_empty() || (pos + 1..stop).any(|i| self.label_addrs.contains(&self.insns[i as usize].addr)) {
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
            || slots.len() != args.len()
            || slots.iter().any(|s| s.is_link || s.is_result || s.is_var || s.size != 2)
        {
            return None;
        }
        let prefix = self.insns[tail as usize].addr - self.insns[pos as usize].addr;
        Some((target, args, prefix + length))
    }

    pub(super) fn pointer_component(&self, ins: &MInsn, kind: &str, slot: &ParamSlotMirror) -> Option<String> {
        let &[0xc4, 0x3e, lo, hi] = ins.raw.as_slice() else { return None };
        if slot.typename != "Word" || slot.size != 2 || slot.is_var || slot.is_link || slot.is_result {
            return None;
        }
        let addr = i64::from(u16::from_le_bytes([lo, hi]));
        let entry = self.ctx.variables.get(&addr)?;
        let buffer = if entry.1 == "pointer" {
            format!("{}^", crate::s1b_help::var_text(&self.ctx, addr, entry))
        } else {
            self.heap_buffer(addr)?
        };
        let op = if kind == "segment" { "Seg" } else { "Ofs" };
        Some(format!("{op}({buffer})"))
    }
}

pub(super) fn argument(insn: &MInsn, slot: &ParamSlotMirror) -> Option<String> {
    crate::s1b_help::immediate_argument(push_immediate(insn)?, slot)
}
