//! A string temporary between scalar arguments of a nested procedure.
//! The address left by str_copy and str_append belongs to the call.

use super::{Engine, Machine, Scalar, Slot, Step, STATEMENT_CAP};
use super::outer_triples::ss_offset;
use crate::{m1, s1b_help::{immediate_argument, push_immediate}};

impl Engine {
    pub fn linked_concat_call(&mut self, pos: i64) -> Option<i64> {
        push_immediate(self.insns.get(pos as usize)?)?;
        if !self.ctx.g_plus || !self.ctx.allow_temps || !self.has_link() {
            return None;
        }
        let mark = self.found.order.len();
        let result = self.compose_linked_concat(pos);
        if result.is_none() {
            self.found.order.truncate(mark);
        }
        result
    }

    fn compose_linked_concat(&mut self, pos: i64) -> Option<i64> {
        let mut at = pos;
        let mut m = Machine::default();
        self.concat_constants(&mut m, &mut at)?;
        // A byte widened to a word before the temporary.
        if matches!(self.insns.get(at as usize)?.raw.as_slice(), [0x8a, 0x46 | 0x86, ..]) {
            if self.insns.get(at as usize + 1)?.raw != [0x30, 0xe4]
                || self.insns.get(at as usize + 2)?.raw != [0x50]
            {
                return None;
            }
            self.concat_steps(&mut m, &mut at, 3)?;
        }
        let string = m.stack.len();
        let (depth, _) = m1::lea_str_arm(&self.insns, at)?;
        if depth < 256 || depth > self.ctx.sub_sp || self.ctx.sub_sp - depth > 1
            || self.ctx.frame_locals.keys().chain(self.ctx.param_temps.keys())
                .any(|base| (depth - 255..=depth).contains(base))
        {
            return None;
        }
        self.concat_steps(&mut m, &mut at, 3)?;
        let mut parts = 0;
        let mut literal = false;
        while let Some((kind, value, _)) = m1::str_chain_arm(&self.insns, at) {
            let helper = if parts == 0 { "str_copy" } else { "str_append" };
            if at + 3 >= self.insns.len() as i64 || !self.helper_named(at + 3, helper)
                || kind == "lit" && (literal || self.ctx.record_text.get(&value)?.len() > 255)
            {
                return None;
            }
            self.concat_steps(&mut m, &mut at, 4)?;
            literal = kind == "lit";
            parts += 1;
        }
        if parts < 2 {
            return None;
        }
        self.concat_constants(&mut m, &mut at)?;
        // Reload the parent's frame after the helpers. Only pushes through
        // that very DI may intervene before forwarding it to the callee.
        let load = self.insns.get(at as usize)?;
        if load.reloc || load.raw != [0x8b, 0x7e, 4] {
            return None;
        }
        at += 1;
        while let Some(high) = ss_offset(&self.insns.get(at as usize)?.raw, 0xff, 6) {
            let push = &self.insns[at as usize];
            if push.reloc {
                return None;
            }
            if let Some((name, kind)) = self.outer_local(high) {
                if !matches!(kind.as_str(), "word" | "integer") {
                    return None;
                }
                m.stack.push(Slot::Word(Scalar { text: name, kind }));
                at += 1;
            } else {
                let low = self.insns.get(at as usize + 1)?;
                let disp = ss_offset(&low.raw, 0xff, 6)?;
                let (name, kind) = self.outer_storage(disp)?;
                if low.reloc || high != disp + 2 || kind != "pointer" {
                    return None;
                }
                m.stack.push(Slot::Pointer(name));
                at += 2;
            }
        }
        let push = self.insns.get(at as usize)?;
        if push.reloc || push.raw != [0x57] {
            return None;
        }
        m.stack.push(Slot::Link);
        at += 1;
        let call = self.insns.get(at as usize)?;
        let target = call.branch_target?;
        let slots = self.ctx.params.get(&target)?;
        let link = slots.last()?;
        if call.reloc || !matches!(call.raw.as_slice(), [0xe8, _, _])
            || !self.span_set.contains(&target) || self.ctx.results.contains_key(&target)
            || self.ctx.declined_calls.contains_key(&target)
            || !self.ctx.nested_owners.is_empty()
                && self.ctx.nested_owners.get(&self.own_start()?)? != self.ctx.nested_owners.get(&target)?
            || !link.is_link || link.offset != 4 || link.size != 2
            || slots.len() != m.stack.len()
            || slots[string].typename != "string"
            || self.insns[pos as usize..=at as usize].windows(2).any(|p| p[0].end() != p[1].addr)
            || (pos..=at).any(|i| self.consumed.contains(&i)
                || self.ctx.unlifted_sites.contains(&self.insns[i as usize].addr)
                || i != pos && self.label_addrs.contains(&self.insns[i as usize].addr))
        {
            return None;
        }
        let mut offset = 4;
        for (i, slot) in slots.iter().enumerate().rev() {
            let size = if i == string || matches!(m.stack[i], Slot::Pointer(_)) { 4 } else { 2 };
            if slot.offset != offset || slot.size != size
                || slot.is_result || slot.is_var || slot.is_link != (i == slots.len() - 1)
            {
                return None;
            }
            if let Slot::Word(value) = &mut m.stack[i] {
                if value.kind == "number" {
                    // A G+ PUSH imm8 sign extends even for a Byte formal.
                    value.text = immediate_argument(value.text.parse().ok()?, slot)?;
                    value.kind = slot.typename.to_ascii_lowercase();
                } else if !matches!(slot.typename.as_str(), "Word" | "Integer") {
                    return None;
                }
            }
            offset += slot.size;
        }
        if self.ret_of.get(&target) != Some(&(offset - 4)) {
            return None;
        }
        let Step::Done(line) = self.compose_call(&mut m, at, target)? else { return None };
        if !m.stack.is_empty() || line.len() > STATEMENT_CAP {
            return None;
        }
        self.claim_temps(&m);
        self.consumed.extend(pos..=at);
        self.found.flats.insert(self.insns[pos as usize].addr, (self.insns[at as usize].end(), vec![line]));
        Some(at + 1)
    }

    fn concat_constants(&mut self, m: &mut Machine, at: &mut i64) -> Option<()> {
        while let Some(value) = push_immediate(self.insns.get(*at as usize)?) {
            m.stack.push(Slot::Word(Scalar { text: value.to_string(), kind: "number".into() }));
            *at += 1;
        }
        Some(())
    }

    fn concat_steps(&mut self, m: &mut Machine, at: &mut i64, count: i64) -> Option<()> {
        for _ in 0..count {
            let Step::More = self.compose_step(m, *at)? else { return None };
            *at += 1;
        }
        Some(())
    }
}
