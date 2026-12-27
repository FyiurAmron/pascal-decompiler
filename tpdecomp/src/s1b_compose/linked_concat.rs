//! A string temporary between scalar arguments of a nested procedure.
//! The address left by str_copy and str_append belongs to the call.

use super::{Engine, Machine, Scalar, Slot, Step, STATEMENT_CAP};
use crate::{m1, s1b_help::{immediate_argument, push_immediate}};

impl Engine {
    pub fn linked_concat_call(&mut self, pos: i64) -> Option<i64> {
        let first = self.insns.get(pos as usize)?;
        if !self.ctx.g_plus || !self.ctx.allow_temps
            || !matches!(first.raw.first(), Some(0x68 | 0x6a | 0x69 | 0x6b | 0x8a | 0x8b))
            || self.ctx.nested_owners.is_empty() && !self.has_link()
        {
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
        if self.insns[pos as usize].raw == [0x8b, 0x7e, 4] {
            let (text, next) = self.biased_parent_byte(pos as usize + 1)?;
            m.stack.push(Slot::Word(Scalar { text, kind: "integer".into() }));
            at = next as i64;
        }
        loop {
            self.concat_constants(&mut m, &mut at)?;
            let Some((text, next)) = self.pushed_coordinate(at as usize) else { break };
            // Preserve a plain byte widened for a Word formal.
            if next == at as usize + 3 && self.insns[at as usize + 1].raw == [0x30, 0xe4] {
                self.concat_steps(&mut m, &mut at, 3)?;
            } else {
                m.stack.push(Slot::Word(Scalar { text, kind: "integer".into() }));
                at = next as i64;
            }
        }
        let string = m.stack.len();
        if string == 0 { return None }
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
                || kind == "lit" && (literal || self.cs_literal_arg(at, None)?.0 != value
                    || !self.ctx.run_order.is_empty() && !self.ctx.run_order.contains(&value))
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
        let tail = m.stack.len();
        let mut values = Vec::new();
        let (target, end) = self.string_tail_link(at as usize, &mut values, true)?;
        for (text, kind) in values {
            if kind == "pointer" {
                m.stack.push(Slot::Pointer(text));
            } else {
                m.stack.push(Slot::Word(Scalar { text, kind }));
            }
        }
        m.stack.push(Slot::Link);
        at = self.take(pos, end - self.insns[pos as usize].addr)? - 1;
        let slots = self.ctx.params.get(&target)?;
        let link = slots.last()?;
        if !self.span_set.contains(&target) || self.ctx.results.contains_key(&target)
            || self.ctx.declined_calls.contains_key(&target)
            || !link.is_link || link.offset != 4 || link.size != 2
            || slots.len() != m.stack.len()
            || slots[string].typename != "string"
            || slots[string].capacity.unwrap_or(255) != 255
            || self.insns[pos as usize..=at as usize].windows(2).any(|p| p[0].end() != p[1].addr)
            || (pos..=at).any(|i| {
                let ins = &self.insns[i as usize];
                ins.reloc && ins.far_call.is_none() || self.ctx.unlifted_sites.contains(&ins.addr)
                    || i != pos && (self.label_addrs.contains(&ins.addr) || self.jumpers.contains_key(&ins.addr))
            })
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
                } else if i >= tail {
                    if !value.kind.eq_ignore_ascii_case(&slot.typename) { return None }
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
