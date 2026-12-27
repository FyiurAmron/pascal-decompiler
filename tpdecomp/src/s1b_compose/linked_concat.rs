//! String temporaries consumed by procedure calls or frame assignments.

use super::{Engine, Machine, Scalar, Slot, Step, STATEMENT_CAP};
use crate::{m1, s1b_help::{immediate_argument, push_immediate}};

impl Engine {
    pub fn linked_concat_call(&mut self, pos: i64) -> Option<i64> {
        let opcode = *self.insns.get(pos as usize)?.raw.first()?;
        if !self.ctx.g_plus || !self.ctx.allow_temps {
            return None;
        }
        if matches!(opcode, 0x8d | 0x8b) && self.has_link() {
            if let Some(stop) = self.outer_concat_call(pos) {
                return Some(stop);
            }
        }
        let mark = self.found.order.len();
        let result = match opcode {
            0x8d if !self.ctx.compose && !self.ctx.main_body => self.unit_concat_store(pos)
                .or_else(|| self.local_char_append(pos)).or_else(|| self.child_concat_call(pos)),
            0xbf if !self.ctx.cross_slots.is_empty() => self.cross_concat(pos),
            0x68 | 0x6a | 0x69 | 0x6b | 0x8a | 0x8b
                if !self.ctx.nested_owners.is_empty() || self.has_link() => self.compose_linked_concat(pos),
            _ => return None,
        };
        if result.is_none() {
            self.found.order.truncate(mark);
        }
        result
    }

    // With only a string argument TPC pushes BP immediately after the
    // last append. No scalar argument is needed to identify the call.
    fn child_concat_call(&mut self, pos: i64) -> Option<i64> {
        let mut m = Machine::default();
        let link = self.concat_temp(&mut m, pos, "mov")?;
        if self.insns.get(link as usize)?.raw != [0x55] { return None }
        let (target, _) = self.scalar_link_target(link as usize)?;
        m.stack.push(Slot::Link);
        self.finish_linked_concat(pos, link + 1, target, 0, 1, m)
    }

    // TPC builds S + UpCase(Char(K)) in two consecutive string temporaries.
    // The shallow end may reuse a saved Word bound after its loop has exited.
    fn local_char_append(&mut self, pos: i64) -> Option<i64> {
        let (depth, _) = m1::lea_str_arm(&self.insns, pos)?;
        if depth != self.ctx.sub_sp || depth < 514 { return None }
        let code = self.insns.get(pos as usize..)?.get(..21)?;
        let (dest, _) = m1::lea_str_arm(code, 3)?;
        let key = self.frame_disp(pos + 10, 0x8a, 0)?;
        let base = depth - 512;
        if dest > base || key > base || self.ctx.frame_locals.get(&key)?.1 != "byte"
            || self.ctx.frame_locals.get(&dest)?.1 != "string"
            || m1::lea_str_arm(code, 7)?.0 != depth - 256
            || m1::lea_str_arm(code, 16)?.0 != dest
            || code[11].raw != [0x50] || code[13].raw != [0x50]
            || push_immediate(&code[19])? != *self.ctx.frame_caps.get(&dest)?
            || !self.helper_named(pos + 6, "str_copy") || !self.helper_named(pos + 12, "upcase")
            || !self.helper_named(pos + 14, "str_of_char") || !self.helper_named(pos + 15, "str_append")
            || !self.helper_named(pos + 20, "str_insert")
            || self.take_rtl(pos, code[20].end() - code[0].addr)? != pos + 21
            || self.ctx.param_temps.keys().any(|&d| d > base)
            || self.ctx.frame_locals.keys().any(|&d| d > base && !(d == base + 2
                && self.found.fors.values().any(|row| row.6 == Some(d) && row.2 <= code[0].addr
                    && crate::frame_layout::saved_bound_span(&self.insns, row.1, d) == 2)))
        {
            return None;
        }
        let mut machine = Machine::default();
        let mut at = pos;
        self.concat_steps(&mut machine, &mut at, 20)?;
        let Step::Done(line) = self.compose_step(&mut machine, at)? else { return None };
        self.commit_concat(pos, at, machine, line)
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
        at = self.concat_temp(&mut m, at, "mov")?;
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
        self.finish_linked_concat(pos, at, target, string, tail, m)
    }

    // The final LEA pushes the destination, not another addend. Let
    // str_insert check its clamp against the local or copied formal.
    fn unit_concat_store(&mut self, pos: i64) -> Option<i64> {
        let mut m = Machine::default();
        let mut at = self.concat_temp(&mut m, pos, "lea")?;
        m1::lea_str_arm(&self.insns, at)?;
        push_immediate(self.insns.get(at as usize + 3)?)?;
        let call = self.insns.get(at as usize + 4)?;
        if !self.helper_named(at + 4, "str_insert")
            || self.take_rtl(pos, call.end() - self.insns[pos as usize].addr)? != at + 5
        {
            return None;
        }
        self.concat_steps(&mut m, &mut at, 4)?;
        let Step::Done(line) = self.compose_step(&mut m, at)? else { return None };
        self.commit_concat(pos, at, m, line)
    }

    fn concat_temp(&mut self, m: &mut Machine, mut at: i64, tail_kind: &str) -> Option<i64> {
        let (depth, _) = m1::lea_str_arm(&self.insns, at)?;
        if depth < 256 || depth > self.ctx.sub_sp
            || self.ctx.sub_sp - depth > 1 && !(matches!(m.stack.first(), Some(Slot::Word(_)))
                && self.shares_append_temp(at + 3, depth))
            || self.ctx.frame_locals.keys().chain(self.ctx.param_temps.keys())
                .any(|base| (depth - 255..=depth).contains(base))
        {
            return None;
        }
        self.concat_steps(m, &mut at, 3)?;
        let mut parts = 0;
        let mut literal = false;
        while let Some((kind, value, _)) = m1::str_chain_arm(&self.insns, at) {
            let helper = if parts == 0 { "str_copy" } else { "str_append" };
            if at + 3 >= self.insns.len() as i64 { return None }
            if !self.helper_named(at + 3, helper) {
                if parts >= 2 && kind == tail_kind { break }
                return None;
            }
            if kind == "lit" && (literal || self.cs_literal_arg(at, None)?.0 != value
                    || !self.ctx.run_order.is_empty() && !self.ctx.run_order.contains(&value))
            {
                return None;
            }
            self.concat_steps(m, &mut at, 4)?;
            literal = kind == "lit";
            parts += 1;
        }
        (parts >= 2).then_some(at)
    }

    // The global string following the last append belongs to the next
    // formal. Only the helper call distinguishes it from another addend.
    fn cross_concat(&mut self, pos: i64) -> Option<i64> {
        let ("mov", _, _) = m1::str_chain_arm(&self.insns, pos)? else { return None };
        let mut m = Machine::default();
        let mut at = pos;
        self.concat_steps(&mut m, &mut at, 3)?;
        at = self.concat_temp(&mut m, at, "mov")?;
        while let Some(("mov", _, _)) = m1::str_chain_arm(&self.insns, at) {
            self.concat_steps(&mut m, &mut at, 3)?;
        }
        self.concat_constants(&mut m, &mut at)?;
        let call = self.insns.get(at as usize)?;
        let key = call.far_call?;
        if !call.reloc || call.raw.first() != Some(&0x9a) || Some(key.0) == self.ctx.system_seg
            || self.ctx.cross_results.contains_key(&key) || self.ctx.far_funcs.contains_key(&key)
            || self.take(pos, call.end() - self.insns[pos as usize].addr)? != at + 1
        {
            return None;
        }
        let slots = self.ctx.cross_slots.get(&key)?.clone();
        if slots.len() != m.stack.len() { return None }
        let mut offset = 6;
        let mut args = Vec::new();
        for slot in slots.iter().rev() {
            if slot.offset != offset || slot.is_var || slot.is_link || slot.is_result { return None }
            args.push(match m.stack.pop()? {
                Slot::Address(source) if slot.size == 4 && slot.typename == "string"
                    && slot.capacity.unwrap_or(255) == 255 => self.compose_text(&source)?,
                Slot::Word(value) if value.kind == "number" => immediate_argument(value.text.parse().ok()?, slot)?,
                _ => return None,
            });
            offset += slot.size;
        }
        if self.ctx.cross_bytes.get(&(key.0 << 16 | key.1)) != Some(&(offset - 6)) { return None }
        args.reverse();
        let line = format!("  {}({});", self.ctx.cross_names.get(&key)?, args.join(", "));
        self.commit_concat(pos, at, m, line)
    }

    fn finish_linked_concat(
        &mut self, pos: i64, at: i64, target: i64, string: usize, tail: usize, mut m: Machine,
    ) -> Option<i64> {
        let slots = self.ctx.params.get(&target)?;
        let link = slots.last()?;
        if !self.span_set.contains(&target) || self.ctx.results.contains_key(&target)
            || self.ctx.declined_calls.contains_key(&target)
            || !link.is_link || link.offset != 4 || link.size != 2
            || slots.len() != m.stack.len()
            || slots[string].typename != "string"
            || slots[string].capacity.unwrap_or(255) != 255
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
        self.commit_concat(pos, at, m, line)
    }

    fn commit_concat(&mut self, pos: i64, at: i64, m: Machine, line: String) -> Option<i64> {
        if !m.stack.is_empty() || line.len() > STATEMENT_CAP
            || self.insns[pos as usize..=at as usize].windows(2).any(|p| p[0].end() != p[1].addr)
            || (pos..=at).any(|i| {
                let ins = &self.insns[i as usize];
                ins.reloc && ins.far_call.is_none() || self.ctx.unlifted_sites.contains(&ins.addr)
                    || i != pos && (self.label_addrs.contains(&ins.addr) || self.jumpers.contains_key(&ins.addr))
            })
        {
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

#[cfg(test)]
#[test]
fn unit_concat_checks_the_destination_capacity_and_join() {
    use crate::model::{HelperMirror, ParamSlotMirror};
    use crate::s1b::SpanCtx;

    let code = b"\x8d\xbe\xf0\xfe\x16\x57\x8d\x7e\xf6\x16\x57\
        \x9a\x01\x00\x08\x00\xbf\x11\x00\x0e\x57\x9a\x02\x00\x08\x00\
        \x8d\x7e\xf6\x16\x57\x6a\x08\x9a\x03\x00\x08\x00";
    let mut ctx = SpanCtx {
        g_plus: true, allow_temps: true, rtl_safe: true, system_seg: Some(8),
        body_end: code.len() as i64, sub_sp: 272, ..Default::default()
    };
    ctx.slots.push(ParamSlotMirror {
        offset: 6, size: 4, typename: "string".into(), capacity: Some(7),
        is_var: false, is_link: false, is_result: false,
    });
    ctx.param_temps.insert(10, "A0".into());
    ctx.record_text.insert(17, b":".to_vec());
    for (off, name) in [(1, "str_copy"), (2, "str_append"), (3, "str_insert")] {
        ctx.helpers.insert(off, HelperMirror {
            name: name.into(), pops: 0, framed: false, note: String::new(),
        });
    }
    let mut e = Engine::new(crate::s6::disassemble_rs(code, 0, &[14, 24, 36].into()), ctx, true);
    assert_eq!(e.linked_concat_call(0), None);
    e.ctx.slots[0].capacity = Some(8);
    e.label_addrs.insert(26);
    assert_eq!(e.linked_concat_call(0), None);
    assert!(e.found.order.is_empty() && e.ctx.chain_temps.is_empty() && e.consumed.is_empty());
    e.label_addrs.remove(&26);
    assert_eq!(e.linked_concat_call(0), Some(16));
    assert_eq!(e.found.flats[&0].1, ["  A0 := A0 + ':';"]);
    assert_eq!(e.ctx.chain_temps, [(272, 1)]);
}

#[cfg(test)]
#[test]
fn uppercase_append_reuses_an_expired_length_bound() {
    use crate::model::HelperMirror;
    use crate::s1b::{RowVerdict, SpanCtx};

    let code = b"\x8a\x86\x00\xff\x30\xe4\x89\x86\xf0\xfe\xb8\x01\x00\x3b\x86\xf0\xfe\
        \x7f\x15\x89\x86\xfe\xfe\xeb\x04\xff\x86\xfe\xfe\x90\
        \x8b\x86\xfe\xfe\x3b\x86\xf0\xfe\x75\xf1\
        \x8d\xbe\xf2\xfc\x16\x57\x8d\xbe\xf4\xfe\x16\x57\x9a\x01\x00\x08\x00\
        \x8d\xbe\xf2\xfd\x16\x57\x8a\x86\xf2\xfe\x50\x9a\x02\x00\x08\x00\x50\
        \x9a\x03\x00\x08\x00\x9a\x04\x00\x08\x00\
        \x8d\xbe\xf4\xfe\x16\x57\x6a\x08\x9a\x05\x00\x08\x00";
    let mut ctx = SpanCtx {
        g_plus: true, allow_temps: true, allow_for: true, rtl_safe: true,
        system_seg: Some(8), body_end: code.len() as i64, sub_sp: 782, ..Default::default()
    };
    ctx.param_temps.insert(256, "A0".into());
    ctx.frame_caps.insert(268, 8);
    for (depth, name, kind) in [(258, "I", "word"), (268, "S", "string"),
        (270, "K", "byte"), (272, "Bound", "word")]
    {
        ctx.frame_locals.insert(depth, (name.into(), kind.into()));
    }
    for (off, name, pops) in [(1, "str_copy", 4), (2, "upcase", 2),
        (3, "str_of_char", 2), (4, "str_append", 4), (5, "str_insert", 10)]
    {
        ctx.helpers.insert(off, HelperMirror {
            name: name.into(), pops, framed: false, note: String::new(),
        });
    }
    let mut e = Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, false);
    assert_eq!(e.linked_concat_call(13), None);
    assert_eq!(e.attempt_for_local(0), RowVerdict::Commit(9));
    assert_eq!(e.found.fors[&0].3, "  for I := 1 to Length(A0) do");
    e.ctx.frame_caps.insert(268, 9);
    assert_eq!(e.linked_concat_call(13), None);
    assert!(e.ctx.chain_temps.is_empty());
    e.ctx.frame_caps.insert(268, 8);
    assert_eq!(e.linked_concat_call(13), Some(34));
    assert_eq!(e.found.flats[&40].1, ["  S := S + UpCase(Char(K));"]);
    assert_eq!(e.ctx.chain_temps, [(782, 2), (526, 2)]);
}

#[cfg(test)]
#[test]
fn cross_unit_concat_stops_before_next_string() {
    use crate::model::{HelperMirror, ParamSlotMirror};
    use crate::s1b::SpanCtx;

    let code = b"\xbf\x20\x00\x1e\x57\x8d\xbe\xf0\xfe\x16\x57\
        \x8d\x7e\xf8\x16\x57\x9a\x01\x00\x08\x00\
        \xbf\x11\x00\x0e\x57\x9a\x02\x00\x08\x00\
        \x8d\x7e\xf0\x16\x57\x9a\x02\x00\x08\x00\
        \xbf\x40\x00\x1e\x57\x6a\x07\x9a\x10\x00\x20\x00";
    let mut ctx = SpanCtx {
        g_plus: true, allow_temps: true, rtl_safe: true, system_seg: Some(8),
        body_end: code.len() as i64, sub_sp: 272, ..Default::default()
    };
    for (off, name) in [(1, "str_copy"), (2, "str_append")] {
        ctx.helpers.insert(off, HelperMirror {
            name: name.into(), pops: 4, framed: false, note: String::new(),
        });
    }
    ctx.record_text.insert(17, b":".to_vec());
    ctx.variables.insert(32, ("Prefix".into(), "string".into()));
    ctx.variables.insert(64, ("Suffix".into(), "string".into()));
    ctx.frame_locals.insert(8, ("Left".into(), "string".into()));
    ctx.frame_locals.insert(16, ("Right".into(), "string".into()));
    let key = (32, 16);
    ctx.cross_names.insert(key, "Display.Show".into());
    ctx.cross_bytes.insert(key.0 << 16 | key.1, 14);
    let slot = |offset, size, kind: &str| ParamSlotMirror {
        offset, size, typename: kind.into(), capacity: None,
        is_var: false, is_link: false, is_result: false,
    };
    ctx.cross_slots.insert(key, vec![
        slot(16, 4, "string"), slot(12, 4, "string"), slot(8, 4, "string"), slot(6, 2, "Byte"),
    ]);
    let mut e = Engine::new(crate::s6::disassemble_rs(code, 0, &[19, 29, 39, 51].into()), ctx, true);
    e.ctx.cross_slots[&key][1].is_var = true;
    assert_eq!(e.linked_concat_call(0), None);
    assert!(e.found.order.is_empty() && e.ctx.chain_temps.is_empty());
    e.ctx.cross_slots[&key][1].is_var = false;
    assert_eq!(e.linked_concat_call(0), Some(23));
    assert_eq!(e.found.flats[&0].1, ["  Display.Show(Prefix, Left + ':' + Right, Suffix, 7);"]);
    assert_eq!(e.ctx.chain_temps, [(272, 1)]);
}
