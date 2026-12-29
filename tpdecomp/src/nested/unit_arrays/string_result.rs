//! Assignments to hidden string results and var string parameters.
//! TPC pushes the result type's capacity, even for a shorter source.

use super::{Engine, Layout, LinkedProcedureBody, SpanCtx};
use crate::s1b_help::{imul_immediate, own_name, push_immediate, ImulSource};
use crate::s6::MInsn;
use std::collections::{BTreeMap, HashMap, HashSet};

const LINK: [u8; 3] = [0x8b, 0x7e, 4];

fn result_offset(code: &[MInsn]) -> Option<i64> {
    if let &[0xc4, 0x7e, offset @ 4..=127] = code.first()?.raw.as_slice() {
        return (offset % 2 == 0).then_some(i64::from(offset));
    }
    let [link, les, ..] = code else { return None };
    let &[0x36, 0xc4, 0x7d, offset @ 4..=127] = les.raw.as_slice() else { return None };
    (link.raw == LINK && offset % 2 == 0).then_some(i64::from(offset))
}

fn copy_target(code: &[MInsn], ctx: &SpanCtx) -> Option<(i64, i64)> {
    let [addr @ .., es, di, limit, call] = code else { return None };
    let cap = push_immediate(limit)?;
    if es.raw != [6] || di.raw != [0x57] || !ctx.system_call(call, "str_insert")
        || addr.len() != 1 + usize::from(addr.first()?.raw == LINK)
        || code[..code.len() - 1].iter().any(|i| i.reloc) || code.windows(2).any(|p| p[0].end() != p[1].addr)
    { return None }
    Some((result_offset(addr)?, cap))
}

fn direct_target(code: &[MInsn], ctx: &SpanCtx) -> Option<(i64, i64)> {
    let [_, _, _, limit, call] = code else { return None };
    let ("ptr", offset, _) = crate::m1::str_chain_arm(code, 0)? else { return None };
    if !ctx.system_call(call, "str_insert") || code.windows(2).any(|p| p[0].end() != p[1].addr) {
        return None;
    }
    Some((offset, crate::s1a::gplus_push_constant(limit)?))
}

fn local_source(code: &[MInsn]) -> Option<i64> {
    let (depth, _) = crate::m1::lea_str_arm(code, 0)?;
    ((depth <= 128) == (code[0].raw.len() == 3)
        && code.get(..4)?.windows(2).all(|p| p[0].end() == p[1].addr)).then_some(depth)
}

fn row_depth(prefix: &[MInsn], cap: i64) -> Option<i64> {
    let [_, _, save, _, _, add, dec, mul, lea, ss, di] = prefix else { return None };
    let (7, ImulSource::Register(0), stride @ 7..=255) = imul_immediate(mul)? else { return None };
    let &[0x8d, 0xbb, lo, hi] = lea.raw.as_slice() else { return None };
    let folded = -i64::from(i16::from_le_bytes([lo, hi]));
    (stride == cap + 1 && !(stride as u64).is_power_of_two() && folded > 128
        && save.raw == [0x8b, 0xd0] && add.raw == [3, 0xc2] && dec.raw == [0x48]
        && ss.raw == [0x16] && di.raw == [0x57]).then_some(folded)
}

impl Layout {
    // A caller's destination does not determine the result capacity.
    // Refine only known string destinations and reuse a declared type.
    pub(crate) fn result_capacities(&self, bodies: &[LinkedProcedureBody], ctx: &mut SpanCtx,
        aliases: &BTreeMap<i64, String>)
    {
        if ctx.compose || !ctx.g_plus || aliases.is_empty() { return }
        let mut limits = HashMap::<(i64, i64), HashSet<i64>>::new();
        let mut candidates = HashMap::<(i64, i64), Vec<i64>>::new();
        let hidden_offset = |owner: i64| {
            let slot = ctx.params.get(&owner)?.first()?;
            (slot.is_result && !slot.is_var && !slot.is_link && slot.size == 4 && slot.typename == "string"
                && ctx.results.get(&owner)?.as_str() == "string").then_some(slot.offset)
        };
        for body in bodies {
            for (at, ins) in body.instructions.iter().enumerate() {
                let (owner, count) = if ins.raw == LINK {
                    let Some(&parent) = ctx.nested_owners.get(&body.start) else { continue };
                    (parent, 6)
                } else if ins.raw.starts_with(&[0xc4, 0x7e]) {
                    (body.start, 5)
                } else { continue };
                let Some(code) = body.instructions.get(at..at + count) else { continue };
                let Some((offset, cap)) = copy_target(code, ctx) else { continue };
                let result = hidden_offset(owner) == Some(offset);
                if !result && !ctx.params.get(&owner).is_some_and(|slots| slots.iter().any(|slot| {
                    slot.offset == offset && slot.is_var && !slot.is_link && !slot.is_result
                        && slot.size == 4 && slot.typename == "string"
                })) { continue }
                let target = (owner, offset);
                limits.entry(target).or_default().insert(cap);
                if count == 5 && at >= 3 && local_source(&body.instructions[at - 3..=at]).is_some() {
                    candidates.entry(target).or_default();
                }
                if result && at >= 11 && row_depth(&body.instructions[at - 11..at], cap).is_some_and(|folded| {
                    self.strings.get(&body.start).is_some_and(|rows| rows.confirms(folded, cap + 1))
                }) {
                    candidates.entry(target).or_default().push(body.start);
                }
            }
        }
        for ((owner, offset), children) in candidates {
            let Some(caps) = limits.get(&(owner, offset)).filter(|s| s.len() == 1) else { continue };
            let Some(&cap @ 1..=254) = caps.iter().next() else { continue };
            if !aliases.contains_key(&cap) { continue }
            let Some(slot) = ctx.params.get_mut(&owner).and_then(|v| v.iter_mut().find(|s| s.offset == offset))
                else { continue };
            if slot.capacity.is_some_and(|prior| prior != cap) { continue }
            slot.capacity = Some(cap);
            // Make the same complete-pad evidence available during conversion
            // and after repartition, before the usual owner declaration pass.
            for child in children {
                ctx.result_rows.insert(child, self.strings[&child].clone());
            }
        }
    }
}

impl Engine {
    pub(crate) fn local_string_result(&mut self, pos: i64) -> Option<i64> {
        if self.ctx.compose || self.insns.get(pos as usize)?.raw.first() != Some(&0x8d) { return None }
        let code = self.insns.get(pos as usize..pos as usize + 8)?;
        let depth = local_source(code)?;
        let (offset, cap) = direct_target(&code[3..], &self.ctx)?;
        let slot = self.ctx.slots.iter().find(|s| s.offset == offset)?;
        if slot.capacity != Some(cap) || slot.typename != "string"
            || slot.is_link || slot.size != 4
            || code[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
        { return None }
        let name = if slot.is_result && !slot.is_var {
            self.unit_result_name(pos, "string")?
        } else {
            crate::s1b_help::far_string_param(&self.ctx, offset, true)?
        };
        let (_, source) = self.frame_string(depth)?;
        let stop = self.straight_group(pos, code.len())?;
        if self.take_rtl(pos, code[7].end() - code[0].addr)? != stop { return None }
        self.commit_line(pos, stop, format!("  {name} := {source};"))
    }

    pub(crate) fn row_string_result(&mut self, pos: i64) -> Option<i64> {
        if self.ctx.result_rows.is_empty() { return None }
        let code = self.insns.get(pos as usize..)?;
        let prefix = match code.first()?.raw.first()? {
            0x8a => 11,
            0xbf => 3,
            0x8b | 0xc4 => 0,
            _ => return None,
        };
        let child = self.own_start()?;
        if !self.ctx.result_rows.contains_key(&child) { return None }
        let linked = code.get(prefix)?.raw == LINK;
        let owner = if linked {
            if !self.has_link() { return None }
            *self.ctx.nested_owners.get(&child)?
        } else { child };
        let slot = self.ctx.params.get(&owner)?.first()?;
        if !slot.is_result || slot.typename != "string" || slot.capacity.is_none() { return None }
        let name = own_name(&self.ctx, owner);
        let target = prefix + 1 + usize::from(linked);
        if result_offset(&code[prefix..])? != slot.offset { return None }
        let mut literal = None;
        let (count, value) = if prefix == 0 {
            if code.get(target)?.raw != [0x26, 0xc6, 5, 0] {
                return None;
            }
            (target + 1, "''".to_owned())
        } else {
            let code = code.get(..target + 4)?;
            let (_, cap) = copy_target(&code[prefix..], &self.ctx)?;
            if slot.capacity != Some(cap) { return None }
            let value = if prefix == 3 {
                let (id, value, next) = self.cs_literal_arg(pos, Some(cap))?;
                if next != pos + 3 || self.ctx.record_text.get(&id)?.is_empty() { return None }
                literal = Some(id);
                value
            } else {
                self.result_row_value(code, cap)?
            };
            (code.len(), value)
        };
        let span = code.get(..count)?;
        if span.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
            || span.iter().any(|i| i.reloc && i.far_call.is_none())
        { return None }
        let stop = self.straight_group(pos, count)?;
        if prefix != 0 && self.take_rtl(pos, span.last()?.end() - span[0].addr)? != stop { return None }
        self.commit_line(pos, stop, format!("  {name} := {value};"))?;
        if let Some(id) = literal { self.note_literal(id); }
        Some(stop)
    }

    fn result_row_value(&self, code: &[MInsn], cap: i64) -> Option<String> {
        let folded = row_depth(&code[..11], cap)?;
        let stride = cap + 1;
        let (array, kind) = self.ctx.frame_locals.get(&(folded - stride))?;
        if kind != &format!("array:{folded}:{stride}:1") { return None }
        let index = |at: usize| {
            let ("frame", d) = crate::s1a::byte_load(&code[at])? else { return None };
            if d >= 0 || (d >= -128) != (code[at].raw.len() == 3)
                || code[at + 1].raw != [0x30, 0xe4] { return None }
            self.scalar_local_text(d, &["byte"])
        };
        let (right, left) = (index(0)?, index(3)?);
        Some(format!("{array}[{left} + {right} - 1]"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HelperMirror, ParamSlotMirror};

    fn direct(conflict: bool, var_output: bool) -> Engine {
        // A wide frame displacement; the local and result have different bounds.
        let mut bytes = b"\x8d\xbe\x70\xff\x16\x57\xc4\x7e\x06\x06\x57\x6a\x0c\x9a\x01\x00\x02\x00".to_vec();
        if conflict {
            bytes.extend_from_slice(b"\x8d\x7e\xf0\x16\x57\xc4\x7e\x06\x06\x57\x6a\x09\x9a\x01\x00\x02\x00");
        }
        let instructions = crate::s6::disassemble_rs(&bytes, 0, &Default::default());
        let mut ctx = SpanCtx {
            g_plus: true, rtl_safe: true, spans: vec![0], body_end: bytes.len() as i64,
            system_seg: Some(2), sub_sp: 144, funct: Some("string".into()),
            ..Default::default()
        };
        ctx.helpers.insert(1, HelperMirror {
            name: "str_insert".into(), pops: 10, framed: false, note: String::new(),
        });
        ctx.params.insert(0, vec![ParamSlotMirror {
            offset: 6, size: 4, is_var: false, typename: "string".into(), capacity: None,
            is_link: false, is_result: true,
        }]);
        if var_output {
            ctx.funct = None;
            let slots = ctx.params.get_mut(&0).unwrap();
            slots[0].is_result = false;
            slots[0].is_var = true;
            slots.insert(0, ParamSlotMirror {
                offset: 10, size: 4, is_var: false, typename: "string".into(), capacity: None,
                is_link: false, is_result: false,
            });
        } else {
            ctx.results.insert(0, "string".into());
        }
        ctx.frame_locals.insert(144, ("Text".into(), "string".into()));
        ctx.frame_caps.insert(144, 9);
        let body = LinkedProcedureBody {
            start: 0, end: ctx.body_end, body_start: 0, body_end: ctx.body_end, instructions,
            sub_sp: 144, return_bytes: if var_output { 8 } else { 4 }, far: true, stack_check: false,
            needs_recovery: true, special: None,
        };
        Layout::default().result_capacities(std::slice::from_ref(&body), &mut ctx, &[(12, "Short".into())].into());
        ctx.slots = ctx.params[&0].clone();
        Engine::new(body.instructions, ctx, false)
    }

    #[test]
    fn local_copy_uses_the_hidden_destination_bound() {
        let mut e = direct(false, false);
        assert_eq!(e.ctx.slots[0].capacity, Some(12));
        assert_eq!(e.local_string_result(0), Some(8));
        assert_eq!(e.found.flats[&0].1, ["  P0000 := Text;"]);
        let mut e = direct(true, false);
        assert_eq!(e.ctx.slots[0].capacity, None);
        assert_eq!(e.local_string_result(0), None);
        let mut e = direct(false, false);
        e.label_addrs.insert(e.insns[3].addr);
        assert_eq!(e.local_string_result(0), None);
        assert!(e.consumed.is_empty());
    }

    #[test]
    fn local_copy_refines_only_the_destination_var_string() {
        let mut e = direct(false, true);
        assert_eq!(e.ctx.slots[0].capacity, None);
        assert_eq!(e.ctx.slots[1].capacity, Some(12));
        assert_eq!(crate::unit_text::parameter_declarations(&e.ctx.slots, false, &[(12, "Short".into())].into()),
            "(A0: string; var A1: Short)");
        assert_eq!(e.local_string_result(0), Some(8));
        assert_eq!(e.found.flats[&0].1, ["  A1 := Text;"]);
        let mut e = direct(true, true);
        assert_eq!(e.ctx.slots[1].capacity, None);
        assert_eq!(e.local_string_result(0), None);
        assert!(e.consumed.is_empty());
    }

    fn example(linked: bool, conflict: bool) -> Engine {
        // Rows: array[1..16] of string[8]; F := Rows[Top + Row - 1].
        let mut bytes = b"\x8a\x86\x6d\xff\x30\xe4\x8b\xd0\x8a\x86\x6e\xff\x30\xe4\x03\xc2\
            \x48\x6b\xf8\x09\x8d\xbb\x67\xff\x16\x57".to_vec();
        let target: &[u8] = if linked { b"\x8b\x7e\x04\x36\xc4\x7d\x06" } else { b"\xc4\x7e\x06" };
        bytes.extend_from_slice(target);
        bytes.extend_from_slice(b"\x06\x57\x6a\x08\x9a\x01\x00\x02\x00");
        bytes.extend_from_slice(target);
        bytes.extend_from_slice(b"\x26\xc6\x05\x00");
        if !linked {
            bytes.extend_from_slice(b"\xbf\x60\x00\x0e\x57\xc4\x7e\x06\x06\x57\x6a\x08\x9a\x01\x00\x02\x00");
        }
        if conflict {
            bytes.extend_from_slice(target);
            bytes.extend_from_slice(b"\x06\x57\x6a\x09\x9a\x01\x00\x02\x00");
        }
        let instructions = crate::s6::disassemble_rs(&bytes, 0, &Default::default());
        let mut ctx = SpanCtx {
            g_plus: true, rtl_safe: true, spans: vec![0, 100], body_end: bytes.len() as i64,
            system_seg: Some(2), sub_sp: 148,
            ..Default::default()
        };
        ctx.helpers.insert(1, HelperMirror {
            name: "str_insert".into(), pops: 10, framed: false, note: String::new(),
        });
        let owner = if linked { 100 } else { 0 };
        if linked {
            ctx.nested_owners.insert(0, owner);
            ctx.slots.push(ParamSlotMirror {
                offset: 4, size: 2, is_var: false, typename: "Word".into(), capacity: None,
                is_link: true, is_result: false,
            });
        }
        ctx.params.insert(owner, vec![ParamSlotMirror {
            offset: 6, size: 4, is_var: false, typename: "string".into(), capacity: None,
            is_link: false, is_result: true,
        }]);
        ctx.results.insert(owner, "string".into());
        let body = LinkedProcedureBody {
            start: 0, end: 100, body_start: 0, body_end: ctx.body_end, instructions,
            sub_sp: 148, return_bytes: 2, far: false, stack_check: false,
            needs_recovery: true, special: None,
        };
        let mut layout = Layout::default();
        let evidence = layout.strings.entry(0).or_default();
        evidence.local_io(153, 9, true);
        evidence.local_io(153, 9, false);
        layout.result_capacities(std::slice::from_ref(&body), &mut ctx, &[(8, "Short".into())].into());
        if !linked { ctx.slots = ctx.params[&owner].clone(); }
        let mut declarations = vec![
            ("Pad1".into(), "array[0..143] of Byte".into(), 144),
            ("Pad2".into(), "Byte".into(), 1),
            ("L146".into(), "Byte".into(), 1),
            ("L147".into(), "Byte".into(), 1),
            ("Pad3".into(), "Byte".into(), 1),
        ];
        let mut locals = crate::nested::frame_of(&declarations);
        crate::s1b_rows::frame_readln::declare_rows(&body.instructions, &ctx, &mut declarations, &mut locals);
        ctx.frame_locals = locals;
        Engine::new(body.instructions, ctx, false)
    }

    #[test]
    fn bounded_result_uses_parent_name_and_source_order() {
        let mut e = example(true, false);
        assert_eq!(e.ctx.params[&100][0].capacity, Some(8));
        assert_eq!(e.row_string_result(0), Some(17));
        assert_eq!(e.found.flats[&0].1, ["  P0064 := L144[L146 + L147 - 1];"]);
        assert_eq!(e.row_string_result(17), Some(20));
        assert_eq!(e.found.flats[&e.insns[17].addr].1, ["  P0064 := '';"]);
    }

    #[test]
    fn direct_result_uses_current_name_and_recorded_literal() {
        let mut e = example(false, false);
        assert_eq!(e.ctx.params[&0][0].capacity, Some(8));
        assert_eq!(e.row_string_result(0), Some(16));
        assert_eq!(e.found.flats[&0].1, ["  P0000 := L144[L146 + L147 - 1];"]);
        assert_eq!(e.row_string_result(16), Some(18));
        assert_eq!(e.found.flats[&e.insns[16].addr].1, ["  P0000 := '';"]);
        assert_eq!(e.row_string_result(18), None);
        e.ctx.record_text.insert(96, b"next".to_vec());
        assert_eq!(e.row_string_result(18), Some(26));
        assert_eq!(e.found.flats[&e.insns[18].addr].1, ["  P0000 := 'next';"]);
        assert_eq!(e.found.order, [96]);
    }

    #[test]
    fn reject_conflicting_limits_or_an_interior_entry() {
        for linked in [false, true] {
            let mut e = example(linked, true);
            let owner = if linked { 100 } else { 0 };
            assert_eq!(e.ctx.params[&owner][0].capacity, None);
            assert_eq!(e.row_string_result(0), None);
        }
        let mut e = example(true, false);
        e.label_addrs.insert(e.insns[5].addr);
        assert_eq!(e.row_string_result(0), None);
        assert!(e.consumed.is_empty());
    }
}
