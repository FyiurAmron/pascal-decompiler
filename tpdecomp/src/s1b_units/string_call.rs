//! A nested routine can fill its parent's string result, leaving no direct
//! LES in the parent. Recover the caller-owned slot from its two cleanups.
use super::{Engine, MInsn};
use crate::exe::{LinkedUnitBodies, LinkedUnitPlan};
use crate::model::ParamSlotMirror as Slot;
use crate::{m1, s1b_help};
use indexmap::IndexMap;

enum Destination {
    Global(i64, i64),
    Local(i64, i64),
}

struct Call {
    depth: i64,
    args: Vec<String>,
    destination: Option<Destination>,
    stop: usize,
}

fn parse(
    code: &[MInsn], start: usize, args: &[Slot], local: bool,
    copy: impl FnOnce((i64, i64)) -> bool,
) -> Option<Call> {
    let (depth, _) = m1::lea_str_arm(code, start as i64)?;
    if depth < 256 || depth % 2 != 0 || args.is_empty() {
        return None;
    }
    let mut values = Vec::new();
    let mut at = start + 3;
    for (i, slot) in args.iter().enumerate() {
        if slot.offset != 6 + 2 * (args.len() - 1 - i) as i64 {
            return None;
        }
        values.push(s1b_help::immediate_argument(s1b_help::push_immediate(code.get(at)?)?, slot)?);
        at += 1;
    }
    if local {
        let push = code.get(at)?;
        if push.reloc || push.raw != [0x0e] {
            return None;
        }
        at += 1;
    }
    let call = code.get(at)?;
    if local {
        if call.reloc || !matches!(call.raw.as_slice(), [0xe8, _, _]) {
            return None;
        }
    } else if !call.reloc || call.raw.first() != Some(&0x9a) || call.far_call.is_none() {
        return None;
    }
    at += 1;
    let next = code.get(at)?;
    let (destination, stop) = if !next.reloc && next.raw == [0x83, 0xc4, 4] {
        (None, at + 1)
    } else {
        let (arm, dest, length) = m1::str_chain_arm(code, at as i64)?;
        let cap = s1b_help::push_immediate(code.get(at + 3)?)?;
        let helper = code.get(at + 4)?;
        if !(1..=255).contains(&cap) || !helper.reloc || helper.raw.first() != Some(&0x9a)
            || !copy(helper.far_call?)
        {
            return None;
        }
        let destination = match arm {
            "mov" => Destination::Global(dest, cap),
            // The caller's bounded string must fit above the hidden
            // 256-byte result buffer, with the shortest BP displacement.
            "lea" if dest > cap && dest <= depth - 256 && length == 5 + i64::from(dest > 128) => {
                Destination::Local(dest, cap)
            }
            _ => return None,
        };
        (Some(destination), at + 5)
    };
    if code[start..stop].windows(2).any(|pair| pair[0].end() != pair[1].addr) {
        return None;
    }
    Some(Call { depth, args: values, destination, stop })
}

/// Require a discard and a bounded assignment in the program, corroborated
/// by an independent same-unit call. Never repurpose a link or a popped slot.
// MOV AL,[BP-d]; PUSH AX leaves AH unspecified. When every slot has
// that evidence and other calls use short immediates, an unread word
// slot can be spelled Byte without adding an AH clear in the caller.
fn byte_arguments(code: &[MInsn], sites: &[usize], count: usize) -> Option<()> {
    let mut locals = false;
    let mut constants = false;
    for &at in sites {
        let mut start = at;
        let mut immediate = 0;
        for _ in 0..count {
            start = start.checked_sub(1)?;
            let push = code.get(start)?;
            if crate::s1b_help::push_immediate(push).is_some_and(|v| i8::try_from(v).is_ok()) {
                immediate += 1;
            } else {
                if push.reloc || push.raw != [0x50] { return None; }
                start = start.checked_sub(1)?;
                let ("frame", d) = crate::s1a::byte_load(&code[start])? else { return None };
                if d >= 0 || (d >= -128) != (code[start].raw.len() == 3) { return None; }
            }
        }
        let inside = code[start].end()..code[at].end();
        if code[start..=at].windows(2).any(|p| p[0].end() != p[1].addr)
            || code.iter().any(|i| i.branch_target.is_some_and(|t| inside.contains(&t)))
        {
            return None;
        }
        locals |= immediate == 0;
        constants |= immediate == count;
    }
    (locals && constants).then_some(())
}

pub(crate) fn recover(
    paragraph: i64, plan: &LinkedUnitPlan, bodies: &LinkedUnitBodies, program: &[MInsn],
    variables: &IndexMap<i64, (String, String)>, slots: &mut IndexMap<i64, Vec<Slot>>,
) {
    let mut calls = std::collections::HashMap::<i64, Vec<usize>>::new();
    for (at, ins) in program.iter().enumerate() {
        if let Some((seg, target)) = ins.far_call {
            if seg == paragraph {
                calls.entry(target).or_default().push(at);
            }
        }
    }
    let copy = |(seg, off)| seg == plan.system
        && plan.helpers.get(&off).is_some_and(|shape| shape.name == "str_insert" && shape.pops == 10);
    for body in &bodies.procedures {
        let Some(sites) = calls.get(&body.start) else { continue };
        let Some(args) = slots.get_mut(&body.start) else { continue };
        if sites.len() < 2 || !body.far || body.special.is_some() || !plan.entries.contains_key(&body.start)
            || body.return_bytes != 2 * args.len() as i64
            || crate::exe::result_type(&body.instructions, args).is_some()
        {
            continue;
        }
        if args.len() >= 2 && args.iter().rev().enumerate().all(|(i, s)| {
            s.offset == 6 + 2 * i as i64 && s.size == 2 && s.typename == "Word"
                && !s.is_result && !s.is_link && !s.is_var
        }) && crate::param_recovery::access_inventory(&body.instructions).keys().all(|&d| d < 6)
            && !bodies.procedures.iter().any(|p| p.instructions.iter().any(|i| {
                i.branch_target == Some(body.start) || i.far_call == Some((paragraph, body.start))
            }))
            && byte_arguments(program, sites, args.len()).is_some()
        {
            for slot in args { slot.typename = "Byte".into(); }
            continue;
        }
        let check = |code: &[MInsn], at: usize, local: bool| {
            let start = at.checked_sub(3 + args.len() + usize::from(local))?;
            let call = parse(code, start, args, local, copy)?;
            let interior = code[start + 1].addr..code[call.stop - 1].end();
            if code.iter().any(|i| i.branch_target.is_some_and(|target| interior.contains(&target))) {
                return None;
            }
            match call.destination {
                Some(Destination::Global(dest, _)) if variables.get(&dest)?.1 != "string" => return None,
                // Signature inference has no local declaration evidence.
                Some(Destination::Local(..)) => return None,
                _ => {}
            }
            Some(call)
        };
        let mut assigned = false;
        let mut discarded = false;
        let valid = sites.iter().all(|&at| {
            let Some(call) = check(program, at, false) else { return false };
            assigned |= call.destination.is_some();
            discarded |= call.destination.is_none();
            true
        });
        if !valid || !assigned || !discarded {
            continue;
        }
        let mut local = false;
        let agrees = bodies.procedures.iter().all(|caller| {
            let code = &caller.instructions;
            code.iter().enumerate().all(|(at, ins)| {
                if ins.branch_target != Some(body.start) || ins.raw.first() != Some(&0xe8) {
                    return true;
                }
                local = true;
                check(code, at, true).is_some_and(|call| call.depth == caller.sub_sp)
            })
        });
        if agrees && local {
            args.insert(0, Slot {
                offset: 6 + body.return_bytes, size: 4, typename: "string".into(),
                is_result: true, is_var: false, is_link: false, capacity: None,
            });
        }
    }
}

impl Engine {
    // A sibling forwards [BP+4] after the explicit arguments. Its near
    // return pops the link and arguments, leaving the hidden result address
    // on the stack as the source for the bounded copy.
    fn linked_string_assignment(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?.get(..15)?;
        let child = code[8].raw == [0x55];
        let (target, _) = self.scalar_link_target(pos as usize + if child { 8 } else { 7 })?;
        if !self.ctx.rtl_safe || !self.ctx.system_call(&code[14], "str_insert")
            || !code[14].reloc || code[14].raw.first() != Some(&0x9a)
            || self.ctx.helpers.get(&code[14].far_call?.1)?.pops != 10
            || code.windows(2).any(|p| p[0].end() != p[1].addr)
            || code[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let caller = self.own_start()?;
        if target == caller || !self.span_set.contains(&target)
            || code[9].branch_target != Some(target)
            || self.ctx.results.get(&target)? != "string" || self.ret_of.get(&target) != Some(&8)
            || self.ctx.constructors.contains(&target)
        {
            return None;
        }
        let [result, text, scalar, link] = self.ctx.params.get(&target)?.as_slice() else { return None };
        if !result.is_result || result.is_var || result.is_link || result.typename != "string"
            || result.offset != 12 || result.size != 4
            || text.is_result || text.is_var || text.is_link || text.typename != "string"
            || text.offset != 8 || text.size != 4 || scalar.offset != 6
            || !link.is_link || link.is_result || link.is_var || link.offset != 4 || link.size != 2
        {
            return None;
        }
        let (offset, literal, _) = self.cs_literal_arg(pos + 3, text.capacity)?;
        let arg = if child {
            let &[0x8a, 0x46, disp @ 4..=127] = code[6].raw.as_slice() else { return None };
            if code[7].raw != [0x50] || scalar.is_var || scalar.is_link || scalar.is_result
                || scalar.size != 2 || scalar.typename != "Boolean" { return None }
            let (name, source) = s1b_help::value_param(&self.ctx, i64::from(disp))?;
            if source.size != 2 { return None }
            match source.typename.as_str() {
                "Boolean" => name,
                "Byte" => format!("Boolean({name})"),
                _ => return None,
            }
        } else {
            s1b_help::immediate_argument(s1b_help::push_immediate(&code[6])?, scalar)?
        };
        let (temp, _) = m1::lea_str_arm(code, 0)?;
        let (dest, _) = m1::lea_str_arm(code, 10)?;
        let cap = s1b_help::push_immediate(&code[13])?;
        if result.capacity.is_some_and(|n| n != 255 && n != cap) { return None }
        let (space, lhs) = self.frame_string(dest)?;
        if space != "local" || (dest <= 128) != (code[10].raw.len() == 3)
            || self.ctx.frame_caps.get(&dest) != Some(&cap)
            || !(1..=255).contains(&cap) || dest <= cap || dest + 256 > temp
            || temp != self.ctx.sub_sp || temp % 2 != 0 || self.ctx.param_temps.contains_key(&temp)
            || (!self.ctx.run_order.is_empty() && !self.ctx.run_order.contains(&offset))
        {
            return None;
        }
        let stop = self.straight_group(pos, code.len())?;
        let name = s1b_help::own_name(&self.ctx, target);
        self.commit_line(pos, stop, format!("  {lhs} := {name}({literal}, {arg});"))?;
        self.note_literal(offset);
        self.ctx.frame_ws[0] = self.ctx.frame_ws[0].max(1);
        self.ctx.chain_temps.push((temp, 1));
        Some(stop)
    }

    pub(super) fn string_function_call(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || !self.ctx.allow_temps || self.insn(pos)?.raw.first() != Some(&0x8d) {
            return None;
        }
        let start = pos as usize;
        let mut at = start + 3;
        if self.insns.get(at)?.raw.first() == Some(&0xbf) {
            return self.linked_string_assignment(pos);
        }
        while s1b_help::push_immediate(self.insns.get(at)?).is_some() {
            at += 1;
        }
        let key = self.insns.get(at)?.far_call;
        let (name, slots) = if let Some(key) = key {
            let (name, slots) = self.ctx.cross_strings.get(&key)?;
            (name.clone(), slots)
        } else {
            let target = self.insns.get(at + 1)?.branch_target?;
            if self.ctx.results.get(&target)?.as_str() != "string"
                || self.ret_of.get(&target) != Some(&(2 * (at - start - 3) as i64))
            {
                return None;
            }
            (s1b_help::own_name(&self.ctx, target), self.ctx.params.get(&target)?)
        };
        let (result, args) = slots.split_first()?;
        if !result.is_result || result.is_var || result.is_link || result.size != 4
            || result.typename != "string" || result.offset != 6 + 2 * args.len() as i64
            || args.len() != at - start - 3
        {
            return None;
        }
        let call = parse(&self.insns, start, args, key.is_none(), |(seg, off)| {
            self.ctx.rtl_safe && Some(seg) == self.ctx.system_seg
                && self.ctx.helpers.get(&off).is_some_and(|h| h.name == "str_insert" && h.pops == 10)
        })?;
        let stop = call.stop as i64;
        if call.depth != self.ctx.sub_sp || self.ctx.param_temps.contains_key(&call.depth)
            || self.insns[start + 1..call.stop].iter().any(|ins| self.label_addrs.contains(&ins.addr))
            || self.take(pos, self.insns[call.stop - 1].end() - self.insns[start].addr)? != stop
        {
            return None;
        }
        let lhs = match call.destination {
            Some(Destination::Global(dest, cap)) => {
                let entry = self.ctx.variables.get(&dest)?;
                if entry.1 != "string" || self.ctx.string_caps.get(&dest) != Some(&cap) {
                    return None;
                }
                format!("{} := ", s1b_help::var_text(&self.ctx, dest, entry))
            }
            Some(Destination::Local(dest, cap)) => {
                let (kind, name) = self.frame_string(dest)?;
                if kind != "local" || self.ctx.frame_caps.get(&dest) != Some(&cap) {
                    return None;
                }
                format!("{name} := ")
            }
            None => String::new(),
        };
        self.commit_line(pos, stop, format!("  {lhs}{name}({});", call.args.join(", ")))?;
        self.ctx.frame_ws[0] = self.ctx.frame_ws[0].max(1);
        self.ctx.chain_temps.push((call.depth, 1));
        if let Some(key) = key {
            self.found.crossed.insert(key);
        }
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exe::{LinkedCode, LinkedProcedureBody};
    use crate::s1b::SpanCtx;

    // TPC 7.0 {$G+}: F(True, False); S := F(False, False);
    // S: string[8]. Same-unit calls use PUSH CS + CALL NEAR.
    const DROP: &[u8] = b"\x8d\xbe\x00\xff\x16\x57\x6a\x01\x6a\x00\x9a\x00\x00\x10\x00\x83\xc4\x04";
    const STORE: &[u8] = b"\x8d\xbe\x00\xff\x16\x57\x6a\x00\x6a\x00\x9a\x00\x00\x10\x00\xbf\x50\x00\x1e\x57\x6a\x08\x9a\x20\x00\x30\x00";
    const LOCAL: &[u8] = b"\x8d\xbe\x00\xff\x16\x57\x6a\x00\x6a\x01\x0e\xe8\xf2\xff\xbf\x50\x00\x1e\x57\x6a\x08\x9a\x20\x00\x30\x00";

    fn decode(bytes: &[u8]) -> Vec<MInsn> {
        let relocs = bytes.iter().enumerate().filter(|(_, b)| **b == 0x9a)
            .map(|(i, _)| i as i64 + 3).collect();
        crate::s6::disassemble_rs(bytes, 0, &relocs)
    }

    fn infer(program: &[u8], local: &[u8], link: bool) -> Vec<Slot> {
        let plan = LinkedUnitPlan {
            code: LinkedCode { size: 128, spans: vec![], chunks: vec![] },
            init: None, startup: None, starts: vec![0, 64], entries: [(0, "F".into())].into(),
            records: vec![], constants: Default::default(), run_ranges: vec![], system: 0x30,
            helpers: [(0x20, crate::helpers::HelperShape {
                name: "str_insert".into(), pops: 10, framed: false, note: String::new(),
            })].into(),
            relocations: Default::default(), bare: Default::default(), profile: Default::default(), coprocessor: false,
        };
        let body = |start, instructions| LinkedProcedureBody {
            start, end: start + 64, body_start: start + 4, body_end: start + 60,
            instructions, sub_sp: 256, return_bytes: 4, far: true, stack_check: false,
            needs_recovery: true, special: None,
        };
        let bodies = LinkedUnitBodies { gplus: true, procedures: vec![body(0, vec![]), body(64, decode(local))] };
        let arg = |offset| Slot {
            offset, size: 2, typename: "Boolean".into(), is_var: false,
            capacity: None, is_link: link && offset == 6, is_result: false,
        };
        let mut slots = [(0, vec![arg(8), arg(6)])].into();
        recover(0x10, &plan, &bodies, &decode(program), &[(0x50, ("S".into(), "string".into()))].into(), &mut slots);
        slots.shift_remove(&0).unwrap()
    }

    #[test]
    fn require_both_cleanups_and_an_independent_caller() {
        let program = [DROP, STORE].concat();
        let slots = infer(&program, LOCAL, false);
        assert_eq!(crate::exe::result_type(&[], &slots), Some("string"));
        assert_eq!(slots[0].offset, 10);
        assert_eq!(infer(&program, &[], false).len(), 2);
        assert_eq!(infer(&[STORE, STORE].concat(), LOCAL, false).len(), 2);
        assert_eq!(infer(&program, LOCAL, true).len(), 2);
        assert_eq!(infer(&[&[0xeb, 4][..], DROP, STORE].concat(), LOCAL, false).len(), 2);
        let mut wrong = STORE.to_vec();
        wrong[25] ^= 1;
        assert_eq!(infer(&[program, wrong].concat(), LOCAL, false).len(), 2);
    }

    fn engine(bytes: &[u8]) -> Engine {
        let mut ctx = SpanCtx {
            g_plus: true, rtl_safe: true, allow_temps: true, sub_sp: 256,
            body_end: bytes.len() as i64, system_seg: Some(0x30), spans: vec![0], ..Default::default()
        };
        ctx.helpers.insert(0x20, crate::model::HelperMirror {
            name: "str_insert".into(), pops: 10, framed: false, note: String::new(),
        });
        ctx.variables.insert(0x50, ("S".into(), "string".into()));
        ctx.string_caps.insert(0x50, 8);
        let slots = infer(&[DROP, STORE].concat(), LOCAL, false);
        crate::main_text::bind_cross_call(&mut ctx, (0x10, 0), "U", "F", &slots, Some("string"));
        assert!(ctx.cross_bytes.is_empty() && ctx.cross_slots.is_empty());
        ctx.params.insert(0, slots);
        ctx.results.insert(0, "string".into());
        Engine::new(decode(bytes), ctx, false)
    }

    #[test]
    fn bounded_frame_destination_above_string_result() {
        for (dest, arm) in [(10i64, &b"\x8d\x7e\xf6"[..]), (144, &b"\x8d\xbe\x70\xff"[..])] {
            let depth = dest + 256;
            let mut bytes = [&LOCAL[..14], arm, b"\x16\x57", &LOCAL[19..]].concat();
            bytes[2..4].copy_from_slice(&(-(depth as i16)).to_le_bytes());
            let caller = || {
                let mut e = engine(&bytes);
                e.ctx.sub_sp = depth;
                e.ctx.frame_locals.insert(dest, ("Stem".into(), "string".into()));
                e.ctx.frame_caps.insert(dest, 8);
                e
            };
            let mut e = caller();
            assert_eq!(e.string_function_call(0), Some(e.insns.len() as i64));
            assert_eq!(e.found.flats[&0].1[0], "  Stem := P0000(False, True);");
            assert_eq!(e.ctx.chain_temps, [(depth, 1)]);
            for case in 0..3 {
                let mut e = caller();
                match case {
                    0 => e.ctx.frame_caps[&dest] = 9,
                    1 => { e.ctx.param_temps.insert(dest, "Arg".into()); }
                    _ => { e.ctx.frame_locals[&dest].1 = "word".into(); }
                }
                assert!(e.string_function_call(0).is_none());
                assert!(e.consumed.is_empty() && e.ctx.chain_temps.is_empty());
            }
            bytes[2..4].copy_from_slice(&(-256i16).to_le_bytes());
            assert!(parse(&decode(&bytes), 0, &e.ctx.params[&0][1..], true, |_| true).is_none());
        }
    }

    #[test]
    fn sibling_string_copy_requires_owner_and_bounded_local() {
        let example = || {
            let bytes = b"\x8d\xbe\xf6\xfe\x16\x57\xbf\x30\x00\x0e\x57\x6a\x00\
                \x8b\x7e\x04\x57\xe8\x2c\x00\x8d\x7e\xf6\x16\x57\x6a\x08\x9a\x20\x00\x30\x00";
            let mut ctx = SpanCtx {
                g_plus: true, rtl_safe: true, allow_temps: true, sub_sp: 266,
                body_end: bytes.len() as i64, system_seg: Some(0x30), spans: vec![0, 64, 128],
                nested_owners: [(0, 128), (64, 128)].into(), ..Default::default()
            };
            ctx.helpers.insert(0x20, crate::model::HelperMirror {
                name: "str_insert".into(), pops: 10, framed: false, note: String::new(),
            });
            let slot = |offset, size, ty: &str| Slot {
                offset, size, typename: ty.into(), is_var: false, is_link: offset == 4,
                is_result: offset == 12, capacity: (offset == 8).then_some(8),
            };
            ctx.slots.push(slot(4, 2, "Word"));
            ctx.params.insert(64, vec![slot(12, 4, "string"), slot(8, 4, "string"),
                slot(6, 2, "Boolean"), slot(4, 2, "Word")]);
            ctx.results.insert(64, "string".into());
            ctx.record_text.insert(48, b"abc".to_vec());
            ctx.frame_caps.insert(10, 8);
            ctx.frame_locals.insert(10, ("S".into(), "string".into()));
            Engine::new(decode(bytes), ctx, false)
        };
        let mut e = example();
        assert_eq!(e.string_function_call(0), Some(15));
        assert_eq!(e.found.flats[&0].1, ["  S := P0040('abc', False);"]);
        assert_eq!(e.found.order, [48]);
        assert_eq!(e.ctx.chain_temps, [(266, 1)]);
        for case in 0..5 {
            let mut e = example();
            match case {
                0 => { e.ctx.nested_owners.remove(&64); }
                1 => e.ctx.frame_caps[&10] = 7,
                2 => e.ctx.params[&64][1].capacity = Some(2),
                3 => { e.label_addrs.insert(e.insns[9].addr); }
                _ => e.ctx.sub_sp += 2,
            }
            assert_eq!(e.string_function_call(0), None);
            assert!(e.found.order.is_empty() && e.consumed.is_empty() && e.ctx.chain_temps.is_empty());
        }
    }

    #[test]
    fn caller_workspace_is_claimed_only_for_a_complete_call() {
        for (bytes, line) in [(DROP, "  U.F(True, False);"), (STORE, "  S := U.F(False, False);"),
            (LOCAL, "  S := P0000(False, True);")]
        {
            let mut e = engine(bytes);
            assert_eq!(e.string_function_call(0), Some(e.insns.len() as i64));
            assert_eq!(e.found.flats[&0].1[0], line);
            assert_eq!(e.ctx.chain_temps, [(256, 1)]);
            assert_eq!(e.found.crossed.contains(&(0x10, 0)), bytes != LOCAL);
        }
        for case in 0..4 {
            let mut e = engine(STORE);
            match case {
                0 => e.ctx.sub_sp += 2,
                1 => e.ctx.string_caps[&0x50] = 9,
                2 => { e.label_addrs.insert(10); }
                _ => e.ctx.allow_temps = false,
            }
            assert!(e.string_function_call(0).is_none());
            assert!(e.consumed.is_empty() && e.ctx.chain_temps.is_empty() && e.found.crossed.is_empty());
        }
    }
}
