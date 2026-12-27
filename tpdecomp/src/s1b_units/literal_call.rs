//! G+ near calls with an unsigned byte expression followed by constants.
use super::{Engine, MInsn, s1a, s1b_help};
use crate::exe::{LinkedUnitBodies, LinkedUnitPlan};
use crate::model::ParamSlotMirror;
use crate::param_recovery::{join_real_slots, real_parameter_cells};
use indexmap::IndexMap;
use std::collections::{HashMap, HashSet};

fn zero_real(code: &[MInsn]) -> bool {
    matches!(code, [ax, bx, dx, ..] if ax.raw == [0x31, 0xc0] && bx.raw == [0x31, 0xdb]
        && dx.raw == [0x31, 0xd2] && s1a::push_acc(code, 3) && code[..6].iter().all(|i| !i.reloc))
}

fn zero_call(code: &[MInsn]) -> Option<(i64, i64)> {
    if !zero_real(code) { return None }
    let tail = &code[6..];
    let count = tail.iter().take_while(|ins| s1b_help::push_immediate(ins).is_some()).count();
    let call = tail.get(count)?;
    if call.reloc || !matches!(call.raw.as_slice(), [0xe8, _, _]) { return None }
    Some((call.branch_target?, 4 + 2 * count as i64))
}

// Under G+ three individual zero words would use PUSH imm8. Require
// independent evidence from the callee before changing its signature.
pub(crate) fn recover(
    plan: &LinkedUnitPlan, bodies: &LinkedUnitBodies, slots: &mut IndexMap<i64, Vec<ParamSlotMirror>>,
) {
    let mut zeros = HashSet::new();
    for caller in &bodies.procedures {
        let code = &caller.instructions;
        for (i, load) in code.iter().enumerate() {
            if load.raw == [0x31, 0xc0] {
                if let Some(site) = zero_call(&code[i..]) { zeros.insert(site); }
            }
        }
    }
    if zeros.is_empty() { return }
    let names: HashMap<_, _> = plan.helpers.iter().map(|(&off, h)| (off, h.name.clone())).collect();
    for body in &bodies.procedures {
        if body.far || !zeros.iter().any(|&(target, _)| target == body.start) { continue }
        let Some(params) = slots.get_mut(&body.start) else { continue };
        let mut cells = real_parameter_cells(&body.instructions, |ins| {
            ins.far_call.is_some_and(|(seg, off)| seg == plan.system && crate::helpers::takes_real(&names, off))
        });
        cells.retain(|&off| zeros.contains(&(body.start, off)) && [off, off + 2, off + 4].iter().all(|&d| {
            params.iter().any(|s| s.offset == d && s.size == 2 && s.typename == "Word")
        }));
        *params = join_real_slots(std::mem::take(params), &cells);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{s1b::SpanCtx, s6::disassemble_rs};

    fn example(tail: &[u8], types: &[&str]) -> Engine {
        let mut bytes = vec![0x8a, 0x46, 0xfd];
        bytes.extend_from_slice(tail);
        bytes.push(0xe8);
        bytes.extend((-256i16 - bytes.len() as i16 - 2).to_le_bytes());
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 256], body_start: 256, body_end: 256 + bytes.len() as i64,
            ..Default::default()
        };
        ctx.frame_locals.insert(3, ("I".into(), "byte".into()));
        let mut offset = 4;
        let mut slots = Vec::new();
        for &ty in types.iter().rev() {
            let size = if ty == "Real" { 6 } else { 2 };
            slots.push(ParamSlotMirror {
                offset, size, typename: ty.into(), is_var: false, is_link: false,
                is_result: false, capacity: None,
            });
            offset += size;
        }
        slots.reverse();
        ctx.params.insert(0, slots);
        Engine::new(disassemble_rs(&bytes, 256, &Default::default()), ctx, false)
    }

    #[test]
    fn real_zero_between_scalar_arguments() {
        let mut e = example(&[0x50, 0x6a, 1, 0x31, 0xc0, 0x31, 0xdb, 0x31, 0xd2,
            0x52, 0x53, 0x50, 0x6a, 0, 0x6a, 9], &["Byte", "Boolean", "Real", "Boolean", "Byte"]);
        assert_eq!(zero_call(&e.insns[3..]), Some((0, 8)));
        e.insns[6].raw[0] = 0x53;
        assert_eq!(zero_call(&e.insns[3..]), None);
        assert_eq!(e.byte_literal_call(0), None);
        e.insns[6].raw[0] = 0x52;
        e.ctx.params.get_mut(&0).unwrap()[2].is_var = true;
        assert_eq!(e.byte_literal_call(0), None);
        e.ctx.params.get_mut(&0).unwrap()[2].is_var = false;
        assert_eq!(e.byte_literal_call(0), Some(e.insns.len() as i64));
        assert_eq!(e.found.flats[&256].1, ["  P0000(I, True, 0.0, False, 9);"]);
    }

    #[test]
    fn biased_byte_requires_unsigned_extension() {
        let mut e = example(&[0x30, 0xe4, 5, 96, 0, 0x50, 0x6a, 0], &["Byte", "Byte"]);
        e.insns[1].raw = vec![0x98];
        assert_eq!(e.byte_literal_call(0), None);
        e.insns[1].raw = vec![0x30, 0xe4];
        assert_eq!(e.byte_literal_call(0), Some(e.insns.len() as i64));
        assert_eq!(e.found.flats[&256].1, ["  P0000(I + 96, 0);"]);
    }
}

impl Engine {
    pub(super) fn byte_literal_call(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let ("frame", d) = s1a::byte_load(code.first()?)? else { return None };
        if d >= 0 || (d >= -128) != (code[0].raw.len() == 3) { return None }
        let mut first = self.scalar_local_text(d, &["byte"])?;
        let mut at = 1;
        if code.get(at)?.raw == [0x30, 0xe4] {
            let &[5, lo, hi] = code.get(at + 1)?.raw.as_slice() else { return None };
            let bias = i16::from_le_bytes([lo, hi]);
            if bias < 3 { return None }
            first = format!("{first} + {bias}");
            at += 2;
        }
        if code.get(at)?.raw != [0x50] { return None }
        at += 1;
        let mut constants = Vec::new();
        let mut bytes = 2;
        while let Some(ins) = code.get(at) {
            if let Some(value) = s1b_help::push_immediate(ins) {
                constants.push(Some(value));
                bytes += 2;
                at += 1;
            } else if zero_real(&code[at..]) {
                constants.push(None);
                bytes += 6;
                at += 6;
            } else { break }
        }
        let call = code.get(at)?;
        let target = call.branch_target?;
        if constants.is_empty() || !matches!(call.raw.as_slice(), [0xe8, _, _])
            || !self.span_set.contains(&target) || self.ctx.results.contains_key(&target)
            || self.ctx.constructors.contains(&target) || self.ret_of.get(&target) != Some(&bytes)
        {
            return None;
        }
        let (head, rest) = self.ctx.params.get(&target)?.split_first()?;
        if head.size != 2 || head.offset != bytes + 2 || head.typename != "Byte"
            || head.is_link || head.is_result || head.is_var || rest.len() != constants.len()
        {
            return None;
        }
        let mut args = vec![first];
        let mut off = head.offset;
        for (slot, constant) in rest.iter().zip(constants) {
            off -= slot.size;
            if slot.offset != off || slot.is_link || slot.is_result || slot.is_var { return None }
            args.push(match constant {
                Some(n) => s1b_help::immediate_argument(n, slot)?,
                None if slot.size == 6 && slot.typename == "Real" => "0.0".into(),
                _ => return None,
            });
        }
        let name = s1b_help::own_name(&self.ctx, target);
        self.commit_line(pos, self.straight_group(pos, at + 1)?, format!("  {name}({});", args.join(", ")))
    }
}
