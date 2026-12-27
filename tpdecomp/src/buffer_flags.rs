//! G+ stack buffer addresses followed by an optional selector and flags.

use crate::model::ParamSlotMirror;
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s6::MInsn;
use crate::{m1, s1b_help};
use indexmap::IndexMap;

// Comparing a byte with 1 alone can suggest Boolean. TPC folds Boolean(2)
// to True, so a larger immediate in a complete call contradicts that type.
fn selector<'a>(code: &[MInsn], slots: &'a mut [ParamSlotMirror]) -> Option<&'a mut ParamSlotMirror> {
    if slots.iter().any(|s| s.is_var || s.is_link || s.is_result)
        || slots.iter().skip(1).rev().enumerate().any(|(i, s)| {
            s.size != 2 || s.typename != "Boolean" || s.offset != 6 + 2 * i as i64
        })
    {
        return None;
    }
    let [pointer, mode, flags @ ..] = slots else { return None };
    if flags.is_empty() || pointer.typename != "Pointer" || pointer.size != 4
        || pointer.offset != mode.offset + 2
    {
        return None;
    }
    let start = code.len().checked_sub(3 + 1 + flags.len() + 1)?;
    let (depth, bytes) = m1::lea_str_arm(code, start as i64)?;
    let [value, rest @ .., cs] = &code[start + 3..] else { return None };
    if bytes != if depth <= 128 { 5 } else { 6 }
        || cs.reloc || cs.raw != [0x0e]
        || !matches!(s1b_help::push_immediate(value)?, 2..=127)
        || rest.iter().any(|i| !matches!(s1b_help::push_immediate(i), Some(0 | 1)))
    {
        return None;
    }
    Some(mode)
}

pub(crate) fn recover_selectors(
    bodies: &crate::exe::LinkedUnitBodies, slots: &mut IndexMap<i64, Vec<ParamSlotMirror>>,
) {
    for caller in &bodies.procedures {
        for (i, call) in caller.instructions.iter().enumerate() {
            if call.reloc || !matches!(call.raw.as_slice(), [0xe8, _, _]) { continue }
            let Some(target) = call.branch_target else { continue };
            let Some(params) = slots.get_mut(&target) else { continue };
            if let Some(mode) = selector(&caller.instructions[..i], params) {
                mode.typename = "Byte".into();
            }
        }
    }
}

// Only discard a Boolean result when a subsequent call overwrites AL.
// Literal string assignments can intervene before their runtime call.
fn discarded_boolean(mut code: &[MInsn]) -> bool {
    while let Some((ins, tail)) = code.split_first() {
        if ins.raw.first() == Some(&0x9a) && ins.reloc { return true }
        if matches!(m1::str_chain_arm(code, 0), Some(("lit" | "lea", _, _))) {
            code = &code[3..];
        } else if s1b_help::push_immediate(ins).is_some()
            || !ins.reloc && matches!(ins.raw.as_slice(), [0xc6, 0x46, _, 0] | [0xc6, 0x86, _, _, 0])
        {
            code = tail;
        } else {
            return false;
        }
    }
    false
}

impl Engine {
    pub(super) fn buffer_flag_call(&mut self, pos: i64) -> Option<i64> {
        let ctx = &self.ctx;
        if !ctx.g_plus {
            return None;
        }
        let mut tail = pos;
        let mut buffers = Vec::new();
        while let Some((depth, bytes)) = m1::lea_str_arm(&self.insns, tail) {
            if buffers.len() == 2 || bytes != if depth <= 128 { 5 } else { 6 } {
                return None;
            }
            buffers.push(("far", 2, tail));
            tail += 3;
        }
        if buffers.is_empty() {
            return None;
        }
        let mut flags = Vec::new();
        while let Some(value) = s1b_help::push_immediate(self.insns.get(tail as usize)?) {
            flags.push(value);
            tail += 1;
        }
        if flags.is_empty() {
            return None;
        }

        // Let the ordinary call scanner verify the entry and cleanup size.
        let pushed = (buffers.len() * 4 + flags.len() * 2) as i64;
        let (target, extra, len) = m1::call_with_args(
            &self.insns, &self.probe_ctx, tail, Some(ctx.paragraph), false, pushed,
        )?;
        let first = &self.insns[tail as usize];
        let stop = self.take(pos, first.addr - self.insns[pos as usize].addr + len)?;
        if !extra.is_empty() || self.insns[pos as usize + 1..stop as usize].iter()
            .any(|i| self.jumpers.contains_key(&i.addr) || self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let mut guard = None;
        let (key, slots, name) = if first.raw == [0x0e] && stop == tail + 2 {
            if ctx.constructors.contains(&target) {
                return None;
            }
            if let Some(kind) = ctx.results.get(&target) {
                if kind != "Boolean" { return None }
                let rest = &self.insns[stop as usize..];
                if !discarded_boolean(rest) {
                    let [test, skip, ..] = rest else { return None };
                    if test.raw != [8, 0xc0] || !matches!(skip.raw.as_slice(), [0x75, 1..=127])
                        || [test, skip].iter().any(|i| i.reloc || self.jumpers.contains_key(&i.addr)
                            || self.label_addrs.contains(&i.addr) || ctx.unlifted_sites.contains(&i.addr))
                    { return None }
                    guard = Some((skip.branch_target?, skip.end() - self.insns[pos as usize].addr));
                }
            }
            ((ctx.paragraph, target), ctx.params.get(&target)?, s1b_help::own_name(ctx, target))
        } else {
            let key = first.far_call?;
            if !first.reloc || key.0 == ctx.paragraph || target != (key.0 << 16 | key.1)
                || ctx.cross_results.contains_key(&key)
            {
                return None;
            }
            (key, ctx.cross_slots.get(&key)?, ctx.cross_names.get(&key)?.clone())
        };
        if Some(key.0) == ctx.system_seg || ctx.far_funcs.contains_key(&key)
            || !(key.0 == ctx.paragraph && target < ctx.body_start - 3)
                && !ctx.entries.get(&key.0)?.contains_key(&key.1)
            || slots.len() != buffers.len() + flags.len()
            || slots.iter().any(|s| s.is_link || s.is_result)
        {
            return None;
        }
        let (addresses, literals) = slots.split_at(buffers.len());
        if addresses.iter().any(|s| s.size != 4 || !(s.is_var || s.typename == "Pointer"))
            || literals.iter().enumerate().any(|(i, s)| {
                s.typename != "Boolean" && !(i == 0 && s.typename == "Byte" && literals.len() > 1)
            })
        {
            return None;
        }
        // The formal determines whether to spell @Local or pass a var
        // argument. Keep string capacity votes local until the row commits.
        let mut relax = Vec::new();
        let mut args = s1b_help::call_args_text(
            &self.insns, addresses, &buffers, &ctx.variables, &ctx.record_text, &ctx.prefix,
            &mut Vec::new(), &ctx.frame_locals, &ctx.slots, &ctx.table_layouts, &ctx.frame_caps,
            &ctx.string_caps, &mut relax,
        )?;
        for (value, slot) in flags.into_iter().zip(literals) {
            args.push(s1b_help::immediate_argument(value, slot)?);
        }
        let call = format!("{name}({})", args.join(", "));
        if let Some((end, len)) = guard {
            let got = ("frame".into(), 0, 0, false, 1, "jne".into(), end, len);
            let after = self.commit_cond_scoped(Some(got), pos, Some(&format!("not {call}")), true, false)?;
            self.ctx.vrelax.extend(relax);
            return Some(after);
        }
        let line = format!("  {call};");
        if line.len() > STATEMENT_CAP {
            return None;
        }
        if key.0 != ctx.paragraph {
            self.found.crossed.insert(key);
        }
        self.ctx.vrelax.extend(relax);
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s1b::{RowVerdict, SpanCtx};

    fn example(value: u8, tail: &[u8]) -> Engine {
        let mut bytes = vec![0x8d, 0x7e, 0xc0, 0x16, 0x57, 0x6a, value, 0x6a, 0, 0x6a, 1,
                             0x0e, 0xe8, 0xf1, 0xfe];
        bytes.extend_from_slice(tail);
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 256], body_start: 256, body_end: 256 + bytes.len() as i64,
            sub_sp: 64, ..Default::default()
        };
        let mut params = [12, 10, 8, 6].map(|offset| ParamSlotMirror {
            offset, size: if offset == 12 { 4 } else { 2 },
            typename: if offset == 12 { "Pointer" } else { "Boolean" }.into(),
            capacity: None, is_var: false, is_link: false, is_result: false,
        });
        let code = crate::s6::disassemble_rs(&bytes, 256, &[ctx.body_end - 2].into());
        if let Some(mode) = selector(&code[..7], &mut params) {
            mode.typename = "Byte".into();
        }
        ctx.params.insert(0, params.into());
        ctx.results.insert(0, "Boolean".into());
        ctx.frame_locals.insert(64, ("Lines[1]".into(), "string".into()));
        Engine::new(code, ctx, false)
    }

    #[test]
    fn selector_preserves_the_pushed_ordinal_and_flags() {
        let mut e = example(3, b"\xc6\x46\xc0\x00\xbf\x72\x00\x0e\x57\x8d\x7e\xe0\x16\x57\
                                  \x6a\x1f\x9a\x10\x00\x20\x00");
        assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(8));
        assert_eq!(e.found.flats[&256].1, ["  P0000(@Lines[1], 3, False, True);"]);
        let mut e = example(1, b"\x9a\x10\x00\x20\x00");
        assert_eq!(e.ctx.params[&0][1].typename, "Boolean");
        assert_eq!(e.buffer_flag_call(0), Some(8));
    }

    #[test]
    fn keep_a_live_result_and_require_an_exact_flag_tail() {
        let mut e = example(3, b"\x08\xc0\x75\x00");
        assert_eq!(e.buffer_flag_call(0), None);
        let mut e = example(3, b"\x9a\x10\x00\x20\x00");
        e.ctx.params[&0][1].typename = "Boolean".into();
        e.insns[4].raw[1] = 4;
        assert!(selector(&e.insns[..7], &mut e.ctx.params[&0]).is_none());
        assert_eq!(e.buffer_flag_call(0), None);
    }
}
