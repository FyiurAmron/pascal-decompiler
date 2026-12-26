//! Mixed calls passing indexed record words by value and by address.
use crate::model::ParamSlotMirror;
use crate::s1b::{Engine, SpanCtx, STATEMENT_CAP};
use crate::span::MInsn;
use crate::{m1, s1a, s1b_help as help, s3};

fn word(lo: u8, hi: u8) -> i64 {
    i64::from(u16::from_le_bytes([lo, hi]))
}

fn field(ctx: &SpanCtx, arm: &[MInsn], by_ref: bool) -> Option<(String, String)> {
    let [load, clear, scale, mul, mov, operand, pushes @ ..] = arm else { return None };
    let ("param", offset, 1) = s1a::index_counter_load(load)? else { return None };
    let (index, slot) = help::value_param(ctx, offset)?;
    let &[0xba, lo, hi] = scale.raw.as_slice() else { return None };
    let stride = word(lo, hi);
    if slot.typename != "Byte" || slot.size != 2 || clear.raw != [0x30, 0xe4]
        || mul.raw != [0xf7, 0xe2] || mov.raw != [0x8b, 0xf8]
    {
        return None;
    }
    let disp = match (by_ref, operand.raw.as_slice(), pushes) {
        (false, &[0xff, 0xb5, a, b], []) => word(a, b),
        (true, &[0x81, 0xc7, a, b], [ds, di]) if ds.raw == [0x1e] && di.raw == [0x57] => word(a, b),
        _ => return None,
    };
    let name = help::record_field_ref(ctx, &index, stride, disp, 2)?;
    if name.contains(" - 1") {
        return None;
    }
    Some((name, help::ifield_kind(ctx, stride, disp, 2)?))
}

fn argument(ctx: &SpanCtx, arm: &[MInsn], slot: &ParamSlotMirror) -> Option<String> {
    let formal = slot.typename.as_str();
    let (name, kind) = match arm {
        [load, push] if push.raw == [0x50] => {
            let ("local", depth, 1) = s1a::index_counter_load(load)? else { return None };
            let (name, kind) = ctx.frame_locals.get(&depth)?;
            return match (formal, slot.is_var, kind.as_str()) {
                ("Byte", false, "char") => Some(format!("Ord({name})")),
                ("Byte", false, "byte") => Some(name.clone()),
                _ => None,
            };
        }
        [_, _] if !slot.is_var && formal == "LongInt" => {
            let addr = s3::global_long_push(arm, 0)?;
            let entry = ctx.variables.get(&addr)?;
            return (entry.1 == "longint").then(|| help::var_text(ctx, addr, entry));
        }
        [push] if !slot.is_var && matches!(formal, "Word" | "Integer") => {
            let &[0xff, 0x36, a, b] = push.raw.as_slice() else { return None };
            help::word_ref_entry(ctx, "mem", word(a, b))?
        }
        [setup, seg, di] if di.raw == [0x57] => {
            match (setup.raw.as_slice(), seg.raw.as_slice()) {
                (&[0xbf, a, b], &[0x1e]) => {
                    let addr = word(a, b);
                    let entry = ctx.variables.get(&addr)?;
                    if formal == "string" && slot.is_var && entry.1 == "string"
                        && ctx.string_caps.get(&addr).copied().unwrap_or(255) == 255
                    {
                        return Some(help::var_text(ctx, addr, entry));
                    }
                    (help::var_text(ctx, addr, entry), entry.1.clone())
                }
                (&[0x8d, 0x7e, d], &[0x16]) if d >= 128 => {
                    ctx.frame_locals.get(&-i64::from(d as i8))?.clone()
                }
                (&[0x8d, 0xbe, a, b], &[0x16]) if b >= 128 => {
                    ctx.frame_locals.get(&(65536 - word(a, b)))?.clone()
                }
                _ => return None,
            }
        }
        _ if matches!(formal, "Word" | "Integer") => field(ctx, arm, slot.is_var)?,
        _ => return None,
    };
    match (formal, slot.is_var, kind.as_str()) {
        ("Word" | "Integer", false, "word" | "integer") | ("string", false, "string")
        | ("LongInt", true, "longint") | ("Byte", true, "byte")
        | ("Word", true, "word") | ("Integer", true, "integer") => Some(name),
        ("Pointer", false, _) => Some(format!("@{name}")),
        ("Word", true, "integer") | ("Integer", true, "word") | ("Byte", true, "shortint") => {
            Some(format!("{formal}({name})"))
        }
        // A var word can alias the first two bytes of a string. Dereference
        // the untyped address so TPC passes the original storage unchanged.
        ("Word", true, "string") => Some(format!("Word((@{name})^)")),
        _ => None,
    }
}

impl Engine {
    pub(super) fn record_field_call(&mut self, pos: i64) -> Option<i64> {
        let start = pos as usize;
        if !matches!(s1a::index_counter_load(self.insns.get(start)?), Some(("local", _, 1)))
            || self.insns.get(start + 1)?.raw != [0x50]
        {
            return None;
        }
        // The shape scan supplies candidate boundaries and checks cleanup.
        // Recheck every instruction against the recovered formal below.
        let (target, args, len) = m1::call_with_args(
            &self.insns, &self.probe_ctx, pos, Some(self.ctx.paragraph), true, 0,
        )?;
        let stop = self.take(pos, len)?;
        let call = stop as usize - 1;
        let key = self.insns[call].far_call?;
        if target != (key.0 << 16 | key.1) || !self.ctx.entries.get(&key.0)?.contains_key(&key.1)
            || self.insns[start..call].iter().any(|i| i.reloc)
            || self.insns[start + 1..=call].iter().any(|i| self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        let slots = self.ctx.cross_slots.get(&key)?;
        let callee = self.ctx.cross_names.get(&key)?;
        let args = s3::global_long_args(&self.insns, args, |addr| {
            self.ctx.variables.get(&addr).is_some_and(|v| v.1 == "longint")
        });
        if args.len() != slots.len() {
            return None;
        }
        let mut items = Vec::new();
        let mut value = false;
        let mut address = false;
        for (n, (slot, &(_, pushes, at))) in slots.iter().zip(&args).enumerate() {
            if slot.size != pushes * 2 || slot.is_link || slot.is_result {
                return None;
            }
            let end = args.get(n + 1).map_or(call, |a| a.2 as usize);
            let arm = self.insns.get(at as usize..end)?;
            items.push(argument(&self.ctx, arm, slot)?);
            value |= arm.len() == 6;
            address |= arm.len() == 8;
        }
        if !value || !address {
            return None;
        }
        let lines = s1a::fold_call(&format!("  {callee}("), &items, ");", ",", 100, STATEMENT_CAP as i64);
        if lines.iter().any(|line| line.len() > STATEMENT_CAP) {
            return None;
        }
        self.found.crossed.insert(key);
        self.consumed.extend(pos..stop);
        self.found.flats.insert(self.insns[start].addr, (self.insns[call].end(), lines));
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RecordLayoutMirror;
    use crate::s6::disassemble_rs;

    // TPC 7.01: P(Ord(C), G[I].X, L, Word(G[I].Y), Byte(B), Word(W),
    //             @T, Word((@S)^)). Use a relocated cross-unit call tail.
    fn sample() -> Engine {
        let code = [
            0x8a, 0x46, 0xff, 0x50,
            0x8a, 0x46, 4, 0x30, 0xe4, 0xba, 15, 0, 0xf7, 0xe2, 0x8b, 0xf8, 0xff, 0xb5, 0x41, 0,
            0xff, 0x36, 0x82, 2, 0xff, 0x36, 0x80, 2,
            0x8a, 0x46, 4, 0x30, 0xe4, 0xba, 15, 0, 0xf7, 0xe2, 0x8b, 0xf8, 0x81, 0xc7, 0x43, 0, 0x1e, 0x57,
            0xbf, 0x7c, 1, 0x1e, 0x57, 0xbf, 0x7e, 1, 0x1e, 0x57, 0x8d, 0x7e, 0xfe, 0x16, 0x57,
            0xbf, 0x80, 1, 0x1e, 0x57, 0x9a, 0, 0, 1, 0,
        ];
        let mut ctx = SpanCtx::default();
        let slot = |offset, size, is_var, ty: &str| ParamSlotMirror {
            offset, size, is_var, typename: ty.into(), is_result: false, is_link: false, capacity: None,
        };
        ctx.body_end = code.len() as i64;
        ctx.slots.push(slot(4, 2, false, "Byte"));
        ctx.cross_slots.insert((1, 0), vec![
            slot(32, 2, false, "Byte"), slot(30, 2, false, "Word"), slot(26, 4, false, "LongInt"),
            slot(22, 4, true, "Word"), slot(18, 4, true, "Byte"), slot(14, 4, true, "Word"),
            slot(10, 4, false, "Pointer"), slot(6, 4, true, "Word"),
        ]);
        ctx.cross_names.insert((1, 0), "U.P".into());
        ctx.cross_bytes.insert(1 << 16, 28);
        ctx.entries.entry(1).or_default().insert(0, "P".into());
        ctx.frame_locals.insert(1, ("C".into(), "char".into()));
        ctx.frame_locals.insert(2, ("T".into(), "byte".into()));
        for (addr, name, kind) in [(0x50, "G", "record"), (0x17c, "B", "shortint"),
            (0x17e, "W", "integer"), (0x180, "S", "string"), (0x280, "L", "longint")]
        {
            ctx.variables.insert(addr, (name.into(), kind.into()));
        }
        ctx.record_layouts.insert(0x50, RecordLayoutMirror {
            count: 20, stride: 15, lo: 1,
            fields: vec![(0, "integer".into(), None), (2, "integer".into(), None)],
        });
        Engine::new(disassemble_rs(&code, 0, &[ctx.body_end - 2].into()), ctx, false)
    }

    #[test]
    fn var_string_requires_full_capacity() {
        for (capacity, accepted) in [(255, true), (24, false)] {
            let mut engine = sample();
            engine.ctx.cross_slots.get_mut(&(1, 0)).unwrap()[7].typename = "string".into();
            engine.ctx.string_caps.insert(0x180, capacity);
            assert_eq!(engine.record_field_call(0).is_some(), accepted);
            if accepted {
                assert!(engine.found.flats[&0].1[0].ends_with("@T, S);"));
            }
        }
    }

    #[test]
    fn mixed_field_arguments_preserve_storage() {
        let mut engine = sample();
        let stop = engine.insns.len() as i64;
        assert_eq!(engine.record_field_call(0), Some(stop));
        assert_eq!(engine.found.flats[&0].1, [
            "  U.P(Ord(C), G[A0].F0000, L, Word(G[A0].F0002), Byte(B), Word(W), @T, Word((@S)^));"
        ]);
        let mut bad = sample();
        bad.ctx.record_layouts.clear();
        assert_eq!(bad.record_field_call(0), None);
        let mut bad = sample();
        bad.ctx.variables.swap_remove(&0x180);
        assert_eq!(bad.record_field_call(0), None);
    }
}
