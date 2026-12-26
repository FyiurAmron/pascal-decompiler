//! A nested procedure updates a byte through an enclosing pointer.
//! A `with` keeps ES:DI live for the store; repeating the dereference
//! would make TPC reload the static link and pointer after XCHG.

use crate::model::ParamSlotMirror;
use crate::nested::OuterFrame;
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s6::MInsn;
use crate::value_records::ValueRecord;
use indexmap::IndexMap;

#[path = "local_field_remainder.rs"]
mod local;
#[path = "far_field_remainder.rs"]
mod far;

struct Update {
    param: i64,
    field: i64,
    signed: bool,
    add: u16,
    divisor: i16,
    store: usize,
}

fn update(code: &[MInsn]) -> Option<Update> {
    let [link, pointer, load, widen, ..] = code else { return None };
    if link.raw != [0x8b, 0x7e, 4] {
        return None;
    }
    let param = match pointer.raw.as_slice() {
        [0x36, 0xc4, 0x7d, d @ 4..=127] => i64::from(*d),
        [0x36, 0xc4, 0xbd, lo, hi] => i64::from(i16::from_le_bytes([*lo, *hi])),
        _ => return None,
    };
    if pointer.raw.len() == 5 && param < 128 {
        return None;
    }
    let field = match load.raw.as_slice() {
        [0x26, 0x8a, 5] => 0,
        [0x26, 0x8a, 0x45, d @ 1..=127] => i64::from(*d),
        [0x26, 0x8a, 0x85, lo, hi] => i64::from(u16::from_le_bytes([*lo, *hi])),
        _ => return None,
    };
    if load.raw.len() == 5 && i8::try_from(field as i16).is_ok() {
        return None;
    }
    let signed = match widen.raw.as_slice() {
        [0x98] => true,
        [0x30, 0xe4] => false,
        _ => return None,
    };
    let (add, divisor, store) = adjusted_remainder(code, 4)?;
    let dest = &code[store];
    match dest.raw.as_slice() {
        [0x26, 0x88, disp @ ..] if disp == &load.raw[2..] => {}
        [0x88, 0x46, 128..=255] | [0x88, 0x86, _, 128..=255] => {}
        _ => return None,
    }
    Some(Update { param, field, signed, add, divisor, store })
}

fn adjusted_remainder(code: &[MInsn], at: usize) -> Option<(u16, i16, usize)> {
    let (add, tail) = match code.get(at)?.raw.as_slice() {
        [0x40] if code.get(at + 1)?.raw == [0x40] => (2, at + 2),
        [0x40] => (1, at + 1),
        [5, lo, hi] => {
            let add = u16::from_le_bytes([*lo, *hi]);
            if !(3..=32767).contains(&add) {
                return None;
            }
            (add, at + 1)
        }
        _ => return None,
    };
    let (divisor, store) = remainder_tail(code, tail)?;
    Some((add, divisor, store))
}

fn remainder_tail(code: &[MInsn], tail: usize) -> Option<(i16, usize)> {
    let [cwd, cx, div, swap, _, ..] = code.get(tail..)? else { return None };
    let &[0xb9, lo, hi] = cx.raw.as_slice() else { return None };
    let divisor = i16::from_le_bytes([lo, hi]);
    let store = tail + 4;
    if divisor <= 1 || cwd.raw != [0x99] || div.raw != [0xf7, 0xf9] || swap.raw != [0x92]
        || code[..=store].iter().any(|i| i.reloc)
    {
        return None;
    }
    Some((divisor, store))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s1b::{RowVerdict, SpanCtx};
    use crate::s6::disassemble_rs;

    // Static TPC 7.0 {$G+}: TPD0176.PAS:3567 and :2702 with
    // a Pointer parameter at +12, cast on the untyped dereference.
    fn engine(same: bool, shadow: bool) -> Engine {
        let field = if same { 0xfe } else { 0xf8 };
        let mut bytes = vec![0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 12, 0x26, 0x8a, 0x85, field, 2];
        if same {
            bytes.extend([0x30, 0xe4, 0x40, 0x99, 0xb9, 100, 0, 0xf7, 0xf9, 0x92, 0x26, 0x88, 0x85, 0xfe, 2]);
        } else {
            bytes.extend([0x98, 0x40, 0x99, 0xb9, 4, 0, 0xf7, 0xf9, 0x92, 0x88, 0x46, 0xfd, 0xeb, 0]);
        }
        let code = disassemble_rs(&bytes, 0, &Default::default());
        let pointer = ParamSlotMirror {
            offset: 12, size: 4, typename: "Pointer".into(), capacity: None,
            is_link: false, is_result: false, is_var: false,
        };
        let mut ctx = SpanCtx { spans: vec![0], body_end: bytes.len() as i64, ..Default::default() };
        if shadow {
            ctx.slots.push(pointer.clone());
        }
        ctx.slots.push(ParamSlotMirror {
            offset: 4, size: 2, typename: "Word".into(), is_link: true, ..pointer.clone()
        });
        ctx.frame_locals.insert(3, ("L3".into(), "byte".into()));
        declare(&code, &[pointer], &ctx.slots, ctx.outer_frames.entry(0).or_default(), &mut ctx.value_records);
        Engine::new(code, ctx, false)
    }

    #[test]
    fn signed_step_wraps_at_unsigned_limit() {
        for (middle, step, count) in [
            (&b"\x8a\x46\xfe\x98\x40"[..], "1", 11),
            (&b"\xa0\x34\x12\x30\xe4\x8b\xd0\x8a\x46\xfe\x98\x03\xc2"[..], "Byte(Max)", 14),
        ] {
            let bytes = [&b"\xa0\x34\x12\x30\xe4\x40\x8b\xc8"[..], middle,
                b"\x99\xf7\xf9\x92\x88\x46\xfe"].concat();
            let mut ctx = SpanCtx { g_plus: true, body_end: bytes.len() as i64, ..Default::default() };
            ctx.variables.insert(0x1234, ("Max".into(), "shortint".into()));
            ctx.frame_locals.insert(2, ("I".into(), "byte".into()));
            let mut e = Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
            e.insns[4].raw[1] ^= 1;
            assert_eq!(e.field_remainder(0), None);
            e.insns[4].raw[1] ^= 1;
            assert_eq!(e.field_remainder(0), Some(count));
            assert_eq!(e.found.flats[&0].1, [format!("  I := (ShortInt(I) + {step}) mod (Byte(Max) + 1);")]);
        }
    }

    #[test]
    fn signed_step_with_word_adjustment() {
        for (middle, rhs, count) in [
            (&b"\x03\x46\xfa\x8b\xc8\x8a\x46\xfe\x98\x40"[..],
                "(ShortInt(I) + 1) mod (Byte(Max) + Integer(N))", 11),
            (&b"\x40\x8b\xc8\xa0\x34\x12\x30\xe4\x8b\xd0\x8a\x46\xfe\x98\x03\xc2\x2b\x46\xfa\x40"[..],
                "(ShortInt(I) + Byte(Max) - Integer(N) + 1) mod (Byte(Max) + 1)", 16),
        ] {
            let bytes = [&b"\xa0\x34\x12\x30\xe4"[..], middle, b"\x99\xf7\xf9\x92\x88\x46\xfe"].concat();
            let mut ctx = SpanCtx { g_plus: true, body_end: bytes.len() as i64, ..Default::default() };
            ctx.variables.insert(0x1234, ("Max".into(), "shortint".into()));
            ctx.frame_locals.insert(2, ("I".into(), "byte".into()));
            let mut e = Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
            assert_eq!(e.field_remainder(0), None);
            e.ctx.frame_locals.insert(6, ("N".into(), "word".into()));
            assert_eq!(e.field_remainder(0), Some(count));
            assert_eq!(e.found.flats[&0].1, [format!("  I := {rhs};")]);
        }
    }

    #[test]
    fn deep_local_byte_remainder_needs_a_matching_store() {
        let bytes = b"\x8a\x86\xee\xe6\x30\xe4\x40\x99\xb9\x02\x00\xf7\xf9\x92\x88\x86\xee\xe6";
        let mut ctx = SpanCtx { g_plus: true, body_end: bytes.len() as i64, ..Default::default() };
        ctx.frame_locals.insert(6418, ("N".into(), "byte".into()));
        let mut e = Engine::new(disassemble_rs(bytes, 0, &Default::default()), ctx, false);
        e.insns[7].raw[2] += 1;
        assert_eq!(e.field_remainder(0), None);
        e.insns[7].raw[2] -= 1;
        assert_eq!(e.field_remainder(0), Some(8));
        assert_eq!(e.found.flats[&0].1, ["  N := (N + 1) mod 2;"]);
    }

    #[test]
    fn keeps_pointer_for_store_and_sign_for_local() {
        for (same, statement) in [
            (true, "  with TByteField02FE(A0^) do F02FE := (F02FE + 1) mod 100;"),
            (false, "  L3 := (ShortInt(TByteField02F8(A0^).F02F8) + 1) mod 4;"),
        ] {
            let mut e = engine(same, false);
            assert!(matches!(e.attempt_word_mod(0), RowVerdict::Commit(10)));
            assert_eq!(e.found.flats[&0].1, [statement]);
            assert!(!e.consumed.contains(&10));
        }
    }

    #[test]
    fn rejects_shadowed_pointer_changed_field_quotient_and_entry() {
        let mut changed = engine(true, false);
        changed.insns[9].raw[3] -= 1;
        let mut quotient = engine(false, false);
        quotient.insns[8].raw[0] = 0x90;
        let mut entry = engine(false, false);
        entry.label_addrs.insert(entry.insns[5].addr);
        for mut e in [engine(true, true), changed, quotient, entry] {
            assert!(matches!(e.attempt_word_mod(0), RowVerdict::Next));
            assert!(e.consumed.is_empty());
        }
    }
}

fn view(field: i64) -> String {
    format!("TByteField{field:04X}")
}

/// Declare only the accessed byte. The owner's parameter stays Pointer;
/// the cast applies to its untyped pointee, preserving the calling ABI.
pub(crate) fn declare(
    code: &[MInsn],
    params: &[ParamSlotMirror],
    inner: &[ParamSlotMirror],
    frame: &mut OuterFrame,
    records: &mut IndexMap<String, ValueRecord>,
) {
    for pos in 0..code.len() {
        let Some(u) = update(&code[pos..]) else { continue };
        let Some(index) = params.iter().position(|p| {
            p.offset == u.param && p.size == 4 && p.typename == "Pointer"
                && !p.is_var && !p.is_result && !p.is_link
        }) else { continue };
        if inner.get(index).is_some_and(|p| !p.is_link && !p.is_result) {
            continue;
        }
        let name = crate::s1b_help::param_slot_name(index as i64);
        frame.insert(-u.param, (name, "pointer".into()));
        records.entry(view(u.field)).or_insert_with(|| ValueRecord {
            size: u.field + 1,
            fields: vec![(u.field, "byte")],
        });
    }
}

impl Engine {
    fn remainder_local(&self, store: i64) -> Option<&str> {
        let dest = self.insns.get(store as usize)?;
        let depth = self.frame_disp(store, 0x88, 0)?;
        let (local, kind) = self.ctx.frame_locals.get(&depth)?;
        if !matches!(kind.as_str(), "byte" | "shortint") || depth <= 128 && dest.raw.len() == 4 {
            return None;
        }
        Some(local)
    }

    fn step_adjustment(&self, pos: i64, opcode: i64) -> Option<String> {
        let depth = self.frame_disp(pos, opcode, 0)?;
        let (name, kind) = self.ctx.frame_locals.get(&depth)?;
        if depth <= 128 && self.insns[pos as usize].raw.len() == 4 {
            return None;
        }
        match kind.as_str() {
            "word" => Some(format!("Integer({name})")),
            "integer" => Some(name.clone()),
            _ => None,
        }
    }

    // TPC evaluates the divisor first. A second load of the same
    // unsigned limit into DX steps backwards modulo limit + 1.
    fn bounded_step(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let ("mem", key) = crate::s1a::byte_load(code.first()?)? else { return None };
        if code[0].raw[0] != 0xa0 || code.get(1)?.raw != [0x30, 0xe4]
            || code.get(3)?.raw != [0x8b, 0xc8] { return None; }
        let limit = crate::s1b_help::widen_name(&self.ctx, "global", key, &["byte", "shortint"])?;
        let limit = format!("Byte({limit})");
        let (at, tail, step, extra) = if code.get(4)?.raw == code[0].raw {
            if code[2].raw != [0x40] || code.get(5)?.raw != code[1].raw || code.get(6)?.raw != [0x8b, 0xd0]
                || code.get(9)?.raw != [3, 0xc2] { return None; }
            if code.get(10)?.raw == [0x99] {
                (7, 10, limit.clone(), "1".to_owned())
            } else {
                let delta = self.step_adjustment(pos + 10, 0x2b)?;
                if code.get(11)?.raw != [0x40] { return None; }
                (7, 12, format!("{limit} - {delta} + 1"), "1".to_owned())
            }
        } else {
            if code.get(6)?.raw != [0x40] { return None; }
            let extra = if code[2].raw == [0x40] {
                "1".to_owned()
            } else {
                self.step_adjustment(pos + 2, 3)?
            };
            (4, 7, "1".to_owned(), extra)
        };
        let [load, extend] = code.get(at..at + 2)? else { return None };
        let [cwd, div, swap, store] = code.get(tail..tail + 4)? else { return None };
        if load.raw.first() != Some(&0x8a) || load.raw[1..] != store.raw[1..]
            || extend.raw != [0x98] || cwd.raw != [0x99] || div.raw != [0xf7, 0xf9]
            || swap.raw != [0x92] || code[1..tail + 4].iter().any(|i| self.label_addrs.contains(&i.addr))
        { return None; }
        let local = self.remainder_local(pos + tail as i64 + 3)?;
        let line = format!("  {local} := (ShortInt({local}) + {step}) mod ({limit} + {extra});");
        if line.len() > STATEMENT_CAP { return None; }
        self.commit_line(pos, self.straight_group(pos, tail + 4)?, line)
    }

    fn local_byte_remainder(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let depth = self.frame_disp(pos, 0x8a, 0)?;
        let (name, kind) = self.ctx.frame_locals.get(&depth)?;
        if kind != "byte" || code.get(1)?.raw != [0x30, 0xe4] { return None; }
        let (add, divisor, store) = adjusted_remainder(code, 2)?;
        if self.remainder_local(pos + store as i64)? != name || code[0].raw[1..] != code[store].raw[1..]
            || code[1..=store].iter().any(|i| self.label_addrs.contains(&i.addr)) { return None; }
        let stop = self.straight_group(pos, store + 1)?;
        self.commit_line(pos, stop, format!("  {name} := ({name} + {add}) mod {divisor};"))
    }

    pub(super) fn field_remainder(&mut self, pos: i64) -> Option<i64> {
        if self.ctx.g_plus {
            if let Some(stop) = self.bounded_step(pos) { return Some(stop); }
            if let Some(stop) = self.far_field_remainder(pos) { return Some(stop); }
            if let Some(stop) = self.local_byte_remainder(pos).or_else(|| self.local_field_remainder(pos)) {
                return Some(stop);
            }
        }
        let code = self.insns.get(pos as usize..)?;
        let u = update(code)?;
        if !self.has_link() || code[1..=u.store].iter().any(|i| {
            self.label_addrs.contains(&i.addr) || self.jumpers.contains_key(&i.addr)
        }) {
            return None;
        }
        let (name, kind) = self.ctx.outer_frames.get(&self.own_start()?)?.get(&-u.param)?;
        let ty = view(u.field);
        if kind != "pointer" || self.ctx.value_records.get(&ty)?.fields != [(u.field, "byte")] {
            return None;
        }
        let record = format!("{ty}({name}^)");
        let field = format!("F{:04X}", u.field);
        let dest = &code[u.store];
        let (lhs, rhs) = if dest.raw[0] == 0x26 {
            (format!("with {record} do {field}"), field)
        } else {
            (self.remainder_local(pos + u.store as i64)?.to_owned(), format!("{record}.{field}"))
        };
        let rhs = if u.signed { format!("ShortInt({rhs})") } else { rhs };
        let line = format!("  {lhs} := ({rhs} + {}) mod {};", u.add, u.divisor);
        if line.len() > STATEMENT_CAP {
            return None;
        }
        let stop = self.take(pos, dest.end() - code[0].addr)?;
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}
