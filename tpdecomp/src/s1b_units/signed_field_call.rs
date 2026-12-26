//! A nested procedure receives code literals, then signed bytes widened
//! through the same ES:DI and a final constant. See the TPC fixture below.
use super::{scalar, Engine};
use crate::{m1, s1a, s1b_help};

fn signed_field(raw: &[u8]) -> Option<u16> {
    match *raw {
        [0x26, 0x8a, 0x05] => Some(0),
        [0x26, 0x8a, 0x45, d @ 1..=127] => Some(d.into()),
        [0x26, 0x8a, 0x85, lo, hi] => {
            let d = u16::from_le_bytes([lo, hi]);
            (128..=65519).contains(&d).then_some(d)
        }
        _ => None,
    }
}

impl Engine {
    pub(super) fn signed_field_call(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || self.insn(pos)?.raw.first() != Some(&0xbf) {
            return None;
        }
        let mut at = pos;
        let mut literals = Vec::new();
        let mut args = Vec::new();
        while let Some(("lit", offset, _)) = m1::str_chain_arm(&self.insns, at) {
            let bytes = self.ctx.record_text.get(&offset)?;
            if bytes.len() > 255 {
                return None;
            }
            literals.push(offset);
            args.push(s1b_help::pas_string_literal(bytes));
            at += 3;
        }
        let (depth, len) = s1a::far_slot_ptr_load(&self.insns, at)?;
        let param = self.ctx.slots.iter().find(|s| s.offset == depth)?;
        if literals.len() < 2 || !(4..=32767).contains(&depth) || (depth <= 127) != (len == 3)
            || !param.is_var || param.is_result || param.is_link || param.size != 4
        {
            return None;
        }
        let base = s1b_help::far_param_name(&self.ctx, depth)?;
        let name = format!("Fields{base}");
        // An absolute view of a var parameter follows the passed pointer.
        // Use the same declaration across calls with different fields.
        let view = format!("array[0..65519] of ShortInt absolute {base}");
        if self.ctx.index_views.get(&name).is_some_and(|prior| prior != &view) {
            return None;
        }
        at += 1;
        while let Some(d) = signed_field(&self.insn(at)?.raw) {
            if self.insn(at + 1)?.raw != [0x98] || self.insn(at + 2)?.raw != [0x50] {
                return None;
            }
            args.push(format!("{name}[{d}]"));
            at += 3;
        }
        let value = s1b_help::push_immediate(self.insn(at)?)?;
        let call = self.insn(at + 2)?;
        let target = call.branch_target?;
        let stop = at + 3;
        if args.len() < literals.len() + 2 || self.insn(at + 1)?.raw != [0x55]
            || !matches!(call.raw.as_slice(), [0xe8, _, _]) || !self.span_set.contains(&target)
            || self.ctx.results.contains_key(&target) || self.ctx.constructors.contains(&target)
            || self.take(pos, call.end() - self.insn(pos)?.addr)? != stop
            || self.insns[pos as usize + 1..stop as usize].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let slots = self.ctx.params.get(&target)?;
        let [inputs @ .., last, link] = slots.as_slice() else { return None };
        if inputs.len() != args.len() || !link.is_link || link.offset != 4 || link.size != 2
            || slots.iter().any(|s| s.is_result || s.is_var)
            || inputs.iter().any(|s| s.is_link) || last.is_link || last.size != 2
        {
            return None;
        }
        let (strings, fields) = inputs.split_at(literals.len());
        if strings.iter().any(|s| s.size != 4 || s.typename != "string")
            || fields.iter().any(|s| s.size != 2 || scalar(&s.typename).is_none())
        {
            return None;
        }
        let fits = match last.typename.as_str() {
            "Byte" => u8::try_from(value).is_ok(),
            "ShortInt" => i8::try_from(value).is_ok(),
            "Integer" => i16::try_from(value).is_ok(),
            "Word" => u16::try_from(value).is_ok(),
            _ => false,
        };
        let mut offset = 4;
        for slot in slots.iter().rev() {
            if slot.offset != offset {
                return None;
            }
            offset += slot.size;
        }
        if !fits || self.ret_of.get(&target) != Some(&(offset - 4)) {
            return None;
        }
        args.push(value.to_string());
        let callee = s1b_help::own_name(&self.ctx, target);
        self.commit_line(pos, stop, format!("  {callee}({});", args.join(", ")))?;
        self.ctx.index_views.insert(name, view);
        for literal in literals {
            self.note_literal(literal);
        }
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{model::ParamSlotMirror, s1b::SpanCtx};

    fn fixture() -> Engine {
        // Static TPC 7.0 {$G+,S-,R-}, procedure Outer(var A0: Byte);
        // var Fields: array[0..65519] of ShortInt absolute A0;
        // procedure Inner(a,b: string; c,d: Word; n: Byte); begin end;
        // begin Inner('X','Y',Fields[1168],Fields[1169],0) end;
        let code = [
            0xbf, 0x2d, 0, 0x0e, 0x57, 0xbf, 0x2f, 0, 0x0e, 0x57, 0xc4, 0x7e, 4,
            0x26, 0x8a, 0x85, 0x90, 4, 0x98, 0x50, 0x26, 0x8a, 0x85, 0x91, 4, 0x98, 0x50,
            0x6a, 0, 0x55, 0xe8, 0xab, 0xff,
        ];
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0], body_start: 0x34, body_end: 0x55, ..Default::default()
        };
        ctx.record_text.insert(0x2d, vec![b'X']);
        ctx.record_text.insert(0x2f, vec![b'Y']);
        let slot = |offset, size, ty: &str| ParamSlotMirror {
            offset, size, typename: ty.into(), is_var: false, is_link: false, is_result: false, capacity: None,
        };
        ctx.slots.push(ParamSlotMirror { is_var: true, ..slot(4, 4, "Byte") });
        let mut slots = vec![
            slot(16, 4, "string"), slot(12, 4, "string"), slot(10, 2, "Word"),
            slot(8, 2, "Word"), slot(6, 2, "Byte"), slot(4, 2, "Word"),
        ];
        assert!(crate::nested::mark_link(&mut slots));
        ctx.params.insert(0, slots);
        Engine::new(crate::s6::disassemble_rs(&code, 0x34, &Default::default()), ctx, false)
    }

    #[test]
    fn one_pointer_for_two_signed_arguments() {
        let mut e = fixture();
        assert_eq!(e.signed_field_call(0), Some(16));
        assert_eq!(e.found.flats[&0x34].1[0], "  P0000('X', 'Y', FieldsA0[1168], FieldsA0[1169], 0);");
        assert_eq!(e.found.order, vec![0x2d, 0x2f]);
        assert_eq!(e.ctx.index_views["FieldsA0"], "array[0..65519] of ShortInt absolute A0");
    }

    #[test]
    fn reject_partial_or_unproven_call_without_claiming_literals() {
        for case in 0..6 {
            let mut e = fixture();
            match case {
                0 => e.ctx.params.get_mut(&0).unwrap()[5].is_link = false,
                1 => e.insns[8].raw = vec![0x30, 0xe4],
                2 => e.insns[13].raw[1] = 0xff,
                3 => e.insns[10].reloc = true,
                4 => e.ctx.g_plus = false,
                _ => { e.consumed.insert(9); }
            }
            assert_eq!(e.signed_field_call(0), None);
            assert!(e.found.order.is_empty() && e.ctx.index_views.is_empty());
        }
        assert_eq!(fixture().signed_field_call(3), None);
    }
}
