//! G+ nested `Rows[I] := Rows[I] + literal`. The copy and assignment
//! evaluate the same address independently on opposite sides of the append.

use super::{Engine, MInsn, s1b_help};
use crate::span::i_le;

impl Engine {
    fn outer_row(&self, arm: &[MInsn], stride: i64) -> Option<String> {
        let [link, rest @ .., add, bias, ss, di] = arm else { return None };
        if link.raw != [0x8b, 0x7e, 4] || add.raw != [0x03, 0xf8]
            || ss.raw != [0x16] || di.raw != [0x57]
        {
            return None;
        }
        let folded = match bias.raw.as_slice() {
            [0x81, 0xc7, _, _] | [0x83, 0xc7, _] => -i_le(&bias.raw[2..]),
            _ => return None,
        };
        let mut index = self.row_index_byte(rest.first()?, rest.get(1)?)?;
        let mut rest = rest.get(2..)?;
        if rest.first()?.raw == [0x8b, 0xd0] {
            let rhs = self.row_index_byte(rest.get(1)?, rest.get(2)?)?;
            if rest.get(3)?.raw != [0x03, 0xc2] {
                return None;
            }
            index.push_str(&format!(" + {rhs}"));
            rest = &rest[4..];
        }
        if rest.first()?.raw == [0x48] {
            index.push_str(" - 1");
            rest = &rest[1..];
        }
        // Check the canonical AX-to-AX encoding against the capacity,
        // including the sign-extension boundary for the short immediate.
        let (scale, links) = rest.split_first()?;
        if super::outer_string::row_stride(scale)? != stride {
            return None;
        }
        // DI still names the immediate owner. For a more distant array
        // TPC reloads the link, then walks the remaining SS:[DI+4] slots.
        let hops = match links {
            [] => 1,
            [reload, more @ ..] if reload.raw == link.raw && !more.is_empty()
                && more.iter().all(|i| i.raw == [0x36, 0x8b, 0x7d, 4]) => 1 + more.len(),
            _ => return None,
        };
        let name = self.outer_string_array(hops, folded, stride)?;
        Some(format!("{name}[{index}]"))
    }

    pub(super) fn outer_string_concat(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || !self.ctx.allow_temps || self.ctx.outer_frames.is_empty()
            || !self.has_link()
        {
            return None;
        }
        let code = self.insns.get(pos as usize..)?;
        let (temp, _) = crate::m1::lea_str_arm(code, 0)?;
        if !(256..=self.ctx.sub_sp).contains(&temp) || code.get(3)?.raw != [0x8b, 0x7e, 4] {
            return None;
        }
        let copy = 3 + code[3..].iter().position(|i| i.far_call.is_some())?;
        if !self.helper_named(pos + copy as i64, "str_copy") {
            return None;
        }
        let ("lit", literal, _) = crate::m1::str_chain_arm(code, copy as i64 + 1)? else { return None };
        let append = copy + 4;
        code.get(append)?;
        if !self.helper_named(pos + append as i64, "str_append") {
            return None;
        }
        let arm = &code[3..copy];
        let push = append + 1 + arm.len();
        let write = code.get(append + 1..push)?;
        if !arm.iter().zip(write).all(|(a, b)| !a.reloc && !b.reloc && a.raw == b.raw) {
            return None;
        }
        let capacity = s1b_help::push_immediate(code.get(push)?)?;
        let call = code.get(push + 1)?;
        if !(1..=255).contains(&capacity) || !self.helper_named(pos + push as i64 + 1, "str_insert") {
            return None;
        }
        let row = self.outer_row(arm, capacity + 1)?;
        let stop = self.take_rtl(pos, call.end() - code[0].addr)?;
        if code[1..=push + 1].iter().any(|i| self.label_addrs.contains(&i.addr))
            || (!self.temp_scratch_free(temp, Some(stop)) && !self.temp_dead_slot(temp, pos, stop))
        {
            return None;
        }
        let text = s1b_help::pas_string_literal(self.ctx.record_text.get(&literal)?);
        let statement = format!("  {row} := {row} + {text};");
        if statement.len() > crate::s1b::STATEMENT_CAP || !self.note_literal(literal) {
            return None;
        }
        self.ctx.frame_ws[0] = self.ctx.frame_ws[0].max(1);
        self.ctx.chain_temps.push((temp, 1));
        self.commit_flat(pos, stop, statement);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HelperMirror, ParamSlotMirror};
    use crate::s1b::{RowVerdict, SpanCtx};
    use crate::unit_text::ProcedureText;

    // TPD0C6B.PAS:4698 and :16556, with synthetic stack layouts, literal
    // offsets and System entry points. Both arrays have a lower bound of 1.
    fn scan(sum: bool) -> Engine {
        let mut arm = vec![0x8bu8, 0x7e, 4];
        if sum {
            arm.extend([
                0x36, 0x8a, 0x85, 0x00, 0xff, 0x30, 0xe4, 0x8b, 0xd0,
                0x36, 0x8a, 0x85, 0x02, 0xff, 0x30, 0xe4, 0x03, 0xc2, 0x48,
                0x6b, 0xc0, 27,
            ]);
        } else {
            arm.extend([
                0x36, 0x8a, 0x45, 0xfe, 0x98, 0x6b, 0xc0, 29,
                0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4,
            ]);
        }
        let capacity = if sum { 26 } else { 28 };
        arm.extend([0x03, 0xf8, 0x81, 0xc7, 0xff - capacity, 0xfd, 0x16, 0x57]);
        let mut code = vec![0x8d, 0xbe, 0, 0xff, 0x16, 0x57];
        code.extend(&arm);
        code.extend([0x9a, 1, 0, 8, 0, 0xbf, 17, 0, 0x0e, 0x57, 0x9a, 2, 0, 8, 0]);
        code.extend(arm);
        code.extend([0x6a, capacity, 0x9a, 3, 0, 8, 0, 0xeb, 0]);
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0], allow_temps: true, rtl_safe: true,
            system_seg: Some(8), body_end: code.len() as i64, sub_sp: 256,
            slots: vec![ParamSlotMirror {
                offset: 4, size: 2, is_var: false, typename: "Word".into(),
                capacity: None, is_link: true, is_result: false,
            }],
            ..Default::default()
        };
        for (off, name) in [(1, "str_copy"), (2, "str_append"), (3, "str_insert")] {
            ctx.helpers.insert(off, HelperMirror {
                name: name.into(), pops: 0, framed: false, note: String::new(),
            });
        }
        ctx.record_text.insert(17, b"ab".to_vec());
        let frame = |start, locals| ProcedureText {
            start, locals, name: String::new(), header: String::new(), result: None,
            statements: vec![], labels: Default::default(), stack_check: false, recorded_line: None,
        };
        let array = ("L200".into(), format!("array[1..4] of string[{capacity}]"), 4 * (i64::from(capacity) + 1));
        let frames = if sum {
            vec![frame(1, vec![("L256".into(), "Byte".into(), 1), ("L254".into(), "Byte".into(), 1), array])]
        } else {
            vec![frame(1, vec![("L2".into(), "ShortInt".into(), 1)]), frame(2, vec![array])]
        };
        for frame in &frames {
            ctx.outer_frames.insert(frame.start - 1, crate::nested::frame_of(&frame.locals));
        }
        ctx.nested_owners.extend([(0, 1), (1, 2)]);
        Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn writes_back_and_leaves_jump() {
        for (sum, index) in [(true, "L256 + L254 - 1"), (false, "L2")] {
            let mut e = scan(sum);
            let jump = e.insns.len() as i64 - 1;
            assert!(matches!(e.attempt_expr_chain(0), RowVerdict::Commit(stop) if stop == jump));
            assert!(!e.consumed.contains(&jump));
            assert_eq!(e.found.flats[&0].1[0], format!("  L200[{index}] := L200[{index}] + 'ab';"));
            assert_eq!(e.ctx.chain_temps, [(256, 1)]);
            assert_eq!(e.found.order, [17]);
        }
    }

    #[test]
    fn nearer_local_hides_grandparent_array() {
        let mut e = scan(false);
        e.ctx.outer_frames.get_mut(&0).unwrap().extend(crate::nested::frame_of(&[
            ("L200".into(), "Text".into(), 128),
        ]));
        assert_eq!(e.outer_string_concat(0), None);
        assert!(e.consumed.is_empty());
    }

    #[test]
    fn requires_same_address_valid_links_and_declared_capacity() {
        for sum in [true, false] {
            let mut e = scan(sum);
            let n = e.insns.len();
            // Change the second bias, then both: identical arms alone do
            // not prove that the declared lower bound agrees.
            e.insns[n - 6].raw[2] ^= 1;
            assert_eq!(e.outer_string_concat(0), None);
            let first = e.insns.iter().position(|i| i.raw.starts_with(&[0x81, 0xc7])).unwrap();
            e.insns[first].raw[2] ^= 1;
            assert_eq!(e.outer_string_concat(0), None);
            assert!(e.found.order.is_empty());
            let mut e = scan(sum);
            e.insns[n - 3].raw[1] -= 1;
            assert_eq!(e.outer_string_concat(0), None);
            let mut e = scan(sum);
            e.ctx.slots[0].is_link = false;
            assert_eq!(e.outer_string_concat(0), None);
            let mut e = scan(sum);
            // Corrupt the second summand or the grandparent hop only
            // in the address recomputed after the append.
            let opcode = if sum { 0x8a } else { 0x8b };
            let operand = e.insns.iter_mut().rev()
                .find(|i| i.raw.starts_with(&[0x36, opcode])).unwrap();
            operand.raw[3] ^= 1;
            assert_eq!(e.outer_string_concat(0), None);
            let mut e = scan(sum);
            if sum {
                e.ctx.outer_frames.get_mut(&0).unwrap().shift_remove(&512);
            } else {
                e.ctx.nested_owners.clear();
            }
            assert_eq!(e.outer_string_concat(0), None);
        }
    }
}
