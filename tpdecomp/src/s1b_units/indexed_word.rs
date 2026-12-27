//! Word-sized fields selected by a local Word or a signed byte parameter.
//! Reuse the DS views so filling a table and reading it agree on its lower bound.

use crate::s1a;
use crate::s1b::Engine;
use crate::s1b_help::{self, ImulSource};

struct Field {
    text: String,
    name: String,
    decl: String,
    end: usize,
}

impl Engine {
    fn indexed_word_field(&self, at: usize, opcode: u8) -> Option<Field> {
        let code = self.insns.get(at..)?;
        let (index, stride, used) = self.local_word_index(code)?;
        let &[op, 0x85, lo, hi] = code.get(used)?.raw.as_slice() else { return None };
        let base = i64::from(u16::from_le_bytes([lo, hi]));
        if op != opcode || stride < 2 || i8::try_from(base as i16).is_ok()
            || self.ctx.linked_prefix_end.is_some_and(|end| base < end)
        {
            return None;
        }
        let (text, name, decl) = self.gap_element(base, stride, &index, "Word")?;
        Some(Field { text, name, decl, end: at + used + 1 })
    }

    pub(super) fn indexed_word_assignment(&mut self, pos: i64) -> Option<i64> {
        let start = pos as usize;
        let code = &self.insns;
        let (line, src, dest, end) = match code.get(start)?.raw.first()? {
            // TPC saves the right operand in DX before widening the left
            // with CBW. An Integer field keeps the addition in AX.
            0x8a => {
                let [index, cbw, scale, read, load, extend, add, store] =
                    code.get(start..start + 8)? else { return None };
                let &[0x8b, 0x95, lo, hi] = read.raw.as_slice() else { return None };
                let base = i64::from(u16::from_le_bytes([lo, hi]));
                let (7, ImulSource::Register(0), stride) = s1b_help::imul_immediate(scale)? else { return None };
                if cbw.raw != [0x98] || extend.raw != [0x98] || add.raw != [3, 0xc2]
                    || stride < 7 || (stride as u16).is_power_of_two() || i8::try_from(base as i16).is_ok()
                    || self.ctx.linked_prefix_end.is_some_and(|end| base < end)
                    || store.raw.first() != Some(&0x88) || store.raw.get(1..) != load.raw.get(1..)
                {
                    return None;
                }
                let index = self.signed_byte_argument(index)?;
                let left = self.signed_byte_argument(load)?;
                let (_, offset, _) = s1a::index_counter_load(load)?;
                let lhs = s1b_help::widen_name(&self.ctx, "param", offset, &["byte", "shortint"])?;
                let (text, name, decl) = self.ds_index_view(base, stride, 1, &index, "Integer", true)?;
                let line = format!("  {lhs} := {left} + {text};");
                let end = start + 8;
                (line, Field { text, name, decl, end }, None, end)
            }
            0x8b | 0x6b => {
                let src = self.indexed_word_field(start, 0x8b)?;
                let shift = s1b_help::shift_immediate(code.get(src.end)?)?;
                if shift.width != 2 || shift.rm != 0xc0 || !matches!(shift.op, "shl" | "shr")
                    || !(2..=15).contains(&shift.count)
                {
                    return None;
                }
                let [0x89, operand @ ..] = code.get(src.end + 1)?.raw.as_slice() else { return None };
                let (0, ImulSource::Frame(d)) = s1b_help::index_operand(None, operand)? else { return None };
                if d >= 0 { return None }
                let lhs = s1b_help::widen_name(&self.ctx, "local", -d, &["word"])?;
                let line = format!("  {lhs} := {} {} {};", src.text, shift.op, shift.count);
                let end = src.end + 2;
                (line, src, None, end)
            }
            0xb8 => {
                // TPC evaluates the right function first, saves DX:BX:AX,
                // then restores it into DI:SI:CX for the outer operation.
                if !s1a::push_acc(code, pos + 4) { return None }
                let function = |i| s1b_help::real_function(&self.ctx, code.get(i)?);
                let helper = |i| s1b_help::real_helper(&self.ctx, code.get(i)?);
                let right = function(start + 3)?;
                let src = self.indexed_word_field(start + 7, 0x8b)?;
                let at = src.end;
                if code.get(at)?.raw != [0x31, 0xd2] || helper(at + 1)? != "int_to_real"
                    || !s1a::pop_arg(code, at as i64 + 7)
                    || !self.is_runtime(code.get(at + 11)?, "real_round")
                {
                    return None;
                }
                let inner = s1b_help::real_binary(&helper(at + 5)?)?;
                let left = function(at + 6)?;
                let outer = s1b_help::real_binary(&helper(at + 10)?)?;
                let dest = self.indexed_word_field(at + 12, 0x89)?;
                if src.name == dest.name && src.decl != dest.decl { return None }
                let (constant, _) = s1b_help::real_const(code, pos, (0, 3, 2))?;
                let (scale, _) = s1b_help::real_const(code, at as i64 + 2, (1, 6, 7))?;
                if scale.starts_with('-') { return None }
                let line = format!("  {} := Round({left}({} {inner} {scale}) {outer} {right}({constant}));",
                    dest.text, src.text);
                let end = dest.end;
                (line, src, Some(dest), end)
            }
            _ => return None,
        };
        if code[start + 1..end].iter().any(|i| self.label_addrs.contains(&i.addr)) {
            return None;
        }
        let stop = self.straight_group(pos, end - start)?;
        self.commit_line(pos, stop, line)?;
        for field in [Some(src), dest].into_iter().flatten() {
            self.ctx.index_views.insert(field.name, field.decl);
        }
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s1b::SpanCtx;

    fn scan(bytes: &[u8]) -> Engine {
        let mut ctx = SpanCtx {
            g_plus: true, rtl_safe: true, system_seg: Some(9), body_end: bytes.len() as i64,
            ..Default::default()
        };
        ctx.frame_locals.insert(2, ("I".into(), "word".into()));
        ctx.frame_locals.insert(130, ("OffsetVar".into(), "word".into()));
        ctx.program_gaps.insert(0x200, 256);
        for (off, name) in [(0x100, "real_mul"), (0x200, "real_ln"), (0x300, "real_round")] {
            ctx.helpers.insert(off, crate::model::HelperMirror {
                name: name.into(), pops: 0, framed: false, note: String::new(),
            });
        }
        Engine::new(crate::s6::disassemble_rs(bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn signed_parameter_plus_saved_integer_field() {
        use crate::model::ParamSlotMirror;
        // Static TPC 7.0 -GD: vary the stride and field within the row.
        let bytes = [0x8a, 0x46, 6, 0x98, 0x6b, 0xf8, 10, 0x8b, 0x95, 24, 2,
            0x8a, 0x46, 4, 0x98, 3, 0xc2, 0x88, 0x46, 4];
        let mut e = scan(&bytes);
        for (offset, ty) in [(6, "Boolean"), (4, "ShortInt")] {
            e.ctx.slots.push(ParamSlotMirror {
                offset, size: 2, typename: ty.into(), is_var: false, is_link: false,
                is_result: false, capacity: None,
            });
        }
        for (i, j) in [(1, 0), (3, 1), (5, 0), (6, 0), (7, 2)] {
            e.insns[i].raw[j] ^= 1;
            assert_eq!(e.indexed_word_assignment(0), None);
            e.insns[i].raw[j] ^= 1;
        }
        e.label_addrs.insert(11);
        assert_eq!(e.indexed_word_assignment(0), None);
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        e.label_addrs.clear();
        assert_eq!(e.indexed_word_assignment(0), Some(8));
        assert_eq!(e.found.flats[&0].1, ["  A1 := A1 + I0218.A[ShortInt(A0)].V;"]);
        assert!(e.ctx.index_views["I0218"].contains("array[-2..22] of packed record V: Integer"));
    }

    #[test]
    fn shifted_word_reuses_move_bounds() {
        let mut bytes = [0x8b, 0x7e, 0xfe, 0xd1, 0xe7, 0x8b, 0x85, 0xfe, 1,
            0xc1, 0xe0, 4, 0x89, 0x86, 0x7e, 0xff];
        let mut e = scan(&bytes);
        assert_eq!(e.indexed_word_assignment(0), Some(5));
        assert_eq!(e.found.flats[&0].1, ["  OffsetVar := W01FE[I] shl 4;"]);
        assert_eq!(e.ctx.index_views["W01FE"], "array[1..128] of Word absolute F0200");
        bytes[7..9].copy_from_slice(&0x210u16.to_le_bytes());
        let mut e = scan(&bytes);
        assert_eq!(e.indexed_word_assignment(0), Some(5));
        assert_eq!(e.found.flats[&0].1, ["  OffsetVar := W0210.A[I] shl 4;"]);
        bytes[10] = 0xe1;
        assert!(scan(&bytes).indexed_word_assignment(0).is_none());
    }

    #[test]
    fn round_uses_saved_right_operand_and_unsigned_word() {
        let bytes = [
            0xb8, 0x82, 0, 0x31, 0xdb, 0x31, 0xd2, 0x9a, 0, 2, 9, 0, 0x52, 0x53, 0x50,
            0x6b, 0x7e, 0xfe, 10, 0x8b, 0x85, 4, 2, 0x31, 0xd2, 0x9a, 0x14, 1, 9, 0,
            0xb9, 0x83, 0, 0x31, 0xf6, 0x31, 0xff, 0x9a, 6, 1, 9, 0, 0x9a, 0, 2, 9, 0,
            0x59, 0x5e, 0x5f, 0x9a, 6, 1, 9, 0, 0x9a, 0, 3, 9, 0,
            0x6b, 0x7e, 0xfe, 10, 0x89, 0x85, 8, 2,
        ];
        let mut e = scan(&bytes);
        e.label_addrs.insert(15);
        assert_eq!(e.indexed_word_assignment(0), None);
        assert!(e.ctx.index_views.is_empty());
        e.label_addrs.clear();
        assert_eq!(e.indexed_word_assignment(0), Some(23));
        assert_eq!(e.found.flats[&0].1, ["  W0208.A[I].V := Round(Ln(W0204.A[I].V / 4.0) / Ln(2.0));"]);
        assert_eq!(e.ctx.index_views.len(), 2);
        let mut wrong = bytes;
        wrong[10] = 8;
        assert!(scan(&wrong).indexed_word_assignment(0).is_none());
    }
}
