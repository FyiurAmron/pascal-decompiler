//! A signed byte compared with a Word. TPC subtracts in AX before
//! widening an adjusted bound, and reuses DI for same-frame reads.

use super::{Engine, Scalar};

impl Engine {
    // For a local byte and a captured Word the link load replaces
    // the subtraction slot in the instruction count, but follows BX:CX.
    fn captured_word_bound(&self, pos: i64) -> Option<(Scalar, Scalar, i64)> {
        let rows = self.insns.get(pos as usize..)?.get(..8)?;
        let [byte, cbw, cwd, cx, bx, link, word, zero] = rows else { return None };
        let [0x36, 0x8b, operand @ ..] = word.raw.as_slice() else { return None };
        if cbw.raw != [0x98] || cwd.raw != [0x99] || cx.raw != [0x8b, 0xc8]
            || bx.raw != [0x8b, 0xda] || link.raw != [0x8b, 0x7e, 4]
            || zero.raw != [0x31, 0xd2] || operand.first()? & 0x38 != 0
            || !self.has_link() || rows.iter().any(|i| i.reloc)
        {
            return None;
        }
        let depth = self.frame_disp(pos, 0x8a, 0)?;
        if (depth <= 128) != (byte.raw.len() == 3) { return None }
        let (name, kind) = self.ctx.frame_locals.get(&depth)?;
        let limit = match kind.as_str() {
            "byte" => format!("ShortInt({name})"),
            "shortint" => name.clone(),
            _ => return None,
        };
        let (text, kind) = self.outer_local(crate::far_record::disp(operand)?)?;
        if kind != "word" { return None }
        Some((Scalar { text, kind }, Scalar { text: limit, kind: "shortint".into() }, pos + 8))
    }

    pub(super) fn frame_bound(&self, pos: i64) -> Option<(Scalar, Scalar, i64)> {
        let rows = self.insns.get(pos as usize..)?;
        if rows.get(2)?.raw == [0x99] {
            return self.captured_word_bound(pos);
        }
        let outer = rows.first()?.raw == [0x8b, 0x7e, 4];
        let start = usize::from(outer);
        let [_, cbw, sub, cwd, cx, bx, _, zero] = rows.get(start..start + 8)? else {
            return None;
        };
        let &[0x2d, lo, hi] = sub.raw.as_slice() else { return None };
        let delta = u16::from_le_bytes([lo, hi]);
        if !(2..=32767).contains(&delta) || cbw.raw != [0x98] || cwd.raw != [0x99]
            || cx.raw != [0x8b, 0xc8] || bx.raw != [0x8b, 0xda] || zero.raw != [0x31, 0xd2]
            || rows.get(start + 8)?.raw != [0x3b, 0xd3]
            || rows[..start + 8].iter().any(|i| i.reloc) || outer && !self.has_link()
        {
            return None;
        }
        let load = |index: usize, op: u8| {
            let raw = rows[start + index].raw.as_slice();
            if outer {
                let [0x36, opcode, operand @ ..] = raw else { return None };
                if *opcode != op || operand.first()? & 0x38 != 0 { return None }
                self.outer_local(crate::far_record::disp(operand)?)
            } else {
                let depth = self.frame_disp(pos + index as i64, i64::from(op), 0)?;
                if (depth <= 128) != (raw.len() == 3) { return None }
                self.ctx.frame_locals.get(&depth).cloned()
            }
        };
        let (limit, kind) = load(0, 0x8a)?;
        let limit = match kind.as_str() {
            "byte" => format!("ShortInt({limit})"),
            "shortint" => limit,
            _ => return None,
        };
        let (text, kind) = load(6, 0x8b)?;
        if kind != "word" { return None }
        let bound = Scalar { text: format!("{limit} - {delta}"), kind: "integer".into() };
        Some((Scalar { text, kind }, bound, pos + start as i64 + 8))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::{RowVerdict, SpanCtx};

    fn scan(outer: bool) -> Engine {
        let mut ctx = SpanCtx { g_plus: true, spans: vec![0], ..Default::default() };
        let slots = [(3, ("N".into(), "byte".into())), (6, ("I".into(), "word".into()))];
        let (byte, word): (&[u8], &[u8]) = if outer {
            ctx.outer_frames.insert(0, slots.into());
            ctx.slots.push(ParamSlotMirror {
                offset: 4, size: 2, typename: "Word".into(), capacity: None,
                is_link: true, is_result: false, is_var: false,
            });
            (b"\x8b\x7e\x04\x36\x8a\x45\xfd", b"\x36\x8b\x45\xfa")
        } else {
            ctx.frame_locals.extend(slots);
            (b"\x8a\x46\xfd", b"\x8b\x46\xfa")
        };
        let code = [
            byte, b"\x98\x2d\x06\x00\x99\x8b\xc8\x8b\xda", word,
            b"\x31\xd2\x3b\xd3\x7c\x06\x7f\x07\x3b\xc1\x73\x03\xff\x46\xfa",
        ].concat();
        ctx.body_end = code.len() as i64;
        Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn captured_word_equality_needs_both_halves_and_one_join() {
        // Static TPC 7.0: if LongInt(I) = ShortInt(N) then ...
        let bytes = b"\x8a\x86\x7f\xff\x98\x99\x8b\xc8\x8b\xda\x8b\x7e\x04\
            \x36\x8b\x85\x7e\xff\x31\xd2\x3b\xd3\x75\x07\x3b\xc1\x75\x03\xfe\x46\xfd";
        let make = |code: &[u8]| {
            let mut ctx = scan(true).ctx;
            ctx.body_end = code.len() as i64;
            ctx.frame_locals.insert(129, ("N".into(), "byte".into()));
            ctx.outer_frames.insert(0, [(130, ("I".into(), "word".into()))].into());
            Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, false)
        };
        let mut e = make(bytes);
        assert_eq!(e.attempt_long_if(0), RowVerdict::Commit(12));
        assert_eq!(e.found.conds[&0].1, "  if LongInt(I) = ShortInt(N) then");
        for (index, value) in [(12, 6), (15, 0x8d), (23, 6), (25, 0xc2)] {
            let mut code = *bytes;
            code[index] = value;
            let mut e = make(&code);
            assert!(e.commit_long_order_guard(0).is_none());
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn signed_bound_in_one_frame() {
        for outer in [false, true] {
            let mut e = scan(outer);
            assert_eq!(e.attempt_long_if(0), RowVerdict::Commit(if outer { 14 } else { 13 }));
            assert_eq!(e.found.conds[&0].1, "  if LongInt(I) < ShortInt(N) - 6 then");
        }
    }

    #[test]
    fn reject_missing_link_wrong_width_and_split_join() {
        let mut e = scan(true);
        e.ctx.slots.clear();
        assert!(e.commit_long_order_guard(0).is_none());
        let mut e = scan(false);
        e.ctx.frame_locals.get_mut(&6).unwrap().1 = "byte".into();
        assert!(e.commit_long_order_guard(0).is_none());
        let mut e = scan(false);
        e.insns[10].branch_target = Some(0);
        assert!(e.commit_long_order_guard(0).is_none());
    }
}
