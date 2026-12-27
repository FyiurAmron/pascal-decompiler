use crate::s1b::{Engine, STATEMENT_CAP};

impl Engine {
    // The short jump after a bounded Inc/Dec skips a second guard.
    // The jump and the nested guard's false edge share a join.
    pub(super) fn byte_step_else(&self, pos: i64) -> bool {
        let Some([cmp, branch, step, skip]) = self.insns.get(pos as usize..pos as usize + 4)
            else { return false };
        let Some(join) = skip.branch_target else { return false };
        let update = match branch.raw.as_slice() {
            [0x76 | 0x7e, _] => 0x08, // > lower bound: Dec
            [0x73 | 0x7d, _] => 0x00, // < upper bound: Inc
            _ => return false,
        };
        let [0xfe, mode, disp @ ..] = step.raw.as_slice() else { return false };
        if *mode != ((cmp.raw[1] & 0xc7) | update) || disp != &cmp.raw[2..cmp.raw.len() - 1]
            || branch.branch_target != Some(skip.end()) || skip.raw.first() != Some(&0xeb)
            || step.reloc || self.label_addrs.contains(&step.addr) || self.label_addrs.contains(&skip.addr)
            || self.take(pos, skip.end() - cmp.addr) != Some(pos + 4)
            || self.jumpers.get(&skip.end()).is_none_or(|from| from.as_slice() != [branch.addr])
        {
            return false;
        }
        self.insns[pos as usize + 4..].iter().take_while(|i| i.addr < join)
            .find(|i| i.branch_target.is_some())
            .is_some_and(|i| matches!(i.raw.as_slice(), [0x70..=0x7f, _]) && i.branch_target == Some(join))
    }

    // A Pascal zero assignment would clear AX and store it. Keep the
    // immediate store in BASM so the reset preserves the register.
    pub(super) fn local_word_reset_guard(&mut self, pos: i64) -> Option<i64> {
        let w = self.insns.get(pos as usize..pos as usize + 3)?;
        let [cmp, skip, reset] = w else { return None };
        let &[0x81, 0x7e, slot @ 128..=254, lo, hi] = cmp.raw.as_slice() else { return None };
        let limit = i64::from(u16::from_le_bytes([lo, hi]));
        if !(128..=32767).contains(&limit)
            || skip.raw != [0x75, 5] || skip.branch_target != Some(reset.end())
            || reset.raw != [0xc7, 0x46, slot, 0, 0]
            || w.iter().any(|i| i.reloc)
            || self.label_addrs.contains(&reset.addr)
            || self.take(pos, 12)? != pos + 3
        {
            return None;
        }
        let depth = -i64::from(slot as i8);
        let (name, kind) = self.ctx.frame_locals.get(&depth)?;
        if kind != "word" {
            return None;
        }
        let text = format!("{name} = {limit}");
        let got = ("mem".into(), depth, limit, true, 2, "jne".into(), reset.end(), 7);
        self.commit_cond(Some(got), pos, Some(&text))
    }

    pub(super) fn local_word_stride(&mut self, pos: i64) -> Option<i64> {
        let add = self.insns.get(pos as usize)?;
        let &[0x81, 0x46, slot @ 128..=254, lo, hi] = add.raw.as_slice() else { return None };
        let step = u16::from_le_bytes([lo, hi]);
        if add.reloc || !(128..=32767).contains(&step) || self.take(pos, 5)? != pos + 1 {
            return None;
        }
        let (name, kind) = self.ctx.frame_locals.get(&-i64::from(slot as i8))?;
        let line = format!("  Inc({name}, {step});");
        if kind != "word" || line.len() > STATEMENT_CAP {
            return None;
        }
        self.commit_flat(pos, pos + 1, line);
        Some(pos + 1)
    }

    // TPC encodes Dec by the small threshold with a sign-extended
    // immediate and Inc by the larger wrap distance with a full word.
    pub(super) fn local_word_wrap(&mut self, pos: i64) -> Option<i64> {
        let w = self.insns.get(pos as usize..pos as usize + 5)?;
        let [cmp, below, sub, skip, add] = w else { return None };
        let &[0x83, 0x7e, slot, step @ 3..=127] = cmp.raw.as_slice() else { return None };
        let &[0x81, 0x46, dest, lo, hi] = add.raw.as_slice() else { return None };
        let distance = u16::from_le_bytes([lo, hi]);
        if slot < 128 || dest != slot || !(128..=32767).contains(&distance)
            || below.raw != [0x72, 6] || below.branch_target != Some(add.addr)
            || sub.raw != [0x83, 0x6e, slot, step]
            || skip.raw != [0xeb, 5] || skip.branch_target != Some(add.end())
            || w.iter().any(|i| i.reloc)
            || w[1..4].iter().any(|i| self.label_addrs.contains(&i.addr))
            || self.jumpers.get(&add.addr)?.as_slice() != [below.addr]
            || self.take(pos, 17)? != pos + 5
        {
            return None;
        }
        let (name, kind) = self.ctx.frame_locals.get(&-i64::from(slot as i8))?;
        if kind != "word" {
            return None;
        }
        let line = format!("  if {name} >= {step} then Dec({name}, {step}) else Inc({name}, {distance});");
        if line.len() > STATEMENT_CAP {
            return None;
        }
        self.commit_flat(pos, pos + 5, line);
        Some(pos + 5)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s1b::SpanCtx;

    fn engine(code: &[u8]) -> Engine {
        let mut ctx = SpanCtx::default();
        ctx.body_end = code.len() as i64;
        ctx.frame_locals.insert(4, ("X".into(), "word".into()));
        Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn bounded_byte_step_skips_a_nested_guard() {
        let code = b"\x80\xbe\x00\xff\x00\x76\x06\xfe\x8e\x00\xff\xeb\x0b\x80\xbe\xff\xfe\x00\x76\x04\xfe\x8e\xff\xfe\x90";
        for (limit, branch, mode, text) in [
            (0, 0x76, 0x8e, "X > 0"), (12, 0x73, 0x86, "X < 12"),
            (0, 0x7d, 0x86, "ShortInt(X) < 0"), (255, 0x7e, 0x8e, "ShortInt(X) > -1"),
        ] {
            let mut bytes = *code;
            bytes[4] = limit;
            bytes[5] = branch;
            bytes[8] = mode;
            let check = |bytes: &[u8]| {
                let mut e = engine(bytes);
                e.ctx.frame_locals.insert(256, ("X".into(), "byte".into()));
                e.attempt_local_if(0);
                e
            };
            let e = check(&bytes);
            assert_eq!(e.found.conds[&0], (24, format!("  if {text} then"), 7));
            assert_eq!(e.found.elses[&0], (13, 24, 11));
            for (index, value) in [(8, mode ^ 8), (9, 1), (19, 3)] {
                let mut changed = bytes;
                changed[index] = value;
                assert!(!check(&changed).found.elses.contains_key(&0));
            }
            let mut entered = bytes.to_vec();
            entered.extend([0xeb, 0xec]);
            assert!(!check(&entered).found.elses.contains_key(&0));
        }
    }

    #[test]
    fn reset_keeps_the_immediate_store_and_lifts_the_stride() {
        let code = b"\x81\x7e\xfc\x00\x01\x75\x05\xc7\x46\xfc\x00\x00\x81\x46\xfc\x80\x00";
        let mut e = engine(code);
        assert_eq!(e.local_word_reset_guard(0), Some(2));
        assert_eq!(e.found.conds[&0], (12, "  if X = 256 then".into(), 7));
        assert!(!e.consumed.contains(&2));
        assert_eq!(e.local_word_stride(3), Some(4));
        assert_eq!(e.found.flats[&12].1, ["  Inc(X, 128);"]);
        for (index, value) in [(4, 0), (5, 0x74), (6, 4), (9, 0xfe), (10, 1)] {
            let mut changed = *code;
            changed[index] = value;
            assert_eq!(engine(&changed).local_word_reset_guard(0), None);
        }
        let mut entered = code.to_vec();
        entered.extend([0xeb, 0xf4]);
        assert_eq!(engine(&entered).local_word_reset_guard(0), None);
        assert_eq!(engine(b"\x81\x46\xfc\x7f\x00").local_word_stride(0), None);
    }

    #[test]
    fn unsigned_wrap_requires_matching_arms_and_private_else() {
        let code = b"\x83\x7e\xfc\x0a\x72\x06\x83\x6e\xfc\x0a\xeb\x05\x81\x46\xfc\x96\x00\x90";
        let mut e = engine(code);
        assert_eq!(e.local_word_wrap(0), Some(5));
        assert_eq!(e.found.flats[&0].1, ["  if X >= 10 then Dec(X, 10) else Inc(X, 150);"]);
        for (index, value) in [(4, 0x7c), (9, 11), (11, 4), (14, 0xfe), (15, 127)] {
            let mut changed = *code;
            changed[index] = value;
            assert_eq!(engine(&changed).local_word_wrap(0), None);
        }
        let mut entered = code.to_vec();
        entered.extend([0xeb, 0xf8]);
        assert_eq!(engine(&entered).local_word_wrap(0), None);
    }
}
