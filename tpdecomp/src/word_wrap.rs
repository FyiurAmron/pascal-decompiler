use crate::s1b::{Engine, STATEMENT_CAP};

impl Engine {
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
