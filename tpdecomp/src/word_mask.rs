//! G+ DS word masks: a forward equality guard or an empty repeat
//! whose back edge reloads the variable on every iteration.
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::word_ref_entry;

impl Engine {
    pub(super) fn word_mask_test(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus {
            return None;
        }
        let code = self.insns.get(usize::try_from(pos).ok()?..)?.get(..4)?;
        let [load, and, test, jump] = code else { return None };
        let &[0xa1, lo, hi] = load.raw.as_slice() else { return None };
        let &[0x25, a, b] = and.raw.as_slice() else { return None };
        let &[0x75, rel] = jump.raw.as_slice() else { return None };
        let target = jump.branch_target?;
        let offset = u16::from_le_bytes([lo, hi]);
        let mask = u16::from_le_bytes([a, b]);
        if offset == u16::MAX || mask == 0 || target != jump.end() + i64::from(rel as i8)
            || jump.end() > self.ctx.body_end || code.windows(2).any(|p| p[0].end() != p[1].addr)
            || code[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let (name, kind) = word_ref_entry(&self.ctx, "mem", offset.into())?;
        if kind != "word" && !(kind == "integer" && mask <= i16::MAX as u16) {
            return None;
        }
        let stop = self.straight_group(pos, 4)?;
        match test.raw.as_slice() {
            &[0x3d, l, h] if target > jump.end() && target <= self.ctx.body_end => {
                let value = u16::from_le_bytes([l, h]);
                if value == 0 || value & mask != value || self.insns.get(stop as usize)?.addr != jump.end() {
                    return None;
                }
                let cond = format!("({name} and {mask}) = {value}");
                let got = ("reg".into(), 0, 1, false, 0, jump.mnemonic.clone(), target, jump.end() - load.addr);
                self.commit_cond(Some(got), pos, Some(&cond))
            }
            [0x09, 0xc0] if target == load.addr => {
                // Only the JNE may loop. checked_loop_ok also rejects raw
                // entries from outside and crossings of existing statements.
                let entries = self.jumpers.get(&target)?;
                if !entries.contains(&jump.addr)
                    || entries.iter().any(|&from| from >= target && from != jump.addr)
                    || !self.checked_loop_ok(target, stop - 1, jump.end()).ok()?
                {
                    return None;
                }
                let line = format!("  repeat until ({name} and {mask}) = 0;");
                if line.len() > STATEMENT_CAP {
                    return None;
                }
                self.commit_flat(pos, stop, line);
                Some(stop)
            }
            _ => None,
        }
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use crate::s1b::{Engine, RowVerdict, SpanCtx};

    fn scan(code: &[u8], kind: &str) -> Engine {
        let mut ctx = SpanCtx { g_plus: true, body_end: code.len() as i64, ..Default::default() };
        ctx.variables.insert(0, ("Flags".into(), kind.into()));
        Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, false)
    }

    // Static TPC 7.0 {$G+,S-}: if (W and 259) = 1 then Inc(W);
    // repeat until (W and 3) = 0;
    const GUARD: &[u8] = b"\xa1\0\0\x25\x03\x01\x3d\x01\0\x75\x04\xff\x06\0\0";
    const POLL: &[u8] = b"\xa1\0\0\x25\x03\0\x09\xc0\x75\xf6";

    #[test]
    fn guard_leaves_body_free_and_poll_reloads_the_word() {
        let mut e = scan(&[GUARD, POLL].concat(), "word");
        assert_eq!(e.attempt_range_test(0), RowVerdict::Commit(4));
        assert_eq!(e.found.conds[&0], (15, "  if (Flags and 259) = 1 then".into(), 11));
        assert_eq!(e.attempt_range_test(5), RowVerdict::Commit(9));
        assert_eq!(e.found.flats[&15].1, ["  repeat until (Flags and 3) = 0;"]);
        assert!(!e.consumed.contains(&4));
    }

    #[test]
    fn integer_guard_and_poll_leave_the_following_call_free() {
        let code = b"\xa1\0\0\x25\x02\0\x3d\x02\0\x75\x04\xff\x06\0\0\
                     \xa1\0\0\x25\x03\0\x09\xc0\x75\xf6\xe8\0\0";
        let mut e = scan(code, "integer");
        assert_eq!(e.word_mask_test(0), Some(4));
        assert_eq!(e.found.conds[&0].1, "  if (Flags and 2) = 2 then");
        assert_eq!(e.word_mask_test(5), Some(9));
        assert!(!e.consumed.contains(&9));
    }

    #[test]
    fn integer_and_high_word_bit_keep_their_width() {
        let mut e = scan(POLL, "integer");
        assert_eq!(e.word_mask_test(0), Some(4));
        let high = b"\xa1\0\0\x25\0\x80\x3d\0\x80\x75\x04\xff\x06\0\0";
        let mut e = scan(high, "word");
        assert_eq!(e.word_mask_test(0), Some(4));
        assert_eq!(e.found.conds[&0].1, "  if (Flags and 32768) = 32768 then");
        assert_eq!(scan(high, "integer").word_mask_test(0), None);
        assert_eq!(scan(GUARD, "byte").word_mask_test(0), None);
    }

    #[test]
    fn reject_invalid_masks_targets_and_alternate_entries() {
        for (src, at, byte) in [
            (GUARD, 7, 4), (GUARD, 7, 0), (GUARD, 10, 2), (GUARD, 10, 245),
            (POLL, 4, 0), (POLL, 6, 0x0b), (POLL, 8, 0x76), (POLL, 9, 0xf9),
        ] {
            let mut code = src.to_vec();
            code[at] = byte;
            let mut e = scan(&code, "word");
            assert_eq!(e.word_mask_test(0), None);
            assert!(e.found.flats.is_empty() && e.found.conds.is_empty() && e.consumed.is_empty());
        }
        for rel in [0, 3, 6, 8] {
            let mut e = scan(&[&[0x74, rel][..], POLL].concat(), "word");
            assert_eq!(e.word_mask_test(1), None);
        }
        let mut e = scan(POLL, "word");
        e.insns[1].reloc = true;
        assert_eq!(e.word_mask_test(0), None);
        e.insns[1].reloc = false;
        e.ctx.g_plus = false;
        assert_eq!(e.word_mask_test(0), None);
    }
}
