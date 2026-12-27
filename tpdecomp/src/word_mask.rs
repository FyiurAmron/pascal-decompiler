//! G+ byte and word masks: equality guards and word polling loops.
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::word_ref_entry;

impl Engine {
    pub(super) fn mask_test(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus {
            return None;
        }
        let code = self.insns.get(usize::try_from(pos).ok()?..)?.get(..4)?;
        let [load, and, test, jump] = code else { return None };
        let &[0x75, rel] = jump.raw.as_slice() else { return None };
        let target = jump.branch_target?;
        if target != jump.end() + i64::from(rel as i8)
            || jump.end() > self.ctx.body_end || code.windows(2).any(|p| p[0].end() != p[1].addr)
            || code[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let (name, mask, comparison) = match (load.raw.as_slice(), and.raw.as_slice()) {
            (&[0xa1, lo, hi], &[0x25, a, b]) => {
                let offset = u16::from_le_bytes([lo, hi]);
                let mask = u16::from_le_bytes([a, b]);
                let (name, kind) = word_ref_entry(&self.ctx, "mem", offset.into())?;
                if offset == u16::MAX || mask == 0
                    || !(kind == "word" || kind == "integer" && mask <= i16::MAX as u16)
                {
                    return None;
                }
                let comparison = match test.raw.as_slice() {
                    &[0x3d, l, h] => Some(u16::from_le_bytes([l, h])),
                    [0x09, 0xc0] => None,
                    _ => return None,
                };
                (name, mask, comparison)
            }
            ([0x8a, rest @ ..], &[0x24, mask]) => {
                let &[0x3c, value] = test.raw.as_slice() else { return None };
                let disp = super::displacement(rest)?;
                if disp >= 0 || (disp >= -128) != (rest.len() == 2) {
                    return None;
                }
                let (name, kind) = self.range_source(load)?;
                if kind != "byte" {
                    return None;
                }
                (name, u16::from(mask), Some(u16::from(value)))
            }
            _ => return None,
        };
        let stop = self.straight_group(pos, 4)?;
        match comparison {
            Some(value) if target > jump.end() && target <= self.ctx.body_end => {
                if value == 0 || value & mask != value || self.insns.get(stop as usize)?.addr != jump.end() {
                    return None;
                }
                let cond = format!("({name} and {mask}) = {value}");
                let got = ("reg".into(), 0, 1, false, 0, jump.mnemonic.clone(), target, jump.end() - load.addr);
                let origin = jump.addr;
                self.commit_cond(Some(got.clone()), pos, Some(&cond)).or_else(|| {
                    // The jump over the alternative belongs to this guard
                    // only if neither arm boundary needs its own label.
                    let tail = *self.by_addr.get(&target)? - 1;
                    if tail <= stop || self.jumpers.get(&target)?.as_slice() != [origin]
                        || self.label_addrs.contains(&self.insns[tail as usize].addr)
                    {
                        return None;
                    }
                    self.commit_cond_else(pos, &got, &cond)
                })
            }
            None if target < load.addr => {
                // A guarded body may skip directly to the reload. Keep the
                // guard and its statements independent of the until test.
                let line = format!("  until ({name} and {mask}) = 0;");
                if line.len() > STATEMENT_CAP || self.found.conds.get(&target)?.0 != load.addr
                    || self.jumpers.get(&target)?.iter().any(|&from| from >= target && from != jump.addr)
                    || self.jumpers.get(&load.addr)?.iter().any(|&from| !(target..load.addr).contains(&from))
                    || !self.loop_ok_with_entry(target, pos, jump.end(), true)
                {
                    return None;
                }
                self.found.repeats.insert(load.addr, (target, jump.end(), line));
                self.consumed.extend(pos..stop);
                Some(stop)
            }
            None if target == load.addr => {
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
    fn mask_guard_owns_only_the_skip_over_the_alternative() {
        let code = b"\xa1\0\0\x25\x02\0\x3d\x02\0\x75\x06\xff\x06\0\0\xeb\x04\xff\x0e\0\0\x90";
        let mut e = scan(code, "integer");
        assert_eq!(e.attempt_range_test(0), RowVerdict::Commit(4));
        assert_eq!(e.found.conds[&0], (21, "  if (Flags and 2) = 2 then".into(), 11));
        assert_eq!(e.found.elses[&0], (17, 21, 15));
        assert!(e.consumed.contains(&5));
        assert!(!e.consumed.contains(&4) && !e.consumed.contains(&6));
        for offset in [15, 17] {
            let mut e = scan(&[&[0x74, offset][..], code].concat(), "integer");
            assert_eq!(e.mask_test(1), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn guarded_poll_allows_a_short_entry_only_at_the_guard() {
        let mut code = [&[0x74, 1, 0x90][..], GUARD, POLL].concat();
        *code.last_mut().unwrap() = 0xe7;
        let mut e = scan(&code, "integer");
        assert_eq!(e.mask_test(2), Some(6));
        assert_eq!(e.attempt_range_test(7), RowVerdict::Commit(11));
        assert_eq!(e.found.repeats[&18], (3, 28, "  until (Flags and 3) = 0;".into()));
        assert!(!e.consumed.contains(&0) && !e.consumed.contains(&6));

        code[1] = 16; // external entry into the until test
        let mut e = scan(&code, "integer");
        assert_eq!(e.mask_test(2), Some(6));
        assert_eq!(e.mask_test(7), None);
        assert!(e.found.repeats.is_empty() && !e.consumed.contains(&7));
    }

    // Static TPC 7.0 {$G+,S-}, local Flags: Byte; Count: Word.
    const BYTE_GUARDS: &[u8] = b"\x8a\x46\xff\x24\x20\x3c\x20\x75\x03\xff\x46\xfc\
                                 \x8a\x46\xff\x24\x80\x3c\x80\x75\x03\xff\x46\xfc\
                                 \x8a\x46\xff\x24\x07\x3c\x03\x75\x03\xff\x46\xfc";

    #[test]
    fn adjacent_byte_masks_leave_each_increment_free() {
        let mut e = scan(BYTE_GUARDS, "word");
        e.ctx.frame_locals.insert(1, ("Bits".into(), "byte".into()));
        for (pos, addr, mask, value) in [(0, 0, 32, 32), (5, 12, 128, 128), (10, 24, 7, 3)] {
            assert_eq!(e.attempt_range_test(pos), RowVerdict::Commit(pos + 4));
            let line = format!("  if (Bits and {mask}) = {value} then");
            assert_eq!(e.found.conds[&addr], (addr + 12, line, addr + 9));
            assert!(!e.consumed.contains(&(pos + 4)));
        }
    }

    #[test]
    fn byte_guard_needs_unsigned_local_and_matching_al_compare() {
        for kind in ["shortint", "char", "word"] {
            let mut e = scan(BYTE_GUARDS, "word");
            e.ctx.frame_locals.insert(1, ("Bits".into(), kind.into()));
            assert_eq!(e.mask_test(0), None);
        }
        for (at, byte) in [(3, 0x0c), (5, 0x34), (6, 0), (6, 1), (8, 2)] {
            let mut code = BYTE_GUARDS.to_vec();
            code[at] = byte;
            let mut e = scan(&code, "word");
            e.ctx.frame_locals.insert(1, ("Bits".into(), "byte".into()));
            assert_eq!(e.mask_test(0), None);
            assert!(e.found.conds.is_empty() && e.consumed.is_empty());
        }
    }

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
        assert_eq!(e.mask_test(0), Some(4));
        assert_eq!(e.found.conds[&0].1, "  if (Flags and 2) = 2 then");
        assert_eq!(e.mask_test(5), Some(9));
        assert!(!e.consumed.contains(&9));
    }

    #[test]
    fn integer_and_high_word_bit_keep_their_width() {
        let mut e = scan(POLL, "integer");
        assert_eq!(e.mask_test(0), Some(4));
        let high = b"\xa1\0\0\x25\0\x80\x3d\0\x80\x75\x04\xff\x06\0\0";
        let mut e = scan(high, "word");
        assert_eq!(e.mask_test(0), Some(4));
        assert_eq!(e.found.conds[&0].1, "  if (Flags and 32768) = 32768 then");
        assert_eq!(scan(high, "integer").mask_test(0), None);
        assert_eq!(scan(GUARD, "byte").mask_test(0), None);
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
            assert_eq!(e.mask_test(0), None);
            assert!(e.found.flats.is_empty() && e.found.conds.is_empty() && e.consumed.is_empty());
        }
        for rel in [0, 3, 6, 8] {
            let mut e = scan(&[&[0x74, rel][..], POLL].concat(), "word");
            assert_eq!(e.mask_test(1), None);
        }
        let mut e = scan(POLL, "word");
        e.insns[1].reloc = true;
        assert_eq!(e.mask_test(0), None);
        e.insns[1].reloc = false;
        e.ctx.g_plus = false;
        assert_eq!(e.mask_test(0), None);
    }
}
