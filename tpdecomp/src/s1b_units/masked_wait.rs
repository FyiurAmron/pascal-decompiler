//! Short-circuit repeat exits and empty polling loops.
use super::{s1a, s1b_help, Engine, STATEMENT_CAP};

impl Engine {
    pub(super) fn masked_wait(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        // Empty loop: a true call skips the entire mask test, and a
        // failed equality retries the call itself.
        if let [call, test, yes, load, mask, cmp, retry, ..] = code {
            if call.far_call.is_some() && test.raw == [8, 0xc0] && yes.raw == [0x75, 11]
                && yes.branch_target == Some(retry.end()) && retry.raw == [0x75, 0xec]
                && retry.branch_target == Some(call.addr)
            {
                let &[0xa1, lo, hi] = load.raw.as_slice() else { return None };
                let &[0x25, a, b] = mask.raw.as_slice() else { return None };
                let bits = u16::from_le_bytes([a, b]);
                let (word, kind) = s1b_help::word_ref_entry(&self.ctx, "mem", u16::from_le_bytes([lo, hi]).into())?;
                let (_, args, 5, slots, function, Some(key)) = self.resolve_bool_call(pos)? else { return None };
                if cmp.raw != [0x3d, a, b] || !(1..=32767).contains(&bits)
                    || !matches!(kind.as_str(), "integer" | "word") || !args.is_empty() || !slots.is_empty()
                {
                    return None;
                }
                let line = format!("  repeat until {function} or (({word} and {bits}) = {bits});");
                let stop = self.commit_line(pos, self.straight_group(pos, 7)?, line)?;
                self.found.crossed.insert(key);
                return Some(stop);
            }
        }
        // A short JE retries directly; a distant retry needs JNE over
        // a near JMP. Only the latter adds a second exit to the poll.
        let [call, test, yes, cmp, rest @ ..] = code else { return None };
        let (prefix, back, exit_branch) = match rest {
            [back, ..] if yes.raw == [0x75, 6] && matches!(back.raw.as_slice(), [0x74, _]) =>
                (5, back, yes),
            [done, back, ..] if yes.raw == [0x75, 9] && done.raw == [0x75, 3]
                && matches!(back.raw.as_slice(), [0xe9, _, _]) && !s1a::shortenable_jump(back) =>
                (6, back, done),
            _ => return None,
        };
        let [load, mask, zero, jump, tail @ ..] = code.get(prefix..)? else { return None };
        let poll = pos + prefix as i64;
        let &[0x80, 0x7e, disp @ 128..=255, 0] = cmp.raw.as_slice() else { return None };
        let &[0xa1, lo, hi] = load.raw.as_slice() else { return None };
        let &[0x25, a, b] = mask.raw.as_slice() else { return None };
        let bits = u16::from_le_bytes([a, b]);
        let top = back.branch_target?;
        if call.far_call.is_none() || test.raw != [8, 0xc0] || zero.raw != [9, 0xc0]
            || yes.branch_target != Some(load.addr) || exit_branch.branch_target != Some(load.addr)
            || !(1..=32767).contains(&bits) || !self.loop_ok(top, pos, load.addr)
            || self.straight_group(pos, prefix)? != poll
        {
            return None;
        }
        let (_, args, 5, slots, function, Some(key)) = self.resolve_bool_call(pos)? else { return None };
        let (flag, ty) = self.ctx.frame_locals.get(&-i64::from(disp as i8))?;
        let (word, kind) = s1b_help::word_ref_entry(&self.ctx, "mem", u16::from_le_bytes([lo, hi]).into())?;
        if !args.is_empty() || !slots.is_empty() || ty != "byte" || !matches!(kind.as_str(), "integer" | "word") {
            return None;
        }
        let until = format!("  until {function} or ({flag} <> 0);");
        let (count, retry, line) = match jump.raw.as_slice() {
            [0x75, _] => (4, jump, format!("  repeat until ({word} and {bits}) = 0;")),
            [0x76, 2] => {
                let retry = tail.first()?;
                if jump.branch_target != Some(retry.end()) || !matches!(retry.raw.as_slice(), [0xeb, _]) {
                    return None;
                }
                (5, retry, format!("  while (Word({word}) and {bits}) > 0 do ;"))
            }
            _ => return None,
        };
        if until.len() > STATEMENT_CAP || retry.branch_target != Some(load.addr)
            || self.jumpers.get(&load.addr)?.iter().any(|a| ![yes.addr, exit_branch.addr, retry.addr].contains(a))
        {
            return None;
        }
        let (start, exit) = (call.addr, load.addr);
        let stop = self.straight_group(poll, count)?;
        self.commit_line(poll, stop, line)?;
        self.found.repeats.insert(start, (top, exit, until));
        self.found.crossed.insert(key);
        self.consumed.extend(pos..poll);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s1b::SpanCtx;

    fn engine(bytes: &[u8], relocation: i64) -> Engine {
        let mut ctx = SpanCtx { g_plus: true, body_end: bytes.len() as i64, ..Default::default() };
        ctx.entries.entry(1).or_default().insert(0, "Ready".into());
        ctx.cross_names.insert((1, 0), "U.Ready".into());
        ctx.cross_results.insert((1, 0), "Boolean".into());
        ctx.cross_bytes.insert(1 << 16, 0);
        ctx.cross_slots.insert((1, 0), vec![]);
        ctx.frame_locals.insert(2, ("Done".into(), "byte".into()));
        ctx.variables.insert(512, ("Flags".into(), "integer".into()));
        Engine::new(crate::s6::disassemble_rs(bytes, 0, &[relocation].into()), ctx, false)
    }

    fn scan(tail: &[u8]) -> Engine {
        let mut bytes = vec![0x90; 150];
        bytes.extend_from_slice(b"\x9a\0\0\x01\0\x08\xc0\x75\x09\x80\x7e\xfe\0\x75\x03\xe9\x58\xff");
        bytes.extend_from_slice(b"\xa1\0\x02\x25\x07\0\x09\xc0");
        bytes.extend_from_slice(tail);
        engine(&bytes, 153)
    }

    #[test]
    fn empty_wait_retries_the_call_and_tests_all_mask_bits() {
        let mut bytes = *b"\x9a\0\0\x01\0\x08\xc0\x75\x0b\xa1\0\x02\x25\x07\0\x3d\x07\0\x75\xec\x90";
        let mut e = engine(&bytes, 3);
        assert_eq!(e.masked_wait(0), Some(7));
        assert_eq!(e.found.flats[&0].1, ["  repeat until U.Ready or ((Flags and 7) = 7);"]);
        assert!(e.found.crossed.contains(&(1, 0)));
        let mut e = engine(&bytes, 3);
        e.jumpers.entry(9).or_default().push(20);
        assert_eq!(e.masked_wait(0), None);
        assert!(e.consumed.is_empty());
        bytes[16] = 3;
        assert_eq!(engine(&bytes, 3).masked_wait(0), None);
    }

    #[test]
    fn short_retry_skips_the_poll_on_zero() {
        let bytes = b"\x90\x9a\0\0\x01\0\x08\xc0\x75\x06\x80\x7e\xfe\0\x74\xf0\xa1\0\x02\x25\x07\0\x09\xc0\x75\xf6";
        let mut e = engine(bytes, 4);
        assert_eq!(e.masked_wait(1), Some(10));
        assert_eq!(e.found.repeats[&1], (0, 16, "  until U.Ready or (Done <> 0);".into()));
        assert_eq!(e.found.flats[&16].1, ["  repeat until (Flags and 7) = 0;"]);
        let mut e = engine(bytes, 4);
        e.jumpers.entry(16).or_default().push(0);
        assert_eq!(e.masked_wait(1), None);
        assert!(e.consumed.is_empty());
    }

    #[test]
    fn paired_waits_share_only_the_poll_entry() {
        let mut e = scan(b"\x75\xf6");
        assert_eq!(e.masked_wait(150), Some(160));
        assert_eq!(e.found.repeats[&150], (0, 168, "  until U.Ready or (Done <> 0);".into()));
        assert_eq!(e.found.flats[&168].1, ["  repeat until (Flags and 7) = 0;"]);
        let mut e = scan(b"\x76\x02\xeb\xf4");
        assert_eq!(e.masked_wait(150), Some(161));
        assert_eq!(e.found.flats[&168].1, ["  while (Word(Flags) and 7) > 0 do ;"]);
        let mut e = scan(b"\x75\xf7");
        assert_eq!(e.masked_wait(150), None);
        assert!(e.consumed.is_empty());
        let mut e = scan(b"\x75\xf6");
        e.jumpers.entry(168).or_default().push(10);
        assert_eq!(e.masked_wait(150), None);
    }
}
