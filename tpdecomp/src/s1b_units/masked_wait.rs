//! Short-circuit repeat exits and polling loops.
use super::{s1a, s1b_help, Engine, STATEMENT_CAP};

impl Engine {
    fn bare_cross_boolean(&self, pos: i64) -> Option<(String, (i64, i64))> {
        let (_, args, 5, slots, name, Some(key)) = self.resolve_bool_call(pos)? else { return None };
        (args.is_empty() && slots.is_empty()).then_some((name, key))
    }

    // The second call is evaluated once per iteration. Its declared Boolean
    // result occupies AL; Byte preserves the full value tested by CMP AL,k.
    fn guarded_call_loop(&mut self, pos: i64) -> Option<i64> {
        let [call, test, done, read, cmp, skip, ..] = self.insns.get(pos as usize..)? else { return None };
        let &[0x3c, value @ 1..=255] = cmp.raw.as_slice() else { return None };
        if call.far_call.is_none() || !call.reloc || read.far_call.is_none() || !read.reloc
            || test.raw != [8, 0xc0] || !matches!(done.raw.as_slice(), [0x74, 1..=127])
            || !matches!(skip.raw.as_slice(), [0x75, 1..=127])
        {
            return None;
        }
        let exit = done.branch_target?;
        let back = self.checked_loop_back(call.addr, read.addr, exit, None)?;
        let jump = &self.insns[back as usize];
        if skip.branch_target != Some(jump.addr) || self.consumed.contains(&back)
            || self.ctx.unlifted_sites.contains(&jump.addr) || self.cond_crossed(call.addr, exit)
            || self.jumpers.get(&jump.addr)?.iter().any(|&a| a < skip.addr || a >= jump.addr)
        {
            return None;
        }
        let stop = self.straight_group(pos, 6)?;
        s1a::check_then_body(&self.insns, pos + 3, 3, jump.addr, self.ctx.body_end,
            &self.by_addr, &self.label_addrs, &self.jumpers, false, false)?;
        let (ready, test_key) = self.bare_cross_boolean(pos)?;
        let (next, read_key) = self.bare_cross_boolean(pos + 3)?;
        let header = format!("  while {ready} do");
        let guard = format!("  if Byte({next}) = {value} then");
        if header.len().max(guard.len()) > STATEMENT_CAP { return None; }
        self.found.conds.insert(call.addr, (exit, header, read.addr));
        self.found.conds.insert(read.addr, (jump.addr, guard, skip.end()));
        self.found.crossed.extend([test_key, read_key]);
        self.consumed.extend(pos..stop);
        self.consumed.insert(back);
        self.found.dropped.insert(back);
        Some(stop)
    }

    pub(super) fn masked_wait(&mut self, pos: i64) -> Option<i64> {
        if let Some(stop) = self.guarded_call_loop(pos) { return Some(stop); }
        let code = self.insns.get(pos as usize..)?;
        // A single call forms the body of the while loop. Consume only
        // the while loop so the next poll can own its separate back edge.
        if let [call, test, done, body, back, ..] = code {
            if call.far_call.is_some() && body.far_call.is_some()
                && call.reloc && body.reloc && test.raw == [8, 0xc0]
                && done.raw == [0x74, 7] && done.branch_target == Some(back.end())
                && back.raw == [0xeb, 0xf0] && back.branch_target == Some(call.addr)
                && back.end() <= self.ctx.body_end && self.loop_ok(call.addr, pos + 4, back.end())
            {
                let (ready, test_key) = self.bare_cross_boolean(pos)?;
                let (read, body_key) = self.bare_cross_boolean(pos + 3)?;
                let line = format!("  while {ready} do {read};");
                let stop = self.commit_line(pos, self.straight_group(pos, 5)?, line)?;
                self.found.crossed.extend([test_key, body_key]);
                return Some(stop);
            }
        }
        // A true call skips the entire mask test. TPC uses OR AX,AX
        // and JBE for an unsigned comparison against zero.
        if let [call, test, yes, load, mask, cmp, branch, tail @ ..] = code {
            if call.far_call.is_some() && test.raw == [8, 0xc0]
                && matches!(yes.raw.as_slice(), [0x75, _]) && yes.branch_target == Some(branch.end())
            {
                let &[0xa1, lo, hi] = load.raw.as_slice() else { return None };
                let &[0x25, a, b] = mask.raw.as_slice() else { return None };
                let bits = u16::from_le_bytes([a, b]);
                let (word, kind) = s1b_help::word_ref_entry(&self.ctx, "mem", u16::from_le_bytes([lo, hi]).into())?;
                let (_, args, 5, slots, function, Some(key)) = self.resolve_bool_call(pos)? else { return None };
                if !(1..=32767).contains(&bits)
                    || !matches!(kind.as_str(), "integer" | "word") || !args.is_empty() || !slots.is_empty()
                {
                    return None;
                }
                let condition = match branch.raw.as_slice() {
                    [0x75, _] if cmp.raw == [0x3d, a, b] => format!("({word} and {bits}) = {bits}"),
                    [0x76, _] if cmp.raw == [9, 0xc0] && call.reloc => format!("(Word({word}) and {bits}) > 0"),
                    _ => return None,
                };
                let body = self.straight_group(pos, 7)?;
                let stop = if branch.branch_target == Some(call.addr) {
                    let line = format!("  repeat until {function} or ({condition});");
                    self.commit_line(pos, body, line)?
                } else if branch.raw == [0x76, 6]
                    && tail.get(2).is_some_and(|back| back.branch_target == Some(call.addr))
                {
                    // In a while loop JNE enters the child call, JBE skips it
                    // and the short back edge. Only JNE may enter the body.
                    let [push, _, back, ..] = tail else { return None };
                    if branch.branch_target != Some(back.end())
                        || push.raw != [0x55] || self.jumpers.get(&push.addr)?.as_slice() != [yes.addr]
                        || !matches!(back.raw.as_slice(), [0xeb, _])
                        || back.end() > self.ctx.body_end || !self.loop_ok(call.addr, body + 2, back.end())
                    {
                        return None;
                    }
                    let (target, 4) = self.unit_link_call(body)? else { return None };
                    let child = s1b_help::own_name(&self.ctx, target);
                    let line = format!("  while {function} or ({condition}) do {child};");
                    if line.len() > STATEMENT_CAP { return None; }
                    let stop = self.straight_group(body, 3)?;
                    self.commit_flat(pos, stop, line);
                    stop
                } else {
                    // A forward jump over the else arm distinguishes this
                    // from the back edge of a polling loop. The then arm
                    // may also have an early Exit before the jump.
                    if !matches!(branch.raw.as_slice(), [0x76, 1..=127]) { return None; }
                    let header = ("word".into(), 0, 0, true, 0, branch.mnemonic.clone(),
                        branch.branch_target?, branch.end() - call.addr);
                    self.commit_cond_else(pos, &header, &format!("{function} or ({condition})"))?
                };
                self.found.crossed.insert(key);
                return Some(stop);
            }
        }
        // A short JE retries directly; a distant retry needs JNE over
        // a near JMP. Only the latter adds a second exit to the poll.
        let [call, test, yes, cmp, rest @ ..] = code else { return None };
        // A deep local adds one byte to the comparison. Check the first
        // JNE's destination against the poll below, not a fixed skip size.
        if !matches!(yes.raw.as_slice(), [0x75, _]) { return None; }
        let (_, depth, 0, _, 0, _, _, _) = s1a::local_cmp_cond(&self.insns, pos + 3)? else { return None };
        if cmp.raw.len() == 5 && depth <= 128 { return None; }
        let (prefix, back, exit_branch) = match rest {
            [back, ..] if matches!(back.raw.as_slice(), [0x74, _]) =>
                (5, back, yes),
            [done, back, ..] if done.raw == [0x75, 3]
                && matches!(back.raw.as_slice(), [0xe9, _, _]) && !s1a::shortenable_jump(back) =>
                (6, back, done),
            _ => return None,
        };
        let [load, mask, zero, jump, tail @ ..] = code.get(prefix..)? else { return None };
        let poll = pos + prefix as i64;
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
        let (flag, ty) = self.ctx.frame_locals.get(&depth)?;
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
        with_calls(bytes, &[relocation])
    }

    fn with_calls(bytes: &[u8], relocations: &[i64]) -> Engine {
        let mut ctx = SpanCtx { g_plus: true, body_end: bytes.len() as i64, ..Default::default() };
        ctx.entries.entry(1).or_default().insert(0, "Ready".into());
        ctx.cross_names.insert((1, 0), "U.Ready".into());
        ctx.cross_results.insert((1, 0), "Boolean".into());
        ctx.cross_bytes.insert(1 << 16, 0);
        ctx.cross_slots.insert((1, 0), vec![]);
        ctx.frame_locals.insert(2, ("Done".into(), "byte".into()));
        ctx.variables.insert(512, ("Flags".into(), "integer".into()));
        ctx.entries.entry(1).or_default().insert(8, "Drain".into());
        ctx.cross_names.insert((1, 8), "U.Drain".into());
        ctx.cross_results.insert((1, 8), "Boolean".into());
        ctx.cross_bytes.insert((1 << 16) | 8, 0);
        ctx.cross_slots.insert((1, 8), vec![]);
        Engine::new(crate::s6::disassemble_rs(bytes, 0, &relocations.iter().copied().collect()), ctx, false)
    }

    #[test]
    fn while_call_guards_a_private_result_with_a_second_call() {
        let bytes = b"\x9a\0\0\x01\0\x08\xc0\x74\x0f\x9a\x08\0\x01\0\x3c\x2a\x75\x04\
                      \xc6\x46\xff\0\xeb\xe8";
        let mut e = with_calls(bytes, &[3, 12]);
        e.ctx.bundle_rows = true;
        e.ctx.spans.push(0);
        e.ctx.funct = Some("Boolean".into());
        e.ctx.results.insert(0, "Boolean".into());
        assert_eq!(e.masked_wait(0), Some(6));
        assert_eq!(e.found.conds[&0], (24, "  while U.Ready do".into(), 9));
        assert_eq!(e.found.conds[&9], (22, "  if Byte(U.Drain) = 42 then".into(), 18));
        assert!(e.found.dropped.contains(&7));
        assert!(e.found.crossed.contains(&(1, 0)) && e.found.crossed.contains(&(1, 8)));
        assert_eq!(e.attempt_byte_const(6), crate::s1b::RowVerdict::Commit(7));
        assert_eq!(e.found.flats[&18].1, ["  P0000 := False;"]);

        let mut e = with_calls(bytes, &[3, 12]);
        e.jumpers.entry(22).or_default().push(25);
        assert_eq!(e.masked_wait(0), None);
        assert!(e.consumed.is_empty() && e.found.crossed.is_empty());
        let mut e = with_calls(bytes, &[3, 12]);
        e.ctx.cross_results.insert((1, 8), "Word".into());
        assert_eq!(e.masked_wait(0), None);
        assert!(e.found.conds.is_empty() && e.found.dropped.is_empty());
    }

    #[test]
    fn boolean_parameter_selects_a_call_or_a_poll_with_an_internal_retry() {
        let bytes = b"\x80\x7e\x06\0\x74\x08\x6a\x07\x0e\xe8\x34\0\xeb\x13\
                      \x9a\0\0\x01\0\x08\xc0\x75\x0a\xa1\0\x02\x25\x05\0\x09\xc0\x76\xed\x90";
        let mut e = engine(bytes, 17);
        e.ctx.slots.push(crate::model::ParamSlotMirror {
            offset: 6, size: 2, typename: "Boolean".into(), capacity: None,
            is_link: false, is_result: false, is_var: false,
        });
        e.jumpers.entry(14).or_default().push(33);
        assert_eq!(e.attempt_param_cond(0), crate::s1b::RowVerdict::Next);
        e.jumpers.get_mut(&14).unwrap().pop();
        assert_eq!(e.attempt_param_cond(0), crate::s1b::RowVerdict::Commit(2));
        assert_eq!(e.found.elses[&0], (14, 33, 12));
        assert_eq!(e.masked_wait(6), Some(13));
    }

    #[test]
    fn while_call_leaves_the_following_mask_poll_independent() {
        let bytes = b"\x9a\0\0\x01\0\x08\xc0\x74\x07\x9a\x08\0\x01\0\xeb\xf0\
                      \xa1\0\x02\x25\x03\0\x09\xc0\x75\xf6";
        let mut e = with_calls(bytes, &[3, 12]);
        assert_eq!(e.masked_wait(0), Some(5));
        assert_eq!(e.found.flats[&0].1, ["  while U.Ready do U.Drain;"]);
        assert!(e.found.crossed.contains(&(1, 0)) && e.found.crossed.contains(&(1, 8)));
        assert_eq!(e.attempt_range_test(5), crate::s1b::RowVerdict::Commit(9));
        assert_eq!(e.found.flats[&16].1, ["  repeat until (Flags and 3) = 0;"]);

        assert_eq!(engine(bytes, 3).masked_wait(0), None);
        let mut e = with_calls(bytes, &[3, 12]);
        e.jumpers.entry(9).or_default().push(24);
        assert_eq!(e.masked_wait(0), None);
        assert!(e.consumed.is_empty() && e.found.crossed.is_empty());
    }

    fn scan(tail: &[u8]) -> Engine {
        let mut bytes = vec![0x90; 150];
        bytes.extend_from_slice(b"\x9a\0\0\x01\0\x08\xc0\x75\x09\x80\x7e\xfe\0\x75\x03\xe9\x58\xff");
        bytes.extend_from_slice(b"\xa1\0\x02\x25\x07\0\x09\xc0");
        bytes.extend_from_slice(tail);
        engine(&bytes, 153)
    }

    #[test]
    fn unsigned_guard_preserves_an_else_arm_after_exit() {
        let bytes = b"\x9a\0\0\x01\0\x08\xc0\x75\x0a\xa1\0\x02\x25\x05\0\x09\xc0\x76\x05\
                      \x90\xeb\x04\xeb\x01\x90\x90";
        let mut e = engine(bytes, 3);
        assert_eq!(e.masked_wait(0), Some(7));
        assert_eq!(e.found.conds[&0], (25, "  if U.Ready or ((Word(Flags) and 5) > 0) then".into(), 19));
        assert_eq!(e.found.elses[&0], (24, 25, 22));
        assert!(e.found.crossed.contains(&(1, 0)));
        assert!(!e.consumed.contains(&7) && e.consumed.contains(&9));

        for (index, replacement) in [(8, 9), (17, 0x7e), (18, 0), (18, 2), (23, 0)] {
            let mut wrong = *bytes;
            wrong[index] = replacement;
            let mut e = engine(&wrong, 3);
            assert_eq!(e.masked_wait(0), None);
            assert!(e.consumed.is_empty() && e.found.crossed.is_empty());
        }
        let mut e = engine(bytes, 3);
        e.jumpers.entry(9).or_default().push(24);
        assert_eq!(e.masked_wait(0), None);
    }

    #[test]
    fn masked_while_has_a_private_child_call() {
        let bytes = b"\x9a\0\0\x01\0\x08\xc0\x75\x0a\xa1\0\x02\x25\x05\0\x09\xc0\x76\x06\
                      \x55\xe8\xe9\0\xeb\xe7";
        let setup = |bytes: &[u8]| {
            let mut e = engine(bytes, 3);
            e.ctx.spans = vec![0, 256];
            e.ctx.nested_owners.insert(256, 0);
            e.ctx.params.insert(256, vec![crate::model::ParamSlotMirror {
                offset: 4, size: 2, is_link: true, typename: "Word".into(),
                is_result: false, is_var: false, capacity: None,
            }]);
            e
        };
        let mut e = setup(bytes);
        assert_eq!(e.masked_wait(0), Some(10));
        assert_eq!(e.found.flats[&0].1, ["  while U.Ready or ((Word(Flags) and 5) > 0) do P0100;"]);
        assert!(e.found.crossed.contains(&(1, 0)));
        for index in [8, 17, 18, 19, 24] {
            let mut wrong = *bytes;
            wrong[index] ^= 1;
            assert_eq!(setup(&wrong).masked_wait(0), None);
        }
        let mut e = setup(bytes);
        e.ctx.nested_owners.insert(256, 1);
        assert_eq!(e.masked_wait(0), None);
        let mut e = setup(bytes);
        e.jumpers.entry(19).or_default().push(30);
        assert_eq!(e.masked_wait(0), None);
        assert!(e.consumed.is_empty() && e.found.crossed.is_empty());
    }

    #[test]
    fn unsigned_wait_releases_the_next_loop_entry() {
        let mut bytes = *b"\x9a\0\0\x01\0\x08\xc0\x75\x0a\xa1\0\x02\x25\x05\0\x09\xc0\x76\xed\
                           \x9a\0\0\x01\0\x08\xc0\x74\x07\x9a\x08\0\x01\0\xeb\xf0\
                           \xa1\0\x02\x25\x05\0\x09\xc0\x75\xf6";
        let mut e = with_calls(&bytes, &[3, 22, 31]);
        assert_eq!(e.masked_wait(0), Some(7));
        assert_eq!(e.found.flats[&0].1, ["  repeat until U.Ready or ((Word(Flags) and 5) > 0);"]);
        assert_eq!(e.masked_wait(7), Some(12));
        assert_eq!(e.attempt_range_test(12), crate::s1b::RowVerdict::Commit(16));

        for (index, replacement) in [(8, 9), (17, 0x7e), (18, 0xee)] {
            let original = bytes[index];
            bytes[index] = replacement;
            let mut e = engine(&bytes, 3);
            assert_eq!(e.masked_wait(0), None);
            assert!(e.consumed.is_empty() && e.found.crossed.is_empty());
            bytes[index] = original;
        }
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
    fn deep_flag_extends_the_skip_to_the_poll() {
        let mut bytes = vec![0x90; 150];
        bytes.extend_from_slice(b"\x9a\0\0\x01\0\x08\xc0\x75\x0a\x80\xbe\x70\xff\0\x75\x03\xe9\x57\xff");
        bytes.extend_from_slice(b"\xa1\0\x02\x25\x07\0\x09\xc0\x75\xf6");
        let run = |bytes: &[u8]| {
            let mut e = engine(bytes, 153);
            e.ctx.frame_locals.insert(144, ("Flag".into(), "byte".into()));
            let stop = e.masked_wait(150);
            (stop, e)
        };
        let (stop, e) = run(&bytes);
        assert_eq!(stop, Some(160));
        assert_eq!(e.found.repeats[&150], (0, 169, "  until U.Ready or (Flag <> 0);".into()));
        assert_eq!(e.found.flats[&169].1, ["  repeat until (Flags and 7) = 0;"]);
        bytes[158] = 9;
        let (stop, e) = run(&bytes);
        assert_eq!(stop, None);
        assert!(e.consumed.is_empty() && e.found.crossed.is_empty());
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
