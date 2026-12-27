//! Captured byte tests sharing one static link in G+ code.

use super::{field, Engine};
use crate::s1b::STATEMENT_CAP;
use crate::s1b_help::{value_param, word_ref_entry};

impl Engine {
    // TPC forwards a Byte through AL/PUSH AX, but pushes a Word directly.
    // The branch skips the entire call, including all argument setup.
    fn captured_forward_call(&mut self, pos: i64, start: i64, join: i64, test: &str) -> Option<i64> {
        let mut at = start;
        let mut args = Vec::new();
        loop {
            let ins = self.insns.get(at as usize)?;
            if ins.addr >= join { return None; }
            let (offset, kind) = match ins.raw.as_slice() {
                [0x8a, 0x46, d @ 1..=127] if self.insns.get(at as usize + 1)?.raw == [0x50] => {
                    at += 1;
                    (*d, "Byte")
                }
                [0xff, 0x76, d @ 1..=127] => (*d, "Word"),
                [0x9a, _, _, _, _] if ins.reloc && ins.end() == join => break,
                _ => return None,
            };
            let (name, slot) = value_param(&self.ctx, offset.into())?;
            if slot.size != 2 || slot.typename != kind { return None; }
            args.push((name, kind));
            at += 1;
        }
        let call = &self.insns[at as usize];
        let key = call.far_call?;
        let slots = self.ctx.cross_slots.get(&key)?;
        if args.is_empty() || slots.len() != args.len() || self.ctx.cross_results.contains_key(&key)
            || self.ctx.declined_calls.contains_key(&call.addr)
            || self.ctx.unlifted_sites.contains(&call.addr) || self.label_addrs.contains(&call.addr)
            || self.insns[at as usize - 1].end() != call.addr
        {
            return None;
        }
        for (i, (slot, (_, kind))) in slots.iter().zip(&args).rev().enumerate() {
            if slot.offset != 6 + 2 * i as i64 || slot.size != 2 || slot.is_var || slot.is_link
                || slot.is_result || slot.typename != *kind
            {
                return None;
            }
        }
        self.far_span(pos, at)?;
        let name = self.ctx.cross_names.get(&key)?;
        let actuals = args.into_iter().map(|(name, _)| name).collect::<Vec<_>>().join(", ");
        let stop = self.commit_line(pos, at + 1, format!("  if {test} then {name}({actuals});"))?;
        self.found.crossed.insert(key);
        Some(stop)
    }

    // The following assignment reads the sample again. Leave it for the
    // normal copy recognizer; only the first three instructions repeat.
    pub(super) fn byte_poll_line(&self, start: i64) -> Option<String> {
        let [load, compare, back, reload, save, ..] = self.insns.get(start as usize..)? else {
            return None;
        };
        let &[0xa0, a, b] = load.raw.as_slice() else { return None };
        let &[0x3a, 6, c, d] = compare.raw.as_slice() else { return None };
        if back.raw != [0x74, 0xf7] || back.branch_target? != load.addr
            || reload.raw != load.raw || save.raw != [0xa2, c, d] || [a, b] == [c, d]
        {
            return None;
        }
        self.far_span(start, start + 5)?;
        self.straight_group(start, 5)?;
        // TPC widens mixed Byte/ShortInt comparisons.
        let global = |lo, hi| {
            let offset = i64::from(u16::from_le_bytes([lo, hi]));
            let (name, kind) = word_ref_entry(&self.ctx, "mem", offset)?;
            matches!(kind.as_str(), "byte" | "shortint").then_some(name)
        };
        let line = format!("  repeat until Byte({}) <> Byte({});", global(a, b)?, global(c, d)?);
        (line.len() <= STATEMENT_CAP).then_some(line)
    }

    pub(super) fn linked_byte_guard(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let depth = super::super::link_depth(code)?;
        let [cmp, skip, rest @ ..] = &code[depth..] else { return None };
        let join = skip.branch_target?;
        let indexed = rest.get(3).is_some_and(|push| matches!(push.raw.as_slice(), [0xff, 0x73 | 0xb3, ..]))
            && crate::index_expr::signed_byte_scale(rest, 7).is_some();
        let test = |cmp: &super::MInsn, skip: &super::MInsn| {
            if skip.branch_target != Some(join) {
                return None;
            }
            let op = match skip.raw.as_slice() {
                [0x74, 1..=127] => "<>",
                [0x75, 1..=127] => "=",
                _ => return None,
            };
            let disp = field(cmp, 0x80, 7, true)?;
            let name = match self.ancestor_local(depth, disp) {
                Some((name, kind)) if kind == "byte" => name,
                None if indexed => self.captured_element(depth, disp, 1)?,
                _ => return None,
            };
            Some(format!("{name} {op} {}", cmp.raw.last()?))
        };
        let first = test(cmp, skip)?;
        let (text, last, poll) = match rest {
            // IMUL DI,AX,stride replaces the link before the first
            // indexed PUSH. Leave the entire call to the argument scanner.
            _ if indexed => {
                let stop = self.take(pos, join - code[0].addr)?;
                let (call, args) = self.insns.get(pos as usize + depth + 2..stop as usize)?.split_last()?;
                if !matches!(call.raw.as_slice(), [0xe8, _, _]) || args.len() < 4
                    || args.iter().any(|i| i.branch_target.is_some())
                {
                    return None;
                }
                self.far_span(pos, stop)?;
                (first, skip, None)
            }
            [arg, ..] if matches!(arg.raw.as_slice(), [0x8a, 0x46, _] | [0xff, 0x76, _]) => {
                return self.captured_forward_call(pos, pos + depth as i64 + 2, join, &first);
            }
            [write, ..] if write.end() == join && super::store(write).is_some() => {
                let disp = field(cmp, 0x80, 7, true)?;
                if super::store(write)? != disp { return None }
                let (name, _) = self.ancestor_local(depth, disp)?;
                let stop = self.straight_group(pos, depth + 3)?;
                self.far_span(pos, stop)?;
                let line = format!("  if {first} then {name} := {};", write.raw.last()?);
                return self.commit_line(pos, stop, line);
            }
            // A call, LES or MOV DI,imm overwrites the cached static link.
            [other, branch, body, ..] if matches!(body.raw.as_slice(),
                [0x9a, _, _, _, _] | [0xc4, 0x3e, _, _] | [0xbf, _, _]) => {
                let second = test(other, branch)?;
                (format!("({first}) and ({second})"), branch, None)
            }
            // An earlier guard bypasses the link load, so the join cannot
            // rely on this DI. Leave the local and result stores to the
            // normal assignment scanner, which knows their Pascal types.
            [local, result, ..] if matches!(local.raw.as_slice(), [0xc6, 0x46, 128..=254, _])
                && matches!(result.raw.as_slice(), [0xc6, 0x46, 0xff, _])
                && result.end() == join
                && self.jumpers.get(&join)?.iter().any(|&from| from < code[0].addr) => {
                let stop = self.take(pos, join - code[0].addr)?;
                self.far_span(pos, stop)?;
                (first, skip, None)
            }
            [load, _, back, _, save, ..] => {
                if save.end() != join || self.jumpers.get(&load.addr)?.as_slice() != [back.addr] {
                    return None;
                }
                let start = pos + depth as i64 + 2;
                (first, skip, Some(self.byte_poll_line(start)?))
            }
            _ => return None,
        };
        let length = last.end() - code[0].addr;
        let stop = self.take(pos, length)?;
        self.far_span(pos, stop)?;
        let got = ("frame".into(), 0, 0, false, 1, last.mnemonic.clone(), join, length);
        let body = self.commit_cond_scoped(Some(got), pos, Some(&text), true, false)?;
        if let Some(line) = poll {
            self.commit_flat(body, body + 3, line);
            return Some(body + 3);
        }
        Some(body)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::scan;

    #[test]
    fn captured_test_shares_a_skip_over_local_and_result_stores() {
        let sample = || {
            let mut e = scan(b"\x36\x80\xbd\x00\xff\x05\x75\x08\xc6\x46\xfc\x01\xc6\x46\xff\x07");
            e.ctx.outer_frames.get_mut(&64).unwrap().insert(256, ("Mode".into(), "byte".into()));
            e.jumpers.get_mut(&87).unwrap().push(66);
            e
        };
        let mut e = sample();
        assert_eq!(e.unit_link_updates(0), Some(3));
        assert_eq!(e.found.conds[&68].1, "  if Mode = 5 then");
        assert!(!e.consumed.contains(&3));
        for case in 0..4 {
            let mut e = sample();
            match case {
                0 => { e.jumpers.get_mut(&87).unwrap().pop(); }
                1 => { e.jumpers.insert(83, vec![61]); }
                2 => e.insns[4].raw[2] = 0xfe,
                _ => e.insns[3].reloc = true,
            }
            assert_eq!(e.unit_link_updates(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn captured_unsigned_limit_skips_a_near_exit() {
        let sample = |branch, distance| {
            let mut code = vec![0x36, 0x80, 0x7d, 0xfe, 47, branch, 3, 0xe9, distance, 0];
            code.extend([0x90; 128]);
            scan(&code) // scan appends another four bytes before the epilogue
        };
        let mut e = sample(0x76, 132);
        assert_eq!(e.unit_link_updates(0), Some(4));
        assert_eq!(e.found.flats[&68].1, ["  if Count > 47 then Exit;"]);

        let mut entered = sample(0x76, 132);
        entered.jumpers.insert(entered.insns[3].addr, vec![61]);
        for mut bad in [sample(0x7e, 132), sample(0x76, 131), entered] {
            assert_eq!(bad.unit_link_updates(0), None);
            assert!(bad.consumed.is_empty());
        }
    }

    #[test]
    fn guarded_forwarding_needs_matching_value_slots_and_a_complete_call() {
        use crate::{s1b::Engine, s6::disassemble_rs};
        let bytes = b"\x8b\x7e\x04\x36\x80\x7d\xfe\x03\x74\x0c\
            \x8a\x46\x08\x50\xff\x76\x06\x9a\x10\x00\x02\x00";
        let mut ctx = scan(&[]).ctx;
        ctx.body_end = ctx.body_start + bytes.len() as i64;
        let mut slots = Vec::new();
        for (offset, kind) in [(8, "Byte"), (6, "Word")] {
            let mut slot = ctx.slots[0].clone();
            slot.is_link = false;
            slot.offset = offset;
            slot.typename = kind.into();
            slots.push(slot);
        }
        ctx.slots.splice(..0, slots.clone());
        let key = (2, 16);
        ctx.cross_names.insert(key, "Other.Send".into());
        ctx.cross_slots.insert(key, slots);
        for case in 0..6 {
            let code = disassemble_rs(bytes, ctx.body_start, &[ctx.body_end - 2].into());
            let mut e = Engine::new(code, ctx.clone(), true);
            match case {
                0 => e.ctx.slots[0].is_var = true,
                1 => e.ctx.cross_slots.get_mut(&key).unwrap()[1].typename = "Byte".into(),
                2 => e.insns[2].branch_target = Some(e.insns[6].addr),
                3 => e.insns[6].reloc = false,
                4 => { e.label_addrs.insert(e.insns[5].addr); }
                _ => {
                    assert_eq!(e.unit_link_updates(0), Some(7));
                    assert_eq!(e.found.flats[&68].1, ["  if Count <> 3 then Other.Send(A0, A1);"]);
                    assert!(e.found.crossed.contains(&key));
                    continue;
                }
            }
            assert_eq!(e.unit_link_updates(0), None);
            assert!(e.consumed.is_empty() && e.found.crossed.is_empty());
        }
    }

    #[test]
    fn captured_length_clear_needs_a_string_and_a_loop_reload() {
        let sample = |kind: &str, back| {
            let mut e = scan(&[0x36, 0xc6, 0x85, 0x00, 0xff, 0,
                0x8b, 0x7e, 4, 0xeb, back]);
            e.ctx.outer_frames.get_mut(&64).unwrap().insert(256, ("Text".into(), kind.into()));
            e
        };
        let mut e = sample("string", 0xfb);
        assert_eq!(e.unit_link_updates(0), Some(2));
        assert_eq!(e.found.flats[&68].1, ["  Text[0] := #0;"]);
        assert_eq!(sample("word", 0xfb).unit_link_updates(0), None);
        assert_eq!(sample("string", 0).unit_link_updates(0), None);
    }

    #[test]
    fn paired_guard_allows_address_argument_and_exit() {
        let code = b"\x36\x80\x7d\xfe\x00\x74\x13\x36\x80\x7d\xfd\x00\x75\x0c\
            \xbf\x10\x01\x1e\x57\x9a\x00\x00\x01\x00\xeb\x04";
        let mut e = scan(code);
        assert_eq!(e.unit_link_updates(0), Some(5));
        assert_eq!(e.found.conds[&68].1, "  if (Count <> 0) and (Row = 0) then");
        assert!(!e.consumed.contains(&5));
        for (index, replacement) in [(14, 0xbe), (25, 1)] {
            let mut bad = code.to_vec();
            bad[index] = replacement;
            assert_eq!(scan(&bad).unit_link_updates(0), None);
        }
    }

    #[test]
    fn poll_allows_loop_entry_but_keeps_the_reload_separate() {
        let sample = || {
            let mut e = scan(b"\xeb\x03\xfe\x46\xff\xa0\x10\x01\x3a\x06\x11\x01\
                \x74\xf7\xa0\x10\x01\xa2\x11\x01");
            e.ctx.variables.insert(272, ("Tick".into(), "shortint".into()));
            e.ctx.variables.insert(273, ("Saved".into(), "byte".into()));
            e
        };
        let mut e = sample();
        assert_eq!(e.unit_link_updates(3), Some(6));
        assert_eq!(e.found.flats[&76].1, ["  repeat until Byte(Tick) <> Byte(Saved);"]);
        assert!(!e.consumed.contains(&6));
        let mut bad = sample();
        bad.jumpers.insert(79, vec![71]);
        assert_eq!(bad.unit_link_updates(3), None);
    }

    #[test]
    fn paired_tests_need_one_join_and_a_fresh_di() {
        let code = b"\x36\x80\x7d\xfe\x00\x75\x0c\x36\x80\x7d\xfd\x03\x74\x05\x9a\x00\x00\x01\x00";
        let mut e = scan(code);
        assert_eq!(e.unit_link_updates(0), Some(5));
        assert_eq!(e.found.conds[&68].1, "  if (Count = 0) and (Row <> 3) then");
        for at in [6, 14] {
            let mut bad = code.to_vec();
            bad[at] ^= 1;
            assert_eq!(scan(&bad).unit_link_updates(0), None);
        }
    }

    #[test]
    fn guarded_poll_requires_private_back_edge_and_matching_save() {
        let sample = || {
            let mut e = scan(b"\x36\x80\xbd\x00\xff\x04\x74\x0f\xa0\x10\x01\x3a\x06\x11\x01\
                \x74\xf7\xa0\x10\x01\xa2\x11\x01");
            e.ctx.outer_frames.get_mut(&64).unwrap().insert(256, ("Mode".into(), "byte".into()));
            e.ctx.variables.insert(272, ("Tick".into(), "shortint".into()));
            e.ctx.variables.insert(273, ("Saved".into(), "byte".into()));
            e
        };
        let mut e = sample();
        assert_eq!(e.unit_link_updates(0), Some(6));
        assert_eq!(e.found.conds[&68].1, "  if Mode <> 4 then");
        assert_eq!(e.found.flats[&79].1, ["  repeat until Byte(Tick) <> Byte(Saved);"]);
        for case in 0..3 {
            let mut e = sample();
            match case {
                0 => e.jumpers.get_mut(&79).unwrap().push(0),
                1 => e.insns[7].raw[1] ^= 1,
                _ => e.ctx.variables.get_mut(&272).unwrap().1 = "word".into(),
            }
            assert_eq!(e.unit_link_updates(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn captured_clear_before_copy_needs_a_join() {
        let mut e = scan(b"\x36\xc6\x45\xfe\x00\xa0\x10\x01\xa2\x11\x01");
        assert_eq!(e.unit_link_updates(0), None);
        e.jumpers.insert(68, vec![61]);
        assert_eq!(e.unit_link_updates(0), Some(2));
        assert_eq!(e.found.flats[&68].1, ["  Count := 0;"]);
    }
}
