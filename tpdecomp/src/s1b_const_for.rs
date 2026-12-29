//! Constant-bound loops with a frame counter.
use crate::s1b::Engine;

impl Engine {
    // G+ short Byte loops around one or more near calls. Leave argument
    // expressions and static links to the ordinary call recognizers.
    pub(super) fn byte_call_for(&mut self, pos: i64) -> Option<i64> {
        let head = pos as usize;
        let (start, depth, guard) = match self.insns.get(head)?.raw.as_slice() {
            [0xc6, ..] => (head, crate::s1a::frame_byte_const(&self.insns[head])?.0, None),
            _ => {
                let (start, text, limit, exit) = self.row_length_start(pos)?;
                let &[0x88, 0x46, disp @ 128..=255] = self.insns.get(start)?.raw.as_slice() else { return None };
                if self.insns[head + 1..=start].iter().any(|i| self.label_addrs.contains(&i.addr)) {
                    return None;
                }
                (start, 256 - i64::from(disp), Some((text, limit, exit)))
            }
        };
        let [init, skip, step] = self.insns.get(start..start + 3)? else { return None };
        let entry = self.insns[head].addr;
        let operand = if guard.is_some() {
            &init.raw[1..]
        } else {
            &init.raw[1..init.raw.len() - 1]
        };
        let (counter, kind) = self.ctx.frame_locals.get(&depth)?;
        if !self.ctx.g_plus || kind != "byte" || (depth <= 128) != (operand.len() == 2)
            || skip.raw != [0xeb, step.raw.len() as u8]
            || step.raw.strip_prefix(&[0xfe])? != operand || skip.branch_target != Some(step.end())
            || self.label_addrs.contains(&skip.addr)
        {
            return None;
        }
        let &[origin] = self.jumpers.get(&step.addr)?.as_slice() else { return None };
        let back = *self.by_addr.get(&origin)? as usize;
        if back <= start + 4 { return None }
        let [call, cmp, jump] = self.insns.get(back - 2..=back)? else { return None };
        let [0x80, mode, rest @ ..] = cmp.raw.as_slice() else { return None };
        let &[limit] = rest.strip_prefix(&operand[1..])? else { return None };
        let first = match &guard {
            Some((text, expected, exit)) if *expected == limit && *exit == jump.end() => text.clone(),
            None => {
                let initial = *init.raw.last()?;
                if initial > limit { return None }
                initial.to_string()
            }
            _ => return None,
        };
        if *mode != (operand[0] | 0x38)
            || !matches!(jump.raw.as_slice(), [0x75, _]) || jump.branch_target != Some(step.addr)
            || self.take(pos, jump.end() - entry)? != back as i64 + 1
            || self.insns[head..=back].windows(2).any(|p| p[0].end() != p[1].addr)
            || self.insns[head..=back].iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || self.jumpers.get(&step.end())?.as_slice() != [skip.addr]
        {
            return None;
        }
        let header = format!("  for {counter} := {first} to {limit} do");
        if header.len() > crate::s1b::STATEMENT_CAP { return None }
        if guard.is_none() && call.raw.first() == Some(&0xe9) {
            return self.nested_exit_for(pos, back, depth, header);
        }
        let &[0x46, disp] = operand else { return None };
        if call.raw.first() == Some(&0x75) && guard.is_none() && init.raw[3] > 0 {
            return self.counted_rows(pos, back, depth, header);
        }
        if call.raw.first() != Some(&0xe8)
            || self.insns[start + 4..=back].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        // Only register arithmetic, frame reads, pushes and calls. In
        // particular no counter store, address escape or extra branch.
        let mut read = false;
        for ins in &self.insns[start + 3..back - 1] {
            match ins.raw.as_slice() {
                [0x8a, 0x46, off] => read |= *off == disp,
                [0x05 | 0x2d, _, _] if guard.is_some() => {}
                [0x30, 0xe4] | [0x6b, 0xc0, _] | [0xc1, 0xe0, _]
                | [0x50 | 0x57] | [0x6a, _] | [0x68, _, _]
                | [0x8b, 0x7e, 4] | [0xe8, _, _] => {}
                _ => return None,
            }
        }
        if !read { return None }
        self.found.fors.insert(entry, (step.end(), cmp.addr, jump.end(), header,
            Some(depth), false, None));
        let body = start as i64 + 3;
        self.consumed.extend(pos..body);
        self.consumed.extend(back as i64 - 1..=back as i64);
        Some(body)
    }

    // The child can read the counter through the static link. TPC emits
    // JNE over a near Exit, then compares the counter on the success path.
    fn nested_exit_for(&mut self, pos: i64, back: usize, depth: i64, header: String) -> Option<i64> {
        let body = pos as usize + 3;
        let [push, _, test, ok, exit, cmp, jump] = self.insns.get(body..=back)? else { return None };
        if push.raw != [0x55] || test.raw != [0x08, 0xc0] || ok.raw != [0x75, 3]
            || ok.branch_target != Some(cmp.addr) || self.jumpers.get(&cmp.addr)?.as_slice() != [ok.addr]
            || !matches!(exit.raw.as_slice(), [0xe9, _, _]) || crate::s1a::shortenable_jump(exit)
            || exit.branch_target != Some(self.ctx.body_end) || self.ctx.body_end <= jump.end()
            || self.insns[body + 1..=back].iter().any(|i| i.addr != cmp.addr && self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let (target, _) = self.scalar_link_target(body)?;
        let [link] = self.ctx.params.get(&target)?.as_slice() else { return None };
        if !link.is_link || link.offset != 4 || link.size != 2 || link.is_result || link.is_var
            || self.ctx.results.get(&target)? != "Boolean" || self.ctx.constructors.contains(&target)
            || self.ctx.declined_calls.contains_key(&target)
        {
            return None;
        }
        let name = crate::s1b_help::own_name(&self.ctx, target);
        let line = format!("  if not {name} then Exit;");
        if line.len() > crate::s1b::STATEMENT_CAP { return None }
        self.found.flats.insert(push.addr, (cmp.addr, vec![line]));
        self.found.fors.insert(self.insns[pos as usize].addr, (push.addr, cmp.addr, jump.end(),
            header, Some(depth), false, None));
        self.consumed.extend(pos..=back as i64);
        Some(back as i64 + 1)
    }

    pub(super) fn constant_word_for(&mut self, pos: i64) -> Option<i64> {
        let start = pos as usize;
        let init = self.insns.get(start)?;
        // G+ initializes a zero Word with XOR AX,AX; MOV [BP+d],AX.
        // The store uses the same operand as the immediate form.
        let (depth, first, operand, head) = if init.raw == [0x31, 0xc0] {
            let store = self.insns.get(start + 1)?;
            if !self.ctx.g_plus || store.addr != init.end() || self.label_addrs.contains(&store.addr)
                || self.ctx.unlifted_sites.contains(&store.addr)
            {
                return None;
            }
            (self.frame_disp(pos + 1, 0x89, 0)?, 0, &store.raw[1..], 4)
        } else {
            let (depth, first, _) = crate::s1a::frame_word_const(init)?;
            if first == 0 { return None }
            (depth, first, &init.raw[1..init.raw.len() - 2], 3)
        };
        let body = start + head;
        let [skip, step] = self.insns.get(body - 2..body)? else { return None };
        // MOV, INC/DEC and CMP share the BP displacement. Only their
        // opcode extensions differ: /0, /0 or /1, and /7 respectively.
        let (counter, kind) = self.ctx.frame_locals.get(&depth)?;
        let [0xff, mode, disp @ ..] = step.raw.as_slice() else { return None };
        let down = *mode == operand[0] | 8;
        if depth < 2 || (depth <= 128) != (operand.len() == 2)
            || !(kind == "word" || kind == "integer" && (depth > 128 || self.ctx.g_plus) && first == 1)
            || (!down && *mode != operand[0]) || disp != &operand[1..]
            || down && (!self.ctx.g_plus || kind != "word" || first == 0)
            || skip.raw != [0xeb, step.raw.len() as u8]
            || skip.branch_target != Some(step.end()) || self.label_addrs.contains(&skip.addr)
        {
            return None;
        }
        // Only the near back edge may enter the step. TPC emits
        // JE +3 around it, leaving any subsequent transfer independent.
        let &[origin] = self.jumpers.get(&step.addr)?.as_slice() else { return None };
        let back = *self.by_addr.get(&origin)? as usize;
        if back <= body + 2 { return None; }
        let tail = back - 2;
        let [cmp, done, jump] = self.insns.get(tail..=back)? else { return None };
        if (first == 0 || down) && (crate::s1a::shortenable_jump(jump)
            || self.insns[start..=back].windows(2).any(|p| p[0].end() != p[1].addr))
        {
            return None;
        }
        let [opcode, mode, rest @ ..] = cmp.raw.as_slice() else { return None };
        if *mode != (operand[0] | 0x38) { return None; }
        let limit = match (*opcode, rest.strip_prefix(&operand[1..])?) {
            (0x83, &[0]) if down => 0,
            (0x83, &[n @ 1..=127]) => i64::from(n),
            (0x81, &[l, h]) => {
                let n = i64::from(u16::from_le_bytes([l, h]));
                if !(128..=32767).contains(&n) { return None; }
                n
            }
            _ => return None,
        };
        if down != (first > limit)
            || done.raw != [0x74, 3] || done.branch_target != Some(jump.end())
            || !matches!(jump.raw.as_slice(), [0xe9, _, _])
            || done.end() - step.addr <= 128
            || self.label_addrs.contains(&done.addr) || self.label_addrs.contains(&jump.addr)
            || self.take(pos, step.end() - init.addr)? != body as i64
            || self.take(tail as i64, jump.end() - cmp.addr)? != back as i64 + 1
            || [init, skip, step, cmp, done, jump].iter().any(|i| {
                i.reloc || self.ctx.unlifted_sites.contains(&i.addr)
            })
        {
            return None;
        }
        // Allow internal continues to the comparison. Reject external
        // entries, direct counter stores and extra increments/decrements.
        for i in &self.insns[body..=tail] {
            if first == 0 || down {
                let reads = matches!(i.raw.first(), Some(0x8b | 0x03 | 0x69 | 0x6b))
                    || matches!(i.raw.as_slice(), [0x81 | 0x83, mode, ..] if mode & 0x38 == 0x38);
                let escape = i.branch_target.is_some_and(|target| {
                    !(step.end()..=cmp.addr).contains(&target)
                        && !(down && (matches!(i.raw.first(), Some(0xe8 | 0x9a))
                            || target == self.ctx.body_end))
                });
                if escape
                    || !reads && crate::s1a::bp_operands(i.id, &i.op_str).iter().any(|&(off, width)| {
                        off < 2 - depth && off + width.max(1) > -depth
                    })
                {
                    return None;
                }
            }
            let writes_counter = matches!(i.raw.as_slice(),
                [0x89 | 0xc7 | 0xff, mode, rest @ ..]
                if mode & 0xc7 == operand[0] && rest.starts_with(&operand[1..])
                    && (i.raw[0] != 0xff || mode & 0x38 <= 8));
            if self.jumpers.get(&i.addr).is_some_and(|sources| sources.iter().any(|&a| {
                !(step.end()..cmp.addr).contains(&a) && !(i.addr == step.end() && a == skip.addr)
            })) || writes_counter {
                return None;
            }
        }
        let direction = if down { "downto" } else { "to" };
        let header = format!("  for {counter} := {first} {direction} {limit} do");
        if header.len() > crate::s1b::STATEMENT_CAP { return None; }
        self.found.fors.insert(init.addr, (step.end(), cmp.addr, jump.end(), header,
            Some(depth), kind == "integer", None));
        self.consumed.extend(pos..body as i64);
        self.consumed.extend(tail as i64..=back as i64);
        Some(body as i64)
    }
}

#[cfg(test)]
mod tests {
    use super::Engine;
    use crate::s1b::SpanCtx;
    use crate::s6::disassemble_rs;

    #[test]
    fn captured_row_length_ends_one_loop_and_starts_the_next() {
        use crate::model::ParamSlotMirror;
        use crate::s1b::RowVerdict;
        let length = b"\x8a\x46\x06\x30\xe4\x6b\xc0\x09\x8b\x7e\x04\x03\xf8\x36\x8a\x45\xd3";
        let body = b"\x88\x46\xff\xeb\x03\xfe\x46\xff\x8a\x46\xff\x50\xe8\x40\x00";
        let mut code = length.to_vec();
        code.extend(b"\x88\x46\xfe\xb0\x01\x3a\x46\xfe\x77\x17");
        code.extend(body);
        code.extend(b"\x8a\x46\xff\x3a\x46\xfe\x75\xee");
        let entry = code.len() as i64;
        code.extend(length);
        code.extend(b"\x30\xe4\x40\x3c\x08\x77\x15");
        code.extend(body);
        code.extend(b"\x80\x7e\xff\x08\x75\xf0");
        let mut ctx = SpanCtx {
            sub_sp: 2, body_end: code.len() as i64, spans: vec![0],
            allow_for: true, g_plus: true, ..Default::default()
        };
        ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        ctx.frame_locals.insert(2, ("Tmp".into(), "byte".into()));
        ctx.outer_frames.insert(0, crate::nested::frame_of(&[
            ("L36".into(), "array[1..4] of string[8]".into(), 36),
        ]));
        for (offset, is_link) in [(6, false), (4, true)] {
            ctx.slots.push(ParamSlotMirror {
                offset, size: 2, typename: if is_link { "Word" } else { "Byte" }.into(),
                is_link, is_var: false, is_result: false, capacity: None,
            });
        }
        let mut e = Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false);
        e.insns[2].raw[2] = 7;
        assert_eq!(e.attempt_for_local(0), RowVerdict::Next);
        e.insns[2].raw[2] = 9;
        assert_eq!(e.attempt_for_local(0), RowVerdict::Commit(13));
        assert_eq!(e.found.fors[&0].3, "  for I := 1 to Length(L36[A0]) do");
        assert_eq!(e.found.fors[&0].6, Some(2));
        let next = e.by_addr[&entry];
        e.insns[next as usize + 8].raw[1] = 7;
        assert_eq!(e.byte_call_for(next), None);
        e.insns[next as usize + 8].raw[1] = 8;
        assert_eq!(e.byte_call_for(next), Some(next + 13));
        assert_eq!(e.found.fors[&entry].3, "  for I := Length(L36[A0]) + 1 to 8 do");
    }

    #[test]
    fn deep_counter_exit_requires_boolean_child_and_private_latch() {
        let code = [
            0xc6, 0x86, 0xff, 0xfe, 2, 0xeb, 4, 0xfe, 0x86, 0xff, 0xfe,
            0x55, 0xe8, 0xb1, 0xff, 0x08, 0xc0, 0x75, 3, 0xe9, 160, 0,
            0x80, 0xbe, 0xff, 0xfe, 100, 0x75, 0xea,
        ];
        let mut ctx = SpanCtx {
            body_start: 64, body_end: 246, spans: vec![0, 64], sub_sp: 257,
            allow_for: true, g_plus: true, ..Default::default()
        };
        ctx.frame_locals.insert(257, ("I".into(), "byte".into()));
        ctx.nested_owners.insert(0, 64);
        ctx.results.insert(0, "Boolean".into());
        ctx.params.insert(0, vec![crate::model::ParamSlotMirror {
            offset: 4, size: 2, typename: "Word".into(), is_link: true,
            is_var: false, is_result: false, capacity: None,
        }]);
        let example = || Engine::new(disassemble_rs(&code, 64, &Default::default()), ctx.clone(), false);
        let mut e = example();
        assert_eq!(e.byte_call_for(0), Some(10));
        assert_eq!(e.found.fors[&64].3, "  for I := 2 to 100 do");
        assert_eq!(e.found.flats[&75].1, ["  if not P0000 then Exit;"]);
        for change in 0..6 {
            let mut bad = example();
            match change {
                0 => { bad.ctx.results.insert(0, "Byte".into()); }
                1 => bad.ctx.nested_owners.clear(),
                2 => bad.ctx.body_end += 1,
                3 => bad.jumpers.get_mut(&86).unwrap().push(120),
                4 => bad.insns[8].raw[2] ^= 1,
                _ => bad.insns[6].raw[0] = 0x74,
            }
            assert_eq!(bad.byte_call_for(0), None);
            assert!(bad.consumed.is_empty());
        }
    }

    #[test]
    fn byte_call_loop_keeps_arguments_for_the_body_scan() {
        let example = |op, latch| {
            let code = [0xc6, 0x46, 0xff, 1, 0xeb, 3, 0xfe, 0x46, 0xff,
                op, 0x46, 0xff, 0x30, 0xe4, 0x6b, 0xc0, 10, 0x50, 0xe8, 40, 0,
                0x80, 0x7e, latch, 20, 0x75, 0xeb];
            let mut ctx = SpanCtx::default();
            ctx.g_plus = true;
            ctx.body_end = code.len() as i64;
            ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
            Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
        };
        let mut e = example(0x8a, 0xff);
        assert_eq!(e.byte_call_for(0), Some(3));
        let row = &e.found.fors[&0];
        assert_eq!((row.0, row.1, row.2), (9, 21, 27));
        assert_eq!(row.3, "  for I := 1 to 20 do");
        assert!((3..8).all(|p| !e.consumed.contains(&p)));
        assert_eq!(example(0x88, 0xff).byte_call_for(0), None);
        assert_eq!(example(0x8a, 0xfe).byte_call_for(0), None);
    }

    fn example(compare: &[u8]) -> Engine {
        // TPC 7.0: pad: string; i: Word; j: Byte; thirty Inc(j) calls.
        let mut code = vec![0xc7, 0x86, 0xfe, 0xfe, 1, 0, 0xeb, 4, 0xff, 0x86, 0xfe, 0xfe];
        code.extend([0xfe, 0x86, 0xfd, 0xfe].repeat(30));
        code.extend_from_slice(compare);
        code.extend([0x74, 3, 0xe9]);
        code.extend((8 - (code.len() as i16 + 2)).to_le_bytes());
        code.extend([0xe9, 0x90, 0]);
        let mut ctx = SpanCtx::default();
        ctx.body_end = code.len() as i64;
        ctx.frame_locals.insert(258, ("I".into(), "word".into()));
        Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn descending_word_loop_shares_its_test_with_a_guard() {
        let scan = |step, limit, write| {
            let mut code = vec![0xc7, 0x86, 0xfe, 0xfe, 9, 0, 0xeb, 4, 0xff, step, 0xfe, 0xfe];
            code.extend([0xfe, 0x86, 0xfd, 0xfe].repeat(36));
            code.extend([0x83, 0xbe, 0xfa, 0xfe, 3, 0x76, 4, write, 0x86, 0xfe, 0xfe]);
            code.extend([0x83, 0xbe, 0xfe, 0xfe, limit, 0x74, 3, 0xe9]);
            code.extend((8 - (code.len() as i16 + 2)).to_le_bytes());
            let mut ctx = SpanCtx::default();
            ctx.g_plus = true;
            ctx.allow_for = true;
            ctx.body_end = code.len() as i64;
            ctx.frame_locals.insert(258, ("I".into(), "word".into()));
            ctx.frame_locals.insert(262, ("J".into(), "word".into()));
            Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
        };
        let mut e = scan(0x8e, 0, 0x8b);
        assert_eq!(e.deep_frame_guard(39), None);
        assert_eq!(e.constant_word_for(0), Some(3));
        assert_eq!(e.found.fors[&0].3, "  for I := 9 downto 0 do");
        assert_eq!(e.deep_frame_guard(39), Some(41));
        assert_eq!(e.found.conds[&156].1, "  if J > 3 then");
        assert_eq!(e.found.conds[&156].0, e.found.fors[&0].1);
        assert_eq!(scan(0x86, 0, 0x8b).constant_word_for(0), None);
        assert_eq!(scan(0x8e, 10, 0x8b).constant_word_for(0), None);
        assert_eq!(scan(0x8e, 0, 0x89).constant_word_for(0), None);
    }

    #[test]
    fn leaves_the_following_jump_outside_the_loop() {
        for (cmp, n) in [(vec![0x83, 0xbe, 0xfe, 0xfe, 20], 20),
                         (vec![0x81, 0xbe, 0xfe, 0xfe, 200, 0], 200)] {
            let mut e = example(&cmp);
            assert_eq!(e.constant_word_for(0), Some(3));
            let row = e.found.fors.get(&0).unwrap();
            assert_eq!((row.0, row.1, row.2), (12, 132, e.ctx.body_end - 3));
            assert_eq!(row.3, format!("  for I := 1 to {n} do"));
            assert!(!e.consumed.contains(&36));
        }
    }

    #[test]
    fn requires_same_counter_and_single_back_edge() {
        let mut wrong = example(&[0x83, 0xbe, 0xfc, 0xfe, 20]);
        assert_eq!(wrong.constant_word_for(0), None);
        let mut shared = example(&[0x83, 0xbe, 0xfe, 0xfe, 20]);
        shared.jumpers.get_mut(&8).unwrap().push(24);
        assert_eq!(shared.constant_word_for(0), None);
    }
}
