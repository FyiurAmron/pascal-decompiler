//! Constant-bound loops with a frame counter.
use crate::s1b::Engine;

impl Engine {
    // G+ short Byte loops around one or more near calls. Leave argument
    // expressions and static links to the ordinary call recognizers.
    pub(super) fn byte_call_for(&mut self, pos: i64) -> Option<i64> {
        let head = pos as usize;
        let (start, disp, guard) = match self.insns.get(head)?.raw.as_slice() {
            &[0xc6, 0x46, disp @ 128..=255, _] => (head, disp, None),
            _ => {
                let (start, text, limit, exit) = self.row_length_start(pos)?;
                let &[0x88, 0x46, disp @ 128..=255] = self.insns.get(start)?.raw.as_slice() else { return None };
                if self.insns[head + 1..=start].iter().any(|i| self.label_addrs.contains(&i.addr)) {
                    return None;
                }
                (start, disp, Some((text, limit, exit)))
            }
        };
        let [init, skip, step] = self.insns.get(start..start + 3)? else { return None };
        let entry = self.insns[head].addr;
        let depth = 256 - i64::from(disp);
        let (counter, kind) = self.ctx.frame_locals.get(&depth)?;
        if !self.ctx.g_plus || kind != "byte" || skip.raw != [0xeb, 3]
            || step.raw != [0xfe, 0x46, disp] || skip.branch_target != Some(step.end())
            || self.label_addrs.contains(&skip.addr)
        {
            return None;
        }
        let &[origin] = self.jumpers.get(&step.addr)?.as_slice() else { return None };
        let back = *self.by_addr.get(&origin)? as usize;
        if back <= start + 4 { return None }
        let [call, cmp, jump] = self.insns.get(back - 2..=back)? else { return None };
        let &[0x80, 0x7e, d, limit] = cmp.raw.as_slice() else { return None };
        let first = match &guard {
            Some((text, expected, exit)) if *expected == limit && *exit == jump.end() => text.clone(),
            None if init.raw[3] <= limit => init.raw[3].to_string(),
            _ => return None,
        };
        if d != disp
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
        // MOV and INC share the complete ModR/M and displacement. CMP
        // changes only the opcode extension, from /0 to /7.
        let (counter, kind) = self.ctx.frame_locals.get(&depth)?;
        if depth < 2 || (depth <= 128) != (operand.len() == 2)
            || !(kind == "word" || kind == "integer" && (depth > 128 || self.ctx.g_plus) && first == 1)
            || step.raw.strip_prefix(&[0xff])? != operand || skip.raw != [0xeb, step.raw.len() as u8]
            || skip.branch_target != Some(step.end()) || self.label_addrs.contains(&skip.addr)
        {
            return None;
        }
        // Only the near back edge may enter the increment. TPC emits
        // JE +3 around it, leaving any subsequent transfer independent.
        let &[origin] = self.jumpers.get(&step.addr)?.as_slice() else { return None };
        let back = *self.by_addr.get(&origin)? as usize;
        if back <= body + 2 { return None; }
        let tail = back - 2;
        let [cmp, done, jump] = self.insns.get(tail..=back)? else { return None };
        if first == 0 && (crate::s1a::shortenable_jump(jump)
            || self.insns[start..=back].windows(2).any(|p| p[0].end() != p[1].addr))
        {
            return None;
        }
        let [opcode, mode, rest @ ..] = cmp.raw.as_slice() else { return None };
        if *mode != (operand[0] | 0x38) { return None; }
        let limit = match (*opcode, rest.strip_prefix(&operand[1..])?) {
            (0x83, &[n @ 1..=127]) => i64::from(n),
            (0x81, &[l, h]) => {
                let n = i64::from(u16::from_le_bytes([l, h]));
                if !(128..=32767).contains(&n) { return None; }
                n
            }
            _ => return None,
        };
        if first > limit || done.raw != [0x74, 3] || done.branch_target != Some(jump.end())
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
            if first == 0 {
                let reads = matches!(i.raw.first(), Some(0x8b | 0x03 | 0x69 | 0x6b))
                    || matches!(i.raw.as_slice(), [0x81 | 0x83, mode, ..] if mode & 0x38 == 0x38);
                if i.branch_target.is_some_and(|target| !(step.end()..=cmp.addr).contains(&target))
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
        let header = format!("  for {counter} := {first} to {limit} do");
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
            ("L24".into(), "array[1..4] of string[8]".into(), 36),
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
        assert_eq!(e.found.fors[&0].3, "  for I := 1 to Length(L24[A0]) do");
        assert_eq!(e.found.fors[&0].6, Some(2));
        let next = e.by_addr[&entry];
        e.insns[next as usize + 8].raw[1] = 7;
        assert_eq!(e.byte_call_for(next), None);
        e.insns[next as usize + 8].raw[1] = 8;
        assert_eq!(e.byte_call_for(next), Some(next + 13));
        assert_eq!(e.found.fors[&entry].3, "  for I := Length(L24[A0]) + 1 to 8 do");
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
