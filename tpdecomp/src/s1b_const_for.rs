//! Constant-bound loops with a frame counter and a near back edge.
use crate::s1b::Engine;

impl Engine {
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
