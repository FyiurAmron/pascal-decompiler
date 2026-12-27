//! Word loops with cached bounds or signed limits from enclosing frames.
use crate::s1b::Engine;
use crate::s1b_help::word_ref_text;
use std::ops::Range;

pub(super) struct Input {
    pub save: i64,
    pub upper: String,
    pub lower: String,
    pub compare: i64,
    pub view: Option<(String, String)>,
}

impl Engine {
    /// TPC widens a signed captured limit with CWD and a local Word
    /// with XOR DX,DX. Only equal high halves reach the unsigned test.
    pub(crate) fn captured_limit_test(&self, pos: i64) -> Option<(String, i64, i64)> {
        let code = self.insns.get(pos as usize..)?;
        let hops = super::matrix_call::link(code)?;
        let header = code.get(..hops + 13)?;
        let [load, cwd, cx, bx, _, zero, high, less, equal, greater, low, below, done] =
            &header[hops..] else { return None };
        let exit = done.branch_target?;
        if cwd.raw != [0x99] || cx.raw != [0x8b, 0xc8] || bx.raw != [0x8b, 0xda]
            || zero.raw != [0x31, 0xd2] || high.raw != [0x3b, 0xd3]
            || less.raw != [0x7c, 12] || equal.raw != [0x7e, 3]
            || low.raw != [0x3b, 0xc1] || below.raw != [0x72, 3]
            || greater.raw.first() != Some(&0xe9) || done.raw.first() != Some(&0xe9)
            || greater.branch_target != Some(exit) || crate::s1a::shortenable_jump(done)
            || !self.has_link() || header.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || header.windows(2).any(|p| p[0].end() != p[1].addr)
        {
            return None;
        }
        let disp = super::matrix_call::ss(load, 0x8b, 0x45)?;
        let (limit, kind) = self.ancestor_local(hops, disp)?;
        let rhs = match kind.as_str() {
            "integer" => limit,
            "word" => format!("Integer({limit})"),
            _ => return None,
        };
        let depth = self.frame_disp(pos + hops as i64 + 4, 0x8b, 0)?;
        let (counter, ty) = self.ctx.frame_locals.get(&depth)?;
        (ty == "word").then(|| (format!("{counter} < {rhs}"), exit, done.end() - header[0].addr))
    }

    pub(super) fn saved_word_input(&self, pos: i64) -> Option<Input> {
        let code = self.insns.get(pos as usize..)?;
        if !self.ctx.g_plus || !matches!(code.first()?.raw.first(), Some(0xa1 | 0x8b | 0x8a)) {
            return None;
        }
        if code[0].raw[0] == 0x8a {
            let [0x8a, 0x83, lo, hi] = code.get(4)?.raw.as_slice() else { return None };
            if code.get(5)?.raw != [0x30, 0xe4] || code.get(7)?.raw != [0xb8, 1, 0]
                || !matches!(code.get(9)?.raw.as_slice(), [0x77, _] | [0x76, 3])
            {
                return None;
            }
            let (row, view) = self.local_string_row(pos, [*lo, *hi])?;
            return Some(Input {
                save: pos + 6, upper: format!("Length({row})"), lower: "1".into(),
                compare: pos + 8, view: Some(view),
            });
        }
        // A captured limit is evaluated before the local successor.
        // Keep the increment inside the private loop header.
        if let Some(hops) = super::matrix_call::link(code) {
            if !self.has_link() { return None }
            let disp = super::matrix_call::ss(code.get(hops)?, 0x8b, 0x45)?;
            let (upper, kind) = self.ancestor_local(hops, disp)?;
            let save = pos + hops as i64 + 1;
            let bound = self.frame_disp(save, 0x89, 0)?;
            let depth = self.frame_disp(save + 1, 0x8b, 0)?;
            let (start, ty) = self.ctx.frame_locals.get(&depth)?;
            if kind != "word" || ty != "word" || depth > bound - 2
                || code.get(hops + 3)?.raw != [0x40]
                || !matches!(code.get(hops + 5)?.raw.as_slice(), [0x77, _] | [0x76, 3])
            {
                return None;
            }
            return Some(Input {
                save, upper, lower: format!("{start} + 1"), compare: save + 3, view: None,
            });
        }
        let dec = code.get(1)?.raw == [0x48];
        let n = 1 + usize::from(dec);
        let save = pos + n as i64;
        let lower = match code.get(n + 1)?.raw.as_slice() {
            [0x31, 0xc0] => 0,
            [0xb8, lo, hi] if (*lo, *hi) != (0, 0) => u16::from_le_bytes([*lo, *hi]),
            _ => return None,
        };
        if !matches!(code.get(n + 3)?.raw.as_slice(), [0x77, _] | [0x76, 3]) {
            return None;
        }
        let bound = self.frame_disp(save, 0x89, 0)?;
        let mut view = None;
        let mut upper = if let &[0xa1, lo, hi] = code[0].raw.as_slice() {
            let off = i64::from(u16::from_le_bytes([lo, hi]));
            if self.ctx.variables.contains_key(&off) {
                word_ref_text(&self.ctx, "mem", off, "word")?
            } else {
                // Require both bytes inside a visible gap. Never use a
                // scalar plus speculative padding as the anchor.
                if self.ctx.main_body || !self.ctx.program_gaps.iter().any(|(&base, &len)| {
                    base <= off && off + 2 <= base.saturating_add(len)
                }) {
                    return None;
                }
                let (text, name, decl) = self.ds_index_view(off, 2, 1, "0", "Word", false)?;
                view = Some((name, decl));
                text
            }
        } else {
            let depth = self.frame_disp(pos, 0x8b, 0)?;
            if !dec || depth >= bound - 1 { return None }
            word_ref_text(&self.ctx, "frame", -depth, "word")?
        };
        if dec { upper.push_str(" - 1"); }
        Some(Input { save, upper, lower: lower.to_string(), compare: save + 2, view })
    }

    pub(super) fn saved_word_edges(
        &self, input: &Input, head: Range<i64>, tail: Range<i64>, counter: i64, bound: i64,
    ) -> bool {
        let at = |i: i64| &self.insns[i as usize];
        let guard = at(input.compare + 1);
        let skip = at(head.end - 2);
        let step = at(head.end - 1);
        let back = at(tail.end - 1);
        let exit = back.end();
        let word = |depth| self.ctx.frame_locals.get(&depth).is_some_and(|(_, k)| k == "word");
        if !word(counter) || !word(bound) || bound != self.ctx.sub_sp || counter > bound - 2
            || self.ctx.param_temps.contains_key(&bound)
            || crate::frame_layout::saved_bound_span(&self.insns, at(tail.start).addr, bound) != 2
            || head.end >= tail.start
            || self.jumpers.get(&step.addr).is_none_or(|v| v.as_slice() != [back.addr])
            || self.jumpers.get(&step.end()).is_none_or(|v| v.as_slice() != [skip.addr])
            || self.insns[head.start as usize..tail.end as usize].windows(2)
                .any(|p| p[0].end() != p[1].addr)
            || head.clone().chain(tail.clone()).any(|i| {
                at(i).reloc || self.ctx.unlifted_sites.contains(&at(i).addr)
            })
        {
            return false;
        }
        match (guard.raw.as_slice(), back.raw.as_slice()) {
            ([0x77, _], [0x75, _]) if guard.branch_target == Some(exit) => {}
            ([0x76, 3], [0xe9, _, _]) => {
                let escape = at(input.compare + 2);
                if escape.branch_target != Some(exit) || exit - escape.end() <= 127
                    || at(tail.end - 2).raw != [0x74, 3] || step.addr - back.addr >= -128
                {
                    return false;
                }
            }
            _ => return false,
        }
        // A preceding branch may enter the initial load, including the
        // zero-trip exit of another loop. Everything after it is private.
        if !self.loop_ok_with_entry(at(head.start + 1).addr, tail.start, exit, false) {
            return false;
        }
        for i in 0..self.insns.len() as i64 {
            if head.contains(&i) || tail.contains(&i) { continue }
            let ins = at(i);
            for (off, size) in crate::param_recovery::parameter_operands(ins) {
                let overlaps = |d: i64| off < 2 - d && -d < off + size.max(1);
                if overlaps(bound) {
                    if i < head.start {
                        // Only an already checked loop may have used this slot.
                        if self.found.fors.iter().any(|(&start, row)| {
                            row.6 == Some(bound) && row.2 <= at(head.start).addr
                                && ((start..row.0).contains(&ins.addr)
                                    || (row.1..row.2).contains(&ins.addr))
                        }) {
                            continue;
                        }
                        return false;
                    }
                    // Reuse must begin with a fresh upper-bound calculation.
                    return i >= tail.end && self.frame_disp(i, 0x89, 0) == Some(bound)
                        && [i - 1, i - 2].into_iter().any(|p| p >= tail.end
                            && self.saved_word_input(p).is_some_and(|next| next.save == i));
                }
                if (head.end..tail.start).contains(&i) && overlaps(counter)
                    && !matches!(ins.mnemonic.as_str(), "cmp" | "test" | "push" | "imul")
                    && !(ins.mnemonic == "mov" && ins.op_str.split(',').next().is_some_and(|s| !s.contains('[')))
                {
                    return false;
                }
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::SpanCtx;

    fn nested_loop(code: &[u8]) -> Engine {
        let mut ctx = SpanCtx {
            g_plus: true, allow_for: true, spans: vec![0], sub_sp: 6,
            body_end: code.len() as i64, ..Default::default()
        };
        ctx.slots.push(ParamSlotMirror {
            offset: 4, size: 2, typename: "Word".into(), capacity: None,
            is_link: true, is_result: false, is_var: false,
        });
        ctx.frame_locals.extend([(2, "I"), (4, "J"), (6, "Temp")].map(|(d, name)| {
            (d, (name.into(), "word".into()))
        }));
        ctx.nested_owners.extend([(0, 50), (50, 100)]);
        ctx.outer_frames.insert(0, Default::default());
        ctx.outer_frames.insert(50, [(8, ("N".into(), "word".into()))].into());
        Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn signed_captured_limit_requires_matching_exits() {
        let mut code = b"\x8b\x7e\x04\x36\x8b\x7d\x04\x36\x8b\x45\xf8\
                         \x99\x8b\xc8\x8b\xda\x8b\x46\xfe\x31\xd2\x3b\xd3\
                         \x7c\x0c\x7e\x03\xe9\xa7\x00\x3b\xc1\x72\x03\xe9\xa0\x00".to_vec();
        code.extend([0x90; 157]);
        code.extend([0xe9, 0x3b, 0xff]);
        let mut e = nested_loop(&code);
        assert_eq!(e.attempt_while(0), crate::s1b::RowVerdict::Commit(15));
        assert_eq!(e.found.conds[&0], (197, "  while I < Integer(N) do".into(), 37));
        let mut bad = nested_loop(&code);
        bad.ctx.frame_locals.get_mut(&2).unwrap().1 = "integer".into();
        assert!(bad.captured_limit_test(0).is_none());
        code[28] -= 1;
        assert!(nested_loop(&code).captured_limit_test(0).is_none());
    }

    #[test]
    fn captured_limit_precedes_local_successor() {
        let code = b"\x8b\x7e\x04\x36\x8b\x7d\x04\x36\x8b\x45\xf8\
                     \x89\x46\xfa\x8b\x46\xfe\x40\x3b\x46\xfa\x77\x13\
                     \x89\x46\xfc\xeb\x03\xff\x46\xfc\xff\x46\xfe\
                     \x8b\x46\xfc\x3b\x46\xfa\x75\xf2";
        let mut e = nested_loop(code);
        let input = e.saved_word_input(0).unwrap();
        assert_eq!(input.upper, "N");
        assert_eq!(input.lower, "I + 1");
        assert_eq!(input.compare, 6);
        e.insns[5].raw[0] = 0x48;
        assert!(e.saved_word_input(0).is_none());
        e.insns[5].raw[0] = 0x40;
        e.ctx.slots.clear();
        assert!(e.saved_word_input(0).is_none());
    }
}
