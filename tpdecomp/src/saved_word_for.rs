//! Unsigned Word limits cached before TPC loads the initial value.
//! The frame loop row checks the paired loads, comparisons and jumps.
use crate::s1b::Engine;
use crate::s1b_help::word_ref_text;
use std::ops::Range;

pub(super) struct Input {
    pub save: i64,
    pub upper: String,
    pub lower: u16,
    pub view: Option<(String, String)>,
}

impl Engine {
    pub(super) fn saved_word_input(&self, pos: i64) -> Option<Input> {
        let code = self.insns.get(pos as usize..)?;
        if !self.ctx.g_plus || !matches!(code.first()?.raw.first(), Some(0xa1 | 0x8b)) {
            return None;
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
        Some(Input { save, upper, lower, view })
    }

    pub(super) fn saved_word_edges(
        &self, input: &Input, head: Range<i64>, tail: Range<i64>, counter: i64, bound: i64,
    ) -> bool {
        let at = |i: i64| &self.insns[i as usize];
        let guard = at(input.save + 3);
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
                let escape = at(input.save + 4);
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
