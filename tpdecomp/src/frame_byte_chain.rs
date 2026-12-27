//! Nested equality tests on local bytes with a common else-chain exit.

use crate::s1a;
use crate::s1b::{Engine, STATEMENT_CAP};

impl Engine {
    pub(super) fn frame_byte_chain(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || self.ctx.compose || self.insns.get(pos as usize)?.raw.first() != Some(&0x80) {
            return None;
        }
        let mut at = pos;
        let mut arms = Vec::new();
        let mut exit = None;
        while let Some((_, depth, value, _, 0, _, _, _)) = s1a::local_cmp_cond(&self.insns, at) {
            let [cmp, branch, next] = self.insns.get(at as usize..at as usize + 3)? else { return None };
            let (name, kind) = self.ctx.frame_locals.get(&depth)?;
            if kind != "byte" || (depth <= 128) != (cmp.raw.len() == 4) || arms.len() >= 64 {
                return None;
            }
            // TPC 7.0 can retain JE over a near miss even with a final
            // displacement of 125 or 126 when the then arm ends in a loop.
            let (miss, count) = match branch.raw.as_slice() {
                [0x75, _] => (branch, 2),
                [0x74, 3] if next.raw.first() == Some(&0xe9)
                    && branch.branch_target == Some(next.end())
                    && next.branch_target? - next.end() >= 125 => (next, 3),
                _ => return None,
            };
            let otherwise = miss.branch_target?;
            if self.jumpers.get(&otherwise)?.as_slice() != [miss.addr]
                || self.take(at, miss.end() - cmp.addr)? != at + count
            {
                return None;
            }
            self.far_span(at, at + count)?;
            let (body, tail, following, _) = s1a::check_then_else_body(
                &self.insns, at, count, otherwise, self.ctx.body_end,
                &self.by_addr, &self.label_addrs, &self.jumpers, false,
            )?;
            let skip = &self.insns[tail as usize];
            if count == 3 && otherwise - miss.end() <= 127 {
                let back = &self.insns[tail as usize - 1];
                if !matches!(back.raw.as_slice(), [0x75, _])
                    || !(miss.end()..back.addr).contains(&back.branch_target?)
                {
                    return None;
                }
            }
            let join = skip.branch_target?;
            let header = format!("  if {name} = {value} then");
            if exit.replace(join).is_some_and(|prior| prior != join)
                || self.consumed.contains(&tail) || self.ctx.unlifted_sites.contains(&skip.addr)
                || s1a::shortenable_jump(skip) || self.cond_crossed(cmp.addr, join)
                || header.len() > STATEMENT_CAP
            {
                return None;
            }
            arms.push((at, body, tail, header, otherwise));
            at = following;
        }
        if arms.len() < 2 { return None; }
        let stop = arms[0].1;
        let join = exit?;
        for (start, body, tail, header, otherwise) in arms {
            let addr = self.insns[start as usize].addr;
            self.found.conds.insert(addr, (join, header, self.insns[body as usize].addr));
            self.found.elses.insert(addr, (otherwise, join, self.insns[tail as usize].addr));
            self.consumed.extend(start..body);
            self.consumed.insert(tail);
        }
        Some(stop)
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;
    use crate::s1b::SpanCtx;

    fn example() -> Engine {
        let mut bytes = vec![0x80, 0x7e, 0xff, 7, 0x75, 4, 0x40, 0xe9, 150, 0,
            0x80, 0x7e, 0xfe, 0, 0x74, 3, 0xe9, 125, 0];
        bytes.extend([0x40; 121]);
        bytes.extend([0x75, 0x85]);
        bytes.extend([0xeb, 16]);
        bytes.extend([0x48; 16]);
        bytes.push(0x90);
        let mut ctx = SpanCtx { g_plus: true, body_end: bytes.len() as i64, ..Default::default() };
        ctx.frame_locals.insert(1, ("A".into(), "byte".into()));
        ctx.frame_locals.insert(2, ("B".into(), "byte".into()));
        Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn mixed_misses_leave_bodies_unclaimed() {
        let mut e = example();
        assert_eq!(e.frame_byte_chain(0), Some(2));
        assert_eq!(e.found.conds[&10], (160, "  if B = 0 then".into(), 19));
        assert_eq!(e.found.elses[&0], (10, 160, 7));
        assert_eq!(e.found.elses[&10], (144, 160, 142));
        assert_eq!(e.consumed.len(), 7);
        assert!(!e.consumed.contains(&2));
    }

    #[test]
    fn reject_other_join_or_entry_without_claiming_first_arm() {
        for change in 0..3 {
            let mut e = example();
            match change {
                0 => e.insns[3].branch_target = Some(145),
                1 => e.jumpers.get_mut(&144).unwrap().push(20),
                _ => e.insns[6].reloc = true,
            }
            assert_eq!(e.frame_byte_chain(0), None);
            assert!(e.found.conds.is_empty() && e.consumed.is_empty());
        }
    }
}
