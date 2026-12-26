use crate::s1b::{Engine, STATEMENT_CAP};
use crate::{s1a, s1b_help};

impl Engine {
    /// Two short-circuit Byte tests surround a third test and a Word update.
    /// TPC emits a single JE per test; explicit Pascal gotos add jumps.
    pub(super) fn guarded_word_add(&mut self, pos: i64) -> Option<i64> {
        let w = self.insns.get(pos as usize..pos as usize + 9)?;
        let flag = |raw: &[u8]| {
            let [0x80, 0x3e, lo, hi, 0] = raw else { return None };
            let offset = i64::from(u16::from_le_bytes([*lo, *hi]));
            let entry = self.ctx.variables.get(&offset)?;
            (entry.1 == "byte").then(|| s1b_help::var_text(&self.ctx, offset, entry))
        };
        let left = flag(&w[0].raw)?;
        let right = flag(&w[4].raw)?;
        let [0x80, 0x7e, disp, 0] = w[2].raw.as_slice() else { return None };
        let local = self.ctx.frame_locals.get(&-i64::from(*disp as i8))?;
        let outer = w[1].branch_target?;
        let inner = w[5].branch_target?;
        if *disp < 128 || local.1 != "byte" || w[3].branch_target? != outer
            || inner < w[8].end() || inner >= outer
            || [1usize, 3, 5].into_iter().any(|i| !matches!(w[i].raw.as_slice(), [0x74, _]))
            || w.iter().any(|i| i.reloc)
            || w[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
            || self.take(pos, w[8].end() - w[0].addr)? != pos + 9
        {
            return None;
        }
        let depth = self.frame_disp(pos + 6, 0x8b, 0)?;
        if self.frame_disp(pos + 8, 0x89, 0)? != depth {
            return None;
        }
        let dest = self.ctx.frame_locals.get(&depth)?;
        let [0x03, 0x06, lo, hi] = w[7].raw.as_slice() else { return None };
        let offset = i64::from(u16::from_le_bytes([*lo, *hi]));
        let (source, kind) = s1b_help::word_ref_entry(&self.ctx, "mem", offset)?;
        if dest.1 != "word" || kind != "integer" {
            return None;
        }
        // Forward transfers out of the nested bodies are allowed. Each
        // branch entering either body must originate within its scope.
        for (start, count, join) in [(pos, 4, outer), (pos + 4, 2, inner)] {
            s1a::check_then_body(&self.insns, start, count, join, self.ctx.body_end,
                &self.by_addr, &self.label_addrs, &self.jumpers, false, true)?;
            if self.cond_crossed(self.insns[start as usize].addr, join) {
                return None;
            }
        }
        let both = format!("  if ({left} <> 0) and ({} <> 0) then", local.0);
        let nested = format!("  if {right} <> 0 then");
        let add = format!("  {0} := {0} + Word({source});", dest.0);
        if [both.len(), nested.len(), add.len()].into_iter().any(|n| n > STATEMENT_CAP) {
            return None;
        }
        self.found.conds.insert(w[0].addr, (outer, both, w[4].addr));
        self.found.conds.insert(w[4].addr, (inner, nested, w[6].addr));
        self.consumed.extend(pos..pos + 6);
        self.commit_flat(pos + 6, pos + 9, add);
        Some(pos + 9)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s1b::SpanCtx;

    // TPC 7.01: nested flags, Word local plus a cast Integer, then
    // Inc(v), two forward transfers and a third transfer at the inner join.
    const CODE: &[u8] = b"\x80\x3e\x50\x00\x00\x74\x23\x80\x7e\xff\x00\x74\x1d\
        \x80\x3e\x51\x00\x00\x74\x14\x8b\x86\xfc\xfe\x03\x06\x52\x00\
        \x89\x86\xfc\xfe\xff\x86\xfc\xfe\xeb\x08\xeb\x02\xeb\x00\xfe\x06\x50\x00";

    fn engine(code: &[u8]) -> Engine {
        let mut ctx = SpanCtx::default();
        ctx.body_end = code.len() as i64;
        for (offset, name, kind) in [(80, "A", "byte"), (81, "B", "byte"), (82, "G", "integer")] {
            ctx.variables.insert(offset, (name.into(), kind.into()));
        }
        ctx.frame_locals.insert(1, ("C".into(), "byte".into()));
        ctx.frame_locals.insert(260, ("V".into(), "word".into()));
        Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn nested_flags_keep_distinct_joins() {
        let mut e = engine(CODE);
        assert_eq!(e.guarded_word_add(0), Some(9));
        assert_eq!(e.found.conds[&0], (42, "  if (A <> 0) and (C <> 0) then".into(), 13));
        assert_eq!(e.found.conds[&13], (40, "  if B <> 0 then".into(), 20));
        assert_eq!(e.found.flats[&20].1, ["  V := V + Word(G);"]);
    }

    #[test]
    fn reject_other_join_changed_store_and_entry_into_add() {
        for (index, value) in [(12, 27), (30, 250), (41, 234)] {
            let mut code = CODE.to_vec();
            code[index] = value;
            let mut e = engine(&code);
            assert_eq!(e.guarded_word_add(0), None);
            assert!(e.consumed.is_empty());
        }
    }
}
