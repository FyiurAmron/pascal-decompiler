//! A pair of complementary low-byte sets selects which arithmetic
//! comparison can satisfy a short-circuit disjunction.
use crate::s1b::Engine;

impl Engine {
    pub(super) fn range_alternatives(&mut self, pos: i64) -> Option<i64> {
        let c = self.insns.get(pos as usize..pos as usize + 21)?;
        if !self.ctx.g_plus || c[0].raw.first() != Some(&0x8a) || c[2].raw != [0x76, 4] {
            return None;
        }
        let &[0x3c, lower] = c[1].raw.as_slice() else { return None };
        let &[0x3c, upper] = c[3].raw.as_slice() else { return None };
        let &[0xb9, a, b] = c[7].raw.as_slice() else { return None };
        let &[0x2d, d, e] = c[18].raw.as_slice() else { return None };
        let divisor = u16::from_le_bytes([a, b]);
        let delta = u16::from_le_bytes([d, e]);
        // Avoid singleton sets and constants that TPC folds into shifts or DEC.
        if lower < 2 || upper > 253 || upper.saturating_sub(lower) < 4
            || !(3..=32767).contains(&divisor) || divisor.is_power_of_two()
            || !(3..=32767).contains(&delta)
        {
            return None;
        }
        let (lo, hi) = (lower + 1, upper - 1);
        let depth = self.frame_disp(pos, 0x8a, 0)?;
        let (value, kind) = self.ctx.frame_locals.get(&depth)?;
        let rhs = self.frame_disp(pos + 10, 0x3b, 0)?;
        let (limit, limit_kind) = self.ctx.frame_locals.get(&rhs)?;
        if kind != "integer" || limit_kind != "word"
            || self.frame_disp(pos + 5, 0x8b, 0)? != depth
            || c[6].raw != [0x99] || c[8].raw != [0xf7, 0xf9] || c[9].raw != [0x92]
            || c[12].raw != c[0].raw || c[13].raw != [0x3c, lo] || c[15].raw != [0x3c, hi]
            || c[17].raw != c[5].raw || c[19].raw != c[10].raw
            || c.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || c.windows(2).any(|p| p[0].end() != p[1].addr)
        {
            return None;
        }

        // The first equality bypasses the second set entirely. All three
        // failures of the second conjunct must enter the same else arm.
        let other = c[20].branch_target?;
        for (i, op, dest) in [
            (2, 0x76, c[5].addr), (4, 0x72, c[12].addr), (11, 0x74, c[20].end()),
            (14, 0x72, other), (16, 0x77, other), (20, 0x75, other),
        ] {
            if c[i].raw.first() != Some(&op) || c[i].branch_target != Some(dest) {
                return None;
            }
        }
        let outside = format!("Byte({value}) in [0..{lower},{upper}..255]");
        let inside = format!("Byte({value}) in [{lo}..{hi}]");
        let first = format!("(({outside}) and ({value} mod {divisor} = Integer({limit})))");
        let second = format!("(({inside}) and ({value} - {delta} = Integer({limit})))");
        let text = format!("{first} or\n     {second}");
        let got = ("range".into(), 0, 0, false, 0, "jne".into(), other, c[20].end() - c[0].addr);
        self.commit_cond_else(pos, &got, &text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s1b::{RowVerdict, SpanCtx};

    fn scan() -> Engine {
        // TPC 7.0 {$G+} scan, varying constants and shortening the arms to NOPs.
        let bytes = b"\x8b\x46\xfe\x3b\x46\xfc\x74\x4a\
            \x31\xc0\x50\x8b\x46\xfe\x05\x00\x02\x8b\xf8\x07\x26\x8a\x05\x30\xe4\x89\x46\xf8\
            \x8a\x46\xf8\x3c\x40\x76\x04\x3c\x5b\x72\x0f\
            \x8b\x46\xf8\x99\xb9\x0a\x00\xf7\xf9\x92\x3b\x46\xfa\x74\x16\
            \x8a\x46\xf8\x3c\x41\x72\x12\x3c\x5a\x77\x0e\
            \x8b\x46\xf8\x2d\x10\x00\x3b\x46\xfa\x75\x03\
            \x90\xeb\x01\x90\xeb\xae";
        let mut ctx = SpanCtx {
            g_plus: true, compose: false, body_end: bytes.len() as i64, ..Default::default()
        };
        for (depth, name, kind) in [(2, "I", "word"), (4, "J", "word"),
            (6, "Key", "word"), (8, "K", "integer")]
        {
            ctx.frame_locals.insert(depth, (name.into(), kind.into()));
        }
        Engine::new(crate::s6::disassemble_rs(bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn scan_preserves_the_loop_and_else_join() {
        let mut e = scan();
        assert_eq!(e.attempt_while(0), RowVerdict::Commit(3));
        assert_eq!(e.found.conds[&0].1, "  while I <> J do");
        assert_eq!(e.attempt_ptr_store(3), RowVerdict::Commit(12));
        assert_eq!(e.found.flats[&8].1, ["  K := Mem[$0000:I + 512];"]);
        assert_eq!(e.attempt_range_test(12), RowVerdict::Commit(33));
        assert!(e.found.conds[&28].1.contains("Byte(K) in [0..64,91..255]"));
        assert!(e.found.conds[&28].1.contains("K - 16 = Integer(Key)"));
        assert_eq!(e.found.elses[&28], (79, 80, 77));
    }

    #[test]
    fn reject_mismatched_set_edge_or_frame_type() {
        let mut e = scan();
        e.insns[25].raw[1] += 1;
        assert_eq!(e.range_alternatives(12), None);
        let mut e = scan();
        e.insns[26].branch_target = Some(80);
        assert_eq!(e.range_alternatives(12), None);
        let mut e = scan();
        e.ctx.frame_locals.get_mut(&8).unwrap().1 = "byte".into();
        assert_eq!(e.range_alternatives(12), None);
        assert_eq!(e.attempt_ptr_store(3), RowVerdict::Next);
        assert!(e.consumed.is_empty());
    }
}
