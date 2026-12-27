//! Short-circuit set tests of a DS row and a local far field.

use crate::s1b::Engine;

impl Engine {
    pub(super) fn matrix_membership(&mut self, start: usize) -> Option<i64> {
        let code = &self.insns;
        let [0x8a, 0x85, disp @ ..] = code.get(start + 3)?.raw.as_slice() else { return None };
        let pos = start as i64;
        let (source, row) = self.matrix_guard_field(pos, disp)?;
        let left = self.set_comparisons(start, source, "byte".into(), start + 3, false, false, None)?;
        let mid = left.next;
        if code.get(mid)?.addr != left.hit || !code[mid].raw.starts_with(&[0xc4]) {
            return None;
        }
        let leaf = self.far_leaf(mid as i64)?;
        if leaf.base.start != mid as i64 || leaf.end != mid as i64 + 2
            || leaf.reg != 0 || leaf.width != 1 || leaf.index.is_some() || leaf.disp < 0
        {
            return None;
        }
        let field = leaf.base.view?;
        let source = format!("Ord({}[{}])", field.0, leaf.disp);
        let right = self.set_comparisons(mid, source, "byte".into(), mid + 1, false, true, None)?;
        let body = code.get(right.next)?.addr;
        let first = code[start].addr;
        // Hits on the first list enter LES. On an excluded second list
        // every JE instead reaches the same else arm as a first-list miss.
        if right.hit != body || left.miss != right.miss || right.miss <= body
            || code[start..=right.next].windows(2).any(|p| p[0].end() != p[1].addr)
            || code[start..right.next].iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || code[start + 1..right.next].iter().any(|i| {
                if i.addr == left.hit {
                    self.jumpers.get(&i.addr).is_none_or(|from| from.iter().any(|a| !(first..left.hit).contains(a)))
                } else {
                    self.label_addrs.contains(&i.addr) || self.jumpers.contains_key(&i.addr)
                }
            })
        {
            return None;
        }
        let text = format!("({}) and ({})", left.text, right.text);
        let header = ("set".into(), 0, 0, false, 1, "jne".into(), right.miss, body - first);
        let stop = self.commit_cond_else(pos, &header, &text)?;
        self.ctx.index_views.extend([row, field]);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{s1b::SpanCtx, s6::disassemble_rs};

    fn engine(bytes: &[u8]) -> Engine {
        let mut ctx = SpanCtx { g_plus: true, body_end: bytes.len() as i64, ..Default::default() };
        ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        ctx.frame_locals.insert(6, ("LowPtr".into(), "word".into()));
        ctx.frame_locals.insert(4, ("HighPtr".into(), "word".into()));
        ctx.program_gaps.insert(256, 90);
        Engine::new(disassemble_rs(bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn row_and_excluded_field_share_an_else_arm() {
        let bytes = [
            0x8a, 0x46, 0xff, 0x98, 0x6b, 0xf8, 9, 0x8a, 0x85, 2, 1,
            0x3c, 1, 0x74, 4, 0x3c, 5, 0x75, 21,
            0xc4, 0x7e, 0xfa, 0x26, 0x8a, 0x45, 2,
            0x3c, 2, 0x74, 10, 0x3c, 6, 0x74, 6,
            0xc6, 0x46, 0xff, 1, 0xeb, 4, 0xc6, 0x46, 0xff, 2,
        ];
        let mut e = engine(&bytes);
        assert_eq!(e.commit_membership(0), Some(14));
        assert_eq!(e.found.conds[&0].1,
            "  if (M0100_9[ShortInt(I),2] in [1, 5]) and (not (Ord(Fields6[2]) in [2, 6])) then");
        assert_eq!(e.found.elses[&0], (40, 44, 38));
        assert_eq!(e.ctx.index_views.len(), 2);
        for offset in [14, 18, 29, 33] {
            let mut bad = bytes;
            bad[offset] -= 1;
            let mut e = engine(&bad);
            assert_eq!(e.commit_membership(0), None);
            assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
        let mut e = engine(&bytes);
        e.jumpers.entry(19).or_default().push(40);
        assert_eq!(e.commit_membership(0), None);
        assert!(e.ctx.index_views.is_empty());
    }

    #[test]
    fn signed_row_bound_needs_a_complete_row() {
        let bytes = [
            0x8a, 0x46, 0xff, 0x98, 0x6b, 0xf8, 9, 0x80, 0xbd, 2, 1, 0xff,
            0x7d, 4, 0xc6, 0x46, 0xff, 1,
        ];
        let mut e = engine(&bytes);
        e.ctx.program_gaps.insert(256, 8);
        assert_eq!(e.indexed_byte_guard(0), None);
        e.ctx.program_gaps.insert(256, 90);
        assert_eq!(e.indexed_byte_guard(0), Some(5));
        assert_eq!(e.found.conds[&0].1, "  if ShortInt(M0100_9[ShortInt(I),2]) < -1 then");
    }
}
