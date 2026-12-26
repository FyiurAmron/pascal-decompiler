//! G+ predicates sharing ES:DI across accesses to a var Byte parameter.
use crate::s1b::Engine;
use crate::s1b_help;

impl Engine {
    pub(super) fn shifted_triple(&self, pos: i64) -> Option<(String, String, String)> {
        if !self.ctx.g_plus || self.insns.get(pos as usize)?.raw.first() != Some(&0xc4) {
            return None;
        }
        let anchor = self.record_anchor(pos)?;
        let leaf = self.far_leaf(pos)?;
        if leaf.index != Some(0) || leaf.width != 1 || leaf.reg != 0
            || !matches!(leaf.disp, -1 | 1) || leaf.end != pos + 8 { return None; }
        let low = -leaf.disp;
        let name = format!("Triples{anchor}{}", if low == 1 { "Left" } else { "Right" });
        let view = format!("array[{low}..765] of Byte absolute {anchor}");
        if self.ctx.index_views.get(&name).is_some_and(|prior| prior != &view) { return None; }
        Some((format!("{name}[{anchor} * 3]"), name, view))
    }

    fn record_anchor(&self, pos: i64) -> Option<String> {
        let &[0xc4, 0x7e, disp @ 1..=127] = self.insns.get(pos as usize)?.raw.as_slice() else {
            return None;
        };
        let depth = i64::from(disp);
        let slot = self.ctx.slots.iter().find(|s| s.offset == depth)?;
        if slot.size != 4 || !slot.is_var || slot.is_link || slot.is_result || slot.typename != "Byte" {
            return None;
        }
        s1b_help::far_param_name(&self.ctx, depth)
    }

    pub(super) fn far_record_predicate(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus {
            return None;
        }
        let v = self.insns.get(pos as usize..)?;
        let (count, test, views) = match v.first()?.raw.first()? {
            0xc4 => {
                let v = v.get(..10)?;
                let (selector, name, view) = self.shifted_triple(pos)?;
                let &[0x3c, value] = v[8].raw.as_slice() else {
                    return None;
                };
                if !matches!(v[9].raw.as_slice(), [0x75, _]) {
                    return None;
                }
                // The lower bound folds into the displacement. TPC 7.0
                // emits MOV AL / CMP AL for a singleton set; equality
                // would compare the memory operand directly.
                let test = format!("{selector} in [{value}]");
                (10, test, vec![(name, view)])
            }
            0x8a => {
                let v = v.get(..11)?;
                let anchor = self.record_anchor(pos + 2)?;
                let coordinate = |n: usize, cmp: usize| {
                    let depth = self.frame_disp(pos + n as i64, 0x8a, 0)?;
                    let name = s1b_help::widen_name(&self.ctx, "local", depth, &["byte"])?;
                    let &[0x26, 0x3b, 0x85, lo, hi] = v[cmp].raw.as_slice() else {
                        return None;
                    };
                    let offset = u16::from_le_bytes([lo, hi]);
                    (offset >= 128 && offset % 2 == 0 && v[n + 1].raw == [0x98]
                        && matches!(v[cmp + 1].raw.as_slice(), [0x75, _])
                        && v[cmp + 1].branch_target == v[10].branch_target)
                        .then_some((name, offset / 2))
                };
                let (x, a) = coordinate(0, 3)?;
                let (y, b) = coordinate(5, 7)?;
                let &[0x26, 0x80, 0xbd, lo, hi, 0] = v[9].raw.as_slice() else {
                    return None;
                };
                let flag = u16::from_le_bytes([lo, hi]);
                if b != a + 1 || flag >= 32767 || flag / 2 <= b
                    || !matches!(v[10].raw.as_slice(), [0x74, _])
                {
                    return None;
                }
                let words = format!("Coords{anchor}");
                let bytes = format!("Flags{anchor}");
                let test = format!(
                    "(ShortInt({x}) = {words}[{a}]) and (ShortInt({y}) = {words}[{b}]) and ({bytes}[{flag}] <> 0)"
                );
                (11, test, vec![
                    (words, format!("array[0..{b}] of Integer absolute {anchor}")),
                    (bytes, format!("array[0..{flag}] of Byte absolute {anchor}")),
                ])
            }
            _ => return None,
        };
        if v[..count].iter().any(|i| i.reloc)
            || v[1..count].iter().any(|i| self.label_addrs.contains(&i.addr))
            || views.iter().any(|(name, view)| self.ctx.index_views.get(name).is_some_and(|p| p != view))
        {
            return None;
        }
        let branch = &v[count - 1];
        let target = branch.branch_target?;
        let length = branch.end() - v[0].addr;
        // A dispatch arm may end in a near jump over the remaining arms.
        let past = self.by_addr.get(&target)
            .and_then(|&n| self.insns.get(pos as usize + count..n as usize))
            .and_then(|body| body.split_last())
            .is_some_and(|(tail, rest)| {
                matches!(tail.raw.as_slice(), [0xe9, _, _]) && !tail.reloc
                    && tail.branch_target.is_some_and(|end| {
                        end > target + 127 && self.by_addr.contains_key(&end)
                    })
                    && !rest.iter().any(|i| i.mnemonic == "jmp")
            });
        let got = ("far_record".into(), 0, 0, false, 0, branch.mnemonic.clone(), target, length);
        let stop = self.commit_cond_scoped(Some(got), pos, Some(&test), false, past)?;
        self.ctx.index_views.extend(views);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::SpanCtx;

    // Static TPC 7.0 {$G+,S-}, var A0: Byte; two LongInt value parameters.
    // if TriplesA0Left[A0 * 3] in [1] then asm nop end; asm cmp al,2 end
    const SINGLE: &[u8] = b"\xc4\x7e\x0c\x26\x8a\x05\x30\xe4\x8b\xf0\xd1\xe0\
        \x01\xf0\x03\xf8\x26\x8a\x45\xff\x3c\x01\x75\x01\x90\x3c\x02";

    fn engine(code: &[u8], offset: i64) -> Engine {
        let mut ctx = SpanCtx::default();
        ctx.g_plus = true;
        ctx.body_end = code.len() as i64;
        ctx.slots.push(ParamSlotMirror {
            offset, size: 4, is_var: true, typename: "Byte".into(),
            capacity: None, is_link: false, is_result: false,
        });
        Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn singleton_keeps_the_load_and_leaves_the_following_compare() {
        let mut e = engine(SINGLE, 12);
        assert_eq!(e.far_record_predicate(0), Some(10));
        assert_eq!(e.found.conds[&0], (25, "  if TriplesA0Left[A0 * 3] in [1] then".into(), 24));
        assert_eq!(e.ctx.index_views["TriplesA0Left"], "array[1..765] of Byte absolute A0");
        assert!(!e.consumed.contains(&11));
    }

    #[test]
    fn shifted_selector_keeps_all_case_arms() {
        let mut code = SINGLE[..24].to_vec();
        code[23] = 3;
        code.extend([0x90, 0xeb, 5, 0x3c, 2, 0x75, 1, 0x90, 0x90]);
        let mut e = engine(&code, 12);
        assert_eq!(e.attempt_case(0), crate::s1b::RowVerdict::Commit(8));
        assert_eq!(e.found.cases[&0].3.len(), 2);
        assert_eq!(e.ctx.index_views["TriplesA0Left"], "array[1..765] of Byte absolute A0");
    }

    #[test]
    fn terminal_near_jump_can_skip_later_arms() {
        let mut code = SINGLE[..24].to_vec();
        code[23] = 4;
        code.extend_from_slice(&[0x90, 0xe9, 0x80, 0, 0x3c, 2]);
        code.resize(157, 0x90);
        let mut e = engine(&code, 12);
        assert_eq!(e.far_record_predicate(0), Some(10));
        assert_eq!(e.found.conds[&0].0, 28);
    }

    #[test]
    fn reject_push_chain_wrong_scale_or_entry_inside_header() {
        for (index, replacement) in [(20, 0x50), (22, 0x74), (13, 0xf8), (25, 0xeb)] {
            let mut code = SINGLE.to_vec();
            code[index] = replacement;
            if index == 25 {
                code[26] = 0xe8; // Jump to the first ES load.
            }
            let mut e = engine(&code, 12);
            assert_eq!(e.far_record_predicate(0), None);
            assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }

    #[test]
    fn two_signed_coordinates_and_flag_need_one_join() {
        // Static TPC 7.0: two Integer and Byte absolute views of A0.
        let mut code = *b"\x8a\x46\xff\x98\xc4\x7e\x04\x26\x3b\x85\xf0\x02\x75\x17\
            \x8a\x46\xfe\x98\x26\x3b\x85\xf2\x02\x75\x0c\x26\x80\xbd\xfb\x02\x00\x74\x04\xfe\x06\x50\x00";
        for valid in [true, false] {
            let mut e = engine(&code, 4);
            e.ctx.frame_locals.insert(1, ("X".into(), "byte".into()));
            e.ctx.frame_locals.insert(2, ("Y".into(), "byte".into()));
            assert_eq!(e.far_record_predicate(0), valid.then_some(11));
            if valid {
                assert_eq!(e.found.conds[&0].1,
                    "  if (ShortInt(X) = CoordsA0[376]) and (ShortInt(Y) = CoordsA0[377]) and (FlagsA0[763] <> 0) then");
            }
            code[13] -= 1;
        }
    }
}
