//! G+ predicates sharing ES:DI across accesses to var parameters.
use crate::s1b::Engine;
use crate::s1b_help;
use crate::far_record::disp;

#[path = "guarded_triple.rs"]
mod guarded_triple;
#[path = "signed_dispatch.rs"]
mod signed_dispatch;

impl Engine {
    pub(crate) fn shifted_triple(&self, pos: i64) -> Option<(String, String, String)> {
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
        if let Some(stop) = self.guarded_triple(pos).or_else(|| self.signed_dispatch(pos)) {
            return Some(stop);
        }
        let v = self.insns.get(pos as usize..)?;
        let mut guarded_store = None;
        let (count, test, views) = match v.first()?.raw.first()? {
            // TPC retains the var parameter's ES:DI for a second byte
            // addressed through PChar. Ord keeps the comparison unsigned.
            0xc4 if v.get(1)?.raw == [0x26, 0x8a, 5]
                && v.get(2)?.raw.starts_with(&[0x26, 0x3a]) =>
            {
                let base = self.far_base(pos)?;
                let operand = &v[2].raw[2..];
                let field = disp(operand)?;
                let branch = v.get(3)?;
                if !base.is_var || base.typename != "Byte" || operand[0] & 0x38 != 0
                    || !(1..32767).contains(&field)
                    || !matches!(branch.raw.as_slice(), [0x72..=0x77, _])
                    // A long skip can start a compound guarded row loop.
                    || v.get(4).is_some_and(|next| next.raw.first() == Some(&0xe9))
                {
                    return None;
                }
                self.far_span(pos, pos + 4)?;
                let op = s1b_help::rel_not(s1b_help::jcc_rel(&branch.mnemonic)?)?;
                let name = base.name;
                let test = format!("{name} {op} Ord(PChar(@{name})[{field}])");
                let got = ("far_record".into(), 0, 0, false, 0, branch.mnemonic.clone(),
                    branch.branch_target?, branch.end() - v[0].addr);
                return self.commit_cond_scoped(Some(got), pos, Some(&test), true, false);
            }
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
            0x8a if v.get(2)?.raw == [0x8b, 0x7e, 4] => {
                let base = self.far_base(pos + 2)?;
                // TPC reloads a Pointer value between comparisons. Only
                // a captured var parameter keeps this single LES live.
                if base.hops == 0 || !base.is_var || base.typename != "Byte" {
                    return None;
                }
                let cmp = (base.end - pos) as usize;
                let first = v.get(cmp + 1)?;
                // Long conjunctions use JE over JMP near for each test.
                // The first JE enters the second load with ES:DI still live.
                let near = first.raw == [0x74, 3] && v.get(cmp + 2)?.raw.first() == Some(&0xe9);
                let second = cmp + 2 + usize::from(near);
                let last = v.get(second + 3 + usize::from(near))?;
                let target = last.branch_target?;
                // In a two-term disjunction the first Jcc enters the body
                // directly. Its sense is the reverse of a failure branch.
                let either = !near && first.branch_target != Some(target);
                if either && (first.branch_target != Some(last.end())
                    || !matches!(first.raw.as_slice(), [0x75, _])
                    || !matches!(last.raw.as_slice(), [0x74, _]))
                {
                    return None;
                }
                let relation = |at: usize| {
                    let branch = v.get(at)?;
                    if near {
                        let jump = v.get(at + 1)?;
                        return (branch.raw == [0x74, 3] && branch.branch_target == Some(jump.end())
                            && matches!(jump.raw.as_slice(), [0xe9, _, _])
                            && jump.branch_target == Some(target) && target - jump.end() > 127)
                            .then_some("=");
                    }
                    if either && at == cmp + 1 { return Some("<>") }
                    if branch.branch_target != Some(target) { return None }
                    match branch.raw.as_slice() {
                        [0x75, _] => Some("="),
                        [0x74, _] => Some("<>"),
                        _ => None,
                    }
                };
                let words = format!("Coords{}", base.name);
                let coordinate = |load: usize, at: usize| {
                    let [0x26, 0x3b, operand @ ..] = v.get(at)?.raw.as_slice() else { return None };
                    let offset = disp(operand)?;
                    let op = relation(at + 1)?;
                    let depth = self.frame_disp(pos + load as i64, 0x8a, 0)?;
                    if operand[0] & 0x38 != 0 || offset < 0 || offset % 2 != 0
                        || (depth <= 128) != (v[load].raw.len() == 3) || v[load + 1].raw != [0x98]
                    {
                        return None;
                    }
                    let kinds: &[&str] = if near { &["byte", "shortint"] } else { &["byte"] };
                    let name = s1b_help::widen_name(&self.ctx, "local", depth, kinds)?;
                    let index = offset / 2;
                    Some((index, format!("(ShortInt({name}) {op} {words}[{index}])")))
                };
                let (a, x) = coordinate(0, cmp)?;
                let (b, y) = coordinate(second, second + 2)?;
                if a == b { return None }
                let mut count = second + 4;
                let mut test = if either { format!("{x} or {y}") } else { format!("{x} and {y}") };
                let view = format!("array[0..{}] of Integer absolute {}", a.max(b), base.name);
                if near {
                    let next = pos + second as i64;
                    self.far_span(pos, next)?;
                    self.far_span(next, pos + count as i64 + 1)?;
                    if first.branch_target != Some(v[second].addr)
                        || self.jumpers.get(&v[second].addr)?.as_slice() != [first.addr]
                        || self.ctx.index_views.get(&words).is_some_and(|old| old != &view)
                    {
                        return None;
                    }
                    let got = ("far_record".into(), 0, 0, false, 0, last.mnemonic.clone(),
                        target, last.end() - v[0].addr);
                    let stop = self.commit_cond_scoped(Some(got), pos, Some(&test), true, false)?;
                    self.ctx.index_views.insert(words, view);
                    return Some(stop);
                }
                let mut views = vec![(words, view)];
                if let [0x26, 0x80, tail @ ..] = v.get(count)?.raw.as_slice() {
                    if either { return None }
                    let [operand @ .., 0] = tail else { return None };
                    let offset = disp(operand)?;
                    let op = relation(count + 1)?;
                    if operand[0] & 0x38 != 0x38 || !(0..32767).contains(&offset)
                        || [a, b].contains(&(offset / 2))
                    {
                        return None;
                    }
                    let flags = format!("Flags{}", base.name);
                    test.push_str(&format!(" and ({flags}[{offset}] {op} 0)"));
                    views.push((flags, format!("array[0..{offset}] of Byte absolute {}", base.name)));
                    count += 2;
                }
                self.far_span(pos, pos + count as i64)?;
                (count, test, views)
            }
            0x8a => {
                v.get(..11)?;
                let base = self.far_base(pos + 2)?;
                if base.hops != 0 || !base.is_var {
                    return None;
                }
                let anchor = base.name;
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
                if b != a + 1 || flag >= 32767 || flag / 2 <= b {
                    return None;
                }
                let words = format!("Coords{anchor}");
                let bytes = format!("Flags{anchor}");
                let op = match (base.typename.as_str(), v[10].raw.as_slice()) {
                    ("Byte", [0x74, _]) => "<>",
                    ("Word", [0x75, _]) => "=",
                    _ => return None,
                };
                let mut test = format!(
                    "(ShortInt({x}) = {words}[{a}]) and (ShortInt({y}) = {words}[{b}]) and ({bytes}[{flag}] {op} 0)"
                );
                let mut views = vec![
                    (words, format!("array[0..{b}] of Integer absolute {anchor}")),
                    (bytes, format!("array[0..{flag}] of Byte absolute {anchor}")),
                ];
                if base.typename == "Word" {
                    // A second LES switches records. TPC keeps that ES:DI
                    // across the last flag test and the guarded byte store.
                    let other = self.far_base(pos + 11)?;
                    if other.hops != 0 || !other.is_var || other.typename != "Byte" {
                        return None;
                    }
                    let other = other.name;
                    let [0x26, 0x80, cmp @ .., 0] = v.get(12)?.raw.as_slice() else { return None };
                    let [0x26, 0xc6, dst @ .., value] = v.get(14)?.raw.as_slice() else { return None };
                    let read = disp(cmp)?;
                    let write = disp(dst)?;
                    if cmp[0] & 0x38 != 0x38 || dst[0] & 0x38 != 0
                        || !(0..32767).contains(&read) || !(0..32767).contains(&write)
                        || !matches!(v[13].raw.as_slice(), [0x75, _])
                        || v[13].branch_target != Some(v[14].end())
                        || v[10].branch_target != v[13].branch_target
                        || self.consumed.contains(&(pos + 14))
                    {
                        return None;
                    }
                    self.far_span(pos, pos + 15)?;
                    let flags = format!("Flags{other}");
                    test.push_str(&format!(" and ({flags}[{read}] = 0)"));
                    guarded_store = Some(format!("  {flags}[{write}] := {value};"));
                    views.push((flags, format!("array[0..{}] of Byte absolute {other}", read.max(write))));
                    (14, test, views)
                } else {
                    (11, test, views)
                }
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
        if let Some(line) = guarded_store {
            self.commit_flat(stop, stop + 1, line);
            return Some(stop + 1);
        }
        Some(stop)
    }
}

#[cfg(test)]
mod captured_guards {
    use super::*;
    use crate::{model::ParamSlotMirror, s1b::SpanCtx, s6::disassemble_rs};

    // TPC 7.0 /B /GD, d33 P18F7. A1 as var Byte (callers passing
    // the buffers directly) kept one LES for both words and the flag.
    fn example(flag: Option<u8>) -> Engine {
        let extra = if flag.is_some() { 8 } else { 0 };
        let mut bytes = vec![
            0x8a, 0x46, 255, 0x98, 0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 8,
            0x26, 0x3b, 0x85, 0xf0, 2, 0x75, 15 + extra,
            0x8a, 0x46, 254, 0x98, 0x26, 0x3b, 0x85, 0xf2, 2, 0x75, 4 + extra,
        ];
        if let Some(op) = flag {
            bytes.extend([0x26, 0x80, 0xbd, 0xfb, 2, 0, op, 4]);
        }
        bytes.extend([0xc6, 0x46, 252, 1]);
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 128], body_end: bytes.len() as i64,
            nested_owners: [(0, 128)].into(), ..Default::default()
        };
        let link = ParamSlotMirror {
            offset: 4, size: 2, is_link: true, typename: "Word".into(),
            is_result: false, is_var: false, capacity: None,
        };
        ctx.slots.push(link.clone());
        ctx.params.insert(128, vec![ParamSlotMirror {
            offset: 8, size: 4, is_link: false, is_var: true, typename: "Byte".into(), ..link
        }]);
        ctx.frame_locals.insert(1, ("X".into(), "byte".into()));
        ctx.frame_locals.insert(2, ("Y".into(), "byte".into()));
        Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn near_pair_keeps_the_second_load_private_and_the_loop_head_visible() {
        // Static TPC 7.0 /B /GD: ShortInt locals, two links and one
        // captured var Byte. The body can Exit before the counter test.
        let mut bytes = vec![
            0x8a, 0x46, 255, 0x98, 0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 0x36, 0xc4, 0x7d, 8,
            0x26, 0x3b, 0x85, 0xf0, 2, 0x74, 3, 0xe9, 142, 0,
            0x8a, 0x46, 254, 0x98, 0x26, 0x3b, 0x85, 0xf2, 2, 0x74, 3, 0xe9, 128, 0,
        ];
        bytes.extend([0x90; 126]);
        bytes.extend([0xeb, 9, 0x80, 0x7e, 253, 7, 0x74, 3, 0xe9, 0x50, 0xff]);
        let mut ctx = example(None).ctx;
        ctx.body_end = bytes.len() as i64;
        ctx.spans = vec![0, 256, 512];
        ctx.nested_owners = [(0, 256), (256, 512)].into();
        let slots = ctx.params[&128].clone();
        ctx.params.insert(512, slots);
        ctx.params.insert(256, ctx.slots.clone());
        ctx.outer_frames.entry(0).or_default();
        ctx.frame_locals.insert(1, ("X".into(), "shortint".into()));
        ctx.frame_locals.insert(2, ("Y".into(), "shortint".into()));
        ctx.frame_locals.insert(3, ("N".into(), "byte".into()));
        for fault in 0..6 {
            let mut e = Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx.clone(), false);
            match fault {
                0 => e.insns[7].branch_target = Some(166),
                1 => e.insns[11].raw[0] = 0x75,
                2 => e.insns[12].reloc = true,
                3 => { e.jumpers.insert(25, vec![20, 45]); }
                4 => e.ctx.params[&512][0].is_var = false,
                _ => {
                    assert_eq!(e.attempt_far_and(0), crate::s1b::RowVerdict::Commit(13));
                    assert_eq!(e.found.conds[&0], (167,
                        "  if (ShortInt(X) = CoordsA0[376]) and (ShortInt(Y) = CoordsA0[377]) then".into(), 39));
                    let at = e.by_addr[&167];
                    assert_eq!(e.attempt_repeat_near(at), crate::s1b::RowVerdict::Commit(at + 3));
                    assert_eq!(e.found.repeats[&167], (0, 176, "  until N = 7;".into()));
                    continue;
                }
            }
            assert_eq!(e.far_record_predicate(0), None);
            assert!(e.found.conds.is_empty() && e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }

    #[test]
    fn optional_flag_preserves_polarity_and_body() {
        for (flag, tail) in [(None, ""), (Some(0x74), " and (FlagsA0[763] <> 0)"),
            (Some(0x75), " and (FlagsA0[763] = 0)")]
        {
            let mut e = example(flag);
            let stop = if flag.is_some() { 12 } else { 10 };
            assert_eq!(e.far_record_predicate(0), Some(stop));
            let line = format!("  if (ShortInt(X) = CoordsA0[376]) and (ShortInt(Y) = CoordsA0[377]){tail} then");
            assert_eq!(e.found.conds[&0], (e.ctx.body_end, line, e.ctx.body_end - 4));
            assert!(!e.consumed.contains(&stop) && e.found.flats.is_empty());
            assert_eq!(e.ctx.index_views["CoordsA0"], "array[0..377] of Integer absolute A0");
            assert_eq!(e.ctx.index_views.contains_key("FlagsA0"), flag.is_some());
        }
    }

    #[test]
    fn either_coordinate_differs() {
        // Static TPC 7.0 /B /GD, P18F7 with the second buffer passed by var.
        for delta in [0, 1] {
            let source = example(None);
            let mut bytes: Vec<u8> = source.insns.iter().flat_map(|i| i.raw.iter().copied()).collect();
            bytes[17] = 11 + delta;
            bytes[27] = 0x74;
            let mut e = Engine::new(disassemble_rs(&bytes, 0, &Default::default()), source.ctx, false);
            assert_eq!(e.far_record_predicate(0), (delta == 0).then_some(10));
            if delta == 0 {
                assert_eq!(e.found.conds[&0].1,
                    "  if (ShortInt(X) <> CoordsA0[376]) or (ShortInt(Y) <> CoordsA0[377]) then");
            }
        }
    }

    #[test]
    fn reject_split_failures_aliasing_and_unproven_base() {
        for fault in 0..7 {
            let mut e = example(Some(0x74));
            match fault {
                0 => e.insns[9].branch_target = Some(37),
                1 => e.insns[11].branch_target = Some(37),
                2 => e.insns[8].raw[3] = 0xf0,
                3 => e.insns[4].raw[2] = 0x84,
                4 => { e.jumpers.insert(18, vec![64]); }
                5 => e.ctx.params[&128][0].is_var = false,
                _ => e.insns[7].raw = vec![0x99],
            }
            assert_eq!(e.far_record_predicate(0), None);
            assert!(e.found.conds.is_empty() && e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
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
    fn var_byte_comparison_allows_an_exit_and_an_independent_increment() {
        let code = b"\xc4\x7e\x08\x26\x8a\x05\x26\x3a\x45\x01\x76\x03\
            \x90\xeb\x06\xc4\x7e\x08\x26\xfe\x05";
        let mut e = engine(code, 8);
        assert_eq!(e.far_record_predicate(0), Some(4));
        assert_eq!(e.found.conds[&0], (15, "  if A0 > Ord(PChar(@A0)[1]) then".into(), 12));
        assert_eq!(e.far_record_moves(6), Some(8));
        assert_eq!(e.found.flats[&15].1, ["  Inc(A0);"]);

        for fault in 0..3 {
            let mut e = engine(code, 8);
            match fault {
                0 => e.ctx.slots[0].typename = "Word".into(),
                1 => { e.label_addrs.extend([6, 18]); }
                _ => { e.insns[2].raw[2] = 0x4d; e.insns[7].reloc = true; }
            }
            assert_eq!(e.far_record_predicate(0), None);
            assert_eq!(e.far_record_moves(6), None);
            assert!(e.consumed.is_empty());
        }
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
    fn shifted_selector_retains_al_for_a_final_unsigned_range() {
        use crate::s1b::RowVerdict;
        let mut code = SINGLE[..24].to_vec();
        code[23] = 3;
        code.extend([0x90, 0xeb, 9, 0x3c, 2, 0x72, 5, 0x3c, 9, 0x77, 1, 0x90, 0x90]);
        let mut e = engine(&code, 12);
        assert_eq!(e.attempt_case_ranges(0), RowVerdict::Commit(8));
        let (_, end, header, arms, otherwise) = &e.found.cases[&0];
        assert_eq!(header, "  case TriplesA0Left[A0 * 3] of");
        assert_eq!((*end, *otherwise), (36, None));
        assert_eq!(arms[1].4, "2..9");
        assert!(!e.consumed.contains(&10) && !e.consumed.contains(&16));

        code[28] = 1; // Overlaps the singleton.
        let mut e = engine(&code, 12);
        assert_eq!(e.attempt_case_ranges(0), RowVerdict::Next);
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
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
    fn signed_coordinates_guard_a_store_in_another_record() {
        // Static TPC 7.0 /B /GD: absolute views on var Byte and var Word.
        let code = b"\x8a\x46\xff\x98\xc4\x7e\x06\x26\x3b\x85\xf0\x02\x75\x24\
            \x8a\x46\xfe\x98\x26\x3b\x85\xf2\x02\x75\x19\x26\x80\xbd\xfb\x02\x00\x75\x11\
            \xc4\x7e\x0a\x26\x80\xbd\xfd\x02\x00\x75\x06\x26\xc6\x85\x9f\x04\x01";
        for fault in 0..6 {
            let mut e = engine(code, 10);
            let mut word = e.ctx.slots[0].clone();
            word.offset = 6;
            word.typename = "Word".into();
            e.ctx.slots.push(word);
            e.ctx.frame_locals.insert(1, ("L1".into(), "byte".into()));
            e.ctx.frame_locals.insert(2, ("L2".into(), "byte".into()));
            match fault {
                1 => e.insns[13].branch_target = Some(49),
                2 => e.insns[14].reloc = true,
                3 => e.ctx.slots[1].is_var = false,
                4 => e.insns[14].raw[2] = 0x86,
                5 => { e.label_addrs.insert(44); }
                _ => {}
            }
            if fault == 0 {
                assert_eq!(e.far_record_predicate(0), Some(15));
                assert_eq!(e.found.conds[&0].1,
                    "  if (ShortInt(L1) = CoordsA1[376]) and (ShortInt(L2) = CoordsA1[377]) and (FlagsA1[763] = 0) and (FlagsA0[765] = 0) then");
                assert_eq!(e.found.flats[&44].1[0], "  FlagsA0[1183] := 1;");
                assert_eq!(e.ctx.index_views["FlagsA0"], "array[0..1183] of Byte absolute A0");
            } else {
                assert_eq!(e.far_record_predicate(0), None);
                assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
            }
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
