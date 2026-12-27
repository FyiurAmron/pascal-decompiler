//! A nested procedure advances a pair of bounded counters. TPC reloads
//! the static link at the reset, then keeps DI for the second guard.

use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s6::MInsn;
use super::matrix_call::ss;

impl Engine {
    // The guard and the first statement of its then arm share DI.
    fn captured_word_guard(&mut self, pos: i64) -> Option<i64> {
        let span = self.insns.get(pos as usize..pos as usize + 4)?;
        let [link, cmp, skip, step] = span else { return None };
        let disp = ss(step, 0xff, 0x4d)?;
        let (&limit, mem) = cmp.raw.split_last()?;
        let target = skip.branch_target?;
        if link.raw != [0x8b, 0x7e, 4] || !self.ctx.g_plus || !self.has_link()
            || mem.strip_prefix(&[0x36, 0x83, step.raw[2] + 0x30]) != Some(&step.raw[3..])
            || limit > 127 || !matches!(skip.raw.as_slice(), [0x76, _])
            || target < step.end() || span.iter().any(|i| i.reloc)
            || span.windows(2).any(|p| p[0].end() != p[1].addr
                || self.label_addrs.contains(&p[1].addr))
            || self.take(pos, step.end() - link.addr)? != pos + 4
        {
            return None;
        }
        let (name, kind) = self.outer_local(disp)?;
        if kind != "word" {
            return None;
        }
        let head = ("outer".into(), disp, i64::from(limit), true, 2, "jbe".into(),
                    target, step.addr - link.addr);
        self.commit_cond(Some(head), pos, Some(&format!("{name} > {limit}")))?;
        self.commit_flat(pos + 3, pos + 4, format!("  Dec({name});"));
        Some(pos + 4)
    }

    // TPC widens a local byte before loading the destination frame.
    // Inc and Dec instead load that frame directly before the update.
    pub(super) fn captured_word_update(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let first = code.first()?;
        if !self.ctx.g_plus || !self.has_link() {
            return None;
        }
        let link = [0x8b, 0x7e, 4];
        let (count, line) = if first.raw == link {
            let step = code.get(1)?;
            let (op, disp) = if let Some(d) = ss(step, 0xff, 0x45) {
                ("Inc", d)
            } else {
                ("Dec", ss(step, 0xff, 0x4d)?)
            };
            let (name, kind) = self.outer_local(disp)?;
            if kind != "word" {
                return None;
            }
            (2, format!("  {op}({name});"))
        } else {
            let [load, extend, frame, store, ..] = code else { return None };
            if extend.raw != [0x98] || frame.raw != link {
                return None;
            }
            let depth = self.frame_disp(pos, 0x8a, 0)?;
            let src = self.scalar_local_text(-depth, &["byte"])?;
            let (dst, kind) = self.outer_local(ss(store, 0x89, 0x45)?)?;
            if kind != "word" || (depth <= 128) != (load.raw.len() == 3) {
                return None;
            }
            (4, format!("  {dst} := ShortInt({src});"))
        };
        let span = &code[..count];
        let end = span.last()?.end();
        if line.len() > STATEMENT_CAP || span.iter().any(|i| i.reloc)
            || span.windows(2).any(|p| p[0].end() != p[1].addr
                || self.label_addrs.contains(&p[1].addr) || self.jumpers.contains_key(&p[1].addr))
            || self.cond_crossed(first.addr, end)
        {
            return None;
        }
        let stop = self.take(pos, end - first.addr)?;
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    // Consecutive updates to distinct parent bytes reuse DI. Neither
    // statement alone accounts for the complete static-link lifetime.
    fn captured_inc_reset(&mut self, pos: i64) -> Option<i64> {
        let [link, inc, store, ..] = self.insns.get(pos as usize..)? else { return None };
        if link.raw != [0x8b, 0x7e, 4] || !self.ctx.g_plus || !self.has_link() {
            return None;
        }
        let a = ss(inc, 0xfe, 0x45)?;
        let [0x36, 0xc6, operand @ .., value] = store.raw.as_slice() else { return None };
        if !matches!(operand.first(), Some(0x45 | 0x85)) { return None }
        let b = crate::far_record::disp(operand)?;
        let (counter, ty) = self.outer_local(a)?;
        let (other, kind) = self.outer_local(b)?;
        if a == b || ty != "byte" || kind != "byte"
            || link.end() != inc.addr || inc.end() != store.addr
            || self.label_addrs.contains(&inc.addr) || self.label_addrs.contains(&store.addr)
            || self.cond_crossed(link.addr, store.end())
            || self.straight_group(pos, 3)? != pos + 3
        {
            return None;
        }
        let lines = vec![format!("  Inc({counter});"), format!("  {other} := {value};")];
        if lines.iter().any(|line| line.len() > STATEMENT_CAP) { return None }
        self.found.flats.insert(link.addr, (store.end(), lines));
        self.consumed.extend(pos..pos + 3);
        Some(pos + 3)
    }

    pub(super) fn captured_counter_tail(&mut self, pos: i64) -> Option<i64> {
        if let Some(stop) = self.captured_inc_reset(pos) {
            return Some(stop);
        }
        if let Some(stop) = self.captured_word_guard(pos) {
            return Some(stop);
        }
        let code = self.insns.get(pos as usize..)?;
        if code.len() == 18 && code[2].raw.first() == Some(&0x74) {
            return self.exclusive_counter_tail(pos);
        }
        if code.len() == 28 && code[1].raw.starts_with(&[0x36, 0x8a]) {
            return self.rebalance_counters(pos);
        }
        // With a further carry handler, the second increment also exits.
        // Leave the handler (and any other edges into it) to the next row.
        let (code, carry_exit) = match code.len() {
            10 => (code, None),
            12.. => {
                let exit = &code[10];
                if !matches!(exit.raw.as_slice(), [0xeb, _])
                    || exit.branch_target != Some(self.ctx.body_end)
                    || exit.end() != code[11].addr || exit.end() >= self.ctx.body_end
                {
                    return None;
                }
                (&code[..11], Some(exit))
            }
            _ => return None,
        };
        let [link, cmp, skip, inc, exit, reload, reset, cmp2, skip2, inc2, ..] = code else {
            return None;
        };
        let end = carry_exit.map_or(self.ctx.body_end, MInsn::end);
        if link.raw != [0x8b, 0x7e, 4] || reload.raw != link.raw
            || !self.ctx.g_plus || !self.has_link()
            || code.last()?.end() != end || exit.branch_target != Some(self.ctx.body_end)
            || !matches!(exit.raw.as_slice(), [0xeb, _])
            || skip.branch_target != Some(reload.addr) || skip2.branch_target != Some(end)
            || self.jumpers.get(&reload.addr)?.as_slice() != [skip.addr]
            || code.iter().any(|i| i.reloc)
            || code.windows(2).any(|p| p[0].end() != p[1].addr
                || p[1].addr != reload.addr && self.label_addrs.contains(&p[1].addr))
            || self.cond_crossed(link.addr, end)
        {
            return None;
        }
        let guard = |test: &MInsn, branch: &MInsn, step: &MInsn| {
            let disp = ss(step, 0xfe, 0x45)?;
            let (&limit, mem) = test.raw.split_last()?;
            if mem.strip_prefix(&[0x36, 0x80, step.raw[2] + 0x38]) != Some(&step.raw[3..]) {
                return None;
            }
            let (name, kind) = self.outer_local(disp)?;
            if kind != "byte" { return None; }
            let cond = match branch.raw.as_slice() {
                [0x7d, _] => format!("ShortInt({name}) < {}", limit as i8),
                [0x73, _] => format!("{name} < {limit}"),
                _ => return None,
            };
            Some((disp, name, cond))
        };
        let (first, low, advance) = guard(cmp, skip, inc)?;
        let (second, high, carry) = guard(cmp2, skip2, inc2)?;
        let (&value, mem) = reset.raw.split_last()?;
        if mem.strip_prefix(&[0x36, 0xc6]) != Some(&inc.raw[2..]) || first == second { return None; }
        let mut lines = vec![
            format!("  if {advance} then begin"),
            format!("    Inc({low});"),
            "    Exit;".into(),
            "  end;".into(),
            format!("  {low} := {value};"),
        ];
        if carry_exit.is_some() {
            lines.extend([
                format!("  if {carry} then begin"),
                format!("    Inc({high});"),
                "    Exit;".into(),
                "  end;".into(),
            ]);
        } else {
            lines.push(format!("  if {carry} then Inc({high});"));
        }
        if lines.iter().any(|s| s.len() > STATEMENT_CAP) { return None; }
        let stop = self.take(pos, end - link.addr)?;
        self.found.flats.insert(link.addr, (end, lines));
        self.consumed.extend(pos..stop);
        Some(stop)
    }

    // Two short-circuit conjunctions share an Exit. TPC reloads DI for
    // the second conjunction and again when selecting the counter.
    fn exclusive_counter_tail(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let [link, a, failed, b, both, reload, a2, yes, b2, other, exit,
            select, a3, skip, inc, done, alt, inc2] = code else { return None };
        let end = self.ctx.body_end;
        if !self.ctx.g_plus || !self.has_link() || inc2.end() != end
            || link.raw != [0x8b, 0x7e, 4] || reload.raw != link.raw
            || select.raw != link.raw || alt.raw != link.raw
            || a.raw != a2.raw || a.raw != a3.raw || b.raw != b2.raw
            || code.iter().any(|i| i.reloc) || self.cond_crossed(link.addr, end)
        {
            return None;
        }
        for (branch, op, target) in [
            (failed, 0x74, reload.addr), (both, 0x75, exit.addr),
            (yes, 0x75, select.addr), (other, 0x75, select.addr),
            (exit, 0xeb, end), (skip, 0x74, alt.addr), (done, 0xeb, end),
        ] {
            if branch.raw.first() != Some(&op) || branch.branch_target != Some(target) {
                return None;
            }
        }
        if code.windows(2).any(|p| {
            let addr = p[1].addr;
            p[0].end() != addr || (self.label_addrs.contains(&addr)
                && ![reload.addr, exit.addr, select.addr, alt.addr].contains(&addr))
        }) || self.jumpers.get(&reload.addr)?.as_slice() != [failed.addr]
            || self.jumpers.get(&exit.addr)?.as_slice() != [both.addr]
            || self.jumpers.get(&select.addr)?.as_slice() != [yes.addr, other.addr]
            || self.jumpers.get(&alt.addr)?.as_slice() != [skip.addr]
        {
            return None;
        }
        let byte = |disp| {
            let (name, kind) = self.outer_local(disp)?;
            (kind == "byte").then_some(name)
        };
        let tested = |cmp: &MInsn| {
            let [0x36, 0x80, 0x7d | 0xbd, .., 0] = cmp.raw.as_slice() else { return None };
            byte(crate::far_record::disp(&cmp.raw[2..cmp.raw.len() - 1])?)
        };
        let x = tested(a)?;
        let y = tested(b)?;
        let first = byte(ss(inc, 0xfe, 0x45)?)?;
        let second = byte(ss(inc2, 0xfe, 0x45)?)?;
        let lines = vec![
            format!("  if (({x} <> 0) and ({y} <> 0)) or (({x} = 0) and ({y} = 0)) then Exit;"),
            format!("  if {x} <> 0 then begin"),
            format!("    Inc({first});"),
            "    Exit;".into(),
            "  end;".into(),
            format!("  Inc({second});"),
        ];
        if lines.iter().any(|s| s.len() > STATEMENT_CAP) { return None; }
        let stop = self.take(pos, end - link.addr)?;
        self.found.flats.insert(link.addr, (end, lines));
        self.consumed.extend(pos..stop);
        Some(stop)
    }

    // TPC evaluates the right byte first, then keeps DI through the first
    // decrement. The else arm and the following independent if reload DI.
    fn rebalance_counters(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let [link, right, zx, save, left, zx2, add, sub, cmp, skip,
            floor, be, dec, jump, alt, floor2, be2, dec2,
            next, load, zx3, offset, cmp2, le, floor3, be3, down, up] = code else {
            return None;
        };
        let end = self.ctx.body_end;
        if !self.ctx.g_plus || !self.has_link() || up.end() != end
            || link.raw != [0x8b, 0x7e, 4] || alt.raw != link.raw || next.raw != link.raw
            || zx.raw != [0x30, 0xe4] || zx2.raw != zx.raw || zx3.raw != zx.raw
            || save.raw != [0x8b, 0xd0] || add.raw != [3, 0xc2] || sub.raw != [0x48]
            || cmp2.raw != cmp.raw || load.raw != left.raw || down.raw != dec2.raw
            || floor3.raw != floor2.raw || code.iter().any(|i| i.reloc)
            || self.cond_crossed(link.addr, end)
        {
            return None;
        }
        for (branch, op, target) in [
            (skip, 0x7e, next.addr), (be, 0x76, alt.addr), (jump, 0xeb, next.addr),
            (be2, 0x76, next.addr), (le, 0x7e, end), (be3, 0x76, end),
        ] {
            if branch.raw.first() != Some(&op) || branch.branch_target != Some(target) {
                return None;
            }
        }
        if code.windows(2).any(|p| {
            let addr = p[1].addr;
            p[0].end() != addr || (addr != alt.addr && addr != next.addr
                && self.label_addrs.contains(&addr))
        }) || self.jumpers.get(&alt.addr)?.as_slice() != [be.addr]
            || self.jumpers.get(&next.addr)?.len() != 3
        {
            return None;
        }
        let counter = |read: &MInsn, test: &MInsn, step: &MInsn| {
            let disp = ss(read, 0x8a, 0x45)?;
            let (name, ty) = self.outer_local(disp)?;
            let (&min, mem) = test.raw.split_last()?;
            if ty != "byte" || ss(step, 0xfe, 0x4d)? != disp
                || mem.strip_prefix(&[0x36, 0x80, read.raw[2] + 0x38]) != Some(&read.raw[3..])
            {
                return None;
            }
            Some((disp, name, min))
        };
        let (a, x, min_x) = counter(left, floor2, dec2)?;
        let (b, y, min_y) = counter(right, floor, dec)?;
        let bound = self.signed_outer_bound(ss(cmp, 0x3b, 0x45)?)?;
        let &[5, lo, hi] = offset.raw.as_slice() else { return None };
        let amount = i16::from_le_bytes([lo, hi]);
        if amount < 3 || a == b || ss(up, 0xfe, 0x45)? != b { return None; }
        let lines = vec![
            format!("  if {x} + {y} - 1 > {bound} then begin"),
            format!("    if {y} > {min_y} then Dec({y})"),
            format!("    else if {x} > {min_x} then Dec({x});"),
            "  end;".into(),
            format!("  if ({x} + {amount} > {bound}) and ({x} > {min_x}) then begin"),
            format!("    Dec({x});"),
            format!("    Inc({y});"),
            "  end;".into(),
        ];
        if lines.iter().any(|s| s.len() > STATEMENT_CAP) { return None; }
        let stop = self.take(pos, end - link.addr)?;
        self.found.flats.insert(link.addr, (end, lines));
        self.consumed.extend(pos..stop);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::SpanCtx;

    // Static TPC 7.0, nested signed comparisons on captured Byte locals.
    const CODE: &[u8] = b"\x8b\x7e\x04\x36\x80\x7d\xfd\x09\x7d\x06\x36\xfe\x45\xfd\xeb\x13\
        \x8b\x7e\x04\x36\xc6\x45\xfd\x00\x36\x80\x7d\xfc\x05\x7d\x04\x36\xfe\x45\xfc";

    fn scan(code: &[u8]) -> Engine {
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0], body_end: code.len() as i64,
            slots: vec![ParamSlotMirror {
                offset: 4, size: 2, is_var: false, typename: "Word".into(),
                capacity: None, is_link: true, is_result: false,
            }],
            ..Default::default()
        };
        let frame = ctx.outer_frames.entry(0).or_default();
        frame.insert(3, ("X".into(), "byte".into()));
        frame.insert(4, ("Y".into(), "byte".into()));
        Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn captured_increment_reuses_link_for_private_byte_reset() {
        let bytes = b"\x8b\x7e\x04\x36\xfe\x45\xfd\x36\xc6\x45\xfc\x01";
        let mut e = scan(bytes);
        e.label_addrs.insert(7);
        assert_eq!(e.captured_counter_tail(0), None);
        e.label_addrs.clear();
        e.insns[2].raw[3] = 0xfd;
        assert_eq!(e.captured_counter_tail(0), None);
        assert!(e.consumed.is_empty());
        e.insns[2].raw[3] = 0xfc;
        assert_eq!(e.captured_counter_tail(0), Some(3));
        assert_eq!(e.found.flats[&0].1, ["  Inc(X);", "  Y := 1;"]);
    }

    #[test]
    fn exclusive_counters_require_matching_tests_and_private_joins() {
        let code = b"\x8b\x7e\x04\x36\x80\xbd\x00\xff\x00\x74\x08\x36\x80\xbd\xff\xfe\x00\x75\x13\
            \x8b\x7e\x04\x36\x80\xbd\x00\xff\x00\x75\x0a\x36\x80\xbd\xff\xfe\x00\x75\x02\xeb\x18\
            \x8b\x7e\x04\x36\x80\xbd\x00\xff\x00\x74\x06\x36\xfe\x45\xfd\xeb\x07\
            \x8b\x7e\x04\x36\xfe\x45\xfc";
        let engine = || {
            let mut e = scan(code);
            let frame = e.ctx.outer_frames.get_mut(&0).unwrap();
            frame.insert(256, ("A".into(), "byte".into()));
            frame.insert(257, ("B".into(), "byte".into()));
            e
        };
        let mut e = engine();
        assert_eq!(e.captured_counter_tail(0), Some(18));
        assert_eq!(e.found.flats[&0].1, [
            "  if ((A <> 0) and (B <> 0)) or ((A = 0) and (B = 0)) then Exit;",
            "  if A <> 0 then begin", "    Inc(X);", "    Exit;", "  end;", "  Inc(Y);",
        ]);
        for case in 0..4 {
            let mut e = engine();
            match case {
                0 => e.insns[12].raw[5] = 1,
                1 => e.insns[7].branch_target = Some(38),
                2 => e.jumpers.get_mut(&40).unwrap().push(-2),
                _ => e.ctx.outer_frames.get_mut(&0).unwrap().get_mut(&4).unwrap().1 = "word".into(),
            }
            assert_eq!(e.captured_counter_tail(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn unsigned_guard_keeps_di_for_same_word_only() {
        let mut code = *b"\x8b\x7e\x04\x36\x83\x7d\xfc\x01\x76\x04\x36\xff\x4d\xfc";
        for (disp, expected) in [(0xfc, Some(4)), (0xfa, None)] {
            code[6] = disp;
            let mut e = scan(&code);
            e.ctx.outer_frames.get_mut(&0).unwrap().insert(4, ("N".into(), "word".into()));
            assert_eq!(e.captured_counter_tail(0), expected);
            if expected.is_some() {
                assert_eq!(e.found.conds[&0].1, "  if N > 1 then");
                assert_eq!(e.found.flats[&10].1[0], "  Dec(N);");
            }
        }
    }

    #[test]
    fn captured_word_steps_and_signed_byte_store() {
        // Static TPC 7.0: long BP and SS displacements, followed by Inc.
        let code = b"\x8a\x86\xfa\xfe\x98\x8b\x7e\x04\x36\x89\x85\x00\xfe\
                     \x8b\x7e\x04\x36\xff\x85\x00\xfe";
        let mut e = scan(code);
        e.ctx.frame_locals.insert(262, ("Delta".into(), "byte".into()));
        e.ctx.outer_frames.get_mut(&0).unwrap().insert(512, ("N".into(), "word".into()));
        assert_eq!(e.captured_word_update(0), Some(4));
        assert_eq!(e.found.flats[&0].1[0], "  N := ShortInt(Delta);");
        assert_eq!(e.captured_word_update(4), Some(6));
        assert_eq!(e.found.flats[&13].1[0], "  Inc(N);");
    }

    #[test]
    fn captured_word_step_requires_width_link_and_single_entry() {
        let mut e = scan(b"\x8b\x7e\x04\x36\xff\x4d\xfc");
        assert_eq!(e.captured_word_update(0), None);
        e.ctx.outer_frames.get_mut(&0).unwrap().insert(4, ("N".into(), "word".into()));
        e.label_addrs.insert(3);
        assert_eq!(e.captured_word_update(0), None);
        e.label_addrs.remove(&3);
        assert_eq!(e.captured_word_update(0), Some(2));
        assert_eq!(e.found.flats[&0].1[0], "  Dec(N);");
    }

    #[test]
    fn reset_keeps_link_for_second_counter() {
        let mut e = scan(CODE);
        assert_eq!(e.captured_counter_tail(0), Some(10));
        assert_eq!(e.found.flats[&0].1, [
            "  if ShortInt(X) < 9 then begin", "    Inc(X);", "    Exit;",
            "  end;", "  X := 0;", "  if ShortInt(Y) < 5 then Inc(Y);",
        ]);
    }

    #[test]
    fn wide_counters_exit_before_further_carry_handler() {
        let code = b"\x8b\x7e\x04\x36\x80\xbd\x00\xff\x09\x73\x07\x36\xfe\x85\x00\xff\xeb\x19\
            \x8b\x7e\x04\x36\xc6\x85\x00\xff\x01\x36\x80\xbd\xff\xfe\x05\x73\x07\
            \x36\xfe\x85\xff\xfe\xeb\x01\x90";
        let engine = || {
            let mut e = scan(code);
            let frame = e.ctx.outer_frames.get_mut(&0).unwrap();
            frame.insert(256, ("Col".into(), "byte".into()));
            frame.insert(257, ("Row".into(), "byte".into()));
            e
        };
        let mut e = engine();
        assert_eq!(e.captured_counter_tail(0), Some(11));
        assert_eq!(e.found.flats[&0].0, 42);
        assert_eq!(e.found.flats[&0].1, [
            "  if Col < 9 then begin", "    Inc(Col);", "    Exit;", "  end;",
            "  Col := 1;", "  if Row < 5 then begin", "    Inc(Row);", "    Exit;", "  end;",
        ]);
        for case in 0..4 {
            let mut e = engine();
            match case {
                0 => e.insns[10].branch_target = Some(42),
                1 => e.insns[6].raw[3] = 1,
                2 => e.insns[8].branch_target = Some(43),
                _ => e.insns[9].raw[4] = 0xff,
            }
            assert_eq!(e.captured_counter_tail(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn rebalance_requires_matching_counters_and_join() {
        // Static TPC 7.0, signed word bound and two unsigned byte floors.
        let bytes = [
            0x8b,0x7e,4, 0x36,0x8a,0x85,0x26,0xf7, 0x30,0xe4, 0x8b,0xd0,
            0x36,0x8a,0x85,0x27,0xf7, 0x30,0xe4, 3,0xc2, 0x48,
            0x36,0x3b,0x85,0x28,0xf7, 0x7e,31, 0x36,0x80,0xbd,0x26,0xf7,1,
            0x76,7, 0x36,0xfe,0x8d,0x26,0xf7, 0xeb,16, 0x8b,0x7e,4,
            0x36,0x80,0xbd,0x27,0xf7,1, 0x76,5, 0x36,0xfe,0x8d,0x27,0xf7,
            0x8b,0x7e,4, 0x36,0x8a,0x85,0x27,0xf7, 0x30,0xe4, 5,16,0,
            0x36,0x3b,0x85,0x28,0xf7, 0x7e,18, 0x36,0x80,0xbd,0x27,0xf7,1,
            0x76,10, 0x36,0xfe,0x8d,0x27,0xf7, 0x36,0xfe,0x85,0x26,0xf7,
        ];
        let make = || {
            let mut e = scan(&bytes);
            e.ctx.outer_frames.insert(0, [
                (2264, ("N".into(), "word".into())),
                (2265, ("X".into(), "byte".into())),
                (2266, ("Y".into(), "byte".into())),
            ].into());
            e
        };
        let mut e = make();
        assert_eq!(e.captured_counter_tail(0), Some(28));
        assert_eq!(e.found.flats[&0].1[0], "  if X + Y - 1 > Integer(N) then begin");
        assert_eq!(e.found.flats[&0].1[4], "  if (X + 16 > Integer(N)) and (X > 1) then begin");
        let mut wrong_counter = make();
        wrong_counter.insns[27].raw[3] += 1;
        let mut wrong_join = make();
        wrong_join.insns[13].branch_target = Some(0);
        for mut e in [wrong_counter, wrong_join] {
            assert_eq!(e.captured_counter_tail(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn wrong_target_or_counter_declines_atomically() {
        for (index, value) in [(9, 4), (13, 0xfc), (15, 17), (22, 0xfc), (34, 0xfd)] {
            let mut code = CODE.to_vec();
            code[index] = value;
            let mut e = scan(&code);
            assert_eq!(e.captured_counter_tail(0), None);
            assert!(e.consumed.is_empty());
        }
    }
}
