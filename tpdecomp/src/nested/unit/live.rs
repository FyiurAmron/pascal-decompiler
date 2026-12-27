//! A static link can remain in DI while TPC pushes arguments, tests an
//! ancestor's storage or updates it. Argument pushes only prove provenance.

use super::{path, Engine, MInsn};
use crate::s1b_help::own_name;

/// Return the signed displacement of an SS:[DI + disp] operand. Check
/// the complete encoding, including the optional immediate byte.
fn field(i: &MInsn, op: u8, reg: u8, immediate: bool) -> Option<i64> {
    let [0x36, opcode, mode, tail @ ..] = i.raw.as_slice() else { return None };
    if *opcode != op || (mode >> 3) & 7 != reg {
        return None;
    }
    let width = match mode & 0xc7 {
        0x45 => 1,
        0x85 => 2,
        _ => return None,
    };
    if tail.len() != width + usize::from(immediate) {
        return None;
    }
    let disp = crate::frame_layout::displacement(&tail[..width])?;
    (disp < 0 && (width == 1 || disp < -128)).then_some(disp)
}

fn store(i: &MInsn) -> Option<i64> {
    field(i, 0xc6, 0, true)
}

/// Follow only instructions whose exact opcodes preserve DI, SS and BP.
/// A conditional skip may leave the sequence but may not join it again.
/// The caller checks incoming edges against the whole instruction stream.
pub(super) fn link_push(code: &[MInsn], mut at: usize) -> Option<usize> {
    let mut skip = None;
    loop {
        let i = code.get(at)?;
        if i.far_call.is_some() {
            return None;
        }
        if i.raw == [0x57] {
            let end = code.get(at + 1)?.end();
            if skip.is_some_and(|target| target < end) {
                return None;
            }
            return Some(at);
        }
        if let [0x70..=0x7f, distance @ 1..=127] = i.raw.as_slice() {
            if skip.is_some() || i.branch_target != Some(i.end() + i64::from(*distance)) {
                return None;
            }
            skip = i.branch_target;
        } else if i.branch_target.is_some() || !(matches!(i.raw.as_slice(),
            [0x50] | [0x30, 0xe4] | [0x8b, 0xd8] | [0x8b, 0x46, _] | [0x99]
            | [0xb9, _, _] | [0xf7, 0xf9] | [0x2b, 0xc3] | [0x40] | [0x80, 0x7e, _, _])
            || field(i, 0xff, 6, false).is_some() // push word
            || field(i, 0x8a, 0, false).is_some() // mov al
            || field(i, 0x88, 0, false).is_some() // mov ..., al
            || field(i, 0x80, 7, true).is_some()  // cmp byte
            || field(i, 0xfe, 0, false).is_some() // inc byte
            || field(i, 0xfe, 1, false).is_some() // dec byte
            || store(i).is_some())
        {
            return None;
        }
        at += 1;
    }
}

impl Engine {
    /// BASM invalidates TPC's register cache. Only reuse a link after
    /// already lifted, uninterrupted Pascal writes, with no side entry.
    pub(super) fn committed_link_depth(&self, pos: i64) -> Option<usize> {
        if !self.has_link() {
            return None;
        }
        let mut start = pos as usize;
        while start > 0 && store(&self.insns[start - 1]).is_some() {
            start -= 1;
        }
        if start == pos as usize || start == 0 {
            return None;
        }
        start -= 1;
        let code = &self.insns[start..];
        let (depth, call) = path(code)?;
        if depth != 1 || start + call != pos as usize + 1
            || code[1..=call].iter().any(|i| self.label_addrs.contains(&i.addr))
            || !(start as i64..pos).all(|p| self.consumed.contains(&p))
        {
            return None;
        }
        let mut addr = code[0].addr;
        while addr < code[call - 1].addr {
            let (end, _) = self.found.flats.get(&addr)?;
            if *end <= addr {
                return None;
            }
            addr = *end;
        }
        (addr == code[call - 1].addr).then_some(depth)
    }

    // The function result is the first Word below its BP. A nested
    // procedure can assign it and then exit through its own epilogue.
    fn parent_word_result(&mut self, pos: i64) -> Option<i64> {
        let owner = *self.ctx.nested_owners.get(&self.own_start()?)?;
        if self.ctx.results.get(&owner)? != "Word" { return None; }
        let code = self.insns.get(pos as usize..)?;
        let byte = |d| self.outer_local(d).filter(|(_, ty)| ty == "byte").map(|(name, _)| name);
        let mut lines = Vec::new();
        let mut at = 1;
        if let Some(d) = field(code.get(1)?, 0xfe, 0, false) {
            let counter = byte(d)?;
            let cmp = code.get(2)?;
            if field(cmp, 0x80, 7, true)? != d || code.get(3)?.raw.first() != Some(&0x76) {
                return None;
            }
            lines.push(format!("  Inc({counter});"));
            lines.push(format!("  if {counter} > {} then begin", cmp.raw.last()?));
            at = 4;
        }
        let source = byte(field(code.get(at)?, 0x8a, 0, false)?)?;
        let shift = crate::s1b_help::shift_immediate(code.get(at + 2)?)?;
        if code[at + 1].raw != [0x30, 0xe4] || shift.op != "shl" || shift.width != 2
            || shift.rm != 0xc0 || !(2..=15).contains(&shift.count) { return None; }
        let (bias, store) = match code.get(at + 3)?.raw.as_slice() {
            [0x40] if code.get(at + 4)?.raw == [0x40] => (2, at + 5),
            [0x40] => (1, at + 4),
            &[5, lo, hi] if (3..=32767).contains(&u16::from_le_bytes([lo, hi])) =>
                (u16::from_le_bytes([lo, hi]), at + 4),
            _ => return None,
        };
        if field(code.get(store)?, 0x89, 0, false)? != -2 { return None; }
        let exit = code.get(store + 1)?;
        if !matches!(exit.raw.first(), Some(0xeb | 0xe9)) || exit.branch_target != Some(self.ctx.body_end)
            || at == 4 && code[3].branch_target != Some(exit.end()) { return None; }
        let indent = if at == 4 { "    " } else { "  " };
        let name = own_name(&self.ctx, owner);
        lines.push(format!("{indent}{name} := {source} shl {} + {bias};", shift.count));
        lines.push(format!("{indent}Exit;"));
        if at == 4 { lines.push("  end;".into()); }
        let stop = pos + store as i64 + 2;
        self.far_span(pos, stop)?;
        if self.take(pos, exit.end() - code[0].addr)? != stop
            || lines.iter().any(|line| line.len() > crate::s1b::STATEMENT_CAP) { return None; }
        self.found.flats.insert(code[0].addr, (exit.end(), lines));
        self.consumed.extend(pos..stop);
        Some(stop)
    }

    /// Preserve the field update and its guard when the shared DI load
    /// makes a split into independent BASM and Pascal rows inexact.
    pub(crate) fn unit_link_updates(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        if code.first()?.raw != [0x8b, 0x7e, 4] || !self.has_link() || !self.ctx.g_plus
            || pos > 0 && !self.consumed.contains(&(pos - 1))
                && self.insns[pos as usize - 1].id == crate::x86_ids::X86_INS_PUSH
        {
            return None;
        }
        if let Some(stop) = self.parent_word_result(pos) { return Some(stop); }
        let code = self.insns.get(pos as usize..)?;
        let depth = super::link_depth(code)?;
        let byte = |disp| self.ancestor_local(depth, disp).filter(|(_, ty)| ty == "byte").map(|(name, _)| name);
        if let [test, skip, exit, next, ..] = &code[depth..] {
            if matches!(test.raw.as_slice(), [0x36, 0x80, 0x7d | 0xbd, .., 0])
                && skip.raw.first() == Some(&0x74) && skip.branch_target == Some(next.addr)
                && matches!(exit.raw.first(), Some(0xeb | 0xe9))
                && exit.branch_target == Some(self.ctx.body_end) && next.addr < self.ctx.body_end
            {
                let (disp, 1) = crate::ancestor_arrays::field_access(test)? else { return None };
                let name = byte(disp)?;
                let stop = self.straight_group(pos, depth + 3)?;
                return self.commit_line(pos, stop, format!("  if {name} <> 0 then Exit;"));
            }
        }
        if let [write] = &code[depth..] {
            let disp = store(write)?;
            let name = byte(disp)?;
            if write.end() != self.ctx.body_end { return None; }
            self.far_span(pos, pos + depth as i64 + 1)?;
            let stop = self.take(pos, write.end() - code[0].addr)?;
            return self.commit_line(pos, stop, format!("  {name} := {};", write.raw.last()?));
        }
        // A local address calculation overwrites DI, ending the run of
        // captured assignments without a sibling call consuming the link.
        let writes = code[depth..].iter().take_while(|i| store(i).is_some()).count();
        let end = depth + writes;
        if writes >= 2 && code.get(end)?.raw.starts_with(&[0x8d, 0xbe]) {
            let stop = self.straight_group(pos, end)?;
            self.far_span(pos, stop)?;
            let mut lines = Vec::new();
            for i in &code[depth..end] {
                let line = format!("  {} := {};", byte(store(i)?)?, i.raw.last()?);
                if line.len() > crate::s1b::STATEMENT_CAP { return None; }
                lines.push(line);
            }
            self.found.flats.insert(code[0].addr, (code[end - 1].end(), lines));
            self.consumed.extend(pos..stop);
            return Some(stop);
        }
        let (_, at) = path(code)?;
        let target = self.link_only_target(code, depth, at)?;
        if target >= self.own_start()? {
            return None;
        }
        let call = own_name(&self.ctx, target);
        let lines = match &code[depth..at - 1] {
            // TPC saves the captured subtrahend in BX across signed
            // division. DI still addresses the frame for the store and call.
            [rhs, extend, save, _, cwd, divisor, div, sub, inc, dst] if depth == 1 => {
                let &[0xb9, lo, hi] = divisor.raw.as_slice() else { return None };
                let n = i16::from_le_bytes([lo, hi]);
                let (local, ty) = self.ctx.frame_locals.get(&self.frame_disp(pos + 4, 0x8b, 0)?)?;
                if ty != "integer" || n < 2 || extend.raw != [0x30, 0xe4]
                    || save.raw != [0x8b, 0xd8] || cwd.raw != [0x99] || div.raw != [0xf7, 0xf9]
                    || sub.raw != [0x2b, 0xc3] || inc.raw != [0x40]
                    || code[..=at].iter().any(|i| self.ctx.unlifted_sites.contains(&i.addr))
                {
                    return None;
                }
                let right = byte(field(rhs, 0x8a, 0, false)?)?;
                let out = byte(field(dst, 0x88, 0, false)?)?;
                vec![format!("  {out} := {local} div {n} - {right} + 1;"), format!("  {call};")]
            }
            [cmp, jump] if jump.branch_target == Some(code[at].end()) => {
                let name = byte(field(cmp, 0x80, 7, true)?)?;
                let op = match jump.raw.first()? {
                    0x74 => "<>",
                    0x75 => "=",
                    _ => return None,
                };
                vec![format!("  if {name} {op} {} then begin", cmp.raw.last()?),
                    format!("    {call};"), "  end;".into()]
            }
            [cmp, jump, change] if jump.branch_target == Some(code[at].end()) => {
                let disp = field(cmp, 0x80, 7, true)?;
                let limit = cmp.raw.last()?;
                let (op, action, reg) = match jump.raw.first()? {
                    0x73 => ("<", "Inc", 0),
                    0x76 => (">", "Dec", 1),
                    _ => return None,
                };
                if field(change, 0xfe, reg, false)? != disp {
                    return None;
                }
                let name = byte(disp)?;
                vec![format!("  if {name} {op} {limit} then begin"), format!("    {action}({name});"),
                    format!("    {call};"), "  end;".into()]
            }
            stores @ ([_] | [_, _]) => {
                let mut lines = Vec::new();
                for i in stores {
                    lines.push(format!("  {} := {};", byte(store(i)?)?, i.raw.last()?));
                }
                lines.push(format!("  {call};"));
                lines
            }
            _ => return None,
        };
        let stop = pos + at as i64 + 1;
        if lines.iter().any(|line| line.len() > crate::s1b::STATEMENT_CAP)
            || (pos..stop).any(|p| self.consumed.contains(&p))
        {
            return None;
        }
        self.found.flats.insert(code[0].addr, (code[at].end(), lines));
        self.consumed.extend(pos..stop);
        Some(stop)
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::{RowVerdict, SpanCtx};
    use crate::s6::disassemble_rs;

    // TPC 7.0 G+ sibling call: the caller at 64 reads the frame of the
    // common parent at 256. The callee at zero pops the static link.
    fn scan(middle: &[u8]) -> Engine {
        let mut code = vec![0x8b, 0x7e, 4];
        code.extend_from_slice(middle);
        code.extend_from_slice(&[0x57, 0xe8]);
        let end = 68 + code.len() as i64 + 2;
        code.extend_from_slice(&(-(end as i16)).to_le_bytes());
        let link = ParamSlotMirror {
            offset: 4, size: 2, typename: "Word".into(), capacity: None,
            is_var: false, is_link: true, is_result: false,
        };
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 64, 256], body_start: 68, body_end: end,
            slots: vec![link.clone()], ..Default::default()
        };
        ctx.params.insert(0, vec![link]);
        ctx.nested_owners.extend([(0, 256), (64, 256)]);
        ctx.outer_frames.entry(64).or_default().extend([
            (2, ("Count".into(), "byte".into())), (3, ("Row".into(), "byte".into())),
        ]);
        Engine::new(disassemble_rs(&code, 68, &Default::default()), ctx, true)
    }

    #[test]
    fn result_assignment_requires_word_owner_and_child_exit() {
        let code = [0x8b, 0x7e, 4, 0x36, 0xfe, 0x45, 0xfc, 0x36, 0x80, 0x7d, 0xfc, 9,
            0x76, 18, 0x36, 0x8a, 0x45, 0xfd, 0x30, 0xe4, 0xc1, 0xe0, 7,
            5, 6, 0, 0x36, 0x89, 0x45, 0xfe, 0xeb, 1, 0x90];
        let mut ctx = scan(&[]).ctx;
        ctx.body_end = ctx.body_start + code.len() as i64;
        ctx.outer_frames.get_mut(&64).unwrap().insert(4, ("N".into(), "byte".into()));
        let mut e = Engine::new(disassemble_rs(&code, ctx.body_start, &Default::default()), ctx, true);
        assert_eq!(e.unit_link_updates(0), None);
        e.ctx.results.insert(256, "Word".into());
        assert_eq!(e.unit_link_updates(0), Some(10));
        assert_eq!(e.found.flats[&68].1[2], "    P0100 := Row shl 7 + 6;");
    }

    #[test]
    fn ss_arguments_only_supply_provenance() {
        for (middle, depth, at) in [
            (&[0x36, 0xff, 0xb5, 0x7e, 0xff, 0x36, 0xff, 0xb5, 0x7c, 0xff][..], 1, 4),
            (&[0x36, 0x8b, 0x7d, 4, 0x36, 0xff, 0x75, 0xfa, 0x36, 0xff, 0x75, 0xf8], 2, 5),
            (&[0x36, 0x8a, 0x45, 0xfe, 0x50], 1, 4),
        ] {
            let e = scan(middle);
            assert_eq!(path(&e.insns), Some((depth, at)));
            assert!(e.unit_link_call(0).is_none());
            assert!(e.unit_link_call(at as i64 - 1).is_none());
        }
        for bad in [&[0x47][..], &[0x8b, 0xf8], &[0x36, 0xc4, 0x7d, 6], &[0xe8, 0, 0],
            &[0x36, 0x8b, 0x7d, 6], &[0x74, 1], &[0x36, 0x8a, 0x45, 0xfe, 0x5f]] {
            assert!(path(&scan(bad).insns).is_none());
        }
    }

    #[test]
    fn tested_byte_and_callee_must_share_the_walked_frame() {
        let guard = [0x36, 0x8b, 0x7d, 4, 0x36, 0x80, 0xbd, 0xfe, 0xfe, 0, 0x74, 4];
        let mut e = scan(&guard);
        assert!(e.unit_link_updates(0).is_none());
        e.ctx.nested_owners.insert(64, 128);
        e.ctx.nested_owners.insert(128, 256);
        e.ctx.outer_frames.entry(128).or_default().insert(258, ("Flag".into(), "byte".into()));
        for case in 0..4 {
            let mut bad = scan(&guard);
            bad.ctx = e.ctx.clone();
            match case {
                0 => { bad.ctx.nested_owners.insert(0, 128); }
                1 => { bad.label_addrs.insert(bad.insns[4].addr); }
                2 => bad.insns[1].raw[3] = 6,
                _ => { bad.ctx.outer_frames.get_mut(&64).unwrap().insert(5, ("Flag".into(), "byte".into())); }
            }
            assert!(bad.unit_link_updates(0).is_none());
            assert!(bad.consumed.is_empty());
        }
        assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(6));
        assert_eq!(e.found.flats[&68].1, ["  if Flag <> 0 then begin", "    P0000;", "  end;"]);

        let tail = [0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 0x36, 0xc6, 0x85, 0xfe, 0xfe, 0];
        let mut ctx = e.ctx;
        ctx.body_end = 68 + tail.len() as i64;
        let mut e = Engine::new(disassemble_rs(&tail, 68, &Default::default()), ctx, true);
        assert_eq!(e.unit_link_updates(0), Some(3));
        assert_eq!(e.found.flats[&68].1, ["  Flag := 0;"]);
    }

    #[test]
    fn signed_quotient_update_preserves_sibling_link() {
        let mut e = scan(&[
            0x36,0x8a,0x45,0xfe, 0x30,0xe4, 0x8b,0xd8, 0x8b,0x46,0xfe, 0x99,
            0xb9,128,0, 0xf7,0xf9, 0x2b,0xc3, 0x40, 0x36,0x88,0x45,0xfd,
        ]);
        e.ctx.frame_locals.insert(2, ("I".into(), "word".into()));
        assert_eq!(e.unit_link_updates(0), None);
        e.ctx.frame_locals.insert(2, ("I".into(), "integer".into()));
        e.insns[8].raw[1] = 0xc2;
        assert_eq!(e.unit_link_updates(0), None);
        e.insns[8].raw[1] = 0xc3;
        assert_eq!(e.unit_link_updates(0), Some(13));
        assert_eq!(e.found.flats[&68].1, ["  Row := I div 128 - Count + 1;", "  P0000;"]);
    }

    #[test]
    fn preserve_guard_and_update_before_live_sibling_call() {
        let guard = [0x36, 0x80, 0x7d, 0xfe, 234, 0x73, 8, 0x36, 0xfe, 0x45, 0xfe];
        let mut e = scan(&guard);
        assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(6));
        assert_eq!(e.found.flats[&68].1, [
            "  if Count < 234 then begin", "    Inc(Count);", "    P0000;", "  end;",
        ]);
        let mut dec = scan(&[0x36, 0x80, 0x7d, 0xfe, 1, 0x76, 8, 0x36, 0xfe, 0x4d, 0xfe]);
        assert_eq!(dec.unit_link_updates(0), Some(6));
        assert_eq!(dec.found.flats[&68].1, [
            "  if Count > 1 then begin", "    Dec(Count);", "    P0000;", "  end;",
        ]);
        for case in 0..6 {
            let mut bad = scan(&guard);
            match case {
                0 => { bad.label_addrs.insert(bad.insns[3].addr); }
                1 => { bad.ctx.results.insert(0, "Byte".into()); }
                2 => { bad.ctx.nested_owners.insert(0, 300); }
                3 => bad.insns[3].reloc = true,
                4 => bad.insns[3].raw[3] = 0xfd,
                _ => bad.ctx.params.get_mut(&0).unwrap()[0].size = 4,
            }
            assert!(bad.unit_link_updates(0).is_none());
            assert!(bad.consumed.is_empty());
        }
    }

    #[test]
    fn captured_stores_stop_before_local_address() {
        let bytes = [0x36, 0xc6, 0x45, 0xfe, 4, 0x36, 0xc6, 0x45, 0xfd, 0,
            0x8d, 0xbe, 0x76, 0xff];
        let mut e = scan(&bytes);
        assert_eq!(e.unit_link_updates(0), Some(3));
        assert_eq!(e.found.flats[&68].1, ["  Count := 4;", "  Row := 0;"]);
        assert!(!e.consumed.contains(&3));
        let mut bad = scan(&bytes);
        bad.label_addrs.insert(bad.insns[2].addr);
        assert_eq!(bad.unit_link_updates(0), None);
        assert!(bad.consumed.is_empty());
    }

    #[test]
    fn reuse_only_a_link_kept_by_pascal_assignments() {
        let stores = [0x36, 0xc6, 0x45, 0xfe, 1, 0x36, 0xc6, 0x45, 0xfd, 1];
        let mut pair = scan(&stores);
        assert_eq!(pair.unit_link_updates(0), Some(5));
        assert_eq!(pair.found.flats[&68].1, ["  Count := 1;", "  Row := 1;", "  P0000;"]);
        let mut e = scan(&stores);
        assert!(e.unit_link_call(3).is_none());
        e.consumed.extend(0..3);
        assert!(e.unit_link_call(3).is_none());
        e.found.flats.insert(68, (e.insns[3].addr, vec!["  Count := 1;".into(), "  Row := 1;".into()]));
        assert_eq!(e.unit_link_call(3), Some((0, 4)));
        e.label_addrs.insert(e.insns[3].addr);
        assert!(e.unit_link_call(3).is_none());
    }
}
