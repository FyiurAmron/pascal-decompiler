//! A static link can remain in DI while TPC pushes arguments or updates
//! the owner's storage. Only the latter can join a link-only Pascal call.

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
        if let [load, write] = code {
            let disp = store(write)?;
            let (name, kind) = self.outer_local(disp)?;
            if kind != "byte" || write.end() != self.ctx.body_end { return None; }
            self.far_span(pos, pos + 2)?;
            let stop = self.take(pos, write.end() - load.addr)?;
            return self.commit_line(pos, stop, format!("  {name} := {};", write.raw.last()?));
        }
        let (1, at) = path(code)? else { return None };
        let target = self.link_only_target(code, 1, at)?;
        if target >= self.own_start()? {
            return None;
        }
        let call = own_name(&self.ctx, target);
        let byte = |disp| self.outer_local(disp).filter(|(_, ty)| ty == "byte").map(|(name, _)| name);
        let lines = match &code[1..at - 1] {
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
