//! A nested procedure stores a parent's Byte parameter through a local
//! pointer. The byte form can substitute a default for a sentinel value.
use super::{field, Engine, STATEMENT_CAP};
use crate::s1b_help;

impl Engine {
    fn field_default(&self, pos: i64) -> Option<(i64, String)> {
        let code = self.insns.get(pos as usize..)?;
        match code.first()?.raw.as_slice() {
            &[0xa0, lo, hi] => {
                let offset = i64::from(u16::from_le_bytes([lo, hi]));
                let entry = self.ctx.variables.get(&offset)?;
                if !matches!(entry.1.as_str(), "byte" | "shortint") { return None }
                let value = s1b_help::var_text(&self.ctx, offset, entry);
                Some((pos + 1, format!("Byte({value})")))
            }
            &[0x6a, limit @ 1..=127] => {
                let call = code.get(1)?;
                let (seg, off) = call.far_call?;
                if !matches!(call.raw.as_slice(), [0x9a, _, _, _, _])
                    || self.ctx.system_seg != Some(seg)
                    || self.ctx.helpers.get(&off)?.name != "random_limit"
                {
                    return None;
                }
                Some((pos + 2, format!("Random({limit})")))
            }
            _ => None,
        }
    }

    pub(super) fn captured_field(&mut self, pos: i64) -> Option<i64> {
        let [link, access, next, ..] = self.insns.get(pos as usize..)? else { return None };
        if link.raw != [0x8b, 0x7e, 4] || !self.has_link() { return None }
        let (offset, guard) = match access.raw.as_slice() {
            &[0x36, 0x8a, 0x45, d] if next.raw == [0x30, 0xe4] => (d, None),
            &[0x36, 0x80, 0x7d, d, value] if matches!(next.raw.as_slice(), [0x75, _]) =>
                (d, Some(value)),
            _ => return None,
        };
        let (src, kind) = self.ancestor_scalar(1, i64::from(offset as i8), 1)?;
        if kind != "byte" { return None }
        let (at, default) = if guard.is_some() {
            self.field_default(pos + 3)?
        } else {
            (pos + 3, String::new())
        };
        let base = self.far_base(at)?;
        let view = base.view?;
        let [les, store, rest @ ..] = self.insns.get(at as usize..)? else { return None };
        let [0x26, op, operand @ ..] = store.raw.as_slice() else { return None };
        if *op != if guard.is_some() { 0x88 } else { 0x89 } { return None }
        let dst = field(&base.name, operand, guard.is_none())?;
        let (stop, lines) = if let Some(value) = guard {
            let [jump, alt, load, reload, write, ..] = rest else { return None };
            if !matches!(jump.raw.as_slice(), [0xeb, _]) || jump.branch_target != Some(write.end())
                || next.branch_target != Some(alt.addr)
                || self.jumpers.get(&alt.addr)?.as_slice() != [next.addr]
                || alt.raw != link.raw || load.raw != [0x36, 0x8a, 0x45, offset]
                || reload.raw != les.raw || write.raw != store.raw
            {
                return None;
            }
            (at + 7, vec![
                format!("  if {src} = {value} then"),
                format!("    {dst} := Chr({default})"),
                "  else".into(),
                format!("    {dst} := Chr({src});"),
            ])
        } else {
            (at + 2, vec![format!("  {dst} := {src};")])
        };
        let span = &self.insns[pos as usize..stop as usize];
        let end = span.last()?.end();
        if lines.iter().any(|line| line.len() > STATEMENT_CAP)
            || span.windows(2).any(|p| p[0].end() != p[1].addr)
            || span.iter().any(|i| (i.reloc && i.far_call.is_none())
                || self.ctx.unlifted_sites.contains(&i.addr)
                || i.addr != link.addr && Some(i.addr) != next.branch_target
                    && (self.label_addrs.contains(&i.addr) || self.jumpers.contains_key(&i.addr)))
            || self.take_rtl(pos, end - link.addr)? != stop
        {
            return None;
        }
        self.ctx.index_views.insert(view.0, view.1);
        self.consumed.extend(pos..stop);
        self.found.flats.insert(link.addr, (end, lines));
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{model::{HelperMirror, ParamSlotMirror}, s1b::SpanCtx, s6::disassemble_rs};

    fn example(bytes: &[u8]) -> Engine {
        let param = ParamSlotMirror {
            offset: 8, size: 2, typename: "Byte".into(), capacity: None,
            is_link: false, is_result: false, is_var: false,
        };
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 100], nested_owners: [(0, 100)].into(),
            body_end: bytes.len() as i64, system_seg: Some(3), rtl_safe: true,
            slots: vec![ParamSlotMirror { offset: 4, is_link: true, ..param.clone() }],
            params: [(100, vec![param])].into(), ..Default::default()
        };
        for depth in [2, 4] {
            ctx.frame_locals.insert(depth, (format!("L{depth}"), "word".into()));
        }
        ctx.helpers.insert(7, HelperMirror {
            name: "random_limit".into(), pops: 2, framed: false, note: String::new(),
        });
        ctx.variables.insert(32, ("Limit".into(), "byte".into()));
        Engine::new(disassemble_rs(bytes, 0, &Default::default()), ctx, false)
    }

    fn guarded(default: &[u8]) -> Engine {
        let mut code = vec![0x8b, 0x7e, 4, 0x36, 0x80, 0x7d, 8, 99, 0x75, 9 + default.len() as u8];
        code.extend_from_slice(default);
        let store = [0xc4, 0x7e, 0xfc, 0x26, 0x88, 0x45, 12];
        code.extend(store);
        code.extend([0xeb, 14, 0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 8]);
        code.extend(store);
        code.push(0x90);
        example(&code)
    }

    #[test]
    fn unsigned_parent_byte_widens_before_les() {
        let mut e = example(&[
            0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 8, 0x30, 0xe4,
            0xc4, 0x7e, 0xfc, 0x26, 0x89, 0x45, 10,
        ]);
        assert_eq!(e.far_record_moves(0), Some(5));
        assert_eq!(e.found.flats[&0].1, ["  Word((@Fields4[10])^) := A0;"]);
    }

    #[test]
    fn sentinel_selects_random_or_global_default() {
        let mut e = guarded(&[0x6a, 9, 0x9a, 7, 0, 3, 0]);
        assert_eq!(e.far_record_moves(0), Some(12));
        assert_eq!(e.found.flats[&0].1, [
            "  if A0 = 99 then", "    Fields4[12] := Chr(Random(9))",
            "  else", "    Fields4[12] := Chr(A0);",
        ]);
        let mut e = guarded(&[0xa0, 32, 0]);
        assert_eq!(e.far_record_moves(0), Some(11));
        assert_eq!(e.found.flats[&0].1[1], "    Fields4[12] := Chr(Byte(Limit))");
    }

    #[test]
    fn require_private_arms_same_field_and_verified_helper() {
        for case in 0..5 {
            let mut e = guarded(&[0x6a, 9, 0x9a, 7, 0, 3, 0]);
            match case {
                0 => e.ctx.system_seg = Some(4),
                1 => e.insns[11].raw[3] = 14,
                2 => e.insns[9].raw[3] = 6,
                3 => e.jumpers.get_mut(&e.insns[8].addr).unwrap().push(99),
                _ => { e.label_addrs.insert(e.insns[5].addr); }
            }
            assert_eq!(e.far_record_moves(0), None);
            assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }
}
