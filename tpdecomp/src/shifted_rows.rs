//! G+ shifted DS rows and literal calls with a LongInt from a DS or frame row.

use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::{value_param, var_text};
use crate::s6::MInsn;

fn same_index(a: &[MInsn], b: &[MInsn]) -> bool {
    a[..4].iter().zip(&b[..4]).all(|(x, y)| x.raw == y.raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::SpanCtx;

    const INDEX: &[u8] = b"\x8a\x46\x06\x30\xe4\x8b\xf8\xc1\xe7\x04";

    fn engine(code: &[u8]) -> Engine {
        let mut ctx = SpanCtx { g_plus: true, body_end: code.len() as i64, ..Default::default() };
        ctx.variables.insert(0x100, ("Enabled".into(), "shortint".into()));
        ctx.variables.insert(0x200, ("Data[0]".into(), "byte".into()));
        ctx.arrays.insert(0x200, ("Data".into(), 64));
        let slot = |offset, size, ty: &str| ParamSlotMirror {
            offset, size, typename: ty.into(), is_result: false, is_link: false,
            is_var: false, capacity: None,
        };
        ctx.slots.push(slot(6, 2, "Byte"));
        ctx.record_text.insert(15, b"abc".to_vec());
        ctx.cross_names.insert((1, 0), "U.P".into());
        ctx.cross_bytes.insert(1 << 16, 8);
        ctx.cross_slots.insert((1, 0), vec![slot(10, 4, "string"), slot(6, 4, "LongInt")]);
        let relocs = if code[0] == 0xbf { [code.len() as i64 - 2].into() } else { Default::default() };
        Engine::new(crate::s6::disassemble_rs(code, 0, &relocs), ctx, false)
    }

    #[test]
    fn exit_requires_private_transfer_to_epilogue() {
        let code = [&b"\x80\x3e\x00\x01\x00\x74\x11"[..], INDEX,
            b"\x80\xbd\x14\x02\x00\x75\x02\xeb\x01\x90"].concat();
        let mut e = engine(&code);
        assert_eq!(e.shifted_row_exit(0), Some(9));
        assert_eq!(e.found.gotos[&0].1, "  if (Enabled = 0) or (Rows0200_16_1[A0,4] = 0) then Exit;");
        let mut e = engine(&code);
        e.jumpers.get_mut(&24).unwrap().push(27);
        assert_eq!(e.shifted_row_exit(0), None);
        assert!(e.ctx.index_views.is_empty());
    }

    #[test]
    fn signed_remainder_preserves_both_indices_and_store() {
        let code = [INDEX, b"\x8a\x85\x14\x02\x98\x8b\xc8", INDEX,
            b"\x8a\x85\x15\x02\x98\x99\xf7\xf9\x92\x40\x8a\xd0", INDEX, b"\x88\x95\x15\x02"].concat();
        let mut e = engine(&code);
        assert_eq!(e.shifted_row_mod(0), Some(23));
        assert_eq!(e.found.flats[&0].1[0],
            "  Rows0200_16_1[A0,5] := ShortInt(Rows0200_16_1[A0,5]) mod ShortInt(Rows0200_16_1[A0,4]) + 1;");
        for at in [5, 7, 14, 15, 18, 22] {
            let mut e = engine(&code);
            e.insns[at].raw[0] ^= 1;
            assert_eq!(e.shifted_row_mod(0), None);
            assert!(e.consumed.is_empty() && e.ctx.index_views.is_empty());
        }
    }

    #[test]
    fn paired_longint_requires_signature_and_adjacent_words() {
        let code = [&b"\xbf\x0f\x00\x0e\x57"[..], INDEX,
            b"\x8a\x85\x15\x02\x98\xd1\xe0\x8b\xf0\xd1\xe0\x01\xf0\x8b\xd0", INDEX,
            b"\x03\xfa\xff\xb5\x12\x02\xff\xb5\x10\x02\x9a\x00\x00\x01\x00"].concat();
        let mut e = engine(&code);
        assert_eq!(e.shifted_pair_call(0), Some(22));
        assert_eq!(e.found.flats[&0].1[0], "  U.P('abc', Pairs0210R16[A0].C[ShortInt(Rows0200_16_1[A0,5])].D);");
        assert_eq!(e.found.order, [15]);
        for case in 0..4 {
            let mut e = engine(&code);
            match case {
                0 => e.ctx.cross_slots[&(1, 0)][1].is_var = true,
                1 => e.insns[19].raw[2] += 1,
                2 => { e.label_addrs.insert(e.insns[10].addr); }
                _ => e.ctx.slots[0].typename = "ShortInt".into(),
            }
            assert_eq!(e.shifted_pair_call(0), None);
            assert!(e.found.order.is_empty() && e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }
}

impl Engine {
    fn shifted_index(&self, code: &[MInsn]) -> Option<(String, i64)> {
        let &[0x8a, 0x46, disp @ 1..=127] = code.first()?.raw.as_slice() else { return None };
        let &[0xc1, 0xe7, shift @ 2..=14] = code.get(3)?.raw.as_slice() else { return None };
        let (index, slot) = value_param(&self.ctx, i64::from(disp))?;
        (self.ctx.g_plus && slot.size == 2 && slot.typename == "Byte"
            && code[1].raw == [0x30, 0xe4] && code[2].raw == [0x8b, 0xf8])
            .then_some((index, 1 << shift))
    }

    fn shifted_field(&self, index: &str, pitch: i64, lo: u8, hi: u8) -> Option<(String, String, String)> {
        let base = i64::from(u16::from_le_bytes([lo, hi]));
        if self.ctx.linked_prefix_end.is_some_and(|end| base < end) { return None }
        self.ds_index_view(base, pitch, 1, index, "Byte", true)
    }

    // The first equality goes directly to the short Exit jump. Its only
    // other predecessor is the fallthrough of the indexed comparison.
    pub(super) fn shifted_row_exit(&mut self, pos: i64) -> Option<i64> {
        let c = self.insns.get(pos as usize..)?.get(..9)?;
        let &[0x80, 0x3e, a, b, 0] = c[0].raw.as_slice() else { return None };
        let &[0x80, 0xbd, lo, hi, 0] = c[6].raw.as_slice() else { return None };
        let end = c[8].end();
        if self.ctx.main_body || self.ctx.funct.is_some() || end >= self.ctx.body_end
            || c[1].raw.first() != Some(&0x74) || c[1].branch_target != Some(c[8].addr)
            || c[7].raw != [0x75, 2] || c[8].raw.first() != Some(&0xeb)
            || c[8].branch_target != Some(self.ctx.body_end)
            || self.jumpers.get(&c[8].addr)?.as_slice() != [c[1].addr]
            || c[1..8].iter().any(|i| self.label_addrs.contains(&i.addr))
            || c.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || c.windows(2).any(|p| p[0].end() != p[1].addr)
            || self.take(pos, end - c[0].addr)? != pos + 9
        {
            return None;
        }
        let offset = i64::from(u16::from_le_bytes([a, b]));
        let flag = self.ctx.variables.get(&offset)?;
        if !matches!(flag.1.as_str(), "byte" | "shortint") { return None }
        let flag = var_text(&self.ctx, offset, flag);
        let (index, pitch) = self.shifted_index(&c[2..])?;
        let (field, name, view) = self.shifted_field(&index, pitch, lo, hi)?;
        let line = format!("  if ({flag} = 0) or ({field} = 0) then Exit;");
        if line.len() > STATEMENT_CAP { return None }
        self.ctx.index_views.insert(name, view);
        self.found.gotos.insert(c[0].addr, (self.ctx.body_end, line, end));
        self.consumed.extend(pos..pos + 9);
        Some(pos + 9)
    }

    // IDIV takes the divisor in CX. XCHG selects the signed remainder;
    // the low byte survives in DL while TPC recomputes the destination.
    pub(super) fn shifted_row_mod(&mut self, pos: i64) -> Option<i64> {
        let c = self.insns.get(pos as usize..)?.get(..23)?;
        let &[0x8a, 0x85, a, b] = c[4].raw.as_slice() else { return None };
        let &[0x8a, 0x85, lo, hi] = c[11].raw.as_slice() else { return None };
        if c[5].raw != [0x98] || c[6].raw != [0x8b, 0xc8]
            || c[12].raw != [0x98] || c[13].raw != [0x99] || c[14].raw != [0xf7, 0xf9]
            || c[15].raw != [0x92] || c[16].raw != [0x40] || c[17].raw != [0x8a, 0xd0]
            || c[22].raw != [0x88, 0x95, lo, hi] || !same_index(c, &c[7..]) || !same_index(c, &c[18..])
            || c.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
        {
            return None;
        }
        let (index, pitch) = self.shifted_index(c)?;
        let (divisor, alias, decl) = self.shifted_field(&index, pitch, a, b)?;
        let (dst, name, view) = self.shifted_field(&index, pitch, lo, hi)?;
        if alias != name || decl != view || divisor == dst { return None }
        let stop = self.straight_group(pos, c.len())?;
        let line = format!("  {dst} := ShortInt({dst}) mod ShortInt({divisor}) + 1;");
        self.commit_line(pos, stop, line)?;
        self.ctx.index_views.insert(name, view);
        Some(stop)
    }

    // Column * 6 is formed as 2*c + 4*c before reloading the row.
    fn shifted_pair_arg(&self, c: &[MInsn]) -> Option<(String, Vec<(String, String)>)> {
        let &[0x8a, 0x85, a, b] = c[7].raw.as_slice() else { return None };
        let &[0xff, 0xb5, h0, h1] = c[19].raw.as_slice() else { return None };
        let &[0xff, 0xb5, l0, l1] = c[20].raw.as_slice() else { return None };
        let base = i64::from(u16::from_le_bytes([l0, l1]));
        if c[8].raw != [0x98] || c[9].raw != [0xd1, 0xe0] || c[10].raw != [0x8b, 0xf0]
            || c[11].raw != c[9].raw || c[12].raw != [1, 0xf0] || c[13].raw != [0x8b, 0xd0]
            || !same_index(&c[3..], &c[14..]) || c[18].raw != [3, 0xfa]
            || base + 2 != i64::from(u16::from_le_bytes([h0, h1]))
        {
            return None;
        }
        let (index, pitch) = self.shifted_index(&c[3..])?;
        if pitch < 8 || !(base..base + pitch).contains(&i64::from(u16::from_le_bytes([a, b]))) {
            return None;
        }
        let (column, name, view) = self.shifted_field(&index, pitch, a, b)?;
        let (pairs, decl) = self.row_pair_view(base, pitch)?;
        Some((format!("{pairs}[{index}].C[ShortInt({column})].D"), vec![(name, view), (pairs, decl)]))
    }

    pub(super) fn shifted_pair_call(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        if code.first()?.raw.first() != Some(&0xbf) { return None }
        let count = match code.get(3)?.raw.first()? {
            0x8b => 10,
            0x8a => 22,
            _ => return None,
        };
        let c = code.get(..count)?;
        let call = c.last()?;
        if !call.reloc || call.raw.first() != Some(&0x9a)
            || c.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
        {
            return None;
        }
        let key = call.far_call?;
        let slots = self.ctx.cross_slots.get(&key)?;
        let [text, number] = slots.as_slice() else { return None };
        if text.typename != "string" || number.typename != "LongInt"
            || text.offset != 10 || number.offset != 6
            || slots.iter().any(|s| s.size != 4 || s.is_var || s.is_result || s.is_link)
            || self.ctx.cross_results.contains_key(&key) || self.ctx.far_funcs.contains_key(&key)
            || self.ctx.cross_bytes.get(&((key.0 << 16) | key.1)) != Some(&8)
        {
            return None;
        }
        let callee = self.ctx.cross_names.get(&key)?;
        let (literal, arg, _) = self.cs_literal_arg(pos, text.capacity)?;
        let (number, views) = if count == 10 {
            let (expr, view) = self.record_tail_longint(pos + 3)?;
            (expr, vec![view])
        } else {
            self.shifted_pair_arg(c)?
        };
        let line = format!("  {callee}({arg}, {number});");
        let stop = self.straight_group(pos, c.len())?;
        self.commit_line(pos, stop, line)?;
        self.note_literal(literal);
        self.ctx.index_views.extend(views);
        Some(stop)
    }
}
