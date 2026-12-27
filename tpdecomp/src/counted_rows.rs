//! A captured Pointer addresses one-based rows. Column zero supplies
//! the saved Byte bound; the sibling call reads the indexed payload.
use super::{matrix_call::ss, saved_byte_for::Bounds};
use crate::s1b::{Engine, RowVerdict, STATEMENT_CAP};
use crate::s1b_help::{imul_immediate, own_name, ImulSource};
use crate::s6::MInsn;

fn factor(ins: &MInsn) -> Option<i64> {
    let (0, ImulSource::Register(0), n @ 3..=127) = imul_immediate(ins)? else { return None };
    (!(n as u8).is_power_of_two()).then_some(n)
}

impl Engine {
    fn row_sibling(&self, call: &MInsn) -> Option<String> {
        let target = call.branch_target?;
        if !matches!(call.raw.as_slice(), [0xe8, _, _]) || !self.span_set.contains(&target)
            || self.ctx.nested_owners.get(&self.own_start()?)? != self.ctx.nested_owners.get(&target)?
            || self.ctx.results.contains_key(&target) || self.ctx.constructors.contains(&target)
            || self.ret_of.get(&target) != Some(&8)
        {
            return None;
        }
        let slots = self.ctx.params.get(&target)?;
        let expected = [(10, "Word"), (8, "Word"), (6, "Byte"), (4, "Word")];
        if slots.len() != expected.len() || slots.iter().zip(expected).any(|(s, (offset, ty))| {
            s.offset != offset || s.size != 2 || s.typename != ty || s.is_var || s.is_result
                || s.is_link != (offset == 4)
        }) {
            return None;
        }
        Some(own_name(&self.ctx, target))
    }

    // byte_call_for has validated the enclosing constant loop, contiguous
    // bytes and sole entry to the row load. Require the entire inner loop
    // to consist of one call before exposing either control variable.
    pub(crate) fn counted_rows(&mut self, pos: i64, back: usize, depth: i64, header: String) -> Option<i64> {
        let start = pos as usize;
        let inner = pos + 3;
        let code = self.insns.get(start + 3..back.checked_sub(1)?)?;
        let [row, zero, pitch, link, ptr, add, count, _, first, _, guard, _, _, _,
            x, zx, scale, bias, px, _, sign, save, y, zy, shift, sum, py,
            col, extend, dx, index, widen, mul, parent, base, advance, column, cell,
            push, reload, di, call, _, _, _] = code else { return None };
        let &[0x05, lo, hi] = bias.raw.as_slice() else { return None };
        let bias = i16::from_le_bytes([lo, hi]);
        let &[0xc1, 0xe0, bits @ 2..=14] = shift.raw.as_slice() else { return None };
        let &[0xb0, lower @ 1..=255] = first.raw.as_slice() else { return None };
        let stride = factor(pitch)?;
        let [cmp, jump] = self.insns.get(back - 1..=back)? else { return None };
        if self.ctx.main_body || !self.has_link() || bias < 3 || i64::from(lower) >= stride
            || self.frame_disp(inner, 0x8a, 0)? != depth || zero.raw != [0x30, 0xe4]
            || link.raw != [0x8b, 0x7e, 4] || add.raw != [3, 0xf8]
            || count.raw != [0x26, 0x8a, 0x45, (-stride) as u8]
            || guard.raw.first() != Some(&0x77) || guard.branch_target != Some(cmp.addr)
            || self.jumpers.get(&cmp.addr)?.as_slice() != [guard.addr]
            || self.label_addrs.contains(&jump.addr)
            || [zx, zy, extend, widen].iter().any(|i| i.raw != zero.raw)
            || [px, py, push].iter().any(|i| i.raw != [0x50])
            || sign.raw != [0x98] || save.raw != [0x8b, 0xd0] || sum.raw != [3, 0xc2]
            || column.raw != [3, 0xfa] || di.raw != [0x57]
            || [(y, row), (col, x), (dx, save), (index, row), (mul, pitch), (parent, link),
                (base, ptr), (advance, add), (cell, count), (reload, link)].iter().any(|(a, b)| a.raw != b.raw)
        {
            return None;
        }
        let bound = self.frame_disp(inner + 7, 0x88, 0)?;
        let control = self.frame_disp(inner + 11, 0x88, 0)?;
        let body = inner + 14;
        let delta = self.frame_disp(body + 5, 0x8a, 0)?;
        if self.frame_disp(body, 0x8a, 0)? != control || control == depth
            || delta == control || delta == depth || delta >= bound || depth >= bound
            || self.insns[..start].iter().any(|i| crate::param_recovery::parameter_operands(i)
                .iter().any(|&(off, size)| off <= -bound && -bound < off + size.max(1)))
        {
            return None;
        }
        let byte = |d| {
            let (name, kind) = self.ctx.frame_locals.get(&d)?;
            (kind == "byte").then_some(name)
        };
        let (r, c, adjustment) = (byte(depth)?, byte(control)?, byte(delta)?);
        let (pointer, slot) = self.ancestor_far(1, ss(ptr, 0xc4, 0x7d)?)?;
        let name = format!("TRows{stride}");
        let view = format!("type:array[1..255,0..{}] of Byte", stride - 1);
        if slot.is_var || self.ctx.index_views.get(&name).is_some_and(|prior| prior != &view) {
            return None;
        }
        let grid = format!("{name}({pointer}^)");
        let args = format!("{c} * {} + {bias}, {r} * {} + ShortInt({adjustment}), {grid}[{r},{c}]",
            factor(scale)?, 1i64 << bits);
        let line = format!("  {}({args});", self.row_sibling(call)?);
        if line.len() > STATEMENT_CAP { return None }
        let bounds = Bounds {
            save: inner + 7, compare: inner + 9, lower: lower.to_string(),
            upper: format!("{grid}[{r},0]"),
            prefix: None,
        };
        let head = self.insns[start].addr;
        let flat = (x.addr, call.end());
        // The frame matcher accepts the initial jump from the enclosing
        // loop only while its header is registered.
        self.found.fors.insert(head, (row.addr, cmp.addr, jump.end(), header,
            Some(depth), false, None));
        if !matches!(self.frame_for_with_bounds(inner, Some(bounds)), RowVerdict::Commit(_)) {
            self.found.fors.shift_remove(&head);
            return None;
        }
        self.ctx.index_views.insert(name, view);
        self.found.flats.insert(flat.0, (flat.1, vec![line]));
        let stop = back as i64 + 1;
        self.consumed.extend(pos..stop);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::SpanCtx;

    fn example() -> Engine {
        let code = b"\xc6\x46\xfe\x01\xeb\x03\xfe\x46\xfe\
            \x8a\x46\xfe\x30\xe4\x6b\xc0\x0d\x8b\x7e\x04\x36\xc4\x7d\x06\x03\xf8\x26\x8a\x45\xf3\
            \x88\x46\xfc\xb0\x01\x3a\x46\xfc\x77\x53\x88\x46\xff\xeb\x03\xfe\x46\xff\
            \x8a\x46\xff\x30\xe4\x6b\xc0\x06\x05\x07\x00\x50\
            \x8a\x46\xfd\x98\x8b\xd0\x8a\x46\xfe\x30\xe4\xc1\xe0\x03\x03\xc2\x50\
            \x8a\x46\xff\x30\xe4\x8b\xd0\x8a\x46\xfe\x30\xe4\x6b\xc0\x0d\
            \x8b\x7e\x04\x36\xc4\x7d\x06\x03\xf8\x03\xfa\x26\x8a\x45\xf3\x50\
            \x8b\x7e\x04\x57\xe8\x8d\x00\x8a\x46\xff\x3a\x46\xfc\x75\xb2\
            \x80\x7e\xfe\x08\x75\x85";
        let slot = |offset, ty: &str| ParamSlotMirror {
            offset, size: if ty == "Pointer" { 4 } else { 2 }, typename: ty.into(),
            capacity: None, is_var: false, is_link: offset == 4, is_result: false,
        };
        let mut ctx = SpanCtx {
            sub_sp: 4, body_end: code.len() as i64, allow_for: true, g_plus: true,
            spans: vec![0, 256, 512], slots: vec![slot(4, "Word")],
            nested_owners: [(0, 512), (256, 512)].into(),
            ..Default::default()
        };
        ctx.params.insert(512, vec![slot(6, "Pointer")]);
        ctx.params.insert(256, vec![slot(10, "Word"), slot(8, "Word"), slot(6, "Byte"), slot(4, "Word")]);
        for d in 1..=4 {
            ctx.frame_locals.insert(d, (format!("L{d}"), "byte".into()));
        }
        Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn row_count_and_cell_share_a_pointer_cast() {
        let mut e = example();
        assert_eq!(crate::s1b_drive::drive_scan(&mut e, false), Some(true));
        assert_eq!(e.found.fors[&0].3, "  for L2 := 1 to 8 do");
        assert_eq!(e.found.fors[&9].3, "  for L1 := 1 to TRows13(A0^)[L2,0] do");
        assert_eq!(e.found.fors[&9].6, Some(4));
        assert_eq!(e.found.flats[&48].1[0],
            "  P0100(L1 * 6 + 7, L2 * 8 + ShortInt(L3), TRows13(A0^)[L2,L1]);");
        assert_eq!(e.ctx.index_views["TRows13"], "type:array[1..255,0..12] of Byte");
        assert_eq!(e.consumed.len(), e.insns.len());
    }

    #[test]
    fn rejects_different_row_owner_stride_or_latch() {
        for case in 0..5 {
            let mut e = example();
            match case {
                0 => e.ctx.params.get_mut(&512).unwrap()[0].is_var = true,
                1 => e.insns[36].raw[2] += 1,
                2 => e.insns[46].raw[2] += 1,
                3 => e.ctx.params.get_mut(&256).unwrap()[2].is_var = true,
                _ => { e.ctx.nested_owners.remove(&256); }
            }
            assert_eq!(e.counted_rows(0, 49, 2, "for L2 := 1 to 8 do".into()), None);
            assert!(e.found.fors.is_empty() && e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }
}
