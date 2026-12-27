//! A guarded table read with a Boolean row selector and a saved byte column.
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::widen_name;
use crate::s6::MInsn;
use crate::span::{i_le, u_le};

// TPC materializes equality to zero with OR, MOV, JNE, INC.
fn zero_test(code: &[MInsn]) -> Option<()> {
    let [test, clear, skip, inc] = code else { return None };
    (test.raw == [8, 0xc0] && clear.raw == [0xb0, 0] && skip.raw == [0x75, 1]
        && inc.raw == [0x40] && skip.branch_target == Some(inc.end())).then_some(())
}

fn masked_test(code: &[MInsn]) -> Option<String> {
    let [zero, push, address, pop, load, mask, rest @ ..] = code else { return None };
    let [0xbf, offset @ ..] = address.raw.as_slice() else { return None };
    let &[0x24, bits] = mask.raw.as_slice() else { return None };
    if zero.raw != [0x31, 0xc0] || push.raw != [0x50] || pop.raw != [7]
        || load.raw != [0x26, 0x8a, 5] || offset.len() != 2 || u_le(offset) == 0
        || bits == 0 || bits == 255 { return None; }
    zero_test(rest)?;
    Some(format!("(Mem[0:{}] and {bits} = 0)", u_le(offset)))
}

impl Engine {
    pub(super) fn masked_lookup(&mut self, pos: i64) -> Option<i64> {
        let stop = pos + 43;
        let c = self.insns.get(pos as usize..stop as usize)?;
        let [0xa0, index @ ..] = c[0].raw.as_slice() else { return None };
        let [0x80, 0xbd, guard @ .., 0] = c[3].raw.as_slice() else { return None };
        let &[0xc1, 0xe7, shift @ 2..=8] = c[38].raw.as_slice() else { return None };
        let [0x8a, 0x85, base @ ..] = c[40].raw.as_slice() else { return None };
        let [0x36, 0x88, 0x45 | 0x85, disp @ ..] = c[42].raw.as_slice() else { return None };
        let end = c[42].end();
        if !self.ctx.g_plus || !self.has_link() || end != self.ctx.body_end
            || c[1].raw != [0x30, 0xe4] || c[2].raw != [0x8b, 0xf8]
            || c[4].raw != [0x75, 2] || c[4].branch_target != Some(c[6].addr)
            || c[5].raw.first() != Some(&0xeb) || c[5].branch_target != Some(end)
            || c[6].raw != c[0].raw || c[7].raw != c[1].raw || c[8].raw != [0x8b, 0xc8]
            || c[19].raw != [0x8a, 0xd0] || c[30].raw != [0x32, 0xc2]
            || c[35].raw != [0x98] || c[36].raw != [0x40] || c[37].raw != c[2].raw
            || c[39].raw != [3, 0xf9] || c[41].raw != [0x8b, 0x7e, 4]
            || (disp.len() == 1) != i8::try_from(i_le(disp)).is_ok()
            || i8::try_from(i_le(base)).is_ok() || i8::try_from(i_le(guard)).is_ok()
        {
            return None;
        }
        // The fallthrough after each materialized test has one private edge.
        for (from, to) in [(4usize, 6usize), (17, 19), (28, 30), (33, 35)] {
            if self.jumpers.get(&c[to].addr)?.as_slice() != [c[from].addr] { return None; }
        }
        for (a, b) in [(0, 6), (6, 19), (19, 30), (30, 35), (35, 43)] {
            self.far_span(pos + a, pos + b)?;
        }
        if c.windows(2).any(|p| p[0].end() != p[1].addr)
            || self.take(pos, end - c[0].addr)? != stop { return None; }
        // TPC evaluates the right XOR operand first, saving it in DL.
        let right = masked_test(&c[9..19])?;
        let left = masked_test(&c[20..30])?;
        zero_test(&c[31..35])?;
        let col = widen_name(&self.ctx, "global", u_le(index), &["byte", "shortint"])?;
        let col = format!("Byte({col})");
        let (dest, kind) = self.outer_local(i_le(disp))?;
        if kind != "byte" { return None; }
        let (test, key, decl) = self.byte_lookup_view(u_le(guard), 1, &col)?;
        let pitch = 1i64 << shift;
        let row = format!("ShortInt(Ord(not ({left} xor\n    {right}))) + 1");
        let (cell, grid, view) = self.byte_lookup_cell(u_le(base), pitch, &row, Some(&col))?;
        let views = [(key, decl), (grid, view)];
        let text = format!("  if {test} = 0 then Exit;\n  {dest} := {cell};");
        let lines: Vec<_> = text.lines().map(str::to_owned).collect();
        if lines.iter().any(|s| s.len() > STATEMENT_CAP)
            || views.iter().any(|(k, v)| self.ctx.index_views.get(k).is_some_and(|old| old != v))
        {
            return None;
        }
        self.ctx.index_views.extend(views);
        self.consumed.extend(pos..stop);
        self.found.flats.insert(c[0].addr, (end, lines));
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{model::ParamSlotMirror, s1b::SpanCtx, s6::disassemble_rs};

    fn example() -> Engine {
        let mut bytes = vec![
            0xa0, 0, 4, 0x30, 0xe4, 0x8b, 0xf8, 0x80, 0xbd, 0x10, 1, 0,
            0x75, 2, 0xeb, 76, 0xa0, 0, 4, 0x30, 0xe4, 0x8b, 0xc8,
        ];
        for (bits, op, reg) in [(5, 0x8a, 0xd0), (32, 0x32, 0xc2)] {
            bytes.extend([0x31, 0xc0, 0x50, 0xbf, 10, 2, 7, 0x26, 0x8a, 5, 0x24, bits,
                8, 0xc0, 0xb0, 0, 0x75, 1, 0x40, op, reg]);
        }
        bytes.extend([8, 0xc0, 0xb0, 0, 0x75, 1, 0x40, 0x98, 0x40, 0x8b, 0xf8,
            0xc1, 0xe7, 4, 3, 0xf9, 0x8a, 0x85, 0, 1, 0x8b, 0x7e, 4, 0x36, 0x88, 0x45, 0xfe]);
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0], body_end: bytes.len() as i64,
            linked_prefix_end: Some(768), ..Default::default()
        };
        ctx.slots.push(ParamSlotMirror {
            offset: 4, size: 2, is_var: false, typename: "Word".into(), capacity: None,
            is_link: true, is_result: false,
        });
        ctx.variables.insert(1024, ("I".into(), "shortint".into()));
        ctx.local_names.insert(1024);
        ctx.outer_frames.entry(0).or_default().insert(2, ("B".into(), "byte".into()));
        Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn saved_column_and_private_mask_tests() {
        let mut e = example();
        assert_eq!(e.indexed_byte_guard(0), Some(43));
        assert_eq!(e.found.flats[&0].1.join(" "), concat!(
            "  if Lookup0110B1.A[Byte(I)] = 0 then Exit;   B := Lookup0100B16.A[ShortInt(Ord(not (",
            "(Mem[0:522] and 32 = 0) xor     (Mem[0:522] and 5 = 0)))) + 1, Byte(I)];"));
        for bad in 0..5 {
            let mut e = example();
            match bad {
                0 => e.insns[6].raw[1] += 1,
                1 => e.jumpers.get_mut(&e.insns[30].addr).unwrap().push(99),
                2 => e.insns[19].raw[1] = 0xc8,
                3 => e.ctx.body_end += 1,
                _ => e.ctx.outer_frames.clear(),
            }
            assert_eq!(e.masked_lookup(0), None);
            assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }
}
