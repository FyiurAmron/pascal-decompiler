//! WITH on a matrix element. TPC saves ES:DI in a four-byte temporary,
//! reloading it after each independent subscript calculation and call.
use super::{Engine, Matrix, STATEMENT_CAP};
use crate::s1b_help::own_name;

fn tail(offset: u8, width: i64) -> Option<String> {
    let field = i64::from(offset);
    (field >= 6 && field < width && offset <= 127).then(|| format!("T[{}]", field - 6))
}

impl Matrix<'_> {
    fn expect(&mut self, sequence: &[&[u8]]) -> Option<()> {
        for raw in sequence {
            if self.next()?.raw.as_slice() != *raw { return None }
        }
        Some(())
    }

    pub(super) fn indexed_byte(&mut self, opcode: u8, mode: u8) -> Option<String> {
        let index = self.signed_index()?;
        let stride = self.scale(7)?;
        let &[op, rm, lo, hi] = self.next()?.raw.as_slice() else { return None };
        if op != opcode || rm != mode || i8::try_from(i16::from_le_bytes([lo, hi])).is_ok() {
            return None;
        }
        self.field(&[lo, hi], stride, None, index)
    }

    fn grid_call(&mut self, e: &Engine, width: i64) -> Option<Vec<String>> {
        let load = self.next()?;
        let ("mem", addr) = crate::s1a::byte_load(load)? else { return None };
        let entry = self.ctx.variables.get(&addr)?;
        if load.raw[0] != 0xa0 || entry.1 != "byte" { return None }
        self.expect(&[&[0x50]])?;
        let mut args = vec![(crate::s1b_help::var_text(self.ctx, addr, entry), false)];
        while self.code.first()?.raw.first() == Some(&0xa0) {
            args.push((self.indexed_byte(0x8a, 0x85)?, false));
            self.expect(&[&[0x50]])?;
        }
        if args.len() < 2 { return None }
        self.expect(&[&[0xc4, 0x7e, 0xfc]])?;
        while self.code.first()?.raw.first() == Some(&0x26) {
            match self.next()?.raw.as_slice() {
                &[0x26, 0x8a, 0x45, off] => {
                    args.push((tail(off, width)?, false));
                    self.expect(&[&[0x50]])?;
                }
                [0x26, 0xff, 0x35] => args.push(("W[0]".into(), true)),
                &[0x26, 0xff, 0x75, off @ (2 | 4)] => args.push((format!("W[{}]", off / 2), true)),
                _ => return None,
            }
        }
        let call = self.next()?;
        let target = call.branch_target?;
        let slots = self.ctx.params.get(&target)?;
        if !matches!(call.raw.as_slice(), [0xe8, _, _]) || !e.span_set.contains(&target)
            || self.ctx.results.contains_key(&target) || self.ctx.constructors.contains(&target)
            || e.ret_of.get(&target) != Some(&(args.len() as i64 * 2))
        {
            return None;
        }
        let mut lines = vec![format!("      {}(", own_name(self.ctx, target))];
        let mut args = args.into_iter();
        for (i, slot) in slots.iter().enumerate() {
            if slot.is_var || slot.is_link || slot.is_result { return None }
            let (text, word) = args.next()?;
            let arg = match (word, slot.size, slot.typename.as_str()) {
                (true, 2, "Word") | (false, 2, "Byte") => text,
                (false, 2, "Boolean") => format!("Boolean({text})"),
                // TPC pushes the Real field directly, high word first.
                (true, 6, "Real") if text == "W[2]" => {
                    for expected in ["W[1]", "W[0]"] {
                        let (part, true) = args.next()? else { return None };
                        if part != expected { return None }
                    }
                    "V".into()
                }
                _ => return None,
            };
            if slot.offset != 4 + 2 * args.len() as i64 { return None }
            let suffix = if i + 1 == slots.len() { ");" } else { "," };
            let line = lines.last_mut()?;
            if line.len() + arg.len() + 1 + suffix.len() > STATEMENT_CAP - 6 {
                lines.push(format!("        {arg}{suffix}"));
            } else {
                if i > 0 { line.push(' '); }
                line.push_str(&arg);
                line.push_str(suffix);
            }
        }
        args.next().is_none().then_some(lines)
    }

    fn copy_real(&mut self, e: &Engine) -> Option<String> {
        self.expect(&[
            &[0xc4, 0x7e, 0xfc], &[0x26, 0x8b, 5], &[0x26, 0x8b, 0x5d, 2],
            &[0x26, 0x8b, 0x55, 4], &[0x52], &[0x53], &[0x50],
        ])?;
        let index = self.signed_index()?;
        let stride = self.scale(7)?;
        self.expect(&[&[0x58], &[0x5b], &[0x5a]])?;
        let &[0x89, 0x85, lo, hi] = self.next()?.raw.as_slice() else { return None };
        let base = u16::from_le_bytes([lo, hi]);
        for (mode, delta) in [(0x9d, 2), (0x95, 4)] {
            let [a, b] = base.checked_add(delta)?.to_le_bytes();
            self.expect(&[&[0x89, mode, a, b]])?;
        }
        let (dst, name, view) = e.ds_index_view(base.into(), stride, 1, &index, "Real", true)?;
        self.views.insert(name, view);
        Some(format!("      {dst} := V;"))
    }
}

impl Engine {
    pub(crate) fn with_grid(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        if self.ctx.main_body || self.ctx.funct.is_some() || self.ctx.sub_sp != 4
            || code.get(3)?.raw != [0x8b, 0xd0]
        {
            return None;
        }
        let mut m = Matrix { ctx: &self.ctx, code, views: Default::default() };
        let (pitch, width, col, row) = m.address()?;
        let &[0x81, 0xc7, lo, hi] = m.next()?.raw.as_slice() else { return None };
        if pitch <= width || pitch % width != 0 || i8::try_from(i16::from_le_bytes([lo, hi])).is_ok() {
            return None;
        }
        let base = i64::from(u16::from_le_bytes([lo, hi]));
        let (cell, name, view) = self.ds_index_view(
            base, width, pitch / width, &format!("{row},{col}"), "SplitReal", true,
        )?;
        m.views.insert(name, view);
        m.expect(&[&[0x1e], &[7], &[0x89, 0x7e, 0xfc], &[0x8c, 0x46, 0xfe]])?;
        let &[0x26, 0x80, 0x7d, guard, 0] = m.next()?.raw.as_slice() else { return None };
        let branch = m.next()?;
        if !matches!(branch.raw.as_slice(), [0x74, _]) { return None }
        let mut lines = vec![format!("  with {cell} do"),
            format!("    if {} <> 0 then begin", tail(guard, width)?)];
        lines.extend(m.grid_call(self, width)?);
        while m.code.get(1)?.raw.starts_with(&[0x26, 0x8a, 0x55]) {
            m.expect(&[&[0xc4, 0x7e, 0xfc]])?;
            let &[0x26, 0x8a, 0x55, field] = m.next()?.raw.as_slice() else { return None };
            let dst = m.indexed_byte(0x88, 0x95)?;
            lines.push(format!("      {dst} := {};", tail(field, width)?));
        }
        lines.push(m.copy_real(self)?);
        lines.push("    end;".into());
        let count = code.len() - m.code.len();
        let end = code[count - 1].end();
        let stop = self.straight_group(pos, count)?;
        if branch.branch_target? != end || stop != pos + count as i64
            || lines.iter().any(|line| line.len() > STATEMENT_CAP)
            || code[1..count].iter().any(|i| self.label_addrs.contains(&i.addr))
            // A BP-relative subscript would alias the WITH temporary.
            || code[..count].iter().any(|i| i.raw.first() == Some(&0x8a)
                && matches!(crate::s1a::byte_load(i), Some(("frame", _))))
            || code[..count].windows(2).any(|p| p[0].end() != p[1].addr)
            || self.insns[..pos as usize].iter().chain(m.code).any(|ins| {
                crate::param_recovery::parameter_operands(ins).iter().any(|&(off, _)| off < 0)
            })
        {
            return None;
        }
        let views = m.views;
        self.ctx.index_views.extend(views);
        self.found.with_frame = true;
        self.consumed.extend(pos..stop);
        self.found.flats.insert(code[0].addr, (end, lines));
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{frame_layout, model::ParamSlotMirror, s1b::SpanCtx, s6::disassemble_rs};

    fn example(extra: &[u8]) -> Engine {
        // Five 11-byte records per row. The three pushes and the later
        // Real copy must agree on the start of the selected record.
        let mut bytes = vec![
            0xa0, 64, 0, 0x98, 0x6b, 0xc0, 11, 0x8b, 0xd0,
            0xa0, 65, 0, 0x98, 0x6b, 0xf8, 55, 3, 0xfa, 0x81, 0xc7, 1, 2,
            0x1e, 7, 0x89, 0x7e, 0xfc, 0x8c, 0x46, 0xfe,
            0x26, 0x80, 0x7d, 8, 0, 0x74, 0,
        ];
        let body = bytes.len();
        bytes.extend([
            0xa0, 64, 0, 0x50,
            0xa0, 64, 0, 0x98, 0x6b, 0xf8, 11, 0x8a, 0x85, 7, 2, 0x50,
            0xc4, 0x7e, 0xfc, 0x26, 0x8a, 0x45, 6, 0x50,
            0x26, 0xff, 0x75, 4, 0x26, 0xff, 0x75, 2, 0x26, 0xff, 0x35, 0xe8,
        ]);
        bytes.extend((-256i16 - bytes.len() as i16 - 2).to_le_bytes());
        bytes.extend([
            0xc4, 0x7e, 0xfc, 0x26, 0x8a, 0x55, 6,
            0xa0, 64, 0, 0x98, 0x6b, 0xf8, 11, 0x88, 0x95, 6, 2,
            0xc4, 0x7e, 0xfc, 0x26, 0x8b, 5, 0x26, 0x8b, 0x5d, 2, 0x26, 0x8b, 0x55, 4,
            0x52, 0x53, 0x50, 0xa0, 64, 0, 0x98, 0x6b, 0xf8, 11, 0x58, 0x5b, 0x5a,
            0x89, 0x85, 0, 2, 0x89, 0x9d, 2, 2, 0x89, 0x95, 4, 2,
        ]);
        bytes[body - 1] = (bytes.len() - body) as u8;
        bytes.extend_from_slice(extra);
        let mut ctx = SpanCtx {
            sub_sp: 4, g_plus: true, spans: vec![0, 256], body_start: 256,
            body_end: 256 + bytes.len() as i64, ..Default::default()
        };
        ctx.variables.insert(64, ("I".into(), "byte".into()));
        ctx.variables.insert(65, ("J".into(), "byte".into()));
        ctx.program_gaps.insert(512, 551);
        let types = ["Byte", "Boolean", "Byte", "Word", "Word", "Word"];
        ctx.params.insert(0, types.iter().enumerate().map(|(i, ty)| ParamSlotMirror {
            offset: 14 - 2 * i as i64, size: 2, typename: ty.to_string(),
            is_var: false, is_link: false, is_result: false, capacity: None,
        }).collect());
        Engine::new(disassemble_rs(&bytes, 256, &Default::default()), ctx, false)
    }

    #[test]
    fn split_real_and_with_pointer_share_storage() {
        let mut e = example(&[]);
        assert_eq!(e.indexed_byte_guard(0), Some(e.insns.len() as i64));
        let lines = &e.found.flats[&256].1;
        assert_eq!(lines[0], "  with Row0201.A[ShortInt(J),ShortInt(I)] do");
        assert!(lines.join(" ").contains("T[0], W[2], W[1], W[0]"));
        assert!(lines.iter().any(|s| s.contains("R0200[ShortInt(I)].V := V;")));
        assert!(e.ctx.index_views["Row0201"].contains("array[0..4] of Byte"));
        let mut locals = vec![("L2".into(), "Word".into(), 2), ("L4".into(), "Word".into(), 2)];
        frame_layout::trim_local_declarations(
            &e.insns, &e.ctx, &e.found, lines, 0, &mut locals, true, &Default::default(),
        ).unwrap();
        assert!(locals.is_empty());
    }

    #[test]
    fn typed_real_requires_high_word_first() {
        for reversed in [false, true] {
            let mut e = example(&[]);
            let slots = e.ctx.params.get_mut(&0).unwrap();
            *slots = crate::param_recovery::join_real_slots(std::mem::take(slots), &[4].into());
            if reversed {
                let high = e.insns.iter().position(|ins| ins.raw == [0x26, 0xff, 0x75, 4]).unwrap();
                e.insns[high].raw[3] = 2;
                e.insns[high + 1].raw[3] = 4;
                assert_eq!(e.with_grid(0), None);
            } else {
                assert_eq!(e.with_grid(0), Some(e.insns.len() as i64));
                assert!(e.found.flats[&256].1.join(" ").contains("T[0], V);"));
            }
        }
    }

    #[test]
    fn with_requires_private_frame_and_complete_copy() {
        for change in 0..5 {
            let mut e = example(if change == 0 { &[0x8b, 0x46, 0xfc] } else { &[] });
            match change {
                0 => (),
                1 => e.insns.last_mut().unwrap().raw[2] += 1,
                2 => { e.jumpers.insert(e.insns[4].addr, vec![1]); }
                3 => e.ctx.params.get_mut(&0).unwrap()[2].is_var = true,
                _ => e.insns[13].raw[3] = 11,
            }
            assert_eq!(e.with_grid(0), None);
            assert!(!e.found.with_frame && e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }
}
