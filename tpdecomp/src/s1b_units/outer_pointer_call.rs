//! G+ calls using a pointer or a buffer address from the immediate parent.
use super::{Engine, MInsn};
use crate::index_expr::{parse, Expr, LiveDi, Source, Widen};
use crate::s1b_help::{imul_immediate, index_operand, own_name, push_immediate, ImulSource};

fn captured_push(ins: &MInsn) -> Option<i64> {
    match *ins.raw.as_slice() {
        [0x36, 0xff, 0x75, d] => Some(i64::from(d as i8)),
        [0x36, 0xff, 0xb5, lo, hi] => {
            let d = i16::from_le_bytes([lo, hi]);
            i8::try_from(d).is_err().then_some(i64::from(d))
        }
        _ => None,
    }
}

impl Engine {
    // Taking the address of a captured array adds its full displacement
    // to the static link and pushes SS:DI, without loading the contents.
    pub(super) fn outer_buffer_call(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        if code.first()?.raw != [0x8b, 0x7e, 4] || !self.has_link() { return None }
        let child = self.own_start()?;
        self.ctx.nested_owners.get(&child)?;
        let buffers = self.ctx.outer_buffers.get(&child)?;
        let address = |at: usize| {
            let [link, add, ss, di] = code.get(at..at + 4)? else { return None };
            let &[0x81, 0xc7, lo, hi] = add.raw.as_slice() else { return None };
            if link.raw != [0x8b, 0x7e, 4] || ss.raw != [0x16] || di.raw != [0x57] {
                return None;
            }
            buffers.get(&-i64::from(i16::from_le_bytes([lo, hi])))
        };
        let (src, size) = address(0)?;
        if code.get(4)?.raw == [0x0e] {
            let call = code.get(5)?;
            let target = call.branch_target?;
            let [slot] = self.ctx.params.get(&target)?.as_slice() else { return None };
            if !matches!(call.raw.as_slice(), [0xe8, _, _]) || !self.span_set.contains(&target)
                || self.ctx.results.contains_key(&target) || self.ctx.constructors.contains(&target)
                || self.ret_of.get(&target) != Some(&4) || slot.is_var || slot.is_link || slot.is_result
                || (slot.offset, slot.size, slot.typename.as_str()) != (6, 4, "Pointer")
            {
                return None;
            }
            let stop = self.straight_group(pos, 6)?;
            let callee = own_name(&self.ctx, target);
            return self.commit_line(pos, stop, format!("  {callee}(@{src});"));
        }

        // Separately declared anonymous arrays have distinct Pascal types.
        // Cast both to one local type to select the forward copy helper.
        let (dst, extent) = address(4)?;
        let call = code.get(9)?;
        if size != extent || src == dst || *size < 128 || push_immediate(&code[8])? != *size
            || !self.helper_named(pos + 9, "block_assign")
        {
            return None;
        }
        let ty = format!("TBuffer{size}");
        let decl = format!("type:array[0..{}] of Byte", size - 1);
        if self.ctx.index_views.get(&ty).is_some_and(|prior| prior != &decl) { return None }
        let stop = self.straight_group(pos, 10)?;
        self.take_rtl(pos, call.end() - code[0].addr)?;
        self.commit_line(pos, stop, format!("  {ty}({dst}) := {ty}({src});"))?;
        self.ctx.index_views.insert(ty, decl);
        Some(stop)
    }

    fn scaled_outer_arg(&self, code: &[MInsn]) -> Option<(usize, String)> {
        let arg = parse(code, LiveDi::Outer(1))?;
        if arg.reg != 0 || code.get(arg.end)?.raw != [0x50] { return None }
        let scale = match &arg.expr {
            Expr::Offset(base, 3..=32767) if arg.end == 4 && code[3].raw[0] == 0x05 => base.as_ref(),
            expr if arg.end == 3 => expr,
            _ => return None,
        };
        let Expr::Scale(src, n) = scale else { return None };
        if *n <= 6 || (*n as u64).is_power_of_two()
            || !matches!(src.as_ref(), Expr::Leaf(Source::Outer(1, d), Widen::Unsigned) if *d < 0)
        {
            return None;
        }
        Some((arg.end + 1, self.render_index_expr(&arg.expr)?))
    }

    // Local Word products precede the link load. Each Word is reused as
    // a memory addend, so DX alone can preserve the column across the row.
    fn local_matrix_args(&self, code: &[MInsn]) -> Option<(usize, String, String, String, (i64, String))> {
        let product = |part: &[MInsn]| {
            let arg = parse(part, LiveDi::None)?;
            let scale = match &arg.expr {
                Expr::Offset(base, 3..=32767) if arg.end == 2 && part[1].raw[0] == 5 => base.as_ref(),
                expr if arg.end == 1 => expr,
                _ => return None,
            };
            let Expr::Scale(src, n) = scale else { return None };
            let Expr::Leaf(Source::Frame(d), Widen::Word) = **src else { return None };
            if arg.reg != 0 || part.get(arg.end)?.raw != [0x50] || *n <= 6 || (*n as u64).is_power_of_two()
                || d >= 0 || self.ctx.frame_locals.get(&-d)?.1 != "word" { return None; }
            Some((arg.end + 1, d, self.render_index_expr(&arg.expr)?))
        };
        let (a, x, first) = product(code)?;
        let (b, y, second) = product(&code[a..])?;
        let at = a + b;
        let part = code.get(at..at + 12)?;
        if part[0].raw != [0x8b, 0x7e, 4] || part[4].raw != [0x8b, 0xd0]
            || part[9].raw != [3, 0xf8] || part[10].raw != [3, 0xfa] { return None; }
        let sum = |slice: &[MInsn], local| {
            let arg = parse(slice, LiveDi::Outer(1))?;
            let Expr::Add(lhs, rhs) = &arg.expr else { return None };
            let Expr::Leaf(Source::Outer(1, d), Widen::Unsigned) = **lhs else { return None };
            if arg.end != 3 || arg.reg != 0 || **rhs != Expr::Leaf(Source::Frame(local), Widen::Word)
                || self.outer_storage(d)?.1 != "byte" { return None; }
            self.render_index_expr(&arg.expr)
        };
        let col = sum(&part[1..4], y)?;
        let row = sum(&part[5..8], x)?;
        let (0, ImulSource::Register(0), pitch) = imul_immediate(&part[8])? else { return None };
        if pitch <= 6 || (pitch as u64).is_power_of_two() { return None; }
        let [0x36, 0x8a, operand @ ..] = part[11].raw.as_slice() else { return None };
        let (0, ImulSource::Outer(disp)) = index_operand(Some(0x36), operand)? else { return None };
        let key = self.unit_matrix_key(1, (-disp, pitch))?;
        Some((at + 11, first, second, format!("{}[{row}, {col}]", key.1), key))
    }

    pub(super) fn outer_pointer_call(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let link = [0x8b, 0x7e, 4];
        let scaled = code.first()?.raw == link;
        let mut local = None;
        let (at, x, y) = if matches!(code.first()?.raw.first(), Some(0x69 | 0x6b)) {
            let (at, x, y, index, key) = self.local_matrix_args(code)?;
            local = Some((index, key));
            (at, x, y)
        } else if scaled {
            let (a, x) = self.scaled_outer_arg(&code[1..])?;
            let (b, y) = self.scaled_outer_arg(&code[1 + a..])?;
            (1 + a + b, x, y)
        } else {
            let imm = |i| Some(u16::try_from(push_immediate(i)?).ok()?.to_string());
            (2, imm(&code[0])?, imm(code.get(1)?)?)
        };
        // A direct push preserves the link in DI. A matrix lookup spends
        // DI on the address and must reload the link before the pointer.
        let (tail, lo, hi, matrix) = match *code.get(at)?.raw.as_slice() {
            [0xff, 0x36, lo, hi] => (at + 1, lo, hi, None),
            [0x36, 0x8a, ..] if scaled || local.is_some() => {
                let read = if scaled { at + 16 } else { at };
                let [load, cbw, mov, shl, push] = code.get(read..read + 5)? else { return None };
                let [0xff, 0xb5, lo, hi] = *push.raw.as_slice() else { return None };
                if !matches!(load.raw.as_slice(), [0x36, 0x8a, 0x45 | 0x85, ..])
                    || cbw.raw != [0x98] || mov.raw != [0x8b, 0xf8] || shl.raw != [0xd1, 0xe7]
                {
                    return None;
                }
                let cell = local.or_else(|| self.matrix_element(&code[at..]))?;
                (read + 5, lo, hi, Some(cell))
            }
            _ => return None,
        };
        let reload = !scaled || matrix.is_some();
        if reload && code.get(tail)?.raw != link { return None }
        let count = tail + usize::from(reload) + 4;
        let [seg, off, cs, call] = code.get(count - 4..count)? else { return None };
        let base = i64::from(u16::from_le_bytes([lo, hi]));
        if base < 2 || self.ctx.linked_prefix_end.is_some_and(|end| base + 2 > end)
            || !self.has_link()
            || cs.raw != [0x0e] || !matches!(call.raw.as_slice(), [0xe8, _, _])
        {
            return None;
        }
        let disp = captured_push(off)?;
        if captured_push(seg)? != disp + 2 || disp > -4 { return None }
        let (ptr, kind) = self.outer_storage(disp)?;
        let target = call.branch_target?;
        if kind != "pointer" || !self.span_set.contains(&target)
            || self.ctx.results.contains_key(&target) || self.ctx.constructors.contains(&target)
            || self.ret_of.get(&target) != Some(&10)
        {
            return None;
        }
        let slots = self.ctx.params.get(&target)?;
        let expected = [(14, 2, "Word"), (12, 2, "Word"), (10, 2, "Word"), (6, 4, "Pointer")];
        if slots.len() != expected.len() || slots.iter().zip(expected).any(|(s, spec)| {
            s.is_var || s.is_link || s.is_result || (s.offset, s.size, s.typename.as_str()) != spec
        }) {
            return None;
        }
        let stop = self.straight_group(pos, count)?;
        let (cell, name, decl) = self.ds_index_view(base, 2, 1, "0", "Word", true)?;
        // Before initialized data is restored, only use a complete Word
        // in a visible filler. rebase_lookups can move a flat array to
        // DS:2 by changing its lower bound. This preserves the displacement
        // for every signed matrix subscript as well as for literal zero.
        if self.ctx.linked_prefix_end.is_none() {
            let rows = crate::s1b_matrix::ByteRows::gap(&self.ctx, base, 2)?;
            if base % 2 != 0 || rows.field != 0 || rows.low < -128
                || !decl.ends_with(&format!(" absolute F{:04X}", rows.base))
            {
                return None;
            }
        }
        let cell = match &matrix {
            Some((index, _)) => format!("{}[ShortInt({index})]", cell.strip_suffix("[0]")?),
            None => cell,
        };
        let callee = own_name(&self.ctx, target);
        self.commit_line(pos, stop, format!("  {callee}({x}, {y}, {cell}, {ptr});"))?;
        if let Some((_, key)) = matrix { self.found.array_refs.insert(key); }
        self.ctx.index_views.insert(name, decl);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{model::ParamSlotMirror, s1b::SpanCtx, s6::disassemble_rs};

    fn example() -> Engine {
        let code = b"\x6a\x07\x68\xc8\x00\xff\x36\x20\x00\x8b\x7e\x04\
            \x36\xff\x75\xfa\x36\xff\x75\xf8\x0e\xe8\xe8\xfe";
        let mut ctx = SpanCtx {
            body_start: 256, body_end: 280, spans: vec![0, 256], g_plus: true,
            linked_prefix_end: Some(64), ..Default::default()
        };
        let slot = |offset, size, ty: &str| ParamSlotMirror {
            offset, size, typename: ty.into(), is_link: offset == 4,
            capacity: None, is_var: false, is_result: false,
        };
        ctx.slots.push(slot(4, 2, "Word"));
        ctx.params.insert(0, vec![slot(14, 2, "Word"), slot(12, 2, "Word"),
            slot(10, 2, "Word"), slot(6, 4, "Pointer")]);
        ctx.outer_frames.entry(256).or_default().insert(8, ("Buf".into(), "pointer".into()));
        Engine::new(disassemble_rs(code, 256, &Default::default()), ctx, false)
    }

    fn scaled_call(indexed: bool) -> Engine {
        let mut code = b"\x8b\x7e\x04\x36\x8a\x45\xf7\x30\xe4\x6b\xc0\x0a\x05\x28\x00\x50\
            \x36\x8a\x45\xf6\x30\xe4\x6b\xc0\x0a\x50".to_vec();
        if indexed {
            code.extend_from_slice(b"\x36\x8a\x45\xf4\x30\xe4\x8b\xd0\x36\x8a\x45\xf6\x30\xe4\x03\xc2\x8b\xc8\
                \x36\x8a\x45\xf5\x30\xe4\x8b\xd0\x36\x8a\x45\xf7\x30\xe4\x03\xc2\x6b\xc0\x0a\
                \x03\xf8\x03\xf9\x36\x8a\x45\x90\x98\x8b\xf8\xd1\xe7\xff\xb5\x20\x00\x8b\x7e\x04");
        } else {
            code.extend_from_slice(b"\xff\x36\x20\x00");
        }
        code.extend_from_slice(b"\x36\xff\x75\xfa\x36\xff\x75\xf8\x0e\xe8");
        let end = 256 + code.len() as i64 + 2;
        code.extend_from_slice(&(-end as i16).to_le_bytes());
        let mut ctx = example().ctx;
        ctx.body_end = end;
        ctx.nested_owners.insert(256, 512);
        ctx.unit_arrays.entry(512).or_default().2.insert((112, 10), "Grid".into());
        for (depth, name) in [(9, "X"), (10, "Y"), (11, "I"), (12, "J")] {
            ctx.outer_frames.entry(256).or_default().insert(depth, (name.into(), "byte".into()));
        }
        Engine::new(disassemble_rs(&code, 256, &Default::default()), ctx, false)
    }

    #[test]
    fn local_products_reuse_words_in_captured_matrix_sums() {
        let fixture = || {
            let mut code = b"\x6b\x46\xfe\x14\x05\x78\x00\x50\x6b\x46\xfc\x14\x50\x8b\x7e\x04\
                \x36\x8a\x45\xf4\x30\xe4\x03\x46\xfc\x8b\xd0\
                \x36\x8a\x45\xf5\x30\xe4\x03\x46\xfe\x6b\xc0\x0a\
                \x03\xf8\x03\xfa\x36\x8a\x45\x90\x98\x8b\xf8\xd1\xe7\xff\xb5\x20\x00\
                \x8b\x7e\x04\x36\xff\x75\xfa\x36\xff\x75\xf8\x0e\xe8".to_vec();
            let mut ctx = scaled_call(true).ctx;
            ctx.body_end = 256 + code.len() as i64 + 2;
            code.extend_from_slice(&(-ctx.body_end as i16).to_le_bytes());
            ctx.frame_locals.insert(2, ("U".into(), "word".into()));
            ctx.frame_locals.insert(4, ("V".into(), "word".into()));
            Engine::new(disassemble_rs(&code, 256, &Default::default()), ctx, false)
        };
        let mut e = fixture();
        assert_eq!(e.attempt_bundle_rows(0, false), crate::s1b::RowVerdict::Commit(26));
        assert_eq!(e.found.flats[&256].1, [
            "  P0000(U * 20 + 120, V * 20, W0020[ShortInt(Grid[I + U, J + V])], Buf);"
        ]);
        assert!(e.found.array_refs.contains(&(512, "Grid".into())));
        let mut provisional = fixture();
        provisional.ctx.linked_prefix_end = None;
        provisional.ctx.program_gaps.insert(16, 48);
        assert_eq!(provisional.outer_pointer_call(0), Some(26));
        assert_eq!(provisional.found.flats, e.found.flats);
        for case in 0..6 {
            let mut e = fixture();
            match case {
                0 => e.insns[8].raw[2] = 0xfe,
                1 => e.insns[9].raw[1] = 0xc8,
                2 => e.insns[13].raw[2] = 11,
                3 => e.ctx.outer_frames.clear(),
                4 => e.ctx.frame_locals.get_mut(&2).unwrap().1 = "byte".into(),
                _ => e.insns[21].raw[2] = 6,
            }
            assert_eq!(e.outer_pointer_call(0), None);
            assert!(e.found.array_refs.is_empty() && e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }

    #[test]
    fn scaled_args_share_the_link_until_a_signed_matrix_lookup() {
        for indexed in [false, true] {
            let mut e = scaled_call(indexed);
            assert_eq!(e.outer_pointer_call(0), Some(e.insns.len() as i64));
            let index = if indexed { "ShortInt(Grid[X + I, Y + J])" } else { "0" };
            assert_eq!(e.found.flats[&256].1, [format!(
                "  P0000(X * 10 + 40, Y * 10, W0020[{index}], Buf);"
            )]);
            assert_eq!(e.found.array_refs.contains(&(512, "Grid".into())), indexed);
        }
        for case in 0..4 {
            let mut e = scaled_call(true);
            let n = e.insns.len();
            match case {
                0 => e.insns[n - 5].raw[2] = 6, // wrong link after lookup
                1 => e.insns[n - 9].raw = vec![0x30, 0xe4], // unsigned index
                2 => e.ctx.unit_arrays.clear(),
                _ => e.insns[3].raw[2] = 4, // TPC would shift
            }
            assert_eq!(e.outer_pointer_call(0), None);
            assert!(e.found.array_refs.is_empty() && e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }

    fn buffers(code: &[u8]) -> Engine {
        let mut ctx = example().ctx;
        ctx.body_end = 256 + code.len() as i64;
        ctx.nested_owners.insert(256, 512);
        ctx.outer_buffers.insert(256, [
            (512, ("Src".into(), 256)), (256, ("Dest".into(), 256)),
        ].into());
        ctx.params.get_mut(&0).unwrap().drain(..3);
        ctx.ret_of_memo = None;
        ctx.rtl_safe = true;
        ctx.system_seg = Some(7);
        let worker = b"\x8b\xdc\x8c\xda\x36\xc5\x77\x0a\x36\xc4\x7f\x06\
            \x36\x8b\x4f\x04\xfc\xf3\xa4\x8e\xda\xca\x0a\x00";
        let h = crate::helpers::helper_shape(worker, 0).unwrap();
        ctx.helpers.insert(1, crate::model::HelperMirror {
            name: h.name, pops: h.pops, framed: h.framed, note: h.note,
        });
        Engine::new(disassemble_rs(code, 256, &Default::default()), ctx, false)
    }

    #[test]
    fn captured_address_requires_a_pointer_value_parameter() {
        let code = b"\x8b\x7e\x04\x81\xc7\x00\xff\x16\x57\x0e\xe8\xf3\xfe";
        let mut e = buffers(code);
        assert_eq!(e.outer_buffer_call(0), Some(6));
        assert_eq!(e.found.flats[&256].1, ["  P0000(@Dest);"]);
        let mut e = buffers(code);
        e.ctx.params.get_mut(&0).unwrap()[0].is_var = true;
        assert_eq!(e.outer_buffer_call(0), None);
    }

    #[test]
    fn captured_assignment_requires_two_complete_arrays_and_forward_copy() {
        let code = b"\x8b\x7e\x04\x81\xc7\x00\xfe\x16\x57\
            \x8b\x7e\x04\x81\xc7\x00\xff\x16\x57\x68\x00\x01\x9a\x01\x00\x07\x00";
        let mut e = buffers(code);
        assert_eq!(e.outer_buffer_call(0), Some(10));
        assert_eq!(e.found.flats[&256].1, ["  TBuffer256(Dest) := TBuffer256(Src);"]);
        assert_eq!(e.ctx.index_views["TBuffer256"], "type:array[0..255] of Byte");
        for case in 0..5 {
            let mut e = buffers(code);
            match case {
                0 => e.ctx.helpers.get_mut(&1).unwrap().name = "move".into(),
                1 => e.insns[8].raw[1] = 1,
                2 => e.ctx.outer_buffers.get_mut(&256).unwrap().get_mut(&512).unwrap().1 = 257,
                3 => e.ctx.slots.clear(),
                _ => e.ctx.system_seg = Some(8),
            }
            assert_eq!(e.outer_buffer_call(0), None);
            assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }

    #[test]
    fn captured_pointer_call_rebases_a_provisional_word_view() {
        for (indexed, expected) in [
            (false, "  P0000(7, 200, W0020[0], Buf);"),
            (true, "  P0000(X * 10 + 40, Y * 10, W0020[ShortInt(Grid[X + I, Y + J])], Buf);"),
        ] {
            let gap = |at, size| {
                let mut e = if indexed { scaled_call(true) } else { example() };
                e.ctx.linked_prefix_end = None;
                e.ctx.program_gaps.insert(at, size);
                e
            };
            let mut e = gap(16, 48);
            let stop = e.insns.len() as i64;
            assert_eq!(e.attempt_bundle_rows(0, false), crate::s1b::RowVerdict::Commit(stop));
            assert_eq!(e.found.flats[&256].1, [expected]);
            assert_eq!(e.found.array_refs.contains(&(512, "Grid".into())), indexed);
            let mut line = format!("  W0020: {};", e.ctx.index_views["W0020"]);
            assert_eq!(line, "  W0020: array[-8..15] of Word absolute F0010;");
            crate::nested::unit_arrays::rebase_lookups(&mut line, 16, 48, 64).unwrap();
            assert_eq!(line, "  W0020: array[-15..15] of Word absolute LinkedDataPrefix;");
            for mut e in [gap(16, 17), gap(17, 48), gap(34, 48)] {
                assert_eq!(e.outer_pointer_call(0), None);
                assert!(e.found.array_refs.is_empty() && e.ctx.index_views.is_empty() && e.consumed.is_empty());
            }
        }
    }

    #[test]
    fn captures_intact_pointer_and_prefix_word() {
        let mut e = example();
        assert_eq!(e.outer_pointer_call(0), Some(8));
        assert_eq!(e.found.flats[&256].1, ["  P0000(7, 200, W0020[0], Buf);"]);
        for case in 0..4 {
            let mut e = example();
            match case {
                0 => e.insns[4].raw[3] = 0xfc,
                1 => e.ctx.linked_prefix_end = Some(33),
                2 => e.ctx.params.get_mut(&0).unwrap()[3].is_var = true,
                _ => e.ctx.slots.clear(),
            }
            assert_eq!(e.outer_pointer_call(0), None);
            assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }
}
