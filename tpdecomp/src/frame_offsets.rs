//! G+ frame offsets: paired Seg/Ofs stores and scaled modular sums.
use crate::s1a::{far_slot_ptr_load, index_counter_load, reg_load};
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::{self, ImulSource, word_ref_text};
use crate::s6::MInsn;

fn product(ins: &MInsn) -> Option<(ImulSource, i64)> {
    let (0, source, k @ 3..=32767) = s1b_help::imul_immediate(ins)? else { return None };
    (!(k as u16).is_power_of_two()).then_some((source, k))
}

fn scale(ins: &MInsn) -> Option<i64> {
    let (ImulSource::Register(0), k) = product(ins)? else { return None };
    Some(k)
}

fn divisor(ins: &MInsn) -> Option<i64> {
    let (1, ("imm", n @ 2..=32767)) = reg_load(ins)? else { return None };
    Some(n)
}

impl Engine {
    fn offset_group(&self, pos: i64, len: usize) -> Option<i64> {
        let code = self.insns.get(pos as usize..pos as usize + len)?;
        if code.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr)) {
            return None;
        }
        self.straight_group(pos, len)
    }

    // Both sums save the product in BX while computing the unsigned
    // remainder of the destination local in DX.
    fn saved_product_sum(&self, code: &[MInsn], store: &MInsn) -> Option<(String, i64)> {
        let [save, load, clear, cx, div, swap, add, ..] = code else { return None };
        let [0x8b, operand @ ..] = load.raw.as_slice() else { return None };
        let (0, ImulSource::Frame(offset)) = s1b_help::index_operand(None, operand)? else { return None };
        if offset >= 0 || save.raw != [0x8b, 0xd8] || clear.raw != [0x31, 0xd2]
            || div.raw != [0xf7, 0xf1] || swap.raw != [0x92] || add.raw != [3, 0xc3]
            || store.raw.first() != Some(&0x89) || store.raw[1..] != load.raw[1..]
        {
            return None;
        }
        Some((word_ref_text(&self.ctx, "frame", offset, "word")?, divisor(cx)?))
    }

    pub(super) fn frame_offset_sum(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus { return None; }
        let code = self.insns.get(pos as usize..)?;
        if let Some((ImulSource::Frame(row), stride)) = product(code.first()?) {
            let [0x03, operand @ ..] = code.get(8)?.raw.as_slice() else { return None };
            let (0, ImulSource::Frame(col)) = s1b_help::index_operand(None, operand)? else { return None };
            let (local, modulus) = self.saved_product_sum(&code[1..], code.get(9)?)?;
            let row = word_ref_text(&self.ctx, "frame", row, "word")?;
            let col = word_ref_text(&self.ctx, "frame", col, "word")?;
            let line = format!("  {local} := {local} mod {modulus} + {row} * {stride} + {col};");
            let stop = self.offset_group(pos, 10)?;
            return self.commit_line(pos, stop, line);
        }
        // A widened Byte expression saves the partial sum in BX again
        // before evaluating its signed MOD.
        let ("param", param, 1) = index_counter_load(code.first()?)? else { return None };
        if code.get(1)?.raw != [0x30, 0xe4] { return None; }
        let arg = word_ref_text(&self.ctx, "frame", param, "byte")?;
        let (term, width) = match code.get(2)?.raw.as_slice() {
            &[0x2d, lo, hi] => {
                let bias = i16::from_le_bytes([lo, hi]);
                if bias < 3 { return None; }
                (format!("({arg} - {bias})"), 3)
            }
            _ => (arg, 2),
        };
        let [shift, mul, sum @ ..] = &code[width..] else { return None };
        let [save_sum, rest @ ..] = sum.get(7..)? else { return None };
        let shift = s1b_help::shift_immediate(shift)?;
        if shift.op != "shr" || shift.width != 2 || shift.rm != 0xc0
            || !(2..=15).contains(&shift.count) || save_sum.raw != [0x8b, 0xd8]
            || !code[..width].iter().zip(rest.get(..width)?).all(|(a, b)| a.raw == b.raw)
        {
            return None;
        }
        let [cwd, signed_cx, idiv, exchange, factor, finish, store, ..] = rest.get(width..)? else { return None };
        if cwd.raw != [0x99] || idiv.raw != [0xf7, 0xf9] || exchange.raw != [0x92]
            || finish.raw != [3, 0xc3]
        {
            return None;
        }
        let (local, modulus) = self.saved_product_sum(sum, store)?;
        let line = format!("  {local} := {local} mod {modulus} + ({term} shr {}) * {} + {term} mod {} * {};",
            shift.count, scale(mul)?, divisor(signed_cx)?, scale(factor)?);
        let stop = self.offset_group(pos, 2 * width + 17)?;
        self.commit_line(pos, stop, line)
    }

    fn extraction_source(&self, code: &[MInsn]) -> Option<(String, usize)> {
        if let Some((depth, _)) = far_slot_ptr_load(code, 0) {
            // far_slot_ptr_load returns the unsigned encoding, including
            // negative local displacements. Only accept positive formals.
            if crate::frame_layout::displacement(&code[0].raw[2..])? != depth || depth < 4 {
                return None;
            }
            // Seg(V); Ofs(V) for a var formal reuses DI. Only a
            // dereferenced value pointer reproduced both LES loads.
            let (name, slot) = s1b_help::value_param(&self.ctx, depth)?;
            if slot.size != 4 || slot.typename != "Pointer" { return None; }
            return Some((format!("{name}^"), 1));
        }
        if code.first()?.raw != [0x8b, 0x7e, 4] || !self.has_link() { return None; }
        let hops = 1 + code[1..].iter().take_while(|i| i.raw == [0x36, 0x8b, 0x7d, 4]).count();
        let [0x36, 0xc4, 0x7d | 0xbd, disp @ ..] = code.get(hops)?.raw.as_slice() else { return None };
        let offset = crate::frame_layout::displacement(disp)?;
        let (name, kind) = self.ancestor_local(hops, offset)?;
        let pointer = match kind.as_str() {
            "pointer" => name,
            "word" if hops == 1 => {
                let owner = *self.ctx.nested_owners.get(&self.own_start()?)?;
                let view = self.ctx.outer_pointer_views.get(&(owner, -offset))?;
                if self.ctx.index_views.contains_key(view) || self.ctx.frame_locals.values()
                    .any(|(n, _)| n.eq_ignore_ascii_case(view)) { return None; }
                view.clone()
            }
            _ => return None,
        };
        Some((format!("{pointer}^"), hops + 1))
    }

    pub(super) fn frame_pointer_parts(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus { return None; }
        let code = self.insns.get(pos as usize..)?;
        let (source, half) = if code.first()?.raw == [0x8c, 0xd8] {
            // A static array has DS as its segment and an immediate
            // offset. Only accept the start of a declared array.
            let &[0xb8, lo, hi] = code.get(2)?.raw.as_slice() else { return None };
            let offset = i64::from(u16::from_le_bytes([lo, hi]));
            let (name, size) = self.ctx.arrays.get(&offset)?;
            if *size <= 0 || *size > 65536 - offset { return None; }
            (name.clone(), 2)
        } else {
            let (source, loads) = self.extraction_source(code)?;
            let half = loads + 2;
            let pair = code.get(..2 * half)?;
            if pair[loads].raw != [0x8c, 0xc0] || pair[half + loads].raw != [0x89, 0xf8]
                || (0..loads).any(|i| pair[i].raw != pair[half + i].raw)
            {
                return None;
            }
            (source, half)
        };
        let pair = code.get(..2 * half)?;
        let seg = self.frame_disp(pos + half as i64 - 1, 0x89, 0)?;
        let ofs = self.frame_disp(pos + 2 * half as i64 - 1, 0x89, 0)?;
        if seg < 2 || ofs < 2 || seg.abs_diff(ofs) < 2 { return None; }
        let seg = word_ref_text(&self.ctx, "frame", -seg, "word")?;
        let ofs = word_ref_text(&self.ctx, "frame", -ofs, "word")?;
        let lines = vec![format!("  {seg} := Seg({source});"), format!("  {ofs} := Ofs({source});")];
        if lines.iter().any(|s| s.len() > STATEMENT_CAP) { return None; }
        let stop = self.offset_group(pos, pair.len())?;
        self.consumed.extend(pos..stop);
        self.found.flats.insert(pair[0].addr, (pair.last()?.end(), lines));
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::SpanCtx;

    fn engine(bytes: &[u8], kind: &str) -> Engine {
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0], body_end: bytes.len() as i64, sub_sp: 8,
            slots: vec![ParamSlotMirror {
                offset: 6, size: if kind == "Pointer" { 4 } else { 2 }, typename: kind.into(),
                is_var: false, is_link: false, is_result: false, capacity: None,
            }],
            ..Default::default()
        };
        for depth in [4, 6, 8] {
            ctx.frame_locals.insert(depth, (format!("L{depth}"), "word".into()));
        }
        Engine::new(crate::s6::disassemble_rs(bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn static_parts_require_the_declared_array_base() {
        let mut e = engine(b"\x8c\xd8\x89\x46\xfa\xb8\xda\x04\x89\x46\xfc", "Byte");
        e.ctx.arrays.insert(0x4d9, ("Data".into(), 1024));
        assert_eq!(e.frame_pointer_parts(0), None);
        e.ctx.arrays.clear();
        e.ctx.arrays.insert(0x4da, ("U.Data".into(), 1024));
        assert_eq!(e.frame_pointer_parts(0), Some(4));
        assert_eq!(e.found.flats[&0].1, ["  L6 := Seg(U.Data);", "  L4 := Ofs(U.Data);"]);
    }

    #[test]
    fn scaled_frame_word_and_final_add_require_unsigned_offset_update() {
        let bytes = b"\x69\x46\x06\x2c\x01\x8b\xd8\x8b\x46\xfc\x31\xd2\xb9\x0a\x00\
            \xf7\xf1\x92\x03\xc3\x03\x46\xfa\x89\x46\xfc\x9c";
        let mut e = engine(bytes, "Word");
        assert!(matches!(e.attempt_word_mod(0), crate::s1b::RowVerdict::Commit(10)));
        assert_eq!(e.found.flats[&0].1, ["  L4 := L4 mod 10 + A0 * 300 + L6;"]);
        assert!(!e.consumed.contains(&10));
        for (at, byte) in [(3, 0), (16, 0xf9), (21, 0x4e), (25, 0xf8)] {
            let mut bad = *bytes;
            bad[at] = byte;
            assert_eq!(engine(&bad, "Word").frame_offset_sum(0), None);
        }
        assert_eq!(engine(bytes, "Integer").frame_offset_sum(0), None);
        let mut e = engine(bytes, "Word");
        e.label_addrs.insert(20);
        assert_eq!(e.frame_offset_sum(0), None);
        assert!(e.consumed.is_empty());
    }

    #[test]
    fn unsigned_frame_then_signed_byte_mod_leaves_pushf() {
        for bias in [false, true] {
            let mut term = vec![0x8a, 0x46, 6, 0x30, 0xe4];
            if bias { term.extend([0x2d, 32, 0]); }
            let mut code = term.clone();
            code.extend([0xc1, 0xe8, 5, 0x69, 0xc0, 0x80, 12, 0x8b, 0xd8,
                0x8b, 0x46, 0xfc, 0x31, 0xd2, 0xb9, 16, 0, 0xf7, 0xf1, 0x92, 3, 0xc3, 0x8b, 0xd8]);
            code.extend(term);
            code.extend([0x99, 0xb9, 32, 0, 0xf7, 0xf9, 0x92, 0x6b, 0xc0, 10, 3, 0xc3, 0x89, 0x46, 0xfc, 0x9c]);
            let mut e = engine(&code, "Byte");
            let stop = e.insns.len() as i64 - 1;
            assert_eq!(e.frame_offset_sum(0), Some(stop));
            let arg = if bias { "(A0 - 32)" } else { "A0" };
            assert_eq!(e.found.flats[&0].1, [format!(
                "  L4 := L4 mod 16 + ({arg} shr 5) * 3200 + {arg} mod 32 * 10;")]);
            assert!(!e.consumed.contains(&stop));
            let end = code.len();
            for (at, byte) in [(end - 2, 0xfa), (end - 11, 0xf1), (end - 19, 8), (2, 8)] {
                let mut bad = code.clone();
                bad[at] = byte;
                assert_eq!(engine(&bad, "Byte").frame_offset_sum(0), None);
            }
            assert_eq!(engine(&code, "Word").frame_offset_sum(0), None);
        }
    }

    #[test]
    fn repeated_les_requires_a_value_pointer_and_disjoint_words() {
        let bytes = b"\xc4\x7e\x06\x8c\xc0\x89\x46\xfa\xc4\x7e\x06\x89\xf8\x89\x46\xfc\x9c";
        let mut e = engine(bytes, "Pointer");
        e.ctx.slots[0].is_var = true;
        assert_eq!(e.frame_pointer_parts(0), None);
        e.ctx.slots[0].is_var = false;
        assert_eq!(e.frame_pointer_parts(0), Some(6));
        assert_eq!(e.found.flats[&0].1, ["  L6 := Seg(A0^);", "  L4 := Ofs(A0^);"]);
        assert!(!e.consumed.contains(&6));
        for (at, byte) in [(10, 8), (12, 0xd8), (15, 0xfa), (15, 0xfb)] {
            let mut bad = *bytes;
            bad[at] = byte;
            assert_eq!(engine(&bad, "Pointer").frame_pointer_parts(0), None);
        }
        let mut e = engine(bytes, "Pointer");
        e.label_addrs.insert(8);
        assert_eq!(e.frame_pointer_parts(0), None);
        assert!(e.consumed.is_empty());
    }

    #[test]
    fn grandparent_pointer_needs_a_complete_owner_chain() {
        let mut e = engine(b"\x8b\x7e\x04\x36\x8b\x7d\x04\x36\xc4\xbd\x00\xff\x8c\xc0\x89\x46\xfa\
            \x8b\x7e\x04\x36\x8b\x7d\x04\x36\xc4\xbd\x00\xff\x89\xf8\x89\x46\xfc", "Word");
        e.ctx.slots[0].offset = 4;
        e.ctx.slots[0].size = 2;
        e.ctx.slots[0].is_link = true;
        e.ctx.outer_frames.insert(0, Default::default());
        e.ctx.outer_frames.insert(64, crate::nested::frame_of(&[("L256".into(), "Pointer".into(), 4)]));
        e.ctx.nested_owners.insert(0, 64);
        assert_eq!(e.frame_pointer_parts(0), None);
        e.ctx.nested_owners.insert(64, 128);
        assert_eq!(e.frame_pointer_parts(0), Some(10));
        assert_eq!(e.found.flats[&0].1, ["  L6 := Seg(L256^);", "  L4 := Ofs(L256^);"]);
    }

    #[test]
    fn captured_source_needs_both_reloads_and_pointer_evidence() {
        let load = b"\x8b\x7e\x04\x36\xc4\x7d\xf4";
        let mut bytes = load.to_vec();
        bytes.extend([0x8c, 0xc0, 0x89, 0x46, 0xfa]);
        bytes.extend(load);
        bytes.extend([0x89, 0xf8, 0x89, 0x46, 0xfc]);
        let mut e = engine(&bytes, "Word");
        e.ctx.slots[0].offset = 4;
        e.ctx.slots[0].size = 2;
        e.ctx.slots[0].is_link = true;
        e.ctx.nested_owners.insert(0, 32);
        let locals = [
            ("L10".into(), "Word".into(), 2), ("L12".into(), "Word".into(), 2),
            ("HeapL12".into(), "Pointer absolute L12".into(), 0),
        ];
        e.ctx.outer_frames.insert(0, crate::nested::frame_of(&locals));
        assert_eq!(e.frame_pointer_parts(0), None);
        crate::nested::capture_pointer_views(&mut e.ctx, 32, &locals);
        e.insns[5].raw[3] = 0xf6;
        assert_eq!(e.frame_pointer_parts(0), None);
        e.insns[5].raw[3] = 0xf4;
        assert_eq!(e.frame_pointer_parts(0), Some(8));
        assert_eq!(e.found.flats[&0].1, ["  L6 := Seg(HeapL12^);", "  L4 := Ofs(HeapL12^);"]);
    }
}
