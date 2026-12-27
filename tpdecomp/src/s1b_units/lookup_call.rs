//! G+ near calls with a biased signed byte and a byte expression.
//! Each CBW is significant, even when the declared parameter is Boolean.
use super::{Engine, MInsn};
use crate::s1b_help::{self as help, ImulSource};

fn byte_base(load: &MInsn) -> Option<i64> {
    let &[0x8a, 0x85, lo, hi] = load.raw.as_slice() else { return None };
    let disp = i16::from_le_bytes([lo, hi]);
    i8::try_from(disp).is_err().then_some(i64::from(disp as u16))
}

impl Engine {
    pub(super) fn signed_byte_argument(&self, load: &MInsn) -> Option<String> {
        let ("param", offset, 1) = crate::s1a::index_counter_load(load)? else { return None };
        let (name, slot) = help::value_param(&self.ctx, offset)?;
        if slot.size != 2 || (offset <= 127) != (load.raw.len() == 3) { return None }
        match slot.typename.as_str() {
            "Byte" | "Boolean" => Some(format!("ShortInt({name})")),
            "ShortInt" => Some(name),
            _ => None,
        }
    }

    pub(crate) fn lookup_param_row(&self, code: &[MInsn]) -> Option<(String, String, String)> {
        let [index, cbw, scale, field, ..] = code else { return None };
        let (7, ImulSource::Register(0), stride) = help::imul_immediate(scale)? else { return None };
        if cbw.raw != [0x98] || stride < 7 || (stride as u16).is_power_of_two() {
            return None;
        }
        self.ds_index_view(byte_base(field)?, stride, 1, &self.signed_byte_argument(index)?, "Byte", true)
    }

    pub(super) fn lookup_byte_call(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        if code.get(1)?.raw != [0x98] { return None }
        let param = |load: &MInsn| self.signed_byte_argument(load);
        // A masked row field saved to a Word may supply the complement
        // in a scaled second argument. Match both statements atomically.
        let scaled = code.get(2)?.raw.first().is_some_and(|op| matches!(*op, 0x69 | 0x6b));
        let prefix = if scaled { 7 } else { 0 };
        let all = code;
        let code = all.get(prefix..)?;
        if code.get(1)?.raw != [0x98] { return None }
        let mut value = param(&code[0])?;
        let mut views = Vec::new();
        let mut at = 2;
        if code.get(at)?.raw == [0x8b, 0xf8] {
            let [twice, inner, extend, index, outer, signed] = code.get(3..9)? else { return None };
            if twice.raw != [0xd1, 0xe7] || extend.raw != [0x98]
                || index.raw != [0x8b, 0xf8] || signed.raw != [0x98] { return None }
            for (load, stride) in [(inner, 2), (outer, 1)] {
                let (cell, name, decl) = self.byte_lookup_view(byte_base(load)?, stride, &value)?;
                value = format!("ShortInt({cell})");
                views.push((name, decl));
            }
            at = 9;
        }
        let &[5, lo, hi] = code.get(at)?.raw.as_slice() else { return None };
        let bias = i16::from_le_bytes([lo, hi]);
        if bias < 3 || code.get(at + 1)?.raw != [0x50] { return None }
        at += 2;
        let mut lines = Vec::new();
        let row = if scaled {
            let [index, _, scale, field, mask, zero, store] = &all[..prefix] else { return None };
            let [factor, cbw, dx, limit, sub, mul, cwd, divisor, div, save, top, diff, move_dx,
                reload, extend, pitch, read, keep, widen, combine, push] = code.get(at..at + 21)?
                else { return None };
            let (cell, name, decl) = self.lookup_param_row(all)?;
            let &[0x24, low] = mask.raw.as_slice() else { return None };
            let &[0xb9, lo, hi] = divisor.raw.as_slice() else { return None };
            let denominator = i16::from_le_bytes([lo, hi]);
            if denominator < 3
                || !(3..=127).contains(&low) || !(low + 1).is_power_of_two()
                || zero.raw != [0x30, 0xe4] || store.raw.first() != Some(&0x89)
                || sub.raw.first() != Some(&0x2b) || sub.raw[1..] != store.raw[1..]
                || cbw.raw != [0x98] || dx.raw != [0x8b, 0xd0] || limit.raw != [0xb8, low, 0]
                || mul.raw != [0xf7, 0xe2] || cwd.raw != [0x99] || div.raw != [0xf7, 0xf9]
                || save.raw != dx.raw || top.raw != limit.raw || diff.raw != [0x2b, 0xc2]
                || move_dx.raw != dx.raw || reload.raw != index.raw || extend.raw != [0x98]
                || pitch.raw != scale.raw || read.raw != field.raw || keep.raw != [0x24, !low]
                || widen.raw != zero.raw || combine.raw != [0x0b, 0xc2] || push.raw != [0x50]
            {
                return None;
            }
            let depth = -super::frame_disp(&store.raw[1..])?;
            let (local, kind) = self.ctx.frame_locals.get(&depth)?;
            if depth <= 0 || (depth <= 128) != (store.raw.len() == 3) || kind != "word" {
                return None;
            }
            views.push((name, decl));
            lines.push(format!("  {local} := {cell} and {low};"));
            // MUL takes Words; reinterpret the low product for CWD/IDIV.
            let product = format!("Integer(({low} - {local}) * Word({}))", param(factor)?);
            at += 21;
            format!("({cell} and {}) or ({low} - {product} div {denominator})", !low)
        } else if let Some(n) = help::push_immediate(code.get(at)?) {
            at += 1;
            u8::try_from(n).ok()?.to_string()
        } else if code.get(at)?.raw.first() == Some(&0x8b) {
            // TPC leaves the remainder in DX. For a sum it saves the
            // quotient there instead, evaluating the right operand first.
            let [load, cwd, divisor, div, result] = code.get(at..at + 5)? else { return None };
            let depth = -super::frame_disp(&load.raw[1..])?;
            let (local, kind) = self.ctx.frame_locals.get(&depth)?;
            let &[0xb9, lo, hi] = divisor.raw.as_slice() else { return None };
            let by = i16::from_le_bytes([lo, hi]);
            if depth < 2 || (depth <= 128) != (load.raw.len() == 3) || kind != "integer"
                || cwd.raw != [0x99] || by < 3 || div.raw != [0xf7, 0xf9]
            {
                return None;
            }
            at += 5;
            let expr = match result.raw.as_slice() {
                [0x92] => format!("{local} mod {by}"),
                [0x8b, 0xd0] => {
                    let [byte, extend, shift, add, sum] = code.get(at..at + 5)? else { return None };
                    let help::ImmediateShift { op: "shl", width: 2, rm: 0xc0, count: bits @ 2..=7, .. }
                        = help::shift_immediate(shift)? else { return None };
                    let &[5, lo, hi] = add.raw.as_slice() else { return None };
                    let base = i16::from_le_bytes([lo, hi]);
                    if extend.raw != [0x98] || base < 3 || sum.raw != [3, 0xc2] { return None }
                    at += 5;
                    format!("({} shl {bits}) + {base} + {local} div {by}", param(byte)?)
                }
                _ => return None,
            };
            if code.get(at)?.raw != [0x50] { return None }
            at += 1;
            expr
        } else {
            if code.get(at + 4)?.raw != [0x50] { return None }
            let (cell, name, decl) = self.lookup_param_row(&code[at..])?;
            views.push((name, decl));
            at += 5;
            cell
        };
        let call = code.get(at)?;
        let target = call.branch_target?;
        if !matches!(call.raw.as_slice(), [0xe8, _, _])
            || !self.span_set.contains(&target) || self.ctx.results.contains_key(&target)
            || self.ctx.constructors.contains(&target) || self.ret_of.get(&target) != Some(&4)
        {
            return None;
        }
        let slots = self.ctx.params.get(&target)?;
        if slots.len() != 2 || slots.iter().zip([6, 4]).any(|(s, offset)| {
            s.offset != offset || s.size != 2 || s.typename != "Byte" || s.is_var || s.is_link || s.is_result
        }) {
            return None;
        }
        let stop = self.straight_group(pos, prefix + at + 1)?;
        if views.iter().any(|(name, decl)| self.ctx.index_views.get(name).is_some_and(|v| v != decl)) {
            return None;
        }
        let callee = help::own_name(&self.ctx, target);
        if scaled {
            lines.push(format!("  {callee}({value} + {bias},"));
            lines.push(format!("    {row});"));
            if lines.iter().any(|line| line.len() > super::STATEMENT_CAP) || !self.closed(pos, stop) {
                return None;
            }
            self.consumed.extend(pos..stop);
            self.found.flats.insert(all[0].addr, (call.end(), lines));
        } else {
            self.commit_line(pos, stop, format!("  {callee}({value} + {bias}, {row});"))?;
        }
        self.ctx.index_views.extend(views);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{model::ParamSlotMirror, s1b::SpanCtx, s6::disassemble_rs};

    // Static TPC 7.0 G+: two signed selectors, then ADD AX and a
    // separate signed byte row selector. Vary the table bases and pitch.
    fn example(lookup: bool, literal: bool) -> Engine {
        let mut bytes = vec![0x8a, 0x46, 6, 0x98];
        if lookup {
            bytes.extend([0x8b, 0xf8, 0xd1, 0xe7, 0x8a, 0x85, 0, 2, 0x98,
                0x8b, 0xf8, 0x8a, 0x85, 0, 1, 0x98]);
        }
        bytes.extend([5, 96, 0, 0x50]);
        if literal {
            bytes.extend([0x6a, 0]);
        } else {
            bytes.extend([0x8a, 0x46, 4, 0x98, 0x6b, 0xf8, 10, 0x8a, 0x85, 23, 8, 0x50]);
        }
        let relative = -256i16 - bytes.len() as i16 - 3;
        bytes.push(0xe8);
        bytes.extend(relative.to_le_bytes());
        let slot = |offset, ty: &str| ParamSlotMirror {
            offset, size: 2, typename: ty.into(), is_var: false, is_link: false,
            is_result: false, capacity: None,
        };
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 256], body_start: 256, body_end: 256 + bytes.len() as i64,
            slots: vec![slot(6, "Byte"), slot(4, "Boolean")], ..Default::default()
        };
        ctx.params.insert(0, vec![slot(6, "Byte"), slot(4, "Byte")]);
        ctx.program_gaps.extend([(80, 1024), (2048, 100)]);
        Engine::new(disassemble_rs(&bytes, 256, &Default::default()), ctx, false)
    }

    #[test]
    fn masked_row_guard_shares_the_call_view_and_owns_the_else_jump() {
        for (branch, relation) in [(0x75, "="), (0x74, "<>")] {
            let bytes = [
                0x8a, 0x46, 4, 0x98, 0x6b, 0xf8, 10, 0x8a, 0x85, 23, 8,
                0x24, 3, 0x3c, 1, branch, 6,
                0xc6, 0x46, 0xff, 1, 0xeb, 4, 0xc6, 0x46, 0xff, 2,
            ];
            let mut call = example(true, false);
            assert_eq!(call.lookup_byte_call(0), Some(17));
            let mut ctx = call.ctx;
            ctx.body_end = 256 + bytes.len() as i64;
            ctx.frame_locals.insert(1, ("N".into(), "byte".into()));
            let mut e = Engine::new(disassemble_rs(&bytes, 256, &Default::default()), ctx, false);
            let views = e.ctx.index_views.clone();
            e.ctx.slots[1].is_var = true;
            assert_eq!(e.indexed_byte_guard(0), None);
            e.ctx.slots[1].is_var = false;
            e.label_addrs.insert(267);
            assert_eq!(e.indexed_byte_guard(0), None);
            assert!(e.consumed.is_empty());
            e.label_addrs.remove(&267);
            assert_eq!(e.indexed_byte_guard(0), Some(7));
            assert_eq!(e.found.conds[&256].1, format!("  if (M0814_10[ShortInt(A1),3] and 3) {relation} 1 then"));
            assert_eq!(e.found.elses[&256], (279, 283, 277));
            assert_eq!(e.ctx.index_views, views);
        }
    }

    #[test]
    fn signed_local_remainder_and_biased_quotient() {
        // Static TPC 7.0 -B -GD preserved the executable with both
        // expressions. Vary the frame slot, divisor and shift here.
        for (tail, expr) in [
            (&[0x92][..], "N mod 100"),
            (&[0x8b, 0xd0, 0x8a, 0x46, 6, 0x98, 0xc1, 0xe0, 3, 5, 40, 0, 3, 0xc2][..],
                "(ShortInt(A0) shl 3) + 40 + N div 100"),
        ] {
            let mut ctx = example(false, true).ctx;
            ctx.frame_locals.insert(6, ("N".into(), "integer".into()));
            let mut bytes = vec![0x8a, 0x46, 6, 0x98, 5, 96, 0, 0x50,
                0x8b, 0x46, 0xfa, 0x99, 0xb9, 100, 0, 0xf7, 0xf9];
            bytes.extend_from_slice(tail);
            bytes.extend([0x50, 0xe8]);
            ctx.body_end = 256 + bytes.len() as i64 + 2;
            bytes.extend((-(ctx.body_end as i16)).to_le_bytes());
            let mut e = Engine::new(disassemble_rs(&bytes, 256, &Default::default()), ctx, false);
            e.insns[8].raw[0] ^= 1;
            assert_eq!(e.lookup_byte_call(0), None);
            e.insns[8].raw[0] ^= 1;
            e.ctx.frame_locals.get_mut(&6).unwrap().1 = "word".into();
            assert_eq!(e.lookup_byte_call(0), None);
            assert!(e.consumed.is_empty());
            e.ctx.frame_locals.get_mut(&6).unwrap().1 = "integer".into();
            assert_eq!(e.lookup_byte_call(0), Some(e.insns.len() as i64));
            assert_eq!(e.found.flats[&256].1, [format!("  P0000(ShortInt(A0) + 96, {expr});")]);
        }
    }

    #[test]
    fn signed_lookup_arguments_and_rebased_byte_table() {
        let mut e = example(true, false);
        assert_eq!(e.lookup_byte_call(0), Some(17));
        assert_eq!(e.found.flats[&256].1, [
            "  P0000(ShortInt(Lookup0100B1.A[ShortInt(Lookup0200B2.A[ShortInt(A0),0])]) + 96, M0814_10[ShortInt(A1),3]);",
        ]);
        let mut line = format!("  Lookup0100B1: {};", e.ctx.index_views["Lookup0100B1"]);
        crate::nested::unit_arrays::rebase_lookups(&mut line, 80, 1024, 1104).unwrap();
        assert!(line.contains("1..254") && line.ends_with("of Byte end absolute LinkedDataPrefix;"));
        let mut e = example(false, true);
        assert_eq!(e.lookup_byte_call(0), Some(6));
        assert_eq!(e.found.flats[&256].1, ["  P0000(ShortInt(A0) + 96, 0);"]);
    }

    #[test]
    #[cfg(not(feature = "python"))]
    fn linked_prefix_supplies_both_levels_without_a_gap() {
        // Static TPC 7.0 -B -GD: replacing these nine calls in the
        // reconstructed unit preserved the whole DIGIWARR.EXE image.
        let unit = &include_bytes!("../../../corpus/DIGIWARR.EXE")[0x189b0..];
        let slot = |offset, ty: &str| ParamSlotMirror {
            offset, size: 2, typename: ty.into(), is_var: false, is_link: false,
            is_result: false, capacity: None,
        };
        for (start, table, bias, field) in [
            (0x24d, "02AE", 32, 36), (0x2e3, "02AE", 64, 38),
            (0x313, "02AE", 96, 40), (0x33a, "02AE", 128, 42),
            (0x361, "02AE", 224, 44), (0x39f, "02AF", 32, 37),
            (0x428, "02AF", 96, 41), (0x44f, "02AF", 128, 43),
            (0x476, "02AF", 224, 45),
        ] {
            let mut ctx = SpanCtx {
                g_plus: true, compose: true, bundle_rows: true, spans: vec![0x1da, 0x1fb],
                body_start: start, body_end: start + 39, linked_prefix_end: Some(872),
                slots: vec![slot(18, "Byte"), slot(16, "Boolean")], ..Default::default()
            };
            ctx.params.insert(0x1da, vec![slot(6, "Byte"), slot(4, "Byte")]);
            ctx.program_gaps.insert(0x86ea, 8380);
            let code = disassemble_rs(&unit[start as usize..start as usize + 39], start, &Default::default());
            let mut e = Engine::new(code, ctx, false);
            assert!(crate::s1b_drive::shapes(&mut e, false));
            assert_eq!(e.found.flats[&start].1, [format!(
                "  P01DA(ShortInt(Lookup029BB1.A[ShortInt(Lookup{table}B2.A[ShortInt(A0),0])]) + {bias}, M878A_80[ShortInt(A1),{field}]);"
            )]);
            assert!(e.ctx.index_views["Lookup029BB1"].ends_with("absolute LinkedDataPrefix"));
        }
    }

    #[test]
    #[cfg(not(feature = "python"))]
    fn masked_row_uses_word_product_then_signed_division() {
        // Static TPC 7.0 -B -GD preserved the whole EXE with both replacements.
        let unit = &include_bytes!("../../../corpus/DIGIWARR.EXE")[0x189b0..];
        let slot = |offset, ty: &str| ParamSlotMirror {
            offset, size: 2, typename: ty.into(), is_var: false, is_link: false,
            is_result: false, capacity: None,
        };
        for (start, field) in [(0x285, 38), (0x3c6, 39)] {
            let mut ctx = SpanCtx {
                g_plus: true, compose: true, bundle_rows: true, spans: vec![0x1da, 0x1fb],
                body_start: start, body_end: start + 92, linked_prefix_end: Some(872),
                slots: vec![slot(18, "Byte"), slot(16, "Boolean"), slot(14, "Byte"), slot(12, "Byte")],
                ..Default::default()
            };
            ctx.params.insert(0x1da, vec![slot(6, "Byte"), slot(4, "Byte")]);
            ctx.frame_locals.insert(4, ("L4".into(), "word".into()));
            ctx.program_gaps.insert(0x86ea, 8380);
            let code = disassemble_rs(&unit[start as usize..start as usize + 92], start, &Default::default());
            let mut e = Engine::new(code, ctx, false);
            e.insns[35].raw[1] ^= 1;
            assert_eq!(e.lookup_byte_call(0), None);
            assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
            e.insns[35].raw[1] ^= 1;
            assert!(crate::s1b_drive::shapes(&mut e, false));
            let lines = &e.found.flats[&start].1;
            assert_eq!(lines[0], format!("  L4 := M878A_80[ShortInt(A1),{field}] and 63;"));
            assert_eq!(lines[2], format!(
                "    (M878A_80[ShortInt(A1),{field}] and 192) or (63 - Integer((63 - L4) * Word(ShortInt(A3))) div 64));"
            ));
        }
    }

    #[test]
    fn reject_bad_widening_storage_and_call_without_views() {
        for case in 0..6 {
            let mut e = example(true, false);
            match case {
                0 => e.insns[5].raw = vec![0x90],
                1 => e.ctx.program_gaps.clear(),
                2 => e.ctx.params.get_mut(&0).unwrap()[1].is_var = true,
                3 => e.insns[14].reloc = true,
                4 => { e.jumpers.insert(e.insns[10].addr, vec![0]); }
                _ => e.ctx.slots[0].is_var = true,
            }
            assert_eq!(e.lookup_byte_call(0), None);
            assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }
}
