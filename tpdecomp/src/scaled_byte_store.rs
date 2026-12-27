//! G+ indexed byte assignments with an immediate or DL source.
use crate::index_expr::{signed_byte_scale, Expr, Source, Widen};
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::{self, ImulSource};

impl Engine {
    // The address and the access must be adjacent. In particular, ADD DI,DX
    // belongs to a different (two variable indices) expression.
    fn scaled_byte_cell(&self, pos: i64, opcode: u8, views: &mut Vec<(String, String)>)
        -> Option<(String, bool, i64)>
    {
        let w = self.insns.get(pos as usize..)?;
        let (name, kind, extend) = if w.first()?.raw == [0x8b, 0x7e, 4] && self.has_link() {
            let &[0x36, 0x8a, 0x45, d @ 128..=255] = w.get(1)?.raw.as_slice() else { return None };
            let (name, kind) = self.outer_local(i64::from(d as i8))?;
            (name, kind, 2)
        } else {
            let depth = self.frame_disp(pos, 0x8a, 0)?;
            if (depth <= 128) != (w[0].raw.len() == 3) {
                return None;
            }
            let (name, kind) = self.ctx.frame_locals.get(&depth)?;
            (name.clone(), kind.clone(), 1)
        };
        let index = match kind.as_str() {
            "byte" => format!("ShortInt({name})"),
            "shortint" => name,
            _ => return None,
        };
        let (7, ImulSource::Register(0), stride) = s1b_help::imul_immediate(w.get(extend + 1)?)?
            else { return None };
        if w[extend].raw != [0x98] || stride < 3 || (stride as u64).is_power_of_two() {
            return None;
        }
        let &[op, mode @ (0x85 | 0x95), lo, hi] = w.get(extend + 2)?.raw.as_slice()
            else { return None };
        if op != opcode || (op == 0x88 && mode != 0x95) {
            return None;
        }
        let disp = i64::from(u16::from_le_bytes([lo, hi]));
        let cell = if let Some(field) = s1b_help::record_field_ref(&self.ctx, &index, stride, disp, 1) {
            // A runtime subtraction would require an extra instruction.
            if field.contains(" - 1") {
                return None;
            }
            field
        } else {
            let (access, alias, view) = self.ds_index_view(disp, stride, 1, &index, "Byte", true)?;
            if views.iter().any(|(name, prior)| name == &alias && prior != &view) {
                return None;
            }
            views.push((alias, view));
            access
        };
        Some((cell, mode == 0x85, pos + extend as i64 + 3))
    }

    // TPC saves the signed right operand in DX first. After arithmetic
    // DL holds the result while the same row address is recomputed.
    fn scaled_byte_update(&mut self, pos: i64) -> Option<i64> {
        let w = self.insns.get(pos as usize..)?.get(..14)?;
        if w[2].raw != [0x8b, 0xd0] || w[1].raw != [0x98] || w[7].raw != [0x98]
            || w[9].raw != [0x8a, 0xd0]
            || !w[3..6].iter().zip(&w[10..13]).all(|(a, b)| a.raw == b.raw)
        {
            return None;
        }
        let op = match w[8].raw.as_slice() {
            [0x03, 0xc2] => '+',
            [0x2b, 0xc2] => '-',
            _ => return None,
        };
        let &[0x8a, 0x85, lo, hi] = w[6].raw.as_slice() else { return None };
        let depth = self.frame_disp(pos, 0x8a, 0)?;
        if w[13].raw != [0x88, 0x95, lo, hi] || (depth <= 128) != (w[0].raw.len() == 3)
            || self.straight_group(pos, w.len())? != pos + 14
            || w.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
        {
            return None;
        }
        let delta = self.render_index_expr(&Expr::Leaf(Source::Frame(-depth), Widen::Signed))?;
        let (index, stride) = signed_byte_scale(&w[3..6], 7)?;
        let index = self.render_index_expr(&index)?;
        let disp = i64::from(u16::from_le_bytes([lo, hi]));
        let (cell, name, view) = self.ds_index_view(disp, stride, 1, &index, "Byte", true)?;
        let line = format!("  {cell} := ShortInt({cell}) {op} {delta};");
        if line.len() > STATEMENT_CAP { return None }
        self.ctx.index_views.insert(name, view);
        self.commit_flat(pos, pos + 14, line);
        Some(pos + 14)
    }

    fn scaled_immediate_byte(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?.get(..4)?;
        let [0xc6, 0x85, lo, hi, value] = code[3].raw.as_slice() else { return None };
        let (index, stride) = signed_byte_scale(code, 7)?;
        let stop = pos + 4;
        if self.straight_group(pos, 4)? != stop || code[3].reloc
            || code.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
        {
            return None;
        }
        let disp = i64::from(u16::from_le_bytes([*lo, *hi]));
        let index = self.render_index_expr(&index)?;
        let (target, name, view) = self.ds_index_view(disp, stride, 1, &index, "Byte", true)?;
        let line = format!("  {target} := {value};");
        if line.len() > STATEMENT_CAP { return None }
        self.ctx.index_views.insert(name, view);
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    // Nested PChar subscripts force TPC to save column*5 in DX before
    // computing the row in AX and loading the far pointer through DI.
    pub(super) fn far_grid_address(&self, code: &[crate::s6::MInsn], column: &str)
        -> Option<(String, String, String)>
    {
        let [save, shift, double, add, dx, row, table, scale, les, ax_add, dx_add] = code
            else { return None };
        if save.raw != [0x8b, 0xf0]
            || shift.raw != [0xd1, 0xe0] || double.raw != shift.raw || add.raw != [1, 0xf0]
            || dx.raw != [0x8b, 0xd0] || scale.raw != [0xc1, 0xe7, 2]
            || ax_add.raw != [3, 0xf8] || dx_add.raw != [3, 0xfa]
        {
            return None;
        }
        let (0, ImulSource::Frame(y), stride) = s1b_help::imul_immediate(row)? else { return None };
        if stride <= 6 || (stride as u64).is_power_of_two() { return None }
        let [0x8b, operand @ ..] = table.raw.as_slice() else { return None };
        let (7, ImulSource::Frame(x)) = s1b_help::index_operand(None, operand)? else { return None };
        let &[0xc4, 0xbd, lo, hi] = les.raw.as_slice() else { return None };
        let word = |d: i64| {
            let (name, ty) = self.ctx.frame_locals.get(&-d)?;
            (d < 0 && ty == "word").then_some(name)
        };
        let base = i64::from(u16::from_le_bytes([lo, hi]));
        let (ptr, name, view) = self.ds_index_view(base, 4, 1, word(x)?, "Pointer", false)?;
        let addr = format!("PChar(@PChar(@PChar({ptr})[{}*{stride}])[{column}*5])", word(y)?);
        Some((addr, name, view))
    }

    fn scaled_far_grid_store(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let [0x8b, operand @ ..] = code.first()?.raw.as_slice() else { return None };
        let (0, ImulSource::Frame(z)) = s1b_help::index_operand(None, operand)? else { return None };
        let (column, ty) = self.ctx.frame_locals.get(&-z)?;
        if z >= 0 || ty != "word" { return None }
        let store = code.get(12)?;
        let (field, value) = match store.raw.as_slice() {
            &[0x26, 0xc6, 5, value] => (0, value),
            &[0x26, 0xc6, 0x45, field @ 1..=4, value] => (field, value),
            _ => return None,
        };
        let stop = self.straight_group(pos, 13)?;
        if stop != pos + 13 || code[..13].windows(2).any(|p|
            p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
        {
            return None;
        }
        let (addr, name, view) = self.far_grid_address(&code[1..12], column)?;
        let line = format!("  {addr}[{field}] := #{value};");
        if line.len() > STATEMENT_CAP { return None }
        self.ctx.index_views.insert(name, view);
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    pub(super) fn scaled_byte_store(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus { return None }
        if let Some(stop) = self.scaled_far_grid_store(pos) {
            return Some(stop);
        }
        if let Some(stop) = self.scaled_immediate_byte(pos) {
            return Some(stop);
        }
        if let Some(stop) = self.scaled_byte_update(pos) {
            return Some(stop);
        }
        let code = &self.insns;
        let first = code.get(pos as usize)?;
        let mut views = Vec::new();
        let (source, in_al, mut end) = if let Some((offset, size)) = crate::s1a::far_slot_ptr_load(code, pos) {
            // A preceding guard may also leave ES:DI live. Without the LES
            // in this statement a fresh Pascal reference would reload it.
            if (size == 3) != (offset <= 127) || offset > 32767 || !self.ctx.slots.iter().any(|s| {
                s.offset == offset && s.is_var && !s.is_link && !s.is_result && s.size == 4
                    && s.typename.eq_ignore_ascii_case("byte")
            }) {
                return None;
            }
            let &[0x26, 0x8a, mode @ (0x05 | 0x15)] = code.get(pos as usize + 1)?.raw.as_slice()
                else { return None };
            (s1b_help::far_param_name(&self.ctx, offset)?, mode == 0x05, pos + 2)
        } else {
            self.scaled_byte_cell(pos, 0x8a, &mut views)?
        };
        let value = if in_al {
            let [extend, operation, save] = code.get(end as usize..end as usize + 3)?
                else { return None };
            if save.raw != [0x8a, 0xd0] {
                return None;
            }
            end += 3;
            if extend.raw == [0x98] && operation.raw == [0xf7, 0xd8] {
                format!("-ShortInt({source})")
            } else {
                let shift = s1b_help::shift_immediate(operation)?;
                if extend.raw != [0x30, 0xe4] || shift.width != 2 || shift.rm != 0xc0
                    || shift.op != "shr" || !(2..=7).contains(&shift.count)
                {
                    return None;
                }
                format!("{source} shr {}", shift.count)
            }
        } else {
            source
        };
        let (target, _, stop) = self.scaled_byte_cell(end, 0x88, &mut views)?;
        let line = format!("  {target} := {value};");
        let span = &code[pos as usize..stop as usize];
        if line.len() > STATEMENT_CAP || span.iter().any(|i| i.reloc)
            || span[1..].iter().any(|i| self.label_addrs.contains(&i.addr) || self.jumpers.contains_key(&i.addr))
            || self.take(pos, span.last()?.end() - first.addr)? != stop
        {
            return None;
        }
        self.ctx.index_views.extend(views);
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::{RowVerdict, SpanCtx};

    // Static TPC 7.0 G+: signed row index, stride 13, columns 12 and 0,
    // destination lower bound -10. The far alternatives take a var Byte.
    const INDEX: &[u8] = b"\x8a\x46\xff\x98\x6b\xf8\x0d";
    const STORE: &[u8] = b"\x88\x95\x26\xa8";
    const NEG: &[u8] = b"\x8a\x85\xb0\xa7\x98\xf7\xd8\x8a\xd0";
    const SHIFT: &[u8] = b"\xc4\x7e\x04\x26\x8a\x05\x30\xe4\xc1\xe8\x04\x8a\xd0";

    // Static TPC 7.0 {$G+,S-,Q-,R-}, M[-9..575,0..12], N[0..584,0..12]
    // absolute Data, T[-1..21,0..6] and U[-7..10,0..8] absolute More.
    // X is a DS byte. More has four trailing bytes beyond U's last row.
    const IMMEDIATE: &[u8] = &[
        0x8a, 0x46, 0xff, 0x98, 0x6b, 0xf8, 13, 0xc6, 0x85, 0x27, 0xa8, 0,
        0x8a, 0x46, 0xff, 0x98, 0x6b, 0xf8, 13, 0xc6, 0x85, 0x2a, 0xa8, 1,
        0xa0, 0x60, 0xc5, 0x98, 0x6b, 0xf8, 13, 0xc6, 0x85, 0xb2, 0xa7, 1,
        0xa0, 0x60, 0xc5, 0x98, 0x6b, 0xf8, 7, 0xc6, 0x85, 0x6c, 0xc5, 0,
        0x8a, 0x46, 0xff, 0x98, 0x6b, 0xf8, 9, 0xc6, 0x85, 0xa6, 0xc5, 1,
        0xa0, 0x60, 0xc5, 0x98, 0x6b, 0xf8, 9, 0xc6, 0x85, 0xa6, 0xc5, 1,
        0xa0, 0x60, 0xc5, 0x98, 0x6b, 0xf8, 9, 0xc6, 0x85, 0xa7, 0xc5, 0,
        0xa0, 0x60, 0xc5, 0x98, 0x6b, 0xf8, 9, 0xc6, 0x85, 0xa8, 0xc5, 0,
    ];

    #[test]
    fn far_grid_fields_require_matching_address_and_word_indices() {
        let address: &[u8] = &[
            0x8b, 0x46, 0xfa, 0x8b, 0xf0, 0xd1, 0xe0, 0xd1, 0xe0, 1, 0xf0, 0x8b, 0xd0,
            0x6b, 0x46, 0xfc, 45, 0x8b, 0x7e, 0xfe, 0xc1, 0xe7, 2, 0xc4, 0xbd, 0x40, 2,
            3, 0xf8, 3, 0xfa,
        ];
        let make = |store: &[u8]| {
            let bytes = [address, store, &[0x90]].concat();
            let mut ctx = SpanCtx { g_plus: true, body_end: bytes.len() as i64, ..Default::default() };
            ctx.program_gaps.insert(0x200, 128);
            for (depth, name) in [(2, "X"), (4, "Y"), (6, "Z")] {
                ctx.frame_locals.insert(depth, (name.into(), "word".into()));
            }
            Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
        };
        for (store, suffix) in [
            (&[0x26, 0xc6, 5, 255][..], "0] := #255;"),
            (&[0x26, 0xc6, 0x45, 4, 0][..], "4] := #0;"),
        ] {
            let mut e = make(store);
            assert_eq!(e.attempt_byte_table_store(0), RowVerdict::Commit(13));
            assert_eq!(e.found.flats[&0].1,
                [format!("  PChar(@PChar(@PChar(Ptrs0240.A[X])[Y*45])[Z*5])[{suffix}")]);
            let mut e = make(store);
            e.ctx.frame_locals.shift_remove(&4);
            assert_eq!(e.scaled_byte_store(0), None);
            assert!(e.ctx.index_views.is_empty());
        }
        assert_eq!(make(&[0x26, 0xc6, 0x45, 0, 1]).scaled_byte_store(0), None);
    }

    fn immediate() -> Engine {
        let mut ctx = SpanCtx { g_plus: true, body_end: IMMEDIATE.len() as i64, ..Default::default() };
        ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        ctx.variables.insert(0xc560, ("X".into(), "byte".into()));
        ctx.program_gaps.extend([(0xa7aa, 7606), (0xc564, 166)]);
        Engine::new(crate::s6::disassemble_rs(IMMEDIATE, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn immediate_stores_share_complete_rows_and_preserve_folded_columns() {
        let mut e = immediate();
        for (pos, expected) in [
            (0, "  MA81F_13[ShortInt(I),8] := 0;"),
            (4, "  MA81F_13[ShortInt(I),11] := 1;"),
            (8, "  MA7AA_13[ShortInt(X),8] := 1;"),
            (12, "  MC56B_7[ShortInt(X),1] := 0;"),
            (16, "  MC5A3_9[ShortInt(I),3] := 1;"),
            (20, "  MC5A3_9[ShortInt(X),3] := 1;"),
            (24, "  MC5A3_9[ShortInt(X),4] := 0;"),
            (28, "  MC5A3_9[ShortInt(X),5] := 0;"),
        ] {
            assert_eq!(e.attempt_byte_table_store(pos), RowVerdict::Commit(pos + 4));
            assert_eq!(e.found.flats[&(pos * 3)].1, [expected]);
            assert!(!e.consumed.contains(&(pos + 4)));
        }
        assert_eq!(e.ctx.index_views.len(), 4);
        assert_eq!(e.ctx.index_views["MC5A3_9"], "array[-7..10,0..8] of Byte absolute FC564");
        assert_eq!(e.ctx.index_views["MA81F_13"], "array[-9..575,0..12] of Byte absolute FA7AA");
        assert_eq!(e.ctx.index_views["MC56B_7"], "array[-1..21,0..6] of Byte absolute FC564");
    }

    #[test]
    fn immediate_ds_store_rejects_incomplete_row_and_guarded_span() {
        for case in 0..5 {
            let mut e = immediate();
            match case {
                // $C606 is the first byte outside the 18 complete rows.
                0 => e.insns[23].raw[2..4].copy_from_slice(&0xc606u16.to_le_bytes()),
                1 => { e.ctx.program_gaps.shift_remove(&0xc564); }
                2 => e.ctx.variables.get_mut(&0xc560).unwrap().1 = "word".into(),
                3 => { e.ctx.unlifted_sites.insert(e.insns[22].addr); }
                _ => { e.consumed.insert(21); }
            }
            let prior = e.consumed.clone();
            assert_eq!(e.scaled_byte_store(20), None, "case {case}");
            assert_eq!(e.consumed, prior);
            assert!(e.found.flats.is_empty() && e.ctx.index_views.is_empty());
        }
    }

    #[test]
    fn immediate_rejects_partial_rows_other_widths_and_alternate_entries() {
        for case in 0..9 {
            let mut e = immediate();
            match case {
                0 => e.insns[1].raw = vec![0x30, 0xe4],
                1 => e.insns[2].raw[1] = 0xc0,
                2 => e.insns[3].raw = vec![0xc7, 0x85, 0x27, 0xa8, 0, 0],
                3 => e.insns[3].raw = vec![3, 0xfa],
                4 => e.insns[3].reloc = true,
                5 => { e.label_addrs.insert(e.insns[2].addr); }
                6 => { e.ctx.program_gaps.insert(0xa7aa, 129); }
                7 => { e.ctx.index_views.insert("MA81F_13".into(), "Word".into()); }
                _ => e.ctx.frame_locals.get_mut(&1).unwrap().1 = "word".into(),
            }
            let prior = e.ctx.index_views.clone();
            assert_eq!(e.scaled_byte_store(0), None, "case {case}");
            assert_eq!(e.ctx.index_views, prior);
            assert!(e.consumed.is_empty() && e.found.flats.is_empty());
        }
    }

    fn engine(source: &[u8]) -> Engine {
        with_index(source, INDEX)
    }

    fn with_index(source: &[u8], index: &[u8]) -> Engine {
        let code = [source, index, STORE, &[0x90]].concat();
        let mut ctx = SpanCtx::default();
        ctx.body_end = code.len() as i64;
        ctx.g_plus = true;
        ctx.arrays.insert(0xa7a4, ("Data".into(), 13 * 138));
        ctx.variables.insert(0xa7a4, ("Data[0]".into(), "byte".into()));
        ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        ctx.slots.push(ParamSlotMirror {
            offset: 4, size: 4, is_var: true, typename: "Byte".into(),
            capacity: None, is_link: false, is_result: false,
        });
        Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn signed_updates_recompute_the_loaded_cell() {
        for (opcode, op) in [(0x03, '+'), (0x2b, '-')] {
            let source = [
                &b"\x8a\x46\xfe\x98\x8b\xd0"[..], INDEX, b"\x8a\x85\x26\xa8\x98",
                &[opcode, 0xc2, 0x8a, 0xd0],
            ].concat();
            let mut e = engine(&source);
            e.ctx.frame_locals.insert(2, ("Delta".into(), "byte".into()));
            assert_eq!(e.attempt_byte_table_store(0), RowVerdict::Commit(14));
            let cell = "RowsA7A4_13_10[ShortInt(I),0]";
            assert_eq!(e.found.flats[&0].1, [format!("  {cell} := ShortInt({cell}) {op} ShortInt(Delta);")]);
            assert!(!e.consumed.contains(&14));

            for case in 0..5 {
                let mut e = engine(&source);
                e.ctx.frame_locals.insert(2, ("Delta".into(), "byte".into()));
                match case {
                    0 => e.insns[10].raw[2] = 0xfe,
                    1 => e.insns[13].raw[2] += 1,
                    2 => e.insns[7].raw = vec![0x30, 0xe4],
                    3 => { e.label_addrs.insert(e.insns[8].addr); }
                    _ => e.ctx.frame_locals.get_mut(&2).unwrap().1 = "word".into(),
                }
                assert_eq!(e.scaled_byte_store(0), None);
                assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
            }
        }
    }

    #[test]
    fn saved_byte_through_store_only() {
        let neg = [INDEX, NEG].concat();
        let copy = [INDEX, b"\x8a\x95\xb0\xa7"].concat();
        for (src, rhs) in [
            (neg.as_slice(), "-ShortInt(RowsA7A4_13_0[ShortInt(I),12])"),
            (copy.as_slice(), "RowsA7A4_13_0[ShortInt(I),12]"),
            (SHIFT, "A0 shr 4"),
            (&b"\xc4\x7e\x04\x26\x8a\x15"[..], "A0"),
        ] {
            let mut e = engine(src);
            let stop = e.insns.len() as i64 - 1;
            assert_eq!(e.attempt_byte_table_store(0), RowVerdict::Commit(stop));
            assert_eq!(e.found.flats[&0].1, [format!("  RowsA7A4_13_10[ShortInt(I),0] := {rhs};")]);
            assert_eq!(e.ctx.index_views["RowsA7A4_13_10"], "array[-10..127,0..12] of Byte absolute Data");
            assert!(!e.consumed.contains(&stop));
        }
    }

    #[test]
    fn declared_gap_uses_the_matrix_view() {
        let mut e = engine(SHIFT);
        e.ctx.arrays.clear();
        e.ctx.program_gaps.insert(0xa7a4, 13 * 138);
        assert_eq!(e.scaled_byte_store(0), Some(9));
        assert_eq!(e.ctx.index_views["MA826_13"], "array[-10..127,0..12] of Byte absolute FA7A4");
        assert_eq!(e.found.flats[&0].1, ["  MA826_13[ShortInt(I),0] := A0 shr 4;"]);
    }

    #[test]
    fn outer_row_requires_link_and_unshadowed_name() {
        let outer = &b"\x8b\x7e\x04\x36\x8a\x45\xff\x98\x6b\xf8\x0d"[..];
        let mut e = with_index(&[outer, NEG].concat(), outer);
        e.ctx.spans.push(0);
        e.ctx.outer_frames.insert(0, [(1, ("J".into(), "shortint".into()))].into());
        assert_eq!(e.scaled_byte_store(0), None);
        e.ctx.slots[0].is_link = true;
        e.ctx.slots[0].is_var = false;
        e.ctx.slots[0].size = 2;
        assert_eq!(e.scaled_byte_store(0), Some(13));
        assert_eq!(e.found.flats[&0].1, ["  RowsA7A4_13_10[J,0] := -ShortInt(RowsA7A4_13_0[J,12]);"]);
    }

    #[test]
    fn reject_live_es_wrong_shift_extra_index_and_interrupted_store() {
        for src in [&SHIFT[3..], &SHIFT[..11]] {
            assert_eq!(engine(src).scaled_byte_store(0), None);
        }
        let two = [INDEX, b"\x03\xfa"].concat();
        assert_eq!(with_index(SHIFT, &two).scaled_byte_store(0), None);
        let mut e = engine(SHIFT);
        e.insns[3].raw[1] = 0xf8;
        assert_eq!(e.scaled_byte_store(0), None);
        let mut e = engine(&[INDEX, NEG].concat());
        e.label_addrs.insert(e.insns[7].addr);
        assert_eq!(e.scaled_byte_store(0), None);
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
    }
}
