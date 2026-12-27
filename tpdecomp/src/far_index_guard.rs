//! G+ predicates with an indexed far operand. All views remain provisional
//! until indexed_byte_guard has checked the conditional transfer and body.

use super::{Engine, Guard, MInsn};
use crate::index_expr::{parse, Expr, LiveDi, Source, Widen};
use crate::nested::row::links;
use crate::s1b_help::{imul_immediate, ImulSource};

fn signed_index(code: &[MInsn], reg: u8) -> Option<(Expr, usize)> {
    let p = parse(code, LiveDi::None)?;
    if p.reg != reg || p.uses_dx || p.uses_si { return None }
    let leaf = match &p.expr {
        Expr::Scale(inner, _) => inner.as_ref(),
        e => e,
    };
    match leaf {
        Expr::Leaf(Source::Frame(d), Widen::Signed) if *d < 0 => {}
        Expr::Leaf(Source::Global(_), Widen::Signed) => {}
        _ => return None,
    }
    Some((p.expr, p.end))
}

impl Engine {
    pub(super) fn far_index_guard(&self, pos: i64) -> Option<Guard> {
        if !self.ctx.g_plus { return None }
        let guard = if let Some(base) = self.far_base(pos) {
            if !base.is_var || base.typename != "Byte" { return None }
            let leaf = self.far_leaf_at(&base, base.end)?;
            if leaf.width != 1 || leaf.index != Some(0) { return None }
            let (field, name, decl) = self.triple_view(&base.name, leaf.disp)?;
            let mut guard = match leaf.reg {
                1 => self.far_matrix_test(pos, leaf.end, field)?,
                0 => self.far_lookup_test(pos, leaf.end, &field)?,
                _ => return None,
            };
            guard.views.push((name, decl));
            guard
        } else {
            self.far_pointer_test(self.insns.get(pos as usize..)?)?
        };
        guard.views.iter().all(|(name, decl)| self.available_index_view(name, decl)).then_some(guard)
    }

    pub(crate) fn available_index_view(&self, name: &str, decl: &str) -> bool {
        let collision = |n: &str| n.eq_ignore_ascii_case(name);
        !self.ctx.index_views.iter().any(|(n, v)| collision(n) && (n != name || v != decl))
            && !self.ctx.frame_locals.values().chain(self.ctx.outer_frames.values().flat_map(|f| f.values()))
                .chain(self.ctx.variables.values()).any(|(n, _)| collision(n))
            && !self.ctx.arrays.values().any(|(n, _)| collision(n))
    }

    // CL is the right operand. The column is saved in DX before the row
    // multiply, then DI walks the static links and adds both offsets.
    fn far_matrix_test(&self, pos: i64, at: i64, right: String) -> Option<Guard> {
        let code = self.insns.get(at as usize..)?;
        let (col, n) = signed_index(code, 0)?;
        if !matches!(col, Expr::Leaf(..)) || code.get(n)?.raw != [0x8b, 0xd0] { return None }
        let (row, m) = signed_index(&code[n + 1..], 0)?;
        let Expr::Scale(index, stride) = row else { return None };
        if stride <= 6 || (stride as u64).is_power_of_two() { return None }
        let start = n + 1 + m;
        let hops = links(&code[start..])?;
        let [ax, dx, load, cmp, ..] = code.get(start + hops..)? else { return None };
        if ax.raw != [3, 0xf8] || dx.raw != [3, 0xfa] || cmp.raw != [0x3a, 0xc1] { return None }
        let [0x36, 0x8a, operand @ ..] = load.raw.as_slice() else { return None };
        if operand.first()? & 0x38 != 0 { return None }
        let grid = self.byte_grid_view(hops, -crate::far_record::disp(operand)?, stride)?;
        let left = format!("{}[{},{}]", grid.expression, self.render_index_expr(&index)?, self.render_index_expr(&col)?);
        Some(Guard { left, right, branch: (at - pos) as usize + start + hops + 4,
            views: vec![(grid.name, grid.declaration)] })
    }

    fn far_lookup_test(&self, pos: i64, at: i64, field: &str) -> Option<Guard> {
        let [clear, scale, cmp, ..] = self.insns.get(at as usize..)? else { return None };
        let (7, ImulSource::Register(0), stride) = imul_immediate(scale)? else { return None };
        if clear.raw != [0x30, 0xe4] || stride <= 6 || (stride as u64).is_power_of_two() { return None }
        let [0x80, 0xbd, lo, hi, value] = cmp.raw.as_slice() else { return None };
        let base = i64::from(u16::from_le_bytes([*lo, *hi]));
        let (left, name, decl) = self.byte_lookup_view(base, stride, field)?;
        Some(Guard { left, right: value.to_string(), branch: (at - pos) as usize + 3, views: vec![(name, decl)] })
    }

    fn far_pointer_test(&self, code: &[MInsn]) -> Option<Guard> {
        let (cell, branch, view) = self.far_pointer_cell(code)?;
        let [0x26, 0x80, 0x3d, value] = code.get(branch)?.raw.as_slice() else { return None };
        Some(Guard { left: format!("Ord({cell})"), right: value.to_string(), branch: branch + 1, views: vec![view] })
    }

    // PChar(@PChar(T[X])[Y*stride])[I*5]. TPC computes the outer
    // subscript first, retaining it in CX across the DX and LES setup.
    pub(crate) fn far_pointer_cell(&self, code: &[MInsn]) -> Option<(String, usize, (String, String))> {
        let hops = links(code)?;
        if !self.has_link() { return None }
        let p = parse(&code[hops..], LiveDi::Outer(hops))?;
        let Expr::Leaf(Source::Outer(_, disp), Widen::Signed) = p.expr else { return None };
        let (name, ty) = self.ancestor_local(hops, disp)?;
        let col = match ty.as_str() {
            "byte" => format!("ShortInt({name})"),
            "shortint" => name,
            _ => return None,
        };
        self.pointer_cell_at(code, hops + p.end, col)
    }

    pub(crate) fn pointer_cell_at(&self, code: &[MInsn], mut at: usize, col: String)
        -> Option<(String, usize, (String, String))>
    {
        let [save, shl, double, add, cx, ..] = code.get(at..)? else { return None };
        if save.raw != [0x8b, 0xf0] || shl.raw != [0xd1, 0xe0] || double.raw != shl.raw
            || add.raw != [1, 0xf0] || cx.raw != [0x8b, 0xc8]
        {
            return None;
        }
        at += 5;
        let (row, n) = signed_index(&code[at..], 0)?;
        let Expr::Scale(y, stride) = row else { return None };
        at += n;
        if stride <= 6 || (stride as u64).is_power_of_two() || code.get(at)?.raw != [0x8b, 0xd0] {
            return None;
        }
        at += 1;
        let (table, m) = signed_index(&code[at..], 7)?;
        let Expr::Scale(x, 4) = table else { return None };
        at += m;
        let [les, dx, cx, ..] = code.get(at..)? else { return None };
        let [0xc4, 0xbd, lo, hi] = les.raw.as_slice() else { return None };
        if code[at - 1].raw != [0xc1, 0xe7, 2] || dx.raw != [3, 0xfa] || cx.raw != [3, 0xf9] {
            return None;
        }
        let base = i64::from(u16::from_le_bytes([*lo, *hi]));
        let (ptr, name, decl) = self.ds_index_view(base, 4, 1, &self.render_index_expr(&x)?, "Pointer", true)?;
        let row = self.render_index_expr(&y)?;
        let cell = format!("PChar(@PChar({ptr})[{row}*{stride}])[{col}*5]");
        Some((cell, at + 3, (name, decl)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::{RowVerdict, SpanCtx};
    use crate::s6::disassemble_rs;

    // Static TPC 7.0 {$G+,B-,S-,R-,Q-}. Each then arm assigns a local
    // byte. The first two predicates are in the child of Middle(var A:
    // Byte); the last is in Middle itself.
    // M[ShortInt(J),ShortInt(K)] = R[A,1]
    const MATRIX: &[u8] = &[
        0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6, 0x26, 0x8a, 5, 0x30, 0xe4,
        0x8b, 0xf0, 0xd1, 0xe0, 1, 0xf0, 3, 0xf8, 0x26, 0x8a, 0x4d, 1,
        0x8a, 0x46, 0xfe, 0x98, 0x8b, 0xd0, 0x8a, 0x46, 0xff, 0x98, 0x6b, 0xc0, 50,
        0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 3, 0xf8, 3, 0xfa, 0x36, 0x8a, 0x85, 0x78, 0xec,
        0x3a, 0xc1, 0x75, 4, 0xc6, 0x46, 0xff, 1,
    ];
    // Ord(PChar(@PChar(Tab.A[ShortInt(X)])[ShortInt(Y)*45])[ShortInt(I)*5]) < 254
    const POINTER: &[u8] = &[
        0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xff, 0x98, 0x8b, 0xf0, 0xd1, 0xe0, 0xd1, 0xe0,
        1, 0xf0, 0x8b, 0xc8, 0xa0, 0x51, 4, 0x98, 0x6b, 0xc0, 45, 0x8b, 0xd0,
        0xa0, 0x50, 4, 0x98, 0x8b, 0xf8, 0xc1, 0xe7, 2, 0xc4, 0xbd, 0x60, 2,
        3, 0xfa, 3, 0xf9, 0x26, 0x80, 0x3d, 0xfe, 0x73, 4, 0xc6, 0x46, 0xff, 2,
    ];
    // D.A[S[A,2],0] <> 0, S: array[1..255,0..2] of Byte absolute A.
    const LOOKUP: &[u8] = &[
        0xc4, 0x7e, 6, 0x26, 0x8a, 5, 0x30, 0xe4, 0x8b, 0xf0, 0xd1, 0xe0, 1, 0xf0,
        3, 0xf8, 0x26, 0x8a, 0x45, 0xff, 0x30, 0xe4, 0x6b, 0xf8, 10,
        0x80, 0xbd, 0x9c, 0, 0, 0x74, 4, 0xc6, 0x46, 0xff, 3,
    ];

    fn scan(bytes: &[u8]) -> Engine {
        let link = ParamSlotMirror {
            offset: 4, size: 2, is_var: false, typename: "Word".into(), capacity: None,
            is_link: true, is_result: false,
        };
        let param = ParamSlotMirror {
            offset: 6, size: 4, is_var: true, typename: "Byte".into(), is_link: false, ..link.clone()
        };
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 128, 256], body_end: bytes.len() as i64,
            nested_owners: [(0, 128), (128, 256)].into(), ..Default::default()
        };
        ctx.params.insert(128, vec![param.clone(), link.clone()]);
        if bytes[0] == 0xc4 { ctx.slots.push(param) }
        ctx.slots.push(link);
        ctx.frame_locals.insert(1, ("J".into(), "byte".into()));
        ctx.frame_locals.insert(2, ("K".into(), "byte".into()));
        ctx.outer_frames.entry(0).or_default().insert(1, ("I".into(), "byte".into()));
        ctx.outer_buffers.insert(0, Default::default());
        ctx.outer_buffers.entry(128).or_default().insert(5000, ("Z".into(), 5000));
        ctx.variables.insert(0x450, ("X".into(), "byte".into()));
        ctx.variables.insert(0x451, ("Y".into(), "byte".into()));
        ctx.program_gaps.insert(80, 1024);
        Engine::new(disassemble_rs(bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn signed_row_assignment_and_previous_row_membership() {
        let mut bytes = LOOKUP[..16].to_vec();
        bytes.extend([0x26, 0x8a, 0x45, 1, 0x98, 0x89, 0x46, 0xfc]);
        let mut e = scan(&bytes);
        e.ctx.frame_locals.insert(4, ("N".into(), "word".into()));
        e.label_addrs.insert(20);
        assert_eq!(e.signed_row_store(0), None);
        assert!(e.ctx.index_views.is_empty());
        e.label_addrs.remove(&20);
        assert_eq!(e.signed_row_store(0), Some(10));
        assert_eq!(e.found.flats[&0].1, ["  N := ShortInt(RowsA0[A0, 1]);"]);

        let mut bytes = LOOKUP[..20].to_vec();
        bytes.extend([0x3c, 5, 0x74, 4, 0x3c, 9, 0x75, 4, 0xc6, 0x46, 0xff, 1]);
        let mut e = scan(&bytes);
        assert_eq!(e.attempt_range_test(0), RowVerdict::Commit(12));
        assert_eq!(e.ctx.index_views["PrevRowsA0"], "array[1..255, 0..2] of Byte absolute A0");
    }

    fn real_scan(store: bool) -> Engine {
        // Same address calculation as POINTER, followed by a displaced
        // byte load and conversion. The reverse path loads CX:SI:DI.
        let index = [0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xff, 0x98, 0x6b, 0xf8, 7];
        let mut code = index.to_vec();
        code.extend([0x8b, 0x85, 0xb4, 0, 0x8b, 0x9d, 0xb6, 0, 0x8b, 0x95, 0xb8, 0]);
        if store {
            code.extend([0x52, 0x53, 0x50]);
            code.extend_from_slice(&POINTER[..POINTER.len() - 10]);
            code.extend([0x26, 0x8a, 0x45, 4, 0x30, 0xe4, 0x31, 0xd2, 0x9a, 0xbb, 8, 9, 0,
                0x59, 0x5e, 0x5f, 0x9a, 0xa7, 8, 9, 0, 0x8b, 0x7e, 4,
                0x36, 0x89, 0x45, 0xf8, 0x36, 0x89, 0x5d, 0xfa, 0x36, 0x89, 0x55, 0xfc]);
        } else {
            code.extend([0x8b, 0x7e, 4, 0x36, 0x8b, 0x4d, 0xf8, 0x36, 0x8b, 0x75, 0xfa,
                0x36, 0x8b, 0x7d, 0xfc, 0x9a, 0x9b, 8, 9, 0, 0x52, 0x53, 0x50]);
            code.extend(index);
            code.extend([0x58, 0x5b, 0x5a, 0x89, 0x85, 0xb4, 0, 0x89, 0x9d, 0xb6, 0, 0x89, 0x95, 0xb8, 0]);
        }
        let mut e = scan(&code);
        e.ctx.system_seg = Some(9);
        e.ctx.helpers.insert(0x8a7, crate::model::HelperMirror {
            name: "real_mul".into(), pops: 0, framed: false, note: String::new(),
        });
        for depth in [4, 6, 8] {
            e.ctx.outer_frames.entry(0).or_default().insert(depth, (format!("L{depth}"), "word".into()));
        }
        e
    }

    #[test]
    fn indexed_real_uses_outer_words_and_displaced_far_byte() {
        for (store, text) in [
            (true, "  RealL8 := Ord(PChar(@PChar(@PChar(Ptrs0260.A[ShortInt(X)])[ShortInt(Y)*45])[ShortInt(I)*5])[4]) * R00B4.A[ShortInt(I)].V;"),
            (false, "  R00B4.A[ShortInt(I)].V := R00B4.A[ShortInt(I)].V - RealL8;"),
        ] {
            let mut e = real_scan(store);
            assert_eq!(e.indexed_real_assignment(0), Some((text.into(), e.insns.len() as i64)));
            assert_eq!(e.ctx.index_views["RealL8"], "Real absolute L8");
        }
    }

    #[test]
    fn indexed_real_requires_three_local_argument_words() {
        let index = [0x8a, 0x46, 0xff, 0x98, 0x6b, 0xf8, 7];
        let mut code = index.to_vec();
        code.extend([0x8b, 0x85, 0xb4, 0, 0x8b, 0x9d, 0xb6, 0, 0x8b, 0x95, 0xb8, 0]);
        code.extend([0x8b, 0x4e, 0xf8, 0x8b, 0x76, 0xfa, 0x8b, 0x7e, 0xfc,
            0x9a, 0x9b, 8, 9, 0, 0x52, 0x53, 0x50]);
        code.extend(index);
        code.extend([0x58, 0x5b, 0x5a, 0x89, 0x85, 0xb4, 0, 0x89, 0x9d, 0xb6, 0, 0x89, 0x95, 0xb8, 0]);
        let mut e = scan(&code);
        e.ctx.system_seg = Some(9);
        e.ctx.helpers.insert(0x8a7, crate::model::HelperMirror {
            name: "real_mul".into(), pops: 0, framed: false, note: String::new(),
        });
        e.ctx.sub_sp = 8;
        for depth in [4, 8] {
            e.ctx.frame_locals.insert(depth, (format!("L{depth}"), "word".into()));
        }
        assert!(e.indexed_real_assignment(0).is_none());
        assert!(e.ctx.index_views.is_empty());
        e.ctx.frame_locals.insert(6, ("L6".into(), "word".into()));
        let text = "  R00B4.A[ShortInt(J)].V := R00B4.A[ShortInt(J)].V - RealL8;";
        assert_eq!(e.indexed_real_assignment(0), Some((text.into(), e.insns.len() as i64)));
        assert_eq!(e.ctx.index_views["RealL8"], "Real absolute L8");
    }

    #[test]
    fn incomplete_outer_real_does_not_publish_views() {
        let mut e = real_scan(true);
        e.insns.last_mut().unwrap().raw[3] -= 1;
        assert!(e.indexed_real_assignment(0).is_none());
        assert!(e.ctx.index_views.is_empty());
        let mut e = real_scan(false);
        e.ctx.frame_locals.insert(6, ("L6".into(), "word".into()));
        assert!(e.indexed_real_assignment(0).is_none());
        assert!(e.ctx.index_views.is_empty());
    }

    #[test]
    fn match_static_tpc_headers_without_claiming_assignments() {
        for (code, count, text, views) in [
            (MATRIX, 22, "OuterGrid2x5000x50[ShortInt(J),ShortInt(K)] = RowsA0[A0, 1]", 2),
            (POINTER, 21, "Ord(PChar(@PChar(Ptrs0260.A[ShortInt(X)])[ShortInt(Y)*45])[ShortInt(I)*5]) < 254", 1),
            (LOOKUP, 12, "Lookup009CB10.A[PrevRowsA0[A0, 2],0] <> 0", 2),
        ] {
            let mut e = scan(code);
            assert_eq!(e.attempt_byte_table_if(0), RowVerdict::Commit(count));
            let end = code.len() as i64;
            assert_eq!(e.found.conds[&0], (end, format!("  if {text} then"), end - 4));
            assert_eq!(e.ctx.index_views.len(), views);
            assert!(!e.consumed.contains(&count) && e.found.flats.is_empty());
        }
    }

    #[test]
    fn near_escape_requires_a_private_transfer() {
        let mut bytes = LOOKUP[..30].to_vec();
        bytes.extend([0x75, 3, 0xe9, 128, 0]);
        bytes.extend([0x90; 128]);
        let mut e = scan(&bytes);
        assert_eq!(e.indexed_byte_guard(0), Some(13));
        assert_eq!(e.found.conds[&0], (163, "  if Lookup009CB10.A[PrevRowsA0[A0, 2],0] <> 0 then".into(), 35));
        let mut e = scan(&bytes);
        e.jumpers.insert(32, vec![35]);
        assert!(e.indexed_byte_guard(0).is_none() && e.ctx.index_views.is_empty());
        bytes[31] = 2;
        let mut e = scan(&bytes);
        assert!(e.indexed_byte_guard(0).is_none() && e.ctx.index_views.is_empty());
    }

    #[test]
    fn restore_lookup_base_when_the_linker_replaces_the_filler() {
        let mut e = scan(LOOKUP);
        assert_eq!(e.indexed_byte_guard(0), Some(12));
        let mut line = format!("  Lookup009CB10: {};", e.ctx.index_views["Lookup009CB10"]);
        assert!(line.contains("1..76"));
        crate::nested::unit_arrays::rebase_lookups(&mut line, 80, 1024, 1104).unwrap();
        assert!(line.contains("1..154") && line.ends_with(" absolute LinkedDataPrefix;"));
    }

    #[test]
    fn reject_bad_registers_joins_and_storage_before_installing_views() {
        for (code, offset, value) in [
            (MATRIX, 22, 0x55), (MATRIX, 54, 0xc2), (POINTER, 43, 0xfa),
            (POINTER, 35, 3), (LOOKUP, 23, 0xc0), (LOOKUP, 30, 0x7f),
        ] {
            let mut bytes = code.to_vec();
            bytes[offset] = value;
            let mut e = scan(&bytes);
            assert_eq!(e.indexed_byte_guard(0), None);
            assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
        let mut e = scan(MATRIX);
        e.label_addrs.insert(e.insns[10].addr);
        assert!(e.indexed_byte_guard(0).is_none() && e.ctx.index_views.is_empty());
        let mut e = scan(POINTER);
        e.ctx.program_gaps.clear();
        assert!(e.indexed_byte_guard(0).is_none());
        let mut e = scan(LOOKUP);
        e.ctx.index_views.insert("PrevRowsA0".into(), "Word".into());
        assert!(e.indexed_byte_guard(0).is_none() && e.ctx.index_views.len() == 1);
    }
}
