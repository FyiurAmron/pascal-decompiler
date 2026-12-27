//! G+ byte matrices in the local frame or a verified lexical ancestor.

use super::{displacement, Engine};
use crate::s1b_help::{imul_immediate, ImulSource};
use crate::ancestor_arrays::absolute_view;

fn offset(bytes: &[u8], short: bool) -> Option<i64> {
    let value = displacement(bytes, 0)?;
    (value < 0 && short == (bytes.len() == 1) && short == i8::try_from(value).is_ok()).then_some(value)
}

pub(crate) struct ByteGridView {
    pub(crate) name: String,
    pub(crate) declaration: String,
    pub(crate) expression: String,
}

impl Engine {
    /// Resolve a positive BP depth without committing a declaration. Callers
    /// insert the view in index_views only after validating their entire span.
    pub(crate) fn byte_grid_view(&self, hops: usize, depth: i64, stride: i64) -> Option<ByteGridView> {
        self.grid_with_origin(hops, depth, stride, false)
    }

    // A one-based row folds one extra pitch into the SS displacement.
    // Only accept it at the exact start of an enclosing buffer.
    pub(crate) fn grid_with_origin(
        &self, hops: usize, depth: i64, stride: i64, one_based: bool,
    ) -> Option<ByteGridView> {
        if !self.ctx.g_plus || depth <= 0 || stride <= 0 {
            return None;
        }
        let buffers = if hops == 0 {
            &self.ctx.frame_buffers
        } else {
            if !self.has_link() || hops > self.ctx.nested_owners.len().max(1) {
                return None;
            }
            let mut child = self.own_start()?;
            for _ in 1..hops {
                self.ctx.outer_buffers.get(&child)?;
                child = *self.ctx.nested_owners.get(&child)?;
            }
            if !self.ctx.compose && !self.ctx.nested_owners.contains_key(&child) {
                return None;
            }
            self.ctx.outer_buffers.get(&child)?
        };
        let mut candidates = buffers.iter().filter_map(|(&base, (anchor, size))| {
            let prefix = base - depth;
            if one_based && (hops == 0 || prefix != -stride) {
                return None;
            }
            let prefix = if one_based { 0 } else { prefix };
            if !(0..*size).contains(&prefix) {
                return None;
            }
            Some((anchor, prefix, size - prefix))
        });
        let (anchor, prefix, available) = candidates.next()?;
        // An interior origin is valid only in anonymous unit padding.
        // The prefix keeps the alias at the actual declaration's address.
        if candidates.next().is_some() || (prefix != 0 && (self.ctx.compose || hops == 0
            || !(anchor.starts_with("Pad") || anchor == "Frame")))
        {
            return None;
        }
        let rows = available / stride;
        if rows < 2 { return None; }
        let name = match hops {
            0 => format!("LocalGrid{depth}x{stride}"),
            1 => format!("OuterGrid{depth}x{stride}"),
            _ => format!("OuterGrid{hops}x{depth}x{stride}"),
        };
        let low = i64::from(one_based);
        let array = format!("array[{low}..{},0..{}] of Byte", rows - 1 + low, stride - 1);
        let (ty, expression) = if prefix == 0 {
            (array, name.clone())
        } else {
            (format!("packed record Prefix: array[0..{}] of Byte; Rows: {array} end", prefix - 1),
                format!("{name}.Rows"))
        };
        let declaration = absolute_view(&ty, anchor);
        if self.ctx.index_views.get(&name).is_some_and(|prior| prior != &declaration) {
            return None;
        }
        Some(ByteGridView { name, declaration, expression })
    }

    // CMP, MOV and INC/DEC use DX for the signed column. A local grid
    // multiplies directly into DI; a parent grid needs DI for the link.
    pub(crate) fn signed_grid_cell(
        &self, pos: i64, opcode: u8,
    ) -> Option<(String, u8, usize, (String, String))> {
        let code = self.insns.get(pos as usize..)?;
        let [col, cbw, save, row, extend, mul, ..] = code else { return None };
        if cbw.raw != [0x98] || save.raw != [0x8b, 0xd0] || extend.raw != [0x98] {
            return None;
        }
        let index = |bytes: &[u8]| {
            let [0x8a, op @ (0x46 | 0x86), d @ ..] = bytes else { return None };
            let disp = displacement(d, 0)?;
            if (*op == 0x46) != i8::try_from(disp).is_ok() { return None; }
            use crate::index_expr::{Expr, Source, Widen};
            self.render_index_expr(&Expr::Leaf(Source::Frame(disp), Widen::Signed))
        };
        let (reg, ImulSource::Register(0), stride) = imul_immediate(mul)? else { return None };
        if stride <= 6 || (stride as u64).is_power_of_two() { return None; }
        let (hops, at, operand) = match reg {
            7 if code.get(6)?.raw == [3, 0xfa] => (0, 7, code.get(7)?.raw.as_slice()),
            0 => {
                let hops = crate::nested::row::links(&code[6..])?;
                let at = 8 + hops;
                if code.get(at - 2)?.raw != [3, 0xf8] || code.get(at - 1)?.raw != [3, 0xfa] {
                    return None;
                }
                (hops, at, code.get(at)?.raw.strip_prefix(&[0x36])?)
            }
            _ => return None,
        };
        let [op, rm, tail @ ..] = operand else { return None };
        let base: u8 = if hops == 0 { 3 } else { 5 };
        // FE /0 and /1 have no immediate. Return the ModR/M extension
        // in place of the literal to distinguish Inc from Dec.
        let (group, literal, disp) = match opcode {
            0xfe => (rm & 8, rm >> 3 & 1, tail),
            0x80 | 0xc6 => {
                let (&value, disp) = tail.split_last()?;
                (if opcode == 0x80 { 0x38 } else { 0 }, value, disp)
            }
            _ => return None,
        };
        if *op != opcode || *rm & 0x3f != (base | group) || !matches!(*rm >> 6, 1 | 2) {
            return None;
        }
        let grid = self.byte_grid_view(hops, -offset(disp, *rm >> 6 == 1)?, stride)?;
        let text = format!("{}[{}, {}]", grid.expression, index(&row.raw)?, index(&col.raw)?);
        Some((text, literal, at + 1, (grid.name, grid.declaration)))
    }

    pub(crate) fn byte_grid_store(&mut self, pos: i64) -> Option<i64> {
        if let Some(stop) = self.signed_row_store(pos) {
            return Some(stop);
        }
        if self.ctx.frame_buffers.is_empty() && self.ctx.outer_buffers.is_empty() {
            return None;
        }
        if let Some(stop) = self.far_grid_store(pos) {
            return Some(stop);
        }
        for opcode in [0xc6, 0xfe] {
            let Some((cell, value, count, (name, decl))) = self.signed_grid_cell(pos, opcode)
                else { continue };
            let line = match (opcode, value) {
                (0xfe, 0) => format!("  Inc({cell});"),
                (0xfe, _) => format!("  Dec({cell});"),
                _ => format!("  {cell} := {value};"),
            };
            let stop = pos + count as i64;
            if line.len() > crate::s1b::STATEMENT_CAP || (pos..stop).any(|p| self.consumed.contains(&p)) {
                return None;
            }
            self.far_span(pos, stop)?;
            self.ctx.index_views.insert(name, decl);
            self.commit_flat(pos, stop, line);
            return Some(stop);
        }
        let get = |at: i64| self.insns.get(at as usize).filter(|ins| {
            !ins.reloc && !self.consumed.contains(&at) && (pos == at || !self.label_addrs.contains(&ins.addr))
        });
        let raw = |at| get(at).map(|ins| ins.raw.as_slice());
        let word = |disp| self.compose_local(disp, &["word", "integer"]).map(|v| v.text);
        let outer_word = |disp| self.outer_local(disp)
            .filter(|(_, ty)| matches!(ty.as_str(), "integer" | "word")).map(|v| v.0)
            .or_else(|| self.cell_scalar(1, disp));
        let byte = |at| {
            let [0x8a, op @ (0x46 | 0x86), disp @ ..] = raw(at)? else { return None };
            let kind = match raw(at + 1)? {
                [0x98] => "shortint",
                [0x30, 0xe4] => "byte",
                _ => return None,
            };
            Some(self.compose_local(offset(disp, *op == 0x46)?, &[kind])?.text)
        };
        let (row, column, stride, hops, add) = match raw(pos)? {
            // TPC multiplies directly into DI when BP is in the final address.
            [0x8b, op @ (0x46 | 0x86), disp @ ..] => {
                let (7, ImulSource::Frame(src), scale) = imul_immediate(get(pos + 1)?)? else { return None };
                (word(src)?, word(offset(disp, *op == 0x46)?)?, scale, 0, pos + 2)
            }
            [0x8b, 0x7e, 4] => {
                let [0x36, 0x8b, op @ (0x55 | 0x95), disp @ ..] = raw(pos + 1)? else { return None };
                let (0, ImulSource::Outer(src), scale) = imul_immediate(get(pos + 2)?)? else { return None };
                (outer_word(src)?, outer_word(offset(disp, *op == 0x55)?)?, scale, 1, pos + 3)
            }
            [0x8a, ..] => {
                let column = byte(pos)?;
                if raw(pos + 2)? != [0x8b, 0xd0] { return None; }
                let row = byte(pos + 3)?;
                let (0, ImulSource::Register(0), scale) = imul_immediate(get(pos + 5)?)? else { return None };
                let hops = crate::nested::row::links(self.insns.get(pos as usize + 6..)?)?;
                let add = pos + 6 + hops as i64;
                for at in pos + 6..add { get(at)?; }
                if hops > 1 { self.far_span(pos, add + 3)?; }
                (row, column, scale, hops, add)
            }
            _ => return None,
        };
        if stride <= 3 || (stride as u64).is_power_of_two() || raw(add)? != [3, 0xf8] {
            return None;
        }
        let outer = hops != 0;
        let mut store = add + 1 + i64::from(outer);
        // A guarded write recomputes the same address after the JNE.
        let mut guard = None;
        if outer && store == pos + 5 && raw(store)?.starts_with(&[0x36, 0x80]) {
            let [_, _, op @ (0x7d | 0xbd), disp @ .., value] = raw(store)? else { return None };
            if !matches!(raw(store + 1)?, [0x75, _])
                || get(store + 1)?.branch_target != Some(get(store + 7)?.end())
                || (0..5).any(|n| raw(pos + n) != raw(store + 2 + n)) { return None; }
            self.far_span(pos, store + 8)?;
            guard = Some((-offset(disp, *op == 0x7d)?, *value));
            store += 7;
        }
        let (depth, literal) = match (outer, raw(store)?) {
            (false, [0xc6, op @ (0x43 | 0x83), disp @ .., value]) => (-offset(disp, *op == 0x43)?, *value),
            (true, [0x36, 0xc6, op @ (0x45 | 0x85), disp @ .., value])
                if self.has_link() && raw(add + 1)? == [3, 0xfa] => (-offset(disp, *op == 0x45)?, *value),
            _ => return None,
        };
        let grid = self.byte_grid_view(hops, depth, stride)?;
        let cell = format!("{}[{row}, {column}]", grid.expression);
        let lines = if let Some((tested, value)) = guard {
            if tested != depth { return None; }
            vec![format!("  if {cell} = {value} then"), format!("    {cell} := {literal};")]
        } else { vec![format!("  {cell} := {literal};")] };
        if lines.iter().any(|line| line.len() > crate::s1b::STATEMENT_CAP) { return None; }
        let start = get(pos)?.addr;
        let end = get(store)?.end();
        self.ctx.index_views.insert(grid.name, grid.declaration);
        self.consumed.extend(pos..=store);
        self.found.flats.insert(start, (end, lines));
        Some(store + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ancestor_arrays::byte_buffers;
    use crate::s1b::SpanCtx;

    // Static TPC 7.0 {$G+}: grid: array[0..9,0..9] of Byte absolute Pad1;
    // grid[L102,L104] := 255; (local) or := 14 (parent).
    fn scan(code: &[u8], outer: bool) -> Engine {
        let locals = [
            ("Pad1".into(), "array[0..99] of Byte".into(), 100),
            ("L102".into(), "Word".into(), 2),
            ("L104".into(), "Word".into(), 2),
        ];
        let mut ctx = SpanCtx {
            body_end: code.len() as i64, allow_temps: true, compose: true, g_plus: true,
            spans: vec![0], ..Default::default()
        };
        if outer {
            ctx.outer_buffers.insert(0, byte_buffers(&locals));
            ctx.outer_frames.insert(0, crate::nested::frame_of(&locals));
            ctx.slots.push(crate::model::ParamSlotMirror {
                offset: 4, size: 2, is_var: false, typename: "Word".into(),
                capacity: None, is_link: true, is_result: false,
            });
        } else {
            ctx.frame_buffers = byte_buffers(&locals);
            ctx.frame_locals = crate::nested::frame_of(&locals);
        }
        Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn captured_word_coordinates_reload_the_grid_owner() {
        // Static TPC 7.0 reproduced the four P3A66 stores with these
        // word casts. Use smaller field offsets and two links here.
        let bytes = [
            0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6, 0x26, 0x8b, 0x55, 10,
            0x26, 0x6b, 0x45, 8, 10, 0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4,
            3, 0xf8, 3, 0xfa, 0x36, 0xc6, 0x45, 0x9c, 7,
        ];
        let mut e = scan(&bytes, true);
        e.ctx.compose = false;
        e.ctx.nested_owners.extend([(0, 40), (40, 80)]);
        let buffers = e.ctx.outer_buffers[&0].clone();
        e.ctx.outer_buffers.insert(40, buffers);
        e.ctx.params.insert(0, e.ctx.slots.clone());
        e.ctx.params.insert(40, vec![crate::model::ParamSlotMirror {
            offset: 6, size: 4, is_var: true, typename: "Byte".into(),
            capacity: None, is_link: false, is_result: false,
        }, e.ctx.slots[0].clone()]);
        e.label_addrs.insert(16);
        assert_eq!(e.byte_grid_store(0), None);
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        e.label_addrs.remove(&16);
        assert_eq!(e.byte_grid_store(0), Some(9));
        assert_eq!(e.found.flats[&0].1[0],
            "  OuterGrid2x100x10[Integer((@PChar(@A0)[8])^), Integer((@PChar(@A0)[10])^)] := 7;");
    }

    #[test]
    fn byte_indices_follow_the_full_link_chain() {
        let bytes = [
            0x8a, 0x46, 0xfe, 0x30, 0xe4, 0x8b, 0xd0, 0x8a, 0x46, 0xff, 0x30, 0xe4,
            0x6b, 0xc0, 10, 0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 3, 0xf8, 3, 0xfa,
            0x36, 0xc6, 0x45, 0x9c, 0,
        ];
        let mut e = scan(&bytes, true);
        e.ctx.compose = false;
        e.ctx.nested_owners.extend([(0, 40), (40, 80)]);
        e.ctx.frame_locals = [(1, ("I".into(), "byte".into())), (2, ("J".into(), "byte".into()))].into();
        assert_eq!(e.byte_grid_store(0), None);
        e.ctx.outer_buffers.insert(40, [(100, ("Pad3".into(), 100))].into());
        assert_eq!(e.byte_grid_store(0), Some(11));
        assert_eq!(e.found.flats[&0].1[0], "  OuterGrid2x100x10[I, J] := 0;");
    }

    #[test]
    fn signed_parameter_store_follows_the_full_link_chain() {
        let bytes = [
            0x8a, 0x46, 6, 0x98, 0x8b, 0xd0, 0x8a, 0x46, 8, 0x98, 0x6b, 0xc0, 10,
            0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 3, 0xf8, 3, 0xfa, 0x36, 0xc6, 0x45, 0x9c, 7,
        ];
        let mut e = scan(&bytes, true);
        e.ctx.compose = false;
        e.ctx.nested_owners.extend([(0, 40), (40, 80)]);
        for offset in [6, 8] {
            e.ctx.slots.insert(0, crate::model::ParamSlotMirror {
                offset, size: 2, is_var: false, typename: "Byte".into(),
                capacity: None, is_link: false, is_result: false,
            });
        }
        assert!(e.byte_grid_store(0).is_none());
        e.ctx.outer_buffers.insert(40, [(100, ("Pad3".into(), 100))].into());
        e.ctx.slots[0].is_var = true;
        assert!(e.byte_grid_store(0).is_none());
        e.ctx.slots[0].is_var = false;
        assert_eq!(e.byte_grid_store(0), Some(11));
        assert_eq!(e.found.flats[&0].1[0], "  OuterGrid2x100x10[ShortInt(A0), ShortInt(A1)] := 7;");
    }

    #[test]
    fn captured_word_fields_select_and_replace_a_grid_byte() {
        let mut bytes = vec![
            0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6, 0x26, 0x8b, 0x55, 8,
            0x26, 0x6b, 0x45, 6, 10, 0x8b, 0x7e, 4, 3, 0xf8, 3, 0xfa,
        ];
        let address = bytes.clone();
        bytes.extend([0x36, 0x8a, 0x45, 0x9c]);
        bytes.extend(address);
        bytes.extend([0x36, 0xc6, 0x45, 0x9c, 7]);
        let mut e = scan(&bytes, true);
        e.ctx.compose = false;
        e.ctx.nested_owners.insert(0, 64);
        e.ctx.params.insert(64, vec![crate::model::ParamSlotMirror {
            offset: 6, size: 4, is_var: true, typename: "Byte".into(),
            capacity: None, is_link: false, is_result: false,
        }]);
        let (cell, next, _) = e.grid_case_selector(0).unwrap();
        assert_eq!(next, 8);
        assert_eq!(cell, "OuterGrid100x10[Integer((@PChar(@A0)[6])^), Integer((@PChar(@A0)[8])^)]");
        e.insns[15].reloc = true;
        assert_eq!(e.byte_grid_store(8), None);
        assert!(e.ctx.index_views.is_empty());
        e.insns[15].reloc = false;
        assert_eq!(e.byte_grid_store(8), Some(16));
        assert_eq!(e.found.flats[&27].1[0], format!("  {cell} := 7;"));
    }

    #[test]
    fn captured_flag_exit_reloads_the_singleton_case_selector() {
        use crate::s1b::RowVerdict;
        // Static TPC 7.0: wrapping the case in an if reuses ES:DI.
        // An early Exit instead leaves a second link load and LES.
        let mut bytes = vec![
            0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6, 0x26, 0x80, 0xbd, 200, 0, 0,
            0x74, 3, 0xe9, 137, 0,
            0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6, 0x26, 0x8b, 0x55, 8,
            0x26, 0x6b, 0x45, 6, 10, 0x8b, 0x7e, 4, 3, 0xf8, 3, 0xfa,
            0x36, 0x8a, 0x45, 0x9c, 0x3c, 9, 0x75, 52,
        ];
        bytes.extend([0x90; 50]);
        bytes.extend([0xeb, 54, 0x3c, 3, 0x75, 50]);
        bytes.extend([0x90; 50]);
        let mut e = scan(&bytes, true);
        e.ctx.compose = false;
        e.ctx.bundle_rows = true;
        e.ctx.nested_owners.insert(0, 256);
        e.ctx.params.insert(256, vec![crate::model::ParamSlotMirror {
            offset: 6, size: 4, is_var: true, typename: "Byte".into(),
            capacity: None, is_link: false, is_result: false,
        }]);
        e.insns[2].raw[0] = 0x36;
        assert_eq!(e.attempt_word_mod(0), RowVerdict::Next);
        assert!(e.consumed.is_empty());
        e.insns[2].raw[0] = 0x26;
        assert_eq!(e.attempt_word_mod(0), RowVerdict::Commit(5));
        assert_eq!(e.found.gotos[&0].1, "  if PChar(@A0)[200] <> #0 then Exit;");
        e.insns[65].branch_target = Some(154);
        assert_eq!(e.attempt_case_ranges(5), RowVerdict::Next);
        assert!(e.ctx.index_views.is_empty());
        e.insns[65].branch_target = Some(155);
        assert_eq!(e.attempt_case_ranges(5), RowVerdict::Commit(13));
        let case = &e.found.cases[&18];
        assert_eq!(case.1, 155);
        assert_eq!(case.3[0].4, "9");
        assert_eq!(case.3[1].4, "3");
        assert!(e.ctx.index_views.contains_key("OuterGrid100x10"));
    }

    #[test]
    fn grid_case_preserves_list_order_and_rejects_an_extra_miss_entry() {
        // Static TPC 7.0 {$G+}: JE enters the arm and JNE retests AL
        // without repeating the selector. The list order survives compilation.
        let bytes = [
            0x8a, 0x46, 0xfe, 0x98, 0x8b, 0xd0, 0x8a, 0x46, 0xff, 0x98,
            0x6b, 0xc0, 10, 0x8b, 0x7e, 4, 3, 0xf8, 3, 0xfa, 0x36, 0x8a, 0x45, 0x9c,
            0x3c, 9, 0x74, 4, 0x3c, 3, 0x75, 3, 0x90, 0xeb, 9,
            0x3c, 8, 0x74, 4, 0x3c, 5, 0x75, 1, 0x90, 0x90,
        ];
        let mut e = scan(&bytes, true);
        e.ctx.compose = false;
        e.ctx.nested_owners.insert(0, 64);
        e.ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        e.ctx.frame_locals.insert(2, ("J".into(), "byte".into()));
        e.jumpers.entry(35).or_default().push(32);
        assert_eq!(e.attempt_case_ranges(0), crate::s1b::RowVerdict::Next);
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        e.jumpers.get_mut(&35).unwrap().pop();
        assert_eq!(e.attempt_case_ranges(0), crate::s1b::RowVerdict::Commit(10));
        let case = &e.found.cases[&0];
        assert_eq!(case.2, "  case OuterGrid100x10[ShortInt(I), ShortInt(J)] of");
        assert_eq!(case.3[0].4, "9, 3");
        assert_eq!(case.3[1].4, "8, 5");
        assert!(e.ctx.index_views.contains_key("OuterGrid100x10"));
        assert!(!e.consumed.contains(&14) && !e.consumed.contains(&20));
    }

    #[test]
    fn complete_rows_inside_a_grandparent_pad() {
        // TPC 7.0 {$G+}: the prefix in this zero-storage view preserves
        // the two-link SS:[DI-1056h] access in TPD0176.P08B4.
        let mut e = scan(&[], true);
        e.ctx.compose = false;
        e.ctx.nested_owners.extend([(0, 40), (40, 80)]);
        let owner = vec![
            ("L1681".into(), "Byte".into(), 1),
            ("Pad2".into(), "array[0..2918] of Byte".into(), 2919),
        ];
        e.ctx.outer_buffers.insert(40, byte_buffers(&owner));
        let view = e.byte_grid_view(2, 4182, 50).unwrap();
        assert_eq!(view.expression, "OuterGrid2x4182x50.Rows");
        assert_eq!(view.declaration, "packed record Prefix: array[0..417] of Byte; Rows: array[0..49,0..49] of Byte end absolute Pad2");
        assert!(e.ctx.index_views.is_empty());
        assert!(e.byte_grid_view(1, 4182, 50).is_none());
        assert!(e.byte_grid_view(3, 4182, 50).is_none());
        assert!(e.byte_grid_view(2, 1780, 50).is_none());
        let nearer = vec![("PAD2".into(), "Byte".into(), 1)];
        crate::span_text::visible_outer_buffers(&mut e.ctx, 0, |at| {
            Some(if at == 40 { &nearer } else { &owner })
        });
        assert!(e.byte_grid_view(2, 4182, 50).is_none());
    }

    #[test]
    fn ancestor_grid_requires_unambiguous_storage_and_links() {
        let mut e = scan(&[], true);
        e.ctx.compose = false;
        e.ctx.nested_owners.extend([(0, 40), (40, 80), (80, 120)]);
        e.ctx.outer_buffers.insert(80, [(120, ("Pad1".into(), 98))].into());
        assert!(e.byte_grid_view(3, 100, 10).is_none());
        e.ctx.outer_buffers.insert(40, Default::default());
        let view = e.byte_grid_view(3, 100, 10).unwrap();
        assert!(view.declaration.contains("array[0..6,0..9] of Byte"));
        e.ctx.index_views.insert(view.name, "conflict".into());
        assert!(e.byte_grid_view(3, 100, 10).is_none());
        e.ctx.index_views.clear();
        let buffers = e.ctx.outer_buffers.get_mut(&80).unwrap();
        buffers.insert(100, ("L100".into(), 80));
        assert!(e.byte_grid_view(3, 100, 10).is_none());
        e.ctx.outer_buffers.get_mut(&80).unwrap().shift_remove(&120);
        assert!(e.byte_grid_view(3, 90, 10).is_none());
    }

    #[test]
    fn frame_word_product_and_immediate() {
        let code = [0x8b, 0x46, 0x98, 0x6b, 0x7e, 0x9a, 10, 3, 0xf8, 0xc6, 0x43, 0x9c, 255];
        let mut e = scan(&code, false);
        assert_eq!(e.byte_grid_store(0), Some(4));
        assert_eq!(e.found.flats[&0].1[0], "  LocalGrid100x10[L102, L104] := 255;");
        assert_eq!(e.ctx.index_views["LocalGrid100x10"], "array[0..9,0..9] of Byte absolute Pad1");
        let mut e = scan(&code, false);
        e.label_addrs.insert(7);
        assert_eq!(e.byte_grid_store(0), None);
        assert!(e.ctx.index_views.is_empty());
    }

    #[test]
    fn guarded_grid_write_requires_identical_addresses() {
        let address = [0x8b, 0x7e, 4, 0x36, 0x8b, 0x55, 0x98, 0x36, 0x6b, 0x45, 0x9a, 10,
            3, 0xf8, 3, 0xfa];
        let mut code = address.to_vec();
        code.extend([0x36, 0x80, 0x7d, 0x9c, 13, 0x75, 21]);
        code.extend(address);
        code.extend([0x36, 0xc6, 0x45, 0x9c, 14]);
        let mut e = scan(&code, true);
        assert_eq!(e.byte_grid_store(0), Some(13));
        assert_eq!(e.found.flats[&0].1[0], "  if OuterGrid100x10[L102, L104] = 13 then");
        for at in [19, 22, 29, 42] {
            code[at] ^= 1;
            assert_eq!(scan(&code, true).byte_grid_store(0), None);
            code[at] ^= 1;
        }
    }

    #[test]
    fn outer_word_product_requires_link() {
        let code = [0x8b, 0x7e, 4, 0x36, 0x8b, 0x55, 0x98, 0x36, 0x6b, 0x45, 0x9a, 10,
            3, 0xf8, 3, 0xfa, 0x36, 0xc6, 0x45, 0x9c, 14];
        let mut e = scan(&code, true);
        assert_eq!(e.byte_grid_store(0), Some(6));
        assert_eq!(e.found.flats[&0].1[0], "  OuterGrid100x10[L102, L104] := 14;");
        let mut e = scan(&code, true);
        e.ctx.slots.clear();
        assert_eq!(e.byte_grid_store(0), None);
    }

    #[test]
    fn signed_subscripts_address_local_and_parent_grids() {
        let prefix: &[u8] = &[0x8a, 0x46, 0x9a, 0x98, 0x8b, 0xd0, 0x8a, 0x46, 0x9b, 0x98];
        for (outer, address, rm, name, count) in [
            (false, &[0x6b, 0xf8, 10, 3, 0xfa][..], 0x43, "LocalGrid100x10", 8),
            (true, &[0x6b, 0xc0, 10, 0x8b, 0x7e, 4, 3, 0xf8, 3, 0xfa, 0x36][..],
                0x45, "OuterGrid100x10", 10),
        ] {
            let with_tail = |tail: &[u8]| {
                let mut e = scan(&[prefix, address, tail].concat(), outer);
                e.ctx.frame_locals.insert(101, ("I".into(), "byte".into()));
                e.ctx.frame_locals.insert(102, ("J".into(), "byte".into()));
                e
            };
            let engine = |op, mode| with_tail(&[op, mode, 0x9c, 1]);
            let cell = format!("{name}[ShortInt(I), ShortInt(J)]");
            for (group, action) in [(0, "Inc"), (8, "Dec")] {
                let mut update = with_tail(&[0xfe, rm | group, 0x9c]);
                assert_eq!(update.byte_grid_store(0), Some(count));
                assert_eq!(update.found.flats[&0].1, [format!("  {action}({cell});")]);
            }
            let mut signed = with_tail(&[0x80, rm | 0x38, 0x9c, 255, 0x7c, 4, 0xc6, 0x46, 0x9b, 0]);
            assert_eq!(signed.indexed_byte_guard(0), Some(count + 1));
            assert_eq!(signed.found.conds[&0].1, format!("  if ShortInt({cell}) >= -1 then"));
            let mut store = engine(0xc6, rm);
            store.consumed.insert(3);
            assert_eq!(store.byte_grid_store(0), None);
            assert!(store.ctx.index_views.is_empty());
            store.consumed.clear();
            assert_eq!(store.byte_grid_store(0), Some(count));
            assert_eq!(store.found.flats[&0].1, [format!("  {cell} := 1;")]);
            let cmp = engine(0x80, rm | 0x38);
            let (left, value, branch, _) = cmp.signed_grid_cell(0, 0x80).unwrap();
            assert_eq!((left, value, branch), (cell, 1, count as usize));
            assert!(engine(0x80, rm).signed_grid_cell(0, 0x80).is_none());
        }
    }

    #[test]
    fn byte_indices_need_their_extensions() {
        let code = [0x8a, 0x46, 0xfe, 0x30, 0xe4, 0x8b, 0xd0, 0x8a, 0x46, 0xff, 0x30, 0xe4,
            0x6b, 0xc0, 10, 0x8b, 0x7e, 4, 3, 0xf8, 3, 0xfa, 0x36, 0xc6, 0x45, 0x9c, 1];
        let mut e = scan(&code, true);
        e.ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        e.ctx.frame_locals.insert(2, ("J".into(), "shortint".into()));
        assert_eq!(e.byte_grid_store(0), None);
        e.ctx.frame_locals.insert(2, ("J".into(), "byte".into()));
        assert_eq!(e.byte_grid_store(0), Some(10));
        assert_eq!(e.found.flats[&0].1[0], "  OuterGrid100x10[I, J] := 1;");
    }
}
