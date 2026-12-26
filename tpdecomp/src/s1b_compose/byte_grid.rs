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

    pub(crate) fn byte_grid_store(&mut self, pos: i64) -> Option<i64> {
        if self.ctx.frame_buffers.is_empty() && self.ctx.outer_buffers.is_empty() {
            return None;
        }
        let get = |at: i64| self.insns.get(at as usize).filter(|ins| {
            !ins.reloc && !self.consumed.contains(&at) && (pos == at || !self.label_addrs.contains(&ins.addr))
        });
        let raw = |at| get(at).map(|ins| ins.raw.as_slice());
        let word = |disp| self.compose_local(disp, &["word", "integer"]).map(|v| v.text);
        let outer_word = |disp| self.outer_local(disp)
            .filter(|(_, ty)| matches!(ty.as_str(), "integer" | "word")).map(|v| v.0);
        let byte = |at| {
            let [0x8a, op @ (0x46 | 0x86), disp @ ..] = raw(at)? else { return None };
            let kind = match raw(at + 1)? {
                [0x98] => "shortint",
                [0x30, 0xe4] => "byte",
                _ => return None,
            };
            Some(self.compose_local(offset(disp, *op == 0x46)?, &[kind])?.text)
        };
        let (row, column, stride, outer, add) = match raw(pos)? {
            // TPC multiplies directly into DI when BP is in the final address.
            [0x8b, op @ (0x46 | 0x86), disp @ ..] => {
                let (7, ImulSource::Frame(src), scale) = imul_immediate(get(pos + 1)?)? else { return None };
                (word(src)?, word(offset(disp, *op == 0x46)?)?, scale, false, pos + 2)
            }
            [0x8b, 0x7e, 4] => {
                let [0x36, 0x8b, op @ (0x55 | 0x95), disp @ ..] = raw(pos + 1)? else { return None };
                let (0, ImulSource::Outer(src), scale) = imul_immediate(get(pos + 2)?)? else { return None };
                (outer_word(src)?, outer_word(offset(disp, *op == 0x55)?)?, scale, true, pos + 3)
            }
            [0x8a, ..] => {
                let column = byte(pos)?;
                if raw(pos + 2)? != [0x8b, 0xd0] { return None; }
                let row = byte(pos + 3)?;
                let (0, ImulSource::Register(0), scale) = imul_immediate(get(pos + 5)?)? else { return None };
                if raw(pos + 6)? != [0x8b, 0x7e, 4] { return None; }
                (row, column, scale, true, pos + 7)
            }
            _ => return None,
        };
        if stride <= 3 || (stride as u64).is_power_of_two() || raw(add)? != [3, 0xf8] {
            return None;
        }
        let store = add + 1 + i64::from(outer);
        let (depth, literal) = match (outer, raw(store)?) {
            (false, [0xc6, op @ (0x43 | 0x83), disp @ .., value]) => (-offset(disp, *op == 0x43)?, *value),
            (true, [0x36, 0xc6, op @ (0x45 | 0x85), disp @ .., value])
                if self.has_link() && raw(add + 1)? == [3, 0xfa] => (-offset(disp, *op == 0x45)?, *value),
            _ => return None,
        };
        let grid = self.byte_grid_view(usize::from(outer), depth, stride)?;
        let line = format!("  {}[{row}, {column}] := {literal};", grid.expression);
        let start = get(pos)?.addr;
        let end = get(store)?.end();
        self.ctx.index_views.insert(grid.name, grid.declaration);
        self.consumed.extend(pos..=store);
        self.found.flats.insert(start, (end, vec![line]));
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
