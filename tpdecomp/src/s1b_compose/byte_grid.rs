//! G+ immediate stores into a byte matrix in the local or parent frame.

use super::{displacement, Engine};
use crate::s1b_help::{imul_immediate, ImulSource};
use crate::ancestor_arrays::absolute_view;

fn offset(bytes: &[u8], short: bool) -> Option<i64> {
    let value = displacement(bytes, 0)?;
    (value < 0 && short == (bytes.len() == 1) && short == i8::try_from(value).is_ok()).then_some(value)
}

impl Engine {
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
        let buffers = if outer { self.ctx.outer_buffers.get(&self.own_start()?)? } else { &self.ctx.frame_buffers };
        let (anchor, size) = buffers.get(&depth)?;
        // Expose only complete rows; the alias allocates no new frame bytes.
        let rows = size / stride;
        if rows < 2 { return None; }
        let scope = if outer { "Outer" } else { "Local" };
        let name = format!("{scope}Grid{depth}x{stride}");
        let view = absolute_view(&format!("array[0..{},0..{}] of Byte", rows - 1, stride - 1), anchor);
        if self.ctx.index_views.get(&name).is_some_and(|prior| prior != &view) {
            return None;
        }
        let line = format!("  {name}[{row}, {column}] := {literal};");
        let start = get(pos)?.addr;
        let end = get(store)?.end();
        self.ctx.index_views.insert(name, view);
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
