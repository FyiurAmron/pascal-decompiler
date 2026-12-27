//! G+ indexed byte comparisons. See tests/native_indexed_byte_guard.rs
//! for the TPC 7.0 address forms and the two branch polarities.

use crate::s1b::Engine;
use crate::s1b_help::{jcc_rel, jcc_skip, pointer_field_at, var_text};
use crate::s6::MInsn;
use crate::span::{i_le, u_le};

#[path = "far_index_guard.rs"]
mod far_index_guard;
#[path = "guarded_row.rs"]
mod guarded_row;
#[path = "masked_lookup.rs"]
mod masked_lookup;
#[path = "outer_lookup_scan.rs"]
mod outer_lookup_scan;

struct Guard {
    left: String,
    right: String,
    branch: usize,
    views: Vec<(String, String)>,
}

impl Engine {
    pub(crate) fn indexed_byte_guard(&mut self, pos: i64) -> Option<i64> {
        if let Some(stop) = self.outer_lookup_scan(pos).or_else(|| self.guarded_row(pos)) {
            return Some(stop);
        }
        if let Some(stop) = self.outer_matrix_clamp(pos).or_else(|| self.outer_field_negation(pos))
            .or_else(|| self.signed_lookup_copy(pos))
            .or_else(|| self.masked_lookup(pos))
            .or_else(|| self.outer_matrix_loop(pos))
            .or_else(|| self.outer_matrix_update(pos))
            .or_else(|| self.outer_matrix_bounds(pos))
            .or_else(|| self.with_grid(pos))
        {
            return Some(stop);
        }
        let code = self.insns.get(pos as usize..)?;
        let mut signed_grid = None;
        let mut masked_row = false;
        let mut local_row = false;
        let guard = if code.first()?.raw == [0x8b, 0x7e, 4] {
            self.outer_grid_guard(code).or_else(|| self.far_index_guard(pos))?
        } else if code[0].raw.first() == Some(&0xc4) {
            self.far_index_guard(pos)?
        } else if let Some([0x24, mask @ 1..=254]) = code.get(4).map(|i| i.raw.as_slice())
            .filter(|_| code[3].raw.starts_with(&[0x8a, 0x85]))
        {
            // TPC keeps both AND and CMP in AL for a masked Byte.
            let &[0x3c, value] = code.get(5)?.raw.as_slice() else { return None };
            if !matches!(code.get(6)?.raw.as_slice(), [0x74 | 0x75, _]) { return None }
            let (cell, name, view) = self.lookup_param_row(code)?;
            masked_row = true;
            Guard {
                left: format!("({cell} and {mask})"), right: value.to_string(),
                branch: 6, views: vec![(name, view)],
            }
        } else if let Some((left, value, branch, view)) = self.signed_grid_cell(pos, 0x80) {
            signed_grid = Some(value as i8);
            Guard { left, right: value.to_string(), branch, views: vec![view] }
        } else if let Some([0x80, 0xbd, disp @ .., value]) = code.get(3)
            .filter(|_| matches!(code[2].raw.first(), Some(0x69 | 0x6b)))
            .map(|cmp| cmp.raw.as_slice())
        {
            let (left, view) = if code[1].raw == [0x30, 0xe4] {
                local_row = true;
                self.local_byte_lookup(pos as usize, disp)?
            } else {
                signed_grid = Some(*value as i8);
                self.matrix_guard_field(pos, disp)?
            };
            Guard { left, right: value.to_string(), branch: 4, views: vec![view] }
        } else {
            self.di_byte_guard(code)?
        };
        let jcc = code.get(guard.branch)?;
        let (skip, sign) = jcc_skip(jcc.id, &jcc.raw)?;
        if jcc.raw.len() != 2 {
            return None;
        }
        let next = code.get(guard.branch + 1)?;
        let (last, relation, target) = if next.raw.first() == Some(&0xe9) {
            let target = next.branch_target?;
            if jcc.branch_target? != next.end() || target - next.end() <= 127 {
                return None;
            }
            (guard.branch + 1, jcc_rel(&jcc.mnemonic)?, target)
        } else {
            (guard.branch, skip, jcc.branch_target?)
        };
        if code[..=last].iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || code[..=last].windows(2).any(|p| p[0].end() != p[1].addr)
            || code[1..=last].iter().any(|i| self.jumpers.contains_key(&i.addr) || self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let text = if sign == Some("s") {
            format!("ShortInt({}) {relation} {}", guard.left, signed_grid?)
        } else {
            format!("{} {relation} {}", guard.left, guard.right)
        };
        let length = code[last].end() - code[0].addr;
        // CBW signs the index only. The table element is a Byte, so
        // scans can test an unsigned bound as well as equality.
        let scan = last == 4 && code[1].raw == [0x98] && code[2].raw == [0x8b, 0xf8]
            && code[3].raw.starts_with(&[0x80, 0xbd]) && matches!(jcc.raw[0], 0x72..=0x77);
        let got = ("table".into(), 0, 0, true, 1, jcc.mnemonic.clone(), target, length);
        let stop = if scan {
            self.commit_while_body(pos, &text, target, length)
        } else if masked_row || local_row {
            self.commit_cond_else(pos, &got, &text)
        } else {
            None
        }.or_else(|| self.commit_cond_scoped(Some(got), pos, Some(&text), local_row, false))?;
        self.ctx.index_views.extend(guard.views);
        Some(stop)
    }

    // TPC evaluates the second subscript into DX before multiplying
    // the first by the row size. All three cells belong to the owner.
    fn outer_grid_guard(&self, code: &[MInsn]) -> Option<Guard> {
        let [_, col, row, ax, dx, cmp, ..] = code else { return None };
        if !self.has_link() || ax.raw != [3, 0xf8] || dx.raw != [3, 0xfa] {
            return None;
        }
        let [0x36, 0x8b, 0x55 | 0x95, y @ ..] = col.raw.as_slice() else { return None };
        let [0x36, 0x6b, 0x45 | 0x85, x @ .., stride] = row.raw.as_slice() else { return None };
        let [0x36, 0x80, 0x7d | 0xbd, disp @ .., value] = cmp.raw.as_slice() else { return None };
        if !(2..=127).contains(stride) || stride.is_power_of_two() {
            return None;
        }
        let stride = i64::from(*stride);
        let (row, r) = self.outer_local(i_le(x))?;
        let (col, c) = self.outer_local(i_le(y))?;
        let (anchor, kind) = self.outer_storage(i_le(disp))?;
        let high = kind.strip_prefix("array[0..")?.strip_suffix("] of Byte")?.parse::<i64>().ok()?;
        if !matches!(r.as_str(), "integer" | "word") || !matches!(c.as_str(), "integer" | "word")
            || high + 1 > -i_le(disp) || (high + 1) % stride != 0
        {
            return None;
        }
        let name = format!("Grid{anchor}");
        let view = format!("array[0..{},0..{}] of Byte absolute {anchor}", high / stride, stride - 1);
        if self.ctx.index_views.get(&name).is_some_and(|prev| prev != &view) {
            return None;
        }
        Some(Guard {
            left: format!("{name}[{row}, {col}]"), right: value.to_string(), branch: 6, views: vec![(name, view)],
        })
    }

    fn di_index(&self, code: &[MInsn]) -> Option<(String, usize)> {
        let first = code.first()?;
        let (space, id, at) = if let Some((space, id)) = crate::m1::index_di_load(first) {
            (space, id, 1)
        } else {
            let (space, id, 1) = crate::m1::index_counter_load(first)? else { return None };
            if code.get(2)?.raw != [0x8b, 0xf8] { return None; }
            (space, id, 3)
        };
        let (index, kind) = match space {
            "global" => {
                let var = self.ctx.variables.get(&id)?;
                (var_text(&self.ctx, id, var), var.1.as_str())
            }
            "local" => {
                let var = self.ctx.frame_locals.get(&id)?;
                (var.0.clone(), var.1.as_str())
            }
            _ => return None,
        };
        let index = match (at, kind, code.get(1)?.raw.as_slice()) {
            (1, "integer" | "word", _) | (3, "byte", [0x30, 0xe4]) | (3, "shortint", [0x98]) => index,
            (3, "byte", [0x98]) => format!("ShortInt({index})"),
            _ => return None,
        };
        Some((index, at))
    }

    fn signed_lookup_copy(&mut self, pos: i64) -> Option<i64> {
        let stop = pos + 5;
        let code = self.insns.get(pos as usize..stop as usize)?;
        let [0x8a, 0x85, base @ ..] = code[3].raw.as_slice() else { return None };
        let [0xa2, dst @ ..] = code[4].raw.as_slice() else { return None };
        let (index, 3) = self.di_index(code)? else { return None };
        let dst = u_le(dst);
        let entry = self.ctx.variables.get(&dst)?;
        if code[1].raw != [0x98] || entry.1 != "byte" {
            return None;
        }
        let (cell, name, view) = self.byte_lookup_view(u_le(base), 1, &index)?;
        let line = format!("  {} := {cell};", var_text(&self.ctx, dst, entry));
        self.far_span(pos, stop)?;
        if line.len() > crate::s1b::STATEMENT_CAP
            || self.ctx.index_views.get(&name).is_some_and(|old| old != &view)
            || self.take(pos, code[4].end() - code[0].addr)? != stop
        {
            return None;
        }
        self.ctx.index_views.insert(name, view);
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    fn di_byte_guard(&self, code: &[MInsn]) -> Option<Guard> {
        let (index, at) = self.di_index(code)?;
        // A signed byte index can address the table directly, without
        // the scale and LES used for an array of far pointers.
        if let [0x80, 0xbd, lo, hi, value] = *code.get(at)?.raw.as_slice() {
            if at != 3 || code[1].raw != [0x98] { return None; }
            let base = i64::from(u16::from_le_bytes([lo, hi]));
            let (left, name, view) = self.byte_lookup_view(base, 1, &index)?;
            if self.ctx.index_views.get(&name).is_some_and(|old| old != &view) {
                return None;
            }
            return Some(Guard {
                left, right: value.to_string(), branch: at + 1, views: vec![(name, view)],
            });
        }
        if code.get(at)?.raw != [0xc1, 0xe7, 2] { return None; }
        let [0xc4, 0xbd, base @ ..] = code.get(at + 1)?.raw.as_slice() else { return None };
        let (offset, value) = match *code.get(at + 2)?.raw.as_slice() {
            [0x26, 0x80, 0x3d, v] => (0, v),
            [0x26, 0x80, 0x7d, d @ 1..=127, v] => (i64::from(d), v),
            _ => return None,
        };
        let (left, ty, _) = pointer_field_at(&self.ctx, &index, 4, u_le(base), offset)?;
        (ty == "byte").then_some(Guard { left, right: value.to_string(), branch: at + 3, views: vec![] })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s1b::SpanCtx;
    use crate::s6::disassemble_rs;

    #[test]
    fn local_byte_lookup_then_can_exit_before_join() {
        let bytes = [
            0x8a, 0x46, 0xfc, 0x30, 0xe4, 0x6b, 0xf8, 11, 0x80, 0xbd, 0, 1, 0,
            0x74, 10, 0x08, 0xc0, 0x75, 2, 0xeb, 8, 0xfe, 6, 0, 2, 0xfe, 6, 1, 2,
        ];
        let mut ctx = SpanCtx {
            g_plus: true, body_end: bytes.len() as i64, linked_prefix_end: Some(512),
            ..Default::default()
        };
        ctx.frame_locals.insert(4, ("I".into(), "byte".into()));
        let mut e = Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
        assert_eq!(e.indexed_byte_guard(0), Some(5));
        assert_eq!(e.found.conds[&0].0, 25);
        assert!(e.found.elses.is_empty());
    }

    #[test]
    fn local_byte_lookup_long_guard_owns_else_jump() {
        let mut bytes = vec![
            0x8a, 0x46, 0xfc, 0x30, 0xe4, 0x6b, 0xf8, 11, 0x80, 0xbd, 0, 1, 0,
            0x75, 3, 0xe9, 132, 0,
        ];
        bytes.extend([0x90; 130]);
        bytes.extend([0xeb, 4, 0xfe, 6, 0, 2]);
        let mut ctx = SpanCtx {
            g_plus: true, body_end: bytes.len() as i64, linked_prefix_end: Some(512),
            ..Default::default()
        };
        ctx.frame_locals.insert(4, ("I".into(), "byte".into()));
        let mut e = Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
        e.insns[3].reloc = true;
        assert_eq!(e.indexed_byte_guard(0), None);
        e.insns[3].reloc = false;
        e.insns[4].branch_target = Some(19);
        assert_eq!(e.indexed_byte_guard(0), None);
        assert!(e.ctx.index_views.is_empty());
        e.insns[4].branch_target = Some(18);
        assert_eq!(e.indexed_byte_guard(0), Some(6));
        assert_eq!(e.found.conds[&0].1, "  if Lookup0100B11.A[I,0] <> 0 then");
        assert_eq!(e.found.elses[&0], (150, 154, 148));
        assert!(e.ctx.index_views.contains_key("Lookup0100B11"));
    }

    fn table_scan(exit: u8, limit: u8) -> Engine {
        let bytes = [
            0xa0, 4, 0, 0x98, 0x8b, 0xf8, 0x80, 0xbd, 0x20, 1, limit,
            exit, 6, 0xfe, 6, 4, 0, 0xeb, 0xed,
            0xa0, 4, 0, 0x98, 0x8b, 0xf8, 0x8a, 0x85, 0x20, 1, 0xa2, 5, 0,
        ];
        let mut ctx = SpanCtx { g_plus: true, body_end: bytes.len() as i64, ..Default::default() };
        ctx.variables.insert(4, ("I".into(), "byte".into()));
        ctx.variables.insert(5, ("B".into(), "byte".into()));
        ctx.local_names.extend([4, 5]);
        ctx.program_gaps.insert(256, 96);
        Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn signed_index_keeps_unsigned_table_bounds() {
        for (exit, relation) in [(0x72, ">="), (0x73, "<"), (0x76, ">"), (0x77, "<=")] {
            let mut e = table_scan(exit, 201);
            assert_eq!(e.indexed_byte_guard(0), Some(5));
            assert_eq!(e.found.conds[&0].1, format!("  while Lookup0120B1.A[ShortInt(I)] {relation} 201 do"));
            assert!(e.found.dropped.contains(&6));
        }
        let mut signed = table_scan(0x7d, 201);
        assert_eq!(signed.indexed_byte_guard(0), None);
        assert!(signed.ctx.index_views.is_empty());
    }

    #[test]
    fn signed_table_scan_and_copy_share_a_view() {
        let mut e = table_scan(0x75, 42);
        assert_eq!(e.indexed_byte_guard(0), Some(5));
        assert_eq!(e.found.conds[&0].1, "  while Lookup0120B1.A[ShortInt(I)] = 42 do");
        assert!(e.found.dropped.contains(&6));
        e.label_addrs.insert(25);
        assert_eq!(e.indexed_byte_guard(7), None);
        e.label_addrs.remove(&25);
        assert_eq!(e.indexed_byte_guard(7), Some(12));
        assert_eq!(e.found.flats[&19].1[0], "  B := Lookup0120B1.A[ShortInt(I)];");
        assert_eq!(e.ctx.index_views.len(), 1);
    }

    #[test]
    fn signed_byte_table_guard_requires_a_visible_table() {
        let bytes = [
            0xa0, 4, 0, 0x98, 0x8b, 0xf8, 0x80, 0xbd, 0x20, 1, 255,
            0x75, 4, 0xc6, 0x46, 0xff, 0,
        ];
        let mut ctx = SpanCtx { g_plus: true, body_end: bytes.len() as i64, ..Default::default() };
        ctx.variables.insert(4, ("I".into(), "byte".into()));
        ctx.local_names.insert(4);
        ctx.frame_locals.insert(1, ("J".into(), "byte".into()));
        let mut e = Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
        assert!(e.indexed_byte_guard(0).is_none());
        e.ctx.program_gaps.insert(256, 96);
        assert_eq!(e.indexed_byte_guard(0), Some(5));
        assert_eq!(e.found.conds[&0].1, "  if Lookup0120B1.A[ShortInt(I)] = 255 then");
        assert!(e.ctx.index_views["Lookup0120B1"].ends_with("absolute F0100"));
    }
}
