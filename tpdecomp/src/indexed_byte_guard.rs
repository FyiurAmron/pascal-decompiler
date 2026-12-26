//! G+ indexed byte comparisons. See tests/native_indexed_byte_guard.rs
//! for the TPC 7.0 address forms and the two branch polarities.

use crate::s1b::Engine;
use crate::s1b_help::{jcc_rel, jcc_skip, pointer_field_at, var_text};
use crate::s6::MInsn;
use crate::span::{i_le, u_le};

#[path = "far_index_guard.rs"]
mod far_index_guard;

struct Guard {
    left: String,
    right: String,
    branch: usize,
    views: Vec<(String, String)>,
}

impl Engine {
    pub(crate) fn indexed_byte_guard(&mut self, pos: i64) -> Option<i64> {
        if let Some(stop) = self.outer_matrix_clamp(pos).or_else(|| self.outer_field_negation(pos)) {
            return Some(stop);
        }
        let code = self.insns.get(pos as usize..)?;
        let guard = if code.first()?.raw == [0x8b, 0x7e, 4] {
            self.outer_grid_guard(code).or_else(|| self.far_index_guard(pos))?
        } else if code[0].raw.first() == Some(&0xc4) {
            self.far_index_guard(pos)?
        } else if let Some((left, value, branch, view)) = self.signed_grid_cell(pos, 0x80) {
            Guard { left, right: value.to_string(), branch, views: vec![view] }
        } else {
            self.pointer_byte_guard(code)?
        };
        let jcc = code.get(guard.branch)?;
        let (skip, sign) = jcc_skip(jcc.id, &jcc.raw)?;
        if sign == Some("s") || jcc.raw.len() != 2 {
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
        let text = format!("{} {relation} {}", guard.left, guard.right);
        let length = code[last].end() - code[0].addr;
        let got = ("table".into(), 0, 0, true, 1, jcc.mnemonic.clone(), target, length);
        let stop = self.commit_cond(Some(got), pos, Some(&text))?;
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

    fn pointer_byte_guard(&self, code: &[MInsn]) -> Option<Guard> {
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
