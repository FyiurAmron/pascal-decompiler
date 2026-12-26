//! Indexed AL loads. Keep any declarations pending until the entire
//! membership test, including all its branch destinations, is accepted.
use crate::far_record::disp;
use crate::index_expr::{parse, Expr, LiveDi, Source, Widen};
use crate::s1b::Engine;

pub(super) struct Indexed {
    pub text: String,
    pub load: usize,
    pub view: Option<(String, String)>,
    pub key: Option<(i64, String)>,
}

impl Engine {
    pub(super) fn indexed_member(&self, start: usize) -> Option<Indexed> {
        let pos = start as i64;
        let code = self.insns.get(start..)?;
        if !matches!(code.first()?.raw.first(), Some(0x8a | 0x8b | 0xc4 | 0x69 | 0x6b))
            || !code.iter().take(32).any(|ins| ins.raw.first() == Some(&0x3c))
        {
            return None;
        }
        let selector = match code.first()?.raw.as_slice() {
            [0x8b, 0x7e, 4] | [0xc4, ..] => self.triple_member(pos).or_else(|| self.grid_member(pos)),
            [0x8a, ..] => self.grid_member(pos),
            _ => None,
        }.or_else(|| {
            let field = self.unit_row_field(pos)?;
            let load = field.access as usize;
            if field.width != 1 || !matches!(self.insns[load].raw.as_slice(), [0x36, 0x8a, 0x45 | 0x85, ..]) {
                return None;
            }
            Some(Indexed { text: field.text, load, view: None, key: Some(field.key) })
        })?;
        let size = selector.load + 1 - start;
        if self.straight_group(pos, size)? != pos + size as i64
            || code[1..size].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        Some(selector)
    }

    fn triple_member(&self, pos: i64) -> Option<Indexed> {
        let base = self.far_base(pos)?;
        if !base.is_var || base.typename != "Byte" {
            return None;
        }
        let leaf = self.far_leaf_at(&base, base.end)?;
        if leaf.index != Some(0) || leaf.width != 1 || leaf.reg != 0 || !(0..=2).contains(&leaf.disp) {
            return None;
        }
        let name = format!("Rows{}", base.name);
        let ty = format!("array[0..255, 0..2] of Byte absolute {}", base.name);
        if self.ctx.index_views.get(&name).is_some_and(|prior| prior != &ty) {
            return None;
        }
        Some(Indexed {
            text: format!("{name}[{}, {}]", base.name, leaf.disp), load: leaf.end as usize - 1,
            view: Some((name, ty)), key: None,
        })
    }

    fn grid_member(&self, pos: i64) -> Option<Indexed> {
        if self.ctx.outer_buffers.is_empty() || !self.has_link() {
            return None;
        }
        let code = self.insns.get(pos as usize..)?;
        // DX holds the column while TPC scales the row into AX.
        let (row, column, stride, mut at) = if code.first()?.raw.first() == Some(&0x8a) {
            let col = parse(code, LiveDi::None)?;
            if !matches!(col.expr, Expr::Leaf(Source::Frame(d), Widen::Signed | Widen::Unsigned) if d < 0)
                || code.get(col.end)?.raw != [0x8b, 0xd0]
            {
                return None;
            }
            let row = parse(&code[col.end + 1..], LiveDi::None)?;
            let Expr::Scale(index, stride) = row.expr else { return None };
            if row.reg != 0 || !matches!(*index, Expr::Leaf(Source::Frame(d), Widen::Signed | Widen::Unsigned) if d < 0) {
                return None;
            }
            (self.render_index_expr(&index)?, self.render_index_expr(&col.expr)?, stride, col.end + 1 + row.end)
        } else {
            // A var parameter keeps ES:DI for both words. A local pointer
            // needs another LES before the memory-source IMUL.
            let base = self.far_base(pos)?;
            if !base.is_var || base.typename != "Byte" {
                return None;
            }
            let column = self.far_leaf_at(&base, base.end)?;
            if column.reg != 2 || column.width != 2 || column.index.is_some() {
                return None;
            }
            let row = parse(self.insns.get(column.end as usize..)?, LiveDi::Es)?;
            let Expr::Scale(index, stride) = row.expr else { return None };
            let Expr::Leaf(Source::Es(d), Widen::Word) = *index else { return None };
            if row.reg != 0 || row.end != 1 || !(0..32767).contains(&d) || !(0..32767).contains(&column.disp) {
                return None;
            }
            let field = |n| format!("Integer((@PChar(@{})[{n}])^)", base.name);
            (field(d), field(column.disp), stride, (column.end - pos) as usize + row.end)
        };
        if stride <= 3 || (stride as u64).is_power_of_two() || code.get(at)?.raw != [0x8b, 0x7e, 4] {
            return None;
        }
        let hops = 1 + code[at + 1..].iter().take_while(|i| i.raw == [0x36, 0x8b, 0x7d, 4]).count();
        at += hops;
        if code.get(at)?.raw != [3, 0xf8] || code.get(at + 1)?.raw != [3, 0xfa] {
            return None;
        }
        let [0x36, 0x8a, operand @ ..] = code.get(at + 2)?.raw.as_slice() else { return None };
        let depth = -disp(operand)?;
        if operand[0] & 0x38 != 0 {
            return None;
        }
        let grid = self.byte_grid_view(hops, depth, stride)?;
        Some(Indexed {
            text: format!("{}[{row}, {column}]", grid.expression), load: pos as usize + at + 2,
            view: Some((grid.name, grid.declaration)), key: None,
        })
    }
}
