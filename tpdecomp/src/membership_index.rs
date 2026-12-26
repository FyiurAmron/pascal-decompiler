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
    // A list case and a constant set test can start with the same
    // indexed AL load. Keep the alias pending until all arms agree.
    pub(crate) fn grid_case_selector(&self, start: usize) -> Option<(String, usize, (String, String))> {
        if self.ctx.outer_buffers.is_empty() {
            return None;
        }
        let member = match self.insns.get(start)?.raw.as_slice() {
            [0x8a, ..] => self.indexed_member(start)?,
            [0x8b, 0x7e, 4] => {
                let grid = self.grid_member(start as i64)?;
                self.far_span(start as i64, grid.load as i64 + 1)?;
                grid
            }
            _ => return None,
        };
        Some((member.text, member.load + 1, member.view?))
    }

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

    pub(crate) fn triple_case_selector(&self, pos: usize) -> Option<(String, usize, (String, String))> {
        let row = self.triple_member(pos as i64)?;
        let view = row.view?;
        self.available_index_view(&view.0, &view.1)
            .then(|| (format!("ShortInt({})", row.text), row.load + 1, view))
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
        self.grid_access(pos, false)
    }

    // A case arm can recompute the selector's address to replace the byte.
    // Match each store independently, including its own link chain.
    pub(crate) fn far_grid_store(&mut self, pos: i64) -> Option<i64> {
        if self.ctx.compose || self.insns.get(pos as usize)?.raw != [0x8b, 0x7e, 4] {
            return None;
        }
        let cell = self.grid_access(pos, true)?;
        let stop = cell.load as i64 + 1;
        self.far_span(pos, stop)?;
        let value = self.insns[cell.load].raw.last()?;
        let line = format!("  {} := {value};", cell.text);
        if line.len() > crate::s1b::STATEMENT_CAP || (pos..stop).any(|p| self.consumed.contains(&p)) {
            return None;
        }
        let (name, decl) = cell.view?;
        self.ctx.index_views.insert(name, decl);
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    fn grid_access(&self, pos: i64, store: bool) -> Option<Indexed> {
        if (self.ctx.outer_buffers.is_empty() && self.ctx.unit_arrays.is_empty()) || !self.has_link() {
            return None;
        }
        let code = self.insns.get(pos as usize..)?;
        // DX holds the column while TPC scales the row into AX.
        let (row, column, stride, mut at) = if code.first()?.raw.first() == Some(&0x8a) {
            let col = parse(code, LiveDi::None)?;
            if !matches!(col.expr, Expr::Leaf(Source::Frame(_), Widen::Signed | Widen::Unsigned))
                || code.get(col.end)?.raw != [0x8b, 0xd0]
            {
                return None;
            }
            let row = parse(&code[col.end + 1..], LiveDi::None)?;
            let Expr::Scale(index, stride) = row.expr else { return None };
            if row.reg != 0 || !matches!(*index, Expr::Leaf(Source::Frame(_), Widen::Signed | Widen::Unsigned)) {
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
        let operand = match (store, code.get(at + 2)?.raw.as_slice()) {
            (false, [0x36, 0x8a, operand @ ..]) => operand,
            (true, [0x36, 0xc6, operand @ .., _]) => operand,
            _ => return None,
        };
        let depth = -disp(operand)?;
        if operand[0] & 0x38 != 0 {
            return None;
        }
        // A nearer pad can hide the storage name while the owner's
        // previously established matrix alias remains visible.
        if let Some(key) = self.unit_matrix_key(hops, (depth, stride)) {
            return Some(Indexed {
                text: format!("{}[{row}, {column}]", key.1), load: pos as usize + at + 2,
                view: None, key: Some(key),
            });
        }
        let grid = self.byte_grid_view(hops, depth, stride)?;
        Some(Indexed {
            text: format!("{}[{row}, {column}]", grid.expression), load: pos as usize + at + 2,
            view: Some((grid.name, grid.declaration)), key: None,
        })
    }
}

#[cfg(test)]
#[test]
fn membership_uses_visible_grandparent_matrix_without_its_pad() {
    let bytes = [
        0x8a, 0x46, 0xfd, 0x30, 0xe4, 0x8b, 0xd0,
        0x8a, 0x46, 0xfe, 0x30, 0xe4, 0x6b, 0xc0, 10,
        0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 3, 0xf8, 3, 0xfa,
        0x36, 0x8a, 0x45, 0x9c,
        0x3c, 1, 0x72, 15, 0x3c, 3, 0x76, 8,
        0x3c, 5, 0x72, 7, 0x3c, 7, 0x77, 3, 0xff, 0x46, 0xfa,
    ];
    let mut ctx = crate::s1b::SpanCtx {
        g_plus: true, spans: vec![0, 64, 128], body_end: bytes.len() as i64,
        nested_owners: [(0, 64), (64, 128)].into(), ..Default::default()
    };
    ctx.slots.push(crate::model::ParamSlotMirror {
        offset: 4, size: 2, typename: "Word".into(), capacity: None,
        is_link: true, is_result: false, is_var: false,
    });
    ctx.frame_locals.insert(2, ("I".into(), "byte".into()));
    ctx.frame_locals.insert(3, ("J".into(), "byte".into()));
    ctx.unit_arrays.entry(128).or_default().2.insert((100, 10), "Cells".into());
    let code = crate::s6::disassemble_rs(&bytes, 0, &Default::default());
    let mut e = Engine::new(code, ctx, false);
    e.ctx.unit_arrays.entry(64).or_default().2.insert((100, 10), "Cells".into());
    assert_eq!(e.commit_membership(0), None);
    assert!(e.found.array_refs.is_empty());
    e.ctx.unit_arrays.shift_remove(&64);
    assert_eq!(e.commit_membership(0), Some(19));
    assert_eq!(e.found.conds[&0].1, "  if Cells[I, J] in [1..3, 5..7] then");
    assert!(e.found.array_refs.contains(&(128, "Cells".into())));
    assert!(e.ctx.index_views.is_empty());

    // With a visible pad, isolated hits can skip a coordinate guard.
    let mut ctx = e.ctx;
    ctx.unit_arrays.clear();
    ctx.outer_buffers.entry(0).or_default();
    ctx.outer_buffers.insert(64, crate::ancestor_arrays::byte_buffers(&[
        ("L100".into(), "array[0..99] of Byte".into(), 100),
    ]));
    let mut list = bytes[..30].to_vec();
    list.extend([0x3c, 2, 0x74, 8, 0x3c, 6, 0x74, 4, 0x8a, 0x46, 0xfe, 0x98, 0x90]);
    ctx.body_end = list.len() as i64;
    let mut e = Engine::new(crate::s6::disassemble_rs(&list, 0, &Default::default()), ctx, false);
    let test = e.membership_test(0).unwrap();
    assert_eq!((test.hit, test.miss), (42, 38));
    assert!(test.text.ends_with(" in [2, 6]"));
    assert_eq!(e.commit_membership(0), None); // Incomplete guard.
    e.insns[12].branch_target = Some(41);
    assert!(e.membership_test(0).is_none());
}
