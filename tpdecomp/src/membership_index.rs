//! Indexed AL loads. Keep any declarations pending until the entire
//! membership test, including all its branch destinations, is accepted.
use crate::far_record::disp;
use crate::index_expr::{parse, Expr, LiveDi, Source, Widen};
use crate::s1b::Engine;
use crate::s1b_help::{imul_immediate, ImulSource};

pub(crate) struct Indexed {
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

    // G+ zero-extends the local Byte before scaling to a DS row. The
    // case row validates AL across misses and commits the view only once
    // it has found the common exit.
    pub(crate) fn lookup_case_selector(&self, start: usize) -> Option<(String, usize, (String, String))> {
        let [load, test] = self.insns.get(start + 3..start + 5)? else { return None };
        let [0x8a, 0x85, disp @ ..] = load.raw.as_slice() else { return None };
        if test.raw.first() != Some(&0x3c) {
            return None;
        }
        let (cell, view) = self.local_byte_lookup(start, disp)?;
        Some((cell, start + 4, view))
    }

    // Both MOV AL,[DI+disp] and CMP byte ptr [DI+disp],imm use this row.
    pub(crate) fn local_byte_lookup(&self, start: usize, disp: &[u8]) -> Option<(String, (String, String))> {
        let [index, extend, scale] = self.insns.get(start..start + 3)? else { return None };
        let base = i16::from_le_bytes(disp.try_into().ok()?);
        if !self.ctx.g_plus || extend.raw != [0x30, 0xe4] || i8::try_from(base).is_ok() {
            return None;
        }
        let depth = self.frame_disp(start as i64, 0x8a, 0)?;
        let (7, ImulSource::Register(0), stride) = imul_immediate(scale)? else { return None };
        if (depth <= 128) != (index.raw.len() == 3)
            || stride <= 6 || (stride as u16).is_power_of_two()
        {
            return None;
        }
        let subscript = self.scalar_local_text(-depth, &["byte"])?;
        let (cell, name, view) = self.byte_lookup_view(i64::from(base as u16), stride, &subscript)?;
        self.available_index_view(&name, &view).then_some((cell, (name, view)))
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
            [0x8b, 0x7e, 4] | [0xc4, ..] => self.triple_member(pos).or_else(|| self.grid_member(pos))
                .or_else(|| self.captured_grid_member(start)),
            [0x8a, ..] => self.grid_member(pos),
            _ => None,
        }.or_else(|| {
            let (text, key) = self.unit_triple_load(start)?;
            Some(Indexed { text, load: start + 7, view: None, key: Some(key) })
        }).or_else(|| {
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

    pub(crate) fn triple_case_selector(&self, pos: usize)
        -> Option<(String, usize, (String, String), Option<(usize, String)>)>
    {
        let base = self.far_base(pos as i64)?;
        let mut at = base.end;
        // TPC can reuse the captured address after incrementing a field.
        // Leave the increment pending until all case exits are validated.
        let prefix = if let [0x26, 0xfe, operand @ ..] = self.insns.get(at as usize)?.raw.as_slice() {
            let d = disp(operand)?;
            if d <= 0 || operand[0] & 0x38 != 0 { return None; }
            let line = format!("  Inc(Byte(PChar(@{})[{d}]));", base.name);
            if line.len() > crate::s1b::STATEMENT_CAP { return None; }
            at += 1;
            Some((at as usize, line))
        } else { None };
        let row = self.triple_member_at(&base, at)?;
        let view = row.view?;
        self.available_index_view(&view.0, &view.1)
            .then(|| (format!("ShortInt({})", row.text), row.load + 1, view, prefix))
    }

    fn triple_member(&self, pos: i64) -> Option<Indexed> {
        let base = self.far_base(pos)?;
        self.triple_member_at(&base, base.end)
    }

    pub(crate) fn triple_member_at(&self, base: &crate::far_record::Base, at: i64) -> Option<Indexed> {
        if !base.is_var || base.typename != "Byte" {
            return None;
        }
        let leaf = self.far_leaf_at(base, at)?;
        if leaf.index != Some(0) || leaf.width != 1 || leaf.reg != 0 {
            return None;
        }
        let (text, name, ty) = self.triple_view(&base.name, leaf.disp)?;
        Some(Indexed {
            text, load: leaf.end as usize - 1,
            view: Some((name, ty)), key: None,
        })
    }

    pub(crate) fn triple_view(&self, anchor: &str, disp: i64) -> Option<(String, String, String)> {
        // The lower bound of the first subscript is folded into DI's displacement.
        let (low, prefix) = match disp {
            -3..=-1 => (1, "PrevRows"),
            0..=2 => (0, "Rows"),
            _ => return None,
        };
        let name = format!("{prefix}{anchor}");
        let ty = format!("array[{low}..255, 0..2] of Byte absolute {anchor}");
        let text = format!("{name}[{anchor}, {}]", disp + low * 3);
        self.available_index_view(&name, &ty).then_some((text, name, ty))
    }

    pub(crate) fn widened_row_field(&self, pos: i64) -> Option<(String, i64, (String, String))> {
        let member = self.triple_member(pos)?;
        Some((member.text, member.load as i64 + 1, member.view?))
    }

    pub(crate) fn signed_row_store(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        if code.len() < 10 || !code[0].raw.starts_with(&[0xc4, 0x7e]) || code[8].raw != [0x98] {
            return None;
        }
        let (field, at, (name, view)) = self.widened_row_field(pos)?;
        if at != pos + 8 { return None }
        let depth = -self.frame_disp(at + 1, 0x89, 0)?;
        let local = self.scalar_local_text(depth, &["word", "integer"])?;
        let stop = at + 2;
        self.far_span(pos, stop)?;
        let line = format!("  {local} := ShortInt({field});");
        if line.len() > crate::s1b::STATEMENT_CAP || self.straight_group(pos, 10)? != stop {
            return None;
        }
        self.ctx.index_views.insert(name, view);
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    fn grid_member(&self, pos: i64) -> Option<Indexed> {
        self.grid_access(pos, false)
    }

    // When both Word indices and the grid share an owner, TPC keeps
    // DI on that frame through MOV DX and the memory-source IMUL.
    fn captured_grid_member(&self, start: usize) -> Option<Indexed> {
        let code = self.insns.get(start..)?;
        let hops = crate::nested::row::links(code)?;
        let [column, row, ax, dx, load, ..] = &code[hops..] else { return None };
        let [0x36, 0x8b, y @ ..] = column.raw.as_slice() else { return None };
        let (0, ImulSource::Outer(x), stride) = imul_immediate(row)? else { return None };
        let [0x36, 0x8a, cell @ ..] = load.raw.as_slice() else { return None };
        if !self.has_link() || y.first()? & 0x38 != 0x10 || cell.first()? & 0x38 != 0
            || ax.raw != [3, 0xf8] || dx.raw != [3, 0xfa]
            || stride <= 3 || (stride as u64).is_power_of_two()
        {
            return None;
        }
        let grid = self.byte_grid_view(hops, -disp(cell)?, stride)?;
        let row = self.cell_scalar(hops, x)?;
        let column = self.cell_scalar(hops, disp(y)?)?;
        Some(Indexed {
            text: format!("{}[{row}, {column}]", grid.expression), load: start + hops + 4,
            view: Some((grid.name, grid.declaration)), key: None,
        })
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

#[cfg(all(test, not(feature = "python")))]
#[test]
fn lookup_case_keeps_long_miss_and_defers_alias() {
    use crate::s1b::{RowVerdict, SpanCtx};

    // JE skips a 136-byte near miss. A short exit follows the first body.
    let mut bytes = vec![
        0x8a, 0x46, 0xfc, 0x30, 0xe4, 0x6b, 0xf8, 11, 0x8a, 0x85, 0, 1,
        0x3c, 1, 0x74, 3, 0xe9, 136, 0,
    ];
    bytes.extend([0x90; 134]);
    bytes.extend([0xeb, 8, 0x3c, 3, 0x75, 4, 0xfe, 6, 0, 2]);
    let mut ctx = SpanCtx {
        g_plus: true, body_end: bytes.len() as i64, linked_prefix_end: Some(512),
        ..Default::default()
    };
    ctx.frame_locals.insert(4, ("I".into(), "byte".into()));
    let code = crate::s6::disassemble_rs(&bytes, 0, &Default::default());
    let mut e = Engine::new(code, ctx, false);
    e.insns[3].reloc = true;
    assert_eq!(e.attempt_case_ranges(0), RowVerdict::Next);
    e.insns[3].reloc = false;
    e.ctx.frame_locals.get_mut(&4).unwrap().1 = "shortint".into();
    assert_eq!(e.attempt_case_ranges(0), RowVerdict::Next);
    assert!(e.ctx.index_views.is_empty());
    e.ctx.frame_locals.get_mut(&4).unwrap().1 = "byte".into();
    assert_eq!(e.attempt_case_ranges(0), RowVerdict::Commit(4));
    assert_eq!(e.found.cases[&0].2, "  case Lookup0100B11.A[I,0] of");
    assert!(e.ctx.index_views["Lookup0100B11"].contains("array[0..22,0..10]"));
    assert!(!e.consumed.contains(&7));
}

#[cfg(test)]
#[test]
fn captured_grid_range_needs_one_frame_and_one_miss() {
    let bytes = [
        0x8b, 0x7e, 4, 0x36, 0x8b, 0x55, 0x98, 0x36, 0x6b, 0x45, 0x9a, 10,
        3, 0xf8, 3, 0xfa, 0x36, 0x8a, 0x45, 0x9c,
        0x3c, 4, 0x72, 7, 0x3c, 6, 0x77, 3, 0xff, 0x46, 0xfa,
    ];
    let mut ctx = crate::s1b::SpanCtx {
        g_plus: true, spans: vec![0, 64], body_end: bytes.len() as i64,
        nested_owners: [(0, 64)].into(), ..Default::default()
    };
    ctx.slots.push(crate::model::ParamSlotMirror {
        offset: 4, size: 2, typename: "Word".into(), capacity: None,
        is_link: true, is_result: false, is_var: false,
    });
    ctx.outer_buffers.insert(0, crate::ancestor_arrays::byte_buffers(&[
        ("L100".into(), "array[0..99] of Byte".into(), 100),
        ("Pad2".into(), "array[0..3] of Byte".into(), 4),
    ]));
    let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
    e.insns[7].branch_target = Some(30);
    assert_eq!(e.commit_membership(0), None);
    e.insns[7].branch_target = Some(bytes.len() as i64);
    e.insns[1].raw[2] = 0x4d; // CX instead of DX
    assert_eq!(e.commit_membership(0), None);
    assert!(e.ctx.index_views.is_empty());
    e.insns[1].raw[2] = 0x55;
    assert_eq!(e.commit_membership(0), Some(10));
    assert_eq!(e.found.conds[&0].1,
        "  if OuterGrid100x10[Word((@Pad2[2])^), Word((@Pad2[0])^)] in [4..6] then");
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
