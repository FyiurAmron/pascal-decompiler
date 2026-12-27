//! A captured Byte matrix indexed by captured sums or local bytes.
use crate::ancestor_arrays::{absolute_view, byte_buffers, field_access, Arrays};
use crate::frame_layout::LocalDeclarations;
use crate::index_expr::{parse, Expr, LiveDi, Source, Widen};
use crate::s1b::Engine;
use crate::s1b_help::{imul_immediate, index_operand, ImulSource};
use crate::s6::MInsn;
use std::collections::BTreeSet;

const LINK: [u8; 3] = [0x8b, 0x7e, 4];

fn sum(expr: &Expr) -> bool {
    let byte = |e: &Expr| matches!(e, Expr::Leaf(Source::Outer(1, d), Widen::Unsigned) if *d < 0);
    matches!(expr, Expr::Add(a, b) if byte(a) && byte(b))
}

fn address(code: &[MInsn]) -> Option<((i64, i64), Expr, Expr)> {
    let [save, ..] = code.get(6..)? else { return None };
    if save.raw != [0x8b, 0xc8] || code.get(14)?.raw != [3, 0xf8] || code.get(15)?.raw != [3, 0xf9] {
        return None;
    }
    let col = parse(&code[..6], LiveDi::Outer(1))?;
    let row = parse(&code[7..14], LiveDi::Outer(1))?;
    let Expr::Scale(inner, pitch) = row.expr else { return None };
    if col.reg != 0 || col.end != 6 || row.reg != 0 || row.end != 7 || pitch < 2
        || (pitch as u64).is_power_of_two() || !sum(&inner) || !sum(&col.expr) { return None; }
    let store = code.get(16)?;
    let (disp, 1) = field_access(store)? else { return None };
    if (store.raw[2] & 0xc0 == 0x40) != i8::try_from(disp).is_ok() { return None; }
    Some(((-disp, pitch), *inner, col.expr))
}

// With CL holding the value, TPC saves the zero-extended column in DX
// and fetches the static link only after scaling the row in AX.
fn local_store(code: &[MInsn]) -> Option<((i64, i64), [i64; 3])> {
    let [value, col, widen, save, row, extend, mul, link, ax, dx, store] = code.get(..11)?
        else { return None };
    if widen.raw != [0x30, 0xe4] || save.raw != [0x8b, 0xd0] || extend.raw != widen.raw
        || link.raw != LINK || ax.raw != [3, 0xf8] || dx.raw != [3, 0xfa]
        || !matches!(store.raw.as_slice(), [0x36, 0x88, 0x4d | 0x8d, ..])
    { return None; }
    let (0, ImulSource::Register(0), pitch) = imul_immediate(mul)? else { return None };
    let (disp, 1) = field_access(store)? else { return None };
    if pitch < 3 || (pitch as u64).is_power_of_two()
        || (store.raw[2] == 0x4d) != i8::try_from(disp).is_ok()
    { return None; }
    let load = |i: &MInsn, reg: u8| {
        let [0x8a, operand @ ..] = i.raw.as_slice() else { return None };
        let (r, ImulSource::Frame(d)) = index_operand(None, operand)? else { return None };
        (!i.reloc && r == reg && d < 0).then_some(-d)
    };
    Some(((-disp, pitch), [load(row, 0)?, load(col, 0)?, load(value, 1)?]))
}

pub(super) fn shape(code: &[MInsn]) -> Option<(i64, i64)> {
    if code.first()?.raw.first() == Some(&0x8a) { return Some(local_store(code)?.0); }
    if code.first()?.raw != LINK { return None; }
    let start = if matches!(code.get(1)?.raw.as_slice(), [0x36, 0x8a, 0x5d | 0x9d, ..]) { 2 } else { 1 };
    Some(address(&code[start..])?.0)
}

// A Word field supplies the row. IMUL uses the previous indexed DI;
// the destination then reloads its own static link.
pub(super) fn cell_shape(code: &[MInsn], hops: usize) -> Option<(i64, i64)> {
    let [mul, link, rest @ .., ax, cx, store] = code else { return None };
    if link.raw != LINK || rest.len() + 1 != hops || rest.iter().any(|i| i.raw != [0x36, 0x8b, 0x7d, 4])
        || ax.raw != [3, 0xf8] || cx.raw != [3, 0xf9]
        || !matches!(store.raw.as_slice(), [0x36, 0xc6 | 0x8a, 0x45 | 0x85, ..]) { return None; }
    let (0, ImulSource::Outer(_), pitch) = imul_immediate(mul)? else { return None };
    let (disp, 1) = field_access(store)? else { return None };
    (pitch > 2 && !(pitch as u64).is_power_of_two()).then_some((-disp, pitch))
}

#[cfg(test)]
#[test]
fn local_matrix_store_preserves_cl_and_indexes_row_first() {
    let bytes = [
        0x8a, 0x4e, 0xfd, 0x8a, 0x46, 0xfe, 0x30, 0xe4, 0x8b, 0xd0,
        0x8a, 0x46, 0xff, 0x30, 0xe4, 0x6b, 0xc0, 15, 0x8b, 0x7e, 4,
        3, 0xf8, 3, 0xfa, 0x36, 0x88, 0x8d, 0xa8, 0xfd,
    ];
    for case in 0..5 {
        let mut e = super::index_store::tests::engine(&bytes, false, 600);
        assert_eq!(shape(&e.insns), Some((600, 15)));
        e.ctx.frame_locals.insert(3, ("Value".into(), "byte".into()));
        e.ctx.unit_arrays.entry(128).or_default().2.insert((600, 15), "Grid".into());
        match case {
            0 => e.insns[3].raw[1] = 0xc8, // CX would overwrite CL
            1 => e.insns[6].raw[2] = 16,
            2 => e.ctx.frame_locals.get_mut(&1).unwrap().1 = "shortint".into(),
            3 => { e.label_addrs.insert(e.insns[7].addr); }
            _ => {
                assert_eq!(e.unit_array_copy(0), Some(11));
                assert_eq!(e.found.flats[&4].1, ["  Grid[I, J] := Value;"]);
                assert!(e.found.array_refs.contains(&(128, "Grid".into())));
                continue;
            }
        }
        assert_eq!(e.unit_matrix_store(0), None);
        assert!(e.found.array_refs.is_empty() && e.consumed.is_empty());
    }
}

#[cfg(test)]
#[test]
fn word_fields_index_a_matrix_inside_a_larger_pad() {
    let bytes = [0x36, 0x6b, 0x85, 0x30, 0xdb, 50, 0x8b, 0x7e, 4,
        0x36, 0x8b, 0x7d, 4, 3, 0xf8, 3, 0xf9, 0x36, 0xc6, 0x85, 0xaa, 0xef, 18];
    let code = crate::s6::disassemble_rs(&bytes, 0, &Default::default());
    assert_eq!(cell_shape(&code, 1), None);
    let dims = cell_shape(&code, 2).unwrap();
    assert_eq!(dims, (4182, 50));
    let mut load = bytes[..bytes.len() - 1].to_vec();
    let opcode = load.len() - 4;
    load[opcode] = 0x8a;
    let mut read = crate::s6::disassemble_rs(&load, 0, &Default::default());
    assert_eq!(cell_shape(&read, 2), Some(dims));
    read.last_mut().unwrap().raw[2] = 0x8d; // CL cannot supply an AL dispatch
    assert_eq!(cell_shape(&read, 2), None);
    let mut wrong = code.clone();
    wrong[4].raw[1] = 0xfa;
    assert_eq!(cell_shape(&wrong, 2), None);
}

#[cfg(test)]
#[test]
fn sum_indices_require_an_exact_buffer_and_intact_column() {
    let segment = &include_bytes!("../../../corpus/DIGIWARR.EXE")[0x14f0 + 0xc6b0..];
    let mut code = crate::s6::disassemble_rs(&segment[0x737f..0x73b7], 0x737f, &Default::default());
    assert_eq!(shape(&code), Some((4172, 50)));
    let mut arrays = Arrays::default();
    for size in [2499, 2500] {
        let mut locals = vec![("Pad1".into(), format!("array[0..{}] of Byte", size - 1), size),
            ("L4173".into(), "Byte".into(), 1)];
        declare(&mut arrays, &mut locals, &[(4172, 50)].into());
        assert_eq!(arrays.2.contains_key(&(4172, 50)), size == 2500);
    }
    code[7].raw[1] = 0xd0;
    assert_eq!(shape(&code), None);
}

pub(super) fn declare(arrays: &mut Arrays, locals: &mut LocalDeclarations, keys: &BTreeSet<(i64, i64)>) {
    let buffers = byte_buffers(locals);
    for &(depth, pitch) in keys {
        let Some((anchor, size)) = buffers.get(&depth) else { continue };
        if *size > depth || size % pitch != 0 || size / pitch < 2 { continue; }
        let name = format!("Cells{depth}C{pitch}");
        if locals.iter().any(|(id, _, _)| id.eq_ignore_ascii_case(&name)) { continue; }
        let ty = format!("array[0..{},0..{}] of Byte", size / pitch - 1, pitch - 1);
        locals.push((name.clone(), absolute_view(&ty, anchor), 0));
        arrays.2.insert((depth, pitch), name);
    }
}

pub(crate) struct CellMatrix {
    pub stop: i64,
    pub text: String,
    pub view: (String, String),
    pub keys: [(i64, String); 2],
}

impl Engine {
    // Keep both index aliases and the matrix view pending until the entire
    // dispatch has passed the same control-flow checks as other byte grids.
    pub(crate) fn cell_matrix(&self, pos: i64, opcode: u8) -> Option<CellMatrix> {
        if self.ctx.unit_arrays.is_empty() { return None; }
        if self.insns.get(pos as usize)?.raw.first() != Some(&0x8a) { return None; }
        let (at, col, col_key) = self.cell_destination(pos, 2)?;
        if !matches!(self.insns[at as usize - 1].raw.as_slice(), [0x36, 0x8b, 0x4d | 0x8d, ..]) {
            return None;
        }
        let (next, row, row_key) = self.cell_destination(at, 2)?;
        let hops = super::super::row::links(&self.insns[next as usize..])?;
        let stop = next + hops as i64 + 3;
        let tail = self.insns.get(next as usize - 1..stop as usize)?;
        if tail.last()?.raw.get(1) != Some(&opcode) { return None; }
        let dims = cell_shape(tail, hops)?;
        let grid = self.byte_grid_view(hops, dims.0, dims.1)?;
        self.far_span(pos, stop)?;
        let start = self.insns[pos as usize].addr;
        let end = tail.last()?.end();
        if self.take(pos, end - start)? != stop { return None; }
        Some(CellMatrix {
            stop, text: format!("{}[{row},\n    {col}]", grid.expression),
            view: (grid.name, grid.declaration), keys: [col_key, row_key],
        })
    }

    pub(super) fn cell_matrix_store(&mut self, pos: i64) -> Option<i64> {
        let cell = self.cell_matrix(pos, 0xc6)?;
        let stop = cell.stop;
        let start = self.insns[pos as usize].addr;
        let store = &self.insns[stop as usize - 1];
        let end = store.end();
        let value = store.raw.last()?;
        let lines: Vec<_> = format!("  {} := {value};", cell.text).lines().map(str::to_owned).collect();
        if lines.iter().any(|line| line.len() > crate::s1b::STATEMENT_CAP) { return None; }
        self.ctx.index_views.insert(cell.view.0, cell.view.1);
        self.found.array_refs.extend(cell.keys);
        self.found.flats.insert(start, (end, lines));
        self.consumed.extend(pos..stop);
        Some(stop)
    }

    pub(crate) fn captured_selector(&self, pos: usize) -> Option<String> {
        let code = self.insns.get(pos..)?;
        if !self.ctx.g_plus || !self.has_link() || code.first()?.raw != LINK
            || !matches!(code.get(1)?.raw.as_slice(), [0x36, 0x8a, 0x45 | 0x85, ..])
            || !matches!(code.get(2)?.raw.as_slice(), [0x3c, _]) { return None; }
        let (disp, 1) = field_access(&code[1])? else { return None };
        if (code[1].raw[2] == 0x45) != i8::try_from(disp).is_ok() { return None; }
        self.far_span(pos as i64, pos as i64 + 2)?;
        let (name, kind) = self.outer_local(disp)?;
        (kind == "byte").then_some(name)
    }

    pub(crate) fn unit_matrix_key(&self, hops: usize, dims: (i64, i64)) -> Option<(i64, String)> {
        let owner = super::ancestor(&self.ctx.nested_owners, self.own_start()?, hops)?;
        let alias = self.ctx.unit_arrays.get(&owner)?.2.get(&dims)?;
        self.unit_array_key(hops, alias)
    }

    pub(crate) fn matrix_element(&self, code: &[MInsn]) -> Option<(String, (i64, String))> {
        let (dims, row, col) = address(code)?;
        let key = self.unit_matrix_key(1, dims)?;
        let alias = &key.1;
        Some((format!("{alias}[{}, {}]", self.render_index_expr(&row)?, self.render_index_expr(&col)?), key))
    }

    pub(crate) fn matrix_selector(&self, pos: usize) -> Option<(String, (i64, String))> {
        let code = self.insns.get(pos..)?;
        if !self.ctx.g_plus || !self.has_link() || code.first()?.raw != LINK
            || !matches!(code.get(17)?.raw.as_slice(), [0x36, 0x8a, 0x45 | 0x85, ..]) { return None; }
        self.far_span(pos as i64, pos as i64 + 18)?;
        self.matrix_element(&code[1..])
    }

    pub(super) fn unit_matrix_store(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        if code.first()?.raw.first() == Some(&0x8a) {
            let (dims, [row, col, value]) = local_store(code)?;
            let key = self.unit_matrix_key(1, dims)?;
            let byte = |depth| {
                let (name, kind) = self.ctx.frame_locals.get(&depth)?;
                (kind == "byte").then_some(name)
            };
            let target = format!("{}[{}, {}]", key.1, byte(row)?, byte(col)?);
            let src = byte(value)?.clone();
            return self.commit_cell_store(pos, pos + 11, &target, key, &src);
        }
        let (start, value) = if code.first()?.raw != LINK {
            // Only the first arm falls through with the selector's DI.
            let selector = pos.checked_sub(4)?;
            let header = self.insns.get(selector as usize)?.addr;
            let case = self.found.cases.get(&header)?;
            if case.3.first()?.1 != code.first()?.addr || self.jumpers.contains_key(&code[0].addr)
                || self.captured_selector(selector as usize).is_none() { return None; }
            (0, None)
        } else { match code.get(1)?.raw.as_slice() {
            [0x36, 0x8a, 0x5d | 0x9d, ..] => {
                let (d, 1) = field_access(&code[1])? else { return None };
                if (code[1].raw[2] == 0x5d) != i8::try_from(d).is_ok() { return None; }
                let (name, kind) = self.outer_local(d)?;
                if kind != "byte" { return None; }
                (2, Some(name))
            }
            _ => (1, None),
        }};
        let (target, key) = self.matrix_element(&code[start..])?;
        let src = match (code[start + 16].raw.as_slice(), value) {
            ([0x36, 0xc6, .., n], None) => n.to_string(),
            ([0x36, 0x88, 0x5d | 0x9d, ..], Some(name)) => name,
            _ => return None,
        };
        self.commit_cell_store(pos, pos + start as i64 + 17, &target, key, &src)
    }
}
