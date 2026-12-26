//! Packed views of an ancestor's frame for G+ doubly indexed accesses.
//! The caller establishes the lexical owner. A matching address alone
//! does not establish a static link or the expressions used as indices.

use std::collections::BTreeMap;
use indexmap::IndexMap;

use crate::frame_layout::LocalDeclarations;
use crate::s1b_help::{imul_immediate, ImulSource};
use crate::s6::MInsn;

// (row stride, cell stride, signed displacement) -> largest observed width.
type Key = (i64, i64, i64);

#[derive(Default)]
pub struct Evidence(BTreeMap<Key, i64>);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Arrays(BTreeMap<Key, (String, i64, i64)>);

/// Absolute aliases consume no space. Return the temporary area and the
/// base depth of each actual declaration in source order.
fn storage(locals: &[(String, String, i64)], sub_sp: i64) -> Option<(i64, Vec<(i64, usize)>)> {
    if !(1..=i64::from(i16::MAX) + 1).contains(&sub_sp) { return None }
    let mut depth = sub_sp;
    let mut anchors = Vec::new();
    for (index, (_, _, size)) in locals.iter().enumerate().rev() {
        if *size == 0 { continue }
        if *size < 0 || *size > depth { return None }
        anchors.push((depth, index));
        depth -= size;
    }
    anchors.reverse();
    Some((depth, anchors))
}

/// Infer the temporary area from scalar names when the full frame size
/// isn't available. Pads alone cannot establish the initial BP depth.
pub(crate) fn byte_buffers(locals: &[(String, String, i64)]) -> IndexMap<i64, (String, i64)> {
    let mut used = 0;
    let mut temps = None;
    for (name, ty, size) in locals {
        used += size;
        if matches!(ty.as_str(), "Word" | "Integer" | "Byte" | "ShortInt") {
            if let Some(depth) = name.strip_prefix('L').and_then(|n| n.parse::<i64>().ok()) {
                let offset = depth - used;
                if offset < 0 || temps.replace(offset).is_some_and(|prior| prior != offset) {
                    return IndexMap::new();
                }
            }
        }
    }
    let Some((_, anchors)) = temps.and_then(|n| storage(locals, n + used)) else {
        return IndexMap::new();
    };
    anchors.into_iter().filter_map(|(depth, index)| {
        let (name, ty, size) = &locals[index];
        (*ty == format!("array[0..{}] of Byte", size - 1)).then(|| (depth, (name.clone(), *size)))
    }).collect()
}

pub(crate) fn absolute_view(ty: &str, anchor: &str) -> String {
    format!("{ty} absolute {anchor}")
}

#[cfg(test)]
#[test]
fn aliases_preserve_buffer_depth_after_temporaries() {
    let mut locals = vec![
        ("Pad1".into(), "array[0..99] of Byte".into(), 100),
        ("L106".into(), "Word".into(), 2),
        ("View".into(), absolute_view("array[0..9,0..9] of Byte", "Pad1"), 0),
    ];
    assert_eq!(byte_buffers(&locals)[&104], ("Pad1".into(), 100));
    locals.push(("L110".into(), "Word".into(), 2));
    assert!(byte_buffers(&locals).is_empty());
}

// Walk backwards from the SS access. Do not search past arbitrary instructions
// for a convenient pair of multiplies: DX must survive the row computation.
fn address(code: &[MInsn], hops: usize) -> Option<(Key, i64)> {
    let (access, mut rest) = code.split_last()?;
    let (width, disp) = match access.raw.as_slice() {
        [0x36, op @ (0x88..=0x8b | 0xc6 | 0xc7), mode, tail @ ..] => {
            let width = i64::from(op & 1) + 1;
            let immediate = if *op >= 0xc6 {
                if mode & 0x38 != 0 { return None }
                width as usize
            } else { 0 };
            let disp = match (mode & 0xc7, tail.get(..tail.len().checked_sub(immediate)?)?) {
                (0x45, [d]) => i64::from(*d as i8),
                (0x85, [a, b]) => i64::from(i16::from_le_bytes([*a, *b])),
                _ => return None,
            };
            (width, disp)
        }
        _ => return None,
    };
    if disp >= 0 || hops == 0 { return None }
    let mut take = || {
        let (last, prefix) = rest.split_last()?;
        rest = prefix;
        Some(last)
    };
    if take()?.raw != [0x03, 0xfa] || take()?.raw != [0x03, 0xf8] { return None }
    for _ in 1..hops {
        if take()?.raw != [0x36, 0x8b, 0x7d, 4] { return None }
    }
    if take()?.raw != [0x8b, 0x7e, 4] { return None }
    let (0, source, row) = imul_immediate(take()?)? else { return None };
    match source {
        ImulSource::Register(0) => {
            if !matches!(take()?.raw.as_slice(), [0x98] | [0x30, 0xe4]) { return None }
            match take()?.raw.as_slice() {
                [0x8a, 0x46, _] | [0x8a, 0x86, _, _] => {}
                [0x36, 0x8a, 0x45, _] | [0x36, 0x8a, 0x85, _, _]
                    if take()?.raw == [0x8b, 0x7e, 4] => {}
                _ => return None,
            }
        }
        ImulSource::Frame(_) | ImulSource::Global(_) => {}
        _ => return None,
    }
    if take()?.raw != [0x8b, 0xd0] { return None }
    let (0, _, cell) = imul_immediate(take()?)? else { return None };
    let span = &code[rest.len()..];
    if cell < width || row < cell * 2 || span.iter().any(|i| i.reloc)
        || span.windows(2).any(|p| p[0].end() != p[1].addr)
    {
        return None;
    }
    Some(((row, cell, disp), width))
}

impl Evidence {
    /// Gather a G+ descendant's accesses at exactly `hops` static links.
    pub fn observe(&mut self, code: &[MInsn], hops: usize) {
        for end in 1..=code.len() {
            if let Some((key, width)) = address(&code[..end], hops) {
                let size = self.0.entry(key).or_default();
                *size = (*size).max(width);
            }
        }
    }

    /// Add aliases without moving or replacing any existing locals. The
    /// bounds describe complete rows that fit in the frame, not loop limits.
    pub fn declare(&self, locals: &mut LocalDeclarations, sub_sp: i64) -> Arrays {
        let mut arrays = Arrays::default();
        let Some((depth, anchors)) = storage(locals, sub_sp) else { return arrays };
        let mut entries = self.0.iter().peekable();
        while let Some((&(row, cell, base), &width)) = entries.next() {
            let mut fields = vec![(base, width)];
            while let Some(&(&(r, c, disp), &size)) = entries.peek() {
                if (r, c) != (row, cell) || disp - base >= cell { break }
                fields.push((disp, size));
                entries.next();
            }
            // TPC folds lower bounds into the signed displacement. For a
            // base beyond the frame, start at the first row inside it.
            let lo = ((-base - sub_sp).max(0) + row - 1) / row;
            let start = -base - lo * row;
            let rows = (start - depth) / row;
            if rows < 1 { continue }
            let Some(&(anchor, index)) = anchors.iter().find(|(d, _)| *d >= start)
                else { continue };
            let name = format!("Grid{anchor}R{row}C{cell}D{}", -base);
            if locals.iter().any(|(n, _, _)| n.eq_ignore_ascii_case(&name)) { continue }
            let mut text = String::from("packed record\n");
            pad(&mut text, anchor - start, "Prefix", 4);
            text.push_str(&format!("    Rows: array[{lo}..{}] of packed record\n", lo + rows - 1));
            text.push_str(&format!("      Cells: array[0..{}] of packed record\n", row / cell - 1));
            let mut cursor = 0;
            for &(disp, size) in &fields {
                let offset = disp - base;
                if offset < cursor || offset + size > cell {
                    cursor = cell + 1;
                    break;
                }
                pad(&mut text, offset - cursor, &format!("Gap{cursor}"), 8);
                let ty = if size == 1 { "Byte" } else { "Word" };
                text.push_str(&format!("        F{offset}: {ty};\n"));
                cursor = offset + size;
            }
            if cursor > cell { continue }
            pad(&mut text, cell - cursor, "Tail", 8);
            text.push_str("      end;\n");
            pad(&mut text, row % cell, "Extra", 6);
            text.push_str("    end;\n  end");
            for (disp, size) in fields {
                arrays.0.insert((row, cell, disp), (name.clone(), disp - base, size));
            }
            locals.push((name, absolute_view(&text, &locals[index].0), 0));
        }
        arrays
    }
}

fn pad(text: &mut String, size: i64, field: &str, indent: usize) {
    if size > 0 {
        text.push_str(&format!("{:indent$}{field}: array[0..{}] of Byte;\n", "", size - 1));
    }
}

impl Arrays {
    pub(crate) fn alias(&self, disp: i64, row: i64, cell: i64) -> Option<&str> {
        self.0.get(&(row, cell, disp)).map(|entry| entry.0.as_str())
    }

    pub(crate) fn has_alias(&self, alias: &str) -> bool {
        self.0.values().any(|(name, _, _)| name.eq_ignore_ascii_case(alias))
    }

    /// Render only the exact displacement and strides observed for this owner.
    pub fn element(&self, disp: i64, row_stride: i64, item_stride: i64, width: i64,
        row: &str, item: &str) -> Option<String>
    {
        let (name, offset, size) = self.0.get(&(row_stride, item_stride, disp))?;
        let expr = format!("{name}.Rows[{row}].Cells[{item}].F{offset}");
        match (width, *size) {
            (1, 2) => Some(format!("Byte({expr})")),
            _ if width == *size => Some(expr),
            _ => None,
        }
    }
}
