//! Packed views of an ancestor's frame for G+ indexed accesses.
//! The caller establishes the lexical owner. A matching address alone
//! does not establish a static link or the expressions used as indices.

use std::collections::BTreeMap;
use indexmap::IndexMap;

use crate::frame_layout::LocalDeclarations;
use crate::s1b_help::{imul_immediate, ImulSource};
use crate::s6::MInsn;

// (row stride, cell stride, signed displacement). Zero cell stride
// denotes a field in the row itself, independent of any nested cells.
type Key = (i64, i64, i64);

#[derive(Default)]
pub struct Evidence(BTreeMap<Key, i64>);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Arrays(
    BTreeMap<Key, (String, i64, i64)>,
    // One-based three-byte rows, keyed by the depth of the first real row.
    pub(crate) BTreeMap<i64, String>,
    // Zero-based Byte matrices keyed by buffer depth and row pitch.
    pub(crate) BTreeMap<(i64, i64), String>,
    // One-based short strings keyed by buffer depth and string size.
    pub(crate) BTreeMap<(i64, i64), String>,
    // One-based records keyed by depth, stride and leading string capacity.
    // Keep the declared alias separate from an optional field selector.
    pub(crate) BTreeMap<(i64, i64, i64), (String, &'static str)>,
    // Byte extents of declared short-string arrays, for constant subscripts.
    pub(crate) BTreeMap<i64, i64>,
);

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
        // A named byte array also records its decimal depth. A parent
        // frame containing only buffers, pointers and files may lack scalars.
        if matches!(ty.as_str(), "Word" | "Integer" | "Byte" | "ShortInt")
            || *size > 1 && ty == &format!("array[0..{}] of Byte", size - 1)
        {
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

pub(crate) fn field_access(access: &MInsn) -> Option<(i64, i64)> {
    let &[0x36, op, mode, ref tail @ ..] = access.raw.as_slice() else { return None };
    let width = i64::from(op & 1) + 1;
    let immediate = match op {
        0x88..=0x8b | 0x38..=0x3b => 0,
        0xc6 | 0xc7 if mode & 0x38 == 0 => width as usize,
        0x80 | 0x81 | 0x83 if mode & 0x38 == 0x38 => if op == 0x81 { 2 } else { 1 },
        0xfe | 0xff if mode & 0x38 == 0 => 0,
        _ => return None,
    };
    let disp = match (mode & 0xc7, tail.get(..tail.len().checked_sub(immediate)?)?) {
        (0x45, [d]) => i64::from(*d as i8),
        (0x85, [a, b]) => i64::from(i16::from_le_bytes([*a, *b])),
        _ => return None,
    };
    (disp < 0 && !access.reloc).then_some((disp, width))
}

// A byte parameter indexes the immediately enclosing frame. When the
// parameter itself is captured, TPC reloads DI before walking both links.
pub(crate) fn byte_store(code: &[MInsn], hops: usize) -> Option<(i64, i64, u8)> {
    let (param, tail) = match (hops, code) {
        (1, [load, tail @ ..]) => {
            let [0x8a, 0x46, d] = load.raw.as_slice() else { return None };
            (*d, tail)
        }
        (2, [link, load, tail @ ..]) if link.raw == [0x8b, 0x7e, 4] => {
            let [0x36, 0x8a, 0x45, d] = load.raw.as_slice() else { return None };
            (*d, tail)
        }
        _ => return None,
    };
    let [extend, link, middle @ .., add, store] = tail else { return None };
    if !(6..=127).contains(&param) || param % 2 != 0 || extend.raw != [0x30, 0xe4]
        || link.raw != [0x8b, 0x7e, 4] || middle.len() != hops - 1
        || middle.iter().any(|i| i.raw != [0x36, 0x8b, 0x7d, 4]) || add.raw != [3, 0xf8]
    {
        return None;
    }
    let [0x36, 0xc6, mode, .., value] = store.raw.as_slice() else { return None };
    let (disp, 1) = field_access(store)? else { return None };
    if (*mode == 0x45) != i8::try_from(disp).is_ok() { return None }
    Some((i64::from(param), disp, *value))
}

// Walk backwards from the SS access. Do not search past arbitrary instructions
// for a convenient pair of multiplies: DX must survive the row computation.
fn address(code: &[MInsn], hops: usize) -> Option<(Key, i64)> {
    let (access, mut rest) = code.split_last()?;
    let (disp, width) = field_access(access)?;
    if hops == 0 { return None }
    if access.raw[1] == 0xc6 && hops <= 2 {
        let span = &code[code.len().saturating_sub(3 + 2 * hops)..];
        if byte_store(span, hops).is_some() && !span.iter().any(|i| i.reloc)
            && span.windows(2).all(|p| p[0].end() == p[1].addr)
        {
            return Some(((1, 0, disp), 1));
        }
    }
    // The high half of a CX:BX store reuses the already indexed DI.
    let high = matches!(access.raw.as_slice(), [0x36, 0x89, 0x5d | 0x9d, ..])
        && rest.last().is_some_and(|low| {
            matches!(low.raw.as_slice(), [0x36, 0x89, 0x4d | 0x8d, ..])
                && field_access(low) == Some((disp - 2, 2))
        });
    if high {
        rest = &rest[..rest.len() - 1];
    }
    let mut take = || {
        let (last, prefix) = rest.split_last()?;
        rest = prefix;
        Some(last)
    };
    let mut last = take()?;
    let cells = last.raw == [0x03, 0xfa];
    if cells {
        // A byte used only as a guard can be the sole evidence of a
        // field. field_access already requires CMP (/7) for opcode 80.
        if high || !matches!(access.raw[1], 0x80 | 0x88..=0x8b | 0xc6 | 0xc7) { return None }
        last = take()?;
    }
    if last.raw != [0x03, 0xf8] { return None }
    // Either TPC loads the destination link after IMUL, or DI still
    // holds the frame from which TPC just loaded the index.
    let before_add = take()?;
    let retained = !cells && matches!(before_add.raw.first(), Some(0x69 | 0x6b));
    let scale = if retained {
        before_add
    } else {
        let mut link = before_add;
        for _ in 1..hops {
            if link.raw != [0x36, 0x8b, 0x7d, 4] { return None }
            link = take()?;
        }
        if link.raw != [0x8b, 0x7e, 4] { return None }
        take()?
    };
    let (0, source, row) = imul_immediate(scale)? else { return None };
    match source {
        ImulSource::Register(0) => {
            if !matches!(take()?.raw.as_slice(), [0x98] | [0x30, 0xe4]) { return None }
            match take()?.raw.as_slice() {
                [0x8a, 0x46, _] | [0x8a, 0x86, _, _] if !retained => {}
                [0x36, 0x8a, 0x45, _] | [0x36, 0x8a, 0x85, _, _] => {
                    if retained {
                        for _ in 1..hops {
                            if take()?.raw != [0x36, 0x8b, 0x7d, 4] { return None }
                        }
                    }
                    if take()?.raw != [0x8b, 0x7e, 4] { return None }
                }
                _ => return None,
            }
        }
        ImulSource::Frame(_) | ImulSource::Global(_) if !retained => {}
        _ => return None,
    }
    let cell = if cells {
        if take()?.raw != [0x8b, 0xd0] { return None }
        let (0, source, cell) = imul_immediate(take()?)? else { return None };
        // This backward scan does not establish an incoming ES:DI.
        if matches!(source, ImulSource::Es(_)) { return None }
        if cell < width || row < cell * 2 { return None }
        cell
    } else {
        if row <= width || (row as u64).is_power_of_two() { return None }
        0
    };
    let span = &code[rest.len()..];
    if span.iter().any(|i| i.reloc)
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
                let size = self.0.entry(key).or_insert(width);
                // A header field must have a consistent width. Keep a
                // conflict marker even if later accesses agree again.
                *size = if key.1 == 0 && *size != width { 0 } else { (*size).max(width) };
            }
        }
    }

    /// Add aliases without moving or replacing any existing locals. The
    /// bounds describe complete rows that fit in the frame, not loop limits.
    pub fn declare(&self, locals: &mut LocalDeclarations, sub_sp: i64) -> Arrays {
        // A Word and a store to its high byte need separate absolute
        // views: Hi(word) is not assignable in TPC. Keep conflicting
        // Word pairs together so the usual overlap check rejects them.
        let high = |&(row, cell, disp): &Key, width: i64| {
            cell > 0 && width == 1 && self.0.get(&(row, cell, disp - 1)) == Some(&2)
        };
        if self.0.iter().any(|(key, &width)| high(key, width)) {
            let (bytes, rest) = self.0.iter().map(|(&key, &width)| (key, width))
                .partition::<BTreeMap<_, _>, _>(|(key, width)| high(key, *width));
            let mut arrays = Evidence(rest).declare(locals, sub_sp);
            arrays.0.extend(Evidence(bytes).declare(locals, sub_sp).0);
            return arrays;
        }
        let mut arrays = Arrays::default();
        let Some((depth, anchors)) = storage(locals, sub_sp) else { return arrays };
        let mut entries = self.0.iter().peekable();
        while let Some((&(row, cell, base), &width)) = entries.next() {
            let extent = if cell == 0 { row } else { cell };
            let mut fields = vec![(base, width)];
            while let Some(&(&(r, c, disp), &size)) = entries.peek() {
                if (r, c) != (row, cell) || disp - base >= extent { break }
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
            if row == 1 {
                // The byte index cannot reach beyond 255. Keep the folded
                // lower bound when the displacement lies outside the frame.
                let hi = (lo + rows - 1).min(255);
                let name = format!("OuterBytes{}", -base);
                if lo > hi || anchor != start || locals.iter().any(|(n, _, _)| n.eq_ignore_ascii_case(&name)) {
                    continue;
                }
                let ty = format!("array[{lo}..{hi}] of Byte");
                arrays.0.insert((row, 0, base), (name.clone(), 0, 1));
                locals.push((name, absolute_view(&ty, &locals[index].0), 0));
                continue;
            }
            let name = format!("Grid{anchor}R{row}C{cell}D{}", -base);
            if locals.iter().any(|(n, _, _)| n.eq_ignore_ascii_case(&name)) { continue }
            let mut text = String::from("packed record\n");
            pad(&mut text, anchor - start, "Prefix", 4);
            text.push_str(&format!("    Rows: array[{lo}..{}] of packed record\n", lo + rows - 1));
            if cell != 0 {
                text.push_str(&format!("      Cells: array[0..{}] of packed record\n", row / cell - 1));
            }
            let indent = if cell == 0 { 6 } else { 8 };
            let mut cursor = 0;
            for &(disp, size) in &fields {
                let offset = disp - base;
                if size == 0 || offset < cursor || offset + size > extent {
                    cursor = extent + 1;
                    break;
                }
                pad(&mut text, offset - cursor, &format!("Gap{cursor}"), indent);
                let ty = if size == 1 { "Byte" } else { "Word" };
                text.push_str(&format!("{:indent$}F{offset}: {ty};\n", ""));
                cursor = offset + size;
            }
            if cursor > extent { continue }
            pad(&mut text, extent - cursor, "Tail", indent);
            if cell != 0 {
                text.push_str("      end;\n");
                pad(&mut text, row % cell, "Extra", 6);
            }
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
    /// One scaled row and a fixed field. The displacement includes TPC's
    /// lower-bound bias, just as it does for a two-index element.
    pub fn row_field(&self, disp: i64, row_stride: i64, width: i64, row: &str) -> Option<String> {
        let (name, offset, size) = self.0.get(&(row_stride, 0, disp))?;
        if row_stride == 1 { return (*size == width).then(|| format!("{name}[{row}]")) }
        (*size == width).then(|| format!("{name}.Rows[{row}].F{offset}"))
    }

    pub(crate) fn alias(&self, disp: i64, row: i64, cell: i64) -> Option<&str> {
        self.0.get(&(row, cell, disp)).map(|entry| entry.0.as_str())
    }

    pub(crate) fn has_alias(&self, alias: &str) -> bool {
        self.0.values().any(|(name, _, _)| name.eq_ignore_ascii_case(alias))
            || self.1.values().any(|name| name.eq_ignore_ascii_case(alias))
            || self.2.values().any(|name| name.eq_ignore_ascii_case(alias))
            || self.3.values().any(|name| name.eq_ignore_ascii_case(alias))
            || self.4.values().any(|(name, _)| name.eq_ignore_ascii_case(alias))
    }

    /// Render only the exact displacement and strides observed for this owner.
    pub fn element(&self, disp: i64, row_stride: i64, item_stride: i64, width: i64,
        row: &str, item: &str) -> Option<String>
    {
        if item_stride == 0 { return None }
        let (name, offset, size) = self.0.get(&(row_stride, item_stride, disp))?;
        let expr = format!("{name}.Rows[{row}].Cells[{item}].F{offset}");
        match (width, *size) {
            (1, 2) => Some(format!("Byte({expr})")),
            _ if width == *size => Some(expr),
            _ => None,
        }
    }
}
