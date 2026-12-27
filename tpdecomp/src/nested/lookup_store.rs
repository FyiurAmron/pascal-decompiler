//! A signed far or local byte selects a DS word or its low byte. In the matrix
//! form, the unsigned owner parameter supplies the row. A high byte
//! may be adjusted by a signed local before staging the result in CL.

use crate::index_expr::{parse, Expr, LiveDi, Source, Widen};
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::shift_immediate;

// Keep the folded displacement invariant:
//     anchor + leading bytes - first row * pitch = encoded displacement.
// The leading field keeps the same `.A` access when the linker replaces
// a provisional filler with the initialized prefix at another DS offset.
fn folded_view(disp: i64, columns: i64, start: i64, size: i64, anchor: &str) -> Option<String> {
    if !(1..=128).contains(&columns) || !(columns as u64).is_power_of_two()
        || !(0..65536).contains(&start) || !(1..=65520).contains(&size) || start + size > 65536
    {
        return None;
    }
    let pitch = 2 * columns;
    let low = if disp > start { 0 } else { (start - disp) / pitch + 1 };
    let pad = disp + low * pitch - start;
    let high = (low + (size - pad) / pitch - 1).min(if columns == 1 { 127 } else { 255 });
    if high < low || pad + pitch > size { return None }
    let inner = if columns == 1 { String::new() } else { format!(",0..{}", columns - 1) };
    Some(format!("packed record P: array[1..{pad}] of Byte; A: array[{low}..{high}{inner}] of Word end absolute {anchor}"))
}

/// Rebind only exact declarations emitted against a removed filler.
pub(crate) fn rebase_lookups(text: &mut String, start: i64, size: i64, prefix_end: i64) -> Option<()> {
    let anchor = format!("F{start:04X}");
    let suffix = format!(" absolute {anchor};");
    let mut changes = Vec::new();
    for line in text.lines().map(str::trim_start).filter(|s| s.ends_with(&suffix)) {
        // A flat signed Word array has no padding field. Moving its
        // anchor by an even byte count changes only the lower bound.
        if let Some((hex, bounds)) = line.strip_prefix('W').and_then(|s| s.split_once(": array[")) {
            if hex.len() != 4 || !bounds.ends_with(&format!("] of Word{suffix}")) { continue; }
            let base = i64::from(u16::from_str_radix(hex, 16).ok()?);
            let low = (start - base) / 2;
            let high = (low + size / 2 - 1).min(127);
            if low * 2 != start - base || low > 0 || low < -128 || high < 0
                || line != format!("W{base:04X}: array[{low}..{high}] of Word{suffix}")
            {
                continue;
            }
            let new_low = (2 - base) / 2;
            if 2 - new_low * 2 != base || base + 2 * (high + 1) > prefix_end { return None; }
            changes.push((line.to_owned(), format!(
                "W{base:04X}: array[{new_low}..{high}] of Word absolute LinkedDataPrefix;"
            )));
            continue;
        }
        if !line.starts_with("Lookup") { continue; }
        let (name, decl) = line.strip_suffix(';')?.split_once(": ")?;
        let key = name.strip_prefix("Lookup")?;
        let base = u16::from_str_radix(key.get(..4)?, 16).ok()?;
        let suffix = key.get(4..)?;
        let make = |at, len, name: &str| {
            if let Some(stride) = suffix.strip_prefix('B') {
                crate::ds_index_view::byte_view(i64::from(base), stride.parse().ok()?, at, len, name)
            } else if let Some(stride) = suffix.strip_prefix('S') {
                crate::ds_index_view::string_search::view(i64::from(base), stride.parse().ok()?, at, len, name)
            } else {
                folded_view(i64::from(base as i16), suffix.strip_prefix('C')?.parse().ok()?, at, len, name)
            }
        };
        if decl != make(start, size, &anchor)? { return None }
        let view = make(2, prefix_end - 2, "LinkedDataPrefix")?;
        if view.len() + name.len() + 5 > STATEMENT_CAP { return None }
        changes.push((line.to_owned(), format!("{name}: {view};")));
    }
    for (old, new) in changes {
        *text = text.replace(&old, &new);
    }
    Some(())
}

impl Engine {
    pub(crate) fn lookup_view(&self, base: u16, columns: i64, index: &str) -> Option<(String, String, String)> {
        if let Some(view) = self.ds_index_view(i64::from(base), 2, columns, index, "Word", columns == 1) {
            return Some(view);
        }
        // A nonzero lower bound can put the encoded displacement below
        // the first data declaration. Never bypass an existing DS view
        // conflict by selecting another storage cell.
        let disp = i64::from(base as i16);
        let (&start, &size) = self.ctx.program_gaps.iter().min_by_key(|(start, _)| **start)?;
        if self.ctx.main_body || disp >= start || size <= 2
            || self.ctx.arrays.iter().any(|(&at, (_, n))| (at..at + n).contains(&i64::from(base)))
            || self.ctx.program_gaps.iter().any(|(&at, &n)| (at..at + n).contains(&i64::from(base)))
            || self.ctx.arrays.keys().chain(self.ctx.variables.keys()).any(|&a| a < start)
        {
            return None;
        }
        let anchor = format!("F{start:04X}");
        let name = format!("Lookup{base:04X}C{columns}");
        let decl = folded_view(disp, columns, start, size, &anchor)?;
        if decl.len() + name.len() + 5 > STATEMENT_CAP
            || self.ctx.index_views.iter().any(|(n, v)| n.eq_ignore_ascii_case(&name) && (n != &name || v != &decl))
            || self.ctx.arrays.values().any(|(n, _)| n.eq_ignore_ascii_case(&name))
            || self.ctx.frame_locals.values().chain(self.ctx.outer_frames.values().flat_map(|f| f.values()))
                .chain(self.ctx.variables.values()).any(|(n, _)| n.eq_ignore_ascii_case(&name)
                    || n.eq_ignore_ascii_case(&anchor))
        {
            return None;
        }
        Some((format!("{name}.A[{index}]"), name, decl))
    }

    pub(super) fn lookup_selector(&self, pos: i64) -> Option<(i64, i64, String)> {
        if !self.ctx.g_plus || self.insns.get(pos as usize)?.raw != [0x8b, 0x7e, 4] {
            return None;
        }
        let base = self.far_base(pos)?;
        let field = self.far_leaf_at(&base, base.end)?;
        if field.index.is_some() || field.width != 1 || field.reg != 0 || field.disp < 0 {
            return None;
        }
        let addr = if base.is_var { "@" } else { "" };
        let column = format!("ShortInt(PChar({addr}{})[{}])", base.name, field.disp);
        let code = self.insns.get(field.end as usize..)?;
        if code.first()?.raw != [0x98] { return None }
        if code.get(1)?.raw == [0x8b, 0xf8] {
            if code.get(2)?.raw != [0xd1, 0xe7] { return None }
            Some((field.end + 3, 1, column))
        } else {
            self.lookup_matrix_column(field.end, column)
        }
    }

    fn lookup_matrix_column(&self, widen: i64, column: String) -> Option<(i64, i64, String)> {
        let code = self.insns.get(widen as usize..)?;
        if code.first()?.raw != [0x98] || code.get(1)?.raw != [0xd1, 0xe0]
            || code.get(2)?.raw != [0x8b, 0xd0] || code.get(3)?.raw != [0x8b, 0x7e, 4]
        {
            return None;
        }
        let row = parse(&code[4..], LiveDi::Outer(1))?;
        let Expr::Scale(src, pitch) = row.expr else { return None };
        if row.end != 4 || row.reg != 7 || !matches!(*src, Expr::Leaf(Source::Outer(1, _), Widen::Unsigned))
            || !(4..=256).contains(&pitch) || shift_immediate(code.get(7)?)?.op != "shl"
            || code.get(8)?.raw != [3, 0xfa]
        {
            return None;
        }
        Some((widen + 9, pitch / 2, format!("{},{column}", self.render_index_expr(&src)?)))
    }

    fn signed_lookup_local(&self, pos: i64) -> Option<String> {
        let code = self.insns.get(pos as usize..)?.get(..2)?;
        let local = parse(code, LiveDi::None)?;
        if local.reg != 0 || local.end != 2
            || !matches!(local.expr, Expr::Leaf(Source::Frame(d), Widen::Signed) if d < 0)
        {
            return None;
        }
        self.render_index_expr(&local.expr)
    }

    fn adjusted_matrix_store(&mut self, pos: i64) -> Option<i64> {
        // TPC saves the subtrahend in CX because DX carries the column
        // offset. The unsigned load is one byte above the Word view.
        let delta = self.signed_lookup_local(pos)?;
        let column = self.signed_lookup_local(pos + 3)?;
        let (at, columns, index) = self.lookup_matrix_column(pos + 4, column)?;
        let [load, widen, sub, stage, ..] = self.insns.get(at as usize..)? else { return None };
        let &[0x8a, 0x85, lo, hi] = load.raw.as_slice() else { return None };
        if widen.raw != [0x30, 0xe4] || sub.raw != [0x2b, 0xc1] || stage.raw != [0x8a, 0xc8] {
            return None;
        }
        let (stop, target, key) = self.unit_cell_store(at + 4, 1)?;
        let base = u16::from_le_bytes([lo, hi]).wrapping_sub(1);
        let (access, name, decl) = self.lookup_view(base, columns, &index)?;
        self.commit_cell_store(pos, stop, &target, key, &format!("Byte(Hi({access}) - {delta})"))?;
        self.ctx.index_views.insert(name, decl);
        Some(stop)
    }

    pub(super) fn unit_lookup_store(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        if !self.ctx.g_plus || self.ctx.unit_arrays.is_empty() { return None; }
        if let [0x8b, 0x0e, lo, hi] = *code.first()?.raw.as_slice() {
            let base = i64::from(u16::from_le_bytes([lo, hi]));
            if base < 2 || base + 2 > self.ctx.linked_prefix_end? { return None; }
            let (stop, target, key) = self.unit_cell_store(pos + 1, 2)?;
            let (access, name, decl) = self.ds_index_view(base, 2, 1, "0", "Word", true)?;
            self.commit_cell_store(pos, stop, &target, key, &access)?;
            self.ctx.index_views.insert(name, decl);
            return Some(stop);
        }
        if code[0].raw.first() == Some(&0x8a) && code.get(2)?.raw == [0x8b, 0xc8] {
            return self.adjusted_matrix_store(pos);
        }
        let (at, columns, index) = if code[0].raw.first() == Some(&0x8a) && code.get(2)?.raw == [0xd1, 0xe0] {
            self.lookup_matrix_column(pos + 1, self.signed_lookup_local(pos)?)?
        } else if code[0].raw.first() == Some(&0x8a) {
            let parsed = parse(code, LiveDi::None)?;
            let (end, index) = match &parsed.expr {
                Expr::Scale(inner, 2) if parsed.reg == 7
                    && matches!(inner.as_ref(), Expr::Leaf(Source::Frame(d), Widen::Signed) if *d < 0) =>
                    (parsed.end, self.render_index_expr(inner)?),
                Expr::Scale(inner, 2) if parsed.reg == 7 && matches!(inner.as_ref(), Expr::Offset(_, -2..=2)) =>
                    (parsed.end, self.render_index_expr(inner)?),
                // TPC saves the signed subscript in DX before loading
                // the upper bound into AX for a descending table.
                Expr::Leaf(Source::Frame(d), Widen::Signed) if *d < 0 && parsed.reg == 0 => {
                    let [save, bound, sub, ..] = &code[parsed.end..] else { return None };
                    let &[0xb8, lo, hi] = bound.raw.as_slice() else { return None };
                    let n = i16::from_le_bytes([lo, hi]);
                    if n <= 0 || save.raw != [0x8b, 0xd0] || sub.raw != [0x2b, 0xc2] { return None; }
                    (parsed.end + 5, format!("{n} - {}", self.render_index_expr(&parsed.expr)?))
                }
                _ => return None,
            };
            if code.get(end - 2)?.raw != [0x8b, 0xf8] || code.get(end - 1)?.raw != [0xd1, 0xe7] {
                return None;
            }
            (pos + end as i64, 1, index)
        } else {
            self.lookup_selector(pos)?
        };
        let &[op @ (0x8a | 0x8b), 0x8d, lo, hi] = self.insns.get(at as usize)?.raw.as_slice() else { return None };
        let width = i64::from(op & 1) + 1;
        let (stop, target, key) = self.unit_cell_store(at + 1, width)?;
        let (access, name, decl) = self.lookup_view(u16::from_le_bytes([lo, hi]), columns, &index)?;
        let src = if width == 1 { format!("Byte({access})") } else { access };
        self.commit_cell_store(pos, stop, &target, key, &src)?;
        self.ctx.index_views.insert(name, decl);
        Some(stop)
    }
}
