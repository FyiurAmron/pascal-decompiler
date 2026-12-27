//! Absolute DS views for TPC's folded indexed displacements. The bounds
//! describe addressable storage, not a proof of the runtime subscript range.

use crate::s1b::{Engine, SpanCtx, STATEMENT_CAP};
use crate::s1b_help::var_text;
use crate::s1b_matrix::ByteRows;

#[path = "string_search.rs"]
pub(crate) mod string_search;

struct Storage {
    name: String,
    start: i64,
    size: i64,
    gap: bool,
}

impl Storage {
    fn find(ctx: &SpanCtx, base: i64, bounded: bool) -> Option<Self> {
        let contains = |start: i64, size: i64| start >= 0 && start <= base && base - start < size;
        let mut arrays = ctx.arrays.iter().filter(|(at, (_, size))| contains(**at, *size));
        let mut gaps = ctx.program_gaps.iter().filter(|(at, size)| !ctx.main_body && contains(**at, **size));
        let storage = if let Some((&start, (name, size))) = arrays.next() {
            if arrays.next().is_some() || ctx.variables.get(&start)?.1 != "byte" {
                return None;
            }
            Self { name: name.clone(), start, size: *size, gap: false }
        } else if let Some((&start, &size)) = gaps.next() {
            if gaps.next().is_some() {
                return None;
            }
            Self { name: format!("F{start:04X}"), start, size, gap: true }
        } else {
            if bounded {
                return None;
            }
            // A visible scalar before an unnamed region can anchor a padded
            // record. Never extend that record past the next declaration.
            let (&start, entry) = ctx.variables.iter()
                .filter(|(at, _)| (0..=base).contains(*at)).max_by_key(|(at, _)| **at)?;
            let end = ctx.variables.keys().chain(ctx.arrays.keys()).chain(ctx.program_gaps.keys())
                .copied().filter(|&at| at > start).min().unwrap_or(65536).min(65536);
            Self { name: var_text(ctx, start, entry), start, size: end - start, gap: false }
        };
        (storage.size <= 65536 - storage.start && !storage.name.contains('[')).then_some(storage)
    }
}

// Count complete rows reachable with a byte subscript after the prefix.
fn lookup_rows(base: i64, stride: i64, start: i64, size: i64) -> Option<(i64, i64)> {
    if !(1..=32767).contains(&stride) || !(0..base).contains(&start)
        || !(1..=65520).contains(&size) || start + size > 65536
    {
        return None;
    }
    let pad = base - start;
    let rows = ((size - pad) / stride).min(256);
    (rows >= 1).then_some((pad, rows))
}

// Keep the prefix and byte table on one declaration line so restored
// initialized data can replace the filler.
pub(crate) fn byte_view(base: i64, stride: i64, start: i64, size: i64, anchor: &str) -> Option<String> {
    let (pad, rows) = lookup_rows(base, stride, start, size)?;
    let columns = if stride == 1 { String::new() } else { format!(",0..{}", stride - 1) };
    Some(format!("packed record P: array[1..{pad}] of Byte; A: array[0..{}{columns}] of Byte end absolute {anchor}",
        rows - 1))
}

impl Engine {
    // Unit layout records the actual array declarations, including small
    // arrays whose size alone would suggest a scalar filler.
    pub(crate) fn array_gap_word(&self, at: i64) -> Option<String> {
        if self.ctx.main_body || !(0..=65534).contains(&at)
            || [at, at + 1].iter().any(|a| self.ctx.variables.contains_key(a))
        {
            return None;
        }
        let (start, name) = if self.ctx.word_array_gaps.contains(&at) {
            (at, format!("F{at:04X}"))
        } else {
            let storage = Storage::find(&self.ctx, at, true)?;
            if !storage.gap || storage.size <= 2 || at + 2 > storage.start + storage.size {
                return None;
            }
            (storage.start, storage.name)
        };
        if self.ctx.linked_prefix_end.is_some_and(|end| start < end)
            || self.ctx.frame_locals.values().chain(self.ctx.outer_frames.values().flat_map(|f| f.values()))
                .any(|(n, _)| n.eq_ignore_ascii_case(&name))
        {
            return None;
        }
        let cell = if at == start { name } else { format!("{name}[{}]", at - start) };
        Some(format!("Word((@{cell})^)"))
    }

    // A word can occupy two bytes of a filler, or the low byte of
    // a scalar followed by one padding byte. Do not name a filler
    // replaced by a linked prefix, or cross a live declaration.
    pub(crate) fn gap_word_store(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let (addr, value, count) = match code.first()?.raw.as_slice() {
            [0x31, 0xc0] => {
                let &[0xa3, lo, hi] = code.get(1)?.raw.as_slice() else { return None };
                (u16::from_le_bytes([lo, hi]), 0, 2)
            }
            &[0xc7, 6, lo, hi, a, b] if (a, b) != (0, 0) =>
                (u16::from_le_bytes([lo, hi]), u16::from_le_bytes([a, b]), 1),
            _ => return None,
        };
        let base = i64::from(addr);
        if self.ctx.main_body || base > 65534 || self.ctx.linked_prefix_end.is_some_and(|end| base < end) {
            return None;
        }
        let target = if let Some(entry) = self.ctx.variables.get(&base) {
            if !matches!(entry.1.as_str(), "byte" | "shortint")
                || self.ctx.program_gaps.get(&(base + 1)) != Some(&1)
                || self.ctx.arrays.contains_key(&base) { return None; }
            var_text(&self.ctx, base, entry)
        } else if self.ctx.real_gaps.contains(&base) && !self.ctx.arrays.contains_key(&base) {
            format!("F{base:04X}")
        } else {
            let storage = Storage::find(&self.ctx, base, true)?;
            if !storage.gap || base + 2 > storage.start + storage.size
                || self.ctx.linked_prefix_end.is_some_and(|end| storage.start < end) { return None; }
            if base == storage.start {
                storage.name
            } else {
                self.move_gap_byte(base, 2)?
            }
        };
        let stop = self.straight_group(pos, count)?;
        let word = format!("Word((@{target})^)");
        if self.ctx.allow_for && value == 0 && code.get(count).is_some_and(|i| i.raw == [0xeb, 4]) {
            if let crate::s1b::RowVerdict::Commit(body) = self.global_counter_loop(pos, Some(word.clone())) {
                return Some(body);
            }
        }
        let line = format!("  {word} := {value};");
        self.commit_line(pos, stop, line)
    }

    pub(crate) fn byte_lookup_view(&self, base: i64, stride: i64, index: &str) -> Option<(String, String, String)> {
        self.byte_lookup_cell(base, stride, index, None)
    }

    // The provisional unit uses a filler until rebase_lookups installs
    // the initialized prefix. A folded literal must fit the declared A
    // field in either layout, even when the subscript is otherwise dynamic.
    pub(crate) fn bounded_byte_lookup(&self, base: i64, index: &str, high: i64) -> Option<(String, String, String)> {
        let end = match self.ctx.linked_prefix_end {
            Some(end) if base >= 2 => end,
            Some(_) => return None,
            None => {
                let storage = Storage::find(&self.ctx, base, true)?;
                if !storage.gap { return None; }
                storage.start + storage.size
            }
        };
        if !(0..=255).contains(&high) || base.checked_add(high)? >= end { return None; }
        self.byte_lookup_view(base, 1, index)
    }

    pub(crate) fn byte_lookup_cell(
        &self, base: i64, stride: i64, index: &str, column: Option<&str>,
    ) -> Option<(String, String, String)> {
        // A linked prefix trial can recover initialized byte tables that
        // have no provisional array or filler. DS:0..1 precede the anchor.
        let storage = match self.ctx.linked_prefix_end {
            Some(end) if (2..end).contains(&base) => Storage {
                name: "LinkedDataPrefix".into(), start: 2, size: end - 2, gap: false,
            },
            _ => {
                let storage = Storage::find(&self.ctx, base, true)?;
                if !storage.gap {
                    if column.is_some() { return None; }
                    return self.ds_index_view(base, stride, 1, index, "Byte", false);
                }
                storage
            }
        };
        let name = format!("Lookup{base:04X}B{stride}");
        let view = byte_view(base, stride, storage.start, storage.size, &storage.name)?;
        if view.len() + name.len() + 5 > STATEMENT_CAP
            || self.ctx.frame_locals.values().chain(self.ctx.outer_frames.values().flat_map(|f| f.values()))
                .any(|(n, _)| n.eq_ignore_ascii_case(&storage.name))
        {
            return None;
        }
        let column = match (stride, column) {
            (1, None) => String::new(),
            (1, Some(_)) => return None,
            (_, Some(col)) => format!(", {col}"),
            (_, None) => ",0".into(),
        };
        Some((format!("{name}.A[{index}{column}]"), name, view))
    }

    /// Return the expression and a pending (name, declaration). Callers
    /// install the declaration only after the entire statement is safe.
    pub(crate) fn ds_index_view(
        &self, base: i64, stride: i64, columns: i64, index: &str, ty: &str, signed: bool,
    ) -> Option<(String, String, String)> {
        let (tag, width) = match ty {
            "Real" => ("R", 6),
            "SplitReal" if stride > 6 && columns > 1 => ("Row", 6),
            "ShortInt" => ("S", 1),
            "Byte" => ("B", 1),
            "Word" => ("W", 2),
            "Integer" => ("I", 2),
            "Pointer" if stride == 4 && columns == 1 => ("Ptrs", 4),
            _ => return None,
        };
        let pitch = stride.checked_mul(columns)?;
        if !(0..65536).contains(&base) || stride < width || columns < 1 || pitch > 65520 {
            return None;
        }
        let byte_rows = ty == "Byte" && signed && columns == 1 && stride > 1;
        let storage = match self.ctx.linked_prefix_end {
            // Existing dynamic Word lookups already rebase through
            // rebase_lookups. Only constant zero needs the actual lower
            // bound here: TPC checks literal subscripts at compile time.
            Some(end) if (ty == "Real" || ty == "Word" && index == "0") && (2..end).contains(&base) => {
                if end > 65536 || base + width > end {
                    return None;
                }
                Storage { name: "LinkedDataPrefix".into(), start: 2, size: end - 2, gap: false }
            }
            _ => Storage::find(&self.ctx, base, byte_rows || ty == "Pointer")?,
        };
        let anchor = &storage.name;
        let size = storage.size.min(65520);
        let rows = ByteRows::new(storage.start, size, base, pitch)?;
        let (name, access, view) = if byte_rows {
            // Share the matrix aliases for byte fields of a declared gap.
            let ByteRows { base: start, low, high, field } = rows;
            let name = if storage.gap {
                format!("M{:04X}_{stride}", base - field)
            } else {
                format!("Rows{start:04X}_{stride}_{}", -low)
            };
            let view = format!("array[{low}..{high},0..{}] of Byte absolute {anchor}", stride - 1);
            let access = format!("{name}[{index},{field}]");
            (name, access, view)
        } else {
            // anchor + pad + (i - low) * pitch = base + i * pitch.
            // Put the field at the front of each element so even a Real
            // spanning a row boundary in the underlying gap stays intact.
            let low = if signed { rows.low.max(-128) } else { 0 };
            let pad = base - storage.start + low * pitch;
            let high = (low + (size - pad) / pitch - 1).min(if signed { 127 } else { 255 });
            if high < 0 {
                return None;
            }
            let name = format!("{tag}{base:04X}");
            let mut access = name.clone();
            let mut view = String::new();
            if pad > 0 {
                view = format!("packed record P: array[1..{pad}] of Byte;\n    A: ");
                access.push_str(".A");
            }
            let inner = if columns == 1 { String::new() } else { format!(",0..{}", columns - 1) };
            view.push_str(&format!("array[{low}..{high}{inner}] of "));
            access.push_str(&format!("[{index}]"));
            if ty == "SplitReal" {
                // A WITH body can push the three words separately and
                // then copy the same six bytes as a Real.
                view.push_str(&format!("packed record case Boolean of\n      \
                    False: (V: Real; T: array[0..{}] of Byte);\n      \
                    True: (W: array[0..2] of Word) end", stride - 7));
            } else if stride == width {
                view.push_str(ty);
            } else {
                view.push_str(&format!("packed record V: {ty}; T: array[1..{}] of Byte end", stride - width));
                access.push_str(".V");
            }
            if pad > 0 {
                view.push_str("\n  end");
            }
            view.push_str(&format!(" absolute {anchor}"));
            (name, access, view)
        };
        self.checked_ds_view(anchor, access, name, view)
    }

    // A one-based Word array generates a displacement two bytes before
    // its anchor. Keep the lower bound in the declaration to reproduce
    // the G+ Move sequence (tests/native_indexed_buffers.rs).
    pub(crate) fn one_based_word_gap(&self, base: i64, index: &str) -> Option<(String, String, String)> {
        let storage = Storage::find(&self.ctx, base + 2, true)?;
        if !storage.gap || storage.start != base + 2 || storage.size < 2
            || self.ctx.linked_prefix_end.is_some_and(|end| storage.start < end)
        {
            return None;
        }
        let high = (storage.size / 2).min(256);
        let name = format!("W{base:04X}");
        let view = format!("array[1..{high}] of Word absolute {}", storage.name);
        self.checked_ds_view(&storage.name, format!("{name}[{index}]"), name, view)
    }

    // An untyped Move takes the address of the first byte. Its count
    // can span several declarations in the same data segment.
    pub(crate) fn move_gap_byte(&self, base: i64, count: u16) -> Option<String> {
        let storage = Storage::find(&self.ctx, base, true)?;
        // Small fillers can be scalars. A linked prefix can replace
        // the filler declaration entirely.
        if !storage.gap || base + i64::from(count) > 65536
            || crate::data_layout::gap_filler_type(storage.size, Vec::new()).is_some()
            || self.ctx.linked_prefix_end.is_some_and(|end| storage.start < end)
            || self.ctx.frame_locals.values().chain(self.ctx.outer_frames.values().flat_map(|f| f.values()))
                .any(|(n, _)| n.eq_ignore_ascii_case(&storage.name))
        {
            return None;
        }
        Some(format!("{}[{}]", storage.name, base - storage.start))
    }

    fn checked_ds_view(&self, anchor: &str, access: String, name: String, view: String)
        -> Option<(String, String, String)>
    {
        let ctx = &self.ctx;
        let collision = |other: &str| other.eq_ignore_ascii_case(&name);
        if view.lines().any(|line| line.len() + name.len() + 5 > STATEMENT_CAP)
            || ctx.index_views.iter().any(|(n, v)| collision(n) && (n != &name || v != &view))
            || ctx.variables.values().any(|(n, _)| collision(n))
            || ctx.arrays.values().any(|(n, _)| collision(n))
            || ctx.frame_locals.values().chain(ctx.outer_frames.values().flat_map(|f| f.values()))
                .any(|(n, _)| collision(n) || n.eq_ignore_ascii_case(anchor))
        {
            return None;
        }
        Some((access, name, view))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn array(start: i64, size: i64) -> Engine {
        let mut ctx = SpanCtx::default();
        ctx.variables.insert(start, ("Data[0]".into(), "byte".into()));
        ctx.arrays.insert(start, ("Data".into(), size));
        Engine::new(Vec::new(), ctx, false)
    }

    #[test]
    fn real_filler_only_exposes_its_first_word() {
        let code = crate::s6::disassemble_rs(b"\xc7\x06\x00\x01\x34\x12", 0, &Default::default());
        let mut ctx = SpanCtx { g_plus: true, body_end: 6, ..Default::default() };
        ctx.real_gaps.insert(0xfe);
        assert_eq!(Engine::new(code.clone(), ctx.clone(), false).gap_word_store(0), None);
        ctx.real_gaps.clear();
        ctx.real_gaps.insert(0x100);
        let mut e = Engine::new(code, ctx, false);
        assert_eq!(e.gap_word_store(0), Some(1));
        assert_eq!(e.found.flats[&0].1, ["  Word((@F0100)^) := 4660;"]);
    }

    #[test]
    fn zeroed_gap_word_can_control_a_short_loop() {
        let code = crate::s6::disassemble_rs(
            b"\x31\xc0\xa3\x18\x01\xeb\x04\xff\x06\x18\x01\x90\x83\x3e\x18\x01\x0d\x75\xf4",
            0, &Default::default());
        let mut ctx = SpanCtx { g_plus: true, allow_for: true, body_end: 19, ..Default::default() };
        ctx.program_gaps.insert(0x100, 26);
        let mut e = Engine::new(code, ctx, false);
        assert_eq!(e.gap_word_store(0), Some(4));
        assert_eq!(e.found.fors[&0].3, "  for Word((@F0100[24])^) := 0 to 13 do");
    }

    #[test]
    fn gap_words_require_two_available_bytes() {
        let code = crate::s6::disassemble_rs(b"\x31\xc0\xa3\x18\x01", 0, &Default::default());
        let mut ctx = SpanCtx { g_plus: true, body_end: 5, ..Default::default() };
        ctx.program_gaps.insert(0x100, 26);
        let mut ok = Engine::new(code.clone(), ctx.clone(), false);
        assert_eq!(ok.gap_word_store(0), Some(2));
        assert_eq!(ok.found.flats[&0].1, ["  Word((@F0100[24])^) := 0;"]);
        ctx.linked_prefix_end = Some(0x120);
        assert_eq!(Engine::new(code.clone(), ctx.clone(), false).gap_word_store(0), None);
        ctx.linked_prefix_end = None;
        ctx.program_gaps.insert(0x100, 25);
        assert_eq!(Engine::new(code, ctx, false).gap_word_store(0), None);
    }

    #[test]
    fn prefix_real_requires_complete_storage_and_unshadowed_anchor() {
        let mut e = Engine::new(Vec::new(), SpanCtx::default(), false);
        assert!(e.ds_index_view(8, 6, 1, "I", "Real", true).is_none());
        // TPC 7.0 {$G+}: absolute on an imported 18-byte typed constant
        // at DS:2 yields the Real loads at DI+8, DI+10, DI+12.
        e.ctx.linked_prefix_end = Some(20);
        let (_, _, view) = e.ds_index_view(8, 6, 1, "I", "Real", true).unwrap();
        assert_eq!(view, "array[-1..1] of Real absolute LinkedDataPrefix");
        assert!(e.ds_index_view(15, 6, 1, "I", "Real", true).is_none());
        assert!(e.ds_index_view(8, 6, 1, "I", "Word", true).is_none());
        e.ctx.frame_locals.insert(1, ("linkedDataPrefix".into(), "byte".into()));
        assert!(e.ds_index_view(8, 6, 1, "I", "Real", true).is_none());
    }

    #[test]
    fn signed_and_unsigned_views_fold_the_same_displacement() {
        // TPC 7.0 {$G+}: DS:0050 + 6 + 7*9 gives the three words
        // [di+0095], [di+0097], [di+0099] on both load and store.
        let mut e = array(0x50, 166);
        let (expr, name, view) = e.ds_index_view(0x95, 9, 1, "I", "Real", true).unwrap();
        assert_eq!(expr, "R0095.A[I].V");
        assert_eq!(view, "packed record P: array[1..6] of Byte;\n    A: array[-7..9] of packed record V: Real; T: array[1..3] of Byte end\n  end absolute Data");
        let (_, _, unsigned) = e.ds_index_view(0x95, 9, 1, "U", "Real", false).unwrap();
        assert!(unsigned.contains("1..69") && unsigned.contains("[0..9]"));
        assert!(e.ctx.index_views.is_empty());
        e.ctx.index_views.insert(name, view.clone());
        assert_eq!(e.ds_index_view(0x95, 9, 1, "J", "Real", true).unwrap().2, view);
        assert!(e.ds_index_view(0x95, 9, 1, "U", "Real", false).is_none());
    }

    #[test]
    fn matrix_uses_only_complete_rows_and_distinct_field_types() {
        let mut e = array(0x100, 2 * 117 + 1);
        let (_, name, view) = e.ds_index_view(0x101, 13, 9, "I,J", "Real", true).unwrap();
        assert!(view.contains("array[0..1,0..8]"));
        e.ctx.index_views.insert(name, view);
        assert_eq!(e.ds_index_view(0x101, 13, 9, "I,J", "ShortInt", true).unwrap().1, "S0101");
        assert!(e.ds_index_view(0x102, 13, 9, "I,J", "Real", true).unwrap().2.contains("[0..0,0..8]"));
    }

    #[test]
    fn reject_overflows_partial_fields_and_shadowed_names() {
        let mut e = array(65530, 6);
        assert!(e.ds_index_view(65530, 6, 1, "I", "Real", true).is_some());
        for (base, stride, columns) in [(65531, 6, 1), (65530, 5, 1), (65530, i64::MAX, 2),
            (65530, 6, 0), (65530, 0, 1), (-1, 6, 1), (65536, 6, 1)]
        {
            assert!(e.ds_index_view(base, stride, columns, "I", "Real", true).is_none());
        }
        e.ctx.frame_locals.insert(1, ("rfffa".into(), "byte".into()));
        assert!(e.ds_index_view(65530, 6, 1, "I", "Real", true).is_none());
        assert!(array(65530, 7).ds_index_view(65530, 6, 1, "I", "Real", true).is_none());
    }
}
