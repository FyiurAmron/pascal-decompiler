//! G+ indexed DS byte fields. TPC computes the inner subscript first,
//! saves its product in DX and adds that to the row offset in DI.

use crate::s1b::{Engine, SpanCtx, STATEMENT_CAP};
use crate::s1b_help::{imul_immediate, ImulSource};
use crate::s6::MInsn;
use indexmap::IndexMap;

/// TPC folds the row lower bound and constant byte field into the
/// displacement. Only full rows of a visible byte array can back a view.
pub(crate) struct ByteRows {
    pub base: i64,
    pub low: i64,
    pub high: i64,
    pub field: i64,
}

impl ByteRows {
    pub(crate) fn new(base: i64, size: i64, at: i64, row: i64) -> Option<Self> {
        let rows = size / row;
        if at < base || at >= base + rows * row {
            return None;
        }
        let low = -((at - base) / row);
        Some(Self { base, low, high: low + rows - 1, field: (at - base) % row })
    }

    pub(crate) fn gap(ctx: &SpanCtx, at: i64, row: i64) -> Option<Self> {
        if ctx.main_body {
            return None;
        }
        ctx.program_gaps.iter().find_map(|(&base, &size)| Self::new(base, size, at, row))
    }
}

struct Matrix<'a> {
    ctx: &'a SpanCtx,
    code: &'a [MInsn],
    views: IndexMap<String, String>,
}

impl<'a> Matrix<'a> {
    fn next(&mut self) -> Option<&'a MInsn> {
        let (ins, rest) = self.code.split_first()?;
        self.code = rest;
        Some(ins)
    }

    fn signed_index(&mut self) -> Option<String> {
        let load = self.next()?;
        let (source, offset) = crate::s1a::byte_load(load)?;
        if self.next()?.raw != [0x98] {
            return None;
        }
        let (name, kind) = match source {
            "frame" if offset < 0 => self.ctx.frame_locals.get(&-offset)?.clone(),
            "mem" if load.raw[0] == 0xa0 => {
                let entry = self.ctx.variables.get(&offset)?;
                (crate::s1b_help::var_text(self.ctx, offset, entry), entry.1.clone())
            }
            _ => return None,
        };
        match kind.as_str() {
            "byte" => Some(format!("ShortInt({name})")),
            "shortint" => Some(name),
            _ => None,
        }
    }

    fn scale(&mut self, dest: u8) -> Option<i64> {
        let (reg, ImulSource::Register(0), stride) = imul_immediate(self.next()?)? else { return None };
        // Powers of two use shifts. Small DI scales can use shifts and ADD.
        (reg == dest && stride > 6 && !(stride as u64).is_power_of_two()).then_some(stride)
    }

    fn field(&mut self, displacement: &[u8], row: i64, inner: Option<(i64, String)>, index: String) -> Option<String> {
        let at = i64::from(u16::from_le_bytes(displacement.try_into().ok()?));
        let ByteRows { base, low, high, field } = ByteRows::gap(self.ctx, at, row)?;
        let (width, dimensions, indices) = match inner {
            Some((width, column)) if row > width && row % width == 0 && field < width => {
                (width, format!(",0..{}", row / width - 1), format!(",{column}"))
            }
            Some(_) => return None,
            None => (row, String::new(), String::new()),
        };
        let origin = at - field;
        let name = if row != width {
            format!("M{origin:04X}_{row}_{width}")
        } else {
            format!("M{origin:04X}_{row}")
        };
        let view = format!("array[{low}..{high}{dimensions},0..{}] of Byte absolute F{base:04X}", width - 1);
        if self.ctx.index_views.get(&name).is_some_and(|prior| prior != &view) {
            return None;
        }
        self.views.insert(name.clone(), view);
        Some(format!("{name}[{index}{indices},{field}]"))
    }

    fn address(&mut self) -> Option<(i64, i64, String, String)> {
        let column = self.signed_index()?;
        let width = self.scale(0)?;
        if self.next()?.raw != [0x8b, 0xd0] {
            return None;
        }
        let mut index = self.signed_index()?;
        if self.code.first()?.raw == [0x48] {
            self.next()?;
            index.push_str(" - 1");
        }
        let row = self.scale(7)?;
        (self.next()?.raw == [0x03, 0xfa]).then_some((row, width, column, index))
    }

    fn statement(&mut self) -> Option<String> {
        // CL may come from a dependent pair of DS lookups, or from a
        // complete matrix read followed by a fresh destination calculation.
        let mut value = None;
        if matches!(imul_immediate(self.code.get(2)?)?, (7, ImulSource::Register(0), _)) {
            let subscript = self.signed_index()?;
            let stride = self.scale(7)?;
            let [0x8a, 0x85, disp @ ..] = self.next()?.raw.as_slice() else { return None };
            let first = self.field(disp, stride, None, subscript)?;
            if self.next()?.raw != [0x98] {
                return None;
            }
            let stride = self.scale(7)?;
            let [0x8a, 0x8d, disp @ ..] = self.next()?.raw.as_slice() else { return None };
            value = Some(self.field(disp, stride, None, format!("ShortInt({first})"))?);
        }
        let mut address = self.address()?;
        if let [0x8a, 0x8d, disp @ ..] = self.code.first()?.raw.as_slice() {
            if value.is_some() {
                return None;
            }
            self.next()?;
            let (row, width, col, index) = address;
            value = Some(self.field(disp, row, Some((width, col)), index)?);
            address = self.address()?;
        }
        let (disp, rhs) = match (self.next()?.raw.as_slice(), value) {
            ([0xc6, 0x85, disp @ .., literal], None) => (disp, literal.to_string()),
            ([0x88, 0x8d, disp @ ..], Some(rhs)) => (disp, rhs),
            _ => return None,
        };
        let (row, width, col, index) = address;
        let dest = self.field(disp, row, Some((width, col)), index)?;
        Some(format!("  {dest} := {rhs};"))
    }
}

impl Engine {
    // G+ emits a constant Real as three word immediates sharing one DI.
    // Keep the packed view provisional until the whole triple is safe.
    fn matrix_real_literal(&mut self, pos: i64) -> Option<(i64, String)> {
        let code = self.insns.get(pos as usize..)?;
        let mut reader = Matrix { ctx: &self.ctx, code, views: IndexMap::new() };
        let (width, columns, index) = match imul_immediate(code.get(2)?)? {
            (7, ImulSource::Register(0), _) => {
                let index = reader.signed_index()?;
                (reader.scale(7)?, 1, index)
            }
            (0, ImulSource::Register(0), _) => {
                let (pitch, width, col, row) = reader.address()?;
                if pitch <= width || pitch % width != 0 { return None; }
                (width, pitch / width, format!("{row},{col}"))
            }
            _ => return None,
        };
        let mut raw = [0; 6];
        let mut base = 0;
        for (i, word) in raw.chunks_exact_mut(2).enumerate() {
            let [0xc7, 0x85, lo, hi, a, b] = *reader.next()?.raw.as_slice() else { return None };
            let at = i64::from(u16::from_le_bytes([lo, hi]));
            if i == 0 { base = at; }
            if at != base + 2 * i as i64 || i8::try_from(at as i16).is_ok() { return None; }
            word.copy_from_slice(&[a, b]);
        }
        let count = code.len() - reader.code.len();
        let stop = pos + count as i64;
        if raw[0] == 0 && raw != [0; 6]
            || self.ctx.linked_prefix_end.is_some_and(|end| base < end)
            || code[1..count].iter().any(|i| self.label_addrs.contains(&i.addr))
            || self.straight_group(pos, count)? != stop
        {
            return None;
        }
        let (lhs, name, view) = self.ds_index_view(base, width, columns, &index, "Real", true)?;
        let line = format!("  {lhs} := {};", crate::s1b_help::real_literal(&raw));
        if line.len() > STATEMENT_CAP { return None; }
        self.ctx.index_views.insert(name, view);
        Some((stop, line))
    }

    // TPC reuses the static link for the two signed subscripts but
    // recomputes the entire address after the conditional jump.
    // TPC saves the negated byte in DL while recomputing the same
    // two-byte record address from a captured signed index.
    pub(crate) fn outer_field_negation(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..pos as usize + 15)?;
        if code[0].raw != [0x8b, 0x7e, 4] || !self.ctx.g_plus || !self.has_link()
            || code[2].raw != [0x98] || code[3].raw != [0x8b, 0xf8]
            || code[4].raw != [0xd1, 0xe7] || code[6].raw != [0x98]
            || code[7].raw != [0xf7, 0xd8] || code[8].raw != [0x8a, 0xd0]
            || code[..5].iter().zip(&code[9..14]).any(|(a, b)| a.raw != b.raw)
        {
            return None;
        }
        let [0x36, 0x8a, op @ (0x45 | 0x85), d @ ..] = code[1].raw.as_slice() else { return None };
        let offset = crate::span::i_le(d);
        let [0x8a, 0x85, lo, hi] = code[5].raw.as_slice() else { return None };
        if (*op == 0x45) != i8::try_from(offset).is_ok() || code[14].raw != [0x88, 0x95, *lo, *hi] {
            return None;
        }
        let (index, kind) = self.outer_local(offset)?;
        let index = match kind.as_str() {
            "byte" => format!("ShortInt({index})"),
            "shortint" => index,
            _ => return None,
        };
        let base = i64::from(u16::from_le_bytes([*lo, *hi]));
        let (cell, name, view) = self.ds_index_view(base, 2, 1, &index, "ShortInt", true)?;
        let line = format!("  {cell} := -{cell};");
        let end = code[14].end();
        let stop = self.take(pos, end - code[0].addr)?;
        if stop != pos + 15 || line.len() > STATEMENT_CAP { return None; }
        self.far_span(pos, stop)?;
        self.ctx.index_views.insert(name, view);
        self.found.flats.insert(code[0].addr, (end, vec![line]));
        self.consumed.extend(pos..stop);
        Some(stop)
    }

    // TPC retains the static link in DI across a while test. The first
    // statement reads a signed adjustment through that link, saves it in
    // CX, then adds it to the previous row and stores CL in the current row.
    pub(crate) fn outer_matrix_loop(&mut self, pos: i64) -> Option<i64> {
        let c = self.insns.get(pos as usize..)?.get(..40)?;
        if c[0].raw != [0x8b, 0x7e, 4] || !self.ctx.g_plus || !self.has_link()
            || c[2].raw != [0x98] || c[3].raw != [0x8b, 0xd0] || c[5].raw != [0x30, 0xe4]
            || c[6].raw != [0x3b, 0xc2] || c[7].raw != [0x7d, 3]
            || c[7].branch_target != Some(c[9].addr) || c[8].raw.first() != Some(&0xe9)
            || c[10].raw != [0x98] || c[11].raw != [0x8b, 0xf8] || c[12].raw != [0xd1, 0xe7]
            || c[14].raw != [0x98] || c[15].raw != [0x8b, 0xc8]
            || c[16].raw != c[0].raw || c[17].raw != c[9].raw || c[18].raw != [0x98]
            || c[20].raw != [0x8b, 0xd0] || c[22].raw != [0x98] || c[23].raw != [0x48]
            || c[25].raw != [3, 0xfa] || c[27].raw != [0x98] || c[28].raw != [3, 0xc1]
            || c[29].raw != [0x8a, 0xc8]
            || c[16..23].iter().chain(&c[24..26]).zip(&c[30..39]).any(|(a, b)| a.raw != b.raw)
        {
            return None;
        }
        let [0x8a, 0x85, lo, hi] = c[13].raw.as_slice() else { return None };
        let [0x8a, 0x85, disp @ ..] = c[26].raw.as_slice() else { return None };
        if !c[39].raw.starts_with(&[0x88, 0x8d]) || &c[39].raw[2..] != disp { return None; }
        let top = c[0].addr;
        let body = c[9].addr;
        let exit = c[8].branch_target?;
        let stop = self.take(pos, c[39].end() - top)?;
        if stop != pos + 40 || exit - body <= 127 || c[8].end() != body
            || self.jumpers.get(&body)?.as_slice() != [c[7].addr]
            || self.cond_crossed(top, exit)
        {
            return None;
        }
        self.far_span(pos, pos + 9)?;
        self.far_span(pos + 9, stop)?;
        let back = self.checked_loop_back(top, body, exit, Some(c[7].addr))?;
        if back < stop || self.consumed.contains(&back) { return None; }
        let signed = |ins: &MInsn| {
            let [0x36, 0x8a, operand @ ..] = ins.raw.as_slice() else { return None };
            if operand.first()? & 0x38 != 0 { return None; }
            let (name, kind) = self.outer_local(crate::far_record::disp(operand)?)?;
            match kind.as_str() {
                "byte" => Some(format!("ShortInt({name})")),
                "shortint" => Some(name),
                _ => None,
            }
        };
        let depth = self.frame_disp(pos + 4, 0x8a, 0)?;
        let (counter, ty) = self.ctx.frame_locals.get(&depth)?;
        if ty != "byte" || (depth <= 128) != (c[4].raw.len() == 3) { return None; }
        let header = format!("  while {counter} >= {} do", signed(&c[1])?);
        let column = signed(&c[9])?;
        let index = signed(&c[21])?;
        let base = i64::from(u16::from_le_bytes([*lo, *hi]));
        let (delta, name, view) = self.ds_index_view(base, 2, 1, &column, "ShortInt", true)?;
        let mut reader = Matrix { ctx: &self.ctx, code: &c[19..], views: IndexMap::new() };
        let width = reader.scale(0)?;
        reader.code = &c[24..];
        let row = reader.scale(7)?;
        let inner = Some((width, column));
        let src = reader.field(disp, row, inner.clone(), format!("{index} - 1"))?;
        let dst = reader.field(disp, row, inner, index)?;
        let lines = vec![format!("  {dst} :="), format!("    ShortInt({src}) + {delta};")];
        if header.len() > STATEMENT_CAP || lines.iter().any(|line| line.len() > STATEMENT_CAP) {
            return None;
        }
        let views = reader.views;
        self.ctx.index_views.extend(views);
        self.ctx.index_views.insert(name, view);
        self.found.conds.insert(top, (exit, header, body));
        self.found.flats.insert(body, (c[39].end(), lines));
        self.consumed.extend(pos..stop);
        self.consumed.insert(back);
        self.found.dropped.insert(back);
        Some(stop)
    }

    pub(crate) fn outer_matrix_clamp(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..pos as usize + 21)?;
        if code[0].raw != [0x8b, 0x7e, 4] || !self.ctx.g_plus || !self.has_link()
            || code[10].branch_target != Some(code[20].end())
            || code[..9].iter().zip(&code[11..20]).any(|(a, b)| a.raw != b.raw)
        {
            return None;
        }
        let [0x80, 0xbd, disp @ .., limit] = code[9].raw.as_slice() else { return None };
        if !code[20].raw.starts_with(&[0xc6, 0x85]) || code[20].raw[2..] != code[9].raw[2..] {
            return None;
        }
        let relation = match code[10].raw.as_slice() {
            [0x7d, _] => "<",
            [0x7e, _] => ">",
            _ => return None,
        };
        let signed = |reader: &mut Matrix<'_>| -> Option<String> {
            let [0x36, 0x8a, op @ (0x45 | 0x85), d @ ..] = reader.next()?.raw.as_slice() else {
                return None;
            };
            let offset = crate::span::i_le(d);
            if (*op == 0x45) != i8::try_from(offset).is_ok() || reader.next()?.raw != [0x98] {
                return None;
            }
            let (name, kind) = self.outer_local(offset)?;
            match kind.as_str() {
                "byte" => Some(format!("ShortInt({name})")),
                "shortint" => Some(name),
                _ => None,
            }
        };
        let mut reader = Matrix { ctx: &self.ctx, code: &code[1..9], views: IndexMap::new() };
        let column = signed(&mut reader)?;
        let width = reader.scale(0)?;
        if reader.next()?.raw != [0x8b, 0xd0] { return None; }
        let index = signed(&mut reader)?;
        let row = reader.scale(7)?;
        if reader.next()?.raw != [3, 0xfa] { return None; }
        let cell = reader.field(disp, row, Some((width, column)), index)?;
        let lines = vec![
            format!("  if ShortInt({cell}) {relation} {} then", *limit as i8),
            format!("    {cell} := {limit};"),
        ];
        let end = code[20].end();
        let stop = self.take(pos, end - code[0].addr)?;
        if stop != pos + 21 || lines.iter().any(|line| line.len() > STATEMENT_CAP)
            || code.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || code.windows(2).any(|p| p[0].end() != p[1].addr)
            || code[1..].iter().any(|i| self.label_addrs.contains(&i.addr) || self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        let views = reader.views;
        self.ctx.index_views.extend(views);
        self.consumed.extend(pos..stop);
        self.found.flats.insert(code[0].addr, (end, lines));
        Some(stop)
    }

    pub(crate) fn matrix_byte_store(&mut self, pos: i64) -> Option<(i64, String)> {
        let code = self.insns.get(pos as usize..)?;
        if [3, 8].into_iter().any(|i| code.get(i).is_some_and(|ins| ins.raw.starts_with(&[0xc7, 0x85]))) {
            if let Some(store) = self.matrix_real_literal(pos) {
                return Some(store);
            }
        }
        let code = self.insns.get(pos as usize..)?;
        let mut reader = Matrix { ctx: &self.ctx, code, views: IndexMap::new() };
        let line = reader.statement()?;
        let used = &code[..code.len() - reader.code.len()];
        let stop = pos + used.len() as i64;
        if line.len() > STATEMENT_CAP || used.iter().any(|i| i.reloc)
            || used[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
            || self.straight_group(pos, used.len())? != stop
        {
            return None;
        }
        let views = reader.views;
        self.ctx.index_views.extend(views);
        Some((stop, line))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s1b::RowVerdict;

    // Static TPC 7.0 G+: two signed DS indices, a 117-byte row and
    // a folded field in an array[-32..32,0..8,0..12] of Byte.
    fn matrix() -> Engine {
        let code = b"\xa0\x41\x00\x98\x6b\xc0\x0d\x8b\xd0\xa0\x40\x00\x98\x6b\xf8\x75\x03\xfa\xc6\x85\xa7\x0f\x7f";
        let mut ctx = SpanCtx {
            g_plus: true, body_end: code.len() as i64, prefix: "Data.".into(), ..Default::default()
        };
        ctx.variables.insert(64, ("I".into(), "byte".into()));
        ctx.variables.insert(65, ("J".into(), "byte".into()));
        ctx.program_gaps.insert(256, 7606);
        Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn real_fields_require_three_adjacent_words_and_canonical_zero() {
        for matrix_index in [false, true] {
            let mut e = matrix();
            let mut bytes = if matrix_index {
                e.insns[..8].iter().flat_map(|i| i.raw.iter().copied()).collect::<Vec<_>>()
            } else {
                vec![0xa0, 64, 0, 0x98, 0x6b, 0xf8, 9]
            };
            let base = if matrix_index { 0x0fa1u16 } else { 0x0106 };
            for (offset, value) in [(0, 0x85u16), (2, 0), (4, 0x2000)] {
                bytes.extend([0xc7, 0x85]);
                bytes.extend((base + offset).to_le_bytes());
                bytes.extend(value.to_le_bytes());
            }
            e.ctx.body_end = bytes.len() as i64;
            let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), e.ctx, false);
            let first = e.insns.len() - 3;
            for (ins, byte) in [(first + 1, 2), (first, 4)] {
                let old = e.insns[ins].raw[byte];
                e.insns[ins].raw[byte] = 0;
                assert!(e.matrix_byte_store(0).is_none());
                assert!(e.ctx.index_views.is_empty());
                e.insns[ins].raw[byte] = old;
            }
            let expected = if matrix_index {
                "  R0FA1.A[ShortInt(Data.I),ShortInt(Data.J)].V := 20.0;"
            } else {
                "  R0106.A[ShortInt(Data.I)].V := 20.0;"
            };
            assert_eq!(e.matrix_byte_store(0), Some((first as i64 + 3, expected.into())));
        }
    }

    #[test]
    fn ds_matrix_immediate_preserves_column_order_and_field() {
        let mut e = matrix();
        assert_eq!(e.attempt_byte_table_store(0), RowVerdict::Commit(9));
        assert_eq!(e.found.flats[&0].1, ["  M0FA0_117_13[ShortInt(Data.I),ShortInt(Data.J),7] := 127;"]);
        assert_eq!(e.ctx.index_views["M0FA0_117_13"], "array[-32..32,0..8,0..12] of Byte absolute F0100");
    }

    #[test]
    fn ds_matrix_requires_byte_indices_and_complete_span() {
        for case in 0..4 {
            let mut e = matrix();
            match case {
                0 => e.ctx.variables.get_mut(&64).unwrap().1 = "word".into(),
                1 => e.insns[0].raw = vec![0x8a, 6, 65, 0],
                2 => { e.ctx.unlifted_sites.insert(e.insns[4].addr); }
                _ => { e.label_addrs.insert(e.insns[7].addr); }
            }
            assert!(e.matrix_byte_store(0).is_none());
            assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }

    use crate::model::ParamSlotMirror;
    use crate::s6::disassemble_rs;

    fn clamp(branch: u8, limit: u8) -> Engine {
        let address = [
            0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xff, 0x98, 0x6b, 0xc0, 9, 0x8b, 0xd0,
            0x36, 0x8a, 0x45, 0xfe, 0x98, 0x6b, 0xf8, 27, 3, 0xfa,
        ];
        let mut bytes = address.to_vec();
        bytes.extend([0x80, 0xbd, 3, 0x20, limit, branch, address.len() as u8 + 5]);
        bytes.extend(address);
        bytes.extend([0xc6, 0x85, 3, 0x20, limit, 0x90]);
        let mut ctx = SpanCtx {
            g_plus: true, captured_local_views: true, spans: vec![0], body_end: bytes.len() as i64,
            slots: vec![ParamSlotMirror { offset: 4, size: 2, is_var: false, typename: "Word".into(),
                capacity: None, is_link: true, is_result: false }],
            ..Default::default()
        };
        ctx.program_gaps.insert(0x2000, 108);
        ctx.nested_owners.insert(0, 0x80);
        ctx.frame_locals.insert(1, ("L1".into(), "byte".into()));
        ctx.outer_frames.insert(0, crate::nested::frame_of(&[
            ("L1".into(), "Byte".into(), 1), ("L2".into(), "Byte".into(), 1),
        ]));
        Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn matrix_loop_reuses_link_only_on_the_guarded_path() {
        let mut bytes = vec![
            0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xfe, 0x98, 0x8b, 0xd0,
            0x8a, 0x46, 0xff, 0x30, 0xe4, 0x3b, 0xc2, 0x7d, 3, 0xe9, 140, 0,
        ];
        let body = bytes.len();
        bytes.extend([0x36, 0x8a, 0x45, 0xff, 0x98, 0x8b, 0xf8, 0xd1, 0xe7,
            0x8a, 0x85, 0, 0x30, 0x98, 0x8b, 0xc8]);
        let indices = [0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xff, 0x98, 0x6b, 0xc0, 9,
            0x8b, 0xd0, 0x36, 0x8a, 0x45, 0xfe, 0x98];
        bytes.extend(indices);
        bytes.extend([0x48, 0x6b, 0xf8, 27, 3, 0xfa, 0x8a, 0x85, 3, 0x20, 0x98, 3, 0xc1, 0x8a, 0xc8]);
        bytes.extend(indices);
        bytes.extend([0x6b, 0xf8, 27, 3, 0xfa, 0x88, 0x8d, 3, 0x20]);
        bytes.resize(body + 137, 0x90);
        bytes.push(0xe9);
        bytes.extend((-(body as i16 + 140)).to_le_bytes());
        let mut ctx = clamp(0x7d, 0).ctx;
        ctx.body_end = bytes.len() as i64;
        ctx.program_gaps.insert(0x3000, 32);
        for case in 0..4 {
            let mut e = Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx.clone(), false);
            match case {
                1 => e.insns[39].raw[2] ^= 1,
                2 => e.jumpers.get_mut(&(body as i64)).unwrap().push(120),
                3 => e.insns[23].raw[0] = 0x40,
                _ => {}
            }
            if case == 0 {
                assert_eq!(e.indexed_byte_guard(0), Some(40));
                assert_eq!(e.found.conds[&0].1, "  while L1 >= ShortInt(L2) do");
                let lines = &e.found.flats[&(body as i64)].1;
                assert_eq!(lines[0], "  M2000_27_9[ShortInt(L2),ShortInt(Outer0080_L1),3] :=");
                assert_eq!(lines[1], "    ShortInt(M2000_27_9[ShortInt(L2) - 1,ShortInt(Outer0080_L1),3]) + S3000[ShortInt(Outer0080_L1)].V;");
                assert!(e.found.dropped.contains(&(e.insns.len() as i64 - 1)));
            } else {
                assert_eq!(e.outer_matrix_loop(0), None);
                assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
            }
        }
    }

    #[test]
    fn negation_requires_the_same_captured_index_and_field() {
        let address = [0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xff, 0x98, 0x8b, 0xf8, 0xd1, 0xe7];
        let mut bytes = address.to_vec();
        bytes.extend([0x8a, 0x85, 0, 0x20, 0x98, 0xf7, 0xd8, 0x8a, 0xd0]);
        bytes.extend(address);
        bytes.extend([0x88, 0x95, 0, 0x20, 0x90]);
        for change in [27, 35, 0] {
            let mut input = bytes.clone();
            if change != 0 { input[change] ^= 1; }
            let mut ctx = clamp(0x7d, 0).ctx;
            ctx.body_end = input.len() as i64;
            let mut e = Engine::new(disassemble_rs(&input, 0, &Default::default()), ctx, false);
            assert_eq!(e.indexed_byte_guard(0), (change == 0).then_some(15));
            if change == 0 {
                let cell = "S2000[ShortInt(Outer0080_L1)].V";
                assert_eq!(e.found.flats[&0].1, vec![format!("  {cell} := -{cell};")]);
            }
        }
    }

    #[test]
    fn signed_clamp_uses_the_captured_column() {
        for (branch, limit, comparison) in [(0x7d, 0, "< 0"), (0x7e, 64, "> 64")] {
            let mut e = clamp(branch, limit);
            assert_eq!(e.indexed_byte_guard(0), Some(21));
            let cell = "M2000_27_9[ShortInt(L2),ShortInt(Outer0080_L1),3]";
            assert_eq!(e.found.flats[&0].1, vec![
                format!("  if ShortInt({cell}) {comparison} then"),
                format!("    {cell} := {limit};"),
            ]);
            assert_eq!(e.ctx.index_views["M2000_27_9"], "array[0..3,0..2,0..8] of Byte absolute F2000");
        }
    }

    #[test]
    fn clamp_requires_same_address_limit_and_single_entry() {
        for case in 0..6 {
            let mut e = clamp(0x7d, 0);
            match case {
                0 => e.insns[12].raw[3] = 0xfe,
                1 => e.insns[20].raw[2] += 1,
                2 => e.insns[20].raw[4] = 1,
                3 => e.insns[10].branch_target = Some(0),
                4 => { e.label_addrs.insert(e.insns[11].addr); }
                _ => e.ctx.captured_local_views = false,
            }
            assert_eq!(e.outer_matrix_clamp(0), None);
            assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }
}
