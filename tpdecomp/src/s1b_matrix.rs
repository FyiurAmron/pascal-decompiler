//! G+ indexed DS byte fields. TPC computes the inner subscript first,
//! saves its product in DX and adds that to the row offset in DI.

use crate::s1b::{Engine, SpanCtx, STATEMENT_CAP};
use crate::s1b_help::{imul_immediate, ImulSource};
use crate::s6::MInsn;
use indexmap::IndexMap;

#[path = "with_grid.rs"]
mod with_grid;
#[path = "matrix_field.rs"]
mod matrix_field;
#[path = "indexed_with.rs"]
mod indexed_with;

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

    // A single scaled subscript leaves DX free for the source byte.
    // For two-byte rows TPC doubles DI instead of multiplying AX.
    fn row_store(&mut self, value: Option<String>) -> Option<String> {
        let index = self.signed_index()?;
        let stride = if self.code.first()?.raw == [0x8b, 0xf8] {
            self.next()?;
            if self.next()?.raw != [0xd1, 0xe7] { return None; }
            2
        } else {
            self.scale(7)?
        };
        let (disp, rhs) = match (self.next()?.raw.as_slice(), value) {
            ([0x88, 0x95, disp @ ..], Some(rhs)) => (disp, rhs),
            ([0xc6, 0x85, disp @ .., literal], None) if stride == 2 => (disp, literal.to_string()),
            _ => return None,
        };
        let dest = self.field(disp, stride, None, index)?;
        Some(format!("  {dest} := {rhs};"))
    }

    fn statement(&mut self, engine: &Engine, pos: i64) -> Option<String> {
        if self.code.first()?.raw.first() == Some(&0xc4) {
            let leaf = engine.far_leaf(pos)?;
            if leaf.base.start != pos || leaf.end != pos + 2 || leaf.reg != 2
                || leaf.width != 1 || leaf.index.is_some() || leaf.disp < 0
            {
                return None;
            }
            let (name, view) = leaf.base.view?;
            let rhs = format!("Ord({name}[{}])", leaf.disp);
            self.views.insert(name, view);
            self.code = self.code.get(2..)?;
            return self.row_store(Some(rhs));
        }
        if let Some(depth) = engine.frame_disp(pos, 0x8a, 2) {
            let (name, kind) = self.ctx.frame_locals.get(&depth)?;
            if kind != "byte" || (depth <= 128) != (self.next()?.raw.len() == 3) {
                return None;
            }
            return self.row_store(Some(name.clone()));
        }
        if self.code.get(2)?.raw == [0x8b, 0xf8] {
            return self.row_store(None);
        }
        // CL may come from one or two dependent DS lookups, or from a
        // complete matrix read followed by a fresh destination calculation.
        let mut value = None;
        if matches!(imul_immediate(self.code.get(2)?)?, (7, ImulSource::Register(0), _)) {
            let subscript = self.signed_index()?;
            let stride = self.scale(7)?;
            let [0x8a, mode @ (0x85 | 0x8d), disp @ ..] = self.next()?.raw.as_slice() else { return None };
            let first = self.field(disp, stride, None, subscript)?;
            value = Some(if *mode == 0x8d {
                first
            } else {
                if self.next()?.raw != [0x98] { return None; }
                let stride = self.scale(7)?;
                let [0x8a, 0x8d, disp @ ..] = self.next()?.raw.as_slice() else { return None };
                self.field(disp, stride, None, format!("ShortInt({first})"))?
            });
        }
        let mut address = self.address()?;
        if let [0x8a, 0x95, disp @ ..] = self.code.first()?.raw.as_slice() {
            if value.is_some() { return None; }
            self.next()?;
            let (row, width, col, index) = address;
            let rhs = self.field(disp, row, Some((width, col)), index)?;
            return self.row_store(Some(rhs));
        }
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

    // DI still holds the static link after loading a captured adjustment.
    // The source address overwrites DI, so TPC reloads the link for the
    // destination. Only DEC AX differs between the two index calculations.
    fn previous_row_update(&self, reader: &mut Matrix<'_>, delta: &str) -> Option<Vec<String>> {
        let c = reader.code.get(..23)?;
        let op = match c[11].raw.as_slice() {
            [3, 0xc1] => "+",
            [0x2b, 0xc1] => "-",
            _ => return None,
        };
        let [0x8a, 0x85, lo, hi] = c[9].raw.as_slice() else { return None };
        if c[3].raw != [0x8b, 0xd0] || c[6].raw != [0x48] || c[8].raw != [3, 0xfa]
            || c[10].raw != [0x98] || c[12].raw != [0x8a, 0xc8] || c[13].raw != [0x8b, 0x7e, 4]
            || c[..6].iter().chain(&c[7..9]).zip(&c[14..22]).any(|(a, b)| a.raw != b.raw)
            || c[22].raw != [0x88, 0x8d, *lo, *hi]
        {
            return None;
        }
        let column = self.signed_capture(reader)?;
        let width = reader.scale(0)?;
        reader.code = &c[4..];
        let index = self.signed_capture(reader)?;
        reader.code = &c[7..];
        let row = reader.scale(7)?;
        let inner = Some((width, column));
        let disp = &c[9].raw[2..];
        let src = reader.field(disp, row, inner.clone(), format!("{index} - 1"))?;
        let dst = reader.field(disp, row, inner, index)?;
        let lines = vec![format!("  {dst} :="), format!("    ShortInt({src}) {op} {delta};")];
        lines.iter().all(|line| line.len() <= STATEMENT_CAP).then_some(lines)
    }

    pub(crate) fn outer_matrix_update(&mut self, pos: i64) -> Option<i64> {
        let c = self.insns.get(pos as usize..)?.get(..27)?;
        if c[0].raw != [0x8b, 0x7e, 4] || c[3].raw != [0x8b, 0xc8] || !self.ctx.g_plus || !self.has_link() {
            return None;
        }
        let end = c[26].end();
        let stop = self.take(pos, end - c[0].addr)?;
        if stop != pos + 27 { return None; }
        self.far_span(pos, stop)?;
        let mut reader = Matrix { ctx: &self.ctx, code: &c[1..], views: IndexMap::new() };
        let delta = self.signed_capture(&mut reader)?;
        reader.code = &c[4..];
        let lines = self.previous_row_update(&mut reader, &delta)?;
        let views = reader.views;
        self.ctx.index_views.extend(views);
        self.found.flats.insert(c[0].addr, (end, lines));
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
            || c[16].raw != c[0].raw || c[17].raw != c[9].raw || c[28].raw != [3, 0xc1]
        {
            return None;
        }
        let [0x8a, 0x85, lo, hi] = c[13].raw.as_slice() else { return None };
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
        let depth = self.frame_disp(pos + 4, 0x8a, 0)?;
        let (counter, ty) = self.ctx.frame_locals.get(&depth)?;
        if ty != "byte" || (depth <= 128) != (c[4].raw.len() == 3) { return None; }
        let mut reader = Matrix { ctx: &self.ctx, code: &c[1..], views: IndexMap::new() };
        let header = format!("  while {counter} >= {} do", self.signed_capture(&mut reader)?);
        reader.code = &c[9..];
        let column = self.signed_capture(&mut reader)?;
        let base = i64::from(u16::from_le_bytes([*lo, *hi]));
        let (delta, name, view) = self.ds_index_view(base, 2, 1, &column, "ShortInt", true)?;
        reader.code = &c[17..];
        let lines = self.previous_row_update(&mut reader, &delta)?;
        if header.len() > STATEMENT_CAP { return None; }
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

    fn signed_capture(&self, reader: &mut Matrix<'_>) -> Option<String> {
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
    }

    fn captured_matrix_field(&self, reader: &mut Matrix<'_>, disp: &[u8]) -> Option<String> {
        let column = self.signed_capture(reader)?;
        let width = reader.scale(0)?;
        if reader.next()?.raw != [0x8b, 0xd0] { return None; }
        let index = self.signed_capture(reader)?;
        let row = reader.scale(7)?;
        if reader.next()?.raw != [3, 0xfa] { return None; }
        reader.field(disp, row, Some((width, column)), index)
    }

    // TPC saves the threshold in BX and a signed table field in CX.
    // The three true edges skip a near jump over the then-body.
    pub(crate) fn outer_matrix_bounds(&mut self, pos: i64) -> Option<i64> {
        let c = self.insns.get(pos as usize..)?.get(..51)?;
        if c[0].raw != [0x8b, 0x7e, 4] || !self.ctx.g_plus || !self.has_link()
            || c[3].raw != [0x8b, 0xd8] || c[6].raw != [0x8b, 0xf8] || c[7].raw != [0xd1, 0xe7]
            || c[9].raw != [0x98] || c[10].raw != [0x8b, 0xc8] || c[11].raw != c[0].raw
            || c[12].raw != c[4].raw || c[21].raw != [0x98] || c[22].raw != [0x2b, 0xc1]
            || c[23].raw != [0x99] || c[24].raw != [0x31, 0xd0] || c[25].raw != [0x29, 0xd0]
            || c[26].raw != [0x3b, 0xc3] || c[50].raw.first() != Some(&0xe9)
        {
            return None;
        }
        let [0x8a, 0x85, lo, hi] = c[8].raw.as_slice() else { return None };
        let [0x8a, 0x85, disp @ ..] = c[20].raw.as_slice() else { return None };
        let bound = |start: usize| {
            if c[11..20].iter().zip(&c[start..]).any(|(a, b)| a.raw != b.raw) { return None; }
            let [0x80, 0xbd, field @ .., limit] = c[start + 9].raw.as_slice() else { return None };
            (field == disp).then_some(*limit as i8)
        };
        let low = bound(28)?;
        let high = bound(39)?;
        let body = c[50].end();
        let target = c[50].branch_target?;
        if target - body <= 127 || [(27usize, 0x7d), (38, 0x7c), (49, 0x7f)].iter().any(|&(i, op)| {
            c[i].raw.first() != Some(&op) || c[i].branch_target != Some(body)
        }) {
            return None;
        }
        self.far_span(pos, pos + 51)?;
        let mut reader = Matrix { ctx: &self.ctx, code: &c[1..], views: IndexMap::new() };
        let threshold = self.signed_capture(&mut reader)?;
        reader.code = &c[4..];
        let column = self.signed_capture(&mut reader)?;
        let base = i64::from(u16::from_le_bytes([*lo, *hi]));
        let (reference, name, view) = self.ds_index_view(base, 2, 1, &column, "ShortInt", true)?;
        reader.code = &c[12..];
        let cell = self.captured_matrix_field(&mut reader, disp)?;
        let views = reader.views;
        let text = format!("(Abs(ShortInt({cell}) -\n      {reference}) >= {threshold}) or\n    \
            (ShortInt({cell}) < {low}) or\n    (ShortInt({cell}) > {high})");
        let got = ("table".into(), 0, 0, true, 1, "jg".into(), target, body - c[0].addr);
        let stop = self.commit_cond(Some(got), pos, Some(&text))?;
        self.ctx.index_views.extend(views);
        self.ctx.index_views.insert(name, view);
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
        let mut reader = Matrix { ctx: &self.ctx, code: &code[1..9], views: IndexMap::new() };
        let cell = self.captured_matrix_field(&mut reader, disp)?;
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

    // Both CMP [DI+disp],imm8 and MOV AL,[DI+disp] use this row
    // calculation. The caller checks the access and owns the view.
    pub(crate) fn matrix_guard_field(&self, pos: i64, disp: &[u8]) -> Option<(String, (String, String))> {
        let code = self.insns.get(pos as usize..)?;
        let mut reader = Matrix { ctx: &self.ctx, code, views: IndexMap::new() };
        let index = reader.signed_index()?;
        let stride = reader.scale(7)?;
        let text = reader.field(disp, stride, None, index)?;
        Some((text, reader.views.pop()?))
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
        let line = reader.statement(self, pos)?;
        let used = &code[..code.len() - reader.code.len()];
        let stop = pos + used.len() as i64;
        self.far_span(pos, stop)?;
        if line.len() > STATEMENT_CAP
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

    #[test]
    fn signed_row_copies_reserve_dx_only_for_two_indices() {
        let row = b"\x8a\x46\xff\x98\x6b\xf8\x0d";
        let pair = b"\x8a\x46\xff\x98\x8b\xf8\xd1\xe7";
        let grid = b"\x8a\x46\xff\x98\x6b\xc0\x0d\x8b\xd0\x8a\x46\xfe\x98\x6b\xf8\x75\x03\xfa";
        let cases = [
            ([row.as_slice(), b"\x8a\x8d\x07\x01", grid, b"\x88\x8d\x08\x01"].concat(),
                "  M0100_117_13[ShortInt(J),ShortInt(I),8] := M0100_13[ShortInt(I),7];"),
            ([grid.as_slice(), b"\x8a\x95\x08\x01", pair, b"\x88\x95\x01\x01"].concat(),
                "  M0100_2[ShortInt(I),1] := M0100_117_13[ShortInt(J),ShortInt(I),8];"),
            ([pair.as_slice(), b"\xc6\x85\x00\x01\x01"].concat(),
                "  M0100_2[ShortInt(I),0] := 1;"),
            ([b"\x8a\x56\xfe".as_slice(), row, b"\x88\x95\x02\x01"].concat(),
                "  M0100_13[ShortInt(I),2] := J;"),
            ([b"\xc4\x7e\xfa\x26\x8a\x55\x03".as_slice(), row, b"\x88\x95\x0b\x01"].concat(),
                "  M0100_13[ShortInt(I),11] := Ord(Fields6[3]);"),
        ];
        for (bytes, expected) in cases {
            let mut ctx = SpanCtx { g_plus: true, body_end: bytes.len() as i64, ..Default::default() };
            ctx.program_gaps.insert(256, 234);
            for (depth, name, ty) in [(1, "I", "byte"), (2, "J", "byte"), (4, "Hi", "word"), (6, "Lo", "word")] {
                ctx.frame_locals.insert(depth, (name.into(), ty.into()));
            }
            let mut e = Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
            let stop = e.insns.len() as i64;
            let store = e.insns.last_mut().unwrap();
            store.raw[1] ^= 8;
            assert!(e.matrix_byte_store(0).is_none());
            assert!(e.ctx.index_views.is_empty());
            e.insns.last_mut().unwrap().raw[1] ^= 8;
            assert_eq!(e.attempt_byte_table_store(0), RowVerdict::Commit(stop));
            assert_eq!(e.found.flats[&0].1, [expected]);
        }
    }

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
    fn matrix_bounds_require_one_field_and_three_true_edges() {
        let address = [
            0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xff, 0x98, 0x6b, 0xc0, 9, 0x8b, 0xd0,
            0x36, 0x8a, 0x45, 0xfe, 0x98, 0x6b, 0xf8, 27, 3, 0xfa,
        ];
        let mut bytes = vec![
            0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xfe, 0x98, 0x8b, 0xd8,
            0x36, 0x8a, 0x45, 0xff, 0x98, 0x8b, 0xf8, 0xd1, 0xe7,
            0x8a, 0x85, 1, 0x30, 0x98, 0x8b, 0xc8,
        ];
        bytes.extend(address);
        bytes.extend([0x8a, 0x85, 3, 0x20, 0x98, 0x2b, 0xc1, 0x99, 0x31, 0xd0,
            0x29, 0xd0, 0x3b, 0xc3, 0x7d, 63]);
        bytes.extend(address);
        bytes.extend([0x80, 0xbd, 3, 0x20, 0xfe, 0x7c, 33]);
        bytes.extend(address);
        bytes.extend([0x80, 0xbd, 3, 0x20, 24, 0x7f, 3, 0xe9, 140, 0]);
        let body = bytes.len() as i64;
        bytes.resize(bytes.len() + 141, 0x90);
        let mut ctx = clamp(0x7d, 0).ctx;
        ctx.body_end = bytes.len() as i64;
        ctx.program_gaps.insert(0x3000, 32);
        for case in 0..6 {
            let mut e = Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx.clone(), false);
            match case {
                1 => e.insns[48].raw[2] ^= 1,
                2 => e.insns[38].branch_target = Some(body + 1),
                3 => e.insns[25].raw[1] ^= 1,
                4 => e.insns[40].raw[3] ^= 1,
                5 => e.insns[8].reloc = true,
                _ => {}
            }
            if case == 0 {
                assert_eq!(e.indexed_byte_guard(0), Some(51));
                let (target, text, start) = &e.found.conds[&0];
                assert_eq!((*target, *start), (body + 140, body));
                assert_eq!(text.matches("M2000_27_9[ShortInt(L2),ShortInt(Outer0080_L1),3]").count(), 3);
                assert!(text.contains("S3001.A[ShortInt(Outer0080_L1)].V) >= ShortInt(L2)"));
                assert!(text.contains(" < -2) or") && text.ends_with(" > 24) then"));
            } else {
                assert_eq!(e.outer_matrix_bounds(0), None);
                assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
            }
        }
    }

    #[test]
    fn captured_delta_updates_the_same_column_from_the_previous_row() {
        let indices = [0x36, 0x8a, 0x45, 0xff, 0x98, 0x6b, 0xc0, 9,
            0x8b, 0xd0, 0x36, 0x8a, 0x45, 0xfe, 0x98];
        for (opcode, op) in [(3, "+"), (0x2b, "-")] {
            let mut bytes = vec![0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xfd, 0x98, 0x8b, 0xc8];
            bytes.extend(indices);
            bytes.extend([0x48, 0x6b, 0xf8, 27, 3, 0xfa, 0x8a, 0x85, 3, 0x20, 0x98,
                opcode, 0xc1, 0x8a, 0xc8, 0x8b, 0x7e, 4]);
            bytes.extend(indices);
            bytes.extend([0x6b, 0xf8, 27, 3, 0xfa, 0x88, 0x8d, 3, 0x20]);
            let mut ctx = clamp(0x7d, 0).ctx;
            ctx.body_end = bytes.len() as i64;
            ctx.outer_frames.get_mut(&0).unwrap().insert(3, ("Delta".into(), "byte".into()));
            for case in 0..6 {
                let mut e = Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx.clone(), false);
                match case {
                    1 => e.insns[10].raw[0] = 0x40,
                    2 => e.insns[18].raw[3] = 0xfe,
                    3 => e.insns[26].raw[2] ^= 1,
                    4 => { e.label_addrs.insert(e.insns[17].addr); }
                    5 => e.insns[15].raw[1] = 0xc2,
                    _ => {}
                }
                if case == 0 {
                    assert_eq!(e.indexed_byte_guard(0), Some(27));
                    assert_eq!(e.found.flats[&0].1, vec![
                        "  M2000_27_9[ShortInt(L2),ShortInt(Outer0080_L1),3] :=".to_string(),
                        format!("    ShortInt(M2000_27_9[ShortInt(L2) - 1,ShortInt(Outer0080_L1),3]) {op} ShortInt(Delta);"),
                    ]);
                } else {
                    assert_eq!(e.outer_matrix_update(0), None);
                    assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
                }
            }
        }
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
