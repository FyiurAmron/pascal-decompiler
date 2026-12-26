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

    fn signed_local(&mut self) -> Option<String> {
        let ("frame", offset) = crate::s1a::byte_load(self.next()?)? else { return None };
        if offset >= 0 || self.next()?.raw != [0x98] {
            return None;
        }
        let (name, kind) = self.ctx.frame_locals.get(&-offset)?;
        match kind.as_str() {
            "byte" => Some(format!("ShortInt({name})")),
            "shortint" => Some(name.clone()),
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
        let column = self.signed_local()?;
        let width = self.scale(0)?;
        if self.next()?.raw != [0x8b, 0xd0] {
            return None;
        }
        let mut index = self.signed_local()?;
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
            let subscript = self.signed_local()?;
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
    pub(crate) fn matrix_byte_store(&mut self, pos: i64) -> Option<(i64, String)> {
        let code = self.insns.get(pos as usize..)?;
        let mut reader = Matrix { ctx: &self.ctx, code, views: IndexMap::new() };
        let line = reader.statement()?;
        let used = &code[..code.len() - reader.code.len()];
        let stop = pos + used.len() as i64;
        if line.len() > STATEMENT_CAP || used.iter().any(|i| i.reloc)
            || used[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
            || self.take(pos, used.last()?.end() - used[0].addr)? != stop
        {
            return None;
        }
        let views = reader.views;
        self.ctx.index_views.extend(views);
        Some((stop, line))
    }
}
