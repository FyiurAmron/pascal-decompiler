//! Nonzero bounds folded into indexed DS displacements. See CHARIX,
//! BYTEIX and RANGE in probes/py/tconst_probe.py.
use crate::data_layout::DataItem;
use crate::s1a::{self, MoveBufTarget};
use crate::s1b::SpanCtx;
use crate::s6::MInsn;
use indexmap::IndexMap;
use std::collections::HashMap;

/// Counted immediate stores through a widened global counter.
/// See probes/py/global_byte_store.py.
pub(crate) struct ByteStore {
    pub counter: i64,
    pub base: i64,
    pub low: u8,
    pub high: u8,
    pub value: u8,
}

pub(crate) fn byte_store_loop(code: &[MInsn]) -> Option<ByteStore> {
    let &[0xc6, 6, a, b, low] = code.first()?.raw.as_slice() else { return None };
    let code = code.get(..9)?;
    let &[0xc6, 0x85, x, y, value] = code[6].raw.as_slice() else { return None };
    let &[0x80, 0x3e, c, d, high] = code[7].raw.as_slice() else { return None };
    let counter = i64::from(u16::from_le_bytes([a, b]));
    let base = i64::from(u16::from_le_bytes([x, y]));
    let end = base + i64::from(high);
    if [a, b] != [c, d] || low >= high || high > 127 || end > 65535
        || (base..=end).contains(&counter) || code[1].raw != [0xeb, 4]
        || code[2].raw != [0xfe, 6, a, b] || code[3].raw != [0xa0, a, b]
        || code[4].raw != [0x30, 0xe4] || code[5].raw != [0x8b, 0xf8]
        || code[8].raw != [0x75, 0xe9] || code.iter().any(|i| i.reloc)
        || code.windows(2).any(|p| p[0].end() != p[1].addr)
    {
        return None;
    }
    Some(ByteStore { counter, base, low, high, value })
}

impl SpanCtx {
    /// Word-indexed string length clears.
    pub(crate) fn string_clear_loop(&self, code: &[MInsn]) -> Option<String> {
        let code = code.get(..9)?;
        let &[0xc7, 6, a, b, low, 0] = code[0].raw.as_slice() else { return None };
        let &[0xb8, s, t] = code[3].raw.as_slice() else { return None };
        let &[0xc6, 0x85, x, y, 0] = code[6].raw.as_slice() else { return None };
        let &[0x83, 0x3e, c, d, high] = code[7].raw.as_slice() else { return None };
        if [a, b] != [c, d] || low == 0 || low >= high || high > 127
            || code[1].raw != [0xeb, 4] || code[2].raw != [0xff, 6, a, b]
            || code[4].raw != [0xf7, 0x26, a, b] || code[5].raw != [0x8b, 0xf8]
            || code[8].raw != [0x75, 0xe7] || code.iter().any(|i| i.reloc)
            || code.windows(2).any(|p| p[0].end() != p[1].addr)
        {
            return None;
        }
        let counter = i64::from(u16::from_le_bytes([a, b]));
        let base = i64::from(u16::from_le_bytes([x, y]));
        let stride = i64::from(u16::from_le_bytes([s, t]));
        let (count, size, kind, cap) = self.table_layouts.get(&base)?;
        let index = self.variables.get(&counter)?;
        let table = self.variables.get(&base)?;
        if *count <= i64::from(high) || *size != stride || kind != "string"
            || *cap != Some(stride - 1) || table.1 != "table"
            || !matches!(index.1.as_str(), "word" | "integer")
            || base + count * stride > 65536 || (base - 1..base + count * stride).contains(&counter)
        {
            return None;
        }
        let name = crate::s1b_help::var_text(self, counter, index);
        let dest = crate::s1b_help::var_text(self, base, table);
        Some(format!("  for {name} := {low} to {high} do {dest}[{name}] := '';"))
    }

    pub(crate) fn system_call(&self, ins: &MInsn, name: &str) -> bool {
        ins.far_call.is_some_and(|(seg, off)| self.system_seg == Some(seg)
            && self.helpers.get(&off).is_some_and(|helper| helper.name == name))
    }

    pub(crate) fn checked_bounds(&self, code: &[MInsn]) -> Option<(i32, i32)> {
        let [load, call] = code else { return None };
        let &[0xbf, a, b] = load.raw.as_slice() else { return None };
        if load.reloc || !self.system_call(call, "range_check") {
            return None;
        }
        let at = i64::from(u16::from_le_bytes([a, b]));
        match self.constants.get(&at)? {
            crate::pool_constants::PoolConstant::Bounds(lo, hi) => Some((*lo, *hi)),
            _ => None,
        }
    }
}

struct Loop {
    counter: i64,
    base: i64,
    lo: i64,
    width: i64,
    count: usize,
    checked: bool,
}

fn byte_loop(ctx: &SpanCtx, code: &[MInsn]) -> Option<Loop> {
    let &[0xc6, 6, a, b, low] = code.first()?.raw.as_slice() else { return None };
    let raw = |i: usize| code.get(i).map(|ins| ins.raw.as_slice());
    if raw(1)? != [0xeb, 4] || raw(2)? != [0xfe, 6, a, b]
        || raw(3)? != [0xa0, a, b] || raw(4)? != [0x30, 0xe4] || raw(5)? != [0x2d, low, 0] {
        return None;
    }
    let checked = raw(6)? == [0x71, 5];
    let save = if checked { 11 } else { 6 };
    let index = if checked { 17 } else { 9 };
    let &[0x88, reg, x, y] = raw(index + 1)? else { return None };
    let &[0x80, 0x3e, c, d, high] = raw(index + 2)? else { return None };
    let jump = code.get(index + 3)?;
    if low >= high || [a, b] != [c, d] || jump.raw.first() != Some(&0x75)
        || jump.branch_target != Some(code[2].addr)
        || raw(save + 1)? != raw(3)? || raw(save + 2)? != raw(4)? || raw(index)? != [0x8b, 0xf8]
        || code[..=index + 3].iter().any(|i| i.reloc && i.far_call.is_none()) {
        return None;
    }
    if checked {
        if !ctx.system_call(&code[7], "overflow_error") || raw(8)? != [0x99]
            || ctx.checked_bounds(&code[9..11])? != (0, 255)
            || raw(save)? != [0x8a, 0xc8] || reg != 0x8d || raw(14)? != [0x31, 0xd2]
            || ctx.checked_bounds(&code[15..17])? != (low.into(), high.into()) {
            return None;
        }
    } else if raw(save)? != [0x8a, 0xd0] || reg != 0x95 {
        return None;
    }
    Some(Loop {
        counter: u16::from_le_bytes([a, b]).into(),
        base: u16::from_le_bytes([x, y]).wrapping_add(low.into()).into(),
        lo: low.into(), width: i64::from(high - low) + 1, count: index + 4, checked,
    })
}

/// Require matching buffer evidence before claiming any filler. Keep
/// the same numeric subrange for the Byte and Char spellings.
pub(crate) fn bind(
    ctx: &mut SpanCtx, body: &[MInsn], items: &mut Vec<DataItem>, names: &HashMap<i64, String>,
) -> IndexMap<i64, i64> {
    let mut bounds = IndexMap::new();
    for (pos, first) in body.iter().enumerate() {
        let Some(info) = byte_loop(ctx, &body[pos..]) else { continue };
        let Loop { counter, base, lo, width, count, checked } = info;
        let end = body[pos + count - 1].end();
        if base % 2 != 0 || !items.iter().any(|(kind, at, size)| kind == "filler"
            && *at <= base && base + width <= at + size)
            || body.iter().any(|ins| ins.branch_target.is_some_and(|t| first.addr < t && t < end)
                && !(first.addr..end).contains(&ins.addr)) {
            continue;
        }
        let fill = body.iter().enumerate().any(|(at, ins)| {
            ins.raw.first() == Some(&0xbf) && matches!(
                s1a::fillchar_call(body, at as i64, names),
                Some(("global", MoveBufTarget::Addr(dst), size, _, len)) if dst == base && size == width
                    && body[at..].iter().take_while(|i| i.addr < ins.addr + len)
                        .last().is_some_and(|i| ctx.system_call(i, "fill_char"))
            )
        });
        if !fill { continue; }
        let Some((kind, _, _)) = items.iter_mut().find(|(kind, at, size)|
            *at == counter && *size == 1 && matches!(kind.as_str(), "byte" | "shortint")) else { continue };
        let Some((name, ty)) = ctx.variables.get_mut(&counter) else { continue };
        *kind = "byte".into();
        *ty = kind.clone();
        let array = format!("B{base:04X}");
        let store = format!("{array}[{name}] := {name} - {lo};");
        let line = if checked { format!("  {{$R+,Q+}} {store} {{$R-,Q-}}") } else { format!("  {store}") };
        ctx.indexed_stores.insert(body[pos + 3].addr, (count as i64 - 5, line));
        ctx.arrays.insert(base, (array, width));
        bounds.insert(base, lo);
        *items = crate::data_layout::carve_cells(std::mem::take(items), [(base, width)], "bytes");
    }
    bounds
}

/// TPC folds the lower bound into the displacement of `add di,offset`.
/// Accept a one-based table when its elements fill a whole gap up to
/// word alignment and the assignment passes the matching capacity.
pub(crate) fn string_arrays(items: &mut [DataItem], body: &[MInsn], ctx: &mut SpanCtx) {
    for (pos, ins) in body.iter().enumerate() {
        if ins.raw.first() != Some(&0xb8) { continue; }
        let Some((("global", index, 0, stride, base), 6)) = crate::m1::str_table_arm(body, pos as i64) else {
            continue;
        };
        let Some([size, push, call]) = body.get(pos + 6..pos + 9) else { continue };
        let Some((segment, offset)) = call.far_call else { continue };
        if !(2..=256).contains(&stride) || Some(segment) != ctx.system_seg
            || ctx.helpers.get(&offset).is_none_or(|helper| helper.name != "str_insert")
            || size.reloc || size.raw != [0xb8, (stride - 1) as u8, 0] || push.reloc || push.raw != [0x50]
            || ctx.variables.contains_key(&base)
            || ctx.variables.get(&index).is_none_or(|(_, kind)| !matches!(kind.as_str(), "integer" | "word"))
        {
            continue;
        }
        let start = base + stride;
        let Some((kind, _, bytes)) = items.iter_mut().find(|(kind, at, _)| kind == "filler" && *at == start) else {
            continue;
        };
        let count = *bytes / stride;
        // A constant-index reference may have split a longer array at a
        // string cell. Require the independent index variable as the end
        // boundary, not just a gap whose size happens to fit the stride.
        if start + *bytes != index || count < 2 || (count * stride + 1) & !1 != *bytes { continue; }
        let cap = stride - 1;
        *kind = format!("type:array[1..{count}] of string[{cap}]");
        let name = format!("G{start:04X}");
        for i in 1..=count {
            let at = base + i * stride;
            ctx.variables.insert(at, (format!("{name}[{i}]"), "string".into()));
            ctx.string_caps.insert(at, cap);
        }
        ctx.variables.insert(base, (name, "table".into()));
        ctx.table_layouts.insert(base, (count, stride, "string".into(), Some(cap)));
    }
}
