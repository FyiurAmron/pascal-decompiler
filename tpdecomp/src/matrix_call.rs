//! A sibling call reloading the same static link after indexing an
//! ancestor's matrix. The two SS pushes forward a Pointer by value.
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::{imul_immediate, own_name, ImulSource};
use crate::s6::MInsn;
use crate::index_expr::{self, Expr, LiveDi, Source, Widen};
use super::forward_pair::frame_push;

type Views = Vec<(String, String)>;

pub(super) fn ss(ins: &MInsn, op: u8, short: u8) -> Option<i64> {
    match ins.raw.as_slice() {
        [0x36, o, m, d] if *o == op && *m == short => Some(i64::from(*d as i8)),
        [0x36, o, m, l, h] if *o == op && *m == short + 0x40 => {
            let d = i16::from_le_bytes([*l, *h]);
            i8::try_from(d).is_err().then_some(i64::from(d))
        }
        _ => None,
    }
}

fn stride(ins: &MInsn, source: ImulSource) -> Option<i64> {
    let (0, operand, n) = imul_immediate(ins)? else { return None };
    (operand == source && n > 2 && !(n as u64).is_power_of_two()).then_some(n)
}

pub(super) fn link(code: &[MInsn]) -> Option<usize> {
    if code.first()?.raw != [0x8b, 0x7e, 4] {
        return None;
    }
    Some(1 + code[1..].iter().take_while(|i| i.raw == [0x36, 0x8b, 0x7d, 4]).count())
}

impl Engine {
    // The target's owner is also the ancestor supplying the arguments.
    // Reject a name hidden at any level between that frame and the call.
    fn matrix_owner_local(&self, target: i64, depth: i64) -> Option<&(String, String)> {
        let entry = self.ctx.outer_frames.get(&target)?.get(&depth)?;
        let mut caller = self.own_start()?;
        let owner = self.ctx.nested_owners.get(&target)?;
        if self.ctx.frame_locals.values().any(|v| v.0.eq_ignore_ascii_case(&entry.0)) {
            return None;
        }
        for _ in 0..self.ctx.nested_owners.len() {
            let parent = self.ctx.nested_owners.get(&caller)?;
            if parent == owner {
                return Some(entry);
            }
            if self.ctx.outer_frames.get(&caller)?.values().any(|v| v.0.eq_ignore_ascii_case(&entry.0)) {
                return None;
            }
            caller = *parent;
        }
        None
    }

    // Require a real matrix declaration, including its row pitch. A
    // one-dimensional padding array cannot supply this addressing mode.
    fn matrix_name(&self, load: &MInsn, pitch: i64, element: &str, target: i64) -> Option<String> {
        let depth = -ss(load, 0x8a, 0x45)?;
        let (name, ty) = self.matrix_owner_local(target, depth)?;
        let (bounds, kind) = ty.strip_prefix("array[")?.split_once("] of ")?;
        let (rows, cols) = bounds.split_once(',')?;
        let high = rows.trim().strip_prefix("0..")?.parse::<u16>().ok()?;
        let width = cols.trim().strip_prefix("0..")?.parse::<u16>().ok()?;
        (kind == element && i64::from(width) + 1 == pitch && (i64::from(high) + 1) * pitch <= depth)
            .then(|| name.clone())
    }

    fn matrix_read(
        &self, load: &MInsn, pitch: i64, target: i64, hops: usize, signed: bool,
        indices: &str, views: &mut Views,
    ) -> Option<String> {
        if signed {
            if let Some(name) = self.matrix_name(load, pitch, "ShortInt", target) {
                return Some(format!("{name}[{indices}]"));
            }
        }
        let name = if let Some(name) = self.matrix_name(load, pitch, "Byte", target) {
            name
        } else {
            let depth = -ss(load, 0x8a, 0x45)?;
            let grid = self.byte_grid_view(hops, depth, pitch).or_else(|| {
                self.grid_with_origin(hops, depth, pitch, true)
            })?;
            views.push((grid.name, grid.declaration));
            grid.expression
        };
        let read = format!("{name}[{indices}]");
        Some(if signed { format!("ShortInt({read})") } else { read })
    }

    fn matrix_coords(&self, code: &[MInsn], target: i64, views: &mut Views) -> Option<String> {
        let [base, x, zx, add, px, y, zy, py, x2, zx2, cx, y2, zy2, dx, z, zz, sum, dec,
            scale, row, col, load, push] = code else { return None };
        let [0x05, lo, hi] = add.raw.as_slice() else { return None };
        let bias = i16::from_le_bytes([*lo, *hi]);
        if base.raw != [0x8b, 0x7e, 4] || bias <= 2 || x.raw != x2.raw || y.raw != y2.raw
            || [zx, zy, zx2, zy2, zz].iter().any(|i| i.raw != [0x30, 0xe4])
            || [px, py, push].iter().any(|i| i.raw != [0x50])
            || cx.raw != [0x8b, 0xc8] || dx.raw != [0x8b, 0xd0] || sum.raw != [3, 0xc2]
            || dec.raw != [0x48] || row.raw != [3, 0xf8] || col.raw != [3, 0xf9]
        {
            return None;
        }
        let byte = |ins| {
            let (name, kind) = self.outer_local(ss(ins, 0x8a, 0x45)?)?;
            (kind == "byte").then_some(name)
        };
        let (x, y, z) = (byte(x)?, byte(y)?, byte(z)?);
        let read = self.matrix_read(load, stride(scale, ImulSource::Register(0))?, target, 1,
            false, &format!("{z} + {y} - 1, {x}"), views)?;
        Some(format!("{x} + {bias}, {y}, {read}"))
    }

    fn matrix_table(&self, code: &[MInsn], target: i64, hops: usize, views: &mut Views) -> Option<String> {
        let (x, y, sx, sy, pitch, kind, rest) = if code.first()?.raw.first() == Some(&0x8a) {
            let [x, ex, a, px, y, ey, b, py, y2, ey2, dx, x2, ex2, scale, rest @ ..] = code else { return None };
            if x.raw != x2.raw || y.raw != y2.raw || dx.raw != [0x8b, 0xd0]
                || [ex, ey, ey2, ex2].iter().any(|i| i.raw != [0x98])
                || px.raw != [0x50] || py.raw != [0x50]
            {
                return None;
            }
            let signed = |pair: &[MInsn]| {
                let parsed = index_expr::parse(pair, LiveDi::None)?;
                let Expr::Leaf(Source::Frame(d), Widen::Signed) = parsed.expr else { return None };
                (parsed.end == 2 && d < 0).then_some(-d)
            };
            let i = signed(&code[..2])?;
            let j = signed(&code[4..6])?;
            let ax = |ins| stride(ins, ImulSource::Register(0));
            (i, j, ax(a)?, ax(b)?, ax(scale)?, "shortint", rest)
        } else {
            let [a, px, b, py, dy, scale, rest @ ..] = code else { return None };
            let (0, ImulSource::Frame(x), _) = imul_immediate(a)? else { return None };
            let (0, ImulSource::Frame(y), _) = imul_immediate(b)? else { return None };
            let sx = stride(a, ImulSource::Frame(x))?;
            let sy = stride(b, ImulSource::Frame(y))?;
            let pitch = stride(scale, ImulSource::Frame(x))?;
            let [0x8b, 0x56, d] = dy.raw.as_slice() else { return None };
            if px.raw != [0x50] || py.raw != [0x50] || i64::from(*d as i8) != y || x >= 0 || y >= 0 {
                return None;
            }
            (-x, -y, sx, sy, pitch, "word", rest)
        };
        let coordinate = |depth| {
            let (name, ty) = self.ctx.frame_locals.get(&depth)?;
            match (kind, ty.as_str()) {
                ("shortint", "byte") => Some(format!("ShortInt({name})")),
                _ if ty == kind => Some(name.clone()),
                _ => None,
            }
        };
        let (x, y) = (coordinate(x)?, coordinate(y)?);
        if link(rest)? != hops {
            return None;
        }
        let [row, col, load, cbw, di, shl, push] = rest.get(hops..)? else { return None };
        let [0xff, 0xb5, lo, hi] = push.raw.as_slice() else { return None };
        let offset = i64::from(u16::from_le_bytes([*lo, *hi]));
        if row.raw != [3, 0xf8] || col.raw != [3, 0xfa] || cbw.raw != [0x98]
            || di.raw != [0x8b, 0xf8] || shl.raw != [0xd1, 0xe7]
        {
            return None;
        }
        let index = self.matrix_read(load, pitch, target, hops, true, &format!("{x}, {y}"), views)?;
        let read = if let Some((_, width, element, _)) = self.ctx.table_layouts.get(&offset) {
            let (table, kind) = self.ctx.variables.get(&offset)?;
            if *width != 2 || kind != "table" || element != "word" {
                return None;
            }
            let prefix = if self.ctx.local_tables.contains(&offset) { "" } else { &self.ctx.prefix };
            format!("{prefix}{table}[{index}]")
        } else {
            let (expr, name, view) = self.ds_index_view(offset, 2, 1, &index, "Word", true)?;
            views.push((name, view));
            expr
        };
        Some(format!("{x} * {sx}, {y} * {sy}, {read}"))
    }

    pub(super) fn matrix_call(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || !self.has_link() || self.ctx.nested_owners.is_empty() {
            return None;
        }
        let code = self.insns.get(pos as usize..)?;
        let (outer, prefix) = match code.first()?.raw.as_slice() {
            [0x8b, 0x7e, 4] => (true, 23),
            [0x8a, ..] => (false, 21 + link(code.get(14..)?)?),
            [0x69 | 0x6b, ..] => (false, 13 + link(code.get(6..)?)?),
            _ => return None,
        };
        let hops = link(code.get(prefix..)?)?;
        let end = prefix + hops + 4;
        let code = code.get(..end)?;
        let [high, low, di, call] = &code[prefix + hops..] else { return None };
        let target = call.branch_target?;
        let mut child = self.own_start()?;
        for _ in 1..hops {
            child = *self.ctx.nested_owners.get(&child)?;
        }
        if self.ctx.nested_owners.get(&child)? != self.ctx.nested_owners.get(&target)? || (outer && hops != 1)
            || !matches!(call.raw.as_slice(), [0xe8, _, _]) || di.raw != [0x57]
            || self.ctx.results.contains_key(&target) || self.ctx.constructors.contains(&target)
            || self.ret_of.get(&target) != Some(&12)
            || code.iter().any(|i| i.reloc) || code.windows(2).any(|p| p[0].end() != p[1].addr
                || self.label_addrs.contains(&p[1].addr) || self.jumpers.contains_key(&p[1].addr))
        {
            return None;
        }
        let slots = self.ctx.params.get(&target)?;
        let value = if outer { "Byte" } else { "Word" };
        if slots.len() != 5 || slots.iter().zip([(14, "Word"), (12, "Word"), (10, value),
            (6, "Pointer"), (4, "Word")]).any(|(s, (offset, kind))| {
                s.offset != offset || s.typename != kind || s.is_var || s.is_result
                    || s.is_link != (offset == 4) || s.size != if offset == 6 { 4 } else { 2 }
            })
        {
            return None;
        }
        // A var Word dereference emits LES and PUSH ES/DI. Two SS
        // pushes instead require a Pointer value, even for a Byte payload.
        let disp = frame_push(low, true)?;
        // Both children name the same owner. A sibling may be the only
        // source of its frame. Never bypass a failed lookup in a known
        // frame or accept conflicting declarations for the forwarded pair.
        let (ptr, kind) = if let Some(frame) = self.ctx.outer_frames.get(&child) {
            if let Some(other) = self.ctx.outer_frames.get(&target).and_then(|f| f.get(&-disp)) {
                if frame.get(&-disp)? != other {
                    return None;
                }
            }
            self.ancestor_local(hops, disp)?
        } else {
            self.matrix_owner_local(target, -disp)?.clone()
        };
        if disp > -4 || frame_push(high, true)? != disp + 2 || kind != "pointer" {
            return None;
        }
        let mut views = Vec::new();
        let args = if outer {
            self.matrix_coords(&code[..prefix], target, &mut views)?
        } else {
            self.matrix_table(&code[..prefix], target, hops, &mut views)?
        };
        let stop = self.take(pos, call.end() - code[0].addr)?;
        let line = format!("  {}({args}, {ptr});", own_name(&self.ctx, target));
        let lines = if line.len() > STATEMENT_CAP {
            // Both coordinates are scalar products or simple sums.
            let split = line.match_indices(", ").nth(1)?.0 + 1;
            vec![line[..split].to_owned(), format!("    {}", &line[split + 1..])]
        } else {
            vec![line]
        };
        if lines.iter().any(|line| line.len() > STATEMENT_CAP) {
            return None;
        }
        self.ctx.index_views.extend(views);
        self.consumed.extend(pos..stop);
        self.found.flats.insert(code[0].addr, (call.end(), lines));
        Some(stop)
    }
}

#[cfg(all(test, not(feature = "python")))]
#[path = "../../tests/native_helpers/matrix_calls.rs"]
mod tests;
