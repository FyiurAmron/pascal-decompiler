//! A sibling call reloading the same static link after indexing an
//! ancestor's matrix. The two SS pushes forward a Pointer by value.
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::{imul_immediate, own_name, ImulSource};
use crate::s6::MInsn;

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

    fn matrix_coords(&self, code: &[MInsn], target: i64) -> Option<String> {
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
        let matrix = self.matrix_name(load, stride(scale, ImulSource::Register(0))?, "Byte", target)?;
        Some(format!("{x} + {bias}, {y}, {matrix}[{z} + {y} - 1, {x}]"))
    }

    fn matrix_table(&self, code: &[MInsn], target: i64, hops: usize) -> Option<String> {
        let (x, y, sx, sy, pitch, kind, rest) = if code.first()?.raw.first() == Some(&0x8a) {
            let [x, ex, a, px, y, ey, b, py, y2, ey2, dx, x2, ex2, scale, rest @ ..] = code else { return None };
            if x.raw != x2.raw || y.raw != y2.raw || dx.raw != [0x8b, 0xd0]
                || [ex, ey, ey2, ex2].iter().any(|i| i.raw != [0x98])
                || px.raw != [0x50] || py.raw != [0x50]
            {
                return None;
            }
            let ("local", i, 1) = crate::s1a::index_counter_load(x)? else { return None };
            let ("local", j, 1) = crate::s1a::index_counter_load(y)? else { return None };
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
        let (x, kx) = self.ctx.frame_locals.get(&x)?;
        let (y, ky) = self.ctx.frame_locals.get(&y)?;
        if kx != kind || ky != kind || link(rest)? != hops {
            return None;
        }
        let [row, col, load, cbw, di, shl, push] = rest.get(hops..)? else { return None };
        let [0xff, 0xb5, lo, hi] = push.raw.as_slice() else { return None };
        let offset = i64::from(u16::from_le_bytes([*lo, *hi]));
        let (table, kind) = self.ctx.variables.get(&offset)?;
        let (_, 2, element, _) = self.ctx.table_layouts.get(&offset)? else { return None };
        if row.raw != [3, 0xf8] || col.raw != [3, 0xfa] || cbw.raw != [0x98]
            || di.raw != [0x8b, 0xf8] || shl.raw != [0xd1, 0xe7]
            || kind != "table" || element != "word"
        {
            return None;
        }
        let matrix = self.matrix_name(load, pitch, "ShortInt", target)?;
        let prefix = if self.ctx.local_tables.contains(&offset) { "" } else { &self.ctx.prefix };
        Some(format!("{x} * {sx}, {y} * {sy}, {prefix}{table}[{matrix}[{x}, {y}]]"))
    }

    pub(super) fn matrix_call(&self, pos: i64) -> Option<(i64, String)> {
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
        let mut caller = self.own_start()?;
        for _ in 0..hops {
            caller = *self.ctx.nested_owners.get(&caller)?;
        }
        if caller != *self.ctx.nested_owners.get(&target)? || (outer && hops != 1)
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
        let disp = ss(low, 0xff, 0x75)?;
        let (ptr, kind) = self.matrix_owner_local(target, -disp)?;
        if disp > -4 || ss(high, 0xff, 0x75)? != disp + 2 || kind != "pointer" {
            return None;
        }
        let args = if outer {
            self.matrix_coords(&code[..prefix], target)?
        } else {
            self.matrix_table(&code[..prefix], target, hops)?
        };
        let stop = self.take(pos, call.end() - code[0].addr)?;
        let line = format!("  {}({args}, {ptr});", own_name(&self.ctx, target));
        (line.len() <= STATEMENT_CAP).then_some((stop, line))
    }
}
