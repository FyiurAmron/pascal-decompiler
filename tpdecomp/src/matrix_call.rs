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
        let captured = code.first()?.raw == [0x8b, 0x7e, 4];
        let (x, y, sx, sy, pitch, kind, rest) = if captured {
            // DI already names the parent for both products and stays
            // live through the row and column additions.
            let [_, a, px, b, py, dy, scale, rest @ ..] = code else { return None };
            let (0, ImulSource::Outer(x), _) = imul_immediate(a)? else { return None };
            let (0, ImulSource::Outer(y), _) = imul_immediate(b)? else { return None };
            if hops != 1 || x > -2 || y > -2 || px.raw != [0x50] || py.raw != [0x50]
                || ss(dy, 0x8b, 0x55)? != y
            {
                return None;
            }
            let sx = stride(a, ImulSource::Outer(x))?;
            let sy = stride(b, ImulSource::Outer(y))?;
            let pitch = stride(scale, ImulSource::Outer(x))?;
            (-x, -y, sx, sy, pitch, "word", rest)
        } else if code.first()?.raw.first() == Some(&0x8a) {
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
        let coordinate = |depth: i64| {
            if captured {
                return self.cell_scalar(1, -depth);
            }
            let (name, ty) = self.ctx.frame_locals.get(&depth)?;
            match (kind, ty.as_str()) {
                ("shortint", "byte") => Some(format!("ShortInt({name})")),
                _ if ty == kind => Some(name.clone()),
                _ => None,
            }
        };
        let (x, y) = (coordinate(x)?, coordinate(y)?);
        let rest = if captured {
            rest
        } else {
            if link(rest)? != hops { return None; }
            rest.get(hops..)?
        };
        let read = self.matrix_lookup(rest, target, hops, pitch, &format!("{x}, {y}"), false, views)?;
        Some(format!("{x} * {sx}, {y} * {sy}, {read}"))
    }

    fn signed_local_product(part: &[MInsn]) -> Option<Expr> {
        let parsed = index_expr::parse(part, LiveDi::None)?;
        let Expr::Scale(inner, _) = &parsed.expr else { return None };
        if parsed.end != 3 || parsed.reg != 0 || parsed.uses_dx || parsed.uses_si
            || !matches!(**inner, Expr::Leaf(Source::Frame(d), Widen::Signed) if d < 0)
        {
            return None;
        }
        Some(parsed.expr)
    }

    pub(super) fn matrix_cell_indices(code: &[MInsn]) -> Option<(Expr, Expr)> {
        code.get(..10)?;
        let column = Self::signed_local_product(&code[..3])?;
        let row = Self::signed_local_product(&code[4..7])?;
        if code[3].raw != [0x8b, 0xd0] || code[7].raw != [0x8b, 0x7e, 4]
            || code[8].raw != [3, 0xf8] || code[9].raw != [3, 0xfa]
        {
            return None;
        }
        Some((row, column))
    }

    // Each push recomputes the full address, including the link. TPC
    // pushes a Word directly, but reads a Byte into AL before PUSH AX.
    // Require independently declared fields of the same packed cell.
    fn pushed_cells(&self, code: &[MInsn], bytes: bool) -> Option<(String, (i64, String))> {
        let (row, column) = Self::matrix_cell_indices(code)?;
        let count = if bytes { 12 } else { 11 };
        let mut key = None;
        let mut args = Vec::new();
        for part in code.chunks(count) {
            if part.len() != count || part[..10].iter().zip(code).any(|(a, b)| a.raw != b.raw) {
                return None;
            }
            let (disp, width) = if bytes {
                if part[11].raw != [0x50] { return None }
                (ss(&part[10], 0x8a, 0x45)?, 1)
            } else {
                (frame_push(&part[10], true)?, 2)
            };
            let (field, owner) = self.unit_index_cell(1, disp, width, &row, &column)?;
            if key.as_ref().is_some_and(|prior| prior != &owner) { return None; }
            key = Some(owner);
            args.push(field);
        }
        Some((args.join(",\n    "), key?))
    }

    // The column survives the second cell calculation in CX: DX is
    // occupied by the inner column. All four addresses must agree.
    fn matrix_cell_args(&self, code: &[MInsn], target: i64, views: &mut Views)
        -> Option<(String, (i64, String))>
    {
        let (row, column) = Self::matrix_cell_indices(code)?;
        if [12usize, 24, 35].iter().any(|&i| {
            code[i..i + 10].iter().zip(code).any(|(a, b)| a.raw != b.raw)
        })
            || code[11].raw != [0x50] || code[23].raw != [0x50] || code[46].raw != [0x8b, 0x7e, 4]
        {
            return None;
        }
        let product = |ins: &MInsn| {
            let (0, ImulSource::Outer(d), _) = imul_immediate(ins)? else { return None };
            Some((d, stride(ins, ImulSource::Outer(d))?))
        };
        let (x, sx) = product(&code[10])?;
        let (y, sy) = product(&code[22])?;
        let pitch = stride(&code[45], ImulSource::Outer(x))?;
        if ss(&code[34], 0x8b, 0x4d)? != y { return None; }
        let (x, key) = self.unit_index_cell(1, x, 2, &row, &column)?;
        let (y, other) = self.unit_index_cell(1, y, 2, &row, &column)?;
        if key != other { return None; }
        let indices = format!("\n    {x},\n    {y}");
        let read = self.matrix_lookup(&code[47..], target, 1, pitch, &indices, true, views)?;
        Some((format!("{x} * {sx},\n    {y} * {sy},\n    {read}"), key))
    }

    fn matrix_lookup(&self, rest: &[MInsn], target: i64, hops: usize, pitch: i64,
        indices: &str, saved_cx: bool, views: &mut Views) -> Option<String>
    {
        let [row, col, load, cbw, di, shl, push] = rest else { return None };
        let [0xff, 0xb5, lo, hi] = push.raw.as_slice() else { return None };
        let base = u16::from_le_bytes([*lo, *hi]);
        let offset = i64::from(base);
        if row.raw != [3, 0xf8] || col.raw != [3, if saved_cx { 0xf9 } else { 0xfa }] || cbw.raw != [0x98]
            || di.raw != [0x8b, 0xf8] || shl.raw != [0xd1, 0xe7]
        {
            return None;
        }
        let index = self.matrix_read(load, pitch, target, hops, true, indices, views)?;
        let read = if let Some((_, width, element, _)) = self.ctx.table_layouts.get(&offset) {
            let (table, kind) = self.ctx.variables.get(&offset)?;
            if *width != 2 || kind != "table" || element != "word" {
                return None;
            }
            let prefix = if self.ctx.local_tables.contains(&offset) { "" } else { &self.ctx.prefix };
            format!("{prefix}{table}[{index}]")
        } else {
            // A folded lower bound can put the displacement before the
            // first DS filler, just as for a scalar signed subscript.
            let (expr, name, view) = self.lookup_view(base, 1, &index)?;
            views.push((name, view));
            expr
        };
        Some(read)
    }

    // A row passed by address to a string formal includes its length byte.
    // TPC folds the one-based lower bound into ADD DI,disp after scaling.
    fn matrix_string_row(&self, code: &[MInsn], views: &mut Views) -> Option<String> {
        let [literal, coords @ .., z, zz, sum, dec, scale, row, bias, seg, ptr] =
            code else { return None };
        // A local coordinate delays the parent link until after MOV DX,AX.
        // A captured coordinate needs that same link before its first load.
        let (y, zy, push, y2, zy2, dx, local) = match coords {
            [base, y, zy, push, y2, zy2, dx] if base.raw == [0x8b, 0x7e, 4] =>
                (y, zy, push, y2, zy2, dx, false),
            [y, zy, push, y2, zy2, dx, base] if base.raw == [0x8b, 0x7e, 4] =>
                (y, zy, push, y2, zy2, dx, true),
            _ => return None,
        };
        let [0x6a, x @ 0..=127] = literal.raw.as_slice() else { return None };
        let [0x81, 0xc7, lo, hi] = bias.raw.as_slice() else { return None };
        let depth = -i64::from(i16::from_le_bytes([*lo, *hi]));
        let pitch = stride(scale, ImulSource::Register(0))?;
        if y.raw != y2.raw || push.raw != [0x50]
            || [zy, zy2, zz].iter().any(|i| i.raw != [0x30, 0xe4])
            || dx.raw != [0x8b, 0xd0] || sum.raw != [3, 0xc2] || dec.raw != [0x48]
            || row.raw != [3, 0xf8] || seg.raw != [0x16] || ptr.raw != [0x57]
            || depth <= 128 || pitch > 256
        {
            return None;
        }
        let byte = |ins| {
            let (name, kind) = self.ancestor_local(1, ss(ins, 0x8a, 0x45)?)?;
            (kind == "byte").then_some(name)
        };
        let y = if local {
            let ("local", offset, 1) = crate::s1a::index_counter_load(y)? else { return None };
            let (name, kind) = self.ctx.frame_locals.get(&offset)?;
            if kind != "byte" || (offset <= 128) != (y.raw.len() == 3) { return None; }
            name.clone()
        } else {
            byte(y)?
        };
        let z = byte(z)?;
        let name = self.outer_string_view(depth, pitch, views)?;
        Some(format!("{x}, {y}, {name}[{z} + {y} - 1]"))
    }

    pub(super) fn outer_string_view(&self, depth: i64, pitch: i64, views: &mut Views) -> Option<String> {
        if let Some(name) = self.outer_string_array(1, depth, pitch) {
            return Some(name);
        }
        if !(3..=256).contains(&pitch) || (pitch as u64).is_power_of_two() {
            return None;
        }
        let (name, decl) = self.outer_string_alias(depth, pitch)?;
        views.push((name.clone(), decl));
        Some(name)
    }

    pub(super) fn outer_string_alias(&self, depth: i64, pitch: i64) -> Option<(String, String)> {
        let (anchor, size) = self.ctx.outer_buffers.get(&self.own_start()?)?.get(&(depth - pitch))?;
        let rows = size / pitch;
        if rows < 2 || self.ctx.frame_buffers.values().any(|v| v.0.eq_ignore_ascii_case(anchor))
            || self.ctx.frame_locals.values().any(|v| v.0.eq_ignore_ascii_case(anchor))
        {
            return None;
        }
        let name = format!("OuterStrings{depth}x{pitch}");
        let ty = format!("array[1..{rows}] of string[{}]", pitch - 1);
        let decl = crate::ancestor_arrays::absolute_view(&ty, anchor);
        if self.ctx.index_views.get(&name).is_some_and(|prior| prior != &decl) {
            return None;
        }
        Some((name, decl))
    }

    // Two frame products followed by an independent signed byte index.
    // DI holds the doubled subscript until the static link is reloaded.
    fn indexed_product_args(&self, code: &[MInsn], views: &mut Views) -> Option<String> {
        let [a, px, b, py, _, _, di, shl, push] = code else { return None };
        let product = |ins: &MInsn| {
            let (0, ImulSource::Frame(d), scale) = imul_immediate(ins)? else { return None };
            if d >= 0 || scale <= 6 || (scale as u64).is_power_of_two() { return None; }
            let name = self.render_index_expr(&Expr::Leaf(Source::Frame(d), Widen::Word))?;
            Some(format!("{name} * {scale}"))
        };
        let (x, y) = (product(a)?, product(b)?);
        let parsed = index_expr::parse(&code[4..8], LiveDi::None)?;
        let Expr::Scale(inner, 2) = parsed.expr else { return None };
        if px.raw != [0x50] || py.raw != [0x50] || parsed.end != 4 || parsed.reg != 7
            || di.raw != [0x8b, 0xf8] || shl.raw != [0xd1, 0xe7]
            || !matches!(*inner, Expr::Leaf(Source::Frame(d), Widen::Signed) if d < 0)
        {
            return None;
        }
        let &[0xff, 0xb5, lo, hi] = push.raw.as_slice() else { return None };
        let index = self.render_index_expr(&inner)?;
        let (read, name, view) = self.lookup_view(u16::from_le_bytes([lo, hi]), 1, &index)?;
        views.push((name, view));
        Some(format!("{x}, {y}, {read}"))
    }

    fn signed_product_pair(&self, code: &[MInsn]) -> Option<String> {
        let product = |part: &[MInsn]| {
            if part[3].raw != [0x50] { return None; }
            stride(&part[2], ImulSource::Register(0))?;
            self.render_index_expr(&Self::signed_local_product(&part[..3])?)
        };
        Some(format!("{}, {}", product(code.get(..4)?)?, product(code.get(4..8)?)?))
    }

    fn direct_word_arg(&self, push: &MInsn, views: &mut Views) -> Option<String> {
        let &[0xff, 0x36, lo, hi] = push.raw.as_slice() else { return None };
        let offset = i64::from(u16::from_le_bytes([lo, hi]));
        let (expr, name, view) = self.ds_index_view(offset, 2, 1, "0", "Word", true)?;
        views.push((name, view));
        Some(expr)
    }

    // Each PUSH recomputes DI from the same signed local. Fold the
    // constant row into the lower bound and keep only complete rows.
    fn local_word_args(&self, pos: i64, code: &[MInsn], views: &mut Views) -> Option<String> {
        let depth = self.frame_disp(pos, 0x8a, 0)?;
        let (index, kind) = self.ctx.frame_locals.get(&depth)?;
        let (7, ImulSource::Register(0), pitch) = imul_immediate(&code[2])? else { return None };
        if kind != "byte" || (depth <= 128) != (code[0].raw.len() == 3)
            || pitch < 6 || pitch % 2 != 0 || (pitch as u64).is_power_of_two()
            || code[1].raw != [0x98]
        {
            return None;
        }
        let mut args = Vec::new();
        let mut chunks = code.chunks_exact(4);
        for arg in &mut chunks {
            if !arg[..3].iter().zip(code).all(|(a, b)| a.raw == b.raw) {
                return None;
            }
            let disp = match arg[3].raw.as_slice() {
                &[0xff, 0x73, d @ 128..=255] => i64::from(d as i8),
                &[0xff, 0xb3, lo, hi] => {
                    let d = i16::from_le_bytes([lo, hi]);
                    if d >= -128 { return None; }
                    i64::from(d)
                }
                _ => return None,
            };
            let (&base, (anchor, size)) = self.ctx.frame_buffers.iter()
                .find(|(base, (_, size))| (0..*size - 1).contains(&(**base + disp)))?;
            let offset = base + disp;
            let low = -(offset / pitch);
            let high = low + size / pitch - 1;
            if high < 0 || offset % 2 != 0 { return None; }
            let name = format!("Words{}x{pitch}", base + low * pitch);
            let view = format!("array[{low}..{high},0..{}] of Word absolute {anchor}", pitch / 2 - 1);
            if self.ctx.index_views.get(&name).is_some_and(|old| old != &view)
                || views.iter().any(|(n, v)| n != &name || v != &view)
            {
                return None;
            }
            args.push(format!("{name}[ShortInt({index}),{}]", offset % pitch / 2));
            if views.is_empty() { views.push((name, view)); }
        }
        if let [push] = chunks.remainder() {
            args.push(self.direct_word_arg(push, views)?);
        }
        matches!((code.len(), args.len()), (8, 2) | (9 | 12, 3)).then(|| args.join(", "))
    }

    // A child receives BP directly; a sibling needs the parent's frame.
    fn coordinate_call(&mut self, pos: i64, prefix: usize) -> Option<i64> {
        let child = prefix == 24;
        let code = self.insns.get(pos as usize..)?.get(..prefix + if child { 2 } else { 3 })?;
        let caller = self.own_start()?;
        let (owner, kind, call) = match &code[prefix..] {
            [bp, call] if bp.raw == [0x55] => (caller, "Byte", call),
            [base, di, call] if base.raw == [0x8b, 0x7e, 4] && di.raw == [0x57] =>
                (*self.ctx.nested_owners.get(&caller)?, "Integer", call),
            _ => return None,
        };
        let target = call.branch_target?;
        if !matches!(call.raw.as_slice(), [0xe8, _, _])
            || self.ctx.nested_owners.get(&target)? != &owner
            || self.ctx.results.contains_key(&target) || self.ctx.constructors.contains(&target)
            || self.ret_of.get(&target) != Some(&6)
        {
            return None;
        }
        let slots = self.ctx.params.get(&target)?;
        if slots.len() != 3 || slots.iter().zip([8, 6, 4]).any(|(s, offset)| {
            s.offset != offset || s.size != 2 || s.is_var || s.is_result || s.is_link != (offset == 4)
                || s.typename != if offset == 4 { "Word" } else { kind }
        }) {
            return None;
        }
        self.far_span(pos, pos + code.len() as i64)?;
        let mut views = Vec::new();
        let mut array = None;
        let args = if matches!(prefix, 22 | 24) {
            let (args, key) = self.pushed_cells(&code[..prefix], child)?;
            array = Some(key);
            args
        } else if code[3].raw == [0x50] {
            self.signed_product_pair(code)?
        } else {
            self.local_word_args(pos, &code[..prefix], &mut views)?
        };
        let line = format!("  {}({args});", own_name(&self.ctx, target));
        if line.lines().any(|s| s.len() > STATEMENT_CAP) { return None; }
        let stop = self.take(pos, call.end() - code[0].addr)?;
        self.found.array_refs.extend(array);
        self.ctx.index_views.extend(views);
        self.consumed.extend(pos..stop);
        self.found.flats.insert(code[0].addr, (call.end(), line.lines().map(str::to_owned).collect()));
        Some(stop)
    }

    pub(super) fn matrix_call(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || !self.has_link() || self.ctx.nested_owners.is_empty() {
            return None;
        }
        let code = self.insns.get(pos as usize..)?;
        let cells = code.first()?.raw.first() == Some(&0x8a) && code.get(3)?.raw == [0x8b, 0xd0];
        let direct = cells && frame_push(code.get(10)?, true).is_some();
        if cells && ss(&code[10], 0x8a, 0x45).is_some() {
            return self.coordinate_call(pos, 24);
        }
        if code[0].raw.first() == Some(&0x8a) {
            let prefix = if direct { 22 } else { 8 };
            if code.get(prefix)?.raw == [0x8b, 0x7e, 4] && code.get(prefix + 1)?.raw == [0x57] {
                return self.coordinate_call(pos, prefix);
            }
        }
        let (value, prefix) = match code.first()?.raw.as_slice() {
            [0x6a, _] => ("string", 17),
            [0x8b, 0x7e, 4] if matches!(code.get(1)?.raw.as_slice(), [0x36, 0x69 | 0x6b, ..]) => ("Word", 14),
            [0x8b, 0x7e, 4] => ("Byte", 23),
            [0x8a, ..] if matches!(code.get(3)?.raw.as_slice(), [0xff, 0x73 | 0xb3, ..]) => {
                ("Word", if code.get(8)?.raw.first() == Some(&0xff) { 9 } else { 12 })
            }
            [0x8a, ..] if direct => ("Word", 33),
            [0x8a, ..] if cells => ("Word", 54),
            [0x8a, ..] if code[3].raw == [0x50] && code.get(8)?.raw.starts_with(&[0xff, 0x36]) => ("Word", 9),
            [0x8a, ..] => ("Word", 21 + link(code.get(14..)?)?),
            [0x69 | 0x6b, ..] if code.get(4)?.raw.first() == Some(&0x8a) => ("Word", 9),
            [0x69 | 0x6b, ..] => ("Word", 13 + link(code.get(6..)?)?),
            _ => return None,
        };
        let outer = value != "Word";
        let string_row = value == "string";
        let extra = if string_row { 2 } else { 0 };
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
            || self.ret_of.get(&target) != Some(&(12 + extra))
            || code.iter().any(|i| i.reloc) || code.windows(2).any(|p| p[0].end() != p[1].addr
                || self.label_addrs.contains(&p[1].addr) || self.jumpers.contains_key(&p[1].addr))
        {
            return None;
        }
        let slots = self.ctx.params.get(&target)?;
        let local = matches!(prefix, 9 | 12);
        if slots.len() != 5 || slots.iter().zip([(14 + extra, "Word"), (12 + extra, "Word"), (10, value),
            (6, "Pointer"), (4, "Word")]).any(|(s, (offset, kind))| {
                let signed_coord = (local || direct || (!cells && code[0].raw.first() == Some(&0x8a)))
                    && offset >= 12 && s.typename == "Integer";
                s.offset != offset || (!signed_coord && s.typename != kind) || s.is_var || s.is_result
                    || s.is_link != (offset == 4) || s.size != if offset == 6 || kind == "string" { 4 } else { 2 }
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
        let mut array = None;
        let args = if cells {
            if hops != 1 { return None; }
            self.far_span(pos, pos + end as i64)?;
            let (args, key) = if direct {
                self.pushed_cells(&code[..prefix], false)?
            } else {
                self.matrix_cell_args(&code[..prefix], target, &mut views)?
            };
            array = Some(key);
            args
        } else if local {
            self.far_span(pos, pos + end as i64)?;
            if code[0].raw[0] == 0x8a && code[3].raw == [0x50] {
                // A constant table subscript folds into a direct DS push.
                format!("{}, {}", self.signed_product_pair(code)?, self.direct_word_arg(&code[8], &mut views)?)
            } else if code[0].raw[0] == 0x8a {
                self.local_word_args(pos, &code[..prefix], &mut views)?
            } else {
                self.indexed_product_args(&code[..prefix], &mut views)?
            }
        } else if string_row {
            self.matrix_string_row(&code[..prefix], &mut views)?
        } else if outer {
            self.matrix_coords(&code[..prefix], target, &mut views)?
        } else {
            self.matrix_table(&code[..prefix], target, hops, &mut views)?
        };
        let stop = self.take(pos, call.end() - code[0].addr)?;
        let line = format!("  {}({args}, {ptr});", own_name(&self.ctx, target));
        let lines = if array.is_some() {
            line.lines().map(str::to_owned).collect()
        } else if line.len() > STATEMENT_CAP {
            // Both coordinates are scalar products or simple sums.
            let split = line.match_indices(", ").nth(1)?.0 + 1;
            vec![line[..split].to_owned(), format!("    {}", &line[split + 1..])]
        } else {
            vec![line]
        };
        if lines.iter().any(|line| line.len() > STATEMENT_CAP) {
            return None;
        }
        self.found.array_refs.extend(array);
        self.ctx.index_views.extend(views);
        self.consumed.extend(pos..stop);
        self.found.flats.insert(code[0].addr, (call.end(), lines));
        Some(stop)
    }
}

#[cfg(all(test, not(feature = "python")))]
#[path = "../../tests/native_helpers/matrix_calls.rs"]
mod tests;
