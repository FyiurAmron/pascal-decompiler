//! Indexed Word stores in a lexical owner's packed array. Keep recognition
//! separate from registering the alias: a partial match owns no instructions.

use crate::index_expr::{parse, Expr, LiveDi, Source, Widen};
use crate::s1b::Engine;
use crate::s1b_help::{self, imul_immediate, ImulSource};
use crate::s6::MInsn;

fn links(code: &[MInsn]) -> Option<usize> {
    if code.first()?.raw != [0x8b, 0x7e, 4] {
        return None;
    }
    Some(1 + code[1..].iter().take_while(|i| i.raw == [0x36, 0x8b, 0x7d, 4]).count())
}

fn signed_column(expr: &Expr) -> bool {
    let local = |e: &Expr| matches!(e, Expr::Leaf(Source::Frame(d), Widen::Signed) if *d < 0);
    let core = match expr {
        Expr::Offset(base, -2..=2) => base.as_ref(),
        _ => expr,
    };
    local(core) || matches!(core, Expr::Add(lhs, rhs) if local(rhs)
        && matches!(lhs.as_ref(), Expr::Scale(src, 2..=32767) if local(src)))
}

impl Engine {
    fn index_leaf(&self, src: Source, widen: Widen) -> Option<String> {
        let (name, kind) = match src {
            Source::Frame(d) if d < 0 => self.ctx.frame_locals.get(&d.checked_neg()?)?.clone(),
            Source::Frame(d) => {
                let (name, slot) = s1b_help::value_param(&self.ctx, d)?;
                if slot.size != 2 { return None }
                (name, slot.typename.to_ascii_lowercase())
            }
            Source::Global(off) => {
                let entry = self.ctx.variables.get(&off)?;
                (s1b_help::var_text(&self.ctx, off, entry), entry.1.clone())
            }
            Source::Outer(hops, d) if d < 0 => self.ancestor_local(hops, d)?,
            Source::Outer(hops, d) => self.ancestor_scalar(hops, d, if widen == Widen::Word { 2 } else { 1 })?,
            Source::Es(_) => return None,
        };
        match (widen, kind.as_str()) {
            (Widen::Signed, "shortint") | (Widen::Unsigned, "byte")
            | (Widen::Word, "word" | "integer") => Some(name),
            (Widen::Signed, "byte") => Some(format!("ShortInt({name})")),
            (Widen::Unsigned, "shortint") => Some(format!("Byte({name})")),
            _ => None,
        }
    }

    /// Render arithmetic inside an index. The final stride belongs to
    /// the array type and is removed by `unit_index_cell`.
    pub(crate) fn render_index_expr(&self, expr: &Expr) -> Option<String> {
        let operand = |e: &Expr| {
            let text = self.render_index_expr(e)?;
            Some(if matches!(e, Expr::Add(..) | Expr::Offset(..)) { format!("({text})") } else { text })
        };
        match expr {
            Expr::Leaf(src, widen) => self.index_leaf(*src, *widen),
            Expr::Scale(src, n) => Some(format!("{} * {n}", operand(src)?)),
            Expr::Add(lhs, rhs) => Some(format!("{} + {}", operand(lhs)?, operand(rhs)?)),
            Expr::Offset(src, delta) => {
                let sign = if *delta < 0 { '-' } else { '+' };
                Some(format!("{} {sign} {}", operand(src)?, delta.unsigned_abs()))
            }
        }
    }

    pub(crate) fn unit_index_cell(&self, hops: usize, disp: i64, width: i64,
        row: &Expr, column: &Expr) -> Option<(String, (i64, String))>
    {
        let (Expr::Scale(r, pitch), Expr::Scale(c, stride)) = (row, column) else { return None };
        if hops == 0 || hops > self.ctx.nested_owners.len() || !self.has_link() {
            return None;
        }
        self.unit_cell_ref(hops, disp, width,
            (*pitch, &self.render_index_expr(r)?), (*stride, &self.render_index_expr(c)?))
    }

    /// `DX := column; AX := row; DI := ancestor + AX + DX; [DI+d] := CX/CL`.
    /// The caller validates entries and ownership for the entire statement.
    pub(crate) fn unit_cell_store(&self, pos: i64, width: i64) -> Option<(i64, String, (i64, String))> {
        let (stop, target, key) = self.cell_destination(pos, width)?;
        let store = &self.insns[stop as usize - 1];
        if store.raw[1] != (if width == 2 { 0x89 } else { 0x88 }) || store.raw[2] & 0x38 != 8 {
            return None;
        }
        Some((stop, target, key))
    }

    pub(crate) fn cell_destination(&self, pos: i64, width: i64) -> Option<(i64, String, (i64, String))> {
        if !self.ctx.g_plus || !matches!(width, 1 | 2) { return None }
        let code = self.insns.get(pos as usize..)?;
        let column = parse(code, LiveDi::None)?;
        let Expr::Scale(index, stride) = &column.expr else { return None };
        // Larger positive biases use one ADD AX,imm16. Do not fold a
        // chain of INCs into an expression TPC would encode differently.
        let biased_local = matches!(index.as_ref(), Expr::Offset(base, 3..=32767)
            if matches!(base.as_ref(), Expr::Leaf(Source::Frame(d), Widen::Signed) if *d < 0)
                && column.end == 4 && code[2].raw.first() == Some(&0x05));
        if column.reg != 0 || !(signed_column(index) || biased_local) || code.get(column.end)?.raw != [0x8b, 0xd0] {
            return None;
        }
        let mut at = column.end + 1;
        let hops = links(&code[at..]).unwrap_or(0);
        at += hops;
        let live = if hops == 0 { LiveDi::None } else { LiveDi::Outer(hops) };
        let row = parse(&code[at..], live)?;
        let Expr::Scale(owner_index, pitch) = &row.expr else { return None };
        let valid_row = match owner_index.as_ref() {
            Expr::Leaf(Source::Outer(n, d), Widen::Unsigned) => *n == hops && *d > 0,
            Expr::Leaf(Source::Frame(d), Widen::Signed) => hops == 0 && *d < 0,
            _ => false,
        };
        if row.reg != 0 || row.uses_dx
            || !valid_row
            || [*stride, *pitch].iter().any(|&s| s < 2 || (s as u64).is_power_of_two())
        {
            return None;
        }
        at += row.end;
        let depth = links(&code[at..])?;
        at += depth;
        let [add_ax, add_dx, store] = code.get(at..at + 3)? else { return None };
        let (disp, actual) = match imul_immediate(store) {
            Some((0, ImulSource::Outer(d), _)) if d < 0 => (d, 2),
            _ => crate::ancestor_arrays::field_access(store)?,
        };
        if add_ax.raw != [3, 0xf8] || add_dx.raw != [3, 0xfa]
            || actual != width || (store.raw[2] & 0xc0 == 0x40) != i8::try_from(disp).is_ok()
        {
            return None;
        }
        let (target, key) = self.unit_index_cell(depth, disp, width, &row.expr, &column.expr)?;
        Some((pos + at as i64 + 3, target, key))
    }

    pub(super) fn unit_byte_literal(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let (hops, count) = match code.first()?.raw.as_slice() {
            [0x8a, 0x46, _] => (1, 5),
            [0x8b, 0x7e, 4] => (2, 7),
            _ => return None,
        };
        let (param, disp, value) = crate::ancestor_arrays::byte_store(code.get(..count)?, hops)?;
        let source = if hops == 1 { Source::Frame(param) } else { Source::Outer(1, param) };
        let index = self.index_leaf(source, Widen::Unsigned)?;
        let owner = super::ancestor(&self.ctx.nested_owners, self.own_start()?, hops)?;
        let arrays = self.ctx.unit_arrays.get(&owner)?;
        let key = self.unit_array_key(hops, arrays.alias(disp, 1, 0)?)?;
        let target = arrays.row_field(disp, 1, 1, &index)?;
        self.commit_cell_store(pos, pos + count as i64, &target, key, &value.to_string())
    }

    pub(super) fn unit_literal_cell(&mut self, pos: i64) -> Option<i64> {
        if self.ctx.unit_arrays.is_empty() || self.insns.get(pos as usize)?.raw.first() != Some(&0x8a) {
            return None;
        }
        let (stop, target, key) = self.cell_destination(pos, 1)?;
        let [0x36, 0xc6, .., value] = self.insns[stop as usize - 1].raw.as_slice() else { return None };
        self.commit_cell_store(pos, stop, &target, key, &value.to_string())
    }

    // A row field is sign-extended into AX and optionally scaled and
    // adjusted by a local product saved in DX. CX carries the result
    // through the independent two-dimensional destination calculation.
    pub(super) fn row_value_store(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        if code.first()?.raw.first() != Some(&0x8a) || code.get(1)?.raw != [0x98] { return None; }
        let (start, delta) = if code.get(2)?.raw == [0x8b, 0xf0] {
            let term = parse(code.get(..5)?, LiveDi::None)?;
            if term.end != 5 || !matches!(&term.expr, Expr::Scale(inner, 3)
                if matches!(**inner, Expr::Leaf(Source::Frame(d), Widen::Signed) if d < 0))
                || code.get(5)?.raw != [0x8b, 0xd0] { return None; }
            (pos + 6, Some(self.render_index_expr(&term.expr)?))
        } else { (pos, None) };
        let field = self.unit_row_field(start)?;
        let tail = self.insns.get(field.access as usize..)?;
        if field.width != 1 || !matches!(tail[0].raw.as_slice(), [0x36, 0x8a, 0x45 | 0x85, ..])
            || tail.get(1)?.raw != [0x98] { return None; }
        let mut src = format!("ShortInt({})", field.text);
        let mut at = 2;
        if let Some((0, ImulSource::Register(0), scale)) = imul_immediate(tail.get(at)?) {
            if scale <= 3 || (scale as u64).is_power_of_two() { return None; }
            src.push_str(&format!(" * {scale}"));
            at += 1;
        }
        if let Some(term) = delta {
            let sign = match tail.get(at)?.raw.as_slice() {
                [3, 0xc2] => "+",
                [0x2b, 0xc2] => "-",
                _ => return None,
            };
            let [op @ (5 | 0x2d), lo, hi] = tail.get(at + 1)?.raw.as_slice() else { return None };
            let bias = i16::from_le_bytes([*lo, *hi]);
            if bias < 3 { return None; }
            src.push_str(&format!(" {sign} {term} {} {bias}", if *op == 5 { "+" } else { "-" }));
            at += 2;
        }
        if tail.get(at)?.raw != [0x8b, 0xc8] { return None; }
        let (stop, target, key) = self.unit_cell_store(field.access + at as i64 + 1, 2)?;
        self.commit_cell_store(pos, stop, &target, key, &src)?;
        self.found.array_refs.insert(field.key);
        Some(stop)
    }

    // The column comes from the same row as the destination. Require
    // both address calculations to use the identical index and link path.
    pub(super) fn row_column_store(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        if code.first()?.raw.first() != Some(&0x8a) || code.get(1)?.raw != [0x98] { return None; }
        let source = self.cell_destination(pos, 2).filter(|(end, _, _)|
            matches!(self.insns[*end as usize - 1].raw.as_slice(), [0x36, 0x8b, 0x4d | 0x8d, ..]));
        let start = source.as_ref().map_or(pos, |s| s.0);
        let field = self.unit_row_field(start)?;
        let row = self.insns.get(start as usize..field.access as usize)?;
        let Expr::Scale(index, pitch) = parse(row, LiveDi::None)?.expr else { return None };
        if !matches!(*index, Expr::Leaf(Source::Frame(d), Widen::Signed) if d < 0)
            || pitch != field.stride || field.width != 1 { return None; }
        let tail = self.insns.get(field.access as usize..)?;
        let [load, extend, mul, save, rest @ ..] = tail else { return None };
        let (0, ImulSource::Register(0), stride) = imul_immediate(mul)? else { return None };
        if !matches!(load.raw.as_slice(), [0x36, 0x8a, 0x45 | 0x85, ..]) || extend.raw != [0x98]
            || stride <= 3 || (stride as u64).is_power_of_two() || save.raw != [0x8b, 0xd0]
            || !row.iter().map(|i| &i.raw).eq(rest.get(..row.len())?.iter().map(|i| &i.raw))
            || rest.get(row.len())?.raw != [3, 0xfa] { return None; }
        let store = rest.get(row.len() + 1)?;
        let (disp, width) = crate::ancestor_arrays::field_access(store)?;
        if (store.raw[2] & 0xc0 == 0x40) != i8::try_from(disp).is_ok() { return None; }
        let (value, extra) = match (source, store.raw.as_slice()) {
            (None, [0x36, 0xc6, .., n]) => (n.to_string(), None),
            (Some((_, text, key)), [0x36, 0x89, 0x4d | 0x8d, ..]) => (text, Some(key)),
            _ => return None,
        };
        let (target, key) = self.unit_cell_ref(field.hops, disp, width,
            (pitch, &self.render_index_expr(&index)?), (stride, &format!("ShortInt({})", field.text)))?;
        let stop = field.access + 6 + row.len() as i64;
        self.commit_cell_store(pos, stop, &target, key, &value)?;
        self.found.array_refs.insert(field.key);
        self.found.array_refs.extend(extra);
        Some(stop)
    }

    // TPC retains the selector's ES:DI on fallthrough into the first
    // arm. Require the exact AL test and exclude alternate entries, even
    // at the product itself. Later arms reload their own pointer.
    fn first_arm_base(&self, pos: i64) -> Option<crate::far_record::Base> {
        let [cmp, miss, product] = self.insns.get((pos - 2) as usize..=pos as usize)? else { return None };
        if !matches!(cmp.raw.as_slice(), [0x3c, _]) || !matches!(miss.raw.as_slice(), [0x75, _]) {
            return None;
        }
        let leaf = self.far_leaf(pos - 3)?;
        let base = leaf.base;
        let case = self.found.cases.get(&self.insns[base.start as usize].addr)?;
        if !base.is_var || base.end != pos - 3 || leaf.width != 1 || leaf.reg != 0
            || case.0 != cmp.addr || case.3.first()?.1 != product.addr
        {
            return None;
        }
        self.far_span(base.start, pos + 1)?;
        Some(base)
    }

    pub(super) fn unit_product_store(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || !self.has_link() {
            return None;
        }
        // TPC saves the right operand in DX before fetching the far field.
        let code = self.insns.get(pos as usize..)?;
        let (base, delta) = match code.first()?.raw.as_slice() {
            [0x26, 0x6b | 0x69, ..] => (self.first_arm_base(pos)?, None),
            [0x8b, 0x7e, 4] => (self.far_base(pos)?, None),
            [0x8a, ..] if code.get(2)?.raw == [0x8b, 0xd0] => {
                let term = parse(&code[..2], LiveDi::None)?;
                if term.end != 2 || !matches!(term.expr, Expr::Leaf(Source::Frame(d), Widen::Signed) if d < 0) {
                    return None;
                }
                (self.far_base(pos + 3)?, Some(self.render_index_expr(&term.expr)?))
            }
            _ => return None,
        };
        if base.hops == 0 || base.view.is_some() { return None }
        let product = base.end.max(pos);
        // A signed far byte plus a constant is narrowed into CL before
        // the two index calculations reuse AX and DX.
        if let Some(field) = self.far_leaf_at(&base, product) {
            if field.index.is_some() || field.width != 1 || field.reg != 0 || field.disp < 0 {
                return None;
            }
            let [extend, add, save, ..] = self.insns.get(field.end as usize..)? else { return None };
            let [5, lo, hi] = add.raw.as_slice() else { return None };
            let bias = i16::from_le_bytes([*lo, *hi]);
            if extend.raw != [0x98] || bias < 3 || save.raw != [0x8a, 0xc8] { return None }
            let (stop, target, key) = self.unit_cell_store(field.end + 3, 1)?;
            let address = if base.is_var { "@" } else { "" };
            let src = format!("Byte(ShortInt(PChar({address}{})[{}]) + {bias})", base.name, field.disp);
            return self.commit_cell_store(pos, stop, &target, key, &src);
        }
        let (0, ImulSource::Es(disp @ 0..=32766), factor @ 2..=32767) =
            imul_immediate(self.insns.get(product as usize)?)? else { return None };
        if (factor as u64).is_power_of_two() { return None; }
        // Word mixed with ShortInt promotes the arithmetic to LongInt.
        let kind = if delta.is_some() { "Integer" } else { "Word" };
        let address = if base.is_var { "@" } else { "" };
        let mut src = format!("{kind}((@PChar({address}{})[{disp}])^) * {factor}", base.name);
        let mut at = product as usize + 1;
        if let Some(term) = delta {
            if let [op @ (5 | 0x2d), lo, hi] = self.insns.get(at)?.raw.as_slice() {
                let bias = i16::from_le_bytes([*lo, *hi]);
                if bias < 3 { return None; }
                src.push_str(&format!(" {} {bias}", if *op == 5 { "+" } else { "-" }));
                at += 1;
            }
            let sign = match self.insns.get(at)?.raw.as_slice() {
                [3, 0xc2] => "+",
                [0x2b, 0xc2] => "-",
                _ => return None,
            };
            src.push_str(&format!(" {sign} {term}"));
            at += 1;
        }
        if self.insns.get(at)?.raw != [0x8b, 0xc8] { return None; }
        let (stop, target, key) = self.unit_cell_store(at as i64 + 1, 2)?;
        self.commit_cell_store(pos, stop, &target, key, &src)
    }

    pub(super) fn commit_cell_store(&mut self, pos: i64, stop: i64, target: &str,
        key: (i64, String), src: &str) -> Option<i64>
    {
        let code = &self.insns[pos as usize..stop as usize];
        let start = code.first()?.addr;
        let end = code.last()?.end();
        if self.take(pos, end - start)? != stop || code.windows(2).any(|p| p[0].end() != p[1].addr)
            || code.iter().enumerate().any(|(n, i)| i.reloc || self.ctx.unlifted_sites.contains(&i.addr)
                || n != 0 && (self.label_addrs.contains(&i.addr) || self.jumpers.contains_key(&i.addr)))
        {
            return None;
        }
        let lines = super::assignment(target, src)?;
        self.found.array_refs.insert(key);
        self.consumed.extend(pos..stop);
        self.found.flats.insert(start, (end, lines));
        Some(stop)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::SpanCtx;

    fn scan(composite: bool, is_var: bool) -> Engine {
        // Static TPC 7.0 {$G+,S-}: G.Rows[R].Cells[ShortInt(I)].F :=
        // Word((@PChar(A)[752])^) * 20. The second column expression
        // is (ShortInt(J) * 4 + ShortInt(I)) + 2. A is Pointer or var Byte.
        let code = vec![
            0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 12, 0x26, 0x6b, 0x85, 0xf0, 2, 20,
            0x8b, 0xc8,
        ];
        fixture(code, is_var, composite, false)
    }

    fn fixture(mut code: Vec<u8>, is_var: bool, composite: bool, byte: bool) -> Engine {
        destination(&mut code, composite, byte);
        engine(&code, is_var, 600)
    }

    fn destination(code: &mut Vec<u8>, composite: bool, byte: bool) {
        code.extend([0x8a, 0x46, 0xff, 0x98]);
        if composite {
            code.extend([0x8b, 0xd0, 0x8a, 0x46, 0xfe, 0x98, 0xc1, 0xe0, 2, 3, 0xc2, 0x40, 0x40]);
        }
        code.extend([
            0x6b, 0xc0, 10, 0x8b, 0xd0, 0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 6, 0x30, 0xe4,
            0x69, 0xc0, 200, 0, 0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 3, 0xf8, 3, 0xfa,
            0x36, if byte { 0x88 } else { 0x89 }, 0x8d, 0xa8, 0xfd,
        ]);
    }

    pub(in crate::nested::unit_arrays) fn engine(code: &[u8], is_var: bool, size: i64) -> Engine {
        let insns = crate::s6::disassemble_rs(code, 4, &Default::default());
        let mut evidence = crate::ancestor_arrays::Evidence::default();
        evidence.observe(&insns, 2);
        let mut locals = vec![("Frame".into(), format!("array[0..{}] of Byte", size - 1), size)];
        let mut ctx = SpanCtx { g_plus: true, spans: vec![0, 128, 160], body_start: 4,
            nested_owners: [(0, 128), (128, 160)].into(), ..Default::default() };
        let link = ParamSlotMirror {
            offset: 4, size: 2, is_var: false, typename: "Word".into(), capacity: None,
            is_link: true, is_result: false,
        };
        ctx.slots.push(link.clone());
        ctx.params.insert(128, vec![
            ParamSlotMirror { offset: 12, size: 4, is_var, is_link: false,
                typename: (if is_var { "Byte" } else { "Pointer" }).into(), ..link.clone() },
            ParamSlotMirror { offset: 6, is_link: false, typename: "Byte".into(), ..link.clone() },
            link,
        ]);
        ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        ctx.frame_locals.insert(2, ("J".into(), "byte".into()));
        ctx.unit_arrays.insert(160, evidence.declare(&mut locals, size));
        Engine::new(insns, ctx, false)
    }

    #[test]
    fn first_product_reuses_only_an_uninterrupted_case_selector() {
        let mut code = vec![0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 12, 0x26, 0x8a, 0x45, 8,
            0x3c, 2, 0x75, 0, 0x26, 0x6b, 0x45, 6, 20, 0x8b, 0xc8];
        destination(&mut code, false, false);
        code.extend([0xeb, 8]);
        code[14] = (code.len() - 15) as u8;
        code.extend([0x3c, 3, 0x75, 4, 0xfe, 6, 0, 0]);
        let mut e = engine(&code, true, 600);
        e.ctx.body_end = 4 + code.len() as i64;
        assert!(e.unit_array_copy(5).is_none());
        assert!(matches!(e.attempt_case(0), crate::s1b::RowVerdict::Commit(3)));
        let addr = e.insns[5].addr;
        e.jumpers.insert(addr, vec![1]);
        assert!(e.unit_array_copy(5).is_none());
        assert!(e.found.array_refs.is_empty());
        e.jumpers.remove(&addr);
        assert!(e.unit_array_copy(5).is_some());
        let text = e.found.flats[&addr].1.join(" ");
        assert!(text.contains(":= Word((@PChar(@") && text.ends_with("[6])^) * 20;"), "{text}");
    }

    #[test]
    fn byte_literals_use_the_parameter_one_frame_below_the_array() {
        let direct = b"\x8a\x46\x06\x30\xe4\x8b\x7e\x04\x03\xf8\x36\xc6\x85\x67\xfe\x01";
        let captured = b"\x8b\x7e\x04\x36\x8a\x45\x06\x30\xe4\x8b\x7e\x04\x36\x8b\x7d\x04\x03\xf8\x36\xc6\x85\x6d\xfe\x01";
        let mut e = engine(direct, false, 408);
        let mut evidence = crate::ancestor_arrays::Evidence::default();
        evidence.observe(&e.insns, 1);
        let mut locals = vec![("Last".into(), "Byte".into(), 1)];
        e.ctx.unit_arrays.insert(128, evidence.declare(&mut locals, 408));
        assert_eq!(locals[1].1, "array[1..1] of Byte absolute Last");
        e.ctx.slots = e.ctx.params[&128].clone();
        assert_eq!(e.unit_array_copy(0), Some(5));
        assert_eq!(e.found.flats[&4].1, ["  OuterBytes409[A1] := 1;"]);

        let mut e = engine(captured, false, 403);
        e.ctx.params.get_mut(&128).unwrap()[1].is_var = true;
        assert_eq!(e.unit_array_copy(0), None);
        e.ctx.params.get_mut(&128).unwrap()[1].is_var = false;
        let inner = e.insns[3].addr;
        e.label_addrs.insert(inner);
        assert_eq!(e.unit_array_copy(0), None);
        assert!(e.found.array_refs.is_empty());
        e.label_addrs.remove(&inner);
        assert_eq!(e.unit_array_copy(0), Some(7));
        assert_eq!(e.found.flats[&4].1, ["  OuterBytes403[A1] := 1;"]);
        assert!(e.found.array_refs.contains(&(160, "OuterBytes403".into())));
    }

    #[test]
    fn signed_adjustment_follows_the_biased_far_product() {
        for (bias, op, suffix) in [
            (&[][..], 3, " + ShortInt(J);"),
            (&[5, 9, 0][..], 0x2b, " + 9 - ShortInt(J);"),
            (&[0x2d, 9, 0][..], 3, " - 9 + ShortInt(J);"),
        ] {
            let mut code = vec![0x8a, 0x46, 0xfe, 0x98, 0x8b, 0xd0,
                0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 12, 0x26, 0x6b, 0x85, 0xf0, 2, 20];
            code.extend_from_slice(bias);
            code.extend([op, 0xc2, 0x8b, 0xc8]);
            let mut e = fixture(code.clone(), true, false, false);
            assert!(e.unit_array_copy(0).is_some());
            let text = e.found.flats[&4].1.join(" ");
            assert!(text.contains("Integer((@PChar(") && text.ends_with(&format!(" * 20{suffix}")), "{text}");
            code[5] = 0xd8; // BX, not DX
            assert!(fixture(code, true, false, false).unit_array_copy(0).is_none());
        }
    }

    #[test]
    fn signed_local_rows_use_the_final_link_chain() {
        let code = [0x8a, 0x46, 0xfe, 0x98, 0x6b, 0xc0, 10, 0x8b, 0xd0,
            0x8a, 0x46, 0xff, 0x98, 0x69, 0xc0, 200, 0, 0x8b, 0x7e, 4,
            0x36, 0x8b, 0x7d, 4, 3, 0xf8, 3, 0xfa, 0x36, 0xc6, 0x85, 0xa8, 0xfd, 1];
        let mut e = engine(&code, false, 600);
        assert_eq!(e.unit_array_copy(0), Some(12));
        let text = e.found.flats[&4].1.join(" ");
        assert!(text.contains("Rows[ShortInt(I)].Cells[ShortInt(J)]") && text.ends_with(":= 1;"), "{text}");
    }

    #[test]
    fn descending_word_lookup_requires_bound_minus_index() {
        let mut code = vec![0x8a, 0x46, 0xff, 0x98, 0x8b, 0xd0, 0xb8, 8, 0,
            0x2b, 0xc2, 0x8b, 0xf8, 0xd1, 0xe7, 0x8b, 0x8d, 30, 0];
        for valid in [true, false] {
            let mut e = fixture(code.clone(), true, false, false);
            e.ctx.program_gaps.insert(82, 790);
            assert_eq!(e.unit_array_copy(0).is_some(), valid);
            if valid {
                assert!(e.found.flats[&4].1.join(" ").contains("[8 - ShortInt(I)]"));
            }
            code[10] = 0xd0;
        }
    }

    #[test]
    fn signed_word_lookup_into_biased_local_column() {
        let mut code = vec![0x8a, 0x46, 0xff, 0x98, 0x8b, 0xf8, 0xd1, 0xe7, 0x8b, 0x8d, 30, 0,
            0x8a, 0x46, 0xff, 0x98, 0x05, 5, 0, 0x6b, 0xc0, 10, 0x8b, 0xd0,
            0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 6, 0x30, 0xe4, 0x69, 0xc0, 200, 0,
            0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 3, 0xf8, 3, 0xfa, 0x36, 0x89, 0x8d, 0xa8, 0xfd];
        for valid in [true, false] {
            let mut e = engine(&code, true, 600);
            e.ctx.program_gaps.insert(82, 790);
            assert_eq!(e.unit_array_copy(0), valid.then_some(e.insns.len() as i64));
            if valid {
                let text = e.found.flats[&4].1.join(" ");
                assert!(text.ends_with(".Cells[ShortInt(I) + 5].F0 := Lookup001EC1.A[ShortInt(I)];"), "{text}");
            } else {
                assert!(e.ctx.index_views.is_empty() && e.found.array_refs.is_empty());
            }
            code[16..19].fill(0x40);
        }
    }

    #[test]
    fn constant_word_grid_store_rebases_a_complete_filler_cell() {
        let mut e = fixture(vec![0x8b, 0x0e, 46, 0], true, false, false);
        for (start, size) in [(40, 7), (41, 9)] {
            e.ctx.program_gaps.clear();
            e.ctx.program_gaps.insert(start, size);
            assert_eq!(e.unit_array_copy(0), None);
            assert!(e.ctx.index_views.is_empty() && e.found.array_refs.is_empty());
        }
        e.ctx.program_gaps.clear();
        e.ctx.program_gaps.insert(40, 8);
        assert_eq!(e.unit_array_copy(0), Some(e.insns.len() as i64));
        assert!(e.found.flats[&4].1.join(" ").ends_with(":= W002E[0];"));
        let mut line = format!("W002E: {};", e.ctx.index_views["W002E"]);
        assert_eq!(line, "W002E: array[-3..0] of Word absolute F0028;");
        super::super::rebase_lookups(&mut line, 40, 8, 48).unwrap();
        assert_eq!(line, "W002E: array[-22..0] of Word absolute LinkedDataPrefix;");
    }

    #[test]
    fn constant_word_read_requires_the_complete_initialized_cell() {
        let mut e = fixture(vec![0x8b, 0x0e, 46, 0], true, false, false);
        e.ctx.program_gaps.insert(82, 790);
        assert_eq!(e.unit_array_copy(0), None);
        e.ctx.linked_prefix_end = Some(47);
        assert_eq!(e.unit_array_copy(0), None);
        assert!(e.ctx.index_views.is_empty());
        e.ctx.linked_prefix_end = Some(48);
        assert_eq!(e.unit_array_copy(0), Some(e.insns.len() as i64));
        assert!(e.found.flats[&4].1.join(" ").ends_with(":= W002E[0];"));
        assert_eq!(e.ctx.index_views["W002E"], "array[-22..0] of Word absolute LinkedDataPrefix");
    }

    #[test]
    fn lookup_stores_match_shifted_selectors_and_width() {
        for matrix in [true, false] {
            for byte in [false, true] {
                let mut e = lookup(matrix, byte);
                assert_eq!(e.unit_array_copy(0), Some(e.insns.len() as i64));
                let text = e.found.flats[&4].1.join(" ");
                let access = if matrix {
                    "LookupFFFCC4.A[A1,ShortInt(PChar(@A0)[760])]"
                } else {
                    "Lookup0014C1.A[ShortInt(PChar(@A0)[761])]"
                };
                let value = if byte { format!("Byte({access})") } else { access.into() };
                assert!(text.ends_with(&format!(":= {value};")), "{text}");
                assert_eq!(e.ctx.index_views.len(), 1);
                assert_eq!(e.found.array_refs.len(), 1);
            }
        }
    }

    #[test]
    fn high_matrix_byte_subtracts_the_saved_signed_local() {
        let code = vec![
            0x8a, 0x46, 0xfe, 0x98, 0x8b, 0xc8,
            0x8a, 0x46, 0xff, 0x98, 0xd1, 0xe0, 0x8b, 0xd0, 0x8b, 0x7e, 4,
            0x36, 0x8a, 0x45, 6, 0x30, 0xe4, 0x8b, 0xf8, 0xc1, 0xe7, 3,
            3, 0xfa, 0x8a, 0x85, 0xfd, 0xff, 0x30, 0xe4, 0x2b, 0xc1, 0x8a, 0xc8,
        ];
        let scan = |byte| {
            let mut e = fixture(code.clone(), true, true, byte);
            e.ctx.program_gaps.insert(82, 790);
            e
        };
        let mut e = scan(true);
        assert_eq!(e.unit_array_copy(0), Some(e.insns.len() as i64));
        let text = e.found.flats[&4].1.iter().map(|s| s.trim()).collect::<Vec<_>>().join(" ");
        assert!(text.ends_with(":= Byte(Hi(LookupFFFCC4.A[A1,ShortInt(I)]) - ShortInt(J));"), "{text}");
        assert_eq!(e.ctx.index_views.len(), 1);
        assert_eq!(scan(false).unit_array_copy(0), None);
        for (i, raw) in [(2, [0x8b, 0xd0]), (14, [0x30, 0xc0]), (15, [0x2b, 0xc2]), (16, [0x8a, 0xd0])] {
            let mut e = scan(true);
            e.insns[i].raw = raw.to_vec();
            assert_eq!(e.unit_array_copy(0), None);
            assert!(e.found.flats.is_empty() && e.found.array_refs.is_empty() && e.ctx.index_views.is_empty());
        }
    }

    #[test]
    fn signed_local_matrix_column_requires_the_saved_word_offset() {
        for byte in [false, true] {
            let mut code = vec![
                0x8a, 0x46, 0xff, 0x98, 0xd1, 0xe0, 0x8b, 0xd0, 0x8b, 0x7e, 4,
                0x36, 0x8a, 0x45, 6, 0x30, 0xe4, 0x8b, 0xf8, 0xc1, 0xe7, 3,
                3, 0xfa, if byte { 0x8a } else { 0x8b }, 0x8d, 0xfc, 0xff,
            ];
            for valid in [true, false] {
                let mut e = fixture(code.clone(), true, byte, byte);
                e.ctx.program_gaps.insert(82, 790);
                let stop = e.insns.len() as i64;
                assert_eq!(e.unit_array_copy(0), valid.then_some(stop));
                if valid {
                    let value = "LookupFFFCC4.A[A1,ShortInt(I)]";
                    let rhs = if byte { format!("Byte({value})") } else { value.into() };
                    assert!(e.found.flats[&4].1.join(" ").ends_with(&format!(":= {rhs};")));
                } else {
                    assert!(e.ctx.index_views.is_empty());
                }
                code[7] = 0xc8; // Saving AX in CX leaves DX undefined.
            }
        }
    }

    fn lookup(matrix: bool, byte: bool) -> Engine {
        // TPC 7.0 {$G+}: M.A[R,ShortInt(PChar(@A)[760])] or
        // N.A[ShortInt(PChar(@A)[761])], optionally cast to Byte.
        let mut code = vec![0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 12, 0x26, 0x8a, 0x85];
        let load = if byte { 0x8a } else { 0x8b };
        if matrix {
            code.extend([0xf8, 2, 0x98, 0xd1, 0xe0, 0x8b, 0xd0, 0x8b, 0x7e, 4,
                0x36, 0x8a, 0x45, 6, 0x30, 0xe4, 0x8b, 0xf8, 0xc1, 0xe7, 3,
                3, 0xfa, load, 0x8d, 0xfc, 0xff]);
        } else {
            code.extend([0xf9, 2, 0x98, 0x8b, 0xf8, 0xd1, 0xe7, load, 0x8d, 20, 0]);
        }
        let mut e = fixture(code, true, false, byte);
        e.ctx.program_gaps.insert(82, 790);
        e
    }

    #[test]
    fn lookup_requires_visible_storage_and_a_compatible_view() {
        let mut e = lookup(false, false);
        e.ctx.program_gaps.clear();
        assert_eq!(e.unit_array_copy(0), None);
        e.ctx.arrays.insert(20, ("Data".into(), 64));
        e.ctx.variables.insert(20, ("Data[0]".into(), "byte".into()));
        let (_, name, _) = e.ds_index_view(20, 2, 1, "I", "Word", true).unwrap();
        e.ctx.index_views.insert(name.clone(), "Byte".into());
        assert_eq!(e.unit_array_copy(0), None);
        assert_eq!(e.ctx.index_views[&name], "Byte");
        e.ctx.index_views.clear();
        assert_eq!(e.unit_array_copy(0), Some(e.insns.len() as i64));
        assert!(e.ctx.index_views[&name].ends_with(" absolute Data"));
    }

    #[test]
    fn lookup_declines_wrong_shifts_modified_values_and_mismatched_stores() {
        for (i, raw) in [(4, vec![0xd1, 0xe8]), (10, vec![0xc1, 0xef, 3]),
            (12, vec![0x8a, 0x8d, 0xfc, 0xff]), (13, vec![0x41])]
        {
            let mut e = lookup(true, false);
            e.insns[i].raw = raw;
            assert_eq!(e.unit_array_copy(0), None);
            assert!(e.found.flats.is_empty() && e.found.array_refs.is_empty() && e.ctx.index_views.is_empty());
        }
    }

    #[test]
    fn signed_far_byte_bias_requires_cl_and_byte_destination() {
        let code = vec![0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 12, 0x26, 0x8a, 0x85, 0xf9, 2,
            0x98, 5, 7, 0, 0x8a, 0xc8];
        let mut e = fixture(code.clone(), true, false, true);
        assert_eq!(e.unit_array_copy(0), Some(e.insns.len() as i64));
        assert!(e.found.flats[&4].1.join(" ").ends_with("Byte(ShortInt(PChar(@A0)[761]) + 7);"));
        for byte in [true, false] {
            let mut e = fixture(code.clone(), true, false, byte);
            if byte { e.insns[5].raw[1] = 0xd0; }
            assert_eq!(e.unit_array_copy(0), None);
            assert!(e.found.array_refs.is_empty() && e.consumed.is_empty());
        }
    }

    #[test]
    fn product_store_resolves_both_owners_and_preserves_arithmetic_order() {
        for (composite, index) in [(false, "ShortInt(I)"), (true, "(ShortInt(J) * 4 + ShortInt(I)) + 2")] {
            let mut e = scan(composite, composite);
            assert_eq!(e.unit_array_copy(0), Some(e.insns.len() as i64));
            let text = e.found.flats[&4].1.join(" ");
            assert!(text.contains(&format!(".Rows[A1].Cells[{index}].F0 :=")), "{text}");
            let arg = if composite { "@A0" } else { "A0" };
            assert!(text.ends_with(&format!("Word((@PChar({arg})[752])^) * 20;")), "{text}");
            assert_eq!(e.found.array_refs.len(), 1);
            assert_eq!(e.found.array_refs.iter().next().unwrap().0, 160);
        }
    }

    #[test]
    fn refuses_hidden_alias_wrong_width_and_interior_entry_without_claims() {
        let mut e = scan(false, false);
        let near = e.ctx.unit_arrays[&160].clone();
        e.ctx.unit_arrays.insert(128, near);
        assert_eq!(e.unit_array_copy(0), None);
        e.ctx.unit_arrays.shift_remove(&128);
        e.ctx.params.get_mut(&128).unwrap()[1].typename = "Word".into();
        assert_eq!(e.unit_array_copy(0), None);
        e.ctx.params.get_mut(&128).unwrap()[1].typename = "Byte".into();
        e.label_addrs.insert(e.insns[7].addr);
        assert_eq!(e.unit_array_copy(0), None);
        assert!(e.found.array_refs.is_empty() && e.consumed.is_empty() && e.found.flats.is_empty());
    }
}
