//! A single scaled index into an ancestor's packed row. Guards and
//! assignments share the address proof; neither owns a partial address.

use super::unit::ancestor;
use crate::ancestor_arrays::field_access;
use crate::index_expr::{parse, Expr, LiveDi, Source, Widen};
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_matrix::ByteRows;
use crate::s6::MInsn;

pub(crate) struct RowField {
    pub(crate) text: String,
    pub(crate) key: (i64, String),
    pub(crate) access: i64,
    pub(crate) width: i64,
    pub(crate) disp: i64,
    pub(crate) stride: i64,
    pub(crate) hops: usize,
}

// PUSH uses the same SS:DI addressing as a word load. Require independent
// evidence for the declared fields; pushes alone do not define a layout.
fn pushed_word(ins: &MInsn) -> Option<i64> {
    let disp = match ins.raw.as_slice() {
        [0x36, 0xff, 0x75, d] => i64::from(*d as i8),
        [0x36, 0xff, 0xb5, a, b] => i64::from(i16::from_le_bytes([*a, *b])),
        _ => return None,
    };
    (disp < 0 && !ins.reloc && (ins.raw.len() == 4) == i8::try_from(disp).is_ok()).then_some(disp)
}

pub(crate) fn links(code: &[MInsn]) -> Option<usize> {
    (code.first()?.raw == [0x8b, 0x7e, 4]).then(|| {
        1 + code[1..].iter().take_while(|i| i.raw == [0x36, 0x8b, 0x7d, 4]).count()
    })
}

impl Engine {
    fn row_span(&self, pos: i64, stop: i64) -> Option<()> {
        let code = self.insns.get(pos as usize..stop as usize)?;
        if code.is_empty() || self.straight_group(pos, code.len())? != stop
            || code.iter().any(|i| i.reloc)
            || code.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
        {
            return None;
        }
        Some(())
    }

    fn row_index_name(&self, expr: &Expr) -> Option<String> {
        let Expr::Leaf(source, widen) = *expr else { return None };
        let (name, kind) = match source {
            Source::Frame(d) if d < 0 => self.ctx.frame_locals.get(&-d)?.clone(),
            Source::Outer(hops, d) if d < 0 => self.ancestor_local(hops, d)?,
            Source::Outer(hops, d) => self.ancestor_scalar(hops, d, if widen == Widen::Word { 2 } else { 1 })?,
            _ => return None,
        };
        match (widen, kind.as_str()) {
            (Widen::Signed, "shortint") | (Widen::Unsigned, "byte") | (Widen::Word, "word" | "integer") => Some(name),
            (Widen::Signed, "byte") => Some(format!("ShortInt({name})")),
            (Widen::Unsigned, "shortint") => Some(format!("Byte({name})")),
            _ => None,
        }
    }

    pub(crate) fn unit_row_field(&self, pos: i64) -> Option<RowField> {
        self.scaled_row(pos, false)
    }

    pub(crate) fn pushed_row_longint(&self, pos: i64) -> Option<RowField> {
        self.scaled_row(pos, true)
    }

    fn scaled_row(&self, pos: i64, pushed: bool) -> Option<RowField> {
        if !self.ctx.g_plus || self.ctx.unit_arrays.is_empty() || !self.has_link() {
            return None;
        }
        let code = self.insns.get(pos as usize..)?;
        let before = links(code).unwrap_or(0);
        let live = if before == 0 { LiveDi::None } else { LiveDi::Outer(before) };
        let parsed = parse(&code[before..], live)?;
        let Expr::Scale(index, stride) = parsed.expr else { return None };
        if parsed.reg != 0 || parsed.uses_dx || parsed.uses_si || parsed.live != live
            || stride <= 1 || (stride as u64).is_power_of_two()
        {
            return None;
        }
        self.row_from_scale(pos, before, parsed.end, &index, stride, pushed)
    }

    fn row_from_scale(&self, pos: i64, before: usize, end: usize, index: &Expr, stride: i64, pushed: bool) -> Option<RowField> {
        let code = self.insns.get(pos as usize..)?;
        let mut at = before + end;
        let hops = if before == 0 {
            let count = links(code.get(at..)?)?;
            at += count;
            count
        } else {
            if !matches!(*index, Expr::Leaf(Source::Outer(_, _), _)) { return None }
            before
        };
        if code.get(at)?.raw != [3, 0xf8] { return None }
        let access = pos + at as i64 + 1;
        let ins = code.get(at + 1)?;
        let (disp, width) = if pushed {
            let low = pushed_word(code.get(at + 2)?)?;
            if pushed_word(ins)? != low + 2 { return None }
            (low, 2)
        } else {
            let (disp, width) = field_access(ins)?;
            if (ins.raw[2] & 0xc0 == 0x40) != i8::try_from(disp).is_ok() { return None }
            (disp, width)
        };
        let access = access + i64::from(pushed);
        self.row_span(pos, access + 1)?;
        let owner = ancestor(&self.ctx.nested_owners, self.own_start()?, hops)?;
        let arrays = self.ctx.unit_arrays.get(&owner)?;
        let key = self.unit_array_key(hops, arrays.alias(disp, stride, 0)?)?;
        let text = arrays.row_field(disp, stride, width, &self.row_index_name(index)?)?;
        if pushed && (arrays.alias(disp + 2, stride, 0)? != key.1
            || arrays.row_field(disp + 2, stride, 2, "").is_none())
        {
            return None;
        }
        Some(RowField { text, key, access, width, disp, stride, hops })
    }

    fn row_byte_update(&self, pos: i64) -> Option<(RowField, Option<String>)> {
        let code = self.insns.get(pos as usize..)?;
        // TPC widens a local Byte with XOR AH,AH before IMUL. The shared
        // row parser preserves that distinction from a ShortInt's CBW.
        let dst = self.unit_row_field(pos)?;
        if dst.width != 1 || !matches!(dst.hops, 1..=3) || dst.access != pos + 4 + dst.hops as i64
            || dst.stride <= 6 {
            return None;
        }
        match self.insns[dst.access as usize].raw.as_slice() {
            [0x36, 0xc6, 0x45 | 0x85, .., value] => Some((dst, Some(value.to_string()))),
            _ if !matches!(dst.hops, 2 | 3) || code[1].raw != [0x98] => None,
            [0x36, 0xfe, 0x45 | 0x85, ..] => Some((dst, None)),
            [0x36, 0x8a, 0x55 | 0x95, ..] => {
                let target = self.row_dl_destination(dst.access + 1)?;
                (target.key == dst.key).then_some((target, Some(dst.text)))
            }
            _ => None,
        }
    }

    // TPC 7.0 {$G+}: the byte is staged in DL while AX indexes the
    // destination. A PChar cast leaves the displacement in the ES load.
    fn row_far_byte(&self, pos: i64) -> Option<(RowField, String)> {
        let base = self.far_base(pos)?;
        let leaf = self.far_leaf_at(&base, base.end)?;
        if base.view.is_some() || leaf.index.is_some() || leaf.width != 1 || leaf.reg != 2 || leaf.disp < 0 {
            return None;
        }
        let pointer = match (base.is_var, base.typename.to_ascii_lowercase().as_str()) {
            (false, "pointer") => base.name,
            (true, "byte" | "shortint" | "word" | "integer") => format!("@{}", base.name),
            _ => return None,
        };
        let dst = self.row_dl_destination(leaf.end)?;
        Some((dst, format!("Ord(PChar({pointer})[{}])", leaf.disp)))
    }

    // A one-based group number uses signed division before TPC saves
    // the low byte in DL. A direct byte parameter needs no AX staging.
    fn row_param_byte(&self, pos: i64) -> Option<(RowField, String)> {
        let code = self.insns.get(pos as usize..)?;
        let &[0x8a, reg @ (0x56 | 0x46), offset @ 1..=127] = code.first()?.raw.as_slice()
            else { return None };
        let (name, slot) = crate::s1b_help::value_param(&self.ctx, i64::from(offset))?;
        if slot.size != 2 { return None }
        let kind = slot.typename.as_str();
        if reg == 0x56 {
            let src = match kind {
                "Boolean" | "Char" => format!("Ord({name})"),
                "Byte" => name,
                "ShortInt" => format!("Byte({name})"),
                _ => return None,
            };
            return Some((self.row_dl_destination(pos + 1)?, src));
        }
        let arg = match kind {
            "Byte" => format!("ShortInt({name})"),
            "ShortInt" => name,
            _ => return None,
        };
        let seq = code.get(..8)?;
        let &[0xb9, lo, hi] = seq[4].raw.as_slice() else { return None };
        let divisor = i16::from_le_bytes([lo, hi]);
        if divisor < 2 || (divisor as u16).is_power_of_two()
            || seq[1].raw != [0x98] || seq[2].raw != [0x48] || seq[3].raw != [0x99]
            || seq[5].raw != [0xf7, 0xf9] || seq[6].raw != [0x40] || seq[7].raw != [0x8a, 0xd0]
        {
            return None;
        }
        Some((self.row_dl_destination(pos + 8)?, format!("Byte(({arg} - 1) div {divisor} + 1)")))
    }

    fn row_dl_destination(&self, pos: i64) -> Option<RowField> {
        let dst = self.unit_row_field(pos)?;
        if dst.width != 1 || !matches!(self.insns[dst.access as usize].raw.as_slice(),
            [0x36, 0x88, 0x55 | 0x95, ..])
        {
            return None;
        }
        Some(dst)
    }

    // A six-byte cell has a LongInt followed by a Word. A power-of-two
    // row pitch has its own trailing padding, outside the cell array.
    pub(crate) fn row_pair_view(&self, base: i64, pitch: i64) -> Option<(String, String)> {
        let mut anchors = self.ctx.arrays.iter().filter_map(|(&start, (name, size))| {
            Some((ByteRows::new(start, *size, base, pitch)?, name.clone()))
        });
        let (rows, anchor) = if let Some((rows, name)) = anchors.next() {
            if anchors.next().is_some() || self.ctx.variables.get(&rows.base)?.1 != "byte" {
                return None;
            }
            (rows, name)
        } else {
            let rows = ByteRows::gap(&self.ctx, base, pitch)?;
            let anchor = format!("F{:04X}", rows.base);
            (rows, anchor)
        };
        let ByteRows { base: start, low, high, field } = rows;
        let size = (high - low + 1) * pitch;
        if field != 0 || start < 0 || size > 65520 || start + size > 65536 || anchor.contains('[') {
            return None;
        }
        let name = format!("Pairs{base:04X}R{pitch}");
        let view = format!(
            "array[{low}..{high}] of packed record\n    C: array[0..{}] of packed record D: LongInt; T: Word end;\n    Tail: array[1..{}] of Byte\n  end absolute {anchor}",
            pitch / 6 - 1, pitch % 6,
        );
        if view.lines().any(|line| line.len() + name.len() + 5 > STATEMENT_CAP)
            || self.ctx.index_views.iter().any(|(n, v)| n.eq_ignore_ascii_case(&name) && (n != &name || v != &view))
            || self.ctx.variables.values().chain(self.ctx.frame_locals.values()).any(|(n, _)| n.eq_ignore_ascii_case(&name))
        {
            return None;
        }
        Some((name, view))
    }

    fn row_word_pair(&self, pos: i64) -> Option<(RowField, String, (String, String))> {
        let code = self.insns.get(pos as usize..)?;
        let parsed = parse(code, LiveDi::None)?;
        if !parsed.uses_dx || !parsed.uses_si || parsed.reg != 7 || parsed.end != 12
            || code[2].raw != [0xd1, 0xe0] || code[9].raw != [0x8b, 0xf8]
            || !code[10].raw.starts_with(&[0xc1, 0xe7])
        {
            return None;
        }
        let Expr::Add(row, col) = parsed.expr else { return None };
        let Expr::Scale(row, pitch) = *row else { return None };
        let Expr::Scale(double, 3) = *col else { return None };
        let Expr::Scale(col, 2) = *double else { return None };
        if pitch < 8 || ![&*row, &*col].iter().all(|e| matches!(e, Expr::Leaf(Source::Frame(_), Widen::Signed))) {
            return None;
        }
        let [0x8b, 0x8d, a, b] = code.get(parsed.end)?.raw.as_slice() else { return None };
        let [0x8b, 0x9d, c, d] = code.get(parsed.end + 1)?.raw.as_slice() else { return None };
        let base = i64::from(u16::from_le_bytes([*a, *b]));
        if base + 2 != i64::from(u16::from_le_bytes([*c, *d])) { return None }
        let dst = self.unit_row_field(pos + parsed.end as i64 + 2)?;
        let low = &self.insns[dst.access as usize];
        let high = self.insns.get(dst.access as usize + 1)?;
        let arrays = self.ctx.unit_arrays.get(&dst.key.0)?;
        if dst.width != 2 || !matches!(low.raw.as_slice(), [0x36, 0x89, 0x4d | 0x8d, ..])
            || !matches!(high.raw.as_slice(), [0x36, 0x89, 0x5d | 0x9d, ..])
            || field_access(high)? != (dst.disp + 2, 2)
            || (high.raw[2] & 0xc0 == 0x40) != i8::try_from(dst.disp + 2).is_ok()
            || arrays.alias(dst.disp + 2, dst.stride, 0)? != dst.key.1
            || arrays.row_field(dst.disp + 2, dst.stride, 2, "").is_none()
        {
            return None;
        }
        let view = self.row_pair_view(base, pitch)?;
        let src = format!("{}[{}].C[{}].D", view.0, self.row_index_name(&row)?, self.row_index_name(&col)?);
        Some((dst, src, view))
    }

    pub(crate) fn unit_row_store(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || !self.has_link() { return None }
        let (dst, src, view) = match self.insns.get(pos as usize)?.raw.first()? {
            0xa0 => {
                // XCHG leaves the remainder in AX. TPC saves AL in DL
                // before reusing AX for the scaled row index.
                let (src, save) = self.runtime_field_mod(pos, true)?;
                if self.insns.get(save as usize)?.raw != [0x8a, 0xd0] { return None }
                (self.row_dl_destination(save + 1)?, Some(src), None)
            }
            0x8b | 0xc4 => {
                let (dst, src) = self.row_far_byte(pos)?;
                (dst, Some(src), None)
            }
            0x8a => {
                if let Some((dst, src)) = self.row_param_byte(pos) {
                    (dst, Some(src), None)
                } else if self.insns.get(pos as usize + 3)?.raw == [0x8b, 0x7e, 4] {
                    let (dst, src) = self.row_byte_update(pos)?;
                    (dst, src, None)
                } else {
                    let (dst, src, view) = self.row_word_pair(pos)?;
                    (dst, Some(src), Some(view))
                }
            }
            _ => return None,
        };
        let stop = dst.access + 1 + i64::from(view.is_some());
        self.row_span(pos, stop)?;
        let lhs = if view.is_some() { format!("LongInt((@{})^)", dst.text) } else { dst.text };
        let lines = if let Some(src) = src {
            let line = format!("  {lhs} := {src};");
            // Leave room for case-arm indentation on a runtime remainder.
            if line.len() <= STATEMENT_CAP && self.insns[pos as usize].raw[0] != 0xa0 { vec![line] }
            else { vec![format!("  {lhs} :="), format!("    {src};")] }
        } else {
            vec![format!("  Inc({lhs});")]
        };
        if lines.iter().any(|line| line.len() > STATEMENT_CAP) { return None }
        if let Some((name, declaration)) = view {
            self.ctx.index_views.insert(name, declaration);
        }
        self.found.array_refs.insert(dst.key);
        self.consumed.extend(pos..stop);
        self.found.flats.insert(self.insns[pos as usize].addr, (self.insns[stop as usize - 1].end(), lines));
        Some(stop)
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;
    use crate::ancestor_arrays::Evidence;
    use crate::model::ParamSlotMirror;
    use crate::s1b::{RowVerdict, SpanCtx};
    use crate::s6::disassemble_rs;

    // Static TPC 7.0 {$G+,S-,Q-,R-}: Ord(PChar(P)[752]) and
    // LongInt((@Rows[ShortInt(N)].L)^) := M[ShortInt(I)].C[ShortInt(J)].D.
    // Use the link counts and folded offsets of P601E and P82FC.
    const BYTE: &[u8] = &[
        0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 12, 0x26, 0x8a, 0x95, 0xf0, 2,
        0x8a, 0x46, 0xff, 0x98, 0x69, 0xc0, 0x9d, 1, 0x8b, 0x7e, 4,
        0x36, 0x8b, 0x7d, 4, 0x36, 0x8b, 0x7d, 4, 3, 0xf8, 0x36, 0x88, 0x95, 0x1d, 0xdb,
    ];
    const PAIR: &[u8] = &[
        0x8a, 0x46, 0xfe, 0x98, 0xd1, 0xe0, 0x8b, 0xf0, 0xd1, 0xe0, 1, 0xf0, 0x8b, 0xd0,
        0x8a, 0x46, 0xff, 0x98, 0x8b, 0xf8, 0xc1, 0xe7, 5, 3, 0xfa, 0x8b, 0x8d, 0xba, 0x84,
        0x8b, 0x9d, 0xbc, 0x84, 0x8b, 0x7e, 4, 0x36, 0x8a, 0x85, 0x11, 0xfd, 0x98, 0x6b, 0xc0, 25,
        3, 0xf8, 0x36, 0x89, 0x8d, 0x0e, 0xfd, 0x36, 0x89, 0x9d, 0x10, 0xfd,
    ];

    fn example(bytes: &[u8], hops: usize) -> Engine {
        let code = disassemble_rs(bytes, 0, &Default::default());
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 64, 128, 192], body_end: bytes.len() as i64,
            nested_owners: [(0, 64), (64, 128), (128, 192)].into(), ..Default::default()
        };
        let link = ParamSlotMirror {
            offset: 4, size: 2, is_link: true, is_var: false, is_result: false,
            typename: "Word".into(), capacity: None,
        };
        ctx.slots.push(link.clone());
        ctx.params.insert(64, vec![ParamSlotMirror {
            offset: 12, size: 4, typename: "Pointer".into(), is_link: false, ..link.clone()
        }, link.clone()]);
        ctx.params.insert(128, vec![link]);
        ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        ctx.frame_locals.insert(2, ("J".into(), "byte".into()));
        ctx.outer_frames.entry(0).or_default().insert(751, ("N".into(), "byte".into()));
        ctx.variables.insert(0x4da, ("V".into(), "byte".into()));
        ctx.arrays.insert(0x4da, ("V".into(), 32768));
        let mut evidence = Evidence::default();
        evidence.observe(&code, hops);
        let size = if hops == 1 { 750 } else { 9086 };
        let mut locals = vec![("Frame".into(), format!("array[0..{}] of Byte", size - 1), size)];
        ctx.unit_arrays.insert(64 * hops as i64, evidence.declare(&mut locals, size));
        Engine::new(code, ctx, false)
    }

    #[test]
    fn immediate_row_in_parent_needs_only_the_frame_link() {
        // TPC 7.0 {$G+}: IMUL precedes the single link load even for
        // a signed subscript beyond the short BP displacement range.
        let bytes = b"\x8a\x86\x6a\xff\x98\x69\xc0\x9d\x01\x8b\x7e\x04\x03\xf8\x36\xc6\x85\x7c\xfc\x00";
        let mut e = example(bytes, 1);
        e.ctx.frame_locals.insert(150, ("K".into(), "byte".into()));
        e.label_addrs.insert(e.insns[3].addr);
        assert_eq!(e.unit_row_store(0), None);
        assert!(e.found.array_refs.is_empty() && e.consumed.is_empty());
        e.label_addrs.clear();
        assert_eq!(e.attempt_word_copy_frame(0), RowVerdict::Commit(6));
        assert_eq!(e.found.flats[&0].1, ["  Grid750R413C0D900.Rows[ShortInt(K)].F0 := 0;"]);
        assert!(e.found.array_refs.contains(&(64, "Grid750R413C0D900".into())));
    }

    #[test]
    fn immediate_rows_use_the_declared_byte_and_stop_after_one_store() {
        // Static TPC 7.0 {$G+}: packed 413-byte rows with lower bound 1.
        // Child and Deep each assign two different bytes of the same row.
        const TWO: &[u8] = b"\x8a\x46\xff\x98\x69\xc0\x9d\x01\x8b\x7e\x04\x36\x8b\x7d\x04\x03\xf8";
        const THREE: &[u8] = b"\x8a\x46\xff\x98\x69\xc0\x9d\x01\x8b\x7e\x04\x36\x8b\x7d\x04\x36\x8b\x7d\x04\x03\xf8";
        for (hops, prefix, first, second, gap) in [
            (2, TWO, [0x26, 0xdb, 6], [0x29, 0xdb, 1], 3),
            (3, THREE, [0x27, 0xdb, 1], [0x29, 0xdb, 0], 2),
        ] {
            let store = b"\x36\xc6\x85";
            let bytes = [prefix, store, &first, prefix, store, &second].concat();
            let mut e = example(&bytes, hops);
            let field = e.unit_row_field(0).unwrap();
            let stop = hops as i64 + 5;
            assert_eq!(e.attempt_word_copy_frame(0), RowVerdict::Commit(stop));
            assert_eq!(e.found.flats[&0].1, [format!("  {} := {};", field.text, first[2])]);
            assert!(e.found.array_refs.contains(&field.key) && !e.consumed.contains(&stop));
            let at = e.insns[stop as usize].addr;
            assert_eq!(e.unit_row_store(stop), Some(2 * stop));
            assert_eq!(e.found.flats[&at].1, [format!("  {}.Rows[ShortInt(I)].F{gap} := {};", field.key.1, second[2])]);
            assert_eq!(e.found.array_refs.len(), 1);
            let bytes = [prefix, b"\x36\xfe\x85", &first[..2], prefix, store, &second].concat();
            let mut inc = example(&bytes, hops);
            assert_eq!(inc.unit_row_store(0), Some(stop));
            assert_eq!(inc.found.flats[&0].1, [format!("  Inc({});", field.text)]);
        }
    }

    #[test]
    fn immediate_parent_row_preserves_unsigned_index() {
        let bytes = b"\x8a\x46\xff\x30\xe4\x69\xc0\x9d\x01\x8b\x7e\x04\x03\xf8\x36\xc6\x85\x12\xfd\x00";
        let mut e = example(bytes, 1);
        assert_eq!(e.attempt_word_copy_frame(0), RowVerdict::Commit(6));
        assert_eq!(e.found.flats[&0].1, ["  Grid750R413C0D750.Rows[I].F0 := 0;"]);
        let mut signed = example(bytes, 1);
        signed.ctx.frame_locals.get_mut(&1).unwrap().1 = "shortint".into();
        assert_eq!(signed.unit_row_store(0), Some(6));
        assert_eq!(signed.found.flats[&0].1, ["  Grid750R413C0D750.Rows[Byte(I)].F0 := 0;"]);
        for widen in [&[0x98][..], &[0x30, 0xe4]] {
            for stride in [3, 5, 6] {
                let short = [&bytes[..3], widen, &[0x6b, 0xc0, stride], &bytes[9..]].concat();
                assert_eq!(example(&short, 1).unit_row_store(0), None);
            }
        }
    }

    #[test]
    fn immediate_rows_require_private_access_and_exact_field() {
        let bytes = [&BYTE[12..BYTE.len() - 5], b"\x36\xc6\x85\x27\xdb\x01"].concat();
        for case in 0..7 {
            let mut e = example(&bytes, 3);
            match case {
                0 => e.insns[1].raw = vec![0x30, 0xc0],
                1 => e.insns[5].raw[3] = 6,
                2 => e.insns[6].raw[1] = 0xfa,
                3 => e.insns[7].raw[3] += 1,
                4 => e.insns[7].raw[1] = 0xc7,
                5 => { e.label_addrs.insert(e.insns[4].addr); }
                _ => e.ctx.unit_arrays.clear(),
            }
            assert_eq!(e.unit_row_store(0), None);
            assert!(e.consumed.is_empty() && e.found.array_refs.is_empty());
        }
    }

    #[test]
    fn far_byte_and_guard_share_the_same_field() {
        let mut e = example(BYTE, 3);
        let field = e.unit_row_field(3).unwrap();
        assert_eq!((field.hops, field.access, field.width, field.key.0), (3, 10, 1, 192));
        assert!(e.found.array_refs.is_empty());
        assert!(matches!(e.attempt_word_copy_frame(0), RowVerdict::Commit(11)));
        assert_eq!(e.found.flats[&0].1, [format!("  {} := Ord(PChar(A0)[752]);", field.text)]);
        assert!(e.found.array_refs.contains(&field.key));
        let guard = [&BYTE[12..BYTE.len() - 5], b"\x36\x80\xbd\x1d\xdb\x01"].concat();
        let check = example(&guard, 3);
        assert_eq!(check.unit_row_field(0).unwrap().text, field.text);
        assert!(check.consumed.is_empty());
    }

    #[test]
    fn signed_row_remainder_requires_the_same_field() {
        let row = b"\x8a\x46\xff\x98\x69\xc0\x9d\x01\x8b\x7e\x04\x36\x8b\x7d\x04\x03\xf8";
        for (prefix, adjust, expected) in [
            (&[][..], &b"\x05\x03\x00"[..], "+ 3"),
            (&b"\xa0\xda\x04\x30\xe4\x8b\xd0"[..], &b"\x03\xc2\x48\x48"[..], "+ V - 2"),
        ] {
            let mut code = [&b"\xa0\xda\x04\x30\xe4\x40\x8b\xc8"[..], prefix, row,
                b"\x36\x8a\x85\x26\xdb\x98", adjust, b"\x99\xf7\xf9\x92\x8a\xd0", row,
                b"\x36\x88\x95\x26\xdb"].concat();
            let mut engine = example(&code, 2);
            assert!(engine.unit_row_store(0).is_some());
            assert!(engine.found.flats[&0].1.join(" ").contains(&format!("{expected}) mod (V + 1)")));
            let n = code.len();
            code[n - 2] += 1;
            assert!(example(&code, 2).unit_row_store(0).is_none());
        }
    }

    #[test]
    fn row_remainder_needs_the_staged_low_byte() {
        // Static TPC 7.0 {$G+}: positive and wrapping steps into a byte row.
        let divisor = b"\xa0\xcd\x04\x30\xe4\x40\x8b\xc8";
        let tail = b"\x99\xf7\xf9\x92\x8a\xd0";
        for (prefix, field, numerator) in [
            (&[][..], &b"\x26\x8b\x85\xf0\x02\x05\x09\x00"[..], "Integer((@PChar(@A0)[752])^) + 9"),
            (&divisor[..5], &b"\x26\x03\x85\xf0\x02\x2d\x08\x00"[..], "Byte(Max) + Integer((@PChar(@A0)[752])^) - 8"),
        ] {
            let bytes = [&divisor[..], prefix, &BYTE[..7], field, tail, &BYTE[12..]].concat();
            let mut e = example(&bytes, 3);
            let param = &mut e.ctx.params.get_mut(&64).unwrap()[0];
            param.typename = "Byte".into();
            param.is_var = true;
            e.ctx.variables.insert(0x4cd, ("Max".into(), "shortint".into()));
            let stop = e.insns.len() as i64;
            let dst = e.unit_row_field(stop - 8).unwrap();
            let save = &mut e.insns[stop as usize - 9];
            save.raw[1] = 0xc8;
            assert_eq!(e.unit_row_store(0), None);
            assert!(e.found.array_refs.is_empty());
            e.insns[stop as usize - 9].raw[1] = 0xd0;
            assert_eq!(e.attempt_word_copy_frame(0), RowVerdict::Commit(stop));
            let text = e.found.flats[&0].1.join(" ");
            assert_eq!(text.split_whitespace().collect::<Vec<_>>().join(" "),
                format!("{} := ({numerator}) mod (Byte(Max) + 1);", dst.text));
            assert!(e.found.array_refs.contains(&dst.key));
        }
    }

    #[test]
    fn row_parameter_stores_preserve_signed_division_and_boolean_bytes() {
        let group = b"\x8a\x46\x08\x98\x48\x99\xb9\x03\x00\xf7\xf9\x40\x8a\xd0";
        for (prefix, kind, expected) in [
            (&group[..], "Byte", "Byte((ShortInt(A0) - 1) div 3 + 1)"),
            (&b"\x8a\x56\x08"[..], "Boolean", "Ord(A0)"),
        ] {
            let bytes = [prefix, &BYTE[12..]].concat();
            let mut e = example(&bytes, 3);
            let slot = ParamSlotMirror {
                offset: 8, size: 2, is_link: false, is_var: false, is_result: false,
                typename: kind.into(), capacity: None,
            };
            e.ctx.slots.insert(0, slot);
            let stop = e.insns.len() as i64;
            let dst = e.unit_row_field(stop - 8).unwrap();
            if kind == "Byte" {
                e.insns[5].raw[1] = 0xf1; // DIV instead of IDIV
                assert_eq!(e.unit_row_store(0), None);
                e.insns[5].raw[1] = 0xf9;
            }
            e.ctx.slots[0].is_var = true;
            assert_eq!(e.unit_row_store(0), None);
            assert!(e.found.array_refs.is_empty());
            e.ctx.slots[0].is_var = false;
            assert_eq!(e.attempt_word_copy_frame(0), RowVerdict::Commit(stop));
            assert_eq!(e.found.flats[&0].1[0], format!("  {} := {expected};", dst.text));
        }
    }

    #[test]
    fn staged_byte_needs_an_unbroken_address_and_visible_alias() {
        let mut e = example(BYTE, 3);
        let alias = e.unit_row_field(3).unwrap().key.1;
        e.ctx.frame_locals.insert(4, (alias, "word".into()));
        assert!(e.unit_row_store(0).is_none());
        let mut e = example(BYTE, 3);
        e.insns[4].reloc = true;
        assert!(e.unit_row_store(0).is_none());
        let mut e = example(BYTE, 3);
        e.insns[10].raw[2] = 0x8d; // store CL instead of DL
        assert!(e.unit_row_store(0).is_none());
        let mut e = example(BYTE, 3);
        e.ctx.g_plus = false;
        assert!(e.unit_row_store(0).is_none());
    }

    #[test]
    fn seek_pushes_high_then_low_from_a_declared_row() {
        let bytes = b"\x8d\xbe\x7c\xff\x16\x57\x8b\x7e\x04\x36\x8a\x85\x11\xfd\x98\
            \x6b\xc0\x19\x03\xf8\x36\xff\xb5\x10\xfd\x36\xff\xb5\x0e\xfd\x9a\x01\x00\x01\x00";
        for case in 0..5 {
            let mut ctx = example(PAIR, 1).ctx;
            ctx.body_end = bytes.len() as i64;
            ctx.rtl_safe = true;
            ctx.system_seg = Some(1);
            ctx.helpers.insert(1, crate::model::HelperMirror {
                name: "file_seek".into(), pops: 8, framed: true, note: String::new(),
            });
            ctx.frame_locals.insert(132, ("F".into(), "file".into()));
            let mut e = Engine::new(disassemble_rs(bytes, 0, &Default::default()), ctx, false);
            match case {
                0 => {
                    assert_eq!(e.attempt_seek(0), RowVerdict::Commit(11));
                    assert!(e.found.flats[&0].1[1].ends_with(".Rows[ShortInt(N)].F0)^));"));
                    assert_eq!(e.found.array_refs.len(), 1);
                    continue;
                }
                1 => e.insns[8].raw[3] += 1,
                2 => e.insns[9].reloc = true,
                3 => { e.label_addrs.insert(e.insns[9].addr); }
                _ => e.ctx.unit_arrays.clear(),
            }
            assert_eq!(e.attempt_seek(0), RowVerdict::Next);
            assert!(e.found.array_refs.is_empty() && e.consumed.is_empty());
        }
    }

    #[test]
    fn paired_words_require_both_halves_and_one_private_span() {
        let mut e = example(PAIR, 1);
        assert!(matches!(e.attempt_word_copy_frame(0), RowVerdict::Commit(21)));
        let line = &e.found.flats[&0].1[0];
        assert!(line.contains(".Rows[ShortInt(N)].F0)^) := Pairs84BAR32[ShortInt(I)].C[ShortInt(J)].D;"), "{line}");
        assert!(e.ctx.index_views["Pairs84BAR32"].starts_with("array[-1023..0]"));
        assert_eq!(e.found.array_refs.len(), 1);
        for (i, j) in [(13, 2), (19, 2), (20, 3)] {
            let mut bad = example(PAIR, 1);
            bad.insns[i].raw[j] ^= 1;
            assert!(bad.unit_row_store(0).is_none());
            assert!(bad.ctx.index_views.is_empty() && bad.found.array_refs.is_empty() && bad.consumed.is_empty());
        }
        let mut split = example(PAIR, 1);
        split.label_addrs.insert(split.insns[14].addr);
        assert!(split.unit_row_store(0).is_none());
        let mut shadow = example(BYTE, 3);
        shadow.ctx.nested_owners.remove(&128);
        assert!(shadow.unit_row_store(0).is_none());
        let mut wrong = example(BYTE, 3);
        wrong.insns[2].raw[2] = 0x8d; // CL
        assert!(wrong.unit_row_store(0).is_none());
    }
}
