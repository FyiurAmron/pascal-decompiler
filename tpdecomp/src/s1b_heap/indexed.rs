//! TPC evaluates a zero-based PChar index in AX before walking the
//! static links. A byte assignment ends at the AL store, even when
//! the next instruction tests that same destination.

use crate::index_expr::{parse, Expr, LiveDi, Source, Widen};
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::var_text;

impl Engine {
    pub(crate) fn ancestor_heap_pointer(&self, pos: i64, hops: usize) -> Option<String> {
        let [0x36, 0xc4, operand @ ..] = self.insns.get(pos as usize)?.raw.as_slice() else { return None };
        if operand.first()? & 0x38 != 0x38 || !self.has_link() || hops == 0 { return None }
        let mut owners = crate::nested::parameters::owners(&self.ctx, self.own_start()?);
        for _ in 1..hops {
            let slots = self.ctx.params.get(&owners.next()?)?;
            if !slots.iter().any(|s| s.is_link && s.offset == 4 && s.size == 2) { return None }
        }
        owners.next()?;
        let disp = crate::far_record::disp(operand)?;
        let (name, kind) = self.ancestor_local(hops, disp)?;
        (disp <= -4 && kind == "pointer").then_some(name)
    }

    // Mixing a signed index with a Word can promote the addition to
    // LongInt. This row only recognizes a single 16-bit accumulator.
    fn heap_index_kind(&self, expr: &Expr) -> Option<&str> {
        let Expr::Leaf(source, widen) = expr else { return None };
        let (_, kind) = match source {
            Source::Global(off) => self.ctx.variables.get(off)?,
            Source::Frame(d) if *d < 0 => self.ctx.frame_locals.get(&-d)?,
            _ => return None,
        };
        Some(match widen {
            Widen::Signed => "integer",
            Widen::Unsigned => "byte",
            Widen::Word => kind,
        })
    }

    pub(super) fn ancestor_heap_load(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || self.ctx.outer_frames.is_empty() || !self.has_link() { return None }
        let code = self.insns.get(pos as usize..)?;
        // TPC uses the accumulator-specific opcodes for direct DS loads.
        if matches!(code.first()?.raw.as_slice(), [0x8a | 0x8b, 6, ..]) { return None }
        let index = parse(code, LiveDi::None)?;
        if index.reg != 0 || index.uses_dx { return None }
        let hops = crate::nested::row::links(&code[index.end..])?;
        let at = index.end + hops;
        let [add, load, store, ..] = code.get(at + 1..)? else { return None };
        if add.raw != [3, 0xf8] || load.raw != [0x26, 0x8a, 5] { return None }
        let pointer = self.ancestor_heap_pointer(pos + at as i64, hops)?;
        let (base, column) = match &index.expr {
            Expr::Add(lhs, rhs) if matches!(**rhs, Expr::Leaf(_, Widen::Word)) =>
                (lhs.as_ref(), Some(self.heap_index_kind(rhs)?)),
            expr => (expr, None),
        };
        let row = match base {
            Expr::Scale(src, n @ 2..=32767) => {
                // A Word multiply uses the memory operand directly. Bytes
                // must first widen into AX. Three uses SI, powers use SHL.
                let multiply = code[..index.end].iter().position(|i| matches!(i.raw.first(), Some(0x69 | 0x6b)));
                let expected = if *n == 3 || (*n as u64).is_power_of_two() {
                    None
                } else if matches!(**src, Expr::Leaf(_, Widen::Word)) {
                    Some(0)
                } else {
                    Some(2)
                };
                if (*n == 3) != index.uses_si || multiply != expected { return None }
                src.as_ref()
            }
            expr => expr,
        };
        let kind = self.heap_index_kind(row)?;
        if kind != "byte" && column.is_some_and(|c| c != kind) { return None }
        let subscript = self.render_index_expr(&index.expr)?;
        let (target, ty) = match store.raw.as_slice() {
            &[0xa2, lo, hi] => {
                let off = super::address(lo, hi);
                let entry = self.ctx.variables.get(&off)?;
                (var_text(&self.ctx, off, entry), entry.1.as_str())
            }
            [0x88, ..] => {
                let depth = self.frame_disp(pos + at as i64 + 3, 0x88, 0)?;
                if (depth <= 128) != (store.raw.len() == 3) { return None }
                let (name, kind) = self.ctx.frame_locals.get(&depth)?;
                (name.clone(), kind.as_str())
            }
            _ => return None,
        };
        let access = format!("PChar({pointer})[{subscript}]");
        let value = match ty {
            "byte" => format!("Byte({access})"),
            "shortint" => format!("ShortInt({access})"),
            "char" => access,
            _ => return None,
        };
        let line = format!("  {target} := {value};");
        let count = at + 4;
        let span = &code[..count];
        if line.len() > STATEMENT_CAP || span.iter().any(|i| i.reloc)
            || span.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
        {
            return None;
        }
        let stop = self.straight_group(pos, count)?;
        if stop != pos + count as i64 { return None }
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::SpanCtx;

    // Static TPC 7.0 {$G+,S-}: V := Byte(PChar(P)[Y * 320 + X]).
    // Include the following CMP to catch accidental overconsumption.
    const LOAD: &[u8] = &[
        0x69, 6, 0xea, 0x85, 0x40, 1, 3, 6, 0xe8, 0x85,
        0x8b, 0x7e, 4, 0x36, 0xc4, 0xbd, 0x74, 0xf9, 3, 0xf8,
        0x26, 0x8a, 5, 0x88, 0x86, 0xfd, 0xfe, 0x80, 0xbe, 0xfd, 0xfe, 8,
    ];

    fn engine(bytes: &[u8]) -> Engine {
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 100, 200], body_start: 4,
            nested_owners: [(0, 100), (100, 200)].into(), ..Default::default()
        };
        ctx.slots.push(ParamSlotMirror {
            offset: 4, size: 2, typename: "Word".into(), is_link: true,
            is_result: false, is_var: false, capacity: None,
        });
        ctx.variables.insert(0x85e8, ("X".into(), "word".into()));
        ctx.variables.insert(0x85ea, ("Y".into(), "word".into()));
        ctx.frame_locals.insert(259, ("V".into(), "byte".into()));
        ctx.outer_frames.entry(0).or_default().insert(1676, ("P".into(), "pointer".into()));
        Engine::new(crate::s6::disassemble_rs(bytes, 4, &Default::default()), ctx, false)
    }

    #[test]
    fn zero_based_byte_load_leaves_comparison_unclaimed() {
        let mut e = engine(LOAD);
        assert_eq!(e.sized_heap_statement(0), Some(7));
        assert_eq!(e.found.flats[&4], (31, vec!["  V := Byte(PChar(P)[Y * 320 + X]);".into()]));
        assert!(!e.consumed.contains(&7));
        assert!(e.ctx.index_views.is_empty());
    }

    #[test]
    fn scaled_and_plain_word_indices_use_tpc_encodings() {
        for (prefix, subscript) in [
            (&[0xa1, 0xea, 0x85][..], "Y"),
            (&[0x6b, 6, 0xea, 0x85, 10], "Y * 10"),
            (&[0xa1, 0xea, 0x85, 0xc1, 0xe0, 2], "Y * 4"),
            (&[0xa1, 0xea, 0x85, 0x8b, 0xf0, 0xd1, 0xe0, 1, 0xf0], "Y * 3"),
        ] {
            let mut e = engine(&[prefix, &LOAD[10..]].concat());
            assert!(e.sized_heap_statement(0).is_some());
            assert_eq!(e.found.flats[&4].1, [format!("  V := Byte(PChar(P)[{subscript}]);")]);
        }
        let mut e = engine(&[&[0x6b, 6, 0xea, 0x85, 4][..], &LOAD[10..]].concat());
        assert_eq!(e.sized_heap_statement(0), None);
    }

    #[test]
    fn signed_row_and_integer_column_across_two_links() {
        let mut e = engine(&[
            0x8a, 0x86, 0xfc, 0xfe, 0x98, 0x69, 0xc0, 0x40, 1, 3, 0x86, 0xfa, 0xfe,
            0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 0x36, 0xc4, 0x7d, 0xfa,
            3, 0xf8, 0x26, 0x8a, 5, 0xa2, 0xec, 0x85,
        ]);
        e.ctx.frame_locals.insert(260, ("I".into(), "byte".into()));
        e.ctx.frame_locals.insert(262, ("W".into(), "integer".into()));
        e.ctx.variables.insert(0x85ec, ("Z".into(), "byte".into()));
        e.ctx.outer_frames.entry(100).or_default().insert(6, ("Data".into(), "pointer".into()));
        assert_eq!(e.sized_heap_statement(0), None);
        e.ctx.params.insert(100, e.ctx.slots.clone());
        assert_eq!(e.sized_heap_statement(0), Some(10));
        assert_eq!(e.found.flats[&4].1, ["  Z := Byte(PChar(Data)[ShortInt(I) * 320 + W]);"]);
    }

    #[test]
    fn requires_exact_address_pointer_width_and_private_span() {
        for case in 0..10 {
            let mut e = engine(LOAD);
            match case {
                0 => e.ctx.g_plus = false,
                1 => e.ctx.slots.clear(),
                2 => e.ctx.outer_frames.get_mut(&0).unwrap().get_mut(&1676).unwrap().1 = "word".into(),
                3 => e.ctx.frame_locals.get_mut(&259).unwrap().0 = "p".into(),
                4 => e.ctx.frame_locals.get_mut(&259).unwrap().1 = "word".into(),
                5 => e.insns[3].reloc = true,
                6 => { e.label_addrs.insert(e.insns[5].addr); }
                7 => e.insns[5].raw[2] = 0x0d, // CL for a separate transfer
                8 => e.ctx.variables.get_mut(&0x85ea).unwrap().1 = "integer".into(),
                _ => e.insns[3].raw[2] = 0x85,
            }
            assert_eq!(e.sized_heap_statement(0), None, "case {case}");
            assert!(e.consumed.is_empty() && e.found.flats.is_empty());
        }
    }
}
