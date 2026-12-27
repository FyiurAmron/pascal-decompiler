//! G+ Mem stores whose offset mixes signed coordinates and Word indices.
//! TPC promotes each sum to LongInt, then keeps only AX for the address.
use super::{raw, segment};
use crate::index_expr::{parse, Expr, LiveDi, Source, Widen};
use crate::s1b::Engine;
use crate::span::MInsn;

impl Engine {
    // The Word is evaluated first and saved in BX:CX. CWD comes after
    // the scale and bias, so keep that arithmetic inside the signed term.
    fn long_coordinate(&self, code: &[MInsn]) -> Option<(String, usize)> {
        let (0, ("frame", disp)) = crate::s1a::reg_load(code.first()?)? else { return None };
        if disp >= 0 || raw(code, 1)? != [0x31, 0xd2]
            || raw(code, 2)? != [0x8b, 0xc8] || raw(code, 3)? != [0x8b, 0xda]
        {
            return None;
        }
        let word = self.scalar_local_text(disp, &["word"])?;
        let hops = crate::nested::row::links(&code[4..])?;
        let start = 4 + hops;
        let index = parse(&code[start..], LiveDi::Outer(hops))?;
        let Expr::Offset(product, bias) = &index.expr else { return None };
        let Expr::Scale(base, scale) = product.as_ref() else { return None };
        let shift = (*scale as u64).is_power_of_two();
        if index.reg != 0 || index.end != 4
            || !matches!(base.as_ref(), Expr::Leaf(Source::Outer(_, d), Widen::Signed) if *d < 0)
            || !(3..=32767).contains(&bias.abs()) || !(2..=32767).contains(scale)
            || shift != matches!(raw(code, start + 2)?, [0xd1 | 0xc1, ..])
            || (!shift && *scale <= 6)
            || *raw(code, start + 3)?.first()? != if *bias < 0 { 0x2d } else { 5 }
        {
            return None;
        }
        let join = start + index.end;
        if raw(code, join)? != [0x99] || raw(code, join + 1)? != [3, 0xc1]
            || raw(code, join + 2)? != [0x13, 0xd3]
        {
            return None;
        }
        Some((format!("{} + {word}", self.render_index_expr(&index.expr)?), join + 3))
    }

    pub(super) fn long_memory(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let seg = segment(code, 0)?;
        let (row, used) = self.long_coordinate(&code[2..])?;
        let mul = 2 + used;
        let &[0xb9, lo, hi] = raw(code, mul)? else { return None };
        let pitch = u16::from_le_bytes([lo, hi]);
        if !(7..=32767).contains(&pitch) || pitch.is_power_of_two()
            || raw(code, mul + 1)? != [0x31, 0xdb]
            || raw(code, mul + 3)? != [0x52] || raw(code, mul + 4)? != [0x50]
            || !self.helper_named(pos + mul as i64 + 2, "long_mul")
        {
            return None;
        }
        let (column, used) = self.long_coordinate(&code[mul + 5..])?;
        let pop = mul + 5 + used;
        if raw(code, pop)? != [0x59] || raw(code, pop + 1)? != [0x5b]
            || raw(code, pop + 2)? != [3, 0xc1] || raw(code, pop + 3)? != [0x13, 0xd3]
            || raw(code, pop + 4)? != [0x8b, 0xf8] || raw(code, pop + 5)? != [7]
        {
            return None;
        }
        let &[0x26, 0xc6, 5, value] = raw(code, pop + 6)? else { return None };
        let count = pop + 7;
        if code[..count].windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr)) {
            return None;
        }
        let stop = self.straight_group(pos, count)?;
        let line = format!("  Mem[${seg:04X}:({column}) + ({row}) * {pitch}] := {value};");
        self.commit_line(pos, stop, line)
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;
    use crate::model::{HelperMirror, ParamSlotMirror};
    use crate::s1b::SpanCtx;

    fn example() -> Engine {
        // TPC 7.0 {$G+}: the row sum is saved across the column sum.
        let bytes = [
            0xb8, 0, 0xa0, 0x50,
            0x8b, 0x46, 0xfe, 0x31, 0xd2, 0x8b, 0xc8, 0x8b, 0xda,
            0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xfe, 0x98, 0xc1, 0xe0, 4,
            0x2d, 4, 0, 0x99, 3, 0xc1, 0x13, 0xd3,
            0xb9, 0x40, 1, 0x31, 0xdb, 0x9a, 8, 0, 1, 0, 0x52, 0x50,
            0x8b, 0x46, 0xfc, 0x31, 0xd2, 0x8b, 0xc8, 0x8b, 0xda,
            0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xff, 0x98, 0x6b, 0xc0, 10,
            5, 10, 0, 0x99, 3, 0xc1, 0x13, 0xd3,
            0x59, 0x5b, 3, 0xc1, 0x13, 0xd3, 0x8b, 0xf8, 7, 0x26, 0xc6, 5, 253,
        ];
        let code = crate::s6::disassemble_rs(&bytes, 0, &[40].into());
        let frame = crate::nested::frame_of(&[
            ("L1".into(), "Byte".into(), 1), ("L2".into(), "Byte".into(), 1),
        ]);
        Engine::new(code, SpanCtx {
            g_plus: true, spans: vec![0], body_end: bytes.len() as i64, sub_sp: 4,
            slots: vec![ParamSlotMirror {
                offset: 4, size: 2, typename: "Word".into(), is_link: true,
                is_var: false, is_result: false, capacity: None,
            }],
            frame_locals: [(2, ("L2".into(), "word".into())), (4, ("L4".into(), "word".into()))].into(),
            outer_frames: [(0, frame)].into(), nested_owners: [(0, 64)].into(),
            captured_local_views: true, rtl_safe: true, system_seg: Some(1),
            helpers: [(8, HelperMirror {
                name: "long_mul".into(), pops: 0, framed: false, note: String::new(),
            })].into(),
            ..Default::default()
        }, false)
    }

    #[test]
    fn mixed_width_mem_offset_preserves_order_and_shadowing() {
        let mut e = example();
        assert_eq!(e.segment_memory(0), Some(e.insns.len() as i64));
        assert_eq!(e.found.flats[&0].1, [
            "  Mem[$A000:(ShortInt(L1) * 10 + 10 + L4) + (ShortInt(Outer0040_L2) * 16 - 4 + L2) * 320] := 253;",
        ]);
    }

    #[test]
    fn require_complete_long_sums_and_typed_operands() {
        for case in 0..6 {
            let mut e = example();
            match case {
                0 => e.ctx.system_seg = None,
                1 => e.ctx.frame_locals.get_mut(&4).unwrap().1 = "integer".into(),
                2 => e.ctx.captured_local_views = false,
                3 => e.insns[13].raw[0] = 3, // ADD instead of ADC
                4 => { e.label_addrs.insert(e.insns[18].addr); }
                _ => e.ctx.slots.clear(),
            }
            assert_eq!(e.segment_memory(0), None, "case {case}");
            assert!(e.consumed.is_empty());
        }
    }
}
