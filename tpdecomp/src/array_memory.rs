//! G+ copies from a global byte array to Mem. CX saves the source row
//! across a DX-based column expression, then CL holds the byte to store.
use crate::index_expr::{parse, Expr, LiveDi, Source, Widen};
use crate::s1b::Engine;
use crate::s6::MInsn;

fn byte(e: &Expr) -> bool {
    matches!(e, Expr::Leaf(Source::Frame(_), Widen::Unsigned))
}

fn pitch(n: i64) -> bool {
    n > 6 && !(n as u64).is_power_of_two()
}

fn source_index(code: &[MInsn]) -> Option<Expr> {
    let row = parse(code, LiveDi::None)?;
    let Expr::Scale(base, n) = &row.expr else { return None };
    if row.end != 3 || row.reg != 0 || !byte(base) || !pitch(*n)
        || code.get(row.end)?.raw != [0x8b, 0xc8]
    {
        return None;
    }
    let column = parse(&code[row.end + 1..], LiveDi::None)?;
    let Expr::Add(scaled, x) = &column.expr else { return None };
    // The bias can precede both register joins or follow both. Preserve
    // that grouping: TPC emits the immediate at different positions.
    let (product, trailing) = match scaled.as_ref() {
        Expr::Offset(product, 3..=32767) => (product.as_ref(), false),
        e => (e, true),
    };
    let Expr::Scale(twice, 3) = product else { return None };
    if !matches!(twice.as_ref(), Expr::Scale(b, 2) if byte(b)) || !byte(x)
        || !column.uses_si || !column.uses_dx || column.reg != 0
        || column.end != 10 + usize::from(!trailing)
        || code[9].raw != [0xd1, 0xe0]
        || code.get(row.end + 1 + column.end)?.raw != [3, 0xc1]
        || code.get(16)?.raw != [0x8b, 0xf8]
    {
        return None;
    }
    let sum = Expr::Add(Box::new(column.expr), Box::new(row.expr));
    if !trailing { return Some(sum) }
    let [0x2d, lo, hi] = code[15].raw.as_slice() else { return None };
    let delta = i64::from(u16::from_le_bytes([*lo, *hi]));
    (3..=32767).contains(&delta).then(|| Expr::Offset(Box::new(sum), -delta))
}

fn destination(code: &[MInsn]) -> Option<Expr> {
    let index = parse(code, LiveDi::None)?;
    let Expr::Add(left, x) = &index.expr else { return None };
    let Expr::Add(product, origin) = left.as_ref() else { return None };
    let Expr::Scale(row, n) = product.as_ref() else { return None };
    let Expr::Add(y, top) = row.as_ref() else { return None };
    let word = |e: &Expr| matches!(e, Expr::Leaf(Source::Frame(_), Widen::Word));
    (index.end == 10 && index.reg == 7 && index.uses_dx && code[9].raw == [0x8b, 0xf8]
        && byte(x) && byte(y) && word(top) && word(origin) && pitch(*n)).then_some(index.expr)
}

impl Engine {
    pub(super) fn array_memory(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?.get(..32)?;
        let [0x8a, 0x8d, lo, hi] = code[17].raw.as_slice() else { return None };
        let base = i64::from(u16::from_le_bytes([*lo, *hi]));
        let (array, _) = self.ctx.arrays.get(&base)?;
        if code[30].raw != [7] || code[31].raw != [0x26, 0x88, 0x0d]
            || code.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
        {
            return None;
        }
        let stop = self.straight_group(pos, code.len())?;
        let seg = super::segment(code, 18)?;
        let source = self.render_index_expr(&source_index(code)?)?;
        let offset = self.render_index_expr(&destination(&code[20..])?)?;
        self.commit_line(pos, stop, format!("  Mem[${seg:04X}:{offset}] := {array}[{source}];"))
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::SpanCtx;

    // TPC 7.0 {$G+}: the right operand is evaluated first at both
    // register joins. Change the DS base and destination pitch independently.
    fn example(join: &[u8]) -> Engine {
        let mut bytes = b"\x8a\x46\xfe\x30\xe4\x69\xc0\x40\x01\x8b\xc8\
            \x8a\x46\xff\x30\xe4\x8b\xd0\x8a\x46\x06\x30\xe4\
            \xd1\xe0\x8b\xf0\xd1\xe0\x01\xf0".to_vec();
        bytes.extend_from_slice(join);
        bytes.extend_from_slice(b"\x8b\xf8\x8a\x8d\x00\x02\xb8\x00\xb8\x50\
            \x8a\x46\xff\x30\xe4\x8b\xd0\x8a\x46\xfe\x30\xe4\
            \x03\x46\x08\x69\xc0\xc8\x00\x03\x46\x0a\x03\xc2\x8b\xf8\x07\x26\x88\x0d");
        let slots = [(10, "Word"), (8, "Word"), (6, "Byte")].into_iter()
            .map(|(offset, ty)| ParamSlotMirror {
                offset, size: 2, typename: ty.into(), is_link: false,
                is_var: false, is_result: false, capacity: None,
            }).collect();
        let ctx = SpanCtx {
            slots, body_end: bytes.len() as i64, g_plus: true,
            arrays: [(512, ("Data".into(), 32768))].into(),
            frame_locals: [(1, ("X".into(), "byte".into())), (2, ("Y".into(), "byte".into()))].into(),
            ..Default::default()
        };
        Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn preserve_source_bias_position() {
        for (join, index) in [
            ([5, 0, 4, 3, 0xc2, 3, 0xc1], "((A2 * 2 * 3 + 1024) + X) + Y * 320"),
            ([3, 0xc2, 3, 0xc1, 0x2d, 0, 1], "((A2 * 2 * 3 + X) + Y * 320) - 256"),
        ] {
            let mut e = example(&join);
            assert_eq!(e.segment_memory(0), Some(32));
            assert_eq!(e.found.flats[&0].1, [
                format!("  Mem[$B800:((Y + A1) * 200 + A0) + X] := Data[{index}];"),
            ]);
        }
    }

    #[test]
    fn require_complete_transfer_and_typed_source() {
        for case in 0..7 {
            let mut e = example(&[5, 0, 4, 3, 0xc2, 3, 0xc1]);
            match case {
                0 => e.ctx.arrays.clear(),
                1 => e.ctx.slots[2].is_var = true,
                2 => e.insns[15].raw[1] = 0xc2,
                3 => e.insns[31].raw[2] = 5,
                4 => e.insns[18].reloc = true,
                5 => { e.label_addrs.insert(e.insns[20].addr); }
                _ => e.ctx.g_plus = false,
            }
            assert_eq!(e.segment_memory(0), None, "case {case}");
            assert!(e.consumed.is_empty());
        }
    }
}
