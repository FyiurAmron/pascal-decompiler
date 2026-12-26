//! G+ scalar arithmetic ending in a direct frame store.

use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::{imul_immediate, shift_immediate, word_ref_text, ImulSource};
use crate::s6::MInsn;

fn divisor(insn: &MInsn) -> Option<i16> {
    let &[0xb9, lo, hi] = insn.raw.as_slice() else { return None };
    let value = i16::from_le_bytes([lo, hi]);
    (value > 1).then_some(value)
}

impl Engine {
    pub(super) fn frame_scale(&self, pos: i64) -> Option<(i64, String)> {
        let w = self.insns.get(pos as usize..)?;
        let (count, line) = match w.first()?.raw.first()? {
            0xa0 => (17, self.scaled_byte(w.get(..17)?)?),
            0x69 | 0x6b | 0x8b => self.scaled_word(w)?,
            _ => return None,
        };
        let code = w.get(..count)?;
        if line.len() > STATEMENT_CAP || code.iter().any(|i| i.reloc)
            || code[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        let stop = self.take(pos, code.last()?.end() - code[0].addr)?;
        (stop == pos + count as i64).then_some((stop, line))
    }

    fn scaled_word(&self, w: &[MInsn]) -> Option<(usize, String)> {
        let word = |d: u8| word_ref_text(&self.ctx, "frame", i64::from(d as i8), "word");
        let product = |insn: &MInsn| {
            let (0, ImulSource::Frame(d), factor) = imul_immediate(insn)? else {
                return None;
            };
            // TPC reduces small constants and powers of two to shifts/adds.
            if factor < 7 || (factor as u16).is_power_of_two() {
                return None;
            }
            let name = word_ref_text(&self.ctx, "frame", d, "word")?;
            Some(format!("{name} * {factor}"))
        };
        let raw = |n: usize| Some(w.get(n)?.raw.as_slice());
        let (add, lhs) = if let &[0x8b, 0x46, d] = raw(0)? {
            let source = word(d)?;
            match raw(1)? {
                [0xc1, ..] => {
                    let shift = shift_immediate(&w[1])?;
                    if shift.rm != 0xc0 || !matches!(shift.op, "shl" | "shr")
                        || !(2..=15).contains(&shift.count)
                    {
                        return None;
                    }
                    (2, format!("{source} {} {}", shift.op, shift.count))
                }
                [0x31, 0xd2] if raw(3)? == [0xf7, 0xf1] && raw(4)? == [0x92] => {
                    (5, format!("{source} mod {}", divisor(&w[2])?))
                }
                _ => return None,
            }
        } else if raw(1)? == [0x8b, 0xd0] && raw(3)? == [3, 0xc2] {
            // TPC evaluates the right product first and saves it in DX.
            let &[0x89, 0x46, dst] = raw(4)? else { return None };
            return Some((5, format!("  {} := {} + {};", word(dst)?, product(&w[2])?, product(&w[0])?)));
        } else {
            (1, product(&w[0])?)
        };
        let &[3, 0x46, rhs] = raw(add)? else { return None };
        let &[0x89, 0x46, dst] = raw(add + 1)? else { return None };
        Some((add + 2, format!("  {} := {lhs} + {};", word(dst)?, word(rhs)?)))
    }

    // Each CWD discards MUL's high word and sign extends AX before IDIV.
    // Keep both divisions inside the expression and narrow only on store.
    fn scaled_byte(&self, w: &[MInsn]) -> Option<String> {
        let raw = |n: usize| w[n].raw.as_slice();
        let global = |n, kind| {
            let &[0xa0, l, h] = raw(n) else { return None };
            word_ref_text(&self.ctx, "mem", u16::from_le_bytes([l, h]).into(), kind)
        };
        let &[0x8a, 0x46, src] = raw(6) else { return None };
        let &[0x88, 0x46, dst] = raw(16) else { return None };
        if raw(1) != [0x98] || raw(2) != [0x8b, 0xd8] || raw(4) != [0x30, 0xe4]
            || raw(5) != [0x8b, 0xd0] || raw(7) != [0x98] || raw(8) != [0xf7, 0xe2]
            || raw(12) != [0xf7, 0xe3]
            || [9, 13].iter().any(|&n| raw(n) != [0x99] || raw(n + 2) != [0xf7, 0xf9])
        {
            return None;
        }
        let byte = |d: u8| word_ref_text(&self.ctx, "frame", i64::from(d as i8), "byte");
        let inner = format!("ShortInt({}) * {} div {}", byte(src)?, global(3, "byte")?, divisor(&w[10])?);
        Some(format!("  {} := ({inner}) * {} div {};", byte(dst)?, global(0, "shortint")?, divisor(&w[14])?))
    }
}

#[cfg(test)]
mod tests {
    use crate::model::ParamSlotMirror;
    use crate::s1b::{Engine, RowVerdict, SpanCtx};
    use crate::s6::disassemble_rs;

    fn scan(code: &[u8]) -> Engine {
        let slot = |offset, kind: &str| ParamSlotMirror {
            offset, size: 2, is_var: false, typename: kind.into(),
            capacity: None, is_link: false, is_result: false,
        };
        let mut ctx = SpanCtx {
            g_plus: true,
            slots: vec![slot(10, "Word"), slot(8, "Word"), slot(6, "Byte")],
            body_end: code.len() as i64,
            ..SpanCtx::default()
        };
        for depth in [2, 4, 6] {
            ctx.frame_locals.insert(depth, (format!("L{depth}"), "word".into()));
        }
        ctx.variables.insert(0x50, ("S".into(), "shortint".into()));
        ctx.variables.insert(0x51, ("B".into(), "byte".into()));
        Engine::new(disassemble_rs(code, 0, &Default::default()), ctx, false)
    }

    // Static TPC 7.0 {$G+}, including the right-to-left product evaluation.
    const PRODUCTS: &[u8] = &[
        0x6b, 0x46, 10, 10, 0x8b, 0xd0, 0x69, 0x46, 8, 0x80, 12, 3, 0xc2, 0x89, 0x46, 0xfe,
    ];
    const SCALE: &[u8] = &[
        0xa0, 0x50, 0, 0x98, 0x8b, 0xd8, 0xa0, 0x51, 0, 0x30, 0xe4, 0x8b, 0xd0, 0x8a,
        0x46, 6, 0x98, 0xf7, 0xe2, 0x99, 0xb9, 64, 0, 0xf7, 0xf9, 0xf7, 0xe3, 0x99,
        0xb9, 100, 0, 0xf7, 0xf9, 0x88, 0x46, 6,
    ];

    #[test]
    fn frame_assignments() {
        for (code, expected) in [
            (PRODUCTS, "  L2 := A1 * 3200 + A0 * 10;"),
            (&[0x69, 0x46, 8, 64, 1, 3, 0x46, 10, 0x89, 0x46, 0xfe], "  L2 := A1 * 320 + A0;"),
            (&[0x8b, 0x46, 0xfc, 0xc1, 0xe8, 4, 3, 0x46, 0xfa, 0x89, 0x46, 0xfa], "  L6 := L4 shr 4 + L6;"),
            (&[0x8b, 0x46, 0xfc, 0x31, 0xd2, 0xb9, 16, 0, 0xf7, 0xf1, 0x92, 3, 0x46, 0xfe, 0x89, 0x46, 0xfc], "  L4 := L4 mod 16 + L2;"),
            (SCALE, "  A2 := (ShortInt(A2) * B div 64) * S div 100;"),
        ] {
            let mut e = scan(code);
            assert!(matches!(e.attempt_word_arith(0), RowVerdict::Commit(n) if n as usize == e.insns.len()));
            assert_eq!(e.found.flats[&0].1, [expected]);
        }
    }

    #[test]
    fn rejects_wrong_dialect_control_flow_and_types() {
        let mut e = scan(PRODUCTS);
        e.ctx.g_plus = false;
        assert!(matches!(e.attempt_word_arith(0), RowVerdict::Next));
        e.ctx.g_plus = true;
        e.jumpers.insert(4, vec![0]);
        assert!(e.frame_scale(0).is_none());
        let mut e = scan(SCALE);
        e.ctx.slots[2].is_var = true;
        assert!(e.frame_scale(0).is_none());
        let mut unsigned = SCALE.to_vec();
        unsigned[24] = 0xf1;
        assert!(scan(&unsigned).frame_scale(0).is_none());
        let mut indexed = PRODUCTS.to_vec();
        indexed[14] = 0x43;
        assert!(scan(&indexed).frame_scale(0).is_none());
    }
}
