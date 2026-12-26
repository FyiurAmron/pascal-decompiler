//! G+ scalar index arithmetic. Callers establish the dialect, the incoming
//! DI base and the absence of alternate entries before using a parsed span.
//! A leaf identifies storage only; its Pascal name and type need owner evidence.

use crate::s1b_help::{imul_immediate, index_operand, shift_immediate, ImulSource};
use crate::s6::MInsn;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LiveDi {
    None,
    Outer(usize),
    Es,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    Frame(i64),
    Global(i64),
    Outer(usize, i64),
    Es(i64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Widen {
    Signed,
    Unsigned,
    Word,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Expr {
    Leaf(Source, Widen),
    Scale(Box<Expr>, i64),
    /// ADD destination first, then the saved or memory operand.
    Add(Box<Expr>, Box<Expr>),
    Offset(Box<Expr>, i64),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct IndexExpr {
    pub end: usize,
    pub expr: Expr,
    pub reg: u8,
    pub uses_dx: bool,
    pub uses_si: bool,
    pub live: LiveDi,
}

fn source(operand: ImulSource, live: LiveDi) -> Option<Source> {
    match (operand, live) {
        (ImulSource::Frame(d), _) => Some(Source::Frame(d)),
        (ImulSource::Global(d), _) => Some(Source::Global(d)),
        (ImulSource::Outer(d), LiveDi::Outer(hops)) if hops > 0 => Some(Source::Outer(hops, d)),
        (ImulSource::Es(d), LiveDi::Es) => Some(Source::Es(d)),
        _ => None,
    }
}

fn memory(raw: &[u8], op: u8, live: LiveDi) -> Option<Source> {
    let (seg, rest) = match raw {
        [seg @ (0x26 | 0x36), opcode, rest @ ..] if *opcode == op => (Some(*seg), rest),
        [opcode, rest @ ..] if *opcode == op => (None, rest),
        _ => return None,
    };
    let (0, operand) = index_operand(seg, rest)? else { return None };
    source(operand, live)
}

fn leaf(code: &[MInsn], live: LiveDi) -> Option<IndexExpr> {
    let first = code.first()?;
    let (expr, reg, end) = if let Some((dest @ (0 | 7), operand, scale)) = imul_immediate(first) {
        let word = Expr::Leaf(source(operand, live)?, Widen::Word);
        (Expr::Scale(Box::new(word), scale), dest, 1)
    } else {
        let raw = first.raw.as_slice();
        let (src, byte) = match raw {
            [op @ (0xa0 | 0xa1), lo, hi] => {
                (Source::Global(i64::from(u16::from_le_bytes([*lo, *hi]))), *op == 0xa0)
            }
            _ => match memory(raw, 0x8a, live) {
                Some(src) => (src, true),
                None => (memory(raw, 0x8b, live)?, false),
            },
        };
        let widen = if byte {
            match code.get(1)?.raw.as_slice() {
                [0x98] => Widen::Signed,
                [0x30, 0xe4] => Widen::Unsigned,
                _ => return None,
            }
        } else {
            Widen::Word
        };
        (Expr::Leaf(src, widen), 0, 1 + usize::from(byte))
    };
    Some(IndexExpr {
        end, expr, reg, uses_dx: false, uses_si: false,
        live: if reg == 7 { LiveDi::None } else { live },
    })
}

/// Exact G+ MOV AL / CBW / IMUL prefix of a one-index byte store.
/// Return the unscaled subscript; the declaration supplies the stride.
pub(crate) fn signed_byte_scale(code: &[MInsn], dest: u8) -> Option<(Expr, i64)> {
    let [load, widen, mul, ..] = code else { return None };
    if widen.raw != [0x98] || load.reloc || widen.reloc { return None }
    let (reg, ImulSource::Register(0), stride) = imul_immediate(mul)? else { return None };
    // TPC 7.0 uses shifts and adds for 3, 5 and 6 in both AX and DI.
    if reg != dest || stride <= 6 || (stride as u64).is_power_of_two() { return None }
    let index = leaf(code, LiveDi::None)?.expr;
    match index {
        Expr::Leaf(Source::Frame(d), Widen::Signed) if d < 0 => {}
        Expr::Leaf(Source::Global(_), Widen::Signed) if load.raw[0] == 0xa0 => {}
        _ => return None,
    }
    Some((index, stride))
}

fn scale(ins: &MInsn, reg: u8) -> Option<(u8, i64)> {
    if let Some((dest @ (0 | 7), ImulSource::Register(src), n)) = imul_immediate(ins) {
        return (src == reg).then_some((dest, n));
    }
    if ins.raw == [0xd1, 0xe0 | reg] {
        return Some((reg, 2));
    }
    let shift = shift_immediate(ins)?;
    (shift.op == "shl" && shift.width == 2 && shift.rm == (0xc0 | reg)
        && (2..=15).contains(&shift.count)).then(|| (reg, 1_i64 << shift.count))
}

impl IndexExpr {
    fn set_reg(&mut self, reg: u8) {
        self.reg = reg;
        if reg == 7 {
            self.live = LiveDi::None;
        }
    }

    fn extend(mut self, code: &[MInsn]) -> Self {
        while let Some(ins) = code.get(self.end) {
            let raw = ins.raw.as_slice();
            if let Some((dest, factor)) = scale(ins, self.reg) {
                self.set_reg(dest);
                self.expr = Expr::Scale(Box::new(self.expr), factor);
            } else if raw == [0x8b, 0xf8] && self.reg == 0 {
                self.set_reg(7);
            } else if raw == [0x8b, 0xf0] && self.reg == 0
                && code.get(self.end + 1).is_some_and(|s| s.raw == [0xd1, 0xe0])
                && code.get(self.end + 2).is_some_and(|a| a.raw == [0x01, 0xf0])
            {
                self.uses_si = true;
                self.expr = Expr::Scale(Box::new(self.expr), 3);
                self.end += 2;
            } else if let Some(src) = memory(raw, 0x03, self.live).filter(|_| self.reg == 0) {
                self.expr = Expr::Add(Box::new(self.expr), Box::new(Expr::Leaf(src, Widen::Word)));
            } else {
                let delta = match raw {
                    [op] if *op == 0x40 + self.reg => 1,
                    [op] if *op == 0x48 + self.reg => -1,
                    [op @ (0x05 | 0x2d), lo, hi] if self.reg == 0 => {
                        let imm = i64::from(i16::from_le_bytes([*lo, *hi]));
                        if *op == 0x05 { imm } else { -imm }
                    }
                    _ => break,
                };
                self.expr = match self.expr {
                    Expr::Offset(base, prior) if prior.signum() == delta.signum() => {
                        Expr::Offset(base, prior + delta)
                    }
                    expr => Expr::Offset(Box::new(expr), delta),
                };
            }
            self.end += 1;
        }
        self
    }
}

/// Return the longest complete scalar prefix, counting instructions from
/// zero. A save for a later address calculation belongs to the caller.
pub(crate) fn parse(code: &[MInsn], live: LiveDi) -> Option<IndexExpr> {
    // Bound lookahead as well as the depth of the returned expression tree.
    let code = &code[..code.len().min(32)];
    let mut result = leaf(code, live)?.extend(code);
    while result.reg == 0 && code.get(result.end).is_some_and(|i| i.raw == [0x8b, 0xd0]) {
        let start = result.end + 1;
        let Some(next) = leaf(&code[start..], result.live) else { break };
        let mut next = next.extend(&code[start..]);
        let join = start + next.end;
        if !code.get(join).is_some_and(|i| i.raw == [0x03, 0xc2 | (next.reg << 3)]) {
            break;
        }
        next.end = join + 1;
        next.uses_dx = true;
        next.uses_si |= result.uses_si;
        next.expr = Expr::Add(Box::new(next.expr), Box::new(result.expr));
        result = next.extend(code);
    }
    let span = &code[..result.end];
    if span.iter().any(|i| i.reloc) || span.windows(2).any(|w| w[0].end() != w[1].addr) {
        return None;
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Expr::{Add, Leaf, Offset, Scale};
    use Source::{Es, Frame, Global, Outer};
    use Widen::{Signed, Unsigned, Word};

    fn decode(bytes: &[u8]) -> Vec<MInsn> {
        crate::s6::disassemble_rs(bytes, 0, &Default::default())
    }

    #[test]
    fn es_product_needs_a_proven_base_and_canonical_encoding() {
        let code = decode(&[0x26, 0x6b, 0x85, 0xf0, 2, 20, 0x8b, 0xc8]);
        assert_eq!(parse(&code, LiveDi::None), None);
        assert_eq!(parse(&code, LiveDi::Outer(1)), None);
        let product = parse(&code, LiveDi::Es).unwrap();
        assert_eq!(product.end, 1);
        assert_eq!(product.live, LiveDi::Es);
        assert_eq!(product.expr, Scale(Box::new(Leaf(Es(752), Word)), 20));
        let zero = decode(&[0x26, 0x69, 5, 0x80, 0]);
        assert_eq!(imul_immediate(&zero[0]), Some((0, ImulSource::Es(0), 128)));
        for bytes in [
            &[0x26, 0x6b, 0x45, 0, 3][..], &[0x26, 0x6b, 0x85, 3, 0, 4],
            &[0x26, 0x69, 0x45, 4, 10, 0], &[0x26, 0x6b, 0x46, 4, 3],
            &[0x26, 0x6b, 0xc0, 4],
        ] {
            assert_eq!(imul_immediate(&decode(bytes)[0]), None);
        }
    }

    #[test]
    fn signed_sum_stops_before_an_unmatched_address_save() {
        let code = decode(&[
            0x8a, 0x46, 0xfe, 0x98, 0x8b, 0xd0, 0x8a, 0x46, 0xfd, 0x98,
            0xc1, 0xe0, 2, 3, 0xc2, 0x40, 0x40, 0x6b, 0xc0, 10,
            0x8b, 0xd0, 0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 6, 0x30, 0xe4, 0x69, 0xc0, 200, 0,
        ]);
        let index = parse(&code, LiveDi::None).unwrap();
        let sum = Add(Box::new(Scale(Box::new(Leaf(Frame(-3), Signed)), 4)),
            Box::new(Leaf(Frame(-2), Signed)));
        assert_eq!(index.expr, Scale(Box::new(Offset(Box::new(sum), 2)), 10));
        assert!(index.uses_dx && !index.uses_si);
        assert_eq!(index.end, 10);
        assert_eq!(parse(&code[12..], LiveDi::None), None);
        let row = parse(&code[12..], LiveDi::Outer(1)).unwrap();
        assert_eq!(row.expr, Scale(Box::new(Leaf(Outer(1, 6), Unsigned)), 200));
        assert_eq!(row.end, 3);
    }

    #[test]
    fn si_triple_and_word_add_before_dx_join() {
        let code = decode(&[
            0x69, 0x46, 0xfe, 0x40, 1, 0x8b, 0xd0, 0x8a, 0x46, 6, 0x30, 0xe4,
            0x2d, 0x30, 0, 0xd1, 0xe0, 0x8b, 0xf0, 0xd1, 0xe0, 1, 0xf0,
            3, 0x46, 0xfc, 3, 0xc2, 0x8b, 0x7e, 4, 3, 0xf8,
        ]);
        let parsed = parse(&code, LiveDi::None).unwrap();
        let adjusted = Offset(Box::new(Leaf(Frame(6), Unsigned)), -48);
        let product = Scale(Box::new(Scale(Box::new(adjusted), 2)), 3);
        let inner = Add(Box::new(product), Box::new(Leaf(Frame(-4), Word)));
        assert_eq!(parsed.expr, Add(Box::new(inner), Box::new(Scale(Box::new(Leaf(Frame(-2), Word)), 320))));
        assert_eq!((parsed.end, parsed.reg, parsed.uses_dx, parsed.uses_si), (11, 0, true, true));
    }

    #[test]
    fn saved_column_joins_a_shifted_di_without_reusing_the_old_base() {
        let code = decode(&[
            0x8a, 0x46, 0xff, 0x98, 0xd1, 0xe0, 0x8b, 0xd0,
            0x36, 0x8a, 0x45, 6, 0x30, 0xe4, 0x8b, 0xf8, 0xc1, 0xe7, 3,
            3, 0xfa, 0x8b, 0x8d, 0xfc, 0xff,
        ]);
        let parsed = parse(&code, LiveDi::Outer(2)).unwrap();
        let row = Scale(Box::new(Leaf(Outer(2, 6), Unsigned)), 8);
        let column = Scale(Box::new(Leaf(Frame(-1), Signed)), 2);
        assert_eq!(parsed.expr, Add(Box::new(row), Box::new(column)));
        assert_eq!((parsed.end, parsed.reg, parsed.live), (9, 7, LiveDi::None));
        let unproven = parse(&code, LiveDi::None).unwrap();
        assert_eq!((unproven.end, unproven.uses_dx), (3, false));
    }

    #[test]
    fn di_output_invalidates_base_and_excludes_relocations_and_gaps() {
        let mut code = decode(&[0xa0, 0x42, 0, 0x98, 0x48, 0x6b, 0xf8, 13]);
        let parsed = parse(&code, LiveDi::Outer(2)).unwrap();
        assert_eq!(parsed.expr, Scale(Box::new(Offset(Box::new(Leaf(Global(66), Signed)), -1)), 13));
        assert_eq!((parsed.reg, parsed.live), (7, LiveDi::None));
        code[1].reloc = true;
        assert_eq!(parse(&code, LiveDi::None), None);
        code[1].reloc = false;
        code[2].addr += 1;
        assert_eq!(parse(&code, LiveDi::None), None);
        assert_eq!(parse(&decode(&[0x8a, 0x46, 0xff, 0x90]), LiveDi::None), None);
    }
}
