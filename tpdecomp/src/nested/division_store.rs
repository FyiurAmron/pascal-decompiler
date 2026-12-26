//! Signed division in a staged array assignment. Only the exact address
//! sequences below may intervene between saving and reusing a register.

use super::super::word_copy::element;
use crate::index_expr::{parse, Expr, LiveDi, Source, Widen};
use crate::s1b::Engine;
use crate::s6::MInsn;

fn division(code: &mut &[MInsn], operand: u8) -> Option<&'static str> {
    let (div, tail) = code.split_first()?;
    if div.raw != [0xf7, operand] { return None }
    *code = tail;
    if tail.first()?.raw == [0x92] {
        *code = &tail[1..];
        Some("mod")
    } else {
        Some("div")
    }
}

impl Engine {
    pub(super) fn unit_division_store(&mut self, pos: i64) -> Option<i64> {
        match self.insns.get(pos as usize)?.raw.first()? {
            0xa0 => self.divided_word_store(pos),
            0x8a => self.divided_byte_store(pos),
            _ => None,
        }
    }

    fn divided_word_store(&mut self, pos: i64) -> Option<i64> {
        let all = self.insns.get(pos as usize..)?;
        let [load, clear, inc, save, rest @ ..] = all else { return None };
        let &[0xa0, lo, hi] = load.raw.as_slice() else { return None };
        if clear.raw != [0x30, 0xe4] || inc.raw != [0x40] { return None }
        let global = Source::Global(i64::from(u16::from_le_bytes([lo, hi])));
        let limit = self.render_index_expr(&Expr::Leaf(global, Widen::Unsigned))?;
        // A second use of the bound reserves CX for the addend. TPC
        // saves the divisor in BX instead. Neither cell index touches it.
        let (mut code, divisor, addend) = match save.raw.as_slice() {
            [0x8b, 0xc8] => (rest, 0xf9, "1"),
            [0x8b, 0xd8] => {
                let [again, widen, stage, tail @ ..] = rest else { return None };
                if again.raw != load.raw || widen.raw != clear.raw || stage.raw != [0x8b, 0xc8] {
                    return None;
                }
                (tail, 0xfb, limit.as_str())
            }
            _ => return None,
        };
        let (value, source_key) = self.unit_array_element(&element(&mut code, true, 0)?)?;
        let [adjust, cwd, tail @ ..] = code else { return None };
        if cwd.raw != [0x99] || !matches!((divisor, adjust.raw.as_slice()), (0xf9, [0x40]) | (0xfb, [3, 0xc1])) {
            return None;
        }
        code = tail;
        let op = division(&mut code, divisor)?;
        let (stage, tail) = code.split_first()?;
        if stage.raw != [0x8b, 0xc8] { return None }
        code = tail;
        let (target, key) = self.unit_array_element(&element(&mut code, false, 1)?)?;
        let stop = pos + (all.len() - code.len()) as i64;
        let src = format!("(Integer({value}) + {addend}) {op} ({limit} + 1)");
        self.commit_cell_store(pos, stop, &target, key, &src)?;
        self.found.array_refs.insert(source_key);
        Some(stop)
    }

    fn divided_byte_store(&mut self, pos: i64) -> Option<i64> {
        let all = self.insns.get(pos as usize..)?;
        if all.get(1)?.raw != [0x98] { return None }
        let input = parse(all, LiveDi::None)?;
        let local = |e: &Expr| matches!(e, Expr::Leaf(Source::Frame(d), Widen::Signed) if *d < 0);
        let mut lhs = self.render_index_expr(&input.expr)?;
        if let Expr::Offset(base, _) = &input.expr {
            if !local(base) { return None }
            let &[0x2d, lo, hi] = all.get(2)?.raw.as_slice() else { return None };
            if input.end != 3 || i16::from_le_bytes([lo, hi]) < 3 { return None }
            lhs = format!("({lhs})");
        } else if !local(&input.expr) {
            return None;
        }
        let [cwd, mov, tail @ ..] = all.get(input.end..)? else { return None };
        let &[0xb9, lo, hi] = mov.raw.as_slice() else { return None };
        let divisor = i16::from_le_bytes([lo, hi]);
        if cwd.raw != [0x99] || divisor < 2 { return None }
        let mut code = tail;
        let op = division(&mut code, 0xf9)?;
        let mut value = format!("{lhs} {op} {divisor}");
        let mut at = pos + (all.len() - code.len()) as i64;
        let mut pending = None;
        if code.first()?.raw != [0x8a, 0xc8] {
            let (load, columns, index) = self.lookup_selector(at + 1)?;
            // Matrix addressing consumes DX for the column. A lone
            // shifted DI leaves DX available for the division result.
            let reg = if columns == 1 { 2 } else { 1 };
            if code.first()?.raw != [0x8b, 0xc0 | (reg << 3)] { return None }
            let [byte, widen, rest @ ..] = self.insns.get(load as usize..)? else { return None };
            let &[0x8a, 0x85, lo, hi] = byte.raw.as_slice() else { return None };
            if widen.raw != [0x30, 0xe4] { return None }
            let base = u16::from_le_bytes([lo, hi]).wrapping_sub(1);
            let (access, name, decl) = self.lookup_view(base, columns, &index)?;
            pending = Some((name, decl));
            let (bias, join) = match rest.first()?.raw.as_slice() {
                [0x2d, lo, hi] => {
                    let n = i16::from_le_bytes([*lo, *hi]);
                    if n < 3 { return None }
                    (format!(" - {n}"), 1)
                }
                _ => (String::new(), 0),
            };
            let &[opcode, rm] = rest.get(join)?.raw.as_slice() else { return None };
            if rm != (0xc0 | reg) { return None }
            let sign = match opcode { 3 => '+', 0x2b => '-', _ => return None };
            value = format!("Hi({access}){bias} {sign} {value}");
            at = load + 3 + join as i64;
        }
        if self.insns.get(at as usize)?.raw != [0x8a, 0xc8] { return None }
        let (stop, target, key) = self.unit_cell_store(at + 1, 1)?;
        self.commit_cell_store(pos, stop, &target, key, &format!("Byte({value})"))?;
        self.ctx.index_views.extend(pending);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::index_store::tests::engine;

    fn word(bx: bool, remainder: bool) -> Engine {
        // TPC 7.0 {$G+}: (Integer(cell.F10) + 1) mod (Byte(B) + 1)
        // or (Integer(cell.F12) + Byte(B)) mod (Byte(B) + 1).
        let mut code = vec![0xa0, 0xcd, 4, 0x30, 0xe4, 0x40, 0x8b];
        if bx {
            code.extend([0xd8, 0xa0, 0xcd, 4, 0x30, 0xe4, 0x8b, 0xc8]);
        } else {
            code.push(0xc8);
        }
        let address = [
            0x8a, 0x46, 0xfe, 0x98, 0x6b, 0xc0, 20, 0x8b, 0xd0, 0x8a, 0x46, 0xff, 0x98,
            0x69, 0xc0, 0x9d, 1, 0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 3, 0xf8, 3, 0xfa,
        ];
        code.extend(address);
        code.extend([0x36, 0x8b, 0x85]);
        if bx {
            code.extend([0x36, 0xdb, 3, 0xc1, 0x99, 0xf7, 0xfb]);
        } else {
            code.extend([0x34, 0xdb, 0x40, 0x99, 0xf7, 0xf9]);
        }
        if remainder { code.push(0x92) }
        code.extend([0x8b, 0xc8]);
        code.extend(address);
        code.extend([0x36, 0x89, 0x8d, if bx { 0x32 } else { 0x30 }, 0xdb]);
        let mut e = engine(&code, false, 9430);
        e.ctx.variables.insert(0x4cd, ("B".into(), "shortint".into()));
        e
    }

    #[test]
    fn signed_cell_division_tracks_saved_bound_and_xchg() {
        for bx in [false, true] {
            for remainder in [false, true] {
                let mut e = word(bx, remainder);
                assert_eq!(e.unit_array_copy(0), Some(e.insns.len() as i64));
                let text = e.found.flats[&4].1.join(" ");
                let op = if remainder { "mod" } else { "div" };
                let add = if bx { "Byte(B)" } else { "1" };
                assert!(text.contains(".F0 :=") && text.contains("(Integer(Grid"), "{text}");
                assert!(text.ends_with(&format!(".F4) + {add}) {op} (Byte(B) + 1);")), "{text}");
            }
        }
    }

    fn adjusted(matrix: bool) -> Engine {
        // Hi(M.A[R,ShortInt(PChar(A)[760])]) - ShortInt(I) div 4
        // or Hi(N.A[ShortInt(PChar(A)[761])]) - 3 + (ShortInt(I) - 4) div 4.
        let mut code = vec![0x8a, 0x46, 0xff, 0x98];
        if !matrix { code.extend([0x2d, 4, 0]) }
        code.extend([0x99, 0xb9, 4, 0, 0xf7, 0xf9, 0x8b, if matrix { 0xc8 } else { 0xd0 },
            0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 12, 0x26, 0x8a, 0x85]);
        if matrix {
            code.extend([0xf8, 2, 0x98, 0xd1, 0xe0, 0x8b, 0xd0, 0x8b, 0x7e, 4, 0x36, 0x8a, 0x45,
                6, 0x30, 0xe4, 0x8b, 0xf8, 0xc1, 0xe7, 3, 3, 0xfa, 0x8a, 0x85, 0xfd, 0xff,
                0x30, 0xe4, 0x2b, 0xc1]);
        } else {
            code.extend([0xf9, 2, 0x98, 0x8b, 0xf8, 0xd1, 0xe7, 0x8a, 0x85, 21, 0,
                0x30, 0xe4, 0x2d, 3, 0, 3, 0xc2]);
        }
        code.extend([0x8a, 0xc8]);
        let address = [
            0x8a, 0x46, 0xff, 0x98, 0x6b, 0xc0, 10, 0x8b, 0xd0, 0x8b, 0x7e, 4, 0x36, 0x8a,
            0x45, 6, 0x30, 0xe4, 0x69, 0xc0, 200, 0, 0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4,
            3, 0xf8, 3, 0xfa, 0x36,
        ];
        code.extend(address);
        code.extend([0x88, 0x8d, if matrix { 0xa9 } else { 0xab }, 0xfd]);
        // Also observe the enclosing Word. It must keep its own view.
        code.extend(address);
        code.extend([0x89, 0x8d, if matrix { 0xa8 } else { 0xaa }, 0xfd]);
        let mut e = engine(&code, false, 600);
        e.ctx.program_gaps.insert(82, 790);
        e
    }

    #[test]
    fn quotient_survives_lookup_and_narrows_after_adjustment() {
        for matrix in [true, false] {
            let mut e = adjusted(matrix);
            let stop = e.unit_array_copy(0).unwrap();
            assert_eq!(e.insns[stop as usize].addr, if matrix { 97 } else { 87 });
            let text = e.found.flats[&4].1.join(" ");
            let expected = if matrix {
                "Byte(Hi(LookupFFFCC4.A[A1,ShortInt(PChar(A0)[760])]) - ShortInt(I) div 4);"
            } else {
                "Byte(Hi(Lookup0014C1.A[ShortInt(PChar(A0)[761])]) - 3 + (ShortInt(I) - 4) div 4);"
            };
            assert!(text.ends_with(expected), "{text}");
            assert_eq!(e.ctx.index_views.len(), 1);
            let disp = if matrix { -600 } else { -598 };
            assert!(e.ctx.unit_arrays[&160].element(disp, 200, 10, 2, "R", "I").is_some());
        }
    }

    #[test]
    fn clobber_wrong_divisor_width_or_join_claim_nothing() {
        let mut wrong = word(true, true);
        wrong.insns.iter_mut().find(|i| i.raw == [0xf7, 0xfb]).unwrap().raw[1] = 0xf9;
        let mut clobber = adjusted(true);
        clobber.insns[5].raw[1] = 0xd0;
        let mut width = adjusted(false);
        width.insns.iter_mut().find(|i| i.raw == [0x8a, 0xc8]).unwrap().raw[0] = 0x8b;
        let mut joined = word(false, true);
        joined.label_addrs.insert(joined.insns[6].addr);
        for mut e in [wrong, clobber, width, joined] {
            assert_eq!(e.unit_array_copy(0), None);
            assert!(e.found.array_refs.is_empty() && e.ctx.index_views.is_empty());
            assert!(e.found.flats.is_empty() && e.consumed.is_empty());
        }
    }
}
