//! Direct six-byte software Real operations in TP 5.5.

use crate::s6::MInsn;
use crate::tp55_context::Facts;
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq)]
struct Cell {
    frame: bool,
    offset: i64,
}

impl Cell {
    fn name(self, width: i64) -> Option<String> {
        let last = self.offset + width - 1;
        match (self.frame, self.offset) {
            (true, d) if last < 0 => Some(format!("L{:04X}", -d)),
            (true, d) if d >= 4 && last <= 32767 => Some(format!("A{d:04X}")),
            (false, d) if last <= 65535 => Some(format!("G{d:04X}")),
            _ => None,
        }
    }

    fn separate(self, other: Self, width: i64) -> bool {
        self.frame != other.frame || self.offset + 6 <= other.offset || other.offset + width <= self.offset
    }
}

fn load(ins: &MInsn, reg: i64) -> Option<Cell> {
    let (got, (kind, offset)) = crate::s1a::reg_load(ins)?;
    (got == reg && matches!(kind, "frame" | "mem")).then_some(Cell { frame: kind == "frame", offset })
}

fn store(ins: &MInsn, reg: i64) -> Option<Cell> {
    let mode = (reg as u8) << 3;
    let (frame, offset) = match *ins.raw.as_slice() {
        [0xa3, a, b] if reg == 0 => (false, u16::from_le_bytes([a, b]) as i64),
        [0x89, m, a, b] if m == mode | 6 => (false, u16::from_le_bytes([a, b]) as i64),
        [0x89, m, d] if m == mode | 0x46 => (true, d as i8 as i64),
        [0x89, m, a, b] if m == mode | 0x86 => (true, i16::from_le_bytes([a, b]) as i64),
        _ => return None,
    };
    Some(Cell { frame, offset })
}

fn triple(code: &[MInsn], regs: [i64; 3], operand: fn(&MInsn, i64) -> Option<Cell>) -> Option<Cell> {
    let base = operand(code.first()?, regs[0])?;
    for (i, reg) in regs.into_iter().enumerate().skip(1) {
        let word = operand(code.get(i)?, reg)?;
        if word.frame != base.frame || word.offset != base.offset + 2 * i as i64 {
            return None;
        }
    }
    Some(base)
}

pub(crate) fn helper(ins: &MInsn, system: i64, helpers: &BTreeMap<i64, &'static str>) -> Option<&'static str> {
    let &[0x9a, a, b, c, d] = ins.raw.as_slice() else { return None };
    let offset = i64::from(u16::from_le_bytes([a, b]));
    if !ins.reloc || i64::from(u16::from_le_bytes([c, d])) != system || ins.far_call != Some((system, offset)) {
        return None;
    }
    helpers.get(&offset).copied()
}

const ACC: [i64; 3] = [0, 3, 2]; // AX, BX, DX

/// Return the fallthrough predicate and forward skip. The caller validates
/// incoming edges, enclosing block bounds and the six-byte declaration.
pub fn condition(code: &[MInsn], ctx: &Facts) -> Option<(usize, String, i64)> {
    let (width, left) = if let Some(src) = triple(code, ACC, load) {
        (3, src.name(6)?)
    } else {
        (8, crate::tp55_real_array::element(code, 0x8b)?)
    };
    let head = code.get(..width + 5)?;
    if helper(&head[width + 3], ctx.system?, &ctx.helpers)? != "real_compare" {
        return None;
    }
    let mut next = head[0].addr;
    for (i, ins) in head.iter().enumerate() {
        if !(0..=0xffff).contains(&next) || ins.addr != next || ins.reloc != (i == width + 3)
            || ins.far_call.is_some() != (i == width + 3) || ins.branch_target.is_some() != (i == width + 4)
        {
            return None;
        }
        next = ins.end();
    }
    let (right, _) = crate::s1b_help::real_const(head, width as i64, (1, 6, 7))?;
    let jump = head.last()?;
    let &[0x72..=0x77, disp] = jump.raw.as_slice() else { return None };
    let mut relation = crate::s1b_help::real_skip_jcc(jump.id, &jump.raw)?;
    let mut target = next + i64::from(disp as i8);
    if jump.branch_target != Some(target) || target <= next || target > 0xffff {
        return None;
    }
    let mut count = head.len();
    // A long skip branches into the body on success, over the near jump.
    if let Some(long) = code.get(count).filter(|i| disp == 3 && i.raw.first() == Some(&0xe9)) {
        let &[_, lo, hi] = long.raw.as_slice() else { return None };
        if long.addr != next || long.reloc || long.far_call.is_some() {
            return None;
        }
        target = long.end() + i64::from(i16::from_le_bytes([lo, hi]));
        if long.branch_target != Some(target) || target <= long.end() || target > 0xffff {
            return None;
        }
        relation = crate::s1b_help::rel_not(relation)?;
        count += 1;
    }
    Some((count, format!("{left} {relation} {right}"), target))
}

fn decode(code: &[MInsn], system: i64, helpers: &BTreeMap<i64, &'static str>) -> Option<(usize, String)> {
    let src = triple(code, ACC, load)?;
    let left = src.name(6)?;
    let (stop, call, branch, line) = if helper(code.get(3)?, system, helpers) == Some("real_trunc") {
        // Trunc returns DX:AX. In the sum, TP widens the Integer with CWD,
        // adds both words, then narrows to AX at the assignment.
        let (at, rhs) = if code.get(4)?.raw == [0x8b, 0xc8] {
            if code.get(5)?.raw != [0x8b, 0xda] || code.get(7)?.raw != [0x99]
                || code.get(8)?.raw != [0x03, 0xc1] || code.get(9)?.raw != [0x13, 0xd3]
            {
                return None;
            }
            let term = load(&code[6], 0)?;
            if !src.separate(term, 2) {
                return None;
            }
            (10, format!("{} + Trunc({left})", term.name(2)?))
        } else {
            (4, format!("Trunc({left})"))
        };
        let dst = store(code.get(at)?, 0)?;
        // A following DX store can be the high half of a LongInt assignment.
        if !src.separate(dst, 2) || code.get(at + 1).is_some_and(|next| store(next, 2).is_some()) {
            return None;
        }
        (at + 1, 3, None, format!("{} := {rhs};", dst.name(2)?))
    } else {
        let op = match helper(code.get(6)?, system, helpers)? {
            "real_add" => "+",
            "real_sub" => "-",
            _ => return None,
        };
        // Negating a nonzero Real toggles the sign bit in DH.
        let negate = code.get(7)?.raw == [0x08, 0xc0];
        let at = if negate {
            if code.get(8)?.raw != [0x74, 3] || code.get(9)?.raw != [0x80, 0xf6, 0x80]
                || code[8].branch_target != Some(code.get(10)?.addr)
            {
                return None;
            }
            10
        } else {
            7
        };
        let dst = triple(&code[at..], ACC, store)?;
        if dst != src && !dst.separate(src, 6) {
            return None;
        }
        let right = if let Some(cell) = triple(&code[3..], [1, 6, 7], load) {
            if (cell != dst && !cell.separate(dst, 6)) || (cell != src && !cell.separate(src, 6)) {
                return None;
            }
            cell.name(6)?
        } else {
            let (literal, _) = crate::s1b_help::real_const(code, 3, (1, 6, 7))?;
            if literal.starts_with('-') { format!("({literal})") } else { literal }
        };
        let expr = format!("{left} {op} {right}");
        let rhs = if negate { format!("-({expr})") } else { expr };
        (at + 3, 6, negate.then_some(8), format!("{} := {rhs};", dst.name(6)?))
    };
    for (i, ins) in code[..stop].iter().enumerate() {
        if ins.reloc != (i == call) || ins.branch_target.is_some() != (Some(i) == branch)
            || (i > 0 && code[i - 1].end() != ins.addr)
        {
            return None;
        }
    }
    Some((stop, line))
}

/// Caller verifies declaration types and excludes external entries into the prefix.
/// Helper names must use the runtime add/sub mapping, not the legacy catalog.
pub fn statement(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    decode(code, ctx.system?, &ctx.helpers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn sample(tail: &[u8], call: i64) -> Vec<MInsn> {
        let mut bytes = vec![0x8b, 0x46, 0xfa, 0x8b, 0x5e, 0xfc, 0x8b, 0x56, 0xfe];
        bytes.extend_from_slice(tail);
        disassemble_rs(&bytes, 0, &[call + 3].into())
    }

    #[test]
    fn real_comparison_short_and_long_skips() {
        let mut ctx = Facts::default();
        ctx.system = Some(1);
        ctx.helpers.insert(2, "real_compare");
        let mut code = sample(&[
            0xb9, 0x80, 0, 0x31, 0xf6, 0x31, 0xff, 0x9a, 2, 0, 1, 0,
            0x73, 3, 0xe9, 0x90, 0,
        ], 16);
        assert_eq!(condition(&code, &ctx), Some((9, "L0006 >= 0.5".into(), 170)));
        let short = sample(&[
            0xb9, 0x80, 0, 0x31, 0xf6, 0x31, 0xff, 0x9a, 2, 0, 1, 0, 0x73, 6,
        ], 16);
        assert_eq!(condition(&short, &ctx), Some((8, "L0006 < 0.5".into(), 29)));
        code[8].reloc = true;
        assert_eq!(condition(&code, &ctx), None);
        code[8].reloc = false;
        code[7].branch_target = Some(0);
        assert_eq!(condition(&code, &ctx), None);
        ctx.helpers.insert(2, "real_sub");
        assert_eq!(condition(&short, &ctx), None);
    }

    #[test]
    fn real_sub_with_guarded_negation() {
        let mut code = sample(&[
            0xb9, 0x80, 0, 0x31, 0xf6, 0x31, 0xff, 0x9a, 2, 0, 1, 0,
            0x08, 0xc0, 0x74, 3, 0x80, 0xf6, 0x80, 0xa3, 0, 1, 0x89, 0x1e, 2, 1, 0x89, 0x16, 4, 1,
        ], 16);
        let names = BTreeMap::from([(2, "real_sub")]);
        assert_eq!(decode(&code, 1, &names), Some((13, "G0100 := -(L0006 - 0.5);".into())));
        assert_eq!(decode(&code, 2, &names), None);
        assert_eq!(decode(&code[..12], 1, &names), None);
        code[8].branch_target = Some(0);
        assert_eq!(decode(&code, 1, &names), None);
    }

    #[test]
    fn requires_contiguous_real_cells() {
        let mut code = sample(&[
            0x8b, 0x0e, 0, 1, 0x8b, 0x36, 2, 1, 0x8b, 0x3e, 4, 1, 0x9a, 2, 0, 1, 0,
            0x89, 0x46, 0xfa, 0x89, 0x5e, 0xfc, 0x89, 0x56, 0xfe,
        ], 21);
        let names = BTreeMap::from([(2, "real_add")]);
        assert_eq!(decode(&code, 1, &names), Some((10, "L0006 := L0006 + G0100;".into())));
        code[9].raw[2] = 0xff;
        assert_eq!(decode(&code, 1, &names), None);
    }

    #[test]
    fn trunc_assignment_and_integer_sum() {
        let names = BTreeMap::from([(2, "real_trunc")]);
        let direct = sample(&[0x9a, 2, 0, 1, 0, 0xa3, 0x42, 0], 9);
        assert_eq!(decode(&direct, 1, &names), Some((5, "G0042 := Trunc(L0006);".into())));
        let wide = sample(&[0x9a, 2, 0, 1, 0, 0xa3, 0x42, 0, 0x89, 0x16, 0x44, 0], 9);
        assert_eq!(decode(&wide, 1, &names), None);
        let mut sum = sample(&[
            0x9a, 2, 0, 1, 0, 0x8b, 0xc8, 0x8b, 0xda, 0x8b, 0x46, 0xf8,
            0x99, 3, 0xc1, 0x13, 0xd3, 0x89, 0x46, 0xf8,
        ], 9);
        assert_eq!(decode(&sum, 1, &names), Some((11, "L0008 := L0008 + Trunc(L0006);".into())));
        assert_eq!(decode(&sum, 1, &BTreeMap::new()), None);
        sum[3].reloc = false;
        assert_eq!(decode(&sum, 1, &names), None);
        sum[3].reloc = true;
        sum[9].raw[1] = 0xd2;
        assert_eq!(decode(&sum, 1, &names), None);
    }
}
