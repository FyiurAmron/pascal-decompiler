//! G+ scalar arithmetic ending in a direct frame or DS store.

use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::{imul_immediate, index_operand, shift_immediate, value_param, word_ref_text, ImulSource};
use crate::s6::MInsn;

pub(super) fn divisor(insn: &MInsn) -> Option<i16> {
    let &[0xb9, lo, hi] = insn.raw.as_slice() else { return None };
    let value = i16::from_le_bytes([lo, hi]);
    (value > 1).then_some(value)
}

// A direct BP operand with AL/AX and the shortest signed displacement.
pub(super) fn frame_operand(ins: &MInsn, opcode: u8) -> Option<i64> {
    let (&op, operand) = ins.raw.split_first()?;
    let (0, ImulSource::Frame(d)) = index_operand(None, operand)? else { return None };
    (op == opcode).then_some(d)
}

// A following Jcc, ADC, PUSHF etc. can still observe an arithmetic update
// across register loads or argument setup. Stop at a new flag producer
// or the procedure boundary; do not follow unknown control flow.
pub(crate) fn update_flags_dead(rest: &[MInsn], writes_carry: bool) -> bool {
    for ins in rest {
        match ins.mnemonic.as_str() {
            "mov" | "lea" | "les" | "lds" | "push" | "pop" | "xchg" | "cbw" | "cwd"
            | "nop" | "cld" | "std" | "leave" => continue,
            "inc" | "dec" if !writes_carry => return true,
            "shl" | "shr" | "sar" if writes_carry && shift_immediate(ins)
                .is_some_and(|s| (1..=15).contains(&s.count)) => return true,
            "add" | "sub" | "and" | "xor" | "or" | "test" | "cmp" | "neg"
            | "imul" | "mul" | "call" | "lcall" | "ret" | "retf" => return true,
            _ => return false,
        }
    }
    true
}

impl Engine {
    pub(super) fn scalar_slot(&self, d: i64, kind: &str) -> Option<String> {
        if d >= 0 {
            let (_, slot) = value_param(&self.ctx, d)?;
            if d < 4 || d % 2 != 0 || slot.size != 2 || self.ctx.slots.iter().filter(|s| {
                s.offset < d + 2 && s.offset.saturating_add(s.size) > d
            }).count() != 1 {
                return None;
            }
        }
        word_ref_text(&self.ctx, "frame", d, kind)
    }

    // The biased product wraps in AX before XOR DX,DX. The other
    // operand is sign-extended to BX:CX first. Only the low sum is stored.
    fn mixed_param_sum(&self, w: &[MInsn]) -> Option<String> {
        let [load, cbw, cwd, cx, bx, mul, add, clear, low, high, store] = w else { return None };
        if cbw.raw != [0x98] || cwd.raw != [0x99] || cx.raw != [0x8b, 0xc8]
            || bx.raw != [0x8b, 0xda] || clear.raw != [0x31, 0xd2]
            || low.raw != [3, 0xc1] || high.raw != [0x13, 0xd3]
        {
            return None;
        }
        let byte = frame_operand(load, 0x8a)?;
        let (0, ImulSource::Frame(word), factor) = imul_immediate(mul)? else { return None };
        let &[5, lo, hi] = add.raw.as_slice() else { return None };
        let bias = u16::from_le_bytes([lo, hi]);
        if byte <= 0 || word <= 0 || word != frame_operand(store, 0x89)?
            || factor < 7 || (factor as u16).is_power_of_two() || !(3..=32767).contains(&bias)
        {
            return None;
        }
        let dst = self.scalar_slot(word, "word")?;
        let rhs = self.scalar_slot(byte, "byte")?;
        Some(format!("  {dst} := Word(LongInt(Word({dst} * {factor} + {bias})) + ShortInt({rhs}));"))
    }

    fn add_two(&self, code: &[MInsn]) -> Option<String> {
        let [load, first, second, store, rest @ ..] = code else { return None };
        if first.raw != [0x40] || second.raw != [0x40] { return None }
        let d = frame_operand(load, 0x8b)?;
        if d == -1 || frame_operand(store, 0x89)? != d || self.label_addrs.contains(&load.addr)
            || self.jumpers.contains_key(&load.addr) || !update_flags_dead(rest, false)
        {
            return None;
        }
        if d < 0 && (self.ctx.param_temps.contains_key(&-d) || self.found.fors.values().any(|row| {
            // Saved byte bounds can use an adjusted depth. Reserve both
            // bytes of the bookkeeping slot, including partial overlaps.
            row.6.is_some_and(|depth| (depth + d).abs() <= 1)
                || row.4 == Some(-d) && (row.0..row.2).contains(&load.addr)
        })) {
            return None;
        }
        // A compare and back edge can instead be the loop's latch.
        if let [cmp, branch, ..] = rest {
            if cmp.mnemonic == "cmp" && branch.branch_target.is_some_and(|to| to <= load.addr) {
                return None;
            }
        }
        let name = self.scalar_slot(d, "word")?;
        Some(format!("  {name} := {name} + 2;"))
    }

    // CBW signs each Byte before addition. In the two-load form TPC
    // saves the right operand in DX, then evaluates the left in AX.
    fn signed_byte_sum(&self, w: &[MInsn]) -> Option<(usize, String)> {
        let [first, cbw, op, tail @ ..] = w else { return None };
        if cbw.raw != [0x98] { return None }
        let byte = |ins| self.scalar_slot(frame_operand(ins, 0x8a)?, "byte");
        let (prefix, sum) = match op.raw.as_slice() {
            &[5, lo, hi] => {
                let bias = i16::from_le_bytes([lo, hi]);
                if bias < 3 { return None }
                (3, format!("ShortInt({}) + {bias}", byte(first)?))
            }
            [0x8b, 0xd0] => {
                let [second, extend, add, ..] = tail else { return None };
                if extend.raw != [0x98] || add.raw != [3, 0xc2] { return None }
                (6, format!("ShortInt({}) + ShortInt({})", byte(second)?, byte(first)?))
            }
            _ => return None,
        };
        let suffix = w.get(prefix..)?;
        if let [store, rest @ ..] = suffix {
            if prefix == 6 && store.raw.first() == Some(&0x88) {
                let dst = self.scalar_slot(frame_operand(store, 0x88)?, "byte")?;
                return update_flags_dead(rest, true).then(|| (prefix + 1, format!("  {dst} := {sum};")));
            }
        }
        let [cwd, cx, idiv, swap, store, ..] = suffix else { return None };
        if cwd.raw != [0x99] || idiv.raw != [0xf7, 0xf9] || swap.raw != [0x92] { return None }
        let dst = self.scalar_slot(frame_operand(store, 0x88)?, "byte")?;
        Some((prefix + 5, format!("  {dst} := ({sum}) mod {};", divisor(cx)?)))
    }

    fn signed_word_difference(&self, code: &[MInsn]) -> Option<String> {
        let [load, sub, store, rest @ ..] = code else { return None };
        let left = self.scalar_slot(frame_operand(load, 0x8b)?, "word")?;
        let right = self.scalar_slot(frame_operand(sub, 0x2b)?, "word")?;
        let dst = self.scalar_slot(frame_operand(store, 0x89)?, "integer")?;
        if !update_flags_dead(rest, true) { return None }
        Some(format!("  {dst} := Integer({left}) - Integer({right});"))
    }

    // TPC saves the signed magnitude in DX before loading the minuend.
    fn biased_absolute_update(&self, code: &[MInsn]) -> Option<String> {
        let [load, add, cwd, xor, sign, save, imm, sub, store, rest @ ..] = code else { return None };
        let &[5, lo, hi] = add.raw.as_slice() else { return None };
        let bias = i16::from_le_bytes([lo, hi]);
        let &[0xb8, lo, hi] = imm.raw.as_slice() else { return None };
        let base = i16::from_le_bytes([lo, hi]);
        let d = frame_operand(load, 0x8b)?;
        if bias < 3 || base <= 0 || cwd.raw != [0x99] || xor.raw != [0x31, 0xd0]
            || sign.raw != [0x29, 0xd0] || save.raw != [0x8b, 0xd0] || sub.raw != [0x2b, 0xc2]
            || d != frame_operand(store, 0x89)? || !update_flags_dead(rest, true)
        {
            return None;
        }
        let name = self.scalar_slot(d, "integer")?;
        Some(format!("  {name} := {base} - Abs({name} + {bias});"))
    }

    // Keep the subtraction grouped: TPC evaluates it in AX before
    // adding the negative constant on the left.
    fn biased_integer_update(&self, code: &[MInsn]) -> Option<String> {
        let [load, sub, add, store, rest @ ..] = code else { return None };
        let &[0x2d, lo, hi] = sub.raw.as_slice() else { return None };
        let bias = i16::from_le_bytes([lo, hi]);
        let &[5, lo, hi] = add.raw.as_slice() else { return None };
        let base = i16::from_le_bytes([lo, hi]);
        let d = frame_operand(load, 0x8b)?;
        if bias < 3 || !(-32767..=-3).contains(&base)
            || d != frame_operand(store, 0x89)? || !update_flags_dead(rest, true)
        {
            return None;
        }
        let name = self.scalar_slot(d, "integer")?;
        Some(format!("  {name} := {base} + ({name} - {bias});"))
    }

    fn integer_param_delta(&self, code: &[MInsn]) -> Option<String> {
        let [load, delta, store, rest @ ..] = code else { return None };
        let d = frame_operand(load, 0x8b)?;
        let &[op @ (5 | 0x2d), lo, hi] = delta.raw.as_slice() else { return None };
        let amount = i16::from_le_bytes([lo, hi]);
        if d < 4 || frame_operand(store, 0x89)? != d || amount < 3 || !update_flags_dead(rest, true) {
            return None;
        }
        let name = self.scalar_slot(d, "integer")?;
        let sign = if op == 5 { "+" } else { "-" };
        Some(format!("  {name} := {name} {sign} {amount};"))
    }

    // Optional SUB wraps in AX before DX is cleared for unsigned division.
    pub(super) fn global_word_quotient(&self, code: &[MInsn]) -> Option<String> {
        let [load, middle @ .., clear, cx, div] = code else { return None };
        let &[0xa1, lo, hi] = load.raw.as_slice() else { return None };
        let src = word_ref_text(&self.ctx, "mem", u16::from_le_bytes([lo, hi]).into(), "word")?;
        if clear.raw != [0x31, 0xd2] || div.raw != [0xf7, 0xf1] {
            return None;
        }
        let lhs = match middle {
            [] => src,
            [sub] => {
                let &[0x2d, lo, hi] = sub.raw.as_slice() else { return None };
                let bias = i16::from_le_bytes([lo, hi]);
                if bias < 3 { return None; }
                format!("({src} - {bias})")
            }
            _ => return None,
        };
        Some(format!("{lhs} div {}", divisor(cx)?))
    }

    fn biased_word_quotient(&self, code: &[MInsn]) -> Option<String> {
        let [expr @ .., store] = code else { return None };
        let d = frame_operand(store, 0x88)?;
        if expr.len() != 5 || d >= 0 { return None; }
        let dst = self.scalar_slot(d, "byte")?;
        Some(format!("  {dst} := {};", self.global_word_quotient(expr)?))
    }

    fn word_remainder(&self, code: &[MInsn]) -> Option<(i64, String)> {
        let [load, clear, constant, div, swap, ..] = code else { return None };
        if clear.raw != [0x31, 0xd2] || div.raw != [0xf7, 0xf1] || swap.raw != [0x92] {
            return None;
        }
        let d = frame_operand(load, 0x8b)?;
        let name = self.scalar_slot(d, "word")?;
        Some((d, format!("{name} mod {}", divisor(constant)?)))
    }

    // TPC evaluates the product first and saves it in BX
    // while unsigned DIV computes the left operand's remainder in DX.
    fn scaled_byte_offset(&self, code: &[MInsn]) -> Option<String> {
        let [load, zero, product @ .., save, _, _, _, _, _, add, store] = code else { return None };
        let param = frame_operand(load, 0x8a)?;
        if param < 4 || zero.raw != [0x30, 0xe4]
            || save.raw != [0x8b, 0xd8] || add.raw != [3, 0xc3]
        {
            return None;
        }
        let (d, rem) = self.word_remainder(&code[3 + product.len()..])?;
        if d >= -1 || frame_operand(store, 0x89)? != d { return None; }
        let dst = self.scalar_slot(d, "word")?;
        let src = self.scalar_slot(param, "byte")?;
        let rhs = match product {
            [shl] => {
                let shift = shift_immediate(shl)?;
                if shift.op != "shl" || shift.width != 2 || shift.rm != 0xc0
                    || !(2..=14).contains(&shift.count) { return None; }
                format!("{src} * {}", 1 << shift.count)
            }
            // TPC doubles the biased value, saves 2x in SI and adds it to 4x.
            [sub, twice, copy, four, sum] => {
                let &[0x2d, lo, hi] = sub.raw.as_slice() else { return None };
                let bias = i16::from_le_bytes([lo, hi]);
                if bias < 3 || twice.raw != [0xd1, 0xe0] || copy.raw != [0x8b, 0xf0]
                    || four.raw != twice.raw || sum.raw != [1, 0xf0] { return None; }
                format!("({src} - {bias}) * 6")
            }
            _ => return None,
        };
        Some(format!("  {dst} := {rem} + {rhs};"))
    }

    // The high-byte product is saved in BX across DIV; the partial
    // sum moves to DX while the low-byte product is evaluated in AX.
    fn scaled_halves(&self, code: &[MInsn]) -> Option<String> {
        let [hi, zero_hi, mul_hi, save, _, _, _, _, _, add, partial,
            lo, zero_lo, mul_lo, sum, store] = code else { return None };
        let param = frame_operand(lo, 0x8a)?;
        if param < 4 || frame_operand(hi, 0x8a)? != param + 1
            || zero_hi.raw != [0x30, 0xe4] || zero_lo.raw != zero_hi.raw
            || save.raw != [0x8b, 0xd8] || add.raw != [3, 0xc3]
            || partial.raw != [0x8b, 0xd0] || sum.raw != [3, 0xc2]
        {
            return None;
        }
        let factor = |ins| {
            let (0, ImulSource::Register(0), k) = imul_immediate(ins)? else { return None };
            (k >= 7 && !(k as u16).is_power_of_two()).then_some(k)
        };
        let (d, rem) = self.word_remainder(&code[4..])?;
        if d >= -1 || frame_operand(store, 0x89)? != d { return None }
        let dst = self.scalar_slot(d, "word")?;
        let src = self.scalar_slot(param, "word")?;
        Some(format!("  {dst} := {rem} + Hi({src}) * {} + Lo({src}) * {};",
            factor(mul_hi)?, factor(mul_lo)?))
    }

    // TPC evaluates the right-hand remainder first and saves it in DX.
    // Reversing the summands saves the product in BX across IDIV instead.
    fn scaled_byte_result(&self, pos: i64, code: &[MInsn]) -> Option<String> {
        let [load, clear, cwd, cx, div, swap, save, reload, widen, shr, mul, add, store] = code
            else { return None };
        let shift = shift_immediate(shr)?;
        let (0, ImulSource::Register(0), k) = imul_immediate(mul)? else { return None };
        if clear.raw != [0x30, 0xe4] || cwd.raw != [0x99] || div.raw != [0xf7, 0xf9]
            || swap.raw != [0x92] || save.raw != [0x8b, 0xd0] || reload.raw != load.raw
            || widen.raw != clear.raw || shift.op != "shr" || shift.width != 2 || shift.rm != 0xc0
            || !(2..=7).contains(&shift.count) || k < 7 || (k as u16).is_power_of_two()
            || add.raw != [3, 0xc2] || store.raw != [0x88, 0x46, 0xff]
            || self.ctx.frame_locals.contains_key(&1)
        {
            return None;
        }
        let dst = self.unit_result_name(pos, "Byte")?;
        let src = self.scalar_slot(frame_operand(load, 0x8a)?, "byte")?;
        Some(format!("  {dst} := ({src} shr {}) * {k} + {src} mod {};", shift.count, divisor(cx)?))
    }

    pub(super) fn frame_scale(&self, pos: i64) -> Option<(i64, String)> {
        let w = self.insns.get(pos as usize..)?;
        let (count, line) = match w.first()?.raw.first()? {
            0xa0 => (17, self.scaled_byte(w.get(..17)?)?),
            0xa1 => (6, self.biased_word_quotient(w.get(..6)?)?),
            0x8a if w.get(2)?.raw.first() == Some(&0xc1) => (11, self.scaled_byte_offset(w.get(..11)?)?),
            0x8a if w.get(2)?.raw.first() == Some(&0x2d) => (15, self.scaled_byte_offset(w.get(..15)?)?),
            0x8a if w.get(1)?.raw == [0x30, 0xe4] && w.get(2)?.raw == [0x99] =>
                (13, self.scaled_byte_result(pos, w.get(..13)?)?),
            0x8a if w.get(1)?.raw == [0x30, 0xe4] => (16, self.scaled_halves(w.get(..16)?)?),
            0x8a if w.get(2)?.raw == [0x99] => (11, self.mixed_param_sum(w.get(..11)?)?),
            0x8a => self.signed_byte_sum(w)?,
            0x8b if w.get(1)?.raw.first() == Some(&0x2b) => (3, self.signed_word_difference(w)?),
            0x8b if w.get(1)?.raw.first() == Some(&5) && w.get(2)?.raw == [0x99] =>
                (9, self.biased_absolute_update(w)?),
            0x8b if w.get(1)?.raw.first() == Some(&0x2d) && w.get(2)?.raw.first() == Some(&5) =>
                (4, self.biased_integer_update(w)?),
            0x8b if matches!(w.get(1)?.raw.first(), Some(5 | 0x2d)) => (3, self.integer_param_delta(w)?),
            0x8b if w.get(1)?.raw == [0x40] => (4, self.add_two(w)?),
            0x69 | 0x6b | 0x8b => self.scaled_word(w)?,
            _ => return None,
        };
        let code = w.get(..count)?;
        if line.len() > STATEMENT_CAP || code.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || code.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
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
        let gap = |n| {
            let &[0xa3, lo, hi] = raw(n)? else { return None };
            self.array_gap_word(u16::from_le_bytes([lo, hi]).into())
        };
        let (add, lhs) = if let &[0x8b, 0x46, d] = raw(0)? {
            let source = word(d)?;
            match raw(1)? {
                [0xa3, ..] if (4..128).contains(&d) => {
                    let src = self.scalar_slot(d.into(), "word")?;
                    return Some((2, format!("  {} := {src};", gap(1)?)));
                }
                [0xc1, ..] => {
                    let shift = shift_immediate(&w[1])?;
                    if shift.rm != 0xc0 || !matches!(shift.op, "shl" | "shr")
                        || !(2..=15).contains(&shift.count)
                    {
                        return None;
                    }
                    (2, format!("{source} {} {}", shift.op, shift.count))
                }
                [0x31, 0xd2] => {
                    let (_, rem) = self.word_remainder(w)?;
                    if raw(5)? == [0x89, 0x46, d] {
                        return Some((6, format!("  {source} := {rem};")));
                    }
                    if raw(5)?.first() == Some(&0xa3) {
                        return Some((6, format!("  {} := {rem};", gap(5)?)));
                    }
                    (5, rem)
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
        if add == 2 && raw(add + 1)?.first() == Some(&0xa3) {
            self.scalar_slot(frame_operand(&w[0], 0x8b)?, "word")?;
            let rhs = self.scalar_slot(i64::from(rhs as i8), "word")?;
            if !update_flags_dead(&w[add + 2..], true) { return None }
            return Some((4, format!("  {} := {lhs} + {rhs};", gap(3)?)));
        }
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

    // TPC 7.0 {$G+,S-,Q-,R-}, P(A,B: Word; S: string; X,Y: Byte; Z: Word).
    // A := Word(LongInt(Word(A * 10 + 7)) + ShortInt(X)).
    const MIX: &[u8] = &[
        0x8a, 0x46, 8, 0x98, 0x99, 0x8b, 0xc8, 0x8b, 0xda, 0x6b, 0x46, 16, 10,
        5, 7, 0, 0x31, 0xd2, 3, 0xc1, 0x13, 0xd3, 0x89, 0x46, 16,
    ];

    fn mixed() -> Engine {
        let mut second = MIX.to_vec();
        for i in [2, 11, 24] { second[i] -= 2 }
        let mut e = scan(&[MIX, &second, &[0x50]].concat());
        let template = e.ctx.slots[0].clone();
        e.ctx.slots = [(16, "Word"), (14, "Word"), (10, "string"), (8, "Byte"), (6, "Byte"), (4, "Word")]
            .into_iter().map(|(offset, kind)| ParamSlotMirror {
                offset, typename: kind.into(), size: if offset == 10 { 4 } else { 2 }, ..template.clone()
            }).collect();
        e
    }

    #[test]
    fn add_two_keeps_adjacent_operations_separate() {
        // TPC 7.0 {$G+}: two padded locals at depths 142 and 1514,
        // then the value-parameter update from the mixed-sum probe.
        let code = [
            0x8b, 0x86, 0x72, 0xff, 0x40, 0x40, 0x89, 0x86, 0x72, 0xff,
            0x8b, 0x86, 0x16, 0xfa, 0x40, 0x40, 0x89, 0x86, 0x16, 0xfa,
            0x8b, 0x46, 16, 0x40, 0x40, 0x89, 0x46, 16, 0xc9, 0xc2, 14, 0,
        ];
        let mut ctx = mixed().ctx;
        ctx.body_end = code.len() as i64;
        for depth in [142, 1514] {
            ctx.frame_locals.insert(depth, (format!("L{depth}"), "word".into()));
        }
        let mut e = Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false);
        for (pos, addr, name) in [(0, 0, "L142"), (4, 10, "L1514"), (8, 20, "A0")] {
            assert_eq!(e.attempt_word_arith(pos), RowVerdict::Commit(pos + 4));
            assert_eq!(e.found.flats[&addr].1, [format!("  {name} := {name} + 2;")]);
            assert!(!e.consumed.contains(&(pos + 4)));
        }
    }

    #[test]
    fn add_two_rejects_live_flags_bounds_latches_and_mismatches() {
        let update = b"\x8b\x46\xfe\x40\x40\x89\x46\xfe";
        for tail in [&b"\x75\x02"[..], b"\x8b\xde\x9f", b"\x3d\x04\x00\x72\xf3"] {
            assert!(scan(&[update.as_slice(), tail].concat()).frame_scale(0).is_none());
        }
        for case in 0..7 {
            let mut e = scan(update);
            match case {
                0 => e.insns[3].raw[2] = 0xfc,
                1 => e.insns[1].raw = vec![0xff, 0x46, 0xfe],
                2 => e.insns[0].raw = vec![0x8b, 0x86, 0xfe, 0xff],
                3 => { e.found.fors.insert(0, (0, 8, 10, String::new(), None, false, Some(3))); }
                4 => { e.label_addrs.insert(3); }
                5 => e.insns[3].reloc = true,
                _ => e.ctx.frame_locals.get_mut(&2).unwrap().1 = "byte".into(),
            }
            assert!(e.frame_scale(0).is_none());
        }
    }

    #[test]
    fn mixed_sum_preserves_word_wrap_and_parameter_order() {
        let mut e = mixed();
        for (pos, word, byte) in [(0, "A0", "A3"), (11, "A1", "A4")] {
            assert_eq!(e.attempt_word_arith(pos), RowVerdict::Commit(pos + 11));
            let addr = e.insns[pos as usize].addr;
            assert_eq!(e.found.flats[&addr].1, [format!(
                "  {word} := Word(LongInt(Word({word} * 10 + 7)) + ShortInt({byte}));"
            )]);
            assert!(!e.consumed.contains(&(pos + 11)));
        }
    }

    #[test]
    fn mixed_sum_rejects_bad_slots_registers_and_joins() {
        for case in 0..9 {
            let mut e = mixed();
            match case {
                0 => e.ctx.slots[3].is_var = true,
                1 => e.ctx.slots[0].size = 4,
                2 => e.ctx.slots[0].typename = "Integer".into(),
                3 => e.insns[4].raw[1] = 0xd8,
                4 => e.insns[7].raw[0] = 0x33,
                5 => e.insns[9].raw[1] = 0xd1,
                6 => e.insns[10].raw[2] = 14,
                7 => e.insns[5].reloc = true,
                _ => { e.label_addrs.insert(e.insns[7].addr); }
            }
            assert!(e.frame_scale(0).is_none());
        }
    }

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

    #[test]
    fn unit_word_parameter_step_leaves_the_loop_test_intact() {
        let mut e = scan(&[
            0xff, 0x46, 10, 0x8a, 0x46, 0xff, 0x3a, 0x46, 0xfe, 0x75, 0xf5,
        ]);
        assert_eq!(e.attempt_incdec(0), RowVerdict::Commit(1));
        assert_eq!(e.found.flats[&0].1, ["  Inc(A0);"]);
        assert!(!e.consumed.contains(&1));

        let mut e = scan(&[0xff, 0x4e, 8]);
        e.ctx.slots[1].typename = "Integer".into();
        assert_eq!(e.attempt_incdec(0), RowVerdict::Commit(1));
        assert_eq!(e.found.flats[&0].1, ["  Dec(A1);"]);
    }

    #[test]
    fn unit_word_step_requires_value_slot_and_dead_flags() {
        for code in [&[0xff, 0x46, 6][..], &[0xff, 0x86, 10, 0], &[0xff, 0x46, 10, 0x75, 1]] {
            assert_eq!(scan(code).attempt_incdec(0), RowVerdict::Skip);
        }
        let mut e = scan(&[0xff, 0x46, 10]);
        e.ctx.slots[0].is_var = true;
        assert_eq!(e.attempt_incdec(0), RowVerdict::Skip);
    }

    #[test]
    fn frame_words_store_into_visible_byte_array_gaps() {
        let code = [
            0x8b, 0x46, 8, 0xc1, 0xe8, 4, 3, 0x46, 10, 0xa3, 2, 1,
            0x8b, 0x46, 8, 0x31, 0xd2, 0xb9, 16, 0, 0xf7, 0xf1, 0x92, 0xa3, 0, 2,
            0x8b, 0x46, 6, 0xa3, 4, 1,
        ];
        let mut e = scan(&code);
        e.ctx.slots[2].typename = "Word".into();
        e.ctx.program_gaps.insert(0x100, 6);
        e.ctx.word_array_gaps.insert(0x200);
        for (pos, stop, line) in [
            (0, 4, "  Word((@F0100[2])^) := A1 shr 4 + A0;"),
            (4, 10, "  Word((@F0200)^) := A1 mod 16;"),
            (10, 12, "  Word((@F0100[4])^) := A2;"),
        ] {
            let addr = e.insns[pos as usize].addr;
            assert_eq!(e.attempt_word_arith(pos), RowVerdict::Commit(stop));
            assert_eq!(e.found.flats[&addr].1, [line]);
        }
    }

    #[test]
    fn gap_stores_require_visible_complete_words_and_value_slots() {
        let mut e = scan(b"\x8b\x46\x08\xa3\x04\x01");
        e.ctx.program_gaps.insert(0x100, 5);
        assert!(e.frame_scale(0).is_none());
        e.ctx.program_gaps.insert(0x100, 6);
        e.ctx.linked_prefix_end = Some(0x102);
        assert!(e.frame_scale(0).is_none());
        e.ctx.linked_prefix_end = None;
        e.ctx.slots[1].is_var = true;
        assert!(e.frame_scale(0).is_none());
    }

    #[test]
    fn biased_unsigned_quotient_narrows_only_at_the_store() {
        let prefix = b"\xa1\x60\x00\x2d\x05\x00\x31\xd2\xb9\x0a\x00\xf7\xf1";
        for (depth, store) in [(3, &b"\x88\x46\xfd"[..]), (266, &b"\x88\x86\xf6\xfe"[..])] {
            let mut e = scan(&[prefix.as_slice(), store, &[0x90]].concat());
            e.ctx.variables.insert(0x60, ("W".into(), "word".into()));
            e.ctx.frame_locals.insert(depth, ("B1".into(), "byte".into()));
            assert_eq!(e.attempt_word_arith(0), RowVerdict::Commit(6));
            assert_eq!(e.found.flats[&0].1, ["  B1 := (W - 5) div 10;"]);
        }
    }

    #[test]
    fn biased_quotient_requires_unsigned_operands_and_a_flat_span() {
        for case in 0..6 {
            let mut e = scan(b"\xa1\x60\x00\x2d\x05\x00\x31\xd2\xb9\x0a\x00\xf7\xf1\x88\x46\xfd");
            e.ctx.variables.insert(0x60, ("W".into(), "word".into()));
            e.ctx.frame_locals.insert(3, ("B1".into(), "byte".into()));
            match case {
                0 => e.ctx.variables.get_mut(&0x60).unwrap().1 = "integer".into(),
                1 => e.ctx.frame_locals.get_mut(&3).unwrap().1 = "word".into(),
                2 => e.insns[3].raw[1] = 0,
                3 => e.insns[4].raw[1] = 0xf9,
                4 => e.insns[0].reloc = true,
                _ => { e.label_addrs.insert(6); }
            }
            assert!(e.frame_scale(0).is_none());
        }
    }

    #[test]
    fn signed_byte_sum_stores_al_without_division() {
        let code = [
            0x8a, 0x46, 0xfe, 0x98, 0x8b, 0xd0, 0x8a, 0x46, 0xff, 0x98, 3, 0xc2,
            0x88, 0x46, 0xff,
        ];
        let make = |bytes: &[u8]| {
            let mut e = scan(bytes);
            for depth in [1, 2] {
                e.ctx.frame_locals.insert(depth, (format!("L{depth}"), "byte".into()));
            }
            e
        };
        let mut e = make(&code);
        assert!(matches!(e.attempt_word_arith(0), RowVerdict::Commit(7)));
        assert_eq!(e.found.flats[&0].1, ["  L1 := ShortInt(L1) + ShortInt(L2);"]);
        let mut e = make(&code);
        e.label_addrs.insert(6);
        assert!(e.frame_scale(0).is_none());
        assert!(make(&[&code[..], &[0x72, 0]].concat()).frame_scale(0).is_none());
        assert!(scan(&code).frame_scale(0).is_none());
    }

    #[test]
    fn signed_byte_sums_take_the_remainder() {
        let code = [
            0x8a, 0x46, 6, 0x98, 5, 9, 0, 0x99, 0xb9, 10, 0, 0xf7, 0xf9, 0x92, 0x88, 0x46, 6,
            0x8a, 0x46, 0xff, 0x98, 0x8b, 0xd0, 0x8a, 0x46, 6, 0x98, 3, 0xc2,
            0x99, 0xb9, 10, 0, 0xf7, 0xf9, 0x92, 0x88, 0x46, 0xfd,
        ];
        let mut e = scan(&code);
        e.ctx.frame_locals.clear();
        for depth in [1, 3] {
            e.ctx.frame_locals.insert(depth, (format!("L{depth}"), "byte".into()));
        }
        e.label_addrs.insert(17);
        assert!(matches!(e.attempt_word_arith(0), RowVerdict::Commit(8)));
        assert!(matches!(e.attempt_word_arith(8), RowVerdict::Commit(19)));
        assert_eq!(e.found.flats[&0].1, ["  A2 := (ShortInt(A2) + 9) mod 10;"]);
        assert_eq!(e.found.flats[&17].1, ["  L3 := (ShortInt(A2) + ShortInt(L1)) mod 10;"]);

        let mut quotient = code;
        quotient[13] = 0x90;
        assert!(scan(&quotient).frame_scale(0).is_none());
        let mut by_ref = scan(&code);
        by_ref.ctx.slots[2].is_var = true;
        assert!(by_ref.frame_scale(0).is_none());
    }

    // Static TPC 7.0 {$G+}: Integer value parameters use AX for these
    // updates; the Word remainder and both byte products also use AX.
    #[test]
    fn signed_difference_and_absolute_update_keep_integer_width() {
        let code = b"\x8b\x46\xfa\x2b\x46\xfe\x89\x46\xfc\
            \x8b\x46\xfc\x05\x28\x00\x99\x31\xd0\x29\xd0\x8b\xd0\xb8\x32\x00\x2b\xc2\x89\x46\xfc";
        let mut e = scan(code);
        assert!(e.frame_scale(0).is_none());
        assert!(e.frame_scale(3).is_none());
        e.ctx.frame_locals.get_mut(&4).unwrap().1 = "integer".into();
        assert_eq!(e.frame_scale(0), Some((3, "  L4 := Integer(L6) - Integer(L2);".into())));
        assert_eq!(e.frame_scale(3), Some((12, "  L4 := 50 - Abs(L4 + 40);".into())));
        e.jumpers.insert(3, vec![0]);
        assert!(e.frame_scale(0).is_none());
        e.insns[8].raw = vec![0x8b, 0xc2];
        assert!(e.frame_scale(3).is_none());
    }

    #[test]
    fn signed_update_preserves_both_immediates_and_the_store() {
        let code = b"\x8b\x46\xfe\x2d\x28\x00\x05\xcd\xff\x89\x46\xfe";
        let mut e = scan(code);
        assert!(e.frame_scale(0).is_none());
        e.ctx.frame_locals.get_mut(&2).unwrap().1 = "integer".into();
        assert_eq!(e.attempt_word_arith(0), RowVerdict::Commit(4));
        assert_eq!(e.found.flats[&0].1, ["  L2 := -51 + (L2 - 40);"]);
        for case in 0..5 {
            let mut e = scan(&[code.as_slice(), &[0x90]].concat());
            e.ctx.frame_locals.get_mut(&2).unwrap().1 = "integer".into();
            match case {
                0 => e.insns[3].raw[2] = 0xfc,
                1 => e.insns[1].raw[1] = 1,
                2 => e.insns[2].raw[2] = 0,
                3 => { e.label_addrs.insert(6); }
                _ => e.insns[4].mnemonic = "pushf".into(),
            }
            assert!(e.frame_scale(0).is_none());
        }
    }

    #[test]
    fn signed_parameter_updates_keep_their_store_and_flags() {
        for (opcode, sign) in [(5, "+"), (0x2d, "-")] {
            let code = [0x8b, 0x46, 10, opcode, 200, 0, 0x89, 0x46, 10];
            let mut e = scan(&[code.as_slice(), &[0x8b, 0x46, 8, 0xc1, 0xe8, 4]].concat());
            assert!(e.frame_scale(0).is_none());
            e.ctx.slots[0].typename = "Integer".into();
            assert_eq!(e.attempt_word_arith(0), RowVerdict::Commit(3));
            assert_eq!(e.found.flats[&0].1, [format!("  A0 := A0 {sign} 200;")]);

            let mut e = scan(&[code.as_slice(), &[0x75, 0]].concat());
            e.ctx.slots[0].typename = "Integer".into();
            assert!(e.frame_scale(0).is_none());
        }
    }

    #[test]
    fn biased_byte_offset_preserves_the_si_product_and_following_pushf() {
        let code = [
            0x8a, 0x46, 6, 0x30, 0xe4, 0x2d, 48, 0, 0xd1, 0xe0, 0x8b, 0xf0,
            0xd1, 0xe0, 1, 0xf0, 0x8b, 0xd8, 0x8b, 0x46, 0xfc, 0x31, 0xd2,
            0xb9, 16, 0, 0xf7, 0xf1, 0x92, 3, 0xc3, 0x89, 0x46, 0xfc, 0x9c,
        ];
        let mut e = scan(&code);
        assert_eq!(e.attempt_word_arith(0), RowVerdict::Commit(15));
        assert_eq!(e.found.flats[&0].1, ["  L4 := L4 mod 16 + (A2 - 48) * 6;"]);
        assert!(!e.consumed.contains(&15));
        for (index, replacement) in [(2, 8), (6, 2), (11, 0xd0), (13, 0xe8), (15, 0xd0),
            (27, 0xf9), (33, 0xfa)] {
            let mut bad = code;
            bad[index] = replacement;
            assert!(scan(&bad).frame_scale(0).is_none());
        }
        let mut e = scan(&code);
        e.label_addrs.insert(12);
        assert!(e.frame_scale(0).is_none());
    }

    #[test]
    fn shifted_byte_offset_requires_a_matching_unsigned_remainder() {
        let code = [
            0x8a, 0x46, 6, 0x30, 0xe4, 0xc1, 0xe0, 7, 0x8b, 0xd8,
            0x8b, 0x46, 0xfc, 0x31, 0xd2, 0xb9, 16, 0, 0xf7, 0xf1,
            0x92, 3, 0xc3, 0x89, 0x46, 0xfc, 0x9c,
        ];
        let mut e = scan(&code);
        assert_eq!(e.attempt_word_arith(0), RowVerdict::Commit(11));
        assert_eq!(e.found.flats[&0].1, ["  L4 := L4 mod 16 + A2 * 128;"]);
        assert!(!e.consumed.contains(&11));
        for (index, replacement) in [(2, 8), (6, 0xe8), (7, 1), (19, 0xf9), (25, 0xfa)] {
            let mut bad = code;
            bad[index] = replacement;
            assert!(scan(&bad).frame_scale(0).is_none());
        }
        let mut e = scan(&code);
        e.label_addrs.insert(10);
        assert!(e.frame_scale(0).is_none());
    }

    #[test]
    fn scaled_halves_require_one_word_and_an_unsigned_remainder() {
        let code = [
            0x8a, 0x46, 11, 0x30, 0xe4, 0x69, 0xc0, 0, 0x19, 0x8b, 0xd8,
            0x8b, 0x46, 0xfa, 0x31, 0xd2, 0xb9, 16, 0, 0xf7, 0xf1, 0x92,
            3, 0xc3, 0x8b, 0xd0, 0x8a, 0x46, 10, 0x30, 0xe4, 0x6b, 0xc0, 20,
            3, 0xc2, 0x89, 0x46, 0xfa, 0x9c,
        ];
        let mut e = scan(&code);
        assert_eq!(e.attempt_word_arith(0), RowVerdict::Commit(16));
        assert_eq!(e.found.flats[&0].1, ["  L6 := L6 mod 16 + Hi(A0) * 6400 + Lo(A0) * 20;"]);
        assert!(!e.consumed.contains(&16));
        for (index, replacement) in [(2, 9), (20, 0xf9), (33, 16), (38, 0xfc)] {
            let mut bad = code;
            bad[index] = replacement;
            assert!(scan(&bad).frame_scale(0).is_none());
        }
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
            (&[0x8b, 0x46, 0xfc, 0x31, 0xd2, 0xb9, 16, 0, 0xf7, 0xf1, 0x92, 0x89, 0x46, 0xfc], "  L4 := L4 mod 16;"),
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
