//! Fixed fields through a frame-resident far pointer. Keep the two words
//! of the pointer in the frame and share the existing PChar overlay.
use super::{field, Engine, STATEMENT_CAP};
use crate::far_record::disp;

fn scalar(name: &str, operand: &[u8], word: bool, signed: bool) -> Option<String> {
    let cell = field(name, operand, word)?;
    Some(match (word, signed) {
        (true, true) => format!("Integer({cell})"),
        (true, false) => cell,
        (false, true) => format!("ShortInt({cell})"),
        (false, false) => format!("Ord({cell})"),
    })
}

fn increment(name: &str, operand: &[u8], wide: bool, amount: &str, subtract: bool) -> Option<String> {
    let dest = field(name, operand, wide)?;
    let action = if subtract { "Dec" } else { "Inc" };
    Some(format!("  {action}({dest}, {amount});"))
}

// Positive list: an implicit DI write (e.g. MOVSB) is a barrier too.
// Check BP stores separately once the pointer's own slot is known.
fn keeps_pointer(raw: &[u8]) -> bool {
    match raw {
        [0x26, 0x88..=0x8b | 0x00..=0x03 | 0x28..=0x2b | 0x38..=0x3b, arg @ ..] =>
            disp(arg).is_some() && arg[0] & 0x38 == 0,
        [0x26, 0xfe | 0xff, arg @ ..] =>
            disp(arg).is_some() && matches!(arg[0] & 0x38, 0 | 8 | 0x30),
        [0x26, 0x80 | 0x83 | 0xc6, arg @ .., _]
        | [0x26, 0x81 | 0xc7, arg @ .., _, _] => disp(arg).is_some(),
        [0x40 | 0x48 | 0x50 | 0x98 | 0x99] | [0x30, 0xe4] | [0x31, 0xc0 | 0xd2]
        | [0x04 | 0x24 | 0x2c | 0x3c | 0xb0 | 0x6a, _]
        | [0x05 | 0x25 | 0x2d | 0x3d | 0xa0..=0xa3 | 0xb8 | 0x68, _, _]
        | [0xd1, 0xe0 | 0xe8] | [0xc1, 0xe0 | 0xe8, _]
        | [0x02 | 3 | 0x2a | 0x2b | 0x3a | 0x3b | 0x8a | 0x8b, 6 | 0x46 | 0x86, ..]
        | [0x80 | 0x81 | 0x83, 0x3e | 0x7e | 0xbe, ..]
        | [0xc6 | 0xc7, 6, ..] | [0xfe | 0xff, 6 | 0x0e, _, _]
        | [0x72..=0x77 | 0x7c..=0x7f, _] => true,
        _ => false,
    }
}

impl Engine {
    // Trace backwards through completed statements and the current expression.
    // The last LES wins, including one between a source and destination field.
    // An adjacent DI/ES spill also establishes a pointer without a reload.
    pub(crate) fn retained_local_view(&self, pos: i64, at: i64) -> Option<(String, String)> {
        if !self.ctx.protected_mode || pos > at { return None }
        let mut next = self.insns.get(at as usize)?;
        if next.reloc { return None }
        let mut writes = Vec::new();
        let mut p = at;
        while p > 0 && at - p < 64 {
            p -= 1;
            let ins = &self.insns[p as usize];
            if ins.end() != next.addr || ins.reloc || self.ctx.unlifted_sites.contains(&ins.addr)
                || self.ctx.unlifted_sites.contains(&next.addr)
            {
                return None;
            }
            if self.label_addrs.contains(&next.addr) || self.jumpers.contains_key(&next.addr) {
                // Long condition: the only predecessor jumps over JMP near.
                let over = self.insns.get((p - 1) as usize)?;
                if ins.raw.first() != Some(&0xe9) || !self.consumed.contains(&p)
                    || self.jumpers.get(&next.addr)?.as_slice() != [over.addr]
                    || self.row_branch(p - 1)?.0 != p + 1
                {
                    return None;
                }
                next = ins;
                continue;
            }
            let (depth, view) = if ins.raw.first() == Some(&0x8c) {
                let depth = self.frame_disp(p, 0x8c, 0)? + 2;
                if p == 0 || p >= pos || self.frame_disp(p - 1, 0x89, 7)? != depth { return None }
                self.far_span(p - 1, p + 1)?;
                let (anchor, low) = self.ctx.frame_locals.get(&depth)?;
                let (_, high) = self.ctx.frame_locals.get(&(depth - 2))?;
                if depth < 4 || low != "word" || high != "word" { return None }
                (depth, (format!("Fields{depth}"), format!("PChar absolute {anchor}")))
            } else {
                if p < pos && !self.consumed.contains(&p) { return None }
                if ins.raw.first() == Some(&0xc4) {
                    let base = self.far_base(p)?;
                    (-base.offset, base.view?)
                } else {
                    if let [op @ (0x88 | 0x89), ..] = ins.raw.as_slice() {
                        let d = self.frame_disp(p, i64::from(*op), 0)?;
                        writes.push((d, 1 + i64::from(op & 1)));
                    } else if !keeps_pointer(&ins.raw) {
                        return None;
                    }
                    next = ins;
                    continue;
                }
            };
            if writes.iter().any(|&(d, width)| d > depth - 4 && d - width < depth)
                || !self.available_index_view(&view.0, &view.1)
            {
                return None;
            }
            return Some(view);
        }
        None
    }

    fn local_comparison(&self, name: &str, at: i64) -> Option<(i64, String)> {
        let code = self.insns.get(at as usize..)?;
        let raw = code.first()?.raw.as_slice();
        let branch = at + match raw {
            [0x26, 0x80 | 0x81 | 0x83, ..] => 1,
            [0x26, 0x8a, ..] if matches!(code.get(1)?.raw.as_slice(), [0x24, _]) => 3,
            [0x26, 0x8b, ..] if matches!(code.get(1)?.raw.as_slice(), [5 | 0x2d, _, _]) => 3,
            [0x26, 0x8a | 0x8b, ..] => 2,
            _ => return None,
        };
        let (_, _, op, signed) = self.row_branch(branch)?;
        let text = match raw {
            [0x26, opcode @ (0x80 | 0x81 | 0x83), rest @ ..] => {
                let word = *opcode != 0x80;
                let count = if *opcode == 0x81 { 2 } else { 1 };
                let (operand, imm) = rest.split_at(rest.len().checked_sub(count)?);
                if operand.first()? & 0x38 != 0x38 { return None }
                let value = match imm {
                    [lo, hi] => i16::from_le_bytes([*lo, *hi]),
                    [b] if !word && !signed => i16::from(*b),
                    [b] => i16::from(*b as i8),
                    _ => return None,
                };
                let value = if signed { i64::from(value) } else { i64::from(value as u16) };
                let mut src = operand.to_vec();
                src[0] &= !0x38;
                let left = scalar(name, &src, word, signed)?;
                format!("{left} {op} {value}")
            }
            [0x26, opcode, operand @ ..] => {
                let word = *opcode == 0x8b;
                let mut left = scalar(name, operand, word, signed)?;
                if let [0x24, mask] = code.get(1)?.raw.as_slice() {
                    if word || signed { return None }
                    left = format!("({left} and {mask})");
                } else if let [op @ (5 | 0x2d), lo, hi] = code.get(1)?.raw.as_slice() {
                    if !word { return None }
                    let delta = u16::from_le_bytes([*lo, *hi]);
                    let action = if *op == 5 { "+" } else { "-" };
                    let ty = if signed { "Integer" } else { "Word" };
                    left = format!("{ty}({left} {action} {delta})");
                }
                match code.get((branch - at - 1) as usize)?.raw.as_slice() {
                    [0x26, cmp, right @ ..] if *cmp == (if word { 0x3b } else { 0x3a }) => {
                        let right = scalar(name, right, word, signed)?;
                        format!("{left} {op} {right}")
                    }
                    [0x3c, value] if !word && !signed => format!("{left} {op} {value}"),
                    [cmp, 6, lo, hi] if *cmp == (if word { 0x3b } else { 0x3a }) => {
                        let addr = i64::from(u16::from_le_bytes([*lo, *hi]));
                        let entry = self.ctx.variables.get(&addr)?;
                        let ty = match (word, entry.1.as_str(), signed) {
                            (true, "word" | "integer", true) => "Integer",
                            (true, "word" | "integer", false) => "Word",
                            (false, "byte" | "shortint", true) => "ShortInt",
                            (false, "byte" | "shortint", false) => "Byte",
                            _ => return None,
                        };
                        let right = crate::s1b_help::var_text(&self.ctx, addr, entry);
                        format!("{left} {op} {ty}({right})")
                    }
                    _ => return None,
                }
            }
            _ => return None,
        };
        Some((branch, text))
    }

    // The accumulator can already hold the step when BPC selects the
    // destination. A byte step stays in AL or widens before the update.
    fn local_field_step(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let first = code.first()?;
        let word = matches!(first.raw.first(), Some(0xa1 | 0x8b));
        let mut amount = match first.raw.as_slice() {
            [0xa0 | 0xa1, lo, hi] => {
                let offset = i64::from(u16::from_le_bytes([*lo, *hi]));
                let entry = self.ctx.variables.get(&offset)?;
                if !matches!((word, entry.1.as_str()), (false, "byte" | "shortint") | (true, "word" | "integer")) {
                    return None;
                }
                crate::s1b_help::var_text(&self.ctx, offset, entry)
            }
            [op @ (0x8a | 0x8b), ..] => self.move_local(pos, *op, word)?.to_owned(),
            _ => return None,
        };
        let mut at = pos + 1;
        let mut wide = word;
        if !word {
            let ty = match code.get(1)?.raw.as_slice() {
                [0x98] => "ShortInt",
                [0x30, 0xe4] => "Byte",
                _ => "",
            };
            if !ty.is_empty() {
                amount = format!("{ty}({amount})");
                wide = true;
                at += 1;
            }
        }
        if wide {
            match self.insns.get(at as usize)?.raw.as_slice() {
                [0x40] => { amount.push_str(" + 1"); at += 1; }
                [0x48] => { amount.push_str(" - 1"); at += 1; }
                _ => {}
            }
        }
        let les = self.insns.get(at as usize)?.raw.first() == Some(&0xc4);
        let store = at + i64::from(les);
        let last = self.insns.get(store as usize)?;
        let [0x26, op @ (0 | 1 | 0x28 | 0x29), arg @ ..] = last.raw.as_slice() else { return None };
        if (op & 1 != 0) != wide { return None }
        let view = if les { self.far_base(at)?.view? } else { self.retained_local_view(pos, at)? };
        let line = increment(&view.0, arg, wide, &amount, *op >= 0x28)?;
        let stop = store + 1;
        self.far_span(pos, stop)?;
        if self.take(pos, last.end() - first.addr)? != stop || line.len() > STATEMENT_CAP
            || !self.available_index_view(&view.0, &view.1)
        {
            return None;
        }
        self.ctx.index_views.insert(view.0, view.1);
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    pub(crate) fn local_far_fields(&mut self, pos: i64) -> Option<i64> {
        // A PChar expression can reload ES:DI in a WITH body. Only the
        // protected-mode linker can retain the original encoding on a miss.
        if !self.ctx.protected_mode { return None }
        let first = self.insns.get(pos as usize)?;
        let start = first.addr;
        let (view, at) = match first.raw.first()? {
            0xc4 => (self.far_base(pos)?.view?, pos + 1),
            0x26 => (self.retained_local_view(pos, pos)?, pos),
            0xa0 | 0xa1 | 0x8a | 0x8b => return self.local_field_step(pos),
            _ => return None,
        };
        let name = view.0.clone();
        if let Some((branch, text)) = self.local_comparison(&name, at) {
            if !self.available_index_view(&view.0, &view.1) { return None }
            let (stop, target, rel, _) = self.row_branch(branch)?;
            self.far_span(pos, stop)?;
            let length = self.insns[stop as usize - 1].end() - start;
            let got = ("field".into(), 0, 0, false, 1, rel.into(), target, length);
            let end = self.commit_cond_else(pos, &got, &text)
                .or_else(|| self.commit_cond_scoped(Some(got), pos, Some(&text), true, false))?;
            self.ctx.index_views.insert(view.0, view.1);
            return Some(end);
        }
        let mut views = vec![view];
        let (stop, line) = match self.insns.get(at as usize)?.raw.as_slice() {
            [0x26, op @ (0x80 | 0x81 | 0x83), rest @ ..] => {
                let count = if *op == 0x81 { 2 } else { 1 };
                let (arg, imm) = rest.split_at(rest.len().checked_sub(count)?);
                let subtract = match arg.first()? & 0x38 {
                    0 => false,
                    0x28 => true,
                    _ => return None,
                };
                let amount = match imm {
                    [lo, hi] => i16::from_le_bytes([*lo, *hi]),
                    [b] if *op == 0x80 => i16::from(*b),
                    [b] => i16::from(*b as i8),
                    _ => return None,
                };
                let mut dst = arg.to_vec();
                dst[0] &= !0x38;
                (at + 1, increment(&name, &dst, *op != 0x80, &amount.to_string(), subtract)?)
            }
            [0x26, 0xc6, dst @ .., value] => {
                let dst = field(&name, dst, false)?;
                (at + 1, format!("  {dst} := #{value};"))
            }
            [0x26, 0xc7, dst @ .., lo, hi] => {
                let dst = field(&name, dst, true)?;
                let value = u16::from_le_bytes([*lo, *hi]);
                (at + 1, format!("  {dst} := {value};"))
            }
            [0x26, op @ (0xfe | 0xff), operand @ ..] => {
                let mut dst = operand.to_vec();
                let action = match dst.first()? & 0x38 {
                    0 => "Inc",
                    8 => "Dec",
                    _ => return None,
                };
                dst[0] &= !0x38;
                let dst = field(&name, &dst, *op == 0xff)?;
                (at + 1, format!("  {action}({dst});"))
            }
            [0x26, op @ (0x8a | 0x8b), operand @ ..] => {
                let word = *op == 0x8b;
                let mut store = at + 1;
                let widen = !word && matches!(self.insns.get(store as usize)?.raw.as_slice(),
                    [0x98] | [0x30, 0xe4]);
                let src = if widen {
                    let signed = self.insns[store as usize].raw == [0x98];
                    store += 1;
                    scalar(&name, operand, false, signed)?
                } else {
                    field(&name, operand, word)?
                };
                let wide = word || widen;
                let dest = if let Some(other) = self.far_base(store) {
                    views.push(other.view?);
                    store = other.end;
                    other.name
                } else {
                    name
                };
                let mut update = None;
                let dst = match self.insns.get(store as usize)?.raw.as_slice() {
                    [0x26, write, dst @ ..] if *write == (if wide { 0x89 } else { 0x88 }) =>
                        field(&dest, dst, wide)?,
                    [0x26, op @ (1 | 0x29), dst @ ..] if wide => {
                        update = Some(if *op == 1 { "Inc" } else { "Dec" });
                        field(&dest, dst, true)?
                    }
                    [0x89, ..] if wide && views.len() == 1 => {
                        let depth = self.frame_disp(store, 0x89, 0)?;
                        let (name, kind) = self.ctx.frame_locals.get(&depth)?;
                        if !matches!(kind.as_str(), "word" | "integer") { return None }
                        name.clone()
                    }
                    _ => return None,
                };
                let line = match update {
                    Some(action) => format!("  {action}({dst}, {src});"),
                    None => format!("  {dst} := {src};"),
                };
                (store + 1, line)
            }
            _ => return None,
        };
        self.far_span(pos, stop)?;
        let length = self.insns[stop as usize - 1].end() - start;
        if line.len() > STATEMENT_CAP || self.take(pos, length)? != stop
            || views.iter().any(|(n, t)| !self.available_index_view(n, t))
        {
            return None;
        }
        self.ctx.index_views.extend(views);
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s1b::SpanCtx;
    use crate::s6::disassemble_rs;

    fn engine(bytes: &[u8]) -> Engine {
        let mut ctx = SpanCtx {
            protected_mode: true, g_plus: true, body_end: bytes.len() as i64,
            ..Default::default()
        };
        for depth in [2, 4, 6, 8] {
            ctx.frame_locals.insert(depth, (format!("L{depth}"), "word".into()));
        }
        Engine::new(disassemble_rs(bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn signed_guard_carries_its_pointer_only_into_a_private_arm() {
        let mut e = engine(b"\xc4\x7e\xfc\x26\x80\x7d\x03\xff\x7d\x05\x26\xc6\x45\x04\x00");
        assert_eq!(e.local_far_fields(0), Some(3));
        assert_eq!(e.found.conds[&0].1, "  if ShortInt(Fields4[3]) < -1 then");
        e.label_addrs.insert(10);
        assert_eq!(e.local_far_fields(3), None);
        e.label_addrs.remove(&10);
        assert_eq!(e.local_far_fields(3), Some(4));
        assert_eq!(e.found.flats[&10].1, ["  Fields4[4] := #0;"]);
    }

    #[test]
    fn near_skip_inverts_the_branch_and_preserves_a_byte_mask() {
        let mut bytes = b"\xc4\x7e\xfc\x26\x8a\x45\x09\x24\xc0\x3c\x40\x77\x03\xe9\x80\x00\
                          \x26\xc6\x45\x05\x00".to_vec();
        bytes.extend([0x90; 123]);
        let mut e = engine(&bytes);
        assert_eq!(e.local_far_fields(0), Some(6));
        assert_eq!(e.found.conds[&0], (144, "  if (Ord(Fields4[9]) and 192) > 64 then".into(), 16));
        e.jumpers.get_mut(&16).unwrap().push(80);
        assert_eq!(e.local_far_fields(6), None);
        e.jumpers.get_mut(&16).unwrap().pop();
        assert_eq!(e.local_far_fields(6), Some(7));
    }

    #[test]
    fn widened_copy_requires_two_complete_pointers_and_no_midpoint_entry() {
        let mut e = engine(b"\xc4\x7e\xfc\x26\x8a\x45\x05\x30\xe4\xc4\x7e\xf8\x26\x89\x45\x02");
        e.label_addrs.insert(9);
        assert_eq!(e.local_far_fields(0), None);
        e.label_addrs.clear();
        let high = e.ctx.frame_locals.shift_remove(&6).unwrap();
        assert_eq!(e.local_far_fields(0), None);
        assert!(e.ctx.index_views.is_empty());
        e.ctx.frame_locals.insert(6, high);
        assert_eq!(e.local_far_fields(0), Some(5));
        assert_eq!(e.found.flats[&0].1, ["  Word((@Fields8[2])^) := Ord(Fields4[5]);"]);
        assert_eq!(e.ctx.index_views.len(), 2);
    }

    #[test]
    fn following_stores_use_the_destination_pointer() {
        let mut e = engine(b"\xc4\x7e\xfc\x26\x8b\x05\xc4\x7e\xf8\x26\x89\x45\x02\
                             \x26\xc6\x45\x07\x00\x26\x83\x6d\x02\x04");
        assert_eq!(e.local_far_fields(0), Some(4));
        assert_eq!(e.local_far_fields(4), Some(5));
        assert_eq!(e.local_far_fields(5), Some(6));
        assert_eq!(e.found.flats[&13].1, ["  Fields8[7] := #0;"]);
        assert_eq!(e.found.flats[&18].1, ["  Dec(Word((@Fields8[2])^), 4);"]);
    }

    #[test]
    fn saved_address_feeds_the_expression_scanner() {
        let mut e = engine(b"\x89\x7e\xf8\x8c\x46\xfa\x26\xc6\x45\x07\x01\x26\x8b\x45\x02\x89\x46\xfc");
        e.label_addrs.insert(3);
        assert_eq!(e.local_far_fields(2), None);
        e.label_addrs.clear();
        assert_eq!(e.local_far_fields(2), Some(3));
        assert_eq!(e.word_statement(3, false), Some(5));
        assert_eq!(e.found.flats[&11].1, ["  L4 := Word((@Fields8[2])^);"]);
    }

    #[test]
    fn retention_requires_an_uninterrupted_path_and_intact_slot() {
        for (middle, ok) in [
            (&b"\x89\x46\xfa"[..], true),
            (&b"\x89\x46\xfc"[..], false),
            (&b"\x88\x46\xff"[..], false),
            (&b"\x8b\xf8"[..], false),
            (&b"\x07"[..], false),
            (&b"\xa5"[..], false),
            (&b"\xe8\x01\x00"[..], false),
            (&b"\xc4\x3e\x12\x34"[..], false),
        ] {
            let code = [&b"\xc4\x7e\xfc\x26\xfe\x45\x02"[..], middle, b"\x26\xc6\x45\x03\x02"].concat();
            let mut e = engine(&code);
            assert_eq!(e.local_far_fields(0), Some(2));
            assert_eq!(e.local_far_fields(3), None);
            e.consumed.insert(2);
            assert_eq!(e.local_far_fields(3), ok.then_some(4));
        }
    }

    #[test]
    fn step_can_precede_a_reload_or_use_the_previous_destination() {
        let mut e = engine(b"\xa0\x34\x12\x30\xe4\x40\xc4\x7e\xf8\x26\x01\x45\x06\
                             \xa0\x34\x12\x26\x00\x45\x03");
        e.ctx.variables.insert(0x1234, ("Speed".into(), "byte".into()));
        assert_eq!(e.local_far_fields(0), Some(5));
        assert_eq!(e.found.flats[&0].1, ["  Inc(Word((@Fields8[6])^), Byte(Speed) + 1);"]);
        assert_eq!(e.local_far_fields(5), Some(7));
        assert_eq!(e.found.flats[&13].1, ["  Inc(Fields8[3], Speed);"]);
    }
}
