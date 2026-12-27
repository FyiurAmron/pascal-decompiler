//! Signed frame comparisons in G+ code. TPC evaluates a pair of
//! computed operands right to left, saving the first result in DX.

use crate::s1b::Engine;
use crate::s1b_help::{ImulSource, index_operand, jcc_rel, rel_not};

#[path = "byte_change_guard.rs"]
mod byte_change_guard;

struct Scan<'a> {
    engine: &'a Engine,
    at: usize,
    link: bool,
}

impl Scan<'_> {
    fn eat(&mut self, bytes: &[u8]) -> bool {
        if self.engine.insns.get(self.at).is_some_and(|i| i.raw == bytes) {
            self.at += 1;
            return true;
        }
        false
    }

    fn cell(&mut self, opcode: u8) -> Option<(String, String)> {
        let e = self.engine;
        let loaded = self.eat(&[0x8b, 0x7e, 4]);
        if loaded {
            if self.link || !e.has_link() {
                return None;
            }
            self.link = true;
        }
        let raw = e.insns.get(self.at)?.raw.as_slice();
        let outer = |d| e.outer_local(d).or_else(|| {
            e.outer_string_slot(d).map(|(name, _)| (name, "string".into()))
        });
        let cell = match raw {
            &[0x36, op, 0x45, d] if self.link && op == opcode => {
                outer(i64::from(d as i8))?
            }
            &[0x36, op, 0x85, lo, hi] if self.link && op == opcode => {
                let d = i64::from(i16::from_le_bytes([lo, hi]));
                if d >= -128 {
                    return None;
                }
                outer(d)?
            }
            _ if loaded => return None,
            &[0xa0, lo, hi] if opcode == 0x8a => {
                crate::s1b_help::word_ref_entry(&e.ctx, "mem", u16::from_le_bytes([lo, hi]).into())?
            }
            _ => {
                let depth = e.frame_disp(self.at as i64, opcode.into(), 0)?;
                if (depth <= 128) != (raw.len() == 3) {
                    return None;
                }
                if let Some((_, name)) = e.frame_string(depth) {
                    (name, "string".into())
                } else {
                    e.ctx.frame_locals.get(&depth)?.clone()
                }
            }
        };
        self.at += 1;
        Some(cell)
    }

    fn widened(&mut self, (name, kind): (String, String)) -> Option<String> {
        match kind.as_str() {
            "byte" if self.eat(&[0x30, 0xe4]) => Some(name),
            "shortint" if self.eat(&[0x98]) => Some(name),
            "string" if self.eat(&[0x30, 0xe4]) && self.eat(&[0x40]) => {
                Some(format!("Length({name}) + 1"))
            }
            _ => None,
        }
    }

    // TPC 7.0 widens Abs(Word - Word) to LongInt. Cast the difference
    // before Abs to reproduce the 16-bit CWD/XOR/SUB sequence.
    fn absolute_difference(&mut self) -> Option<(String, i64)> {
        let start = self.at;
        let (left, lhs) = self.cell(0x8b)?;
        let (right, rhs) = self.cell(0x2b)?;
        if self.link || lhs != "word" || rhs != "word"
            || !self.eat(&[0x99]) || !self.eat(&[0x31, 0xd0]) || !self.eat(&[0x29, 0xd0])
        {
            return None;
        }
        let [cmp, skip] = self.engine.insns.get(self.at..self.at + 2)? else { return None };
        let &[0x3d, lo, hi] = cmp.raw.as_slice() else { return None };
        let bound = i16::from_le_bytes([lo, hi]);
        if bound <= 0 || !matches!(skip.raw.as_slice(), [0x7e, 1..=127])
            || self.engine.insns[start..self.at + 2].iter()
                .any(|i| self.engine.ctx.unlifted_sites.contains(&i.addr))
        {
            return None;
        }
        self.at += 2;
        Some((format!("Abs(Integer({left} - {right})) > {bound}"), skip.branch_target?))
    }

    // Both failed membership comparisons skip the arithmetic. TPC keeps
    // the static link in DI for the reload and store within this arm.
    fn range_update(&mut self, skip: i64) -> Option<String> {
        let start = self.at;
        if self.engine.insns.get(start)?.raw != [0x8b, 0x7e, 4] {
            return None;
        }
        let (name, kind) = self.cell(0x8a)?;
        let [lo, below, hi, above, reload, widen, change, store] =
            self.engine.insns.get(self.at..self.at + 8)? else { return None };
        let &[0x3c, low] = lo.raw.as_slice() else { return None };
        let &[0x3c, high] = hi.raw.as_slice() else { return None };
        let &[op @ (0x05 | 0x2d), delta @ 2..=127, 0] = change.raw.as_slice() else { return None };
        if kind != "byte" || low >= high || !matches!(below.raw.as_slice(), [0x72, _])
            || !matches!(above.raw.as_slice(), [0x77, _])
            || below.branch_target? != skip || above.branch_target? != skip
            || reload.raw != self.engine.insns[start + 1].raw || widen.raw != [0x30, 0xe4]
            || store.raw.strip_prefix(&[0x36, 0x88]) != Some(&reload.raw[2..])
        {
            return None;
        }
        let sign = if op == 0x05 { '+' } else { '-' };
        Some(format!("if {name} in [{low}..{high}] then {name} := {name} {sign} {delta}"))
    }

    // TPC evaluates the right byte first. The signed branch requires
    // an explicit Integer cast on the Word bound.
    fn byte_sum_bound(&mut self) -> Option<(String, i64)> {
        let start = self.at;
        let code = self.engine.insns.get(start..start + 9)?;
        if !matches!(code[0].raw.as_slice(), [0x8a, 0x46 | 0x86, ..])
            || !matches!(code[3].raw.as_slice(), [0x8a, 0x46 | 0x86, ..])
            || !matches!(code[7].raw.as_slice(), [0x3b, 0x46 | 0x86, ..])
            || !matches!(code[8].raw.as_slice(), [0x7d, 1..=127])
        {
            return None;
        }
        let (right, ty) = self.cell(0x8a)?;
        if ty != "byte" || !self.eat(&[0x30, 0xe4]) || !self.eat(&[0x8b, 0xd0]) {
            return None;
        }
        let (left, ty) = self.cell(0x8a)?;
        if ty != "byte" || !self.eat(&[0x30, 0xe4]) || !self.eat(&[0x03, 0xc2])
            || !self.eat(&[0x48])
        {
            return None;
        }
        let (bound, ty) = self.cell(0x3b)?;
        if ty != "word" { return None; }
        self.engine.straight_group(start as i64, 9)?;
        self.at += 1;
        Some((format!("{left} + {right} - 1 < Integer({bound})"), code[8].branch_target?))
    }

    fn relation(&mut self) -> Option<(String, i64)> {
        let start = self.at;
        if matches!(self.engine.insns.get(self.at)?.raw.as_slice(), [0x8b, 0x46 | 0x86, ..]) {
            if self.engine.insns.get(start + 1)?.raw.first() == Some(&0x3b) {
                let (left, lhs) = self.cell(0x8b)?;
                let (right, rhs) = self.cell(0x3b)?;
                let jump = self.engine.insns.get(self.at)?;
                if self.link || lhs != "word" || rhs != "word"
                    || !matches!(jump.raw.as_slice(), [0x7c..=0x7f, 1..=127])
                {
                    return None;
                }
                self.engine.straight_group(start as i64, 3)?;
                let op = rel_not(jcc_rel(&jump.mnemonic)?)?;
                self.at += 1;
                return Some((format!("Integer({left}) {op} Integer({right})"), jump.branch_target?));
            }
            return self.absolute_difference();
        }
        self.byte_relation(false)
    }

    fn byte_relation(&mut self, taken: bool) -> Option<(String, i64)> {
        let start = self.at;
        let first = self.cell(0x8a)?;
        let (left, right) = if matches!(self.engine.insns.get(self.at)?.raw.first(), Some(0x98 | 0x30)) {
            let signed = first.1 == "shortint";
            let right = self.widened(first)?;
            if !self.eat(&[0x8b, 0xd0]) {
                return None;
            }
            let mut second = self.cell(0x8a)?;
            // A captured Byte and a local Byte may have different
            // extensions even when their declarations agree.
            if self.link && self.engine.insns[start].raw == [0x8b, 0x7e, 4]
                && !signed && second.1 == "byte"
                && matches!(self.engine.insns[self.at - 1].raw.as_slice(), [0x8a, 0x46 | 0x86, ..])
                && self.engine.insns.get(self.at)?.raw == [0x98]
            {
                second = (format!("ShortInt({})", second.0), "shortint".into());
            }
            if signed == (second.1 == "shortint") {
                return None;
            }
            let left = self.widened(second)?;
            if !self.eat(&[0x3b, 0xc2]) {
                return None;
            }
            (left, right)
        } else if taken {
            let &[0x3a, 0x46, off @ 4..=127] = self.engine.insns.get(self.at)?.raw.as_slice()
                else { return None };
            let (name, slot) = crate::s1b_help::value_param(&self.engine.ctx, off.into())?;
            if first.1 != "byte" || !slot.typename.eq_ignore_ascii_case("byte")
                || !matches!(self.engine.insns.get(self.at + 1)?.raw.as_slice(), [0x77, 1..=127])
            {
                return None;
            }
            self.at += 2;
            return Some((format!("{} > {name}", first.0), self.engine.insns[self.at - 1].branch_target?));
        } else {
            let second = self.cell(0x3a)?;
            if first.1 != second.1 || !self.link {
                return None;
            }
            match first.1.as_str() {
                "shortint" => {}
                "byte" if matches!(self.engine.insns.get(self.at)?.raw.as_slice(), [0x74 | 0x75, _]) => {}
                _ => return None,
            }
            (first.0, second.0)
        };
        let jump = self.engine.insns.get(self.at)?;
        if !matches!(jump.raw.as_slice(), [0x74 | 0x75 | 0x7c..=0x7f, 1..=127])
            && !(matches!(jump.raw.as_slice(), [0x74 | 0x75, 128..=255])
                && jump.branch_target? == self.engine.insns[start].addr)
        {
            return None;
        }
        let op = jcc_rel(&jump.mnemonic)?;
        let op = if taken { op } else { rel_not(op)? };
        self.at += 1;
        Some((format!("{left} {op} {right}"), jump.branch_target?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::SpanCtx;

    fn engine(code: &[u8]) -> Engine {
        let mut ctx = SpanCtx::default();
        ctx.g_plus = true;
        ctx.body_end = code.len() as i64;
        for (depth, name, kind) in [(1, "I", "shortint"), (2, "J", "shortint"), (14, "S", "string")] {
            ctx.frame_locals.insert(depth, (name.into(), kind.into()));
        }
        Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn signed_local_selection_keeps_link_for_the_store() {
        let code = b"\x8b\x7e\x04\x36\x8a\x85\x70\xff\x30\xe4\x8b\xd0\
            \x8a\x46\xfd\x98\x3b\xc2\x75\x05\xfe\x46\xfe\xeb\x16\
            \x8a\x46\xfd\x98\x8b\x7e\x04\x36\x3b\x85\x72\xff\x7f\x08\
            \x8a\x46\xfd\x36\x88\x85\x70\xff";
        let sample = || {
            let mut e = engine(code);
            e.ctx.spans.push(0);
            e.ctx.slots.push(ParamSlotMirror {
                offset: 4, size: 2, is_var: false, typename: "Word".into(),
                capacity: None, is_link: true, is_result: false,
            });
            e.ctx.frame_locals.insert(3, ("Row".into(), "byte".into()));
            e.ctx.outer_frames.insert(0, [
                (144, ("Saved".into(), "byte".into())),
                (142, ("Limit".into(), "word".into())),
            ].into());
            e
        };
        let mut e = sample();
        assert_eq!(e.frame_relation_guard(0), Some(8));
        assert_eq!(e.found.conds[&0].1, "  if ShortInt(Row) = Saved then");
        assert_eq!(e.found.elses[&0], (25, 47, 23));
        assert_eq!(e.frame_relation_guard(10), Some(17));
        assert_eq!(e.found.conds[&25].1, "  if ShortInt(Row) <= Integer(Limit) then");
        assert_eq!(e.found.flats[&39].1, ["  Saved := Row;"]);
        let mut e = sample();
        e.jumpers.insert(39, vec![0]);
        assert_eq!(e.frame_relation_guard(10), None);
        assert!(e.consumed.is_empty());
        let mut e = sample();
        e.ctx.slots.clear();
        assert_eq!(e.frame_relation_guard(0), None);
        assert_eq!(e.frame_relation_guard(10), None);
    }

    #[test]
    fn deep_guards_require_shared_short_circuit_destinations() {
        let mut code = [
            0x83, 0xbe, 0x50, 0xff, 0, 0x75, 14,
            0x83, 0xbe, 0x52, 0xff, 0xf6, 0x7c, 7,
            0x83, 0xbe, 0x52, 0xff, 20, 0x7e, 3,
            0xfe, 0x46, 0xfe, 0x90,
        ];
        let sample = |bytes: &[u8]| {
            let mut e = engine(bytes);
            e.ctx.frame_locals.insert(176, ("Err".into(), "word".into()));
            e.ctx.frame_locals.insert(174, ("N".into(), "word".into()));
            e
        };
        let mut e = sample(&code);
        assert_eq!(e.deep_frame_guard(0), Some(6));
        assert_eq!(e.found.conds[&0].1,
            "  if (Err <> 0) or (Integer(N) < -10) or (Integer(N) > 20) then");
        code[13] = 10;
        assert_eq!(sample(&code).deep_frame_guard(0), None);
        code[13] = 7;
        code[2] = 0x52;
        code[5] = 0x74;
        code[12] = 0x74;
        code[19] = 0x75;
        let mut e = sample(&code);
        assert_eq!(e.deep_frame_guard(0), Some(6));
        assert_eq!(e.found.conds[&0].1,
            "  if (Integer(N) = 0) or (Integer(N) = -10) or (Integer(N) = 20) then");
        code[16] = 0x50;
        assert_eq!(sample(&code).deep_frame_guard(0), None);
    }

    #[test]
    fn deep_equality_chain_owns_the_jump_over_a_private_else() {
        let mut code = vec![
            0x83, 0xbe, 0x52, 0xff, 1, 0x74, 14,
            0x83, 0xbe, 0x52, 0xff, 0xff, 0x74, 7,
            0x83, 0xbe, 0x52, 0xff, 0, 0x75, 6,
            0xfe, 0x46, 0xfe, 0xe9, 160, 0,
        ];
        code.resize(187, 0x90);
        code.push(0x90);
        let sample = |bytes: &[u8]| {
            let mut e = engine(bytes);
            e.ctx.frame_locals.insert(174, ("N".into(), "word".into()));
            e
        };
        let mut e = sample(&code);
        assert_eq!(e.deep_frame_guard(0), Some(6));
        assert_eq!(e.found.conds[&0].0, 187);
        assert_eq!(e.found.elses[&0], (27, 187, 24));
        assert!(e.consumed.contains(&7));

        let mut e = sample(&code[..187]);
        e.deep_frame_guard(0);
        assert!(e.found.elses.is_empty());
        assert!(!e.consumed.contains(&7));

        // A jump back into the second arm prevents owning the E9.
        code.extend([0xe9, 0x7d, 0xff]);
        let mut e = sample(&code);
        e.deep_frame_guard(0);
        assert!(e.found.elses.is_empty());
        assert!(!e.consumed.contains(&7));
    }

    #[test]
    fn empty_or_literal_enters_private_boolean_return() {
        use crate::s1b::RowVerdict;
        let mut code = [
            0x80, 0xbe, 0, 0xff, 0, 0x74, 18,
            0x8d, 0xbe, 0, 0xff, 0x16, 0x57, 0xbf, 64, 0, 0x0e, 0x57,
            0x9a, 1, 0, 3, 0, 0x75, 6,
            0xc6, 0x46, 0xff, 1, 0xeb, 4, 0xc6, 0x46, 0xff, 0,
        ];
        let sample = |code: &[u8]| {
            let mut e = engine(code);
            e.ctx.frame_locals.shift_remove(&1);
            e.ctx.frame_locals.insert(256, ("Text".into(), "string".into()));
            e.ctx.bundle_rows = true;
            e.ctx.funct = Some("Boolean".into());
            e.ctx.spans.push(0);
            e.ctx.results.insert(0, "Boolean".into());
            e.ctx.system_seg = Some(3);
            e.helper_names.insert(1, "str_eq".into());
            e.ctx.record_text.insert(64, b"stop".to_vec());
            e
        };
        let mut e = sample(&code);
        assert_eq!(e.attempt_local_if(0), RowVerdict::Commit(10));
        assert_eq!(e.found.conds[&0].1, "  if (Length(Text) = 0) or (Text = 'stop') then");
        assert_eq!(e.found.order, [64]);
        assert_eq!(e.attempt_byte_const(10), RowVerdict::Commit(11));
        assert_eq!(e.attempt_byte_const(12), RowVerdict::Commit(13));
        assert_eq!(e.found.flats[&25].1, ["  P0000 := True;"]);
        assert_eq!(e.found.flats[&31].1, ["  P0000 := False;"]);
        let mut e = sample(&code);
        e.ctx.results.clear();
        assert_eq!(e.attempt_byte_const(10), RowVerdict::Skip);
        e.ctx.system_seg = Some(4);
        assert_eq!(e.empty_or_literal_guard(0), None);
        assert!(e.found.order.is_empty());
        code[6] -= 1;
        assert_eq!(sample(&code).empty_or_literal_guard(0), None);
    }

    #[test]
    fn nested_byte_bounds_share_a_join_after_exit() {
        use crate::s1b::RowVerdict;
        let mut code = vec![
            0x80, 0x7e, 0xfe, 9, 0x76, 11, 0x90,
            0x80, 0x7e, 0xfe, 9, 0x76, 4, 0x90, 0xe9, 128, 0,
        ];
        code.extend([0x90; 128]);
        let sample = |code: &[u8]| {
            let mut e = engine(code);
            e.ctx.frame_locals.insert(2, ("Index".into(), "byte".into()));
            e
        };
        let mut e = sample(&code);
        assert_eq!(e.attempt_local_if(0), RowVerdict::Commit(2));
        assert_eq!(e.attempt_local_if(3), RowVerdict::Commit(5));
        for addr in [0, 7] {
            assert_eq!(e.found.conds[&addr].0, 17);
            assert_eq!(e.found.conds[&addr].1, "  if Index > 9 then");
        }
        code[15] -= 1;
        assert_eq!(sample(&code).attempt_local_if(0), RowVerdict::Next);
    }

    #[test]
    fn signed_deep_word_guard_leaves_the_arm_jump_outside() {
        let mut code = [
            0x83, 0xbe, 0x50, 0xff, 0, 0x7e, 4,
            0xc6, 0x46, 0xff, 1, 0xeb, 1, 0x90, 0x90,
        ];
        let sample = |bytes: &[u8]| {
            let mut e = engine(bytes);
            e.ctx.frame_locals.insert(176, ("Count".into(), "word".into()));
            e
        };
        let mut e = sample(&code);
        assert_eq!(e.deep_frame_guard(0), Some(2));
        assert_eq!(e.found.conds[&0], (11, "  if Integer(Count) > 0 then".into(), 7));
        assert_eq!(e.consumed.len(), 2);

        assert_eq!(engine(&code).deep_frame_guard(0), None);
        code[6] = 3; // Inside the store.
        assert_eq!(sample(&code).deep_frame_guard(0), None);
        code[6] = 4;
        code[5] = 0x76; // Unsigned JBE.
        assert_eq!(sample(&code).deep_frame_guard(0), None);
    }

    #[test]
    fn deep_empty_string_can_guard_an_exit() {
        let code = [0x80, 0xbe, 0x00, 0xff, 0, 0x75, 2, 0xeb, 1, 0x90];
        let mut e = engine(&code);
        assert_eq!(e.deep_frame_guard(0), None);
        e.ctx.frame_locals.insert(256, ("Text".into(), "string".into()));
        assert_eq!(e.deep_frame_guard(0), Some(2));
        assert_eq!(e.found.conds[&0].1, "  if Length(Text) = 0 then");
    }

    #[test]
    fn deep_byte_bound_skips_an_early_return() {
        let mut code = vec![
            0x8a, 0x86, 0, 0xff, 0x3a, 0x86, 1, 0xff, 0x76, 6,
            0x89, 0x46, 0xfe, 0xe9, 128, 0,
        ];
        code.resize(144, 0x90);
        let sample = || {
            let mut e = engine(&code);
            e.ctx.frame_locals.insert(256, ("Index".into(), "byte".into()));
            e.ctx.frame_locals.insert(255, ("Count".into(), "byte".into()));
            e
        };
        let mut e = sample();
        assert_eq!(e.attempt_local_if(0), crate::s1b::RowVerdict::Commit(3));
        assert_eq!(e.found.conds[&0], (16, "  if Index > Count then".into(), 10));
        for case in 0..3 {
            let mut e = sample();
            match case {
                0 => e.insns[4].branch_target = Some(143),
                1 => e.ctx.frame_locals.get_mut(&255).unwrap().1 = "shortint".into(),
                _ => { e.jumpers.insert(4, vec![17]); }
            }
            assert_eq!(e.frame_relation_guard(0), None);
            assert!(e.found.conds.is_empty() && e.consumed.is_empty());
        }
    }

    #[test]
    fn deep_positive_byte_enters_a_long_arm() {
        let mut code = vec![0x80, 0xbe, 0, 0xff, 0, 0x77, 3, 0xe9, 128, 0];
        code.resize(139, 0x90);
        let sample = |bytes: &[u8]| {
            let mut e = engine(bytes);
            e.ctx.frame_locals.insert(256, ("Count".into(), "byte".into()));
            e
        };
        let mut e = sample(&code);
        assert_eq!(e.attempt_local_if(0), crate::s1b::RowVerdict::Commit(3));
        assert_eq!(e.found.conds[&0], (138, "  if Count > 0 then".into(), 10));
        e = sample(&code);
        e.ctx.frame_locals.get_mut(&256).unwrap().1 = "shortint".into();
        assert_eq!(e.deep_frame_guard(0), None);
        code[6] = 2;
        assert_eq!(sample(&code).deep_frame_guard(0), None);
        code[6] = 3;
        code[8] = 127;
        assert_eq!(sample(&code).deep_frame_guard(0), None);
    }

    #[test]
    fn deep_nonempty_string_skips_a_near_jump() {
        let mut code = vec![0x80, 0xbe, 0, 0xff, 0, 0x75, 3, 0xe9, 128, 0];
        code.resize(139, 0x90);
        let sample = |bytes: &[u8]| {
            let mut e = engine(bytes);
            e.ctx.frame_locals.insert(256, ("Text".into(), "string".into()));
            e
        };
        assert_eq!(engine(&code).deep_frame_guard(0), None);
        let mut e = sample(&code);
        assert_eq!(e.deep_frame_guard(0), Some(3));
        assert_eq!(e.found.conds[&0], (138, "  if Text <> '' then".into(), 10));
        let mut e = sample(&code);
        e.jumpers.insert(7, vec![138]);
        assert_eq!(e.deep_frame_guard(0), None);
        code[8] = 127;
        assert_eq!(sample(&code).deep_frame_guard(0), None);
    }

    #[test]
    fn widened_byte_sum_uses_signed_word_bound() {
        let mut code = [
            0x8a, 0x46, 0xfc, 0x30, 0xe4, 0x8b, 0xd0,
            0x8a, 0x46, 0xfd, 0x30, 0xe4, 0x03, 0xc2, 0x48,
            0x3b, 0x46, 0xfa, 0x7d, 3, 0xfe, 0x46, 0xfc,
        ];
        let sample = |bytes: &[u8]| {
            let mut e = engine(bytes);
            e.ctx.frame_locals.clear();
            for (depth, name, ty) in [(3, "A", "byte"), (4, "B", "byte"), (6, "N", "word")] {
                e.ctx.frame_locals.insert(depth, (name.into(), ty.into()));
            }
            e
        };
        let mut e = sample(&code);
        assert_eq!(e.frame_relation_guard(0), Some(9));
        assert_eq!(e.found.conds[&0], (23, "  if A + B - 1 < Integer(N) then".into(), 20));
        let mut e = sample(&code);
        e.jumpers.insert(7, vec![20]);
        assert_eq!(e.frame_relation_guard(0), None);
        code[18] = 0x73;
        assert_eq!(sample(&code).frame_relation_guard(0), None);
    }

    // Static TPC 7.0 {$G+}: I,J: ShortInt; S: String[10].
    #[test]
    fn signed_global_and_unsigned_local_poll_at_word_width() {
        let code = b"\x8a\x46\xfd\x30\xe4\x8b\xd0\xa0\x00\x02\x98\x3b\xc2\x74\xf1";
        let mut e = engine(code);
        e.ctx.frame_locals.insert(3, ("Saved".into(), "byte".into()));
        e.ctx.variables.insert(512, ("Current".into(), "byte".into()));
        assert_eq!(e.frame_relation_guard(0), None);
        e.ctx.variables.insert(512, ("Current".into(), "shortint".into()));
        assert_eq!(e.frame_relation_guard(0), Some(7));
        assert_eq!(e.found.flats[&0].1, ["  repeat until Current <> Saved;"]);
    }

    #[test]
    fn adjusted_lengths_in_both_orders_share_the_skip() {
        let mut code = [
            0x8a, 0x46, 0xf2, 0x30, 0xe4, 0x40, 0x8b, 0xd0, 0x8a, 0x46, 0xff, 0x98,
            0x3b, 0xc2, 0x7e, 0x13,
            0x8a, 0x46, 0xfe, 0x98, 0x8b, 0xd0, 0x8a, 0x46, 0xf2, 0x30, 0xe4, 0x40,
            0x3b, 0xc2, 0x7d, 3, 0xfe, 0x46, 0xff,
        ];
        let mut e = engine(&code);
        assert_eq!(e.frame_relation_guard(0), Some(16));
        assert_eq!(e.found.conds[&0], (35, "  if (I > Length(S) + 1) and (Length(S) + 1 < J) then".into(), 32));
        assert!(!e.consumed.contains(&16));
        code[7] = 0xc8; // CX cannot supply the DX comparison.
        assert_eq!(engine(&code).frame_relation_guard(0), None);
    }

    #[test]
    fn signed_ordering_casts_both_word_locals() {
        let code = b"\x8b\x46\xfa\x3b\x46\xfc\x7d\x03\xff\x46\xfa";
        let mut e = engine(code);
        e.ctx.frame_locals.insert(6, ("L".into(), "word".into()));
        e.ctx.frame_locals.insert(4, ("R".into(), "word".into()));
        e.insns[2].raw[0] = 0x73;
        assert_eq!(e.frame_relation_guard(0), None);
        e.insns[2].raw[0] = 0x7d;
        assert_eq!(e.frame_relation_guard(0), Some(3));
        assert_eq!(e.found.conds[&0], (11, "  if Integer(L) < Integer(R) then".into(), 8));
    }

    #[test]
    fn absolute_word_difference_keeps_signed_width_and_nested_join() {
        let mut code = [
            0x8b, 0x46, 0xfa, 0x2b, 0x46, 0xfc, 0x99, 0x31, 0xd0, 0x29, 0xd0,
            0x3d, 2, 0, 0x7e, 9,
            0x83, 0x7e, 0xfc, 0, 0x75, 3, 0xff, 0x46, 0xfa,
        ];
        let scan = |bytes: &[u8]| {
            let mut e = engine(bytes);
            e.ctx.frame_locals.clear();
            e.ctx.frame_locals.insert(6, ("L".into(), "word".into()));
            e.ctx.frame_locals.insert(4, ("R".into(), "word".into()));
            e
        };
        let mut e = scan(&code);
        assert!(matches!(e.attempt_local_if(0), crate::s1b::RowVerdict::Commit(7)));
        assert_eq!(e.found.conds[&0], (25, "  if Abs(Integer(L - R)) > 2 then".into(), 16));
        assert!(!e.consumed.contains(&7));
        let mut e = scan(&code);
        e.jumpers.insert(6, vec![19]);
        assert_eq!(e.frame_relation_guard(0), None);
        code[14] = 0x76; // unsigned JBE
        assert_eq!(scan(&code).frame_relation_guard(0), None);
        code[14] = 0x7e;
        code[9] = 0x31; // XOR instead of SUB
        assert_eq!(scan(&code).frame_relation_guard(0), None);
    }

    #[test]
    fn byte_threshold_updates_keep_the_else_guard_and_shared_join() {
        let sample = |bytes: &[u8]| {
            let mut e = engine(bytes);
            e.ctx.frame_locals.insert(259, ("N".into(), "byte".into()));
            e.ctx.frame_locals.insert(260, ("M".into(), "byte".into()));
            e
        };
        let steps = b"\x80\xbe\xfd\xfe\x01\x76\x06\xfe\x8e\xfd\xfe\xeb\x0b\
                      \x80\xbe\xfc\xfe\x01\x76\x04\xfe\x8e\xfc\xfe";
        let mut e = sample(steps);
        assert_eq!(e.attempt_local_if(0), crate::s1b::RowVerdict::Commit(2));
        assert_eq!(e.found.elses[&0], (13, 24, 11));
        assert_eq!(e.found.conds[&0].1, "  if N > 1 then");
        assert!(!e.consumed.contains(&2));
        let mut e = sample(steps);
        e.jumpers.entry(13).or_default().push(99);
        assert!(e.byte_update_else(0, 259, 13).is_none());
        let mut inc = *steps;
        inc[5] = 0x73;
        let e = sample(&inc);
        assert!(e.byte_update_else(0, 259, 13).is_none());
        inc[8] = 0x86;
        let mut e = sample(&inc);
        assert_eq!(e.attempt_local_if(0), crate::s1b::RowVerdict::Commit(2));
        assert_eq!(e.found.conds[&0].1, "  if N < 1 then");
        let mut e = sample(b"\x80\xbe\xfd\xfe\x0c\x76\x0f\x8a\x86\xfd\xfe\x30\xe4\
            \x2d\x0c\x00\x88\x86\xfd\xfe\xeb\x13\x80\xbe\xfd\xfe\x01\x76\x07\
            \xc6\x86\xfd\xfe\x01\xeb\x05\xc6\x86\xfc\xfe\x01");
        assert_eq!(e.attempt_local_if(0), crate::s1b::RowVerdict::Commit(2));
        assert_eq!(e.attempt_local_if(7), crate::s1b::RowVerdict::Commit(9));
        assert_eq!(e.found.elses[&0], (22, 41, 20));
        assert_eq!(e.found.elses[&22], (36, 41, 34));
    }

    #[test]
    fn byte_remap_keeps_the_second_test_inside_else() {
        let mut e = engine(b"\x80\xbe\xfd\xfe\x08\x75\x07\xc6\x86\xfd\xfe\x0a\xeb\x0c\
            \x80\xbe\xfd\xfe\x0a\x75\x05\xc6\x86\xfd\xfe\x08");
        e.ctx.frame_locals.insert(259, ("N".into(), "byte".into()));
        assert_eq!(e.attempt_local_if(0), crate::s1b::RowVerdict::Commit(2));
        assert_eq!(e.found.elses[&0], (14, 26, 12));
        assert_eq!(e.found.conds[&0].1, "  if N = 8 then");
        assert!(!e.consumed.contains(&4));
    }

    #[test]
    fn paired_outer_byte_ranges_require_private_else_and_matching_store() {
        let code = b"\x8b\x7e\x04\x36\x8a\x85\x00\xff\x3c\x61\x72\x15\x3c\x7a\x77\x11\
            \x36\x8a\x85\x00\xff\x30\xe4\x2d\x20\x00\x36\x88\x85\x00\xff\xeb\x1f\
            \x8b\x7e\x04\x36\x8a\x85\x00\xff\x3c\x41\x72\x13\x3c\x5a\x77\x0f\
            \x36\x8a\x85\x00\xff\x30\xe4\x05\x20\x00\x36\x88\x85\x00\xff";
        let sample = |bytes: &[u8]| {
            let mut e = engine(bytes);
            e.ctx.spans.push(0);
            e.ctx.slots.push(ParamSlotMirror {
                offset: 4, size: 2, is_var: false, typename: "Word".into(),
                capacity: None, is_link: true, is_result: false,
            });
            e.ctx.outer_frames.entry(0).or_default().insert(256, ("Key".into(), "byte".into()));
            e
        };
        let mut e = sample(code);
        assert_eq!(e.frame_relation_guard(0), Some(21));
        assert_eq!(e.found.flats[&0].1, [
            "  if Key in [97..122] then Key := Key - 32",
            "  else if Key in [65..90] then Key := Key + 32;",
        ]);
        let mut e = sample(code);
        e.jumpers.get_mut(&33).unwrap().push(80);
        assert_eq!(e.frame_relation_guard(0), None);
        assert!(e.consumed.is_empty());
        let mut different = *code;
        different[62] = 1;
        assert_eq!(sample(&different).frame_relation_guard(0), None);
    }

    #[test]
    fn captured_byte_comparison_and_update_use_the_same_owner() {
        let mut e = engine(b"\x8a\x86\xfd\xfe\x8b\x7e\x04\x36\x3a\x85\xef\xe6\x74\x0c\
            \x8a\x86\xfd\xfe\x8b\x7e\x04\x36\x88\x85\xef\xe6");
        e.ctx.spans.push(0);
        e.ctx.slots.push(ParamSlotMirror {
            offset: 4, size: 2, is_var: false, typename: "Word".into(),
            capacity: None, is_link: true, is_result: false,
        });
        e.ctx.frame_locals.insert(259, ("Current".into(), "byte".into()));
        e.ctx.outer_frames.entry(0).or_default().insert(6417, ("Saved".into(), "byte".into()));
        assert_eq!(e.frame_relation_guard(0), Some(4));
        assert_eq!(e.found.conds[&0].1, "  if Current <> Saved then");
        assert_eq!(e.linked_byte_copy(4), Some(7));
        assert_eq!(e.found.flats[&14].1, ["  Saved := Current;"]);
    }

    #[test]
    fn empty_parent_string_before_local_address() {
        let code = b"\x8b\x7e\x04\x36\x80\xbd\x00\xff\x00\x75\x07\
            \x8d\x7e\xf2\x16\x57\xeb\x02\x90\x90";
        let mut e = counter(code);
        assert_eq!(e.frame_relation_guard(0), None);
        e.ctx.outer_frames.entry(0).or_default().insert(256, ("Name".into(), "string[8]".into()));
        e.ctx.unlifted_sites.insert(3);
        assert_eq!(e.frame_relation_guard(0), None);
        e.ctx.unlifted_sites.remove(&3);
        assert_eq!(e.frame_relation_guard(0), Some(3));
        assert_eq!(e.found.conds[&0].1, "  if Name = '' then");
        assert!(!e.consumed.contains(&3));
    }

    fn counter(code: &[u8]) -> Engine {
        let mut e = engine(code);
        e.ctx.spans.push(0);
        e.ctx.slots.push(ParamSlotMirror {
            offset: 4, size: 2, is_var: false, typename: "Word".into(),
            capacity: None, is_link: true, is_result: false,
        });
        let frame = e.ctx.outer_frames.entry(0).or_default();
        frame.insert(4, ("Limit".into(), "word".into()));
        frame.insert(5, ("Row".into(), "byte".into()));
        e
    }

    #[test]
    fn enabled_byte_changes_share_the_body_and_update_the_compared_locals() {
        let mut code = b"\x8b\x7e\x04\x36\x80\x7d\xfb\x00\x75\x03\xe9\x9d\x00\
            \x8a\x86\x7f\xff\x3a\x06\x00\x02\x75\x0d\
            \x8a\x86\x7e\xff\x3a\x06\x01\x02\x75\x03\xe9\x86\x00".to_vec();
        code.extend([0x90; 120]);
        code.extend(b"\xa0\x00\x02\x88\x86\x7f\xff\xa0\x01\x02\x88\x86\x7e\xff\xc3");
        let sample = || {
            let mut e = counter(&code);
            e.ctx.outer_frames.get_mut(&0).unwrap().insert(5, ("Ready".into(), "boolean".into()));
            e.ctx.frame_locals.insert(129, ("X".into(), "byte".into()));
            e.ctx.frame_locals.insert(130, ("Y".into(), "byte".into()));
            e.ctx.variables.insert(512, ("A".into(), "shortint".into()));
            e.ctx.variables.insert(513, ("B".into(), "shortint".into()));
            e
        };
        let mut e = sample();
        assert_eq!(e.attempt_local_if(0), crate::s1b::RowVerdict::Commit(11));
        assert_eq!(e.found.conds[&0], (170,
            "  if Ready and ((ShortInt(X) <> A) or (ShortInt(Y) <> B)) then".into(), 36));
        assert_eq!(e.found.flats[&156].1, ["  X := Byte(A);"]);
        assert_eq!(e.found.flats[&163].1, ["  Y := Byte(B);"]);
        assert_eq!(e.consumed.len(), 15);
        for kind in ["byte", "shortint", "word"] {
            let mut e = sample();
            e.ctx.outer_frames.get_mut(&0).unwrap().insert(5, ("Ready".into(), kind.into()));
            if kind == "word" {
                assert_eq!(e.frame_relation_guard(0), None);
                assert!(e.consumed.is_empty());
                continue;
            }
            assert_eq!(e.attempt_local_if(0), crate::s1b::RowVerdict::Commit(11));
            assert_eq!(e.found.conds[&0].1,
                "  if (Ready <> 0) and ((ShortInt(X) <> A) or (ShortInt(Y) <> B)) then");
        }
        for case in 0..6 {
            let mut e = sample();
            match case {
                0 => e.insns[3].branch_target = Some(36),
                1 => e.insns[6].branch_target = Some(170),
                2 => e.insns[134].raw[2] ^= 1,
                3 => e.insns[131].raw[1] ^= 1,
                4 => e.ctx.slots.clear(),
                _ => e.jumpers.entry(13).or_default().push(156),
            }
            assert_eq!(e.frame_relation_guard(0), None, "case {case}");
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn captured_steps_keep_remaining_statements_under_the_guard() {
        let mut e = counter(b"\x8b\x7e\x04\x36\x8b\x45\xfc\x2d\x10\x00\x8b\xd0\
            \x36\x8a\x45\xfb\x30\xe4\x3b\xc2\x7d\x07\x36\xfe\x45\xfb\xfe\x46\xff");
        assert_eq!(e.frame_relation_guard(0), Some(9));
        assert_eq!(e.found.conds[&0], (29, "  if Row < Integer(Limit) - 16 then".into(), 22));
        assert_eq!(e.found.flats[&22].1, ["  Inc(Row);"]);
        assert!(!e.consumed.contains(&9));

        let mut e = counter(b"\x8b\x7e\x04\x36\x80\x7d\xfb\x01\x76\x04\x36\xfe\x4d\xfb");
        assert_eq!(e.frame_relation_guard(0), Some(4));
        assert_eq!(e.found.conds[&0].1, "  if Row > 1 then");
        assert_eq!(e.found.flats[&10].1, ["  Dec(Row);"]);
    }

    #[test]
    fn captured_step_requires_same_counter_and_private_entry() {
        for case in 0..4 {
            let mut e = counter(b"\x8b\x7e\x04\x36\x80\x7d\xfb\x01\x76\x04\x36\xfe\x4d\xfb");
            match case {
                0 => e.insns[3].raw[3] = 0xfa,
                1 => e.insns[3].raw[2] = 0x45,
                2 => { e.jumpers.insert(10, vec![30]); }
                _ => e.ctx.slots.clear(),
            }
            assert_eq!(e.frame_relation_guard(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn signed_bounds_select_byte_assignments_with_a_shared_join() {
        let mut e = engine(b"\x8b\x86\x60\xff\x2d\x20\x00\x8b\xd0\x8a\x86\x5c\xff\x30\xe4\
            \x3b\xc2\x7d\x0f\x8a\x86\x5c\xff\x30\xe4\x05\x10\x00\x88\x86\x5c\xff\xeb\x36\
            \x8b\x86\x60\xff\x2d\x10\x00\x8b\xd0\x8a\x86\x5c\xff\x30\xe4\x3b\xc2\x7d\x0d\
            \x8b\x86\x60\xff\x2d\x10\x00\x88\x86\x5c\xff\xeb\x16\
            \x83\xbe\x60\xff\x11\x7d\x0a\x8a\x86\x60\xff\x88\x86\x5b\xff\xeb\x05\
            \xc6\x86\x5b\xff\x11\x90");
        e.ctx.frame_locals.insert(160, ("Limit".into(), "word".into()));
        e.ctx.frame_locals.insert(164, ("Row".into(), "byte".into()));
        e.ctx.frame_locals.insert(165, ("Col".into(), "byte".into()));
        assert_eq!(e.frame_relation_guard(0), Some(11));
        assert_eq!(e.frame_relation_guard(12), Some(22));
        assert_eq!(e.deep_frame_guard(23), Some(27));
        assert_eq!(e.found.elses[&0], (34, 88, 32));
        assert_eq!(e.found.elses[&34], (66, 88, 64));
        assert_eq!(e.found.elses[&66], (83, 88, 81));
        assert_eq!(e.found.conds[&34].1, "  if Row < Integer(Limit) - 16 then");
        assert_eq!(e.found.flats[&19].1, ["  Row := Row + 16;"]);
        assert_eq!(e.found.flats[&53].1, ["  Row := Limit - 16;"]);
        assert_eq!(e.found.flats[&73].1, ["  Col := Byte(Limit);"]);
    }

    #[test]
    fn signed_selection_requires_private_typed_low_byte_copy() {
        let sample = || {
            let mut e = engine(b"\x83\xbe\x60\xff\x11\x7c\x12\x8b\x86\x60\xff\x2d\x10\x00\
                \x88\x86\x5c\xff\xc6\x86\x5b\xff\x11\xeb\x08\x8a\x86\x60\xff\x88\x86\x5b\xff\x90");
            e.ctx.frame_locals.insert(160, ("Limit".into(), "word".into()));
            e.ctx.frame_locals.insert(164, ("Row".into(), "byte".into()));
            e.ctx.frame_locals.insert(165, ("Col".into(), "byte".into()));
            e
        };
        let mut e = sample();
        assert_eq!(e.deep_frame_guard(0), Some(5));
        assert_eq!(e.found.conds[&0].1, "  if Integer(Limit) >= 17 then");
        assert_eq!(e.found.elses[&0], (25, 33, 23));
        assert_eq!(e.found.flats[&25].1, ["  Col := Byte(Limit);"]);
        for mutation in 0..3 {
            let mut e = sample();
            match mutation {
                0 => { e.jumpers.insert(29, vec![33]); }
                1 => e.insns[7].reloc = true,
                _ => { e.ctx.frame_locals.shift_remove(&165); }
            }
            assert_eq!(e.deep_frame_guard(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn byte_limit_guards_integer_copy_to_var_parameter() {
        let sample = || {
            let mut e = engine(b"\x8a\x46\x04\x30\xe4\x3b\x46\xfa\x7c\x09\
                \x8a\x46\xfa\xc4\x7e\x06\x26\x88\x05");
            e.ctx.frame_locals.insert(6, ("Value".into(), "integer".into()));
            for (offset, size, is_var) in [(6, 4, true), (4, 2, false)] {
                e.ctx.slots.push(ParamSlotMirror {
                    offset, size, is_var, typename: "Byte".into(),
                    capacity: None, is_link: false, is_result: false,
                });
            }
            e
        };
        let mut e = sample();
        assert_eq!(e.frame_relation_guard(0), Some(7));
        assert_eq!(e.found.conds[&0], (19, "  if A1 >= Value then".into(), 10));
        assert_eq!(e.found.flats[&10].1, ["  A0 := Value;"]);
        for case in 0..5 {
            let mut e = sample();
            match case {
                0 => e.ctx.slots[0].is_var = false,
                1 => e.ctx.slots[1].typename = "ShortInt".into(),
                2 => e.insns[4].raw[2] = 0xfb,
                3 => e.insns[3].branch_target = Some(16),
                _ => { e.jumpers.insert(10, vec![19]); }
            }
            assert_eq!(e.frame_relation_guard(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn local_signed_bound_leaves_the_step_to_the_body() {
        let mut e = engine(b"\x8b\x46\xfc\x2d\x10\x00\x8b\xd0\x8a\x46\xfb\x30\xe4\
            \x3b\xc2\x7d\x03\xfe\x46\xfb");
        e.ctx.frame_locals.insert(4, ("Limit".into(), "word".into()));
        e.ctx.frame_locals.insert(5, ("Row".into(), "byte".into()));
        assert_eq!(e.frame_relation_guard(0), Some(7));
        assert_eq!(e.found.conds[&0], (20, "  if Row < Integer(Limit) - 16 then".into(), 17));
        assert!(!e.consumed.contains(&7));
    }

    #[test]
    fn outer_shortint_requires_visible_owner() {
        let mut e = engine(&[0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xff, 0x3a, 0x46, 0xfe, 0x7f, 3, 0xfe, 0x46, 0xff]);
        e.ctx.spans.push(0);
        e.ctx.slots.push(ParamSlotMirror {
            offset: 4, size: 2, is_var: false, typename: "Word".into(),
            capacity: None, is_link: true, is_result: false,
        });
        assert_eq!(e.frame_relation_guard(0), None);
        e.ctx.outer_frames.entry(0).or_default().insert(1, ("A".into(), "shortint".into()));
        assert_eq!(e.frame_relation_guard(0), Some(4));
        assert_eq!(e.found.conds[&0].1, "  if A <= J then");
    }
}

impl Engine {
    pub(crate) fn frame_wait_exit(&self, pos: i64) -> Option<(usize, String, i64)> {
        let start = pos as usize;
        if self.insns.get(start)?.raw.first() != Some(&0x8a) {
            return None;
        }
        let mut scan = Scan { engine: self, at: start, link: false };
        let (text, exit) = scan.byte_relation(true)?;
        Some((scan.at - start, text, exit))
    }

    // TPC reads just AL for Byte(W), but subtracts in AX before
    // truncating W - K to a byte destination.
    fn narrow_frame_word(&self, pos: i64) -> Option<(i64, String)> {
        let mut scan = Scan { engine: self, at: pos as usize, link: false };
        let load = self.insns.get(scan.at)?.raw.as_slice();
        let &[op @ (0x8a | 0x8b), 0x46 | 0x86, ..] = load else { return None };
        let (src, kind) = scan.cell(op)?;
        let expr = if op == 0x8a {
            format!("Byte({src})")
        } else {
            let &[0x2d, lo, hi] = self.insns.get(scan.at)?.raw.as_slice() else { return None };
            let delta = i16::from_le_bytes([lo, hi]);
            if delta < 3 { return None; }
            scan.at += 1;
            format!("{src} - {delta}")
        };
        let (dst, ty) = scan.cell(0x88)?;
        if scan.link || kind != "word" || ty != "byte" { return None; }
        Some((scan.at as i64, format!("  {dst} := {expr};")))
    }

    // A short jump after the assignment skips the alternative, which
    // may itself be a selection ending at the same join.
    fn frame_byte_selection(&mut self, pos: i64, body: i64, text: &str) -> Option<i64> {
        let jump = self.insns.get(body as usize - 1)?;
        let target = jump.branch_target?;
        let first = &self.insns[pos as usize];
        let got = ("frame".into(), 0, 0, false, 1, jump.mnemonic.clone(), target,
                   jump.end() - first.addr);
        let (next, line) = self.narrow_frame_word(body).or_else(|| self.byte_adjust(body))?;
        // A second constant store can precede the low-byte alternative.
        // Leave that independent store to the ordinary assignment row.
        let alternative = if jump.raw.first() == Some(&0x7c) {
            let (d, _, width) = crate::s1a::frame_byte_const(self.insns.get(next as usize)?)?;
            if (width == 4) != (d <= 128) || self.ctx.frame_locals.get(&d)?.1 != "byte" {
                return None;
            }
            let other = *self.by_addr.get(&target)?;
            let (end, copy) = self.narrow_frame_word(other)?;
            self.straight_group(other, (end - other) as usize)?;
            if self.insns[end as usize - 1].end() != self.insns.get(next as usize + 1)?.branch_target?
                || copy.len() > crate::s1b::STATEMENT_CAP
            {
                return None;
            }
            Some((other, end, copy))
        } else { None };
        let stop = next + i64::from(alternative.is_some());
        let tail = self.insns.get(stop as usize)?;
        if !matches!(tail.raw.as_slice(), [0xeb, 1..=127]) || tail.end() != target
            || self.jumpers.get(&target)?.as_slice() != [jump.addr]
            || line.len() > crate::s1b::STATEMENT_CAP
        {
            return None;
        }
        self.straight_group(pos, (stop + 1 - pos) as usize)?;
        self.commit_cond_else(pos, &got, text)?;
        self.commit_flat(body, next, line);
        if let Some((other, end, copy)) = alternative {
            self.commit_flat(other, end, copy);
        }
        Some(next)
    }

    // TPC compares a widened Byte with an Integer, then reloads just
    // the low byte of that same local for the var Byte assignment.
    fn bounded_var_copy(&mut self, pos: i64) -> Option<i64> {
        let start = pos as usize;
        let [load, extend, cmp, skip, reload, les, store] = self.insns.get(start..start + 7)? else {
            return None;
        };
        let &[0x8a, 0x46, limit @ 1..=127] = load.raw.as_slice() else { return None };
        let &[0xc4, 0x7e, dest @ 1..=127] = les.raw.as_slice() else { return None };
        if extend.raw != [0x30, 0xe4] || !matches!(skip.raw.as_slice(), [0x7c, _])
            || skip.branch_target? != store.end() || store.raw != [0x26, 0x88, 0x05]
            || reload.raw.first() != Some(&0x8a) || reload.raw.get(1..) != cmp.raw.get(1..)
        {
            return None;
        }
        let (bound, slot) = crate::s1b_help::value_param(&self.ctx, limit.into())?;
        if slot.size != 2 || slot.typename != "Byte" { return None; }
        let index = self.ctx.slots.iter().position(|s| {
            s.offset == i64::from(dest) && s.is_var && !s.is_result && !s.is_link
                && s.size == 4 && s.typename == "Byte"
        })?;
        let dst = crate::s1b_help::param_slot_name(index as i64);
        let mut scan = Scan { engine: self, at: start + 2, link: false };
        let (src, kind) = scan.cell(0x3b)?;
        let line = format!("  {dst} := {src};");
        if kind != "integer" || line.len() > crate::s1b::STATEMENT_CAP { return None; }
        let stop = self.straight_group(pos, 7)?;
        let got = ("frame".into(), 0, 0, false, 1, skip.mnemonic.clone(),
            store.end(), skip.end() - load.addr);
        let body = self.commit_cond(Some(got), pos, Some(&format!("{bound} >= {src}")))?;
        self.commit_flat(body, stop, line);
        Some(stop)
    }

    // TPC reuses the link loaded for the bound to store the original
    // byte. The sign extension belongs only to the comparison.
    fn bounded_outer_copy(&mut self, pos: i64) -> Option<i64> {
        let start = pos as usize;
        let code = self.insns.get(start..start + 7)?;
        if !matches!(code[0].raw.as_slice(), [0x8a, 0x46 | 0x86, ..])
            || code[1].raw != [0x98] || code[2].raw != [0x8b, 0x7e, 4]
            || !matches!(code[4].raw.as_slice(), [0x7f, 1..=127])
            || code[5].raw != code[0].raw || !code[6].raw.starts_with(&[0x36, 0x88])
        {
            return None;
        }
        let mut scan = Scan { engine: self, at: start, link: false };
        let (src, kind) = scan.cell(0x8a)?;
        scan.at += 1;
        let (bound, width) = scan.cell(0x3b)?;
        scan.at += 2;
        let (dst, dest_kind) = scan.cell(0x88)?;
        let line = format!("  {dst} := {src};");
        if kind != "byte" || width != "word" || dest_kind != "byte"
            || line.len() > crate::s1b::STATEMENT_CAP
        {
            return None;
        }
        let stop = self.straight_group(pos, 7)?;
        let jump = &code[4];
        let got = ("frame".into(), 0, 0, false, 1, jump.mnemonic.clone(),
            jump.branch_target?, jump.end() - code[0].addr);
        let text = format!("ShortInt({src}) <= Integer({bound})");
        let body = self.commit_cond(Some(got), pos, Some(&text))?;
        self.commit_flat(body, stop, line);
        Some(stop)
    }

    // TPC 7.0 G+ keeps DI live across the conditional branch. Lift a
    // captured counter's step with its guard so no orphaned SS:[DI]
    // update remains. A local step is independent and uses the usual row.
    fn bounded_byte_step(&mut self, pos: i64) -> Option<i64> {
        let start = pos as usize;
        let mut scan = Scan { engine: self, at: start, link: false };
        let linked = self.insns[start].raw == [0x8b, 0x7e, 4];
        let first = &self.insns.get(start + usize::from(linked))?.raw;
        let (name, test, outer, jump_op) = if let [0x36, 0x80, operand @ .., limit] = first.as_slice() {
            if !linked || !self.has_link() { return None; }
            let (7, ImulSource::Outer(d)) = index_operand(Some(0x36), operand)? else { return None };
            let (name, kind) = self.outer_local(d)?;
            if kind != "byte" { return None; }
            scan.at += 2;
            (name, format!("> {limit}"), Some(d), 0x76)
        } else {
            let (bound, ty) = scan.cell(0x8b)?;
            let &[0x2d, lo, hi] = self.insns.get(scan.at)?.raw.as_slice() else { return None };
            let delta = i16::from_le_bytes([lo, hi]);
            scan.at += 1;
            if ty != "word" || delta < 2 || !scan.eat(&[0x8b, 0xd0]) { return None; }
            let load = &self.insns.get(scan.at)?.raw;
            let outer = match (linked, load.as_slice()) {
                (true, [0x36, 0x8a, operand @ ..]) => {
                    let (0, ImulSource::Outer(d)) = index_operand(Some(0x36), operand)? else { return None };
                    Some(d)
                }
                (false, [0x8a, 0x46 | 0x86, ..]) => None,
                _ => return None,
            };
            let (name, kind) = scan.cell(0x8a)?;
            if kind != "byte" || !scan.eat(&[0x30, 0xe4]) || !scan.eat(&[0x3b, 0xc2]) {
                return None;
            }
            (name, format!("< Integer({bound}) - {delta}"), outer, 0x7d)
        };
        let jump = self.insns.get(scan.at)?;
        if !matches!(jump.raw.as_slice(), &[op, 1..=127] if op == jump_op) { return None; }
        let count = scan.at + 1 - start;
        let step = if let Some(counter) = outer {
            let [0x36, 0xfe, operand @ ..] = self.insns.get(scan.at + 1)?.raw.as_slice() else { return None };
            let (reg, ImulSource::Outer(d)) = index_operand(Some(0x36), operand)? else { return None };
            if d != counter { return None; }
            let action = match (jump_op, reg) {
                (0x76, 1) => "Dec",
                (0x7d, 0) => "Inc",
                _ => return None,
            };
            let line = format!("  {action}({name});");
            if line.len() > crate::s1b::STATEMENT_CAP { return None; }
            Some(line)
        } else { None };
        let stop = self.straight_group(pos, count + usize::from(linked))?;
        let length = jump.end() - self.insns[start].addr;
        let got = ("frame".into(), 0, 0, false, 1, jump.mnemonic.clone(), jump.branch_target?, length);
        if !linked {
            if let Some(next) = self.frame_byte_selection(pos, stop, &format!("{name} {test}")) {
                return Some(next);
            }
        }
        let body = self.commit_cond(Some(got), pos, Some(&format!("{name} {test}")))?;
        if let Some(line) = step { self.commit_flat(body, stop, line); }
        Some(stop)
    }

    // A threshold selects a counter update or a fallback. Only own the
    // test and the short skip: the fallback may itself test another bound.
    pub(super) fn byte_update_else(&self, pos: i64, depth: i64, target: i64) -> Option<()> {
        let other = *self.by_addr.get(&target)?;
        if other <= pos + 3 { return None; }
        let code = self.insns.get(pos as usize..other as usize)?;
        let (skip, body) = code[2..].split_last()?;
        if !matches!(skip.raw.as_slice(), [0xeb, 1..=127]) || skip.end() != target
            || self.jumpers.get(&target)?.as_slice() != [code[1].addr]
            || self.straight_group(pos, code.len())? != other
        {
            return None;
        }
        let cell = |i: &crate::s6::MInsn, op, reg| {
            let (&opcode, operand) = i.raw.split_first()?;
            let (field, ImulSource::Frame(d)) = index_operand(None, operand)? else { return None };
            (opcode == op && field == reg && d == -depth).then_some(())
        };
        match body {
            [step] if step.raw.first() == Some(&0xfe) =>
                cell(step, 0xfe, u8::from(code[1].raw[0] == 0x76)),
            [store] => {
                let (d, _, width) = crate::s1a::frame_byte_const(store)?;
                (d == depth && (width == 4) == (depth <= 128)).then_some(())
            }
            [load, _, _, store] => {
                cell(load, 0x8a, 0)?;
                cell(store, 0x88, 0)?;
                (self.byte_adjust(pos + 2)?.0 == other - 1).then_some(())
            }
            _ => None,
        }
    }

    // Two adjacent equality tests with distinct byte replacements. The
    // unconditional skip prevents the second test seeing the first store.
    pub(super) fn byte_remap_arms(&self, pos: i64, depth: i64, target: i64) -> Option<()> {
        let code = self.insns.get(pos as usize..pos as usize + 7)?;
        let (a, _, width) = crate::s1a::frame_byte_const(&code[2])?;
        let (b, _, other) = crate::s1a::frame_byte_const(&code[6])?;
        let second = crate::s1a::local_cmp_cond(&self.insns, pos + 4)?;
        (a == depth && b == depth && width == other && (width == 4) == (depth <= 128)
            && second.1 == depth && second.4 == 0 && second.5 == "jne"
            && code[4].addr == target && code[4].raw.len() == width as usize
            && code[3].raw.first() == Some(&0xeb) && code[3].branch_target? == second.6
            && second.6 == code[6].end()).then_some(())
    }

    pub(super) fn linked_byte_copy(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || !self.has_link() { return None; }
        let mut scan = Scan { engine: self, at: pos as usize, link: false };
        let (src, kind) = scan.cell(0x8a)?;
        let from_parent = scan.link;
        if !matches!(kind.as_str(), "byte" | "shortint") { return None; }
        let (dst, target_kind) = scan.cell(0x88)?;
        if !scan.link || kind != target_kind || scan.at != pos as usize + 3
            || from_parent == self.insns[scan.at - 1].raw.starts_with(&[0x36])
        {
            return None;
        }
        let stop = self.straight_group(pos, 3)?;
        self.commit_line(pos, stop, format!("  {dst} := {src};"))
    }

    fn paired_range_updates(&mut self, pos: i64) -> Option<i64> {
        let start = pos as usize;
        let code = self.insns.get(start..start + 21)?;
        let join = code[20].end();
        if !matches!(code[10].raw.as_slice(), [0xeb, _]) || code[10].branch_target? != join
            || self.jumpers.get(&code[11].addr)?.as_slice() != [code[3].addr, code[5].addr]
        {
            return None;
        }
        let arm = |at, skip| Scan { engine: self, at, link: false }.range_update(skip);
        let first = format!("  {}", arm(start, code[11].addr)?);
        let second = format!("  else {};", arm(start + 11, join)?);
        if first.len().max(second.len()) > crate::s1b::STATEMENT_CAP {
            return None;
        }
        let mid = self.straight_group(pos, 11)?;
        let stop = self.straight_group(mid, 10)?;
        self.found.flats.insert(code[0].addr, (join, vec![first, second]));
        self.consumed.extend(pos..stop);
        Some(stop)
    }

    // The empty-string branch skips the entire literal comparison,
    // including its conditional jump, and enters the same then arm.
    pub(super) fn empty_or_literal_guard(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || self.insns.get(pos as usize)?.raw.first() != Some(&0x80) {
            return None;
        }
        let (_, depth, 0, _, 0, branch, body, width) = crate::s1a::local_cmp_cond(&self.insns, pos)?
            else { return None };
        if branch != "je" || (depth <= 128) != (width == 6) { return None; }
        let (_, name) = self.frame_string(depth)?;
        let (other, literal, join, bytes, "=") =
            crate::s1a::str_eq_cmp(&self.insns, pos + 2, &self.helper_names, true, None)?
            else { return None };
        let stop = self.take_rtl(pos, width + bytes)?;
        let header = &self.insns[pos as usize..stop as usize];
        let last = header.last()?;
        if other != depth || last.end() != body || !matches!(last.raw.as_slice(), [0x75, 1..=127])
            || last.reloc || (depth <= 128) != (header[2].raw.len() == 3)
            || header.iter().any(|i| self.ctx.unlifted_sites.contains(&i.addr))
            || header[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        let value = self.ctx.record_text.get(&literal)?;
        if value.is_empty() { return None; }
        let value = crate::s1b_help::pas_string_literal(value);
        let text = format!("(Length({name}) = 0) or ({name} = {value})");
        let got = ("frame".into(), depth, 0, false, 0, last.mnemonic.clone(), join, width + bytes);
        let stop = self.commit_cond_scoped(Some(got), pos, Some(&text), true, false)?;
        self.note_literal(literal);
        Some(stop)
    }

    // TPC uses a signed byte immediate even with a full BP displacement.
    // In a disjunction the first two branches enter the body directly.
    pub(crate) fn deep_frame_guard(&mut self, pos: i64) -> Option<i64> {
        let tail = self.insns.get(pos as usize..)?;
        let &[op @ (0x80 | 0x83), 0xbe, lo, hi, imm] = tail.first()?.raw.as_slice()
            else { return None };
        let depth = -i64::from(i16::from_le_bytes([lo, hi]));
        if !self.ctx.g_plus || depth <= 128 {
            return None;
        }
        if op == 0x83 && matches!(tail.get(1)?.raw.as_slice(), [0x7c | 0x7d, 1..=127]) {
            let (name, kind) = self.ctx.frame_locals.get(&depth)?;
            if kind == "word" {
                let rel = if tail[1].raw[0] == 0x7c { ">=" } else { "<" };
                let text = format!("Integer({name}) {rel} {}", imm as i8);
                return self.frame_byte_selection(pos, pos + 2, &text);
            }
        }
        let skip = tail.get(1)?;
        let (count, text, past) = if op == 0x83 && imm < 128
            && matches!(skip.raw.as_slice(), [0x72 | 0x73 | 0x76 | 0x77, 1..=127])
        {
            // An unsigned threshold can guard the last statements of
            // a counted loop. The skip joins the loop's closing test.
            let (name, kind) = self.ctx.frame_locals.get(&depth)?;
            let target = skip.branch_target?;
            if kind != "word" || !self.found.fors.values().any(|row| {
                row.0 <= tail[0].addr && row.1 == target
            }) {
                return None;
            }
            let (rel, _) = crate::s1b_help::jcc_skip(skip.id, &skip.raw)?;
            (2, format!("{name} {rel} {imm}"), false)
        } else if op == 0x80 {
            if imm != 0 || !matches!(skip.raw.as_slice(), [0x75 | 0x77, 1..=127]) {
                return None;
            }
            // TPC 7.0 inverts the short branch for a long then body.
            // JA enters it for a positive Byte; JNE for a nonempty string.
            let long = tail.get(2).is_some_and(|jump| {
                matches!(jump.raw.as_slice(), [0xe9, _, _])
                    && skip.branch_target == Some(jump.end())
                    && jump.branch_target.is_some_and(|join| join - jump.end() > 127)
            });
            if skip.raw[0] == 0x77 {
                let (name, kind) = self.ctx.frame_locals.get(&depth)?;
                if !long || kind != "byte" { return None; }
                (3, format!("{name} > 0"), false)
            } else {
                let (_, name) = self.frame_string(depth)?;
                if long {
                    (3, format!("{name} <> ''"), false)
                } else {
                    (2, format!("Length({name}) = 0"), false)
                }
            }
        } else if imm == 0 && matches!(tail.get(1)?.raw.as_slice(), [0x7e, 1..=122]) {
            // JLE skips the positive arm. A bare Word comparison emits JBE.
            let (name, kind) = self.ctx.frame_locals.get(&depth)?;
            if kind != "word" {
                return None;
            }
            (2, format!("Integer({name}) > 0"), false)
        } else {
            let [first, a, lower, b, upper, skip] = tail.get(..6)? else { return None };
            let &[0x83, 0xbe, lo, hi, min] = lower.raw.as_slice() else { return None };
            let other = -i64::from(i16::from_le_bytes([lo, hi]));
            if other <= 128 || upper.raw.get(..4)? != &lower.raw[..4]
                || a.branch_target? != skip.end() || b.branch_target? != skip.end()
            {
                return None;
            }
            let (flag, kind) = self.ctx.frame_locals.get(&depth)?;
            let (value, ty) = self.ctx.frame_locals.get(&other)?;
            if kind != "word" || ty != "word" {
                return None;
            }
            let (min, max) = (min as i8, *upper.raw.get(4)? as i8);
            match (a.raw.as_slice(), b.raw.as_slice(), skip.raw.as_slice()) {
                ([0x75, _], [0x7c, _], [0x7e, 1..=127]) if imm == 0 && min < max => {
                    (6, format!("({flag} <> 0) or (Integer({value}) < {min}) or (Integer({value}) > {max})"), false)
                }
                ([0x74, _], [0x74, _], [0x75, 1..=127]) if first.raw[..4] == lower.raw[..4] => {
                    (6, format!("(Integer({value}) = {}) or (Integer({value}) = {min}) or (Integer({value}) = {max})", imm as i8), true)
                }
                _ => return None,
            }
        };
        let header = tail.get(..count)?;
        if header.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || header[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        let last = header.last()?;
        let got = ("frame".into(), depth, 0, false, 1, last.mnemonic.clone(),
                   last.branch_target?, last.end() - header[0].addr);
        // The equality chain can end its then arm with a jump over
        // an else arm. Preserve an explicit Exit to the epilogue.
        if past && self.by_addr.get(&got.6)
            .and_then(|&idx| self.insns.get((idx - 1) as usize))
            .is_some_and(|jump| jump.branch_target != Some(self.ctx.body_end)
                && !self.label_addrs.contains(&jump.addr)
                && !self.ctx.unlifted_sites.contains(&jump.addr))
        {
            if let Some(stop) = self.commit_cond_else(pos, &got, &text) {
                return Some(stop);
            }
        }
        self.commit_cond_scoped(Some(got), pos, Some(&text), true, past)
    }

    // The local address at the start of the arm overwrites DI, so the
    // captured string comparison owns the link load independently.
    fn empty_parent_string_guard(&mut self, pos: i64) -> Option<i64> {
        let [link, cmp, skip] = self.insns.get(pos as usize..pos as usize + 3)? else { return None };
        let [0x36, 0x80, operand @ .., 0] = cmp.raw.as_slice() else { return None };
        let (7, ImulSource::Outer(d)) = index_operand(Some(0x36), operand)? else { return None };
        if !self.has_link() || !matches!(skip.raw.as_slice(), [0x75, 1..=127])
            || self.straight_group(pos, 3)? != pos + 3
        {
            return None;
        }
        crate::m1::lea_str_arm(&self.insns, pos + 3)?;
        let (name, _) = self.outer_string_slot(d)?;
        let got = ("frame".into(), 0, 0, false, 1, skip.mnemonic.clone(),
            skip.branch_target?, skip.end() - link.addr);
        self.commit_cond_scoped(Some(got), pos, Some(&format!("{name} = ''")), true, false)
    }

    pub(super) fn frame_relation_guard(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || !matches!(self.insns.get(pos as usize)?.raw.first(), Some(0x8a | 0x8b)) {
            return None;
        }
        let start = pos as usize;
        if self.insns[start].raw.starts_with(&[0x8a, 0x86]) {
            if let Some(stop) = self.byte_pair_guard(pos, true) {
                return Some(stop);
            }
        }
        if let Some(stop) = self.bounded_outer_copy(pos).or_else(|| self.bounded_var_copy(pos)) {
            return Some(stop);
        }
        if self.insns[start].raw.first() == Some(&0x8b) {
            if let Some(stop) = self.bounded_byte_step(pos) {
                return Some(stop);
            }
        }
        if self.insns[start].raw == [0x8b, 0x7e, 4] {
            if let Some(stop) = self.empty_parent_string_guard(pos)
                .or_else(|| self.byte_change_guard(pos)).or_else(|| self.paired_range_updates(pos))
            {
                return Some(stop);
            }
        }
        let mut scan = Scan { engine: self, at: start, link: false };
        let (mut text, target) = scan.byte_sum_bound().or_else(|| {
            scan.at = start;
            scan.relation()
        })?;
        if target == self.insns[start].addr {
            let stop = self.straight_group(pos, scan.at - start)?;
            let line = format!("  repeat until {text};");
            if line.len() > crate::s1b::STATEMENT_CAP { return None; }
            self.commit_flat(pos, stop, line);
            return Some(stop);
        }
        // A second test belongs to the conjunction only on a common
        // false continuation. Leave an independently entered test alone.
        let mut next = Scan { engine: self, at: scan.at, link: false };
        if let Some((other, join)) = next.relation() {
            if join == target && !self.jumpers.contains_key(&self.insns[scan.at].addr) {
                text = format!("({text}) and ({other})");
                scan.at = next.at;
            }
        }
        let header = &self.insns[start..scan.at];
        if header.iter().any(|i| i.reloc) || header[1..].iter().any(|i| self.jumpers.contains_key(&i.addr)) {
            return None;
        }
        let last = header.last()?;
        let length = last.end() - header[0].addr;
        let got = ("frame".into(), 0, 0, false, 1, last.mnemonic.clone(), target, length);
        let try_else = scan.link && header[0].raw == [0x8b, 0x7e, 4] && header.len() == 8
            && header[5].raw == [0x98] && last.raw.first() == Some(&0x75);
        // A local byte comparison leaves the parent BP in DI. The call
        // may reuse it after pushing a literal and the widened local.
        if let [load, link, cmp, skip] = header {
            if load.raw.first() == Some(&0x8a) && link.raw == [0x8b, 0x7e, 4]
                && cmp.raw.starts_with(&[0x36, 0x3a])
                && matches!(skip.raw.as_slice(), [0x74 | 0x75, 1..=127])
                && self.insns.get(scan.at).and_then(crate::s1b_help::push_immediate).is_some()
                && self.insns.get(scan.at + 1).is_some_and(|i| i.raw == load.raw)
                && self.insns.get(scan.at + 2).is_some_and(|i| i.raw == [0x30, 0xe4])
            {
                let (first, body) = (load.addr, skip.end());
                let line = format!("  if {text} then");
                if line.len() > crate::s1b::STATEMENT_CAP || !self.by_addr.contains_key(&target)
                    || self.cond_crossed(first, target) || self.straight_group(pos, 5)? != pos + 5
                    || self.insns[start..=scan.at].windows(2).any(|p| {
                        p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr)
                    })
                {
                    return None;
                }
                if let Some(stop) = self.linked_string_body(pos + 4, Some(target)) {
                    self.found.conds.insert(first, (target, line, body));
                    self.consumed.extend(pos..pos + 4);
                    return Some(stop);
                }
            }
        }
        if try_else {
            if let Some(stop) = self.commit_cond_else(pos, &got, &text) {
                return Some(stop);
            }
        }
        self.commit_cond(Some(got), pos, Some(&text))
    }
}
