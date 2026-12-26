//! Signed frame comparisons in G+ code. TPC evaluates a pair of
//! computed operands right to left, saving the first result in DX.

use crate::s1b::Engine;
use crate::s1b_help::{jcc_rel, rel_not};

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

    fn relation(&mut self) -> Option<(String, i64)> {
        let start = self.at;
        if matches!(self.engine.insns.get(self.at)?.raw.as_slice(), [0x8b, 0x46 | 0x86, ..]) {
            return self.absolute_difference();
        }
        let first = self.cell(0x8a)?;
        let (left, right) = if matches!(self.engine.insns.get(self.at)?.raw.first(), Some(0x98 | 0x30)) {
            let signed = first.1 == "shortint";
            let right = self.widened(first)?;
            if !self.eat(&[0x8b, 0xd0]) {
                return None;
            }
            let second = self.cell(0x8a)?;
            if signed == (second.1 == "shortint") {
                return None;
            }
            let left = self.widened(second)?;
            if !self.eat(&[0x3b, 0xc2]) {
                return None;
            }
            (left, right)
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
        let op = rel_not(jcc_rel(&jump.mnemonic)?)?;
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

    pub(super) fn frame_relation_guard(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || !matches!(self.insns.get(pos as usize)?.raw.first(), Some(0x8a | 0x8b)) {
            return None;
        }
        let start = pos as usize;
        let mut scan = Scan { engine: self, at: start, link: false };
        let (mut text, target) = scan.relation()?;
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
        self.commit_cond(Some(got), pos, Some(&text))
    }
}
