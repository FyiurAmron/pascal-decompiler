//! Packed cell guards. In paired Word tests, after each first
//! comparison DI still points at the scalar's frame. The OR join needs
//! a fresh link walk, since either comparison can reach it.

use super::{Engine, Test};
use crate::index_expr::{parse, Expr, LiveDi, Source, Widen};
use crate::nested::row::links;
use crate::s6::MInsn;

fn index(code: &[MInsn], live: LiveDi) -> Option<(Expr, usize)> {
    let parsed = parse(code, live)?;
    let Expr::Scale(inner, stride) = &parsed.expr else { return None };
    if parsed.reg != 0 || parsed.live != live || parsed.uses_dx || parsed.uses_si
        || !matches!(**inner, Expr::Leaf(Source::Frame(d), Widen::Signed) if d < 0)
        || *stride < 2 || (*stride as u64).is_power_of_two()
    {
        return None;
    }
    Some((parsed.expr, parsed.end))
}

fn word(ins: &MInsn, op: u8) -> Option<i64> {
    let [0x36, opcode, operand @ ..] = ins.raw.as_slice() else { return None };
    if *opcode != op || operand.first()? & 0x38 != 0 { return None }
    let disp = crate::far_record::disp(operand)?;
    (disp <= -2).then_some(disp)
}

impl Engine {
    // The byte comparison uses the same address as a literal store.
    // Require a separately established Byte field in the linked frame.
    pub(super) fn cell_byte_test(&self, pos: i64) -> Option<Test> {
        let start = self.insns.get(pos as usize)?;
        if self.ctx.unit_arrays.is_empty() || start.raw.first() != Some(&0x8a) { return None }
        let (branch, left, key) = self.cell_destination(pos, 1)?;
        // A low-byte view of a Word would need a cast.
        if !left.starts_with(&key.1) { return None }
        let [0x36, 0x80, 0x7d | 0xbd, .., value] = self.insns[branch as usize - 1].raw.as_slice()
            else { return None };
        let (stop, target, skip, _) = self.row_branch(branch)?;
        if !matches!(skip, "=" | "<>") { return None }
        Some(Test { start: start.addr, stop, target, skip, left, right: value.to_string(), key: Some(key) })
    }

    pub(crate) fn cell_scalar(&self, hops: usize, disp: i64) -> Option<String> {
        self.cell_ordinal(hops, disp, "Word")
    }

    fn cell_ordinal(&self, hops: usize, disp: i64, ty: &str) -> Option<String> {
        if hops > self.ctx.nested_owners.len() { return None }
        if let Some((name, kind)) = self.ancestor_local(hops, disp) {
            return match kind.as_str() {
                "word" | "integer" if kind.eq_ignore_ascii_case(ty) => Some(name),
                "word" | "integer" => Some(format!("{ty}({name})")),
                _ => None,
            };
        }
        let element = self.captured_element(hops, disp, 2)?;
        Some(format!("{ty}((@{element})^)"))
    }

    // Keep the entire operand in one visible anonymous byte buffer.
    pub(crate) fn captured_element(&self, hops: usize, disp: i64, width: i64) -> Option<String> {
        let mut child = self.own_start()?;
        let mut nearer = vec![&self.ctx.frame_buffers];
        for _ in 1..hops {
            nearer.push(self.ctx.outer_buffers.get(&child)?);
            child = *self.ctx.nested_owners.get(&child)?;
        }
        let mut elements = self.ctx.outer_buffers.get(&child)?.iter().filter_map(|(&depth, (name, size))| {
            let offset = depth + disp;
            (offset >= 0 && offset + width <= *size).then_some((name, offset))
        });
        let (name, offset) = elements.next()?;
        if elements.next().is_some() || !(name.starts_with("Pad") || name == "Frame")
            || nearer.iter().any(|m| m.values().any(|(n, _)| n.eq_ignore_ascii_case(name)))
            || self.ctx.frame_locals.values().any(|(n, _)| n.eq_ignore_ascii_case(name))
        {
            return None;
        }
        Some(format!("{name}[{offset}]"))
    }

    // TPC retains the parent frame in DI through successive Word assignments.
    pub(crate) fn captured_word_moves(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        if code.first()?.raw != [0x8b, 0x7e, 4] || !self.has_link()
            || !self.ctx.nested_owners.contains_key(&self.own_start()?)
        {
            return None;
        }
        let mut lines = Vec::new();
        for pair in code[1..].chunks_exact(2) {
            let (Some(src), Some(dst)) = (word(&pair[0], 0x8b), word(&pair[1], 0x89)) else { break };
            let rhs = self.captured_element(1, src, 2)?;
            let lhs = self.captured_element(1, dst, 2)?;
            let line = format!("  Word((@{lhs})^) := Word((@{rhs})^);");
            if line.len() > crate::s1b::STATEMENT_CAP { return None }
            lines.push(line);
        }
        let count = 1 + 2 * lines.len();
        if lines.is_empty() || code[..count].windows(2).any(|p| {
            p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr)
        }) {
            return None;
        }
        let stop = self.straight_group(pos, count)?;
        self.consumed.extend(pos..stop);
        self.found.flats.insert(code[0].addr, (code[count - 1].end(), lines));
        Some(stop)
    }

    // Static TPC 7.0 retains DI through the second comparison. Comparing
    // ShortInt with Word would promote both to LongInt.
    fn signed_pair(&self, pos: i64) -> Option<(usize, String, &MInsn, &MInsn)> {
        let code = self.insns.get(pos as usize..)?;
        if !self.ctx.g_plus || !matches!(code.first()?.raw.as_slice(), [0x8a, 0x46, 128..=255])
            || code.get(1)?.raw != [0x98] || !self.has_link()
        {
            return None;
        }
        let hops = links(&code[2..])?;
        let at = 2 + hops;
        let [a, skip, y, extend, b, branch] = code.get(at..at + 6)? else { return None };
        let first = word(a, 0x3b)?;
        if word(b, 0x3b)? != first + 2
            || !matches!(y.raw.as_slice(), [0x8a, 0x46, 128..=255]) || extend.raw != [0x98]
            || skip.raw.first() != Some(&0x75)
            || code[..at + 6].iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || code[..at + 6].windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
        {
            return None;
        }
        let test = |index, disp| {
            let depth = self.frame_disp(index, 0x8a, 0)?;
            let name = crate::s1b_help::widen_name(&self.ctx, "local", depth, &["byte"])?;
            let rhs = self.cell_ordinal(hops, disp, "Integer")?;
            Some(format!("(ShortInt({name}) = {rhs})"))
        };
        let x = test(pos, first)?;
        let y = test(pos + at as i64 + 2, first + 2)?;
        Some((hops, format!("{x} and {y}"), skip, branch))
    }

    // Each OR alternative walks the link chain afresh. A failed first
    // comparison skips its partner; the last pair skips the then arm.
    pub(crate) fn signed_pair_alternatives(&self, mut at: usize, hit: i64) -> Option<(String, i64)> {
        let mut tests = Vec::new();
        loop {
            let (hops, text, skip, branch) = self.signed_pair(at as i64)?;
            tests.push(format!("({text})"));
            at += hops + 8;
            if self.insns.get(at)?.addr != branch.end() { return None }
            match branch.raw.as_slice() {
                [0x74, _] if skip.branch_target? == branch.end() && branch.branch_target? == hit
                    && branch.end() < hit => {}
                [0x75, _] if skip.branch_target? == branch.branch_target? && branch.end() == hit
                    && branch.branch_target? > hit => return Some((tests.join(" or\n    "), branch.branch_target?)),
                _ => return None,
            }
        }
    }

    pub(crate) fn signed_pair_store(&mut self, pos: i64) -> Option<i64> {
        let (hops, test, skip, miss) = self.signed_pair(pos)?;
        let code = self.insns.get(pos as usize..)?;
        let store = code.get(hops + 8)?;
        let [0x36, 0xc6, op @ .., value] = store.raw.as_slice() else { return None };
        let flag = crate::far_record::disp(op)?;
        if op[0] & 0x38 != 0 || miss.raw.first() != Some(&0x75)
            || skip.branch_target? != store.end() || miss.branch_target? != store.end()
            || store.reloc || self.ctx.unlifted_sites.contains(&store.addr)
            || miss.end() != store.addr || self.label_addrs.contains(&store.addr)
        {
            return None;
        }
        let (target, kind) = self.ancestor_local(hops, flag)?;
        if kind != "byte" { return None }
        let line = format!("  if {test} then {target} := {value};");
        if line.len() > crate::s1b::STATEMENT_CAP { return None }
        let stop = self.take(pos, store.end() - code[0].addr)?;
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    fn cell_test(&self, pos: i64, live: LiveDi) -> Option<(Test, usize)> {
        let code = self.insns.get(pos as usize..)?;
        // A retained link is valid only on fall-through or over the
        // preceding test's own near JMP. No other entry can supply DI.
        if matches!(live, LiveDi::Outer(_)) && self.label_addrs.contains(&code.first()?.addr) {
            let start = (pos as usize).checked_sub(2)?;
            let [skip, near] = self.insns.get(start..pos as usize)? else { return None };
            if near.raw.first() != Some(&0xe9) || skip.branch_target != Some(code[0].addr)
                || self.jumpers.get(&code[0].addr)?.as_slice() != [skip.addr]
            {
                return None;
            }
        }
        let (column, n) = index(code, live)?;
        if code.get(n)?.raw != [0x8b, 0xd0] { return None }
        let (row, m) = index(&code[n + 1..], live)?;
        let mut at = n + 1 + m;
        let hops = match live {
            LiveDi::None => {
                let count = links(&code[at..])?;
                at += count;
                count
            }
            LiveDi::Outer(count) => count,
            LiveDi::Es => return None,
        };
        let [ax, dx, load] = code.get(at..at + 3)? else { return None };
        if ax.raw != [3, 0xf8] || dx.raw != [3, 0xfa] { return None }
        let (left, key) = self.unit_index_cell(hops, word(load, 0x8b)?, 2, &row, &column)?;
        at += 3;
        let scalar = links(&code[at..])?;
        at += scalar;
        let right = self.cell_scalar(scalar, word(code.get(at)?, 0x3b)?)?;
        let (stop, target, skip, _) = self.row_branch(pos + at as i64 + 1)?;
        if !matches!(skip, "=" | "<>") { return None }
        Some((Test { start: code[0].addr, stop, target, skip, left, right, key: Some(key) }, scalar))
    }

    pub(super) fn cell_tests(&self, pos: i64) -> Option<Vec<Test>> {
        if self.insns.get(pos as usize)?.raw.first() != Some(&0x8a) { return None }
        let (a, first) = self.cell_test(pos, LiveDi::None)?;
        let (b, _) = self.cell_test(a.stop, LiveDi::Outer(first))?;
        let (c, second) = self.cell_test(b.stop, LiveDi::None)?;
        let (d, _) = self.cell_test(c.stop, LiveDi::Outer(second))?;
        let body = self.insns.get(d.stop as usize)?.addr;
        if a.target != c.start || b.target != body || c.target != d.target
            || a.key != b.key || a.key != c.key || a.key != d.key
        {
            return None;
        }
        Some(vec![a, b, c, d])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ancestor_arrays::Evidence;
    use crate::model::ParamSlotMirror;
    use crate::s1b::{RowVerdict, SpanCtx};

    // Static TPC 7.0 {$G+,B-,S-,Q-,R-}, 180 bytes after ENTER:
    // (G[I,J].X = Word((@Pad4[1170])^)) and (G[I,J].Y = Word((@Pad4[1172])^))
    // or the same pair at Pad6[752], Pad6[754]. Both indices cast to ShortInt.
    // The 128-byte then arm forces JE +3 / JMP near in the second pair.
    const INDEX: &[u8] = b"\x8a\x46\xfe\x98\x6b\xc0\x14\x8b\xd0\x8a\x46\xff\x98\x69\xc0\x9d\x01";
    const LINK: &[u8] = b"\x8b\x7e\x04\x36\x8b\x7d\x04";
    const X: &[u8] = b"\x03\xf8\x03\xfa\x36\x8b\x85\x30\xdb";
    const Y: &[u8] = b"\x03\xf8\x03\xfa\x36\x8b\x85\x32\xdb";

    fn code() -> Vec<u8> {
        let mut bytes = [
            INDEX, LINK, X, LINK, b"\x36\x3b\x85\xfa\xed\x75\x28",
            INDEX, Y, LINK, b"\x36\x3b\x85\xfc\xed\x74\x5d",
            INDEX, LINK, X, LINK, b"\x36\x3b\x85\x5a\xe9\x74\x03\xe9\xab\x00",
            INDEX, Y, LINK, b"\x36\x3b\x85\x5c\xe9\x74\x03\xe9\x80\x00",
        ].concat();
        for i in 0..32 {
            bytes.extend([0xc6, 0x46, 0xff, i % 8 + 1]);
        }
        bytes
    }

    fn scan(bytes: &[u8]) -> Engine {
        let decode = |b: &[u8]| crate::s6::disassemble_rs(b, 0, &Default::default());
        let mut ctx = SpanCtx {
            g_plus: true, bundle_rows: true, body_end: bytes.len() as i64,
            spans: vec![0, 512, 768], nested_owners: [(0, 512), (512, 768)].into(),
            ..Default::default()
        };
        let link = ParamSlotMirror {
            offset: 4, size: 2, typename: "Word".into(), capacity: None,
            is_link: true, is_result: false, is_var: false,
        };
        ctx.slots.push(link.clone());
        ctx.params.insert(512, vec![link]);
        ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        ctx.frame_locals.insert(2, ("J".into(), "byte".into()));
        ctx.outer_frames.insert(0, Default::default());
        ctx.outer_buffers.insert(0, Default::default());
        ctx.outer_buffers.insert(512, [(5784, ("Pad4".into(), 1182)), (6550, ("Pad6".into(), 764))].into());
        // Independent, fully linked accesses establish both field widths.
        let mut evidence = Evidence::default();
        for load in [X, Y, b"\x03\xf8\x03\xfa\x36\xc6\x85\x3c\xdb\x00"] {
            evidence.observe(&decode(&[INDEX, LINK, load].concat()), 2);
        }
        let mut locals = vec![("Rest".into(), "array[0..9129] of Byte".into(), 9130)];
        ctx.unit_arrays.insert(768, evidence.declare(&mut locals, 9130));
        Engine::new(decode(bytes), ctx, false)
    }

    #[test]
    fn byte_cell_guard_uses_declared_width_and_inverts_near_branch() {
        let mut bytes = [
            INDEX, LINK, b"\x03\xf8\x03\xfa\x36\x80\xbd\x3c\xdb\x00\x75\x03\xe9\x80\x00",
        ].concat();
        bytes.extend([0x90; 128]);
        let mut e = scan(&bytes);
        assert_eq!(e.attempt_or_ands(0), RowVerdict::Commit(14));
        let (body, end, lines) = &e.found.ors[&0];
        assert_eq!((*body, *end), (39, 167));
        assert!(lines[0].ends_with(".Rows[ShortInt(I)].Cells[ShortInt(J)].F12 <> 0) then"));
        assert_eq!(e.found.array_refs.len(), 1);
        for variant in 0..3 {
            let mut e = scan(&bytes);
            match variant {
                0 => e.insns[11].raw[3] = 0x30, // Word field
                1 => e.insns[10].raw[1] = 0xf8, // adds AX twice
                _ => { e.label_addrs.insert(e.insns[7].addr); }
            }
            assert_eq!(e.unit_row_guard(0), None);
            assert!(e.found.array_refs.is_empty() && e.consumed.is_empty());
        }
    }

    #[test]
    fn grid_membership_and_signed_pairs_share_one_then_arm() {
        let bytes = [
            &b"\x8a\x46\xfe\x98\x8b\xd0\x8a\x46\xff\x98\x6b\xc0\x0a"[..],
            LINK, b"\x03\xf8\x03\xfa\x36\x8a\x45\x9c",
            b"\x3c\x01\x74\x42\x3c\x04\x72\x04\x3c\x06\x76\x3a",
            b"\x8a\x46\xff\x98", LINK,
            b"\x36\x3b\x85\xfa\xed\x75\x0b\x8a\x46\xfe\x98\x36\x3b\x85\xfc\xed\x74\x1d",
            b"\x8a\x46\xff\x98", LINK,
            b"\x36\x3b\x85\x5a\xe9\x75\x0f\x8a\x46\xfe\x98\x36\x3b\x85\x5c\xe9\x75\x04",
            b"\xc6\x46\xff\x01",
        ].concat();
        let make = || {
            let mut e = scan(&bytes);
            e.ctx.outer_buffers.get_mut(&512).unwrap().insert(100, ("Pad1".into(), 100));
            e
        };
        let mut e = make();
        assert_eq!(e.attempt_range_test(0), RowVerdict::Commit(37));
        let (end, text, body) = &e.found.conds[&0];
        assert_eq!((*body, *end), (98, 102));
        assert!(text.contains("OuterGrid2x100x10[ShortInt(I), ShortInt(J)] in [1, 4..6]"));
        assert!(text.contains("Integer((@Pad4[1170])^)") && text.contains("Integer((@Pad6[754])^)"));
        assert!(e.ctx.index_views.contains_key("OuterGrid2x100x10"));
        for i in [22, 26, 32, 36] {
            let mut e = make();
            e.insns[i].branch_target = Some(0);
            assert_eq!(e.attempt_range_test(0), RowVerdict::Next);
            assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }

    #[test]
    fn signed_pair_retains_di_only_with_matching_exits() {
        let bytes = [
            &b"\x8a\x46\xff\x98"[..], LINK,
            b"\x36\x3b\x85\xfa\xed\x75\x11\x8a\x46\xfe\x98\x36\x3b\x85\xfc\xed\x75\x06\x36\xc6\x85\x06\xee\x00",
        ].concat();
        let make = || {
            let mut e = scan(&bytes);
            e.ctx.outer_frames.entry(512).or_default().insert(4602, ("Flag".into(), "byte".into()));
            e
        };
        let mut e = make();
        assert_eq!(e.signed_pair_store(0), Some(11));
        assert_eq!(e.found.flats[&0].1[0],
            "  if (ShortInt(I) = Integer((@Pad4[1170])^)) and (ShortInt(J) = Integer((@Pad4[1172])^)) then Flag := 0;");
        let mut e = make();
        e.label_addrs.insert(e.insns[6].addr);
        assert!(e.signed_pair_store(0).is_none());
        let mut e = make();
        e.insns[5].branch_target = Some(0);
        assert!(e.signed_pair_store(0).is_none());
    }

    #[test]
    fn retained_di_pairs_preserve_order_and_leave_the_body() {
        let mut e = scan(&code());
        assert_eq!(e.attempt_or_ands(0), RowVerdict::Commit(62));
        let (body, end, lines) = &e.found.ors[&0];
        assert_eq!((*body, *end, lines.len()), (180, 308, 4));
        for (line, suffix) in lines.iter().zip([
            "F0 = Word((@Pad4[1170])^)) and", "F2 = Word((@Pad4[1172])^)) or",
            "F0 = Word((@Pad6[752])^)) and", "F2 = Word((@Pad6[754])^)) then",
        ]) {
            assert!(line.contains(".Rows[ShortInt(I)].Cells[ShortInt(J)].") && line.ends_with(suffix), "{line}");
        }
        assert_eq!(e.found.array_refs.len(), 1);
        assert_eq!(e.consumed.len(), 62);
        assert!(!e.consumed.contains(&62) && e.found.flats.is_empty());

        let mut bytes = code();
        bytes[85] = 0x75; // JNE to the body reverses only the second comparison.
        let mut e = scan(&bytes);
        assert_eq!(e.unit_row_guard(0), Some(62));
        assert!(e.found.ors[&0].2[1].contains(" <> "));
    }

    #[test]
    fn declared_words_use_visible_names_without_a_buffer() {
        let mut e = scan(&code());
        e.ctx.outer_buffers.clear();
        let frame = e.ctx.outer_frames.entry(512).or_default();
        for (depth, name) in [(4614, "X"), (4612, "Y"), (5798, "U"), (5796, "V")] {
            frame.insert(depth, (name.into(), "word".into()));
        }
        e.ctx.frame_locals.insert(3, ("X".into(), "word".into()));
        assert!(e.unit_row_guard(0).is_none());
        e.ctx.frame_locals.get_mut(&3).unwrap().0 = "Z".into();
        assert_eq!(e.unit_row_guard(0), Some(62));
        assert!(e.found.ors[&0].2[0].ends_with("F0 = X) and"));
        assert!(e.found.ors[&0].2[3].ends_with("F2 = V) then"));
    }

    #[test]
    fn bad_link_join_or_word_declines_the_entire_guard() {
        for (offset, value) in [
            (39, 6),    // wrong link slot before the first CMP
            (46, 39),   // alternate entry inside the second test
            (65, 0xfa), // ADD DI,DX in place of ADD DI,AX
            (135, 170), // different near failure
            (162, 0xda), // unknown cell displacement
        ] {
            let mut bytes = code();
            bytes[offset] = value;
            let mut e = scan(&bytes);
            assert_eq!(e.unit_row_guard(0), None, "offset {offset}");
            assert!(e.consumed.is_empty() && e.found.array_refs.is_empty());
        }
        let mut e = scan(&code());
        e.jumpers.entry(137).or_default().push(180);
        assert!(e.unit_row_guard(0).is_none());
        let mut e = scan(&code());
        e.ctx.outer_buffers.get_mut(&0).unwrap().insert(100, ("Pad4".into(), 50));
        assert!(e.unit_row_guard(0).is_none());
        let mut e = scan(&code());
        e.ctx.outer_buffers.get_mut(&512).unwrap().get_mut(&6550).unwrap().1 = 755;
        assert!(e.unit_row_guard(0).is_none());
    }
}
