//! Short-circuit bounded string searches before the indexed comparison.
use super::{lookup_rows, Engine, Storage, STATEMENT_CAP};

pub(crate) fn view(base: i64, stride: i64, start: i64, size: i64, anchor: &str) -> Option<String> {
    let (pad, rows) = lookup_rows(base, stride, start, size)?;
    if !(3..=127).contains(&stride) { return None; }
    Some(format!("packed record P: array[1..{pad}] of Byte; A: array[0..{}] of string[{}] end absolute {anchor}",
        rows - 1, stride - 1))
}

impl Engine {
    // Both arms of the comparison select one-based rows. TPC folds
    // the lower bound into the displacement of LEA DI,[BP+DI+disp].
    fn search_arm(&self, pos: i64) -> Option<(&str, i64, i64)> {
        let code = self.insns.get(pos as usize..pos as usize + 6)?;
        let &[0x6b, 0xf8, pitch @ 7..=127] = code[2].raw.as_slice() else { return None };
        let &[0x8d, 0xbb, lo, hi] = code[3].raw.as_slice() else { return None };
        let disp = i16::from_le_bytes([lo, hi]);
        let depth = self.frame_disp(pos, 0x8a, 0)?;
        let (index, kind) = self.ctx.frame_locals.get(&depth)?;
        if kind != "byte" || (depth <= 128) != (code[0].raw.len() == 3)
            || pitch.is_power_of_two() || disp >= -128 || code[1].raw != [0x30, 0xe4]
            || code[4].raw != [0x16] || code[5].raw != [0x57]
        {
            return None;
        }
        let stride = i64::from(pitch);
        Some((index, -i64::from(disp) - stride, stride))
    }

    fn frame_string_search(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..pos as usize + 17)?;
        if code[0].raw != code[3].raw { return None; }
        let bound = self.frame_disp(pos + 1, 0x3a, 0)?;
        let (limit, kind) = self.ctx.frame_locals.get(&bound)?;
        if kind != "byte" || (bound <= 128) != (code[1].raw.len() == 3) { return None; }
        let (index, middle, left) = self.search_arm(pos + 3)?;
        let (key, base, right) = self.search_arm(pos + 9)?;
        // Require two complete, equally sized tables in one local buffer.
        // String equality reads only the length-prefixed part of a row.
        let (anchor, size) = self.ctx.frame_buffers.get(&base)?;
        let rows = size / (left + right);
        if !(2..=255).contains(&rows) || rows * (left + right) != *size
            || base - rows * right != middle || base < *size
        {
            return None;
        }
        let name = format!("Search{base}");
        let ty = format!("packed record A: array[1..{rows}] of string[{}]; B: array[1..{rows}] of string[{}] end",
            right - 1, left - 1);
        let decl = crate::ancestor_arrays::absolute_view(&ty, anchor);
        let line = format!("  until ({index} > {limit}) or ({name}.B[{index}] = {name}.A[{key}]);");
        self.finish_string_search(pos, 2, 17, name, decl, line)
    }

    pub(crate) fn string_search(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus { return None; }
        let code = self.insns.get(pos as usize..pos as usize + 13)?;
        if code[0].raw.first() == Some(&0x8a) {
            return self.frame_string_search(pos);
        }
        let [0x80, 0x7e | 0xbe, disp @ .., limit] = code[0].raw.as_slice() else { return None };
        let &[0x6b, 0xf8, pitch @ 3..=127] = code[4].raw.as_slice() else { return None };
        let &[0x81, 0xc7, lo, hi] = code[5].raw.as_slice() else { return None };
        if pitch.is_power_of_two() || *limit == 255 || !matches!(disp.len(), 1 | 2)
            || code[3].raw != [0x30, 0xe4] || code[6].raw != [0x1e] || code[7].raw != [0x57]
            || code[9].raw != [0x16] || code[10].raw != [0x57]
        {
            return None;
        }
        let depth = self.frame_disp(pos + 2, 0x8a, 0)?;
        let (index, kind) = self.ctx.frame_locals.get(&depth)?;
        let (key, ty) = self.ctx.frame_locals.get(&self.frame_disp(pos + 8, 0x8d, 7)?)?;
        if depth != -crate::span::i_le(disp) || kind != "byte" || ty != "string" { return None; }

        // The helper reads only the length-prefixed part of each row.
        // A string spanning the row leaves any trailing fields in place.
        let base = i64::from(u16::from_le_bytes([lo, hi]));
        let stride = i64::from(pitch);
        let storage = Storage::find(&self.ctx, base, true)?;
        let name = format!("Lookup{base:04X}S{stride}");
        let decl = view(base, stride, storage.start, storage.size, &storage.name)?;
        let line = format!("  until ({index} > {limit}) or ({name}.A[{index}] = {key});");
        if base + (i64::from(*limit) + 1) * stride > storage.start + storage.size
            || self.ctx.frame_locals.values().chain(self.ctx.outer_frames.values().flat_map(|f| f.values()))
                .any(|(n, _)| n.eq_ignore_ascii_case(&storage.name))
        {
            return None;
        }
        self.finish_string_search(pos, 1, 13, name, decl, line)
    }

    fn finish_string_search(
        &mut self, pos: i64, branch: usize, count: usize, name: String, decl: String, line: String,
    ) -> Option<i64> {
        let code = self.insns.get(pos as usize..pos as usize + count)?;
        let guard = &code[branch];
        let retry = code.last()?;
        let end = retry.end();
        let top = retry.branch_target?;
        if guard.raw.first() != Some(&0x77) || guard.branch_target? != end
            || !self.ctx.system_call(&code[count - 2], "str_eq")
            || retry.raw.first() != Some(&0x75) || !self.loop_ok(top, pos, end)
            || (end != self.ctx.body_end && !self.by_addr.contains_key(&end))
            || code.iter().enumerate().any(|(i, ins)| (i != count - 2 && ins.reloc)
                || self.ctx.unlifted_sites.contains(&ins.addr)
                || (i > 0 && (self.label_addrs.contains(&ins.addr) || self.jumpers.contains_key(&ins.addr))))
            || code.windows(2).any(|p| p[0].end() != p[1].addr)
            || line.len() > STATEMENT_CAP || name.len() + decl.len() + 5 > STATEMENT_CAP
            || self.ctx.index_views.get(&name).is_some_and(|prev| prev != &decl)
            || self.ctx.frame_locals.values().chain(self.ctx.outer_frames.values().flat_map(|f| f.values()))
                .any(|(n, _)| n.eq_ignore_ascii_case(&name))
        {
            return None;
        }
        let stop = self.take_rtl(pos, end - code[0].addr)?;
        if stop != pos + count as i64 { return None; }
        self.ctx.index_views.insert(name, decl);
        self.consumed.extend(pos..stop);
        self.found.repeats.insert(code[0].addr, (top, end, line));
        Some(stop)
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use crate::model::HelperMirror;
    use crate::s1b::{Engine, RowVerdict, SpanCtx};
    use crate::s6::disassemble_rs;

    fn frame_example() -> Engine {
        // TPC 7.0 {$G+}: the second table follows ten 12-byte rows.
        // LEA folds the stride of each table into its own displacement.
        let bytes = [
            0xfe, 0x86, 0, 0xff, 0x8a, 0x86, 0, 0xff, 0x3a, 0x86, 3, 0xff, 0x77, 0x25,
            0x8a, 0x86, 0, 0xff, 0x30, 0xe4, 0x6b, 0xf8, 11, 0x8d, 0xbb, 0x87, 0xfe, 0x16, 0x57,
            0x8a, 0x86, 1, 0xff, 0x30, 0xe4, 0x6b, 0xf8, 12, 0x8d, 0xbb, 0x0e, 0xfe, 0x16, 0x57,
            0x9a, 1, 0, 2, 0, 0x75, 0xcd,
        ];
        let mut ctx = SpanCtx {
            g_plus: true, rtl_safe: true, body_end: bytes.len() as i64, system_seg: Some(2),
            ..Default::default()
        };
        ctx.helpers.insert(1, HelperMirror {
            name: "str_eq".into(), pops: 8, framed: false, note: String::new(),
        });
        for (depth, name) in [(256, "I"), (255, "J"), (253, "N")] {
            ctx.frame_locals.insert(depth, (name.into(), "byte".into()));
        }
        ctx.frame_buffers.insert(486, ("Pad".into(), 230));
        Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn paired_local_tables_share_a_single_view() {
        let mut e = frame_example();
        assert_eq!(e.attempt_str_repeat_or(1), RowVerdict::Commit(18));
        assert_eq!(e.found.repeats[&4], (0, 51, "  until (I > N) or (Search486.B[I] = Search486.A[J]);".into()));
        assert_eq!(e.ctx.index_views["Search486"],
            "packed record A: array[1..10] of string[11]; B: array[1..10] of string[10] end absolute Pad");
    }

    #[test]
    fn paired_search_requires_complete_tables_and_matching_counter() {
        for case in 0..7 {
            let mut e = frame_example();
            match case {
                0 => e.insns[4].raw[2] = 1,
                1 => e.insns[7].raw[2] += 1,
                2 => e.insns[14].raw[0] = 0x1e,
                3 => { e.ctx.frame_buffers.insert(486, ("Pad".into(), 231)); }
                4 => { e.ctx.frame_locals.insert(253, ("N".into(), "shortint".into())); }
                5 => { e.ctx.unlifted_sites.insert(e.insns[9].addr); }
                _ => e.insns[3].branch_target = Some(49),
            }
            assert_eq!(e.string_search(1), None);
            assert!(e.found.repeats.is_empty() && e.consumed.is_empty() && e.ctx.index_views.is_empty());
        }
    }

    fn example() -> Engine {
        // TPC 7.0 {$G+}: JA skips the comparison, JNE retries at Inc(I).
        let bytes = [
            0xfe, 0x46, 0xfe, 0x80, 0x7e, 0xfe, 4, 0x77, 0x1b,
            0x8a, 0x46, 0xfe, 0x30, 0xe4, 0x6b, 0xf8, 10, 0x81, 0xc7, 0, 1,
            0x1e, 0x57, 0x8d, 0xbe, 0xfc, 0xfe, 0x16, 0x57,
            0x9a, 1, 0, 2, 0, 0x75, 0xdc,
        ];
        let mut ctx = SpanCtx {
            g_plus: true, rtl_safe: true, body_end: bytes.len() as i64, system_seg: Some(2),
            ..Default::default()
        };
        ctx.helpers.insert(1, HelperMirror {
            name: "str_eq".into(), pops: 8, framed: false, note: String::new(),
        });
        ctx.frame_locals.insert(2, ("I".into(), "byte".into()));
        ctx.frame_locals.insert(260, ("Key".into(), "string".into()));
        ctx.program_gaps.insert(80, 230);
        Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn bounded_search_rebases_the_string_table() {
        let mut e = example();
        assert_eq!(e.attempt_str_repeat_or(1), RowVerdict::Commit(14));
        assert_eq!(e.found.repeats[&3], (0, 36, "  until (I > 4) or (Lookup0100S10.A[I] = Key);".into()));
        let mut line = format!("  Lookup0100S10: {};", e.ctx.index_views["Lookup0100S10"]);
        assert!(line.contains("1..176") && line.ends_with(" absolute F0050;"));
        crate::nested::unit_arrays::rebase_lookups(&mut line, 80, 230, 310).unwrap();
        assert!(line.contains("1..254") && line.ends_with("array[0..4] of string[9] end absolute LinkedDataPrefix;"));
    }

    #[test]
    fn search_declines_without_private_edges_matching_index_and_storage() {
        for case in 0..6 {
            let mut e = example();
            match case {
                0 => e.insns[2].branch_target = Some(34),
                1 => e.insns[3].raw[2] = 0xff,
                2 => { e.label_addrs.insert(9); }
                3 => e.ctx.helpers.clear(),
                4 => { e.ctx.program_gaps.insert(80, 225); }
                _ => e.insns[13].branch_target = Some(3),
            }
            assert_eq!(e.string_search(1), None);
            assert!(e.found.repeats.is_empty() && e.consumed.is_empty() && e.ctx.index_views.is_empty());
        }
    }
}
