//! G+ file arguments selected from indexed buffers.
use super::{Engine, RowVerdict, s1a, s1b_help};

impl Engine {
    // Unit procedures do not run the general composition pass. Restrict its
    // use here to the complete file, scratch, source, copy, suffix, append,
    // Assign sequence. Composition validates the strings and claims scratch.
    pub(super) fn assign_concat(&mut self, pos: i64) -> Option<RowVerdict> {
        if !self.ctx.g_plus || !self.ctx.allow_temps {
            return None;
        }
        let v = self.insns.get(pos as usize..)?;
        let (file, _) = crate::m1::text_file_arm(v, 0)?;
        if v.get(6)?.raw == [0x8b, 0x7e, 4] {
            if let Some(hit) = self.captured_filename(pos, file) {
                return Some(hit);
            }
        }
        let v = &self.insns[pos as usize..];
        let assign = if s1b_help::text_file_name(&self.ctx, file).is_some() {
            "file_assign"
        } else {
            s1b_help::untyped_file_name(&self.ctx, file)?;
            "file_assign_untyped"
        };
        let outer = if self.has_link() && self.outer_address_disp(pos + 6).is_some() {
            Some(self.outer_string_arm(pos + 6)?.1)
        } else {
            None
        };
        let copy = 9 + usize::from(outer.is_some());
        let last = v.get(copy + 5)?;
        if s1a::string_ptr_arm(v, 3)?.0 != "ss"
            || (outer.is_none() && !matches!(s1a::string_ptr_arm(v, 6)?.0, "ds" | "ss"))
            || !self.is_helper(&v[copy], "str_copy")
            || s1a::string_ptr_arm(v, (copy + 1) as i64)?.0 != "cs"
            || !self.is_helper(&v[copy + 4], "str_append")
            || !self.is_helper(last, assign)
            || self.take_rtl(pos, last.end() - v[0].addr)? != pos + copy as i64 + 6
        {
            return None;
        }
        Some(self.compose_statement(pos, false, outer))
    }

    // Assign(F, Stem + literal + Extension). TPC walks the static links
    // for Stem, then reloads the parent for a copied value parameter.
    fn captured_filename(&mut self, pos: i64, offset: i64) -> Option<RowVerdict> {
        let code = self.insns.get(pos as usize..)?;
        let (temp, _) = crate::m1::lea_str_arm(code, 3)?;
        if !self.has_link() || temp < 256 || temp != self.ctx.sub_sp
            || self.ctx.frame_locals.keys().chain(self.ctx.param_temps.keys()).any(|&d| d > temp - 256)
        {
            return None;
        }
        let (file, stem, at, erase) = if let Some(file) = s1b_help::text_file_name(&self.ctx, offset) {
            let hops = crate::nested::row::links(&code[6..])?;
            let at = 6 + hops;
            let [base, ss, di] = code.get(at..at + 3)? else { return None };
            let &[0x81, 0xc7, lo, hi] = base.raw.as_slice() else { return None };
            if ss.raw != [0x16] || di.raw != [0x57] { return None; }
            let (stem, _) = self.ancestor_string_slot(hops, i64::from(i16::from_le_bytes([lo, hi])))?;
            (file, stem, at + 3, false)
        } else {
            // An untyped local followed by Erase reuses the same file
            // address. Resolve the indexed stem against the owning frame.
            if offset >= 0 { return None; }
            let file = s1b_help::untyped_file_name(&self.ctx, offset)?;
            let at = 8 + code[6..].iter().take(32).position(|i| i.raw == [0x16])?;
            let arm = code.get(6..at)?;
            let stride = arm.iter().find_map(super::outer_string::row_stride)?;
            let stem = self.outer_row(arm, stride)?.text;
            if crate::m1::text_file_arm(code, at as i64 + 11)? != (offset, 3)
                || !self.ctx.system_call(code.get(at + 14)?, "file_erase")
            {
                return None;
            }
            (file, stem, at, true)
        };
        let [copy, _, _, _, append, _, _, _, _, suffix, assign] = code.get(at..at + 11)?
            else { return None };
        let helper = if erase { "file_assign_untyped" } else { "file_assign" };
        if !self.ctx.system_call(copy, "str_copy") || !self.ctx.system_call(append, "str_append")
            || !self.ctx.system_call(suffix, "str_append") || !self.ctx.system_call(assign, helper)
        {
            return None;
        }
        let ("lit", literal, _) = crate::m1::str_chain_arm(code, at as i64 + 1)? else { return None };
        let text = s1b_help::pas_string_literal(self.ctx.record_text.get(&literal)?);
        let disp = self.outer_address_disp(pos + at as i64 + 5)?;
        let (extension, kind) = self.outer_storage(disp)?;
        let line = format!("  Assign({file}, {stem} + {text} + {extension});");
        let count = at + if erase { 15 } else { 11 };
        let stop = self.take_rtl(pos, code[count - 1].end() - code[0].addr)?;
        if kind != "string_copy" || self.ctx.slots.iter().enumerate().any(|(i, slot)| {
            !slot.is_link && !slot.is_result && s1b_help::param_slot_name(i as i64) == extension
        }) || line.len() > crate::s1b::STATEMENT_CAP || self.straight_group(pos, count)? != stop
            || code[..count].windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
            || !self.temp_dead_slot(temp, pos, stop) || !self.note_literal(literal)
        {
            return None;
        }
        self.ctx.frame_ws[0] = self.ctx.frame_ws[0].max(1);
        self.ctx.chain_temps.push((temp, 1));
        let after_assign = pos + at as i64 + 11;
        self.commit_flat(pos, after_assign, line);
        if erase {
            return Some(self.commit_file_io(after_assign, stop, format!("  Erase({file});")));
        }
        Some(RowVerdict::Commit(stop))
    }

    pub(super) fn indexed_file(&mut self, pos: i64, seek: bool) -> Option<RowVerdict> {
        if !self.ctx.g_plus {
            return None;
        }
        let (offset, skip) = crate::m1::text_file_arm(&self.insns, pos)?;
        if self.standard_files.contains(&offset) {
            return None;
        }
        let file = s1b_help::untyped_file_name(&self.ctx, offset)?;
        let at = (pos + skip) as usize;
        let v = self.insns.get(at..)?;
        if seek && v.first()?.raw.starts_with(&[0xff, 0x36]) {
            let base = crate::s3::global_long_push(v, 0)?;
            if !self.is_helper(v.get(2)?, "file_seek") {
                return None;
            }
            let cell = self.file_gap_byte(base, 4)?;
            let line = format!("  Seek({file}, LongInt((@{cell})^));");
            let stop = at as i64 + 3;
            self.check_indexed_file(pos, stop, &line)?;
            return Some(self.commit_file_io(pos, stop, line));
        }
        if seek && v.first()?.raw == [0x8b, 0x7e, 4] {
            let field = self.pushed_row_longint(at as i64)?;
            let call = self.insns.get(field.access as usize + 1)?;
            let stop = field.access + 2;
            let line = format!("  Seek({file}, LongInt((@{})^));", field.text);
            if !self.is_helper(call, "file_seek") {
                return None;
            }
            self.check_indexed_file(pos, stop, &line)?;
            self.found.array_refs.insert(field.key);
            return Some(self.commit_file_io(pos, stop, line));
        }
        if !seek && matches!(v.first()?.raw.first(), Some(0x6b | 0x69)) {
            return self.gap_block_read(pos, at, &file);
        }
        let (index, stride) = self.buffer_index(v)?;
        let (line, stop, view) = if seek {
            let call = v.get(9)?;
            let &[0x8b, 0x85, lo, hi] = v[3].raw.as_slice() else { return None };
            let [a, b] = u16::from_le_bytes([lo, hi]).checked_add(2)?.to_le_bytes();
            let (delta @ 2..=32767, 0, 6) = crate::m1::word_push_adjust(v, 5) else { return None };
            if v[4].raw != [0x8b, 0x95, a, b] || v[6].raw != [0x83, 0xd2, 0]
                || v[7].raw != [0x52] || v[8].raw != [0x50] || !self.is_helper(call, "file_seek")
            {
                return None;
            }
            let base = i64::from(u16::from_le_bytes([lo, hi]));
            let (position, view) = if let Some(field) = s1b_help::record_field_matching(
                &self.ctx, &index, stride, base, |k| k == "longint",
            ) {
                (field, None)
            } else {
                // Both halves use DI with the same folded displacement
                // and no index bias. Anchor the low word at element zero.
                if !(5..=127).contains(&stride) || (stride as u64).is_power_of_two()
                    || base + 256 * stride > 65536 || base < 128 { return None; }
                let anchor = s1b_help::widen_name(&self.ctx, "global", base, &["word", "integer"])?;
                let name = format!("Positions{base:04X}");
                let view = format!("array[0..255] of packed record Offset: LongInt; Pad: array[1..{}] of Byte end absolute {anchor}", stride - 4);
                if self.ctx.index_views.get(&name).is_some_and(|prior| prior != &view) { return None; }
                (format!("{name}[{index}].Offset"), Some((name, view)))
            };
            (format!("  Seek({file}, {position} + {delta});"), at as i64 + 10, view)
        } else {
            let (buffer, view) = self.record_buffer(&index, stride, v.get(3)?)?;
            if v.get(4)?.raw != [0x06] || v.get(5)?.raw != [0x57] {
                return None;
            }
            let (count, end) = if let Some(value) = s1b_help::push_immediate(v.get(6)?) {
                ((value as u16).to_string(), at + 7)
            } else {
                let (space, id, 2) = s1a::index_counter_load(&v[6])? else { return None };
                let (delta @ -32767..=-2, 0, 8) = crate::m1::word_push_adjust(v, 7) else { return None };
                if v.get(8)?.raw != [0x50] {
                    return None;
                }
                let count = s1b_help::widen_name(&self.ctx, space, id, &["word"])?;
                (format!("{count} - {}", -delta), at + 9)
            };
            let (false, kind, result, stop) =
                s1a::block_result_call(&self.insns, end as i64, &self.helper_names)? else { return None };
            (self.block_statement("BlockRead", &file, &buffer, &count, kind, result)?, stop, view)
        };
        self.check_indexed_file(pos, stop, &line)?;
        if let Some((name, decl)) = view {
            self.ctx.index_views.insert(name, decl);
        }
        Some(self.commit_file_io(pos, stop, line))
    }

    // TPC multiplies a memory Word into AX before taking the address
    // of a byte element in DI. The counter follows the complete rows.
    fn gap_block_read(&mut self, pos: i64, at: usize, file: &str) -> Option<RowVerdict> {
        let v = self.insns.get(at..at + 6)?;
        let (0, s1b_help::ImulSource::Global(counter), stride @ 5..=32767) =
            s1b_help::imul_immediate(&v[0])? else { return None };
        let &[0x81, 0xc7, lo, hi] = v[2].raw.as_slice() else { return None };
        let base = i64::from(u16::from_le_bytes([lo, hi]));
        let size = *self.ctx.program_gaps.get(&base)?;
        let count = s1b_help::push_immediate(&v[5])?;
        if self.ctx.main_body || (stride as u64).is_power_of_two()
            || i8::try_from(base as i16).is_ok() || !(1..=stride).contains(&count)
            || counter < base + stride || (counter - base) % stride != 0
            || counter + 2 > base + size || v[1].raw != [0x8b, 0xf8]
            || v[3].raw != [0x1e] || v[4].raw != [0x57]
        {
            return None;
        }
        let index = self.move_gap_byte(counter, 2)?;
        let buffer = format!("F{base:04X}[Word((@{index})^) * {stride}]");
        let (false, kind, result, stop) =
            s1a::block_result_call(&self.insns, at as i64 + 6, &self.helper_names)? else { return None };
        let line = self.block_statement("BlockRead", file, &buffer, &count.to_string(), kind, result)?;
        self.check_indexed_file(pos, stop, &line)?;
        Some(self.commit_file_io(pos, stop, line))
    }

    fn check_indexed_file(&self, pos: i64, stop: i64, line: &str) -> Option<()> {
        let span = &self.insns[pos as usize..stop as usize];
        let length = span.last()?.end() - span[0].addr;
        if line.len() > crate::s1b::STATEMENT_CAP || self.take_rtl(pos, length)? != stop
            || span[..span.len() - 1].iter().any(|i| i.reloc)
            || span[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HelperMirror, RecordLayoutMirror};
    use crate::s1b::SpanCtx;

    const FILE: &[u8] = &[0x8d, 0x7e, 0x80, 0x16, 0x57];
    const INDEX: &[u8] = &[0x8a, 0x86, 0x7f, 0xff, 0x30, 0xe4, 0x6b, 0xf8, 10];

    fn scan(parts: &[&[u8]]) -> Engine {
        let code = [FILE, &parts.concat()].concat();
        let mut ctx = SpanCtx {
            rtl_safe: true, g_plus: true, allow_temps: true, system_seg: Some(1),
            body_end: code.len() as i64, ..Default::default()
        };
        for (off, name, pops) in [(1, "file_seek", 8), (2, "file_block_read", 14),
            (3, "str_copy", 8), (4, "str_append", 8), (5, "file_assign_untyped", 8),
            (6, "file_assign", 8), (7, "file_erase", 4)] {
            ctx.helpers.insert(off, HelperMirror { name: name.into(), pops, framed: false, note: String::new() });
        }
        for (depth, name, kind) in [(128, "F", "file"), (129, "I", "byte"), (132, "N", "word")] {
            ctx.frame_locals.insert(depth, (name.into(), kind.into()));
        }
        ctx.variables.insert(0x200, ("Rows".into(), "record".into()));
        ctx.record_layouts.insert(0x200, RecordLayoutMirror {
            count: 8, stride: 10, lo: 0,
            fields: vec![(0, "pointer".into(), None), (4, "longint".into(), None)],
        });
        Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn untyped_file_reads_a_name_and_position_from_gap_storage() {
        let mut assign = scan(&[&[0xbf, 0, 3, 0x1e, 0x57, 0x9a, 5, 0, 1, 0]]);
        assign.ctx.program_gaps.insert(0x300, 20);
        assert_eq!(assign.attempt_assign(0), RowVerdict::Commit(7));
        assert_eq!(assign.found.flats[&0].1, ["  Assign(F, String((@F0300[0])^));"]);

        let mut seek = scan(&[&[0xff, 0x36, 18, 3, 0xff, 0x36, 16, 3, 0x9a, 1, 0, 1, 0]]);
        seek.ctx.program_gaps.insert(0x300, 20);
        assert_eq!(seek.attempt_seek(0), RowVerdict::Commit(6));
        assert_eq!(seek.found.flats[&0].1[1], "  Seek(F, LongInt((@F0300[16])^));");
    }

    #[test]
    fn gap_file_arguments_require_visible_storage_and_matching_helpers() {
        for case in 0..4 {
            let mut assign = scan(&[&[0xbf, 0, 3, 0x1e, 0x57, 0x9a, 5, 0, 1, 0]]);
            let mut seek = scan(&[&[0xff, 0x36, 18, 3, 0xff, 0x36, 16, 3, 0x9a, 1, 0, 1, 0]]);
            for e in [&mut assign, &mut seek] {
                e.ctx.program_gaps.insert(0x300, 20);
                match case {
                    0 => e.ctx.linked_prefix_end = Some(0x301),
                    1 => { e.label_addrs.insert(5); }
                    2 => e.ctx.system_seg = Some(2),
                    _ => {}
                }
            }
            if case == 3 {
                assign.ctx.program_gaps.insert(0x300, 4);
                seek.ctx.program_gaps.insert(0x300, 19);
            }
            assert!(!matches!(assign.attempt_assign(0), RowVerdict::Commit(_)));
            assert!(!matches!(seek.attempt_seek(0), RowVerdict::Commit(_)));
            assert!(assign.found.flats.is_empty() && seek.found.flats.is_empty());
        }
    }

    #[test]
    fn seek_requires_adjacent_halves_and_carry() {
        let mut e = scan(&[INDEX, &[0x8b, 0x85, 4, 2, 0x8b, 0x95, 6, 2, 5, 50, 0,
            0x83, 0xd2, 0, 0x52, 0x50, 0x9a, 1, 0, 1, 0]]);
        e.insns[9].raw[2] = 1;
        assert!(matches!(e.attempt_seek(0), RowVerdict::Next));
        e.insns[9].raw[2] = 0;
        assert!(matches!(e.attempt_seek(0), RowVerdict::Commit(13)));
        assert_eq!(e.found.flats[&0].1, ["  {$I-}", "  Seek(F, Rows[I].F0004 + 50);", "  {$I+}"]);
    }

    #[test]
    fn seek_view_uses_the_low_word_without_an_index_bias() {
        let mut e = scan(&[INDEX, &[0x8b, 0x85, 4, 2, 0x8b, 0x95, 6, 2, 5, 50, 0,
            0x83, 0xd2, 0, 0x52, 0x50, 0x9a, 1, 0, 1, 0]]);
        e.ctx.record_layouts.clear();
        assert_eq!(e.attempt_seek(0), RowVerdict::Next);
        e.ctx.variables.insert(0x204, ("Low".into(), "integer".into()));
        assert_eq!(e.attempt_seek(0), RowVerdict::Commit(13));
        assert_eq!(e.found.flats[&0].1[1], "  Seek(F, Positions0204[I].Offset + 50);");
        assert!(e.ctx.index_views["Positions0204"].ends_with("end absolute Low"));
    }

    #[test]
    fn block_read_requires_the_matching_heap_view() {
        let mut e = scan(&[&[0xc4, 0x3e, 0, 3, 6, 0x57, 0x68, 0x72, 0x7d,
            0x31, 0xc0, 0x50, 0x50, 0x9a, 2, 0, 1, 0]]);
        e.ctx.variables.insert(0x300, ("Lo".into(), "integer".into()));
        e.ctx.variables.insert(0x302, ("Hi".into(), "integer".into()));
        e.ctx.index_views.insert("HeapG0300".into(), "Pointer absolute Hi".into());
        assert!(matches!(e.attempt_blockrw(0), RowVerdict::Abort));
        e.ctx.index_views.insert("HeapG0300".into(), "Pointer absolute Lo".into());
        assert!(matches!(e.attempt_blockrw(0), RowVerdict::Commit(11)));
        assert_eq!(e.found.flats[&0].1[1], "  BlockRead(F, HeapG0300^, 32114);");
    }

    #[test]
    fn read_rows_requires_a_complete_counter_in_the_same_gap() {
        let mut e = scan(&[&[0x6b, 6, 60, 3, 15, 0x8b, 0xf8, 0x81, 0xc7, 0, 3,
            0x1e, 0x57, 0x6a, 10, 0x31, 0xc0, 0x50, 0x50, 0x9a, 2, 0, 1, 0]]);
        e.ctx.io_bare = true;
        e.ctx.program_gaps.insert(0x300, 61);
        assert_eq!(e.attempt_blockrw(0), RowVerdict::Next);
        e.ctx.program_gaps.insert(0x300, 62);
        e.insns[6].raw[0] = 0x06;
        assert_eq!(e.attempt_blockrw(0), RowVerdict::Next);
        e.insns[6].raw[0] = 0x1e;
        assert_eq!(e.attempt_blockrw(0), RowVerdict::Commit(13));
        assert_eq!(e.found.flats[&0].1, ["  BlockRead(F, F0300[Word((@F0300[60])^) * 15], 10);"]);
    }

    #[test]
    fn indexed_read_with_nil_or_word_result() {
        let buffer = &[0xc4, 0xbd, 0, 2, 6, 0x57];
        let call = &[0x9a, 2, 0, 1, 0];
        let mut e = scan(&[INDEX, buffer, &[0x8b, 0x86, 0x7c, 0xff, 0x2d, 50, 0, 0x50, 0x31, 0xc0, 0x50, 0x50], call]);
        e.ctx.io_bare = true;
        assert!(matches!(e.attempt_blockrw(0), RowVerdict::Commit(16)));
        assert_eq!(e.found.flats[&0].1, ["  BlockRead(F, Rows[I].F0000^, N - 50);"]);
        let mut e = scan(&[INDEX, buffer, &[0x6a, 40, 0x8d, 0xbe, 0x7c, 0xff, 0x16, 0x57], call]);
        assert!(matches!(e.attempt_blockrw(0), RowVerdict::Commit(14)));
        assert_eq!(e.found.flats[&0].1[1], "  BlockRead(F, Rows[I].F0000^, 40, N);");
    }

    #[test]
    fn read_reuses_fillchar_view_only_after_matching_the_call() {
        let mut e = scan(&[INDEX, &[0xc4, 0xbd, 0x4a, 0, 6, 0x57, 0x6a, 40,
            0x31, 0xc0, 0x50, 0x50, 0x9a, 2, 0, 1, 0]]);
        e.ctx.record_layouts.clear();
        e.ctx.variables.insert(0x50, ("P".into(), "pointer".into()));
        e.ctx.system_seg = Some(2);
        assert!(matches!(e.attempt_blockrw(0), RowVerdict::Next));
        assert!(e.ctx.index_views.is_empty());
        e.ctx.system_seg = Some(1);
        assert!(matches!(e.attempt_blockrw(0), RowVerdict::Commit(14)));
        assert_eq!(e.found.flats[&0].1[1], "  BlockRead(F, Buffers004A[I].Buf^, 40);");
        assert!(e.ctx.index_views["Buffers004A"].ends_with("absolute P"));
    }

    #[test]
    fn indexed_filename_requires_matching_erase_and_declared_stride() {
        let append = [0x9a, 4, 0, 1, 0];
        let mut e = scan(&[
            &[0x8d, 0xbe, 0x80, 0xfe, 0x16, 0x57, 0x8b, 0x7e, 4],
            &[0x36, 0x8a, 0x85, 0xfc, 0xfe, 0x30, 0xe4, 0x8b, 0xd0],
            &[0x36, 0x8a, 0x85, 0xfd, 0xfe, 0x30, 0xe4, 3, 0xc2, 0x48],
            &[0x6b, 0xc0, 13, 3, 0xf8, 0x81, 0xc7, 0xf3, 0xfe, 0x16, 0x57],
            &[0x9a, 3, 0, 1, 0, 0xbf, 0, 4, 0x0e, 0x57], &append,
            &[0x8b, 0x7e, 4, 0x81, 0xc7, 0xf0, 0xff, 0x16, 0x57], &append,
            &[0x9a, 5, 0, 1, 0], FILE, &[0x9a, 7, 0, 1, 0],
        ]);
        e.ctx.spans = vec![0];
        e.ctx.sub_sp = 384;
        e.ctx.io_bare = true;
        e.ctx.frame_locals.retain(|&depth, _| depth == 128);
        e.ctx.slots.push(crate::model::ParamSlotMirror {
            offset: 4, size: 2, is_var: false, typename: "Word".into(),
            capacity: None, is_link: true, is_result: false,
        });
        e.ctx.nested_owners.insert(0, 100);
        e.ctx.outer_frames.insert(0, [
            (16, ("Ext".into(), "string_copy".into())),
            (256, ("Names".into(), "array:269:13:1".into())),
            (259, ("Page".into(), "byte".into())),
            (260, ("Item".into(), "byte".into())),
        ].into());
        e.ctx.record_text.insert(0x400, b".".to_vec());
        e.insns[30].raw[2] = 0x82;
        assert!(crate::s2::sweep_frame_untyped(&e.insns, &e.helper_names).is_empty());
        assert_eq!(e.attempt_assign(0), RowVerdict::Next);
        e.insns[30].raw[2] = 0x80;
        assert!(crate::s2::sweep_frame_untyped(&e.insns, &e.helper_names).contains(&128));
        e.insns[14].raw[2] = 12;
        assert_eq!(e.attempt_assign(0), RowVerdict::Next);
        assert!(e.found.order.is_empty() && e.ctx.chain_temps.is_empty());
        e.insns[14].raw[2] = 13;
        assert_eq!(e.attempt_assign(0), RowVerdict::Commit(34));
        assert_eq!(e.found.flats[&0].1, ["  Assign(F, Names[Page + Item - 1] + '.' + Ext);"]);
        assert_eq!(e.found.flats[&e.insns[30].addr].1, ["  Erase(F);"]);
        assert_eq!(e.ctx.chain_temps, [(384, 1)]);
    }

    #[test]
    fn captured_filename_shares_scratch_only_with_a_proven_row_copy() {
        let temp = [0x8d, 0xbe, 0x7c, 0xfe, 0x16, 0x57];
        let links = [0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4];
        let copy = [0x9a, 3, 0, 1, 0];
        let append = [0x9a, 4, 0, 1, 0];
        let mut e = scan(&[
            &temp, &links, &[0x81, 0xc7, 0x80, 0xfe, 0x16, 0x57], &copy,
            &[0xbf, 0, 4, 0x0e, 0x57], &append,
            &[0x8b, 0x7e, 4, 0x81, 0xc7, 0xf0, 0xff, 0x16, 0x57], &append,
            &[0x9a, 6, 0, 1, 0], &temp,
            &[0x8a, 0x86, 0x7f, 0xff, 0x30, 0xe4, 0x6b, 0xc0, 13],
            &links, &[3, 0xf8, 0x81, 0xc7, 0xf3, 0xfe, 0x16, 0x57], &copy,
        ]);
        e.ctx.spans = vec![0];
        e.ctx.sub_sp = 388;
        e.ctx.slots.push(crate::model::ParamSlotMirror {
            offset: 4, size: 2, is_var: false, typename: "Word".into(),
            capacity: None, is_link: true, is_result: false,
        });
        e.ctx.nested_owners.extend([(0, 100), (100, 200)]);
        e.ctx.frame_locals.insert(128, ("F".into(), "text".into()));
        e.ctx.outer_frames.insert(0, [(16, ("A0".into(), "string_copy".into()))].into());
        e.ctx.outer_frames.insert(100, [(384, ("Stem".into(), "string[12]".into()))].into());
        e.ctx.record_text.insert(0x400, b".".to_vec());
        assert_eq!(e.attempt_assign(0), RowVerdict::Next);
        e.ctx.unit_arrays.entry(200).or_default().3.insert((256, 13), "Rows".into());
        e.insns[16].raw[2] = 6;
        assert_eq!(e.attempt_assign(0), RowVerdict::Next);
        e.insns[16].raw[2] = 4;
        assert!(e.found.order.is_empty() && e.ctx.chain_temps.is_empty());
        assert_eq!(e.attempt_assign(0), RowVerdict::Commit(22));
        assert_eq!(e.found.flats[&0].1, ["  Assign(F, Stem + '.' + A0);"]);
        assert_eq!(e.ctx.chain_temps, [(388, 1)]);
    }

    #[test]
    fn text_assign_requires_text_helper_and_local_string() {
        let mut e = scan(&[&[0x8d, 0xbe, 0x70, 0xfe, 0x16, 0x57, 0x8d, 0xbe, 0x70, 0xff, 0x16, 0x57,
            0x9a, 3, 0, 1, 0, 0xbf, 0, 4, 0x0e, 0x57, 0x9a, 4, 0, 1, 0, 0x9a, 6, 0, 1, 0]]);
        e.ctx.frame_locals.insert(144, ("Stem".into(), "string".into()));
        e.ctx.frame_caps.insert(144, 8);
        e.ctx.record_text.insert(0x400, b".txt".to_vec());
        assert_eq!(e.attempt_assign(0), RowVerdict::Next);
        assert!(e.ctx.chain_temps.is_empty());
        e.ctx.frame_locals.insert(128, ("F".into(), "text".into()));
        assert_eq!(e.attempt_assign(0), RowVerdict::Commit(15));
        assert_eq!(e.found.flats[&0].1, ["  Assign(F, Stem + '.txt');"]);
        assert_eq!(e.ctx.chain_temps, [(400, 1)]);
    }

    #[test]
    fn incomplete_filename_declines() {
        let mut e = scan(&[&[0x8d, 0xbe, 0x7c, 0xfe, 0x16, 0x57]]);
        assert_eq!(e.attempt_assign(0), RowVerdict::Next);
    }

    #[test]
    fn assign_from_parent_requires_a_visible_string() {
        let mut e = scan(&[&[0x8d, 0xbe, 0x7c, 0xfe, 0x16, 0x57,
            0x8b, 0x7e, 4, 0x81, 0xc7, 0x00, 0xff, 0x16, 0x57,
            0x9a, 3, 0, 1, 0, 0xbf, 0, 4, 0x0e, 0x57, 0x9a, 4, 0, 1, 0, 0x9a, 5, 0, 1, 0]]);
        e.ctx.spans = vec![0];
        e.ctx.record_text.insert(0x400, b".bin".to_vec());
        e.ctx.slots.push(crate::model::ParamSlotMirror {
            offset: 4, size: 2, is_var: false, typename: "Word".into(), capacity: None,
            is_link: true, is_result: false,
        });
        assert_eq!(e.attempt_assign(0), RowVerdict::Next);
        assert!(e.ctx.chain_temps.is_empty());
        e.ctx.outer_frames.insert(0, crate::nested::frame_of(&[("L256".into(), "string[8]".into(), 9)]));
        assert_eq!(e.attempt_assign(0), RowVerdict::Commit(16));
        assert_eq!(e.found.flats[&0].1, ["  Assign(F, L256 + '.bin');"]);
        assert_eq!(e.ctx.chain_temps, [(388, 1)]);
    }

    #[test]
    fn assign_claims_the_filename_temporary() {
        let mut e = scan(&[&[0x8d, 0xbe, 0x7c, 0xfe, 0x16, 0x57, 0xbf, 0, 3, 0x1e, 0x57,
            0x9a, 3, 0, 1, 0, 0xbf, 0, 4, 0x0e, 0x57, 0x9a, 4, 0, 1, 0, 0x9a, 5, 0, 1, 0]]);
        e.ctx.variables.insert(0x300, ("Base".into(), "string".into()));
        e.ctx.record_text.insert(0x400, b".bin".to_vec());
        assert!(matches!(e.attempt_assign(0), RowVerdict::Commit(15)));
        assert_eq!(e.found.flats[&0].1, ["  Assign(F, Base + '.bin');"]);
        assert_eq!(e.ctx.chain_temps, [(388, 1)]);
    }
}
