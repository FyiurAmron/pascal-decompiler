//! G+ file arguments selected from a record array by a Byte counter.
use super::{Engine, RowVerdict, s1a, s1b_help};

impl Engine {
    // Unit procedures do not run the general composition pass. Restrict its
    // use here to the complete file, scratch, source, copy, suffix, append,
    // Assign sequence. Composition validates the strings and claims scratch.
    pub(super) fn assign_concat(&mut self, pos: i64) -> Option<RowVerdict> {
        if !self.ctx.g_plus || !self.ctx.allow_temps {
            return None;
        }
        let v = self.insns.get(pos as usize..pos as usize + 15)?;
        let (file, _) = crate::m1::text_file_arm(v, 0)?;
        let assign = if s1b_help::text_file_name(&self.ctx, file).is_some() {
            "file_assign"
        } else {
            s1b_help::untyped_file_name(&self.ctx, file)?;
            "file_assign_untyped"
        };
        if s1a::string_ptr_arm(v, 3)?.0 != "ss"
            || !matches!(s1a::string_ptr_arm(v, 6)?.0, "ds" | "ss")
            || !self.is_helper(&v[9], "str_copy")
            || s1a::string_ptr_arm(v, 10)?.0 != "cs"
            || !self.is_helper(&v[13], "str_append")
            || !self.is_helper(&v[14], assign)
            || self.take_rtl(pos, v[14].end() - v[0].addr)? != pos + 15
        {
            return None;
        }
        Some(self.attempt_compose(pos))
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
            (6, "file_assign", 8)] {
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
