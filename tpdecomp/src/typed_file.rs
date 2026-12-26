//! A typed transfer keeps the file pointer on the stack until ADD SP,4.
//! Use absolute views so the sized open and existing field accesses retain
//! their declarations, even when the component spans several DS variables.
use crate::s1a;
use crate::s1b::{Engine, RowVerdict};
use crate::s1b_help;

impl Engine {
    /// Require one consistent component size and a straight-line open
    /// before the transfer. The RTL offsets alone do not identify System.
    fn frame_component_size(&self, file: i64, pos: i64) -> Option<i64> {
        let mut size = None;
        let mut opened = false;
        for (i, ins) in self.insns.iter().enumerate() {
            if ins.raw.first() != Some(&0x8d) { continue }
            let Some((offset, _, bytes, _)) =
                s1a::reset_rewrite_sized_call(&self.insns, i as i64, &self.helper_names)
            else { continue };
            if offset != file { continue }
            let open = self.insns.get(i..i + 5)?;
            if !(1..=32767).contains(&bytes) || size.is_some_and(|prior| prior != bytes)
                || s1b_help::push_immediate(&open[3]) != Some(bytes)
                || !s1a::runtime_calls(open, self.ctx.system_seg) || !open[4].reloc
                || open[4].raw.len() != 5
                || open.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
            {
                return None;
            }
            size = Some(bytes);
            if i + 5 <= pos as usize && self.insns[..i].iter().all(|ins| ins.branch_target.is_none()) {
                opened = true;
            }
        }
        size.filter(|_| opened)
    }

    pub(super) fn typed_frame_transfer(&mut self, pos: i64) -> Option<RowVerdict> {
        let span = self.insns.get(pos as usize..)?.get(..8)?;
        let call = &span[6];
        if !self.ctx.g_plus || self.ctx.system_seg.is_none() || !call.reloc || call.raw.len() != 5
            || span[7].raw != [0x83, 0xc4, 4] || span[7].reloc
        {
            return None;
        }
        let verb = if self.is_helper(call, "file_read_typed") { "Read" }
            else if self.is_helper(call, "file_write_typed") { "Write" }
            else { return None };
        let ("frame", file, _) = s1a::block_far_ptr(span, 0)? else { return None };
        let ("global", at, _) = s1a::block_far_ptr(span, 3)? else { return None };
        if file > -128 || -file > self.ctx.sub_sp || (file < -128) != (span[0].raw.len() == 4)
            || self.standard_files.contains(&file)
            || span.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
            || span.iter().any(|i| self.ctx.unlifted_sites.contains(&i.addr))
        {
            return None;
        }
        let stop = self.take_rtl(pos, span[7].end() - span[0].addr)?;
        let local = s1b_help::untyped_file_name(&self.ctx, file)?;
        let size = self.frame_component_size(file, pos)?;
        let end = at + size;
        if end > 0x10000 { return None }
        let anchor = if let Some((name, width)) = self.ctx.arrays.get(&at) {
            if *width < size { return None }
            name.clone()
        } else {
            let entry = self.ctx.variables.get(&at)?;
            // A split record needs a named base and evidence that DS
            // storage extends to its last byte. Never alias an expression.
            if !self.ctx.variables.contains_key(&(end - 1)) && !self.ctx.data_bases.contains_key(&end)
                && !self.ctx.data_bases.get(&at).and_then(|v| v.1).is_some_and(|width| width >= size)
            {
                return None;
            }
            s1b_help::var_text(&self.ctx, at, entry)
        };
        if !anchor.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.')) {
            return None;
        }
        let ty = format!("TBlock{size}");
        let stream = format!("Typed{}", -file);
        let block = format!("Block{at:04X}_{size}");
        let views = [
            (ty.clone(), format!("type:array[0..{}] of Byte", size - 1)),
            (stream.clone(), format!("file of {ty} absolute {local}")),
            (block.clone(), format!("{ty} absolute {anchor}")),
        ];
        if views.iter().any(|(name, view)| self.ctx.index_views.get(name).is_some_and(|old| old != view)) {
            return None;
        }
        self.ctx.index_views.extend(views);
        Some(self.commit_file_io(pos, stop, format!("  {verb}({stream}, {block});")))
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;
    use crate::model::HelperMirror;
    use crate::s1b::SpanCtx;
    use crate::s6::disassemble_rs;

    // TPC 7.0 {$G+,S-,I-}: Reset/Rewrite(L128, 52) with the two
    // absolute views below reproduced each 12-byte open and 18-byte
    // transfer after rebasing the System calls and the DS address.
    fn sample(write: bool) -> (Engine, i64) {
        let image = &include_bytes!("../../corpus/DIGIWARR.EXE")[0x14f0..];
        let (start, at, end, frame) = if write {
            (0x112c, 0x1157, 0x1193, 128)
        } else {
            (0x0f1c, 0x0fa2, 0x1119, 642)
        };
        let body = &image[start..end];
        let relocs = body.windows(5).enumerate().filter_map(|(i, w)| {
            (w[0] == 0x9a && w[3..] == [0x34, 0x1a]).then_some((start + i + 3) as i64)
        }).collect();
        let insns = disassemble_rs(body, start as i64, &relocs);
        let pos = insns.iter().position(|ins| ins.addr == at).unwrap();
        let helpers = crate::helpers::runtime_shape_offsets(&image[0x1a340..0x1b000]);
        let ctx = SpanCtx {
            body_start: start as i64, body_end: end as i64, sub_sp: frame,
            system_seg: Some(0x1a34), rtl_safe: true, g_plus: true, io_bare: true,
            helpers: helpers.into_iter().map(|(off, h)| (off, HelperMirror {
                name: h.name, pops: h.pops, framed: h.framed, note: h.note,
            })).collect(),
            variables: [(0x4a6, ("B04A6".into(), "shortint".into())),
                        (0x4d9, ("B04D9".into(), "shortint".into()))].into(),
            frame_locals: [(128, ("L128".into(), "file".into()))].into(),
            ..Default::default()
        };
        (Engine::new(insns, ctx, false), pos as i64)
    }

    #[test]
    fn frame_file_and_ds_fields_keep_their_storage() {
        for (write, verb) in [(false, "Read"), (true, "Write")] {
            let (mut e, pos) = sample(write);
            assert_eq!(e.attempt_blockrw(pos), RowVerdict::Commit(pos + 8));
            let start = e.insns[pos as usize].addr;
            assert_eq!(e.found.flats[&start].1, [format!("  {verb}(Typed128, Block04A6_52);")]);
            let mut locals = vec![("L128".into(), "file".into(), 128)];
            locals.extend(e.ctx.index_views.into_iter().map(|(name, ty)| (name, ty, 0)));
            let mut lines = Vec::new();
            crate::unit_text::emit_locals(&mut lines, &locals);
            assert_eq!(lines, [
                "type", "  TBlock52 = array[0..51] of Byte;", "var", "  L128: file;",
                "  Typed128: file of TBlock52 absolute L128;",
                "  Block04A6_52: TBlock52 absolute B04A6;",
            ]);
        }
    }

    #[test]
    fn named_array_uses_its_base_and_the_open_size() {
        let (mut e, pos) = sample(true);
        e.insns[10].raw[1] = 3;
        e.ctx.io_bare = false;
        e.ctx.variables.clear();
        e.ctx.arrays.insert(0x4a6, ("Buffer".into(), 5));
        assert_eq!(e.attempt_blockrw(pos), RowVerdict::Commit(pos + 8));
        assert_eq!(e.ctx.index_views["Block04A6_3"], "TBlock3 absolute Buffer");
        assert_eq!(e.found.flats[&0x1157].1, [
            "  {$I-}", "  Write(Typed128, Block04A6_3);", "  {$I+}",
        ]);
    }

    #[test]
    fn require_consistent_open_closed_transfer_and_visible_storage() {
        for case in 0..8 {
            let (mut e, pos) = sample(true);
            let p = pos as usize;
            match case {
                0 => e.insns[p + 6].far_call = Some((1, 0xad1)),
                1 => e.insns[11].far_call = Some((1, 0xa1e)),
                2 => e.insns[p + 7].raw[2] = 8,
                3 => { e.label_addrs.insert(e.insns[p + 3].addr); }
                4 => { e.ctx.variables.shift_remove(&0x4d9); }
                5 => e.ctx.g_plus = false,
                6 => e.ctx.sub_sp = 126,
                _ => {
                    let mut other = e.insns[7..12].to_vec();
                    other[3].raw[1] = 17;
                    e.insns.extend(other);
                }
            }
            assert_eq!(e.typed_frame_transfer(pos), None, "case {case}");
            assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty() && e.ctx.i_minus.is_empty());
        }
    }
}
