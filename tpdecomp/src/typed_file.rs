//! A typed transfer keeps the file pointer on the stack until ADD SP,4.
//! Use absolute views so the sized open and existing field accesses retain
//! their declarations, even when the component spans several DS variables.
use crate::s1a;
use crate::s1b::{Engine, RowVerdict};
use crate::s1b_help;

impl Engine {
    // Inside a saved WITH, TPC reuses the record pointer for both the
    // subscript and the destination. A separate pointer view reloads ES:DI.
    pub(crate) fn saved_record_transfer(&mut self, pos: i64, depth: i64) -> Option<()> {
        let code = self.insns.get(pos as usize..pos as usize + 15)?;
        let ("frame", file, _) = s1a::block_far_ptr(code, 0)? else { return None };
        let pointer = self.far_base(pos + 3)?;
        let (index, bias, end) = self.far_address_at(&pointer, pos + 4)?;
        if pointer.offset != -depth || end != pos + 11 || !(0..32767).contains(&index)
            || !(-2..=0).contains(&bias) || code[11].raw != [6] || code[12].raw != [0x57]
            || code[14].raw != [0x83, 0xc4, 4] || !code[13].reloc
            || code[1..].iter().any(|i| self.label_addrs.contains(&i.addr) || self.jumpers.contains_key(&i.addr))
            || self.standard_files.contains(&file) || self.frame_component_size(file, pos, true)? != 3
            || self.take_rtl(pos, code[14].end() - code[0].addr)? != pos + 15
        { return None }
        let verb = self.typed_transfer_verb(&code[13])?;
        let name = s1b_help::untyped_file_name(&self.ctx, file)?;
        let stream = format!("Typed{}", -file);
        let views = [
            ("TBlock3".to_owned(), "type:array[0..2] of Byte".to_owned()),
            (stream.clone(), format!("file of TBlock3 absolute {name}")),
        ];
        if views.iter().any(|(n, t)| self.ctx.index_views.get(n).is_some_and(|old| old != t)) {
            return None;
        }
        let (prefix, low) = match bias {
            -2 => ("Prefix: Byte; ", 1),
            -1 => ("Prefix: Word; ", 1),
            _ => ("", 0),
        };
        let fields = self.ctx.index_views.get_mut("TByteFields")?;
        let ty = fields.strip_suffix(" end")?;
        let tag = ty.lines().count() - 1;
        *fields = format!("{ty};\n    {tag}:({prefix}Rows: array[{low}..255] of TBlock3) end");
        self.ctx.index_views.extend(views);
        let at = self.ctx.index_views.get_index_of("TBlock3")?;
        self.ctx.index_views.move_index(at, 0);
        self.commit_file_io(pos, pos + 15, format!("  {verb}({stream}, Rows[Cells[{index}]]);"));
        Some(())
    }

    /// Require one consistent component size and a straight-line open
    /// before the transfer. The RTL offsets alone do not identify System.
    fn frame_component_size(&self, file: i64, pos: i64, allow_bypass: bool) -> Option<i64> {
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
            // An early exit may bypass the open and the entire transfer loop.
            if i + 5 <= pos as usize && self.insns[..i].iter().all(|ins| {
                ins.branch_target.is_none_or(|t| allow_bypass && (t <= open[0].addr || t > self.insns[pos as usize].addr))
            }) {
                opened = true;
            }
        }
        size.filter(|_| opened)
    }

    fn typed_transfer_verb(&self, call: &crate::s6::MInsn) -> Option<&'static str> {
        if self.is_helper(call, "file_read_typed") { Some("Read") }
        else if self.is_helper(call, "file_write_typed") { Some("Write") }
        else { None }
    }

    pub(super) fn typed_frame_transfer(&mut self, pos: i64) -> Option<RowVerdict> {
        if let Some(hit) = self.typed_matrix_transfer(pos) { return Some(hit); }
        let code = self.insns.get(pos as usize..)?;
        let indexed = code.get(3)?.raw.first() == Some(&0x8a);
        let span = code.get(..if indexed { 14 } else { 8 })?;
        let call = &span[span.len() - 2];
        let cleanup = span.last()?;
        if !self.ctx.g_plus || self.ctx.system_seg.is_none() || !call.reloc || call.raw.len() != 5
            || cleanup.raw != [0x83, 0xc4, 4] || cleanup.reloc
            || span[..span.len() - 2].iter().any(|i| i.reloc)
        {
            return None;
        }
        let verb = self.typed_transfer_verb(call)?;
        let ("frame", file, _) = s1a::block_far_ptr(span, 0)? else { return None };
        if file > -128 || -file > self.ctx.sub_sp || (file < -128) != (span[0].raw.len() == 4)
            || self.standard_files.contains(&file)
            || span.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
            || span.iter().any(|i| self.ctx.unlifted_sites.contains(&i.addr))
        {
            return None;
        }
        let stop = self.take_rtl(pos, cleanup.end() - span[0].addr)?;
        let local = s1b_help::untyped_file_name(&self.ctx, file)?;
        let size = self.frame_component_size(file, pos, indexed)?;
        let ty = format!("TBlock{size}");
        let stream = format!("Typed{}", -file);
        let (block, view, argument) = if indexed {
            self.indexed_frame_block(&span[3..12], size, &ty)?
        } else {
            let ("global", at, _) = s1a::block_far_ptr(span, 3)? else { return None };
            let anchor = self.global_block_anchor(at, size)?;
            let block = format!("Block{at:04X}_{size}");
            (block.clone(), format!("{ty} absolute {anchor}"), block)
        };
        let views = [
            (ty.clone(), format!("type:array[0..{}] of Byte", size - 1)),
            (stream.clone(), format!("file of {ty} absolute {local}")),
            (block, view),
        ];
        if views.iter().any(|(name, view)| self.ctx.index_views.get(name).is_some_and(|old| old != view)) {
            return None;
        }
        self.ctx.index_views.extend(views);
        Some(self.commit_file_io(pos, stop, format!("  {verb}({stream}, {argument});")))
    }

    fn global_block_anchor(&self, at: i64, size: i64) -> Option<String> {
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
        Some(anchor)
    }

    // TPC G+ triples DI via SI and folds the one-based lower bound
    // into LEA. Require the sized open and the whole buffer to agree.
    fn indexed_frame_block(&self, code: &[crate::s6::MInsn], size: i64, ty: &str)
        -> Option<(String, String, String)>
    {
        let [load, widen, di, save, shift, add, lea, ss, push] = code else { return None };
        let ("local", id, 1) = s1a::index_counter_load(load)? else { return None };
        let (index, kind) = self.ctx.frame_locals.get(&id)?;
        if kind != "byte" || (id <= 128) != (load.raw.len() == 3) || size != 3
            || widen.raw != [0x30, 0xe4] || di.raw != [0x8b, 0xf8] || save.raw != [0x8b, 0xf7]
            || shift.raw != [0xd1, 0xe7] || add.raw != [1, 0xf7]
            || ss.raw != [0x16] || push.raw != [0x57]
        { return None }
        let disp = match lea.raw.as_slice() {
            &[0x8d, 0x7b, d] => i64::from(d as i8),
            &[0x8d, 0xbb, lo, hi] => i64::from(i16::from_le_bytes([lo, hi])),
            _ => return None,
        };
        let depth = -disp - size;
        let (anchor, bytes) = self.ctx.frame_buffers.get(&depth)?;
        if (disp >= -128) != (lea.raw.len() == 3) || depth > self.ctx.sub_sp
            || *bytes > depth || bytes % size != 0 || !(2..=255).contains(&(bytes / size))
        { return None }
        let block = format!("Blocks{depth}_{size}");
        let view = format!("array[1..{}] of {ty} absolute {anchor}", bytes / size);
        let argument = format!("{block}[{index}]");
        Some((block, view, argument))
    }

    fn typed_matrix_transfer(&mut self, pos: i64) -> Option<RowVerdict> {
        let v = self.insns.get(pos as usize..)?.get(..17)?;
        if !self.ctx.g_plus || v[16].raw != [0x83, 0xc4, 4] || !self.has_link()
            || !v[15].reloc
            || self.ctx.system_seg.is_none() || v[4].raw != [0x30, 0xe4]
            || v[5].raw != [0x8b, 0xd0] || v[7].raw != v[4].raw
            || v[9].raw != [0x8b, 0x7e, 4] || v[10].raw != [3, 0xf8]
            || v[11].raw != [3, 0xfa] || v[13].raw != [0x16] || v[14].raw != [0x57]
            || v.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
            || v.iter().any(|i| self.ctx.unlifted_sites.contains(&i.addr))
            || v[..15].iter().any(|i| i.reloc) || v[16].reloc
        { return None }
        let verb = self.typed_transfer_verb(&v[15])?;
        let ("frame", file, 3) = s1a::block_far_ptr(v, 0)? else { return None };
        let &[0x6b, 0xc0, pitch @ 4..=127] = v[8].raw.as_slice() else { return None };
        let &[0x81, 0xc7, lo, hi] = v[12].raw.as_slice() else { return None };
        let depth = -i64::from(i16::from_le_bytes([lo, hi]));
        if depth <= 128 || pitch.is_power_of_two() || file > -128 || -file > self.ctx.sub_sp
            || self.standard_files.contains(&file) || self.frame_component_size(file, pos, true)? != 1
        { return None }
        // A grid inside anonymous parent padding has no standalone
        // declaration. Keep the prefix in a local absolute view.
        let key = self.unit_matrix_key(1, (depth, pitch.into()));
        let (matrix, alias) = if let Some((_, name)) = &key {
            (name.clone(), None)
        } else {
            let grid = self.byte_grid_view(1, depth, pitch.into())?;
            (grid.expression, Some((grid.name, grid.declaration)))
        };
        let index = |at: usize| {
            let ("local", id, 1) = s1a::index_counter_load(&v[at])? else { return None };
            let (name, kind) = self.ctx.frame_locals.get(&id)?;
            (kind == "byte").then_some(name)
        };
        let stream = format!("Typed{}", -file);
        let view = format!("file of Byte absolute {}", s1b_help::untyped_file_name(&self.ctx, file)?);
        if self.ctx.index_views.get(&stream).is_some_and(|old| old != &view) { return None }
        let line = format!("  {verb}({stream}, {matrix}[{}, {}]);", index(6)?, index(3)?);
        let stop = self.take_rtl(pos, v[16].end() - v[0].addr)?;
        self.ctx.index_views.insert(stream, view);
        self.ctx.index_views.extend(alias);
        self.found.array_refs.extend(key);
        Some(self.commit_file_io(pos, stop, line))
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

    fn unit_sample(unit: usize, start: usize, end: usize, at: i64)
        -> (Vec<crate::s6::MInsn>, SpanCtx, i64)
    {
        let (sample, _) = sample(true);
        let image = &include_bytes!("../../corpus/DIGIWARR.EXE")[0x14f0 + unit..];
        let body = &image[start..end];
        let relocs = body.windows(5).enumerate().filter_map(|(i, w)| {
            (w[0] == 0x9a && w[3..] == [0x34, 0x1a]).then_some((start + i + 3) as i64)
        }).collect();
        let insns = disassemble_rs(body, start as i64, &relocs);
        let pos = insns.iter().position(|i| i.addr == at).unwrap() as i64;
        let mut ctx = sample.ctx;
        ctx.body_start = start as i64;
        ctx.body_end = end as i64;
        (insns, ctx, pos)
    }

    fn matrix_sample(unit: usize, start: usize, end: usize, at: i64) -> (Engine, i64) {
        let (insns, mut ctx, pos) = unit_sample(unit, start, end, at);
        ctx.sub_sp = 396;
        ctx.spans = vec![0, ctx.body_start];
        ctx.nested_owners.insert(ctx.body_start, 0);
        ctx.slots.push(crate::model::ParamSlotMirror {
            offset: 4, size: 2, typename: "Word".into(), capacity: None,
            is_link: true, is_result: false, is_var: false,
        });
        (Engine::new(insns, ctx, false), pos)
    }

    #[test]
    fn indexed_transfer_requires_complete_rows_and_matching_open() {
        for case in 0..6 {
            let (insns, mut ctx, pos) = unit_sample(0xc6b0, 0x26fd, 0x2897, 0x283d);
            ctx.sub_sp = 6646;
            ctx.frame_locals = [(6646, ("F".into(), "file".into())),
                (767, ("I".into(), "byte".into()))].into();
            ctx.frame_buffers.insert(762, ("Data".into(), 750));
            let mut e = Engine::new(insns, ctx, false);
            let p = pos as usize;
            match case {
                0 => e.ctx.frame_buffers.get_mut(&762).unwrap().1 -= 1,
                1 => e.insns[p + 9].raw[2] += 1,
                2 => e.insns[p + 8].raw[1] = 0xf0,
                3 => e.insns.iter_mut().find(|i| i.raw == [0x6a, 3]).unwrap().raw[1] = 4,
                4 => { e.label_addrs.insert(e.insns[p + 3].addr); }
                _ => {
                    assert_eq!(e.attempt_blockrw(pos), RowVerdict::Commit(pos + 14));
                    assert_eq!(e.found.flats[&0x283d].1, ["  Write(Typed6646, Blocks762_3[I]);"]);
                    assert_eq!(e.ctx.index_views["Blocks762_3"], "array[1..250] of TBlock3 absolute Data");
                    assert_eq!(e.ctx.index_views["Typed6646"], "file of TBlock3 absolute F");
                    continue;
                }
            }
            assert_eq!(e.typed_frame_transfer(pos), None, "case {case}");
            assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }

    #[test]
    fn typed_read_inside_parent_padding() {
        let (mut e, pos) = matrix_sample(0x1760, 0x8ff, 0xa12, 0x9a5);
        e.ctx.sub_sp = 386;
        e.ctx.frame_locals.insert(129, ("I".into(), "byte".into()));
        let owner = e.ctx.body_start;
        e.ctx.outer_buffers.insert(owner, [(4600, ("Pad2".into(), 2919))].into());
        assert_eq!(e.typed_matrix_transfer(pos), None);
        assert!(e.ctx.index_views.is_empty());
        e.ctx.frame_locals.insert(130, ("J".into(), "byte".into()));
        assert_eq!(e.attempt_blockrw(pos), RowVerdict::Commit(pos + 17));
        assert_eq!(e.found.flats[&0x9a5].1, ["  Read(Typed128, OuterGrid4182x50.Rows[I, J]);"]);
        assert!(e.ctx.index_views["OuterGrid4182x50"].ends_with("absolute Pad2"));
        assert!(e.found.array_refs.is_empty());
    }

    fn check_matrix_transfer(start: usize, end: usize, at: i64, verb: &str) {
        let (mut e, pos) = matrix_sample(0xc6b0, start, end, at);
        e.ctx.unit_arrays.entry(0).or_default().2.insert((4172, 50), "Grid".into());
        e.ctx.frame_locals = [(138, ("F".into(), "file".into())),
            (139, ("I".into(), "byte".into()))].into();
        assert_eq!(e.typed_matrix_transfer(pos), None);
        assert!(e.ctx.index_views.is_empty());
        e.ctx.frame_locals.insert(140, ("J".into(), "byte".into()));
        assert_eq!(e.attempt_blockrw(pos), RowVerdict::Commit(pos + 17));
        assert_eq!(e.found.flats[&at].1, [format!("  {verb}(Typed138, Grid[I, J]);")]);
        assert_eq!(e.ctx.index_views["Typed138"], "file of Byte absolute F");
    }

    #[test]
    fn matrix_transfers_require_visible_byte_indices() {
        check_matrix_transfer(0x5cce, 0x5e8f, 0x5e19, "Write");
        check_matrix_transfer(0x6bfc, 0x6d8a, 0x6d1a, "Read");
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
