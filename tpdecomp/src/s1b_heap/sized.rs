//! G+ sized heap calls. The byte count says
//! nothing about the pointee. Leave initialization and uses to other rows.
use super::address;
use crate::s1b::Engine;
use crate::s1b_help::{imul_immediate, push_immediate, shift_immediate, var_text, ImulSource};

struct Target {
    text: String,
    view: Option<(String, String)>,
}

impl Engine {
    // TPC evaluates the right factor first, then repeats the indexed
    // address after saving the low quotient byte in DL.
    pub(crate) fn scale_heap_byte(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.compose || !self.ctx.g_plus { return None; }
        let code = self.insns.get(pos as usize..pos as usize + 17)?;
        let (scope, factor, 1) = crate::s1a::index_counter_load(&code[0])? else { return None };
        let (space, index, 2) = crate::s1a::index_counter_load(&code[3])? else { return None };
        let &[0xc4, 0x3e, lo, hi] = code[4].raw.as_slice() else { return None };
        let &[0xb9, a, b] = code[10].raw.as_slice() else { return None };
        let divisor = address(a, b);
        if !(2..=32767).contains(&divisor) || (divisor as u16).is_power_of_two()
            || code[1].raw != [0x30, 0xe4] || code[2].raw != [0x8b, 0xd0]
            || code[5].raw != [0x03, 0xf8] || code[6].raw != [0x26, 0x8a, 0x45, 0xff]
            || code[7].raw != [0x30, 0xe4] || code[8].raw != [0xf7, 0xe2]
            || code[9].raw != [0x99] || code[11].raw != [0xf7, 0xf9]
            || code[12].raw != [0x8a, 0xd0] || code[16].raw != [0x26, 0x88, 0x55, 0xff]
            || (3..6).any(|i| code[i].raw != code[i + 10].raw)
            || code[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let factor = crate::s1b_help::widen_name(&self.ctx, scope, factor, &["byte"])?;
        let index = crate::s1b_help::widen_name(&self.ctx, space, index, &["word"])?;
        let base = address(lo, hi);
        let ptr = self.heap_buffer(base)?;
        let cell = format!("THeapBytes({ptr})[{index}]");
        let line = format!("  {cell} := {cell} * {factor} div {divisor};");
        if line.len() > crate::s1b::STATEMENT_CAP { return None; }
        let stop = self.straight_group(pos, code.len())?;
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    // LES reads the same four bytes that GetMem wrote. Only reuse a
    // split-word view if this procedure already declared it for that cell.
    pub(crate) fn heap_buffer(&self, offset: i64) -> Option<String> {
        let (name, anchor) = if offset < 0 {
            let depth = -offset;
            (format!("HeapL{depth}"), self.ctx.frame_locals.get(&depth)?.0.clone())
        } else {
            let entry = self.ctx.variables.get(&offset)?;
            (format!("HeapG{offset:04X}"), var_text(&self.ctx, offset, entry))
        };
        (self.ctx.index_views.get(&name)? == &format!("Pointer absolute {anchor}"))
            .then(|| format!("{name}^"))
    }

    fn heap_depth(&self, pos: i64, opcode: i64, reg: i64) -> Option<i64> {
        let depth = self.frame_disp(pos, opcode, reg)?;
        let width = if depth <= 128 { 3 } else { 4 };
        (self.insns[pos as usize].raw.len() == width).then_some(depth)
    }

    fn heap_cell(&self, pos: i64, release: bool) -> Option<Target> {
        let pair = self.insns.get(pos as usize..pos as usize + 2)?;
        let (lo, hi) = if release { (1, 0) } else { (0, 1) };
        let word = |kind: &str| matches!(kind, "word" | "integer");
        let (anchor, kind, adjacent, alias) = match (release, pair[lo].raw.as_slice(), pair[hi].raw.as_slice()) {
            (true, &[0xff, 0x36, a, b], &[0xff, 0x36, c, d])
            | (false, &[0xa3, a, b], &[0x89, 0x16, c, d]) => {
                let base = address(a, b);
                if address(c, d) != base + 2 || base > 0xfffc { return None; }
                let entry = self.ctx.variables.get(&base)?;
                (var_text(&self.ctx, base, entry), &entry.1, self.ctx.variables.get(&(base + 2)),
                    format!("HeapG{base:04X}"))
            }
            _ => {
                let (op, low, high) = if release { (0xff, 6, 6) } else { (0x89, 0, 2) };
                let depth = self.heap_depth(pos + lo as i64, op, low)?;
                if depth < 4 || self.heap_depth(pos + hi as i64, op, high)? != depth - 2 { return None; }
                let entry = self.ctx.frame_locals.get(&depth)?;
                (entry.0.clone(), &entry.1, self.ctx.frame_locals.get(&(depth - 2)), format!("HeapL{depth}"))
            }
        };
        if kind == "pointer" {
            return Some(Target { text: anchor, view: None });
        }
        // A pair of independently named words can still back a pointer.
        if !word(kind) || !word(&adjacent?.1) { return None; }
        Some(Target { text: alias.clone(), view: Some((alias, format!("Pointer absolute {anchor}"))) })
    }

    fn indexed_heap_cell(&self, pos: i64) -> Option<(Target, usize)> {
        let code = self.insns.get(pos as usize..)?;
        let [cx, bx, _, extend, scale, ..] = code else { return None };
        if cx.raw != [0x8b, 0xc8] || bx.raw != [0x8b, 0xda] || extend.raw != [0x30, 0xe4] {
            return None;
        }
        let depth = self.heap_depth(pos + 2, 0x8a, 0)?;
        let (index, kind) = self.ctx.frame_locals.get(&depth)?;
        if kind != "byte" { return None; }
        let (stride, store) = if scale.raw == [0x8b, 0xf8] {
            let shift = shift_immediate(code.get(5)?)?;
            if (shift.op, shift.width, shift.rm, shift.count) != ("shl", 2, 0xc7, 2) { return None; }
            (4, 6)
        } else {
            let (7, ImulSource::Register(0), stride) = imul_immediate(scale)? else { return None };
            if stride <= 4 || (stride as u64).is_power_of_two() { return None; }
            (stride, 5)
        };
        let &[0x89, 0x8d, a, b] = code.get(store)?.raw.as_slice() else { return None };
        let &[0x89, 0x9d, c, d] = code.get(store + 1)?.raw.as_slice() else { return None };
        let base = address(a, b);
        if address(c, d) != base + 2 { return None; }
        let count = store + 2;
        if let Some((_, step, tag, _)) = self.ctx.table_layouts.get(&base) {
            let (name, ty) = self.ctx.variables.get(&base)?;
            if *step != stride || tag != "pointer" || ty != "table" { return None; }
            let prefix = if self.ctx.local_tables.contains(&base) { "" } else { &self.ctx.prefix };
            return Some((Target { text: format!("{prefix}{name}[{index}]"), view: None }, count));
        }
        // A pointer vector can start inside a larger DS gap. Use the same
        // bounded view as indexed pointer reads, including the leading pad.
        if stride == 4 {
            if let Some((text, name, view)) = self.ds_index_view(base, stride, 1, index, "Pointer", false) {
                return Some((Target { text, view: Some((name, view)) }, count));
            }
        }
        // TPC folds the lower bound into the displacement. Try zero and
        // one as origins, requiring a named anchor in the first record.
        let (low, anchor, entry) = [0, 1].into_iter().find_map(|low| {
            let first = base + low * stride;
            self.ctx.variables.iter().filter(|(off, _)| {
                **off <= first && first - **off + 4 <= stride
            }).max_by_key(|(off, _)| **off).map(|(off, entry)| (low, *off, entry))
        })?;
        if anchor + (256 - low) * stride > 65536 { return None; }
        let before = base + low * stride - anchor;
        let after = stride - before - 4;
        let pad = |name: &str, n: i64| match n {
            0 => String::new(),
            1 => format!("{name}: Byte; "),
            2 => format!("{name}: Word; "),
            4 => format!("{name}: LongInt; "),
            _ => format!("{name}: array[1..{n}] of Byte; "),
        };
        let (element, field) = if stride == 4 {
            ("Pointer".to_owned(), "")
        } else {
            (format!("packed record {}P: Pointer; {}end", pad("A", before), pad("B", after)), ".P")
        };
        let name = format!("HeapTable{base:04X}");
        let anchor = var_text(&self.ctx, anchor, entry);
        let view = format!("array[{low}..255] of {element} absolute {anchor}");
        Some((Target { text: format!("{name}[{index}]{field}"), view: Some((name, view)) }, count))
    }

    pub(crate) fn sized_heap_statement(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        if !self.ctx.g_plus || code.len() < 4 { return None; }
        let (name, size, target, count) = match code[0].raw.first()? {
            0x69 | 0x6b | 0x8a | 0x8b | 0xa0 | 0xa1 => return self.ancestor_heap_load(pos),
            0x68 | 0x6a if self.helper_named(pos + 1, "getmem") => {
                let size = push_immediate(&code[0])? as u16;
                let (target, n) = if code[2].raw == [0x8b, 0xc8] {
                    self.indexed_heap_cell(pos + 2)?
                } else {
                    (self.heap_cell(pos + 2, false)?, 2)
                };
                ("GetMem", size, target, n + 2)
            }
            0xff if self.helper_named(pos + 3, "freemem") => {
                ("FreeMem", push_immediate(&code[2])? as u16, self.heap_cell(pos, true)?, 4)
            }
            _ => return None,
        };
        let stop = self.straight_group(pos, count)?;
        let line = format!("  {name}({}, {size});", target.text);
        if let Some((name, view)) = target.view {
            if format!("  {name}: {view};").len() > crate::s1b::STATEMENT_CAP { return None; }
            if self.ctx.index_views.get(&name).is_some_and(|old| old != &view) { return None; }
            self.ctx.index_views.insert(name, view);
        }
        self.consumed.extend(pos..stop);
        self.found.flats.insert(code[0].addr, (code[count - 1].end(), vec![line]));
        Some(stop)
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;
    use crate::{model::HelperMirror, s1b::SpanCtx, s6::disassemble_rs};

    fn engine(bytes: &[u8]) -> Engine {
        let mut ctx = SpanCtx { g_plus: true, system_seg: Some(16), rtl_safe: true,
            body_end: bytes.len() as i64, ..Default::default() };
        for (off, name, pops) in [(1, "getmem", 2), (2, "freemem", 6)] {
            ctx.helpers.insert(off, HelperMirror { name: name.into(), pops, framed: true, note: String::new() });
        }
        ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        ctx.frame_locals.insert(132, ("P".into(), "pointer".into()));
        Engine::new(disassemble_rs(bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn scaled_byte_store_recomputes_the_same_address() {
        let mut e = engine(&[
            0xa0, 0, 2, 0x30, 0xe4, 0x8b, 0xd0, 0x8b, 0x46, 0xfe, 0xc4, 0x3e, 0, 3,
            3, 0xf8, 0x26, 0x8a, 0x45, 0xff, 0x30, 0xe4, 0xf7, 0xe2, 0x99, 0xb9, 100, 0,
            0xf7, 0xf9, 0x8a, 0xd0, 0x8b, 0x46, 0xfe, 0xc4, 0x3e, 0, 3, 3, 0xf8,
            0x26, 0x88, 0x55, 0xff,
        ]);
        e.ctx.compose = true;
        e.ctx.variables.insert(512, ("Scale".into(), "byte".into()));
        e.ctx.variables.insert(768, ("Lo".into(), "integer".into()));
        e.ctx.frame_locals.insert(2, ("J".into(), "word".into()));
        e.ctx.index_views.insert("HeapG0300".into(), "Pointer absolute Lo".into());
        e.insns[14].raw[2] = 4;
        assert_eq!(e.scale_heap_byte(0), None);
        e.insns[14].raw[2] = 0;
        assert_eq!(e.scale_heap_byte(0), Some(17));
        assert_eq!(e.found.flats[&0].1,
            ["  THeapBytes(HeapG0300^)[J] := THeapBytes(HeapG0300^)[J] * Scale div 100;"]);
    }

    #[test]
    fn independent_deep_heap_calls_keep_unsigned_sizes() {
        let mut e = engine(&[
            0x68, 0, 0xfa, 0x9a, 1, 0, 16, 0, 0x89, 0x86, 0x7c, 0xff, 0x89, 0x96, 0x7e, 0xff,
            0xff, 0xb6, 0x7e, 0xff, 0xff, 0xb6, 0x7c, 0xff, 0x68, 0, 0xfa, 0x9a, 2, 0, 16, 0,
        ]);
        assert_eq!(e.sized_heap_statement(4), Some(8));
        assert_eq!(e.sized_heap_statement(0), Some(4));
        assert_eq!(e.found.flats[&0].1, ["  GetMem(P, 64000);"]);
        assert_eq!(e.found.flats[&16].1, ["  FreeMem(P, 64000);"]);
    }

    #[test]
    fn split_words_need_both_halves_and_no_interior_jump() {
        let mut e = engine(&[0x6a, 32, 0x9a, 1, 0, 16, 0, 0xa3, 0, 2, 0x89, 0x16, 2, 2]);
        e.ctx.variables.insert(512, ("Lo".into(), "integer".into()));
        assert_eq!(e.sized_heap_statement(0), None);
        e.ctx.variables.insert(514, ("Hi".into(), "integer".into()));
        e.jumpers.entry(7).or_default().push(0);
        assert_eq!(e.sized_heap_statement(0), None);
        assert!(e.ctx.index_views.is_empty());
        e.jumpers.clear();
        assert_eq!(e.sized_heap_statement(0), Some(4));
        assert_eq!(e.ctx.index_views["HeapG0200"], "Pointer absolute Lo");
    }

    #[test]
    fn staged_record_uses_folded_lower_bound() {
        let mut e = engine(&[
            0x68, 0xfc, 0x0f, 0x9a, 1, 0, 16, 0, 0x8b, 0xc8, 0x8b, 0xda, 0x8a, 0x86, 0x7f, 0xff,
            0x30, 0xe4, 0x6b, 0xf8, 10, 0x89, 0x8d, 0x4e, 0, 0x89, 0x9d, 0x50, 0,
        ]);
        e.ctx.frame_locals.insert(129, ("J".into(), "byte".into()));
        e.ctx.variables.insert(0x54, ("UnitOne.Base".into(), "pointer".into()));
        assert_eq!(e.sized_heap_statement(0), Some(9));
        assert_eq!(e.ctx.index_views["HeapTable004E"],
            "array[1..255] of packed record A: LongInt; P: Pointer; B: Word; end absolute UnitOne.Base");
    }

    #[test]
    fn staged_pointer_in_gap_requires_a_complete_cell() {
        let mut e = engine(&[
            0x6a, 32, 0x9a, 1, 0, 16, 0, 0x8b, 0xc8, 0x8b, 0xda, 0x8a, 0x46, 0xff,
            0x30, 0xe4, 0x8b, 0xf8, 0xc1, 0xe7, 2, 0x89, 0x8d, 16, 2, 0x89, 0x9d, 18, 2,
        ]);
        e.ctx.main_body = false;
        e.ctx.program_gaps.insert(512, 19);
        assert_eq!(e.sized_heap_statement(0), None);
        e.ctx.program_gaps.insert(512, 29);
        e.jumpers.entry(e.insns[8].addr).or_default().push(0);
        assert_eq!(e.sized_heap_statement(0), None);
        assert!(e.ctx.index_views.is_empty());
        e.jumpers.clear();
        assert_eq!(e.sized_heap_statement(0), Some(10));
        assert_eq!(e.found.flats[&0].1, ["  GetMem(Ptrs0210.A[I], 32);"]);
        assert_eq!(e.ctx.index_views["Ptrs0210"],
            "packed record P: array[1..16] of Byte;\n    A: array[0..2] of Pointer\n  end absolute F0200");
    }

    #[test]
    fn staged_pointer_needs_matching_scale_and_second_store() {
        for (scale, count, field) in [(&[0x6b, 0xf8, 10][..], 9, ".P"), (&[0x8b, 0xf8, 0xc1, 0xe7, 2][..], 10, "")] {
            let mut bytes = vec![0x68, 0x40, 11, 0x9a, 1, 0, 16, 0, 0x8b, 0xc8, 0x8b, 0xda, 0x8a, 0x46, 0xff, 0x30, 0xe4];
            bytes.extend_from_slice(scale);
            bytes.extend([0x89, 0x8d, 0, 2, 0x89, 0x9d, 2, 2]);
            let mut e = engine(&bytes);
            assert_eq!(e.sized_heap_statement(0), None);
            e.ctx.variables.insert(512, ("Base".into(), "pointer".into()));
            e.ctx.g_plus = false;
            assert_eq!(e.sized_heap_statement(0), None);
            e.ctx.g_plus = true;
            e.insns.last_mut().unwrap().raw[2] = 4;
            assert_eq!(e.sized_heap_statement(0), None);
            e.insns.last_mut().unwrap().raw[2] = 2;
            assert_eq!(e.sized_heap_statement(0), Some(count));
            assert_eq!(e.found.flats[&0].1, [format!("  GetMem(HeapTable0200[I]{field}, 2880);")]);
        }
    }
}
