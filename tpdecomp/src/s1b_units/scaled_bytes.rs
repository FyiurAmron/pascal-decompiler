//! One-based byte buffers, including a pointer selected from a record table.
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::{imul_immediate, widen_name, ImulSource};
use crate::s6::MInsn;

fn word(lo: u8, hi: u8) -> i64 {
    u16::from_le_bytes([lo, hi]).into()
}

impl Engine {
    fn limit_view(&self, base: i64, stride: i64) -> Option<(String, String)> {
        if !(6..=127).contains(&stride) || stride % 2 != 0 || (stride as u64).is_power_of_two()
            || base + 256 * stride > 65536 { return None; }
        let anchor = widen_name(&self.ctx, "global", base - 2, &["pointer"])?;
        let name = format!("Limits{base:04X}");
        let view = format!("array[0..255] of packed record Pad: Word; N: Integer; Tail: array[1..{}] of Byte end absolute {anchor}", stride - 4);
        if self.ctx.index_views.get(&name).is_some_and(|old| old != &view) { return None; }
        Some((name, view))
    }

    // Load the count from the table, reject nonpositive sizes and cap
    // the payload after subtracting the header. Check that the replacement
    // count is exactly the maximum payload plus that same header.
    pub(super) fn bounded_table_count(&mut self, pos: i64) -> Option<i64> {
        let v = self.insns.get(pos as usize..pos as usize + 12)?;
        if v[0].raw.first() != Some(&0x8a) || v[1].raw != [0x30, 0xe4] { return None; }
        let (index, stride) = self.buffer_index(v)?;
        let &[0x8b, 0x85, lo, hi] = v[3].raw.as_slice() else { return None };
        let &[0x89, 0x86, a, b] = v[4].raw.as_slice() else { return None };
        let &[0x2d, c, d] = v[8].raw.as_slice() else { return None };
        let &[0x3d, e, f] = v[9].raw.as_slice() else { return None };
        let &[0xc7, 0x86, g, h, i, j] = v[11].raw.as_slice() else { return None };
        let depth = 65536 - word(a, b);
        let (header, limit, cap) = (word(c, d), word(e, f), word(i, j));
        if !(129..=32768).contains(&depth) || (a, b) != (g, h) || header < 3 || limit < 128
            || cap != header + limit || cap > 32767 || v[5].raw != [0x83, 0xbe, a, b, 0]
            || v[6].raw.first() != Some(&0x7e) || v[7].raw != [0x8b, 0x86, a, b]
            || v[10].raw != [0x7e, 6] || v[10].branch_target? != v[11].end()
            || v[6].branch_target? <= v[11].end() || v.iter().any(|i| i.reloc) { return None; }
        let (name, view) = self.limit_view(word(lo, hi), stride)?;
        let n = widen_name(&self.ctx, "local", depth, &["word"])?;
        let load = format!("  {n} := {name}[{index}].N;");
        let clamp = format!("  if Integer({n}) - {header} > {limit} then {n} := {cap};");
        if load.len() > STATEMENT_CAP || clamp.len() > STATEMENT_CAP { return None; }
        let stop = self.straight_group(pos, 12)?;
        let (first, test, body, end) = (v[0].addr, v[5].addr, v[7].addr, v[11].end());
        let guard = ("local".into(), depth, 0, true, 2, "jle".into(), v[6].branch_target?, body - test);
        self.commit_cond(Some(guard), pos + 5, Some(&format!("Integer({n}) > 0")))?;
        self.ctx.index_views.insert(name, view);
        self.found.flats.insert(first, (test, vec![load]));
        self.found.flats.insert(body, (end, vec![clamp]));
        self.consumed.extend(pos..stop);
        Some(stop)
    }

    // Both tests use signed comparisons even when the frame recovered
    // the counters as Word. The first skip crosses an explicit near exit.
    pub(super) fn indexed_limit_loop(&mut self, pos: i64) -> Option<i64> {
        let v = self.insns.get(pos as usize..pos as usize + 9)?;
        let &[0x8a, 0x46, p @ 4..=127] = v[0].raw.as_slice() else { return None };
        let (7, ImulSource::Register(0), stride) = imul_immediate(&v[2])? else { return None };
        let &[0x8b, 0x85, lo, hi] = v[3].raw.as_slice() else { return None };
        let &[0x3b, 0x46, a @ 128..=255] = v[4].raw.as_slice() else { return None };
        let &[0x81, 0x7e, b @ 128..=255, c, d] = v[7].raw.as_slice() else { return None };
        let exit = v[8].branch_target?;
        if v[1].raw != [0x98] || v[5].raw != [0x7d, 3] || v[5].branch_target != Some(v[7].addr)
            || v[6].raw.first() != Some(&0xe9) || v[6].branch_target != Some(exit)
            || v[8].raw.first() != Some(&0x7d) || exit - v[6].end() < 127
            || v.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr)) { return None; }
        let (name, view) = self.limit_view(word(lo, hi), stride)?;
        let index = widen_name(&self.ctx, "param", p.into(), &["byte"])?;
        let counter = |d: u8| widen_name(&self.ctx, "local", 256 - i64::from(d), &["word"]);
        let bound = i16::from_le_bytes([c, d]);
        if bound <= 127 { return None; }
        let text = format!("({name}[ShortInt({index})].N >= Integer({})) and (Integer({}) < {bound})",
            counter(a)?, counter(b)?);
        let stop = self.commit_while_body(pos, &text, exit, v[8].end() - v[0].addr)?;
        self.ctx.index_views.insert(name, view);
        Some(stop)
    }

    pub(super) fn add_word_parameter(&mut self, pos: i64) -> Option<i64> {
        let [load, add, store] = self.insns.get(pos as usize..pos as usize + 3)? else { return None };
        let &[0x8b, 0x46, a @ 128..=255] = load.raw.as_slice() else { return None };
        let &[3, 0x46, p @ 4..=127] = add.raw.as_slice() else { return None };
        let &[0x89, 0x46, b @ 128..=255] = store.raw.as_slice() else { return None };
        let param = widen_name(&self.ctx, "param", p.into(), &["word"])?;
        let local = |d: u8| widen_name(&self.ctx, "local", 256 - i64::from(d), &["word"]);
        let line = format!("  {} := {} + {param};", local(b)?, local(a)?);
        let stop = self.straight_group(pos, 3)?;
        self.commit_line(pos, stop, line)
    }

    fn indexed_byte_ptr(&self, code: &[MInsn]) -> Option<String> {
        let [index, ptr, add, ..] = code else { return None };
        let &[0x8b, 0x46, d @ 128..=255] = index.raw.as_slice() else { return None };
        let &[0xc4, 0x3e, lo, hi] = ptr.raw.as_slice() else { return None };
        if add.raw != [3, 0xf8] { return None; }
        let name = widen_name(&self.ctx, "global", word(lo, hi), &["pointer"])?;
        let index = widen_name(&self.ctx, "local", 256 - i64::from(d), &["word", "integer"])?;
        Some(format!("PByteBlock({name})^[{index}]"))
    }

    pub(super) fn scaled_bytes(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        if !matches!(code.first()?.raw.as_slice(), [0xa0, _, _] | [0x8b, 0x46, 128..=255]) {
            return None;
        }
        let local = |d: u8, kind| widen_name(&self.ctx, "local", 256 - i64::from(d), &[kind]);
        let mut views = vec![
            ("TByteBlock".to_owned(), "type:array[1..32767] of Byte".to_owned()),
            ("PByteBlock".to_owned(), "type:^TByteBlock".to_owned()),
        ];
        let (count, lines) = match code.first()?.raw.as_slice() {
            &[0x8b, 0x46, d @ 128..=255] => {
                let &[5, lo, hi] = code.get(1)?.raw.as_slice() else { return None };
                if code.get(2)?.raw != [0x8a, 0xd0] || code.get(6)?.raw != [0x26, 0x88, 0x55, 0xff] {
                    return None;
                }
                let dst = self.indexed_byte_ptr(&code[3..])?;
                let src = local(d, "integer")?;
                let bias = word(lo, hi);
                if !(3..=32767).contains(&bias) { return None; }
                (7, vec![format!("  {dst} := {src} + {bias};")])
            }
            &[0xa0, lo, hi] => {
                let v = code.get(..24)?;
                let gain = widen_name(&self.ctx, "global", word(lo, hi), &["byte"])?;
                let &[0x8b, 0x56, d @ 128..=255] = v[3].raw.as_slice() else { return None };
                let &[0x8a, 0x46, p @ 4..=127] = v[4].raw.as_slice() else { return None };
                let (7, ImulSource::Register(0), stride) = imul_immediate(&v[6])? else { return None };
                if v[1].raw != [0x30, 0xe4] || v[2].raw != [0x8b, 0xc8] || v[5].raw != [0x98]
                    || v[8].raw != [3, 0xfa] || v[9].raw != [0x26, 0x8a, 0x45, 0xff]
                    || v[10].raw != v[1].raw || v[11].raw != [0x8b, 0xd0]
                    || v[15].raw != v[9].raw || v[16].raw != v[1].raw || v[17].raw != [3, 0xc2]
                    || v[19].raw != [0xf7, 0xe1] || v[20].raw != [0x99] || v[22].raw != [0xf7, 0xf9]
                { return None; }
                let &[0x2d, a, b] = v[18].raw.as_slice() else { return None };
                let &[0xb9, c, e] = v[21].raw.as_slice() else { return None };
                let &[0x89, 0x46, target @ 128..=255] = v[23].raw.as_slice() else { return None };
                let (bias, divisor) = (word(a, b), word(c, e));
                if !(3..=32767).contains(&bias) || !(3..=32767).contains(&divisor)
                    || (divisor as u64).is_power_of_two() { return None; }
                let param = widen_name(&self.ctx, "param", p.into(), &["byte"])?;
                let (buffer, view) = self.record_buffer(&format!("ShortInt({param})"), stride, &v[7])?;
                views.extend(view);
                let left = self.indexed_byte_ptr(&v[12..])?;
                let right = buffer.strip_suffix('^')?;
                let index = local(d, "word")?;
                let dst = local(target, "integer")?;
                (24, vec![format!("  {dst} := ({left} + PByteBlock({right})^[{index}] - {bias})"),
                    format!("    * {gain} div {divisor};")])
            }
            _ => return None,
        };
        if lines.iter().any(|s| s.len() > STATEMENT_CAP)
            || views.iter().any(|(n, t)| self.ctx.index_views.get(n).is_some_and(|old| old != t))
            || code[..count].iter().any(|i| i.reloc) { return None; }
        let stop = self.straight_group(pos, count)?;
        self.found.flats.insert(code[0].addr, (code[count - 1].end(), lines));
        self.ctx.index_views.extend(views);
        self.consumed.extend(pos..stop);
        Some(stop)
    }
}
