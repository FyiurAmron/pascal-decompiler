//! Bounded Dos directory searches in nested G+ procedures. FindFirst and
//! FindNext identify the same packed record even when reads of Name split
//! its frame slot into a byte array, length byte and character storage.

use super::matrix_call::ss;
use crate::m1::{lea_str_arm, str_chain_arm};
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::{param_slot_name, pas_string_literal, push_immediate};
use crate::s6::MInsn;

impl crate::main_text::MainBundleSymbols {
    pub(crate) fn search_error_cell<'a>(
        &self, mut imports: impl Iterator<Item = &'a String>, blocks: &[crate::runtime_operands::StockData],
    ) -> Option<i64> {
        if !imports.any(|name| name.eq_ignore_ascii_case("Dos")) {
            return None;
        }
        let record = self.stock_records.as_ref()?.get("SearchRec")?;
        if record.size != 43 || !record.fields.iter().any(|(field, at, kind, cap)| {
            field == "Name" && *at == 30 && kind == "string" && *cap == Some(12)
        }) {
            return None;
        }
        blocks.iter().flat_map(|block| block.names())
            .find_map(|(off, (name, _))| (name == "DosError").then_some(off))
    }
}

impl Engine {
    fn search_call(&self, ins: &MInsn, name: &str) -> Option<i64> {
        let (seg, off) = ins.far_call?;
        let sig = self.ctx.sigs.get(&seg)?.get(&off)?;
        (ins.reloc && ins.id == crate::x86_ids::X86_INS_LCALL && sig.unit == "Dos" && sig.name == name
            && self.ctx.code_units.get(&seg)?.0 == "Dos"
            && self.ctx.entries.get(&seg)?.get(&off)? == name).then_some(seg)
    }

    pub(crate) fn directory_scan(&mut self, pos: i64) -> Option<i64> {
        let error = self.ctx.dos_error?;
        let v = self.insns.get(pos as usize..pos as usize + 27)?;
        if !self.ctx.g_plus || v[0].raw != [0x8b, 0x7e, 4] || v[1].raw != [0x31, 0xc0]
            || !v[9].reloc || !v[14].reloc
            || !self.ctx.rtl_safe || !self.ctx.allow_temps || !self.has_link()
            || !self.helper_named(pos + 9, "str_copy") || !self.helper_named(pos + 14, "str_append")
        {
            return None;
        }
        let count = ss(&v[2], 0x89, 0x45)?;
        let (counter, ty) = self.outer_local(count)?;
        let compared = match ty.as_str() {
            "integer" => counter.clone(),
            "word" => format!("Integer({counter})"),
            _ => return None,
        };
        let (temp, _) = lea_str_arm(v, 3)?;
        let ("lit", literal, _) = str_chain_arm(v, 6)? else { return None };
        let mask = pas_string_literal(self.ctx.record_text.get(&literal)?);
        let (suffix, kind) = self.outer_storage(self.outer_address_disp(pos + 10)?)?;
        let attr = push_immediate(&v[15])? as u16;
        let (depth, _) = lea_str_arm(v, 16)?;
        let (anchor, bytes) = self.ctx.frame_buffers.get(&depth)?;
        let dos = self.search_call(&v[19], "FindFirst")?;
        if kind != "string_copy" || self.ctx.slots.iter().enumerate().any(|(i, slot)| {
            !slot.is_link && !slot.is_result && param_slot_name(i as i64) == suffix
        }) || temp != self.ctx.sub_sp || temp - 256 < depth || *self.ctx.frame_ws.first()? > 1
            || *bytes != 30 || depth < 43 || self.scalar_local_text(30 - depth, &["byte"]).is_none()
            || self.straight_group(pos, 20)? != pos + 20
            || !self.temp_dead_slot(temp, pos, pos + 20)
        {
            return None;
        }

        // Both long exits skip the entire body including the FindNext
        // call and the back edge. The second test reloads the static link.
        let &[0x83, 0x3e, lo, hi, 0] = v[20].raw.as_slice() else { return None };
        let &[0x36, 0x81, 0xbd, dl, dh, bl, bh] = v[24].raw.as_slice() else { return None };
        let bound = i16::from_le_bytes([bl, bh]);
        let exit = v[22].branch_target?;
        let tail = *self.by_addr.get(&exit)? - 5;
        if i64::from(u16::from_le_bytes([lo, hi])) != error || v[21].raw != [0x74, 3]
            || v[22].raw.first() != Some(&0xe9) || v[23].raw != v[0].raw
            || i64::from(i16::from_le_bytes([dl, dh])) != count || bound < 128
            || v[25].raw != [0x7c, 3] || v[26].raw.first() != Some(&0xe9)
            || v[26].branch_target != Some(exit) || exit - v[26].end() <= 127
            || tail <= pos + 27 || v[20..].iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || self.straight_group(tail, 4)? != tail + 4
            || lea_str_arm(&self.insns, tail)?.0 != depth
            || self.search_call(&self.insns[tail as usize + 3], "FindNext")? != dos
        {
            return None;
        }
        let record = format!("Search{depth}");
        let view = format!("SearchRec absolute {anchor}");
        let first = format!("  FindFirst({mask} + {suffix}, {attr}, {record});");
        let condition = format!("(DosError = 0) and ({compared} < {bound})");
        if first.len() > STATEMENT_CAP || self.ctx.index_views.get(&record).is_some_and(|old| old != &view) {
            return None;
        }
        let length = v[26].end() - v[20].addr;
        let stop = self.commit_while_body(pos + 20, &condition, exit, length)?;
        self.ctx.index_views.insert(record.clone(), view);
        self.ctx.frame_ws[0] = 1;
        self.ctx.chain_temps.push((temp, 1));
        self.note_literal(literal);
        self.commit_flat(pos, pos + 3, format!("  {counter} := 0;"));
        self.commit_flat(pos + 3, pos + 20, first);
        self.commit_flat(tail, tail + 4, format!("  FindNext({record});"));
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HelperMirror, ParamSlotMirror, SigMirror};
    use crate::s1b::SpanCtx;

    fn example() -> Engine {
        let mut code = b"\x8b\x7e\x04\x31\xc0\x36\x89\x85\x38\xff\
            \x8d\xbe\xd0\xfe\x16\x57\xbf\x40\x01\x0e\x57\x9a\x08\x00\x03\x00\
            \x8b\x7e\x04\x81\xc7\xf0\xff\x16\x57\x9a\x09\x00\x03\x00\
            \x6a\x10\x8d\x7e\xd4\x16\x57\x9a\x04\x00\x07\x00\
            \x83\x3e\x30\x02\x00\x74\x03\xe9\x9c\x00\x8b\x7e\x04\
            \x36\x81\xbd\x38\xff\xc8\x00\x7c\x03\xe9\x8d\x00".to_vec();
        code.extend([0x90; 128]);
        code.extend_from_slice(b"\x8d\x7e\xd4\x16\x57\x9a\x0a\x00\x07\x00\xe9\x5a\xff\x90");
        let relocs = code.iter().enumerate().filter_map(|(i, b)| (*b == 0x9a).then_some(i as i64 + 3)).collect();
        let mut ctx = SpanCtx {
            sub_sp: 304, body_end: code.len() as i64, system_seg: Some(3), spans: vec![0],
            g_plus: true, allow_temps: true, rtl_safe: true, dos_error: Some(0x230),
            ..Default::default()
        };
        ctx.slots.push(ParamSlotMirror {
            offset: 4, size: 2, is_var: false, typename: "Word".into(), capacity: None,
            is_link: true, is_result: false,
        });
        ctx.outer_frames.insert(0, [
            (16, ("Ext".into(), "string_copy".into())),
            (200, ("Count".into(), "word".into())),
        ].into());
        ctx.record_text.insert(0x140, b"file.".to_vec());
        ctx.frame_buffers.insert(44, ("Storage".into(), 30));
        ctx.frame_locals.insert(14, ("LengthByte".into(), "byte".into()));
        for (off, name) in [(8, "str_copy"), (9, "str_append")] {
            ctx.helpers.insert(off, HelperMirror { name: name.into(), pops: 4, framed: false, note: String::new() });
        }
        ctx.code_units.insert(7, ("Dos".into(), String::new()));
        for (off, name, nargs, bytes) in [(4, "FindFirst", 3, 10), (10, "FindNext", 1, 4)] {
            ctx.entries.entry(7).or_default().insert(off, name.into());
            ctx.sigs.entry(7).or_default().insert(off, SigMirror {
                name: name.into(), unit: "Dos".into(), entry: off, nargs, params: vec![],
                arg_bytes: Some(bytes), result_tag: None, returns_bool: false,
                build: "7.0".into(), source: "DOS.TPU".into(),
            });
        }
        Engine::new(crate::s6::disassemble_rs(&code, 0, &relocs), ctx, false)
    }

    #[test]
    fn bounded_search_leaves_body_for_other_rows() {
        let mut e = example();
        assert_eq!(e.directory_scan(0), Some(27));
        assert_eq!(e.found.flats[&0].1[0], "  Count := 0;");
        assert_eq!(e.found.flats[&10].1[0], "  FindFirst('file.' + Ext, 16, Search44);");
        assert_eq!(e.found.conds[&52].1, "  while (DosError = 0) and (Integer(Count) < 200) do");
        assert_eq!(e.found.flats[&205].1[0], "  FindNext(Search44);");
        assert_eq!(e.ctx.index_views["Search44"], "SearchRec absolute Storage");
        assert!((27..155).all(|i| !e.consumed.contains(&i)));
        assert_eq!(e.found.order, [0x140]);
    }

    #[test]
    fn require_same_record_error_cell_counter_and_back_edge() {
        for change in 0..6 {
            let mut e = example();
            match change {
                0 => e.insns[155].raw[2] += 2,
                1 => e.ctx.dos_error = Some(0x232),
                2 => e.insns[24].raw[3] += 2,
                3 => e.insns[159].branch_target = Some(0),
                4 => e.ctx.sigs.clear(),
                _ => e.insns[26].branch_target = None,
            }
            assert_eq!(e.directory_scan(0), None);
            assert!(e.consumed.is_empty() && e.found.order.is_empty() && e.ctx.index_views.is_empty());
        }
    }
}
