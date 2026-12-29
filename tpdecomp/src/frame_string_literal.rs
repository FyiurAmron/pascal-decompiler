//! G+ literal copies and calls using indexed local short-string arrays.

use super::{Engine, HashMap, MInsn, s1a, s1b_help};
use crate::span::i_le;
use indexmap::IndexMap;

struct Store {
    literal: i64,
    index: i64,
    folded: i64,
    stride: i64,
}

// TPC uses the same BP+DI displacement for LEA before str_insert
// and for the direct length-byte store when the literal is empty.
fn frame_target(mul: &MInsn, dest: &MInsn) -> Option<(i64, i64, i64)> {
    let (7, s1b_help::ImulSource::Frame(disp), stride @ 3..=256) = s1b_help::imul_immediate(mul)?
        else { return None };
    let folded = match dest.raw.as_slice() {
        [0x8d, 0x7b, d] | [0xc6, 0x43, d, 0] => -i_le(&[*d]),
        [0x8d, 0xbb, lo, hi] | [0xc6, 0x83, lo, hi, 0] if i_le(&[*lo, *hi]) < -128 => -i_le(&[*lo, *hi]),
        _ => return None,
    };
    (disp < 0 && folded > 0).then_some((-disp, folded, stride))
}

fn store(code: &[MInsn]) -> Option<Store> {
    let ("lit", literal, _) = crate::m1::str_chain_arm(code, 0)? else { return None };
    let [mul, lea, ss, di, limit, call] = code.get(3..9)? else { return None };
    if code[3..8].iter().any(|m| m.reloc) || ss.raw != [0x16] || di.raw != [0x57]
        || call.far_call.is_none()
    {
        return None;
    }
    let (index, folded, stride) = frame_target(mul, lea)?;
    if lea.raw.first() != Some(&0x8d) || s1b_help::push_immediate(limit)? != stride - 1 {
        return None;
    }
    Some(Store { literal, index, folded, stride })
}

pub(crate) fn collect_arrays(
    body: &[MInsn], helpers: &HashMap<i64, String>, arrays: &mut IndexMap<(i64, i64), i64>,
) {
    let mut bounds = None;
    for code in body.windows(9) {
        let Some(hit) = store(code) else { continue };
        let Some((_, off)) = code[8].far_call else { continue };
        if !helpers.get(&off).is_some_and(|name| name == "str_insert") {
            continue;
        }
        let limits = bounds.get_or_insert_with(|| s1a::sweep_table_bounds(body, None));
        let Some(&high) = limits.get(&(None, "local".into(), hit.index)) else { continue };
        // The loop compares against its inclusive last index. The frame
        // carver expects an exclusive bound and checks the bias against
        // the end of a free pad before allocating any array.
        arrays.entry((hit.folded, hit.stride)).or_insert(high + 1);
    }
}

impl Engine {
    // A sibling takes two coordinates and the string whose length
    // determines the first coordinate. TPC recomputes the index for LEA.
    pub(super) fn frame_string_call(&mut self, pos: i64) -> Option<i64> {
        use s1b_help::ImulSource::{Frame, Register};
        let v = self.insns.get(pos as usize..)?.get(..27)?;
        if v[0].raw.first() != Some(&0x8b) || v[2].raw != v[20].raw
            || v[0].raw != v[18].raw || v[1].raw != v[19].raw || !self.has_link()
        {
            return None;
        }
        let (7, Register(0), stride @ 3..=256) = s1b_help::imul_immediate(&v[2])? else { return None };
        let [0x8a, 0x83, lo, hi] = v[3].raw.as_slice() else { return None };
        let [0xb8, x0, x1] = v[10].raw.as_slice() else { return None };
        let [0xc1, 0xe0, shift @ 3..=14] = v[14].raw.as_slice() else { return None };
        let [5, y0, y1] = v[16].raw.as_slice() else { return None };
        if v[4].raw != [0x30, 0xe4] || v[5].raw != [0x8b, 0xf0]
            || v[6].raw != [0xd1, 0xe0] || v[7].raw != v[6].raw
            || v[8].raw != [1, 0xf0] || v[9].raw != [0x8b, 0xd0]
            || v[11].raw != [0x2b, 0xc2] || v[12].raw != [0x50] || v[17].raw != [0x50]
            || v[21].raw != [0x8d, 0xbb, *lo, *hi] || v[22].raw != [0x16]
            || v[23].raw != [0x57] || v[24].raw != [0x8b, 0x7e, 4]
            || v[25].raw != [0x57] || v[26].raw.first() != Some(&0xe8)
            || v.iter().any(|m| m.reloc) || v[1..].iter().any(|m| self.label_addrs.contains(&m.addr))
            || self.take(pos, v[26].end() - v[0].addr)? != pos + 27
        {
            return None;
        }
        let target = v[26].branch_target?;
        let owner = self.ctx.nested_owners.get(&self.own_start()?)?;
        let slots = self.ctx.params.get(&target)?;
        if self.ctx.nested_owners.get(&target) != Some(owner) || self.ctx.results.contains_key(&target)
            || slots.len() != 4 || !slots.iter().any(|s| s.is_link && s.offset == 4
                && s.size == 2 && !s.is_result && !s.is_var)
            || !slots.iter().any(|s| s.offset == 6 && crate::pre_entry_text::single_string_input(
                std::slice::from_ref(s)))
            || ![10, 12].iter().all(|off| slots.iter().any(|s| s.offset == *off && s.size == 2
                && s.typename == "Word" && !s.is_link && !s.is_var && !s.is_result))
        {
            return None;
        }
        let word = |n: usize, op| {
            let (&opcode, operand) = v[n].raw.split_first()?;
            let (0, Frame(disp)) = s1b_help::index_operand(None, operand)? else { return None };
            let (name, kind) = self.ctx.frame_locals.get(&-disp)?;
            (opcode == op && disp < 0 && kind == "word").then_some((-disp, name))
        };
        let (index, a) = word(0, 0x8b)?;
        let (_, b) = word(1, 3)?;
        let (_, row) = word(13, 0x8b)?;
        let (_, delta) = word(15, 3)?;
        let folded = -i_le(&[*lo, *hi]);
        let elem = s1b_help::frame_array_element(&self.ctx, folded, stride, "local", index)?;
        let array = elem.split_once('[')?.0;
        let arg = format!("{array}[{a} + {b}]");
        let x = i_le(&[*x0, *x1]);
        let y = i_le(&[*y0, *y1]);
        if folded <= 128 || x <= 0 || y <= 0 {
            return None;
        }
        let scale = 1 << *shift;
        let name = s1b_help::own_name(&self.ctx, target);
        let line = format!("  {name}({x} - Length({arg}) * 5, {row} * {scale} + {delta} + {y}, {arg});");
        if line.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        self.commit_flat(pos, pos + 27, line);
        Some(pos + 27)
    }

    pub(super) fn frame_literal_store(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let [first, second, ..] = code else { return None };
        let (index, folded, stride, literal, stop) = if second.raw.first() == Some(&0xc6) {
            let (index, folded, stride) = frame_target(first, second)?;
            if second.reloc || self.take(pos, second.end() - first.addr)? != pos + 2 {
                return None;
            }
            (index, folded, stride, None, pos + 2)
        } else {
            let hit = store(code)?;
            if !self.is_helper(&code[8], "str_insert")
                || self.take_rtl(pos, code[8].end() - first.addr)? != pos + 9
            {
                return None;
            }
            (hit.index, hit.folded, hit.stride, Some(hit.literal), pos + 9)
        };
        if !matches!(self.ctx.frame_locals.get(&index)?.1.as_str(), "word" | "integer")
            || code[1..(stop - pos) as usize].iter().any(|m| self.label_addrs.contains(&m.addr))
        {
            return None;
        }
        let target = s1b_help::frame_array_element(&self.ctx, folded, stride, "local", index)?;
        let value = if let Some(offset) = literal {
            let text = self.ctx.record_text.get(&offset)?;
            if text.is_empty() || text.len() as i64 >= stride {
                return None;
            }
            s1b_help::pas_string_literal(text)
        } else {
            "''".into()
        };
        let line = format!("  {target} := {value};");
        if line.len() > crate::s1b::STATEMENT_CAP || literal.is_some_and(|off| !self.note_literal(off)) {
            return None;
        }
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame_layout::{linked_frame_evidence_for_dialect, prepare_local_declarations};
    use crate::model::HelperMirror;
    use crate::s1b::{RowVerdict, SpanCtx};
    use crate::s6::disassemble_rs;

    #[test]
    fn sibling_call_requires_repeated_string_index_and_shared_owner() {
        use crate::model::ParamSlotMirror;
        let mut bytes = b"\x8b\x86\x16\xfa\x03\x86\x14\xfa\x6b\xf8\x15\x8a\x83\x03\xfa\
            \x30\xe4\x8b\xf0\xd1\xe0\xd1\xe0\x01\xf0\x8b\xd0\xb8\xa0\x00\x2b\xc2\x50\
            \x8b\x86\x14\xfa\xc1\xe0\x04\x03\x86\x12\xfa\x05\x44\x00\x50\
            \x8b\x86\x16\xfa\x03\x86\x14\xfa\x6b\xf8\x15\x8d\xbb\x03\xfa\x16\x57\
            \x8b\x7e\x04\x57\xe8".to_vec();
        let end = 64 + bytes.len() as i16 + 2;
        bytes.extend_from_slice(&(-end).to_le_bytes());
        let slot = |offset, size, kind: &str| ParamSlotMirror {
            offset, size, typename: kind.into(), capacity: None, is_var: false,
            is_link: offset == 4, is_result: false,
        };
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 64, 256], body_start: 64, body_end: i64::from(end),
            slots: vec![slot(4, 2, "Word")], ..Default::default()
        };
        ctx.nested_owners.extend([(0, 256), (64, 256)]);
        ctx.params.insert(0, vec![slot(12, 2, "Word"), slot(10, 2, "Word"),
            slot(6, 4, "string"), slot(4, 2, "Word")]);
        ctx.frame_locals.extend([
            (1512, ("Lines".into(), "array:1533:21:1".into())),
            (1514, ("I".into(), "word".into())), (1516, ("J".into(), "word".into())),
            (1518, ("K".into(), "word".into())),
        ]);
        let example = || Engine::new(disassemble_rs(&bytes, 64, &Default::default()), ctx.clone(), true);
        let mut e = example();
        assert_eq!(e.frame_string_call(0), Some(27));
        assert_eq!(e.found.flats[&64].1[0],
            "  P0000(160 - Length(Lines[I + J]) * 5, J * 16 + K + 68, Lines[I + J]);");
        let mut bad = example();
        bad.insns[19].raw[2] ^= 2;
        assert_eq!(bad.frame_string_call(0), None);
        let mut bad = example();
        bad.ctx.nested_owners.insert(0, 128);
        assert_eq!(bad.frame_string_call(0), None);
    }

    fn example() -> Engine {
        // Inclusive upper bound 72, 72 * 21 bytes ending at BP-1512.
        let body = disassemble_rs(
            b"\x83\xbe\x16\xfa\x48\x75\xf9\xbf\x40\x00\x0e\x57\
              \x6b\xbe\x16\xfa\x15\x8d\xbb\x03\xfa\x16\x57\x6a\x14\x9a\x42\x00\x34\x12",
            0, &[28].into(),
        );
        let mut evidence = linked_frame_evidence_for_dialect(
            &body, &[(66, "str_insert".into())].into(), &Default::default(),
            &Default::default(), 0, None, true,
        );
        let (decls, locals, _) = prepare_local_declarations(&body, 1514, 0, &mut evidence);
        assert_eq!(decls[0].1, "array[1..72] of string[20]");
        let mut ctx = SpanCtx::default();
        ctx.g_plus = true;
        ctx.rtl_safe = true;
        ctx.system_seg = Some(0x1234);
        ctx.frame_locals = locals;
        ctx.record_text.insert(64, b"a'b".to_vec());
        ctx.helpers.insert(66, HelperMirror {
            name: "str_insert".into(), pops: 10, framed: false, note: String::new(),
        });
        Engine::new(body, ctx, false)
    }

    #[test]
    fn empty_literal_requires_a_zero_length_store_to_a_known_string_element() {
        let clear = || {
            let code = disassemble_rs(b"\x6b\xbe\x16\xfa\x15\xc6\x83\x03\xfa\x00", 0, &Default::default());
            Engine::new(code, example().ctx, false)
        };
        let mut engine = clear();
        assert!(matches!(engine.attempt_lea_assign(0), RowVerdict::Commit(2)));
        assert_eq!(engine.found.flats[&0].1[0], "  L1512[L1514] := '';");
        assert!(engine.found.order.is_empty());
        for (pos, byte) in [(0, 4), (1, 2), (1, 4)] {
            let mut bad = clear();
            bad.insns[pos].raw[byte] ^= 1;
            assert_eq!(bad.frame_literal_store(0), None);
        }
        let mut bad = clear();
        bad.label_addrs.insert(5);
        assert_eq!(bad.frame_literal_store(0), None);
    }

    #[test]
    fn literal_store_requires_matching_stride_bias_and_limit() {
        let mut engine = example();
        assert!(matches!(engine.attempt_lea_assign(2), RowVerdict::Commit(11)));
        assert_eq!(engine.found.flats[&7].1[0], "  L1512[L1514] := 'a''b';");
        assert_eq!(engine.found.order, [64]);
        for (pos, byte) in [(5, 4), (6, 2), (9, 1)] {
            let mut bad = example();
            bad.insns[pos].raw[byte] ^= 1;
            assert!(matches!(bad.attempt_lea_assign(2), RowVerdict::Next));
            assert!(bad.found.order.is_empty());
        }
    }
}
