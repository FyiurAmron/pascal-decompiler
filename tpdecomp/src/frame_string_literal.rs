//! G+ literal copies to an indexed local short-string array.

use super::{Engine, HashMap, MInsn, s1a, s1b_help};
use crate::span::i_le;
use indexmap::IndexMap;

struct Store {
    literal: i64,
    index: i64,
    folded: i64,
    stride: i64,
}

fn store(code: &[MInsn]) -> Option<Store> {
    let ("lit", literal, _) = crate::m1::str_chain_arm(code, 0)? else { return None };
    let [mul, lea, ss, di, limit, call] = code.get(3..9)? else { return None };
    if code[3..8].iter().any(|m| m.reloc) || ss.raw != [0x16] || di.raw != [0x57]
        || call.far_call.is_none()
    {
        return None;
    }
    // IMUL DI,[BP-index],sizeof(element); LEA DI,[BP+DI-folded].
    let (7, s1b_help::ImulSource::Frame(disp), stride) = s1b_help::imul_immediate(mul)?
        else { return None };
    if disp >= 0 || !(3..=256).contains(&stride) || s1b_help::push_immediate(limit)? != stride - 1 {
        return None;
    }
    let folded = match lea.raw.as_slice() {
        [0x8d, 0x7b, d] => -i_le(&[*d]),
        [0x8d, 0xbb, lo, hi] if i_le(&[*lo, *hi]) < -128 => -i_le(&[*lo, *hi]),
        _ => return None,
    };
    (folded > 0).then_some(Store { literal, index: -disp, folded, stride })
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
    pub(super) fn frame_literal_store(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let hit = store(code)?;
        if !self.is_helper(&code[8], "str_insert")
            || !matches!(self.ctx.frame_locals.get(&hit.index)?.1.as_str(), "word" | "integer")
        {
            return None;
        }
        let stop = self.take_rtl(pos, code[8].end() - code[0].addr)?;
        if stop != pos + 9 || code[1..9].iter().any(|m| self.label_addrs.contains(&m.addr)) {
            return None;
        }
        let target = s1b_help::frame_array_element(
            &self.ctx, hit.folded, hit.stride, "local", hit.index,
        )?;
        let text = self.ctx.record_text.get(&hit.literal)?;
        if text.is_empty() || text.len() as i64 >= hit.stride {
            return None;
        }
        let line = format!("  {target} := {};", s1b_help::pas_string_literal(text));
        if line.len() > crate::s1b::STATEMENT_CAP || !self.note_literal(hit.literal) {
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
    fn literal_store_requires_matching_stride_bias_and_limit() {
        let mut engine = example();
        assert!(matches!(engine.attempt_lea_assign(2), RowVerdict::Commit(11)));
        assert_eq!(engine.found.flats[&7].1[0], "  L5E8[L1514] := 'a''b';");
        assert_eq!(engine.found.order, [64]);
        for (pos, byte) in [(5, 4), (6, 2), (9, 1)] {
            let mut bad = example();
            bad.insns[pos].raw[byte] ^= 1;
            assert!(matches!(bad.attempt_lea_assign(2), RowVerdict::Next));
            assert!(bad.found.order.is_empty());
        }
    }
}
