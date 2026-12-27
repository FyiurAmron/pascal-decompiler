//! A captured index selects the leading short string in a packed record.
//! The multiply supplies the record size; the bounded store supplies the
//! string capacity. Repeated address arms must agree byte for byte.

use super::{Engine, SpanCtx, STATEMENT_CAP};
use crate::ancestor_arrays::field_access;
use crate::m1::{lea_str_arm, str_chain_arm};
use crate::s1b_help::pas_string_literal;
use crate::s6::MInsn;

const LINK: [u8; 3] = [0x8b, 0x7e, 4];
const ASSIGN: usize = 3;
const APPEND_CHAR: usize = 22;
const PAD: usize = 23;

pub(super) fn destination(code: &[MInsn], ctx: &SpanCtx) -> Option<(i64, i64, i64)> {
    let [link, load, widen, mul, add, bias, ss, di, cap, call] = code else { return None };
    if link.raw != LINK || !load.raw.starts_with(&[0x36, 0x8a, 0x85])
        || field_access(load)?.0 >= -128 || widen.raw != [0x98]
        || add.raw != [3, 0xf8] || ss.raw != [0x16] || di.raw != [0x57]
        || !ctx.system_call(call, "str_insert")
    {
        return None;
    }
    let &[0x6b, 0xc0, pitch @ 3..=127] = mul.raw.as_slice() else { return None };
    let &[0x81, 0xc7, lo, hi] = bias.raw.as_slice() else { return None };
    let &[0x6a, capacity] = cap.raw.as_slice() else { return None };
    let stride = i64::from(pitch);
    let depth = -i64::from(i16::from_le_bytes([lo, hi])) - stride;
    (!pitch.is_power_of_two() && capacity > 0 && capacity < pitch - 1
        && depth >= 2 * stride && depth + stride > 128)
        .then_some((depth, stride, capacity.into()))
}

impl Engine {
    pub(super) fn unit_record_string(&mut self, pos: i64) -> Option<i64> {
        let rest = self.insns.get(pos as usize..)?;
        // Literal assignment, append of a local buffer character, or a
        // length-controlled padding loop with a literal suffix.
        let write = match rest.first()?.raw.as_slice() {
            [0xbf, _, _] => ASSIGN,
            [0x8d, 0xbe, _, _] => APPEND_CHAR,
            [0x8b, 0x7e, 4] => PAD,
            _ => return None,
        };
        let padding = write == PAD;
        let count = write + 10 + usize::from(padding);
        let code = rest.get(..count)?;
        let dst = &code[write..write + 10];
        let shape = destination(dst, &self.ctx)?;
        let owner = self.ctx.nested_owners.get(&self.own_start()?)?;
        let (alias, selector) = self.ctx.unit_arrays.get(owner)?.4.get(&shape)?;
        let key = self.unit_array_key(1, alias)?;
        let (index, kind) = self.ancestor_local(1, field_access(&dst[1])?.0)?;
        let index = match kind.as_str() {
            "byte" => format!("ShortInt({index})"),
            "shortint" => index,
            _ => return None,
        };
        let target = format!("{alias}{selector}[{index}].S");
        let start = code[0].addr;
        let end = code.last()?.end();
        let stop = self.take_rtl(pos, end - start)?;
        if stop != pos + count as i64 || code.iter().any(|i| i.reloc && i.far_call.is_none())
            || code.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr)
                || self.jumpers.contains_key(&p[1].addr) || self.ctx.unlifted_sites.contains(&p[1].addr))
        {
            return None;
        }
        let mut literal = None;
        let mut view = None;
        let mut temps = Vec::new();
        let mut lines = Vec::new();
        if write != ASSIGN {
            let at = if padding { 7 } else { 0 };
            let (temp, _) = lea_str_arm(code, at as i64)?;
            if !self.ctx.allow_temps || !(256..=self.ctx.sub_sp).contains(&temp)
                || !self.temp_scratch_free(temp, None)
                || code[at + 3..at + 11].iter().zip(dst).any(|(a, b)| a.raw != b.raw)
                || !self.ctx.system_call(&code[at + 11], "str_copy")
                || !self.ctx.system_call(&code[write - 1], "str_append")
            {
                return None;
            }
            temps.push(temp);
        }
        if padding {
            let &[0x36, 0x80, 0xbd, lo, hi, bound] = code[5].raw.as_slice() else { return None };
            if code[..5].iter().zip(dst).any(|(a, b)| a.raw != b.raw)
                || dst[5].raw[2..] != [lo, hi] || i64::from(bound) != shape.2
                || code[6].raw.first() != Some(&0x73) || code[6].branch_target != Some(end)
                || code[33].raw.first() != Some(&0xeb) || code[33].branch_target != Some(start)
                // A shallower temporary requires a prior two-string chain.
                || !(self.ctx.sub_sp == temps[0]
                    || self.ctx.frame_ws[0] == 2 && self.ctx.sub_sp - temps[0] == 256)
            {
                return None;
            }
            lines.push(format!("  while Length({target}) < {bound} do"));
        }
        if write == APPEND_CHAR {
            let (second, _) = lea_str_arm(code, 12)?;
            if temps[0] != self.ctx.sub_sp || second != temps[0] - 256 || second < 256
                || !self.temp_scratch_free(second, None) || code[19].raw != [0x50]
                || !self.ctx.system_call(&code[20], "str_of_char")
            {
                return None;
            }
            let (cell, name, decl) = self.frame_char_cell(&code[15..19])?;
            view = Some((name, decl));
            temps.push(second);
            lines.push(format!("  {target} := {target} + {cell};"));
        } else {
            let ("lit", offset, _) = str_chain_arm(code, if padding { 19 } else { 0 })? else { return None };
            let bytes = self.ctx.record_text.get(&offset)?;
            if padding && bytes.is_empty() { return None }
            let text = pas_string_literal(bytes);
            literal = Some(offset);
            lines.push(if padding {
                format!("    {target} := {target} + {text};")
            } else {
                format!("  {target} := {text};")
            });
        }
        if lines.iter().any(|line| line.len() > STATEMENT_CAP) { return None }
        if let Some(offset) = literal { self.note_literal(offset); }
        let level = temps.len() as i64;
        self.ctx.frame_ws[0] = self.ctx.frame_ws[0].max(level);
        self.ctx.chain_temps.extend(temps.into_iter().map(|d| (d, level)));
        self.ctx.index_views.extend(view);
        self.found.array_refs.insert(key);
        self.found.flats.insert(start, (end, lines));
        self.consumed.extend(pos..stop);
        Some(stop)
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;
    use crate::ancestor_arrays::Arrays;
    use crate::model::{HelperMirror, ParamSlotMirror};
    use crate::s6::disassemble_rs;

    // Static TPC 7.0 reproduced the executable after replacing these
    // three spans and leaving one alignment byte below the local buffer.
    fn example() -> Engine {
        let exe = include_bytes!("../../../corpus/DIGIWARR.EXE");
        let bytes = [&exe[0x15faa..0x15fca], &exe[0x16024..0x16079], &exe[0x1607f..0x160db]].concat();
        let code = disassemble_rs(&bytes, 0, &Default::default());
        let mut ctx = SpanCtx {
            g_plus: true, rtl_safe: true, allow_temps: true, sub_sp: 674,
            spans: vec![0], body_end: bytes.len() as i64, system_seg: Some(0x1a34),
            nested_owners: [(0, 512)].into(),
            slots: vec![ParamSlotMirror {
                offset: 4, size: 2, is_link: true, is_var: false, is_result: false,
                typename: "Word".into(), capacity: None,
            }],
            ..Default::default()
        };
        for (off, name) in [(0xddb, "str_insert"), (0xdc1, "str_copy"),
            (0xedd, "str_of_char"), (0xe40, "str_append")]
        {
            ctx.helpers.insert(off, HelperMirror {
                name: name.into(), pops: 0, framed: false, note: String::new(),
            });
        }
        ctx.record_text.insert(0x82fa, vec![b' ']);
        ctx.outer_frames.entry(0).or_default().insert(751, ("I".into(), "byte".into()));
        ctx.frame_locals.insert(3, ("J".into(), "byte".into()));
        ctx.frame_buffers.insert(160, ("Buf".into(), 28));
        let mut locals = vec![
            ("Pad1".into(), "array[0..749] of Byte".into(), 750),
            ("L751".into(), "Byte".into(), 1),
        ];
        let mut arrays = Arrays::default();
        let keys = code.windows(10).filter_map(|c| destination(c, &ctx)).collect();
        super::super::record_append::declare(&mut arrays, &mut locals, &keys);
        assert_eq!(locals[2].1,
            "array[1..30] of packed record S: string[20]; Rest: array[1..4] of Byte end absolute Pad1");
        ctx.unit_arrays.insert(512, arrays);
        Engine::new(code, ctx, false)
    }

    #[test]
    fn leading_string_uses_record_pitch_and_shared_workspace() {
        let mut e = example();
        let row = "Records750R25S20[ShortInt(I)].S";
        assert_eq!(e.unit_array_copy(0), Some(13));
        assert_eq!(e.unit_array_copy(13), Some(45));
        assert_eq!(e.unit_array_copy(45), Some(79));
        assert_eq!(e.found.flats[&0].1, [format!("  {row} := ' ';")]);
        assert_eq!(e.found.flats[&32].1, [format!("  {row} := {row} + CharsBuf[ShortInt(J)];")]);
        assert_eq!(e.found.flats[&117].1, [
            format!("  while Length({row}) < 20 do"), format!("    {row} := {row} + ' ';"),
        ]);
        assert_eq!(e.ctx.frame_ws[0], 2);
        assert_eq!(e.found.order, [0x82fa]);
        assert!(e.found.array_refs.contains(&(512, "Records750R25S20".into())));
    }

    #[test]
    fn decline_changed_index_capacity_workspace_or_branch() {
        for case in 0..5 {
            let mut e = example();
            let pos = match case {
                0 => { e.insns[11].raw[1] += 1; 0 }
                1 => { e.insns[17].raw[3] += 1; 13 }
                2 => { e.ctx.sub_sp += 2; 13 }
                3 => { e.label_addrs.insert(e.insns[20].addr); 13 }
                _ => { e.ctx.frame_ws[0] = 2; e.insns[78].branch_target = Some(0); 45 }
            };
            assert_eq!(e.unit_record_string(pos), None);
            assert!(e.found.array_refs.is_empty() && e.consumed.is_empty());
            assert!(e.ctx.index_views.is_empty() && e.found.order.is_empty());
        }
    }
}
