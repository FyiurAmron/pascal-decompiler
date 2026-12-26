//! G+ scalar calls with an optional forwarded pair before the static link.
use crate::model::ParamSlotMirror as Slot;
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help as help;
use crate::span::{i_le, u_le, MInsn};

pub(crate) fn frame_push(ins: &MInsn, outer: bool) -> Option<i64> {
    let raw = ins.raw.as_slice();
    let raw = if outer { raw.strip_prefix(&[0x36])? } else { raw };
    match (outer, raw) {
        (false, [0xff, 0x76, _]) | (true, [0xff, 0x75, _]) => Some(i_le(&raw[2..])),
        (false, [0xff, 0xb6, _, _]) | (true, [0xff, 0xb5, _, _]) => {
            let disp = i_le(&raw[2..]);
            i8::try_from(disp).is_err().then_some(disp)
        }
        _ => None,
    }
}

fn word(slot: &Slot) -> bool {
    slot.size == 2 && !slot.is_var && matches!(slot.typename.as_str(), "Word" | "Integer")
}

impl Engine {
    fn frame_element_arg(&self, index: &str, read: &MInsn) -> Option<String> {
        let disp = match read.raw.as_slice() {
            [0x8a, 0x43, d] => i64::from(*d as i8),
            [0x8a, 0x83, a, b] => {
                let d = i_le(&[*a, *b]);
                i8::try_from(d).is_err().then_some(d)?
            }
            _ => return None,
        };
        if disp >= 0 {
            return None;
        }
        if let Some((_, name)) = self.frame_string(-disp) {
            return Some(format!("Ord({name}[{index}])"));
        }
        let (name, size) = self.ctx.frame_buffers.get(&-disp)?;
        let (declared, kind) = self.ctx.frame_locals.get(&-disp)?;
        (kind == "buf" && declared == name && *size > 1).then(|| format!("{name}[{index}]"))
    }

    fn signed_coordinate(&self, load: &MInsn) -> Option<String> {
        let ("param", disp, 1) = crate::s1a::index_counter_load(load)? else { return None };
        if (disp <= 127) != (load.raw.len() == 3) {
            return None;
        }
        let (name, slot) = help::value_param(&self.ctx, disp)?;
        match (slot.size, slot.typename.as_str()) {
            (2, "Byte") => Some(format!("ShortInt({name})")),
            (2, "ShortInt") => Some(name),
            _ => None,
        }
    }

    fn pair_scalar(&self, code: &[MInsn], slot: &Slot) -> Option<String> {
        let byte = slot.typename == "Byte" && !slot.is_var && slot.size == 2;
        if !byte && !word(slot) {
            return None;
        }
        match code {
            [push] => {
                if let Some(n) = help::push_immediate(push) {
                    return help::immediate_argument(n, slot);
                }
                let (name, kind) = match push.raw.as_slice() {
                    [0xff, 0x36, lo, hi] => help::word_ref_entry(&self.ctx, "mem", u_le(&[*lo, *hi]))?,
                    _ => help::word_ref_entry(&self.ctx, "frame", frame_push(push, false)?)?,
                };
                (!byte && matches!(kind.as_str(), "word" | "integer")).then_some(name)
            }
            [load, read, push] if byte && push.raw == [0x50] => {
                let (7, ("frame", disp)) = crate::s1a::reg_load(load)? else { return None };
                let index = self.scalar_local_text(disp, &["word", "integer"])?;
                self.frame_element_arg(&index, read)
            }
            [load, extend, push] if !byte && extend.raw == [0x98] && push.raw == [0x50] => {
                self.signed_coordinate(load)
            }
            // TPC evaluates the right operand into DX first.
            [right, sx, save, left, sy, add, dec, push] if !byte && sx.raw == [0x98]
                && save.raw == [0x8b, 0xd0] && sy.raw == [0x98] && add.raw == [3, 0xc2]
                && dec.raw == [0x48] && push.raw == [0x50] =>
            {
                Some(format!("{} + {} - 1", self.signed_coordinate(left)?, self.signed_coordinate(right)?))
            }
            [load, clear, rest @ ..] => {
                let ("local", depth, 1) = crate::s1a::index_counter_load(load)? else { return None };
                let (index, kind) = self.ctx.frame_locals.get(&depth)?;
                let index = match (kind.as_str(), clear.raw.as_slice()) {
                    ("byte", [0x30, 0xe4]) => index.clone(),
                    ("shortint", [0x98]) if byte => index.clone(),
                    ("byte", [0x98]) if byte => format!("ShortInt({index})"),
                    _ => return None,
                };
                match rest {
                    [push] if !byte && push.raw == [0x50] => Some(index),
                    [di, read, push] if byte && di.raw == [0x8b, 0xf8] && push.raw == [0x50] => {
                        self.frame_element_arg(&index, read)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn pair_actuals(&self, code: &[MInsn], slots: &[Slot], hops: usize) -> Option<Vec<String>> {
        let outer = hops != 0;
        // A var actual uses LES and pushes ES:DI. Two direct memory pushes
        // instead carry a pointer by value or two separate scalar arguments.
        if let ([load, es, di], [formal]) = (code, slots) {
            let [0xc4, 0x7e, d] = load.raw.as_slice() else { return None };
            let offset = i64::from(*d as i8);
            let actual = self.ctx.slots.iter().find(|s| s.offset == offset)?;
            if !outer && es.raw == [6] && di.raw == [0x57] && formal.is_var && formal.size == 4
                && matches!(formal.typename.as_str(), "Word" | "Integer")
                && actual.is_var && actual.size == 4 && actual.typename == formal.typename
                && !actual.is_result && !actual.is_link
            {
                return Some(vec![help::far_param_name(&self.ctx, offset)?]);
            }
            return None;
        }
        let [high, low] = code else { return None };
        let lo = frame_push(low, outer)?;
        if frame_push(high, outer)? != lo + 2 {
            return None;
        }
        let cell = |offset| if outer {
            self.ancestor_local(hops, offset)
        } else {
            help::word_ref_entry(&self.ctx, "frame", offset)
        };
        match slots {
            [a, b] if word(a) && word(b) => [lo + 2, lo].into_iter().map(|offset| {
                let (name, kind) = cell(offset)?;
                matches!(kind.as_str(), "word" | "integer").then_some(name)
            }).collect(),
            [s] if !s.is_var && s.size == 4 && s.typename == "Pointer" => {
                let name = if !outer && lo > 0 {
                    let (name, actual) = help::value_param(&self.ctx, lo)?;
                    (actual.size == 4 && actual.typename == "Pointer").then_some(name)?
                } else {
                    let (name, kind) = cell(lo)?;
                    (kind == "pointer").then_some(name)?
                };
                Some(vec![name])
            }
            _ => None,
        }
    }

    pub(super) fn forward_pair_call(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        if !matches!(code.first()?.raw.first(), Some(0x6a | 0x68 | 0x69 | 0x6b | 0xff | 0x8a)) {
            return None;
        }
        let at = code.iter().take(24).position(|ins| ins.raw.first() == Some(&0xe8))?;
        let call = &code[at];
        let target = call.branch_target?;
        if call.raw.len() != 3 || !self.span_set.contains(&target) || self.ctx.results.contains_key(&target)
            || self.ctx.constructors.contains(&target) || self.ctx.declined_calls.contains_key(&target)
            || code[..=at].iter().any(|ins| ins.reloc)
            || code[..=at].windows(2).any(|p| p[0].end() != p[1].addr
                || self.label_addrs.contains(&p[1].addr) || self.jumpers.contains_key(&p[1].addr))
        {
            return None;
        }
        let stop = self.take(pos, call.end() - code[0].addr)?;
        let slots = self.ctx.params.get(&target)?;
        let (last, mut body) = code[..at].split_last()?;
        let visible = match last.raw.as_slice() {
            [0x0e] => slots.as_slice(),
            [0x55] | [0x57] => {
                let (link, rest) = slots.split_last()?;
                if !link.is_link || link.offset != 4 || link.size != 2 || link.is_var || link.is_result {
                    return None;
                }
                rest
            }
            _ => return None,
        };
        if visible.last()?.offset != 6 || visible.iter().any(|s| s.is_link || s.is_result)
            || visible.windows(2).any(|w| w[0].offset != w[1].offset + w[1].size)
        {
            return None;
        }
        let di = last.raw == [0x57];
        // A character can be the final visible argument. In this case
        // the two pushes before the link are not a forwarded word pair.
        let element_last = visible.last()?.typename == "Byte" && last.raw != [0x0e];
        if element_last {
            if di {
                while body.last()?.raw == [0x36, 0x8b, 0x7d, 4] {
                    body = &body[..body.len() - 1];
                }
            }
            let link_at = pos as usize + body.len().checked_sub(usize::from(di))?;
            if self.scalar_link_target(link_at)? != (target, call.end())
                || self.ret_of.get(&target) != Some(&(visible.first()?.offset + visible.first()?.size - 4))
            {
                return None;
            }
        }
        let reload = di && body.last()?.raw == [0x8b, 0x7e, 4];
        if reload {
            body = &body[..body.len() - 1];
        }
        let pair_len = if element_last { 0 } else if visible.last()?.is_var { 3 } else { 2 };
        let (mut prefix, pair) = body.split_at(body.len().checked_sub(pair_len)?);
        let outer = pair.first().is_some_and(|p| p.raw.first() == Some(&0x36));
        let mut hops = 0;
        if outer {
            let start = prefix.iter().rposition(|i| i.raw == [0x8b, 0x7e, 4])?;
            hops = super::matrix_call::link(&prefix[start..])?;
            if start + hops != prefix.len() || reload || last.raw == [0x55] {
                return None;
            }
            if di {
                let owner = crate::nested::parameters::owners(&self.ctx, self.own_start()?).nth(hops - 1)?;
                if self.ctx.nested_owners.get(&target) != Some(&owner) {
                    return None;
                }
            }
            prefix = &prefix[..start];
        }
        if (outer || di) && !self.has_link() || di && !(reload || outer) {
            return None;
        }
        let count = if element_last { 0 } else if visible.last()?.size == 4 { 1 } else { 2 };
        let (scalars, tail) = visible.split_at(visible.len().checked_sub(count)?);
        if scalars.is_empty() {
            return None;
        }
        let mut args = Vec::new();
        for (i, slot) in scalars.iter().enumerate() {
            let end = prefix.iter().position(|ins| ins.id == crate::x86_ids::X86_INS_PUSH)? + 1;
            if element_last && i + 1 == scalars.len() && end < 3 {
                return None;
            }
            let arg = self.pair_scalar(&prefix[..end], slot).or_else(|| {
                if !element_last || !word(slot) {
                    return None;
                }
                let start = *self.by_addr.get(&prefix[0].addr)? as usize;
                let (text, stop) = self.pushed_coordinate(start)?;
                (stop == start + end).then_some(text)
            })?;
            args.push(arg);
            prefix = &prefix[end..];
        }
        if !prefix.is_empty() {
            return None;
        }
        if !element_last {
            args.extend(self.pair_actuals(pair, tail, hops)?);
        }
        let line = format!("  {}({});", help::own_name(&self.ctx, target), args.join(", "));
        if line.len() > STATEMENT_CAP {
            return None;
        }
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;
    use crate::s1b::{RowVerdict, SpanCtx};

    fn slot(offset: i64, kind: &str) -> Slot {
        Slot {
            offset, size: if matches!(kind, "Pointer" | "string") { 4 } else { 2 },
            typename: kind.into(), is_var: false, is_link: false, is_result: false, capacity: None,
        }
    }

    fn engine(mut code: Vec<u8>, slots: Vec<Slot>) -> Engine {
        let target = 256i64;
        code.push(0xe8);
        code.extend(((target - code.len() as i64 - 2) as i16).to_le_bytes());
        let mut ctx = SpanCtx { g_plus: true, spans: vec![target], body_end: code.len() as i64, ..Default::default() };
        ctx.params.insert(target, slots);
        Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, true)
    }

    #[test]
    fn linked_string_element_and_two_words() {
        // TPC 7.0 {$G+}: D(x,y,Ord(s[i]),h,l) in a sibling nested procedure.
        let mut link = slot(4, "Word");
        link.is_link = true;
        let mut e = engine(vec![
            0xff, 0x76, 16, 0xff, 0x76, 14, 0x8a, 0x86, 0xff, 0xfe, 0x30, 0xe4, 0x8b, 0xf8,
            0x8a, 0x83, 0, 0xff, 0x50, 0xff, 0x76, 8, 0xff, 0x76, 6, 0x8b, 0x7e, 4, 0x57,
        ], vec![slot(14, "Word"), slot(12, "Word"), slot(10, "Byte"), slot(8, "Word"), slot(6, "Word"), link.clone()]);
        e.ctx.slots = vec![slot(16, "Word"), slot(14, "Word"), slot(10, "string"), slot(8, "Word"), slot(6, "Word"), link];
        e.ctx.param_temps.insert(256, "A2".into());
        e.ctx.frame_locals.insert(257, ("L257".into(), "byte".into()));
        e.label_addrs.insert(e.insns[5].addr);
        assert_eq!(e.forward_pair_call(0), None);
        e.label_addrs.clear();
        assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(12));
        assert_eq!(e.found.flats[&0].1[0], "  P0100(A0, A1, Ord(A2[L257]), A3, A4);");
    }

    #[test]
    fn signed_index_and_owner_link_require_frame_evidence() {
        let mut link = slot(4, "Word");
        link.is_link = true;
        let mut e = engine(vec![
            0x8a, 0x46, 0xff, 0x98, 0x6b, 0xc0, 10, 0x8b, 0xd0, 0x8b, 0x7e, 4,
            0x36, 0x8a, 0x85, 0, 0xff, 0x30, 0xe4, 0x6b, 0xc0, 10, 5, 10, 0, 3, 0xc2, 0x50,
            0x6a, 92, 0x8a, 0x46, 0xff, 0x98, 0x8b, 0xf8, 0x8a, 0x43, 0xf4,
            0x50, 0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 0x57,
        ], vec![slot(10, "Word"), slot(8, "Word"), slot(6, "Byte"), link.clone()]);
        e.ctx.slots.push(link);
        e.ctx.spans.push(0);
        e.ctx.nested_owners = [(0, 512), (512, 768), (256, 768)].into();
        e.ctx.frame_locals.insert(1, ("L1".into(), "byte".into()));
        e.ctx.frame_locals.insert(12, ("L12".into(), "string".into()));
        assert_eq!(e.forward_pair_call(0), None);
        e.ctx.outer_frames.insert(0, [(256, ("A0".into(), "string_copy".into()))].into());
        e.ctx.nested_owners.insert(256, 512);
        assert_eq!(e.forward_pair_call(0), None);
        e.ctx.nested_owners.insert(256, 768);
        assert_eq!(e.forward_pair_call(0), Some(21));
        assert_eq!(e.found.flats[&0].1[0],
            "  P0100(Length(A0) * 10 + 10 + ShortInt(L1) * 10, 92, Ord(L12[ShortInt(L1)]));");
    }

    #[test]
    fn word_index_and_scaled_coordinate_for_local_buffer() {
        let mut link = slot(4, "Word");
        link.is_link = true;
        let mut e = engine(vec![
            0x6b, 0x86, 0xfe, 0xfe, 10, 0x05, 10, 0, 0x50, 0x6a, 92,
            0x8b, 0xbe, 0xfe, 0xfe, 0x8a, 0x83, 0, 0xff, 0x50, 0x55,
        ], vec![slot(10, "Word"), slot(8, "Word"), slot(6, "Byte"), link]);
        e.ctx.spans.push(0);
        e.ctx.nested_owners.insert(256, 0);
        e.ctx.frame_locals.insert(258, ("L258".into(), "word".into()));
        e.ctx.frame_buffers.insert(256, ("L256".into(), 256));
        assert_eq!(e.forward_pair_call(0), None);
        e.ctx.frame_locals.insert(256, ("L256".into(), "buf".into()));
        assert_eq!(e.forward_pair_call(0), Some(9));
        assert_eq!(e.found.flats[&0].1[0], "  P0100(L258 * 10 + 10, 92, L256[L258]);");
    }

    #[test]
    fn far_pointer_is_not_a_var_word() {
        let mut e = engine(vec![0x6a, 0xb2, 0xff, 0x76, 6, 0xff, 0x76, 4, 0x0e],
            vec![slot(10, "Byte"), slot(6, "Pointer")]);
        e.ctx.slots = vec![slot(4, "Pointer")];
        let formal = &mut e.ctx.params.get_mut(&256).unwrap()[1];
        formal.is_var = true;
        formal.typename = "Word".into();
        assert_eq!(e.forward_pair_call(0), None);
        e.ctx.params.get_mut(&256).unwrap()[1] = slot(6, "Pointer");
        assert_eq!(e.forward_pair_call(0), Some(5));
        assert_eq!(e.found.flats[&0].1[0], "  P0100(178, A0);");
    }

    #[test]
    fn signed_sum_and_widened_local_forward_a_grandparent_pointer() {
        // Static TPC 7.0 {$G+}: Put(ShortInt(a)+ShortInt(c)-1,j,215,Q).
        let mut link = slot(4, "Word");
        link.is_link = true;
        let mut e = engine(vec![
            0x8a, 0x46, 8, 0x98, 0x8b, 0xd0, 0x8a, 0x46, 12, 0x98, 3, 0xc2, 0x48, 0x50,
            0x8a, 0x46, 0xfe, 0x30, 0xe4, 0x50, 0x6a, 0xd7,
            0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4,
            0x36, 0xff, 0x75, 0xfa, 0x36, 0xff, 0x75, 0xf8, 0x57,
        ], vec![slot(14, "Word"), slot(12, "Word"), slot(10, "Byte"), slot(6, "Pointer"), link.clone()]);
        e.ctx.spans.push(0);
        e.ctx.slots = vec![slot(12, "Byte"), slot(10, "Byte"), slot(8, "Byte"), slot(6, "Byte"), link];
        e.ctx.frame_locals.insert(2, ("J".into(), "byte".into()));
        e.ctx.nested_owners.extend([(0, 320), (320, 400), (256, 400)]);
        e.ctx.outer_frames.entry(320).or_default().insert(8, ("Q".into(), "pointer".into()));
        e.ctx.outer_frames.entry(0).or_default().insert(4, ("Q".into(), "word".into()));
        assert_eq!(e.forward_pair_call(0), None);
        e.ctx.outer_frames.get_mut(&0).unwrap().clear();
        e.ctx.nested_owners.insert(256, 320);
        assert_eq!(e.forward_pair_call(0), None);
        e.ctx.nested_owners.insert(256, 400);
        e.ctx.slots[2].is_var = true;
        assert_eq!(e.forward_pair_call(0), None);
        e.ctx.slots[2].is_var = false;
        assert_eq!(e.forward_pair_call(0), Some(18));
        assert_eq!(e.found.flats[&0].1[0], "  P0100(ShortInt(A0) + ShortInt(A2) - 1, J, 215, Q);");
    }

    #[test]
    fn global_payload_before_far_pointer() {
        let mut e = engine(vec![
            0x6a, 15, 0x6a, 15, 0xff, 0x36, 0x50, 0, 0x8b, 0x7e, 4,
            0x36, 0xff, 0x75, 0xfe, 0x36, 0xff, 0x75, 0xfc, 0x0e,
        ], vec![slot(14, "Word"), slot(12, "Word"), slot(10, "Word"), slot(6, "Pointer")]);
        e.ctx.spans.push(0);
        e.ctx.variables.insert(0x50, ("G".into(), "word".into()));
        e.ctx.slots.push(slot(4, "Word"));
        e.ctx.slots[0].is_link = true;
        e.ctx.outer_frames.insert(0, crate::nested::frame_of(&[("L4".into(), "Pointer".into(), 4)]));
        assert_eq!(e.forward_pair_call(0), Some(8));
        assert_eq!(e.found.flats[&0].1[0], "  P0100(15, 15, G, L4);");
    }

    #[test]
    fn far_call_uses_the_declared_outer_words() {
        let mut e = engine(vec![
            0x6a, 15, 0x6a, 15, 0xff, 0x36, 0x50, 0, 0x8b, 0x7e, 4,
            0x36, 0xff, 0x75, 0xfe, 0x36, 0xff, 0x75, 0xfc, 0x0e,
        ], vec![slot(14, "Word"), slot(12, "Word"), slot(10, "Word"), slot(8, "Word"), slot(6, "Word")]);
        e.ctx.spans.push(0);
        e.ctx.variables.insert(0x50, ("G".into(), "word".into()));
        e.ctx.slots.push(slot(4, "Word"));
        e.ctx.slots[0].is_link = true;
        e.ctx.outer_frames.insert(0, crate::nested::frame_of(&[
            ("L2".into(), "Word".into(), 2), ("L4".into(), "Word".into(), 2),
        ]));
        assert_eq!(e.forward_pair_call(0), Some(8));
        assert_eq!(e.found.flats[&0].1[0], "  P0100(15, 15, G, L2, L4);");
    }
}
