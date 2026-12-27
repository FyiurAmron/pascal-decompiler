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

fn coordinate_bias(code: &[MInsn]) -> Option<String> {
    match code {
        [] => Some(String::new()),
        [ins] if matches!(ins.raw.as_slice(), [0x2d, _, _]) => {
            let n = i_le(&ins.raw[1..]);
            (n >= 3).then(|| format!(" - {n}"))
        }
        [_] | [_, _] if code.iter().all(|i| i.raw == [0x40]) => Some(format!(" + {}", code.len())),
        [_] | [_, _] if code.iter().all(|i| i.raw == [0x48]) => Some(format!(" - {}", code.len())),
        _ => None,
    }
}

impl Engine {
    // A coordinate can load the link once and leave DI live for the row
    // calculation. A local right operand instead precedes the link load.
    fn pair_string_row(&self, code: &[MInsn], shared: bool) -> Option<String> {
        let [index @ .., scale, add, bias, ss, di] = code else { return None };
        let stride = super::outer_string::row_stride(scale)?;
        if !shared && code.first()?.raw == [0x8b, 0x7e, 4] {
            return Some(self.outer_row(code, stride)?.text);
        }
        let [0x81, 0xc7, lo, hi] = bias.raw.as_slice() else { return None };
        let folded = -i_le(&[*lo, *hi]);
        if add.raw != [3, 0xf8] || ss.raw != [0x16] || di.raw != [0x57] {
            return None;
        }
        let [right, extend, save, rest @ ..] = index else { return None };
        let (right, rest) = if shared {
            (self.row_index_byte(right, extend)?, rest)
        } else {
            let [link, tail @ ..] = rest else { return None };
            let ("local", depth, 1) = crate::s1a::index_counter_load(right)? else { return None };
            let (name, kind) = self.ctx.frame_locals.get(&depth)?;
            if kind != "byte" || extend.raw != [0x30, 0xe4] || link.raw != [0x8b, 0x7e, 4] {
                return None;
            }
            (name.clone(), tail)
        };
        let [left, widen, sum, dec] = rest else { return None };
        if save.raw != [0x8b, 0xd0] || sum.raw != [3, 0xc2] || dec.raw != [0x48] {
            return None;
        }
        let left = self.row_index_byte(left, widen)?;
        let rows = self.outer_string_array(1, folded, stride)?;
        Some(format!("{rows}[{left} + {right} - 1]"))
    }

    fn pair_string(&self, code: &[MInsn], shared: bool) -> Option<(String, Option<i64>)> {
        if !shared && code.len() == 3 {
            let ("lit", id, _) = crate::m1::str_chain_arm(code, 0)? else { return None };
            let text = self.ctx.record_text.get(&id)?;
            return (text.len() <= 255).then(|| (help::pas_string_literal(text), Some(id)));
        }
        if !shared && code.len() == 4 {
            let (_, name, _) = self.outer_string_arm(*self.by_addr.get(&code[0].addr)?)?;
            return Some((name, None));
        }
        Some((self.pair_string_row(code, shared)?, None))
    }

    // A Pointer local can supply two individual Word formals. TPC 7.0
    // pushes the high then low word directly through this absolute view.
    fn pair_word_view(&self, pair: &[MInsn], hops: usize) -> Option<(String, String)> {
        let [high, low] = pair else { return None };
        let disp = frame_push(low, true)?;
        if disp > -4 || frame_push(high, true)? != disp + 2 {
            return None;
        }
        let (anchor, kind) = self.ancestor_local(hops, disp)?;
        // A synthesized capture alias is declared only for statement uses.
        // The absolute declaration itself must name the original local.
        if kind != "pointer" || crate::frame_layout::declared_depth(&anchor, "Pointer") != Some(-disp) {
            return None;
        }
        let name = format!("Words{anchor}");
        let view = crate::ancestor_arrays::absolute_view("array[0..1] of Word", &anchor);
        self.checked_pair_view(name, view)
    }

    fn checked_pair_view(&self, name: String, view: String) -> Option<(String, String)> {
        if self.ctx.index_views.get(&name).is_some_and(|old| old != &view)
            || self.ctx.frame_locals.values().any(|(local, _)| local.eq_ignore_ascii_case(&name))
        {
            return None;
        }
        Some((name, view))
    }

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

    pub(super) fn signed_coordinate_arg(&self, code: &[MInsn]) -> Option<String> {
        match code {
            // TPC evaluates the right operand into DX first.
            [right, sx, save, left, sy, add, bias @ .., push] if sx.raw == [0x98]
                && save.raw == [0x8b, 0xd0] && sy.raw == [0x98] && add.raw == [3, 0xc2]
                && push.raw == [0x50] =>
            {
                Some(format!("{} + {}{}", self.signed_coordinate(left)?, self.signed_coordinate(right)?,
                    coordinate_bias(bias)?))
            }
            [load, extend, bias @ .., push] if extend.raw == [0x98] && push.raw == [0x50] => {
                Some(format!("{}{}", self.signed_coordinate(load)?, coordinate_bias(bias)?))
            }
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
            [_, extend, ..] if !byte && extend.raw == [0x98] => {
                self.signed_coordinate_arg(code)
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
        let parent_first = code.first()?.raw == [0x8b, 0x7e, 4];
        if !parent_first && !matches!(code[0].raw.first(), Some(0x6a | 0x68 | 0x69 | 0x6b | 0xff | 0x8a)) {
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
        // A bounded parent string needs an absolute view for a plain
        // var string formal. TPC reloads DI after pushing its SS address.
        let formal = visible.last()?;
        let var_text = formal.is_var && formal.typename == "string";
        if parent_first && (!var_text || visible.len() != 1) {
            return None;
        }
        let pair_len = if var_text { 4 } else if element_last { 0 } else if formal.is_var { 3 } else { 2 };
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
        // With just a var string, the first link load forms the far
        // argument and a second load supplies the sibling's static link.
        if scalars.is_empty() && !parent_first {
            return None;
        }
        let string_pair = scalars.last().is_some_and(|s| s.typename == "string");
        let view = if var_text {
            if !reload || formal.size != 4 || formal.capacity.unwrap_or(255) != 255
                || !scalars.iter().all(word)
                || self.scalar_link_target(pos as usize + body.len())? != (target, call.end())
                || code[..=at].iter().any(|i| self.ctx.unlifted_sites.contains(&i.addr))
            {
                return None;
            }
            let (disp, anchor, cap) = self.outer_string_arm(pos + prefix.len() as i64)?;
            if cap >= 255 || crate::frame_layout::declared_depth(&anchor, "string") != Some(-disp) {
                return None;
            }
            let view = crate::ancestor_arrays::absolute_view("string", &anchor);
            Some(self.checked_pair_view(format!("Text{anchor}"), view)?)
        } else if string_pair && tail.len() == 2 && tail.iter().all(word) {
            self.pair_word_view(pair, hops)
        } else { None };
        if string_pair && (!di || !outer || !scalars[..scalars.len() - 1].iter().all(word)
            || self.ret_of.get(&target) != Some(&(visible.first()?.offset + visible.first()?.size - 4)))
        {
            return None;
        }
        let mut literal = None;
        let mut shared = false;
        let mut args = Vec::new();
        for (i, slot) in scalars.iter().enumerate() {
            if string_pair && i + 1 == scalars.len() {
                if slot.is_var || slot.size != 4 {
                    return None;
                }
                let (text, id) = self.pair_string(prefix, shared)?;
                literal = id;
                args.push(text);
                prefix = &[];
                break;
            }
            let end = prefix.iter().position(|ins| ins.id == crate::x86_ids::X86_INS_PUSH)? + 1;
            if string_pair && i + 2 == scalars.len() && word(slot) {
                if let [link, read, extend, push] = &prefix[..end] {
                    if link.raw == [0x8b, 0x7e, 4] && push.raw == [0x50] {
                        args.push(self.row_index_byte(read, extend)?);
                        shared = true;
                        prefix = &prefix[end..];
                        continue;
                    }
                }
            }
            if element_last && i + 1 == scalars.len() && end < 3 {
                return None;
            }
            let arg = self.pair_scalar(&prefix[..end], slot).or_else(|| {
                if !(element_last || string_pair) || !word(slot) {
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
        if let Some((name, _)) = &view {
            if var_text {
                args.push(name.clone());
            } else {
                args.extend([format!("{name}[1]"), format!("{name}[0]")]);
            }
        } else if !element_last {
            args.extend(self.pair_actuals(pair, tail, hops)?);
        }
        let line = format!("  {}({});", help::own_name(&self.ctx, target), args.join(", "));
        if line.len() > STATEMENT_CAP || literal.is_some_and(|id| !self.note_literal(id)) {
            return None;
        }
        if let Some((name, declaration)) = view {
            self.ctx.index_views.insert(name, declaration);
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
    fn sibling_takes_only_a_bounded_parent_string() {
        let mut link = slot(4, "Word");
        link.is_link = true;
        let mut text = slot(6, "string");
        text.is_var = true;
        let mut e = engine(vec![
            0x8b, 0x7e, 4, 0x81, 0xc7, 0, 0xff, 0x16, 0x57,
            0x8b, 0x7e, 4, 0x57,
        ], vec![text, link.clone()]);
        e.ctx.spans.push(0);
        e.ctx.slots.push(link);
        e.ctx.outer_frames.entry(0).or_default().insert(256, ("L256".into(), "string[8]".into()));
        e.ctx.nested_owners.extend([(0, 512), (256, 512)]);
        e.label_addrs.insert(9);
        assert_eq!(e.forward_pair_call(0), None);
        e.label_addrs.clear();
        e.ctx.params[&256][0].is_var = false;
        assert_eq!(e.forward_pair_call(0), None);
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        e.ctx.params[&256][0].is_var = true;
        assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(7));
        assert_eq!(e.ctx.index_views["TextL256"], "string absolute L256");
        assert_eq!(e.found.flats[&0].1, ["  P0100(TextL256);"]);
    }

    #[test]
    fn bounded_parent_string_as_sibling_var_argument() {
        let mut link = slot(4, "Word");
        link.is_link = true;
        let mut text = slot(6, "string");
        text.is_var = true;
        let mut e = engine(vec![
            0xff, 0x76, 6, 0x8b, 0x7e, 4, 0x81, 0xc7, 0xf6, 0xff, 0x16, 0x57,
            0x8b, 0x7e, 4, 0x57,
        ], vec![slot(10, "Word"), text, link.clone()]);
        e.ctx.spans.push(0);
        e.ctx.slots = vec![slot(6, "Word"), link];
        e.ctx.outer_frames.entry(0).or_default().insert(10, ("L10".into(), "string[5]".into()));
        e.ctx.nested_owners.extend([(0, 512), (256, 384)]);
        assert_eq!(e.forward_pair_call(0), None);
        e.ctx.nested_owners.insert(256, 512);
        e.ctx.index_views.insert("TextL10".into(), "Word absolute L2".into());
        assert_eq!(e.forward_pair_call(0), None);
        e.ctx.index_views.clear();
        assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(8));
        assert_eq!(e.ctx.index_views["TextL10"], "string absolute L10");
        assert_eq!(e.found.flats[&0].1, ["  P0100(A0, TextL10);"]);
    }

    #[test]
    fn literal_and_bounded_outer_string_share_a_word_view() {
        // TPC 7.0 {$G+}: WordsL4: array[0..1] of Word absolute L4.
        // TPD0C6B 2B6B, 2B83 and 2B9B match through E8 after rebasing literals.
        let mut e = strings(vec![0x6a, 25, 0x6a, 18, 0xbf, 42, 0, 0x0e, 0x57]);
        e.ctx.record_text.insert(42, b" PROG: ".to_vec());
        e.ctx.index_views.insert("WordsL4".into(), "Word absolute L2".into());
        assert_eq!(e.forward_pair_call(0), None);
        assert!(e.found.order.is_empty() && e.consumed.is_empty());
        e.ctx.index_views.clear();
        assert_eq!(e.forward_pair_call(0), Some(10));
        assert_eq!(e.found.order, [42]);
        assert_eq!(e.found.flats[&0].1, ["  P0100(25, 18, ' PROG: ', WordsL4[1], WordsL4[0]);"]);
        assert_eq!(e.ctx.index_views["WordsL4"], "array[0..1] of Word absolute L4");

        let mut e = strings(vec![0x6a, 7, 0x6a, 19, 0x8b, 0x7e, 4, 0x81, 0xc7, 10, 0xdf, 0x16, 0x57]);
        assert_eq!(e.forward_pair_call(0), None);
        assert!(e.ctx.index_views.is_empty());
        e.ctx.outer_frames.get_mut(&0).unwrap().insert(8438, ("L8438".into(), "string[8]".into()));
        assert_eq!(e.forward_pair_call(0), Some(11));
        assert_eq!(e.found.flats[&0].1, ["  P0100(7, 19, L8438, WordsL4[1], WordsL4[0]);"]);
    }

    fn strings(mut code: Vec<u8>) -> Engine {
        code.extend([0x8b, 0x7e, 4, 0x36, 0xff, 0x75, 0xfe, 0x36, 0xff, 0x75, 0xfc, 0x57]);
        let mut link = slot(4, "Word");
        link.is_link = true;
        let mut e = engine(code, vec![
            slot(16, "Word"), slot(14, "Word"), slot(10, "string"),
            slot(8, "Word"), slot(6, "Word"), link.clone(),
        ]);
        e.ctx.spans.push(0);
        e.ctx.nested_owners.extend([(0, 512), (256, 512)]);
        e.ctx.slots.push(link);
        e.ctx.outer_frames.insert(0, crate::nested::frame_of(&[("L4".into(), "Pointer".into(), 4)]));
        e
    }

    #[test]
    fn signed_coordinates_and_literal_reload_the_grandparent() {
        // Static TPC 7.0: TPD0C6B 40C3, with the string and call rebased.
        let mut link = slot(4, "Word");
        link.is_link = true;
        let mut e = engine(vec![
            0x8a, 0x46, 12, 0x98, 0x48, 0x50, 0x8a, 0x46, 6, 0x98, 0x8b, 0xd0,
            0x8a, 0x46, 10, 0x98, 3, 0xc2, 0x2d, 3, 0, 0x50, 0xbf, 42, 0, 0x0e, 0x57,
            0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 0x36, 0xff, 0x75, 0xfa, 0x36, 0xff, 0x75, 0xf8, 0x57,
        ], vec![slot(16, "Word"), slot(14, "Word"), slot(10, "string"),
            slot(8, "Word"), slot(6, "Word"), link.clone()]);
        e.ctx.spans.push(0);
        e.ctx.nested_owners.extend([(0, 320), (320, 512), (256, 512)]);
        e.ctx.slots = vec![slot(12, "Byte"), slot(10, "Byte"), slot(8, "Byte"), slot(6, "Byte"), link];
        e.ctx.outer_frames.entry(0).or_default();
        e.ctx.outer_frames.insert(320, crate::nested::frame_of(&[("L8".into(), "Pointer".into(), 4)]));
        assert_eq!(e.forward_pair_call(0), None);
        assert!(e.ctx.index_views.is_empty());
        e.ctx.record_text.insert(42, b"AB".to_vec());
        assert_eq!(e.forward_pair_call(0), Some(21));
        assert_eq!(e.found.flats[&0].1,
            ["  P0100(ShortInt(A0) - 1, ShortInt(A1) + ShortInt(A3) - 3, 'AB', WordsL8[1], WordsL8[0]);"]);
    }

    #[test]
    fn coordinate_keeps_di_for_a_declared_string_row() {
        // TPC 7.0 G+: Put(5,Y,A[X+Y-1],WordsL4[1],WordsL4[0]).
        let mut e = strings(vec![
            0x6a, 5, 0x8b, 0x7e, 4, 0x36, 0x8a, 0x85, 0x32, 0xff, 0x30, 0xe4, 0x50,
            0x36, 0x8a, 0x85, 0x32, 0xff, 0x30, 0xe4, 0x8b, 0xd0,
            0x36, 0x8a, 0x85, 0x33, 0xff, 0x30, 0xe4, 3, 0xc2, 0x48,
            0x6b, 0xc0, 27, 3, 0xf8, 0x81, 0xc7, 0x19, 0xff, 0x16, 0x57,
        ]);
        e.ctx.outer_frames.get_mut(&0).unwrap().extend(crate::nested::frame_of(&[
            ("LCC".into(), "array[1..7] of string[26]".into(), 189),
            ("L205".into(), "Byte".into(), 1), ("L206".into(), "Byte".into(), 1),
        ]));
        e.insns[12].raw[2] = 26;
        assert_eq!(e.forward_pair_call(0), None);
        e.insns[12].raw[2] = 27;
        e.label_addrs.insert(e.insns[5].addr);
        assert_eq!(e.forward_pair_call(0), None);
        e.label_addrs.clear();
        assert_eq!(e.forward_pair_call(0), Some(22));
        assert_eq!(e.found.flats[&0].1,
            ["  P0100(5, L206, LCC[L205 + L206 - 1], WordsL4[1], WordsL4[0]);"]);
    }

    #[test]
    fn linked_string_element_forwards_words_or_a_verified_pointer() {
        // TPC 7.0 {$G+,S-}: D(x,y,Ord(s[i]),q) with q: Pointer matches
        // TPD0C6B:297C's 102 bytes except for the near call displacement.
        for pointer in [false, true] {
            check_string_element(pointer);
        }
    }

    fn check_string_element(pointer: bool) {
        let mut link = slot(4, "Word");
        link.is_link = true;
        let mut tail = if pointer { vec![slot(6, "Pointer")] } else { vec![slot(8, "Word"), slot(6, "Word")] };
        tail.push(link);
        let mut formals = vec![slot(14, "Word"), slot(12, "Word"), slot(10, "Byte")];
        formals.extend_from_slice(&tail);
        let mut e = engine(vec![
            0xff, 0x76, 16, 0xff, 0x76, 14, 0x8a, 0x86, 0xff, 0xfe, 0x30, 0xe4, 0x8b, 0xf8,
            0x8a, 0x83, 0, 0xff, 0x50, 0xff, 0x76, 8, 0xff, 0x76, 6, 0x8b, 0x7e, 4, 0x57,
        ], formals);
        e.ctx.slots = vec![slot(16, "Word"), slot(14, "Word"), slot(10, "string")];
        e.ctx.slots.extend(tail);
        e.ctx.param_temps.insert(256, "A2".into());
        e.ctx.frame_locals.insert(257, ("L257".into(), "byte".into()));
        e.label_addrs.insert(e.insns[5].addr);
        assert_eq!(e.forward_pair_call(0), None);
        e.label_addrs.clear();
        assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(12));
        let args = if pointer { "A3" } else { "A3, A4" };
        assert_eq!(e.found.flats[&0].1[0], format!("  P0100(A0, A1, Ord(A2[L257]), {args});"));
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
