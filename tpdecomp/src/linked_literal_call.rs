//! G+ nested procedure calls ending in a short string and a frame link.
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::{s1a, s1b_help};

#[path = "coordinate_call.rs"]
mod coordinate_call;

enum Coordinate {
    Immediate(i64),
    Computed(String),
    WidenedByte(String),
}

impl Engine {
    /// Resolve only a recorded shortstring start. The pool parser has already
    /// removed the length byte; a typed string may impose a smaller bound.
    pub(crate) fn cs_literal_arg(&self, pos: i64, capacity: Option<i64>) -> Option<(i64, String, i64)> {
        let ("cs", offset, count) = s1a::string_ptr_arm(&self.insns, pos)? else { return None };
        let bytes = self.ctx.record_text.get(&offset)?;
        if bytes.len() > 255 || bytes.len() as i64 > capacity.unwrap_or(255)
            || offset + 1 + bytes.len() as i64 > 65536
        {
            return None;
        }
        Some((offset, s1b_help::pas_string_literal(bytes), pos + count))
    }

    pub(super) fn linked_literal_call(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus {
            return None;
        }
        let mut at = pos;
        let mut values = Vec::new();
        loop {
            if let Some(value) = s1b_help::push_immediate(self.insns.get(at as usize)?) {
                values.push(Coordinate::Immediate(value));
                at += 1;
            } else if let Some((expr, next)) = self.pushed_coordinate(at as usize) {
                values.push(Coordinate::Computed(expr));
                at = next as i64;
            } else if self.has_link() && self.insns[at as usize].raw == [0x8b, 0x7e, 4] {
                // The literal reloads DI, so the static link after it must
                // still be proven independently of this captured argument.
                let code = &self.insns[at as usize..];
                let hops = super::matrix_call::link(code)?;
                let disp = super::matrix_call::ss(code.get(hops)?, 0x8a, 0x45)?;
                let (name, kind) = self.ancestor_local(hops, disp)?;
                if kind != "byte" || code.get(hops + 1)?.raw != [0x30, 0xe4]
                    || code.get(hops + 2)?.raw != [0x50]
                {
                    return None;
                }
                values.push(Coordinate::WidenedByte(name));
                at += hops as i64 + 3;
            } else {
                break;
            }
        }
        // A literal may be the only explicit argument of a sibling
        // procedure. Require the proven owner and the forwarded link.
        if values.is_empty() && (self.ctx.nested_owners.is_empty()
            || self.insns.get(at as usize)?.raw.first() != Some(&0xbf))
        {
            return None;
        }
        // Link recovery marks the callee's hidden slot only after proving
        // every incoming path. Check that the literal directly precedes
        // that path: no intervening arguments or other uses of DI.
        let tail = self.insns.get(at as usize + 3..)?;
        let link_len = match tail {
            [bp, ..] if bp.raw == [0x55] && !values.is_empty() => 1,
            [load, rest @ ..] if load.raw == [0x8b, 0x7e, 4] && self.has_link() => {
                let hops = rest.iter().take_while(|i| i.raw == [0x36, 0x8b, 0x7d, 4]).count();
                if rest.get(hops)?.raw != [0x57] {
                    return None;
                }
                hops + 2
            }
            _ => return None,
        };
        let call = tail.get(link_len)?;
        if !matches!(call.raw.as_slice(), [0xe8, _, _]) {
            return None;
        }
        let target = call.branch_target?;
        let first = self.insns[pos as usize].addr;
        let end = call.end();
        let stop = self.take(pos, end - first)?;
        if stop != at + 4 + link_len as i64 || !self.span_set.contains(&target)
            || self.ctx.results.contains_key(&target) || self.ctx.constructors.contains(&target)
            || self.insns[pos as usize..stop as usize].iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || self.insns[pos as usize + 1..stop as usize].iter().any(|i|
                self.label_addrs.contains(&i.addr) || self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        if !self.ctx.nested_owners.is_empty() {
            let caller = self.own_start()?;
            let owner = std::iter::once(caller).chain(crate::nested::parameters::owners(&self.ctx, caller))
                .nth(link_len - 1)?;
            if self.ctx.nested_owners.get(&target) != Some(&owner) {
                return None;
            }
        }
        let (prefix, string) = crate::nested::literal_links::signature(
            self.ctx.params.get(&target)?, *self.ret_of.get(&target)?, true,
        )?;
        if prefix.len() != values.len() {
            return None;
        }
        let mut items = Vec::new();
        for (slot, value) in prefix.iter().zip(values) {
            items.push(match value {
                Coordinate::Immediate(n) => s1b_help::immediate_argument(n, slot)?,
                Coordinate::WidenedByte(name) if matches!(slot.typename.as_str(), "Word" | "Integer") => name,
                Coordinate::Computed(expr) if matches!(slot.typename.as_str(), "Word" | "Integer" | "Byte") => expr,
                _ => return None,
            });
        }
        let (text, literal) = if let Some((offset, text, next)) = self.cs_literal_arg(at, string.capacity) {
            if next != at + 3 || (!self.ctx.run_order.is_empty() && !self.ctx.run_order.contains(&offset)) {
                return None;
            }
            (text, Some(offset))
        } else {
            let ("lea", depth, _) = crate::m1::str_chain_arm(&self.insns, at)? else { return None };
            let (space, name) = self.frame_string(depth)?;
            if space != "local" || self.ctx.frame_caps.get(&depth).copied().unwrap_or(255)
                > string.capacity.unwrap_or(255) { return None; }
            (name, None)
        };
        items.push(text);
        let name = s1b_help::own_name(&self.ctx, target);
        let lines = s1a::fold_call(&format!("  {name}("), &items, ");", ",", 100, STATEMENT_CAP as i64);
        if lines.iter().any(|line| line.len() > STATEMENT_CAP) || literal.is_some_and(|off| !self.note_literal(off)) {
            return None;
        }
        self.consumed.extend(pos..stop);
        self.found.flats.insert(first, (end, lines));
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{model::ParamSlotMirror, s1b::SpanCtx, s6::disassemble_rs};

    fn sample() -> Engine {
        let code = [0x6a, 0xb4, 0xbf, 0x40, 0, 0x0e, 0x57, 0x55, 0xe8, 0xf5, 0xfe];
        let mut ctx = SpanCtx { g_plus: true, body_start: 256, ..Default::default() };
        ctx.spans.push(0);
        ctx.record_text.insert(64, b"a'b".to_vec());
        ctx.params.insert(0, [(10, 2, "Byte"), (6, 4, "string"), (4, 2, "Word")]
            .into_iter().map(|(offset, size, ty)| ParamSlotMirror {
                offset, size, typename: ty.into(), is_var: false, is_result: false,
                is_link: offset == 4, capacity: (size == 4).then_some(3),
            }).collect());
        Engine::new(disassemble_rs(&code, 256, &Default::default()), ctx, false)
    }

    #[test]
    fn right_aligned_frame_string_needs_no_literal() {
        let mut ctx = sample().ctx;
        ctx.params.get_mut(&0).unwrap()[0].typename = "Word".into();
        ctx.frame_caps.insert(258, 3);
        ctx.frame_locals.insert(258, ("L258".into(), "string".into()));
        let mut code = b"\x8a\x86\xfe\xfe\x30\xe4\xd1\xe0\x8b\xf0\xd1\xe0\x01\xf0\
            \x8b\xd0\xb8\x2c\x01\x2b\xc2\x50\x8d\xbe\xfe\xfe\x16\x57\x55\xe8".to_vec();
        code.extend((-258i16 - code.len() as i16).to_le_bytes());
        let mut e = Engine::new(disassemble_rs(&code, 256, &Default::default()), ctx, false);
        assert_eq!(e.linked_literal_call(0), Some(15));
        assert_eq!(e.found.flats[&256].1, ["  P0000(300 - Length(L258) * 6, L258);"]);
        assert!(e.found.order.is_empty());
    }

    #[test]
    fn sole_literal_requires_a_shared_parent() {
        let mut ctx = sample().ctx;
        ctx.spans.push(256);
        ctx.params.get_mut(&0).unwrap().remove(0);
        ctx.ret_of_memo = None;
        ctx.span_set_memo = None;
        ctx.slots.push(ctx.params[&0][1].clone());
        ctx.nested_owners.insert(256, 512);
        ctx.nested_owners.insert(0, 384);
        let code = [0xbf, 64, 0, 0x0e, 0x57, 0x8b, 0x7e, 4, 0x57, 0xe8, 0xf4, 0xfe];
        let mut e = Engine::new(disassemble_rs(&code, 256, &Default::default()), ctx, false);
        assert_eq!(e.linked_literal_call(0), None);
        assert!(e.found.order.is_empty());
        e.ctx.nested_owners.insert(0, 512);
        assert_eq!(e.linked_literal_call(0), Some(6));
        assert_eq!(e.found.flats[&256].1, ["  P0000('a''b');"]);
        assert_eq!(e.found.order, [64]);
    }

    #[test]
    fn byte_prefix_and_hidden_frame() {
        let mut e = sample();
        assert_eq!(e.linked_literal_call(0), Some(6));
        assert_eq!(e.found.order, [64]);
        assert_eq!(e.found.flats[&256].1, ["  P0000(180, 'a''b');"]);
    }

    #[test]
    fn parent_link_follows_the_literal_without_extra_arguments() {
        let mut ctx = sample().ctx;
        ctx.slots.push(ctx.params[&0][2].clone());
        let code = [
            0x6a, 1, 0xbf, 0x40, 0, 0x0e, 0x57,
            0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 0x57, 0xe8, 0xee, 0xfe,
        ];
        let mut e = Engine::new(disassemble_rs(&code, 256, &Default::default()), ctx, false);
        e.insns[4].raw = vec![0x6a, 0];
        assert_eq!(e.linked_literal_call(0), None);
        e.insns[4].raw = vec![0x8b, 0x7e, 4];
        assert_eq!(e.linked_literal_call(0), Some(8));
    }

    #[test]
    fn captured_byte_before_literal_requires_word_formal_and_unsigned_load() {
        let mut ctx = sample().ctx;
        ctx.spans.push(256);
        ctx.slots.push(ctx.params[&0][2].clone());
        ctx.outer_frames.entry(256).or_default().insert(300, ("Col".into(), "byte".into()));
        let code = [
            0x8b, 0x7e, 4, 0x36, 0x8a, 0x85, 0xd4, 0xfe, 0x30, 0xe4, 0x50,
            0xbf, 64, 0, 0x0e, 0x57, 0x8b, 0x7e, 4, 0x57, 0xe8, 0xe9, 0xfe,
        ];
        let mut e = Engine::new(disassemble_rs(&code, 256, &Default::default()), ctx, false);
        assert_eq!(e.linked_literal_call(0), None);
        e.ctx.params.get_mut(&0).unwrap()[0].typename = "Word".into();
        e.insns[2].raw = vec![0x98];
        assert_eq!(e.linked_literal_call(0), None);
        assert!(e.found.order.is_empty() && e.consumed.is_empty());
        e.insns[2].raw = vec![0x30, 0xe4];
        assert_eq!(e.linked_literal_call(0), Some(10));
        assert_eq!(e.found.flats[&256].1, ["  P0000(Col, 'a''b');"]);
        assert_eq!(e.found.order, [64]);
    }

    #[test]
    fn computed_first_coordinate_requires_the_correct_pool_and_owner() {
        let mut ctx = sample().ctx;
        ctx.spans.push(256);
        ctx.nested_owners.insert(0, 256);
        ctx.frame_locals.insert(2, ("I".into(), "word".into()));
        ctx.run_order.push(64);
        let x = ParamSlotMirror { offset: 12, typename: "Word".into(), ..ctx.params[&0][0].clone() };
        ctx.params[&0].insert(0, x);
        ctx.ret_of_memo = None;
        let code = [0x6b, 0x46, 0xfe, 20, 0x50, 0x6a, 1, 0xbf, 64, 0, 0x0e, 0x57, 0x55, 0xe8, 0xf0, 0xfe];
        let mut e = Engine::new(disassemble_rs(&code, 256, &Default::default()), ctx, false);
        e.ctx.nested_owners.insert(0, 128);
        assert_eq!(e.linked_literal_call(0), None);
        e.ctx.nested_owners.insert(0, 256);
        e.ctx.run_order[0] = 65;
        assert_eq!(e.linked_literal_call(0), None);
        assert!(e.found.order.is_empty() && e.consumed.is_empty());
        e.ctx.run_order[0] = 64;
        assert_eq!(e.linked_literal_call(0), Some(8));
        assert_eq!(e.found.flats[&256].1, ["  P0000(I * 20, 1, 'a''b');"]);
    }

    #[test]
    fn reject_unproven_frame_or_invalid_literal_without_recording_it() {
        for case in 0..5 {
            let mut e = sample();
            match case {
                0 => e.ctx.params.get_mut(&0).unwrap()[2].is_link = false,
                1 => e.ctx.record_text.clear(),
                2 => e.ctx.params.get_mut(&0).unwrap()[1].capacity = Some(2),
                3 => e.insns[2].raw = vec![0x1e],
                _ => e.ctx.g_plus = false,
            }
            assert_eq!(e.linked_literal_call(0), None);
            assert!(e.found.order.is_empty() && e.consumed.is_empty());
        }
    }
}
