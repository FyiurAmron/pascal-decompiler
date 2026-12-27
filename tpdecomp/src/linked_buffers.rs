//! G+ nested calls passing buffer elements by reference or as pointers.

use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::{own_name, push_immediate, var_text};

impl Engine {
    fn buffer_element(&self, pos: i64, outer: bool) -> Option<String> {
        let (depth, buffers) = if outer {
            let caller = self.own_start()?;
            if !self.has_link() || !self.ctx.nested_owners.contains_key(&caller) {
                return None;
            }
            (-self.outer_address_disp(pos)?, self.ctx.outer_buffers.get(&caller)?)
        } else {
            let (depth, len) = crate::m1::lea_str_arm(&self.insns, pos)?;
            if len != if depth <= 128 { 5 } else { 6 } {
                return None;
            }
            (depth, &self.ctx.frame_buffers)
        };
        let mut elements = buffers.iter().filter_map(|(&base, (name, width))| {
            let index = base - depth;
            (0..*width).contains(&index).then(|| format!("{name}[{index}]"))
        });
        let element = elements.next()?;
        elements.next().is_none().then_some(element)
    }

    // Either the current frame or its parent supplies the buffers. A far procedure in
    // the same segment takes PUSH CS instead of a hidden link argument.
    fn buffer_far_call(&mut self, pos: i64, outer: bool) -> Option<i64> {
        let rest = self.insns.get(pos as usize..)?;
        let width = if outer { 4 } else { 3 };
        let mut pointers = 0;
        while if outer {
            self.outer_address_disp(pos + (width * pointers) as i64).is_some()
        } else {
            crate::m1::lea_str_arm(rest, (width * pointers) as i64).is_some()
        } {
            pointers += 1;
        }
        if pointers == 0 { return None; }
        let mut tail = width * pointers;
        while push_immediate(rest.get(tail)?).is_some() {
            tail += 1;
        }
        let code = rest.get(..tail + 2)?;
        let call = &code[tail + 1];
        if code[tail].raw != [0x0e] || !matches!(call.raw.as_slice(), [0xe8, _, _]) {
            return None;
        }
        let target = call.branch_target?;
        let slots = self.ctx.params.get(&target)?;
        let flags = &code[width * pointers..tail];
        let bytes = (4 * pointers + 2 * flags.len()) as i64;
        if slots.len() != pointers + flags.len() || self.ret_of.get(&target) != Some(&bytes)
            || self.ctx.nested_owners.contains_key(&target)
            || !self.span_set.contains(&target)
            || self.ctx.constructors.contains(&target) || self.ctx.declined_calls.contains_key(&call.addr)
            || code.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
        {
            return None;
        }
        if let Some(result) = self.ctx.results.get(&target) {
            // A var Byte and a bounded value string both pass SS:DI.
            // Only the callee signature distinguishes these from pointers.
            let [byte, string] = slots.as_slice() else { return None };
            if !outer || pointers != 2 || !flags.is_empty()
                || slots.iter().any(|s| s.size != 4 || s.is_link || s.is_result)
                || byte.offset != 10 || !byte.is_var || byte.typename != "Byte"
                || string.offset != 6 || string.is_var || string.typename != "string"
            {
                return None;
            }
            let element = self.buffer_element(pos, true)?;
            let (_, text, capacity) = self.outer_string_arm(pos + 4)?;
            if string.capacity.unwrap_or(255) != capacity { return None; }
            let store = rest.get(code.len())?;
            let depth = self.frame_disp(pos + code.len() as i64, 0x89, 0)?;
            if self.label_addrs.contains(&store.addr) || call.end() != store.addr
                || (store.raw.len() == 3) != (depth <= 128)
            {
                return None;
            }
            let (dst, kind) = self.ctx.frame_locals.get(&depth)?;
            let name = own_name(&self.ctx, target);
            let rhs = format!("{name}({element}, {text})");
            let rhs = match (result.as_str(), kind.as_str()) {
                ("Word", "word") | ("Integer", "integer") => rhs,
                ("Word", "integer") => format!("Integer({rhs})"),
                ("Integer", "word") => format!("Word({rhs})"),
                _ => return None,
            };
            let stop = self.straight_group(pos, code.len() + 1)?;
            return self.commit_line(pos, stop, format!("  {dst} := {rhs};"));
        }
        let mut args = Vec::new();
        let mut offset = 6 + bytes;
        for (i, slot) in slots.iter().enumerate() {
            if slot.is_link || slot.is_var || slot.is_result { return None; }
            if i < pointers {
                if slot.size != 4 || slot.typename != "Pointer" { return None; }
                let element = self.buffer_element(pos + (width * i) as i64, outer)?;
                let element = match element.strip_suffix("[0]") {
                    Some(buffer) => buffer,
                    None if outer => &element,
                    None => return None,
                };
                args.push(format!("@{element}"));
            } else {
                if slot.typename != "Boolean" { return None; }
                args.push(super::literal_call::argument(&flags[i - pointers], slot)?);
            }
            offset -= slot.size;
            if slot.offset != offset { return None; }
        }
        let stop = self.straight_group(pos, code.len())?;
        let name = own_name(&self.ctx, target);
        self.commit_line(pos, stop, format!("  {name}({});", args.join(", ")))
    }

    pub(super) fn linked_buffer_call(&mut self, pos: i64) -> Option<i64> {
        let first = &self.insns.get(pos as usize)?.raw;
        if first == &[0x8b, 0x7e, 4] || first.first() == Some(&0x8d) {
            if let Some(stop) = self.buffer_far_call(pos, first.first() != Some(&0x8d)) { return Some(stop); }
        }
        let rest = self.insns.get(pos as usize..)?;
        let outer = rest.first()?.raw == [0x8b, 0x7e, 4];
        let global = rest[0].raw.first() == Some(&0xbf);
        if !outer && !global && rest[0].raw.first() != Some(&0x8d) {
            return None;
        }
        let width = if outer { 4 } else { 3 };
        let single = !global && push_immediate(rest.get(width)?).is_some();
        let tail = if single { width } else { 2 * width };
        let value = rest.get(tail)?;
        // A child taking only var arguments gets BP immediately after the addresses.
        let refs = outer && value.raw == [0x55];
        let link = tail + usize::from(!refs);
        let code = rest.get(..link + if single && outer { 3 } else { 2 })?;
        let call = code.last()?;
        let (target, end) = self.scalar_link_target(pos as usize + link)?;
        let stop = pos + code.len() as i64;
        if end != call.end() || call.branch_target != Some(target)
            || !self.span_set.contains(&target) || self.ctx.results.contains_key(&target)
            || self.ctx.constructors.contains(&target) || self.ctx.declined_calls.contains_key(&call.addr)
            || self.take(pos, call.end() - code[0].addr)? != stop
            || code.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || code.windows(2).any(|p| p[0].end() != p[1].addr
                || self.label_addrs.contains(&p[1].addr) || self.jumpers.contains_key(&p[1].addr))
        {
            return None;
        }
        let slots = self.ctx.params.get(&target)?;
        let (hidden, visible) = slots.split_last()?;
        if (hidden.offset, hidden.size, hidden.typename.as_str()) != (4, 2, "Word")
            || !hidden.is_link || hidden.is_var
            || slots.iter().any(|s| s.is_result)
        {
            return None;
        }
        if refs {
            let [first, second] = visible else { return None };
            if !self.has_link() || !self.ctx.nested_owners.contains_key(&self.own_start()?)
                || self.ret_of.get(&target) != Some(&10) || (first.offset, second.offset) != (10, 6)
                || visible.iter().any(|s| !s.is_var || s.size != 4 || s.is_link)
            {
                return None;
            }
            let argument = |at, ty: &str| {
                let disp = self.outer_address_disp(at)?;
                match ty {
                    "Byte" => self.captured_element(1, disp, 1),
                    "Word" => Some(format!("Word((@{})^)", self.captured_element(1, disp, 2)?)),
                    _ => None,
                }
            };
            let a = argument(pos, &first.typename)?;
            let b = argument(pos + 4, &second.typename)?;
            let name = own_name(&self.ctx, target);
            return self.commit_line(pos, stop, format!("  {name}({a}, {b});"));
        }
        let (scalar, args) = visible.split_last()?;
        if scalar.offset != 6 || scalar.size != 2 || scalar.is_link || scalar.is_var
            || !matches!(scalar.typename.as_str(), "Boolean" | "Byte")
            || args.iter().any(|s| s.size != 4 || s.is_link)
        {
            return None;
        }
        let number = super::literal_call::argument(value, scalar)?;
        let buffer = self.buffer_element(pos + (tail - width) as i64, outer)?;
        let actuals = match args {
            [ptr] if single && ptr.offset == 8 && ptr.typename == "Pointer" && !ptr.is_var =>
                format!("@{buffer}"),
            [first, last] if !single && first.offset == 12 && last.offset == 8 => {
                match (first.typename.as_str(), first.is_var, last.typename.as_str(), last.is_var) {
                    ("Byte", true, "Byte", true) if !global => {
                        let byte = self.buffer_element(pos, outer)?;
                        format!("{byte}, {buffer}")
                    }
                    ("Byte", true, "Pointer", false) if !global => {
                        let byte = self.buffer_element(pos, outer)?;
                        format!("{byte}, @{buffer}")
                    }
                    ("string", false, "Byte", true) if global => {
                        let ("ds", addr, 3) = crate::s1a::string_ptr_arm(code, 0)? else { return None };
                        let entry = self.ctx.variables.get(&addr)?;
                        let cap = self.ctx.string_caps.get(&addr).copied().unwrap_or(255);
                        if entry.1 != "string" || !(1..=first.capacity.unwrap_or(255)).contains(&cap) {
                            return None;
                        }
                        let text = var_text(&self.ctx, addr, entry);
                        format!("{text}, {buffer}")
                    }
                    _ => return None,
                }
            }
            _ => return None,
        };
        let name = own_name(&self.ctx, target);
        let line = format!("  {name}({actuals}, {number});");
        if line.len() > STATEMENT_CAP {
            return None;
        }
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}

#[cfg(test)]
mod buffer_argument_tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::SpanCtx;

    fn call(string: bool, value: u8) -> Engine {
        let mut code = Vec::new();
        let mut slots = Vec::new();
        let slot = |offset, size, kind: &str| ParamSlotMirror {
            offset, size, typename: kind.into(), capacity: None, is_var: false,
            is_result: false, is_link: offset == 4,
        };
        if string {
            code.extend([0xbf, 64, 0, 0x1e, 0x57]);
            slots.push(ParamSlotMirror { capacity: Some(8), ..slot(12, 4, "string") });
            slots.push(ParamSlotMirror { is_var: true, ..slot(8, 4, "Byte") });
        } else {
            slots.push(slot(8, 4, "Pointer"));
        }
        slots.extend([slot(6, 2, "Boolean"), slot(4, 2, "Word")]);
        code.extend([0x8d, 0xbe, 0x00, 0xff, 0x16, 0x57, 0x6a, value, 0x55, 0xe8]);
        code.extend((-(code.len() as i16) - 34).to_le_bytes());
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 32], body_start: 32, body_end: 32 + code.len() as i64,
            ..Default::default()
        };
        ctx.nested_owners.insert(0, 32);
        ctx.params.insert(0, slots);
        ctx.frame_buffers.insert(300, ("Buf".into(), 100));
        ctx.variables.insert(64, ("Title".into(), "string".into()));
        ctx.string_caps.insert(64, 8);
        Engine::new(crate::s6::disassemble_rs(&code, 32, &Default::default()), ctx, false)
    }

    #[test]
    fn pointer_requires_one_unambiguous_buffer() {
        let mut e = call(false, 0);
        e.ctx.frame_buffers.insert(260, ("Other".into(), 5));
        assert_eq!(e.linked_buffer_call(0), None);
        e.ctx.frame_buffers.insert(260, ("Other".into(), 4));
        assert_eq!(e.linked_buffer_call(0), Some(6));
        assert_eq!(e.found.flats[&32].1, ["  P0000(@Buf[44], False);"]);
    }

    #[test]
    fn bounded_global_and_buffer_reference_require_canonical_boolean() {
        // Static TPC 7.0 normalizes Boolean(2) to PUSH 1.
        assert_eq!(call(true, 2).linked_buffer_call(0), None);
        let mut byte = call(true, 2);
        byte.ctx.params.get_mut(&0).unwrap()[2].typename = "Byte".into();
        assert_eq!(byte.linked_buffer_call(0), Some(9));
        assert_eq!(byte.found.flats[&32].1, ["  P0000(Title, Buf[44], 2);"]);
        let mut e = call(true, 1);
        e.ctx.string_caps.insert(64, 9);
        assert_eq!(e.linked_buffer_call(0), None);
        e.ctx.string_caps.insert(64, 8);
        assert_eq!(e.linked_buffer_call(0), Some(9));
        assert_eq!(e.found.flats[&32].1, ["  P0000(Title, Buf[44], True);"]);
    }
}
#[cfg(all(test, not(feature = "python")))]
mod tests {
    use crate::model::ParamSlotMirror;
    use crate::s1b::{Engine, RowVerdict, SpanCtx};

    fn scan(base: i64, code: &[u8]) -> Engine {
        let slot = |offset, size, kind: &str| ParamSlotMirror {
            offset, size, typename: kind.into(), capacity: None,
            is_var: false, is_link: offset == 4, is_result: false,
        };
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 32, 128], body_start: base, body_end: base + code.len() as i64,
            ..Default::default()
        };
        ctx.nested_owners.extend([(0, 128), (32, 128)]);
        ctx.params.insert(0, vec![slot(8, 4, "Pointer"), slot(6, 2, "Boolean"), slot(4, 2, "Word")]);
        let buffers = if base == 32 {
            ctx.slots.push(slot(4, 2, "Word"));
            ctx.outer_buffers.entry(32).or_default()
        } else {
            &mut ctx.frame_buffers
        };
        buffers.insert(300, ("Data".into(), 64));
        Engine::new(crate::s6::disassemble_rs(code, base, &Default::default()), ctx, true)
    }

    // TPC 7.0 G+: @Data[4] is 296 bytes below the owner's BP.
    const SIBLING: &[u8] = b"\x8b\x7e\x04\x81\xc7\xd8\xfe\x16\x57\x6a\0\x8b\x7e\x04\x57\xe8\xce\xff";

    fn child_call() -> Engine {
        let code = b"\x8b\x7e\x04\x81\xc7\xd8\xfe\x16\x57\
            \x8b\x7e\x04\x81\xc7\x00\xff\x16\x57\x55\xe8\xca\xff\
            \x8b\x7e\x04\x36\x8b\x85\xd8\xfe\x36\x89\x85\x00\xff\
            \x36\x8b\x85\xda\xfe\x36\x89\x85\x02\xff";
        let mut e = scan(32, code);
        e.ctx.nested_owners.insert(0, 32);
        e.ctx.outer_buffers.insert(32, [(300, ("Pad2".into(), 64))].into());
        let args = e.ctx.params.get_mut(&0).unwrap();
        for (slot, (offset, ty)) in args.iter_mut().zip([(10, "Byte"), (6, "Word")]) {
            slot.offset = offset;
            slot.size = 4;
            slot.typename = ty.into();
            slot.is_var = true;
        }
        e.ret_of.insert(0, 10);
        e
    }

    #[test]
    fn child_takes_captured_references_then_word_moves_share_di() {
        let mut e = child_call();
        assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(10));
        assert_eq!(e.found.flats[&32].1, ["  P0000(Pad2[4], Word((@Pad2[44])^));"]);
        assert_eq!(e.attempt_bundle_rows(10, false), RowVerdict::Commit(15));
        assert_eq!(e.found.flats[&54].1, [
            "  Word((@Pad2[44])^) := Word((@Pad2[4])^);",
            "  Word((@Pad2[46])^) := Word((@Pad2[6])^);",
        ]);
    }

    #[test]
    fn captured_words_need_visible_storage_and_unbroken_link() {
        for case in 0..5 {
            let mut e = child_call();
            match case {
                0 => e.ctx.params.get_mut(&0).unwrap()[1].is_var = false,
                1 => { e.ctx.nested_owners.insert(0, 128); }
                2 => { e.ctx.frame_buffers.insert(100, ("pad2".into(), 100)); }
                3 => e.ctx.outer_buffers.get_mut(&32).unwrap().get_mut(&300).unwrap().1 = 45,
                _ => { e.label_addrs.extend([e.insns[4].addr, e.insns[13].addr]); }
            }
            assert_eq!(e.linked_buffer_call(0), None);
            if case >= 2 { assert_eq!(e.captured_word_moves(10), None); }
            assert!(e.consumed.is_empty());
        }
    }

    fn far_call(pointers: usize, flags: &[u8]) -> Engine {
        let mut code = Vec::new();
        let mut slots = Vec::new();
        let mut offset = 6 + (4 * pointers + 2 * flags.len()) as i64;
        for i in 0..pointers + flags.len() {
            let (size, kind) = if i < pointers {
                code.extend_from_slice(&SIBLING[..9]);
                code[9 * i + 5] += i as u8;
                (4, "Pointer")
            } else {
                code.extend([0x6a, flags[i - pointers]]);
                (2, "Boolean")
            };
            offset -= size;
            slots.push(ParamSlotMirror {
                offset, size, typename: kind.into(), capacity: None,
                is_var: false, is_link: false, is_result: false,
            });
        }
        code.extend([0x0e, 0xe8]);
        code.extend((-(code.len() as i16) - 34).to_le_bytes());
        let mut e = scan(32, &code);
        e.ctx.nested_owners.remove(&0);
        e.ctx.params.insert(0, slots);
        e.ret_of.insert(0, (4 * pointers + 2 * flags.len()) as i64);
        e
    }

    #[test]
    fn captured_buffer_and_value_string_feed_a_word_function() {
        let example = || {
            let mut e = far_call(2, &[]);
            let code = b"\x8b\x7e\x04\x81\xc7\xd4\xfe\x16\x57\
                         \x8b\x7e\x04\x81\xc7\xcb\xfe\x16\x57\x0e\xe8\xca\xff\x89\x46\xfe";
            e.insns = crate::s6::disassemble_rs(code, 32, &Default::default());
            e.ctx.body_end = 32 + code.len() as i64;
            e.ctx.results.insert(0, "Word".into());
            let slots = e.ctx.params.get_mut(&0).unwrap();
            slots[0].typename = "Byte".into();
            slots[0].is_var = true;
            slots[1].typename = "string".into();
            slots[1].capacity = Some(8);
            e.ctx.outer_frames.entry(32).or_default().insert(309, ("Text".into(), "string[8]".into()));
            e.ctx.frame_locals.insert(2, ("Status".into(), "integer".into()));
            e
        };
        let mut e = example();
        assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(11));
        assert_eq!(e.found.flats[&32].1, ["  Status := Integer(P0000(Data[0], Text));"]);
        for case in 0..5 {
            let mut e = example();
            match case {
                0 => e.ctx.params.get_mut(&0).unwrap()[0].is_var = false,
                1 => e.ctx.params.get_mut(&0).unwrap()[1].capacity = Some(9),
                2 => e.ctx.outer_frames.clear(),
                3 => { e.label_addrs.insert(e.insns[10].addr); }
                _ => e.insns[10].raw[1] = 0x56,
            }
            assert_eq!(e.linked_buffer_call(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn far_call_can_take_a_complete_local_buffer() {
        let mut e = far_call(1, &[1]);
        let bytes = b"\x8d\xbe\0\xff\x16\x57\x6a\x01\x0e\xe8\xd4\xff";
        e.insns = crate::s6::disassemble_rs(bytes, 32, &Default::default());
        e.ctx.frame_buffers.insert(256, ("Local".into(), 256));
        assert_eq!(e.linked_buffer_call(0), Some(6));
        assert_eq!(e.found.flats[&32].1, ["  P0000(@Local, True);"]);
    }

    #[test]
    fn far_call_uses_captured_buffers_without_passing_a_link() {
        let mut e = far_call(2, &[0, 1]);
        assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(12));
        assert_eq!(e.found.flats[&32].1, ["  P0000(@Data[4], @Data[5], False, True);"]);
        let mut e = far_call(1, &[]);
        assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(6));
        assert_eq!(e.found.flats[&32].1, ["  P0000(@Data[4]);"]);
    }

    #[test]
    fn far_call_needs_canonical_flags_and_uninterrupted_arguments() {
        assert_eq!(far_call(1, &[2]).linked_buffer_call(0), None);
        let mut e = far_call(1, &[0]);
        e.ctx.params.get_mut(&0).unwrap()[0].is_var = true;
        assert_eq!(e.linked_buffer_call(0), None);
        let mut e = far_call(2, &[0]);
        e.label_addrs.insert(e.insns[4].addr);
        assert_eq!(e.linked_buffer_call(0), None);
        assert!(e.consumed.is_empty());
    }

    #[test]
    fn pointer_and_flag_use_the_correct_frame() {
        let mut e = scan(32, SIBLING);
        assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(8));
        assert_eq!(e.found.flats[&32].1, ["  P0000(@Data[4], False);"]);
        let mut e = scan(128, b"\x8d\xbe\xd8\xfe\x16\x57\x6a\x01\x55\xe8\x74\xff");
        assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(6));
        assert_eq!(e.found.flats[&128].1, ["  P0000(@Data[4], True);"]);
    }

    #[test]
    fn require_shared_owner_and_unique_buffer() {
        let mut e = scan(32, SIBLING);
        e.ctx.nested_owners.insert(0, 32);
        assert_eq!(e.linked_buffer_call(0), None);
        let mut e = scan(32, SIBLING);
        e.ctx.outer_buffers.entry(32).or_default().insert(296, ("Alias".into(), 8));
        assert_eq!(e.linked_buffer_call(0), None);
        let mut invalid = SIBLING.to_vec();
        invalid[10] = 2;
        assert_eq!(scan(32, &invalid).linked_buffer_call(0), None);
    }
}
