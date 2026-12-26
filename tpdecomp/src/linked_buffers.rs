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

    pub(super) fn linked_buffer_call(&mut self, pos: i64) -> Option<i64> {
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
        let code = rest.get(..tail + if single && outer { 4 } else { 3 })?;
        let call = code.last()?;
        let (target, end) = self.scalar_link_target(pos as usize + tail + 1)?;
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
        let [args @ .., scalar, hidden] = slots.as_slice() else { return None };
        if (hidden.offset, hidden.size, hidden.typename.as_str()) != (4, 2, "Word")
            || !hidden.is_link || hidden.is_var || scalar.offset != 6 || scalar.size != 2 || scalar.is_link || scalar.is_var
            || !matches!(scalar.typename.as_str(), "Boolean" | "Byte")
            || slots.iter().any(|s| s.is_result)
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
