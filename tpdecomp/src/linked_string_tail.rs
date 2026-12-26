//! A nested procedure forwards its owner's frame after a string and scalars.
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::{own_name, pas_string_literal, push_immediate};

enum Actual {
    Literal(i64),
    Text(String),
    Outer(String, String),
}

fn immediate(value: i64, formal: &str) -> Option<String> {
    // G+ pushes the sign-extended low byte even for a Byte formal.
    match formal {
        "Byte" => Some((i8::try_from(value).ok()? as u8).to_string()),
        "ShortInt" => Some(i8::try_from(value).ok()?.to_string()),
        "Integer" => Some(value.to_string()),
        "Word" => Some((value as u16).to_string()),
        "Boolean" if value == 0 => Some("False".into()),
        "Boolean" if value == 1 => Some("True".into()),
        _ => None,
    }
}

impl Engine {
    pub(super) fn linked_string_tail(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || self.ctx.nested_owners.is_empty() || !self.has_link() {
            return None;
        }
        let code = self.insns.get(usize::try_from(pos).ok()?..)?;
        let mut actuals = Vec::new();
        while let Some(value) = push_immediate(code.get(actuals.len())?) {
            actuals.push(Actual::Literal(value));
        }
        let mut at = actuals.len();
        let (source, id, bytes) = crate::m1::str_chain_arm(code, at as i64)?;
        let text = match source {
            "lit" => {
                let literal = self.ctx.record_text.get(&id)?;
                (literal.len() <= 255).then(|| pas_string_literal(literal))?
            }
            "lea" if bytes == (if id <= 128 { 5 } else { 6 }) => {
                let (name, kind) = self.ctx.frame_locals.get(&id)?;
                (kind == "string").then(|| name.clone())?
            }
            _ => return None,
        };
        actuals.push(Actual::Text(text));
        let before_tail = actuals.len();
        at += 3;
        while let Some(value) = push_immediate(code.get(at)?) {
            actuals.push(Actual::Literal(value));
            at += 1;
        }
        // The string setup overwrote DI, so the first parent access must
        // reload it. Subsequent SS:[DI+disp] arguments reuse that same DI.
        if code.get(at)?.raw != [0x8b, 0x7e, 4] {
            return None;
        }
        at += 1;
        while code.get(at)?.raw != [0x57] {
            let (byte, disp) = match code[at].raw.as_slice() {
                &[0x36, 0xff, 0x75, d] => (false, i64::from(d as i8)),
                &[0x36, 0x8a, 0x45, d] => (true, i64::from(d as i8)),
                &[0x36, op, mode, a, b] if matches!((op, mode), (0xff, 0xb5) | (0x8a, 0x85)) => {
                    let d = i16::from_le_bytes([a, b]);
                    if d >= -128 {
                        return None;
                    }
                    (op == 0x8a, i64::from(d))
                }
                _ => return None,
            };
            at += 1;
            if byte {
                if code.get(at)?.raw != [0x50] {
                    return None;
                }
                at += 1;
            }
            let (name, kind) = self.outer_local(disp)?;
            if !matches!((byte, kind.as_str()), (false, "word" | "integer")
                | (true, "byte" | "shortint" | "boolean" | "char"))
            {
                return None;
            }
            actuals.push(Actual::Outer(name, kind));
        }
        if actuals.len() == before_tail {
            return None;
        }
        let call = code.get(at + 1)?;
        let target = call.branch_target?;
        let stop = pos + at as i64 + 2;
        if !matches!(call.raw.as_slice(), [0xe8, _, _])
            || self.ctx.nested_owners.get(&target)? != self.ctx.nested_owners.get(&self.own_start()?)?
            || self.ctx.results.contains_key(&target) || self.ctx.constructors.contains(&target)
            || code[..at + 2].windows(2).any(|p| p[0].end() != p[1].addr)
            || code[..at + 2].iter().enumerate().any(|(i, ins)| {
                ins.reloc || (i != 0 && self.label_addrs.contains(&ins.addr))
            })
            || self.take(pos, call.end() - code[0].addr) != Some(stop)
        {
            return None;
        }
        let (link, slots) = self.ctx.params.get(&target)?.split_last()?;
        if !link.is_link || link.offset != 4 || link.size != 2 || link.is_result || link.is_var
            || slots.len() != actuals.len() || slots.iter().any(|s| s.is_link || s.is_var || s.is_result)
        {
            return None;
        }
        let mut args = Vec::new();
        for (actual, slot) in actuals.into_iter().zip(slots) {
            args.push(match actual {
                Actual::Text(text) if slot.size == 4 && slot.typename == "string" => text,
                Actual::Literal(value) if slot.size == 2 => immediate(value, &slot.typename)?,
                Actual::Outer(name, kind) if slot.size == 2 && kind.eq_ignore_ascii_case(&slot.typename) => name,
                _ => return None,
            });
        }
        let line = format!("  {}({});", own_name(&self.ctx, target), args.join(", "));
        if line.len() > STATEMENT_CAP || (source == "lit" && !self.note_literal(id)) {
            return None;
        }
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use crate::model::ParamSlotMirror;
    use crate::s1b::{Engine, SpanCtx};

    fn example(args: &[u8], kinds: &[&str]) -> Engine {
        let mut code = args.to_vec();
        code.extend([0x57, 0xe8]);
        code.extend((-(code.len() as i16) - 2 - 32).to_le_bytes());
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 32], body_start: 32, body_end: 32 + code.len() as i64,
            ..Default::default()
        };
        ctx.nested_owners.extend([(0, 128), (32, 128)]);
        ctx.record_text.insert(16, b"Test".to_vec());
        ctx.frame_locals.insert(10, ("S".into(), "string".into()));
        let link = ParamSlotMirror {
            offset: 4, size: 2, typename: "Word".into(), capacity: None,
            is_link: true, is_var: false, is_result: false,
        };
        ctx.slots.push(link.clone());
        let mut slots = vec![link.clone()];
        let mut offset = 6;
        for &kind in kinds.iter().rev() {
            let size = if kind == "string" { 4 } else { 2 };
            slots.push(ParamSlotMirror {
                offset, size, typename: kind.into(), is_link: false, ..link.clone()
            });
            offset += size;
        }
        slots.reverse();
        ctx.params.insert(0, slots);
        Engine::new(crate::s6::disassemble_rs(&code, 32, &Default::default()), ctx, false)
    }

    #[test]
    fn literal_and_local_with_signed_pushes() {
        for (arm, text) in [([0xbf, 16, 0, 0x0e], "'Test'"), ([0x8d, 0x7e, 246, 0x16], "S")] {
            let mut args = vec![0x6a, 7];
            args.extend(arm);
            args.extend([0x57, 0x6a, 255, 0x6a, 255, 0x8b, 0x7e, 4]);
            let mut e = example(&args, &["Word", "string", "Byte", "ShortInt"]);
            assert_eq!(e.linked_string_tail(0), Some(9));
            assert_eq!(e.found.flats[&32].1, [format!("  P0000(7, {text}, 255, -1);")]);
            assert_eq!(e.found.order.contains(&16), text != "S");
        }
    }

    #[test]
    fn decline_no_tail_second_string_and_interior_label() {
        for (args, kinds) in [
            (&[0xbf, 16, 0, 0x0e, 0x57, 0x8b, 0x7e, 4][..], &["string"][..]),
            (&[0xbf, 16, 0, 0x0e, 0x57, 0xbf, 16, 0, 0x0e, 0x57, 0x8b, 0x7e, 4], &["string", "string"]),
        ] {
            let mut e = example(args, kinds);
            assert_eq!(e.linked_string_tail(0), None);
            assert!(e.found.order.is_empty() && e.consumed.is_empty());
        }
        let mut e = example(&[0xbf, 16, 0, 0x0e, 0x57, 0x6a, 1, 0x8b, 0x7e, 4], &["string", "Word"]);
        e.label_addrs.insert(37);
        assert_eq!(e.linked_string_tail(0), None);
        assert!(e.found.order.is_empty() && e.consumed.is_empty());
    }

    #[test]
    fn parent_fields_reuse_di_and_require_matching_types_and_owner() {
        let mut e = example(&[
            0xbf, 16, 0, 0x0e, 0x57, 0x8b, 0x7e, 4,
            0x36, 0xff, 0x75, 254, 0x36, 0x8a, 0x85, 0, 255, 0x50,
        ], &["string", "Word", "Boolean"]);
        let frame = e.ctx.outer_frames.entry(32).or_default();
        frame.insert(2, ("X".into(), "word".into()));
        frame.insert(256, ("Flag".into(), "byte".into()));
        assert_eq!(e.linked_string_tail(0), None);
        e.ctx.outer_frames.get_mut(&32).unwrap().insert(256, ("Flag".into(), "boolean".into()));
        e.ctx.nested_owners.insert(0, 192);
        assert_eq!(e.linked_string_tail(0), None);
        assert!(e.found.order.is_empty() && e.consumed.is_empty());
        e.ctx.nested_owners.insert(0, 128);
        assert_eq!(e.linked_string_tail(0), Some(9));
        assert_eq!(e.found.flats[&32].1, ["  P0000('Test', X, Flag);"]);
    }
}
