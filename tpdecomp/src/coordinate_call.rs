//! G+ scalar expressions immediately before a string and a static link.
use crate::s1b::Engine;
use crate::s1b_help::{self as help, ImulSource};
use crate::s1a;
use crate::index_expr::{self, Expr, LiveDi, Source, Widen};

// Limit the parse to the product: a following DEC belongs to the bias.
fn byte_times_six(code: &[crate::s6::MInsn], live: LiveDi) -> Option<Source> {
    let parsed = index_expr::parse(code.get(..6)?, live)?;
    let Expr::Scale(inner, 3) = parsed.expr else { return None };
    let Expr::Scale(base, 2) = *inner else { return None };
    let Expr::Leaf(source, Widen::Unsigned) = *base else { return None };
    (parsed.end == 6 && parsed.reg == 0 && parsed.uses_si && parsed.live == live
        && code[2].raw == [0xd1, 0xe0]).then_some(source)
}

impl Engine {
    fn coordinate_byte_param(&self, code: &[crate::s6::MInsn], offset: i64) -> Option<String> {
        let (name, slot) = help::value_param(&self.ctx, offset)?;
        (slot.size == 2 && slot.typename == "Byte" && (offset <= 127) == (code[0].raw.len() == 3)
            && code.get(1)?.raw == [0x30, 0xe4]).then_some(name)
    }

    // The right operand goes into DX first. The left operand loads the
    // parent frame and leaves DI live for the following string argument.
    pub(crate) fn captured_coordinate(&self, pos: usize) -> Option<(String, usize)> {
        let code = self.insns.get(pos..pos + 12)?;
        let ("param", offset, 1) = s1a::index_counter_load(&code[0])? else { return None };
        let delta = self.coordinate_byte_param(code, offset)?;
        if code[2].raw != [0x8b, 0xd0]
            || code[3].raw != [0x8b, 0x7e, 4] || code[10].raw != [3, 0xc2] || code[11].raw != [0x50]
        {
            return None;
        }
        let Source::Outer(1, disp) = byte_times_six(&code[4..], LiveDi::Outer(1))? else { return None };
        let (name, kind) = self.ancestor_scalar(1, disp, 1)?;
        (kind == "byte").then(|| (format!("{name} * 6 + {delta}"), pos + 12))
    }

    // The signed comparison can leave the parent's frame in DI on
    // fall-through. Otherwise the caller must supply the link load.
    pub(crate) fn biased_parent_byte(&self, pos: usize) -> Option<(String, usize)> {
        let [load, clear, add, push] = self.insns.get(pos..pos + 4)? else { return None };
        let disp = crate::s1b_rows::matrix_call::ss(load, 0x8a, 0x45)?;
        let &[0x05, lo, hi] = add.raw.as_slice() else { return None };
        let bias = i16::from_le_bytes([lo, hi]);
        let (name, kind) = self.outer_local(disp)?;
        if !self.has_link() || kind != "byte" || clear.raw != [0x30, 0xe4]
            || bias < 3 || push.raw != [0x50]
        {
            return None;
        }
        Some((format!("{name} + {bias}"), pos + 4))
    }

    pub(crate) fn pushed_coordinate(&self, pos: usize) -> Option<(String, usize)> {
        let code = self.insns.get(pos..)?;
        let load = code.first()?;
        if let Some(("local", depth, 1)) = s1a::index_counter_load(load) {
            if let Some((_, name)) = self.frame_string(depth) {
                if byte_times_six(code, LiveDi::None)? != Source::Frame(-depth) { return None; }
                let [save, constant, sub, push, ..] = code.get(6..)? else { return None };
                let &[0xb8, lo, hi] = constant.raw.as_slice() else { return None };
                let right = i16::from_le_bytes([lo, hi]);
                if save.raw != [0x8b, 0xd0] || right <= 0 || sub.raw != [0x2b, 0xc2] || push.raw != [0x50] {
                    return None;
                }
                return Some((format!("{right} - Length({name}) * 6"), pos + 10));
            }
        }
        let (mut text, mut at) = if let Some((0, ImulSource::Frame(disp), factor)) = help::imul_immediate(load) {
            let (name, kind) = self.ctx.frame_locals.get(&-disp)?;
            if disp >= 0 || !matches!(kind.as_str(), "integer" | "word")
                || factor <= 1 || (factor as u16).is_power_of_two()
            {
                return None;
            }
            (format!("{name} * {factor}"), 1)
        } else if let Some(("param", offset, 1)) = s1a::index_counter_load(load) {
            let name = self.coordinate_byte_param(code, offset)?;
            if code.get(2)?.raw == [0xd1, 0xe0] {
                if byte_times_six(code, LiveDi::None)? != Source::Frame(offset)
                    || code.get(6)?.raw != [0x48] || code.get(7)?.raw != [0x50]
                {
                    return None;
                }
                return Some((format!("{name} * 6 - 1"), pos + 8));
            }
            (name, 2)
        } else {
            let ("local", depth, width) = s1a::index_counter_load(load)? else { return None };
            let (name, kind) = self.ctx.frame_locals.get(&depth)?;
            let (value, at) = match (width, kind.as_str(), code.get(1)?.raw.as_slice()) {
                (1, "byte", [0x98]) => (format!("ShortInt({name})"), 2),
                (1, "shortint", [0x98]) | (1, "byte", [0x30, 0xe4]) => (name.clone(), 2),
                (2, "word" | "integer", _) => (name.clone(), 1),
                _ => return None,
            };
            if let Some((0, ImulSource::Register(0), factor)) = help::imul_immediate(code.get(at)?) {
                // TPC saves the right product in DX while evaluating
                // Length(parentString) * scale + bias in AX.
                let [save, link, read, clear, mul, add, sum, push] = code.get(at + 1..at + 9)? else { return None };
                let (0, ImulSource::Register(0), scale) = help::imul_immediate(mul)? else { return None };
                let &[0x05, lo, hi] = add.raw.as_slice() else { return None };
                let bias = i16::from_le_bytes([lo, hi]);
                if width != 1 || !self.has_link() || save.raw != [0x8b, 0xd0] || link.raw != [0x8b, 0x7e, 4]
                    || clear.raw != [0x30, 0xe4] || sum.raw != [3, 0xc2] || push.raw != [0x50]
                    || bias < 3 || [factor, scale].iter().any(|&v| v < 7 || (v as u16).is_power_of_two())
                {
                    return None;
                }
                let disp = crate::s1b_rows::matrix_call::ss(read, 0x8a, 0x45)?;
                let (name, kind) = self.outer_storage(disp)?;
                if kind != "string_copy" || self.ctx.slots.iter().enumerate().any(|(i, slot)| {
                    !slot.is_link && !slot.is_result && help::param_slot_name(i as i64) == name
                }) {
                    return None;
                }
                return Some((format!("Length({name}) * {scale} + {bias} + {value} * {factor}"), pos + at + 9));
            } else if let Some(shift) = help::shift_immediate(code.get(at)?) {
                if shift.op != "shl" || shift.width != 2 || shift.rm != 0xc0 || !(2..=14).contains(&shift.count) {
                    return None;
                }
                (format!("{value} * {}", 1u16 << shift.count), at + 1)
            } else if width == 1 && code[1].raw == [0x30, 0xe4] && code[at].raw == [0x8b, 0xf0] {
                // TPC G+ saves the widened byte in SI and doubles AX twice
                // before adding the saved value, even with IMUL available.
                let [first, second, add] = code.get(at + 1..at + 4)? else { return None };
                if first.raw != [0xd1, 0xe0] || second.raw != first.raw || add.raw != [0x01, 0xf0] {
                    return None;
                }
                (format!("{value} * 5"), at + 4)
            } else if width == 1 {
                (format!("Integer({value})"), at)
            } else {
                return None;
            }
        };
        // TPC emits one or two INCs for +1 and +2, then switches to ADD AX,imm16.
        match code.get(at)?.raw.as_slice() {
            [0x40] => {
                let n = if code.get(at + 1)?.raw == [0x40] { 2 } else { 1 };
                text.push_str(&format!(" + {n}"));
                at += n;
            }
            &[0x05, lo, hi] => {
                let n = i16::from_le_bytes([lo, hi]);
                if n < 3 {
                    return None;
                }
                text.push_str(&format!(" + {n}"));
                at += 1;
            }
            _ => {}
        }
        (code.get(at)?.raw == [0x50]).then_some((text, pos + at + 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{model::ParamSlotMirror, s1b::SpanCtx, s6::disassemble_rs};

    fn example(expression: &[u8], parent: bool) -> Engine {
        let mut code = Vec::new();
        let mut slots = Vec::new();
        let slot = |offset, size, kind: &str| ParamSlotMirror {
            offset, size, typename: kind.into(), is_var: false, is_link: offset == 4,
            is_result: false, capacity: None,
        };
        let mut ctx = SpanCtx { g_plus: true, compose: true, body_start: 256, ..Default::default() };
        ctx.spans.extend([0, 256]);
        ctx.record_text.insert(64, b"text".to_vec());
        ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        ctx.frame_locals.insert(300, ("J".into(), "word".into()));
        if parent {
            code.extend([0x6a, 1]);
            slots.push(slot(12, 2, "Word"));
            ctx.slots.push(slot(4, 2, "Word"));
        }
        slots.push(slot(10, 2, if parent { "Word" } else { "Byte" }));
        slots.extend([slot(6, 4, "string"), slot(4, 2, "Word")]);
        ctx.params.insert(0, slots);
        code.extend_from_slice(expression);
        code.extend([0x50, 0xbf, 64, 0, 0x0e, 0x57]);
        if parent {
            code.extend([0x8b, 0x7e, 4, 0x57]);
        } else {
            code.push(0x55);
        }
        let relative = -256i16 - code.len() as i16 - 3;
        code.push(0xe8);
        code.extend(relative.to_le_bytes());
        Engine::new(disassemble_rs(&code, 256, &Default::default()), ctx, false)
    }

    #[test]
    fn immediate_shift_width_count_and_destination() {
        for (bytes, op, width, rm) in [
            ([0xc0, 0xe0, 2], "shl", 1, 0xc0),
            ([0xc1, 0xfb, 3], "sar", 2, 0xc3),
            ([0xc1, 0x2f, 4], "shr", 2, 7),
        ] {
            let mut insns = disassemble_rs(&bytes, 0, &Default::default());
            let s = help::shift_immediate(&insns[0]).unwrap();
            assert_eq!((s.op, s.width, s.rm, s.count), (op, width, rm, bytes[2]));
            insns[0].reloc = true;
            assert!(help::shift_immediate(&insns[0]).is_none());
        }
    }

    #[test]
    fn widened_byte_parameter_before_literal() {
        let mut e = example(&[0x8a, 0x46, 6, 0x30, 0xe4, 0x40], true);
        let slot = ParamSlotMirror { offset: 6, is_link: false, typename: "Byte".into(), ..e.ctx.slots[0].clone() };
        e.ctx.slots.insert(0, slot);
        e.ctx.slots[0].is_var = true;
        assert_eq!(e.linked_literal_call(0), None);
        e.ctx.slots[0].is_var = false;
        assert_eq!(e.linked_literal_call(0), Some(e.insns.len() as i64));
        assert_eq!(e.found.flats[&256].1, ["  P0000(1, A0 + 1, 'text');"]);
    }

    #[test]
    fn five_times_byte_before_linked_literal() {
        let mut expr = [
            0x8a, 0x46, 0xff, 0x30, 0xe4, 0x8b, 0xf0, 0xd1, 0xe0, 0xd1, 0xe0,
            0x01, 0xf0, 0x05, 4, 0,
        ];
        let mut e = example(&expr, true);
        assert_eq!(e.linked_literal_call(0), Some(e.insns.len() as i64));
        assert_eq!(e.found.flats[&256].1, ["  P0000(1, I * 5 + 4, 'text');"]);

        expr[12] = 0xd0; // ADD AX,DX does not use the saved value.
        let mut e = example(&expr, true);
        assert_eq!(e.linked_literal_call(0), None);
        assert!(e.found.order.is_empty() && e.consumed.is_empty());
    }

    #[test]
    fn scaled_literal_calls() {
        // TPC 7.0 G+: ShortInt(I)*4+2 uses two INCs; +3 uses ADD AX,3.
        for (expr, parent, line) in [
            (&[0x8a, 0x46, 0xff, 0x98, 0xc1, 0xe0, 2, 0x40, 0x40][..], true,
                "  P0000(1, ShortInt(I) * 4 + 2, 'text');"),
            (&[0x8a, 0x46, 0xff, 0x98, 0xc1, 0xe0, 2, 5, 3, 0], true,
                "  P0000(1, ShortInt(I) * 4 + 3, 'text');"),
            (&[0x6b, 0x86, 0xd4, 0xfe, 20], false, "  P0000(J * 20, 'text');"),
        ] {
            let mut e = example(expr, parent);
            assert_eq!(e.linked_literal_call(0), Some(e.insns.len() as i64));
            assert_eq!(e.found.flats[&256].1, [line]);
            assert_eq!(e.found.order, [64]);
        }
    }

    #[test]
    fn reject_byte_shift_wrong_count_encoding_and_interior_entry() {
        for (op, add) in [(0xc0, 3), (0xc1, 2), (0xc1, 3)] {
            let mut e = example(&[0x8a, 0x46, 0xff, 0x98, op, 0xe0, 2, 5, add, 0], true);
            if op == 0xc1 && add == 3 {
                e.label_addrs.insert(e.insns[3].addr);
            }
            assert_eq!(e.linked_literal_call(0), None);
            assert!(e.found.order.is_empty() && e.consumed.is_empty());
        }
    }
}
