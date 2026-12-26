//! A G+ far procedure called within its segment with two constants,
//! a direct DS Word and a Pointer captured from the immediate parent.
use super::{Engine, MInsn};
use crate::s1b_help::{own_name, push_immediate};

fn captured_push(ins: &MInsn) -> Option<i64> {
    match *ins.raw.as_slice() {
        [0x36, 0xff, 0x75, d] => Some(i64::from(d as i8)),
        [0x36, 0xff, 0xb5, lo, hi] => {
            let d = i16::from_le_bytes([lo, hi]);
            i8::try_from(d).is_err().then_some(i64::from(d))
        }
        _ => None,
    }
}

impl Engine {
    pub(super) fn outer_pointer_call(&mut self, pos: i64) -> Option<i64> {
        let [a, b, word, link, seg, off, cs, call] = self.insns.get(pos as usize..)?.get(..8)? else {
            return None;
        };
        let [0xff, 0x36, lo, hi] = *word.raw.as_slice() else { return None };
        let base = i64::from(u16::from_le_bytes([lo, hi]));
        if base < 2 || base + 2 > self.ctx.linked_prefix_end?
            || link.raw != [0x8b, 0x7e, 4] || !self.has_link()
            || cs.raw != [0x0e] || !matches!(call.raw.as_slice(), [0xe8, _, _])
        {
            return None;
        }
        let x = u16::try_from(push_immediate(a)?).ok()?;
        let y = u16::try_from(push_immediate(b)?).ok()?;
        let disp = captured_push(off)?;
        if captured_push(seg)? != disp + 2 || disp > -4 { return None }
        let (ptr, kind) = self.outer_storage(disp)?;
        let target = call.branch_target?;
        if kind != "pointer" || !self.span_set.contains(&target)
            || self.ctx.results.contains_key(&target) || self.ctx.constructors.contains(&target)
            || self.ret_of.get(&target) != Some(&10)
        {
            return None;
        }
        let slots = self.ctx.params.get(&target)?;
        let expected = [(14, 2, "Word"), (12, 2, "Word"), (10, 2, "Word"), (6, 4, "Pointer")];
        if slots.len() != expected.len() || slots.iter().zip(expected).any(|(s, spec)| {
            s.is_var || s.is_link || s.is_result || (s.offset, s.size, s.typename.as_str()) != spec
        }) {
            return None;
        }
        let stop = self.straight_group(pos, 8)?;
        let (cell, name, decl) = self.ds_index_view(base, 2, 1, "0", "Word", true)?;
        let callee = own_name(&self.ctx, target);
        self.commit_line(pos, stop, format!("  {callee}({x}, {y}, {cell}, {ptr});"))?;
        self.ctx.index_views.insert(name, decl);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{model::ParamSlotMirror, s1b::SpanCtx, s6::disassemble_rs};

    fn example() -> Engine {
        let code = b"\x6a\x07\x68\xc8\x00\xff\x36\x20\x00\x8b\x7e\x04\
            \x36\xff\x75\xfa\x36\xff\x75\xf8\x0e\xe8\xe8\xfe";
        let mut ctx = SpanCtx {
            body_start: 256, body_end: 280, spans: vec![0, 256], g_plus: true,
            linked_prefix_end: Some(64), ..Default::default()
        };
        let slot = |offset, size, ty: &str| ParamSlotMirror {
            offset, size, typename: ty.into(), is_link: offset == 4,
            capacity: None, is_var: false, is_result: false,
        };
        ctx.slots.push(slot(4, 2, "Word"));
        ctx.params.insert(0, vec![slot(14, 2, "Word"), slot(12, 2, "Word"),
            slot(10, 2, "Word"), slot(6, 4, "Pointer")]);
        ctx.outer_frames.entry(256).or_default().insert(8, ("Buf".into(), "pointer".into()));
        Engine::new(disassemble_rs(code, 256, &Default::default()), ctx, false)
    }

    #[test]
    fn captures_intact_pointer_and_prefix_word() {
        let mut e = example();
        assert_eq!(e.outer_pointer_call(0), Some(8));
        assert_eq!(e.found.flats[&256].1, ["  P0000(7, 200, W0020[0], Buf);"]);
        for case in 0..4 {
            let mut e = example();
            match case {
                0 => e.insns[4].raw[3] = 0xfc,
                1 => e.ctx.linked_prefix_end = Some(33),
                2 => e.ctx.params.get_mut(&0).unwrap()[3].is_var = true,
                _ => e.ctx.slots.clear(),
            }
            assert_eq!(e.outer_pointer_call(0), None);
            assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }
}
