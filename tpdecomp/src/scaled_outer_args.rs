//! G+ Boolean calls can share DI across two scaled byte expressions.
//! Keep the pair together: the second load alone has no owner evidence.

use crate::model::ParamSlotMirror;
use crate::s1b::Engine;
use crate::s1b_help::{ImulSource, imul_immediate, index_operand};
use crate::span::MInsn;

fn arm(code: &[MInsn]) -> Option<(i64, i64, i16)> {
    let [load, extend, mul, add, push] = code else { return None };
    let [0x36, 0x8a, operand @ ..] = load.raw.as_slice() else { return None };
    let (0, ImulSource::Outer(disp)) = index_operand(Some(0x36), operand)? else { return None };
    let (0, ImulSource::Register(0), scale) = imul_immediate(mul)? else { return None };
    let &[5, lo, hi] = add.raw.as_slice() else { return None };
    let bias = i16::from_le_bytes([lo, hi]);
    if extend.raw != [0x30, 0xe4] || push.raw != [0x50] || bias <= 1
        || scale < 3 || (scale as u16).is_power_of_two()
    {
        return None;
    }
    Some((disp, scale, bias))
}

pub(super) fn pair(code: &[MInsn], start: i64) -> Option<(i64, i64, [i16; 2])> {
    let code = code.get(start as usize..)?.get(..11)?;
    if code[0].raw != [0x8b, 0x7e, 4] || code.iter().any(|i| i.reloc) {
        return None;
    }
    let (disp, scale, first) = arm(&code[1..6])?;
    let (other, factor, second) = arm(&code[6..])?;
    (disp == other && scale == factor).then_some((disp, scale, [first, second]))
}

impl Engine {
    pub(crate) fn scaled_outer_args(&self, start: i64, slots: &[ParamSlotMirror]) -> Option<[String; 2]> {
        if !self.ctx.g_plus || !self.has_link()
            || slots.get(..2)?.iter().any(|s| s.typename != "Word" || s.size != 2
                || s.is_var || s.is_result || s.is_link)
        {
            return None;
        }
        let (disp, scale, offsets) = pair(&self.insns, start)?;
        let (name, kind) = self.outer_local(disp)?;
        (kind == "byte").then(|| offsets.map(|n| format!("{name} * {scale} + {n}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s1b::{RowVerdict, SpanCtx};

    fn engine() -> Engine {
        let code = b"\x8b\x7e\x04\
            \x36\x8a\x45\xfe\x30\xe4\x6b\xc0\x0a\x05\x0c\x00\x50\
            \x36\x8a\x45\xfe\x30\xe4\x6b\xc0\x0a\x05\x1b\x00\x50\
            \x6a\x0f\x68\xb8\x00\x0e\xe8\x1a\x00\x08\xc0\x74\x03\xfe\x46\xff";
        let mut ctx = SpanCtx::default();
        ctx.g_plus = true;
        ctx.body_end = code.len() as i64;
        ctx.spans.extend([0, 64]);
        ctx.entries.entry(0).or_default().insert(64, "Inside".into());
        ctx.results.insert(64, "Boolean".into());
        let slot = |offset, kind: &str, is_link| ParamSlotMirror {
            offset, size: 2, typename: kind.into(), capacity: None, is_var: false,
            is_link, is_result: false,
        };
        ctx.slots.push(slot(4, "Word", true));
        ctx.params.insert(64, vec![
            slot(12, "Word", false), slot(10, "Word", false),
            slot(8, "Integer", false), slot(6, "Integer", false),
        ]);
        ctx.outer_frames.entry(0).or_default().insert(2, ("Row".into(), "byte".into()));
        Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn shared_link_scales_two_word_arguments_before_immediates() {
        let mut e = engine();
        assert_eq!(e.attempt_bool_call_if(0), RowVerdict::Commit(17));
        assert_eq!(e.found.conds[&0], (45,
            "  if Inside(Row * 10 + 12, Row * 10 + 27, 15, 184) then".into(), 42));
    }

    #[test]
    fn requires_same_byte_visible_link_and_word_formals() {
        for case in 0..6 {
            let mut e = engine();
            match case {
                0 => e.insns[6].raw[3] = 0xfd,
                1 => e.ctx.slots.clear(),
                2 => e.ctx.params.get_mut(&64).unwrap()[1].is_var = true,
                3 => e.insns[8].reloc = true,
                4 => e.ctx.g_plus = false,
                _ => { e.ctx.frame_locals.insert(1, ("Row".into(), "byte".into())); }
            }
            assert_eq!(e.attempt_bool_call_if(0), RowVerdict::Next);
            assert!(e.consumed.is_empty());
        }
    }
}
