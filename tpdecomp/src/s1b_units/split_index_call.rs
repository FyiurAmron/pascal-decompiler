//! A signed byte supplies two scaled arguments to a sibling procedure.
//! Keep the logical shift distinct from signed division for negative inputs.

use super::{Engine, MInsn};
use crate::index_expr::{parse, Expr, LiveDi, Source, Widen};
use crate::s1b_help::own_name;

struct SplitIndex {
    expr: Expr,
    bits: u8,
    base: u16,
    scale: u16,
    delta: usize,
    end: usize,
}

fn split_index(code: &[MInsn]) -> Option<SplitIndex> {
    let [load, _, shr, save, twice, add, bias, push, reload, widen, cwd, divisor, div,
        swap, scale, inc, next, ..] = code else { return None };
    let &[0xc1, 0xe8, bits @ 2..=14] = shr.raw.as_slice() else { return None };
    let &[5, lo, hi] = bias.raw.as_slice() else { return None };
    let base = u16::from_le_bytes([lo, hi]);
    let &[0xc1, 0xe0, shift @ 2..=14] = scale.raw.as_slice() else { return None };
    let count = 1u16 << bits;
    let [low, high] = count.to_le_bytes();
    if save.raw != [0x8b, 0xf0] || twice.raw != [0xd1, 0xe0] || add.raw != [1, 0xf0]
        || !(3..=32767).contains(&base) || push.raw != [0x50] || reload.raw != load.raw
        || widen.raw != [0x98] || cwd.raw != [0x99] || divisor.raw != [0xb9, low, high]
        || div.raw != [0xf7, 0xf9] || swap.raw != [0x92] || inc.raw != [0x40]
    {
        return None;
    }
    let index = parse(code, LiveDi::None)?;
    if !matches!(index.expr, Expr::Leaf(Source::Frame(_), Widen::Signed)) { return None }
    let delta = 1 + usize::from(next.raw == [0x40]);
    if code.get(15 + delta)?.raw != [0x50] { return None }
    Some(SplitIndex { expr: index.expr, bits, base, scale: 1 << shift, delta, end: 16 + delta })
}

impl Engine {
    pub(super) fn split_index_call(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let SplitIndex { expr, bits, base, scale, delta, end } = split_index(code)?;
        let [literal, frame, push, call, ..] = code.get(end..)? else { return None };
        // A Byte formal consumes only the low byte of a sign-extended PUSH.
        let &[0x6a, byte] = literal.raw.as_slice() else { return None };
        let target = call.branch_target?;
        if frame.raw != [0x8b, 0x7e, 4] || push.raw != [0x57]
            || !matches!(call.raw.as_slice(), [0xe8, _, _]) || !self.has_link()
            || self.ctx.nested_owners.get(&self.own_start()?)? != self.ctx.nested_owners.get(&target)?
            || !self.span_set.contains(&target) || self.ctx.results.contains_key(&target)
            || self.ctx.constructors.contains(&target) || self.ret_of.get(&target) != Some(&8)
        {
            return None;
        }
        let [x, y, value, link] = self.ctx.params.get(&target)?.as_slice() else { return None };
        if x.typename != "Word" || y.typename != "Word" || value.typename != "Byte"
            || [x, y, value, link].iter().zip([10, 8, 6, 4]).any(|(s, offset)| {
                s.offset != offset || s.size != 2 || s.is_var || s.is_result || s.is_link != (offset == 4)
            })
        {
            return None;
        }
        let stop = self.straight_group(pos, end + 4)?;
        let count = 1u16 << bits;
        let arg = self.render_index_expr(&expr)?;
        let callee = own_name(&self.ctx, target);
        self.commit_line(pos, stop, format!(
            "  {callee}(({arg} shr {bits}) * 3 + {base}, ({arg} mod {count}) * {scale} + {delta}, {byte});"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{model::ParamSlotMirror, s1b::SpanCtx, s6::disassemble_rs};

    fn example(second: bool) -> Engine {
        let mut bytes = vec![0x8a, 0x46, 6, 0x98, 0xc1, 0xe8, 2, 0x8b, 0xf0, 0xd1, 0xe0,
            1, 0xf0, 5, 4, 0, 0x50, 0x8a, 0x46, 6, 0x98, 0x99, 0xb9, 4, 0, 0xf7, 0xf9,
            0x92, 0xc1, 0xe0, 2, 0x40];
        if second { bytes.push(0x40); }
        bytes.extend([0x50, 0x6a, 211, 0x8b, 0x7e, 4, 0x57, 0xe8]);
        let relative = -256i16 - bytes.len() as i16 - 2;
        bytes.extend(relative.to_le_bytes());
        let slot = |offset, ty: &str| ParamSlotMirror {
            offset, size: 2, typename: ty.into(), is_var: false, is_link: offset == 4,
            is_result: false, capacity: None,
        };
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 256, 512], body_start: 256, body_end: 256 + bytes.len() as i64,
            slots: vec![slot(6, "Byte"), slot(4, "Word")], ..Default::default()
        };
        ctx.nested_owners.extend([(0, 512), (256, 512)]);
        ctx.params.insert(0, vec![slot(10, "Word"), slot(8, "Word"), slot(6, "Byte"), slot(4, "Word")]);
        Engine::new(disassemble_rs(&bytes, 256, &Default::default()), ctx, false)
    }

    #[test]
    fn scaled_shift_and_remainder_keep_byte_literal() {
        for second in [false, true] {
            let mut e = example(second);
            let delta = 1 + i64::from(second);
            assert_eq!(e.split_index_call(0), Some(20 + delta));
            assert_eq!(e.found.flats[&256].1, [format!(
                "  P0000((ShortInt(A0) shr 2) * 3 + 4, (ShortInt(A0) mod 4) * 4 + {delta}, 211);"
            )]);
        }
    }

    #[test]
    fn require_shared_frame_signed_remainder_and_byte_formal() {
        for case in 0..4 {
            let mut e = example(false);
            match case {
                0 => { e.ctx.nested_owners.insert(0, 768); }
                1 => e.insns[12].raw[1] = 0xf1,
                2 => e.ctx.params.get_mut(&0).unwrap()[2].typename = "Word".into(),
                _ => e.insns[8].raw[2] = 8,
            }
            assert_eq!(e.split_index_call(0), None);
            assert!(e.consumed.is_empty());
        }
    }
}
