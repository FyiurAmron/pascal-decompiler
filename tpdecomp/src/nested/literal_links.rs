//! A string procedure can leave its link untouched while its own child
//! follows that link to a pointer local in the grandparent.

use super::{mark_link, LinkedProcedureBody, ParamSlotMirror};
use crate::exe::LinkedString;
use crate::s1b::SpanCtx;
use std::collections::HashSet;

/// Coordinates, a value shortstring and the final BP word, in declaration order.
pub(crate) fn signature(
    slots: &[ParamSlotMirror], popped: i64, linked: bool,
) -> Option<(&[ParamSlotMirror], &ParamSlotMirror)> {
    let [prefix @ .., string, frame] = slots else { return None };
    if frame.offset != 4 || frame.size != 2 || frame.is_link != linked
        || string.offset != 6 || string.size != 4 || string.is_link || string.typename != "string"
        || slots.iter().any(|s| s.is_var || s.is_result)
        || prefix.iter().rev().enumerate().any(|(i, s)| s.is_link || s.size != 2 || s.offset != 10 + 2 * i as i64)
        || popped != 6 + 2 * prefix.len() as i64
    {
        return None;
    }
    Some((prefix, string))
}

fn reaches_grandparent(child: &LinkedProcedureBody, frame_size: i64) -> bool {
    let code = &child.instructions;
    code.windows(3).any(|w| {
        let [0x36, 0xc4, mode @ (0x7d | 0xbd), bytes @ ..] = w[2].raw.as_slice() else { return false };
        let Some(d) = crate::frame_layout::displacement(bytes) else { return false };
        w[0].raw == [0x8b, 0x7e, 4] && w[1].raw == [0x36, 0x8b, 0x7d, 4]
            && (-frame_size..=-4).contains(&d) && (*mode == 0x7d) == (d >= -128)
            && w.iter().all(|i| !i.reloc) && w.windows(2).all(|p| p[0].end() == p[1].addr)
            && !code.iter().any(|i| i.branch_target.is_some_and(|a| w[0].addr < a && a < w[2].end()))
    })
}

/// Require a single BP source, an adjacent owner and repeated literal
/// calls. Local strings may also be passed, but do not count as literals.
pub(crate) fn repeated_calls(
    bodies: &[LinkedProcedureBody], owner: i64, target: i64, literal: impl Fn(i64) -> bool,
) -> Option<()> {
    let mut literals = 0;
    for body in bodies {
        let code = &body.instructions;
        for (at, call) in code.iter().enumerate().filter(|(_, i)| i.branch_target == Some(target)) {
            if body.start != owner || !matches!(call.raw.as_slice(), [0xe8, _, _]) || at < 4 {
                return None;
            }
            let tail = &code[at - 4..=at];
            if tail[3].raw != [0x55] || tail.iter().any(|i| i.reloc)
                || tail.windows(2).any(|p| p[0].end() != p[1].addr)
                || code.iter().any(|i| i.branch_target.is_some_and(|a| tail[0].addr < a && a < call.end()))
            {
                return None;
            }
            match crate::s1a::string_ptr_arm(tail, 0)? {
                ("cs", offset, 3) if literal(offset) => literals += 1,
                ("ss", _, 3) => {}
                _ => return None,
            }
        }
    }
    (literals >= 2).then_some(())
}

pub(crate) fn propagate(
    bodies: &[LinkedProcedureBody], ctx: &mut SpanCtx, excluded: &HashSet<i64>, init: Option<i64>,
    records: &[LinkedString],
) {
    for (index, pair) in bodies.windows(2).enumerate() {
        let (callee, owner) = (&pair[0], &pair[1]);
        let start = callee.start;
        if ctx.nested_owners.contains_key(&start) || excluded.contains(&start)
            || callee.far || callee.special.is_some() || owner.special.is_some()
            || owner.body_start == owner.start || Some(owner.start) == init
            || owner.stack_check != callee.stack_check || owner.sub_sp < 4
        {
            continue;
        }
        let Some(slots) = ctx.params.get(&start) else { continue };
        let Some((prefix, string)) = signature(slots, callee.return_bytes, false) else { continue };
        if prefix.is_empty() || callee.instructions.iter().any(|i| crate::param_recovery::parameter_operands(i).iter()
            .any(|&(offset, width)| offset < 6 && offset + width > 4))
        {
            continue;
        }
        let Some(&(lo, hi)) = ctx.run_ranges.get(index + 1) else { continue };
        let literal = |offset| (lo..hi).contains(&offset) && records.iter().any(|r| {
            r.offset == offset && !r.code_overlap && !r.ambiguous_overlap
                && r.bytes.len() as i64 <= string.capacity.unwrap_or(255)
                && offset + 1 + r.bytes.len() as i64 <= hi
        });
        if bodies.iter().any(|child| ctx.nested_owners.get(&child.start) == Some(&start)
            && reaches_grandparent(child, owner.sub_sp))
            && repeated_calls(bodies, owner.start, start, literal).is_some()
            && mark_link(ctx.params.get_mut(&start).unwrap())
        {
            ctx.nested_owners.insert(start, owner.start);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s1b::{Engine, RowVerdict};
    use crate::s6::disassemble_rs;

    fn records() -> [LinkedString; 2] {
        [128, 132].map(|offset| LinkedString {
            offset, bytes: vec![0; 3], kind: "string", run: 2, code_overlap: false, ambiguous_overlap: false,
        })
    }

    fn body(start: i64, raw: &[u8], return_bytes: i64) -> LinkedProcedureBody {
        let body_start = start + 4;
        let body_end = body_start + raw.len() as i64;
        LinkedProcedureBody {
            start, body_start, body_end, end: body_end + 4, return_bytes,
            instructions: disassemble_rs(raw, body_start, &Default::default()),
            far: false, sub_sp: 8, stack_check: false, special: None, needs_recovery: true,
        }
    }

    fn example() -> (Vec<LinkedProcedureBody>, SpanCtx) {
        let child = body(0, &[0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 0x36, 0xc4, 0x7d, 0xf8], 2);
        let callee = body(64, &[0x55, 0xe8, 0xb8, 0xff], 8);
        let mut code = Vec::new();
        for (coordinate, literal) in [
            (&[0x6a, 0][..], 128), (&[0x6b, 0x46, 0xfe, 20, 0x50][..], 132), (&[0x6a, 0xb4][..], 128),
        ] {
            code.extend_from_slice(coordinate);
            code.extend([0xbf, literal, 0, 0x0e, 0x57, 0x55, 0xe8]);
            code.extend((64i16 - 260 - code.len() as i16 - 2).to_le_bytes());
        }
        let owner = body(256, &code, 0);
        let mut ctx = SpanCtx {
            spans: vec![0, 64, 256], body_start: owner.body_start, body_end: owner.body_end,
            g_plus: true, run_order: vec![128, 132], run_ranges: vec![(0, 0), (16, 64), (128, 256)],
            ..Default::default()
        };
        ctx.record_text.insert(128, b"one".to_vec());
        ctx.record_text.insert(132, b"two".to_vec());
        ctx.frame_locals.insert(2, ("I".into(), "word".into()));
        let slot = |offset, size, ty: &str| ParamSlotMirror {
            offset, size, typename: ty.into(), is_var: false, is_link: false,
            is_result: false, capacity: None,
        };
        ctx.params.insert(0, vec![slot(4, 2, "Word")]);
        ctx.params.insert(64, vec![slot(10, 2, "Byte"), slot(6, 4, "string"), slot(4, 2, "Word")]);
        let bodies = vec![child, callee, owner];
        crate::nested::unit::recover(&bodies, &mut ctx, &HashSet::new(), None);
        assert_eq!(ctx.nested_owners[&0], 64);
        (bodies, ctx)
    }

    #[test]
    fn descendant_proves_link_and_repeated_literals_keep_first_use_order() {
        let (bodies, mut ctx) = example();
        propagate(&bodies, &mut ctx, &HashSet::new(), None, &records());
        assert_eq!(ctx.nested_owners[&64], 256);
        assert!(ctx.params[&64][2].is_link);
        let mut engine = Engine::new(bodies[2].instructions.clone(), ctx, false);
        for (pos, stop, args) in [(0, 6, "0, 'one'"), (6, 13, "I * 20, 'two'"), (13, 19, "180, 'one'")] {
            assert_eq!(engine.attempt_param_call(pos), RowVerdict::Commit(stop));
            let addr = engine.insns[pos as usize].addr;
            assert_eq!(engine.found.flats[&addr].1, [format!("  P0040({args});")]);
        }
        assert_eq!(engine.found.order, [128, 132]);
    }

    #[test]
    fn require_grandparent_access_and_every_incoming_bp() {
        for case in 0..5 {
            let (mut bodies, mut ctx) = example();
            let mut excluded = HashSet::new();
            match case {
                0 => bodies[0].instructions[1].raw[3] = 6,
                1 => bodies[2].instructions[4].raw = vec![0x57],
                2 => bodies[2].sub_sp = 6,
                3 => bodies[2].instructions[1].raw[1] += 1,
                _ => { excluded.insert(64); }
            }
            propagate(&bodies, &mut ctx, &excluded, None, &records());
            assert!(!ctx.nested_owners.contains_key(&64));
            assert!(!ctx.params[&64][2].is_link);
        }
    }
}
