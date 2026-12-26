//! Resolve ambiguous LES formals after their callers' common owner has
//! declared its frame, before rendering any caller or the callee.

use crate::exe::LinkedProcedureBody;
use crate::param_recovery::access_inventory;
use crate::s1b::SpanCtx;
use crate::s1b_rows::forward_pair::frame_push;
use crate::s6::MInsn;
use indexmap::IndexMap;
use std::collections::{HashMap, HashSet};

pub(super) struct Change {
    target: i64,
    relays: Vec<i64>,
    depths: HashSet<i64>,
    wide_payload: bool,
}

// Only Seg(P^) and Ofs(P^) extractions, never a read or write through ES.
// The adjacent scalar is a Word if the callee reads both of its bytes.
fn extraction(body: &[MInsn]) -> Option<bool> {
    let accesses = access_inventory(body);
    let (4, positions) = accesses.get(&6)? else { return None };
    if accesses.range(7..10).next().is_some() {
        return None;
    }
    let mut halves = [false; 2];
    for &at in positions {
        let [load, read] = body.get(at..at + 2)? else { return None };
        if load.reloc || read.reloc || load.raw != [0xc4, 0x7e, 6] {
            return None;
        }
        match read.raw.as_slice() {
            [0x8c, 0xc0] => halves[0] = true,
            [0x89, 0xf8] => halves[1] = true,
            _ => return None,
        }
    }
    let byte = |off| accesses.get(&off).is_some_and(|(width, uses)| {
        *width == 1 && uses.iter().all(|&i| body[i].raw == [0x8a, 0x46, off as u8])
    });
    (halves == [true, true]).then(|| byte(10) && byte(11))
}

// Read the storage provenance of the last visible argument. For a far
// call TPC may keep DI live across the preceding scalar computations.
fn storage(
    code: &[MInsn], caller: i64, far: bool, ctx: &SpanCtx, joins: &HashSet<i64>,
) -> Option<(i64, i64)> {
    let [prefix @ .., high, low, trailer, call] = code else { return None };
    let disp = frame_push(low, true)?;
    if disp > -4 || frame_push(high, true)? != disp + 2 || trailer.raw != [if far { 0x0e } else { 0x57 }]
        || !matches!(call.raw.as_slice(), [0xe8, _, _])
    {
        return None;
    }
    let mut owner = *ctx.nested_owners.get(&caller)?;
    let mut at = prefix.len().checked_sub(1)?;
    if far {
        while matches!(code[at].raw.as_slice(),
            [0x36, 0x8a, 0x45, _] | [0x36, 0x8a, 0x85, _, _] | [0x30, 0xe4]
            | [0x6b, 0xc0, _] | [0x05, _, _] | [0x83, 0xc0, _] | [0x50] | [0xff, 0x36, _, _])
        {
            at = at.checked_sub(1)?;
        }
    }
    while code[at].raw == [0x36, 0x8b, 0x7d, 4] {
        owner = *ctx.nested_owners.get(&owner)?;
        at = at.checked_sub(1)?;
    }
    if code[at].raw != [0x8b, 0x7e, 4] || code[at..].iter().any(|i| i.reloc)
        || code[at..].windows(2).any(|p| p[0].end() != p[1].addr || joins.contains(&p[1].addr))
    {
        return None;
    }
    Some((owner, -disp))
}

// A sibling may pass on its last two Word arguments unchanged. Their
// declarations alone cannot establish a pointer: follow one such relay
// back to every incoming SS pair before refining both signatures.
fn relay(
    caller: &LinkedProcedureBody, at: usize, ctx: &SpanCtx, joins: &HashSet<i64>,
) -> Option<i64> {
    let [high, low, load, push, call] = caller.instructions.get(at.checked_sub(4)?..=at)? else {
        return None;
    };
    let owner = *ctx.nested_owners.get(&caller.start)?;
    let slots = ctx.params.get(&caller.start)?;
    let [.., hi, lo, link] = slots.as_slice() else { return None };
    if caller.far || !link.is_link || link.offset != 4 || link.size != 2 || link.is_var
        || slots.iter().any(|s| s.is_result) || slots.iter().map(|s| s.size).sum::<i64>() != caller.return_bytes
        || hi.offset != 8 || lo.offset != 6 || ctx.results.contains_key(&caller.start)
        || slots.windows(2).any(|w| w[0].offset != w[1].offset + w[1].size)
        || [hi, lo].iter().any(|s| s.size != 2 || s.typename != "Word" || s.is_var || s.is_result || s.is_link)
        || frame_push(high, false)? != hi.offset || frame_push(low, false)? != lo.offset
        || load.raw != [0x8b, 0x7e, 4] || push.raw != [0x57]
        || !matches!(call.raw.as_slice(), [0xe8, _, _])
        || caller.instructions[at - 4..=at].iter().any(|i| i.reloc || joins.contains(&i.addr))
        || caller.instructions[at - 4..=at].windows(2).any(|p| p[0].end() != p[1].addr)
    {
        return None;
    }
    let uses = access_inventory(&caller.instructions);
    for (offset, pos) in [(hi.offset, at - 4), (lo.offset, at - 3)] {
        let (2, refs) = uses.get(&offset)? else { return None };
        if refs.as_slice() != [pos] || uses.contains_key(&(offset + 1)) {
            return None;
        }
    }
    Some(owner)
}

pub(super) fn collect(
    bodies: &[LinkedProcedureBody], ctx: &SpanCtx, entries: &IndexMap<i64, String>,
    assembly: &HashSet<i64>,
) -> HashMap<i64, Vec<Change>> {
    let mut sites = HashMap::<i64, Vec<_>>::new();
    let mut joins = HashSet::new();
    for caller in bodies {
        for (i, ins) in caller.instructions.iter().enumerate() {
            if let Some((seg, target)) = ins.far_call {
                if seg == ctx.paragraph {
                    joins.insert(target);
                }
            } else if let Some(target) = ins.branch_target {
                if ins.raw.first() == Some(&0xe8) {
                    sites.entry(target).or_default().push((caller, i));
                } else {
                    joins.insert(target);
                }
            }
        }
    }
    let mut plans = HashMap::<i64, Vec<Change>>::new();
    for body in bodies {
        let target = body.start;
        let Some(calls) = sites.get(&target) else { continue };
        let Some(slots) = ctx.params.get(&target) else { continue };
        if entries.contains_key(&target) || assembly.contains(&target) || joins.contains(&target)
            || ctx.results.contains_key(&target) || body.special.is_some()
            || slots.iter().any(|s| s.is_result)
            || slots.iter().map(|s| s.size).sum::<i64>() != body.return_bytes
        {
            continue;
        }
        let visible = if body.far {
            slots.as_slice()
        } else {
            let Some((link, rest)) = slots.split_last() else { continue };
            if !link.is_link || link.offset != 4 || link.size != 2 || link.is_var { continue }
            rest
        };
        let Some(pair) = visible.last() else { continue };
        if pair.offset != 6 || pair.size != 4 || !pair.is_var || pair.typename != "Word"
            || visible.iter().any(|s| s.is_link)
            || visible.windows(2).any(|w| w[0].offset != w[1].offset + w[1].size)
        {
            continue;
        }
        let Some(wide_payload) = extraction(&body.instructions) else { continue };
        let mut depths = HashSet::new();
        let mut relays = Vec::new();
        let mut common = None;
        if !calls.iter().all(|&(caller, at)| {
            let owner = if let Some((owner, depth)) = storage(
                &caller.instructions[..=at], caller.start, body.far, ctx, &joins,
            ) {
                depths.insert(depth);
                owner
            } else {
                if body.far || entries.contains_key(&caller.start) || assembly.contains(&caller.start)
                    || joins.contains(&caller.start) || caller.special.is_some()
                {
                    return false;
                }
                let Some(owner) = relay(caller, at, ctx, &joins) else { return false };
                relays.push(caller.start);
                let Some(sources) = sites.get(&caller.start) else { return false };
                for &(source, end) in sources {
                    let Some((frame, depth)) = storage(
                        &source.instructions[..=end], source.start, false, ctx, &joins,
                    ) else { return false };
                    if frame != owner { return false }
                    depths.insert(depth);
                }
                owner
            };
            owner > caller.start && owner > target
                && (body.far || ctx.nested_owners.get(&target) == Some(&owner))
                && common.replace(owner).is_none_or(|old| old == owner)
        }) {
            continue;
        }
        if let Some(owner) = common {
            plans.entry(owner).or_default().push(Change { target, relays, depths, wide_payload });
        }
    }
    plans
}

pub(super) fn apply(changes: &[Change], locals: &[(String, String, i64)], ctx: &mut SpanCtx) {
    let frame = crate::nested::frame_of(locals);
    for change in changes {
        if !change.depths.iter().all(|d| frame.get(d).is_some_and(|(_, kind)| kind == "pointer")) {
            continue;
        }
        // The relay's only uses of +8 and +6 are the adjacent pushes.
        // Merge at +6 while preserving every preceding argument and RET size.
        for relay in &change.relays {
            let slots = &mut ctx.params[relay];
            let high = slots.len() - 3;
            slots.remove(high);
            let low = &mut slots[high];
            low.size = 4;
            low.typename = "Pointer".into();
        }
        for slot in &mut ctx.params[&change.target] {
            if slot.offset == 6 {
                slot.is_var = false;
                slot.typename = "Pointer".into();
            } else if change.wide_payload && slot.offset == 10 && slot.size == 2
                && !slot.is_var && slot.typename == "Byte"
            {
                slot.typename = "Word".into();
            }
        }
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s6::disassemble_rs;

    fn body(start: i64, code: &[u8], far: bool) -> LinkedProcedureBody {
        let end = start + code.len() as i64;
        LinkedProcedureBody {
            start, end, body_start: start, body_end: end, far,
            instructions: disassemble_rs(code, start, &Default::default()),
            sub_sp: 8, return_bytes: if far { 6 } else { 8 },
            stack_check: false, needs_recovery: true, special: None,
        }
    }

    // TPC 7.0 G+: reduced LES projections from TPD0176:04B3 and
    // TPD0C6B:51F2. The latter ends its arguments with PUSH CS.
    fn example(far: bool) -> (SpanCtx, Vec<LinkedProcedureBody>) {
        let mut ctx = SpanCtx::default();
        let slot = |offset, size, kind: &str| ParamSlotMirror {
            offset, size, typename: kind.into(), capacity: None, is_var: offset == 6,
            is_link: offset == 4, is_result: false,
        };
        let mut slots = vec![slot(10, 2, "Byte"), slot(6, 4, "Word")];
        if !far {
            slots.push(slot(4, 2, "Word"));
            ctx.nested_owners.insert(0, 256);
        }
        ctx.params.insert(0, slots);
        ctx.nested_owners.insert(64, 256);
        let callee = body(0, &[
            0xc4, 0x7e, 6, 0x8c, 0xc0, 0x89, 0x46, 0xfa,
            0xc4, 0x7e, 6, 0x89, 0xf8, 0x89, 0x46, 0xfc,
            0x8a, 0x46, 11, 0x8a, 0x46, 10,
        ], far);
        let mut code = vec![0x8b, 0x7e, 4, 0xff, 0x36, 0x70, 0];
        if !far {
            code.extend([0x8b, 0x7e, 4]);
        }
        code.extend([0x36, 0xff, 0x75, 0xfe, 0x36, 0xff, 0x75, 0xfc,
            if far { 0x0e } else { 0x57 }, 0xe8]);
        code.extend((-(66 + code.len() as i16)).to_le_bytes());
        (ctx, vec![callee, body(64, &code, false)])
    }

    #[test]
    fn projections_and_owner_storage_refine_the_shared_slots() {
        for far in [true, false] {
            let (mut ctx, bodies) = example(far);
            let changes = collect(&bodies, &ctx, &IndexMap::new(), &HashSet::new());
            apply(&changes[&256], &[("L4".into(), "Pointer".into(), 4)], &mut ctx);
            let slots = &ctx.params[&0];
            assert_eq!(slots[0].typename, "Word");
            assert_eq!(slots[1].typename, "Pointer");
            assert!(!slots[1].is_var);
            assert_eq!(slots.last().unwrap().is_link, !far);
            assert_eq!(slots.iter().map(|s| s.size).sum::<i64>(), bodies[0].return_bytes);
        }
    }

    #[test]
    fn unchanged_word_pair_requires_pointer_sources_at_every_relay_call() {
        let (mut ctx, mut bodies) = example(false);
        let mut slots = ctx.params[&0].clone();
        slots[1].size = 2;
        slots[1].is_var = false;
        let mut high = slots[1].clone();
        high.offset = 8;
        slots.insert(1, high);
        ctx.params.insert(32, slots);
        ctx.nested_owners.insert(32, 256);
        bodies.push(body(32, &[
            0x6a, 1, 0xff, 0x76, 8, 0xff, 0x76, 6, 0x8b, 0x7e, 4, 0x57, 0xe8, 0xd1, 0xff,
        ], false));
        let call = bodies[1].instructions.last_mut().unwrap();
        call.branch_target = Some(32);
        call.raw[1] = call.raw[1].wrapping_add(32);
        let changes = collect(&bodies, &ctx, &IndexMap::new(), &HashSet::new());
        let old = ctx.params.clone();
        apply(&changes[&256], &[("L4".into(), "LongInt".into(), 4)], &mut ctx);
        assert_eq!(ctx.params, old);
        apply(&changes[&256], &[("L4".into(), "Pointer".into(), 4)], &mut ctx);
        assert_eq!(ctx.params[&0][1].typename, "Pointer");
        let slots = &ctx.params[&32];
        assert_eq!(slots.len(), 3);
        assert_eq!((slots[1].offset, slots[1].size, slots[1].typename.as_str()), (6, 4, "Pointer"));
        assert!(slots[2].is_link);
        assert_eq!(slots.iter().map(|s| s.size).sum::<i64>(), bodies[2].return_bytes);
        ctx.params = old;
        bodies.push(body(128, &[0x55, 0xe8, 0x9c, 0xff], false));
        assert!(collect(&bodies, &ctx, &IndexMap::new(), &HashSet::new()).is_empty());
    }

    #[test]
    fn two_cells_dereferences_or_one_unproven_caller_keep_the_original() {
        let (mut ctx, mut bodies) = example(false);
        let old = ctx.params.clone();
        let changes = collect(&bodies, &ctx, &IndexMap::new(), &HashSet::new());
        apply(&changes[&256], &[("L4".into(), "Word".into(), 2), ("L2".into(), "Word".into(), 2)], &mut ctx);
        assert_eq!(ctx.params, old);
        bodies.push(body(128, &[0x55, 0xe8, 0x7c, 0xff], false));
        assert!(collect(&bodies, &ctx, &IndexMap::new(), &HashSet::new()).is_empty());
        bodies.pop();
        bodies[0].instructions[1].raw = vec![0x26, 0x8b, 5];
        assert!(collect(&bodies, &ctx, &IndexMap::new(), &HashSet::new()).is_empty());
    }
}
