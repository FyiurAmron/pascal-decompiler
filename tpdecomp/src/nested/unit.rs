//! Static links in G+ unit procedures. A near nested procedure receives
//! the owner's BP at +4, after all visible arguments.

use super::{mark_link, reads_link, Engine, LinkedProcedureBody, MInsn};
use crate::s1b::SpanCtx;
use std::collections::{HashMap, HashSet};

mod live;
mod memory;

fn link_depth(code: &[MInsn]) -> Option<usize> {
    let (first, rest) = code.split_first()?;
    (first.raw == [0x8b, 0x7e, 4]).then(|| {
        1 + rest.iter().take_while(|i| i.raw == [0x36, 0x8b, 0x7d, 4]).count()
    })
}

/// Return (frames traversed, call index). A step through a near frame
/// must use SS and the same link slot, never a general pointer field.
fn path(code: &[MInsn]) -> Option<(usize, usize)> {
    let (depth, at) = match code.first()?.raw.as_slice() {
        [0x55] => (0, 1),
        _ => {
            let depth = link_depth(code)?;
            (depth, live::link_push(code, depth)? + 1)
        }
    };
    let call = code.get(at)?;
    if !matches!(call.raw.as_slice(), [0xe8, _, _]) || call.branch_target.is_none()
        || code[..=at].iter().any(|i| i.reloc)
        || code[..=at].windows(2).any(|p| p[0].end() != p[1].addr)
    {
        return None;
    }
    Some((depth, at))
}

pub(super) fn ancestor(owners: &HashMap<i64, i64>, mut caller: i64, depth: usize) -> Option<i64> {
    for _ in 0..depth {
        caller = *owners.get(&caller)?;
    }
    Some(caller)
}

/// A leaf may index the parent's storage before using SS, or just
/// forward the link. An unused slot is only evidence inside a group.
#[derive(Clone, Copy, PartialEq)]
enum Usage { Access, Forward, Unused }

/// A direct SS access or an outer address passed as SS:DI. Neither a
/// DI adjustment alone nor a DS address proves use of the frame.
fn frame_access(code: &[MInsn], labels: &HashSet<i64>) -> bool {
    let at = 1 + code[1..].iter().take_while(|i| matches!(i.raw.as_slice(), [0x03, 0xf8 | 0xfa])).count();
    let last = match &code[at..] {
        [mem, ..] if mem.raw.first() == Some(&0x36) && mem.op_str.contains("ss:[di") => at,
        [add, ss, di, ..] if matches!(add.raw.as_slice(), [0x81, 0xc7, _, 0x80..=0xff])
            && ss.raw == [0x16] && di.raw == [0x57] => at + 2,
        _ => return false,
    };
    code[..=last].windows(2).all(|p| {
        !p[1].reloc && p[0].end() == p[1].addr && !labels.contains(&p[1].addr)
    })
}

fn usage(child: &LinkedProcedureBody) -> Option<Usage> {
    let code = &child.instructions;
    if !reads_link(child) {
        return code.iter().all(|i| crate::param_recovery::parameter_operands(i).iter()
            .all(|&(offset, width)| offset >= 6 || offset + width <= 4)).then_some(Usage::Unused);
    }
    let labels: HashSet<_> = code.iter().filter_map(|i| i.branch_target).collect();
    let mut usage = None;
    for (at, load) in code.iter().enumerate() {
        if load.raw != [0x8b, 0x7e, 4] {
            continue;
        }
        if frame_access(&code[at..], &labels) {
            return Some(Usage::Access);
        }
        if path(&code[at..]).is_some_and(|(depth, call)| {
            depth == 1 && code[at + 1..=at + call].iter().all(|i| !labels.contains(&i.addr))
        }) {
            usage = Some(Usage::Forward);
        }
    }
    usage
}

/// Each call either pushes the owner's BP, or passes the same link as
/// a sibling (possibly through already proved descendants).
struct Candidate {
    start: i64,
    usage: Usage,
    direct: bool,
    siblings: Vec<i64>,
}

/// A cycle of sibling calls cannot establish an owner by itself. Require
/// reachability from BP. A validated DI pass equates two links: either
/// endpoint can witness use of the shared frame. This also covers a
/// callee which never uses the word but receives it from several peers.
fn closed(group: &[Candidate]) -> bool {
    let mut anchored = HashSet::new();
    let mut used = HashSet::new();
    for child in group {
        if child.direct {
            anchored.insert(child.start);
        }
        if child.usage == Usage::Access {
            used.insert(child.start);
        }
    }
    loop {
        let before = (anchored.len(), used.len());
        for child in group {
            if child.siblings.iter().any(|s| anchored.contains(s)) {
                anchored.insert(child.start);
            }
            if used.contains(&child.start) || child.siblings.iter().any(|s| used.contains(s)) {
                used.insert(child.start);
                used.extend(child.siblings.iter().copied());
            }
        }
        if before == (anchored.len(), used.len()) {
            break;
        }
    }
    anchored.len() == group.len() && group.iter().all(|child| {
        child.siblings.iter().all(|s| anchored.contains(s))
            && (child.usage == Usage::Unused && child.siblings.is_empty() || used.contains(&child.start))
    }) && group.last().is_some_and(|first| used.contains(&first.start))
}

/// An unused final word can belong to a nested helper. For one call
/// demand a complete argument push count and either visible arguments
/// or an immediate use of a recovered function result.
fn single_call(caller: &LinkedProcedureBody, child: &LinkedProcedureBody, ctx: &SpanCtx) -> bool {
    let code = &caller.instructions;
    let Some(at) = code.iter().position(|i| {
        i.raw.first() == Some(&0xe8) && i.branch_target == Some(child.start)
    }) else { return false };
    if crate::s3::call_push_total(&code[..at], false) != child.return_bytes {
        return false;
    }
    let Some(first) = code[..at].iter().rev().filter(|i| i.id == crate::x86_ids::X86_INS_PUSH)
        .nth(child.return_bytes as usize / 2 - 1) else { return false };
    if code.iter().any(|i| i.branch_target.is_some_and(|t| first.addr < t && t <= code[at].end())) {
        return false;
    }
    child.return_bytes > 2 || ctx.results.contains_key(&child.start) && code.get(at + 1).is_some_and(|next| {
        next.addr == code[at].end() && !next.reloc
            && (matches!(next.raw.as_slice(), [0x3c, _] | [0x08 | 0x0a, 0xc0] | [0x50] | [0x88, 0x46, _])
                || matches!(next.raw.as_slice(), &[0x88, 0x86, lo, hi] if i16::from_le_bytes([lo, hi]) < -128))
    })
}

/// TPC widens a Byte result in AL before assigning it to a word local.
pub(crate) fn widened_store(code: &[MInsn]) -> Option<i64> {
    let [clear, store, ..] = code else { return None };
    if clear.raw != [0x30, 0xe4] || !matches!(store.raw.as_slice(),
        [0x89, 0x46, _] | [0x89, 0x86, _, _])
    {
        return None;
    }
    let depth = -crate::frame_layout::displacement(&store.raw[2..])?;
    (depth >= 2 && (depth <= 128) == (store.raw.len() == 3)).then_some(depth)
}

/// A leaf need never read its static link. Require repeated direct calls
/// with distinct visible arguments and distinct widened destinations.
fn widened_calls(owner: &LinkedProcedureBody, child: &LinkedProcedureBody, ctx: &SpanCtx) -> bool {
    let Some([arg, _]) = ctx.params.get(&child.start).map(Vec::as_slice) else { return false };
    if arg.offset != 6 || arg.typename != "Byte" || child.return_bytes != 4
        || !ctx.results.get(&child.start).is_some_and(|r| matches!(r.as_str(), "Boolean" | "Byte"))
        || !child.instructions.last().is_some_and(|i| i.raw == [0x8a, 0x46, 0xff])
    {
        return false;
    }
    let code = &owner.instructions;
    let labels: HashSet<_> = code.iter().filter_map(|i| i.branch_target).collect();
    let mut args = HashSet::new();
    let mut locals = HashSet::new();
    for (at, call) in code.iter().enumerate() {
        if call.branch_target != Some(child.start) || call.raw.first() != Some(&0xe8) {
            continue;
        }
        let Some(seq) = at.checked_sub(2).and_then(|n| code.get(n..at + 3)) else { return false };
        let Some(value) = crate::s1b_help::push_immediate(&seq[0]) else { return false };
        let Some(depth) = widened_store(&seq[3..]) else { return false };
        if depth > owner.sub_sp || crate::s1b_help::immediate_argument(value, arg).is_none()
            || seq.iter().any(|i| i.reloc || ctx.unlifted_sites.contains(&i.addr))
            || seq.windows(2).any(|p| p[0].end() != p[1].addr || labels.contains(&p[1].addr))
        {
            return false;
        }
        args.insert(value);
        locals.insert(depth);
    }
    args.len() > 1 && locals.len() > 1
}

/// A wrapper can do nothing but call its private helper with constants.
/// TPC still passes BP on every call even when the helper never reads it.
/// Require the entire body to agree on the signature and the link.
fn constant_wrapper(owner: &LinkedProcedureBody, child: &LinkedProcedureBody, ctx: &SpanCtx) -> bool {
    let Some((link, args)) = ctx.params.get(&child.start).and_then(|s| s.split_last()) else { return false };
    if !ctx.g_plus || args.is_empty() || link.offset != 4 || ctx.results.contains_key(&child.start)
        || ctx.constructors.contains(&child.start)
        || args.iter().rev().enumerate().any(|(i, slot)| slot.offset != 6 + 2 * i as i64)
    {
        return false;
    }
    let code = &owner.instructions;
    if code.iter().any(|i| i.reloc || ctx.unlifted_sites.contains(&i.addr))
        || code.windows(2).any(|p| p[0].end() != p[1].addr)
    {
        return false;
    }
    let mut distinct = false;
    for group in code.chunks(args.len() + 2) {
        let [values @ .., bp, call] = group else { return false };
        if values.len() != args.len() || bp.raw != [0x55] || call.branch_target != Some(child.start)
            || !matches!(call.raw.as_slice(), [0xe8, _, _])
        {
            return false;
        }
        for (i, (push, slot)) in values.iter().zip(args).enumerate() {
            let Some(value) = crate::s1b_help::push_immediate(push) else { return false };
            if crate::s1b_help::immediate_argument(value, slot).is_none() {
                return false;
            }
            distinct |= push.raw != code[i].raw;
        }
    }
    distinct
}

fn literal_wrapper(
    bodies: &[LinkedProcedureBody], index: usize, wrapper: &LinkedProcedureBody, ctx: &SpanCtx,
) -> bool {
    let owner = &bodies[index];
    let Some(&(lo, hi)) = ctx.run_ranges.get(index) else { return false };
    let Some(slots) = ctx.params.get(&wrapper.start) else { return false };
    let Some((prefix, _)) = super::literal_links::signature(slots, wrapper.return_bytes, false) else {
        return false;
    };
    if prefix.is_empty() || ctx.results.contains_key(&wrapper.start) {
        return false;
    }
    let code = &owner.instructions;
    for (at, call) in code.iter().enumerate() {
        if call.branch_target == Some(wrapper.start)
            && crate::s3::call_push_total(&code[..at], false) != wrapper.return_bytes
        {
            return false;
        }
    }
    super::literal_links::repeated_calls(bodies, owner.start, wrapper.start, |off| (lo..hi).contains(&off)).is_some()
}

/// The direct path already proved PUSH BP and its adjacent near CALL.
fn last_byte_actual(code: &[MInsn], labels: &HashSet<i64>, ctx: &SpanCtx) -> Option<i8> {
    let [.., value, bp, call] = code else { return None };
    if value.end() != bp.addr || labels.contains(&bp.addr)
        || [value, bp, call].iter().any(|i| ctx.unlifted_sites.contains(&i.addr))
    {
        return None;
    }
    i8::try_from(crate::s1b_help::push_immediate(value)?).ok()
}

/// TPC emits children immediately before their parent. Accept the longest
/// closed suffix, committing mutually recursive siblings together.
pub(crate) fn recover(
    bodies: &[LinkedProcedureBody], ctx: &mut SpanCtx, excluded: &HashSet<i64>, init: Option<i64>,
) {
    let mut incoming = HashMap::<i64, Vec<(i64, Option<usize>)>>::new();
    let mut byte_stores = HashSet::new();
    let mut byte_actuals = HashMap::<i64, (usize, bool)>::new();
    for body in bodies {
        let code = &body.instructions;
        let labels: HashSet<_> = code.iter().filter_map(|i| i.branch_target).collect();
        let mut paths = HashMap::new();
        for (at, insn) in code.iter().enumerate() {
            if let Some((depth, call)) = path(&code[at..]) {
                if code[at + 1..=at + call].iter().all(|i| !labels.contains(&i.addr)) {
                    paths.insert(at + call, depth);
                }
            }
            if let Some(target) = insn.branch_target {
                if insn.raw.first() == Some(&0xe8) {
                    if code.get(at + 1).is_some_and(|store| !store.reloc && store.addr == insn.end()
                        && matches!(store.raw.as_slice(), [0x88, 0x46, 128..=255] | [0x88, 0x86, _, 128..=255]))
                    {
                        byte_stores.insert(target);
                    }
                    let depth = paths.remove(&at);
                    if depth == Some(0) {
                        if let Some(n) = last_byte_actual(&code[..=at], &labels, ctx) {
                            let (count, non_boolean) = byte_actuals.entry(target).or_default();
                            *count += 1;
                            *non_boolean |= !matches!(n, 0 | 1);
                        }
                    }
                    incoming.entry(target).or_default().push((body.start, depth));
                }
            }
        }
    }
    let mut pending = HashMap::new();
    for (index, owner) in bodies.iter().enumerate() {
        if owner.special.is_some() || owner.body_start == owner.start || Some(owner.start) == init {
            continue;
        }
        let mut group = Vec::<Candidate>::new();
        let mut accepted = 0;
        let mut witnesses = 0;
        let mut frame_calls = 0;
        let mut memory_source = None;
        for (child_index, child) in bodies[..index].iter().enumerate().rev() {
            let start = child.start;
            if ctx.nested_owners.contains_key(&start) {
                continue; // A previously accepted sibling's subtree.
            }
            if group.last().and_then(|c| pending.get(&c.start)) == Some(&start) {
                continue;
            }
            let Some(calls) = incoming.get(&start) else { break };
            if child.far || child.special.is_some() || child.return_bytes < 2
                || child.stack_check != owner.stack_check || excluded.contains(&start)
            {
                break;
            }
            let Some(mut slots) = ctx.params.get(&start).cloned() else { break };
            if slots.iter().filter(|s| !s.is_result).map(|s| s.size).sum::<i64>() != child.return_bytes
                || !mark_link(&mut slots)
            {
                break;
            }
            let Some(mut usage) = usage(child) else { break };
            // A child can pass its link exclusively through its own
            // nested procedures. Require a complete chain to an earlier
            // sibling; closed() still has to prove that sibling's owner.
            if usage == Usage::Unused && incoming.iter().any(|(&target, sites)| {
                target < start && sites.iter().any(|&(caller, depth)| {
                    depth.is_some_and(|n| n >= 2 && ancestor(&ctx.nested_owners, caller, n - 1) == Some(start))
                })
            }) {
                usage = Usage::Forward;
            }
            let mut candidate = Candidate { start, usage, direct: false, siblings: Vec::new() };
            if !calls.iter().all(|&(caller, depth)| match depth {
                Some(0) if caller == owner.start => {
                    candidate.direct = true;
                    true
                }
                Some(n) if n > 0 => {
                    let Some(root) = ancestor(&ctx.nested_owners, caller, n - 1) else { return false };
                    candidate.siblings.push(root);
                    root < owner.start && !ctx.nested_owners.contains_key(&root)
                }
                _ => false,
            }) {
                break;
            }
            candidate.siblings.sort_unstable();
            candidate.siblings.dedup();
            // A single unused BP argument is ambiguous. Look for adjacent
            // private procedures receiving the same Mem byte independently.
            if group.is_empty() || memory_source.is_some() {
                if child_index + 1 + group.len() == index && usage == Usage::Unused
                    && calls.as_slice() == [(owner.start, Some(0))]
                {
                    if let Some(source) = memory::source(owner, child, ctx) {
                        if memory_source.is_some_and(|prev| prev != source) { break }
                        memory_source = Some(source);
                        group.push(candidate);
                        if group.len() >= 2 { accepted = group.len(); }
                        continue;
                    }
                }
                if memory_source.is_some() { break }
            }
            if usage == Usage::Unused {
                if group.is_empty() && candidate.direct && candidate.siblings.is_empty()
                    && calls.len() >= 2
                {
                    let widened = widened_calls(owner, child, ctx);
                    if widened {
                        ctx.results.insert(start, "Byte".into());
                    }
                    if widened || (child_index + 1 == index && constant_wrapper(owner, child, ctx)) {
                        group.push(candidate);
                        accepted = 1;
                        break;
                    }
                }
                if candidate.direct && calls.len() == 1 && group.is_empty() {
                    // A single adjacent BP call is not a standalone proof.
                    // Reserve this child only if its owner itself becomes
                    // part of a proved outer group, and there is evidence
                    // for the visible arguments or a function result.
                    if single_call(owner, child, ctx) {
                        pending.insert(owner.start, start);
                        // Require direct calls that use this frame
                        // before admitting a dormant result-producing leaf.
                        if ctx.results.contains_key(&start) {
                            witnesses = if ctx.nested_owners.values().any(|&p| p == start) { 1 } else { 2 };
                            group.push(candidate);
                            continue;
                        }
                    }
                    break;
                }
                if !candidate.direct && candidate.siblings.len() < 2 {
                    // A wrapper can be the sole caller of the immediately
                    // preceding leaf. Require its link to be corroborated
                    // by independent siblings and passed on unchanged.
                    let wrapper = &bodies[child_index + 1];
                    let Some((forwarder, rest)) = group.split_last() else { break };
                    if calls.as_slice() != [(wrapper.start, Some(1))]
                        || forwarder.start != wrapper.start || forwarder.usage != Usage::Forward
                        || !single_call(wrapper, child, ctx)
                    {
                        break;
                    }
                    if forwarder.siblings.iter().filter(|&&s| s != wrapper.start).count() < 2 {
                        // A string wrapper may only forward BP to a leaf.
                        // Require repeated literal calls from an independently
                        // proved parent. Bridge only direct helpers with their
                        // own pending leaf and a complete argument list.
                        if accepted == 0 || accepted > rest.len()
                            || !forwarder.direct || !forwarder.siblings.is_empty()
                            || !literal_wrapper(bodies, index, wrapper, ctx)
                            || rest[accepted..].iter().any(|c| {
                                c.usage != Usage::Unused || !pending.contains_key(&c.start)
                                    || incoming[&c.start].as_slice() != [(owner.start, Some(0))]
                                    || !bodies[child_index..index].iter().any(|b| b.start == c.start
                                        && single_call(owner, b, ctx))
                            })
                        {
                            break;
                        }
                        group.push(candidate);
                        accepted = group.len();
                        break;
                    }
                } else if calls.len() < 2 && !(candidate.direct && pending.contains_key(&start)
                    && accepted > 0 && single_call(owner, child, ctx)) {
                    break;
                }
            }
            if usage == Usage::Access {
                frame_calls += calls.iter().filter(|&&(_, depth)| depth == Some(0)).count();
            }
            group.push(candidate);
            if frame_calls >= witnesses && closed(&group) {
                accepted = group.len();
            }
        }
        if accepted != 0 { pending.remove(&owner.start); }
        for child in &group[..accepted] {
            mark_link(ctx.params.get_mut(&child.start).unwrap());
            ctx.nested_owners.insert(child.start, owner.start);
            if let Some(helper) = pending.remove(&child.start) {
                mark_link(ctx.params.get_mut(&helper).unwrap());
                ctx.nested_owners.insert(helper, child.start);
            }
        }
    }
    // Include dormant helpers accepted with their parent. The AL reload
    // alone also fits Boolean, but TPC folds Boolean(nonzero) to True.
    for body in bodies {
        let start = body.start;
        let Some(&owner) = ctx.nested_owners.get(&start) else { continue };
        // A comparison with 1 can suggest Boolean even for a byte selector.
        // TPC folds Boolean(2) to True. Require a byte immediate immediately
        // before the proved BP link at every call before changing the formal.
        if byte_actuals.get(&start).is_some_and(|&(count, non_boolean)| {
            non_boolean && incoming[&start].len() == count
        }) {
            if let Some(slot) = ctx.params.get_mut(&start).and_then(|slots| slots.iter_mut().find(|s| {
                s.offset == 6 && s.size == 2 && !s.is_var && !s.is_result && !s.is_link && s.typename == "Boolean"
            })) {
                slot.typename = "Byte".into();
            }
        }
        if byte_stores.contains(&start)
            && incoming[&start].as_slice() == [(owner, Some(0))]
            && ctx.params.get(&start).is_some_and(|p| p.len() == 1)
            && ctx.results.get(&start).is_some_and(|kind| kind == "Boolean")
            && body.instructions.last().is_some_and(|i| i.raw == [0x8a, 0x46, 0xff])
            && body.instructions.iter().any(|i| !i.reloc && matches!(i.raw.as_slice(), [0xc6, 0x46, 0xff, 2..=255]))
        {
            ctx.results.insert(start, "Byte".into());
        }
    }
}

/// Seed the declaration buffers with forward headings in the same scope
/// as their bodies. Leave unrelated unit forwards where they were.
pub(crate) fn scope_forwards(
    lines: &mut Vec<String>, procedures: &[crate::unit_text::ProcedureText],
    near_forwards: &HashSet<i64>, owners: &HashMap<i64, i64>,
) -> HashMap<i64, Vec<String>> {
    let mut children = HashMap::<i64, Vec<String>>::new();
    for proc in procedures.iter().filter(|p| near_forwards.contains(&p.start)) {
        let Some(&owner) = owners.get(&proc.start) else { continue };
        let heading = crate::unit_text::procedure_heading(&proc.name, &proc.header, proc.result.as_deref());
        let forward = format!("{heading}; forward;");
        if let Some(at) = lines.iter().position(|line| line == &forward) {
            children.entry(owner).or_default().push(lines.remove(at));
        }
    }
    children
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::RowVerdict;

    fn body(start: i64, calls: &[(usize, i64)]) -> LinkedProcedureBody {
        let body_start = start + 4;
        let mut instructions = vec![
            MInsn::from_text(body_start, vec![0x8b, 0x7e, 4], "mov", "di, word ptr [bp + 4]", None),
            MInsn::from_text(body_start + 3, vec![0x36, 0x8b, 0x45, 0xfe], "mov", "ax, word ptr ss:[di - 2]", None),
        ];
        let mut addr = body_start + 7;
        for &(depth, target) in calls {
            if depth > 0 {
                instructions.push(MInsn::from_text(addr, vec![0x8b, 0x7e, 4], "mov", "di, word ptr [bp + 4]", None));
                addr += 3;
                for _ in 1..depth {
                    instructions.push(MInsn::from_text(addr, vec![0x36, 0x8b, 0x7d, 4], "mov", "di, word ptr ss:[di + 4]", None));
                    addr += 4;
                }
            }
            let (opcode, reg) = if depth == 0 { (0x55, "bp") } else { (0x57, "di") };
            instructions.push(MInsn::from_text(addr, vec![opcode], "push", reg, None));
            let [lo, hi] = ((target - addr - 4) as i16).to_le_bytes();
            let mut call = MInsn::from_text(addr + 1, vec![0xe8, lo, hi], "call", format!("{target:#x}"), None);
            call.branch_target = Some(target);
            instructions.push(call);
            addr += 4;
        }
        LinkedProcedureBody {
            start, end: addr + 4, body_start, body_end: addr, instructions,
            sub_sp: 2, return_bytes: 2, far: false, stack_check: false, needs_recovery: true, special: None,
        }
    }

    fn context(bodies: &[LinkedProcedureBody]) -> SpanCtx {
        let slot = ParamSlotMirror {
            offset: 4, size: 2, is_var: false, typename: "Word".into(),
            capacity: None, is_link: false, is_result: false,
        };
        SpanCtx {
            g_plus: true, spans: bodies.iter().map(|b| b.start).collect(),
            params: bodies.iter().map(|b| (b.start, vec![slot.clone()])).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn indexed_outer_address_requires_uninterrupted_ss_di() {
        let mut child = body(0, &[]);
        let mut raw = [
            0x8b, 0x7e, 4, 0x03, 0xf8, 0x03, 0xfa, 0x81, 0xc7, 0xaa, 0xef, 0x16, 0x57,
        ];
        let decode = |bytes: &[u8]| crate::s6::disassemble_rs(bytes, 4, &Default::default());
        child.instructions = decode(&raw);
        assert!(usage(&child) == Some(Usage::Access));
        child.instructions.push(MInsn::from_text(17, vec![0xeb, 0xfc], "jmp", "0xf", None));
        child.instructions.last_mut().unwrap().branch_target = Some(15);
        assert!(usage(&child).is_none());
        raw[11] = 0x1e; // push ds
        child.instructions = decode(&raw);
        assert!(usage(&child).is_none());
        raw[11] = 0x16;
        raw[4] = 0xf9; // unverified index
        child.instructions = decode(&raw);
        assert!(usage(&child).is_none());
    }

    #[test]
    fn dormant_function_link_needs_a_result_use_and_a_proved_parent() {
        let mut bodies = [body(0, &[]), body(64, &[]), body(128, &[(0, 64)]),
            body(192, &[(0, 0), (0, 128)])];
        bodies[1].instructions.clear();
        let caller = &mut bodies[2].instructions;
        let after = caller.last().unwrap().end();
        caller.push(MInsn::from_text(after, vec![0x3c, 13], "cmp", "al, 13", None));
        let mut base = context(&bodies);
        base.results.insert(64, "Boolean".into());
        let mut ctx = base.clone();
        recover(&bodies, &mut ctx, &HashSet::new(), None);
        assert_eq!(ctx.nested_owners, HashMap::from([(0, 192), (64, 128), (128, 192)]));
        let mut detached = base.clone();
        recover(&bodies[..3], &mut detached, &HashSet::new(), None);
        assert!(detached.nested_owners.is_empty());
        bodies[2].instructions.pop();
        recover(&bodies, &mut base, &HashSet::new(), None);
        assert!(!base.nested_owners.contains_key(&64));
        assert!(!base.nested_owners.contains_key(&0));
    }

    #[test]
    fn non_boolean_immediate_before_owner_link_refines_the_last_formal() {
        let mut bodies = [body(0, &[]), body(64, &[])];
        bodies[0].return_bytes = 4;
        bodies[1].instructions = crate::s6::disassemble_rs(
            b"\x6a\x02\x55\xe8\xb6\xff\x6a\x01\x55\xe8\xb0\xff", 68, &Default::default(),
        );
        bodies[1].body_end = 80;
        let mut base = context(&bodies);
        base.body_start = 68;
        base.body_end = 80;
        let link = base.params[&0][0].clone();
        let flag = ParamSlotMirror { offset: 6, typename: "Boolean".into(), ..link.clone() };
        base.params.insert(0, vec![flag, link]);
        let mut ctx = base.clone();
        recover(&bodies, &mut ctx, &HashSet::new(), None);
        assert_eq!(ctx.params[&0][0].typename, "Byte");
        let mut e = Engine::new(bodies[1].instructions.clone(), ctx, false);
        assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(3));
        assert_eq!(e.attempt_param_call(3), RowVerdict::Commit(6));
        assert_eq!(e.found.flats[&68].1, ["  P0000(2);"]);
        assert_eq!(e.found.flats[&74].1, ["  P0000(1);"]);

        for change in 0..3 {
            let mut bad = bodies.clone();
            match change {
                0 => bad[1].instructions[0].raw[1] = 0,
                1 => bad[1].instructions[3].reloc = true,
                _ => bad[1].instructions[3].raw = vec![0x50],
            }
            let mut weak = base.clone();
            recover(&bad, &mut weak, &HashSet::new(), None);
            assert_eq!(weak.nested_owners[&0], 64);
            assert_eq!(weak.params[&0][0].typename, "Boolean");
        }
    }

    #[test]
    fn adjacent_memory_consumers_need_the_same_byte_and_unused_links() {
        let mut bodies = [body(0, &[]), body(64, &[]), body(128, &[])];
        let mut base = context(&bodies);
        for child in &mut bodies[..2] {
            child.return_bytes = 4;
            child.instructions = crate::s6::disassemble_rs(
                b"\x8a\x46\x06", child.body_start, &Default::default(),
            );
            let slots = base.params.get_mut(&child.start).unwrap();
            let byte = ParamSlotMirror { offset: 6, typename: "Byte".into(), ..slots[0].clone() };
            slots.insert(0, byte);
        }
        bodies[2].instructions = crate::s6::disassemble_rs(
            b"\xa1\x02\x01\x50\x8b\x3e\x00\x02\x07\x26\x8a\x05\x50\x55\xe8\x6b\xff\
              \xa1\x02\x01\x50\x8b\x3e\x00\x02\x07\x26\x8a\x05\x50\x55\xe8\x9a\xff",
            132, &Default::default(),
        );
        base.body_start = 132;
        base.body_end = 166;
        base.program_gaps.insert(256, 6);
        base.word_array_gaps.insert(512);
        let mut ctx = base.clone();
        recover(&bodies, &mut ctx, &HashSet::new(), None);
        assert_eq!(ctx.nested_owners[&0], 128);
        assert_eq!(ctx.nested_owners[&64], 128);
        let mut e = Engine::new(bodies[2].instructions.clone(), ctx, false);
        assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(8));
        assert_eq!(e.found.flats[&132].1, ["  P0000(Mem[Word((@F0100[2])^):Word((@F0200)^)]);"]);
        e.ctx.word_array_gaps.clear();
        assert_eq!(e.nested_memory_call(8), None);

        for change in 0..4 {
            let mut bad = bodies.clone();
            match change {
                0 => bad[2].instructions[2].raw[2] += 1,
                1 => bad[2].instructions[8].reloc = true,
                2 => bad[2].instructions[14].raw[0] = 0x57,
                _ => bad[0].instructions = crate::s6::disassemble_rs(
                    b"\x8a\x46\x04\x8a\x46\x06", 4, &Default::default(),
                ),
            }
            let mut weak = base.clone();
            recover(&bad, &mut weak, &HashSet::new(), None);
            assert!(weak.nested_owners.is_empty());
        }
    }

    #[test]
    fn constant_wrapper_needs_distinct_complete_calls_and_an_unused_link() {
        let mut bodies = [body(0, &[]), body(64, &[])];
        bodies[0].return_bytes = 6;
        bodies[0].instructions = crate::s6::disassemble_rs(
            b"\x8a\x46\x08\x8a\x46\x06", 4, &Default::default(),
        );
        bodies[1].instructions = crate::s6::disassemble_rs(
            b"\x6a\x01\x6a\x03\x55\xe8\xb4\xff\x6a\xfe\x6a\x03\x55\xe8\xac\xff",
            68, &Default::default(),
        );
        bodies[1].body_end = 84;
        let mut base = context(&bodies);
        base.body_start = 68;
        base.body_end = 84;
        let link = base.params[&0][0].clone();
        let byte = |offset| ParamSlotMirror { offset, typename: "Byte".into(), ..link.clone() };
        base.params.insert(0, vec![byte(8), byte(6), link]);
        let mut ctx = base.clone();
        recover(&bodies, &mut ctx, &HashSet::new(), None);
        assert_eq!(ctx.nested_owners[&0], 64);
        let mut e = Engine::new(bodies[1].instructions.clone(), ctx, false);
        assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(4));
        assert_eq!(e.attempt_param_call(4), RowVerdict::Commit(8));
        assert_eq!(e.found.flats[&76].1, ["  P0000(254, 3);"]);

        for change in 0..5 {
            let mut bad = bodies.clone();
            match change {
                0 => bad[1].instructions[4].raw[1] = 1,
                1 => bad[1].instructions[5].reloc = true,
                2 => bad[1].instructions[6].raw[0] = 0x57,
                3 => bad[0].instructions = crate::s6::disassemble_rs(
                    b"\x8a\x46\x04", 4, &Default::default(),
                ),
                _ => { bad[1].instructions.remove(0); }
            }
            let mut weak = base.clone();
            recover(&bad, &mut weak, &HashSet::new(), None);
            assert!(weak.nested_owners.is_empty());
        }
    }

    #[test]
    fn unused_link_requires_consistent_widened_byte_calls() {
        let mut bodies = [body(0, &[]), body(64, &[])];
        bodies[0].return_bytes = 4;
        bodies[0].instructions = crate::s6::disassemble_rs(
            b"\x8a\x46\x06\x88\x46\xff\x8a\x46\xff", 4, &Default::default(),
        );
        bodies[1].sub_sp = 4;
        bodies[1].instructions = crate::s6::disassemble_rs(
            b"\x6a\x0b\x55\xe8\xb6\xff\x30\xe4\x89\x46\xfe\
              \x6a\x0c\x55\xe8\xab\xff\x30\xe4\x89\x46\xfc", 68, &Default::default(),
        );
        bodies[1].body_end = 90;
        let mut base = context(&bodies);
        base.body_start = 68;
        base.body_end = 90;
        base.results.insert(0, "Boolean".into());
        let arg = ParamSlotMirror { offset: 6, typename: "Byte".into(), ..base.params[&0][0].clone() };
        base.params.get_mut(&0).unwrap().insert(0, arg);
        base.frame_locals.insert(2, ("First".into(), "word".into()));
        base.frame_locals.insert(4, ("Second".into(), "word".into()));
        let mut ctx = base.clone();
        recover(&bodies, &mut ctx, &HashSet::new(), None);
        assert_eq!(ctx.results[&0], "Byte");
        assert_eq!(ctx.nested_owners[&0], 64);
        let mut e = Engine::new(bodies[1].instructions.clone(), ctx, false);
        assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(5));
        assert_eq!(e.attempt_param_call(5), RowVerdict::Commit(10));
        assert_eq!(e.found.flats[&68].1, ["  First := P0000(11);"]);
        assert_eq!(e.found.flats[&79].1, ["  Second := P0000(12);"]);

        for change in 0..4 {
            let mut bad = bodies.clone();
            let code = &mut bad[1].instructions;
            match change {
                0 => code[5].raw[1] = 11,
                1 => code[8].raw[1] = 0xc0,
                2 => code[9].raw[2] = 0xfe,
                _ => {
                    let mut jump = MInsn::from_text(90, vec![0xeb, 0xfb], "jmp", "87", None);
                    jump.branch_target = Some(87);
                    code.push(jump);
                }
            }
            let mut weak = base.clone();
            recover(&bad, &mut weak, &HashSet::new(), None);
            assert!(weak.nested_owners.is_empty());
            assert_eq!(weak.results[&0], "Boolean");
        }
    }

    #[test]
    fn nested_byte_result_requires_a_matching_constant_and_caller_store() {
        let mut bodies = [body(0, &[]), body(64, &[]), body(128, &[(0, 64)]),
            body(192, &[(0, 0), (0, 128)])];
        bodies[1].instructions = crate::s6::disassemble_rs(
            b"\xc6\x46\xff\x13\x88\x46\xff\x8a\x46\xff", 68, &Default::default(),
        );
        let caller = &mut bodies[2].instructions;
        caller.push(MInsn::from_text(caller.last().unwrap().end(), vec![0x88, 0x46, 0xfe],
            "mov", "byte ptr [bp - 2], al", None));
        let mut base = context(&bodies);
        base.results.insert(64, "Boolean".into());
        let mut ctx = base.clone();
        recover(&bodies, &mut ctx, &HashSet::new(), None);
        assert_eq!(ctx.results[&64], "Byte");
        ctx.body_start = 68;
        ctx.body_end = 75;
        ctx.funct = Some(ctx.results[&64].clone());
        ctx.slots = ctx.params[&64].clone();
        let mut engine = Engine::new(bodies[1].instructions.clone(), ctx, false);
        assert_eq!(engine.attempt_bundle_rows(0, false), crate::s1b::RowVerdict::Commit(1));
        assert_eq!(engine.found.flats[&68].1, ["  P0040 := 19;"]);
        bodies[1].instructions[0].raw[3] = 1;
        recover(&bodies, &mut base, &HashSet::new(), None);
        assert_eq!(base.results[&64], "Boolean");
    }

    #[test]
    fn wide_result_store_requires_two_direct_frame_calls() {
        let mut bodies = [body(0, &[]), body(64, &[]), body(128, &[]),
            body(192, &[(0, 0), (0, 64), (0, 128)])];
        bodies[2].instructions.clear();
        let caller = &mut bodies[3].instructions;
        caller.push(MInsn::from_text(caller.last().unwrap().end(), vec![0x88, 0x86, 0xf2, 0xfe],
            "mov", "byte ptr [bp - 0x10e], al", None));
        let mut ctx = context(&bodies);
        ctx.results.insert(128, "Byte".into());
        let mut weak = ctx.clone();
        recover(&bodies[1..], &mut weak, &HashSet::new(), None);
        assert!(weak.nested_owners.is_empty());
        recover(&bodies, &mut ctx, &HashSet::new(), None);
        assert_eq!(ctx.nested_owners.get(&128), Some(&192));
        bodies[3].instructions[3].branch_target = Some(64);
        recover(&bodies[1..], &mut weak, &HashSet::new(), None);
        assert_eq!(weak.nested_owners.get(&128), Some(&192));
    }

    #[test]
    fn descendant_can_forward_an_otherwise_unused_link() {
        let mut bodies = [body(0, &[]), body(64, &[(2, 0)]), body(128, &[(0, 64)]),
            body(192, &[(0, 128), (0, 128)])];
        bodies[2].instructions.drain(..2);
        let mut ctx = context(&bodies);
        recover(&bodies, &mut ctx, &HashSet::new(), None);
        assert_eq!(ctx.nested_owners, HashMap::from([(64, 128), (128, 192), (0, 192)]));
        bodies[1] = body(64, &[(3, 0)]);
        let mut invalid = context(&bodies);
        recover(&bodies, &mut invalid, &HashSet::new(), None);
        assert!(!invalid.nested_owners.contains_key(&0));
    }

    #[test]
    fn adjacent_function_with_children_still_needs_an_earlier_witness() {
        let mut bodies = [body(0, &[]), body(64, &[]), body(128, &[(0, 64)]),
            body(192, &[(0, 0), (0, 128)])];
        bodies[2].instructions.drain(..2);
        let caller = &mut bodies[3].instructions;
        caller.push(MInsn::from_text(caller.last().unwrap().end(), vec![0x3c, 13], "cmp", "al, 13", None));
        let mut ctx = context(&bodies);
        ctx.results.insert(128, "Byte".into());
        let mut detached = ctx.clone();
        recover(&bodies, &mut ctx, &HashSet::new(), None);
        assert_eq!(ctx.nested_owners, HashMap::from([(64, 128), (128, 192), (0, 192)]));
        recover(&bodies[1..], &mut detached, &HashSet::new(), None);
        assert_eq!(detached.nested_owners, HashMap::from([(64, 128)]));
    }

    #[test]
    fn independent_frame_users_prove_a_forwarded_unused_link() {
        let mut bodies = [
            body(0, &[]), body(64, &[(1, 0)]), body(128, &[(1, 0)]),
            body(192, &[(0, 64), (0, 128)]),
        ];
        bodies[0].instructions.clear();
        let mut ctx = context(&bodies);
        recover(&bodies, &mut ctx, &HashSet::new(), None);
        assert_eq!(ctx.nested_owners.get(&0), Some(&192));
        assert!(ctx.params[&0][0].is_link);
        // A single sibling's repeated calls cannot replace a second witness.
        bodies[1] = body(64, &[(1, 0), (1, 0)]);
        bodies[2] = body(128, &[]);
        let mut repeated = context(&bodies);
        recover(&bodies, &mut repeated, &HashSet::new(), None);
        assert!(!repeated.nested_owners.contains_key(&0));
    }

    #[test]
    fn a_single_forwarder_needs_independent_callers_and_complete_pushes() {
        let mut bodies = [
            body(0, &[]), body(64, &[]), body(128, &[(1, 64)]),
            body(192, &[(1, 64)]), body(256, &[(0, 128), (0, 192)]),
        ];
        bodies[0].return_bytes = 4;
        bodies[0].instructions.clear();
        bodies[1].instructions = crate::s6::disassemble_rs(
            &[0x50, 0x8b, 0x7e, 4, 0x57, 0xe8, 0xb4, 0xff], 68, &Default::default(),
        );
        let mut base = context(&bodies);
        let visible = ParamSlotMirror { offset: 6, ..base.params[&0][0].clone() };
        base.params.get_mut(&0).unwrap().insert(0, visible);
        let mut ctx = base.clone();
        recover(&bodies, &mut ctx, &HashSet::new(), None);
        assert_eq!(ctx.nested_owners.get(&0), Some(&256));
        bodies[1].instructions.remove(0);
        recover(&bodies, &mut base, &HashSet::new(), None);
        assert!(!base.nested_owners.contains_key(&0));
    }

    #[test]
    fn literal_forwarder_needs_a_proved_sibling_and_complete_calls() {
        let mut bodies = [
            body(0, &[]), body(64, &[]), body(128, &[]),
            body(192, &[]), body(256, &[]), body(384, &[]),
        ];
        let mut base = context(&bodies);
        base.run_ranges = vec![(0, 0); bodies.len()];
        base.run_ranges[5] = (320, 384);
        let slot = base.params[&0][0].clone();
        for i in [0, 2, 3] {
            bodies[i].instructions.clear();
            bodies[i].return_bytes = 4;
            base.params.get_mut(&bodies[i].start).unwrap().insert(0, ParamSlotMirror {
                offset: 6, ..slot.clone()
            });
        }
        bodies[1].return_bytes = 8;
        base.params.insert(64, vec![
            ParamSlotMirror { offset: 10, ..slot.clone() },
            ParamSlotMirror { offset: 6, size: 4, typename: "string".into(), ..slot.clone() },
            slot,
        ]);
        let decode = |start, bytes: &[u8]| crate::s6::disassemble_rs(bytes, start, &Default::default());
        bodies[1].instructions = decode(68, &[0x50, 0x8b, 0x7e, 4, 0x57, 0xe8, 0xb4, 0xff]);
        bodies[3].instructions = decode(196, &[0x50, 0x55, 0xe8, 0xb7, 0xff]);
        let mut code = Vec::new();
        for (target, args) in [
            (256i16, &[][..]), (64, &[0x6a, 1, 0xbf, 0x40, 1, 0x0e, 0x57][..]),
            (64, &[0x6a, 2, 0xbf, 0x44, 1, 0x0e, 0x57][..]), (192, &[0x50][..]),
        ] {
            code.extend_from_slice(args);
            code.extend([0x55, 0xe8]);
            code.extend((target - 388 - code.len() as i16 - 2).to_le_bytes());
        }
        bodies[5].instructions = decode(388, &code);
        let mut ctx = base.clone();
        recover(&bodies, &mut ctx, &HashSet::new(), None);
        assert_eq!(ctx.nested_owners, HashMap::from([(0, 384), (64, 384), (128, 192), (192, 384), (256, 384)]));
        for change in 0..4 {
            let mut bad = bodies.clone();
            match change {
                0 => bad[4].instructions.clear(),
                1 => bad[5].instructions[3].raw[1] = 0,
                2 => { bad[3].instructions.remove(0); }
                _ => { bad[5].instructions.remove(14); }
            }
            let mut ctx = base.clone();
            recover(&bad, &mut ctx, &HashSet::new(), None);
            assert!(!ctx.nested_owners.contains_key(&64));
            assert!(!ctx.params[&0][1].is_link);
        }
    }

    #[test]
    fn only_nested_forwards_move_into_the_owner() {
        let proc = crate::unit_text::ProcedureText {
            start: 64, name: "Sibling".into(), header: "(A0: Integer)".into(), result: None,
            locals: Vec::new(), statements: Vec::new(), labels: Default::default(),
            stack_check: false, recorded_line: None,
        };
        let mut lines = vec!["procedure Top; forward;".into(), "procedure Sibling(A0: Integer); forward;".into()];
        let groups = scope_forwards(&mut lines, &[proc], &HashSet::from([0, 64]), &HashMap::from([(64, 128)]));
        assert_eq!(groups[&128], ["procedure Sibling(A0: Integer); forward;"]);
        assert_eq!(lines, ["procedure Top; forward;"]);
    }

    #[test]
    fn forwarded_and_recursive_siblings_need_an_owner_and_frame_access() {
        let mut bodies = [
            body(0, &[(1, 64)]), body(64, &[(1, 0), (1, 64)]),
            body(128, &[(1, 64)]), body(192, &[(0, 128)]),
        ];
        // A wrapper forwards DI directly without reading any outer data.
        bodies[2].instructions.drain(..2);
        let mut ctx = context(&bodies);
        recover(&bodies, &mut ctx, &HashSet::new(), None);
        assert_eq!(ctx.nested_owners, HashMap::from([(0, 192), (64, 192), (128, 192)]));
        let mut missing = context(&bodies);
        recover(&bodies, &mut missing, &HashSet::from([0]), None);
        assert!(missing.nested_owners.is_empty());
        bodies[3].instructions.truncate(2);
        let mut cycle = context(&bodies);
        recover(&bodies, &mut cycle, &HashSet::new(), None);
        assert!(cycle.nested_owners.is_empty());
    }

    #[test]
    fn unused_link_requires_repeated_bp_and_earlier_proved_sibling() {
        let mut bodies = [body(0, &[]), body(64, &[]), body(128, &[(0, 64), (0, 64), (0, 0)])];
        bodies[1].instructions.clear();
        bodies[0].instructions.insert(1, MInsn::from_text(7, vec![0x03, 0xf8], "add", "di, ax", None));
        bodies[0].instructions[2].addr += 2;
        let mut ctx = context(&bodies);
        recover(&bodies, &mut ctx, &HashSet::new(), None);
        assert_eq!(ctx.nested_owners.len(), 2);
        let mut isolated = context(&bodies);
        recover(&bodies[1..], &mut isolated, &HashSet::new(), None);
        assert!(isolated.nested_owners.is_empty());
        bodies[1].instructions.push(MInsn::from_text(68, vec![0x8b, 0x46, 4], "mov", "ax, word ptr [bp + 4]", None));
        let mut ordinary = context(&bodies);
        recover(&bodies, &mut ordinary, &HashSet::new(), None);
        assert!(ordinary.nested_owners.is_empty());
    }

    #[test]
    fn byte_guard_requires_a_link_only_child_function() {
        let code = b"\x55\xe8\xb8\xff\x08\xc0\x75\x03\xa2\x34\x12";
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 64], body_start: 68, body_end: 79,
            ..Default::default()
        };
        ctx.nested_owners.insert(0, 64);
        ctx.results.insert(0, "Byte".into());
        ctx.params.insert(0, vec![ParamSlotMirror {
            offset: 4, size: 2, typename: "Word".into(), capacity: None,
            is_var: false, is_link: true, is_result: false,
        }]);
        for case in 0..4 {
            let mut e = Engine::new(crate::s6::disassemble_rs(code, 68, &Default::default()), ctx.clone(), true);
            match case {
                0 => { e.ctx.nested_owners.insert(0, 32); }
                1 => { e.ctx.results.insert(0, "Word".into()); }
                2 => e.ctx.params.get_mut(&0).unwrap()[0].is_link = false,
                _ => {
                    assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(4));
                    assert_eq!(e.found.conds[&68], (79, "  if P0000 = 0 then".into(), 76));
                    continue;
                }
            }
            assert_eq!(e.child_byte_guard(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn global_byte_guards_child_call_and_short_exit() {
        let mut ctx = context(&[body(0, &[]), body(64, &[])]);
        ctx.body_start = 68;
        ctx.body_end = 85;
        ctx.variables.insert(32, ("Count".into(), "byte".into()));
        ctx.nested_owners.insert(0, 64);
        ctx.params.get_mut(&0).unwrap()[0].is_link = true;
        let mut bytes = [
            0x80, 0x3e, 32, 0, 3, 0x75, 6, // cmp Count,3; jne next
            0x55, 0xe8, 0xb1, 0xff, 0xeb, 4, // child; Exit
            0x55, 0xe8, 0xab, 0xff,
        ];
        let scan = |bytes: &[u8]| Engine::new(
            crate::s6::disassemble_rs(bytes, ctx.body_start, &Default::default()), ctx.clone(), false,
        );
        let mut e = scan(&bytes);
        assert_eq!(e.attempt_num_if(0), RowVerdict::Commit(2));
        assert_eq!(e.found.conds[&68].1, "  if Count = 3 then");
        assert_eq!(e.consumed.len(), 2);
        let mut wrong_owner = scan(&bytes);
        wrong_owner.ctx.nested_owners.insert(0, 128);
        assert_eq!(wrong_owner.attempt_num_if(0), RowVerdict::Next);
        bytes[12] = 1; // Jump into a following statement.
        assert_eq!(scan(&bytes).attempt_num_if(0), RowVerdict::Next);
    }

    #[test]
    fn boolean_parameter_guards_child_call_and_exit() {
        let mut ctx = context(&[body(0, &[]), body(64, &[])]);
        ctx.body_start = 68;
        ctx.nested_owners.insert(0, 64);
        let link = &mut ctx.params.get_mut(&0).unwrap()[0];
        link.is_link = true;
        ctx.slots = vec![ParamSlotMirror {
            offset: 6, typename: "Boolean".into(), is_link: false, ..link.clone()
        }, link.clone()];
        // Call offset 0, then jump to the epilogue beyond a long fallthrough.
        let mut bytes = vec![0x80, 0x7e, 6, 0, 0x75, 7, 0x55, 0xe8, 0xb2, 0xff, 0xe9, 160, 0];
        bytes.extend([0x90; 160]);
        ctx.body_end = ctx.body_start + bytes.len() as i64;
        let scan = || Engine::new(
            crate::s6::disassemble_rs(&bytes, ctx.body_start, &Default::default()), ctx.clone(), false,
        );
        let mut e = scan();
        assert_eq!(e.attempt_param_cond(0), RowVerdict::Commit(2));
        assert_eq!(e.found.conds[&68].1, "  if not A0 then");
        assert_eq!(e.consumed.len(), 2);
        let mut bad = scan();
        bad.ctx.nested_owners.insert(0, 128);
        assert_eq!(bad.attempt_param_cond(0), RowVerdict::Next);
        let mut bad = scan();
        bad.insns[4].branch_target = Some(ctx.body_end - 1);
        assert_eq!(bad.attempt_param_cond(0), RowVerdict::Next);
    }

    #[test]
    fn boolean_parameter_selects_repeated_nested_calls() {
        let mut ctx = context(&[body(0, &[]), body(64, &[])]);
        ctx.body_start = 68;
        ctx.nested_owners = [(0, 192), (64, 128), (128, 192)].into();
        let link = &mut ctx.params.get_mut(&0).unwrap()[0];
        link.is_link = true;
        ctx.slots = vec![ParamSlotMirror {
            offset: 6, typename: "Boolean".into(), is_link: false, ..link.clone()
        }, link.clone()];
        let mut bytes = vec![0x80, 0x7e, 6, 0, 0x74, 24];
        for arm in 0..2 {
            if arm == 1 { bytes.extend([0xeb, 22]); }
            for _ in 0..2 {
                bytes.extend([0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 0x57, 0xe8]);
                let return_addr = ctx.body_start + bytes.len() as i64 + 2;
                bytes.extend((-return_addr as i16).to_le_bytes()); // call the procedure at 0
            }
        }
        ctx.body_end = ctx.body_start + bytes.len() as i64;
        let scan = |bytes: &[u8]| Engine::new(
            crate::s6::disassemble_rs(bytes, ctx.body_start, &Default::default()), ctx.clone(), false,
        );
        let mut e = scan(&bytes);
        assert_eq!(e.attempt_param_cond(0), RowVerdict::Commit(2));
        assert_eq!(e.found.conds[&68].1, "  if A0 then");
        assert_eq!(e.found.elses[&68], (98, 120, 96));
        assert_eq!(e.consumed.len(), 3);

        let mut wrong_owner = scan(&bytes);
        wrong_owner.ctx.nested_owners.insert(0, 128);
        assert_eq!(wrong_owner.attempt_param_cond(0), RowVerdict::Next);
        bytes[12] = 6; // First call follows an unrelated field.
        assert_eq!(scan(&bytes).attempt_param_cond(0), RowVerdict::Next);
    }

    #[test]
    fn nested_unit_calls_require_matching_ancestor_and_link_only_signature() {
        let mut bodies = [
            body(0, &[]), body(64, &[(3, 0)]), body(128, &[(0, 64)]),
            body(192, &[(0, 128), (1, 0)]), body(256, &[(0, 192), (0, 0)]),
        ];
        let base = context(&bodies);
        let slot = &base.params[&0][0];
        let mut ctx = base.clone();
        recover(&bodies, &mut ctx, &HashSet::new(), None);
        assert_eq!(ctx.nested_owners[&0], 256);
        for (index, pos) in [(1, 2), (3, 4), (4, 4)] {
            ctx.body_start = bodies[index].body_start;
            let mut engine = Engine::new(bodies[index].instructions.clone(), ctx.clone(), false);
            assert!(matches!(engine.attempt_near_call(pos), RowVerdict::Commit(_)));
            assert_eq!(engine.found.flats[&engine.insns[pos as usize].addr].1, ["  P0000;"]);
            engine.ctx.results.insert(0, "Word".into());
            assert!(engine.unit_link_call(pos).is_none());
            engine.ctx.results.clear();
            engine.ctx.params.get_mut(&0).unwrap().push(ParamSlotMirror { offset: 6, ..slot.clone() });
            assert!(engine.unit_link_call(pos).is_none());
        }
        // A single caller walking a different slot invalidates the declaration.
        bodies[1].instructions[3].raw[3] = 6;
        let mut bad = base;
        recover(&bodies, &mut bad, &HashSet::new(), None);
        assert!(!bad.nested_owners.contains_key(&0));
    }
}

impl Engine {
    // PUSH BP is the only argument. TPC tests the child's Byte in AL.
    pub(crate) fn child_byte_guard(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?.get(..4)?;
        let jump = &code[3];
        if code[0].raw != [0x55] || code[2].raw != [0x08, 0xc0]
            || !matches!(jump.raw.as_slice(), [0x75, 1..=127])
            || pos > 0 && !self.consumed.contains(&(pos - 1))
                && self.insns[pos as usize - 1].id == crate::x86_ids::X86_INS_PUSH
        {
            return None;
        }
        let (depth, at) = path(code)?;
        let (target, args) = self.linked_routine(code, depth, at)?;
        if !args.is_empty() || self.ctx.results.get(&target)? != "Byte" { return None; }
        self.far_span(pos, pos + 4)?;
        let cond = format!("{} = 0", crate::s1b_help::own_name(&self.ctx, target));
        let got = ("reg".into(), 0, 1, false, 0, jump.mnemonic.clone(),
            jump.branch_target?, jump.end() - code[0].addr);
        self.commit_cond_scoped(Some(got), pos, Some(&cond), false, false)
    }

    // A straight-line arm can repeat a call with different arguments.
    // Each call must supply its own complete static link.
    pub(crate) fn repeated_nested_calls(&self, arm: &[MInsn]) -> Option<(i64, usize)> {
        if !self.ctx.g_plus || self.ctx.nested_owners.is_empty() {
            return None;
        }
        let target = arm.last()?.branch_target?;
        if self.ctx.results.contains_key(&target) { return None; }
        let mut count = 0;
        for part in arm.split_inclusive(|i| i.branch_target.is_some() || i.far_call.is_some()) {
            let start = part.iter().rposition(|i| matches!(i.raw.as_slice(), [0x55] | [0x8b, 0x7e, 4]))?;
            let link = &part[start..];
            let (depth, at) = path(link)?;
            if at != depth + 1 || at + 1 != link.len()
                || self.linked_routine(link, depth, at)?.0 != target
            {
                return None;
            }
            count += 1;
        }
        (count >= 2).then_some((target, count))
    }

    pub(crate) fn unit_link_call(&self, pos: i64) -> Option<(i64, i64)> {
        if !self.ctx.g_plus || self.ctx.nested_owners.is_empty() {
            return None;
        }
        let code = self.insns.get(pos as usize..)?;
        let (depth, at) = if code.first()?.raw == [0x57] {
            (self.committed_link_depth(pos)?, 1)
        } else {
            let (depth, at) = path(code)?;
            // Argument loads, updates and tests are provenance only.
            if at != depth + 1 {
                return None;
            }
            (depth, at)
        };
        let target = self.link_only_target(code, depth, at)?;
        Some((target, code[at].end() - code[0].addr))
    }

    fn link_only_target(&self, code: &[MInsn], depth: usize, at: usize) -> Option<i64> {
        let (target, args) = self.linked_routine(code, depth, at)?;
        (args.is_empty() && !self.ctx.results.contains_key(&target)).then_some(target)
    }

    fn linked_routine(&self, code: &[MInsn], depth: usize, at: usize)
        -> Option<(i64, &[crate::model::ParamSlotMirror])>
    {
        let target = code[at].branch_target?;
        let (link, args) = self.ctx.params.get(&target)?.split_last()?;
        if !link.is_link || link.offset != 4 || link.size != 2 || link.is_result || link.is_var
            || self.ctx.constructors.contains(&target)
            || ancestor(&self.ctx.nested_owners, self.own_start()?, depth)? != *self.ctx.nested_owners.get(&target)?
            || code[1..=at].iter().any(|insn| self.label_addrs.contains(&insn.addr))
        {
            return None;
        }
        Some((target, args))
    }
}
