//! Static links in G+ unit procedures. A near nested procedure receives
//! the owner's BP at +4, after all visible arguments.

use super::{mark_link, reads_link, Engine, LinkedProcedureBody, MInsn};
use crate::s1b::SpanCtx;
use std::collections::{HashMap, HashSet};

/// Return (frames traversed, call index). A step through a near frame
/// must use SS and the same link slot, never a general pointer field.
fn path(code: &[MInsn]) -> Option<(usize, usize)> {
    let (depth, at) = match code.first()?.raw.as_slice() {
        [0x55] => (0, 1),
        [0x8b, 0x7e, 4] => {
            let mut depth = 1;
            while code.get(depth)?.raw == [0x36, 0x8b, 0x7d, 4] {
                depth += 1;
            }
            if code[depth].raw != [0x57] {
                return None;
            }
            (depth, depth + 1)
        }
        _ => return None,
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

fn usage(child: &LinkedProcedureBody) -> Option<Usage> {
    let code = &child.instructions;
    if !reads_link(child) {
        return code.iter().all(|i| crate::param_recovery::parameter_operands(i).iter()
            .all(|&(offset, width)| offset >= 6 || offset + width <= 4)).then_some(Usage::Unused);
    }
    let mut usage = None;
    for (at, load) in code.iter().enumerate() {
        if load.raw != [0x8b, 0x7e, 4] {
            continue;
        }
        let tail = &code[at + 1..];
        let access = tail.iter().find(|i| i.reloc || !matches!(i.raw.as_slice(), [0x03, 0xf8 | 0xfa]));
        if access.is_some_and(|i| !i.reloc && i.raw.first() == Some(&0x36) && i.op_str.contains("ss:[di")) {
            return Some(Usage::Access);
        }
        if path(&code[at..]).is_some_and(|(depth, _)| depth == 1) {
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
/// reachability from BP, and prove forwarding-only leaves by following
/// their link into a sibling which accesses the frame.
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
            if used.contains(&child.start) {
                used.extend(child.siblings.iter().copied());
            }
        }
        if before == (anchored.len(), used.len()) {
            break;
        }
    }
    anchored.len() == group.len() && group.iter().all(|child| {
        child.siblings.iter().all(|s| anchored.contains(s))
            && (child.usage == Usage::Unused || used.contains(&child.start))
    }) && group.last().is_some_and(|first| first.usage != Usage::Unused)
}

/// TPC emits children immediately before their parent. Accept the longest
/// closed suffix, committing mutually recursive siblings together.
pub(crate) fn recover(
    bodies: &[LinkedProcedureBody], ctx: &mut SpanCtx, excluded: &HashSet<i64>, init: Option<i64>,
) {
    let mut incoming = HashMap::<i64, Vec<(i64, Option<usize>)>>::new();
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
                    incoming.entry(target).or_default().push((body.start, paths.remove(&at)));
                }
            }
        }
    }
    for (index, owner) in bodies.iter().enumerate() {
        if owner.special.is_some() || owner.body_start == owner.start || Some(owner.start) == init {
            continue;
        }
        let mut group = Vec::new();
        let mut accepted = 0;
        for child in bodies[..index].iter().rev() {
            let start = child.start;
            if ctx.nested_owners.contains_key(&start) {
                continue; // A previously accepted sibling's subtree.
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
            let Some(usage) = usage(child) else { break };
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
            // A dead word alone cannot prove a link. Require repeated
            // direct BP calls and a proved earlier sibling enclosing it.
            if usage == Usage::Unused && (calls.len() < 2 || !candidate.siblings.is_empty()) {
                break;
            }
            group.push(candidate);
            if closed(&group) {
                accepted = group.len();
            }
        }
        for child in &group[..accepted] {
            mark_link(ctx.params.get_mut(&child.start).unwrap());
            ctx.nested_owners.insert(child.start, owner.start);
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
    pub(crate) fn unit_link_call(&self, pos: i64) -> Option<(i64, i64)> {
        if !self.ctx.g_plus || self.ctx.nested_owners.is_empty() {
            return None;
        }
        let code = self.insns.get(pos as usize..)?;
        let (depth, at) = path(code)?;
        let target = code[at].branch_target?;
        let [link] = self.ctx.params.get(&target)?.as_slice() else { return None };
        if !link.is_link || self.ctx.results.contains_key(&target)
            || ancestor(&self.ctx.nested_owners, self.own_start()?, depth)? != *self.ctx.nested_owners.get(&target)?
            || code[1..=at].iter().any(|insn| self.label_addrs.contains(&insn.addr))
        {
            return None;
        }
        Some((target, code[at].end() - code[0].addr))
    }
}
