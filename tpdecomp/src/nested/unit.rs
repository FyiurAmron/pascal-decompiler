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

/// TPC lays out children immediately before their parent, in declaration
/// order. Work from the last child backwards: every incoming call must
/// already have a path to the parent. This excludes forward references,
/// ambiguous pushes, and calls from outside the recovered lexical scope.
pub(crate) fn recover(
    bodies: &[LinkedProcedureBody], ctx: &mut SpanCtx, excluded: &HashSet<i64>, init: Option<i64>,
) {
    let mut incoming = HashMap::<i64, Vec<(i64, Option<usize>)>>::new();
    for body in bodies {
        let code = &body.instructions;
        let mut paths = HashMap::new();
        for (at, insn) in code.iter().enumerate() {
            if let Some((depth, call)) = path(&code[at..]) {
                paths.insert(at + call, depth);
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
        for child in bodies[..index].iter().rev() {
            let start = child.start;
            if ctx.nested_owners.contains_key(&start) {
                continue; // A previously accepted sibling's subtree.
            }
            let Some(calls) = incoming.get(&start) else { break };
            if child.far || child.special.is_some() || child.return_bytes < 2
                || child.stack_check != owner.stack_check || excluded.contains(&start)
                || !calls.iter().all(|&(caller, depth)| {
                    depth.and_then(|n| ancestor(&ctx.nested_owners, caller, n)) == Some(owner.start)
                })
                || !reads_link(child)
                || !child.instructions.windows(2).any(|pair| {
                    pair[0].raw == [0x8b, 0x7e, 4] && !pair[1].reloc
                        && pair[1].raw.first() == Some(&0x36) && pair[1].op_str.contains("ss:[di")
                })
            {
                break;
            }
            let Some(slots) = ctx.params.get_mut(&start) else { break };
            if slots.iter().filter(|s| !s.is_result).map(|s| s.size).sum::<i64>() != child.return_bytes
                || !mark_link(slots)
            {
                break;
            }
            ctx.nested_owners.insert(start, owner.start);
        }
    }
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

    #[test]
    fn nested_unit_calls_require_matching_ancestor_and_link_only_signature() {
        let mut bodies = [
            body(0, &[]), body(64, &[(3, 0)]), body(128, &[(0, 64)]),
            body(192, &[(0, 128), (1, 0)]), body(256, &[(0, 192), (0, 0)]),
        ];
        let slot = ParamSlotMirror {
            offset: 4, size: 2, is_var: false, typename: "Word".into(),
            capacity: None, is_link: false, is_result: false,
        };
        let base = SpanCtx {
            g_plus: true, spans: bodies.iter().map(|b| b.start).collect(),
            params: bodies.iter().map(|b| (b.start, vec![slot.clone()])).collect(),
            ..Default::default()
        };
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
