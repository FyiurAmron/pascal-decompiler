//! Control-flow coverage of relocation-delimited linked unit code.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use crate::exe::analyse_linked_unit;
use crate::mz::Mz;
use crate::s6::{disassemble_rs, MInsn};
use crate::span::has_pfx;
use crate::x86_ids::*;

pub type Edge = (i64, String, Option<i64>);

pub struct UnitReachability {
    pub paragraph: i64,
    pub size: i64,
    pub roots: Vec<i64>,
    pub instructions: Vec<MInsn>,
    pub code_offsets: HashSet<i64>,
    pub ambiguous_offsets: HashSet<i64>,
    pub unknown_offsets: HashSet<i64>,
    pub unresolved: Vec<Edge>,
}

pub struct Routine {
    pub entry: i64,
    pub code_offsets: HashSet<i64>,
    pub calls: Vec<(i64, i64)>,
    pub exits: Vec<Edge>,
    pub unresolved: Vec<Edge>,
}

pub struct RoutineAnalysis {
    pub routines: Vec<Routine>,
    pub shared_offsets: HashSet<i64>,
    pub unowned_code_offsets: HashSet<i64>,
}

fn is_jump(insn: &MInsn) -> bool {
    insn.id == X86_INS_JMP && !has_pfx(&insn.raw, b"\xf2")
}

fn is_call(insn: &MInsn) -> bool {
    insn.id == X86_INS_CALL && !has_pfx(&insn.raw, b"\xf2")
}

fn ends_flow(insn: &MInsn) -> bool {
    (insn.id == X86_INS_RET && !has_pfx(&insn.raw, b"\xf2\xf3"))
        || (insn.id == X86_INS_RETF && !has_pfx(&insn.raw, b"\xf2"))
        || matches!(insn.id, X86_INS_IRET | X86_INS_HLT)
}

fn ordered_edges(edges: BTreeSet<Edge>) -> Vec<Edge> {
    let mut edges: Vec<_> = edges.into_iter().collect();
    edges.sort_by(|a, b| {
        a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.unwrap_or(-1).cmp(&b.2.unwrap_or(-1)))
    });
    edges
}

/// Follow reachable instructions from frame starts, the unit init, and relocated far calls.
pub fn unit_reachability(image: &Mz, paragraph: i64) -> Option<UnitReachability> {
    let unit = analyse_linked_unit(image, paragraph)?;
    trace_unit(image, paragraph, unit.code.size,
        unit.code.spans.into_iter().map(|(start, _)| start).chain(unit.init))
}

pub(crate) fn trace_unit(
    image: &Mz, paragraph: i64, size: i64, starts: impl IntoIterator<Item = i64>,
) -> Option<UnitReachability> {
    let base = usize::try_from(paragraph.checked_mul(16)?).ok()?;
    let end = base.checked_add(usize::try_from(size).ok()?)?;
    let segment = image.image.get(base..end.min(image.image.len())).unwrap_or_default();
    let relocs = image.relocs.iter().filter_map(|&(holder, offset)| {
        (holder == paragraph).then_some(offset)
    }).collect();
    let in_range = |address| (0..size).contains(&address);
    let far_entries = image.relocs.iter().filter_map(|&(holder, offset)| {
        let site = usize::try_from(holder.checked_mul(16)?.checked_add(offset)?).ok()?;
        let call = image.image.get(site.checked_sub(3)?..site.checked_add(2)?)?;
        let [0x9a, offset_lo, offset_hi, seg_lo, seg_hi] = *call else { return None };
        (i64::from(u16::from_le_bytes([seg_lo, seg_hi])) == paragraph)
            .then_some(i64::from(u16::from_le_bytes([offset_lo, offset_hi])))
    });
    let mut roots = BTreeSet::new();
    let mut unresolved = BTreeSet::new();
    for target in starts.into_iter().chain(far_entries) {
        if in_range(target) {
            roots.insert(target);
        } else {
            unresolved.insert((target, "entry outside unit".into(), Some(target)));
        }
    }
    let mut pending: VecDeque<_> = roots.iter().copied().collect();
    let mut scheduled: HashSet<_> = roots.iter().copied().collect();
    let mut decoded = BTreeMap::new();
    let mut owners = HashMap::<i64, usize>::new();
    while let Some(mut cursor) = pending.pop_front() {
        while in_range(cursor) && !decoded.contains_key(&cursor) {
            let bytes = segment.get(cursor as usize..).unwrap_or_default();
            let first = disassemble_rs(&bytes[..bytes.len().min(15)], cursor, &relocs)
                .into_iter().next();
            let Some(insn) = first.filter(|insn| insn.addr == cursor && insn.id != 0) else {
                unresolved.insert((cursor, "undecodable byte".into(), None));
                break;
            };
            let mut schedule = |target, reason: &str| {
                if in_range(target) {
                    if scheduled.insert(target) {
                        pending.push_back(target);
                    }
                } else {
                    unresolved.insert((cursor, reason.into(), Some(target)));
                }
            };
            let mut stop = false;
            if let Some((target_segment, target)) = insn.far_call {
                stop = insn.raw.first() == Some(&0xea);
                if target_segment == paragraph {
                    schedule(target, "far target outside unit");
                } else if stop {
                    unresolved.insert((cursor, "external far jump".into(), None));
                }
            } else if let Some(target) = insn.branch_target {
                stop = is_jump(&insn);
                let reason = if stop { "jump target outside unit" }
                    else if is_call(&insn) { "call target outside unit" }
                    else { "branch target outside unit" };
                schedule(target, reason);
            } else if is_jump(&insn) || insn.id == X86_INS_LJMP {
                unresolved.insert((cursor, "indirect jump".into(), None));
                stop = true;
            } else if is_call(&insn) || insn.id == X86_INS_LCALL {
                unresolved.insert((cursor, "indirect call".into(), None));
            }
            stop |= ends_flow(&insn);
            let end = insn.end();
            for offset in cursor..end {
                *owners.entry(offset).or_default() += 1;
            }
            decoded.insert(cursor, insn);
            if stop { break; }
            cursor = end;
        }
    }
    let unknown_offsets = (0..size).filter(|offset| !owners.contains_key(offset)).collect();
    let mut code_offsets = HashSet::new();
    let mut ambiguous_offsets = HashSet::new();
    for (offset, count) in owners {
        if count == 1 {
            code_offsets.insert(offset);
        } else {
            ambiguous_offsets.insert(offset);
        }
    }
    Some(UnitReachability {
        paragraph, size, roots: roots.into_iter().collect(), instructions: decoded.into_values().collect(),
        code_offsets, ambiguous_offsets, unknown_offsets, unresolved: unresolved.into_iter().collect(),
    })
}

/// Partition a trace by routine entry, retaining overlapping ownership of shared tails.
pub fn unit_routines(trace: &UnitReachability) -> RoutineAnalysis {
    routine_coverage(trace.paragraph, trace.size, &trace.roots,
        trace.instructions.iter().map(|insn| (insn, insn.end())), &trace.code_offsets)
}

pub(crate) fn routine_coverage<'a>(
    paragraph: i64, size: i64, roots: &[i64], body: impl IntoIterator<Item = (&'a MInsn, i64)>,
    reachable: &HashSet<i64>,
) -> RoutineAnalysis {
    let in_range = |address| (0..size).contains(&address);
    let mut instructions = HashMap::new();
    let mut entries: BTreeSet<_> = roots.iter().copied().collect();
    for (insn, end) in body {
        instructions.insert(insn.addr, (insn, end));
        entries.extend(insn.branch_target.filter(|&target| is_call(insn) && in_range(target)));
        if let Some((_, offset)) = insn.far_call.filter(|&(segment, offset)| segment == paragraph && in_range(offset)) {
            entries.insert(offset);
        }
    }
    let mut owners = HashMap::<i64, usize>::new();
    let routines = entries.iter().map(|&entry| {
        let mut pending = vec![entry];
        let mut seen = HashSet::new();
        let mut code_offsets = HashSet::new();
        let mut calls = BTreeSet::new();
        let mut exits = BTreeSet::new();
        let mut unresolved = BTreeSet::new();
        while let Some(mut cursor) = pending.pop() {
            while in_range(cursor) && seen.insert(cursor) {
                let Some(&(insn, next)) = instructions.get(&cursor) else {
                    unresolved.insert((cursor, "instruction not reached".into(), None));
                    break;
                };
                code_offsets.extend(cursor..next);
                if let Some((segment, target)) = insn.far_call {
                    if insn.raw.first() == Some(&0xea) {
                        if segment != paragraph {
                            exits.insert((cursor, "external far jump".into(), None));
                        } else if target != entry && entries.contains(&target) {
                            exits.insert((cursor, "tail jump".into(), Some(target)));
                        } else {
                            pending.push(target);
                        }
                        break;
                    }
                    cursor = next;
                    continue;
                }
                if let Some(target) = insn.branch_target {
                    if is_call(insn) {
                        calls.insert((cursor, target));
                    } else if is_jump(insn) {
                        if target != entry && entries.contains(&target) {
                            exits.insert((cursor, "tail jump".into(), Some(target)));
                        } else if in_range(target) {
                            pending.push(target);
                        } else {
                            unresolved.insert((cursor, "jump target outside unit".into(), Some(target)));
                        }
                        break;
                    } else if in_range(target) {
                        pending.push(target);
                    } else {
                        unresolved.insert((cursor, "branch target outside unit".into(), Some(target)));
                    }
                } else if is_jump(insn) || insn.id == X86_INS_LJMP {
                    exits.insert((cursor, "indirect jump".into(), None));
                    unresolved.insert((cursor, "indirect jump".into(), None));
                    break;
                } else if is_call(insn) || insn.id == X86_INS_LCALL {
                    unresolved.insert((cursor, "indirect call".into(), None));
                }
                if ends_flow(insn) {
                    exits.insert((cursor, insn.mnemonic.clone(), None));
                    break;
                }
                cursor = next;
            }
        }
        for &offset in &code_offsets {
            *owners.entry(offset).or_default() += 1;
        }
        Routine {
            entry, code_offsets, calls: calls.into_iter().collect(),
            exits: ordered_edges(exits), unresolved: ordered_edges(unresolved),
        }
    }).collect();
    let shared_offsets = owners.iter().filter(|(_, count)| **count > 1).map(|(&offset, _)| offset).collect();
    let unowned_code_offsets = reachable.iter().copied()
        .filter(|offset| !owners.contains_key(offset)).collect();
    RoutineAnalysis { routines, shared_offsets, unowned_code_offsets }
}
