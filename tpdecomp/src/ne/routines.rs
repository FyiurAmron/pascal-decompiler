//! Discover routines from NE entry points and decoded intrasegment calls.
//! Literal pools between procedures can contain plausible ENTERs and RETs.
use crate::exe::LinkedProcedureBody;
use crate::s6::{disassemble_rs, sweep_until, MInsn};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ops::Range;

// Borland case dispatch: JMP WORD PTR CS:[BX+table] immediately precedes
// the vector. The lowest arm address must meet the end of the last word.
fn case_table(code: &[u8], mut at: i64, limit: i64, targets: &mut Vec<i64>) -> Option<i64> {
    let mut first = limit;
    while at < first {
        let word = code.get(at as usize..at as usize + 2)?;
        let target = u16::from_le_bytes([word[0], word[1]]) as i64;
        if target >= limit {
            return None;
        }
        targets.push(target);
        first = first.min(target);
        at += 2;
    }
    (at == first && at < limit).then_some(at)
}

fn decode(code: &[u8], start: i64, limit: i64, relocs: &HashSet<i64>) -> Option<Vec<MInsn>> {
    let mut at = start;
    let mut insns = Vec::new();
    let mut targets = Vec::new();
    let mut early_return = false;
    loop {
        let bytes = code.get(at as usize..limit as usize)?;
        let end = sweep_until(bytes, at, |_, _, raw| {
            matches!(raw, [0xc2 | 0xca, _, _] | [0xc3 | 0xcb | 0xcf] | [0x2e, 0xff, 0xa7, _, _])
                || early_return && matches!(raw, [0xeb, _] | [0xe9, _, _])
        })?;
        let block = disassemble_rs(&bytes[..(end - at) as usize], at, relocs);
        for i in &block {
            match i.raw.as_slice() {
                [0xea, ..] => return None,
                [0x9a, ..] if !relocs.contains(&(i.addr + 3)) => return None,
                [0x2e, 0xff, 0xa7, _, _] => {}
                [0x0f, 0x80..=0x8f, lo, hi] => {
                    targets.push((i.end() + i16::from_le_bytes([*lo, *hi]) as i64) & 0xffff);
                }
                _ if i.mnemonic.starts_with('j') || i.mnemonic.starts_with("loop") => {
                    targets.push(i.branch_target?);
                }
                _ => {}
            }
        }
        insns.extend(block);
        // A branch to the instruction immediately after a near return
        // establishes another contiguous arm. It can rejoin earlier code
        // with a backward jump. Do not sweep across gaps to find an exit.
        let (lo, hi) = match insns.last()?.raw.as_slice() {
            [0x2e, 0xff, 0xa7, lo, hi] => (*lo, *hi),
            [0xc3] | [0xeb, _] | [0xe9, _, _] => {
                if !targets.contains(&end) { break; }
                early_return = true;
                at = end;
                continue;
            }
            _ if early_return => return None,
            _ => break,
        };
        if u16::from_le_bytes([lo, hi]) as i64 != end {
            return None;
        }
        at = case_table(code, end, limit, &mut targets)?;
        // Keep vector bytes out of the instruction decoder, including on
        // the second pass through the statement matcher.
        for pos in (end..at).step_by(2) {
            let raw = code[pos as usize..pos as usize + 2].to_vec();
            insns.push(MInsn::from_text(pos, raw, "db", "", None));
        }
    }
    for target in targets {
        let index = insns.binary_search_by_key(&target, |i| i.addr).ok()?;
        if insns[index].id == 0 { return None; }
    }
    Some(insns)
}

fn routine(insns: &[MInsn], ds: i64) -> Option<LinkedProcedureBody> {
    let start = insns.first()?.addr;
    let ret = insns.last()?;
    let end = ret.end();
    let mut routine = LinkedProcedureBody {
        start, end, body_start: start, body_end: ret.addr, instructions: vec![], sub_sp: 0,
        return_bytes: 0, far: false, stack_check: false, needs_recovery: false, special: None,
    };
    if matches!(ret.raw.as_slice(), [0xeb, _] | [0xe9, _, _])
        && insns.iter().any(|i| i.raw == [0xc3])
        && !insns.iter().any(|i| matches!(i.mnemonic.as_str(), "enter" | "leave"))
    {
        // The RET and the final backedge are both part of the body.
        routine.body_end = end;
        return Some(routine);
    }
    if ret.raw == [0xcf] {
        // The interrupt frame with locals has ENTER in place of PUSH BP
        // and MOV BP,SP. Strip the same register saves and DS setup.
        if let Some((kind, range)) = crate::exe::special_span_shell(insns, start, end, ds) {
            routine.special = Some(kind);
            routine.body_start = insns.get(range.start)?.addr;
            routine.body_end = insns.get(range.end)?.addr;
        } else {
            let saves = [0x50, 0x53, 0x51, 0x52, 0x56, 0x57, 0x1e, 0x06];
            let restores = [0x07, 0x1f, 0x5f, 0x5e, 0x5a, 0x59, 0x5b, 0x58];
            if insns.len() < 19 || !insns.iter().zip(saves).all(|(i, b)| i.raw == [b])
                || !matches!(insns[8].raw.as_slice(), [0xc8, _, _, 0])
                || insns[insns.len() - 10].raw != [0xc9]
                || !insns[insns.len() - 9..].iter().zip(restores).all(|(i, b)| i.raw == [b])
            {
                return None;
            }
            let [_, lo, hi, _] = insns[8].raw.as_slice() else { return None };
            routine.special = Some("interrupt");
            routine.sub_sp = i64::from(u16::from_le_bytes([*lo, *hi]));
            routine.body_start = insns[8].end();
            routine.body_end = insns[insns.len() - 10].addr;
            if let [0xb8, lo, hi] = insns[9].raw.as_slice() {
                if insns[9].reloc && i64::from(u16::from_le_bytes([*lo, *hi])) == ds
                    && insns[10].raw == [0x8e, 0xd8] && !insns[10].reloc
                {
                    routine.body_start = insns[10].end();
                }
            }
        }
        return Some(routine);
    }
    let pops = match ret.raw.as_slice() {
        [0xc3 | 0xcb] => 0,
        [0xc2 | 0xca, lo, hi] => u16::from_le_bytes([*lo, *hi]) as i64,
        _ => return None,
    };
    if pops % 2 != 0 || ret.reloc {
        return None;
    }
    routine.return_bytes = pops;
    routine.far = matches!(ret.raw[0], 0xca | 0xcb);
    let body = &insns[..insns.len() - 1];
    // A truncated routine must not borrow the next frame's return.
    let bp_frame = |pair: &[MInsn]| {
        pair.len() >= 2 && pair[0].raw == [0x55]
            && matches!(pair[1].raw.as_slice(), [0x89, 0xe5] | [0x8b, 0xec])
    };
    // Assembler wrappers can save BP and DS together, then set BP again
    // after an interrupt. Keep the whole wrapper as an opaque body.
    let saves_ds = body.len() >= 2 && body[0].raw == [0x55] && body[1].raw == [0x1e]
        && body[body.len() - 2].raw == [0x1f] && body[body.len() - 1].raw == [0x5d];
    if (!saves_ds && body.windows(2).skip(1).any(bp_frame))
        || body.iter().skip(1).any(|i| i.mnemonic == "enter")
    {
        return None;
    }
    if let Some(shell) = crate::exe::split_span_shell(insns, start, end, None) {
        let middle = crate::exe::span_middle(insns, start, &shell, false)?;
        routine.body_start = middle.start;
        routine.body_end = middle.end;
        routine.sub_sp = shell.local_bytes;
        routine.needs_recovery = middle.needs_recovery;
    } else if bp_frame(body) || body.iter().any(|i| matches!(i.mnemonic.as_str(), "enter" | "leave")) {
        return None;
    } else {
        routine.needs_recovery = pops != 0;
    }
    Some(routine)
}

pub(super) fn calls(insns: &[MInsn]) -> impl Iterator<Item = i64> + '_ {
    insns.iter().filter(|i| matches!(i.raw.as_slice(), [0xe8, _, _]) && !i.reloc)
        .filter_map(|i| i.branch_target)
}

pub(super) fn discover(
    code: &[u8], roots: &BTreeSet<i64>, relocs: &HashSet<i64>, skip: Range<i64>, ds: i64,
) -> Vec<LinkedProcedureBody> {
    let mut entries = roots.clone();
    if let Some(main) = code.get(skip.start as usize..skip.end as usize).filter(|s| !s.is_empty()) {
        entries.extend(calls(&disassemble_rs(main, skip.start, relocs)));
    }
    let mut pending = entries.clone();
    let mut routines = BTreeMap::<i64, LinkedProcedureBody>::new();
    while let Some(start) = pending.pop_first() {
        if start < 0 || start >= code.len() as i64 || skip.contains(&start) {
            continue;
        }
        if routines.range(..start).next_back().is_some_and(|(_, r)| start < r.end) {
            continue;
        }
        let mut limit = code.len() as i64;
        if !skip.is_empty() && start < skip.start {
            limit = limit.min(skip.start);
        }
        if let Some(&next) = entries.range(start + 1..).next() {
            limit = limit.min(next);
        }
        let Some(mut insns) = decode(code, start, limit, relocs) else { continue };
        // Some linked library frames use the opposite MOV direction bit.
        // Normalize the shell alone, retaining its original encoding.
        if insns.len() >= 4 && insns[0].raw == [0x55] && insns[1].raw == [0x8b, 0xec] {
            insns[1].rewrite(vec![0x89, 0xe5]);
            let restore = insns.len() - 3;
            if insns[restore].raw == [0x8b, 0xe5] && insns[restore + 1].raw == [0x5d] {
                insns[restore].rewrite(vec![0x89, 0xec]);
            }
        }
        let Some(mut found) = routine(&insns, ds) else { continue };
        for target in calls(&insns) {
            if !(start..found.end).contains(&target) && entries.insert(target) {
                pending.insert(target);
            }
        }
        found.instructions = insns.into_iter()
            .filter(|i| (found.body_start..found.body_end).contains(&i.addr)).collect();
        routines.insert(start, found);
    }
    // Linked library code may be addressed indirectly. Accept an uncalled
    // frame only at the edge of a gap, with a matching return, validated
    // branches and no known entry in its interior. Never split a routine
    // reached through the call graph on a coincidental frame signature.
    let literals: BTreeSet<_> = routines.values().flat_map(|body| {
        crate::exe::string_references(&body.instructions).1
    }).collect();
    for (start, end) in crate::exe::procedure_spans(code, code.len()) {
        if start < skip.end && end > skip.start && !skip.is_empty() { continue; }
        let previous = routines.range(..start).next_back().map(|(_, r)| r.end);
        let next = routines.range(start..).next().map(|(&at, _)| at);
        if previous.is_some_and(|at| at > start) || next.is_some_and(|at| at < end)
            || previous != Some(start) && next != Some(end)
            || entries.range(start..end).next().is_some()
            || literals.range(..end).next_back().is_some_and(|&at| {
                code.get(at as usize).is_some_and(|&len| at + i64::from(len) >= start)
            })
        {
            continue;
        }
        let Some(insns) = decode(code, start, end, relocs) else { continue };
        let Some(mut found) = routine(&insns, ds) else { continue };
        if found.end != end { continue; }
        found.instructions = insns.into_iter()
            .filter(|i| (found.body_start..found.body_end).contains(&i.addr)).collect();
        routines.insert(start, found);
    }
    routines.into_values().collect()
}
