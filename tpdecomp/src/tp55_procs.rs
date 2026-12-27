//! Checked near routines preceding the entry point of a TP 5.5 program.

use std::collections::{BTreeMap, BTreeSet};

use crate::exe::{procedure_spans, MainCode};
use crate::s6::{disassemble_rs, MInsn};

#[derive(Debug)]
pub struct Procedure {
    /// Half-open extent including the frame, in main-segment coordinates.
    pub start: i64,
    pub end: i64,
    /// Stack bytes allocated on entry.
    pub locals: i64,
    /// Argument bytes discarded by the near return.
    pub pop: i64,
    /// Instructions between the allocation and MOV SP,BP, at their original IPs.
    pub code: Vec<MInsn>,
}

/// Collect direct calls along local control flow. A branch to the first
/// instruction of the common epilogue is a legal exit from the body.
fn calls(code: &[MInsn], epilogue: Option<i64>, pending: &mut BTreeSet<i64>) -> Option<()> {
    let mut work = vec![0];
    let mut seen = vec![false; code.len()];
    let mut exits = false;
    while let Some(i) = work.pop() {
        if i == code.len() {
            exits = true;
            continue;
        }
        if std::mem::replace(&mut seen[i], true) {
            continue;
        }
        let insn = &code[i];
        if insn.id == 0 {
            return None;
        }
        let mnemonic = insn.mnemonic.split_ascii_whitespace().last()?;
        match insn.raw.as_slice() {
            [0xe8, _, _] if !insn.reloc => {
                pending.insert(insn.branch_target?);
            }
            [0x9a, _, _, _, _] if insn.reloc => {}
            [0xe9, _, _] | [0xeb | 0x70..=0x7f | 0xe0..=0xe3, _] if !insn.reloc => {
                let target = insn.branch_target?;
                if Some(target) == epilogue {
                    exits = true;
                } else {
                    work.push(code.binary_search_by_key(&target, |op| op.addr).ok()?);
                }
                if matches!(insn.raw[0], 0xe9 | 0xeb) {
                    continue;
                }
            }
            // Decline indirect transfers, early returns and unsupported encodings.
            _ if insn.branch_target.is_some() || insn.far_call.is_some()
                || mnemonic.starts_with('j') || mnemonic.starts_with("loop")
                || matches!(mnemonic, "call" | "lcall" | "ljmp" | "ret" | "retf" | "iret" | "hlt") =>
            {
                return None;
            }
            _ => {}
        }
        work.push(i + 1);
    }
    // Do not hand unreachable bytes to a body decoder as statements.
    (epilogue.is_none() || (exits && seen.into_iter().all(|v| v))).then_some(())
}

fn checked_frame(
    main: &MainCode, start: i64, end: i64, pending: &mut BTreeSet<i64>,
) -> Option<Procedure> {
    let bytes = main.pre_entry.get(start as usize..end as usize)?;
    let mut code = disassemble_rs(bytes, start, &main.pre_entry_relocs);
    let [push, frame, size, check, .., restore, leave, ret] = code.as_slice() else {
        return None;
    };
    // TP 5.5 emits the SP restore even in a zero-local checked frame.
    if push.raw != [0x55] || frame.raw != [0x89, 0xe5]
        || check.raw.first() != Some(&0x9a) || check.far_call != Some((main.system_segment?, 0x0244))
        || !main.pre_entry_relocs.contains(&(check.addr + 3))
        || restore.raw != [0x89, 0xec] || leave.raw != [0x5d] || ret.end() != end
    {
        return None;
    }
    let locals = match size.raw.as_slice() {
        [0x31, 0xc0] => 0,
        [0xb8, lo, hi] if (*lo, *hi) != (0, 0) => i64::from(u16::from_le_bytes([*lo, *hi])),
        _ => return None,
    };
    let pop = match ret.raw.as_slice() {
        [0xc3] => 0,
        [0xc2, lo, hi] if (*lo, *hi) != (0, 0) => i64::from(u16::from_le_bytes([*lo, *hi])),
        _ => return None,
    };
    if locals % 2 != 0 || pop % 2 != 0 {
        return None;
    }
    let first = match (locals, code[4].raw.as_slice()) {
        (0, [0x81 | 0x83, 0xec, ..]) => return None,
        (0, _) => 4,
        (_, [0x83, 0xec, n]) if locals == i64::from(*n as i8) => 5,
        (_, [0x81, 0xec, lo, hi]) if locals == i64::from(u16::from_le_bytes([*lo, *hi])) => 5,
        _ => return None,
    };
    let body = code[first].addr;
    let relocated = |at| main.pre_entry_relocs.contains(&at);
    if (start - 1..body).any(|at| at != check.addr + 3 && relocated(at))
        || (restore.addr - 1..end).any(relocated)
    {
        return None;
    }
    let epilogue = restore.addr;
    code.truncate(code.len() - 3);
    code.drain(..first);
    calls(&code, Some(epilogue), pending)?;
    Some(Procedure { start, end, locals, pop, code })
}

/// Return reachable checked near procedures in address order. Gaps may hold
/// literals, so a frame signature alone never establishes an entry point.
/// Decline the entire set on an unresolved call or overlapping procedures.
pub fn procedures(main: &MainCode) -> Option<Vec<Procedure>> {
    if main.pre_entry.len() > u16::MAX as usize {
        return None;
    }
    let mut pending = BTreeSet::new();
    calls(&main.instructions, None, &mut pending)?;
    if pending.is_empty() {
        return Some(Vec::new());
    }
    let spans: BTreeMap<_, _> = procedure_spans(&main.pre_entry, 0x10000).into_iter().collect();
    let mut found = BTreeMap::<i64, Procedure>::new();
    while let Some(start) = pending.pop_first() {
        if found.contains_key(&start) {
            continue;
        }
        let end = *spans.get(&start)?;
        if found.range(..end).next_back().is_some_and(|(_, p)| p.end > start) {
            return None;
        }
        let p = checked_frame(main, start, end, &mut pending)?;
        found.insert(start, p);
    }
    Some(found.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn program(pre: &[u8], relocs: &[i64], entry: &[u8]) -> MainCode {
        MainCode {
            pre_entry: pre.to_vec(),
            pre_entry_relocs: relocs.iter().copied().collect(),
            system_segment: Some(5),
            instructions: disassemble_rs(entry, pre.len() as i64, &Default::default()),
        }
    }

    // Checked zero-local frame and the matching restore used even without SUB SP.
    const HEAD: &[u8] = b"\x55\x89\xe5\x31\xc0\x9a\x44\x02\x05\x00";
    const TAIL: &[u8] = b"\x89\xec\x5d\xc3";

    fn call(start: usize, target: usize) -> [u8; 3] {
        let [lo, hi] = (target as u16).wrapping_sub(start as u16 + 3).to_le_bytes();
        [0xe8, lo, hi]
    }

    fn one(body: &[u8]) -> MainCode {
        let pre = [HEAD, body, TAIL].concat();
        program(&pre, &[8], &call(pre.len(), 0))
    }

    #[test]
    fn follows_nested_calls_and_keeps_body_addresses() {
        let mut pre = b"\x55\x89\xe5\xb8\x02\x00\x9a\x44\x02\x05\x00\x83\xec\x02\
                        \x40\x89\xec\x5d\xc2\x02\x00".to_vec();
        let second = pre.len();
        pre.extend(HEAD);
        pre.extend(call(pre.len(), 0));
        pre.extend(TAIL);
        let main = program(&pre, &[9, second as i64 + 8], &call(pre.len(), second));
        let found = procedures(&main).unwrap();
        assert_eq!(found.len(), 2);
        let p = &found[0];
        assert_eq!((p.start, p.end, p.locals, p.pop), (0, 21, 2, 2));
        assert_eq!(p.code.len(), 1);
        assert_eq!(p.code[0].addr, 14);
        let q = &found[1];
        assert_eq!((q.start, q.end, q.locals, q.pop), (21, 38, 0, 0));
        assert_eq!(q.code.len(), 1);
        assert_eq!(q.code[0].branch_target, Some(0));
    }

    #[test]
    fn handles_wide_frame_and_branch_to_restore() {
        let pre = b"\x55\x89\xe5\xb8\x00\x01\x9a\x44\x02\x05\x00\x81\xec\x00\x01\
                    \x74\x01\x40\x89\xec\x5d\xc3";
        let mut main = program(pre, &[9], &call(pre.len(), 0));
        let found = procedures(&main).unwrap();
        assert_eq!(found[0].locals, 256);
        assert_eq!(found[0].code[0].branch_target, Some(18));
        main.pre_entry[13] = 2;
        assert!(procedures(&main).is_none());
    }

    #[test]
    fn ignores_uncalled_frames_and_handles_recursion() {
        let mut pre = [HEAD, TAIL, HEAD].concat();
        pre.extend(call(pre.len(), 14));
        pre.extend(TAIL);
        let mut entry = vec![0xeb, 3];
        entry.extend(call(pre.len() + 2, 0));
        entry.extend(call(pre.len() + 5, 14));
        let found = procedures(&program(&pre, &[8, 22], &entry)).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].start, 14);
    }

    #[test]
    fn rejects_bad_checks_and_returns() {
        let mut main = one(&[]);
        assert!(procedures(&main).unwrap()[0].code.is_empty());
        main.pre_entry_relocs.clear();
        assert!(procedures(&main).is_none());
        for (byte, value) in [(6, 0x45), (8, 6), (10, 0x90), (13, 0xcb)] {
            let mut main = one(&[]);
            main.pre_entry[byte] = value;
            assert!(procedures(&main).is_none());
        }
    }

    #[test]
    fn rejects_signed_short_allocation_and_odd_cleanup() {
        let pre = b"\x55\x89\xe5\xb8\x80\x00\x9a\x44\x02\x05\x00\x83\xec\x80\
                    \x89\xec\x5d\xc2\x02\x00";
        let mut main = program(pre, &[9], &call(pre.len(), 0));
        assert!(procedures(&main).is_none());
        main.pre_entry[4] = 2;
        main.pre_entry[13] = 2;
        main.pre_entry[18] = 1;
        assert!(procedures(&main).is_none());
    }

    #[test]
    fn rejects_overlapping_reachable_frames() {
        let pre = [HEAD, HEAD, TAIL].concat();
        let entry = [call(pre.len(), 0), call(pre.len() + 3, 10)].concat();
        assert!(procedures(&program(&pre, &[8, 18], &entry)).is_none());
    }

    #[test]
    fn rejects_unresolved_calls_and_invalid_flow() {
        for body in [
            &call(10, 1)[..], // interior of frame
            &[0xff, 0xd0], // indirect call
            &[0x74, 1, 0xb0, 0], // branch into immediate
            &[0xeb, 1, 0x40], // unreachable instruction
            &[0xc3], // premature return
            &[0x83, 0xec, 2], // unchecked allocation
        ] {
            assert!(procedures(&one(body)).is_none());
        }
    }
}
