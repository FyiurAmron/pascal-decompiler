//! TP 5.5 Integer case chains with straight-line arms.

use crate::s6::MInsn;
use std::collections::BTreeSet;

fn jump(ins: &MInsn, target: i64) -> bool {
    let delta = match *ins.raw.as_slice() {
        [0xeb, d] => i64::from(d as i8),
        [0xe9, lo, hi] => i64::from(i16::from_le_bytes([lo, hi])),
        _ => return false,
    };
    ins.branch_target == Some(target) && ins.end() + delta == target && delta >= 0
}

fn straight(ins: &MInsn, start: i64, end: i64) -> bool {
    if let &[0xe8, lo, hi] = ins.raw.as_slice() {
        let target = (ins.end() + i64::from(i16::from_le_bytes([lo, hi]))) & 0xffff;
        return ins.branch_target == Some(target) && !(start..end).contains(&target);
    }
    let m = ins.mnemonic.as_str();
    ins.branch_target.is_none() && !m.starts_with('j') && !m.starts_with("loop")
        && !matches!(m, "ret" | "retf" | "iret" | "ljmp" | "call" | "lcall" | "db")
}

/// Return the selector, (label, first, exclusive stop) arms and exclusive
/// case stop. An empty label denotes ELSE, even when its range is empty.
/// The caller checks incoming edges from outside the statement.
pub fn case_arms(code: &[MInsn]) -> Option<(String, Vec<(String, usize, usize)>, usize)> {
    let code = &code[..code.len().min(512)];
    let load = code.first()?;
    if !matches!(load.raw.as_slice(), [0xa1, _, _] | [0x8b, 0x46, _] | [0x8b, 0x86, _, _])
        || load.branch_target.is_some()
    {
        return None;
    }
    let (1, selector) = crate::tp55_context::word(code)? else { return None };
    if !matches!(code.get(1)?.raw.as_slice(), [0x3d, _, _] | [0x83, 0xf8, _]) {
        return None;
    }
    let (chain, end, mut otherwise, _) = crate::s1a::case_chain(code, 1)?;
    if chain.len() < 2 || !(0..=0xffff).contains(&load.addr) || end > 0xffff {
        return None;
    }
    let mut stop = 0;
    let mut addr = load.addr;
    while addr < end {
        let ins = code.get(stop)?;
        if ins.addr != addr || ins.reloc || ins.far_call.is_some() || ins.raw.is_empty() {
            return None;
        }
        addr = ins.end();
        stop += 1;
    }
    if addr != end || stop < 2 {
        return None;
    }
    let index = |a| {
        if a == end { Some(stop) } else { code[..stop].binary_search_by_key(&a, |i| i.addr).ok() }
    };
    let body_ok = |first, last| {
        code[first..last].iter().all(|i| straight(i, load.addr, end))
    };
    let mut arms = Vec::new();
    let mut labels = BTreeSet::new();
    let mut next = 1;
    for (value, byte, test, body, limit, exit) in chain {
        let label = value as i16;
        if byte || !labels.insert(label) || index(test)? != next {
            return None;
        }
        let first = index(body)?;
        let mut last = index(limit)?;
        if first != next + 2 || first > last || code[next].branch_target.is_some() {
            return None;
        }
        if let Some(out) = exit {
            if out != limit || last >= stop || !jump(&code[last], end) {
                return None;
            }
            next = last + 1;
        } else {
            if last != stop {
                return None;
            }
            next = stop;
            // TP 5.5 emits a final short jump to the very next instruction
            // for an explicit empty ELSE. It belongs to the case, not the arm.
            if last > first && code[last - 1].raw == [0xeb, 0] {
                last -= 1;
                if !jump(&code[last], end) {
                    return None;
                }
                otherwise = Some(end);
            }
        }
        let miss = &code[first - 1];
        let &[0x75, d] = miss.raw.as_slice() else { return None };
        let target = miss.end() + i64::from(d as i8);
        if miss.branch_target != Some(target) || index(target)? != next || !body_ok(first, last) {
            return None;
        }
        arms.push((label.to_string(), first, last));
    }
    if let Some(a) = otherwise {
        if index(a)? != next || !body_ok(next, stop) {
            return None;
        }
        arms.push((String::new(), next, stop));
    } else if next != stop {
        return None;
    }
    Some((selector, arms, stop))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn sample(tail: &[u8]) -> Vec<MInsn> {
        let mut raw = vec![
            0x8b, 0x46, 0xfc, // selector
            0x3d, 0xff, 0xff, 0x75, 5, 0xe8, 0x40, 0, 0xeb, 8 + tail.len() as u8,
            0x3d, 2, 0, 0x75, if tail.is_empty() { 3 } else { 5 }, 0xe8, 0x45, 0,
        ];
        raw.extend_from_slice(tail);
        disassemble_rs(&raw, 0x100, &Default::default())
    }

    #[test]
    fn distinguishes_absent_empty_and_nonempty_defaults() {
        let (name, arms, stop) = case_arms(&sample(&[])).unwrap();
        assert_eq!(name, "L0004");
        assert_eq!(stop, 8);
        assert_eq!(arms, [("-1".into(), 3, 4), ("2".into(), 7, 8)]);
        for (tail, end) in [(&[0xeb, 0][..], 9), (&[0xeb, 1, 0x40], 10)] {
            let (selector, extended, count) = case_arms(&sample(tail)).unwrap();
            assert_eq!(selector, name);
            assert_eq!(count, end);
            assert_eq!(extended[..2], arms);
            assert_eq!(extended[2], (String::new(), 9, end));
        }
    }

    #[test]
    fn three_arms_stop_before_the_next_statement() {
        let code = disassemble_rs(&[
            0xa1, 0x34, 0x12,
            0x3d, 1, 0, 0x75, 3, 0x40, 0xeb, 14,
            0x3d, 3, 0, 0x75, 3, 0x48, 0xeb, 6,
            0x3d, 9, 0, 0x75, 1, 0x42,
            0x43,
        ], 0x100, &Default::default());
        let (selector, arms, stop) = case_arms(&code).unwrap();
        assert_eq!(selector, "G1234");
        assert_eq!(arms, [("1".into(), 3, 4), ("3".into(), 7, 8), ("9".into(), 11, 12)]);
        assert_eq!(stop, 12);
    }

    #[test]
    fn rejects_incomplete_or_unsafe_dispatches() {
        let code = sample(&[0xeb, 0]);
        for n in 0..code.len() {
            assert!(case_arms(&code[..n]).is_none());
            let mut bad = code.clone();
            bad[n].reloc = true;
            assert!(case_arms(&bad).is_none());
        }
        let mut bad = code.clone();
        bad[5].raw = bad[1].raw.clone();
        assert!(case_arms(&bad).is_none());
        let mut bad = code.clone();
        bad[3] = disassemble_rs(&[0xe9, 0, 0], code[3].addr, &Default::default()).remove(0);
        assert!(case_arms(&bad).is_none());
        let mut bad = code.clone();
        bad[8].branch_target = Some(code[1].addr);
        assert!(case_arms(&bad).is_none());
        for n in [2, 4, 6] {
            let mut bad = code.clone();
            bad[n].raw[1] -= 1;
            assert!(case_arms(&bad).is_none());
        }
        assert!(case_arms(&sample(&[0xeb, 1])).is_none());
    }
}
