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
    if let &[0x9a, a, b, c, d] = ins.raw.as_slice() {
        return ins.reloc && ins.branch_target.is_none()
            && ins.far_call == Some((u16::from_le_bytes([c,d]).into(), u16::from_le_bytes([a,b]).into()));
    }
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
    let code = &code[..code.len().min(2048)];
    let load = code.first()?;
    if !matches!(load.raw.as_slice(), [0xa0 | 0xa1, _, _] | [0x8a | 0x8b, 0x46, _] | [0x8b, 0x86, _, _])
        || load.branch_target.is_some() || load.reloc || load.far_call.is_some()
        || !(0..=0xffff).contains(&load.addr)
    {
        return None;
    }
    let selector = if let [0xa0, lo, hi] = *load.raw.as_slice() {
        format!("Char(B{:04X})", u16::from_le_bytes([lo, hi]))
    } else if let [0x8a, 0x46, d @ 128..=255] = *load.raw.as_slice() {
        format!("Char(L{:04X})", -i16::from(d as i8))
    } else {
        crate::tp55_context::word(code)?.1
    };
    if code.get(1)?.addr != load.end() { return None; }
    let (arms, stop) = arms(code, 1)?;
    Some((selector, arms, stop))
}

fn value(ins: &MInsn, byte: bool) -> Option<i16> {
    if ins.branch_target.is_some() { return None; }
    if byte {
        let [0x3c, n] = *ins.raw.as_slice() else { return None };
        return Some(i16::from(n));
    }
    match *ins.raw.as_slice() {
        [0x3d, lo, hi] => Some(i16::from_le_bytes([lo, hi])),
        [0x83, 0xf8, d] => Some(i16::from(d as i8)),
        _ => None,
    }
}

/// Parse from the first CMP after a caller-validated AX selector. All
/// instruction indices are relative to the original slice, including ELSE.
pub fn arms(code: &[MInsn], first: usize) -> Option<(Vec<(String, usize, usize)>, usize)> {
    parse(code, first, first == 1 && matches!(code.first()?.raw.first(), Some(0xa0 | 0x8a)))
}

pub fn byte_arms(code: &[MInsn]) -> Option<(Vec<(String, usize, usize)>, usize)> {
    if code.first()?.end() != code.get(1)?.addr { return None; }
    parse(code, 1, true)
}

fn parse(code: &[MInsn], first: usize, byte: bool) -> Option<(Vec<(String, usize, usize)>, usize)> {
    let code = &code[..code.len().min(2048)];
    let start = code.first()?.addr;
    let mut addr = code.get(first)?.addr;
    value(&code[first], byte)?;
    if !(0..=0xffff).contains(&start) || !(start..=0xffff).contains(&addr) { return None; }
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    let mut pos = first;
    let mut join = None;
    loop {
        let mut labels = Vec::new();
        let mut hit = None;
        // All JE hits in a label list enter the same body. Only the
        // last comparison uses JNE to advance to the next arm.
        let miss = loop {
            let label = value(code.get(pos)?, byte)?;
            if !seen.insert(label) { return None; }
            // TPC 5.0 compares a Byte selector in AX and a Char in AL.
            // TPC 5.5 uses AL for both.
            labels.push(if byte { format!("#{label}") } else { label.to_string() });
            let branch = code.get(pos + 1)?;
            let &[op @ (0x74 | 0x75), d] = branch.raw.as_slice() else { return None };
            if d > 127 || !(0..=0xffff).contains(&branch.addr) { return None; }
            let target = branch.end() + i64::from(d);
            if branch.branch_target != Some(target) { return None; }
            pos += 2;
            if op == 0x74 && d == 3 && code.get(pos).is_some_and(|j| j.raw.first() == Some(&0xe9)) {
                let long = &code[pos];
                if long.end() != target || hit.is_some_and(|a| a != target) || !jump(long, long.branch_target?) {
                    return None;
                }
                pos += 1;
                break long.branch_target?;
            }
            if op == 0x75 {
                if hit.is_some_and(|a| a != branch.end()) { return None; }
                break target;
            }
            if hit.replace(target).is_some_and(|a| a != target) { return None; }
        };
        let body = pos;
        while code.get(pos).is_some_and(|i| i.addr < miss) { pos += 1; }
        if code[pos - 1].end() != miss { return None; }
        let tail = &code[pos - 1];
        let end = join.or(tail.branch_target)?;
        join = Some(end);
        if end < miss || end > 0xffff { return None; }
        let empty_else = end == miss && pos > body && tail.raw == [0xeb, 0];
        let last = if end > miss || empty_else {
            if pos <= body || !jump(tail, end) { return None; }
            pos - 1
        } else { pos };
        result.push((labels.join(", "), body, last));
        if end == miss {
            if empty_else { result.push((String::new(), pos, pos)); }
            break;
        }
        if value(code.get(pos)?, byte).is_none() {
            let otherwise = pos;
            while code.get(pos).is_some_and(|i| i.addr < end) { pos += 1; }
            result.push((String::new(), otherwise, pos));
            break;
        }
    }
    let end = join?;
    if seen.len() < 2 { return None; }
    for ins in &code[first..pos] {
        if ins.addr != addr || ins.reloc != ins.far_call.is_some() || ins.raw.is_empty() {
            return None;
        }
        addr = ins.end();
    }
    if addr != end || result.iter().any(|&(_, lo, hi)| {
        // A nested guard or loop must stay within its own arm. The
        // renderer requires a complete parse of every nested statement.
        !code[lo..hi].iter().all(|i| straight(i, start, end) || (
            matches!(i.raw.first(), Some(0x70..=0x7f | 0xeb | 0xe9))
            && i.branch_target.is_some_and(|t| (t == code[hi - 1].end() && i.end() != t)
                || code[lo..hi].binary_search_by_key(&t, |ins| ins.addr).is_ok())))
    }) { return None; }
    Some((result, pos))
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
    fn shared_hits_with_default_after_a_computed_selector() {
        let mut code = disassemble_rs(&[
            0xe8, 0x40, 0,
            0x3d, 1, 0, 0x74, 5, 0x3d, 5, 0, 0x75, 3, 0x40, 0xeb, 9,
            0x3d, 2, 0, 0x75, 3, 0x48, 0xeb, 1, 0x42,
        ], 0x100, &Default::default());
        let (found, stop) = arms(&code, 1).unwrap();
        assert_eq!(found, [("1, 5".into(), 5, 6), ("2".into(), 9, 10), ("".into(), 11, 12)]);
        assert_eq!(stop, 12);
        code[2].raw[1] += 1;
        code[2].branch_target = Some(code[6].addr);
        assert!(arms(&code, 1).is_none());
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
    fn selectors_compared_in_al_are_characters() {
        for (load, name) in [(&[0xa0, 0x7f, 6][..], "Char(B067F)"), (&[0x8a, 0x46, 0xff], "Char(L0001)")] {
            let raw = [load, &[0x3c, 0, 0x75, 3, 0x40, 0xeb, 5, 0x3c, 1, 0x75, 1, 0x48]].concat();
            let (selector, arms, _) = case_arms(&disassemble_rs(&raw, 0x100, &Default::default())).unwrap();
            assert_eq!(selector, name);
            assert_eq!(arms, [("#0".into(), 3, 4), ("#1".into(), 7, 8)]);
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
