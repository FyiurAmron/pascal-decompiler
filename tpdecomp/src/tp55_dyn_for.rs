//! TP 5.5 Integer loops with a run-time initial or final value.

use crate::{s6::MInsn, tp55_context::word};

fn local(raw: &[u8], opcode: u8) -> Option<i64> {
    local_reg(raw, opcode, if matches!(opcode, 0x81 | 0x83) { 0x38 } else { 0 })
}

fn local_reg(raw: &[u8], opcode: u8, reg: u8) -> Option<i64> {
    if raw.first() != Some(&opcode) {
        return None;
    }
    let disp = match &raw[1..] {
        [m, d] if *m == (0x46 | reg) => *d as i8 as i64,
        [m, lo, hi] if *m == (0x86 | reg) => i16::from_le_bytes([*lo, *hi]) as i64,
        _ => return None,
    };
    (disp <= -2).then_some(disp)
}

fn uses(ins: &MInsn, slot: i64) -> bool {
    crate::s1a::bp_operands(ins.id, &ins.op_str)
        .iter()
        .any(|&(offset, width)| offset < slot + 2 && offset + width > slot)
}

// JG exit / JNE increment, or inverted short condition over a near JMP.
fn branch(code: &[MInsn], at: usize, op: u8) -> Option<(usize, i64)> {
    let ins = code.get(at)?;
    match ins.raw.as_slice() {
        [b, _] if *b == op => Some((at + 1, ins.branch_target?)),
        [b, 3] if *b == (op ^ 1) => {
            let jump = code.get(at + 1)?;
            if !matches!(jump.raw.as_slice(), [0xe9, _, _])
                || ins.branch_target != Some(jump.end())
            {
                return None;
            }
            Some((at + 2, jump.branch_target?))
        }
        _ => None,
    }
}

fn cmp_constant(ins: &MInsn, slot: i64, high: i16) -> bool {
    let raw = ins.raw.as_slice();
    match raw {
        [0x83, .., v] => *v as i8 as i16 == high
            && local(&raw[..raw.len() - 1], 0x83) == Some(slot),
        [0x81, .., l, h] => i16::from_le_bytes([*l, *h]) == high
            && local(&raw[..raw.len() - 2], 0x81) == Some(slot),
        _ => false,
    }
}

/// Return (BP displacement, low, high, first body index, exclusive body end,
/// exclusive loop end). The caller checks frame ownership and outside edges.
pub fn for_loop(code: &[MInsn]) -> Option<(i64, String, String, usize, usize, usize)> {
    counted(code, false)
}

pub fn descending(code: &[MInsn]) -> Option<(i64, String, String, usize, usize, usize)> {
    counted(code, true)
}

fn counted(code: &[MInsn], down: bool) -> Option<(i64, String, String, usize, usize, usize)> {
    if !matches!(code.first()?.raw.first(), Some(0x8b | 0xa1)) {
        return None;
    }
    let (n, value) = crate::tp55_math::expression(code).or_else(|| word(code))?;
    // For a variable upper bound the compiler evaluates it first, saves it
    // below the user locals and compares against that same slot twice.
    let saved = local(&code.get(n)?.raw, 0x89);
    let (low, high, guard, constant) = if let Some(tmp) = saved {
        let (1, low) = word(&code[n + 1..])? else { return None };
        if local(&code.get(n + 2)?.raw, 0x3b) != Some(tmp)
            || code[..n].iter().any(|i| uses(i, tmp)) || uses(&code[n + 1], tmp)
        {
            return None;
        }
        (low, value, n + 3, None)
    } else {
        let [0x3d, l, h] = code.get(n)?.raw.as_slice() else { return None };
        let high = i16::from_le_bytes([*l, *h]);
        (value, high.to_string(), n + 1, Some(high))
    };
    let (store, exit) = branch(code, guard, if down { 0x7c } else { 0x7f })?;
    let slot = local(&code.get(store)?.raw, 0x89)?;
    let skip = code.get(store + 1)?;
    let step = code.get(store + 2)?;
    let first = store + 3;
    if saved.is_some_and(|tmp| tmp + 2 > slot)
        || !matches!(skip.raw.as_slice(), [0xeb, _])
        || skip.branch_target != Some(step.end())
        || local_reg(&step.raw, 0xff, if down { 8 } else { 0 }) != Some(slot)
        || !(step.end() + 1..=0xffff).contains(&exit)
    {
        return None;
    }
    let end = first + code[first..].iter().take_while(|i| i.addr < exit).count();
    if code[end - 1].end() != exit
        || code[..end].windows(2).any(|p| p[0].end() != p[1].addr)
    {
        return None;
    }
    let long = code[end - 1].raw.first() == Some(&0xe9);
    let back = end.checked_sub(if long { 2 } else { 1 })?;
    if branch(code, back, 0x75)? != (end, step.addr) {
        return None;
    }
    let last = back.checked_sub(if saved.is_some() { 2 } else { 1 })?;
    if last < first || code[..first].iter().chain(&code[last..end])
        .any(|i| i.reloc || i.far_call.is_some())
    {
        return None;
    }
    if let Some(tmp) = saved {
        if local(&code[last].raw, 0x8b) != Some(slot)
            || local(&code[last + 1].raw, 0x3b) != Some(tmp)
        {
            return None;
        }
    } else if !cmp_constant(&code[last], slot, constant?) {
        return None;
    }
    for ins in &code[first..last] {
        if saved.is_some_and(|tmp| uses(ins, tmp)) {
            return None;
        }
        match ins.mnemonic.as_str() {
            "ret" | "retf" | "iret" | "ljmp" | "db" => return None,
            "lcall" if ins.far_call.is_none() => return None,
            "call" if (code[0].addr..exit).contains(&ins.branch_target?) => return None,
            m if m.starts_with('j') || m.starts_with("loop") => {
                code[first..=last].binary_search_by_key(&ins.branch_target?, |i| i.addr).ok()?;
            }
            _ => {}
        }
    }
    Some((slot, low, high, first, last, end))
}

/// Exclude only a contiguous suffix of saved bounds. The compiler
/// allocates these itself when the source has nonconstant upper bounds.
pub fn explicit_size(code: &[MInsn], locals: i64) -> i64 {
    let mut implicit = std::collections::BTreeSet::new();
    for (i, ins) in code.iter().enumerate() {
        if !matches!(ins.raw.first(), Some(0x8b | 0xa1)) { continue; }
        let Some((_, _, _, _, last, end)) = for_loop(&code[i..]).or_else(|| descending(&code[i..])) else { continue };
        let Some(tmp) = local(&code[i + last + 1].raw, 0x3b) else { continue };
        if !code[..i].iter().chain(&code[i + end..]).any(|op| uses(op, tmp)) {
            implicit.insert(-tmp);
        }
    }
    let mut size = locals;
    while implicit.contains(&size) { size -= 2; }
    size
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn decode(raw: &[u8]) -> Vec<MInsn> {
        disassemble_rs(raw, 0x100, &Default::default())
    }

    #[test]
    fn descending_requires_both_signed_exit_and_decrement() {
        let mut code = decode(b"\x8b\x46\x08\x05\x02\x00\x89\x86\xfc\xfe\x8b\x46\x08\
                    \x3b\x86\xfc\xfe\x7c\x15\x89\x86\xfe\xfe\xeb\x04\
                    \xff\x8e\xfe\xfe\x40\x8b\x86\xfe\xfe\x3b\x86\xfc\xfe\x75\xf1");
        assert!(descending(&code).is_some());
        assert!(for_loop(&code).is_none());
        code[8].raw[1] = 0x86;
        assert!(descending(&code).is_none());
    }

    #[test]
    fn computed_limit_and_wide_frame_slots() {
        let raw = b"\x8b\x46\x08\x05\x02\x00\x89\x86\xfc\xfe\x8b\x46\x08\
                    \x3b\x86\xfc\xfe\x7f\x15\x89\x86\xfe\xfe\xeb\x04\
                    \xff\x86\xfe\xfe\x40\x8b\x86\xfe\xfe\x3b\x86\xfc\xfe\x75\xf1";
        let mut code = decode(raw);
        assert_eq!(for_loop(&code), Some((-258, "A0008".into(), "A0008 + 2".into(), 9, 10, 13)));
        code[1].reloc = true;
        assert_eq!(for_loop(&code), None);
        let mut alias = raw.to_vec();
        alias.splice(3..6, [0x03, 0x86, 0xfc, 0xfe]);
        assert_eq!(for_loop(&decode(&alias)), None);
    }

    #[test]
    fn saved_upper_bound() {
        let raw = b"\x8b\x46\x04\x89\x46\xfa\xb8\x01\x00\x3b\x46\xfa\x7f\x14\
                    \x89\x46\xfe\xeb\x03\xff\x46\xfe\xff\x06\x3e\x00\
                    \x8b\x46\xfe\x3b\x46\xfa\x75\xf1";
        assert_eq!(for_loop(&decode(raw)), Some((-2, "1".into(), "A0004".into(), 8, 9, 12)));
        for (i, b) in [(5, 0xfe), (11, 0xfc), (13, 19), (18, 2), (21, 0xfc),
                       (28, 0xfa), (31, 0xfc), (33, 0xf2)] {
            let mut bad = *raw;
            bad[i] = b;
            assert_eq!(for_loop(&decode(&bad)), None);
        }
        let mut bad = *raw;
        // Explicit access to the hidden limit, or a jump into the step.
        bad[22..26].copy_from_slice(b"\xff\x46\xfa\x40");
        assert_eq!(for_loop(&decode(&bad)), None);
        bad[22..26].copy_from_slice(b"\xeb\xfb\x40\x40");
        assert_eq!(for_loop(&decode(&bad)), None);
    }

    #[test]
    fn dynamic_initial_variable_and_wide_limit() {
        let raw = b"\x8b\x46\x06\x3d\x90\x01\x7f\x15\x89\x46\xfe\xeb\x03\xff\x46\xfe\
                    \x8b\x46\xfe\xa3\x3e\x00\x81\x7e\xfe\x90\x01\x75\xf0";
        let mut code = decode(raw);
        assert_eq!(for_loop(&code), Some((-2, "A0006".into(), "400".into(), 6, 8, 10)));
        code[8].reloc = true;
        assert_eq!(for_loop(&code), None);
        let mut bad = *raw;
        bad[25] = 0x91;
        assert_eq!(for_loop(&decode(&bad)), None);
    }

    #[test]
    fn long_guard_and_back_edge() {
        let mut raw = b"\x8b\x46\x06\x3d\x08\x00\x7e\x03\xe9\x91\x00\
                        \x89\x46\xfe\xeb\x03\xff\x46\xfe".to_vec();
        raw.extend([0x40; 128]);
        raw.extend(b"\x83\x7e\xfe\x08\x74\x03\xe9\x74\xff");
        let code = decode(&raw);
        assert_eq!(for_loop(&code), Some((-2, "A0006".into(), "8".into(), 7, 135, 138)));
        assert_eq!(for_loop(&code[..137]), None);
        raw[6] = 0x7d;
        assert_eq!(for_loop(&decode(&raw)), None);
    }
}
