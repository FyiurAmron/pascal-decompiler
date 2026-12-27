//! TP 5.5 Integer conditionals with two straight-line arms.

use crate::s6::MInsn;
use crate::tp55_if_test::condition;

// Find an exact boundary, including the end of the enclosing instruction slice.
fn boundary(code: &[MInsn], first: usize, target: i64) -> Option<usize> {
    let mut next = code.get(first.checked_sub(1)?)?.end();
    for (index, insn) in code.iter().enumerate().skip(first).take(512) {
        if insn.addr != next || insn.id == 0 || insn.raw.is_empty() {
            return None;
        }
        next = insn.end();
        if next >= target {
            let end = index + 1;
            return (next == target && code.get(end).is_none_or(|i| i.addr == target))
                .then_some(end);
        }
    }
    None
}

fn straight_line(insn: &MInsn, region: &std::ops::Range<i64>) -> bool {
    match (insn.raw.as_slice(), insn.reloc, insn.branch_target, insn.far_call) {
        ([0xe8, lo, hi], false, Some(target), None) => {
            let delta = i64::from(i16::from_le_bytes([*lo, *hi]));
            target == ((insn.end() + delta) & 0xffff) && !region.contains(&target)
        }
        ([0x9a, a, b, c, d], true, None, Some((seg, off))) => {
            off == i64::from(u16::from_le_bytes([*a, *b]))
                && seg == i64::from(u16::from_le_bytes([*c, *d]))
        }
        (_, false, None, None) => {
            let Some(op) = insn.mnemonic.split_ascii_whitespace().last() else { return false };
            !op.starts_with('j') && !op.starts_with("loop")
                && !matches!(op, "call" | "lcall" | "ljmp" | "ret" | "retf" | "iret"
                    | "hlt" | "int" | "int3" | "into")
        }
        _ => false,
    }
}

/// Return (then start, condition, then end, else start, else end). Indices
/// are relative to `code` and ends are exclusive. The caller must check for
/// entries from outside the conditional and validate each arm's statements.
pub fn branches(code: &[MInsn]) -> Option<(usize, String, usize, usize, usize)> {
    from_condition(code, condition(code)?)
}

pub fn from_condition(code: &[MInsn], (first, expression, otherwise): (usize, String, i64))
    -> Option<(usize, String, usize, usize, usize)>
{
    let alternate = boundary(code, first, otherwise)?;
    let last = alternate - 1;
    let jump = &code[last];
    if last == first || jump.reloc || jump.far_call.is_some() {
        return None;
    }
    let distance = match jump.raw.as_slice() {
        [0xeb, byte] => i64::from(*byte as i8),
        [0xe9, lo, hi] => i64::from(i16::from_le_bytes([*lo, *hi])),
        _ => return None,
    };
    let join = otherwise + distance;
    if distance <= 0 || join > 0xffff || jump.branch_target != Some(join) {
        return None;
    }
    let end = boundary(code, alternate, join)?;
    let region = code[0].addr..join;
    code[first..last].iter().chain(&code[alternate..end])
        .all(|insn| straight_line(insn, &region))
        .then_some((first, expression, last, alternate, end))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn decode(raw: &[u8]) -> Vec<MInsn> {
        disassemble_rs(raw, 0x100, &Default::default())
    }

    #[test]
    fn short_skip_and_join_at_slice_end() {
        let code = decode(&[
            0x83, 0x7e, 4, 1, 0x7d, 7,
            0xc7, 0x46, 0xfe, 2, 0, 0xeb, 5,
            0xc7, 0x46, 0xfe, 3, 0,
        ]);
        assert_eq!(branches(&code), Some((2, "A0004 < 1".into(), 3, 4, 5)));
        assert!(branches(&code[..4]).is_none());
    }

    #[test]
    fn near_skip_over_relocated_call_leaves_following_statement() {
        let raw = [
            0xa1, 8, 0, 0x3b, 0x46, 0xfe, 0x75, 6,
            0xe8, 0x15, 0xff, 0xe9, 5, 0,
            0x9a, 4, 0, 3, 0, 0x40,
        ];
        let code = disassemble_rs(&raw, 0x100, &[0x111].into_iter().collect());
        assert_eq!(branches(&code), Some((3, "G0008 = L0002".into(), 4, 5, 6)));
        assert!(branches(&decode(&raw)).is_none());
    }

    #[test]
    fn rejects_split_instructions_stale_targets_and_wrong_transfers() {
        let raw = [0x83, 0x7e, 4, 1, 0x75, 4, 0x31, 0xc0, 0xeb, 2, 0x31, 0xdb];
        let code = decode(&raw);
        assert!(branches(&code).is_some());
        for (index, value) in [(5, 3), (8, 0x74), (9, 1), (9, 0xfc), (9, 0)] {
            let mut changed = raw;
            changed[index] = value;
            assert!(branches(&decode(&changed)).is_none());
        }
        let mut changed = code.clone();
        changed[3].branch_target = Some(0x10b);
        assert!(branches(&changed).is_none());
        for index in 0..code.len() {
            let mut changed = code.clone();
            changed[index].reloc = true;
            assert!(branches(&changed).is_none());
        }
    }

    #[test]
    fn rejects_control_flow_inside_either_arm() {
        for (then_op, else_op) in [
            ([0x74, 2], [0x31, 0xc0]),
            ([0x31, 0xc0], [0xeb, 0xfa]),
            ([0xff, 0xe0], [0x31, 0xc0]),
            ([0x31, 0xc0], [0xc3, 0x40]),
        ] {
            let mut raw = vec![0x83, 0x7e, 4, 1, 0x75, 4];
            raw.extend(then_op);
            raw.extend([0xeb, 2]);
            raw.extend(else_op);
            assert!(branches(&decode(&raw)).is_none());
        }
    }
}
