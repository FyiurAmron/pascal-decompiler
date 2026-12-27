//! Post-tested TP 5.5 loops with a direct Integer comparison.

use crate::s6::MInsn;
use crate::tp55_context::Facts;

fn target(ins: &MInsn) -> Option<i64> {
    let delta = match *ins.raw.as_slice() {
        [0x70..=0x7f | 0xeb, d] => i64::from(d as i8),
        [0xe9, lo, hi] => i64::from(i16::from_le_bytes([lo, hi])),
        _ => return None,
    };
    let dest = ins.end() + delta;
    (ins.branch_target == Some(dest)).then_some(dest)
}

fn closed(code: &[MInsn], test: usize, end: usize) -> bool {
    let start = code[0].addr;
    let after = code[end - 1].end();
    for ins in &code[..test] {
        match ins.raw.as_slice() {
            [0x9a, lo, hi, sl, sh] => {
                let pair = (i64::from(u16::from_le_bytes([*sl, *sh])),
                    i64::from(u16::from_le_bytes([*lo, *hi])));
                if !ins.reloc || ins.far_call != Some(pair) || ins.branch_target.is_some() {
                    return false;
                }
            }
            _ if ins.reloc || ins.far_call.is_some() || ins.id == 0 => return false,
            [0xe8, _, _] => {
                if !ins.branch_target.is_some_and(|t| !(start..after).contains(&t)) {
                    return false;
                }
            }
            [0x70..=0x7f | 0xeb | 0xe9, ..] => {
                // A case arm can jump to the first instruction of the test.
                let Some(t) = target(ins) else { return false };
                // Nested loops may branch back within the body, but
                // cannot restart the enclosing repeat or enter its test.
                if t <= start || code[..=test].binary_search_by_key(&t, |i| i.addr).is_err() {
                    return false;
                }
            }
            _ if ins.branch_target.is_some() || ins.mnemonic.starts_with('j')
                || ins.mnemonic.starts_with("loop") || ins.mnemonic.starts_with("ret")
                || matches!(ins.mnemonic.as_str(), "call" | "lcall" | "ljmp" | "iret" | "db") =>
            {
                return false;
            }
            _ => {}
        }
    }
    !code[end..].iter().any(|i| i.branch_target.is_some_and(|t| (start..after).contains(&t)))
}

// Return the conditional jump index and the exclusive loop end.
fn backedge(code: &[MInsn]) -> Option<(usize, usize)> {
    let first = code.first()?;
    // A counted loop's backedge lands on the step skipped at first entry.
    if matches!(first.raw.as_slice(), [0xfe | 0xff, m, ..] if m & 0x38 <= 8) {
        return None;
    }
    let mut next = first.addr;
    for (back, ins) in code.iter().take(4096).enumerate() {
        if !(0..=0xffff).contains(&next) || ins.addr != next || ins.raw.is_empty() {
            return None;
        }
        next = ins.end();
        if ins.branch_target != Some(first.addr) {
            continue;
        }
        if next > 0xffff || target(ins)? != first.addr {
            return None;
        }
        let long = ins.raw[0] == 0xe9;
        let branch = back.checked_sub(usize::from(long))?;
        let jump = &code[branch];
        if !matches!(jump.raw.as_slice(), [0x70..=0x7f, _])
            || long && target(jump)? != next
            || code[branch..=back].iter().any(|i| i.reloc || i.far_call.is_some())
        {
            return None;
        }
        return Some((branch, back + 1));
    }
    None
}

/// Recognize a short-circuit exit: the comparison skips the entire poll
/// when true. The caller checks incoming edges preceding the slice.
pub fn keyboard_loop(code: &[MInsn], ctx: &Facts) -> Option<(usize, String, usize)> {
    let (branch, end) = backedge(code)?;
    let poll = branch.checked_sub(2)?;
    let skip = poll.checked_sub(1)?;
    let (positive, _) = crate::tp55_keyboard::pressed(&code[poll..=branch], ctx)?;
    // JE repeats on a false result, or JNE skips a near backedge on true.
    if positive != (branch + 1 == end) || target(&code[skip])? != code[end - 1].end() {
        return None;
    }
    let last = skip.checked_sub(1)?;
    let test = match code[last].raw.first()? {
        0x81 | 0x83 => last,
        0x3b => last.checked_sub(1)?,
        _ => return None,
    };
    let (width, lhs, rhs) = crate::tp55_if_test::operands(&code[test..skip])?;
    let relation = relation(code[skip].raw[0] ^ 1)?;
    if test == 0 || test + width != skip
        || code[test..poll].iter().any(|i| i.reloc || i.far_call.is_some())
        || code[test..skip].iter().any(|i| i.branch_target.is_some())
        || !closed(code, test, end)
    {
        return None;
    }
    Some((test, format!("({lhs} {relation} {rhs}) or Crt.KeyPressed"), end))
}

fn relation(repeat_on: u8) -> Option<&'static str> {
    Some(match repeat_on {
        0x74 => "<>",
        0x75 => "=",
        0x7c => ">=",
        0x7d => "<",
        0x7e => ">",
        0x7f => "<=",
        _ => return None,
    })
}

/// Return the exclusive body end, exit condition and exclusive loop end.
/// The caller checks incoming edges preceding the slice and operand types.
pub fn repeat_loop(code: &[MInsn]) -> Option<(usize, String, usize)> {
    let (branch, end) = backedge(code)?;
    let op = code[branch].raw[0];
    let relation = relation(op ^ u8::from(branch + 1 != end))?;
    let last = branch.checked_sub(1)?;
    let test = match code[last].raw.first()? {
        0x80 if matches!(op, 0x74 | 0x75) => last,
        0x81 | 0x83 => last,
        0x3b => last.checked_sub(1)?,
        _ => return None,
    };
    let (width, lhs, rhs) = crate::tp55_if_test::operands(&code[test..branch])
        .or_else(|| crate::tp55_byte_test::operands(&code[test..branch]))?;
    if test == 0 || test + width != branch
        || code[test..branch].iter().any(|i| i.reloc || i.far_call.is_some() || i.branch_target.is_some())
        || !closed(code, test, end)
    {
        return None;
    }
    Some((test, format!("{lhs} {relation} {rhs}"), end))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(raw: &[u8]) -> Vec<MInsn> {
        crate::s6::disassemble_rs(raw, 0x100, &Default::default())
    }

    #[test]
    fn short_circuit_poll_requires_known_call_and_shared_exit() {
        let mut ctx = Facts::default();
        ctx.names.insert((2, 1), "KeyPressed");
        for (skip, tail) in [(9, &[0x74, 0xf0][..]), (12, &[0x75, 3, 0xe9, 0xed, 0xff])] {
            let mut raw = vec![0x90, 0x83, 0x7e, 0xfe, 3, 0x74, skip, 0x9a, 1, 0, 2, 0, 8, 0xc0];
            raw.extend(tail);
            let mut code = decode(&raw);
            assert!(keyboard_loop(&code, &ctx).is_none());
            code[3].reloc = true;
            assert_eq!(keyboard_loop(&code, &ctx),
                Some((1, "(L0002 = 3) or Crt.KeyPressed".into(), code.len())));
            assert!(keyboard_loop(&code, &Facts::default()).is_none());
            code[5].raw[0] ^= 1;
            assert!(keyboard_loop(&code, &ctx).is_none());
            code[5].raw[0] ^= 1;
            code[2].raw[1] -= 1;
            code[2].branch_target = Some(code.last().unwrap().end() - 1);
            assert!(keyboard_loop(&code, &ctx).is_none());
        }
    }

    #[test]
    fn byte_exit_with_nested_backedge() {
        let code = decode(&[0x90, 0x90, 0x75, 0xfd, 0x80, 0x7e, 0xf9, 1, 0x75, 0xf6]);
        assert_eq!(repeat_loop(&code), Some((3, "L0007 = 1".into(), 5)));
        let mut bad = code;
        bad[3].reloc = true;
        assert!(repeat_loop(&bad).is_none());
    }

    #[test]
    fn rejects_indirect_jump_while_exit_and_unexpected_relocation() {
        for head in [[0xff, 0xe0], [0x74, 6], [0xeb, 6]] {
            let raw = [head[0], head[1], 0x83, 0x7e, 0xfc, 0, 0x7e, 0xf8];
            assert_eq!(repeat_loop(&decode(&raw)), None);
        }
        let mut code = decode(&[0x9a, 1, 0, 2, 0, 0x83, 0x7e, 0xfc, 0, 0x7e, 0xf5]);
        assert_eq!(repeat_loop(&code), None);
        code[0].reloc = true;
        assert_eq!(repeat_loop(&code), Some((1, "L0004 > 0".into(), 3)));
        code[0].far_call = None;
        assert_eq!(repeat_loop(&code), None);
    }

    #[test]
    fn case_join_and_signed_exit() {
        let code = decode(&[0x90, 0xeb, 0, 0x83, 0x3e, 0x20, 0, 0xff, 0x7e, 0xf6, 0x90]);
        assert_eq!(repeat_loop(&code), Some((2, "G0020 > -1".into(), 4)));
    }

    #[test]
    fn long_exit_skips_near_backedge() {
        let mut raw = vec![0x90; 128];
        raw.extend([0x8b, 0x46, 0xfc, 0x3b, 0x46, 4, 0x7c, 3, 0xe9, 0x75, 0xff]);
        assert_eq!(repeat_loop(&decode(&raw)), Some((128, "L0004 < A0004".into(), 132)));
        raw[135] = 2;
        assert_eq!(repeat_loop(&decode(&raw)), None);
    }

    #[test]
    fn rejects_step_crossings_and_invalid_test() {
        let tail = [0x83, 0x7e, 0xfe, 4, 0x75, 0xf7];
        for head in [[0xff, 0x46, 0xfe], [0x90, 0xeb, 1], [0x90, 0xeb, 6], [0x90, 0xeb, 0xfc]] {
            assert_eq!(repeat_loop(&decode(&[&head[..], &tail].concat())), None);
        }
        let mut code = decode(&[0x90, 0x83, 0x7e, 0xfe, 4, 0x75, 0xf9, 0xeb, 0xf8]);
        assert_eq!(repeat_loop(&code), None);
        code.pop();
        assert_eq!(repeat_loop(&code), Some((1, "L0002 = 4".into(), 3)));
        code[1].reloc = true;
        assert_eq!(repeat_loop(&code), None);
        code[1].reloc = false;
        code[2].raw[1] = 0xfa;
        assert_eq!(repeat_loop(&code), None);
    }
}
