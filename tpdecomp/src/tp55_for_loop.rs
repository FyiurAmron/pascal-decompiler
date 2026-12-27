//! Constant-bound TP 5.5 local Integer loops.

use crate::s6::MInsn;

// Match only unprefixed [bp+disp] words. The caller supplies the ModRM
// register bits and checks the remaining bytes for the immediate, if any.
fn local(ins: &MInsn, reg: u8) -> Option<(i64, &[u8])> {
    if ins.reloc {
        return None;
    }
    let (disp, rest) = match ins.raw.get(1..)? {
        [m, d, rest @ ..] if *m == (0x46 | reg) => (*d as i8 as i64, rest),
        [m, lo, hi, rest @ ..] if *m == (0x86 | reg) => {
            (i16::from_le_bytes([*lo, *hi]) as i64, rest)
        }
        _ => return None,
    };
    (disp <= -2).then_some((disp, rest))
}

// A long back edge is JE past a near JMP instead of a short JNE.
fn loop_end(code: &[MInsn], cmp: usize, step: i64) -> Option<usize> {
    let branch = code.get(cmp + 1)?;
    if branch.reloc {
        return None;
    }
    match branch.raw.as_slice() {
        [0x75, _] if branch.branch_target == Some(step) => Some(cmp + 2),
        [0x74, 3] => {
            let back = code.get(cmp + 2)?;
            (!back.reloc
                && matches!(back.raw.as_slice(), [0xe9, _, _])
                && branch.branch_target == Some(back.end())
                && back.branch_target == Some(step))
            .then_some(cmp + 3)
        }
        _ => None,
    }
}

// Branches inside the body can reach its trailing comparison, but cannot
// bypass it or enter the increment. Check incoming edges visible in this slice.
fn closed(code: &[MInsn], first: usize, cmp: usize, end: usize) -> bool {
    let body = &code[first..=cmp];
    let inside = code[0].addr + 1..code[end - 1].end();
    for ins in &code[first..cmp] {
        match ins.mnemonic.as_str() {
            "ret" | "retf" | "iret" | "ljmp" | "db" => return false,
            "lcall" if ins.far_call.is_none() => return false,
            "call" => {
                if ins.branch_target.is_none_or(|t| inside.contains(&t) || t == code[0].addr) {
                    return false;
                }
            }
            m if m.starts_with('j') || m.starts_with("loop") => {
                if !ins.branch_target.is_some_and(|t| {
                    body.binary_search_by_key(&t, |i| i.addr).is_ok()
                }) {
                    return false;
                }
            }
            _ => {}
        }
    }
    !code[end..]
        .iter()
        .any(|i| i.branch_target.is_some_and(|t| inside.contains(&t)))
}

/// Return (signed BP displacement, initial value, final value, body start,
/// body end, loop end). Indices are relative to `code` and ends exclusive.
/// A descending loop requires a strictly greater initial value. The caller
/// checks counter aliases and incoming branches preceding this slice.
pub fn for_loop(code: &[MInsn]) -> Option<(i64, i64, i64, usize, usize, usize)> {
    let init = code.first()?;
    let (slot, low, skip) = match init.raw.as_slice() {
        [0xc7, ..] => {
            let (slot, [lo, hi]) = local(init, 0)? else { return None };
            (slot, i16::from_le_bytes([*lo, *hi]) as i64, 1)
        }
        [0x31, 0xc0] if !init.reloc => {
            let store = code.get(1)?;
            let (slot, []) = local(store, 0)? else { return None };
            if store.raw[0] != 0x89 {
                return None;
            }
            (slot, 0, 2)
        }
        _ => return None,
    };
    let jump = code.get(skip)?;
    let step = code.get(skip + 1)?;
    let first = skip + 2;
    if jump.reloc
        || !matches!(jump.raw.as_slice(), [0xeb, _])
        || jump.branch_target != Some(step.end())
        || step.raw.first() != Some(&0xff)
    {
        return None;
    }
    let down = local(step, 8) == Some((slot, &[]));
    if !down && local(step, 0) != Some((slot, &[])) {
        return None;
    }
    for (cmp, ins) in code.iter().enumerate().skip(first) {
        let Some((disp, imm)) = local(ins, 0x38) else { continue };
        if disp != slot {
            continue;
        }
        let high = match (ins.raw[0], imm) {
            (0x83, [b]) => *b as i8 as i64,
            (0x81, [lo, hi]) => i16::from_le_bytes([*lo, *hi]) as i64,
            _ => continue,
        };
        let Some(end) = loop_end(code, cmp, step.addr) else { continue };
        if down != (low > high)
            || code[..end].windows(2).any(|w| w[0].end() != w[1].addr)
            || !closed(code, first, cmp, end)
        {
            return None;
        }
        return Some((slot, low, high, first, cmp, end));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn decode(bytes: &[u8]) -> Vec<MInsn> {
        disassemble_rs(bytes, 0x100, &Default::default())
    }

    #[test]
    fn signed_bounds_and_direction() {
        let mut raw = *b"\xc7\x46\xfe\xfd\xff\xeb\x03\xff\x46\xfe\x40\x83\x7e\xfe\xff\x75\xf6";
        assert_eq!(for_loop(&decode(&raw)), Some((-2, -3, -1, 3, 4, 6)));
        raw[8] = 0x4e;
        assert_eq!(for_loop(&decode(&raw)), None);
        raw[3..5].copy_from_slice(&5i16.to_le_bytes());
        assert_eq!(for_loop(&decode(&raw)), Some((-2, 5, -1, 3, 4, 6)));
    }

    #[test]
    fn zero_init_empty_body() {
        let code = decode(b"\x31\xc0\x89\x46\xfc\xeb\x03\xff\x46\xfc\x83\x7e\xfc\x64\x75\xf7");
        assert_eq!(for_loop(&code), Some((-4, 0, 100, 4, 4, 6)));
    }

    #[test]
    fn nested_loop_ends_at_outer_comparison() {
        let mut raw = b"\xc7\x46\xfe\x01\x00\xeb\x03\xff\x46\xfe".to_vec();
        raw.extend(b"\x31\xc0\x89\x46\xfc\xeb\x03\xff\x46\xfc\x83\x7e\xfc\x64\x75\xf7");
        raw.extend(b"\x83\x7e\xfe\x06\x75\xe7");
        let code = decode(&raw);
        assert_eq!(for_loop(&code), Some((-2, 1, 6, 3, 9, 11)));
        assert_eq!(for_loop(&code[3..]), Some((-4, 0, 100, 4, 4, 6)));
    }

    #[test]
    fn long_branch_and_wide_displacement() {
        let mut raw = b"\xc7\x86\xfe\xfe\x01\x00\xeb\x04\xff\x86\xfe\xfe".to_vec();
        raw.extend([0x40; 128]);
        raw.extend(b"\x81\xbe\xfe\xfe\x90\x01\x74\x03\xe9\x71\xff");
        let code = decode(&raw);
        assert_eq!(for_loop(&code), Some((-258, 1, 400, 3, 131, 134)));
        assert_eq!(for_loop(&code[..133]), None);
    }

    #[test]
    fn rejects_wrong_slot_relocation_and_crossing_edges() {
        let raw = b"\xc7\x46\xfe\x01\x00\xeb\x03\xff\x46\xfe\x75\x00\x83\x7e\xfe\x06\x75\xf5";
        let code = decode(raw);
        assert!(for_loop(&code).is_some());
        for (i, b) in [(2, 4), (6, 2), (9, 0xfc), (11, 1), (14, 0xfc), (17, 0xf6)] {
            let mut bad = *raw;
            bad[i] = b;
            assert_eq!(for_loop(&decode(&bad)), None);
        }
        let mut incoming = raw.to_vec();
        incoming.extend(b"\xeb\xf6");
        assert_eq!(for_loop(&decode(&incoming)), None);
        let mut relocated = code;
        relocated[4].reloc = true;
        assert_eq!(for_loop(&relocated), None);
    }
}
