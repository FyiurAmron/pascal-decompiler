//! Infer far-call cleanup from reachable 16-bit return instructions.

use crate::s6::{disassemble_rs, MInsn};
use std::collections::HashSet;

/// Return the common RETF immediate in bytes. Calls are assumed to return
/// normally, including BIOS keyboard services. Follow both sides of
/// conditional branches without entering callees or following skipped data.
/// Unknown exits invalidate the result.
pub fn far_pop(segment: &[u8], entry: i64) -> Option<i64> {
    const LIMIT: usize = 4096;
    if segment.len() > 0x10000 {
        return None;
    }
    let mut pending = vec![entry];
    let mut starts = HashSet::new();
    let mut covered = vec![false; segment.len()];
    let mut pop = None;
    let relocs = HashSet::new();
    while let Some(addr) = pending.pop() {
        if !starts.insert(addr) {
            continue;
        }
        if starts.len() > LIMIT {
            return None;
        }
        let at = usize::try_from(addr).ok()?;
        let tail = segment.get(at..)?;
        let code = disassemble_rs(&tail[..tail.len().min(15)], addr, &relocs);
        let insn = code.first()?;
        let span = covered.get_mut(at..at + insn.raw.len())?;
        if insn.id == 0 || span.contains(&true) {
            return None;
        }
        span.fill(true);
        let bytes = match insn.raw.as_slice() {
            [0xcb] => 0,
            [0xca, lo, hi] => i64::from(u16::from_le_bytes([*lo, *hi])),
            [0xeb, _] | [0xe9, _, _] => {
                pending.push(insn.branch_target?);
                continue;
            }
            [0x70..=0x7f | 0xe0..=0xe3, _] => {
                pending.push(insn.branch_target?);
                pending.push(insn.end());
                continue;
            }
            _ if falls_through(insn) => {
                pending.push(insn.end());
                continue;
            }
            _ => return None,
        };
        if pop.replace(bytes).is_some_and(|previous| previous != bytes) {
            return None;
        }
    }
    pop
}

fn falls_through(insn: &MInsn) -> bool {
    // S6 only supplies branch targets for unprefixed 8086 transfers.
    // Check behind segment/repeat prefixes for indirect jumps and returns.
    if insn.raw == [0xcd, 0x16] {
        return true;
    }
    let mut raw = insn.raw.as_slice();
    while let [0x26 | 0x2e | 0x36 | 0x3e | 0xf2 | 0xf3, rest @ ..] = raw {
        raw = rest;
    }
    match raw {
        [0xff, mode, ..] => !matches!((mode >> 3) & 7, 4 | 5),
        [0x0f | 0x64..=0x67 | 0x70..=0x7f | 0xc2 | 0xc3 | 0xca..=0xcf
            | 0xe0..=0xe3 | 0xe9..=0xeb | 0xf0 | 0xf1 | 0xf4, ..] => false,
        [0xc6 | 0xc7, 0xf8, ..] | [] => false,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_calls_and_unreachable_returns() {
        let code = [0xcb, 0xe8, 0xfc, 0xff, 0x9a, 0, 0, 1, 0, 0xeb, 1, 0xcb, 0xca, 6, 0];
        assert_eq!(far_pop(&code, 1), Some(6));
        assert_eq!(far_pop(&code, 0), Some(0));
    }

    #[test]
    fn checks_all_exits_including_loop_fallthrough() {
        let mut code = [0xe2, 0xfe, 0x75, 3, 0xca, 4, 0, 0xca, 4, 0];
        assert_eq!(far_pop(&code, 0), Some(4));
        code[8] = 2;
        assert_eq!(far_pop(&code, 0), None);
        assert_eq!(far_pop(&[0xeb, 0xfe], 0), None);
    }

    #[test]
    fn returning_keyboard_service_and_indirect_call() {
        assert_eq!(far_pop(&[0xb4, 1, 0xcd, 0x16, 0xff, 0x1f, 0xcb], 0), Some(0));
        assert_eq!(far_pop(&[0xcd, 0x20, 0xcb], 0), None);
    }

    #[test]
    fn near_jump_can_reach_an_earlier_shared_return() {
        assert_eq!(far_pop(&[0xca, 8, 0, 0xe9, 0xfa, 0xff], 3), Some(8));
        assert_eq!(far_pop(&[0xe9, 0xfa, 0xff], 0), None);
    }

    #[test]
    fn rejects_overlaps_and_unknown_exits() {
        for code in [
            &[0x75, 1, 0xb0, 0xcb, 0xcb][..],
            &[0x75, 1, 0xcb],
            &[0x75, 1, 0xcb, 0xc3],
            &[0x2e, 0xff, 0x27, 0xcb],
            &[0xea, 0, 0, 0, 0, 0xcb],
            &[0xca, 4],
        ] {
            assert_eq!(far_pop(code, 0), None, "{code:x?}");
        }
        assert_eq!(far_pop(&[0xcb], -1), None);
        assert_eq!(far_pop(&[0xcb], 1), None);
    }
}
