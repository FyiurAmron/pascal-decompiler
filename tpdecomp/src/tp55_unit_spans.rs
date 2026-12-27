//! Checked TP 5.5 far routines at known unit entry points.

use std::collections::{BTreeSet, HashSet};

use crate::s6::{disassemble_rs, MInsn};
use crate::tp55_procs::Procedure;

/// Entries and fixups are offsets within this segment. Decode each interval
/// once and leave any literal pool following its return out of the routine.
pub fn routines(
    segment: &[u8], relocs: &HashSet<i64>, entries: &BTreeSet<i64>, system: i64, check: i64,
) -> Option<Vec<Procedure>> {
    if segment.len() > 0x10000 {
        return None;
    }
    let mut result = Vec::new();
    let mut starts = entries.iter().copied().peekable();
    while let Some(start) = starts.next() {
        let limit = starts.peek().copied().unwrap_or(segment.len() as i64);
        let bytes = segment.get(usize::try_from(start).ok()?..usize::try_from(limit).ok()?)?;
        let mut code = disassemble_rs(bytes, start, relocs);
        let last = code.iter().position(|op| matches!(op.raw.first(), Some(0xca | 0xcb)))?;
        code.truncate(last + 1);
        let [push, frame, size, call, rest @ .., restore, leave, ret] = code.as_slice() else {
            return None;
        };
        if push.raw != [0x55] || frame.raw != [0x89, 0xe5]
            || call.raw.first() != Some(&0x9a) || call.far_call != Some((system, check))
            || restore.raw != [0x89, 0xec] || leave.raw != [0x5d]
        {
            return None;
        }
        let locals = match size.raw.as_slice() {
            [0x31, 0xc0] => 0,
            [0xb8, lo, hi] => even_size(*lo, *hi)?,
            _ => return None,
        };
        let pop = match ret.raw.as_slice() {
            [0xcb] => 0,
            [0xca, lo, hi] => even_size(*lo, *hi)?,
            _ => return None,
        };
        let allocation = rest.first().map(|op| op.raw.as_slice());
        match (locals, allocation) {
            (0, Some([0x81 | 0x83, 0xec, ..])) => return None,
            (0, _) => {}
            (1..=127, Some([0x83, 0xec, n])) if i64::from(*n) == locals => {}
            (128.., Some([0x81, 0xec, lo, hi])) if i64::from(u16::from_le_bytes([*lo, *hi])) == locals => {}
            _ => return None,
        }
        let end = ret.end();
        let exit = restore.addr;
        // Check the precise word, including fixups straddling a boundary.
        if relocs.contains(&(start - 1)) || code.iter().any(|op| {
            let far = op.raw.first() == Some(&0x9a);
            (op.addr..op.end()).any(|at| relocs.contains(&at) != (far && at == op.addr + 3))
        }) {
            return None;
        }
        code.truncate(code.len() - 3);
        let first = if locals == 0 { 4 } else { 5 };
        code.drain(..first);
        validate_body(&code, exit)?;
        result.push(Procedure { start, end, locals, pop, code });
    }
    Some(result)
}

fn even_size(lo: u8, hi: u8) -> Option<i64> {
    let n = u16::from_le_bytes([lo, hi]);
    (n != 0 && n % 2 == 0).then_some(i64::from(n))
}

// Require all instructions and the common restore to be reachable. Only
// direct relocated far calls may leave the interval and return to it.
fn validate_body(code: &[MInsn], exit: i64) -> Option<()> {
    let mut seen = vec![false; code.len() + 1];
    let mut work = vec![0];
    while let Some(i) = work.pop() {
        if std::mem::replace(&mut seen[i], true) || i == code.len() {
            continue;
        }
        let op = &code[i];
        if op.id == 0 {
            return None;
        }
        match op.raw.as_slice() {
            [0x9a, _, _, _, _] => {}
            [0xe9, _, _] | [0xeb | 0x70..=0x7f | 0xe0..=0xe3, _] => {
                let target = op.branch_target?;
                work.push(if target == exit {
                    code.len()
                } else {
                    code.binary_search_by_key(&target, |ins| ins.addr).ok()?
                });
                if matches!(op.raw[0], 0xeb | 0xe9) {
                    continue;
                }
            }
            raw if falls_through(raw) => {}
            _ => return None,
        }
        work.push(i + 1);
    }
    seen.into_iter().all(|v| v).then_some(())
}

// Unlike far_pop, a statement span must also reject indirect and near
// calls. S6 does not supply branch targets behind instruction prefixes.
fn falls_through(mut raw: &[u8]) -> bool {
    while let [0x26 | 0x2e | 0x36 | 0x3e | 0xf2 | 0xf3, rest @ ..] = raw {
        raw = rest;
    }
    match raw {
        [0xff, mode, ..] => matches!((mode >> 3) & 7, 0 | 1 | 6),
        [0x0f | 0x64..=0x67 | 0x70..=0x7f | 0x9a | 0xc2 | 0xc3 | 0xca..=0xcf
            | 0xe0..=0xe3 | 0xe8..=0xeb | 0xf0 | 0xf1 | 0xf4, ..] => false,
        [0xc6 | 0xc7, 0xf8, ..] | [] => false,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &[u8] = b"\x55\x89\xe5\x31\xc0\x9a\x34\x12\x05\x00";
    const TAIL: &[u8] = b"\x89\xec\x5d\xcb";

    #[test]
    fn skips_literals_and_preserves_local_ips() {
        let mut bytes = [HEAD, b"\x74\x01\x40", TAIL, b"\x02\xca\xcb"].concat();
        let start = bytes.len() as i64;
        bytes.extend(b"\x55\x89\xe5\xb8\x00\x01\x9a\x34\x12\x05\x00\x81\xec\x00\x01");
        bytes.extend(b"\x9a\x01\x00\x07\x00\x89\xec\x5d\xca\x06\x00");
        let relocs = HashSet::from([8, start + 9, start + 18]);
        let entries = BTreeSet::from([0, start]);
        let found = routines(&bytes, &relocs, &entries, 5, 0x1234).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!((found[0].end, found[0].pop, found[0].locals), (17, 0, 0));
        assert_eq!(found[0].code[0].branch_target, Some(13));
        assert_eq!((found[1].start, found[1].locals, found[1].pop), (start, 256, 6));
        assert_eq!(found[1].code[0].addr, start + 15);
        assert_eq!(found[1].end, bytes.len() as i64);
        for at in [8, start + 9, start + 18] {
            let mut bad = relocs.clone();
            bad.remove(&at);
            bad.insert(at - 1);
            assert!(routines(&bytes, &bad, &entries, 5, 0x1234).is_none());
        }
    }

    #[test]
    fn rejects_wrong_frame_cleanup_and_split_entries() {
        let bytes = b"\x55\x89\xe5\xb8\x02\x00\x9a\x34\x12\x05\x00\x83\xec\x02\x89\xec\x5d\xca\x04\x00";
        let parse = |b: &[u8], entries: BTreeSet<i64>| routines(b, &[9].into(), &entries, 5, 0x1234);
        assert!(parse(bytes, [0].into()).unwrap()[0].code.is_empty());
        for (i, value) in [(7, 0), (9, 6), (13, 4), (14, 0), (17, 0xc2), (18, 3)] {
            let mut bad = *bytes;
            bad[i] = value;
            assert!(parse(&bad, [0].into()).is_none());
        }
        assert!(parse(bytes, [0, 18].into()).is_none());
        assert!(parse(bytes, [-1].into()).is_none());
    }

    #[test]
    fn rejects_invalid_transfers_and_stray_fixups() {
        for body in [
            &[0x74, 1, 0xb0, 1][..], &[0xeb, 1, 0x40], &[0xeb, 0xfe], &[0x75, 2],
            &[0xff, 0x16, 0, 0], &[0xe8, 0, 0], &[0xc3], &[0x9a, 0, 0, 1, 0],
            &[0x2e, 0xff, 0x27], &[0xf3, 0xcb], &[0x66, 0xc3], &[0xcd, 0x20],
        ] {
            let bytes = [HEAD, body, TAIL].concat();
            assert!(routines(&bytes, &[8].into(), &[0].into(), 5, 0x1234).is_none());
        }
        let bytes = [HEAD, b"\x40", TAIL].concat();
        for at in [0, 9, 10, 14] {
            assert!(routines(&bytes, &[8, at].into(), &[0].into(), 5, 0x1234).is_none());
        }
    }
}
