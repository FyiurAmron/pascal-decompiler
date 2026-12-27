//! Corroborate the System stack check before removing TP 5.5 frame setup.

use crate::exe::{procedure_spans, MainCode};
use crate::s6::disassemble_rs;

/// Require independent checked frames with the same relocated System target.
/// Unchecked procedures may coexist with checked ones. A lone call, especially
/// after `xor ax,ax`, could instead be the first statement of an unchecked body.
pub fn stack_check(main: &MainCode) -> Option<i64> {
    let system = main.system_segment?;
    let mut target = None;
    let mut previous_end = 0;
    let mut count = 0;
    for (start, end) in procedure_spans(&main.pre_entry, 0x10000) {
        let bytes = main.pre_entry.get(start as usize..end as usize)?;
        if !bytes.starts_with(&[0x55, 0x89, 0xE5]) {
            continue;
        }
        let code = disassemble_rs(bytes, start, &main.pre_entry_relocs);
        let [_, _, setup, call, rest @ ..] = code.as_slice() else { continue };
        let size = match setup.raw.as_slice() {
            [0x31, 0xC0] => 0,
            [0xB8, lo, hi] if *lo != 0 || *hi != 0 => u16::from_le_bytes([*lo, *hi]),
            _ => continue,
        };
        let Some((segment, offset)) = call.far_call else { continue };
        if segment != system || call.raw.first() != Some(&0x9A) {
            continue;
        }
        let [body @ .., restore, pop, ret] = rest else { return None };
        if restore.raw != [0x89, 0xEC] || pop.raw != [0x5D]
            || !matches!(ret.raw.as_slice(), [0xC3 | 0xCB] | [0xC2 | 0xCA, _, _])
        {
            return None;
        }
        let allocation = body.first().map(|insn| insn.raw.as_slice());
        let header_end = match (size, allocation) {
            (0, Some([0x81 | 0x83, 0xEC, ..])) => return None,
            (0, _) => call.end(),
            (1..=127, Some([0x83, 0xEC, n])) if u16::from(*n) == size => call.end() + 3,
            (128.., Some([0x81, 0xEC, lo, hi])) if u16::from_le_bytes([*lo, *hi]) == size => call.end() + 4,
            _ => return None,
        };
        // Only the far segment may be relocated in the frame scaffolding.
        let fixup = call.addr + 3;
        if start < previous_end || size % 2 != 0 || target.is_some_and(|old| old != offset)
            || !main.pre_entry_relocs.contains(&fixup)
            || (start - 1..header_end).chain(restore.addr - 1..end)
                .any(|p| p != fixup && main.pre_entry_relocs.contains(&p))
        {
            return None;
        }
        previous_end = end;
        target = Some(offset);
        count += 1;
    }
    target.filter(|_| count >= 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> MainCode {
        MainCode {
            instructions: vec![],
            system_segment: Some(0x1234),
            pre_entry_relocs: [8, 23].into_iter().collect(),
            pre_entry: vec![
                0x55, 0x89, 0xE5, 0x31, 0xC0, 0x9A, 0x56, 0x04, 0x34, 0x12,
                0x89, 0xEC, 0x5D, 0xC3,
                0x55, 0x89, 0xE5, 0xB8, 0x00, 0x01, 0x9A, 0x56, 0x04, 0x34, 0x12,
                0x81, 0xEC, 0x00, 0x01, 0x89, 0xEC, 0x5D, 0xC2, 0x02, 0x00,
            ],
        }
    }

    #[test]
    fn corroborates_checked_frames_across_local_sizes() {
        let mut main = sample();
        main.pre_entry.extend([0x55, 0x89, 0xE5, 0x89, 0xEC, 0x5D, 0xC3]);
        assert_eq!(stack_check(&main), Some(0x456));
        main.pre_entry.splice(25..29, [0x83, 0xEC, 2]);
        main.pre_entry[18..20].copy_from_slice(&[2, 0]);
        assert_eq!(stack_check(&main), Some(0x456));
    }

    #[test]
    fn rejects_missing_or_inconsistent_evidence() {
        for index in [21, 23, 27] {
            let mut main = sample();
            main.pre_entry[index] ^= 2;
            assert_eq!(stack_check(&main), None);
        }
        let mut main = sample();
        main.pre_entry_relocs.remove(&23);
        main.pre_entry_relocs.insert(21);
        assert_eq!(stack_check(&main), None);
        main.pre_entry.truncate(14);
        assert_eq!(stack_check(&main), None);
    }

    #[test]
    fn two_matching_calls_do_not_override_a_conflict() {
        let mut main = sample();
        let next = main.pre_entry.len();
        main.pre_entry.extend_from_within(..14);
        main.pre_entry_relocs.insert(next as i64 + 8);
        main.pre_entry[next + 6] ^= 1;
        assert_eq!(stack_check(&main), None);
        main.pre_entry[next + 6] ^= 1;
        main.pre_entry_relocs.insert(27);
        assert_eq!(stack_check(&main), None);
    }
}
