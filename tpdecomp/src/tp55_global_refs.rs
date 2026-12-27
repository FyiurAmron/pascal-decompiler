//! Direct scalar storage used by TP 5.5 instructions.

use crate::{s5, s6::MInsn};
use std::collections::{BTreeMap, BTreeSet};

// S5's general census also accepts segment overrides and infers some
// widths from registers. Here require an explicit size and direct DS.
fn direct_operand(ins: &MInsn) -> Option<(i64, i64)> {
    let (size, address) = ins.op_str.split(", ").find_map(|op| op.split_once('['))?;
    let size = size.strip_suffix("ds:").unwrap_or(size);
    let width = match size {
        "byte ptr " => 1,
        "word ptr " => 2,
        "dword ptr " | "ptr " => 4,
        "qword ptr " => 8,
        "tbyte ptr " => 10,
        _ => return None,
    };
    let digits = address.strip_suffix(']')?;
    let offset = match digits.strip_prefix("0x") {
        Some(hex) => u16::from_str_radix(hex, 16).ok()?,
        None => digits.parse::<u16>().ok()?,
    };
    Some((i64::from(offset), width))
}

/// Infer storage widths, not signedness or the original Pascal type.
/// A conflicting reference invalidates every cell it overlaps, even if
/// that reference itself is excluded from the result.
pub fn globals(code: &[MInsn]) -> BTreeMap<i64, &'static str> {
    let mut candidates = BTreeSet::new();
    let mut blocked = BTreeSet::new();
    for ins in code {
        if ins.reloc {
            continue;
        }
        let Some((offset, width)) = direct_operand(ins) else {
            continue;
        };
        if width > 2
            || offset + width > 0x10000
            || matches!(ins.mnemonic.as_str(), "call" | "jmp" | "lcall" | "ljmp")
        {
            blocked.extend(offset..offset + width);
        } else {
            candidates.insert((offset, width));
        }
    }

    for offset in s5::real_cells(code, &[]) {
        blocked.extend(offset..offset + 6);
    }
    // A byte accessed by address may be the length of a string.
    // Use the encoded offset here: small addresses print in decimal and
    // are outside the hexadecimal pattern used by collect_ds_refs.
    for window in code.windows(3) {
        if let [[0xbf, lo, hi], [0x1e], [0x57]] = [
            window[0].raw.as_slice(),
            window[1].raw.as_slice(),
            window[2].raw.as_slice(),
        ] {
            let offset = i64::from(u16::from_le_bytes([*lo, *hi]));
            if candidates.contains(&(offset, 1)) {
                blocked.insert(offset);
            }
        }
    }

    let mut occupied = BTreeSet::new();
    for &(offset, width) in &candidates {
        for byte in offset..offset + width {
            if !occupied.insert(byte) {
                blocked.insert(byte);
            }
        }
    }
    candidates
        .into_iter()
        .filter(|&(offset, width)| blocked.range(offset..offset + width).next().is_none())
        .map(|(offset, width)| (offset, if width == 1 { "Byte" } else { "Integer" }))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn decode(raw: &[u8]) -> Vec<MInsn> {
        disassemble_rs(raw, 0, &Default::default())
    }

    #[test]
    fn repeated_and_adjacent_accesses_keep_their_widths() {
        let code = decode(&[
            0xa0, 5, 0, // mov al,[5]
            0xa2, 5, 0, // mov [5],al
            0xff, 6, 6, 0, // inc word [6]
            0x3e, 0xa1, 0x12, 0x80, // mov ax,ds:[8012h]
        ]);
        assert_eq!(
            globals(&code),
            BTreeMap::from([(5, "Byte"), (6, "Integer"), (0x8012, "Integer")])
        );
    }

    #[test]
    fn reject_all_sides_of_overlaps_and_wider_accesses() {
        let code = decode(&[
            0xa1, 0x10, 0, 0xa1, 0x11, 0, 0xa0, 0x12, 0, // chained overlap
            0xa0, 0x20, 0, 0xa1, 0x20, 0, // same start
            0xc4, 0x3e, 0x30, 0, 0xa1, 0x32, 0, // high half of LES
            0xa1, 0xff, 0xff, // crosses segment limit
        ]);
        assert!(globals(&code).is_empty());
    }

    #[test]
    fn ignore_other_segments_indexed_addresses_and_relocations() {
        let mut code = decode(&[
            0x26, 0xa1, 0x10, 0, 0x2e, 0xa0, 0x20, 0, 0x36, 0xa1, 0x30, 0,
            0x8b, 0x87, 0x40, 0, 0xa1, 0x50, 0,
        ]);
        code.last_mut().unwrap().reloc = true;
        assert!(globals(&code).is_empty());
    }

    #[test]
    fn decline_possible_string_length_passed_by_address() {
        let code = decode(&[0xc6, 6, 5, 0, 0, 0xbf, 5, 0, 0x1e, 0x57]);
        assert!(globals(&code).is_empty());
    }

    #[test]
    fn real_loads_and_indirect_calls_do_not_declare_integers() {
        let code = decode(&[
            0xa1, 0x10, 0, 0x8b, 0x1e, 0x12, 0, 0x8b, 0x16, 0x14, 0,
            0xff, 0x16, 0x20, 0,
        ]);
        assert!(globals(&code).is_empty());
    }
}
