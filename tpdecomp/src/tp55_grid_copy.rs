//! TP 5.5 keeps a grid element in DX while evaluating the destination.

use crate::s6::MInsn;
use crate::tp55_context::Facts;

/// Present the final DX transfer as an AX load to the shared grid reader.
/// Limit the index calculation to registers that preserve the saved word.
fn operand(code: &[MInsn], opcode: u8) -> Option<(usize, String)> {
    let adjustment = match code.get(1)?.raw.as_slice() {
        [0x40] => " + 1",
        [0x48] => " - 1",
        _ => "",
    };
    let end = 6 + usize::from(!adjustment.is_empty());
    let part = code.get(..=end)?;
    let [op, 0x95, lo, hi] = *part[end].raw.as_slice() else { return None };
    if op != opcode || part[end].mnemonic != "mov"
        || part.iter().any(|i| i.reloc || i.branch_target.is_some() || i.far_call.is_some())
        || part.windows(2).any(|w| w[0].end() != w[1].addr)
        || part[end - 5].raw != [0xd1, 0xe0]
        || !matches!(part[end - 3].raw.as_slice(), [0xb1, 1..=15])
        || part[end - 2].raw != [0xd3, 0xe7]
        || part[end - 1].raw != [0x03, 0xf8]
    {
        return None;
    }
    // INC/DEC AX adjusts the second index before the element-size shift.
    // Keep the synthetic load contiguous for the unadjusted grid decoder.
    let mut first = part[0].clone();
    first.addr += (end - 6) as i64;
    let mut load = Vec::with_capacity(7);
    load.push(first);
    load.extend_from_slice(&part[end - 5..end]);
    load.push(MInsn::from_text(
        part[end].addr, vec![0x8b, 0x85, lo, hi], "mov",
        format!("ax, word ptr [di + {:#x}]", u16::from_le_bytes([lo, hi])), None,
    ));
    let (used, text) = crate::tp55_grid::expression(&load)?;
    if used != load.len() {
        return None;
    }
    let cell = text.strip_suffix(']')?;
    Some((part.len(), format!("{cell}{adjustment}]")))
}

fn copy(code: &[MInsn]) -> Option<(usize, String)> {
    let (read, source) = operand(code, 0x8b)?;
    if code[read - 1].end() != code.get(read)?.addr {
        return None;
    }
    let (write, target) = operand(&code[read..], 0x89)?;
    Some((read + write, format!("{target} := {source};")))
}

/// The listing driver checks incoming branches into the matched prefix.
pub fn statement(code: &[MInsn], _ctx: &Facts) -> Option<(usize, String)> {
    copy(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn sample(shift: &[u8]) -> Vec<MInsn> {
        let mut bytes = Vec::new();
        for (op, disp) in [(0x8b, 0x20), (0x89, 0x60)] {
            bytes.extend([0x8b, 0x46, 0xfa]);
            if op == 0x89 {
                bytes.extend_from_slice(shift);
            }
            bytes.extend([
                0xd1, 0xe0, 0x8b, 0x7e, 0xfc, 0xb1, 4, 0xd3, 0xe7, 0x03, 0xf8, op, 0x95, disp, 1,
            ]);
        }
        disassemble_rs(&bytes, 0, &Default::default())
    }

    #[test]
    fn reads_before_recomputing_address() {
        for (shift, suffix) in [(&[][..], ""), (&[0x48][..], "-1"), (&[0x40][..], "+1")] {
            let code = sample(shift);
            let (used, text) = copy(&code).unwrap();
            assert_eq!(used, code.len());
            let expected = format!("Grid0160[L0004,L0006{suffix}]:=Grid0120[L0004,L0006];");
            assert_eq!(text.replace(' ', ""), expected);
        }
    }

    #[test]
    fn requires_uninterrupted_dx_transfer() {
        let code = sample(&[]);
        assert!(copy(&code[..13]).is_none());
        for n in 0..code.len() {
            let mut bad = code.clone();
            bad[n].reloc = true;
            assert!(copy(&bad).is_none());
        }
        let mut bad = code.clone();
        bad[7].addr += 1;
        assert!(copy(&bad).is_none());
        let mut bad = code.clone();
        bad[9].branch_target = Some(0);
        assert!(copy(&bad).is_none());
        for n in [6, 13] {
            let mut bad = code.clone();
            bad[n].raw[1] = 0x85;
            assert!(copy(&bad).is_none());
        }
        assert!(copy(&sample(&[0x42])).is_none());
    }
}
