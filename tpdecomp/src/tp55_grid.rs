//! Two-dimensional Integer array accesses in TP 5.5.

use crate::s1a::index_di_load;
use crate::s6::MInsn;
use crate::tp55_context::{Facts, word};

fn straight(code: &[MInsn]) -> bool {
    code.iter().all(|i| !i.reloc && i.branch_target.is_none())
        && code.windows(2).all(|p| p[0].end() == p[1].addr)
}

// TP computes the second index in AX first. The displacement on the
// subsequent memory instruction already includes both lower-bound biases.
// Return the address instruction count, Pascal indices and row stride in bytes.
pub(crate) fn indices(code: &[MInsn]) -> Option<(usize, String, u16)> {
    let (mut n, mut col) = word(code)?;
    match code.get(n)?.raw.as_slice() {
        [0x40] => {
            col.push_str(" + 1");
            n += 1;
        }
        [0x48] => {
            col.push_str(" - 1");
            n += 1;
        }
        _ => {}
    }
    let [double, load, scale, shift, add, ..] = code.get(n..)? else {
        return None;
    };
    if double.raw != [0xd1, 0xe0] || add.raw != [0x03, 0xf8] || !straight(&code[..n + 5]) {
        return None;
    }
    let (kind, offset) = index_di_load(load)?;
    let prefix = match kind {
        "global" if offset < 0xffff => 'G',
        "local" if offset >= 2 => 'L',
        "param" if offset >= 4 => 'A',
        _ => return None,
    };
    let stride = match (scale.raw.as_slice(), shift.raw.as_slice()) {
        ([0xd1, 0xe7], [0xd1, 0xe7]) => 4,
        ([0xb1, bits @ 3..=15], [0xd3, 0xe7]) => 1u16 << bits,
        _ => return None,
    };
    Some((n + 5, format!("{prefix}{offset:04X},{col}"), stride))
}

fn cell(lo: u8, hi: u8, indices: &str) -> String {
    format!("Grid{:04X}[{indices}]", u16::from_le_bytes([lo, hi]))
}

/// Read a grid element into AX. The caller checks declarations and incoming edges.
pub fn expression(code: &[MInsn]) -> Option<(usize, String)> {
    let (n, pair, _) = indices(code)?;
    let [0x8b, 0x85, lo, hi] = *code.get(n)?.raw.as_slice() else {
        return None;
    };
    straight(&code[..=n]).then(|| (n + 1, cell(lo, hi, &pair)))
}

// The source of a variable store is saved in DX while AX computes
// the address. Loads into AX instead end with a scalar store from AX.
fn scalar(raw: &[u8], load_dx: bool) -> Option<String> {
    let disp = match (load_dx, raw) {
        (false, &[0xa3, lo, hi]) | (true, &[0x8b, 0x16, lo, hi]) => {
            let offset = u16::from_le_bytes([lo, hi]);
            return (offset != u16::MAX).then(|| format!("G{offset:04X}"));
        }
        (false, &[0x89, 0x46, d]) | (true, &[0x8b, 0x56, d]) => i16::from(d as i8),
        (false, &[0x89, 0x86, lo, hi]) | (true, &[0x8b, 0x96, lo, hi]) => {
            i16::from_le_bytes([lo, hi])
        }
        _ => return None,
    };
    match disp {
        ..=-2 => Some(format!("L{:04X}", disp.unsigned_abs())),
        4.. => Some(format!("A{disp:04X}")),
        _ => None,
    }
}

fn assignment(code: &[MInsn]) -> Option<(usize, String)> {
    let saved = scalar(&code.first()?.raw, true);
    let start = usize::from(saved.is_some());
    let (count, pair, _) = indices(&code[start..])?;
    let n = start + count;
    let (end, dst, src) = match (saved, code.get(n)?.raw.as_slice()) {
        (Some(src), &[0x89, 0x95, lo, hi]) => (n + 1, cell(lo, hi, &pair), src),
        (None, &[0xc7, 0x85, lo, hi, a, b]) => {
            (n + 1, cell(lo, hi, &pair), i16::from_le_bytes([a, b]).to_string())
        }
        (None, &[0x31, 0xc0]) => {
            let [0x89, 0x85, lo, hi] = *code.get(n + 1)?.raw.as_slice() else {
                return None;
            };
            (n + 2, cell(lo, hi, &pair), "0".into())
        }
        (None, &[0x8b, 0x85, lo, hi]) => {
            let dst = scalar(&code.get(n + 1)?.raw, false)?;
            (n + 2, dst, cell(lo, hi, &pair))
        }
        _ => return None,
    };
    straight(&code[..end]).then(|| (end, format!("{dst} := {src};")))
}

pub fn statement(code: &[MInsn], _ctx: &Facts) -> Option<(usize, String)> {
    assignment(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn access(before: &[u8], after: &[u8]) -> Vec<MInsn> {
        let address = [
            0x8b, 0x46, 0xfc, 0xd1, 0xe0, 0x8b, 0x7e, 6, 0xb1, 4, 0xd3, 0xe7, 3, 0xf8,
        ];
        disassemble_rs(&[before, &address, after].concat(), 0, &Default::default())
    }

    #[test]
    fn reads_and_stores_preserve_index_order() {
        let load = access(&[], &[0x8b, 0x85, 0x34, 0x12, 0xa3, 0x20, 1]);
        assert_eq!(indices(&load).unwrap().2, 16);
        assert_eq!(expression(&load), Some((7, "Grid1234[A0006,L0004]".into())));
        assert_eq!(
            assignment(&load),
            Some((8, "G0120 := Grid1234[A0006,L0004];".into()))
        );
        let store = access(&[0x8b, 0x56, 4], &[0x89, 0x95, 0x34, 0x12]);
        assert_eq!(
            assignment(&store),
            Some((8, "Grid1234[A0006,L0004] := A0004;".into()))
        );
    }

    #[test]
    fn constant_stores() {
        let zero = access(&[], &[0x31, 0xc0, 0x89, 0x85, 0x34, 0x12]);
        assert_eq!(
            assignment(&zero),
            Some((8, "Grid1234[A0006,L0004] := 0;".into()))
        );
        let neg = access(&[], &[0xc7, 0x85, 0x34, 0x12, 0xfe, 0xff]);
        assert_eq!(
            assignment(&neg),
            Some((7, "Grid1234[A0006,L0004] := -2;".into()))
        );
    }

    #[test]
    fn two_shifts_scale_the_first_index_by_four() {
        let code = disassemble_rs(
            &[
                0xa1, 0x20, 1, 0x48, 0xd1, 0xe0, 0x8b, 0x3e, 0x22, 1,
                0xd1, 0xe7, 0xd1, 0xe7, 3, 0xf8, 0x8b, 0x85, 0x34, 0x12,
            ],
            0,
            &Default::default(),
        );
        assert_eq!(indices(&code).unwrap().2, 4);
        assert_eq!(expression(&code), Some((8, "Grid1234[G0122,G0120 - 1]".into())));
        assert!(assignment(&code).is_none());
    }

    #[test]
    fn rejects_bad_scale_wrong_register_and_broken_spans() {
        let mut code = access(&[], &[0x8b, 0x85, 1, 2, 0x8b, 0x56, 4]);
        assert!(assignment(&code).is_none());
        assert!(expression(&code[..6]).is_none());
        code[3].raw[1] = 16;
        assert!(expression(&code).is_none());
        code[3].raw[1] = 4;
        code[6].reloc = true;
        assert!(expression(&code).is_none());
        code[6].reloc = false;
        code[2].addr += 1;
        assert!(expression(&code).is_none());
    }
}
