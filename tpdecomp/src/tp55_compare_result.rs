//! Direct assignment of a TP 5.5 near function's AL or AX result.
use crate::s6::MInsn;
use std::collections::BTreeMap;

/// `results` must contain only parameterless functions. The caller checks
/// statement boundaries and that no other path enters the store.
pub fn call_result(
    code: &[MInsn], results: &BTreeMap<i64, &'static str>,
) -> Option<(usize, String)> {
    let [call, store, ..] = code else { return None };
    let &[0xe8, lo, hi] = call.raw.as_slice() else { return None };
    if call.reloc || store.reloc || call.far_call.is_some() || store.far_call.is_some()
        || store.branch_target.is_some() || !(0..=0xfffc).contains(&call.addr)
        || call.end() != store.addr || store.end() > 0x10000
    {
        return None;
    }
    let target = call.branch_target?;
    if target != (call.end() + i64::from(i16::from_le_bytes([lo, hi]))) & 0xffff
        || (call.addr..store.end()).contains(&target)
    {
        return None;
    }
    let (direct, framed, prefix) = match *results.get(&target)? {
        "Integer" => (0xa3, 0x89, 'G'),
        "Boolean" => (0xa2, 0x88, 'B'),
        _ => return None,
    };
    let destination = match *store.raw.as_slice() {
        [op, low, high] if op == direct => {
            let offset = u16::from_le_bytes([low, high]);
            format!("{prefix}{offset:04X}")
        }
        [op, 0x46, disp] if op == framed => frame_slot(i16::from(disp as i8), op == 0x89)?,
        [op, 0x86, low, high] if op == framed => {
            let disp = i16::from_le_bytes([low, high]);
            if i8::try_from(disp).is_ok() {
                return None;
            }
            frame_slot(disp, op == 0x89)?
        }
        _ => return None,
    };
    Some((2, format!("{destination} := P{target:04X};")))
}

fn frame_slot(disp: i16, word: bool) -> Option<String> {
    match disp {
        ..=-1 if !word || disp <= -2 => Some(format!("L{:04X}", disp.unsigned_abs())),
        4.. if disp % 2 == 0 => Some(format!("A{disp:04X}")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn decode(store: &[u8]) -> Vec<MInsn> {
        let mut bytes = vec![0xe8, 0xfd, 0xfe];
        bytes.extend_from_slice(store);
        disassemble_rs(&bytes, 0x1af, &Default::default())
    }

    #[test]
    fn result_stores() {
        for (ty, store, name) in [
            ("Integer", &[0xa3, 0x6a, 2][..], "G026A"),
            ("Boolean", &[0xa2, 0x6a, 2], "B026A"),
            ("Integer", &[0x89, 0x46, 0xfe], "L0002"),
            ("Boolean", &[0x88, 0x46, 0xff], "L0001"),
            ("Integer", &[0x89, 0x86, 0xfa, 0xfe], "L0106"),
            ("Boolean", &[0x88, 0x86, 0xf9, 0xfe], "L0107"),
            ("Integer", &[0x89, 0x46, 6], "A0006"),
            ("Boolean", &[0x88, 0x46, 4], "A0004"),
        ] {
            let code = decode(store);
            assert_eq!(call_result(&code, &BTreeMap::from([(0xaf, ty)])),
                Some((2, format!("{name} := P00AF;"))));
        }
    }

    #[test]
    fn declines_wrong_width_frame_links_and_other_uses() {
        let results = BTreeMap::from([(0xaf, "Integer")]);
        for store in [
            &[][..], &[0xa2, 1, 0], &[0x89, 0x46, 2], &[0x89, 0x46, 0xff],
            &[0x89, 0x56, 4], &[0x89, 0x42, 4], &[0x75, 2], &[0x50],
        ] {
            assert_eq!(call_result(&decode(store), &results), None);
        }
        let mut code = decode(&[0xa3, 1, 0]);
        assert_eq!(call_result(&code, &BTreeMap::new()), None);
        assert_eq!(call_result(&code, &BTreeMap::from([(0xaf, "Word")])), None);
        for index in 0..2 {
            code[index].reloc = true;
            assert_eq!(call_result(&code, &results), None);
            code[index].reloc = false;
        }
        code[0].raw[0] = 0xe9;
        assert_eq!(call_result(&code, &results), None);
    }
}
