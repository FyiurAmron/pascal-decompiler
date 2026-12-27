//! TP 5.5 links Crt's public routines as one part of CRT.OBJ. Match
//! the complete public run, including internal branches, before naming it.

use crate::s6::{disassemble_rs, MInsn};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

// From the TP 5.5 TURBO.TPL link of `uses Crt; begin end.`: hash
// TextMode through the end of AssignCrt with the normalization below.
const PUBLIC_LEN: usize = 492;
const DIGEST: &str = "bd86327f74adb03e6ac4e5be6e97644057b292fef5668180cb28034116427238";
const PUBLICS: [&str; 20] = [
    "TextMode", "Window", "ClrScr", "ClrEol", "InsLine", "DelLine", "GotoXY",
    "WhereX", "WhereY", "TextColor", "TextBackground", "LowVideo", "HighVideo",
    "NormVideo", "Delay", "Sound", "NoSound", "KeyPressed", "ReadKey", "AssignCrt",
];

// Keep the relative layout of Crt's data, including repeated references
// to the same variable. Only direct DS operands in the public run vary.
fn normalize(insn: &MInsn, data_base: &mut Option<u16>, bytes: &mut [u8]) {
    let word = match insn.raw.as_slice() {
        [0xa0 | 0xa2, _, _] => &mut bytes[1..3],
        [0x02 | 0x08 | 0x2a | 0x3a | 0x80 | 0x88..=0x8b | 0xc6, mode, _, _, ..]
            if mode & 0xc7 == 6 => &mut bytes[2..4],
        _ => return,
    };
    let addr = u16::from_le_bytes([word[0], word[1]]);
    word.copy_from_slice(&addr.wrapping_sub(*data_base.get_or_insert(addr)).to_le_bytes());
}

fn candidate(bytes: &[u8], start: usize) -> Option<BTreeMap<i64, &'static str>> {
    let code = disassemble_rs(bytes, start as i64, &Default::default());
    let mut canonical = bytes.to_vec();
    let mut data_base = None;
    let mut entries = BTreeMap::new();
    let mut next = true;
    let mut name = "";
    for insn in &code {
        let pos = insn.addr as usize - start;
        if next {
            name = *PUBLICS.get(entries.len())?;
            entries.insert(insn.addr, name);
        }
        // InsLine jumps into DelLine. Delay includes a near helper after
        // its far return; Sound starts after the helper's near return.
        next = match insn.mnemonic.as_str() {
            "jmp" => name == "InsLine",
            "retf" => name != "Delay",
            "ret" => name == "Delay",
            _ => false,
        };
        let raw = &mut canonical[pos..pos + insn.raw.len()];
        if let [0xc7, 0x45, 0x10, lo, hi] = insn.raw.as_slice() {
            // AssignCrt installs the open callback immediately after itself.
            if usize::from(u16::from_le_bytes([*lo, *hi])) != start + bytes.len() {
                return None;
            }
            raw[3..].fill(0);
        } else {
            normalize(insn, &mut data_base, raw);
        }
    }
    let digest = format!("{:x}", Sha256::digest(canonical));
    (entries.len() == PUBLICS.len() && next && digest == DIGEST).then_some(entries)
}

/// Return public entry names relative to the beginning of a linked code segment.
pub fn crt_names(data: &[u8]) -> BTreeMap<i64, &'static str> {
    if data.len() > 0x10000 {
        return BTreeMap::new();
    }
    let mut matches = data.windows(PUBLIC_LEN).enumerate()
        // TextMode starts with MOV BX,SP; MOV AX,SS:[BX+4].
        .filter(|(_, bytes)| bytes.starts_with(&[0x8b, 0xdc, 0x36, 0x8b, 0x47, 4]))
        .filter_map(|(start, bytes)| candidate(bytes, start));
    match (matches.next(), matches.next()) {
        (Some(names), None) => names,
        _ => BTreeMap::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_data_relationships_and_immediates() {
        fn normalized(address: u16, other: u16, mask: u8) -> Vec<u8> {
            let [a, b] = address.to_le_bytes();
            let [c, d] = other.to_le_bytes();
            let mut bytes = vec![0xa0, a, b, 0x80, 0x26, c, d, mask];
            let mut base = None;
            for insn in disassemble_rs(&bytes, 0, &Default::default()) {
                normalize(&insn, &mut base, &mut bytes[insn.addr as usize..insn.end() as usize]);
            }
            bytes
        }
        let expected = normalized(100, 92, 0xf0);
        assert_eq!(expected, normalized(900, 892, 0xf0));
        assert_ne!(expected, normalized(900, 893, 0xf0));
        assert_ne!(expected, normalized(900, 892, 0x70));
    }

    #[test]
    fn rejects_partial_or_unrelated_code() {
        let mut bytes = vec![0x90; PUBLIC_LEN];
        bytes[..6].copy_from_slice(&[0x8b, 0xdc, 0x36, 0x8b, 0x47, 4]);
        assert!(crt_names(&bytes[..PUBLIC_LEN - 1]).is_empty());
        assert!(crt_names(&bytes).is_empty());
    }
}
