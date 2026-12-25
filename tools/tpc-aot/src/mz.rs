use crate::Image;
use std::collections::BTreeSet;

const HEADER_LEN: usize = 28;

/// Keep the declared load module unmodified. emu2 adds the load segment
/// at runtime; each relocation marks the first byte of a word to skip.
pub fn parse(data: &[u8]) -> Result<Image, String> {
    if data.len() < HEADER_LEN || &data[..2] != b"MZ" {
        return Err("missing or truncated MZ header".into());
    }
    let word = |at: usize| u16::from_le_bytes([data[at], data[at + 1]]);
    let last = usize::from(word(2));
    let pages = usize::from(word(4));
    // emu2 masks the page count to 11 bits. Reject ambiguous sizes.
    if !(1..=0x7ff).contains(&pages) || last >= 512 {
        return Err(format!("invalid MZ size: {pages} pages, last page {last}"));
    }
    let end = (pages - 1) * 512 + if last == 0 { 512 } else { last };
    let header = usize::from(word(8)) * 16;
    if header < HEADER_LEN || header >= end || end > data.len() {
        return Err("invalid MZ header size or truncated load module".into());
    }
    let code = &data[header..end];
    let cs = word(22);
    let ip = word(20);
    if usize::from(cs) * 16 + usize::from(ip) >= code.len() {
        return Err(format!("MZ entry {cs:04x}:{ip:04x} outside load module"));
    }

    let mut relocs = BTreeSet::new();
    let count = usize::from(word(6));
    if count != 0 {
        let start = usize::from(word(24));
        let limit = start + count * 4;
        if start < HEADER_LEN || limit > header {
            return Err("MZ relocation table outside header".into());
        }
        for at in (start..limit).step_by(4) {
            let offset = usize::from(word(at + 2)) * 16 + usize::from(word(at));
            if offset + 2 > code.len() {
                return Err(format!(
                    "MZ relocation word at {offset:#x} outside load module"
                ));
            }
            relocs.insert(offset);
        }
    }
    Ok(Image {
        code: code.to_vec(),
        cs,
        ip,
        relocs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(data: &mut [u8], at: usize, value: u16) {
        data[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn sample() -> Vec<u8> {
        let mut data = vec![0; 512 + 8];
        data[..2].copy_from_slice(b"MZ");
        put(&mut data, 2, 8);
        put(&mut data, 4, 2);
        put(&mut data, 6, 1);
        put(&mut data, 8, 2);
        put(&mut data, 20, 7);
        put(&mut data, 22, 30);
        put(&mut data, 24, 28);
        put(&mut data, 28, 6);
        put(&mut data, 30, 30);
        put(&mut data, 518, 0xabcd);
        data
    }

    #[test]
    fn keeps_last_word_and_excludes_trailing_data() {
        let mut data = sample();
        data.extend_from_slice(b"trailer");
        let image = parse(&data).unwrap();
        assert_eq!((image.cs, image.ip), (30, 7));
        assert_eq!(image.code, data[32..520]);
        assert_eq!(image.relocs, BTreeSet::from([486]));
    }

    #[test]
    fn full_page_without_relocations() {
        let mut data = sample();
        for (at, value) in [(2, 0), (4, 1), (6, 0), (22, 0), (24, 0)] {
            put(&mut data, at, value);
        }
        let image = parse(&data).unwrap();
        assert_eq!(image.code, data[32..512]);
        assert!(image.relocs.is_empty());
    }

    #[test]
    fn rejects_truncation_and_invalid_ranges() {
        let data = sample();
        for len in 0..data.len() {
            assert!(parse(&data[..len]).is_err());
        }
        for (at, value) in [
            (0, 0),
            (2, 512),
            (4, 0),
            (8, 1),
            (8, 33),
            (20, 8),
            (24, 26),
            (6, u16::MAX),
            (28, 7),
            (30, u16::MAX),
        ] {
            let mut bad = data.clone();
            put(&mut bad, at, value);
            assert!(parse(&bad).is_err(), "field {at} = {value}");
        }
    }
}
