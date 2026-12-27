//! Recognize linked TP 5.5 Graph entry points independently of unit order.

use crate::s6::disassemble_rs;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const BGI: &[u8] = b"\x33BGI Error: Graphics not initialized (use InitGraph)\x20BGI Error:  Not in graphics mode";

// TP 5.5 GRAPH.TPU public bodies: name, byte length, RETF cleanup,
// first 128 bits of SHA-256 after address normalization.
const PUBLICS: &[(&str, usize, u8, &str)] = &[
    ("InitGraph", 732, 12, "23b54f45c46086dd5e6d976daa13b403"),
    ("CloseGraph", 206, 0, "15e16b4b0ca60316c52bbfb967b0ea52"),
    ("ClearDevice", 21, 0, "380036e72dfd62b63810a80634e86ec8"),
    ("SetViewPort", 151, 10, "0c78708a727438dc0edd2a7b622504c4"),
    ("Rectangle", 73, 8, "f958280936aaf6e4d7d4971760ff7388"),
    ("SetFillStyle", 45, 4, "2f33a07ce3b5d4d4525caab8e663b628"),
    ("PutImage", 187, 10, "e5aa830f826206a75f792dadda45a802"),
    ("Line", 26, 8, "035d3bf4d0df67a27a9a2b8c2966309b"),
    ("Bar", 26, 8, "64611ef72d52244a5d492abd35cacb60"),
    ("SetColor", 24, 2, "d4806884d9a8f89f2f610dec541088e8"),
    ("OutTextXY", 36, 8, "dc0754bd56e1e2d77eeeb722e55f4d0c"),
];

fn word(raw: &[u8]) -> u16 {
    u16::from_le_bytes([raw[0], raw[1]])
}

fn near_target(data: &[u8], call: usize) -> usize {
    (call + 3 + usize::from(word(&data[call + 1..]))) & 0xffff
}

// Number distinct link addresses in order of use. This retains repeated
// references but allows code, interface data and private data to move.
fn signature(data: &[u8], start: usize, len: usize) -> Option<String> {
    let body = data.get(start..start + len)?;
    let mut bytes = body.to_vec();
    let mut links = BTreeMap::new();
    let mut consumed = 0;
    for i in disassemble_rs(body, start as i64, &Default::default()) {
        let p = consumed;
        consumed += i.raw.len();
        let (kind, at, value) = match i.raw.as_slice() {
            [0xe8, _, _] => {
                let target = near_target(data, start + p);
                if target >= data.len() || (start..start + len).contains(&target) {
                    return None;
                }
                (0, 1, target as i64)
            }
            [0x9a, a, b, c, d] => {
                bytes[p + 3..p + 5].fill(0);
                (1, 1, u32::from_le_bytes([*a, *b, *c, *d]) as i64)
            }
            [0xa0..=0xa3 | 0xbf, _, _] => (2, 1, word(&body[p + 1..]) as i64),
            // InitGraph installs far pointers using MOV AX,offset; MOV DX,segment.
            [0xb8, _, _] if body.get(p + 3) == Some(&0xba) => (3, 1, word(&body[p + 1..]) as i64),
            [0xba, _, _] if p >= 3 && body[p - 3] == 0xb8 => (4, 1, word(&body[p + 1..]) as i64),
            [0xb8, _, _] if body.get(p + 3..p + 5) == Some(&[0x8c, 0xda]) => {
                (2, 1, word(&body[p + 1..]) as i64)
            }
            [0x81, 0xc7, _, _] => (2, 2, word(&body[p + 2..]) as i64),
            [0x03 | 0x0b | 0x3b | 0x80 | 0x89..=0x8b | 0xc4 | 0xc6 | 0xc7 | 0xff, mode, _, _, ..]
                if mode & 0xc7 == 6 || mode & 0xc7 == 0x85 => (2, 2, word(&body[p + 2..]) as i64),
            _ => continue,
        };
        let id = links.len() as u16;
        let addr = links.entry((kind, value)).or_insert(id);
        bytes[p + at..p + at + 2].copy_from_slice(&addr.to_le_bytes());
    }
    (consumed == len).then(|| format!("{:x}", Sha256::digest(bytes))[..32].to_owned())
}

// Both getters have the same body. SetViewPort's right and bottom checks
// independently establish the X and Y globals in that order.
fn dimensions(data: &[u8], x: u16, y: u16) -> Option<usize> {
    let getter = |b: &[u8], addr: u16| {
        b.starts_with(&[0x55, 0x89, 0xe5, 0x83, 0xec, 2, 0xa1])
            && word(&b[7..]) == addr
            && b[9..] == [0x89, 0x46, 0xfe, 0x8b, 0x46, 0xfe, 0x89, 0xec, 0x5d, 0xcb]
    };
    let mut hits = data.windows(38).enumerate()
        .filter(|(_, pair)| getter(&pair[..19], x) && getter(&pair[19..], y));
    let (offset, _) = hits.next()?;
    hits.next().is_none().then_some(offset)
}

/// Return unique, segment-relative public names in linked Graph code.
pub fn graph_names(data: &[u8]) -> BTreeMap<i64, &'static str> {
    let mut names = BTreeMap::new();
    if data.len() > 0x10000 || !data.windows(BGI.len()).any(|s| s == BGI) {
        return names;
    }
    let mut by_name = BTreeMap::new();
    for (start, frame) in data.windows(3).enumerate() {
        if !matches!(frame, [0x55, 0x89, 0xe5] | [0x55, 0x8b, 0xec]) {
            continue;
        }
        for &(name, len, pop, digest) in PUBLICS {
            let Some(b) = data.get(start..start + len) else { continue };
            let returns = if pop == 0 {
                b.ends_with(&[0x5d, 0xcb])
            } else {
                b.ends_with(&[0x5d, 0xca, pop, 0])
            };
            if returns && signature(data, start, len).as_deref() == Some(digest) {
                by_name.entry(name).and_modify(|v| *v = None).or_insert(Some(start));
            }
        }
    }
    for (&name, &entry) in &by_name {
        let Some(p) = entry else { continue };
        // Distinguish the driver clear operation from other wrappers that
        // also reset the current position. Rectangle calls Line four times.
        if name == "ClearDevice" {
            let driver = near_target(data, p + 4);
            if !matches!(data.get(driver..driver + 12),
                Some([0x55, 0x8b, 0xec, 0xbe, 4, 0, 0xff, 0x1e, _, _, 0x5d, 0xcb]))
            {
                continue;
            }
        }
        if name == "Rectangle" && by_name.get("Line") != Some(&Some(near_target(data, p + 16))) {
            continue;
        }
        if name == "SetViewPort" {
            let x = word(&data[p + 16..]);
            let y = word(&data[p + 39..]);
            if x.checked_add(2) != Some(y) {
                continue;
            }
            if let Some(at) = dimensions(data, x, y) {
                names.insert(at as i64, "GetMaxX");
                names.insert((at + 19) as i64, "GetMaxY");
            }
        }
        names.insert(p as i64, name);
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(driver: u16) -> Vec<u8> {
        let [lo, hi] = driver.to_le_bytes();
        vec![
            0x55, 0x8b, 0xec, 0x8b, 0x46, 12, 0x8b, 0x5e, 10, 0x8b, 0x4e, 8, 0x8b, 0x56, 6,
            0xbe, 12, 0, 0xff, 0x1e, lo, hi, 0x5d, 0xca, 8, 0,
        ]
    }

    #[test]
    fn dispatch_requires_graph_and_unique_matching_body() {
        for driver in [0x100, 0x4321] {
            let mut data = BGI.to_vec();
            data.extend([0; 7]);
            let p = data.len();
            data.extend(line(driver));
            assert_eq!(graph_names(&data).get(&(p as i64)), Some(&"Line"));
            assert!(graph_names(&data[p..]).is_empty());
            assert!(graph_names(&data[..data.len() - 1]).is_empty());
            data[p + 16] = 13;
            assert!(graph_names(&data).is_empty());
            data[p + 16] = 12;
            data.extend(line(driver));
            assert!(graph_names(&data).is_empty());
        }
    }

    #[test]
    fn getter_pair_must_agree_with_viewport_and_be_unique() {
        let getter = |addr: u8| [
            0x55, 0x89, 0xe5, 0x83, 0xec, 2, 0xa1, addr, 1, 0x89, 0x46, 0xfe, 0x8b, 0x46,
            0xfe, 0x89, 0xec, 0x5d, 0xcb,
        ];
        let mut data = [getter(4), getter(6)].concat();
        assert_eq!(dimensions(&data, 0x104, 0x106), Some(0));
        assert_eq!(dimensions(&data, 0x106, 0x104), None);
        assert_eq!(dimensions(&data, 0x204, 0x206), None);
        data.extend_from_within(..);
        assert_eq!(dimensions(&data, 0x104, 0x106), None);
    }
}
