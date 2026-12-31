//! NE addresses use logical segment numbers, not runtime selectors.
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub(super) struct Image {
    pub cs: i64,
    pub ip: i64,
    pub ds: i64,
    pub segments: BTreeMap<i64, Segment>,
    pub imports: BTreeMap<(i64, i64), String>,
}

pub(super) struct Segment {
    pub code: Vec<u8>,
    pub data: bool,
    pub mem: i64,
    pub relocs: HashSet<i64>,
    pub targets: BTreeSet<i64>,
}

fn word(bytes: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn header(raw: &[u8]) -> Option<&[u8]> {
    if !raw.starts_with(b"MZ") || word(raw, 0x18)? < 0x40 {
        return None;
    }
    let at = u32::from_le_bytes(raw.get(60..64)?.try_into().ok()?) as usize;
    raw.get(at..).filter(|h| h.starts_with(b"NE"))
}

fn module(h: &[u8], index: usize) -> Option<&[u8]> {
    if !(1..=word(h, 30)?).contains(&index) {
        return None;
    }
    let name = word(h, 42)? + word(h, word(h, 40)? + 2 * (index - 1))?;
    h.get(name + 1..name + 1 + *h.get(name)? as usize)
}

pub fn is_protected(raw: &[u8]) -> bool {
    header(raw).is_some_and(|h| {
        (1..=word(h, 30).unwrap_or(0))
            .any(|i| module(h, i).is_some_and(|name| name.eq_ignore_ascii_case(b"RTM")))
    })
}

fn size(n: usize) -> usize {
    if n == 0 { 65536 } else { n }
}

pub(super) fn parse(raw: &[u8]) -> Result<Image, String> {
    let h = header(raw).filter(|h| h.len() >= 64).ok_or("missing NE header")?;
    let mut image = Image {
        cs: word(h, 22).unwrap() as i64,
        ip: word(h, 20).unwrap() as i64,
        ds: word(h, 14).unwrap() as i64,
        segments: BTreeMap::new(),
        imports: BTreeMap::new(),
    };
    let count = word(h, 28).unwrap();
    let shift = word(h, 50).unwrap();
    if shift > 16 || count >= 0x8000 || image.ds > count as i64 {
        return Err("invalid NE segment header".into());
    }
    let start = word(h, 34).unwrap();
    let table = h.get(start..start + 8 * count).ok_or("short NE segment table")?;
    let mut pending = Vec::new();
    let mut ranges = BTreeMap::new();
    for (i, row) in table.chunks_exact(8).enumerate() {
        let id = i as i64 + 1;
        let base = word(row, 0).unwrap() << shift;
        let len = word(row, 2).unwrap();
        let flags = word(row, 4).unwrap();
        let mem = size(word(row, 6).unwrap());
        if flags & 8 != 0 || (base == 0 && (len != 0 || flags & 0x100 != 0)) {
            return Err(format!("unsupported NE segment {id}"));
        }
        let len = if base == 0 { 0 } else { size(len) };
        let end = base.checked_add(len).ok_or("NE segment overflow")?;
        if len > mem || ranges.range(..end).next_back().is_some_and(|(_, &prev)| prev > base) {
            return Err(format!("invalid NE segment range {id}"));
        }
        if len != 0 {
            ranges.insert(base, end);
        }
        let code = raw.get(base..end).ok_or("short NE segment")?.to_vec();
        image.segments.insert(id, Segment {
            code, data: flags & 1 != 0, mem: mem as i64,
            relocs: HashSet::new(), targets: BTreeSet::new(),
        });
        if flags & 0x100 != 0 {
            let tail = &raw[end..];
            let n = word(tail, 0).ok_or("missing NE fixup count")?;
            pending.push((id, tail.get(2..2 + 8 * n).ok_or("short NE fixup table")?));
        }
    }
    if !image.segments.get(&image.cs).is_some_and(|s| !s.data && image.ip < s.code.len() as i64) {
        return Err("invalid NE entry point".into());
    }
    for (id, records) in pending {
        let mut used = vec![false; image.segments[&id].code.len()];
        for r in records.chunks_exact(8) {
            let target = word(r, 4).unwrap();
            let off = word(r, 6).unwrap() as i64;
            let seg = match r[1] {
                0 if target != 0xff => {
                    // For a procedure address Borland also records the
                    // offset in a selector fixup. Confirm the companion
                    // MOV before treating that field as a callback root.
                    let at = word(r, 2).unwrap();
                    let paired = r[0] == 2 && at >= 4 && image.segments[&id].code.get(at - 4..at)
                        .is_some_and(|b| matches!(b, [0xb8, _, _, 0xba] | [0xbf, _, _, 0xb8])
                            && b[1..3] == r[6..8]);
                    let dest = image.segments.get_mut(&(target as i64)).ok_or("invalid NE target")?;
                    if r[0] != 2 || paired && !dest.data {
                        if off >= dest.mem {
                            return Err("NE target outside segment".into());
                        }
                        dest.targets.insert(off);
                    }
                    target
                }
                1 if target < 0x8000 => {
                    let name = module(h, target).ok_or("invalid NE import module")?;
                    let seg = 0x8000 | target;
                    image.imports.entry((seg as i64, off)).or_insert_with(|| {
                        let label: String = name.iter().take(40).map(|&c| {
                            if c.is_ascii_alphanumeric() { c as char } else { '_' }
                        }).collect();
                        format!("Imp_{label}_{target}_{off}")
                    });
                    seg
                }
                _ => return Err(format!("unsupported NE fixup flags {:#x}", r[1])),
            };
            let src = image.segments.get_mut(&id).unwrap();
            let width = match r[0] {
                2 | 5 => 2,
                3 => 4,
                kind => return Err(format!("unsupported NE fixup source {kind}")),
            };
            // Non-additive sites store the next link in the first word.
            // Check every byte so a chain cannot reuse part of a far pointer.
            let mut at = word(r, 2).unwrap();
            loop {
                let span = used.get_mut(at..at + width).ok_or("NE fixup outside segment")?;
                if span.contains(&true) {
                    return Err("overlapping or cyclic NE fixups".into());
                }
                span.fill(true);
                let next = word(&src.code, at).unwrap();
                if r[0] != 2 {
                    src.code[at..at + 2].copy_from_slice(&r[6..]);
                }
                if r[0] != 5 {
                    let pos = at + width - 2;
                    src.code[pos..pos + 2].copy_from_slice(&(seg as u16).to_le_bytes());
                    src.relocs.insert(pos as i64);
                }
                if next == 0xffff {
                    break;
                }
                at = next;
            }
        }
    }
    Ok(image)
}
