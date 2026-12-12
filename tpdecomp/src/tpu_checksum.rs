//! Read and predict the interface checksums of compiled Turbo Pascal units.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::tpu_layout::{read_symbol_tables, tag_kind, ParsedTpu, SymbolTables, TpuVersion};

fn word(raw: &[u8], offset: usize) -> Option<u16> {
    let [lo, hi] = *raw.get(offset..offset.checked_add(2)?)? else { return None };
    Some(u16::from_le_bytes([lo, hi]))
}

fn own_checksum(tables: &SymbolTables, name: &str) -> Option<usize> {
    let wanted = name.to_lowercase();
    let (_, _, _, info) = tables.symbols.iter().find(|(_, kind, name, _)| {
        *kind == 0x53 && name.to_lowercase() == wanted
    })?;
    usize::try_from(*info).ok()?.checked_add(2)
}

pub fn checksum_offset(raw: &[u8], unit: &ParsedTpu, version: TpuVersion) -> Option<usize> {
    let tables = read_symbol_tables(raw, &unit.layout, version, &unit.code.name).ok()?;
    own_checksum(&tables, &unit.code.name)
}

pub fn interface_checksum(raw: &[u8], unit: &ParsedTpu, version: TpuVersion) -> Option<u16> {
    word(raw, checksum_offset(raw, unit, version)?)
}

/// Read the true parameter identifiers retained by a $D+ unit.
pub fn debug_parameter_names(raw: &[u8], unit: &ParsedTpu) -> Option<BTreeMap<String, Vec<String>>> {
    let header = &unit.layout.header;
    let full = *header.get("full_hash")?;
    if full == 0 || full == header["hashtable"] {
        return None;
    }
    let area = raw.get(full as usize..header["entry_pts"] as usize)?;
    let mut names = Vec::new();
    let mut i = 0;
    while let Some(prefix) = area.get(i..i + 4) {
        let length = usize::from(prefix[3]);
        if prefix[2] == 0x51 && (1..=32).contains(&length) {
            if let Some(bytes) = area.get(i + 4..i + 4 + length).filter(|bytes| {
                (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
                    && bytes[1..].iter().all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            }) {
                names.push(String::from_utf8_lossy(bytes).into_owned());
                i += 4 + length;
                continue;
            }
        }
        i += 1;
    }
    let mut names = names.into_iter();
    unit.code_symbols.procs.iter().filter(|proc| proc.in_interface)
        .filter_map(|proc| proc.sig.as_ref().filter(|sig| !sig.params.is_empty()).map(|sig| (proc, sig)))
        .map(|(proc, sig)| {
            let list: Vec<_> = names.by_ref().take(sig.params.len()).collect();
            (list.len() == sig.params.len()).then(|| (proc.name.clone(), list))
        }).collect()
}

const ANONYMOUS_POINTER: &[u8] = &[8, 13, 4, 0, 0, 0, 0, 0];

fn caret_sites<'a>(
    raw: &[u8], tables: &'a SymbolTables, start: usize, end: usize,
) -> Option<Vec<(usize, &'a str)>> {
    let mut offsets: Vec<_> = tables.symbols.iter().map(|(offset, _, _, _)| *offset as usize).collect();
    offsets.sort_unstable();
    let type_names: HashMap<_, _> = tables.symbols.iter().filter(|(_, kind, _, _)| *kind == 0x50)
        .map(|(_, _, name, info)| Some((word(raw, *info as usize)?, name.as_str())))
        .collect::<Option<_>>()?;
    let resolve = |offset| {
        let target = word(raw, offset)?;
        let scope = i64::from(word(raw, offset + 2)?);
        let name = if Some(scope) == tables.system_link && matches!(target & 0xFF00, 0 | 0x0100) {
            tag_kind(i64::from(target & 0xFF))?.0
        } else if Some(scope) == tables.unit_link {
            type_names.get(&target).copied()?
        } else {
            return None;
        };
        Some(name)
    };
    let mut sites = Vec::new();
    let mut claimed = HashSet::new();
    for &(offset, kind, _, info) in &tables.symbols {
        if !matches!(kind, 0x50 | 0x51) {
            continue;
        }
        let offset = offset as usize;
        let following = offsets.get(offsets.partition_point(|&candidate| candidate <= offset))
            .copied().unwrap_or(end).min(end);
        let record = raw.get(offset..following).unwrap_or_default();
        let mut anonymous = false;
        for relative in memchr::memmem::find_iter(record, ANONYMOUS_POINTER) {
            let at = offset + relative;
            claimed.insert(at);
            sites.push((offset, resolve(at + 8)?));
            anonymous = true;
        }
        let info = info as usize;
        if kind == 0x50 && word(raw, info + 4)? == 0x0D08 && !anonymous {
            if word(raw, info + 6)? != 4 {
                return None;
            }
            sites.push((offset, resolve(info + 12)?));
        }
    }
    // The Python scan allows a signature beginning before the end of the
    // checksum region to extend into the following table.
    let scan = raw.get(start..end.saturating_add(7).min(raw.len()))?;
    if memchr::memmem::find_iter(scan, ANONYMOUS_POINTER)
        .any(|relative| start + relative < end && !claimed.contains(&(start + relative)))
    {
        return None;
    }
    sites.sort_by_key(|&(offset, _)| offset);
    Some(sites)
}

struct Follower {
    position: usize,
    tunable: Option<usize>,
    count: u16,
    pointers: u16,
}

/// A compiled $D- symbol message with parameter-length-dependent words isolated.
pub struct ChecksumScorer {
    message: Vec<u8>,
    followers: Vec<Follower>,
}

#[cfg(all(test, not(feature = "python")))]
mod native_checksum {
    use super::{caret_sites, debug_parameter_names, read_symbol_tables, ChecksumScorer, TpuVersion};

    #[test]
    fn debug_parameter_names_require_pascal_identifiers() {
        let raw = include_bytes!("../../tests/fixtures/tp70/UNIT5.TPU");
        let unit = crate::tpu_layout::read_tpu(raw, TpuVersion::Tp70).unwrap();
        assert_eq!(debug_parameter_names(raw, &unit).unwrap()["F"], ["a"]);
        let record = raw.windows(3).position(|bytes| bytes == b"\x51\x01a").unwrap();
        for name in ["7", "7a", "a!", "_7"] {
            let mut changed = raw.to_vec();
            changed[record + 1] = name.len() as u8;
            changed[record + 2..record + 2 + name.len()].copy_from_slice(name.as_bytes());
            let names = debug_parameter_names(&changed, &unit);
            if name == "_7" {
                assert_eq!(names.unwrap()["F"], ["_7"]);
            } else {
                assert!(names.is_none(), "accepted {name}");
            }
        }
    }

    #[test]
    fn caret_sites_tpl_units() {
        for (raw, expected) in [
            (include_bytes!("../../corpus/TP70/TURBO.TPL/DOS.TPU").as_slice(), &[(1511, "TextBuf")][..]),
            (include_bytes!("../../corpus/TP70/TURBO.TPL/CRT.TPU").as_slice(), &[]),
            (include_bytes!("../../corpus/TP70/TURBO.TPL/OVERLAY.TPU").as_slice(), &[]),
            (include_bytes!("../../corpus/TP70/TURBO.TPL/PRINTER.TPU").as_slice(), &[]),
        ] {
            let version = TpuVersion::Tp70;
            let unit = crate::tpu_layout::read_tpu(raw, version).unwrap();
            let header = &unit.layout.header;
            let tables = read_symbol_tables(raw, &unit.layout, version, &unit.code.name).unwrap();
            let start = header["hashtable"];
            let full = header["full_hash"];
            let end = if full != 0 && full != start { full } else { header["entry_pts"] };
            assert_eq!(caret_sites(raw, &tables, start as usize, end as usize).unwrap(), expected, "{}", unit.code.name);
        }
    }

    #[test]
    fn stream_vectors() {
        for (value, expected) in [(0u16, 0), (1, 2), (0x8000, 1)] {
            assert_eq!(value.rotate_left(1), expected);
        }
        for (bytes, expected) in [
            (b"".as_slice(), 0), (b"\x01\x00", 1), (b"\x01\x00\x02\x00", 4),
            (b"\x01\x00\xff", 1), (b"\xff\xff\x01\x00", 0),
        ] {
            let scorer = ChecksumScorer { message: bytes.to_vec(), followers: Vec::new() };
            assert_eq!(scorer.score(&[]), Some(expected));
        }
    }
}

impl ChecksumScorer {
    pub fn new(raw: &[u8], unit: &ParsedTpu, names: &[String]) -> Option<Self> {
        if TpuVersion::from_magic(raw) != Some(TpuVersion::Tp70) {
            return None;
        }
        let header = &unit.layout.header;
        let start = header["hashtable"] as usize;
        let end = header["entry_pts"] as usize;
        if header["full_hash"] != 0 && header["full_hash"] != header["hashtable"] {
            return None;
        }
        let tables = read_symbol_tables(raw, &unit.layout, TpuVersion::Tp70, &unit.code.name).ok()?;
        let own = own_checksum(&tables, &unit.code.name)?.checked_sub(start)?;
        let pointers: Vec<_> = caret_sites(raw, &tables, start, end)?.into_iter()
            .map(|(offset, name)| (offset, name.chars().count() + 3)).collect();
        let mut procedures: Vec<_> = tables.symbols.iter().filter(|(_, kind, _, _)| *kind == 0x52).collect();
        procedures.sort_by_key(|(offset, ..)| *offset);
        let mut message = raw.get(start..end)?.to_vec();
        message.get_mut(own..own + 2)?.fill(0);
        let names: Vec<_> = names.iter().map(|name| name.to_lowercase()).collect();
        let mut followers = Vec::new();
        for (offset, _, name, info) in procedures {
            let info = *info as usize;
            let count = word(raw, info + 22)?;
            let tunable = names.iter().position(|name_lower| *name_lower == name.to_lowercase());
            if tunable.is_none() && count != 0 {
                return None;
            }
            let position = info.checked_sub(start)?;
            let record = message.get_mut(position..position + 8)?;
            record[0] &= !0x08;
            record[1] = 0;
            record[6..8].fill(0);
            let pointers = pointers.iter().take_while(|&&(site, _)| site < *offset as usize)
                .map(|&(_, cost)| cost).sum::<usize>() as u16;
            followers.push(Follower { position: position + 6, tunable, count, pointers });
        }
        Some(Self { message, followers })
    }

    /// Score each candidate in input order, including declined candidates.
    pub fn score_batch(&self, vectors: &[Vec<usize>]) -> Vec<Option<u16>> {
        vectors.iter().map(|lengths| self.score(lengths)).collect()
    }

    pub fn score(&self, lengths: &[usize]) -> Option<u16> {
        let mut message = self.message.clone();
        let mut preceding = 0u16;
        for follower in &self.followers {
            message[follower.position..follower.position + 2]
                .copy_from_slice(&preceding.wrapping_add(follower.pointers).to_le_bytes());
            let names = match follower.tunable {
                Some(index) => *lengths.get(index)? as u16,
                None => 0,
            };
            preceding = preceding.wrapping_add(names).wrapping_add(follower.count.wrapping_mul(3));
        }
        Some(message.chunks_exact(2).fold(0u16, |checksum, bytes| {
            checksum.rotate_left(1).wrapping_add(u16::from_le_bytes([bytes[0], bytes[1]]))
        }))
    }
}
