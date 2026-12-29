//! Keep variables that only a linked object addresses.
//!
//! The code bytes of an object hold plain DS offsets. TPC leaves out a `var`
//! block that no symbol refers to, which moves the data of the units after
//! it. One fixup in the object that names a variable keeps the block.

use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::s6::MInsn;

/// Position in the instruction and value of a direct data-segment operand.
fn direct_operand(insn: &MInsn) -> Option<(i64, i64)> {
    let raw = insn.encoded();
    let at = match *raw {
        [0xA0..=0xA3, _, _] => 1,
        [0xCD, 0x34..=0x3B, modrm, _, _] if modrm & 0xC7 == 6 => 3,
        [0x00..=0x3B, modrm, _, _] if raw[0] & 7 < 4 && modrm & 0xC7 == 6 => 2,
        [0x80..=0x8C | 0x8E | 0xC4 | 0xC5 | 0xC6 | 0xC7 | 0xD0..=0xD3 | 0xF6 | 0xF7 | 0xFE | 0xFF, modrm, _, _, ..]
            if modrm & 0xC7 == 6 => 2,
        _ => return None,
    };
    (!insn.reloc).then(|| (at as i64, i64::from(u16::from_le_bytes([raw[at], raw[at + 1]]))))
}

/// Bind the first operand between `low` and `high` to a declared variable.
/// The variables are those of the program. Those that only the object of a
/// unit uses move to that unit, unless another unit declares variables.
pub(crate) fn anchor(
    sources: &mut IndexMap<String, String>, binaries: &mut IndexMap<String, Vec<u8>>, main_file: &str,
    end: i64, code: impl Fn(&str) -> Vec<MInsn>,
) -> Option<()> {
    static FIELD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^  ([BFGP][0-9A-F]{4}): ").unwrap());
    static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[BFGP][0-9A-F]{4}\b").unwrap());
    let main = sources.get(main_file)?;
    let lines: Vec<_> = main.split('\n').collect();
    let first = lines.iter().position(|line| *line == "var")?;
    let last = first + 1 + lines[first + 1..].iter().position(|line| !line.starts_with(' '))?;
    let fields: Vec<_> = lines[first..last].iter().filter_map(|line| {
        let name = FIELD.captures(line)?.get(1)?.as_str().to_owned();
        Some((i64::from_str_radix(&name[1..], 16).ok()?, name))
    }).collect();
    let low = fields.first()?.0;
    let used = |line: &&str| !FIELD.is_match(line) && NAME.find_iter(line).any(|found| {
        fields.iter().any(|(_, name)| name == found.as_str()) && !line[..found.start()].ends_with(" seg ")
    });
    if sources.iter().any(|(file, text)| !file.starts_with('_') && text.lines().any(|line| used(&line))) {
        return None;
    }
    let mut objects: Vec<_> = binaries.keys().filter(|name| !name.starts_with('_') && name.ends_with(".OBJ")).cloned().collect();
    objects.sort_unstable();
    for object in objects {
        let Some((at, address)) = code(&object).iter().find_map(|insn| {
            let (at, address) = direct_operand(insn)?;
            (low..end).contains(&address).then_some((insn.addr + at, address))
        }) else { continue };
        let (offset, name) = &fields[fields.partition_point(|field| field.0 <= address) - 1];
        let bound = bind(&binaries[&object], at, name, address - offset)?;
        if object != crate::main_prefix::OBJECT {
            let file = format!("{}.PAS", object.strip_suffix(".OBJ")?);
            if lines.contains(&"type") || sources.iter().any(|(name, text)| {
                name != main_file && !name.starts_with('_') && text.contains("\nvar\n")
            }) {
                return None;
            }
            let block = lines[first..last].join("\n") + "\n";
            let rest = [&lines[..first], &lines[last..]].concat().join("\n");
            let unit = sources.get_mut(&file)?;
            let mut place = unit.find("\ninterface\n")? + "\ninterface\n".len();
            if unit[place..].starts_with("uses ") {
                place += unit[place..].find(";\n")? + 2;
            }
            unit.insert_str(place, &block);
            sources.insert(main_file.to_owned(), rest);
        }
        binaries.insert(object, bound);
        return Some(());
    }
    None
}

fn record(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend(((payload.len() + 1) as u16).to_le_bytes());
    out.extend(payload);
    let sum = out.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
    out.push(0u8.wrapping_sub(sum));
    out
}

/// Add an offset fixup for the word at `site` to an object of `omf`.
fn bind(object: &[u8], site: i64, symbol: &str, delta: i64) -> Option<Vec<u8>> {
    let site = usize::try_from(site).ok()?;
    let mut records = Vec::new();
    let mut at = 0;
    while at < object.len() {
        let size = usize::from(u16::from_le_bytes([*object.get(at + 1)?, *object.get(at + 2)?]));
        records.push((object[at], object.get(at + 3..at + 2 + size)?.to_vec()));
        at += 3 + size;
    }
    let mut externals = 0u8;
    for (_, payload) in records.iter().filter(|(kind, _)| *kind == 0x8C) {
        let mut at = 0;
        while at < payload.len() {
            at += usize::from(payload[at]) + 2;
            externals = externals.checked_add(1)?;
        }
    }
    let index = externals.checked_add(1).filter(|&index| index < 0x80)?;
    let data = records.iter().position(|(kind, payload)| {
        let start = usize::from(u16::from_le_bytes([payload[1.min(payload.len() - 1)], *payload.get(2).unwrap_or(&0)]));
        *kind == 0xA0 && start <= site && site + 2 <= start + payload.len() - 3
    })?;
    let payload = &mut records[data].1;
    let position = site - usize::from(u16::from_le_bytes([payload[1], payload[2]]));
    payload[3 + position..5 + position].copy_from_slice(&u16::try_from(delta).ok()?.to_le_bytes());
    let fixup = [0xC4 | (position >> 8) as u8, position as u8, 0x56, index];
    match records.get_mut(data + 1).filter(|(kind, _)| *kind == 0x9C) {
        Some((_, fixups)) => fixups.extend(fixup),
        None => records.insert(data + 1, (0x9C, fixup.to_vec())),
    }
    let mut name = vec![symbol.len() as u8];
    name.extend(symbol.as_bytes());
    name.push(0);
    let first = records.iter().position(|(kind, _)| *kind == 0xA0)?;
    records.insert(first, (0x8C, name));
    Some(records.iter().flat_map(|(kind, payload)| record(*kind, payload)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moves_the_variables_to_the_object_that_uses_them() {
        let main = "program T;\nuses U;\nvar\n  F0050: array[0..3] of Byte;\nbegin\n  P;\nend.\n";
        let unit = "unit U;\ninterface\nprocedure P; far;\n{$L U.OBJ}\nimplementation\nprocedure P; external;\nend.\n";
        // `mov ax, [0052h]; retf`.
        let code = [0xa1, 0x52, 0x00, 0xcb];
        let object = crate::omf::make_binary_object(
            &code, "P", 0x400, 0, IndexMap::new(), IndexMap::new(), "CODE", 0x28,
            IndexMap::new(), IndexMap::new(), 0, Vec::new(), Vec::new(), None,
        ).unwrap();
        let mut sources = IndexMap::from([("T.PAS".to_owned(), main.to_owned()), ("U.PAS".to_owned(), unit.to_owned())]);
        let mut binaries = IndexMap::from([("U.OBJ".to_owned(), object.clone())]);
        let decode = |_: &str| crate::s6::disassemble_rs(&code, 0, &Default::default());
        assert!(anchor(&mut sources, &mut binaries, "T.PAS", 0x52, decode).is_none());
        anchor(&mut sources, &mut binaries, "T.PAS", 0x54, decode).unwrap();
        assert_eq!(sources["T.PAS"], "program T;\nuses U;\nbegin\n  P;\nend.\n");
        assert!(sources["U.PAS"].starts_with("unit U;\ninterface\nvar\n  F0050: array[0..3] of Byte;\nprocedure P;"));
        let bound = &binaries["U.OBJ"];
        assert_eq!(bound.len(), object.len() + 11 + 8);
        assert!(bound.windows(4).any(|word| word == [0xa1, 0x02, 0x00, 0xcb]), "the operand keeps its distance");
        // A source that names the variable already keeps the block.
        let mut named = IndexMap::from([("T.PAS".to_owned(), main.replace("  P;", "  F0050[0] := 1;"))]);
        assert!(anchor(&mut named, &mut binaries, "T.PAS", 0x54, decode).is_none());
    }
}
