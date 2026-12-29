//! Value parameters of a record or array type.
//!
//! TPC passes such a parameter by address unless it has 1, 2 or 4 bytes.
//! The callee copies it into its frame first:
//!
//! ```text
//! mov bx, ss; mov es, bx; mov bx, ds; cld
//! lea di, [bp - depth]; lds si, [bp + offset]; mov cx, size; rep movsb
//! mov ds, bx
//! ```
//!
//! The copies follow the function result in parameter order, each rounded
//! up to a word. The body then reads the fields at fixed frame depths, so
//! a record type with those fields compiles to the same code.

use indexmap::IndexMap;

use crate::model::ParamSlotMirror;
use crate::s1b::{Engine, RowVerdict};
use crate::s6::MInsn;
use crate::x86_ids::{X86_INS_JG, X86_INS_JGE, X86_INS_JL, X86_INS_JLE};

/// A record type of the program and its fields, by byte offset.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValueRecord {
    pub size: i64,
    pub fields: Vec<(i64, &'static str)>,
}

/// One copy of the prologue: the parameter offset, the frame depth of the
/// copy and its size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordCopy {
    pub param: i64,
    pub depth: i64,
    pub size: i64,
}

fn displacement(raw: &[u8]) -> Option<i64> {
    match raw {
        [low] => Some(i64::from(*low as i8)),
        [low, high] => Some(i64::from(i16::from_le_bytes([*low, *high]))),
        _ => None,
    }
}

/// A copy of a value string: the parameter offset, the frame depth and the
/// declared capacity, or None for `string`.
type StringCopy = (i64, i64, Option<i64>);

/// The record copies at the start of a body, and the number of
/// instructions they take. Every copy must be a record copy.
pub fn prologue(body: &[MInsn]) -> Option<(Vec<RecordCopy>, usize)> {
    mixed_prologue(body).filter(|(_, strings, _)| strings.is_empty()).map(|(copies, _, used)| (copies, used))
}

/// `prologue`, with value strings between the records.
fn mixed_prologue(body: &[MInsn]) -> Option<(Vec<RecordCopy>, Vec<StringCopy>, usize)> {
    const HEAD: [&[u8]; 4] = [&[0x8c, 0xd3], &[0x8e, 0xc3], &[0x8c, 0xdb], &[0xfc]];
    if body.len() < 9 || body.iter().take(4).zip(HEAD).any(|(insn, raw)| insn.reloc || insn.raw != raw) {
        return None;
    }
    let (mut copies, mut strings) = (Vec::new(), Vec::new());
    let mut at = 4;
    loop {
        if let Some((param, depth, _, count, capacity)) = crate::s1a::param_copy_sequence(body, at as i64) {
            strings.push((param, depth, capacity));
            at += count as usize;
            continue;
        }
        let Some([lea, lds, count, movs]) = body.get(at..at + 4) else { break };
        let (&[0x8d, 0x7e | 0xbe, ..], &[0xc5, 0x76 | 0xb6, ..], &[0xb9, low, high], &[0xf3, 0xa4]) =
            (lea.raw.as_slice(), lds.raw.as_slice(), count.raw.as_slice(), movs.raw.as_slice())
        else {
            break;
        };
        if [lea, lds, count, movs].iter().any(|insn| insn.reloc) {
            return None;
        }
        let depth = -displacement(&lea.raw[2..])?;
        let param = displacement(&lds.raw[2..])?;
        let size = i64::from(u16::from_le_bytes([low, high]));
        if depth <= 0 || param <= 0 || !matches!(size, 3 | 5..) || size > depth {
            return None;
        }
        copies.push(RecordCopy { param, depth, size });
        at += 4;
    }
    let restore = body.get(at)?;
    (!copies.is_empty() && restore.raw == [0x8e, 0xdb] && !restore.reloc).then_some((copies, strings, at + 1))
}

/// The fields that the body reads or writes in the copy, or None if it
/// takes the address of a part of it or reads it at an odd width.
fn fields(body: &[MInsn], copy: RecordCopy) -> Option<Vec<(i64, &'static str)>> {
    let low = -copy.depth;
    let high = low + copy.size;
    let mut found: IndexMap<i64, &'static str> = IndexMap::new();
    for (index, insn) in body.iter().enumerate() {
        for (offset, width) in crate::param_recovery::parameter_operands(insn) {
            let width = match width {
                1 | 2 => width,
                4 if matches!(insn.mnemonic.as_str(), "les" | "lds") => 4,
                _ => if (low..high).contains(&offset) { return None } else { continue },
            };
            if offset + width <= low || offset >= high {
                continue;
            }
            if offset < low || offset + width > high || insn.mnemonic == "lea" {
                return None;
            }
            let kind = match width {
                1 => "byte",
                4 => "pointer",
                _ => {
                    let next = body.get(index + 1);
                    let signed = next.is_some_and(|next| {
                        next.raw == [0x99]
                            || matches!(next.id, X86_INS_JL | X86_INS_JLE | X86_INS_JG | X86_INS_JGE)
                                && insn.mnemonic == "cmp"
                    });
                    if signed { "integer" } else { "word" }
                }
            };
            let field = offset - low;
            match found.get(&field) {
                Some(&known) if known == kind || known == "integer" && kind == "word" => {}
                Some(&"word") if kind == "integer" => { found.insert(field, kind); }
                Some(_) => return None,
                None => { found.insert(field, kind); }
            }
        }
    }
    let mut fields: Vec<_> = found.into_iter().collect();
    fields.sort_unstable();
    let width = |kind| match kind { "byte" => 1, "pointer" => 4, _ => 2 };
    if fields.windows(2).any(|pair| pair[0].0 + width(pair[0].1) > pair[1].0) {
        return None;
    }
    Some(fields)
}

/// Join the fields of two records of one size, if no two overlap.
fn merge(known: &ValueRecord, fields: &[(i64, &'static str)]) -> Option<Vec<(i64, &'static str)>> {
    let mut merged = known.fields.clone();
    for &(offset, kind) in fields {
        match merged.iter_mut().find(|field| field.0 == offset) {
            Some(field) if field.1 == kind => {}
            Some(field) if matches!((field.1, kind), ("word", "integer") | ("integer", "word")) => field.1 = "integer",
            Some(_) => return None,
            None => merged.push((offset, kind)),
        }
    }
    merged.sort_unstable();
    let width = |kind| match kind { "byte" => 1, "pointer" => 4, _ => 2 };
    (!merged.windows(2).any(|pair| pair[0].0 + width(pair[0].1) > pair[1].0)).then_some(merged)
}

/// Declare each copied parameter of `body` as a record. The slot keeps its
/// place and size; only its type changes from Pointer to the record.
/// Records of one size share a type, so one variable can be passed to
/// every procedure that takes it.
pub fn retype(body: &[MInsn], slots: &mut [ParamSlotMirror], records: &mut IndexMap<String, ValueRecord>) {
    let Some((copies, _, used)) = mixed_prologue(body) else { return };
    let rest = &body[used..];
    let mut found = Vec::new();
    for copy in &copies {
        let Some(index) = slots.iter().position(|slot| {
            slot.offset == copy.param && !slot.is_var && !slot.is_link && !slot.is_result
                && slot.size == 4 && slot.typename == "Pointer"
        }) else { return };
        let Some(fields) = fields(rest, *copy) else { return };
        let name = format!("TREC{}", copy.size);
        let fields = match records.get(&name) {
            Some(known) => match merge(known, &fields) {
                Some(merged) => merged,
                None => return,
            },
            None => fields,
        };
        let record = ValueRecord { size: copy.size, fields };
        found.push((index, name, record));
    }
    for (index, name, record) in found {
        slots[index].typename.clone_from(&name);
        records.insert(name, record);
    }
}

/// The `type` lines of the records.
pub fn declarations(records: &IndexMap<String, ValueRecord>) -> Vec<String> {
    let mut lines = Vec::new();
    for (name, record) in records {
        lines.push(format!("  {name} = record"));
        let mut cursor = 0;
        let gap = |lines: &mut Vec<String>, from: i64, to: i64| match to - from {
            0 => {}
            1 => lines.push(format!("    F{from:04X}: Byte;")),
            size => lines.push(format!("    F{from:04X}: array[0..{}] of Byte;", size - 1)),
        };
        for &(offset, kind) in &record.fields {
            gap(&mut lines, cursor, offset);
            let (spelling, width) = match kind {
                "byte" => ("Byte", 1), "pointer" => ("Pointer", 4), "integer" => ("Integer", 2), _ => ("Word", 2),
            };
            lines.push(format!("    F{offset:04X}: {spelling};"));
            cursor = offset + width;
        }
        gap(&mut lines, cursor, record.size);
        lines.push("  end;".into());
    }
    lines
}

/// The frame bytes of the copies, and the frame names of their fields, for
/// a body whose slots name records of `records`. `temps` are the bytes of
/// the result and the value strings. None if the copies are
/// not where TPC puts them.
pub fn frame(
    body: &[MInsn], slots: &[ParamSlotMirror], records: &IndexMap<String, ValueRecord>, temps: i64,
) -> Option<(i64, IndexMap<i64, (String, String)>)> {
    let is_copied = |slot: &ParamSlotMirror| records.contains_key(&slot.typename);
    if !slots.iter().any(|slot| !slot.is_var && is_copied(slot)) {
        return Some((0, IndexMap::new()));
    }
    let (copies, strings, _) = mixed_prologue(body)?;
    let mut copies = copies.iter();
    // `temps` includes the strings already.
    let string_bytes = |slot: &ParamSlotMirror| crate::s1a::frame_temp_bytes(std::slice::from_ref(slot));
    let mut depth = temps - slots.iter().map(string_bytes).sum::<i64>();
    let mut named = 0;
    let mut names = IndexMap::new();
    // Both the slots and the copies are in declaration order.
    for (index, slot) in slots.iter().enumerate().filter(|(_, slot)| !slot.is_var) {
        let bytes = string_bytes(slot);
        if bytes != 0 {
            depth += bytes;
            named += 1;
            if !strings.contains(&(slot.offset, depth, slot.capacity)) {
                return None;
            }
            continue;
        }
        if !is_copied(slot) {
            continue;
        }
        let record = &records[&slot.typename];
        let copy = copies.next()?;
        depth += (record.size + 1) / 2 * 2;
        if copy.param != slot.offset || copy.size != record.size || copy.depth != depth {
            return None;
        }
        let name = crate::s1b_help::param_slot_name(index as i64);
        for &(offset, kind) in &record.fields {
            names.insert(depth - offset, (format!("{name}.F{offset:04X}"), kind.to_owned()));
        }
    }
    (copies.next().is_none() && named == strings.len()).then_some((depth - temps, names))
}

/// The name of an `absolute` alias of type `typename` over the global
/// declared at `offset`.
pub fn alias_name(offset: i64, typename: &str) -> String {
    format!("V{offset:04X}_{typename}")
}

/// The size of a declared type, if it is one of the plain spellings.
fn type_size(spelling: &str) -> Option<i64> {
    let spelling = spelling.trim();
    Some(match spelling {
        "Byte" | "ShortInt" | "Char" | "Boolean" => 1,
        "Word" | "Integer" => 2,
        "LongInt" | "Pointer" => 4,
        "Real" => 6,
        "string" | "Text" => 256,
        _ => {
            if let Some(capacity) = spelling.strip_prefix("string[").and_then(|rest| rest.strip_suffix(']')) {
                return Some(capacity.parse::<i64>().ok()? + 1);
            }
            let bound = spelling.strip_prefix("array[0..")?.strip_suffix("] of Byte")?;
            bound.parse::<i64>().ok()? + 1
        }
    })
}

/// The size of a formal's type, for a value record or a scalar.
pub fn formal_size(typename: &str, records: &IndexMap<String, ValueRecord>) -> Option<i64> {
    records.get(typename).map(|record| record.size).or_else(|| type_size(typename))
}

/// The globals of a `var` block by offset, with their sizes. The names
/// encode the offsets.
pub fn declared_bases(fields: &[String]) -> IndexMap<i64, (String, Option<i64>)> {
    fields.iter().filter(|line| !line.contains(" absolute ")).filter_map(|line| {
        let (name, rest) = line.trim_start().split_once(':')?;
        let (prefix, digits) = name.split_at_checked(1)?;
        if !matches!(prefix, "G" | "B" | "F" | "P") || digits.len() != 4 {
            return None;
        }
        let spelling = rest.split(';').next()?;
        Some((i64::from_str_radix(digits, 16).ok()?, (name.to_owned(), type_size(spelling))))
    }).collect()
}

/// Declare the aliases that `lines` use, each over the global at its offset.
pub fn alias_declarations<'a>(
    lines: impl IntoIterator<Item = &'a str>, bases: &IndexMap<i64, (String, Option<i64>)>,
) -> Vec<String> {
    static ALIAS: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"\bV([0-9A-F]{4})_([A-Za-z][A-Za-z0-9]*)\b").unwrap());
    let mut found = indexmap::IndexSet::new();
    for line in lines {
        for capture in ALIAS.captures_iter(line) {
            let Ok(offset) = i64::from_str_radix(&capture[1], 16) else { continue };
            if bases.contains_key(&offset) {
                found.insert((offset, capture[2].to_owned()));
            }
        }
    }
    found.into_iter().map(|(offset, typename)| {
        format!("  {}: {typename} absolute {};", alias_name(offset, &typename), bases[&offset].0)
    }).collect()
}

/// Whether a body starts like a constructor: `mov di, field` and a call of
/// System that allocates or checks the instance, then `je` past the body.
pub fn is_constructor(body: &[MInsn], system: i64) -> bool {
    let [load, call, skip, ..] = body else { return false };
    matches!(load.raw.as_slice(), [0xbf, _, _]) && !load.reloc
        && call.far_call.is_some_and(|(segment, _)| segment == system)
        && matches!(skip.raw.as_slice(), [0x74, _])
}

impl Engine {
    /// Drop the copy prologue of record parameters; the declaration makes
    /// TPC emit it again.
    pub fn attempt_record_copy(&mut self, pos: i64) -> RowVerdict {
        if !self.ctx.compose || self.ctx.value_records.is_empty() || self.insns[pos as usize].addr != self.ctx.body_start {
            return RowVerdict::Next;
        }
        let Some((copies, strings, used)) = mixed_prologue(&self.insns[pos as usize..]) else { return RowVerdict::Next };
        let slot_at = |offset| self.ctx.slots.iter().position(|slot| slot.offset == offset && !slot.is_var);
        let declared = copies.iter().all(|copy| slot_at(copy.param).is_some_and(|index| {
            self.ctx.value_records.contains_key(&self.ctx.slots[index].typename)
        }));
        let names: Option<Vec<_>> = strings.iter().map(|&(param, depth, _)| {
            slot_at(param).map(|index| (depth, crate::s1b_help::param_slot_name(index as i64)))
        }).collect();
        let stop = pos + used as i64;
        let Some(names) = names.filter(|_| declared && !(pos..stop).any(|at| self.consumed.contains(&at))) else {
            return RowVerdict::Next;
        };
        self.ctx.param_temps.extend(names);
        self.consumed.extend(pos..stop);
        self.found.dropped.extend(pos..stop);
        RowVerdict::Commit(stop)
    }
}

#[cfg(all(test, not(feature = "python")))]
mod native_tests {
    use super::*;

    /// The body of `procedure P(X: R); begin WriteLn(X.F0) end` with an
    /// 11-byte record (`R11`), after the frame.
    fn r11_body() -> Vec<MInsn> {
        let bytes = [
            0x8c, 0xd3, 0x8e, 0xc3, 0x8c, 0xdb, 0xfc, 0x8d, 0x7e, 0xf4, 0xc5, 0x76, 0x04, 0xb9, 0x0b, 0x00,
            0xf3, 0xa4, 0x8e, 0xdb, 0xbf, 0x5e, 0x02, 0x1e, 0x57, 0x8b, 0x46, 0xf4, 0x99, 0x52, 0x50,
        ];
        crate::s6::disassemble_rs(&bytes, 0, &Default::default())
    }

    #[test]
    fn value_record_copy_declares_its_fields() {
        let body = r11_body();
        let (copies, used) = prologue(&body).unwrap();
        assert_eq!(copies, [RecordCopy { param: 4, depth: 12, size: 11 }]);
        assert_eq!(used, 9);
        let mut slots = vec![ParamSlotMirror {
            offset: 4, size: 4, is_var: false, typename: "Pointer".into(),
            capacity: None, is_link: false, is_result: false,
        }];
        let mut records = IndexMap::new();
        retype(&body, &mut slots, &mut records);
        assert_eq!(slots[0].typename, "TREC11");
        assert_eq!(declarations(&records), [
            "  TREC11 = record", "    F0000: Integer;", "    F0002: array[0..8] of Byte;", "  end;",
        ]);
        let (bytes, names) = frame(&body, &slots, &records, 0).unwrap();
        assert_eq!(bytes, 12);
        assert_eq!(names[&12], ("A0.F0000".to_owned(), "integer".to_owned()));
    }

    #[test]
    fn value_record_declines_an_address_inside_the_copy() {
        let mut body = r11_body();
        // lea di, [bp - 0Ah] takes the address of the second field.
        body.extend(crate::s6::disassemble_rs(&[0x8d, 0x7e, 0xf6], 31, &Default::default()));
        let mut slots = vec![ParamSlotMirror {
            offset: 4, size: 4, is_var: false, typename: "Pointer".into(),
            capacity: None, is_link: false, is_result: false,
        }];
        let mut records = IndexMap::new();
        retype(&body, &mut slots, &mut records);
        assert_eq!(slots[0].typename, "Pointer");
        assert!(records.is_empty());
    }
}
