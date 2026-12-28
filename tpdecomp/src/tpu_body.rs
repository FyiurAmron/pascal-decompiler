//! Slice TPU code by entry and render relocation-aware BASM or inline bodies.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::s6::{disassemble_rs, MInsn};
use crate::span::has_pfx;
use crate::tpu_layout::{Block, ParsedTpu, Reloc, TpuVersion};
use crate::x86_ids::*;

#[cfg(all(test, not(feature = "python")))]
#[path = "../../tests/native_helpers/tpu_fixture_bodies.rs"]
mod fixture_bodies;
#[cfg(all(test, not(feature = "python")))]
#[path = "../../tests/native_helpers/live_compiler.rs"]
mod native_live_compiler;
#[cfg(all(test, not(feature = "python")))]
#[path = "../../tests/native_helpers/tpu_body_cases.rs"]
mod native_body_cases;

pub struct TpuBody<'a> {
    pub entry: i64,
    pub block: i64,
    pub base: i64,
    pub literal_bytes: i64,
    code: &'a [u8],
    relocs: Vec<Reloc>,
    end: i64,
    starts: &'a [(i64, i64)],
}

fn reference(reloc: &Reloc) -> i64 {
    (reloc.rtype >> 4) & 3
}

fn block_insns(code: &[u8], relocs: &[Reloc]) -> Vec<MInsn> {
    let marks = relocs.iter().flat_map(|reloc| {
        let width = if reference(reloc) <= 1 { 2 } else { 4 };
        reloc.offset..reloc.offset + width
    }).collect();
    disassemble_rs(code, 0, &marks)
}

fn ret(insn: &MInsn) -> bool {
    insn.id == X86_INS_RET && !has_pfx(&insn.raw, b"\xf2\xf3")
        || insn.id == X86_INS_RETF && !has_pfx(&insn.raw, b"\xf2")
}

fn gplus(insns: &[MInsn]) -> bool {
    insns.first().is_some_and(|head| head.id == X86_INS_ENTER)
        || insns.len() >= 2 && insns[insns.len() - 2].text() == "leave"
            && insns.last().is_some_and(ret)
}

fn frame(
    insns: &[MInsn], check_ok: impl Fn(&MInsn) -> bool,
) -> (&[MInsn], bool, bool) {
    let n = insns.len();
    if n >= 3 && insns[0].id == X86_INS_ENTER && ret(&insns[n - 1]) && insns[n - 2].text() == "leave" {
        return (&insns[1..n - 2], true, false);
    }
    if n >= 4 && insns[0].text() == "push bp" && insns[1].text() == "mov bp, sp"
        && ret(&insns[n - 1]) && matches!(insns[n - 2].text().as_str(), "pop bp" | "leave")
    {
        let check = insns[3].id == X86_INS_LCALL && insns[3].reloc
            && (insns[2].text() == "xor ax, ax"
                || insns[2].id == X86_INS_MOV && insns[2].op_str.starts_with("ax, "))
            && check_ok(&insns[3]);
        let start = if check { 4 } else { 2 };
        let extra = insns[n - 2].text() == "pop bp" && n - 3 >= start && insns[n - 3].text() == "mov sp, bp";
        let end = n - 2 - usize::from(extra);
        if start <= end {
            return (&insns[start..end], true, check);
        }
    }
    (insns, false, false)
}

pub struct TpuBodyModel<'a> {
    pub unit: &'a ParsedTpu,
    pub version: TpuVersion,
    pub names: IndexMap<i64, String>,
    pub standins: IndexMap<i64, String>,
    pub far: HashMap<i64, bool>,
    pub own_unit: Option<i64>,
    pub system_unit: Option<i64>,
    starts: HashMap<i64, Vec<(i64, i64)>>,
    system_entries: HashMap<i64, String>,
    system_data: IndexMap<(i64, i64), String>,
    system_arity: IndexMap<i64, Vec<(String, String)>>,
    io_check: Option<i64>,
    stack_check: Option<i64>,
}

fn unit_offset(unit: &ParsedTpu, name: &str) -> Option<i64> {
    unit.code.units.iter().find_map(|(&offset, candidate)| {
        (candidate.to_lowercase() == name.to_lowercase()).then_some(offset)
    })
}

impl<'a> TpuBodyModel<'a> {
    pub fn new(unit: &'a ParsedTpu, version: TpuVersion) -> Self {
        let mut names: IndexMap<_, _> = unit.code_symbols.procs.iter()
            .map(|proc| (proc.entry, proc.name.clone())).collect();
        let mut taken: HashSet<_> = names.values().map(|name| name.to_lowercase())
            .chain(unit.data_symbols.variables.iter().map(|var| var.name.to_lowercase()))
            .chain(unit.code_symbols.constants.iter().map(|c| c.name.to_lowercase())).collect();
        let mut starts = HashMap::<_, Vec<_>>::new();
        let mut standins = IndexMap::new();
        for entry in &unit.code.entries {
            let Some(block) = entry.block else { continue };
            starts.entry(block).or_default().push((entry.offset, entry.index));
            if entry.index == 0 || names.contains_key(&entry.index) {
                continue;
            }
            let base = format!("P{}", entry.index);
            let mut name = base.clone();
            let mut suffix = 2;
            while !taken.insert(name.to_lowercase()) {
                name = format!("{base}_{suffix}");
                suffix += 1;
            }
            standins.insert(entry.index, name);
        }
        for entries in starts.values_mut() {
            entries.sort_unstable();
        }
        names.extend(standins.iter().map(|(&entry, name)| (entry, name.clone())));
        let far = unit.code_symbols.procs.iter().map(|proc| (proc.entry, proc.code_type & 1 != 0)).collect();
        let system_entries = if version == TpuVersion::Tp70 {
            crate::sysentries::system_entries().shift_remove("7.0").unwrap_or_default()
                .into_iter().map(|(name, entry)| (entry, name)).collect()
        } else {
            HashMap::new()
        };
        let mut result = Self {
            unit, version, names, standins, far, starts, system_entries,
            own_unit: unit_offset(unit, &unit.code.name), system_unit: unit_offset(unit, "System"),
            system_data: crate::sysentries::system_data().shift_remove("7.0").unwrap_or_default(),
            system_arity: crate::sysentries::system_arity().shift_remove("7.0").unwrap_or_default(),
            io_check: crate::sysentries::system_iocheck().get("7.0").copied(),
            stack_check: crate::sysentries::system_stackcheck().get("7.0").copied(),
        };
        if version == TpuVersion::Tp70 {
            let mut push_cs = HashSet::new();
            for block in &unit.code.blocks {
                let relocs: HashMap<_, _> = block.relocs.iter().map(|r| (r.offset, r)).collect();
                for pair in block_insns(&block.code, &block.relocs).windows(2) {
                    if pair[0].text() == "push cs" && pair[0].end() == pair[1].addr && near_call(&pair[1]) {
                        if let Some(reloc) = relocs.get(&(pair[1].addr + 1)) {
                            if reloc.rtype >> 6 == 0 && reloc.roffset == 0
                                && reference(reloc) == 0 && Some(reloc.unit_num) == result.own_unit
                            {
                                push_cs.insert(reloc.rblock / 8);
                            }
                        }
                    }
                }
            }
            for &entry in result.standins.keys() {
                let code = result.slice(entry).map_or(&[][..], |body| body.code);
                let far = match (code.last(), code.len().checked_sub(3).and_then(|index| code.get(index))) {
                    (Some(0xCB), _) | (_, Some(0xCA)) => true,
                    (Some(0xC3), _) | (_, Some(0xC2)) => false,
                    _ => push_cs.contains(&entry),
                };
                result.far.insert(entry, far);
            }
        }
        result
    }

    fn entry_size(&self) -> i64 {
        if self.version == TpuVersion::Tp70 { 8 } else { 4 }
    }

    pub fn slice(&self, index: i64) -> Option<TpuBody<'_>> {
        let entry = self.unit.code.entries.get(index as usize)?;
        let block_id = entry.block?;
        let block = self.unit.code.blocks.get(block_id as usize)?;
        let starts = self.starts.get(&block_id)?;
        let position = starts.iter().position(|&(offset, _)| offset == entry.offset)?;
        let end = starts.get(position + 1).map_or(block.code.len() as i64, |entry| entry.0);
        let code = block.code.get(entry.offset as usize..end as usize)?;
        let mut relocs = Vec::new();
        for reloc in &block.relocs {
            if !(entry.offset..end).contains(&reloc.offset) {
                continue;
            }
            let width = if reference(reloc) == 3 { 4 } else { 2 };
            if reloc.offset + width > end {
                return None;
            }
            relocs.push(Reloc { offset: reloc.offset - entry.offset, ..reloc.clone() });
        }
        Some(TpuBody {
            entry: index, block: block_id, base: entry.offset,
            literal_bytes: if starts.len() == 1 { entry.offset } else { 0 },
            code, relocs, end: block.code.len() as i64, starts,
        })
    }

    pub fn init_slice(&self) -> Option<TpuBody<'_>> {
        self.slice(0).or_else(|| {
            let entry = self.unit.code.entries.first()?;
            let block_id = entry.block?;
            let block = self.unit.code.blocks.get(block_id as usize)?;
            let code = block.code.get(entry.offset as usize..)?;
            let relocs = block.relocs.iter().filter(|reloc| reloc.offset >= entry.offset)
                .map(|reloc| Reloc { offset: reloc.offset - entry.offset, ..reloc.clone() }).collect();
            Some(TpuBody {
                entry: 0, block: block_id, base: entry.offset, literal_bytes: entry.offset,
                code, relocs, end: block.code.len() as i64, starts: self.starts.get(&block_id)?,
            })
        })
    }

    /// Separate procedures supplied by external objects from source-renderable bodies.
    pub fn external_entries(&self) -> Result<HashSet<i64>, String> {
        self.unit.source_partition(self.version)
    }

    pub fn called_entries(&self, body: &TpuBody<'_>) -> HashSet<i64> {
        let mut called = HashSet::new();
        let mut relocated = HashSet::new();
        for reloc in &body.relocs {
            relocated.insert(reloc.offset);
            if reloc.rtype >> 6 == 0 && reloc.roffset == 0
                && Some(reloc.unit_num) == self.own_unit && matches!(reference(reloc), 0 | 3)
            {
                called.insert(reloc.rblock / self.entry_size());
            }
        }
        for insn in block_insns(body.code, &body.relocs) {
            let jump = insn.id == X86_INS_JMP && !has_pfx(&insn.raw, b"\xf2");
            if (near_call(&insn) || jump) && !relocated.contains(&(insn.addr + 1)) {
                if let Some((_, owner)) = raw_target(body, &insn) {
                    called.insert(owner);
                }
            }
        }
        called
    }

    pub fn raw_entry(&self, index: i64) -> Option<(&[u8], usize)> {
        let entry = self.unit.code.entries.get(index as usize)?;
        let block_id = entry.block?;
        let block = self.unit.code.blocks.get(block_id as usize)?;
        let end = self.starts.get(&block_id)?.iter().find(|&&(offset, _)| offset > entry.offset)
            .map_or(block.code.len() as i64, |&(offset, _)| offset);
        // An entry can lie past the stored bytes. It still needs a body when
        // the source refers to it, so clamp the range instead of dropping it.
        let stored = |offset: i64| usize::try_from(offset).unwrap_or(0).min(block.code.len());
        let code = block.code.get(stored(entry.offset)..stored(end))?;
        let fixups = block.relocs.iter().filter(|reloc| (entry.offset..end).contains(&reloc.offset)).count();
        Some((code, fixups))
    }

    pub fn block_gplus(&self, block: &Block) -> bool {
        gplus(&block_insns(&block.code, &block.relocs))
    }

    pub fn looks_framed(&self, body: &TpuBody<'_>) -> bool {
        body.code.starts_with(b"\x55\x89\xe5")
            && [b"\x5d\xc3", b"\x5d\xcb", b"\xc9\xc3", b"\xc9\xcb"]
                .iter().any(|tail| body.code.ends_with(*tail))
    }

    pub fn lifted_io(&self, body: &TpuBody<'_>) -> (bool, bool) {
        let mut calls = false;
        let mut checked = false;
        for reloc in &body.relocs {
            if reloc.rtype >> 6 == 0 && reference(reloc) == 3 && Some(reloc.unit_num) == self.system_unit {
                calls = true;
                checked |= Some(reloc.rblock / 8) == self.io_check;
            }
        }
        (calls, checked)
    }

    fn word_argument(&self, entry: i64, system: bool) -> Option<Option<(&str, &str)>> {
        let argument = if system {
            match self.system_arity.get(&entry)?.as_slice() {
                [] => return Some(None),
                [(passing, kind)] => (passing.as_str(), kind.as_str()),
                _ => return None,
            }
        } else if let Some(proc) = self.unit.code_symbols.procs.iter().rev().find(|proc| proc.entry == entry) {
            if let Some(sig) = &proc.sig {
                match sig.params.as_slice() {
                    [] => return Some(None),
                    [param] => (param.passing.as_str(), param.kind.as_str()),
                    _ => return None,
                }
            } else {
                return (proc.num_args == 0).then_some(None);
            }
        } else {
            return self.names.contains_key(&entry).then_some(None);
        };
        let (passing, kind) = argument;
        (passing == "var" || passing == "value"
            && matches!(kind, "ShortInt" | "Byte" | "Char" | "Boolean" | "Word" | "Integer"))
            .then_some(Some(argument))
    }

    fn variable_argument(&self, reloc: &Reloc) -> Option<&str> {
        if Some(reloc.unit_num) == self.own_unit && reloc.rblock == 0 {
            let variable = self.unit.data_symbols.variables.iter().find(|variable| {
                variable.block == 0 && (variable.offset..variable.offset + variable.size).contains(&reloc.roffset)
            })?;
            return (variable.offset == reloc.roffset).then_some(variable.name.as_str());
        }
        if Some(reloc.unit_num) != self.system_unit {
            return None;
        }
        let space = match reloc.rtype >> 6 { 2 if reloc.rblock == 0 => 0, 3 => 1, _ => return None };
        self.system_data.get(&(space, reloc.roffset)).map(String::as_str)
    }

    /// Lift an entire straight-line call body when every call and argument is identified.
    pub fn pascal_sequence(&self, body: &TpuBody<'_>, init: bool) -> Option<(Vec<String>, bool)> {
        if self.version != TpuVersion::Tp70 {
            return None;
        }
        let insns = block_insns(body.code, &body.relocs);
        let [push_bp, mov_bp, middle @ .., pop_bp, tail] = insns.as_slice() else { return None };
        if push_bp.text() != "push bp" || mov_bp.text() != "mov bp, sp" || pop_bp.text() != "pop bp"
            || tail.text() != if init { "retf" } else { "ret" }
        {
            return None;
        }
        let at: HashMap<_, _> = body.relocs.iter().map(|reloc| (reloc.offset, reloc)).collect();
        let reloc_at = |insn: &MInsn| at.get(&(insn.addr + 1)).copied();
        let checked = matches!(middle, [first, second, ..] if second.id == X86_INS_LCALL
            && (first.text() == "xor ax, ax" || first.id == X86_INS_MOV
                && first.op_str.starts_with("ax, ") && reloc_at(first).is_none())
            && reloc_at(second).is_some_and(|reloc| {
                reference(reloc) == 3 && reloc.rtype >> 6 == 0 && reloc.roffset == 0
                    && Some(reloc.unit_num) == self.system_unit && Some(reloc.rblock / 8) == self.stack_check
            }));
        let middle = if checked { &middle[2..] } else { middle };
        let mut output = Vec::new();
        let mut begin = 0;
        for (position, insn) in middle.iter().enumerate() {
            let near = near_call(insn);
            let far = insn.id == X86_INS_LCALL;
            if !near && !far {
                if insn.branch_target.is_some() {
                    return None;
                }
                continue;
            }
            let reloc = reloc_at(insn).filter(|reloc| reloc.rtype >> 6 == 0 && reloc.roffset == 0)?;
            let own = Some(reloc.unit_num) == self.own_unit;
            // Inside System itself an own entry can share a number with a
            // stock System routine. Resolve its name and arity together.
            let system = !own && Some(reloc.unit_num) == self.system_unit;
            let entry = reloc.rblock / 8;
            let name = if own && near && reference(reloc) == 0 {
                self.names.get(&entry)?
            } else if system && far && reference(reloc) == 3 {
                self.system_entries.get(&entry)?
            } else {
                return None;
            };
            let mut pushes = &middle[begin..position];
            begin = position + 1;
            if pushes.last().is_some_and(|insn| insn.text() == "push cs") {
                if !near {
                    return None;
                }
                pushes = &pushes[..pushes.len() - 1];
            }
            match self.word_argument(entry, system)? {
                None if pushes.is_empty() => output.push(format!("{name};")),
                None => return None,
                Some(("var", _)) => {
                    let [load, segment, offset] = pushes else { return None };
                    let (register, _) = word_load(load)?;
                    if segment.id != X86_INS_PUSH || offset.id != X86_INS_PUSH
                        || !matches!(segment.op_str.as_str(), "ds" | "es" | "ss") || offset.op_str != register
                    {
                        return None;
                    }
                    let value = self.variable_argument(reloc_at(load)?)?;
                    output.push(format!("{name}({value});"));
                }
                Some((_, kind)) => {
                    let value = match pushes {
                        [push] if push.id == X86_INS_PUSH && reloc_at(push).is_none() => immediate(&push.op_str)?,
                        [load] if reloc_at(load).is_none() => {
                            let ("ax", value) = word_load(load)? else { return None };
                            immediate(value)?
                        }
                        [load, push] if push.id == X86_INS_PUSH && reloc_at(load).is_none() => {
                            let (register, value) = word_load(load)?;
                            if register != push.op_str { return None }
                            immediate(value)?
                        }
                        _ => return None,
                    };
                    output.push(format!("{name}({});", literal(kind, value)?));
                }
            }
        }
        (begin == middle.len()).then_some((output, checked))
    }
}

fn word_load(insn: &MInsn) -> Option<(&str, &str)> {
    let (register, value) = insn.op_str.split_once(',')?;
    let register = register.trim();
    (insn.id == X86_INS_MOV && matches!(register, "ax" | "bx" | "cx" | "dx" | "si" | "di"))
        .then_some((register, value.trim()))
}

fn immediate(text: &str) -> Option<i64> {
    let text = text.trim();
    let (negative, text) = text.strip_prefix('-').map_or((false, text), |text| (true, text));
    let value = if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_suffix('h')) {
        i64::from_str_radix(hex, 16).ok()?
    } else {
        text.parse().ok()?
    };
    Some(if negative { -value } else { value })
}

fn literal(kind: &str, value: i64) -> Option<String> {
    match (kind, value) {
        ("Boolean", 0) => Some("False".into()),
        ("Boolean", 1) => Some("True".into()),
        ("Char", 0..=255) => Some(format!("#{value}")),
        ("Byte", 0..=255) | ("ShortInt", -128..=127) | ("Word", 0..=65535) | ("Integer", -32768..=32767) =>
            Some(value.to_string()),
        _ => None,
    }
}

fn near_call(insn: &MInsn) -> bool {
    insn.id == X86_INS_CALL && !has_pfx(&insn.raw, b"\xf2")
}

#[derive(PartialEq, Eq)]
enum ItemKind {
    Raw,
    Call,
    NearCall,
    Jump,
    RelativeCall,
    RelativeJump,
    UnresolvedFar,
}

struct Item {
    insn: MInsn,
    kind: ItemKind,
    target: String,
}

pub struct TpuBodyItems {
    items: Vec<Item>,
    pub had_frame: bool,
    pub had_check: bool,
    pub gplus: bool,
}

fn raw_target(body: &TpuBody<'_>, insn: &MInsn) -> Option<(i64, i64)> {
    let raw = insn.branch_target?;
    let target = if raw >= 32768 {
        let target = raw - 65536;
        (-body.base..0).contains(&target).then_some(target)?
    } else {
        (raw >= -body.base).then_some(raw)?
    };
    let absolute = target + body.base;
    if !(0..body.end).contains(&absolute) {
        return None;
    }
    let &(_, owner) = body.starts.iter().rev().find(|&&(start, _)| start <= absolute)?;
    Some((target, owner))
}

impl TpuBodyModel<'_> {
    pub fn body_items(&self, body: &TpuBody<'_>, with_frame: bool) -> TpuBodyItems {
        self.decode_items(body.code, &body.relocs, with_frame, Some(body))
    }

    /// List an entire block, including literal bytes before an entry. Only
    /// named, same-unit relative calls resolve without an entry context.
    pub fn visible_texts(&self, block: &Block) -> Vec<String> {
        self.block_texts(block, true)
    }

    fn block_texts(&self, block: &Block, with_frame: bool) -> Vec<String> {
        self.decode_items(&block.code, &block.relocs, with_frame, None).items.into_iter().map(|item| {
            if item.kind == ItemKind::Raw { item.insn.text() } else { format!("call {}", item.target) }
        }).collect()
    }

    fn entry_block(&self, index: i64) -> Result<Option<&Block>, String> {
        let entry = self.unit.code.entries.get(index as usize)
            .ok_or_else(|| format!("missing entry {index}"))?;
        entry.block.map(|block| self.unit.code.blocks.get(block as usize)
            .ok_or_else(|| format!("entry {index} references missing block {block}"))).transpose()
    }

    pub fn unit_body_texts(&self) -> Result<IndexMap<String, Vec<String>>, String> {
        let mut texts = IndexMap::new();
        for proc in &self.unit.code_symbols.procs {
            if let Some(block) = self.entry_block(proc.entry)? {
                let with_frame = self.version != TpuVersion::Tp70 || proc.code_type & 0x80 == 0;
                texts.insert(proc.name.clone(), self.block_texts(block, with_frame));
            }
        }
        Ok(texts)
    }

    pub fn init_body_texts(&self) -> Result<Option<Vec<String>>, String> {
        if self.unit.code.entries.is_empty() {
            return Ok(None);
        }
        Ok(self.entry_block(0)?.map(|block| self.visible_texts(block)))
    }

    fn decode_items(
        &self, code: &[u8], fixes: &[Reloc], with_frame: bool, context: Option<&TpuBody<'_>>,
    ) -> TpuBodyItems {
        let all = block_insns(code, fixes);
        let relocs: HashMap<_, _> = fixes.iter().map(|reloc| (reloc.offset, reloc)).collect();
        let check_ok = |insn: &MInsn| {
            let Some(reloc) = relocs.get(&(insn.addr + 1)) else { return false };
            reference(reloc) == 3 && reloc.rtype >> 6 == 0 && reloc.roffset == 0
                && Some(reloc.unit_num) == self.system_unit && Some(reloc.rblock / 8) == self.stack_check
        };
        let (visible, had_frame, had_check) = if with_frame {
            frame(&all, |insn| self.version == TpuVersion::Tp55 || check_ok(insn))
        } else {
            (all.as_slice(), false, false)
        };
        let mut items: Vec<Item> = Vec::new();
        for insn in visible {
            let reloc = relocs.get(&(insn.addr + 1)).copied();
            let call = near_call(insn);
            let jump = insn.id == X86_INS_JMP && !has_pfx(&insn.raw, b"\xf2");
            let far_call = insn.id == X86_INS_LCALL;
            let mut kind = ItemKind::Raw;
            let mut operand = String::new();
            if let Some(reloc) = reloc.filter(|reloc| reloc.rtype >> 6 == 0) {
                let entry = reloc.rblock / self.entry_size();
                let own = Some(reloc.unit_num) == self.own_unit;
                let system = Some(reloc.unit_num) == self.system_unit;
                let name = if context.is_none() {
                    (own && call && reloc.rblock % self.entry_size() == 0 && !self.standins.contains_key(&entry))
                        .then(|| self.names.get(&entry)).flatten()
                } else if reloc.roffset == 0 {
                    if own { self.names.get(&entry) } else if system { self.system_entries.get(&entry) } else { None }
                } else {
                    None
                };
                if let Some(name) = name.filter(|_| {
                    reference(reloc) == 0 && (call || jump) || reference(reloc) == 3 && far_call
                }) {
                    if call && items.last().is_some_and(|item| {
                        item.kind == ItemKind::Raw && item.insn.text() == "push cs" && item.insn.end() == insn.addr
                    }) {
                        items.pop();
                    }
                    kind = if jump { ItemKind::Jump }
                        else if call && (!own || self.far.get(&entry).copied().unwrap_or(self.version == TpuVersion::Tp70)) {
                            ItemKind::NearCall
                        } else { ItemKind::Call };
                    operand.clone_from(name);
                } else if far_call && reference(reloc) == 3 {
                    let unit = self.unit.code.units.get(&reloc.unit_num).cloned()
                        .unwrap_or_else(|| format!("unit@{:02X}", reloc.unit_num));
                    operand = format!("{unit}.entry@{:04X}h", reloc.rblock);
                    kind = ItemKind::UnresolvedFar;
                }
            } else if reloc.is_none() && (call || jump) {
                if let Some(body) = context {
                    if let Some((target, _)) = raw_target(body, insn).filter(|&(_, owner)| owner != body.entry) {
                        operand = format!("${:+}", target - insn.addr);
                        kind = if call { ItemKind::RelativeCall } else { ItemKind::RelativeJump };
                    }
                }
            }
            items.push(Item { insn: insn.clone(), kind, target: operand });
        }
        if !with_frame && items.last().is_some_and(|item| {
            item.kind == ItemKind::Raw && matches!(item.insn.text().as_str(), "ret" | "retf")
        }) {
            items.pop();
        }
        TpuBodyItems { items, had_frame, had_check, gplus: gplus(&all) }
    }
}

fn prefixes(byte: u8) -> bool {
    matches!(byte, 0xF0 | 0xF2 | 0xF3 | 0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65 | 0x66 | 0x67)
}

fn branch_bytes(raw: &[u8]) -> bool {
    raw.iter().copied().find(|&byte| !prefixes(byte)).is_some_and(|byte| {
        matches!(byte, 0x70..=0x7F | 0xE0..=0xE3 | 0xE8 | 0xE9 | 0xEB | 0x9A | 0xEA)
    })
}

fn needs_286(raw: &[u8]) -> bool {
    for (index, &byte) in raw.iter().enumerate() {
        if matches!(byte, 0x66 | 0x67) {
            return true;
        }
        if !prefixes(byte) {
            return match byte {
                0xC0 | 0xC1 => raw.len() - index < 3 || raw.last() != Some(&1),
                _ => matches!(byte, 0x0F | 0x60..=0x63 | 0x68..=0x6F | 0xC8 | 0xC9),
            };
        }
    }
    false
}

/// Render a plain inline byte run for Turbo Pascal 5.5.
pub fn render_inline(insns: &[MInsn], indent: &str) -> Vec<String> {
    let last = insns.iter().rposition(|insn| !insn.reloc);
    let mut lines = Vec::new();
    if last.is_some() {
        lines.push(format!("{indent}inline("));
    }
    for (index, insn) in insns.iter().enumerate() {
        if insn.reloc {
            lines.push(format!("{indent}  {{ {} -- segment reloc, NOT encodable in inline() }}", insn.text()));
        } else {
            let bytes = insn.encoded().iter().map(|byte| format!("${byte:02X}")).collect::<Vec<_>>().join("/");
            let separator = if Some(index) == last { "" } else { "/" };
            lines.push(format!("{indent}  {bytes}{separator} {{ {} }}", insn.text()));
        }
    }
    if last.is_some() {
        lines.push(format!("{indent});"));
    }
    lines
}

impl TpuBodyItems {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn render(&self, version: TpuVersion, indent: &str, allow_286: bool) -> Vec<String> {
        let mut lines = Vec::new();
        if version == TpuVersion::Tp55 {
            let mut run = Vec::new();
            for item in &self.items {
                let name = match item.kind {
                    ItemKind::Raw => {
                        run.push(item.insn.clone());
                        continue;
                    }
                    ItemKind::Call => {
                        lines.extend(render_inline(&run, indent));
                        run.clear();
                        lines.push(format!("{indent}{};", item.target));
                        continue;
                    }
                    ItemKind::NearCall => "ncall",
                    ItemKind::Jump => "jmp",
                    ItemKind::RelativeCall => "relcall",
                    ItemKind::RelativeJump => "reljmp",
                    ItemKind::UnresolvedFar => "call far",
                };
                lines.extend(render_inline(&run, indent));
                run.clear();
                lines.push(format!("{indent}{{ {name} {}: not expressible in TP 5.5 source }}", item.target));
            }
            lines.extend(render_inline(&run, indent));
            return lines;
        }
        if self.items.is_empty() {
            return lines;
        }
        let addresses: HashSet<_> = self.items.iter().map(|item| item.insn.addr).collect();
        let labels: HashMap<_, _> = self.items.iter().filter(|item| item.kind == ItemKind::Raw)
            .filter_map(|item| item.insn.branch_target.filter(|target| addresses.contains(target))
                .map(|target| (target, format!("@L{target:04X}")))).collect();
        lines.push(format!("{indent}asm"));
        static NUMERIC_TARGET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"0x[0-9a-fA-F]+\s*$").unwrap());
        for item in &self.items {
            let insn = &item.insn;
            if let Some(label) = labels.get(&insn.addr) {
                lines.push(format!("{indent} {label}:"));
            }
            let target = &item.target;
            let text = match item.kind {
                ItemKind::Raw => {
                    let note = match insn.branch_target {
                        Some(target) if !labels.contains_key(&target) =>
                            Some(format!("{} {target:04X}h: target outside reconstructed block", insn.mnemonic)),
                        None if branch_bytes(&insn.raw) && NUMERIC_TARGET.is_match(&insn.op_str) =>
                            Some(format!("{} {}: unspellable branch encoding", insn.mnemonic, insn.op_str)),
                        _ if !allow_286 && needs_286(&insn.raw) =>
                            Some(format!("{} {}: 286-only, unit is not $G+", insn.mnemonic, insn.op_str)),
                        _ => None,
                    };
                    if let Some(note) = note {
                        let bytes = insn.encoded().iter().map(|byte| format!("${byte:02X}")).collect::<Vec<_>>().join(", ");
                        format!("db {bytes} {{ {note} }}")
                    } else {
                        crate::s1a::basm(insn, &labels, None, None, None, None, None, None)
                    }
                }
                ItemKind::Call | ItemKind::RelativeCall => format!("call {target}"),
                ItemKind::NearCall => format!("call near ptr {target}"),
                ItemKind::Jump => format!("jmp near ptr {target}"),
                ItemKind::RelativeJump => format!("jmp {target}"),
                ItemKind::UnresolvedFar => format!("{{ call far {target}: not assemblable as-is }}"),
            };
            lines.push(format!("{indent}  {text}"));
        }
        lines.push(format!("{indent}end;"));
        lines
    }
}

#[cfg(all(test, not(feature = "python")))]
mod raw_entry_tests {
    use super::*;

    /// The Windows System unit has entries beyond the end of their block.
    #[test]
    fn raw_entry_clamps_to_the_stored_block() {
        let raw = include_bytes!("../../corpus/TP70/TURBO.TPL/SYSTEM.TPU");
        let mut unit = crate::tpu_layout::read_tpu(raw, TpuVersion::Tp70).unwrap();
        let (index, block) = unit.code.entries.iter().find_map(|entry| Some((entry.index as usize, entry.block?))).unwrap();
        let size = unit.code.blocks[block as usize].code.len() as i64;
        for (offset, expected) in [(size - 2, 2), (size, 0), (size + 6, 0)] {
            unit.code.entries[index].offset = offset;
            let model = TpuBodyModel::new(&unit, TpuVersion::Tp70);
            assert_eq!(model.raw_entry(index as i64).unwrap().0.len(), expected);
        }
    }
}
