//! Calls of stock unit procedures with `var` and value arguments, read
//! through the interface of the unit's TPU.
//!
//! TPC pushes the arguments in declaration order: a `var` argument or a
//! string as `mov di, offset; push ds|cs; push di`, a byte as
//! `mov al, value; push ax` and a word as `mov ax, value; push ax` or
//! `push word ptr [cell]`. A parameter's type tag is the offset of the type
//! descriptor in the TPU that declares it, so a record type such as
//! `Registers` of Dos is found among the interface types of that unit.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use indexmap::IndexMap;

use crate::s6::MInsn;
use crate::x86_ids::X86_INS_LCALL;

/// One parameter of a stock procedure: passed by reference, and the kind
/// of the variable or value it takes (`word`, `byte`, `string`,
/// `type:Registers`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StockParam {
    pub var: bool,
    pub kind: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StockProcedure {
    pub name: String,
    pub params: Vec<StockParam>,
}

pub type StockProcedures = IndexMap<(i64, i64), StockProcedure>;

/// A record type of a stock unit and its fields: name, offset, kind and
/// string capacity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StockRecord {
    pub name: String,
    pub size: i64,
    pub fields: Vec<(String, i64, String, Option<i64>)>,
    /// The offsets of every field, also those of unknown kind.
    pub all_offsets: Vec<i64>,
}

pub type StockRecords = HashMap<String, StockRecord>;

fn scalar_kind(tag: i64) -> Option<&'static str> {
    Some(match crate::tpu_signatures::scalar_type(tag)? {
        "Byte" => "byte",
        "Word" => "word",
        "Integer" => "integer",
        _ => return None,
    })
}

fn field_kind(spell: &str) -> Option<(String, Option<i64>)> {
    if let Some(capacity) = spell.strip_prefix("string[").and_then(|rest| rest.strip_suffix(']')) {
        return Some(("string".into(), Some(capacity.parse().ok()?)));
    }
    Some((match spell {
        "Byte" => "byte",
        "Word" => "word",
        "Integer" => "integer",
        "LongInt" => "longint",
        _ => return None,
    }.into(), None))
}

/// The procedures of the stock units at `entries` whose parameters all
/// have a known kind, and the record types those parameters use.
pub fn stock_procedures(
    root: &Path, providers: &IndexMap<i64, String>, entries: &IndexMap<i64, IndexMap<i64, String>>,
) -> (StockProcedures, StockRecords) {
    let mut procedures = StockProcedures::new();
    let mut records = StockRecords::new();
    if providers.is_empty() {
        return (procedures, records);
    }
    let units: HashSet<String> = providers.values().cloned().collect();
    let signatures = crate::tpu_signatures::stock_signatures_at(root, &units);
    let types = crate::tpu_signatures::stock_types_at(root, &units);
    for (&paragraph, unit) in providers {
        let Some(names) = entries.get(&paragraph) else { continue };
        for (&offset, name) in names {
            let Some(signature) = signatures.get(&(unit.clone(), name.clone())) else { continue };
            if signature.result_tag.is_some() || signature.params.len() as i64 != signature.nargs {
                continue;
            }
            let params: Option<Vec<_>> = signature.params.iter().map(|&(tag, passing)| {
                let own = types.get(&(unit.clone(), tag));
                // The tags of System's types and of the unit's own types are
                // offsets in different TPUs.
                let kind = match (scalar_kind(tag), own) {
                    (Some(kind), None) => kind.to_owned(),
                    (None, Some(record)) if record.kind == "record" => {
                        records.insert(record.name.clone(), StockRecord {
                            name: record.name.clone(), size: record.size,
                            fields: record.fields.iter().filter_map(|(field, at, spell)| {
                                let (kind, capacity) = field_kind(spell)?;
                                Some((field.clone(), *at, kind, capacity))
                            }).collect(),
                            all_offsets: record.fields.iter().map(|field| field.1).collect(),
                        });
                        format!("type:{}", record.name)
                    }
                    (None, Some(string)) if string.kind == "string" && passing == 2 => "string".into(),
                    _ => return None,
                };
                match passing {
                    6 => Some(StockParam { var: true, kind }),
                    2 if !kind.starts_with("type:") => Some(StockParam { var: false, kind }),
                    _ => None,
                }
            }).collect();
            // Calls with value scalars only are the rows' of the row table.
            if let Some(params) = params.filter(|params| params.iter().any(|param| param.var || param.kind == "string")) {
                procedures.insert((paragraph, offset), StockProcedure { name: name.clone(), params });
            }
        }
    }
    (procedures, records)
}

/// One argument as pushed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StockArg {
    /// Depth of a local or a copied value string below bp.
    Frame(i64),
    /// The address of a cell of the data segment.
    Data(i64),
    /// A string in the code segment.
    Code(i64),
    /// A word cell pushed by value.
    Word(i64),
    /// A byte cell pushed by value.
    Byte(i64),
    Number(i64),
}

fn word(low: u8, high: u8) -> i64 {
    i64::from(u16::from_le_bytes([low, high]))
}

/// Parse the arguments of the stock call that the pushes at `pos` set up.
pub fn parse_call(
    code: &[MInsn], pos: usize, procedures: &StockProcedures,
) -> Option<((i64, i64), Vec<StockArg>, usize)> {
    let raw = |at: usize| code.get(at).filter(|insn| !insn.reloc).map(|insn| insn.raw.as_slice());
    let call = code.get(pos..)?.iter().take(48).position(|insn| insn.id == X86_INS_LCALL)? + pos;
    let key = code[call].far_call?;
    let procedure = procedures.get(&key)?;
    let mut at = pos;
    let mut args = Vec::new();
    for param in &procedure.params {
        let address = || match (raw(at)?, raw(at + 1)?, raw(at + 2)?) {
            ([0xBF, low, high], [segment @ (0x1E | 0x0E)], [0x57]) => Some((*segment, word(*low, *high))),
            ([0x8d, 0xbe, lo, hi], [0x16], [0x57]) => Some((0x16, -i64::from(i16::from_le_bytes([*lo, *hi])))),
            ([0x8d, 0x7e, disp], [0x16], [0x57]) => Some((0x16, -i64::from(*disp as i8))),
            _ => None,
        };
        let (arg, used) = if param.var || param.kind == "string" {
            let (segment, offset) = address()?;
            match (segment, param.var) {
                (0x16, _) if offset > 0 && crate::config::active().layout_flags().runtime_evidence =>
                    (StockArg::Frame(offset), 3),
                (0x1E, _) => (StockArg::Data(offset), 3),
                (0x0E, false) => (StockArg::Code(offset), 3),
                _ => return None,
            }
        } else if param.kind == "byte" {
            match (raw(at)?, raw(at + 1)?) {
                ([0xB0, value], [0x50]) => (StockArg::Number(i64::from(*value)), 2),
                ([0xA0, low, high], [0x50]) => (StockArg::Byte(word(*low, *high)), 2),
                _ => return None,
            }
        } else {
            match raw(at)? {
                [0xB8, low, high] if raw(at + 1)? == [0x50] => (StockArg::Number(word(*low, *high)), 2),
                [0x31, 0xC0] if raw(at + 1)? == [0x50] => (StockArg::Number(0), 2),
                [0xFF, 0x36, low, high] => (StockArg::Word(word(*low, *high)), 1),
                [0x6A, value] if *value < 0x80 => (StockArg::Number(i64::from(*value)), 1),
                [0x68, low, high] => (StockArg::Number(word(*low, *high)), 1),
                _ => return None,
            }
        };
        args.push(arg);
        at += used;
    }
    (at == call).then_some((key, args, call + 1))
}

/// The fields of a record that can be named by offset: a known kind, not
/// at the start (which names the record) and no other field at the same
/// offset, as the arms of `Registers` overlap.
pub fn named_fields(record: &StockRecord) -> Vec<(i64, String, String, Option<i64>)> {
    record.fields.iter().filter(|(_, offset, _, _)| {
        // A field of unknown kind still occupies its offset.
        *offset != 0 && record.all_offsets.iter().filter(|other| *other == offset).count() == 1
    }).map(|(name, offset, kind, capacity)| (*offset, name.clone(), kind.clone(), *capacity)).collect()
}

fn compatible(item: &str, field: &str) -> bool {
    match field {
        "byte" => matches!(item, "byte" | "shortint"),
        "word" | "integer" => matches!(item, "word" | "integer"),
        _ => item == field,
    }
}

/// Declare the record at `offset` over the cells it covers. Every cell the
/// program uses there must be one of its named fields.
fn declare_record(items: &mut Vec<crate::data_layout::DataItem>, offset: i64, record: &StockRecord) -> bool {
    let end = offset + record.size;
    let fields = named_fields(record);
    let mut kept = Vec::new();
    for (kind, at, size) in items.iter() {
        let (at, size) = (*at, *size);
        if at + size <= offset || at >= end {
            kept.push((kind.clone(), at, size));
            continue;
        }
        if kind == "filler" {
            if at < offset {
                kept.push((kind.clone(), at, offset - at));
            }
            if at + size > end {
                kept.push((kind.clone(), end, at + size - end));
            }
            continue;
        }
        let field = fields.iter().find(|(relative, _, field, _)| offset + relative == at && compatible(kind, field));
        let width = match field.map(|field| field.2.as_str()) {
            Some("byte") => 1,
            Some("word" | "integer") => 2,
            Some("longint") => 4,
            Some("string") => field.and_then(|field| field.3).map_or(0, |capacity| capacity + 1),
            _ => 0,
        };
        if width != size || at + size > end {
            return false;
        }
    }
    kept.push((format!("type:{}", record.name), offset, record.size));
    kept.sort_by_key(|item| item.1);
    *items = kept;
    true
}

/// Declare the cells that the stock calls of `code` pass by reference:
/// a record as its type, a scalar as its kind.
pub fn declare_reference_cells(
    items: &mut Vec<crate::data_layout::DataItem>, code: &[MInsn], procedures: &StockProcedures,
    records: &StockRecords, owned: impl Fn(i64, i64) -> bool,
) {
    let mut evidence = IndexMap::new();
    for (offset, kind, size) in reference_cells(code, procedures, records) {
        if !owned(offset, size) {
            continue;
        }
        if let Some(record) = kind.strip_prefix("type:").and_then(|name| records.get(name)) {
            if !items.iter().any(|item| item.1 == offset && item.0 == kind) {
                declare_record(items, offset, record);
            }
        } else if let Some(kind) = ["byte", "word", "integer"].into_iter().find(|known| *known == kind) {
            evidence.insert(offset, kind);
        }
    }
    if let Some(refined) = crate::data_layout::refine_global_items(items, &evidence, None) {
        *items = refined;
    }
}

/// The cells that the stock calls in `code` pass by reference, with the
/// kind and size of their parameters.
pub fn reference_cells(
    code: &[MInsn], procedures: &StockProcedures, records: &StockRecords,
) -> Vec<(i64, String, i64)> {
    reference_locations(code, procedures, records, false)
}

pub(crate) fn reference_locations(
    code: &[MInsn], procedures: &StockProcedures, records: &StockRecords, frame: bool,
) -> Vec<(i64, String, i64)> {
    let mut cells = Vec::new();
    for (index, insn) in code.iter().enumerate() {
        let Some(key) = insn.far_call.filter(|_| insn.id == X86_INS_LCALL) else { continue };
        let Some(procedure) = procedures.get(&key) else { continue };
        let pushes = 3 * procedure.params.len();
        let found = (index.saturating_sub(pushes)..index).find_map(|start| {
            parse_call(code, start, procedures).filter(|&(_, _, stop)| stop == index + 1)
        });
        let Some((_, args, _)) = found else { continue };
        for (param, arg) in procedure.params.iter().zip(args) {
            let offset = match arg {
                StockArg::Data(offset) if !frame => offset,
                StockArg::Frame(depth) if frame && param.kind.starts_with("type:") => depth,
                _ => continue,
            };
            if !param.var {
                continue;
            }
            let size = match param.kind.as_str() {
                "byte" => 1,
                "word" | "integer" => 2,
                kind => match kind.strip_prefix("type:").and_then(|name| records.get(name)) {
                    Some(record) => record.size,
                    None => continue,
                },
            };
            cells.push((offset, param.kind.clone(), size));
        }
    }
    cells
}
