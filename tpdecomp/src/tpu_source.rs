//! Source declarations recovered from the symbol and data tables of a TPU.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use indexmap::IndexMap;

use crate::tpu_layout::{
    read_symbol_tables, ConstVarSym, DataBlock, FieldSym, ParsedTpu, ProcSig, TpuVersion,
    TypeSym, VarSym,
};

pub struct TpuDeclarations {
    pub directives: Vec<String>,
    pub interface: Vec<String>,
    pub implementation_data: Vec<String>,
}

pub struct ForgedImplementation {
    pub directives: Vec<String>,
    pub source: Vec<String>,
}

pub(crate) fn sibling_paths(path: &Path) -> Vec<std::path::PathBuf> {
    let directory = path.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut entries: Vec<_> = entries.flatten().filter(|entry| {
        let name = entry.file_name();
        Some(name.as_os_str()) != path.file_name()
            && entry.path().extension().is_some_and(|ext| ext.eq_ignore_ascii_case("tpu"))
    }).collect();
    entries.sort_by_key(|entry| entry.file_name());
    entries.into_iter().map(|entry| entry.path()).collect()
}

/// Load neighboring compiled units in filename order, with the first name taking precedence.
pub fn sibling_units(path: &Path) -> (IndexMap<String, ParsedTpu>, Vec<(String, String)>) {
    let mut siblings = IndexMap::new();
    let mut skipped = Vec::new();
    for sibling in sibling_paths(path) {
        let decoded = std::fs::read(&sibling).map_err(|error| error.to_string()).and_then(|raw| {
            let version = TpuVersion::from_magic(&raw).ok_or("unknown TPU header")?;
            crate::tpu_layout::read_tpu(&raw, version).map_err(|error| error.to_string())
        });
        match decoded {
            Ok(unit) if !unit.code.name.is_empty() => {
                siblings.entry(unit.code.name.to_lowercase()).or_insert(unit);
            }
            Ok(_) => {}
            Err(reason) => skipped.push((
                sibling.file_name().unwrap_or_default().to_string_lossy().into_owned(), reason,
            )),
        }
    }
    (siblings, skipped)
}

fn forged_names(unit: &ParsedTpu, names: &IndexMap<i64, String>) -> IndexMap<String, String> {
    let own: HashSet<_> = unit.data_symbols.variables.iter().map(|symbol| symbol.name.to_lowercase())
        .chain(unit.code_symbols.procs.iter().map(|symbol| symbol.name.to_lowercase())).collect();
    let mut owners: HashMap<_, HashSet<_>> = HashMap::new();
    for name in names.values() {
        if let Some((owner, base)) = name.split_once('.') {
            owners.entry(base.to_lowercase()).or_default().insert(owner.to_lowercase());
        }
    }
    let mut replacements = IndexMap::new();
    for (&offset, name) in names {
        let spelling = if let Some((_, base)) = name.split_once('.') {
            let key = base.to_lowercase();
            if own.contains(&key) || owners[&key].len() > 1 { name.clone() } else { base.into() }
        } else {
            let key = name.to_lowercase();
            if matches!(key.as_str(), "input" | "output") && own.contains(&key) {
                format!("System.{name}")
            } else {
                name.clone()
            }
        };
        for prefix in ['G', 'B'] {
            replacements.insert(format!("{prefix}{offset:04X}"), spelling.clone());
        }
    }
    replacements
}

/// Render the implementation of a TP 7.x unit through an in-memory forged link.
pub fn forged_implementation(
    root: &Path, unit: &ParsedTpu, siblings: &IndexMap<String, ParsedTpu>,
    line_tables: &BTreeMap<String, crate::tpulines::ProcLines>,
) -> Result<ForgedImplementation, String> {
    use crate::exe::{decode_main, plan_linked_bodies, plan_linked_unit, recover_linked_body_parameters};
    use crate::s1b::SpanCtx;
    use crate::unit_text::{render_linked_procedures, LinkedProcedureOptions, UnitDeclarations, UnitPreamble};

    let forged = crate::tpu_link::forge_default(root, unit, siblings)
        .map_err(|error| format!("forge: {error:?}"))?.ok_or("forge declined")?;
    let mz = crate::mz::parse_mz_bytes(&forged.image).map_err(|error| format!("forge MZ: {error:?}"))?;
    let paragraph = forged.unit_paragraph;
    let plan = plan_linked_unit(&mz, paragraph, forged.entries.clone(), BTreeMap::new())?;
    let base = paragraph as usize * 16;
    let end = base + plan.code.size as usize;
    let segment = mz.image.get(base..end.min(mz.image.len())).ok_or("bounds")?;
    let body_error = |(address, reason): (i64, &'static str)| format!("${address:04X}: {reason}");
    let bodies = plan_linked_bodies(segment, &plan, forged.data_paragraph).map_err(body_error)?;
    let mut context = SpanCtx {
        paragraph, rtl_safe: true, string_caps: forged.variables.caps.clone(),
        standard_files: Some(forged.variables.standards.clone()),
        data_syms: forged.data_symbols, declined_calls: forged.declined_calls,
        ..SpanCtx::default()
    };
    context.code_units.insert(paragraph, (unit.code.name.clone(), format!("TPDR{paragraph:04X}")));
    context.code_units.insert(forged.system_paragraph, (
        "System".into(), format!("TPDR{:04X}", forged.system_paragraph),
    ));
    context.entries.insert(paragraph, forged.entries);
    let requested = forged.segment_names.values().cloned().collect();
    let signatures = crate::tpu_signatures::stock_signatures_at(root, &requested);
    for (segment, entries) in forged.pseudo_entries {
        let name = &forged.segment_names[&segment];
        context.code_units.insert(segment, (name.clone(), format!("TPDR{segment:04X}")));
        let known: IndexMap<_, _> = entries.iter().filter_map(|(&address, routine)| {
            signatures.get(&(name.clone(), routine.clone())).cloned().map(|sig| (address, sig))
        }).collect();
        if !known.is_empty() {
            context.sigs.insert(segment, known);
        }
        context.entries.insert(segment, entries);
    }
    context.own_entries.clone_from(&context.entries);
    context.variables = forged.variables.items.iter().map(|(kind, offset, _)| {
        (*offset, (format!("G{offset:04X}"), kind.clone()))
    }).collect();
    let main = decode_main(&mz);
    let paragraphs: Vec<_> = context.code_units.keys().copied().collect();
    let maps = crate::s3::PopsMaps {
        paragraph, system_seg: plan.system,
        unit_rets: crate::exe::unit_return_map(&mz, &paragraphs).into_iter().collect(),
        pre_rets: crate::exe::pre_entry_return_map(&main.pre_entry).into_iter().collect(),
        helper_pops: plan.helpers.iter().map(|(&address, helper)| (address, helper.pops)).collect(),
    };
    let slots = recover_linked_body_parameters(
        &plan, &bodies, &maps, &[("main".into(), main.instructions)], &context.variables,
    );
    let aliases = slots.values().flatten().filter_map(|slot| {
        slot.capacity.filter(|_| slot.typename == "string")
    }).map(|size| (size, format!("TSTR{size}"))).collect();
    let recorded_lines = plan.entries.iter().filter_map(|(&start, name)| {
        line_tables.get(name).or_else(|| line_tables.get(&name.to_lowercase()))
            .map(|record| (start, record.c))
    }).collect();
    let renames = forged_names(unit, &forged.variables.names);
    let rendered = render_linked_procedures(&plan, bodies, context, LinkedProcedureOptions {
        data_paragraph: forged.data_paragraph, slots: &slots, string_aliases: &aliases,
        recorded_lines: &recorded_lines, line_tables, renames: &renames, comments: true,
    }).map_err(body_error)?;
    let source = rendered.render(UnitPreamble {
        unit_name: &unit.code.name, source: None, directives: (false, false, false),
        interface_uses: &[], aliases: &[], types: &[], fields: &[], declares_block: false, comments: false,
    }, UnitDeclarations {
        procedures: &[], publics: &HashSet::new(), near_forwards: &HashSet::new(),
        special: &BTreeMap::new(), implementation_uses: &[], absolute_tables: &BTreeMap::new(),
        absolute_vars: &BTreeMap::new(), absolute_lines: &[], init_labels: &BTreeMap::new(),
    });
    let (preamble, body) = source.split_once("\nimplementation\n").ok_or("missing implementation")?;
    let directives = preamble.lines().filter(|line| line.starts_with("{$")).map(str::to_owned).collect();
    let source: Vec<_> = body.lines().map(|line| {
        renames.iter().fold(line.to_owned(), |line, (placeholder, name)| line.replace(placeholder, name))
    }).collect();
    if source.iter().any(|line| line.chars().count() > 127) {
        return Err("implementation line exceeds 127 columns".into());
    }
    for offset in forged.variables.standards {
        let spellings = [format!("{offset:04X}"), format!("{offset:04x}h"), format!("0x{offset:04x}")];
        if source.iter().any(|line| spellings.iter().any(|spelling| line.contains(spelling))) {
            return Err(format!("unresolved standard file at ${offset:04X}"));
        }
    }
    Ok(ForgedImplementation { directives, source })
}

fn implementation_forwards(
    unit: &ParsedTpu, tables: Option<&BTreeMap<String, crate::tpulines::ProcLines>>,
    omit: &HashSet<i64>,
) -> Vec<String> {
    let mut blocks = BTreeMap::<i64, Vec<_>>::new();
    for proc in &unit.code_symbols.procs {
        let Some(entry) = unit.code.entries.get(proc.entry as usize) else { continue };
        if let Some(block) = entry.block {
            blocks.entry(block).or_default().push((entry.offset, proc.name.as_str()));
        }
    }
    let mut ranges = HashMap::new();
    for (block, mut entries) in blocks {
        entries.sort_unstable();
        let size = unit.code.blocks.get(block as usize).map_or(0, |entry| entry.code.len() as i64);
        for (index, &(start, name)) in entries.iter().enumerate() {
            let end = entries.get(index + 1).map_or(size, |entry| entry.0);
            ranges.insert(name, (block, start, end));
        }
    }
    unit.code_symbols.procs.iter().filter(|proc| {
        !proc.in_interface && ranges.contains_key(proc.name.as_str()) && !omit.contains(&proc.entry)
    })
        .filter_map(|proc| {
            let name = proc.name.as_str();
            let Some((tables, own)) = tables.and_then(|tables| tables.get(name).map(|own| (tables, own))) else {
                return Some(format!("procedure {name}; forward;"));
            };
            let (block, offset, _) = ranges[name];
            let needed = ranges.iter().any(|(caller, &(caller_block, start, end))| {
                if start >= end || tables.get(*caller).is_none_or(|table| table.c >= own.c) {
                    return false;
                }
                let Some(bytes) = unit.code.blocks.get(caller_block as usize)
                    .and_then(|block| block.code.get(start as usize..end as usize)) else {
                    return true;
                };
                crate::s6::disassemble_rs(bytes, start, &HashSet::new()).iter().any(|insn| {
                    let near = insn.id == crate::x86_ids::X86_INS_CALL
                        && !crate::span::has_pfx(&insn.raw, b"\xf2");
                    near && block == caller_block && insn.branch_target == Some(offset)
                        || insn.id == crate::x86_ids::X86_INS_LCALL
                            && insn.far_call.is_some_and(|(_, target)| target == offset)
                })
            });
            needed.then(|| format!("procedure {name}; forward;"))
        }).collect()
}

/// Reconstruct a TPU that can be rendered through the forged-link implementation.
pub fn reconstruct_forged_tpu(
    root: &Path, raw: &[u8], siblings: &IndexMap<String, ParsedTpu>,
    parameter_names: &BTreeMap<String, Vec<String>>,
) -> Result<String, String> {
    if TpuVersion::from_magic(raw) != Some(TpuVersion::Tp70) {
        return Err("TPU requires the direct body renderer".into());
    }
    let unit = crate::tpu_layout::read_tpu(raw, TpuVersion::Tp70).map_err(|error| error.to_string())?;
    let has_body = |index: i64| {
        unit.code.entries.get(index as usize).is_some_and(|entry| entry.block.is_some())
    };
    let externals = unit.code_symbols.procs.iter().any(|proc| proc.code_type & 8 != 0 && has_body(proc.entry));
    if externals || has_body(0) && unit.code.entries.iter().skip(1).any(|entry| entry.block.is_some()) {
        return Err("TPU requires the direct body renderer".into());
    }
    let tables = crate::tpulines::decode_tpu_tables(&unit, raw).ok()
        .map(|(_, records)| crate::tpulines::tables_by_name(raw, records).into_iter().collect::<BTreeMap<_, _>>());
    let empty = BTreeMap::new();
    let implementation = forged_implementation(root, &unit, siblings, tables.as_ref().unwrap_or(&empty))?;
    let declarations = tpu_declarations(
        raw, &unit, TpuVersion::Tp70, &unit.code.name, tables.is_some(), parameter_names,
    )?;
    let mut lines = declarations.directives;
    lines.extend(implementation.directives);
    lines.extend(declarations.interface);
    let implementation_header = lines.len();
    lines.push("implementation".into());
    lines.extend(declarations.implementation_data);
    lines.extend(implementation_forwards(&unit, tables.as_ref(), &HashSet::new()));
    if let (Some(first), Some(prefix)) = (
        tables.as_ref().and_then(|tables| tables.values().map(|record| record.c).min()),
        implementation.source.iter().position(|line| {
            line.starts_with("function ") || line.starts_with("procedure ") && !line.contains("forward")
        }),
    ) {
        let padding = first - (lines.len() + prefix + 1) as i64;
        if padding > 0 {
            lines.splice(implementation_header..implementation_header,
                std::iter::repeat_n(String::new(), padding as usize));
        }
    }
    lines.extend(implementation.source);
    pad_end(&mut lines, unit.source_lines);
    Ok(lines.join("\n") + "\n")
}

fn pad_end(lines: &mut Vec<String>, total: Option<i64>) {
    if let Some(padding) = total.and_then(|total| usize::try_from(total).ok())
        .and_then(|total| total.checked_sub(lines.len()))
    {
        if padding > 0 {
            let end = lines.len().saturating_sub(1);
            lines.splice(end..end, std::iter::repeat_n(String::new(), padding));
        }
    }
}

/// Reconstruct source using the forged engine where appropriate and the direct renderer otherwise.
pub fn reconstruct_tpu(
    root: &Path, raw: &[u8], filename: &Path, siblings: &IndexMap<String, ParsedTpu>,
    parameter_names: &BTreeMap<String, Vec<String>>,
) -> Result<String, String> {
    if let Ok(source) = reconstruct_forged_tpu(root, raw, siblings, parameter_names) {
        return Ok(source);
    }
    reconstruct_direct_tpu(raw, filename, parameter_names)
}

/// Reconstruct a TPU using the caller's checksum policy.
pub fn reconstruct_tpu_with_config(
    root: &Path, work_root: &Path, raw: &[u8], filename: &Path,
    siblings: &IndexMap<String, ParsedTpu>, settings: &crate::config::Config,
    budget: std::time::Duration,
) -> Result<String, String> {
    let plain = || reconstruct_tpu(root, raw, filename, siblings, &BTreeMap::new());
    let source = if settings.solve_checksums && TpuVersion::from_magic(raw) == Some(TpuVersion::Tp70) {
        match crate::tpu_solve::reconstruct_solved(root, work_root, raw, filename, siblings, budget) {
            Ok(source) => source,
            Err(crate::tpu_solve::SolveError::Budget) => plain()?,
            Err(error) => return Err(error.to_string()),
        }
    } else {
        plain()?
    };
    Ok(if settings.comments { source } else { crate::bundle_object::without_notes(&source) })
}

struct DirectBody {
    entry: i64,
    name: String,
    literal_bytes: i64,
    lifted: Option<Vec<String>>,
    items: Option<crate::tpu_body::TpuBodyItems>,
}

impl DirectBody {
    fn framed(&self) -> bool {
        self.lifted.is_some() || self.items.as_ref().is_some_and(|items| items.had_frame)
    }
}

fn insert_dangling_standins(
    lines: &mut Vec<String>, at: usize, model: &crate::tpu_body::TpuBodyModel<'_>,
) {
    use regex::Regex;
    use std::sync::LazyLock;
    static BRACES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)\{.*?\}").unwrap());
    static PARENS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)\(\*.*?\*\)").unwrap());
    static STRINGS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"'(?:''|[^'])*'").unwrap());
    static DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?im)^(?:procedure|function)\s+([A-Za-z_][A-Za-z0-9_]*)\b").unwrap()
    });
    if model.standins.is_empty() {
        return;
    }
    let source = lines.join("\n");
    let code = BRACES.replace_all(&source, "");
    let code = PARENS.replace_all(&code, "");
    let code = STRINGS.replace_all(&code, "");
    let declared: HashSet<_> = DECLARATION.captures_iter(&code)
        .map(|capture| capture[1].to_ascii_lowercase()).collect();
    let words: HashSet<_> = code.split(|ch: char| !(ch.is_alphanumeric() || ch == '_')).collect();
    let mut stubs = Vec::new();
    for (&entry, name) in &model.standins {
        if !words.contains(name.as_str()) || declared.contains(&name.to_ascii_lowercase()) {
            continue;
        }
        let Some((bytes, fixups)) = model.raw_entry(entry) else { continue };
        stubs.push(format!("{{ standin entry {entry}: {} bytes, {fixups} fixups shown raw }}", bytes.len()));
        stubs.push(format!("procedure {name}; assembler;"));
        stubs.push("asm".into());
        if bytes.is_empty() {
            stubs.push("  ret  { empty entry range }".into());
        } else {
            // Fifteen comma-separated bytes fit in the historical 78-column row.
            stubs.extend(bytes.chunks(15).map(|chunk| {
                let values = chunk.iter().map(|byte| format!("${byte:02X}")).collect::<Vec<_>>().join(", ");
                format!("  db {values}")
            }));
        }
        stubs.push("end;".into());
    }
    lines.splice(at..at, stubs);
}

fn reconstruct_direct_tpu(
    raw: &[u8], filename: &Path, parameter_names: &BTreeMap<String, Vec<String>>,
) -> Result<String, String> {
    use crate::tpu_body::TpuBodyModel;
    let version = TpuVersion::from_magic(raw).ok_or("unknown TPU header")?;
    let unit = crate::tpu_layout::read_tpu(raw, version).map_err(|error| error.to_string())?;
    let tpu70 = version == TpuVersion::Tp70;
    let unit_name = if unit.code.name.is_empty() {
        crate::artifact::pascal_identifier(filename, 'U', "Unit1")
    } else {
        unit.code.name.clone()
    };
    let model = TpuBodyModel::new(&unit, version);
    let external = model.external_entries()?;
    let procs: HashMap<_, _> = unit.code_symbols.procs.iter().map(|proc| (proc.entry, proc)).collect();
    let has_externals = unit.code_symbols.procs.iter()
        .any(|proc| proc.code_type & 8 != 0 && external.contains(&proc.entry));
    let marked_functions: HashSet<_> = if tpu70 {
        read_symbol_tables(raw, &unit.layout, version, &unit.code.name).map_err(|error| error.to_string())?
            .symbols.iter().filter_map(|(_, kind, _, info)| {
                if *kind != 0x52 {
                    return None;
                }
                let raw = raw.get(*info as usize..)?;
                let entry = raw.get(2..4)?;
                let result = raw.get(18..20)?;
                (result != [0, 0]).then_some(i64::from(u16::from_le_bytes([entry[0], entry[1]])) / 8)
            }).collect()
    } else {
        HashSet::new()
    };
    let pending = unit.code_symbols.procs.iter().map(|proc| (proc.entry, proc.name.as_str(), true))
        .chain(model.standins.iter().map(|(&entry, name)| (entry, name.as_str(), false)));
    let mut pending: Vec<_> = pending.filter_map(|(index, name, declared)| {
        let entry = unit.code.entries.get(index as usize)?;
        Some((entry.block?, entry.offset, index, name, declared))
    }).collect();
    pending.sort_unstable();
    let mut saw_frame = false;
    let mut saw_check = false;
    let mut saw_gplus = false;
    let mut io_calls = false;
    let mut io_checked = false;
    let mut rendered = Vec::new();
    let init = model.init_slice();
    let allow_286 = pending.iter().map(|(block, ..)| *block).chain(init.iter().map(|body| body.block))
        .any(|block| unit.code.blocks.get(block as usize).is_some_and(|block| model.block_gplus(block)));
    for (_, _, entry, name, declared) in pending.into_iter().chain(init.iter().map(|body| {
        (body.block, body.base, 0, "", false)
    })) {
        if external.contains(&entry) {
            continue;
        }
        let slice = if entry == 0 { model.init_slice() } else { model.slice(entry) };
        let Some(body) = slice else { continue };
        let function = procs.get(&entry).and_then(|proc| proc.sig.as_ref())
            .map_or_else(|| marked_functions.contains(&entry), |sig| sig.result_tag != 0);
        let lifted = if !function { model.pascal_sequence(&body, entry == 0) } else { None };
        let (lifted, items) = if let Some((lines, check)) = lifted {
            saw_frame = true;
            saw_check |= check;
            let (calls, check) = model.lifted_io(&body);
            io_calls |= calls;
            io_checked |= check;
            (Some(lines), None)
        } else {
            let framed = entry == 0 || if declared {
                !tpu70 || procs[&entry].code_type & 0x80 == 0
            } else {
                model.looks_framed(&body)
            };
            let mut items = model.body_items(&body, framed);
            if !declared && entry != 0 && framed && !items.had_frame {
                items = model.body_items(&body, false);
            }
            saw_frame |= items.had_frame;
            saw_check |= items.had_check;
            saw_gplus |= items.had_frame && items.gplus;
            (None, Some(items))
        };
        rendered.push(DirectBody { entry, name: name.into(), literal_bytes: body.literal_bytes, lifted, items });
    }
    let tables = crate::tpulines::decode_tpu_tables(&unit, raw).ok()
        .map(|(_, records)| crate::tpulines::tables_by_name(raw, records).into_iter().collect::<BTreeMap<_, _>>());
    let declarations = tpu_declarations(raw, &unit, version, &unit_name, tables.is_some(), parameter_names)?;
    let mut lines = declarations.directives;
    let allow_286 = saw_gplus || allow_286;
    if allow_286 {
        lines.push("{$G+}".into());
    }
    let i_minus = tpu70 && io_calls && !io_checked;
    match (i_minus, saw_frame && !saw_check) {
        (true, true) => lines.push("{$I-,S-}".into()),
        (true, false) => lines.push("{$I-}".into()),
        (false, true) => lines.push("{$S-}".into()),
        _ => {}
    }
    if !tpu70 && rendered.iter().any(|body| body.entry != 0 && !body.framed()) {
        lines.push("{ WARNING: frameless routine in a TP 5.5 unit: no `assembler` keyword, output is approximate }".into());
    }
    lines.extend(declarations.interface);
    lines.push("implementation".into());
    if has_externals {
        if let Some(objects) = crate::tpu_objects::plan_objects(raw, &unit, &model) {
            lines.extend(objects.keys().map(|name| format!("{{$L {name}}}")));
        } else {
            lines.push("{ OBJ synthesis declined for external bodies below; link fails without $L }".into());
        }
        for (&entry, name) in &model.standins {
            if external.contains(&entry) {
                lines.push(format!("procedure {name}; external;"));
            }
        }
        for proc in &unit.code_symbols.procs {
            if external.contains(&proc.entry) {
                let kind = if proc.sig.as_ref().is_some_and(|sig| sig.result_tag != 0) { "function" } else { "procedure" };
                lines.push(format!("{kind} {}; external;", proc.name));
            }
        }
    }
    lines.extend(declarations.implementation_data);
    lines.extend(implementation_forwards(&unit, tables.as_ref(), &external));
    let stub_at = lines.len();
    let positions: HashMap<_, _> = rendered.iter().enumerate().map(|(position, body)| (body.entry, position)).collect();
    let mut called_after = std::collections::BTreeSet::new();
    for (position, body) in rendered.iter().enumerate().filter(|(_, body)| body.entry != 0) {
        if let Some(slice) = model.slice(body.entry) {
            called_after.extend(model.called_entries(&slice).into_iter().filter(|callee| {
                model.standins.contains_key(callee) && positions.get(callee).is_some_and(|&target| target > position)
            }));
        }
    }
    for entry in called_after {
        lines.push(format!("procedure {}; forward;", model.standins[&entry]));
    }
    for body in rendered.iter().filter(|body| body.entry != 0) {
        let proc = procs.get(&body.entry).copied();
        let mut note = format!("{{ entry {}", body.entry);
        if let Some(proc) = proc.filter(|proc| proc.num_args != 0) {
            note.push_str(&format!(", {} argument(s) NOT recovered", proc.num_args));
        }
        if body.literal_bytes != 0 {
            note.push_str(&format!(", {} literal byte(s) before code", body.literal_bytes));
        }
        lines.push(String::new());
        lines.push(format!("{note} }}"));
        if body.literal_bytes != 0 {
            lines.push(format!("{{ string literals ({} bytes) need Pascal conversion; verbatim bytes need a TPU-aware row (future work) }}",
                body.literal_bytes));
        }
        let mut header = if let Some(sig) = proc.and_then(|proc| proc.sig.as_ref())
            .filter(|sig| !sig.params.is_empty() || sig.result_tag != 0)
        {
            let names = parameter_names.get(&body.name).map(Vec::as_slice);
            if names.is_some_and(|names| names.len() != sig.params.len()) {
                return Err(format!("incorrect parameter name count for {}", body.name));
            }
            signature(Some(&body.name), sig, sig.result_tag != 0, names)
        } else {
            format!("procedure {};", body.name)
        };
        if proc.is_none_or(|proc| !proc.in_interface) && model.far.get(&body.entry).copied().unwrap_or_default() {
            header.push_str(" far;");
        }
        if let Some(lifted) = &body.lifted {
            lines.push(header);
            lines.push("begin".into());
            lines.extend(lifted.iter().map(|line| format!("  {line}")));
            lines.push("end;".into());
        } else if let Some(items) = &body.items {
            if items.had_frame || !tpu70 {
                lines.push(header);
                lines.push("begin".into());
                lines.extend(items.render(version, "  ", allow_286));
                lines.push("end;".into());
            } else {
                lines.push(format!("{header} assembler;"));
                if items.is_empty() {
                    lines.extend(["asm".into(), "end;".into()]);
                } else {
                    lines.extend(items.render(version, "", allow_286));
                }
            }
        }
    }
    lines.push(String::new());
    if let Some(init) = rendered.iter().find(|body| body.entry == 0) {
        if let Some(lifted) = &init.lifted {
            lines.push("begin".into());
            lines.extend(lifted.iter().map(|line| format!("  {line}")));
        } else if let Some(items) = init.items.as_ref().filter(|items| !items.is_empty()) {
            lines.push("begin".into());
            if init.literal_bytes != 0 {
                lines.push(format!("  {{ {} literal byte(s) before init code }}", init.literal_bytes));
            }
            lines.extend(items.render(version, "  ", allow_286));
        }
    }
    lines.push("end.".into());
    insert_dangling_standins(&mut lines, stub_at, &model);
    pad_end(&mut lines, unit.source_lines);
    if unit_name.eq_ignore_ascii_case("system") {
        lines.extend([
            "{ NOTE: exceptional case - TPC cannot compile a unit named System }".into(),
            "{ (reserved name); rebuild checks run against unit Systex instead. }".into(),
        ]);
    }
    Ok(lines.join("\n") + "\n")
}

fn signature(name: Option<&str>, sig: &ProcSig, is_function: bool, names: Option<&[String]>) -> String {
    let kind = if is_function { "function" } else { "procedure" };
    let mut text = kind.to_owned();
    if let Some(name) = name {
        text.push(' ');
        text.push_str(name);
    }
    let mut groups = Vec::new();
    let mut first = 0;
    for group in sig.params.chunk_by(|left, right| {
        left.passing == right.passing && left.kind == right.kind
    }) {
        let parameter = &group[0];
        let mode = match parameter.passing.as_str() {
            "var" => "var ",
            "const" => "const ",
            _ => "",
        };
        let end = first + group.len();
        let names = match names {
            Some(names) => names[first..end].join(", "),
            None => (first + 1..=end).map(|index| format!("P{index}"))
                .collect::<Vec<_>>().join(", "),
        };
        let suffix = if parameter.kind.is_empty() { String::new() } else { format!(": {}", parameter.kind) };
        groups.push(format!("{mode}{names}{suffix}"));
        first = end;
    }
    if !groups.is_empty() {
        text.push_str(&format!("({})", groups.join("; ")));
    }
    if is_function {
        text.push_str(&format!(": {}", sig.result_kind));
    }
    text.push(';');
    text
}

fn grouped_fields(fields: &[FieldSym]) -> impl Iterator<Item = String> + '_ {
    fields.chunk_by(|left, right| left.spell == right.spell).map(|group| {
        let names = group.iter().map(|field| field.name.as_str()).collect::<Vec<_>>().join(", ");
        format!("{names}: {}", group[0].spell)
    })
}

fn type_declaration(ty: &TypeSym) -> Vec<String> {
    let name = &ty.name;
    let simple = match ty.kind.as_str() {
        "string" => Some(format!("string[{}]", ty.maxlen)),
        "array" => Some(format!("array[{}..{}] of {}", ty.low, ty.high, ty.elem)),
        "pointer" => Some(format!("^{}", ty.target)),
        _ => None,
    };
    if let Some(simple) = simple {
        return vec![format!("  {name} = {simple};")];
    }
    if ty.kind == "proc" {
        if let Some(sig) = &ty.sig {
            let text = signature(None, sig, !sig.result_kind.is_empty(), None);
            return vec![format!("  {name} = {text}")];
        }
    }
    let mut lines = vec![format!("  {name} = record")];
    let fixed = if ty.arms.is_empty() { &ty.fields } else { &ty.fixed };
    lines.extend(grouped_fields(fixed).map(|group| format!("    {group};")));
    if !ty.arms.is_empty() {
        lines.push("    case Integer of".into());
        for (index, arm) in ty.arms.iter().enumerate() {
            let fields = grouped_fields(arm).collect::<Vec<_>>().join("; ");
            lines.push(format!("      {index}: ({fields});"));
        }
    }
    lines.push("  end;".into());
    lines
}

fn var_declarations(
    index: usize, block: &DataBlock, members: &[&VarSym], compact: bool, externals: bool,
) -> Vec<String> {
    if externals && !members.is_empty() && members.iter().all(|member| !member.kind.is_empty()) {
        let mut lines = vec!["var".into()];
        lines.extend(members.iter().map(|member| format!("  {}: {};", member.name, member.kind)));
        return lines;
    }
    let mut declarations = Vec::new();
    if let Some(first) = members.first() {
        let mut total = 0;
        let tiled = members.iter().all(|member| {
            if member.size != first.size || member.kind != first.kind || member.offset != total {
                return false;
            }
            total += member.size;
            true
        });
        if tiled && total <= block.size {
            let names = members.iter().map(|member| member.name.as_str()).collect::<Vec<_>>().join(", ");
            let kind = match first.kind.as_str() {
                "ShortInt" | "Byte" | "Char" | "Boolean" | "Word" | "Integer" | "LongInt"
                | "Real" | "Pointer" | "file" | "Text" => first.kind.clone(),
                _ if first.size == 256 => "string".into(),
                _ => format!("array[0..{}] of Byte", first.size - 1),
            };
            declarations.push(format!("  {names}: {kind};"));
            match block.size - (total + total % 2) {
                1 => declarations.push(format!("  _PAD{index}: Byte;")),
                slack if slack > 1 =>
                    declarations.push(format!("  _PAD{index}: array[0..{}] of Byte;", slack - 1)),
                _ => {}
            }
        }
    }
    if declarations.is_empty() {
        declarations.push(format!("  {}: array[0..{}] of byte;", block.name, block.size - 1));
    }
    if compact && declarations.len() == 1 && declarations[0].trim().chars().count() + 4 <= 127 {
        declarations[0] = format!("var {}", declarations[0].trim());
    } else {
        declarations.insert(0, "var".into());
    }
    declarations
}

fn byte_values(bytes: &[u8]) -> String {
    bytes.iter().map(u8::to_string).collect::<Vec<_>>().join(",")
}

fn typed_value(unit: &ParsedTpu, constant: &ConstVarSym) -> String {
    match constant.kind.as_str() {
        "Char" => format!("#{}", constant.value),
        "Boolean" if constant.value == 0 => "False".into(),
        "Boolean" if constant.value == 1 => "True".into(),
        "Pointer" => "nil".into(),
        kind if kind.starts_with("array[") => {
            let start = constant.offset as usize;
            let stop = start.saturating_add(constant.size as usize);
            let bytes = unit.data_symbols.const_blocks.get(constant.block as usize)
                .and_then(|block| block.data.get(start..stop)).unwrap_or_default();
            format!("({})", byte_values(bytes))
        }
        _ => constant.value.to_string(),
    }
}

fn constant_declarations(unit: &ParsedTpu, interface: bool) -> Vec<String> {
    let mut declarations: Vec<_> = unit.code_symbols.constants.iter().filter(|c| c.in_interface == interface)
        .map(|c| (c.rec_off, format!("  {} = {};", c.name, c.value)))
        .chain(unit.typed_constants.iter().filter(|c| c.in_interface == interface).map(|c| {
            (c.rec_off, format!("  {}: {} = {};", c.name, c.kind, typed_value(unit, c)))
        })).collect();
    declarations.sort_by_key(|(offset, _)| *offset);
    declarations.into_iter().map(|(_, text)| text).collect()
}

/// Render on-disk declarations in file order, leaving procedure bodies to the unit renderer.
pub fn tpu_declarations(
    data: &[u8], unit: &ParsedTpu, version: TpuVersion, name: &str,
    compact: bool, parameter_names: &BTreeMap<String, Vec<String>>,
) -> Result<TpuDeclarations, String> {
    let symbols = read_symbol_tables(data, &unit.layout, version, &unit.code.name)
        .map_err(|error| error.to_string())?;
    let mut directives = Vec::new();
    if !unit.debug {
        directives.push("{$D-}".into());
    }
    if unit.overlay {
        directives.push("{$O+}".into());
    }
    if unit.types.iter().filter(|ty| ty.kind == "record").any(|ty| {
        let mut end = 0;
        ty.fields.iter().any(|field| {
            let unaligned = field.size >= 2 && field.offset % 2 != 0 && end == field.offset;
            end = field.offset + field.size;
            unaligned
        })
    }) {
        directives.push("{$A-}".into());
    }
    let own = unit.code.name.to_lowercase();
    let mut seen = HashSet::from([own, "system".into(), String::new()]);
    let mut uses: Vec<_> = if version == TpuVersion::Tp70 {
        symbols.symbols.iter().filter(|(_, kind, _, _)| *kind == 0x53)
            .map(|(offset, _, name, _)| (*offset, name.as_str())).collect()
    } else {
        unit.code.units.iter().map(|(&index, name)| (index, name.as_str())).collect()
    };
    uses.sort_by_key(|&(offset, _)| offset);
    let uses: Vec<_> = uses.into_iter().filter_map(|(_, name)| seen.insert(name.to_lowercase()).then_some(name)).collect();
    let mut interface = vec![format!("unit {name};"), "interface".into()];
    if !uses.is_empty() {
        interface.push(format!("uses {};", uses.join(", ")));
    }
    let constants = constant_declarations(unit, true);
    if !constants.is_empty() {
        interface.push("const".into());
        interface.extend(constants);
    }
    let mut types: Vec<_> = unit.types.iter().collect();
    types.sort_by_key(|ty| ty.rec_off);
    if !types.is_empty() {
        interface.push("type".into());
        interface.extend(types.iter().flat_map(|ty| type_declaration(ty)));
    }
    let has_body = |entry: i64| unit.code.entries.get(entry as usize).is_some_and(|entry| {
        entry.block.is_some_and(|block| unit.code.blocks.get(block as usize).is_some())
    });
    let externals = version == TpuVersion::Tp70 && unit.code_symbols.procs.iter()
        .any(|proc| proc.code_type & 8 != 0 && has_body(proc.entry));
    let mut implementation_data = Vec::new();
    for (index, block) in unit.data_symbols.var_blocks.iter().enumerate() {
        if !block.in_interface && block.size == 0 {
            continue;
        }
        let mut members: Vec<_> = unit.data_symbols.variables.iter()
            .filter(|member| member.block == index as i64).collect();
        members.sort_by_key(|member| member.offset);
        if block.in_interface {
            interface.extend(var_declarations(index, block, &members, compact, externals));
        } else if members.is_empty() && externals {
            implementation_data.push(format!("{{ impl var block {index} ({} bytes) imported from $L DATA }}", block.size));
        } else {
            implementation_data.extend(var_declarations(index, block, &members, compact, externals));
        }
    }
    for proc in unit.code_symbols.procs.iter().filter(|proc| proc.in_interface && has_body(proc.entry)) {
        if let Some(sig) = proc.sig.as_ref().filter(|sig| !sig.params.is_empty() || sig.result_tag != 0) {
            let names = parameter_names.get(&proc.name).map(Vec::as_slice);
            if names.is_some_and(|names| names.len() != sig.params.len()) {
                return Err(format!("incorrect parameter name count for {}", proc.name));
            }
            interface.push(signature(Some(&proc.name), sig, sig.result_tag != 0, names));
        } else {
            interface.push(format!("procedure {};", proc.name));
        }
    }
    let parsed: HashSet<_> = unit.types.iter().map(|ty| ty.rec_off).collect();
    let skipped = symbols.symbols.iter().filter(|(offset, kind, _, _)| {
        !matches!(*kind, 0x4F | 0x51 | 0x52 | 0x53) && !(*kind == 0x50 && parsed.contains(offset))
    }).count();
    if skipped != 0 {
        interface.push(format!("{{ {skipped} symbol record(s) unrecovered }}"));
    }
    let covered: HashSet<_> = unit.typed_constants.iter().map(|c| c.block).collect();
    let mut constants = constant_declarations(unit, false);
    let mut empty = Vec::new();
    for (index, block) in unit.data_symbols.const_blocks.iter().enumerate() {
        if covered.contains(&(index as i64)) {
            continue;
        }
        if block.size == 0 {
            empty.push(format!("{{ {}: empty const block (0 bytes) }}", block.name));
        } else {
            constants.push(format!(
                "  {}: array[0..{}] of byte = ({});", block.name, block.size - 1, byte_values(&block.data),
            ));
        }
    }
    if !constants.is_empty() {
        implementation_data.push("const".into());
        implementation_data.extend(constants);
    }
    implementation_data.extend(empty);
    Ok(TpuDeclarations { directives, interface, implementation_data })
}
