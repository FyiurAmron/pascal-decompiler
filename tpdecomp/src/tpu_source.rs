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

/// A linked EXE can declare absolute views of its DS layout. A forged TPU
/// cannot carry those addresses back to source (the linked byte_unsafe gate).
fn check_forged_views<'a>(
    bodies: impl IntoIterator<Item = &'a [crate::s6::MInsn]>,
    variables: &crate::tpu_link::ForgedVariables,
) -> Result<(), String> {
    let limit = variables.items.iter()
        .filter(|(kind, ..)| !matches!(kind.as_str(), "filler" | "bytes" | "shbytes"))
        .map(|(_, base, _)| *base).min().unwrap_or(0x52);
    let mut low_strides = BTreeMap::new();
    for body in bodies {
        for pos in 0..body.len() as i64 {
            let Some(((space, counter, _, stride, base), _)) = crate::m1::str_table_arm(body, pos) else {
                continue;
            };
            if space == "global" && !variables.names.contains_key(&counter) {
                return Err(format!("forged unit needs an absolute counter at ${counter:04X}"));
            }
            if stride >= 2 && base < limit {
                // Conflicting strides do not establish an absolute table.
                let observed = low_strides.entry(base).or_insert(Some(stride));
                if *observed != Some(stride) {
                    *observed = None;
                }
            }
        }
    }
    if let Some((&base, _)) = low_strides.iter().find(|(_, stride)| stride.is_some()) {
        return Err(format!("forged unit needs an absolute table at ${base:04X}"));
    }
    Ok(())
}

/// Render the implementation of a TP 7.x unit through an in-memory forged link.
pub fn forged_implementation(
    root: &Path, unit: &ParsedTpu, siblings: &IndexMap<String, ParsedTpu>,
    line_tables: &BTreeMap<String, crate::tpulines::ProcLines>,
) -> Result<ForgedImplementation, String> {
    use crate::exe::{decode_main, plan_linked_bodies, plan_linked_unit, recover_linked_body_parameters};
    use crate::s1b::SpanCtx;
    use crate::unit_text::{render_linked_procedures_with_relay, LinkedProcedureOptions, UnitDeclarations, UnitPreamble};

    let forged = crate::tpu_link::forge_default(root, unit, siblings)
        .map_err(|error| format!("forge: {error:?}"))?.ok_or("forge declined")?;
    let mz = crate::mz::parse_mz_bytes(&forged.image).map_err(|error| format!("forge MZ: {error:?}"))?;
    let paragraph = forged.unit_paragraph;
    let mut plan = plan_linked_unit(&mz, paragraph, forged.entries.clone(), BTreeMap::new())?;
    let base = paragraph as usize * 16;
    let end = base + plan.code.size as usize;
    let segment = mz.image.get(base..end.min(mz.image.len())).ok_or("bounds")?;
    let body_error = |(address, reason): (i64, &'static str)| format!("${address:04X}: {reason}");
    let bodies = plan_linked_bodies(segment, &plan, forged.data_paragraph).map_err(body_error)?;
    let instructions = bodies.procedures.iter().map(|body| body.instructions.as_slice());
    check_forged_views(instructions, &forged.variables)?;
    let mut context = SpanCtx {
        paragraph, rtl_safe: true, string_caps: forged.variables.caps.clone(),
        standard_files: Some(forged.variables.standards.clone()),
        data_syms: forged.data_symbols.into(), declined_calls: forged.declined_calls,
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
    // The TPU's public Pointer declaration carries no pointee type. An
    // implementation-only absolute view permits field access without changing
    // either that interface or the unit's variable blocks.
    let mut views = Vec::new();
    if forged.variables.items.iter().any(|(kind, _, size)| kind == "pointer" && *size == 4) {
        let helpers = plan.helpers.iter().map(|(&at, helper)| (at, helper.name.clone())).collect();
        let evidence = crate::bundle_layout_evidence::LayoutEvidence::new(&mz, &main, &[paragraph], false);
        for (base, fields) in evidence.pointer_fields(&helpers) {
            let Some(name) = forged.variables.names.get(&base) else { continue };
            let Some(var) = unit.data_symbols.variables.iter().find(|var| {
                var.name == *name && var.kind == "Pointer" && var.size == 4
            }) else { continue };
            let Some(block) = unit.data_symbols.var_blocks.get(var.block as usize) else { continue };
            let mut offsets: Vec<_> = unit.data_symbols.variables.iter().filter(|v| v.block == var.block)
                .map(|v| (v.offset, v.size, v.kind.as_str())).collect();
            offsets.sort_unstable();
            if offsets.len() as i64 * 4 > block.size || offsets.iter().enumerate()
                .any(|(i, &cell)| cell != (i as i64 * 4, 4, "Pointer"))
            {
                continue;
            }
            let Some((ty, mut lines)) = crate::data_layout::pointer_type_decl(base, &fields) else { continue };
            let alias = format!("TPDV{base:04X}");
            let taken = |s: &str| s.eq_ignore_ascii_case(&alias) || s.eq_ignore_ascii_case(&ty);
            if unit.types.iter().any(|sym| taken(&sym.name)) || unit.data_symbols.variables.iter().any(|sym| taken(&sym.name))
                || unit.code_symbols.procs.iter().any(|sym| taken(&sym.name))
                || unit.code_symbols.constants.iter().any(|sym| taken(&sym.name))
                || unit.typed_constants.iter().any(|sym| taken(&sym.name))
            {
                continue;
            }
            lines.insert(0, "type".into());
            lines.push(format!("var {alias}: ^{ty} absolute {name};"));
            context.variables.insert(base, (alias.clone(), "pointer".into()));
            context.pointer_layouts.insert(base, fields);
            views.push((alias, lines));
        }
    }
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
    // The forged startup call locates a body. Promote it to a section only
    // if it can lose its procedure heading and frame without losing locals
    // or a call target. Keep the normal linked checks on the procedure.
    if let Some(init) = plan.init {
        let body = bodies.procedures.iter().find(|body| body.start == init).ok_or("missing init span")?;
        if plan.starts.last() != Some(&init) || body.special.is_some() || !body.far
            || body.return_bytes != 0 || body.sub_sp != 0
            || slots.get(&init).is_some_and(|params| !params.is_empty())
            || bodies.procedures.iter().flat_map(|body| &body.instructions)
                .any(|insn| insn.branch_target == Some(init))
        {
            plan.init = None;
        }
    }
    let aliases = slots.values().flatten().filter_map(|slot| {
        slot.capacity.filter(|_| slot.typename == "string")
    }).map(|size| (size, format!("TSTR{size}"))).collect();
    let recorded_lines = plan.entries.iter().filter_map(|(&start, name)| {
        line_tables.get(name).or_else(|| line_tables.get(&name.to_lowercase()))
            .map(|record| (start, record.c))
    }).collect();
    let renames = forged_names(unit, &forged.variables.names);
    let rendered = render_linked_procedures_with_relay(&plan, bodies, context, LinkedProcedureOptions {
        data_paragraph: forged.data_paragraph, slots: &slots, string_aliases: &aliases,
        recorded_lines: &recorded_lines, line_tables, renames: &renames, comments: true,
        assembly: &Default::default(),
    }, crate::span_text::SpanOrigin::ForgedTpu, None, None, None).map_err(body_error)?;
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
    let mut source: Vec<_> = views.into_iter().filter(|(alias, _)| body.contains(alias))
        .flat_map(|(_, lines)| lines).collect();
    source.extend(body.lines().map(|line| {
        renames.iter().fold(line.to_owned(), |line, (placeholder, name)| line.replace(placeholder, name))
    }));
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

fn source_unit(raw: &[u8], version: TpuVersion) -> Result<(ParsedTpu, HashSet<i64>), String> {
    let unit = crate::tpu_layout::read_tpu(raw, version).map_err(|error| error.to_string())?;
    // A bad reference or an unaccounted shared block is an input error,
    // not a reason to retry with another renderer.
    let external = unit.source_partition(version)?;
    Ok((unit, external))
}

/// Reconstruct a TPU that can be rendered through the forged-link implementation.
pub fn reconstruct_forged_tpu(
    root: &Path, raw: &[u8], siblings: &IndexMap<String, ParsedTpu>,
    parameter_names: &BTreeMap<String, Vec<String>>,
) -> Result<String, String> {
    if TpuVersion::from_magic(raw) != Some(TpuVersion::Tp70) {
        return Err("TPU requires the direct body renderer".into());
    }
    let (unit, _) = source_unit(raw, TpuVersion::Tp70)?;
    render_forged_tpu(root, raw, &unit, siblings, parameter_names)
}

fn render_forged_tpu(
    root: &Path, raw: &[u8], unit: &ParsedTpu, siblings: &IndexMap<String, ParsedTpu>,
    parameter_names: &BTreeMap<String, Vec<String>>,
) -> Result<String, String> {
    let has_body = |index: i64| {
        unit.code.entries.get(index as usize).is_some_and(|entry| entry.block.is_some())
    };
    let externals = unit.code_symbols.procs.iter().any(|proc| proc.code_type & 8 != 0 && has_body(proc.entry));
    if externals || has_body(0) && unit.code.entries.iter().skip(1).any(|entry| entry.block.is_some()) {
        return Err("TPU requires the direct body renderer".into());
    }
    let tables = crate::tpulines::decode_tpu_tables(unit, raw).ok()
        .map(|(_, records)| crate::tpulines::tables_by_name(raw, records).into_iter().collect::<BTreeMap<_, _>>());
    let empty = BTreeMap::new();
    let implementation = forged_implementation(root, unit, siblings, tables.as_ref().unwrap_or(&empty))?;
    let declarations = tpu_declarations(
        raw, unit, TpuVersion::Tp70, &unit.code.name, tables.is_some(), parameter_names,
    )?;
    let mut lines = declarations.directives;
    lines.extend(implementation.directives);
    lines.extend(declarations.interface);
    let implementation_header = lines.len();
    lines.push("implementation".into());
    lines.extend(declarations.implementation_data);
    lines.extend(implementation_forwards(unit, tables.as_ref(), &HashSet::new()));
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
    let version = TpuVersion::from_magic(raw).ok_or("unknown TPU header")?;
    let (unit, external) = source_unit(raw, version)?;
    if version == TpuVersion::Tp70 {
        if let Ok(source) = render_forged_tpu(root, raw, &unit, siblings, parameter_names) {
            return Ok(source);
        }
    }
    reconstruct_direct_tpu(raw, filename, parameter_names, &unit, version, &external)
}

/// Reconstruct a TPU using the caller's checksum policy.
pub fn reconstruct_tpu_with_config(
    root: &Path, work_root: &Path, raw: &[u8], filename: &Path,
    siblings: &IndexMap<String, ParsedTpu>, settings: &crate::config::Config,
    budget: std::time::Duration,
) -> Result<String, String> {
    reconstruct_tpu_with_progress(root, work_root, raw, filename, siblings, settings, budget, &mut |_| {})
}

pub fn reconstruct_tpu_with_progress(
    root: &Path, work_root: &Path, raw: &[u8], filename: &Path,
    siblings: &IndexMap<String, ParsedTpu>, settings: &crate::config::Config,
    budget: std::time::Duration, progress: &mut dyn FnMut(&str),
) -> Result<String, String> {
    let plain = || reconstruct_tpu(root, raw, filename, siblings, &BTreeMap::new());
    let source = if settings.solve_checksums && TpuVersion::from_magic(raw) == Some(TpuVersion::Tp70) {
        match crate::tpu_solve::reconstruct_with_progress(root, work_root, raw, filename, siblings, budget, progress) {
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
    unit: &ParsedTpu, version: TpuVersion, external: &HashSet<i64>,
) -> Result<String, String> {
    use crate::tpu_body::TpuBodyModel;
    let tpu70 = version == TpuVersion::Tp70;
    let unit_name = if unit.code.name.is_empty() {
        crate::artifact::pascal_identifier(filename, 'U', "Unit1")
    } else {
        unit.code.name.clone()
    };
    let model = TpuBodyModel::new(unit, version);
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
    // Whole declared blocks and init govern BASM decoding, even when the
    // frame belongs to an assembler procedure rather than Pascal code.
    let allow_286 = pending.iter().filter_map(|&(block, .., declared)| declared.then_some(block))
        .chain(unit.code.entries.first().and_then(|entry| entry.block))
        .any(|block| model.block_gplus(&unit.code.blocks[block as usize]));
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
    let tables = crate::tpulines::decode_tpu_tables(unit, raw).ok()
        .map(|(_, records)| crate::tpulines::tables_by_name(raw, records).into_iter().collect::<BTreeMap<_, _>>());
    let declarations = tpu_declarations(raw, unit, version, &unit_name, tables.is_some(), parameter_names)?;
    let mut lines = declarations.directives;
    // TP 7 needs $G+ only for compiler-generated frames. The straight-line
    // Pascal lifter accepts only push/pop BP, so only stripped frames vote.
    let emit_gplus = if tpu70 { saw_gplus } else { allow_286 };
    if emit_gplus {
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
        if let Some(objects) = crate::tpu_objects::plan_objects(raw, unit, &model) {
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
    lines.extend(implementation_forwards(unit, tables.as_ref(), external));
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
    let mut uses: Vec<_> = if version == TpuVersion::Tp70 {
        symbols.symbols.iter().filter(|(_, kind, _, _)| *kind == 0x53)
            .map(|(offset, _, name, _)| (*offset, name.as_str())).collect()
    } else {
        unit.code.units.iter().map(|(&index, name)| (index, name.as_str())).collect()
    };
    uses.sort_by_key(|&(offset, _)| offset);
    let uses: Vec<_> = if version == TpuVersion::Tp70 {
        let mut seen = HashSet::from([unit.code.name.to_lowercase(), "system".into(), String::new()]);
        uses.into_iter().filter_map(|(_, dep)| seen.insert(dep.to_lowercase()).then_some(dep)).collect()
    } else {
        // TP 5.5 stores a unit list, not hash references. Keep its original
        // multiplicity and compare against the emitted (possibly inferred) name.
        let own = name.to_lowercase();
        uses.into_iter().filter_map(|(_, dep)| {
            let key = dep.to_lowercase();
            (key != own && key != "system").then_some(dep)
        }).collect()
    };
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

#[cfg(all(test, not(feature = "python")))]
mod native_tpu_source {
    use super::*;
    use crate::tpu_body::TpuBodyModel;
    use crate::tpu_layout::read_tpu;

    const UNIT: &[u8] = include_bytes!("../../tests/fixtures/tp70/UNIT4.TPU");

    fn source(raw: &[u8]) -> Result<String, String> {
        reconstruct_tpu(Path::new(env!("CARGO_MANIFEST_DIR")), raw, Path::new("UNIT4.TPU"),
            &IndexMap::new(), &BTreeMap::new())
    }

    fn put_word(raw: &mut [u8], at: usize, value: u16) {
        raw[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    // Keep the stock symbol tables and replace the single initialization block.
    fn printer_init(code: &[u8], relocs: &[[u8; 8]]) -> Vec<u8> {
        let printer = include_bytes!("../../corpus/TP70/TURBO.TPL/PRINTER.TPU");
        let layout = crate::tpu_layout::read_layout(printer, TpuVersion::Tp70).unwrap();
        let mut raw = printer[..layout.code_start as usize].to_vec();
        let block = layout.header["code_blocks"] as usize;
        put_word(&mut raw, layout.header["entry_pts"] as usize + 6, 0);
        for at in [0x22, block + 2] {
            put_word(&mut raw, at, code.len() as u16);
        }
        for at in [0x26, block + 4] {
            put_word(&mut raw, at, (relocs.len() * 8) as u16);
        }
        raw.extend_from_slice(code);
        raw.resize(raw.len().next_multiple_of(16), 0);
        for reloc in relocs {
            raw.extend_from_slice(reloc);
        }
        raw
    }

    #[test]
    fn forged_pointer_store_uses_a_private_typed_view() {
        let mut raw = printer_init(
            b"\x55\x89\xe5\xc4\x3e\0\0\x26\xc6\x45\x09\0\x5d\xcb",
            &[[0, 0x90, 0, 0, 0, 0, 5, 0]],
        );
        // Change the single Text block and its Lst symbol to Pointer.
        put_word(&mut raw, 279, 0x1ae);
        put_word(&mut raw, 0x2a, 4);
        put_word(&mut raw, 301, 4);
        let text = source(&raw).unwrap();
        let (interface, body) = text.split_once("\nimplementation\n").unwrap();
        assert!(interface.contains("Lst: Pointer;"));
        assert!(body.contains("F0009: Byte;"), "{text}");
        let alias = body.lines().find(|line| line.ends_with(" absolute Lst;")).unwrap()
            .strip_prefix("var ").unwrap().split_once(':').unwrap().0;
        assert!(body.contains(&format!("{alias}^.F0009 := 0;")));
        assert!(!body.contains("les di"));
    }

    #[test]
    fn forged_table_with_unnamed_imported_counter_uses_original_fixups() {
        let raw = printer_init(
            b"\x55\x89\xe5\x8b\x3e\0\0\xd1\xe7\x81\xc7\0\0\x1e\x57\x58\x5b\x5d\xcb",
            &[[12, 0x90, 0, 0, 0, 2, 5, 0], [12, 0x90, 0, 0, 0x10, 2, 11, 0]],
        );
        let forged = reconstruct_forged_tpu(Path::new(env!("CARGO_MANIFEST_DIR")), &raw,
            &IndexMap::new(), &BTreeMap::new());
        assert_eq!(forged.unwrap_err(), "forged unit needs an absolute counter at $F200");
        let text = source(&raw).unwrap();
        assert!(text.contains("mov di, word ptr [0] { segment reloc }"));
        assert!(text.contains("add di, 0 { segment reloc }"));
    }

    #[test]
    fn forged_table_views_require_consistent_low_bases_or_unnamed_globals() {
        let mut variables = crate::tpu_link::ForgedVariables {
            items: vec![("word".into(), 0x54, 2)],
            names: IndexMap::from([(0x54, "Index".into())]),
            ..Default::default()
        };
        let decode = |code: &[u8]| crate::s6::disassemble_rs(code, 0, &HashSet::new());
        let twice = decode(b"\x8b\x3e\x54\0\xd1\xe7\x81\xc7\x30\0\x1e\x57");
        let thrice = decode(b"\x8b\x3e\x54\0\x8b\xf7\xd1\xe7\x03\xf7\x81\xc7\x30\0\x1e\x57");
        let local = decode(b"\x8b\x7e\xfe\xd1\xe7\x81\xc7\x54\0\x1e\x57");
        assert_eq!(check_forged_views([twice.as_slice()], &variables).unwrap_err(),
            "forged unit needs an absolute table at $0030");
        assert!(check_forged_views([twice.as_slice(), thrice.as_slice()], &variables).is_ok());
        assert!(check_forged_views([local.as_slice()], &variables).is_ok());

        // The same DS offset is safe when a sibling supplies the counter's name.
        let imported = decode(b"\x8b\x3e\0\xf2\xd1\xe7\x81\xc7\x54\0\x1e\x57");
        assert!(check_forged_views([imported.as_slice()], &variables).is_err());
        variables.items.push(("word".into(), 0xf200, 2));
        variables.names.insert(0xf200, "Sibling.Index".into());
        assert!(check_forged_views([imported.as_slice()], &variables).is_ok());
    }

    #[test]
    fn forged_init_keeps_a_procedure_when_it_needs_locals_or_a_call_target() {
        let local = printer_init(b"\x55\x89\xe5\x83\xec\x02\xc7\x46\xfe\x01\0\x89\xec\x5d\xcb", &[]);
        let text = source(&local).unwrap();
        assert!(text.contains("procedure P0000; far;"));
        assert!(text.contains("L2: Word;"));
        assert!(text.contains("L2 := 1;"));

        let called = printer_init(b"\x55\x89\xe5\x0e\xe8\xf9\xff\x5d\xcb", &[]);
        let text = source(&called).unwrap();
        assert!(text.contains("procedure P0000; far;"));
        assert!(text.contains("\n  P0000;\n"), "{text}");

        let plain = printer_init(b"\x55\x89\xe5\x40\x5d\xcb", &[]);
        let text = reconstruct_forged_tpu(Path::new(env!("CARGO_MANIFEST_DIR")), &plain,
            &IndexMap::new(), &BTreeMap::new()).unwrap();
        assert!(text.contains("implementation\n{$S-}\nbegin\n"));
        assert!(!text.contains("procedure P0000"));
    }

    #[test]
    fn system_self_calls_use_the_local_signature() {
        // Outer calls parameterless Inner at entry 2, also the imported
        // RunError(Word) slot. Use a near-return frame for the call lifter.
        let mut unit = read_tpu(UNIT, TpuVersion::Tp70).unwrap();
        unit.code.units.insert(0, "System".into());
        let mut lift = |own: &str, code: &[u8], rtype, offset| {
            unit.code.name = own.into();
            let block = &mut unit.code.blocks[1];
            block.code = code.to_vec();
            block.size = code.len() as i64;
            block.relocs[0].rtype = rtype;
            block.relocs[0].offset = offset;
            let model = TpuBodyModel::new(&unit, TpuVersion::Tp70);
            model.pascal_sequence(&model.slice(1).unwrap(), false).map(|(lines, _)| lines)
        };
        assert_eq!(lift("System", b"\x55\x89\xe5\xe8\0\0\x5d\xc3", 0, 4).unwrap(), ["Inner;"]);
        assert!(lift("System", b"\x55\x89\xe5\xb8\x01\0\xe8\0\0\x5d\xc3", 0, 7).is_none());
        let far = b"\x55\x89\xe5\xb8\x01\0\x9a\0\0\0\0\x5d\xc3";
        assert!(lift("System", far, 0x30, 7).is_none());
        assert_eq!(lift("Other", far, 0x30, 7).unwrap(), ["RunError(1);"]);
    }

    #[test]
    fn forged_and_automatic_rendering_reject_shared_pascal_bodies() {
        let unit = read_tpu(UNIT, TpuVersion::Tp70).unwrap();
        let entries = unit.layout.header["entry_pts"] as usize;
        let blocks = unit.layout.header["code_blocks"] as usize;
        let mut raw = UNIT.to_vec();
        // Remove init so forging is eligible. Join Inner and Outer in
        // block zero and move Outer's call fixup along with it.
        raw[entries + 4..entries + 8].fill(0xff);
        put_word(&mut raw, entries + 12, 0);
        put_word(&mut raw, entries + 14, 6);
        put_word(&mut raw, blocks + 2, 14);
        put_word(&mut raw, blocks + 4, 8);
        raw[blocks + 10..blocks + 14].fill(0);
        put_word(&mut raw, unit.layout.reloc_start as usize + 6, 10);
        let expected = "unit Unit4: entry 1 (Outer) is not external but shares a block";
        assert_eq!(source(&raw).unwrap_err(), expected);
        let forged = reconstruct_forged_tpu(Path::new(env!("CARGO_MANIFEST_DIR")), &raw,
            &IndexMap::new(), &BTreeMap::new());
        assert_eq!(forged.unwrap_err(), expected);
    }

    #[test]
    fn missing_code_references_are_not_absent_bodies() {
        let unit = read_tpu(UNIT, TpuVersion::Tp70).unwrap();
        let entries = unit.layout.header["entry_pts"] as usize;
        let outer = &unit.code_symbols.procs[0];
        let info = outer.rec_off as usize + 4 + outer.name.len();
        for (at, error) in [
            (info + 2, "unit Unit4: Outer references missing entry 3"),
            (entries + 12, "unit Unit4: entry 1 references missing block 3"),
            (entries + 4, "unit Unit4: entry 0 references missing block 3"),
        ] {
            let mut raw = UNIT.to_vec();
            put_word(&mut raw, at, 3 * 8);
            assert_eq!(source(&raw).unwrap_err(), error);
        }
        let mut raw = UNIT.to_vec();
        put_word(&mut raw, entries + 12, 0xffff);
        let text = source(&raw).unwrap();
        assert!(!text.contains("procedure Outer;"));
        assert!(text.contains("procedure Inner;"));
    }

    #[test]
    fn assembler_leave_allows_basm_without_enabling_pascal_286_frames() {
        let unit = read_tpu(UNIT, TpuVersion::Tp70).unwrap();
        let inner = &unit.code_symbols.procs[1];
        let mut raw = UNIT.to_vec();
        raw[unit.layout.code_start as usize + 4] = 0xc9; // LEAVE instead of POP BP
        assert!(source(&raw).unwrap().contains("{$G+}"));
        raw[inner.rec_off as usize + 4 + inner.name.len()] |= 0x80;
        let text = source(&raw).unwrap();
        assert!(!text.contains("{$G+}"));
        assert!(text.contains("procedure Inner; assembler;"));
        assert!(text.contains("\n  leave\n"));
    }

    #[test]
    fn tp55_still_uses_whole_blocks_for_the_286_directive() {
        let mut raw = include_bytes!("../../tests/fixtures/tp55/UNIT4.TPU").to_vec();
        let unit = read_tpu(&raw, TpuVersion::Tp55).unwrap();
        let code = unit.layout.code_start as usize;
        // A LEAVE/RET tail without a strippable Pascal prologue.
        raw[code] = 0x90;
        raw[code + 6] = 0xc9;
        assert!(source(&raw).unwrap().contains("{$G+}"));
    }

    #[test]
    fn tp55_uses_filters_the_filename_fallback_and_keeps_repeated_names() {
        let mut raw = include_bytes!("../../tests/fixtures/tp55/UNIT4.TPU").to_vec();
        let layout = crate::tpu_layout::read_layout(&raw, TpuVersion::Tp55).unwrap();
        put_word(&mut raw, 8, 0xffff); // this_unit is unavailable
        let text = source(&raw).unwrap();
        assert!(text.contains("unit Unit4;\ninterface\n"));
        assert!(!text.contains("\nuses "));

        let start = layout.header["unit_list"] as usize;
        let end = layout.header["src_name"] as usize;
        raw[start..end].copy_from_slice(b"\0\0\x01A\0\0\x01a");
        assert!(source(&raw).unwrap().contains("\nuses A, a;\n"));
    }
}
