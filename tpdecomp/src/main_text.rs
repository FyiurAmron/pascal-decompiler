//! Render the native program source around the compiled executable's main body.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::exe::{decode_main, split_main};
use crate::s1b::SpanCtx;
use crate::s4::MirrorLine;

fn render_data_inline(data: &[u8], indent: &str) -> Vec<String> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut lines = vec![format!("{indent}inline(")];
    let chunks = data.chunks(16);
    let count = chunks.len();
    for (index, chunk) in chunks.enumerate() {
        let bytes = chunk.iter().map(|byte| format!("${byte:02X}")).collect::<Vec<_>>().join("/");
        let suffix = if index + 1 < count { "/" } else { "" };
        lines.push(format!("{indent}  {bytes}{suffix}"));
    }
    lines.push(format!("{indent});"));
    lines
}

/// Reconstruct a TP 5.5 executable using its compiler's INLINE dialect.
pub fn reconstruct_main_55(raw: &[u8], path: &Path, comments: bool) -> Result<String, String> {
    let exe = crate::mz::parse_mz_bytes(raw).map_err(|error| format!("invalid MZ executable: {error:?}"))?;
    let main = decode_main(&exe);
    let split = split_main(&main.instructions, false);
    let mut lines = Vec::new();
    if comments {
        let file = path.file_name().unwrap_or_default().to_string_lossy();
        lines.push(format!("{{ tpdecomp: reconstructed from {file} (Turbo Pascal 5.5) }}"));
        lines.push(if split.is_some() {
            "{ dropped synthetic code: System init call, main frame (push/pop bp), stack check, Halt epilogue }"
        } else {
            "{ WARNING: compiler glue pattern not recognised; whole block kept }"
        }.into());
    }
    lines.push(format!("program {};", crate::artifact::pascal_identifier(path, 'P', "Prog")));
    if split.as_ref().is_some_and(|split| split.g_plus) {
        lines.push("{$G+}".into());
    }
    lines.push("begin".into());
    lines.extend(render_data_inline(&main.pre_entry, "  "));
    let body = split.as_ref().map_or(main.instructions.as_slice(), |split| &main.instructions[split.body.clone()]);
    lines.extend(crate::tpu_body::render_inline(body, "  "));
    lines.push("end.".into());
    Ok(crate::reindent::plan(&(lines.join("\n") + "\n"), 127).0)
}

fn standard_files(
    code: &[crate::s6::MInsn], names: &HashMap<i64, String>, items: &[crate::data_layout::DataItem],
) -> HashSet<i64> {
    if items.is_empty() {
        return [0x06A2, 0x07A2].into_iter().collect();
    }
    let (words, bytes, sites) = crate::s5::collect_ds_refs(code);
    let declared: HashSet<_> = items.iter().filter_map(|(kind, offset, _)| (kind == "text").then_some(*offset)).collect();
    let direct: HashSet<_> = (0..code.len()).filter_map(|position| {
        crate::s1a::assign_call(code, position as i64, names).map(|call| call.0)
    }).collect();
    let candidates: HashSet<_> = sites.into_iter().filter_map(|(offset, _)| {
        (declared.contains(&offset) && !words.contains(&offset) && !bytes.contains(&offset) && !direct.contains(&offset))
            .then_some(offset)
    }).collect();
    candidates.iter().copied().filter(|offset| candidates.contains(&(offset + 256)))
        .flat_map(|offset| [offset, offset + 256]).collect()
}

fn visible_io<'a>(lines: impl IntoIterator<Item = &'a str>) -> bool {
    static TRANSFER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(read|readln|write|writeln)\s*[(;]").unwrap());
    static POOL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^\s*if False then\b").unwrap());
    lines.into_iter().any(|line| TRANSFER.is_match(line) && !POOL.is_match(line))
}

pub(crate) fn source_has_visible_io(source: &str) -> bool {
    static ASM_OPEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^\s*asm\b").unwrap());
    let mut in_asm = false;
    visible_io(source.lines().filter(|line| {
        if in_asm {
            in_asm = !line.trim().eq_ignore_ascii_case("end;");
            return false;
        }
        in_asm = ASM_OPEN.is_match(line);
        !in_asm
    }))
}

fn bind_accumulator_globals(lines: &mut [MirrorLine], variables: &IndexMap<i64, (String, String)>) {
    for line in lines {
        let Some(insn) = &line.insn else { continue };
        let [opcode @ 0xA0..=0xA3, lo, hi] = insn.raw.as_slice() else { continue };
        if insn.reloc || !line.text.trim_start().starts_with("mov ") { continue; }
        let address = u16::from_le_bytes([*lo, *hi]);
        let Some((name, kind)) = variables.get(&i64::from(address)) else { continue };
        let compatible = if opcode & 1 == 0 {
            matches!(kind.as_str(), "byte" | "shortint")
        } else {
            matches!(kind.as_str(), "word" | "integer")
        };
        if !compatible || !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.')) {
            continue;
        }
        let digits = format!("{address:X}");
        let prefix = if digits.starts_with(['A', 'B', 'C', 'D', 'E', 'F']) { "0" } else { "" };
        let operand = format!("[{prefix}{digits}h]");
        line.text = line.text.replacen(&operand, &format!("[{name}]"), 1);
    }
}

fn render_body_group(group: &[MirrorLine], indent: &str) -> Vec<String> {
    let mut out = Vec::new();
    for run in group.chunk_by(|left, right| {
        !pascal_line(left) && !pascal_line(right)
    }) {
        if pascal_line(&run[0]) {
            out.push(run[0].text.clone());
            continue;
        }
        let referenced: HashSet<_> = run.iter().filter(|line| line.insn.is_some())
            .flat_map(|line| line.refs.iter().copied()).collect();
        let kept: Vec<_> = run.iter().filter(|line| {
            !(line.insn.is_none() && line.text.trim_start().starts_with("@L")
                && !line.defs.is_empty() && !line.defs.iter().any(|target| referenced.contains(target)))
        }).collect();
        let asm = kept.iter().any(|line| {
            line.insn.is_some() || !line.defs.is_empty() || line.text.trim_start().starts_with("db ")
        });
        if asm {
            out.push(format!("{indent}asm"));
        }
        out.extend(kept.into_iter().map(|line| line.text.clone()));
        if asm {
            out.push(format!("{indent}end;"));
        }
    }
    out
}

fn pascal_line(line: &MirrorLine) -> bool {
    line.stmt || line.call_to.is_some() || line.plabel || line.cont
}

fn declare_body_labels(source: &mut Vec<String>, group: &[MirrorLine]) {
    let mut seen = HashSet::new();
    let names: Vec<_> = group.iter().filter(|line| line.plabel).flat_map(|line| &line.defs)
        .filter(|&&target| seen.insert(target)).map(|target| format!("L{target:04X}")).collect();
    if !names.is_empty() {
        source.push(format!("label {};", names.join(", ")));
    }
}

/// Reconstruct a TP 7.0 main block whose globals belong to the program.
pub fn reconstruct_main_70(raw: &[u8], path: &Path, comments: bool) -> Result<String, String> {
    reconstruct_main_70_with_symbols(raw, path, comments, None)
}

pub fn reconstruct_main_70_with_symbols(
    raw: &[u8], path: &Path, comments: bool, symbols: Option<&crate::toolchain::SystemSymbols>,
) -> Result<String, String> {
    reconstruct_main_70_with_bundle(raw, path, comments, symbols, &MainBundleSymbols::default())
}

#[derive(Default)]
pub struct MainBundleSymbols {
    pub uses: Vec<String>,
    pub code_units: IndexMap<i64, (String, String)>,
    pub entries: IndexMap<i64, IndexMap<i64, String>>,
    pub signatures: IndexMap<i64, IndexMap<i64, crate::model::SigMirror>>,
    pub data_symbols: IndexMap<i64, i64>,
    pub data_names: HashMap<i64, String>,
    pub globals: Option<MainBundleGlobals>,
}

pub struct MainBundleGlobals {
    pub variables: crate::bundle_data::VariableSymbols,
    pub types: Vec<String>,
    pub fields: Vec<String>,
    pub standard_files: HashSet<i64>,
}

/// Render the main source using the same resolved names as the unit writers.
pub fn reconstruct_main_70_with_bundle(
    raw: &[u8], path: &Path, comments: bool, symbols: Option<&crate::toolchain::SystemSymbols>,
    bundle: &MainBundleSymbols,
) -> Result<String, String> {
    use crate::data_layout::{global_record, GlobalLayouts};
    use crate::pre_entry_text::{bind_pre_entry_calls, pre_entry_asm_items, split_pre_entry_pieces};
    use crate::span_text::{recover_span_text, span_budget_items, AssemblyContext};

    let exe = crate::mz::parse_mz_bytes(raw).map_err(|error| format!("invalid MZ executable: {error:?}"))?;
    let main = decode_main(&exe);
    let split = split_main(&main.instructions, true).ok_or("unrecognized Turbo Pascal main frame")?;
    let pre_layout = crate::exe::pre_entry_layout(&main.pre_entry, &main.pre_entry_relocs);
    let pre_procedures = !pre_layout.spans.is_empty();
    if pre_procedures && !main.pre_entry_relocs.is_empty() {
        let representable: HashSet<_> = pre_layout.regions.iter().filter_map(|region| {
            match &region.kind {
                crate::exe::PreEntryKind::Code(code) => Some(code),
                _ => None,
            }
        }).flatten().filter_map(|insn| {
            let (target, _) = insn.far_call?;
            (insn.reloc && insn.raw.len() == 5 && bundle.code_units.contains_key(&target))
                .then_some(insn.addr + 3)
        }).collect();
        if !main.pre_entry_relocs.is_subset(&representable) {
            return Err("pre-entry code needs unresolved relocation symbols".into());
        }
    }
    let system = main.system_segment.ok_or("main block has no System segment")?;
    let system_end = exe.relocation_segment_ranges().into_iter()
        .find_map(|(start, end)| (start == system).then_some(end)).ok_or("missing System bounds")?;
    let system_bytes = exe.image.get(system as usize * 16..(system_end as usize * 16).min(exe.image.len()))
        .ok_or("missing System bytes")?;
    let system_helpers = crate::helpers::shape_offsets(system_bytes);
    let helpers: IndexMap<_, _> = system_helpers.into_iter().map(|(offset, shape)| {
        (offset, crate::model::HelperMirror {
            name: shape.name, pops: shape.pops, framed: shape.framed, note: shape.note,
        })
    }).collect();
    let helper_names = helpers.iter().map(|(&offset, helper)| (offset, helper.name.clone())).collect();
    let data_paragraph = exe.reloc_targets().into_iter().max().unwrap_or(exe.ss);
    let data_size = (exe.ss - data_paragraph) * 16;
    let body = &main.instructions[split.body.clone()];
    let body_end = main.instructions[split.body.end].addr;
    if main.instructions[..split.body.start].iter().chain(body).any(|insn| {
        insn.far_call.is_some_and(|(target, _)| target != system && !bundle.code_units.contains_key(&target))
    }) {
        return Err("main block requires linked-unit names".into());
    }
    let mut verified_prefix = Vec::new();
    let verified_code = if pre_procedures {
        verified_prefix.extend(pre_layout.verified_instructions().cloned());
        verified_prefix.extend_from_slice(body);
        verified_prefix.as_slice()
    } else {
        body
    };
    let mut items = if bundle.globals.is_none() && data_size > 0 && !verified_code.is_empty() {
        crate::s5::var_core(verified_code, &[], data_size, &helper_names, &crate::s5::LayoutFlags {
            conservative_bytes: false, scalar_bytes: true, scalar_run_max: 32,
        }).unwrap_or_default()
    } else {
        Vec::new()
    };
    let (variables, arrays, std_files) = if let Some(globals) = &bundle.globals {
        (globals.variables.names.clone(), globals.variables.arrays.clone(), globals.standard_files.clone())
    } else {
        let symbols = crate::bundle_data::variable_symbols(&items, |_, _| String::new());
        (symbols.names, symbols.arrays, standard_files(verified_code, &helper_names, &items))
    };
    let (direct, anchored) = crate::exe::string_references(body);
    let references = direct.union(&anchored).copied().collect();
    let prefix_end = main.pre_entry.len() as i64;
    let last_span_end = pre_layout.spans.iter().map(|&(_, end)| end).max().unwrap_or(0);
    let pool_start = if pre_procedures && pre_layout.regions.iter().any(|region| {
        region.end > last_span_end
            && (region.start < last_span_end || !matches!(region.kind, crate::exe::PreEntryKind::Literal(_)))
    }) { prefix_end } else { last_span_end };
    let literals = crate::exe::tile_referenced_strings(
        &main.pre_entry, pool_start, prefix_end, &main.pre_entry_relocs, &references,
    ).ok_or("invalid pre-entry literal layout")?;
    if pool_start < prefix_end && literals.is_empty() {
        return Err(format!("cannot tile the pre-entry literal pool at {pool_start:04X}h..{prefix_end:04X}h"));
    }
    let hoisted = literals.iter().map(|(offset, _)| *offset).collect();
    let run_order = literals.iter().map(|(offset, _)| *offset).collect();
    let context = SpanCtx {
        helpers, variables, arrays, paragraph: exe.cs, system_seg: Some(system),
        code_units: bundle.code_units.clone(),
        entries: bundle.entries.clone(), own_entries: bundle.entries.clone(),
        sigs: bundle.signatures.clone(),
        data_syms: bundle.data_symbols.clone(),
        body_start: body.first().map_or(body_end, |insn| insn.addr), body_end,
        record_text: literals.into_iter().collect(), run_order,
        run_ranges: vec![(pool_start, prefix_end)],
        standard_files: Some(std_files),
        rtl_safe: true, allow_for: true, allow_temps: true, frame_ws: vec![0],
        ..SpanCtx::default()
    };
    let (engine, span) = recover_span_text(body.to_vec(), context);
    let span = span.ok_or("main body shape recovery declined")?;
    if engine.found.pool.is_empty() && engine.found.order != engine.ctx.run_order {
        return Err("main block emits pre-entry literals in a different order".into());
    }
    let procedure_starts = pre_layout.spans.iter().map(|&(start, _)| start).collect();
    let code_units = bundle.code_units.clone().into_iter().collect();
    let entries = bundle.entries.iter().map(|(&paragraph, names)| {
        (paragraph, names.clone().into_iter().collect())
    }).collect();
    let data_symbols = bundle.data_symbols.iter().map(|(&offset, &paragraph)| (offset, paragraph)).collect();
    let assembly = AssemblyContext {
        code_units: &code_units, entries: &entries, system: Some(system),
        far_names: symbols.map(|symbols| &symbols.offsets),
        labels: &HashMap::new(), procedure_starts: &procedure_starts, paragraph: Some(exe.cs),
        data_symbols: &data_symbols, data_names: &bundle.data_names, comments,
    };
    let mut tape = span_budget_items(&engine.insns, span, AssemblyContext { ..assembly })
        .ok_or("main body emission declined")?;
    if let Some(globals) = &bundle.globals {
        bind_accumulator_globals(&mut tape, &globals.variables.names);
    }
    let pre_groups = if pre_procedures {
        let mut pre_items = pre_entry_asm_items(&main.pre_entry, &pre_layout, &references, &hoisted, assembly);
        if let Some(globals) = &bundle.globals {
            bind_accumulator_globals(&mut pre_items, &globals.variables.names);
        }
        let procedure_bytes = &main.pre_entry[..pool_start as usize];
        let targets = pre_items.iter().flat_map(|line| line.refs.iter().copied()).collect();
        let headers = crate::pre_entry_text::parameter_headers(
            procedure_bytes, &pre_layout, &targets, &main.pre_entry_relocs, body,
            &engine.ctx.variables, &helper_names, if split.g_plus { 0xC9 } else { 0x5D },
        );
        let parameter_ends = headers.keys().copied().collect();
        let bounds = pre_layout.piece_bounds(procedure_bytes, &targets, &parameter_ends);
        let mut pieces = split_pre_entry_pieces(procedure_bytes, &pre_layout, pre_items, &parameter_ends)?;
        if !headers.is_empty() && pieces.len() != bounds.len() {
            return Err("pre-entry parameter wrappers do not match the procedure boundaries".into());
        }
        let regenerated = pieces.iter().flatten().map(|line| line.nbytes).sum::<i64>()
            + pieces.len() as i64 + 2 * headers.len() as i64;
        if regenerated != pool_start {
            return Err(format!("pre-entry procedures account for {regenerated:04X}h of {pool_start:04X}h bytes"));
        }
        for (piece, &(low, end)) in pieces.iter_mut().zip(&bounds) {
            let Some(header) = headers.get(&end).filter(|header| !header.pool.is_empty()) else { continue };
            let mut removed = 0;
            piece.retain(|line| {
                if line.refs.is_empty() && line.defs.is_empty()
                    && line.span.is_some_and(|(start, end)| low <= start && end <= header.start)
                {
                    removed += line.nbytes;
                    false
                } else {
                    true
                }
            });
            if removed != header.start - low {
                return Err("pre-entry parameter literals do not fill their pool".into());
            }
        }
        let called = bind_pre_entry_calls(&mut pieces, &mut tape, comments);
        if called.len() != pieces.len() {
            return Err("main block requires a pre-entry procedure keepalive".into());
        }
        let mut groups = Vec::with_capacity(pieces.len());
        for (index, mut piece) in pieces.into_iter().enumerate() {
            let mut header = String::new();
            let mut pooled = false;
            if !headers.is_empty() {
                let &(_, end) = bounds.get(index).ok_or("pre-entry procedure boundary missing")?;
                if let Some(parameters) = headers.get(&end) {
                    let start = parameters.start;
                    let frame = [(start, start + 1), (start + 1, start + 3), (end - 4, end - 3)];
                    let before = piece.len();
                    piece.retain(|line| {
                        !line.refs.is_empty() || !line.defs.is_empty()
                            || !line.span.is_some_and(|span| frame.contains(&span))
                    });
                    if before - piece.len() != frame.len() {
                        return Err("pre-entry parameter frame cannot be regenerated".into());
                    }
                    header.clone_from(&parameters.declaration);
                    pooled = !parameters.pool.is_empty();
                    piece.splice(..0, parameters.pool.iter().map(|text| MirrorLine {
                        text: text.clone(), stmt: true, ..MirrorLine::default()
                    }));
                }
            }
            let mut group = crate::s4::split_main_source(piece, comments)
                .map_err(|reason| format!("pre-entry statement split declined: {reason:?}"))?;
            if group.len() != 1 {
                return Err("pre-entry procedure exceeds the assembler statement budget".into());
            }
            groups.push((header, pooled, group.pop().unwrap()));
        }
        groups
    } else {
        Vec::new()
    };
    let groups = crate::s4::split_main_source(tape, comments)
        .map_err(|reason| format!("main statement split declined: {reason:?}"))?;
    let excluded = engine.found.ors.values()
        .flat_map(|(_, _, header)| header.iter().cloned()).collect();
    let mut groups: Vec<_> = groups.into_iter().filter(|group| !group.is_empty())
        .map(|group| {
            let mut lines = render_body_group(&group, "  ");
            crate::span_text::fold_linked_lines_in_place(&mut lines, &excluded);
            (group, lines)
        }).collect();
    let mut source = Vec::new();
    if comments {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        source.push(format!("{{ tpdecomp: reconstructed from {name} (Turbo Pascal 7.0) }}"));
        if let Some(symbols) = symbols.filter(|symbols| !symbols.offsets.is_empty()) {
            source.push(format!("{{ System routine names from {} sha256:{} }}", symbols.filename, symbols.sha256));
        }
        source.push("{ dropped synthetic code: System init call, main frame (push/pop bp), stack check, Halt epilogue }".into());
        if prefix_end > 0 {
            source.push(if pre_groups.is_empty() {
                "{ pre-entry code-segment bytes are emitted at the start of the main block }"
            } else {
                "{ pre-entry code-segment bytes are emitted in the procedure blocks below }"
            }.into());
        }
    }
    source.push(format!("program {};", crate::artifact::pascal_identifier(path, 'P', "Prog")));
    if split.g_plus {
        source.push("{$G+}".into());
    }
    if !engine.ctx.vrelax.is_empty() {
        source.push("{$V-}".into());
    }
    if !bundle.uses.is_empty() {
        source.push(format!("uses {};", bundle.uses.join(", ")));
    }
    if items.first().is_some_and(|(_, offset, _)| *offset == 0x52)
        && !groups.iter().any(|(_, lines)| visible_io(lines.iter().map(String::as_str)))
    {
        items.insert(0, ("pad".into(), 0x50, 2));
    }
    let fields = if let Some(globals) = &bundle.globals {
        if !globals.types.is_empty() {
            source.push("type".into());
            source.extend_from_slice(&globals.types);
        }
        (!globals.fields.is_empty()).then(|| globals.fields.clone())
    } else if let Some((_, base, _)) = items.first() {
        Some(global_record(&items, *base, &HashSet::new(), GlobalLayouts {
            pointers: &IndexMap::new(), tables: &IndexMap::new(), records: &IndexMap::new(),
            record_bases: &IndexMap::new(), overlays: &HashSet::new(),
        }, comments).ok_or("main data declarations declined")?.fields)
    } else {
        None
    };
    if let Some(fields) = fields {
        source.push("var".into());
        if comments {
            source.extend([
                "  { Synthetic globals reproduce the original data-segment layout;",
                "    names encode original ds offsets. TPC 7.0 starts",
                "    data at ds:0052h with file I/O and ds:0050h otherwise.",
                "    F names mark unreferenced gaps; their types are layout-only",
                "    placeholders, not recovered declarations. }",
            ].into_iter().map(str::to_owned));
        }
        source.extend(fields);
    }
    if !pre_groups.is_empty() || groups.len() > 1 {
        source.push("{$S-}".into());
    }
    for (index, (header, pooled, pre_group)) in pre_groups.iter().enumerate() {
        source.push(format!("procedure TPD_CODE_PREFIX_{index:02X}{header};"));
        if *pooled {
            source.push("begin".into());
            source.extend(render_body_group(pre_group, "  "));
            source.push("end;".into());
        } else {
            source.push("assembler;".into());
            source.extend(render_body_group(pre_group, ""));
        }
    }
    if groups.len() > 1 {
        let count = groups.len();
        for (index, (items, lines)) in groups.into_iter().enumerate() {
            source.push(format!("procedure _C{index};"));
            declare_body_labels(&mut source, &items);
            source.push("begin".into());
            source.extend(lines);
            source.push("end;".into());
        }
        if split.stack_check {
            source.push("{$S+}".into());
        }
        source.push("begin".into());
        source.extend((0..count).map(|index| format!("  _C{index};")));
    } else {
        let (items, lines) = groups.pop().unwrap_or_default();
        declare_body_labels(&mut source, &items);
        if split.stack_check && !pre_groups.is_empty() {
            source.push("{$S+}".into());
        } else if !split.stack_check && pre_groups.is_empty() {
            source.push("{$S-}".into());
        }
        source.push("begin".into());
        source.extend(lines);
    }
    source.push("end.".into());
    Ok(crate::reindent::plan(&(source.join("\n") + "\n"), 127).0)
}
