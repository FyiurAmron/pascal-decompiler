//! Render the native program source around the compiled executable's main body.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::exe::{decode_main, split_main};
use crate::s1b::SpanCtx;
use crate::s4::MirrorLine;

pub(crate) fn render_data_inline(data: &[u8], indent: &str) -> Vec<String> {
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

/// A TP 5.5 analysis listing. Keep all unlifted code visible and label
/// address-derived names without claiming to have linked the units.
pub fn project_55(raw: &[u8], path: &Path, comments: bool) -> Result<(String, String), String> {
    let (source, map, _) = project_files_55(raw, path, comments)?;
    Ok((source, map))
}

pub fn project_files_55(raw: &[u8], path: &Path, comments: bool)
    -> Result<(String, String, std::collections::BTreeMap<String, String>), String>
{
    let exe = crate::mz::parse_mz_bytes(raw).map_err(|e| format!("invalid MZ executable: {e:?}"))?;
    let main = decode_main(&exe);
    let mut map = format!("Entry {:04X}:{:04X}, {} relocations\nSegment ranges (paragraphs, end exclusive):\n",
        exe.cs, exe.ip, exe.relocs.len());
    for (start, end) in exe.relocation_segment_ranges() {
        map.push_str(&format!("{start:04X}..{end:04X}\n"));
    }
    let fallback = || reconstruct_main_55(raw, path, comments);
    let (Some(split), Some(procs)) = (split_main(&main.instructions, false), crate::tp55_procs::procedures(&main))
        else { return Ok((fallback()?, map, Default::default())); };
    let body = &main.instructions[split.body];
    let mut near = HashMap::new();
    for p in &procs {
        map.push_str(&format!("P{:04X}..{:04X} locals={} pop={} body instructions={}\n",
            p.start, p.end, p.locals, p.pop, p.code.len()));
        if p.pop == 0 {
            near.insert(p.start, format!("P{:04X}", p.start));
        }
    }
    let mut far = HashMap::new();
    let mut bytes = HashMap::new();
    for i in body {
        if let Some((seg, off)) = i.far_call {
            far.insert((seg, off), format!("U{seg:04X}.P{off:04X}"));
        }
        if let [0xc6, 6, lo, hi, _] = i.raw.as_slice() {
            let offset = i64::from(u16::from_le_bytes([*lo, *hi]));
            bytes.insert(offset, format!("B{offset:04X}"));
        }
    }
    let Some(entry) = crate::tp55_entry::lift_entry_body(body, &near, &far, &bytes)
        else { return Ok((fallback()?, map, Default::default())); };
    let name = crate::artifact::pascal_identifier(path, 'P', "Prog");
    let mut lines = vec!["{ Partial TP 5.x listing. Unresolved declarations and relocations. }".into(),
        format!("program {name};")];
    let units = crate::tp55_listing::emit(&exe, &main, &procs, &mut lines, &mut map);
    if lines.iter().any(|s| s.starts_with("uses ")) {
        lines[0] = "{ TP 5.x program. Names, types and bounds inferred from machine code. }".into();
    }
    lines.push("begin".into());
    let close = map.lines().find_map(|s| s.strip_suffix(" Graph.CloseGraph"));
    for line in entry {
        if close.is_some() && line.trim().strip_suffix(';') == close {
            lines.push("  Graph.CloseGraph;".into());
        } else { lines.push(line); }
    }
    lines.push("end.".into());
    Ok((lines.join("\n") + "\n", map, units))
}

/// Prepare a TP 5.5 project for the shared link and ledger. The bundle holds
/// the sources, `segments.txt` and the library segments that were recognized.
pub fn project_bundle_55(raw: &[u8], path: &Path, comments: bool)
    -> Result<crate::bundle_render::BundleFiles, String>
{
    let (source, map, units) = project_files_55(raw, path, comments)?;
    let exe = crate::mz::parse_mz_bytes(raw).map_err(|e| format!("invalid MZ executable: {e:?}"))?;
    let system = decode_main(&exe).system_segment;
    let main = crate::exe_bundle::main_program_file(path);
    let mut files = crate::bundle_render::BundleFiles::default();
    files.sources.insert(main.clone(), source);
    for (start, end) in exe.relocation_segment_ranges() {
        let name = format!("U{start:04X}");
        let file = format!("{name}.PAS");
        if let Some(unit) = units.get(&file).filter(|_| file != main) {
            // The ledger pairs the unit with its segment through this line.
            let header = format!("unit {name};\n");
            let source = unit.replacen(&header, &format!("{header}{{ original paragraph {start:04X}h }}\n"), 1);
            files.sources.insert(file, source);
        } else if start != exe.cs {
            let base = start as usize * 16;
            let code = exe.image.get(base..(end as usize * 16).min(exe.image.len())).unwrap_or_default();
            let library = if Some(start) == system {
                "System"
            } else if let Some(unit) = crate::stock_catalog::linked_unit(code) {
                unit.name
            } else {
                continue;
            };
            files.library_segments.insert(start, library.into());
        }
    }
    files.binaries.insert("segments.txt".into(), map.into_bytes());
    Ok(files)
}

/// Reconstruct a TP 5.5 executable using its compiler's INLINE dialect.
pub fn reconstruct_main_55(raw: &[u8], path: &Path, comments: bool) -> Result<String, String> {
    let exe = crate::mz::parse_mz_bytes(raw).map_err(|error| format!("invalid MZ executable: {error:?}"))?;
    let main = decode_main(&exe);
    let split = split_main(&main.instructions, false);
    let mut lines = Vec::new();
    if comments {
        let file = path.file_name().unwrap_or_default().to_string_lossy();
        let version = crate::artifact::detect_default(raw).and_then(|info| info.version);
        lines.push(format!("{{ tpdecomp: reconstructed from {file} (Turbo Pascal {}) }}",
            version.as_deref().unwrap_or("5.5")));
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

/// The part of `GLOBAL_NOTES` that only holds for TPC 7.0.
pub(crate) const DATA_BASE_NOTE: &str =
    " TPC 7.0 starts\n    data at ds:0052h with file I/O and ds:0050h otherwise.\n";

pub(crate) const GLOBAL_NOTES: [&str; 5] = [
    "  { Synthetic globals reproduce the original data-segment layout;",
    "    names encode original ds offsets. TPC 7.0 starts",
    "    data at ds:0052h with file I/O and ds:0050h otherwise.",
    "    F names mark unreferenced gaps; their types are layout-only",
    "    placeholders, not recovered declarations. }",
];

pub(crate) fn standard_files(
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
    static ASM_END: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bend\s*;").unwrap());
    let lines: Vec<_> = source.lines().map(str::to_owned).collect();
    let code = crate::reindent::blank_lines(&lines);
    let mut in_asm = false;
    visible_io(code.iter().map(|line| line.split("//").next().unwrap_or_default()).filter(|line| {
        if in_asm || ASM_OPEN.is_match(line) {
            in_asm = !ASM_END.is_match(line);
            return false;
        }
        true
    }))
}

fn bind_accumulator_globals(lines: &mut [MirrorLine], variables: &IndexMap<i64, (String, String)>, numeric: &HashSet<i64>) {
    for line in lines {
        bind_accumulator_global(line, variables, numeric);
    }
}

/// Name the declared variable that a `mov` through AL or AX addresses.
pub(crate) fn bind_accumulator_global(
    line: &mut MirrorLine, variables: &IndexMap<i64, (String, String)>, numeric: &HashSet<i64>,
) {
    let Some(insn) = &line.insn else { return };
    let [opcode @ 0xA0..=0xA3, lo, hi] = insn.raw.as_slice() else { return };
    if insn.reloc || !line.text.trim_start().starts_with("mov ") { return; }
    let address = u16::from_le_bytes([*lo, *hi]);
    if numeric.contains(&i64::from(address)) { return; }
    let Some((name, kind)) = variables.get(&i64::from(address)) else { return };
    let compatible = if opcode & 1 == 0 {
        matches!(kind.as_str(), "byte" | "shortint")
    } else {
        matches!(kind.as_str(), "word" | "integer")
    };
    if !compatible || !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.')) {
        return;
    }
    let digits = format!("{address:X}");
    let prefix = if digits.starts_with(['A', 'B', 'C', 'D', 'E', 'F']) { "0" } else { "" };
    let operand = format!("[{prefix}{digits}h]");
    line.text = line.text.replacen(&operand, &format!("[{name}]"), 1);
}

const MAIN_BRANCH_BOUNDARY: &str = "{ main branch boundary }";

fn render_body_group(group: &[MirrorLine], indent: &str) -> Vec<String> {
    let mut out = Vec::new();
    for run in group.chunk_by(|left, right| !left.is_pascal() && !right.is_pascal()) {
        if run[0].is_pascal() {
            if run[0].main_branch_target {
                out.push(MAIN_BRANCH_BOUNDARY.into());
            }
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

fn apply_begin_end_policy(tape: Vec<MirrorLine>) -> Vec<MirrorLine> {
    match crate::config::active().elide_begin_end {
        crate::config::Elide::None => tape,
        crate::config::Elide::NextLine => crate::s4::elide_begin_end(tape, false),
        crate::config::Elide::SameLine => crate::s4::elide_begin_end(tape, true),
    }
}

#[cfg(all(test, not(feature = "python")))]
mod native_main_groups {
    use super::*;
    use crate::s6::disassemble_rs;

    #[test]
    fn visible_file_io_text() {
        for (source, expected) in [
            ("begin\n  Write('x');\nend.\n", true),
            ("begin\n  ReadLn;\nend.\n", true),
            ("begin\n  if False then Write('x');\nend.\n", false),
            ("begin\n  Assign(F, 'x');\n  Rewrite(F);\nend.\n", false),
            ("begin\n  Assign(F, 'WriteLn(');\nend.\n", false),
            ("begin\n  { WriteLn(1); }\nend.\n", false),
            ("begin\n  (* dummy\n  ReadLn;\n  *)\nend.\n", false),
            ("begin\n  // WriteLn(1);\nend.\n", false),
            ("begin\n  WriteLn('ReadLn;');\nend.\n", true),
            ("begin\n  asm\n    call Write\n  end;\nend.\n", false),
            ("begin\n  asm nop end;\n  WriteLn;\nend.\n", true),
        ] {
            assert_eq!(source_has_visible_io(source), expected, "{source}");
        }
    }

    #[test]
    fn visible_file_io_counts_read_write_transfers() {
        for (text, expected) in [
            ("  G01D6 := 11;", false),
            ("  Writeln(T, S);", true),
            ("  Assign(G2D3A, 'book.dat');", false),
        ] {
            let groups = [vec![MirrorLine { text: text.into(), stmt: true, ..Default::default() }]];
            assert_eq!(visible_io(groups.iter().flatten().filter(|line| line.stmt)
                .map(|line| line.text.as_str())), expected);
        }
    }

    #[test]
    fn stmt_lines_break_asm_blocks() {
        use crate::s4::{group_metric, split_main_source};
        let mov = MirrorLine {
            text: "    mov word ptr [50h], 0Ah".into(), nbytes: 6,
            insn: disassemble_rs(b"\xc7\x06\x50\x00\x0a\x00", 0, &Default::default()).pop(),
            ..Default::default()
        };
        let stmt = MirrorLine { text: "  G0050 := 10;".into(), nbytes: 6, stmt: true, ..Default::default() };
        let lines = vec![mov.clone(), stmt.clone(), mov.clone()];
        assert_eq!(render_body_group(&lines, "  "), [
            "  asm", "    mov word ptr [50h], 0Ah", "  end;", "  G0050 := 10;",
            "  asm", "    mov word ptr [50h], 0Ah", "  end;",
        ]);
        assert_eq!(group_metric(std::slice::from_ref(&stmt)), 6.0 + 1.5 + 5.0);
        assert_eq!(group_metric(std::slice::from_ref(&mov)), 5.0 + 6.06);
        assert!((group_metric(&lines) - group_metric(&[mov.clone(), mov.clone(), mov]) - 13.56).abs() < 1e-6);
        let split = split_main_source(lines.clone(), true).unwrap();
        assert_eq!(split.len(), 1);
        assert_eq!(split[0].iter().map(|line| &line.text).collect::<Vec<_>>(),
            lines.iter().map(|line| &line.text).collect::<Vec<_>>());

        let head = MirrorLine { text: "  @L0010:".into(), defs: vec![16], ..Default::default() };
        let mut insn = disassemble_rs(b"\x74\x00", 20, &Default::default()).remove(0);
        insn.branch_target = Some(16);
        insn.op_str = "0x10".into();
        let jump = MirrorLine {
            text: "    je @L0010".into(), nbytes: 2, refs: vec![16], insn: Some(insn),
            ..Default::default()
        };
        let groups = split_main_source(vec![head, stmt, jump], true).unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0][0].text, "  @L0010:");
        assert_eq!(groups[0][0].defs, [16]);
        assert_eq!(groups[0][1].text, "  G0050 := 10;");
        assert!(groups[0][1].stmt);
        assert!(groups[0].iter().all(|line| line.refs.is_empty()));
    }

    #[test]
    fn convert_cross_chunk_bare_call_to_spliced_start_is_pascal() {
        use crate::pre_entry_text::bind_pre_entry_calls_at;

        let instruction = |text: &str, bytes: &[u8], address| MirrorLine {
            text: text.into(), nbytes: bytes.len() as i64,
            insn: disassemble_rs(bytes, address, &Default::default()).pop(),
            span: Some((address, address + bytes.len() as i64)),
            ..Default::default()
        };
        let nop = instruction("    nop", b"\x90", 19);
        let mut call = instruction("    call @L0000", b"\xe8\xeb\xff", 20);
        call.insn.as_mut().unwrap().branch_target = Some(0);
        call.refs.push(0);
        let bind = |lines: Vec<MirrorLine>, target, spliced: bool| {
            let mut pieces = [vec![instruction("    nop", b"\x90", 0)], lines];
            let spliced = if spliced { [target].into() } else { HashSet::new() };
            bind_pre_entry_calls_at(&mut pieces, &mut Vec::new(), true,
                &[(target, 0)].into(), &[(0, 0)].into(), &spliced);
            std::mem::take(&mut pieces[1])
        };
        let text = "  TPD_CODE_PREFIX_00;";
        let bare = bind(vec![call.clone()], 0, true);
        assert_eq!(render_body_group(&bare, "  "), [text]);
        assert_eq!(bare[0].text, text);
        assert_eq!(bare[0].call_to, Some(0));
        assert!(bare[0].insn.is_none());
        assert_eq!(bare[0].span, Some((20, 23)));

        let delimiter = |text: &str| MirrorLine { text: text.into(), stmt: true, ..Default::default() };
        let wrapped = |mut middle: Vec<MirrorLine>| {
            for line in &mut middle {
                line.stmt = true;
            }
            middle.insert(0, delimiter("  asm"));
            middle.push(delimiter("  end;"));
            middle
        };
        let whole = bind(wrapped(vec![call.clone()]), 0, true);
        assert_eq!(whole.len(), 1);
        assert_eq!(whole[0].text, text);
        assert_eq!(whole[0].call_to, Some(0));
        assert!(whole[0].insn.is_none());
        assert_eq!(whole[0].span, Some((20, 23)));
        let mid = bind(wrapped(vec![nop, call.clone()]), 0, true);
        assert_eq!(render_body_group(&mid, "  "), ["  asm", "    nop", "  end;", text]);
        assert_eq!(mid[3].call_to, Some(0));

        let push = instruction("    push ax", b"\x50", 19);
        assert_eq!(bind(vec![push, call.clone()], 0, true)[1].text, "    call TPD_CODE_PREFIX_00");
        let mut offset = instruction("    call @L0004", b"\xe8\xef\xff", 20);
        offset.insn.as_mut().unwrap().branch_target = Some(4);
        assert_eq!(bind(vec![offset], 4, true)[0].text, "    call TPD_CODE_PREFIX_00 + 4h");
        assert_eq!(bind(vec![call.clone()], 0, false)[0].text, "    call TPD_CODE_PREFIX_00");
        let label = MirrorLine { text: "  @L0014:".into(), defs: vec![20], ..Default::default() };
        assert_eq!(bind(vec![label, call], 0, true)[1].text, "    call TPD_CODE_PREFIX_00");
    }
}

#[cfg(all(test, not(feature = "python")))]
mod far_cut_routing {
    use super::*;
    use std::cell::Cell;

    type EditBody = fn(&HashSet<i64>, Vec<MirrorLine>) -> Vec<MirrorLine>;
    thread_local! {
        // (Suppress located pieces at the grouping boundary, edit the body.)
        pub(super) static GROUPING: Cell<Option<(bool, EditBody)>> = const { Cell::new(None) };
    }

    #[test]
    fn probe_split_far_goto_pins_do_not_dissolve_with_spans() {
        fn cut_tape(unlifted: &HashSet<i64>, original: Vec<MirrorLine>) -> Vec<MirrorLine> {
            if unlifted.contains(&0xB385) {
                return original;
            }
            vec![
                MirrorLine {
                    text: "  if G0050 = 0 then goto LB390;".into(),
                    stmt: true,
                    refs: vec![0xB390],
                    site: Some(0xB385),
                    ..Default::default()
                },
                MirrorLine {
                    text: "  Inc(G0050);".into(),
                    stmt: true,
                    // The same pinned range blocks a combined statement part
                    // but fits the larger body budget after piece placement.
                    extra_cost: 32_690.0,
                    ..Default::default()
                },
                MirrorLine {
                    text: "  LB390:".into(),
                    defs: vec![0xB390],
                    plabel: true,
                    ..Default::default()
                },
            ]
        }

        let raw = include_bytes!("../../corpus/BOMBKI/BOMBKI.EXE");
        let path = Path::new("BOMBKI.EXE");
        let once = |suppress_located| {
            GROUPING.set(Some((suppress_located, cut_tape)));
            let result = reconstruct_main_70_once(
                raw, MainRequest::Source { path, bundle: None }, false, None, pre_entry_unit_splice_enabled(), None,
                &HashSet::new(), &HashSet::new(), PrefixStorage::Pascal, BodyRecovery::Full,
            );
            GROUPING.set(None);
            result
        };
        let located = once(false).unwrap();
        assert!(!located.group_metrics.pre_entry.is_empty());
        assert_eq!(located.group_metrics.body.len(), 1);
        assert!(located.source.contains("if G0050 = 0 then goto LB390;"));
        assert!(matches!(once(true), Err(MainError::Unlift(sites, _)) if sites == [0xB385]));

        GROUPING.set(Some((true, cut_tape)));
        let unspanned = reconstruct_main_70_with_splice_and_progress(
            raw, path, false, None, None, pre_entry_unit_splice_enabled(), None,
        );
        GROUPING.set(None);
        let unspanned = unspanned.unwrap();
        assert!(unspanned.group_metrics.pre_entry.is_empty());
        assert!(!unspanned.source.contains("if G0050 = 0 then goto LB390;"));
    }

    #[test]
    fn unmatched_main_preserves_instructions_and_an_untyped_prefix() {
        let raw = crate::mz::wrap_forged_mz(b"\x00\xFF\x90\xCC", &[], 0, 2, 1, 0).unwrap();
        let source = reconstruct_main_70(&raw, Path::new("Test.EXE"), true).unwrap();
        assert!(source.contains("whole block kept"));
        assert!(source.contains("db 00h, 0FFh"), "{source}");
        assert!(source.contains("nop") && source.contains("int 3"), "{source}");
    }
}

fn declare_body_labels(source: &mut Vec<String>, group: &[MirrorLine]) {
    let names: HashMap<_, _> = group.iter().filter(|line| line.plabel).flat_map(|line| &line.defs)
        .map(|&target| (target, format!("L{target:04X}"))).collect();
    if !names.is_empty() {
        source.extend(crate::s1a::label_decl(&names));
    }
}

/// Reconstruct a TP 7.0 main block whose globals belong to the program.
pub fn reconstruct_main_70(raw: &[u8], path: &Path, comments: bool) -> Result<String, String> {
    reconstruct_main_70_with_symbols(raw, path, comments, None)
}

/// Render a standalone listing, with optional comments naming System offsets.
pub fn reconstruct_main_70_with_symbols(
    raw: &[u8], path: &Path, comments: bool, symbols: Option<&crate::toolchain::SystemSymbols>,
) -> Result<String, String> {
    reconstruct_main_70_with_splice_and_progress(raw, path, comments, symbols,
        None, pre_entry_unit_splice_enabled(), None).map(|emission| emission.source)
}

/// Report the main-source phases to the caller as they run.
pub fn reconstruct_main_70_with_progress(
    raw: &[u8], path: &Path, comments: bool, symbols: Option<&crate::toolchain::SystemSymbols>,
    progress: &mut dyn FnMut(&str),
) -> Result<String, String> {
    reconstruct_main_70_with_splice_and_progress(raw, path, comments, symbols,
        None, pre_entry_unit_splice_enabled(), Some(progress))
        .map(|emission| emission.source)
}

#[derive(Default)]
pub struct MainBundleSymbols {
    pub linked_prefix_end: Option<i64>,
    pub uses: Vec<String>,
    pub code_units: IndexMap<i64, (String, String)>,
    pub entries: IndexMap<i64, IndexMap<i64, String>>,
    /// Units that the compiler's own library provides. Their base publics
    /// exist only in documentation.
    pub library_units: HashSet<i64>,
    pub signatures: IndexMap<i64, IndexMap<i64, crate::model::SigMirror>>,
    pub procedure_interfaces: IndexMap<(i64, i64), (Vec<crate::model::ParamSlotMirror>, Option<&'static str>)>,
    pub record_layouts: IndexMap<i64, crate::model::RecordLayoutMirror>,
    pub pointer_layouts: IndexMap<i64, crate::data_layout::PointerLayout>,
    pub table_layouts: IndexMap<i64, crate::data_layout::TableLayout>,
    pub low_tables: std::collections::BTreeMap<i64, (i64, i64)>,
    pub data_symbols: IndexMap<i64, i64>,
    pub data_names: HashMap<i64, String>,
    pub numeric_accumulators: HashSet<i64>,
    pub globals: Option<MainBundleGlobals>,
    pub stock_procedures: Option<std::sync::Arc<crate::stock_calls::StockProcedures>>,
    /// The record types of the parameters of `stock_procedures`.
    pub stock_records: Option<std::sync::Arc<crate::stock_calls::StockRecords>>,
    /// Methods of object types; a caller passes them hidden parameters.
    pub methods: HashSet<(i64, i64)>,
    pub objects: IndexMap<i64, (crate::objects::ObjectPlan, IndexMap<i64, Vec<crate::model::ParamSlotMirror>>)>,
}

pub struct MainBundleGlobals {
    pub variables: crate::bundle_data::VariableSymbols,
    pub types: Vec<String>,
    pub fields: Vec<String>,
    pub standard_files: HashSet<i64>,
}

/// Project the bundle's visible declarations onto the simple call shapes.
/// Two pushed words can only spell one sign-extended LongInt here.
pub(crate) fn simple_call_arities(bundle: &MainBundleSymbols, system: Option<i64>) -> IndexMap<(i64, i64), i64> {
    let mut arities = IndexMap::new();
    for (&segment, entries) in &bundle.entries {
        let Some((unit, _)) = bundle.code_units.get(&segment) else { continue };
        for &offset in entries.keys() {
            let key = (segment, offset);
            if bundle.methods.contains(&key) {
                continue;
            }
            let Some((slots, _)) = bundle.procedure_interfaces.get(&key) else {
                // A named external without a recovered header is declared bare.
                if Some(segment) != system && !unit.starts_with('_') {
                    arities.insert(key, 0);
                }
                continue;
            };
            // Neither a static link nor a hidden destination is a visible
            // argument. A simple call would strand their setup in BASM.
            let words = match slots.as_slice() {
                [] => 0,
                [slot] if !slot.is_link && !slot.is_result && !slot.is_var => match slot.size {
                    2 => 1,
                    4 if slot.typename == "LongInt" => 2,
                    _ => continue,
                },
                _ => continue,
            };
            arities.insert(key, words);
        }
    }
    arities
}

pub(crate) fn bind_cross_call(
    context: &mut SpanCtx, key: (i64, i64), unit: &str, name: &str,
    slots: &[crate::model::ParamSlotMirror], result: Option<&str>,
) {
    if result == Some("string") && slots.first().is_some_and(|s| s.is_result)
        && !slots.iter().any(|s| s.is_link)
    {
        context.cross_strings.insert(key, (format!("{unit}.{name}"), slots.to_vec()));
        return;
    }
    if slots.iter().any(|slot| slot.is_link || slot.is_result) {
        return;
    }
    context.cross_slots.insert(key, slots.to_vec());
    context.cross_bytes.insert(key.0 << 16 | key.1, slots.iter().map(|slot| slot.size).sum());
    context.cross_names.insert(key, format!("{unit}.{name}"));
    if let Some(result) = result {
        context.cross_results.insert(key, result.into());
    }
}

struct PreEntryProcedure {
    header: String,
    result: Option<&'static str>,
    shell: Option<crate::pre_entry_text::PreEntryShell>,
    body: Vec<MirrorLine>,
}

/// A local branch can skip POP BP and land on the compiler's RET itself.
/// Keep its original byte positions until the final wrapper is known.
struct ReferencedReturn {
    start: i64,
    ret: i64,
    branches: Vec<(i64, i64)>,
}

impl ReferencedReturn {
    fn capture(
        pieces: &[Vec<MirrorLine>], start: i64, ret: i64, main: &[crate::s6::MInsn],
    ) -> Option<Self> {
        let (piece, earlier) = pieces.split_last()?;
        let last = piece.last()?;
        let targets_ret = |line: &MirrorLine| line.refs.contains(&ret) || line.jump_target == Some(ret);
        let interior = start + 1..=ret;
        if last.span != Some((ret, ret + 1)) || last.insn.as_ref()?.raw != [0xC3]
            || earlier.iter().flatten().any(|line| {
                line.refs.iter().chain(&line.jump_target).any(|offset| interior.contains(offset))
            })
            || main.iter().any(|insn| insn.branch_target.is_some_and(|target| interior.contains(&target)))
        {
            return None;
        }
        let branches = piece.iter().filter(|line| targets_ret(line))
            .map(|line| line.span).collect::<Option<Vec<_>>>()?;
        (!branches.is_empty()).then_some(Self { start, ret, branches })
    }

    fn finish(
        self, procedure: &mut PreEntryProcedure, splice: Option<i64>, data: &[u8], g_plus: bool, comments: bool,
    ) -> Result<(), MainError> {
        let Self { start, ret, branches } = self;
        let lines = &mut procedure.body;
        let mut pc = if splice.is_some() { start + 3 } else { start };
        let emitted: Vec<_> = lines.iter().filter_map(|line| {
            let at = pc;
            pc += line.nbytes;
            (line.jump_target == Some(ret) || line.refs.contains(&ret)).then_some((at, pc))
        }).collect();
        if let Some(base) = splice {
            // Only a plain near shell has a known three-byte head and
            // one-byte teardown here. Each edge must survive as raw bytes
            // at its original PC, not as a label on the preceding POP.
            let teardown = if g_plus { 0xC9 } else { 0x5D };
            if base != start || !procedure.header.is_empty() || procedure.result.is_some()
                || !procedure.shell.as_ref().is_some_and(|shell| !shell.checked && shell.locals.is_empty())
                || !data[start as usize..].starts_with(&[0x55, 0x89, 0xE5])
                || data[ret as usize - 1] != teardown
                || pc != ret - 1 || emitted != branches || lines.iter().any(|line| line.refs.contains(&ret))
            {
                return Err(MainError::Uncut(vec![base], "pre-entry splice moved a referenced RET".into()));
            }
        } else {
            // A plain assembler procedure contributes just C3. Preserve
            // the displacement without relying on an end-of-asm label.
            if pc != ret + 1 || emitted != branches || lines.iter().any(MirrorLine::is_pascal)
                || lines.last().is_none_or(|line| line.span != Some((ret, ret + 1)))
            {
                return Err(MainError::NeedsPrefixObject("pre-entry assembler cannot reproduce a referenced RET"));
            }
            lines.pop();
            lines.retain(|line| line.defs != [ret] || line.nbytes != 0);
            for line in lines.iter_mut().filter(|line| line.refs.contains(&ret)) {
                let [bytes]: [MirrorLine; 1] = crate::s4::instruction_as_data(line, Some(comments))
                    .try_into().map_err(|_| MainError::NeedsPrefixObject("cannot preserve branch to pre-entry RET"))?;
                *line = bytes;
            }
        }
        Ok(())
    }
}

/// Statement-part costs after all inter-group references have been resolved.
#[derive(Clone, Debug, Default)]
pub struct MainGroupMetrics {
    pub pre_entry: Vec<f64>,
    pub body: Vec<f64>,
}

/// Meter TP 7 statement groups without supplying variable names or linked units.
/// Like `_asm_groups(data)`, this leaves stores without a declaration in BASM.
pub fn asm_group_metrics(raw: &[u8]) -> Result<MainGroupMetrics, String> {
    reconstruct_main_using_prefix_policy(
        raw, MainRequest::GroupMetrics, true, None, pre_entry_unit_splice_enabled(), None, false,
    ).map(|emission| emission.group_metrics)
}

#[derive(Clone, Copy)]
enum MainRequest<'a> {
    GroupMetrics,
    Source { path: &'a Path, bundle: Option<&'a MainBundleSymbols> },
}

pub(crate) struct MainEmission {
    pub source: String,
    pub prefix_object: Option<Vec<u8>>,
    pub votes: Vec<crate::s1b::VsinkVote>,
    pub pre_entry_scan: Option<crate::pre_entry_text::PreEntryScanSummary>,
    pub group_metrics: MainGroupMetrics,
}

#[cfg(all(test, not(feature = "python")))]
mod plain_otchlan_metrics {
    use super::*;

    #[test]
    fn legacy_main_emits_piece_call_markers() {
        let emission = reconstruct_main_70_with_splice_and_progress(
            include_bytes!("../../corpus/OTCHLAN.EXE"), Path::new("OTCHLAN.EXE"),
            true, None, None, false, None,
        ).unwrap();
        let (_, main) = emission.source.rsplit_once("\nbegin\n").unwrap();
        assert!(main.lines().any(|line| line.trim_start().starts_with("asm call TPD_CODE_PREFIX_")));
        assert!(emission.pre_entry_scan.is_none());
    }

    #[test]
    fn large_executable_chunk_procedures_fit_metric_otchlan() {
        let raw = include_bytes!("../../corpus/OTCHLAN.EXE");
        let emission = reconstruct_main_70_with_splice_and_progress(
            raw, Path::new("OTCHLAN.EXE"), true, None, None, pre_entry_unit_splice_enabled(), None,
        ).unwrap();
        assert!(emission.source.contains("procedure TPD_CODE_PREFIX_00(A0: string);"));
        let plain = asm_group_metrics(raw).unwrap();
        // The leading dead Write pays for its literal and the ASM run
        // after the entry label.
        assert!((plain.pre_entry[0] - 273.22).abs() < 1e-6);
        assert!(!plain.pre_entry.is_empty());
        for costs in [plain, emission.group_metrics] {
            for cost in costs.pre_entry.iter().chain(&costs.body) {
                assert!(*cost < 32700.0, "{cost}");
            }
        }
    }
}

/// Render the main source using the same resolved names as the unit writers.
pub fn reconstruct_main_70_with_bundle(
    raw: &[u8], path: &Path, comments: bool, symbols: Option<&crate::toolchain::SystemSymbols>,
    bundle: &MainBundleSymbols,
) -> Result<String, String> {
    reconstruct_main_70_with_splice_and_progress(raw, path, comments, symbols, Some(bundle),
        pre_entry_unit_splice_enabled(), None)
        .map(|emission| emission.source)
}

pub(crate) fn reconstruct_main_70_with_splice(
    raw: &[u8], path: &Path, comments: bool, symbols: Option<&crate::toolchain::SystemSymbols>,
    bundle: &MainBundleSymbols, splice_main: bool, allow_object: bool,
) -> Result<MainEmission, String> {
    reconstruct_main_using_prefix_policy(raw, MainRequest::Source { path, bundle: Some(bundle) },
        comments, symbols, splice_main, None, allow_object)
}

fn reconstruct_main_70_with_splice_and_progress(
    raw: &[u8], path: &Path, comments: bool, symbols: Option<&crate::toolchain::SystemSymbols>,
    bundle: Option<&MainBundleSymbols>, splice_main: bool, progress: Option<&mut dyn FnMut(&str)>,
) -> Result<MainEmission, String> {
    reconstruct_main_using_prefix_policy(raw, MainRequest::Source { path, bundle },
        comments, symbols, splice_main, progress, false)
}

/// Decode the main block and its procedures. `splice_main` off, and the
/// group metrics, keep the listing of the code before the entry.
fn reconstruct_main_using_prefix_policy(
    raw: &[u8], request: MainRequest<'_>, comments: bool, symbols: Option<&crate::toolchain::SystemSymbols>,
    splice_main: bool, mut progress: Option<&mut dyn FnMut(&str)>,
    allow_object: bool,
) -> Result<MainEmission, String> {
    let live = splice_main && matches!(request, MainRequest::Source { .. });
    let mut recovery = if live { BodyRecovery::Procedures } else { BodyRecovery::Full };
    let mut unlifted_sites = HashSet::new();
    let mut uncut_headers = HashSet::new();
    let mut prefix = PrefixStorage::Pascal;
    // No name in a 5.x source gives an OBJ the System segment.
    let allow_object = allow_object
        && crate::compiler_profile::CompilerProfile::detect(raw).version == crate::compiler_profile::CompilerVersion::Tp70;
    // Without a decoded procedure, the code before the entry stays whole.
    let has_prefix = crate::mz::parse_mz_bytes(raw).is_ok_and(|exe| exe.ip != 0);
    let listed = match (has_prefix, allow_object) {
        (false, _) => PrefixStorage::Pascal,
        (true, true) => PrefixStorage::Object,
        (true, false) => PrefixStorage::Listing,
    };
    loop {
        let callback = progress.as_mut().map(|callback| &mut **callback as &mut dyn FnMut(&str));
        match reconstruct_main_70_once(raw, request, comments, symbols, splice_main, callback,
            &unlifted_sites, &uncut_headers, prefix, recovery)
        {
            Ok(emission) => return Ok(emission),
            Err(MainError::Unlift(sites, message)) => {
                let count = unlifted_sites.len();
                unlifted_sites.extend(sites);
                if unlifted_sites.len() == count {
                    return Err(message);
                }
            }
            Err(MainError::Uncut(sites, message)) => {
                let count = uncut_headers.len();
                uncut_headers.extend(sites);
                if uncut_headers.len() == count {
                    return Err(message);
                }
            }
            Err(MainError::Other(_)) if recovery.decodes_procedures() => {
                recovery = BodyRecovery::Full;
                prefix = listed;
            }
            Err(MainError::Other(message)) => return Err(message),
            Err(MainError::NeedsPrefixObject(reason)) => {
                if prefix != PrefixStorage::Pascal {
                    return Err(reason.into());
                }
                prefix = if allow_object { PrefixStorage::Object } else { PrefixStorage::Listing };
            }
            Err(MainError::Body(reason)) => {
                recovery = match recovery {
                    BodyRecovery::Procedures => BodyRecovery::ProceduresAsmFrame,
                    BodyRecovery::ProceduresAsmFrame => {
                        prefix = listed;
                        BodyRecovery::Full
                    }
                    BodyRecovery::Full => BodyRecovery::ListedLiterals,
                    BodyRecovery::ListedLiterals => BodyRecovery::Assembly,
                    BodyRecovery::Assembly => return Err(reason.into()),
                };
            }
            Err(MainError::OversizedPrefix) => {
                prefix = if allow_object { PrefixStorage::Object } else { PrefixStorage::Listing };
            }
        }
    }
}

#[derive(Debug)]
enum MainError {
    Other(String),
    Unlift(Vec<i64>, String),
    Uncut(Vec<i64>, String),
    NeedsPrefixObject(&'static str),
    /// The body needs a more conservative recovery.
    Body(&'static str),
    OversizedPrefix,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrefixStorage {
    Pascal,
    Object,
    Listing,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BodyRecovery {
    /// Decode the procedures like those of a unit.
    Procedures,
    /// The same, with the frame of the main block in assembly.
    ProceduresAsmFrame,
    Full,
    /// Keep the literal records in the listing. A statement that stayed
    /// in assembly can then refer to one without vetoing the others.
    ListedLiterals,
    Assembly,
}

impl BodyRecovery {
    fn decodes_procedures(self) -> bool {
        matches!(self, Self::Procedures | Self::ProceduresAsmFrame)
    }
}

impl From<String> for MainError {
    fn from(message: String) -> Self {
        Self::Other(message)
    }
}

impl From<&str> for MainError {
    fn from(message: &str) -> Self {
        message.to_owned().into()
    }
}

fn reconstruct_main_70_once(
    raw: &[u8], request: MainRequest<'_>, comments: bool, symbols: Option<&crate::toolchain::SystemSymbols>,
    splice_main: bool, mut progress: Option<&mut dyn FnMut(&str)>,
    unlifted_sites: &HashSet<i64>, uncut_headers: &HashSet<i64>,
    prefix_storage: PrefixStorage, recovery: BodyRecovery,
) -> Result<MainEmission, MainError> {
    use crate::data_layout::{global_record, GlobalLayouts};
    use crate::pre_entry_text::{
        bind_body_string_calls, bind_pre_entry_calls_at, piece_entries, pre_entry_asm_items, scan_pre_entry_spans,
        splice_pre_entry_spans, split_pre_entry_pieces_with_bounds, PreEntryScanSummary, PreEntrySplice,
    };
    use crate::span_text::{recover_span_text, span_budget_items, AssemblyContext};

    let bundle = match request {
        MainRequest::Source { bundle, .. } => bundle,
        MainRequest::GroupMetrics => None,
    };
    let unbound = matches!(request, MainRequest::GroupMetrics);
    let require_link_symbols = bundle.is_some();
    let empty_bundle = MainBundleSymbols::default();
    let bundle = bundle.unwrap_or(&empty_bundle);
    let announcement = progress.as_mut().map(|callback| &mut **callback as &mut dyn FnMut(&str));
    let (exe, main) = crate::exe::analyse_main(raw, announcement)?;
    let split = split_main(&main.instructions, true);
    let matched = split.is_some();
    if !matched && recovery.decodes_procedures() {
        return Err(MainError::Body("main frame does not match"));
    }
    let object_prefix = prefix_storage == PrefixStorage::Object;
    let prefix_listing = prefix_storage == PrefixStorage::Listing;
    let mut split = split.unwrap_or_else(|| crate::exe::MainSplit {
        body: 0..main.instructions.len(),
        stack_check: true,
        g_plus: crate::exe::span_uses_gplus(&main.instructions),
    });
    let main_frame = if matched && recovery == BodyRecovery::Procedures {
        split.strip_frame(&main.instructions)
    } else {
        None
    };
    if let Some(callback) = progress.as_mut() {
        callback(&format!("  analyse: {} pre-entry bytes, {} body insns", main.pre_entry.len(), split.body.len()));
        callback("groups:");
    }
    let mut pre_layout = crate::exe::pre_entry_layout(&main.pre_entry, &main.pre_entry_relocs);
    if matched && !matches!(request, MainRequest::GroupMetrics) {
        let (direct, anchored) = crate::exe::string_references(&main.instructions[split.body.clone()]);
        let references = direct.union(&anchored).copied().collect();
        pre_layout.claim_trailing_literals(&main.pre_entry, &main.pre_entry_relocs, &references);
    }
    let pre_procedures = !pre_layout.spans.is_empty() && prefix_storage == PrefixStorage::Pascal
        && !recovery.decodes_procedures();
    if require_link_symbols && pre_procedures && !main.pre_entry_relocs.is_empty() {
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
            if matched && main.pre_entry.len() as f64 > crate::s4::STATEMENT_TARGET {
                return Err(MainError::OversizedPrefix);
            }
            let reason = "pre-entry code needs unresolved relocation symbols";
            return Err(if matched { MainError::NeedsPrefixObject(reason) } else { reason.into() });
        }
    }
    let system = main.system_segment;
    let system_bytes = exe.relocation_segment_ranges().into_iter()
        .find(|&(start, _)| Some(start) == system)
        .and_then(|(start, end)| exe.image.get(start as usize * 16..(end as usize * 16).min(exe.image.len())));
    let system_helpers = system_bytes.map(crate::helpers::runtime_shape_offsets).unwrap_or_default();
    let mut helpers: IndexMap<_, _> = system_helpers.into_iter().map(|(offset, shape)| {
        (offset, crate::model::HelperMirror {
            name: shape.name, pops: shape.pops, framed: shape.framed, note: shape.note,
        })
    }).collect();
    let mut helper_names = helpers.iter().map(|(&offset, helper)| (offset, helper.name.clone())).collect();
    let data_paragraph = exe.reloc_targets().into_iter().max().unwrap_or(exe.ss);
    let data_size = (exe.ss - data_paragraph) * 16;
    let body = &main.instructions[split.body.clone()];
    let body_end = main.instructions.get(split.body.end).map(|insn| insn.addr)
        .or_else(|| body.last().map(|insn| insn.end())).unwrap_or(exe.ip);
    if require_link_symbols && main.instructions[..split.body.start].iter().chain(body).any(|insn| {
        insn.far_call.is_some_and(|(target, _)| Some(target) != system && !bundle.code_units.contains_key(&target))
    }) {
        return Err("main block requires linked-unit names".into());
    }
    let own_spans = if recovery.decodes_procedures() {
        crate::main_procedures::program_spans(&main, body).0
    } else {
        Vec::new()
    };
    let mut verified_prefix = Vec::new();
    let verified_code = if pre_procedures || recovery.decodes_procedures() {
        if recovery.decodes_procedures() {
            for &(start, end) in &own_spans {
                let bytes = &main.pre_entry[start as usize..end as usize];
                verified_prefix.extend(exe.profile.decode(bytes, start, &main.pre_entry_relocs));
            }
        } else {
            verified_prefix.extend(pre_layout.verified_instructions().cloned());
        }
        verified_prefix.extend_from_slice(body);
        verified_prefix.as_slice()
    } else {
        body
    };
    let files = system_bytes.and_then(crate::runtime_operands::system_files);
    let mut items = if !unbound && bundle.globals.is_none() && data_size > 0 && !verified_code.is_empty() {
        let flags = crate::config::active().layout_flags();
        let own = crate::stock_catalog::program_data(&exe, data_paragraph);
        let measured = own.as_ref().map(|own| own.start)
            .or_else(|| crate::bundle_data::measured_data_base(&exe, data_paragraph));
        let scan = |size| {
            let mut items = crate::s5::var_core_at(verified_code, &[], size, &helper_names, &flags, measured)?;
            if let Some(own) = &own {
                crate::runtime_operands::clip_items(&mut items, own);
            }
            Some(items)
        };
        crate::runtime_operands::program_data_size(data_size, files).filter(|_| flags.runtime_evidence)
            .and_then(scan).filter(|items| !items.is_empty())
            .or_else(|| scan(data_size))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    // Variables without a direct reference still move the data of System.
    if items.is_empty() && !unbound && bundle.globals.is_none() && crate::config::active().layout_flags().runtime_evidence {
        items.extend(crate::bundle_data::unreferenced_variables(&exe, data_paragraph, files));
    }
    let system_files = files
        .filter(|&files| items.is_empty() || crate::runtime_operands::place_system_files(&mut items, files));
    // After System's files, which end the gap before them.
    if let Some(system) = system.filter(|_| {
        bundle.globals.is_none() && !items.is_empty() && crate::config::active().layout_flags().runtime_evidence
    }) {
        items = crate::file_cells::carve_main_files(items, body, system, &helper_names);
        if split.g_plus {
            items = crate::file_cells::carve_read_strings(items, body, &helper_names);
        }
    }
    // A signed load at ds:[di+2] after doubling the index addresses a
    // zero-based Integer array. Its initialized bytes precede System;
    // the same size must be accounted for by the initial variable gap.
    let integer_prefix = (|| {
        if !crate::config::active().layout_flags().runtime_evidence || bundle.globals.is_some() {
            return None;
        }
        let (kind, base, size) = items.first()?;
        if kind != "filler" || *base != 0x52 || *size > 64 || size % 2 != 0 { return None; }
        let range = crate::bundle_data::system_data_range(&exe, data_paragraph)?;
        if range.start != size + 2 { return None; }
        let start = (data_paragraph * 16 + 2) as usize;
        let bytes = exe.image.get(start..start + *size as usize)?;
        let (offset, shape) = crate::helpers::shifted_io_check(system_bytes?, *size)?;
        let mut names = helper_names.clone();
        names.insert(offset, shape.name.clone());
        if !(0..body.len()).any(|pos| matches!(
            crate::s1a::write_int_plaintable_call(body, pos as i64, &names),
            Some((_, ("global_word", _, 0, 2, 2), true, ..))
        )) { return None; }
        helper_names = names;
        helpers.insert(offset, crate::model::HelperMirror {
            name: shape.name, pops: shape.pops, framed: shape.framed, note: shape.note,
        });
        let values = bytes.chunks_exact(2).map(|pair| i16::from_le_bytes([pair[0], pair[1]]).to_string())
            .collect::<Vec<_>>().join(", ");
        Some((size / 2, values))
    })();
    if integer_prefix.is_some() { items.remove(0); }
    let stock_data: Vec<_> = bundle.code_units.iter().filter_map(|(&paragraph, (name, _))| {
        let (input, _) = system_files.filter(|_| !items.is_empty())?;
        let (start, end) = exe.relocation_segment_ranges().into_iter().find(|&(start, _)| start == paragraph)?;
        let code = exe.image.get(start as usize * 16..(end as usize * 16).min(exe.image.len()))?;
        crate::runtime_operands::StockData::locate(name, code, input)
    }).collect();
    for block in &stock_data {
        crate::runtime_operands::place_block(&mut items, &block.cells);
    }
    // Without a bundle data model the main source declares the variables
    // that it passes to stock procedures by their parameter types.
    let stock_records = bundle.stock_records.as_deref().filter(|_| {
        bundle.globals.is_none() && crate::config::active().layout_flags().runtime_evidence
    });
    if let (Some(procedures), Some(records), Some(first)) = (&bundle.stock_procedures, stock_records, items.first()) {
        let base = first.1;
        let library: HashSet<i64> = system_files.into_iter().flat_map(|(input, output)| [input..input + 256, output..output + 256])
            .chain(stock_data.iter().map(|block| block.cells.clone())).flatten().collect();
        crate::stock_calls::declare_reference_cells(&mut items, body, procedures, records, |offset, size| {
            offset >= base && !(offset..offset + size).any(|at| library.contains(&at))
        });
    }
    let mut own_caps = IndexMap::new();
    let (mut variables, arrays, std_files) = if let Some(globals) = &bundle.globals {
        (globals.variables.names.clone(), globals.variables.arrays.clone(), globals.standard_files.clone())
    } else {
        let mut symbols = crate::bundle_data::variable_symbols(&items, |_, _| String::new());
        if let Some(records) = stock_records {
            crate::bundle_data::name_stock_fields(&mut symbols, &items, records);
        }
        // The declared capacity of a short string, as for bundle globals.
        if crate::config::active().layout_flags().runtime_evidence {
            own_caps = symbols.string_caps;
        }
        (symbols.names, symbols.arrays, system_files.map_or_else(
            || standard_files(verified_code, &helper_names, &items), |(input, output)| [input, output].into(),
        ))
    };
    variables.extend(stock_data.iter().flat_map(|block| block.names()));
    let (direct, anchored) = crate::exe::string_references(body);
    let references = direct.union(&anchored).copied().collect();
    let prefix_end = main.pre_entry.len() as i64;
    let spans = if recovery.decodes_procedures() { &own_spans } else { &pre_layout.spans };
    let last_span_end = spans.iter().map(|&(_, end)| end).max().unwrap_or(0);
    let program_route = recovery.decodes_procedures();
    let mut pool_start = if program_route { last_span_end } else if prefix_storage != PrefixStorage::Pascal || pre_procedures && pre_layout.regions.iter().any(|region| {
        region.end > last_span_end
            && (region.start < last_span_end || !matches!(region.kind, crate::exe::PreEntryKind::Literal(_)))
    }) { prefix_end } else { last_span_end };
    // The unbound listing first keeps the records in their own piece, then
    // tries pooling them against the complete body's statement budget.
    let mut constants = std::collections::BTreeMap::new();
    let literals = if let Some(system) = system.filter(|_| program_route) {
        let mut references = crate::pool_constants::PoolReferences::default();
        references.collect(body, system);
        let pool = crate::pool_constants::Pool::tile(
            &main.pre_entry, pool_start, prefix_end, &main.pre_entry_relocs, &references,
        ).ok_or(MainError::Body("main literals are not tiled"))?;
        constants = pool.constants;
        pool.strings.into_iter().collect()
    } else if matched && !unbound && recovery == BodyRecovery::Full {
        crate::exe::tile_referenced_strings(
            &main.pre_entry, pool_start, prefix_end, &main.pre_entry_relocs, &references,
        ).unwrap_or_default()
    } else {
        Vec::new()
    };
    // An unclaimed run must pass the raw data/ownership checks before it
    // can leave the listing. Do not expose it to live literal recovery.
    let try_trailing_pool = matched && pre_procedures && !unbound && recovery == BodyRecovery::Full && pool_start < prefix_end && literals.is_empty();
    let mut inline_prefix = false;
    if !program_route && pool_start < prefix_end && literals.is_empty() {
        // Keep the entire prefix represented. With procedure pieces the
        // trailing data belongs to the last piece; otherwise emit it inline.
        inline_prefix = !pre_procedures;
        pool_start = prefix_end;
    }
    let hoisted = literals.iter().map(|(offset, _)| *offset).collect();
    let mut run_order: Vec<_> = literals.iter().map(|(offset, _)| *offset).chain(constants.keys().copied()).collect();
    run_order.sort_unstable();
    // The declared globals, for the typecasts and aliases of arguments.
    let data_bases = if let Some(globals) = &bundle.globals {
        crate::value_records::declared_bases(&globals.fields)
    } else if let Some((_, base, _)) = items.first() {
        let mut skip = system_files.map_or_else(HashSet::new, |(input, output)| HashSet::from([input, output]));
        skip.extend(stock_data.iter().flat_map(|block| block.cells.clone()));
        global_record(&items, *base, &skip, GlobalLayouts {
            pointers: &IndexMap::new(), tables: &IndexMap::new(), records: &IndexMap::new(),
            record_bases: &IndexMap::new(), overlays: &HashSet::new(),
        }, false).map(|record| crate::value_records::declared_bases(&record.fields)).unwrap_or_default()
    } else {
        IndexMap::new()
    };
    let mut context = SpanCtx {
        profile: exe.profile,
        helpers, variables, arrays, paragraph: exe.cs, system_seg: system, data_bases: data_bases.clone(),
        linked_prefix_end: bundle.linked_prefix_end,
        code_units: bundle.code_units.clone(),
        entries: bundle.entries.clone(), own_entries: bundle.entries.clone(),
        intr_target: bundle.intr_target(bundle.uses.iter()),
        sigs: bundle.signatures.clone(),
        data_syms: bundle.data_symbols.clone(),
        pointer_layouts: bundle.pointer_layouts.clone(), table_layouts: bundle.table_layouts.clone(),
        record_layouts: bundle.record_layouts.clone(),
        body_start: body.first().map_or(body_end, |insn| insn.addr), body_end,
        record_text: literals.into_iter().collect(), constants, run_order,
        run_ranges: vec![(pool_start, prefix_end)],
        standard_files: Some(std_files),
        rtl_safe: true, g_plus: split.g_plus, allow_for: true, allow_temps: true, frame_ws: vec![0],
        unlifted_sites: unlifted_sites.clone(),
        ..SpanCtx::default()
    };
    crate::low_data::bind_low_tables(&mut context, &bundle.low_tables);
    let (lower_bounds, typed_constants) = if program_route && integer_prefix.is_none() && !items.is_empty()
        && crate::config::active().layout_flags().runtime_evidence
    {
        let bounds = crate::main_arrays::bind(&mut context, body, &mut items, &helper_names);
        let constants = crate::main_constants::bind(&mut context, body, &exe, data_paragraph, &helper_names, &mut items);
        (bounds, constants)
    } else { (IndexMap::new(), None) };
    if let Some((count, _)) = integer_prefix {
        context.variables.insert(2, ("C0002".into(), "table".into()));
        context.table_layouts.insert(2, (count, 2, "integer".into(), None));
    }
    let pre_context = context.clone();
    if let Some(globals) = &bundle.globals {
        context.string_caps.clone_from(&globals.variables.string_caps);
    } else {
        context.string_caps = own_caps;
        if crate::config::active().layout_flags().runtime_evidence {
            crate::main_arrays::string_arrays(&mut items, body, &mut context);
        }
    }
    let procedures = if program_route {
        let mut own = prepare_pre_entry_context(pre_context.clone(), bundle);
        if crate::config::active().layout_flags().runtime_evidence {
            own.stock_procedures.clone_from(&bundle.stock_procedures);
            own.stock_records.clone_from(&bundle.stock_records);
        }
        own.far_arity = Some(simple_call_arities(bundle, system));
        own.far_names = symbols.map(|symbols| symbols.offsets.clone()).unwrap_or_default().into();
        own.accumulators = bundle.globals.as_ref()
            .map(|globals| std::sync::Arc::new((globals.variables.names.clone(), bundle.numeric_accumulators.clone())));
        let procedures = crate::main_procedures::recover(
            &exe, &main, body, split.g_plus, own, data_paragraph, comments,
        ).map_err(|(_, reason)| {
            MainError::Body(reason)
        })?;
        context = procedures.bind(context, exe.cs);
        if let Some((_, calls)) = &procedures.objects {
            calls.reserve(body, &mut context.unlifted_sites);
        }
        if crate::config::active().layout_flags().runtime_evidence {
            retype_string_arguments(&mut items, &mut context, body, &procedures.slots, bundle, system);
        }
        Some(procedures)
    } else {
        None
    };
    if crate::config::active().layout_flags().runtime_evidence {
        // The main body calls the units with the headers that their
        // sources declare, as the program's own procedures do.
        bind_unit_interfaces(&mut context, bundle);
        context.bundle_rows = true;
        context.stock_procedures.clone_from(&bundle.stock_procedures);
    }
    context.allow_near_long_else = true;
    context.main_body = true;
    if program_route {
        context.program_gaps = if let Some(globals) = &bundle.globals {
            globals.variables.gaps.iter().filter(|(offset, _)| {
                let name = format!("F{offset:04X}:");
                globals.fields.iter().any(|field| field.trim_start().starts_with(&name))
            }).map(|(&offset, &size)| (offset, size)).collect()
        } else {
            items.iter().filter(|(kind, _, _)| kind == "filler")
                .map(|(_, offset, size)| (*offset, *size)).collect()
        };
    }
    context.main_comments = comments;
    context.sub_sp = main_frame.unwrap_or(0);
    // A main block compiled with `{$I-}` checks no I/O result. Its
    // statements need no directive of their own.
    let unchecked_io = crate::config::active().layout_flags().runtime_evidence && {
        let target = |insn: &crate::s6::MInsn| insn.far_call
            .filter(|&(segment, _)| Some(segment) == system).map(|(_, offset)| offset);
        // The check tests InOutRes, wherever typed constants have moved it:
        // `cmp word ptr [InOutRes], 0; jne; retf`.
        let checks = |offset: i64| system_bytes.and_then(|code| code.get(offset as usize..offset as usize + 8))
            .is_some_and(|code| matches!(code, [0x83, 0x3E, _, _, 0x00, 0x75, 0x01, 0xCB]));
        !body.iter().filter_map(target).any(checks)
            && body.iter().filter_map(target).filter_map(|offset| helper_names.get(&offset)).any(|name| {
                name.starts_with("text_") || name.starts_with("file_") || name == "eof"
            })
    };
    context.io_bare = unchecked_io;
    // Like `_body_items`, only admit the helper rows (even bare calls such
    // as Randomize) when the caller supplied a variable model.
    let (mut engine, span) = if matched && !object_prefix && !unbound && recovery != BodyRecovery::Assembly {
        context.far_arity = Some(simple_call_arities(bundle, system));
        recover_span_text(body.to_vec(), context)
    } else {
        let engine = crate::s1b::Engine::new(body.to_vec(), context, false);
        let span = crate::span_text::structure_span(&engine.insns, &engine.found, engine.ctx.body_start, body_end);
        (engine, span)
    };
    let mut span = span.ok_or(MainError::Body("main body shape recovery declined"))?;
    let mut dead_frame = 0;
    if let Some(bytes) = main_frame {
        // An assembly line that uses a temporary does not allocate it.
        // TPC numbers them from bp, whatever the size of the frame.
        let live = 256 * engine.ctx.frame_ws[0];
        engine.ctx.sub_sp = live;
        let live = crate::span_text::chain_temps_land(&engine.ctx).then_some(live);
        if live != Some(bytes) {
            if bytes % 256 != 0 || live.is_none_or(|live| live > bytes) {
                return Err(MainError::Body("main block keeps its frame in assembly"));
            }
            dead_frame = bytes / 256;
        }
    }
    if engine.found.pool.is_empty() && engine.found.order != engine.ctx.run_order {
        return Err(MainError::Body("main block emits pre-entry literals in a different order"));
    }
    if dead_frame != 0 {
        let at = engine.found.pool.len();
        let lines = crate::pool_constants::frame_statement(dead_frame);
        span.prepend_statements(at, &lines);
        engine.found.pool.extend(lines);
    }
    let procedure_starts = spans.iter().map(|&(start, _)| start).collect();
    let code_units = bundle.code_units.clone().into_iter().collect();
    let mut entries: HashMap<i64, HashMap<i64, String>> = bundle.entries.iter().map(|(&paragraph, names)| {
        (paragraph, names.clone().into_iter().collect())
    }).collect();
    if let Some(procedures) = &procedures {
        entries.insert(exe.cs, procedures.names.clone().into_iter().collect());
    }
    let data_symbols = bundle.data_symbols.iter().map(|(&offset, &paragraph)| (offset, paragraph)).collect();
    // The raw listing keeps entry labels even for targets referenced only
    // by the main body. The source route binds those calls to procedures.
    let prefix_labels = if unbound {
        body.iter().filter_map(|insn| insn.branch_target).filter(|&target| target < prefix_end)
            .map(|target| (target, format!("@L{target:04X}"))).collect()
    } else {
        HashMap::new()
    };
    let assembly = AssemblyContext {
        code_units: &code_units, entries: &entries, system,
        far_names: symbols.map(|symbols| &symbols.offsets),
        labels: &prefix_labels, procedure_starts: &procedure_starts, paragraph: Some(exe.cs),
        data_symbols: &data_symbols, data_names: &bundle.data_names, comments,
        assembler: exe.profile.assembler,
    };
    let mut prefix_placement = None;
    let mut prefix_object = None;
    let mut tape = if object_prefix {
        let code = &exe.image[(exe.cs * 16) as usize..];
        let (lines, placement) = object_prefix_body(code, exe.ip, body, body_end, AssemblyContext { ..assembly });
        let mut sites: Vec<_> = main.pre_entry_relocs.iter().copied().collect();
        sites.sort_unstable();
        let relocations = sites.into_iter().map(|offset| {
            let at = offset as usize;
            let word = main.pre_entry.get(at..at + 2).ok_or("pre-entry relocation outside code")?;
            let target = i64::from(u16::from_le_bytes([word[0], word[1]]));
            let name = if target == exe.cs {
                None
            } else if target == data_paragraph {
                Some("Input".into())
            } else {
                let public = &code_units.get(&target).ok_or("pre-entry object has an unresolved segment")?.1;
                Some(if bundle.library_units.contains(&target) {
                    // Any interface name carries the segment. Prefer the called one.
                    let called = at.checked_sub(2).map(|at| {
                        i64::from(u16::from_le_bytes([main.pre_entry[at], main.pre_entry[at + 1]]))
                    });
                    bundle.entries.get(&target).and_then(|names| {
                        called.and_then(|offset| names.get(&offset)).or_else(|| {
                            // Unnamed entries are private to the library unit.
                            names.iter().find(|&(offset, name)| *name != format!("P{offset:04X}")).map(|(_, name)| name)
                        })
                    }).unwrap_or(public).clone()
                } else {
                    public.clone()
                })
            };
            Ok::<_, &str>((offset, name))
        }).collect::<Result<_, _>>()?;
        prefix_object = Some(crate::main_prefix::object(&main.pre_entry, relocations)?);
        prefix_placement = Some(placement);
        lines
    } else {
        span_budget_items(&engine.insns, span, AssemblyContext { ..assembly }).ok_or("main body emission declined")?
    };
    if inline_prefix || prefix_listing {
        let prefix = pre_entry_asm_items(&main.pre_entry, &pre_layout, &references, &hoisted, AssemblyContext { ..assembly });
        if inline_prefix && matched && crate::s4::group_metric(&prefix) > crate::s4::MAIN_BODY_TARGET {
            return Err(MainError::OversizedPrefix);
        }
        if prefix_listing {
            // The entry labels are local to the listing's own asm statement.
            let unresolved = |line: &MirrorLine| line.text.trim_start().starts_with("call near ptr P");
            tape = tape.into_iter().flat_map(|line| {
                if unresolved(&line) { crate::s4::instruction_as_data(&line, Some(comments)) } else { vec![line] }
            }).collect();
        }
        tape.splice(..0, prefix);
    }
    let mut object_calls = Vec::new();
    for (&paragraph, (plan, slots)) in &bundle.objects {
        if let Some(calls) = system.and_then(|system| plan.calls(body, paragraph, &exe, system, slots)) {
            if calls.lift(&mut tape).is_some() { object_calls.push(calls); }
        }
    }
    if let Some((_, calls)) = procedures.as_ref().and_then(|p| p.objects.as_ref()) {
        calls.lift(&mut tape).ok_or("object call boundary")?;
    }
    let mut votes = std::mem::take(&mut engine.ctx.vsink);
    if let Some(procedures) = &procedures {
        votes.extend_from_slice(&procedures.votes);
        if tape.iter().any(|line| line.text.contains("call near ptr P")) {
            return Err(MainError::Body("main calls inside a procedure"));
        }
    }
    if let Some(globals) = bundle.globals.as_ref().filter(|_| !object_prefix) {
        bind_accumulator_globals(&mut tape, &globals.variables.names, &bundle.numeric_accumulators);
    }
    // Keep literal preparation intact: the probe only changes the grouping
    // route, after the located spans have identified the main's literal pool.
    #[cfg(all(test, not(feature = "python")))]
    let grouping_probe = far_cut_routing::GROUPING.get();
    #[cfg(all(test, not(feature = "python")))]
    let pre_procedures = pre_procedures && !grouping_probe.is_some_and(|(suppress, _)| suppress);
    let mut pre_vrelax = false;
    let mut pre_entry_scan = None;
    let mut literal_notes = Vec::new();
    let mut formal_types: std::collections::BTreeMap<i64, String> = procedures.as_ref()
        .map(|procedures| procedures.aliases.clone()).unwrap_or_default();
    // Only the constants of a dead statement need a type name.
    let mut pool_types: Vec<String> = Vec::new();
    if let Some(procedures) = &procedures {
        pool_types.extend(crate::value_records::declarations(&procedures.records));
        for constant in procedures.constants.iter().chain(engine.ctx.constants.values()) {
            for line in constant.types() {
                if !pool_types.contains(&line) {
                    pool_types.push(line);
                }
            }
        }
    }
    let mut keepalive = Vec::new();
    let mut trailing_pool = Vec::new();
    let mut pre_groups = if pre_procedures {
        let mut pre_items = pre_entry_asm_items(&main.pre_entry, &pre_layout, &references, &hoisted, assembly);
        if try_trailing_pool {
            // Validate before trimming: even a final C3 can be string data.
            // The raw tail must be contiguous, label-free, distinct and
            // representable by one dead statement per record.
            let tail = last_span_end..prefix_end;
            let enters_tail = |insn: &crate::s6::MInsn| {
                insn.branch_target.is_some_and(|target| tail.contains(&target))
                    || insn.far_call.is_some_and(|(seg, target)| seg == exe.cs && tail.contains(&target))
            };
            let claimed = pre_layout.regions.iter().any(|region| {
                let crate::exe::PreEntryKind::Code(code) = &region.kind else { return false };
                let (direct, anchored) = crate::exe::string_references(code);
                direct.iter().chain(&anchored).any(|offset| tail.contains(offset)) || code.iter().any(enters_tail)
            });
            if claimed || body.iter().any(enters_tail) || references.iter().any(|offset| tail.contains(offset))
                || main.pre_entry_relocs.contains(&(last_span_end - 1))
            {
                return Err(MainError::NeedsPrefixObject("trailing pre-entry data has live references"));
            }
            let cut = pre_items.iter().rposition(|line| line.span.is_some_and(|(_, end)| end <= last_span_end))
                .map_or(0, |index| index + 1);
            trailing_pool = crate::pre_entry_text::unbound_trailing_pool(
                &main.pre_entry, last_span_end, &pre_items[cut..], &main.pre_entry_relocs, false,
            ).ok_or(MainError::NeedsPrefixObject("trailing pre-entry records cannot be pooled exactly"))?;
            pre_items.truncate(cut);
            pool_start = last_span_end;
        }
        if let Some(globals) = &bundle.globals {
            bind_accumulator_globals(&mut pre_items, &globals.variables.names, &bundle.numeric_accumulators);
        }
        let procedure_bytes = &main.pre_entry[..pool_start as usize];
        let targets = pre_items.iter().flat_map(|line| line.refs.iter().copied()).collect();
        let mut headers = crate::pre_entry_text::parameter_headers(
            procedure_bytes, &pre_layout, &targets, &main.pre_entry_relocs, body,
            &engine.ctx.variables, &helper_names, if split.g_plus { 0xC9 } else { 0x5D },
        );
        headers.retain(|_, header| !uncut_headers.contains(&header.start));
        let parameter_ends = headers.keys().copied().collect();
        let (bounds, mut pieces) = split_pre_entry_pieces_with_bounds(
            procedure_bytes, &pre_layout, pre_items, &parameter_ends,
        )?;
        if !headers.is_empty() && pieces.len() != bounds.len() {
            return Err(MainError::Uncut(headers.values().map(|header| header.start).collect(),
                "pre-entry parameter wrappers do not match the procedure boundaries".into()));
        }
        // Check the raw tape against the actual trims, independently of
        // the returns that the eventual procedure declarations will emit.
        let returns = bounds.iter().map(|&(_, end)| {
            crate::exe::pre_entry_return_width(procedure_bytes, end, &targets, &parameter_ends)
        }).sum::<i64>();
        let required = pieces.len() as i64 + 2 * headers.len() as i64;
        let referenced_return = if !unbound && matched && required == returns + 1
            && pieces.len() == bounds.len() && targets.contains(&(pool_start - 1))
        {
            bounds.last().and_then(|&(start, end)| {
                if end != pool_start || !pre_layout.spans.contains(&(start, end))
                    || main.pre_entry_relocs.iter().any(|offset| (start - 1..end).contains(offset))
                {
                    return None;
                }
                ReferencedReturn::capture(&pieces, start, end - 1, body)
            })
        } else {
            None
        };
        let regenerated = pieces.iter().flatten().map(|line| line.nbytes).sum::<i64>() + returns;
        let missing_return = !unbound && required != returns && referenced_return.is_none();
        if regenerated != pool_start || missing_return {
            if matched && pool_start as f64 > crate::s4::STATEMENT_TARGET {
                return Err(MainError::OversizedPrefix);
            }
            if regenerated != pool_start {
                return Err(format!("pre-entry procedures account for {regenerated:04X}h of {pool_start:04X}h bytes").into());
            }
            let reason = "pre-entry procedure has no regenerable return";
            return Err(if matched { MainError::NeedsPrefixObject(reason) } else { reason.into() });
        }
        let (mut entries, mut starts) = piece_entries(&pieces);
        let mut mixed = if matched && !unbound && pieces.len() == bounds.len() {
            crate::pre_entry_text::prepare_mixed_frames(
                procedure_bytes, &pre_layout, &main.pre_entry_relocs, &engine,
                &bounds, &mut pieces, uncut_headers, comments,
            )
        } else {
            HashMap::new()
        };
        let cut_starts = headers.values().map(|header| header.start).collect();
        let mut splice = PreEntrySplice::default();
        let mut string_entries = HashSet::new();
        if splice_main {
            let pre_context = prepare_pre_entry_context(pre_context, bundle);
            let mut scan = scan_pre_entry_spans(
                procedure_bytes, &pre_layout, &main.pre_entry_relocs, body, pre_context,
                &references, comments,
            );
            scan.candidates.retain(|candidate| !uncut_headers.contains(&candidate.start));
            pre_entry_scan = Some(PreEntryScanSummary {
                entries: scan.entries.len(),
                candidates: scan.candidates.iter().map(|candidate| candidate.start).collect(),
                rejected: std::mem::take(&mut scan.rejected),
            });
            if let Some(globals) = &bundle.globals {
                for candidate in &mut scan.candidates {
                    bind_accumulator_globals(&mut candidate.lines, &globals.variables.names, &bundle.numeric_accumulators);
                }
            }
            splice = splice_pre_entry_spans(
                procedure_bytes, &mut pieces, &mut entries, &scan.candidates, &cut_starts, &mut starts,
            );
            literal_notes = std::mem::take(&mut splice.literal_notes);
            starts.extend(splice.bases.iter().map(|(&index, &start)| (index, start)));
            pre_vrelax = scan.candidates.iter().any(|candidate| {
                splice.applied.contains(&candidate.start) && candidate.needs_vrelax
            });
            string_entries.extend(scan.candidates.iter().filter_map(|candidate| {
                (splice.applied.contains(&candidate.start)
                    && crate::pre_entry_text::single_string_input(&candidate.slots)
                    && candidate.shell.as_ref().is_none_or(|shell| shell.result.is_none()))
                    .then_some(candidate.start)
            }));
            for candidate in scan.candidates.into_iter().filter(|candidate| splice.applied.contains(&candidate.start)) {
                let index = entries[&candidate.start];
                if !candidate.prepare_raw_frame(&mut pieces[index], index, procedure_bytes, verified_code, split.g_plus) {
                    return Err(MainError::Uncut(vec![candidate.start], "pre-entry raw frame cannot be regenerated".into()));
                }
                votes.extend(candidate.votes);
            }
        }
        let headered: HashMap<_, _> = bounds.iter().filter_map(|&(low, end)| {
            let header = headers.get(&end)?;
            if splice.applied.contains(&header.start) {
                return None;
            }
            entries.get(&header.start).or_else(|| entries.get(&low)).map(|&index| (index, (low, end, header)))
        }).collect();
        if headered.len() + headers.values().filter(|header| splice.applied.contains(&header.start)).count() != headers.len() {
            return Err(MainError::Uncut(headers.values().map(|header| header.start).collect(),
                "pre-entry procedure boundary missing".into()));
        }
        for (&index, &(low, _, header)) in &headered {
            let piece = &mut pieces[index];
            if header.single_string {
                string_entries.insert(header.start);
            }
            if header.pool.is_empty() {
                continue;
            }
            if !crate::pre_entry_text::run_records_tile(procedure_bytes, low, header.start, &header.records) {
                return Err(MainError::Uncut(vec![header.start], "pre-entry parameter literals do not tile their piece".into()));
            }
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
                return Err(MainError::Uncut(vec![header.start], "pre-entry parameter literals do not fill their pool".into()));
            }
            // The compiler places the constant pool before the procedure's
            // symbol. Calls enter on the regenerated frame.
            starts.insert(index, header.start);
            entries.retain(|_, owner| *owner != index);
            entries.insert(header.start, index);
        }
        // A successful split of an earlier shell can shift the owner index.
        // Resolve it from the entry, and move only this procedure's base
        // past the records that TPC will pool before its frame.
        for (&start, frame) in &mut mixed {
            if splice.applied.contains(&start) {
                continue;
            }
            let index = entries[&start];
            frame.finish(&mut pieces[index]);
            if starts.insert(index, start) != Some(start) {
                entries.retain(|&addr, owner| *owner != index || addr == start);
            }
        }
        let bare_spliced = splice.applied.iter().copied().filter(|start| {
            !splice.headers.contains_key(start) && splice.frames.get(start).is_none_or(|frame| frame.result.is_none())
        }).collect();
        bind_body_string_calls(body, &mut tape, &engine.ctx.variables, &string_entries, &entries, &starts);
        let body_headers = headered.keys().copied().chain(
            splice.bases.iter().filter_map(|(&index, start)| {
                (splice.headers.contains_key(start)
                    || splice.frames.get(start).is_some_and(|frame| frame.result.is_some()))
                    .then_some(index)
            }),
        ).collect();
        crate::pre_entry_text::bind_body_piece_calls(body, &mut tape, &entries, &starts, &body_headers);
        let called = bind_pre_entry_calls_at(
            &mut pieces, &mut tape, comments, &entries, &starts, &bare_spliced,
        );
        let mut groups = Vec::with_capacity(pieces.len());
        for (index, mut piece) in pieces.into_iter().enumerate() {
            let mut header = String::new();
            let mut result = None;
            let mut shell = None;
            if let Some(start) = splice.bases.get(&index) {
                if let Some((declaration, kind)) = splice.headers.remove(start) {
                    header = declaration;
                    result = kind;
                }
                shell = splice.frames.remove(start);
                if let Some(frame) = &shell {
                    result = frame.result;
                }
            } else if let Some(&(_, end, parameters)) = headered.get(&index) {
                let start = parameters.start;
                let frame = [(start, start + 1), (start + 1, start + 3), (end - 4, end - 3)];
                let before = piece.len();
                piece.retain(|line| {
                    !line.refs.is_empty() || !line.defs.is_empty()
                        || !line.span.is_some_and(|span| frame.contains(&span))
                });
                if before - piece.len() != frame.len() {
                    return Err(MainError::Uncut(vec![start], "pre-entry parameter frame cannot be regenerated".into()));
                }
                // The Pascal procedure symbol points to the compiler's
                // frame. A BASM label in the body points past it.
                for line in &mut piece {
                    if line.insn.as_ref().is_some_and(|insn| {
                        insn.raw.first() == Some(&0xE8) && insn.branch_target == Some(start)
                    }) {
                        line.text = format!("    call TPD_CODE_PREFIX_{index:02X}");
                        line.refs.clear();
                    }
                }
                header.clone_from(&parameters.declaration);
                formal_types.extend(parameters.string_types.iter().map(|(&cap, name)| (cap, name.clone())));
                // In the raw listing the entry label precedes the dead
                // statements, so the following ASM run opens a new block.
                let at = if unbound {
                    piece.iter().take_while(|line| line.is_comment || line.defs == [start]).count()
                } else {
                    0
                };
                piece.splice(at..at, parameters.pool.iter().cloned());
            }
            if !called.contains(&index) && header.is_empty() && result.is_none() {
                if let (Some(low), Some(high)) = (
                    piece.iter().filter_map(|line| line.span.map(|span| span.0)).min(),
                    piece.iter().filter_map(|line| line.span.map(|span| span.1)).max(),
                ) {
                    let base = starts.get(&index).copied().unwrap_or(low);
                    let target = pre_layout.spans.iter().map(|&(start, _)| start)
                        .filter(|start| (base..high).contains(start)).min().unwrap_or(base);
                    keepalive.push(if target == base {
                        format!("  TPD_CODE_PREFIX_{index:02X};")
                    } else {
                        format!("  asm {} end;", crate::pre_entry_text::piece_call(index, target - base).trim())
                    });
                }
            }
            let retry_header = headered.get(&index).map(|(_, _, header)| header.start)
                .or_else(|| splice.bases.get(&index).copied())
                .or_else(|| starts.get(&index).copied().filter(|start| mixed.contains_key(start)));
            let retry_piece = |message: String| match retry_header {
                Some(start) => MainError::Uncut(vec![start], message),
                None => MainError::Other(message),
            };
            let mut piece = apply_begin_end_policy(piece);
            if retry_header.is_none() && crate::s4::group_metric(&piece) > crate::s4::STATEMENT_TARGET {
                piece = crate::pre_entry_text::pack_pre_entry_bytes(procedure_bytes, &piece);
            }
            let split_group = crate::s4::split_statement_source(piece.clone(), comments);
            let body = match split_group {
                Ok(mut group) if group.len() == 1 => group.pop().unwrap(),
                verdict => {
                    if retry_header.is_some() {
                        let message = verdict.err().map_or_else(
                            || "pre-entry procedure exceeds the assembler statement budget".into(),
                            |reason| format!("pre-entry statement split declined: {reason:?}"),
                        );
                        return Err(retry_piece(message));
                    }
                    if matched {
                        return Err(MainError::OversizedPrefix);
                    }
                    // A source-only caller can still obtain the entire
                    // contiguous listing without a spurious mid-span RET.
                    piece
                }
            };
            groups.push(PreEntryProcedure { header, result, shell, body });
        }
        if let Some(ret) = referenced_return {
            let last = groups.len() - 1;
            ret.finish(&mut groups[last], splice.bases.get(&last).copied(), procedure_bytes, split.g_plus, comments)?;
        }
        groups
    } else {
        Vec::new()
    };
    #[cfg(all(test, not(feature = "python")))]
    let tape = match grouping_probe {
        Some((_, edit)) => edit(unlifted_sites, tape),
        None => tape,
    };
    let pooled_tail = !trailing_pool.is_empty();
    let pool_count = engine.found.pool.len() + trailing_pool.len();
    let pool_note = (comments && pool_count != 0).then(|| {
        let purpose = if engine.ctx.constants.is_empty() && dead_frame == 0 {
            "pool the main block's string records ahead of its entry"
        } else {
            "keep the constants and the frame of the main block"
        };
        format!("  {{ {pool_count} dead statements: they only make TPC {purpose} and generate no code }}")
    });
    let groups = if prefix_listing {
        vec![tape]
    } else {
        let tape = apply_begin_end_policy(tape);
        let pool = pre_groups.last().filter(|_| unbound).and_then(|piece| {
            crate::pre_entry_text::unbound_trailing_pool(
                &main.pre_entry, last_span_end, &piece.body, &main.pre_entry_relocs, comments,
            )
        });
        // A combined part uses the ordinary statement budget. If it needs
        // multiple parts, split the fresh body under the larger body cap.
        // Located procedures already took the piece path, so a failed
        // combined probe must never dissolve one of their body's gotos.
        let split = if pooled_tail {
            trailing_pool.extend(tape);
            crate::s4::split_main_source(trailing_pool, comments)
        } else if let Some(pool) = pool {
            crate::s4::split_main_with_pool(tape, pool, comments).map(|(pooled, groups)| {
                if pooled {
                    pre_groups.pop();
                }
                groups
            })
        } else if pre_procedures || object_prefix {
            crate::s4::split_main_source(tape, comments)
        } else {
            match crate::s4::split_statement_source(tape.clone(), comments) {
                Ok(groups) if groups.len() > 1 => crate::s4::split_main_source(tape, comments),
                result => result,
            }
        };
        split.map_err(|reason| {
            let message = format!("main statement split declined: {reason:?}");
            match reason {
                crate::s4::SplitOutcome::FarBlocked(sites) => MainError::Unlift(sites, message),
                _ if pooled_tail => MainError::NeedsPrefixObject("trailing pre-entry pool exceeds the main budget"),
                _ => MainError::Other(message),
            }
        })?
    };
    if pooled_tail && groups.len() != 1 {
        // A split would attach the pool to a helper instead of main. A
        // data-only wrapper is not a fallback: it would add another RET.
        return Err(MainError::NeedsPrefixObject("trailing pre-entry pool needs an unsplit main body"));
    }
    if object_prefix && groups.len() != 1 {
        return Err("pre-entry object needs an unsplit raw main body".into());
    }
    let group_metrics = MainGroupMetrics {
        pre_entry: pre_groups.iter().map(|group| crate::s4::group_metric(&group.body)).collect(),
        body: groups.iter().map(|group| crate::s4::group_metric(group)).collect(),
    };
    let MainRequest::Source { path, .. } = request else {
        return Ok(MainEmission { source: String::new(), prefix_object, votes, pre_entry_scan, group_metrics });
    };
    // The main listing already omitted hoisted records before the unit splice.
    // Restore the other leading notes only after all split indices and costs are final.
    if !literal_notes.is_empty() {
        let hoisted = crate::pre_entry_text::chunk_hoisted_literals(&pre_layout, &engine);
        for (index, notes) in literal_notes {
            pre_groups[index].body.splice(..0, notes.into_iter().filter(|line| {
                line.literal_note_at.is_some_and(|offset| !hoisted.contains(&offset))
            }));
        }
    }
    if let Some(callback) = progress.as_mut() {
        let statements = groups.iter().flatten().filter(|line| line.stmt).count()
            + pre_groups.iter().flat_map(|group| &group.body).filter(|line| line.stmt).count();
        callback(&format!("  groups: {statements} statements"));
        callback(&format!("var: {} named data items", engine.ctx.variables.len()));
    }
    let excluded = engine.found.ors.values()
        .flat_map(|(_, _, header)| header.iter().cloned()).collect();
    let mut groups: Vec<_> = groups.into_iter().filter(|group| !group.is_empty())
        .map(|group| {
            let mut lines = render_body_group(&group, "  ");
            crate::span_text::fold_linked_lines_in_place(&mut lines, &excluded);
            lines.retain(|line| line != MAIN_BRANCH_BOUNDARY);
            (group, lines)
        }).collect();
    let mut source = Vec::new();
    if comments {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        source.push(format!("{{ tpdecomp: reconstructed from {name} (Turbo Pascal {}) }}", exe.profile.version.name()));
        if let Some(symbols) = symbols.filter(|symbols| {
            !symbols.offsets.is_empty() && !symbols.filename.is_empty() && !symbols.sha256.is_empty()
        }) {
            let filename = Path::new(&symbols.filename).file_name().unwrap_or_default().to_string_lossy();
            source.push(format!("{{ System routine names from {filename} sha256:{} }}", symbols.sha256));
        }
        source.push(if matched {
            "{ dropped synthetic code: System init call, main frame (push/pop bp), stack check, Halt epilogue }"
        } else {
            "{ WARNING: compiler glue pattern not recognised; whole block kept }"
        }.into());
        if prefix_end > 0 {
            source.push(if object_prefix {
                "{ pre-entry code-segment bytes are linked from TPDPFX.OBJ before entry }"
            } else if prefix_listing {
                "{ oversized pre-entry listed inline; use project output to rebuild its placement }"
            } else if pre_groups.is_empty() && !procedures.as_ref().is_some_and(|procedures| !procedures.lines.is_empty()) {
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
    if pre_vrelax || procedures.as_ref().is_some_and(|procedures| procedures.var_relaxed) || !engine.ctx.vrelax.is_empty() {
        source.push("{$V-}".into());
    }
    if !bundle.uses.is_empty() {
        source.push(format!("uses {};", bundle.uses.join(", ")));
    }
    source.extend(typed_constants.into_iter().flatten());
    if items.first().is_some_and(|(_, offset, _)| *offset == 0x52)
        && !groups.iter().any(|(_, lines)| visible_io(lines.iter().map(String::as_str)))
        && !procedures.as_ref().is_some_and(|procedures| visible_io(procedures.lines.iter().map(String::as_str)))
        && !visible_io(pre_groups.iter().flat_map(|group| &group.body)
            .filter(|line| line.stmt).map(|line| line.text.as_str()))
    {
        items.insert(0, ("pad".into(), 0x50, 2));
    }
    let types = bundle.globals.as_ref().map_or(&[][..], |globals| globals.types.as_slice());
    let used = procedures.iter().flat_map(|p| p.lines.iter())
        .chain(groups.iter().flat_map(|(_, lines)| lines.iter()));
    if used.clone().any(|line| line.contains("THeapBytes(")) {
        pool_types.push("  THeapBytes = array[1..32767] of Byte;".into());
    }
    if used.clone().any(|line| line.contains("_PHeapWord")) {
        pool_types.push("  PHeapWord = ^Word;".into());
    }
    if used.clone().any(|line| line.contains("_TBits8")) {
        pool_types.push("  TBits8 = set of 0..7;".into());
    }
    if used.clone().any(|line| line.contains("_PNode")) {
        pool_types.push("  PNode = ^TNode;".into());
        pool_types.push("  TNode = record V: Word; Nx: PNode end;".into());
    }
    pool_types.extend(crate::open_arrays::actual_declarations(procedures.iter().flat_map(|procedures| procedures.lines.iter())
        .chain(groups.iter().flat_map(|(_, lines)| lines.iter())).map(String::as_str)));
    if !types.is_empty() || !formal_types.is_empty() || !pool_types.is_empty() {
        source.push("type".into());
        source.extend_from_slice(types);
        source.extend(pool_types);
        source.extend(formal_types.into_iter().map(|(cap, name)| format!("  {name} = string[{cap}];")));
    }
    if let Some((count, values)) = integer_prefix {
        source.push("const".into());
        source.push(format!("  C0002: array[0..{}] of Integer = ({values});", count - 1));
    }
    let fields = if let Some(globals) = &bundle.globals {
        (!globals.fields.is_empty()).then(|| globals.fields.clone())
    } else if let Some((_, base, _)) = items.first() {
        let mut skip = system_files.map_or_else(HashSet::new, |(input, output)| HashSet::from([input, output]));
        skip.extend(stock_data.iter().flat_map(|block| block.cells.clone()));
        let library = items.iter().all(|(kind, offset, size)| {
            kind == "text" && skip.contains(offset) || (*offset..offset + size).all(|byte| skip.contains(&byte))
        });
        if library { None } else { Some(global_record(&items, *base, &skip, GlobalLayouts {
            pointers: &IndexMap::new(), tables: &IndexMap::new(), records: &IndexMap::new(),
            record_bases: &lower_bounds, overlays: &HashSet::new(),
        }, comments).ok_or("main data declarations declined")?.fields) }
    } else {
        None
    };
    let mut method_prefix = 0;
    if let Some(mut fields) = fields.filter(|fields| !fields.is_empty()) {
        if let Some((types, calls)) = procedures.as_ref().and_then(|p| p.objects.as_ref()) {
            method_prefix = calls.prefix_bytes;
            source.extend_from_slice(types);
            calls.declare(&mut fields).ok_or("object storage")?;
        }
        for calls in object_calls {
            method_prefix += calls.prefix_bytes;
            calls.declare(&mut fields).ok_or("unit object storage")?;
        }
        source.push("var".into());
        if comments {
            source.extend(GLOBAL_NOTES.map(str::to_owned));
        }
        let used = procedures.iter().flat_map(|procedures| procedures.lines.iter())
            .chain(groups.iter().flat_map(|(_, lines)| lines.iter())).map(String::as_str);
        fields.extend(crate::value_records::alias_declarations(used, &data_bases));
        source.extend(fields);
    } else if !engine.ctx.index_views.is_empty() {
        // A program with only imported storage still needs its aliases.
        source.push("var".into());
    }
    for (name, view) in &engine.ctx.index_views {
        source.push(format!("  {name}: {view};"));
    }
    if let Some(placement) = prefix_placement {
        source.push(placement.note());
        source.push(format!("{{$L {}}}", crate::main_prefix::OBJECT));
        source.push(format!("procedure {}; external;", crate::main_prefix::PUBLIC));
    }
    let mut checked = true;
    if let Some(procedures) = procedures {
        let main = groups.iter().flat_map(|(_, lines)| lines.iter().map(String::as_str));
        // The table of an object names its virtual methods in the data.
        let pointed: HashSet<_> = crate::system_recovery::data_pointers(&exe, data_paragraph).into_iter()
            .filter(|&(_, segment, _)| segment == exe.cs)
            .filter_map(|(_, _, offset)| procedures.names.get(&offset).cloned()).collect();
        keepalive.extend(crate::main_procedures::unreferenced(&procedures.lines, main)
            .into_iter().filter(|name| !exe.profile.assembler || !pointed.contains(name)).map(|name| {
                if exe.profile.assembler { format!("  asm call {name} end;") } else { format!("  if Ofs({name}) = 0 then;") }
            }));
        source.extend(procedures.lines);
        checked = procedures.checked;
    }
    for (index, procedure) in pre_groups.iter().enumerate() {
        let needs_check = procedure.shell.as_ref().is_some_and(|shell| shell.checked);
        if checked != needs_check {
            source.push(if needs_check { "{$S+}" } else { "{$S-}" }.into());
            checked = needs_check;
        }
        let header = &procedure.header;
        if let Some(result) = procedure.result {
            source.push(format!("function TPD_CODE_PREFIX_{index:02X}{header}: {result};"));
        } else {
            source.push(format!("procedure TPD_CODE_PREFIX_{index:02X}{header};"));
        }
        if let Some(shell) = &procedure.shell {
            crate::unit_text::emit_locals(&mut source, &shell.locals);
        }
        if procedure.shell.is_some() || procedure.body.iter().any(|line| line.stmt) {
            declare_body_labels(&mut source, &procedure.body);
            source.push("begin".into());
            source.extend(render_body_group(&procedure.body, "  "));
            source.push("end;".into());
        } else {
            source.push("assembler;".into());
            source.extend(render_body_group(&procedure.body, ""));
        }
    }
    if unchecked_io {
        source.push("{$I-}".into());
    }
    // Behind the body, an anchor without `asm` moves no other code.
    let last = if exe.profile.assembler { Vec::new() } else { std::mem::take(&mut keepalive) };
    if groups.len() > 1 {
        if checked {
            source.push("{$S-}".into());
        }
        let count = groups.len();
        for (index, (items, lines)) in groups.into_iter().enumerate() {
            source.push(format!("procedure _C{index};"));
            declare_body_labels(&mut source, &items);
            source.push("begin".into());
            if index == 0 {
                source.extend(pool_note.iter().cloned());
            }
            source.extend(lines);
            source.push("end;".into());
        }
        if split.stack_check {
            source.push("{$S+}".into());
        }
        source.push("begin".into());
        source.extend(keepalive);
        source.extend((0..count).map(|index| format!("  _C{index};")));
    } else {
        let (items, lines) = groups.pop().unwrap_or_default();
        declare_body_labels(&mut source, &items);
        let state = checked;
        if split.stack_check != state {
            source.push(if split.stack_check { "{$S+}" } else { "{$S-}" }.into());
        }
        source.push("begin".into());
        source.extend(keepalive);
        source.extend(pool_note);
        source.extend(lines);
    }
    source.extend(last);
    source.push("end.".into());
    let mut source = crate::reindent::plan(&(source.join("\n") + "\n"), 127).0;
    if method_prefix > 0 {
        source = crate::system_recovery::trim_data_block(&source, 0x52 + method_prefix)
            .ok_or("implicit method table prefix")?;
    }
    if program_route && bundle.globals.is_none() && crate::config::active().layout_flags().runtime_evidence
        && !source.contains("\nconst\n")
        && crate::system_recovery::data_pointers(&exe, data_paragraph).iter().all(|&(at, _, _)| (at as i64) < 2 + method_prefix)
    {
        // Any typed constants that remain follow the method tables.
        let start = 2 + method_prefix;
        let prefix = crate::bundle_data::system_data_range(&exe, data_paragraph).filter(|range| range.start > start)
            .and_then(|range| exe.image.get((data_paragraph * 16 + start) as usize..(data_paragraph * 16 + range.start) as usize));
        if let Some(constant) = prefix.and_then(|bytes| crate::runtime_operands::declare_constants(&source, start, bytes)) {
            source = constant;
        }
    }
    if program_route {
        source = crate::main_procedures::unwrap_single_statements(&source);
    }
    if crate::config::active().drop_padding && crate::reindent::code_ratio(&source).1 == 0 {
        let offsets = crate::data_layout::padding_filler_offsets(items, Default::default());
        source = crate::data_layout::drop_filler_lines(&source, &offsets);
    }
    if let Some(callback) = progress {
        callback(&format!("emit: {} lines", source.lines().count()));
    }
    Ok(MainEmission { source, prefix_object, votes, pre_entry_scan, group_metrics })
}

fn object_prefix_body(
    code: &[u8], ip: i64, body: &[crate::s6::MInsn], body_end: i64,
    assembly: crate::span_text::AssemblyContext<'_>,
) -> (Vec<MirrorLine>, crate::main_prefix::PrefixPlacement) {
    let mut tape = Vec::new();
    let mut anchor = body_end;
    let mut shadow = None;
    let link_word = || MirrorLine {
        text: format!("  asm dw offset {} end;", crate::main_prefix::PUBLIC),
        nbytes: 2, stmt: true, ..MirrorLine::default()
    };
    for run in body.chunk_by(|left, right| !left.reloc && !right.reloc) {
        if run[0].reloc {
            tape.extend(crate::span_text::assembler_items(run, crate::span_text::AssemblyContext { ..assembly }, false, true)
                .into_iter().map(|line| line.into_budget_line(run)));
            continue;
        }
        let mut start = run[0].addr;
        let end = run.last().unwrap().end();
        if shadow.is_none() && end - start >= 2 {
            anchor = start;
            shadow = Some(u16::from_le_bytes([code[start as usize], code[start as usize + 1]]));
            tape.push(link_word());
            start += 2;
        }
        tape.extend(crate::pre_entry_text::data_lines(code, start, end, "    ", start));
    }
    if shadow.is_none() {
        tape.push(link_word());
    }
    (tape, crate::main_prefix::PrefixPlacement { size: ip as usize, anchor: (anchor - ip) as usize, shadow })
}

pub(crate) fn pre_entry_unit_splice_enabled() -> bool {
    std::env::var_os("TPDECOMP_MAIN_PROCS_AS_UNITS").as_deref() != Some(std::ffi::OsStr::new("0"))
}

/// A 256-byte global that the main block only passes to string parameters
/// is a string, not a Text: the layout sees a lone pointer push like that
/// of a file operation.
fn retype_string_arguments(
    items: &mut [crate::data_layout::DataItem], context: &mut SpanCtx, body: &[crate::s6::MInsn],
    slots: &IndexMap<i64, Vec<crate::model::ParamSlotMirror>>, bundle: &MainBundleSymbols, system: Option<i64>,
) {
    let mut passed = HashSet::new();
    let mut arguments = HashSet::new();
    let mut loads = HashMap::<i64, usize>::new();
    for (at, insn) in body.iter().enumerate() {
        if let (&[0xBF, low, high], false) = (insn.raw.as_slice(), insn.reloc) {
            *loads.entry(i64::from(u16::from_le_bytes([low, high]))).or_default() += 1;
        }
        let near = insn.branch_target.filter(|_| insn.raw.first() == Some(&0xE8));
        let slots = near.and_then(|target| slots.get(&target)).or_else(|| {
            insn.far_call.and_then(|key| bundle.procedure_interfaces.get(&key)).map(|(slots, _)| slots)
        });
        // The strings at the end of the argument list, last one first.
        let mut end = at;
        for slot in slots.into_iter().flat_map(|slots| slots.iter().rev()).filter(|slot| !slot.is_result) {
            if slot.typename != "string" || slot.size != 4 || end < 3 {
                break;
            }
            let [load, segment, offset] = &body[end - 3..end] else { break };
            let (&[0xBF, low, high], [0x1E], [0x57], false) =
                (load.raw.as_slice(), segment.raw.as_slice(), offset.raw.as_slice(), load.reloc) else { break };
            end -= 3;
            arguments.insert(end);
            passed.insert(i64::from(u16::from_le_bytes([low, high])));
        }
    }
    let runtime = body.iter().any(|insn| insn.far_call.is_some_and(|(segment, _)| Some(segment) == system));
    for item in items.iter_mut().filter(|item| item.0 == "text" && item.2 == 256 && passed.contains(&item.1)) {
        // Every load of the address is such an argument, unless the main
        // block calls no runtime routine at all.
        let uses = loads.get(&item.1).copied().unwrap_or_default();
        let load = [0xBF, (item.1 & 0xFF) as u8, (item.1 >> 8) as u8];
        let arguments = (0..body.len()).filter(|&at| {
            body[at].raw == load && (arguments.contains(&at)
                || body.get(at + 3).is_some_and(|call| call.raw.first() == Some(&0xE8)))
        }).count();
        if uses != arguments && runtime {
            continue;
        }
        let Some(entry) = context.variables.get_mut(&item.1) else { continue };
        entry.1 = "string".into();
        item.0 = "string".into();
        context.string_caps.insert(item.1, 255);
    }
}

fn bind_unit_interfaces(context: &mut SpanCtx, bundle: &MainBundleSymbols) {
    for (&key, (slots, result)) in &bundle.procedure_interfaces {
        let Some((unit, _)) = bundle.code_units.get(&key.0) else { continue };
        let Some(name) = bundle.entries.get(&key.0).and_then(|names| names.get(&key.1)) else { continue };
        if !slots.is_empty() || context.g_plus && *result == Some("Boolean") {
            bind_cross_call(context, key, unit, name, slots, *result);
        }
    }
}

fn prepare_pre_entry_context(mut context: SpanCtx, bundle: &MainBundleSymbols) -> SpanCtx {
    if let Some(globals) = &bundle.globals {
        context.string_caps.clone_from(&globals.variables.string_caps);
    }
    let mut far_arity = IndexMap::new();
    for (&key, (slots, result)) in &bundle.procedure_interfaces {
        let (segment, offset) = key;
        let Some((unit, _)) = bundle.code_units.get(&segment) else { continue };
        let Some(name) = bundle.entries.get(&segment).and_then(|names| names.get(&offset)) else { continue };
        if slots.iter().any(|slot| slot.is_link || slot.is_result) {
            bind_cross_call(&mut context, key, unit, name, slots, *result);
            continue;
        }
        let bytes: i64 = slots.iter().map(|slot| slot.size).sum();
        if *result == Some("Word") && bytes == 2 {
            context.far_funcs.insert(key, name.clone());
        }
        if !slots.iter().any(|slot| slot.is_var || slot.size > 2) {
            far_arity.insert(key, bytes / 2);
        }
        bind_cross_call(&mut context, key, unit, name, slots, *result);
    }
    context.far_arity = Some(far_arity);
    context
}
