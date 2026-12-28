use super::{artifact, compile, main_split};
use crate::exe::{frame_of, pre_entry_layout, procedure_spans};
use crate::s6::{disassemble_rs, MInsn};
use crate::tpu_layout::{read_tpu, TpuVersion};

fn check_shortstring(version: &str) {
    let mut raw = vec![255; 1];
    raw.extend([b'A'; 119]);
    raw.extend(b"\xe0\x01'{}");
    raw.extend([b'B'; 131]);
    assert_eq!(raw[0] as usize, raw.len() - 1);
    let block = if version == "7.0" {
        let layout = pre_entry_layout(&raw, &Default::default());
        let ctx = crate::span_text::AssemblyContext {
            code_units: &Default::default(), entries: &Default::default(),
            system: None, far_names: None, labels: &Default::default(),
            procedure_starts: &Default::default(), paragraph: None,
            data_symbols: &Default::default(), data_names: &Default::default(), comments: true, assembler: true,
        };
        let data = crate::pre_entry_text::pre_entry_asm_items(
            &raw, &layout, &Default::default(), &Default::default(), ctx,
        );
        let lines: Vec<_> = data.into_iter().map(|line| line.text).collect();
        format!("  asm\n{}\n  end;", lines.join("\n"))
    } else {
        crate::main_text::render_data_inline(&raw, "  ").join("\n")
    };
    let source = format!("program StringDb;\nbegin\n{block}\nend.\n");
    assert!(source.lines().map(str::len).max().unwrap() <= 120);
    let output = compile(version, [("STRINGDB".into(), source)].into());
    let image = crate::mz::parse_mz_bytes(artifact(&output, "STRINGDB", "EXE")).unwrap();
    assert!(image.image.windows(raw.len()).any(|bytes| bytes == raw));
}

fn check_gap_declarations(version: &str) {
    use std::path::Path;
    use crate::bundle_data::{variable_symbols, BundleVariables};
    use crate::data_layout::{global_record, GlobalLayouts};
    use crate::main_text::{reconstruct_main_70_with_bundle, MainBundleGlobals, MainBundleSymbols};

    let items: Vec<_> = [(0x52, 1), (0x53, 2), (0x55, 4), (0x59, 6), (0x5F, 8), (0x67, 10)]
        .into_iter().map(|(address, size)| ("filler".into(), address, size)).collect();
    let (pointers, records, tables, record_bases, overlays) = Default::default();
    let layouts = || GlobalLayouts {
        pointers: &pointers, records: &records, tables: &tables,
        record_bases: &record_bases, overlays: &overlays,
    };
    let variables = BundleVariables { items, partition: None, system_files: None, unit_streams: Default::default() };
    let declarations = variables.declarations(&Default::default(), layouts(), true).unwrap();
    let main = declarations.main.unwrap();
    // The five multi-byte fillers start at odd offsets. The reference
    // emitter reserves each with a byte followed by an even-start array.
    let expected = [
        "F0052: ShortInt;",
        "F0053: ShortInt;", "F0054: array[0..0] of Byte;",
        "F0055: ShortInt;", "F0056: array[0..2] of Byte;",
        "F0059: ShortInt;", "F005A: array[0..4] of Byte;",
        "F005F: ShortInt;", "F0060: array[0..6] of Byte;",
        "F0067: ShortInt;", "F0068: array[0..8] of Byte;",
    ];
    assert_eq!(main.fields.len(), expected.len());
    let globals = MainBundleGlobals {
        variables: variable_symbols(&variables.items, |_, name| name.to_owned()),
        types: Vec::new(), fields: main.fields, standard_files: Default::default(),
    };
    let bundle = MainBundleSymbols { globals: Some(globals), ..Default::default() };
    let program = reconstruct_main_70_with_bundle(
        include_bytes!("../fixtures/tp70/EMPTY.EXE"), Path::new("GAPVARS.EXE"), true, None, &bundle,
    ).unwrap();
    for field in expected {
        assert!(program.contains(field), "missing {field}: {program}");
    }

    let record = global_record(&variables.items, 0x52, &Default::default(), layouts(), true).unwrap();
    let fields = record.fields.join("\n");
    let unit = format!(
        "unit GapTypes;\ninterface\ntype TGap = packed record\n{fields}\nend;\n\
         var G: TGap;\nimplementation\nend.\n",
    );
    let output = compile(version, [("GAPVARS".into(), program), ("GAPTYPES".into(), unit)].into());
    artifact(&output, "GAPVARS", "EXE");
    let unit = read_tpu(artifact(&output, "GAPTYPES", "TPU"), TpuVersion::Tp70).unwrap();
    let padded = (record.size + 1) & !1;
    assert_eq!(unit.layout.header["var_size"], padded);
    assert_eq!(padded, 32);
}

fn check_alignment(version: &str) {
    let mut sources = indexmap::IndexMap::new();
    for (unit, filler) in [("U1", "  F: ShortInt;\n"), ("U0", "")] {
        sources.insert(unit.into(), format!(
            "unit {unit};\ninterface\nvar\n  B: Byte;\n{filler}  S: string[3];\nimplementation\nend.\n",
        ));
    }
    for (suffix, filler) in [("1", "  F: ShortInt;\n"), ("0", "")] {
        for (variant, declaration, statement) in [("W", "W: Word;", "W := 2;"),
            ("S", "S: string[3];", "S := 'abc';")] {
            let name = format!("PAD{variant}{suffix}");
            sources.insert(name.clone(), format!(
                "program {name};\nvar\n  B: Byte;\n{filler}  {declaration}\nbegin\n  B := 1;\n  {statement}\nend.\n",
            ));
        }
        let name = format!("PADU{suffix}");
        sources.insert(name.clone(), format!(
            "program {name};\nuses U{suffix};\nbegin\n  B := 1;\n  S := 'abc';\nend.\n",
        ));
    }
    let names: Vec<String> = sources.keys().cloned().collect();
    let output = compile(version, sources);
    for name in names {
        artifact(&output, &name, if name.starts_with('U') { "TPU" } else { "EXE" });
    }
    for variant in ["W", "S", "U"] {
        assert!(output[&format!("PAD{variant}1.EXE")] == output[&format!("PAD{variant}0.EXE")],
            "TPC {version}: differing PAD{variant} executables");
    }
}

fn probe_source(name: &str) -> String {
    include_str!("../fixtures/live-tpc-fingerprints.txt").split("\n@@ ").skip(1)
        .find_map(|section| {
            let (key, source) = section.split_once('\n').unwrap();
            (key == name).then(|| format!("{}\n", source.trim_end_matches('\n')))
        }).unwrap()
}

fn verified_code(exe: &[u8]) -> (i64, Vec<MInsn>) {
    let (main, split) = main_split(exe, TpuVersion::Tp70);
    let prefix = pre_entry_layout(&main.pre_entry, &main.pre_entry_relocs);
    let code = prefix.verified_instructions().chain(&main.instructions[split.body]).cloned().collect();
    (main.system_segment.unwrap(), code)
}

fn system_calls(exe: &[u8]) -> Vec<i64> {
    let (system, code) = verified_code(exe);
    code.iter().filter_map(|insn| {
        let (segment, offset) = insn.far_call?;
        (segment == system).then_some(offset)
    }).collect()
}

fn check_shift_matrix(exe: &[u8], shl: i64, shr: i64) {
    let calls = system_calls(exe);
    assert_eq!(calls.len(), 88);
    for (pair, group) in calls.chunks_exact(4).enumerate() {
        assert_eq!(group, [if pair % 2 == 0 { shl } else { shr }, 0x691, 0x5DD, 0x291]);
    }
}

fn check_range_checks(exe: &[u8]) {
    let (system, code) = verified_code(exe);
    let mut tags = std::collections::HashMap::new();
    let mut overflows = 0;
    for pair in code.windows(2) {
        let [first, second] = pair else { unreachable!() };
        if second.mnemonic != "lcall" {
            continue;
        }
        if second.far_call == Some((system, 0x29f)) {
            if let Some(value) = first.text().strip_prefix("mov di, ") {
                let tag = i64::from_str_radix(value.trim_start_matches("0x"), 16).unwrap();
                *tags.entry(tag).or_insert(0) += 1;
            }
        }
        if second.far_call == Some((system, 0x2c7)) {
            assert!(first.text().starts_with("jno"));
            overflows += 1;
        }
    }
    assert_eq!(tags, [(0, 5), (8, 5), (7, 1)].into());
    assert_eq!(overflows, 2);
}

fn check_hibyte(exe: &[u8], fixed: bool) {
    let stores: Vec<_> = exe.windows(6)
        .filter(|bytes| bytes[..2] == [0xc7, 0x06] && bytes[4..] == [0x34, 0x12]).collect();
    assert_eq!(stores.len(), 1);
    let variable = u16::from_le_bytes([stores[0][2], stores[0][3]]);
    let [lo, hi] = (variable + 1).to_le_bytes();
    if fixed {
        let position = exe.windows(3).position(|bytes| bytes == [0xa0, lo, hi]).unwrap();
        assert_eq!(&exe[position + 3..position + 5], b"\x30\xe4");
    } else {
        assert!(exe.windows(3).any(|bytes| bytes == [0xa1, lo, hi]));
        assert!(!exe.windows(2).any(|bytes| bytes == [0x30, 0xe4]));
    }
}

fn check_decdd(exe: &[u8], fixed: bool) {
    let sites: Vec<_> = exe.windows(8)
        .filter(|bytes| bytes[..2] == [0xeb, 0x04] && bytes[6..] == [0x2e, 0xa1]).collect();
    assert_eq!(sites.len(), 1);
    assert_eq!(&sites[0][2..6], if fixed { b"\x99\x2c\x0a\x00" } else { b"\x99\x2c\x00\x00" });
}

fn check_fingerprint(version: &str) {
    let fixed = version == "7.01";
    let names = ["SHLMAT", "RNGCHK", "HIBYTE", "DECDD"];
    let sources = names.into_iter().chain(fixed.then_some("ASNSHF"))
        .map(|name| (name.into(), probe_source(name))).collect();
    let output = compile(version, sources);
    let shl = if fixed { 0x7cb } else { 0x7c1 };
    check_shift_matrix(artifact(&output, "SHLMAT", "EXE"), shl, 0x7a8);
    check_range_checks(artifact(&output, "RNGCHK", "EXE"));
    check_hibyte(artifact(&output, "HIBYTE", "EXE"), fixed);
    check_decdd(artifact(&output, "DECDD", "EXE"), fixed);
    if fixed {
        assert_eq!(system_calls(artifact(&output, "ASNSHF", "EXE")), [0x59f, 0x57c]);
    }
}

macro_rules! variants {
    ($($name:ident => $check:ident($version:literal)),+ $(,)?) => {
        $(
            #[test]
            #[ignore = "requires installed Turbo Pascal and a DOS emulator"]
            fn $name() {
                $check($version);
            }
        )+
    };
}

variants!(
    pascal_shortstring_data_literal_compiles_tp55 => check_shortstring("5.5"),
    pascal_shortstring_data_literal_compiles_tp70 => check_shortstring("7.0"),
    common_unreferenced_gap_scalar_types_compile_tp70 => check_gap_declarations("7.0"),
    common_unreferenced_gap_scalar_types_compile_tp701 => check_gap_declarations("7.01"),
    dropped_alignment_filler_is_byte_neutral_tp70 => check_alignment("7.0"),
    dropped_alignment_filler_is_byte_neutral_tp701 => check_alignment("7.01"),
    bundled_toolchain_helper_fingerprint_70 => check_fingerprint("7.0"),
    bundled_toolchain_helper_fingerprint_701 => check_fingerprint("7.01"),
);

#[test]
#[ignore = "requires installed Turbo Pascal 7.0 and a DOS emulator"]
fn frame_recovery_matches_declared_signatures() {
    let output = compile("7.0", [("FRAME".into(), probe_source("FRAME"))].into());
    let (code, _) = main_split(artifact(&output, "FRAME", "EXE"), TpuVersion::Tp70);
    let spans = procedure_spans(&code.pre_entry, 0x10000);
    type Frame = (&'static str, &'static [(i64, i64)], &'static [(i64, i64)], i64, i64);
    let expected: [Frame; 12] = [
        ("NOARG", &[], &[], 0, 0),
        ("PWORD1", &[(4, 2)], &[], 0, 2),
        ("PWORD2", &[(6, 2), (4, 2)], &[], 0, 4),
        ("PMIX1", &[(6, 1), (4, 2)], &[], 0, 4),
        ("PMIX2", &[(6, 2), (4, 1)], &[], 0, 4),
        ("PBYTE3", &[(8, 1), (6, 1), (4, 1)], &[], 0, 6),
        ("PSTR2", &[(8, 4), (4, 4)], &[(-256, 2), (-512, 2)], 512, 8),
        ("PVAR", &[(4, 4)], &[], 0, 4),
        ("LWORD2", &[], &[(-2, 2), (-4, 2)], 4, 0),
        ("LSTR1", &[], &[(-256, 2)], 256, 0),
        ("LBYTE3", &[], &[(-1, 1), (-2, 1), (-3, 1)], 4, 0),
        ("LMIX", &[(6, 1), (4, 2)], &[(-1, 1)], 2, 4),
    ];
    assert_eq!(spans.len(), expected.len());
    for ((start, end), (name, params, locals, size, returns)) in spans.into_iter().zip(expected) {
        let instructions = disassemble_rs(&code.pre_entry[start as usize..end as usize], start, &code.pre_entry_relocs);
        let frame = frame_of(&instructions);
        assert_eq!((frame.params.as_slice(), frame.locals.as_slice(), frame.size, frame.param_bytes),
            (params, locals, Some(size), returns), "{name}");
    }
}

#[test]
#[ignore = "requires installed Turbo Pascal 7.0 and a DOS emulator"]
fn heldout_solved_units_byte_perfect() {
    use std::path::Path;
    use std::time::Duration;
    use crate::tpu_checksum::interface_checksum;
    use crate::tpu_solve::reconstruct_solved;

    let sources = include_str!("../fixtures/live-tpc-heldout.txt").split("\n@").skip(1)
        .map(|section| {
            let (name, source) = section.split_once('\n').unwrap();
            (name.to_owned(), format!("{}\n", source.trim_end_matches('\n')))
        }).collect();
    let artifacts = compile("7.0", sources);
    let root = super::root();
    let work = root.join("build/tmp");
    for name in ["H1", "H2", "H3", "H4", "H5", "H6", "H7"] {
        let raw = artifact(&artifacts, name, "TPU");
        let filename = format!("{name}.TPU");
        let path = Path::new(&filename);
        let text = reconstruct_solved(root, &work, raw, path, &Default::default(), Duration::from_secs(90))
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        let rebuilt = super::rebuild_stock_tpu(raw, path, &text);
        if name == "H6" {
            let checksum = |bytes| {
                let unit = read_tpu(bytes, TpuVersion::Tp70).unwrap();
                interface_checksum(bytes, &unit, TpuVersion::Tp70).unwrap()
            };
            assert_eq!(checksum(&rebuilt), checksum(raw));
        } else {
            assert!(rebuilt == raw, "{name}: differs from original TPU");
        }
    }
}
