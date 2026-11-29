use std::collections::HashSet;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use indexmap::IndexMap;

use crate::artifact::{detect_default, detect_exe_build};
use crate::emu::{compile_all, compiler_units_at, verified_compiler_at, CompilerBuild};
use crate::exe::{decode_main, split_main, MainCode, MainSplit};
use crate::main_text::{reconstruct_main_55, reconstruct_main_70};
use crate::mz::parse_mz_bytes;
use crate::tpu_layout::{read_tpu, DataBlock, ParsedTpu, Reloc, TpuVersion};
use crate::tpu_source::reconstruct_tpu;

use super::fixture_bodies::{check_unit_bodies, UNIT1, UNIT2, UNIT3, UNIT4};

const PROGRAMS: &[&str] = &["EMPTY", "ASM1", "ASM2", "NOSC", "HELLO"];
const UNITS: &[&str] = &["UNIT1", "UNIT2", "UNIT3", "UNIT4", "UNIT5"];
type Artifacts = IndexMap<String, Vec<u8>>;

#[path = "live_compiler_probes.rs"]
mod native_compiler_probes;

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn samples(version: &str) -> IndexMap<String, String> {
    let sources: IndexMap<_, _> = include_str!("../fixtures/live-tpc-samples.txt")
        .split("\n@").skip(1).filter_map(|section| {
            let (key, source) = section.split_once('\n').unwrap();
            let (dialect, name) = key.split_once(' ').unwrap();
            (version == dialect).then(|| (name.to_owned(), format!("{}\n", source.trim_end_matches('\n'))))
        }).collect();
    assert!(sources.keys().map(String::as_str).eq(PROGRAMS.iter().chain(UNITS).copied()));
    sources
}

fn compile(version: &str, sources: IndexMap<String, String>) -> Artifacts {
    static COMPILER_LOCK: Mutex<()> = Mutex::new(());
    let _guard = COMPILER_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let compiler = verified_compiler_at(root(), version).unwrap();
    let units = compiler_units_at(&compiler);
    let work_root = root().join("build/tmp");
    std::fs::create_dir_all(&work_root).unwrap();
    compile_all(&CompilerBuild {
        compiler: &compiler, units: units.as_deref(), work_root: &work_root, sources: &sources,
        timeout: Some(45), objects: None, mtimes: &Default::default(),
    }, &Default::default()).unwrap()
}

fn artifact<'a>(out: &'a Artifacts, name: &str, extension: &str) -> &'a [u8] {
    out.get(&format!("{name}.{extension}")).unwrap_or_else(|| {
        let log = out.get(&format!("{name}.LOG")).map(Vec::as_slice).unwrap_or_default();
        panic!("{name}.{extension} was not compiled: {}", String::from_utf8_lossy(log));
    })
}

fn main_split(raw: &[u8], version: TpuVersion) -> (MainCode, MainSplit) {
    let code = decode_main(&parse_mz_bytes(raw).unwrap());
    let split = split_main(&code.instructions, version == TpuVersion::Tp70).unwrap();
    (code, split)
}

fn main_glue(raw: &[u8], name: &str, version: TpuVersion) {
    let (code, split) = main_split(raw, version);
    let prologue = &code.instructions[..split.body.start];
    let epilogue = &code.instructions[split.body.end..];
    assert!(prologue[0].far_call.is_some());
    assert_eq!([prologue[1].text(), prologue[2].text()], ["push bp", "mov bp, sp"]);
    assert!(epilogue.last().unwrap().far_call.is_some());
    assert_eq!(epilogue[epilogue.len() - 2].text(), "xor ax, ax");
    assert_eq!(epilogue[epilogue.len() - 3].text(), "pop bp");
    if version == TpuVersion::Tp70 {
        assert_eq!(prologue.len() == 5, name != "NOSC");
    } else {
        assert_eq!(prologue.len(), 3);
        assert_eq!(epilogue[0].text(), "mov sp, bp");
    }
}

fn body_bytes(raw: &[u8], version: TpuVersion) -> Vec<u8> {
    let (code, split) = main_split(raw, version);
    code.instructions[split.body].iter().flat_map(|insn| insn.raw.iter().copied()).collect()
}

fn render(raw: &[u8], file: &str, version: TpuVersion) -> String {
    let path = Path::new(file);
    if file.ends_with(".TPU") {
        reconstruct_tpu(root(), raw, path, &Default::default(), &Default::default()).unwrap()
    } else {
        let reconstruct = if version == TpuVersion::Tp70 { reconstruct_main_70 } else { reconstruct_main_55 };
        reconstruct(raw, path, true).unwrap()
    }
}

fn stable_text(text: &str) -> String {
    text.split('\n').map(|line| {
        if line.starts_with("{ build timestamp: ") { "{ build timestamp: ... }" } else { line }
    }).collect::<Vec<_>>().join("\n")
}

#[derive(Debug, PartialEq)]
struct UnitShape {
    name: String,
    procs: Vec<(String, i64, bool, i64, i64)>,
    entries: Vec<(Option<i64>, i64)>,
    blocks: Vec<(Vec<u8>, Vec<Reloc>)>,
    constants: Vec<u8>,
    const_names: Vec<(String, i64, bool)>,
    vars: Vec<(String, i64, bool)>,
    var_size: i64,
}

fn shape(raw: &[u8], version: TpuVersion) -> UnitShape {
    let ParsedTpu { code, code_symbols, data_symbols, constants, layout, .. } = read_tpu(raw, version).unwrap();
    let names = |blocks: Vec<DataBlock>| {
        blocks.into_iter().map(|block| (block.name.to_ascii_lowercase(), block.size, block.in_interface)).collect()
    };
    UnitShape {
        name: code.name.to_ascii_lowercase(),
        procs: code_symbols.procs.into_iter().map(|proc| {
            (proc.name.to_ascii_lowercase(), proc.entry, proc.in_interface, proc.num_args, proc.code_type)
        }).collect(),
        entries: code.entries.into_iter().map(|entry| (entry.block, entry.offset)).collect(),
        blocks: code.blocks.into_iter().map(|block| (block.code, block.relocs)).collect(),
        constants,
        const_names: names(data_symbols.const_blocks),
        vars: names(data_symbols.var_blocks),
        var_size: layout.header.get("var_size").copied().unwrap_or(0),
    }
}

macro_rules! compiled_cases {
    ($($test:ident => $body:block),+ $(,)?) => {
        $(
            #[test]
            #[ignore = "requires installed Turbo Pascal and a DOS emulator"]
            fn $test() $body
        )+
    };
}

macro_rules! program_cases {
    ($($name:literal => ($detect:ident, $glue:ident)),+ $(,)?) => {
        $(
            compiled_cases!(
                $detect => {
                    let raw = artifact(original(), $name, "EXE");
                    assert_eq!(detect_default(raw).unwrap().version.as_deref(), Some(COMPILER));
                },
                $glue => {
                    main_glue(artifact(original(), $name, "EXE"), $name, VERSION);
                },
            );
        )+
    };
}

macro_rules! unit_cases {
    ($($name:literal => $test:ident),+ $(,)?) => {
        $(
            compiled_cases!($test => {
                let raw = artifact(original(), $name, "TPU");
                assert_eq!(detect_default(raw).unwrap().version.as_deref(), Some(COMPILER));
            });
        )+
    };
}

macro_rules! version_cases {
    ($module:ident, $version:expr, $build:literal) => {
        mod $module {
            use super::*;
            const VERSION: TpuVersion = $version;
            const COMPILER: &str = $build;

            fn original() -> &'static Artifacts {
                static ORIGINAL: OnceLock<Artifacts> = OnceLock::new();
                ORIGINAL.get_or_init(|| compile(COMPILER, samples(COMPILER)))
            }

            program_cases!(
                "EMPTY" => (exe_version_detected_empty, compiler_glue_recognised_and_dropped_empty),
                "ASM1" => (exe_version_detected_asm1, compiler_glue_recognised_and_dropped_asm1),
                "ASM2" => (exe_version_detected_asm2, compiler_glue_recognised_and_dropped_asm2),
                "NOSC" => (exe_version_detected_nosc, compiler_glue_recognised_and_dropped_nosc),
                "HELLO" => (exe_version_detected_hello, compiler_glue_recognised_and_dropped_hello),
            );
            unit_cases!(
                "UNIT1" => tpu_version_detected_unit1, "UNIT2" => tpu_version_detected_unit2,
                "UNIT3" => tpu_version_detected_unit3, "UNIT4" => tpu_version_detected_unit4,
                "UNIT5" => tpu_version_detected_unit5,
            );

            fn visible_program(name: &str, expected: &[&str]) {
                let (code, split) = main_split(artifact(original(), name, "EXE"), VERSION);
                let body: Vec<_> = code.instructions[split.body].iter().map(|insn| insn.text()).collect();
                assert_eq!(body, expected);
            }

            compiled_cases!(
                program_source_to_binary_equivalence_empty => {
                    visible_program("EMPTY", &[]);
                },
                program_source_to_binary_equivalence_asm1 => {
                    visible_program("ASM1", &["mov ax, 1", "add ax, 2", "nop"]);
                },
                program_source_to_binary_equivalence_nosc => {
                    visible_program("NOSC", &["inc ax", "dec bx"]);
                },
                unit_source_to_binary_equivalence_unit1 => {
                    check_unit_bodies(artifact(original(), "UNIT1", "TPU"), VERSION, Some(UNIT1), None);
                },
                unit_source_to_binary_equivalence_unit2 => {
                    check_unit_bodies(artifact(original(), "UNIT2", "TPU"), VERSION, Some(UNIT2), None);
                },
                unit_source_to_binary_equivalence_unit3 => {
                    check_unit_bodies(artifact(original(), "UNIT3", "TPU"), VERSION, Some(UNIT3), None);
                },
                unit_source_to_binary_equivalence_unit4 => {
                    check_unit_bodies(artifact(original(), "UNIT4", "TPU"), VERSION, Some(UNIT4), Some(&["inc ax"]));
                },
                unit_constants => {
                    let unit = read_tpu(artifact(original(), "UNIT3", "TPU"), VERSION).unwrap();
                    assert_eq!(unit.constants, [1, 2, 3, 4]);
                },
                interface_vs_implementation_symbols => {
                    let unit = read_tpu(artifact(original(), "UNIT4", "TPU"), VERSION).unwrap();
                    for (interface, expected) in [(true, "outer"), (false, "inner")] {
                        let names: HashSet<_> = unit.code_symbols.procs.iter()
                            .filter(|proc| proc.in_interface == interface)
                            .map(|proc| proc.name.to_ascii_lowercase()).collect();
                        assert_eq!(names, HashSet::from([expected.into()]));
                    }
                },
                reconstruction_is_stable_across_recompiles => {
                    let rebuilt = compile(COMPILER, samples(COMPILER));
                    for (file, raw) in original() {
                        assert_eq!(
                            stable_text(&render(raw, file, VERSION)),
                            stable_text(&render(&rebuilt[file], file, VERSION)), "{file}",
                        );
                    }
                },
                programs_round_trip => {
                    let names = ["EMPTY", "ASM1", "ASM2", "NOSC"];
                    let sources: IndexMap<_, _> = names.into_iter().map(|name| {
                        let file = format!("{name}.EXE");
                        (format!("R{name}"), render(artifact(original(), name, "EXE"), &file, VERSION))
                    }).collect();
                    let rebuilt = compile(COMPILER, sources);
                    for name in names {
                        let raw = artifact(original(), name, "EXE");
                        let fresh = artifact(&rebuilt, &format!("R{name}"), "EXE");
                        assert_eq!(body_bytes(raw, VERSION), body_bytes(fresh, VERSION), "{name}");
                        let file = format!("{name}.EXE");
                        assert_eq!(render(raw, &file, VERSION), render(fresh, &file, VERSION), "{name}");
                    }
                },
                units_round_trip => {
                    let names = ["UNIT1", "UNIT2", "UNIT3", "UNIT4"];
                    let sources: IndexMap<_, _> = names.into_iter().map(|name| {
                        let file = format!("{name}.TPU");
                        (name.to_owned(), render(artifact(original(), name, "TPU"), &file, VERSION))
                    }).collect();
                    let rebuilt = compile(COMPILER, sources);
                    for name in names {
                        let raw = artifact(original(), name, "TPU");
                        let fresh = artifact(&rebuilt, name, "TPU");
                        assert_eq!(shape(raw, VERSION), shape(fresh, VERSION), "{name}");
                        let file = format!("{name}.TPU");
                        assert_eq!(
                            stable_text(&render(raw, &file, VERSION)),
                            stable_text(&render(fresh, &file, VERSION)), "{name}",
                        );
                    }
                },
            );
        }
    };
}

version_cases!(tp55, TpuVersion::Tp55, "5.5");
version_cases!(tp70, TpuVersion::Tp70, "7.0");

compiled_cases!(
    shift_form_identifies_genuine_70 => {
        let source = concat!(
            "program SHF70;\nvar L, R: LongInt;\n",
            "procedure P(a: Integer);\nvar X, Y: Integer;\n",
            "begin\n  X := a + 1;\n  Y := X * 2;\n  if Y > 100 then X := Y;\nend;\n",
            "begin\n  L := $12345678;\n  R := L shl 17;\n  R := L shr 17;\n  P(5);\nend.\n",
        );
        let built = compile("7.0", [("SHF70".into(), source.into())].into());
        assert_eq!(detect_exe_build(artifact(&built, "SHF70", "EXE")), Some("7.0"));
    },
    pascal_writeln_literal_character_codes_compile_tp70 => {
        let source = "program LITESC;\nvar T: Text;\nbegin\n  WriteLn(T, 'A'#1'B'#128#255);\nend.\n";
        let built = compile("7.0", [("LITESC".into(), source.into())].into());
        let image = parse_mz_bytes(artifact(&built, "LITESC", "EXE")).unwrap();
        assert!(image.image.windows(6).any(|window| window == [5, 65, 1, 66, 128, 255]));
    },
    far_assembler_routines_append_plain_far_return_tp70 => {
        check_far_returns("7.0");
    },
    far_assembler_routines_append_plain_far_return_tp701 => {
        check_far_returns("7.01");
    },
    direct_tpu_rebuild_matches_modulo_build_stamp => {
        use crate::tpulines::decode_tpu_tables;
        use crate::tpu_source::sibling_units;

        let unit_names = ["MONSTRA", "PRZEDM", "SWIAT"];
        let mut original = IndexMap::new();
        let mut sources = IndexMap::new();
        for name in unit_names {
            let path = root().join(format!("corpus/BOMBKI/{name}.TPU"));
            let (siblings, _) = sibling_units(&path);
            let raw = std::fs::read(&path).unwrap();
            let text = reconstruct_tpu(root(), &raw, &path, &siblings, &Default::default()).unwrap();
            original.insert(name, raw);
            sources.insert(name.to_owned(), text);
        }
        let rebuilt = compile("7.01", sources);
        for name in unit_names {
            let raw = &original[name];
            let fresh = artifact(&rebuilt, name, "TPU");
            assert_eq!(fresh.len(), raw.len(), "{name}");
            let tag = [vec![(name.len() + 4) as u8], format!("{name}.PAS").into_bytes()].concat();
            let at = raw.windows(tag.len()).position(|bytes| bytes == tag).unwrap();
            assert!(at > 4);
            let differences: Vec<_> = raw.iter().zip(fresh).enumerate()
                .filter_map(|(index, (before, after))| (before != after).then_some(index)).collect();
            assert_eq!(differences, (at - 4..at).collect::<Vec<_>>(), "{name}");
            let tables = |bytes| {
                let tpu = read_tpu(bytes, TpuVersion::Tp70).unwrap();
                decode_tpu_tables(&tpu, bytes).unwrap().1
            };
            let mut old = tables(raw.as_slice());
            let mut new = tables(fresh);
            assert_eq!(
                new.iter().map(|r| r.c).collect::<Vec<_>>(),
                old.iter().map(|r| r.c).collect::<Vec<_>>(),
            );
            old.sort_by_key(|r| r.c);
            new.sort_by_key(|r| r.c);
            for (want, got) in old.iter().zip(&new) {
                assert_eq!(
                    (got.begin, got.nlines, got.prologue, &got.entries),
                    (want.begin, want.nlines, want.prologue, &want.entries),
                );
            }
        }
    },
    crt_rebuild_matches_except_checksum => {
        checksum_rebuild("Crt", &[0xeb, 0xec]);
    },
    dos_rebuild_matches_except_checksum => {
        checksum_rebuild("Dos", &[0xeb, 0xec]);
    },
    overlay_rebuild_matches_except_checksum => {
        checksum_rebuild("Overlay", &[0xef, 0xf0]);
    },
    solved_reconstruct_is_byte_perfect => {
        let raw = stock_tpu("Overlay");
        let path = Path::new("OVERLAY.TPU");
        let work = root().join("build/tmp");
        let source = crate::tpu_solve::reconstruct_solved(
            root(), &work, &raw, path, &Default::default(), std::time::Duration::from_secs(90),
        ).unwrap();
        let rebuilt = rebuild_stock_tpu(&raw, path, &source);
        assert_eq!(rebuilt, raw);
    },
);

fn stock_tpu(name: &str) -> Vec<u8> {
    let file = format!("{}.TPU", name.to_ascii_uppercase());
    std::fs::read(root().join("corpus/TP70/TURBO.TPL").join(file)).unwrap()
}

fn rebuild_stock_tpu(raw: &[u8], path: &Path, source: &str) -> Vec<u8> {
    let work = root().join("build/tmp");
    let objects = crate::tpu_objects::unit_objects(raw);
    let result = crate::tpu_verify::verify_unit_rebuild(root(), &work, raw, path, source, objects).unwrap();
    assert_eq!(result.version, Some("7.0"));
    result.fresh.unwrap_or_else(|| panic!("{}", result.note.unwrap_or_default()))
}

fn checksum_rebuild(name: &str, allowed: &[usize]) {
    let raw = stock_tpu(name);
    let filename = format!("{name}.TPU");
    let source = render(&raw, &filename, TpuVersion::Tp70);
    let rebuilt = rebuild_stock_tpu(&raw, Path::new(&filename), &source);
    assert_eq!(rebuilt.len(), raw.len(), "{name}");
    let differences: Vec<_> = raw.iter().zip(&rebuilt).enumerate()
        .filter_map(|(index, (before, after))| (before != after).then_some(index)).collect();
    assert!(differences.iter().all(|index| allowed.contains(index)), "{name}: {differences:02X?}");
}

fn check_far_returns(version: &str) {
    let source = concat!(
        "unit RETTEST;\ninterface\nprocedure PLAIN; far;\nprocedure POPARGS; far;\n",
        "implementation\nprocedure PLAIN; assembler;\nasm\n  db $AA, $BB\nend;\n",
        "procedure POPARGS; assembler;\nasm\n  db $CC\n  retf 2\nend;\nend.\n",
    );
    let built = compile(version, [("RETTEST".into(), source.into())].into());
    let unit = read_tpu(artifact(&built, "RETTEST", "TPU"), TpuVersion::Tp70).unwrap();
    let blocks: Vec<_> = unit.code.blocks.iter().map(|block| block.code.as_slice()).collect();
    assert_eq!(blocks, [b"\xaa\xbb\xcb".as_slice(), b"\xcc\xca\x02\x00\xcb".as_slice()]);
}
