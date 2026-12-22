#![cfg(not(feature = "python"))]

use std::path::Path;
use std::sync::LazyLock;

use tpdecomp_rs::bundle_render::BundleFiles;
use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle;

const RAW: &[u8] = include_bytes!("../corpus/BOMBKI/MONSTRAM.EXE");
const ROOT: &str = env!("CARGO_MANIFEST_DIR");

fn bundle(named: bool) -> BundleFiles {
    let root = Path::new(ROOT);
    let path = if named { root.join("corpus/BOMBKI/MONSTRAM.EXE") } else { "MONSTRAM.EXE".into() };
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(root);
    reconstruct_exe_bundle(RAW, &path, root, symbols.as_ref()).unwrap()
}

static NAMED: LazyLock<BundleFiles> = LazyLock::new(|| bundle(true));

#[test]
fn monstram_bundle_wires_wstep_through() {
    assert!(NAMED.sources.contains_key("MONSTRA.PAS"));
    assert!(NAMED.sources["MONSTRA.PAS"].contains("WSTEP"));
    assert!(NAMED.sources["MONSTRAM.PAS"].contains("WSTEP"));
}

#[test]
fn monstram_tpu_names_cover_block_zero() {
    let source = &NAMED.sources["MONSTRA.PAS"];
    for name in ["MAXE", "JAMNIK", "OWCZAREK", "SPANIEL", "PUDEL",
                 "PIESEK", "TAKSOWKARZ", "SPRZEDAWCA", "ZAMIATACZ"] {
        assert!(source.contains(name), "{name}");
    }
    assert!(!source.contains("GRUBAS"));
    assert!(!source.contains("SILNY"));
}

fn sibling_variant(case: &str, edit: impl FnOnce(&mut [u8], &mut [u8])) -> BundleFiles {
    let root = Path::new(ROOT);
    let mut exe = RAW.to_vec();
    let mut tpu = include_bytes!("../corpus/BOMBKI/MONSTRA.TPU").to_vec();
    edit(&mut exe, &mut tpu);
    let work = root.join("build/tmp");
    std::fs::create_dir_all(&work).unwrap();
    let dir = work.join(format!("monstram-matcher-{}-{case}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let sibling = dir.join("MONSTRA.TPU");
    std::fs::write(&sibling, tpu).unwrap();
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(root);
    let result = reconstruct_exe_bundle(&exe, &dir.join("MONSTRAM.EXE"), root, symbols.as_ref());
    std::fs::remove_file(sibling).unwrap();
    std::fs::remove_dir(dir).unwrap();
    result.unwrap()
}

#[test]
fn whole_patch_recovers_publics_without_a_live_window_anchor() {
    // Break the init fingerprint, then select the recorded divisor patch.
    // The complete code block still identifies the public Delay entry.
    let files = sibling_variant("patch", |exe, _| {
        exe[1629] = 0x90;
        exe[1759] = 0x7e;
    });
    assert_eq!(files.binaries["Crt.TPU"], include_bytes!("../tools/tp701.patches/crt.tpu.3"));
    let source = &files.sources["Crt.PAS"];
    assert!(source.contains("procedure Delay(A: Word); far;"), "{source}");
    assert!(source.contains("procedure Delay(A: Word); external;"));
    assert!(!source.contains("P02A8"));
}

fn unary_variant(case: &str, edit: impl FnOnce(&mut [u8])) -> BundleFiles {
    sibling_variant(case, |exe, _| {
        // Lose the init fingerprint and use an unrecorded divisor patch.
        exe[1629] = 0x90;
        exe[1759] = 0xaa;
        edit(exe);
    })
}

#[test]
fn unanimous_unit_calls_sharpen_both_object_declarations() {
    let files = unary_variant("unary", |_| {});
    let object = &files.sources["TPD004E.PAS"];
    let caller = &files.sources["MONSTRA.PAS"];
    for name in ["P02A8", "P02D4"] {
        assert!(caller.contains(&format!("{name}(100);")), "{caller}");
        assert!(object.contains(&format!("procedure {name}(A0: Word); far;")), "{object}");
        assert!(object.contains(&format!("procedure {name}(A0: Word); external;")));
    }
    assert!(object.contains("procedure P01CC; far;"));
    assert!(object.contains("procedure P000D; external;"));
}

#[test]
fn main_call_votes_on_the_same_object_interface_it_uses() {
    for (case, setup, unary) in [
        ("one", [0x6a, 100], true),
        ("bare", [0x90, 0x90], false),
        ("two", [0x50, 0x50], false),
    ] {
        let files = unary_variant(case, |exe| {
            // Replace the main stack check with a call to P02D4, retaining
            // its relocation and the ten original one-word calls in WSTEP.
            exe[381..383].copy_from_slice(&setup);
            exe[383..388].copy_from_slice(b"\x9a\xd4\x02\x4e\x00");
        });
        let object = &files.sources["TPD004E.PAS"];
        assert!(object.contains("procedure P02A8(A0: Word); far;"), "{case}: {object}");
        if unary {
            let main = &files.sources["MONSTRAM.PAS"];
            assert!(main.contains("P02D4(100);"), "{main}");
            assert!(object.contains("procedure P02D4(A0: Word); far;"));
        } else {
            assert!(object.contains("procedure P02D4; far;"), "{case}: {object}");
            assert!(object.contains("procedure P02D4; external;"));
            let caller = &files.sources["MONSTRA.PAS"];
            assert!(!caller.contains("P02D4("), "{case}: {caller}");
            assert_eq!(caller.matches("call P02D4").count(), 10, "{case}: {caller}");
            assert_eq!(caller.matches("P02A8(100);").count(), 10);
        }
    }
}

#[test]
fn zero_cleanup_beats_unanimous_pushes_in_a_parked_unit() {
    let files = unary_variant("zero-cleanup", |exe| {
        // Give P02D4 a framed RETF without an argument count.
        exe[2340..2345].copy_from_slice(b"\x55\x89\xe5\x5d\xcb");
    });
    let object = &files.sources["TPD004E.PAS"];
    assert!(object.contains("procedure P02D4; far;"), "{object}");
    assert!(object.contains("procedure P02A8(A0: Word); far;"));
    let caller = &files.sources["MONSTRA.PAS"];
    assert!(!caller.contains("P02D4("), "{caller}");
    assert_eq!(caller.matches("call P02D4").count(), 10, "{caller}");
}

#[test]
fn lone_nonzero_block_cannot_name_linked_data() {
    // Redirect the only self-reference from MAXE's block to PIJAK's.
    let files = sibling_variant("lone", |_, tpu| tpu[2290] = 8);
    let source = &files.sources["MONSTRA.PAS"];
    assert!(source.contains("procedure WSTEP;"));
    assert!(source.contains("G0052 := 50;"));
    assert!(source.contains("F0054: array[0..15] of Byte;"));
    assert!(!source.contains("PIJAK"));
}

#[test]
fn sibling_cell_name_keeps_the_emitted_scalar_type() {
    let files = sibling_variant("word", |_, tpu| tpu[296] = 0x3e);
    let source = &files.sources["MONSTRA.PAS"];
    assert!(source.lines().any(|line| line.contains("MAXE") && line.contains(": Integer;")));
    assert!(source.contains("MAXE := 50;"));
}

#[test]
fn sibling_gap_collision_leaves_only_the_conflicting_cell_unnamed() {
    let files = sibling_variant("gap", |_, tpu| {
        assert_eq!(&tpu[304..310], b"JAMNIK");
        tpu[304..310].copy_from_slice(b"ClrScr");
    });
    let source = &files.sources["MONSTRA.PAS"];
    assert!(source.contains("F0054: Word; { unreferenced gap at ds:0054h }"));
    for name in ["OWCZAREK", "SPANIEL", "PUDEL", "PIESEK", "TAKSOWKARZ", "SPRZEDAWCA", "ZAMIATACZ"] {
        assert!(source.contains(name), "{name}");
    }
    assert_eq!(source.matches("ClrScr").count(), 1);
}

#[test]
fn sibling_procedure_cannot_introduce_a_generated_token() {
    let files = sibling_variant("token", |_, tpu| tpu[730..735].copy_from_slice(b"PABCD"));
    assert!(files.sources["MONSTRA.PAS"].contains("procedure P022B;"));
    assert!(files.sources["MONSTRAM.PAS"].contains("P022B;"));
    assert!(!files.sources.values().any(|text| text.contains("PABCD")));
}

#[test]
fn quoted_link_directive_keeps_sibling_symbols_and_literal() {
    let files = sibling_variant("literal", |exe, tpu| {
        for bytes in [exe, tpu] {
            let at = bytes.windows(8).position(|part| part == b"M&M=MILY").unwrap();
            bytes[at..at + 8].copy_from_slice(b"{$L TPD}");
        }
    });
    let source = &files.sources["MONSTRA.PAS"];
    assert!(source.contains("{$L TPD} MUD"));
    assert!(source.contains("procedure WSTEP;"));
    assert!(files.sources["MONSTRAM.PAS"].contains("  WSTEP;"));
}

#[test]
fn sibling_filename_collision_keeps_independent_symbol_swaps() {
    let root = Path::new(ROOT);
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(root);
    let files = reconstruct_exe_bundle(RAW, &root.join("corpus/BOMBKI/MONSTRA.EXE"), root, symbols.as_ref()).unwrap();
    let unit = &files.sources["TPD0003.PAS"];
    assert!(unit.starts_with("unit TPD0003;"));
    assert!(unit.contains("{ TPU symbols from MONSTRA.TPU }"));
    assert!(unit.contains("procedure WSTEP;") && unit.contains("MAXE := 50;"));
    assert!(files.sources["MONSTRA.PAS"].contains("  WSTEP;"));
}

#[test]
fn sibling_object_keeps_its_public_and_link_filename() {
    let root = Path::new(ROOT);
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(root);
    let files = tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_with_policy(
        RAW, &root.join("corpus/BOMBKI/MONSTRAM.EXE"), root, symbols.as_ref(), None, &[3].into(),
    ).unwrap();
    let unit = &files.sources["MONSTRA.PAS"];
    assert!(unit.starts_with("unit MONSTRA; { original paragraph 0003h }"));
    assert!(unit.contains("{$L TPD0003.OBJ}"));
    assert!(files.binaries.contains_key("TPD0003.OBJ"));
    assert!(unit.contains("procedure P022B; external;"));
    assert!(files.sources["MONSTRAM.PAS"].contains("P022B;"));
}

#[test]
fn sibling_uses_placement_survives_missing_or_too_early_lines() {
    for (case, missing) in [("nolines", true), ("early", false)] {
        let files = sibling_variant(case, |_, tpu| {
            if missing {
                tpu[1003..1057].fill(0);
            } else {
                tpu[1007] = 4;
            }
        });
        let source = &files.sources["MONSTRA.PAS"];
        assert!(source.contains("interface\nuses crt;\n"), "{case}");
        assert!(!source.contains("implementation\nuses "), "{case}");
    }
}

#[test]
fn monstram_monstra_lifts_to_pure_pascal() {
    let source = &NAMED.sources["MONSTRA.PAS"];
    assert_eq!(tpdecomp_rs::reindent::code_ratio(source).1, 0);
    assert!(!regex::Regex::new(r"\bgoto L[0-9A-F]{4};").unwrap().is_match(source));
    assert!(source.contains("procedure WSTEP;"));
    assert!(source.contains("ClrScr;"));
}

#[test]
fn declined_owner_returns_the_full_record_to_main() {
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_without_ledger;

    let per_owner = std::env::var_os("TPDECOMP_PER_OWNER_LINK").as_deref() == Some("1".as_ref());
    // Break the padding after WSTEP, or add a second, incompatible frame.
    // Replacing LEAVE with POP BP is the successful two-procedure control.
    for (tail, hits, total) in [(&b"\x90"[..], 0, 1), (b"\x55\x89\xe5\xc9\xc3", 1, 2),
                               (b"\x55\x89\xe5\x5d\xc3", 2, 2)] {
        let mut raw = RAW.to_vec();
        raw[0x64b..0x64b + tail.len()].copy_from_slice(tail);
        let root = Path::new(ROOT);
        let files = reconstruct_exe_bundle_without_ledger(
            &raw, Path::new("MONSTRAM.EXE"), root, tpdecomp_rs::toolchain::system_symbols_at(root).as_ref(),
        ).unwrap();
        let count = files.span_counts["TPD0003.PAS"];
        assert_eq!((count.converted, count.total), (hits, total));
        let main = &files.sources["MONSTRAM.PAS"];
        let (unit, audit) = files.sources["TPD0003.PAS"].split_once("end.\n").unwrap();
        assert_eq!(files.binaries.contains_key("TPD0003.OBJ"), hits < total);
        if hits == 1 {
            assert!(audit.contains("1/2 spans convert (first gate: g-mixed)"));
            assert!(audit.contains("G0052: Integer;"));
            assert!(!unit.contains("P0050: Word;"));
            assert_eq!(unit.contains("Synthetic globals reproduce"), per_owner);
        }
        if hits < total {
            assert!(unit.contains("implementation\nuses Crt, TPD00B0;"), "{unit}");
        }
        let main_owns = hits == 0 || !per_owner && hits == 1;
        assert_eq!(unit.contains("G0052: Integer;"), !main_owns);
        assert_eq!(main.contains("F0050: Integer;"), !main_owns);
        for field in ["P0050: Word;", "G0052: Integer;", "F0054: array[0..15] of Byte;"] {
            assert_eq!(main.contains(field), main_owns, "{field}\n{main}");
        }
        // Crt and System own the cells from 0064h.
        assert!(!main.contains("F0064:") && !main.contains("G0178:"), "{main}");
    }
}

#[test]
fn monstram_main_calls_wstep_as_pascal() {
    let source = &NAMED.sources["MONSTRAM.PAS"];
    assert_eq!(tpdecomp_rs::reindent::code_ratio(source).1, 0);
    assert!(source.contains("  F0050: Integer; { unreferenced gap at ds:0050h }\nbegin"));
    assert!(source.contains("WSTEP;"));
}

#[test]
fn monstra_body_matches_exe_lift() {
    fn wstep_body(source: &str) -> Vec<String> {
        let (_, implementation) = source.split_once("\nimplementation\n").unwrap();
        let mut lines = implementation.lines().skip_while(|line| *line != "procedure WSTEP;");
        let note = regex::Regex::new(r" \{ ds:[0-9A-F]{4}h \}").unwrap();
        let first = lines.next().unwrap();
        let mut body = vec![first.to_owned()];
        for line in lines {
            body.push(note.replace_all(line, "").replace("G0052", "MAXE"));
            if line == "end;" {
                return body;
            }
        }
        panic!("missing WSTEP end");
    }
    let raw = include_bytes!("../corpus/BOMBKI/MONSTRA.TPU");
    let solo = tpdecomp_rs::tpu_source::reconstruct_tpu(
        Path::new(ROOT), raw, Path::new("MONSTRA.TPU"), &Default::default(), &Default::default(),
    ).unwrap();
    assert_eq!(wstep_body(&solo), wstep_body(&NAMED.sources["MONSTRA.PAS"]));
}

fn assert_monstram_byte_perfect(bundle: &BundleFiles) {
    use tpdecomp_rs::emu::{compile_make, compiler_units_at, verified_compiler_at, CompilerBuild};

    let root = Path::new(ROOT);
    let compiler = verified_compiler_at(root, "7.01").unwrap();
    let units = compiler_units_at(&compiler);
    let sources = bundle.sources.iter()
        .map(|(name, text)| (name.strip_suffix(".PAS").unwrap().to_owned(), text.clone()))
        .collect();
    let outputs = compile_make(&CompilerBuild {
        compiler: &compiler, units: units.as_deref(), work_root: &root.join("build/tmp"),
        sources: &sources, timeout: Some(30), objects: Some(&bundle.binaries), mtimes: &Default::default(),
    }, "MONSTRAM").unwrap();
    assert!(outputs.contains_key("MONSTRAM.EXE"), "{:?}", outputs.get("MONSTRAM.LOG"));
    assert_eq!(outputs["MONSTRAM.EXE"], RAW);
}

#[test]
#[ignore = "requires Turbo Pascal 7.01 and a DOS emulator"]
fn monstram_bundle_is_byte_perfect() {
    assert_monstram_byte_perfect(&bundle(false));
}

#[test]
#[ignore = "requires Turbo Pascal 7.01 and a DOS emulator"]
fn monstram_tpu_names_stay_byte_perfect() {
    assert_monstram_byte_perfect(&NAMED);
}
