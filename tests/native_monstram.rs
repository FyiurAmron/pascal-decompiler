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

#[test]
fn monstram_monstra_lifts_to_pure_pascal() {
    let source = &NAMED.sources["MONSTRA.PAS"];
    assert_eq!(tpdecomp_rs::reindent::code_ratio(source).1, 0);
    assert!(!regex::Regex::new(r"\bgoto L[0-9A-F]{4};").unwrap().is_match(source));
    assert!(source.contains("procedure WSTEP;"));
    assert!(source.contains("ClrScr;"));
}

#[test]
fn monstram_main_calls_wstep_as_pascal() {
    let source = &NAMED.sources["MONSTRAM.PAS"];
    assert_eq!(tpdecomp_rs::reindent::code_ratio(source).1, 0);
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
