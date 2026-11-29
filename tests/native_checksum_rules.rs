#![cfg(not(feature = "python"))]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

use indexmap::IndexMap;
use tpdecomp_rs::emu::{compile_all, compiler_units_at, verified_compiler_at, CompilerBuild};
use tpdecomp_rs::tpu_checksum::{interface_checksum, ChecksumScorer};
use tpdecomp_rs::tpu_layout::{read_tpu, TpuVersion};

fn unit(interface: &str, implementation: &str) -> String {
    format!("unit CKU;\n{{$D-}}\ninterface\n{interface}\nimplementation\n{implementation}\nend.\n")
}

fn procedures(heads: &[&str]) -> String {
    let interface = heads.iter().map(|head| format!("{head};")).collect::<Vec<_>>().join("\n");
    let implementation = heads.iter().map(|head| format!("{head};\nbegin\nend;"))
        .collect::<Vec<_>>().join("\n");
    unit(&interface, &implementation)
}

fn compile(cases: IndexMap<String, String>) -> IndexMap<String, Vec<u8>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = verified_compiler_at(root, "7.0").unwrap();
    let units = compiler_units_at(&compiler);
    let work = root.join("build/tmp");
    std::fs::create_dir_all(&work).unwrap();
    let output = compile_all(&CompilerBuild {
        compiler: &compiler, units: units.as_deref(), work_root: &work,
        sources: &cases, timeout: Some(90), objects: None, mtimes: &Default::default(),
    }, &Default::default()).unwrap();
    for name in cases.keys() {
        assert!(output.contains_key(&format!("{name}.TPU")), "{name}: {:?}", output.get(&format!("{name}.LOG")));
    }
    output
}

fn checksums() -> &'static BTreeMap<String, u16> {
    static CHECKSUMS: OnceLock<BTreeMap<String, u16>> = OnceLock::new();
    CHECKSUMS.get_or_init(|| {
        let p = "procedure P(A: Byte)";
        let p_ab = "procedure P(AB: Byte)";
        let p_aa = "procedure P(AA: Byte)";
        let q = "procedure Q(B: Byte)";
        let q_bb = "procedure Q(BB: Byte)";
        let r = "procedure R(C: Byte)";
        let s = "procedure S(D: Byte)";
        let mut cases: IndexMap<String, String> = [
            ("R_P1", &[p][..]), ("R_P2", &[p_ab]), ("R_2P1", &[p, q]), ("R_2P2", &[p_ab, q]),
            ("R_2P3", &[p, "procedure Q(BC: Byte)"]),
            ("R_S1", &["procedure P(Z: Byte)", "procedure Q(A: Byte)"]),
            ("R_AA", &[p_aa, q]), ("R_N4B", &[p, q, r, s]),
            ("R_N4S0", &[p_aa, q, r, s]), ("R_N4S1", &[p, q_bb, r, s]),
            ("R_N4S2", &[p, q, "procedure R(CC: Byte)", s]), ("R_N4P", &[p_aa, q_bb, r, s]),
            ("R_Q0A", &[p, "procedure Q"]), ("R_Q0B", &[p_ab, "procedure Q"]),
        ].into_iter().map(|(name, heads)| (name.into(), procedures(heads))).collect();
        cases.insert("R_CV0".into(), unit("const A = 0;", ""));
        cases.insert("R_CV1".into(), unit("const A = 1;", ""));
        compile(cases).into_iter().filter_map(|(filename, raw)| {
            let name = filename.strip_suffix(".TPU")?;
            let parsed = read_tpu(&raw, TpuVersion::Tp70).unwrap();
            Some((name.to_owned(), interface_checksum(&raw, &parsed, TpuVersion::Tp70).unwrap()))
        }).collect()
    })
}

#[test]
#[ignore = "requires Turbo Pascal 7.0 and a DOS emulator"]
fn visibility_rules() {
    let ck = checksums();
    assert_eq!(ck["R_P1"], ck["R_P2"]);
    assert_eq!(ck["R_2P2"].wrapping_sub(ck["R_2P1"]), 0x400);
    assert_eq!(ck["R_2P3"], ck["R_2P1"]);
    assert_eq!(ck["R_S1"], ck["R_2P1"]);
    assert_eq!(ck["R_AA"], ck["R_2P2"]);
}

#[test]
#[ignore = "requires Turbo Pascal 7.0 and a DOS emulator"]
fn const_slope_and_n4() {
    let ck = checksums();
    assert_eq!(ck["R_CV1"].wrapping_sub(ck["R_CV0"]), 2);
    let base = ck["R_N4B"];
    let s0 = ck["R_N4S0"].wrapping_sub(base);
    let s1 = ck["R_N4S1"].wrapping_sub(base);
    assert_eq!(s0, 0x1c00);
    assert_eq!(s1, 0x0c00);
    assert_eq!(ck["R_N4S2"].wrapping_sub(base), 0x0400);
    assert_eq!(ck["R_N4P"].wrapping_sub(base).wrapping_sub(s0).wrapping_sub(s1), 0x4000);
    assert_eq!(ck["R_Q0B"].wrapping_sub(ck["R_Q0A"]), 0x100);
}

#[test]
#[ignore = "requires Turbo Pascal 7.0 and a DOS emulator"]
fn caret_law_absolute() {
    let heads = "procedure P(A: Byte);\nprocedure Q(B: Byte);";
    let bodies = "procedure P(A: Byte);\nbegin\nend;\nprocedure Q(B: Byte);\nbegin\nend;";
    let cases = [
        ("K_PTR7", "type\nTextBuf = array[0..127] of Char;\nR = record BufPtr: ^TextBuf; end;\n"),
        ("K_PTR8", "type\nTextBufS = array[0..127] of Char;\nR = record BufPtr: ^TextBufS; end;\n"),
        ("K_PTRADD", "type\nTextBuf = array[0..127] of Char;\nComStr = String[127];\nR = record B1: ^TextBuf; B2: ^ComStr; end;\n"),
        ("K_PTRVAR", "type\nTextBuf = array[0..127] of Char;\nvar V: ^TextBuf;\n"),
        ("K_PTRARR", "type\nA = array[0..3] of ^Byte;\n"),
        ("K_PTCON", "const C: ^Byte = nil;\n"),
    ];
    let mut sources: IndexMap<_, _> = cases.iter().map(|&(name, prefix)| {
        (name.into(), unit(&format!("{prefix}{heads}"), bodies))
    }).collect();
    sources.insert("K_PTRMID".into(), unit(concat!(
        "procedure P(A: Byte);\ntype\nTextBuf = array[0..127] of Char;\n",
        "R = record BufPtr: ^TextBuf; end;\nprocedure Q(B: Byte);",
    ), bodies));
    let names: Vec<_> = sources.keys().cloned().collect();
    let output = compile(sources);
    for name in names {
        let raw = &output[&format!("{name}.TPU")];
        let parsed = read_tpu(raw, TpuVersion::Tp70).unwrap();
        let expected = interface_checksum(raw, &parsed, TpuVersion::Tp70).unwrap();
        let scorer = ChecksumScorer::new(raw, &parsed, &["p".into(), "q".into()]).unwrap();
        assert_eq!(scorer.score(&[1, 1]), Some(expected), "{name}");
    }
}
