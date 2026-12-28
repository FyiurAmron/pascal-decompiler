#![cfg(not(feature = "python"))]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use tpdecomp_rs::emu::{compile_make, verified_compiler_at, CompilerBuild};
use tpdecomp_rs::mz::parse_mz_bytes;

const ORIGINAL: &[u8] = include_bytes!("../corpus/BUBBLE.EXE");

#[test]
#[ignore = "requires TPC 5.5 with GRAPH.TPU"]
fn bubble_pascal_control_matches_main_after_link_address_changes() {
    check_main(include_str!("fixtures/tp55/bubble/BUBBLE.PAS"), "ANMSPRT",
        include_str!("fixtures/tp55/bubble/ANMSPRT.PAS"));
}

#[test]
#[ignore = "requires TPC 5.0 with GRAPH.TPU"]
fn control_rebuilds_the_input_with_tpc_5_0() {
    use tpdecomp_rs::bundle_link::link_bundle;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = verified_compiler_at(root, "5.0").unwrap();
    let work = root.join("build/tmp");
    std::fs::create_dir_all(&work).unwrap();
    // TPC 5.0 does not reserve the word that 5.5 puts before the constants.
    let sprites = include_str!("fixtures/tp55/bubble/ANMSPRT.PAS");
    let widened = sprites.replace("Reserved0704: Word;", "Reserved0704: array[1..2] of Word;");
    assert_ne!(sprites, widened);
    let sources = [("BUBBLE".into(), include_str!("fixtures/tp55/bubble/BUBBLE.PAS").into()),
        ("ANMSPRT".into(), widened)].into();
    let linked = link_bundle(&CompilerBuild {
        compiler: &compiler, units: None, sources: &sources, work_root: &work, timeout: Some(30),
        objects: Some(&Default::default()), mtimes: &Default::default(),
    }, "BUBBLE", &Default::default(), &Default::default()).unwrap();
    let result = linked.verify(ORIGINAL, &Default::default()).unwrap();
    assert!(result.byte_exact);
}

#[test]
#[ignore = "requires TPC 5.0 with GRAPH.TPU"]
fn generated_project_rebuilds_the_input() {
    use tpdecomp_rs::bundle_link::{verify_prepared_bundle, BundleToolchain};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let files = tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_without_ledger(ORIGINAL, Path::new("BUBBLE.EXE"), root, None).unwrap();
    assert_eq!(files.sources.keys().filter(|name| !name.starts_with('_')).count(), 2);
    let compiler = verified_compiler_at(root, "5.0").unwrap();
    let work = root.join("build/tmp");
    std::fs::create_dir_all(&work).unwrap();
    let toolchain = BundleToolchain { compiler: &compiler, units: None, work_root: &work, timeout: Some(30) };
    let result = verify_prepared_bundle(ORIGINAL, &files, &toolchain).unwrap();
    assert!(result.verification.byte_exact);
    assert!(result.verification.differences.is_empty());
}

fn check_main(program: &str, unit: &str, sprites: &str) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = verified_compiler_at(root, "5.5").unwrap();
    let sources = [("BUBBLE".into(), program.into()), (unit.into(), sprites.into())].into();
    let files = compile_make(&CompilerBuild {
        compiler: &compiler, units: None, sources: &sources,
        work_root: &root.join("build/tmp"), timeout: Some(30),
        objects: Some(&Default::default()), mtimes: &Default::default(),
    }, "BUBBLE").unwrap();
    let original = parse_mz_bytes(ORIGINAL).unwrap();
    let linked = parse_mz_bytes(&files["BUBBLE.EXE"]).unwrap();
    // Pin the full stock link, including the sprite code beyond the main segment.
    use sha2::{Digest, Sha256};
    assert_eq!(format!("{:x}", Sha256::digest(&files["BUBBLE.EXE"])),
        "5cfb00d554ab741c0b80377a69aef1085151a69c0e288c3db638b824bb15f7a0");
    assert_eq!((linked.cs, linked.ip), (original.cs, original.ip));
    let end = 0x448D;
    let sites = |mz: &tpdecomp_rs::mz::Mz| mz.reloc_linear().into_iter()
        .map(|x| x as usize).filter(|&x| x < end).collect::<BTreeSet<_>>();
    let calls = sites(&original);
    assert_eq!(calls.len(), 359);
    assert_eq!(sites(&linked), calls);
    let mut expected = original.image[..end].to_vec();
    let word = |data: &[u8], at: usize| u16::from_le_bytes([data[at], data[at + 1]]);
    // Pin each destination independently: a different far call at the right
    // relocation site must fail the test.
    let targets: BTreeMap<_, _> = include_str!("fixtures/tp55/bubble/targets.txt").lines().map(|line| {
        let mut fields = line.split_whitespace();
        (fields.next().unwrap(), fields.next().unwrap())
    }).collect();
    assert_eq!(targets.len(), 51);
    for at in calls {
        assert_eq!(expected[at - 3], 0x9A);
        let target = |data: &[u8]| format!("{:04X}:{:04X}", word(data, at), word(data, at - 2));
        assert_eq!(targets[target(&expected).as_str()], target(&linked.image));
        expected[at - 2..at + 2].copy_from_slice(&linked.image[at - 2..at + 2]);
    }
    // TPC 5.5 reserves two bytes before Graph's constant tables. Only
    // adjust independently identified memory operands and pointer loads.
    let mut count = 0;
    for field in include_str!("fixtures/tp55/bubble/ds-words.txt").split_whitespace() {
        let at = usize::from_str_radix(field, 16).unwrap();
        let value = word(&expected, at) + 2;
        expected[at..at + 2].copy_from_slice(&value.to_le_bytes());
        count += 1;
    }
    assert_eq!(count, 364);
    assert_eq!(expected.iter().zip(&linked.image).position(|(a,b)| a != b), None);
}
