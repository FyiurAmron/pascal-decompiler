#![cfg(not(feature = "python"))]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use tpdecomp_rs::emu::{compile_make, verified_compiler_at, CompilerBuild};
use tpdecomp_rs::mz::parse_mz_bytes;

const MAIN: &str = include_str!("fixtures/tp55/bubble/BUBBLE.PAS");
const SPRITES: &str = include_str!("fixtures/tp55/bubble/ANMSPRT.PAS");

#[test]
#[ignore = "requires TPC 5.5 with GRAPH.TPU"]
fn bubble_pascal_control_matches_main_after_link_address_changes() {
    check_main(MAIN);
}

#[test]
#[ignore = "requires TPC 5.5 with GRAPH.TPU"]
fn generated_match_scans_recompile_in_the_control() {
    let (source, _) = tpdecomp_rs::main_text::project_55(
        include_bytes!("../corpus/BUBBLE.EXE"), Path::new("BUBBLE.EXE"), false,
    ).unwrap();
    let mut program = MAIN.to_owned();
    // Bind only external symbols and the control's Boolean representation.
    // All local declarations, control flow and calculations come from the EXE.
    for (start, end, original, next) in [
        ("procedure P2CB3;", "procedure P3203;", "procedure ClearAndScoreMatches;", "procedure PlayRound;"),
        ("function P1BFB:", "procedure P2365;", "function EvaluateTrialBoard:", "procedure SimulateBubbleEffects;"),
    ] {
        let mut scan = source[source.find(start).unwrap()..source.find(end).unwrap()].to_owned();
        assert!(!scan.contains("inline("));
        for (from, to) in [
            ("P2CB3", "ClearAndScoreMatches"), ("P06B6", "UpdateScoreboard"),
            ("P1BFB", "EvaluateTrialBoard"), ("P1BCA", "ApplyMatchBonus"),
            ("P13BE", "MatchOwner"), ("P13FD", "CellMatchValue"), ("P1465", "RemoveBubble"),
            ("P2C19", "AwardPlayer1Points"), ("P2C66", "AwardPlayer2Points"),
            ("G0296", "PreviousBubble"), ("Grid03DC", "Board"),
            ("B0680 := 1;", "AllSameType := True;"),
        ] {
            scan = scan.replace(from, to);
        }
        program.replace_range(program.find(original).unwrap()..program.find(next).unwrap(), &scan);
    }
    check_main(&program);
}

fn check_main(program: &str) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = verified_compiler_at(root, "5.5").unwrap();
    let sources = [("BUBBLE".into(), program.into()), ("ANMSPRT".into(), SPRITES.into())].into();
    let files = compile_make(&CompilerBuild {
        compiler: &compiler, units: None, sources: &sources,
        work_root: &root.join("build/tmp"), timeout: Some(30),
        objects: Some(&Default::default()), mtimes: &Default::default(),
    }, "BUBBLE").unwrap();
    let original = parse_mz_bytes(include_bytes!("../corpus/BUBBLE.EXE")).unwrap();
    let linked = parse_mz_bytes(&files["BUBBLE.EXE"]).unwrap();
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
    assert_eq!(expected.iter().zip(&linked.image[..end]).position(|(a,b)| a != b), None);
}
