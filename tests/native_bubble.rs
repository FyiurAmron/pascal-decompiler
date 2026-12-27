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
    check_main(MAIN, SPRITES);
}

#[test]
#[ignore = "requires TPC 5.5 with GRAPH.TPU"]
fn generated_procedures_and_sprite_unit_recompile_in_the_control() {
    let (source, _, units) = tpdecomp_rs::main_text::project_files_55(
        include_bytes!("../corpus/BUBBLE.EXE"), Path::new("BUBBLE.EXE"), false,
    ).unwrap();
    let mut program = MAIN.to_owned();
    // Bind only external symbols and the control's Boolean representation.
    // All local declarations, control flow and calculations come from the EXE.
    for (start, end, original, next) in [
        ("procedure P024C;", "{ CS:05CF", "procedure AnimateIntroAndReadOptions;", "procedure InitializeGraphics;"),
        ("procedure P0696;", "procedure P06B6;", "procedure ShowIntro;", "procedure UpdateScoreboard;"),
        ("function P0DFC:", "function P0E86:", "function PlayAgain:", "function AdvanceBubbleQueue:"),
        ("function P13BE(", "procedure P1465(", "function MatchOwner(", "procedure RemoveBubble("),
        ("procedure P19B9(", "procedure P1B35(", "procedure ResolveSpecialBubbles(", "procedure CrushOverloadedBubbles("),
        ("function P1BCA(", "function P2381:", "function ApplyMatchBonus(", "function ChooseComputerColumn:"),
        ("procedure P2C19(", "procedure P3203;", "procedure AwardPlayer1Points(", "procedure PlayRound;"),
        ("procedure P431C;", "procedure P4354;", "procedure WaitForPageOrKey;", "procedure ResetRoundAndShowPages;"),
    ] {
        let mut scan = source[source.find(start).unwrap()..source.find(end).unwrap()].to_owned();
        assert!(!scan.contains("inline("));
        for (from, to) in [
            ("P0036", "PrepareIntroAndLoadScores"), ("G0286", "ScreenScale"),
            ("P0DFC", "PlayAgain"), ("U0449.P031C", "ScaledBar"),
            ("BA03C3[L0002] = 0", "not IntroSettled[L0002]"),
            ("BA03C3[L0002] := 1", "IntroSettled[L0002] := True"),
            ("RA03C4", "IntroVelocity"), ("W03AA", "IntroY"), ("W03B6", "IntroX"),
            ("U0449.P0154", "Sprite"), ("U0449.P0185", "SpriteBar"), ("U0449.P021E", "Shadow"),
            ("G028E", "PlayerCount"), ("G0292", "SettledCount"), ("G0294", "GlueOption"),
            ("P0696", "ShowIntro"), ("U0449.P0040", "LoadSprites"),
            ("P024C", "AnimateIntroAndReadOptions"), ("U0449.P0202", "FreeLast"),
            ("P1914", "ApplySpecialBubble"), ("P19B9", "ResolveSpecialBubbles"),
            ("P1A63", "BubbleWeight"), ("P1AD2", "BubbleStrength"),
            ("P2365", "SimulateBubbleEffects"), ("P1B35", "CrushOverloadedBubbles"),
            ("G02A0", "Player1Points"), ("G02A2", "Player2Points"), ("G02A4", "SpeedOption"),
            ("P431C", "WaitForPageOrKey"), ("B0680 = 1", "AllSameType = True"),
            ("B0680 := 0;", "AllSameType := False;"),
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
    let mut sprites = units["U0449.PAS"].replace("unit U0449;", "unit AnmSprt;")
        .replace("  G0706: Integer;", "  Reserved0704: Word;\n  G0706: Integer;");
    assert!(!sprites.contains("inline("));
    for row in include_str!("fixtures/tp55/bubble/targets.txt").lines() {
        let fields = row.split_whitespace().collect::<Vec<_>>();
        if let Some(off) = fields[0].strip_prefix("0449:") {
            sprites = sprites.replace(&format!("P{off}"), fields[3]);
        }
    }
    check_main(&program, &sprites);
}

fn check_main(program: &str, sprites: &str) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = verified_compiler_at(root, "5.5").unwrap();
    let sources = [("BUBBLE".into(), program.into()), ("ANMSPRT".into(), sprites.into())].into();
    let files = compile_make(&CompilerBuild {
        compiler: &compiler, units: None, sources: &sources,
        work_root: &root.join("build/tmp"), timeout: Some(30),
        objects: Some(&Default::default()), mtimes: &Default::default(),
    }, "BUBBLE").unwrap();
    let original = parse_mz_bytes(include_bytes!("../corpus/BUBBLE.EXE")).unwrap();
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
    assert_eq!(expected.iter().zip(&linked.image[..end]).position(|(a,b)| a != b), None);
}
