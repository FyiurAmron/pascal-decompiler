#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn example(bytes: &[u8], depth: i64) -> Engine {
    let mut ctx = SpanCtx { body_end: bytes.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(depth, ("I".into(), "byte".into()));
    Engine::new(disassemble_rs(bytes, 0, &Default::default()), ctx, false)
}

// TPC 7.01: case I of 1..8 as separate labels, each assigning a
// different literal to a string[12]. The first two exits exceed rel8.
#[test]
fn local_byte_case_handles_mixed_exit_widths() {
    let mut code = vec![0x8a, 0x46, 0xff];
    let exits: [&[u8]; 8] = [
        &[0xe9, 0xae, 0], &[0xe9, 0x94, 0], &[0xeb, 0x7b], &[0xeb, 0x62],
        &[0xeb, 0x49], &[0xeb, 0x30], &[0xeb, 0x17], &[],
    ];
    for (i, literal) in [0, 4, 8, 14, 19, 24, 28, 34].into_iter().enumerate() {
        code.extend_from_slice(&[
            0x3c, i as u8 + 1, 0x75, 19 + exits[i].len() as u8,
            0xbf, literal, 0, 0x0e, 0x57, 0x8d, 0x7e, 0xf2, 0x16, 0x57,
            0xb8, 12, 0, 0x50, 0x9a, 0xb3, 4, 0x1b, 0,
        ]);
        code.extend_from_slice(exits[i]);
    }
    let mut engine = example(&code, 1);
    assert!(matches!(engine.attempt_case(0), RowVerdict::Commit(1)));
    let (first, end, header, arms, otherwise) = &engine.found.cases[&0];
    assert_eq!((*first, *end, header.as_str(), *otherwise), (3, 203, "  case I of", None));
    assert_eq!(arms.len(), 8);
    for (i, arm) in arms.iter().enumerate() {
        assert_eq!(arm.4, (i + 1).to_string());
        assert_eq!(arm.3.is_some(), i < 7);
        assert!(!engine.consumed.contains(&engine.by_addr[&arm.1]));
    }
}

// TPC 7.01: a Byte below a string and a Byte, then a string[10].
// The selector and all three destinations have 16-bit displacements.
const DEEP: &[u8] = &[
    0x8a, 0x86, 0xfe, 0xfe,
    0x3c, 0, 0x75, 0x16, 0xbf, 0x11, 1, 0x0e, 0x57, 0x8d, 0xbe, 0xf2, 0xfe,
    0x16, 0x57, 0xb8, 10, 0, 0x50, 0x9a, 0xb3, 4, 0x1b, 0, 0xeb, 0x32,
    0x3c, 1, 0x75, 0x16, 0xbf, 0x15, 1, 0x0e, 0x57, 0x8d, 0xbe, 0xf2, 0xfe,
    0x16, 0x57, 0xb8, 10, 0, 0x50, 0x9a, 0xb3, 4, 0x1b, 0, 0xeb, 0x18,
    0x3c, 2, 0x75, 0x14, 0xbf, 0x1b, 1, 0x0e, 0x57, 0x8d, 0xbe, 0xf2, 0xfe,
    0x16, 0x57, 0xb8, 10, 0, 0x50, 0x9a, 0xb3, 4, 0x1b, 0,
];

#[test]
fn deep_byte_case_requires_shared_exit_and_distinct_keys() {
    let mut engine = example(DEEP, 258);
    assert!(matches!(engine.attempt_case(0), RowVerdict::Commit(1)));
    let arms = &engine.found.cases[&0].3;
    assert_eq!(arms.iter().map(|a| a.4.as_str()).collect::<Vec<_>>(), ["0", "1", "2"]);
    for (at, value) in [(31, 0), (55, 22)] {
        let mut bad = DEEP.to_vec();
        bad[at] = value;
        assert!(matches!(example(&bad, 258).attempt_case(0), RowVerdict::Next));
    }
    let mut lone = DEEP[..4].to_vec();
    lone.extend_from_slice(&DEEP[56..]);
    lone.push(0x90);
    assert!(matches!(example(&lone, 258).attempt_case(0), RowVerdict::Next));
}
