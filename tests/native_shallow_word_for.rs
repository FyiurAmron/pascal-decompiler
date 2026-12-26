#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn example(code: &[u8], depth: i64) -> Engine {
    let mut ctx = SpanCtx { body_end: code.len() as i64, allow_for: true, ..Default::default() };
    ctx.frame_locals.insert(depth, ("I".into(), "word".into()));
    Engine::new(disassemble_rs(code, 0, &Default::default()), ctx, false)
}

// TPC 7.01: for I := 1 to 700 do W[I] := I.
const FILL: &[u8] = &[
    0xc7, 0x46, 0xfe, 1, 0, 0xeb, 3, 0xff, 0x46, 0xfe,
    0x8b, 0x46, 0xfe, 0x8b, 0x7e, 0xfe, 0xd1, 0xe7, 0x89, 0x85, 0x9e, 0x0c,
    0x81, 0x7e, 0xfe, 0xbc, 2, 0x75, 0xea,
];

#[test]
fn identity_fill_claims_only_the_loop_control() {
    let mut engine = example(FILL, 2);
    assert!(matches!(engine.attempt_for_local(0), RowVerdict::Commit(3)));
    let row = &engine.found.fors[&0];
    assert_eq!((row.0, row.1, row.2), (10, 22, 29));
    assert_eq!(row.3, "  for I := 1 to 700 do");
    assert_eq!(engine.consumed, [0, 1, 2, 7, 8].into_iter().collect());
}

#[test]
fn inner_word_loop_allows_a_clamp_join_and_outer_repeat() {
    // TPC 7.01: repeat for I := 1 to 200 do begin ... end until F.
    let mut code = vec![0xc7, 0x46, 0xf6, 1, 0, 0xeb, 3, 0xff, 0x46, 0xf6];
    let index = [0xb8, 15, 0, 0xf7, 0x66, 0xf6, 0x8b, 0xf8];
    code.extend(index);
    code.extend([0x8b, 0x85, 0x41, 0, 5, 7, 0, 0x8b, 0xc8]);
    code.extend(index);
    code.extend([0x89, 0x8d, 0x41, 0]);
    for compare in [true, false] {
        code.extend(index);
        code.extend([0xb8, 20, 0, 0xf7, 0xa5, 0x43, 0, 0x8b, 0xc8]);
        code.extend(index);
        if compare {
            code.extend([0x8b, 0x85, 0x41, 0, 0x3b, 0xc1, 0x7e, 0x1d]);
        } else {
            code.extend([0x89, 0x8d, 0x41, 0]);
        }
    }
    code.extend([0x81, 0x7e, 0xf6, 200, 0, 0x75, 0x9b, 0x80, 0x3e, 0x18, 0x12, 0, 0x74, 0x8d]);
    let mut engine = example(&code, 10);
    assert!(matches!(engine.attempt_for_local(0), RowVerdict::Commit(3)));
    let row = &engine.found.fors[&0];
    assert_eq!((row.0, row.1, row.2), (10, 101, 108));
    assert_eq!(row.3, "  for I := 1 to 200 do");
    assert!(!engine.consumed.contains(&(engine.insns.len() as i64 - 1)));
}

#[test]
fn reject_counter_writes_mismatched_comparison_and_external_entry() {
    for (offset, value) in [(10, 0x89), (24, 0xfc)] {
        let mut code = FILL.to_vec();
        code[offset] = value;
        assert!(matches!(example(&code, 2).attempt_for_local(0), RowVerdict::Next));
    }
    let mut engine = example(FILL, 2);
    engine.jumpers.entry(22).or_default().push(99);
    assert!(matches!(engine.attempt_for_local(0), RowVerdict::Next));
}
