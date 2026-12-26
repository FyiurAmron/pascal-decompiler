#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01 DELIM.PAS: P(S: string); var I: Integer;
// for I := 1 to Length(S) do if S[I] = ';' then begin
//   { four repetitions of G := 1; ...; G := 6, with G: Word }
// end
fn scan() -> Engine {
    let mut raw = vec![
        0x8a, 0x86, 0, 0xff, 0x30, 0xe4, 0x89, 0x86, 0xfc, 0xfe,
        0xb8, 1, 0, 0x3b, 0x86, 0xfc, 0xfe, 0x7e, 3, 0xe9, 0xb5, 0,
        0x89, 0x86, 0xfe, 0xfe, 0xeb, 4, 0xff, 0x86, 0xfe, 0xfe,
        0x8b, 0xbe, 0xfe, 0xfe, 0x80, 0xbb, 0, 0xff, b';', 0x74, 3, 0xe9, 0x90, 0,
    ];
    for value in (1..=6).cycle().take(24) {
        raw.extend([0xc7, 6, 0x50, 0, value, 0]);
    }
    raw.extend([0x8b, 0x86, 0xfe, 0xfe, 0x3b, 0x86, 0xfc, 0xfe, 0x74, 3, 0xe9, 0x51, 0xff]);
    let mut ctx = SpanCtx { body_end: raw.len() as i64, allow_for: true, ..Default::default() };
    ctx.param_temps.insert(256, "S".into());
    ctx.frame_locals.insert(258, ("I".into(), "integer".into()));
    let mut engine = Engine::new(disassemble_rs(&raw, 0, &Default::default()), ctx, false);
    assert!(matches!(engine.attempt_for_local(0), RowVerdict::Commit(10)));
    engine
}

#[test]
fn delimiter_equality_enters_body() {
    let mut engine = scan();
    assert!(matches!(engine.attempt_str_idx_cmp(10), RowVerdict::Commit(14)));
    assert_eq!(engine.found.conds[&32], (190, "  if S[I] = ';' then".into(), 46));
    assert!(engine.found.gotos.is_empty());
}

#[test]
fn require_matching_counter_and_latch() {
    let mut wrong_index = scan();
    wrong_index.found.fors.get_mut(&0).unwrap().4 = Some(260);
    let mut wrong_tail = scan();
    wrong_tail.found.fors.get_mut(&0).unwrap().1 = 184;
    for mut engine in [wrong_index, wrong_tail] {
        assert!(matches!(engine.attempt_str_idx_cmp(10), RowVerdict::Next));
    }
}
