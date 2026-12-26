#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01, after a string local and four Words I, L, H, X:
// Again: for Integer(I) := L to H do begin
//   if I = X then goto Finish; { 40 Inc(X) statements } Finish:
// end; if X = 0 then goto Again
fn scan() -> Engine {
    let mut code = vec![
        0x8b, 0x86, 0xfa, 0xfe, 0x89, 0x86, 0xf6, 0xfe,
        0x8b, 0x86, 0xfc, 0xfe, 0x3b, 0x86, 0xf6, 0xfe, 0x7e, 3, 0xe9, 0xc4, 0,
        0x89, 0x86, 0xfe, 0xfe, 0xeb, 4, 0xff, 0x86, 0xfe, 0xfe,
        0x8b, 0x86, 0xfe, 0xfe, 0x3b, 0x86, 0xf8, 0xfe, 0x75, 3, 0xe9, 0xa0, 0,
    ];
    for _ in 0..40 {
        code.extend([0xff, 0x86, 0xf8, 0xfe]);
    }
    code.extend([
        0x8b, 0x86, 0xfe, 0xfe, 0x3b, 0x86, 0xf6, 0xfe, 0x74, 3, 0xe9, 0x42, 0xff,
        0x83, 0xbe, 0xf8, 0xfe, 0, 0x75, 3, 0xe9, 0x1d, 0xff,
    ]);
    let mut ctx = SpanCtx {
        allow_for: true, sub_sp: 266, body_end: code.len() as i64, ..Default::default()
    };
    for (depth, name) in [(258, "I"), (260, "L"), (262, "H"), (264, "X")] {
        ctx.frame_locals.insert(depth, (name.into(), "word".into()));
    }
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn variable_word_bounds_preserve_signed_guard_and_retry() {
    let mut engine = scan();
    assert!(matches!(engine.attempt_for_local(0), RowVerdict::Commit(9)));
    let row = &engine.found.fors[&0];
    assert_eq!((row.0, row.1, row.2), (31, 204, 217));
    assert_eq!(row.3, "  for Integer(I) := L to H do");
    assert_eq!((row.4, row.5, row.6), (Some(258), false, Some(266)));
}

#[test]
fn variable_word_bounds_require_private_temp_and_closed_control() {
    let mut engine = scan();
    engine.ctx.sub_sp += 2;
    assert!(matches!(engine.attempt_for_local(0), RowVerdict::Next));
    let mut engine = scan();
    engine.jumpers.insert(8, vec![224]);
    assert!(matches!(engine.attempt_for_local(0), RowVerdict::Next));
}
