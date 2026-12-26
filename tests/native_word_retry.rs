#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: if I <> Bound then goto Again;
// if Retry <> 0 then begin I := 45; Bound := 45; Retry := 0; goto Again end;
// Replace the long loop body with padding and rebase both transfers.
fn example(forward: bool) -> Engine {
    let mut code = vec![0x90; 256];
    code.extend_from_slice(&[
        0x8b, 0x86, 0xfe, 0xfd, 0x3b, 0x86, 0xfc, 0xfd, 0x74, 3, 0xe9, 0xf3, 0xfe,
        0x80, 0xbe, 0xfb, 0xfd, 0, 0x74, 20,
        0xc7, 0x86, 0xfe, 0xfd, 45, 0, 0xc7, 0x86, 0xfc, 0xfd, 45, 0,
        0xc6, 0x86, 0xfb, 0xfd, 0, 0xe9, 0xd8, 0xfe, 0x90,
    ]);
    if forward {
        code[267..269].copy_from_slice(&128i16.to_le_bytes());
        code.resize(398, 0x90);
    }
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    for (depth, name, kind) in [(514, "I", "word"), (516, "Bound", "word"), (517, "Retry", "byte")] {
        ctx.frame_locals.insert(depth, (name.into(), kind.into()));
    }
    let mut engine = Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false);
    engine.found.flats.insert(0, (1, vec!["  Inc(I);".into()]));
    engine
}

#[test]
fn word_comparison_and_retry_have_separate_headers() {
    let mut engine = example(false);
    assert!(matches!(engine.attempt_local_if(256), RowVerdict::Commit(260)));
    assert_eq!(engine.found.gotos[&256], (0, "  if I <> Bound then goto L0000;".into(), 269));
    assert!(matches!(engine.attempt_local_if(260), RowVerdict::Commit(262)));
    assert_eq!(engine.found.conds[&269], (296, "  if Retry <> 0 then".into(), 276));
    assert!(!engine.consumed.contains(&262));
    let mut forward = example(true);
    assert!(matches!(forward.attempt_local_if(256), RowVerdict::Commit(260)));
    assert_eq!(forward.found.gotos[&256].0, 397);
}

#[test]
fn word_retry_declines_wrong_width_and_interior_labels() {
    let mut engine = example(false);
    engine.ctx.frame_locals.get_mut(&516).unwrap().1 = "byte".into();
    assert!(matches!(engine.attempt_local_if(256), RowVerdict::Next));
    engine.label_addrs.insert(276);
    assert!(matches!(engine.attempt_local_if(260), RowVerdict::Next));
}
