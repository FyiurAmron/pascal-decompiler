#![cfg(not(feature = "python"))]

use tpdecomp_rs::mz::parse_mz_bytes;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: with I declared Integer, the rebuilt case arm matched
// the original 52 bytes and the following Copy and Delete still use I.
fn case_arm() -> (Engine, i64) {
    let exe = parse_mz_bytes(include_bytes!("../corpus/OTCHLAN.EXE")).unwrap();
    let mut ctx = SpanCtx {
        body_start: 0x1f3, body_end: 0x28a, allow_for: true, ..Default::default()
    };
    ctx.frame_locals.insert(282, ("S".into(), "string".into()));
    ctx.frame_locals.insert(286, ("I".into(), "word".into()));
    let code = disassemble_rs(&exe.image[0x1f3..0x28a], 0x1f3, &Default::default());
    let mut engine = Engine::new(code, ctx, false);
    let pos = engine.by_addr[&0x1fa];
    engine.consumed.extend(0..pos);
    engine.found.cases.insert(0x1ef, (0x1f3, 0x38e, "  case A0[6] of".into(),
        vec![(0x1f3, 0x1fa, 0x287, Some(0x287), "'l'".into())], None));
    (engine, pos)
}

#[test]
fn selector_enters_length_loop_before_saved_bound() {
    let (mut engine, pos) = case_arm();
    assert_eq!(engine.jumpers[&0x1fa], [0x1f5]);
    assert_eq!(engine.jumpers[&0x22e], [0x20b, 0x222]);
    assert!(matches!(engine.attempt_for_local(pos), RowVerdict::Commit(_)));
    let row = &engine.found.fors[&0x1fa];
    assert_eq!((row.0, row.1, row.2), (0x217, 0x224, 0x22e));
    assert_eq!(row.3, "  for I := 1 to Length(S) do");
    assert_eq!((row.4, row.5, row.6), (Some(286), true, Some(288)));
}

#[test]
fn only_the_case_selector_may_enter_setup() {
    let (mut engine, pos) = case_arm();
    engine.found.cases.clear();
    assert!(matches!(engine.attempt_for_local(pos), RowVerdict::Next));
    for target in [0x1fa, 0x200] {
        let (mut engine, pos) = case_arm();
        engine.jumpers.entry(target).or_default().push(0x22e);
        assert!(matches!(engine.attempt_for_local(pos), RowVerdict::Next));
    }
}
