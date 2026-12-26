#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: A2 := 1; Continue skips A2 := 0 and the loop exit.
fn comparison(start: usize) -> Engine {
    let exe = tpdecomp_rs::mz::parse_mz_bytes(include_bytes!("../corpus/OTCHLAN.EXE")).unwrap();
    let unit = &exe.image[0x0d57 * 16..];
    let code = &unit[start..start + 0x4b];
    let mut ctx = SpanCtx { body_end: code.len() as i64, allow_for: true, ..Default::default() };
    ctx.frame_locals.insert(514, ("I".into(), "integer".into()));
    ctx.param_temps.insert(256, "A".into());
    ctx.param_temps.insert(512, "B".into());
    let mut engine = Engine::new(disassemble_rs(code, 0, &Default::default()), ctx, false);
    assert!(matches!(engine.attempt_for_local(0), RowVerdict::Commit(9)));
    assert!(matches!(engine.attempt_str_idx_cmp(9), RowVerdict::Commit(14)));
    engine
}

#[test]
fn match_continues_at_counted_loop_test() {
    for start in [0x5b80, 0x5bec] {
        let mut engine = comparison(start);
        assert!(matches!(engine.attempt_bare_goto(16), RowVerdict::Commit(17)));
        assert_eq!(engine.found.flats[&engine.insns[16].addr].1, vec!["  Continue;"]);
    }
}

#[test]
fn continue_requires_same_flag_and_loop() {
    for (n, mut engine) in [comparison(0x5b80), comparison(0x5bec)].into_iter().enumerate() {
        if n == 0 {
            engine.insns[17].raw[2] += 2;
        } else {
            engine.found.fors.clear();
        }
        assert!(matches!(engine.attempt_bare_goto(16), RowVerdict::Commit(17)));
        assert!(!engine.found.flats.contains_key(&engine.insns[16].addr));
    }
}
