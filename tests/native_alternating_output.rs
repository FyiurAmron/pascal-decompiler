#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::HelperMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01 ALT: if Flag <> 0 then WriteLn('aa') else Write('bb');
// Boolean(Flag) := not Boolean(Flag)
fn example(toggle: u8, close: u8) -> Engine {
    let code = [
        0x80, 0x7e, 0xff, 0, 0x74, 0x1e,
        0xbf, 0x52, 1, 0x1e, 0x57, 0xbf, 0, 0, 0x0e, 0x57, 0x31, 0xc0, 0x50,
        0x9a, 0x70, 6, 9, 0, 0x9a, 0xdd, 5, 9, 0, 0x9a, 0x91, 2, 9, 0,
        0xeb, 0x1c,
        0xbf, 0x52, 1, 0x1e, 0x57, 0xbf, 3, 0, 0x0e, 0x57, 0x31, 0xc0, 0x50,
        0x9a, 0x70, 6, 9, 0, 0x9a, close, 5, 9, 0, 0x9a, 0x91, 2, 9, 0,
        0x80, 0x7e, toggle, 0, 0xb0, 0, 0x75, 1, 0x40, 0x88, 0x46, toggle,
    ];
    let ctx = SpanCtx {
        body_end: code.len() as i64,
        system_seg: Some(9),
        rtl_safe: true,
        frame_locals: [(1, ("Flag".into(), "byte".into())), (2, ("Other".into(), "byte".into()))].into(),
        helpers: [(0x670, "text_write_str"), (0x5dd, "text_writeln"),
                  (0x5fe, "text_write_close"), (0x291, "io_check")].into_iter()
            .map(|(off, name)| (off, HelperMirror {
                name: name.into(), pops: 0, framed: false, note: String::new(),
            })).collect(),
        ..Default::default()
    };
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn alternating_output_keeps_both_writes_for_the_statement_scanner() {
    let mut engine = example(0xff, 0xfe);
    assert!(matches!(engine.attempt_local_if(0), RowVerdict::Commit(2)));
    assert_eq!(engine.found.conds[&0], (64, "  if Flag <> 0 then".into(), 6));
    assert_eq!(engine.found.elses[&0], (36, 64, 34));
    assert_eq!(engine.consumed.len(), 3);
    assert!(engine.found.order.is_empty());
}

#[test]
fn alternating_output_requires_trusted_rtl_helpers() {
    let Engine { insns, mut ctx, .. } = example(0xff, 0xfe);
    ctx.rtl_safe = false;
    let mut engine = Engine::new(insns, ctx, false);
    let _ = engine.attempt_local_if(0);
    assert!(!engine.found.elses.contains_key(&0));
}

#[test]
fn alternating_output_requires_matching_flag_and_distinct_write_tails() {
    let mut jumped = example(0xff, 0xfe);
    jumped.jumpers.insert(34, vec![100]);
    for mut engine in [jumped, example(0xfe, 0xfe), example(0xff, 0xdd)] {
        let _ = engine.attempt_local_if(0);
        assert!(!engine.found.elses.contains_key(&0));
    }
}
