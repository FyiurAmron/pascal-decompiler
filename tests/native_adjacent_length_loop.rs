#![cfg(not(feature = "python"))]

use tpdecomp_rs::mz::parse_mz_bytes;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01 reproduced the same EXE as the unmodified source
// rebuild with the loop bound temporary removed and I declared Integer.
fn adjacent_loops() -> (Engine, i64) {
    let image = parse_mz_bytes(include_bytes!("../corpus/OTCHLAN.EXE")).unwrap();
    let base = 0x0d57 * 16;
    let code = &image.image[base + 0x1035..base + 0x144e];
    let mut ctx = SpanCtx {
        body_start: 0x1035,
        body_end: 0x144e,
        allow_for: true,
        ..Default::default()
    };
    ctx.frame_locals.insert(1042, ("Text".into(), "string".into()));
    ctx.frame_locals.insert(1568, ("I".into(), "word".into()));
    let engine = Engine::new(disassemble_rs(code, 0x1035, &Default::default()), ctx, false);
    let pos = engine.by_addr[&0x10e6];
    (engine, pos)
}

#[test]
fn counted_loop_exits_can_share_length_load() {
    let (mut engine, pos) = adjacent_loops();
    assert_eq!(engine.jumpers[&0x10e6], [0x10d9, 0x10e1]);
    assert!(matches!(engine.attempt_for_local(pos), RowVerdict::Commit(_)));
    let row = &engine.found.fors[&0x10e6];
    assert_eq!(row.3, "  for I := 1 to Length(Text) do");
    assert_eq!((row.4, row.5, row.6), (Some(1568), true, Some(1580)));
}

#[test]
fn reject_other_origins_and_landings_inside_setup() {
    for target in [0x10e6, 0x10ea] {
        let (mut engine, pos) = adjacent_loops();
        engine.jumpers.entry(target).or_default().push(0x1039);
        assert!(matches!(engine.attempt_for_local(pos), RowVerdict::Next));
    }
}
