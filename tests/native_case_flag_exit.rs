#![cfg(not(feature = "python"))]

use tpdecomp_rs::mz::parse_mz_bytes;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01 reproduced these four arms with the case goto inside the
// then-part and the following short jump supplied by the else clause.
fn flag_arm(start: i64, join: i64) -> Engine {
    let exe = parse_mz_bytes(include_bytes!("../corpus/OTCHLAN.EXE")).unwrap();
    let unit = &exe.image[0x13ed0..];
    let code = disassemble_rs(&unit[start as usize..join as usize + 3], start, &Default::default());
    let mut ctx = SpanCtx { body_start: start, body_end: 0x28f0, ..Default::default() };
    ctx.frame_locals.insert(1037, ("Hit".into(), "byte".into()));
    let mut engine = Engine::new(code, ctx, false);
    engine.found.cases.insert(0x1700, (0x1703, 0x28e7, "  case Key of".into(),
        vec![(start - 4, start, join, Some(join), "1".into())], None));
    engine
}

#[test]
fn local_else_owns_only_the_short_skip() {
    for (start, other, join) in [
        (0x1819, 0x186f, 0x1899), (0x18c5, 0x191b, 0x1945),
        (0x1a3b, 0x1a96, 0x1ab2), (0x1e4a, 0x1ea0, 0x1eca),
    ] {
        let mut engine = flag_arm(start, join);
        if join == 0x1ab2 {
            // The outer else owns the instruction at the inner join.
            engine.consumed.insert(engine.by_addr[&join]);
        }
        assert_eq!(engine.attempt_local_if(0), RowVerdict::Commit(2));
        assert_eq!(engine.found.conds[&start], (join, "  if Hit <> 0 then".into(), start + 7));
        assert_eq!(engine.found.elses[&start], (other, join, other - 2));
        assert!(engine.consumed.contains(&engine.by_addr[&(other - 2)]));
        assert!(!engine.consumed.contains(&engine.by_addr[&(other - 5)]));
    }
}

#[test]
fn reject_unrelated_exit_or_shared_else_skip() {
    let mut engine = flag_arm(0x1819, 0x1899);
    engine.found.cases.get_mut(&0x1700).unwrap().1 += 1;
    engine.attempt_local_if(0);
    assert!(engine.found.elses.is_empty());
    let mut engine = flag_arm(0x1819, 0x1899);
    engine.label_addrs.insert(0x186d);
    engine.attempt_local_if(0);
    assert!(engine.found.elses.is_empty());
}
