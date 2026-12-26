#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: if A <> 0 then begin Act(1); if B <> 0 then Act(2)
// end else Act(3); if A <> 0 then Act(4) else Act(5).
fn flags() -> Engine {
    let code = [
        0x80, 0xbe, 0xff, 0xfe, 0, 0x74, 23,
        0xb8, 1, 0, 0x50, 0xe8, 0xb7, 0xff,
        0x80, 0xbe, 0xfe, 0xfe, 0, 0x74, 7,
        0xb8, 2, 0, 0x50, 0xe8, 0xa9, 0xff, 0xeb, 7,
        0xb8, 3, 0, 0x50, 0xe8, 0xa0, 0xff,
        0x80, 0xbe, 0xff, 0xfe, 0, 0x74, 9,
        0xb8, 4, 0, 0x50, 0xe8, 0x92, 0xff, 0xeb, 7,
        0xb8, 5, 0, 0x50, 0xe8, 0x89, 0xff,
    ];
    let mut ctx = SpanCtx { compose: true, body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(257, ("A".into(), "byte".into()));
    ctx.frame_locals.insert(258, ("B".into(), "byte".into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn nested_flag_ends_at_the_else_skip() {
    let mut e = flags();
    assert!(matches!(e.attempt_local_if(0), RowVerdict::Commit(2)));
    assert_eq!(e.found.elses[&0], (30, 37, 28));
    assert!(matches!(e.attempt_local_if(5), RowVerdict::Commit(7)));
    assert_eq!(e.found.conds[&14], (28, "  if B <> 0 then".into(), 21));
    assert!(matches!(e.attempt_local_if(14), RowVerdict::Commit(16)));
    assert_eq!(e.found.elses[&37], (53, 60, 51));
}

#[test]
fn outside_entry_to_else_prevents_claiming_the_skip() {
    let mut e = flags();
    e.jumpers.entry(30).or_default().push(37);
    e.attempt_local_if(0);
    assert!(e.found.elses.is_empty());
    assert!(!e.consumed.contains(&10));
}
