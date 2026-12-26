#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: for I := 1 to 200 do if B <> 0 then begin Inc(V) x 35 end.
fn example() -> Engine {
    let mut code = vec![
        0xc7, 0x86, 0xfe, 0xfe, 1, 0, 0xeb, 4, 0xff, 0x86, 0xfe, 0xfe,
        0x80, 0xbe, 0xfd, 0xfe, 0, 0x75, 3, 0xe9, 140, 0,
    ];
    code.extend([0xfe, 0x86, 0xfc, 0xfe].repeat(35));
    code.extend([0x81, 0xbe, 0xfe, 0xfe, 200, 0, 0x74, 3, 0xe9, 0x5b, 0xff]);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(259, ("B".into(), "byte".into()));
    let mut e = Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false);
    e.found.fors.insert(0, (12, 162, 173, "  for I := 1 to 200 do".into(), Some(258), true, None));
    e.consumed.extend(41..44);
    e
}

#[test]
fn long_flag_can_share_the_counter_comparison() {
    let mut e = example();
    e.jumpers.get_mut(&162).unwrap().push(154);
    assert!(matches!(e.attempt_local_if(3), RowVerdict::Commit(6)));
    assert_eq!(e.found.conds[&12], (162, "  if B <> 0 then".into(), 22));
    assert!(!e.consumed.contains(&6));
}

#[test]
fn long_flag_requires_the_recorded_tail() {
    let mut e = example();
    e.found.fors.clear();
    e.attempt_local_if(3);
    assert!(!e.found.conds.contains_key(&12));
}
