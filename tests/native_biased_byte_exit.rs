#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01: if T[I + 512] <> 0 then begin Str(I,S); Str(I,U);
// if Flag = 0 then goto 1 end; ... 1:
fn guard(count: i64, inner_skip: u8) -> Engine {
    let mut code = vec![
        0x8a, 0x86, 0xff, 0xfd, 0x30, 0xe4, 5, 0, 2, 0x8b, 0xf8,
        0x80, 0xbd, 0x52, 0, 0, 0x74, 0x42,
    ];
    for hi in [0xfc, 0xfb] {
        code.extend_from_slice(&[
            0x8a, 0x86, 0xff, 0xfd, 0x30, 0xe4, 0x31, 0xd2, 0x52, 0x50, 0x31, 0xc0, 0x50,
            0x8d, 0xbe, 0xfe, hi, 0x16, 0x57, 0xb8, 0xff, 0, 0x50, 0x9a, 0x66, 8, 0x1c, 0,
        ]);
    }
    code.extend_from_slice(&[0x80, 0xbe, 0xfe, 0xfd, 0, 0x75, inner_skip, 0xe9, 0xe8, 0]);
    code.resize(code.len() + 0xe8, 0x90);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(513, ("I".into(), "byte".into()));
    ctx.variables.insert(0x52, ("T".into(), "table".into()));
    ctx.table_layouts.insert(0x52, (count, 1, "byte".into(), None));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn biased_byte_guard_keeps_inner_goto() {
    let mut e = guard(768, 3);
    assert!(matches!(e.attempt_byte_table_if(0), RowVerdict::Commit(6)));
    assert_eq!(e.found.conds[&0], (84, "  if T[I + 512] <> 0 then".into(), 18));
    assert!(!e.consumed.contains(&6));
}

#[test]
fn biased_byte_guard_requires_full_range_and_shared_join() {
    for mut e in [guard(767, 3), guard(768, 4)] {
        assert!(matches!(e.attempt_byte_table_if(0), RowVerdict::Next));
    }
}
