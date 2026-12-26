#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};

#[test]
fn retry_a_parameterless_byte_result_only_on_a_closed_back_edge() {
    let mut ctx = SpanCtx {
        g_plus: true, body_start: 16, body_end: 23, spans: vec![0, 12], ..Default::default()
    };
    ctx.params.insert(0, vec![]);
    ctx.results.insert(0, "Boolean".into());
    let code = b"\xe8\xed\xff\x3c\xaa\x75\xf9";
    let mut e = Engine::new(tpdecomp_rs::s6::disassemble_rs(code, 16, &Default::default()), ctx, false);
    e.insns[2].branch_target = Some(19);
    assert_ne!(e.attempt_near_call(0), RowVerdict::Commit(3));
    e.insns[2].branch_target = Some(16);
    assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(3));
    assert_eq!(e.found.flats[&16].1, ["  repeat until Byte(P0000) = 170;"]);
}
