#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

#[test]
fn second_transfer_requires_a_shared_join_and_a_converted_predecessor() {
    // JE join; NOP; JMP exit; JMP join; NOP; join: NOP; exit:
    let code = [0x74, 6, 0x90, 0xeb, 4, 0xeb, 1, 0x90, 0x90];
    let mut engine = Engine::new(disassemble_rs(&code, 0, &Default::default()),
        SpanCtx { body_end: 9, ..Default::default() }, false);
    assert!(matches!(engine.attempt_bare_goto(3), RowVerdict::Next));
    assert!(matches!(engine.attempt_bare_goto(2), RowVerdict::Commit(3)));
    engine.jumpers.insert(8, vec![5]);
    assert!(matches!(engine.attempt_bare_goto(3), RowVerdict::Next));
    engine.jumpers.insert(8, vec![0, 5]);
    assert!(matches!(engine.attempt_bare_goto(3), RowVerdict::Commit(4)));
    assert_eq!(engine.found.gotos[&5], (8, "  goto L0008;".to_string(), 7));
}
