#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Shortened TPD0D57 loop: the string parameter has a local copy.
// The last body statement skips the counter reload only on equality.
fn scan() -> Engine {
    let code = [
        0x8a, 0x86, 0, 0xff, 0x30, 0xe4, 0x89, 0x86, 0xfc, 0xfe,
        0xb8, 1, 0, 0x3b, 0x86, 0xfc, 0xfe, 0x7f, 0x23,
        0x89, 0x86, 0xfe, 0xfe, 0xeb, 4, 0xff, 0x86, 0xfe, 0xfe,
        0x31, 0xc0, 0x89, 0x86, 0xfe, 0xfe,
        0x80, 0xbe, 0, 0xff, 0, 0x75, 2, 0xeb, 10,
        0x8b, 0x86, 0xfe, 0xfe, 0x3b, 0x86, 0xfc, 0xfe, 0x75, 0xe3,
    ];
    let mut ctx = SpanCtx { body_end: code.len() as i64, allow_for: true, ..Default::default() };
    ctx.param_temps.insert(256, "S".into());
    ctx.frame_locals.insert(258, ("I".into(), "integer".into()));
    let mut engine = Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false);
    assert!(matches!(engine.attempt_for_local(0), RowVerdict::Commit(9)));
    engine
}

#[test]
fn empty_string_break_at_final_loop_latch() {
    let mut engine = scan();
    assert!(matches!(engine.attempt_local_if(11), RowVerdict::Commit(14)));
    assert_eq!(engine.found.flats[&35], (44, vec!["  if S = '' then Break;".to_string()]));
}

#[test]
fn epilogue_alone_does_not_prove_break() {
    let mut missing = scan();
    missing.found.fors.clear();
    let mut earlier = scan();
    earlier.found.fors.get_mut(&0).unwrap().2 = 52;
    let mut shared = scan();
    shared.jumpers.insert(42, vec![29]);
    for mut engine in [missing, earlier, shared] {
        assert!(matches!(engine.attempt_local_if(11), RowVerdict::Next));
    }
}
