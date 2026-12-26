#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: goto Done; ... if Length(S) = I then ...; Done:
// Rebased from the TPD0D57 unit, with a one-byte body.
fn example(entry: u8, skip: u8, kind: &str) -> Engine {
    let code = [
        0x74, entry, // alternate entry at the load, or inside the test
        0xeb, skip, // jump to Done
        0xa0, 0x34, 0x12, 0x30, 0xe4, // zero-extend S[0]
        0x3b, 0x86, 0xfe, 0xfe, // cmp ax,[bp-258]
        0x75, 1, 0x90, 0x90,
    ];
    let mut ctx = SpanCtx {
        body_end: code.len() as i64,
        prefix: "U.".into(),
        ..Default::default()
    };
    ctx.variables.insert(0x1234, ("S".into(), kind.into()));
    ctx.frame_locals.insert(258, ("I".into(), "integer".into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn skip_and_length_test_keep_distinct_entries_and_one_join() {
    for kind in ["integer", "word"] {
        let mut engine = example(2, 12, "string");
        engine.ctx.frame_locals.get_mut(&258).unwrap().1 = kind.into();
        assert!(matches!(engine.attempt_len_if(1), RowVerdict::Commit(6)));
        assert_eq!(engine.found.gotos[&2], (16, "  goto L0010;".into(), 4));
        assert_eq!(engine.found.conds[&4], (16, "  if Length(U.S) = I then".into(), 15));
        assert_eq!(engine.consumed.len(), 5);
    }
}

#[test]
fn skipped_length_declines_without_consuming_the_jump() {
    for mut engine in [
        example(2, 11, "string"), // different join
        example(5, 12, "string"), // branch to XOR AH,AH
        example(2, 12, "byte"),
    ] {
        assert!(matches!(engine.attempt_len_if(1), RowVerdict::Next));
        assert!(engine.consumed.is_empty());
        assert!(engine.found.gotos.is_empty());
        assert!(engine.found.conds.is_empty());
    }
}
