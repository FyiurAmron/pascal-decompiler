#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::RecordLayoutMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: I is a Byte after a local string; Keys is zero-based,
// Items one-based. Short skip over a near goto, target rebased.
fn guard(byte: bool, jcc: u8) -> Engine {
    let mut code = vec![
        0x8a, 0x86, 0xff, 0xfe, 0x30, 0xe4, 0x8b, 0xf8, 0xd1, 0xe7, 0xd1, 0xe7,
    ];
    if byte {
        code.extend([0x8b, 0x85, 0x54, 0, 5, 0xe8, 3, 0x8b, 0xf8, 0x80, 0xbd, 0xa2, 1, 0]);
    } else {
        code.extend([0xb8, 15, 0, 0xf7, 0xa5, 0x54, 0, 0x8b, 0xf8, 0x83, 0xbd, 0x67, 0, 0]);
    }
    code.extend([jcc, 3, 0xe9, 0x80, 0]);
    code.resize(160, 0x90);
    let mut ctx = SpanCtx { body_end: 160, ..Default::default() };
    ctx.frame_locals.insert(257, ("I".into(), "byte".into()));
    for (base, name, stride, lo, offset) in [(0x52, "Keys", 4, 0, 2), (0x76, "Items", 15, 1, 0)] {
        ctx.variables.insert(base, (name.into(), "record".into()));
        ctx.record_layouts.insert(base, RecordLayoutMirror {
            count: 9, stride, lo, fields: vec![(offset, "integer".into(), None)],
        });
    }
    ctx.variables.insert(0x1a2, ("Flags".into(), "table".into()));
    ctx.table_layouts.insert(0x1a2, (2001, 1, "byte".into(), None));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn nested_zero_tests_preserve_branch_direction() {
    let mut byte = guard(true, 0x75);
    assert!(matches!(byte.attempt_ifield_byte_goto(0), RowVerdict::Commit(11)));
    assert_eq!(byte.found.gotos[&0].1, "  if Flags[Keys[I].F0002 + 1000] = 0 then goto L009F;");
    for (jcc, op) in [(0x7c, ">="), (0x7d, "<")] {
        let mut word = guard(false, jcc);
        assert!(matches!(word.attempt_ifield_word_goto(0), RowVerdict::Commit(11)));
        assert_eq!(word.found.gotos[&0].1,
            format!("  if Items[Keys[I].F0002].F0000 {op} 0 then goto L009F;"));
    }
}

#[test]
fn nested_guard_needs_both_layouts_and_private_index_code() {
    let mut byte = guard(true, 0x75);
    byte.ctx.table_layouts.clear();
    assert!(matches!(byte.attempt_ifield_byte_goto(0), RowVerdict::Next));
    let mut word = guard(false, 0x7c);
    word.ctx.record_layouts.clear();
    assert!(matches!(word.attempt_ifield_word_goto(0), RowVerdict::Next));
    let mut word = guard(false, 0x7d);
    word.jumpers.insert(word.insns[6].addr, vec![120]);
    assert!(matches!(word.attempt_ifield_word_goto(0), RowVerdict::Next));
}
