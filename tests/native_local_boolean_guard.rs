#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::{ParamSlotMirror, RecordLayoutMirror};
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: two "if Flag <> 0 then Exit" statements precede
// "if (Flag = 0) and not A1 then begin T[I].X := A0; T[I].Y := 0; Exit end".
fn example(branch: u8) -> Engine {
    let mut code = vec![
        0x80, 0x7e, 0xfd, 0, 0x74, 3, 0xe9, 0xb3, 0,
        0x80, 0x7e, 0xfc, 0, 0x74, 3, 0xe9, 0xaa, 0,
        0x80, 0x7e, 0xfd, 0, 0x75, 0x2b, 0x80, 0x7e, 6, 0, branch, 0x25,
        0x8b, 0x56, 8, 0x8a, 0x46, 0xff, 0x30, 0xe4, 0x8b, 0xf8,
        0xd1, 0xe7, 0xd1, 0xe7, 0x89, 0x95, 0x50, 0,
        0x8a, 0x46, 0xff, 0x30, 0xe4, 0x8b, 0xf8, 0xd1, 0xe7, 0xd1, 0xe7,
        0x31, 0xc0, 0x89, 0x85, 0x52, 0, 0xeb, 0x79,
    ];
    code.resize(188, 0x90);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    for (offset, kind) in [(8, "Word"), (6, "Boolean")] {
        ctx.slots.push(ParamSlotMirror {
            offset, size: 2, typename: kind.into(), is_var: false,
            capacity: None, is_link: false, is_result: false,
        });
    }
    for (depth, name) in [(1, "I"), (3, "F"), (4, "G")] {
        ctx.frame_locals.insert(depth, (name.into(), "byte".into()));
    }
    ctx.variables.insert(0x50, ("T".into(), "record".into()));
    ctx.record_layouts.insert(0x50, RecordLayoutMirror {
        count: 9, stride: 4, lo: 0,
        fields: vec![(0, "integer".into(), None), (2, "integer".into(), None)],
    });
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn local_exits_and_boolean_guard_preserve_the_store() {
    for (branch, term) in [(0x75, "not A1"), (0x74, "A1")] {
        let mut engine = example(branch);
        assert!(matches!(engine.attempt_local_if(0), RowVerdict::Commit(3)));
        assert!(matches!(engine.attempt_local_if(3), RowVerdict::Commit(6)));
        assert_eq!(engine.found.gotos[&0].1, "  if F <> 0 then Exit;");
        assert_eq!(engine.found.gotos[&9].1, "  if G <> 0 then Exit;");
        assert!(matches!(engine.attempt_local_if(6), RowVerdict::Commit(10)));
        assert_eq!(engine.found.conds[&18], (67, format!("  if (F = 0) and {term} then"), 30));
        assert!(matches!(engine.attempt_ifield_word_read(10), RowVerdict::Commit(17)));
        assert_eq!(engine.found.flats[&30], (48, vec!["  T[I].F0000 := A0;".to_string()]));
    }
}

#[test]
fn guard_and_store_require_value_slots_and_closed_spans() {
    let mut engine = example(0x75);
    engine.ctx.slots[1].typename = "Byte".into();
    assert!(!matches!(engine.attempt_local_if(6), RowVerdict::Commit(10)));
    engine.ctx.slots[0].is_var = true;
    assert!(matches!(engine.attempt_ifield_word_read(10), RowVerdict::Next));
    let mut engine = example(0x74);
    engine.jumpers.insert(33, vec![120]);
    assert!(matches!(engine.attempt_ifield_word_read(10), RowVerdict::Next));
}
