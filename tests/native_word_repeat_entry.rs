#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;
use tpdecomp_rs::span_text::{structure_span, SpanOp};

// TPC 7.01: a sentinel in an earlier loop jumps to Again. Retain the
// short transfer and the following repeat's bytes, shortening the gap.
// repeat Again: I := I + 1; ReadLn(F, V) until I = N
fn example(distance: u8) -> Engine {
    let code = [
        0xeb, distance, 0x90,
        0x8b, 0x86, 0xfe, 0xfe, 0x40, 0x89, 0x86, 0xfe, 0xfe,
        0xbf, 0x52, 0, 0x1e, 0x57, 0xc4, 0x7e, 6, 6, 0x57, 0xb8, 0xff, 0, 0x50,
        0x9a, 0x35, 6, 12, 0, 0x9a, 0x9d, 5, 12, 0, 0x9a, 0x91, 2, 12, 0,
        0x8b, 0x86, 0xfe, 0xfe, 0x3b, 0x46, 12, 0x75, 0xd1,
    ];
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(258, ("I".into(), "word".into()));
    ctx.slots.push(ParamSlotMirror {
        offset: 12, size: 2, typename: "Word".into(), capacity: None,
        is_var: false, is_link: false, is_result: false,
    });
    let mut e = Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false);
    e.found.flats.insert(3, (12, vec!["  I := I + 1;".into()]));
    e.consumed.extend(2..5);
    e
}

#[test]
fn repeat_preserves_earlier_sentinel_label() {
    let mut e = example(1);
    let test = e.by_addr[&41];
    assert!(matches!(e.attempt_local_repeat(test), RowVerdict::Commit(_)));
    assert_eq!(e.found.repeats[&41], (3, 50, "  until I = A0;".into()));
    let text = structure_span(&e.insns, &e.found, 0, 50).unwrap();
    assert!(text.live.contains_key(&3));
    assert!(text.operations.iter().any(|op| matches!(op, SpanOp::Line(l) if l.defines == Some(3))));
}

#[test]
fn repeat_rejects_entry_at_read_or_relocated_jump() {
    let mut mid = example(10);
    let mut reloc = example(1);
    reloc.insns[0].reloc = true;
    for mut e in [mid, reloc] {
        let test = e.by_addr[&41];
        assert!(matches!(e.attempt_local_repeat(test), RowVerdict::Next));
    }
}
