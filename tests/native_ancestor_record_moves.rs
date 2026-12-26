#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

const SETUP: [u8; 7] = [0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 12];

fn nested(body: &[u8]) -> Engine {
    let code = [SETUP.as_slice(), body].concat();
    let mut ctx = SpanCtx {
        g_plus: true, spans: vec![0, 100], body_end: code.len() as i64,
        ..Default::default()
    };
    ctx.nested_owners.insert(0, 100);
    ctx.slots.push(ParamSlotMirror {
        offset: 4, size: 2, is_var: false, typename: "Word".into(),
        capacity: None, is_link: true, is_result: false,
    });
    ctx.params.insert(100, vec![ParamSlotMirror {
        offset: 12, size: 4, is_var: true, typename: "Byte".into(),
        capacity: None, is_link: false, is_result: false,
    }]);
    ctx.frame_locals.insert(2, ("L2".into(), "byte".into()));
    ctx.frame_locals.insert(3, ("L3".into(), "byte".into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

// Static TPC 7.0 /B /GD: d08 TPD0176.PAS P3941, P3C58 and P6CB2.
#[test]
fn owner_word_copies_share_the_les() {
    let mut e = nested(&[
        0x26, 0x8b, 0x85, 0xf0, 2, 0x26, 0x89, 0x85, 0xf4, 2,
        0x26, 0x8b, 0x85, 0xf2, 2, 0x26, 0x89, 0x85, 0xf6, 2,
        0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 12,
    ]);
    assert!(matches!(e.attempt_far_store(0), RowVerdict::Commit(6)));
    assert_eq!(e.found.flats[&0].1, [
        "  Word((@PChar(@A0)[756])^) := Word((@PChar(@A0)[752])^);",
        "  Word((@PChar(@A0)[758])^) := Word((@PChar(@A0)[754])^);",
    ]);
    assert!(!e.consumed.contains(&6));
}

#[test]
fn owner_bytes_to_locals_and_constant_store() {
    let mut e = nested(&[
        0x26, 0x8a, 0x85, 0xf0, 2, 0x88, 0x46, 0xfe,
        0x26, 0x8a, 0x85, 0xf2, 2, 0x88, 0x46, 0xfd,
        0xeb, 0, 0x26, 0xc6, 5, 1,
    ]);
    assert!(matches!(e.attempt_far_store(0), RowVerdict::Commit(6)));
    assert_eq!(e.found.flats[&0].1, ["  L2 := Ord(PChar(@A0)[752]);", "  L3 := Ord(PChar(@A0)[754]);"]);
    let mut e = nested(&[0x26, 0xc6, 0x85, 0x99, 4, 0]);
    assert!(matches!(e.attempt_far_store(0), RowVerdict::Commit(3)));
    assert_eq!(e.found.flats[&0].1, ["  PChar(@A0)[1177] := #0;"]);
}

#[test]
fn reject_unproven_base_entry_arithmetic_and_self_index() {
    let bytes = [0x26, 0xc6, 0x45, 1, 0];
    let mut e = nested(&bytes);
    e.ctx.params.get_mut(&100).unwrap()[0].is_var = false;
    assert!(matches!(e.attempt_far_store(0), RowVerdict::Next));
    let mut e = nested(&bytes);
    e.jumpers.insert(3, vec![20]);
    assert!(matches!(e.attempt_far_store(0), RowVerdict::Next));
    let mut e = nested(&[0x26, 0x8b, 5, 0x40, 0x26, 0x89, 0x45, 2]);
    assert!(matches!(e.attempt_far_store(0), RowVerdict::Next));
    let mut e = nested(&[0x26, 0x8a, 5, 0x30, 0xe4, 0x8b, 0xf0, 0xd1, 0xe0, 1, 0xf0, 3, 0xf8, 0x26, 0xc6, 5, 1]);
    assert!(matches!(e.attempt_far_store(0), RowVerdict::Next));
}
