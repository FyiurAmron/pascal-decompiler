#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.0 /B /GD, nested procedures in TPD0176.PAS (d10).
const BASE: &[u8] = &[0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 12];
const DIVISOR: &[u8] = &[0xa0, 0xcd, 4, 0x30, 0xe4, 0x40, 0x8b, 0xc8];
const SIZE: &[u8] = &[0xa0, 0xcd, 4, 0x30, 0xe4];
const STORE: &[u8] = &[0x99, 0xf7, 0xf9, 0x92, 0x88, 0x46, 0xfd];

fn example(parts: &[&[u8]]) -> Engine {
    let bytes = parts.concat();
    let mut ctx = SpanCtx {
        g_plus: true, spans: vec![0, 100], body_end: bytes.len() as i64,
        nested_owners: [(0, 100)].into(), ..Default::default()
    };
    ctx.slots.push(ParamSlotMirror {
        offset: 4, size: 2, typename: "Word".into(), is_link: true,
        is_var: false, is_result: false, capacity: None,
    });
    ctx.params.insert(100, vec![ParamSlotMirror {
        offset: 12, size: 4, typename: "Byte".into(), is_link: false,
        is_var: true, is_result: false, capacity: None,
    }]);
    ctx.variables.insert(0x4cd, ("Size".into(), "shortint".into()));
    ctx.frame_locals.insert(3, ("L3".into(), "byte".into()));
    Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
}

#[test]
fn signed_byte_plus_constant_ends_before_arm_skip() {
    let mut e = example(&[BASE, &[0x26, 0x8a, 0x85, 0xf8, 2, 0x98, 0x40, 0x99, 0xb9, 4, 0],
        &STORE[1..], &[0xeb, 0]]);
    assert!(matches!(e.attempt_word_mod(0), RowVerdict::Commit(10)));
    assert_eq!(e.found.flats[&0].1, ["  L3 := (ShortInt(PChar(@A0)[760]) + 1) mod 4;"]);
    assert!(!e.consumed.contains(&10));
}

#[test]
fn runtime_divisor_keeps_add_operand_order() {
    let mut e = example(&[DIVISOR, BASE, &[0x26, 0x8b, 0x85, 0xf2, 2, 0x40], STORE]);
    assert!(matches!(e.attempt_word_mod(0), RowVerdict::Commit(12)));
    assert_eq!(e.found.flats[&0].1, ["  L3 := (Integer((@PChar(@A0)[754])^) + 1) mod (Byte(Size) + 1);"]);
    let mut e = example(&[DIVISOR, SIZE, BASE, &[0x26, 3, 0x85, 0xf0, 2], STORE]);
    assert!(matches!(e.attempt_word_mod(0), RowVerdict::Commit(13)));
    assert_eq!(e.found.flats[&0].1, ["  L3 := (Byte(Size) + Integer((@PChar(@A0)[752])^)) mod (Byte(Size) + 1);"]);
}

#[test]
fn live_selector_requires_a_claimed_first_arm() {
    let mut e = example(&[BASE, &[0x26, 0x8a, 0x85, 0xf8, 2, 0x3c, 0, 0x75, 0x1b],
        DIVISOR, SIZE, &[0x26, 3, 0x85, 0xf2, 2], STORE, &[0xeb, 0]]);
    assert!(matches!(e.attempt_word_mod(5), RowVerdict::Next));
    e.found.cases.insert(0, (12, 43, "  case Ord(PChar(@A0)[760]) of".into(),
        vec![(12, 16, 43, Some(41), "0".into())], None));
    e.consumed.extend(0..5);
    e.jumpers.insert(16, vec![90]);
    assert!(matches!(e.attempt_word_mod(5), RowVerdict::Next));
    e.jumpers.remove(&16);
    assert!(matches!(e.attempt_word_mod(5), RowVerdict::Commit(16)));
    assert_eq!(e.found.flats[&16].1, ["  L3 := (Byte(Size) + Integer((@PChar(@A0)[754])^)) mod (Byte(Size) + 1);"]);
    assert_eq!(e.found.flats.len(), 1);
    assert!(!e.consumed.contains(&16));
}

#[test]
fn rejects_changed_divisor_unsigned_division_quotient_or_word_store() {
    for (at, byte, value) in [(3, 1, 0xd0), (8, 0, 0x98), (9, 1, 0xf1), (10, 0, 0x90), (11, 0, 0x89)] {
        let mut e = example(&[DIVISOR, BASE, &[0x26, 0x8b, 0x85, 0xf2, 2, 0x40], STORE]);
        e.insns[at].raw[byte] = value;
        assert!(matches!(e.attempt_word_mod(0), RowVerdict::Next));
        assert!(e.consumed.is_empty());
    }
}
