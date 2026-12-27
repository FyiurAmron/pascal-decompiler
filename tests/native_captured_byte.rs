#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

const PARENT: &[u8] = &[0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 12];
const OUTER: &[u8] = &[0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 0x36, 0xc4, 0x7d, 12];
const X: &[u8] = &[0x26, 0x88, 0x85, 0x90, 4];
const Y: &[u8] = &[0x26, 0x88, 0x85, 0x91, 4];
const NEG: &[u8] = &[0x98, 0xf7, 0xd8];

fn scan(bytes: &[u8]) -> Engine {
    let link = ParamSlotMirror {
        offset: 4, size: 2, typename: "Word".into(), is_link: true,
        is_var: false, is_result: false, capacity: None,
    };
    let mut ctx = SpanCtx {
        g_plus: true, spans: vec![0, 128, 256], body_end: bytes.len() as i64,
        nested_owners: [(0, 128), (128, 256)].into(),
        slots: vec![link.clone()], ..Default::default()
    };
    ctx.frame_locals.insert(1, ("L1".into(), "byte".into()));
    ctx.frame_locals.insert(2, ("L2".into(), "byte".into()));
    ctx.outer_frames.insert(0, Default::default());
    for owner in [128, 256] {
        ctx.params.insert(owner, vec![ParamSlotMirror {
            offset: 12, size: 4, typename: "Byte".into(), is_var: true,
            is_link: false, ..link.clone()
        }, link.clone()]);
        ctx.ancestor_param_names.insert((owner, 0), format!("A0_P{owner:04X}"));
    }
    Engine::new(disassemble_rs(bytes, 0, &Default::default()), ctx, false)
}

fn declined(mut e: Engine) {
    assert!(matches!(e.attempt_far_store(0), RowVerdict::Next));
    assert!(e.found.flats.is_empty() && e.consumed.is_empty());
}

// TPC 7.0 /B /GD: replacing the P2340 increment, P1FBB arm 110 and
// the three negated pairs at 3347..33B0 in d17 preserved DIGIWARR.EXE.
#[test]
fn fresh_increment_ends_at_the_byte_and_requires_dead_flags() {
    let bytes = [PARENT, &[0x26, 0xfe, 5]].concat();
    let mut e = scan(&bytes);
    assert!(matches!(e.attempt_far_store(0), RowVerdict::Commit(3)));
    assert_eq!(e.found.flats[&0].1, ["  Inc(A0_P0080);"]);
    declined(scan(&[&bytes[..], &[0x75, 0]].concat()));
    declined(scan(&[PARENT, &[0x26, 0xfe, 0x45, 1]].concat()));
    let mut e = scan(&bytes);
    e.jumpers.insert(7, vec![100]);
    declined(e);
    let mut e = scan(&bytes);
    e.ctx.params[&128][0].is_var = false;
    declined(e);
    let mut e = scan(&bytes);
    assert!(matches!(e.attempt_far_store(2), RowVerdict::Next));
}

#[test]
fn parameter_store_requires_distinct_visible_names_and_value_byte() {
    let bytes = [&[0x8a, 0x46, 6][..], PARENT, X, &[0xeb, 0]].concat();
    let example = || {
        let mut e = scan(&bytes);
        for offset in [6, 8] {
            let slot = ParamSlotMirror {
                offset, is_link: false, typename: "Byte".into(), ..e.ctx.slots[0].clone()
            };
            e.ctx.slots.insert(0, slot);
        }
        e
    };
    let mut e = example();
    assert!(matches!(e.attempt_far_store(0), RowVerdict::Commit(4)));
    assert_eq!(e.found.flats[&0].1, ["  PChar(@A0_P0080)[1168] := Chr(A1);"]);
    assert!(!e.consumed.contains(&4));
    for fault in 0..5 {
        let mut e = example();
        match fault {
            0 => e.ctx.ancestor_param_names.clear(),
            1 => e.ctx.slots[1].is_var = true,
            2 => e.ctx.slots[1].typename = "Word".into(),
            3 => e.insns[3].raw[2] |= 8,
            _ => { e.label_addrs.insert(3); }
        }
        declined(e);
    }
}

#[test]
fn signed_pairs_preserve_order_and_leave_the_arm_jump() {
    for (a, b, left, right) in [
        (NEG, &[][..], "-ShortInt(L2)", "L1"),
        (NEG, NEG, "-ShortInt(L2)", "-ShortInt(L1)"),
        (&[][..], NEG, "L2", "-ShortInt(L1)"),
    ] {
        let bytes = [&[0x8a, 0x46, 254][..], a, OUTER, X, &[0x8a, 0x46, 255], b, Y, &[0xeb, 0]].concat();
        let mut e = scan(&bytes);
        let jump = e.insns.len() as i64 - 1;
        assert!(matches!(e.attempt_far_store(0), RowVerdict::Commit(stop) if stop == jump));
        assert_eq!(e.found.flats[&0].1, [
            format!("  PChar(@A0_P0100)[1168] := Chr({left});"),
            format!("  PChar(@A0_P0100)[1169] := Chr({right});"),
        ]);
        let mut e = scan(&bytes);
        e.ctx.params[&128][1].is_link = false;
        declined(e);
    }
    declined(scan(&[&[0x8a, 0x46, 254][..], OUTER, X, &[0x8a, 0x46, 255], Y].concat()));
}

#[test]
fn live_base_needs_a_private_pascal_producer() {
    // TPC kept ES:DI after PChar(@A0_P357A)[11] := #1.
    let bytes = [OUTER, &[0x26, 0xc6, 0x45, 11, 1, 0x8a, 0x46, 254], NEG, X].concat();
    let mut e = scan(&bytes);
    assert!(matches!(e.attempt_far_store(4), RowVerdict::Next));
    assert!(matches!(e.attempt_far_store(0), RowVerdict::Commit(4)));
    e.jumpers.insert(16, vec![100]);
    assert!(matches!(e.attempt_far_store(4), RowVerdict::Next));
    e.jumpers.remove(&16);
    assert!(matches!(e.attempt_far_store(4), RowVerdict::Commit(8)));
    assert_eq!(e.found.flats[&16].1, ["  PChar(@A0_P0100)[1168] := Chr(-ShortInt(L2));"]);
}

// Static TPC 7.0 /B /GD: replacing five pairs and eight P601E arms in
// the d28 TPD0176 unit preserved the complete DIGIWARR.EXE.
mod signed_fields {
    use super::*;

    fn pair() -> Engine {
        let mut e = scan(&[
            0x8a, 0x86, 0xff, 0xfe, 0x98, 0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 12,
            0x26, 0x89, 0x85, 0xf0, 2, 0x8a, 0x86, 0xfe, 0xfe, 0x98,
            0x26, 0x89, 0x85, 0xf2, 2, 0x55, 0xe8, 1, 0,
        ]);
        e.ctx.frame_locals.insert(257, ("X".into(), "byte".into()));
        e.ctx.frame_locals.insert(258, ("Y".into(), "byte".into()));
        e
    }

    #[test]
    fn consecutive_words_leave_the_following_call() {
        let mut e = pair();
        assert!(matches!(e.attempt_far_store(0), RowVerdict::Commit(8)));
        assert_eq!(e.found.flats[&0].1, [
            "  Word((@PChar(@A0_P0080)[752])^) := ShortInt(X);",
            "  Word((@PChar(@A0_P0080)[754])^) := ShortInt(Y);",
        ]);
        assert_eq!(e.consumed.len(), 8);
    }

    #[test]
    fn require_both_conversions_and_private_adjacent_fields() {
        for fault in 0..7 {
            let mut e = pair();
            match fault {
                0 => e.insns[1].raw[0] = 0x99,
                1 => e.insns[6].raw[0] = 0x47,
                2 => e.insns[7].raw[3] = 0xf1,
                3 => e.insns[4].raw[1] = 0x88,
                4 => e.insns[7].raw[2] = 0x95,
                5 => { e.jumpers.insert(17, vec![64]); }
                _ => e.ctx.frame_locals[&258].1 = "word".into(),
            }
            declined(e);
        }
    }

    fn difference() -> Engine {
        scan(&[PARENT, &[0x26, 0x8a, 0x85, 0xf8, 2, 0x98, 0x8b, 0xd0,
            0x26, 0x8a, 0x85, 0xf9, 2, 0x98, 0x2b, 0xc2, 0x88, 0x46, 0xff,
            0x80, 0x7e, 0xff, 0xfd]].concat())
    }

    #[test]
    fn signed_difference_saves_the_subtrahend_first() {
        let mut e = difference();
        assert!(matches!(e.attempt_far_store(0), RowVerdict::Commit(9)));
        assert_eq!(e.found.flats[&0].1, [
            "  L1 := ShortInt(PChar(@A0_P0080)[761]) - ShortInt(PChar(@A0_P0080)[760]);"
        ]);
        assert!(!e.consumed.contains(&9));
    }

    #[test]
    fn difference_requires_two_signed_loads_and_a_local_byte() {
        for fault in 0..8 {
            let mut e = difference();
            match fault {
                0 => e.insns[3].raw[0] = 0x99,
                1 => e.insns[4].raw[1] = 0xd8,
                2 => e.insns[5].raw[2] = 0x95,
                3 => e.insns[6].raw[0] = 0x99,
                4 => e.insns[7].raw[0] = 0x29,
                5 => e.ctx.frame_locals[&1].1 = "word".into(),
                6 => e.insns[5].reloc = true,
                _ => { e.label_addrs.insert(e.insns[4].addr); }
            }
            declined(e);
        }
    }

    fn abs_arm() -> Engine {
        let mut e = scan(&[PARENT, &[0x26, 0x8a, 0x85, 0x90, 4,
            0x98, 0x99, 0x31, 0xd0, 0x29, 0xd0, 0x88, 0x46, 8, 0xeb, 0]].concat());
        let slot = ParamSlotMirror {
            offset: 8, typename: "Byte".into(), is_link: false, ..e.ctx.slots[0].clone()
        };
        e.ctx.slots.insert(0, slot);
        e
    }

    #[test]
    fn abs_narrows_after_signed_word_arithmetic() {
        let mut e = abs_arm();
        assert!(matches!(e.attempt_far_store(0), RowVerdict::Commit(8)));
        assert_eq!(e.found.flats[&0].1, ["  A0 := Byte(Abs(ShortInt(PChar(@A0_P0080)[1168])));"]);
        assert!(!e.consumed.contains(&8));
    }

    #[test]
    fn reject_invalid_abs_sinks_and_interior_entries() {
        for fault in 0..8 {
            let mut e = abs_arm();
            match fault {
                0 => e.ctx.slots[0].is_var = true,
                1 => e.ctx.slots[0].is_link = true,
                2 => e.ctx.slots[0].is_result = true,
                3 => e.ctx.slots[0].typename = "Word".into(),
                4 => e.insns[7].raw = vec![0x50],
                5 => e.insns[5].raw[1] = 0xc2,
                6 => { e.label_addrs.insert(12); }
                _ => e.insns[7].raw[2] = 0xff,
            }
            declined(e);
        }
    }
}
