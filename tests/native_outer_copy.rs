#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::{HelperMirror, ParamSlotMirror};
use tpdecomp_rs::nested::frame_of;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.0 G+, TPD0C6B:3BFB. Supply typed frame declarations explicitly.
fn example(indexed: bool) -> Engine {
    let mut code = vec![0x8d, 0xbe, 0xd2, 0xfe, 0x16, 0x57, 0x8d, 0x7e, 0xf2, 0x16, 0x57];
    if indexed {
        code.extend([0x6a, 1, 0x8a, 0x46, 0xf2, 0x30, 0xe4, 0x2d, 4, 0, 0x50]);
    } else {
        // Bounds from 19F7 with a local source.
        code.extend([0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xfc, 0x30, 0xe4, 0x50,
            0x36, 0x8a, 0x45, 0xfc, 0x30, 0xe4, 0x8b, 0xd0, 0x36, 0x8a, 0x45, 0xfb,
            0x30, 0xe4, 0x2b, 0xc2, 0x50]);
    }
    let copy = code.len() as i64 + 3;
    code.extend([0x9a, 1, 0, 2, 0, 0x8b, 0x7e, 4]);
    if indexed {
        code.extend([0x36, 0x6b, 0x85, 0x24, 0xf7, 9, 3, 0xf8, 0x81, 0xc7, 0x21, 0xf7,
            0x16, 0x57, 0x6a, 8]);
    } else {
        code.extend([0x81, 0xc7, 0xfa, 0xfe, 0x16, 0x57, 0x68, 0xff, 0]);
    }
    let store = code.len() as i64 + 3;
    code.extend([0x9a, 3, 0, 2, 0, 0x90]);
    let mut ctx = SpanCtx {
        compose: true, g_plus: true, allow_temps: true, rtl_safe: true, system_seg: Some(2),
        spans: vec![0], sub_sp: 302, body_end: code.len() as i64, ..Default::default()
    };
    ctx.slots.push(ParamSlotMirror {
        offset: 4, size: 2, is_var: false, typename: "Word".into(), capacity: None,
        is_link: true, is_result: false,
    });
    for (offset, name, pops) in [(1, "str_copy_fn", 8), (3, "str_insert", 10)] {
        ctx.helpers.insert(offset, HelperMirror { name: name.into(), pops, framed: false, note: String::new() });
    }
    ctx.frame_locals.insert(14, ("S".into(), "string".into()));
    ctx.frame_caps.insert(14, 12);
    ctx.outer_frames.insert(0, frame_of(&[
        ("L4".into(), "Byte".into(), 1), ("L5".into(), "Byte".into(), 1),
        ("L262".into(), "string".into(), 256),
        ("L2262".into(), "array[1..200] of string[8]".into(), 1800),
        ("L2268".into(), "Word".into(), 2),
    ]));
    Engine::new(disassemble_rs(&code, 0, &[copy, store].into()), ctx, false)
}

#[test]
fn copy_owns_one_temporary_through_store() {
    for (indexed, line) in [
        (true, "  L2262[L2268] := Copy(S, 1, Length(S) - 4);"),
        (false, "  L262 := Copy(S, L4, L5 - L4);"),
    ] {
        let mut e = example(indexed);
        let last = e.insns.len() as i64 - 1;
        assert!(matches!(e.attempt_compose(0), RowVerdict::Commit(stop) if stop == last));
        assert_eq!(e.found.flats[&0].1, [line]);
        assert_eq!(e.ctx.chain_temps, [(302, 1)]);
        assert!(!e.consumed.contains(&last));
    }
}

#[test]
fn copy_requires_matching_declarations_bounds_and_capacity() {
    for n in [7, 13, 15, 18] {
        let mut e = example(true);
        *e.insns[n].raw.last_mut().unwrap() ^= 1;
        assert!(matches!(e.attempt_compose(0), RowVerdict::Next));
        assert!(e.consumed.is_empty() && e.ctx.chain_temps.is_empty());
    }
    let mut e = example(false);
    e.ctx.outer_frames.clear();
    assert!(matches!(e.attempt_compose(0), RowVerdict::Next));
}
