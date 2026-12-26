#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::{HelperMirror, ParamSlotMirror};
use tpdecomp_rs::nested::frame_of;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.0 G+, TPD0C6B P1941 and P305A, with explicit owner declarations.
fn scan(code: &[u8]) -> Engine {
    let mut ctx = SpanCtx {
        compose: true,
        g_plus: true,
        body_end: code.len() as i64,
        spans: vec![0],
        system_seg: Some(0x1a34),
        rtl_safe: true,
        ..Default::default()
    };
    ctx.slots.push(ParamSlotMirror {
        offset: 4, size: 2, is_var: false, typename: "Word".into(),
        capacity: None, is_link: true, is_result: false,
    });
    ctx.helpers.insert(0x1cb8, HelperMirror {
        name: "upcase".into(), pops: 2, framed: false, note: String::new(),
    });
    ctx.frame_locals.insert(1, ("L1".into(), "byte".into()));
    ctx.outer_frames.insert(0, frame_of(&[
        ("L262".into(), "string".into(), 256),
        ("L8427".into(), "Byte".into(), 1),
        ("L8428".into(), "Byte".into(), 1),
        ("L8429".into(), "Byte".into(), 1),
        ("L20EA".into(), "array[1..2] of string[26]".into(), 54),
    ]));
    Engine::new(disassemble_rs(code, 0, &Default::default()), ctx, false)
}

#[test]
fn same_signed_index_stops_before_loop_test() {
    let mut code = [
        0x8a, 0x46, 0xff, 0x98, 0x8b, 0x7e, 4, 3, 0xf8, 0x36, 0x8a, 0x85, 0xfa, 0xfe,
        0x50, 0x9a, 0xb8, 0x1c, 0x34, 0x1a, 0x8a, 0xd0,
        0x8a, 0x46, 0xff, 0x98, 0x8b, 0x7e, 4, 3, 0xf8, 0x36, 0x88, 0x95, 0xfa, 0xfe,
        0x8a, 0x46, 0xff, 0x3a, 0x46, 0xfe,
    ];
    let mut e = scan(&code);
    assert!(matches!(e.attempt_upcase(0), RowVerdict::Commit(13)));
    assert_eq!(e.found.flats[&0], (36, vec!["  L262[ShortInt(L1)] := UpCase(L262[ShortInt(L1)]);".into()]));
    let mut bounded = scan(&code);
    bounded.ctx.outer_frames.insert(0, frame_of(&[("L262".into(), "string[14]".into(), 15)]));
    assert!(matches!(bounded.attempt_upcase(0), RowVerdict::Commit(13)));
    let mut inconsistent = scan(&code);
    inconsistent.ctx.outer_frames.insert(0, frame_of(&[("L262".into(), "string[14]".into(), 16)]));
    assert!(matches!(inconsistent.attempt_upcase(0), RowVerdict::Next));
    code[24] = 0xfe;
    assert!(matches!(scan(&code).attempt_upcase(0), RowVerdict::Next));
}

#[test]
fn saved_column_requires_matching_string_stride() {
    let mut code = [
        0x8b, 0x7e, 4, 0x36, 0x8a, 0x85, 0x14, 0xdf, 0x30, 0xe4, 0x48, 0x8b, 0xc8,
        0x36, 0x8a, 0x85, 0x13, 0xdf, 0x30, 0xe4, 0x8b, 0xd0,
        0x36, 0x8a, 0x85, 0x15, 0xdf, 0x30, 0xe4, 3, 0xc2, 0x48,
        0x6b, 0xc0, 27, 3, 0xf8, 3, 0xf9, 0x36, 0xc6, 0x85, 0xfb, 0xde, 32,
    ];
    let mut e = scan(&code);
    assert!(matches!(e.attempt_upcase(0), RowVerdict::Commit(16)));
    assert_eq!(e.found.flats[&0], (45, vec!["  L20EA[L8427 + L8429 - 1][L8428 - 1] := ' ';".into()]));
    code[34] = 26;
    assert!(matches!(scan(&code).attempt_upcase(0), RowVerdict::Next));
}
