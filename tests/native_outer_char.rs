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
        ("L8426".into(), "array[1..2] of string[26]".into(), 54),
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
    let mut unit = scan(&code);
    unit.ctx.compose = false;
    unit.ctx.bundle_rows = true;
    unit.label_addrs.insert(0);
    assert!(matches!(unit.attempt_upcase(0), RowVerdict::Commit(13)));
    assert_eq!(unit.found.flats[&0], e.found.flats[&0]);
    let mut entered = scan(&code);
    entered.ctx.compose = false;
    entered.ctx.bundle_rows = true;
    entered.label_addrs.insert(22);
    assert!(matches!(entered.attempt_upcase(0), RowVerdict::Next));
    let mut bounded = scan(&code);
    bounded.ctx.outer_frames.insert(0, frame_of(&[("L262".into(), "string[14]".into(), 15)]));
    assert!(matches!(bounded.attempt_upcase(0), RowVerdict::Commit(13)));
    let mut inconsistent = scan(&code);
    inconsistent.ctx.outer_frames.insert(0, frame_of(&[("L262".into(), "string[14]".into(), 16)]));
    assert!(matches!(inconsistent.attempt_upcase(0), RowVerdict::Next));
    code[24] = 0xfe;
    assert!(matches!(scan(&code).attempt_upcase(0), RowVerdict::Next));
}

// TPC 7.0 G+, TPD0C6B P82FC. The original buffer remains a Byte array
// for BlockRead. The alias folds its lower bound into both DI accesses.
#[test]
fn local_buffer_upcase_and_excluded_ranges_share_a_view() {
    let upcase = [
        0x8a, 0x46, 0xfd, 0x98, 0x8b, 0xf8, 0x8a, 0x83, 0x5f, 0xff,
        0x50, 0x9a, 0xb8, 0x1c, 0x34, 0x1a, 0x8a, 0xd0,
        0x8a, 0x46, 0xfd, 0x98, 0x8b, 0xf8, 0x88, 0x93, 0x5f, 0xff,
    ];
    let replace = [
        0x8a, 0x46, 0xfd, 0x98, 0x8b, 0xf8, 0x8a, 0x83, 0x5f, 0xff,
        0x3c, 48, 0x72, 12, 0x3c, 57, 0x76, 19,
        0x3c, 65, 0x72, 4, 0x3c, 90, 0x76, 11,
        0x8a, 0x46, 0xfd, 0x98, 0x8b, 0xf8, 0xc6, 0x83, 0x5f, 0xff, 100,
    ];
    let local = |code: &[u8]| {
        let mut e = scan(code);
        e.ctx.frame_locals.insert(3, ("L3".into(), "byte".into()));
        e.ctx.frame_buffers.insert(160, ("L160".into(), 28));
        e
    };
    let mut e = local(&[&upcase[..], &replace[..]].concat());
    assert!(matches!(e.attempt_upcase(0), RowVerdict::Commit(11)));
    assert!(matches!(e.attempt_range_test(11), RowVerdict::Commit(27)));
    assert_eq!(e.ctx.index_views.len(), 1);
    assert_eq!(e.ctx.index_views["CharsL160"], "array[1..28] of Char absolute L160");
    let cell = "CharsL160[ShortInt(L3)]";
    assert_eq!(e.found.flats[&0], (28, vec![format!("  {cell} := UpCase({cell});")]));
    let mut unit = local(&upcase);
    unit.ctx.compose = false;
    unit.ctx.bundle_rows = true;
    unit.label_addrs.insert(0);
    assert!(matches!(unit.attempt_upcase(0), RowVerdict::Commit(11)));
    assert_eq!(unit.found.flats[&0], e.found.flats[&0]);
    assert_eq!(unit.ctx.index_views, e.ctx.index_views);

    let mut entered = local(&upcase);
    entered.ctx.compose = false;
    entered.ctx.bundle_rows = true;
    entered.label_addrs.insert(18);
    assert!(matches!(entered.attempt_upcase(0), RowVerdict::Next));
    assert!(entered.ctx.index_views.is_empty());
    assert_eq!(e.found.flats[&28], (65, vec![
        format!("  if not ({cell} in ['0'..'9', 'A'..'Z']) then {cell} := 'd';"),
    ]));

    let mut changed = upcase;
    changed[20] = 0xff;
    let mut e = local(&changed);
    assert!(matches!(e.attempt_upcase(0), RowVerdict::Next));
    assert!(e.ctx.index_views.is_empty());
    let mut e = local(&replace);
    e.jumpers.entry(26).or_default().push(99);
    assert!(matches!(e.attempt_range_test(0), RowVerdict::Next));
    assert!(e.ctx.index_views.is_empty());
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
    assert_eq!(e.found.flats[&0], (45, vec!["  L8426[L8427 + L8429 - 1][L8428 - 1] := ' ';".into()]));
    code[34] = 26;
    assert!(matches!(scan(&code).attempt_upcase(0), RowVerdict::Next));
}
