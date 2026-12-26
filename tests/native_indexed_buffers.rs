#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::{HelperMirror, ParamSlotMirror};
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.0 {$G+}: Move(String(P^)[J], I, 2), J and I Word.
const COPY: &[u8] = &[
    0x8b, 0x86, 0x6e, 0xff, 0xc4, 0x3e, 0x50, 0, 3, 0xf8, 6, 0x57,
    0x8d, 0x7e, 0xfc, 0x16, 0x57, 0x6a, 2, 0x9a, 0x80, 5, 8, 0,
];

// Static TPC 7.0 {$G+}: FillChar(T[B].Buf^,4092,128), T an absolute
// one-based array of records with two pointers and two bytes of padding.
const FILL: &[u8] = &[
    0x8a, 0x86, 0x7f, 0xff, 0x30, 0xe4, 0x6b, 0xf8, 10, 0xc4, 0xbd, 0x4a, 0,
    6, 0x57, 0x68, 0xfc, 0x0f, 0x6a, 0x80, 0x9a, 0xa4, 5, 5, 0,
];

fn sample(code: &[u8], segment: i64) -> Engine {
    let mut ctx = SpanCtx {
        g_plus: true, system_seg: Some(segment), rtl_safe: true, body_end: code.len() as i64,
        ..Default::default()
    };
    for (offset, name, pops) in [(0x580, "move", 10), (0x5a4, "fill_char", 8)] {
        ctx.helpers.insert(offset, HelperMirror {
            name: name.into(), pops, framed: false, note: String::new(),
        });
    }
    ctx.variables.insert(0x50, ("U.P".into(), "pointer".into()));
    ctx.frame_locals.insert(146, ("J".into(), "word".into()));
    ctx.frame_locals.insert(4, ("I".into(), "word".into()));
    ctx.frame_locals.insert(129, ("B".into(), "byte".into()));
    Engine::new(disassemble_rs(code, 0, &Default::default()), ctx, false)
}

#[test]
fn move_requires_a_resolved_pointer_and_matching_scalar_width() {
    let mut e = sample(COPY, 8);
    assert!(matches!(e.attempt_move(0), RowVerdict::Commit(10)));
    assert_eq!(e.found.flats[&0].1[0], "  Move(String(U.P^)[J], I, 2);");

    let mut narrow = sample(COPY, 8);
    narrow.ctx.frame_locals.get_mut(&4).unwrap().1 = "byte".into();
    let mut unresolved = sample(COPY, 8);
    unresolved.ctx.variables.clear();
    let mut entered = sample(COPY, 8);
    entered.jumpers.insert(4, vec![100]);
    for mut bad in [narrow, unresolved, entered, sample(COPY, 7)] {
        assert!(matches!(bad.attempt_move(0), RowVerdict::Next));
        assert!(bad.consumed.is_empty());
    }
}

#[test]
fn fillchar_commits_the_view_only_with_the_helper() {
    let mut e = sample(FILL, 5);
    assert!(matches!(e.attempt_fillchar(0), RowVerdict::Commit(9)));
    assert_eq!(e.found.flats[&0].1[0], "  FillChar(Buffers004A[B].Buf^, 4092, 128);");
    assert_eq!(e.ctx.index_views["Buffers004A"],
        "array[1..255] of record Head, Buf: Pointer; Pad: array[1..2] of Byte end absolute U.P");
    let mut old = sample(FILL, 5);
    old.ctx.g_plus = false;
    let mut relocated = sample(FILL, 5);
    relocated.insns[3].reloc = true;
    for mut bad in [old, relocated, sample(FILL, 6)] {
        assert!(matches!(bad.attempt_fillchar(0), RowVerdict::Next));
        assert!(bad.ctx.index_views.is_empty());
    }
}

#[test]
fn move_from_an_owner_pointer_requires_the_link() {
    // Static TPC 7.0 {$G+}: nested procedure, P in its owner at BP-6.
    let mut e = sample(&[
        0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 0xfa, 6, 0x57, 0xbf, 0, 0,
        0xb8, 0, 0xa0, 0x50, 0x57, 0x68, 0, 0xfa, 0x9a, 0x80, 5, 6, 0,
    ], 6);
    e.ctx.spans.push(0);
    e.ctx.outer_frames.insert(0, tpdecomp_rs::nested::frame_of(&[("L6".into(), "Pointer".into(), 4)]));
    assert!(matches!(e.attempt_move(0), RowVerdict::Next));
    e.ctx.slots.push(ParamSlotMirror {
        offset: 4, size: 2, is_var: false, typename: "Word".into(),
        capacity: None, is_link: true, is_result: false,
    });
    assert!(matches!(e.attempt_move(0), RowVerdict::Commit(10)));
    assert_eq!(e.found.flats[&0].1[0], "  Move(L6^, Ptr($A000, 0)^, 64000);");
}
