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
fn adjacent_arrays_use_the_forward_assignment_helper() {
    // Static TPC 7.0 {$G+}: packed record with a byte prefix and
    // A,B: array[1..256] of Byte. The source address comes first.
    let make = |src: u8, dst: u8| {
        let code = [
            0xbf, 16, src, 0x1e, 0x57, 0xbf, 16, dst, 0x1e, 0x57,
            0x68, 0, 1, 0x9a, 0x80, 5, 8, 0,
        ];
        let mut e = sample(&code, 8);
        e.ctx.helpers.get_mut(&0x580).unwrap().name = "block_assign".into();
        e.ctx.program_gaps.insert(0x200, 528);
        e
    };
    for (src, dst, expected) in [(3, 2, "A := Buffers0210.B"), (2, 3, "B := Buffers0210.A")] {
        let mut e = make(src, dst);
        assert_eq!(e.attempt_move(0), RowVerdict::Commit(8));
        assert_eq!(e.found.flats[&0].1[0], format!("  Buffers0210.{expected};"));
        assert_eq!(e.ctx.index_views["Buffers0210"],
            "packed record P: array[1..16] of Byte;\n    A,B: array[1..256] of Byte\n  end absolute F0200");
    }
    let mut short = make(3, 2);
    short.ctx.program_gaps.insert(0x200, 527);
    let mut entered = make(3, 2);
    entered.jumpers.insert(5, vec![30]);
    let mut other = make(3, 2);
    other.ctx.system_seg = Some(7);
    for mut bad in [short, entered, other, make(4, 2), make(2, 2)] {
        assert!(!matches!(bad.attempt_move(0), RowVerdict::Commit(_)));
        assert!(bad.ctx.index_views.is_empty() && bad.consumed.is_empty());
    }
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
fn move_into_masked_grid_fields_preserves_the_field_offset() {
    // Static TPC 7.0 {$G+}, DIGIWARR TPD174C.P068B, rebased table and locals.
    let grid = |offset: &[u8], count: u8| {
        let address: &[u8] = &[
            0x8a, 0x86, 0x7f, 0xff, 0x24, 31, 0x30, 0xe4,
            0x8b, 0xf0, 0xd1, 0xe0, 0xd1, 0xe0, 1, 0xf0, 0x8b, 0xd0,
            0x6b, 0x46, 0xfc, 45, 0x8b, 0x7e, 0xfe, 0xc1, 0xe7, 2,
            0xc4, 0xbd, 0x40, 2, 3, 0xf8, 3, 0xfa,
        ];
        let code = [&COPY[..12], address, offset, &[6, 0x57, 0x6a, count],
            &COPY[COPY.len() - 5..]].concat();
        let mut e = sample(&code, 8);
        e.ctx.frame_locals.insert(2, ("X".into(), "word".into()));
        e.ctx.program_gaps.insert(0x200, 128);
        e
    };
    for (field, count) in [(0, 2), (2, 1), (3, 2)] {
        let add = [0x81, 0xc7, field, 0];
        let mut e = grid(if field == 0 { &[] } else { &add }, count);
        assert!(matches!(e.attempt_move(0), RowVerdict::Commit(_)));
        assert_eq!(e.found.flats[&0].1[0], format!(
            "  Move(String(U.P^)[J], PChar(@PChar(@PChar(Ptrs0240.A[X])[I*45])[(B and 31)*5])[{field}], {count});"));
    }
    let mut entered = grid(&[], 2);
    entered.jumpers.insert(12, vec![100]);
    let mut signed = grid(&[], 2);
    signed.ctx.frame_locals.get_mut(&129).unwrap().1 = "shortint".into();
    for mut bad in [entered, signed, grid(&[0x83, 0xc7, 2], 1), grid(&[0x81, 0xc7, 4, 0], 2)] {
        assert!(matches!(bad.attempt_move(0), RowVerdict::Next));
        assert!(bad.ctx.index_views.is_empty() && bad.consumed.is_empty());
    }
}

#[test]
fn move_into_a_scaled_gap_requires_a_complete_element() {
    // Static TPC 7.0 {$G+}, DIGIWARR TPD174C.P068B: byte, word,
    // and 80-byte record destinations, with the DS displacement rebased.
    let element = |scale: &[u8], count: u8| {
        let code = [&COPY[..12], scale, &[0x81, 0xc7, 0x20, 1, 0x1e, 0x57, 0x6a, count],
            &COPY[COPY.len() - 5..]].concat();
        let mut e = sample(&code, 8);
        e.ctx.program_gaps.insert(0x100, 1024);
        e
    };
    let byte = &[0x8b, 0x7e, 0xfc][..];
    let word = &[0x8b, 0x7e, 0xfc, 0xd1, 0xe7][..];
    let record = &[0x6b, 0x7e, 0xfc, 80][..];
    for (scale, count, dest) in [
        (byte, 1, "B0120.A[I]"), (word, 2, "W0120.A[I]"), (record, 80, "B0120.A[I].V"),
    ] {
        let mut e = element(scale, count);
        assert!(matches!(e.attempt_move(0), RowVerdict::Commit(_)));
        assert_eq!(e.found.flats[&0].1[0], format!("  Move(String(U.P^)[J], {dest}, {count});"));
        assert!(e.ctx.index_views.values().next().unwrap().ends_with("absolute F0100"));
    }
    let mut short = element(record, 80);
    short.ctx.program_gaps.insert(0x100, 111);
    let mut entered = element(word, 2);
    entered.jumpers.insert(12, vec![100]);
    for mut bad in [short, entered, element(word, 1), element(&[0x8b, 0xbe, 0xfc, 0xff], 1)] {
        assert!(matches!(bad.attempt_move(0), RowVerdict::Next));
        assert!(bad.ctx.index_views.is_empty());
    }
}

#[test]
fn move_uses_the_first_word_after_a_folded_displacement() {
    // Static TPC 7.0 {$G+}, DIGIWARR TPD174C.P068B: a one-based
    // absolute array folds its lower bound into ADD DI,imm16.
    let tail = [0x8b, 0x7e, 0xfc, 0xd1, 0xe7, 0x81, 0xc7, 0xfe, 0, 0x1e, 0x57, 0x6a, 2];
    let code = [&COPY[..12], &tail, &COPY[COPY.len() - 5..]].concat();
    let setup = |start| {
        let mut e = sample(&code, 8);
        e.ctx.program_gaps.insert(start, 1024);
        e
    };
    let mut e = setup(256);
    assert!(matches!(e.attempt_move(0), RowVerdict::Commit(12)));
    assert_eq!(e.found.flats[&0].1[0], "  Move(String(U.P^)[J], W00FE[I], 2);");
    assert_eq!(e.ctx.index_views["W00FE"], "array[1..256] of Word absolute F0100");
    let mut shadow = setup(256);
    shadow.ctx.frame_locals.insert(6, ("w00fe".into(), "word".into()));
    for mut bad in [shadow, setup(257), setup(255)] {
        assert!(matches!(bad.attempt_move(0), RowVerdict::Next));
        assert!(bad.ctx.index_views.is_empty());
    }
}

#[test]
fn move_can_start_inside_a_byte_gap() {
    // Static TPC 7.0 {$G+}, DIGIWARR TPD174C.P068B: Move into
    // byte 12 of a 60-byte filler continues into adjacent storage.
    let tail = [0xbf, 12, 1, 0x1e, 0x57, 0x6a, 96];
    let code = [&COPY[..12], &tail, &COPY[COPY.len() - 5..]].concat();
    let mut e = sample(&code, 8);
    e.ctx.program_gaps.insert(256, 60);
    assert!(matches!(e.attempt_move(0), RowVerdict::Commit(10)));
    assert_eq!(e.found.flats[&0].1[0], "  Move(String(U.P^)[J], F0100[12], 96);");
    for (start, size) in [(256, 12), (268, 4), (268, 10)] {
        let mut bad = sample(&code, 8);
        bad.ctx.program_gaps.insert(start, size);
        assert!(matches!(bad.attempt_move(0), RowVerdict::Next));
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
