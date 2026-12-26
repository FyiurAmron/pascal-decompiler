#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn slot(offset: i64, kind: &str, var: bool) -> ParamSlotMirror {
    ParamSlotMirror {
        offset, size: if var { 4 } else { 2 }, typename: kind.into(), capacity: None,
        is_var: var, is_link: offset == 4, is_result: false,
    }
}

// TPC 7.0 {$G+,S-}, var A0: Byte; RowsA0: array[0..255,0..2] of Byte absolute A0.
// The sibling calls take Byte values, the child takes a ShortInt.
fn example(outer: bool) -> Engine {
    let mut ctx = SpanCtx { g_plus: true, ..Default::default() };
    let link = slot(4, "Word", false);
    let base = slot(12, "Byte", true);
    let mut code = Vec::new();
    let row = [0x26, 0x8a, 5, 0x30, 0xe4, 0x8b, 0xf0, 0xd1, 0xe0, 1, 0xf0, 3, 0xf8];
    if outer {
        ctx.body_start = 0x75;
        ctx.spans = vec![0x40, 0x5a, 0x72, 0xc3];
        ctx.nested_owners.extend([(0x40, 0xc3), (0x5a, 0xc3), (0x72, 0xc3)]);
        ctx.slots = vec![link.clone()];
        ctx.params.insert(0xc3, vec![base]);
        ctx.params.insert(0x40, vec![slot(6, "Byte", false), link.clone()]);
        ctx.results.insert(0x40, "Boolean".into());
        ctx.params.insert(0x5a, vec![slot(8, "Byte", false), slot(6, "Byte", false), link]);
        for field in [&[0x26, 0x8a, 5, 0x50][..], &[0x26, 0x8a, 0x45, 1, 0x50]] {
            code.extend([0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 12]);
            code.extend(row);
            code.extend_from_slice(field);
        }
        code.extend([0x8b, 0x7e, 4, 0x57, 0xe8, 0x93, 0xff, 0x50,
                     0x8b, 0x7e, 4, 0x57, 0xe8, 0xa5, 0xff]);
    } else {
        ctx.body_start = 0xde;
        ctx.spans = vec![0xce, 0xdb];
        ctx.nested_owners.insert(0xce, 0xdb);
        ctx.slots = vec![base];
        ctx.params.insert(0xdb, ctx.slots.clone());
        ctx.params.insert(0xce, vec![slot(6, "ShortInt", false), link]);
        code.extend([0xc4, 0x7e, 12]);
        code.extend(row);
        code.extend([0x26, 0x8a, 0x45, 1, 0x50, 0x55, 0xe8, 0xd7, 0xff]);
    }
    ctx.body_end = ctx.body_start + code.len() as i64;
    Engine::new(disassemble_rs(&code, ctx.body_start, &Default::default()), ctx, false)
}

#[test]
fn complete_linked_calls_share_an_absolute_view() {
    for (outer, stop, text) in [
        (true, 27, "  P005A(RowsA0[A0, 0], Ord(P0040(RowsA0[A0, 1])));"),
        (false, 11, "  P00CE(RowsA0[A0, 1]);"),
    ] {
        let mut e = example(outer);
        assert!(matches!(e.attempt_near_call(0), RowVerdict::Commit(end) if end == stop));
        assert_eq!(e.found.flats[&e.ctx.body_start].1, [text]);
        assert_eq!(e.ctx.index_views["RowsA0"], "array[0..255, 0..2] of Byte absolute A0");
    }
}

#[test]
fn owner_zero_extends_a_row_byte_for_a_word_child() {
    let template = example(false);
    let mut bytes: Vec<_> = template.insns[..7].iter().flat_map(|i| i.raw.clone()).collect();
    bytes.extend([0x26, 0x8a, 5, 0x30, 0xe4, 0x50, 0x55, 0xe8, 0xd6, 0xff]);
    let mut ctx = template.ctx;
    ctx.body_end = ctx.body_start + bytes.len() as i64;
    let mut e = Engine::new(disassemble_rs(&bytes, ctx.body_start, &Default::default()), ctx, false);
    assert_eq!(e.attempt_near_call(0), RowVerdict::Next);
    assert!(e.ctx.index_views.is_empty());
    e.ctx.params.get_mut(&0xce).unwrap()[0].typename = "Word".into();
    assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(12));
    assert_eq!(e.found.flats[&0xde].1, ["  P00CE(RowsA0[A0, 0]);"]);
}

#[test]
fn sibling_results_keep_the_store_width() {
    for (tail, text) in [
        (&b"\x8b\x7e\x04\x57\xe8\xac\xff\x88\x46\xff"[..], "  N := Ord(P0040(RowsA0[A0, 0]));"),
        (&b"\x8b\x7e\x04\x57\xe8\xac\xff\x98\x89\x46\xfe"[..], "  I := ShortInt(P0040(RowsA0[A0, 0]));"),
        (&b"\x8a\x46\xfe\x50\x8b\x7e\x04\x57\xe8\xc2\xff"[..], "  P005A(RowsA0[A0, 0], Byte(I));"),
    ] {
        let template = example(true);
        let mut bytes: Vec<_> = template.insns[..10].iter().flat_map(|i| i.raw.clone()).collect();
        bytes.extend_from_slice(tail);
        let mut ctx = template.ctx;
        ctx.body_end = ctx.body_start + bytes.len() as i64;
        ctx.frame_locals.insert(1, ("N".into(), "byte".into()));
        ctx.frame_locals.insert(2, ("I".into(), "integer".into()));
        let mut e = Engine::new(disassemble_rs(&bytes, ctx.body_start, &Default::default()), ctx, false);
        assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(e.insns.len() as i64));
        assert_eq!(e.found.flats[&e.ctx.body_start].1, [text]);
    }
}

#[test]
fn owner_qualification_applies_to_the_view_and_both_indices() {
    let mut e = example(true);
    e.ctx.ancestor_param_names.insert((0xc3, 0), "A0_P00C3".into());
    assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(27));
    assert_eq!(e.ctx.index_views["RowsA0_P00C3"], "array[0..255, 0..2] of Byte absolute A0_P00C3");
    assert_eq!(e.found.flats[&e.ctx.body_start].1[0].matches("[A0_P00C3,").count(), 2);
}

#[test]
fn reject_widening_or_an_incomplete_chain_without_creating_a_view() {
    let mut wide = example(false);
    wide.ctx.params.get_mut(&0xce).unwrap()[0].typename = "Integer".into();
    let mut wrong_owner = example(true);
    wrong_owner.ctx.nested_owners.insert(0x40, 0x72);
    let mut wrong_result = example(true);
    wrong_result.ctx.results.clear();
    let mut test = example(false);
    test.insns[8].raw = vec![0x3c, 1];
    let mut relocated = example(true);
    relocated.insns[11].reloc = true;
    for mut e in [wide, wrong_owner, wrong_result, test, relocated] {
        assert!(matches!(e.attempt_near_call(0), RowVerdict::Next));
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
    }
}
