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
fn owner_passes_a_word_local_before_the_child_link() {
    let mut ctx = example(false).ctx;
    let bytes = b"\xff\x76\xfa\x55\xe8\xe9\xff";
    ctx.body_end = ctx.body_start + bytes.len() as i64;
    ctx.frame_locals.insert(6, ("Count".into(), "word".into()));
    let mut e = Engine::new(disassemble_rs(bytes, ctx.body_start, &Default::default()), ctx, false);
    assert_eq!(e.attempt_near_call(0), RowVerdict::Next);
    e.ctx.params.get_mut(&0xce).unwrap()[0].typename = "Word".into();
    e.ctx.nested_owners.insert(0xce, 0xca);
    assert_eq!(e.attempt_near_call(0), RowVerdict::Next);
    e.ctx.nested_owners.insert(0xce, 0xdb);
    e.label_addrs.insert(e.insns[1].addr);
    assert_eq!(e.attempt_near_call(0), RowVerdict::Next);
    e.label_addrs.clear();
    assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(3));
    assert_eq!(e.found.flats[&0xde].1, ["  P00CE(Count);"]);
}

#[test]
fn sibling_word_argument_needs_the_captured_byte_and_reloaded_link() {
    let mut ctx = example(true).ctx;
    let bytes = b"\x8b\x7e\x04\x36\xc4\x7d\x0c\x26\x8a\x05\x30\xe4\x40\x50\x8b\x7e\x04\x57\xe8\xd0\xff";
    ctx.body_end = ctx.body_start + bytes.len() as i64;
    ctx.params.insert(0x5a, vec![slot(6, "Word", false), slot(4, "Word", false)]);
    let mut e = Engine::new(disassemble_rs(bytes, ctx.body_start, &Default::default()), ctx, false);
    e.ctx.nested_owners.insert(0x5a, 0x72);
    assert_eq!(e.attempt_near_call(0), RowVerdict::Next);
    e.ctx.nested_owners.insert(0x5a, 0xc3);
    e.label_addrs.insert(e.insns[6].addr);
    assert_eq!(e.attempt_near_call(0), RowVerdict::Next);
    e.label_addrs.clear();
    assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(9));
    assert_eq!(e.found.flats[&0x75].1, ["  P005A(A0 + 1);"]);
}

#[test]
fn sibling_word_result_requires_signed_bounds_and_a_common_join() {
    let mut ctx = example(true).ctx;
    let bytes = b"\x8b\x7e\x04\x57\xe8\xc4\xff\x89\x46\xfc\x83\x7e\xfc\x01\x7c\x18\
                  \x8b\x7e\x04\x36\xc4\x7d\x0c\x26\x8a\x45\x07\x30\xe4\x3b\x46\xfc\
                  \x7c\x06\x8a\x46\xfc\x26\x88\x05";
    ctx.body_end = ctx.body_start + bytes.len() as i64;
    ctx.params.insert(0x40, vec![slot(4, "Word", false)]);
    ctx.results.insert(0x40, "Word".into());
    ctx.frame_locals.insert(4, ("N".into(), "integer".into()));
    let mut e = Engine::new(disassemble_rs(bytes, ctx.body_start, &Default::default()), ctx, false);
    e.insns[5].branch_target = Some(e.ctx.body_end - 3);
    assert_eq!(e.attempt_near_call(0), RowVerdict::Next);
    e.insns[5].branch_target = Some(e.ctx.body_end);
    e.insns[11].raw[0] = 0x72;
    assert_eq!(e.attempt_near_call(0), RowVerdict::Next);
    e.insns[11].raw[0] = 0x7c;
    assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(14));
    assert_eq!(e.found.flats[&0x75].1, [
        "  N := Integer(P0040);",
        "  if N >= 1 then begin",
        "    if Ord(PChar(@A0)[7]) >= N then A0 := Byte(N);",
        "  end;",
    ]);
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
fn signed_sibling_result_adds_an_integer_before_the_store() {
    let template = example(true);
    let mut bytes: Vec<_> = template.insns[..10].iter().flat_map(|i| i.raw.clone()).collect();
    bytes.extend_from_slice(b"\x8b\x7e\x04\x57\xe8\xac\xff\x98\x03\x46\xfe\x89\x46\xfc");
    let mut ctx = template.ctx;
    ctx.body_end = ctx.body_start + bytes.len() as i64;
    ctx.frame_locals.insert(2, ("I".into(), "byte".into()));
    ctx.frame_locals.insert(4, ("Sum".into(), "integer".into()));
    let mut e = Engine::new(disassemble_rs(&bytes, ctx.body_start, &Default::default()), ctx, false);
    assert_eq!(e.attempt_near_call(0), RowVerdict::Next);
    assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
    e.ctx.frame_locals.get_mut(&2).unwrap().1 = "integer".into();
    assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(16));
    assert_eq!(e.found.flats[&0x75].1, ["  Sum := ShortInt(P0040(RowsA0[A0, 0])) + I;"]);
}

#[test]
fn sibling_result_reuses_a_parent_pointer_after_pascal_field_reads() {
    let template = example(true);
    let mut bytes: Vec<_> = template.insns[..2].iter().flat_map(|i| i.raw.clone()).collect();
    bytes.extend_from_slice(b"\x26\x8a\x85\x00\x01\x88\x46\xff\x26\x8a\x85\x02\x01\x88\x46\xfe");
    bytes.extend(template.insns[12..20].iter().flat_map(|i| i.raw.clone()));
    bytes.extend_from_slice(b"\x8b\x7e\x04\x57\xe8\x9b\xff\x98\x89\x46\xfc");
    let mut ctx = template.ctx;
    ctx.body_end = ctx.body_start + bytes.len() as i64;
    ctx.frame_locals.insert(1, ("X".into(), "byte".into()));
    ctx.frame_locals.insert(2, ("Y".into(), "byte".into()));
    ctx.frame_locals.insert(4, ("I".into(), "integer".into()));
    let mut e = Engine::new(disassemble_rs(&bytes, ctx.body_start, &Default::default()), ctx, false);
    let start = e.insns[6].addr;
    assert_eq!(e.attempt_near_call(6), RowVerdict::Next);
    assert_eq!(e.attempt_far_store(0), RowVerdict::Commit(6));
    e.label_addrs.insert(start);
    assert_eq!(e.attempt_near_call(6), RowVerdict::Next);
    assert!(e.ctx.index_views.is_empty() && !e.consumed.contains(&6));
    e.label_addrs.remove(&start);
    assert_eq!(e.attempt_near_call(6), RowVerdict::Commit(19));
    assert_eq!(e.found.flats[&start].1, ["  I := ShortInt(P0040(RowsA0[A0, 1]));"]);
    assert_eq!(e.ctx.index_views["RowsA0"], "array[0..255, 0..2] of Byte absolute A0");
}

#[test]
fn signed_sibling_sum_accepts_a_word_from_frame_partitioning() {
    use tpdecomp_rs::frame_layout::{partition_locals, FrameEvidence};

    let template = example(true);
    let mut bytes: Vec<_> = template.insns[..10].iter().flat_map(|i| i.raw.clone()).collect();
    bytes.extend_from_slice(b"\x8b\x7e\x04\x57\xe8\xac\xff\x98\x89\x46\xfe");
    bytes.extend(template.insns[10..20].iter().flat_map(|i| i.raw.clone()));
    bytes.extend_from_slice(b"\x8b\x7e\x04\x57\xe8\x88\xff\x98\x03\x46\xfe\x89\x46\xfc");
    bytes.extend_from_slice(b"\x83\x7e\xfc\x10\x7e\x00");
    let mut ctx = template.ctx;
    ctx.body_end = ctx.body_start + bytes.len() as i64;
    let code = disassemble_rs(&bytes, ctx.body_start, &Default::default());
    ctx.frame_locals = partition_locals(&code, 4, 0, &FrameEvidence::default()).unwrap().1;
    assert_eq!(ctx.frame_locals[&2].1, "word");
    let mut e = Engine::new(code, ctx, false);
    assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(15));
    assert_eq!(e.attempt_near_call(15), RowVerdict::Commit(31));
    assert_eq!(e.found.flats[&e.insns[15].addr].1,
        ["  L4 := ShortInt(P0040(RowsA0[A0, 1])) + Integer(L2);"]);
}

#[test]
fn sibling_call_accepts_a_fixed_byte_or_signed_absolute_result() {
    for (prefix, tail, value, bad) in [
        (10, &b"\x8b\x7e\x04\x36\xc4\x7d\x0c\x26\x8a\x85\x34\x01\x50\x8b\x7e\x04\x57\xe8\xb9\xff"[..],
            "Ord(PChar(@A0)[308])", 6),
        (23, &b"\x98\x99\x31\xd0\x29\xd0\x50\x8b\x7e\x04\x57\xe8\x9f\xff"[..],
            "Abs(ShortInt(P0040(RowsA0[A0, 1])))", 5),
    ] {
        let template = example(true);
        let mut bytes: Vec<_> = template.insns[..prefix].iter().flat_map(|i| i.raw.clone()).collect();
        let corrupt = bytes.len() + bad;
        bytes.extend_from_slice(tail);
        let mut ctx = template.ctx;
        ctx.body_end = ctx.body_start + bytes.len() as i64;
        let mut e = Engine::new(disassemble_rs(&bytes, ctx.body_start, &Default::default()), ctx.clone(), false);
        assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(e.insns.len() as i64));
        assert_eq!(e.found.flats[&0x75].1, [format!("  P005A(RowsA0[A0, 0], {value});")]);

        // Change the parent slot or the register subtracted from AX.
        bytes[corrupt] ^= 8;
        let mut e = Engine::new(disassemble_rs(&bytes, ctx.body_start, &Default::default()), ctx, false);
        assert_eq!(e.attempt_near_call(0), RowVerdict::Next);
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
    }
}

#[test]
fn signed_sibling_result_passes_through_a_far_byte_function() {
    let template = example(true);
    let mut bytes: Vec<_> = template.insns[..23].iter().flat_map(|i| i.raw.clone()).collect();
    let mut ctx = template.ctx;
    let relocation = ctx.body_start + bytes.len() as i64 + 5;
    bytes.extend_from_slice(b"\x98\x50\x9a\x10\0\x08\0\x50\x8b\x7e\x04\x57\xe8\x9e\xff");
    ctx.body_end = ctx.body_start + bytes.len() as i64;
    ctx.cross_slots.insert((8, 16), vec![slot(6, "Integer", false)]);
    ctx.cross_names.insert((8, 16), "Sign".into());
    let mut e = Engine::new(disassemble_rs(&bytes, ctx.body_start, &[relocation].into()), ctx, false);
    assert_eq!(e.attempt_near_call(0), RowVerdict::Next);
    e.ctx.cross_results.insert((8, 16), "Byte".into());
    assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(30));
    assert_eq!(e.found.flats[&0x75].1, ["  P005A(RowsA0[A0, 0], Sign(ShortInt(P0040(RowsA0[A0, 1]))));"]);
}

#[test]
fn sibling_calls_store_signed_words_and_pass_the_low_byte() {
    let parent = [0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 12];
    let index = [0x26, 0x8a, 0x45, 7, 0x30, 0xe4, 0xd1, 0xe0, 3, 0xf8];
    for store in [true, false] {
        let mut ctx = example(true).ctx;
        ctx.slots.insert(0, slot(6, "Byte", false));
        ctx.ancestor_param_names.insert((0xc3, 0), "Data".into());
        let mut bytes = Vec::new();
        if !store {
            bytes.extend(parent);
            bytes.extend([0x26, 0x88, 0x45, 7]);
        }
        let start = ctx.body_start + bytes.len() as i64;
        bytes.extend([0x8a, 0x46, 6, 0x50]);
        let (pos, expected) = if store {
            bytes.extend([0x8b, 0x7e, 4, 0x57, 0xe8, 0xc0, 0xff, 0x98, 0x8b, 0xd0]);
            bytes.extend(parent);
            bytes.extend(index);
            bytes.extend([0x26, 0x89, 0x55, 32]);
            (0, "  WordsData.Items[Ord(PChar(@Data)[7])] := ShortInt(P0040(A0));")
        } else {
            bytes.extend(index);
            bytes.extend([0x26, 0x8a, 0x45, 32, 0x50, 0x8b, 0x7e, 4, 0x57, 0xe8]);
            bytes.extend((0x5a - ctx.body_start as i16 - bytes.len() as i16 - 2).to_le_bytes());
            (3, "  P005A(A0, Byte(WordsData.Items[Ord(PChar(@Data)[7])]));")
        };
        ctx.body_end = ctx.body_start + bytes.len() as i64;
        let mut e = Engine::new(disassemble_rs(&bytes, ctx.body_start, &Default::default()), ctx, false);
        if store {
            e.insns[13].raw[2] = 0x45; // AX instead of DX
        }
        assert_eq!(e.attempt_near_call(pos), RowVerdict::Next);
        assert!(e.ctx.index_views.is_empty());
        if store {
            e.insns[13].raw[2] = 0x55;
        } else {
            e.found.flats.insert(e.ctx.body_start, (start, vec!["  PChar(@Data)[7] := #1;".into()]));
        }
        assert_eq!(e.attempt_near_call(pos), RowVerdict::Commit(e.insns.len() as i64));
        assert_eq!(e.found.flats[&start].1, [expected]);
        assert!(e.ctx.index_views["WordsData"].contains("array[0..31] of Byte"));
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
