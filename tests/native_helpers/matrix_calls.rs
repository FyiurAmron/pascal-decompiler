use super::*;
use crate::model::ParamSlotMirror;
use crate::s1b::{RowVerdict, SpanCtx};

// Use the original streams, but supply the lexical and signature evidence
// separately so a failure in parameter recovery cannot mask a row regression.
fn call(table: bool) -> Engine {
    matrix_fixture(table, false)
}

fn matrix_fixture(table: bool, string_row: bool) -> Engine {
    let exe = crate::mz::parse_mz_bytes(include_bytes!("../../corpus/DIGIWARR.EXE")).unwrap();
    let (segment, at, size, target, owner, payload) = if table {
        (0x1760, 0xb4a, 79, 0x242, 0x9fe5, "Word")
    } else if string_row {
        (0xc6b0, 0x31bc, 58, 0x297c, 0x4c9f, "string")
    } else {
        (0xc6b0, 0x2e13, 78, 0x289e, 0x4c9f, "Byte")
    };
    let start = segment + at as usize;
    let code = crate::s6::disassemble_rs(&exe.image[start..start + size], at, &Default::default());
    assert_eq!(code.last().unwrap().branch_target, Some(target));
    let slot = |offset, ty: &str| ParamSlotMirror {
        offset, size: if offset == 6 || ty == "string" { 4 } else { 2 }, typename: ty.into(),
        is_link: offset == 4, is_result: false, is_var: false, capacity: None,
    };
    let mut ctx = SpanCtx {
        g_plus: true, spans: vec![target, at, owner], body_start: at, body_end: at + size as i64,
        slots: vec![slot(4, "Word")], ..Default::default()
    };
    let extra = if string_row { 2 } else { 0 };
    ctx.params.insert(target, vec![slot(14 + extra, "Word"), slot(12 + extra, "Word"), slot(10, payload),
        slot(6, "Pointer"), slot(4, "Word")]);
    ctx.nested_owners.insert(target, owner);
    if table {
        ctx.nested_owners.extend([(at, 0x9000), (0x9000, owner)]);
        ctx.outer_frames.insert(at, Default::default());
        ctx.outer_buffers.insert(at, Default::default());
        ctx.outer_frames.insert(0x9000, [(132, ("L132".into(), "pointer".into()))].into());
        ctx.outer_buffers.insert(0x9000, [(4600, ("Pad2".into(), 2919))].into());
        for depth in [257, 258] {
            ctx.frame_locals.insert(depth, (format!("L{depth}"), "byte".into()));
        }
        ctx.variables.insert(82, ("Data[0]".into(), "byte".into()));
        ctx.arrays.insert(82, ("Data".into(), 870));
    } else {
        ctx.nested_owners.insert(at, owner);
        let frame = ctx.outer_frames.entry(at).or_default();
        frame.insert(4, ("L4".into(), "pointer".into()));
        for depth in 8427..=8429 {
            frame.insert(depth, (format!("L{depth}"), "byte".into()));
        }
        ctx.outer_buffers.insert(at, [(8426, ("Pad2".into(), 6751))].into());
    }
    Engine::new(code, ctx, false)
}

#[test]
fn captured_products_keep_the_parent_link_for_the_table_index() {
    // Static TPC 7.0 -B -GD reproduced all four consecutive calls.
    let exe = crate::mz::parse_mz_bytes(include_bytes!("../../corpus/DIGIWARR.EXE")).unwrap();
    let fixture = |at: i64, size: usize| {
        let start = 0x1760 + at as usize;
        let code = crate::s6::disassemble_rs(&exe.image[start..start + size], at, &Default::default());
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0x2e5, 0x91b1, 0x9fe5], body_start: at, body_end: at + size as i64,
            linked_prefix_end: Some(872), ..Default::default()
        };
        let slots = call(true).ctx.params[&0x242].clone();
        ctx.variables.insert(82, ("Data[0]".into(), "byte".into()));
        ctx.arrays.insert(82, ("Data".into(), 870));
        ctx.slots.push(slots.last().unwrap().clone());
        ctx.params.insert(0x2e5, slots);
        ctx.nested_owners.extend([(0x2e5, 0x9fe5), (0x91b1, 0x9fe5)]);
        ctx.outer_frames.insert(0x91b1, [(132, ("L132".into(), "pointer".into()))].into());
        ctx.outer_buffers.insert(0x91b1, [
            (4600, ("Pad2".into(), 2919)), (5784, ("Pad4".into(), 1182)), (6550, ("Pad6".into(), 764)),
        ].into());
        Engine::new(code, ctx, false)
    };
    for (i, pad, offset) in [(0, 4, 1174), (1, 4, 1170), (2, 6, 756), (3, 6, 752)] {
        let at = 0x9280 + 63 * i;
        let mut e = fixture(at, 63);
        assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(19));
        let x = format!("Word((@Pad{pad}[{offset}])^)");
        let y = format!("Word((@Pad{pad}[{}])^)", offset + 2);
        assert_eq!(e.found.flats[&at].1, [
            format!("  P02E5({x} * 20, {y} * 20,"),
            format!("    W005C[ShortInt(OuterGrid4182x50.Rows[{x}, {y}])], L132);"),
        ]);
    }
    for fault in 0..3 {
        let mut e = fixture(0x9280, 63);
        match fault {
            0 => e.insns[5].raw[3] ^= 2,
            1 => e.insns[6].raw[3] ^= 2,
            _ => e.ctx.outer_buffers.get_mut(&0x91b1).unwrap().get_mut(&5784).unwrap().1 = 1177,
        }
        assert_eq!(e.matrix_call(0), None);
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
    }

    // Static TPC 7.0 -B -GD also reproduced two calls whose coordinates
    // come from the same packed cell. Supply independent Word field evidence.
    let cells = |at| {
        let mut e = fixture(at, 167);
        for depth in [403, 404] {
            e.ctx.frame_locals.insert(depth, (format!("L{depth}"), "byte".into()));
        }
        let mut evidence = crate::ancestor_arrays::Evidence::default();
        let mut access = e.insns[24..35].to_vec();
        for disp in [0x2a, 0x30, 0x32, 0x34, 0x36] {
            access[10].raw[3] = disp;
            evidence.observe(&access, 1);
        }
        let mut locals = vec![("Pad7".into(), "array[0..9129] of Byte".into(), 9130)];
        e.ctx.unit_arrays.insert(0x9fe5, evidence.declare(&mut locals, 9130));
        e
    };
    for (at, field) in [(0x93a0, 10), (0x9447, 6)] {
        let mut e = cells(at);
        assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(59));
        let cell = "Grid9130R413C20D9430.Rows[ShortInt(L404)].Cells[ShortInt(L403)]";
        assert_eq!(e.found.flats[&at].1, [
            format!("  P02E5({cell}.F{field} * 20,"),
            format!("    {cell}.F{} * 20,", field + 2),
            "    W005C[ShortInt(OuterGrid4182x50.Rows[".to_owned(),
            format!("    {cell}.F{field},"),
            format!("    {cell}.F{}])], L132);", field + 2),
        ]);
        assert_eq!(e.found.array_refs.len(), 1);
    }
    for (ins, byte) in [(12, 2), (34, 3), (45, 3), (48, 1)] {
        let mut e = cells(0x93a0);
        e.insns[ins].raw[byte] ^= 2;
        assert_eq!(e.matrix_call(0), None);
        assert!(e.ctx.index_views.is_empty() && e.found.array_refs.is_empty() && e.consumed.is_empty());
    }
}

#[test]
fn local_words_share_a_signed_row_and_forward_a_pointer() {
    // Static TPC 7.0 /B /GD: the two halves of one local byte buffer
    // use different lower bounds. The third push may instead come from DS.
    let exe = crate::mz::parse_mz_bytes(include_bytes!("../../corpus/DIGIWARR.EXE")).unwrap();
    let fixture = |at: i64, size: usize| {
        let start = 0x1760 + at as usize;
        let code = crate::s6::disassemble_rs(&exe.image[start..start + size], at, &Default::default());
        let slot = |offset, ty: &str| ParamSlotMirror {
            offset, size: if offset == 6 { 4 } else { 2 }, typename: ty.into(),
            is_link: offset == 4, is_result: false, is_var: false, capacity: None,
        };
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0x4b3, 0x91b1, 0x9fe5], body_start: at, body_end: at + size as i64,
            slots: vec![slot(4, "Word")], linked_prefix_end: Some(872), ..Default::default()
        };
        ctx.params.insert(0x4b3, vec![slot(14, "Integer"), slot(12, "Integer"), slot(10, "Word"),
            slot(6, "Pointer"), slot(4, "Word")]);
        ctx.nested_owners.extend([(0x4b3, 0x9fe5), (0x91b1, 0x9fe5)]);
        ctx.outer_frames.insert(0x91b1, [(132, ("L132".into(), "pointer".into()))].into());
        ctx.frame_locals.insert(403, ("L403".into(), "byte".into()));
        ctx.frame_buffers.insert(400, ("Pad1".into(), 400));
        Engine::new(code, ctx, false)
    };
    for (at, base, bounds) in [(0x94f8, 400, "0..39"), (0x95d6, 200, "-20..19")] {
        let mut e = fixture(at, 53);
        assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(17));
        let name = format!("Words{base}x10");
        assert_eq!(e.ctx.index_views[&name], format!("array[{bounds},0..4] of Word absolute Pad1"));
        assert_eq!(e.found.flats[&at].1[0], format!(
            "  P04B3({name}[ShortInt(L403),3], {name}[ShortInt(L403),4], {name}[ShortInt(L403),0], L132);"));
    }
    let mut e = fixture(0x956d, 45);
    assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(14));
    assert!(e.found.flats[&0x956d].1[0].ends_with(", W009E[0], L132);"));
    for fault in 0..4 {
        let mut e = fixture(0x94f8, 53);
        match fault {
            0 => e.insns[7].raw[2] ^= 1,
            1 => e.insns[6].raw[2] += 2,
            2 => e.ctx.frame_buffers.clear(),
            _ => e.ctx.params.get_mut(&0x4b3).unwrap()[0].is_var = true,
        }
        assert_eq!(e.matrix_call(0), None);
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
    }
}

#[test]
fn folded_string_row_forwards_its_length_byte() {
    let mut e = matrix_fixture(false, true);
    assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(22));
    assert_eq!(e.ctx.index_views["OuterStrings8453x27"], "array[1..250] of string[26] absolute Pad2");
    assert_eq!(e.found.flats[&0x31bc].1,
        ["  P297C(5, L8429, OuterStrings8453x27[L8427 + L8429 - 1], L4);"]);

    for bad in 0..4 {
        let mut e = matrix_fixture(false, true);
        match bad {
            0 => e.ctx.params.get_mut(&0x297c).unwrap()[2].is_var = true,
            1 => e.insns[14].raw[2] ^= 1,
            2 => e.insns[5].raw[3] ^= 1,
            _ => { e.ctx.frame_locals.insert(1, ("pad2".into(), "byte".into())); }
        }
        assert_eq!(e.matrix_call(0), None);
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
    }
}

#[test]
fn folded_row_and_direct_byte_payload() {
    let mut e = call(false);
    assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(28));
    assert_eq!(e.ctx.index_views["OuterGrid8453x27"], "array[1..250,0..26] of Byte absolute Pad2");
    assert_eq!(e.found.flats[&0x2e13].1,
        ["  P289E(L8428 + 4, L8429, OuterGrid8453x27[L8427 + L8429 - 1, L8428], L4);"]);
}

#[test]
fn signed_grid_subscript_selects_a_word_from_ds() {
    let mut e = call(true);
    assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(29));
    assert_eq!(e.ctx.index_views["W005C"], "array[-5..127] of Word absolute Data");
    assert!(e.ctx.index_views["OuterGrid2x4182x50"].contains("Prefix: array[0..417]"));
    assert_eq!(e.found.flats[&0xb4a].1, [
        "  P0242(ShortInt(L257) * 20, ShortInt(L258) * 20,",
        "    W005C[ShortInt(OuterGrid2x4182x50.Rows[ShortInt(L257), ShortInt(L258)])], L132);",
    ]);
}

#[test]
fn sibling_frame_proves_the_forwarded_pointer_only_if_visible() {
    let mut e = call(true);
    let owner = e.ctx.outer_frames.shift_remove(&0x9000).unwrap();
    e.ctx.outer_frames.insert(0x242, owner);
    let nearer = e.ctx.outer_frames.get_mut(&0xb4a).unwrap();
    nearer.insert(2, ("l132".into(), "word".into()));
    assert_eq!(e.matrix_call(0), None);
    e.ctx.outer_frames.get_mut(&0xb4a).unwrap().clear();
    e.ctx.outer_frames.insert(0x9000, [(132, ("L132".into(), "word".into()))].into());
    assert_eq!(e.matrix_call(0), None);
    e.ctx.outer_frames.shift_remove(&0x9000);
    assert_eq!(e.matrix_call(0), Some(29));
}

#[test]
fn mismatched_signature_or_missing_storage_keeps_the_whole_call() {
    for table in [true, false] {
        let mut e = call(table);
        let slots = e.ctx.params.values_mut().next().unwrap();
        slots[3].typename = "Word".into();
        slots[3].is_var = true;
        assert_eq!(e.matrix_call(0), None);
        let mut e = call(table);
        e.ctx.params.values_mut().next().unwrap()[2].typename = if table { "Byte" } else { "Word" }.into();
        assert_eq!(e.matrix_call(0), None);
        let mut e = call(table);
        if table {
            e.ctx.variables.clear();
        } else {
            e.ctx.outer_buffers.clear();
        }
        assert_eq!(e.matrix_call(0), None);
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
    }
}
