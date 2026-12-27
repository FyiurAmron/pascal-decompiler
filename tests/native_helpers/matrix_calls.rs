use super::*;
use crate::model::ParamSlotMirror;
use crate::s1b::{RowVerdict, SpanCtx};

// Use the original streams, but supply the lexical and signature evidence
// separately so a failure in parameter recovery cannot mask a row regression.
fn call(table: bool) -> Engine {
    matrix_fixture(table, None)
}

fn matrix_fixture(table: bool, string_span: Option<(i64, usize)>) -> Engine {
    let exe = crate::mz::parse_mz_bytes(include_bytes!("../../corpus/DIGIWARR.EXE")).unwrap();
    let (segment, at, size, target, owner, payload) = if table {
        (0x1760, 0xb4a, 79, 0x242, 0x9fe5, "Word")
    } else if let Some((at, size)) = string_span {
        (0xc6b0, at, size, 0x297c, 0x4c9f, "string")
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
    let extra = if string_span.is_some() { 2 } else { 0 };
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
fn frame_products_and_signed_local_word_lookup() {
    // Static TPC 7.0 -B -GD reproduced the entire EXE with these three calls.
    let exe = crate::mz::parse_mz_bytes(include_bytes!("../../corpus/DIGIWARR.EXE")).unwrap();
    let fixture = |at: i64| {
        let start = 0x1760 + at as usize;
        let code = crate::s6::disassemble_rs(&exe.image[start..start + 42], at, &Default::default());
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0x242, 0x112a, 0x9fe5], body_start: at, body_end: at + 42,
            linked_prefix_end: Some(872), ..Default::default()
        };
        let slots = call(true).ctx.params[&0x242].clone();
        ctx.slots.push(slots.last().unwrap().clone());
        ctx.params.insert(0x242, slots);
        ctx.nested_owners.extend([(0x242, 0x9fe5), (0x112a, 0x9fe5)]);
        ctx.outer_frames.insert(0x112a, [(132, ("L132".into(), "pointer".into()))].into());
        ctx.program_gaps.insert(82, 870);
        for depth in [423, 424, 430, 432] {
            let kind = if depth < 430 { "byte" } else { "word" };
            ctx.frame_locals.insert(depth, (format!("L{depth}"), kind.into()));
        }
        Engine::new(code, ctx, false)
    };
    for (at, base, depth) in [(0x1149, 12, 424), (0x1175, 4, 424), (0x119f, 20, 423)] {
        let mut e = fixture(at);
        assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(14));
        let name = format!("Lookup{base:04X}C1");
        assert_eq!(e.found.flats[&at].1, [format!(
            "  P0242(L432 * 20, L430 * 20, {name}.A[ShortInt(L{depth})], L132);"
        )]);
        let mut decl = format!("  {name}: {};", e.ctx.index_views[&name]);
        crate::nested::unit_arrays::rebase_lookups(&mut decl, 82, 870, 872).unwrap();
        assert!(decl.ends_with("absolute LinkedDataPrefix;"));
    }
    for fault in 0..5 {
        let mut e = fixture(0x1149);
        match fault {
            0 => e.insns[3].raw[0] = 0x52,
            1 => e.insns[7].raw[1] = 0xe0,
            2 => e.insns[8].raw[1] = 0xb4,
            3 => e.ctx.program_gaps.clear(),
            _ => e.ctx.frame_locals.get_mut(&424).unwrap().1 = "word".into(),
        }
        assert_eq!(e.matrix_call(0), None);
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
    }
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
    // Static TPC 7.0 -B -GD reproduced the byte guards with a constant
    // buffer subscript. The indexed arguments overwrite the parent's DI.
    for (at, depth, size, pad) in [(0x9562, 5784, 1182, "Pad4"), (0x9640, 6550, 764, "Pad6")] {
        let mut e = fixture(at, 56);
        e.ctx.outer_buffers.insert(0x91b1, [(depth, (pad.into(), size))].into());
        assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(3));
        assert_eq!(e.found.conds[&at].1, format!("  if {pad}[{}] <> 0 then", size - 1));
        assert_eq!(e.attempt_param_call(3), RowVerdict::Commit(17));
    }
    for fault in 0..4 {
        let mut e = fixture(0x9562, 56);
        e.ctx.outer_buffers.insert(0x91b1, [(5784, ("Pad4".into(), 1182))].into());
        match fault {
            0 => { e.ctx.frame_buffers.insert(500, ("Pad4".into(), 20)); }
            1 => e.insns[5].raw[1] = 0xc0, // IMUL AX leaves DI live
            2 => { e.label_addrs.insert(e.insns[6].addr); }
            _ => e.insns[2].branch_target = Some(e.insns[16].addr),
        }
        assert_eq!(e.unit_link_updates(0), None);
        assert!(e.found.conds.is_empty() && e.consumed.is_empty());
    }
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
fn nested_coordinates_with_and_without_pointer_payload() {
    // Static TPC 7.0 -B -GD reproduced all six calls together.
    let exe = crate::mz::parse_mz_bytes(include_bytes!("../../corpus/DIGIWARR.EXE")).unwrap();
    let fixture = |at: i64, size: usize| {
        let start = 0x1760 + at as usize;
        let code = crate::s6::disassemble_rs(&exe.image[start..start + size], at, &Default::default());
        let slot = |offset, ty: &str| ParamSlotMirror {
            offset, size: if ty == "Pointer" { 4 } else { 2 }, typename: ty.into(),
            is_link: offset == 4, is_result: false, is_var: false, capacity: None,
        };
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0x3b8, 0x4b3, 0x8e86, 0x91b1, 0x9fe5],
            body_start: at, body_end: at + size as i64, slots: vec![slot(4, "Word")],
            ..Default::default()
        };
        ctx.params.insert(0x3b8, vec![slot(8, "Integer"), slot(6, "Integer"), slot(4, "Word")]);
        ctx.params.insert(0x8e86, vec![slot(8, "Byte"), slot(6, "Byte"), slot(4, "Word")]);
        ctx.nested_owners.insert(0x8e86, 0x91b1);
        ctx.params.insert(0x4b3, vec![slot(14, "Integer"), slot(12, "Integer"), slot(10, "Word"),
            slot(6, "Pointer"), slot(4, "Word")]);
        ctx.nested_owners.extend([(0x3b8, 0x9fe5), (0x4b3, 0x9fe5), (0x91b1, 0x9fe5)]);
        ctx.outer_frames.insert(0x91b1, [(132, ("L132".into(), "pointer".into()))].into());
        ctx.outer_buffers.insert(0x91b1, [(9130, ("Pad7".into(), 2570))].into());
        ctx.arrays.insert(2, ("Data".into(), 870));
        ctx.variables.insert(2, ("Data[0]".into(), "byte".into()));
        for depth in 403..=406 {
            ctx.frame_locals.insert(depth, (format!("L{depth}"), "byte".into()));
        }
        ctx.frame_buffers.insert(400, ("Pad1".into(), 400));
        let mut evidence = crate::ancestor_arrays::Evidence::default();
        let start = 0x1760 + 0x93a0;
        let loads = crate::s6::disassemble_rs(&exe.image[start..start + 167], 0x93a0, &Default::default());
        let mut access = loads[24..35].to_vec();
        for disp in [0x2a, 0x2c, 0x2e, 0x38, 0x3a] {
            access[10].raw[3] = disp;
            evidence.observe(&access, 1);
        }
        evidence.observe(&code, 1);
        let mut locals = vec![("Pad7".into(), "array[0..9129] of Byte".into(), 9130)];
        ctx.unit_arrays.insert(0x9fe5, evidence.declare(&mut locals, 9130));
        Engine::new(code, ctx, false)
    };
    let cell = "Grid9130R413C20D9430.Rows[ShortInt(L404)].Cells[ShortInt(L403)]";
    // Static TPC 7.0 -B -GD: both values read the low byte of a Word.
    // The guard reads a separate Byte and the child receives BP.
    let mut e = fixture(0x982f, 102);
    assert!(e.cell_destination(0, 1).is_some(), "{:?}", e.ctx.unit_arrays[&0x9fe5]);
    assert_eq!(e.attempt_or_ands(0), RowVerdict::Commit(12));
    assert_eq!(e.found.ors[&0x982f].2, [format!("  if ({cell}.F19 <> 0) then")]);
    assert_eq!(e.attempt_param_call(12), RowVerdict::Commit(38));
    assert_eq!(e.found.flats[&0x9851].1, [
        format!("  P8E86(Byte({cell}.F14),"), format!("    Byte({cell}.F16));"),
    ]);
    assert_eq!(e.found.array_refs.len(), 1);
    let mut e = fixture(0x982f, 102);
    e.insns[10].raw[2] = 0x85; // ADD instead of CMP
    assert_eq!(e.unit_row_guard(0), None);
    assert!(e.found.array_refs.is_empty() && e.consumed.is_empty());
    for fault in 0..5 {
        let mut e = fixture(0x982f, 102);
        match fault {
            0 => e.insns[36].raw[0] = 0x57,
            1 => e.insns[24].raw[2] ^= 1,
            2 => e.ctx.params.get_mut(&0x8e86).unwrap()[0].typename = "Word".into(),
            3 => { e.ctx.nested_owners.insert(0x8e86, 0x9fe5); }
            _ => { e.label_addrs.insert(e.insns[34].addr); }
        }
        assert_eq!(e.matrix_call(12), None);
        assert!(e.found.array_refs.is_empty() && e.consumed.is_empty());
    }
    for (at, size, count, name) in [(0x96fa, 110, 38, "P04B3"), (0x97ea, 69, 25, "P03B8")] {
        let mut e = fixture(at, size);
        assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(count));
        let suffix = if count == 38 { format!(",\n    {cell}.F0, L132") } else { String::new() };
        assert_eq!(e.found.flats[&at].1.join("\n"), format!("  {name}({cell}.F2,\n    {cell}.F4{suffix});"));
        assert_eq!(e.found.array_refs.len(), 1);
    }
    for (at, base) in [(0x977d, 400), (0x97a7, 200)] {
        let mut e = fixture(at, 31);
        assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(11));
        let name = format!("Words{base}x10");
        assert_eq!(e.found.flats[&at].1[0], format!("  P03B8({name}[ShortInt(L403),3], {name}[ShortInt(L403),4]);"));
    }
    for (at, depth) in [(0x9772, 4602), (0x979c, 5786)] {
        let mut e = fixture(at, 42);
        e.ctx.outer_frames.get_mut(&0x91b1).unwrap().insert(depth, ("Flag".into(), "byte".into()));
        assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(3));
        assert_eq!(e.found.conds[&at].1, "  if Flag <> 0 then");
        assert_eq!(e.attempt_param_call(3), RowVerdict::Commit(14));
    }
    let mut e = fixture(0x991d, 71);
    assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(27));
    assert!(e.found.flats[&0x991d].1.join("").contains("W0030[ShortInt(OuterGrid9130x10["));
    let mut e = fixture(0x9964, 25);
    assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(11));
    assert_eq!(e.found.flats[&0x9964].1[0], "  P03B8(ShortInt(L405) * 20, ShortInt(L406) * 20);");
    for fault in 0..5 {
        let mut e = fixture(0x97ea, 69);
        match fault {
            0 => e.insns[11].raw[2] ^= 1,
            1 => e.insns[21].raw[3] ^= 8,
            2 => e.ctx.params.get_mut(&0x3b8).unwrap()[1].is_var = true,
            3 => e.insns[22].raw[2] = 6,
            _ => { e.label_addrs.insert(e.insns[11].addr); }
        }
        assert_eq!(e.matrix_call(0), None);
        assert!(e.consumed.is_empty() && e.found.array_refs.is_empty() && e.ctx.index_views.is_empty());
    }
}

#[test]
fn local_byte_delays_the_string_row_link() {
    let fixture = || {
        let mut e = matrix_fixture(false, Some((0x2d40, 54)));
        e.ctx.frame_locals.insert(1, ("L1".into(), "byte".into()));
        e
    };
    let mut e = fixture();
    assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(22));
    assert_eq!(e.found.flats[&0x2d40].1,
        ["  P297C(5, L1, OuterStrings8453x27[L8427 + L1 - 1], L4);"]);
    assert_eq!(e.ctx.index_views["OuterStrings8453x27"], "array[1..250] of string[26] absolute Pad2");
    for bad in 0..3 {
        let mut e = fixture();
        match bad {
            0 => e.insns[4].raw[2] ^= 1,
            1 => e.insns[7].raw[2] = 6,
            _ => e.ctx.frame_locals.get_mut(&1).unwrap().1 = "shortint".into(),
        }
        assert_eq!(e.matrix_call(0), None);
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
    }
}

#[test]
fn folded_string_row_forwards_its_length_byte() {
    let mut e = matrix_fixture(false, Some((0x31bc, 58)));
    assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(22));
    assert_eq!(e.ctx.index_views["OuterStrings8453x27"], "array[1..250] of string[26] absolute Pad2");
    assert_eq!(e.found.flats[&0x31bc].1,
        ["  P297C(5, L8429, OuterStrings8453x27[L8427 + L8429 - 1], L4);"]);

    for bad in 0..4 {
        let mut e = matrix_fixture(false, Some((0x31bc, 58)));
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
fn signed_products_with_a_direct_word_and_ancestor_pointer() {
    // The following call keeps both products but folds a constant index.
    let exe = crate::mz::parse_mz_bytes(include_bytes!("../../corpus/DIGIWARR.EXE")).unwrap();
    let fixture = || {
        let mut ctx = call(true).ctx;
        ctx.body_start = 0xb99;
        ctx.body_end = 0xbc4;
        ctx.linked_prefix_end = Some(872);
        let code = crate::s6::disassemble_rs(&exe.image[0x1760 + 0xb99..0x1760 + 0xbc4],
            ctx.body_start, &Default::default());
        Engine::new(code, ctx, false)
    };
    let mut e = fixture();
    assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(15));
    assert_eq!(e.ctx.index_views["W0070"], "array[-55..127] of Word absolute LinkedDataPrefix");
    assert_eq!(e.found.flats[&0xb99].1, [
        "  P0242(ShortInt(L257) * 20, ShortInt(L258) * 20, W0070[0], L132);"
    ]);
    for fault in 0..4 {
        let mut e = fixture();
        match fault {
            0 => e.insns[5].raw = vec![0x30, 0xe4],
            1 => e.insns[7].raw[0] = 0x52,
            2 => e.ctx.linked_prefix_end = Some(113),
            _ => e.insns[10].raw[3] = 6,
        }
        assert_eq!(e.matrix_call(0), None);
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
    }
}

#[test]
fn signed_grid_lookup_rebases_a_folded_word_table() {
    let exe = crate::mz::parse_mz_bytes(include_bytes!("../../corpus/DIGIWARR.EXE")).unwrap();
    let fixture = |at: i64, size: usize, depth: i64| {
        let start = 0x1760 + at as usize;
        let code = crate::s6::disassemble_rs(&exe.image[start..start + size], at, &Default::default());
        let mut slots = call(true).ctx.params[&0x242].clone();
        for slot in &mut slots[..2] { slot.typename = "Integer".into(); }
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0x4b3, at, 0x9fe5], body_start: at, body_end: at + size as i64,
            slots: vec![slots[4].clone()], linked_prefix_end: Some(872), ..Default::default()
        };
        ctx.params.insert(0x4b3, slots);
        ctx.nested_owners.extend([(0x4b3, 0x9fe5), (at, 0x9fe5)]);
        ctx.outer_frames.insert(at, [(132, ("L132".into(), "pointer".into()))].into());
        ctx.outer_buffers.insert(at, [(9130, ("Pad7".into(), 2570))].into());
        ctx.program_gaps.insert(82, 870);
        for d in [depth, depth + 1] {
            ctx.frame_locals.insert(d, (format!("L{d}"), "byte".into()));
        }
        Engine::new(code, ctx, false)
    };
    for (at, size, depth) in [(0x991d, 71, 405), (0x9d70, 67, 1)] {
        let mut e = fixture(at, size, depth);
        assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(27));
        let index = format!("OuterGrid9130x10[ShortInt(L{depth}), ShortInt(L{})]", depth + 1);
        assert!(e.found.flats[&at].1.join(" ").contains(&format!("Lookup0030C1.A[ShortInt({index})]")));
        let mut decl = format!("  Lookup0030C1: {};", e.ctx.index_views["Lookup0030C1"]);
        crate::nested::unit_arrays::rebase_lookups(&mut decl, 82, 870, 872).unwrap();
        assert!(decl.ends_with("P: array[1..46] of Byte; A: array[0..127] of Word end absolute LinkedDataPrefix;"));
    }
    let mut e = fixture(0x991d, 71, 405);
    // A one-byte anchor ending at the next declaration cannot hold a Word.
    e.ctx.variables.insert(48, ("Occupied".into(), "byte".into()));
    e.ctx.variables.insert(49, ("Next".into(), "byte".into()));
    assert_eq!(e.matrix_call(0), None);
    assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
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
