use super::*;
use crate::model::ParamSlotMirror;
use crate::s1b::{RowVerdict, SpanCtx};

// Use the original streams, but supply the lexical and signature evidence
// separately so a failure in parameter recovery cannot mask a row regression.
fn call(table: bool) -> Engine {
    let exe = crate::mz::parse_mz_bytes(include_bytes!("../../corpus/DIGIWARR.EXE")).unwrap();
    let (segment, at, size, target, owner, payload) = if table {
        (0x1760, 0xb4a, 79, 0x242, 0x9fe5, "Word")
    } else {
        (0xc6b0, 0x2e13, 78, 0x289e, 0x4c9f, "Byte")
    };
    let start = segment + at as usize;
    let code = crate::s6::disassemble_rs(&exe.image[start..start + size], at, &Default::default());
    assert_eq!(code.last().unwrap().branch_target, Some(target));
    let slot = |offset, ty: &str| ParamSlotMirror {
        offset, size: if offset == 6 { 4 } else { 2 }, typename: ty.into(),
        is_link: offset == 4, is_result: false, is_var: false, capacity: None,
    };
    let mut ctx = SpanCtx {
        g_plus: true, spans: vec![target, at, owner], body_start: at, body_end: at + size as i64,
        slots: vec![slot(4, "Word")], ..Default::default()
    };
    ctx.params.insert(target, vec![slot(14, "Word"), slot(12, "Word"), slot(10, payload),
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
