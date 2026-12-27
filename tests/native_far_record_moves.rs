#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn example(code: &[u8]) -> Engine {
    let mut ctx = SpanCtx {
        g_plus: true,
        body_end: code.len() as i64,
        slots: vec![ParamSlotMirror {
            offset: 4, size: 4, is_var: true, typename: "Byte".into(),
            capacity: None, is_link: false, is_result: false,
        }],
        ..Default::default()
    };
    ctx.frame_locals.insert(5, ("C".into(), "byte".into()));
    ctx.frame_locals.insert(2, ("H".into(), "word".into()));
    ctx.frame_locals.insert(4, ("L".into(), "word".into()));
    Engine::new(disassemble_rs(code, 0, &Default::default()), ctx, false)
}

// TPC 7.0 {$G+}, procedure DoIt(var A0: Byte); var H,L: Word; C,D: Byte;
#[test]
fn parameter_keeps_di_for_constants_siblings_and_locals() {
    let mut engine = example(&[
        0xc4,0x7e,4, 0x26,0xc6,5,1, 0x26,0xc6,0x85,0x9a,4,0,
        0x26,0x8b,0x85,0xf0,2, 0x26,0x89,0x85,0xf4,2,
        0x8a,0x46,0xfb, 0x26,0x88,0x45,123,
        0x26,0x8a,0x85,0xf0,2, 0x88,0x46,0xfb,
        0x03,0xf8, 0x26,0xc6,5,1,
    ]);
    assert!(matches!(engine.attempt_far_store(0), RowVerdict::Commit(9)));
    assert_eq!(engine.found.flats[&0].1, [
        "  PChar(@A0)[0] := #1;",
        "  PChar(@A0)[1178] := #0;",
        "  Word((@PChar(@A0)[756])^) := Word((@PChar(@A0)[752])^);",
        "  PChar(@A0)[123] := Chr(C);",
        "  C := Ord(PChar(@A0)[752]);",
    ]);
}

#[test]
fn with_keeps_local_pointer_for_byte_initializers() {
    let code = [0xc4,0x7e,0xfc, 0x26,0xc6,5,1, 0x26,0xc6,0x45,1,0,
        0x26,0xc6,0x85,0,1,17, 0x40];
    let mut engine = example(&code);
    engine.ctx.sub_sp = 8;
    assert!(matches!(engine.attempt_far_store(0), RowVerdict::Commit(2)));
    assert!(!engine.ctx.index_views.contains_key("Block4"));
    let mut engine = example(&code);
    engine.ctx.sub_sp = 262;
    engine.ctx.frame_buffers.insert(262, ("Pad1".into(), 256));
    engine.ctx.frame_ws = vec![1];
    assert!(matches!(engine.attempt_far_store(0), RowVerdict::Commit(4)));
    let mut engine = example(&code);
    engine.ctx.sub_sp = 10;
    assert!(matches!(engine.attempt_far_store(0), RowVerdict::Commit(4)));
    assert_eq!(engine.ctx.index_views["Block4"], "^TByteFields absolute L");
    assert_eq!(engine.ctx.index_views["TByteFields"], "type:record Cells: array[0..32766] of Byte end");
    assert_eq!(engine.found.flats[&0].1, [
        "  with Block4^ do begin",
        "    Cells[0] := 1;",
        "    Cells[1] := 0;",
        "    Cells[256] := 17;",
        "  end;",
    ]);
}

#[test]
fn with_copies_siblings_and_stops_before_a_live_load() {
    let code = [
        0xc4,0x7e,0xfc, 0x26,0x8a,5, 0x26,0x88,0x45,1,
        0x26,0x8b,0x45,2, 0x26,0x89,0x45,4, 0x26,0x8a,0x45,2,
    ];
    let mut engine = example(&code);
    engine.ctx.sub_sp = 10;
    assert!(matches!(engine.attempt_far_store(0), RowVerdict::Commit(5)));
    assert_eq!(engine.found.flats[&0].1, [
        "  with Block4^ do begin",
        "    Cells[1] := Cells[0];",
        "    Word((@Cells[4])^) := Word((@Cells[2])^);",
        "  end;",
    ]);
    let mut engine = example(&code);
    engine.ctx.sub_sp = 10;
    engine.jumpers.insert(6, vec![30]);
    assert!(matches!(engine.attempt_far_store(0), RowVerdict::Next));
    assert!(engine.ctx.index_views.is_empty());
}

#[test]
fn parent_store_requires_link_and_matching_width() {
    let mut engine = example(&[
        0xc4,0x7e,0xfc, 0x26,0x8a,0x45,6, 0x8b,0x7e,4, 0x36,0x88,0x85,0,0xff,
    ]);
    engine.ctx.spans = vec![0];
    engine.ctx.outer_frames.entry(0).or_default().insert(256, ("Last".into(), "byte".into()));
    assert!(matches!(engine.attempt_far_store(0), RowVerdict::Next));
    engine.ctx.slots[0].is_link = true;
    engine.ctx.slots[0].size = 2;
    engine.ctx.slots[0].is_var = false;
    engine.ctx.outer_frames.entry(0).or_default().insert(256, ("Last".into(), "word".into()));
    assert!(matches!(engine.attempt_far_store(0), RowVerdict::Next));
    assert!(engine.ctx.index_views.is_empty());
    engine.ctx.outer_frames.entry(0).or_default().insert(256, ("Last".into(), "byte".into()));
    assert!(matches!(engine.attempt_far_store(0), RowVerdict::Commit(4)));
    assert_eq!(engine.found.flats[&0].1, ["  Last := Ord(Fields4[6]);"]);
}

#[test]
fn random_word_field_requires_system_and_unbroken_setup() {
    let code = [
        0xa0,0x20,0, 0x30,0xe4, 0x50, 0x9a,0x40,0,0x30,0,
        0xc4,0x7e,0xfc, 0x26,0x89,0x85,0,1,
    ];
    let mut engine = example(&code);
    engine.ctx.helpers.insert(0x40, tpdecomp_rs::model::HelperMirror {
        name: "random_limit".into(), pops: 2, framed: false, note: String::new(),
    });
    engine.ctx.variables.insert(0x20, ("N".into(), "shortint".into()));
    engine.ctx.system_seg = Some(0x31);
    assert!(matches!(engine.attempt_far_store(0), RowVerdict::Next));
    engine.ctx.system_seg = Some(0x30);
    engine.jumpers.insert(11, vec![30]);
    assert!(matches!(engine.attempt_far_store(0), RowVerdict::Next));
    assert!(engine.ctx.index_views.is_empty() && engine.consumed.is_empty());
    engine.jumpers.clear();
    assert!(matches!(engine.attempt_far_store(0), RowVerdict::Commit(6)));
    assert_eq!(engine.ctx.index_views["Fields4"], "PChar absolute L");
    assert_eq!(engine.found.flats[&0].1, ["  Word((@Fields4[256])^) := Random(Byte(N));"]);
}

#[test]
fn pointer_alias_requires_reload_and_intact_pair() {
    let mut engine = example(&[0xc4,0x7e,0xfc, 0x26,0xc6,5,1, 0x26,0xc6,0x45,1,0]);
    engine.ctx.sub_sp = 10;
    engine.jumpers.insert(7, vec![30]);
    assert!(matches!(engine.attempt_far_store(0), RowVerdict::Commit(2)));
    assert!(!engine.ctx.index_views.contains_key("Block4"));
    assert_eq!(engine.ctx.index_views["Fields4"], "PChar absolute L");
    assert_eq!(engine.found.flats[&0].1, ["  Fields4[0] := #1;"]);
    let code = [0x8a,0x46,0xfb, 0xc4,0x7e,0xfc, 0x26,0x88,0x85,0xf4,2];
    let mut engine = example(&code);
    assert!(matches!(engine.attempt_far_store(0), RowVerdict::Commit(3)));
    assert_eq!(engine.found.flats[&0].1, ["  Fields4[756] := Chr(C);"]);
    let mut engine = example(&code);
    engine.ctx.frame_locals.shift_remove(&2);
    assert!(matches!(engine.attempt_far_store(0), RowVerdict::Next));
    assert!(engine.ctx.index_views.is_empty());
}

#[test]
fn entry_or_arithmetic_interrupts_the_copy() {
    let code = [0xc4,0x7e,4, 0x26,0x8b,0x85,0xf0,2, 0x26,0x89,0x85,0xf4,2];
    let mut engine = example(&code);
    engine.jumpers.insert(8, vec![30]);
    assert!(matches!(engine.attempt_far_store(0), RowVerdict::Next));
    let mut engine = example(&[0xc4,0x7e,4, 0x26,0x8b,0x85,0xf0,2, 0x40, 0x26,0x89,0x85,0xf4,2]);
    assert!(matches!(engine.attempt_far_store(0), RowVerdict::Next));
}
