#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn slot(offset: i64, size: i64, name: &str, is_var: bool) -> ParamSlotMirror {
    ParamSlotMirror {
        offset, size, typename: name.into(), is_var, capacity: None, is_link: false,
        is_result: false,
    }
}

// TPC 7.0 G+, TPD0BB0.PAS:278-286 with a relocated unit entry.
fn pair() -> Engine {
    let bytes = [
        0x8d, 0xbe, 0, 0xfd, 0x16, 0x57, 0x8d, 0xbe, 0, 0xfa, 0x16, 0x57,
        0x6a, 1, 0x6a, 0, 0x9a, 0, 0, 7, 0,
    ];
    let mut ctx = SpanCtx { g_plus: true, body_end: bytes.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(768, ("A".into(), "buffer".into()));
    ctx.frame_locals.insert(1536, ("B".into(), "string".into()));
    ctx.entries.entry(7).or_default().insert(0, "CopyPair".into());
    ctx.cross_names.insert((7, 0), "U.CopyPair".into());
    ctx.cross_bytes.insert(7 << 16, 12);
    ctx.cross_slots.insert((7, 0), vec![
        slot(14, 4, "Pointer", false), slot(10, 4, "Pointer", false),
        slot(8, 2, "Boolean", false), slot(6, 2, "Boolean", false),
    ]);
    Engine::new(disassemble_rs(&bytes, 0, &[19].into()), ctx, false)
}

#[test]
fn address_and_boolean_order() {
    let mut e = pair();
    assert!(matches!(e.attempt_param_call(0), RowVerdict::Commit(9)));
    assert_eq!(e.found.flats[&0], (21, vec!["  U.CopyPair(@A, @B, True, False);".into()]));
    assert!(e.found.crossed.contains(&(7, 0)));
}

#[test]
fn same_segment_far_entry_and_var_parameter() {
    // PUSH CS; CALL rel16 as in TPD0C6B.PAS:1293-1298.
    let bytes = [0x8d, 0xbe, 0, 0xff, 0x16, 0x57, 0x6a, 0, 0x0e, 0xe8, 0x74, 0xff];
    let mut ctx = SpanCtx {
        g_plus: true, spans: vec![128], body_start: 256, body_end: 268, ..Default::default()
    };
    ctx.entries.entry(0).or_default().insert(128, "Update".into());
    ctx.frame_locals.insert(256, ("S".into(), "string".into()));
    ctx.params.insert(128, vec![slot(8, 4, "string", true), slot(6, 2, "Boolean", false)]);
    let mut e = Engine::new(disassemble_rs(&bytes, 256, &Default::default()), ctx, false);
    assert!(matches!(e.attempt_param_call(0), RowVerdict::Commit(6)));
    assert_eq!(e.found.flats[&256], (268, vec!["  Update(S, False);".into()]));
}

#[test]
fn require_application_entry_matching_formals_and_canonical_pushes() {
    for edit in [
        |e: &mut Engine| e.ctx.system_seg = Some(7),
        |e: &mut Engine| e.ctx.g_plus = false,
        |e: &mut Engine| e.insns[6].raw[1] = 2,
        |e: &mut Engine| e.insns[8].reloc = false,
        |e: &mut Engine| e.ctx.cross_slots.get_mut(&(7, 0)).unwrap()[0].is_var = true,
        |e: &mut Engine| e.ctx.cross_slots.get_mut(&(7, 0)).unwrap()[3].typename = "Word".into(),
        |e: &mut Engine| { e.jumpers.insert(6, vec![42]); },
        |e: &mut Engine| e.ctx.entries.clear(),
    ] {
        let mut e = pair();
        edit(&mut e);
        assert!(matches!(e.attempt_param_call(0), RowVerdict::Next));
        assert!(e.consumed.is_empty() && e.found.crossed.is_empty());
    }
}
