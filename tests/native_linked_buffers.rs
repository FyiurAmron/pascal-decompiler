#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::{param_recovery, s3, s6::disassemble_rs};

// Static TPC 7.0 {$G+}: A: array[0..299] of Byte; B: array[0..199] of Byte.
// Child(A[20], @B[0], 1); Child(B[0], @A[20], 2) in the owner and its child.
const LOCAL: &[u8] = &[
    0x8d, 0xbe, 0xe8, 0xfe, 0x16, 0x57, 0x8d, 0xbe, 0x0c, 0xfe, 0x16, 0x57,
    0x6a, 1, 0x55, 0xe8, 0x59, 0xff,
    0x8d, 0xbe, 0x0c, 0xfe, 0x16, 0x57, 0x8d, 0xbe, 0xe8, 0xfe, 0x16, 0x57,
    0x6a, 2, 0x55, 0xe8, 0x47, 0xff,
];
const OUTER: &[u8] = &[
    0x8b, 0x7e, 4, 0x81, 0xc7, 0xe8, 0xfe, 0x16, 0x57,
    0x8b, 0x7e, 4, 0x81, 0xc7, 0x0c, 0xfe, 0x16, 0x57, 0x6a, 1, 0x55, 0xe8, 0xb8, 0xff,
    0x8b, 0x7e, 4, 0x81, 0xc7, 0x0c, 0xfe, 0x16, 0x57,
    0x8b, 0x7e, 4, 0x81, 0xc7, 0xe8, 0xfe, 0x16, 0x57, 0x6a, 2, 0x55, 0xe8, 0xa0, 0xff,
];

fn example(outer: bool) -> Engine {
    let (code, start, caller, target) = if outer { (OUTER, 0x52, 0x48, 0x22) }
        else { (LOCAL, 0x95, 0x86, 0) };
    let mut ctx = SpanCtx {
        g_plus: true, spans: vec![target, caller], body_start: start,
        body_end: start + code.len() as i64, ..Default::default()
    };
    let slot = |offset, size, typename: &str, is_var| ParamSlotMirror {
        offset, size, typename: typename.into(), is_var, capacity: None,
        is_link: offset == 4, is_result: false,
    };
    ctx.params.insert(target, vec![
        slot(12, 4, "Byte", true), slot(8, 4, "Pointer", false),
        slot(6, 2, "Byte", false), slot(4, 2, "Word", false),
    ]);
    ctx.nested_owners.insert(target, caller);
    ctx.entries.entry(0).or_default().insert(target, "Child".into());
    let buffers = [(300, ("A".into(), 300)), (500, ("B".into(), 200))].into();
    if outer {
        ctx.slots.push(slot(4, 2, "Word", false));
        ctx.nested_owners.insert(caller, 0x86);
        ctx.outer_buffers.insert(caller, buffers);
    } else {
        ctx.frame_buffers = buffers;
    }
    Engine::new(disassemble_rs(code, start, &Default::default()), ctx, false)
}

#[test]
fn address_pairs_cover_unused_pointer() {
    for (code, start, target) in [(LOCAL, 0x95, 0), (OUTER, 0x52, 0x22)] {
        let maps = s3::PopsMaps {
            paragraph: 1, system_seg: 2, unit_rets: [((1, target), 12)].into(),
            pre_rets: Default::default(), helper_pops: Default::default(),
        };
        let stream = disassemble_rs(code, start, &Default::default());
        let shapes = s3::typed_unit_caller_shapes(
            1, &[(target, vec![])].into(), &[(target, 12)].into(), &[(target, false)].into(),
            &[("unit".into(), stream)], &maps, &Default::default(),
        );
        let (totals, sites) = &shapes[&target];
        assert_eq!(totals, &[12, 12]);
        assert_eq!(sites.len(), 2);
        assert_eq!(param_recovery::hole_cover(sites, 4, 16, 8, 12), [(4, "Pointer")]);
    }
}

#[test]
fn pairs_use_the_correct_frame_and_hide_the_link() {
    for outer in [false, true] {
        let mut e = example(outer);
        let mut pos = 0;
        for expected in ["  Child(A[20], @B[0], 1);", "  Child(B[0], @A[20], 2);"] {
            let addr = e.insns[pos as usize].addr;
            let RowVerdict::Commit(stop) = e.attempt_near_call(pos) else { panic!() };
            assert_eq!(e.found.flats[&addr].1, [expected]);
            pos = stop;
        }
        assert_eq!(pos as usize, e.insns.len());
    }
}

#[test]
fn require_owner_storage_and_signature() {
    for edit in [
        |e: &mut Engine| { e.ctx.nested_owners.insert(0x22, 0x86); },
        |e: &mut Engine| e.ctx.outer_buffers.clear(),
        |e: &mut Engine| e.ctx.params.get_mut(&0x22).unwrap()[1].is_var = true,
        |e: &mut Engine| e.ctx.params.get_mut(&0x22).unwrap()[3].is_link = false,
        |e: &mut Engine| e.insns[9].raw[0] = 0x57,
        |e: &mut Engine| { e.label_addrs.insert(e.insns[4].addr); },
    ] {
        let mut e = example(true);
        edit(&mut e);
        assert!(matches!(e.attempt_near_call(0), RowVerdict::Next));
        assert!(e.consumed.is_empty());
    }
}
