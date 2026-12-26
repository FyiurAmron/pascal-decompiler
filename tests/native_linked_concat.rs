#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::{HelperMirror, ParamSlotMirror};
use tpdecomp_rs::s1b::{Engine, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.0 G+ shape from TPD0176:909-930, with synthetic symbols,
// a shortened append chain and the caller/callee links marked.
fn example() -> Engine {
    let bytes = [
        0x6a, 21, 0x6a, 1, 0x8d, 0xbe, 0xfc, 0xfe, 0x16, 0x57,
        0xbf, 12, 0, 0x0e, 0x57, 0x9a, 1, 0, 7, 0,
        0xbf, 16, 0, 0x1e, 0x57, 0x9a, 2, 0, 7, 0,
        0x6a, 4, 0x6a, 0xfe, 0x8b, 0x7e, 4, 0x57, 0xe8, 0x17, 0xff,
    ];
    let slots: Vec<_> = [
        (16, "Word"), (14, "Word"), (10, "string"), (8, "Byte"), (6, "ShortInt"), (4, "Word"),
    ].into_iter().map(|(offset, name)| ParamSlotMirror {
        offset, size: if name == "string" { 4 } else { 2 }, typename: name.into(),
        is_link: offset == 4, is_result: false, is_var: false, capacity: None,
    }).collect();
    let mut ctx = SpanCtx {
        body_start: 256, body_end: 297, sub_sp: 260, g_plus: true, allow_temps: true,
        spans: vec![64, 256], slots: vec![slots[5].clone()], params: [(64, slots)].into(),
        system_seg: Some(7), rtl_safe: true,
        helpers: [(1, "str_copy"), (2, "str_append")].into_iter().map(|(off, name)| {
            (off, HelperMirror { name: name.into(), framed: false, pops: 4, note: String::new() })
        }).collect(),
        ..Default::default()
    };
    ctx.record_text.insert(12, b"ab".to_vec());
    ctx.variables.insert(16, ("S".into(), "string".into()));
    Engine::new(disassemble_rs(&bytes, 256, &[274, 284].into()), ctx, false)
}

#[test]
fn temporary_and_scalars_reach_one_call() {
    let mut e = example();
    assert_eq!(e.linked_concat_call(0), Some(18));
    assert_eq!(e.found.flats[&256], (297, vec!["  P0040(21, 1, 'ab' + S, 4, -2);".to_string()]));
    assert_eq!(e.found.order, [12]);
    assert_eq!(e.ctx.chain_temps, [(260, 1)]);
    assert_eq!(e.consumed.len(), 18);
}

#[test]
fn reject_incomplete_or_unproven_call_without_claims() {
    for case in 0..6 {
        let mut e = example();
        match case {
            0 => e.ctx.params.get_mut(&64).unwrap()[5].is_link = false,
            1 => e.ctx.params.get_mut(&64).unwrap()[2].is_var = true,
            2 => e.ctx.helpers.get_mut(&2).unwrap().name = "str_assign".into(),
            3 => e.insns[12].far_call = Some((8, 2)),
            4 => { e.label_addrs.insert(286); }
            _ => { e.insns.pop(); }
        }
        assert_eq!(e.linked_concat_call(0), None);
        assert!(e.found.order.is_empty() && e.ctx.chain_temps.is_empty());
        assert!(e.consumed.is_empty() && e.found.flats.is_empty());
    }
}

// The final Str helper before the first coordinate belongs to another
// statement. Exercise the full TPD0176 and TPD0C6B operand sequences.
fn linked(with_pointer: bool) -> Engine {
    let mut ctx = example().ctx;
    ctx.nested_owners = [(64, 512), (256, 512)].into();
    let slots = ctx.params.get_mut(&64).unwrap();
    let mut bytes = vec![0x9a, 3, 0, 7, 0];
    if with_pointer {
        ctx.sub_sp = 262;
        ctx.frame_locals.insert(1, ("L1".into(), "byte".into()));
        ctx.frame_locals.insert(6, ("L6".into(), "string".into()));
        ctx.frame_caps.insert(6, 3);
        ctx.outer_frames.insert(256, tpdecomp_rs::nested::frame_of(&[("L4".into(), "Pointer".into(), 4)]));
        slots.remove(3);
        slots[3].size = 4;
        slots[3].typename = "Pointer".into();
        bytes.extend([
            0x6a, 1, 0x8a, 0x46, 0xff, 0x30, 0xe4, 0x50,
            0x8d, 0xbe, 0xfa, 0xfe, 0x16, 0x57,
            0x8d, 0x7e, 0xfa, 0x16, 0x57, 0x9a, 1, 0, 7, 0,
            0xbf, 12, 0, 0x0e, 0x57, 0x9a, 2, 0, 7, 0,
            0x8b, 0x7e, 4, 0x36, 0xff, 0x75, 0xfe, 0x36, 0xff, 0x75, 0xfc, 0x57,
        ]);
    } else {
        slots[4].typename = "Byte".into();
        ctx.frame_locals.insert(4, ("L4".into(), "string".into()));
        ctx.frame_caps.insert(4, 3);
        bytes.extend([
            0x6a, 21, 0x6a, 1, 0x8d, 0xbe, 0xfc, 0xfe, 0x16, 0x57,
            0xbf, 12, 0, 0x0e, 0x57, 0x9a, 1, 0, 7, 0,
            0xbf, 16, 0, 0x1e, 0x57, 0x9a, 2, 0, 7, 0,
            0x8d, 0x7e, 0xfc, 0x16, 0x57, 0x9a, 2, 0, 7, 0,
            0x6a, 4, 0x6a, 0xfe, 0x8b, 0x7e, 4, 0x57,
        ]);
    }
    bytes.push(0xe8);
    ctx.body_end = 256 + bytes.len() as i64 + 2;
    bytes.extend(((64 - ctx.body_end) as i16).to_le_bytes());
    let relocs = bytes.iter().enumerate().filter(|(_, b)| **b == 0x9a)
        .map(|(i, _)| 256 + i as i64 + 3).collect();
    Engine::new(disassemble_rs(&bytes, 256, &relocs), ctx, false)
}

#[test]
fn concat_with_typed_tail_and_forwarded_owner() {
    for (pointer, line) in [
        (false, "  P0040(21, 1, 'ab' + S + L4, 4, 254);"),
        (true, "  P0040(1, L1, L6 + 'ab', L4);"),
    ] {
        let mut e = linked(pointer);
        assert_eq!(e.linked_concat_call(1), Some(e.insns.len() as i64));
        assert_eq!(e.found.flats[&261].1, [line]);
        assert_eq!(e.ctx.chain_temps, [(e.ctx.sub_sp, 1)]);
        assert_eq!(e.found.order, [12]);
        assert!(!e.consumed.contains(&0));
    }
}

#[test]
fn reject_wrong_owner_pair_or_workspace_without_claims() {
    for case in 0..5 {
        let mut e = linked(true);
        let low = e.insns.len() - 3;
        match case {
            0 => { e.ctx.nested_owners.insert(64, 1024); }
            1 => e.insns[low].raw[3] = 0xfa,
            2 => e.ctx.params.get_mut(&64).unwrap()[3].is_var = true,
            3 => { e.ctx.frame_locals.insert(262, ("Busy".into(), "string".into())); }
            _ => e.insns[low].reloc = true,
        }
        assert_eq!(e.linked_concat_call(1), None);
        assert!(e.found.order.is_empty() && e.ctx.chain_temps.is_empty());
        assert!(e.consumed.is_empty() && e.found.flats.is_empty());
    }
}
