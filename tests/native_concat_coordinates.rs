#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::{HelperMirror, ParamSlotMirror};
use tpdecomp_rs::s1b::{Engine, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.0 /B /GD, nested procedures in a private d16 unit:
// Draw(ShortInt(L1)*4+2, 1, L6 + ' ', X, Y). The two Word loads use
// the same DI as the link. Adjusted pool, helper and callee addresses.
const SCALED: &[u8] = &[0x8a, 0x46, 0xff, 0x98, 0xc1, 0xe0, 2, 0x40, 0x40, 0x50, 0x6a, 1];

fn sample(coords: &[u8], link: &[u8], owner: i64) -> Engine {
    let mut bytes = coords.to_vec();
    bytes.extend([
        0x8d, 0xbe, 0xfa, 0xfe, 0x16, 0x57,
        0x8d, 0x7e, 0xfa, 0x16, 0x57, 0x9a, 1, 0, 7, 0,
        0xbf, 16, 0, 0x0e, 0x57, 0x9a, 2, 0, 7, 0,
    ]);
    bytes.extend_from_slice(link);
    bytes.push(0xe8);
    bytes.extend((-256i16 - bytes.len() as i16 - 2).to_le_bytes());
    let slots: Vec<_> = [16, 14, 10, 8, 6, 4].into_iter().map(|offset| ParamSlotMirror {
        offset, size: if offset == 10 { 4 } else { 2 },
        typename: if offset == 10 { "string" } else { "Word" }.into(),
        is_var: false, is_result: false, is_link: offset == 4, capacity: None,
    }).collect();
    let mut ctx = SpanCtx {
        body_start: 256, body_end: 256 + bytes.len() as i64, spans: vec![0, 256, 512, 768],
        g_plus: true, sub_sp: 262, allow_temps: true, rtl_safe: true, system_seg: Some(7),
        helpers: [(1, "str_copy"), (2, "str_append")].into_iter().map(|(off, name)| {
            (off, HelperMirror { name: name.into(), framed: false, pops: 4, note: String::new() })
        }).collect(),
        ..Default::default()
    };
    ctx.nested_owners.insert(0, owner);
    if owner != 256 {
        ctx.slots.push(slots[5].clone());
        ctx.nested_owners.insert(256, 512);
        ctx.outer_frames.entry(256).or_default();
        if owner == 768 {
            ctx.nested_owners.insert(512, 768);
        }
        let frame = ctx.outer_frames.entry(owner - 256).or_default();
        frame.insert(2, ("X".into(), "word".into()));
        frame.insert(4, ("Y".into(), "word".into()));
    }
    ctx.params.insert(0, slots);
    ctx.record_text.insert(16, vec![32]);
    ctx.run_order.push(16);
    ctx.frame_locals.insert(1, ("L1".into(), "byte".into()));
    ctx.frame_locals.insert(6, ("L6".into(), "string".into()));
    ctx.frame_caps.insert(6, 3);
    let temp = 256 + coords.len() as i64;
    Engine::new(disassemble_rs(&bytes, 256, &[temp + 14, temp + 24].into()), ctx, false)
}

const SIBLING: &[u8] = &[0x8b, 0x7e, 4, 0x36, 0xff, 0x75, 254, 0x36, 0xff, 0x75, 252, 0x57];

// d16 P2CDD: the 49-byte TPC call differed only in the two SYSTEM
// segments, literal address and near displacement from the corpus.
#[test]
fn two_word_values_from_the_link_frame() {
    let mut e = sample(&[0x6a, 1, 0x8a, 0x46, 255, 0x30, 0xe4, 0x50], SIBLING, 512);
    assert_eq!(e.linked_concat_call(0), Some(e.insns.len() as i64));
    assert_eq!(e.found.flats[&256], (305, vec!["  P0000(1, L1, L6 + ' ', X, Y);".into()]));
    assert_eq!(e.ctx.chain_temps, [(262, 1)]);
}

#[test]
fn computed_coordinate_and_shared_link() {
    let deeper = [&SIBLING[..3], &[0x36, 0x8b, 0x7d, 4], &SIBLING[3..]].concat();
    for (link, owner, args) in [
        (SIBLING, 512, "X, Y"),
        (&deeper[..], 768, "X, Y"),
        (&[0x6a, 4, 0x6a, 5, 0x55][..], 256, "4, 5"),
    ] {
        let mut e = sample(SCALED, link, owner);
        assert_eq!(e.linked_concat_call(0), Some(e.insns.len() as i64));
        assert_eq!(e.found.flats[&256].1, [format!("  P0000(ShortInt(L1) * 4 + 2, 1, L6 + ' ', {args});")]);
        assert_eq!(e.ctx.chain_temps, [(262, 1)]);
        assert_eq!(e.found.order, [16]);
    }
}

#[test]
fn parent_byte_bias_before_a_two_hop_call() {
    let coords = [
        0x8b, 0x7e, 4, 0x36, 0x8a, 0x85, 0, 0xff, 0x30, 0xe4, 5, 6, 0, 0x50,
        0x8a, 0x46, 255, 0x30, 0xe4, 0x50,
    ];
    let link = [0x6a, 4, 0x6a, 5, 0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 0x57];
    let mut e = sample(&coords, &link, 768);
    e.ctx.outer_frames.entry(512).or_default().insert(256, ("Wrong".into(), "byte".into()));
    assert_eq!(e.linked_concat_call(0), None);
    e.ctx.outer_frames.entry(256).or_default().insert(256, ("Col".into(), "byte".into()));
    e.insns[3].raw[1] = 2; // TPC would use two INCs.
    assert_eq!(e.linked_concat_call(0), None);
    assert!(e.found.order.is_empty() && e.consumed.is_empty());
    e.insns[3].raw[1] = 6;
    assert_eq!(e.linked_concat_call(0), Some(e.insns.len() as i64));
    assert_eq!(e.found.flats[&256].1, ["  P0000(Col + 6, L1, L6 + ' ', 4, 5);"]);
}

#[test]
fn failed_concat_keeps_workspace_and_pool_unchanged() {
    for fault in 0..8 {
        let mut e = sample(SCALED, SIBLING, 512);
        e.found.order.push(8);
        match fault {
            0 => e.ctx.run_order[0] = 17,
            1 => e.ctx.params[&0][2].capacity = Some(3),
            2 => { e.ctx.nested_owners.insert(0, 768); }
            3 => e.ctx.params[&0][4].typename = "Byte".into(),
            4 => { e.jumpers.insert(259, vec![1024]); }
            5 => e.ctx.helpers.get_mut(&2).unwrap().name = "str_assign".into(),
            6 => { e.ctx.frame_locals.insert(7, ("Busy".into(), "byte".into())); }
            _ => e.insns[2].reloc = true,
        }
        assert_eq!(e.linked_concat_call(0), None);
        assert!(e.consumed.is_empty() && e.found.flats.is_empty());
        assert_eq!(e.found.order, [8]);
        assert!(e.ctx.chain_temps.is_empty());
        assert_eq!(e.ctx.frame_ws[0], 0);
    }
}
