#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.0 {$G+,S-}. Parent declares P: Pointer, M and B:
// array[0..3,0..9] of ShortInt and Byte respectively, then X,Y,Z: Byte.
// Sibling procedures take (Word, Word, Word or Byte, Pointer).
const WORDS: &[u8] = &[
    0x6b,0x46,0xfe,20,0x50,0x6b,0x46,0xfc,20,0x50,0x8b,0x56,0xfc,0x6b,0x46,0xfe,10,
    0x8b,0x7e,4,3,0xf8,3,0xfa,0x36,0x8a,0x45,0xd4,0x98,0x8b,0xf8,0xd1,0xe7,
    0xff,0xb5,0x50,0,0x8b,0x7e,4,0x36,0xff,0x75,0xfe,0x36,0xff,0x75,0xfc,0x57,0xe8,0x72,0xff,
];
const SIGNED: &[u8] = &[
    0x8a,0x46,0xff,0x98,0x6b,0xc0,20,0x50,0x8a,0x46,0xfe,0x98,0x6b,0xc0,20,0x50,
    0x8a,0x46,0xfe,0x98,0x8b,0xd0,0x8a,0x46,0xff,0x98,0x6b,0xc0,10,0x8b,0x7e,4,
    0x36,0x8b,0x7d,4,3,0xf8,3,0xfa,0x36,0x8a,0x45,0xd4,0x98,0x8b,0xf8,0xd1,0xe7,
    0xff,0xb5,0x50,0,0x8b,0x7e,4,0x36,0x8b,0x7d,4,0x36,0xff,0x75,0xfe,0x36,0xff,0x75,0xfc,
    0x57,0xe8,0x89,0xff,
];
const DIRECT: &[u8] = &[
    0x8b,0x7e,4,0x36,0x8a,0x45,0xab,0x30,0xe4,5,4,0,0x50,0x36,0x8a,0x45,0xaa,0x30,0xe4,
    0x50,0x36,0x8a,0x45,0xab,0x30,0xe4,0x8b,0xc8,0x36,0x8a,0x45,0xaa,0x30,0xe4,0x8b,0xd0,
    0x36,0x8a,0x45,0xa9,0x30,0xe4,3,0xc2,0x48,0x6b,0xc0,10,3,0xf8,3,0xf9,0x36,0x8a,0x45,0xac,
    0x50,0x8b,0x7e,4,0x36,0xff,0x75,0xfe,0x36,0xff,0x75,0xfc,0x57,0xe8,0x4d,0xff,
];

fn example(code: &[u8]) -> Engine {
    let (base, target, element) = if code == DIRECT { (0x8e, 0x23, "Byte") }
        else if code == SIGNED { (0x2f, 0, "Word") } else { (0x5a, 0, "Word") };
    let mut ctx = SpanCtx {
        g_plus: true, spans: vec![target, base], body_start: base, body_end: base + code.len() as i64,
        ..Default::default()
    };
    ctx.nested_owners.insert(target, 300);
    ctx.nested_owners.insert(base, if code == SIGNED { 200 } else { 300 });
    ctx.nested_owners.insert(200, 300);
    let frame = tpdecomp_rs::nested::frame_of(&[
        ("L4".into(), "Pointer".into(), 4),
        ("L44".into(), "array[0..3,0..9] of ShortInt".into(), 40),
        ("L84".into(), "array[0..3,0..9] of Byte".into(), 40),
        ("L85".into(), "Byte".into(), 1), ("L86".into(), "Byte".into(), 1),
        ("L87".into(), "Byte".into(), 1),
    ]);
    ctx.outer_frames.insert(target, frame.clone());
    if code != SIGNED {
        ctx.outer_frames.insert(base, frame);
    } else {
        ctx.outer_frames.insert(base, Default::default());
    }
    if code == SIGNED {
        ctx.frame_locals.insert(1, ("I".into(), "shortint".into()));
        ctx.frame_locals.insert(2, ("J".into(), "shortint".into()));
    } else if code == WORDS {
        ctx.frame_locals.insert(2, ("I".into(), "word".into()));
        ctx.frame_locals.insert(4, ("J".into(), "word".into()));
    }
    ctx.variables.insert(80, ("T".into(), "table".into()));
    ctx.local_tables.insert(80);
    ctx.table_layouts.insert(80, (256, 2, "word".into(), None));
    let slots: Vec<_> = [(14,"Word"), (12,"Word"), (10,element), (6,"Pointer"), (4,"Word")]
        .into_iter().map(|(offset, name)| ParamSlotMirror {
            offset, typename: name.into(), size: if offset == 6 { 4 } else { 2 },
            is_link: offset == 4, is_result: false, is_var: false, capacity: None,
        }).collect();
    ctx.slots.push(slots[4].clone());
    ctx.params.insert(target, slots);
    Engine::new(disassemble_rs(code, base, &Default::default()), ctx, false)
}

#[test]
fn whole_matrix_argument_lists() {
    for (code, expected) in [
        (WORDS, "  P0000(I * 20, J * 20, T[L44[I, J]], L4);"),
        (SIGNED, "  P0000(I * 20, J * 20, T[L44[I, J]], L4);"),
        (DIRECT, "  P0023(L85 + 4, L86, L84[L87 + L86 - 1, L85], L4);"),
    ] {
        let mut e = example(code);
        assert!(matches!(e.attempt_param_call(0), RowVerdict::Commit(end) if end == e.insns.len() as i64));
        assert_eq!(e.found.flats[&e.ctx.body_start], (e.ctx.body_end, vec![expected.to_owned()]));
    }
}

#[test]
fn decline_mismatched_declarations_links_and_interior_entries() {
    let mut e = example(WORDS);
    e.ctx.params.get_mut(&0).unwrap()[3].is_var = true;
    assert!(matches!(e.attempt_param_call(0), RowVerdict::Next));
    let mut e = example(SIGNED);
    e.ctx.nested_owners.remove(&200);
    assert!(matches!(e.attempt_param_call(0), RowVerdict::Next));
    let mut e = example(DIRECT);
    e.insns[18].raw[2] += 1;
    assert!(matches!(e.attempt_param_call(0), RowVerdict::Next));
    let mut e = example(WORDS);
    e.jumpers.insert(e.insns[6].addr, vec![1]);
    assert!(matches!(e.attempt_param_call(0), RowVerdict::Next));
}
