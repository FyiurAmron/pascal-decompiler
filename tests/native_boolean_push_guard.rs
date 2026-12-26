#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.0 {$G+}: if F(0, 199, -1, 199) then Inc(W);
fn guard(cross: bool, branch: u8) -> Engine {
    let mut raw = vec![0x6a, 0, 0x68, 199, 0, 0x6a, 255, 0x68, 199, 0];
    let mut ctx = SpanCtx {
        g_plus: true, spans: vec![0, 0x40], paragraph: 1, body_start: 0x40,
        ..Default::default()
    };
    let slots = ["Word", "Word", "Integer", "Integer"].into_iter().enumerate()
        .map(|(i, name)| ParamSlotMirror {
            offset: 12 - 2 * i as i64, size: 2, is_var: false, typename: name.into(),
            capacity: None, is_link: false, is_result: false,
        }).collect();
    let mut relocs = std::collections::HashSet::new();
    if cross {
        raw.extend([0x9a, 0, 0, 2, 0]);
        relocs.insert(0x4d);
        ctx.entries.insert(2, [(0, "F".into())].into());
        ctx.cross_slots.insert((2, 0), slots);
        ctx.cross_bytes.insert(2 << 16, 8);
        ctx.cross_names.insert((2, 0), "U.F".into());
        ctx.cross_results.insert((2, 0), "Boolean".into());
    } else {
        raw.extend([0x0e, 0xe8, 0xb2, 0xff]);
        ctx.entries.insert(1, [(0, "F".into())].into());
        ctx.params.insert(0, slots);
        ctx.results.insert(0, "Boolean".into());
    }
    raw.extend([0x08, 0xc0, branch, 4, 0xff, 6, 0x20, 0, 0x90]);
    ctx.body_end = ctx.body_start + raw.len() as i64;
    Engine::new(disassemble_rs(&raw, ctx.body_start, &relocs), ctx, false)
}

#[test]
fn bare_far_guard_needs_an_empty_interface() {
    let mut e = guard(true, 0x74);
    e.ctx.cross_slots.get_mut(&(2, 0)).unwrap().clear();
    assert_eq!(e.attempt_bool_call_if(4), RowVerdict::Next);
    e.ctx.cross_bytes.insert(2 << 16, 0);
    assert_eq!(e.attempt_bool_call_if(4), RowVerdict::Commit(7));
    assert_eq!(e.found.conds[&0x4a].1, "  if U.F then");
}

#[test]
fn scalar_boolean_guard_keeps_body_and_join() {
    for (cross, branch, text, stop) in [(true, 0x74, "U.F", 7), (false, 0x75, "not F", 8)] {
        let mut e = guard(cross, branch);
        assert!(matches!(e.attempt_bool_call_if(0), RowVerdict::Commit(n) if n == stop));
        let body = e.insns[stop as usize].addr;
        assert_eq!(e.found.conds[&0x40], (body + 4, format!("  if {text}(0, 199, -1, 199) then"), body));
        assert_eq!(e.found.crossed.contains(&(2, 0)), cross);
        assert_eq!(e.consumed.len(), stop as usize);
        assert!(!e.consumed.contains(&stop));
        assert!(!e.consumed.contains(&(stop + 1)));
    }
}

#[test]
fn scalar_boolean_guard_requires_dialect_type_and_exact_test() {
    let mut e = guard(false, 0x74);
    e.ctx.g_plus = false;
    assert!(matches!(e.attempt_bool_call_if(0), RowVerdict::Next));
    let mut e = guard(false, 0x74);
    e.ctx.params.get_mut(&0).unwrap()[2].typename = "Byte".into();
    assert!(matches!(e.attempt_bool_call_if(0), RowVerdict::Commit(_)));
    assert!(e.found.conds[&0x40].1.contains("(0, 199, 255, 199)"));
    let mut e = guard(false, 0x74);
    e.ctx.params.get_mut(&0).unwrap()[1].typename = "Byte".into();
    assert!(matches!(e.attempt_bool_call_if(0), RowVerdict::Next));
    let mut e = guard(true, 0x74);
    e.ctx.cross_results.insert((2, 0), "Byte".into());
    assert!(matches!(e.attempt_bool_call_if(0), RowVerdict::Next));
    let mut e = guard(true, 0x74);
    e.insns[5].raw[0] = 0x84;
    assert!(matches!(e.attempt_bool_call_if(0), RowVerdict::Next));
    assert!(e.found.crossed.is_empty());
}
