#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::{HelperMirror, ParamSlotMirror};
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.0 G+, TPD0C6B P3794: LES supplies both the destination and
// Length(S). Keep the loop back edge outside the statement.
fn example(head: &[u8]) -> Engine {
    with_adjustment(head, &[])
}

fn with_adjustment(head: &[u8], adjustment: &[u8]) -> Engine {
    let mut code = head.to_vec();
    code.extend([0x30, 0xe4]);
    code.extend_from_slice(adjustment);
    code.extend([0x50, 0x6a, 1, 0x9a, 0x69, 0xf, 7, 0]);
    let reloc = code.len() as i64 - 2;
    code.extend([0xeb, (-(code.len() as i8) - 2) as u8]);
    let mut ctx = SpanCtx {
        body_end: code.len() as i64, system_seg: Some(7), g_plus: true, rtl_safe: true,
        ..Default::default()
    };
    ctx.helpers.insert(0xf69, HelperMirror {
        name: "str_delete".into(), pops: 8, framed: true, note: String::new(),
    });
    ctx.slots.push(ParamSlotMirror {
        offset: 6, size: 4, typename: "string".into(), capacity: None,
        is_var: true, is_link: false, is_result: false,
    });
    ctx.frame_locals.insert(268, ("S".into(), "string".into()));
    Engine::new(disassemble_rs(&code, 0, &[reloc].into()), ctx, false)
}

const FAR: &[u8] = &[0xc4, 0x7e, 6, 6, 0x57, 0x26, 0x8a, 5];

// TPC 7.0 G+, TPD0C6B P3794: the guard and Delete share the var slot.
fn trim_loop(add: u8, skip: u8) -> Engine {
    let mut head = vec![
        0xc4, 0x7e, 6, 0x26, 0x8a, 5, 0x30, 0xe4, 0x03, add,
        0x26, 0x80, 0x3d, b' ', 0x75, skip,
    ];
    head.extend_from_slice(FAR);
    example(&head)
}

#[test]
fn last_char_loop_leaves_delete_for_the_body() {
    let mut e = trim_loop(0xf8, 20);
    assert!(matches!(e.attempt_while(0), RowVerdict::Commit(6)));
    assert_eq!(e.found.conds[&0], (36, "  while A0[Length(A0)] = ' ' do".into(), 16));
    assert!(e.found.dropped.contains(&14));
    assert!(matches!(e.attempt_delete(6), RowVerdict::Commit(14)));
    assert_eq!(e.found.flats[&16], (34, vec!["  Delete(A0, Length(A0), 1);".into()]));
}

#[test]
fn last_char_loop_requires_di_plus_ax_var_string_and_exit_after_back_edge() {
    assert!(matches!(trim_loop(0xf9, 20).attempt_while(0), RowVerdict::Next));
    assert!(matches!(trim_loop(0xf8, 18).attempt_while(0), RowVerdict::Next));
    let mut e = trim_loop(0xf8, 20);
    e.ctx.slots[0].is_var = false;
    assert!(matches!(e.attempt_while(0), RowVerdict::Next));
}

#[test]
fn delete_stops_at_the_helper() {
    let mut e = example(FAR);
    assert!(matches!(e.attempt_delete(0), RowVerdict::Commit(8)));
    assert_eq!(e.found.flats[&0], (18, vec!["  Delete(A0, Length(A0), 1);".into()]));
    let mut adjusted = with_adjustment(FAR, &[0x48]);
    assert!(matches!(adjusted.attempt_delete(0), RowVerdict::Commit(9)));
    assert_eq!(adjusted.found.flats[&0], (19, vec!["  Delete(A0, Length(A0) - 1, 1);".into()]));
    let mut local = example(&[0x8d, 0xbe, 0xf4, 0xfe, 0x16, 0x57, 0x8a, 0x86, 0xf4, 0xfe]);
    assert!(matches!(local.attempt_delete(0), RowVerdict::Commit(8)));
    assert_eq!(local.found.flats[&0], (20, vec!["  Delete(S, Length(S), 1);".into()]));
}

#[test]
fn delete_needs_a_bound_destination_and_the_right_dialect_and_helper() {
    let mut e = example(FAR);
    e.ctx.g_plus = false;
    assert!(matches!(e.attempt_delete(0), RowVerdict::Next));
    e.ctx.g_plus = true;
    e.ctx.slots[0].is_var = false;
    assert!(matches!(e.attempt_delete(0), RowVerdict::Next));
    e.ctx.slots[0].is_var = true;
    e.ctx.system_seg = Some(8);
    assert!(matches!(e.attempt_delete(0), RowVerdict::Next));
    assert!(matches!(example(&FAR[3..]).attempt_delete(0), RowVerdict::Next));
}
